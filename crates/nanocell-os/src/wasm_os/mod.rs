//! Pure-Rust **Wasm-Linux (`wasm-os` / `unkernel`)** OS Sandbox backend running on
//! Nanocell's single Wasmtime 51 runtime with Cranelift guest JIT enabled by default.
//!
//! - **Lazy boot**: constructing [`WasmOsSandbox`] allocates no VM RAM or threads; Linux
//!   boots on the first [`WasmOsSandbox::exec`] or explicit [`WasmOsSandbox::boot`].
//! - **Direct 9P2000.L VFS mount**: exposes Nanocell's [`SharedVfs`] / [`nanocell_vfs::PolicyVfs`]
//!   directly into the Linux guest with zero host file copying and live per-exec policy overrides.
//! - **Policy-enforced SLiRP NAT**: routes guest IPv4 traffic through Nanocell's [`NetworkPolicy`]
//!   with per-exec override support and blocked-target tracking.
//! - **Host command bridge**: registers eligible host commands over `kwbox cmd` (vsock port 1020).

pub mod artifacts;
pub mod cmd_bridge;
pub mod disk;
pub mod fs9p;
pub mod jit;
pub mod kernel_wait;
pub mod kwpatch;
pub mod kwtty;
pub mod net;
pub mod sync_util;
pub mod vm;
pub mod vsock;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nanocell_engine::{NetworkBlockTracker, NetworkPolicy, SharedVfs};
use nanocell_vfs::normalize_path;

use crate::config::{
    JitStatsSnapshot, OsCommand, OsError, OsExecOutput, OsExecRequest, OsPersistSetting, OsResult,
    WasmOsConfig,
};
use crate::paths::{resolve_os_data_disk_path, resolve_os_image_cache_dir};
use crate::wasm_os::artifacts::{ArtifactRequest, prepare_artifacts};
use crate::wasm_os::disk::{BlockDevice, MemCowDisk, ReadOnlyFileDisk, open_persistent_data_disk};
use crate::wasm_os::kwtty::{KwttyExecOptions, exec_subprocess};
use crate::wasm_os::sync_util::{fill_random, lock_or_recover};
use crate::wasm_os::vm::{VmBootParams, VmInstance, shared_engine};

const DEFAULT_BUSY_MEMORY_MIB: u32 = 128;
const DEFAULT_DISTRO_MEMORY_MIB: u32 = 256;
/// Keep inline `-c` script payload comfortably below kwtty's 65,535-byte OPEN frame ceiling.
const MAX_INLINE_SCRIPT_BYTES: usize = 32 * 1024;

/// Guest-side lazy `git` shim installed on Debian/Alpine images when `/usr/bin/git` is absent.
const GIT_SHIM: &str = r#"#!/bin/sh
if [ ! -x /usr/bin/git ]; then
  if [ -x /usr/local/sbin/kw-apt-install ]; then
    helper=/usr/local/sbin/kw-apt-install
  elif [ -x /etc/kw-apk-install ]; then
    helper=/etc/kw-apk-install
  else
    echo "git: not installed in this Linux image" >&2
    exit 127
  fi
  $helper git >&2 || {
    echo "git: could not install git; enable OS Sandbox networking and retry" >&2
    exit 127
  }
fi
exec /usr/bin/git "$@"
"#;

/// Construction parameters for [`WasmOsSandbox`].
pub struct WasmOsSandboxParams {
    pub config: WasmOsConfig,
    pub mount_path: String,
    pub vfs_base_prefix: String,
    /// Additional `(guest_path, vfs_prefix)` mounts (e.g., extra mounted directories outside `workDir`).
    pub extra_mounts: Vec<(String, String)>,
    pub default_vfs: SharedVfs,
    pub default_network_policy: Arc<NetworkPolicy>,
    pub cache_dir: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub runtime_handle: tokio::runtime::Handle,
}

struct LiveVmSlot {
    vm: Option<Arc<VmInstance>>,
    has_persistent_disk: bool,
    last_observed_vfs_rev: Option<i64>,
}

/// Pure-Rust Wasm-Linux (`unkernel`) OS Sandbox lifecycle manager and executor.
pub struct WasmOsSandbox {
    config: WasmOsConfig,
    mount_path: String,
    vfs_base_prefix: String,
    extra_mounts: Vec<(String, String)>,
    default_vfs: SharedVfs,
    default_network_policy: Arc<NetworkPolicy>,
    cache_root: PathBuf,
    data_dir: Option<PathBuf>,
    runtime_handle: tokio::runtime::Handle,
    distro_effective: String,
    memory_mib: u32,
    cpus: u32,
    exec_lock: Mutex<()>,
    live: Mutex<LiveVmSlot>,
    force_drop_caches: Arc<AtomicBool>,
    last_cmd_rev: Arc<AtomicI64>,
}

impl WasmOsSandbox {
    pub fn new(params: WasmOsSandboxParams) -> OsResult<Self> {
        let mount_path = normalize_path(&params.mount_path)
            .map_err(|e| OsError::invalid_arg(format!("invalid mount_path: {e}")))?;
        let vfs_base_prefix = normalize_path(&params.vfs_base_prefix)
            .map_err(|e| OsError::invalid_arg(format!("invalid vfs_base_prefix: {e}")))?;

        let distro_effective = params
            .config
            .distro
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("NANOCELL_OS_DISTRO")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "debian".to_string());

        let is_busybox = distro_effective.eq_ignore_ascii_case("busybox")
            || distro_effective.eq_ignore_ascii_case("none");
        let memory_mib = params.config.memory_mib.unwrap_or(if is_busybox {
            DEFAULT_BUSY_MEMORY_MIB
        } else {
            DEFAULT_DISTRO_MEMORY_MIB
        });
        let cpus = params.config.cpus.unwrap_or(1);
        if !(1..=vm::MAX_VCPUS).contains(&cpus) {
            return Err(OsError::invalid_arg(format!(
                "wasmOs.cpus must be in 1..={}, got {cpus}",
                vm::MAX_VCPUS
            )));
        }
        if !(vm::MIN_MEMORY_MIB..=vm::MAX_MEMORY_MIB).contains(&memory_mib) {
            return Err(OsError::invalid_arg(format!(
                "wasmOs.memoryMib must be in {}..={}, got {memory_mib}",
                vm::MIN_MEMORY_MIB,
                vm::MAX_MEMORY_MIB
            )));
        }

        let cache_root = resolve_os_image_cache_dir(
            params.config.distro_cache_dir.as_deref(),
            params.cache_dir.as_deref(),
        );

        Ok(Self {
            config: params.config,
            mount_path,
            vfs_base_prefix,
            extra_mounts: params.extra_mounts,
            default_vfs: params.default_vfs,
            default_network_policy: params.default_network_policy,
            cache_root,
            data_dir: params.data_dir,
            runtime_handle: params.runtime_handle,
            distro_effective,
            memory_mib,
            cpus,
            exec_lock: Mutex::new(()),
            live: Mutex::new(LiveVmSlot {
                vm: None,
                has_persistent_disk: false,
                last_observed_vfs_rev: None,
            }),
            force_drop_caches: Arc::new(AtomicBool::new(false)),
            last_cmd_rev: Arc::new(AtomicI64::new(-1)),
        })
    }

    pub fn distro(&self) -> &str {
        &self.distro_effective
    }

    pub fn is_booted(&self) -> bool {
        lock_or_recover(&self.live)
            .vm
            .as_ref()
            .is_some_and(|v| v.is_alive())
    }

    pub fn jit_stats(&self) -> JitStatsSnapshot {
        if let Some(vm) = lock_or_recover(&self.live).vm.as_ref() {
            vm.jit_stats()
        } else {
            JitStatsSnapshot {
                enabled: self.config.jit,
                ..JitStatsSnapshot::default()
            }
        }
    }

    /// Download, verify, and AOT-compile kernel & distro artifacts without booting the VM.
    pub fn warmup(&self) -> OsResult<()> {
        let engine = shared_engine().map_err(|e| OsError::runtime(e.to_string()))?;
        prepare_artifacts(&ArtifactRequest {
            engine: &engine,
            runtime_handle: &self.runtime_handle,
            cache_root: &self.cache_root,
            distro: &self.distro_effective,
            bundle_path: self.config.bundle_path.as_deref(),
            distro_path: self.config.distro_path.as_deref(),
            artifact_base_url: self.config.artifact_base_url.as_deref(),
            offline: self.config.offline,
            cpus: self.cpus,
        })
        .map_err(|e| OsError::unavailable(format!("OS Sandbox warmup failed: {e}")))?;
        Ok(())
    }

    /// Boot the Linux micro-VM if it is not already running.
    pub fn boot(&self) -> OsResult<()> {
        let _guard = lock_or_recover(&self.exec_lock);
        let _ = self.ensure_booted_locked()?;
        Ok(())
    }

    /// Gracefully flush and stop the running Linux micro-VM, releasing RAM, threads, and disk locks.
    pub fn stop(&self) -> OsResult<()> {
        let _guard = lock_or_recover(&self.exec_lock);
        let (vm_opt, has_disk) = {
            let mut slot = lock_or_recover(&self.live);
            let vm = slot.vm.take();
            let had = slot.has_persistent_disk;
            slot.has_persistent_disk = false;
            slot.last_observed_vfs_rev = None;
            (vm, had)
        };
        if let Some(vm) = vm_opt {
            if has_disk && vm.is_alive() {
                vm.sync_guest_filesystems();
            }
            vm.stop();
        }
        Ok(())
    }

    fn current_vfs_rev(&self) -> Option<i64> {
        self.default_vfs.lock().ok().and_then(|mut g| g.get_rev().ok())
    }

    fn ensure_booted_locked(&self) -> OsResult<Arc<VmInstance>> {
        {
            let mut slot = lock_or_recover(&self.live);
            if let Some(vm) = slot.vm.as_ref() {
                if vm.is_alive() {
                    return Ok(Arc::clone(vm));
                }
                // Previous VM exited unexpectedly; drop cleanly and cold-reboot below.
                slot.vm = None;
                slot.has_persistent_disk = false;
                slot.last_observed_vfs_rev = None;
            }
        }

        let engine = shared_engine().map_err(|e| OsError::runtime(e.to_string()))?;
        let artifacts = prepare_artifacts(&ArtifactRequest {
            engine: &engine,
            runtime_handle: &self.runtime_handle,
            cache_root: &self.cache_root,
            distro: &self.distro_effective,
            bundle_path: self.config.bundle_path.as_deref(),
            distro_path: self.config.distro_path.as_deref(),
            artifact_base_url: self.config.artifact_base_url.as_deref(),
            offline: self.config.offline,
            cpus: self.cpus,
        })
        .map_err(|e| OsError::unavailable(format!("OS Sandbox artifacts unavailable: {e}")))?;

        let mut disks: Vec<Arc<dyn BlockDevice>> = Vec::new();
        if let Some(ref distro_file) = artifacts.distro_file {
            let ro = ReadOnlyFileDisk::from_file(Arc::clone(distro_file))
                .map_err(|e| OsError::runtime(format!("open distro disk: {e}")))?;
            disks.push(Arc::new(ro));
        }

        let mut has_persistent_disk = false;
        let is_named_distro = artifacts.distro_name.is_some();
        if is_named_distro && !artifacts.datadisk_template.is_empty() {
            match &self.config.persist {
                Some(OsPersistSetting::Bool(false)) => {
                    if let Ok(mem) = MemCowDisk::from_kwsparse(&artifacts.datadisk_template) {
                        disks.push(Arc::new(mem));
                    }
                }
                Some(OsPersistSetting::Path(explicit)) => {
                    match open_persistent_data_disk(explicit, &artifacts.datadisk_template) {
                        Ok(d) => {
                            disks.push(d);
                            has_persistent_disk = true;
                        }
                        Err(_) => {
                            if let Ok(mem) = MemCowDisk::from_kwsparse(&artifacts.datadisk_template)
                            {
                                disks.push(Arc::new(mem));
                            }
                        }
                    }
                }
                None | Some(OsPersistSetting::Bool(true)) => {
                    let disk_path = resolve_os_data_disk_path(
                        &self.distro_effective,
                        self.data_dir.as_deref(),
                    );
                    match open_persistent_data_disk(&disk_path, &artifacts.datadisk_template) {
                        Ok(d) => {
                            disks.push(d);
                            has_persistent_disk = true;
                        }
                        Err(_) => {
                            // Fall back to an ephemeral in-memory overlay if the shared disk is locked.
                            if let Ok(mem) = MemCowDisk::from_kwsparse(&artifacts.datadisk_template)
                            {
                                disks.push(Arc::new(mem));
                            }
                        }
                    }
                }
            }
        }

        let vfs_for_hook = Arc::clone(&self.default_vfs);
        let force_drop = Arc::clone(&self.force_drop_caches);
        let last_cmd_rev = Arc::clone(&self.last_cmd_rev);
        let on_after_host_cmd = Arc::new(move || {
            if let Ok(mut g) = vfs_for_hook.lock()
                && let Ok(rev) = g.get_rev()
            {
                let prev = last_cmd_rev.swap(rev, Ordering::AcqRel);
                if prev != -1 && prev != rev {
                    force_drop.store(true, Ordering::Release);
                }
            }
        });

        let vm = Arc::new(
            VmInstance::boot(VmBootParams {
                artifacts,
                disks,
                memory_mib: self.memory_mib,
                cpus: self.cpus,
                jit: self.config.jit,
                enable_network_device: self.config.network,
                initial_network_policy: Arc::clone(&self.default_network_policy),
                initial_vfs: Arc::clone(&self.default_vfs),
                runtime_handle: self.runtime_handle.clone(),
                on_after_host_cmd,
            })
            .map_err(|e| OsError::runtime(format!("Wasm-Linux boot failed: {e}")))?,
        );

        // Mount primary workDir VFS subtree via 9P2000.L.
        if let Err(e) = vm
            .p9()
            .mount_in_guest(vm.vsock(), &self.mount_path, &self.vfs_base_prefix, 15_000)
        {
            vm.stop();
            return Err(OsError::runtime(format!("9P mount {} failed: {e}", self.mount_path)));
        }

        // Mount any extra VFS prefixes (e.g., skills or host mounts outside workDir).
        for (guest_raw, vfs_raw) in &self.extra_mounts {
            let Ok(guest_path) = normalize_path(guest_raw) else {
                continue;
            };
            let Ok(vfs_prefix) = normalize_path(vfs_raw) else {
                continue;
            };
            if guest_path == "/" || guest_path == self.mount_path {
                continue;
            }
            let _ = vm
                .p9()
                .mount_in_guest(vm.vsock(), &guest_path, &vfs_prefix, 15_000);
        }

        if is_named_distro {
            install_lazy_git_shim(&vm);
        }

        let rev = self.current_vfs_rev();
        if let Some(r) = rev {
            self.last_cmd_rev.store(r, Ordering::Release);
        }

        let mut slot = lock_or_recover(&self.live);
        slot.vm = Some(Arc::clone(&vm));
        slot.has_persistent_disk = has_persistent_disk;
        slot.last_observed_vfs_rev = rev;
        Ok(vm)
    }

    /// Execute a command or shell script inside the Wasm-Linux micro-VM.
    ///
    /// Pass `exec_vfs = Some(...)` when a per-exec `PolicyVfs` override should be enforced
    /// across 9P operations for the duration of this call.
    pub fn exec(
        &self,
        req: OsExecRequest,
        exec_vfs: Option<SharedVfs>,
    ) -> OsResult<OsExecOutput> {
        let _exec_guard = lock_or_recover(&self.exec_lock);
        let started = Instant::now();
        let vm = self.ensure_booted_locked()?;

        // Snapshot VFS before execution when `atomic: true`.
        let snapshot_id = if req.atomic {
            let mut g = self
                .default_vfs
                .lock()
                .map_err(|_| OsError::runtime("VFS lock poisoned"))?;
            let snap = g
                .snapshot(Some("os-wasm-atomic"))
                .map_err(|e| OsError::runtime(format!("VFS snapshot failed: {e}")))?;
            Some(snap.id)
        } else {
            None
        };

        // Flush guest 9P caches if Core Sandbox / host / previous host command mutated VFS.
        let cur_rev = self.current_vfs_rev();
        let need_drop = self.force_drop_caches.swap(false, Ordering::AcqRel)
            || lock_or_recover(&self.live).last_observed_vfs_rev != cur_rev;
        if need_drop {
            vm.drop_guest_caches();
        }
        if let Some(r) = cur_rev {
            self.last_cmd_rev.store(r, Ordering::Release);
        }

        // Bind per-exec VFS view, network policy + block tracker, and host command bridge.
        let active_vfs = exec_vfs.unwrap_or_else(|| Arc::clone(&self.default_vfs));
        vm.p9().set_active_vfs(active_vfs);

        let block_tracker = Arc::new(NetworkBlockTracker::default());
        if let Some(net) = vm.net() {
            let effective_net_policy = if self.config.network {
                Arc::clone(&req.network_policy)
            } else {
                Arc::new(NetworkPolicy {
                    allow_network: false,
                    ..NetworkPolicy::default()
                })
            };
            net.set_policy(effective_net_policy, Some(Arc::clone(&block_tracker)));
        }

        vm.cmd_bridge().set_handler(req.cli_handler.clone());
        if req.cli_handler.is_some() {
            let _ = vm
                .cmd_bridge()
                .sync_commands(vm.vsock(), &req.cli_commands, 15_000);
        }

        // RAII guard ensures per-exec VFS, NetworkPolicy, and HostCommandHandler always reset.
        struct ScopeReset<'a> {
            vm: &'a VmInstance,
            default_vfs: &'a SharedVfs,
            default_net: &'a Arc<NetworkPolicy>,
        }
        impl Drop for ScopeReset<'_> {
            fn drop(&mut self) {
                self.vm.p9().set_active_vfs(Arc::clone(self.default_vfs));
                if let Some(net) = self.vm.net() {
                    net.set_policy(Arc::clone(self.default_net), None);
                }
                self.vm.cmd_bridge().set_handler(None);
            }
        }
        let _reset = ScopeReset {
            vm: &vm,
            default_vfs: &self.default_vfs,
            default_net: &self.default_network_policy,
        };

        let cwd = req.cwd.unwrap_or_else(|| self.mount_path.clone());
        let mut temp_script_path: Option<String> = None;

        let (program, args) = match req.command {
            OsCommand::Shell(script) => {
                if script.len() > MAX_INLINE_SCRIPT_BYTES {
                    let path = write_guest_temp_script(&vm, &script)?;
                    temp_script_path = Some(path.clone());
                    ("/bin/sh".to_string(), vec![path])
                } else {
                    ("/bin/sh".to_string(), vec!["-c".to_string(), script])
                }
            }
            OsCommand::Argv(mut argv) => {
                if argv.is_empty() {
                    return Err(OsError::invalid_arg("OS command argv cannot be empty"));
                }
                let prog = argv.remove(0);
                (prog, argv)
            }
        };

        let kw_opts = KwttyExecOptions {
            program,
            args,
            cwd: Some(cwd),
            user: None,
            env: req.env,
            stdin: (!req.stdin.is_empty()).then_some(req.stdin),
            timeout_ms: req.timeout_ms,
            max_output_bytes: req.max_output_bytes,
            capture_output: req.capture_output,
            abort_flag: req.abort_flag,
            on_stdout_chunk: req.on_stdout_chunk,
            on_stderr_chunk: req.on_stderr_chunk,
        };

        let run_res = exec_subprocess(vm.vsock(), &kw_opts);

        if let Some(tmp) = temp_script_path {
            let mut rm_opts = KwttyExecOptions::simple("/bin/rm", ["-f", tmp.as_str()]);
            rm_opts.cwd = Some("/".to_string());
            rm_opts.timeout_ms = Some(2_000);
            let _ = exec_subprocess(vm.vsock(), &rm_opts);
        }

        let (network_blocked_count, network_blocked_targets) = block_tracker.snapshot();

        match run_res {
            Ok(res) => {
                let exit_code = res
                    .exit_code
                    .or_else(|| res.signal.map(|s| 128 + s))
                    .unwrap_or(1);
                let should_rollback = snapshot_id.is_some()
                    && (res.timed_out
                        || res.aborted
                        || (req.rollback_on_non_zero_exit && exit_code != 0));
                if let Some(snap_id) = snapshot_id {
                    self.finalize_atomic(&vm, &snap_id, should_rollback);
                }
                lock_or_recover(&self.live).last_observed_vfs_rev = self.current_vfs_rev();
                Ok(OsExecOutput {
                    exit_code,
                    signal: res.signal,
                    stdout_bytes: res.stdout,
                    stderr_bytes: res.stderr,
                    stdout_truncated: res.stdout_truncated,
                    stderr_truncated: res.stderr_truncated,
                    timed_out: res.timed_out,
                    aborted: res.aborted,
                    duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    network_blocked_count,
                    network_blocked_targets,
                })
            }
            Err(err) => {
                if let Some(snap_id) = snapshot_id {
                    self.finalize_atomic(&vm, &snap_id, true);
                }
                lock_or_recover(&self.live).last_observed_vfs_rev = self.current_vfs_rev();
                Err(OsError::runtime(format!("Wasm-Linux exec failed: {err}")))
            }
        }
    }

    fn finalize_atomic(&self, vm: &VmInstance, snap_id: &str, rollback: bool) {
        if let Ok(mut g) = self.default_vfs.lock() {
            if rollback {
                let _ = g.rollback(snap_id);
            }
            let _ = g.delete_snapshot(snap_id);
        }
        if rollback {
            vm.drop_guest_caches();
        }
    }
}

impl Drop for WasmOsSandbox {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn install_lazy_git_shim(vm: &VmInstance) {
    let script = "if [ -d /usr/local/bin ] && [ ! -x /usr/bin/git ] && [ ! -e /usr/local/bin/git ]; then cat > /usr/local/bin/git && chmod 0755 /usr/local/bin/git; fi; true";
    let mut opts = KwttyExecOptions::simple("/bin/sh", ["-c", script]);
    opts.cwd = Some("/".to_string());
    opts.user = Some("root".to_string());
    opts.stdin = Some(GIT_SHIM.as_bytes().to_vec());
    opts.timeout_ms = Some(15_000);
    let _ = exec_subprocess(vm.vsock(), &opts);
}

fn write_guest_temp_script(vm: &VmInstance, script: &str) -> OsResult<String> {
    let mut rand = [0u8; 6];
    fill_random(&mut rand);
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let path = format!("/tmp/.nanocell-script-{}-{hex}.sh", std::process::id());
    let mut opts = KwttyExecOptions::simple(
        "/bin/sh",
        ["-c", "umask 077 && cat > \"$1\"", "--", path.as_str()],
    );
    opts.cwd = Some("/".to_string());
    opts.stdin = Some(script.as_bytes().to_vec());
    opts.timeout_ms = Some(15_000);
    let res = exec_subprocess(vm.vsock(), &opts)
        .map_err(|e| OsError::runtime(format!("failed to stage guest script: {e}")))?;
    if res.exit_code != Some(0) {
        return Err(OsError::runtime(format!(
            "failed to stage guest script (exit {:?}): {}",
            res.exit_code,
            res.stderr_lossy()
        )));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicUsize;

    use nanocell_engine::{HostCommandResponse, OutputChunkCallback};
    use nanocell_vfs::{
        FsAccessLevel, FsPolicyRule, MemoryVfs, MkdirOptions, PolicyVfs, PolicyVfsOptions, Vfs,
        WriteFileOptions,
    };

    fn local_unkernel_bundle() -> Option<PathBuf> {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("packages")
            .join("runtime-wasm-os")
            .join("node_modules")
            .join("unkernel")
            .join("dist")
            .join("unkernel.wasm");
        p.is_file().then_some(p)
    }

    #[test]
    fn live_wasm_linux_boots_with_jit_9p_policy_streaming_cmd_bridge_and_atomic_rollback() {
        let Some(bundle_path) = local_unkernel_bundle() else {
            // Skip live boot test if local unkernel.wasm is not installed.
            return;
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.mkdir(
            "/work/ro",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        mem.write_file(
            "/work/ro/readme.txt",
            b"readonly-content\n",
            WriteFileOptions::default(),
        )
        .unwrap();
        mem.mkdir(
            "/work/secret",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        mem.write_file(
            "/work/secret/token.txt",
            b"top-secret\n",
            WriteFileOptions::default(),
        )
        .unwrap();

        let policy_vfs = PolicyVfs::new(
            Box::new(mem) as Box<dyn Vfs>,
            PolicyVfsOptions {
                default_access: FsAccessLevel::Rw,
                rules: vec![
                    FsPolicyRule {
                        prefix: "/work/ro".to_string(),
                        access: FsAccessLevel::Ro,
                    },
                    FsPolicyRule {
                        prefix: "/work/secret".to_string(),
                        access: FsAccessLevel::Deny,
                    },
                ],
                on_audit: None,
            },
        )
        .unwrap();
        let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(policy_vfs)));
        let cache_dir = tempfile::tempdir().unwrap();

        let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some("busybox".to_string()),
                memory_mib: Some(128),
                cpus: Some(1),
                jit: true,
                persist: Some(OsPersistSetting::Bool(false)),
                bundle_path: Some(bundle_path),
                distro_path: None,
                distro_cache_dir: Some(cache_dir.path().to_path_buf()),
                artifact_base_url: None,
                offline: true,
                network: true,
            },
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            extra_mounts: Vec::new(),
            default_vfs: Arc::clone(&vfs),
            default_network_policy: Arc::new(NetworkPolicy::default()),
            cache_dir: Some(cache_dir.path().to_path_buf()),
            data_dir: None,
            runtime_handle: rt.handle().clone(),
        })
        .unwrap();

        assert!(!sandbox.is_booted(), "must boot lazily");

        // 1. Verify Linux kernel, Cranelift JIT enabled, 9P R/W, PolicyVfs ro/deny, and streaming.
        let streamed_chunks = Arc::new(AtomicUsize::new(0));
        let streamed_clone = Arc::clone(&streamed_chunks);
        let on_stdout: OutputChunkCallback = Arc::new(move |chunk| {
            if !chunk.is_empty() {
                streamed_clone.fetch_add(1, Ordering::Relaxed);
            }
        });

        let out = sandbox
            .exec(
                OsExecRequest {
                    command: OsCommand::Shell(
                        r#"
                        uname -s
                        cat /work/ro/readme.txt
                        echo "from-linux" > /work/linux-out.txt
                        if echo "bad" > /work/ro/fail.txt 2>/dev/null; then echo "RO_BYPASS"; else echo "RO_BLOCKED"; fi
                        if cat /work/secret/token.txt 2>/dev/null; then echo "DENY_BYPASS"; else echo "DENY_BLOCKED"; fi
                        "#
                        .to_string(),
                    ),
                    cwd: Some("/work".to_string()),
                    env: BTreeMap::new(),
                    stdin: Vec::new(),
                    timeout_ms: Some(30_000),
                    max_output_bytes: 64 * 1024,
                    capture_output: true,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    fs_policy: Default::default(),
                    network_policy: Arc::new(NetworkPolicy::default()),
                    abort_flag: None,
                    on_stdout_chunk: Some(on_stdout),
                    on_stderr_chunk: None,
                    cli_handler: None,
                    cli_commands: Vec::new(),
                },
                None,
            )
            .unwrap();

        assert!(sandbox.is_booted());
        let stdout = String::from_utf8_lossy(&out.stdout_bytes);
        assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr_bytes));
        assert!(stdout.contains("Linux"), "stdout={stdout:?}");
        assert!(stdout.contains("readonly-content"), "stdout={stdout:?}");
        assert!(stdout.contains("RO_BLOCKED"), "stdout={stdout:?}");
        assert!(stdout.contains("DENY_BLOCKED"), "stdout={stdout:?}");
        assert!(streamed_chunks.load(Ordering::Relaxed) >= 1);
        assert_eq!(
            vfs.lock().unwrap().read_file("/work/linux-out.txt").unwrap(),
            b"from-linux\n"
        );

        let jit = sandbox.jit_stats();
        assert!(jit.enabled);
        assert!(jit.compiled > 0, "expected Cranelift JIT compiled > 0, got {jit:?}");

        // 2. Verify host command bridge (`kwbox cmd` over vsock port 1020).
        let cli_handler = Arc::new(|req: nanocell_engine::HostCommandRequest| {
            Box::pin(async move {
                Some(HostCommandResponse {
                    exit_code: 0,
                    stdout: format!("host-echo:{}|{}\n", req.command, req.args.join(","))
                        .into_bytes(),
                    stderr: Vec::new(),
                })
            }) as nanocell_engine::HostCommandFuture
        });
        let cmd_out = sandbox
            .exec(
                OsExecRequest {
                    command: OsCommand::Shell("my-host-cmd alpha beta".to_string()),
                    cwd: Some("/work".to_string()),
                    env: BTreeMap::new(),
                    stdin: Vec::new(),
                    timeout_ms: Some(15_000),
                    max_output_bytes: 64 * 1024,
                    capture_output: true,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    fs_policy: Default::default(),
                    network_policy: Arc::new(NetworkPolicy::default()),
                    abort_flag: None,
                    on_stdout_chunk: None,
                    on_stderr_chunk: None,
                    cli_handler: Some(cli_handler),
                    cli_commands: vec!["my-host-cmd".to_string()],
                },
                None,
            )
            .unwrap();
        assert_eq!(cmd_out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&cmd_out.stderr_bytes));
        assert_eq!(
            String::from_utf8_lossy(&cmd_out.stdout_bytes).trim(),
            "host-echo:my-host-cmd|alpha,beta"
        );

        // 3. Verify atomic rollback on non-zero exit.
        let atomic_out = sandbox
            .exec(
                OsExecRequest {
                    command: OsCommand::Shell("echo 'temp' > /work/should-vanish.txt; exit 7".to_string()),
                    cwd: Some("/work".to_string()),
                    env: BTreeMap::new(),
                    stdin: Vec::new(),
                    timeout_ms: Some(15_000),
                    max_output_bytes: 64 * 1024,
                    capture_output: true,
                    atomic: true,
                    rollback_on_non_zero_exit: true,
                    fs_policy: Default::default(),
                    network_policy: Arc::new(NetworkPolicy::default()),
                    abort_flag: None,
                    on_stdout_chunk: None,
                    on_stderr_chunk: None,
                    cli_handler: None,
                    cli_commands: Vec::new(),
                },
                None,
            )
            .unwrap();
        assert_eq!(atomic_out.exit_code, 7);
        assert!(
            !vfs.lock().unwrap().exists("/work/should-vanish.txt"),
            "atomic rollback must remove file written before non-zero exit"
        );

        sandbox.stop().unwrap();
        assert!(!sandbox.is_booted());
    }
}
