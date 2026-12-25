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

pub(crate) mod artifacts;
pub(crate) mod cmd_bridge;
pub(crate) mod disk;
pub(crate) mod fs9p;
pub(crate) mod jit;
pub(crate) mod kernel_wait;
pub(crate) mod kwpatch;
pub(crate) mod kwtty;
pub(crate) mod net;
pub(crate) mod sync_util;
pub(crate) mod vm;
pub(crate) mod vsock;

use std::collections::BTreeMap;
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Instant;

use nanocell_engine::{NetworkBlockTracker, NetworkPolicy, SharedVfs};
use nanocell_vfs::{is_normalized_subpath_or_equal, normalize_path};

use crate::config::{
    JitStatsSnapshot, OsCommand, OsError, OsExecOutput, OsExecRequest, OsPersistSetting, OsResult,
    WasmOsConfig,
};
use crate::paths::{expand_tilde, resolve_os_data_disk_path, resolve_os_image_cache_dir};
use crate::router::wrap_non_shell_shebang_script;
use crate::wasm_os::artifacts::{ArtifactRequest, prepare_artifacts};
use crate::wasm_os::disk::{BlockDevice, MemCowDisk, ReadOnlyFileDisk, open_persistent_data_disk};
use crate::wasm_os::kwtty::{KwttyExecOptions, exec_subprocess};
use crate::wasm_os::sync_util::{
    fill_random, lock_or_recover, read_or_recover, write_or_recover,
};
use crate::wasm_os::vm::{VmBootParams, VmInstance, shared_engine};

const DEFAULT_BUSY_MEMORY_MIB: u32 = 128;
const DEFAULT_DISTRO_MEMORY_MIB: u32 = 256;
/// Keep inline `-c` script payload comfortably below kwtty's 65,535-byte OPEN frame ceiling.
const MAX_INLINE_SCRIPT_BYTES: usize = 32 * 1024;
/// Stage script to a temporary file whenever total OPEN payload approaches the 64 KiB frame limit.
const MAX_INLINE_OPEN_PAYLOAD_BYTES: usize = 48 * 1024;
const UNKERNEL_CMD_BIN_DIR: &str = "/run/kw/bin";
const UNKERNEL_HELPER_BIN_DIR: &str = "/usr/lib/kw/bin";

/// Linux OS root paths that must never be shadowed by 9P mounts.
const OS_RESERVED_ROOT_PATHS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run", "/sbin", "/sys",
    "/tmp", "/usr", "/var",
];

/// Kernel-owned subtrees where even nested 9P mounts are disallowed.
const OS_KERNEL_PREFIXES: &[&str] = &["/dev", "/proc", "/run", "/sys", "/tmp"];

/// Returns `true` when `guest_path` is safe to mount over 9P inside Linux without shadowing
/// essential OS directories or kernel pseudo-filesystems.
pub(crate) fn is_mountable_os_guest_path(guest_path: &str) -> bool {
    let Ok(norm) = normalize_path(guest_path) else {
        return false;
    };
    if OS_RESERVED_ROOT_PATHS.contains(&norm.as_str()) {
        return false;
    }
    !OS_KERNEL_PREFIXES
        .iter()
        .any(|prefix| is_normalized_subpath_or_equal(&norm, prefix))
}

fn ensure_unkernel_path_entries(raw_path: &str) -> String {
    let mut segments: Vec<&str> = raw_path.split(':').filter(|s| !s.is_empty()).collect();
    // Append `/run/kw/bin` at the end so native OS binaries win over host-command shims.
    if !segments.contains(&UNKERNEL_CMD_BIN_DIR) {
        segments.push(UNKERNEL_CMD_BIN_DIR);
    }
    if !segments.contains(&UNKERNEL_HELPER_BIN_DIR) {
        segments.push(UNKERNEL_HELPER_BIN_DIR);
    }
    segments.join(":")
}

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
    /// Optional session home directory exported as `$HOME` when mounted inside Linux.
    pub home_dir: Option<String>,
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
    shell_path: String,
    last_observed_vfs_rev: Option<i64>,
    mounted_extras: BTreeMap<String, String>,
}

/// Pure-Rust Wasm-Linux (`unkernel`) OS Sandbox lifecycle manager and executor.
pub struct WasmOsSandbox {
    config: WasmOsConfig,
    mount_path: String,
    vfs_base_prefix: String,
    home_dir: Option<String>,
    extra_mounts: Arc<Mutex<BTreeMap<String, String>>>,
    default_vfs: SharedVfs,
    default_network_policy: RwLock<Arc<NetworkPolicy>>,
    cache_root: PathBuf,
    data_dir: Option<PathBuf>,
    runtime_handle: tokio::runtime::Handle,
    distro_effective: String,
    memory_mib: u32,
    cpus: u32,
    exec_lock: Mutex<()>,
    live: Arc<Mutex<LiveVmSlot>>,
    mounts_dirty: Arc<AtomicBool>,
    force_drop_caches: Arc<AtomicBool>,
    last_cmd_rev: Arc<AtomicI64>,
}

impl WasmOsSandbox {
    pub fn new(params: WasmOsSandboxParams) -> OsResult<Self> {
        let mount_path = normalize_path(&params.mount_path)
            .map_err(|e| OsError::invalid_arg(format!("invalid mount_path: {e}")))?;
        if mount_path == "/" {
            return Err(OsError::invalid_arg(
                "wasm-os mount_path cannot be '/'",
            ));
        }
        let vfs_base_prefix = normalize_path(&params.vfs_base_prefix)
            .map_err(|e| OsError::invalid_arg(format!("invalid vfs_base_prefix: {e}")))?;

        let distro_effective = params.config.effective_distro();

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
        let home_dir = params
            .home_dir
            .as_deref()
            .and_then(|h| normalize_path(h).ok());
        let extra_mounts = normalize_extra_mounts(&mount_path, &vfs_base_prefix, params.extra_mounts);

        Ok(Self {
            config: params.config,
            mount_path,
            vfs_base_prefix,
            home_dir,
            extra_mounts: Arc::new(Mutex::new(extra_mounts)),
            default_vfs: params.default_vfs,
            default_network_policy: RwLock::new(params.default_network_policy),
            cache_root,
            data_dir: params.data_dir,
            runtime_handle: params.runtime_handle,
            distro_effective,
            memory_mib,
            cpus,
            exec_lock: Mutex::new(()),
            live: Arc::new(Mutex::new(LiveVmSlot {
                vm: None,
                has_persistent_disk: false,
                shell_path: "/bin/sh".to_string(),
                last_observed_vfs_rev: None,
                mounted_extras: BTreeMap::new(),
            })),
            mounts_dirty: Arc::new(AtomicBool::new(false)),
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

    /// Update the session's default [`NetworkPolicy`], immediately applying it to a live VM's
    /// SLiRP stack when booted.
    pub fn set_default_network_policy(&self, policy: Arc<NetworkPolicy>) {
        *write_or_recover(&self.default_network_policy) = Arc::clone(&policy);
        let vm = lock_or_recover(&self.live).vm.clone();
        if let Some(vm) = vm
            && vm.is_alive()
            && let Some(net) = vm.net()
        {
            let effective = if self.config.network {
                policy
            } else {
                Arc::new(NetworkPolicy {
                    allow_network: false,
                    ..NetworkPolicy::default()
                })
            };
            net.set_policy(effective, None);
        }
    }

    /// Synchronize extra `(guest_path, vfs_prefix)` mounts for both pre-boot and live VMs.
    ///
    /// Safe to call reentrantly from inside an active host CLI callback: when `exec_lock` is
    /// currently held by an in-flight `exec()`, desired mounts are recorded and synchronized
    /// immediately inside the post-command vsock hook (and on the next `exec()`) without blocking.
    pub fn sync_extra_mounts(&self, mounts: Vec<(String, String)>) -> OsResult<()> {
        let desired = normalize_extra_mounts(&self.mount_path, &self.vfs_base_prefix, mounts);
        {
            let mut slot = lock_or_recover(&self.extra_mounts);
            if *slot == desired {
                return Ok(());
            }
            *slot = desired;
        }
        self.mounts_dirty.store(true, Ordering::Release);

        // Non-blocking lock check prevents deadlock when called reentrantly from a host CLI
        // callback during an active `WasmOsSandbox::exec()`.
        let Ok(_exec_guard) = self.exec_lock.try_lock() else {
            return Ok(());
        };
        let vm_opt = lock_or_recover(&self.live)
            .vm
            .as_ref()
            .filter(|v| v.is_alive())
            .cloned();
        let Some(vm) = vm_opt else {
            self.mounts_dirty.store(false, Ordering::Release);
            return Ok(());
        };
        self.mounts_dirty.store(false, Ordering::Release);
        let _ = sync_live_vm_mounts(&vm, &self.extra_mounts, &self.live)?;
        Ok(())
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
            slot.mounted_extras.clear();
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
        let dead_vm = {
            let mut slot = lock_or_recover(&self.live);
            if let Some(vm) = slot.vm.as_ref() {
                if vm.is_alive() {
                    return Ok(Arc::clone(vm));
                }
                // Take the dead VM out of the lock before dropping it so readers never stall.
                let old = slot.vm.take();
                slot.has_persistent_disk = false;
                slot.last_observed_vfs_rev = None;
                slot.mounted_extras.clear();
                old
            } else {
                None
            }
        };
        drop(dead_vm);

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
        if let Some(ref distro_path) = artifacts.distro_file_path {
            let file = File::open(distro_path)
                .map_err(|e| OsError::runtime(format!("open distro disk: {e}")))?;
            let ro = ReadOnlyFileDisk::from_file(Arc::new(file))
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
                    let expanded = expand_tilde(explicit);
                    let disk =
                        open_persistent_data_disk(&expanded, &artifacts.datadisk_template)
                            .map_err(|e| {
                                OsError::runtime(format!(
                                    "failed to open explicit persistent OS disk {}: {e}",
                                    expanded.display()
                                ))
                            })?;
                    disks.push(disk);
                    has_persistent_disk = true;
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
        let mounts_dirty_for_hook = Arc::clone(&self.mounts_dirty);
        let extra_mounts_for_hook = Arc::clone(&self.extra_mounts);
        let live_for_hook = Arc::clone(&self.live);
        let last_cmd_rev = Arc::clone(&self.last_cmd_rev);
        let vm_weak_slot: Arc<Mutex<Option<Weak<VmInstance>>>> = Arc::new(Mutex::new(None));
        let vm_weak_for_hook = Arc::clone(&vm_weak_slot);
        let on_after_host_cmd = Arc::new(move || {
            let live_vm = lock_or_recover(&vm_weak_for_hook)
                .as_ref()
                .and_then(Weak::upgrade);
            let mut synced_mounts = false;
            if mounts_dirty_for_hook.swap(false, Ordering::AcqRel) {
                if let Some(ref vm) = live_vm {
                    if let Ok(changed) =
                        sync_live_vm_mounts(vm, &extra_mounts_for_hook, &live_for_hook)
                    {
                        synced_mounts = changed;
                    }
                } else {
                    mounts_dirty_for_hook.store(true, Ordering::Release);
                }
            }
            if let Ok(mut g) = vfs_for_hook.lock()
                && let Ok(rev) = g.get_rev()
            {
                let prev = last_cmd_rev.swap(rev, Ordering::AcqRel);
                if !synced_mounts && prev != -1 && prev != rev {
                    if let Some(ref vm) = live_vm {
                        vm.drop_guest_caches();
                    } else {
                        force_drop.store(true, Ordering::Release);
                    }
                }
            }
        });

        let initial_net_policy = Arc::clone(&*read_or_recover(&self.default_network_policy));
        let vm = Arc::new(
            VmInstance::boot(VmBootParams {
                artifacts,
                disks,
                memory_mib: self.memory_mib,
                cpus: self.cpus,
                jit: self.config.jit,
                enable_network_device: self.config.network,
                initial_network_policy: initial_net_policy,
                initial_vfs: Arc::clone(&self.default_vfs),
                runtime_handle: self.runtime_handle.clone(),
                on_after_host_cmd,
            })
            .map_err(|e| OsError::runtime(format!("Wasm-Linux boot failed: {e}")))?,
        );
        *lock_or_recover(&vm_weak_slot) = Some(Arc::downgrade(&vm));

        // Mount primary workDir VFS subtree via 9P2000.L.
        if let Err(e) = vm
            .p9()
            .mount_in_guest(vm.vsock(), &self.mount_path, &self.vfs_base_prefix, 15_000)
        {
            vm.stop();
            return Err(OsError::runtime(format!("9P mount {} failed: {e}", self.mount_path)));
        }

        // Mount any extra VFS prefixes (e.g., homeDir, skills, or host mounts outside workDir).
        self.mounts_dirty.store(false, Ordering::Release);
        let extras = lock_or_recover(&self.extra_mounts).clone();
        let mut mounted_extras = BTreeMap::new();
        for (guest_path, vfs_prefix) in &extras {
            if vm
                .p9()
                .mount_in_guest(vm.vsock(), guest_path, vfs_prefix, 15_000)
                .is_ok()
            {
                mounted_extras.insert(guest_path.clone(), vfs_prefix.clone());
            }
        }

        let shell_path = finalize_guest_boot(&vm, is_named_distro);

        let rev = self.current_vfs_rev();
        if let Some(r) = rev {
            self.last_cmd_rev.store(r, Ordering::Release);
        }

        let mut slot = lock_or_recover(&self.live);
        slot.vm = Some(Arc::clone(&vm));
        slot.has_persistent_disk = has_persistent_disk;
        slot.shell_path = shell_path;
        slot.last_observed_vfs_rev = rev;
        slot.mounted_extras = mounted_extras;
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
        let started = Instant::now();
        // Validate command and honor pre-aborted requests before acquiring the boot lock.
        if let OsCommand::Argv(ref argv) = req.command
            && argv.is_empty()
        {
            return Err(OsError::invalid_arg("OS command argv cannot be empty"));
        }
        if req
            .abort_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
        {
            return Ok(OsExecOutput {
                exit_code: 130,
                signal: Some(9),
                stdout_bytes: Vec::new(),
                stderr_bytes: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
                aborted: true,
                duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                network_blocked_count: 0,
                network_blocked_targets: Vec::new(),
            });
        }

        let _exec_guard = lock_or_recover(&self.exec_lock);
        let vm = self.ensure_booted_locked()?;

        // Apply any mount changes queued before this exec (or during a previous callback).
        let mounts_changed = if self.mounts_dirty.swap(false, Ordering::AcqRel) {
            sync_live_vm_mounts(&vm, &self.extra_mounts, &self.live).unwrap_or(false)
        } else {
            false
        };

        // RAII guard ensures atomic VFS snapshots always roll back and clean up on any exit.
        struct AtomicSnapshotGuard<'a> {
            sandbox: &'a WasmOsSandbox,
            vm: &'a VmInstance,
            snap_id: Option<String>,
        }
        impl AtomicSnapshotGuard<'_> {
            fn finish(&mut self, rollback: bool) {
                if let Some(id) = self.snap_id.take() {
                    self.sandbox.finalize_atomic(self.vm, &id, rollback);
                }
            }
        }
        impl Drop for AtomicSnapshotGuard<'_> {
            fn drop(&mut self) {
                if let Some(id) = self.snap_id.take() {
                    self.sandbox.finalize_atomic(self.vm, &id, true);
                }
            }
        }

        let mut atomic_guard = if req.atomic {
            let mut g = self
                .default_vfs
                .lock()
                .map_err(|_| OsError::runtime("VFS lock poisoned"))?;
            let snap = g
                .snapshot(Some("os-wasm-atomic"))
                .map_err(|e| OsError::runtime(format!("VFS snapshot failed: {e}")))?;
            AtomicSnapshotGuard {
                sandbox: self,
                vm: &vm,
                snap_id: Some(snap.id),
            }
        } else {
            AtomicSnapshotGuard {
                sandbox: self,
                vm: &vm,
                snap_id: None,
            }
        };

        // Flush guest 9P caches if Core Sandbox / host / previous host command mutated VFS.
        let cur_rev = self.current_vfs_rev();
        let need_drop = !mounts_changed
            && (self.force_drop_caches.swap(false, Ordering::AcqRel)
                || lock_or_recover(&self.live).last_observed_vfs_rev != cur_rev);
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

        let active_cli_commands: &[String] = if req.cli_handler.is_some() {
            &req.cli_commands
        } else {
            &[]
        };
        vm.cmd_bridge().set_handler(req.cli_handler.clone());
        vm.cmd_bridge().set_allowed_commands(active_cli_commands);
        vm.cmd_bridge().set_abort_flag(req.abort_flag.clone());
        let _ = vm
            .cmd_bridge()
            .sync_commands(vm.vsock(), active_cli_commands, 15_000);

        // RAII guard ensures per-exec VFS, NetworkPolicy, and HostCommandHandler always reset.
        struct ScopeReset<'a> {
            vm: &'a VmInstance,
            default_vfs: &'a SharedVfs,
            default_net: &'a RwLock<Arc<NetworkPolicy>>,
            network_enabled: bool,
        }
        impl Drop for ScopeReset<'_> {
            fn drop(&mut self) {
                self.vm.p9().set_active_vfs(Arc::clone(self.default_vfs));
                if let Some(net) = self.vm.net() {
                    let policy = if self.network_enabled {
                        Arc::clone(&*read_or_recover(self.default_net))
                    } else {
                        Arc::new(NetworkPolicy {
                            allow_network: false,
                            ..NetworkPolicy::default()
                        })
                    };
                    net.set_policy(policy, None);
                }
                self.vm.cmd_bridge().set_handler(None);
                self.vm.cmd_bridge().set_allowed_commands(&[]);
                self.vm.cmd_bridge().set_abort_flag(None);
            }
        }
        let _reset = ScopeReset {
            vm: &vm,
            default_vfs: &self.default_vfs,
            default_net: &self.default_network_policy,
            network_enabled: self.config.network,
        };

        struct TempScriptGuard<'a> {
            vm: &'a VmInstance,
            path: Option<String>,
        }
        impl Drop for TempScriptGuard<'_> {
            fn drop(&mut self) {
                if let Some(tmp) = self.path.take() {
                    let mut rm_opts = KwttyExecOptions::simple("/bin/rm", ["-f", tmp.as_str()]);
                    rm_opts.cwd = Some("/".to_string());
                    rm_opts.timeout_ms = Some(2_000);
                    let _ = exec_subprocess(self.vm.vsock(), &rm_opts);
                }
            }
        }

        let (shell_path, home_mounted) = {
            let slot = lock_or_recover(&self.live);
            let home_ok = self.home_dir.as_deref().is_some_and(|h| {
                is_normalized_subpath_or_equal(h, &self.mount_path)
                    || slot
                        .mounted_extras
                        .keys()
                        .any(|m| is_normalized_subpath_or_equal(h, m))
            });
            (slot.shell_path.clone(), home_ok)
        };
        let mut effective_env = req.env;
        if let Some(raw_path) = effective_env.get("PATH").cloned() {
            effective_env.insert("PATH".to_string(), ensure_unkernel_path_entries(&raw_path));
        }
        if home_mounted
            && let Some(ref home) = self.home_dir
        {
            effective_env
                .entry("HOME".to_string())
                .or_insert_with(|| home.clone());
        }
        effective_env
            .entry("TMPDIR".to_string())
            .or_insert_with(|| "/tmp".to_string());

        let cwd = req.cwd.unwrap_or_else(|| self.mount_path.clone());
        let env_and_cwd_bytes = estimate_open_overhead(&effective_env, &cwd);
        let mut temp_script = TempScriptGuard {
            vm: &vm,
            path: None,
        };

        let (program, args) = match req.command {
            OsCommand::Shell(script) => {
                let effective = wrap_non_shell_shebang_script(&script).unwrap_or(script);
                if effective.len() > MAX_INLINE_SCRIPT_BYTES
                    || env_and_cwd_bytes.saturating_add(effective.len() + 32)
                        > MAX_INLINE_OPEN_PAYLOAD_BYTES
                {
                    let path = write_guest_temp_script(&vm, &effective)?;
                    temp_script.path = Some(path.clone());
                    (shell_path, vec![path])
                } else {
                    (shell_path, vec!["-c".to_string(), effective])
                }
            }
            OsCommand::ShellWithArgs { script, args: pos_args } => {
                let effective = wrap_non_shell_shebang_script(&script).unwrap_or(script);
                let shell_name = shell_path.rsplit('/').next().unwrap_or("sh").to_string();
                let pos_bytes: usize = pos_args.iter().map(|a| a.len() + 4).sum();
                if effective.len() > MAX_INLINE_SCRIPT_BYTES
                    || env_and_cwd_bytes
                        .saturating_add(effective.len() + pos_bytes + 32)
                        > MAX_INLINE_OPEN_PAYLOAD_BYTES
                {
                    let path = write_guest_temp_script(&vm, &effective)?;
                    temp_script.path = Some(path.clone());
                    let mut run_args = Vec::with_capacity(1 + pos_args.len());
                    run_args.push(path);
                    run_args.extend(pos_args);
                    (shell_path, run_args)
                } else if pos_args.is_empty() {
                    (shell_path, vec!["-c".to_string(), effective])
                } else {
                    let mut run_args = Vec::with_capacity(3 + pos_args.len());
                    run_args.push("-c".to_string());
                    run_args.push(effective);
                    run_args.push(shell_name);
                    run_args.extend(pos_args);
                    (shell_path, run_args)
                }
            }
            OsCommand::Argv(mut argv) => {
                let prog = argv.remove(0);
                let total_args_bytes: usize =
                    prog.len() + argv.iter().map(|a| a.len() + 4).sum::<usize>();
                let is_shell_dash_c = matches!(
                    prog.as_str(),
                    "/bin/sh" | "sh" | "/bin/bash" | "bash" | "/usr/bin/bash"
                ) && argv.len() >= 2
                    && argv[0] == "-c";
                if is_shell_dash_c
                    && (argv[1].len() > MAX_INLINE_SCRIPT_BYTES
                        || env_and_cwd_bytes.saturating_add(total_args_bytes)
                            > MAX_INLINE_OPEN_PAYLOAD_BYTES)
                {
                    let script = argv[1].clone();
                    let path = write_guest_temp_script(&vm, &script)?;
                    temp_script.path = Some(path.clone());
                    let mut new_args = vec![path];
                    // Preserve positional arguments after `-c <script> <$0> <$1>...` if present.
                    if argv.len() > 2 {
                        new_args.extend(argv.into_iter().skip(3));
                    }
                    (prog, new_args)
                } else {
                    (prog, argv)
                }
            }
        };

        let kw_opts = KwttyExecOptions {
            program,
            args,
            cwd: Some(cwd),
            user: None,
            env: effective_env,
            stdin: (!req.stdin.is_empty()).then_some(req.stdin),
            timeout_ms: req.timeout_ms,
            max_output_bytes: req.max_output_bytes,
            capture_output: req.capture_output,
            abort_flag: req.abort_flag,
            on_stdout_chunk: req.on_stdout_chunk,
            on_stderr_chunk: req.on_stderr_chunk,
        };

        let run_res = exec_subprocess(vm.vsock(), &kw_opts);
        drop(temp_script);

        let (network_blocked_count, network_blocked_targets) = block_tracker.snapshot();

        match run_res {
            Ok(res) => {
                let exit_code = res
                    .exit_code
                    .or_else(|| res.signal.map(|s| 128 + s))
                    .unwrap_or(1);
                let should_rollback = res.timed_out
                    || res.aborted
                    || (req.rollback_on_non_zero_exit && exit_code != 0);
                atomic_guard.finish(should_rollback);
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
                atomic_guard.finish(true);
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

fn sync_live_vm_mounts(
    vm: &VmInstance,
    extra_mounts: &Mutex<BTreeMap<String, String>>,
    live: &Mutex<LiveVmSlot>,
) -> OsResult<bool> {
    let desired = lock_or_recover(extra_mounts).clone();
    let current = lock_or_recover(live).mounted_extras.clone();
    if current == desired {
        return Ok(false);
    }

    let mut updated = current.clone();
    let mut changed = false;

    // Unmount removed or remapped paths deepest-first.
    let mut to_remove: Vec<(String, String)> = current
        .iter()
        .filter(|(gp, old_pfx)| desired.get(*gp) != Some(*old_pfx))
        .map(|(gp, old_pfx)| (gp.clone(), old_pfx.clone()))
        .collect();
    to_remove.sort_by_key(|(gp, _)| std::cmp::Reverse(gp.len()));
    for (guest_path, _) in to_remove {
        let _ = vm.p9().unmount_in_guest(vm.vsock(), &guest_path, 5_000);
        updated.remove(&guest_path);
        changed = true;
    }

    // Mount newly added or remapped paths shallowest-first.
    let mut to_add: Vec<(String, String)> = desired
        .iter()
        .filter(|(gp, pfx)| updated.get(*gp) != Some(*pfx))
        .map(|(gp, pfx)| (gp.clone(), pfx.clone()))
        .collect();
    to_add.sort_by_key(|(gp, _)| gp.len());
    for (guest_path, vfs_prefix) in to_add {
        vm.p9()
            .mount_in_guest(vm.vsock(), &guest_path, &vfs_prefix, 15_000)
            .map_err(|e| OsError::runtime(format!("dynamic 9P mount {guest_path} failed: {e}")))?;
        updated.insert(guest_path, vfs_prefix);
        changed = true;
    }

    lock_or_recover(live).mounted_extras = updated;
    if changed {
        vm.drop_guest_caches();
    }
    Ok(changed)
}

fn normalize_extra_mounts(
    primary_mount: &str,
    primary_vfs_prefix: &str,
    raw: Vec<(String, String)>,
) -> BTreeMap<String, String> {
    let mut candidates = BTreeMap::new();
    for (guest_raw, vfs_raw) in raw {
        let Ok(guest_path) = normalize_path(&guest_raw) else {
            continue;
        };
        let Ok(vfs_prefix) = normalize_path(&vfs_raw) else {
            continue;
        };
        if guest_path == primary_mount || !is_mountable_os_guest_path(&guest_path) {
            continue;
        }
        // Skip child paths already exposed 1:1 through the primary mount.
        if primary_mount == primary_vfs_prefix
            && guest_path == vfs_prefix
            && is_normalized_subpath_or_equal(&guest_path, primary_mount)
        {
            continue;
        }
        candidates.insert(guest_path, vfs_prefix);
    }

    // Drop redundant 1:1 child mounts already covered by a 1:1 ancestor mount.
    let mut sorted_keys: Vec<String> = candidates.keys().cloned().collect();
    sorted_keys.sort_by_key(String::len);
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for gp in sorted_keys {
        let Some(pfx) = candidates.get(&gp) else {
            continue;
        };
        let covered_by_ancestor = out.iter().any(|(anc_gp, anc_pfx)| {
            anc_gp == anc_pfx
                && gp == *pfx
                && gp != *anc_gp
                && is_normalized_subpath_or_equal(&gp, anc_gp)
        });
        if !covered_by_ancestor {
            out.insert(gp, pfx.clone());
        }
    }
    out
}

fn estimate_open_overhead(env: &BTreeMap<String, String>, cwd: &str) -> usize {
    let env_bytes: usize = env
        .iter()
        .map(|(k, v)| k.len() + v.len() + 4)
        .sum();
    env_bytes.saturating_add(cwd.len()).saturating_add(64)
}

/// Detect whether `/bin/bash` is installed in the Linux guest and (for named distro images)
/// install the lazy `/usr/local/bin/git` shim in a single boot-time command.
fn finalize_guest_boot(vm: &VmInstance, is_named_distro: bool) -> String {
    let mut script = String::new();
    if is_named_distro {
        script.push_str(
            "if [ -d /usr/local/bin ] && [ ! -x /usr/bin/git ] && [ ! -e /usr/local/bin/git ]; then cat > /usr/local/bin/git && chmod 0755 /usr/local/bin/git; fi\n",
        );
    }
    script.push_str(
        "if [ -x /bin/bash ]; then printf '__NC_SHELL__=/bin/bash\\n'\n\
         elif [ -x /usr/bin/bash ]; then printf '__NC_SHELL__=/usr/bin/bash\\n'\n\
         else printf '__NC_SHELL__=/bin/sh\\n'; fi\n\
         true",
    );
    let mut opts = KwttyExecOptions::simple("/bin/sh", ["-c", script.as_str()]);
    opts.cwd = Some("/".to_string());
    opts.user = Some("root".to_string());
    opts.stdin = is_named_distro.then(|| GIT_SHIM.as_bytes().to_vec());
    opts.timeout_ms = Some(15_000);
    if let Ok(res) = exec_subprocess(vm.vsock(), &opts) {
        let out = res.stdout_lossy();
        for line in out.lines() {
            if let Some(shell) = line.strip_prefix("__NC_SHELL__=") {
                let detected = shell.trim();
                if matches!(detected, "/bin/bash" | "/usr/bin/bash") {
                    return detected.to_string();
                }
            }
        }
    }
    "/bin/sh".to_string()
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
            home_dir: None,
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

        // 2. Verify host command bridge (`kwbox cmd` over vsock port 1020), including PATH override
        //    preserving `/run/kw/bin` and positional `$1`/`$2` forwarding via `ShellWithArgs`.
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
        let mut custom_path_env = BTreeMap::new();
        custom_path_env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        let cmd_out = sandbox
            .exec(
                OsExecRequest {
                    command: OsCommand::ShellWithArgs {
                        script: "my-host-cmd \"$1\" \"$2\"".to_string(),
                        args: vec!["alpha".to_string(), "beta".to_string()],
                    },
                    cwd: Some("/work".to_string()),
                    env: custom_path_env,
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

    #[test]
    fn normalizes_extra_mounts_and_preserves_unkernel_path_entries() {
        assert!(!is_mountable_os_guest_path("/"));
        assert!(!is_mountable_os_guest_path("/etc"));
        assert!(!is_mountable_os_guest_path("/usr"));
        assert!(!is_mountable_os_guest_path("/tmp/sub"));
        assert!(!is_mountable_os_guest_path("/proc/self"));
        assert!(is_mountable_os_guest_path("/root"));
        assert!(is_mountable_os_guest_path("/home/agent"));
        assert!(is_mountable_os_guest_path("/usr/lib/nanocell"));

        let norm = normalize_extra_mounts(
            "/work",
            "/work",
            vec![
                ("/etc".to_string(), "/etc".to_string()),
                ("/work/sub".to_string(), "/work/sub".to_string()),
                ("/home/agent".to_string(), "/home/agent".to_string()),
                (
                    "/home/agent/.agents/skills".to_string(),
                    "/home/agent/.agents/skills".to_string(),
                ),
                ("/usr/lib/nanocell".to_string(), "/usr/lib/nanocell".to_string()),
            ],
        );
        assert!(!norm.contains_key("/etc"));
        assert!(!norm.contains_key("/work/sub"));
        assert_eq!(norm.get("/home/agent").map(String::as_str), Some("/home/agent"));
        assert!(
            !norm.contains_key("/home/agent/.agents/skills"),
            "child 1:1 mount covered by /home/agent must be deduplicated"
        );
        assert_eq!(
            norm.get("/usr/lib/nanocell").map(String::as_str),
            Some("/usr/lib/nanocell")
        );

        assert_eq!(
            ensure_unkernel_path_entries("/usr/bin:/bin"),
            "/usr/bin:/bin:/run/kw/bin:/usr/lib/kw/bin"
        );
        assert_eq!(
            ensure_unkernel_path_entries("/usr/bin:/run/kw/bin:/bin"),
            "/usr/bin:/run/kw/bin:/bin:/usr/lib/kw/bin"
        );
    }
}
