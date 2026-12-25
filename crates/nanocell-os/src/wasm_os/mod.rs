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
pub use crate::wasm_os::fs9p::P9ProfileSnapshot;
pub(crate) mod jit;
pub(crate) mod kernel_wait;
pub(crate) mod kwpatch;
pub(crate) mod kwtty;
pub(crate) mod net;
pub(crate) mod snapshot;
pub(crate) mod sync_util;
pub(crate) mod vm;
pub(crate) mod vsock;

use std::collections::BTreeMap;
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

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
    condvar_wait, condvar_wait_timeout, fill_random_best_effort, lock_or_recover, read_or_recover,
    write_or_recover,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockCancel {
    TimedOut,
    Aborted,
}

struct ExecQueueLock {
    held: Mutex<bool>,
    cv: Condvar,
}

struct ExecQueueGuard<'a> {
    lock: &'a ExecQueueLock,
}

impl Drop for ExecQueueGuard<'_> {
    fn drop(&mut self) {
        let mut held = lock_or_recover(&self.lock.held);
        *held = false;
        self.lock.cv.notify_all();
    }
}

impl ExecQueueLock {
    fn new() -> Self {
        Self {
            held: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn lock_blocking(&self) -> ExecQueueGuard<'_> {
        let mut held = lock_or_recover(&self.held);
        while *held {
            held = condvar_wait(&self.cv, held);
        }
        *held = true;
        ExecQueueGuard { lock: self }
    }

    fn try_lock(&self) -> Option<ExecQueueGuard<'_>> {
        let mut held = self.held.try_lock().ok()?;
        if *held {
            return None;
        }
        *held = true;
        Some(ExecQueueGuard { lock: self })
    }

    fn lock_interruptible(
        &self,
        deadline: Option<Instant>,
        abort_flag: Option<&Arc<AtomicBool>>,
    ) -> Result<ExecQueueGuard<'_>, LockCancel> {
        let mut held = lock_or_recover(&self.held);
        while *held {
            if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                return Err(LockCancel::Aborted);
            }
            let now = Instant::now();
            if let Some(dl) = deadline
                && now >= dl
            {
                return Err(LockCancel::TimedOut);
            }
            let slice = match (deadline, abort_flag) {
                (Some(dl), Some(_)) => Some((dl - now).min(Duration::from_millis(50))),
                (Some(dl), None) => Some(dl - now),
                (None, Some(_)) => Some(Duration::from_millis(50)),
                (None, None) => None,
            };
            held = match slice {
                Some(wait) => condvar_wait_timeout(&self.cv, held, wait).0,
                None => condvar_wait(&self.cv, held),
            };
        }
        if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(LockCancel::Aborted);
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(LockCancel::TimedOut);
        }
        *held = true;
        Ok(ExecQueueGuard { lock: self })
    }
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
    exec_lock: ExecQueueLock,
    live: Arc<Mutex<LiveVmSlot>>,
    mounts_dirty: Arc<AtomicBool>,
    force_drop_caches: Arc<AtomicBool>,
    last_cmd_rev: Arc<AtomicI64>,
    cache_drop_lock: Arc<Mutex<()>>,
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
            exec_lock: ExecQueueLock::new(),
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
            cache_drop_lock: Arc::new(Mutex::new(())),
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
        let Some(_exec_guard) = self.exec_lock.try_lock() else {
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
        let _ = sync_live_vm_mounts(&vm, &self.extra_mounts, &self.live, &self.mounts_dirty)?;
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

    pub fn set_p9_profiling(&self, enabled: bool) {
        if let Some(vm) = lock_or_recover(&self.live).vm.as_ref() {
            vm.p9().set_profiling(enabled);
        }
    }

    pub fn reset_p9_profile(&self) {
        if let Some(vm) = lock_or_recover(&self.live).vm.as_ref() {
            vm.p9().reset_profile();
        }
    }

    pub fn p9_profile_snapshot(&self) -> P9ProfileSnapshot {
        if let Some(vm) = lock_or_recover(&self.live).vm.as_ref() {
            vm.p9().profile_snapshot()
        } else {
            P9ProfileSnapshot::default()
        }
    }

    /// Download, verify, and AOT-compile kernel & distro artifacts without booting the VM.
    pub fn warmup(&self) -> OsResult<()> {
        let engine = shared_engine().map_err(|e| OsError::runtime(e.to_string()))?;
        jit::configure_disk_jit_cache(&self.cache_root, &engine);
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
        let _guard = self.exec_lock.lock_blocking();
        let _ = self.ensure_booted_locked()?;
        Ok(())
    }

    /// Gracefully flush and stop the running Linux micro-VM, releasing RAM, threads, and disk locks.
    pub fn stop(&self) -> OsResult<()> {
        let _guard = self.exec_lock.lock_blocking();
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
        jit::configure_disk_jit_cache(&self.cache_root, &engine);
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
                Some(OsPersistSetting::Bool(true)) => {
                    let disk_path = resolve_os_data_disk_path(
                        &self.distro_effective,
                        self.data_dir.as_deref(),
                    );
                    let disk =
                        open_persistent_data_disk(&disk_path, &artifacts.datadisk_template)
                            .map_err(|e| {
                                OsError::runtime(format!(
                                    "failed to open persistent OS disk {}: {e}",
                                    disk_path.display()
                                ))
                            })?;
                    disks.push(disk);
                    has_persistent_disk = true;
                }
                None => {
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
        let cache_drop_lock = Arc::clone(&self.cache_drop_lock);
        let vm_weak_slot: Arc<Mutex<Option<Weak<VmInstance>>>> = Arc::new(Mutex::new(None));
        let vm_weak_for_hook = Arc::clone(&vm_weak_slot);
        let on_after_host_cmd: crate::wasm_os::cmd_bridge::PostCommandHook = Arc::new(move || {
            let _drop_guard = lock_or_recover(&cache_drop_lock);
            let live_vm = lock_or_recover(&vm_weak_for_hook)
                .as_ref()
                .and_then(Weak::upgrade);
            let mut synced_mounts = false;
            if mounts_dirty_for_hook.swap(false, Ordering::AcqRel) {
                if let Some(ref vm) = live_vm {
                    if let Ok(changed) = sync_live_vm_mounts(
                        vm,
                        &extra_mounts_for_hook,
                        &live_for_hook,
                        &mounts_dirty_for_hook,
                    ) {
                        synced_mounts = changed;
                    }
                } else {
                    mounts_dirty_for_hook.store(true, Ordering::Release);
                }
            }
            let rev = vfs_for_hook.lock().ok().and_then(|mut g| g.get_rev().ok());
            if let Some(rev) = rev {
                let prev = last_cmd_rev.load(Ordering::Acquire);
                if !synced_mounts && prev != -1 && prev != rev {
                    if let Some(ref vm) = live_vm {
                        vm.drop_guest_caches();
                    } else {
                        force_drop.store(true, Ordering::Release);
                    }
                }
                last_cmd_rev.store(rev, Ordering::Release);
            }
        });

        let initial_net_policy = Arc::clone(&*read_or_recover(&self.default_network_policy));
        let can_warm_snapshot =
            !has_persistent_disk && self.cpus == 1 && disks.iter().all(|d| d.read_only());
        let warm_snap_key = if can_warm_snapshot {
            let distro_id = artifacts
                .distro_file_path
                .as_deref()
                .map(|p| build_distro_identity(p, artifacts.distro_sha256.as_deref()));
            Some(snapshot::compute_warm_snapshot_key(
                &artifacts.kernel_sha256,
                &artifacts.cmdline,
                distro_id.as_deref(),
                self.cpus,
                self.memory_mib,
                self.config.network,
                false,
                is_named_distro,
            ))
        } else {
            None
        };

        let cached_snap = warm_snap_key
            .as_deref()
            .and_then(|key| snapshot::load_warm_snapshot(&self.cache_root, key));

        self.mounts_dirty.store(false, Ordering::Release);
        let extras = lock_or_recover(&self.extra_mounts).clone();

        // Fast path: restore a VFS-independent warm-boot snapshot via `kw_resume` (~10–20 ms),
        // then attach this session's 9P2000.L mounts in a single fast `kwtty` round-trip.
        let mut restored_vm_and_shell: Option<(Arc<VmInstance>, String, BTreeMap<String, String>)> =
            None;
        if let Some(snap) = cached_snap {
            let boot_res = VmInstance::boot(VmBootParams {
                artifacts: artifacts.clone(),
                disks: disks.clone(),
                memory_mib: self.memory_mib,
                cpus: self.cpus,
                jit: self.config.jit,
                enable_network_device: self.config.network,
                initial_network_policy: Arc::clone(&initial_net_policy),
                initial_vfs: Arc::clone(&self.default_vfs),
                runtime_handle: self.runtime_handle.clone(),
                on_after_host_cmd: Arc::clone(&on_after_host_cmd),
                skip_ready_probe: true,
                restore_snapshot: Some(Arc::clone(&snap)),
            });
            if let Ok(vm_raw) = boot_res {
                let vm = Arc::new(vm_raw);
                *lock_or_recover(&vm_weak_slot) = Some(Arc::downgrade(&vm));
                match mount_guest_exports_in_one_exec(
                    &vm,
                    &self.mount_path,
                    &self.vfs_base_prefix,
                    &extras,
                ) {
                    Ok(mounted_extras) => {
                        let shell = if snap.shell_path.is_empty() {
                            "/bin/sh".to_string()
                        } else {
                            snap.shell_path.clone()
                        };
                        restored_vm_and_shell = Some((vm, shell, mounted_extras));
                    }
                    Err(_) => {
                        *lock_or_recover(&vm_weak_slot) = None;
                        vm.stop();
                    }
                }
            }
        }

        let (vm, shell_path, mounted_extras) = if let Some(ok) = restored_vm_and_shell {
            ok
        } else {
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
                    skip_ready_probe: true,
                    restore_snapshot: None,
                })
                .map_err(|e| OsError::runtime(format!("Wasm-Linux boot failed: {e}")))?,
            );
            *lock_or_recover(&vm_weak_slot) = Some(Arc::downgrade(&vm));

            if let Some(ref snap_key) = warm_snap_key {
                // Cold miss on a snapshot-eligible config: probe readiness + detect shell BEFORE
                // mounting session 9P exports so the cached base snapshot is 100% VFS-independent.
                let shell_path = match probe_base_guest_in_one_exec(&vm, is_named_distro) {
                    Ok(s) => s,
                    Err(e) => {
                        vm.stop();
                        return Err(e);
                    }
                };
                if let Ok(snap) =
                    vm.take_snapshot(shell_path.clone(), true, Duration::from_secs(5))
                {
                    snapshot::store_warm_snapshot(&self.cache_root, snap_key, Arc::new(snap));
                }
                let mounted_extras = match mount_guest_exports_in_one_exec(
                    &vm,
                    &self.mount_path,
                    &self.vfs_base_prefix,
                    &extras,
                ) {
                    Ok(m) => m,
                    Err(e) => {
                        vm.stop();
                        return Err(e);
                    }
                };
                (vm, shell_path, mounted_extras)
            } else {
                // Batch readiness probe, SMP CPU check, primary + extra 9P mounts, lazy git shim
                // installation, and `/bin/bash` detection into a single guest `kwtty` round-trip.
                let (shell_path, mounted_extras) = match bootstrap_guest_in_one_exec(
                    &vm,
                    self.cpus,
                    &self.mount_path,
                    &self.vfs_base_prefix,
                    &extras,
                    is_named_distro,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        vm.stop();
                        return Err(e);
                    }
                };
                (vm, shell_path, mounted_extras)
            }
        };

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
        let exec_deadline = match req.timeout_ms {
            Some(ms) if ms > 0 => Some(
                started
                    .checked_add(Duration::from_millis(ms))
                    .ok_or_else(|| OsError::invalid_arg("OS command timeout_ms is out of range"))?,
            ),
            _ => None,
        };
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

        let _exec_guard = match self
            .exec_lock
            .lock_interruptible(exec_deadline, req.abort_flag.as_ref())
        {
            Ok(guard) => guard,
            Err(LockCancel::Aborted) => {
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
            Err(LockCancel::TimedOut) => {
                return Ok(OsExecOutput {
                    exit_code: 124,
                    signal: Some(9),
                    stdout_bytes: Vec::new(),
                    stderr_bytes: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: true,
                    aborted: false,
                    duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    network_blocked_count: 0,
                    network_blocked_targets: Vec::new(),
                });
            }
        };
        let vm = self.ensure_booted_locked()?;

        // Apply any mount changes queued before this exec (or during a previous callback).
        let mounts_changed = if self.mounts_dirty.swap(false, Ordering::AcqRel) {
            sync_live_vm_mounts(&vm, &self.extra_mounts, &self.live, &self.mounts_dirty)
                .unwrap_or(false)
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

        // Bind per-exec VFS view, network policy + block tracker, and host command bridge
        // BEFORE dropping guest caches so any restrictive `exec_vfs` flushes Linux's 9P cache.
        let has_exec_vfs_override = exec_vfs
            .as_ref()
            .is_some_and(|v| !Arc::ptr_eq(v, &self.default_vfs));
        let active_vfs = exec_vfs.unwrap_or_else(|| Arc::clone(&self.default_vfs));
        if let Ok(mut g) = active_vfs.lock() {
            g.enter_dir_cache_scope();
        }
        vm.p9().set_active_vfs(Arc::clone(&active_vfs));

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
        vm.cmd_bridge().set_exec_deadline(exec_deadline);

        // RAII guard ensures per-exec VFS, ScopedDirFdCache, NetworkPolicy, and HostCommandHandler always reset.
        struct ScopeReset<'a> {
            vm: &'a VmInstance,
            active_vfs: SharedVfs,
            default_vfs: &'a SharedVfs,
            default_net: &'a RwLock<Arc<NetworkPolicy>>,
            network_enabled: bool,
            had_exec_vfs_override: bool,
            force_drop_caches: &'a AtomicBool,
        }
        impl Drop for ScopeReset<'_> {
            fn drop(&mut self) {
                self.vm.p9().set_active_vfs(Arc::clone(self.default_vfs));
                if let Ok(mut g) = self.active_vfs.lock() {
                    g.exit_dir_cache_scope();
                }
                if self.had_exec_vfs_override {
                    self.force_drop_caches.store(true, Ordering::Release);
                }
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
                self.vm.cmd_bridge().set_exec_deadline(None);
            }
        }
        let _reset = ScopeReset {
            vm: &vm,
            active_vfs,
            default_vfs: &self.default_vfs,
            default_net: &self.default_network_policy,
            network_enabled: self.config.network,
            had_exec_vfs_override: has_exec_vfs_override,
            force_drop_caches: &self.force_drop_caches,
        };

        // Flush guest 9P caches if Core Sandbox / host / previous host command mutated VFS,
        // or whenever entering a per-exec PolicyVfs override.
        let cur_rev = self.current_vfs_rev();
        let force_drop_was_set = self.force_drop_caches.swap(false, Ordering::AcqRel);
        let need_drop = (!mounts_changed
            && (force_drop_was_set
                || lock_or_recover(&self.live).last_observed_vfs_rev != cur_rev))
            || has_exec_vfs_override;
        if need_drop {
            vm.drop_guest_caches();
        }
        if let Some(r) = cur_rev {
            self.last_cmd_rev.store(r, Ordering::Release);
        }

        let sync_timeout_ms = remaining_ms_clamped(exec_deadline, 15_000).unwrap_or(1);
        if let Err(err) = vm.cmd_bridge().sync_commands(
            vm.vsock(),
            active_cli_commands,
            sync_timeout_ms,
            req.abort_flag.as_ref(),
        ) && !active_cli_commands.is_empty()
        {
            if req
                .abort_flag
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Relaxed))
            {
                atomic_guard.finish(true);
                lock_or_recover(&self.live).last_observed_vfs_rev = self.current_vfs_rev();
                let (network_blocked_count, network_blocked_targets) = block_tracker.snapshot();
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
                    network_blocked_count,
                    network_blocked_targets,
                });
            }
            if exec_deadline.is_some_and(|dl| Instant::now() >= dl) {
                atomic_guard.finish(true);
                lock_or_recover(&self.live).last_observed_vfs_rev = self.current_vfs_rev();
                let (network_blocked_count, network_blocked_targets) = block_tracker.snapshot();
                return Ok(OsExecOutput {
                    exit_code: 124,
                    signal: Some(9),
                    stdout_bytes: Vec::new(),
                    stderr_bytes: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: true,
                    aborted: false,
                    duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    network_blocked_count,
                    network_blocked_targets,
                });
            }
            return Err(OsError::runtime(format!(
                "failed to sync host command shims: {err}"
            )));
        }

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

        let stage_or_cancel = |script: &str, ext: &str| -> OsResult<StageScriptOutcome> {
            let Some(stage_timeout_ms) = remaining_ms_clamped(exec_deadline, 15_000) else {
                return Ok(StageScriptOutcome::TimedOut);
            };
            write_guest_temp_script(
                &vm,
                script,
                ext,
                stage_timeout_ms,
                req.abort_flag.as_ref(),
            )
        };

        let mut finish_cancelled = |timed_out: bool, aborted: bool| -> OsExecOutput {
            atomic_guard.finish(true);
            lock_or_recover(&self.live).last_observed_vfs_rev = self.current_vfs_rev();
            let (network_blocked_count, network_blocked_targets) = block_tracker.snapshot();
            OsExecOutput {
                exit_code: if aborted { 130 } else { 124 },
                signal: Some(9),
                stdout_bytes: Vec::new(),
                stderr_bytes: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out,
                aborted,
                duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                network_blocked_count,
                network_blocked_targets,
            }
        };

        let (program, args) = match req.command {
            OsCommand::Shell(script) => {
                let effective = wrap_non_shell_shebang_script(&script).unwrap_or(script);
                if effective.len() > MAX_INLINE_SCRIPT_BYTES
                    || env_and_cwd_bytes.saturating_add(effective.len() + 32)
                        > MAX_INLINE_OPEN_PAYLOAD_BYTES
                {
                    let path = match stage_or_cancel(&effective, "sh")? {
                        StageScriptOutcome::Staged(path) => path,
                        StageScriptOutcome::TimedOut => return Ok(finish_cancelled(true, false)),
                        StageScriptOutcome::Aborted => return Ok(finish_cancelled(false, true)),
                    };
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
                    let path = match stage_or_cancel(&effective, "sh")? {
                        StageScriptOutcome::Staged(path) => path,
                        StageScriptOutcome::TimedOut => return Ok(finish_cancelled(true, false)),
                        StageScriptOutcome::Aborted => return Ok(finish_cancelled(false, true)),
                    };
                    temp_script.path = Some(path.clone());
                    (shell_path, build_staged_dash_c_args(shell_name, path, pos_args))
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
                if let Some(plan) =
                    detect_stageable_argv(&prog, &argv, env_and_cwd_bytes, total_args_bytes)
                {
                    let path = match stage_or_cancel(&argv[plan.script_idx()], plan.ext())? {
                        StageScriptOutcome::Staged(path) => path,
                        StageScriptOutcome::TimedOut => return Ok(finish_cancelled(true, false)),
                        StageScriptOutcome::Aborted => return Ok(finish_cancelled(false, true)),
                    };
                    temp_script.path = Some(path.clone());
                    let staged_args = apply_staged_argv_plan(plan, &prog, argv, path);
                    (prog, staged_args)
                } else {
                    (prog, argv)
                }
            }
        };

        let remaining_exec_timeout_ms = match exec_deadline {
            Some(dl) => match remaining_ms_clamped(Some(dl), u64::MAX) {
                Some(ms) => Some(ms),
                None => {
                    drop(temp_script);
                    return Ok(finish_cancelled(true, false));
                }
            },
            None => None,
        };

        let kw_opts = KwttyExecOptions {
            program,
            args,
            cwd: Some(cwd),
            user: None,
            env: effective_env,
            stdin: (!req.stdin.is_empty()).then_some(req.stdin),
            timeout_ms: remaining_exec_timeout_ms,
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

fn remaining_ms_clamped(deadline: Option<Instant>, cap_ms: u64) -> Option<u64> {
    match deadline {
        Some(dl) => {
            let rem = dl.checked_duration_since(Instant::now())?;
            if rem.is_zero() {
                return None;
            }
            let ms = rem.as_millis().min(u128::from(cap_ms)) as u64;
            Some(ms.max(1))
        }
        None => Some(cap_ms),
    }
}

fn build_staged_dash_c_args(
    arg0: String,
    script_path: String,
    rest_args: impl IntoIterator<Item = String>,
) -> Vec<String> {
    let mut out = vec![
        "-c".to_string(),
        "__nc_s=$1; shift; . \"$__nc_s\"".to_string(),
        arg0,
        script_path,
    ];
    out.extend(rest_args);
    out
}

fn mount_depth_key(guest_path: &str) -> (usize, usize) {
    (
        guest_path.split('/').filter(|s| !s.is_empty()).count(),
        guest_path.len(),
    )
}

fn sync_live_vm_mounts(
    vm: &VmInstance,
    extra_mounts: &Mutex<BTreeMap<String, String>>,
    live: &Mutex<LiveVmSlot>,
    mounts_dirty: &AtomicBool,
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
    to_remove.sort_by_key(|(gp, _)| std::cmp::Reverse(mount_depth_key(gp)));
    for (guest_path, _) in to_remove {
        let _ = vm.p9().unmount_in_guest(vm.vsock(), &guest_path, 5_000);
        updated.remove(&guest_path);
        lock_or_recover(live).mounted_extras.remove(&guest_path);
        changed = true;
    }

    // Mount newly added or remapped paths shallowest-first.
    let mut to_add: Vec<(String, String)> = desired
        .iter()
        .filter(|(gp, pfx)| updated.get(*gp) != Some(*pfx))
        .map(|(gp, pfx)| (gp.clone(), pfx.clone()))
        .collect();
    to_add.sort_by_key(|(gp, _)| mount_depth_key(gp));
    for (guest_path, vfs_prefix) in to_add {
        if let Err(e) = vm
            .p9()
            .mount_in_guest(vm.vsock(), &guest_path, &vfs_prefix, 15_000)
        {
            mounts_dirty.store(true, Ordering::Release);
            if changed {
                vm.drop_guest_caches();
            }
            return Err(OsError::runtime(format!(
                "dynamic 9P mount {guest_path} failed: {e}"
            )));
        }
        updated.insert(guest_path.clone(), vfs_prefix.clone());
        lock_or_recover(live)
            .mounted_extras
            .insert(guest_path, vfs_prefix);
        changed = true;
    }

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

#[derive(Debug, Clone, PartialEq, Eq)]
struct BootstrapMountSpec {
    guest_path: String,
    export_name: String,
    is_primary: bool,
    extra_idx: Option<usize>,
}

fn order_bootstrap_mounts(
    mount_path: &str,
    primary_export: &str,
    prepared_extras: &[(String, String, String)],
) -> Vec<BootstrapMountSpec> {
    let mut all = Vec::with_capacity(1 + prepared_extras.len());
    all.push(BootstrapMountSpec {
        guest_path: mount_path.to_string(),
        export_name: primary_export.to_string(),
        is_primary: true,
        extra_idx: None,
    });
    for (idx, (guest_path, _, exp_name)) in prepared_extras.iter().enumerate() {
        all.push(BootstrapMountSpec {
            guest_path: guest_path.clone(),
            export_name: exp_name.clone(),
            is_primary: false,
            extra_idx: Some(idx),
        });
    }
    all.sort_by(|a, b| {
        mount_depth_key(&a.guest_path)
            .cmp(&mount_depth_key(&b.guest_path))
            .then_with(|| b.is_primary.cmp(&a.is_primary))
            .then_with(|| a.guest_path.cmp(&b.guest_path))
    });
    all
}

fn build_bootstrap_script(cpus: u32, is_named_distro: bool) -> String {
    let mut script = String::with_capacity(512);
    if cpus > 1 {
        script.push_str(
            "printf '__NC_CPUS__=%s\\n' \"$(cat /sys/devices/system/cpu/online 2>/dev/null)\"\n",
        );
    }
    // Mount all 9P exports (primary + extras) in shallowest-first order passed as
    // `(kind, export, guest_path)` triplets, redirecting `</dev/null` so stdin stays
    // untouched for the lazy `git` shim below.
    script.push_str(
        "while [ $# -ge 3 ]; do\n\
           kind=\"$1\"\n\
           exp=\"$2\"\n\
           mp=\"$3\"\n\
           shift 3\n\
           if [ \"$kind\" = \"primary\" ]; then\n\
             /usr/bin/kwbox 9p \"$exp\" \"$mp\" </dev/null || exit 42\n\
           else\n\
             if /usr/bin/kwbox 9p \"$exp\" \"$mp\" </dev/null 2>/dev/null; then\n\
               printf '__NC_EXTRA_OK__=%s\\n' \"$kind\"\n\
             fi\n\
           fi\n\
         done\n",
    );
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
    script
}

/// Execute the post-boot readiness probe, SMP CPU verification, primary + extra 9P2000.L mounts,
/// lazy `/usr/local/bin/git` shim installation (for named distros), and `/bin/bash` detection in
/// a single guest `kwtty` round-trip.
fn bootstrap_guest_in_one_exec(
    vm: &VmInstance,
    cpus: u32,
    mount_path: &str,
    vfs_base_prefix: &str,
    extras: &BTreeMap<String, String>,
    is_named_distro: bool,
) -> OsResult<(String, BTreeMap<String, String>)> {
    if !mount_path.starts_with('/') || mount_path == "/" || mount_path.contains('\0') {
        return Err(OsError::invalid_arg(format!(
            "invalid guest mount path {mount_path:?}"
        )));
    }
    let primary_export = vm
        .p9()
        .prepare_export(vfs_base_prefix)
        .map_err(|e| OsError::runtime(format!("9P export {vfs_base_prefix} failed: {e}")))?;

    let mut prepared_extras: Vec<(String, String, String)> = Vec::new();
    for (guest_path, vfs_prefix) in extras {
        if !guest_path.starts_with('/') || guest_path == "/" || guest_path.contains('\0') {
            continue;
        }
        if let Ok(exp_name) = vm.p9().prepare_export(vfs_prefix) {
            prepared_extras.push((guest_path.clone(), vfs_prefix.clone(), exp_name));
        }
    }

    let cleanup_all = |vm: &VmInstance, primary: &str, extras: &[(String, String, String)]| {
        vm.p9().discard_export(primary);
        for (_, _, exp) in extras {
            vm.p9().discard_export(exp);
        }
    };

    let ordered_mounts = order_bootstrap_mounts(mount_path, &primary_export, &prepared_extras);
    let script = build_bootstrap_script(cpus, is_named_distro);

    let mut args = Vec::with_capacity(3 + ordered_mounts.len() * 3);
    args.push("-c".to_string());
    args.push(script);
    args.push("nc-boot".to_string());
    for mount in &ordered_mounts {
        if mount.is_primary {
            args.push("primary".to_string());
        } else if let Some(idx) = mount.extra_idx {
            args.push(idx.to_string());
        }
        args.push(mount.export_name.clone());
        args.push(mount.guest_path.clone());
    }

    let mut opts = KwttyExecOptions::simple("/bin/sh", args);
    opts.cwd = Some("/".to_string());
    opts.user = Some("root".to_string());
    opts.stdin = is_named_distro.then(|| GIT_SHIM.as_bytes().to_vec());
    opts.timeout_ms = Some(60_000);

    let res = match exec_subprocess(vm.vsock(), &opts) {
        Ok(res) => res,
        Err(err) => {
            cleanup_all(vm, &primary_export, &prepared_extras);
            return Err(OsError::runtime(format!(
                "guest Linux failed to reach kwtty readiness: {err}"
            )));
        }
    };

    let out = res.stdout_lossy();
    let mut detected_shell = "/bin/sh".to_string();
    let mut online_cpus: Option<String> = None;
    let mut extra_ok_indices = std::collections::HashSet::new();

    for line in out.lines() {
        if let Some(shell) = line.strip_prefix("__NC_SHELL__=") {
            let trimmed = shell.trim();
            if matches!(trimmed, "/bin/bash" | "/usr/bin/bash") {
                detected_shell = trimmed.to_string();
            }
        } else if let Some(val) = line.strip_prefix("__NC_CPUS__=") {
            online_cpus = Some(val.trim().to_string());
        } else if let Some(idx_str) = line.strip_prefix("__NC_EXTRA_OK__=")
            && let Ok(idx) = idx_str.trim().parse::<usize>()
        {
            extra_ok_indices.insert(idx);
        }
    }

    if cpus > 1 {
        let expected = format!("0-{}", cpus - 1);
        let got = online_cpus.as_deref().unwrap_or("");
        if got != expected {
            cleanup_all(vm, &primary_export, &prepared_extras);
            return Err(OsError::runtime(format!(
                "requested {cpus} vCPUs, guest reports online CPUs {got:?}"
            )));
        }
    }

    if res.exit_code != Some(0) {
        cleanup_all(vm, &primary_export, &prepared_extras);
        let detail = format!("{} {}", res.stderr_lossy().trim(), out.trim());
        return Err(OsError::runtime(format!(
            "9P mount {mount_path} failed (exit {:?}): {}",
            res.exit_code,
            detail.trim()
        )));
    }

    vm.p9().record_guest_mount(mount_path, &primary_export);
    let mut mounted_extras = BTreeMap::new();
    for (idx, (guest_path, vfs_prefix, exp_name)) in prepared_extras.into_iter().enumerate() {
        if extra_ok_indices.contains(&idx) {
            vm.p9().record_guest_mount(&guest_path, &exp_name);
            mounted_extras.insert(guest_path, vfs_prefix);
        } else {
            vm.p9().discard_export(&exp_name);
        }
    }

    Ok((detected_shell, mounted_extras))
}

/// Probe guest `kwtty` readiness, install lazy `/usr/local/bin/git` shim (for named distros),
/// and detect `/bin/bash` WITHOUT mounting any user 9P VFS exports so a clean, VFS-independent
/// warm-boot snapshot can be captured immediately afterward.
fn probe_base_guest_in_one_exec(vm: &VmInstance, is_named_distro: bool) -> OsResult<String> {
    let mut script = String::with_capacity(256);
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
    opts.timeout_ms = Some(60_000);

    let res = exec_subprocess(vm.vsock(), &opts)
        .map_err(|err| OsError::runtime(format!("guest Linux failed to reach kwtty readiness: {err}")))?;
    if res.exit_code != Some(0) {
        return Err(OsError::runtime(format!(
            "guest base readiness probe failed (exit {:?}): {}",
            res.exit_code,
            res.stderr_lossy().trim()
        )));
    }
    let mut detected_shell = "/bin/sh".to_string();
    for line in res.stdout_lossy().lines() {
        if let Some(shell) = line.strip_prefix("__NC_SHELL__=") {
            let trimmed = shell.trim();
            if matches!(trimmed, "/bin/bash" | "/usr/bin/bash") {
                detected_shell = trimmed.to_string();
            }
        }
    }
    Ok(detected_shell)
}

/// Mount primary + extra 9P2000.L exports in shallowest-first order in a single `kwtty` call
/// (used after warm-boot snapshot restore or after capturing a fresh base snapshot).
fn mount_guest_exports_in_one_exec(
    vm: &VmInstance,
    mount_path: &str,
    vfs_base_prefix: &str,
    extras: &BTreeMap<String, String>,
) -> OsResult<BTreeMap<String, String>> {
    if !mount_path.starts_with('/') || mount_path == "/" || mount_path.contains('\0') {
        return Err(OsError::invalid_arg(format!(
            "invalid guest mount path {mount_path:?}"
        )));
    }
    let primary_export = vm
        .p9()
        .prepare_export(vfs_base_prefix)
        .map_err(|e| OsError::runtime(format!("9P export {vfs_base_prefix} failed: {e}")))?;

    let mut prepared_extras: Vec<(String, String, String)> = Vec::new();
    for (guest_path, vfs_prefix) in extras {
        if !guest_path.starts_with('/') || guest_path == "/" || guest_path.contains('\0') {
            continue;
        }
        if let Ok(exp_name) = vm.p9().prepare_export(vfs_prefix) {
            prepared_extras.push((guest_path.clone(), vfs_prefix.clone(), exp_name));
        }
    }

    let cleanup_all = |vm: &VmInstance, primary: &str, extras: &[(String, String, String)]| {
        vm.p9().discard_export(primary);
        for (_, _, exp) in extras {
            vm.p9().discard_export(exp);
        }
    };

    let ordered_mounts = order_bootstrap_mounts(mount_path, &primary_export, &prepared_extras);
    let script = "while [ $# -ge 3 ]; do\n\
           kind=\"$1\"\n\
           exp=\"$2\"\n\
           mp=\"$3\"\n\
           shift 3\n\
           if [ \"$kind\" = \"primary\" ]; then\n\
             /usr/bin/kwbox 9p \"$exp\" \"$mp\" </dev/null || exit 42\n\
           else\n\
             if /usr/bin/kwbox 9p \"$exp\" \"$mp\" </dev/null 2>/dev/null; then\n\
               printf '__NC_EXTRA_OK__=%s\\n' \"$kind\"\n\
             fi\n\
           fi\n\
         done\n\
         true";

    let mut args = Vec::with_capacity(3 + ordered_mounts.len() * 3);
    args.push("-c".to_string());
    args.push(script.to_string());
    args.push("nc-mount".to_string());
    for mount in &ordered_mounts {
        if mount.is_primary {
            args.push("primary".to_string());
        } else if let Some(idx) = mount.extra_idx {
            args.push(idx.to_string());
        }
        args.push(mount.export_name.clone());
        args.push(mount.guest_path.clone());
    }

    let mut opts = KwttyExecOptions::simple("/bin/sh", args);
    opts.cwd = Some("/".to_string());
    opts.user = Some("root".to_string());
    opts.timeout_ms = Some(30_000);

    let res = match exec_subprocess(vm.vsock(), &opts) {
        Ok(res) => res,
        Err(err) => {
            cleanup_all(vm, &primary_export, &prepared_extras);
            return Err(OsError::runtime(format!(
                "9P mount {mount_path} failed: {err}"
            )));
        }
    };
    let out = res.stdout_lossy();
    let mut extra_ok_indices = std::collections::HashSet::new();
    for line in out.lines() {
        if let Some(idx_str) = line.strip_prefix("__NC_EXTRA_OK__=")
            && let Ok(idx) = idx_str.trim().parse::<usize>()
        {
            extra_ok_indices.insert(idx);
        }
    }
    if res.exit_code != Some(0) {
        cleanup_all(vm, &primary_export, &prepared_extras);
        let detail = format!("{} {}", res.stderr_lossy().trim(), out.trim());
        return Err(OsError::runtime(format!(
            "9P mount {mount_path} failed (exit {:?}): {}",
            res.exit_code,
            detail.trim()
        )));
    }

    vm.p9().record_guest_mount(mount_path, &primary_export);
    let mut mounted_extras = BTreeMap::new();
    for (idx, (guest_path, vfs_prefix, exp_name)) in prepared_extras.into_iter().enumerate() {
        if extra_ok_indices.contains(&idx) {
            vm.p9().record_guest_mount(&guest_path, &exp_name);
            mounted_extras.insert(guest_path, vfs_prefix);
        } else {
            vm.p9().discard_export(&exp_name);
        }
    }
    Ok(mounted_extras)
}

enum StageScriptOutcome {
    Staged(String),
    TimedOut,
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StagedArgvPlan {
    ShellDashC,
    NodeEval { e_idx: usize, is_esm: bool },
    PythonDashC { c_idx: usize },
}

impl StagedArgvPlan {
    fn script_idx(self) -> usize {
        match self {
            Self::ShellDashC => 1,
            Self::NodeEval { e_idx, .. } => e_idx + 1,
            Self::PythonDashC { c_idx } => c_idx + 1,
        }
    }

    fn ext(self) -> &'static str {
        match self {
            Self::ShellDashC => "sh",
            Self::NodeEval { is_esm: true, .. } => "mjs",
            Self::NodeEval { is_esm: false, .. } => "cjs",
            Self::PythonDashC { .. } => "py",
        }
    }
}

fn detect_stageable_argv(
    prog: &str,
    argv: &[String],
    env_and_cwd_bytes: usize,
    total_args_bytes: usize,
) -> Option<StagedArgvPlan> {
    let needs_stage = |script: &str| {
        script.len() > MAX_INLINE_SCRIPT_BYTES
            || env_and_cwd_bytes.saturating_add(total_args_bytes) > MAX_INLINE_OPEN_PAYLOAD_BYTES
    };
    let prog_name = prog.rsplit('/').next().unwrap_or(prog);

    if matches!(
        prog,
        "/bin/sh" | "sh" | "/bin/bash" | "bash" | "/usr/bin/bash"
    ) && argv.len() >= 2
        && argv[0] == "-c"
        && needs_stage(&argv[1])
    {
        return Some(StagedArgvPlan::ShellDashC);
    }

    if prog_name == "node" {
        let mut e_idx = None;
        for (i, a) in argv.iter().enumerate() {
            if a == "--" {
                break;
            }
            if a == "-e" || a == "--eval" {
                if i + 1 < argv.len() {
                    e_idx = Some(i);
                }
                break;
            }
        }
        if let Some(e_idx) = e_idx
            && needs_stage(&argv[e_idx + 1])
        {
            let is_esm = argv[..e_idx].iter().enumerate().any(|(i, a)| {
                a == "--input-type=module"
                    || (a == "--input-type" && argv.get(i + 1).is_some_and(|v| v == "module"))
            });
            return Some(StagedArgvPlan::NodeEval { e_idx, is_esm });
        }
    }

    if matches!(prog_name, "python3" | "python") {
        let mut c_idx = None;
        for (i, a) in argv.iter().enumerate() {
            if a == "-c" {
                if i + 1 < argv.len() {
                    c_idx = Some(i);
                }
                break;
            }
            if !a.starts_with('-') || a == "-" || a == "--" {
                break;
            }
        }
        if let Some(c_idx) = c_idx
            && needs_stage(&argv[c_idx + 1])
        {
            return Some(StagedArgvPlan::PythonDashC { c_idx });
        }
    }

    None
}

fn apply_staged_argv_plan(
    plan: StagedArgvPlan,
    prog: &str,
    mut argv: Vec<String>,
    path: String,
) -> Vec<String> {
    match plan {
        StagedArgvPlan::ShellDashC => {
            let arg0 = argv.get(2).cloned().unwrap_or_else(|| prog.to_string());
            let rest_args = argv.into_iter().skip(3);
            build_staged_dash_c_args(arg0, path, rest_args)
        }
        StagedArgvPlan::NodeEval { e_idx, is_esm } => {
            // Preserve `node [flags] -e <loader> [-- <filename> <args...>]` so `process.argv`
            // stays identical to inline `-e` execution while keeping the OPEN payload tiny.
            argv[e_idx + 1] = if is_esm {
                format!("await import(\"file://{path}\")")
            } else {
                format!("require(\"{path}\")")
            };
            argv
        }
        StagedArgvPlan::PythonDashC { c_idx } => {
            let mut out = Vec::with_capacity(argv.len().saturating_sub(1));
            out.extend(argv.drain(..c_idx));
            out.push(path);
            // Drop `-c` and inline script, keep trailing positional args.
            out.extend(argv.into_iter().skip(2));
            out
        }
    }
}

fn build_distro_identity(path: &std::path::Path, distro_sha256: Option<&str>) -> String {
    let meta = std::fs::metadata(path).ok();
    let len = meta.as_ref().map_or(0, std::fs::Metadata::len);
    let (mtime_sec, mtime_nsec) = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .map_or((0i64, 0u32), |t| match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
            Err(e) => {
                let d = e.duration();
                (-(d.as_secs() as i64), d.subsec_nanos())
            }
        });
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        meta.as_ref().map_or((0u64, 0u64), |m| (m.dev(), m.ino()))
    };
    #[cfg(not(unix))]
    let (dev, ino) = (0u64, 0u64);
    let sha = distro_sha256.unwrap_or("none");
    format!(
        "sha256={sha}|path={}|len={len}|mtime={mtime_sec}:{mtime_nsec}|id={dev}:{ino}",
        path.display()
    )
}

fn write_guest_temp_script(
    vm: &VmInstance,
    script: &str,
    ext: &str,
    timeout_ms: u64,
    abort_flag: Option<&Arc<AtomicBool>>,
) -> OsResult<StageScriptOutcome> {
    let mut rand = [0u8; 6];
    fill_random_best_effort(&mut rand);
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let path = format!("/tmp/.nanocell-script-{}-{hex}.{ext}", std::process::id());
    let mut opts = KwttyExecOptions::simple(
        "/bin/sh",
        ["-c", "umask 077 && cat > \"$1\"", "--", path.as_str()],
    );
    opts.cwd = Some("/".to_string());
    opts.stdin = Some(script.as_bytes().to_vec());
    opts.timeout_ms = Some(timeout_ms);
    opts.abort_flag = abort_flag.cloned();
    let res = exec_subprocess(vm.vsock(), &opts)
        .map_err(|e| OsError::runtime(format!("failed to stage guest script: {e}")))?;
    if res.aborted {
        return Ok(StageScriptOutcome::Aborted);
    }
    if res.timed_out {
        return Ok(StageScriptOutcome::TimedOut);
    }
    if res.exit_code != Some(0) {
        return Err(OsError::runtime(format!(
            "failed to stage guest script (exit {:?}): {}",
            res.exit_code,
            res.stderr_lossy()
        )));
    }
    Ok(StageScriptOutcome::Staged(path))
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
        let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(policy_vfs));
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

        // 4. Exercise forked-task worker/Store reuse pool, zero-alloc wasm_switch_to,
        //    and zero-copy 9P bulk read/write (256 KiB payload + 30 subshell forks).
        let bulk_payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        vfs.lock()
            .unwrap()
            .write_file("/work/bulk.bin", &bulk_payload, WriteFileOptions::default())
            .unwrap();
        let stress_out = sandbox
            .exec(
                OsExecRequest {
                    command: OsCommand::Shell(
                        r#"
                        cp /work/bulk.bin /work/bulk-copy.bin
                        n=0
                        i=0
                        while [ "$i" -lt 30 ]; do
                          v=$(echo "$i")
                          n=$((n + v))
                          i=$((i + 1))
                        done
                        echo "FORK_SUM=$n"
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
                    on_stdout_chunk: None,
                    on_stderr_chunk: None,
                    cli_handler: None,
                    cli_commands: Vec::new(),
                },
                None,
            )
            .unwrap();
        assert_eq!(
            stress_out.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&stress_out.stderr_bytes)
        );
        assert!(
            String::from_utf8_lossy(&stress_out.stdout_bytes).contains("FORK_SUM=435"),
            "stdout={:?}",
            String::from_utf8_lossy(&stress_out.stdout_bytes)
        );
        assert_eq!(
            vfs.lock().unwrap().read_file("/work/bulk-copy.bin").unwrap(),
            bulk_payload
        );

        sandbox.stop().unwrap();
        assert!(!sandbox.is_booted());

        // 5. Reboot from the warm `.cwasm` + bundle-meta + global JIT cache and verify clean restart.
        let reboot_out = sandbox
            .exec(
                OsExecRequest {
                    command: OsCommand::Shell("echo REBOOT_OK && cat /work/linux-out.txt".to_string()),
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
                    on_stdout_chunk: None,
                    on_stderr_chunk: None,
                    cli_handler: None,
                    cli_commands: Vec::new(),
                },
                None,
            )
            .unwrap();
        assert_eq!(reboot_out.exit_code, 0);
        let reboot_stdout = String::from_utf8_lossy(&reboot_out.stdout_bytes);
        assert!(reboot_stdout.contains("REBOOT_OK"));
        assert!(reboot_stdout.contains("from-linux"));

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

    #[test]
    fn bootstrap_mounts_sort_ancestor_before_primary_and_isolate_stdin() {
        let extras = vec![
            (
                "/home/agent/workspace/deep/sub".to_string(),
                "/home/agent/workspace/deep/sub".to_string(),
                "exp_sub".to_string(),
            ),
            (
                "/home/agent".to_string(),
                "/home/agent".to_string(),
                "exp_home".to_string(),
            ),
        ];
        let ordered = order_bootstrap_mounts("/home/agent/workspace", "exp_primary", &extras);
        let paths: Vec<&str> = ordered.iter().map(|m| m.guest_path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/home/agent",
                "/home/agent/workspace",
                "/home/agent/workspace/deep/sub",
            ]
        );
        assert!(!ordered[0].is_primary);
        assert!(ordered[1].is_primary);
        assert!(!ordered[2].is_primary);

        let script = build_bootstrap_script(1, true);
        let kwbox_lines: Vec<&str> = script
            .lines()
            .filter(|line| line.contains("/usr/bin/kwbox 9p"))
            .collect();
        assert_eq!(kwbox_lines.len(), 2);
        for line in kwbox_lines {
            assert!(
                line.contains("</dev/null"),
                "every kwbox 9p call must redirect </dev/null: {line}"
            );
        }
    }

    #[test]
    fn staged_dash_c_args_preserve_dollar_zero_and_positional_args() {
        let args = build_staged_dash_c_args(
            "my-script-name".to_string(),
            "/tmp/.nanocell-script-1.sh".to_string(),
            vec!["arg1".to_string(), "arg2".to_string()],
        );
        assert_eq!(
            args,
            vec![
                "-c",
                "__nc_s=$1; shift; . \"$__nc_s\"",
                "my-script-name",
                "/tmp/.nanocell-script-1.sh",
                "arg1",
                "arg2",
            ]
        );
    }

    #[test]
    fn remaining_ms_clamped_handles_expired_and_clamped_deadlines() {
        assert_eq!(remaining_ms_clamped(None, 15_000), Some(15_000));
        let past = Instant::now().checked_sub(Duration::from_millis(50));
        assert_eq!(remaining_ms_clamped(past, 15_000), None);
        let far = Instant::now() + Duration::from_secs(60);
        assert_eq!(remaining_ms_clamped(Some(far), 15_000), Some(15_000));
    }

    #[test]
    fn exec_queue_lock_supports_try_lock_timeout_and_abort() {
        let lock = Arc::new(ExecQueueLock::new());
        let holder = lock.lock_blocking();
        assert!(lock.try_lock().is_none());

        // Timeout cancels waiting caller promptly.
        let started = Instant::now();
        let res = lock.lock_interruptible(Some(Instant::now() + Duration::from_millis(35)), None);
        assert_eq!(res.err(), Some(LockCancel::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(1));

        // Abort flag cancels waiting caller promptly.
        let abort = Arc::new(AtomicBool::new(false));
        let abort_bg = Arc::clone(&abort);
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            abort_bg.store(true, Ordering::Release);
        });
        let started_abort = Instant::now();
        let res = lock.lock_interruptible(None, Some(&abort));
        trigger.join().unwrap();
        assert_eq!(res.err(), Some(LockCancel::Aborted));
        assert!(started_abort.elapsed() < Duration::from_secs(1));

        drop(holder);
        assert!(lock.try_lock().is_some());
    }

    #[test]
    fn detects_and_stages_large_node_and_python_argv_scripts() {
        let big = "x".repeat(MAX_INLINE_SCRIPT_BYTES + 128);

        // Node ESM -> .mjs with preserved flags and trailing `-- filename args`.
        let node_esm = vec![
            "--input-type=module".to_string(),
            "-e".to_string(),
            big.clone(),
            "--".to_string(),
            "main.ts".to_string(),
            "a1".to_string(),
        ];
        let plan = detect_stageable_argv("node", &node_esm, 128, big.len() + 64).unwrap();
        assert_eq!(plan.ext(), "mjs");
        let staged = apply_staged_argv_plan(
            plan,
            "node",
            node_esm,
            "/tmp/.nanocell-script-1.mjs".to_string(),
        );
        assert_eq!(
            staged,
            vec![
                "--input-type=module",
                "-e",
                "await import(\"file:///tmp/.nanocell-script-1.mjs\")",
                "--",
                "main.ts",
                "a1",
            ]
        );

        // Node CJS -> .cjs
        let node_cjs = vec![
            "-e".to_string(),
            big.clone(),
            "--".to_string(),
            "main.js".to_string(),
        ];
        let plan = detect_stageable_argv("/usr/bin/node", &node_cjs, 128, big.len() + 32).unwrap();
        assert_eq!(plan.ext(), "cjs");
        let staged = apply_staged_argv_plan(
            plan,
            "/usr/bin/node",
            node_cjs,
            "/tmp/.nanocell-script-2.cjs".to_string(),
        );
        assert_eq!(
            staged,
            vec![
                "-e",
                "require(\"/tmp/.nanocell-script-2.cjs\")",
                "--",
                "main.js",
            ]
        );

        // Python3 -c -> .py preserving leading flags and trailing args.
        let py = vec![
            "-u".to_string(),
            "-c".to_string(),
            big.clone(),
            "arg1".to_string(),
            "arg2".to_string(),
        ];
        let plan = detect_stageable_argv("python3", &py, 128, big.len() + 32).unwrap();
        assert_eq!(plan.ext(), "py");
        let staged = apply_staged_argv_plan(
            plan,
            "python3",
            py,
            "/tmp/.nanocell-script-3.py".to_string(),
        );
        assert_eq!(
            staged,
            vec!["-u", "/tmp/.nanocell-script-3.py", "arg1", "arg2"]
        );

        // Small inline scripts are not staged.
        let small = vec!["-c".to_string(), "print(1)".to_string()];
        assert!(detect_stageable_argv("python3", &small, 128, 32).is_none());
    }

    #[test]
    fn distro_identity_includes_sha256_and_detects_same_length_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("distro.erofs");
        std::fs::write(&img, b"image-v1").unwrap();

        let id_sha1 = build_distro_identity(&img, Some("aaa111"));
        let id_sha2 = build_distro_identity(&img, Some("bbb222"));
        assert!(id_sha1.contains("sha256=aaa111"));
        assert_ne!(id_sha1, id_sha2);

        // Even without SHA-256 (fallback), atomically replacing a file with identical length
        // within the same second yields a distinct identity via inode/nanosecond mtime.
        let id_before = build_distro_identity(&img, None);
        let tmp = dir.path().join("distro.erofs.next");
        std::fs::write(&tmp, b"image-v2").unwrap();
        std::fs::rename(&tmp, &img).unwrap();
        let id_after = build_distro_identity(&img, None);
        assert_ne!(id_before, id_after);
    }
}
