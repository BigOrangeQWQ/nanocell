//! Pure-Rust **Wasm-Linux (`wasm-os` / `unkernel`)** OS Sandbox backend running on
//! Nanocell's single Wasmtime 52 runtime with Cranelift guest JIT enabled by default.
//!
//! - **Lazy boot**: constructing [`WasmOsSandbox`] allocates no VM RAM or threads; Linux
//!   boots on the first [`WasmOsSandbox::exec`] or explicit [`WasmOsSandbox::boot`].
//! - **Direct 9P2000.L VFS mount**: exposes Nanocell's [`SharedVfs`] / [`nanocell_vfs::PolicyVfs`]
//!   directly into the Linux guest with zero host file copying and live per-exec policy overrides.
//! - **Policy-enforced SLiRP NAT**: routes guest IPv4 traffic through Nanocell's [`NetworkPolicy`]
//!   with per-exec override support and blocked-target tracking.
//! - **Host command bridge**: registers eligible host commands over `kwbox cmd` (vsock port 1020).

#[allow(dead_code)]
pub(crate) mod accel;
#[allow(dead_code)]
pub(crate) mod aot_pack;
pub use crate::wasm_os::aot_pack::RegistryStatsSnapshot as AotPackStatsSnapshot;
pub(crate) mod artifacts;
pub(crate) mod asid_cache;
pub(crate) mod cmd_bridge;
#[allow(dead_code)]
pub(crate) mod dax_ro;
pub(crate) mod disk;
pub(crate) mod fs9p;
pub use crate::wasm_os::fs9p::P9ProfileSnapshot;
#[allow(dead_code)]
pub(crate) mod git_fastpath;
pub(crate) mod hw_mmu;
#[allow(dead_code)]
pub(crate) mod io_ring;
pub(crate) mod jit;
pub(crate) mod kernel_wait;
pub(crate) mod kwpatch;
pub(crate) mod kwtty;
#[allow(dead_code)]
pub(crate) mod lazy_erofs;
#[allow(dead_code)]
pub(crate) mod mem_pressure;
pub(crate) mod net;
#[allow(dead_code)]
pub(crate) mod ram_disk;
pub(crate) mod snapshot;
#[allow(dead_code)]
pub(crate) mod stack_switch;
pub use crate::wasm_os::stack_switch::StackSwitchMode;
#[allow(dead_code)]
pub(crate) mod super_jit;
pub use crate::wasm_os::super_jit::SuperJitStats;
pub(crate) mod swap_disk;
pub use crate::wasm_os::swap_disk::SwapDiskStatsSnapshot;
pub(crate) mod sync_util;
#[allow(dead_code)]
pub(crate) mod task_sched;
#[allow(dead_code)]
pub(crate) mod vcpu_pool;
pub(crate) mod vm;
#[allow(dead_code)]
pub(crate) mod vm_pool;
pub use crate::wasm_os::vm_pool::{
    CheckoutOrigin, ENV_VM_POOL, VmPoolConfig, VmPoolMetricsSnapshot, vm_pool_enabled_from_env,
};
#[allow(unused_imports)]
pub(crate) use crate::wasm_os::vm_pool::global_vm_pool;
pub(crate) mod vsock;

use std::collections::BTreeMap;
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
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
use crate::wasm_os::disk::{
    BlockDevice, MemCowDisk, ReadOnlyFileDisk, open_dax_readonly_disk, open_persistent_data_disk,
};
use crate::wasm_os::kwtty::{KwttyExecOptions, exec_subprocess};
use crate::wasm_os::mem_pressure::{
    MemoryPressureCoordinator, STAGE_HOST_CACHES, global_memory_coordinator,
};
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

/// Environment variable controlling fast ext4 overlay mount options (`commit=60,barrier=0,noatime`)
/// when backed by `SqliteCowDisk` WAL (`1`/default = enabled; `0`/`false`/`off`/`no` = disabled).
pub const ENV_FAST_EXT4_MOUNT: &str = "NANOCELL_OS_FAST_EXT4_MOUNT";

/// Returns `true` unless the user explicitly opted out via `NANOCELL_OS_FAST_EXT4_MOUNT=0|false|off|no`.
pub fn fast_ext4_mount_enabled_from_env() -> bool {
    let Ok(raw) = std::env::var(ENV_FAST_EXT4_MOUNT) else {
        return true;
    };
    !matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    )
}

/// Build fast ext4 mount options for overlay data disks without altering the persistent ext4
/// on-disk format:
/// - `ephemeral == true`: `"noatime,noload,barrier=0,commit=60"` (for fresh ephemeral mounts).
/// - `ephemeral == false`: `"remount,noatime,commit=60,barrier=0"` (runtime remount of `/data`
///   when durability and crash atomicity are already guaranteed by `SqliteCowDisk` WAL).
pub fn build_fast_ext4_mount_options(ephemeral: bool) -> &'static str {
    if ephemeral {
        "noatime,noload,barrier=0,commit=60"
    } else {
        "remount,noatime,commit=60,barrier=0"
    }
}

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
    swap_disk: Option<Arc<swap_disk::HostSwapDisk>>,
    has_persistent_disk: bool,
    shell_path: String,
    last_observed_vfs_rev: Option<i64>,
    mounted_extras: BTreeMap<String, String>,
    /// `true` when the live VM was checked out from a VFS-independent [`vm_pool::VmForkPool`]
    /// and its session 9P exports should be mounted lazily on the first `exec()`.
    primary_mount_pending: bool,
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
    aot_registry: RwLock<Option<Arc<aot_pack::BuildIdAotRegistry>>>,
    dax_ro_shared_map: RwLock<Arc<dax_ro::DaxRoSharedMap>>,
    vm_pool: RwLock<Option<Arc<vm_pool::VmForkPool>>>,
    use_global_vm_pool: AtomicBool,
    last_checkout_latency_us: AtomicU64,
    cache_root: PathBuf,
    swap_cache_dir: PathBuf,
    data_dir: Option<PathBuf>,
    runtime_handle: tokio::runtime::Handle,
    distro_effective: String,
    memory_mib: u32,
    swap_mib: u32,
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

        let swap_mib = params.config.effective_swap_mib()?;

        let cache_root = resolve_os_image_cache_dir(
            params.config.distro_cache_dir.as_deref(),
            params.cache_dir.as_deref(),
        );
        let swap_cache_dir = params.config.effective_swap_cache_dir(&cache_root);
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
            aot_registry: RwLock::new(None),
            dax_ro_shared_map: RwLock::new(dax_ro::global_dax_ro_shared_map()),
            vm_pool: RwLock::new(None),
            use_global_vm_pool: AtomicBool::new(vm_pool_enabled_from_env()),
            last_checkout_latency_us: AtomicU64::new(u64::MAX),
            cache_root,
            swap_cache_dir,
            data_dir: params.data_dir,
            runtime_handle: params.runtime_handle,
            distro_effective,
            memory_mib,
            swap_mib,
            cpus,
            exec_lock: ExecQueueLock::new(),
            live: Arc::new(Mutex::new(LiveVmSlot {
                vm: None,
                swap_disk: None,
                has_persistent_disk: false,
                shell_path: "/bin/sh".to_string(),
                last_observed_vfs_rev: None,
                mounted_extras: BTreeMap::new(),
                primary_mount_pending: false,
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

    /// Attach an opt-in pre-warmed [`vm_pool::VmForkPool`] so [`Self::boot`] / [`Self::exec`]
    /// checks out a standby CoW VM in `< 0.5 ms` and attaches this sandbox's live 9P VFS,
    /// [`NetworkPolicy`], and `cmd_bridge` hook.
    #[allow(dead_code)]
    pub(crate) fn with_vm_pool(self, pool: Arc<vm_pool::VmForkPool>) -> Self {
        *write_or_recover(&self.vm_pool) = Some(pool);
        self
    }

    /// Attach or detach an opt-in [`vm_pool::VmForkPool`] on an existing sandbox.
    #[allow(dead_code)]
    pub(crate) fn set_vm_pool(&self, pool: Option<Arc<vm_pool::VmForkPool>>) {
        *write_or_recover(&self.vm_pool) = pool;
    }

    /// Return point-in-time [`VmPoolMetricsSnapshot`] telemetry when a [`vm_pool::VmForkPool`]
    /// is attached (via [`Self::with_vm_pool`] or `NANOCELL_OS_VM_POOL=1`).
    pub fn vm_pool_metrics(&self) -> Option<VmPoolMetricsSnapshot> {
        read_or_recover(&self.vm_pool).as_ref().map(|p| p.metrics())
    }

    /// Return the checkout latency in microseconds of the most recent standby VM checkout for
    /// this sandbox, or `None` when the VM was booted directly without a pool.
    pub fn last_vm_checkout_us(&self) -> Option<u64> {
        let us = self.last_checkout_latency_us.load(Ordering::Acquire);
        (us != u64::MAX).then_some(us)
    }

    /// Build (and begin warming) a live [`vm_pool::VmForkPool`] matching this sandbox's
    /// configuration, capturing a VFS-independent warm-boot snapshot if not already cached.
    #[allow(dead_code)]
    pub(crate) fn create_vm_pool(
        &self,
        pool_config: VmPoolConfig,
    ) -> OsResult<Arc<vm_pool::VmForkPool>> {
        if self.cpus != 1 {
            return Err(OsError::invalid_arg(
                "VmForkPool standby snapshots currently require cpus == 1",
            ));
        }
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

        let is_named_distro = artifacts.distro_name.is_some();
        let distro_id = artifacts
            .distro_file_path
            .as_deref()
            .map(|p| build_distro_identity(p, artifacts.distro_sha256.as_deref()));
        let template_key = snapshot::compute_warm_snapshot_key(
            &artifacts.kernel_sha256,
            &artifacts.cmdline,
            distro_id.as_deref(),
            self.cpus,
            self.memory_mib,
            self.config.network,
            false,
            is_named_distro,
        );

        let snap = if let Some(cached) = snapshot::load_warm_snapshot(&self.cache_root, &template_key)
        {
            cached
        } else {
            let mut disks: Vec<Arc<dyn BlockDevice>> = Vec::new();
            if let Some(ref distro_path) = artifacts.distro_file_path {
                let ro: Arc<dyn BlockDevice> = match open_dax_readonly_disk(distro_path, None) {
                    Ok(dax_disk) => dax_disk,
                    Err(_) => {
                        let file = File::open(distro_path)
                            .map_err(|e| OsError::runtime(format!("open distro disk: {e}")))?;
                        Arc::new(
                            ReadOnlyFileDisk::from_file(Arc::new(file))
                                .map_err(|e| OsError::runtime(format!("open distro disk: {e}")))?,
                        )
                    }
                };
                disks.push(ro);
            }
            let placeholder_vfs =
                nanocell_engine::new_shared_vfs(Box::new(nanocell_vfs::MemoryVfs::new()));
            let seed_vm = VmInstance::boot(VmBootParams {
                artifacts: artifacts.clone(),
                disks,
                memory_mib: self.memory_mib,
                cpus: self.cpus,
                jit: self.config.jit,
                enable_network_device: self.config.network,
                initial_network_policy: Arc::new(NetworkPolicy {
                    allow_network: false,
                    ..NetworkPolicy::default()
                }),
                initial_vfs: placeholder_vfs,
                runtime_handle: self.runtime_handle.clone(),
                on_after_host_cmd: Arc::new(|| {}),
                skip_ready_probe: true,
                restore_snapshot: None,
                cow_backing: None,
                vcpu_pool: None,
            })
            .map_err(|e| OsError::runtime(format!("seed VM boot for pool failed: {e}")))?;

            let shell_path = match probe_base_guest_in_one_exec(&seed_vm, is_named_distro) {
                Ok(s) => s,
                Err(e) => {
                    seed_vm.stop();
                    return Err(e);
                }
            };
            let captured = match seed_vm.take_snapshot(shell_path, true, Duration::from_secs(5)) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    seed_vm.stop();
                    return Err(OsError::runtime(format!(
                        "seed VM snapshot capture for pool failed: {e}"
                    )));
                }
            };
            seed_vm.stop();
            snapshot::store_warm_snapshot(&self.cache_root, &template_key, Arc::clone(&captured));
            captured
        };

        let template = Arc::new(
            vm_pool::SharedVmTemplate::new(vm_pool::SharedVmTemplateParams {
                template_key,
                engine,
                artifacts,
                snapshot: snap,
                cache_root: &self.cache_root,
                extra_ro_disks: Vec::new(),
                memory_mib: self.memory_mib,
                cpus: self.cpus,
                jit: self.config.jit,
                enable_network: self.config.network,
            })
            .map_err(|e| OsError::runtime(format!("build SharedVmTemplate failed: {e}")))?,
        );

        Ok(Arc::new(vm_pool::VmForkPool::new_live(
            template,
            pool_config,
            self.runtime_handle.clone(),
        )))
    }

    /// Update the session's default [`NetworkPolicy`], immediately applying it to a live VM's
    /// SLiRP stack when booted.
    pub fn set_default_network_policy(&self, policy: Arc<NetworkPolicy>) {
        *write_or_recover(&self.default_network_policy) = Arc::clone(&policy);
        let vm = lock_or_recover(&self.live).vm.clone();
        if let Some(vm) = vm
            && vm.is_alive()
        {
            let effective = if self.config.network {
                policy
            } else {
                Arc::new(NetworkPolicy {
                    allow_network: false,
                    ..NetworkPolicy::default()
                })
            };
            if let Some(net) = vm.net() {
                net.set_policy(effective, None);
            }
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
        let (vm_opt, primary_pending) = {
            let slot = lock_or_recover(&self.live);
            (
                slot.vm.as_ref().filter(|v| v.is_alive()).cloned(),
                slot.primary_mount_pending,
            )
        };
        let Some(vm) = vm_opt else {
            self.mounts_dirty.store(false, Ordering::Release);
            return Ok(());
        };
        // Standby checkout defers primary + extra 9P mounting until first `exec()`.
        if primary_pending {
            return Ok(());
        }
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

    /// Return live host-backed sparse swap telemetry for the booted VM, or `None` if not booted
    /// or running from a swap-less standby pool checkout.
    pub fn swap_stats(&self) -> Option<SwapDiskStatsSnapshot> {
        lock_or_recover(&self.live)
            .swap_disk
            .as_ref()
            .map(|d| d.stats_snapshot())
    }

    /// Snapshot live telemetry for `KWACCEL_CAP_IO_RING | KWACCEL_CAP_ELF_BUILDID |
    /// KWACCEL_CAP_DAX_RO` host extensions on the booted micro-VM, if running.
    #[allow(dead_code)]
    pub(crate) fn host_ext_stats(&self) -> Option<vm::HostExtStatsSnapshot> {
        lock_or_recover(&self.live)
            .vm
            .as_ref()
            .map(|vm| vm.host_ext_stats())
    }

    /// Returns `true` when this sandbox configuration and attached block device set satisfy the
    /// layered distro CoW snapshot safety contract (`cpus == 1`, no persistent mutable disk, and
    /// every attached disk is strictly read-only so `mutable_data_disk_excluded = true` holds).
    #[allow(dead_code)]
    pub(crate) fn layered_distro_snapshot_eligible(
        &self,
        has_persistent_disk: bool,
        disks: &[Arc<dyn BlockDevice>],
    ) -> bool {
        !has_persistent_disk && self.cpus == 1 && disks.iter().all(|d| d.read_only())
    }

    fn build_layered_distro_snapshot_key(
        &self,
        artifacts: &artifacts::ResolvedArtifacts,
    ) -> Option<snapshot::DistroSnapshotKey> {
        if self.cpus != 1 {
            return None;
        }
        let distro_path = artifacts.distro_file_path.as_deref()?;
        let erofs_digest = snapshot::DistroSnapshotKey::erofs_digest_or_fingerprint(
            distro_path,
            artifacts.distro_sha256.as_deref(),
        )
        .ok()?;
        let distro_name = format!(
            "{}-swap{}",
            artifacts
                .distro_name
                .as_deref()
                .unwrap_or(&self.distro_effective),
            self.swap_mib
        );
        let hw_mmu_enabled = self.config.jit && hw_mmu::hw_mmu_enabled_by_env();
        Some(snapshot::DistroSnapshotKey::new(
            &artifacts.kernel_sha256,
            erofs_digest,
            &distro_name,
            self.memory_mib,
            self.cpus,
            hw_mmu_enabled,
        ))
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

    /// Attach an explicit [`aot_pack::BuildIdAotRegistry`] to this sandbox so live `execve`
    /// notifications (`KWACCEL_OP_ELF_MAP_NOTIFY`) resolve matching `(build_id, load_bias)`
    /// Whole-ELF AOT packs directly from it.
    pub fn with_aot_registry(self, registry: Arc<aot_pack::BuildIdAotRegistry>) -> Self {
        self.set_aot_registry(Some(registry));
        self
    }

    /// Attach an explicit shared [`dax_ro::DaxRoSharedMap`] to this sandbox so sibling VMs share
    /// a single host physical read-only `mmap` copy for `.so` / binary / EROFS images.
    pub fn with_dax_ro_shared_map(self, shared_map: Arc<dax_ro::DaxRoSharedMap>) -> Self {
        self.set_dax_ro_shared_map(shared_map);
        self
    }

    /// Replace the shared [`dax_ro::DaxRoSharedMap`] on this sandbox (propagates immediately to
    /// a live booted VM if present).
    pub fn set_dax_ro_shared_map(&self, shared_map: Arc<dax_ro::DaxRoSharedMap>) {
        *write_or_recover(&self.dax_ro_shared_map) = Arc::clone(&shared_map);
        if let Some(vm) = lock_or_recover(&self.live).vm.as_ref() {
            vm.set_dax_ro_shared_map(shared_map);
        }
    }

    /// Return the active cross-VM [`dax_ro::DaxRoSharedMap`] shared by this sandbox.
    pub fn dax_ro_shared_map(&self) -> Arc<dax_ro::DaxRoSharedMap> {
        Arc::clone(&read_or_recover(&self.dax_ro_shared_map))
    }

    /// Return the active Wasm 3.0 stack-switching mode for this sandbox's live VM, or the host
    /// default fallback mode before boot.
    pub fn stack_switch_mode(&self) -> StackSwitchMode {
        lock_or_recover(&self.live)
            .vm
            .as_ref()
            .map_or(StackSwitchMode::HostTaskFiberFallback, |vm| {
                vm.stack_switch_mode()
            })
    }

    /// Returns `true` when this sandbox's live VM is executing inside the single-`Store` +
    /// single-`Instance` + single-`__indirect_function_table` Wasm 3.0 continuation trampoline.
    pub fn single_store_cont_active(&self) -> bool {
        lock_or_recover(&self.live)
            .vm
            .as_ref()
            .is_some_and(|vm| vm.single_store_cont_active())
    }

    /// Attach or detach an explicit [`aot_pack::BuildIdAotRegistry`] on an existing sandbox
    /// (propagates immediately to a live booted VM if present and registers a weak Stage 2
    /// memory-pressure shedder so unused `.cwasm` packs `munmap` cleanly at `Soft` pressure).
    pub fn set_aot_registry(&self, registry: Option<Arc<aot_pack::BuildIdAotRegistry>>) {
        if let Some(ref reg) = registry {
            let fallback = shared_engine().ok();
            let _ = reg.index_dir_zero_epoch(fallback.as_ref());
            let weak_reg = Arc::downgrade(reg);
            let _ = global_memory_coordinator().register_shedder_fn(
                STAGE_HOST_CACHES,
                "sandbox_aot_pack_registry",
                move |target_bytes| {
                    let Some(r) = weak_reg.upgrade() else {
                        return 0;
                    };
                    let cur = r.loaded_bytes();
                    let budget = cur.saturating_sub(target_bytes as u64);
                    let rep = r.evict_unused_packs(budget);
                    usize::try_from(rep.reclaimed_bytes).unwrap_or(usize::MAX)
                },
            );
        }
        *write_or_recover(&self.aot_registry) = registry.clone();
        if let Some(vm) = lock_or_recover(&self.live).vm.as_ref() {
            vm.set_aot_registry(registry);
        }
    }

    /// Trigger an idle/post-command guest RSS reclamation pass (via `WASM_IRQ_DROP_CACHES` ->
    /// Linux 7.4 `page_reporting` -> `wasm_mem_discard`), returning host bytes advised for
    /// reclamation. Waits up to 450 ms (exiting early as soon as the guest finishes reporting
    /// freed 16 KiB page runs) to cover Linux's 200 ms `page_reporting` workqueue delay.
    pub fn reclaim_idle_rss(&self) -> usize {
        self.reclaim_idle_rss_with_budget(Duration::from_millis(450))
    }

    /// Trigger an idle/post-command guest RSS reclamation pass with a custom wait budget.
    pub fn reclaim_idle_rss_with_budget(&self, wait_budget: Duration) -> usize {
        let vm_opt = lock_or_recover(&self.live)
            .vm
            .as_ref()
            .filter(|v| v.is_alive())
            .cloned();
        let Some(vm) = vm_opt else {
            return 0;
        };
        vm.reclaim_idle_rss(wait_budget)
    }

    /// Return `(discard_ops, reclaimed_guest_bytes)` cumulative RSS reclamation telemetry for the
    /// booted VM, or `(0, 0)` if not booted.
    pub fn rss_reclaim_stats(&self) -> (u64, u64) {
        lock_or_recover(&self.live)
            .vm
            .as_ref()
            .map_or((0, 0), |vm| vm.rss_reclaim_stats())
    }

    /// Return the configured or discovered distro ELF AOT pack registry (`with_aot_registry`,
    /// `NANOCELL_OS_AOT_DIR`, `NANOCELL_AOT_PACK_DIR`, or `<cache_root>/aot-packs/`).
    ///
    /// Sibling sandboxes pointing at the same pack directory automatically share ONE
    /// deduplicated `Arc<BuildIdAotRegistry>` via [`aot_pack::BuildIdAotRegistry::shared_for_dir`].
    pub(crate) fn aot_pack_registry(&self) -> Option<Arc<aot_pack::BuildIdAotRegistry>> {
        if let Some(reg) = read_or_recover(&self.aot_registry).as_ref() {
            return Some(Arc::clone(reg));
        }
        let engine = shared_engine().ok()?;
        let discovered = if let Some(dir) = aot_pack::discover_aot_dir_from_env(&self.cache_root)
            && dir.is_dir()
        {
            let reg = aot_pack::BuildIdAotRegistry::shared_for_dir(&dir);
            let _ = reg.index_dir_zero_epoch(Some(&engine));
            Some(reg)
        } else {
            jit::configure_aot_pack_registry(&self.cache_root, &engine)
        };
        if let Some(ref reg) = discovered {
            *write_or_recover(&self.aot_registry) = Some(Arc::clone(reg));
        }
        discovered
    }

    /// Return runtime statistics for the optional pre-built ELF AOT pack registry, or `None`
    /// when no AOT pack directory is configured/present.
    pub fn aot_pack_stats(&self) -> Option<AotPackStatsSnapshot> {
        self.aot_pack_registry().map(|reg| reg.stats())
    }

    /// Return a lightweight snapshot of Super-JIT coalescing telemetry (including
    /// `fn_groups_detected`, `fragments_reassembled`, `functions_stitched`,
    /// `coalesce_epochs`, and `aot_seeded_modules`) when a Super-JIT builder is active.
    pub fn super_jit_stats(&self) -> Option<SuperJitStats> {
        let engine = shared_engine().ok()?;
        jit::super_jit_stats(&engine)
    }

    /// Register this sandbox's discovered [`aot_pack::BuildIdAotRegistry`] (when present) as a
    /// Stage 2 (`STAGE_HOST_CACHES`) [`mem_pressure::MemoryShedder`] on `coordinator` so
    /// 256/512 MiB containers automatically evict cold unused AOT packs under Stage 2/3 pressure.
    #[allow(dead_code)]
    pub(crate) fn register_aot_memory_shedder(
        &self,
        coordinator: &mem_pressure::MemoryPressureCoordinator,
    ) -> Option<mem_pressure::ShedderId> {
        let reg = self.aot_pack_registry()?;
        Some(jit::register_aot_pack_shedder(&reg, coordinator))
    }

    /// Optional lookup hook resolving `(build_id, pc_offset)` against pre-built distro ELF AOT
    /// packs when present (prefers the zero-epoch Whole-ELF AOT engine with `shared_engine()`
    /// fallback for legacy precompiled packs).
    #[allow(dead_code)]
    pub(crate) fn lookup_aot_export(
        &self,
        build_id: &str,
        pc_offset: u64,
    ) -> Option<aot_pack::ResolvedAotExport> {
        let reg = self.aot_pack_registry()?;
        let fallback = shared_engine().ok();
        let pack = reg
            .load_pack_zero_epoch(fallback.as_ref(), build_id)
            .ok()
            .flatten()?;
        let entry = pack.lookup_pc_offset(pc_offset)?.clone();
        Some(aot_pack::ResolvedAotExport { pack, entry })
    }

    /// Download, verify, and AOT-compile kernel & distro artifacts without booting the VM.
    pub fn warmup(&self) -> OsResult<()> {
        let engine = shared_engine().map_err(|e| OsError::runtime(e.to_string()))?;
        jit::configure_disk_jit_cache(&self.cache_root, &engine);
        let _ = self.aot_pack_registry();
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
        let (vm_opt, swap_opt, has_disk) = {
            let mut slot = lock_or_recover(&self.live);
            let vm = slot.vm.take();
            let swap = slot.swap_disk.take();
            let had = slot.has_persistent_disk;
            slot.has_persistent_disk = false;
            slot.last_observed_vfs_rev = None;
            slot.mounted_extras.clear();
            slot.primary_mount_pending = false;
            (vm, swap, had)
        };
        if let Some(vm) = vm_opt {
            if has_disk && vm.is_alive() {
                vm.sync_guest_filesystems();
            }
            vm.stop();
        }
        if let Some(swap) = swap_opt {
            swap.close();
        }
        Ok(())
    }

    fn current_vfs_rev(&self) -> Option<i64> {
        self.default_vfs.lock().ok().and_then(|mut g| g.get_rev().ok())
    }

    fn build_post_command_hook(
        &self,
    ) -> (
        Arc<Mutex<Option<Weak<VmInstance>>>>,
        crate::wasm_os::cmd_bridge::PostCommandHook,
    ) {
        let vfs_for_hook = Arc::clone(&self.default_vfs);
        let force_drop = Arc::clone(&self.force_drop_caches);
        let mounts_dirty_for_hook = Arc::clone(&self.mounts_dirty);
        let extra_mounts_for_hook = Arc::clone(&self.extra_mounts);
        let live_for_hook = Arc::clone(&self.live);
        let last_cmd_rev = Arc::clone(&self.last_cmd_rev);
        let cache_drop_lock = Arc::clone(&self.cache_drop_lock);
        let vm_weak_slot: Arc<Mutex<Option<Weak<VmInstance>>>> = Arc::new(Mutex::new(None));
        let vm_weak_for_hook = Arc::clone(&vm_weak_slot);
        let hook: crate::wasm_os::cmd_bridge::PostCommandHook = Arc::new(move || {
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
        (vm_weak_slot, hook)
    }

    fn attach_checked_out_vm(
        &self,
        checked_out: vm_pool::CheckedOutVm<VmInstance>,
    ) -> Arc<VmInstance> {
        self.last_checkout_latency_us
            .store(checked_out.checkout_latency_us, Ordering::Release);
        let vm = Arc::new(checked_out.vm);
        let (vm_weak_slot, on_after_host_cmd) = self.build_post_command_hook();

        // Bind live session 9P VFS, NetworkPolicy, cmd_bridge hook, and optional WASI offload
        // strictly in-memory (< 10 us, zero guest round-trips).
        vm.p9().set_active_vfs(Arc::clone(&self.default_vfs));

        let initial_net_policy = Arc::clone(&*read_or_recover(&self.default_network_policy));
        let effective_net_policy = if self.config.network {
            Arc::clone(&initial_net_policy)
        } else {
            Arc::new(NetworkPolicy {
                allow_network: false,
                ..NetworkPolicy::default()
            })
        };
        if let Some(net) = vm.net() {
            net.set_policy(Arc::clone(&effective_net_policy), None);
        }

        vm.set_post_command_hook(on_after_host_cmd);
        vm.set_dax_ro_shared_map(self.dax_ro_shared_map());
        if let Some(reg) = self.aot_pack_registry() {
            vm.set_aot_registry(Some(reg));
        }
        *lock_or_recover(&vm_weak_slot) = Some(Arc::downgrade(&vm));

        let shell_path = {
            let s = &checked_out.template.snapshot().shell_path;
            if s.is_empty() {
                "/bin/sh".to_string()
            } else {
                s.clone()
            }
        };

        let rev = self.current_vfs_rev();
        if let Some(r) = rev {
            self.last_cmd_rev.store(r, Ordering::Release);
        }
        self.mounts_dirty.store(false, Ordering::Release);

        let mut slot = lock_or_recover(&self.live);
        slot.vm = Some(Arc::clone(&vm));
        slot.swap_disk = None;
        slot.has_persistent_disk = false;
        slot.shell_path = shell_path;
        slot.last_observed_vfs_rev = rev;
        slot.mounted_extras.clear();
        slot.primary_mount_pending = true;
        vm
    }

    fn ensure_booted_locked(&self) -> OsResult<Arc<VmInstance>> {
        let (dead_vm, dead_swap) = {
            let mut slot = lock_or_recover(&self.live);
            if let Some(vm) = slot.vm.as_ref() {
                if vm.is_alive() {
                    return Ok(Arc::clone(vm));
                }
                // Take the dead VM out of the lock before dropping it so readers never stall.
                let old = slot.vm.take();
                let old_swap = slot.swap_disk.take();
                slot.has_persistent_disk = false;
                slot.last_observed_vfs_rev = None;
                slot.mounted_extras.clear();
                slot.primary_mount_pending = false;
                (old, old_swap)
            } else {
                (None, None)
            }
        };
        drop(dead_vm);
        if let Some(swap) = dead_swap {
            swap.close();
        }

        // Sub-millisecond fast path: when an explicit `VmForkPool` is attached and its active
        // template matches this sandbox's VM configuration, check out a pre-warmed CoW standby
        // VM directly (~10-50 us) without touching artifact prep or cold snapshot loading.
        let explicit_persist_requested = matches!(
            self.config.persist,
            Some(OsPersistSetting::Bool(true)) | Some(OsPersistSetting::Path(_))
        );
        if !explicit_persist_requested
            && let Some(pool) = read_or_recover(&self.vm_pool).clone()
            && let Some(tpl) = pool.active_template()
            && tpl.memory_mib() == self.memory_mib
            && tpl.cpus() == self.cpus
            && tpl.jit() == self.config.jit
            && tpl.enable_network() == self.config.network
            && let Ok(checked_out) = pool.checkout()
        {
            return Ok(self.attach_checked_out_vm(checked_out));
        }

        let engine = shared_engine().map_err(|e| OsError::runtime(e.to_string()))?;
        jit::configure_disk_jit_cache(&self.cache_root, &engine);
        let active_aot_registry = self.aot_pack_registry();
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
            let ro: Arc<dyn BlockDevice> = match open_dax_readonly_disk(distro_path, None) {
                Ok(dax_disk) => dax_disk,
                Err(_) => {
                    let file = File::open(distro_path)
                        .map_err(|e| OsError::runtime(format!("open distro disk: {e}")))?;
                    Arc::new(
                        ReadOnlyFileDisk::from_file(Arc::new(file))
                            .map_err(|e| OsError::runtime(format!("open distro disk: {e}")))?,
                    )
                }
            };
            disks.push(ro);
        }

        let mut has_persistent_disk = false;
        let is_named_distro = artifacts.distro_name.is_some();
        if is_named_distro && !artifacts.datadisk_template.is_empty() {
            match &self.config.persist {
                Some(OsPersistSetting::Bool(false)) => {
                    // For single-vCPU ephemeral distro sandboxes, omit the scratch `MemCowDisk`
                    // so guest init mounts a private in-RAM `tmpfs` overlay upper layer and the
                    // VM stays eligible for layered read-only distro CoW snapshots
                    // (`mutable_data_disk_excluded = true`).
                    if self.cpus > 1
                        && let Ok(mem) = MemCowDisk::from_kwsparse(&artifacts.datadisk_template)
                    {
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

        let (vm_weak_slot, on_after_host_cmd) = self.build_post_command_hook();

        let initial_net_policy = Arc::clone(&*read_or_recover(&self.default_network_policy));
        let can_warm_snapshot = self.layered_distro_snapshot_eligible(has_persistent_disk, &disks);
        let layered_distro_key = if can_warm_snapshot {
            self.build_layered_distro_snapshot_key(&artifacts)
        } else {
            None
        };
        let swap_key_cmdline = format!("{} kw.host_swap_mib={}", artifacts.cmdline, self.swap_mib);
        let warm_snap_key = if can_warm_snapshot {
            let distro_id = artifacts
                .distro_file_path
                .as_deref()
                .map(|p| build_distro_identity(p, artifacts.distro_sha256.as_deref()));
            Some(snapshot::compute_warm_snapshot_key(
                &artifacts.kernel_sha256,
                &swap_key_cmdline,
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

        // Allocate a fresh private sparse host swap disk (`kwswap-<pid>-<vm_id>.img`, mode 0o600)
        // for each VM boot attempt so Linux `kwblk` exposes `/dev/wd*` at exact `self.swap_mib`.
        let swap_manager = swap_disk::global_swap_manager_for_dir(&self.swap_cache_dir);
        let make_swap_disk = || -> OsResult<Arc<swap_disk::HostSwapDisk>> {
            swap_manager
                .create_swap_disk(self.swap_mib)
                .map(Arc::new)
                .map_err(|e| {
                    OsError::runtime(format!(
                        "failed to create host swap disk ({} MiB in {}): {e}",
                        self.swap_mib,
                        self.swap_cache_dir.display()
                    ))
                })
        };

        // Prefer a verified layered read-only distro snapshot (`mutable_data_disk_excluded = true`
        // + exact kernel & `.erofs` digest match) when available, falling back to warm-boot cache.
        let (cached_snap, cached_layered_raw_path) = if let Some(ref lk) = layered_distro_key {
            match snapshot::read_layered_distro_snapshot(&self.cache_root, lk) {
                Ok(layered) if layered.layer_meta.mutable_data_disk_excluded => (
                    Some(Arc::new(layered.snapshot)),
                    Some(snapshot::distro_cow_raw_path(&self.cache_root, lk)),
                ),
                _ => (
                    warm_snap_key
                        .as_deref()
                        .and_then(|key| snapshot::load_warm_snapshot(&self.cache_root, key)),
                    None,
                ),
            }
        } else {
            (
                warm_snap_key
                    .as_deref()
                    .and_then(|key| snapshot::load_warm_snapshot(&self.cache_root, key)),
                None,
            )
        };

        // Opt-in global standby pool path (`NANOCELL_OS_VM_POOL=1`): reuse or create a keyed
        // pool in `global_vm_pool()` and check out a pre-warmed standby VM in < 0.5 ms.
        if self.use_global_vm_pool.load(Ordering::Relaxed)
            && let (Some(snap_key), Some(snap)) = (warm_snap_key.as_deref(), cached_snap.as_ref())
        {
            let pool_opt = if let Some(existing) = vm_pool::global_vm_pool().get(snap_key) {
                Some(existing)
            } else {
                vm_pool::SharedVmTemplate::new(vm_pool::SharedVmTemplateParams {
                    template_key: snap_key.to_string(),
                    engine: engine.clone(),
                    artifacts: artifacts.clone(),
                    snapshot: Arc::clone(snap),
                    cache_root: &self.cache_root,
                    extra_ro_disks: Vec::new(),
                    memory_mib: self.memory_mib,
                    cpus: self.cpus,
                    jit: self.config.jit,
                    enable_network: self.config.network,
                })
                .ok()
                .map(|tpl| {
                    let coordinator = MemoryPressureCoordinator::from_env();
                    let cfg = VmPoolConfig::for_pressure(&coordinator);
                    vm_pool::global_vm_pool().get_or_create(
                        Arc::new(tpl),
                        cfg,
                        self.runtime_handle.clone(),
                    )
                })
            };
            if let Some(pool) = pool_opt {
                *write_or_recover(&self.vm_pool) = Some(Arc::clone(&pool));
                if let Ok(checked_out) = pool.checkout() {
                    return Ok(self.attach_checked_out_vm(checked_out));
                }
            }
        }

        self.mounts_dirty.store(false, Ordering::Release);
        let extras = lock_or_recover(&self.extra_mounts).clone();

        // Fast path: restore a VFS-independent warm-boot snapshot via `kw_resume` (~10–20 ms),
        // then attach this session's 9P2000.L mounts + activate host swap in a single `kwtty` call.
        type RestoredVmAndShell = (
            Arc<VmInstance>,
            Arc<swap_disk::HostSwapDisk>,
            String,
            BTreeMap<String, String>,
        );
        let mut restored_vm_and_shell: Option<RestoredVmAndShell> = None;
        if let Some(snap) = cached_snap {
            let cow_backing = cached_layered_raw_path
                .as_deref()
                .and_then(|p| vm_pool::CowBackingImage::open(p, snap.memory_bytes).ok())
                .or_else(|| {
                    warm_snap_key.as_deref().and_then(|key| {
                        vm_pool::CowBackingImage::open_or_materialize(&self.cache_root, key, &snap)
                            .ok()
                    })
                })
                .map(Arc::new);
            let restore_swap_disk = make_swap_disk()?;
            let mut restore_disks = disks.clone();
            restore_disks.push(Arc::clone(&restore_swap_disk) as Arc<dyn BlockDevice>);
            let boot_res = VmInstance::boot_with_shared_resources(
                VmBootParams {
                    artifacts: artifacts.clone(),
                    disks: restore_disks,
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
                    cow_backing,
                    vcpu_pool: None,
                },
                active_aot_registry.clone(),
                Some(self.dax_ro_shared_map()),
            );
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
                        restored_vm_and_shell =
                            Some((vm, restore_swap_disk, shell, mounted_extras));
                    }
                    Err(_) => {
                        *lock_or_recover(&vm_weak_slot) = None;
                        vm.stop();
                        restore_swap_disk.close();
                    }
                }
            } else {
                restore_swap_disk.close();
            }
        }

        let (vm, active_swap_disk, shell_path, mounted_extras) =
            if let Some(ok) = restored_vm_and_shell {
                ok
            } else {
                let artifacts_for_seed = self
                    .use_global_vm_pool
                    .load(Ordering::Relaxed)
                    .then(|| artifacts.clone());
                let cold_swap_disk = make_swap_disk()?;
                let mut boot_disks = disks;
                boot_disks.push(Arc::clone(&cold_swap_disk) as Arc<dyn BlockDevice>);
                let vm = Arc::new(
                    VmInstance::boot_with_shared_resources(
                        VmBootParams {
                            artifacts,
                            disks: boot_disks,
                            memory_mib: self.memory_mib,
                            cpus: self.cpus,
                            jit: self.config.jit,
                            enable_network_device: self.config.network,
                            initial_network_policy: Arc::clone(&initial_net_policy),
                            initial_vfs: Arc::clone(&self.default_vfs),
                            runtime_handle: self.runtime_handle.clone(),
                            on_after_host_cmd,
                            skip_ready_probe: true,
                            restore_snapshot: None,
                            cow_backing: None,
                            vcpu_pool: None,
                        },
                        active_aot_registry,
                        Some(self.dax_ro_shared_map()),
                    )
                    .map_err(|e| {
                        cold_swap_disk.close();
                        OsError::runtime(format!("Wasm-Linux boot failed: {e}"))
                    })?,
                );
                *lock_or_recover(&vm_weak_slot) = Some(Arc::downgrade(&vm));

                if let Some(ref snap_key) = warm_snap_key {
                    // Cold miss on a snapshot-eligible config: probe readiness + detect shell
                    // BEFORE mounting session 9P exports or activating `swapon` so the cached
                    // base snapshot is 100% VFS- and swap-state-independent.
                    let shell_path = match probe_base_guest_in_one_exec(&vm, is_named_distro) {
                        Ok(s) => s,
                        Err(e) => {
                            vm.stop();
                            cold_swap_disk.close();
                            return Err(e);
                        }
                    };
                    if let Ok(snap) =
                        vm.take_snapshot(shell_path.clone(), true, Duration::from_secs(5))
                    {
                        let snap = Arc::new(snap);
                        // Persist layered read-only distro snapshot (`mutable_data_disk_excluded = true`)
                        // whenever a read-only distro `.erofs` disk is attached without mutable storage.
                        if let Some(ref lk) = layered_distro_key {
                            let meta = snapshot::SnapshotLayerMeta::for_readonly_distro(lk.clone());
                            let _ = snapshot::write_layered_distro_snapshot(
                                &self.cache_root,
                                &meta,
                                &snap,
                            );
                        }
                        snapshot::store_warm_snapshot(
                            &self.cache_root,
                            snap_key,
                            Arc::clone(&snap),
                        );
                        // If `NANOCELL_OS_VM_POOL=1` is enabled, immediately seed `global_vm_pool()`
                        // so subsequent sandboxes hit pre-warmed standby VMs in < 0.5 ms.
                        if let Some(seed_artifacts) = artifacts_for_seed
                            && let Ok(tpl) =
                                vm_pool::SharedVmTemplate::new(vm_pool::SharedVmTemplateParams {
                                    template_key: snap_key.clone(),
                                    engine: engine.clone(),
                                    artifacts: seed_artifacts,
                                    snapshot: snap,
                                    cache_root: &self.cache_root,
                                    extra_ro_disks: Vec::new(),
                                    memory_mib: self.memory_mib,
                                    cpus: self.cpus,
                                    jit: self.config.jit,
                                    enable_network: self.config.network,
                                })
                        {
                            let coordinator = MemoryPressureCoordinator::from_env();
                            let cfg = VmPoolConfig::for_pressure(&coordinator);
                            let pool = vm_pool::global_vm_pool().get_or_create(
                                Arc::new(tpl),
                                cfg,
                                self.runtime_handle.clone(),
                            );
                            *write_or_recover(&self.vm_pool) = Some(pool);
                        }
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
                            cold_swap_disk.close();
                            return Err(e);
                        }
                    };
                    (vm, cold_swap_disk, shell_path, mounted_extras)
                } else {
                    // Batch readiness probe, SMP CPU check, primary + extra 9P mounts, host swap
                    // activation, lazy git shim installation, and `/bin/bash` detection into a
                    // single guest `kwtty` round-trip.
                    let (shell_path, mounted_extras) = match bootstrap_guest_in_one_exec(
                        &vm,
                        self.cpus,
                        &self.mount_path,
                        &self.vfs_base_prefix,
                        &extras,
                        is_named_distro,
                        has_persistent_disk && fast_ext4_mount_enabled_from_env(),
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            vm.stop();
                            cold_swap_disk.close();
                            return Err(e);
                        }
                    };
                    (vm, cold_swap_disk, shell_path, mounted_extras)
                }
            };

        let rev = self.current_vfs_rev();
        if let Some(r) = rev {
            self.last_cmd_rev.store(r, Ordering::Release);
        }

        let mut slot = lock_or_recover(&self.live);
        slot.vm = Some(Arc::clone(&vm));
        slot.swap_disk = Some(active_swap_disk);
        slot.has_persistent_disk = has_persistent_disk;
        slot.shell_path = shell_path;
        slot.last_observed_vfs_rev = rev;
        slot.mounted_extras = mounted_extras;
        slot.primary_mount_pending = false;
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

        // Mount primary + extra 9P exports lazily on first `exec()` after a VFS-independent
        // standby VM checkout, or apply any mount updates queued since the previous `exec()`.
        let primary_mount_pending = lock_or_recover(&self.live).primary_mount_pending;
        let mounts_changed = if primary_mount_pending {
            self.mounts_dirty.store(false, Ordering::Release);
            let extras = lock_or_recover(&self.extra_mounts).clone();
            let mounted_extras = mount_guest_exports_in_one_exec(
                &vm,
                &self.mount_path,
                &self.vfs_base_prefix,
                &extras,
            )?;
            let mut slot = lock_or_recover(&self.live);
            slot.mounted_extras = mounted_extras;
            slot.primary_mount_pending = false;
            true
        } else if self.mounts_dirty.swap(false, Ordering::AcqRel) {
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
        if has_exec_vfs_override {
            vm.p9().set_active_vfs(Arc::clone(&active_vfs));
        }

        let block_tracker = Arc::new(NetworkBlockTracker::default());
        let effective_net_policy = if self.config.network {
            Arc::clone(&req.network_policy)
        } else {
            Arc::new(NetworkPolicy {
                allow_network: false,
                ..NetworkPolicy::default()
            })
        };
        if let Some(net) = vm.net() {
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
                if self.had_exec_vfs_override {
                    self.vm.p9().set_active_vfs(Arc::clone(self.default_vfs));
                    self.force_drop_caches.store(true, Ordering::Release);
                }
                if let Ok(mut g) = self.active_vfs.lock() {
                    g.exit_dir_cache_scope();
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

        // Zero-lock `< 5 ns` check (rate-limited to `min_refresh_interval`) that automatically
        // invokes Stage 1/2/3 reclamation (including guest `WASM_IRQ_DROP_CACHES` ->
        // `wasm_mem_discard`) whenever container/host memory pressure rises.
        let _ = global_memory_coordinator().check_and_reconcile_if_due();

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

/// POSIX `/bin/sh` snippet that discovers any host-attached `kwswap` (`SWAPSPACE2`) `/dev/wd*`
/// block device and enables swap (preferring `swapon -d` for sparse hole-punching discard).
/// Safe when stdin carries `GIT_SHIM` (never reads from stdin) and idempotent if already active.
const GUEST_SWAP_ACTIVATE_SCRIPT: &str = "\
SWAPON=$(command -v swapon 2>/dev/null || ([ -x /sbin/swapon ] && echo /sbin/swapon) || ([ -x /usr/sbin/swapon ] && echo /usr/sbin/swapon) || ([ -x /bin/swapon ] && echo /bin/swapon) || true)\n\
if [ -n \"$SWAPON\" ]; then\n\
  for __nc_b in /sys/class/block/wd*; do\n\
    [ -e \"$__nc_b\" ] || continue\n\
    __nc_d=\"/dev/${__nc_b##*/}\"\n\
    if [ \"$(dd if=\"$__nc_d\" bs=4 skip=263 count=4 2>/dev/null | tr -d '\\0')\" = \"kwswap\" ] && \\\n\
       [ \"$(dd if=\"$__nc_d\" bs=2 skip=2043 count=5 2>/dev/null)\" = \"SWAPSPACE2\" ]; then\n\
      grep -qs \"^$__nc_d \" /proc/swaps 2>/dev/null || \"$SWAPON\" -d \"$__nc_d\" </dev/null 2>/dev/null || \"$SWAPON\" \"$__nc_d\" </dev/null 2>/dev/null || true\n\
      break\n\
    fi\n\
  done\n\
fi\n";

fn build_bootstrap_script(
    cpus: u32,
    is_named_distro: bool,
    remount_fast_ext4: bool,
) -> String {
    let mut script = String::with_capacity(1024);
    if cpus > 1 {
        script.push_str(
            "printf '__NC_CPUS__=%s\\n' \"$(cat /sys/devices/system/cpu/online 2>/dev/null)\"\n",
        );
    }
    if remount_fast_ext4 {
        // Reduce double write amplification on SQLite-WAL-backed persistent `/data` ext4
        // overlays without altering on-disk ext4 format (`fsync()` still flushes to SQLite WAL).
        let opts = build_fast_ext4_mount_options(false);
        script.push_str(&format!(
            "if [ -d /data ]; then mount -o {opts} /data 2>/dev/null || true; fi\n"
        ));
    }
    script.push_str(GUEST_SWAP_ACTIVATE_SCRIPT);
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
    remount_fast_ext4: bool,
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
    let script = build_bootstrap_script(cpus, is_named_distro, remount_fast_ext4);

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
    let script = format!(
        "{GUEST_SWAP_ACTIVATE_SCRIPT}\
         while [ $# -ge 3 ]; do\n\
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
         true"
    );

    let mut args = Vec::with_capacity(3 + ordered_mounts.len() * 3);
    args.push("-c".to_string());
    args.push(script);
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
                ..WasmOsConfig::default()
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
                    // Allow debug-mode cold `.cwasm` AOT compilation headroom on busy hosts.
                    timeout_ms: Some(120_000),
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
                    // Allow debug-mode cold `.cwasm` AOT compilation headroom on busy hosts.
                    timeout_ms: Some(120_000),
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
                    // Allow debug-mode cold `.cwasm` AOT compilation headroom on busy hosts.
                    timeout_ms: Some(120_000),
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

        let script = build_bootstrap_script(1, true, false);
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

    #[test]
    fn wasm_os_sandbox_discovers_optional_aot_packs_subdir_lazily() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let cache_dir = tempfile::tempdir().unwrap();
        let mem = MemoryVfs::new();
        let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));

        let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some("busybox".to_string()),
                distro_cache_dir: Some(cache_dir.path().to_path_buf()),
                offline: true,
                ..WasmOsConfig::default()
            },
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: vfs,
            default_network_policy: Arc::new(NetworkPolicy::default()),
            cache_dir: Some(cache_dir.path().to_path_buf()),
            data_dir: None,
            runtime_handle: rt.handle().clone(),
        })
        .unwrap();

        assert!(
            sandbox.aot_pack_stats().is_none(),
            "absent aot-packs subdir must return None with zero boot latency"
        );
        assert!(sandbox.lookup_aot_export("deadbeef01234567", 0).is_none());

        std::fs::create_dir_all(cache_dir.path().join("aot-packs")).unwrap();
        let stats = sandbox
            .aot_pack_stats()
            .expect("existing aot-packs subdir must be discovered lazily");
        assert_eq!(stats.indexed_packs, 0);
        assert!(sandbox.lookup_aot_export("deadbeef01234567", 0).is_none());
    }

    fn shared_pool_test_cache_dir() -> PathBuf {
        static CACHE: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
        CACHE
            .get_or_init(|| tempfile::tempdir().expect("create shared pool test cache dir"))
            .path()
            .to_path_buf()
    }

    #[test]
    fn live_vcpu_pool_reuses_pooled_threads_across_vm_boots_with_zero_leaks() {
        let Some(bundle_path) = local_unkernel_bundle() else {
            return;
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let cache_dir = shared_pool_test_cache_dir();

        let make_sandbox = |bundle: PathBuf, cache: PathBuf, handle: tokio::runtime::Handle| {
            let mut mem = MemoryVfs::new();
            mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
                .unwrap();
            let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));
            WasmOsSandbox::new(WasmOsSandboxParams {
                config: WasmOsConfig {
                    distro: Some("busybox".to_string()),
                    memory_mib: Some(128),
                    cpus: Some(1),
                    jit: true,
                    persist: Some(OsPersistSetting::Bool(false)),
                    bundle_path: Some(bundle),
                    distro_path: None,
                    distro_cache_dir: Some(cache.clone()),
                    artifact_base_url: None,
                    offline: true,
                    network: false,
                    ..WasmOsConfig::default()
                },
                mount_path: "/work".to_string(),
                vfs_base_prefix: "/work".to_string(),
                home_dir: None,
                extra_mounts: Vec::new(),
                default_vfs: vfs,
                default_network_policy: Arc::new(NetworkPolicy::default()),
                cache_dir: Some(cache),
                data_dir: None,
                runtime_handle: handle,
            })
            .unwrap()
        };

        let pool = vm::global_vcpu_pool();
        let stats_start = pool.stats();

        // Boot #1: primes the global vCPU thread pool and warm snapshot cache.
        let sb1 = make_sandbox(
            bundle_path.clone(),
            cache_dir.clone(),
            rt.handle().clone(),
        );
        sb1.boot().unwrap();
        let out1 = sb1
            .exec(
                OsExecRequest {
                    command: OsCommand::Shell("uname -s".to_string()),
                    cwd: Some("/work".to_string()),
                    env: BTreeMap::new(),
                    stdin: Vec::new(),
                    timeout_ms: Some(30_000),
                    max_output_bytes: 16 * 1024,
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
        assert_eq!(out1.exit_code, 0);
        assert!(String::from_utf8_lossy(&out1.stdout_bytes).contains("Linux"));
        sb1.stop().unwrap();

        let stats_mid = pool.stats();
        assert_eq!(
            stats_mid.active_threads, 0,
            "vCPU thread must return cleanly to global_vcpu_pool on stop(): {stats_mid:?}"
        );
        assert!(
            stats_mid.idle_threads >= 1,
            "expected at least 1 warm idle vCPU thread after stop(): {stats_mid:?}"
        );

        // Boot #2: must deterministically reuse a warm pooled OS thread (no pthread_create).
        let sb2 = make_sandbox(
            bundle_path,
            cache_dir,
            rt.handle().clone(),
        );
        let t_boot2 = Instant::now();
        sb2.boot().unwrap();
        let boot2_ms = t_boot2.elapsed().as_secs_f64() * 1000.0;
        let out2 = sb2
            .exec(
                OsExecRequest {
                    command: OsCommand::Shell("echo POOLED_VCPU_OK".to_string()),
                    cwd: Some("/work".to_string()),
                    env: BTreeMap::new(),
                    stdin: Vec::new(),
                    timeout_ms: Some(30_000),
                    max_output_bytes: 16 * 1024,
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
        assert_eq!(out2.exit_code, 0);
        assert!(String::from_utf8_lossy(&out2.stdout_bytes).contains("POOLED_VCPU_OK"));
        sb2.stop().unwrap();

        let stats_end = pool.stats();
        assert!(
            stats_end.reused_dispatches > stats_mid.reused_dispatches,
            "expected global_vcpu_pool reused_dispatches to increase across VM boots: start={stats_start:?} mid={stats_mid:?} end={stats_end:?}"
        );
        assert_eq!(
            stats_end.active_threads, 0,
            "zero leaked active vCPU threads after second stop(): {stats_end:?}"
        );
        eprintln!(
            "[vcpu_pool live] reused_dispatches={} (delta={}), spawned={}, idle={}, active={}, boot2={boot2_ms:.2} ms",
            stats_end.reused_dispatches,
            stats_end.reused_dispatches - stats_start.reused_dispatches,
            stats_end.spawned_threads,
            stats_end.idle_threads,
            stats_end.active_threads,
        );
    }

    #[test]
    fn live_vm_pool_sub_ms_standby_checkout_exec_and_tenant_isolation() {
        let Some(bundle_path) = local_unkernel_bundle() else {
            return;
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let cache_dir = shared_pool_test_cache_dir();

        let mk_vfs = |tenant: &str| -> SharedVfs {
            let mut mem = MemoryVfs::new();
            mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
                .unwrap();
            mem.write_file(
                "/work/tenant.txt",
                format!("tenant-{tenant}\n").as_bytes(),
                WriteFileOptions::default(),
            )
            .unwrap();
            nanocell_engine::new_shared_vfs(Box::new(mem))
        };

        let base_cfg = WasmOsConfig {
            distro: Some("busybox".to_string()),
            memory_mib: Some(128),
            cpus: Some(1),
            jit: true,
            persist: Some(OsPersistSetting::Bool(false)),
            bundle_path: Some(bundle_path),
            distro_path: None,
            distro_cache_dir: Some(cache_dir.clone()),
            artifact_base_url: None,
            offline: true,
            network: true,
            ..WasmOsConfig::default()
        };

        // 1. Create and pre-warm a standby VmForkPool with 2 live CoW standby VMs.
        let seeder = WasmOsSandbox::new(WasmOsSandboxParams {
            config: base_cfg.clone(),
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: mk_vfs("seed"),
            default_network_policy: Arc::new(NetworkPolicy::default()),
            cache_dir: Some(cache_dir.clone()),
            data_dir: None,
            runtime_handle: rt.handle().clone(),
        })
        .unwrap();

        let pool = seeder
            .create_vm_pool(VmPoolConfig {
                min_warm: 2,
                max_warm: 2,
                ..VmPoolConfig::default()
            })
            .unwrap();
        assert!(
            pool.wait_for_warm(2, Duration::from_secs(30)),
            "expected VmForkPool to pre-warm 2 live standby VMs: {:?}",
            pool.metrics()
        );

        // 2. Attach pool to two independent tenant sandboxes with distinct VFS & NetworkPolicy.
        let vfs_a = mk_vfs("alpha");
        let vfs_b = mk_vfs("beta");
        let net_allow = Arc::new(NetworkPolicy {
            allow_network: true,
            ..NetworkPolicy::default()
        });
        let net_deny = Arc::new(NetworkPolicy {
            allow_network: false,
            ..NetworkPolicy::default()
        });

        let sandbox_a = WasmOsSandbox::new(WasmOsSandboxParams {
            config: base_cfg.clone(),
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: Arc::clone(&vfs_a),
            default_network_policy: Arc::clone(&net_allow),
            cache_dir: Some(cache_dir.clone()),
            data_dir: None,
            runtime_handle: rt.handle().clone(),
        })
        .unwrap()
        .with_vm_pool(Arc::clone(&pool));

        let sandbox_b = WasmOsSandbox::new(WasmOsSandboxParams {
            config: base_cfg,
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: Arc::clone(&vfs_b),
            default_network_policy: Arc::clone(&net_deny),
            cache_dir: Some(cache_dir),
            data_dir: None,
            runtime_handle: rt.handle().clone(),
        })
        .unwrap()
        .with_vm_pool(Arc::clone(&pool));

        // 3. Measure sub-millisecond standby checkout on both sandboxes.
        let t_a = Instant::now();
        sandbox_a.boot().unwrap();
        let boot_a_us = t_a.elapsed().as_micros();

        let t_b = Instant::now();
        sandbox_b.boot().unwrap();
        let boot_b_us = t_b.elapsed().as_micros();

        let co_a_us = sandbox_a.last_vm_checkout_us().expect("checkout_a telemetry");
        let co_b_us = sandbox_b.last_vm_checkout_us().expect("checkout_b telemetry");
        assert!(
            boot_a_us < 1_000,
            "expected sandbox_a standby boot < 1 ms, got {boot_a_us} us (checkout={co_a_us} us)"
        );
        assert!(
            boot_b_us < 1_000,
            "expected sandbox_b standby boot < 1 ms, got {boot_b_us} us (checkout={co_b_us} us)"
        );
        let metrics = sandbox_a.vm_pool_metrics().expect("pool metrics");
        assert!(
            metrics.pool_hits >= 2,
            "expected >= 2 warm pool hits, got {metrics:?}"
        );
        eprintln!(
            "[vm_pool live] boot_a={:.3} ms (checkout={co_a_us} us), boot_b={:.3} ms (checkout={co_b_us} us), metrics={metrics:?}",
            boot_a_us as f64 / 1000.0,
            boot_b_us as f64 / 1000.0,
        );

        // 4. Verify live command execution & strict per-sandbox VFS/network isolation.
        let run_cmd = |sb: &WasmOsSandbox, script: &str, policy: Arc<NetworkPolicy>| {
            sb.exec(
                OsExecRequest {
                    command: OsCommand::Shell(script.to_string()),
                    cwd: Some("/work".to_string()),
                    env: BTreeMap::new(),
                    stdin: Vec::new(),
                    timeout_ms: Some(30_000),
                    max_output_bytes: 16 * 1024,
                    capture_output: true,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    fs_policy: Default::default(),
                    network_policy: policy,
                    abort_flag: None,
                    on_stdout_chunk: None,
                    on_stderr_chunk: None,
                    cli_handler: None,
                    cli_commands: Vec::new(),
                },
                None,
            )
            .unwrap()
        };

        let out_a = run_cmd(
            &sandbox_a,
            "cat /work/tenant.txt && echo alpha-wrote > /work/only-a.txt",
            Arc::clone(&net_allow),
        );
        assert_eq!(
            out_a.exit_code,
            0,
            "sandbox_a stderr: {}",
            String::from_utf8_lossy(&out_a.stderr_bytes)
        );
        assert_eq!(String::from_utf8_lossy(&out_a.stdout_bytes).trim(), "tenant-alpha");

        let out_b = run_cmd(
            &sandbox_b,
            "cat /work/tenant.txt && echo beta-wrote > /work/only-b.txt && if [ -e /work/only-a.txt ]; then echo LEAK; else echo ISOLATED; fi",
            Arc::clone(&net_deny),
        );
        assert_eq!(
            out_b.exit_code,
            0,
            "sandbox_b stderr: {}",
            String::from_utf8_lossy(&out_b.stderr_bytes)
        );
        let out_b_str = String::from_utf8_lossy(&out_b.stdout_bytes);
        assert!(out_b_str.contains("tenant-beta"), "out_b={out_b_str:?}");
        assert!(out_b_str.contains("ISOLATED"), "out_b={out_b_str:?}");

        assert!(vfs_a.lock().unwrap().exists("/work/only-a.txt"));
        assert!(!vfs_a.lock().unwrap().exists("/work/only-b.txt"));
        assert!(vfs_b.lock().unwrap().exists("/work/only-b.txt"));
        assert!(!vfs_b.lock().unwrap().exists("/work/only-a.txt"));

        // Verify network isolation: sandbox_b with `allow_network=false` blocks outbound traffic.
        let net_check = run_cmd(
            &sandbox_b,
            "wget -q -T 2 -O - http://1.1.1.1/ >/dev/null 2>&1; echo EXIT=$?",
            Arc::clone(&net_deny),
        );
        assert_eq!(net_check.exit_code, 0);
        assert!(
            !String::from_utf8_lossy(&net_check.stdout_bytes).contains("EXIT=0"),
            "sandbox_b with allow_network=false must block outbound connections"
        );

        sandbox_a.stop().unwrap();
        sandbox_b.stop().unwrap();
        pool.shutdown();
        assert_eq!(
            vm::global_vcpu_pool().stats().active_threads,
            0,
            "zero leaked active vCPU threads after pool shutdown"
        );
    }

    fn local_linux74_host_ext_bundle() -> Option<PathBuf> {
        let candidates = [
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("..")
                .join("unkernel")
                .join("vendor")
                .join("build")
                .join("bundle")
                .join("unkernel.wasm"),
            PathBuf::from("/Users/bigorangeqwq/projects/nanocell-labs/unkernel/vendor/build/bundle/unkernel.wasm"),
        ];
        candidates.into_iter().find(|p| p.is_file())
    }

    #[test]
    fn live_linux74_host_ext_elf_buildid_io_ring_and_dax_ro_end_to_end() {
        let Some(bundle_path) = local_linux74_host_ext_bundle() else {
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
        let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));
        let cache_dir = tempfile::tempdir().unwrap();

        // Create a deterministic 256 KiB read-only raw block image attached as /dev/wda
        // so both `KWACCEL_CAP_DAX_RO` (zero-copy PROT_READ aperture) and `KWACCEL_CAP_IO_RING`
        // (`kwblk` + `kwvsock`) exercise real Linux 7.4 kernel paths!
        let ro_img_path = cache_dir.path().join("dax-probe.raw");
        let ro_payload: Vec<u8> = (0usize..(256 * 1024))
            .map(|i| ((i.wrapping_mul(131).wrapping_add(37)) & 0xFF) as u8)
            .collect();
        std::fs::write(&ro_img_path, &ro_payload).unwrap();

        let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some("busybox".to_string()),
                memory_mib: Some(128),
                cpus: Some(1),
                jit: true,
                persist: Some(OsPersistSetting::Bool(false)),
                bundle_path: Some(bundle_path),
                distro_path: Some(ro_img_path.clone()),
                distro_cache_dir: Some(cache_dir.path().to_path_buf()),
                artifact_base_url: None,
                offline: true,
                network: true,
                ..WasmOsConfig::default()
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

        // Execute commands inside Linux 7.4 that trigger:
        // 1. Multiple execve() calls -> KWACCEL_OP_ELF_MAP_NOTIFY & UNMAP/MM_EXIT
        // 2. Reading /dev/wda -> KWACCEL_CAP_DAX_RO (DAX_INFO + DAX_BIND_BLK + DAX_MAP) & kwblk
        // 3. vsock kwtty + 9P traffic -> KWACCEL_CAP_IO_RING (kwvsock ring 2)
        let out = sandbox
            .exec(
                OsExecRequest {
                    command: OsCommand::Shell(
                        r#"
                        uname -r
                        dmesg | grep -E 'kw_host_ext|kwblk|kwnet|kwvsock' || true
                        dd if=/dev/wda bs=4096 count=16 of=/work/wda-readback.bin 2>/dev/null
                        echo "EXEC_OK"
                        "#
                        .to_string(),
                    ),
                    cwd: Some("/work".to_string()),
                    env: BTreeMap::new(),
                    stdin: Vec::new(),
                    timeout_ms: Some(180_000),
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

        let stdout = String::from_utf8_lossy(&out.stdout_bytes);
        let stderr = String::from_utf8_lossy(&out.stderr_bytes);
        assert_eq!(out.exit_code, 0, "stdout={stdout}\nstderr={stderr}");
        assert!(stdout.contains("EXEC_OK"), "stdout={stdout}\nstderr={stderr}");

        // Verify bytes read from /dev/wda via DAX RO / kwblk match host ro_payload byte-for-byte!
        let readback = vfs
            .lock()
            .unwrap()
            .read_file("/work/wda-readback.bin")
            .unwrap();
        assert_eq!(readback.len(), 65_536);
        assert_eq!(readback, &ro_payload[..65_536]);

        let stats = sandbox
            .host_ext_stats()
            .expect("booted VM should report host_ext_stats");
        eprintln!(
            "[live linux 7.4 host_ext] stdout=\n{stdout}\nstats={stats:?}\nengine_pooling={}",
            vm::shared_engine_uses_pooling()
        );

        // Verify all 3 capability bits were advertised.
        assert_ne!(stats.capabilities & accel::KWACCEL_CAP_IO_RING, 0);
        assert_ne!(stats.capabilities & accel::KWACCEL_CAP_ELF_BUILDID, 0);
        if dax_ro::supports_zero_copy_dax() {
            assert_ne!(stats.capabilities & accel::KWACCEL_CAP_DAX_RO, 0);
        }

        // Verify KWACCEL_CAP_ELF_BUILDID received real execve/mmap notifications with valid KWEL magic!
        assert!(
            stats.elf_map_events > 0,
            "expected real ELF_MAP_NOTIFY events from Linux 7.4 execve, got {stats:?}"
        );
        let last_ev = stats
            .elf_last_map_event
            .as_ref()
            .expect("expected last ELF_MAP_NOTIFY event");
        assert_eq!(last_ev.magic, accel::KW_ELF_NOTIFY_MAGIC);
        assert_eq!(last_ev.version, accel::KW_ELF_NOTIFY_VERSION);
        assert!(last_ev.text_start > 0, "expected non-zero text_start: {last_ev:?}");
        assert!(last_ev.text_len > 0, "expected non-zero text_len: {last_ev:?}");
        assert!(last_ev.mm_pgd > 0, "expected non-zero mm_pgd: {last_ev:?}");

        // Verify KWACCEL_CAP_IO_RING registered all 3 rings (kwblk/kwnet/kwvsock), processed
        // real kicks, drained live ring traffic, and raised WASM_IRQ_IO_RING = 15!
        assert!(
            stdout.contains("kwblk: shared-memory io_ring active"),
            "expected kwblk io_ring active in dmesg:\n{stdout}"
        );
        assert!(
            stdout.contains("kwvsock: shared-memory io_ring active"),
            "expected kwvsock io_ring active in dmesg:\n{stdout}"
        );
        assert!(
            stats.io_ring_registered_count >= 3,
            "expected all 3 io_rings registered (kwblk/kwnet/kwvsock), got {stats:?}"
        );
        assert!(
            stats.io_ring_kicks > 0,
            "expected real io_ring kicks from Linux 7.4, got {stats:?}"
        );
        assert!(
            stats.io_ring_irqs_raised > 0,
            "expected coalesced WASM_IRQ_IO_RING (15) raised, got {stats:?}"
        );
        let vsock_ring_stats = stats.io_ring_vsock.expect("expected io_ring_vsock stats");
        assert!(
            vsock_ring_stats.rx_pkts > 0 && vsock_ring_stats.kicks > 0,
            "expected live kwvsock ring traffic, got {vsock_ring_stats:?}"
        );

        // Verify KWACCEL_CAP_DAX_RO mapped and served zero-copy reads on Unix!
        if dax_ro::supports_zero_copy_dax() {
            assert!(stats.dax_active, "expected DAX RO aperture active: {stats:?}");
            assert!(
                stats.dax_bound_blks >= 1,
                "expected /dev/wda bound to DAX RO: {stats:?}"
            );
            let dax_stats = stats.dax_stats.expect("expected dax_stats");
            assert!(
                dax_stats.dax_misses + dax_stats.dax_hits > 0,
                "expected real DAX_MAP reads from /dev/wda, got {dax_stats:?}"
            );
        }

        sandbox.stop().unwrap();
    }

    #[test]
    fn layered_distro_snapshot_enforces_mutable_disk_exclusion_and_roundtrips_live() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let cache_dir = tempfile::tempdir().unwrap();
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));

        struct DummyRwDisk;
        impl BlockDevice for DummyRwDisk {
            fn size(&self) -> u64 {
                64 * 1024
            }
            fn read_only(&self) -> bool {
                false
            }
            fn read_at(&self, _off: u64, dst: &mut [u8]) -> std::io::Result<()> {
                dst.fill(0);
                Ok(())
            }
            fn write_at(&self, _off: u64, _src: &[u8]) -> std::io::Result<()> {
                Ok(())
            }
            fn flush(&self) -> std::io::Result<()> {
                Ok(())
            }
            fn discard(&self, _off: u64, _len: u64) -> std::io::Result<()> {
                Ok(())
            }
            fn write_zeroes(&self, _off: u64, _len: u64) -> std::io::Result<()> {
                Ok(())
            }
            fn close(&self) {}
        }

        let ro_path = cache_dir.path().join("fake-alpine.erofs");
        std::fs::write(&ro_path, vec![0x5Au8; 64 * 1024]).unwrap();
        let ro_disk: Arc<dyn BlockDevice> =
            open_dax_readonly_disk(&ro_path, None).unwrap();
        let rw_disk: Arc<dyn BlockDevice> = Arc::new(DummyRwDisk);

        let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some("busybox".to_string()),
                memory_mib: Some(128),
                cpus: Some(1),
                jit: true,
                persist: Some(OsPersistSetting::Bool(false)),
                bundle_path: local_linux74_host_ext_bundle(),
                distro_path: Some(ro_path.clone()),
                distro_cache_dir: Some(cache_dir.path().to_path_buf()),
                artifact_base_url: None,
                offline: true,
                network: false,
                ..WasmOsConfig::default()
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

        // 1. Mutable persistent disk & writable disk exclusion MUST always be enforced!
        assert!(sandbox.layered_distro_snapshot_eligible(false, &[Arc::clone(&ro_disk)]));
        assert!(
            !sandbox.layered_distro_snapshot_eligible(true, &[Arc::clone(&ro_disk)]),
            "mutable persistent disk must NEVER be eligible for layered distro snapshot"
        );
        assert!(
            !sandbox.layered_distro_snapshot_eligible(false, &[Arc::clone(&ro_disk), rw_disk]),
            "writable disk must NEVER be eligible for layered distro snapshot"
        );

        // 2. If Linux 7.4 bundle is present on disk, verify cold boot writes the layered distro
        //    snapshot (`.ncsnap` + `.ncsnap.raw`) with `mutable_data_disk_excluded = true` and a
        //    second sandbox CoW-restores cleanly from it!
        if local_linux74_host_ext_bundle().is_some() {
            let run_once = |sb: &WasmOsSandbox| {
                sb.exec(
                    OsExecRequest {
                        command: OsCommand::Shell("echo LAYERED_OK".to_string()),
                        cwd: Some("/work".to_string()),
                        env: BTreeMap::new(),
                        stdin: Vec::new(),
                        timeout_ms: Some(180_000),
                        max_output_bytes: 16 * 1024,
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
                .unwrap()
            };

            let out1 = run_once(&sandbox);
            assert_eq!(out1.exit_code, 0);
            assert!(String::from_utf8_lossy(&out1.stdout_bytes).contains("LAYERED_OK"));
            sandbox.stop().unwrap();

            // Verify layered distro snapshot files (`distro-*.ncsnap` + `distro-*.ncsnap.raw`)
            // were materialized under `<cache_root>/snapshots/`.
            let snap_dir = cache_dir.path().join("snapshots");
            let entries: Vec<String> = std::fs::read_dir(&snap_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            assert!(
                entries.iter().any(|n| n.starts_with("distro-") && n.ends_with(".ncsnap")),
                "expected distro-*.ncsnap in {entries:?}"
            );
            assert!(
                entries
                    .iter()
                    .any(|n| n.starts_with("distro-") && n.ends_with(".ncsnap.raw")),
                "expected distro-*.ncsnap.raw in {entries:?}"
            );

            // Second sandbox restores directly from the verified layered distro CoW snapshot!
            let sandbox2 = WasmOsSandbox::new(WasmOsSandboxParams {
                config: WasmOsConfig {
                    distro: Some("busybox".to_string()),
                    memory_mib: Some(128),
                    cpus: Some(1),
                    jit: true,
                    persist: Some(OsPersistSetting::Bool(false)),
                    bundle_path: local_linux74_host_ext_bundle(),
                    distro_path: Some(ro_path),
                    distro_cache_dir: Some(cache_dir.path().to_path_buf()),
                    artifact_base_url: None,
                    offline: true,
                    network: false,
                    ..WasmOsConfig::default()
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
            let out2 = run_once(&sandbox2);
            assert_eq!(out2.exit_code, 0);
            assert!(String::from_utf8_lossy(&out2.stdout_bytes).contains("LAYERED_OK"));
            sandbox2.stop().unwrap();
        }
    }

    #[test]
    fn live_argv_true_50x_p50_p95_tail_jitter_bench() {
        let Some(bundle_path) = local_linux74_host_ext_bundle().or_else(local_unkernel_bundle) else {
            return;
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let cache_dir = shared_pool_test_cache_dir();
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));

        let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some("busybox".to_string()),
                memory_mib: Some(192),
                cpus: Some(1),
                jit: true,
                persist: Some(OsPersistSetting::Bool(false)),
                bundle_path: Some(bundle_path),
                distro_path: None,
                distro_cache_dir: Some(cache_dir.clone()),
                artifact_base_url: None,
                offline: true,
                network: false,
                ..WasmOsConfig::default()
            },
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: vfs,
            default_network_policy: Arc::new(NetworkPolicy::default()),
            cache_dir: Some(cache_dir),
            data_dir: None,
            runtime_handle: rt.handle().clone(),
        })
        .unwrap();

        let mk_true = || OsExecRequest {
            command: OsCommand::Argv(vec!["/bin/true".to_string()]),
            cwd: Some("/work".to_string()),
            env: BTreeMap::new(),
            stdin: Vec::new(),
            timeout_ms: Some(30_000),
            max_output_bytes: 16 * 1024,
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
        };

        sandbox.boot().unwrap();
        // Warmup 3 runs to match steady-state interactive exec.
        for _ in 0..3 {
            let w = sandbox.exec(mk_true(), None).unwrap();
            assert_eq!(w.exit_code, 0);
        }

        const RUNS: usize = 50;
        let measure_50 = |label: &str| {
            let mut samples_ms = Vec::with_capacity(RUNS);
            let mut jit_compiles_total = 0u64;
            for i in 0..RUNS {
                let j0 = sandbox.jit_stats();
                let h0 = sandbox.host_ext_stats();
                let t0 = Instant::now();
                let out = sandbox.exec(mk_true(), None).unwrap();
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                assert_eq!(out.exit_code, 0);
                let j1 = sandbox.jit_stats();
                let h1 = sandbox.host_ext_stats();
                let dc = j1.compiled.saturating_sub(j0.compiled);
                jit_compiles_total += dc;
                if dc > 0 || (label == "warm" && ms > 3.0) {
                    eprintln!(
                        "[argv_true {label} spike] run={i:02} ms={ms:.3} jit_compiled=+{dc} jit_ms=+{:.3} tier0=+{} tier1=+{} kicks=+{} irqs=+{}",
                        (j1.compile_ms - j0.compile_ms).max(0.0),
                        j1.tier0_compiled.saturating_sub(j0.tier0_compiled),
                        j1.tier1_upgraded.saturating_sub(j0.tier1_upgraded),
                        h1.as_ref().zip(h0.as_ref()).map_or(0, |(a, b)| a.io_ring_kicks.saturating_sub(b.io_ring_kicks)),
                        h1.as_ref().zip(h0.as_ref()).map_or(0, |(a, b)| a.io_ring_irqs_raised.saturating_sub(b.io_ring_irqs_raised)),
                    );
                }
                samples_ms.push(ms);
            }
            let mut sorted = samples_ms.clone();
            sorted.sort_by(|a, b| a.total_cmp(b));
            let p50 = sorted[RUNS / 2];
            let p95 = sorted[(RUNS * 95 / 100).min(RUNS - 1)];
            let p99 = sorted[(RUNS * 99 / 100).min(RUNS - 1)];
            let min = sorted[0];
            let max = sorted[RUNS - 1];
            let mean = samples_ms.iter().sum::<f64>() / RUNS as f64;
            let (spin_hits, sleep_waits) = lock_or_recover(&sandbox.live)
                .vm
                .as_ref()
                .map_or((0, 0), |vm| vm.irq_wait_stats());
            eprintln!(
                "[argv_true {label} 50x] min={min:.3}ms p50={p50:.3}ms mean={mean:.3}ms p95={p95:.3}ms p99={p99:.3}ms max={max:.3}ms jit_compiles={jit_compiles_total} irq_spin_hits={spin_hits} irq_sleep_waits={sleep_waits}"
            );
        };

        measure_50("cold");
        measure_50("warm");
        sandbox.stop().unwrap();
    }

    #[test]
    fn fast_ext4_mount_helper_builds_ephemeral_and_persistent_options() {
        assert_eq!(
            build_fast_ext4_mount_options(true),
            "noatime,noload,barrier=0,commit=60"
        );
        assert_eq!(
            build_fast_ext4_mount_options(false),
            "remount,noatime,commit=60,barrier=0"
        );
        let script_fast = build_bootstrap_script(1, true, true);
        assert!(
            script_fast.contains("mount -o remount,noatime,commit=60,barrier=0 /data"),
            "fast ext4 remount command missing from bootstrap script: {script_fast}"
        );
        let script_default = build_bootstrap_script(1, true, false);
        assert!(
            !script_default.contains("remount,noatime,commit=60,barrier=0"),
            "bootstrap script without persistent disk should not remount /data"
        );
    }

    /// Build a minimal valid static ELF64 AArch64 executable containing an `NT_GNU_BUILD_ID`
    /// note and executing `exit_group(0)` (`mov x0, #0; mov x8, #94; svc #0`).
    fn build_minimal_aarch64_elf_with_build_id(build_id: &[u8; 16]) -> Vec<u8> {
        let load_vaddr: u64 = 0x0040_0000;
        let code_off: usize = 0x100;
        let note_off: usize = 0x140;
        let entry_vaddr: u64 = load_vaddr + code_off as u64;
        let total = 0x200usize;
        let mut buf = vec![0u8; total];

        // ELF64 LE header
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&entry_vaddr.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2 (PT_LOAD + PT_NOTE)

        // Program header 0: PT_LOAD (PF_R | PF_X, maps [0..0x200) at 0x400000)
        let ph0 = 64;
        buf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        buf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        buf[ph0 + 16..ph0 + 24].copy_from_slice(&load_vaddr.to_le_bytes()); // p_vaddr
        buf[ph0 + 24..ph0 + 32].copy_from_slice(&load_vaddr.to_le_bytes()); // p_paddr
        buf[ph0 + 32..ph0 + 40].copy_from_slice(&(total as u64).to_le_bytes()); // p_filesz
        buf[ph0 + 40..ph0 + 48].copy_from_slice(&(total as u64).to_le_bytes()); // p_memsz
        buf[ph0 + 48..ph0 + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

        // Program header 1: PT_NOTE (NT_GNU_BUILD_ID at note_off)
        let note_sz: u64 = 12 + 4 + 16; // hdr(12) + "GNU\0"(4) + 16B id
        let ph1 = 64 + 56;
        buf[ph1..ph1 + 4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
        buf[ph1 + 4..ph1 + 8].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        buf[ph1 + 8..ph1 + 16].copy_from_slice(&(note_off as u64).to_le_bytes());
        buf[ph1 + 16..ph1 + 24].copy_from_slice(&(load_vaddr + note_off as u64).to_le_bytes());
        buf[ph1 + 24..ph1 + 32].copy_from_slice(&(load_vaddr + note_off as u64).to_le_bytes());
        buf[ph1 + 32..ph1 + 40].copy_from_slice(&note_sz.to_le_bytes());
        buf[ph1 + 40..ph1 + 48].copy_from_slice(&note_sz.to_le_bytes());
        buf[ph1 + 48..ph1 + 56].copy_from_slice(&4u64.to_le_bytes());

        // AArch64 machine code: mov x0, #0; mov x8, #94 (exit_group); svc #0
        buf[code_off..code_off + 4].copy_from_slice(&0xd280_0000u32.to_le_bytes());
        buf[code_off + 4..code_off + 8].copy_from_slice(&0xd280_0bc8u32.to_le_bytes());
        buf[code_off + 8..code_off + 12].copy_from_slice(&0xd400_0001u32.to_le_bytes());

        // PT_NOTE payload: namesz=4 ("GNU\0"), descsz=16, type=3 (NT_GNU_BUILD_ID)
        buf[note_off..note_off + 4].copy_from_slice(&4u32.to_le_bytes());
        buf[note_off + 4..note_off + 8].copy_from_slice(&16u32.to_le_bytes());
        buf[note_off + 8..note_off + 12].copy_from_slice(&3u32.to_le_bytes());
        buf[note_off + 12..note_off + 16].copy_from_slice(b"GNU\0");
        buf[note_off + 16..note_off + 32].copy_from_slice(build_id);
        buf
    }

    #[test]
    fn live_build_id_aot_registry_matches_execve_end_to_end() {
        let Some(bundle_path) = local_linux74_host_ext_bundle() else {
            return;
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let cache_dir = shared_pool_test_cache_dir();
        let aot_dir = tempfile::tempdir().unwrap();

        // 1. Build a real AArch64 static ELF with deterministic NT_GNU_BUILD_ID and verify
        //    our pure-Rust extractor extracts the exact hex Build-ID.
        let bid_bytes: [u8; 16] = [
            0xaa, 0x11, 0xbb, 0x22, 0xcc, 0x33, 0xdd, 0x44, 0xee, 0x55, 0xff, 0x66, 0x77, 0x88,
            0x99, 0x00,
        ];
        let elf_bytes = build_minimal_aarch64_elf_with_build_id(&bid_bytes);
        let parsed = aot_pack::extract_elf_build_id(&elf_bytes).unwrap();
        assert_eq!(parsed.build_id, "aa11bb22cc33dd44ee55ff6677889900");
        assert_eq!(parsed.source, aot_pack::BuildIdSource::GnuBuildId);

        // 2. Precompile a matching Whole-ELF v2 AOT pack into `BuildIdAotRegistry`.
        let engine = shared_engine().unwrap();
        let reg = Arc::new(aot_pack::BuildIdAotRegistry::new(aot_dir.path()));
        let pack_wasm = b"\0asm\x01\0\0\0";
        let pack_sha = artifacts::sha256_hex(pack_wasm);
        let manifest = aot_pack::AotPackManifest {
            schema_version: aot_pack::MANIFEST_SCHEMA_VERSION_V2,
            build_id: parsed.build_id.clone(),
            build_id_source: aot_pack::BuildIdSource::GnuBuildId,
            elf_name: "aot_probe".to_string(),
            is_pie: false,
            load_vaddr: 0x0040_0000,
            entry_vaddr: 0x0040_0100,
            elf_entry: 0x0040_0100,
            pc_base: 0x0040_0000,
            abi_mode: "whole-elf-v2".to_string(),
            reg_abi: true,
            witness_global: aot_pack::DEFAULT_WITNESS_GLOBAL.to_string(),
            elf_base_global: None,
            wasm_file: format!("pack-{}.wasm", parsed.build_id),
            wasm_sha256: pack_sha.clone(),
            wasm_bytes: pack_wasm.len() as u64,
            raw_wasm_bytes: pack_wasm.len() as u64,
            wasm_opt_level: "none".to_string(),
            math_imports: Vec::new(),
            ro_text_ranges: vec![aot_pack::RoTextRange {
                vaddr: 0x0040_0000,
                offset: 0,
                filesz: 0x200,
                memsz: 0x200,
                sha256: pack_sha,
            }],
            stats: aot_pack::AotPackStats::default(),
            func_table: vec![aot_pack::AotFunctionEntry {
                pc_offset: 0x100,
                guest_va: 0x0040_0100,
                size: 12,
                byte_len: 12,
                export_name: "f_400100".to_string(),
                symbol_name: "_start".to_string(),
                ..aot_pack::AotFunctionEntry::default()
            }],
        };
        let _ = reg
            .precompile_and_register(&engine, &manifest, pack_wasm)
            .unwrap();
        // Verify a fresh registry instance pointing at `aot_dir` resolves lazily from disk too!
        let fresh_reg = Arc::new(aot_pack::BuildIdAotRegistry::new(aot_dir.path()));

        // 3. Stage the AArch64 ELF binary in VFS and attach `fresh_reg` via `with_aot_registry`.
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.write_file(
            "/work/aot_probe",
            &elf_bytes,
            WriteFileOptions {
                mode: Some(0o755),
                ..WriteFileOptions::default()
            },
        )
        .unwrap();
        let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));

        let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some("busybox".to_string()),
                memory_mib: Some(128),
                cpus: Some(1),
                jit: true,
                persist: Some(OsPersistSetting::Bool(false)),
                bundle_path: Some(bundle_path),
                distro_path: None,
                distro_cache_dir: Some(cache_dir.clone()),
                artifact_base_url: None,
                offline: true,
                network: false,
                ..WasmOsConfig::default()
            },
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: vfs,
            default_network_policy: Arc::new(NetworkPolicy::default()),
            cache_dir: Some(cache_dir),
            data_dir: None,
            runtime_handle: rt.handle().clone(),
        })
        .unwrap()
        .with_aot_registry(Arc::clone(&fresh_reg));

        // 4. Execute `/work/aot_probe` inside live Linux 7.4 -> triggers `KWACCEL_OP_ELF_MAP_NOTIFY`!
        let out = sandbox
            .exec(
                OsExecRequest {
                    command: OsCommand::Shell("cp /work/aot_probe /tmp/aot_probe && chmod +x /tmp/aot_probe && /tmp/aot_probe".to_string()),
                    cwd: Some("/work".to_string()),
                    env: BTreeMap::new(),
                    stdin: Vec::new(),
                    timeout_ms: Some(60_000),
                    max_output_bytes: 16 * 1024,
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
            out.exit_code,
            0,
            "stderr={}",
            String::from_utf8_lossy(&out.stderr_bytes)
        );

        let ext = sandbox.host_ext_stats().expect("host_ext_stats");
        let aot_stats = sandbox.aot_pack_stats().expect("aot_pack_stats");
        eprintln!(
            "[live BuildIdAotRegistry E2E] map_events={} build_id_events={} aot_pack_hits={} matched_id={:?} load_bias={:?} loaded_packs={}",
            ext.elf_map_events,
            ext.elf_build_id_events,
            ext.elf_aot_pack_hits,
            ext.elf_last_matched_build_id,
            ext.elf_last_matched_load_bias,
            aot_stats.loaded_packs,
        );
        assert!(ext.elf_map_events > 0);
        assert!(ext.elf_build_id_events > 0);
        assert!(
            ext.elf_aot_pack_hits >= 1,
            "expected live execve Build-ID match in BuildIdAotRegistry: ext={ext:?} aot={aot_stats:?}"
        );
        assert_eq!(
            ext.elf_last_matched_build_id.as_deref(),
            Some(parsed.build_id.as_str())
        );
        assert_eq!(ext.elf_last_matched_load_bias, Some(0));
        assert!(aot_stats.loaded_packs >= 1);

        sandbox.stop().unwrap();
    }

    #[test]
    fn live_guest_rss_reclamation_after_32mib_burst() {
        use crate::wasm_os::mem_pressure::{HostMemoryProbe, MemoryProbe};

        let Some(bundle_path) = local_linux74_host_ext_bundle() else {
            return;
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let cache_dir = shared_pool_test_cache_dir();
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));

        let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some("busybox".to_string()),
                memory_mib: Some(192),
                cpus: Some(1),
                jit: true,
                persist: Some(OsPersistSetting::Bool(false)),
                bundle_path: Some(bundle_path),
                distro_path: None,
                distro_cache_dir: Some(cache_dir.clone()),
                artifact_base_url: None,
                offline: true,
                network: false,
                ..WasmOsConfig::default()
            },
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: vfs,
            default_network_policy: Arc::new(NetworkPolicy::default()),
            cache_dir: Some(cache_dir),
            data_dir: None,
            runtime_handle: rt.handle().clone(),
        })
        .unwrap();

        sandbox.boot().unwrap();
        let probe = HostMemoryProbe::from_env();
        let before_burst = probe.sample();

        // Allocate & touch 32 MiB in guest tmpfs, then delete it so Linux returns the pages to
        // the buddy allocator and page_reporting / WASM_IRQ_DROP_CACHES reports them via
        // `wasm_mem_discard`!
        let burst = sandbox
            .exec(
                OsExecRequest {
                    command: OsCommand::Shell(
                        "dd if=/dev/urandom of=/tmp/burst32m.bin bs=1048576 count=32 2>/dev/null && rm -f /tmp/burst32m.bin"
                            .to_string(),
                    ),
                    cwd: Some("/work".to_string()),
                    env: BTreeMap::new(),
                    stdin: Vec::new(),
                    timeout_ms: Some(60_000),
                    max_output_bytes: 16 * 1024,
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
        assert_eq!(burst.exit_code, 0);
        let after_burst = probe.sample();

        // Trigger idle RSS reclamation passes (`WASM_IRQ_DROP_CACHES` -> Linux 7.4 `page_reporting`
        // -> `wasm_mem_discard` -> host `MADV_FREE_REUSABLE` / `MAP_FIXED` anon replacement).
        // Two passes drain both `PAGE_REPORTING_CAPACITY` cycles for a 32 MiB burst.
        let r1 = sandbox.reclaim_idle_rss();
        let r2 = sandbox.reclaim_idle_rss();
        let reclaimed_now = r1.saturating_add(r2);
        let (discard_ops, total_reclaimed) = sandbox.rss_reclaim_stats();
        let after_reclaim = probe.sample();
        let host_drop_bytes = after_burst
            .phys_footprint_bytes
            .saturating_sub(after_reclaim.phys_footprint_bytes);
        eprintln!(
            "[live guest RSS reclaim 32MiB] before_burst={:.2} MiB after_burst={:.2} MiB after_reclaim={:.2} MiB host_drop={:.2} MiB discard_ops={discard_ops} total_advised={:.2} MiB pass_advised={:.2} MiB (r1={:.2}, r2={:.2})",
            before_burst.phys_footprint_bytes as f64 / (1024.0 * 1024.0),
            after_burst.phys_footprint_bytes as f64 / (1024.0 * 1024.0),
            after_reclaim.phys_footprint_bytes as f64 / (1024.0 * 1024.0),
            host_drop_bytes as f64 / (1024.0 * 1024.0),
            total_reclaimed as f64 / (1024.0 * 1024.0),
            reclaimed_now as f64 / (1024.0 * 1024.0),
            r1 as f64 / (1024.0 * 1024.0),
            r2 as f64 / (1024.0 * 1024.0),
        );
        assert!(
            discard_ops > 0 && total_reclaimed >= 16 * 1024 * 1024,
            "expected guest page_reporting / WASM_IRQ_DROP_CACHES to reclaim >= 16 MiB after 32 MiB burst: ops={discard_ops}, bytes={total_reclaimed}"
        );
        #[cfg(target_os = "macos")]
        assert!(
            host_drop_bytes >= 8 * 1024 * 1024,
            "expected macOS phys_footprint to drop by >= 8 MiB after 32 MiB guest burst reclaim, got {:.2} MiB",
            host_drop_bytes as f64 / (1024.0 * 1024.0)
        );
        sandbox.stop().unwrap();
    }

    #[test]
    fn sibling_sandboxes_share_dax_ro_and_build_id_aot_registry_with_zero_duplicate_mmaps() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        let aot_dir = cache_dir.join("aot-packs");
        std::fs::create_dir_all(&aot_dir).unwrap();

        // Create a shared read-only EROFS / .so fixture file.
        let ro_img_path = tmp.path().join("shared-distro.erofs");
        let ro_bytes: Vec<u8> = (0..(128 * 1024))
            .map(|i| ((i * 41 + 13) & 0xff) as u8)
            .collect();
        std::fs::write(&ro_img_path, &ro_bytes).unwrap();

        // Precompile one zero-epoch Whole-ELF AOT pack into `<cache_dir>/aot-packs/`.
        let build_id = "abcd1234abcd1234abcd1234abcd1234";
        let tiny_wasm = b"\0asm\x01\0\0\0";
        let wasm_sha = artifacts::sha256_hex(tiny_wasm);
        let manifest = aot_pack::AotPackManifest {
            schema_version: aot_pack::MANIFEST_SCHEMA_VERSION_V2,
            build_id: build_id.to_string(),
            build_id_source: aot_pack::BuildIdSource::GnuBuildId,
            elf_name: "libc.so.6".to_string(),
            is_pie: true,
            load_vaddr: 0,
            entry_vaddr: 0x1000,
            elf_entry: 0x1000,
            pc_base: 0,
            abi_mode: "whole-elf-v2".to_string(),
            reg_abi: true,
            witness_global: aot_pack::DEFAULT_WITNESS_GLOBAL.to_string(),
            elf_base_global: Some(aot_pack::DEFAULT_ELF_BASE_GLOBAL.to_string()),
            wasm_file: format!("pack-{build_id}.wasm"),
            wasm_sha256: wasm_sha.clone(),
            wasm_bytes: tiny_wasm.len() as u64,
            raw_wasm_bytes: tiny_wasm.len() as u64,
            wasm_opt_level: "none".to_string(),
            math_imports: Vec::new(),
            ro_text_ranges: vec![aot_pack::RoTextRange {
                vaddr: 0x1000,
                offset: 0x1000,
                filesz: 0x1000,
                memsz: 0x1000,
                sha256: wasm_sha,
            }],
            stats: aot_pack::AotPackStats::default(),
            func_table: vec![aot_pack::AotFunctionEntry {
                pc_offset: 0x1000,
                guest_va: 0x1000,
                size: 64,
                byte_len: 64,
                export_name: "f_1000".to_string(),
                symbol_name: "memcpy".to_string(),
                ..aot_pack::AotFunctionEntry::default()
            }],
        };
        let seed_reg = aot_pack::BuildIdAotRegistry::shared_for_dir(&aot_dir);
        let seed_pack = seed_reg
            .precompile_and_register_zero_epoch(&manifest, tiny_wasm)
            .expect("precompile_and_register_zero_epoch");

        let shared_dax_map = Arc::new(dax_ro::DaxRoSharedMap::new());
        let mk_sibling = || {
            let vfs = nanocell_engine::new_shared_vfs(Box::new(MemoryVfs::new()));
            WasmOsSandbox::new(WasmOsSandboxParams {
                config: WasmOsConfig {
                    distro: Some("busybox".to_string()),
                    memory_mib: Some(128),
                    cpus: Some(1),
                    jit: true,
                    persist: Some(OsPersistSetting::Bool(false)),
                    distro_cache_dir: Some(cache_dir.clone()),
                    offline: true,
                    network: false,
                    ..WasmOsConfig::default()
                },
                mount_path: "/work".to_string(),
                vfs_base_prefix: "/work".to_string(),
                home_dir: None,
                extra_mounts: Vec::new(),
                default_vfs: vfs,
                default_network_policy: Arc::new(NetworkPolicy::default()),
                cache_dir: Some(cache_dir.clone()),
                data_dir: None,
                runtime_handle: rt.handle().clone(),
            })
            .unwrap()
            .with_dax_ro_shared_map(Arc::clone(&shared_dax_map))
        };

        // Two concurrent sibling sandboxes constructed independently on the same cache_dir.
        let sb_a = mk_sibling();
        let sb_b = mk_sibling();

        // 1. Default global DaxRoSharedMap sharing when not overridden, plus explicit sharing here.
        assert!(Arc::ptr_eq(&sb_a.dax_ro_shared_map(), &sb_b.dax_ro_shared_map()));
        let reg_a = sb_a.dax_ro_shared_map().get_or_map_path(&ro_img_path).unwrap();
        let reg_b = sb_b.dax_ro_shared_map().get_or_map_path(&ro_img_path).unwrap();
        assert!(Arc::ptr_eq(&reg_a, &reg_b));
        assert_eq!(reg_a.as_ptr(), reg_b.as_ptr());
        assert_eq!(reg_a.as_slice(), ro_bytes.as_slice());
        let dax_stats = shared_dax_map.stats();
        assert_eq!(
            dax_stats.host_mmaps_created, 1,
            "2 concurrent sibling VMs must share ONE host DAX RO mmap (zero duplicates)"
        );
        assert_eq!(dax_stats.cache_hits, 1);

        // 2. Both sibling sandboxes discover & share the exact same `Arc<BuildIdAotRegistry>`
        //    and the exact same zero-epoch `Arc<LoadedAotPack>` (`Arc::ptr_eq`)!
        let aot_a = sb_a.aot_pack_registry().expect("sb_a aot registry");
        let aot_b = sb_b.aot_pack_registry().expect("sb_b aot registry");
        assert!(Arc::ptr_eq(&aot_a, &aot_b));
        assert!(Arc::ptr_eq(&aot_a, &seed_reg));

        let exp_a = sb_a.lookup_aot_export(build_id, 0x1000).expect("sb_a AOT hit");
        let exp_b = sb_b.lookup_aot_export(build_id, 0x1000).expect("sb_b AOT hit");
        assert!(Arc::ptr_eq(&exp_a.pack, &exp_b.pack));
        assert!(Arc::ptr_eq(&exp_a.pack, &seed_pack));
        assert!(wasmtime::Engine::same(
            exp_a.pack.module().engine(),
            &aot_pack::whole_elf_aot_engine().unwrap()
        ));

        // 3. Telemetry defaults cleanly before boot (fallback mode, single_store_cont_active=false).
        assert_eq!(sb_a.stack_switch_mode(), StackSwitchMode::HostTaskFiberFallback);
        assert!(!sb_a.single_store_cont_active());
    }
}
