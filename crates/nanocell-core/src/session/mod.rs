//! Pure-Rust Nanocell runtime and session orchestrator.
//!
//! Coordinates a shared [`CoreExecutor`] (Wasmtime 51 WASI 0.3 + QuickJS + Monty) and Tokio
//! runtime with per-session isolated workspaces, dynamic mounts, Copy-on-Write overlays,
//! composite snapshots, capability policies, audit sinks, virtual devices, PTC tools,
//! staged external tools, and shell commands.

pub mod types;

pub use types::{
    ExecRuntime, FsPolicyConfig, RuntimeConfig, SeedEncoding, SeedFileInput, SeedFilesRequest,
    SessionConfig, SessionDevicesConfig, SessionExecMeta, SessionExecRawResult, SessionExecRequest,
    SessionExecResult, SessionMontyOptions, SessionQuickJsOptions, VfsBackend, decode_base64,
};

use std::collections::{BTreeMap, HashMap};
use std::mem::ManuallyDrop;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use nanocell_engine::{
    AotLoadStats, DEFAULT_MAX_OPEN_HANDLES, DevicePolicyChecker, EngineOptions, ExecAbortHandle,
    ExecOptions, HostCommandHandler, HostCommandRequest, NanocellEngine, NetworkPolicy,
    OutputChunkCallback, RegisterWasmOptions, SharedVfs, build_device_policy_checker,
};
use nanocell_vfs::{
    CommitResult, CompiledFsPolicy, DefaultDevicesOptions, DiffEntry, FsAccessLevel, FsPolicyRule,
    GcResult, MkdirOptions, MountVfs, PolicyVfs, RmOptions, SharedFsPolicy, SharedVfsHandle,
    SnapshotInfo, SqliteVfs, SqliteVfsOptions, Vfs, VfsChange, VfsDirent, VfsErrorCode, VfsQuota,
    VfsResult, VfsStat, VirtualDeviceRegistry, WriteFileOptions, create_default_device_registry,
    normalize_path, types::now_ms,
};

use crate::audit::{SessionAuditEvent, SessionAuditSink, SharedAuditSink};
use crate::error::{CoreError, CoreResult};
use crate::executor::CoreExecutor;
use crate::in_process::{
    CancelToken, InProcessVfsOps, ScriptAbortHandle, SharedVfsInProcessAdapter, resolve_vfs_path,
};
use crate::monty::{
    DEFAULT_MONTY_MAX_RECURSION_DEPTH, DEFAULT_MONTY_MEMORY_LIMIT_BYTES, MontyExecOptions,
};
use crate::mount::{MountInfo, MountSpec, OverlayCommitOptions, SessionMounts};
use crate::ptc::{
    DEFAULT_MAX_CONCURRENT_PTC, DEFAULT_MAX_PTC_BINARY_INPUT_BYTES, PtcJsonParseOptions,
    PtcRegistry, PtcRenderedCatalog, PtcToolHandler, PtcToolRequest, PtcToolSpec,
    PtcUsageSnapshot, WitPtcRegisterOptions, WitPtcRegistry, generate_python_stubs,
    generate_typescript_stubs, parse_ptc_tools_json, parse_ptc_tools_value,
};
use crate::quickjs::{
    DEFAULT_QUICKJS_MAX_OUTPUT_BYTES, DEFAULT_QUICKJS_MAX_STACK_BYTES,
    DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES, QuickJsExecOptions,
};
use crate::shell_bridge::{
    PYTHON_BRIDGE_COMMANDS, QUICKJS_BRIDGE_COMMANDS, ShellBridgeConfig, ShellBridgeExtra,
};
use crate::staging::{
    StagedToolHandler, StagedToolRegistry, StagedToolSpec, clean_stale_staging_dirs,
};
use crate::stdlib::{
    JS_EXT_STDLIB_DIR, PY_EXT_STDLIB_DIR, mount_builtin_stdlib, mount_external_stdlib_dir,
};
use crate::virtual_bin::VirtualBinConfig;

/// Combined cancellation handle able to abort both in-process scripts (QuickJS/Monty)
/// and WASI executions (Wasmtime epoch).
#[derive(Clone)]
pub struct CombinedAbortHandle {
    script: ScriptAbortHandle,
    engine: ExecAbortHandle,
}

impl CombinedAbortHandle {
    pub fn abort(&self) {
        self.script.abort();
        self.engine.abort();
    }

    pub fn is_aborted(&self) -> bool {
        self.script.is_aborted() || self.engine.is_aborted()
    }
}

/// Process-wide pure-Rust Nanocell runtime shared across all active sandbox sessions.
pub struct NanocellRuntime {
    executor: Arc<CoreExecutor>,
    tokio_rt: ManuallyDrop<tokio::runtime::Runtime>,
    staging_root: Option<PathBuf>,
}

impl Drop for NanocellRuntime {
    fn drop(&mut self) {
        // SAFETY: `Drop::drop` runs once and `tokio_rt` is never accessed afterward.
        let rt = unsafe { ManuallyDrop::take(&mut self.tokio_rt) };
        // Avoid Tokio's drop panic when `NanocellRuntime` is dropped inside an async context.
        if tokio::runtime::Handle::try_current().is_ok() {
            rt.shutdown_background();
        } else {
            drop(rt);
        }
    }
}

impl NanocellRuntime {
    pub fn new(config: RuntimeConfig) -> CoreResult<Self> {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        let workers = config.worker_threads.unwrap_or_else(|| (cpus / 2).max(1));
        let tokio_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_name("nanocell-core-worker")
            .enable_all()
            .build()
            .map_err(|e| CoreError::runtime(format!("failed to build Tokio runtime: {e}")))?;

        let mut engine_opts = EngineOptions {
            wasm_dir: config.wasm_dir,
            aot_cache: config.aot_cache,
            aot_cache_dir: config.aot_cache_dir,
            default_memory_limit_bytes: config
                .default_memory_limit_bytes
                .unwrap_or(nanocell_engine::DEFAULT_MEMORY_LIMIT_BYTES),
            disabled_wasm: config.disabled_wasm,
            ..EngineOptions::default()
        };
        if let Some(ms) = config.epoch_tick_ms {
            engine_opts.epoch_tick_ms = ms.max(1);
        }
        if let Some(pooling) = config.pooling_allocator {
            engine_opts.pooling_allocator = pooling;
        }

        let executor = CoreExecutor::new(engine_opts).map_err(CoreError::runtime)?;

        if config.clean_staging_root_on_start
            && let Some(root) = config.staging_root.as_deref()
        {
            clean_stale_staging_dirs(root);
        }

        Ok(Self {
            executor: Arc::new(executor),
            tokio_rt: ManuallyDrop::new(tokio_rt),
            staging_root: config.staging_root,
        })
    }

    pub fn executor(&self) -> &Arc<CoreExecutor> {
        &self.executor
    }

    pub fn engine(&self) -> &Arc<NanocellEngine> {
        self.executor.engine()
    }

    pub fn tokio_handle(&self) -> tokio::runtime::Handle {
        self.tokio_rt.handle().clone()
    }

    pub fn block_on<F: std::future::Future>(&self, fut: F) -> F::Output {
        self.tokio_rt.block_on(fut)
    }

    pub fn create_abort_handle(&self) -> CombinedAbortHandle {
        CombinedAbortHandle {
            script: ScriptAbortHandle::new(),
            engine: self.engine().create_abort_handle(),
        }
    }

    /// Dynamically register a WASI 0.3 (`wasm32-wasip3`) CLI component file exporting
    /// `wasi:cli/run` across all sessions created from this runtime.
    pub fn register_wasip3_file(
        &self,
        cmd_name: &str,
        wasm_path: &std::path::Path,
        opts: RegisterWasmOptions,
    ) -> CoreResult<AotLoadStats> {
        if cmd_name.trim().is_empty() {
            return Err(CoreError::invalid_arg("cmdName cannot be empty"));
        }
        self.engine()
            .register_wasip3_file(cmd_name, wasm_path, opts)
            .map_err(|e| CoreError::runtime(format!("register_wasip3_file failed: {e:#}")))
    }

    /// Dynamically register a WASI 0.3 (`wasm32-wasip3`) CLI component from raw bytes exporting
    /// `wasi:cli/run` across all sessions created from this runtime.
    pub fn register_wasip3_bytes(
        &self,
        cmd_name: &str,
        wasm_bytes: &[u8],
        opts: RegisterWasmOptions,
    ) -> CoreResult<AotLoadStats> {
        if cmd_name.trim().is_empty() {
            return Err(CoreError::invalid_arg("cmdName cannot be empty"));
        }
        self.engine()
            .register_wasip3_bytes(cmd_name, wasm_bytes, opts)
            .map_err(|e| CoreError::runtime(format!("register_wasip3_bytes failed: {e:#}")))
    }

    /// Create an isolated sandbox session with its own VFS, mounts, policy, devices, and tools.
    pub fn create_session(&self, config: SessionConfig) -> CoreResult<NanocellSession> {
        let root_vfs: Box<dyn Vfs> = match config.vfs_backend {
            VfsBackend::Sqlite => {
                let filename = config
                    .sqlite_filename
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != ":memory:")
                    .map(PathBuf::from);
                let sqlite = SqliteVfs::new(SqliteVfsOptions {
                    filename,
                    quota: config.quota.unwrap_or_default(),
                    ..SqliteVfsOptions::default()
                })?;
                Box::new(sqlite)
            }
            VfsBackend::Memory => crate::mount::create_memory_backed_vfs(config.quota)?,
        };

        let work_dir = resolve_vfs_path("/", &config.work_dir)
            .map_err(|e| CoreError::invalid_arg(format!("invalid workDir '{}': {e}", config.work_dir)))?;
        let home_dir = resolve_vfs_path("/", &config.home_dir)
            .map_err(|e| CoreError::invalid_arg(format!("invalid homeDir '{}': {e}", config.home_dir)))?;
        let ptc_tools_dir = resolve_vfs_path(&home_dir, "nanocell/tools")
            .map_err(|e| CoreError::invalid_arg(format!("invalid ptc tools dir under '{home_dir}': {e}")))?;

        let mut mount_vfs = MountVfs::new(root_vfs);
        // Default ephemeral in-memory `/tmp` tmpfs (excluded from SQLite persistence and diffs,
        // automatically reclaimed on session close, matching default `TMPDIR=/tmp`).
        if work_dir != "/tmp" && home_dir != "/tmp" {
            let tmpfs = crate::mount::create_memory_backed_vfs(config.quota)?;
            let _ = mount_vfs.mount_tmpfs("/tmp", tmpfs);
        }
        mount_builtin_stdlib(&mut mount_vfs)?;
        if let Some(js_dir) = config.extra_js_stdlib_dir.as_deref() {
            mount_external_stdlib_dir(&mut mount_vfs, JS_EXT_STDLIB_DIR, js_dir)?;
        }
        if let Some(py_dir) = config.extra_py_stdlib_dir.as_deref() {
            mount_external_stdlib_dir(&mut mount_vfs, PY_EXT_STDLIB_DIR, py_dir)?;
        }

        let mount_root = Arc::new(Mutex::new(mount_vfs));
        let mounts = SessionMounts::new();

        for spec in config.mounts.clone() {
            mounts.mount(&mount_root, spec, config.quota)?;
        }

        // Ensure default workspace, inbox, and home directories exist on the live mount table.
        {
            let mut root = mount_root
                .lock()
                .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
            if work_dir != "/" && !root.exists(&work_dir) {
                root.mkdir(
                    &work_dir,
                    MkdirOptions {
                        recursive: true,
                        mode: None,
                    },
                )?;
            }
            if !root.exists("/inbox") {
                let _ = root.mkdir(
                    "/inbox",
                    MkdirOptions {
                        recursive: true,
                        mode: None,
                    },
                );
            }
            if home_dir != "/" && !root.exists(&home_dir) {
                let _ = root.mkdir(
                    &home_dir,
                    MkdirOptions {
                        recursive: true,
                        mode: None,
                    },
                );
            }
        }

        let audit_sink = SharedAuditSink::new();
        let vfs_audit_cb = audit_sink.vfs_callback();
        let initial_policy = config.effective_fs_policy();
        let devices = Arc::new(create_default_device_registry(DefaultDevicesOptions {
            random_seed: config.devices.random_seed,
        }));

        let max_concurrent_ptc = config
            .max_concurrent_ptc
            .unwrap_or(DEFAULT_MAX_CONCURRENT_PTC)
            .max(1);
        let max_ptc_binary_input_bytes = config
            .max_ptc_binary_input_bytes
            .unwrap_or(DEFAULT_MAX_PTC_BINARY_INPUT_BYTES);

        let live_policy: SharedFsPolicy =
            Arc::new(RwLock::new(Arc::new(CompiledFsPolicy::unrestricted())));

        let sess = NanocellSession {
            executor: Arc::clone(&self.executor),
            mount_root,
            mounts,
            default_quota: config.quota,
            fs_policy: RwLock::new(initial_policy.clone()),
            live_policy,
            device_policy: Arc::new(RwLock::new(None)),
            devices,
            audit_sink,
            vfs_audit_cb,
            work_dir,
            home_dir,
            timezone: config.timezone,
            ptc_tools_dir,
            register_shell_interpreters: config.register_shell_interpreters,
            network_policy: RwLock::new(Arc::new(config.network_policy)),
            ptc_registry: Arc::new(PtcRegistry::with_limits(
                max_concurrent_ptc,
                max_ptc_binary_input_bytes,
            )),
            wit_ptc_registry: Arc::new(WitPtcRegistry::new(
                max_concurrent_ptc,
                max_ptc_binary_input_bytes,
            )),
            staged_registry: Arc::new(StagedToolRegistry::new(self.staging_root.clone())),
            ptc_catalog_cache: RwLock::new(None),
            cli_handler: RwLock::new(None),
            cli_commands: RwLock::new(Vec::new()),
            active_execs: Arc::new(Mutex::new(BTreeMap::new())),
            next_exec_id: AtomicU64::new(1),
            default_memory_limit_bytes: config.memory_limit_bytes,
            default_max_output_bytes: config
                .max_output_bytes
                .unwrap_or(DEFAULT_QUICKJS_MAX_OUTPUT_BYTES),
            default_max_open_handles: config
                .max_open_handles
                .unwrap_or(DEFAULT_MAX_OPEN_HANDLES),
        };

        if let Some(preset_val) = config.preset_ptc_tools.as_ref() {
            let preset_specs = parse_ptc_tools_value(
                preset_val,
                &PtcJsonParseOptions {
                    preset: true,
                    ..PtcJsonParseOptions::default()
                },
            )
            .map_err(CoreError::invalid_arg)?;
            sess.ptc_registry.upsert_specs(preset_specs);
        }
        sess.sync_ptc_virtual_dir();
        let _ = sess.sync_virtual_bin();

        // Install initial policy after virtual layers (`/usr/bin`, `/usr/lib/nanocell`,
        // `<homeDir>/nanocell/tools`) are mounted so auto read-only rules cover all of them.
        sess.set_fs_policy(initial_policy)?;

        // Pre-seed initial files using Privileged Access (matches TS SDK `opts.files`).
        if !config.files.is_empty() {
            sess.vfs_seed(SeedFilesRequest {
                base_dir: None,
                privileged: true,
                files: config.files,
            })?;
        }

        Ok(sess)
    }
}

#[derive(Clone)]
struct ActiveExecEntry {
    abort: CombinedAbortHandle,
    cancel: CancelToken,
}

/// An isolated sandbox workspace belonging to a single conversation/agent session.
pub struct NanocellSession {
    executor: Arc<CoreExecutor>,
    mount_root: Arc<Mutex<MountVfs>>,
    mounts: SessionMounts,
    default_quota: Option<VfsQuota>,
    fs_policy: RwLock<FsPolicyConfig>,
    live_policy: SharedFsPolicy,
    device_policy: Arc<RwLock<Option<DevicePolicyChecker>>>,
    devices: Arc<VirtualDeviceRegistry>,
    audit_sink: SharedAuditSink,
    vfs_audit_cb: nanocell_vfs::AuditCallback,
    work_dir: String,
    home_dir: String,
    timezone: Option<String>,
    ptc_tools_dir: String,
    register_shell_interpreters: bool,
    network_policy: RwLock<Arc<NetworkPolicy>>,
    ptc_registry: Arc<PtcRegistry>,
    wit_ptc_registry: Arc<WitPtcRegistry>,
    staged_registry: Arc<StagedToolRegistry>,
    ptc_catalog_cache: RwLock<Option<Arc<PtcRenderedCatalog>>>,
    cli_handler: RwLock<Option<HostCommandHandler>>,
    cli_commands: RwLock<Vec<String>>,
    active_execs: Arc<Mutex<BTreeMap<u64, ActiveExecEntry>>>,
    next_exec_id: AtomicU64,
    default_memory_limit_bytes: Option<usize>,
    default_max_output_bytes: usize,
    default_max_open_handles: usize,
}

impl NanocellSession {
    pub fn work_dir(&self) -> &str {
        &self.work_dir
    }

    pub fn home_dir(&self) -> &str {
        &self.home_dir
    }

    pub fn ptc_tools_dir(&self) -> &str {
        &self.ptc_tools_dir
    }

    pub fn shared_vfs(&self) -> SharedVfs {
        self.build_live_vfs()
    }

    fn build_live_vfs(&self) -> SharedVfs {
        let pvfs = PolicyVfs::with_shared_policy(
            SharedVfsHandle(Arc::clone(&self.mount_root)),
            Arc::clone(&self.live_policy),
            Some(Arc::clone(&self.vfs_audit_cb)),
        );
        Arc::new(Mutex::new(Box::new(pvfs)))
    }

    fn build_live_device_policy(&self) -> DevicePolicyChecker {
        let slot = Arc::clone(&self.device_policy);
        Arc::new(move |device_path: &str, write: bool| {
            let checker = slot.read().ok().and_then(|g| g.clone());
            match checker {
                Some(c) => c(device_path, write),
                None => Ok(()),
            }
        })
    }

    fn current_devices(&self) -> Arc<VirtualDeviceRegistry> {
        Arc::clone(&self.devices)
    }

    /// Compile effective capability policy (including automatic read-only rules for active
    /// virtual mounts) and matching `/dev/*` policy checker.
    fn compile_effective_policy(
        &self,
        policy: &FsPolicyConfig,
    ) -> CoreResult<(CompiledFsPolicy, Option<DevicePolicyChecker>)> {
        let mut auto_ro_vdirs = self
            .mount_root
            .lock()
            .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?
            .virtual_mount_points();
        for mandatory in [self.ptc_tools_dir.as_str(), "/usr/bin"] {
            if !auto_ro_vdirs.iter().any(|p| p == mandatory) {
                auto_ro_vdirs.push(mandatory.to_string());
            }
        }

        let dev_checker = if !policy.rules.is_empty() {
            Some(build_device_policy_checker(
                policy.rules.clone(),
                Some(Arc::clone(&self.vfs_audit_cb)),
            ))
        } else {
            None
        };

        let compiled = if !policy.rules.is_empty() || policy.default_access != FsAccessLevel::Rw {
            let mut effective_rules = policy.rules.clone();
            for ro_vdir in &auto_ro_vdirs {
                let has_explicit = effective_rules.iter().any(|r| {
                    normalize_path(&r.prefix)
                        .ok()
                        .is_some_and(|p| p == *ro_vdir)
                });
                if !has_explicit {
                    effective_rules.push(FsPolicyRule {
                        prefix: ro_vdir.clone(),
                        access: FsAccessLevel::Ro,
                    });
                }
            }
            CompiledFsPolicy::new(effective_rules, policy.default_access)?
        } else {
            CompiledFsPolicy::unrestricted()
        };

        Ok((compiled, dev_checker))
    }

    /// Build a zero-copy isolated policy-wrapped VFS and device policy checker sharing `self.mount_root`.
    fn build_scoped_vfs(
        &self,
        policy: &FsPolicyConfig,
    ) -> CoreResult<(SharedVfs, Option<DevicePolicyChecker>)> {
        let (compiled, dev_checker) = self.compile_effective_policy(policy)?;
        let shared = Arc::new(RwLock::new(Arc::new(compiled)));
        let pvfs = PolicyVfs::with_shared_policy(
            SharedVfsHandle(Arc::clone(&self.mount_root)),
            shared,
            Some(Arc::clone(&self.vfs_audit_cb)),
        );
        Ok((Arc::new(Mutex::new(Box::new(pvfs))), dev_checker))
    }

    /// Hot-update the session's default filesystem capability policy and `/dev/*` policy checker.
    pub fn set_fs_policy(&self, policy: FsPolicyConfig) -> CoreResult<()> {
        let (compiled, new_dev_policy) = self.compile_effective_policy(&policy)?;
        if let Ok(mut guard) = self.live_policy.write() {
            *guard = Arc::new(compiled);
        }
        if let Ok(mut guard) = self.device_policy.write() {
            *guard = new_dev_policy;
        }
        if let Ok(mut guard) = self.fs_policy.write() {
            *guard = policy;
        }
        Ok(())
    }

    fn refresh_fs_policy_for_virtual_mounts(&self) {
        let policy = self.fs_policy.read().ok().map(|g| g.clone());
        if let Some(p) = policy
            && (!p.rules.is_empty() || p.default_access != FsAccessLevel::Rw)
        {
            let _ = self.set_fs_policy(p);
        }
    }

    /// Install or clear the real-time structured audit event sink for this session.
    pub fn set_audit_handler(&self, sink: Option<SessionAuditSink>) {
        self.audit_sink.set(sink);
    }

    fn sync_ptc_virtual_dir(&self) {
        let specs = self.all_tool_specs();
        let catalog = Arc::new(PtcRenderedCatalog::build(&specs, "~/nanocell/tools"));
        let files = catalog.files.clone();
        if let Ok(mut guard) = self.ptc_catalog_cache.write() {
            *guard = Some(catalog);
        }
        if let Ok(mut mount) = self.mount_root.lock() {
            let _ = mount.mount_virtual_files(&self.ptc_tools_dir, files, 0o644);
        }
    }

    /// Return the cached [`PtcRenderedCatalog`] for this session in O(1) without rebuilding
    /// or deep-cloning tool schemas.
    pub fn cached_ptc_catalog(&self) -> Arc<PtcRenderedCatalog> {
        if let Ok(guard) = self.ptc_catalog_cache.read()
            && let Some(cat) = guard.as_ref()
        {
            return Arc::clone(cat);
        }
        let specs = self.all_tool_specs();
        let built = Arc::new(PtcRenderedCatalog::build(&specs, "~/nanocell/tools"));
        if let Ok(mut guard) = self.ptc_catalog_cache.write() {
            *guard = Some(Arc::clone(&built));
        }
        built
    }

    fn sync_virtual_bin(&self) -> Vec<String> {
        let cli_cmds = self
            .cli_commands
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let cfg = VirtualBinConfig {
            engine_commands: self.executor.engine().registry().list_commands(),
            host_commands: cli_cmds.clone(),
            user_registered_tools: cli_cmds,
            register_shell_interpreters: self.register_shell_interpreters,
            enable_python: self.executor.enable_python(),
            enable_js: self.executor.enable_js(),
            os_available: false,
            os_distro: None,
        };
        let files = crate::virtual_bin::build_virtual_bin_files(&cfg);
        let commands: Vec<String> = files.keys().cloned().collect();
        if let Ok(mut mount) = self.mount_root.lock() {
            let _ = mount.mount_virtual_files("/usr/bin", files, 0o755);
        }
        commands
    }

    /// Synchronize and return the sorted list of all commands visible in `/usr/bin`.
    pub fn list_commands(&self) -> Vec<String> {
        self.sync_virtual_bin()
    }

    // ==================== Mounts & Copy-on-Write Overlays ====================

    /// Dynamically attach a host, memory, alias, or virtual mount into this session.
    pub fn mount(&self, spec: MountSpec) -> CoreResult<MountInfo> {
        let info = self
            .mounts
            .mount(&self.mount_root, spec, self.default_quota)?;
        // Refresh auto read-only virtual mount rules whenever mounts change (covers both
        // adding a virtual mount and replacing an existing virtual mount with a writable mount).
        self.refresh_fs_policy_for_virtual_mounts();
        self.audit_sink.emit(SessionAuditEvent::MountMounted {
            ts: now_ms(),
            mount_kind: info.kind.clone(),
            guest_path: info.guest_path.clone(),
            host_dir: info.host_dir.clone(),
            mode: info.mode.clone(),
        });
        Ok(info)
    }

    /// Dynamically unmount a previously mounted non-root guest path.
    pub fn unmount(&self, guest_path: &str) -> CoreResult<()> {
        let norm = self.mounts.unmount(&self.mount_root, guest_path)?;
        self.refresh_fs_policy_for_virtual_mounts();
        self.audit_sink.emit(SessionAuditEvent::MountUnmounted {
            ts: now_ms(),
            guest_path: norm,
        });
        Ok(())
    }

    /// List all tracked non-root mounts in this session.
    pub fn list_mounts(&self) -> Vec<MountInfo> {
        self.mounts.list()
    }

    /// Preview staged Copy-on-Write changes against a mounted host directory.
    pub fn overlay_diff(&self, guest_path: &str) -> CoreResult<Vec<DiffEntry>> {
        self.mounts.overlay_diff(guest_path)
    }

    /// Commit staged Copy-on-Write changes back to a mounted host directory.
    pub fn overlay_commit(
        &self,
        guest_path: &str,
        opts: OverlayCommitOptions,
    ) -> CoreResult<CommitResult> {
        self.mounts.overlay_commit(guest_path, opts)
    }

    /// Discard all staged Copy-on-Write changes on a mounted host overlay.
    pub fn overlay_discard(&self, guest_path: &str) -> CoreResult<()> {
        self.mounts.overlay_discard(guest_path)
    }

    /// Dynamically mount an external read-only host directory as a virtual stdlib layer
    /// (e.g. `/usr/lib/nanocell/ext/js`, `/usr/lib/nanocell/ext/py`, or custom library path).
    pub fn mount_external_stdlib(
        &self,
        mount_point: &str,
        host_dir: &std::path::Path,
    ) -> CoreResult<()> {
        let _ = self.mount(MountSpec::VirtualHostDir {
            guest_path: mount_point.to_string(),
            host_dir: host_dir.to_path_buf(),
        })?;
        Ok(())
    }

    // ==================== Network Policy ====================

    /// Hot-update the outbound network policy for subsequent executions in this session.
    pub fn set_network_policy(&self, policy: NetworkPolicy) {
        if let Ok(mut guard) = self.network_policy.write() {
            *guard = Arc::new(policy);
        }
    }

    pub fn network_policy(&self) -> Arc<NetworkPolicy> {
        self.network_policy
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(NetworkPolicy::default()))
    }

    // ==================== PTC, Staged Tools & Shell Commands ====================

    /// Register or update initial pre-registered (`preset: true`) PTC tool specifications.
    pub fn register_preset_ptc_tools(&self, mut specs: Vec<PtcToolSpec>) {
        for s in &mut specs {
            s.preset = true;
        }
        self.ptc_registry.upsert_specs(specs);
        self.sync_ptc_virtual_dir();
    }

    /// Parse and register/update PTC tools or MCP server bundles from JSON.
    pub fn register_ptc_tools_json(
        &self,
        raw_json: &str,
        opts: &PtcJsonParseOptions,
    ) -> CoreResult<usize> {
        let specs = parse_ptc_tools_json(raw_json, opts).map_err(CoreError::invalid_arg)?;
        let count = specs.len();
        self.register_ptc_tools(specs);
        Ok(count)
    }

    /// Parse and atomically replace all PTC tools from JSON.
    pub fn replace_ptc_tools_json(
        &self,
        raw_json: &str,
        opts: &PtcJsonParseOptions,
    ) -> CoreResult<usize> {
        let specs = parse_ptc_tools_json(raw_json, opts).map_err(CoreError::invalid_arg)?;
        let count = specs.len();
        self.replace_ptc_tools(specs);
        Ok(count)
    }

    /// Return a snapshot of current PTC tool call counts and recency weights.
    pub fn ptc_usage_snapshot(&self) -> PtcUsageSnapshot {
        self.ptc_registry.usage_snapshot()
    }

    /// Reset progressive-disclosure call counts and recency weights.
    pub fn reset_ptc_usage(&self) {
        self.ptc_registry.reset_usage();
    }

    /// Restore progressive-disclosure call counts and recency weights from a previously
    /// exported [`PtcUsageSnapshot`].
    pub fn restore_ptc_usage(&self, snapshot: PtcUsageSnapshot) {
        self.ptc_registry.restore_usage(snapshot);
    }

    /// Render the `ptc.all()` catalog for external/host callers (`"ts"` `.d.ts` or `"py"` `.pyi`).
    /// When `full` is `true`, expands every namespace and every tool without progressive-disclosure truncation.
    pub fn ptc_all(&self, language: &str, full: bool) -> String {
        let catalog = self.cached_ptc_catalog();
        let usage = self.ptc_registry.usage_snapshot();
        if language.eq_ignore_ascii_case("py") || language.eq_ignore_ascii_case("python") {
            catalog.render_py_all_with_mode(&usage, full)
        } else {
            catalog.render_ts_all_with_mode(&usage, full)
        }
    }

    /// Render the `ptc.list(namespace)` catalog for external/host callers (`"ts"` `.d.ts` or `"py"` `.pyi`).
    /// When `namespace` is `None` or empty, falls back to progressive-disclosure `ptc.all()`.
    pub fn ptc_list(&self, namespace: Option<&str>, language: &str) -> String {
        let catalog = self.cached_ptc_catalog();
        let usage = self.ptc_registry.usage_snapshot();
        if language.eq_ignore_ascii_case("py") || language.eq_ignore_ascii_case("python") {
            catalog.lookup_py_list(namespace, &usage)
        } else {
            catalog.lookup_ts_list(namespace, &usage)
        }
    }

    /// Register or update PTC tool specifications.
    pub fn register_ptc_tools(&self, specs: Vec<PtcToolSpec>) {
        self.ptc_registry.upsert_specs(specs);
        self.sync_ptc_virtual_dir();
    }

    /// Atomically replace all registered PTC tool specifications (empty `Vec` clears all).
    pub fn replace_ptc_tools(&self, specs: Vec<PtcToolSpec>) {
        self.ptc_registry.replace_specs(specs);
        self.sync_ptc_virtual_dir();
    }

    /// Remove specific PTC tools/namespaces, clear all specs, and/or reset usage stats.
    pub fn remove_ptc_tools(
        &self,
        names: &[String],
        namespaces: &[String],
        clear_all: bool,
        reset_usage: bool,
    ) {
        let mut changed = false;
        if clear_all {
            changed |= self.ptc_registry.clear_specs();
        } else {
            for ns in namespaces {
                if !self.ptc_registry.remove_namespace(ns).is_empty() {
                    changed = true;
                }
            }
            for name in names {
                if self.ptc_registry.remove_tool(name).is_some() {
                    changed = true;
                }
            }
        }
        if reset_usage {
            self.ptc_registry.reset_usage();
        }
        if changed {
            self.sync_ptc_virtual_dir();
        }
    }

    /// Set the callback invoked when sandbox code calls a registered PTC tool.
    pub fn set_ptc_handler(&self, handler: Option<PtcToolHandler>) {
        self.ptc_registry.set_handler(handler);
    }

    /// Load, reflect, and register a WASI 0.3 (`.wasm`) component exporting typed WIT
    /// interfaces as native Core Sandbox PTC tools on this session (automatically refreshes `~/nanocell/tools`).
    pub fn register_wasip3_ptc_file(
        &self,
        wasm_path: &std::path::Path,
        opts: WitPtcRegisterOptions,
    ) -> Result<(Vec<PtcToolSpec>, AotLoadStats), String> {
        let (comp, stats) = self
            .executor
            .engine()
            .load_wit_ptc_file(wasm_path, opts.load)
            .map_err(|e| format!("register_wasip3_ptc_file failed: {e:#}"))?;
        let specs = self
            .wit_ptc_registry
            .register_component(comp, opts.preset, opts.max_binary_input_bytes);
        self.sync_ptc_virtual_dir();
        Ok((specs, stats))
    }

    /// Load, reflect, and register an in-memory WASI 0.3 (`.wasm`) component exporting typed WIT
    /// interfaces as native Core Sandbox PTC tools on this session (automatically refreshes `~/nanocell/tools`).
    pub fn register_wasip3_ptc_bytes(
        &self,
        wasm_bytes: &[u8],
        opts: WitPtcRegisterOptions,
    ) -> Result<(Vec<PtcToolSpec>, AotLoadStats), String> {
        let (comp, stats) = self
            .executor
            .engine()
            .load_wit_ptc_bytes(wasm_bytes, opts.load)
            .map_err(|e| format!("register_wasip3_ptc_bytes failed: {e:#}"))?;
        let specs = self
            .wit_ptc_registry
            .register_component(comp, opts.preset, opts.max_binary_input_bytes);
        self.sync_ptc_virtual_dir();
        Ok((specs, stats))
    }

    /// Unregister all WIT-backed PTC tools belonging to `component_name`.
    pub fn unregister_wasip3_ptc_component(&self, component_name: &str) -> usize {
        let removed = self.wit_ptc_registry.unregister_component(component_name);
        if removed > 0 {
            self.sync_ptc_virtual_dir();
        }
        removed
    }

    /// Unregister all WIT-backed PTC tools belonging to `namespace`.
    pub fn unregister_wasip3_ptc_namespace(&self, namespace: &str) -> usize {
        let removed = self.wit_ptc_registry.unregister_namespace(namespace);
        if removed > 0 {
            self.sync_ptc_virtual_dir();
        }
        removed
    }

    /// Register or update staged external heavy tools.
    pub fn register_staged_tools(&self, specs: Vec<StagedToolSpec>) {
        self.staged_registry.upsert_specs(specs);
        self.sync_ptc_virtual_dir();
    }

    /// Atomically replace all registered staged external tools (empty `Vec` clears all).
    pub fn replace_staged_tools(&self, specs: Vec<StagedToolSpec>) {
        self.staged_registry.replace_specs(specs);
        self.sync_ptc_virtual_dir();
    }

    /// Remove specific staged external tool specifications by name.
    pub fn remove_staged_tools(&self, names: &[String]) {
        let mut changed = false;
        for name in names {
            if self.staged_registry.remove_tool(name) {
                changed = true;
            }
        }
        if changed {
            self.sync_ptc_virtual_dir();
        }
    }

    /// Clear all registered staged external tool specifications.
    pub fn clear_staged_tools(&self) {
        if self.staged_registry.clear() {
            self.sync_ptc_virtual_dir();
        }
    }

    /// Set the callback invoked by the staged external tool bridge after VFS export.
    pub fn set_staged_handler(&self, handler: Option<StagedToolHandler>) {
        self.staged_registry.set_handler(handler);
    }

    /// Set an optional fallback CLI handler for Shell Commands without modifying `/usr/bin` declarations.
    pub fn set_cli_handler(&self, handler: Option<HostCommandHandler>) {
        if let Ok(mut guard) = self.cli_handler.write() {
            *guard = handler;
        }
    }

    /// Set or clear the Shell Command handler together with the list of declared command names
    /// synchronized into the read-only virtual `/usr/bin` directory.
    pub fn set_cli_handler_with_commands(
        &self,
        commands: Vec<String>,
        handler: Option<HostCommandHandler>,
    ) {
        let effective_cmds = if handler.is_some() {
            commands
                .into_iter()
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty() && !c.contains('/'))
                .collect()
        } else {
            Vec::new()
        };
        if let Ok(mut guard) = self.cli_handler.write() {
            *guard = handler;
        }
        if let Ok(mut guard) = self.cli_commands.write() {
            *guard = effective_cmds;
        }
        let _ = self.sync_virtual_bin();
    }

    /// List all PTC + WIT-backed + staged external tool specs exposed in this session.
    pub fn all_tool_specs(&self) -> Vec<PtcToolSpec> {
        let mut specs = self.ptc_registry.list_specs();
        let mut seen: std::collections::HashSet<String> =
            specs.iter().map(PtcToolSpec::catalog_key).collect();
        for wit in self.wit_ptc_registry.list_ptc_specs() {
            if seen.insert(wit.catalog_key()) {
                specs.push(wit);
            }
        }
        for staged in self.staged_registry.list_ptc_specs() {
            if seen.insert(staged.catalog_key()) {
                specs.push(staged);
            }
        }
        specs
    }

    /// List dispatch names for all registered PTC and staged tools.
    pub fn ptc_list_dispatch_names(&self) -> Vec<String> {
        self.all_tool_specs()
            .into_iter()
            .map(|s| s.dispatch_name())
            .collect()
    }

    /// List active 2-tier namespaces across registered PTC and staged tools.
    pub fn ptc_list_namespaces(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for s in self.all_tool_specs() {
            let eff = s.effective_namespace().to_string();
            if seen.insert(eff.clone()) {
                out.push(eff);
            }
        }
        out
    }

    /// List tool specifications, optionally filtered by namespace (or its sanitized alias).
    pub fn ptc_list_specs(&self, namespace: Option<&str>) -> Vec<PtcToolSpec> {
        let filter = namespace.map(str::trim).filter(|s| !s.is_empty());
        let all = self.all_tool_specs();
        match filter {
            None => all,
            Some(ns) => all
                .into_iter()
                .filter(|s| {
                    let eff = s.effective_namespace();
                    eff == ns || crate::ptc::sanitize_identifier_alias(eff) == ns
                })
                .collect(),
        }
    }

    /// Render the progressive-disclosure `ptc.all()` catalog (`"ts"` or `"py"`).
    pub fn ptc_render_all(&self, language: &str) -> String {
        self.ptc_all(language, false)
    }

    /// Render the concrete `ptc.list(namespace)` declarations (`"ts"` or `"py"`).
    pub fn ptc_render_namespace(&self, namespace: &str, language: &str) -> String {
        self.ptc_list(Some(namespace), language)
    }

    /// Generate TypeScript or Python ambient stubs for all registered PTC & staged tools.
    pub fn generate_stubs(&self, language: &str) -> String {
        let specs = self.all_tool_specs();
        if language.eq_ignore_ascii_case("py") || language.eq_ignore_ascii_case("python") {
            generate_python_stubs(&specs)
        } else {
            generate_typescript_stubs(&specs)
        }
    }

    /// Generate the complete `<homeDir>/nanocell/tools` virtual file map.
    pub fn ptc_generate_files(&self) -> BTreeMap<String, String> {
        self.cached_ptc_catalog().files.clone()
    }

    /// Search all registered PTC, WIT-backed, and staged tools via BM25 (returns at most 8 hits).
    pub fn ptc_search_tools(
        &self,
        query: &str,
        opts: &crate::ptc::PtcSearchOptions,
    ) -> Vec<crate::ptc::PtcSearchMatch> {
        let catalog = self.cached_ptc_catalog();
        crate::ptc::search_ptc_tools(&catalog.specs, query, opts)
    }

    /// Render BM25 search hits in Agent-Native (`"agent"`), TypeScript (`"ts"`), or Python (`"py"`) format.
    pub fn ptc_render_search(
        &self,
        query: &str,
        opts: &crate::ptc::PtcSearchOptions,
        format: &str,
    ) -> String {
        let catalog = self.cached_ptc_catalog();
        crate::ptc::render_ptc_search_results(&catalog.specs, Some(&catalog), query, opts, format)
    }

    /// Export all registered PTC, WIT-backed, and staged tools as Claude Code `defer_loading` schemas.
    pub fn ptc_export_tool_schemas(
        &self,
        opts: &crate::ptc::PtcSchemaExportOptions,
    ) -> Vec<crate::ptc::PtcToolSchemaEntry> {
        let catalog = self.cached_ptc_catalog();
        crate::ptc::export_ptc_tool_schemas(&catalog.specs, opts)
    }

    /// Signal cancellation to all active executions and in-flight host tool callbacks
    /// in this session. Subsequent executions on the same session start with a fresh state.
    pub fn abort_all(&self) {
        let entries: Vec<ActiveExecEntry> = self
            .active_execs
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        for entry in entries {
            entry.cancel.cancel();
            entry.abort.abort();
        }
    }

    fn build_unified_ptc_handler(
        &self,
        vfs: SharedVfs,
        device_policy: Option<DevicePolicyChecker>,
        network_policy: Arc<NetworkPolicy>,
        exec_cancel: CancelToken,
    ) -> PtcToolHandler {
        let executor = Arc::clone(&self.executor);
        let default_mem = self.default_memory_limit_bytes;
        let staged = Arc::clone(&self.staged_registry);
        let wit_ptc = Arc::clone(&self.wit_ptc_registry);
        let ptc = Arc::clone(&self.ptc_registry);
        let audit = self.audit_sink.clone();
        Arc::new(move |mut req: PtcToolRequest| {
            let executor = Arc::clone(&executor);
            let vfs = Arc::clone(&vfs);
            let device_policy = device_policy.clone();
            let network_policy = Arc::clone(&network_policy);
            let staged = Arc::clone(&staged);
            let wit_ptc = Arc::clone(&wit_ptc);
            let ptc = Arc::clone(&ptc);
            let audit = audit.clone();
            let cancel = exec_cancel.child();
            Box::pin(async move {
                let t0 = Instant::now();
                let tool_label = req.tool.clone();
                let staged_key = if staged.has_tool(&req.tool) {
                    Some(req.tool.clone())
                } else if staged.has_tool(&req.name) {
                    Some(req.name.clone())
                } else {
                    None
                };
                if let Some(st_name) = staged_key {
                    ptc.usage_tracker()
                        .record_call(&format!("{}.{}", req.namespace, req.name));
                    let resp = staged
                        .try_execute_with_cancel(&vfs, &st_name, req.args, &req.cwd, Some(cancel))
                        .await;
                    if let Some(ref r) = resp {
                        audit.emit(SessionAuditEvent::PtcCall {
                            ts: now_ms(),
                            tool: tool_label,
                            ok: r.ok,
                            duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
                        });
                    }
                    return resp;
                }
                if let Some((wit_cat_key, wit_preset)) =
                    wit_ptc.resolve_spec_meta(&req.tool, &req.namespace, &req.name)
                {
                    if !wit_preset {
                        ptc.usage_tracker().record_call(&wit_cat_key);
                    }
                    req.cancel_token = cancel;
                    let abort = executor.engine().create_abort_handle();
                    let resp = wit_ptc
                        .try_execute(
                            executor.engine(),
                            vfs,
                            device_policy,
                            network_policy,
                            default_mem,
                            req,
                            abort,
                        )
                        .await;
                    if let Some(ref r) = resp {
                        audit.emit(SessionAuditEvent::PtcCall {
                            ts: now_ms(),
                            tool: tool_label,
                            ok: r.ok,
                            duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
                        });
                    }
                    return resp;
                }
                if ptc.has_tool(&req.tool) {
                    req.cancel_token = cancel;
                    let resp = ptc.invoke(req).await;
                    if let Some(ref r) = resp {
                        audit.emit(SessionAuditEvent::PtcCall {
                            ts: now_ms(),
                            tool: tool_label,
                            ok: r.ok,
                            duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
                        });
                    }
                    return resp;
                }
                // Return `None` for unregistered names so CLI fallback & Bash POSIX `127` work.
                None
            })
        })
    }

    fn build_audited_cli_handler(&self) -> Option<HostCommandHandler> {
        let inner = self.cli_handler.read().ok().and_then(|g| g.clone())?;
        let audit = self.audit_sink.clone();
        Some(Arc::new(move |req: HostCommandRequest| {
            let inner = Arc::clone(&inner);
            let audit = audit.clone();
            let cmd = req.command.clone();
            let args = req.args.clone();
            Box::pin(async move {
                let t0 = Instant::now();
                let resp = inner(req).await;
                if let Some(ref r) = resp {
                    audit.emit(SessionAuditEvent::ToolCall {
                        ts: now_ms(),
                        command: cmd,
                        args,
                        exit_code: r.exit_code,
                        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    });
                }
                resp
            })
        }))
    }

    // ==================== Execution ====================

    /// Execute code or a shell script returning raw binary-safe stdout/stderr buffers and
    /// structured execution metadata, with optional live chunk streaming callbacks.
    pub async fn exec_raw(
        &self,
        req: SessionExecRequest,
        stdin_bytes: Vec<u8>,
        abort: Option<CombinedAbortHandle>,
        on_stdout_chunk: Option<OutputChunkCallback>,
        on_stderr_chunk: Option<OutputChunkCallback>,
    ) -> CoreResult<SessionExecRawResult> {
        let cwd = match req.cwd.as_deref() {
            Some(c) => resolve_vfs_path(&self.work_dir, c)
                .map_err(|e| CoreError::invalid_arg(format!("invalid cwd '{c}': {e}")))?,
            None => self.work_dir.clone(),
        };
        let capture_output = req.capture_output;
        let max_output = if capture_output {
            req.max_output_bytes.unwrap_or(self.default_max_output_bytes)
        } else {
            0
        };
        // Normalize `timeout_ms`: `Some(0)` disables timeout uniformly across runtimes;
        // `None` applies the 60s default.
        let effective_timeout_ms = match req.timeout_ms {
            Some(0) => None,
            Some(ms) => Some(ms),
            None => Some(60_000),
        };

        let (exec_vfs, exec_device_policy) = match req.fs_policy_override.as_ref() {
            Some(override_policy) => self.build_scoped_vfs(override_policy)?,
            None => (self.build_live_vfs(), Some(self.build_live_device_policy())),
        };

        let net_policy = match req.network_policy_override {
            Some(p) => Arc::new(p),
            None => self.network_policy(),
        };

        let ptc_catalog = self.cached_ptc_catalog();
        let ptc_usage = self.ptc_registry.usage_tracker();
        let effective_abort = abort.unwrap_or_else(|| CombinedAbortHandle {
            script: ScriptAbortHandle::new(),
            engine: self.executor.engine().create_abort_handle(),
        });
        let exec_cancel = CancelToken::new().with_parent_abort(&effective_abort.script);
        let exec_id = self.next_exec_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = self.active_execs.lock() {
            g.insert(
                exec_id,
                ActiveExecEntry {
                    abort: effective_abort.clone(),
                    cancel: exec_cancel.clone(),
                },
            );
        }
        let _active_guard = ActiveExecGuard {
            active_execs: Arc::clone(&self.active_execs),
            exec_id,
            cancel: exec_cancel.clone(),
        };
        let unified_ptc = self.build_unified_ptc_handler(
            Arc::clone(&exec_vfs),
            exec_device_policy.clone(),
            Arc::clone(&net_policy),
            exec_cancel.clone(),
        );
        let cli_handler = self.build_audited_cli_handler();
        let cli_cmds_snapshot = self
            .cli_commands
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut exec_env = req.env;
        exec_env
            .entry("HOME".to_string())
            .or_insert_with(|| self.home_dir.clone());
        exec_env
            .entry("TMPDIR".to_string())
            .or_insert_with(|| "/tmp".to_string());
        if let Some(ref tz) = self.timezone {
            exec_env
                .entry("TZ".to_string())
                .or_insert_with(|| tz.clone());
        }

        let runtime_label = match req.runtime {
            ExecRuntime::Ts => "ts",
            ExecRuntime::Js => "js",
            ExecRuntime::Py => "py",
            ExecRuntime::Auto | ExecRuntime::Bash => "bash",
        };
        self.audit_sink.emit(SessionAuditEvent::ExecStart {
            ts: now_ms(),
            runtime: runtime_label.to_string(),
            cwd: cwd.clone(),
        });

        match req.runtime {
            ExecRuntime::Ts | ExecRuntime::Js | ExecRuntime::Py => {
                let default_file = match req.runtime {
                    ExecRuntime::Ts => "main.ts",
                    ExecRuntime::Js => "main.js",
                    _ => "main.py",
                };
                let filename = req.filename.unwrap_or_else(|| default_file.to_string());
                let mut argv = Vec::with_capacity(1 + req.args.len());
                argv.push(filename.clone());
                argv.extend(req.args);
                let mut snap_guard = AtomicSnapshotGuard::enter(&exec_vfs, req.atomic)?;
                let script_vfs: Arc<dyn InProcessVfsOps> =
                    Arc::new(SharedVfsInProcessAdapter(Arc::clone(&exec_vfs)));
                let stdin_text = String::from_utf8_lossy(&stdin_bytes).into_owned();
                let eff_mem_opt = req.memory_limit_bytes.or(self.default_memory_limit_bytes);

                let script_out: Result<ScriptExecOutcome, String> = match req.runtime {
                    ExecRuntime::Ts | ExecRuntime::Js => {
                        let qjs_opts = req.quickjs.unwrap_or_default();
                        self.executor
                            .exec_js_with_catalog(
                                req.code,
                                script_vfs,
                                QuickJsExecOptions {
                                    language: runtime_label.to_string(),
                                    cwd,
                                    filename,
                                    env: exec_env,
                                    stdin: stdin_text,
                                    argv,
                                    ptc_tool_names: Vec::new(),
                                    ptc_specs: Vec::new(),
                                    ptc_usage: Some(ptc_usage),
                                    record_usage_on_dispatch: false,
                                    ptc_tools_display_dir: "~/nanocell/tools".to_string(),
                                    timeout_ms: effective_timeout_ms,
                                    memory_limit_bytes: eff_mem_opt
                                        .unwrap_or(DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES),
                                    max_stack_size_bytes: qjs_opts
                                        .max_stack_size_bytes
                                        .unwrap_or(DEFAULT_QUICKJS_MAX_STACK_BYTES),
                                    max_output_bytes: max_output,
                                    on_stdout_chunk,
                                    on_stderr_chunk,
                                    ptc_handler: Some(unified_ptc),
                                    abort_handle: Some(effective_abort.script.clone()),
                                    allow_network: net_policy.allow_network,
                                    network_policy: Some(net_policy),
                                    network_blocks: None,
                                    wrap_async_iife: qjs_opts.wrap_async_iife.unwrap_or(true),
                                },
                                Some(ptc_catalog),
                            )
                            .await
                            .map(ScriptExecOutcome::from_quickjs)
                    }
                    ExecRuntime::Py => {
                        let monty_opts = req.monty.unwrap_or_default();
                        let py_deadline = effective_timeout_ms
                            .filter(|&ms| ms > 0)
                            .map(|ms| {
                                std::time::Instant::now() + std::time::Duration::from_millis(ms)
                            });
                        let py_net_blocks =
                            Arc::new(nanocell_engine::NetworkBlockTracker::default());
                        let bridge_cfg = ShellBridgeConfig {
                            ptc_tool_names: Vec::new(),
                            ptc_specs: Vec::new(),
                            ptc_usage: Some(Arc::clone(&ptc_usage)),
                            record_usage_on_dispatch: false,
                            ptc_tools_display_dir: "~/nanocell/tools".to_string(),
                            ptc_handler: Some(Arc::clone(&unified_ptc)),
                            monty_memory_limit_bytes: eff_mem_opt,
                            quickjs_memory_limit_bytes: eff_mem_opt,
                            engine: Some(Arc::downgrade(self.executor.engine())),
                            subprocess_depth: 0,
                        };
                        let subprocess_handler = Some(
                            crate::py_subprocess::make_engine_subprocess_handler_with_context(
                                crate::py_subprocess::EngineSubprocessContext {
                                    engine: Arc::downgrade(self.executor.engine()),
                                    vfs: Arc::clone(&exec_vfs),
                                    network_policy: Arc::clone(&net_policy),
                                    network_blocks: Some(Arc::clone(&py_net_blocks)),
                                    parent_abort: effective_abort.script.flag(),
                                    parent_abort_handle: Some(effective_abort.script.clone()),
                                    parent_deadline: py_deadline,
                                    max_output_bytes: max_output,
                                    max_open_handles: Some(
                                        req.max_open_handles
                                            .unwrap_or(self.default_max_open_handles),
                                    ),
                                    memory_limit_bytes: eff_mem_opt,
                                    device_policy: exec_device_policy.clone(),
                                    devices: Some(self.current_devices()),
                                    host_handler: cli_handler.clone(),
                                    cli_commands: cli_cmds_snapshot,
                                    bridge_cfg: Some(bridge_cfg),
                                    ptc_catalog: Some(Arc::clone(&ptc_catalog)),
                                    enable_python: self.executor.enable_python(),
                                    enable_js: self.executor.enable_js(),
                                    register_shell_interpreters: self.register_shell_interpreters,
                                    depth: 0,
                                },
                            ),
                        );
                        self.executor
                            .exec_py_with_catalog(
                                req.code,
                                script_vfs,
                                MontyExecOptions {
                                    cwd,
                                    script_name: filename,
                                    env: exec_env,
                                    stdin: stdin_text,
                                    argv,
                                    inputs_json: monty_opts.inputs_json,
                                    ptc_tool_names: Vec::new(),
                                    ptc_specs: Vec::new(),
                                    ptc_usage: Some(ptc_usage),
                                    record_usage_on_dispatch: false,
                                    ptc_tools_display_dir: "~/nanocell/tools".to_string(),
                                    timeout_ms: effective_timeout_ms,
                                    memory_limit_bytes: eff_mem_opt
                                        .unwrap_or(DEFAULT_MONTY_MEMORY_LIMIT_BYTES),
                                    max_recursion_depth: monty_opts
                                        .max_recursion_depth
                                        .unwrap_or(DEFAULT_MONTY_MAX_RECURSION_DEPTH),
                                    max_output_bytes: max_output,
                                    on_stdout_chunk,
                                    on_stderr_chunk,
                                    ptc_handler: Some(unified_ptc),
                                    subprocess_handler,
                                    abort_handle: Some(effective_abort.script.clone()),
                                    allow_network: net_policy.allow_network,
                                    network_policy: Some(net_policy),
                                    network_blocks: Some(py_net_blocks),
                                },
                                Some(ptc_catalog),
                            )
                            .await
                            .map(ScriptExecOutcome::from_monty)
                    }
                    _ => unreachable!(),
                };

                exec_cancel.cancel();
                let res = match script_out {
                    Ok(r) => {
                        let should_rb = r.timed_out
                            || r.aborted
                            || (req.rollback_on_non_zero_exit && r.exit_code != 0);
                        snap_guard.finish(should_rb);
                        r
                    }
                    Err(e) => {
                        snap_guard.finish(true);
                        return Err(CoreError::runtime(e));
                    }
                };
                self.emit_script_exec_audit(
                    runtime_label,
                    res.exit_code,
                    res.timed_out,
                    res.aborted,
                    effective_timeout_ms,
                    res.duration_ms,
                    res.network_blocked_count,
                    &res.network_blocked_targets,
                );
                let (stdout_bytes, stderr_bytes, stdout_truncated, stderr_truncated) =
                    if capture_output {
                        (
                            res.stdout.into_bytes(),
                            res.stderr.into_bytes(),
                            res.stdout_truncated,
                            res.stderr_truncated,
                        )
                    } else {
                        (Vec::new(), Vec::new(), false, false)
                    };
                Ok(SessionExecRawResult {
                    meta: SessionExecMeta {
                        runtime: runtime_label.to_string(),
                        exit_code: res.exit_code,
                        value_json: res.value_json,
                        error: res.error,
                        stdout_truncated,
                        stderr_truncated,
                        timed_out: res.timed_out,
                        aborted: res.aborted,
                        duration_ms: res.duration_ms,
                        peak_open_handles: 0,
                        leaked_handles_after_teardown: 0,
                        network_blocked_count: res.network_blocked_count,
                        network_blocked_targets: res.network_blocked_targets,
                        escalation_hint: res.escalation_hint.map(|h| h.as_str().to_string()),
                    },
                    stdout_bytes,
                    stderr_bytes,
                })
            }
            ExecRuntime::Auto | ExecRuntime::Bash => {
                let eff_mem_opt = req.memory_limit_bytes.or(self.default_memory_limit_bytes);
                let bridge_cfg = ShellBridgeConfig {
                    ptc_tool_names: Vec::new(),
                    ptc_specs: Vec::new(),
                    ptc_usage: Some(ptc_usage),
                    record_usage_on_dispatch: false,
                    ptc_tools_display_dir: "~/nanocell/tools".to_string(),
                    ptc_handler: Some(unified_ptc),
                    monty_memory_limit_bytes: eff_mem_opt,
                    quickjs_memory_limit_bytes: eff_mem_opt,
                    engine: Some(Arc::downgrade(self.executor.engine())),
                    subprocess_depth: 0,
                };
                let bridge_extra = ShellBridgeExtra {
                    enable_python: self.executor.enable_python(),
                    enable_js: self.executor.enable_js(),
                    register_shell_interpreters: self.register_shell_interpreters,
                    host_handler: cli_handler.clone(),
                    cli_commands: cli_cmds_snapshot.clone(),
                    ptc_catalog: Some(ptc_catalog),
                };

                let mut native_commands = HashMap::new();
                if !self.register_shell_interpreters {
                    for &cmd in PYTHON_BRIDGE_COMMANDS
                        .iter()
                        .chain(QUICKJS_BRIDGE_COMMANDS.iter())
                    {
                        native_commands.insert(cmd.to_string(), None);
                    }
                } else {
                    // Host-registered Shell Commands override built-in interpreter names.
                    for cmd in &cli_cmds_snapshot {
                        if PYTHON_BRIDGE_COMMANDS.contains(&cmd.as_str())
                            || QUICKJS_BRIDGE_COMMANDS.contains(&cmd.as_str())
                        {
                            native_commands.insert(cmd.clone(), None);
                        }
                    }
                }

                // Keep a tiny diagnostic stderr buffer even when `capture_output` is `false` so
                // structured Core -> OS Sandbox escalation hints still work for streaming callers
                // (captured bytes are discarded below before returning).
                const ESCALATION_DIAGNOSTIC_CAPTURE_BYTES: usize = 4096;
                let exec_opts = ExecOptions {
                    args: req.args,
                    cwd,
                    env: exec_env,
                    stdin: stdin_bytes,
                    timeout_ms: effective_timeout_ms,
                    abort_handle: Some(effective_abort.engine.clone()),
                    max_output_bytes: if capture_output {
                        max_output
                    } else {
                        ESCALATION_DIAGNOSTIC_CAPTURE_BYTES
                    },
                    max_open_handles: req
                        .max_open_handles
                        .unwrap_or(self.default_max_open_handles),
                    memory_limit_bytes: eff_mem_opt,
                    atomic: req.atomic,
                    rollback_on_non_zero_exit: req.rollback_on_non_zero_exit,
                    on_stdout_chunk,
                    on_stderr_chunk,
                    on_audit: Some(
                        self.audit_sink
                            .engine_callback("bash".to_string(), effective_timeout_ms),
                    ),
                    devices: Some(self.current_devices()),
                    device_policy: exec_device_policy,
                    host_handler: cli_handler,
                    native_commands,
                    network_policy: Some(net_policy),
                    ..ExecOptions::default()
                };
                let res = self
                    .executor
                    .exec_bash_raw_with_extra(
                        exec_vfs,
                        &req.code,
                        exec_opts,
                        Some(bridge_cfg),
                        bridge_extra,
                    )
                    .await
                    .map_err(|e| CoreError::runtime(format!("bash execution failed: {e}")))?;
                exec_cancel.cancel();

                if res.network_blocked_count > 0 {
                    self.audit_sink.emit(SessionAuditEvent::NetworkBlocked {
                        ts: now_ms(),
                        runtime: "bash".to_string(),
                        count: res.network_blocked_count,
                        targets: res.network_blocked_targets.clone(),
                    });
                }

                let (stdout_bytes, stderr_bytes, stdout_truncated, stderr_truncated) =
                    if capture_output {
                        (
                            res.stdout_bytes,
                            res.stderr_bytes,
                            res.stdout_truncated,
                            res.stderr_truncated,
                        )
                    } else {
                        (Vec::new(), Vec::new(), false, false)
                    };

                Ok(SessionExecRawResult {
                    meta: SessionExecMeta {
                        runtime: "bash".to_string(),
                        exit_code: res.exit_code,
                        value_json: None,
                        error: None,
                        stdout_truncated,
                        stderr_truncated,
                        timed_out: res.timed_out,
                        aborted: res.aborted,
                        duration_ms: res.stats.duration_ms,
                        peak_open_handles: res.stats.peak_open_handles,
                        leaked_handles_after_teardown: res.stats.leaked_handles_after_teardown,
                        network_blocked_count: res.network_blocked_count,
                        network_blocked_targets: res.network_blocked_targets,
                        escalation_hint: res.escalation_hint.map(|h| h.as_str().to_string()),
                    },
                    stdout_bytes,
                    stderr_bytes,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_script_exec_audit(
        &self,
        runtime: &str,
        exit_code: i32,
        timed_out: bool,
        aborted: bool,
        timeout_ms: Option<u64>,
        duration_ms: f64,
        net_blocked_count: usize,
        net_blocked_targets: &[String],
    ) {
        let ts = now_ms();
        if timed_out {
            self.audit_sink.emit(SessionAuditEvent::ExecTimeout {
                ts,
                runtime: runtime.to_string(),
                timeout_ms: timeout_ms.unwrap_or(0),
                duration_ms,
            });
        } else if aborted {
            self.audit_sink.emit(SessionAuditEvent::ExecAbort {
                ts,
                runtime: runtime.to_string(),
                duration_ms,
            });
        } else {
            self.audit_sink.emit(SessionAuditEvent::ExecEnd {
                ts,
                runtime: runtime.to_string(),
                exit_code,
                duration_ms,
            });
        }
        if net_blocked_count > 0 {
            self.audit_sink.emit(SessionAuditEvent::NetworkBlocked {
                ts,
                runtime: runtime.to_string(),
                count: net_blocked_count,
                targets: net_blocked_targets.to_vec(),
            });
        }
    }

    /// Execute code or a shell script and return UTF-8 strings (convenience wrapper over [`Self::exec_raw`]).
    pub async fn exec(
        &self,
        req: SessionExecRequest,
        stdin_bytes: Vec<u8>,
        abort: Option<CombinedAbortHandle>,
    ) -> CoreResult<SessionExecResult> {
        let raw = self.exec_raw(req, stdin_bytes, abort, None, None).await?;
        Ok(SessionExecResult {
            runtime: raw.meta.runtime,
            exit_code: raw.meta.exit_code,
            stdout: String::from_utf8_lossy(&raw.stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&raw.stderr_bytes).into_owned(),
            value_json: raw.meta.value_json,
            error: raw.meta.error,
            stdout_truncated: raw.meta.stdout_truncated,
            stderr_truncated: raw.meta.stderr_truncated,
            timed_out: raw.meta.timed_out,
            aborted: raw.meta.aborted,
            duration_ms: raw.meta.duration_ms,
            network_blocked_count: raw.meta.network_blocked_count,
            network_blocked_targets: raw.meta.network_blocked_targets,
            escalation_hint: raw.meta.escalation_hint,
        })
    }

    // ==================== Composite Snapshots, Transactions, Revisions & GC ====================

    pub fn snapshot_create(&self, label: Option<&str>) -> CoreResult<SnapshotInfo> {
        self.with_vfs(true, |vfs| vfs.snapshot(label))
    }

    pub fn snapshot_list(&self) -> CoreResult<Vec<SnapshotInfo>> {
        self.with_vfs(true, |vfs| vfs.list_snapshots())
    }

    pub fn snapshot_rollback(&self, snapshot_id: &str) -> CoreResult<()> {
        if snapshot_id.trim().is_empty() {
            return Err(CoreError::invalid_arg("snapshotId cannot be empty"));
        }
        self.with_vfs(true, |vfs| vfs.rollback(snapshot_id))
    }

    pub fn snapshot_diff(
        &self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> CoreResult<Vec<DiffEntry>> {
        if from_snapshot_id.trim().is_empty() {
            return Err(CoreError::invalid_arg("fromSnapshotId cannot be empty"));
        }
        self.with_vfs(true, |vfs| vfs.diff(from_snapshot_id, to_snapshot_id))
    }

    pub fn snapshot_delete(&self, snapshot_id: &str) -> CoreResult<()> {
        if snapshot_id.trim().is_empty() {
            return Err(CoreError::invalid_arg("snapshotId cannot be empty"));
        }
        self.with_vfs(true, |vfs| vfs.delete_snapshot(snapshot_id))
    }

    pub fn vfs_begin_tx(&self) -> CoreResult<()> {
        self.with_vfs(true, |vfs| vfs.begin_tx())
    }

    pub fn vfs_commit_tx(&self) -> CoreResult<()> {
        self.with_vfs(true, |vfs| vfs.commit_tx())
    }

    pub fn vfs_rollback_tx(&self) -> CoreResult<()> {
        self.with_vfs(true, |vfs| vfs.rollback_tx())
    }

    pub fn vfs_rev(&self) -> CoreResult<i64> {
        self.with_vfs(true, |vfs| vfs.get_rev())
    }

    pub fn vfs_changes_since(&self, since_rev: i64) -> CoreResult<Vec<VfsChange>> {
        self.with_vfs(true, |vfs| vfs.get_changes_since(since_rev))
    }

    pub fn vfs_gc(&self) -> CoreResult<GcResult> {
        self.with_vfs(true, |vfs| vfs.gc())
    }

    // ==================== VFS Facade (Policy-Enforced & Privileged) ====================

    fn with_policy_vfs_raw<T>(&self, f: impl FnOnce(&mut dyn Vfs) -> VfsResult<T>) -> VfsResult<T> {
        let mut pvfs = PolicyVfs::with_shared_policy(
            SharedVfsHandle(Arc::clone(&self.mount_root)),
            Arc::clone(&self.live_policy),
            Some(Arc::clone(&self.vfs_audit_cb)),
        );
        f(&mut pvfs)
    }

    fn with_policy_path<T>(
        &self,
        path: &str,
        f: impl FnOnce(&mut dyn Vfs, &str) -> VfsResult<T>,
    ) -> VfsResult<T> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_policy_vfs_raw(|vfs| f(vfs, &full))
    }

    fn with_vfs<T>(
        &self,
        privileged: bool,
        f: impl FnOnce(&mut dyn Vfs) -> VfsResult<T>,
    ) -> CoreResult<T> {
        if privileged {
            let mut guard = self
                .mount_root
                .lock()
                .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
            Ok(f(&mut *guard)?)
        } else {
            Ok(self.with_policy_vfs_raw(f)?)
        }
    }

    pub fn vfs_read_file_ex(&self, path: &str, privileged: bool) -> CoreResult<Vec<u8>> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| vfs.read_file(&full))
    }

    pub fn vfs_read_range_ex(
        &self,
        path: &str,
        offset: u64,
        max_len: usize,
        privileged: bool,
    ) -> CoreResult<Vec<u8>> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| vfs.read_at(&full, offset, max_len))
    }

    pub fn vfs_write_file_ex(
        &self,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
        recursive: bool,
        append: bool,
        privileged: bool,
    ) -> CoreResult<()> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        let effective_mode = mode.filter(|&m| m != 0);
        self.with_vfs(privileged, |vfs| {
            if append && vfs.exists(&full) {
                vfs.append_file(&full, data)
            } else {
                vfs.write_file(
                    &full,
                    data,
                    WriteFileOptions {
                        recursive,
                        mode: effective_mode,
                    },
                )
            }
        })
    }

    pub fn vfs_write_range_ex(
        &self,
        path: &str,
        offset: u64,
        data: &[u8],
        privileged: bool,
    ) -> CoreResult<usize> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| vfs.write_at(&full, offset, data))
    }

    pub fn vfs_truncate_ex(&self, path: &str, length: u64, privileged: bool) -> CoreResult<()> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| vfs.truncate(&full, length))
    }

    pub fn vfs_stat_ex(
        &self,
        path: &str,
        follow_symlinks: bool,
        privileged: bool,
    ) -> CoreResult<VfsStat> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| {
            if follow_symlinks {
                vfs.stat(&full)
            } else {
                vfs.lstat(&full)
            }
        })
    }

    pub fn vfs_exists_ex(&self, path: &str, privileged: bool) -> CoreResult<bool> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| Ok(vfs.exists(&full)))
    }

    pub fn vfs_list_dir_ex(&self, path: &str, privileged: bool) -> CoreResult<Vec<VfsDirent>> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| vfs.readdir(&full))
    }

    pub fn vfs_mkdir_ex(
        &self,
        path: &str,
        mode: Option<u32>,
        recursive: bool,
        privileged: bool,
    ) -> CoreResult<()> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        let effective_mode = mode.filter(|&m| m != 0);
        self.with_vfs(privileged, |vfs| {
            vfs.mkdir(
                &full,
                MkdirOptions {
                    recursive,
                    mode: effective_mode,
                },
            )
        })
    }

    pub fn vfs_remove_ex(
        &self,
        path: &str,
        recursive: bool,
        force: bool,
        dir_only: bool,
        file_only: bool,
        privileged: bool,
    ) -> CoreResult<()> {
        if dir_only && file_only {
            return Err(CoreError::invalid_arg(
                "cannot combine DIR_ONLY and FILE_ONLY flags",
            ));
        }
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| {
            if dir_only {
                match vfs.rmdir(&full, recursive) {
                    Ok(()) => Ok(()),
                    Err(e) if force && e.is_code(VfsErrorCode::Enoent) => Ok(()),
                    Err(e) => Err(e),
                }
            } else if file_only {
                match vfs.unlink(&full) {
                    Ok(()) => Ok(()),
                    Err(e) if force && e.is_code(VfsErrorCode::Enoent) => Ok(()),
                    Err(e) => Err(e),
                }
            } else {
                vfs.rm(&full, RmOptions { recursive, force })
            }
        })
    }

    pub fn vfs_rename_ex(
        &self,
        old_path: &str,
        new_path: &str,
        privileged: bool,
    ) -> CoreResult<()> {
        let old_full = resolve_vfs_path(&self.work_dir, old_path)?;
        let new_full = resolve_vfs_path(&self.work_dir, new_path)?;
        self.with_vfs(privileged, |vfs| vfs.rename(&old_full, &new_full))
    }

    pub fn vfs_copy_ex(&self, src_path: &str, dst_path: &str, privileged: bool) -> CoreResult<()> {
        let src_full = resolve_vfs_path(&self.work_dir, src_path)?;
        let dst_full = resolve_vfs_path(&self.work_dir, dst_path)?;
        self.with_vfs(privileged, |vfs| vfs.copy_file(&src_full, &dst_full))
    }

    pub fn vfs_chmod_ex(&self, path: &str, mode: u32, privileged: bool) -> CoreResult<()> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| vfs.chmod(&full, mode))
    }

    pub fn vfs_utimes_ex(
        &self,
        path: &str,
        atime_ms: i64,
        mtime_ms: i64,
        privileged: bool,
    ) -> CoreResult<()> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| vfs.utimes(&full, atime_ms, mtime_ms))
    }

    pub fn vfs_link_ex(
        &self,
        target_or_existing: &str,
        link_path: &str,
        symlink: bool,
        privileged: bool,
    ) -> CoreResult<()> {
        let link_full = resolve_vfs_path(&self.work_dir, link_path)?;
        if symlink {
            if target_or_existing.is_empty() || target_or_existing.contains('\0') {
                return Err(CoreError::invalid_arg("invalid symlink target"));
            }
            self.with_vfs(privileged, |vfs| vfs.symlink(target_or_existing, &link_full))
        } else {
            let existing_full = resolve_vfs_path(&self.work_dir, target_or_existing)?;
            self.with_vfs(privileged, |vfs| vfs.link(&existing_full, &link_full))
        }
    }

    pub fn vfs_readlink_ex(&self, path: &str, privileged: bool) -> CoreResult<String> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| vfs.readlink(&full))
    }

    pub fn vfs_realpath_ex(&self, path: &str, privileged: bool) -> CoreResult<String> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        self.with_vfs(privileged, |vfs| vfs.realpath(&full))
    }

    /// Bulk-write seed files atomically into the sandbox filesystem (creating parent directories
    /// automatically). Relative `baseDir` values resolve against `self.work_dir`.
    pub fn vfs_seed(&self, req: SeedFilesRequest) -> CoreResult<()> {
        let base_dir = match req.base_dir.as_deref() {
            Some(b) => resolve_vfs_path(&self.work_dir, b)
                .map_err(|e| CoreError::invalid_arg(format!("invalid baseDir '{b}': {e}")))?,
            None => self.work_dir.clone(),
        };
        let mut decoded = Vec::with_capacity(req.files.len());
        for (raw_path, entry) in req.files {
            let target = resolve_vfs_path(&base_dir, &raw_path)?;
            let (bytes, mode) = entry.into_bytes_and_mode()?;
            decoded.push((target, bytes, mode));
        }
        self.with_vfs(req.privileged, |vfs| {
            vfs.begin_tx()?;
            for (target, bytes, mode) in &decoded {
                if let Err(err) = vfs.write_file(
                    target,
                    bytes,
                    WriteFileOptions {
                        recursive: true,
                        mode: *mode,
                    },
                ) {
                    let _ = vfs.rollback_tx();
                    return Err(err);
                }
            }
            vfs.commit_tx()
        })
    }

    // Policy-enforced convenience VFS helpers for direct Rust callers.

    pub fn vfs_write_file(&self, path: &str, data: &[u8], recursive: bool) -> VfsResult<()> {
        self.with_policy_path(path, |vfs, full| {
            vfs.write_file(full, data, WriteFileOptions { recursive, mode: None })
        })
    }

    pub fn vfs_read_file(&self, path: &str) -> VfsResult<Vec<u8>> {
        self.with_policy_path(path, |vfs, full| vfs.read_file(full))
    }

    /// Read at most `max_len` bytes starting at `offset` from a VFS file without loading the
    /// entire file into memory. Returns an empty `Vec` when `offset >= file_size` or `max_len == 0`.
    pub fn vfs_read_range(&self, path: &str, offset: u64, max_len: usize) -> VfsResult<Vec<u8>> {
        self.with_policy_path(path, |vfs, full| vfs.read_at(full, offset, max_len))
    }

    pub fn vfs_stat(&self, path: &str) -> VfsResult<VfsStat> {
        self.with_policy_path(path, |vfs, full| vfs.stat(full))
    }

    pub fn vfs_list_dir(&self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        self.with_policy_path(path, |vfs, full| vfs.readdir(full))
    }

    pub fn vfs_mkdir(&self, path: &str, recursive: bool) -> VfsResult<()> {
        self.with_policy_path(path, |vfs, full| {
            vfs.mkdir(full, MkdirOptions { recursive, mode: None })
        })
    }

    pub fn vfs_rm(&self, path: &str, recursive: bool, force: bool) -> VfsResult<()> {
        self.with_policy_path(path, |vfs, full| vfs.rm(full, RmOptions { recursive, force }))
    }
}

struct ScriptExecOutcome {
    exit_code: i32,
    value_json: Option<String>,
    error: Option<String>,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
    timed_out: bool,
    aborted: bool,
    duration_ms: f64,
    network_blocked_count: usize,
    network_blocked_targets: Vec<String>,
    escalation_hint: Option<nanocell_engine::EscalationHint>,
}

impl ScriptExecOutcome {
    fn from_quickjs(r: crate::quickjs::QuickJsExecResult) -> Self {
        Self {
            exit_code: r.exit_code,
            value_json: r.value_json,
            error: r.error,
            stdout: r.stdout,
            stderr: r.stderr,
            stdout_truncated: r.stdout_truncated,
            stderr_truncated: r.stderr_truncated,
            timed_out: r.timed_out,
            aborted: r.aborted,
            duration_ms: r.duration_ms,
            network_blocked_count: r.network_blocked_count,
            network_blocked_targets: r.network_blocked_targets,
            escalation_hint: r.escalation_hint,
        }
    }

    fn from_monty(r: crate::monty::MontyExecResult) -> Self {
        Self {
            exit_code: r.exit_code,
            value_json: r.value_json,
            error: r.error,
            stdout: r.stdout,
            stderr: r.stderr,
            stdout_truncated: r.stdout_truncated,
            stderr_truncated: r.stderr_truncated,
            timed_out: r.timed_out,
            aborted: r.aborted,
            duration_ms: r.duration_ms,
            network_blocked_count: r.network_blocked_count,
            network_blocked_targets: r.network_blocked_targets,
            escalation_hint: r.escalation_hint,
        }
    }
}

struct ActiveExecGuard {
    active_execs: Arc<Mutex<BTreeMap<u64, ActiveExecEntry>>>,
    exec_id: u64,
    cancel: CancelToken,
}

impl Drop for ActiveExecGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Ok(mut g) = self.active_execs.lock() {
            g.remove(&self.exec_id);
        }
    }
}

/// RAII atomic snapshot guard that rolls back and deletes the temporary snapshot if the
/// owning execution future is dropped before completing.
struct AtomicSnapshotGuard {
    vfs: SharedVfs,
    snap_id: Option<String>,
}

impl AtomicSnapshotGuard {
    fn enter(vfs: &SharedVfs, atomic: bool) -> CoreResult<Self> {
        if !atomic {
            return Ok(Self {
                vfs: Arc::clone(vfs),
                snap_id: None,
            });
        }
        let mut g = vfs
            .lock()
            .map_err(|_| CoreError::runtime("VFS lock poisoned"))?;
        let snap = g.snapshot(Some("__nanocell_script_atomic"))?;
        Ok(Self {
            vfs: Arc::clone(vfs),
            snap_id: Some(snap.id),
        })
    }

    fn finish(&mut self, rollback: bool) {
        let Some(id) = self.snap_id.take() else {
            return;
        };
        if let Ok(mut g) = self.vfs.lock() {
            if rollback {
                let _ = g.rollback(&id);
            }
            let _ = g.delete_snapshot(&id);
        }
    }
}

impl Drop for AtomicSnapshotGuard {
    fn drop(&mut self) {
        self.finish(true);
    }
}

#[cfg(test)]
mod tests;
