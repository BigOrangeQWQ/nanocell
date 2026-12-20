//! Pure-Rust Nanocell runtime & session orchestrator.
//!
//! Coordinates a shared Wasmtime L2 engine + Tokio runtime with per-session isolated
//! SQLite VFS workspaces, `PolicyVfs` rules, `NetworkPolicy`, binary-safe PTC tools,
//! and extensible staged external host tools.

use std::collections::BTreeMap;
use std::mem::ManuallyDrop;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use nanocell_engine::{
    DevicePolicyChecker, EngineOptions, ExecAbortHandle, ExecOptions, HostCommandHandler,
    NanocellEngine, NetworkPolicy, SharedVfs, build_device_policy_checker,
};
use nanocell_vfs::{
    FsAccessLevel, FsPolicyRule, MkdirOptions, PolicyVfs, PolicyVfsOptions, RmOptions, SqliteVfs,
    SqliteVfsOptions, Vfs, VfsDirent, VfsError, VfsErrorCode, VfsQuota, VfsResult, VfsStat,
    WriteFileOptions,
};
use serde::{Deserialize, Serialize};

use crate::l1_common::{CancelToken, L1AbortHandle, L1VfsOps, SharedVfsL1Adapter, resolve_vfs_path};
use crate::monty::{
    DEFAULT_MONTY_MAX_RECURSION_DEPTH, DEFAULT_MONTY_MEMORY_LIMIT_BYTES, MontyExecOptions,
    exec_monty,
};
use crate::ptc::{
    DEFAULT_MAX_CONCURRENT_PTC, DEFAULT_MAX_PTC_BINARY_INPUT_BYTES, PtcRegistry, PtcToolHandler,
    PtcToolRequest, PtcToolSpec, build_bash_ptc_bridge, generate_python_stubs,
    generate_typescript_stubs,
};
use crate::quickjs::{
    DEFAULT_QUICKJS_MAX_OUTPUT_BYTES, DEFAULT_QUICKJS_MAX_STACK_BYTES,
    DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES, QuickJsExecOptions, exec_quickjs,
};
use crate::staging::{
    StagedToolHandler, StagedToolRegistry, StagedToolSpec, clean_stale_staging_dirs,
};

/// Execution tier / language requested for a sandbox run.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecTier {
    /// Automatic selection (defaults to L2 Bash).
    #[default]
    Auto,
    /// L1 QuickJS-NG with Oxc TypeScript type stripping.
    Ts,
    /// L1 QuickJS-NG plain JavaScript.
    Js,
    /// L1 Monty Python 3 micro-VM.
    Py,
    /// L2 Wasmtime WASI 0.3 Brush Bash + Rust toolbox.
    Bash,
    /// L3 Wasm-Linux micro-VM (not enabled in pure-Rust builds).
    L3,
}

/// Process-wide configuration for [`NanocellRuntime`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeConfig {
    /// Directory containing `brush.wasm` and WASI 0.3 toolbox `.wasm` files.
    pub wasm_dir: Option<PathBuf>,
    /// Enable on-disk Cranelift AOT `.cwasm` cache. Default: `true`.
    #[serde(default = "default_true")]
    pub aot_cache: bool,
    /// Optional custom AOT cache directory.
    pub aot_cache_dir: Option<PathBuf>,
    /// Default Wasm linear memory limit in bytes per L2 store.
    pub default_memory_limit_bytes: Option<usize>,
    /// Optional Tokio worker thread count (defaults to `max(cpus / 2, 1)`).
    pub worker_threads: Option<usize>,
    /// Optional root directory for staged external tool temporary directories.
    pub staging_root: Option<PathBuf>,
    /// Remove stale `nanocell-stage-*` subdirectories under `staging_root` on runtime startup.
    /// Default: `false`.
    #[serde(default)]
    pub clean_staging_root_on_start: bool,
}

fn default_true() -> bool {
    true
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            wasm_dir: None,
            aot_cache: true,
            aot_cache_dir: None,
            default_memory_limit_bytes: None,
            worker_threads: None,
            staging_root: None,
            clean_staging_root_on_start: false,
        }
    }
}

/// Per-session sandbox workspace configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionConfig {
    /// SQLite backing file path, or `None` / `":memory:"` for in-memory workspace.
    pub sqlite_filename: Option<String>,
    /// Working directory inside the VFS. Default: `"/work"`.
    #[serde(default = "default_work_dir")]
    pub work_dir: String,
    /// Optional VFS storage quota (max total bytes, max files, max single file size).
    pub quota: Option<VfsQuota>,
    /// Optional path access policy rules (`rw`, `ro`, `deny`).
    #[serde(default)]
    pub policy_rules: Vec<FsPolicyRule>,
    /// Default VFS access level when no rule matches. Default: `Rw`.
    #[serde(default = "default_rw")]
    pub default_access: FsAccessLevel,
    /// Outbound network access control policy.
    #[serde(default)]
    pub network_policy: NetworkPolicy,
    /// L1/L2 memory limit in bytes (default 32 MiB for L1, 128 MiB for L2).
    pub memory_limit_bytes: Option<usize>,
    /// Default stdout/stderr output capture limit in bytes. Default: 256 KiB.
    pub max_output_bytes: Option<usize>,
    /// Maximum concurrent in-flight PTC host tool calls per session. Default: 8.
    #[serde(default)]
    pub max_concurrent_ptc: Option<usize>,
    /// Default maximum binary input size in bytes for PTC tools when a tool spec leaves
    /// `maxBinaryInputBytes` unset. Default: 16 MiB.
    #[serde(default)]
    pub max_ptc_binary_input_bytes: Option<usize>,
}

fn default_work_dir() -> String {
    "/work".to_string()
}

fn default_rw() -> FsAccessLevel {
    FsAccessLevel::Rw
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            sqlite_filename: None,
            work_dir: default_work_dir(),
            quota: None,
            policy_rules: Vec::new(),
            default_access: FsAccessLevel::Rw,
            network_policy: NetworkPolicy::default(),
            memory_limit_bytes: None,
            max_output_bytes: None,
            max_concurrent_ptc: None,
            max_ptc_binary_input_bytes: None,
        }
    }
}

/// Request payload for [`NanocellSession::exec`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionExecRequest {
    pub code: String,
    #[serde(default)]
    pub tier: ExecTier,
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub timeout_ms: Option<u64>,
    pub memory_limit_bytes: Option<usize>,
    pub max_output_bytes: Option<usize>,
    #[serde(default)]
    pub atomic: bool,
    #[serde(default)]
    pub rollback_on_non_zero_exit: bool,
    pub filename: Option<String>,
}

/// Unified execution result across L1 (TS/JS/Py) and L2 (Bash).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionExecResult {
    pub tier: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub value_json: Option<String>,
    pub error: Option<String>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub aborted: bool,
    pub duration_ms: f64,
    /// Total outbound requests blocked by [`NetworkPolicy`] during this execution.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub network_blocked_count: usize,
    /// Deduplicated summary (capped at 32 entries) of destinations blocked by [`NetworkPolicy`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_blocked_targets: Vec<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Combined cancellation handle able to abort both L1 (QuickJS/Monty) and L2 (Wasmtime epoch).
#[derive(Clone)]
pub struct CombinedAbortHandle {
    l1: L1AbortHandle,
    l2: ExecAbortHandle,
}

impl CombinedAbortHandle {
    pub fn abort(&self) {
        self.l1.abort();
        self.l2.abort();
    }

    pub fn is_aborted(&self) -> bool {
        self.l1.is_aborted() || self.l2.is_aborted()
    }
}

/// Process-wide pure-Rust Nanocell runtime shared across all active sandbox sessions.
pub struct NanocellRuntime {
    engine: Arc<NanocellEngine>,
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
    pub fn new(config: RuntimeConfig) -> Result<Self, String> {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        let workers = config.worker_threads.unwrap_or_else(|| (cpus / 2).max(1));
        let tokio_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_name("nanocell-core-worker")
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build Tokio runtime: {e}"))?;

        let engine = NanocellEngine::new(EngineOptions {
            wasm_dir: config.wasm_dir,
            aot_cache: config.aot_cache,
            aot_cache_dir: config.aot_cache_dir,
            default_memory_limit_bytes: config
                .default_memory_limit_bytes
                .unwrap_or(nanocell_engine::DEFAULT_MEMORY_LIMIT_BYTES),
            ..EngineOptions::default()
        })
        .map_err(|e| format!("failed to initialize NanocellEngine: {e:#}"))?;

        if config.clean_staging_root_on_start
            && let Some(root) = config.staging_root.as_deref()
        {
            clean_stale_staging_dirs(root);
        }

        Ok(Self {
            engine: Arc::new(engine),
            tokio_rt: ManuallyDrop::new(tokio_rt),
            staging_root: config.staging_root,
        })
    }

    pub fn engine(&self) -> &Arc<NanocellEngine> {
        &self.engine
    }

    pub fn tokio_handle(&self) -> tokio::runtime::Handle {
        self.tokio_rt.handle().clone()
    }

    pub fn block_on<F: std::future::Future>(&self, fut: F) -> F::Output {
        self.tokio_rt.block_on(fut)
    }

    pub fn create_abort_handle(&self) -> CombinedAbortHandle {
        CombinedAbortHandle {
            l1: L1AbortHandle::new(),
            l2: self.engine.create_abort_handle(),
        }
    }

    /// Create an isolated sandbox session with its own VFS, policy, and tool registries.
    pub fn create_session(&self, config: SessionConfig) -> Result<NanocellSession, String> {
        let filename = config
            .sqlite_filename
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != ":memory:")
            .map(PathBuf::from);
        let mut sqlite = SqliteVfs::new(SqliteVfsOptions {
            filename,
            quota: config.quota.unwrap_or_default(),
            ..SqliteVfsOptions::default()
        })
        .map_err(|e| format!("failed to create SQLite VFS: {e}"))?;

        let work_dir = resolve_vfs_path("/", &config.work_dir)
            .map_err(|e| format!("invalid workDir '{}': {e}", config.work_dir))?;
        if work_dir != "/" && !sqlite.exists(&work_dir) {
            sqlite
                .mkdir(
                    &work_dir,
                    MkdirOptions {
                        recursive: true,
                        mode: None,
                    },
                )
                .map_err(|e| format!("failed to create workDir '{work_dir}': {e}"))?;
        }
        // Standard inbox directory for media/files staged into the sandbox by the host.
        if !sqlite.exists("/inbox") {
            let _ = sqlite.mkdir(
                "/inbox",
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            );
        }

        let device_policy = if !config.policy_rules.is_empty() {
            Some(build_device_policy_checker(config.policy_rules.clone(), None))
        } else {
            None
        };

        let boxed: Box<dyn Vfs> = if !config.policy_rules.is_empty()
            || config.default_access != FsAccessLevel::Rw
        {
            let policy = PolicyVfs::new(
                sqlite,
                PolicyVfsOptions {
                    rules: config.policy_rules.clone(),
                    default_access: config.default_access,
                    on_audit: None,
                },
            )
            .map_err(|e| format!("failed to initialize PolicyVfs: {e}"))?;
            Box::new(policy)
        } else {
            Box::new(sqlite)
        };

        let vfs: SharedVfs = Arc::new(Mutex::new(boxed));

        let max_concurrent_ptc = config
            .max_concurrent_ptc
            .unwrap_or(DEFAULT_MAX_CONCURRENT_PTC)
            .max(1);
        let max_ptc_binary_input_bytes = config
            .max_ptc_binary_input_bytes
            .unwrap_or(DEFAULT_MAX_PTC_BINARY_INPUT_BYTES);

        Ok(NanocellSession {
            engine: Arc::clone(&self.engine),
            vfs,
            device_policy,
            work_dir,
            network_policy: RwLock::new(Arc::new(config.network_policy)),
            ptc_registry: Arc::new(PtcRegistry::with_limits(
                max_concurrent_ptc,
                max_ptc_binary_input_bytes,
            )),
            staged_registry: Arc::new(StagedToolRegistry::new(self.staging_root.clone())),
            cli_handler: RwLock::new(None),
            active_execs: Arc::new(Mutex::new(BTreeMap::new())),
            next_exec_id: AtomicU64::new(1),
            default_memory_limit_bytes: config.memory_limit_bytes,
            default_max_output_bytes: config
                .max_output_bytes
                .unwrap_or(DEFAULT_QUICKJS_MAX_OUTPUT_BYTES),
        })
    }
}

#[derive(Clone)]
struct ActiveExecEntry {
    abort: CombinedAbortHandle,
    cancel: CancelToken,
}

/// An isolated sandbox workspace belonging to a single conversation/agent session.
pub struct NanocellSession {
    engine: Arc<NanocellEngine>,
    vfs: SharedVfs,
    device_policy: Option<DevicePolicyChecker>,
    work_dir: String,
    network_policy: RwLock<Arc<NetworkPolicy>>,
    ptc_registry: Arc<PtcRegistry>,
    staged_registry: Arc<StagedToolRegistry>,
    cli_handler: RwLock<Option<HostCommandHandler>>,
    active_execs: Arc<Mutex<BTreeMap<u64, ActiveExecEntry>>>,
    next_exec_id: AtomicU64,
    default_memory_limit_bytes: Option<usize>,
    default_max_output_bytes: usize,
}

impl NanocellSession {
    pub fn work_dir(&self) -> &str {
        &self.work_dir
    }

    pub fn shared_vfs(&self) -> SharedVfs {
        Arc::clone(&self.vfs)
    }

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

    /// Register or update PTC tool specifications.
    pub fn register_ptc_tools(&self, specs: Vec<PtcToolSpec>) {
        self.ptc_registry.upsert_specs(specs);
    }

    /// Atomically replace all registered PTC tool specifications (empty `Vec` clears all).
    pub fn replace_ptc_tools(&self, specs: Vec<PtcToolSpec>) {
        self.ptc_registry.replace_specs(specs);
    }

    /// Set the callback invoked when sandbox code calls a registered PTC tool.
    pub fn set_ptc_handler(&self, handler: Option<PtcToolHandler>) {
        self.ptc_registry.set_handler(handler);
    }

    /// Register or update staged external heavy tools.
    pub fn register_staged_tools(&self, specs: Vec<StagedToolSpec>) {
        self.staged_registry.upsert_specs(specs);
    }

    /// Atomically replace all registered staged external tools (empty `Vec` clears all).
    pub fn replace_staged_tools(&self, specs: Vec<StagedToolSpec>) {
        self.staged_registry.replace_specs(specs);
    }

    /// Set the callback invoked by the staged external tool bridge after VFS export.
    pub fn set_staged_handler(&self, handler: Option<StagedToolHandler>) {
        self.staged_registry.set_handler(handler);
    }

    /// Set an optional fallback CLI handler for legacy `HostCommandBus` commands.
    pub fn set_cli_handler(&self, handler: Option<HostCommandHandler>) {
        if let Ok(mut guard) = self.cli_handler.write() {
            *guard = handler;
        }
    }

    /// List all PTC + staged external tool specs exposed in this session.
    pub fn all_tool_specs(&self) -> Vec<PtcToolSpec> {
        let mut specs = self.ptc_registry.list_specs();
        for staged in self.staged_registry.list_ptc_specs() {
            if !specs.iter().any(|s| s.name == staged.name) {
                specs.push(staged);
            }
        }
        specs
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

    fn build_unified_ptc_handler(&self, exec_cancel: CancelToken) -> PtcToolHandler {
        let vfs = Arc::clone(&self.vfs);
        let staged = Arc::clone(&self.staged_registry);
        let ptc = Arc::clone(&self.ptc_registry);
        Arc::new(move |mut req: PtcToolRequest| {
            let vfs = Arc::clone(&vfs);
            let staged = Arc::clone(&staged);
            let ptc = Arc::clone(&ptc);
            let cancel = exec_cancel.child();
            Box::pin(async move {
                if staged.has_tool(&req.tool) {
                    return staged
                        .try_execute_with_cancel(&vfs, &req.tool, req.args, &req.cwd, Some(cancel))
                        .await;
                }
                if ptc.has_tool(&req.tool) {
                    req.cancel_token = cancel;
                    return ptc.invoke(req).await;
                }
                // Return `None` for unregistered names so CLI fallback & Bash POSIX `127` work.
                None
            })
        })
    }

    /// Execute code or shell script in this sandbox session.
    pub async fn exec(
        &self,
        req: SessionExecRequest,
        stdin_bytes: Vec<u8>,
        abort: Option<CombinedAbortHandle>,
    ) -> Result<SessionExecResult, String> {
        let cwd = match req.cwd.as_deref() {
            Some(c) => resolve_vfs_path(&self.work_dir, c)
                .map_err(|e| format!("invalid cwd '{c}': {e}"))?,
            None => self.work_dir.clone(),
        };
        let max_output = req
            .max_output_bytes
            .unwrap_or(self.default_max_output_bytes);
        // Normalize `timeout_ms`: `Some(0)` disables timeout uniformly across L1 and L2;
        // `None` applies the 60s default.
        let effective_timeout_ms = match req.timeout_ms {
            Some(0) => None,
            Some(ms) => Some(ms),
            None => Some(60_000),
        };
        let ptc_names: Vec<String> = self
            .all_tool_specs()
            .into_iter()
            .map(|s| s.name)
            .collect();
        let effective_abort = abort.unwrap_or_else(|| CombinedAbortHandle {
            l1: L1AbortHandle::new(),
            l2: self.engine.create_abort_handle(),
        });
        let exec_cancel = CancelToken::new().with_parent_flag(effective_abort.l1.flag());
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
        let unified_ptc = self.build_unified_ptc_handler(exec_cancel.clone());
        let legacy_cli = self.cli_handler.read().ok().and_then(|g| g.clone());

        match req.tier {
            ExecTier::Ts | ExecTier::Js => {
                let lang = if req.tier == ExecTier::Ts { "ts" } else { "js" };
                let filename = req.filename.unwrap_or_else(|| format!("main.{lang}"));
                let mut snap_guard = AtomicSnapshotGuard::enter(&self.vfs, req.atomic)?;
                let l1_vfs: Arc<dyn L1VfsOps> = Arc::new(SharedVfsL1Adapter(Arc::clone(&self.vfs)));
                let res = exec_quickjs(
                    req.code,
                    l1_vfs,
                    QuickJsExecOptions {
                        language: lang.to_string(),
                        cwd,
                        filename: filename.clone(),
                        env: req.env,
                        stdin: String::from_utf8_lossy(&stdin_bytes).into_owned(),
                        argv: vec![filename],
                        cli_tool_names: ptc_names.clone(),
                        ptc_tool_names: ptc_names,
                        timeout_ms: effective_timeout_ms,
                        memory_limit_bytes: req
                            .memory_limit_bytes
                            .or(self.default_memory_limit_bytes)
                            .unwrap_or(DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES),
                        max_stack_size_bytes: DEFAULT_QUICKJS_MAX_STACK_BYTES,
                        max_output_bytes: max_output,
                        on_stdout_chunk: None,
                        on_stderr_chunk: None,
                        cli_handler: Some(build_bash_ptc_bridge(
                            Arc::clone(&unified_ptc),
                            legacy_cli,
                        )),
                        ptc_handler: Some(unified_ptc),
                        abort_handle: Some(effective_abort.l1.clone()),
                        wrap_async_iife: true,
                    },
                )
                .await;
                exec_cancel.cancel();
                let res = match res {
                    Ok(r) => {
                        let should_rb = r.timed_out
                            || r.aborted
                            || (req.rollback_on_non_zero_exit && r.exit_code != 0);
                        snap_guard.finish(should_rb);
                        r
                    }
                    Err(e) => {
                        snap_guard.finish(true);
                        return Err(e);
                    }
                };
                Ok(SessionExecResult {
                    tier: lang.to_string(),
                    exit_code: res.exit_code,
                    stdout: res.stdout,
                    stderr: res.stderr,
                    value_json: res.value_json,
                    error: res.error,
                    stdout_truncated: res.stdout_truncated,
                    stderr_truncated: res.stderr_truncated,
                    timed_out: res.timed_out,
                    aborted: res.aborted,
                    duration_ms: res.duration_ms,
                    network_blocked_count: 0,
                    network_blocked_targets: Vec::new(),
                })
            }
            ExecTier::Py => {
                let script_name = req.filename.unwrap_or_else(|| "main.py".to_string());
                let mut snap_guard = AtomicSnapshotGuard::enter(&self.vfs, req.atomic)?;
                let l1_vfs: Arc<dyn L1VfsOps> = Arc::new(SharedVfsL1Adapter(Arc::clone(&self.vfs)));
                let res = exec_monty(
                    req.code,
                    l1_vfs,
                    MontyExecOptions {
                        cwd,
                        script_name: script_name.clone(),
                        env: req.env,
                        stdin: String::from_utf8_lossy(&stdin_bytes).into_owned(),
                        argv: vec![script_name],
                        inputs_json: None,
                        cli_tool_names: ptc_names.clone(),
                        ptc_tool_names: ptc_names,
                        timeout_ms: effective_timeout_ms,
                        memory_limit_bytes: req
                            .memory_limit_bytes
                            .or(self.default_memory_limit_bytes)
                            .unwrap_or(DEFAULT_MONTY_MEMORY_LIMIT_BYTES),
                        max_recursion_depth: DEFAULT_MONTY_MAX_RECURSION_DEPTH,
                        max_output_bytes: max_output,
                        on_stdout_chunk: None,
                        on_stderr_chunk: None,
                        cli_handler: Some(build_bash_ptc_bridge(
                            Arc::clone(&unified_ptc),
                            legacy_cli,
                        )),
                        ptc_handler: Some(unified_ptc),
                        abort_handle: Some(effective_abort.l1.clone()),
                    },
                )
                .await;
                exec_cancel.cancel();
                let res = match res {
                    Ok(r) => {
                        let should_rb = r.timed_out
                            || r.aborted
                            || (req.rollback_on_non_zero_exit && r.exit_code != 0);
                        snap_guard.finish(should_rb);
                        r
                    }
                    Err(e) => {
                        snap_guard.finish(true);
                        return Err(e);
                    }
                };
                Ok(SessionExecResult {
                    tier: "py".to_string(),
                    exit_code: res.exit_code,
                    stdout: res.stdout,
                    stderr: res.stderr,
                    value_json: res.value_json,
                    error: res.error,
                    stdout_truncated: res.stdout_truncated,
                    stderr_truncated: res.stderr_truncated,
                    timed_out: res.timed_out,
                    aborted: res.aborted,
                    duration_ms: res.duration_ms,
                    network_blocked_count: 0,
                    network_blocked_targets: Vec::new(),
                })
            }
            ExecTier::Auto | ExecTier::Bash => {
                let net_policy = self.network_policy();
                let bridge = build_bash_ptc_bridge(unified_ptc, legacy_cli);
                let exec_opts = ExecOptions {
                    cwd,
                    env: req.env,
                    stdin: stdin_bytes,
                    timeout_ms: effective_timeout_ms,
                    abort_handle: Some(effective_abort.l2.clone()),
                    max_output_bytes: max_output,
                    memory_limit_bytes: req.memory_limit_bytes.or(self.default_memory_limit_bytes),
                    atomic: req.atomic,
                    rollback_on_non_zero_exit: req.rollback_on_non_zero_exit,
                    device_policy: self.device_policy.clone(),
                    host_handler: Some(bridge),
                    network_policy: Some(net_policy),
                    ..ExecOptions::default()
                };
                let res = self
                    .engine
                    .exec_bash(Arc::clone(&self.vfs), &req.code, exec_opts)
                    .await
                    .map_err(|e| format!("L2 bash execution failed: {e}"))?;
                exec_cancel.cancel();
                Ok(SessionExecResult {
                    tier: "bash".to_string(),
                    exit_code: res.exit_code,
                    stdout: res.stdout,
                    stderr: res.stderr,
                    value_json: None,
                    error: None,
                    stdout_truncated: res.stdout_truncated,
                    stderr_truncated: res.stderr_truncated,
                    timed_out: res.timed_out,
                    aborted: res.aborted,
                    duration_ms: res.stats.duration_ms,
                    network_blocked_count: res.network_blocked_count,
                    network_blocked_targets: res.network_blocked_targets,
                })
            }
            ExecTier::L3 => Err(
                "L3 Wasm-Linux runtime is not enabled in pure-Rust builds".to_string(),
            ),
        }
    }

    // ==================== VFS Facade ====================

    pub fn vfs_write_file(&self, path: &str, data: &[u8], recursive: bool) -> VfsResult<()> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        let mut g = self
            .vfs
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.write_file(
            &full,
            data,
            WriteFileOptions {
                recursive,
                mode: None,
            },
        )
    }

    pub fn vfs_read_file(&self, path: &str) -> VfsResult<Vec<u8>> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        let mut g = self
            .vfs
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.read_file(&full)
    }

    /// Read at most `max_len` bytes starting at `offset` from a VFS file without loading the
    /// entire file into memory. Returns an empty `Vec` when `offset >= file_size` or `max_len == 0`.
    pub fn vfs_read_range(&self, path: &str, offset: u64, max_len: usize) -> VfsResult<Vec<u8>> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        let mut g = self
            .vfs
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.read_at(&full, offset, max_len)
    }

    pub fn vfs_stat(&self, path: &str) -> VfsResult<VfsStat> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        let mut g = self
            .vfs
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.stat(&full)
    }

    pub fn vfs_list_dir(&self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        let mut g = self
            .vfs
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.readdir(&full)
    }

    pub fn vfs_mkdir(&self, path: &str, recursive: bool) -> VfsResult<()> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        let mut g = self
            .vfs
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.mkdir(
            &full,
            MkdirOptions {
                recursive,
                mode: None,
            },
        )
    }

    pub fn vfs_rm(&self, path: &str, recursive: bool, force: bool) -> VfsResult<()> {
        let full = resolve_vfs_path(&self.work_dir, path)?;
        let mut g = self
            .vfs
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.rm(&full, RmOptions { recursive, force })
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
    fn enter(vfs: &SharedVfs, atomic: bool) -> Result<Self, String> {
        if !atomic {
            return Ok(Self {
                vfs: Arc::clone(vfs),
                snap_id: None,
            });
        }
        let mut g = vfs
            .lock()
            .map_err(|_| "VFS lock poisoned".to_string())?;
        let snap = g
            .snapshot(Some("__nanocell_l1_atomic"))
            .map_err(|e| format!("atomic snapshot failed: {e}"))?;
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
mod tests {
    use super::*;
    use crate::ptc::{PtcPayload, PtcToolResponse};
    use crate::staging::{StagedInvocation, StagedPathField, StagedPathRole, StagingLimits};

    #[test]
    fn quickjs_ptc_preserves_binary_payload_without_utf8_corruption() {
        let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
        let session = rt.create_session(SessionConfig::default()).unwrap();
        session.register_ptc_tools(vec![PtcToolSpec {
            name: "get_png_header".to_string(),
            description: "Return PNG magic bytes".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            returns_binary: true,
            max_binary_input_bytes: None,
        }]);
        session.set_ptc_handler(Some(Arc::new(|_req| {
            Box::pin(async {
                Some(PtcToolResponse::ok_binary(
                    "image/png",
                    vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
                ))
            })
        })));

        let res = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: r#"
                        const r = await ptc.get_png_header({});
                        if (!r.ok) throw new Error(r.error);
                        const bytes: Uint8Array = r.binary;
                        fs.writeFile('/work/magic.bin', bytes);
                        return [bytes[0], bytes[1], bytes.length];
                    "#
                    .to_string(),
                    tier: ExecTier::Ts,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(10_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    filename: None,
                },
                Vec::new(),
                None,
            ))
            .unwrap();

        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        assert_eq!(res.value_json.as_deref(), Some("[137,80,8]"));
        let saved = session.vfs_read_file("/work/magic.bin").unwrap();
        assert_eq!(saved, vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
    }

    #[test]
    fn monty_ptc_supports_direct_async_kwargs_and_binary_bytes() {
        let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
        let session = rt.create_session(SessionConfig::default()).unwrap();
        session.register_ptc_tools(vec![PtcToolSpec {
            name: "echo_bytes".to_string(),
            description: "Echo raw bytes".to_string(),
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": { "tag": { "type": "string" } }
            }),
            returns_binary: true,
            max_binary_input_bytes: None,
        }]);
        session.set_ptc_handler(Some(Arc::new(|req| {
            Box::pin(async move {
                let tag = req.args["tag"].as_str().unwrap_or("");
                let mut out = vec![0xFF, 0x00];
                out.extend_from_slice(tag.as_bytes());
                Some(PtcToolResponse::ok_binary("application/octet-stream", out))
            })
        })));

        let res = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: r#"
import asyncio

async def main():
    r = await echo_bytes(tag="ok")
    data = r["binary"]
    return [len(data), data[0], data[1]]

await main()
"#
                    .to_string(),
                    tier: ExecTier::Py,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(10_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    filename: None,
                },
                Vec::new(),
                None,
            ))
            .unwrap();

        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        assert_eq!(res.value_json.as_deref(), Some("[4,255,0]"));
    }

    #[test]
    fn quickjs_invokes_staged_external_tool_transparently() {
        let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
        let session = rt.create_session(SessionConfig::default()).unwrap();
        session
            .vfs_write_file("/work/a.svg", b"<svg/>", true)
            .unwrap();

        session.register_staged_tools(vec![StagedToolSpec {
            name: "render_svg".to_string(),
            description: "Render SVG to GIF".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            path_fields: vec![
                StagedPathField {
                    field: "svgPath".to_string(),
                    role: StagedPathRole::InputFile,
                    required: true,
                },
                StagedPathField {
                    field: "outPath".to_string(),
                    role: StagedPathRole::OutputFile,
                    required: true,
                },
            ],
            limits: StagingLimits::default(),
        }]);
        session.set_staged_handler(Some(Arc::new(|inv: StagedInvocation| {
            Box::pin(async move {
                let in_path = inv.staged_args["svgPath"].as_str().unwrap().to_string();
                let out_path = inv.staged_args["outPath"].as_str().unwrap().to_string();
                let svg = std::fs::read(&in_path).unwrap();
                let mut gif = b"GIF89a".to_vec();
                gif.extend_from_slice(&svg);
                std::fs::write(&out_path, &gif).unwrap();
                PtcToolResponse {
                    ok: true,
                    payload: PtcPayload::Json(serde_json::json!({ "size": gif.len() })),
                    error: None,
                }
            })
        })));

        let res = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: r#"
                        const r = await ptc.render_svg({ svgPath: '/work/a.svg', outPath: '/work/out.gif' });
                        if (!r.ok) throw new Error(r.error);
                        const gif = fs.readBytes('/work/out.gif');
                        return { size: r.data.size, header: String.fromCharCode(...gif.slice(0, 6)) };
                    "#
                    .to_string(),
                    tier: ExecTier::Ts,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(10_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    filename: None,
                },
                Vec::new(),
                None,
            ))
            .unwrap();

        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        assert_eq!(
            res.value_json.as_deref(),
            Some(r#"{"size":12,"header":"GIF89a"}"#)
        );
    }

    #[test]
    fn l2_bash_executes_ptc_and_enforces_network_policy() {
        let wasm_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("packages")
            .join("runtime-brush")
            .join("wasm");
        if !wasm_dir.join("brush.wasm").exists() || !wasm_dir.join("curl.wasm").exists() {
            return;
        }

        let rt = NanocellRuntime::new(RuntimeConfig {
            wasm_dir: Some(wasm_dir),
            aot_cache: false,
            ..RuntimeConfig::default()
        })
        .unwrap();
        let session = rt.create_session(SessionConfig::default()).unwrap();

        // 1. Bash PTC dispatch
        session.register_ptc_tools(vec![PtcToolSpec {
            name: "greet_tool".to_string(),
            description: "Return greeting".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            returns_binary: false,
            max_binary_input_bytes: None,
        }]);
        session.set_ptc_handler(Some(Arc::new(|req: PtcToolRequest| {
            Box::pin(async move {
                let name = req.args["name"].as_str().unwrap_or("world");
                Some(PtcToolResponse::ok_json(
                    serde_json::json!({ "msg": format!("hi {name}") }),
                ))
            })
        })));

        let bash_ptc = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: r#"greet_tool '{"name":"shinano"}' > /work/greet.json && cat /work/greet.json"#
                        .to_string(),
                    tier: ExecTier::Bash,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(30_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    filename: None,
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(bash_ptc.exit_code, 0, "stderr: {}", bash_ptc.stderr);
        assert!(bash_ptc.stdout.contains("hi shinano"), "stdout: {}", bash_ptc.stdout);

        // 2. Local loopback HTTP server to verify NetworkPolicy enforcement on L2 curl.wasm
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong";
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let url = format!("http://127.0.0.1:{port}/ping");

        // 2a. Default policy blocks loopback (private/reserved networks)
        let blocked = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: format!("curl -sS {url}"),
                    tier: ExecTier::Bash,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(15_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    filename: None,
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_ne!(blocked.exit_code, 0, "default NetworkPolicy must block loopback");
        assert!(
            blocked.network_blocked_count >= 1,
            "blocked count must be recorded: {blocked:?}"
        );
        assert!(
            blocked
                .network_blocked_targets
                .iter()
                .any(|t| t.contains("127.0.0.1")),
            "blocked targets must include 127.0.0.1: {:?}",
            blocked.network_blocked_targets
        );

        // 2b. Explicitly allowing 127.0.0.1/32 permits the request
        let mut allow_loopback = NetworkPolicy {
            block_private_networks: false,
            ..NetworkPolicy::default()
        };
        allow_loopback
            .allow_cidrs
            .push(nanocell_engine::IpCidr::parse("127.0.0.1/32").unwrap());
        session.set_network_policy(allow_loopback);

        let allowed = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: format!("curl -sS {url}"),
                    tier: ExecTier::Bash,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(15_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    filename: None,
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(allowed.exit_code, 0, "stderr: {}", allowed.stderr);
        assert_eq!(allowed.stdout.trim(), "pong");
        assert_eq!(allowed.network_blocked_count, 0);
        assert!(allowed.network_blocked_targets.is_empty());

        // 2c. Explicit deny_cidrs overrides allow_cidrs
        let mut deny_loopback = NetworkPolicy {
            block_private_networks: false,
            ..NetworkPolicy::default()
        };
        deny_loopback
            .allow_cidrs
            .push(nanocell_engine::IpCidr::parse("127.0.0.1/32").unwrap());
        deny_loopback
            .deny_cidrs
            .push(nanocell_engine::IpCidr::parse("127.0.0.1/32").unwrap());
        session.set_network_policy(deny_loopback);

        let denied = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: format!("curl -sS {url}"),
                    tier: ExecTier::Bash,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(15_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    filename: None,
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_ne!(denied.exit_code, 0, "deny_cidrs must override allow_cidrs");
        assert!(denied.network_blocked_count >= 1);

        // Trigger the second accept cleanly so the listener thread exits.
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        let _ = server_handle.join();
    }

    #[tokio::test]
    async fn runtime_drop_inside_async_context_and_session_policy_and_cli_fallback() {
        // Creating and dropping `NanocellRuntime` inside `#[tokio::test]` must not panic.
        let wasm_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("packages")
            .join("runtime-brush")
            .join("wasm");
        let rt = NanocellRuntime::new(RuntimeConfig {
            wasm_dir: wasm_dir.join("brush.wasm").exists().then_some(wasm_dir.clone()),
            aot_cache: false,
            ..RuntimeConfig::default()
        })
        .unwrap();

        let session = rt
            .create_session(SessionConfig {
                policy_rules: vec![FsPolicyRule {
                    prefix: "/dev/urandom".to_string(),
                    access: FsAccessLevel::Deny,
                }],
                ..SessionConfig::default()
            })
            .unwrap();
        session.vfs_write_file("/work/keep.txt", b"ok", true).unwrap();

        // 1. Invalid path in `vfs_rm` must return Err and never wipe `/work`
        assert!(session.vfs_rm("", true, true).is_err());
        assert!(session.vfs_rm("bad\0name", true, true).is_err());
        assert_eq!(session.vfs_read_file("/work/keep.txt").unwrap(), b"ok");

        // 2. Atomic rollback on TS non-zero exit restores VFS
        let rb = session
            .exec(
                SessionExecRequest {
                    code: "fs.writeFile('/work/keep.txt', 'dirty'); throw new Error('boom');"
                        .to_string(),
                    tier: ExecTier::Ts,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(10_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: true,
                    rollback_on_non_zero_exit: true,
                    filename: None,
                },
                Vec::new(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(rb.exit_code, 1);
        assert_eq!(session.vfs_read_file("/work/keep.txt").unwrap(), b"ok");

        // 3. L2 Bash: unknown command returns POSIX 127, `set_cli_handler` is reachable,
        // and `/dev/urandom` Deny rule is enforced via `device_policy`.
        if wasm_dir.join("brush.wasm").exists() {
            session.set_cli_handler(Some(Arc::new(|req| {
                Box::pin(async move {
                    if req.command == "my_cli" {
                        Some(nanocell_engine::HostCommandResponse {
                            exit_code: 0,
                            stdout: b"cli-ok\n".to_vec(),
                            stderr: Vec::new(),
                        })
                    } else {
                        None
                    }
                })
            })));

            let bash_res = session
                .exec(
                    SessionExecRequest {
                        code: "my_cli; no_such_cmd_xyz 2>/dev/null; echo NOTFOUND:$?; head -c 4 /dev/urandom 2>/dev/null; echo DEV:$?"
                            .to_string(),
                        tier: ExecTier::Bash,
                        cwd: None,
                        env: BTreeMap::new(),
                        timeout_ms: Some(30_000),
                        memory_limit_bytes: None,
                        max_output_bytes: None,
                        atomic: false,
                        rollback_on_non_zero_exit: false,
                        filename: None,
                    },
                    Vec::new(),
                    None,
                )
                .await
                .unwrap();
            assert!(bash_res.stdout.contains("cli-ok"), "stdout: {}", bash_res.stdout);
            assert!(
                bash_res.stdout.contains("NOTFOUND:127"),
                "unknown cmd must exit 127, stdout: {}",
                bash_res.stdout
            );
            assert!(
                !bash_res.stdout.contains("DEV:0"),
                "/dev/urandom must be denied by device_policy, stdout: {}",
                bash_res.stdout
            );
        }
        drop(session);
        drop(rt);
    }

    #[tokio::test]
    async fn ptc_concurrency_limit_and_session_abort_all_propagate_cancellation() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        let rt = NanocellRuntime::new(RuntimeConfig::default()).unwrap();
        let session = Arc::new(
            rt.create_session(SessionConfig {
                max_concurrent_ptc: Some(2),
                ..SessionConfig::default()
            })
            .unwrap(),
        );
        session.register_ptc_tools(vec![
            PtcToolSpec {
                name: "slow_bounded".to_string(),
                description: "Bounded concurrency tool".to_string(),
                parameters_schema: serde_json::json!({ "type": "object" }),
                returns_binary: false,
                max_binary_input_bytes: None,
            },
            PtcToolSpec {
                name: "wait_cancel".to_string(),
                description: "Waits for cancel token".to_string(),
                parameters_schema: serde_json::json!({ "type": "object" }),
                returns_binary: false,
                max_binary_input_bytes: None,
            },
        ]);

        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let cancel_observed = Arc::new(AtomicBool::new(false));
        let active_c = Arc::clone(&active);
        let max_c = Arc::clone(&max_seen);
        let cancel_c = Arc::clone(&cancel_observed);

        session.set_ptc_handler(Some(Arc::new(move |req: PtcToolRequest| {
            let active = Arc::clone(&active_c);
            let max_seen = Arc::clone(&max_c);
            let cancel_obs = Arc::clone(&cancel_c);
            Box::pin(async move {
                if req.tool == "slow_bounded" {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_seen.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    return Some(PtcToolResponse::ok_json(req.args));
                }
                tokio::task::spawn_blocking(move || {
                    for _ in 0..200 {
                        if req.cancel_token.is_cancelled() {
                            cancel_obs.store(true, Ordering::SeqCst);
                            return Some(PtcToolResponse::err("cancelled"));
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Some(PtcToolResponse::ok_json(serde_json::json!({ "ok": true })))
                })
                .await
                .unwrap_or(None)
            })
        })));

        // 1. 10 concurrent Promise.all calls are capped at max_concurrent_ptc = 2
        let res = session
            .exec(
                SessionExecRequest {
                    code: r#"
                        const xs = await Promise.all(
                            Array.from({ length: 10 }, (_, i) => ptc.slow_bounded({ i }))
                        );
                        return xs.length;
                    "#
                    .to_string(),
                    tier: ExecTier::Ts,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(10_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    filename: None,
                },
                Vec::new(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        assert_eq!(res.value_json.as_deref(), Some("10"));
        assert!(
            max_seen.load(Ordering::SeqCst) <= 2,
            "concurrency exceeded limit: {}",
            max_seen.load(Ordering::SeqCst)
        );

        // 2. `session.abort_all()` stops active execution AND flips `req.cancel_token`
        let sess_abort = Arc::clone(&session);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            sess_abort.abort_all();
        });
        let aborted = session
            .exec(
                SessionExecRequest {
                    code: "return await ptc.wait_cancel({});".to_string(),
                    tier: ExecTier::Ts,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(10_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    filename: None,
                },
                Vec::new(),
                None,
            )
            .await
            .unwrap();
        assert!(aborted.aborted, "session.abort_all must abort active exec");
        for _ in 0..30 {
            if cancel_observed.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            cancel_observed.load(Ordering::SeqCst),
            "in-flight PTC callback must observe cancel_token after abort_all()"
        );

        // 3. Subsequent exec on the same session starts fresh and succeeds
        let next = session
            .exec(
                SessionExecRequest {
                    code: "return 42;".to_string(),
                    tier: ExecTier::Ts,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(5_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    filename: None,
                },
                Vec::new(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(next.exit_code, 0);
        assert_eq!(next.value_json.as_deref(), Some("42"));
    }

    #[test]
    fn replace_tools_and_vfs_read_range_and_startup_staging_clean() {
        let root = tempfile::tempdir().unwrap();
        let stale = root.path().join("nanocell-stage-stale");
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("x"), b"1").unwrap();

        let rt = NanocellRuntime::new(RuntimeConfig {
            staging_root: Some(root.path().to_path_buf()),
            clean_staging_root_on_start: true,
            ..RuntimeConfig::default()
        })
        .unwrap();
        assert!(!stale.exists(), "clean_staging_root_on_start must clean stale stage dir");

        let session = rt.create_session(SessionConfig::default()).unwrap();

        // 1. `replace_ptc_tools` and `replace_staged_tools` atomically remove old tools
        session.register_ptc_tools(vec![
            PtcToolSpec {
                name: "tool_a".to_string(),
                description: "A".to_string(),
                parameters_schema: serde_json::json!({ "type": "object" }),
                returns_binary: false,
                max_binary_input_bytes: None,
            },
            PtcToolSpec {
                name: "tool_b".to_string(),
                description: "B".to_string(),
                parameters_schema: serde_json::json!({ "type": "object" }),
                returns_binary: false,
                max_binary_input_bytes: None,
            },
        ]);
        assert!(session.generate_stubs("ts").contains("tool_a"));
        assert!(session.generate_stubs("ts").contains("tool_b"));

        session.replace_ptc_tools(vec![PtcToolSpec {
            name: "tool_c".to_string(),
            description: "C".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            returns_binary: false,
            max_binary_input_bytes: None,
        }]);
        let stubs_after = session.generate_stubs("ts");
        assert!(!stubs_after.contains("tool_a"));
        assert!(!stubs_after.contains("tool_b"));
        assert!(stubs_after.contains("tool_c"));

        session.replace_ptc_tools(Vec::new());
        assert!(session.all_tool_specs().is_empty());

        // 2. `vfs_read_range` supports offset/max_len slicing, EOF, and 0-length reads
        session
            .vfs_write_file("/work/range.bin", b"0123456789abcdef", true)
            .unwrap();
        assert_eq!(
            session.vfs_read_range("/work/range.bin", 0, 4).unwrap(),
            b"0123"
        );
        assert_eq!(
            session.vfs_read_range("/work/range.bin", 10, 100).unwrap(),
            b"abcdef"
        );
        assert!(
            session
                .vfs_read_range("/work/range.bin", 999, 10)
                .unwrap()
                .is_empty()
        );
        assert!(
            session
                .vfs_read_range("/work/range.bin", 0, 0)
                .unwrap()
                .is_empty()
        );

        // 3. Per-tool `max_binary_input_bytes` enforcement before handler dispatch
        let handler_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let called_c = Arc::clone(&handler_called);
        session.replace_ptc_tools(vec![
            PtcToolSpec {
                name: "no_bin".to_string(),
                description: "Rejects binary input".to_string(),
                parameters_schema: serde_json::json!({ "type": "object" }),
                returns_binary: false,
                max_binary_input_bytes: Some(0),
            },
            PtcToolSpec {
                name: "small_bin".to_string(),
                description: "Allows up to 4 bytes".to_string(),
                parameters_schema: serde_json::json!({ "type": "object" }),
                returns_binary: false,
                max_binary_input_bytes: Some(4),
            },
        ]);
        session.set_ptc_handler(Some(Arc::new(move |req| {
            let called = Arc::clone(&called_c);
            Box::pin(async move {
                called.store(true, Ordering::SeqCst);
                Some(PtcToolResponse::ok_json(serde_json::json!({
                    "len": req.binary_input.map_or(0, |b| b.len())
                })))
            })
        })));

        let bin_res = rt
            .block_on(session.exec(
                SessionExecRequest {
                    code: r#"
                        const r0 = await ptc.no_bin({}, new Uint8Array([1, 2]));
                        const r_big = await ptc.small_bin({}, new Uint8Array([1, 2, 3, 4, 5]));
                        const r_ok = await ptc.small_bin({}, new Uint8Array([1, 2, 3, 4]));
                        return { r0_ok: r0.ok, r0_err: r0.error, big_ok: r_big.ok, ok_len: r_ok.data.len };
                    "#
                    .to_string(),
                    tier: ExecTier::Ts,
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(10_000),
                    memory_limit_bytes: None,
                    max_output_bytes: None,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    filename: None,
                },
                Vec::new(),
                None,
            ))
            .unwrap();
        assert_eq!(bin_res.exit_code, 0, "stderr: {}", bin_res.stderr);
        let parsed: serde_json::Value =
            serde_json::from_str(bin_res.value_json.as_deref().unwrap()).unwrap();
        assert_eq!(parsed["r0_ok"], false);
        assert!(
            parsed["r0_err"]
                .as_str()
                .unwrap_or_default()
                .contains("does not accept binary input")
        );
        assert_eq!(parsed["big_ok"], false);
        assert_eq!(parsed["ok_len"], 4);
        assert!(handler_called.load(Ordering::SeqCst));
    }
}
