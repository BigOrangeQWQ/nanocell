use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use nanocell_vfs::{
    DefaultDevicesOptions, VirtualDeviceRegistry, create_default_device_registry, normalize_path,
};
use serde::{Deserialize, Serialize};
use wasmtime::component::Linker;
use wasmtime::error::Context;
use wasmtime::{
    Config, Enabled, Engine, InstanceAllocationStrategy, OptLevel, PoolingAllocationConfig, Result,
    WasmBacktraceDetails,
};
use wasmtime_wasi::WasiCtx;
use wasmtime_wasi::p3::bindings::CommandPre;

use crate::aot::{AotCache, AotLoadStats};
use crate::fs_p3::{DEFAULT_MAX_OPEN_HANDLES, DevicePolicyChecker, ProcessDevIo, SharedVfs};
use crate::net::{NetworkBlockTracker, NetworkPolicy};
use crate::pipes::{BoundedCapture, BytePipe, DEFAULT_MAX_OUTPUT_BYTES, OutputChunkCallback};
use crate::process::{
    BrushState, BrushStoreParams, add_to_linker as add_process_to_linker, build_brush_store,
    build_effective_bash_script,
};
use crate::registry::{
    DEFAULT_MEMORY_LIMIT_BYTES, DEFAULT_TOTAL_MEMORY_LIMIT_BYTES, EngineRegistry,
    HostCommandHandler, NativeCommandHandler, RegisterWasmOptions, SharedMemoryBudget,
    extract_exit_code, link_base_wasi,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineAuditEvent {
    pub ts: i64,
    pub kind: String,
    pub component: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: f64,
    pub detail: Option<String>,
}

pub type EngineAuditSink = Arc<dyn Fn(EngineAuditEvent) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct EngineOptions {
    /// Directory containing `brush.wasm` and toolbox `.wasm` files.
    pub wasm_dir: Option<PathBuf>,
    /// Enable on-disk AOT `.cwasm` cache. Default: `true`.
    pub aot_cache: bool,
    /// Custom AOT cache directory (defaults to `$NANOCELL_CACHE_DIR/aot`, `$XDG_CACHE_HOME/nanocell/aot`, `~/.cache/nanocell/aot` on Unix, or `%LOCALAPPDATA%\nanocell\cache\aot` on Windows).
    pub aot_cache_dir: Option<PathBuf>,
    /// Epoch ticker interval in milliseconds for hard timeouts. Default: 10ms.
    pub epoch_tick_ms: u64,
    /// Default per-store Wasm linear memory limit in bytes. Default: 256 MiB.
    pub default_memory_limit_bytes: usize,
    /// Shared elastic memory pool ceiling across all concurrent WASI stores in bytes.
    /// Default: 512 MiB. Memory is claimed lazily on growth and returned immediately on store drop.
    pub total_memory_limit_bytes: usize,
    /// Enable Wasmtime's `PoolingAllocationConfig` for sub-millisecond instance reuse.
    /// Default: `false` (on-demand CoW mmap allocator keeps virtual address footprint tiny).
    pub pooling_allocator: bool,
    /// Toolbox `.wasm` components to skip (e.g. `["git", "curl.wasm"]`). `brush.wasm` is always loaded.
    pub disabled_wasm: Vec<String>,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            wasm_dir: None,
            aot_cache: true,
            aot_cache_dir: None,
            epoch_tick_ms: 10,
            default_memory_limit_bytes: DEFAULT_MEMORY_LIMIT_BYTES,
            total_memory_limit_bytes: DEFAULT_TOTAL_MEMORY_LIMIT_BYTES,
            pooling_allocator: false,
            disabled_wasm: Vec::new(),
        }
    }
}

/// Zero-polling cancellation handle wired to JS `AbortSignal` and Wasmtime epoch interruption.
#[derive(Clone)]
pub struct ExecAbortHandle {
    aborted: Arc<AtomicBool>,
    tx: Arc<tokio::sync::watch::Sender<bool>>,
    rx: tokio::sync::watch::Receiver<bool>,
    engine: Engine,
}

impl ExecAbortHandle {
    pub(crate) fn new(engine: Engine) -> Self {
        let (tx, rx) = tokio::sync::watch::channel(false);
        Self {
            aborted: Arc::new(AtomicBool::new(false)),
            tx: Arc::new(tx),
            rx,
            engine,
        }
    }

    pub fn abort(&self) {
        if !self.aborted.swap(true, Ordering::SeqCst) {
            self.engine.increment_epoch();
            let _ = self.tx.send(true);
        }
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }

    pub(crate) fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.aborted)
    }

    async fn cancelled(&self) {
        if self.is_aborted() {
            return;
        }
        let mut rx = self.rx.clone();
        let _ = rx.wait_for(|&aborted| aborted).await;
    }
}

pub(crate) enum TimedOutcome<T> {
    Completed(Result<T>),
    TimedOut,
    Aborted,
}

pub(crate) async fn run_with_timeout_and_abort<T, F>(
    fut: F,
    timeout: Option<Duration>,
    abort: Option<&ExecAbortHandle>,
) -> TimedOutcome<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    if abort.is_some_and(ExecAbortHandle::is_aborted) {
        return TimedOutcome::Aborted;
    }
    match (timeout, abort) {
        (Some(dur), Some(ah)) => tokio::select! {
            biased;
            _ = ah.cancelled() => TimedOutcome::Aborted,
            res = tokio::time::timeout(dur, fut) => match res {
                Ok(r) => TimedOutcome::Completed(r),
                Err(_) => TimedOutcome::TimedOut,
            },
        },
        (Some(dur), None) => match tokio::time::timeout(dur, fut).await {
            Ok(r) => TimedOutcome::Completed(r),
            Err(_) => TimedOutcome::TimedOut,
        },
        (None, Some(ah)) => tokio::select! {
            biased;
            _ = ah.cancelled() => TimedOutcome::Aborted,
            res = fut => TimedOutcome::Completed(res),
        },
        (None, None) => TimedOutcome::Completed(fut.await),
    }
}

#[derive(Clone)]
pub struct ExecOptions {
    /// Positional parameters (`$1`, `$2`, `$@`, `$#`) forwarded to `brush -c`.
    pub args: Vec<String>,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub stdin: Vec<u8>,
    /// Optional zero-copy shared stdin buffer (e.g. pinned N-API `Buffer` > 4 KiB).
    /// Takes precedence over `stdin` when set.
    pub stdin_shared: Option<Arc<dyn AsRef<[u8]> + Send + Sync>>,
    pub timeout_ms: Option<u64>,
    pub abort_handle: Option<ExecAbortHandle>,
    pub max_output_bytes: usize,
    pub max_open_handles: usize,
    pub memory_limit_bytes: Option<usize>,
    pub atomic: bool,
    pub rollback_on_non_zero_exit: bool,
    pub on_stdout_chunk: Option<OutputChunkCallback>,
    pub on_stderr_chunk: Option<OutputChunkCallback>,
    pub on_audit: Option<EngineAuditSink>,
    pub devices: Option<Arc<VirtualDeviceRegistry>>,
    pub device_policy: Option<DevicePolicyChecker>,
    pub host_handler: Option<HostCommandHandler>,
    /// Optional per-execution native command overrides (`Some(handler)` overrides `EngineRegistry`;
    /// `None` masks the registry entry so dispatch falls through to `host_handler` or `ENOENT`).
    pub native_commands: HashMap<String, Option<NativeCommandHandler>>,
    /// Allow WASI HTTP components (`curl.wasm`, `wget.wasm`, `xh.wasm`) to send outgoing
    /// `wasi:http` requests. Default: `true`.
    pub allow_network: bool,
    /// Optional granular network access control policy (CIDR/domain allow & deny + proxy).
    /// When `Some`, supersedes `allow_network`.
    pub network_policy: Option<Arc<NetworkPolicy>>,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            args: Vec::new(),
            cwd: "/".to_string(),
            env: BTreeMap::new(),
            stdin: Vec::new(),
            stdin_shared: None,
            timeout_ms: None,
            abort_handle: None,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_open_handles: DEFAULT_MAX_OPEN_HANDLES,
            memory_limit_bytes: None,
            atomic: false,
            rollback_on_non_zero_exit: false,
            on_stdout_chunk: None,
            on_stderr_chunk: None,
            on_audit: None,
            devices: None,
            device_policy: None,
            host_handler: None,
            native_commands: HashMap::new(),
            allow_network: true,
            network_policy: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecStats {
    pub duration_ms: f64,
    pub peak_open_handles: usize,
    pub leaked_handles_after_teardown: usize,
}

/// Zero-duplication raw execution result (owns single `stdout_bytes`/`stderr_bytes` buffers).
#[derive(Debug, Clone)]
pub struct RawExecResult {
    pub exit_code: i32,
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub aborted: bool,
    pub stats: ExecStats,
    pub network_blocked_count: usize,
    pub network_blocked_targets: Vec<String>,
    pub escalation_hint: Option<crate::escalation::EscalationHint>,
}

#[derive(Debug, Clone)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub aborted: bool,
    pub stats: ExecStats,
    pub network_blocked_count: usize,
    pub network_blocked_targets: Vec<String>,
    pub escalation_hint: Option<crate::escalation::EscalationHint>,
}

fn build_wasmtime_engine(pooling: bool, max_store_memory_bytes: usize) -> Result<Engine> {
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.wasm_component_model_async(true);
    config.epoch_interruption(true);
    config.memory_init_cow(true);
    config.cranelift_opt_level(OptLevel::SpeedAndSize);
    config.generate_address_map(false);
    config.wasm_backtrace_max_frames(None);
    config.wasm_backtrace_details(WasmBacktraceDetails::Disable);
    // Wasmtime requires native unwind info on Windows (x64 SEH / `.pdata`) and rejects disabling it.
    #[cfg(not(target_os = "windows"))]
    config.native_unwind_info(false);
    if pooling {
        let mut pool = PoolingAllocationConfig::default();
        pool.total_component_instances(24);
        pool.total_core_instances(96);
        pool.total_memories(32);
        pool.total_tables(48);
        pool.total_stacks(32);
        pool.max_memory_size(max_store_memory_bytes.max(64 * 1024));
        pool.max_memories_per_component(8);
        pool.max_tables_per_component(16);
        pool.max_core_instances_per_component(64);
        pool.max_unused_warm_slots(24);
        pool.decommit_batch_size(4);
        pool.linear_memory_keep_resident(256 * 1024);
        pool.table_keep_resident(64 * 1024);
        pool.async_stack_keep_resident(64 * 1024);
        pool.pagemap_scan(Enabled::Auto);
        config.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    }
    Engine::new(&config).context("create Wasmtime 52 Engine")
}

/// Top-level Wasmtime 51 dynamic `.wasm` component assembler engine.
pub struct NanocellEngine {
    engine: Engine,
    cache: AotCache,
    brush_linker: Arc<Linker<BrushState>>,
    brush_wasm_path: RwLock<Option<PathBuf>>,
    brush_pre: RwLock<Option<Arc<CommandPre<BrushState>>>>,
    brush_init_lock: std::sync::Mutex<()>,
    registry: Arc<EngineRegistry>,
    default_devices: Arc<VirtualDeviceRegistry>,
    default_memory_limit_bytes: usize,
    memory_budget: Arc<SharedMemoryBudget>,
    ticker_stop: Arc<AtomicBool>,
    ticker_handle: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for NanocellEngine {
    fn drop(&mut self) {
        self.ticker_stop.store(true, Ordering::Relaxed);
        if let Ok(mut slot) = self.ticker_handle.lock()
            && let Some(handle) = slot.take()
        {
            let _ = handle.join();
        }
    }
}

impl NanocellEngine {
    pub fn new(opts: EngineOptions) -> Result<Self> {
        let total_mem_limit = opts.total_memory_limit_bytes.max(64 * 1024);
        let default_mem_limit = opts
            .default_memory_limit_bytes
            .clamp(64 * 1024, total_mem_limit);
        let engine = build_wasmtime_engine(opts.pooling_allocator, default_mem_limit)?;
        let cache = if opts.aot_cache {
            let dir = opts
                .aot_cache_dir
                .filter(|p| !p.as_os_str().to_string_lossy().trim().is_empty())
                .map(|p| AotCache::expand_tilde_path(&p))
                .unwrap_or_else(AotCache::default_cache_dir);
            AotCache::new(Some(dir))?
        } else {
            AotCache::disabled()
        };

        let mut brush_linker = Linker::<BrushState>::new(&engine);
        link_base_wasi(&mut brush_linker)?;
        add_process_to_linker(&mut brush_linker)?;

        let registry = Arc::new(EngineRegistry::new(engine.clone(), cache.clone())?);

        let ticker_stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&ticker_stop);
        let ticker_engine = engine.clone();
        let tick_ms = opts.epoch_tick_ms.max(1);
        let ticker_join = std::thread::Builder::new()
            .name("nanocell-epoch-ticker".to_string())
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(tick_ms));
                    ticker_engine.increment_epoch();
                }
            })
            .context("spawn epoch ticker thread")?;

        let instance = Self {
            engine,
            cache,
            brush_linker: Arc::new(brush_linker),
            brush_wasm_path: RwLock::new(None),
            brush_pre: RwLock::new(None),
            brush_init_lock: std::sync::Mutex::new(()),
            registry,
            default_devices: Arc::new(create_default_device_registry(
                DefaultDevicesOptions::default(),
            )),
            default_memory_limit_bytes: default_mem_limit,
            memory_budget: Arc::new(SharedMemoryBudget::new(total_mem_limit)),
            ticker_stop,
            ticker_handle: std::sync::Mutex::new(Some(ticker_join)),
        };

        if let Some(wasm_dir) = &opts.wasm_dir {
            instance.load_from_wasm_dir_filtered(wasm_dir, &opts.disabled_wasm)?;
        }

        Ok(instance)
    }

    /// Shared elastic memory pool ledger enforced across all concurrent WASI stores.
    pub fn memory_budget(&self) -> &Arc<SharedMemoryBudget> {
        &self.memory_budget
    }

    /// Current shared elastic memory pool ceiling in bytes.
    pub fn total_memory_limit_bytes(&self) -> usize {
        self.memory_budget.limit_bytes()
    }

    /// Configured default per-store Wasm linear memory cap in bytes.
    pub fn default_memory_limit_bytes(&self) -> usize {
        self.default_memory_limit_bytes
    }

    /// Dynamically adjust the shared elastic memory pool ceiling in bytes.
    pub fn set_total_memory_limit_bytes(&self, bytes: usize) {
        self.memory_budget.set_limit_bytes(bytes.max(64 * 1024));
    }

    /// Bytes currently claimed across all live WASI stores (drops back to 0 when idle).
    pub fn memory_used_bytes(&self) -> usize {
        self.memory_budget.used_bytes()
    }

    /// Register `brush.wasm` and all available default WASI 0.3 toolbox components from `wasm_dir`.
    /// Components are loaded lazily on first use so unused tools consume zero RSS.
    pub fn load_from_wasm_dir(&self, wasm_dir: &Path) -> Result<Vec<AotLoadStats>> {
        self.load_from_wasm_dir_filtered(wasm_dir, &[])
    }

    /// Same as [`Self::load_from_wasm_dir`] but skips toolbox components named in `disabled`.
    pub fn load_from_wasm_dir_filtered(
        &self,
        wasm_dir: &Path,
        disabled: &[String],
    ) -> Result<Vec<AotLoadStats>> {
        let brush_path = wasm_dir.join("brush.wasm");
        if brush_path.exists() {
            *crate::write_or_recover(&self.brush_wasm_path) = Some(brush_path);
            *crate::write_or_recover(&self.brush_pre) = None;
        }
        self.registry.register_default_toolbox_filtered(wasm_dir, disabled)
    }

    pub fn load_brush_file(&self, brush_wasm_path: &Path) -> Result<AotLoadStats> {
        let (comp, stats) =
            self.cache
                .load_from_file(&self.engine, "brush", brush_wasm_path)?;
        let pre = Arc::new(CommandPre::new(self.brush_linker.instantiate_pre(&comp)?)?);
        *crate::write_or_recover(&self.brush_wasm_path) = Some(brush_wasm_path.to_path_buf());
        *crate::write_or_recover(&self.brush_pre) = Some(pre);
        Ok(stats)
    }

    fn get_or_load_brush(&self) -> Result<Arc<CommandPre<BrushState>>> {
        if let Some(pre) = crate::read_or_recover(&self.brush_pre).clone() {
            return Ok(pre);
        }
        let _guard = crate::lock_or_recover(&self.brush_init_lock);
        if let Some(pre) = crate::read_or_recover(&self.brush_pre).clone() {
            return Ok(pre);
        }
        let path = crate::read_or_recover(&self.brush_wasm_path)
            .clone()
            .ok_or_else(|| wasmtime::format_err!("brush.wasm not loaded in NanocellEngine"))?;
        let (comp, _stats) = self.cache.load_from_file(&self.engine, "brush", &path)?;
        let pre = Arc::new(CommandPre::new(self.brush_linker.instantiate_pre(&comp)?)?);
        *crate::write_or_recover(&self.brush_pre) = Some(Arc::clone(&pre));
        Ok(pre)
    }

    pub fn registry(&self) -> &Arc<EngineRegistry> {
        &self.registry
    }

    pub fn create_abort_handle(&self) -> ExecAbortHandle {
        ExecAbortHandle::new(self.engine.clone())
    }

    /// Register any WASI 0.3 (`wasm32-wasip3`) Component file exporting `wasi:cli/run`
    /// (with full VFS, `PolicyVfs`, and `NetworkPolicy`-enforced `wasi:http/client`).
    pub fn register_wasip3_file(
        &self,
        cmd_name: &str,
        wasm_path: &Path,
        opts: RegisterWasmOptions,
    ) -> Result<AotLoadStats> {
        self.registry.register_wasip3_file(cmd_name, wasm_path, opts)
    }

    /// Register any WASI 0.3 (`wasm32-wasip3`) Component bytes exporting `wasi:cli/run`
    /// (with full VFS, `PolicyVfs`, and `NetworkPolicy`-enforced `wasi:http/client`).
    pub fn register_wasip3_bytes(
        &self,
        cmd_name: &str,
        wasm_bytes: &[u8],
        opts: RegisterWasmOptions,
    ) -> Result<AotLoadStats> {
        self.registry
            .register_wasip3_bytes(cmd_name, wasm_bytes, opts)
    }

    /// Backwards-compatible alias for [`Self::register_wasip3_file`].
    pub fn register_wasm_file(
        &self,
        cmd_name: &str,
        wasm_path: &Path,
        opts: RegisterWasmOptions,
    ) -> Result<AotLoadStats> {
        self.register_wasip3_file(cmd_name, wasm_path, opts)
    }

    /// Backwards-compatible alias for [`Self::register_wasip3_bytes`].
    pub fn register_wasm_bytes(
        &self,
        cmd_name: &str,
        wasm_bytes: &[u8],
        opts: RegisterWasmOptions,
    ) -> Result<AotLoadStats> {
        self.register_wasip3_bytes(cmd_name, wasm_bytes, opts)
    }

    /// Execute a bash script inside `brush.wasm` returning raw byte buffers (zero duplicate String allocation).
    pub async fn exec_bash_raw(
        &self,
        vfs: SharedVfs,
        script: &str,
        opts: ExecOptions,
    ) -> Result<RawExecResult> {
        for arg in &opts.args {
            if arg.contains('\0') {
                return Err(wasmtime::format_err!(
                    "exec args must not contain NUL bytes"
                ));
            }
        }

        let brush_pre = self.get_or_load_brush()?;

        let t0 = Instant::now();
        let cwd = if opts.cwd == "/" {
            "/".to_string()
        } else {
            normalize_path(&opts.cwd).unwrap_or_else(|_| "/".to_string())
        };
        let wrapped = wrap_shebang_script(script);
        let body = wrapped.as_deref().unwrap_or(script);
        let effective_script = build_effective_bash_script(&cwd, &[], &opts.args, body);

        // Optional atomic snapshot before execution
        let snap_id = if opts.atomic {
            let mut g = crate::lock_vfs(&vfs)
                .map_err(|e| wasmtime::format_err!("atomic snapshot failed: {e}"))?;
            Some(
                g.snapshot(Some("__nanocell_atomic_exec"))
                    .map_err(|e| wasmtime::format_err!("atomic snapshot failed: {e}"))?
                    .id,
            )
        } else {
            None
        };

        let stdin_pipe = if let Some(shared) = opts.stdin_shared.clone() {
            BytePipe::from_shared_bytes(shared)
        } else {
            BytePipe::from_bytes(&opts.stdin)
        };
        let stdout_cap = BoundedCapture::new(opts.max_output_bytes, opts.on_stdout_chunk.clone());
        let stderr_cap = BoundedCapture::new(opts.max_output_bytes, opts.on_stderr_chunk.clone());

        let mut env_pairs: Vec<(String, String)> = Vec::with_capacity(opts.env.len() + 4);
        if !opts.env.contains_key("PWD") {
            env_pairs.push(("PWD".to_string(), cwd.clone()));
        }
        if !opts.env.contains_key("HOME") {
            env_pairs.push(("HOME".to_string(), "/root".to_string()));
        }
        if !opts.env.contains_key("TMPDIR") {
            env_pairs.push(("TMPDIR".to_string(), "/tmp".to_string()));
        }
        if !opts.env.contains_key("PATH") {
            env_pairs.push(("PATH".to_string(), "/bin:/usr/bin".to_string()));
        }
        for (k, v) in &opts.env {
            env_pairs.push((k.clone(), v.clone()));
        }

        let mut builder = WasiCtx::builder();
        builder
            .args(&["brush", "-c", &effective_script])
            .envs(&env_pairs)
            .initial_cwd("/")
            .stdin(stdin_pipe.clone())
            .stdout(stdout_cap.clone())
            .stderr(stderr_cap.clone());

        let devices = opts
            .devices
            .clone()
            .unwrap_or_else(|| Arc::clone(&self.default_devices));

        let dev_io = ProcessDevIo {
            stdin_pipe: Some(stdin_pipe),
            stdout_pipe: None,
            stderr_pipe: None,
            stdout_capture: Some(stdout_cap.clone()),
            stderr_capture: Some(stderr_cap.clone()),
            extra_fds: BTreeMap::new(),
        };

        let mem_limit = opts
            .memory_limit_bytes
            .unwrap_or(self.default_memory_limit_bytes);

        let effective_net_policy = opts
            .network_policy
            .clone()
            .unwrap_or_else(|| crate::net::policy::legacy_network_policy(opts.allow_network));
        let network_blocks = Arc::new(NetworkBlockTracker::default());
        let deadline = opts
            .timeout_ms
            .filter(|&ms| ms > 0)
            .map(|ms| Instant::now() + Duration::from_millis(ms));
        let abort_flag = opts
            .abort_handle
            .as_ref()
            .map(ExecAbortHandle::flag)
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));

        let (mut store, open_counter, peak_counter) = build_brush_store(
            &self.engine,
            BrushStoreParams {
                wasi: builder.build(),
                vfs: Arc::clone(&vfs),
                devices,
                dev_io,
                device_policy: opts.device_policy.clone(),
                env: env_pairs,
                max_open_handles: opts.max_open_handles,
                registry: Arc::clone(&self.registry),
                brush_pre: Arc::clone(&brush_pre),
                shell_depth: 0,
                host_handler: opts.host_handler.clone(),
                native_commands: Arc::new(opts.native_commands),
                network_policy: effective_net_policy,
                network_blocks: Arc::clone(&network_blocks),
                max_output_bytes: opts.max_output_bytes,
                memory_limit_bytes: mem_limit,
                memory_budget: Some(Arc::clone(&self.memory_budget)),
                deadline,
                abort_flag,
            },
        );

        let (exit_code, timed_out, aborted, run_err) = {
            if opts.abort_handle.as_ref().is_some_and(|h| h.is_aborted()) {
                drop(store);
                (130, false, true, None)
            } else {
                let run_fut = async {
                    let cmd = brush_pre.instantiate_async(&mut store).await?;
                    let res = store
                        .run_concurrent(async move |s| cmd.wasi_cli_run().call_run(s).await)
                        .await;
                    Ok::<i32, wasmtime::Error>(extract_exit_code(res))
                };

                let out = match run_with_timeout_and_abort(
                    run_fut,
                    opts.timeout_ms
                        .filter(|&ms| ms > 0)
                        .map(Duration::from_millis),
                    opts.abort_handle.as_ref(),
                )
                .await
                {
                    TimedOutcome::Completed(Ok(code)) => (code, false, false, None),
                    TimedOutcome::Completed(Err(e)) => (1, false, false, Some(e)),
                    TimedOutcome::TimedOut => (124, true, false, None),
                    TimedOutcome::Aborted => (130, false, true, None),
                };
                drop(store);
                out
            }
            // Store has been dropped: all WASI descriptors released & all child tasks aborted!
        };

        // Handle atomic rollback / snapshot cleanup
        if let Some(sid) = snap_id {
            let should_rollback = timed_out
                || aborted
                || run_err.is_some()
                || (opts.rollback_on_non_zero_exit && exit_code != 0);
            if let Ok(mut g) = crate::lock_vfs(&vfs) {
                if should_rollback {
                    let _ = g.rollback(&sid);
                }
                let _ = g.delete_snapshot(&sid);
            }
        }

        let duration_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let leaked = open_counter.load(Ordering::Relaxed);
        let peak = peak_counter.load(Ordering::Relaxed);

        if let Some(sink) = &opts.on_audit {
            sink(EngineAuditEvent {
                ts: nanocell_vfs::types::now_ms(),
                kind: if timed_out {
                    "exec.timeout".to_string()
                } else if aborted {
                    "exec.abort".to_string()
                } else {
                    "exec.finish".to_string()
                },
                component: "brush-wasip3".to_string(),
                exit_code: Some(exit_code),
                timed_out,
                duration_ms,
                detail: run_err.as_ref().map(|e| e.to_string()),
            });
        }

        if let Some(err) = run_err {
            return Err(err);
        }

        let (stdout_bytes, stdout_truncated) = stdout_cap.take_bytes();
        let (stderr_bytes, stderr_truncated) = stderr_cap.take_bytes();
        let (network_blocked_count, network_blocked_targets) = network_blocks.snapshot();
        let escalation_hint = if exit_code != 0 && !timed_out && !aborted {
            if stderr_bytes.is_empty() {
                crate::escalation::detect_shell_escalation_hint(exit_code, "")
            } else {
                let stderr_lossy = String::from_utf8_lossy(&stderr_bytes);
                crate::escalation::detect_shell_escalation_hint(exit_code, &stderr_lossy)
            }
        } else {
            None
        };

        Ok(RawExecResult {
            exit_code,
            stdout_bytes,
            stderr_bytes,
            stdout_truncated,
            stderr_truncated,
            timed_out,
            aborted,
            stats: ExecStats {
                duration_ms,
                peak_open_handles: peak,
                leaked_handles_after_teardown: leaked,
            },
            network_blocked_count,
            network_blocked_targets,
            escalation_hint,
        })
    }

    /// Load, link, and reflect a WASI 0.3 `.wasm` component file exposing custom WIT
    /// interfaces for Core Sandbox PTC (including dual-export CLI+WIT components).
    pub fn load_wit_ptc_file(
        &self,
        wasm_path: &Path,
        opts: crate::wit_ptc::WitPtcLoadOptions,
    ) -> Result<(Arc<crate::wit_ptc::WitPtcComponent>, AotLoadStats)> {
        let (comp, stats) =
            crate::wit_ptc::WitPtcComponent::load_file(&self.engine, &self.cache, wasm_path, opts)?;
        Ok((Arc::new(comp), stats))
    }

    /// Load, link, and reflect an in-memory WASI 0.3 `.wasm` component exposing custom WIT
    /// interfaces for Core Sandbox PTC.
    pub fn load_wit_ptc_bytes(
        &self,
        wasm_bytes: &[u8],
        opts: crate::wit_ptc::WitPtcLoadOptions,
    ) -> Result<(Arc<crate::wit_ptc::WitPtcComponent>, AotLoadStats)> {
        let (comp, stats) =
            crate::wit_ptc::WitPtcComponent::load_bytes(&self.engine, &self.cache, wasm_bytes, opts)?;
        Ok((Arc::new(comp), stats))
    }

    /// Dynamically invoke an exported WIT function on `comp` using JSON/binary arguments
    /// over `vfs` with full `PolicyVfs`, `NetworkPolicy`, memory limits, and epoch timeout.
    pub async fn invoke_wit_ptc(
        &self,
        comp: &crate::wit_ptc::WitPtcComponent,
        vfs: SharedVfs,
        interface_or_ns: &str,
        func_name: &str,
        args: &serde_json::Value,
        opts: crate::wit_ptc::WitPtcInvokeOptions,
    ) -> Result<crate::wit_ptc::WitPtcInvokeOutput> {
        comp.invoke(
            vfs,
            Arc::clone(&self.default_devices),
            self.default_memory_limit_bytes,
            Some(Arc::clone(&self.memory_budget)),
            interface_or_ns,
            func_name,
            args,
            opts,
        )
        .await
    }

    /// Zero-JSON raw [`wasmtime::component::Val`] invocation fast path for direct Core Sandbox integration.
    pub async fn invoke_wit_ptc_vals(
        &self,
        comp: &crate::wit_ptc::WitPtcComponent,
        vfs: SharedVfs,
        interface_or_ns: &str,
        func_name: &str,
        params: Vec<wasmtime::component::Val>,
        opts: crate::wit_ptc::WitPtcInvokeOptions,
    ) -> Result<crate::wit_ptc::WitPtcRawValOutput> {
        comp.invoke_raw_vals(
            vfs,
            Arc::clone(&self.default_devices),
            self.default_memory_limit_bytes,
            Some(Arc::clone(&self.memory_budget)),
            interface_or_ns,
            func_name,
            params,
            opts,
        )
        .await
    }

    /// Execute a bash script inside `brush.wasm` over `vfs` with full RIIR toolbox,
    /// `devfs`, `epoch_interruption` hard timeout, and optional atomic VFS rollback.
    pub async fn exec_bash(
        &self,
        vfs: SharedVfs,
        script: &str,
        opts: ExecOptions,
    ) -> Result<ExecResult> {
        let raw = self.exec_bash_raw(vfs, script, opts).await?;
        let stdout = String::from_utf8_lossy(&raw.stdout_bytes).into_owned();
        let stderr = String::from_utf8_lossy(&raw.stderr_bytes).into_owned();
        Ok(ExecResult {
            exit_code: raw.exit_code,
            stdout,
            stderr,
            stdout_bytes: raw.stdout_bytes,
            stderr_bytes: raw.stderr_bytes,
            stdout_truncated: raw.stdout_truncated,
            stderr_truncated: raw.stderr_truncated,
            timed_out: raw.timed_out,
            aborted: raw.aborted,
            stats: raw.stats,
            network_blocked_count: raw.network_blocked_count,
            network_blocked_targets: raw.network_blocked_targets,
            escalation_hint: raw.escalation_hint,
        })
    }
}

const SHELL_INTERPRETERS: &[&str] = &[
    "sh", "bash", "dash", "ash", "zsh", "ksh", "brush", "nanocell",
];

/// Parse the first-line `#!` interpreter of an inline script (resolving `/usr/bin/env [-S] cmd`).
/// Returns `None` when there is no shebang, or for Nanocell's exact runtime directives (`#!core`, `#!os`).
pub fn parse_inline_shebang(script: &str) -> Option<(String, Vec<String>)> {
    let rest = script.strip_prefix("#!")?;
    let first_line = match rest.find('\n') {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    let trimmed = first_line.trim();
    if matches!(trimmed, "core" | "os") {
        return None;
    }
    crate::process::parse_shebang_line(trimmed)
}

/// If `script` starts with a shebang for a non-shell interpreter (e.g. `#!/usr/bin/env python3`),
/// return a Bash wrapper that writes the script to a temp file and executes it with `"$@"`, so the
/// engine's `#!` resolution launches the right interpreter and forwards positional args.
pub fn wrap_shebang_script(script: &str) -> Option<String> {
    let (command, _) = parse_inline_shebang(script)?;
    if SHELL_INTERPRETERS.contains(&command.as_str()) {
        return None;
    }
    let mut delim = String::from("NANOCELL_SHEBANG_EOF");
    while script.contains(&delim) {
        delim.push_str("_X");
    }
    let body = if script.ends_with('\n') {
        script.to_string()
    } else {
        format!("{script}\n")
    };
    Some(format!(
        "(cd / && mkdir -p \"${{TMPDIR:-/tmp}}\") </dev/null 2>/dev/null\n\
         __nc_sb=$(mktemp \"${{TMPDIR:-/tmp}}/nanocell-sb-XXXXXX\" </dev/null 2>/dev/null || mktemp \"$PWD/.nanocell-sb-XXXXXX\" </dev/null) || exit 1\n\
         cat > \"$__nc_sb\" <<'{delim}'\n\
         {body}{delim}\n\
         chmod +x \"$__nc_sb\" </dev/null\n\
         \"$__nc_sb\" \"$@\"\n\
         __nc_rc=$?\n\
         rm -f \"$__nc_sb\" </dev/null\n\
         exit $__nc_rc\n"
    ))
}

#[cfg(test)]
mod shebang_tests {
    use super::*;

    #[test]
    fn parses_inline_shebang_and_ignores_runtime_directives_and_shells() {
        assert_eq!(parse_inline_shebang("#!os\nls"), None);
        assert_eq!(parse_inline_shebang("#!core\nls"), None);
        assert_eq!(
            parse_inline_shebang("#!/usr/bin/env os\nx"),
            Some(("os".to_string(), Vec::new()))
        );
        assert_eq!(
            parse_inline_shebang("#!/usr/bin/core\nx"),
            Some(("core".to_string(), Vec::new()))
        );
        assert_eq!(
            parse_inline_shebang("#!osascript\nx"),
            Some(("osascript".to_string(), Vec::new()))
        );
        assert_eq!(parse_inline_shebang("echo #!/bin/sh"), None);
        assert_eq!(
            parse_inline_shebang("#!/usr/bin/env -S python3 -u\nx"),
            Some(("python3".to_string(), vec!["-u".to_string()]))
        );
        assert_eq!(wrap_shebang_script("#!/usr/bin/env bash\necho"), None);
        let wrapped = wrap_shebang_script("#!/usr/bin/env python3\nprint('NANOCELL_SHEBANG_EOF')")
            .expect("should wrap python3 shebang");
        assert!(wrapped.contains("NANOCELL_SHEBANG_EOF_X"));
    }

    #[tokio::test]
    async fn exec_abort_handle_wakes_without_lost_wakeup() {
        let mut config = Config::new();
        config.epoch_interruption(true);
        let engine = Engine::new(&config).expect("create engine");

        // 1. Pre-aborted handle resolves immediately without blocking.
        let pre = ExecAbortHandle::new(engine.clone());
        pre.abort();
        assert!(pre.is_aborted());
        tokio::time::timeout(Duration::from_millis(200), pre.cancelled())
            .await
            .expect("pre-aborted cancelled() should resolve immediately");

        // 2. Concurrent abort wakes an already-created (not yet polled) future.
        let handle = ExecAbortHandle::new(engine);
        let fut = handle.cancelled();
        handle.abort();
        tokio::time::timeout(Duration::from_millis(200), fut)
            .await
            .expect("cancelled() created before abort() must not miss wakeup");
    }

    #[test]
    fn wasmtime_engine_builds_cleanly_in_ondemand_and_pooling_modes() {
        let on_demand = build_wasmtime_engine(false, DEFAULT_MEMORY_LIMIT_BYTES)
            .expect("create on-demand engine");
        let pooling = build_wasmtime_engine(true, DEFAULT_MEMORY_LIMIT_BYTES)
            .expect("create pooling engine");
        // Both allocation strategies share identical compilation settings, so precompiled
        // `.cwasm` artifacts remain interchangeable across on-demand and pooling engines.
        let hash = |e: &Engine| {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            e.precompile_compatibility_hash().hash(&mut h);
            h.finish()
        };
        assert_eq!(hash(&on_demand), hash(&pooling));
    }
}
