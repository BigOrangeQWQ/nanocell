use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use nanocell_core::{CoreExecutor, ShellBridgeConfig};
use nanocell_engine::{
    AotLoadStats, DEFAULT_TOOLBOX_WASM_FILES, EngineAuditEvent, EngineOptions, ExecAbortHandle,
    ExecOptions, ExecStats, HostCommandHandler, HostCommandRequest, HostCommandResponse,
    NATIVE_BUILTIN_COMMANDS, NanocellEngine, OutputChunkCallback, RegisterWasmOptions,
    UUTILS_COREUTILS_COMMANDS, WASM_TOOLBOX_COMMANDS, default_toolbox_commands,
};

use crate::devices::NativeDeviceRegistry;
use crate::in_process::{
    JsPtcTsfn, NativeScriptAbortHandle, make_ptc_handler, parse_network_policy_json,
    resolve_ptc_exec_inputs,
};
use crate::monty::{JsMontyExecOptions, JsMontyExecResult, run_monty_exec};
use crate::ptc::NativePtcRegistry;
use crate::quickjs::{JsQuickJsExecOptions, JsQuickJsExecResult, run_quickjs_exec};
use crate::vfs::NativeVfs;

/// Threshold above which async JS->Rust binary inputs (`stdin` / `registerWasmBytes`) stay pinned
/// in V8 via `napi_ref` (zero `memcpy`), while tiny payloads (`<= 4 KiB`) copy immediately to avoid
/// cross-thread `napi_delete_reference` finalizer overhead.
const ASYNC_ZERO_COPY_THRESHOLD_BYTES: usize = 4 * 1024;

/// Micro-batch threshold for `onStdoutChunk` / `onStderrChunk` streaming callbacks so rapid small
/// writes (e.g. `seq 100000`) do not flood Node's libuv ThreadsafeFunction queue.
const STREAM_BATCH_BYTES: usize = 16 * 1024;
const STREAM_BATCH_FLUSH_MS: u64 = 2;

/// Thin `Send + Sync` wrapper around a pinned N-API `Buffer` for zero-copy reads on Tokio threads.
struct PinnedJsBuffer(Buffer);

// SAFETY: `napi::bindgen_prelude::Buffer` holds an owned `napi_ref` keeping the underlying V8
// ArrayBuffer alive until dropped, and we only expose immutable `&[u8]` reads on Tokio threads.
unsafe impl Send for PinnedJsBuffer {}
unsafe impl Sync for PinnedJsBuffer {}

impl AsRef<[u8]> for PinnedJsBuffer {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct JsEngineOptions {
    pub wasm_dir: Option<String>,
    pub aot_cache: Option<bool>,
    pub aot_cache_dir: Option<String>,
    pub epoch_tick_ms: Option<u32>,
    pub default_memory_limit_bytes: Option<u32>,
    pub total_memory_limit_bytes: Option<u32>,
    pub pooling_allocator: Option<bool>,
    pub disabled_wasm: Option<Vec<String>>,
}

#[napi(object)]
#[derive(Clone)]
pub struct JsAotLoadStats {
    pub name: String,
    pub cache_hit: bool,
    pub load_ms: f64,
    pub cwasm_bytes: i64,
}

impl From<AotLoadStats> for JsAotLoadStats {
    fn from(s: AotLoadStats) -> Self {
        Self {
            name: s.name,
            cache_hit: s.cache_hit,
            load_ms: s.load_ms,
            cwasm_bytes: s.cwasm_bytes as i64,
        }
    }
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct JsRegisterWasmOptions {
    pub argv_prefix: Option<Vec<String>>,
    pub component_name: Option<String>,
    pub aliases: Option<Vec<String>>,
}

#[napi(object)]
#[derive(Clone)]
pub struct JsEngineAuditEvent {
    pub ts: i64,
    pub kind: String,
    pub component: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: f64,
    pub detail: Option<String>,
}

impl From<EngineAuditEvent> for JsEngineAuditEvent {
    fn from(e: EngineAuditEvent) -> Self {
        Self {
            ts: e.ts,
            kind: e.kind,
            component: e.component,
            exit_code: e.exit_code,
            timed_out: e.timed_out,
            duration_ms: e.duration_ms,
            detail: e.detail,
        }
    }
}

#[napi(object)]
#[derive(Clone)]
pub struct JsExecStats {
    pub duration_ms: f64,
    pub peak_open_handles: u32,
    pub leaked_handles_after_teardown: u32,
}

impl From<ExecStats> for JsExecStats {
    fn from(s: ExecStats) -> Self {
        Self {
            duration_ms: s.duration_ms,
            peak_open_handles: s.peak_open_handles as u32,
            leaked_handles_after_teardown: s.leaked_handles_after_teardown as u32,
        }
    }
}

/// Zero-copy execution result: `stdoutBytes` and `stderrBytes` are transferred directly to V8
/// via `napi_create_external_buffer` (`0 memcpy`). TS wrapper exposes lazy `.stdout` / `.stderr`.
#[napi(object)]
pub struct JsExecResult {
    pub exit_code: i32,
    pub stdout_bytes: Buffer,
    pub stderr_bytes: Buffer,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub aborted: bool,
    pub stats: JsExecStats,
    pub escalation_hint: Option<String>,
}

#[napi(object)]
pub struct JsHostCommandRequest {
    pub command: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: String,
    pub stdin: Buffer,
}

#[napi(object)]
pub struct JsHostCommandResponse {
    pub exit_code: i32,
    pub stdout: Option<Either<Buffer, String>>,
    pub stderr: Option<Either<Buffer, String>>,
}

pub(crate) type JsChunkTsfn = ThreadsafeFunction<Buffer, (), Buffer, Status, false>;
type JsAuditTsfn = ThreadsafeFunction<JsEngineAuditEvent, (), JsEngineAuditEvent, Status, false>;
pub(crate) type JsHostCmdTsfn = ThreadsafeFunction<
    JsHostCommandRequest,
    Promise<Option<JsHostCommandResponse>>,
    JsHostCommandRequest,
    Status,
    false,
>;

#[napi(object)]
#[derive(Clone)]
pub struct JsToolboxMetadata {
    pub wasm_files: Vec<String>,
    pub coreutils_commands: Vec<String>,
    pub native_builtin_commands: Vec<String>,
    pub wasm_toolbox_commands: Vec<String>,
    pub default_commands: Vec<String>,
}

/// Return the authoritative WASI 0.3 toolbox component filenames and command catalogs
/// directly from Rust `nanocell-engine`.
#[napi]
pub fn get_toolbox_metadata() -> JsToolboxMetadata {
    JsToolboxMetadata {
        wasm_files: DEFAULT_TOOLBOX_WASM_FILES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        coreutils_commands: UUTILS_COREUTILS_COMMANDS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        native_builtin_commands: NATIVE_BUILTIN_COMMANDS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        wasm_toolbox_commands: WASM_TOOLBOX_COMMANDS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        default_commands: default_toolbox_commands(),
    }
}

#[napi(object, object_to_js = false)]
pub struct JsExecOptions {
    pub args: Option<Vec<String>>,
    pub cwd: Option<String>,
    pub env: Option<HashMap<String, String>>,
    pub stdin: Option<Either<Buffer, String>>,
    pub timeout_ms: Option<u32>,
    pub max_output_bytes: Option<u32>,
    pub max_open_handles: Option<u32>,
    pub memory_limit_bytes: Option<u32>,
    pub atomic: Option<bool>,
    pub rollback_on_non_zero_exit: Option<bool>,
    pub allow_network: Option<bool>,
    pub network_policy_json: Option<String>,
    pub disabled_native_commands: Option<Vec<String>>,
    pub ptc_tools_display_dir: Option<String>,
    #[napi(ts_type = "(chunk: Buffer) => void")]
    pub on_stdout_chunk: Option<JsChunkTsfn>,
    #[napi(ts_type = "(chunk: Buffer) => void")]
    pub on_stderr_chunk: Option<JsChunkTsfn>,
    #[napi(ts_type = "(event: JsEngineAuditEvent) => void")]
    pub on_audit: Option<JsAuditTsfn>,
    #[napi(
        ts_type = "(req: JsHostCommandRequest) => Promise<JsHostCommandResponse | null | undefined>"
    )]
    pub host_handler: Option<JsHostCmdTsfn>,
    #[napi(
        ts_type = "(req: JsPtcToolRequest) => Promise<JsPtcToolResponse | null | undefined>"
    )]
    pub ptc_handler: Option<JsPtcTsfn>,
}

/// Zero-polling cancellation handle linked to a JS `AbortSignal`.
#[napi]
pub struct NativeAbortHandle {
    pub(crate) inner: ExecAbortHandle,
}

#[napi]
impl NativeAbortHandle {
    #[napi]
    pub fn abort(&self) {
        self.inner.abort();
    }

    #[napi]
    pub fn is_aborted(&self) -> bool {
        self.inner.is_aborted()
    }
}

pub(crate) struct MicroBatcher {
    buf: Vec<u8>,
    last_flush: Instant,
    tsfn: Arc<JsChunkTsfn>,
}

impl MicroBatcher {
    fn new(tsfn: JsChunkTsfn) -> Self {
        Self {
            buf: Vec::new(),
            last_flush: Instant::now(),
            tsfn: Arc::new(tsfn),
        }
    }

    fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        // If incoming chunk alone is already >= batch threshold and buffer is empty, emit directly.
        if self.buf.is_empty() && data.len() >= STREAM_BATCH_BYTES {
            let _ = self
                .tsfn
                .call(Buffer::from(data.to_vec()), ThreadsafeFunctionCallMode::NonBlocking);
            self.last_flush = Instant::now();
            return;
        }
        self.buf.extend_from_slice(data);
        if self.buf.len() >= STREAM_BATCH_BYTES
            || self.last_flush.elapsed() >= Duration::from_millis(STREAM_BATCH_FLUSH_MS)
        {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if !self.buf.is_empty() {
            let batch = std::mem::take(&mut self.buf);
            let _ = self
                .tsfn
                .call(Buffer::from(batch), ThreadsafeFunctionCallMode::NonBlocking);
            self.last_flush = Instant::now();
        }
    }

    pub(crate) fn take_flush(&mut self) -> Option<(Arc<JsChunkTsfn>, Vec<u8>)> {
        if !self.buf.is_empty() {
            let batch = std::mem::take(&mut self.buf);
            self.last_flush = Instant::now();
            Some((Arc::clone(&self.tsfn), batch))
        } else {
            None
        }
    }
}

pub(crate) fn make_batched_chunk_callback(
    tsfn: Option<JsChunkTsfn>,
) -> (Option<OutputChunkCallback>, Option<Arc<Mutex<MicroBatcher>>>) {
    match tsfn {
        Some(f) => {
            let batcher = Arc::new(Mutex::new(MicroBatcher::new(f)));
            let batcher_cb = Arc::clone(&batcher);
            let cb: OutputChunkCallback = Arc::new(move |chunk: &[u8]| {
                if let Ok(mut guard) = batcher_cb.lock() {
                    guard.push(chunk);
                }
            });
            (Some(cb), Some(batcher))
        }
        None => (None, None),
    }
}

pub(crate) fn make_host_handler(tsfn: Option<JsHostCmdTsfn>) -> Option<HostCommandHandler> {
    tsfn.map(|f| {
        let f = Arc::new(f);
        let handler: HostCommandHandler = Arc::new(move |req: HostCommandRequest| {
            let f = Arc::clone(&f);
            Box::pin(async move {
                let js_req = JsHostCommandRequest {
                    command: req.command,
                    args: req.args,
                    env: req.env.into_iter().collect(),
                    cwd: req.cwd,
                    // Zero-copy handoff of stdin Vec<u8> -> V8 Buffer
                    stdin: Buffer::from(req.stdin),
                };
                let promise = f.call_async(js_req).await.ok()?;
                let resp_opt = promise.await.ok()?;
                resp_opt.map(|resp| {
                    let stdout = match resp.stdout {
                        Some(Either::A(buf)) => buf.as_ref().to_vec(),
                        Some(Either::B(s)) => s.into_bytes(),
                        None => Vec::new(),
                    };
                    let stderr = match resp.stderr {
                        Some(Either::A(buf)) => buf.as_ref().to_vec(),
                        Some(Either::B(s)) => s.into_bytes(),
                        None => Vec::new(),
                    };
                    HostCommandResponse {
                        exit_code: resp.exit_code,
                        stdout,
                        stderr,
                    }
                })
            })
        });
        handler
    })
}

/// Unified native execution handle backed by `nanocell-core::CoreExecutor` over
/// `nanocell-engine` (Wasmtime 51 WASI 0.3 + QuickJS-NG/Oxc + Monty Python 3).
#[napi]
pub struct NativeEngine {
    inner: Arc<CoreExecutor>,
}

#[napi]
impl NativeEngine {
    #[napi(constructor)]
    pub fn new(opts: Option<JsEngineOptions>) -> Result<Self> {
        let o = opts.unwrap_or_default();
        let default_mem_opt = o.default_memory_limit_bytes.map(|v| v as usize);
        let total_mem = o
            .total_memory_limit_bytes
            .map(|v| v as usize)
            .unwrap_or_else(|| {
                nanocell_engine::DEFAULT_TOTAL_MEMORY_LIMIT_BYTES
                    .max(default_mem_opt.unwrap_or(0))
            })
            .max(64 * 1024);
        let default_mem = default_mem_opt
            .unwrap_or_else(|| nanocell_engine::derive_per_store_memory_limit(total_mem))
            .clamp(64 * 1024, total_mem);
        let executor = CoreExecutor::new(EngineOptions {
            wasm_dir: o.wasm_dir.map(PathBuf::from),
            aot_cache: o.aot_cache.unwrap_or(true),
            aot_cache_dir: o
                .aot_cache_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            epoch_tick_ms: o.epoch_tick_ms.map(u64::from).unwrap_or(10),
            default_memory_limit_bytes: default_mem,
            total_memory_limit_bytes: total_mem,
            pooling_allocator: o.pooling_allocator.unwrap_or(false),
            disabled_wasm: o.disabled_wasm.unwrap_or_default(),
        })
        .map_err(|e| Error::new(Status::GenericFailure, format!("NativeEngine::new failed: {e}")))?;
        Ok(Self {
            inner: Arc::new(executor),
        })
    }

    #[napi]
    pub fn total_memory_limit_bytes(&self) -> u32 {
        self.inner
            .engine()
            .total_memory_limit_bytes()
            .min(u32::MAX as usize) as u32
    }

    #[napi]
    pub fn memory_used_bytes(&self) -> u32 {
        self.inner
            .engine()
            .memory_used_bytes()
            .min(u32::MAX as usize) as u32
    }

    #[napi]
    pub fn create_abort_handle(&self) -> NativeAbortHandle {
        NativeAbortHandle {
            inner: self.inner.engine().create_abort_handle(),
        }
    }

    pub(crate) fn inner(&self) -> &Arc<NanocellEngine> {
        self.inner.engine()
    }

    pub(crate) fn executor(&self) -> &Arc<CoreExecutor> {
        &self.inner
    }

    #[napi]
    pub fn list_commands(&self) -> Vec<String> {
        self.inner.engine().registry().list_commands()
    }

    #[napi]
    pub fn has_command(&self, cmd_name: String) -> bool {
        self.inner.engine().registry().has(&cmd_name)
    }

    /// Synchronously register a WASI 0.3 (`wasm32-wasip3`) Component file exporting `wasi:cli/run`
    /// under `cmd_name` (and optional `opts.aliases`), with VFS and `wasi:http/client` support.
    #[napi]
    pub fn register_wasip3_file(
        &self,
        cmd_name: String,
        wasm_path: String,
        opts: Option<JsRegisterWasmOptions>,
    ) -> Result<JsAotLoadStats> {
        let ropts = RegisterWasmOptions {
            argv_prefix: opts.as_ref().and_then(|o| o.argv_prefix.clone()),
            component_name: opts.as_ref().and_then(|o| o.component_name.clone()),
            aliases: opts
                .as_ref()
                .and_then(|o| o.aliases.clone())
                .unwrap_or_default(),
        };
        let stats = self
            .inner
            .engine()
            .register_wasip3_file(&cmd_name, &PathBuf::from(wasm_path), ropts)
            .map_err(|e| {
                Error::new(
                    Status::GenericFailure,
                    format!("registerWasip3File failed: {e}"),
                )
            })?;
        Ok(stats.into())
    }

    /// Asynchronously compile & register a WASI 0.3 (`wasm32-wasip3`) Component from JS bytes
    /// exporting `wasi:cli/run` on a Tokio blocking thread using a pinned V8 `Buffer`.
    #[napi]
    pub async fn register_wasip3_bytes(
        &self,
        cmd_name: String,
        wasm_bytes: Buffer,
        opts: Option<JsRegisterWasmOptions>,
    ) -> Result<JsAotLoadStats> {
        let engine = Arc::clone(self.inner.engine());
        let pinned = PinnedJsBuffer(wasm_bytes);
        let ropts = RegisterWasmOptions {
            argv_prefix: opts.as_ref().and_then(|o| o.argv_prefix.clone()),
            component_name: opts.as_ref().and_then(|o| o.component_name.clone()),
            aliases: opts
                .as_ref()
                .and_then(|o| o.aliases.clone())
                .unwrap_or_default(),
        };
        let stats = tokio::task::spawn_blocking(move || {
            engine.register_wasip3_bytes(&cmd_name, pinned.as_ref(), ropts)
        })
        .await
        .map_err(|e| {
            Error::new(
                Status::GenericFailure,
                format!("registerWasip3Bytes join error: {e}"),
            )
        })?
        .map_err(|e| {
            Error::new(
                Status::GenericFailure,
                format!("registerWasip3Bytes failed: {e}"),
            )
        })?;
        Ok(stats.into())
    }

    /// Execute a bash script through `nanocell-core::CoreExecutor` over a Rust-resident `NativeVfs`.
    /// - Zero N-API calls during shell & VFS execution
    /// - 4 KiB threshold pinned zero-copy `stdin`
    /// - Zero-copy external `Buffer` `stdoutBytes` / `stderrBytes`
    /// - Micro-batched streaming callbacks, async `HostCommandHandler`, and per-exec PTC bridge
    ///   for embedded `python3`/`node`/`ts` invocations inside bash
    #[napi]
    pub async fn exec_bash(
        &self,
        vfs: &NativeVfs,
        script: String,
        opts: Option<JsExecOptions>,
        devices: Option<&NativeDeviceRegistry>,
        abort_handle: Option<&NativeAbortHandle>,
        native_ptc: Option<&NativePtcRegistry>,
    ) -> Result<JsExecResult> {
        let shared_vfs = vfs.shared();
        let dev_policy = vfs.device_policy();
        let dev_reg = devices.map(|d| d.snapshot_arc());
        let abort_inner = abort_handle.map(|h| h.inner.clone());
        let executor = Arc::clone(&self.inner);

        let mut exec_opts = ExecOptions {
            devices: dev_reg,
            device_policy: dev_policy,
            abort_handle: abort_inner,
            ..Default::default()
        };

        let mut stdout_batcher = None;
        let mut stderr_batcher = None;
        let mut pending_audit = None;
        let mut ptc_handler_opt = None;
        let mut ptc_tools_display_dir = None;

        if let Some(o) = opts {
            if let Some(args) = o.args {
                for a in &args {
                    if a.contains('\0') {
                        return Err(Error::new(
                            Status::InvalidArg,
                            "exec args must not contain NUL bytes",
                        ));
                    }
                }
                exec_opts.args = args;
            }
            if let Some(cwd) = o.cwd {
                exec_opts.cwd = cwd;
            }
            if let Some(env) = o.env {
                exec_opts.env = env.into_iter().collect();
            }
            if let Some(stdin) = o.stdin {
                match stdin {
                    Either::A(buf) => {
                        if buf.len() <= ASYNC_ZERO_COPY_THRESHOLD_BYTES {
                            exec_opts.stdin = buf.as_ref().to_vec();
                        } else {
                            exec_opts.stdin_shared = Some(Arc::new(PinnedJsBuffer(buf)));
                        }
                    }
                    Either::B(s) => {
                        exec_opts.stdin = s.into_bytes();
                    }
                }
            }
            if let Some(ms) = o.timeout_ms {
                exec_opts.timeout_ms = Some(u64::from(ms));
            }
            if let Some(max_out) = o.max_output_bytes {
                exec_opts.max_output_bytes = max_out as usize;
            }
            if let Some(max_handles) = o.max_open_handles {
                exec_opts.max_open_handles = max_handles as usize;
            }
            if let Some(mem) = o.memory_limit_bytes {
                exec_opts.memory_limit_bytes = Some(mem as usize);
            }
            if let Some(atomic) = o.atomic {
                exec_opts.atomic = atomic;
            }
            if let Some(rb) = o.rollback_on_non_zero_exit {
                exec_opts.rollback_on_non_zero_exit = rb;
            }
            if let Some(net) = o.allow_network {
                exec_opts.allow_network = net;
            }
            exec_opts.network_policy = parse_network_policy_json(o.network_policy_json.as_deref())?;
            if let Some(disabled_cmds) = o.disabled_native_commands {
                for cmd in disabled_cmds {
                    exec_opts.native_commands.insert(cmd, None);
                }
            }
            let (out_cb, out_b) = make_batched_chunk_callback(o.on_stdout_chunk);
            let (err_cb, err_b) = make_batched_chunk_callback(o.on_stderr_chunk);
            exec_opts.on_stdout_chunk = out_cb;
            exec_opts.on_stderr_chunk = err_cb;
            stdout_batcher = out_b;
            stderr_batcher = err_b;

            let audit_events = Arc::new(Mutex::new(Vec::<JsEngineAuditEvent>::new()));
            let audit_tsfn_opt = o.on_audit;
            if audit_tsfn_opt.is_some() {
                let events_cb = Arc::clone(&audit_events);
                exec_opts.on_audit = Some(Arc::new(move |ev: EngineAuditEvent| {
                    if let Ok(mut guard) = events_cb.lock() {
                        guard.push(ev.into());
                    }
                }));
            }
            exec_opts.host_handler = make_host_handler(o.host_handler);
            ptc_handler_opt = make_ptc_handler(o.ptc_handler);
            ptc_tools_display_dir = o.ptc_tools_display_dir;
            pending_audit = audit_tsfn_opt.map(|tsfn| (tsfn, audit_events));
        }

        let bridge_cfg = if native_ptc.is_some()
            || ptc_handler_opt.is_some()
            || exec_opts.memory_limit_bytes.is_some()
        {
            let ptc = resolve_ptc_exec_inputs(native_ptc, None, None, None)?;
            Some(ShellBridgeConfig {
                ptc_tool_names: ptc.tool_names,
                ptc_specs: ptc.specs,
                ptc_usage: ptc.usage,
                record_usage_on_dispatch: ptc.record_usage_on_dispatch,
                ptc_tools_display_dir: ptc_tools_display_dir
                    .unwrap_or_else(|| "~/nanocell/tools".to_string()),
                ptc_handler: ptc_handler_opt,
                monty_memory_limit_bytes: exec_opts.memory_limit_bytes,
                quickjs_memory_limit_bytes: exec_opts.memory_limit_bytes,
                ..ShellBridgeConfig::default()
            })
        } else {
            None
        };

        let raw = executor
            .exec_bash_raw(shared_vfs, &script, exec_opts, bridge_cfg)
            .await
            .map_err(|e| Error::new(Status::GenericFailure, format!("execBash failed: {e}")))?;

        // Await delivery of final micro-batched chunks and audit events on V8's main thread
        // BEFORE resolving the `execBash` Promise so callers always see complete streaming & audit state.
        // When aborted, flush non-blocking so cancellation resolves immediately.
        if let Some(b) = stdout_batcher {
            let pending = b.lock().ok().and_then(|mut g| g.take_flush());
            if let Some((tsfn, batch)) = pending {
                if raw.aborted {
                    let _ = tsfn.call(Buffer::from(batch), ThreadsafeFunctionCallMode::NonBlocking);
                } else {
                    let _ = tsfn.call_async(Buffer::from(batch)).await;
                }
            }
        }
        if let Some(b) = stderr_batcher {
            let pending = b.lock().ok().and_then(|mut g| g.take_flush());
            if let Some((tsfn, batch)) = pending {
                if raw.aborted {
                    let _ = tsfn.call(Buffer::from(batch), ThreadsafeFunctionCallMode::NonBlocking);
                } else {
                    let _ = tsfn.call_async(Buffer::from(batch)).await;
                }
            }
        }
        if let Some((audit_tsfn, events)) = pending_audit {
            let drained: Vec<JsEngineAuditEvent> = events
                .lock()
                .map(|mut g| std::mem::take(&mut *g))
                .unwrap_or_default();
            for ev in drained {
                if raw.aborted {
                    let _ = audit_tsfn.call(ev, ThreadsafeFunctionCallMode::NonBlocking);
                } else {
                    let _ = audit_tsfn.call_async(ev).await;
                }
            }
        }

        Ok(JsExecResult {
            exit_code: raw.exit_code,
            // Zero-copy external buffer handoff to V8 (0 memcpy!)
            stdout_bytes: Buffer::from(raw.stdout_bytes),
            stderr_bytes: Buffer::from(raw.stderr_bytes),
            stdout_truncated: raw.stdout_truncated,
            stderr_truncated: raw.stderr_truncated,
            timed_out: raw.timed_out,
            aborted: raw.aborted,
            stats: raw.stats.into(),
            escalation_hint: raw.escalation_hint.map(|h| h.as_str().to_string()),
        })
    }

    /// Execute JavaScript or TypeScript through the unified `nanocell-core::CoreExecutor`.
    #[napi]
    pub async fn exec_js(
        &self,
        code: String,
        opts: Option<JsQuickJsExecOptions>,
        native_vfs: Option<&NativeVfs>,
        abort_handle: Option<&NativeScriptAbortHandle>,
        native_ptc: Option<&NativePtcRegistry>,
    ) -> Result<JsQuickJsExecResult> {
        run_quickjs_exec(
            Some(&self.inner),
            code,
            opts,
            native_vfs,
            abort_handle,
            native_ptc,
        )
        .await
    }

    /// Execute Python 3 through the unified `nanocell-core::CoreExecutor`.
    #[napi]
    pub async fn exec_py(
        &self,
        code: String,
        opts: Option<JsMontyExecOptions>,
        native_vfs: Option<&NativeVfs>,
        abort_handle: Option<&NativeScriptAbortHandle>,
        native_ptc: Option<&NativePtcRegistry>,
    ) -> Result<JsMontyExecResult> {
        run_monty_exec(
            Some(&self.inner),
            code,
            opts,
            native_vfs,
            abort_handle,
            native_ptc,
        )
        .await
    }
}
