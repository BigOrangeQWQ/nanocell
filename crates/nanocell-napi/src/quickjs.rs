use std::collections::{BTreeMap, HashMap};

use napi::bindgen_prelude::*;
use napi_derive::napi;
use nanocell_core::{CoreExecutor, QuickJsExecOptions, exec_quickjs as core_exec_quickjs};

use crate::engine::{JsChunkTsfn, make_batched_chunk_callback};
use crate::in_process::{
    JsInProcessVfsTsfn, JsPtcToolSpec, JsPtcTsfn, NativeScriptAbortHandle, build_in_process_vfs,
    flush_chunk_batchers_blocking, make_ptc_handler, parse_network_policy_json,
    resolve_ptc_exec_inputs,
};
use crate::ptc::NativePtcRegistry;
use crate::vfs::NativeVfs;

const DEFAULT_NAPI_MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_NAPI_MAX_STACK_BYTES: usize = 512 * 1024;
const DEFAULT_NAPI_MAX_OUTPUT_BYTES: usize = 256 * 1024;

#[napi(object, object_to_js = false)]
#[derive(Default)]
pub struct JsQuickJsExecOptions {
    pub language: Option<String>,
    pub cwd: Option<String>,
    pub filename: Option<String>,
    pub env: Option<HashMap<String, String>>,
    pub stdin: Option<String>,
    pub argv: Option<Vec<String>>,
    pub ptc_tool_names: Option<Vec<String>>,
    pub ptc_specs: Option<Vec<JsPtcToolSpec>>,
    pub ptc_usage_json: Option<String>,
    pub ptc_tools_display_dir: Option<String>,
    pub timeout_ms: Option<u32>,
    pub memory_limit_bytes: Option<u32>,
    pub max_stack_size_bytes: Option<u32>,
    pub max_output_bytes: Option<u32>,
    pub allow_network: Option<bool>,
    pub network_policy_json: Option<String>,
    pub wrap_async_iife: Option<bool>,
    #[napi(ts_type = "(chunk: Buffer) => void")]
    pub on_stdout_chunk: Option<JsChunkTsfn>,
    #[napi(ts_type = "(chunk: Buffer) => void")]
    pub on_stderr_chunk: Option<JsChunkTsfn>,
    #[napi(
        ts_type = "(req: JsPtcToolRequest) => Promise<JsPtcToolResponse | null | undefined>"
    )]
    pub ptc_handler: Option<JsPtcTsfn>,
    #[napi(ts_type = "(req: JsInProcessVfsRequest) => JsInProcessVfsResponse")]
    pub vfs_bridge: Option<JsInProcessVfsTsfn>,
}

#[napi(object)]
pub struct JsQuickJsExecResult {
    pub exit_code: i32,
    pub value_json: Option<String>,
    pub error: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub aborted: bool,
    pub duration_ms: f64,
    pub network_blocked_count: u32,
    pub network_blocked_targets: Vec<String>,
    pub escalation_hint: Option<String>,
}

pub(crate) async fn run_quickjs_exec(
    executor: Option<&CoreExecutor>,
    code: String,
    opts: Option<JsQuickJsExecOptions>,
    native_vfs: Option<&NativeVfs>,
    abort_handle: Option<&NativeScriptAbortHandle>,
    native_ptc: Option<&NativePtcRegistry>,
) -> Result<JsQuickJsExecResult> {
    let opts = opts.unwrap_or_default();

    let vfs = build_in_process_vfs(native_vfs, opts.vfs_bridge, "execQuickJs")?;
    let filename = opts.filename.unwrap_or_else(|| "agent-tool.js".to_string());
    let (stdout_cb, stdout_batcher) = make_batched_chunk_callback(opts.on_stdout_chunk);
    let (stderr_cb, stderr_batcher) = make_batched_chunk_callback(opts.on_stderr_chunk);
    let ptc_handler = make_ptc_handler(opts.ptc_handler);
    let ptc = resolve_ptc_exec_inputs(
        native_ptc,
        opts.ptc_tool_names,
        opts.ptc_specs,
        opts.ptc_usage_json.as_deref(),
    )?;
    let network_policy = parse_network_policy_json(opts.network_policy_json.as_deref())?;

    let exec_opts = QuickJsExecOptions {
        language: opts.language.unwrap_or_else(|| "js".to_string()),
        cwd: opts.cwd.unwrap_or_else(|| "/".to_string()),
        argv: opts.argv.unwrap_or_else(|| vec![filename.clone()]),
        filename,
        env: opts
            .env
            .unwrap_or_default()
            .into_iter()
            .collect::<BTreeMap<_, _>>(),
        stdin: opts.stdin.unwrap_or_default(),
        ptc_tool_names: ptc.tool_names,
        ptc_specs: ptc.specs,
        ptc_usage: ptc.usage,
        record_usage_on_dispatch: ptc.record_usage_on_dispatch,
        ptc_tools_display_dir: opts
            .ptc_tools_display_dir
            .unwrap_or_else(|| "~/nanocell/tools".to_string()),
        timeout_ms: opts.timeout_ms.map(u64::from),
        memory_limit_bytes: opts
            .memory_limit_bytes
            .map(|v| v as usize)
            .unwrap_or(DEFAULT_NAPI_MEMORY_LIMIT_BYTES),
        max_stack_size_bytes: opts
            .max_stack_size_bytes
            .map(|v| v as usize)
            .unwrap_or(DEFAULT_NAPI_MAX_STACK_BYTES),
        max_output_bytes: opts
            .max_output_bytes
            .map(|v| v as usize)
            .unwrap_or(DEFAULT_NAPI_MAX_OUTPUT_BYTES),
        on_stdout_chunk: stdout_cb,
        on_stderr_chunk: stderr_cb,
        ptc_handler,
        abort_handle: abort_handle.map(NativeScriptAbortHandle::inner),
        allow_network: opts.allow_network.unwrap_or(true),
        network_policy,
        network_blocks: None,
        wrap_async_iife: opts.wrap_async_iife.unwrap_or(true),
    };

    let res = match executor {
        Some(exec) => exec.exec_js(code, vfs, exec_opts).await,
        None => core_exec_quickjs(code, vfs, exec_opts).await,
    }
    .map_err(|e| Error::new(Status::GenericFailure, e))?;

    flush_chunk_batchers_blocking([stdout_batcher, stderr_batcher]);

    Ok(JsQuickJsExecResult {
        exit_code: res.exit_code,
        value_json: res.value_json,
        error: res.error,
        stdout: res.stdout,
        stderr: res.stderr,
        stdout_truncated: res.stdout_truncated,
        stderr_truncated: res.stderr_truncated,
        timed_out: res.timed_out,
        aborted: res.aborted,
        duration_ms: res.duration_ms,
        network_blocked_count: res.network_blocked_count as u32,
        network_blocked_targets: res.network_blocked_targets,
        escalation_hint: res.escalation_hint.map(|h| h.as_str().to_string()),
    })
}

/// Execute JavaScript or TypeScript inside QuickJS-NG by delegating to `nanocell-core`.
#[napi]
pub async fn exec_quickjs(
    code: String,
    opts: Option<JsQuickJsExecOptions>,
    native_vfs: Option<&NativeVfs>,
    abort_handle: Option<&NativeScriptAbortHandle>,
    native_ptc: Option<&NativePtcRegistry>,
) -> Result<JsQuickJsExecResult> {
    run_quickjs_exec(None, code, opts, native_vfs, abort_handle, native_ptc).await
}
