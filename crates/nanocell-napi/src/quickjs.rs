use std::collections::BTreeMap;

use napi::bindgen_prelude::*;
use napi_derive::napi;
use nanocell_core::{
    CoreExecutor, QuickJsExecOptions, QuickJsExecResult,
    exec_quickjs_with_catalog as core_exec_quickjs_with_catalog,
};

use crate::engine::{JsChunkTsfn, flush_chunk_batchers, make_batched_chunk_callback};
use crate::in_process::{
    JsInProcessVfsTsfn, JsPtcToolSpec, JsPtcTsfn, NativeScriptAbortHandle, build_in_process_vfs,
    define_js_script_exec_result, make_ptc_handler, normalize_display_tools_dir,
    parse_network_policy_json, resolve_ptc_exec_inputs,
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
    pub env: Option<BTreeMap<String, String>>,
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

define_js_script_exec_result!(JsQuickJsExecResult, QuickJsExecResult);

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
    let display_dir =
        normalize_display_tools_dir(opts.ptc_tools_display_dir.as_deref()).to_string();
    let ptc = resolve_ptc_exec_inputs(
        native_ptc,
        opts.ptc_tool_names,
        opts.ptc_specs,
        opts.ptc_usage_json.as_deref(),
        &display_dir,
    )?;
    let network_policy = parse_network_policy_json(opts.network_policy_json.as_deref())?;

    let exec_opts = QuickJsExecOptions {
        language: opts.language.unwrap_or_else(|| "js".to_string()),
        cwd: opts.cwd.unwrap_or_else(|| "/".to_string()),
        argv: opts.argv.unwrap_or_else(|| vec![filename.clone()]),
        filename,
        env: opts.env.unwrap_or_default(),
        stdin: opts.stdin.unwrap_or_default(),
        ptc_tool_names: Vec::new(),
        ptc_specs: Vec::new(),
        ptc_usage: ptc.usage,
        record_usage_on_dispatch: ptc.record_usage_on_dispatch,
        ptc_tools_display_dir: display_dir,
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
        Some(exec) => exec.exec_js_with_catalog(code, vfs, exec_opts, ptc.catalog).await,
        None => core_exec_quickjs_with_catalog(code, vfs, exec_opts, ptc.catalog).await,
    }
    .map_err(|e| Error::new(Status::GenericFailure, e))?;

    flush_chunk_batchers([stdout_batcher, stderr_batcher], res.aborted).await;

    Ok(res.into())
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
