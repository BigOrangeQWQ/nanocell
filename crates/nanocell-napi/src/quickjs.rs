use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use napi::bindgen_prelude::*;
use napi::threadsafe_function::ThreadsafeFunctionCallMode;
use napi_derive::napi;
use nanocell_core::{NetworkPolicy, QuickJsExecOptions, exec_quickjs as core_exec_quickjs};

use crate::engine::{JsChunkTsfn, make_batched_chunk_callback};
use crate::l1_common::{
    JsL1VfsTsfn, JsPtcToolSpec, JsPtcTsfn, NativeL1AbortHandle, build_l1_vfs, js_specs_to_core,
    make_ptc_handler, parse_usage_tracker,
};
use crate::ptc::NativePtcRegistry;
use crate::vfs::NativeVfs;

const DEFAULT_NAPI_MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_NAPI_MAX_STACK_BYTES: usize = 512 * 1024;
const DEFAULT_NAPI_MAX_OUTPUT_BYTES: usize = 256 * 1024;

#[napi(object, object_to_js = false)]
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
    #[napi(ts_type = "(req: JsL1VfsRequest) => JsL1VfsResponse")]
    pub vfs_bridge: Option<JsL1VfsTsfn>,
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

/// Execute JavaScript or TypeScript inside QuickJS-NG by delegating to `nanocell-core`.
#[napi]
pub async fn exec_quickjs(
    code: String,
    opts: Option<JsQuickJsExecOptions>,
    native_vfs: Option<&NativeVfs>,
    abort_handle: Option<&NativeL1AbortHandle>,
    native_ptc: Option<&NativePtcRegistry>,
) -> Result<JsQuickJsExecResult> {
    let opts = opts.unwrap_or(JsQuickJsExecOptions {
        language: None,
        cwd: None,
        filename: None,
        env: None,
        stdin: None,
        argv: None,
        ptc_tool_names: None,
        ptc_specs: None,
        ptc_usage_json: None,
        ptc_tools_display_dir: None,
        timeout_ms: None,
        memory_limit_bytes: None,
        max_stack_size_bytes: None,
        max_output_bytes: None,
        allow_network: None,
        network_policy_json: None,
        wrap_async_iife: None,
        on_stdout_chunk: None,
        on_stderr_chunk: None,
        ptc_handler: None,
        vfs_bridge: None,
    });

    let vfs = build_l1_vfs(native_vfs, opts.vfs_bridge, "execQuickJs")?;
    let filename = opts.filename.unwrap_or_else(|| "agent-tool.js".to_string());
    let (stdout_cb, stdout_batcher) = make_batched_chunk_callback(opts.on_stdout_chunk);
    let (stderr_cb, stderr_batcher) = make_batched_chunk_callback(opts.on_stderr_chunk);
    let ptc_handler = make_ptc_handler(opts.ptc_handler);
    let (ptc_tool_names, ptc_specs, ptc_usage, record_usage_on_dispatch) =
        if let Some(reg) = native_ptc {
            let inner = reg.inner();
            (
                inner.list_dispatch_names(),
                inner.list_specs(),
                Some(inner.usage_tracker()),
                false,
            )
        } else {
            let specs = match opts.ptc_specs {
                Some(raw) => js_specs_to_core(raw)?,
                None => Vec::new(),
            };
            let usage = parse_usage_tracker(opts.ptc_usage_json.as_deref())?;
            (opts.ptc_tool_names.unwrap_or_default(), specs, usage, true)
        };
    let network_policy = match opts.network_policy_json.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(Arc::new(
            serde_json::from_str::<NetworkPolicy>(raw)
                .map_err(|e| Error::new(Status::InvalidArg, format!("Invalid networkPolicyJson: {e}")))?,
        )),
        _ => None,
    };

    let res = core_exec_quickjs(
        code,
        vfs,
        QuickJsExecOptions {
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
            ptc_tool_names,
            ptc_specs,
            ptc_usage,
            record_usage_on_dispatch,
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
            abort_handle: abort_handle.map(NativeL1AbortHandle::inner),
            allow_network: opts.allow_network.unwrap_or(true),
            network_policy,
            network_blocks: None,
            wrap_async_iife: opts.wrap_async_iife.unwrap_or(true),
        },
    )
    .await
    .map_err(|e| Error::new(Status::GenericFailure, e))?;

    for batcher_opt in [stdout_batcher, stderr_batcher] {
        if let Some(b) = batcher_opt
            && let Ok(mut guard) = b.lock()
            && let Some((tsfn, data)) = guard.take_flush()
        {
            let _ = tsfn.call(Buffer::from(data), ThreadsafeFunctionCallMode::Blocking);
        }
    }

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
