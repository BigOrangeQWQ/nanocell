use std::collections::{BTreeMap, HashMap};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::ThreadsafeFunctionCallMode;
use napi_derive::napi;
use nanocell_core::{QuickJsExecOptions, exec_quickjs as core_exec_quickjs};
use nanocell_engine::HostCommandHandler;

use crate::engine::{JsChunkTsfn, JsHostCmdTsfn, make_batched_chunk_callback, make_host_handler};
use crate::l1_common::{JsL1VfsTsfn, NativeL1AbortHandle, build_l1_vfs};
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
    pub tool_names: Option<Vec<String>>,
    pub timeout_ms: Option<u32>,
    pub memory_limit_bytes: Option<u32>,
    pub max_stack_size_bytes: Option<u32>,
    pub max_output_bytes: Option<u32>,
    #[napi(ts_type = "(chunk: Buffer) => void")]
    pub on_stdout_chunk: Option<JsChunkTsfn>,
    #[napi(ts_type = "(chunk: Buffer) => void")]
    pub on_stderr_chunk: Option<JsChunkTsfn>,
    #[napi(
        ts_type = "(req: JsHostCommandRequest) => Promise<JsHostCommandResponse | null | undefined>"
    )]
    pub host_handler: Option<JsHostCmdTsfn>,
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
}

/// Execute JavaScript or TypeScript inside QuickJS-NG by delegating to `nanocell-core`.
#[napi]
pub async fn exec_quickjs(
    code: String,
    opts: Option<JsQuickJsExecOptions>,
    native_vfs: Option<&NativeVfs>,
    abort_handle: Option<&NativeL1AbortHandle>,
) -> Result<JsQuickJsExecResult> {
    let opts = opts.unwrap_or(JsQuickJsExecOptions {
        language: None,
        cwd: None,
        filename: None,
        env: None,
        stdin: None,
        argv: None,
        tool_names: None,
        timeout_ms: None,
        memory_limit_bytes: None,
        max_stack_size_bytes: None,
        max_output_bytes: None,
        on_stdout_chunk: None,
        on_stderr_chunk: None,
        host_handler: None,
        vfs_bridge: None,
    });

    let vfs = build_l1_vfs(native_vfs, opts.vfs_bridge, "execQuickJs")?;
    let filename = opts.filename.unwrap_or_else(|| "agent-tool.js".to_string());
    let (stdout_cb, stdout_batcher) = make_batched_chunk_callback(opts.on_stdout_chunk);
    let (stderr_cb, stderr_batcher) = make_batched_chunk_callback(opts.on_stderr_chunk);
    let host_handler: Option<HostCommandHandler> = make_host_handler(opts.host_handler);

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
            cli_tool_names: opts.tool_names.unwrap_or_default(),
            ptc_tool_names: Vec::new(),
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
            cli_handler: host_handler,
            ptc_handler: None,
            abort_handle: abort_handle.map(NativeL1AbortHandle::inner),
            // `@nanocell/runtime-quickjs` already wraps user code in an async IIFE before calling N-API.
            wrap_async_iife: false,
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
    })
}
