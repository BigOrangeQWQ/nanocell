use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use napi::bindgen_prelude::*;
use napi_derive::napi;
use nanocell_core::{
    CoreExecutor, DEFAULT_MONTY_MAX_OUTPUT_BYTES, DEFAULT_MONTY_MAX_RECURSION_DEPTH,
    DEFAULT_MONTY_MEMORY_LIMIT_BYTES, EngineSubprocessContext, MontyExecOptions, MontyExecResult,
    NetworkPolicy, ShellBridgeConfig, exec_monty_with_catalog as core_exec_monty_with_catalog,
    make_engine_subprocess_handler_with_context,
};
use nanocell_engine::NetworkBlockTracker;

use crate::engine::{JsChunkTsfn, flush_chunk_batchers, make_batched_chunk_callback};
use crate::in_process::{
    JsInProcessVfsTsfn, JsPtcToolSpec, JsPtcTsfn, NativeScriptAbortHandle, build_in_process_vfs,
    define_js_script_exec_result, make_ptc_handler, normalize_display_tools_dir,
    parse_network_policy_json, resolve_ptc_exec_inputs,
};
use crate::ptc::NativePtcRegistry;
use crate::vfs::NativeVfs;

#[napi(object, object_to_js = false)]
#[derive(Default)]
pub struct JsMontyExecOptions {
    pub cwd: Option<String>,
    pub script_name: Option<String>,
    pub env: Option<BTreeMap<String, String>>,
    pub stdin: Option<String>,
    pub argv: Option<Vec<String>>,
    pub inputs_json: Option<String>,
    pub ptc_tool_names: Option<Vec<String>>,
    pub ptc_specs: Option<Vec<JsPtcToolSpec>>,
    pub ptc_usage_json: Option<String>,
    pub ptc_tools_display_dir: Option<String>,
    pub timeout_ms: Option<u32>,
    pub memory_limit_bytes: Option<u32>,
    pub max_recursion_depth: Option<u32>,
    pub max_output_bytes: Option<u32>,
    pub allow_network: Option<bool>,
    pub network_policy_json: Option<String>,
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

define_js_script_exec_result!(JsMontyExecResult, MontyExecResult);

pub(crate) async fn run_monty_exec(
    executor: Option<&CoreExecutor>,
    code: String,
    opts: Option<JsMontyExecOptions>,
    native_vfs: Option<&NativeVfs>,
    abort_handle: Option<&NativeScriptAbortHandle>,
    native_ptc: Option<&NativePtcRegistry>,
) -> Result<JsMontyExecResult> {
    let opts = opts.unwrap_or_default();

    let vfs = build_in_process_vfs(native_vfs, opts.vfs_bridge, "execMonty")?;
    let script_name = opts.script_name.unwrap_or_else(|| "main.py".to_string());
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

    let allow_network = opts.allow_network.unwrap_or(true);
    let timeout_ms = opts.timeout_ms.map(u64::from);
    let max_output_bytes = opts
        .max_output_bytes
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_MONTY_MAX_OUTPUT_BYTES);
    let memory_limit_bytes = opts
        .memory_limit_bytes
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_MONTY_MEMORY_LIMIT_BYTES);
    let abort_inner = abort_handle.map(NativeScriptAbortHandle::inner);
    let net_blocks = Arc::new(NetworkBlockTracker::default());
    let subprocess_handler = match (executor, native_vfs) {
        (Some(exec), Some(nv)) => {
            let eff_net = network_policy
                .clone()
                .unwrap_or_else(|| Arc::new(NetworkPolicy::from_legacy_allow(allow_network)));
            let abort_flag = abort_inner
                .as_ref()
                .map(|h| h.flag())
                .unwrap_or_else(|| Arc::new(std::sync::atomic::AtomicBool::new(false)));
            let deadline = timeout_ms
                .filter(|&ms| ms > 0)
                .map(|ms| Instant::now() + Duration::from_millis(ms));
            let bridge_cfg = ShellBridgeConfig {
                ptc_usage: ptc.usage.clone(),
                record_usage_on_dispatch: ptc.record_usage_on_dispatch,
                ptc_tools_display_dir: display_dir.clone(),
                ptc_handler: ptc_handler.clone(),
                monty_memory_limit_bytes: Some(memory_limit_bytes),
                quickjs_memory_limit_bytes: None,
                engine: Some(Arc::downgrade(exec.engine())),
                subprocess_depth: 0,
                ..ShellBridgeConfig::default()
            };
            Some(make_engine_subprocess_handler_with_context(
                EngineSubprocessContext {
                    engine: Arc::downgrade(exec.engine()),
                    vfs: nv.shared(),
                    network_policy: eff_net,
                    network_blocks: Some(Arc::clone(&net_blocks)),
                    parent_abort: abort_flag,
                    parent_abort_handle: abort_inner.clone(),
                    parent_deadline: deadline,
                    max_output_bytes,
                    max_open_handles: None,
                    memory_limit_bytes: None,
                    device_policy: nv.device_policy(),
                    devices: None,
                    host_handler: None,
                    cli_commands: Vec::new(),
                    bridge_cfg: Some(bridge_cfg),
                    ptc_catalog: ptc.catalog.clone(),
                    enable_python: exec.enable_python(),
                    enable_js: exec.enable_js(),
                    register_shell_interpreters: true,
                    depth: 0,
                },
            ))
        }
        _ => None,
    };

    let exec_opts = MontyExecOptions {
        cwd: opts.cwd.unwrap_or_else(|| "/".to_string()),
        argv: opts.argv.unwrap_or_else(|| vec![script_name.clone()]),
        script_name,
        env: opts.env.unwrap_or_default(),
        stdin: opts.stdin.unwrap_or_default(),
        inputs_json: opts.inputs_json,
        ptc_tool_names: Vec::new(),
        ptc_specs: Vec::new(),
        ptc_usage: ptc.usage,
        record_usage_on_dispatch: ptc.record_usage_on_dispatch,
        ptc_tools_display_dir: display_dir,
        timeout_ms,
        memory_limit_bytes,
        max_recursion_depth: opts
            .max_recursion_depth
            .map(|v| v as usize)
            .unwrap_or(DEFAULT_MONTY_MAX_RECURSION_DEPTH),
        max_output_bytes,
        on_stdout_chunk: stdout_cb,
        on_stderr_chunk: stderr_cb,
        ptc_handler,
        subprocess_handler,
        abort_handle: abort_inner,
        allow_network,
        network_policy,
        network_blocks: Some(net_blocks),
    };

    let res = match executor {
        Some(exec) => exec.exec_py_with_catalog(code, vfs, exec_opts, ptc.catalog).await,
        None => core_exec_monty_with_catalog(code, vfs, exec_opts, ptc.catalog).await,
    }
    .map_err(|e| {
        if e.starts_with("Invalid inputsJson:") {
            Error::new(Status::InvalidArg, e)
        } else {
            Error::new(Status::GenericFailure, e)
        }
    })?;

    flush_chunk_batchers([stdout_batcher, stderr_batcher], res.aborted).await;

    Ok(res.into())
}

/// Execute Python 3 in-process inside Monty by delegating to `nanocell-core`.
#[napi]
pub async fn exec_monty(
    code: String,
    opts: Option<JsMontyExecOptions>,
    native_vfs: Option<&NativeVfs>,
    abort_handle: Option<&NativeScriptAbortHandle>,
    native_ptc: Option<&NativePtcRegistry>,
) -> Result<JsMontyExecResult> {
    run_monty_exec(None, code, opts, native_vfs, abort_handle, native_ptc).await
}
