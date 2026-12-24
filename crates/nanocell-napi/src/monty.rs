use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use napi::bindgen_prelude::*;
use napi_derive::napi;
use nanocell_core::{
    CoreExecutor, DEFAULT_MONTY_MAX_OUTPUT_BYTES, DEFAULT_MONTY_MAX_RECURSION_DEPTH,
    DEFAULT_MONTY_MEMORY_LIMIT_BYTES, MontyExecOptions, NetworkPolicy, ShellBridgeConfig,
    exec_monty as core_exec_monty, make_engine_subprocess_handler,
};
use nanocell_engine::NetworkBlockTracker;

use crate::engine::{JsChunkTsfn, make_batched_chunk_callback};
use crate::in_process::{
    JsInProcessVfsTsfn, JsPtcToolSpec, JsPtcTsfn, NativeScriptAbortHandle, build_in_process_vfs,
    flush_chunk_batchers_blocking, make_ptc_handler, parse_network_policy_json,
    resolve_ptc_exec_inputs,
};
use crate::ptc::NativePtcRegistry;
use crate::vfs::NativeVfs;

#[napi(object, object_to_js = false)]
#[derive(Default)]
pub struct JsMontyExecOptions {
    pub cwd: Option<String>,
    pub script_name: Option<String>,
    pub env: Option<HashMap<String, String>>,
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

#[napi(object)]
pub struct JsMontyExecResult {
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
    let ptc = resolve_ptc_exec_inputs(
        native_ptc,
        opts.ptc_tool_names,
        opts.ptc_specs,
        opts.ptc_usage_json.as_deref(),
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
                ptc_tool_names: ptc.tool_names.clone(),
                ptc_specs: ptc.specs.clone(),
                ptc_usage: ptc.usage.clone(),
                record_usage_on_dispatch: ptc.record_usage_on_dispatch,
                ptc_tools_display_dir: opts
                    .ptc_tools_display_dir
                    .clone()
                    .unwrap_or_else(|| "~/nanocell/tools".to_string()),
                ptc_handler: ptc_handler.clone(),
                monty_memory_limit_bytes: Some(memory_limit_bytes),
                quickjs_memory_limit_bytes: None,
                engine: Some(Arc::downgrade(exec.engine())),
                subprocess_depth: 0,
            };
            Some(make_engine_subprocess_handler(
                Arc::downgrade(exec.engine()),
                nv.shared(),
                eff_net,
                Some(Arc::clone(&net_blocks)),
                abort_flag,
                deadline,
                max_output_bytes,
                Some(bridge_cfg),
                exec.enable_python(),
                exec.enable_js(),
                0,
            ))
        }
        _ => None,
    };

    let exec_opts = MontyExecOptions {
        cwd: opts.cwd.unwrap_or_else(|| "/".to_string()),
        argv: opts.argv.unwrap_or_else(|| vec![script_name.clone()]),
        script_name,
        env: opts
            .env
            .unwrap_or_default()
            .into_iter()
            .collect::<BTreeMap<_, _>>(),
        stdin: opts.stdin.unwrap_or_default(),
        inputs_json: opts.inputs_json,
        ptc_tool_names: ptc.tool_names,
        ptc_specs: ptc.specs,
        ptc_usage: ptc.usage,
        record_usage_on_dispatch: ptc.record_usage_on_dispatch,
        ptc_tools_display_dir: opts
            .ptc_tools_display_dir
            .unwrap_or_else(|| "~/nanocell/tools".to_string()),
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
        Some(exec) => exec.exec_py(code, vfs, exec_opts).await,
        None => core_exec_monty(code, vfs, exec_opts).await,
    }
    .map_err(|e| {
        if e.starts_with("Invalid inputsJson:") {
            Error::new(Status::InvalidArg, e)
        } else {
            Error::new(Status::GenericFailure, e)
        }
    })?;

    flush_chunk_batchers_blocking([stdout_batcher, stderr_batcher]);

    Ok(JsMontyExecResult {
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
