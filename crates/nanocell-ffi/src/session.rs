//! Session lifecycle, policy management, command catalog, binary-safe execution with
//! streaming output, and PTC/staged tool management C-ABI bindings.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::{Arc, Mutex};

use nanocell_core::{
    CoreError, CoreResult, FsPolicyConfig, NanocellSession, NetworkPolicy, OsControlAction,
    OsControlRequest, OutputChunkCallback, PtcJsonParseOptions, PtcUsageSnapshot, SessionConfig,
    SessionExecRequest, StagedToolSpec, WitPtcLoadOptions, WitPtcRegisterOptions,
    parse_ptc_tools_value,
};
use serde::Deserialize;

use crate::buffer::{
    NanocellBuffer, NanocellExecOutput, bytes_from_raw, clear_error, finish_buffer, finish_ptr,
    finish_status, str_from_raw,
};
use crate::callback::{CallbackGate, NanocellOutputCallback, SendPtr};
use crate::runtime::{NanocellAbortHandle, NanocellRuntimeHandle, serialize_aot_stats_value};
use crate::{
    NANOCELL_ERR_INVALID_ARG, NANOCELL_ERR_PANIC, NANOCELL_OK, NANOCELL_STREAM_STDERR,
    NANOCELL_STREAM_STDOUT,
};

/// Opaque sandbox session handle acting as the sole aggregate root for VFS, mounts,
/// overlays, snapshots, policies, devices, and tool registries.
pub struct NanocellSessionHandle {
    pub(crate) inner: NanocellSession,
    pub(crate) ptc_gate: Mutex<Option<Arc<CallbackGate>>>,
    pub(crate) staged_gate: Mutex<Option<Arc<CallbackGate>>>,
    pub(crate) cli_gate: Mutex<Option<Arc<CallbackGate>>>,
    pub(crate) audit_gate: Mutex<Option<Arc<CallbackGate>>>,
}

impl Drop for NanocellSessionHandle {
    fn drop(&mut self) {
        self.inner.abort_all();
        self.inner.set_ptc_handler(None);
        self.inner.set_staged_handler(None);
        self.inner.set_cli_handler_with_commands(Vec::new(), None);
        self.inner.set_audit_handler(None);
        for slot in [
            &self.ptc_gate,
            &self.staged_gate,
            &self.cli_gate,
            &self.audit_gate,
        ] {
            let gate = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(gate) = gate {
                gate.deactivate_and_wait();
            }
        }
    }
}

/// Creates an isolated [`NanocellSessionHandle`] under `runtime`.
///
/// # Safety
/// `runtime` must be a live handle, `(config_json_ptr, config_json_len)` readable when
/// `config_json_len > 0`, and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_create(
    runtime: *const NanocellRuntimeHandle,
    config_json_ptr: *const u8,
    config_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> *mut NanocellSessionHandle {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<*mut NanocellSessionHandle> {
        if runtime.is_null() {
            return Err(CoreError::invalid_arg("runtime handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellRuntimeHandle`.
        let rt = unsafe { &*runtime };
        let cfg = if config_json_len == 0 {
            SessionConfig::default()
        } else {
            // SAFETY: Caller passes valid UTF-8 JSON buffer for this call.
            let raw = unsafe { str_from_raw(config_json_ptr, config_json_len) }?;
            serde_json::from_str::<SessionConfig>(raw)
                .map_err(|e| CoreError::invalid_arg(format!("invalid SessionConfig JSON: {e}")))?
        };
        let session = rt.inner.create_session(cfg)?;
        Ok(Box::into_raw(Box::new(NanocellSessionHandle {
            inner: session,
            ptc_gate: Mutex::new(None),
            staged_gate: Mutex::new(None),
            cli_gate: Mutex::new(None),
            audit_gate: Mutex::new(None),
        })))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_ptr(res, out_error, "nanocell_session_create") }
}

/// Destroys a [`NanocellSessionHandle`], aborting active executions and waiting for all
/// in-flight host callbacks to finish before returning.
///
/// # Safety
/// `session` must be null or a unique live handle with no concurrent session calls in flight.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_destroy(session: *mut NanocellSessionHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !session.is_null() {
            // SAFETY: `session` was allocated by `nanocell_session_create` and is destroyed once.
            unsafe {
                drop(Box::from_raw(session));
            }
        }
    }));
}

/// Signals cancellation on all active executions and in-flight host callbacks in `session`.
///
/// # Safety
/// `session` must be a live [`NanocellSessionHandle`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_abort_all(session: *const NanocellSessionHandle) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| -> i32 {
        if session.is_null() {
            return NANOCELL_ERR_INVALID_ARG;
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        sess.inner.abort_all();
        NANOCELL_OK
    }));
    res.unwrap_or(NANOCELL_ERR_PANIC)
}

/// Hot-updates the session's filesystem capability policy (`PolicyVfs` + `/dev/*` policy checker)
/// while preserving automatic read-only rules on built-in virtual directories.
///
/// # Safety
/// `session` must be a live handle, `(policy_json_ptr, policy_json_len)` readable when
/// `policy_json_len > 0`, and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_set_fs_policy(
    session: *const NanocellSessionHandle,
    policy_json_ptr: *const u8,
    policy_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let policy = if policy_json_len == 0 {
            FsPolicyConfig::default()
        } else {
            // SAFETY: Caller passes valid UTF-8 JSON slice for this call.
            let raw = unsafe { str_from_raw(policy_json_ptr, policy_json_len) }?;
            serde_json::from_str::<FsPolicyConfig>(raw)
                .map_err(|e| CoreError::invalid_arg(format!("invalid FsPolicyConfig JSON: {e}")))?
        };
        sess.inner.set_fs_policy(policy)
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_set_fs_policy") }
}

/// Hot-updates the session's outbound [`NetworkPolicy`].
///
/// # Safety
/// `session` must be a live handle, `(policy_json_ptr, policy_json_len)` readable when
/// `policy_json_len > 0`, and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_set_network_policy(
    session: *const NanocellSessionHandle,
    policy_json_ptr: *const u8,
    policy_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 JSON slice for this call.
        let raw = unsafe { str_from_raw(policy_json_ptr, policy_json_len) }?;
        let policy = serde_json::from_str::<NetworkPolicy>(raw)
            .map_err(|e| CoreError::invalid_arg(format!("invalid NetworkPolicy JSON: {e}")))?;
        sess.inner.set_network_policy(policy);
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_set_network_policy") }
}

/// Returns a sorted JSON string array of all commands visible in `/usr/bin`.
///
/// # Safety
/// `session` must be a live handle; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_list_commands(
    session: *const NanocellSessionHandle,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let cmds = sess.inner.list_commands();
        let json = serde_json::to_string(&cmds)
            .map_err(|e| CoreError::runtime(format!("failed to serialize command list: {e}")))?;
        Ok(NanocellBuffer::from_string(json))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_list_commands") }
}

/// Controls or queries the optional OS Sandbox attached to `session`
/// (`{ "action": "status" | "boot" | "stop" | "warmup" }`), returning `OsSandboxStatus` JSON.
///
/// Passing an empty slice (`req_json_len == 0`) defaults to `{ "action": "status" }`.
///
/// # Safety
/// `session` must be a live handle; `(req_json_ptr, req_json_len)` must be readable UTF-8 JSON
/// when `req_json_len > 0`; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_os_control(
    session: *const NanocellSessionHandle,
    req_json_ptr: *const u8,
    req_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let req = if req_json_len == 0 {
            OsControlRequest {
                action: OsControlAction::Status,
            }
        } else {
            // SAFETY: Caller passes valid UTF-8 JSON slice for this call.
            let raw = unsafe { str_from_raw(req_json_ptr, req_json_len) }?;
            serde_json::from_str::<OsControlRequest>(raw)
                .map_err(|e| CoreError::invalid_arg(format!("invalid os_control JSON: {e}")))?
        };
        let status = sess.inner.os_control(req)?;
        let json = serde_json::to_string(&status)
            .map_err(|e| CoreError::runtime(format!("failed to serialize OsSandboxStatus: {e}")))?;
        Ok(NanocellBuffer::from_string(json))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_os_control") }
}

/// Executes code/commands in `session` synchronously (blocking caller thread), writing
/// three-channel binary-safe output into `out_result` and optionally streaming live chunks
/// through `on_output`.
///
/// # Safety
/// `runtime`, `session`, and non-null `abort_handle` must be live handles; `out_result` must
/// point to a writable [`NanocellExecOutput`]; input buffers must be valid for reading;
/// `output_user_data` must be thread-safe for the duration of this call; `out_error` must be
/// null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_exec(
    runtime: *const NanocellRuntimeHandle,
    session: *const NanocellSessionHandle,
    req_json_ptr: *const u8,
    req_json_len: usize,
    stdin_ptr: *const u8,
    stdin_len: usize,
    abort_handle: *const NanocellAbortHandle,
    on_output: Option<NanocellOutputCallback>,
    output_user_data: *mut c_void,
    out_result: *mut NanocellExecOutput,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    if !out_result.is_null() {
        // SAFETY: Caller guarantees `out_result` is writable when non-null.
        unsafe {
            *out_result = NanocellExecOutput::empty();
        }
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if runtime.is_null() || session.is_null() {
            return Err(CoreError::invalid_arg("runtime or session handle is null"));
        }
        if out_result.is_null() {
            return Err(CoreError::invalid_arg("out_result pointer is null"));
        }
        // SAFETY: Caller provides live runtime & session handles for the duration of this call.
        let rt = unsafe { &*runtime };
        // SAFETY: Same live handle guarantee.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 JSON request slice.
        let raw_req = unsafe { str_from_raw(req_json_ptr, req_json_len) }?;
        let req = serde_json::from_str::<SessionExecRequest>(raw_req)
            .map_err(|e| CoreError::invalid_arg(format!("invalid SessionExecRequest JSON: {e}")))?;
        // SAFETY: Caller passes valid stdin byte slice (may be empty/null when `stdin_len == 0`).
        let stdin_bytes = unsafe { bytes_from_raw(stdin_ptr, stdin_len) }?.to_vec();
        let abort = if abort_handle.is_null() {
            None
        } else {
            // SAFETY: Caller provides a live `NanocellAbortHandle` when non-null.
            Some(unsafe { &*abort_handle }.inner.clone())
        };

        // RAII guard ensures any active output callback gate is always deactivated and
        // drained before returning, even if execution unwinds via panic.
        struct OutputGateGuard(Option<Arc<CallbackGate>>);
        impl Drop for OutputGateGuard {
            fn drop(&mut self) {
                if let Some(gate) = self.0.take() {
                    gate.deactivate_and_wait();
                }
            }
        }

        let output_gate = OutputGateGuard(on_output.map(|_| Arc::new(CallbackGate::new())));
        let (on_stdout, on_stderr): (Option<OutputChunkCallback>, Option<OutputChunkCallback>) =
            match (on_output, output_gate.0.as_ref()) {
                (Some(cb), Some(gate)) => {
                    let ud = SendPtr(output_user_data);
                    let gate_out = Arc::clone(gate);
                    let stdout_cb: OutputChunkCallback = Arc::new(move |chunk: &[u8]| {
                        let Some(_enter) = gate_out.try_enter() else {
                            return;
                        };
                        let (ptr, len) = if chunk.is_empty() {
                            (std::ptr::null(), 0)
                        } else {
                            (chunk.as_ptr(), chunk.len())
                        };
                        cb(ud.as_ptr(), NANOCELL_STREAM_STDOUT, ptr, len);
                    });
                    let gate_err = Arc::clone(gate);
                    let stderr_cb: OutputChunkCallback = Arc::new(move |chunk: &[u8]| {
                        let Some(_enter) = gate_err.try_enter() else {
                            return;
                        };
                        let (ptr, len) = if chunk.is_empty() {
                            (std::ptr::null(), 0)
                        } else {
                            (chunk.as_ptr(), chunk.len())
                        };
                        cb(ud.as_ptr(), NANOCELL_STREAM_STDERR, ptr, len);
                    });
                    (Some(stdout_cb), Some(stderr_cb))
                }
                _ => (None, None),
            };

        let exec_res =
            rt.inner
                .block_on(sess.inner.exec_raw(req, stdin_bytes, abort, on_stdout, on_stderr));

        // Drain any lingering background stream callbacks before returning so stack-allocated
        // `output_user_data` in the caller can never be accessed after return.
        drop(output_gate);

        let raw = exec_res?;
        let meta_json = serde_json::to_string(&raw.meta)
            .map_err(|e| CoreError::runtime(format!("failed to serialize SessionExecMeta: {e}")))?;

        // SAFETY: `out_result` was checked non-null and caller guarantees it is writable.
        unsafe {
            *out_result = NanocellExecOutput {
                meta_json: NanocellBuffer::from_string(meta_json),
                stdout_bytes: NanocellBuffer::from_vec(raw.stdout_bytes),
                stderr_bytes: NanocellBuffer::from_vec(raw.stderr_bytes),
            };
        }
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_exec") }
}

fn default_upsert_mode() -> String {
    "upsert".to_string()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PtcParseOptionsDto {
    #[serde(default)]
    default_namespace: Option<String>,
    #[serde(default)]
    default_namespace_description: Option<String>,
    #[serde(default)]
    preset: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PtcSetToolsRequest {
    #[serde(default = "default_upsert_mode")]
    mode: String,
    #[serde(default)]
    parse_options: Option<PtcParseOptionsDto>,
    #[serde(default)]
    tools: Option<serde_json::Value>,
}

/// Upserts or atomically replaces PTC tool specifications on `session`.
/// Accepts `{ mode: "upsert"|"replace", parseOptions?: { defaultNamespace?,
/// defaultNamespaceDescription?, preset? }, tools: <JSON tool/MCP payload> }`.
///
/// # Safety
/// `session` must be a live handle; `(req_json_ptr, req_json_len)` must be valid UTF-8 JSON;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_ptc_set_tools(
    session: *const NanocellSessionHandle,
    req_json_ptr: *const u8,
    req_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 JSON slice.
        let raw = unsafe { str_from_raw(req_json_ptr, req_json_len) }?;
        let req = serde_json::from_str::<PtcSetToolsRequest>(raw)
            .map_err(|e| CoreError::invalid_arg(format!("invalid ptc_set_tools JSON: {e}")))?;
        let parse_opts = req
            .parse_options
            .map(|o| PtcJsonParseOptions {
                default_namespace: o.default_namespace,
                default_namespace_description: o.default_namespace_description,
                preset: o.preset,
            })
            .unwrap_or_default();

        match req.mode.as_str() {
            "upsert" => {
                let tools_val = req.tools.ok_or_else(|| {
                    CoreError::invalid_arg("ptc_set_tools mode 'upsert' requires 'tools'")
                })?;
                if tools_val.is_null() {
                    return Err(CoreError::invalid_arg(
                        "ptc_set_tools mode 'upsert' requires non-null 'tools'",
                    ));
                }
                let specs = parse_ptc_tools_value(&tools_val, &parse_opts)
                    .map_err(CoreError::invalid_arg)?;
                sess.inner.register_ptc_tools(specs);
                Ok(())
            }
            "replace" => {
                let specs = match req.tools {
                    None | Some(serde_json::Value::Null) => Vec::new(),
                    Some(serde_json::Value::Array(arr)) if arr.is_empty() => Vec::new(),
                    Some(val) => parse_ptc_tools_value(&val, &parse_opts)
                        .map_err(CoreError::invalid_arg)?,
                };
                sess.inner.replace_ptc_tools(specs);
                Ok(())
            }
            other => Err(CoreError::invalid_arg(format!(
                "unsupported ptc_set_tools mode '{other}' (expected 'upsert' or 'replace')"
            ))),
        }
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_ptc_set_tools") }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterWasip3PtcOptsDto {
    #[serde(default)]
    component_name: Option<String>,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    interface_filter: Option<Vec<String>>,
    #[serde(default)]
    wit_source: Option<String>,
    #[serde(default)]
    preset: bool,
    #[serde(default)]
    max_binary_input_bytes: Option<usize>,
}

fn parse_register_wasip3_ptc_opts(
    opts_json_ptr: *const u8,
    opts_json_len: usize,
) -> CoreResult<WitPtcRegisterOptions> {
    if opts_json_len == 0 {
        return Ok(WitPtcRegisterOptions::default());
    }
    // SAFETY: Caller passes valid UTF-8 JSON slice when `opts_json_len > 0`.
    let raw = unsafe { str_from_raw(opts_json_ptr, opts_json_len) }?;
    let dto = serde_json::from_str::<RegisterWasip3PtcOptsDto>(raw).map_err(|e| {
        CoreError::invalid_arg(format!("invalid register_wasip3_ptc options JSON: {e}"))
    })?;
    Ok(WitPtcRegisterOptions {
        load: WitPtcLoadOptions {
            component_name: dto.component_name,
            namespace: dto.namespace,
            interface_filter: dto.interface_filter.unwrap_or_default(),
            wit_source: dto.wit_source,
        },
        preset: dto.preset,
        max_binary_input_bytes: dto.max_binary_input_bytes,
    })
}

/// Loads, reflects, and registers a WASI 0.3 (`.wasm`) component file exporting typed WIT
/// interfaces as native Core Sandbox PTC tools on `session`, returning
/// `{ "tools": PtcToolSpec[], "stats": AotLoadStats }` JSON.
///
/// # Safety
/// `session` must be a live handle; `(wasm_path_ptr, wasm_path_len)` and optional
/// `(opts_json_ptr, opts_json_len)` must be valid readable UTF-8 slices; `out_error` must be
/// null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_ptc_register_wasip3_file(
    session: *const NanocellSessionHandle,
    wasm_path_ptr: *const u8,
    wasm_path_len: usize,
    opts_json_ptr: *const u8,
    opts_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle` and valid slices.
        let sess = unsafe { &*session };
        let wasm_path = unsafe { str_from_raw(wasm_path_ptr, wasm_path_len) }?;
        if wasm_path.trim().is_empty() {
            return Err(CoreError::invalid_arg("wasmPath cannot be empty"));
        }
        let opts = parse_register_wasip3_ptc_opts(opts_json_ptr, opts_json_len)?;
        let (specs, stats) = sess
            .inner
            .register_wasip3_ptc_file(Path::new(wasm_path), opts)
            .map_err(CoreError::runtime)?;
        let payload = serde_json::json!({
            "tools": specs,
            "stats": serialize_aot_stats_value(&stats),
        });
        Ok(NanocellBuffer::from_string(payload.to_string()))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe {
        finish_buffer(
            res,
            out_error,
            "nanocell_session_ptc_register_wasip3_file",
        )
    }
}

/// Loads, reflects, and registers an in-memory WASI 0.3 (`.wasm`) component exporting typed WIT
/// interfaces as native Core Sandbox PTC tools on `session`, returning
/// `{ "tools": PtcToolSpec[], "stats": AotLoadStats }` JSON.
///
/// # Safety
/// `session` must be a live handle; `(wasm_bytes_ptr, wasm_bytes_len)` and optional
/// `(opts_json_ptr, opts_json_len)` must be readable slices; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_ptc_register_wasip3_bytes(
    session: *const NanocellSessionHandle,
    wasm_bytes_ptr: *const u8,
    wasm_bytes_len: usize,
    opts_json_ptr: *const u8,
    opts_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle` and valid slices.
        let sess = unsafe { &*session };
        let wasm_bytes = unsafe { bytes_from_raw(wasm_bytes_ptr, wasm_bytes_len) }?;
        if wasm_bytes.is_empty() {
            return Err(CoreError::invalid_arg("wasmBytes cannot be empty"));
        }
        let opts = parse_register_wasip3_ptc_opts(opts_json_ptr, opts_json_len)?;
        let (specs, stats) = sess
            .inner
            .register_wasip3_ptc_bytes(wasm_bytes, opts)
            .map_err(CoreError::runtime)?;
        let payload = serde_json::json!({
            "tools": specs,
            "stats": serialize_aot_stats_value(&stats),
        });
        Ok(NanocellBuffer::from_string(payload.to_string()))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe {
        finish_buffer(
            res,
            out_error,
            "nanocell_session_ptc_register_wasip3_bytes",
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PtcRemoveToolsRequest {
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    namespaces: Vec<String>,
    #[serde(default)]
    wit_components: Vec<String>,
    #[serde(default)]
    wit_namespaces: Vec<String>,
    #[serde(default)]
    clear_all: bool,
    #[serde(default)]
    reset_usage: bool,
}

/// Removes PTC and/or WIT-backed PTC tools by name, namespace, or component, clears all specs,
/// and/or resets progressive-disclosure usage statistics.
///
/// # Safety
/// `session` must be a live handle; `(req_json_ptr, req_json_len)` must be valid UTF-8 JSON;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_ptc_remove_tools(
    session: *const NanocellSessionHandle,
    req_json_ptr: *const u8,
    req_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 JSON slice.
        let raw = unsafe { str_from_raw(req_json_ptr, req_json_len) }?;
        let req = serde_json::from_str::<PtcRemoveToolsRequest>(raw)
            .map_err(|e| CoreError::invalid_arg(format!("invalid ptc_remove_tools JSON: {e}")))?;
        sess.inner
            .remove_ptc_tools(&req.names, &req.namespaces, req.clear_all, req.reset_usage);
        if req.clear_all {
            sess.inner.clear_wasip3_ptc_tools();
        } else {
            for comp in &req.wit_components {
                sess.inner.unregister_wasip3_ptc_component(comp);
            }
            for ns in &req.wit_namespaces {
                sess.inner.unregister_wasip3_ptc_namespace(ns);
            }
        }
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_ptc_remove_tools") }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PtcInspectRequest {
    action: String,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    full: Option<bool>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    include_preset: Option<bool>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    strict: Option<bool>,
    #[serde(default)]
    include_search_tool: Option<bool>,
}

/// Queries PTC tool metadata, usage statistics, rendered catalogs, and generated type stubs.
///
/// # Safety
/// `session` must be a live handle; `(req_json_ptr, req_json_len)` must be valid UTF-8 JSON;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_ptc_inspect(
    session: *const NanocellSessionHandle,
    req_json_ptr: *const u8,
    req_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 JSON slice.
        let raw = unsafe { str_from_raw(req_json_ptr, req_json_len) }?;
        let req = serde_json::from_str::<PtcInspectRequest>(raw)
            .map_err(|e| CoreError::invalid_arg(format!("invalid ptc_inspect JSON: {e}")))?;
        let lang = req.language.as_deref().unwrap_or("ts");

        match req.action.as_str() {
            "list" => {
                let names = sess.inner.ptc_list_dispatch_names();
                let json = serde_json::to_string(&names)
                    .map_err(|e| CoreError::runtime(format!("serialize ptc list failed: {e}")))?;
                Ok(NanocellBuffer::from_string(json))
            }
            "listNamespaces" => {
                let namespaces = sess.inner.ptc_list_namespaces();
                let json = serde_json::to_string(&namespaces).map_err(|e| {
                    CoreError::runtime(format!("serialize ptc namespaces failed: {e}"))
                })?;
                Ok(NanocellBuffer::from_string(json))
            }
            "listSpecs" => {
                let specs = sess.inner.ptc_list_specs(req.namespace.as_deref());
                let json = serde_json::to_string(&specs)
                    .map_err(|e| CoreError::runtime(format!("serialize ptc specs failed: {e}")))?;
                Ok(NanocellBuffer::from_string(json))
            }
            "renderAll" => Ok(NanocellBuffer::from_string(
                sess.inner.ptc_all(lang, req.full.unwrap_or(false)),
            )),
            "renderNamespace" => {
                let ns = req
                    .namespace
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CoreError::invalid_arg(
                            "ptc_inspect action 'renderNamespace' requires non-empty 'namespace'",
                        )
                    })?;
                Ok(NanocellBuffer::from_string(
                    sess.inner.ptc_render_namespace(ns, lang),
                ))
            }
            "generateStubs" => Ok(NanocellBuffer::from_string(sess.inner.generate_stubs(lang))),
            "generateFiles" => {
                let files = sess.inner.ptc_generate_files();
                let json = serde_json::to_string(&files).map_err(|e| {
                    CoreError::runtime(format!("serialize ptc tool files failed: {e}"))
                })?;
                Ok(NanocellBuffer::from_string(json))
            }
            "usageSnapshot" => {
                let snap = sess.inner.ptc_usage_snapshot();
                let json = serde_json::to_string(&snap).map_err(|e| {
                    CoreError::runtime(format!("serialize ptc usage snapshot failed: {e}"))
                })?;
                Ok(NanocellBuffer::from_string(json))
            }
            "search" => {
                let query = req.query.as_deref().unwrap_or("");
                let opts = nanocell_core::PtcSearchOptions {
                    limit: req.limit.unwrap_or(nanocell_core::DEFAULT_PTC_SEARCH_LIMIT),
                    namespace: req.namespace.clone(),
                    include_preset: req.include_preset.unwrap_or(true),
                };
                let hits = sess.inner.ptc_search_tools(query, &opts);
                let json = serde_json::to_string(&hits).map_err(|e| {
                    CoreError::runtime(format!("serialize ptc search results failed: {e}"))
                })?;
                Ok(NanocellBuffer::from_string(json))
            }
            "renderSearch" => {
                let query = req.query.as_deref().unwrap_or("");
                let opts = nanocell_core::PtcSearchOptions {
                    limit: req.limit.unwrap_or(nanocell_core::DEFAULT_PTC_SEARCH_LIMIT),
                    namespace: req.namespace.clone(),
                    include_preset: req.include_preset.unwrap_or(true),
                };
                let fmt = req.format.as_deref().unwrap_or("agent");
                Ok(NanocellBuffer::from_string(
                    sess.inner.ptc_render_search(query, &opts, fmt),
                ))
            }
            "schemas" => {
                let opts = nanocell_core::PtcSchemaExportOptions {
                    namespace: req.namespace.clone(),
                    strict: req.strict.unwrap_or(false),
                    include_search_tool: req.include_search_tool.unwrap_or(false),
                };
                let schemas = sess.inner.ptc_export_tool_schemas(&opts);
                let json = serde_json::to_string(&schemas).map_err(|e| {
                    CoreError::runtime(format!("serialize ptc tool schemas failed: {e}"))
                })?;
                Ok(NanocellBuffer::from_string(json))
            }
            "searchToolSchema" => {
                let schema = sess
                    .inner
                    .ptc_search_tool_schema(req.strict.unwrap_or(false));
                let json = serde_json::to_string(&schema).map_err(|e| {
                    CoreError::runtime(format!("serialize search tool schema failed: {e}"))
                })?;
                Ok(NanocellBuffer::from_string(json))
            }
            other => Err(CoreError::invalid_arg(format!(
                "unsupported ptc_inspect action '{other}'"
            ))),
        }
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_ptc_inspect") }
}

/// Restores progressive-disclosure PTC tool call counts and recency weights from a
/// `PtcUsageSnapshot` JSON payload previously returned by `nanocell_session_ptc_inspect`
/// (`action: "usageSnapshot"`).
///
/// # Safety
/// `session` must be a live handle; `(snapshot_json_ptr, snapshot_json_len)` must be valid
/// UTF-8 JSON; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_ptc_restore_usage(
    session: *const NanocellSessionHandle,
    snapshot_json_ptr: *const u8,
    snapshot_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 JSON slice.
        let raw = unsafe { str_from_raw(snapshot_json_ptr, snapshot_json_len) }?;
        let snapshot = serde_json::from_str::<PtcUsageSnapshot>(raw).map_err(|e| {
            CoreError::invalid_arg(format!("invalid PtcUsageSnapshot JSON: {e}"))
        })?;
        sess.inner.restore_ptc_usage(snapshot);
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_ptc_restore_usage") }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StagedSetToolsRequest {
    mode: String,
    #[serde(default)]
    specs: Vec<StagedToolSpec>,
    #[serde(default)]
    names: Vec<String>,
}

/// Manages staged external tool specifications on `session` (`"upsert"`, `"replace"`,
/// `"remove"`, or `"clear"`).
///
/// # Safety
/// `session` must be a live handle; `(req_json_ptr, req_json_len)` must be valid UTF-8 JSON;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_staged_set_tools(
    session: *const NanocellSessionHandle,
    req_json_ptr: *const u8,
    req_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 JSON slice.
        let raw = unsafe { str_from_raw(req_json_ptr, req_json_len) }?;
        let req = serde_json::from_str::<StagedSetToolsRequest>(raw)
            .map_err(|e| CoreError::invalid_arg(format!("invalid staged_set_tools JSON: {e}")))?;
        match req.mode.as_str() {
            "upsert" => {
                sess.inner.register_staged_tools(req.specs);
                Ok(())
            }
            "replace" => {
                sess.inner.replace_staged_tools(req.specs);
                Ok(())
            }
            "remove" => {
                sess.inner.remove_staged_tools(&req.names);
                Ok(())
            }
            "clear" => {
                sess.inner.clear_staged_tools();
                Ok(())
            }
            other => Err(CoreError::invalid_arg(format!(
                "unsupported staged_set_tools mode '{other}' (expected 'upsert', 'replace', 'remove', or 'clear')"
            ))),
        }
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_staged_set_tools") }
}
