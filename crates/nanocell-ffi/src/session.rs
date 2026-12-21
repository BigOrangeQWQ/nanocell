//! Session lifecycle, policy/tool registration, stub generation, and execution C-ABI bindings.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use nanocell_core::{
    NanocellSession, NetworkPolicy, PtcJsonParseOptions, SessionConfig, SessionExecRequest,
    StagedToolSpec, parse_ptc_tools_json,
};

use crate::buffer::{
    NanocellBuffer, bytes_from_raw, clear_error, finish_buffer, finish_ptr, finish_status,
    str_from_raw,
};
use crate::callback::CallbackGate;
use crate::runtime::{NanocellAbortHandle, NanocellRuntimeHandle};
use crate::{NANOCELL_ERR, NANOCELL_ERR_PANIC, NANOCELL_OK};

/// Opaque sandbox session handle.
pub struct NanocellSessionHandle {
    pub(crate) inner: NanocellSession,
    pub(crate) ptc_gate: Mutex<Option<Arc<CallbackGate>>>,
    pub(crate) staged_gate: Mutex<Option<Arc<CallbackGate>>>,
}

impl Drop for NanocellSessionHandle {
    fn drop(&mut self) {
        self.inner.abort_all();
        self.inner.set_ptc_handler(None);
        self.inner.set_staged_handler(None);
        if let Ok(mut g) = self.ptc_gate.lock()
            && let Some(gate) = g.take()
        {
            gate.deactivate_and_wait();
        }
        if let Ok(mut g) = self.staged_gate.lock()
            && let Some(gate) = g.take()
        {
            gate.deactivate_and_wait();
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
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut NanocellSessionHandle, String> {
        if runtime.is_null() {
            return Err("runtime handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellRuntimeHandle`.
        let rt = unsafe { &*runtime };
        let cfg = if config_json_len == 0 {
            SessionConfig::default()
        } else {
            // SAFETY: Caller passes valid UTF-8 JSON buffer for this call.
            let raw = unsafe { str_from_raw(config_json_ptr, config_json_len) }?;
            serde_json::from_str::<SessionConfig>(raw)
                .map_err(|e| format!("invalid SessionConfig JSON: {e}"))?
        };
        let session = rt.inner.create_session(cfg)?;
        Ok(Box::into_raw(Box::new(NanocellSessionHandle {
            inner: session,
            ptc_gate: Mutex::new(None),
            staged_gate: Mutex::new(None),
        })))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_ptr(res, out_error, "nanocell_session_create") }
}

/// Destroys a [`NanocellSessionHandle`], aborting active executions and waiting for any
/// in-flight host callbacks to finish.
///
/// # Safety
/// `session` must be null or a unique live handle with no concurrent `nanocell_session_exec`
/// or `nanocell_session_vfs_*` calls.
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
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        sess.inner.abort_all();
        Ok(())
    }));
    match res {
        Ok(Ok(())) => NANOCELL_OK,
        Ok(Err(_)) => NANOCELL_ERR,
        Err(_) => NANOCELL_ERR_PANIC,
    }
}

/// Hot-updates the session's [`NetworkPolicy`].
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
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle` and valid JSON slice.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 JSON slice for this call.
        let raw = unsafe { str_from_raw(policy_json_ptr, policy_json_len) }?;
        let policy = serde_json::from_str::<NetworkPolicy>(raw)
            .map_err(|e| format!("invalid NetworkPolicy JSON: {e}"))?;
        sess.inner.set_network_policy(policy);
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_set_network_policy") }
}

/// Registers PTC tool specs (JSON array of `PtcToolSpec`) on `session`.
///
/// # Safety
/// `session` must be a live handle, `(specs_json_ptr, specs_json_len)` readable when
/// `specs_json_len > 0`, and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_register_ptc_tools(
    session: *const NanocellSessionHandle,
    specs_json_ptr: *const u8,
    specs_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 JSON slice for this call.
        let raw = unsafe { str_from_raw(specs_json_ptr, specs_json_len) }?;
        let specs = parse_ptc_tools_json(raw, &PtcJsonParseOptions::default())
            .map_err(|e| format!("invalid PTC tool definitions JSON: {e}"))?;
        sess.inner.register_ptc_tools(specs);
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_register_ptc_tools") }
}

/// Atomically replaces all PTC tool specs on `session` (empty slice or `"[]"` clears all).
///
/// # Safety
/// `session` must be a live handle, `(specs_json_ptr, specs_json_len)` readable when
/// `specs_json_len > 0`, and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_replace_ptc_tools(
    session: *const NanocellSessionHandle,
    specs_json_ptr: *const u8,
    specs_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let specs = if specs_json_len == 0 {
            Vec::new()
        } else {
            // SAFETY: Caller passes valid UTF-8 JSON slice for this call.
            let raw = unsafe { str_from_raw(specs_json_ptr, specs_json_len) }?;
            parse_ptc_tools_json(raw, &PtcJsonParseOptions::default())
                .map_err(|e| format!("invalid PTC tool definitions JSON: {e}"))?
        };
        sess.inner.replace_ptc_tools(specs);
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_replace_ptc_tools") }
}

/// Registers staged external tool specs (JSON array of `StagedToolSpec`) on `session`.
///
/// # Safety
/// `session` must be a live handle, `(specs_json_ptr, specs_json_len)` readable when
/// `specs_json_len > 0`, and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_register_staged_tools(
    session: *const NanocellSessionHandle,
    specs_json_ptr: *const u8,
    specs_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 JSON slice for this call.
        let raw = unsafe { str_from_raw(specs_json_ptr, specs_json_len) }?;
        let specs = serde_json::from_str::<Vec<StagedToolSpec>>(raw)
            .map_err(|e| format!("invalid StagedToolSpec[] JSON: {e}"))?;
        sess.inner.register_staged_tools(specs);
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_register_staged_tools") }
}

/// Atomically replaces all staged external tool specs on `session` (empty slice or `"[]"` clears all).
///
/// # Safety
/// `session` must be a live handle, `(specs_json_ptr, specs_json_len)` readable when
/// `specs_json_len > 0`, and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_replace_staged_tools(
    session: *const NanocellSessionHandle,
    specs_json_ptr: *const u8,
    specs_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let specs = if specs_json_len == 0 {
            Vec::new()
        } else {
            // SAFETY: Caller passes valid UTF-8 JSON slice for this call.
            let raw = unsafe { str_from_raw(specs_json_ptr, specs_json_len) }?;
            serde_json::from_str::<Vec<StagedToolSpec>>(raw)
                .map_err(|e| format!("invalid StagedToolSpec[] JSON: {e}"))?
        };
        sess.inner.replace_staged_tools(specs);
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_replace_staged_tools") }
}

/// Generates TypeScript (`"ts"`) or Python (`"py"`) stubs for registered PTC + staged tools.
///
/// # Safety
/// `session` must be a live handle, `(lang_ptr, lang_len)` readable when `lang_len > 0`,
/// and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_generate_stubs(
    session: *const NanocellSessionHandle,
    lang_ptr: *const u8,
    lang_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<NanocellBuffer, String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 language slice.
        let lang = unsafe { str_from_raw(lang_ptr, lang_len) }?;
        Ok(NanocellBuffer::from_string(sess.inner.generate_stubs(lang)))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_generate_stubs") }
}

/// Executes code/commands in `session` synchronously (blocking caller thread).
///
/// # Safety
/// `runtime`, `session`, and non-null `abort_handle` must be live handles; input buffers
/// must be valid for reading; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_exec(
    runtime: *const NanocellRuntimeHandle,
    session: *const NanocellSessionHandle,
    req_json_ptr: *const u8,
    req_json_len: usize,
    stdin_ptr: *const u8,
    stdin_len: usize,
    abort_handle: *const NanocellAbortHandle,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<NanocellBuffer, String> {
        if runtime.is_null() || session.is_null() {
            return Err("runtime or session handle is null".to_string());
        }
        // SAFETY: Caller provides live runtime & session handles for the duration of this call.
        let rt = unsafe { &*runtime };
        // SAFETY: Same live handle guarantee.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 JSON request slice.
        let raw_req = unsafe { str_from_raw(req_json_ptr, req_json_len) }?;
        let req = serde_json::from_str::<SessionExecRequest>(raw_req)
            .map_err(|e| format!("invalid SessionExecRequest JSON: {e}"))?;
        // SAFETY: Caller passes valid stdin byte slice (may be empty/null when `stdin_len == 0`).
        let stdin_bytes = unsafe { bytes_from_raw(stdin_ptr, stdin_len) }?.to_vec();
        let abort = if abort_handle.is_null() {
            None
        } else {
            // SAFETY: Caller provides a live `NanocellAbortHandle` when non-null.
            Some(unsafe { &*abort_handle }.inner.clone())
        };

        let result = rt.inner.block_on(sess.inner.exec(req, stdin_bytes, abort))?;
        let out_json = serde_json::to_string(&result)
            .map_err(|e| format!("failed to serialize SessionExecResult: {e}"))?;
        Ok(NanocellBuffer::from_string(out_json))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_exec") }
}
