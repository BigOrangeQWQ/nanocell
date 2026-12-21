//! Host PTC and staged tool callback lifetimes, registration, and reply sink setters.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use nanocell_core::{PtcToolRequest, PtcToolResponse, StagedInvocation};

use crate::buffer::{bytes_from_raw, str_from_raw};
use crate::runtime::NanocellCancelToken;
use crate::session::NanocellSessionHandle;
use crate::{NANOCELL_ERR, NANOCELL_ERR_PANIC, NANOCELL_OK};

/// Coordinates host callback lifetimes so `user_data` is never dereferenced after the
/// handler is replaced, cleared, or its owning session is destroyed.
pub(crate) struct CallbackGate {
    state: Mutex<(bool, usize)>,
    cv: Condvar,
    cancelled: Arc<AtomicBool>,
}

struct CallbackEnterGuard<'a> {
    gate: &'a CallbackGate,
}

impl Drop for CallbackEnterGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.gate.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.1 = guard.1.saturating_sub(1);
        if guard.1 == 0 {
            self.gate.cv.notify_all();
        }
    }
}

impl CallbackGate {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new((true, 0)),
            cv: Condvar::new(),
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    fn try_enter(&self) -> Option<CallbackEnterGuard<'_>> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.0 {
            return None;
        }
        guard.1 += 1;
        Some(CallbackEnterGuard { gate: self })
    }

    pub(crate) fn deactivate_and_wait(&self) {
        self.cancelled.store(true, Ordering::Release);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = false;
        while guard.1 > 0 {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Opaque reply sink populated by host C callbacks via `nanocell_reply_set_*`.
pub struct NanocellReplySink {
    response: Option<PtcToolResponse>,
}

/// C callback signature for PTC tool invocations.
pub type NanocellPtcCallback = extern "C" fn(
    user_data: *mut c_void,
    meta_json_ptr: *const u8,
    meta_json_len: usize,
    binary_ptr: *const u8,
    binary_len: usize,
    reply_sink: *mut NanocellReplySink,
);

/// Extended C callback signature for PTC tool invocations with a read-only cancellation token.
pub type NanocellPtcCallbackEx = extern "C" fn(
    user_data: *mut c_void,
    meta_json_ptr: *const u8,
    meta_json_len: usize,
    binary_ptr: *const u8,
    binary_len: usize,
    cancel_token: *const NanocellCancelToken,
    reply_sink: *mut NanocellReplySink,
);

/// C callback signature for staged external heavy tool invocations.
pub type NanocellStagedCallback = extern "C" fn(
    user_data: *mut c_void,
    invocation_json_ptr: *const u8,
    invocation_json_len: usize,
    reply_sink: *mut NanocellReplySink,
);

/// Extended C callback signature for staged external heavy tool invocations with a cancellation token.
pub type NanocellStagedCallbackEx = extern "C" fn(
    user_data: *mut c_void,
    invocation_json_ptr: *const u8,
    invocation_json_len: usize,
    cancel_token: *const NanocellCancelToken,
    reply_sink: *mut NanocellReplySink,
);

#[derive(Clone, Copy)]
enum PtcCallbackKind {
    Legacy(NanocellPtcCallback),
    Ex(NanocellPtcCallbackEx),
}

#[derive(Clone, Copy)]
enum StagedCallbackKind {
    Legacy(NanocellStagedCallback),
    Ex(NanocellStagedCallbackEx),
}

/// Wrapper allowing raw `user_data` pointer to move into blocking worker threads.
#[derive(Clone, Copy)]
struct SendPtr(*mut c_void);

impl SendPtr {
    fn as_ptr(self) -> *mut c_void {
        self.0
    }
}

// SAFETY: Host callers guarantee `user_data` (e.g. a pinned `GCHandle`) is thread-safe
// while registered, and `CallbackGate` guarantees no callback invokes `user_data` after
// `set_*_handler(NULL)` or `nanocell_session_destroy` returns.
unsafe impl Send for SendPtr {}
// SAFETY: Same host concurrency and `CallbackGate` lifetime guarantee as `Send`.
unsafe impl Sync for SendPtr {}

// ==================== Reply Sink Helpers ====================

/// Sets a JSON reply payload inside a PTC or staged tool callback.
///
/// # Safety
/// `reply_sink` must be the live sink pointer passed into the callback, and
/// `(json_ptr, json_len)` must be valid for reading `json_len` bytes when `json_len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_reply_set_json(
    reply_sink: *mut NanocellReplySink,
    json_ptr: *const u8,
    json_len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if reply_sink.is_null() {
            return;
        }
        // SAFETY: `reply_sink` points to a stack-owned `NanocellReplySink` for the callback duration.
        let sink = unsafe { &mut *reply_sink };
        // SAFETY: Caller passes a valid UTF-8 byte slice for this call.
        match unsafe { str_from_raw(json_ptr, json_len) } {
            Ok(raw) => match serde_json::from_str::<serde_json::Value>(raw) {
                Ok(val) => sink.response = Some(PtcToolResponse::ok_json(val)),
                Err(e) => {
                    sink.response = Some(PtcToolResponse::err(format!(
                        "invalid JSON returned by host tool callback: {e}"
                    )));
                }
            },
            Err(e) => sink.response = Some(PtcToolResponse::err(e)),
        }
    }));
}

/// Sets a UTF-8 text reply payload inside a PTC or staged tool callback.
///
/// # Safety
/// `reply_sink` must be the live sink pointer passed into the callback, and
/// `(text_ptr, text_len)` must be valid for reading `text_len` bytes when `text_len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_reply_set_text(
    reply_sink: *mut NanocellReplySink,
    text_ptr: *const u8,
    text_len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if reply_sink.is_null() {
            return;
        }
        // SAFETY: `reply_sink` points to a valid `NanocellReplySink` for the callback duration.
        let sink = unsafe { &mut *reply_sink };
        // SAFETY: Caller passes a valid UTF-8 byte slice for this call.
        match unsafe { str_from_raw(text_ptr, text_len) } {
            Ok(s) => sink.response = Some(PtcToolResponse::ok_text(s)),
            Err(e) => sink.response = Some(PtcToolResponse::err(e)),
        }
    }));
}

/// Sets a binary reply payload inside a PTC or staged tool callback.
///
/// # Safety
/// `reply_sink` must be the live sink pointer passed into the callback, and both byte
/// slices must be valid for reading their declared lengths when non-zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_reply_set_binary(
    reply_sink: *mut NanocellReplySink,
    media_type_ptr: *const u8,
    media_type_len: usize,
    data_ptr: *const u8,
    data_len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if reply_sink.is_null() {
            return;
        }
        // SAFETY: `reply_sink` points to a valid `NanocellReplySink` for the callback duration.
        let sink = unsafe { &mut *reply_sink };
        // SAFETY: Caller passes valid media_type & data byte slices for this call.
        let media_type = match unsafe { str_from_raw(media_type_ptr, media_type_len) } {
            Ok(s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => "application/octet-stream".to_string(),
        };
        // SAFETY: Caller passes a valid byte slice of `data_len` bytes.
        match unsafe { bytes_from_raw(data_ptr, data_len) } {
            Ok(bytes) => {
                sink.response = Some(PtcToolResponse::ok_binary(media_type, bytes.to_vec()));
            }
            Err(e) => sink.response = Some(PtcToolResponse::err(e)),
        }
    }));
}

/// Sets an error reply inside a PTC or staged tool callback.
///
/// # Safety
/// `reply_sink` must be the live sink pointer passed into the callback, and
/// `(err_ptr, err_len)` must be valid for reading `err_len` bytes when `err_len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_reply_set_error(
    reply_sink: *mut NanocellReplySink,
    err_ptr: *const u8,
    err_len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if reply_sink.is_null() {
            return;
        }
        // SAFETY: `reply_sink` points to a valid `NanocellReplySink` for the callback duration.
        let sink = unsafe { &mut *reply_sink };
        // SAFETY: Caller passes a valid byte slice for this call; decode lossily to preserve message.
        let msg = match unsafe { bytes_from_raw(err_ptr, err_len) } {
            Ok(bytes) if !bytes.is_empty() => {
                let decoded = String::from_utf8_lossy(bytes);
                if decoded.trim().is_empty() {
                    "host tool error".to_string()
                } else {
                    decoded.into_owned()
                }
            }
            _ => "host tool error".to_string(),
        };
        sink.response = Some(PtcToolResponse::err(msg));
    }));
}

// ==================== Callback Installation ====================

unsafe fn install_ptc_handler(
    session: *const NanocellSessionHandle,
    callback: Option<PtcCallbackKind>,
    user_data: *mut c_void,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let (new_gate, handler) = match callback {
            Some(cb_kind) => {
                let gate = Arc::new(CallbackGate::new());
                let gate_for_cb = Arc::clone(&gate);
                let ud = SendPtr(user_data);
                let h: nanocell_core::PtcToolHandler = Arc::new(move |req: PtcToolRequest| {
                    let gate_c = Arc::clone(&gate_for_cb);
                    Box::pin(async move {
                        let meta_json = serde_json::json!({
                            "tool": req.tool,
                            "namespace": req.namespace,
                            "name": req.name,
                            "args": req.args,
                            "cwd": req.cwd,
                        })
                        .to_string();
                        let bin = req.binary_input.unwrap_or_default();
                        let cancel_token = req.cancel_token.with_parent_flag(gate_c.cancel_flag());
                        let out = tokio::task::spawn_blocking(move || {
                            let Some(_guard) = gate_c.try_enter() else {
                                return Some(PtcToolResponse::err(
                                    "host PTC callback cancelled during session teardown",
                                ));
                            };
                            let mut sink = NanocellReplySink { response: None };
                            let sink_ptr = &mut sink as *mut NanocellReplySink;
                            let meta_bytes = meta_json.as_bytes();
                            let (bin_ptr, bin_len) = if bin.is_empty() {
                                (std::ptr::null(), 0)
                            } else {
                                (bin.as_ptr(), bin.len())
                            };
                            match cb_kind {
                                PtcCallbackKind::Legacy(cb) => cb(
                                    ud.as_ptr(),
                                    meta_bytes.as_ptr(),
                                    meta_bytes.len(),
                                    bin_ptr,
                                    bin_len,
                                    sink_ptr,
                                ),
                                PtcCallbackKind::Ex(cb) => {
                                    let tok = NanocellCancelToken {
                                        inner: cancel_token,
                                    };
                                    cb(
                                        ud.as_ptr(),
                                        meta_bytes.as_ptr(),
                                        meta_bytes.len(),
                                        bin_ptr,
                                        bin_len,
                                        &tok as *const NanocellCancelToken,
                                        sink_ptr,
                                    );
                                }
                            }
                            sink.response
                        })
                        .await;
                        match out {
                            Ok(resp) => resp,
                            Err(e) => Some(PtcToolResponse::err(format!(
                                "host PTC callback worker panicked: {e}"
                            ))),
                        }
                    })
                });
                (Some(gate), Some(h))
            }
            None => (None, None),
        };
        sess.inner.set_ptc_handler(handler);
        let prev_gate = {
            let mut slot = sess.ptc_gate.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *slot, new_gate)
        };
        if let Some(old) = prev_gate {
            old.deactivate_and_wait();
        }
        Ok(())
    }));
    match res {
        Ok(Ok(())) => NANOCELL_OK,
        Ok(Err(_)) => NANOCELL_ERR,
        Err(_) => NANOCELL_ERR_PANIC,
    }
}

/// Registers or clears the PTC tool callback on `session`.
/// Waits for any in-flight invocations of the previous callback to finish before returning.
///
/// # Safety
/// `session` must be a live handle; `user_data` must be thread-safe and remain valid
/// until cleared via this function or until `session` is destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_set_ptc_handler(
    session: *const NanocellSessionHandle,
    callback: Option<NanocellPtcCallback>,
    user_data: *mut c_void,
) -> i32 {
    // SAFETY: Preconditions forwarded directly to `install_ptc_handler`.
    unsafe { install_ptc_handler(session, callback.map(PtcCallbackKind::Legacy), user_data) }
}

/// Registers or clears the extended PTC tool callback (with [`NanocellCancelToken`]) on `session`.
/// Waits for any in-flight invocations of the previous callback to finish before returning.
///
/// # Safety
/// `session` must be a live handle; `user_data` must be thread-safe and remain valid
/// until cleared via this function or until `session` is destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_set_ptc_handler_ex(
    session: *const NanocellSessionHandle,
    callback: Option<NanocellPtcCallbackEx>,
    user_data: *mut c_void,
) -> i32 {
    // SAFETY: Preconditions forwarded directly to `install_ptc_handler`.
    unsafe { install_ptc_handler(session, callback.map(PtcCallbackKind::Ex), user_data) }
}

unsafe fn install_staged_handler(
    session: *const NanocellSessionHandle,
    callback: Option<StagedCallbackKind>,
    user_data: *mut c_void,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let (new_gate, handler) = match callback {
            Some(cb_kind) => {
                let gate = Arc::new(CallbackGate::new());
                let gate_for_cb = Arc::clone(&gate);
                let ud = SendPtr(user_data);
                let h: nanocell_core::StagedToolHandler = Arc::new(move |inv: StagedInvocation| {
                    let gate_c = Arc::clone(&gate_for_cb);
                    Box::pin(async move {
                        let inv_json = match serde_json::to_string(&inv) {
                            Ok(s) => s,
                            Err(e) => {
                                return PtcToolResponse::err(format!(
                                    "failed to serialize StagedInvocation: {e}"
                                ));
                            }
                        };
                        let cancel_token = inv.cancel_token.with_parent_flag(gate_c.cancel_flag());
                        let out = tokio::task::spawn_blocking(move || {
                            let Some(_guard) = gate_c.try_enter() else {
                                return PtcToolResponse::err(
                                    "host staged callback cancelled during session teardown",
                                );
                            };
                            let mut sink = NanocellReplySink { response: None };
                            let sink_ptr = &mut sink as *mut NanocellReplySink;
                            let bytes = inv_json.as_bytes();
                            match cb_kind {
                                StagedCallbackKind::Legacy(cb) => {
                                    cb(ud.as_ptr(), bytes.as_ptr(), bytes.len(), sink_ptr);
                                }
                                StagedCallbackKind::Ex(cb) => {
                                    let tok = NanocellCancelToken {
                                        inner: cancel_token,
                                    };
                                    cb(
                                        ud.as_ptr(),
                                        bytes.as_ptr(),
                                        bytes.len(),
                                        &tok as *const NanocellCancelToken,
                                        sink_ptr,
                                    );
                                }
                            }
                            sink.response.unwrap_or_else(|| {
                                PtcToolResponse::err("staged tool callback returned no reply")
                            })
                        })
                        .await;
                        match out {
                            Ok(resp) => resp,
                            Err(e) => PtcToolResponse::err(format!(
                                "host staged tool callback worker panicked: {e}"
                            )),
                        }
                    })
                });
                (Some(gate), Some(h))
            }
            None => (None, None),
        };
        sess.inner.set_staged_handler(handler);
        let prev_gate = {
            let mut slot = sess.staged_gate.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *slot, new_gate)
        };
        if let Some(old) = prev_gate {
            old.deactivate_and_wait();
        }
        Ok(())
    }));
    match res {
        Ok(Ok(())) => NANOCELL_OK,
        Ok(Err(_)) => NANOCELL_ERR,
        Err(_) => NANOCELL_ERR_PANIC,
    }
}

/// Registers or clears the staged external tool callback on `session`.
/// Waits for any in-flight invocations of the previous callback to finish before returning.
///
/// # Safety
/// `session` must be a live handle; `user_data` must be thread-safe and remain valid
/// until cleared via this function or until `session` is destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_set_staged_handler(
    session: *const NanocellSessionHandle,
    callback: Option<NanocellStagedCallback>,
    user_data: *mut c_void,
) -> i32 {
    // SAFETY: Preconditions forwarded directly to `install_staged_handler`.
    unsafe { install_staged_handler(session, callback.map(StagedCallbackKind::Legacy), user_data) }
}

/// Registers or clears the extended staged external tool callback (with [`NanocellCancelToken`])
/// on `session`. Waits for any in-flight invocations of the previous callback to finish.
///
/// # Safety
/// `session` must be a live handle; `user_data` must be thread-safe and remain valid
/// until cleared via this function or until `session` is destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_set_staged_handler_ex(
    session: *const NanocellSessionHandle,
    callback: Option<NanocellStagedCallbackEx>,
    user_data: *mut c_void,
) -> i32 {
    // SAFETY: Preconditions forwarded directly to `install_staged_handler`.
    unsafe { install_staged_handler(session, callback.map(StagedCallbackKind::Ex), user_data) }
}
