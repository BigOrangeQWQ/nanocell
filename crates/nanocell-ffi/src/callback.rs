//! Host callback lifetimes (`CallbackGate`), canonical callback typedefs (streaming output,
//! audit, PTC, staged tools, and shell commands), handler registration, and reply sinks.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use nanocell_core::{
    CancelToken, CoreError, CoreResult, HostCommandHandler, HostCommandRequest,
    HostCommandResponse, PtcToolRequest, PtcToolResponse, SessionAuditEvent, SessionAuditSink,
    StagedInvocation,
};

use crate::buffer::{NanocellBuffer, bytes_from_raw, clear_error, finish_status, str_from_raw};
use crate::runtime::NanocellCancelToken;
use crate::session::NanocellSessionHandle;
use crate::{NANOCELL_ERR_INVALID_ARG, NANOCELL_ERR_PANIC, NANOCELL_OK};

/// Coordinates host callback lifetimes so `user_data` is never dereferenced after a handler
/// is replaced, cleared, or its owning session/execution finishes.
pub(crate) struct CallbackGate {
    state: Mutex<(bool, usize)>,
    cv: Condvar,
    cancelled: Arc<AtomicBool>,
    next_token_id: AtomicU64,
    inflight_tokens: Mutex<Vec<(u64, CancelToken)>>,
}

pub(crate) struct CallbackEnterGuard<'a> {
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

struct TokenRegistryGuard<'a> {
    gate: &'a CallbackGate,
    id: u64,
}

impl Drop for TokenRegistryGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .gate
            .inflight_tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = guard.iter().position(|(id, _)| *id == self.id) {
            guard.swap_remove(pos);
        }
    }
}

struct CancelOnDrop(CancelToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl CallbackGate {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new((true, 0)),
            cv: Condvar::new(),
            cancelled: Arc::new(AtomicBool::new(false)),
            next_token_id: AtomicU64::new(1),
            inflight_tokens: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    pub(crate) fn try_enter(&self) -> Option<CallbackEnterGuard<'_>> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.0 {
            return None;
        }
        guard.1 += 1;
        Some(CallbackEnterGuard { gate: self })
    }

    fn register_token(&self, token: CancelToken) -> TokenRegistryGuard<'_> {
        let id = self.next_token_id.fetch_add(1, Ordering::Relaxed);
        let mut guard = self
            .inflight_tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.push((id, token));
        TokenRegistryGuard { gate: self, id }
    }

    /// Signal cancellation to all currently in-flight callbacks without deactivating the gate.
    pub(crate) fn cancel_inflight(&self) {
        let tokens: Vec<CancelToken> = self
            .inflight_tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(_, tok)| tok.clone())
            .collect();
        for tok in tokens {
            tok.cancel();
        }
    }

    /// Prevent future entries, cancel all in-flight tokens, and block until in-flight calls return.
    pub(crate) fn deactivate_and_wait(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.cancel_inflight();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = false;
        while guard.1 > 0 {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Wrapper allowing raw `user_data` pointer to move into blocking worker threads.
#[derive(Clone, Copy)]
pub(crate) struct SendPtr(pub(crate) *mut c_void);

impl SendPtr {
    pub(crate) fn as_ptr(self) -> *mut c_void {
        self.0
    }
}

// SAFETY: Host callers guarantee `user_data` (e.g. a pinned `GCHandle`) is thread-safe
// while registered, and `CallbackGate` guarantees no callback invokes `user_data` after
// handler replacement/clear, execution completion, or `nanocell_session_destroy` returns.
unsafe impl Send for SendPtr {}
// SAFETY: Same host concurrency and `CallbackGate` lifetime guarantee as `Send`.
unsafe impl Sync for SendPtr {}

/// Opaque reply sink populated by host PTC and staged tool callbacks via `nanocell_reply_set_*`.
pub struct NanocellReplySink {
    response: Option<PtcToolResponse>,
}

/// Opaque reply sink populated by host Shell Command callbacks via [`nanocell_cli_reply_set`].
pub struct NanocellCliReplySink {
    response: Option<HostCommandResponse>,
}

/// C callback signature for live stdout/stderr streaming during `nanocell_session_exec`.
pub type NanocellOutputCallback = extern "C" fn(
    user_data: *mut c_void,
    stream_id: u8,
    chunk_ptr: *const u8,
    chunk_len: usize,
);

/// C callback signature for real-time structured session audit events.
pub type NanocellAuditCallback =
    extern "C" fn(user_data: *mut c_void, event_json_ptr: *const u8, event_json_len: usize);

/// Canonical C callback signature for PTC tool invocations (includes read-only cancellation token).
pub type NanocellPtcCallback = extern "C" fn(
    user_data: *mut c_void,
    meta_json_ptr: *const u8,
    meta_json_len: usize,
    binary_ptr: *const u8,
    binary_len: usize,
    cancel_token: *const NanocellCancelToken,
    reply_sink: *mut NanocellReplySink,
);

/// Canonical C callback signature for staged external tool invocations.
pub type NanocellStagedCallback = extern "C" fn(
    user_data: *mut c_void,
    invocation_json_ptr: *const u8,
    invocation_json_len: usize,
    cancel_token: *const NanocellCancelToken,
    reply_sink: *mut NanocellReplySink,
);

/// Canonical C callback signature for L2 Bash Shell Command invocations.
pub type NanocellCliCallback = extern "C" fn(
    user_data: *mut c_void,
    req_json_ptr: *const u8,
    req_json_len: usize,
    stdin_ptr: *const u8,
    stdin_len: usize,
    cancel_token: *const NanocellCancelToken,
    reply_sink: *mut NanocellCliReplySink,
);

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
            Err(e) => sink.response = Some(PtcToolResponse::err(e.to_string())),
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
            Err(e) => sink.response = Some(PtcToolResponse::err(e.to_string())),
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
            Err(e) => sink.response = Some(PtcToolResponse::err(e.to_string())),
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

/// Populates the exit code, stdout bytes, and stderr bytes inside a [`NanocellCliCallback`].
/// Leaving `reply_sink` unset signals an unhandled command so Bash returns POSIX `127`.
///
/// # Safety
/// `reply_sink` must be the live sink pointer passed into the callback, and stdout/stderr
/// slices must be valid for reading when their lengths are non-zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_cli_reply_set(
    reply_sink: *mut NanocellCliReplySink,
    exit_code: i32,
    stdout_ptr: *const u8,
    stdout_len: usize,
    stderr_ptr: *const u8,
    stderr_len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if reply_sink.is_null() {
            return;
        }
        // SAFETY: `reply_sink` points to a stack-owned `NanocellCliReplySink` for this callback.
        let sink = unsafe { &mut *reply_sink };
        // SAFETY: Caller passes valid readable slices when lengths are non-zero.
        let stdout = match unsafe { bytes_from_raw(stdout_ptr, stdout_len) } {
            Ok(b) => b.to_vec(),
            Err(e) => {
                sink.response = Some(HostCommandResponse {
                    exit_code: 1,
                    stdout: Vec::new(),
                    stderr: format!("invalid stdout slice in cli reply: {e}\n").into_bytes(),
                });
                return;
            }
        };
        // SAFETY: Caller passes valid readable slice when `stderr_len > 0`.
        let stderr = match unsafe { bytes_from_raw(stderr_ptr, stderr_len) } {
            Ok(b) => b.to_vec(),
            Err(e) => {
                sink.response = Some(HostCommandResponse {
                    exit_code: 1,
                    stdout: Vec::new(),
                    stderr: format!("invalid stderr slice in cli reply: {e}\n").into_bytes(),
                });
                return;
            }
        };
        sink.response = Some(HostCommandResponse {
            exit_code,
            stdout,
            stderr,
        });
    }));
}

// ==================== Callback Installation ====================

/// Installs or clears the real-time JSON audit callback on `session`.
/// Passing `NULL` clears the handler and drains any in-flight invocations.
///
/// # Safety
/// `session` must be a live handle; `user_data` must be thread-safe and remain valid until
/// replaced, cleared, or `session` is destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_set_audit_handler(
    session: *const NanocellSessionHandle,
    callback: Option<NanocellAuditCallback>,
    user_data: *mut c_void,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| -> i32 {
        if session.is_null() {
            return NANOCELL_ERR_INVALID_ARG;
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let (new_gate, sink): (Option<Arc<CallbackGate>>, Option<SessionAuditSink>) = match callback
        {
            Some(cb) => {
                let gate = Arc::new(CallbackGate::new());
                let gate_c = Arc::clone(&gate);
                let ud = SendPtr(user_data);
                let s: SessionAuditSink = Arc::new(move |ev: SessionAuditEvent| {
                    let Some(_guard) = gate_c.try_enter() else {
                        return;
                    };
                    if let Ok(json) = serde_json::to_string(&ev) {
                        let bytes = json.as_bytes();
                        cb(ud.as_ptr(), bytes.as_ptr(), bytes.len());
                    }
                });
                (Some(gate), Some(s))
            }
            None => (None, None),
        };
        sess.inner.set_audit_handler(sink);
        let prev_gate = {
            let mut slot = sess.audit_gate.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *slot, new_gate)
        };
        if let Some(old) = prev_gate {
            old.deactivate_and_wait();
        }
        NANOCELL_OK
    }));
    res.unwrap_or(NANOCELL_ERR_PANIC)
}

/// Registers or clears the canonical PTC tool callback (with [`NanocellCancelToken`]) on `session`.
/// Waits for any in-flight invocations of the previous callback to finish before returning.
///
/// # Safety
/// `session` must be a live handle; `user_data` must be thread-safe and remain valid
/// until cleared via this function or until `session` is destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_ptc_set_handler(
    session: *const NanocellSessionHandle,
    callback: Option<NanocellPtcCallback>,
    user_data: *mut c_void,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| -> i32 {
        if session.is_null() {
            return NANOCELL_ERR_INVALID_ARG;
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let (new_gate, handler) = match callback {
            Some(cb) => {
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
        NANOCELL_OK
    }));
    res.unwrap_or(NANOCELL_ERR_PANIC)
}

/// Registers or clears the canonical staged external tool callback on `session`.
/// Waits for any in-flight invocations of the previous callback to finish before returning.
///
/// # Safety
/// `session` must be a live handle; `user_data` must be thread-safe and remain valid
/// until cleared via this function or until `session` is destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_staged_set_handler(
    session: *const NanocellSessionHandle,
    callback: Option<NanocellStagedCallback>,
    user_data: *mut c_void,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| -> i32 {
        if session.is_null() {
            return NANOCELL_ERR_INVALID_ARG;
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let (new_gate, handler) = match callback {
            Some(cb) => {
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
        NANOCELL_OK
    }));
    res.unwrap_or(NANOCELL_ERR_PANIC)
}

/// Registers or clears the L2 Bash Shell Command handler and synchronizes the declared
/// command names into read-only `/usr/bin`. Passing `callback == NULL` drains in-flight
/// invocations and removes those `/usr/bin` stubs.
///
/// # Safety
/// `session` must be a live handle; `(commands_json_ptr, commands_json_len)` must be valid
/// UTF-8 JSON when `commands_json_len > 0`; `user_data` must be thread-safe and valid until
/// cleared or `session` is destroyed; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_cli_set_handler(
    session: *const NanocellSessionHandle,
    commands_json_ptr: *const u8,
    commands_json_len: usize,
    callback: Option<NanocellCliCallback>,
    user_data: *mut c_void,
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
        let commands = if callback.is_none() || commands_json_len == 0 {
            Vec::new()
        } else {
            // SAFETY: Caller passes valid UTF-8 JSON slice for this call.
            let raw = unsafe { str_from_raw(commands_json_ptr, commands_json_len) }?;
            let list = serde_json::from_str::<Vec<String>>(raw)
                .map_err(|e| CoreError::invalid_arg(format!("invalid commands JSON array: {e}")))?;
            for cmd in &list {
                let trimmed = cmd.trim();
                if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\0') {
                    return Err(CoreError::invalid_arg(format!(
                        "invalid shell command name: '{cmd}'"
                    )));
                }
            }
            list
        };

        let (new_gate, handler): (Option<Arc<CallbackGate>>, Option<HostCommandHandler>) =
            match callback {
                Some(cb) => {
                    let gate = Arc::new(CallbackGate::new());
                    let gate_for_cb = Arc::clone(&gate);
                    let ud = SendPtr(user_data);
                    let h: HostCommandHandler = Arc::new(move |req: HostCommandRequest| {
                        let gate_c = Arc::clone(&gate_for_cb);
                        Box::pin(async move {
                            let env_map: BTreeMap<String, String> = req.env.into_iter().collect();
                            let req_json = serde_json::json!({
                                "command": req.command,
                                "args": req.args,
                                "env": env_map,
                                "cwd": req.cwd,
                            })
                            .to_string();
                            let stdin = req.stdin;
                            let cancel_token =
                                CancelToken::new().with_parent_flag(gate_c.cancel_flag());
                            // Dropping this future (e.g., on timeout or abort_handle) immediately
                            // cancels the token observed by the blocking callback thread.
                            let _drop_cancel = CancelOnDrop(cancel_token.clone());
                            let out = tokio::task::spawn_blocking(move || {
                                let Some(_enter) = gate_c.try_enter() else {
                                    return Some(HostCommandResponse {
                                        exit_code: 125,
                                        stdout: Vec::new(),
                                        stderr: b"host shell command cancelled during teardown\n"
                                            .to_vec(),
                                    });
                                };
                                let _tok_guard = gate_c.register_token(cancel_token.clone());
                                let mut sink = NanocellCliReplySink { response: None };
                                let sink_ptr = &mut sink as *mut NanocellCliReplySink;
                                let req_bytes = req_json.as_bytes();
                                let (stdin_ptr, stdin_len) = if stdin.is_empty() {
                                    (std::ptr::null(), 0)
                                } else {
                                    (stdin.as_ptr(), stdin.len())
                                };
                                let tok = NanocellCancelToken {
                                    inner: cancel_token,
                                };
                                cb(
                                    ud.as_ptr(),
                                    req_bytes.as_ptr(),
                                    req_bytes.len(),
                                    stdin_ptr,
                                    stdin_len,
                                    &tok as *const NanocellCancelToken,
                                    sink_ptr,
                                );
                                sink.response
                            })
                            .await;
                            match out {
                                Ok(resp) => resp,
                                Err(e) => Some(HostCommandResponse {
                                    exit_code: 1,
                                    stdout: Vec::new(),
                                    stderr: format!(
                                        "host shell command callback worker panicked: {e}\n"
                                    )
                                    .into_bytes(),
                                }),
                            }
                        })
                    });
                    (Some(gate), Some(h))
                }
                None => (None, None),
            };

        sess.inner.set_cli_handler_with_commands(commands, handler);
        let prev_gate = {
            let mut slot = sess.cli_gate.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *slot, new_gate)
        };
        if let Some(old) = prev_gate {
            old.deactivate_and_wait();
        }
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_cli_set_handler") }
}
