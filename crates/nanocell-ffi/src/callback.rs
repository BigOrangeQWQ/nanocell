//! Host callback lifetimes (`CallbackGate`), canonical callback typedefs (streaming output,
//! audit, PTC, staged tools, and shell commands), handler registration, and reply sinks.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use nanocell_core::{
    CancelToken, CoreError, HostCommandHandler, HostCommandRequest, HostCommandResponse,
    PtcToolRequest, PtcToolResponse, SessionAuditEvent, SessionAuditSink, StagedInvocation,
};
use serde::Serialize;

use crate::buffer::{
    NanocellBuffer, bytes_from_raw, ffi_session_status, parse_json_raw, raw_bytes_parts,
    str_from_raw,
};
use crate::runtime::NanocellCancelToken;
use crate::session::NanocellSessionHandle;
use crate::{NANOCELL_ERR_INVALID_ARG, NANOCELL_ERR_PANIC, NANOCELL_OK};

/// High-bit flag marking a [`CallbackGate`] closed; remaining bits track active in-flight calls.
const CALLBACK_GATE_CLOSED_BIT: usize = 1usize << (usize::BITS - 1);

/// Lock-free reader-drain gate coordinating host callback lifetimes so `user_data` is never
/// dereferenced after a handler is replaced, cleared, or its owning session/execution finishes.
///
/// Hot paths (`try_enter`, `CallbackEnterGuard::drop`, and idle `deactivate_and_wait`) use
/// pure atomic operations with zero mutex contention; `wait_lock` + `cv` are touched only
/// when teardown must block waiting for an in-flight callback to exit.
pub(crate) struct CallbackGate {
    state: AtomicUsize,
    wait_lock: Mutex<()>,
    cv: Condvar,
    cancelled: Arc<AtomicBool>,
}

pub(crate) struct CallbackEnterGuard<'a> {
    gate: &'a CallbackGate,
}

impl Drop for CallbackEnterGuard<'_> {
    fn drop(&mut self) {
        let prev = self.gate.state.fetch_sub(1, Ordering::AcqRel);
        if prev == (CALLBACK_GATE_CLOSED_BIT | 1) {
            // Last in-flight callback exiting after close was signaled: acquire `wait_lock`
            // before notifying so `deactivate_and_wait` can never miss the wakeup.
            let _guard = self
                .gate
                .wait_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.gate.cv.notify_all();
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
            state: AtomicUsize::new(0),
            wait_lock: Mutex::new(()),
            cv: Condvar::new(),
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    #[inline]
    pub(crate) fn is_closed(&self) -> bool {
        (self.state.load(Ordering::Acquire) & CALLBACK_GATE_CLOSED_BIT) != 0
    }

    #[inline]
    pub(crate) fn try_enter(&self) -> Option<CallbackEnterGuard<'_>> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & CALLBACK_GATE_CLOSED_BIT) != 0 {
                return None;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(CallbackEnterGuard { gate: self }),
                Err(next) => cur = next,
            }
        }
    }

    /// Prevent future entries, signal cancellation, and block until in-flight calls return.
    pub(crate) fn deactivate_and_wait(&self) {
        self.cancelled.store(true, Ordering::Release);
        let prev = self
            .state
            .fetch_or(CALLBACK_GATE_CLOSED_BIT, Ordering::AcqRel);
        if (prev & !CALLBACK_GATE_CLOSED_BIT) == 0 {
            return;
        }
        let mut guard = self.wait_lock.lock().unwrap_or_else(|e| e.into_inner());
        while (self.state.load(Ordering::Acquire) & !CALLBACK_GATE_CLOSED_BIT) != 0 {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// RAII guard guaranteeing [`CallbackGate::deactivate_and_wait`] runs on both normal
/// completion and unwinding panics (preventing UAF on stack-allocated `user_data`).
pub(crate) struct DeactivateOnDrop(pub(crate) Arc<CallbackGate>);

impl Drop for DeactivateOnDrop {
    fn drop(&mut self) {
        self.0.deactivate_and_wait();
    }
}

/// Atomically installs a new host callback handler while holding `gate_slot`, swaps the
/// stored [`CallbackGate`], drops the lock, and only then drains any superseded gate.
///
/// Serializing `install` with the gate swap prevents a concurrent-swap race where a
/// slower thread could deactivate the gate belonging to a newer active handler.
pub(crate) fn install_gated_handler<H>(
    gate_slot: &Mutex<Option<Arc<CallbackGate>>>,
    new_gate: Option<Arc<CallbackGate>>,
    handler: Option<H>,
    install: impl FnOnce(Option<H>),
) {
    let prev_gate = {
        let mut slot = gate_slot.lock().unwrap_or_else(|e| e.into_inner());
        install(handler);
        std::mem::replace(&mut *slot, new_gate)
    };
    if let Some(old) = prev_gate {
        old.deactivate_and_wait();
    }
}

#[derive(Serialize)]
struct PtcCallbackMetaDto<'a> {
    tool: &'a str,
    namespace: &'a str,
    name: &'a str,
    args: &'a serde_json::Value,
    cwd: &'a str,
}

pub(crate) fn serialize_ptc_callback_meta(
    req: &PtcToolRequest,
) -> Result<String, serde_json::Error> {
    serde_json::to_string(&PtcCallbackMetaDto {
        tool: &req.tool,
        namespace: &req.namespace,
        name: &req.name,
        args: &req.args,
        cwd: &req.cwd,
    })
}

struct EnvMapSerializer<'a>(&'a [(String, String)]);

impl Serialize for EnvMapSerializer<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.iter().map(|(k, v)| (k.as_str(), v.as_str())))
    }
}

#[derive(Serialize)]
struct CliCallbackReqDto<'a> {
    command: &'a str,
    args: &'a [String],
    env: EnvMapSerializer<'a>,
    cwd: &'a str,
}

pub(crate) fn serialize_cli_callback_req(
    req: &HostCommandRequest,
) -> Result<String, serde_json::Error> {
    serde_json::to_string(&CliCallbackReqDto {
        command: &req.command,
        args: &req.args,
        env: EnvMapSerializer(&req.env),
        cwd: &req.cwd,
    })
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

/// Canonical C callback signature for Bash Shell Command invocations.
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

unsafe fn with_sink<S>(sink_ptr: *mut S, f: impl FnOnce(&mut S)) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !sink_ptr.is_null() {
            // SAFETY: `sink_ptr` points to a stack-owned sink live for the callback duration.
            f(unsafe { &mut *sink_ptr });
        }
    }));
}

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
    // SAFETY: Caller guarantees `reply_sink` and `(json_ptr, json_len)` are valid for this call.
    unsafe {
        with_sink(reply_sink, |sink| {
            sink.response = Some(match bytes_from_raw(json_ptr, json_len) {
                Ok(raw) => match serde_json::from_slice::<serde_json::Value>(raw) {
                    Ok(val) => PtcToolResponse::ok_json(val),
                    Err(e) => PtcToolResponse::err(format!(
                        "invalid JSON returned by host tool callback: {e}"
                    )),
                },
                Err(e) => PtcToolResponse::err(e.to_string()),
            });
        });
    }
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
    // SAFETY: Caller guarantees `reply_sink` and `(text_ptr, text_len)` are valid for this call.
    unsafe {
        with_sink(reply_sink, |sink| {
            sink.response = Some(match str_from_raw(text_ptr, text_len) {
                Ok(s) => PtcToolResponse::ok_text(s),
                Err(e) => PtcToolResponse::err(e.to_string()),
            });
        });
    }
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
    // SAFETY: Caller guarantees `reply_sink` and input slices are valid for this call.
    unsafe {
        with_sink(reply_sink, |sink| {
            let media_type = match str_from_raw(media_type_ptr, media_type_len) {
                Ok(s) if !s.trim().is_empty() => s.trim().to_string(),
                _ => "application/octet-stream".to_string(),
            };
            sink.response = Some(match bytes_from_raw(data_ptr, data_len) {
                Ok(bytes) => PtcToolResponse::ok_binary(media_type, bytes.to_vec()),
                Err(e) => PtcToolResponse::err(e.to_string()),
            });
        });
    }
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
    // SAFETY: Caller guarantees `reply_sink` and `(err_ptr, err_len)` are valid for this call.
    unsafe {
        with_sink(reply_sink, |sink| {
            let msg = bytes_from_raw(err_ptr, err_len)
                .ok()
                .filter(|b| !b.is_empty())
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "host tool error".to_string());
            sink.response = Some(PtcToolResponse::err(msg));
        });
    }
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
    // SAFETY: Caller guarantees `reply_sink` and stdout/stderr slices are valid for this call.
    unsafe {
        with_sink(reply_sink, |sink| {
            let cli_err = |msg: String| HostCommandResponse {
                exit_code: 1,
                stdout: Vec::new(),
                stderr: msg.into_bytes(),
            };
            let stdout = match bytes_from_raw(stdout_ptr, stdout_len) {
                Ok(b) => b.to_vec(),
                Err(e) => {
                    sink.response = Some(cli_err(format!("invalid stdout slice in cli reply: {e}\n")));
                    return;
                }
            };
            let stderr = match bytes_from_raw(stderr_ptr, stderr_len) {
                Ok(b) => b.to_vec(),
                Err(e) => {
                    sink.response = Some(cli_err(format!("invalid stderr slice in cli reply: {e}\n")));
                    return;
                }
            };
            sink.response = Some(HostCommandResponse { exit_code, stdout, stderr });
        });
    }
}

// ==================== Callback Installation ====================

unsafe fn set_simple_handler<C, H>(
    session: *const NanocellSessionHandle,
    callback: Option<C>,
    gate_of: impl FnOnce(&NanocellSessionHandle) -> &Mutex<Option<Arc<CallbackGate>>>,
    build: impl FnOnce(C, Arc<CallbackGate>) -> H,
    install: impl FnOnce(&NanocellSessionHandle, Option<H>),
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| -> i32 {
        if session.is_null() {
            return NANOCELL_ERR_INVALID_ARG;
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let (new_gate, handler) = match callback {
            Some(cb) => {
                let gate = Arc::new(CallbackGate::new());
                let h = build(cb, Arc::clone(&gate));
                (Some(gate), Some(h))
            }
            None => (None, None),
        };
        install_gated_handler(gate_of(sess), new_gate, handler, |h| install(sess, h));
        NANOCELL_OK
    }))
    .unwrap_or(NANOCELL_ERR_PANIC)
}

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
    let ud = SendPtr(user_data);
    // SAFETY: Caller guarantees `session` is live and `user_data` meets callback lifetime rules.
    unsafe {
        set_simple_handler(
            session,
            callback,
            |sess| &sess.audit_gate,
            |cb, gate_c| -> SessionAuditSink {
                Arc::new(move |ev: SessionAuditEvent| {
                    let Some(_guard) = gate_c.try_enter() else {
                        return;
                    };
                    if let Ok(bytes) = serde_json::to_vec(&ev) {
                        cb(ud.as_ptr(), bytes.as_ptr(), bytes.len());
                    }
                })
            },
            |sess, sink| sess.inner.set_audit_handler(sink),
        )
    }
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
    let ud = SendPtr(user_data);
    // SAFETY: Caller guarantees `session` is live and `user_data` meets callback lifetime rules.
    unsafe {
        set_simple_handler(
            session,
            callback,
            |sess| &sess.ptc_gate,
            |cb, gate_for_cb| -> nanocell_core::PtcToolHandler {
                Arc::new(move |req: PtcToolRequest| {
                    let gate_c = Arc::clone(&gate_for_cb);
                    Box::pin(async move {
                        if gate_c.is_closed() {
                            return Some(PtcToolResponse::err(
                                "host PTC callback cancelled during session teardown",
                            ));
                        }
                        let meta_json = match serialize_ptc_callback_meta(&req) {
                            Ok(s) => s,
                            Err(e) => {
                                return Some(PtcToolResponse::err(format!(
                                    "failed to serialize PTC callback metadata: {e}"
                                )));
                            }
                        };
                        let bin = req.binary_input.unwrap_or_default();
                        let cancel_token = req.cancel_token.with_parent_flag(gate_c.cancel_flag());
                        let out = tokio::task::spawn_blocking(move || {
                            let Some(_guard) = gate_c.try_enter() else {
                                return Some(PtcToolResponse::err(
                                    "host PTC callback cancelled during session teardown",
                                ));
                            };
                            let mut sink = NanocellReplySink { response: None };
                            let meta_bytes = meta_json.as_bytes();
                            let (bin_ptr, bin_len) = raw_bytes_parts(&bin);
                            let tok = NanocellCancelToken { inner: cancel_token };
                            cb(
                                ud.as_ptr(),
                                meta_bytes.as_ptr(),
                                meta_bytes.len(),
                                bin_ptr,
                                bin_len,
                                &tok,
                                &mut sink,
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
                })
            },
            |sess, handler| sess.inner.set_ptc_handler(handler),
        )
    }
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
    let ud = SendPtr(user_data);
    // SAFETY: Caller guarantees `session` is live and `user_data` meets callback lifetime rules.
    unsafe {
        set_simple_handler(
            session,
            callback,
            |sess| &sess.staged_gate,
            |cb, gate_for_cb| -> nanocell_core::StagedToolHandler {
                Arc::new(move |inv: StagedInvocation| {
                    let gate_c = Arc::clone(&gate_for_cb);
                    Box::pin(async move {
                        if gate_c.is_closed() {
                            return PtcToolResponse::err(
                                "host staged callback cancelled during session teardown",
                            );
                        }
                        let inv_json = match serde_json::to_vec(&inv) {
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
                            let tok = NanocellCancelToken { inner: cancel_token };
                            cb(
                                ud.as_ptr(),
                                inv_json.as_ptr(),
                                inv_json.len(),
                                &tok,
                                &mut sink,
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
                })
            },
            |sess, handler| sess.inner.set_staged_handler(handler),
        )
    }
}

/// Registers or clears the Bash Shell Command handler and synchronizes the declared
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
    // SAFETY: Caller guarantees `session` is live, commands JSON slice is readable,
    // `user_data` meets callback lifetime rules, and `out_error` is null or writable.
    unsafe {
        ffi_session_status(
            session,
            out_error,
            "nanocell_session_cli_set_handler",
            |sess| {
                let commands = if callback.is_none() || commands_json_len == 0 {
                    Vec::new()
                } else {
                    let list: Vec<String> =
                        parse_json_raw(commands_json_ptr, commands_json_len, "commands array")?;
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
                                    if gate_c.is_closed() {
                                        return Some(HostCommandResponse {
                                            exit_code: 125,
                                            stdout: Vec::new(),
                                            stderr: b"host shell command cancelled during teardown\n"
                                                .to_vec(),
                                        });
                                    }
                                    let req_json = match serialize_cli_callback_req(&req) {
                                        Ok(s) => s,
                                        Err(e) => {
                                            return Some(HostCommandResponse {
                                                exit_code: 1,
                                                stdout: Vec::new(),
                                                stderr: format!(
                                                    "failed to serialize shell command request: {e}\n"
                                                )
                                                .into_bytes(),
                                            });
                                        }
                                    };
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
                                        let mut sink = NanocellCliReplySink { response: None };
                                        let req_bytes = req_json.as_bytes();
                                        let (stdin_ptr, stdin_len) = raw_bytes_parts(&stdin);
                                        let tok = NanocellCancelToken { inner: cancel_token };
                                        cb(
                                            ud.as_ptr(),
                                            req_bytes.as_ptr(),
                                            req_bytes.len(),
                                            stdin_ptr,
                                            stdin_len,
                                            &tok,
                                            &mut sink,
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

                install_gated_handler(&sess.cli_gate, new_gate, handler, |h| {
                    sess.inner.set_cli_handler_with_commands(commands, h);
                });
                Ok(())
            },
        )
    }
}
