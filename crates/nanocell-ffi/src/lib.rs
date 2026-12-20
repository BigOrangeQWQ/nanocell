//! C-ABI dynamic library bindings for `nanocell-core`.
//!
//! Designed for zero-Node.js embedding via C# P/Invoke (`LibraryImport`), C, Go, or Python.
//! Every exported `extern "C"` function catches panics via `catch_unwind` so Rust panics
//! never unwind across the FFI boundary.

use std::ffi::c_void;
use std::mem::ManuallyDrop;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use nanocell_core::{
    CancelToken, CombinedAbortHandle, MontyTrackingAllocator, NanocellRuntime, NanocellSession,
    NetworkPolicy, PtcToolRequest, PtcToolResponse, PtcToolSpec, RuntimeConfig, SessionConfig,
    SessionExecRequest, StagedInvocation, StagedToolSpec,
};

#[global_allocator]
static GLOBAL_ALLOCATOR: MontyTrackingAllocator = MontyTrackingAllocator;

pub const NANOCELL_FFI_ABI_VERSION: u32 = 1;
pub const NANOCELL_OK: i32 = 0;
pub const NANOCELL_ERR: i32 = -1;
pub const NANOCELL_ERR_PANIC: i32 = -2;

/// Owned byte buffer allocated by Rust and returned across FFI.
/// Empty buffers always have `ptr == null, len == 0, cap == 0`.
/// Callers MUST free non-null buffers with [`nanocell_buffer_free`].
#[repr(C)]
pub struct NanocellBuffer {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl NanocellBuffer {
    fn empty() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn from_vec(v: Vec<u8>) -> Self {
        if v.is_empty() {
            return Self::empty();
        }
        let mut v = ManuallyDrop::new(v);
        Self {
            ptr: v.as_mut_ptr(),
            len: v.len(),
            cap: v.capacity(),
        }
    }

    fn from_string(s: String) -> Self {
        Self::from_vec(s.into_bytes())
    }
}

/// Coordinates host callback lifetimes so `user_data` is never dereferenced after the
/// handler is replaced, cleared, or its owning session is destroyed.
struct CallbackGate {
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
    fn new() -> Self {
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

    fn deactivate_and_wait(&self) {
        self.cancelled.store(true, Ordering::Release);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = false;
        while guard.1 > 0 {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Opaque runtime handle.
pub struct NanocellRuntimeHandle {
    inner: NanocellRuntime,
}

/// Opaque sandbox session handle.
pub struct NanocellSessionHandle {
    inner: NanocellSession,
    ptc_gate: Mutex<Option<Arc<CallbackGate>>>,
    staged_gate: Mutex<Option<Arc<CallbackGate>>>,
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

/// Opaque combined abort handle.
pub struct NanocellAbortHandle {
    inner: CombinedAbortHandle,
}

/// Opaque cooperative cancellation token passed into `*_ex` host callbacks.
pub struct NanocellCancelToken {
    inner: CancelToken,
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

/// Writes `msg` into `out_error` if non-null.
///
/// # Safety
/// `out_error` must be null or point to a valid writable [`NanocellBuffer`].
unsafe fn set_error(out_error: *mut NanocellBuffer, msg: impl Into<String>) {
    if out_error.is_null() {
        return;
    }
    // SAFETY: Caller verified `out_error` is a valid writable `NanocellBuffer` pointer.
    unsafe {
        *out_error = NanocellBuffer::from_string(msg.into());
    }
}

/// Resets `out_error` to an empty buffer if non-null.
///
/// # Safety
/// `out_error` must be null or point to a valid writable [`NanocellBuffer`].
unsafe fn clear_error(out_error: *mut NanocellBuffer) {
    if out_error.is_null() {
        return;
    }
    // SAFETY: Caller verified `out_error` is a valid writable `NanocellBuffer` pointer.
    unsafe {
        *out_error = NanocellBuffer::empty();
    }
}

/// Validates and converts a `(ptr, len)` pair into a byte slice.
/// Rejects `(NULL, len > 0)` and `len > isize::MAX` instead of truncating or causing UB.
///
/// # Safety
/// When `len > 0`, `ptr` must be valid for reading `len` contiguous bytes for `'a`.
unsafe fn bytes_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], String> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err("null pointer supplied with non-zero length across FFI".to_string());
    }
    if len > isize::MAX as usize {
        return Err("buffer length exceeds isize::MAX across FFI".to_string());
    }
    // SAFETY: Non-null, `len <= isize::MAX`, and caller guarantees valid readable memory for `'a`.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

/// Validates and converts a `(ptr, len)` pair into a UTF-8 `&str`.
///
/// # Safety
/// Same memory validity preconditions as [`bytes_from_raw`].
unsafe fn str_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a str, String> {
    // SAFETY: Forwarded from caller's raw slice invariants.
    let bytes = unsafe { bytes_from_raw(ptr, len) }?;
    std::str::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 string across FFI: {e}"))
}

// ==================== ABI Metadata & Memory Management ====================

#[unsafe(no_mangle)]
pub extern "C" fn nanocell_ffi_abi_version() -> u32 {
    NANOCELL_FFI_ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn nanocell_ffi_capabilities_json() -> NanocellBuffer {
    catch_unwind(AssertUnwindSafe(|| {
        let mut payload = serde_json::json!({
            "abiVersion": NANOCELL_FFI_ABI_VERSION,
            "crateVersion": env!("CARGO_PKG_VERSION"),
            "targetTriple": option_env!("NANOCELL_BUILD_TARGET").unwrap_or("unknown"),
            "buildProfile": option_env!("NANOCELL_BUILD_PROFILE").unwrap_or("unknown"),
            "tiers": ["ts", "js", "py", "bash"],
            "l3Available": false,
            "ptc": true,
            "binarySafePtc": true,
            "stagedExternalTools": true,
            "networkPolicy": true
        });
        if let Some(sha) = option_env!("NANOCELL_BUILD_GIT_SHA")
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("gitSha".to_string(), serde_json::Value::String(sha.to_string()));
        }
        NanocellBuffer::from_string(payload.to_string())
    }))
    .unwrap_or_else(|_| NanocellBuffer::empty())
}

/// Frees a [`NanocellBuffer`] returned by `nanocell-ffi`.
///
/// # Safety
/// `buf` must either be empty (`ptr == null`) or have been returned by a `nanocell-ffi`
/// function and not freed previously.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_buffer_free(buf: NanocellBuffer) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !buf.ptr.is_null() && buf.cap > 0 {
            // SAFETY: `buf` was originally constructed via `NanocellBuffer::from_vec`
            // using this crate's global allocator and has not been freed yet. Passing
            // `len = 0` is safe for `u8` (no `Drop`) even if the caller mutated `buf.len`.
            unsafe {
                let _ = Vec::from_raw_parts(buf.ptr, 0, buf.cap);
            }
        }
    }));
}

// ==================== Reply Sink Helpers (called inside host callbacks) ====================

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

// ==================== Runtime Lifecycle ====================

/// Creates a process-wide [`NanocellRuntimeHandle`].
///
/// # Safety
/// `(config_json_ptr, config_json_len)` must be valid for reading when `config_json_len > 0`;
/// `out_error` must be null or point to a valid writable [`NanocellBuffer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_runtime_create(
    config_json_ptr: *const u8,
    config_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> *mut NanocellRuntimeHandle {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut NanocellRuntimeHandle, String> {
        let cfg = if config_json_len == 0 {
            RuntimeConfig::default()
        } else {
            // SAFETY: Caller supplied a valid UTF-8 JSON buffer for this call.
            let raw = unsafe { str_from_raw(config_json_ptr, config_json_len) }?;
            serde_json::from_str::<RuntimeConfig>(raw)
                .map_err(|e| format!("invalid RuntimeConfig JSON: {e}"))?
        };
        let runtime = NanocellRuntime::new(cfg)?;
        Ok(Box::into_raw(Box::new(NanocellRuntimeHandle {
            inner: runtime,
        })))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_ptr(res, out_error, "nanocell_runtime_create") }
}

/// Destroys a [`NanocellRuntimeHandle`] previously returned by [`nanocell_runtime_create`].
///
/// # Safety
/// `runtime` must be null or a unique live handle not destroyed previously, and no
/// sessions or abort calls may concurrently use it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_runtime_destroy(runtime: *mut NanocellRuntimeHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !runtime.is_null() {
            // SAFETY: `runtime` was allocated by `nanocell_runtime_create` and is destroyed once.
            unsafe {
                drop(Box::from_raw(runtime));
            }
        }
    }));
}

// ==================== Abort Handle ====================

/// Creates a [`NanocellAbortHandle`] bound to `runtime`.
///
/// # Safety
/// `runtime` must be null or a live [`NanocellRuntimeHandle`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_abort_create(
    runtime: *const NanocellRuntimeHandle,
) -> *mut NanocellAbortHandle {
    let res = catch_unwind(AssertUnwindSafe(|| {
        if runtime.is_null() {
            return std::ptr::null_mut();
        }
        // SAFETY: Caller provides a live `NanocellRuntimeHandle` pointer.
        let rt = unsafe { &*runtime };
        let handle = rt.inner.create_abort_handle();
        Box::into_raw(Box::new(NanocellAbortHandle { inner: handle }))
    }));
    res.unwrap_or(std::ptr::null_mut())
}

/// Signals cancellation on `abort`.
///
/// # Safety
/// `abort` must be null or a live [`NanocellAbortHandle`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_abort_trigger(abort: *const NanocellAbortHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !abort.is_null() {
            // SAFETY: Caller provides a live `NanocellAbortHandle` pointer.
            let ah = unsafe { &*abort };
            ah.inner.abort();
        }
    }));
}

/// Destroys a [`NanocellAbortHandle`].
///
/// # Safety
/// `abort` must be null or a unique live handle not destroyed previously.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_abort_destroy(abort: *mut NanocellAbortHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !abort.is_null() {
            // SAFETY: `abort` was allocated by `nanocell_abort_create` and is destroyed once.
            unsafe {
                drop(Box::from_raw(abort));
            }
        }
    }));
}

/// Returns `1` if cancellation has been requested on `token`, or `0` otherwise.
///
/// # Safety
/// `token` must be null or a live [`NanocellCancelToken`] pointer borrowed for the duration
/// of an active `*_ex` host callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_cancel_is_requested(token: *const NanocellCancelToken) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if token.is_null() {
            return 0u8;
        }
        // SAFETY: Caller passes a borrowed live `NanocellCancelToken` valid during the callback.
        let tok = unsafe { &*token };
        u8::from(tok.inner.is_cancelled())
    }))
    .unwrap_or(1)
}

// ==================== Session Lifecycle & Registration ====================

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
        let specs = serde_json::from_str::<Vec<PtcToolSpec>>(raw)
            .map_err(|e| format!("invalid PtcToolSpec[] JSON: {e}"))?;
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
            serde_json::from_str::<Vec<PtcToolSpec>>(raw)
                .map_err(|e| format!("invalid PtcToolSpec[] JSON: {e}"))?
        };
        sess.inner.replace_ptc_tools(specs);
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_replace_ptc_tools") }
}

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

// ==================== Execution ====================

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

// ==================== VFS Operations ====================

/// Writes bytes to a VFS path in `session`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` and `(data_ptr, data_len)`
/// must be valid for reading when their lengths are non-zero; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_write(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    recursive: u8,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle and valid input slices.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        // SAFETY: Caller passes valid binary slice.
        let data = unsafe { bytes_from_raw(data_ptr, data_len) }?;
        sess.inner
            .vfs_write_file(path, data, recursive != 0)
            .map_err(|e| e.to_string())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_write") }
}

/// Reads raw bytes from a VFS path in `session`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_read(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<NanocellBuffer, String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let bytes = sess.inner.vfs_read_file(path).map_err(|e| e.to_string())?;
        Ok(NanocellBuffer::from_vec(bytes))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_vfs_read") }
}

/// Reads up to `max_len` bytes starting at `offset` from a VFS path in `session`.
/// Returns an empty buffer (`ptr == null, len == 0`) if `offset >= file_size` or `max_len == 0`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_read_range(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    offset: u64,
    max_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<NanocellBuffer, String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let bytes = sess
            .inner
            .vfs_read_range(path, offset, max_len)
            .map_err(|e| e.to_string())?;
        Ok(NanocellBuffer::from_vec(bytes))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_vfs_read_range") }
}

/// Returns JSON metadata for a VFS path in `session`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_stat(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<NanocellBuffer, String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let st = sess.inner.vfs_stat(path).map_err(|e| e.to_string())?;
        let json = serde_json::to_string(&st)
            .map_err(|e| format!("failed to serialize VfsStat: {e}"))?;
        Ok(NanocellBuffer::from_string(json))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_vfs_stat") }
}

/// Lists directory entries as a JSON array for a VFS path in `session`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_list_dir(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<NanocellBuffer, String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let entries = sess.inner.vfs_list_dir(path).map_err(|e| e.to_string())?;
        let json = serde_json::to_string(&entries)
            .map_err(|e| format!("failed to serialize directory entries: {e}"))?;
        Ok(NanocellBuffer::from_string(json))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_vfs_list_dir") }
}

/// Creates a directory at a VFS path in `session`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_mkdir(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    recursive: u8,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        sess.inner
            .vfs_mkdir(path, recursive != 0)
            .map_err(|e| e.to_string())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_mkdir") }
}

/// Removes a file or directory at a VFS path in `session`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_rm(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    recursive: u8,
    force: u8,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        sess.inner
            .vfs_rm(path, recursive != 0, force != 0)
            .map_err(|e| e.to_string())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_rm") }
}

unsafe fn finish_ptr<T>(
    res: std::thread::Result<Result<*mut T, String>>,
    out_error: *mut NanocellBuffer,
    fn_name: &str,
) -> *mut T {
    match res {
        Ok(Ok(ptr)) => ptr,
        Ok(Err(e)) => {
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, e) };
            std::ptr::null_mut()
        }
        Err(_) => {
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, format!("panic inside {fn_name}")) };
            std::ptr::null_mut()
        }
    }
}

unsafe fn finish_status(
    res: std::thread::Result<Result<(), String>>,
    out_error: *mut NanocellBuffer,
    fn_name: &str,
) -> i32 {
    match res {
        Ok(Ok(())) => NANOCELL_OK,
        Ok(Err(e)) => {
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, e) };
            NANOCELL_ERR
        }
        Err(_) => {
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, format!("panic inside {fn_name}")) };
            NANOCELL_ERR_PANIC
        }
    }
}

unsafe fn finish_buffer(
    res: std::thread::Result<Result<NanocellBuffer, String>>,
    out_error: *mut NanocellBuffer,
    fn_name: &str,
) -> NanocellBuffer {
    match res {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => {
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, e) };
            NanocellBuffer::empty()
        }
        Err(_) => {
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, format!("panic inside {fn_name}")) };
            NanocellBuffer::empty()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    extern "C" fn test_ptc_cb(
        _ud: *mut c_void,
        meta_ptr: *const u8,
        meta_len: usize,
        _bin_ptr: *const u8,
        _bin_len: usize,
        reply_sink: *mut NanocellReplySink,
    ) {
        let meta = unsafe { str_from_raw(meta_ptr, meta_len) }.unwrap();
        let val: serde_json::Value = serde_json::from_str(meta).unwrap();
        match val["tool"].as_str().unwrap_or("") {
            "bin_echo" => {
                let data = [0x89u8, 0x50, 0x4E, 0x47];
                unsafe {
                    // Empty media type must fall back to "application/octet-stream".
                    nanocell_reply_set_binary(
                        reply_sink,
                        std::ptr::null(),
                        0,
                        data.as_ptr(),
                        data.len(),
                    );
                }
            }
            "json_echo" => {
                let reply = br#"{"sum":42}"#;
                unsafe {
                    nanocell_reply_set_json(reply_sink, reply.as_ptr(), reply.len());
                }
            }
            "text_echo" => {
                let reply = b"hello-text";
                unsafe {
                    nanocell_reply_set_text(reply_sink, reply.as_ptr(), reply.len());
                }
            }
            _ => unsafe {
                // Null/empty error must fall back to "host tool error".
                nanocell_reply_set_error(reply_sink, std::ptr::null(), 0);
            },
        }
    }

    extern "C" fn slow_user_data_cb(
        ud: *mut c_void,
        _meta_ptr: *const u8,
        _meta_len: usize,
        _bin_ptr: *const u8,
        _bin_len: usize,
        reply_sink: *mut NanocellReplySink,
    ) {
        std::thread::sleep(std::time::Duration::from_millis(80));
        // SAFETY: `ud` points to an `AtomicBool` freed only after `nanocell_session_destroy`.
        let flag = unsafe { &*(ud as *const AtomicBool) };
        assert!(
            flag.load(Ordering::SeqCst),
            "user_data must still be live during in-flight callback"
        );
        let reply = br#"{"done":true}"#;
        unsafe {
            nanocell_reply_set_json(reply_sink, reply.as_ptr(), reply.len());
        }
    }

    extern "C" fn cancel_aware_ptc_cb(
        ud: *mut c_void,
        _meta_ptr: *const u8,
        _meta_len: usize,
        _bin_ptr: *const u8,
        _bin_len: usize,
        cancel_token: *const NanocellCancelToken,
        reply_sink: *mut NanocellReplySink,
    ) {
        // SAFETY: `ud` points to an `AtomicBool` freed only after `nanocell_session_destroy`.
        let observed = unsafe { &*(ud as *const AtomicBool) };
        for _ in 0..200 {
            if unsafe { nanocell_cancel_is_requested(cancel_token) } != 0 {
                observed.store(true, Ordering::SeqCst);
                let msg = b"cancelled";
                unsafe { nanocell_reply_set_error(reply_sink, msg.as_ptr(), msg.len()) };
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let reply = br#"{"done":true}"#;
        unsafe { nanocell_reply_set_json(reply_sink, reply.as_ptr(), reply.len()) };
    }

    extern "C" fn cancel_aware_staged_cb(
        ud: *mut c_void,
        _inv_ptr: *const u8,
        _inv_len: usize,
        cancel_token: *const NanocellCancelToken,
        reply_sink: *mut NanocellReplySink,
    ) {
        // SAFETY: `ud` points to an `AtomicBool` freed only after `nanocell_session_destroy`.
        let observed = unsafe { &*(ud as *const AtomicBool) };
        for _ in 0..200 {
            if unsafe { nanocell_cancel_is_requested(cancel_token) } != 0 {
                observed.store(true, Ordering::SeqCst);
                let msg = b"staged-cancelled";
                unsafe { nanocell_reply_set_error(reply_sink, msg.as_ptr(), msg.len()) };
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let reply = br#"{"done":true}"#;
        unsafe { nanocell_reply_set_json(reply_sink, reply.as_ptr(), reply.len()) };
    }

    #[test]
    fn c_abi_end_to_end_session_ptc_vfs_and_safety_guards() {
        assert_eq!(nanocell_ffi_abi_version(), NANOCELL_FFI_ABI_VERSION);
        let caps_buf = nanocell_ffi_capabilities_json();
        unsafe {
            let caps: serde_json::Value =
                serde_json::from_str(str_from_raw(caps_buf.ptr, caps_buf.len).unwrap()).unwrap();
            nanocell_buffer_free(caps_buf);
            assert_eq!(caps["abiVersion"], NANOCELL_FFI_ABI_VERSION);
            assert_eq!(caps["crateVersion"], env!("CARGO_PKG_VERSION"));
            assert_ne!(caps["targetTriple"], "unknown");
            assert_ne!(caps["buildProfile"], "unknown");
        }
        unsafe {
            let mut err = NanocellBuffer::empty();
            let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
            assert!(!rt.is_null());
            nanocell_buffer_free(err);

            let mut err = NanocellBuffer::empty();
            let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
            assert!(!sess.is_null());

            // 1. Reject `(NULL, len > 0)` instead of silently truncating to empty
            let path = b"/work/guard.txt";
            assert_eq!(
                nanocell_session_vfs_write(
                    sess,
                    path.as_ptr(),
                    path.len(),
                    std::ptr::null(),
                    16,
                    1,
                    &mut err
                ),
                NANOCELL_ERR
            );
            assert!(!err.ptr.is_null());
            nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

            // 2. Reject empty or NUL-terminated path in vfs_rm (must NOT wipe /work)
            let keep = b"/work/keep.txt";
            let keep_data = b"safe";
            assert_eq!(
                nanocell_session_vfs_write(
                    sess,
                    keep.as_ptr(),
                    keep.len(),
                    keep_data.as_ptr(),
                    keep_data.len(),
                    1,
                    &mut err
                ),
                NANOCELL_OK
            );
            let bad_nul = b"tmp.txt\0";
            assert_eq!(
                nanocell_session_vfs_rm(sess, bad_nul.as_ptr(), bad_nul.len(), 1, 1, &mut err),
                NANOCELL_ERR
            );
            nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));
            assert_eq!(
                nanocell_session_vfs_rm(sess, std::ptr::null(), 0, 1, 1, &mut err),
                NANOCELL_ERR
            );
            nanocell_buffer_free(std::mem::replace(&mut err, NanocellBuffer::empty()));

            // 3. Empty file read returns NULL ptr (never dangling 0x1)
            let empty_path = b"/work/empty.bin";
            assert_eq!(
                nanocell_session_vfs_write(
                    sess,
                    empty_path.as_ptr(),
                    empty_path.len(),
                    std::ptr::null(),
                    0,
                    1,
                    &mut err
                ),
                NANOCELL_OK
            );
            let empty_buf =
                nanocell_session_vfs_read(sess, empty_path.as_ptr(), empty_path.len(), &mut err);
            assert!(err.ptr.is_null());
            assert!(empty_buf.ptr.is_null());
            assert_eq!(empty_buf.len, 0);
            nanocell_buffer_free(empty_buf);

            // 4. VFS mkdir, stat, list_dir, rm
            let dir = b"/work/sub";
            assert_eq!(
                nanocell_session_vfs_mkdir(sess, dir.as_ptr(), dir.len(), 1, &mut err),
                NANOCELL_OK
            );
            let stat_buf = nanocell_session_vfs_stat(sess, keep.as_ptr(), keep.len(), &mut err);
            assert!(err.ptr.is_null());
            let stat_json: serde_json::Value =
                serde_json::from_str(str_from_raw(stat_buf.ptr, stat_buf.len).unwrap()).unwrap();
            nanocell_buffer_free(stat_buf);
            assert_eq!(stat_json["type"], "file");
            assert_eq!(stat_json["size"], 4);
            assert!(stat_json.get("rev").is_some());

            let work = b"/work";
            let list_buf = nanocell_session_vfs_list_dir(sess, work.as_ptr(), work.len(), &mut err);
            assert!(err.ptr.is_null());
            let list_str = str_from_raw(list_buf.ptr, list_buf.len).unwrap().to_string();
            nanocell_buffer_free(list_buf);
            assert!(list_str.contains("keep.txt"));
            assert!(list_str.contains("sub"));

            assert_eq!(
                nanocell_session_vfs_rm(sess, dir.as_ptr(), dir.len(), 1, 0, &mut err),
                NANOCELL_OK
            );

            // 5. PTC binary/json/text/error replies + stubs + network policy
            let specs = br#"[
                {"name":"bin_echo","description":"echo png","returnsBinary":true},
                {"name":"json_echo","description":"echo json"},
                {"name":"text_echo","description":"echo text"},
                {"name":"fail_echo","description":"echo error"}
            ]"#;
            assert_eq!(
                nanocell_session_register_ptc_tools(sess, specs.as_ptr(), specs.len(), &mut err),
                NANOCELL_OK
            );
            assert_eq!(
                nanocell_session_set_ptc_handler(sess, Some(test_ptc_cb), std::ptr::null_mut()),
                NANOCELL_OK
            );

            let lang = b"ts";
            let stubs = nanocell_session_generate_stubs(sess, lang.as_ptr(), lang.len(), &mut err);
            assert!(err.ptr.is_null());
            assert!(
                str_from_raw(stubs.ptr, stubs.len)
                    .unwrap()
                    .contains("function bin_echo")
            );
            nanocell_buffer_free(stubs);

            let policy = br#"{"allowNetwork":true,"blockPrivateNetworks":true,"defaultDeny":true}"#;
            assert_eq!(
                nanocell_session_set_network_policy(sess, policy.as_ptr(), policy.len(), &mut err),
                NANOCELL_OK
            );

            let req = serde_json::json!({
                "code": r#"
                    const b = await ptc.bin_echo({});
                    const j = await ptc.json_echo({});
                    const t = await ptc.text_echo({});
                    const e = await ptc.fail_echo({});
                    fs.writeFile('/work/out.png', b.binary);
                    return { mime: b.mediaType, len: b.binary.length, sum: j.data.sum, txt: t.data, err: e.error };
                "#,
                "tier": "ts"
            })
            .to_string();
            let out_buf = nanocell_session_exec(
                rt,
                sess,
                req.as_ptr(),
                req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut err,
            );
            assert!(err.ptr.is_null());
            let parsed: serde_json::Value =
                serde_json::from_str(str_from_raw(out_buf.ptr, out_buf.len).unwrap()).unwrap();
            nanocell_buffer_free(out_buf);
            assert_eq!(parsed["exitCode"], 0);
            let val: serde_json::Value =
                serde_json::from_str(parsed["valueJson"].as_str().unwrap()).unwrap();
            assert_eq!(val["mime"], "application/octet-stream");
            assert_eq!(val["len"], 4);
            assert_eq!(val["sum"], 42);
            assert_eq!(val["txt"], "hello-text");
            assert_eq!(val["err"], "host tool error");

            let out_path = b"/work/out.png";
            let read_buf =
                nanocell_session_vfs_read(sess, out_path.as_ptr(), out_path.len(), &mut err);
            assert!(err.ptr.is_null());
            assert_eq!(
                bytes_from_raw(read_buf.ptr, read_buf.len).unwrap(),
                &[0x89, 0x50, 0x4E, 0x47]
            );
            nanocell_buffer_free(read_buf);

            // 6. Abort handle interrupts infinite Python loop
            let abort = nanocell_abort_create(rt);
            assert!(!abort.is_null());
            let abort_addr = abort as usize;
            let trigger_thread = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(40));
                nanocell_abort_trigger(abort_addr as *const NanocellAbortHandle);
            });
            let py_loop = r#"{"code":"while True:\n    pass","tier":"py","timeoutMs":5000}"#;
            let aborted_buf = nanocell_session_exec(
                rt,
                sess,
                py_loop.as_ptr(),
                py_loop.len(),
                std::ptr::null(),
                0,
                abort,
                &mut err,
            );
            let _ = trigger_thread.join();
            assert!(err.ptr.is_null());
            let aborted_val: serde_json::Value =
                serde_json::from_str(str_from_raw(aborted_buf.ptr, aborted_buf.len).unwrap())
                    .unwrap();
            nanocell_buffer_free(aborted_buf);
            assert_eq!(aborted_val["aborted"], true);
            nanocell_abort_destroy(abort);

            nanocell_session_destroy(sess);
            nanocell_runtime_destroy(rt);
        }
    }

    #[test]
    fn c_abi_session_destroy_waits_for_inflight_callback_after_timeout() {
        unsafe {
            let mut err = NanocellBuffer::empty();
            let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
            assert!(!rt.is_null());
            let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
            assert!(!sess.is_null());

            let user_ctx = Box::new(AtomicBool::new(true));
            let ud_ptr = (&*user_ctx as *const AtomicBool as *mut AtomicBool).cast::<c_void>();

            let specs = br#"[{"name":"slow_cb","description":"slow"}]"#;
            assert_eq!(
                nanocell_session_register_ptc_tools(sess, specs.as_ptr(), specs.len(), &mut err),
                NANOCELL_OK
            );
            assert_eq!(
                nanocell_session_set_ptc_handler(sess, Some(slow_user_data_cb), ud_ptr),
                NANOCELL_OK
            );

            let req = r#"{"code":"return await ptc.slow_cb({});","tier":"ts","timeoutMs":20}"#;
            let res_buf = nanocell_session_exec(
                rt,
                sess,
                req.as_ptr(),
                req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut err,
            );
            assert!(err.ptr.is_null());
            let parsed: serde_json::Value =
                serde_json::from_str(str_from_raw(res_buf.ptr, res_buf.len).unwrap()).unwrap();
            nanocell_buffer_free(res_buf);
            assert_eq!(parsed["timedOut"], true);

            // Destroy session while callback may still be running; must wait before returning
            // so invalidating & freeing `user_ctx` afterwards cannot UAF.
            nanocell_session_destroy(sess);
            user_ctx.store(false, Ordering::SeqCst);
            drop(user_ctx);

            nanocell_runtime_destroy(rt);
        }
    }

    #[test]
    fn c_abi_cancel_token_propagates_to_ptc_and_staged_callbacks() {
        unsafe {
            assert_eq!(nanocell_cancel_is_requested(std::ptr::null()), 0);

            let mut err = NanocellBuffer::empty();
            let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
            assert!(!rt.is_null());
            let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
            assert!(!sess.is_null());

            // 1. PTC `*_ex` callback receives cancel signal on `nanocell_session_abort_all`
            let ptc_cancel_seen = Box::new(AtomicBool::new(false));
            let ptc_ud =
                (&*ptc_cancel_seen as *const AtomicBool as *mut AtomicBool).cast::<c_void>();
            let specs = br#"[{"name":"hang_ptc","description":"waits for cancel"}]"#;
            assert_eq!(
                nanocell_session_register_ptc_tools(sess, specs.as_ptr(), specs.len(), &mut err),
                NANOCELL_OK
            );
            assert_eq!(
                nanocell_session_set_ptc_handler_ex(sess, Some(cancel_aware_ptc_cb), ptc_ud),
                NANOCELL_OK
            );

            let sess_addr = sess as usize;
            let aborter = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(40));
                assert_eq!(
                    nanocell_session_abort_all(sess_addr as *const NanocellSessionHandle),
                    NANOCELL_OK
                );
            });
            let req = r#"{"code":"return await ptc.hang_ptc({});","tier":"ts","timeoutMs":5000}"#;
            let out = nanocell_session_exec(
                rt,
                sess,
                req.as_ptr(),
                req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut err,
            );
            let _ = aborter.join();
            assert!(err.ptr.is_null());
            let parsed: serde_json::Value =
                serde_json::from_str(str_from_raw(out.ptr, out.len).unwrap()).unwrap();
            nanocell_buffer_free(out);
            assert_eq!(parsed["aborted"], true);

            // 2. Staged `*_ex` callback receives cancel signal on per-tool timeout
            let staged_cancel_seen = Box::new(AtomicBool::new(false));
            let staged_ud =
                (&*staged_cancel_seen as *const AtomicBool as *mut AtomicBool).cast::<c_void>();
            let staged_specs =
                br#"[{"name":"hang_staged","description":"waits","limits":{"timeoutMs":30}}]"#;
            assert_eq!(
                nanocell_session_register_staged_tools(
                    sess,
                    staged_specs.as_ptr(),
                    staged_specs.len(),
                    &mut err
                ),
                NANOCELL_OK
            );
            assert_eq!(
                nanocell_session_set_staged_handler_ex(
                    sess,
                    Some(cancel_aware_staged_cb),
                    staged_ud
                ),
                NANOCELL_OK
            );

            let staged_req =
                r#"{"code":"return await ptc.hang_staged({});","tier":"ts","timeoutMs":5000}"#;
            let staged_out = nanocell_session_exec(
                rt,
                sess,
                staged_req.as_ptr(),
                staged_req.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut err,
            );
            assert!(err.ptr.is_null());
            let staged_parsed: serde_json::Value =
                serde_json::from_str(str_from_raw(staged_out.ptr, staged_out.len).unwrap())
                    .unwrap();
            nanocell_buffer_free(staged_out);
            assert!(
                staged_parsed["valueJson"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("timed out")
            );

            // `session_destroy` waits for callbacks, which should have exited quickly via cancel
            nanocell_session_destroy(sess);
            assert!(
                ptc_cancel_seen.load(Ordering::SeqCst),
                "PTC *_ex callback must observe nanocell_cancel_is_requested == 1"
            );
            assert!(
                staged_cancel_seen.load(Ordering::SeqCst),
                "Staged *_ex callback must observe nanocell_cancel_is_requested == 1"
            );
            drop(ptc_cancel_seen);
            drop(staged_cancel_seen);
            nanocell_runtime_destroy(rt);
        }
    }

    #[test]
    fn c_abi_replace_tools_and_vfs_read_range() {
        unsafe {
            let mut err = NanocellBuffer::empty();
            let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
            assert!(!rt.is_null());
            let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
            assert!(!sess.is_null());

            // 1. Replace PTC & staged tool specs atomically (and clear with empty slice)
            let init = br#"[{"name":"old_tool","description":"old"}]"#;
            assert_eq!(
                nanocell_session_register_ptc_tools(sess, init.as_ptr(), init.len(), &mut err),
                NANOCELL_OK
            );
            let next = br#"[{"name":"new_tool","description":"new"}]"#;
            assert_eq!(
                nanocell_session_replace_ptc_tools(sess, next.as_ptr(), next.len(), &mut err),
                NANOCELL_OK
            );
            let lang = b"ts";
            let stubs = nanocell_session_generate_stubs(sess, lang.as_ptr(), lang.len(), &mut err);
            assert!(err.ptr.is_null());
            let stubs_str = str_from_raw(stubs.ptr, stubs.len).unwrap().to_string();
            nanocell_buffer_free(stubs);
            assert!(!stubs_str.contains("old_tool"));
            assert!(stubs_str.contains("new_tool"));

            let staged = br#"[{"name":"s_tool","description":"staged"}]"#;
            assert_eq!(
                nanocell_session_replace_staged_tools(
                    sess,
                    staged.as_ptr(),
                    staged.len(),
                    &mut err
                ),
                NANOCELL_OK
            );
            assert_eq!(
                nanocell_session_replace_ptc_tools(sess, std::ptr::null(), 0, &mut err),
                NANOCELL_OK
            );
            assert_eq!(
                nanocell_session_replace_staged_tools(sess, std::ptr::null(), 0, &mut err),
                NANOCELL_OK
            );
            let empty_stubs =
                nanocell_session_generate_stubs(sess, lang.as_ptr(), lang.len(), &mut err);
            assert!(err.ptr.is_null());
            let empty_str = str_from_raw(empty_stubs.ptr, empty_stubs.len)
                .unwrap()
                .to_string();
            nanocell_buffer_free(empty_stubs);
            assert!(!empty_str.contains("new_tool"));
            assert!(!empty_str.contains("s_tool"));

            // 2. `vfs_read_range` reads slices without reading full file and returns NULL on EOF
            let p = b"/work/slice.txt";
            let payload = b"abcdefghij";
            assert_eq!(
                nanocell_session_vfs_write(
                    sess,
                    p.as_ptr(),
                    p.len(),
                    payload.as_ptr(),
                    payload.len(),
                    1,
                    &mut err
                ),
                NANOCELL_OK
            );
            let part = nanocell_session_vfs_read_range(sess, p.as_ptr(), p.len(), 2, 4, &mut err);
            assert!(err.ptr.is_null());
            assert_eq!(bytes_from_raw(part.ptr, part.len).unwrap(), b"cdef");
            nanocell_buffer_free(part);

            let eof = nanocell_session_vfs_read_range(sess, p.as_ptr(), p.len(), 50, 10, &mut err);
            assert!(err.ptr.is_null());
            assert!(eof.ptr.is_null());
            assert_eq!(eof.len, 0);
            nanocell_buffer_free(eof);

            nanocell_session_destroy(sess);
            nanocell_runtime_destroy(rt);
        }
    }
}
