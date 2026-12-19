//! C-ABI dynamic library bindings for `nanocell-core`.
//!
//! Designed for zero-Node.js embedding via C# P/Invoke (`LibraryImport`), C, Go, or Python.
//! Every exported `extern "C"` function catches panics via `catch_unwind` so Rust panics
//! never unwind across the FFI boundary.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;
use std::sync::Arc;

use nanocell_core::{
    CombinedAbortHandle, MontyTrackingAllocator, NanocellRuntime, NanocellSession, NetworkPolicy,
    PtcToolRequest, PtcToolResponse, PtcToolSpec, RuntimeConfig, SessionConfig,
    SessionExecRequest, StagedInvocation, StagedToolSpec,
};
use nanocell_vfs::FileType;

#[global_allocator]
static GLOBAL_ALLOCATOR: MontyTrackingAllocator = MontyTrackingAllocator;

pub const NANOCELL_FFI_ABI_VERSION: u32 = 1;

/// Owned byte buffer allocated by Rust and returned across FFI.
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

    fn from_vec(mut v: Vec<u8>) -> Self {
        let len = v.len();
        let cap = v.capacity();
        let ptr = v.as_mut_ptr();
        std::mem::forget(v);
        Self { ptr, len, cap }
    }

    fn from_string(s: String) -> Self {
        Self::from_vec(s.into_bytes())
    }
}

/// Opaque runtime handle.
pub struct NanocellRuntimeHandle {
    inner: NanocellRuntime,
}

/// Opaque sandbox session handle.
pub struct NanocellSessionHandle {
    inner: NanocellSession,
}

/// Opaque combined abort handle.
pub struct NanocellAbortHandle {
    inner: CombinedAbortHandle,
}

/// Internal sink populated by host C callbacks via `nanocell_reply_set_*`.
struct ReplySink {
    response: Option<PtcToolResponse>,
}

/// C callback signature for PTC tool invocations.
pub type NanocellPtcCallback = extern "C" fn(
    user_data: *mut c_void,
    meta_json_ptr: *const u8,
    meta_json_len: usize,
    binary_ptr: *const u8,
    binary_len: usize,
    reply_sink: *mut c_void,
);

/// C callback signature for staged external heavy tool invocations.
pub type NanocellStagedCallback = extern "C" fn(
    user_data: *mut c_void,
    invocation_json_ptr: *const u8,
    invocation_json_len: usize,
    reply_sink: *mut c_void,
);

/// Wrapper allowing raw `user_data` pointer to move into blocking worker threads.
/// Callers must ensure the pointed host context outlives all in-flight executions.
#[derive(Clone, Copy)]
struct SendPtr(*mut c_void);

impl SendPtr {
    fn as_ptr(self) -> *mut c_void {
        self.0
    }
}

// SAFETY: Host callers guarantee `user_data` (e.g. a pinned `GCHandle`) is thread-safe
// for concurrent callback invocations and remains valid until the session is destroyed.
unsafe impl Send for SendPtr {}
// SAFETY: Same host concurrency guarantee as `Send`.
unsafe impl Sync for SendPtr {}

fn set_error(out_error: *mut NanocellBuffer, msg: impl Into<String>) {
    if out_error.is_null() {
        return;
    }
    // SAFETY: Caller supplied a valid writable `NanocellBuffer` out-pointer when non-null.
    unsafe {
        *out_error = NanocellBuffer::from_string(msg.into());
    }
}

fn clear_error(out_error: *mut NanocellBuffer) {
    if out_error.is_null() {
        return;
    }
    // SAFETY: Caller supplied a valid writable `NanocellBuffer` out-pointer when non-null.
    unsafe {
        *out_error = NanocellBuffer::empty();
    }
}

/// Convert a `(ptr, len)` pair into a byte slice, returning `&[]` if `len == 0` or `ptr.is_null()`.
unsafe fn bytes_from_raw<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `ptr` is valid for reading `len` contiguous bytes for `'a`.
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

unsafe fn str_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a str, String> {
    // SAFETY: Forwarded from caller's raw slice invariants.
    let bytes = unsafe { bytes_from_raw(ptr, len) };
    std::str::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 string across FFI: {e}"))
}

// ==================== ABI Metadata & Memory Management ====================

#[unsafe(no_mangle)]
pub extern "C" fn nanocell_ffi_abi_version() -> u32 {
    NANOCELL_FFI_ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn nanocell_ffi_capabilities_json() -> NanocellBuffer {
    let payload = serde_json::json!({
        "abiVersion": NANOCELL_FFI_ABI_VERSION,
        "tiers": ["ts", "js", "py", "bash"],
        "l3Available": false,
        "ptc": true,
        "binarySafePtc": true,
        "stagedExternalTools": true,
        "networkPolicy": true
    });
    NanocellBuffer::from_string(payload.to_string())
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
            // using this crate's global allocator and has not been freed yet.
            unsafe {
                let _ = Vec::from_raw_parts(buf.ptr, buf.len, buf.cap);
            }
        }
    }));
}

// ==================== Reply Sink Helpers (called inside host callbacks) ====================

/// Sets a JSON reply payload inside a PTC or staged tool callback.
///
/// # Safety
/// `reply_sink` must be the live sink pointer passed into the callback, and
/// `(json_ptr, json_len)` must be valid for reading `json_len` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_reply_set_json(
    reply_sink: *mut c_void,
    json_ptr: *const u8,
    json_len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if reply_sink.is_null() {
            return;
        }
        // SAFETY: `reply_sink` points to a stack-owned `ReplySink` valid for the callback duration.
        let sink = unsafe { &mut *(reply_sink as *mut ReplySink) };
        // SAFETY: Caller passes a valid UTF-8 byte slice for the duration of this call.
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
/// `(text_ptr, text_len)` must be valid for reading `text_len` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_reply_set_text(
    reply_sink: *mut c_void,
    text_ptr: *const u8,
    text_len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if reply_sink.is_null() {
            return;
        }
        // SAFETY: `reply_sink` points to a valid `ReplySink` for the callback duration.
        let sink = unsafe { &mut *(reply_sink as *mut ReplySink) };
        // SAFETY: Caller passes a valid UTF-8 byte slice for the duration of this call.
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
/// slices must be valid for reading their declared lengths when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_reply_set_binary(
    reply_sink: *mut c_void,
    media_type_ptr: *const u8,
    media_type_len: usize,
    data_ptr: *const u8,
    data_len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if reply_sink.is_null() {
            return;
        }
        // SAFETY: `reply_sink` points to a valid `ReplySink` for the callback duration.
        let sink = unsafe { &mut *(reply_sink as *mut ReplySink) };
        // SAFETY: Caller passes valid media_type & data byte slices for this call.
        let media_type = unsafe { str_from_raw(media_type_ptr, media_type_len) }
            .unwrap_or("application/octet-stream")
            .to_string();
        // SAFETY: Caller passes a valid byte slice of `data_len` bytes.
        let data = unsafe { bytes_from_raw(data_ptr, data_len) }.to_vec();
        sink.response = Some(PtcToolResponse::ok_binary(media_type, data));
    }));
}

/// Sets an error reply inside a PTC or staged tool callback.
///
/// # Safety
/// `reply_sink` must be the live sink pointer passed into the callback, and
/// `(err_ptr, err_len)` must be valid for reading `err_len` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_reply_set_error(
    reply_sink: *mut c_void,
    err_ptr: *const u8,
    err_len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if reply_sink.is_null() {
            return;
        }
        // SAFETY: `reply_sink` points to a valid `ReplySink` for the callback duration.
        let sink = unsafe { &mut *(reply_sink as *mut ReplySink) };
        // SAFETY: Caller passes a valid UTF-8 byte slice for this call.
        let msg = unsafe { str_from_raw(err_ptr, err_len) }
            .unwrap_or("host tool error")
            .to_string();
        sink.response = Some(PtcToolResponse::err(msg));
    }));
}

// ==================== Runtime Lifecycle ====================

/// Creates a process-wide [`NanocellRuntimeHandle`].
///
/// # Safety
/// `(config_json_ptr, config_json_len)` must be valid for reading when non-null;
/// `out_error` must be null or point to a valid writable [`NanocellBuffer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_runtime_create(
    config_json_ptr: *const u8,
    config_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> *mut NanocellRuntimeHandle {
    clear_error(out_error);
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut NanocellRuntimeHandle, String> {
        let cfg = if config_json_ptr.is_null() || config_json_len == 0 {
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

    match res {
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => {
            set_error(out_error, e);
            std::ptr::null_mut()
        }
        Err(_) => {
            set_error(out_error, "panic inside nanocell_runtime_create");
            std::ptr::null_mut()
        }
    }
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

// ==================== Session Lifecycle & Registration ====================

/// Creates an isolated [`NanocellSessionHandle`] under `runtime`.
///
/// # Safety
/// `runtime` must be a live handle, `(config_json_ptr, config_json_len)` readable when
/// non-null, and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_create(
    runtime: *const NanocellRuntimeHandle,
    config_json_ptr: *const u8,
    config_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> *mut NanocellSessionHandle {
    clear_error(out_error);
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut NanocellSessionHandle, String> {
        if runtime.is_null() {
            return Err("runtime handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellRuntimeHandle`.
        let rt = unsafe { &*runtime };
        let cfg = if config_json_ptr.is_null() || config_json_len == 0 {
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
        })))
    }));

    match res {
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => {
            set_error(out_error, e);
            std::ptr::null_mut()
        }
        Err(_) => {
            set_error(out_error, "panic inside nanocell_session_create");
            std::ptr::null_mut()
        }
    }
}

/// Destroys a [`NanocellSessionHandle`].
///
/// # Safety
/// `session` must be null or a unique live handle with no concurrent executions.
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

/// Hot-updates the session's [`NetworkPolicy`].
///
/// # Safety
/// `session` must be a live handle, `(policy_json_ptr, policy_json_len)` readable when
/// non-null, and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_set_network_policy(
    session: *const NanocellSessionHandle,
    policy_json_ptr: *const u8,
    policy_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    clear_error(out_error);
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
    finish_status(res, out_error, "nanocell_session_set_network_policy")
}

/// Registers PTC tool specs (JSON array of `PtcToolSpec`) on `session`.
///
/// # Safety
/// `session` must be a live handle, `(specs_json_ptr, specs_json_len)` readable when
/// non-null, and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_register_ptc_tools(
    session: *const NanocellSessionHandle,
    specs_json_ptr: *const u8,
    specs_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    clear_error(out_error);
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
    finish_status(res, out_error, "nanocell_session_register_ptc_tools")
}

/// Registers or clears the PTC tool callback on `session`.
///
/// # Safety
/// `session` must be a live handle; `user_data` must be thread-safe and outlive all
/// executions on `session` until cleared or destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_set_ptc_handler(
    session: *const NanocellSessionHandle,
    callback: Option<NanocellPtcCallback>,
    user_data: *mut c_void,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let handler = callback.map(|cb| {
            let ud = SendPtr(user_data);
            let h: nanocell_core::PtcToolHandler = Arc::new(move |req: PtcToolRequest| {
                Box::pin(async move {
                    let meta_json = serde_json::json!({
                        "tool": req.tool,
                        "args": req.args,
                        "cwd": req.cwd,
                    })
                    .to_string();
                    let bin = req.binary_input.unwrap_or_default();
                    let out = tokio::task::spawn_blocking(move || {
                        let mut sink = ReplySink { response: None };
                        let sink_ptr = (&mut sink as *mut ReplySink).cast::<c_void>();
                        let meta_bytes = meta_json.as_bytes();
                        let (bin_ptr, bin_len) = if bin.is_empty() {
                            (std::ptr::null(), 0)
                        } else {
                            (bin.as_ptr(), bin.len())
                        };
                        cb(
                            ud.as_ptr(),
                            meta_bytes.as_ptr(),
                            meta_bytes.len(),
                            bin_ptr,
                            bin_len,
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
            h
        });
        sess.inner.set_ptc_handler(handler);
        Ok(())
    }));
    match res {
        Ok(Ok(())) => 0,
        _ => -1,
    }
}

/// Registers staged external tool specs (JSON array of `StagedToolSpec`) on `session`.
///
/// # Safety
/// `session` must be a live handle, `(specs_json_ptr, specs_json_len)` readable when
/// non-null, and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_register_staged_tools(
    session: *const NanocellSessionHandle,
    specs_json_ptr: *const u8,
    specs_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    clear_error(out_error);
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
    finish_status(res, out_error, "nanocell_session_register_staged_tools")
}

/// Registers or clears the staged external tool callback on `session`.
///
/// # Safety
/// `session` must be a live handle; `user_data` must be thread-safe and outlive all
/// executions on `session` until cleared or destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_set_staged_handler(
    session: *const NanocellSessionHandle,
    callback: Option<NanocellStagedCallback>,
    user_data: *mut c_void,
) -> i32 {
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let handler = callback.map(|cb| {
            let ud = SendPtr(user_data);
            let h: nanocell_core::StagedToolHandler = Arc::new(move |inv: StagedInvocation| {
                Box::pin(async move {
                    let inv_json = match serde_json::to_string(&inv) {
                        Ok(s) => s,
                        Err(e) => {
                            return PtcToolResponse::err(format!(
                                "failed to serialize StagedInvocation: {e}"
                            ));
                        }
                    };
                    let out = tokio::task::spawn_blocking(move || {
                        let mut sink = ReplySink { response: None };
                        let sink_ptr = (&mut sink as *mut ReplySink).cast::<c_void>();
                        let bytes = inv_json.as_bytes();
                        cb(ud.as_ptr(), bytes.as_ptr(), bytes.len(), sink_ptr);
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
            h
        });
        sess.inner.set_staged_handler(handler);
        Ok(())
    }));
    match res {
        Ok(Ok(())) => 0,
        _ => -1,
    }
}

/// Generates TypeScript (`"ts"`) or Python (`"py"`) stubs for registered PTC + staged tools.
///
/// # Safety
/// `session` must be a live handle, `(lang_ptr, lang_len)` readable when non-null,
/// and `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_generate_stubs(
    session: *const NanocellSessionHandle,
    lang_ptr: *const u8,
    lang_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    clear_error(out_error);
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
    finish_buffer(res, out_error, "nanocell_session_generate_stubs")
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
    clear_error(out_error);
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
        // SAFETY: Caller passes valid stdin byte slice (may be empty/null).
        let stdin_bytes = unsafe { bytes_from_raw(stdin_ptr, stdin_len) }.to_vec();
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
    finish_buffer(res, out_error, "nanocell_session_exec")
}

// ==================== VFS Operations ====================

/// Writes bytes to a VFS path in `session`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` and `(data_ptr, data_len)`
/// must be valid for reading when non-null; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_write(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    recursive: bool,
    out_error: *mut NanocellBuffer,
) -> i32 {
    clear_error(out_error);
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle and valid input slices.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        // SAFETY: Caller passes valid binary slice.
        let data = unsafe { bytes_from_raw(data_ptr, data_len) };
        sess.inner
            .vfs_write_file(path, data, recursive)
            .map_err(|e| e.to_string())
    }));
    finish_status(res, out_error, "nanocell_session_vfs_write")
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
    clear_error(out_error);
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
    finish_buffer(res, out_error, "nanocell_session_vfs_read")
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
    clear_error(out_error);
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<NanocellBuffer, String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let st = sess.inner.vfs_stat(path).map_err(|e| e.to_string())?;
        let ty = match st.file_type {
            FileType::File => "file",
            FileType::Dir => "dir",
            FileType::Symlink => "symlink",
        };
        let json = serde_json::json!({
            "ino": st.ino,
            "type": ty,
            "mode": st.mode,
            "size": st.size,
            "mtimeMs": st.mtime_ms,
        });
        Ok(NanocellBuffer::from_string(json.to_string()))
    }));
    finish_buffer(res, out_error, "nanocell_session_vfs_stat")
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
    clear_error(out_error);
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<NanocellBuffer, String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let entries = sess.inner.vfs_list_dir(path).map_err(|e| e.to_string())?;
        let arr: Vec<serde_json::Value> = entries
            .into_iter()
            .map(|e| {
                let ty = match e.file_type {
                    FileType::File => "file",
                    FileType::Dir => "dir",
                    FileType::Symlink => "symlink",
                };
                serde_json::json!({ "name": e.name, "type": ty, "ino": e.ino })
            })
            .collect();
        Ok(NanocellBuffer::from_string(
            serde_json::to_string(&arr).unwrap_or_else(|_| "[]".to_string()),
        ))
    }));
    finish_buffer(res, out_error, "nanocell_session_vfs_list_dir")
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
    recursive: bool,
    out_error: *mut NanocellBuffer,
) -> i32 {
    clear_error(out_error);
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        sess.inner
            .vfs_mkdir(path, recursive)
            .map_err(|e| e.to_string())
    }));
    finish_status(res, out_error, "nanocell_session_vfs_mkdir")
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
    recursive: bool,
    force: bool,
    out_error: *mut NanocellBuffer,
) -> i32 {
    clear_error(out_error);
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if session.is_null() {
            return Err("session handle is null".to_string());
        }
        // SAFETY: Caller provides live session handle.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        sess.inner
            .vfs_rm(path, recursive, force)
            .map_err(|e| e.to_string())
    }));
    finish_status(res, out_error, "nanocell_session_vfs_rm")
}

fn finish_status(
    res: std::thread::Result<Result<(), String>>,
    out_error: *mut NanocellBuffer,
    fn_name: &str,
) -> i32 {
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            set_error(out_error, e);
            -1
        }
        Err(_) => {
            set_error(out_error, format!("panic inside {fn_name}"));
            -2
        }
    }
}

fn finish_buffer(
    res: std::thread::Result<Result<NanocellBuffer, String>>,
    out_error: *mut NanocellBuffer,
    fn_name: &str,
) -> NanocellBuffer {
    match res {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => {
            set_error(out_error, e);
            NanocellBuffer::empty()
        }
        Err(_) => {
            set_error(out_error, format!("panic inside {fn_name}"));
            NanocellBuffer::empty()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn test_ptc_cb(
        _ud: *mut c_void,
        meta_ptr: *const u8,
        meta_len: usize,
        _bin_ptr: *const u8,
        _bin_len: usize,
        reply_sink: *mut c_void,
    ) {
        let meta = unsafe { str_from_raw(meta_ptr, meta_len) }.unwrap();
        let val: serde_json::Value = serde_json::from_str(meta).unwrap();
        if val["tool"] == "bin_echo" {
            let data = [0x89u8, 0x50, 0x4E, 0x47];
            let mime = b"image/png";
            unsafe {
                nanocell_reply_set_binary(
                    reply_sink,
                    mime.as_ptr(),
                    mime.len(),
                    data.as_ptr(),
                    data.len(),
                );
            }
        } else {
            let reply = br#"{"sum":42}"#;
            unsafe {
                nanocell_reply_set_json(reply_sink, reply.as_ptr(), reply.len());
            }
        }
    }

    #[test]
    fn c_abi_end_to_end_session_ptc_and_vfs() {
        assert_eq!(nanocell_ffi_abi_version(), 1);
        unsafe {
            let mut err = NanocellBuffer::empty();
            let rt = nanocell_runtime_create(std::ptr::null(), 0, &mut err);
            assert!(!rt.is_null());
            nanocell_buffer_free(err);
            let mut err = NanocellBuffer::empty();

            let sess = nanocell_session_create(rt, std::ptr::null(), 0, &mut err);
            assert!(!sess.is_null());

            let specs = br#"[{"name":"bin_echo","description":"echo png","returnsBinary":true}]"#;
            assert_eq!(
                nanocell_session_register_ptc_tools(sess, specs.as_ptr(), specs.len(), &mut err),
                0
            );
            assert_eq!(
                nanocell_session_set_ptc_handler(sess, Some(test_ptc_cb), std::ptr::null_mut()),
                0
            );

            let req = serde_json::json!({
                "code": "const r = await ptc.bin_echo({}); fs.writeFile('/work/out.png', r.binary); return r.binary.length;",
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
            let out_str = str_from_raw(out_buf.ptr, out_buf.len).unwrap().to_string();
            nanocell_buffer_free(out_buf);
            let parsed: serde_json::Value = serde_json::from_str(&out_str).unwrap();
            assert_eq!(parsed["exitCode"], 0);
            assert_eq!(parsed["valueJson"], "4");

            let path = b"/work/out.png";
            let read_buf = nanocell_session_vfs_read(sess, path.as_ptr(), path.len(), &mut err);
            assert!(err.ptr.is_null());
            let bytes = bytes_from_raw(read_buf.ptr, read_buf.len).to_vec();
            nanocell_buffer_free(read_buf);
            assert_eq!(bytes, vec![0x89, 0x50, 0x4E, 0x47]);

            nanocell_session_destroy(sess);
            nanocell_runtime_destroy(rt);
        }
    }
}
