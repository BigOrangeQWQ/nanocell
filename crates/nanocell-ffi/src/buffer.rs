//! FFI byte buffer ownership, three-channel execution output, raw slice validation,
//! structured error serialization, and panic-safe return helpers.

use std::mem::ManuallyDrop;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;

use nanocell_core::{CoreError, CoreErrorKind, CoreResult, StructuredError};

use crate::{
    NANOCELL_ERR, NANOCELL_ERR_INVALID_ARG, NANOCELL_ERR_NOT_SUPPORTED, NANOCELL_ERR_PANIC,
    NANOCELL_ERR_POLICY, NANOCELL_ERR_VFS, NANOCELL_OK,
};

/// Owned byte buffer allocated by Rust and returned across FFI.
/// Empty buffers always have `ptr == null, len == 0, cap == 0`.
/// Callers MUST free non-null buffers once with [`nanocell_buffer_free`].
#[repr(C)]
pub struct NanocellBuffer {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl NanocellBuffer {
    pub(crate) fn empty() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    pub(crate) fn from_vec(v: Vec<u8>) -> Self {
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

    pub(crate) fn from_string(s: String) -> Self {
        Self::from_vec(s.into_bytes())
    }
}

/// Binary-safe three-channel output populated by [`crate::nanocell_session_exec`].
/// Callers MUST release all buffers once via [`nanocell_exec_output_free`].
#[repr(C)]
pub struct NanocellExecOutput {
    pub meta_json: NanocellBuffer,
    pub stdout_bytes: NanocellBuffer,
    pub stderr_bytes: NanocellBuffer,
}

impl NanocellExecOutput {
    pub(crate) fn empty() -> Self {
        Self {
            meta_json: NanocellBuffer::empty(),
            stdout_bytes: NanocellBuffer::empty(),
            stderr_bytes: NanocellBuffer::empty(),
        }
    }
}

pub(crate) fn status_for_core_error(err: &CoreError) -> i32 {
    match err.kind() {
        CoreErrorKind::InvalidArg => NANOCELL_ERR_INVALID_ARG,
        CoreErrorKind::Vfs => NANOCELL_ERR_VFS,
        CoreErrorKind::Policy => NANOCELL_ERR_POLICY,
        CoreErrorKind::NotSupported => NANOCELL_ERR_NOT_SUPPORTED,
        CoreErrorKind::Runtime => NANOCELL_ERR,
        CoreErrorKind::Panic => NANOCELL_ERR_PANIC,
    }
}

pub(crate) fn structured_error_json(err: &CoreError) -> String {
    let payload = err.to_structured();
    serde_json::to_string(&payload).unwrap_or_else(|_| {
        r#"{"code":"RUNTIME_ERR","kind":"runtime","message":"error serialization failed"}"#
            .to_string()
    })
}

fn panic_error_json(fn_name: &str) -> String {
    let payload = StructuredError {
        code: "PANIC".to_string(),
        kind: CoreErrorKind::Panic,
        message: format!("panic inside {fn_name}"),
        syscall: None,
        path: None,
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| {
        r#"{"code":"PANIC","kind":"panic","message":"panic inside nanocell-ffi"}"#.to_string()
    })
}

/// Writes `msg` into `out_error` if non-null.
///
/// # Safety
/// `out_error` must be null or point to a valid writable [`NanocellBuffer`].
pub(crate) unsafe fn set_error(out_error: *mut NanocellBuffer, msg: impl Into<String>) {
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
pub(crate) unsafe fn clear_error(out_error: *mut NanocellBuffer) {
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
pub(crate) unsafe fn bytes_from_raw<'a>(ptr: *const u8, len: usize) -> CoreResult<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(CoreError::invalid_arg(
            "null pointer supplied with non-zero length across FFI",
        ));
    }
    if len > isize::MAX as usize {
        return Err(CoreError::invalid_arg(
            "buffer length exceeds isize::MAX across FFI",
        ));
    }
    // SAFETY: Non-null, `len <= isize::MAX`, and caller guarantees valid readable memory for `'a`.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

/// Validates and converts a `(ptr, len)` pair into a UTF-8 `&str`.
///
/// # Safety
/// Same memory validity preconditions as [`bytes_from_raw`].
pub(crate) unsafe fn str_from_raw<'a>(ptr: *const u8, len: usize) -> CoreResult<&'a str> {
    // SAFETY: Forwarded from caller's raw slice invariants.
    let bytes = unsafe { bytes_from_raw(ptr, len) }?;
    std::str::from_utf8(bytes)
        .map_err(|e| CoreError::invalid_arg(format!("invalid UTF-8 string across FFI: {e}")))
}

/// Validates that `flags` contains only bit flags allowed by the target operation.
pub(crate) fn validate_flags(flags: u32, allowed: u32, fn_name: &str) -> CoreResult<()> {
    let unknown = flags & !allowed;
    if unknown != 0 {
        return Err(CoreError::invalid_arg(format!(
            "unsupported flag bits 0x{unknown:x} passed to {fn_name}"
        )));
    }
    Ok(())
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

/// Frees all three owned buffers inside a [`NanocellExecOutput`] returned by
/// [`crate::nanocell_session_exec`].
///
/// # Safety
/// Each buffer in `out` must be empty or unfreed memory returned by `nanocell-ffi`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_exec_output_free(out: NanocellExecOutput) {
    // SAFETY: Preconditions forwarded to `nanocell_buffer_free` for each component buffer.
    unsafe {
        nanocell_buffer_free(out.meta_json);
        nanocell_buffer_free(out.stdout_bytes);
        nanocell_buffer_free(out.stderr_bytes);
    }
}

pub(crate) unsafe fn finish_ptr<T>(
    res: std::thread::Result<CoreResult<*mut T>>,
    out_error: *mut NanocellBuffer,
    fn_name: &str,
) -> *mut T {
    match res {
        Ok(Ok(ptr)) => ptr,
        Ok(Err(e)) => {
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, structured_error_json(&e)) };
            std::ptr::null_mut()
        }
        Err(_) => {
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, panic_error_json(fn_name)) };
            std::ptr::null_mut()
        }
    }
}

pub(crate) unsafe fn finish_status(
    res: std::thread::Result<CoreResult<()>>,
    out_error: *mut NanocellBuffer,
    fn_name: &str,
) -> i32 {
    match res {
        Ok(Ok(())) => NANOCELL_OK,
        Ok(Err(e)) => {
            let status = status_for_core_error(&e);
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, structured_error_json(&e)) };
            status
        }
        Err(_) => {
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, panic_error_json(fn_name)) };
            NANOCELL_ERR_PANIC
        }
    }
}

pub(crate) unsafe fn finish_buffer(
    res: std::thread::Result<CoreResult<NanocellBuffer>>,
    out_error: *mut NanocellBuffer,
    fn_name: &str,
) -> NanocellBuffer {
    match res {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => {
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, structured_error_json(&e)) };
            NanocellBuffer::empty()
        }
        Err(_) => {
            // SAFETY: Caller guarantees `out_error` is null or writable.
            unsafe { set_error(out_error, panic_error_json(fn_name)) };
            NanocellBuffer::empty()
        }
    }
}
