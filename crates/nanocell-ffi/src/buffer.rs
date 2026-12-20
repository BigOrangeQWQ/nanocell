//! FFI byte buffer ownership, raw slice validation, and panic-safe return helpers.

use std::mem::ManuallyDrop;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;

use crate::{NANOCELL_ERR, NANOCELL_ERR_PANIC, NANOCELL_OK};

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
pub(crate) unsafe fn bytes_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], String> {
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
pub(crate) unsafe fn str_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a str, String> {
    // SAFETY: Forwarded from caller's raw slice invariants.
    let bytes = unsafe { bytes_from_raw(ptr, len) }?;
    std::str::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 string across FFI: {e}"))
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

pub(crate) unsafe fn finish_ptr<T>(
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

pub(crate) unsafe fn finish_status(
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

pub(crate) unsafe fn finish_buffer(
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
