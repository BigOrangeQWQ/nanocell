//! Session VFS file and directory C-ABI bindings.

use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::buffer::{
    NanocellBuffer, bytes_from_raw, clear_error, finish_buffer, finish_status, str_from_raw,
};
use crate::session::NanocellSessionHandle;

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
