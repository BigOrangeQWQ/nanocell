//! Full path-based POSIX VFS C-ABI bindings (18 exports) with uniform `uint32_t flags`
//! supporting both default Policy-Enforced Access and `NANOCELL_VFS_FLAG_PRIVILEGED` bypass.

use std::panic::{AssertUnwindSafe, catch_unwind};

use nanocell_core::{CoreError, CoreResult, SeedFilesRequest};

use crate::buffer::{
    NanocellBuffer, bytes_from_raw, clear_error, finish_buffer, finish_status, str_from_raw,
    validate_flags,
};
use crate::session::NanocellSessionHandle;
use crate::{
    NANOCELL_VFS_FLAG_APPEND, NANOCELL_VFS_FLAG_DIR_ONLY, NANOCELL_VFS_FLAG_FILE_ONLY,
    NANOCELL_VFS_FLAG_FORCE, NANOCELL_VFS_FLAG_NOFOLLOW, NANOCELL_VFS_FLAG_PRIVILEGED,
    NANOCELL_VFS_FLAG_RECURSIVE, NANOCELL_VFS_FLAG_SYMLINK,
};

#[inline]
fn has_flag(flags: u32, bit: u32) -> bool {
    (flags & bit) != 0
}

// ==================== Binary I/O (5) ====================

/// Reads raw bytes from a VFS path in `session`.
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_read(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(flags, NANOCELL_VFS_FLAG_PRIVILEGED, "nanocell_session_vfs_read")?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let bytes = sess
            .inner
            .vfs_read_file_ex(path, has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED))?;
        Ok(NanocellBuffer::from_vec(bytes))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_vfs_read") }
}

/// Reads up to `max_len` bytes starting at `offset` from a VFS path in `session`.
/// Returns an empty buffer when `offset >= file_size` or `max_len == 0`.
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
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
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED,
            "nanocell_session_vfs_read_range",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let bytes = sess.inner.vfs_read_range_ex(
            path,
            offset,
            max_len,
            has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED),
        )?;
        Ok(NanocellBuffer::from_vec(bytes))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_vfs_read_range") }
}

/// Writes or appends raw bytes to a VFS path in `session` (`mode == 0` uses default `0o644`).
/// Allowed flags: `PRIVILEGED | RECURSIVE | APPEND`.
///
/// # Safety
/// `session` must be a live handle; input slices must be readable when lengths are non-zero;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_write(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    mode: u32,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_RECURSIVE | NANOCELL_VFS_FLAG_APPEND,
            "nanocell_session_vfs_write",
        )?;
        // SAFETY: Caller provides a live session handle and readable slices.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let data = unsafe { bytes_from_raw(data_ptr, data_len) }?;
        sess.inner.vfs_write_file_ex(
            path,
            data,
            (mode != 0).then_some(mode),
            has_flag(flags, NANOCELL_VFS_FLAG_RECURSIVE),
            has_flag(flags, NANOCELL_VFS_FLAG_APPEND),
            has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED),
        )
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_write") }
}

/// Writes raw bytes at a specific byte `offset` in an existing VFS file (`pwrite` semantics).
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
///
/// # Safety
/// `session` must be a live handle; input slices must be readable; `out_written` and `out_error`
/// must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_write_range(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    offset: u64,
    data_ptr: *const u8,
    data_len: usize,
    flags: u32,
    out_written: *mut usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED,
            "nanocell_session_vfs_write_range",
        )?;
        // SAFETY: Caller provides a live session handle and readable slices.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let data = unsafe { bytes_from_raw(data_ptr, data_len) }?;
        let written = sess.inner.vfs_write_range_ex(
            path,
            offset,
            data,
            has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED),
        )?;
        if !out_written.is_null() {
            // SAFETY: Checked non-null and caller guarantees writable `usize`.
            unsafe {
                *out_written = written;
            }
        }
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_write_range") }
}

/// Truncates or zero-extends a VFS file to `length` bytes.
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_truncate(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    length: u64,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED,
            "nanocell_session_vfs_truncate",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        sess.inner
            .vfs_truncate_ex(path, length, has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_truncate") }
}

// ==================== Metadata, Links & Bulk Seed (13) ====================

/// Returns `VfsStat` JSON for a VFS path (`NANOCELL_VFS_FLAG_NOFOLLOW` gives `lstat` semantics).
/// Allowed flags: `PRIVILEGED | NOFOLLOW`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_stat(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_NOFOLLOW,
            "nanocell_session_vfs_stat",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let st = sess.inner.vfs_stat_ex(
            path,
            !has_flag(flags, NANOCELL_VFS_FLAG_NOFOLLOW),
            has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED),
        )?;
        let json = serde_json::to_string(&st)
            .map_err(|e| CoreError::runtime(format!("failed to serialize VfsStat: {e}")))?;
        Ok(NanocellBuffer::from_string(json))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_vfs_stat") }
}

/// Checks whether a VFS path exists, writing `1` or `0` into `out_exists`.
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_exists` must be
/// non-null and writable; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_exists(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    flags: u32,
    out_exists: *mut u8,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        if out_exists.is_null() {
            return Err(CoreError::invalid_arg("out_exists pointer is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED,
            "nanocell_session_vfs_exists",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let exists = sess
            .inner
            .vfs_exists_ex(path, has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED))?;
        // SAFETY: Checked non-null and caller guarantees writable `u8`.
        unsafe {
            *out_exists = u8::from(exists);
        }
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_exists") }
}

/// Lists directory entries as a JSON array of `VfsDirent` objects.
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_list_dir(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED,
            "nanocell_session_vfs_list_dir",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let entries = sess
            .inner
            .vfs_list_dir_ex(path, has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED))?;
        let json = serde_json::to_string(&entries)
            .map_err(|e| CoreError::runtime(format!("failed to serialize VfsDirent[]: {e}")))?;
        Ok(NanocellBuffer::from_string(json))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_vfs_list_dir") }
}

/// Creates a directory at a VFS path (`mode == 0` uses default `0o755`).
/// Allowed flags: `PRIVILEGED | RECURSIVE`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_mkdir(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    mode: u32,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_RECURSIVE,
            "nanocell_session_vfs_mkdir",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        sess.inner.vfs_mkdir_ex(
            path,
            (mode != 0).then_some(mode),
            has_flag(flags, NANOCELL_VFS_FLAG_RECURSIVE),
            has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED),
        )
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_mkdir") }
}

/// Removes a file, symlink, or directory (`rm`, `rmdir`, or `unlink` semantics via flags).
/// Allowed flags: `PRIVILEGED | RECURSIVE | FORCE | DIR_ONLY | FILE_ONLY`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_remove(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED
                | NANOCELL_VFS_FLAG_RECURSIVE
                | NANOCELL_VFS_FLAG_FORCE
                | NANOCELL_VFS_FLAG_DIR_ONLY
                | NANOCELL_VFS_FLAG_FILE_ONLY,
            "nanocell_session_vfs_remove",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        sess.inner.vfs_remove_ex(
            path,
            has_flag(flags, NANOCELL_VFS_FLAG_RECURSIVE),
            has_flag(flags, NANOCELL_VFS_FLAG_FORCE),
            has_flag(flags, NANOCELL_VFS_FLAG_DIR_ONLY),
            has_flag(flags, NANOCELL_VFS_FLAG_FILE_ONLY),
            has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED),
        )
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_remove") }
}

/// Renames or moves a VFS path from `old_path` to `new_path`.
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
///
/// # Safety
/// `session` must be a live handle; path slices readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_rename(
    session: *const NanocellSessionHandle,
    old_path_ptr: *const u8,
    old_path_len: usize,
    new_path_ptr: *const u8,
    new_path_len: usize,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED,
            "nanocell_session_vfs_rename",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slices.
        let sess = unsafe { &*session };
        let old_path = unsafe { str_from_raw(old_path_ptr, old_path_len) }?;
        let new_path = unsafe { str_from_raw(new_path_ptr, new_path_len) }?;
        sess.inner.vfs_rename_ex(
            old_path,
            new_path,
            has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED),
        )
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_rename") }
}

/// Copies a regular file from `src_path` to `dst_path`.
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
///
/// # Safety
/// `session` must be a live handle; path slices readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_copy(
    session: *const NanocellSessionHandle,
    src_path_ptr: *const u8,
    src_path_len: usize,
    dst_path_ptr: *const u8,
    dst_path_len: usize,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED,
            "nanocell_session_vfs_copy",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slices.
        let sess = unsafe { &*session };
        let src_path = unsafe { str_from_raw(src_path_ptr, src_path_len) }?;
        let dst_path = unsafe { str_from_raw(dst_path_ptr, dst_path_len) }?;
        sess.inner.vfs_copy_ex(
            src_path,
            dst_path,
            has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED),
        )
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_copy") }
}

/// Changes POSIX permission bits (`mode`) on a VFS path.
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_chmod(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    mode: u32,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED,
            "nanocell_session_vfs_chmod",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        sess.inner
            .vfs_chmod_ex(path, mode, has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_chmod") }
}

/// Updates access and modification timestamps (milliseconds since Unix epoch) on a VFS path.
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_utimes(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    atime_ms: i64,
    mtime_ms: i64,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED,
            "nanocell_session_vfs_utimes",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        sess.inner.vfs_utimes_ex(
            path,
            atime_ms,
            mtime_ms,
            has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED),
        )
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_utimes") }
}

/// Creates a hard link (default) or symbolic link (`NANOCELL_VFS_FLAG_SYMLINK`).
/// Allowed flags: `PRIVILEGED | SYMLINK`.
///
/// # Safety
/// `session` must be a live handle; target & link path slices readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_link(
    session: *const NanocellSessionHandle,
    target_ptr: *const u8,
    target_len: usize,
    link_path_ptr: *const u8,
    link_path_len: usize,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_SYMLINK,
            "nanocell_session_vfs_link",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slices.
        let sess = unsafe { &*session };
        let target = unsafe { str_from_raw(target_ptr, target_len) }?;
        let link_path = unsafe { str_from_raw(link_path_ptr, link_path_len) }?;
        sess.inner.vfs_link_ex(
            target,
            link_path,
            has_flag(flags, NANOCELL_VFS_FLAG_SYMLINK),
            has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED),
        )
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_link") }
}

/// Reads the target path of a symbolic link as raw UTF-8 bytes.
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_readlink(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED,
            "nanocell_session_vfs_readlink",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let target = sess
            .inner
            .vfs_readlink_ex(path, has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED))?;
        Ok(NanocellBuffer::from_string(target))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_vfs_readlink") }
}

/// Resolves symlinks and relative segments to a canonical absolute VFS path as raw UTF-8 bytes.
/// Allowed flags: `NANOCELL_VFS_FLAG_PRIVILEGED`.
///
/// # Safety
/// `session` must be a live handle; `(path_ptr, path_len)` readable; `out_error` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_realpath(
    session: *const NanocellSessionHandle,
    path_ptr: *const u8,
    path_len: usize,
    flags: u32,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        validate_flags(
            flags,
            NANOCELL_VFS_FLAG_PRIVILEGED,
            "nanocell_session_vfs_realpath",
        )?;
        // SAFETY: Caller provides a live session handle and readable path slice.
        let sess = unsafe { &*session };
        let path = unsafe { str_from_raw(path_ptr, path_len) }?;
        let resolved = sess
            .inner
            .vfs_realpath_ex(path, has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED))?;
        Ok(NanocellBuffer::from_string(resolved))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_vfs_realpath") }
}

/// Bulk-writes seed files (UTF-8 or base64 with optional POSIX mode) into `session`.
///
/// # Safety
/// `session` must be a live handle; `(seed_json_ptr, seed_json_len)` valid UTF-8 JSON;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_seed(
    session: *const NanocellSessionHandle,
    seed_json_ptr: *const u8,
    seed_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<()> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live session handle and valid UTF-8 JSON slice.
        let sess = unsafe { &*session };
        let raw = unsafe { str_from_raw(seed_json_ptr, seed_json_len) }?;
        let req = serde_json::from_str::<SeedFilesRequest>(raw)
            .map_err(|e| CoreError::invalid_arg(format!("invalid SeedFilesRequest JSON: {e}")))?;
        sess.inner.vfs_seed(req)
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_vfs_seed") }
}
