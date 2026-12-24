//! Full path-based POSIX VFS C-ABI bindings (18 exports) with uniform `uint32_t flags`
//! supporting both default Policy-Enforced Access and `NANOCELL_VFS_FLAG_PRIVILEGED` bypass.

use nanocell_core::{CoreError, CoreResult, SeedFilesRequest};

use crate::buffer::{
    NanocellBuffer, bytes_from_raw, ffi_session_buffer, ffi_session_json, ffi_session_status,
    parse_json_raw, str_from_raw, validate_flags,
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

/// Validates VFS bitflags, parses the UTF-8 path slice, and extracts the `PRIVILEGED` bit.
unsafe fn vfs_prep<'a>(
    path_ptr: *const u8,
    path_len: usize,
    flags: u32,
    allowed: u32,
    fn_name: &str,
) -> CoreResult<(&'a str, bool)> {
    validate_flags(flags, allowed, fn_name)?;
    let path = unsafe { str_from_raw(path_ptr, path_len) }?;
    Ok((path, has_flag(flags, NANOCELL_VFS_FLAG_PRIVILEGED)))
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
    const FN: &str = "nanocell_session_vfs_read";
    unsafe {
        ffi_session_buffer(session, out_error, FN, |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            Ok(NanocellBuffer::from_vec(sess.inner.vfs_read_file_ex(path, priv_)?))
        })
    }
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
    const FN: &str = "nanocell_session_vfs_read_range";
    unsafe {
        ffi_session_buffer(session, out_error, FN, |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            let bytes = sess.inner.vfs_read_range_ex(path, offset, max_len, priv_)?;
            Ok(NanocellBuffer::from_vec(bytes))
        })
    }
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
    const FN: &str = "nanocell_session_vfs_write";
    const ALLOWED: u32 =
        NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_RECURSIVE | NANOCELL_VFS_FLAG_APPEND;
    unsafe {
        ffi_session_status(session, out_error, FN, |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, ALLOWED, FN)?;
            let data = bytes_from_raw(data_ptr, data_len)?;
            sess.inner.vfs_write_file_ex(
                path,
                data,
                (mode != 0).then_some(mode),
                has_flag(flags, NANOCELL_VFS_FLAG_RECURSIVE),
                has_flag(flags, NANOCELL_VFS_FLAG_APPEND),
                priv_,
            )
        })
    }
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
    const FN: &str = "nanocell_session_vfs_write_range";
    unsafe {
        ffi_session_status(session, out_error, FN, |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            let data = bytes_from_raw(data_ptr, data_len)?;
            let written = sess.inner.vfs_write_range_ex(path, offset, data, priv_)?;
            if !out_written.is_null() {
                *out_written = written;
            }
            Ok(())
        })
    }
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
    const FN: &str = "nanocell_session_vfs_truncate";
    unsafe {
        ffi_session_status(session, out_error, FN, |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            sess.inner.vfs_truncate_ex(path, length, priv_)
        })
    }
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
    const FN: &str = "nanocell_session_vfs_stat";
    const ALLOWED: u32 = NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_NOFOLLOW;
    unsafe {
        ffi_session_json(session, out_error, FN, "VfsStat", |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, ALLOWED, FN)?;
            sess.inner
                .vfs_stat_ex(path, !has_flag(flags, NANOCELL_VFS_FLAG_NOFOLLOW), priv_)
        })
    }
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
    const FN: &str = "nanocell_session_vfs_exists";
    unsafe {
        ffi_session_status(session, out_error, FN, |sess| {
            if out_exists.is_null() {
                return Err(CoreError::invalid_arg("out_exists pointer is null"));
            }
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            *out_exists = u8::from(sess.inner.vfs_exists_ex(path, priv_)?);
            Ok(())
        })
    }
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
    const FN: &str = "nanocell_session_vfs_list_dir";
    unsafe {
        ffi_session_json(session, out_error, FN, "VfsDirent[]", |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            sess.inner.vfs_list_dir_ex(path, priv_)
        })
    }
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
    const FN: &str = "nanocell_session_vfs_mkdir";
    const ALLOWED: u32 = NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_RECURSIVE;
    unsafe {
        ffi_session_status(session, out_error, FN, |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, ALLOWED, FN)?;
            sess.inner.vfs_mkdir_ex(
                path,
                (mode != 0).then_some(mode),
                has_flag(flags, NANOCELL_VFS_FLAG_RECURSIVE),
                priv_,
            )
        })
    }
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
    const FN: &str = "nanocell_session_vfs_remove";
    const ALLOWED: u32 = NANOCELL_VFS_FLAG_PRIVILEGED
        | NANOCELL_VFS_FLAG_RECURSIVE
        | NANOCELL_VFS_FLAG_FORCE
        | NANOCELL_VFS_FLAG_DIR_ONLY
        | NANOCELL_VFS_FLAG_FILE_ONLY;
    unsafe {
        ffi_session_status(session, out_error, FN, |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, ALLOWED, FN)?;
            sess.inner.vfs_remove_ex(
                path,
                has_flag(flags, NANOCELL_VFS_FLAG_RECURSIVE),
                has_flag(flags, NANOCELL_VFS_FLAG_FORCE),
                has_flag(flags, NANOCELL_VFS_FLAG_DIR_ONLY),
                has_flag(flags, NANOCELL_VFS_FLAG_FILE_ONLY),
                priv_,
            )
        })
    }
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
    const FN: &str = "nanocell_session_vfs_rename";
    unsafe {
        ffi_session_status(session, out_error, FN, |sess| {
            let (old_path, priv_) =
                vfs_prep(old_path_ptr, old_path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            let new_path = str_from_raw(new_path_ptr, new_path_len)?;
            sess.inner.vfs_rename_ex(old_path, new_path, priv_)
        })
    }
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
    const FN: &str = "nanocell_session_vfs_copy";
    unsafe {
        ffi_session_status(session, out_error, FN, |sess| {
            let (src_path, priv_) =
                vfs_prep(src_path_ptr, src_path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            let dst_path = str_from_raw(dst_path_ptr, dst_path_len)?;
            sess.inner.vfs_copy_ex(src_path, dst_path, priv_)
        })
    }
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
    const FN: &str = "nanocell_session_vfs_chmod";
    unsafe {
        ffi_session_status(session, out_error, FN, |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            sess.inner.vfs_chmod_ex(path, mode, priv_)
        })
    }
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
    const FN: &str = "nanocell_session_vfs_utimes";
    unsafe {
        ffi_session_status(session, out_error, FN, |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            sess.inner.vfs_utimes_ex(path, atime_ms, mtime_ms, priv_)
        })
    }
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
    const FN: &str = "nanocell_session_vfs_link";
    const ALLOWED: u32 = NANOCELL_VFS_FLAG_PRIVILEGED | NANOCELL_VFS_FLAG_SYMLINK;
    unsafe {
        ffi_session_status(session, out_error, FN, |sess| {
            let (target, priv_) = vfs_prep(target_ptr, target_len, flags, ALLOWED, FN)?;
            let link_path = str_from_raw(link_path_ptr, link_path_len)?;
            sess.inner
                .vfs_link_ex(target, link_path, has_flag(flags, NANOCELL_VFS_FLAG_SYMLINK), priv_)
        })
    }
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
    const FN: &str = "nanocell_session_vfs_readlink";
    unsafe {
        ffi_session_buffer(session, out_error, FN, |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            Ok(NanocellBuffer::from_string(sess.inner.vfs_readlink_ex(path, priv_)?))
        })
    }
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
    const FN: &str = "nanocell_session_vfs_realpath";
    unsafe {
        ffi_session_buffer(session, out_error, FN, |sess| {
            let (path, priv_) = vfs_prep(path_ptr, path_len, flags, NANOCELL_VFS_FLAG_PRIVILEGED, FN)?;
            Ok(NanocellBuffer::from_string(sess.inner.vfs_realpath_ex(path, priv_)?))
        })
    }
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
    unsafe {
        ffi_session_status(session, out_error, "nanocell_session_vfs_seed", |sess| {
            let req: SeedFilesRequest =
                parse_json_raw(seed_json_ptr, seed_json_len, "SeedFilesRequest")?;
            sess.inner.vfs_seed(req)
        })
    }
}
