//! Composite snapshot, explicit VFS transaction, monotonic revision, and CAS GC C-ABI bindings.

use nanocell_core::CoreError;

use crate::buffer::{NanocellBuffer, ffi_session_json, ffi_session_status, str_from_raw};
use crate::session::NanocellSessionHandle;
use crate::{NANOCELL_TX_BEGIN, NANOCELL_TX_COMMIT, NANOCELL_TX_ROLLBACK};

/// Creates a composite snapshot across the session's root VFS and tracked writable mounts
/// (excluding virtual mounts and alias mounts), returning `SnapshotInfo` JSON.
///
/// # Safety
/// `session` must be a live handle; `(label_ptr, label_len)` readable when `label_len > 0`;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_snapshot_create(
    session: *const NanocellSessionHandle,
    label_ptr: *const u8,
    label_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `session` is live, label slice is readable when non-empty, and `out_error` is null or writable.
    unsafe {
        ffi_session_json(
            session,
            out_error,
            "nanocell_session_snapshot_create",
            "SnapshotInfo",
            |sess| {
                let label = if label_len == 0 {
                    None
                } else {
                    Some(str_from_raw(label_ptr, label_len)?)
                };
                sess.inner.snapshot_create(label)
            },
        )
    }
}

/// Lists all snapshots in `session` as a JSON array of `SnapshotInfo`.
///
/// # Safety
/// `session` must be a live handle; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_snapshot_list(
    session: *const NanocellSessionHandle,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `session` is live and `out_error` is null or writable.
    unsafe {
        ffi_session_json(
            session,
            out_error,
            "nanocell_session_snapshot_list",
            "SnapshotInfo[]",
            |sess| sess.inner.snapshot_list(),
        )
    }
}

/// Atomically rolls back all tracked mounts in `session` to `snapshot_id`.
///
/// # Safety
/// `session` must be a live handle; `(snapshot_id_ptr, snapshot_id_len)` must be valid UTF-8;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_snapshot_rollback(
    session: *const NanocellSessionHandle,
    snapshot_id_ptr: *const u8,
    snapshot_id_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `session` is live, ID slice is readable, and `out_error` is null or writable.
    unsafe {
        ffi_session_status(
            session,
            out_error,
            "nanocell_session_snapshot_rollback",
            |sess| {
                let id = str_from_raw(snapshot_id_ptr, snapshot_id_len)?;
                sess.inner.snapshot_rollback(id)
            },
        )
    }
}

/// Diffs `from_id` against `to_id` (or against live state when `to_id_len == 0`), returning
/// `DiffEntry[]` JSON.
///
/// # Safety
/// `session` must be a live handle; non-empty ID slices must be valid UTF-8;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_snapshot_diff(
    session: *const NanocellSessionHandle,
    from_id_ptr: *const u8,
    from_id_len: usize,
    to_id_ptr: *const u8,
    to_id_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `session` is live, ID slices are readable, and `out_error` is null or writable.
    unsafe {
        ffi_session_json(
            session,
            out_error,
            "nanocell_session_snapshot_diff",
            "DiffEntry[]",
            |sess| {
                let from_id = str_from_raw(from_id_ptr, from_id_len)?;
                let to_id = if to_id_len == 0 {
                    None
                } else {
                    Some(str_from_raw(to_id_ptr, to_id_len)?)
                };
                sess.inner.snapshot_diff(from_id, to_id)
            },
        )
    }
}

/// Deletes snapshot metadata for `snapshot_id`.
///
/// # Safety
/// `session` must be a live handle; `(snapshot_id_ptr, snapshot_id_len)` must be valid UTF-8;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_snapshot_delete(
    session: *const NanocellSessionHandle,
    snapshot_id_ptr: *const u8,
    snapshot_id_len: usize,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `session` is live, ID slice is readable, and `out_error` is null or writable.
    unsafe {
        ffi_session_status(
            session,
            out_error,
            "nanocell_session_snapshot_delete",
            |sess| {
                let id = str_from_raw(snapshot_id_ptr, snapshot_id_len)?;
                sess.inner.snapshot_delete(id)
            },
        )
    }
}

/// Controls explicit VFS transactions (`NANOCELL_TX_BEGIN`, `NANOCELL_TX_COMMIT`, or
/// `NANOCELL_TX_ROLLBACK`).
///
/// # Safety
/// `session` must be a live handle; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_tx(
    session: *const NanocellSessionHandle,
    op: u32,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `session` is live and `out_error` is null or writable.
    unsafe {
        ffi_session_status(session, out_error, "nanocell_session_vfs_tx", |sess| {
            match op {
                NANOCELL_TX_BEGIN => sess.inner.vfs_begin_tx(),
                NANOCELL_TX_COMMIT => sess.inner.vfs_commit_tx(),
                NANOCELL_TX_ROLLBACK => sess.inner.vfs_rollback_tx(),
                _ => Err(CoreError::invalid_arg(format!(
                    "invalid VFS transaction op {op} (expected BEGIN=1, COMMIT=2, or ROLLBACK=3)"
                ))),
            }
        })
    }
}

/// Writes the current monotonic VFS revision number into `out_rev`.
///
/// # Safety
/// `session` must be a live handle; `out_rev` must be a valid writable `int64_t*`;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_rev(
    session: *const NanocellSessionHandle,
    out_rev: *mut i64,
    out_error: *mut NanocellBuffer,
) -> i32 {
    // SAFETY: Caller guarantees `session` is live, `out_rev` is writable, and `out_error` is null or writable.
    unsafe {
        ffi_session_status(session, out_error, "nanocell_session_vfs_rev", |sess| {
            if out_rev.is_null() {
                return Err(CoreError::invalid_arg("out_rev pointer is null"));
            }
            let rev = sess.inner.vfs_rev()?;
            *out_rev = rev;
            Ok(())
        })
    }
}

/// Returns a JSON array of `VfsChange` entries recorded after `since_rev`.
///
/// # Safety
/// `session` must be a live handle; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_changes_since(
    session: *const NanocellSessionHandle,
    since_rev: i64,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `session` is live and `out_error` is null or writable.
    unsafe {
        ffi_session_json(
            session,
            out_error,
            "nanocell_session_vfs_changes_since",
            "VfsChange[]",
            |sess| sess.inner.vfs_changes_since(since_rev),
        )
    }
}

/// Runs content-addressed blob garbage collection across tracked VFS mounts, returning
/// `GcResult` JSON.
///
/// # Safety
/// `session` must be a live handle; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_vfs_gc(
    session: *const NanocellSessionHandle,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `session` is live and `out_error` is null or writable.
    unsafe {
        ffi_session_json(
            session,
            out_error,
            "nanocell_session_vfs_gc",
            "GcResult",
            |sess| sess.inner.vfs_gc(),
        )
    }
}
