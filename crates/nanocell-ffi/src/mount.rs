//! Session mount management and Copy-on-Write overlay C-ABI bindings.

use std::panic::{AssertUnwindSafe, catch_unwind};

use nanocell_core::{CoreError, CoreResult, MountSpec, OverlayCommitOptions};

use crate::buffer::{
    NanocellBuffer, clear_error, finish_buffer, finish_status, str_from_raw,
};
use crate::session::NanocellSessionHandle;

/// Attaches a polymorphic mount (`host`, `memory`, `alias`, `virtualFiles`, or `virtualHostDir`)
/// onto `session`. Safe to invoke reentrantly from host PTC, Staged, or Shell Command callbacks.
///
/// # Safety
/// `session` must be a live handle; `(spec_json_ptr, spec_json_len)` must be valid UTF-8 JSON;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_mount(
    session: *const NanocellSessionHandle,
    spec_json_ptr: *const u8,
    spec_json_len: usize,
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
        // SAFETY: Caller passes valid UTF-8 JSON slice.
        let raw = unsafe { str_from_raw(spec_json_ptr, spec_json_len) }?;
        let spec = serde_json::from_str::<MountSpec>(raw)
            .map_err(|e| CoreError::invalid_arg(format!("invalid MountSpec JSON: {e}")))?;
        let _ = sess.inner.mount(spec)?;
        Ok(())
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_mount") }
}

/// Unmounts a previously mounted non-root guest path from `session`.
///
/// # Safety
/// `session` must be a live handle; `(guest_path_ptr, guest_path_len)` must be valid UTF-8;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_unmount(
    session: *const NanocellSessionHandle,
    guest_path_ptr: *const u8,
    guest_path_len: usize,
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
        // SAFETY: Caller passes valid UTF-8 path slice.
        let guest_path = unsafe { str_from_raw(guest_path_ptr, guest_path_len) }?;
        sess.inner.unmount(guest_path)
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_unmount") }
}

/// Lists all active non-root mounts on `session` as a JSON array of `MountInfo` objects.
///
/// # Safety
/// `session` must be a live handle; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_list_mounts(
    session: *const NanocellSessionHandle,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        let list = sess.inner.list_mounts();
        let json = serde_json::to_string(&list)
            .map_err(|e| CoreError::runtime(format!("failed to serialize MountInfo[]: {e}")))?;
        Ok(NanocellBuffer::from_string(json))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_list_mounts") }
}

/// Previews staged Copy-on-Write changes on a `cow` host mount as `DiffEntry[]` JSON.
/// Rejects non-`cow` mounts with `NANOCELL_ERR_NOT_SUPPORTED`.
///
/// # Safety
/// `session` must be a live handle; `(guest_path_ptr, guest_path_len)` must be valid UTF-8;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_overlay_diff(
    session: *const NanocellSessionHandle,
    guest_path_ptr: *const u8,
    guest_path_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let guest_path = unsafe { str_from_raw(guest_path_ptr, guest_path_len) }?;
        let entries = sess.inner.overlay_diff(guest_path)?;
        let json = serde_json::to_string(&entries)
            .map_err(|e| CoreError::runtime(format!("failed to serialize DiffEntry[]: {e}")))?;
        Ok(NanocellBuffer::from_string(json))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_overlay_diff") }
}

/// Commits staged Copy-on-Write changes on a `cow` host mount back to host disk, returning
/// `CommitResult` JSON. Rejects non-`cow` mounts with `NANOCELL_ERR_NOT_SUPPORTED`.
///
/// # Safety
/// `session` must be a live handle; `(guest_path_ptr, guest_path_len)` and optional
/// `(opts_json_ptr, opts_json_len)` must be valid UTF-8; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_overlay_commit(
    session: *const NanocellSessionHandle,
    guest_path_ptr: *const u8,
    guest_path_len: usize,
    opts_json_ptr: *const u8,
    opts_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if session.is_null() {
            return Err(CoreError::invalid_arg("session handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellSessionHandle`.
        let sess = unsafe { &*session };
        // SAFETY: Caller passes valid UTF-8 path slice.
        let guest_path = unsafe { str_from_raw(guest_path_ptr, guest_path_len) }?;
        let opts = if opts_json_len == 0 {
            OverlayCommitOptions::default()
        } else {
            // SAFETY: Caller passes valid UTF-8 JSON slice.
            let raw = unsafe { str_from_raw(opts_json_ptr, opts_json_len) }?;
            serde_json::from_str::<OverlayCommitOptions>(raw).map_err(|e| {
                CoreError::invalid_arg(format!("invalid OverlayCommitOptions JSON: {e}"))
            })?
        };
        let commit = sess.inner.overlay_commit(guest_path, opts)?;
        let json = serde_json::to_string(&commit)
            .map_err(|e| CoreError::runtime(format!("failed to serialize CommitResult: {e}")))?;
        Ok(NanocellBuffer::from_string(json))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_session_overlay_commit") }
}

/// Discards all staged Copy-on-Write changes on a `cow` host mount without touching host disk.
/// Rejects non-`cow` mounts with `NANOCELL_ERR_NOT_SUPPORTED`.
///
/// # Safety
/// `session` must be a live handle; `(guest_path_ptr, guest_path_len)` must be valid UTF-8;
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_session_overlay_discard(
    session: *const NanocellSessionHandle,
    guest_path_ptr: *const u8,
    guest_path_len: usize,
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
        // SAFETY: Caller passes valid UTF-8 path slice.
        let guest_path = unsafe { str_from_raw(guest_path_ptr, guest_path_len) }?;
        sess.inner.overlay_discard(guest_path)
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_status(res, out_error, "nanocell_session_overlay_discard") }
}
