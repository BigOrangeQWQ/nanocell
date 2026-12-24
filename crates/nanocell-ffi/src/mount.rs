//! Session mount management and Copy-on-Write overlay C-ABI bindings.

use nanocell_core::{MountSpec, OverlayCommitOptions};

use crate::buffer::{
    NanocellBuffer, ffi_session_json, ffi_session_status, parse_json_raw,
    parse_json_raw_or_default, str_from_raw,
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
    // SAFETY: Caller guarantees `session` is live, slice is readable, and `out_error` is null or writable.
    unsafe {
        ffi_session_status(session, out_error, "nanocell_session_mount", |sess| {
            let spec: MountSpec = parse_json_raw(spec_json_ptr, spec_json_len, "MountSpec")?;
            let _ = sess.inner.mount(spec)?;
            Ok(())
        })
    }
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
    // SAFETY: Caller guarantees `session` is live, slice is readable, and `out_error` is null or writable.
    unsafe {
        ffi_session_status(session, out_error, "nanocell_session_unmount", |sess| {
            let guest_path = str_from_raw(guest_path_ptr, guest_path_len)?;
            sess.inner.unmount(guest_path)
        })
    }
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
    // SAFETY: Caller guarantees `session` is live and `out_error` is null or writable.
    unsafe {
        ffi_session_json(
            session,
            out_error,
            "nanocell_session_list_mounts",
            "MountInfo[]",
            |sess| Ok(sess.inner.list_mounts()),
        )
    }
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
    // SAFETY: Caller guarantees `session` is live, slice is readable, and `out_error` is null or writable.
    unsafe {
        ffi_session_json(
            session,
            out_error,
            "nanocell_session_overlay_diff",
            "DiffEntry[]",
            |sess| {
                let guest_path = str_from_raw(guest_path_ptr, guest_path_len)?;
                sess.inner.overlay_diff(guest_path)
            },
        )
    }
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
    // SAFETY: Caller guarantees `session` is live, slices are readable, and `out_error` is null or writable.
    unsafe {
        ffi_session_json(
            session,
            out_error,
            "nanocell_session_overlay_commit",
            "CommitResult",
            |sess| {
                let guest_path = str_from_raw(guest_path_ptr, guest_path_len)?;
                let opts: OverlayCommitOptions = parse_json_raw_or_default(
                    opts_json_ptr,
                    opts_json_len,
                    "OverlayCommitOptions",
                )?;
                sess.inner.overlay_commit(guest_path, opts)
            },
        )
    }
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
    // SAFETY: Caller guarantees `session` is live, slice is readable, and `out_error` is null or writable.
    unsafe {
        ffi_session_status(
            session,
            out_error,
            "nanocell_session_overlay_discard",
            |sess| {
                let guest_path = str_from_raw(guest_path_ptr, guest_path_len)?;
                sess.inner.overlay_discard(guest_path)
            },
        )
    }
}
