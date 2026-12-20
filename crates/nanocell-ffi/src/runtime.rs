//! Process-wide runtime, abort handle, and cooperative cancellation token C-ABI bindings.

use std::panic::{AssertUnwindSafe, catch_unwind};

use nanocell_core::{CancelToken, CombinedAbortHandle, NanocellRuntime, RuntimeConfig};

use crate::buffer::{NanocellBuffer, clear_error, finish_ptr, str_from_raw};

/// Opaque runtime handle.
pub struct NanocellRuntimeHandle {
    pub(crate) inner: NanocellRuntime,
}

/// Opaque combined abort handle.
pub struct NanocellAbortHandle {
    pub(crate) inner: CombinedAbortHandle,
}

/// Opaque cooperative cancellation token passed into `*_ex` host callbacks.
pub struct NanocellCancelToken {
    pub(crate) inner: CancelToken,
}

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
