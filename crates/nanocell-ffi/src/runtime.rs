//! Process-wide runtime, WASI 0.3 plugin registration, abort handle, and cooperative
//! cancellation token C-ABI bindings.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use nanocell_core::{
    AotLoadStats, CancelToken, CombinedAbortHandle, CoreError, CoreResult, NanocellRuntime,
    RegisterWasmOptions, RuntimeConfig,
};

use crate::buffer::{
    NanocellBuffer, bytes_from_raw, clear_error, finish_buffer, finish_ptr, str_from_raw,
};

/// Opaque runtime handle.
pub struct NanocellRuntimeHandle {
    pub(crate) inner: NanocellRuntime,
}

/// Opaque combined abort handle able to cancel both L1 and L2 executions.
pub struct NanocellAbortHandle {
    pub(crate) inner: CombinedAbortHandle,
}

/// Opaque cooperative cancellation token passed into blocking host callbacks.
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
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<*mut NanocellRuntimeHandle> {
        let cfg = if config_json_len == 0 {
            RuntimeConfig::default()
        } else {
            // SAFETY: Caller supplied a valid UTF-8 JSON buffer for this call.
            let raw = unsafe { str_from_raw(config_json_ptr, config_json_len) }?;
            serde_json::from_str::<RuntimeConfig>(raw)
                .map_err(|e| CoreError::invalid_arg(format!("invalid RuntimeConfig JSON: {e}")))?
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

fn parse_register_wasip3_opts(
    opts_json_ptr: *const u8,
    opts_json_len: usize,
) -> CoreResult<RegisterWasmOptions> {
    if opts_json_len == 0 {
        return Ok(RegisterWasmOptions::default());
    }
    // SAFETY: Caller guarantees `(opts_json_ptr, opts_json_len)` is valid readable UTF-8 for this call.
    let raw = unsafe { str_from_raw(opts_json_ptr, opts_json_len) }?;
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| CoreError::invalid_arg(format!("invalid register_wasip3 options JSON: {e}")))?;
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::invalid_arg("register_wasip3 options must be a JSON object"))?;
    let argv_prefix = match obj.get("argvPrefix") {
        Some(serde_json::Value::Array(arr)) => Some(
            arr.iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| CoreError::invalid_arg("argvPrefix elements must be strings"))
                })
                .collect::<CoreResult<Vec<_>>>()?,
        ),
        Some(serde_json::Value::Null) | None => None,
        Some(_) => {
            return Err(CoreError::invalid_arg(
                "argvPrefix must be an array of strings",
            ));
        }
    };
    let component_name = match obj.get("componentName") {
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(serde_json::Value::Null) | None => None,
        Some(_) => return Err(CoreError::invalid_arg("componentName must be a string")),
    };
    let aliases = match obj.get("aliases") {
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| CoreError::invalid_arg("aliases elements must be strings"))
            })
            .collect::<CoreResult<Vec<_>>>()?,
        Some(serde_json::Value::Null) | None => Vec::new(),
        Some(_) => {
            return Err(CoreError::invalid_arg(
                "aliases must be an array of strings",
            ));
        }
    };
    Ok(RegisterWasmOptions {
        argv_prefix,
        component_name,
        aliases,
    })
}

fn serialize_aot_stats(stats: &AotLoadStats) -> NanocellBuffer {
    let payload = serde_json::json!({
        "name": stats.name,
        "wasmBytes": stats.wasm_bytes,
        "cwasmBytes": stats.cwasm_bytes,
        "cacheHit": stats.cache_hit,
        "compileMs": stats.compile_ms,
        "loadMs": stats.load_ms
    });
    NanocellBuffer::from_string(payload.to_string())
}

/// Registers a WASI 0.3 (`wasm32-wasip3`) CLI component file exporting `wasi:cli/run`
/// on `runtime` under `cmd_name` (and optional `opts.aliases`), returning `AotLoadStats` JSON.
///
/// # Safety
/// `runtime` must be a live [`NanocellRuntimeHandle`]; all `(ptr, len)` slices must be valid
/// for reading when `len > 0`; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_runtime_register_wasip3_file(
    runtime: *const NanocellRuntimeHandle,
    cmd_name_ptr: *const u8,
    cmd_name_len: usize,
    wasm_path_ptr: *const u8,
    wasm_path_len: usize,
    opts_json_ptr: *const u8,
    opts_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if runtime.is_null() {
            return Err(CoreError::invalid_arg("runtime handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellRuntimeHandle` and valid slices.
        let rt = unsafe { &*runtime };
        let cmd_name = unsafe { str_from_raw(cmd_name_ptr, cmd_name_len) }?;
        let wasm_path = unsafe { str_from_raw(wasm_path_ptr, wasm_path_len) }?;
        let opts = parse_register_wasip3_opts(opts_json_ptr, opts_json_len)?;
        let stats = rt
            .inner
            .register_wasip3_file(cmd_name, Path::new(wasm_path), opts)?;
        Ok(serialize_aot_stats(&stats))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_runtime_register_wasip3_file") }
}

/// Registers a WASI 0.3 (`wasm32-wasip3`) CLI component from raw bytes exporting `wasi:cli/run`
/// on `runtime` under `cmd_name` (and optional `opts.aliases`), returning `AotLoadStats` JSON.
///
/// # Safety
/// `runtime` must be a live [`NanocellRuntimeHandle`]; all `(ptr, len)` slices must be valid
/// for reading when `len > 0`; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_runtime_register_wasip3_bytes(
    runtime: *const NanocellRuntimeHandle,
    cmd_name_ptr: *const u8,
    cmd_name_len: usize,
    wasm_bytes_ptr: *const u8,
    wasm_bytes_len: usize,
    opts_json_ptr: *const u8,
    opts_json_len: usize,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if runtime.is_null() {
            return Err(CoreError::invalid_arg("runtime handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellRuntimeHandle` and valid slices.
        let rt = unsafe { &*runtime };
        let cmd_name = unsafe { str_from_raw(cmd_name_ptr, cmd_name_len) }?;
        let wasm_bytes = unsafe { bytes_from_raw(wasm_bytes_ptr, wasm_bytes_len) }?;
        let opts = parse_register_wasip3_opts(opts_json_ptr, opts_json_len)?;
        let stats = rt
            .inner
            .register_wasip3_bytes(cmd_name, wasm_bytes, opts)?;
        Ok(serialize_aot_stats(&stats))
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_runtime_register_wasip3_bytes") }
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
/// of an active host callback.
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
