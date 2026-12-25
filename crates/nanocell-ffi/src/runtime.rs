//! Process-wide runtime, WASI 0.3 plugin registration, abort handle, and cooperative
//! cancellation token C-ABI bindings.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use nanocell_core::{
    AotLoadStats, CancelToken, CombinedAbortHandle, CoreError, CoreResult, NanocellRuntime,
    RegisterWasmOptions, RuntimeConfig,
};
use serde::{Deserialize, Serialize};

use crate::buffer::{
    NanocellBuffer, bytes_from_raw, clear_error, finish_buffer, finish_ptr,
    parse_json_raw_or_default, str_from_raw, to_json_buffer,
};

/// Opaque runtime handle.
pub struct NanocellRuntimeHandle {
    pub(crate) inner: NanocellRuntime,
}

/// Opaque combined abort handle able to cancel both in-process scripts and WASI executions.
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
        // SAFETY: Caller supplied a valid UTF-8 JSON buffer when `config_json_len > 0`.
        let cfg: RuntimeConfig =
            unsafe { parse_json_raw_or_default(config_json_ptr, config_json_len, "RuntimeConfig") }?;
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

/// Returns a UTF-8 JSON `RuntimeStats` telemetry snapshot for `runtime`
/// (`totalMemoryLimitBytes`, `defaultMemoryLimitBytes`, `memoryUsedBytes`).
///
/// # Safety
/// `runtime` must be a live [`NanocellRuntimeHandle`]; `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanocell_runtime_stats(
    runtime: *const NanocellRuntimeHandle,
    out_error: *mut NanocellBuffer,
) -> NanocellBuffer {
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if runtime.is_null() {
            return Err(CoreError::invalid_arg("runtime handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellRuntimeHandle`.
        let rt = unsafe { &*runtime };
        to_json_buffer(&rt.inner.stats(), "RuntimeStats")
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, "nanocell_runtime_stats") }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterWasip3OptsDto {
    #[serde(default)]
    argv_prefix: Option<Vec<String>>,
    #[serde(default)]
    component_name: Option<String>,
    #[serde(default)]
    aliases: Option<Vec<String>>,
}

impl From<RegisterWasip3OptsDto> for RegisterWasmOptions {
    fn from(dto: RegisterWasip3OptsDto) -> Self {
        Self {
            argv_prefix: dto.argv_prefix,
            component_name: dto.component_name,
            aliases: dto.aliases.unwrap_or_default(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AotLoadStatsDto<'a> {
    name: &'a str,
    wasm_bytes: usize,
    cwasm_bytes: usize,
    cache_hit: bool,
    compile_ms: Option<f64>,
    load_ms: f64,
}

impl<'a> From<&'a AotLoadStats> for AotLoadStatsDto<'a> {
    fn from(stats: &'a AotLoadStats) -> Self {
        Self {
            name: &stats.name,
            wasm_bytes: stats.wasm_bytes,
            cwasm_bytes: stats.cwasm_bytes,
            cache_hit: stats.cache_hit,
            compile_ms: stats.compile_ms,
            load_ms: stats.load_ms,
        }
    }
}

pub(crate) fn serialize_aot_stats(stats: &AotLoadStats) -> CoreResult<NanocellBuffer> {
    to_json_buffer(&AotLoadStatsDto::from(stats), "AotLoadStats")
}

unsafe fn register_wasip3_with<F>(
    runtime: *const NanocellRuntimeHandle,
    cmd_name_raw: (*const u8, usize),
    opts_json_raw: (*const u8, usize),
    out_error: *mut NanocellBuffer,
    fn_name: &str,
    register: F,
) -> NanocellBuffer
where
    F: FnOnce(&NanocellRuntime, &str, RegisterWasmOptions) -> CoreResult<AotLoadStats>,
{
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { clear_error(out_error) };
    let res = catch_unwind(AssertUnwindSafe(|| -> CoreResult<NanocellBuffer> {
        if runtime.is_null() {
            return Err(CoreError::invalid_arg("runtime handle is null"));
        }
        // SAFETY: Caller provides a live `NanocellRuntimeHandle` and valid slices.
        let rt = unsafe { &*runtime };
        let cmd_name = unsafe { str_from_raw(cmd_name_raw.0, cmd_name_raw.1) }?;
        let opts: RegisterWasip3OptsDto = unsafe {
            parse_json_raw_or_default(opts_json_raw.0, opts_json_raw.1, "register_wasip3 options")
        }?;
        let stats = register(&rt.inner, cmd_name, opts.into())?;
        serialize_aot_stats(&stats)
    }));
    // SAFETY: Caller guarantees `out_error` is null or writable.
    unsafe { finish_buffer(res, out_error, fn_name) }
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
    // SAFETY: Caller guarantees `runtime` is live, all slices are readable, and `out_error` is null or writable.
    unsafe {
        register_wasip3_with(
            runtime,
            (cmd_name_ptr, cmd_name_len),
            (opts_json_ptr, opts_json_len),
            out_error,
            "nanocell_runtime_register_wasip3_file",
            |rt, cmd_name, opts| {
                let wasm_path = str_from_raw(wasm_path_ptr, wasm_path_len)?;
                if wasm_path.trim().is_empty() {
                    return Err(CoreError::invalid_arg("wasmPath cannot be empty"));
                }
                rt.register_wasip3_file(cmd_name, Path::new(wasm_path), opts)
            },
        )
    }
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
    // SAFETY: Caller guarantees `runtime` is live, all slices are readable, and `out_error` is null or writable.
    unsafe {
        register_wasip3_with(
            runtime,
            (cmd_name_ptr, cmd_name_len),
            (opts_json_ptr, opts_json_len),
            out_error,
            "nanocell_runtime_register_wasip3_bytes",
            |rt, cmd_name, opts| {
                let wasm_bytes = bytes_from_raw(wasm_bytes_ptr, wasm_bytes_len)?;
                if wasm_bytes.is_empty() {
                    return Err(CoreError::invalid_arg("wasmBytes cannot be empty"));
                }
                rt.register_wasip3_bytes(cmd_name, wasm_bytes, opts)
            },
        )
    }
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
