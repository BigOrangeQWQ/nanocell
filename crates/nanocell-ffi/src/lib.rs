//! C-ABI dynamic library bindings for `nanocell-core`.
//!
//! Designed for zero-Node.js embedding via C# P/Invoke (`LibraryImport`), C, Go, or Python.
//! Every exported `extern "C"` function catches panics via `catch_unwind` so Rust panics
//! never unwind across the FFI boundary.

mod buffer;
mod callback;
mod runtime;
mod session;
mod vfs;

#[cfg(test)]
mod tests;

use std::panic::{AssertUnwindSafe, catch_unwind};

use nanocell_core::MontyTrackingAllocator;

pub use buffer::{NanocellBuffer, nanocell_buffer_free};
pub use callback::{
    NanocellPtcCallback, NanocellPtcCallbackEx, NanocellReplySink, NanocellStagedCallback,
    NanocellStagedCallbackEx, nanocell_reply_set_binary, nanocell_reply_set_error,
    nanocell_reply_set_json, nanocell_reply_set_text, nanocell_session_set_ptc_handler,
    nanocell_session_set_ptc_handler_ex, nanocell_session_set_staged_handler,
    nanocell_session_set_staged_handler_ex,
};
pub use runtime::{
    NanocellAbortHandle, NanocellCancelToken, NanocellRuntimeHandle, nanocell_abort_create,
    nanocell_abort_destroy, nanocell_abort_trigger, nanocell_cancel_is_requested,
    nanocell_runtime_create, nanocell_runtime_destroy, nanocell_runtime_register_wasip3_bytes,
    nanocell_runtime_register_wasip3_file,
};
pub use session::{
    NanocellSessionHandle, nanocell_session_abort_all, nanocell_session_create,
    nanocell_session_destroy, nanocell_session_exec, nanocell_session_generate_stubs,
    nanocell_session_register_ptc_tools, nanocell_session_register_staged_tools,
    nanocell_session_replace_ptc_tools, nanocell_session_replace_staged_tools,
    nanocell_session_set_network_policy,
};
pub use vfs::{
    nanocell_session_vfs_list_dir, nanocell_session_vfs_mkdir, nanocell_session_vfs_read,
    nanocell_session_vfs_read_range, nanocell_session_vfs_rm, nanocell_session_vfs_stat,
    nanocell_session_vfs_write,
};

#[global_allocator]
static GLOBAL_ALLOCATOR: MontyTrackingAllocator = MontyTrackingAllocator;

pub const NANOCELL_FFI_ABI_VERSION: u32 = 1;
pub const NANOCELL_OK: i32 = 0;
pub const NANOCELL_ERR: i32 = -1;
pub const NANOCELL_ERR_PANIC: i32 = -2;

#[unsafe(no_mangle)]
pub extern "C" fn nanocell_ffi_abi_version() -> u32 {
    NANOCELL_FFI_ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn nanocell_ffi_capabilities_json() -> NanocellBuffer {
    catch_unwind(AssertUnwindSafe(|| {
        let mut payload = serde_json::json!({
            "abiVersion": NANOCELL_FFI_ABI_VERSION,
            "crateVersion": env!("CARGO_PKG_VERSION"),
            "targetTriple": option_env!("NANOCELL_BUILD_TARGET").unwrap_or("unknown"),
            "buildProfile": option_env!("NANOCELL_BUILD_PROFILE").unwrap_or("unknown"),
            "tiers": ["ts", "js", "py", "bash"],
            "l3Available": false,
            "ptc": true,
            "binarySafePtc": true,
            "stagedExternalTools": true,
            "networkPolicy": true,
            "wasip3Plugins": true,
            "wasip3Http": true
        });
        if let Some(sha) = option_env!("NANOCELL_BUILD_GIT_SHA")
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(
                "gitSha".to_string(),
                serde_json::Value::String(sha.to_string()),
            );
        }
        NanocellBuffer::from_string(payload.to_string())
    }))
    .unwrap_or_else(|_| NanocellBuffer::empty())
}
