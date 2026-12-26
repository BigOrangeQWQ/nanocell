//! C-ABI v4 dynamic library bindings for `nanocell-core` (**Core Sandbox** + **OS Sandbox**).
//!
//! Designed for zero-Node.js embedding via C# P/Invoke (`LibraryImport`), C/C++, Go cgo,
//! or Python ctypes/cffi. Every exported `extern "C"` function catches panics via
//! `catch_unwind` so Rust panics never unwind across the FFI boundary.

mod buffer;
mod callback;
mod mount;
mod runtime;
mod session;
mod snapshot;
mod vfs;

#[cfg(test)]
mod tests;

use std::panic::{AssertUnwindSafe, catch_unwind};

use nanocell_core::{
    DEFAULT_TOOLBOX_WASM_FILES, MontyTrackingAllocator, NATIVE_BUILTIN_COMMANDS,
    UUTILS_COREUTILS_COMMANDS, WASM_TOOLBOX_COMMANDS, default_toolbox_commands,
    detect_os_capabilities,
};
use serde::Serialize;

pub use buffer::{
    NanocellBuffer, NanocellExecOutput, nanocell_buffer_free, nanocell_exec_output_free,
};
pub use callback::{
    NanocellAuditCallback, NanocellCliCallback, NanocellCliReplySink, NanocellOutputCallback,
    NanocellPtcCallback, NanocellReplySink, NanocellStagedCallback, nanocell_cli_reply_set,
    nanocell_reply_set_binary, nanocell_reply_set_error, nanocell_reply_set_json,
    nanocell_reply_set_text, nanocell_session_cli_set_handler, nanocell_session_ptc_set_handler,
    nanocell_session_set_audit_handler, nanocell_session_staged_set_handler,
};
pub use mount::{
    nanocell_session_list_mounts, nanocell_session_mount, nanocell_session_overlay_commit,
    nanocell_session_overlay_discard, nanocell_session_overlay_diff, nanocell_session_unmount,
};
pub use runtime::{
    NanocellAbortHandle, NanocellCancelToken, NanocellRuntimeHandle, nanocell_abort_create,
    nanocell_abort_destroy, nanocell_abort_trigger, nanocell_cancel_is_requested,
    nanocell_runtime_create, nanocell_runtime_destroy, nanocell_runtime_register_wasip3_bytes,
    nanocell_runtime_register_wasip3_file, nanocell_runtime_stats,
};
pub use session::{
    NanocellSessionHandle, nanocell_session_abort_all, nanocell_session_create,
    nanocell_session_destroy, nanocell_session_exec, nanocell_session_list_commands,
    nanocell_session_os_control, nanocell_session_ptc_inspect,
    nanocell_session_ptc_register_wasip3_bytes, nanocell_session_ptc_register_wasip3_file,
    nanocell_session_ptc_remove_tools, nanocell_session_ptc_restore_usage,
    nanocell_session_ptc_set_tools, nanocell_session_set_fs_policy,
    nanocell_session_set_network_policy, nanocell_session_staged_set_tools,
};
pub use snapshot::{
    nanocell_session_snapshot_create, nanocell_session_snapshot_delete,
    nanocell_session_snapshot_diff, nanocell_session_snapshot_list,
    nanocell_session_snapshot_rollback, nanocell_session_vfs_changes_since,
    nanocell_session_vfs_gc, nanocell_session_vfs_rev, nanocell_session_vfs_tx,
};
pub use vfs::{
    nanocell_session_vfs_chmod, nanocell_session_vfs_copy, nanocell_session_vfs_exists,
    nanocell_session_vfs_link, nanocell_session_vfs_list_dir, nanocell_session_vfs_mkdir,
    nanocell_session_vfs_read, nanocell_session_vfs_read_range, nanocell_session_vfs_readlink,
    nanocell_session_vfs_realpath, nanocell_session_vfs_remove, nanocell_session_vfs_rename,
    nanocell_session_vfs_seed, nanocell_session_vfs_stat, nanocell_session_vfs_truncate,
    nanocell_session_vfs_utimes, nanocell_session_vfs_write, nanocell_session_vfs_write_range,
};

#[global_allocator]
static GLOBAL_ALLOCATOR: MontyTrackingAllocator = MontyTrackingAllocator;

pub const NANOCELL_FFI_ABI_VERSION: u32 = 4;

pub const NANOCELL_OK: i32 = 0;
pub const NANOCELL_ERR: i32 = -1;
pub const NANOCELL_ERR_PANIC: i32 = -2;
pub const NANOCELL_ERR_INVALID_ARG: i32 = -3;
pub const NANOCELL_ERR_VFS: i32 = -4;
pub const NANOCELL_ERR_POLICY: i32 = -5;
pub const NANOCELL_ERR_NOT_SUPPORTED: i32 = -6;

pub const NANOCELL_VFS_FLAG_NONE: u32 = 0;
pub const NANOCELL_VFS_FLAG_PRIVILEGED: u32 = 1 << 0;
pub const NANOCELL_VFS_FLAG_RECURSIVE: u32 = 1 << 1;
pub const NANOCELL_VFS_FLAG_APPEND: u32 = 1 << 2;
pub const NANOCELL_VFS_FLAG_FORCE: u32 = 1 << 3;
pub const NANOCELL_VFS_FLAG_NOFOLLOW: u32 = 1 << 4;
pub const NANOCELL_VFS_FLAG_DIR_ONLY: u32 = 1 << 5;
pub const NANOCELL_VFS_FLAG_FILE_ONLY: u32 = 1 << 6;
pub const NANOCELL_VFS_FLAG_SYMLINK: u32 = 1 << 7;

pub const NANOCELL_TX_BEGIN: u32 = 1;
pub const NANOCELL_TX_COMMIT: u32 = 2;
pub const NANOCELL_TX_ROLLBACK: u32 = 3;

pub const NANOCELL_STREAM_STDOUT: u8 = 1;
pub const NANOCELL_STREAM_STDERR: u8 = 2;

/// Returns the C-ABI contract version implemented by this shared library (`4`).
#[unsafe(no_mangle)]
pub extern "C" fn nanocell_ffi_abi_version() -> u32 {
    NANOCELL_FFI_ABI_VERSION
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolboxCapabilitiesDto<'a> {
    wasm_files: &'a [&'a str],
    coreutils_commands: &'a [&'a str],
    native_builtin_commands: &'a [&'a str],
    wasm_toolbox_commands: &'a [&'a str],
    default_commands: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FfiCapabilitiesDto<'a, O: Serialize> {
    abi_version: u32,
    crate_version: &'static str,
    target_triple: &'static str,
    build_profile: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    git_sha: Option<&'static str>,
    runtimes: &'static [&'static str],
    ptc: bool,
    binary_safe_ptc: bool,
    wit_ptc: bool,
    staged_external_tools: bool,
    network_policy: bool,
    wasip3_plugins: bool,
    wasip3_http: bool,
    host_mounts: bool,
    overlay_cow: bool,
    snapshots: bool,
    streaming_output: bool,
    shell_commands: bool,
    shell_interpreters: bool,
    audit: bool,
    custom_devices: bool,
    os_sandbox: O,
    toolbox: ToolboxCapabilitiesDto<'a>,
}

/// Returns a UTF-8 JSON object describing supported ABI v4 capabilities and build metadata.
#[unsafe(no_mangle)]
pub extern "C" fn nanocell_ffi_capabilities_json() -> NanocellBuffer {
    catch_unwind(AssertUnwindSafe(|| {
        let payload = FfiCapabilitiesDto {
            abi_version: NANOCELL_FFI_ABI_VERSION,
            crate_version: env!("CARGO_PKG_VERSION"),
            target_triple: option_env!("NANOCELL_BUILD_TARGET").unwrap_or("unknown"),
            build_profile: option_env!("NANOCELL_BUILD_PROFILE").unwrap_or("unknown"),
            git_sha: option_env!("NANOCELL_BUILD_GIT_SHA"),
            runtimes: &["ts", "js", "py", "bash", "os"],
            ptc: true,
            binary_safe_ptc: true,
            wit_ptc: true,
            staged_external_tools: true,
            network_policy: true,
            wasip3_plugins: true,
            wasip3_http: true,
            host_mounts: true,
            overlay_cow: true,
            snapshots: true,
            streaming_output: true,
            shell_commands: true,
            shell_interpreters: true,
            audit: true,
            custom_devices: false,
            os_sandbox: detect_os_capabilities(),
            toolbox: ToolboxCapabilitiesDto {
                wasm_files: DEFAULT_TOOLBOX_WASM_FILES,
                coreutils_commands: UUTILS_COREUTILS_COMMANDS,
                native_builtin_commands: NATIVE_BUILTIN_COMMANDS,
                wasm_toolbox_commands: WASM_TOOLBOX_COMMANDS,
                default_commands: default_toolbox_commands(),
            },
        };
        serde_json::to_vec(&payload)
            .map(NanocellBuffer::from_vec)
            .unwrap_or_else(|_| NanocellBuffer::empty())
    }))
    .unwrap_or_else(|_| NanocellBuffer::empty())
}
