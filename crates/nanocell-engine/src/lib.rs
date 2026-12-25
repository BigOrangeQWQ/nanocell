pub mod aot;
pub mod builtins;
pub mod engine;
pub mod escalation;
pub mod fs_p3;
pub mod manifest;
pub mod net;
pub mod pipes;
pub mod process;
pub mod registry;
pub mod wit_ptc;

pub use aot::{AotCache, AotLoadStats};
pub use engine::{
    EngineAuditEvent, EngineAuditSink, EngineOptions, ExecAbortHandle, ExecOptions, ExecResult,
    ExecStats, NanocellEngine, RawExecResult, parse_inline_shebang, wrap_shebang_script,
};
pub use escalation::{
    EscalationHint, contains_ascii_ci, detect_shell_escalation_hint, is_curl_unsupported_error,
    is_git_unsupported_error,
};
pub use fs_p3::{
    DEFAULT_MAX_OPEN_HANDLES, DevicePolicyChecker, ProcessDevIo, SharedVfs,
    build_device_policy_checker,
};
pub use net::{
    DEFAULT_HTTP_MAX_REDIRECTS, DEFAULT_HTTP_MAX_RESPONSE_BYTES, DEFAULT_HTTP_TIMEOUT_MS,
    DomainPattern, HttpClientError, HttpErrorKind, HttpRequest, HttpResponse, IpCidr,
    NetworkBlockTracker, NetworkDeniedReason, NetworkPolicy, ParsedHttpProxy, build_tls_connector,
    establish_http_connect_tunnel, establish_http_connect_tunnel_sync, execute_http_request,
    is_private_or_reserved_ip, parse_http_proxy, send_request_with_policy,
    send_request_with_policy_tracked, strip_host_brackets, tls_server_name_from_host,
    unwrap_mapped_ip,
};
pub use pipes::{
    BoundedCapture, BytePipe, DEFAULT_MAX_OUTPUT_BYTES, OutputChunkCallback, align_utf8_boundary,
};
pub use manifest::{
    DiscoveredToolboxComponent, ToolboxMetadata, discover_toolbox_manifest,
    discover_toolbox_metadata, static_toolbox_metadata,
};
pub use registry::{
    BinarySpec, BudgetedStoreLimits, DEFAULT_MEMORY_LIMIT_BYTES,
    DEFAULT_TOTAL_MEMORY_LIMIT_BYTES, DEFAULT_TOOLBOX_WASM_FILES, EngineRegistry,
    HostCommandFuture, HostCommandHandler, HostCommandRequest, HostCommandResponse,
    NATIVE_BUILTIN_COMMANDS, NativeCommandFuture, NativeCommandHandler, NativeCommandInvocation,
    RegisterWasmOptions, SharedMemoryBudget, UUTILS_COREUTILS_COMMANDS, WASM_TOOLBOX_COMMANDS,
    default_toolbox_commands, derive_per_store_memory_limit,
};
pub use wit_ptc::{
    DEFAULT_MAX_STREAM_BYTES, DEFAULT_MAX_STREAM_ITEMS, WIT_SOURCE_CUSTOM_SECTION,
    WitPtcComponent, WitPtcFuncSpec, WitPtcInvokeOptions, WitPtcInvokeOutput, WitPtcLoadOptions,
    WitPtcParamSpec, WitPtcRawValOutput, WitPtcValue, extract_custom_section,
    wit_type_to_json_schema, wit_val_to_json,
};

/// Lock a [`SharedVfs`], surfacing mutex poisoning as `VfsErrorCode::Eio` instead of panicking.
pub(crate) fn lock_vfs(
    vfs: &SharedVfs,
) -> nanocell_vfs::VfsResult<std::sync::MutexGuard<'_, Box<dyn nanocell_vfs::Vfs>>> {
    vfs.lock().map_err(|_| {
        nanocell_vfs::VfsError::new(nanocell_vfs::VfsErrorCode::Eio, "VFS lock poisoned")
    })
}

/// Acquire an internal coordination mutex, recovering its guard if a previous holder panicked.
pub(crate) fn lock_or_recover<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Acquire a read guard on an internal `RwLock`, recovering cleanly if poisoned.
pub(crate) fn read_or_recover<T>(
    rw: &std::sync::RwLock<T>,
) -> std::sync::RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|e| e.into_inner())
}

/// Acquire a write guard on an internal `RwLock`, recovering cleanly if poisoned.
pub(crate) fn write_or_recover<T>(
    rw: &std::sync::RwLock<T>,
) -> std::sync::RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|e| e.into_inner())
}
