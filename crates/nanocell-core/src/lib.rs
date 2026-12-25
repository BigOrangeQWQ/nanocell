//! Pure-Rust Nanocell Core Sandbox: unified feature-layer execution (`CoreExecutor` for
//! QuickJS TS/JS, Monty Python, and Brush Bash bridging over `nanocell-engine`),
//! binary-safe PTC, extensible staged external tool bridge, mounts, overlays, and virtual layers.

pub mod audit;
pub mod error;
pub mod escalation;
pub mod executor;
pub mod in_process;
pub mod monty;
pub mod mount;
pub mod ptc;
pub mod py_subprocess;
pub mod py_zoneinfo;
pub mod quickjs;
pub mod session;
pub mod shell_bridge;
pub mod staging;
pub mod stdlib;
pub mod virtual_bin;

pub use audit::{SessionAuditEvent, SessionAuditSink, SharedAuditSink};
pub use error::{CoreError, CoreErrorKind, CoreResult, StructuredError};
pub use escalation::{
    detect_interpreter_escalation_hint, detect_monty_escalation_hint,
    detect_quickjs_escalation_hint, is_monty_unsupported_error, is_quickjs_unsupported_error,
};
pub use executor::CoreExecutor;

pub use in_process::{
    CancelToken, InProcessVfsOps, MontyAllocGuard, MontyTrackingAllocator, ScriptAbortHandle,
    ScriptOutputCapture, SharedVfsInProcessAdapter, is_monty_allocator_installed,
    resolve_vfs_path, without_monty_tracking,
};
pub use monty::{
    DEFAULT_MONTY_MAX_OUTPUT_BYTES, DEFAULT_MONTY_MAX_RECURSION_DEPTH,
    DEFAULT_MONTY_MEMORY_LIMIT_BYTES, MontyExecOptions, MontyExecResult, exec_monty,
    exec_monty_with_catalog,
};
pub use py_subprocess::{
    DEFAULT_MAX_SUBPROCESS_DEPTH, EngineSubprocessContext, SubprocessFuture, SubprocessHandler,
    SubprocessRequest, SubprocessResponse, make_engine_subprocess_handler,
    make_engine_subprocess_handler_with_context,
};
pub use mount::{HostMountMode, MountInfo, MountSpec, OverlayCommitOptions, SessionMounts};
pub use nanocell_engine::{
    AotLoadStats, DEFAULT_TOOLBOX_WASM_FILES, DiscoveredToolboxComponent, DomainPattern,
    EscalationHint, HostCommandHandler, HostCommandRequest, HostCommandResponse, IpCidr,
    NATIVE_BUILTIN_COMMANDS, NetworkDeniedReason, NetworkPolicy, OutputChunkCallback,
    RegisterWasmOptions, ToolboxMetadata, UUTILS_COREUTILS_COMMANDS, WASM_TOOLBOX_COMMANDS,
    WitPtcComponent, WitPtcFuncSpec, WitPtcInvokeOptions, WitPtcInvokeOutput, WitPtcLoadOptions,
    WitPtcParamSpec, WitPtcValue, default_toolbox_commands, discover_toolbox_manifest,
    discover_toolbox_metadata, static_toolbox_metadata,
};
pub use nanocell_os::{
    JitStatsSnapshot, NativeOsConfig, NativeOsDriver, NativeOsDriverSelector, OsCapabilitiesInfo,
    OsCommand, OsControlAction, OsControlRequest, OsError, OsErrorKind, OsPersistSetting,
    OsSandboxBackendKind, OsSandboxConfig, OsSandboxStatus, ResolvedOsBackend, WasmOsConfig,
    detect_os_capabilities, resolve_os_backend,
};
pub use nanocell_vfs::{
    CommitResult, DiffEntry, FsAccessLevel, FsPolicyRule, GcResult, SnapshotInfo, VfsChange,
    VfsDirent, VfsError, VfsErrorCode, VfsQuota, VfsStat,
};
pub use ptc::{
    DEFAULT_MAX_CONCURRENT_PTC, DEFAULT_MAX_PTC_BINARY_INPUT_BYTES, DEFAULT_PTC_GROUP,
    DEFAULT_PTC_NAMESPACE, DEFAULT_PTC_SEARCH_LIMIT, MAX_PTC_SEARCH_LIMIT,
    PRESET_PTC_NAMESPACE, PTC_ALL_DIRECTORY_PREVIEW_TOOLS, PTC_ALL_MAX_TOOLS,
    PTC_ALL_MAX_TOOLS_PER_NAMESPACE, PTC_PROGRESSIVE_THRESHOLD, PTC_RECENCY_DECAY, PtcJsonParseOptions, PtcPayload, PtcRegistry,
    PtcRenderedCatalog, PtcSchemaExportOptions, PtcSearchMatch, PtcSearchOptions, PtcToolFuture,
    PtcToolHandler, PtcToolRequest, PtcToolResponse, PtcToolSchemaEntry, PtcToolSpec,
    PtcToolUsageEntry, PtcUsageSnapshot, PtcUsageTracker, WitPtcRegisterOptions, WitPtcRegistry,
    build_prefixed_tool_name, build_search_tool_schema, export_ptc_tool_schemas,
    generate_ptc_tool_files, generate_python_stubs, generate_typescript_stubs, is_valid_identifier,
    is_valid_js_property_name, is_valid_python_identifier, parse_ptc_tools_json,
    parse_ptc_tools_value, ptc_call_expr, render_ptc_search_results, resolve_ptc_spec,
    sanitize_identifier_alias, search_ptc_tools, search_ptc_tools_with_total,
    select_tools_for_all, tokenize_for_bm25, wit_func_spec_to_ptc_spec,
};
pub use quickjs::{
    DEFAULT_QUICKJS_MAX_OUTPUT_BYTES, DEFAULT_QUICKJS_MAX_STACK_BYTES,
    DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES, QuickJsExecOptions, QuickJsExecResult, exec_quickjs,
    exec_quickjs_with_catalog,
};
pub use session::{
    CombinedAbortHandle, ExecRuntime, FsPolicyConfig, NanocellRuntime, NanocellSession,
    RuntimeConfig, RuntimeStats, SeedEncoding, SeedFileInput, SeedFilesRequest, SessionConfig,
    SessionDevicesConfig, SessionExecMeta, SessionExecRawResult, SessionExecRequest,
    SessionExecResult, SessionMontyOptions, SessionQuickJsOptions, VfsBackend, decode_base64,
};
pub use shell_bridge::{
    PYTHON_BRIDGE_COMMANDS, QUICKJS_BRIDGE_COMMANDS, ShellBridgeConfig, ShellBridgeExtra,
    build_shell_interpreter_overrides, build_shell_interpreter_overrides_with_extra,
    create_monty_native_command, create_monty_native_command_with_extra,
    create_quickjs_native_command, create_quickjs_native_command_with_extra,
    register_shell_interpreters,
};
pub use staging::{
    StagedInvocation, StagedPathField, StagedPathRole, StagedToolFuture, StagedToolHandler,
    StagedToolRegistry, StagedToolSpec, StagingLimits,
};
pub use stdlib::{
    JS_EXT_STDLIB_DIR, JS_STDLIB_DIR, PY_EXT_STDLIB_DIR, PY_STDLIB_DIR, STDLIB_MOUNT_POINT,
    builtin_stdlib_file_map, builtin_stdlib_files, mount_builtin_stdlib,
    mount_external_stdlib_dir,
};
pub use virtual_bin::{
    VirtualBinConfig, build_virtual_bin_catalog, build_virtual_bin_files, mount_virtual_bin,
    os_distro_commands,
};
