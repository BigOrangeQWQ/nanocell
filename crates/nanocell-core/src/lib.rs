//! Pure-Rust Nanocell core runtime: L1 (QuickJS/Monty), L2 (Wasmtime Brush/RIIR),
//! binary-safe PTC, extensible staged external tool bridge, and network policy enforcement.

pub mod l1_common;
pub mod monty;
pub mod ptc;
pub mod py_http;
pub mod quickjs;
pub mod session;
pub mod staging;

pub use l1_common::{
    CancelToken, L1AbortHandle, L1OutputCapture, L1VfsOps, MontyAllocGuard, MontyTrackingAllocator,
    SharedVfsL1Adapter, is_monty_allocator_installed, resolve_vfs_path, without_monty_tracking,
};
pub use monty::{
    DEFAULT_MONTY_MAX_OUTPUT_BYTES, DEFAULT_MONTY_MAX_RECURSION_DEPTH,
    DEFAULT_MONTY_MEMORY_LIMIT_BYTES, MontyExecOptions, MontyExecResult, exec_monty,
};
pub use nanocell_engine::{DomainPattern, IpCidr, NetworkDeniedReason, NetworkPolicy};
pub use ptc::{
    DEFAULT_MAX_CONCURRENT_PTC, DEFAULT_MAX_PTC_BINARY_INPUT_BYTES, DEFAULT_PTC_GROUP,
    DEFAULT_PTC_NAMESPACE, PRESET_PTC_NAMESPACE, PTC_ALL_MAX_TOOLS,
    PTC_ALL_MAX_TOOLS_PER_NAMESPACE, PTC_PROGRESSIVE_THRESHOLD, PTC_RECENCY_DECAY,
    PtcJsonParseOptions, PtcPayload, PtcRegistry, PtcRenderedCatalog, PtcToolFuture,
    PtcToolHandler, PtcToolRequest, PtcToolResponse, PtcToolSpec, PtcToolUsageEntry,
    PtcUsageSnapshot, PtcUsageTracker, generate_ptc_tool_files, generate_python_stubs,
    generate_typescript_stubs, is_valid_identifier, is_valid_js_property_name,
    is_valid_python_identifier, parse_ptc_tools_json, parse_ptc_tools_value, resolve_ptc_spec,
    sanitize_identifier_alias, select_tools_for_all,
};
pub use quickjs::{
    DEFAULT_QUICKJS_MAX_OUTPUT_BYTES, DEFAULT_QUICKJS_MAX_STACK_BYTES,
    DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES, QuickJsExecOptions, QuickJsExecResult, exec_quickjs,
};
pub use session::{
    CombinedAbortHandle, ExecTier, NanocellRuntime, NanocellSession, RuntimeConfig, SessionConfig,
    SessionExecRequest, SessionExecResult,
};
pub use staging::{
    StagedInvocation, StagedPathField, StagedPathRole, StagedToolFuture, StagedToolHandler,
    StagedToolRegistry, StagedToolSpec, StagingLimits,
};
