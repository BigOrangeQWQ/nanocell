//! Pure-Rust Nanocell core runtime: L1 (QuickJS/Monty), L2 (Wasmtime Brush/RIIR),
//! binary-safe PTC, extensible staged external tool bridge, and network policy enforcement.

pub mod l1_common;
pub mod monty;
pub mod ptc;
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
    DEFAULT_MAX_CONCURRENT_PTC, DEFAULT_MAX_PTC_BINARY_INPUT_BYTES, PtcPayload, PtcRegistry,
    PtcToolFuture, PtcToolHandler, PtcToolRequest, PtcToolResponse, PtcToolSpec,
    build_bash_ptc_bridge, generate_python_stubs, generate_typescript_stubs, is_valid_identifier,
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
