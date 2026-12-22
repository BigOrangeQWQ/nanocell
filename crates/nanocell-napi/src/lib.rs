#![deny(clippy::all)]

pub mod devices;
pub mod engine;
pub mod in_process;
pub mod monty;
pub mod ptc;
pub mod quickjs;
pub mod vfs;

use nanocell_core::MontyTrackingAllocator;

#[global_allocator]
static GLOBAL_ALLOCATOR: MontyTrackingAllocator = MontyTrackingAllocator;

/// Halve Tokio worker threads (`max(cpus / 2, 1)`) to reduce thread stack & allocator
/// arena Physical Footprint in local sandbox processes.
#[napi_derive::module_init]
fn init_tokio_runtime() {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    let workers = (cpus / 2).max(1);
    if let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
    {
        napi::bindgen_prelude::create_custom_tokio_runtime(rt);
    }
}

pub use devices::{JsDeviceCallRequest, JsDeviceCallResponse, NativeDeviceRegistry};
pub use engine::{
    JsAotLoadStats, JsEngineAuditEvent, JsEngineOptions, JsExecOptions, JsExecResult,
    JsExecStats, JsHostCommandRequest, JsHostCommandResponse, JsRegisterWasmOptions,
    JsToolboxMetadata, NativeAbortHandle, NativeEngine, get_toolbox_metadata,
};
pub use in_process::{
    JsInProcessVfsRequest, JsInProcessVfsResponse, JsPtcToolRequest, JsPtcToolResponse,
    JsPtcToolSpec, NativeScriptAbortHandle, generate_ptc_stubs, generate_ptc_tool_files,
    get_builtin_stdlib_files, parse_ptc_tools_json, render_ptc_all, render_ptc_namespace,
};
pub use monty::{JsMontyExecOptions, JsMontyExecResult, exec_monty};
pub use ptc::{JsResolvedPtcSpec, NativePtcRegistry};
pub use quickjs::{JsQuickJsExecOptions, JsQuickJsExecResult, exec_quickjs};
pub use vfs::{
    JsCommitResult, JsDiffEntry, JsFsPolicyRule, JsGcResult, JsMkdirOptions, JsPolicyAuditEvent,
    JsRmOptions, JsSnapshotInfo, JsVfsChange, JsVfsDirent, JsVfsQuota, JsVfsStat,
    JsVirtualBinOptions, JsWriteFileOptions, NativeVfs,
};
