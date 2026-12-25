//! Pure-Rust **OS Sandbox** backends for Nanocell.
//!
//! Provides:
//! - **Native OS Backend** (`native` feature): Linux `bwrap`, macOS `seatbelt`, and zero-driver
//!   user-mode Windows `AppContainer` + `Job Object`.
//! - **Wasm-Linux Backend** (`wasm-os` feature): Portable Linux 7.x micro-VM (`unkernel`) running
//!   directly on Wasmtime 51 with Cranelift guest JIT enabled by default.
//! - Shared shell routing (`router`), unified cross-platform storage resolution (`paths`), and
//!   incremental VFS staging (`vfs_sync`).

pub mod config;
#[cfg(feature = "native")]
pub mod native;
pub mod paths;
pub mod router;
pub mod vfs_sync;
#[cfg(feature = "wasm-os")]
pub mod wasm_os;

pub use config::{
    JitStatsSnapshot, NativeOsConfig, NativeOsDriver, NativeOsDriverSelector, OsCapabilitiesInfo,
    OsCommand, OsControlAction, OsControlRequest, OsError, OsErrorKind, OsExecOutput,
    OsExecRequest, OsFsPolicy, OsPersistSetting, OsResult, OsSandboxBackendKind, OsSandboxConfig,
    OsSandboxStatus, ResolvedOsBackend, WasmOsConfig,
};
#[cfg(feature = "native")]
pub use native::{NativeOsSandbox, detect_native_driver};
pub use paths::{
    expand_tilde, resolve_cache_dir, resolve_data_dir, resolve_os_data_disk_path,
    resolve_os_image_cache_dir,
};
pub use router::{
    ShellRoute, has_explicit_core_directive, has_explicit_os_directive, select_shell_route,
    select_shell_route_with_devices, wrap_non_shell_shebang_script,
};
pub use vfs_sync::{DerivedHostPolicyPaths, VfsStageMirror, derive_host_policy_paths};
#[cfg(feature = "wasm-os")]
pub use wasm_os::{WasmOsSandbox, WasmOsSandboxParams};

/// Detect whether the Wasm-Linux (`wasm-os`) backend is compiled into this binary.
pub fn is_wasm_os_compiled() -> bool {
    cfg!(feature = "wasm-os")
}

/// Resolve an [`OsSandboxBackendKind`] selector to a concrete available [`ResolvedOsBackend`].
///
/// - `"wasm-os"`: selects `WasmOs` when the `wasm-os` feature is enabled.
/// - `"native"`: selects `Native` when a platform native driver is available.
/// - `"auto"`: prefers `Native` on Unix (falling back to `WasmOs`), and prefers `WasmOs` on
///   Windows so POSIX/Linux agent scripts remain portable by default.
pub fn resolve_os_backend(
    requested: OsSandboxBackendKind,
    native_cfg: &NativeOsConfig,
) -> Option<ResolvedOsBackend> {
    let native_ok = detect_configured_native_driver(native_cfg).is_some();
    let wasm_ok = is_wasm_os_compiled();

    match requested {
        OsSandboxBackendKind::WasmOs => wasm_ok.then_some(ResolvedOsBackend::WasmOs),
        OsSandboxBackendKind::Native => native_ok.then_some(ResolvedOsBackend::Native),
        OsSandboxBackendKind::Auto => {
            if cfg!(windows) {
                if wasm_ok {
                    Some(ResolvedOsBackend::WasmOs)
                } else if native_ok {
                    Some(ResolvedOsBackend::Native)
                } else {
                    None
                }
            } else if native_ok {
                Some(ResolvedOsBackend::Native)
            } else if wasm_ok {
                Some(ResolvedOsBackend::WasmOs)
            } else {
                None
            }
        }
    }
}

/// Detect the active [`NativeOsDriver`] matching `native_cfg` on the current host.
pub fn detect_configured_native_driver(native_cfg: &NativeOsConfig) -> Option<NativeOsDriver> {
    #[cfg(feature = "native")]
    {
        native::detect_native_driver(
            native_cfg.driver,
            native_cfg.bwrap_binary.as_deref(),
            native_cfg.seatbelt_binary.as_deref(),
        )
    }
    #[cfg(not(feature = "native"))]
    {
        let _ = native_cfg;
        None
    }
}

/// Inspect process-wide compiled and host-supported OS Sandbox capabilities.
pub fn detect_os_capabilities() -> OsCapabilitiesInfo {
    let mut backends = Vec::new();
    let mut host_shell_bridge = Vec::new();
    if is_wasm_os_compiled() {
        backends.push("wasm-os".to_string());
        host_shell_bridge.push("wasm-os".to_string());
    }
    let native_driver = detect_configured_native_driver(&NativeOsConfig::default());
    if native_driver.is_some() {
        backends.push("native".to_string());
    }
    OsCapabilitiesInfo {
        backends,
        native_driver: native_driver.map(|d| d.as_str().to_string()),
        jit: is_wasm_os_compiled(),
        host_shell_bridge,
    }
}
