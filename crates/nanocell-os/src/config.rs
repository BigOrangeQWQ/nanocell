//! Configuration, control, status, and execution payload types for the pure-Rust OS Sandbox.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use nanocell_engine::{HostCommandHandler, NetworkPolicy, OutputChunkCallback};
use nanocell_vfs::{FsAccessLevel, FsPolicyRule};
use serde::{Deserialize, Serialize};

/// Minimum allowed host-backed guest swap capacity in MiB.
pub const MIN_SWAP_MIB: u32 = 256;
/// Default host-backed guest swap capacity in MiB when omitted by the user.
pub const DEFAULT_SWAP_MIB: u32 = 256;
/// Maximum allowed host-backed guest swap capacity in MiB (`16 GiB`).
pub const MAX_SWAP_MIB: u32 = 16_384;
/// Environment variable overriding guest swap capacity in MiB (must be in `256..=16384`).
pub const ENV_SWAP_MIB: &str = "NANOCELL_OS_SWAP_MIB";
/// Environment variable overriding the host cache directory for sparse swap backing files.
pub const ENV_SWAP_DIR: &str = "NANOCELL_OS_SWAP_DIR";

fn default_true() -> bool {
    true
}

/// Outer OS Sandbox backend selector.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OsSandboxBackendKind {
    /// Portable Wasm-Linux (`unkernel`) backend running a real Linux userland on Wasmtime 51.
    #[default]
    #[serde(rename = "wasm-os")]
    WasmOs,
    /// Native OS Backend (`bwrap` on Linux, `seatbelt` on macOS).
    #[serde(rename = "native")]
    Native,
    /// Automatic selection: prefers `native` when a host driver is available, falling back to
    /// `wasm-os`.
    #[serde(rename = "auto")]
    Auto,
}

impl OsSandboxBackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WasmOs => "wasm-os",
            Self::Native => "native",
            Self::Auto => "auto",
        }
    }
}

/// Concrete resolved backend selected for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolvedOsBackend {
    #[serde(rename = "wasm-os")]
    WasmOs,
    #[serde(rename = "native")]
    Native,
}

impl ResolvedOsBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WasmOs => "wasm-os",
            Self::Native => "native",
        }
    }
}

/// Platform-specific isolation mechanism used by the Native OS Backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeOsDriver {
    /// Linux `bubblewrap` (`bwrap`) user/mount/PID/IPC/UTS/net namespaces.
    Bwrap,
    /// macOS Seatbelt (`/usr/bin/sandbox-exec`) deny-by-default SBPL profile.
    Seatbelt,
}

impl NativeOsDriver {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bwrap => "bwrap",
            Self::Seatbelt => "seatbelt",
        }
    }
}

/// Driver selector accepted in [`NativeOsConfig::driver`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeOsDriverSelector {
    #[default]
    Auto,
    Bwrap,
    Seatbelt,
}

/// Persistent overlay disk setting for the Wasm-Linux (`wasm-os`) backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OsPersistSetting {
    Bool(bool),
    Path(PathBuf),
}

impl Default for OsPersistSetting {
    fn default() -> Self {
        Self::Bool(true)
    }
}

/// Configuration for the portable Wasm-Linux (`wasm-os` / `unkernel`) backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmOsConfig {
    /// Linux userland: `"debian"` (default), `"alpine"`, `"busybox"`, or a custom `.erofs`/`.ext4` path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro: Option<String>,
    /// Guest RAM in MiB (default `256` for Debian/Alpine, `128` for BusyBox).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    /// Guest vCPU count (`1..=16`, default `1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    /// Enable Cranelift guest `kwemu` JIT compilation. Default: `true`.
    #[serde(default = "default_true")]
    pub jit: bool,
    /// Persistent ext4 overlay disk stored as a compact SQLite sparse block file (`true` default
    /// for Debian/Alpine, `false` to disable, or an explicit host file path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persist: Option<OsPersistSetting>,
    /// Optional explicit local path to an `unkernel.wasm` bundle (avoids any download).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<PathBuf>,
    /// Optional explicit local path to a distro `.erofs`/`.ext4` rootfs image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro_path: Option<PathBuf>,
    /// Optional override directory for cached Wasm-Linux kernel and distro images.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro_cache_dir: Option<PathBuf>,
    /// Optional artifact mirror base URL (HTTPS or loopback HTTP) overriding upstream defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_base_url: Option<String>,
    /// When `true`, fail instead of attempting network downloads when artifacts are absent locally.
    #[serde(default)]
    pub offline: bool,
    /// Enable guest networking through the `NetworkPolicy`-enforced SLiRP NAT stack. Default: `true`.
    #[serde(default = "default_true")]
    pub network: bool,
    /// Host-backed sparse swap capacity in MiB (`256..=16384`, default `256`).
    /// Any explicit value below `256` (including `0`) is rejected with `InvalidArg`.
    /// Also configurable via `NANOCELL_OS_SWAP_MIB`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_mib: Option<u32>,
    /// Host cache directory for sparse swap backing files (defaults to `<cache_root>/swap`
    /// or `NANOCELL_OS_SWAP_DIR`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_cache_dir: Option<PathBuf>,
}

impl WasmOsConfig {
    /// Resolve the effective Linux distro identifier (`self.distro` -> `NANOCELL_OS_DISTRO` -> `"debian"`).
    pub fn effective_distro(&self) -> String {
        self.distro
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("NANOCELL_OS_DISTRO")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "debian".to_string())
    }

    /// Resolve and validate the effective host-backed swap capacity in MiB
    /// (`self.swap_mib` -> `NANOCELL_OS_SWAP_MIB` -> `DEFAULT_SWAP_MIB` (`256`)).
    ///
    /// Any explicit value below [`MIN_SWAP_MIB`] (`256`, including `0`) or above [`MAX_SWAP_MIB`]
    /// (`16384`) is rejected immediately with [`OsError::invalid_arg`].
    pub fn effective_swap_mib(&self) -> OsResult<u32> {
        self.effective_swap_mib_with(|k| std::env::var(k).ok())
    }

    fn effective_swap_mib_with<F>(&self, get_env: F) -> OsResult<u32>
    where
        F: Fn(&str) -> Option<String>,
    {
        let resolved = if let Some(explicit) = self.swap_mib {
            explicit
        } else if let Some(raw) = get_env(ENV_SWAP_MIB) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                DEFAULT_SWAP_MIB
            } else {
                trimmed.parse::<u32>().map_err(|_| {
                    OsError::invalid_arg(format!(
                        "{ENV_SWAP_MIB} must be an integer in {MIN_SWAP_MIB}..={MAX_SWAP_MIB}, got {trimmed:?}"
                    ))
                })?
            }
        } else {
            DEFAULT_SWAP_MIB
        };

        if resolved < MIN_SWAP_MIB {
            return Err(OsError::invalid_arg(format!(
                "wasmOs.swapMib must be at least {MIN_SWAP_MIB} MiB (got {resolved})"
            )));
        }
        if resolved > MAX_SWAP_MIB {
            return Err(OsError::invalid_arg(format!(
                "wasmOs.swapMib must be at most {MAX_SWAP_MIB} MiB (got {resolved})"
            )));
        }
        Ok(resolved)
    }

    /// Resolve the host cache directory for sparse swap backing files
    /// (`self.swap_cache_dir` -> `NANOCELL_OS_SWAP_DIR` -> `<cache_root>/swap`).
    pub fn effective_swap_cache_dir(&self, cache_root: &Path) -> PathBuf {
        self.effective_swap_cache_dir_with(cache_root, |k| std::env::var(k).ok())
    }

    fn effective_swap_cache_dir_with<F>(&self, cache_root: &Path, get_env: F) -> PathBuf
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(ref p) = self.swap_cache_dir {
            let s = p.to_string_lossy();
            if !s.trim().is_empty() {
                return crate::paths::expand_tilde(p);
            }
        }
        if let Some(raw) = get_env(ENV_SWAP_DIR) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return crate::paths::expand_tilde(Path::new(trimmed));
            }
        }
        cache_root.join("swap")
    }
}

impl Default for WasmOsConfig {
    fn default() -> Self {
        Self {
            distro: None,
            memory_mib: None,
            cpus: None,
            jit: true,
            persist: None,
            bundle_path: None,
            distro_path: None,
            distro_cache_dir: None,
            artifact_base_url: None,
            offline: false,
            network: true,
            swap_mib: None,
            swap_cache_dir: None,
        }
    }
}

/// Configuration for the Native OS Backend (`bwrap` / `seatbelt`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeOsConfig {
    /// Driver selection (`"auto"`, `"bwrap"`, or `"seatbelt"`). Default: `"auto"`.
    #[serde(default)]
    pub driver: NativeOsDriverSelector,
    /// Optional direct host directory to bind instead of staging VFS into a private temp mirror.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_work_dir: Option<PathBuf>,
    /// Allow outbound/inbound networking inside the native sandbox. Default: `true`.
    #[serde(default = "default_true")]
    pub network: bool,
    /// Additional host paths exposed read-only to the sandboxed process.
    #[serde(default)]
    pub extra_read_only_paths: Vec<PathBuf>,
    /// Additional host paths exposed read-write to the sandboxed process.
    #[serde(default)]
    pub extra_writable_paths: Vec<PathBuf>,
    /// Additional host paths explicitly denied/masked inside the sandbox.
    #[serde(default)]
    pub deny_paths: Vec<PathBuf>,
    /// Override path to the `bwrap` binary on Linux (default `"bwrap"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bwrap_binary: Option<PathBuf>,
    /// Override path to the `sandbox-exec` binary on macOS (default `"/usr/bin/sandbox-exec"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seatbelt_binary: Option<PathBuf>,
}

impl Default for NativeOsConfig {
    fn default() -> Self {
        Self {
            driver: NativeOsDriverSelector::Auto,
            host_work_dir: None,
            network: true,
            extra_read_only_paths: Vec::new(),
            extra_writable_paths: Vec::new(),
            deny_paths: Vec::new(),
            bwrap_binary: None,
            seatbelt_binary: None,
        }
    }
}

/// Session-level OS Sandbox configuration embedded in `SessionConfig.os`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsSandboxConfig {
    /// Master enable switch when an `os` object is supplied. Default: `true`.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// OS Sandbox backend selector (`"wasm-os"` default, `"native"`, or `"auto"`).
    #[serde(default)]
    pub backend: OsSandboxBackendKind,
    /// Optional guest mount point corresponding to the session `workDir` (defaults to `workDir`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_path: Option<String>,
    /// Optional host storage cache directory override (`<cacheDir>/os-images`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<PathBuf>,
    /// Optional host storage data directory override (`<dataDir>/os`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<PathBuf>,
    /// Wasm-Linux (`unkernel`) backend options.
    #[serde(default)]
    pub wasm_os: WasmOsConfig,
    /// Native OS (`bwrap` / `seatbelt`) backend options.
    #[serde(default)]
    pub native: NativeOsConfig,
}

impl Default for OsSandboxConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            backend: OsSandboxBackendKind::WasmOs,
            mount_path: None,
            cache_dir: None,
            data_dir: None,
            wasm_os: WasmOsConfig::default(),
            native: NativeOsConfig::default(),
        }
    }
}

/// Cranelift guest JIT telemetry snapshot for `wasm-os`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JitStatsSnapshot {
    pub enabled: bool,
    pub compiled: u64,
    pub live: u64,
    pub max_live: u64,
    pub freed: u64,
    pub failed: u64,
    pub compile_ms: f64,
    #[serde(default)]
    pub tier0_compiled: u64,
    #[serde(default)]
    pub tier1_upgraded: u64,
    #[serde(default)]
    pub cache_hits: u64,
    #[serde(default)]
    pub disk_cache_hits: u64,
    #[serde(default)]
    pub tier1_queue_depth: u64,
    #[serde(default)]
    pub tier1_dropped: u64,
    #[serde(default)]
    pub tier1_deduped: u64,
    #[serde(default)]
    pub negative_cache_hits: u64,
}

/// Lifecycle control actions accepted by `nanocell_session_os_control`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsControlAction {
    Status,
    Boot,
    Stop,
    Warmup,
}

/// Request payload for `nanocell_session_os_control`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsControlRequest {
    pub action: OsControlAction,
}

/// Runtime status returned by `nanocell_session_os_control`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsSandboxStatus {
    pub enabled: bool,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<ResolvedOsBackend>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver: Option<NativeOsDriver>,
    pub booted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distro: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jit: Option<JitStatsSnapshot>,
}

/// Process-wide OS Sandbox capabilities reported in `nanocell_ffi_capabilities_json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsCapabilitiesInfo {
    pub backends: Vec<String>,
    pub native_driver: Option<String>,
    pub jit: bool,
    pub host_shell_bridge: Vec<String>,
}

/// Effective filesystem capability policy passed to OS Sandbox backends.
#[derive(Debug, Clone)]
pub struct OsFsPolicy {
    pub default_access: FsAccessLevel,
    pub rules: Vec<FsPolicyRule>,
}

impl Default for OsFsPolicy {
    fn default() -> Self {
        Self {
            default_access: FsAccessLevel::Rw,
            rules: Vec::new(),
        }
    }
}

/// Command input for an OS Sandbox execution.
#[derive(Debug, Clone)]
pub enum OsCommand {
    /// Raw shell script string (executed via `/bin/bash -c` or `/bin/sh -c`).
    Shell(String),
    /// Raw shell script string together with POSIX positional arguments (`$1`, `$2`, ...).
    ShellWithArgs { script: String, args: Vec<String> },
    /// Explicit executable + arguments vector (bypassing shell interpolation).
    Argv(Vec<String>),
}

/// Execution request delivered to an OS Sandbox backend.
pub struct OsExecRequest {
    pub command: OsCommand,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub stdin: Vec<u8>,
    pub timeout_ms: Option<u64>,
    pub max_output_bytes: usize,
    pub capture_output: bool,
    pub atomic: bool,
    pub rollback_on_non_zero_exit: bool,
    pub fs_policy: OsFsPolicy,
    pub network_policy: Arc<NetworkPolicy>,
    pub abort_flag: Option<Arc<AtomicBool>>,
    pub on_stdout_chunk: Option<OutputChunkCallback>,
    pub on_stderr_chunk: Option<OutputChunkCallback>,
    pub cli_handler: Option<HostCommandHandler>,
    pub cli_commands: Vec<String>,
}

/// Binary-safe execution result returned by an OS Sandbox backend.
#[derive(Debug, Clone)]
pub struct OsExecOutput {
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub aborted: bool,
    pub duration_ms: f64,
    pub network_blocked_count: usize,
    pub network_blocked_targets: Vec<String>,
}

/// Error kind returned by `nanocell-os`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsErrorKind {
    Unavailable,
    InvalidArg,
    Runtime,
}

/// Structured error type produced by `nanocell-os`.
#[derive(Debug, Clone)]
pub struct OsError {
    pub kind: OsErrorKind,
    pub code: String,
    pub message: String,
}

impl OsError {
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: OsErrorKind::Unavailable,
            code: "OS_SANDBOX_UNAVAILABLE".to_string(),
            message: message.into(),
        }
    }

    pub fn invalid_arg(message: impl Into<String>) -> Self {
        Self {
            kind: OsErrorKind::InvalidArg,
            code: "INVALID_ARG".to_string(),
            message: message.into(),
        }
    }

    pub fn runtime(message: impl Into<String>) -> Self {
        Self {
            kind: OsErrorKind::Runtime,
            code: "RUNTIME_ERR".to_string(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for OsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for OsError {}

pub type OsResult<T> = Result<T, OsError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_os_config_swap_defaults_and_validation() {
        let cfg = WasmOsConfig::default();
        assert_eq!(cfg.swap_mib, None);
        assert_eq!(cfg.swap_cache_dir, None);
        assert_eq!(
            cfg.effective_swap_mib_with(|_| None).unwrap(),
            DEFAULT_SWAP_MIB
        );
        assert_eq!(
            cfg.effective_swap_cache_dir_with(Path::new("/var/cache/nc"), |_| None),
            PathBuf::from("/var/cache/nc/swap")
        );

        let custom = WasmOsConfig {
            swap_mib: Some(512),
            swap_cache_dir: Some(PathBuf::from("/tmp/nc-swap")),
            ..WasmOsConfig::default()
        };
        assert_eq!(custom.effective_swap_mib_with(|_| None).unwrap(), 512);
        assert_eq!(
            custom.effective_swap_cache_dir_with(Path::new("/var/cache/nc"), |_| None),
            PathBuf::from("/tmp/nc-swap")
        );

        // Explicit values < 256 (including 0, 64, 128, 255) or > 16384 MUST be rejected.
        for bad in [0u32, 1, 64, 128, 255, MAX_SWAP_MIB + 1] {
            let bad_cfg = WasmOsConfig {
                swap_mib: Some(bad),
                ..WasmOsConfig::default()
            };
            let err = bad_cfg.effective_swap_mib_with(|_| None).unwrap_err();
            assert_eq!(err.kind, OsErrorKind::InvalidArg);
        }

        // Environment variable overrides work and also enforce >= 256.
        let env_ok = WasmOsConfig::default()
            .effective_swap_mib_with(|k| (k == ENV_SWAP_MIB).then(|| "1024".to_string()))
            .unwrap();
        assert_eq!(env_ok, 1024);

        let env_bad = WasmOsConfig::default()
            .effective_swap_mib_with(|k| (k == ENV_SWAP_MIB).then(|| "128".to_string()))
            .unwrap_err();
        assert_eq!(env_bad.kind, OsErrorKind::InvalidArg);

        let env_dir = WasmOsConfig::default().effective_swap_cache_dir_with(
            Path::new("/var/cache/nc"),
            |k| (k == ENV_SWAP_DIR).then(|| "/tmp/env-swap".to_string()),
        );
        assert_eq!(env_dir, PathBuf::from("/tmp/env-swap"));
    }

    #[cfg(feature = "wasm-os")]
    #[test]
    fn wasm_os_config_swap_serde_backwards_compatible() {
        let legacy: WasmOsConfig = serde_json::from_str(r#"{"distro":"alpine"}"#).unwrap();
        assert_eq!(legacy.swap_mib, None);
        assert_eq!(legacy.swap_cache_dir, None);

        let s_default = serde_json::to_string(&WasmOsConfig::default()).unwrap();
        assert!(!s_default.contains("swapMib"));
        assert!(!s_default.contains("swapCacheDir"));

        let custom = WasmOsConfig {
            swap_mib: Some(512),
            swap_cache_dir: Some(PathBuf::from("/tmp/nc-swap")),
            ..WasmOsConfig::default()
        };
        let s_custom = serde_json::to_string(&custom).unwrap();
        assert!(s_custom.contains("\"swapMib\":512"));
        assert!(s_custom.contains("\"swapCacheDir\":\"/tmp/nc-swap\""));
        let roundtrip: WasmOsConfig = serde_json::from_str(&s_custom).unwrap();
        assert_eq!(roundtrip.swap_mib, Some(512));
        assert_eq!(roundtrip.swap_cache_dir, Some(PathBuf::from("/tmp/nc-swap")));
    }
}
