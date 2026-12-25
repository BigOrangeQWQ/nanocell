//! Configuration, request, response, and file-seeding data types for [`crate::NanocellRuntime`]
//! and [`crate::NanocellSession`].

use std::collections::BTreeMap;
use std::path::PathBuf;

use nanocell_engine::NetworkPolicy;
use nanocell_os::OsSandboxConfig;
use nanocell_vfs::{FsAccessLevel, FsPolicyRule, VfsQuota};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::mount::MountSpec;

fn default_true() -> bool {
    true
}

fn default_work_dir() -> String {
    "/work".to_string()
}

fn default_home_dir() -> String {
    "/root".to_string()
}

fn default_rw() -> FsAccessLevel {
    FsAccessLevel::Rw
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn deserialize_exec_runtime<'de, D>(deserializer: D) -> Result<ExecRuntime, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<ExecRuntime>::deserialize(deserializer)?.unwrap_or_default())
}

/// Target runtime requested for a sandbox execution.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecRuntime {
    /// Automatic selection (defaults to WASI Bash; routes/escalates to OS Sandbox when enabled).
    #[default]
    Auto,
    /// QuickJS-NG with Oxc TypeScript type stripping.
    Ts,
    /// QuickJS-NG plain JavaScript.
    Js,
    /// Monty Python 3 micro-VM.
    Py,
    /// Wasmtime WASI 0.3 Brush Bash + Rust CLI toolbox.
    Bash,
    /// Optional outer OS Sandbox (`wasm-os` or `native`).
    Os,
}

/// Backing store for a session's root VFS.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VfsBackend {
    #[default]
    Sqlite,
    Memory,
}

/// Filesystem capability policy (`PolicyVfs`) rules and default access level.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FsPolicyConfig {
    #[serde(default)]
    pub rules: Vec<FsPolicyRule>,
    #[serde(default = "default_rw")]
    pub default_access: FsAccessLevel,
}

impl Default for FsPolicyConfig {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            default_access: FsAccessLevel::Rw,
        }
    }
}

/// Virtual device (`/dev/*`) configuration for a session.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionDevicesConfig {
    /// Optional deterministic SplitMix64 seed for `/dev/urandom` and `/dev/random`.
    #[serde(default)]
    pub random_seed: Option<u64>,
}

/// Content encoding accepted by [`SeedFileInput::Detailed`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SeedEncoding {
    #[default]
    Utf8,
    Base64,
}

/// Single file entry accepted by `SessionConfig.files` and `NanocellSession::vfs_seed`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SeedFileInput {
    Text(String),
    Detailed {
        content: String,
        #[serde(default)]
        encoding: SeedEncoding,
        #[serde(default)]
        mode: Option<u32>,
    },
}

impl SeedFileInput {
    /// Decode file bytes and return `(bytes, optional_mode)`.
    pub fn into_bytes_and_mode(self) -> CoreResult<(Vec<u8>, Option<u32>)> {
        match self {
            Self::Text(s) => Ok((s.into_bytes(), None)),
            Self::Detailed {
                content,
                encoding,
                mode,
            } => {
                let bytes = match encoding {
                    SeedEncoding::Utf8 => content.into_bytes(),
                    SeedEncoding::Base64 => decode_base64(&content)?,
                };
                Ok((bytes, mode.filter(|&m| m != 0)))
            }
        }
    }
}

/// Request payload for bulk file seeding (`NanocellSession::vfs_seed`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeedFilesRequest {
    #[serde(default)]
    pub base_dir: Option<String>,
    #[serde(default = "default_true")]
    pub privileged: bool,
    #[serde(default)]
    pub files: BTreeMap<String, SeedFileInput>,
}

impl Default for SeedFilesRequest {
    fn default() -> Self {
        Self {
            base_dir: None,
            privileged: true,
            files: BTreeMap::new(),
        }
    }
}

/// Process-wide configuration for [`crate::NanocellRuntime`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeConfig {
    /// Directory containing `brush.wasm` and WASI 0.3 toolbox `.wasm` files.
    pub wasm_dir: Option<PathBuf>,
    /// Enable on-disk Cranelift AOT `.cwasm` cache. Default: `true`.
    #[serde(default = "default_true")]
    pub aot_cache: bool,
    /// Optional custom AOT cache directory.
    pub aot_cache_dir: Option<PathBuf>,
    /// Epoch ticker interval in milliseconds for hard timeouts. Default: `10`.
    #[serde(default)]
    pub epoch_tick_ms: Option<u64>,
    /// Shared elastic memory pool ceiling across all concurrent WASI stores in bytes.
    /// Default: `512 MiB`.
    #[serde(default)]
    pub total_memory_limit_bytes: Option<usize>,
    /// Default Wasm linear memory limit in bytes per WASI store (derived from the elastic pool,
    /// default `256 MiB`).
    pub default_memory_limit_bytes: Option<usize>,
    /// Enable Wasmtime's pooling allocator for sub-millisecond instance reuse. Default: `false`.
    #[serde(default)]
    pub pooling_allocator: Option<bool>,
    /// Toolbox `.wasm` components or embedded interpreters (`"monty"`, `"quickjs"`) to disable.
    #[serde(default)]
    pub disabled_wasm: Vec<String>,
    /// Optional Tokio worker thread count (defaults to `max(cpus / 2, 1)`).
    pub worker_threads: Option<usize>,
    /// Optional root directory for staged external tool temporary directories.
    pub staging_root: Option<PathBuf>,
    /// Remove stale `nanocell-stage-*` subdirectories under `staging_root` on runtime startup.
    /// Default: `false`.
    #[serde(default)]
    pub clean_staging_root_on_start: bool,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            wasm_dir: None,
            aot_cache: true,
            aot_cache_dir: None,
            epoch_tick_ms: None,
            total_memory_limit_bytes: None,
            default_memory_limit_bytes: None,
            pooling_allocator: None,
            disabled_wasm: Vec::new(),
            worker_threads: None,
            staging_root: None,
            clean_staging_root_on_start: false,
        }
    }
}

/// Process-wide runtime telemetry snapshot returned by [`crate::NanocellRuntime::stats`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStats {
    /// Configured shared elastic memory pool ceiling in bytes.
    pub total_memory_limit_bytes: usize,
    /// Configured default per-store Wasm linear memory limit in bytes.
    pub default_memory_limit_bytes: usize,
    /// Bytes currently claimed across all live WASI stores (0 when idle).
    pub memory_used_bytes: usize,
}

/// Per-session sandbox workspace configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionConfig {
    /// Root VFS backing store (`"sqlite"` default or `"memory"`).
    #[serde(default)]
    pub vfs_backend: VfsBackend,
    /// SQLite backing file path, or `None` / `":memory:"` for in-memory workspace.
    pub sqlite_filename: Option<String>,
    /// Working directory inside the VFS. Default: `"/work"`.
    #[serde(default = "default_work_dir")]
    pub work_dir: String,
    /// Home directory (`$HOME` / `~`) inside the VFS; PTC `.d.ts`/`.pyi` stubs are virtually
    /// mounted read-only at `<homeDir>/nanocell/tools`. Default: `"/root"`.
    #[serde(default = "default_home_dir")]
    pub home_dir: String,
    /// Optional default IANA timezone (e.g. `"Asia/Shanghai"`, `"UTC"`, `"+08:00"`) injected as
    /// `TZ` for executions unless overridden per-call in `env`. Defaults to host local timezone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Default environment variables injected into every execution unless overridden per-call.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional VFS storage quota (max total bytes, max files, max single file size).
    pub quota: Option<VfsQuota>,
    /// Optional declarative mounts attached on startup.
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    /// Optional initial files seeded into the VFS on startup using privileged access.
    #[serde(default)]
    pub files: BTreeMap<String, SeedFileInput>,
    /// Optional structured filesystem capability policy (`defaultAccess` + `rules`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_policy: Option<FsPolicyConfig>,
    /// Outbound network access control policy.
    #[serde(default)]
    pub network_policy: NetworkPolicy,
    /// Virtual device configuration (`/dev/*`), including optional deterministic `randomSeed`.
    #[serde(default)]
    pub devices: SessionDevicesConfig,
    /// Whether embedded interpreters (`python3`/`python`, `node`/`qjs`/`js`/`ts`/`tsx`)
    /// are active in Bash pipelines. Default: `true`.
    #[serde(default = "default_true")]
    pub register_shell_interpreters: bool,
    /// Execution memory limit in bytes (default 32 MiB for QuickJS/Monty, 256 MiB for WASI).
    pub memory_limit_bytes: Option<usize>,
    /// Default stdout/stderr output capture limit in bytes. Default: 256 KiB.
    pub max_output_bytes: Option<usize>,
    /// Maximum open WASI filesystem descriptors per shell execution.
    #[serde(default)]
    pub max_open_handles: Option<usize>,
    /// Maximum concurrent in-flight PTC host tool calls per session. Default: 8.
    #[serde(default)]
    pub max_concurrent_ptc: Option<usize>,
    /// Default maximum binary input size in bytes for PTC tools when a tool spec leaves
    /// `maxBinaryInputBytes` unset. Default: 16 MiB.
    #[serde(default)]
    pub max_ptc_binary_input_bytes: Option<usize>,
    /// Optional initial pre-registered PTC tools (`preset: true`, excluded from call counting
    /// and always expanded first in `ptc.all()`). Accepts any JSON tool/MCP format supported by
    /// [`crate::parse_ptc_tools_value`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_ptc_tools: Option<serde_json::Value>,
    /// Optional host directory mounted read-only at `/usr/lib/nanocell/ext/js` for QuickJS
    /// module extensions/overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_js_stdlib_dir: Option<PathBuf>,
    /// Optional host directory mounted read-only at `/usr/lib/nanocell/ext/py` for Monty
    /// module extensions/overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_py_stdlib_dir: Option<PathBuf>,
    /// Optional outer OS Sandbox configuration (`None` or `{ enabled: false }` keeps OS Sandbox
    /// disabled with zero startup overhead).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<OsSandboxConfig>,
}

impl SessionConfig {
    /// Resolve the effective filesystem capability policy (defaults to unrestricted `rw`).
    pub fn effective_fs_policy(&self) -> FsPolicyConfig {
        self.fs_policy.clone().unwrap_or_default()
    }
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            vfs_backend: VfsBackend::Sqlite,
            sqlite_filename: None,
            work_dir: default_work_dir(),
            home_dir: default_home_dir(),
            timezone: None,
            env: BTreeMap::new(),
            quota: None,
            mounts: Vec::new(),
            files: BTreeMap::new(),
            fs_policy: None,
            network_policy: NetworkPolicy::default(),
            devices: SessionDevicesConfig::default(),
            register_shell_interpreters: true,
            memory_limit_bytes: None,
            max_output_bytes: None,
            max_open_handles: None,
            max_concurrent_ptc: None,
            max_ptc_binary_input_bytes: None,
            preset_ptc_tools: None,
            extra_js_stdlib_dir: None,
            extra_py_stdlib_dir: None,
            os: None,
        }
    }
}

/// Optional QuickJS-specific overrides on [`SessionExecRequest`].
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionQuickJsOptions {
    #[serde(default)]
    pub max_stack_size_bytes: Option<usize>,
    #[serde(default)]
    pub wrap_async_iife: Option<bool>,
}

/// Optional Monty-specific overrides on [`SessionExecRequest`].
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionMontyOptions {
    #[serde(default)]
    pub max_recursion_depth: Option<usize>,
    #[serde(default)]
    pub inputs_json: Option<String>,
}

/// Request payload for [`crate::NanocellSession::exec`] and [`crate::NanocellSession::exec_raw`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionExecRequest {
    pub code: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_exec_runtime")]
    pub runtime: ExecRuntime,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub memory_limit_bytes: Option<usize>,
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    #[serde(default)]
    pub max_open_handles: Option<usize>,
    #[serde(default)]
    pub atomic: bool,
    #[serde(default)]
    pub rollback_on_non_zero_exit: bool,
    /// When `false`, skip buffering stdout/stderr in the final result while still invoking
    /// streaming callbacks. Default: `true`.
    #[serde(default = "default_true")]
    pub capture_output: bool,
    #[serde(default)]
    pub filename: Option<String>,
    /// Zero-copy per-execution filesystem policy override applied only to this execution.
    #[serde(default)]
    pub fs_policy_override: Option<FsPolicyConfig>,
    /// Optional per-execution outbound network policy override.
    #[serde(default)]
    pub network_policy_override: Option<NetworkPolicy>,
    #[serde(default)]
    pub quickjs: Option<SessionQuickJsOptions>,
    #[serde(default)]
    pub monty: Option<SessionMontyOptions>,
    /// Allow automatic Core Sandbox -> OS Sandbox routing/escalation when a POSIX OS Sandbox
    /// backend is enabled. Default: `true`.
    #[serde(default = "default_true")]
    pub fallback_to_os: bool,
}

impl Default for SessionExecRequest {
    fn default() -> Self {
        Self {
            code: String::new(),
            args: Vec::new(),
            runtime: ExecRuntime::Auto,
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: None,
            memory_limit_bytes: None,
            max_output_bytes: None,
            max_open_handles: None,
            atomic: false,
            rollback_on_non_zero_exit: false,
            capture_output: true,
            filename: None,
            fs_policy_override: None,
            network_policy_override: None,
            quickjs: None,
            monty: None,
            fallback_to_os: true,
        }
    }
}

/// Structured execution metadata (excluding raw `stdout_bytes` and `stderr_bytes`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionExecMeta {
    pub runtime: String,
    pub exit_code: i32,
    pub value_json: Option<String>,
    pub error: Option<String>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub aborted: bool,
    pub duration_ms: f64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub peak_open_handles: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub leaked_handles_after_teardown: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub network_blocked_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_blocked_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalated_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
}

/// Binary-safe three-channel execution result returned by [`crate::NanocellSession::exec_raw`].
#[derive(Debug, Clone)]
pub struct SessionExecRawResult {
    pub meta: SessionExecMeta,
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
}

/// Unified UTF-8 execution result across Core Sandbox (`ts`, `js`, `py`, `bash`) and
/// OS Sandbox (`os`) runtimes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionExecResult {
    pub runtime: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub value_json: Option<String>,
    pub error: Option<String>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub aborted: bool,
    pub duration_ms: f64,
    /// Total outbound requests blocked by [`NetworkPolicy`] during this execution.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub network_blocked_count: usize,
    /// Deduplicated summary (capped at 32 entries) of destinations blocked by [`NetworkPolicy`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_blocked_targets: Vec<String>,
    /// Optional structured Core Sandbox -> OS Sandbox escalation hint when execution failed
    /// due to an unsupported command, flag, protocol, or language feature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_hint: Option<String>,
    /// Core Sandbox runtime that triggered automatic escalation (`"bash"`, `"ts"`, `"js"`, or `"py"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalated_from: Option<String>,
    /// Optional POSIX termination signal number when terminated by a signal in the OS Sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
}

/// Minimal strict RFC 4648 base64 decoder (ignores ASCII whitespace) for seeded binary files.
pub fn decode_base64(input: &str) -> CoreResult<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if !cleaned.len().is_multiple_of(4) {
        return Err(CoreError::invalid_arg("invalid base64 length"));
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for (chunk_idx, chunk) in cleaned.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (chunk_idx + 1) * 4 == cleaned.len();
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        let pad_c = chunk[2] == b'=';
        let pad_d = chunk[3] == b'=';
        if (pad_c || pad_d) && !is_last {
            return Err(CoreError::invalid_arg("unexpected base64 padding before end"));
        }
        if pad_c && !pad_d {
            return Err(CoreError::invalid_arg("malformed base64 padding"));
        }
        out.push((a << 2) | (b >> 4));
        if !pad_c {
            let c = b64_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if !pad_d {
                let d = b64_val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

fn b64_val(byte: u8) -> CoreResult<u8> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(CoreError::invalid_arg(format!(
            "invalid base64 character 0x{byte:02x}"
        ))),
    }
}
