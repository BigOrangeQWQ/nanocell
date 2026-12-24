//! Sandboxed Python `subprocess` native bridge (`_nanocell_subprocess`) for Monty.
//!
//! Executes child commands strictly inside Nanocell's WASI 0.3 `NanocellEngine` (Brush Bash +
//! WASI toolbox + native builtins + embedded `python3`/`node` bridges), sharing the exact same
//! `SharedVfs` / `PolicyVfs`, `NetworkPolicy`, `NetworkBlockTracker`, deadline, and abort signal.
//! Never spawns host OS processes.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use monty_types::{ExtFunctionResult, MontyObject, MontyUuid};
use nanocell_engine::{
    DevicePolicyChecker, ExecOptions, HostCommandHandler, NanocellEngine, NetworkBlockTracker,
    NetworkDeniedReason, NetworkPolicy, SharedVfs,
};
use nanocell_vfs::{FileType, VfsErrorCode, VirtualDeviceRegistry};

use crate::in_process::{ScriptAbortHandle, resolve_vfs_path};
use crate::ptc::PtcRenderedCatalog;
use crate::shell_bridge::{
    PYTHON_BRIDGE_COMMANDS, QUICKJS_BRIDGE_COMMANDS, ShellBridgeConfig, ShellBridgeExtra,
    build_shell_interpreter_overrides_with_extra,
};

const SUBPROCESS_BRIDGE_UUID: MontyUuid =
    MontyUuid::from_u128(0x4e414e4f_43454c4c_53554250_524f4301);

/// Maximum nested `subprocess` depth (e.g. `python3 -> subprocess -> python3 -> ...`)
/// to prevent runaway recursive spawning inside the sandbox.
pub const DEFAULT_MAX_SUBPROCESS_DEPTH: usize = 8;

/// Request passed from Monty's `_nanocell_subprocess.run()` to the sandbox subprocess runner.
#[derive(Debug, Clone)]
pub struct SubprocessRequest {
    pub args: Vec<String>,
    pub shell: bool,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub stdin: Vec<u8>,
    pub timeout_ms: Option<u64>,
    pub merge_stderr: bool,
}

/// Result returned by the sandbox subprocess runner back to Monty's `subprocess` module.
#[derive(Debug, Clone)]
pub struct SubprocessResponse {
    pub returncode: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    /// Set when `shell=False` and the target command/executable does not exist in the sandbox.
    pub not_found: Option<String>,
    /// Set when `cwd` exists as a non-directory (`NotADirectoryError`).
    pub not_a_dir: Option<String>,
    /// Set on permission denied (`PermissionError`).
    pub permission_denied: Option<String>,
}

pub type SubprocessFuture =
    Pin<Box<dyn Future<Output = Result<SubprocessResponse, String>> + Send>>;

pub type SubprocessHandler =
    Arc<dyn Fn(SubprocessRequest) -> SubprocessFuture + Send + Sync>;

/// Build the native `_nanocell_subprocess` host-bridge module exposing `_nanocell_subprocess.run`.
pub fn build_native_py_subprocess_bridge_module() -> ExtFunctionResult {
    MontyObject::module(
        "_nanocell_subprocess",
        SUBPROCESS_BRIDGE_UUID,
        [(
            MontyObject::string("run"),
            MontyObject::function("_nanocell_subprocess_run", None),
        )],
    )
    .into()
}

/// POSIX single-quote a shell token safely (handles embedded single quotes and special chars).
fn shell_quote_posix(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Full execution policy & runtime context propagated into sandboxed Python `subprocess` calls.
#[derive(Clone)]
pub struct EngineSubprocessContext {
    pub engine: Weak<NanocellEngine>,
    pub vfs: SharedVfs,
    pub network_policy: Arc<NetworkPolicy>,
    pub network_blocks: Option<Arc<NetworkBlockTracker>>,
    pub parent_abort: Arc<AtomicBool>,
    pub parent_abort_handle: Option<ScriptAbortHandle>,
    pub parent_deadline: Option<Instant>,
    pub max_output_bytes: usize,
    pub max_open_handles: Option<usize>,
    pub memory_limit_bytes: Option<usize>,
    pub device_policy: Option<DevicePolicyChecker>,
    pub devices: Option<Arc<VirtualDeviceRegistry>>,
    pub host_handler: Option<HostCommandHandler>,
    pub cli_commands: Vec<String>,
    pub bridge_cfg: Option<ShellBridgeConfig>,
    pub ptc_catalog: Option<Arc<PtcRenderedCatalog>>,
    pub enable_python: bool,
    pub enable_js: bool,
    pub register_shell_interpreters: bool,
    pub depth: usize,
}

fn parse_blocked_entry(entry: &str, allow_network: bool) -> (&str, NetworkDeniedReason) {
    let Some((target, rest)) = entry.split_once(" (") else {
        let reason = if allow_network {
            NetworkDeniedReason::NotAllowlisted(entry.to_string())
        } else {
            NetworkDeniedReason::NetworkDisabled
        };
        return (entry, reason);
    };
    let reason_str = rest.strip_suffix(')').unwrap_or(rest);
    let reason = if reason_str == "outbound network access is disabled" {
        NetworkDeniedReason::NetworkDisabled
    } else if let Some(host) = reason_str
        .strip_prefix("domain '")
        .and_then(|s| s.strip_suffix("' is denied by network policy"))
    {
        NetworkDeniedReason::DeniedDomain(host.to_string())
    } else if let Some(ip_str) = reason_str
        .strip_prefix("IP '")
        .and_then(|s| s.strip_suffix("' is denied by network policy"))
        && let Ok(ip) = ip_str.parse::<IpAddr>()
    {
        NetworkDeniedReason::DeniedCidr(ip)
    } else if let Some(ip_str) = reason_str
        .strip_prefix("private or reserved IP '")
        .and_then(|s| s.strip_suffix("' is blocked by network policy"))
        && let Ok(ip) = ip_str.parse::<IpAddr>()
    {
        NetworkDeniedReason::PrivateOrReservedIp(ip)
    } else if let Some(dest) = reason_str
        .strip_prefix("destination '")
        .and_then(|s| s.strip_suffix("' is not in network policy allowlist"))
    {
        NetworkDeniedReason::NotAllowlisted(dest.to_string())
    } else if allow_network {
        NetworkDeniedReason::NotAllowlisted(target.to_string())
    } else {
        NetworkDeniedReason::NetworkDisabled
    };
    (target, reason)
}

/// Build a `SubprocessHandler` backed by `NanocellEngine` + `SharedVfs`.
#[allow(clippy::too_many_arguments)]
pub fn make_engine_subprocess_handler(
    engine: Weak<NanocellEngine>,
    vfs: SharedVfs,
    network_policy: Arc<NetworkPolicy>,
    network_blocks: Option<Arc<NetworkBlockTracker>>,
    parent_abort: Arc<AtomicBool>,
    parent_deadline: Option<Instant>,
    max_output_bytes: usize,
    bridge_cfg: Option<ShellBridgeConfig>,
    enable_python: bool,
    enable_js: bool,
    depth: usize,
) -> SubprocessHandler {
    make_engine_subprocess_handler_with_context(EngineSubprocessContext {
        engine,
        vfs,
        network_policy,
        network_blocks,
        parent_abort,
        parent_abort_handle: None,
        parent_deadline,
        max_output_bytes,
        max_open_handles: None,
        memory_limit_bytes: None,
        device_policy: None,
        devices: None,
        host_handler: None,
        cli_commands: Vec::new(),
        bridge_cfg,
        ptc_catalog: None,
        enable_python,
        enable_js,
        register_shell_interpreters: true,
        depth,
    })
}

/// Build a `SubprocessHandler` backed by `NanocellEngine` + `SharedVfs`, preserving full
/// device policy, virtual devices, host CLI handlers, resource limits, and interpreter masks.
pub fn make_engine_subprocess_handler_with_context(
    ctx: EngineSubprocessContext,
) -> SubprocessHandler {
    let ctx = Arc::new(ctx);
    Arc::new(move |req: SubprocessRequest| {
        let ctx = Arc::clone(&ctx);

        Box::pin(async move {
            if ctx.depth >= DEFAULT_MAX_SUBPROCESS_DEPTH {
                return Err(format!(
                    "maximum sandbox subprocess nesting depth ({DEFAULT_MAX_SUBPROCESS_DEPTH}) exceeded"
                ));
            }
            let Some(engine) = ctx.engine.upgrade() else {
                return Err("sandbox engine is no longer available".to_string());
            };
            if ctx.parent_abort.load(Ordering::Relaxed) {
                return Err("execution aborted".to_string());
            }

            // Validate `cwd` inside the VFS so bad working directories raise Python FileNotFoundError / NotADirectoryError.
            let norm_cwd = resolve_vfs_path("/", &req.cwd).map_err(|e| e.message)?;
            {
                let mut guard = ctx
                    .vfs
                    .lock()
                    .map_err(|_| "VFS lock poisoned".to_string())?;
                match guard.stat(&norm_cwd) {
                    Ok(st) if st.file_type != FileType::Dir => {
                        return Ok(SubprocessResponse {
                            returncode: 1,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            timed_out: false,
                            not_found: None,
                            not_a_dir: Some(norm_cwd),
                            permission_denied: None,
                        });
                    }
                    Ok(_) => {}
                    Err(e) if e.code == VfsErrorCode::Enoent => {
                        return Ok(SubprocessResponse {
                            returncode: 1,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            timed_out: false,
                            not_found: Some(norm_cwd),
                            not_a_dir: None,
                            permission_denied: None,
                        });
                    }
                    Err(e) if e.code == VfsErrorCode::Eacces => {
                        return Ok(SubprocessResponse {
                            returncode: 1,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            timed_out: false,
                            not_found: None,
                            not_a_dir: None,
                            permission_denied: Some(norm_cwd),
                        });
                    }
                    Err(e) => return Err(e.message),
                }
            }

            // Build effective script + positional args for Brush Bash.
            let prog_name = req.args.first().cloned().unwrap_or_default();
            let (script, extra_shell_args) = if req.shell {
                let raw_cmd = req.args.first().cloned().unwrap_or_default();
                let base_script = if req.args.len() > 1 {
                    // POSIX `sh -c cmd arg0 arg1 ...`: preserve `$0` (`args[1]`) and
                    // positional parameters (`$1`, `$2`, ...).
                    let mut sh_cmd = vec!["sh".to_string(), "-c".to_string(), raw_cmd];
                    sh_cmd.extend(req.args[1..].iter().cloned());
                    sh_cmd
                        .iter()
                        .map(|a| shell_quote_posix(a))
                        .collect::<Vec<_>>()
                        .join(" ")
                } else {
                    raw_cmd
                };
                // Emit two newlines before `}` so a trailing backslash `\` in `base_script`
                // cannot escape the newline before `}` and trigger a shell syntax error.
                let script = if req.merge_stderr {
                    format!("{{ {base_script}\n\n}} 2>&1")
                } else {
                    base_script
                };
                (script, Vec::new())
            } else {
                if req.args.is_empty() {
                    return Err("subprocess args must not be empty".to_string());
                }
                let quoted = req
                    .args
                    .iter()
                    .map(|a| shell_quote_posix(a))
                    .collect::<Vec<_>>()
                    .join(" ");
                let script = if req.merge_stderr {
                    format!("{quoted} 2>&1")
                } else {
                    quoted
                };
                (script, Vec::new())
            };

            // Compute effective timeout bounded by both `req.timeout_ms` and `parent_deadline`.
            let parent_rem_ms = ctx.parent_deadline.map(|dl| {
                dl.saturating_duration_since(Instant::now())
                    .as_millis() as u64
            });
            if parent_rem_ms == Some(0) {
                return Ok(SubprocessResponse {
                    returncode: -9,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: true,
                    not_found: None,
                    not_a_dir: None,
                    permission_denied: None,
                });
            }
            let effective_timeout_ms = match (req.timeout_ms, parent_rem_ms) {
                (Some(r), Some(p)) => Some(r.min(p).max(1)),
                (Some(r), None) => Some(r.max(1)),
                (None, Some(p)) => Some(p.max(1)),
                (None, None) => Some(60_000),
            };

            // Wire child abort handle to parent abort signal while running (zero-polling via Notify when available).
            let child_abort = engine.create_abort_handle();
            let abort_watcher_stop = Arc::new(AtomicBool::new(false));
            let watcher = if let Some(ref parent_ah) = ctx.parent_abort_handle {
                let parent_ah = parent_ah.clone();
                let child_abort = child_abort.clone();
                tokio::spawn(async move {
                    parent_ah.cancelled().await;
                    child_abort.abort();
                })
            } else {
                let parent_abort = Arc::clone(&ctx.parent_abort);
                let child_abort = child_abort.clone();
                let stop = Arc::clone(&abort_watcher_stop);
                tokio::spawn(async move {
                    while !stop.load(Ordering::Relaxed) {
                        if parent_abort.load(Ordering::Relaxed) {
                            child_abort.abort();
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                })
            };

            let mut native_commands = std::collections::HashMap::new();
            let effective_py = ctx.register_shell_interpreters && ctx.enable_python;
            let effective_js = ctx.register_shell_interpreters && ctx.enable_js;

            // Explicitly mask disabled interpreters with `None` so they cannot fall back
            // to engine-global registry entries.
            if !effective_py {
                for &cmd in PYTHON_BRIDGE_COMMANDS {
                    native_commands.insert(cmd.to_string(), None);
                }
            }
            if !effective_js {
                for &cmd in QUICKJS_BRIDGE_COMMANDS {
                    native_commands.insert(cmd.to_string(), None);
                }
            }
            // Host-registered CLI commands take precedence over embedded interpreter names.
            for cmd in &ctx.cli_commands {
                if PYTHON_BRIDGE_COMMANDS.contains(&cmd.as_str())
                    || QUICKJS_BRIDGE_COMMANDS.contains(&cmd.as_str())
                {
                    native_commands.insert(cmd.clone(), None);
                }
            }

            let mut next_bridge = ctx.bridge_cfg.clone().unwrap_or_default();
            next_bridge.engine = Some(Arc::downgrade(&engine));
            next_bridge.subprocess_depth = ctx.depth + 1;
            let extra = ShellBridgeExtra {
                enable_python: ctx.enable_python,
                enable_js: ctx.enable_js,
                register_shell_interpreters: ctx.register_shell_interpreters,
                host_handler: ctx.host_handler.clone(),
                cli_commands: ctx.cli_commands.clone(),
                ptc_catalog: ctx.ptc_catalog.clone(),
            };
            let overrides = build_shell_interpreter_overrides_with_extra(next_bridge, extra);
            for (cmd, handler) in overrides {
                native_commands.entry(cmd).or_insert(handler);
            }

            let allow_network = ctx.network_policy.allow_network;
            let mut exec_opts = ExecOptions {
                args: extra_shell_args,
                cwd: norm_cwd,
                env: req.env,
                stdin: req.stdin,
                timeout_ms: effective_timeout_ms,
                max_output_bytes: ctx.max_output_bytes,
                memory_limit_bytes: ctx.memory_limit_bytes,
                devices: ctx.devices.clone(),
                device_policy: ctx.device_policy.clone(),
                host_handler: ctx.host_handler.clone(),
                allow_network,
                network_policy: Some(Arc::clone(&ctx.network_policy)),
                abort_handle: Some(child_abort),
                native_commands,
                ..ExecOptions::default()
            };
            if let Some(max_handles) = ctx.max_open_handles {
                exec_opts.max_open_handles = max_handles;
            }

            let raw_res = engine
                .exec_bash_raw(Arc::clone(&ctx.vfs), &script, exec_opts)
                .await;
            abort_watcher_stop.store(true, Ordering::Relaxed);
            watcher.abort();

            let raw = raw_res.map_err(|e| format!("{e:#}"))?;
            if let Some(ref tracker) = ctx.network_blocks {
                for entry in &raw.network_blocked_targets {
                    let (clean_target, reason) = parse_blocked_entry(entry, allow_network);
                    tracker.record(clean_target, &reason);
                }
            }

            // In `shell=False` mode, exit code 127 with "command not found" / "No such file"
            // maps to CPython's `FileNotFoundError` for the missing executable.
            let not_found = if !req.shell && raw.exit_code == 127 {
                let err_str = String::from_utf8_lossy(&raw.stderr_bytes);
                let err_low = err_str.to_ascii_lowercase();
                if err_low.contains("not found") || err_low.contains("no such file") {
                    Some(prog_name)
                } else {
                    None
                }
            } else {
                None
            };

            Ok(SubprocessResponse {
                returncode: raw.exit_code,
                stdout: raw.stdout_bytes,
                stderr: if req.merge_stderr {
                    Vec::new()
                } else {
                    raw.stderr_bytes
                },
                timed_out: raw.timed_out,
                not_found,
                not_a_dir: None,
                permission_denied: None,
            })
        })
    })
}
