//! Sandboxed Python `subprocess` native bridge (`_nanocell_subprocess`) for Monty.
//!
//! Executes child commands strictly inside Nanocell's WASI 0.3 `NanocellEngine` (Brush Bash +
//! WASI toolbox + native builtins + embedded `python3`/`node` bridges), sharing the exact same
//! `SharedVfs` / `PolicyVfs`, `NetworkPolicy`, `NetworkBlockTracker`, deadline, and abort signal.
//! Never spawns host OS processes.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use monty_types::{ExtFunctionResult, MontyObject, MontyUuid};
use nanocell_engine::{ExecOptions, NanocellEngine, NetworkBlockTracker, NetworkPolicy, SharedVfs};
use nanocell_vfs::{FileType, VfsErrorCode};

use crate::in_process::resolve_vfs_path;
use crate::shell_bridge::{ShellBridgeConfig, build_shell_interpreter_overrides};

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
    Arc::new(move |req: SubprocessRequest| {
        let engine_weak = engine.clone();
        let vfs = Arc::clone(&vfs);
        let network_policy = Arc::clone(&network_policy);
        let network_blocks = network_blocks.clone();
        let parent_abort = Arc::clone(&parent_abort);
        let bridge_cfg = bridge_cfg.clone();

        Box::pin(async move {
            if depth >= DEFAULT_MAX_SUBPROCESS_DEPTH {
                return Err(format!(
                    "maximum sandbox subprocess nesting depth ({DEFAULT_MAX_SUBPROCESS_DEPTH}) exceeded"
                ));
            }
            let Some(engine) = engine_weak.upgrade() else {
                return Err("sandbox engine is no longer available".to_string());
            };
            if parent_abort.load(Ordering::Relaxed) {
                return Err("execution aborted".to_string());
            }

            // Validate `cwd` inside the VFS so bad working directories raise Python FileNotFoundError / NotADirectoryError.
            let norm_cwd = resolve_vfs_path("/", &req.cwd).map_err(|e| e.message)?;
            {
                let mut guard = vfs.lock().map_err(|_| "VFS lock poisoned".to_string())?;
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
                let script = if req.merge_stderr {
                    format!("{{ {base_script}\n}} 2>&1")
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
            let parent_rem_ms = parent_deadline.map(|dl| {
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

            // Wire child abort handle to parent abort flag while running.
            let child_abort = engine.create_abort_handle();
            let abort_watcher_stop = Arc::new(AtomicBool::new(false));
            let watcher = {
                let parent_abort = Arc::clone(&parent_abort);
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
            let mut next_bridge = bridge_cfg.unwrap_or_default();
            next_bridge.engine = Some(Arc::downgrade(&engine));
            next_bridge.subprocess_depth = depth + 1;
            let overrides = build_shell_interpreter_overrides(
                next_bridge,
                enable_python,
                enable_js,
            );
            for (cmd, handler) in overrides {
                native_commands.insert(cmd, handler);
            }

            let exec_opts = ExecOptions {
                args: extra_shell_args,
                cwd: norm_cwd,
                env: req.env,
                stdin: req.stdin,
                timeout_ms: effective_timeout_ms,
                max_output_bytes,
                allow_network: network_policy.allow_network,
                network_policy: Some(network_policy),
                abort_handle: Some(child_abort),
                native_commands,
                ..ExecOptions::default()
            };

            let raw_res = engine.exec_bash_raw(vfs, &script, exec_opts).await;
            abort_watcher_stop.store(true, Ordering::Relaxed);
            watcher.abort();

            let raw = raw_res.map_err(|e| format!("{e:#}"))?;
            if let Some(ref tracker) = network_blocks {
                for entry in &raw.network_blocked_targets {
                    // `raw.network_blocked_targets` entries are already formatted as `"target (reason)"`;
                    // split off any trailing ` (...)` so `tracker.record` never double-appends reasons.
                    let clean_target = entry.split(" (").next().unwrap_or(entry);
                    tracker.record(clean_target, &nanocell_engine::NetworkDeniedReason::NetworkDisabled);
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
