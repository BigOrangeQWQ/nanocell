//! Linux `bwrap` (`bubblewrap`) and macOS Seatbelt (`/usr/bin/sandbox-exec`) profile/argument
//! builders and POSIX subprocess execution with process-group termination.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use nanocell_engine::OutputChunkCallback;

#[cfg(unix)]
use crate::config::{OsError, OsExecOutput, OsResult};

const DEFAULT_MACOS_RO_ROOTS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library",
    "/private/etc",
    "/private/var/db",
    "/private/var/select",
    "/dev",
    "/opt/homebrew",
    "/usr/local",
    "/Applications/Xcode.app",
];

/// Input parameters for generating a deny-by-default macOS Seatbelt SBPL profile.
#[derive(Debug, Clone)]
pub struct SeatbeltProfileSpec {
    pub work_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub work_dir_read_only: bool,
    pub network: bool,
    pub read_only_paths: Vec<PathBuf>,
    pub writable_paths: Vec<PathBuf>,
    pub deny_paths: Vec<PathBuf>,
}

/// Input parameters for constructing Linux `bwrap` (`bubblewrap`) CLI arguments.
#[derive(Debug, Clone)]
pub struct BwrapArgsSpec {
    pub host_work_dir: PathBuf,
    pub mount_path: String,
    pub guest_cwd: String,
    pub work_dir_read_only: bool,
    pub network: bool,
    pub read_only_paths: Vec<PathBuf>,
    pub writable_paths: Vec<PathBuf>,
    pub deny_paths: Vec<PathBuf>,
    pub env: BTreeMap<String, String>,
    pub command_argv: Vec<String>,
}

fn sbpl_escape(path: &str) -> String {
    path.replace('\\', "\\\\").replace('"', "\\\"")
}

fn expand_mac_path_variants(path: &Path) -> Vec<String> {
    let abs = path.to_string_lossy().into_owned();
    let mut out = BTreeSet::new();
    out.insert(abs.clone());
    if let Ok(real) = std::fs::canonicalize(path) {
        out.insert(real.to_string_lossy().into_owned());
    } else if abs == "/var"
        || abs.starts_with("/var/")
        || abs == "/tmp"
        || abs.starts_with("/tmp/")
    {
        out.insert(format!("/private{abs}"));
    }
    out.into_iter().collect()
}

/// Build a deny-by-default macOS Seatbelt SBPL (`sandbox-exec`) profile.
///
/// Explicit `(deny ...)` rules are emitted last so Seatbelt's last-match precedence
/// guarantees denied or read-only subpaths override broader allow rules.
pub fn build_seatbelt_profile(spec: &SeatbeltProfileSpec) -> String {
    let mut lines: Vec<String> = vec![
        "(version 1)".to_string(),
        "(deny default)".to_string(),
        "(allow process*)".to_string(),
        "(allow signal (target self))".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow mach-lookup)".to_string(),
        "(allow ipc-posix-shm*)".to_string(),
        "(allow file-read-metadata)".to_string(),
        "(allow file-map-executable)".to_string(),
    ];

    let mut read_paths: BTreeSet<String> = DEFAULT_MACOS_RO_ROOTS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for v in expand_mac_path_variants(&spec.work_dir) {
        read_paths.insert(v);
    }
    for v in expand_mac_path_variants(&spec.tmp_dir) {
        read_paths.insert(v);
    }
    for p in &spec.read_only_paths {
        for v in expand_mac_path_variants(p) {
            read_paths.insert(v);
        }
    }
    for p in &spec.writable_paths {
        for v in expand_mac_path_variants(p) {
            read_paths.insert(v);
        }
    }

    lines.push("(allow file-read*".to_string());
    lines.push("  (literal \"/\")".to_string());
    for p in read_paths {
        lines.push(format!("  (subpath \"{}\")", sbpl_escape(&p)));
    }
    lines.push(")".to_string());

    let mut write_paths = BTreeSet::new();
    for v in expand_mac_path_variants(&spec.tmp_dir) {
        write_paths.insert(v);
    }
    if !spec.work_dir_read_only {
        for v in expand_mac_path_variants(&spec.work_dir) {
            write_paths.insert(v);
        }
    }
    for p in &spec.writable_paths {
        for v in expand_mac_path_variants(p) {
            write_paths.insert(v);
        }
    }

    lines.push("(allow file-write*".to_string());
    lines.push("  (literal \"/dev/null\")".to_string());
    lines.push("  (literal \"/dev/zero\")".to_string());
    lines.push("  (literal \"/dev/tty\")".to_string());
    lines.push("  (literal \"/dev/dtracehelper\")".to_string());
    for p in write_paths {
        lines.push(format!("  (subpath \"{}\")", sbpl_escape(&p)));
    }
    lines.push(")".to_string());

    if spec.network {
        lines.push("(allow network-outbound)".to_string());
        lines.push("(allow network-inbound (local ip))".to_string());
        lines.push("(allow system-socket)".to_string());
    } else {
        lines.push("(deny network*)".to_string());
    }

    if !spec.read_only_paths.is_empty() {
        lines.push("(deny file-write*".to_string());
        for p in &spec.read_only_paths {
            for v in expand_mac_path_variants(p) {
                lines.push(format!("  (subpath \"{}\")", sbpl_escape(&v)));
            }
        }
        lines.push(")".to_string());
    }

    if !spec.deny_paths.is_empty() {
        lines.push("(deny file-read* file-write*".to_string());
        for p in &spec.deny_paths {
            for v in expand_mac_path_variants(p) {
                lines.push(format!("  (subpath \"{}\")", sbpl_escape(&v)));
            }
        }
        lines.push(")".to_string());
    }

    let mut profile = lines.join("\n");
    profile.push('\n');
    profile
}

/// Build Linux `bwrap` (`bubblewrap`) CLI arguments with namespace isolation, read-only system
/// binds, ephemeral `/tmp`, optional `--unshare-net`, and `/dev/null` / `--tmpfs` deny masking.
pub fn build_bwrap_args(spec: &BwrapArgsSpec) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--die-with-parent".into(),
        "--new-session".into(),
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--unshare-uts".into(),
    ];

    if !spec.network {
        args.push("--unshare-net".into());
    }

    let system_binds = [
        ("--proc", "/proc", None),
        ("--dev", "/dev", None),
        ("--tmpfs", "/tmp", None),
        ("--ro-bind", "/usr", Some("/usr")),
        ("--ro-bind", "/bin", Some("/bin")),
        ("--ro-bind-try", "/lib", Some("/lib")),
        ("--ro-bind-try", "/lib64", Some("/lib64")),
        ("--ro-bind-try", "/sbin", Some("/sbin")),
        ("--ro-bind-try", "/etc", Some("/etc")),
        ("--ro-bind-try", "/opt", Some("/opt")),
    ];
    for (flag, src, dst) in system_binds {
        args.push(flag.into());
        args.push(src.into());
        if let Some(d) = dst {
            args.push(d.into());
        }
    }

    args.push(if spec.work_dir_read_only {
        "--ro-bind".into()
    } else {
        "--bind".into()
    });
    args.push(spec.host_work_dir.to_string_lossy().into_owned());
    args.push(spec.mount_path.clone());

    for p in &spec.read_only_paths {
        let s = p.to_string_lossy().into_owned();
        args.push("--ro-bind-try".into());
        args.push(s.clone());
        args.push(s);
    }
    for p in &spec.writable_paths {
        let s = p.to_string_lossy().into_owned();
        args.push("--bind-try".into());
        args.push(s.clone());
        args.push(s);
    }

    for deny_path in &spec.deny_paths {
        let s = deny_path.to_string_lossy().into_owned();
        let is_dir = std::fs::metadata(deny_path)
            .map(|m| m.is_dir())
            .unwrap_or(false);
        if is_dir {
            args.push("--tmpfs".into());
            args.push(s);
        } else {
            args.push("--ro-bind".into());
            args.push("/dev/null".into());
            args.push(s);
        }
    }

    args.push("--chdir".into());
    args.push(spec.guest_cwd.clone());
    args.push("--clearenv".into());
    for (k, v) in &spec.env {
        args.push("--setenv".into());
        args.push(k.clone());
        args.push(v.clone());
    }
    args.push("--".into());
    args.extend(spec.command_argv.iter().cloned());
    args
}

/// Check whether a Unix executable path or PATH command is available and executable.
#[cfg(unix)]
pub fn is_unix_executable_available(cmd: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let raw = cmd.to_string_lossy();
    if raw.contains('/') {
        return std::fs::metadata(cmd)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false);
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(cmd);
        if std::fs::metadata(&candidate)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

/// Execute a sandboxed subprocess on Unix in its own process group so timeout/abort kills the
/// entire descendant tree via `kill(-pid, SIGKILL)`.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub fn run_unix_sandbox_process(
    spawn_bin: &Path,
    spawn_args: &[String],
    spawn_cwd: &Path,
    spawn_env: Option<&BTreeMap<String, String>>,
    stdin_bytes: Vec<u8>,
    timeout_ms: Option<u64>,
    max_output_bytes: usize,
    capture_output: bool,
    abort_flag: Option<Arc<AtomicBool>>,
    on_stdout_chunk: Option<OutputChunkCallback>,
    on_stderr_chunk: Option<OutputChunkCallback>,
) -> OsResult<OsExecOutput> {
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    if abort_flag
        .as_ref()
        .is_some_and(|f| f.load(Ordering::Acquire))
    {
        return Ok(OsExecOutput {
            exit_code: 130,
            signal: Some(9),
            stdout_bytes: Vec::new(),
            stderr_bytes: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            aborted: true,
            duration_ms: 0.0,
            network_blocked_count: 0,
            network_blocked_targets: Vec::new(),
        });
    }

    let t0 = Instant::now();
    let mut cmd = Command::new(spawn_bin);
    cmd.args(spawn_args)
        .current_dir(spawn_cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(env_map) = spawn_env {
        cmd.env_clear();
        for (k, v) in env_map {
            cmd.env(k, v);
        }
    }

    // SAFETY: `setsid()` is async-signal-safe and isolates the child in its own process group so
    // `kill(-pid, SIGKILL)` terminates all grandchildren on timeout or abort.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                let _ = libc::setpgid(0, 0);
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| OsError::runtime(format!("spawn native OS sandbox {spawn_bin:?}: {e}")))?;
    let pid = child.id() as libc::pid_t;

    let stdin_handle = child.stdin.take().map(|mut pipe| {
        std::thread::spawn(move || {
            if !stdin_bytes.is_empty() {
                let _ = pipe.write_all(&stdin_bytes);
            }
            drop(pipe);
        })
    });

    let stdout_handle = child.stdout.take().map(|pipe| {
        std::thread::spawn(move || {
            read_pipe_bounded(pipe, max_output_bytes, capture_output, on_stdout_chunk)
        })
    });

    let stderr_handle = child.stderr.take().map(|pipe| {
        std::thread::spawn(move || {
            read_pipe_bounded(pipe, max_output_bytes, capture_output, on_stderr_chunk)
        })
    });

    let deadline = timeout_ms
        .filter(|&ms| ms > 0)
        .map(|ms| t0 + Duration::from_millis(ms));
    let mut timed_out = false;
    let mut aborted = false;

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {}
            Err(e) => {
                kill_unix_group(pid, &mut child);
                return Err(OsError::runtime(format!("wait native OS sandbox: {e}")));
            }
        }
        if abort_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
        {
            aborted = true;
            kill_unix_group(pid, &mut child);
            break child
                .wait()
                .map_err(|e| OsError::runtime(format!("wait aborted child: {e}")))?;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            timed_out = true;
            kill_unix_group(pid, &mut child);
            break child
                .wait()
                .map_err(|e| OsError::runtime(format!("wait timed-out child: {e}")))?;
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let (stdout_bytes, stdout_truncated) = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let (stderr_bytes, stderr_truncated) = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    let signal = status.signal();
    let exit_code = status
        .code()
        .unwrap_or_else(|| signal.map_or(1, |sig| 128 + sig));

    Ok(OsExecOutput {
        exit_code,
        signal,
        stdout_bytes,
        stderr_bytes,
        stdout_truncated,
        stderr_truncated,
        timed_out,
        aborted,
        duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
        network_blocked_count: 0,
        network_blocked_targets: Vec::new(),
    })
}

#[cfg(unix)]
fn kill_unix_group(pid: libc::pid_t, child: &mut std::process::Child) {
    if pid > 0 {
        // SAFETY: Sending SIGKILL to the isolated child process group (`-pid`) we created via `setsid`.
        unsafe {
            let _ = libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
}

#[cfg(unix)]
fn read_pipe_bounded<R: Read>(
    mut reader: R,
    max_bytes: usize,
    capture_output: bool,
    callback: Option<OutputChunkCallback>,
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                if let Some(ref cb) = callback {
                    cb(chunk);
                }
                if capture_output {
                    if out.len() < max_bytes {
                        let remaining = max_bytes - out.len();
                        let take = remaining.min(chunk.len());
                        out.extend_from_slice(&chunk[..take]);
                        if take < chunk.len() {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_profile_emits_deny_rules_last() {
        let profile = build_seatbelt_profile(&SeatbeltProfileSpec {
            work_dir: PathBuf::from("/tmp/ws"),
            tmp_dir: PathBuf::from("/tmp/os-tmp"),
            work_dir_read_only: false,
            network: false,
            read_only_paths: vec![PathBuf::from("/tmp/ws/ro")],
            writable_paths: Vec::new(),
            deny_paths: vec![PathBuf::from("/tmp/ws/secret")],
        });
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains("(deny network*)"));
        let write_pos = profile.find("(allow file-write*").unwrap();
        let ro_deny_pos = profile.find("(deny file-write*").unwrap();
        let full_deny_pos = profile.find("(deny file-read* file-write*").unwrap();
        assert!(write_pos < ro_deny_pos);
        assert!(ro_deny_pos < full_deny_pos);
    }

    #[test]
    fn bwrap_args_include_unshare_net_and_clearenv() {
        let args = build_bwrap_args(&BwrapArgsSpec {
            host_work_dir: PathBuf::from("/host/ws"),
            mount_path: "/work".to_string(),
            guest_cwd: "/work".to_string(),
            work_dir_read_only: true,
            network: false,
            read_only_paths: Vec::new(),
            writable_paths: Vec::new(),
            deny_paths: Vec::new(),
            env: BTreeMap::from([("FOO".to_string(), "bar".to_string())]),
            command_argv: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
        });
        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.contains(&"--ro-bind".to_string()));
        assert!(args.contains(&"--clearenv".to_string()));
        assert!(args.ends_with(&["--".to_string(), "/bin/sh".into(), "-c".into(), "echo ok".into()]));
    }
}
