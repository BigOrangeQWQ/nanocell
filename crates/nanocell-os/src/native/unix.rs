//! Linux `bwrap` (`bubblewrap`) and macOS Seatbelt (`/usr/bin/sandbox-exec`) profile/argument
//! builders and POSIX subprocess execution with process-group termination.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::{Arc, OnceLock};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use nanocell_engine::OutputChunkCallback;
use nanocell_vfs::FsAccessLevel;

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
    pub workspace_access: FsAccessLevel,
    pub network: bool,
    /// Ordered shallowest-to-deepest per-path rules so child rules override parent rules.
    pub ordered_rules: Vec<(PathBuf, FsAccessLevel)>,
}

/// Input parameters for constructing Linux `bwrap` (`bubblewrap`) CLI arguments.
#[derive(Debug, Clone)]
pub struct BwrapArgsSpec {
    pub host_work_dir: PathBuf,
    pub mount_path: String,
    pub guest_cwd: String,
    pub workspace_access: FsAccessLevel,
    pub network: bool,
    /// Ordered shallowest-to-deepest per-path rules so child mounts override parent mounts.
    pub ordered_rules: Vec<(PathBuf, FsAccessLevel)>,
    pub env: BTreeMap<String, String>,
    pub command_argv: Vec<String>,
}

fn sbpl_escape(path: &str) -> String {
    path.replace('\\', "\\\\").replace('"', "\\\"")
}

fn normalize_sbpl_path_str(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Some("/".to_string())
    } else {
        Some(trimmed.to_string())
    }
}

fn emit_sbpl_path_matcher(path: &str) -> String {
    if path == "/" {
        "  (literal \"/\")".to_string()
    } else {
        format!("  (subpath \"{}\")", sbpl_escape(path))
    }
}

fn canonicalize_longest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    if let Ok(real) = std::fs::canonicalize(path) {
        return Some(real);
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(real_parent) = std::fs::canonicalize(parent) {
            let mut combined = real_parent;
            for seg in tail.into_iter().rev() {
                combined.push(seg);
            }
            return Some(combined);
        }
        cur = parent;
    }
    None
}

fn expand_mac_path_variants(path: &Path) -> Vec<String> {
    let raw_s = path.to_string_lossy();
    let abs_path = if path.is_absolute() || raw_s.starts_with('/') {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut out = BTreeSet::new();
    if let Some(abs) = normalize_sbpl_path_str(&abs_path.to_string_lossy()) {
        out.insert(abs.clone());
        for prefix in ["/var", "/tmp", "/etc"] {
            if abs == prefix || abs.starts_with(&format!("{prefix}/")) {
                out.insert(format!("/private{abs}"));
            }
        }
    }
    if let Some(real) = canonicalize_longest_existing_ancestor(&abs_path)
        && let Some(norm_real) = normalize_sbpl_path_str(&real.to_string_lossy())
    {
        out.insert(norm_real);
    }
    out.into_iter().collect()
}

/// Build a deny-by-default macOS Seatbelt SBPL (`sandbox-exec`) profile.
///
/// Rules are emitted shallowest-to-deepest after the workspace baseline so Seatbelt's
/// last-match precedence mirrors `PolicyVfs` longest-prefix matching.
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

    let mut base_read_paths: BTreeSet<String> = DEFAULT_MACOS_RO_ROOTS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for v in expand_mac_path_variants(&spec.tmp_dir) {
        base_read_paths.insert(v);
    }

    lines.push("(allow file-read*".to_string());
    lines.push("  (literal \"/\")".to_string());
    for p in base_read_paths {
        lines.push(emit_sbpl_path_matcher(&p));
    }
    lines.push(")".to_string());

    lines.push("(allow file-write*".to_string());
    lines.push("  (literal \"/dev/null\")".to_string());
    lines.push("  (literal \"/dev/zero\")".to_string());
    lines.push("  (literal \"/dev/tty\")".to_string());
    lines.push("  (literal \"/dev/dtracehelper\")".to_string());
    for v in expand_mac_path_variants(&spec.tmp_dir) {
        lines.push(emit_sbpl_path_matcher(&v));
    }
    lines.push(")".to_string());

    if spec.network {
        lines.push("(allow network-outbound)".to_string());
        lines.push("(allow network-inbound (local ip))".to_string());
        lines.push("(allow system-socket)".to_string());
    } else {
        lines.push("(deny network*)".to_string());
    }

    let emit_access = |lines: &mut Vec<String>, path: &Path, access: FsAccessLevel| {
        let variants = expand_mac_path_variants(path);
        if variants.is_empty() {
            return;
        }
        match access {
            FsAccessLevel::Rw => {
                lines.push("(allow file-read* file-write*".to_string());
                for v in &variants {
                    lines.push(emit_sbpl_path_matcher(v));
                }
                lines.push(")".to_string());
            }
            FsAccessLevel::Ro => {
                lines.push("(allow file-read*".to_string());
                for v in &variants {
                    lines.push(emit_sbpl_path_matcher(v));
                }
                lines.push(")".to_string());
                lines.push("(deny file-write*".to_string());
                for v in &variants {
                    lines.push(emit_sbpl_path_matcher(v));
                }
                lines.push(")".to_string());
            }
            FsAccessLevel::List => {
                lines.push("(deny file-read-data file-write*".to_string());
                for v in &variants {
                    lines.push(emit_sbpl_path_matcher(v));
                }
                lines.push(")".to_string());
            }
            FsAccessLevel::Deny => {
                lines.push("(deny file-read* file-write*".to_string());
                for v in &variants {
                    lines.push(emit_sbpl_path_matcher(v));
                }
                lines.push(")".to_string());
            }
        }
    };

    emit_access(&mut lines, &spec.work_dir, spec.workspace_access);
    for (p, access) in &spec.ordered_rules {
        emit_access(&mut lines, p, *access);
    }

    let mut profile = lines.join("\n");
    profile.push('\n');
    profile
}

fn map_bwrap_guest_dest(host_path: &Path, host_work_dir: &Path, mount_path: &str) -> String {
    if let Ok(rel) = host_path.strip_prefix(host_work_dir) {
        let mut guest = mount_path.trim_end_matches('/').to_string();
        for comp in rel.components() {
            if let std::path::Component::Normal(seg) = comp {
                guest.push('/');
                guest.push_str(&seg.to_string_lossy());
            }
        }
        if guest.is_empty() {
            "/".to_string()
        } else {
            guest
        }
    } else {
        host_path.to_string_lossy().into_owned()
    }
}

/// Build Linux `bwrap` (`bubblewrap`) CLI arguments with namespace isolation, read-only system
/// binds, ephemeral `/tmp`, optional `--unshare-net`, and shallowest-to-deepest policy mounts
/// mapped onto `spec.mount_path`.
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

    match spec.workspace_access {
        FsAccessLevel::Rw => {
            args.push("--bind".into());
            args.push(spec.host_work_dir.to_string_lossy().into_owned());
            args.push(spec.mount_path.clone());
        }
        FsAccessLevel::Ro => {
            args.push("--ro-bind".into());
            args.push(spec.host_work_dir.to_string_lossy().into_owned());
            args.push(spec.mount_path.clone());
        }
        FsAccessLevel::Deny | FsAccessLevel::List => {
            args.push("--tmpfs".into());
            args.push(spec.mount_path.clone());
        }
    }

    for (host_path, access) in &spec.ordered_rules {
        let src = host_path.to_string_lossy().into_owned();
        let dst = map_bwrap_guest_dest(host_path, &spec.host_work_dir, &spec.mount_path);
        match access {
            FsAccessLevel::Rw => {
                args.push("--bind-try".into());
                args.push(src);
                args.push(dst);
            }
            FsAccessLevel::Ro => {
                args.push("--ro-bind-try".into());
                args.push(src);
                args.push(dst);
            }
            FsAccessLevel::Deny | FsAccessLevel::List => {
                // Use `symlink_metadata` so symlinks aren't followed; skip non-existent host paths
                // so read-only parents don't cause `bwrap` mount creation failures.
                if let Ok(meta) = std::fs::symlink_metadata(host_path) {
                    if meta.file_type().is_dir() {
                        args.push("--tmpfs".into());
                        args.push(dst);
                    } else {
                        args.push("--ro-bind".into());
                        args.push("/dev/null".into());
                        args.push(dst);
                    }
                }
            }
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

/// Check whether a Unix executable path or PATH command is available and executable by the
/// current user via `access(..., X_OK)`.
#[cfg(unix)]
pub fn is_unix_executable_available(cmd: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let is_exec = |p: &Path| -> bool {
        let Ok(meta) = std::fs::metadata(p) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        let Ok(cpath) = CString::new(p.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `cpath` is a valid NUL-terminated path string; `access(X_OK)` has no side effects.
        unsafe { libc::access(cpath.as_ptr(), libc::X_OK) == 0 }
    };

    let raw = cmd.to_string_lossy();
    if raw.contains('/') {
        return is_exec(cmd);
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        if is_exec(&dir.join(cmd)) {
            return true;
        }
    }
    false
}

/// Probe whether Linux `bwrap` can actually create a minimal sandboxed namespace on this host
/// (catches Ubuntu 24.04 AppArmor userns restrictions and container seccomp blocks).
#[cfg(target_os = "linux")]
pub fn is_bwrap_functional(bin: &Path) -> bool {
    if !is_unix_executable_available(bin) {
        return false;
    }
    let probe = |b: &Path| -> bool {
        Command::new(b)
            .args([
                "--ro-bind",
                "/",
                "/",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--unshare-pid",
                "--",
                "/bin/true",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    if bin == Path::new("bwrap") {
        static DEFAULT_OK: OnceLock<bool> = OnceLock::new();
        *DEFAULT_OK.get_or_init(|| probe(bin))
    } else {
        probe(bin)
    }
}

#[cfg(unix)]
fn write_stdin_nosigpipe(mut pipe: std::process::ChildStdin, stdin_bytes: Vec<u8>) {
    if stdin_bytes.is_empty() {
        drop(pipe);
        return;
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: Setting `F_SETNOSIGPIPE` on our uniquely owned pipe fd prevents SIGPIPE in cdylib hosts.
        unsafe {
            let _ = libc::fcntl(pipe.as_raw_fd(), libc::F_SETNOSIGPIPE, 1);
        }
        let _ = pipe.write_all(&stdin_bytes);
        drop(pipe);
    }
    #[cfg(not(target_os = "macos"))]
    {
        // Block SIGPIPE on this worker thread so a broken pipe never kills non-Rust cdylib hosts.
        // SAFETY: Standard POSIX thread signal mask manipulation with valid `sigset_t` pointers.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGPIPE);
            let mut old_set: libc::sigset_t = std::mem::zeroed();
            let masked = libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old_set) == 0;
            let write_res = pipe.write_all(&stdin_bytes);
            drop(pipe);
            if masked {
                if write_res.is_err() {
                    let ts = libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    };
                    let _ = libc::sigtimedwait(&set, std::ptr::null_mut(), &ts);
                }
                let _ = libc::pthread_sigmask(libc::SIG_SETMASK, &old_set, std::ptr::null_mut());
            }
        }
    }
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

    let stdin_handle = child.stdin.take().map(|pipe| {
        std::thread::spawn(move || write_stdin_nosigpipe(pipe, stdin_bytes))
    });

    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel();
    let stdout_handle = child.stdout.take().map(|pipe| {
        std::thread::spawn(move || {
            let res = read_pipe_bounded(pipe, max_output_bytes, capture_output, on_stdout_chunk);
            let _ = stdout_tx.send(res);
        })
    });

    let (stderr_tx, stderr_rx) = std::sync::mpsc::channel();
    let stderr_handle = child.stderr.take().map(|pipe| {
        std::thread::spawn(move || {
            let res = read_pipe_bounded(pipe, max_output_bytes, capture_output, on_stderr_chunk);
            let _ = stderr_tx.send(res);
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
                let _ = child.wait();
                if let Some(h) = stdin_handle {
                    let _ = h.join();
                }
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
    let drain_timeout = if timed_out || aborted {
        Some(Duration::from_secs(2))
    } else {
        None
    };
    let (stdout_bytes, stdout_truncated) = match (stdout_handle, drain_timeout) {
        (Some(h), None) => {
            let _ = h.join();
            stdout_rx.try_recv().unwrap_or_default()
        }
        (Some(_), Some(wait)) => stdout_rx.recv_timeout(wait).unwrap_or_default(),
        (None, _) => (Vec::new(), false),
    };
    let (stderr_bytes, stderr_truncated) = match (stderr_handle, drain_timeout) {
        (Some(h), None) => {
            let _ = h.join();
            stderr_rx.try_recv().unwrap_or_default()
        }
        (Some(_), Some(wait)) => stderr_rx.recv_timeout(wait).unwrap_or_default(),
        (None, _) => (Vec::new(), false),
    };

    let signal = if timed_out || aborted {
        status.signal().or(Some(9))
    } else {
        status.signal()
    };
    let exit_code = if timed_out {
        124
    } else if aborted {
        130
    } else {
        status
            .code()
            .unwrap_or_else(|| signal.map_or(1, |sig| 128 + sig))
    };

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
    fn seatbelt_profile_emits_nested_rules_shallowest_to_deepest() {
        let profile = build_seatbelt_profile(&SeatbeltProfileSpec {
            work_dir: PathBuf::from("/tmp/ws"),
            tmp_dir: PathBuf::from("/tmp/os-tmp"),
            workspace_access: FsAccessLevel::Rw,
            network: false,
            ordered_rules: vec![
                (PathBuf::from("/tmp/ws/ro"), FsAccessLevel::Ro),
                (PathBuf::from("/tmp/ws/secret"), FsAccessLevel::Deny),
                (PathBuf::from("/tmp/ws/ro/writable"), FsAccessLevel::Rw),
            ],
        });
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains("(deny network*)"));
        let ws_allow = profile.find("(allow file-read* file-write*\n  (subpath \"/private/tmp/ws\")").unwrap();
        let ro_deny = profile.find("(deny file-write*\n  (subpath \"/private/tmp/ws/ro\")").unwrap();
        let nested_rw = profile
            .find("(allow file-read* file-write*\n  (subpath \"/private/tmp/ws/ro/writable\")")
            .unwrap();
        assert!(ws_allow < ro_deny);
        assert!(ro_deny < nested_rw);
    }

    #[test]
    fn bwrap_args_map_workspace_policy_rules_to_guest_mount_path() {
        let tmp = tempfile::tempdir().unwrap();
        let ro_dir = tmp.path().join("ro");
        let rw_nested = ro_dir.join("writable");
        let sec_dir = tmp.path().join("secrets");
        std::fs::create_dir_all(&rw_nested).unwrap();
        std::fs::create_dir_all(&sec_dir).unwrap();

        let args = build_bwrap_args(&BwrapArgsSpec {
            host_work_dir: tmp.path().to_path_buf(),
            mount_path: "/work".to_string(),
            guest_cwd: "/work".to_string(),
            workspace_access: FsAccessLevel::Rw,
            network: false,
            ordered_rules: vec![
                (ro_dir.clone(), FsAccessLevel::Ro),
                (sec_dir.clone(), FsAccessLevel::Deny),
                (rw_nested.clone(), FsAccessLevel::Rw),
            ],
            env: BTreeMap::from([("FOO".to_string(), "bar".to_string())]),
            command_argv: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
        });
        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.contains(&"--clearenv".to_string()));
        let ro_idx = args
            .windows(3)
            .position(|w| w[0] == "--ro-bind-try" && w[1] == ro_dir.to_string_lossy() && w[2] == "/work/ro")
            .expect("expected guest-mapped /work/ro");
        let rw_idx = args
            .windows(3)
            .position(|w| {
                w[0] == "--bind-try" && w[1] == rw_nested.to_string_lossy() && w[2] == "/work/ro/writable"
            })
            .expect("expected guest-mapped /work/ro/writable");
        assert!(ro_idx < rw_idx);
        assert!(args.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/work/secrets"));
        assert!(args.ends_with(&["--".to_string(), "/bin/sh".into(), "-c".into(), "echo ok".into()]));
    }

    #[test]
    fn bwrap_denied_workspace_mounts_tmpfs() {
        let args = build_bwrap_args(&BwrapArgsSpec {
            host_work_dir: PathBuf::from("/host/ws"),
            mount_path: "/work".to_string(),
            guest_cwd: "/work".to_string(),
            workspace_access: FsAccessLevel::Deny,
            network: false,
            ordered_rules: Vec::new(),
            env: BTreeMap::new(),
            command_argv: vec!["/bin/sh".into(), "-c".into(), "ls".into()],
        });
        assert!(args.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/work"));
        assert!(!args.iter().any(|a| a == "/host/ws"));
    }
}
