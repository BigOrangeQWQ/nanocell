//! **Native OS Backend** supporting Linux `bwrap` and macOS `seatbelt`.

pub mod unix;

use std::fs;
use std::path::{Path, PathBuf};

use nanocell_engine::SharedVfs;
use nanocell_vfs::{FsAccessLevel, normalize_path};

#[cfg(unix)]
use crate::config::OsCommand;
use crate::config::{
    NativeOsConfig, NativeOsDriver, NativeOsDriverSelector, OsError, OsExecOutput, OsExecRequest,
    OsResult,
};
#[cfg(unix)]
use crate::router::wrap_non_shell_shebang_script;
#[cfg(any(unix, test))]
use crate::vfs_sync::{join_host_rel, rel_from_prefix};
use crate::vfs_sync::{
    VfsStageMirror, canonicalize_clean, derive_host_policy_paths, remove_dir_with_retries,
};

#[cfg(unix)]
use self::unix::{BwrapArgsSpec, SeatbeltProfileSpec, build_bwrap_args, build_seatbelt_profile};

/// Detect whether a native OS sandbox driver (`bwrap` on Linux, `seatbelt` on macOS) is
/// available on the current host.
pub fn detect_native_driver(
    selector: NativeOsDriverSelector,
    bwrap_binary: Option<&Path>,
    seatbelt_binary: Option<&Path>,
) -> Option<NativeOsDriver> {
    let _ = (bwrap_binary, seatbelt_binary);

    #[cfg(target_os = "linux")]
    {
        let bin = bwrap_binary.unwrap_or_else(|| Path::new("bwrap"));
        let has_bwrap = unix::is_bwrap_functional(bin);
        match selector {
            NativeOsDriverSelector::Auto | NativeOsDriverSelector::Bwrap if has_bwrap => {
                Some(NativeOsDriver::Bwrap)
            }
            _ => None,
        }
    }

    #[cfg(target_os = "macos")]
    {
        let bin = seatbelt_binary.unwrap_or_else(|| Path::new("/usr/bin/sandbox-exec"));
        let has_seatbelt = unix::is_unix_executable_available(bin);
        match selector {
            NativeOsDriverSelector::Auto | NativeOsDriverSelector::Seatbelt if has_seatbelt => {
                Some(NativeOsDriver::Seatbelt)
            }
            _ => None,
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = selector;
        None
    }
}

/// Native OS Sandbox instance bound to one session workspace.
pub struct NativeOsSandbox {
    driver: NativeOsDriver,
    mount_path: String,
    vfs_base_prefix: String,
    config: NativeOsConfig,
    direct_host_work_dir: Option<PathBuf>,
    stage_mirror: Option<VfsStageMirror>,
    sandbox_tmp_dir: Option<PathBuf>,
    booted: bool,
}

impl NativeOsSandbox {
    pub fn new(
        mount_path: &str,
        vfs_base_prefix: &str,
        config: NativeOsConfig,
    ) -> OsResult<Self> {
        let driver = detect_native_driver(
            config.driver,
            config.bwrap_binary.as_deref(),
            config.seatbelt_binary.as_deref(),
        )
        .ok_or_else(|| {
            OsError::unavailable(format!(
                "native OS sandbox driver '{:?}' is unavailable on this host",
                config.driver
            ))
        })?;

        let norm_mount = normalize_path(mount_path)
            .map_err(|e| OsError::invalid_arg(format!("invalid mountPath: {e}")))?;
        let norm_prefix = normalize_path(vfs_base_prefix)
            .map_err(|e| OsError::invalid_arg(format!("invalid vfsBasePrefix: {e}")))?;

        let direct_host_work_dir = match config.host_work_dir.as_deref() {
            Some(p) => {
                let meta = fs::metadata(p).map_err(|e| {
                    OsError::invalid_arg(format!("invalid native.hostWorkDir {p:?}: {e}"))
                })?;
                if !meta.is_dir() {
                    return Err(OsError::invalid_arg(format!(
                        "native.hostWorkDir {p:?} is not a directory"
                    )));
                }
                Some(canonicalize_clean(p))
            }
            None => None,
        };

        Ok(Self {
            driver,
            mount_path: norm_mount,
            vfs_base_prefix: norm_prefix,
            config,
            direct_host_work_dir,
            stage_mirror: None,
            sandbox_tmp_dir: None,
            booted: false,
        })
    }

    pub fn driver(&self) -> NativeOsDriver {
        self.driver
    }

    pub fn booted(&self) -> bool {
        self.booted
    }

    /// Initialize temporary staging/scratch directories.
    pub fn boot(&mut self) -> OsResult<()> {
        if self.booted {
            return Ok(());
        }
        if self.sandbox_tmp_dir.is_none() {
            let tmp = tempfile::Builder::new()
                .prefix("nanocell-os-tmp-")
                .tempdir()
                .map_err(|e| OsError::runtime(format!("create OS sandbox tmp dir failed: {e}")))?
                .keep();
            self.sandbox_tmp_dir = Some(canonicalize_clean(&tmp));
        }
        if self.direct_host_work_dir.is_none() && self.stage_mirror.is_none() {
            self.stage_mirror = Some(VfsStageMirror::new(&self.vfs_base_prefix)?);
        }
        self.booted = true;
        Ok(())
    }

    /// Stop the native sandbox and release temporary staging directories.
    pub fn stop(&mut self) {
        self.booted = false;
        if let Some(mut mirror) = self.stage_mirror.take() {
            mirror.cleanup();
        }
        if let Some(tmp) = self.sandbox_tmp_dir.take() {
            remove_dir_with_retries(&tmp);
        }
    }

    #[cfg(unix)]
    fn resolve_host_cwd(&self, requested_cwd: Option<&str>, host_work_dir: &Path) -> PathBuf {
        let Some(raw) = requested_cwd else {
            return host_work_dir.to_path_buf();
        };
        let Ok(norm) = normalize_path(raw) else {
            return host_work_dir.to_path_buf();
        };
        if norm == self.mount_path {
            return host_work_dir.to_path_buf();
        }
        if let Some(rel) = rel_from_prefix(&norm, &self.mount_path)
            && !rel.is_empty()
            && let Ok(candidate) = join_host_rel(host_work_dir, rel)
            && let Ok(real_candidate) = fs::canonicalize(&candidate)
            && real_candidate.is_dir()
        {
            let clean_candidate = canonicalize_clean(&real_candidate);
            let clean_root = canonicalize_clean(host_work_dir);
            if path_is_within(&clean_candidate, &clean_root) {
                return clean_candidate;
            }
        }
        host_work_dir.to_path_buf()
    }

    /// Execute `req` inside the Native OS Backend, syncing the session VFS via `VfsStageMirror`
    /// (unless `hostWorkDir` is directly bound) and enforcing `atomic` VFS snapshot rollback.
    pub fn exec(
        &mut self,
        policy_vfs: &SharedVfs,
        raw_vfs: &SharedVfs,
        req: OsExecRequest,
    ) -> OsResult<OsExecOutput> {
        self.boot()?;

        // RAII guard ensures the atomic snapshot is always rolled back and deleted even on early `?`.
        struct NativeAtomicGuard<'a> {
            raw_vfs: &'a SharedVfs,
            snap_id: Option<String>,
        }
        impl NativeAtomicGuard<'_> {
            fn commit(&mut self) {
                if let Some(id) = self.snap_id.take()
                    && let Ok(mut g) = self.raw_vfs.lock()
                {
                    let _ = g.delete_snapshot(&id);
                }
            }
            fn rollback(&mut self) -> bool {
                let Some(id) = self.snap_id.take() else {
                    return false;
                };
                if let Ok(mut g) = self.raw_vfs.lock() {
                    let _ = g.rollback(&id);
                    let _ = g.delete_snapshot(&id);
                }
                true
            }
        }
        impl Drop for NativeAtomicGuard<'_> {
            fn drop(&mut self) {
                self.rollback();
            }
        }

        let mut atomic_guard = NativeAtomicGuard {
            raw_vfs,
            snap_id: if req.atomic {
                let mut g = raw_vfs
                    .lock()
                    .map_err(|_| OsError::runtime("VFS mutex poisoned before OS atomic snapshot"))?;
                let snap = g
                    .snapshot(Some("__nanocell_os_native_atomic"))
                    .map_err(|e| OsError::runtime(format!("create OS atomic snapshot failed: {e}")))?;
                Some(snap.id)
            } else {
                None
            },
        };

        if let Some(mirror) = self.stage_mirror.as_mut() {
            mirror.sync_out(policy_vfs)?;
        }

        let host_work_dir = match (&self.direct_host_work_dir, &self.stage_mirror) {
            (Some(dir), _) => dir.clone(),
            (None, Some(mirror)) => mirror.stage_dir().to_path_buf(),
            (None, None) => {
                return Err(OsError::runtime("native OS sandbox workspace not initialized"));
            }
        };
        let tmp_dir = self
            .sandbox_tmp_dir
            .clone()
            .ok_or_else(|| OsError::runtime("native OS sandbox tmpDir not initialized"))?;

        let derived = derive_host_policy_paths(&req.fs_policy, &host_work_dir, &self.vfs_base_prefix);
        let default_deny_blocks_all = req.network_policy.default_deny
            && req.network_policy.allow_domains.is_empty()
            && req.network_policy.allow_cidrs.is_empty();
        let effective_network =
            self.config.network && req.network_policy.allow_network && !default_deny_blocks_all;

        // Merge canonicalized config-level extra paths + derived policy rules sorted
        // shallowest-to-deepest, breaking ties with stricter rules last (`Rw < Ro < List < Deny`).
        let ordered_rules = merge_and_sort_ordered_rules(&self.config, &derived.ordered_rules);

        let exec_result = self.dispatch_platform_exec(
            &host_work_dir,
            &tmp_dir,
            derived.workspace_access,
            effective_network,
            &ordered_rules,
            req,
        );

        match exec_result {
            Ok((output, rollback_on_nonzero)) => {
                let should_rollback = atomic_guard.snap_id.is_some()
                    && (output.timed_out
                        || output.aborted
                        || (rollback_on_nonzero && output.exit_code != 0));
                if should_rollback {
                    atomic_guard.rollback();
                    if let Some(mirror) = self.stage_mirror.as_mut() {
                        let _ = mirror.sync_out(policy_vfs);
                    }
                } else {
                    if let Some(mirror) = self.stage_mirror.as_mut() {
                        mirror.sync_in(policy_vfs)?;
                    }
                    atomic_guard.commit();
                }
                Ok(output)
            }
            Err(err) => {
                if atomic_guard.rollback()
                    && let Some(mirror) = self.stage_mirror.as_mut()
                {
                    let _ = mirror.sync_out(policy_vfs);
                }
                Err(err)
            }
        }
    }

    fn dispatch_platform_exec(
        &mut self,
        host_work_dir: &Path,
        tmp_dir: &Path,
        workspace_access: FsAccessLevel,
        effective_network: bool,
        ordered_rules: &[(PathBuf, FsAccessLevel)],
        req: OsExecRequest,
    ) -> OsResult<(OsExecOutput, bool)> {
        let rollback_on_nonzero = req.rollback_on_non_zero_exit;

        #[cfg(unix)]
        {
            let shell_path = detect_posix_shell();
            let shell_name = shell_path.rsplit('/').next().unwrap_or("sh");
            let command_argv = match req.command {
                OsCommand::Shell(script) => {
                    let effective = wrap_non_shell_shebang_script(&script).unwrap_or(script);
                    vec![shell_path.to_string(), "-c".to_string(), effective]
                }
                OsCommand::ShellWithArgs { script, args } => {
                    let effective = wrap_non_shell_shebang_script(&script).unwrap_or(script);
                    if args.is_empty() {
                        vec![shell_path.to_string(), "-c".to_string(), effective]
                    } else {
                        let mut argv = Vec::with_capacity(4 + args.len());
                        argv.push(shell_path.to_string());
                        argv.push("-c".to_string());
                        argv.push(effective);
                        argv.push(shell_name.to_string());
                        argv.extend(args);
                        argv
                    }
                }
                OsCommand::Argv(argv) => {
                    if argv.is_empty() {
                        return Err(OsError::invalid_arg("OS Sandbox argv cannot be empty"));
                    }
                    argv
                }
            };
            let mut env = req.env;
            env.entry("PATH".to_string()).or_insert_with(|| {
                std::env::var("PATH").unwrap_or_else(|_| {
                    "/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                        .to_string()
                })
            });
            env.entry("HOME".to_string()).or_insert_with(|| {
                if self.driver == NativeOsDriver::Bwrap {
                    self.mount_path.clone()
                } else {
                    host_work_dir.to_string_lossy().into_owned()
                }
            });
            env.entry("TMPDIR".to_string()).or_insert_with(|| {
                if self.driver == NativeOsDriver::Bwrap {
                    "/tmp".to_string()
                } else {
                    tmp_dir.to_string_lossy().into_owned()
                }
            });

            match self.driver {
                NativeOsDriver::Seatbelt => {
                    let profile = build_seatbelt_profile(&SeatbeltProfileSpec {
                        work_dir: host_work_dir.to_path_buf(),
                        tmp_dir: tmp_dir.to_path_buf(),
                        workspace_access,
                        network: effective_network,
                        ordered_rules: ordered_rules.to_vec(),
                    });
                    let bin = self
                        .config
                        .seatbelt_binary
                        .as_deref()
                        .unwrap_or_else(|| Path::new("/usr/bin/sandbox-exec"));
                    let args = build_seatbelt_exec_args(profile, command_argv);
                    let cwd = self.resolve_host_cwd(req.cwd.as_deref(), host_work_dir);
                    let out = unix::run_unix_sandbox_process(
                        bin,
                        &args,
                        &cwd,
                        Some(&env),
                        req.stdin,
                        req.timeout_ms,
                        req.max_output_bytes,
                        req.capture_output,
                        req.abort_flag,
                        req.on_stdout_chunk,
                        req.on_stderr_chunk,
                    )?;
                    Ok((out, rollback_on_nonzero))
                }
                NativeOsDriver::Bwrap => {
                    let guest_cwd = resolve_bwrap_guest_cwd(
                        &self.mount_path,
                        req.cwd.as_deref(),
                        host_work_dir,
                        workspace_access,
                    );
                    let bin = self
                        .config
                        .bwrap_binary
                        .as_deref()
                        .unwrap_or_else(|| Path::new("bwrap"));
                    let args = build_bwrap_args(&BwrapArgsSpec {
                        host_work_dir: host_work_dir.to_path_buf(),
                        mount_path: self.mount_path.clone(),
                        guest_cwd,
                        workspace_access,
                        network: effective_network,
                        ordered_rules: ordered_rules.to_vec(),
                        env,
                        command_argv,
                    });
                    let out = unix::run_unix_sandbox_process(
                        bin,
                        &args,
                        host_work_dir,
                        None,
                        req.stdin,
                        req.timeout_ms,
                        req.max_output_bytes,
                        req.capture_output,
                        req.abort_flag,
                        req.on_stdout_chunk,
                        req.on_stderr_chunk,
                    )?;
                    Ok((out, rollback_on_nonzero))
                }
            }
        }

        #[cfg(not(unix))]
        {
            let _ = (
                &self.mount_path,
                host_work_dir,
                tmp_dir,
                workspace_access,
                effective_network,
                ordered_rules,
                req,
                rollback_on_nonzero,
            );
            Err(OsError::unavailable(
                "native OS sandbox is unavailable on this host platform",
            ))
        }
    }
}

fn merge_and_sort_ordered_rules(
    config: &NativeOsConfig,
    derived_rules: &[(PathBuf, FsAccessLevel)],
) -> Vec<(PathBuf, FsAccessLevel)> {
    let mut ordered_rules: Vec<(PathBuf, FsAccessLevel)> = Vec::new();
    for p in &config.extra_writable_paths {
        ordered_rules.push((unix::canonicalize_best_effort(p), FsAccessLevel::Rw));
    }
    for p in &config.extra_read_only_paths {
        ordered_rules.push((unix::canonicalize_best_effort(p), FsAccessLevel::Ro));
    }
    for p in &config.deny_paths {
        ordered_rules.push((unix::canonicalize_best_effort(p), FsAccessLevel::Deny));
    }
    ordered_rules.extend(derived_rules.iter().cloned());
    ordered_rules.sort_by_key(|(p, access)| unix::rule_sort_key(p, *access));
    ordered_rules
}

#[cfg(any(unix, test))]
fn build_seatbelt_exec_args(profile: String, command_argv: Vec<String>) -> Vec<String> {
    let mut args = Vec::with_capacity(3 + command_argv.len());
    args.push("-p".to_string());
    args.push(profile);
    args.push("--".to_string());
    args.extend(command_argv);
    args
}

#[cfg(any(unix, test))]
fn resolve_bwrap_guest_cwd(
    mount_path: &str,
    requested_cwd: Option<&str>,
    host_work_dir: &Path,
    workspace_access: FsAccessLevel,
) -> String {
    if matches!(workspace_access, FsAccessLevel::Deny | FsAccessLevel::List) {
        return mount_path.to_string();
    }
    let Some(raw) = requested_cwd else {
        return mount_path.to_string();
    };
    let Ok(norm) = normalize_path(raw) else {
        return mount_path.to_string();
    };
    if norm == mount_path {
        return mount_path.to_string();
    }
    if let Some(rel) = rel_from_prefix(&norm, mount_path)
        && !rel.is_empty()
        && let Ok(candidate) = join_host_rel(host_work_dir, rel)
        && let Ok(real_candidate) = fs::canonicalize(&candidate)
        && real_candidate.is_dir()
    {
        let clean_candidate = canonicalize_clean(&real_candidate);
        let clean_root = canonicalize_clean(host_work_dir);
        if path_is_within(&clean_candidate, &clean_root) {
            return norm;
        }
    }
    mount_path.to_string()
}

#[cfg(unix)]
fn detect_posix_shell() -> &'static str {
    use std::os::unix::fs::PermissionsExt;

    for candidate in ["/bin/bash", "/usr/bin/bash"] {
        if let Ok(meta) = fs::metadata(candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return candidate;
        }
    }
    "/bin/sh"
}

#[cfg(any(unix, test))]
fn path_is_within(candidate: &Path, root: &Path) -> bool {
    candidate == root || candidate.starts_with(root)
}

impl Drop for NativeOsSandbox {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_exec_args_include_double_dash_terminator() {
        let args = build_seatbelt_exec_args(
            "(version 1)\n(deny default)\n".to_string(),
            vec!["-p".to_string(), "arg".to_string()],
        );
        assert_eq!(
            args,
            vec![
                "-p".to_string(),
                "(version 1)\n(deny default)\n".to_string(),
                "--".to_string(),
                "-p".to_string(),
                "arg".to_string(),
            ]
        );
    }

    #[test]
    fn merge_and_sort_canonicalizes_config_paths_and_orders_strictest_last() {
        let tmp = tempfile::tempdir().unwrap();
        let sub = tmp.path().join("sub");
        let deep = sub.join("deep");
        std::fs::create_dir_all(&deep).unwrap();

        let cfg = NativeOsConfig {
            extra_writable_paths: vec![tmp.path().join(".").join("sub")],
            extra_read_only_paths: vec![tmp.path().join("sub").join("deep").join("..")],
            deny_paths: vec![sub.clone()],
            ..NativeOsConfig::default()
        };
        let derived = vec![(deep.clone(), FsAccessLevel::List)];
        let merged = merge_and_sort_ordered_rules(&cfg, &derived);
        let canon_sub = unix::canonicalize_best_effort(&sub);

        assert_eq!(merged.len(), 4);
        assert_eq!(merged[0], (canon_sub.clone(), FsAccessLevel::Rw));
        assert_eq!(merged[1], (canon_sub.clone(), FsAccessLevel::Ro));
        assert_eq!(merged[2], (canon_sub, FsAccessLevel::Deny));
        assert_eq!(merged[3], (deep, FsAccessLevel::List));
    }

    #[test]
    fn bwrap_guest_cwd_is_confined_to_mount_path_and_existing_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let sub = ws.join("sub");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(ws.join("file.txt"), b"x").unwrap();

        assert_eq!(
            resolve_bwrap_guest_cwd("/work", Some("/work/sub"), &ws, FsAccessLevel::Rw),
            "/work/sub"
        );
        assert_eq!(
            resolve_bwrap_guest_cwd("/work", Some("/work/sub"), &ws, FsAccessLevel::Ro),
            "/work/sub"
        );
        // Deny / List workspaces mount empty tmpfs, so cwd must fall back to mount_path.
        assert_eq!(
            resolve_bwrap_guest_cwd("/work", Some("/work/sub"), &ws, FsAccessLevel::Deny),
            "/work"
        );
        assert_eq!(
            resolve_bwrap_guest_cwd("/work", Some("/work/sub"), &ws, FsAccessLevel::List),
            "/work"
        );
        // Outside mount_path, path traversal, nonexistent dir, or regular file fall back.
        assert_eq!(
            resolve_bwrap_guest_cwd("/work", Some("/etc"), &ws, FsAccessLevel::Rw),
            "/work"
        );
        assert_eq!(
            resolve_bwrap_guest_cwd("/work", Some("/work/../etc"), &ws, FsAccessLevel::Rw),
            "/work"
        );
        assert_eq!(
            resolve_bwrap_guest_cwd("/work", Some("/work/missing"), &ws, FsAccessLevel::Rw),
            "/work"
        );
        assert_eq!(
            resolve_bwrap_guest_cwd("/work", Some("/work/file.txt"), &ws, FsAccessLevel::Rw),
            "/work"
        );

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, ws.join("escape_link")).unwrap();
            assert_eq!(
                resolve_bwrap_guest_cwd("/work", Some("/work/escape_link"), &ws, FsAccessLevel::Rw),
                "/work"
            );
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::config::{OsErrorKind, OsSandboxBackendKind, ResolvedOsBackend};

    #[test]
    fn windows_native_driver_is_unavailable_and_auto_falls_back_to_wasm_os() {
        assert_eq!(
            detect_native_driver(NativeOsDriverSelector::Auto, None, None),
            None
        );
        assert_eq!(
            detect_native_driver(NativeOsDriverSelector::Bwrap, None, None),
            None
        );
        assert_eq!(
            detect_native_driver(NativeOsDriverSelector::Seatbelt, None, None),
            None
        );

        let err = NativeOsSandbox::new("/work", "/work", NativeOsConfig::default())
            .err()
            .expect("Windows native backend must report unavailable");
        assert_eq!(err.kind, OsErrorKind::Unavailable);
        assert_eq!(err.code, "OS_SANDBOX_UNAVAILABLE");

        let cfg = NativeOsConfig::default();
        assert_eq!(
            crate::resolve_os_backend(OsSandboxBackendKind::Native, &cfg),
            None
        );

        let caps = crate::detect_os_capabilities();
        assert!(caps.native_driver.is_none());
        #[cfg(feature = "wasm-os")]
        {
            assert_eq!(
                crate::resolve_os_backend(OsSandboxBackendKind::Auto, &cfg),
                Some(ResolvedOsBackend::WasmOs)
            );
            assert_eq!(caps.backends, vec!["wasm-os".to_string()]);
        }
    }
}
