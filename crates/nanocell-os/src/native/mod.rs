//! Host-process **Native OS Backend** supporting Linux `bwrap`, macOS `seatbelt`, and
//! zero-driver user-mode Windows `AppContainer` + `Job Object`.

pub mod unix;
#[cfg(windows)]
pub mod windows;

use std::fs;
use std::path::{Path, PathBuf};

use nanocell_engine::SharedVfs;
use nanocell_vfs::normalize_path;

#[cfg(any(unix, test))]
use crate::config::OsCommand;
use crate::config::{
    NativeOsConfig, NativeOsDriver, NativeOsDriverSelector, OsError, OsExecOutput, OsExecRequest,
    OsResult,
};
use crate::vfs_sync::{
    VfsStageMirror, canonicalize_clean, derive_host_policy_paths, remove_dir_with_retries,
};

#[cfg(unix)]
use self::unix::{BwrapArgsSpec, SeatbeltProfileSpec, build_bwrap_args, build_seatbelt_profile};

/// Detect whether a native OS sandbox driver (`bwrap` on Linux, `seatbelt` on macOS,
/// `appcontainer` on Windows) is available on the current host.
pub fn detect_native_driver(
    selector: NativeOsDriverSelector,
    bwrap_binary: Option<&Path>,
    seatbelt_binary: Option<&Path>,
) -> Option<NativeOsDriver> {
    let _ = (bwrap_binary, seatbelt_binary);

    #[cfg(target_os = "linux")]
    {
        let bin = bwrap_binary.unwrap_or_else(|| Path::new("bwrap"));
        let has_bwrap = unix::is_unix_executable_available(bin);
        return match selector {
            NativeOsDriverSelector::Auto | NativeOsDriverSelector::Bwrap if has_bwrap => {
                Some(NativeOsDriver::Bwrap)
            }
            _ => None,
        };
    }

    #[cfg(target_os = "macos")]
    {
        let bin = seatbelt_binary.unwrap_or_else(|| Path::new("/usr/bin/sandbox-exec"));
        let has_seatbelt = unix::is_unix_executable_available(bin);
        return match selector {
            NativeOsDriverSelector::Auto | NativeOsDriverSelector::Seatbelt if has_seatbelt => {
                Some(NativeOsDriver::Seatbelt)
            }
            _ => None,
        };
    }

    #[cfg(windows)]
    {
        let has_ac = windows::is_windows_appcontainer_available();
        match selector {
            NativeOsDriverSelector::Auto | NativeOsDriverSelector::AppContainer if has_ac => {
                Some(NativeOsDriver::AppContainer)
            }
            _ => None,
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = selector;
        None
    }
}

/// Host-process Native OS Sandbox instance bound to one session workspace.
pub struct NativeOsSandbox {
    driver: NativeOsDriver,
    mount_path: String,
    vfs_base_prefix: String,
    config: NativeOsConfig,
    direct_host_work_dir: Option<PathBuf>,
    stage_mirror: Option<VfsStageMirror>,
    sandbox_tmp_dir: Option<PathBuf>,
    #[cfg(windows)]
    appcontainer: Option<windows::AppContainerProfile>,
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
            #[cfg(windows)]
            appcontainer: None,
            booted: false,
        })
    }

    pub fn driver(&self) -> NativeOsDriver {
        self.driver
    }

    pub fn booted(&self) -> bool {
        self.booted
    }

    /// Initialize temporary staging/scratch directories and platform isolation profiles.
    pub fn boot(&mut self) -> OsResult<()> {
        if self.booted {
            return Ok(());
        }
        if self.sandbox_tmp_dir.is_none() {
            let tmp =
                std::env::temp_dir().join(format!("nanocell-os-tmp-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&tmp)
                .map_err(|e| OsError::runtime(format!("create OS sandbox tmp dir failed: {e}")))?;
            self.sandbox_tmp_dir = Some(canonicalize_clean(&tmp));
        }
        if self.direct_host_work_dir.is_none() && self.stage_mirror.is_none() {
            self.stage_mirror = Some(VfsStageMirror::new(&self.vfs_base_prefix)?);
        }
        #[cfg(windows)]
        if self.driver == NativeOsDriver::AppContainer && self.appcontainer.is_none() {
            self.appcontainer = Some(windows::AppContainerProfile::create()?);
        }
        self.booted = true;
        Ok(())
    }

    /// Stop the native sandbox and release temporary directories, profiles, and external ACLs.
    pub fn stop(&mut self) {
        self.booted = false;
        #[cfg(windows)]
        if let Some(mut ac) = self.appcontainer.take() {
            ac.cleanup();
        }
        if let Some(mut mirror) = self.stage_mirror.take() {
            mirror.cleanup();
        }
        if let Some(tmp) = self.sandbox_tmp_dir.take() {
            remove_dir_with_retries(&tmp);
        }
    }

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
        if let Some(rel) = norm
            .strip_prefix(&self.mount_path)
            .and_then(|s| s.strip_prefix('/'))
        {
            let mut candidate = host_work_dir.to_path_buf();
            for seg in rel.split('/').filter(|s| !s.is_empty()) {
                candidate.push(seg);
            }
            if candidate.is_dir() {
                return candidate;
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

        let atomic_snap_id = if req.atomic {
            let mut g = raw_vfs
                .lock()
                .map_err(|_| OsError::runtime("VFS mutex poisoned before OS atomic snapshot"))?;
            let snap = g
                .snapshot(Some("__nanocell_os_native_atomic"))
                .map_err(|e| OsError::runtime(format!("create OS atomic snapshot failed: {e}")))?;
            Some(snap.id)
        } else {
            None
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
        let effective_network = self.config.network && req.network_policy.allow_network;

        let mut read_only_paths = self.config.extra_read_only_paths.clone();
        read_only_paths.extend(derived.read_only_paths.clone());
        let mut writable_paths = self.config.extra_writable_paths.clone();
        writable_paths.extend(derived.writable_paths.clone());
        let mut deny_paths = self.config.deny_paths.clone();
        deny_paths.extend(derived.deny_paths.clone());

        let exec_result = self.dispatch_platform_exec(
            &host_work_dir,
            &tmp_dir,
            derived.workspace_read_only,
            effective_network,
            &read_only_paths,
            &writable_paths,
            &deny_paths,
            req,
        );

        let finalize = |snap_id: Option<String>,
                        should_rollback: bool,
                        mirror: &mut Option<VfsStageMirror>| {
            if let Some(id) = snap_id {
                if let Ok(mut g) = raw_vfs.lock() {
                    if should_rollback {
                        let _ = g.rollback(&id);
                    }
                    let _ = g.delete_snapshot(&id);
                }
                if should_rollback && let Some(m) = mirror.as_mut() {
                    let _ = m.sync_out(policy_vfs);
                }
            }
        };

        match exec_result {
            Ok((output, rollback_on_nonzero)) => {
                let should_rollback = atomic_snap_id.is_some()
                    && (output.timed_out
                        || output.aborted
                        || (rollback_on_nonzero && output.exit_code != 0));
                if !should_rollback && let Some(mirror) = self.stage_mirror.as_mut() {
                    mirror.sync_in(policy_vfs)?;
                }
                finalize(atomic_snap_id, should_rollback, &mut self.stage_mirror);
                Ok(output)
            }
            Err(err) => {
                finalize(atomic_snap_id, true, &mut self.stage_mirror);
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_platform_exec(
        &mut self,
        host_work_dir: &Path,
        tmp_dir: &Path,
        work_dir_read_only: bool,
        effective_network: bool,
        read_only_paths: &[PathBuf],
        writable_paths: &[PathBuf],
        deny_paths: &[PathBuf],
        req: OsExecRequest,
    ) -> OsResult<(OsExecOutput, bool)> {
        let rollback_on_nonzero = req.rollback_on_non_zero_exit;

        #[cfg(unix)]
        {
            let command_argv = match req.command {
                OsCommand::Shell(script) => vec!["/bin/sh".to_string(), "-c".to_string(), script],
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
            env.insert(
                "HOME".to_string(),
                if self.driver == NativeOsDriver::Bwrap {
                    self.mount_path.clone()
                } else {
                    host_work_dir.to_string_lossy().into_owned()
                },
            );
            env.insert(
                "TMPDIR".to_string(),
                if self.driver == NativeOsDriver::Bwrap {
                    "/tmp".to_string()
                } else {
                    tmp_dir.to_string_lossy().into_owned()
                },
            );

            match self.driver {
                NativeOsDriver::Seatbelt => {
                    let profile = build_seatbelt_profile(&SeatbeltProfileSpec {
                        work_dir: host_work_dir.to_path_buf(),
                        tmp_dir: tmp_dir.to_path_buf(),
                        work_dir_read_only,
                        network: effective_network,
                        read_only_paths: read_only_paths.to_vec(),
                        writable_paths: writable_paths.to_vec(),
                        deny_paths: deny_paths.to_vec(),
                    });
                    let bin = self
                        .config
                        .seatbelt_binary
                        .as_deref()
                        .unwrap_or_else(|| Path::new("/usr/bin/sandbox-exec"));
                    let mut args = vec!["-p".to_string(), profile];
                    args.extend(command_argv);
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
                    let guest_cwd = req
                        .cwd
                        .as_deref()
                        .and_then(|c| normalize_path(c).ok())
                        .unwrap_or_else(|| self.mount_path.clone());
                    let bin = self
                        .config
                        .bwrap_binary
                        .as_deref()
                        .unwrap_or_else(|| Path::new("bwrap"));
                    let args = build_bwrap_args(&BwrapArgsSpec {
                        host_work_dir: host_work_dir.to_path_buf(),
                        mount_path: self.mount_path.clone(),
                        guest_cwd,
                        work_dir_read_only,
                        network: effective_network,
                        read_only_paths: read_only_paths.to_vec(),
                        writable_paths: writable_paths.to_vec(),
                        deny_paths: deny_paths.to_vec(),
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
                NativeOsDriver::AppContainer => Err(OsError::unavailable(
                    "Windows AppContainer driver is unavailable on Unix hosts",
                )),
            }
        }

        #[cfg(windows)]
        {
            let cwd = self.resolve_host_cwd(req.cwd.as_deref(), host_work_dir);
            let track_work_dir = self.direct_host_work_dir.is_some();
            let profile = self
                .appcontainer
                .as_mut()
                .ok_or_else(|| OsError::runtime("Windows AppContainer profile not initialized"))?;

            // Always grant the sandbox SID access to its private tmpDir and workspace.
            profile.grant_read_write(tmp_dir, false)?;
            if work_dir_read_only {
                profile.grant_read_only(host_work_dir, false, track_work_dir)?;
            } else {
                profile.grant_read_write(host_work_dir, track_work_dir)?;
            }

            // Apply explicit writable/read-only/deny paths (tracking external host paths for cleanup).
            for p in writable_paths {
                let external = !p.starts_with(host_work_dir) || track_work_dir;
                profile.grant_read_write(p, external)?;
            }
            for p in read_only_paths {
                let inside_writable_ws = !work_dir_read_only && p.starts_with(host_work_dir);
                let external = !p.starts_with(host_work_dir) || track_work_dir;
                profile.grant_read_only(p, inside_writable_ws, external)?;
            }
            for p in deny_paths {
                let external = !p.starts_with(host_work_dir) || track_work_dir;
                profile.deny_all(p, external)?;
            }

            let out = windows::run_windows_appcontainer(windows::WindowsSandboxExecParams {
                profile,
                command: &req.command,
                work_dir: host_work_dir,
                cwd: &cwd,
                tmp_dir,
                env: &req.env,
                network: effective_network,
                max_processes: self.config.max_processes,
                memory_limit_bytes: self.config.memory_limit_bytes,
                stdin_bytes: req.stdin,
                timeout_ms: req.timeout_ms,
                max_output_bytes: req.max_output_bytes,
                capture_output: req.capture_output,
                abort_flag: req.abort_flag,
                on_stdout_chunk: req.on_stdout_chunk,
                on_stderr_chunk: req.on_stderr_chunk,
            })?;
            Ok((out, rollback_on_nonzero))
        }

        #[cfg(not(any(unix, windows)))]
        {
            let _ = (
                host_work_dir,
                tmp_dir,
                work_dir_read_only,
                effective_network,
                read_only_paths,
                writable_paths,
                deny_paths,
                req,
                rollback_on_nonzero,
            );
            Err(OsError::unavailable(
                "native OS sandbox is unsupported on this target platform",
            ))
        }
    }
}

impl Drop for NativeOsSandbox {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::config::OsFsPolicy;
    use nanocell_engine::NetworkPolicy;
    use nanocell_vfs::{
        FsAccessLevel, FsPolicyRule, MemoryVfs, PolicyVfs, PolicyVfsOptions, Vfs, WriteFileOptions,
    };
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    fn make_req(cmd: &str) -> OsExecRequest {
        OsExecRequest {
            command: OsCommand::Shell(cmd.to_string()),
            cwd: None,
            env: BTreeMap::new(),
            stdin: Vec::new(),
            timeout_ms: Some(15_000),
            max_output_bytes: 256 * 1024,
            capture_output: true,
            atomic: false,
            rollback_on_non_zero_exit: false,
            fs_policy: OsFsPolicy::default(),
            network_policy: Arc::new(NetworkPolicy::default()),
            abort_flag: None,
            on_stdout_chunk: None,
            on_stderr_chunk: None,
            cli_handler: None,
            cli_commands: Vec::new(),
        }
    }

    #[test]
    fn windows_appcontainer_reads_and_writes_workspace_and_syncs_vfs() {
        let mut mem = MemoryVfs::new();
        mem.write_file(
            "/work/input.txt",
            b"hello-appcontainer",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        let shared: SharedVfs = Arc::new(Mutex::new(Box::new(mem)));

        let mut sb = NativeOsSandbox::new("/work", "/work", NativeOsConfig::default()).unwrap();
        assert_eq!(sb.driver(), NativeOsDriver::AppContainer);

        let streamed = Arc::new(Mutex::new(Vec::<u8>::new()));
        let streamed_cb = Arc::clone(&streamed);
        let mut req = make_req("type input.txt && echo written-from-ac> output.txt");
        req.on_stdout_chunk = Some(Arc::new(move |chunk: &[u8]| {
            if let Ok(mut g) = streamed_cb.lock() {
                g.extend_from_slice(chunk);
            }
        }));

        let out = sb.exec(&shared, &shared, req).unwrap();
        assert_eq!(
            out.exit_code,
            0,
            "stderr={}",
            String::from_utf8_lossy(&out.stderr_bytes)
        );
        let stdout_str = String::from_utf8_lossy(&out.stdout_bytes);
        assert!(stdout_str.contains("hello-appcontainer"), "stdout={stdout_str}");
        assert_eq!(*streamed.lock().unwrap(), out.stdout_bytes);

        let written = shared.lock().unwrap().read_file("/work/output.txt").unwrap();
        assert!(
            String::from_utf8_lossy(&written).contains("written-from-ac"),
            "written={:?}",
            String::from_utf8_lossy(&written)
        );
        sb.stop();
        assert!(!sb.booted());
    }

    #[test]
    fn windows_appcontainer_enforces_readonly_deny_and_outside_isolation() {
        let mut mem = MemoryVfs::new();
        mem.write_file(
            "/work/ro/locked.txt",
            b"immutable",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        mem.write_file(
            "/work/secret/key.txt",
            b"top-secret",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        let raw_vfs: SharedVfs = Arc::new(Mutex::new(Box::new(mem)));

        let rules = vec![
            FsPolicyRule {
                prefix: "/work/ro".to_string(),
                access: FsAccessLevel::Ro,
            },
            FsPolicyRule {
                prefix: "/work/secret".to_string(),
                access: FsAccessLevel::Deny,
            },
        ];
        let pvfs = PolicyVfs::new(
            nanocell_vfs::SharedVfsHandle(Arc::clone(&raw_vfs)),
            PolicyVfsOptions {
                rules: rules.clone(),
                default_access: FsAccessLevel::Rw,
                on_audit: None,
            },
        )
        .unwrap();
        let policy_vfs: SharedVfs = Arc::new(Mutex::new(Box::new(pvfs)));

        // Also create an unauthorized host file outside the sandbox workspace.
        let outside_dir = tempfile::tempdir().unwrap();
        let outside_file = outside_dir.path().join("private.txt");
        fs::write(&outside_file, b"host-private").unwrap();

        let mut sb = NativeOsSandbox::new(
            "/work",
            "/work",
            NativeOsConfig {
                network: false,
                ..NativeOsConfig::default()
            },
        )
        .unwrap();

        // 1. Reading ro works, writing to ro fails inside AppContainer.
        let mut req_ro = make_req(r"type ro\locked.txt && (echo hacked> ro\locked.txt)");
        req_ro.fs_policy = OsFsPolicy {
            default_access: FsAccessLevel::Rw,
            rules: rules.clone(),
        };
        let res_ro = sb.exec(&policy_vfs, &raw_vfs, req_ro).unwrap();
        assert_ne!(
            res_ro.exit_code,
            0,
            "write into ro subdir must fail; stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&res_ro.stdout_bytes),
            String::from_utf8_lossy(&res_ro.stderr_bytes)
        );
        assert!(String::from_utf8_lossy(&res_ro.stdout_bytes).contains("immutable"));
        assert_eq!(
            raw_vfs.lock().unwrap().read_file("/work/ro/locked.txt").unwrap(),
            b"immutable"
        );

        // 2. Reading an unauthorized host file outside workspace is blocked by AppContainer.
        let mut req_outside = make_req(&format!("type \"{}\"", outside_file.display()));
        req_outside.fs_policy = OsFsPolicy {
            default_access: FsAccessLevel::Rw,
            rules,
        };
        let res_outside = sb.exec(&policy_vfs, &raw_vfs, req_outside).unwrap();
        assert_ne!(
            res_outside.exit_code,
            0,
            "AppContainer must block reading outside host files; stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&res_outside.stdout_bytes),
            String::from_utf8_lossy(&res_outside.stderr_bytes)
        );
        assert!(!String::from_utf8_lossy(&res_outside.stdout_bytes).contains("host-private"));
    }

    #[test]
    fn windows_appcontainer_kills_process_tree_on_timeout_and_rolls_back_atomic() {
        let mut mem = MemoryVfs::new();
        mem.write_file(
            "/work/state.txt",
            b"before",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        let shared: SharedVfs = Arc::new(Mutex::new(Box::new(mem)));

        let mut sb = NativeOsSandbox::new("/work", "/work", NativeOsConfig::default()).unwrap();
        let mut req = make_req("echo dirty> state.txt && for /L %i in (1,1,100000000) do @cd .");
        req.timeout_ms = Some(400);
        req.atomic = true;

        let out = sb.exec(&shared, &shared, req).unwrap();
        assert!(
            out.timed_out,
            "expected timeout, got exit={} stderr={:?}",
            out.exit_code,
            String::from_utf8_lossy(&out.stderr_bytes)
        );
        assert_eq!(
            shared.lock().unwrap().read_file("/work/state.txt").unwrap(),
            b"before",
            "atomic rollback must restore state.txt after timeout"
        );
    }

    #[test]
    fn windows_appcontainer_blocks_tcp_network_when_disabled_and_supports_direct_host_dir() {
        // Bind a real local TCP listener on loopback; AppContainer with `network: false` must fail to connect.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let direct_ws = tempfile::tempdir().unwrap();
        fs::write(direct_ws.path().join("seed.txt"), b"direct-host").unwrap();

        let shared: SharedVfs = Arc::new(Mutex::new(Box::new(MemoryVfs::new())));
        let mut sb = NativeOsSandbox::new(
            "/work",
            "/work",
            NativeOsConfig {
                host_work_dir: Some(direct_ws.path().to_path_buf()),
                network: false,
                ..NativeOsConfig::default()
            },
        )
        .unwrap();

        // Direct host_work_dir read/write works without staging mirror.
        let out_rw = sb
            .exec(
                &shared,
                &shared,
                make_req("type seed.txt && echo direct-out> created.txt"),
            )
            .unwrap();
        assert_eq!(out_rw.exit_code, 0);
        assert!(String::from_utf8_lossy(&out_rw.stdout_bytes).contains("direct-host"));
        assert!(
            fs::read_to_string(direct_ws.path().join("created.txt"))
                .unwrap()
                .contains("direct-out")
        );

        // Outbound TCP connection via inbox `curl.exe` is kernel-blocked when `network: false`.
        let curl_path = Path::new(r"C:\Windows\System32\curl.exe");
        if curl_path.exists() {
            let mut req_net = make_req(&format!(
                "curl.exe -sS --max-time 2 http://127.0.0.1:{port}/"
            ));
            req_net.network_policy = Arc::new(NetworkPolicy {
                allow_network: false,
                ..NetworkPolicy::default()
            });
            let out_net = sb.exec(&shared, &shared, req_net).unwrap();
            assert_ne!(
                out_net.exit_code, 0,
                "AppContainer with network=false must block TCP connect to 127.0.0.1:{port}"
            );
        }

        sb.stop();
        drop(listener);
    }
}
