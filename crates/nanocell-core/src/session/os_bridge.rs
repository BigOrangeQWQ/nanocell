//! Session-scoped lazy bridge to `nanocell-os` (**Wasm-Linux Backend** and **Native OS Backend**).
//!
//! Keeps OS Sandbox initialization completely lazy until the first OS execution or explicit
//! `boot`/`warmup` control call, enforces POSIX auto-routing rules, and isolates blocking OS calls
//! off Tokio worker threads.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use nanocell_engine::{NetworkPolicy, SharedVfs};
use nanocell_os::{
    JitStatsSnapshot, NativeOsDriver, NativeOsSandbox, OsCommand, OsControlAction, OsExecOutput,
    OsExecRequest, OsSandboxConfig, OsSandboxStatus, ResolvedOsBackend, WasmOsSandbox,
    WasmOsSandboxParams, detect_configured_native_driver, has_explicit_os_directive,
    resolve_os_backend,
};
use nanocell_vfs::{
    FileType, MountVfs, Vfs, VfsRwLock, is_normalized_subpath_or_equal, normalize_path,
};

use crate::error::{CoreError, CoreResult};
use crate::mount::MountInfo;
use crate::quickjs::module::{source_uses_esm_syntax, strip_typescript_oxc};

/// Standard POSIX `PATH` injected when escalating JS/TS/Python or Core shell commands into
/// a POSIX OS Sandbox so guest `node` / `python3` / system tools are discoverable.
pub(crate) const OS_POSIX_DEFAULT_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const WASM_OS_MAX_VCPUS: u32 = 16;
const WASM_OS_MIN_MEMORY_MIB: u32 = 48;
const WASM_OS_MAX_MEMORY_MIB: u32 = 2048;

pub(crate) struct SessionOsManager {
    config: OsSandboxConfig,
    enabled: bool,
    resolved_backend: Option<ResolvedOsBackend>,
    native_driver: Option<NativeOsDriver>,
    mount_path: String,
    work_dir: String,
    home_dir: String,
    default_vfs: SharedVfs,
    raw_vfs: SharedVfs,
    default_network_policy: RwLock<Arc<NetworkPolicy>>,
    runtime_handle: tokio::runtime::Handle,
    wasm_slot: Mutex<Option<Arc<WasmOsSandbox>>>,
    native_slot: Mutex<Option<NativeOsSandbox>>,
    native_booted: AtomicBool,
    active_aborts: Mutex<BTreeMap<u64, Arc<AtomicBool>>>,
    next_abort_id: AtomicU64,
}

impl SessionOsManager {
    pub(crate) fn new(
        config: OsSandboxConfig,
        work_dir: String,
        home_dir: String,
        default_vfs: SharedVfs,
        raw_vfs: SharedVfs,
        default_network_policy: Arc<NetworkPolicy>,
        runtime_handle: tokio::runtime::Handle,
    ) -> CoreResult<Self> {
        let mount_path = match config.mount_path.as_deref() {
            Some(p) => normalize_path(p)
                .map_err(|e| CoreError::invalid_arg(format!("invalid os.mountPath '{p}': {e}")))?,
            None => work_dir.clone(),
        };
        let enabled = config.enabled;
        let resolved_backend = if enabled {
            resolve_os_backend(config.backend, &config.native)
        } else {
            None
        };
        let native_driver = if resolved_backend == Some(ResolvedOsBackend::Native) {
            detect_configured_native_driver(&config.native)
        } else {
            None
        };

        // Fail fast at session creation on invalid OS backend configuration rather than
        // deferring validation errors until the first lazy boot.
        if enabled {
            match resolved_backend {
                Some(ResolvedOsBackend::WasmOs) => {
                    if mount_path == "/" {
                        return Err(CoreError::invalid_arg(
                            "os.mountPath cannot be '/' for wasm-os backend",
                        ));
                    }
                    if let Some(cpus) = config.wasm_os.cpus
                        && !(1..=WASM_OS_MAX_VCPUS).contains(&cpus)
                    {
                        return Err(CoreError::invalid_arg(format!(
                            "os.wasmOs.cpus must be in 1..={WASM_OS_MAX_VCPUS}, got {cpus}"
                        )));
                    }
                    if let Some(mem) = config.wasm_os.memory_mib
                        && !(WASM_OS_MIN_MEMORY_MIB..=WASM_OS_MAX_MEMORY_MIB).contains(&mem)
                    {
                        return Err(CoreError::invalid_arg(format!(
                            "os.wasmOs.memoryMib must be in {WASM_OS_MIN_MEMORY_MIB}..={WASM_OS_MAX_MEMORY_MIB}, got {mem}"
                        )));
                    }
                }
                Some(ResolvedOsBackend::Native) => {
                    if let Some(ref host_dir) = config.native.host_work_dir
                        && host_dir.as_os_str().to_string_lossy().trim().is_empty()
                    {
                        return Err(CoreError::invalid_arg(
                            "os.native.hostWorkDir cannot be empty",
                        ));
                    }
                }
                None => {}
            }
        }

        Ok(Self {
            config,
            enabled,
            resolved_backend,
            native_driver,
            mount_path,
            work_dir,
            home_dir,
            default_vfs,
            raw_vfs,
            default_network_policy: RwLock::new(default_network_policy),
            runtime_handle,
            wasm_slot: Mutex::new(None),
            native_slot: Mutex::new(None),
            native_booted: AtomicBool::new(false),
            active_aborts: Mutex::new(BTreeMap::new()),
            next_abort_id: AtomicU64::new(1),
        })
    }

    pub(crate) fn mount_path(&self) -> &str {
        &self.mount_path
    }

    pub(crate) fn is_wasm_os(&self) -> bool {
        self.enabled && self.resolved_backend == Some(ResolvedOsBackend::WasmOs)
    }

    pub(crate) fn set_network_policy(&self, policy: Arc<NetworkPolicy>) {
        if let Ok(mut g) = self.default_network_policy.write() {
            *g = Arc::clone(&policy);
        }
        if let Ok(slot) = self.wasm_slot.lock()
            && let Some(sb) = slot.as_ref()
        {
            sb.set_default_network_policy(policy);
        }
    }

    pub(crate) fn sync_extra_mounts(&self, extra_mounts: Vec<(String, String)>) -> CoreResult<()> {
        let sb = self.wasm_slot.lock().ok().and_then(|g| g.clone());
        if let Some(sb) = sb {
            sb.sync_extra_mounts(extra_mounts)?;
        }
        Ok(())
    }

    fn abort_in_flight(&self) {
        let flags: Vec<Arc<AtomicBool>> = self
            .active_aborts
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        for flag in flags {
            flag.store(true, Ordering::SeqCst);
        }
    }

    pub(crate) fn disabled_status() -> OsSandboxStatus {
        OsSandboxStatus {
            enabled: false,
            available: false,
            backend: None,
            driver: None,
            booted: false,
            distro: None,
            jit: None,
        }
    }

    /// Returns `true` when this session has an enabled and available OS Sandbox backend
    /// (`wasm-os`, Linux `bwrap`, or macOS `seatbelt`).
    pub(crate) fn is_posix_available(&self) -> bool {
        self.enabled && self.resolved_backend.is_some()
    }

    /// Returns the effective Linux distro identifier when `wasm-os` is selected (used to
    /// advertise lazy OS distro commands in virtual `/usr/bin`).
    pub(crate) fn wasm_distro_for_virtual_bin(&self) -> Option<String> {
        if self.is_wasm_os() {
            Some(self.config.wasm_os.effective_distro())
        } else {
            None
        }
    }

    pub(crate) fn status(&self) -> OsSandboxStatus {
        if !self.enabled {
            return Self::disabled_status();
        }
        match self.resolved_backend {
            None => OsSandboxStatus {
                enabled: true,
                available: false,
                backend: None,
                driver: None,
                booted: false,
                distro: None,
                jit: None,
            },
            Some(ResolvedOsBackend::WasmOs) => {
                let live = self.wasm_slot.lock().ok().and_then(|g| g.clone());
                let (booted, distro, jit) = match live {
                    Some(sb) => (
                        sb.is_booted(),
                        sb.distro().to_string(),
                        sb.jit_stats(),
                    ),
                    None => (
                        false,
                        self.config.wasm_os.effective_distro(),
                        JitStatsSnapshot {
                            enabled: self.config.wasm_os.jit,
                            ..JitStatsSnapshot::default()
                        },
                    ),
                };
                OsSandboxStatus {
                    enabled: true,
                    available: true,
                    backend: Some(ResolvedOsBackend::WasmOs),
                    driver: None,
                    booted,
                    distro: Some(distro),
                    jit: Some(jit),
                }
            }
            Some(ResolvedOsBackend::Native) => OsSandboxStatus {
                enabled: true,
                available: true,
                backend: Some(ResolvedOsBackend::Native),
                driver: self.native_driver,
                booted: self.native_booted.load(Ordering::Acquire),
                distro: None,
                jit: None,
            },
        }
    }

    pub(crate) fn require_backend(&self) -> CoreResult<ResolvedOsBackend> {
        if !self.enabled {
            return Err(CoreError::os_unavailable(
                "OS Sandbox is disabled for this session",
            ));
        }
        self.resolved_backend.ok_or_else(|| {
            CoreError::os_unavailable(format!(
                "requested OS Sandbox backend '{}' is unavailable on this host",
                self.config.backend.as_str()
            ))
        })
    }

    fn ensure_wasm_sandbox(
        &self,
        extra_mounts: Vec<(String, String)>,
    ) -> CoreResult<Arc<WasmOsSandbox>> {
        let mut slot = self
            .wasm_slot
            .lock()
            .map_err(|_| CoreError::runtime("OS Sandbox wasm slot mutex poisoned"))?;
        if let Some(existing) = slot.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let default_net = self
            .default_network_policy
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(NetworkPolicy::default()));
        let sandbox = Arc::new(WasmOsSandbox::new(WasmOsSandboxParams {
            config: self.config.wasm_os.clone(),
            mount_path: self.mount_path.clone(),
            vfs_base_prefix: self.work_dir.clone(),
            home_dir: (self.mount_path == self.work_dir).then(|| self.home_dir.clone()),
            extra_mounts,
            default_vfs: Arc::clone(&self.default_vfs),
            default_network_policy: default_net,
            cache_dir: self.config.cache_dir.clone(),
            data_dir: self.config.data_dir.clone(),
            runtime_handle: self.runtime_handle.clone(),
        })?);
        *slot = Some(Arc::clone(&sandbox));
        Ok(sandbox)
    }

    /// Execute a lifecycle control action (`Status`, `Boot`, `Stop`, `Warmup`) synchronously.
    /// Must NOT be called directly on a Tokio runtime thread for `Boot`/`Warmup`/`Stop`.
    pub(crate) fn control_blocking(
        &self,
        action: OsControlAction,
        extra_mounts: Vec<(String, String)>,
    ) -> CoreResult<OsSandboxStatus> {
        match action {
            OsControlAction::Status => Ok(self.status()),
            OsControlAction::Stop => {
                // Signal in-flight OS executions to abort promptly before waiting for teardown locks.
                self.abort_in_flight();
                if let Ok(slot) = self.wasm_slot.lock()
                    && let Some(sb) = slot.clone()
                {
                    drop(slot);
                    sb.stop()?;
                }
                if let Ok(mut slot) = self.native_slot.lock()
                    && let Some(sb) = slot.as_mut()
                {
                    sb.stop();
                    self.native_booted.store(false, Ordering::Release);
                }
                Ok(self.status())
            }
            OsControlAction::Boot => {
                let backend = self.require_backend()?;
                match backend {
                    ResolvedOsBackend::WasmOs => {
                        let sb = self.ensure_wasm_sandbox(extra_mounts.clone())?;
                        let _ = sb.sync_extra_mounts(extra_mounts);
                        sb.boot()?;
                    }
                    ResolvedOsBackend::Native => {
                        let mut slot = self.native_slot.lock().map_err(|_| {
                            CoreError::runtime("OS Sandbox native slot mutex poisoned")
                        })?;
                        if slot.is_none() {
                            *slot = Some(NativeOsSandbox::new(
                                &self.mount_path,
                                &self.work_dir,
                                self.config.native.clone(),
                            )?);
                        }
                        if let Some(sb) = slot.as_mut() {
                            sb.boot()?;
                            self.native_booted.store(sb.booted(), Ordering::Release);
                        }
                    }
                }
                Ok(self.status())
            }
            OsControlAction::Warmup => {
                let backend = self.require_backend()?;
                if backend == ResolvedOsBackend::WasmOs {
                    let sb = self.ensure_wasm_sandbox(extra_mounts)?;
                    sb.warmup()?;
                }
                Ok(self.status())
            }
        }
    }

    /// Execute a command inside the configured OS Sandbox backend synchronously.
    /// Must be invoked inside `spawn_blocking` when called from an async context.
    pub(crate) fn exec_blocking(
        &self,
        req: OsExecRequest,
        exec_vfs: SharedVfs,
        extra_mounts: Vec<(String, String)>,
    ) -> CoreResult<OsExecOutput> {
        let backend = self.require_backend()?;
        let abort_id = req.abort_flag.as_ref().map(|flag| {
            let id = self.next_abort_id.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut map) = self.active_aborts.lock() {
                map.insert(id, Arc::clone(flag));
            }
            id
        });
        struct AbortRegGuard<'a> {
            mgr: &'a SessionOsManager,
            id: Option<u64>,
        }
        impl Drop for AbortRegGuard<'_> {
            fn drop(&mut self) {
                if let Some(id) = self.id.take()
                    && let Ok(mut map) = self.mgr.active_aborts.lock()
                {
                    map.remove(&id);
                }
            }
        }
        let _abort_guard = AbortRegGuard {
            mgr: self,
            id: abort_id,
        };

        match backend {
            ResolvedOsBackend::WasmOs => {
                let sb = self.ensure_wasm_sandbox(extra_mounts.clone())?;
                let _ = sb.sync_extra_mounts(extra_mounts);
                Ok(sb.exec(req, Some(exec_vfs))?)
            }
            ResolvedOsBackend::Native => {
                let mut slot = self
                    .native_slot
                    .lock()
                    .map_err(|_| CoreError::runtime("OS Sandbox native slot mutex poisoned"))?;
                if slot.is_none() {
                    *slot = Some(NativeOsSandbox::new(
                        &self.mount_path,
                        &self.work_dir,
                        self.config.native.clone(),
                    )?);
                }
                let Some(sb) = slot.as_mut() else {
                    return Err(CoreError::runtime(
                        "OS Sandbox native backend failed to initialize",
                    ));
                };
                let res = sb.exec(&exec_vfs, &self.raw_vfs, req);
                self.native_booted.store(sb.booted(), Ordering::Release);
                Ok(res?)
            }
        }
    }
}

/// Map a VFS `cwd` rooted under `work_dir` to the configured OS Sandbox `mount_path`.
pub(crate) fn translate_os_cwd(cwd: &str, work_dir: &str, mount_path: &str) -> String {
    if work_dir == mount_path {
        return cwd.to_string();
    }
    if !is_normalized_subpath_or_equal(cwd, work_dir) {
        return cwd.to_string();
    }
    if cwd == work_dir {
        return mount_path.to_string();
    }
    let suffix = if work_dir == "/" {
        cwd
    } else {
        &cwd[work_dir.len()..]
    };
    if mount_path == "/" {
        suffix.to_string()
    } else {
        format!("{mount_path}{suffix}")
    }
}

/// Linux OS root paths that must never be shadowed by 9P mounts.
const OS_RESERVED_ROOT_PATHS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run", "/sbin", "/sys",
    "/tmp", "/usr", "/var",
];

/// Kernel-owned subtrees where even nested 9P mounts are disallowed.
const OS_KERNEL_PREFIXES: &[&str] = &["/dev", "/proc", "/run", "/sys", "/tmp"];

fn is_mountable_os_path(path: &str) -> bool {
    let Ok(norm) = normalize_path(path) else {
        return false;
    };
    if OS_RESERVED_ROOT_PATHS.contains(&norm.as_str()) {
        return false;
    }
    !OS_KERNEL_PREFIXES
        .iter()
        .any(|prefix| is_normalized_subpath_or_equal(&norm, prefix))
}

/// Collect active session mounts, `$HOME`, `/usr/lib/nanocell`, and user-created non-OS
/// top-level VFS directories using an already-locked [`MountVfs`].
pub(crate) fn collect_os_extra_mounts_locked(
    root: &mut MountVfs,
    mounts: &[MountInfo],
    work_dir: &str,
    mount_path: &str,
    home_dir: &str,
    ptc_tools_dir: &str,
) -> Vec<(String, String)> {
    if work_dir == "/" {
        return Vec::new();
    }
    let work_prefix = format!("{work_dir}/");
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let push_one_to_one = |path: &str,
                           seen: &mut std::collections::BTreeSet<String>,
                           out: &mut Vec<(String, String)>| {
        if path == work_dir
            || path.starts_with(&work_prefix)
            || path == "/usr/bin"
            || !is_mountable_os_path(path)
        {
            return;
        }
        if seen.insert(path.to_string()) {
            out.push((path.to_string(), path.to_string()));
        }
    };

    for m in mounts {
        let gp = m.guest_path.as_str();
        if gp == ptc_tools_dir {
            continue;
        }
        push_one_to_one(gp, &mut seen, &mut out);
    }

    if work_dir == mount_path {
        if is_mountable_os_path(home_dir) && root.exists(home_dir) {
            push_one_to_one(home_dir, &mut seen, &mut out);
        }
        if root.exists("/usr/lib/nanocell") {
            push_one_to_one("/usr/lib/nanocell", &mut seen, &mut out);
        }
        if let Ok(entries) = root.readdir("/") {
            for entry in entries {
                if entry.file_type != FileType::Dir {
                    continue;
                }
                let top = format!("/{}", entry.name);
                if !is_mountable_os_path(&top) {
                    continue;
                }
                if top == "/home" {
                    if let Ok(subs) = root.readdir("/home") {
                        for sub in subs {
                            if sub.file_type == FileType::Dir && sub.name != "user" {
                                push_one_to_one(&format!("/home/{}", sub.name), &mut seen, &mut out);
                            }
                        }
                    }
                    continue;
                }
                // Skip `/data` (often occupied by persistent ext4 disk) and empty standard mount stubs.
                if top == "/data" && !seen.contains("/data") {
                    continue;
                }
                if matches!(top.as_str(), "/mnt" | "/media" | "/opt" | "/srv" | "/inbox")
                    && !seen.contains(&top)
                    && root.readdir(&top).is_ok_and(|e| e.is_empty())
                {
                    continue;
                }
                push_one_to_one(&top, &mut seen, &mut out);
            }
        }
    }
    out
}

/// Collect active session mounts, `$HOME`, `/usr/lib/nanocell`, and user-created non-OS
/// top-level VFS directories that should be mirrored into the Wasm-Linux guest via 9P2000.L.
#[allow(dead_code)]
pub(crate) fn collect_os_extra_mounts(
    mount_root: &Arc<VfsRwLock<MountVfs>>,
    mounts: &[MountInfo],
    work_dir: &str,
    mount_path: &str,
    home_dir: &str,
    ptc_tools_dir: &str,
) -> Vec<(String, String)> {
    if work_dir == "/" {
        return Vec::new();
    }
    if let Ok(mut root) = mount_root.lock() {
        return collect_os_extra_mounts_locked(
            &mut root,
            mounts,
            work_dir,
            mount_path,
            home_dir,
            ptc_tools_dir,
        );
    }
    let work_prefix = format!("{work_dir}/");
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for m in mounts {
        let gp = m.guest_path.as_str();
        if gp == ptc_tools_dir
            || gp == work_dir
            || gp.starts_with(&work_prefix)
            || gp == "/usr/bin"
            || !is_mountable_os_path(gp)
        {
            continue;
        }
        if seen.insert(gp.to_string()) {
            out.push((gp.to_string(), gp.to_string()));
        }
    }
    out
}

/// Strip a leading `#!os` or `# @runtime os` directive line so the guest shell executes the
/// script body cleanly.
pub(crate) fn strip_leading_os_directive(script: &str) -> String {
    if !has_explicit_os_directive(script) {
        return script.to_string();
    }
    let trimmed = script.trim_start();
    match trimmed.find('\n') {
        Some(idx) => trimmed[idx + 1..].to_string(),
        None => String::new(),
    }
}

/// Build an [`OsCommand`] for a POSIX shell script and optional positional arguments.
pub(crate) fn build_os_shell_command(script: String, args: Vec<String>) -> OsCommand {
    if !args.is_empty() {
        OsCommand::ShellWithArgs { script, args }
    } else {
        OsCommand::Shell(script)
    }
}

/// Returns `true` when an escalated OS Sandbox invocation failed simply because the target
/// runtime (`node`, `python3`, `git`, `curl`, etc.) is not installed in the guest image.
pub(crate) fn is_missing_in_os_sandbox(exit_code: i32, stdout: &[u8], stderr: &[u8]) -> bool {
    if exit_code == 127 {
        return true;
    }
    if exit_code != 0 && stdout.is_empty() {
        let err = String::from_utf8_lossy(stderr).to_ascii_lowercase();
        const MISSING_SIGNATURES: &[&str] = &[
            "command not found",
            "applet not found",
            "bwrap: execvp",
            "sandbox-exec:",
            "kwtty:",
            "execvp",
        ];
        if MISSING_SIGNATURES.iter().any(|sig| err.contains(sig)) {
            return true;
        }
    }
    false
}

/// Build a `node -e` [`OsCommand`] for escalated JS/TS snippets, stripping TypeScript types
/// via Oxc when `is_ts` is `true` and forwarding `filename` + any positional `args`.
pub(crate) fn build_escalated_js_command(
    code: &str,
    filename: &str,
    is_ts: bool,
    args: &[String],
) -> OsCommand {
    let is_esm = source_uses_esm_syntax(code, filename);
    let runnable = if is_ts {
        strip_typescript_oxc(code, filename, is_esm).unwrap_or_else(|_| code.to_string())
    } else {
        code.to_string()
    };
    let mut argv = Vec::with_capacity(6 + args.len());
    argv.push("node".to_string());
    if is_esm {
        argv.push("--input-type=module".to_string());
    }
    argv.push("-e".to_string());
    argv.push(runnable);
    argv.push("--".to_string());
    argv.push(filename.to_string());
    argv.extend(args.iter().cloned());
    OsCommand::Argv(argv)
}

/// Build a `python3 -c` [`OsCommand`] for escalated Python snippets, forwarding any `args`.
pub(crate) fn build_escalated_py_command(code: &str, args: &[String]) -> OsCommand {
    let mut argv = Vec::with_capacity(3 + args.len());
    argv.push("python3".to_string());
    argv.push("-c".to_string());
    argv.push(code.to_string());
    argv.extend(args.iter().cloned());
    OsCommand::Argv(argv)
}

/// Ensure `PATH` is populated with standard POSIX directories when escalating into a POSIX OS Sandbox.
pub(crate) fn with_posix_default_path(mut env: BTreeMap<String, String>) -> BTreeMap<String, String> {
    env.entry("PATH".to_string())
        .or_insert_with(|| OS_POSIX_DEFAULT_PATH.to_string());
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_missing_in_os_sandbox_rejects_app_errors_and_matches_launcher_failures() {
        assert!(is_missing_in_os_sandbox(127, b"", b""));
        assert!(is_missing_in_os_sandbox(1, b"", b"/bin/sh: node: command not found\n"));
        assert!(is_missing_in_os_sandbox(1, b"", b"python3: applet not found\n"));
        assert!(is_missing_in_os_sandbox(1, b"", b"bwrap: execvp node: No such file or directory"));
        assert!(is_missing_in_os_sandbox(1, b"", b"sandbox-exec: execvp failed"));
        assert!(is_missing_in_os_sandbox(1, b"", b"kwtty: exec failed"));
        assert!(is_missing_in_os_sandbox(1, b"", b"execvp: permission denied"));

        // Must NOT false-positive on user application errors.
        assert!(!is_missing_in_os_sandbox(
            1,
            b"",
            b"FileNotFoundError: [Errno 2] No such file or directory: 'missing.txt'\n"
        ));
        assert!(!is_missing_in_os_sandbox(
            1,
            b"",
            b"Error: ENOENT: no such file or directory, open '/work/foo'\n"
        ));
        assert!(!is_missing_in_os_sandbox(
            22,
            b"",
            b"curl: (22) The requested URL returned error: 404 Not Found\n"
        ));
        assert!(!is_missing_in_os_sandbox(0, b"", b"command not found"));
    }

    #[test]
    fn build_escalated_js_command_always_preserves_filename_as_argv1() {
        // Empty args still pass `-- <filename>`.
        match build_escalated_js_command("console.log(process.argv)", "app.js", false, &[]) {
            OsCommand::Argv(argv) => {
                assert_eq!(argv, vec!["node", "-e", "console.log(process.argv)", "--", "app.js"]);
            }
            other => panic!("expected Argv, got {other:?}"),
        }

        // Non-empty args place filename at argv[1] and user args at argv[2..].
        match build_escalated_js_command(
            "import fs from 'fs'; console.log(fs);",
            "mod.ts",
            true,
            &["a".to_string(), "b".to_string()],
        ) {
            OsCommand::Argv(argv) => {
                assert_eq!(argv[0], "node");
                assert_eq!(argv[1], "--input-type=module");
                assert_eq!(argv[2], "-e");
                assert_eq!(&argv[4..], &["--", "mod.ts", "a", "b"]);
            }
            other => panic!("expected Argv, got {other:?}"),
        }
    }
}
