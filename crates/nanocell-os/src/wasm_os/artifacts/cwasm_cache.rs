use super::*;

// ==================== Wasmtime 52 .cwasm Disk Cache & Subprocess AOT ====================

/// Compilation strategy selected for cold `.cwasm` AOT precompilation based on host/container RAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AotCompileMode {
    /// Multi-threaded Rayon parallel compilation (`OptLevel::Speed`, `Backtracking`).
    Parallel,
    /// Single-threaded sequential compilation (`OptLevel::Speed`, `Backtracking`).
    /// Preserves 100% identical codegen and `Engine::precompile_compatibility_hash()` as `shared_engine()`.
    Sequential,
    /// Ultra-low-memory sequential compilation (`OptLevel::SpeedAndSize`, `SinglePass` regalloc).
    /// Accepted cleanly by Wasmtime's `Module::deserialize_file(&shared_engine, ...)`.
    UltraLowMem,
}

#[derive(Debug, Clone)]
pub(super) struct CwasmCompileOptions {
    pub(super) mode: AotCompileMode,
    pub(super) kernel_opt_level: OptLevel,
    pub(super) helper_bin: Option<PathBuf>,
    pub(super) avail_mem_bytes: Option<u64>,
    /// Explicitly allow in-process Cranelift fallback even under `Tiny256` / `Tight512` RAM
    /// (disabled by default; opted in only via `NANOCELL_OS_INPROC_PRECOMPILE=1`).
    pub(super) allow_inproc_under_tight_ram: bool,
}

impl CwasmCompileOptions {
    pub(super) fn from_env() -> Self {
        let avail_mem_bytes = detect_available_host_memory_bytes();
        let low_mem_env = std::env::var("NANOCELL_OS_LOW_MEM_AOT").ok();
        let opt_level_env = std::env::var("NANOCELL_OS_KERNEL_OPT_LEVEL").ok();
        let mode = select_aot_compile_mode(low_mem_env.as_deref(), avail_mem_bytes);
        let kernel_opt_level =
            select_kernel_opt_level(opt_level_env.as_deref(), mode, avail_mem_bytes);
        let inproc_explicit =
            is_env_truthy(std::env::var("NANOCELL_OS_INPROC_PRECOMPILE").ok().as_deref());
        let helper_bin = if inproc_explicit {
            None
        } else {
            find_cwasm_precompile_binary()
        };
        Self {
            mode,
            kernel_opt_level,
            helper_bin,
            avail_mem_bytes,
            allow_inproc_under_tight_ram: inproc_explicit,
        }
    }

    pub(super) fn is_tight_ram(&self) -> bool {
        self.avail_mem_bytes
            .is_some_and(|b| ContainerMemoryTier::from_limit_bytes(b).prefer_subprocess_only_aot())
    }
}

pub(super) struct PrebuiltCwasmContext<'a> {
    pub(super) bundle_dir: Option<&'a Path>,
    pub(super) cache_dir: Option<&'a Path>,
    pub(super) bundle_stem: Option<&'a str>,
    pub(super) bundle_sha256: Option<&'a str>,
    pub(super) compat_tag: &'a str,
    pub(super) prebuilt_dir_override: Option<&'a Path>,
    pub(super) expected_cwasm_sha256: Option<&'a str>,
}

pub(super) struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(super) fn make_private_temp_path(anchor: &Path, tag: &str) -> PathBuf {
    let mut rand = [0u8; 6];
    fill_random_best_effort(&mut rand);
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_os = anchor.as_os_str().to_os_string();
    tmp_os.push(format!(".{tag}-{}-{hex}", std::process::id()));
    PathBuf::from(tmp_os)
}

#[cfg(test)]
pub(super) fn parse_cgroup_memory_limit(raw: &str) -> Option<u64> {
    crate::wasm_os::mem_pressure::parse_cgroup_limit_value(raw)
}

#[cfg(test)]
pub(super) fn parse_proc_meminfo_bytes(raw: &str) -> Option<u64> {
    let info = crate::wasm_os::mem_pressure::parse_proc_meminfo(raw);
    if info.available_bytes > 0 {
        Some(info.available_bytes)
    } else if info.total_bytes > 0 {
        Some(info.total_bytes)
    } else {
        None
    }
}

pub(super) fn available_memory_bytes_from_probe(snap: MemoryProbeSnapshot) -> Option<u64> {
    match snap.source {
        LimitSource::EnvOverride => (snap.limit_bytes > 0).then_some(snap.limit_bytes),
        LimitSource::CgroupV2Max | LimitSource::CgroupV2High | LimitSource::CgroupV1 => {
            if snap.limit_bytes == 0 {
                return None;
            }
            if snap.host_available_bytes > 0 {
                Some(snap.limit_bytes.min(snap.host_available_bytes))
            } else {
                Some(snap.limit_bytes)
            }
        }
        LimitSource::HostPhysical => {
            if snap.host_available_bytes > 0 {
                Some(snap.host_available_bytes)
            } else if snap.limit_bytes > 0 {
                Some(snap.limit_bytes)
            } else {
                None
            }
        }
        LimitSource::FallbackDefault => None,
    }
}

pub(super) fn detect_available_host_memory_bytes() -> Option<u64> {
    let snap = HostMemoryProbe::from_env().sample();
    if let Some(bytes) = available_memory_bytes_from_probe(snap) {
        return Some(bytes);
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        // SAFETY: `sysconf` is an infallible POSIX query for page count and page size.
        let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGE_SIZE) };
        if pages > 0 && page_size > 0 {
            return Some((pages as u64).saturating_mul(page_size as u64));
        }
    }
    None
}

pub(super) fn select_aot_compile_mode(env_val: Option<&str>, avail_mem_bytes: Option<u64>) -> AotCompileMode {
    if let Some(raw) = env_val {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "0" | "false" | "off" | "no" | "parallel" | "fast" => return AotCompileMode::Parallel,
            "1" | "true" | "on" | "yes" | "low" | "seq" | "sequential" => {
                return AotCompileMode::Sequential;
            }
            "ultra" | "min" | "minimal" | "single-pass" | "single_pass" | "256m" | "256mb"
            | "256mib" => return AotCompileMode::UltraLowMem,
            "" | "auto" => {}
            _ => {}
        }
    }
    match avail_mem_bytes {
        Some(bytes) if bytes <= ULTRA_LOW_MEM_AOT_THRESHOLD_BYTES => AotCompileMode::UltraLowMem,
        Some(bytes) if bytes <= LOW_MEM_AOT_THRESHOLD_BYTES => AotCompileMode::Sequential,
        None => AotCompileMode::Sequential,
        Some(_) => AotCompileMode::Parallel,
    }
}

pub(super) fn select_kernel_opt_level(
    env_val: Option<&str>,
    mode: AotCompileMode,
    avail_mem_bytes: Option<u64>,
) -> OptLevel {
    if let Some(raw) = env_val {
        match raw.trim().to_ascii_lowercase().as_str() {
            "speed-and-size" | "speed_and_size" | "size" | "os" | "s" => {
                return OptLevel::SpeedAndSize;
            }
            "speed" | "fast" | "o2" | "o3" => return OptLevel::Speed,
            "none" | "o0" => return OptLevel::None,
            "" | "auto" => {}
            _ => {}
        }
    }
    if mode == AotCompileMode::UltraLowMem
        || avail_mem_bytes
            .is_some_and(|b| ContainerMemoryTier::from_limit_bytes(b).prefer_kernel_speed_and_size())
    {
        OptLevel::SpeedAndSize
    } else {
        OptLevel::Speed
    }
}

pub(super) fn opt_level_cli_arg(opt_level: OptLevel) -> &'static str {
    match opt_level {
        OptLevel::Speed => "speed",
        OptLevel::SpeedAndSize => "speed-and-size",
        OptLevel::None => "none",
        _ => "speed",
    }
}

pub(super) fn is_env_truthy(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

pub(super) fn find_cwasm_precompile_binary() -> Option<PathBuf> {
    if is_env_truthy(std::env::var("NANOCELL_OS_INPROC_PRECOMPILE").ok().as_deref()) {
        return None;
    }
    if let Ok(explicit) = std::env::var("NANOCELL_OS_PRECOMPILE_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let p = expand_tilde(Path::new(trimmed));
            return p.is_file().then_some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let sibling = exe_dir.join(PRECOMPILE_HELPER_BIN_NAME);
        if sibling.is_file() {
            return Some(sibling);
        }
        // Cargo unit/integration test executables live under `target/<profile>/deps/`.
        if exe_dir.file_name().and_then(|n| n.to_str()) == Some("deps")
            && let Some(profile_dir) = exe_dir.parent()
        {
            let parent_bin = profile_dir.join(PRECOMPILE_HELPER_BIN_NAME);
            if parent_bin.is_file() {
                return Some(parent_bin);
            }
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join(PRECOMPILE_HELPER_BIN_NAME);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Best-effort host allocator memory trim after an in-process Cranelift AOT compile so transient
/// compiler arenas are released back to the OS instead of staying pinned in `phys_footprint` / RSS.
pub(crate) fn trim_process_memory_after_aot() {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut core::ffi::c_void, goal: usize) -> usize;
        }
        // SAFETY: Passing NULL requests pressure relief across all registered Darwin malloc zones
        // with goal 0 ("release as much free memory as possible"). Thread-safe libmalloc API.
        unsafe {
            let _ = malloc_zone_pressure_relief(core::ptr::null_mut(), 0);
        }
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        unsafe extern "C" {
            fn malloc_trim(pad: usize) -> core::ffi::c_int;
        }
        // SAFETY: `malloc_trim(0)` is a thread-safe glibc hint releasing free arena pages to Linux.
        unsafe {
            let _ = malloc_trim(0);
        }
    }
}

pub(super) fn parse_sha256_sidecar_text(raw: &str) -> Option<String> {
    let token = raw.split_whitespace().next()?;
    if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

pub(super) fn read_optional_sha256_sidecar(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(raw) => match parse_sha256_sidecar_text(&raw) {
            Some(hex) => Ok(Some(hex)),
            None => bail!("malformed SHA-256 sidecar {}", path.display()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn sidecar_path_with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PrebuiltCwasmCompression {
    None,
    Gzip,
    Zstd,
}

pub(super) fn prebuilt_cwasm_candidates(ctx: &PrebuiltCwasmContext<'_>) -> Vec<(PathBuf, PrebuiltCwasmCompression)> {
    let mut dirs = Vec::new();
    let mut push_unique_dir = |d: PathBuf| {
        if !dirs.iter().any(|existing| existing == &d) {
            dirs.push(d);
        }
    };
    if let Some(dir) = ctx.prebuilt_dir_override {
        push_unique_dir(dir.to_path_buf());
    } else if let Ok(raw) = std::env::var("NANOCELL_OS_PREBUILT_CWASM_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            push_unique_dir(expand_tilde(Path::new(trimmed)));
        }
    }
    if let Some(bdir) = ctx.bundle_dir {
        push_unique_dir(bdir.to_path_buf());
    }
    if let Some(cdir) = ctx.cache_dir {
        push_unique_dir(cdir.to_path_buf());
        if let Some(parent) = cdir.parent()
            && !parent.as_os_str().is_empty()
        {
            push_unique_dir(parent.to_path_buf());
        }
    }

    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;
    let compat = ctx.compat_tag;
    let stem_base = match ctx.bundle_stem.map(str::trim) {
        Some(s) if !s.is_empty() && s.eq_ignore_ascii_case("unkernel-headless") => {
            "unkernel-headless"
        }
        _ => "unkernel",
    };

    let mut stems = Vec::with_capacity(6);
    if let Some(sha) = ctx.bundle_sha256 {
        let short_sha = &sha[..sha.len().min(16)];
        stems.push(format!("{stem_base}-smp-{short_sha}-{compat}-mg1-wait2"));
        stems.push(format!("{stem_base}-{short_sha}-{arch}-{os}-{compat}"));
    }
    stems.push(format!("{stem_base}-{arch}-{os}-{compat}"));
    stems.push(format!("{stem_base}.{arch}-{os}-{compat}"));
    // Pre-shipped shorthand naming (`unkernel.<arch>.cwasm` / `unkernel-headless.<arch>.cwasm`):
    // validated against optional `.compat` / `.bundle.sha256` sidecars and Wasmtime's embedded
    // `Engine::precompile_compatibility_hash()` inside `Module::deserialize_file`.
    stems.push(format!("{stem_base}.{arch}"));

    let mut out = Vec::new();
    for dir in dirs {
        for stem in &stems {
            out.push((dir.join(format!("{stem}.cwasm")), PrebuiltCwasmCompression::None));
            out.push((
                dir.join(format!("{stem}.cwasm.zst")),
                PrebuiltCwasmCompression::Zstd,
            ));
            out.push((
                dir.join(format!("{stem}.cwasm.gz")),
                PrebuiltCwasmCompression::Gzip,
            ));
        }
    }
    out
}

pub(super) fn stream_copy_capped(reader: &mut impl Read, out: &mut File, limit: u64) -> Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut written = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let next = written.saturating_add(n as u64);
        if next > limit {
            bail!("precompiled .cwasm exceeded maximum size ({limit} bytes)");
        }
        out.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        written = next;
    }
    let sha: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((written, sha))
}

pub(super) fn stage_prebuilt_cwasm_candidate(
    cand: &Path,
    compression: PrebuiltCwasmCompression,
    ctx: &PrebuiltCwasmContext<'_>,
    cache_path: &Path,
) -> Result<()> {
    let meta = fs::symlink_metadata(cand)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CWASM_BYTES {
        bail!("invalid prebuilt .cwasm candidate {}", cand.display());
    }

    // Optional engine compatibility sidecar (`<candidate>.compat`) verifies the exact
    // Wasmtime `engine_compat_tag` before staging shorthand `unkernel.<arch>.cwasm` files.
    let compat_sidecar = sidecar_path_with_suffix(cand, ".compat");
    if let Ok(raw_compat) = fs::read_to_string(&compat_sidecar) {
        let token = raw_compat
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim();
        let tag_matches = token.eq_ignore_ascii_case(ctx.compat_tag)
            || token
                .rsplit('-')
                .next()
                .is_some_and(|tail| tail.eq_ignore_ascii_case(ctx.compat_tag));
        if !tag_matches {
            bail!(
                "prebuilt .cwasm {} compat sidecar {token:?} does not match engine compat tag {}",
                cand.display(),
                ctx.compat_tag
            );
        }
    }

    // Optional bundle-binding sidecar ensures a generic `unkernel-{arch}-{os}-{compat}.cwasm`
    // is never silently reused across different `unkernel.wasm` versions.
    let bundle_sha_sidecar = sidecar_path_with_suffix(cand, ".bundle.sha256");
    if let Some(bound_bundle_sha) = read_optional_sha256_sidecar(&bundle_sha_sidecar)?
        && let Some(expected_bundle_sha) = ctx.bundle_sha256
        && !bound_bundle_sha.eq_ignore_ascii_case(expected_bundle_sha)
    {
        bail!(
            "prebuilt .cwasm {} is bound to bundle {bound_bundle_sha}, expected {expected_bundle_sha}",
            cand.display()
        );
    }

    // Optional `<candidate>.sha256` sidecar verifies wire integrity before staging.
    let wire_sha_sidecar = sidecar_path_with_suffix(cand, ".sha256");
    let expected_wire_sha = read_optional_sha256_sidecar(&wire_sha_sidecar)?;

    let env_expected_sha = if ctx.expected_cwasm_sha256.is_none() {
        std::env::var("NANOCELL_OS_PREBUILT_CWASM_SHA256")
            .ok()
            .and_then(|s| parse_sha256_sidecar_text(&s))
    } else {
        None
    };
    let expected_cwasm_sha = ctx
        .expected_cwasm_sha256
        .map(str::to_ascii_lowercase)
        .or(env_expected_sha);

    if compression == PrebuiltCwasmCompression::None {
        // Fast header check via Wasmtime before copying potentially large files.
        match Engine::detect_precompiled_file(cand) {
            Ok(Some(Precompiled::Module)) => {}
            _ => bail!("{} is not a Wasmtime precompiled module", cand.display()),
        }
    } else if let Some(ref exp_wire) = expected_wire_sha {
        let got_wire = sha256_file(cand)?;
        if !got_wire.eq_ignore_ascii_case(exp_wire) {
            bail!(
                "prebuilt compressed .cwasm {} SHA-256 mismatch (got {got_wire}, expected {exp_wire})",
                cand.display()
            );
        }
    }

    if let Some(parent) = cache_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_guard = TempFileGuard(make_private_temp_path(cache_path, "prebuilt"));
    let mut out = File::create(&tmp_guard.0)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = out.set_permissions(fs::Permissions::from_mode(0o600));
    }

    let (written, got_cwasm_sha) = match compression {
        PrebuiltCwasmCompression::None => {
            let mut src = File::open(cand)?;
            stream_copy_capped(&mut src, &mut out, MAX_CWASM_BYTES)?
        }
        PrebuiltCwasmCompression::Gzip => {
            let mut dec = GzDecoder::new(File::open(cand)?);
            stream_copy_capped(&mut dec, &mut out, MAX_CWASM_BYTES)?
        }
        PrebuiltCwasmCompression::Zstd => {
            let mut dec = zstd::stream::read::Decoder::new(File::open(cand)?)
                .map_err(|e| format_err!("failed to open zstd stream {}: {e}", cand.display()))?;
            stream_copy_capped(&mut dec, &mut out, MAX_CWASM_BYTES)?
        }
    };

    out.sync_all()?;
    drop(out);

    if written == 0 {
        bail!("empty prebuilt .cwasm staged from {}", cand.display());
    }
    if compression == PrebuiltCwasmCompression::None
        && let Some(ref exp_wire) = expected_wire_sha
        && !got_cwasm_sha.eq_ignore_ascii_case(exp_wire)
    {
        bail!(
            "prebuilt .cwasm {} SHA-256 mismatch (got {got_cwasm_sha}, expected {exp_wire})",
            cand.display()
        );
    }
    if let Some(ref exp_sha) = expected_cwasm_sha
        && !got_cwasm_sha.eq_ignore_ascii_case(exp_sha)
    {
        bail!(
            "prebuilt .cwasm {} expected SHA-256 mismatch (got {got_cwasm_sha}, expected {exp_sha})",
            cand.display()
        );
    }
    match Engine::detect_precompiled_file(&tmp_guard.0) {
        Ok(Some(Precompiled::Module)) => {}
        _ => bail!(
            "staged prebuilt artifact from {} is not a Wasmtime precompiled module",
            cand.display()
        ),
    }

    rename_immutable_cwasm(&tmp_guard.0, cache_path)?;
    Ok(())
}

pub(super) fn try_install_prebuilt_cwasm(
    engine: &Engine,
    ctx: &PrebuiltCwasmContext<'_>,
    cache_path: &Path,
) -> Option<Module> {
    for (cand, compression) in prebuilt_cwasm_candidates(ctx) {
        if cand == cache_path || !cand.exists() {
            continue;
        }
        if stage_prebuilt_cwasm_candidate(&cand, compression, ctx, cache_path).is_err() {
            continue;
        }
        // `try_load_cwasm` validates Wasmtime's full ELF/ISA/tunables/inlining compatibility via
        // `Module::deserialize_file` and automatically removes `cache_path` on any mismatch.
        if let Some(module) = try_load_cwasm(engine, cache_path) {
            return Some(module);
        }
    }
    None
}

pub(super) fn try_precompile_cwasm_in_subprocess(
    engine: &Engine,
    helper_bin: &Path,
    wasm_path: &Path,
    cache_path: &Path,
    opts: &CwasmCompileOptions,
) -> Option<Module> {
    let compat_tag = engine_compat_tag(engine);
    let opt_arg = opt_level_cli_arg(opts.kernel_opt_level);
    let mut cmd = Command::new(helper_bin);
    cmd.arg("--input")
        .arg(wasm_path)
        .arg("--output")
        .arg(cache_path)
        .arg("--expected-compat-tag")
        .arg(&compat_tag);
    match opts.mode {
        AotCompileMode::Parallel => {
            cmd.arg("--parallel")
                .arg("--opt-level")
                .arg(opt_arg)
                .arg("--regalloc")
                .arg("backtracking");
            if std::env::var_os("RAYON_NUM_THREADS").is_none()
                && opts
                    .avail_mem_bytes
                    .is_some_and(|b| b <= MODERATE_RAM_RAYON_CAP_BYTES)
            {
                cmd.env("RAYON_NUM_THREADS", "2");
            }
        }
        AotCompileMode::Sequential => {
            cmd.arg("--sequential")
                .arg("--opt-level")
                .arg(opt_arg)
                .arg("--regalloc")
                .arg("backtracking");
        }
        AotCompileMode::UltraLowMem => {
            cmd.arg("--sequential")
                .arg("--opt-level")
                .arg(opt_arg)
                .arg("--regalloc")
                .arg("single-pass")
                .arg("--inlining")
                .arg("no");
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let status = cmd.status().ok()?;
    if !status.success() {
        return None;
    }
    try_load_cwasm(engine, cache_path)
}

pub(super) fn build_inproc_compile_engine(
    engine: &Engine,
    mode: AotCompileMode,
    opt_level: OptLevel,
) -> Result<Engine> {
    match mode {
        AotCompileMode::Parallel => {
            if opt_level == OptLevel::Speed {
                crate::wasm_os::vm::cold_compile_engine()
            } else {
                let mut cfg = crate::wasm_os::vm::base_vm_config();
                cfg.parallel_compilation(true);
                cfg.cranelift_opt_level(opt_level);
                Engine::new(&cfg)
            }
        }
        AotCompileMode::Sequential => {
            if opt_level == OptLevel::Speed {
                Ok(engine.clone())
            } else {
                let mut cfg = crate::wasm_os::vm::base_vm_config();
                cfg.parallel_compilation(false);
                cfg.cranelift_opt_level(opt_level);
                Engine::new(&cfg)
            }
        }
        AotCompileMode::UltraLowMem => {
            let mut cfg = crate::wasm_os::vm::base_vm_config();
            cfg.parallel_compilation(false);
            cfg.cranelift_opt_level(opt_level);
            cfg.cranelift_regalloc_algorithm(RegallocAlgorithm::SinglePass);
            cfg.compiler_inlining(Inlining::No);
            Engine::new(&cfg)
        }
    }
}

pub(super) fn load_or_compile_cwasm(
    engine: &Engine,
    cache_path: &Path,
    prebuilt: Option<&PrebuiltCwasmContext<'_>>,
    opts: &CwasmCompileOptions,
    prepare_wasm: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<Module> {
    if let Some(module) = try_load_cwasm(engine, cache_path) {
        return Ok(module);
    }
    let _lock = DiskLockGuard::acquire_wait(cache_path, ARTIFACT_LOCK_WAIT)?;
    if let Some(module) = try_load_cwasm(engine, cache_path) {
        return Ok(module);
    }
    if let Some(ctx) = prebuilt
        && let Some(module) = try_install_prebuilt_cwasm(engine, ctx, cache_path)
    {
        return Ok(module);
    }

    let tight_ram_subprocess_only = opts.is_tight_ram() && !opts.allow_inproc_under_tight_ram;
    if tight_ram_subprocess_only && opts.helper_bin.is_none() {
        let mib = opts.avail_mem_bytes.unwrap_or(0) >> 20;
        bail!(
            "refusing in-process Cranelift compilation under tight RAM ({mib} MiB container): \
             in-process compilation retains ~350 MiB heap and risks OOM; provide prebuilt \
             `unkernel.{arch}.cwasm`, ensure `{PRECOMPILE_HELPER_BIN_NAME}` is installed, or set \
             NANOCELL_OS_INPROC_PRECOMPILE=1 to override",
            arch = std::env::consts::ARCH
        );
    }

    let wasm_bytes = prepare_wasm()?;

    // Preferred cold-compile path: spawn short-lived `nanocell_cwasm_precompile` so child exit
    // immediately returns 100% of Cranelift's transient arenas to the OS.
    if let Some(ref helper_bin) = opts.helper_bin {
        let input_guard = TempFileGuard(make_private_temp_path(cache_path, "wasm-in"));
        if write_atomic(&input_guard.0, &wasm_bytes, true).is_ok() {
            // Drop in-memory wasm bytes while the child runs; reload only if subprocess fails.
            drop(wasm_bytes);
            if let Some(module) = try_precompile_cwasm_in_subprocess(
                engine,
                helper_bin,
                &input_guard.0,
                cache_path,
                opts,
            ) {
                return Ok(module);
            }
            if tight_ram_subprocess_only {
                let mib = opts.avail_mem_bytes.unwrap_or(0) >> 20;
                bail!(
                    "isolated subprocess precompiler `{}` failed under tight RAM ({mib} MiB container); \
                     refusing unsafe in-process Cranelift fallback (set NANOCELL_OS_INPROC_PRECOMPILE=1 to override)",
                    helper_bin.display()
                );
            }
            let fallback_wasm = fs::read(&input_guard.0)?;
            drop(input_guard);
            return compile_cwasm_in_process(
                engine,
                cache_path,
                opts.mode,
                opts.kernel_opt_level,
                fallback_wasm,
            );
        }
        if tight_ram_subprocess_only {
            let mib = opts.avail_mem_bytes.unwrap_or(0) >> 20;
            bail!(
                "failed to stage wasm input for subprocess precompiler under tight RAM ({mib} MiB container); \
                 refusing unsafe in-process Cranelift fallback"
            );
        }
    }

    compile_cwasm_in_process(
        engine,
        cache_path,
        opts.mode,
        opts.kernel_opt_level,
        wasm_bytes,
    )
}

pub(super) fn compile_cwasm_in_process(
    engine: &Engine,
    cache_path: &Path,
    mode: AotCompileMode,
    opt_level: OptLevel,
    wasm_bytes: Vec<u8>,
) -> Result<Module> {
    let serialized = {
        let compiler_engine = build_inproc_compile_engine(engine, mode, opt_level)?;
        let out = compiler_engine.precompile_module(&wasm_bytes)?;
        drop(wasm_bytes);
        out
    };
    let write_ok = write_atomic_cwasm(cache_path, &serialized).is_ok();
    if write_ok {
        // Release the serialized buffer and ask the host allocator to return Cranelift's transient
        // arenas to the OS before mmapping the persisted `.cwasm`.
        drop(serialized);
        trim_process_memory_after_aot();
        // SAFETY: `cache_path` was just atomically written inside our 0700 private cache dir
        // from a compatible Wasmtime 52 `Engine::precompile_module(...)`.
        if let Ok(module) = unsafe { Module::deserialize_file(engine, cache_path) } {
            return Ok(module);
        }
        bail!(
            "failed to deserialize freshly compiled .cwasm at {}",
            cache_path.display()
        );
    }
    // SAFETY: `serialized` was just produced by a compatible Wasmtime 52 `Engine::precompile_module(...)`.
    let module = unsafe { Module::deserialize(engine, &serialized) };
    drop(serialized);
    trim_process_memory_after_aot();
    module
}

pub(super) fn try_load_cwasm(engine: &Engine, cache_path: &Path) -> Option<Module> {
    if !verify_private_regular_file(cache_path).unwrap_or(false) {
        return None;
    }
    // SAFETY: `cache_path` resides in our 0700 UID-verified private cache dir, was verified to
    // be a non-symlink regular file with 0600 permissions, and is keyed by bundle SHA-256 +
    // `Engine::precompile_compatibility_hash()`. Wasmtime validates its internal ELF/header
    // compatibility hash during `deserialize_file`.
    match unsafe { Module::deserialize_file(engine, cache_path) } {
        Ok(module) => Some(module),
        Err(_) => {
            // Self-heal corrupted or incompatible `.cwasm` artifacts cleanly.
            let _ = fs::remove_file(cache_path);
            None
        }
    }
}

pub(super) fn is_trusted_existing_cwasm(path: &Path) -> bool {
    verify_private_regular_file(path).unwrap_or(false)
        && matches!(
            Engine::detect_precompiled_file(path),
            Ok(Some(Precompiled::Module))
        )
}

pub(super) fn rename_immutable_cwasm(tmp_path: &Path, dest: &Path) -> Result<()> {
    match fs::rename(tmp_path, dest) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(tmp_path);
            // On Windows, replacing a `.cwasm` file that another thread/process already mapped
            // (`Module::deserialize_file`) fails with `PermissionDenied`/`AlreadyExists`.
            // For immutable SHA-256 + compat-tag content-addressed `.cwasm` files, an existing
            // trusted precompiled module at `dest` has identical contents and is safe to reuse.
            if matches!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
            ) && is_trusted_existing_cwasm(dest)
            {
                Ok(())
            } else {
                Err(err.into())
            }
        }
    }
}

pub(super) fn write_atomic_cwasm(dest: &Path, data: &[u8]) -> Result<()> {
    write_atomic_inner(dest, data, true, true)
}

pub(super) fn write_atomic(dest: &Path, data: &[u8], private_mode: bool) -> Result<()> {
    write_atomic_inner(dest, data, private_mode, false)
}

pub(super) fn write_atomic_inner(
    dest: &Path,
    data: &[u8],
    private_mode: bool,
    immutable_cwasm: bool,
) -> Result<()> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut rand = [0u8; 6];
    fill_random_best_effort(&mut rand);
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp-{}-{hex}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp_path)?;
        #[cfg(unix)]
        if private_mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        let _ = private_mode;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        if immutable_cwasm {
            rename_immutable_cwasm(&tmp_path, dest)?;
        } else {
            fs::rename(&tmp_path, dest)?;
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Recommended `Config::async_stack_size` (bytes) paired with [`build_pooling_allocation_config`].
///
/// Matches `base_vm_config()` (`256 KiB` in release builds where Linux keeps its C stack in
/// linear memory; `1 MiB` in debug builds for unoptimized Cranelift host frames).
#[allow(dead_code)]
pub(crate) fn pooling_async_stack_size(host_mem_bytes: Option<u64>) -> usize {
    #[cfg(debug_assertions)]
    {
        let _ = host_mem_bytes;
        1024 * 1024
    }
    #[cfg(not(debug_assertions))]
    {
        match host_mem_bytes {
            Some(bytes) if bytes >= POOLING_LARGE_HOST_RAM_THRESHOLD_BYTES => 256 * 1024,
            _ => 256 * 1024,
        }
    }
}

pub(super) fn build_pooling_allocation_config_with_env(
    host_mem_bytes: Option<u64>,
    max_concurrent_vms: usize,
    env_override: Option<&str>,
) -> Option<PoolingAllocationConfig> {
    let mut forced_on = false;
    if let Some(raw) = env_override {
        match raw.trim().to_ascii_lowercase().as_str() {
            "0" | "false" | "off" | "no" | "ondemand" | "on-demand" => return None,
            "1" | "true" | "on" | "yes" | "force" | "pooling" => forced_on = true,
            "" | "auto" => {}
            _ => {}
        }
    }

    if max_concurrent_vms == 0 {
        return None;
    }

    // On ultra-tight containers (e.g. 256 MiB RAM, below 384 MiB), fall back cleanly to
    // `InstanceAllocationStrategy::OnDemand` unless explicitly forced via `NANOCELL_OS_POOLING=1`.
    if !forced_on && host_mem_bytes.is_some_and(|b| b < POOLING_MIN_RAM_BYTES) {
        return None;
    }

    let mut cfg = PoolingAllocationConfig::new();
    // `wasm_os` instantiates core Wasm modules (`unkernel.wasm` + JIT blocks), not Components.
    cfg.total_component_instances(0);
    // Use Linux 6.7+ `PAGEMAP_SCAN` when available (harmless no-op on macOS/Windows/older Linux).
    cfg.pagemap_scan(Enabled::Auto);
    // Optional Intel MPK / PKU pooled-memory striping on Linux x86_64 when built with
    // `--features wasm-mpk` (`wasmtime/memory-protection-keys`). `Enabled::Auto` probes CPUID
    // at runtime and falls back cleanly to guard pages when PKU is unavailable.
    #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "wasm-mpk"))]
    {
        cfg.memory_protection_keys(Enabled::Auto);
    }

    let vms = max_concurrent_vms.clamp(1, 64) as u32;
    let is_tight = host_mem_bytes.is_some_and(|b| b <= POOLING_TIGHT_RAM_THRESHOLD_BYTES);
    let is_large = host_mem_bytes.is_some_and(|b| b >= POOLING_LARGE_HOST_RAM_THRESHOLD_BYTES);

    if is_tight {
        // 256 MiB (forced) / 512 MiB - 1 GiB tight-RAM container profile:
        // keep slot counts and resident retention minimal while still pooling task fibers &
        // core instances. `SharedMemory` (`env.memory` / `env.guest_va`) is allocated outside
        // `total_memories`, so 2..8 pooled unshared memories avoid VA exhaustion.
        let capped_vms = vms.min(4);
        let total_memories = (capped_vms.saturating_mul(2)).clamp(2, 8);
        cfg.total_core_instances((capped_vms.saturating_mul(64)).clamp(64, 256))
            .max_core_instance_size(128 * 1024)
            .total_memories(total_memories)
            .total_gc_heaps(total_memories)
            .max_memories_per_module(2)
            .max_memory_size(256 << 20)
            .total_tables((capped_vms.saturating_mul(16)).clamp(16, 64))
            .max_tables_per_module(2)
            .table_elements(32_768)
            .total_stacks((capped_vms.saturating_mul(32)).clamp(32, 128))
            .async_stack_keep_resident(16 * 1024)
            // Keep 1 host page (16 KiB on Apple Silicon, 4 pages on 4 KiB Linux) resident
            // so small tables/memories reset via fast `memset` instead of per-drop
            // `mmap(MAP_FIXED)` / `madvise` syscalls and TLB shootdowns.
            .linear_memory_keep_resident(16 * 1024)
            .table_keep_resident(16 * 1024)
            .max_unused_warm_slots(16)
            // Keep decommit batch size strictly <= total_memories / 2 so deallocated slots
            // return to the free list without stalling on PoolConcurrencyLimitError flushes.
            .decommit_batch_size((total_memories as usize / 2).clamp(1, 2));
    } else if is_large {
        // 4+ GiB host profile: generous core-instance, table, and async-fiber pools for
        // high-concurrency micro-VM fleets and heavy guest JIT module instantiation.
        let capped_vms = vms.min(64);
        let total_memories = (capped_vms.saturating_mul(2)).clamp(8, 32);
        cfg.total_core_instances((capped_vms.saturating_mul(256)).clamp(256, 4096))
            .max_core_instance_size(256 * 1024)
            .total_memories(total_memories)
            .total_gc_heaps(total_memories)
            .max_memories_per_module(2)
            .max_memory_size(1 << 30)
            .total_tables((capped_vms.saturating_mul(48)).clamp(64, 1024))
            .max_tables_per_module(2)
            .table_elements(65_536)
            .total_stacks((capped_vms.saturating_mul(96)).clamp(128, 2048))
            .async_stack_keep_resident(64 * 1024)
            .linear_memory_keep_resident(256 * 1024)
            .table_keep_resident(128 * 1024)
            .max_unused_warm_slots(128)
            .decommit_batch_size((total_memories as usize / 2).clamp(1, 4));
    } else {
        // Medium host profile (1..4 GiB or unknown host RAM): balanced pool headroom.
        let capped_vms = vms.min(16);
        let total_memories = (capped_vms.saturating_mul(2)).clamp(4, 16);
        cfg.total_core_instances((capped_vms.saturating_mul(128)).clamp(128, 1024))
            .max_core_instance_size(256 * 1024)
            .total_memories(total_memories)
            .total_gc_heaps(total_memories)
            .max_memories_per_module(2)
            .max_memory_size(512 << 20)
            .total_tables((capped_vms.saturating_mul(32)).clamp(32, 256))
            .max_tables_per_module(2)
            .table_elements(65_536)
            .total_stacks((capped_vms.saturating_mul(64)).clamp(64, 512))
            .async_stack_keep_resident(32 * 1024)
            .linear_memory_keep_resident(64 * 1024)
            .table_keep_resident(64 * 1024)
            .max_unused_warm_slots(64)
            .decommit_batch_size((total_memories as usize / 2).clamp(1, 2));
    }

    Some(cfg)
}

/// Build an auto-tuned stock Wasmtime 52 [`PoolingAllocationConfig`] for `wasm-os` micro-VMs.
///
/// - Automatically scales slot budgets for `512 MiB` tight-RAM containers vs `4+ GiB` hosts.
/// - Returns `None` (clean fallback to `InstanceAllocationStrategy::OnDemand`) when RAM is
///   ultra-tight (`< 384 MiB`, e.g. `256 MiB` containers), `max_concurrent_vms == 0`, or
///   `NANOCELL_OS_POOLING=0`.
#[allow(dead_code)]
pub(crate) fn build_pooling_allocation_config(
    host_mem_bytes: Option<u64>,
    max_concurrent_vms: usize,
) -> Option<PoolingAllocationConfig> {
    let env_val = std::env::var("NANOCELL_OS_POOLING").ok();
    build_pooling_allocation_config_with_env(host_mem_bytes, max_concurrent_vms, env_val.as_deref())
}

/// Apply [`build_pooling_allocation_config`] and the paired `async_stack_size` to a Wasmtime
/// [`Config`], returning `true` when `InstanceAllocationStrategy::Pooling` was enabled.
///
/// Also wires Linux `force_memory_init_memfd(true)` (respecting `NANOCELL_OS_MEMFD_INIT=0`),
/// and when falling back to `InstanceAllocationStrategy::OnDemand` under tight RAM
/// (`Tiny256` / `Tight512`), attaches [`ReclaimableHostStackCreator`] via `Config::with_host_stack`.
#[allow(dead_code)]
pub(crate) fn apply_pooling_allocation_config(
    cfg: &mut Config,
    host_mem_bytes: Option<u64>,
    max_concurrent_vms: usize,
) -> bool {
    let _ = apply_linux_memfd_init(cfg);
    let Some(pool) = build_pooling_allocation_config(host_mem_bytes, max_concurrent_vms) else {
        let _ = apply_reclaimable_host_stack(cfg, host_mem_bytes);
        return false;
    };
    cfg.async_stack_size(pooling_async_stack_size(host_mem_bytes));
    cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    true
}

// ==================== Wasmtime 52.0.1 OS Superpowers ====================
// 1. Linux `Config::mmu_interruption(true)` (`PreemptionMode`)
// 2. Dedicated Zero-Epoch Guest JIT / Whole-ELF AOT Engine (`guest_jit_aot_engine`)
// 3. Linux `force_memory_init_memfd(true)` + Intel MPK (`wasm-mpk`)
// 4. Custom Reclaimable `StackCreator` (`Config::with_host_stack` + `mem_pressure` telemetry)

/// Environment variable selecting preemption mode on Linux x86_64/aarch64 (`auto|1|0`).
#[allow(dead_code)]
pub const ENV_MMU_INTERRUPTION: &str = "NANOCELL_OS_MMU_INTERRUPTION";

/// Environment variable controlling Linux `Config::force_memory_init_memfd(true)` (`0|false|off|no` opts out).
#[allow(dead_code)]
pub const ENV_MEMFD_INIT: &str = "NANOCELL_OS_MEMFD_INIT";

/// Environment variable controlling [`ReclaimableHostStackCreator`] (`Config::with_host_stack`)
/// on Unix (`auto|1|0`). Defaults to `auto` (enabled for `Tiny256` / `Tight512` tiers).
#[allow(dead_code)]
pub const ENV_RECLAIMABLE_HOST_STACK: &str = "NANOCELL_OS_RECLAIMABLE_HOST_STACK";

pub(super) const DEFAULT_MAX_CACHED_HOST_STACKS: usize = 4;

/// Guest preemption mechanism configured on a Wasmtime 52.0.1 [`Config`].
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreemptionMode {
    /// Portable epoch counter check (`Config::epoch_interruption(true)`).
    Epoch,
    /// Linux x86_64/aarch64 MMU page-protection interruption (`Config::mmu_interruption(true)`),
    /// replacing epoch's prologue/backedge compare+branch with a single dead load.
    MmuInterruption,
}

/// Returns `true` when this target OS/arch and Wasmtime 52.0.1 build support
/// `Config::mmu_interruption(true)` at runtime (Linux x86_64 or aarch64 with native signals + async).
#[allow(dead_code)]
#[inline]
pub fn is_mmu_interruption_supported() -> bool {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Config::is_mmu_interruption_runtime_available()
    }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        false
    }
}

/// Returns `true` when compiled for Linux x86_64 with the optional `wasm-mpk` feature enabled.
#[allow(dead_code)]
#[inline]
pub const fn is_mpk_feature_enabled() -> bool {
    cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        feature = "wasm-mpk"
    ))
}

/// Deterministic preemption mode selector honoring `NANOCELL_OS_MMU_INTERRUPTION=auto|1|0`.
#[allow(dead_code)]
pub fn select_preemption_mode_with_support(
    mmu_supported: bool,
    env_override: Option<&str>,
) -> PreemptionMode {
    if let Some(raw) = env_override {
        match raw.trim().to_ascii_lowercase().as_str() {
            "0" | "false" | "off" | "no" | "epoch" => return PreemptionMode::Epoch,
            "1" | "true" | "on" | "yes" | "mmu" | "" | "auto" => {}
            _ => return PreemptionMode::Epoch,
        }
    }
    if mmu_supported {
        PreemptionMode::MmuInterruption
    } else {
        PreemptionMode::Epoch
    }
}

/// Select the effective [`PreemptionMode`] for this host from [`ENV_MMU_INTERRUPTION`].
#[allow(dead_code)]
pub fn select_preemption_mode_from_env() -> PreemptionMode {
    let raw = std::env::var(ENV_MMU_INTERRUPTION).ok();
    select_preemption_mode_with_support(is_mmu_interruption_supported(), raw.as_deref())
}

/// Configure `cfg` for the requested [`PreemptionMode`], automatically falling back to
/// `PreemptionMode::Epoch` (`epoch_interruption(true)`) on macOS, Windows, or unsupported builds.
///
/// On Linux x86_64/aarch64 with Wasmtime 52.0.1 runtime support, enabling
/// [`PreemptionMode::MmuInterruption`] configures stock `cfg.mmu_interruption(true)`,
/// `cfg.signals_based_traps(true)`, and `cfg.epoch_interruption(false)`.
/// (Note: stock `wasmtime = "52.0.1"` exposes `Config::mmu_interruption(true)`,
/// `Config::is_mmu_interruption_runtime_available()`, and `Engine::get_mmu_interruption()`;
/// the external `TimingWheelInterrupter` / `Config::with_mmu_interrupter` driver mentioned in
/// Wasmtime 52.0.1's doc comments is staged for a follow-up upstream Wasmtime release.)
#[allow(dead_code)]
pub fn apply_preemption_mode(cfg: &mut Config, requested: PreemptionMode) -> PreemptionMode {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    if requested == PreemptionMode::MmuInterruption && Config::is_mmu_interruption_runtime_available()
    {
        cfg.epoch_interruption(false);
        cfg.signals_based_traps(true);
        cfg.mmu_interruption(true);
        return PreemptionMode::MmuInterruption;
    }

    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
    let _ = requested;

    cfg.mmu_interruption(false);
    cfg.epoch_interruption(true);
    PreemptionMode::Epoch
}

/// Configure `cfg` using [`select_preemption_mode_from_env`], returning the active [`PreemptionMode`].
#[allow(dead_code)]
pub fn apply_preemption_mode_from_env(cfg: &mut Config) -> PreemptionMode {
    apply_preemption_mode(cfg, select_preemption_mode_from_env())
}

/// Parse [`ENV_MEMFD_INIT`]: returns `true` unless explicitly disabled (`0|false|off|no`).
#[allow(dead_code)]
pub fn parse_memfd_init_env(env_override: Option<&str>) -> bool {
    let Some(raw) = env_override else {
        return true;
    };
    !matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    )
}

/// Configure Linux `Config::force_memory_init_memfd(true)` (unless opted out via
/// `NANOCELL_OS_MEMFD_INIT=0`) to keep `memory.init` CoW snapshot images strictly in RAM
/// (`memfd_create`) with zero disk page-fault tail jitter. No-op (`false`) on non-Linux.
#[allow(dead_code)]
pub fn apply_linux_memfd_init_with_env(cfg: &mut Config, env_override: Option<&str>) -> bool {
    #[cfg(target_os = "linux")]
    {
        let enabled = parse_memfd_init_env(env_override);
        cfg.force_memory_init_memfd(enabled);
        enabled
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cfg, env_override);
        false
    }
}

/// Configure Linux `Config::force_memory_init_memfd` honoring [`ENV_MEMFD_INIT`].
#[allow(dead_code)]
pub fn apply_linux_memfd_init(cfg: &mut Config) -> bool {
    let raw = std::env::var(ENV_MEMFD_INIT).ok();
    apply_linux_memfd_init_with_env(cfg, raw.as_deref())
}

/// Build the stock Wasmtime 52.0.1 [`Config`] for the dedicated zero-epoch guest JIT /
/// Whole-ELF AOT engine.
///
/// Because `kwemu` JIT blocks and Whole-ELF AOT packs already enforce guest instruction
/// budgets and traps in guest code, disabling `epoch_interruption` eliminates all prologue
/// and loop-backedge epoch checks.
#[allow(dead_code)]
pub(crate) fn guest_jit_aot_config(for_whole_elf_aot: bool) -> Config {
    let mut cfg = Config::new();
    // Core Wasm features for guest JIT / Whole-ELF AOT codegen.
    cfg.wasm_threads(true);
    cfg.shared_memory(true);
    cfg.wasm_multi_memory(true);
    cfg.wasm_simd(true);
    cfg.wasm_relaxed_simd(true);
    cfg.relaxed_simd_deterministic(false);
    cfg.wasm_tail_call(true);
    cfg.wasm_wide_arithmetic(true);
    cfg.wasm_function_references(true);
    cfg.wasm_exceptions(true);
    cfg.wasm_branch_hinting(true);
    cfg.wasm_compact_imports(true);
    cfg.wasm_custom_page_sizes(true);

    // Zero-epoch: guest JIT & Whole-ELF AOT enforce budgets/traps in guest code.
    cfg.epoch_interruption(false);
    cfg.mmu_interruption(false);

    // Table, linear-memory, and CoW image optimizations.
    cfg.table_lazy_init(false);
    #[cfg(target_pointer_width = "64")]
    cfg.memory_may_move(false);
    cfg.memory_init_cow(true);
    let _ = apply_linux_memfd_init(&mut cfg);

    // Whole-ELF AOT benefits from cross-function inlining; single-block JIT disables inlining
    // to keep compile latency and CLIF IR memory minimal.
    cfg.parallel_compilation(false);
    cfg.cranelift_opt_level(OptLevel::Speed);
    cfg.compiler_inlining(if for_whole_elf_aot {
        Inlining::Yes
    } else {
        Inlining::No
    });

    // Strip `.eh_frame` registration locks (non-Windows), address maps, and Wasm backtraces.
    #[cfg(not(windows))]
    cfg.native_unwind_info(false);
    cfg.generate_address_map(false);
    cfg.wasm_backtrace_max_frames(None);
    cfg.wasm_backtrace_details(WasmBacktraceDetails::Disable);

    // Compact stack bounds matching `base_vm_config`.
    cfg.max_wasm_stack(64 * 1024);
    #[cfg(not(debug_assertions))]
    cfg.async_stack_size(256 * 1024);
    #[cfg(debug_assertions)]
    cfg.async_stack_size(1024 * 1024);

    // SAFETY: Valid Cranelift throughput flags (remove bounds-check Spectre speculation
    // barriers; skip PACIASP/AUTIASP on aarch64 hot JIT leaves).
    unsafe {
        cfg.cranelift_flag_set("enable_heap_access_spectre_mitigation", "false");
        cfg.cranelift_flag_set("enable_table_access_spectre_mitigation", "false");
        #[cfg(target_arch = "aarch64")]
        cfg.cranelift_flag_set("sign_return_address", "false");
    }

    cfg
}

/// Process-wide cached zero-epoch Wasmtime 52.0.1 [`Engine`] dedicated to `kwemu` guest JIT
/// (`for_whole_elf_aot == false`, `Inlining::No`) and Whole-ELF AOT packs
/// (`for_whole_elf_aot == true`, `Inlining::Yes`).
#[allow(dead_code)]
pub(crate) fn guest_jit_aot_engine(for_whole_elf_aot: bool) -> Result<Engine> {
    static JIT_ENGINE: OnceLock<std::result::Result<Engine, String>> = OnceLock::new();
    static WHOLE_ELF_AOT_ENGINE: OnceLock<std::result::Result<Engine, String>> = OnceLock::new();
    let slot = if for_whole_elf_aot {
        &WHOLE_ELF_AOT_ENGINE
    } else {
        &JIT_ENGINE
    };
    match slot.get_or_init(|| {
        let cfg = guest_jit_aot_config(for_whole_elf_aot);
        Engine::new(&cfg).map_err(|e| e.to_string())
    }) {
        Ok(engine) => Ok(engine.clone()),
        Err(e) => Err(format_err!(
            "failed to initialize guest_jit_aot_engine({for_whole_elf_aot}): {e}"
        )),
    }
}

