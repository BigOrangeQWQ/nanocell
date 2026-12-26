// SPDX-License-Identifier: MIT
// Copyright (c) 2026 nanocell-labs

//! Isolated short-lived subprocess precompiler for `nanocell-os` `.cwasm` AOT kernel artifacts.
//!
//! Cold-compiling `unkernel.wasm` via Cranelift allocates transient IR and register-allocator
//! arenas that host allocators (`libmalloc` on macOS, `ptmalloc2` on glibc Linux) may retain in
//! `phys_footprint` / RSS for the lifetime of the process. Running `Engine::precompile_module` in
//! this short-lived helper guarantees the OS reclaims 100% of Cranelift's transient arenas on
//! process exit, while bounded-RAM sequential compilation keeps peak RSS safe on 256-512 MiB
//! containers.

#[cfg(not(feature = "wasm-os"))]
fn main() {
    eprintln!("nanocell_cwasm_precompile: built without the `wasm-os` feature");
    std::process::exit(2);
}

#[cfg(feature = "wasm-os")]
fn main() {
    if let Err(err) = wasm_os_main::run() {
        eprintln!("nanocell_cwasm_precompile: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(feature = "wasm-os")]
mod wasm_os_main {
    use std::fs::{self, OpenOptions};
    use std::hash::{Hash, Hasher};
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use sha2::{Digest, Sha256};
    use wasmtime::{
        Config, Engine, Inlining, Module, OptLevel, Precompiled, RegallocAlgorithm, Result,
        WasmBacktraceDetails, bail, format_err,
    };

    const MAX_INPUT_WASM_BYTES: u64 = 256 << 20;

    struct Sha256StdHasher<'a>(&'a mut Sha256);

    impl Hasher for Sha256StdHasher<'_> {
        fn finish(&self) -> u64 {
            0
        }

        fn write(&mut self, bytes: &[u8]) {
            self.0.update(bytes);
        }
    }

    /// Mirrors `crate::wasm_os::vm::base_vm_config()` identically so precompiled `.cwasm`
    /// artifacts satisfy Wasmtime's `serialization::check_compatible` for `shared_engine()`.
    fn base_vm_config() -> Config {
        let mut cfg = Config::new();
        cfg.wasm_threads(true);
        cfg.shared_memory(true);
        cfg.wasm_multi_memory(true);
        cfg.wasm_simd(true);
        cfg.wasm_relaxed_simd(true);
        cfg.wasm_tail_call(true);
        cfg.wasm_wide_arithmetic(true);
        cfg.wasm_branch_hinting(true);
        cfg.epoch_interruption(true);
        cfg.table_lazy_init(false);
        #[cfg(not(windows))]
        cfg.native_unwind_info(false);
        cfg.wasm_backtrace_max_frames(None);
        cfg.wasm_backtrace_details(WasmBacktraceDetails::Disable);
        cfg.generate_address_map(false);
        cfg.max_wasm_stack(64 * 1024);
        #[cfg(not(debug_assertions))]
        cfg.async_stack_size(256 * 1024);
        #[cfg(debug_assertions)]
        cfg.async_stack_size(1024 * 1024);
        cfg.memory_may_move(false);
        cfg.compiler_inlining(Inlining::No);
        // SAFETY: Valid Cranelift throughput flags matching `nanocell_os::wasm_os::vm::base_vm_config`.
        unsafe {
            cfg.cranelift_flag_set("enable_heap_access_spectre_mitigation", "false");
            cfg.cranelift_flag_set("enable_table_access_spectre_mitigation", "false");
            #[cfg(target_arch = "aarch64")]
            cfg.cranelift_flag_set("sign_return_address", "false");
        }
        cfg
    }

    /// Mirrors `crate::wasm_os::artifacts::engine_compat_tag()`.
    fn engine_compat_tag(engine: &Engine) -> String {
        let mut hasher = Sha256::new();
        hasher.update(std::env::consts::ARCH.as_bytes());
        hasher.update(b"-");
        hasher.update(std::env::consts::OS.as_bytes());
        hasher.update(b"|");
        engine
            .precompile_compatibility_hash()
            .hash(&mut Sha256StdHasher(&mut hasher));
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(16);
        for b in &digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct CliArgs {
        parallel: bool,
        opt_level: OptLevel,
        regalloc: RegallocAlgorithm,
        inlining: Option<Inlining>,
        write_sha256: bool,
        print_compat_tag: bool,
    }

    struct ParsedCli {
        input: Option<PathBuf>,
        output: Option<PathBuf>,
        measure_deserialize: Option<PathBuf>,
        expected_compat_tag: Option<String>,
        opts: CliArgs,
    }

    fn parse_cli() -> Result<ParsedCli> {
        let mut input = None;
        let mut output = None;
        let mut measure_deserialize = None;
        let mut expected_compat_tag = None;
        let mut parallel = false;
        let mut opt_level = OptLevel::Speed;
        let mut regalloc = RegallocAlgorithm::Backtracking;
        let mut inlining = None;
        let mut write_sha256 = false;
        let mut print_compat_tag = false;

        let mut args = std::env::args_os().skip(1);
        while let Some(arg) = args.next() {
            let s = arg
                .to_str()
                .ok_or_else(|| format_err!("non-UTF-8 CLI argument"))?;
            match s {
                "--input" | "-i" => {
                    let val = args
                        .next()
                        .ok_or_else(|| format_err!("missing value for {s}"))?;
                    input = Some(PathBuf::from(val));
                }
                "--output" | "-o" => {
                    let val = args
                        .next()
                        .ok_or_else(|| format_err!("missing value for {s}"))?;
                    output = Some(PathBuf::from(val));
                }
                "--expected-compat-tag" => {
                    let val = args
                        .next()
                        .ok_or_else(|| format_err!("missing value for {s}"))?
                        .into_string()
                        .map_err(|_| format_err!("non-UTF-8 value for {s}"))?;
                    expected_compat_tag = Some(val);
                }
                "--parallel" => parallel = true,
                "--sequential" => parallel = false,
                "--opt-level" => {
                    let val = args
                        .next()
                        .ok_or_else(|| format_err!("missing value for {s}"))?
                        .into_string()
                        .map_err(|_| format_err!("non-UTF-8 value for {s}"))?;
                    opt_level = match val.trim().to_ascii_lowercase().as_str() {
                        "speed" => OptLevel::Speed,
                        "speed-and-size" | "speed_and_size" | "size" => OptLevel::SpeedAndSize,
                        "none" => OptLevel::None,
                        other => bail!("unsupported --opt-level {other:?}"),
                    };
                }
                "--regalloc" => {
                    let val = args
                        .next()
                        .ok_or_else(|| format_err!("missing value for {s}"))?
                        .into_string()
                        .map_err(|_| format_err!("non-UTF-8 value for {s}"))?;
                    regalloc = match val.trim().to_ascii_lowercase().as_str() {
                        "backtracking" => RegallocAlgorithm::Backtracking,
                        "single-pass" | "single_pass" | "singlepass" => {
                            RegallocAlgorithm::SinglePass
                        }
                        other => bail!("unsupported --regalloc {other:?}"),
                    };
                }
                "--inlining" => {
                    let val = args
                        .next()
                        .ok_or_else(|| format_err!("missing value for {s}"))?
                        .into_string()
                        .map_err(|_| format_err!("non-UTF-8 value for {s}"))?;
                    inlining = Some(match val.trim().to_ascii_lowercase().as_str() {
                        "yes" | "on" | "1" | "true" => Inlining::Yes,
                        "no" | "off" | "0" | "false" => Inlining::No,
                        other => bail!("unsupported --inlining {other:?}"),
                    });
                }
                "--write-sha256" => write_sha256 = true,
                "--print-compat-tag" => print_compat_tag = true,
                "--measure-deserialize" => {
                    let val = args
                        .next()
                        .ok_or_else(|| format_err!("missing value for {s}"))?;
                    measure_deserialize = Some(PathBuf::from(val));
                }
                "--help" | "-h" => {
                    println!(
                        "Usage: nanocell_cwasm_precompile --input <FILE.wasm> --output <FILE.cwasm> \
                         [--expected-compat-tag <HEX>] [--parallel|--sequential] \
                         [--inlining yes|no] \
                         [--opt-level speed|speed-and-size|none] \
                         [--regalloc backtracking|single-pass] [--write-sha256] \
                         [--print-compat-tag] [--measure-deserialize <FILE.cwasm>]"
                    );
                    std::process::exit(0);
                }
                other => bail!("unknown argument {other:?}"),
            }
        }

        Ok(ParsedCli {
            input,
            output,
            measure_deserialize,
            expected_compat_tag,
            opts: CliArgs {
                parallel,
                opt_level,
                regalloc,
                inlining,
                write_sha256,
                print_compat_tag,
            },
        })
    }

    fn sample_process_mem_bytes() -> (u64, u64) {
        #[cfg(target_os = "macos")]
        {
            #[repr(C)]
            #[derive(Default)]
            #[allow(dead_code)]
            struct RusageInfoV2 {
                ri_uuid: [u8; 16],
                ri_user_time: u64,
                ri_system_time: u64,
                ri_pkg_idle_wkups: u64,
                ri_interrupt_wkups: u64,
                ri_pageins: u64,
                ri_wired_size: u64,
                ri_resident_size: u64,
                ri_phys_footprint: u64,
                ri_proc_start_abstime: u64,
                ri_proc_exit_abstime: u64,
                ri_child_user_time: u64,
                ri_child_system_time: u64,
                ri_child_pkg_idle_wkups: u64,
                ri_child_interrupt_wkups: u64,
                ri_child_pageins: u64,
                ri_child_elapsed_abstime: u64,
                ri_diskio_bytesread: u64,
                ri_diskio_byteswritten: u64,
            }
            unsafe extern "C" {
                fn proc_pid_rusage(pid: i32, flavor: i32, buffer: *mut core::ffi::c_void) -> i32;
            }
            const RUSAGE_INFO_V2: i32 = 2;
            let mut info = RusageInfoV2::default();
            // SAFETY: `info` has exact macOS `struct rusage_info_v2` ABI layout.
            let rc = unsafe {
                proc_pid_rusage(
                    std::process::id() as i32,
                    RUSAGE_INFO_V2,
                    (&raw mut info).cast::<core::ffi::c_void>(),
                )
            };
            if rc == 0 {
                return (info.ri_phys_footprint, info.ri_resident_size);
            }
            (0, 0)
        }
        #[cfg(target_os = "linux")]
        {
            let rss = fs::read_to_string("/proc/self/statm")
                .ok()
                .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
                .map(|pages| {
                    // SAFETY: `sysconf(_SC_PAGESIZE)` is infallible on Linux.
                    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                    pages.saturating_mul(if ps > 0 { ps as u64 } else { 4096 })
                })
                .unwrap_or(0);
            (rss, rss)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            (0, 0)
        }
    }

    fn build_base_shared_check_engine(
        inlining_override: Option<Inlining>,
        multi_memory: bool,
    ) -> Result<Engine> {
        let mut cfg = base_vm_config();
        cfg.wasm_multi_memory(multi_memory);
        cfg.parallel_compilation(false);
        cfg.cranelift_opt_level(OptLevel::Speed);
        if let Some(inlining) = inlining_override {
            cfg.compiler_inlining(inlining);
        }
        Engine::new(&cfg)
    }

    fn build_compile_engine(
        opts: CliArgs,
        resolved_inlining: Option<Inlining>,
        multi_memory: bool,
    ) -> Result<Engine> {
        let mut cfg = base_vm_config();
        cfg.wasm_multi_memory(multi_memory);
        cfg.parallel_compilation(opts.parallel);
        cfg.cranelift_opt_level(opts.opt_level);
        cfg.cranelift_regalloc_algorithm(opts.regalloc);
        if let Some(inlining) = resolved_inlining {
            cfg.compiler_inlining(inlining);
        }
        Engine::new(&cfg)
    }

    fn rename_atomic_target(tmp_path: &Path, dest: &Path, immutable_cwasm: bool) -> Result<()> {
        match fs::rename(tmp_path, dest) {
            Ok(()) => Ok(()),
            Err(err) => {
                // On Windows, `fs::rename` fails with `AlreadyExists` / `PermissionDenied` when
                // `dest` already exists. Remove an unmapped existing target and retry; if `dest`
                // is an immutable `.cwasm` currently memory-mapped by another reader, reuse it
                // cleanly once verified as a valid Wasmtime precompiled module.
                #[cfg(windows)]
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
                ) && fs::remove_file(dest).is_ok()
                    && fs::rename(tmp_path, dest).is_ok()
                {
                    return Ok(());
                }
                if immutable_cwasm
                    && matches!(
                        err.kind(),
                        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
                    )
                    && matches!(
                        Engine::detect_precompiled_file(dest),
                        Ok(Some(Precompiled::Module))
                    )
                {
                    let _ = fs::remove_file(tmp_path);
                    return Ok(());
                }
                Err(err.into())
            }
        }
    }

    fn write_atomic_private(dest: &Path, data: &[u8], immutable_cwasm: bool) -> Result<()> {
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut rand = [0u8; 6];
        let _ = getrandom::fill(&mut rand);
        let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
        let mut tmp_os = dest.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp-{}-{hex}", std::process::id()));
        let tmp_path = PathBuf::from(tmp_os);

        let write_res = (|| -> Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            }
            f.write_all(data)?;
            f.sync_all()?;
            drop(f);
            rename_atomic_target(&tmp_path, dest, immutable_cwasm)?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res
    }

    pub(crate) fn run() -> Result<()> {
        let cli = parse_cli()?;
        let mut resolved_inlining = cli.opts.inlining;
        let mut resolved_multi_memory = true;

        if let Some(ref cwasm_path) = cli.measure_deserialize {
            let engine = build_base_shared_check_engine(resolved_inlining, resolved_multi_memory)?;
            let (phys_before, rss_before) = sample_process_mem_bytes();
            let t0 = std::time::Instant::now();
            // SAFETY: Explicit operator-invoked CLI measurement of a local `.cwasm` artifact.
            let module = unsafe { Module::deserialize_file(&engine, cwasm_path)? };
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let (phys_after, rss_after) = sample_process_mem_bytes();
            let exports = module.exports().count();
            let phys_delta = phys_after.saturating_sub(phys_before);
            let rss_delta = rss_after.saturating_sub(rss_before);
            println!(
                "deserialize_file ok: path={} exports={} ms={:.2} \
                 phys_before_mib={:.2} phys_after_mib={:.2} phys_delta_mib={:.2} \
                 rss_before_mib={:.2} rss_after_mib={:.2} rss_delta_mib={:.2}",
                cwasm_path.display(),
                exports,
                elapsed_ms,
                phys_before as f64 / 1048576.0,
                phys_after as f64 / 1048576.0,
                phys_delta as f64 / 1048576.0,
                rss_before as f64 / 1048576.0,
                rss_after as f64 / 1048576.0,
                rss_delta as f64 / 1048576.0,
            );
            drop(module);
            return Ok(());
        }

        // Verify that this helper binary's base runtime config matches the caller's
        // `shared_engine()` compatibility tag before compiling. Wasmtime explicitly permits
        // loading `.cwasm` artifacts compiled with any `opt_level` / `regalloc_algorithm` into
        // `shared_engine()` while requiring tunables, features, and inlining mode to match.
        if cli.opts.print_compat_tag || cli.expected_compat_tag.is_some() {
            let base_engine =
                build_base_shared_check_engine(resolved_inlining, resolved_multi_memory)?;
            let mut actual_tag = engine_compat_tag(&base_engine);
            if cli.opts.print_compat_tag {
                println!(
                    "{}-{}-{}",
                    std::env::consts::ARCH,
                    std::env::consts::OS,
                    actual_tag
                );
                if cli.input.is_none() && cli.output.is_none() {
                    return Ok(());
                }
            }
            if let Some(ref expected) = cli.expected_compat_tag
                && !actual_tag.eq_ignore_ascii_case(expected)
            {
                // Auto-adapt if the parent engine uses a different `(compiler_inlining,
                // wasm_multi_memory)` combination (base already checks `Inlining::No`).
                let alt_inlining = Inlining::Yes;
                let candidates: Vec<(Option<Inlining>, bool)> = if resolved_inlining.is_some() {
                    vec![(resolved_inlining, false)]
                } else {
                    vec![
                        (Some(alt_inlining), true),
                        (None, false),
                        (Some(alt_inlining), false),
                    ]
                };
                let mut matched = false;
                for (cand_inl, cand_mm) in candidates {
                    let alt_engine = build_base_shared_check_engine(cand_inl, cand_mm)?;
                    let alt_tag = engine_compat_tag(&alt_engine);
                    if alt_tag.eq_ignore_ascii_case(expected) {
                        resolved_inlining = cand_inl;
                        resolved_multi_memory = cand_mm;
                        actual_tag = alt_tag;
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    bail!(
                        "engine compat tag mismatch: helper has {actual_tag}, parent expects {expected}"
                    );
                }
            }
        }

        let input = cli
            .input
            .ok_or_else(|| format_err!("--input <FILE.wasm> is required"))?;
        let output = cli
            .output
            .ok_or_else(|| format_err!("--output <FILE.cwasm> is required"))?;

        let meta = fs::metadata(&input)?;
        if !meta.is_file() {
            bail!("input path {} is not a regular file", input.display());
        }
        if meta.len() > MAX_INPUT_WASM_BYTES {
            bail!(
                "input wasm {} ({} bytes) exceeds maximum size ({MAX_INPUT_WASM_BYTES} bytes)",
                input.display(),
                meta.len()
            );
        }

        let engine = build_compile_engine(cli.opts, resolved_inlining, resolved_multi_memory)?;
        let cwasm = {
            let wasm_bytes = fs::read(&input)?;
            engine.precompile_module(&wasm_bytes)?
        };

        write_atomic_private(&output, &cwasm, true)?;

        if cli.opts.write_sha256 {
            let digest: String = Sha256::digest(&cwasm)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let mut sha_os = output.as_os_str().to_os_string();
            sha_os.push(".sha256");
            let sha_path = PathBuf::from(sha_os);
            let filename = output
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("module.cwasm");
            write_atomic_private(
                &sha_path,
                format!("{digest}  {filename}\n").as_bytes(),
                false,
            )?;
        }

        Ok(())
    }
}
