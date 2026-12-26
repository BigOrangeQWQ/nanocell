//! Four-quadrant performance benchmark for `nanocell-os` (`WasmOsSandbox` on Wasmtime 51)
//! with side-by-side Native host `/bin/sh` baselines.
//!
//! Run in release mode to get realistic numbers:
//! ```bash
//! cargo test -p nanocell-os --release --test perf_benchmark -- --ignored --nocapture
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use nanocell_engine::{NetworkPolicy, SharedVfs, new_shared_vfs};
use nanocell_os::{
    OsCommand, OsExecRequest, OsFsPolicy, OsPersistSetting, P9ProfileSnapshot, WasmOsConfig,
    WasmOsSandbox, WasmOsSandboxParams,
};
use nanocell_vfs::{
    FsAccessLevel, FsPolicyRule, HostRoVfs, MemoryVfs, MkdirOptions, MountVfs, OverlayVfs,
    OverlayVfsOptions, PolicyVfs, PolicyVfsOptions, Vfs,
};

fn local_unkernel_bundle() -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packages")
        .join("runtime-wasm-os")
        .join("node_modules")
        .join("unkernel")
        .join("dist")
        .join("unkernel.wasm");
    p.is_file().then_some(p)
}

fn shared_bench_cache_dir() -> PathBuf {
    let dir = std::env::temp_dir().join("nanocell-os-perf-bench-cache");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn req(command: OsCommand) -> OsExecRequest {
    OsExecRequest {
        command,
        cwd: Some("/work".to_string()),
        env: BTreeMap::new(),
        stdin: Vec::new(),
        timeout_ms: Some(60_000),
        max_output_bytes: 8 * 1024 * 1024,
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

fn make_sandbox(
    bundle_path: PathBuf,
    vfs: SharedVfs,
    cpus: u32,
    memory_mib: u32,
    jit: bool,
    cache_dir: PathBuf,
    rt: &tokio::runtime::Runtime,
) -> WasmOsSandbox {
    WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            bundle_path: Some(bundle_path),
            distro_path: None,
            artifact_base_url: None,
            distro_cache_dir: None,
            memory_mib: Some(memory_mib),
            cpus: Some(cpus),
            persist: Some(OsPersistSetting::Bool(false)),
            jit,
            network: false,
            offline: true,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: vfs,
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache_dir),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .expect("construct WasmOsSandbox")
}

fn run_native_sh(script: &str, cwd: &Path) -> (Duration, Vec<u8>) {
    let t0 = Instant::now();
    let out = Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .current_dir(cwd)
        .output()
        .expect("run native /bin/sh");
    assert!(
        out.status.success(),
        "native sh failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (t0.elapsed(), out.stdout)
}

fn median_ms(samples: &mut [f64]) -> f64 {
    samples.sort_by(|a, b| a.total_cmp(b));
    let n = samples.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        samples[n / 2]
    } else {
        (samples[n / 2 - 1] + samples[n / 2]) * 0.5
    }
}

fn p99_ms(samples: &mut [f64]) -> f64 {
    samples.sort_by(|a, b| a.total_cmp(b));
    if samples.is_empty() {
        return 0.0;
    }
    let idx = ((samples.len() as f64) * 0.99).ceil() as usize;
    samples[idx.saturating_sub(1).min(samples.len() - 1)]
}

fn percentile_us(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let clamped = pct.clamp(0.0, 100.0);
    let idx = ((sorted.len() as f64) * (clamped / 100.0)).ceil() as usize;
    sorted[idx.saturating_sub(1).min(sorted.len() - 1)]
}

fn p9_host_ms(p: &P9ProfileSnapshot) -> f64 {
    let ns = p.walk_ns
        + p.getattr_ns
        + p.lopen_ns
        + p.lcreate_ns
        + p.read_ns
        + p.write_ns
        + p.readdir_ns
        + p.clunk_ns
        + p.other_ns;
    ns as f64 / 1e6
}

fn populate_tree_on_host(root: &Path, dirs: usize, files_per_dir: usize) {
    std::fs::create_dir_all(root).unwrap();
    for d in 0..dirs {
        let dir = root.join(format!("dir_{d:02}"));
        std::fs::create_dir_all(&dir).unwrap();
        for f in 0..files_per_dir {
            let path = dir.join(format!("file_{f:02}.txt"));
            let content = if d == 12 && f == 7 {
                format!("line1\nneedle_42_target in dir {d} file {f}\nline3\n")
            } else {
                format!("dir={d} file={f} payload=nanocell_benchmark_text_0123456789abcdef\n")
            };
            std::fs::write(&path, content.as_bytes()).unwrap();
        }
    }
}

/// Build the production-like stacked VFS (`PolicyVfs(MountVfs("/work" -> OverlayVfs(host_dir)))`)
/// so small-file and streaming benchmarks measure the exact layered VFS stack used in sessions.
fn build_production_vfs(host_dir: &Path) -> SharedVfs {
    let mut root_mem = MemoryVfs::new();
    root_mem
        .mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let overlay = OverlayVfs::new(OverlayVfsOptions::new(host_dir)).unwrap();
    let mut mount_vfs = MountVfs::new(Box::new(root_mem));
    mount_vfs.mount("/work", Box::new(overlay)).unwrap();
    let policy = PolicyVfs::new(
        Box::new(mount_vfs) as Box<dyn Vfs>,
        PolicyVfsOptions {
            rules: vec![FsPolicyRule {
                prefix: "/work".to_string(),
                access: FsAccessLevel::Rw,
            }],
            default_access: FsAccessLevel::Deny,
            on_audit: None,
        },
    )
    .unwrap();
    new_shared_vfs(Box::new(policy))
}

#[test]
#[ignore = "performance benchmark; run with --release -- --ignored --nocapture"]
fn wasm_os_four_quadrant_benchmark() {
    let Some(bundle) = local_unkernel_bundle() else {
        eprintln!("SKIP: local unkernel.wasm not found");
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cache_dir = shared_bench_cache_dir();

    // Warm AOT .cwasm once outside measured runs.
    {
        let warm_vfs: SharedVfs = new_shared_vfs(Box::new(MemoryVfs::new()));
        warm_vfs
            .lock()
            .unwrap()
            .mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        let sb = make_sandbox(
            bundle.clone(),
            warm_vfs,
            1,
            128,
            true,
            cache_dir.clone(),
            &rt,
        );
        sb.warmup().expect("warmup AOT");
    }

    let native_tmp = tempfile::tempdir().unwrap();
    let native_work = native_tmp.path();
    populate_tree_on_host(&native_work.join("tree"), 25, 20);
    std::fs::create_dir_all(native_work.join("out")).unwrap();
    std::fs::write(native_work.join("big_4m.bin"), vec![b'A'; 4 * 1024 * 1024]).unwrap();

    println!("\n======================================================================");
    println!("  NANOCELL-OS 4-QUADRANT PERFORMANCE BENCHMARK (vs Native /bin/sh)");
    println!("======================================================================");

    // -------------------------------------------------------------------------
    // QUADRANT 1: Boot & Warm-Snapshot Restore & Exec Latency
    // -------------------------------------------------------------------------
    let mut boot_samples = Vec::new();
    for _ in 0..4 {
        let vfs: SharedVfs = new_shared_vfs(Box::new(MemoryVfs::new()));
        vfs.lock()
            .unwrap()
            .mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        let sb = make_sandbox(bundle.clone(), vfs, 1, 128, true, cache_dir.clone(), &rt);
        let t0 = Instant::now();
        let out = sb
            .exec(req(OsCommand::Shell("echo ok".to_string())), None)
            .expect("boot+echo");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout_bytes).trim(), "ok");
        boot_samples.push(ms);
        sb.stop().unwrap();
    }

    let vfs_host_tmp = tempfile::tempdir().unwrap();
    populate_tree_on_host(&vfs_host_tmp.path().join("tree"), 25, 20);
    std::fs::create_dir_all(vfs_host_tmp.path().join("out")).unwrap();
    std::fs::write(
        vfs_host_tmp.path().join("big_4m.bin"),
        vec![b'A'; 4 * 1024 * 1024],
    )
    .unwrap();

    // Boot one long-lived VM with the full stacked VFS for Quadrants 1b, 2, 3, 4.
    let vfs = build_production_vfs(vfs_host_tmp.path());
    let sb = make_sandbox(bundle.clone(), vfs, 1, 192, true, cache_dir.clone(), &rt);
    sb.boot().expect("boot main benchmark VM");

    let mut wasm_exec_ms = Vec::new();
    for _ in 0..20 {
        let t0 = Instant::now();
        let out = sb
            .exec(req(OsCommand::Shell("echo ok".to_string())), None)
            .unwrap();
        assert_eq!(out.exit_code, 0);
        wasm_exec_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let mut native_exec_ms = Vec::new();
    for _ in 0..20 {
        let (d, _) = run_native_sh("echo ok", native_work);
        native_exec_ms.push(d.as_secs_f64() * 1000.0);
    }

    println!("\n[Q1] Boot & Exec Latency");
    let warm_boot_samples = &boot_samples[1..];
    println!(
        "  VM Boot + echo ok (1st / warm snap)  : 1st = {:6.1} ms | warm median = {:6.1} ms  (all: {:?})",
        boot_samples[0],
        median_ms(&mut warm_boot_samples.to_vec()),
        boot_samples
            .iter()
            .map(|v| format!("{v:.1}"))
            .collect::<Vec<_>>()
    );
    println!(
        "  Warm-VM exec('echo ok') [N=20]       : P50 = {:6.2} ms | P99 = {:6.2} ms  (Native P50 = {:5.2} ms)",
        median_ms(&mut wasm_exec_ms.clone()),
        p99_ms(&mut wasm_exec_ms.clone()),
        median_ms(&mut native_exec_ms.clone()),
    );

    // -------------------------------------------------------------------------
    // QUADRANT 2: CPU & Guest JIT Compute
    // -------------------------------------------------------------------------
    let cpu_script = r#"awk 'BEGIN { s=0; for (i=1; i<=200000; i++) s = (s + i * 31) % 1000000007; print s }'"#;
    let jit_before = sb.jit_stats();
    let t_cpu_cold = Instant::now();
    let out_cold = sb
        .exec(req(OsCommand::Shell(cpu_script.to_string())), None)
        .unwrap();
    let cpu_cold_ms = t_cpu_cold.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(out_cold.exit_code, 0);

    let t_cpu_warm = Instant::now();
    let out_warm = sb
        .exec(req(OsCommand::Shell(cpu_script.to_string())), None)
        .unwrap();
    let cpu_warm_ms = t_cpu_warm.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(out_warm.exit_code, 0);
    assert_eq!(out_cold.stdout_bytes, out_warm.stdout_bytes);
    let jit_after = sb.jit_stats();

    let (native_cpu_d, native_cpu_out) = run_native_sh(cpu_script, native_work);
    assert_eq!(out_warm.stdout_bytes, native_cpu_out);
    let native_cpu_ms = native_cpu_d.as_secs_f64() * 1000.0;

    // Also measure `seq 1 5000 | sort -nr | head -n 1`
    let sort_script = "seq 1 5000 | sort -nr | head -n 1";
    let t_sort_w = Instant::now();
    let out_sort = sb
        .exec(req(OsCommand::Shell(sort_script.to_string())), None)
        .unwrap();
    let sort_wasm_ms = t_sort_w.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(String::from_utf8_lossy(&out_sort.stdout_bytes).trim(), "5000");
    let (sort_native_d, _) = run_native_sh(sort_script, native_work);

    println!("\n[Q2] CPU & Guest JIT Compute");
    println!(
        "  awk 200k loop (cold JIT)             : {:7.1} ms",
        cpu_cold_ms
    );
    println!(
        "  awk 200k loop (warm JIT)             : {:7.1} ms  (Native = {:5.1} ms, ratio = {:4.1}x)",
        cpu_warm_ms,
        native_cpu_ms,
        cpu_warm_ms / native_cpu_ms.max(0.01),
    );
    println!(
        "  seq 1 5000 | sort -nr                : {:7.1} ms  (Native = {:5.1} ms, ratio = {:4.1}x)",
        sort_wasm_ms,
        sort_native_d.as_secs_f64() * 1000.0,
        sort_wasm_ms / (sort_native_d.as_secs_f64() * 1000.0).max(0.01),
    );
    println!(
        "  JIT telemetry delta                  : +{} blocks, compile_ms={:.1}, tier0={}, tier1_up={}, mem_hits={}, disk_hits={}, live={}, t1_q={}, t1_drop={}, t1_dedup={}, neg_hits={}",
        jit_after.compiled.saturating_sub(jit_before.compiled),
        jit_after.compile_ms - jit_before.compile_ms,
        jit_after.tier0_compiled,
        jit_after.tier1_upgraded,
        jit_after.cache_hits,
        jit_after.disk_cache_hits,
        jit_after.live,
        jit_after.tier1_queue_depth,
        jit_after.tier1_dropped,
        jit_after.tier1_deduped,
        jit_after.negative_cache_hits,
    );

    // -------------------------------------------------------------------------
    // QUADRANT 3: Small-File 9P2000.L + Layered VFS Metadata Storm (500 files)
    // -------------------------------------------------------------------------
    let find_script = "find /work/tree -type f | wc -l";
    let find_native = "find ./tree -type f | wc -l";
    let t_find1 = Instant::now();
    let o_find1 = sb
        .exec(req(OsCommand::Shell(find_script.to_string())), None)
        .unwrap();
    let find1_ms = t_find1.elapsed().as_secs_f64() * 1000.0;
    let find1_str = String::from_utf8_lossy(&o_find1.stdout_bytes).trim().to_string();
    if find1_str != "500" {
        let diag = sb
            .exec(
                req(OsCommand::Shell(
                    "ls -la /work/tree; for d in /work/tree/*; do echo \"$d: $(ls -1 \"$d\" | wc -l)\"; done".to_string(),
                )),
                None,
            )
            .unwrap();
        panic!(
            "find expected 500, got {find1_str:?}; stderr={:?}; diag=\n{}",
            String::from_utf8_lossy(&o_find1.stderr_bytes),
            String::from_utf8_lossy(&diag.stdout_bytes)
        );
    }

    let t_find2 = Instant::now();
    let o_find2 = sb
        .exec(req(OsCommand::Shell(find_script.to_string())), None)
        .unwrap();
    let find2_ms = t_find2.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(String::from_utf8_lossy(&o_find2.stdout_bytes).trim(), "500");
    let (find_nat_d, _) = run_native_sh(find_native, native_work);

    let grep_script = "grep -rl needle_42_target /work/tree";
    let grep_native = "grep -rl needle_42_target ./tree";
    let t_grep1 = Instant::now();
    let o_grep1 = sb
        .exec(req(OsCommand::Shell(grep_script.to_string())), None)
        .unwrap();
    let grep1_ms = t_grep1.elapsed().as_secs_f64() * 1000.0;
    assert!(String::from_utf8_lossy(&o_grep1.stdout_bytes).contains("dir_12/file_07.txt"));

    let t_grep2 = Instant::now();
    let o_grep2 = sb
        .exec(req(OsCommand::Shell(grep_script.to_string())), None)
        .unwrap();
    let grep2_ms = t_grep2.elapsed().as_secs_f64() * 1000.0;
    assert!(String::from_utf8_lossy(&o_grep2.stdout_bytes).contains("dir_12/file_07.txt"));
    let (grep_nat_d, _) = run_native_sh(grep_native, native_work);

    let write_script = r#"i=0; while [ $i -lt 200 ]; do echo "hello $i" > /work/out/f_$i.txt; i=$((i+1)); done; ls /work/out | wc -l"#;
    let write_native = r#"i=0; while [ $i -lt 200 ]; do echo "hello $i" > ./out/f_$i.txt; i=$((i+1)); done; ls ./out | wc -l"#;
    let t_wr = Instant::now();
    let o_wr = sb
        .exec(req(OsCommand::Shell(write_script.to_string())), None)
        .unwrap();
    let wr_ms = t_wr.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(String::from_utf8_lossy(&o_wr.stdout_bytes).trim(), "200");
    let (wr_nat_d, _) = run_native_sh(write_native, native_work);

    println!("\n[Q3] Small-File 9P2000.L + Stacked VFS (PolicyVfs -> OverlayVfs -> MemoryVfs)");
    println!(
        "  find 500 files (1st / 2nd run)       : {:7.1} ms / {:6.1} ms  (Native = {:5.1} ms)",
        find1_ms,
        find2_ms,
        find_nat_d.as_secs_f64() * 1000.0,
    );
    println!(
        "  grep -rl 500 files (1st / 2nd run)   : {:7.1} ms / {:6.1} ms  (Native = {:5.1} ms)",
        grep1_ms,
        grep2_ms,
        grep_nat_d.as_secs_f64() * 1000.0,
    );
    println!(
        "  create+write 200 files over 9P       : {:7.1} ms  (Native = {:5.1} ms, ratio = {:4.1}x)",
        wr_ms,
        wr_nat_d.as_secs_f64() * 1000.0,
        wr_ms / (wr_nat_d.as_secs_f64() * 1000.0).max(0.01),
    );

    // -------------------------------------------------------------------------
    // QUADRANT 4: Large Streaming I/O (9P + Vsock/kwtty Pipe)
    // -------------------------------------------------------------------------
    let t_read4m = Instant::now();
    let o_read4m = sb
        .exec(req(OsCommand::Shell("wc -c < /work/big_4m.bin".to_string())), None)
        .unwrap();
    let read4m_ms = t_read4m.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        String::from_utf8_lossy(&o_read4m.stdout_bytes).trim(),
        (4 * 1024 * 1024).to_string()
    );

    let t_write4m = Instant::now();
    let o_write4m = sb
        .exec(
            req(OsCommand::Shell(
                "dd if=/dev/zero of=/work/out_4m.bin bs=65536 count=64 2>/dev/null && wc -c < /work/out_4m.bin".to_string(),
            )),
            None,
        )
        .unwrap();
    let write4m_ms = t_write4m.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        String::from_utf8_lossy(&o_write4m.stdout_bytes).trim(),
        (4 * 1024 * 1024).to_string()
    );

    let pipe_payload = vec![b'Z'; 2 * 1024 * 1024];
    let mut pipe_req = req(OsCommand::Shell("cat".to_string()));
    pipe_req.stdin = pipe_payload;
    let t_pipe = Instant::now();
    let o_pipe = sb.exec(pipe_req, None).unwrap();
    let pipe_ms = t_pipe.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(o_pipe.exit_code, 0);
    assert_eq!(o_pipe.stdout_bytes.len(), 2 * 1024 * 1024);

    println!("\n[Q4] Streaming I/O Throughput");
    println!(
        "  9P read  4 MiB                       : {:7.1} ms  ({:6.1} MiB/s)",
        read4m_ms,
        4.0 / (read4m_ms / 1000.0)
    );
    println!(
        "  9P write 4 MiB                       : {:7.1} ms  ({:6.1} MiB/s)",
        write4m_ms,
        4.0 / (write4m_ms / 1000.0)
    );
    println!(
        "  kwtty/vsock 2 MiB bidirectional cat  : {:7.1} ms  ({:6.1} MiB/s each way)",
        pipe_ms,
        2.0 / (pipe_ms / 1000.0)
    );
    println!("======================================================================\n");

    sb.stop().unwrap();
}

#[test]
#[ignore = "I/O hotspot profiler; run with --release -- --ignored wasm_os_io_hotspot_profile --nocapture"]
fn wasm_os_io_hotspot_profile() {
    let Some(bundle) = local_unkernel_bundle() else {
        eprintln!("SKIP: local unkernel.wasm not found");
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cache_dir = shared_bench_cache_dir();

    let vfs_host_tmp = tempfile::tempdir().unwrap();
    populate_tree_on_host(&vfs_host_tmp.path().join("tree"), 25, 20);
    std::fs::create_dir_all(vfs_host_tmp.path().join("out")).unwrap();
    std::fs::write(
        vfs_host_tmp.path().join("big_4m.bin"),
        vec![b'A'; 4 * 1024 * 1024],
    )
    .unwrap();

    let vfs = build_production_vfs(vfs_host_tmp.path());
    let sb = make_sandbox(bundle, vfs, 1, 192, true, cache_dir, &rt);
    sb.boot().expect("boot VM");
    sb.set_p9_profiling(true);

    let mnt = sb
        .exec(req(OsCommand::Shell("mount | grep 9p".to_string())), None)
        .unwrap();
    println!("\n======================================================================");
    println!("  NANOCELL-OS 9P + VFS I/O HOTSPOT PROFILER");
    println!("======================================================================");
    println!("Guest 9P mounts:\n{}", String::from_utf8_lossy(&mnt.stdout_bytes).trim());
    println!(
        "Negotiated 9P msize = {} bytes",
        sb.p9_profile_snapshot().negotiated_msize
    );

    let profile_case = |label: &str, cmd: &str| {
        sb.reset_p9_profile();
        let t0 = Instant::now();
        let out = sb.exec(req(OsCommand::Shell(cmd.to_string())), None).unwrap();
        let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(
            out.exit_code,
            0,
            "{label} failed: {}",
            String::from_utf8_lossy(&out.stderr_bytes)
        );
        let p = sb.p9_profile_snapshot();
        let host_handle_ns = p.walk_ns
            + p.getattr_ns
            + p.lopen_ns
            + p.lcreate_ns
            + p.read_ns
            + p.write_ns
            + p.readdir_ns
            + p.clunk_ns
            + p.other_ns;
        let host_ms = host_handle_ns as f64 / 1e6;
        let vwr_ms = p.vsock_write_ns as f64 / 1e6;
        let guest_rtt_ms = (wall_ms - host_ms - vwr_ms).max(0.0);
        let avg_rpc_us = if p.total_rpcs > 0 {
            (wall_ms * 1000.0) / (p.total_rpcs as f64)
        } else {
            0.0
        };
        println!("\n--- {label} ---");
        println!(
            "  wall = {:6.2} ms | host_9p+vfs = {:5.2} ms ({:4.1}%) | vsock_tx = {:5.2} ms ({:4.1}%) | guest+rtt = {:6.2} ms ({:4.1}%)",
            wall_ms,
            host_ms,
            (host_ms / wall_ms.max(0.001)) * 100.0,
            vwr_ms,
            (vwr_ms / wall_ms.max(0.001)) * 100.0,
            guest_rtt_ms,
            (guest_rtt_ms / wall_ms.max(0.001)) * 100.0,
        );
        println!(
            "  total_rpcs = {:5} ({:5.1} us/rpc) | read={} ({} B, avg {} B) | write={} ({} B, avg {} B)",
            p.total_rpcs,
            avg_rpc_us,
            p.read_count,
            p.read_bytes,
            p.read_bytes.checked_div(p.read_count).unwrap_or(0),
            p.write_count,
            p.write_bytes,
            p.write_bytes.checked_div(p.write_count).unwrap_or(0),
        );
        println!(
            "  breakdown (count / host_ms): walk={}/{:.2} getattr={}/{:.2} lopen={}/{:.2} lcreate={}/{:.2} read={}/{:.2} write={}/{:.2} readdir={}/{:.2} clunk={}/{:.2} other={}/{:.2}",
            p.walk_count,
            p.walk_ns as f64 / 1e6,
            p.getattr_count,
            p.getattr_ns as f64 / 1e6,
            p.lopen_count,
            p.lopen_ns as f64 / 1e6,
            p.lcreate_count,
            p.lcreate_ns as f64 / 1e6,
            p.read_count,
            p.read_ns as f64 / 1e6,
            p.write_count,
            p.write_ns as f64 / 1e6,
            p.readdir_count,
            p.readdir_ns as f64 / 1e6,
            p.clunk_count,
            p.clunk_ns as f64 / 1e6,
            p.other_count,
            p.other_ns as f64 / 1e6,
        );
    };

    profile_case("find 500 files (1st)", "find /work/tree -type f | wc -l");
    profile_case("find 500 files (2nd)", "find /work/tree -type f | wc -l");
    profile_case("grep -rl 500 files (1st)", "grep -rl needle_42_target /work/tree");
    profile_case("grep -rl 500 files (2nd)", "grep -rl needle_42_target /work/tree");
    profile_case("9P read 4 MiB via wc -c", "wc -c < /work/big_4m.bin");
    profile_case("9P read 4 MiB via dd bs=64k", "dd if=/work/big_4m.bin of=/dev/null bs=65536 2>/dev/null");
    profile_case("9P read 4 MiB via dd bs=256k", "dd if=/work/big_4m.bin of=/dev/null bs=262144 2>/dev/null");
    profile_case("9P write 4 MiB (zero) dd bs=64k", "dd if=/dev/zero of=/work/out_4m.bin bs=65536 count=64 2>/dev/null");
    profile_case("9P write 4 MiB (zero) dd bs=256k", "dd if=/dev/zero of=/work/out_4m_2.bin bs=262144 count=16 2>/dev/null");
    profile_case("9P write 4 MiB (non-zero) dd bs=256k", "dd if=/work/big_4m.bin of=/work/out_4m_nz.bin bs=262144 2>/dev/null");
    profile_case(
        "create+write 200 files",
        r#"i=0; while [ $i -lt 200 ]; do echo "hello $i" > /work/out/f_$i.txt; i=$((i+1)); done"#,
    );

    // Optional macOS `sample` CPU call-tree capture over a 3.5s hot I/O loop when
    // `NANOCELL_SAMPLE_OUT` is set.
    if let Ok(sample_out) = std::env::var("NANOCELL_SAMPLE_OUT") {
        let pid = std::process::id().to_string();
        let mut child = Command::new("/usr/bin/sample")
            .args([&pid, "3", "1", "-f", &sample_out])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn /usr/bin/sample");
        let end = Instant::now() + Duration::from_millis(3600);
        let mut iter = 0u32;
        while Instant::now() < end {
            match iter % 4 {
                0 => {
                    let _ = sb.exec(req(OsCommand::Shell("grep -rl needle_42_target /work/tree >/dev/null".to_string())), None);
                }
                1 => {
                    let _ = sb.exec(req(OsCommand::Shell("dd if=/work/big_4m.bin of=/dev/null bs=65536 2>/dev/null".to_string())), None);
                }
                2 => {
                    let _ = sb.exec(req(OsCommand::Shell("dd if=/dev/zero of=/work/out_4m.bin bs=65536 count=64 2>/dev/null".to_string())), None);
                }
                _ => {
                    let _ = sb.exec(req(OsCommand::Shell(r#"i=0; while [ $i -lt 50 ]; do echo "x $i" > /work/out/p_$i.txt; i=$((i+1)); done"#.to_string())), None);
                }
            }
            iter += 1;
        }
        let _ = child.wait();
        println!("\nmacOS sample report written to {sample_out} (iterations={iter})");
    }

    sb.stop().unwrap();
}

#[test]
#[ignore = "micro-benchmarks; run with --release -- --ignored wasm_os_micro_benchmarks --nocapture"]
fn wasm_os_micro_benchmarks() {
    let Some(bundle) = local_unkernel_bundle() else {
        eprintln!("SKIP: local unkernel.wasm not found");
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cache_dir = shared_bench_cache_dir();

    // Prepare host workspace fixtures: 500 small files + 4 MiB & 16 MiB sequential fixtures.
    let vfs_host_tmp = tempfile::tempdir().unwrap();
    let host_root = vfs_host_tmp.path();
    populate_tree_on_host(&host_root.join("tree"), 25, 20);
    std::fs::create_dir_all(host_root.join("out")).unwrap();
    std::fs::write(host_root.join("big_4m.bin"), vec![b'A'; 4 * 1024 * 1024]).unwrap();
    std::fs::write(host_root.join("big_16m.bin"), vec![b'B'; 16 * 1024 * 1024]).unwrap();

    // Boot one long-lived VM with the full 3-layer stacked VFS for guest micro-benchmarks.
    let vm_vfs = build_production_vfs(host_root);
    let sb = Arc::new(make_sandbox(
        bundle,
        vm_vfs,
        1,
        192,
        true,
        cache_dir,
        &rt,
    ));
    sb.boot().expect("boot micro-benchmark VM");
    sb.set_p9_profiling(true);

    // Warm shell/kwtty path once outside timed loops.
    let warm = sb
        .exec(req(OsCommand::Shell("echo ok".to_string())), None)
        .expect("warmup echo");
    assert_eq!(warm.exit_code, 0);

    let drop_guest_caches = |sandbox: &WasmOsSandbox| {
        let out = sandbox
            .exec(
                req(OsCommand::Shell(
                    "echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true".to_string(),
                )),
                None,
            )
            .expect("drop_caches");
        assert_eq!(out.exit_code, 0);
    };

    println!("\n===================================================================================================");
    println!("  NANOCELL-OS MICRO-BENCHMARK SUITE (VFS / RwLock Scaling / 9P Throughput / vsock-kwtty)");
    println!("===================================================================================================");

    // =========================================================================
    // MICRO-BENCH 1: Single-threaded small-file stat/open/read/close
    // =========================================================================
    println!("\n[MB1] Single-Threaded Small-File stat/open/read/close");
    println!(
        "  {:<40} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "Benchmark", "ops/sec", "P50 (us)", "P95 (us)", "P99 (us)", "bytes/op", "RPCs/op"
    );
    println!("  {}", "-".repeat(106));

    // 1a. Host 3-layer VFS direct lstat + open_inode_with_stat + read_inode_at_into + close_inode
    let host_vfs = build_production_vfs(host_root);
    let mut small_paths = Vec::with_capacity(500);
    for d in 0..25 {
        for f in 0..20 {
            small_paths.push(format!("/work/tree/dir_{d:02}/file_{f:02}.txt"));
        }
    }
    {
        let mut g = host_vfs.lock().unwrap();
        g.enter_dir_cache_scope();
        let mut buf = [0u8; 4096];
        let mut samples_us = Vec::with_capacity(small_paths.len());
        let mut total_bytes: u64 = 0;
        let t_all = Instant::now();
        for p in &small_paths {
            let t0 = Instant::now();
            let _st = g.lstat(p).expect("host lstat");
            let (ino, _st2) = g
                .open_inode_with_stat(p, false, true, false)
                .expect("host open_inode_with_stat");
            let n = g
                .read_inode_at_into(ino, 0, &mut buf)
                .expect("host read_inode_at_into");
            g.close_inode(ino);
            samples_us.push(t0.elapsed().as_secs_f64() * 1e6);
            assert!(n > 0);
            total_bytes += n as u64;
        }
        let wall_s = t_all.elapsed().as_secs_f64().max(1e-9);
        g.exit_dir_cache_scope();

        samples_us.sort_by(|a, b| a.total_cmp(b));
        let ops_sec = small_paths.len() as f64 / wall_s;
        let bytes_per_op = total_bytes as f64 / small_paths.len() as f64;
        println!(
            "  {:<40} {:>10.1} {:>10.2} {:>10.2} {:>10.2} {:>10.1} {:>10.2}",
            "Host 3-layer VFS (500 files)",
            ops_sec,
            percentile_us(&samples_us, 50.0),
            percentile_us(&samples_us, 95.0),
            percentile_us(&samples_us, 99.0),
            bytes_per_op,
            0.0,
        );
    }

    // 1b. Guest Linux over 9P2000.L: single-exec zero-fork builtin loop over 200 small files (cold & warm)
    let guest_200_cmd = r#"n=0; for f in /work/tree/dir_0[0-9]/file_*.txt; do [ -f "$f" ] && read -r _ < "$f" && n=$((n+1)); done; echo "$n""#;
    for (label, cold) in [
        ("Guest 9P 200-file bulk (cold, mean)", true),
        ("Guest 9P 200-file bulk (warm, mean)", false),
    ] {
        if cold {
            drop_guest_caches(&sb);
        }
        sb.reset_p9_profile();
        let t0 = Instant::now();
        let out = sb
            .exec(req(OsCommand::Shell(guest_200_cmd.to_string())), None)
            .expect("guest 200-file loop");
        let wall_s = t0.elapsed().as_secs_f64().max(1e-9);
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout_bytes).trim(), "200");
        let p = sb.p9_profile_snapshot();
        let ops_sec = 200.0 / wall_s;
        let mean_us = (wall_s * 1e6) / 200.0;
        let bytes_per_op = p.read_bytes as f64 / 200.0;
        let rpcs_per_op = p.total_rpcs as f64 / 200.0;
        println!(
            "  {:<40} {:>10.1} {:>10.1} {:>10} {:>10} {:>10.1} {:>10.2}",
            label, ops_sec, mean_us, "n/a", "n/a", bytes_per_op, rpcs_per_op,
        );
    }

    // 1c. Guest Linux over 9P2000.L: 20 x 10-file cold batches (amortized per-file P50/P95/P99 incl. kwtty)
    {
        drop_guest_caches(&sb);
        sb.reset_p9_profile();
        let mut batch_per_op_us = Vec::with_capacity(20);
        let t_all = Instant::now();
        for d in 10..20 {
            for half in ["0", "1"] {
                let cmd = format!(
                    r#"n=0; for f in /work/tree/dir_{d:02}/file_{half}*.txt; do [ -f "$f" ] && read -r _ < "$f" && n=$((n+1)); done; echo "$n""#
                );
                let t0 = Instant::now();
                let out = sb.exec(req(OsCommand::Shell(cmd)), None).expect("guest batch");
                let dt_us = t0.elapsed().as_secs_f64() * 1e6;
                assert_eq!(out.exit_code, 0);
                assert_eq!(String::from_utf8_lossy(&out.stdout_bytes).trim(), "10");
                batch_per_op_us.push(dt_us / 10.0);
            }
        }
        let wall_s = t_all.elapsed().as_secs_f64().max(1e-9);
        let p = sb.p9_profile_snapshot();
        batch_per_op_us.sort_by(|a, b| a.total_cmp(b));
        println!(
            "  {:<40} {:>10.1} {:>10.1} {:>10.1} {:>10.1} {:>10.1} {:>10.2}",
            "Guest 9P 20x10-file batches (cold, /op)",
            200.0 / wall_s,
            percentile_us(&batch_per_op_us, 50.0),
            percentile_us(&batch_per_op_us, 95.0),
            percentile_us(&batch_per_op_us, 99.0),
            p.read_bytes as f64 / 200.0,
            p.total_rpcs as f64 / 200.0,
        );
    }

    // =========================================================================
    // MICRO-BENCH 2: Multi-threaded concurrent read_at scaling (1, 2, 4, 8 threads)
    // =========================================================================
    println!("\n[MB2] Multi-Threaded Concurrent read_inode_at_into Scaling (4 KiB blocks over 4 MiB file)");
    println!(
        "  {:<44} {:>7} {:>12} {:>10} {:>10} {:>10} {:>10}",
        "VFS Backend", "Threads", "ops/sec", "MiB/s", "P50 (us)", "P95 (us)", "P99 (us)"
    );
    println!("  {}", "-".repeat(109));

    const BLOCK_SIZE: usize = 4096;
    const FILE_SIZE: usize = 4 * 1024 * 1024;
    const NUM_BLOCKS: usize = FILE_SIZE / BLOCK_SIZE;
    const OPS_PER_THREAD: usize = 2048;

    let ro_vfs: SharedVfs = new_shared_vfs(Box::new(
        HostRoVfs::new(host_root).expect("HostRoVfs::new"),
    ));
    let overlay_vfs: SharedVfs = build_production_vfs(host_root);

    let run_mt_read_bench =
        |label: &str, vfs: &SharedVfs, file_path: &str, thread_counts: &[usize], shared_read: bool| {
            for &n_threads in thread_counts {
                // Pre-open one inode handle per worker outside the timed region.
                let inos: Vec<i64> = {
                    let mut g = vfs.lock().unwrap();
                    (0..n_threads)
                        .map(|_| {
                            g.open_inode_with_stat(file_path, false, true, false)
                                .expect("open_inode_with_stat")
                                .0
                        })
                        .collect()
                };

                let start_barrier = Barrier::new(n_threads + 1);
                let end_barrier = Barrier::new(n_threads + 1);
                let mut all_samples_us = Vec::with_capacity(n_threads * OPS_PER_THREAD);

                let wall_s = std::thread::scope(|s| {
                    let mut handles = Vec::with_capacity(n_threads);
                    for (tid, &ino) in inos.iter().enumerate() {
                        let sb_ref = &start_barrier;
                        let eb_ref = &end_barrier;
                        handles.push(s.spawn(move || {
                            let mut buf = [0u8; BLOCK_SIZE];
                            let mut local = Vec::with_capacity(OPS_PER_THREAD);
                            sb_ref.wait();
                            for i in 0..OPS_PER_THREAD {
                                let offset = (((tid * 131 + i) % NUM_BLOCKS) * BLOCK_SIZE) as u64;
                                let t0 = Instant::now();
                                let n = if shared_read {
                                    let g = vfs.read().unwrap();
                                    g.read_inode_at_into_shared(ino, offset, &mut buf)
                                        .expect("read_inode_at_into_shared")
                                        .expect("backend supports shared read")
                                } else {
                                    let mut g = vfs.lock().unwrap();
                                    g.read_inode_at_into(ino, offset, &mut buf)
                                        .expect("read_inode_at_into")
                                };
                                local.push(t0.elapsed().as_secs_f64() * 1e6);
                                assert_eq!(n, BLOCK_SIZE);
                            }
                            eb_ref.wait();
                            local
                        }));
                    }

                    start_barrier.wait();
                    let t_all = Instant::now();
                    end_barrier.wait();
                    let elapsed = t_all.elapsed().as_secs_f64().max(1e-9);

                    for h in handles {
                        all_samples_us.extend(h.join().expect("worker join"));
                    }
                    elapsed
                });

                {
                    let mut g = vfs.lock().unwrap();
                    for ino in inos {
                        g.close_inode(ino);
                    }
                }

                all_samples_us.sort_by(|a, b| a.total_cmp(b));
                let total_ops = (n_threads * OPS_PER_THREAD) as f64;
                let total_mib = (total_ops * BLOCK_SIZE as f64) / (1024.0 * 1024.0);
                println!(
                    "  {:<44} {:>7} {:>12.1} {:>10.1} {:>10.2} {:>10.2} {:>10.2}",
                    label,
                    n_threads,
                    total_ops / wall_s,
                    total_mib / wall_s,
                    percentile_us(&all_samples_us, 50.0),
                    percentile_us(&all_samples_us, 95.0),
                    percentile_us(&all_samples_us, 99.0),
                );
            }
        };

    run_mt_read_bench(
        "HostRoVfs (RwLock .read() shared)",
        &ro_vfs,
        "/big_4m.bin",
        &[1, 2, 4, 8],
        true,
    );
    run_mt_read_bench(
        "HostRoVfs (exclusive .lock() baseline)",
        &ro_vfs,
        "/big_4m.bin",
        &[8],
        false,
    );
    run_mt_read_bench(
        "OverlayVfs 3-layer (RwLock .read() shared)",
        &overlay_vfs,
        "/work/big_4m.bin",
        &[1, 2, 4, 8],
        true,
    );
    run_mt_read_bench(
        "OverlayVfs 3-layer (exclusive .lock() base)",
        &overlay_vfs,
        "/work/big_4m.bin",
        &[8],
        false,
    );

    // Path-based concurrent `lstat_shared + read_at_into_shared` scaling on 3-layer OverlayVfs.
    let run_mt_path_read_bench = |label: &str, thread_counts: &[usize], shared_read: bool| {
        for &n_threads in thread_counts {
            let start_barrier = Barrier::new(n_threads + 1);
            let end_barrier = Barrier::new(n_threads + 1);
            let mut all_samples_us = Vec::with_capacity(n_threads * OPS_PER_THREAD);

            let wall_s = std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(n_threads);
                for tid in 0..n_threads {
                    let sb_ref = &start_barrier;
                    let eb_ref = &end_barrier;
                    let vfs_ref = &overlay_vfs;
                    handles.push(s.spawn(move || {
                        let mut buf = [0u8; BLOCK_SIZE];
                        let mut local = Vec::with_capacity(OPS_PER_THREAD);
                        sb_ref.wait();
                        for i in 0..OPS_PER_THREAD {
                            let offset = (((tid * 131 + i) % NUM_BLOCKS) * BLOCK_SIZE) as u64;
                            let t0 = Instant::now();
                            let n = if shared_read {
                                let g = vfs_ref.read().unwrap();
                                let _st = g
                                    .lstat_shared("/work/big_4m.bin")
                                    .expect("lstat_shared")
                                    .expect("backend supports shared lstat");
                                g.read_at_into_shared("/work/big_4m.bin", offset, &mut buf)
                                    .expect("read_at_into_shared")
                                    .expect("backend supports shared read_at_into")
                            } else {
                                let mut g = vfs_ref.lock().unwrap();
                                let _st = g.lstat("/work/big_4m.bin").expect("lstat");
                                g.read_at_into("/work/big_4m.bin", offset, &mut buf)
                                    .expect("read_at_into")
                            };
                            local.push(t0.elapsed().as_secs_f64() * 1e6);
                            assert_eq!(n, BLOCK_SIZE);
                        }
                        eb_ref.wait();
                        local
                    }));
                }

                start_barrier.wait();
                let t_all = Instant::now();
                end_barrier.wait();
                let elapsed = t_all.elapsed().as_secs_f64().max(1e-9);

                for h in handles {
                    all_samples_us.extend(h.join().expect("worker join"));
                }
                elapsed
            });

            all_samples_us.sort_by(|a, b| a.total_cmp(b));
            let total_ops = (n_threads * OPS_PER_THREAD) as f64;
            let total_mib = (total_ops * BLOCK_SIZE as f64) / (1024.0 * 1024.0);
            println!(
                "  {:<44} {:>7} {:>12.1} {:>10.1} {:>10.2} {:>10.2} {:>10.2}",
                label,
                n_threads,
                total_ops / wall_s,
                total_mib / wall_s,
                percentile_us(&all_samples_us, 50.0),
                percentile_us(&all_samples_us, 95.0),
                percentile_us(&all_samples_us, 99.0),
            );
        }
    };

    run_mt_path_read_bench("OverlayVfs 3L path (lstat+read_at shared)", &[1, 4, 8], true);
    run_mt_path_read_bench("OverlayVfs 3L path (exclusive .lock() base)", &[8], false);

    // =========================================================================
    // MICRO-BENCH 3: 9P large-file sequential read throughput (4 MiB & 16 MiB)
    // =========================================================================
    println!("\n[MB3] 9P2000.L Large-File Sequential Read Throughput (Cold vs Cached)");
    println!(
        "  {:<28} {:>9} {:>9} {:>9} {:>10} {:>10} {:>12} {:>10} {:>10}",
        "Case",
        "wall_ms",
        "MiB/s",
        "msize",
        "total_rpcs",
        "read_rpcs",
        "avg B/read",
        "host_9p_ms",
        "vsock_tx_ms"
    );
    println!("  {}", "-".repeat(115));

    let p9_seq_cases: &[(&str, &str, f64, usize, bool)] = &[
        ("4 MiB cold   (dd bs=256k)", "/work/big_4m.bin", 4.0, 262_144, true),
        ("4 MiB cached (dd bs=256k)", "/work/big_4m.bin", 4.0, 262_144, false),
        ("4 MiB cold   (dd bs=512k)", "/work/big_4m.bin", 4.0, 524_288, true),
        ("4 MiB cached (dd bs=512k)", "/work/big_4m.bin", 4.0, 524_288, false),
        ("16 MiB cold   (dd bs=256k)", "/work/big_16m.bin", 16.0, 262_144, true),
        ("16 MiB cached (dd bs=256k)", "/work/big_16m.bin", 16.0, 262_144, false),
        ("16 MiB cold   (dd bs=512k)", "/work/big_16m.bin", 16.0, 524_288, true),
        ("16 MiB cached (dd bs=512k)", "/work/big_16m.bin", 16.0, 524_288, false),
    ];

    for &(label, path, size_mib, bs, cold) in p9_seq_cases {
        if cold {
            drop_guest_caches(&sb);
        }
        sb.reset_p9_profile();
        let cmd = format!("dd if={path} of=/dev/null bs={bs} 2>/dev/null");
        let t0 = Instant::now();
        let out = sb
            .exec(req(OsCommand::Shell(cmd)), None)
            .expect("9P sequential dd");
        let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(
            out.exit_code,
            0,
            "{label} failed: {}",
            String::from_utf8_lossy(&out.stderr_bytes)
        );
        let p = sb.p9_profile_snapshot();
        let mib_s = size_mib / (wall_ms / 1000.0).max(1e-9);
        let avg_read = p.read_bytes.checked_div(p.read_count).unwrap_or(0);
        println!(
            "  {:<28} {:>9.2} {:>9.1} {:>9} {:>10} {:>10} {:>12} {:>10.2} {:>10.2}",
            label,
            wall_ms,
            mib_s,
            p.negotiated_msize,
            p.total_rpcs,
            p.read_count,
            avg_read,
            p9_host_ms(&p),
            p.vsock_write_ns as f64 / 1e6,
        );
    }

    // =========================================================================
    // MICRO-BENCH 4: Multi-connection vsock / kwtty frame throughput & latency
    // =========================================================================
    // Note: `WasmOsSandbox::exec` acquires `self.exec_lock` (`ExecQueueLock`), so concurrent
    // host callers serialize at the sandbox boundary. We measure:
    //   (a) 1, 2, 4 host threads sharing `Arc<WasmOsSandbox>` (512 KiB `cat` each) -> lock-queued latency & throughput,
    //   (b) 1, 2, 4 parallel subshells inside a single guest exec (true concurrent writers over kwtty stdout & 9P),
    //   (c) 64 sequential small RPC frames (`echo ok`) -> per-call P50/P95/P99 latency & ops/sec.
    println!("\n[MB4] vsock / kwtty Frame Throughput & Latency");
    println!("  Note: WasmOsSandbox::exec serializes concurrent callers via internal ExecQueueLock.");
    println!(
        "  {:<42} {:>9} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "Workload", "wall_ms", "MiB/s", "ops/sec", "P50 (us)", "P95 (us)", "P99 (us)"
    );
    println!("  {}", "-".repeat(107));

    // 4a. 1, 2, 4 host threads sharing Arc<WasmOsSandbox>, each streaming 512 KiB via `cat`
    const STREAM_BYTES: usize = 512 * 1024;
    let payload_512k = vec![b'X'; STREAM_BYTES];
    for &n_threads in &[1usize, 2, 4] {
        let start_barrier = Barrier::new(n_threads + 1);
        let end_barrier = Barrier::new(n_threads + 1);
        let mut call_lat_us = Vec::with_capacity(n_threads);

        let wall_s = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(n_threads);
            for _ in 0..n_threads {
                let sb_c = Arc::clone(&sb);
                let data = payload_512k.clone();
                let sb_ref = &start_barrier;
                let eb_ref = &end_barrier;
                handles.push(s.spawn(move || {
                    let mut r = req(OsCommand::Shell("cat".to_string()));
                    r.stdin = data;
                    sb_ref.wait();
                    let t0 = Instant::now();
                    let out = sb_c.exec(r, None).expect("concurrent cat");
                    let dt_us = t0.elapsed().as_secs_f64() * 1e6;
                    eb_ref.wait();
                    assert_eq!(out.exit_code, 0);
                    assert_eq!(out.stdout_bytes.len(), STREAM_BYTES);
                    dt_us
                }));
            }
            start_barrier.wait();
            let t_all = Instant::now();
            end_barrier.wait();
            let elapsed = t_all.elapsed().as_secs_f64().max(1e-9);
            for h in handles {
                call_lat_us.push(h.join().expect("cat thread join"));
            }
            elapsed
        });

        call_lat_us.sort_by(|a, b| a.total_cmp(b));
        let total_mib_each_way = (n_threads * STREAM_BYTES) as f64 / (1024.0 * 1024.0);
        println!(
            "  {:<42} {:>9.2} {:>10.1} {:>10.1} {:>10.0} {:>10.0} {:>10.0}",
            format!("Host {n_threads}T exec(cat 512K, exec_lock queued)"),
            wall_s * 1000.0,
            total_mib_each_way / wall_s,
            n_threads as f64 / wall_s,
            percentile_us(&call_lat_us, 50.0),
            percentile_us(&call_lat_us, 95.0),
            percentile_us(&call_lat_us, 99.0),
        );
    }

    // 4b. True concurrent in-guest subshells streaming over kwtty stdout & over 9P
    for &n_sub in &[1usize, 2, 4] {
        let script = format!(
            "i=0; while [ $i -lt {n_sub} ]; do dd if=/dev/zero bs=65536 count=8 2>/dev/null & i=$((i+1)); done; wait"
        );
        let t0 = Instant::now();
        let out = sb
            .exec(req(OsCommand::Shell(script)), None)
            .expect("parallel stdout subshells");
        let wall_s = t0.elapsed().as_secs_f64().max(1e-9);
        assert_eq!(out.exit_code, 0);
        assert!(!out.stdout_truncated);
        assert_eq!(out.stdout_bytes.len(), n_sub * STREAM_BYTES);
        let total_mib = (n_sub * STREAM_BYTES) as f64 / (1024.0 * 1024.0);
        println!(
            "  {:<42} {:>9.2} {:>10.1} {:>10.1} {:>10} {:>10} {:>10}",
            format!("Guest {n_sub}x parallel subshells -> stdout"),
            wall_s * 1000.0,
            total_mib / wall_s,
            n_sub as f64 / wall_s,
            "n/a",
            "n/a",
            "n/a",
        );
    }

    {
        drop_guest_caches(&sb);
        sb.reset_p9_profile();
        let script = "i=0; while [ $i -lt 4 ]; do dd if=/work/big_4m.bin of=/work/out/par_$i.bin bs=65536 count=8 2>/dev/null & i=$((i+1)); done; wait";
        let t0 = Instant::now();
        let out = sb
            .exec(req(OsCommand::Shell(script.to_string())), None)
            .expect("parallel 9P subshells");
        let wall_s = t0.elapsed().as_secs_f64().max(1e-9);
        assert_eq!(out.exit_code, 0);
        let p = sb.p9_profile_snapshot();
        let total_io_mib = (p.read_bytes + p.write_bytes) as f64 / (1024.0 * 1024.0);
        println!(
            "  {:<42} {:>9.2} {:>10.1} {:>10.1} {:>10} {:>10} {:>10}",
            format!("Guest 4x parallel 9P rw ({} RPCs)", p.total_rpcs),
            wall_s * 1000.0,
            total_io_mib / wall_s,
            4.0 / wall_s,
            "n/a",
            "n/a",
            "n/a",
        );
    }

    // 4c. Sequential burst of 64 small RPC frames (`echo ok`)
    {
        const BURST_N: usize = 64;
        let mut rpc_lat_us = Vec::with_capacity(BURST_N);
        let t_all = Instant::now();
        for _ in 0..BURST_N {
            let t0 = Instant::now();
            let out = sb
                .exec(req(OsCommand::Shell("echo ok".to_string())), None)
                .expect("burst echo ok");
            let dt_us = t0.elapsed().as_secs_f64() * 1e6;
            assert_eq!(out.exit_code, 0);
            assert_eq!(String::from_utf8_lossy(&out.stdout_bytes).trim(), "ok");
            rpc_lat_us.push(dt_us);
        }
        let wall_s = t_all.elapsed().as_secs_f64().max(1e-9);
        rpc_lat_us.sort_by(|a, b| a.total_cmp(b));
        println!(
            "  {:<42} {:>9.2} {:>10} {:>10.1} {:>10.0} {:>10.0} {:>10.0}",
            "Sequential burst 64x exec('echo ok')",
            wall_s * 1000.0,
            "n/a",
            BURST_N as f64 / wall_s,
            percentile_us(&rpc_lat_us, 50.0),
            percentile_us(&rpc_lat_us, 95.0),
            percentile_us(&rpc_lat_us, 99.0),
        );
    }

    println!("===================================================================================================\n");
    sb.stop().unwrap();
}
