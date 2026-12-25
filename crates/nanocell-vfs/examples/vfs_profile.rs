//! VFS micro-profiler, exact heap-allocation auditor, empirical Big-O scaling analyzer,
//! and native CPU burn harness for macOS `sample` / `xctrace` / `samply`.
//!
//! Usage:
//!   cargo run --release -p nanocell-vfs --example vfs_profile
//!   cargo run --release -p nanocell-vfs --example vfs_profile -- --burn=mount_ro_stat --ms=2500
//!   cargo run --release -p nanocell-vfs --example vfs_profile -- --burn=sqlite_write_1m --ms=2500
//!   cargo run --release -p nanocell-vfs --example vfs_profile -- --burn=mount_ro_wasi_open_read --ms=2500
//!
//! Tip (macOS native symbol profile without modifying Cargo.toml):
//!   CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
//!     cargo build --release -p nanocell-vfs --example vfs_profile

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nanocell_vfs::{
    FsAccessLevel, FsPolicyRule, HostRoVfs, MemoryVfs, MkdirOptions, MountVfs, OverlayVfs,
    OverlayVfsOptions, PolicyVfs, PolicyVfsOptions, RmOptions, SharedVfsHandle, SqliteVfs,
    SqliteVfsOptions, Vfs, WriteFileOptions,
};
use tempfile::TempDir;

// ==================== Zero-overhead Counting GlobalAlloc ====================

struct CountingAlloc;

static TRACK_ALLOC: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACK_ALLOC.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if TRACK_ALLOC.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[derive(Clone, Copy)]
struct Meas {
    ns_per_op: f64,
    allocs_per_op: f64,
    bytes_per_op: f64,
}

fn measure<F: FnMut()>(warmup: usize, iters: usize, mut f: F) -> Meas {
    for _ in 0..warmup {
        f();
    }
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    TRACK_ALLOC.store(true, Ordering::SeqCst);
    let t0 = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = t0.elapsed();
    TRACK_ALLOC.store(false, Ordering::SeqCst);
    let allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    Meas {
        ns_per_op: elapsed.as_nanos() as f64 / iters as f64,
        allocs_per_op: allocs as f64 / iters as f64,
        bytes_per_op: bytes as f64 / iters as f64,
    }
}

/// Ordinary least squares slope on `(ln(x), ln(y))` -> empirical exponent `alpha` in `T(N) ~ N^alpha`.
fn empirical_exponent(points: &[(f64, f64)]) -> f64 {
    let valid: Vec<(f64, f64)> = points
        .iter()
        .copied()
        .filter(|&(x, y)| x > 0.0 && y > 0.0)
        .map(|(x, y)| (x.ln(), y.ln()))
        .collect();
    if valid.len() < 2 {
        return 0.0;
    }
    let n = valid.len() as f64;
    let mx = valid.iter().map(|p| p.0).sum::<f64>() / n;
    let my = valid.iter().map(|p| p.1).sum::<f64>() / n;
    let num: f64 = valid.iter().map(|(x, y)| (x - mx) * (y - my)).sum();
    let den: f64 = valid.iter().map(|(x, _)| (x - mx) * (x - mx)).sum();
    if den.abs() < 1e-12 { 0.0 } else { num / den }
}

fn classify_alpha(alpha: f64) -> &'static str {
    if alpha < 0.25 {
        "~O(1)"
    } else if alpha < 0.75 {
        "~O(log N / sublinear)"
    } else if alpha < 1.25 {
        "~O(N)"
    } else if alpha < 1.65 {
        "~O(N log N)"
    } else {
        "WARNING: >= O(N^2)!"
    }
}

fn make_mounted_ro(host_dir: PathBuf) -> MountVfs {
    let root = SqliteVfs::in_memory().unwrap();
    let mut m = MountVfs::new(Box::new(root));
    m.mount("/work", Box::new(HostRoVfs::new(&host_dir).unwrap()))
        .unwrap();
    m.mount_tmpfs("/tmp", Box::new(MemoryVfs::new())).unwrap();
    m
}

fn make_mounted_cow(host_dir: PathBuf) -> MountVfs {
    let root = SqliteVfs::in_memory().unwrap();
    let mut m = MountVfs::new(Box::new(root));
    let ov = OverlayVfs::new(OverlayVfsOptions::new(host_dir)).unwrap();
    m.mount("/work", Box::new(SharedVfsHandle(Arc::new(Mutex::new(ov)))))
        .unwrap();
    m.mount_tmpfs("/tmp", Box::new(MemoryVfs::new())).unwrap();
    m
}

fn make_policy_stack(inner: MountVfs, with_rules: bool) -> PolicyVfs<MountVfs> {
    let opts = if with_rules {
        PolicyVfsOptions {
            rules: vec![
                FsPolicyRule {
                    prefix: "/work".to_string(),
                    access: FsAccessLevel::Rw,
                },
                FsPolicyRule {
                    prefix: "/work/secret".to_string(),
                    access: FsAccessLevel::Deny,
                },
                FsPolicyRule {
                    prefix: "/tmp".to_string(),
                    access: FsAccessLevel::Rw,
                },
            ],
            default_access: FsAccessLevel::Ro,
            on_audit: None,
        }
    } else {
        PolicyVfsOptions {
            rules: Vec::new(),
            default_access: FsAccessLevel::Rw,
            on_audit: None,
        }
    };
    PolicyVfs::new(inner, opts).unwrap()
}

fn print_row(label: &str, m: Meas) {
    println!(
        "  {:<36} {:>9.1} ns/op   {:>6.1} allocs/op   {:>8.0} B/op",
        label, m.ns_per_op, m.allocs_per_op, m.bytes_per_op
    );
}

fn run_burn(scenario: &str, duration_ms: u64) {
    let tmp = TempDir::new().unwrap();
    let host_dir = tmp.path().join("host");
    let sub = host_dir.join("small500/dir-0");
    fs::create_dir_all(&sub).unwrap();
    let payload = vec![b'x'; 1024];
    for i in 0..50 {
        fs::write(sub.join(format!("file-{i}.ts")), &payload).unwrap();
    }
    let big1m = vec![b'y'; 1024 * 1024];

    let paths: Vec<String> = (0..50)
        .map(|i| format!("/work/small500/dir-0/file-{i}.ts"))
        .collect();
    let root_paths: Vec<String> = (0..50)
        .map(|i| format!("/small500/dir-0/file-{i}.ts"))
        .collect();

    let deadline = Instant::now() + Duration::from_millis(duration_ms);
    let mut ops: u64 = 0;

    match scenario {
        "mount_ro_stat" => {
            let mut vfs = make_policy_stack(make_mounted_ro(host_dir), false);
            while Instant::now() < deadline {
                for p in &paths {
                    let _ = std::hint::black_box(vfs.stat(p).unwrap());
                    ops += 1;
                }
            }
        }
        "mount_ro_read" => {
            let mut vfs = make_policy_stack(make_mounted_ro(host_dir), false);
            while Instant::now() < deadline {
                for p in &paths {
                    let _ = std::hint::black_box(vfs.read_file(p).unwrap());
                    ops += 1;
                }
            }
        }
        "mount_ro_wasi_open_read" => {
            let mut vfs = make_policy_stack(make_mounted_ro(host_dir), false);
            let mut buf = [0u8; 4096];
            while Instant::now() < deadline {
                for p in &paths {
                    let (ino, _) = vfs.open_inode_with_stat(p, true, true, false).unwrap();
                    let _ = std::hint::black_box(vfs.read_inode_at_into(ino, 0, &mut buf).unwrap());
                    vfs.close_inode(ino);
                    ops += 1;
                }
            }
        }
        "mount_cow_policy_rules_read" => {
            let mut vfs = make_policy_stack(make_mounted_cow(host_dir), true);
            while Instant::now() < deadline {
                for p in &paths {
                    let _ = std::hint::black_box(vfs.read_file(p).unwrap());
                    ops += 1;
                }
            }
        }
        "sqlite_write_1m" => {
            let mut vfs = SqliteVfs::in_memory().unwrap();
            let mut i = 0u64;
            while Instant::now() < deadline {
                let mut data = big1m.clone();
                data[0..8].copy_from_slice(&i.to_le_bytes());
                vfs.write_file("/big.bin", &data, WriteFileOptions::default())
                    .unwrap();
                i += 1;
                ops += 1;
            }
        }
        "sqlite_stat_cached" => {
            let mut vfs = SqliteVfs::in_memory().unwrap();
            vfs.mkdir("/small500/dir-0", MkdirOptions { recursive: true, mode: None })
                .unwrap();
            for p in &root_paths {
                vfs.write_file(p, &payload, WriteFileOptions::default())
                    .unwrap();
            }
            while Instant::now() < deadline {
                for p in &root_paths {
                    let _ = std::hint::black_box(vfs.stat(p).unwrap());
                    ops += 1;
                }
            }
        }
        other => {
            eprintln!("Unknown burn scenario: {other}");
            std::process::exit(2);
        }
    }
    eprintln!("burn={scenario} ops={ops} duration_ms={duration_ms}");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(burn) = args.iter().find_map(|a| a.strip_prefix("--burn=")) {
        let ms: u64 = args
            .iter()
            .find_map(|a| a.strip_prefix("--ms="))
            .and_then(|s| s.parse().ok())
            .unwrap_or(2500);
        run_burn(burn, ms);
        return;
    }

    let tmp = TempDir::new().unwrap();
    let host_dir = tmp.path().join("host");
    let sub = host_dir.join("small500/dir-0");
    fs::create_dir_all(&sub).unwrap();
    let payload1k = vec![b'a'; 1024];
    for i in 0..50 {
        fs::write(sub.join(format!("file-{i}.ts")), &payload1k).unwrap();
    }
    let payload1m = vec![b'b'; 1024 * 1024];

    // Seed MemoryVfs & SqliteVfs
    let mut mem = MemoryVfs::new();
    let mut sq_mem = SqliteVfs::in_memory().unwrap();
    let sq_file_path = tmp.path().join("vfs.db");
    let mut sq_file = SqliteVfs::new(SqliteVfsOptions {
        filename: Some(sq_file_path),
        ..Default::default()
    })
    .unwrap();
    for v in [&mut mem as &mut dyn Vfs, &mut sq_mem, &mut sq_file] {
        v.mkdir(
            "/small500/dir-0",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        for i in 0..50 {
            v.write_file(
                &format!("/small500/dir-0/file-{i}.ts"),
                &payload1k,
                WriteFileOptions::default(),
            )
            .unwrap();
        }
    }

    let mut host_ro = HostRoVfs::new(&host_dir).unwrap();
    let mut ov_clean = OverlayVfs::new(OverlayVfsOptions::new(&host_dir)).unwrap();
    let mut ov_dirty = OverlayVfs::new(OverlayVfsOptions::new(&host_dir)).unwrap();
    ov_dirty
        .write_file("/touched.txt", b"dirty", WriteFileOptions::default())
        .unwrap();
    let mut m_ro = make_mounted_ro(host_dir.clone());
    let mut m_cow = make_mounted_cow(host_dir.clone());
    let mut pol_uniform_ro = make_policy_stack(make_mounted_ro(host_dir.clone()), false);
    let mut pol_rules_cow = make_policy_stack(make_mounted_cow(host_dir.clone()), true);

    println!("\n=== 1. Per-Operation Latency & Exact Heap Allocation Audit (Depth=3) ===");
    println!("\n[stat('/.../small500/dir-0/file-0.ts')]");
    print_row("std::fs::metadata (host baseline)", measure(200, 5000, || {
        let _ = std::hint::black_box(fs::metadata(sub.join("file-0.ts")).unwrap());
    }));
    print_row("MemoryVfs", measure(200, 10000, || {
        let _ = std::hint::black_box(mem.stat("/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("SqliteVfs (:memory:)", measure(200, 10000, || {
        let _ = std::hint::black_box(sq_mem.stat("/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("SqliteVfs (file WAL)", measure(200, 5000, || {
        let _ = std::hint::black_box(sq_file.stat("/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("HostRoVfs (direct)", measure(200, 5000, || {
        let _ = std::hint::black_box(host_ro.stat("/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("OverlayVfs (clean upper)", measure(200, 5000, || {
        let _ = std::hint::black_box(ov_clean.stat("/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("OverlayVfs (dirty upper)", measure(200, 5000, || {
        let _ = std::hint::black_box(ov_dirty.stat("/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("MountVfs -> HostRoVfs", measure(200, 5000, || {
        let _ = std::hint::black_box(m_ro.stat("/work/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("MountVfs -> OverlayVfs", measure(200, 5000, || {
        let _ = std::hint::black_box(m_cow.stat("/work/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("Policy(uniform) -> Mount -> HostRo", measure(200, 5000, || {
        let _ = std::hint::black_box(pol_uniform_ro.stat("/work/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("Policy(rules) -> Mount -> Overlay", measure(200, 5000, || {
        let _ = std::hint::black_box(pol_rules_cow.stat("/work/small500/dir-0/file-0.ts").unwrap());
    }));

    println!("\n[read_file 1 KiB]");
    print_row("std::fs::read (host baseline)", measure(200, 3000, || {
        let _ = std::hint::black_box(fs::read(sub.join("file-0.ts")).unwrap());
    }));
    print_row("MemoryVfs", measure(200, 10000, || {
        let _ = std::hint::black_box(mem.read_file("/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("SqliteVfs (:memory:)", measure(200, 5000, || {
        let _ = std::hint::black_box(sq_mem.read_file("/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("HostRoVfs", measure(200, 3000, || {
        let _ = std::hint::black_box(host_ro.read_file("/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("Policy(uniform) -> Mount -> HostRo", measure(200, 3000, || {
        let _ = std::hint::black_box(pol_uniform_ro.read_file("/work/small500/dir-0/file-0.ts").unwrap());
    }));
    print_row("Policy(rules) -> Mount -> Overlay", measure(200, 3000, || {
        let _ = std::hint::black_box(pol_rules_cow.read_file("/work/small500/dir-0/file-0.ts").unwrap());
    }));

    println!("\n[WASI rg hot loop: open_inode_with_stat + read_inode_at_into(1KiB) + close_inode]");
    let mut rbuf = [0u8; 4096];
    print_row("Policy(uniform) -> Mount -> HostRo", measure(200, 3000, || {
        let (ino, _) = pol_uniform_ro
            .open_inode_with_stat("/work/small500/dir-0/file-0.ts", true, true, false)
            .unwrap();
        let _ = std::hint::black_box(pol_uniform_ro.read_inode_at_into(ino, 0, &mut rbuf).unwrap());
        pol_uniform_ro.close_inode(ino);
    }));
    print_row("Policy(rules) -> Mount -> Overlay", measure(200, 3000, || {
        let (ino, _) = pol_rules_cow
            .open_inode_with_stat("/work/small500/dir-0/file-0.ts", true, true, false)
            .unwrap();
        let _ = std::hint::black_box(pol_rules_cow.read_inode_at_into(ino, 0, &mut rbuf).unwrap());
        pol_rules_cow.close_inode(ino);
    }));

    println!("\n[readdir (50 entries)]");
    print_row("MemoryVfs", measure(100, 3000, || {
        let _ = std::hint::black_box(mem.readdir("/small500/dir-0").unwrap());
    }));
    print_row("SqliteVfs (:memory:)", measure(100, 2000, || {
        let _ = std::hint::black_box(sq_mem.readdir("/small500/dir-0").unwrap());
    }));
    print_row("Policy(uniform) -> Mount -> HostRo", measure(100, 1000, || {
        let _ = std::hint::black_box(pol_uniform_ro.readdir("/work/small500/dir-0").unwrap());
    }));
    print_row("Policy(rules) -> Mount -> Overlay", measure(100, 1000, || {
        let _ = std::hint::black_box(pol_rules_cow.readdir("/work/small500/dir-0").unwrap());
    }));

    println!("\n[write_file (1 KiB & 1 MiB)]");
    let mut w_seq = 0u64;
    print_row("MemoryVfs write 1 KiB", measure(100, 3000, || {
        mem.write_file("/w.bin", &payload1k, WriteFileOptions::default())
            .unwrap();
    }));
    print_row("SqliteVfs(:mem) write 1 KiB", measure(100, 2000, || {
        sq_mem
            .write_file("/w.bin", &payload1k, WriteFileOptions::default())
            .unwrap();
    }));
    print_row("SqliteVfs(:mem) write 1 MiB (unique)", measure(5, 30, || {
        let mut d = payload1m.clone();
        w_seq += 1;
        d[0..8].copy_from_slice(&w_seq.to_le_bytes());
        sq_mem
            .write_file("/w1m.bin", &d, WriteFileOptions::default())
            .unwrap();
    }));

    // ==================== 2. Empirical Big-O Asymptotic Scaling ====================
    println!("\n=== 2. Empirical Asymptotic Complexity Audit (T(N) ~ N^alpha) ===");

    // 2a. Path Depth Scaling D in {1, 5, 15, 40}
    let depths = [1usize, 5, 15, 40];
    let deep_host = tmp.path().join("deep");
    let mut deep_paths = Vec::new();
    let mut deep_work_paths = Vec::new();
    let mut cur_host = deep_host.clone();
    let mut cur_vfs = String::new();
    for d in 1..=40 {
        cur_host.push(format!("d{d}"));
        cur_vfs.push_str(&format!("/d{d}"));
        fs::create_dir_all(&cur_host).unwrap();
        if depths.contains(&d) {
            fs::write(cur_host.join("leaf.txt"), b"leaf").unwrap();
            deep_paths.push((d, format!("{cur_vfs}/leaf.txt")));
            deep_work_paths.push((d, format!("/work{cur_vfs}/leaf.txt")));
        }
    }
    let mut deep_ro = make_policy_stack(make_mounted_ro(deep_host.clone()), false);
    let mut deep_cow_rules = make_policy_stack(make_mounted_cow(deep_host.clone()), true);
    let mut deep_sq = SqliteVfs::in_memory().unwrap();
    for (_, p) in &deep_paths {
        deep_sq
            .write_file(
                p,
                b"leaf",
                WriteFileOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
    }

    for (name, pts) in [
        (
            "PathDepth stat: Policy(uniform)->HostRo",
            deep_work_paths
                .iter()
                .map(|(d, p)| {
                    let m = measure(50, 1000, || {
                        let _ = std::hint::black_box(deep_ro.stat(p).unwrap());
                    });
                    (*d as f64, m.ns_per_op)
                })
                .collect::<Vec<_>>(),
        ),
        (
            "PathDepth stat: Policy(rules)->Overlay",
            deep_work_paths
                .iter()
                .map(|(d, p)| {
                    let m = measure(50, 1000, || {
                        let _ = std::hint::black_box(deep_cow_rules.stat(p).unwrap());
                    });
                    (*d as f64, m.ns_per_op)
                })
                .collect::<Vec<_>>(),
        ),
        (
            "PathDepth stat: SqliteVfs (cached)",
            deep_paths
                .iter()
                .map(|(d, p)| {
                    let m = measure(50, 2000, || {
                        let _ = std::hint::black_box(deep_sq.stat(p).unwrap());
                    });
                    (*d as f64, m.ns_per_op)
                })
                .collect::<Vec<_>>(),
        ),
    ] {
        let alpha = empirical_exponent(&pts);
        let detail: Vec<String> = pts
            .iter()
            .map(|(d, ns)| format!("D={}->{:.0}ns", *d as usize, ns))
            .collect();
        println!(
            "  {:<40} alpha={:.2} {:<20} [{}]",
            name,
            alpha,
            classify_alpha(alpha),
            detail.join(", ")
        );
    }

    // 2b. Tree Size Scaling N in {50, 200, 800, 2000} for SqliteVfs snapshot / rollback / rm -rf / gc
    let sizes = [50usize, 200, 800, 2000];
    let mut snap_pts = Vec::new();
    let mut roll_pts = Vec::new();
    let mut rm_pts = Vec::new();
    let mut gc_pts = Vec::new();
    for &n in &sizes {
        let mut s = SqliteVfs::in_memory().unwrap();
        s.transaction(|tx| {
            tx.mkdir("/tree", MkdirOptions::default())?;
            for i in 0..n {
                tx.write_file(
                    &format!("/tree/f-{i}.txt"),
                    format!("content-{i}").as_bytes(),
                    WriteFileOptions::default(),
                )?;
            }
            Ok(())
        })
        .unwrap();
        let t_snap = Instant::now();
        let snap = s.snapshot(Some("s")).unwrap();
        snap_pts.push((n as f64, t_snap.elapsed().as_nanos() as f64));

        // Mutate 10%
        for i in 0..(n / 10).max(1) {
            s.write_file(
                &format!("/tree/f-{i}.txt"),
                format!("mut-{i}").as_bytes(),
                WriteFileOptions::default(),
            )
            .unwrap();
        }
        let t_roll = Instant::now();
        s.rollback(&snap.id).unwrap();
        roll_pts.push((n as f64, t_roll.elapsed().as_nanos() as f64));
        s.delete_snapshot(&snap.id).unwrap();

        let t_rm = Instant::now();
        s.rm(
            "/tree",
            RmOptions {
                recursive: true,
                force: false,
            },
        )
        .unwrap();
        rm_pts.push((n as f64, t_rm.elapsed().as_nanos() as f64));

        let t_gc = Instant::now();
        let _ = s.gc().unwrap();
        gc_pts.push((n as f64, t_gc.elapsed().as_nanos() as f64));
    }

    for (name, pts) in [
        ("SqliteVfs snapshot(N files)", snap_pts),
        ("SqliteVfs rollback(N files)", roll_pts),
        ("SqliteVfs rm -rf(N files)", rm_pts),
        ("SqliteVfs gc(N dead blobs)", gc_pts),
    ] {
        let alpha = empirical_exponent(&pts);
        let detail: Vec<String> = pts
            .iter()
            .map(|(n, ns)| format!("N={}->{:.2}ms", *n as usize, ns / 1e6))
            .collect();
        println!(
            "  {:<40} alpha={:.2} {:<20} [{}]",
            name,
            alpha,
            classify_alpha(alpha),
            detail.join(", ")
        );
    }

    // 2c. Whiteout Scaling K in {10, 100, 1000} for OverlayVfs stat & readdir
    let mut wo_stat_pts = Vec::new();
    let mut wo_readdir_pts = Vec::new();
    for &k in &[10usize, 100, 1000] {
        let mut ov = OverlayVfs::new(OverlayVfsOptions::new(&host_dir)).unwrap();
        for i in 0..k {
            ov.upper_mut()
                .set_whiteout(
                    &format!("/small500/dir-0/ghost-{i}.ts"),
                    nanocell_vfs::WhiteoutKind::Whiteout,
                )
                .unwrap();
        }
        let ms = measure(20, 500, || {
            let _ = std::hint::black_box(ov.stat("/small500/dir-0/file-0.ts").unwrap());
        });
        let mr = measure(20, 200, || {
            let _ = std::hint::black_box(ov.readdir("/small500/dir-0").unwrap());
        });
        wo_stat_pts.push((k as f64, ms.ns_per_op));
        wo_readdir_pts.push((k as f64, mr.ns_per_op));
    }
    for (name, pts) in [
        ("OverlayVfs stat with K whiteouts", wo_stat_pts),
        ("OverlayVfs readdir with K whiteouts", wo_readdir_pts),
    ] {
        let alpha = empirical_exponent(&pts);
        let detail: Vec<String> = pts
            .iter()
            .map(|(k, ns)| format!("K={}->{:.0}ns", *k as usize, ns))
            .collect();
        println!(
            "  {:<40} alpha={:.2} {:<20} [{}]",
            name,
            alpha,
            classify_alpha(alpha),
            detail.join(", ")
        );
    }
    println!();
}
