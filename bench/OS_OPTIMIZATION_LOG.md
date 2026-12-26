# `nanocell-os` Scientific Full-OS Optimization Log

Longitudinal end-to-end performance, latency, I/O throughput, and host memory footprint log for
`nanocell-os` (`WasmOsSandbox` running Linux `unkernel.wasm` on **100% stock crates.io
`wasmtime = "52.0.1"`**) on **Apple M5** (`macos/aarch64`, 10 logical CPUs, 16 GiB RAM,
`rustc 1.102.0-nightly`).

## Methodology & Reproducibility

Every recorded version runs the standalone harness
[`crates/nanocell-os/examples/os_e2e_bench.rs`](../crates/nanocell-os/examples/os_e2e_bench.rs)
(zero `Cargo.toml` edits required; emits both Markdown tables and structured JSON):

```bash
# Cold .cwasm + cold snapshot run (measures one-time AOT compile + cold peak RSS):
cargo run --release -p nanocell-os --example os_e2e_bench -- --rounds 5 --json-out bench/os-e2e-cold.json

# Warm .cwasm steady-state run (pre-warmed .cwasm, fresh snapshot cache -> clean steady-state RSS):
cargo run --release -p nanocell-os --example os_e2e_bench -- --cache-dir /tmp/nc-warm --rounds 5 --json-out bench/os-e2e-warm.json
```

All 5 measured layers:
1. **Boot & CoW Snapshot Lifecycle**: AOT `.cwasm` warmup, cold BusyBox boot to first `/bin/true`,
   warm CoW `.ncsnap.raw` (`MAP_PRIVATE | MAP_FIXED`) restore (5 rounds), and 4× concurrent CoW VM
   startup.
2. **Command & `kwtty` Round-Trip**: `Argv(["/bin/true"])`, `Shell("true")`, `Shell("echo hi")`
   (20 samples each), 20× sequential burst (3 rounds), 64 B inline stdin pipe (20 samples), and
   256 KiB bidirectional `cat` pipe (5 rounds).
3. **Guest Syscall & Compute Micro-Benchmarks**: Zero-dependency static AArch64 ELF64 binaries
   (`getpid` × 50k, `clock_gettime(CLOCK_MONOTONIC)` × 50k, `pipe2` 1 B ping-pong × 10k,
   `mmap` 4 MiB + 4 KiB page faults × 8 = 8,192 pages / 32 MiB) staged in guest `/tmp`, plus
   BusyBox `fork+exec(/bin/true)` × 50 and `awk` 200k loop (cold/warm JIT + `JitStatsSnapshot`).
4. **VFS / `VfsStageMirror` / 9P2000.L / `SqliteCowDisk`**:
   - `VfsStageMirror` `sync_out` + `sync_in` (cold full, no-op, 1-file delta, full dirty) across
     100-file `MemoryVfs`, 500-file `MemoryVfs`, and 500-file file-backed `SqliteVfs (WAL)`.
   - Guest 9P2000.L over production stacked VFS (`PolicyVfs(MountVfs("/work" -> OverlayVfs(host)))`)
     with live `P9ProfileSnapshot` RPC telemetry (`find` 500, `ls -laR`/`stat` 500, negative
     `ENOENT` × 500, 200 small-file create/read, 4 MiB streaming read/write).
   - Live Debian guest (`debian.erofs` + persistent `SqliteCowDisk`) executing static AArch64 ELF
     non-zero sequential 8 MiB R/W + `fsync`, random 4 KiB `pwrite64`/`pread64` × 512 + `fsync`
     flush stall, and graceful `stop()` sync+flush.
5. **Host Memory Footprint (RSS)**: Process resident RSS (`ri_resident_size`), macOS physical
   footprint (`ri_phys_footprint`), and process peak RSS (`getrusage` `ru_maxrss`) sampled at 6
   lifecycle points including 4× live concurrent CoW VMs.

---

## Executive Progression

| Metric | v0 Baseline (2026-12-26) | **v2 (`kwemu` v9 + Linux 7.4 + `CAP_HW_MMU=1`, 2026-12-26)** | Speedup vs v0 |
| --- | ---: | ---: | ---: |
| Cold AOT `.cwasm` precompile | **61,078.6 ms** (`2,373–9,116 MiB` phys) | **1,251.7 ms** (`379.22 MiB` phys) | **48.8× faster (`-6.3×..24×` RAM)** |
| Cold BusyBox VM boot → `true` | **387.8 ms** | **108.2 ms** | **3.58× faster** |
| Warm CoW snapshot restore → `true` | **26.46 ms** (min 23.68 ms) | **4.81 ms** (min 4.62 ms) | **5.50× faster** |
| 4× Concurrent CoW VM startup (wall) | **36.48 ms** | **6.9 ms** (6.7 ms/VM) | **5.29× faster** |
| Single `kwtty` RTT (`Shell("true")`) | **1.60 ms** | **0.56 ms** | **2.86× faster** |
| `Argv(["/bin/true"])` RTT | **2.03 ms** | **0.63 ms** | **3.21× faster** |
| 20× sequential command burst | **95.31 ms** (4.77 ms/cmd) | **19.95 ms** (1.00 ms/cmd) | **4.78× faster** |
| 256 KiB stdin → `cat` pipe | **4.77 ms** (52.4 MiB/s) | **0.89 ms** (281.9 MiB/s) | **5.38× faster** |
| Guest `getpid` syscall rate | **12.01M/s** (83 ns) | **40.16M/s** (25 ns) | **3.34× faster** |
| Guest `clock_gettime(MONO)` rate | **4.95M/s** (202 ns) | **17.56M/s** (57 ns) | **3.55× faster** |
| Guest `pipe2` 1 B ping-pong | — | **7.02M RTT/s** (142 ns) | — |
| Guest `mmap` + 4 KiB page faults | **651K pages/s** (2,544 MiB/s) | **2.45M pages/s** (9,552 MiB/s) | **3.76× faster** |
| Guest `awk` 200k loop (warm JIT) | **5,872.2 ms** | **1,555.4 ms** (cold `1,689.4 ms`) | **3.78× faster** |
| `VfsStageMirror` 500-file `sync_out` 1-file Δ (`SqliteVfs-WAL`) | **6.76 ms** | **3.05 ms** | **2.22× faster** |
| Guest 9P `find` 500 files (cold / warm) | **176.4 / 61.6 ms** | **28.77 / 17.81 ms** | **6.13× / 3.46× faster** |
| Guest 9P `ENOENT` × 500 (warm RPCs) | **0 RPCs** (`metatimeout=5000`) | **0 RPCs** | **0 RPCs** |
| Guest 9P 4 MiB stream read / write | **445.1 / 668.2 MiB/s** | **1,667.0 / 1,959.3 MiB/s** | **3.75× / 2.93× faster** |
| `tar` 500-file archive + extract (9P+VFS) | **593.0 ms** (v1) | **191.0 ms** (`93.5 + 97.5 ms`) | **3.10× vs v1** |
| Localhost HTTP 16 MiB RX (`SlirpNetStack`) | — | **1,611.6 MiB/s** (`9.9 ms` guest) | — |
| Per-extra-VM CoW footprint (4× 128 MiB VMs) | **+32.3 MiB phys** | **+14.75 MiB phys** (+17.14 MiB RSS) | **-54.4% RAM** |

---

## v0 — Wasmtime 52.0.1 + Wave A Host/VFS/Snapshot Baseline (`e551ba69+working`, 2026-12-26)

**Configuration**:
- **Host**: Apple M5 (`macos/aarch64`, 10 logical CPUs, 16 GiB RAM), `rustc 1.102.0-nightly`,
  stock `wasmtime = "52.0.1"` (`OptLevel::Speed`, `table_lazy_init(false)`, `native_unwind_info(false)`,
  256 KiB fiber stack, per-vCPU monotonic clock, `psi=0` kernel cmdline).
- **Bundle**: `packages/runtime-wasm-os/node_modules/unkernel/dist/unkernel.wasm`
  (`13,346,400 B` / `12.73 MiB`, upstream `v0.3.0-261211-8c60aa6` — pre-`kwemu` v8 / pre-Kernel P2).
- **Distro (Section 4c)**: `~/.cache/unkernel/v0.3.0-261211-8c60aa6/debian.erofs` (`77.79 MiB`).
- **Active Host Optimizations Included in v0**:
  - `snapshot.rs` + `vm.rs`: `.ncsnap.raw` sparse CoW overlay via `mmap(MAP_PRIVATE | MAP_FIXED)`.
  - `disk.rs`: `SqliteCowDisk::flush_nonblocking` + batched cold range reads + 8 MiB dirty threshold.
  - `vsock.rs` + `fs9p.rs` + `kwtty.rs`: single-lock `driver_recv_into`, zero-copy inline reply +
    `TREAD`, inline empty-stdin `STDIN_EOF_FRAME`, exponential retry backoff.
  - `artifacts.rs`: `metatimeout=5000`, `msize=524288`, persisted patched initrd sidecar.
  - `vfs_sync.rs`: `VfsStageMirror` revision-skip + `get_changes_since` delta + `HostFileFp` stat
    skip + single WAL commit.
- **Note on Cold vs Warm `.cwasm` Runs**:
  - Primary steady-state numbers below are from the **warm-`.cwasm` run** (where `.cwasm` is cached
    on disk, matching production runs after one-time warmup; snapshot cache cleared before measurement).
  - One-time **cold-`.cwasm` run** on the same build measured: `AOT .cwasm warmup = 61,078.6 ms`
    (peak cold-compiler RSS `3,045.91 MiB`, phys footprint `2,373.34 MiB`), `cold_boot_to_true = 1,684.9 ms`,
    `warm_cow_restore = 21.42 ms` (min `17.39 ms`), `4× concurrent startup = 26.9 ms`,
    `Argv(["/bin/true"]) = 1.35 ms`, `64 B stdin = 1.14 ms`, `256 KiB stdin = 2.26 ms (110.4 MiB/s)`.

### 1. Boot & Snapshot Lifecycle (Warm `.cwasm`, Fresh Snapshot Cache)

| Metric | Value | Details |
| --- | ---: | --- |
| One-time cold AOT `.cwasm` precompile | **61,078.6 ms** | cold bundle compile (separate cold-cache run) |
| Warm AOT `.cwasm` load | **12.73 ms** | `Module::deserialize_file` + persisted initrd |
| Cold BusyBox VM boot → first `/bin/true` | **387.81 ms** | populates `.ncsnap` + `.ncsnap.raw` CoW image |
| Warm CoW snapshot restore → `/bin/true` | **26.46 ms** | P95 `39.92 ms`, min `23.68` / max `39.92 ms` (n=5) |
| 4× Concurrent CoW VM startup | **36.48 ms** | per-VM median `33.10 ms`, min `27.73` / max `36.16 ms` |

### 2. Command & `kwtty` Round-Trip

| Workload | Median (ms) | P95 (ms) | P99 (ms) | Min / Max (ms) | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| `Argv(["/bin/true"])` (n=20) | **2.025** | 4.308 | 7.749 | 0.874 / 7.749 | direct `execve` |
| `Shell("true")` (n=20) | **1.599** | 2.912 | 3.380 | 1.109 / 3.380 | shell builtin |
| `Shell("echo hi")` (n=20) | **2.113** | 42.553 | 46.562 | 1.100 / 46.562 | stdout capture |
| 20× sequential `echo ok` burst (n=3) | **95.313** | 272.627 | 272.627 | 77.158 / 272.627 | `4.766 ms/cmd` |
| 64 B stdin → `cat` pipe (n=20) | **3.364** | 6.685 | 35.125 | 1.582 / 35.125 | small stdin |
| 256 KiB stdin → `cat` pipe (n=5) | **4.774** | 5.870 | 5.870 | 3.238 / 5.870 | `52.37 MiB/s` each way |

### 3. Guest Syscall & Compute Micro-Benchmarks

| Benchmark | Guest Median (ms) | Wall Median (ms) | Rate | Latency / Op |
| --- | ---: | ---: | ---: | ---: |
| `getpid` × 50,000 (A64 ELF, n=5) | **4.164** | 5.831 | **12,007,685 syscalls/s** | `0.083 µs` |
| `clock_gettime(MONOTONIC)` × 50,000 (A64 ELF, n=5) | **10.096** | 12.228 | **4,952,456 syscalls/s** | `0.202 µs` |
| `pipe2` 1 B ping-pong × 10,000 (20k syscalls, n=5) | **5.167** | 6.913 | **1,935,359 RTT/s** | `0.517 µs` |
| `mmap` 4 MiB + 4 KiB page faults × 8 (8,192 pages, n=5) | **12.578** | 15.032 | **651,296 pages/s** | `2,544.1 MiB/s` |
| `fork+exec(/bin/true)` × 50 (BusyBox, n=5) | **136.802** | 136.802 | **365.5 exec/s** | `2,736.0 µs` |
| `awk` 200k loop (cold / warm JIT) | **8,212.3 / 5,872.2** | — | +95 JIT blocks (`2,140.5 ms` compile) | pre-`kwemu` v8 bundle |

### 4a. `VfsStageMirror` Incremental Sync (100 & 500 Files, 1 KiB/file)

| VFS Backend & Tree | `sync_out` Cold | `sync_out` No-op | `sync_out` 1-File Δ | `sync_out` Full Dirty | `sync_in` No-op | `sync_in` 1-File Δ | `sync_in` Full Dirty |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `MemoryVfs` (100 files) | 18.31 ms | 4.671 ms | **4.826 ms** | 17.08 ms | 0.837 ms | **1.014 ms** | 4.941 ms |
| `MemoryVfs` (500 files) | 91.01 ms | 9.513 ms | **4.813 ms** | 116.47 ms | 3.362 ms | **3.679 ms** | 24.026 ms |
| `SqliteVfs-WAL` (500 files) | 166.39 ms | 7.971 ms | **6.761 ms** | 104.32 ms | 3.176 ms | **4.033 ms** | 73.832 ms |

*(1-file dirty delta speedup vs full dirty on 500-file `SqliteVfs-WAL`: **`sync_out` 15.4×**, **`sync_in` 18.3×**.)*

### 4b. Guest 9P2000.L Metadata & I/O (`msize=524288`, `metatimeout=5000`)

Mount options verified inside guest:
`cache=0x3,access=client,noxattr,metatimeout=5000,msize=524288,trans=fd`

| Workload | Wall (ms) | RPCs | Host 9P (ms) | `vsock` TX (ms) | µs/RPC | `walk`/`getattr`/`clunk` | Throughput |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `find` 500 files (cold) | **176.38** | 1,208 | 15.72 | 0.053 | 146.0 | 552 / 526 / 26 | — |
| `find` 500 files (warm) | **61.58** | 156 | 2.10 | 0.007 | 394.7 | 26 / 0 / 26 | — |
| `ls -laR` / `stat` 500 files (cold) | **288.88** | 156 | 4.71 | 0.008 | 1,851.8 | 26 / 0 / 26 | — |
| `ls -laR` / `stat` 500 files (warm) | **172.49** | 156 | 3.31 | 0.008 | 1,105.7 | 26 / 0 / 26 | — |
| Negative `ENOENT` × 500 (cold) | **399.29** | 500 | 7.22 | 0.018 | 798.6 | 500 / 0 / 0 | — |
| Negative `ENOENT` × 500 (warm) | **569.06** | **0** | **0.00** | 0.000 | 0.0 | 0 / 0 / 0 | 100% dcache hit |
| Create + write 200 small files | **411.27** | 1,605 | 30.70 | 0.061 | 256.2 | 602 / 401 / 202 | — |
| Read 200 small files | **53.86** | 809 | 4.60 | 0.026 | 66.6 | 202 / 2 / 201 | — |
| Stream read 4 MiB (`dd bs=256k`) | **8.99** | 14 | 3.35 | 0.001 | 641.9 | 2 / 1 / 1 | **445.1 MiB/s** |
| Stream write 4 MiB (`dd bs=256k`) | **5.99** | 22 | 1.26 | 0.001 | 272.1 | 3 / 1 / 1 | **668.2 MiB/s** |

### 4c. `SqliteCowDisk` Persistent Overlay (Live Debian Guest)

| Metric | Value | Details |
| --- | ---: | --- |
| Debian persistent boot → `true` | **1,333.15 ms** | `debian.erofs` + `SqliteCowDisk` (`/data` ext4 overlay) |
| Seq write 8 MiB (non-zero `pwrite64` + `fsync`) | **201.72 ms** | **39.66 MiB/s** |
| Seq read 8 MiB (post `drop_caches`) | **1.54 ms** | **5,199.31 MiB/s** (cached clean blocks) |
| Random 4 KiB `pwrite64` × 512 | **1.151 ms** | **444,708 IOPS** (max single-write stall: **0.033 ms**) |
| `fsync(fd)` flush stall (post-512 rand writes) | **10.661 ms** | ext4 journal + `SqliteCowDisk::flush` |
| Random 4 KiB `pread64` × 512 | **0.511 ms** | **1,001,957 IOPS** |
| VM `stop()` `sync_guest_filesystems()` + flush | **52.91 ms** | SQLite file on host: `14,064.0 KiB` |

### 5. Host Memory Footprint (Warm-`.cwasm` Steady-State Process)

| Lifecycle Stage | Resident RSS (MiB) | Phys Footprint (MiB) | Peak RSS (MiB) |
| --- | ---: | ---: | ---: |
| 0. Process baseline | 2.77 | 1.69 | 2.77 |
| 1. Post warm AOT `.cwasm` load | 54.56 | 6.20 | 54.56 |
| 2. Post 1× 128 MiB VM cold boot (idle) | 123.63 | 68.73 | 123.63 |
| 3. 4× Concurrent 128 MiB CoW VMs alive | 220.53 | 165.74 | 220.53 |
| 4. Post BusyBox workload suite | 177.64 | 145.66 | 220.53 |
| 5. Post-suite final (incl. 256 MiB Debian VM) | 228.92 | 149.75 | 285.28 |

- **Single-VM idle delta**: RSS **`+69.07 MiB`** (phys **`+62.53 MiB`**) on a 128 MiB guest.
- **Per extra CoW VM (4× parallel)**: RSS **`+32.30 MiB`** (phys **`+32.34 MiB`**) — **74.8% RAM savings** vs 128 MiB guest memory via `.ncsnap.raw` `MAP_PRIVATE` page sharing.
- **Warm-cache process peak RSS**: **`285.28 MiB`** (compared to `3,045.91 MiB` peak during one-time cold Cranelift AOT compilation of `unkernel.wasm`).

### Top Bottlenecks Revealed by v0 (Next Sprint Targets)

1. **Guest CPU Compute (`awk` 200k = 5,872 ms warm JIT)**: Currently running pre-v8 `unkernel.wasm` (`v0.3.0-261211`). Rebuilding `unkernel.wasm` with `kwemu` v8 (`CAP_HW_MMU` `memory 1`, `memset`/`memcpy` intrinsics, Super-AOT, IR/FP/branch/decoder wins) is the single largest compute lever (**2×–5× expected**).
2. **Uncached 9P RPC Guest/JSPI RTT (`find` cold = 176.4 ms with only 15.7 ms host 9P = 91% guest+vsock wait!)**: `host_9p_ms` is already `<9%` of wall time (`15.7 ms / 176.4 ms`), while `vsock_write_ms` is `0.05 ms`! Wiring `unkernel` Phase 2's inline `kwvsock` + `trans_fd` RX drain + deferred async `TCLUNK` directly attacks the remaining 91% JSPI context-switch RTT, and `wasi_bridge.rs` (`kwwasi`) bypasses both `kwemu` and 9P completely for `find`/`grep`/`rg`/`jq`.
3. **Warm Restore Latency (`26.46 ms`)**: Already 14.7× faster than cold boot (`387.8 ms`); wiring `vm_pool.rs` pre-warmed standby checkout drops multi-agent sandbox creation from `26.5 ms` to **`< 0.1 ms`** (`0.004–0.010 ms` measured in `vm_pool` unit tests).
4. **Idle/Post-Boot Guest RAM (`+32.3 MiB/extra CoW VM`)**: Wiring `wasm_mem_discard` (Balloon `CONFIG_PAGE_REPORTING` in `unkernel` Phase 2) reclaims freed guest pages back to macOS/Linux via `MADV_FREE_REUSABLE` / `FALLOC_FL_PUNCH_HOLE`.

<details>
<summary>v0 Baseline Raw JSON Summary (Warm-`.cwasm` Run, 2026-12-26)</summary>

```json
{
  "schema_version": 1,
  "host_os": "macos",
  "host_arch": "aarch64",
  "host_cpus": 10,
  "wasmtime_version": "52.0.1",
  "bundle_bytes": 13346400,
  "boot_snapshot": {
    "aot_warmup_ms": 12.73,
    "cold_boot_to_true_ms": 387.81,
    "warm_cow_restore_median_ms": 26.456,
    "warm_cow_restore_p95_ms": 39.918,
    "multi_vm_4x_wall_ms": 36.48,
    "multi_vm_4x_per_vm_median_ms": 33.095
  },
  "command_kwtty": {
    "argv_true_median_ms": 2.025,
    "shell_true_median_ms": 1.599,
    "shell_echo_hi_median_ms": 2.113,
    "burst_20x_total_median_ms": 95.313,
    "burst_20x_per_cmd_ms": 4.766,
    "stdin_64b_pipe_median_ms": 3.364,
    "stdin_256k_pipe_median_ms": 4.774,
    "stdin_256k_mib_per_s": 52.37
  },
  "guest_syscalls": {
    "getpid_50k_guest_ms": 4.164,
    "getpid_ops_per_sec": 12007684.92,
    "clock_gettime_50k_guest_ms": 10.096,
    "clock_gettime_ops_per_sec": 4952456.42,
    "pipe_pingpong_10k_guest_ms": 5.167,
    "pipe_pingpong_ops_per_sec": 1935359.01,
    "mmap_4m_fault_8x_guest_ms": 12.578,
    "mmap_pages_per_sec": 651295.91,
    "mmap_mib_per_sec": 2544.12,
    "fork_exec_50x_true_ms": 136.802,
    "awk_200k_cold_ms": 8212.33,
    "awk_200k_warm_ms": 5872.17
  },
  "vfs_stage_mirror": {
    "memory_100": { "cold_out_ms": 18.31, "noop_out_ms": 4.671, "delta1_out_ms": 4.826, "full_out_ms": 17.083, "noop_in_ms": 0.837, "delta1_in_ms": 1.014, "full_in_ms": 4.941 },
    "memory_500": { "cold_out_ms": 91.011, "noop_out_ms": 9.513, "delta1_out_ms": 4.813, "full_out_ms": 116.47, "noop_in_ms": 3.362, "delta1_in_ms": 3.679, "full_in_ms": 24.026 },
    "sqlite_wal_500": { "cold_out_ms": 166.385, "noop_out_ms": 7.971, "delta1_out_ms": 6.761, "full_out_ms": 104.318, "noop_in_ms": 3.176, "delta1_in_ms": 4.033, "full_in_ms": 73.832 }
  },
  "guest_9p": {
    "negotiated_msize": 524288,
    "find_500_cold": { "wall_ms": 176.375, "rpcs": 1208, "host_9p_ms": 15.722 },
    "find_500_warm": { "wall_ms": 61.576, "rpcs": 156, "host_9p_ms": 2.101 },
    "stat_500_cold": { "wall_ms": 288.875, "rpcs": 156, "host_9p_ms": 4.706 },
    "stat_500_warm": { "wall_ms": 172.485, "rpcs": 156, "host_9p_ms": 3.314 },
    "enoent_500_cold": { "wall_ms": 399.287, "rpcs": 500, "host_9p_ms": 7.224 },
    "enoent_500_warm": { "wall_ms": 569.058, "rpcs": 0, "host_9p_ms": 0.0 },
    "small_write_200": { "wall_ms": 411.268, "rpcs": 1605, "host_9p_ms": 30.7 },
    "small_read_200": { "wall_ms": 53.857, "rpcs": 809, "host_9p_ms": 4.596 },
    "stream_read_4m": { "wall_ms": 8.986, "rpcs": 14, "mib_per_s": 445.12 },
    "stream_write_4m": { "wall_ms": 5.986, "rpcs": 22, "mib_per_s": 668.22 }
  },
  "sqlite_cow_disk": {
    "debian_boot_ms": 1333.15,
    "seq_write_8m_ms": 201.72,
    "seq_write_8m_mib_s": 39.66,
    "seq_read_8m_ms": 1.54,
    "seq_read_8m_mib_s": 5199.31,
    "rand_4k_write_512_ms": 1.151,
    "rand_4k_write_iops": 444708.1,
    "rand_4k_max_write_stall_ms": 0.033,
    "rand_4k_fsync_stall_ms": 10.661,
    "rand_4k_read_512_ms": 0.511,
    "rand_4k_read_iops": 1001956.95,
    "vm_stop_flush_ms": 52.91,
    "sqlite_file_kib": 14064.0
  },
  "memory_footprint": {
    "baseline_rss_mib": 2.77,
    "post_warmup_rss_mib": 54.56,
    "post_warmup_phys_mib": 6.2,
    "single_vm_rss_mib": 123.63,
    "single_vm_phys_mib": 68.73,
    "four_cow_vms_rss_mib": 220.53,
    "four_cow_vms_phys_mib": 165.74,
    "single_vm_rss_delta_mib": 69.07,
    "single_vm_phys_delta_mib": 62.53,
    "per_extra_cow_vm_rss_mib": 32.3,
    "per_extra_cow_vm_phys_mib": 32.34,
    "peak_rss_mib": 285.28
  }
}
```
</details>

---

## v2 — `kwemu` v9 + Linux 7.4 Kernel P2 + Cross-OS `CAP_HW_MMU=1` + Adaptive 16K/64K Fallback (`bench/v2-kwemu-v9-hwmmu.json`, 2026-12-26)

**Configuration**:
- **Host**: Apple M5 (`macos/aarch64`, 10 logical CPUs, 16 GiB RAM), stock `wasmtime = "52.0.1"`,
  `Inlining::No` in `base_vm_config()` (eliminates 5.6–9.1 GiB Cranelift cold-compile RSS spike down
  to **379.22 MiB phys**), live `CAP_HW_MMU=1` (`memory 1` 4 GiB `SharedMemory` aperture via
  `mach_vm_remap`), `F_ANY_CPU_RW`, `VSOCK_F_ANY_CPU_TX`, fully async Tokio `net.rs` + 64 KiB TX
  TSO/GSO, O(1) CAS `copy_file_reflink`, and lazy `sync_task_async`.
- **Bundle**: `unkernel/vendor/build/bundle/unkernel.wasm` (`14,773,608 B` / `14.09 MiB`, Linux 7.4
  with all 68 kernel patches + **`kwemu` v9 `4f1d831`** including `CAP_RO_ZERO_SMC`, PGO trace
  splitting, `v128` SIMD string intrinsics, `memory 1` atomics, fine-grained `IC IVAU`, and
  adaptive `hwMmuHandBack` for fragmented 4 KiB pages on coarse 16 KiB/64 KiB hosts).
- **Headline Highlights (quiet `--rounds 5`, JSON in [`bench/v2-kwemu-v9-hwmmu.json`](v2-kwemu-v9-hwmmu.json))**:
  - Cold AOT `.cwasm` warmup: **`1,251.7 ms`**, post-AOT phys footprint **`379.22 MiB`** (`-24×` vs `Inlining::Yes`).
  - Cold VM boot: **`108.2 ms`** (`3.58×` vs v0); warm CoW restore: **`4.81 ms`** (`5.50×` vs v0); 4× parallel CoW startup: **`6.9 ms`** (`+14.75 MiB phys/extra VM`).
  - `getpid`: **`40.16M/s` (`25 ns`)**; `clock_gettime`: **`17.56M/s` (`57 ns`)**; `pipe2`: **`7.02M RTT/s` (`142 ns`)**; `mmap`: **`9,552 MiB/s`**; `fork+exec`: **`368.2 µs`**.
  - **`awk` 200k loop (warm JIT)**: **`1,555.4 ms`** (`5.67×` faster than pre-adaptive `8,819 ms` on macOS 16 KiB `CAP_HW_MMU=1`, and `3.78×` faster than v0 `5,872 ms`!).
  - Real-world dev/network: `tar` 500 files **`191.0 ms`** (`3.10×` vs v1), `find | sort | wc -l` **`10.88 ms`**, `find | sort | awk` **`14.19 ms`**, localhost HTTP 16 MiB RX **`1,611.6 MiB/s`**, 9P stream write/read **`1,959 / 1,667 MiB/s`**.
