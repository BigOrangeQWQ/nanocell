// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! Full-OS End-to-End Scientific Benchmark Harness for `nanocell-os` (stock Wasmtime 52.0.1).
//!
//! Measures end-to-end performance across all 5 optimization layers:
//! 1. Boot & CoW Snapshot Lifecycle (AOT warmup, cold boot, warm CoW restore, 4x concurrent multi-VM).
//! 2. Command & `kwtty` Round-Trip (single RTT, 20x burst, 64 B inline stdin, 256 KiB streaming pipe).
//! 3. Guest Syscall & Compute Micro-Benchmarks (zero-dependency static AArch64 ELFs for `getpid`,
//!    `clock_gettime`, `pipe2` ping-pong, `mmap`+page-fault; BusyBox `fork+exec`; `awk` JIT).
//! 4. VFS / `VfsStageMirror` / 9P2000.L / `SqliteCowDisk` (100/500-file `sync_out`+`sync_in` delta
//!    vs full tree, guest 9P metadata + ENOENT storm + R/W with `P9ProfileSnapshot`, and live
//!    Debian `SqliteCowDisk` sequential/random 4 KiB R/W + `fsync` flush stall timing).
//! 5. Host Memory Footprint (process RSS & macOS `ri_phys_footprint` / `ru_maxrss` across lifecycle).
//!
//! Run in release mode (zero `Cargo.toml` changes required):
//! ```bash
//! cargo run --release -p nanocell-os --example os_e2e_bench -- --json-out bench/os-e2e-baseline.json
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use nanocell_engine::{NetworkPolicy, SharedVfs, new_shared_vfs};
use nanocell_os::{
    JitStatsSnapshot, OsCommand, OsExecRequest, OsFsPolicy, OsPersistSetting, P9ProfileSnapshot,
    VfsStageMirror, WasmOsConfig, WasmOsSandbox, WasmOsSandboxParams,
};
use nanocell_vfs::{
    FsAccessLevel, FsPolicyRule, MemoryVfs, MkdirOptions, MountVfs, OverlayVfs, OverlayVfsOptions,
    PolicyVfs, PolicyVfsOptions, SqliteVfs, SqliteVfsOptions, Vfs, WriteFileOptions,
};
use serde::Serialize;

// =============================================================================
// CLI & Configuration
// =============================================================================

struct CliArgs {
    bundle_path: Option<PathBuf>,
    distro_path: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    json_out: Option<PathBuf>,
    json_only: bool,
    skip_debian: bool,
    rounds: usize,
}

fn parse_args() -> CliArgs {
    let mut cli = CliArgs {
        bundle_path: None,
        distro_path: None,
        cache_dir: None,
        json_out: None,
        json_only: false,
        skip_debian: false,
        rounds: 5,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--bundle" => cli.bundle_path = it.next().map(PathBuf::from),
            "--distro-path" => cli.distro_path = it.next().map(PathBuf::from),
            "--cache-dir" => cli.cache_dir = it.next().map(PathBuf::from),
            "--json-out" => cli.json_out = it.next().map(PathBuf::from),
            "--json-only" => cli.json_only = true,
            "--skip-debian" => cli.skip_debian = true,
            "--rounds" => {
                if let Some(v) = it.next().and_then(|s| s.parse::<usize>().ok()) {
                    cli.rounds = v.max(1);
                }
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: os_e2e_bench [--bundle PATH] [--distro-path PATH] [--cache-dir DIR] \
                     [--json-out PATH] [--json-only] [--skip-debian] [--rounds N]"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    cli
}

fn discover_bundle(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return p.is_file().then(|| p.to_path_buf());
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        manifest.join("../../packages/runtime-wasm-os/node_modules/unkernel/dist/unkernel.wasm"),
        manifest.join("../../../unkernel/vendor/build/bundle/unkernel.wasm"),
        manifest.join("../../../unkernel/js/unkernel.wasm"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn discover_debian_erofs(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return p.is_file().then(|| p.to_path_buf());
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let candidates = [
        home.join(".cache/unkernel/v0.3.0-261211-8c60aa6/debian.erofs"),
        home.join(".cache/nanocell/os-images/0.3.0-261211-8c60aa6/debian.erofs"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

// =============================================================================
// Statistics & Host RSS Measurement
// =============================================================================

#[derive(Debug, Clone, Serialize)]
struct LatencyStats {
    n: usize,
    median_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    min_ms: f64,
    max_ms: f64,
    mean_ms: f64,
    samples_ms: Vec<f64>,
}

fn summarize_ms(samples: &[f64]) -> LatencyStats {
    if samples.is_empty() {
        return LatencyStats {
            n: 0,
            median_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            min_ms: 0.0,
            max_ms: 0.0,
            mean_ms: 0.0,
            samples_ms: Vec::new(),
        };
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let median_ms = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) * 0.5
    };
    let pct = |p: f64| -> f64 {
        let idx = ((n as f64) * (p / 100.0)).ceil() as usize;
        sorted[idx.saturating_sub(1).min(n - 1)]
    };
    let mean_ms = sorted.iter().sum::<f64>() / (n as f64);
    LatencyStats {
        n,
        median_ms: round3(median_ms),
        p95_ms: round3(pct(95.0)),
        p99_ms: round3(pct(99.0)),
        min_ms: round3(sorted[0]),
        max_ms: round3(sorted[n - 1]),
        mean_ms: round3(mean_ms),
        samples_ms: samples.iter().map(|v| round3(*v)).collect(),
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[derive(Debug, Clone, Serialize)]
struct MemorySample {
    label: String,
    resident_mib: f64,
    phys_footprint_mib: Option<f64>,
    peak_rss_mib: f64,
}

fn sample_memory(label: &str) -> MemorySample {
    #[cfg(unix)]
    let peak_rss_bytes: u64 = {
        // SAFETY: `ru` is zero-initialized plain C struct passed to POSIX `getrusage`.
        unsafe {
            let mut ru: libc::rusage = std::mem::zeroed();
            if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 {
                #[cfg(target_os = "macos")]
                {
                    ru.ru_maxrss.max(0) as u64
                }
                #[cfg(not(target_os = "macos"))]
                {
                    (ru.ru_maxrss.max(0) as u64).saturating_mul(1024)
                }
            } else {
                0
            }
        }
    };
    #[cfg(not(unix))]
    let peak_rss_bytes: u64 = 0;

    #[cfg(target_os = "macos")]
    {
        let mut resident_bytes: u64 = 0;
        let mut phys_footprint_bytes: Option<u64> = None;
        // SAFETY: `info` is zero-initialized `rusage_info_v4` matching `RUSAGE_INFO_V4`.
        unsafe {
            let mut info: libc::rusage_info_v4 = std::mem::zeroed();
            let rc = libc::proc_pid_rusage(
                libc::getpid(),
                libc::RUSAGE_INFO_V4,
                (&mut info as *mut libc::rusage_info_v4).cast::<libc::rusage_info_t>(),
            );
            if rc == 0 {
                resident_bytes = info.ri_resident_size;
                phys_footprint_bytes = Some(info.ri_phys_footprint);
            }
        }
        return MemorySample {
            label: label.to_string(),
            resident_mib: round2(resident_bytes as f64 / (1024.0 * 1024.0)),
            phys_footprint_mib: phys_footprint_bytes
                .map(|b| round2(b as f64 / (1024.0 * 1024.0))),
            peak_rss_mib: round2(peak_rss_bytes as f64 / (1024.0 * 1024.0)),
        };
    }

    #[cfg(target_os = "linux")]
    {
        let mut resident_bytes: u64 = 0;
        if let Ok(statm) = fs::read_to_string("/proc/self/statm") {
            if let Some(res_pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
            {
                // SAFETY: `sysconf(_SC_PAGESIZE)` is infallible POSIX query.
                let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
                resident_bytes = res_pages.saturating_mul(page_size);
            }
        }
        return MemorySample {
            label: label.to_string(),
            resident_mib: round2(resident_bytes as f64 / (1024.0 * 1024.0)),
            phys_footprint_mib: None,
            peak_rss_mib: round2(peak_rss_bytes as f64 / (1024.0 * 1024.0)),
        };
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        MemorySample {
            label: label.to_string(),
            resident_mib: 0.0,
            phys_footprint_mib: None,
            peak_rss_mib: round2(peak_rss_bytes as f64 / (1024.0 * 1024.0)),
        }
    }
}

// =============================================================================
// Zero-Dependency Static AArch64 Linux ELF Micro-Benchmark Generator
// =============================================================================

/// Minimal AArch64 assembler emitting static ELF64 executables for guest syscall benchmarks.
///
/// Works identically across BusyBox, Alpine, and Debian without requiring `gcc` or `python3`.
struct A64Asm {
    insns: Vec<u32>,
}

const SP: u32 = 31;
const XZR: u32 = 31;

const SYS_OPENAT: u16 = 56;
const SYS_CLOSE: u16 = 57;
const SYS_PIPE2: u16 = 59;
const SYS_READ: u16 = 63;
const SYS_WRITE: u16 = 64;
const SYS_PREAD64: u16 = 67;
const SYS_PWRITE64: u16 = 68;
const SYS_FSYNC: u16 = 82;
const SYS_EXIT_GROUP: u16 = 94;
const SYS_CLOCK_GETTIME: u16 = 113;
const SYS_GETPID: u16 = 172;
const SYS_SOCKET: u16 = 198;
const SYS_CONNECT: u16 = 203;
const SYS_SHUTDOWN: u16 = 210;
const SYS_MUNMAP: u16 = 215;
const SYS_MMAP: u16 = 222;
const SYS_COPY_FILE_RANGE: u16 = 285;

const COND_NE: u32 = 1;
const COND_LO: u32 = 3;
const COND_GE: u32 = 10;
const COND_LT: u32 = 11;
const COND_LE: u32 = 13;

impl A64Asm {
    fn new() -> Self {
        Self { insns: Vec::new() }
    }

    fn pos(&self) -> usize {
        self.insns.len()
    }

    fn emit(&mut self, w: u32) {
        self.insns.push(w);
    }

    fn movz(&mut self, rd: u32, imm16: u16, hw: u32) {
        self.emit(0xD280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 31));
    }

    fn movk(&mut self, rd: u32, imm16: u16, hw: u32) {
        self.emit(0xF280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 31));
    }

    fn movn(&mut self, rd: u32, imm16: u16, hw: u32) {
        self.emit(0x9280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 31));
    }

    fn mov_u64(&mut self, rd: u32, val: u64) {
        self.movz(rd, (val & 0xFFFF) as u16, 0);
        for hw in 1..4u32 {
            let chunk = ((val >> (hw * 16)) & 0xFFFF) as u16;
            if chunk != 0 {
                self.movk(rd, chunk, hw);
            }
        }
    }

    fn mov_reg(&mut self, rd: u32, rm: u32) {
        debug_assert_ne!(rd, SP);
        debug_assert_ne!(rm, SP);
        self.emit(0xAA00_03E0 | ((rm & 31) << 16) | (rd & 31));
    }

    fn add_imm(&mut self, rd: u32, rn: u32, imm12: u16) {
        self.emit(0x9100_0000 | (((imm12 as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31));
    }

    fn add_imm_lsl12(&mut self, rd: u32, rn: u32, imm12: u16) {
        self.emit(0x9140_0000 | (((imm12 as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31));
    }

    fn sub_imm(&mut self, rd: u32, rn: u32, imm12: u16) {
        self.emit(0xD100_0000 | (((imm12 as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31));
    }

    fn subs_imm(&mut self, rd: u32, rn: u32, imm12: u16) {
        self.emit(0xF100_0000 | (((imm12 as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31));
    }

    fn add_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        self.emit(0x8B00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }

    fn sub_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        self.emit(0xCB00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }

    fn cmp_reg(&mut self, rn: u32, rm: u32) {
        self.emit(0xEB00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | XZR);
    }

    fn mul(&mut self, rd: u32, rn: u32, rm: u32) {
        self.emit(0x9B00_7C00 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }

    fn udiv(&mut self, rd: u32, rn: u32, rm: u32) {
        self.emit(0x9AC0_0800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }

    fn msub(&mut self, rd: u32, rn: u32, rm: u32, ra: u32) {
        self.emit(
            0x9B00_8000 | ((rm & 31) << 16) | ((ra & 31) << 10) | ((rn & 31) << 5) | (rd & 31),
        );
    }

    fn and_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        self.emit(0x8A00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }

    fn eor_reg(&mut self, rd: u32, rn: u32, rm: u32) {
        self.emit(0xCA00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31));
    }

    fn lsl_imm(&mut self, rd: u32, rn: u32, shift: u32) {
        debug_assert!((1..=63).contains(&shift));
        let immr = (64 - shift) & 63;
        let imms = 63 - shift;
        self.emit(0xD340_0000 | (immr << 16) | (imms << 10) | ((rn & 31) << 5) | (rd & 31));
    }

    fn lsr_imm(&mut self, rd: u32, rn: u32, shift: u32) {
        debug_assert!((1..=63).contains(&shift));
        self.emit(0xD340_FC00 | ((shift & 63) << 16) | ((rn & 31) << 5) | (rd & 31));
    }

    fn ldr_x(&mut self, rt: u32, rn: u32, byte_off: u16) {
        debug_assert_eq!(byte_off % 8, 0);
        self.emit(
            0xF940_0000 | ((((byte_off / 8) as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31),
        );
    }

    fn str_x(&mut self, rt: u32, rn: u32, byte_off: u16) {
        debug_assert_eq!(byte_off % 8, 0);
        self.emit(
            0xF900_0000 | ((((byte_off / 8) as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31),
        );
    }

    fn ldr_w(&mut self, rt: u32, rn: u32, byte_off: u16) {
        debug_assert_eq!(byte_off % 4, 0);
        self.emit(
            0xB940_0000 | ((((byte_off / 4) as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31),
        );
    }

    fn strb(&mut self, rt: u32, rn: u32, byte_off: u16) {
        self.emit(0x3900_0000 | (((byte_off as u32) & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31));
    }

    fn svc0(&mut self) {
        self.emit(0xD400_0001);
    }

    fn b_to(&mut self, target_idx: usize) {
        let rel = (target_idx as isize) - (self.pos() as isize);
        self.emit(0x1400_0000 | ((rel as i32 as u32) & 0x03FF_FFFF));
    }

    fn b_cond_to(&mut self, cond: u32, target_idx: usize) {
        let rel = (target_idx as isize) - (self.pos() as isize);
        self.emit(0x5400_0000 | (((rel as i32 as u32) & 0x7_FFFF) << 5) | (cond & 0xF));
    }

    fn patch_b_cond(&mut self, at_idx: usize, cond: u32, target_idx: usize) {
        let rel = (target_idx as isize) - (at_idx as isize);
        self.insns[at_idx] = 0x5400_0000 | (((rel as i32 as u32) & 0x7_FFFF) << 5) | (cond & 0xF);
    }

    fn cbnz_to(&mut self, rt: u32, target_idx: usize) {
        let rel = (target_idx as isize) - (self.pos() as isize);
        self.emit(0xB500_0000 | (((rel as i32 as u32) & 0x7_FFFF) << 5) | (rt & 31));
    }

    /// Read `CLOCK_MONOTONIC` nanoseconds into `dst_reg` (callee-saved safe, uses `[sp+0..16]`).
    fn emit_clock_monotonic_ns(&mut self, dst_reg: u32) {
        self.movz(0, 1, 0); // CLOCK_MONOTONIC = 1
        self.add_imm(1, SP, 0); // &timespec at sp+0
        self.movz(8, SYS_CLOCK_GETTIME, 0);
        self.svc0();
        self.ldr_x(9, SP, 0); // tv_sec
        self.ldr_x(10, SP, 8); // tv_nsec
        self.mov_u64(11, 1_000_000_000);
        self.mul(9, 9, 11);
        self.add_reg(dst_reg, 9, 10);
    }

    /// Format unsigned 64-bit `val_reg` as decimal ASCII + `sep` byte and write to stdout (`fd=1`).
    /// Uses stack scratch `[sp+64..sp+96]`. Preserves `x19..x28`.
    fn emit_print_u64(&mut self, val_reg: u32, sep: u8) {
        self.mov_reg(9, val_reg);
        self.add_imm(10, SP, 95);
        self.movz(11, sep as u16, 0);
        self.strb(11, 10, 0);
        self.movz(12, 10, 0);

        let loop_idx = self.pos();
        self.udiv(13, 9, 12); // q = x9 / 10
        self.msub(14, 13, 12, 9); // r = x9 - q * 10
        self.add_imm(14, 14, b'0' as u16);
        self.sub_imm(10, 10, 1);
        self.strb(14, 10, 0);
        self.mov_reg(9, 13);
        self.cbnz_to(9, loop_idx);

        self.add_imm(11, SP, 96);
        self.sub_reg(2, 11, 10); // len = (sp + 96) - ptr
        self.mov_reg(1, 10); // buf
        self.movz(0, 1, 0); // stdout fd = 1
        self.movz(8, SYS_WRITE, 0);
        self.svc0();
    }

    fn emit_exit(&mut self, code: u16) {
        self.movz(0, code, 0);
        self.movz(8, SYS_EXIT_GROUP, 0);
        self.svc0();
    }

    /// Wrap assembled AArch64 machine code into a minimal static ELF64 executable (`PT_LOAD` RX).
    fn finish_elf64(&self) -> Vec<u8> {
        const BASE_VA: u64 = 0x0040_0000;
        const EHDR_SIZE: usize = 64;
        const PHDR_SIZE: usize = 56;
        const CODE_OFF: usize = EHDR_SIZE + PHDR_SIZE; // 120 bytes (8-byte aligned)
        let total_size = CODE_OFF + self.insns.len() * 4;
        let entry_va = BASE_VA + CODE_OFF as u64;

        let mut buf = Vec::with_capacity(total_size);
        // ELF64 header (64 bytes)
        buf.extend_from_slice(&[
            0x7F, b'E', b'L', b'F', // e_ident[0..4]
            2,    // ELFCLASS64
            1,    // ELFDATA2LSB
            1,    // EV_CURRENT
            0,    // ELFOSABI_NONE
            0, 0, 0, 0, 0, 0, 0, 0, // padding
        ]);
        buf.extend_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
        buf.extend_from_slice(&183u16.to_le_bytes()); // e_machine = EM_AARCH64
        buf.extend_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT
        buf.extend_from_slice(&entry_va.to_le_bytes()); // e_entry
        buf.extend_from_slice(&(EHDR_SIZE as u64).to_le_bytes()); // e_phoff
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
        buf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        buf.extend_from_slice(&(EHDR_SIZE as u16).to_le_bytes()); // e_ehsize
        buf.extend_from_slice(&(PHDR_SIZE as u16).to_le_bytes()); // e_phentsize
        buf.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
        buf.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
        buf.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
        buf.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
        debug_assert_eq!(buf.len(), EHDR_SIZE);

        // ELF64 Program header (56 bytes): PT_LOAD PF_R|PF_X
        buf.extend_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        buf.extend_from_slice(&5u32.to_le_bytes()); // p_flags = PF_R | PF_X
        buf.extend_from_slice(&0u64.to_le_bytes()); // p_offset
        buf.extend_from_slice(&BASE_VA.to_le_bytes()); // p_vaddr
        buf.extend_from_slice(&BASE_VA.to_le_bytes()); // p_paddr
        buf.extend_from_slice(&(total_size as u64).to_le_bytes()); // p_filesz
        buf.extend_from_slice(&(total_size as u64).to_le_bytes()); // p_memsz
        buf.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
        debug_assert_eq!(buf.len(), CODE_OFF);

        for &w in &self.insns {
            buf.extend_from_slice(&w.to_le_bytes());
        }
        buf
    }
}

/// Build static AArch64 ELF measuring `iters` iterations of `SYS_getpid`. Prints elapsed ns.
fn build_elf_getpid(iters: u64) -> Vec<u8> {
    let mut a = A64Asm::new();
    a.sub_imm(SP, SP, 128);
    a.emit_clock_monotonic_ns(19); // x19 = t0
    a.mov_u64(20, iters);
    let lp = a.pos();
    a.movz(8, SYS_GETPID, 0);
    a.svc0();
    a.subs_imm(20, 20, 1);
    a.b_cond_to(COND_NE, lp);
    a.emit_clock_monotonic_ns(21); // x21 = t1
    a.sub_reg(22, 21, 19);
    a.emit_print_u64(22, b'\n');
    a.emit_exit(0);
    a.finish_elf64()
}

/// Build static AArch64 ELF measuring `iters` iterations of `SYS_clock_gettime(CLOCK_MONOTONIC)`.
fn build_elf_clock_gettime(iters: u64) -> Vec<u8> {
    let mut a = A64Asm::new();
    a.sub_imm(SP, SP, 128);
    a.emit_clock_monotonic_ns(19);
    a.mov_u64(20, iters);
    a.add_imm(23, SP, 32); // &ts_tmp
    let lp = a.pos();
    a.movz(0, 1, 0); // CLOCK_MONOTONIC
    a.mov_reg(1, 23);
    a.movz(8, SYS_CLOCK_GETTIME, 0);
    a.svc0();
    a.subs_imm(20, 20, 1);
    a.b_cond_to(COND_NE, lp);
    a.emit_clock_monotonic_ns(21);
    a.sub_reg(22, 21, 19);
    a.emit_print_u64(22, b'\n');
    a.emit_exit(0);
    a.finish_elf64()
}

/// Build static AArch64 ELF measuring `iters` 1-byte `write` + `read` round-trips over `pipe2`.
fn build_elf_pipe_pingpong(iters: u64) -> Vec<u8> {
    let mut a = A64Asm::new();
    a.sub_imm(SP, SP, 128);
    // pipe2(sp + 32, 0)
    a.add_imm(0, SP, 32);
    a.movz(1, 0, 0);
    a.movz(8, SYS_PIPE2, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    let err_br = a.pos();
    a.emit(0); // placeholder b.lt err

    a.ldr_w(23, SP, 32); // x23 = rfd
    a.ldr_w(24, SP, 36); // x24 = wfd
    a.movz(9, b'X' as u16, 0);
    a.strb(9, SP, 48); // byte payload at sp+48

    a.emit_clock_monotonic_ns(19);
    a.mov_u64(20, iters);
    a.add_imm(25, SP, 48); // buf ptr

    let lp = a.pos();
    // write(wfd, buf, 1)
    a.mov_reg(0, 24);
    a.mov_reg(1, 25);
    a.movz(2, 1, 0);
    a.movz(8, SYS_WRITE, 0);
    a.svc0();
    // read(rfd, buf, 1)
    a.mov_reg(0, 23);
    a.mov_reg(1, 25);
    a.movz(2, 1, 0);
    a.movz(8, SYS_READ, 0);
    a.svc0();
    a.subs_imm(20, 20, 1);
    a.b_cond_to(COND_NE, lp);

    a.emit_clock_monotonic_ns(21);
    // close(rfd), close(wfd)
    a.mov_reg(0, 23);
    a.movz(8, SYS_CLOSE, 0);
    a.svc0();
    a.mov_reg(0, 24);
    a.movz(8, SYS_CLOSE, 0);
    a.svc0();

    a.sub_reg(22, 21, 19);
    a.emit_print_u64(22, b'\n');
    a.emit_exit(0);

    let err_lbl = a.pos();
    a.patch_b_cond(err_br, COND_LT, err_lbl);
    a.emit_exit(11);
    a.finish_elf64()
}

/// Build static AArch64 ELF measuring `rounds` × (`mmap(map_bytes)` + 4 KiB page-fault touch + `munmap`).
fn build_elf_mmap_fault(rounds: u64, map_bytes: u64) -> Vec<u8> {
    debug_assert_eq!(map_bytes % 4096, 0);
    let mut a = A64Asm::new();
    a.sub_imm(SP, SP, 128);
    a.emit_clock_monotonic_ns(19);
    a.mov_u64(20, rounds);
    a.mov_u64(21, map_bytes);

    let mut err_branches = Vec::new();
    let outer = a.pos();
    // mmap(0, map_bytes, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)
    a.movz(0, 0, 0);
    a.mov_reg(1, 21);
    a.movz(2, 3, 0);
    a.movz(3, 0x22, 0);
    a.movn(4, 0, 0); // -1
    a.movz(5, 0, 0);
    a.movz(8, SYS_MMAP, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0); // b.lt err
    a.mov_reg(23, 0); // base addr
    a.add_reg(24, 23, 21); // end addr
    a.mov_reg(25, 23); // cursor

    let inner = a.pos();
    a.str_x(25, 25, 0); // touch page -> demand-zero fault
    a.add_imm_lsl12(25, 25, 1); // cursor += 4096
    a.cmp_reg(25, 24);
    a.b_cond_to(COND_LO, inner);

    // munmap(base, map_bytes)
    a.mov_reg(0, 23);
    a.mov_reg(1, 21);
    a.movz(8, SYS_MUNMAP, 0);
    a.svc0();

    a.subs_imm(20, 20, 1);
    a.b_cond_to(COND_NE, outer);

    a.emit_clock_monotonic_ns(22);
    a.sub_reg(26, 22, 19);
    a.emit_print_u64(26, b'\n');
    a.emit_exit(0);

    let err_lbl = a.pos();
    for br in err_branches {
        a.patch_b_cond(br, COND_LT, err_lbl);
    }
    a.emit_exit(12);
    a.finish_elf64()
}

/// Build static AArch64 ELF measuring sequential `chunk_bytes * chunks` non-zero `pwrite64` +
/// `fsync` (and optional `pread64` when `mode == 1`) on `fd = 3`, avoiding `/dev/urandom` CPU noise.
/// Prints elapsed ns.
fn build_elf_disk_seq_io(chunks: u64, chunk_bytes: u64, is_read: bool) -> Vec<u8> {
    debug_assert_eq!(chunk_bytes % 4096, 0);
    let mut a = A64Asm::new();
    a.sub_imm(SP, SP, 128);
    let mut err_branches = Vec::new();

    // Allocate chunk_bytes buffer via mmap
    a.movz(0, 0, 0);
    a.mov_u64(1, chunk_bytes);
    a.movz(2, 3, 0);
    a.movz(3, 0x22, 0);
    a.movn(4, 0, 0);
    a.movz(5, 0, 0);
    a.movz(8, SYS_MMAP, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.mov_reg(19, 0); // x19 = buf
    a.mov_u64(20, chunk_bytes); // x20 = chunk_bytes

    // Pre-fill buffer with non-zero bytes so SqliteCowDisk cannot zero-elide blocks.
    a.mov_u64(9, 0xCAFE_BABE_DEAD_BEEF);
    a.mov_reg(10, 19);
    a.add_reg(11, 19, 20);
    let fill_lp = a.pos();
    a.str_x(9, 10, 0);
    a.add_imm(10, 10, 8);
    a.cmp_reg(10, 11);
    a.b_cond_to(COND_LO, fill_lp);

    a.emit_clock_monotonic_ns(21); // t0
    a.mov_u64(22, chunks); // counter
    a.movz(23, 0, 0); // file offset
    let io_lp = a.pos();
    if !is_read {
        a.str_x(23, 19, 0); // distinct offset tag per chunk
    }
    a.movz(0, 3, 0); // fd = 3
    a.mov_reg(1, 19); // buf
    a.mov_reg(2, 20); // len = chunk_bytes
    a.mov_reg(3, 23); // offset
    a.movz(8, if is_read { SYS_PREAD64 } else { SYS_PWRITE64 }, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.add_reg(23, 23, 20);
    a.subs_imm(22, 22, 1);
    a.b_cond_to(COND_NE, io_lp);

    if !is_read {
        a.movz(0, 3, 0);
        a.movz(8, SYS_FSYNC, 0);
        a.svc0();
        a.subs_imm(XZR, 0, 0);
        err_branches.push(a.pos());
        a.emit(0);
    }

    a.emit_clock_monotonic_ns(24); // t1
    a.sub_reg(25, 24, 21);
    a.emit_print_u64(25, b'\n');
    a.emit_exit(0);

    let err_lbl = a.pos();
    for br in err_branches {
        a.patch_b_cond(br, COND_LT, err_lbl);
    }
    a.emit_exit(14);
    a.finish_elf64()
}

/// Build static AArch64 ELF measuring random 4 KiB `pwrite64`, `fsync`, and `pread64` on `fd = 3`.
///
/// Expects `fd = 3` open on a file of at least `num_blocks * 4096` bytes (`num_blocks` power of 2).
/// Prints: `<total_write_ns> <max_write_ns> <fsync_ns> <total_read_ns>\n`
fn build_elf_disk_rand_rw(num_blocks: u64, ops: u64) -> Vec<u8> {
    debug_assert!(num_blocks.is_power_of_two());
    let mask = num_blocks - 1;
    let mut a = A64Asm::new();
    a.sub_imm(SP, SP, 128);

    let mut err_branches = Vec::new();
    // Allocate 4 KiB buffer via mmap(0, 4096, RW, PRIVATE|ANON, -1, 0)
    a.movz(0, 0, 0);
    a.mov_u64(1, 4096);
    a.movz(2, 3, 0);
    a.movz(3, 0x22, 0);
    a.movn(4, 0, 0);
    a.movz(5, 0, 0);
    a.movz(8, SYS_MMAP, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.mov_reg(19, 0); // x19 = 4 KiB buf

    // Fill 4 KiB buffer with non-zero pattern so sparse disks store real blocks.
    a.mov_u64(9, 0x5A5A_A5A5_1234_5678);
    a.mov_reg(10, 19);
    a.add_imm_lsl12(11, 19, 1);
    let fill_lp = a.pos();
    a.str_x(9, 10, 0);
    a.add_imm(10, 10, 8);
    a.cmp_reg(10, 11);
    a.b_cond_to(COND_LO, fill_lp);

    // Phase 1: Random 4 KiB pwrite64 on fd=3, tracking total ns (x22) and max single op ns (x23).
    a.mov_u64(20, 0x9E37_79B9_7F4A_7C15); // x20 = PRNG state
    a.mov_u64(21, ops); // x21 = counter
    a.movz(22, 0, 0); // x22 = total_write_ns
    a.movz(23, 0, 0); // x23 = max_write_ns
    a.mov_u64(24, mask); // x24 = block_mask

    let wr_lp = a.pos();
    // xorshift64(x20)
    a.lsl_imm(9, 20, 13);
    a.eor_reg(20, 20, 9);
    a.lsr_imm(9, 20, 7);
    a.eor_reg(20, 20, 9);
    a.lsl_imm(9, 20, 17);
    a.eor_reg(20, 20, 9);

    a.str_x(20, 19, 0); // unique payload per write
    a.and_reg(25, 20, 24); // block index
    a.lsl_imm(25, 25, 12); // byte offset = idx * 4096

    a.emit_clock_monotonic_ns(26); // t_start
    // pwrite64(fd=3, buf=x19, count=4096, offset=x25)
    a.movz(0, 3, 0);
    a.mov_reg(1, 19);
    a.mov_u64(2, 4096);
    a.mov_reg(3, 25);
    a.movz(8, SYS_PWRITE64, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.emit_clock_monotonic_ns(27); // t_end
    a.sub_reg(27, 27, 26); // delta_ns
    a.add_reg(22, 22, 27);
    a.cmp_reg(23, 27);
    let skip_max = a.pos();
    a.emit(0); // b.ge skip_max
    a.mov_reg(23, 27);
    let after_max = a.pos();
    a.patch_b_cond(skip_max, COND_GE, after_max);

    a.subs_imm(21, 21, 1);
    a.b_cond_to(COND_NE, wr_lp);

    // Phase 2: fsync(3) flush stall
    a.emit_clock_monotonic_ns(26);
    a.movz(0, 3, 0);
    a.movz(8, SYS_FSYNC, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.emit_clock_monotonic_ns(27);
    a.sub_reg(28, 27, 26); // x28 = fsync_ns

    // Phase 3: Random 4 KiB pread64 on fd=3
    a.mov_u64(20, 0x9E37_79B9_7F4A_7C15); // reset PRNG so we read back written blocks
    a.mov_u64(21, ops);
    a.emit_clock_monotonic_ns(26);
    let rd_lp = a.pos();
    a.lsl_imm(9, 20, 13);
    a.eor_reg(20, 20, 9);
    a.lsr_imm(9, 20, 7);
    a.eor_reg(20, 20, 9);
    a.lsl_imm(9, 20, 17);
    a.eor_reg(20, 20, 9);
    a.and_reg(25, 20, 24);
    a.lsl_imm(25, 25, 12);

    a.movz(0, 3, 0);
    a.mov_reg(1, 19);
    a.mov_u64(2, 4096);
    a.mov_reg(3, 25);
    a.movz(8, SYS_PREAD64, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.subs_imm(21, 21, 1);
    a.b_cond_to(COND_NE, rd_lp);
    a.emit_clock_monotonic_ns(27);
    a.sub_reg(27, 27, 26); // x27 = total_read_ns

    // Print: "<total_write_ns> <max_write_ns> <fsync_ns> <total_read_ns>\n"
    a.emit_print_u64(22, b' ');
    a.emit_print_u64(23, b' ');
    a.emit_print_u64(28, b' ');
    a.emit_print_u64(27, b'\n');
    a.emit_exit(0);

    let err_lbl = a.pos();
    for br in err_branches {
        a.patch_b_cond(br, COND_LT, err_lbl);
    }
    a.emit_exit(13);
    a.finish_elf64()
}

/// Build static AArch64 ELF that connects over TCP to SLiRP host loopback alias `10.0.2.2:<port>`,
/// sends `GET /16m HTTP/1.0\r\n\r\n`, drains the full response in 64 KiB `read(2)` calls, and
/// prints `<total_bytes> <elapsed_ns>\n`. Works identically in BusyBox and Debian without `curl`/`wget`.
fn build_elf_http_rx_16m(port: u16) -> Vec<u8> {
    let mut a = A64Asm::new();
    a.sub_imm(SP, SP, 128);
    let mut err_branches = Vec::new();

    // Allocate 64 KiB RX buffer via mmap(0, 65536, RW, PRIVATE|ANON, -1, 0)
    a.movz(0, 0, 0);
    a.mov_u64(1, 65_536);
    a.movz(2, 3, 0);
    a.movz(3, 0x22, 0);
    a.movn(4, 0, 0);
    a.movz(5, 0, 0);
    a.movz(8, SYS_MMAP, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.mov_reg(19, 0); // x19 = 64 KiB rx_buf

    // socket(AF_INET=2, SOCK_STREAM=1, 0)
    a.movz(0, 2, 0);
    a.movz(1, 1, 0);
    a.movz(2, 0, 0);
    a.movz(8, SYS_SOCKET, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.mov_reg(20, 0); // x20 = sockfd

    // sockaddr_in at [sp+16..sp+32]: AF_INET(2), htons(port), 10.0.2.2, zero pad
    let sa_word0 = u64::from_le_bytes([
        2,
        0,
        (port >> 8) as u8,
        (port & 0xFF) as u8,
        10,
        0,
        2,
        2,
    ]);
    a.mov_u64(9, sa_word0);
    a.str_x(9, SP, 16);
    a.movz(9, 0, 0);
    a.str_x(9, SP, 24);

    // HTTP/1.0 GET request at [sp+32..sp+56] (21 bytes)
    let req: &[u8; 24] = b"GET /16m HTTP/1.0\r\n\r\n\0\0\0";
    let w0 = u64::from_le_bytes(req[0..8].try_into().unwrap());
    let w1 = u64::from_le_bytes(req[8..16].try_into().unwrap());
    let w2 = u64::from_le_bytes(req[16..24].try_into().unwrap());
    a.mov_u64(9, w0);
    a.str_x(9, SP, 32);
    a.mov_u64(9, w1);
    a.str_x(9, SP, 40);
    a.mov_u64(9, w2);
    a.str_x(9, SP, 48);

    // Start monotonic timer before connect + GET + full 16 MiB RX drain
    a.emit_clock_monotonic_ns(21); // x21 = t0

    // connect(x20, sp+16, 16)
    a.mov_reg(0, 20);
    a.add_imm(1, SP, 16);
    a.movz(2, 16, 0);
    a.movz(8, SYS_CONNECT, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);

    // write(x20, sp+32, 21)
    a.mov_reg(0, 20);
    a.add_imm(1, SP, 32);
    a.movz(2, 21, 0);
    a.movz(8, SYS_WRITE, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);

    // Read loop in 64 KiB chunks until EOF (0) or error (< 0)
    a.movz(22, 0, 0); // x22 = total_bytes
    a.mov_u64(23, 65_536);
    let rd_lp = a.pos();
    a.mov_reg(0, 20);
    a.mov_reg(1, 19);
    a.mov_reg(2, 23);
    a.movz(8, SYS_READ, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    let done_br = a.pos();
    a.emit(0); // b.le rd_done
    a.add_reg(22, 22, 0);
    a.b_to(rd_lp);

    let rd_done = a.pos();
    a.patch_b_cond(done_br, COND_LE, rd_done);
    // Check for negative errno on read(2)
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);

    a.emit_clock_monotonic_ns(24); // x24 = t1

    // close(x20)
    a.mov_reg(0, 20);
    a.movz(8, SYS_CLOSE, 0);
    a.svc0();

    a.sub_reg(25, 24, 21); // elapsed_ns
    a.emit_print_u64(22, b' ');
    a.emit_print_u64(25, b'\n');
    a.emit_exit(0);

    let err_lbl = a.pos();
    for br in err_branches {
        a.patch_b_cond(br, COND_LT, err_lbl);
    }
    a.emit_exit(15);
    a.finish_elf64()
}

/// Build static AArch64 ELF that connects over TCP to SLiRP host loopback alias `10.0.2.2:<port>`,
/// sends a 48-byte HTTP/1.0 POST header followed by 16 MiB payload in 256 KiB `write(2)` calls
/// (exercising Linux 7.4 `kwnet` 64 KiB TX TSO/GSO), half-closes (`SHUT_WR`), drains the host's
/// HTTP response until EOF, and prints `<payload_bytes_sent> <elapsed_ns>\n`.
fn build_elf_http_tx_16m(port: u16) -> Vec<u8> {
    const PAYLOAD_BYTES: u64 = 16 * 1024 * 1024;
    const CHUNK_BYTES: u64 = 256 * 1024;

    let mut a = A64Asm::new();
    a.sub_imm(SP, SP, 192);
    let mut err_branches = Vec::new();

    // Allocate 256 KiB TX buffer via mmap(0, 262144, RW, PRIVATE|ANON, -1, 0)
    a.movz(0, 0, 0);
    a.mov_u64(1, CHUNK_BYTES);
    a.movz(2, 3, 0);
    a.movz(3, 0x22, 0);
    a.movn(4, 0, 0);
    a.movz(5, 0, 0);
    a.movz(8, SYS_MMAP, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.mov_reg(19, 0); // x19 = 256 KiB tx_buf

    // Pre-fill TX buffer with non-zero bytes so all pages are faulted in before timing.
    a.mov_u64(9, 0x5A5A_A5A5_5A5A_A5A5);
    a.mov_reg(10, 19);
    a.mov_u64(11, CHUNK_BYTES);
    a.add_reg(11, 19, 11);
    let fill_lp = a.pos();
    a.str_x(9, 10, 0);
    a.add_imm(10, 10, 8);
    a.cmp_reg(10, 11);
    a.b_cond_to(COND_LO, fill_lp);

    // socket(AF_INET=2, SOCK_STREAM=1, 0)
    a.movz(0, 2, 0);
    a.movz(1, 1, 0);
    a.movz(2, 0, 0);
    a.movz(8, SYS_SOCKET, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.mov_reg(20, 0); // x20 = sockfd

    // sockaddr_in at [sp+16..sp+32]: AF_INET(2), htons(port), 10.0.2.2, zero pad
    let sa_word0 = u64::from_le_bytes([
        2,
        0,
        (port >> 8) as u8,
        (port & 0xFF) as u8,
        10,
        0,
        2,
        2,
    ]);
    a.mov_u64(9, sa_word0);
    a.str_x(9, SP, 16);
    a.movz(9, 0, 0);
    a.str_x(9, SP, 24);

    // 48-byte HTTP/1.0 POST header at [sp+112..sp+160]
    let hdr: &[u8; 48] = b"POST /16m HTTP/1.0\r\nContent-Length: 16777216\r\n\r\n";
    for (i, chunk) in hdr.chunks_exact(8).enumerate() {
        let w = u64::from_le_bytes(chunk.try_into().unwrap());
        a.mov_u64(9, w);
        a.str_x(9, SP, 112 + (i as u16) * 8);
    }

    // Start monotonic timer before connect + POST header + 16 MiB TX + SHUT_WR + 200 OK drain
    a.emit_clock_monotonic_ns(21); // x21 = t0

    // connect(x20, sp+16, 16)
    a.mov_reg(0, 20);
    a.add_imm(1, SP, 16);
    a.movz(2, 16, 0);
    a.movz(8, SYS_CONNECT, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);

    // Write 48-byte POST header (loop in case of short write)
    a.add_imm(22, SP, 112); // ptr
    a.movz(23, 48, 0); // rem
    let hdr_lp = a.pos();
    a.mov_reg(0, 20);
    a.mov_reg(1, 22);
    a.mov_reg(2, 23);
    a.movz(8, SYS_WRITE, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    let hdr_err = a.pos();
    a.emit(0); // b.le err
    a.add_reg(22, 22, 0);
    a.sub_reg(23, 23, 0);
    a.cbnz_to(23, hdr_lp);

    // Write 16 MiB payload in up to 256 KiB chunks
    a.mov_u64(22, PAYLOAD_BYTES); // x22 = remaining
    a.movz(23, 0, 0); // x23 = total_sent
    a.mov_u64(24, CHUNK_BYTES); // x24 = chunk_cap
    let wr_lp = a.pos();
    a.mov_reg(2, 24);
    a.cmp_reg(22, 24);
    let keep_cap = a.pos();
    a.emit(0); // b.ge keep_cap_done
    a.mov_reg(2, 22);
    let keep_cap_done = a.pos();
    a.patch_b_cond(keep_cap, COND_GE, keep_cap_done);

    a.mov_reg(0, 20);
    a.mov_reg(1, 19);
    a.movz(8, SYS_WRITE, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    let wr_err = a.pos();
    a.emit(0); // b.le err
    a.add_reg(23, 23, 0);
    a.sub_reg(22, 22, 0);
    a.cbnz_to(22, wr_lp);

    // shutdown(x20, SHUT_WR=1)
    a.mov_reg(0, 20);
    a.movz(1, 1, 0);
    a.movz(8, SYS_SHUTDOWN, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);

    // Drain host HTTP 200 OK response until EOF (guarantees full 16 MiB arrived at host)
    let rd_lp = a.pos();
    a.mov_reg(0, 20);
    a.mov_reg(1, 19);
    a.movz(2, 4096, 0);
    a.movz(8, SYS_READ, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    let rd_done_br = a.pos();
    a.emit(0); // b.le rd_done
    a.b_to(rd_lp);

    let rd_done = a.pos();
    a.patch_b_cond(rd_done_br, COND_LE, rd_done);
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);

    a.emit_clock_monotonic_ns(25); // x25 = t1

    // close(x20)
    a.mov_reg(0, 20);
    a.movz(8, SYS_CLOSE, 0);
    a.svc0();

    a.sub_reg(26, 25, 21); // elapsed_ns
    a.emit_print_u64(23, b' '); // payload_bytes_sent
    a.emit_print_u64(26, b'\n'); // elapsed_ns
    a.emit_exit(0);

    let err_lbl = a.pos();
    for br in err_branches {
        a.patch_b_cond(br, COND_LT, err_lbl);
    }
    a.patch_b_cond(hdr_err, COND_LE, err_lbl);
    a.patch_b_cond(wr_err, COND_LE, err_lbl);
    a.emit_exit(16);
    a.finish_elf64()
}

/// Build static AArch64 ELF that opens `/work/cfr_src.bin` (`O_RDONLY`) and `/work/cfr_dst.bin`
/// (`O_WRONLY|O_CREAT|O_TRUNC`, `0o644`), invokes Linux AArch64 `SYS_copy_file_range` (`285`)
/// in a loop until all `total_bytes` are copied (exercising 9P `P9_TCOPY_FILE_RANGE = 80` O(1)
/// CAS reflink), closes both fds, and prints `<copied_bytes> <cfr_calls> <elapsed_ns>\n`.
fn build_elf_copy_file_range_16m(total_bytes: u64) -> Vec<u8> {
    let mut a = A64Asm::new();
    a.sub_imm(SP, SP, 192);
    let mut err_branches = Vec::new();

    // "/work/cfr_src.bin\0" (24 bytes padded) at [sp+112..sp+136]
    let src_path: &[u8; 24] = b"/work/cfr_src.bin\0\0\0\0\0\0\0";
    for (i, chunk) in src_path.chunks_exact(8).enumerate() {
        let w = u64::from_le_bytes(chunk.try_into().unwrap());
        a.mov_u64(9, w);
        a.str_x(9, SP, 112 + (i as u16) * 8);
    }

    // "/work/cfr_dst.bin\0" (24 bytes padded) at [sp+144..sp+168]
    let dst_path: &[u8; 24] = b"/work/cfr_dst.bin\0\0\0\0\0\0\0";
    for (i, chunk) in dst_path.chunks_exact(8).enumerate() {
        let w = u64::from_le_bytes(chunk.try_into().unwrap());
        a.mov_u64(9, w);
        a.str_x(9, SP, 144 + (i as u16) * 8);
    }

    // openat(AT_FDCWD=-100, "/work/cfr_src.bin", O_RDONLY=0, 0)
    a.movn(0, 99, 0); // ~99 == -100 == AT_FDCWD
    a.add_imm(1, SP, 112);
    a.movz(2, 0, 0); // O_RDONLY
    a.movz(3, 0, 0);
    a.movz(8, SYS_OPENAT, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.mov_reg(19, 0); // x19 = src_fd

    // openat(AT_FDCWD=-100, "/work/cfr_dst.bin", O_WRONLY|O_CREAT|O_TRUNC=0x241, 0o644)
    a.movn(0, 99, 0); // AT_FDCWD
    a.add_imm(1, SP, 144);
    a.movz(2, 0x0241, 0);
    a.movz(3, 0o644, 0);
    a.movz(8, SYS_OPENAT, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);
    a.mov_reg(20, 0); // x20 = dst_fd

    // Time the SYS_copy_file_range loop
    a.emit_clock_monotonic_ns(21); // x21 = t0
    a.mov_u64(22, total_bytes); // x22 = remaining
    a.movz(23, 0, 0); // x23 = total_copied
    a.movz(24, 0, 0); // x24 = cfr_calls

    let cfr_lp = a.pos();
    // copy_file_range(src_fd, NULL, dst_fd, NULL, remaining, 0)
    a.mov_reg(0, 19);
    a.movz(1, 0, 0);
    a.mov_reg(2, 20);
    a.movz(3, 0, 0);
    a.mov_reg(4, 22);
    a.movz(5, 0, 0);
    a.movz(8, SYS_COPY_FILE_RANGE, 0);
    a.svc0();
    a.subs_imm(XZR, 0, 0);
    let cfr_done_br = a.pos();
    a.emit(0); // b.le cfr_done
    a.add_imm(24, 24, 1);
    a.add_reg(23, 23, 0);
    a.sub_reg(22, 22, 0);
    a.cbnz_to(22, cfr_lp);

    let cfr_done = a.pos();
    a.patch_b_cond(cfr_done_br, COND_LE, cfr_done);
    // Reject negative errno from copy_file_range
    a.subs_imm(XZR, 0, 0);
    err_branches.push(a.pos());
    a.emit(0);

    a.emit_clock_monotonic_ns(25); // x25 = t1

    // close(src_fd), close(dst_fd)
    a.mov_reg(0, 19);
    a.movz(8, SYS_CLOSE, 0);
    a.svc0();
    a.mov_reg(0, 20);
    a.movz(8, SYS_CLOSE, 0);
    a.svc0();

    a.sub_reg(26, 25, 21); // elapsed_ns
    a.emit_print_u64(23, b' '); // total_copied
    a.emit_print_u64(24, b' '); // cfr_calls
    a.emit_print_u64(26, b'\n'); // elapsed_ns
    a.emit_exit(0);

    let err_lbl = a.pos();
    for br in err_branches {
        a.patch_b_cond(br, COND_LT, err_lbl);
    }
    a.emit_exit(17);
    a.finish_elf64()
}

// =============================================================================
// Benchmark Result Schema (JSON + Markdown)
// =============================================================================

#[derive(Debug, Serialize)]
struct OsE2eBenchReport {
    schema_version: u32,
    host_os: String,
    host_arch: String,
    host_cpus: usize,
    wasmtime_version: String,
    bundle_path: String,
    bundle_bytes: u64,
    debian_erofs_path: Option<String>,
    boot_snapshot: BootSnapshotReport,
    command_kwtty: CommandKwttyReport,
    guest_syscalls: GuestSyscallReport,
    vfs_stage_mirror: Vec<VfsStageMirrorTreeReport>,
    guest_9p: Guest9pReport,
    sqlite_cow_disk: SqliteCowDiskReport,
    real_world_workloads: RealWorldWorkloadsReport,
    memory_footprint: MemoryFootprintReport,
}

#[derive(Debug, Serialize)]
struct BootSnapshotReport {
    aot_warmup_ms: f64,
    cold_boot_to_true_ms: f64,
    warm_cow_restore_ms: LatencyStats,
    multi_vm_4x_wall_ms: f64,
    multi_vm_4x_per_vm_ms: LatencyStats,
}

#[derive(Debug, Serialize)]
struct CommandKwttyReport {
    argv_true_ms: LatencyStats,
    shell_true_ms: LatencyStats,
    shell_echo_hi_ms: LatencyStats,
    burst_20x_total_ms: LatencyStats,
    burst_20x_per_cmd_ms: f64,
    stdin_64b_pipe_ms: LatencyStats,
    stdin_256k_pipe_ms: LatencyStats,
    stdin_256k_mib_per_s: f64,
}

#[derive(Debug, Serialize)]
struct SyscallBenchMetric {
    iterations: u64,
    guest_elapsed_ms: LatencyStats,
    wall_ms: LatencyStats,
    ops_per_sec: f64,
    us_per_op: f64,
}

#[derive(Debug, Serialize)]
struct GuestSyscallReport {
    getpid_50k: SyscallBenchMetric,
    clock_gettime_50k: SyscallBenchMetric,
    pipe_pingpong_10k: SyscallBenchMetric,
    mmap_4m_fault_8x: MmapFaultMetric,
    fork_exec_50x_true: SyscallBenchMetric,
    awk_200k_cold_ms: f64,
    awk_200k_warm_ms: f64,
    jit_delta: JitStatsDelta,
}

#[derive(Debug, Serialize)]
struct MmapFaultMetric {
    rounds: u64,
    total_pages: u64,
    total_mib: f64,
    guest_elapsed_ms: LatencyStats,
    wall_ms: LatencyStats,
    pages_per_sec: f64,
    mib_per_sec: f64,
}

#[derive(Debug, Serialize)]
struct JitStatsDelta {
    compiled_delta: u64,
    compile_ms_delta: f64,
    tier0_compiled: u64,
    tier1_upgraded: u64,
    cache_hits: u64,
    disk_cache_hits: u64,
}

#[derive(Debug, Serialize)]
struct VfsStageMirrorTreeReport {
    vfs_backend: String,
    file_count: usize,
    sync_out_cold_full_ms: f64,
    sync_out_noop_ms: LatencyStats,
    sync_out_delta_1file_ms: LatencyStats,
    sync_out_dirty_full_ms: LatencyStats,
    sync_in_noop_ms: LatencyStats,
    sync_in_delta_1file_ms: LatencyStats,
    sync_in_dirty_full_ms: LatencyStats,
}

#[derive(Debug, Serialize)]
struct P9CaseReport {
    wall_ms: f64,
    total_rpcs: u64,
    host_9p_ms: f64,
    vsock_write_ms: f64,
    us_per_rpc: f64,
    walk_count: u64,
    getattr_count: u64,
    lopen_count: u64,
    lcreate_count: u64,
    read_count: u64,
    write_count: u64,
    readdir_count: u64,
    clunk_count: u64,
    read_small_count: u64,
    mib_per_s: Option<f64>,
}

#[derive(Debug, Serialize)]
struct Guest9pReport {
    negotiated_msize: u32,
    mount_options: String,
    find_500_cold: P9CaseReport,
    find_500_warm: P9CaseReport,
    stat_500_cold: P9CaseReport,
    stat_500_warm: P9CaseReport,
    enoent_500_cold: P9CaseReport,
    enoent_500_warm: P9CaseReport,
    small_write_200: P9CaseReport,
    small_read_200: P9CaseReport,
    stream_read_4m: P9CaseReport,
    stream_write_4m: P9CaseReport,
}

#[derive(Debug, Serialize)]
struct SqliteCowDiskReport {
    status: String,
    debian_boot_ms: Option<f64>,
    seq_write_8m_ms: Option<f64>,
    seq_write_8m_mib_s: Option<f64>,
    seq_read_8m_ms: Option<f64>,
    seq_read_8m_mib_s: Option<f64>,
    rand_4k_write_512_ms: Option<f64>,
    rand_4k_write_iops: Option<f64>,
    rand_4k_max_write_stall_ms: Option<f64>,
    rand_4k_fsync_stall_ms: Option<f64>,
    rand_4k_read_512_ms: Option<f64>,
    rand_4k_read_iops: Option<f64>,
    vm_stop_flush_ms: Option<f64>,
    sqlite_file_kib: Option<f64>,
}

#[derive(Debug, Serialize)]
struct HttpRx16mReport {
    status: String,
    payload_mib: f64,
    bytes_received: Option<u64>,
    guest_elapsed_ms: Option<LatencyStats>,
    wall_ms: Option<LatencyStats>,
    throughput_mib_s: Option<f64>,
}

#[derive(Debug, Serialize)]
struct HttpTx16mReport {
    status: String,
    payload_mib: f64,
    bytes_sent: Option<u64>,
    host_bytes_received: Option<u64>,
    guest_elapsed_ms: Option<LatencyStats>,
    wall_ms: Option<LatencyStats>,
    throughput_mib_s: Option<f64>,
}

#[derive(Debug, Serialize)]
struct CopyFileRange16mReport {
    status: String,
    payload_mib: f64,
    cfr_bytes_copied: Option<u64>,
    cfr_syscalls: Option<u64>,
    cfr_guest_ms: Option<LatencyStats>,
    cfr_wall_ms: Option<LatencyStats>,
    cfr_effective_guest_mib_s: Option<f64>,
    cfr_effective_wall_mib_s: Option<f64>,
    cfr_total_rpcs: Option<u64>,
    cfr_copy_range_rpcs: Option<u64>,
    cfr_copy_range_bytes: Option<u64>,
    cfr_read_rpcs: Option<u64>,
    cfr_write_rpcs: Option<u64>,
    cfr_host_9p_ms: Option<f64>,
    cp_wall_ms: Option<LatencyStats>,
    cp_throughput_mib_s: Option<f64>,
    cp_total_rpcs: Option<u64>,
    cp_read_rpcs: Option<u64>,
    cp_write_rpcs: Option<u64>,
    cp_host_9p_ms: Option<f64>,
    speedup_wall_x: Option<f64>,
    rpc_reduction_x: Option<f64>,
}

#[derive(Debug, Serialize)]
struct TarWorkspaceReport {
    status: String,
    file_count: usize,
    archive_kib: Option<f64>,
    tar_create_ms: Option<f64>,
    tar_extract_ms: Option<f64>,
    tar_roundtrip_ms: Option<f64>,
}

#[derive(Debug, Serialize)]
struct PipelineBurstReport {
    status: String,
    find_sort_wc_ms: Option<LatencyStats>,
    grep_r_500_ms: Option<LatencyStats>,
    find_sort_awk_ms: Option<LatencyStats>,
}

#[derive(Debug, Serialize)]
struct DevToolWorkloadReport {
    tool: String,
    status: String,
    wall_ms: Option<f64>,
    detail: Option<String>,
}

#[derive(Debug, Serialize)]
struct RealWorldWorkloadsReport {
    http_rx_16m: HttpRx16mReport,
    http_tx_16m: HttpTx16mReport,
    copy_file_range_16m: CopyFileRange16mReport,
    tar_workspace_500: TarWorkspaceReport,
    shell_pipelines_500: PipelineBurstReport,
    debian_dev_tools: Vec<DevToolWorkloadReport>,
}

#[derive(Debug, Serialize)]
struct MemoryFootprintReport {
    samples: Vec<MemorySample>,
    single_vm_rss_delta_mib: f64,
    single_vm_phys_delta_mib: Option<f64>,
    per_extra_cow_vm_rss_mib: f64,
    per_extra_cow_vm_phys_mib: Option<f64>,
    peak_rss_mib: f64,
}

// =============================================================================
// Sandbox Helpers
// =============================================================================

fn make_req(command: OsCommand) -> OsExecRequest {
    OsExecRequest {
        command,
        cwd: Some("/work".to_string()),
        env: BTreeMap::new(),
        stdin: Vec::new(),
        timeout_ms: Some(120_000),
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

fn new_mem_work_vfs() -> SharedVfs {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    new_shared_vfs(Box::new(mem))
}

fn make_busybox_sandbox(
    bundle_path: PathBuf,
    vfs: SharedVfs,
    memory_mib: u32,
    cache_dir: PathBuf,
    rt: &tokio::runtime::Runtime,
) -> WasmOsSandbox {
    WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            bundle_path: Some(bundle_path),
            distro_path: None,
            distro_cache_dir: None,
            artifact_base_url: None,
            memory_mib: Some(memory_mib),
            cpus: Some(1),
            persist: Some(OsPersistSetting::Bool(false)),
            jit: true,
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
    .expect("construct busybox WasmOsSandbox")
}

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

fn populate_host_tree(root: &Path, dirs: usize, files_per_dir: usize) {
    fs::create_dir_all(root).unwrap();
    for d in 0..dirs {
        let dir = root.join(format!("dir_{d:02}"));
        fs::create_dir_all(&dir).unwrap();
        for f in 0..files_per_dir {
            let path = dir.join(format!("file_{f:02}.txt"));
            let content = format!(
                "dir={d:02} file={f:02} payload=nanocell_os_e2e_bench_0123456789abcdef\n"
            );
            fs::write(&path, content.as_bytes()).unwrap();
        }
    }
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
        + p.read_small_ns
        + p.other_ns;
    ns as f64 / 1e6
}

fn run_p9_case(sb: &WasmOsSandbox, label: &str, cmd: &str, mib: Option<f64>) -> P9CaseReport {
    sb.reset_p9_profile();
    let t0 = Instant::now();
    let out = sb
        .exec(make_req(OsCommand::Shell(cmd.to_string())), None)
        .unwrap_or_else(|e| panic!("9P case '{label}' exec error: {e}"));
    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        out.exit_code,
        0,
        "9P case '{label}' exited {}: stderr={}",
        out.exit_code,
        String::from_utf8_lossy(&out.stderr_bytes)
    );
    let p = sb.p9_profile_snapshot();
    let host_ms = p9_host_ms(&p);
    let vsock_ms = p.vsock_write_ns as f64 / 1e6;
    let us_per_rpc = if p.total_rpcs > 0 {
        (wall_ms * 1000.0) / (p.total_rpcs as f64)
    } else {
        0.0
    };
    P9CaseReport {
        wall_ms: round3(wall_ms),
        total_rpcs: p.total_rpcs,
        host_9p_ms: round3(host_ms),
        vsock_write_ms: round3(vsock_ms),
        us_per_rpc: round2(us_per_rpc),
        walk_count: p.walk_count,
        getattr_count: p.getattr_count,
        lopen_count: p.lopen_count,
        lcreate_count: p.lcreate_count,
        read_count: p.read_count,
        write_count: p.write_count,
        readdir_count: p.readdir_count,
        clunk_count: p.clunk_count,
        read_small_count: p.read_small_count,
        mib_per_s: mib.map(|m| round2(m / (wall_ms / 1000.0).max(1e-6))),
    }
}

// =============================================================================
// Section 4a: VfsStageMirror Benchmark (100-file & 500-file trees)
// =============================================================================

fn bench_vfs_stage_mirror(
    vfs_backend: &str,
    use_sqlite_wal: bool,
    dirs: usize,
    files_per_dir: usize,
    rounds: usize,
) -> VfsStageMirrorTreeReport {
    let file_count = dirs * files_per_dir;
    let _sqlite_tmp = if use_sqlite_wal {
        Some(tempfile::tempdir().unwrap())
    } else {
        None
    };
    let vfs: SharedVfs = if let Some(ref td) = _sqlite_tmp {
        let mut sv = SqliteVfs::new(SqliteVfsOptions {
            filename: Some(td.path().join("stage_bench.sqlite")),
            wal: Some(true),
            ..SqliteVfsOptions::default()
        })
        .expect("create SqliteVfs");
        sv.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        new_shared_vfs(Box::new(sv))
    } else {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        new_shared_vfs(Box::new(mem))
    };
    let base_payload = vec![b'M'; 1024];
    {
        let mut g = vfs.lock().unwrap();
        for d in 0..dirs {
            let dir_path = format!("/work/d{d:02}");
            g.mkdir(&dir_path, MkdirOptions { recursive: true, mode: None })
                .unwrap();
            for f in 0..files_per_dir {
                let p = format!("{dir_path}/f{f:02}.txt");
                let mut content = format!("d={d:02} f={f:02} ").into_bytes();
                content.extend_from_slice(&base_payload[content.len()..]);
                g.write_file(&p, &content, WriteFileOptions::default())
                    .unwrap();
            }
        }
    }
    let mut mirror = VfsStageMirror::new("/work").expect("create VfsStageMirror");

    // 1. Cold full sync_out
    let t0 = Instant::now();
    mirror.sync_out(&vfs).expect("cold sync_out");
    let sync_out_cold_full_ms = round3(t0.elapsed().as_secs_f64() * 1000.0);

    // 2. No-op sync_out (VFS unchanged)
    let mut out_noop = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let t = Instant::now();
        mirror.sync_out(&vfs).expect("noop sync_out");
        out_noop.push(t.elapsed().as_secs_f64() * 1000.0);
    }

    // 3. 1-file dirty delta sync_out
    let mut out_delta1 = Vec::with_capacity(rounds);
    for r in 0..rounds {
        {
            let mut g = vfs.lock().unwrap();
            let data = format!("delta_out_round_{r}_payload_{}", "x".repeat(980));
            g.write_file("/work/d00/f00.txt", data.as_bytes(), WriteFileOptions::default())
                .unwrap();
        }
        let t = Instant::now();
        mirror.sync_out(&vfs).expect("delta1 sync_out");
        out_delta1.push(t.elapsed().as_secs_f64() * 1000.0);
    }

    // 4. Full-tree dirty sync_out (all N files mutated in VFS)
    let full_rounds = rounds.min(3);
    let mut out_full = Vec::with_capacity(full_rounds);
    for r in 0..full_rounds {
        {
            let mut g = vfs.lock().unwrap();
            for d in 0..dirs {
                for f in 0..files_per_dir {
                    let p = format!("/work/d{d:02}/f{f:02}.txt");
                    let data = format!("full_out_r{r}_d{d:02}_f{f:02}_{}", "y".repeat(960));
                    g.write_file(&p, data.as_bytes(), WriteFileOptions::default())
                        .unwrap();
                }
            }
        }
        let t = Instant::now();
        mirror.sync_out(&vfs).expect("full dirty sync_out");
        out_full.push(t.elapsed().as_secs_f64() * 1000.0);
    }

    // Allow host mtime to clear VfsStageMirror's 50 ms RACY_CLEAN_MARGIN so steady-state
    // sync_in exercises the real stat-fingerprint skip fast path.
    std::thread::sleep(Duration::from_millis(65));

    // 5. No-op sync_in (0 host files modified)
    let mut in_noop = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let t = Instant::now();
        mirror.sync_in(&vfs).expect("noop sync_in");
        in_noop.push(t.elapsed().as_secs_f64() * 1000.0);
    }

    // 6. 1-file dirty delta sync_in (1 host file mutated)
    let stage_root = mirror.stage_dir().to_path_buf();
    let mut in_delta1 = Vec::with_capacity(rounds);
    for r in 0..rounds {
        let host_f = stage_root.join("d00").join("f00.txt");
        let data = format!("delta_in_round_{r}_payload_{}", "z".repeat(980));
        fs::write(&host_f, data.as_bytes()).unwrap();
        let t = Instant::now();
        mirror.sync_in(&vfs).expect("delta1 sync_in");
        in_delta1.push(t.elapsed().as_secs_f64() * 1000.0);
        // Settle past RACY_CLEAN_MARGIN for the single touched file on subsequent rounds.
        std::thread::sleep(Duration::from_millis(60));
    }

    // 7. Full-tree dirty sync_in (all N host files mutated)
    let mut in_full = Vec::with_capacity(full_rounds);
    for r in 0..full_rounds {
        for d in 0..dirs {
            let dir_p = stage_root.join(format!("d{d:02}"));
            for f in 0..files_per_dir {
                let p = dir_p.join(format!("f{f:02}.txt"));
                let data = format!("full_in_r{r}_d{d:02}_f{f:02}_{}", "w".repeat(960));
                fs::write(&p, data.as_bytes()).unwrap();
            }
        }
        let t = Instant::now();
        mirror.sync_in(&vfs).expect("full dirty sync_in");
        in_full.push(t.elapsed().as_secs_f64() * 1000.0);
    }

    mirror.cleanup();

    VfsStageMirrorTreeReport {
        vfs_backend: vfs_backend.to_string(),
        file_count,
        sync_out_cold_full_ms,
        sync_out_noop_ms: summarize_ms(&out_noop),
        sync_out_delta_1file_ms: summarize_ms(&out_delta1),
        sync_out_dirty_full_ms: summarize_ms(&out_full),
        sync_in_noop_ms: summarize_ms(&in_noop),
        sync_in_delta_1file_ms: summarize_ms(&in_delta1),
        sync_in_dirty_full_ms: summarize_ms(&in_full),
    }
}

// =============================================================================
// Section 3: Guest Syscall Micro-Benchmarks
// =============================================================================

fn install_guest_elf(vfs: &SharedVfs, guest_path: &str, elf_bytes: &[u8]) {
    let mut g = vfs.lock().unwrap();
    g.write_file(
        guest_path,
        elf_bytes,
        WriteFileOptions {
            mode: Some(0o755),
            ..WriteFileOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("write ELF {guest_path}: {e}"));
}

fn run_guest_elf_metric(
    sb: &WasmOsSandbox,
    guest_path: &str,
    iterations: u64,
    rounds: usize,
) -> SyscallBenchMetric {
    // 1 warmup run so JIT compiles the ELF hot loop before timed rounds.
    let warm = sb
        .exec(make_req(OsCommand::Argv(vec![guest_path.to_string()])), None)
        .unwrap_or_else(|e| panic!("warmup {guest_path}: {e}"));
    assert_eq!(
        warm.exit_code,
        0,
        "warmup {guest_path} failed: stderr={}",
        String::from_utf8_lossy(&warm.stderr_bytes)
    );

    let mut guest_ms = Vec::with_capacity(rounds);
    let mut wall_ms = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let t0 = Instant::now();
        let out = sb
            .exec(make_req(OsCommand::Argv(vec![guest_path.to_string()])), None)
            .unwrap();
        let w = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(
            out.exit_code,
            0,
            "{guest_path} failed: stderr={}",
            String::from_utf8_lossy(&out.stderr_bytes)
        );
        let ns_str = String::from_utf8_lossy(&out.stdout_bytes).trim().to_string();
        let ns: u64 = ns_str
            .parse()
            .unwrap_or_else(|e| panic!("parse ns from {guest_path} ({ns_str:?}): {e}"));
        guest_ms.push(ns as f64 / 1e6);
        wall_ms.push(w);
    }

    let guest_stats = summarize_ms(&guest_ms);
    let wall_stats = summarize_ms(&wall_ms);
    let sec = (guest_stats.median_ms / 1000.0).max(1e-9);
    let ops_per_sec = (iterations as f64) / sec;
    let us_per_op = (guest_stats.median_ms * 1000.0) / (iterations as f64);

    SyscallBenchMetric {
        iterations,
        guest_elapsed_ms: guest_stats,
        wall_ms: wall_stats,
        ops_per_sec: round2(ops_per_sec),
        us_per_op: round3(us_per_op),
    }
}

// =============================================================================
// Section 4c: Live Debian SqliteCowDisk Benchmark
// =============================================================================

fn bench_sqlite_cow_disk(
    bundle_path: &Path,
    debian_erofs: Option<&Path>,
    cache_dir: &Path,
    rt: &tokio::runtime::Runtime,
) -> (SqliteCowDiskReport, Vec<DevToolWorkloadReport>) {
    let Some(erofs_path) = debian_erofs else {
        return (
            SqliteCowDiskReport {
                status: "skipped (no debian.erofs found; pass --distro-path)".to_string(),
                debian_boot_ms: None,
                seq_write_8m_ms: None,
                seq_write_8m_mib_s: None,
                seq_read_8m_ms: None,
                seq_read_8m_mib_s: None,
                rand_4k_write_512_ms: None,
                rand_4k_write_iops: None,
                rand_4k_max_write_stall_ms: None,
                rand_4k_fsync_stall_ms: None,
                rand_4k_read_512_ms: None,
                rand_4k_read_iops: None,
                vm_stop_flush_ms: None,
                sqlite_file_kib: None,
            },
            vec![DevToolWorkloadReport {
                tool: "debian-dev-tools".to_string(),
                status: "skipped (no debian.erofs found; pass --distro-path)".to_string(),
                wall_ms: None,
                detail: None,
            }],
        );
    };

    let tmp = tempfile::tempdir().unwrap();
    let sqlite_disk_path = tmp.path().join("bench-cow-disk.sqlite");
    let vfs = new_mem_work_vfs();
    install_guest_elf(
        &vfs,
        "/work/.bench_disk_seq_w",
        &build_elf_disk_seq_io(128, 65_536, false),
    );
    install_guest_elf(
        &vfs,
        "/work/.bench_disk_seq_r",
        &build_elf_disk_seq_io(128, 65_536, true),
    );
    install_guest_elf(
        &vfs,
        "/work/.bench_disk_rand_rw",
        &build_elf_disk_rand_rw(1024, 512),
    );

    let sb = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("debian".to_string()),
            bundle_path: Some(bundle_path.to_path_buf()),
            distro_path: Some(erofs_path.to_path_buf()),
            distro_cache_dir: None,
            artifact_base_url: None,
            memory_mib: Some(256),
            cpus: Some(1),
            persist: Some(OsPersistSetting::Path(sqlite_disk_path.clone())),
            jit: true,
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
        cache_dir: Some(cache_dir.to_path_buf()),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .expect("construct Debian SqliteCowDisk sandbox");

    let t_boot = Instant::now();
    let boot_out = sb
        .exec(make_req(OsCommand::Shell("true".to_string())), None)
        .expect("boot Debian VM");
    let debian_boot_ms = t_boot.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(boot_out.exit_code, 0);

    // Stage ELF helpers in tmpfs (/tmp) and create empty target files on ext4 overlay (/var/tmp).
    let stage = sb
        .exec(
            make_req(OsCommand::Shell(
                "cp /work/.bench_disk_seq_w /work/.bench_disk_seq_r /work/.bench_disk_rand_rw /tmp/ && \
                 chmod +x /tmp/.bench_disk_seq_w /tmp/.bench_disk_seq_r /tmp/.bench_disk_rand_rw && \
                 : > /var/tmp/seq8m.bin && \
                 dd if=/dev/zero of=/var/tmp/rand4m.bin bs=65536 count=64 conv=fsync 2>/dev/null"
                    .to_string(),
            )),
            None,
        )
        .expect("stage disk bench ELFs");
    assert_eq!(stage.exit_code, 0);

    // 1. Sequential 8 MiB non-zero write + fsync on ext4 overlay (/var/tmp -> SqliteCowDisk)
    let sw_out = sb
        .exec(
            make_req(OsCommand::Shell(
                "/tmp/.bench_disk_seq_w 3<>/var/tmp/seq8m.bin".to_string(),
            )),
            None,
        )
        .expect("seq write 8m");
    assert_eq!(
        sw_out.exit_code,
        0,
        "seq_w failed: {}",
        String::from_utf8_lossy(&sw_out.stderr_bytes)
    );
    let seq_write_8m_ms = String::from_utf8_lossy(&sw_out.stdout_bytes)
        .trim()
        .parse::<u64>()
        .expect("parse seq_w ns") as f64
        / 1e6;

    // Drop guest page cache so sequential read exercises real block I/O from SqliteCowDisk.
    let _ = sb.exec(
        make_req(OsCommand::Shell(
            "sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true".to_string(),
        )),
        None,
    );

    // 2. Sequential 8 MiB read
    let sr_out = sb
        .exec(
            make_req(OsCommand::Shell(
                "/tmp/.bench_disk_seq_r 3<>/var/tmp/seq8m.bin".to_string(),
            )),
            None,
        )
        .expect("seq read 8m");
    assert_eq!(
        sr_out.exit_code,
        0,
        "seq_r failed: {}",
        String::from_utf8_lossy(&sr_out.stderr_bytes)
    );
    let seq_read_8m_ms = String::from_utf8_lossy(&sr_out.stdout_bytes)
        .trim()
        .parse::<u64>()
        .expect("parse seq_r ns") as f64
        / 1e6;

    // 3. Random 4 KiB R/W + fsync flush stall via static AArch64 ELF on /var/tmp/rand4m.bin
    let rand_out = sb
        .exec(
            make_req(OsCommand::Shell(
                "/tmp/.bench_disk_rand_rw 3<>/var/tmp/rand4m.bin".to_string(),
            )),
            None,
        )
        .expect("run rand4k bench");
    assert_eq!(
        rand_out.exit_code,
        0,
        "bench_disk_rand_rw failed: {}",
        String::from_utf8_lossy(&rand_out.stderr_bytes)
    );
    let parts: Vec<u64> = String::from_utf8_lossy(&rand_out.stdout_bytes)
        .split_whitespace()
        .map(|s| s.parse::<u64>().expect("parse rand4k metric"))
        .collect();
    assert_eq!(parts.len(), 4, "expected 4 metrics from bench_disk_rand_rw");
    let wr_ms = parts[0] as f64 / 1e6;
    let max_wr_ms = parts[1] as f64 / 1e6;
    let fsync_ms = parts[2] as f64 / 1e6;
    let rd_ms = parts[3] as f64 / 1e6;

    // 3b. Real-world Debian dev tool workloads (in guest tmpfs `/tmp/dev_bench` so SqliteCowDisk
    //     block counts and flush timings remain completely unaffected).
    let debian_dev_tools = bench_debian_dev_tools(&sb);

    // 4. Graceful stop (exercises sync_guest_filesystems + SqliteCowDisk flush)
    let t_stop = Instant::now();
    sb.stop().expect("stop Debian VM");
    let vm_stop_flush_ms = t_stop.elapsed().as_secs_f64() * 1000.0;

    let sqlite_file_kib = fs::metadata(&sqlite_disk_path)
        .ok()
        .map(|m| round2(m.len() as f64 / 1024.0));

    (
        SqliteCowDiskReport {
            status: "ok".to_string(),
            debian_boot_ms: Some(round2(debian_boot_ms)),
            seq_write_8m_ms: Some(round2(seq_write_8m_ms)),
            seq_write_8m_mib_s: Some(round2(8.0 / (seq_write_8m_ms / 1000.0).max(1e-6))),
            seq_read_8m_ms: Some(round2(seq_read_8m_ms)),
            seq_read_8m_mib_s: Some(round2(8.0 / (seq_read_8m_ms / 1000.0).max(1e-6))),
            rand_4k_write_512_ms: Some(round3(wr_ms)),
            rand_4k_write_iops: Some(round2(512.0 / (wr_ms / 1000.0).max(1e-9))),
            rand_4k_max_write_stall_ms: Some(round3(max_wr_ms)),
            rand_4k_fsync_stall_ms: Some(round3(fsync_ms)),
            rand_4k_read_512_ms: Some(round3(rd_ms)),
            rand_4k_read_iops: Some(round2(512.0 / (rd_ms / 1000.0).max(1e-9))),
            vm_stop_flush_ms: Some(round2(vm_stop_flush_ms)),
            sqlite_file_kib,
        },
        debian_dev_tools,
    )
}

// =============================================================================
// Section 4d: Real-World Dev & Network Workloads
// =============================================================================

fn bench_copy_file_range_16m(
    sb: &WasmOsSandbox,
    vfs: &SharedVfs,
    rounds: usize,
) -> CopyFileRange16mReport {
    const PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
    const PAYLOAD_MIB: f64 = 16.0;

    // Install static AArch64 copy_file_range helper + 16 MiB source file in VFS upper layer
    // (OverlayVfs -> MemoryVfs O(1) CAS/Arc reflink fast path).
    install_guest_elf(
        vfs,
        "/work/.b_cfr",
        &build_elf_copy_file_range_16m(PAYLOAD_BYTES as u64),
    );
    {
        let mut payload = vec![0xC7u8; PAYLOAD_BYTES];
        payload[0..8].copy_from_slice(b"CFR_HEAD");
        payload[PAYLOAD_BYTES - 8..].copy_from_slice(b"CFR_TAIL");
        let mut g = vfs.lock().unwrap();
        g.write_file("/work/cfr_src.bin", &payload, WriteFileOptions::default())
            .expect("write /work/cfr_src.bin");
    }

    let stage = sb
        .exec(
            make_req(OsCommand::Shell(
                "cp /work/.b_cfr /tmp/.b_cfr && chmod +x /tmp/.b_cfr && rm -f /work/cfr_dst.bin /work/cfr_cp_dst.bin"
                    .to_string(),
            )),
            None,
        )
        .expect("stage .b_cfr");
    if stage.exit_code != 0 {
        let _ = sb.exec(
            make_req(OsCommand::Shell(
                "rm -f /work/cfr_src.bin /work/cfr_dst.bin /work/cfr_cp_dst.bin /work/.b_cfr /tmp/.b_cfr"
                    .to_string(),
            )),
            None,
        );
        return CopyFileRange16mReport {
            status: format!("skipped (stage failed exit {})", stage.exit_code),
            payload_mib: PAYLOAD_MIB,
            cfr_bytes_copied: None,
            cfr_syscalls: None,
            cfr_guest_ms: None,
            cfr_wall_ms: None,
            cfr_effective_guest_mib_s: None,
            cfr_effective_wall_mib_s: None,
            cfr_total_rpcs: None,
            cfr_copy_range_rpcs: None,
            cfr_copy_range_bytes: None,
            cfr_read_rpcs: None,
            cfr_write_rpcs: None,
            cfr_host_9p_ms: None,
            cp_wall_ms: None,
            cp_throughput_mib_s: None,
            cp_total_rpcs: None,
            cp_read_rpcs: None,
            cp_write_rpcs: None,
            cp_host_9p_ms: None,
            speedup_wall_x: None,
            rpc_reduction_x: None,
        };
    }

    // Warmup run (JIT compiles .b_cfr and validates 9P TCOPY_FILE_RANGE path + data integrity).
    let warm = sb
        .exec(make_req(OsCommand::Argv(vec!["/tmp/.b_cfr".to_string()])), None)
        .expect("warmup .b_cfr");
    if warm.exit_code != 0 {
        let err = format!(
            "skipped (copy_file_range exited {}, stderr={})",
            warm.exit_code,
            String::from_utf8_lossy(&warm.stderr_bytes).trim()
        );
        let _ = sb.exec(
            make_req(OsCommand::Shell(
                "rm -f /work/cfr_src.bin /work/cfr_dst.bin /work/cfr_cp_dst.bin /work/.b_cfr /tmp/.b_cfr"
                    .to_string(),
            )),
            None,
        );
        return CopyFileRange16mReport {
            status: err,
            payload_mib: PAYLOAD_MIB,
            cfr_bytes_copied: None,
            cfr_syscalls: None,
            cfr_guest_ms: None,
            cfr_wall_ms: None,
            cfr_effective_guest_mib_s: None,
            cfr_effective_wall_mib_s: None,
            cfr_total_rpcs: None,
            cfr_copy_range_rpcs: None,
            cfr_copy_range_bytes: None,
            cfr_read_rpcs: None,
            cfr_write_rpcs: None,
            cfr_host_9p_ms: None,
            cp_wall_ms: None,
            cp_throughput_mib_s: None,
            cp_total_rpcs: None,
            cp_read_rpcs: None,
            cp_write_rpcs: None,
            cp_host_9p_ms: None,
            speedup_wall_x: None,
            rpc_reduction_x: None,
        };
    }

    // Verify copied destination file size and head/tail markers in host VFS.
    {
        let mut g = vfs.lock().unwrap();
        let st = g.stat("/work/cfr_dst.bin").expect("stat /work/cfr_dst.bin");
        assert_eq!(
            st.size as usize, PAYLOAD_BYTES,
            "copy_file_range dst size mismatch"
        );
        let head = g
            .read_at("/work/cfr_dst.bin", 0, 8)
            .expect("read cfr_dst head");
        let tail = g
            .read_at("/work/cfr_dst.bin", (PAYLOAD_BYTES - 8) as u64, 8)
            .expect("read cfr_dst tail");
        assert_eq!(head.as_slice(), b"CFR_HEAD", "cfr_dst head mismatch");
        assert_eq!(tail.as_slice(), b"CFR_TAIL", "cfr_dst tail mismatch");
    }

    // Timed `copy_file_range(2)` rounds with fresh destination per round and 9P RPC profiling.
    let mut cfr_guest_samples = Vec::with_capacity(rounds);
    let mut cfr_wall_samples = Vec::with_capacity(rounds);
    let mut last_copied = 0u64;
    let mut last_calls = 0u64;
    let mut last_cfr_p9 = P9ProfileSnapshot::default();

    for _ in 0..rounds {
        let _ = sb
            .exec(
                make_req(OsCommand::Shell("rm -f /work/cfr_dst.bin".to_string())),
                None,
            )
            .unwrap();
        sb.reset_p9_profile();
        let t0 = Instant::now();
        let out = sb
            .exec(make_req(OsCommand::Argv(vec!["/tmp/.b_cfr".to_string()])), None)
            .expect("cfr exec");
        let w = t0.elapsed().as_secs_f64() * 1000.0;
        let p9 = sb.p9_profile_snapshot();
        assert_eq!(
            out.exit_code,
            0,
            ".b_cfr failed: stderr={}",
            String::from_utf8_lossy(&out.stderr_bytes)
        );
        let nums: Vec<u64> = String::from_utf8_lossy(&out.stdout_bytes)
            .split_whitespace()
            .filter_map(|tok| tok.parse::<u64>().ok())
            .collect();
        assert_eq!(
            nums.len(),
            3,
            "expected '<bytes> <calls> <ns>' from .b_cfr, got {:?}",
            String::from_utf8_lossy(&out.stdout_bytes)
        );
        assert_eq!(
            nums[0], PAYLOAD_BYTES as u64,
            "copy_file_range short copy: got {} bytes",
            nums[0]
        );
        last_copied = nums[0];
        last_calls = nums[1];
        cfr_guest_samples.push(nums[2] as f64 / 1e6);
        cfr_wall_samples.push(w);
        last_cfr_p9 = p9;
    }

    // Traditional `cp` baseline (cold pagecache before each round so `cp` genuinely transfers
    // 16 MiB read + 16 MiB write across 9P, matching real workspace file copies).
    let cp_rounds = rounds.min(3);
    let _ = sb
        .exec(
            make_req(OsCommand::Shell(
                "rm -f /work/cfr_cp_dst.bin && cp /work/cfr_src.bin /work/cfr_cp_dst.bin"
                    .to_string(),
            )),
            None,
        )
        .unwrap();

    let mut cp_wall_samples = Vec::with_capacity(cp_rounds);
    let mut last_cp_p9 = P9ProfileSnapshot::default();
    for _ in 0..cp_rounds {
        let _ = sb
            .exec(
                make_req(OsCommand::Shell(
                    "rm -f /work/cfr_cp_dst.bin; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true"
                        .to_string(),
                )),
                None,
            )
            .unwrap();
        sb.reset_p9_profile();
        let t0 = Instant::now();
        let out = sb
            .exec(
                make_req(OsCommand::Argv(vec![
                    "/bin/cp".to_string(),
                    "/work/cfr_src.bin".to_string(),
                    "/work/cfr_cp_dst.bin".to_string(),
                ])),
                None,
            )
            .expect("cp baseline exec");
        let w = t0.elapsed().as_secs_f64() * 1000.0;
        let p9 = sb.p9_profile_snapshot();
        assert_eq!(
            out.exit_code,
            0,
            "cp baseline failed: stderr={}",
            String::from_utf8_lossy(&out.stderr_bytes)
        );
        cp_wall_samples.push(w);
        last_cp_p9 = p9;
    }

    // Clean up temporary 16 MiB files before RSS snapshot.
    let _ = sb.exec(
        make_req(OsCommand::Shell(
            "rm -f /work/cfr_src.bin /work/cfr_dst.bin /work/cfr_cp_dst.bin /work/.b_cfr /tmp/.b_cfr"
                .to_string(),
        )),
        None,
    );

    let cfr_guest_stats = summarize_ms(&cfr_guest_samples);
    let cfr_wall_stats = summarize_ms(&cfr_wall_samples);
    let cp_wall_stats = summarize_ms(&cp_wall_samples);
    let cfr_effective_guest_mib_s =
        round2(PAYLOAD_MIB / (cfr_guest_stats.median_ms / 1000.0).max(1e-6));
    let cfr_effective_wall_mib_s =
        round2(PAYLOAD_MIB / (cfr_wall_stats.median_ms / 1000.0).max(1e-6));
    let cp_throughput_mib_s = round2(PAYLOAD_MIB / (cp_wall_stats.median_ms / 1000.0).max(1e-6));
    let speedup_wall_x = round2(cp_wall_stats.median_ms / cfr_wall_stats.median_ms.max(1e-6));
    let rpc_reduction_x = if last_cfr_p9.total_rpcs > 0 {
        round2(last_cp_p9.total_rpcs as f64 / last_cfr_p9.total_rpcs as f64)
    } else {
        0.0
    };

    CopyFileRange16mReport {
        status: "ok".to_string(),
        payload_mib: PAYLOAD_MIB,
        cfr_bytes_copied: Some(last_copied),
        cfr_syscalls: Some(last_calls),
        cfr_guest_ms: Some(cfr_guest_stats),
        cfr_wall_ms: Some(cfr_wall_stats),
        cfr_effective_guest_mib_s: Some(cfr_effective_guest_mib_s),
        cfr_effective_wall_mib_s: Some(cfr_effective_wall_mib_s),
        cfr_total_rpcs: Some(last_cfr_p9.total_rpcs),
        cfr_copy_range_rpcs: Some(last_cfr_p9.copy_range_count),
        cfr_copy_range_bytes: Some(last_cfr_p9.copy_range_bytes),
        cfr_read_rpcs: Some(last_cfr_p9.read_count),
        cfr_write_rpcs: Some(last_cfr_p9.write_count),
        cfr_host_9p_ms: Some(round3(p9_host_ms(&last_cfr_p9))),
        cp_wall_ms: Some(cp_wall_stats),
        cp_throughput_mib_s: Some(cp_throughput_mib_s),
        cp_total_rpcs: Some(last_cp_p9.total_rpcs),
        cp_read_rpcs: Some(last_cp_p9.read_count),
        cp_write_rpcs: Some(last_cp_p9.write_count),
        cp_host_9p_ms: Some(round3(p9_host_ms(&last_cp_p9))),
        speedup_wall_x: Some(speedup_wall_x),
        rpc_reduction_x: Some(rpc_reduction_x),
    }
}

fn bench_http_rx_tx_16m(
    bundle_path: &Path,
    cache_dir: &Path,
    rt: &tokio::runtime::Runtime,
    rounds: usize,
) -> (HttpRx16mReport, HttpTx16mReport) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
    const RX_CHUNK_BYTES: usize = 64 * 1024;
    const TX_HDR_BYTES: usize = 48;
    const TX_EXPECTED_TOTAL: usize = TX_HDR_BYTES + PAYLOAD_BYTES;
    const TX_READ_CHUNK_BYTES: usize = 128 * 1024;

    let skipped_pair = |msg: String| {
        (
            HttpRx16mReport {
                status: msg.clone(),
                payload_mib: 16.0,
                bytes_received: None,
                guest_elapsed_ms: None,
                wall_ms: None,
                throughput_mib_s: None,
            },
            HttpTx16mReport {
                status: msg,
                payload_mib: 16.0,
                bytes_sent: None,
                host_bytes_received: None,
                guest_elapsed_ms: None,
                wall_ms: None,
                throughput_mib_s: None,
            },
        )
    };

    let rx_listener = match rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")) {
        Ok(l) => l,
        Err(e) => return skipped_pair(format!("skipped (loopback RX bind failed: {e})")),
    };
    let rx_port = rx_listener.local_addr().expect("rx listener local_addr").port();

    let tx_listener = match rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")) {
        Ok(l) => l,
        Err(e) => return skipped_pair(format!("skipped (loopback TX bind failed: {e})")),
    };
    let tx_port = tx_listener.local_addr().expect("tx listener local_addr").port();

    // Background Tokio streaming HTTP/1.0 server serving 16 MiB per GET request (host -> guest).
    let rx_server_task = rt.spawn(async move {
        let header = format!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\n\
             Content-Length: {PAYLOAD_BYTES}\r\nConnection: close\r\n\r\n"
        );
        let chunk = Arc::new(vec![0x55u8; RX_CHUNK_BYTES]);
        loop {
            let Ok((mut stream, _)) = rx_listener.accept().await else {
                break;
            };
            let hdr = header.clone();
            let buf = Arc::clone(&chunk);
            tokio::spawn(async move {
                let mut req_buf = [0u8; 512];
                let _ = stream.read(&mut req_buf).await;
                if stream.write_all(hdr.as_bytes()).await.is_err() {
                    return;
                }
                let mut sent = 0usize;
                while sent < PAYLOAD_BYTES {
                    let n = (PAYLOAD_BYTES - sent).min(buf.len());
                    if stream.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                    sent += n;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    // Background Tokio HTTP/1.0 POST sink draining 16 MiB uploads (guest -> host TSO/GSO).
    let tx_last_host_bytes = Arc::new(AtomicU64::new(0));
    let tx_last_host_bytes_srv = Arc::clone(&tx_last_host_bytes);
    let tx_server_task = rt.spawn(async move {
        let resp = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        loop {
            let Ok((mut stream, _)) = tx_listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&tx_last_host_bytes_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; TX_READ_CHUNK_BYTES];
                let mut total = 0usize;
                while total < TX_EXPECTED_TOTAL {
                    match stream.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => total += n,
                        Err(_) => return,
                    }
                }
                counter.store(total as u64, Ordering::Release);
                let _ = stream.write_all(resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let loopback_policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: false,
        ..NetworkPolicy::default()
    });
    let vfs = new_mem_work_vfs();
    install_guest_elf(&vfs, "/work/.b_http_rx", &build_elf_http_rx_16m(rx_port));
    install_guest_elf(&vfs, "/work/.b_http_tx", &build_elf_http_tx_16m(tx_port));

    let sb = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            bundle_path: Some(bundle_path.to_path_buf()),
            distro_path: None,
            distro_cache_dir: None,
            artifact_base_url: None,
            memory_mib: Some(128),
            cpus: Some(1),
            persist: Some(OsPersistSetting::Bool(false)),
            jit: true,
            network: true,
            offline: true,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: vfs,
        default_network_policy: Arc::clone(&loopback_policy),
        cache_dir: Some(cache_dir.to_path_buf()),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .expect("construct networked BusyBox sandbox");

    let stage = sb.exec(
        {
            let mut r = make_req(OsCommand::Shell(
                "cp /work/.b_http_rx /work/.b_http_tx /tmp/ && chmod +x /tmp/.b_http_rx /tmp/.b_http_tx"
                    .to_string(),
            ));
            r.network_policy = Arc::clone(&loopback_policy);
            r
        },
        None,
    );
    if stage.as_ref().map(|o| o.exit_code).unwrap_or(-1) != 0 {
        let _ = sb.stop();
        rx_server_task.abort();
        tx_server_task.abort();
        return skipped_pair("skipped (failed to stage HTTP RX/TX guest ELFs)".to_string());
    }

    let net_rounds = rounds.min(3);

    // --- Part A: 16 MiB HTTP RX (host -> guest) ---
    let rx_report = {
        let warm = sb.exec(
            {
                let mut r = make_req(OsCommand::Argv(vec!["/tmp/.b_http_rx".to_string()]));
                r.network_policy = Arc::clone(&loopback_policy);
                r
            },
            None,
        );
        match warm {
            Ok(o) if o.exit_code == 0 => {
                let mut guest_ms = Vec::with_capacity(net_rounds);
                let mut wall_ms = Vec::with_capacity(net_rounds);
                let mut last_bytes: u64 = 0;

                for _ in 0..net_rounds {
                    let mut r = make_req(OsCommand::Argv(vec!["/tmp/.b_http_rx".to_string()]));
                    r.network_policy = Arc::clone(&loopback_policy);
                    let t0 = Instant::now();
                    let out = sb.exec(r, None).expect("http rx exec");
                    let w = t0.elapsed().as_secs_f64() * 1000.0;
                    assert_eq!(
                        out.exit_code,
                        0,
                        "http_rx_16m failed: stderr={}",
                        String::from_utf8_lossy(&out.stderr_bytes)
                    );
                    let nums: Vec<u64> = String::from_utf8_lossy(&out.stdout_bytes)
                        .split_whitespace()
                        .filter_map(|tok| tok.parse::<u64>().ok())
                        .collect();
                    assert_eq!(
                        nums.len(),
                        2,
                        "expected '<bytes> <ns>' from .b_http_rx, got {:?}",
                        String::from_utf8_lossy(&out.stdout_bytes)
                    );
                    assert!(
                        nums[0] >= PAYLOAD_BYTES as u64,
                        "short HTTP RX: expected >= {PAYLOAD_BYTES} bytes, got {}",
                        nums[0]
                    );
                    last_bytes = nums[0];
                    guest_ms.push(nums[1] as f64 / 1e6);
                    wall_ms.push(w);
                }

                let guest_stats = summarize_ms(&guest_ms);
                let wall_stats = summarize_ms(&wall_ms);
                let mib = last_bytes as f64 / (1024.0 * 1024.0);
                let throughput_mib_s = round2(mib / (guest_stats.median_ms / 1000.0).max(1e-6));

                HttpRx16mReport {
                    status: "ok".to_string(),
                    payload_mib: 16.0,
                    bytes_received: Some(last_bytes),
                    guest_elapsed_ms: Some(guest_stats),
                    wall_ms: Some(wall_stats),
                    throughput_mib_s: Some(throughput_mib_s),
                }
            }
            Ok(o) => HttpRx16mReport {
                status: format!(
                    "skipped (guest TCP RX exited {}, stderr={})",
                    o.exit_code,
                    String::from_utf8_lossy(&o.stderr_bytes).trim()
                ),
                payload_mib: 16.0,
                bytes_received: None,
                guest_elapsed_ms: None,
                wall_ms: None,
                throughput_mib_s: None,
            },
            Err(e) => HttpRx16mReport {
                status: format!("skipped (guest HTTP RX exec error: {e})"),
                payload_mib: 16.0,
                bytes_received: None,
                guest_elapsed_ms: None,
                wall_ms: None,
                throughput_mib_s: None,
            },
        }
    };

    // --- Part B: 16 MiB HTTP TX (guest -> host, 64 KiB TX TSO/GSO) ---
    let tx_report = {
        let warm = sb.exec(
            {
                let mut r = make_req(OsCommand::Argv(vec!["/tmp/.b_http_tx".to_string()]));
                r.network_policy = Arc::clone(&loopback_policy);
                r
            },
            None,
        );
        match warm {
            Ok(o) if o.exit_code == 0 => {
                let mut guest_ms = Vec::with_capacity(net_rounds);
                let mut wall_ms = Vec::with_capacity(net_rounds);
                let mut last_bytes_sent: u64 = 0;
                let mut last_host_rx: u64 = 0;

                for _ in 0..net_rounds {
                    tx_last_host_bytes.store(0, Ordering::Release);
                    let mut r = make_req(OsCommand::Argv(vec!["/tmp/.b_http_tx".to_string()]));
                    r.network_policy = Arc::clone(&loopback_policy);
                    let t0 = Instant::now();
                    let out = sb.exec(r, None).expect("http tx exec");
                    let w = t0.elapsed().as_secs_f64() * 1000.0;
                    assert_eq!(
                        out.exit_code,
                        0,
                        "http_tx_16m failed: stderr={}",
                        String::from_utf8_lossy(&out.stderr_bytes)
                    );
                    let nums: Vec<u64> = String::from_utf8_lossy(&out.stdout_bytes)
                        .split_whitespace()
                        .filter_map(|tok| tok.parse::<u64>().ok())
                        .collect();
                    assert_eq!(
                        nums.len(),
                        2,
                        "expected '<bytes> <ns>' from .b_http_tx, got {:?}",
                        String::from_utf8_lossy(&out.stdout_bytes)
                    );
                    assert_eq!(
                        nums[0], PAYLOAD_BYTES as u64,
                        "short HTTP TX: expected {PAYLOAD_BYTES} payload bytes, got {}",
                        nums[0]
                    );
                    let host_rx = tx_last_host_bytes.load(Ordering::Acquire);
                    assert_eq!(
                        host_rx, TX_EXPECTED_TOTAL as u64,
                        "host HTTP TX sink received {host_rx} bytes, expected {TX_EXPECTED_TOTAL}"
                    );
                    last_bytes_sent = nums[0];
                    last_host_rx = host_rx;
                    guest_ms.push(nums[1] as f64 / 1e6);
                    wall_ms.push(w);
                }

                let guest_stats = summarize_ms(&guest_ms);
                let wall_stats = summarize_ms(&wall_ms);
                let mib = last_bytes_sent as f64 / (1024.0 * 1024.0);
                let throughput_mib_s = round2(mib / (guest_stats.median_ms / 1000.0).max(1e-6));

                HttpTx16mReport {
                    status: "ok".to_string(),
                    payload_mib: 16.0,
                    bytes_sent: Some(last_bytes_sent),
                    host_bytes_received: Some(last_host_rx),
                    guest_elapsed_ms: Some(guest_stats),
                    wall_ms: Some(wall_stats),
                    throughput_mib_s: Some(throughput_mib_s),
                }
            }
            Ok(o) => HttpTx16mReport {
                status: format!(
                    "skipped (guest TCP TX exited {}, stderr={})",
                    o.exit_code,
                    String::from_utf8_lossy(&o.stderr_bytes).trim()
                ),
                payload_mib: 16.0,
                bytes_sent: None,
                host_bytes_received: None,
                guest_elapsed_ms: None,
                wall_ms: None,
                throughput_mib_s: None,
            },
            Err(e) => HttpTx16mReport {
                status: format!("skipped (guest HTTP TX exec error: {e})"),
                payload_mib: 16.0,
                bytes_sent: None,
                host_bytes_received: None,
                guest_elapsed_ms: None,
                wall_ms: None,
                throughput_mib_s: None,
            },
        }
    };

    let _ = sb.stop();
    rx_server_task.abort();
    tx_server_task.abort();

    (rx_report, tx_report)
}

fn bench_tar_workspace_500(sb: &WasmOsSandbox) -> TarWorkspaceReport {
    let has_tar = sb
        .exec(
            make_req(OsCommand::Shell("command -v tar >/dev/null 2>&1".to_string())),
            None,
        )
        .map(|o| o.exit_code == 0)
        .unwrap_or(false);
    if !has_tar {
        return TarWorkspaceReport {
            status: "skipped (tar not available)".to_string(),
            file_count: 500,
            archive_kib: None,
            tar_create_ms: None,
            tar_extract_ms: None,
            tar_roundtrip_ms: None,
        };
    }

    let _ = sb.exec(
        make_req(OsCommand::Shell(
            "rm -rf /work/out/tree500.tar /work/out/untar && mkdir -p /work/out/untar".to_string(),
        )),
        None,
    );

    let t_create = Instant::now();
    let c_out = sb
        .exec(
            make_req(OsCommand::Shell(
                "tar -cf /work/out/tree500.tar -C /work tree500".to_string(),
            )),
            None,
        )
        .expect("tar create 500");
    let tar_create_ms = t_create.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        c_out.exit_code,
        0,
        "tar create failed: {}",
        String::from_utf8_lossy(&c_out.stderr_bytes)
    );

    let sz_out = sb
        .exec(
            make_req(OsCommand::Shell("wc -c < /work/out/tree500.tar".to_string())),
            None,
        )
        .expect("tar archive size");
    let archive_kib = String::from_utf8_lossy(&sz_out.stdout_bytes)
        .trim()
        .parse::<u64>()
        .ok()
        .map(|b| round2(b as f64 / 1024.0));

    let t_extract = Instant::now();
    let x_out = sb
        .exec(
            make_req(OsCommand::Shell(
                "tar -xf /work/out/tree500.tar -C /work/out/untar".to_string(),
            )),
            None,
        )
        .expect("tar extract 500");
    let tar_extract_ms = t_extract.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        x_out.exit_code,
        0,
        "tar extract failed: {}",
        String::from_utf8_lossy(&x_out.stderr_bytes)
    );

    let verify = sb
        .exec(
            make_req(OsCommand::Shell(
                "find /work/out/untar/tree500 -type f | wc -l".to_string(),
            )),
            None,
        )
        .expect("verify untar count");
    assert_eq!(
        String::from_utf8_lossy(&verify.stdout_bytes).trim(),
        "500",
        "tar extract must restore all 500 files"
    );

    let _ = sb.exec(
        make_req(OsCommand::Shell(
            "rm -rf /work/out/tree500.tar /work/out/untar".to_string(),
        )),
        None,
    );

    TarWorkspaceReport {
        status: "ok".to_string(),
        file_count: 500,
        archive_kib,
        tar_create_ms: Some(round2(tar_create_ms)),
        tar_extract_ms: Some(round2(tar_extract_ms)),
        tar_roundtrip_ms: Some(round2(tar_create_ms + tar_extract_ms)),
    }
}

fn bench_shell_pipelines_500(sb: &WasmOsSandbox, rounds: usize) -> PipelineBurstReport {
    let check = sb
        .exec(
            make_req(OsCommand::Shell(
                "command -v find >/dev/null 2>&1 && command -v sort >/dev/null 2>&1 && \
                 command -v wc >/dev/null 2>&1 && command -v grep >/dev/null 2>&1 && \
                 command -v awk >/dev/null 2>&1"
                    .to_string(),
            )),
            None,
        )
        .map(|o| o.exit_code == 0)
        .unwrap_or(false);
    if !check {
        return PipelineBurstReport {
            status: "skipped (missing find/sort/wc/grep/awk)".to_string(),
            find_sort_wc_ms: None,
            grep_r_500_ms: None,
            find_sort_awk_ms: None,
        };
    }

    let run_pipeline = |cmd: &str, expected: &str| -> LatencyStats {
        // 1 warmup run so JIT & dcache stabilize across rounds.
        let warm = sb
            .exec(make_req(OsCommand::Shell(cmd.to_string())), None)
            .unwrap();
        assert_eq!(
            warm.exit_code,
            0,
            "pipeline '{cmd}' failed: {}",
            String::from_utf8_lossy(&warm.stderr_bytes)
        );
        assert_eq!(String::from_utf8_lossy(&warm.stdout_bytes).trim(), expected);

        let mut samples = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let t0 = Instant::now();
            let out = sb
                .exec(make_req(OsCommand::Shell(cmd.to_string())), None)
                .unwrap();
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(out.exit_code, 0);
            assert_eq!(String::from_utf8_lossy(&out.stdout_bytes).trim(), expected);
            samples.push(ms);
        }
        summarize_ms(&samples)
    };

    let find_sort_wc_ms = run_pipeline("find /work/tree500 -type f | sort | wc -l", "500");
    let grep_r_500_ms = run_pipeline(
        r#"grep -r "nanocell_os_e2e_bench" /work/tree500 | wc -l"#,
        "500",
    );
    let find_sort_awk_ms = run_pipeline(
        r#"find /work/tree500 -type f | sort | awk -F/ '{c[$4]++} END {t=0; for (k in c) t+=c[k]; print t}'"#,
        "500",
    );

    PipelineBurstReport {
        status: "ok".to_string(),
        find_sort_wc_ms: Some(find_sort_wc_ms),
        grep_r_500_ms: Some(grep_r_500_ms),
        find_sort_awk_ms: Some(find_sort_awk_ms),
    }
}

fn bench_debian_dev_tools(sb: &WasmOsSandbox) -> Vec<DevToolWorkloadReport> {
    let mut reports = Vec::new();
    let _ = sb.exec(
        make_req(OsCommand::Shell(
            "rm -rf /tmp/dev_bench && mkdir -p /tmp/dev_bench".to_string(),
        )),
        None,
    );

    // 1. Real `git` workflow: init + 100-file commit + 10-file edit + diff + second commit
    // Probe `--version` (not just `command -v`) so Debian's on-demand apt auto-install stub
    // cleanly skips when running offline without `git` pre-installed.
    let has_git = sb
        .exec(
            make_req(OsCommand::Shell("git --version >/dev/null 2>&1".to_string())),
            None,
        )
        .map(|o| o.exit_code == 0)
        .unwrap_or(false);
    if has_git {
        let git_script = r#"
set -e
mkdir -p /tmp/dev_bench/repo && cd /tmp/dev_bench/repo
git init -q
git config user.name "Bench"
git config user.email "bench@nanocell.local"
i=0
while [ $i -lt 100 ]; do
  printf 'module_%03d: line 1\nvalue=%d\n' "$i" "$i" > "mod_$i.txt"
  i=$((i + 1))
done
git add .
git commit -q -m "initial 100 files"
i=0
while [ $i -lt 10 ]; do
  echo "updated=$i" >> "mod_$i.txt"
  i=$((i + 1))
done
git status --short >/dev/null
git diff --stat >/dev/null
git commit -q -am "update 10 files"
git log --oneline | wc -l
"#;
        let t0 = Instant::now();
        let out = sb
            .exec(make_req(OsCommand::Shell(git_script.to_string())), None)
            .expect("git bench");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if out.exit_code == 0 {
            let commits = String::from_utf8_lossy(&out.stdout_bytes).trim().to_string();
            reports.push(DevToolWorkloadReport {
                tool: "git".to_string(),
                status: "ok".to_string(),
                wall_ms: Some(round2(ms)),
                detail: Some(format!("init + 100-file commit + 10-file diff/commit ({commits} commits)")),
            });
        } else {
            reports.push(DevToolWorkloadReport {
                tool: "git".to_string(),
                status: format!(
                    "failed (exit {}: {})",
                    out.exit_code,
                    String::from_utf8_lossy(&out.stderr_bytes).trim()
                ),
                wall_ms: None,
                detail: None,
            });
        }
    } else {
        reports.push(DevToolWorkloadReport {
            tool: "git".to_string(),
            status: "skipped (not installed in image)".to_string(),
            wall_ms: None,
            detail: None,
        });
    }

    // 2. Real `python3` workload: JSON encode/decode + SHA-256 over 2,000 structured records
    let has_py = sb
        .exec(
            make_req(OsCommand::Shell("python3 --version >/dev/null 2>&1".to_string())),
            None,
        )
        .map(|o| o.exit_code == 0)
        .unwrap_or(false);
    if has_py {
        let py_script = r#"python3 -c '
import hashlib, json
records = [{"id": i, "tag": f"item_{i%16}", "val": (i * 37) % 997} for i in range(2000)]
blob = json.dumps(records).encode()
parsed = json.loads(blob)
digest = hashlib.sha256(blob).hexdigest()[:12]
print(len(parsed), digest)
'"#;
        let t0 = Instant::now();
        let out = sb
            .exec(make_req(OsCommand::Shell(py_script.to_string())), None)
            .expect("python3 bench");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if out.exit_code == 0 {
            let summary = String::from_utf8_lossy(&out.stdout_bytes).trim().to_string();
            reports.push(DevToolWorkloadReport {
                tool: "python3".to_string(),
                status: "ok".to_string(),
                wall_ms: Some(round2(ms)),
                detail: Some(format!("2k JSON roundtrip + SHA-256 ({summary})")),
            });
        } else {
            reports.push(DevToolWorkloadReport {
                tool: "python3".to_string(),
                status: format!("failed (exit {})", out.exit_code),
                wall_ms: None,
                detail: None,
            });
        }
    } else {
        reports.push(DevToolWorkloadReport {
            tool: "python3".to_string(),
            status: "skipped (not installed in image)".to_string(),
            wall_ms: None,
            detail: None,
        });
    }

    // 3. Real `sqlite3` workload (native CLI if installed, otherwise Python stdlib `sqlite3`)
    let has_sqlite_cli = sb
        .exec(
            make_req(OsCommand::Shell("sqlite3 --version >/dev/null 2>&1".to_string())),
            None,
        )
        .map(|o| o.exit_code == 0)
        .unwrap_or(false);
    if has_sqlite_cli {
        let sql_script = r#"
set -e
sqlite3 /tmp/dev_bench/bench.db "
PRAGMA synchronous = NORMAL;
CREATE TABLE items(id INTEGER PRIMARY KEY, grp INTEGER, val INTEGER, note TEXT);
WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 2000)
INSERT INTO items SELECT x, x % 25, (x * 31) % 1000, 'row_' || x FROM cnt;
CREATE INDEX idx_grp ON items(grp);
SELECT COUNT(*), SUM(val) FROM items WHERE grp < 10;
"
"#;
        let t0 = Instant::now();
        let out = sb
            .exec(make_req(OsCommand::Shell(sql_script.to_string())), None)
            .expect("sqlite3 cli bench");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if out.exit_code == 0 {
            let summary = String::from_utf8_lossy(&out.stdout_bytes).trim().to_string();
            reports.push(DevToolWorkloadReport {
                tool: "sqlite3".to_string(),
                status: "ok".to_string(),
                wall_ms: Some(round2(ms)),
                detail: Some(format!("2k-row insert + index + query ({summary})")),
            });
        } else {
            reports.push(DevToolWorkloadReport {
                tool: "sqlite3".to_string(),
                status: format!("failed (exit {})", out.exit_code),
                wall_ms: None,
                detail: None,
            });
        }
    } else if has_py {
        let py_sql_script = r#"python3 -c '
import sqlite3
con = sqlite3.connect("/tmp/dev_bench/bench_py.db")
cur = con.cursor()
cur.execute("PRAGMA synchronous = NORMAL")
cur.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, grp INTEGER, val INTEGER, note TEXT)")
cur.executemany(
    "INSERT INTO items VALUES(?, ?, ?, ?)",
    ((i, i % 25, (i * 31) % 1000, f"row_{i}") for i in range(1, 2001)),
)
cur.execute("CREATE INDEX idx_grp ON items(grp)")
con.commit()
cnt, total = cur.execute("SELECT COUNT(*), SUM(val) FROM items WHERE grp < 10").fetchone()
con.close()
print(f"{cnt}|{total}")
'"#;
        let t0 = Instant::now();
        let out = sb
            .exec(make_req(OsCommand::Shell(py_sql_script.to_string())), None)
            .expect("python3 sqlite3 bench");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if out.exit_code == 0 {
            let summary = String::from_utf8_lossy(&out.stdout_bytes).trim().to_string();
            reports.push(DevToolWorkloadReport {
                tool: "sqlite3(py)".to_string(),
                status: "ok".to_string(),
                wall_ms: Some(round2(ms)),
                detail: Some(format!("2k-row insert + index + query ({summary})")),
            });
        } else {
            reports.push(DevToolWorkloadReport {
                tool: "sqlite3".to_string(),
                status: "skipped (not installed in image)".to_string(),
                wall_ms: None,
                detail: None,
            });
        }
    } else {
        reports.push(DevToolWorkloadReport {
            tool: "sqlite3".to_string(),
            status: "skipped (not installed in image)".to_string(),
            wall_ms: None,
            detail: None,
        });
    }

    let _ = sb.exec(
        make_req(OsCommand::Shell("rm -rf /tmp/dev_bench".to_string())),
        None,
    );
    reports
}

// =============================================================================
// Markdown Printer
// =============================================================================

fn format_markdown_summary(r: &OsE2eBenchReport) -> String {
    let mut s = String::new();
    s.push_str("# `nanocell-os` Full-OS E2E Benchmark Report\n\n");
    s.push_str(&format!(
        "- **Host**: `{}/{}` ({} logical CPUs) | **Wasmtime**: `{}`\n",
        r.host_os, r.host_arch, r.host_cpus, r.wasmtime_version
    ));
    s.push_str(&format!(
        "- **Bundle**: `{}` ({:.2} MiB)\n\n",
        r.bundle_path,
        r.bundle_bytes as f64 / (1024.0 * 1024.0)
    ));

    s.push_str("## 1. Boot & Snapshot Lifecycle\n\n");
    s.push_str("| Metric | Value | Details |\n| --- | ---: | --- |\n");
    s.push_str(&format!(
        "| AOT `.cwasm` warmup | **{:.1} ms** | cold bundle precompile |\n",
        r.boot_snapshot.aot_warmup_ms
    ));
    s.push_str(&format!(
        "| Cold VM boot → first `true` | **{:.1} ms** | creates `.ncsnap` + `.ncsnap.raw` CoW image |\n",
        r.boot_snapshot.cold_boot_to_true_ms
    ));
    s.push_str(&format!(
        "| Warm CoW snapshot restore → `true` | **{:.2} ms** | P95 {:.2} ms, min {:.2} / max {:.2} ms (n={}) |\n",
        r.boot_snapshot.warm_cow_restore_ms.median_ms,
        r.boot_snapshot.warm_cow_restore_ms.p95_ms,
        r.boot_snapshot.warm_cow_restore_ms.min_ms,
        r.boot_snapshot.warm_cow_restore_ms.max_ms,
        r.boot_snapshot.warm_cow_restore_ms.n
    ));
    s.push_str(&format!(
        "| 4× Concurrent CoW VM startup | **{:.1} ms** | per-VM median {:.1} ms, max {:.1} ms |\n\n",
        r.boot_snapshot.multi_vm_4x_wall_ms,
        r.boot_snapshot.multi_vm_4x_per_vm_ms.median_ms,
        r.boot_snapshot.multi_vm_4x_per_vm_ms.max_ms
    ));

    s.push_str("## 2. Command & `kwtty` Round-Trip\n\n");
    s.push_str("| Workload | Median (ms) | P95 (ms) | P99 (ms) | Notes |\n| --- | ---: | ---: | ---: | --- |\n");
    let row_cmd = |out: &mut String, name: &str, st: &LatencyStats, note: &str| {
        out.push_str(&format!(
            "| {name} | **{:.2}** | {:.2} | {:.2} | {note} |\n",
            st.median_ms, st.p95_ms, st.p99_ms
        ));
    };
    row_cmd(&mut s, "`Argv([\"/bin/true\"])`", &r.command_kwtty.argv_true_ms, "direct execve");
    row_cmd(&mut s, "`Shell(\"true\")`", &r.command_kwtty.shell_true_ms, "shell builtin");
    row_cmd(&mut s, "`Shell(\"echo hi\")`", &r.command_kwtty.shell_echo_hi_ms, "stdout capture");
    row_cmd(
        &mut s,
        "20× sequential `echo ok` burst",
        &r.command_kwtty.burst_20x_total_ms,
        &format!("{:.2} ms/cmd", r.command_kwtty.burst_20x_per_cmd_ms),
    );
    row_cmd(&mut s, "64 B stdin → `cat` pipe", &r.command_kwtty.stdin_64b_pipe_ms, "small stdin");
    row_cmd(
        &mut s,
        "256 KiB stdin → `cat` pipe",
        &r.command_kwtty.stdin_256k_pipe_ms,
        &format!("{:.1} MiB/s each way", r.command_kwtty.stdin_256k_mib_per_s),
    );
    s.push('\n');

    s.push_str("## 3. Guest Syscall & Compute Micro-Benchmarks\n\n");
    s.push_str("| Benchmark | Guest Median (ms) | Wall Median (ms) | Rate | Latency / Op |\n| --- | ---: | ---: | ---: | ---: |\n");
    let row_sys = |out: &mut String, name: &str, m: &SyscallBenchMetric, unit: &str| {
        out.push_str(&format!(
            "| {name} | **{:.2}** | {:.2} | {:.0} {unit}/s | {:.3} µs |\n",
            m.guest_elapsed_ms.median_ms, m.wall_ms.median_ms, m.ops_per_sec, m.us_per_op
        ));
    };
    row_sys(&mut s, "`getpid` × 50,000 (A64 ELF)", &r.guest_syscalls.getpid_50k, "syscalls");
    row_sys(
        &mut s,
        "`clock_gettime(MONOTONIC)` × 50,000 (A64 ELF)",
        &r.guest_syscalls.clock_gettime_50k,
        "syscalls",
    );
    row_sys(
        &mut s,
        "`pipe2` 1 B ping-pong × 10,000 (20k syscalls)",
        &r.guest_syscalls.pipe_pingpong_10k,
        "RTT",
    );
    s.push_str(&format!(
        "| `mmap` 4 MiB + 4 KiB page faults × 8 (8,192 pages) | **{:.2}** | {:.2} | {:.0} pages/s | {:.1} MiB/s |\n",
        r.guest_syscalls.mmap_4m_fault_8x.guest_elapsed_ms.median_ms,
        r.guest_syscalls.mmap_4m_fault_8x.wall_ms.median_ms,
        r.guest_syscalls.mmap_4m_fault_8x.pages_per_sec,
        r.guest_syscalls.mmap_4m_fault_8x.mib_per_sec
    ));
    row_sys(
        &mut s,
        "`fork+exec(/bin/true)` × 50 (BusyBox)",
        &r.guest_syscalls.fork_exec_50x_true,
        "exec",
    );
    s.push_str(&format!(
        "| `awk` 200k loop (cold / warm JIT) | **{:.1} / {:.1}** | — | +{} JIT blocks ({:.1} ms compile) | — |\n\n",
        r.guest_syscalls.awk_200k_cold_ms,
        r.guest_syscalls.awk_200k_warm_ms,
        r.guest_syscalls.jit_delta.compiled_delta,
        r.guest_syscalls.jit_delta.compile_ms_delta
    ));

    s.push_str("## 4a. `VfsStageMirror` Incremental Sync (100 & 500 Files)\n\n");
    s.push_str("| Tree | `sync_out` Cold | `sync_out` No-op | `sync_out` 1-File Δ | `sync_out` Full Dirty | `sync_in` No-op | `sync_in` 1-File Δ | `sync_in` Full Dirty |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for t in &r.vfs_stage_mirror {
        s.push_str(&format!(
            "| {} ({} files) | {:.2} ms | {:.3} ms | **{:.3} ms** | {:.2} ms | {:.2} ms | **{:.2} ms** | {:.2} ms |\n",
            t.vfs_backend,
            t.file_count,
            t.sync_out_cold_full_ms,
            t.sync_out_noop_ms.median_ms,
            t.sync_out_delta_1file_ms.median_ms,
            t.sync_out_dirty_full_ms.median_ms,
            t.sync_in_noop_ms.median_ms,
            t.sync_in_delta_1file_ms.median_ms,
            t.sync_in_dirty_full_ms.median_ms,
        ));
    }
    s.push('\n');

    s.push_str(&format!(
        "## 4b. Guest 9P2000.L Metadata & I/O (`msize={}`)\n\n",
        r.guest_9p.negotiated_msize
    ));
    s.push_str("| Workload | Wall (ms) | RPCs | Host 9P (ms) | µs/RPC | `walk`/`getattr`/`clunk` | Throughput |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    let row_p9 = |out: &mut String, name: &str, c: &P9CaseReport| {
        let tp = c
            .mib_per_s
            .map(|v| format!("{v:.1} MiB/s"))
            .unwrap_or_else(|| "—".to_string());
        out.push_str(&format!(
            "| {name} | **{:.2}** | {} | {:.2} | {:.1} | {}/{}/{} | {tp} |\n",
            c.wall_ms, c.total_rpcs, c.host_9p_ms, c.us_per_rpc, c.walk_count, c.getattr_count, c.clunk_count
        ));
    };
    row_p9(&mut s, "`find` 500 files (cold)", &r.guest_9p.find_500_cold);
    row_p9(&mut s, "`find` 500 files (warm)", &r.guest_9p.find_500_warm);
    row_p9(&mut s, "`ls -laR` / `stat` 500 files (cold)", &r.guest_9p.stat_500_cold);
    row_p9(&mut s, "`ls -laR` / `stat` 500 files (warm)", &r.guest_9p.stat_500_warm);
    row_p9(&mut s, "Negative `ENOENT` × 500 (cold)", &r.guest_9p.enoent_500_cold);
    row_p9(&mut s, "Negative `ENOENT` × 500 (warm)", &r.guest_9p.enoent_500_warm);
    row_p9(&mut s, "Create + write 200 small files", &r.guest_9p.small_write_200);
    row_p9(&mut s, "Read 200 small files", &r.guest_9p.small_read_200);
    row_p9(&mut s, "Stream read 4 MiB (`dd bs=256k`)", &r.guest_9p.stream_read_4m);
    row_p9(&mut s, "Stream write 4 MiB (`dd bs=256k`)", &r.guest_9p.stream_write_4m);
    s.push('\n');

    s.push_str("## 4c. `SqliteCowDisk` Persistent Overlay (Live Debian Guest)\n\n");
    if r.sqlite_cow_disk.status == "ok" {
        let d = &r.sqlite_cow_disk;
        s.push_str("| Metric | Value | Details |\n| --- | ---: | --- |\n");
        s.push_str(&format!(
            "| Debian persistent boot → `true` | **{:.1} ms** | `debian.erofs` + `SqliteCowDisk` |\n",
            d.debian_boot_ms.unwrap_or(0.0)
        ));
        s.push_str(&format!(
            "| Seq write 8 MiB (`conv=fsync`) | **{:.1} ms** | {:.1} MiB/s |\n",
            d.seq_write_8m_ms.unwrap_or(0.0),
            d.seq_write_8m_mib_s.unwrap_or(0.0)
        ));
        s.push_str(&format!(
            "| Seq read 8 MiB (post `drop_caches`) | **{:.1} ms** | {:.1} MiB/s |\n",
            d.seq_read_8m_ms.unwrap_or(0.0),
            d.seq_read_8m_mib_s.unwrap_or(0.0)
        ));
        s.push_str(&format!(
            "| Random 4 KiB `pwrite64` × 512 | **{:.2} ms** | {:.0} IOPS (max single-write stall: {:.2} ms) |\n",
            d.rand_4k_write_512_ms.unwrap_or(0.0),
            d.rand_4k_write_iops.unwrap_or(0.0),
            d.rand_4k_max_write_stall_ms.unwrap_or(0.0)
        ));
        s.push_str(&format!(
            "| `fsync(fd)` flush stall (post-512 rand writes) | **{:.2} ms** | ext4 journal + `SqliteCowDisk::flush` |\n",
            d.rand_4k_fsync_stall_ms.unwrap_or(0.0)
        ));
        s.push_str(&format!(
            "| Random 4 KiB `pread64` × 512 | **{:.2} ms** | {:.0} IOPS |\n",
            d.rand_4k_read_512_ms.unwrap_or(0.0),
            d.rand_4k_read_iops.unwrap_or(0.0)
        ));
        s.push_str(&format!(
            "| VM `stop()` sync+flush | **{:.1} ms** | SQLite file: {:.1} KiB |\n\n",
            d.vm_stop_flush_ms.unwrap_or(0.0),
            d.sqlite_file_kib.unwrap_or(0.0)
        ));
    } else {
        s.push_str(&format!("- Status: `{}`\n\n", r.sqlite_cow_disk.status));
    }

    s.push_str("## 4d. Real-World Dev & Network Workloads\n\n");
    s.push_str("| Workload | Result | Details |\n| --- | ---: | --- |\n");
    let rw = &r.real_world_workloads;
    if rw.http_rx_16m.status == "ok" {
        let g = rw.http_rx_16m.guest_elapsed_ms.as_ref().unwrap();
        let w = rw.http_rx_16m.wall_ms.as_ref().unwrap();
        s.push_str(&format!(
            "| Localhost HTTP 16 MiB RX (`host -> guest`, `SlirpNetStack`) | **{:.1} MiB/s** | guest {:.1} ms / wall {:.1} ms (n={}, {} bytes) |\n",
            rw.http_rx_16m.throughput_mib_s.unwrap_or(0.0),
            g.median_ms,
            w.median_ms,
            g.n,
            rw.http_rx_16m.bytes_received.unwrap_or(0),
        ));
    } else {
        s.push_str(&format!(
            "| Localhost HTTP 16 MiB RX (`host -> guest`, `SlirpNetStack`) | — | `{}` |\n",
            rw.http_rx_16m.status
        ));
    }
    if rw.http_tx_16m.status == "ok" {
        let g = rw.http_tx_16m.guest_elapsed_ms.as_ref().unwrap();
        let w = rw.http_tx_16m.wall_ms.as_ref().unwrap();
        s.push_str(&format!(
            "| Localhost HTTP 16 MiB TX (`guest -> host`, 64 KiB TSO/GSO) | **{:.1} MiB/s** | guest {:.1} ms / wall {:.1} ms (n={}, host rx {} bytes) |\n",
            rw.http_tx_16m.throughput_mib_s.unwrap_or(0.0),
            g.median_ms,
            w.median_ms,
            g.n,
            rw.http_tx_16m.host_bytes_received.unwrap_or(0),
        ));
    } else {
        s.push_str(&format!(
            "| Localhost HTTP 16 MiB TX (`guest -> host`, 64 KiB TSO/GSO) | — | `{}` |\n",
            rw.http_tx_16m.status
        ));
    }
    if rw.copy_file_range_16m.status == "ok" {
        let c = &rw.copy_file_range_16m;
        let cg = c.cfr_guest_ms.as_ref().unwrap();
        let cw = c.cfr_wall_ms.as_ref().unwrap();
        let cpw = c.cp_wall_ms.as_ref().unwrap();
        s.push_str(&format!(
            "| 9P `copy_file_range` 16 MiB (`P9_TCOPY_FILE_RANGE` CAS) | **{:.2} ms ({:.1} MiB/s wall / {:.0} MiB/s syscall)** | {:.1}× faster than `cp` ({:.1} ms, {:.1} MiB/s); {} RPCs ({}× `TCOPY_FILE_RANGE`, 0 R/W) vs `cp` {} RPCs ({:.1}× fewer), guest syscall {:.3} ms |\n",
            cw.median_ms,
            c.cfr_effective_wall_mib_s.unwrap_or(0.0),
            c.cfr_effective_guest_mib_s.unwrap_or(0.0),
            c.speedup_wall_x.unwrap_or(0.0),
            cpw.median_ms,
            c.cp_throughput_mib_s.unwrap_or(0.0),
            c.cfr_total_rpcs.unwrap_or(0),
            c.cfr_copy_range_rpcs.unwrap_or(0),
            c.cp_total_rpcs.unwrap_or(0),
            c.rpc_reduction_x.unwrap_or(0.0),
            cg.median_ms,
        ));
    } else {
        s.push_str(&format!(
            "| 9P `copy_file_range` 16 MiB (`P9_TCOPY_FILE_RANGE` CAS) | — | `{}` |\n",
            rw.copy_file_range_16m.status
        ));
    }
    if rw.tar_workspace_500.status == "ok" {
        s.push_str(&format!(
            "| `tar` 500-file archive + extract (9P+VFS) | **{:.1} ms** | create {:.1} ms + extract {:.1} ms ({:.1} KiB) |\n",
            rw.tar_workspace_500.tar_roundtrip_ms.unwrap_or(0.0),
            rw.tar_workspace_500.tar_create_ms.unwrap_or(0.0),
            rw.tar_workspace_500.tar_extract_ms.unwrap_or(0.0),
            rw.tar_workspace_500.archive_kib.unwrap_or(0.0),
        ));
    } else {
        s.push_str(&format!(
            "| `tar` 500-file archive + extract | — | `{}` |\n",
            rw.tar_workspace_500.status
        ));
    }
    if rw.shell_pipelines_500.status == "ok" {
        let p_find = rw.shell_pipelines_500.find_sort_wc_ms.as_ref().unwrap();
        let p_grep = rw.shell_pipelines_500.grep_r_500_ms.as_ref().unwrap();
        let p_awk = rw.shell_pipelines_500.find_sort_awk_ms.as_ref().unwrap();
        s.push_str(&format!(
            "| Pipeline `find \\| sort \\| wc -l` (500 files) | **{:.2} ms** | P95 {:.2} ms (n={}) |\n",
            p_find.median_ms, p_find.p95_ms, p_find.n
        ));
        s.push_str(&format!(
            "| Pipeline `grep -r \\| wc -l` (500 files) | **{:.2} ms** | P95 {:.2} ms (n={}) |\n",
            p_grep.median_ms, p_grep.p95_ms, p_grep.n
        ));
        s.push_str(&format!(
            "| Pipeline `find \\| sort \\| awk` (500 files) | **{:.2} ms** | P95 {:.2} ms (n={}) |\n",
            p_awk.median_ms, p_awk.p95_ms, p_awk.n
        ));
    } else {
        s.push_str(&format!(
            "| Shell pipeline burst (500 files) | — | `{}` |\n",
            rw.shell_pipelines_500.status
        ));
    }
    for tool in &rw.debian_dev_tools {
        if tool.status == "ok" {
            s.push_str(&format!(
                "| Debian `{}` workload | **{:.1} ms** | {} |\n",
                tool.tool,
                tool.wall_ms.unwrap_or(0.0),
                tool.detail.as_deref().unwrap_or("")
            ));
        } else {
            s.push_str(&format!(
                "| Debian `{}` workload | — | `{}` |\n",
                tool.tool, tool.status
            ));
        }
    }
    s.push('\n');

    s.push_str("## 5. Host Memory Footprint (RSS & Physical Footprint)\n\n");
    s.push_str("| Lifecycle Stage | Resident RSS (MiB) | Phys Footprint (MiB) | Peak RSS (MiB) |\n| --- | ---: | ---: | ---: |\n");
    for m in &r.memory_footprint.samples {
        let pf = m
            .phys_footprint_mib
            .map(|v| format!("{v:.2}"))
            .unwrap_or_else(|| "—".to_string());
        s.push_str(&format!(
            "| {} | {:.2} | {} | {:.2} |\n",
            m.label, m.resident_mib, pf, m.peak_rss_mib
        ));
    }
    s.push_str(&format!(
        "\n- **Single-VM idle delta**: RSS `{:+.2} MiB`{} | **Per extra CoW VM (4× parallel)**: RSS `{:+.2} MiB`{} | **Process peak RSS**: `{:.2} MiB`\n",
        r.memory_footprint.single_vm_rss_delta_mib,
        r.memory_footprint
            .single_vm_phys_delta_mib
            .map(|v| format!(" (phys `{v:+.2} MiB`)"))
            .unwrap_or_default(),
        r.memory_footprint.per_extra_cow_vm_rss_mib,
        r.memory_footprint
            .per_extra_cow_vm_phys_mib
            .map(|v| format!(" (phys `{v:+.2} MiB`)"))
            .unwrap_or_default(),
        r.memory_footprint.peak_rss_mib
    ));

    s
}

// =============================================================================
// Main Driver
// =============================================================================

fn main() {
    let cli = parse_args();
    let Some(bundle_path) = discover_bundle(cli.bundle_path.as_deref()) else {
        eprintln!("ERROR: unkernel.wasm bundle not found. Pass --bundle <path>.");
        std::process::exit(1);
    };
    let bundle_bytes = fs::metadata(&bundle_path).map(|m| m.len()).unwrap_or(0);
    let debian_erofs = if cli.skip_debian {
        None
    } else {
        discover_debian_erofs(cli.distro_path.as_deref())
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("build tokio runtime");

    // Isolate snapshot & AOT cache in a fresh temp dir unless --cache-dir is passed so cold vs
    // warm snapshot timing is 100% deterministic.
    let _temp_cache_guard = if cli.cache_dir.is_none() {
        Some(tempfile::Builder::new().prefix("nanocell-e2e-bench-").tempdir().unwrap())
    } else {
        None
    };
    let cache_dir = cli
        .cache_dir
        .clone()
        .unwrap_or_else(|| _temp_cache_guard.as_ref().unwrap().path().to_path_buf());
    fs::create_dir_all(&cache_dir).unwrap();

    let mut mem_samples = Vec::new();
    let mem_base = sample_memory("0. Process baseline");
    mem_samples.push(mem_base.clone());

    // -------------------------------------------------------------------------
    // 1. Boot & Snapshot Lifecycle
    // -------------------------------------------------------------------------
    eprintln!("[1/5] Boot & CoW Snapshot Lifecycle...");
    let t_warmup = Instant::now();
    {
        let sb = make_busybox_sandbox(
            bundle_path.clone(),
            new_mem_work_vfs(),
            128,
            cache_dir.clone(),
            &rt,
        );
        sb.warmup().expect("AOT warmup");
    }
    let aot_warmup_ms = round2(t_warmup.elapsed().as_secs_f64() * 1000.0);
    let mem_post_warmup = sample_memory("1. Post AOT .cwasm warmup");
    mem_samples.push(mem_post_warmup.clone());

    // First cold boot (populates .ncsnap + .ncsnap.raw CoW warm snapshot).
    let cold_boot_to_true_ms = {
        let sb = make_busybox_sandbox(
            bundle_path.clone(),
            new_mem_work_vfs(),
            128,
            cache_dir.clone(),
            &rt,
        );
        let t0 = Instant::now();
        let out = sb
            .exec(make_req(OsCommand::Argv(vec!["/bin/true".to_string()])), None)
            .expect("cold boot true");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(out.exit_code, 0);
        let mem_single = sample_memory("2. Post 1× VM cold boot (idle)");
        mem_samples.push(mem_single);
        sb.stop().unwrap();
        round2(ms)
    };

    // Warm CoW snapshot restore latency (N rounds)
    let mut warm_restore_samples = Vec::with_capacity(cli.rounds);
    for _ in 0..cli.rounds {
        let sb = make_busybox_sandbox(
            bundle_path.clone(),
            new_mem_work_vfs(),
            128,
            cache_dir.clone(),
            &rt,
        );
        let t0 = Instant::now();
        let out = sb
            .exec(make_req(OsCommand::Argv(vec!["/bin/true".to_string()])), None)
            .expect("warm restore true");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(out.exit_code, 0);
        warm_restore_samples.push(ms);
        sb.stop().unwrap();
    }

    // 4× concurrent multi-VM warm CoW startup (hold all 4 alive together to sample CoW RSS!)
    let (multi_vm_4x_wall_ms, multi_vm_4x_per_vm_ms, mem_4x_vms) = {
        const N_VMS: usize = 4;
        let barrier = Arc::new(Barrier::new(N_VMS));
        let hold_barrier = Arc::new(Barrier::new(N_VMS + 1));
        let release_barrier = Arc::new(Barrier::new(N_VMS + 1));
        let t_wall = Instant::now();
        let mut handles = Vec::with_capacity(N_VMS);
        for _ in 0..N_VMS {
            let b = Arc::clone(&barrier);
            let hb = Arc::clone(&hold_barrier);
            let rb = Arc::clone(&release_barrier);
            let bp = bundle_path.clone();
            let cd = cache_dir.clone();
            let rh = rt.handle().clone();
            handles.push(std::thread::spawn(move || {
                let sb = WasmOsSandbox::new(WasmOsSandboxParams {
                    config: WasmOsConfig {
                        distro: Some("busybox".to_string()),
                        bundle_path: Some(bp),
                        distro_path: None,
                        distro_cache_dir: None,
                        artifact_base_url: None,
                        memory_mib: Some(128),
                        cpus: Some(1),
                        persist: Some(OsPersistSetting::Bool(false)),
                        jit: true,
                        network: false,
                        offline: true,
                        ..WasmOsConfig::default()
                    },
                    mount_path: "/work".to_string(),
                    vfs_base_prefix: "/work".to_string(),
                    home_dir: None,
                    extra_mounts: Vec::new(),
                    default_vfs: new_mem_work_vfs(),
                    default_network_policy: Arc::new(NetworkPolicy::default()),
                    cache_dir: Some(cd),
                    data_dir: None,
                    runtime_handle: rh,
                })
                .unwrap();
                b.wait();
                let t0 = Instant::now();
                let out = sb
                    .exec(make_req(OsCommand::Argv(vec!["/bin/true".to_string()])), None)
                    .expect("multi-vm true");
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                assert_eq!(out.exit_code, 0);
                hb.wait();
                rb.wait();
                sb.stop().unwrap();
                ms
            }));
        }
        hold_barrier.wait();
        let wall_ms = round2(t_wall.elapsed().as_secs_f64() * 1000.0);
        let mem_4x = sample_memory("3. 4× Concurrent CoW VMs alive");
        release_barrier.wait();
        let per_vm: Vec<f64> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        (wall_ms, summarize_ms(&per_vm), mem_4x)
    };
    mem_samples.push(mem_4x_vms.clone());

    let boot_snapshot = BootSnapshotReport {
        aot_warmup_ms,
        cold_boot_to_true_ms,
        warm_cow_restore_ms: summarize_ms(&warm_restore_samples),
        multi_vm_4x_wall_ms,
        multi_vm_4x_per_vm_ms,
    };

    // -------------------------------------------------------------------------
    // 2 & 3 & 4b: Main Long-Lived VM (Production Stacked VFS)
    // -------------------------------------------------------------------------
    let host_tmp = tempfile::tempdir().unwrap();
    populate_host_tree(&host_tmp.path().join("tree500"), 25, 20);
    fs::create_dir_all(host_tmp.path().join("out")).unwrap();
    fs::write(host_tmp.path().join("big_4m.bin"), vec![b'A'; 4 * 1024 * 1024]).unwrap();

    let prod_vfs = build_production_vfs(host_tmp.path());
    install_guest_elf(&prod_vfs, "/work/.b_getpid", &build_elf_getpid(50_000));
    install_guest_elf(
        &prod_vfs,
        "/work/.b_clk",
        &build_elf_clock_gettime(50_000),
    );
    install_guest_elf(
        &prod_vfs,
        "/work/.b_pipe",
        &build_elf_pipe_pingpong(10_000),
    );
    install_guest_elf(
        &prod_vfs,
        "/work/.b_mmap",
        &build_elf_mmap_fault(8, 4 * 1024 * 1024),
    );

    let sb = make_busybox_sandbox(
        bundle_path.clone(),
        Arc::clone(&prod_vfs),
        192,
        cache_dir.clone(),
        &rt,
    );
    sb.boot().expect("boot main benchmark VM");

    // 2. Command & kwtty Round-Trip
    eprintln!("[2/5] Command & kwtty Round-Trip...");
    // 1 warmup exec
    let _ = sb
        .exec(make_req(OsCommand::Shell("echo warmup".to_string())), None)
        .unwrap();

    let mut argv_true = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let o = sb
            .exec(make_req(OsCommand::Argv(vec!["/bin/true".to_string()])), None)
            .unwrap();
        assert_eq!(o.exit_code, 0);
        argv_true.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let mut shell_true = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let o = sb
            .exec(make_req(OsCommand::Shell("true".to_string())), None)
            .unwrap();
        assert_eq!(o.exit_code, 0);
        shell_true.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let mut shell_echo = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let o = sb
            .exec(make_req(OsCommand::Shell("echo hi".to_string())), None)
            .unwrap();
        assert_eq!(o.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&o.stdout_bytes).trim(), "hi");
        shell_echo.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let burst_rounds = cli.rounds.min(3);
    let mut burst_20x = Vec::with_capacity(burst_rounds);
    for _ in 0..burst_rounds {
        let t0 = Instant::now();
        for _ in 0..20 {
            let o = sb
                .exec(make_req(OsCommand::Shell("echo ok".to_string())), None)
                .unwrap();
            assert_eq!(o.exit_code, 0);
        }
        burst_20x.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let burst_stats = summarize_ms(&burst_20x);

    let payload_64 = vec![b'P'; 64];
    let mut stdin_64 = Vec::with_capacity(20);
    for _ in 0..20 {
        let mut r = make_req(OsCommand::Argv(vec!["/bin/cat".to_string()]));
        r.stdin = payload_64.clone();
        let t0 = Instant::now();
        let o = sb.exec(r, None).unwrap();
        assert_eq!(o.exit_code, 0);
        assert_eq!(o.stdout_bytes.len(), 64);
        stdin_64.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let payload_256k = vec![b'Z'; 256 * 1024];
    let mut stdin_256k = Vec::with_capacity(cli.rounds);
    for _ in 0..cli.rounds {
        let mut r = make_req(OsCommand::Argv(vec!["/bin/cat".to_string()]));
        r.stdin = payload_256k.clone();
        let t0 = Instant::now();
        let o = sb.exec(r, None).unwrap();
        assert_eq!(o.exit_code, 0);
        assert_eq!(o.stdout_bytes.len(), 256 * 1024);
        stdin_256k.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let stdin_256k_stats = summarize_ms(&stdin_256k);

    let command_kwtty = CommandKwttyReport {
        argv_true_ms: summarize_ms(&argv_true),
        shell_true_ms: summarize_ms(&shell_true),
        shell_echo_hi_ms: summarize_ms(&shell_echo),
        burst_20x_per_cmd_ms: round3(burst_stats.median_ms / 20.0),
        burst_20x_total_ms: burst_stats,
        stdin_64b_pipe_ms: summarize_ms(&stdin_64),
        stdin_256k_mib_per_s: round2(0.25 / (stdin_256k_stats.median_ms / 1000.0).max(1e-6)),
        stdin_256k_pipe_ms: stdin_256k_stats,
    };

    // 3. Guest Syscall & Compute Micro-Benchmarks
    eprintln!("[3/5] Guest Syscall & Compute Micro-Benchmarks...");
    // Copy static ELFs into guest /tmp (tmpfs) so execve doesn't add 9P fetch jitter.
    let cp_out = sb
        .exec(
            make_req(OsCommand::Shell(
                "cp /work/.b_getpid /work/.b_clk /work/.b_pipe /work/.b_mmap /tmp/ && \
                 chmod +x /tmp/.b_getpid /tmp/.b_clk /tmp/.b_pipe /tmp/.b_mmap"
                    .to_string(),
            )),
            None,
        )
        .unwrap();
    assert_eq!(cp_out.exit_code, 0);

    let getpid_50k = run_guest_elf_metric(&sb, "/tmp/.b_getpid", 50_000, cli.rounds);
    let clock_gettime_50k = run_guest_elf_metric(&sb, "/tmp/.b_clk", 50_000, cli.rounds);
    let pipe_pingpong_10k = run_guest_elf_metric(&sb, "/tmp/.b_pipe", 10_000, cli.rounds);

    let mmap_raw = run_guest_elf_metric(&sb, "/tmp/.b_mmap", 8 * 1024, cli.rounds);
    let mmap_sec = (mmap_raw.guest_elapsed_ms.median_ms / 1000.0).max(1e-9);
    let mmap_4m_fault_8x = MmapFaultMetric {
        rounds: 8,
        total_pages: 8 * 1024,
        total_mib: 32.0,
        guest_elapsed_ms: mmap_raw.guest_elapsed_ms,
        wall_ms: mmap_raw.wall_ms,
        pages_per_sec: round2((8 * 1024) as f64 / mmap_sec),
        mib_per_sec: round2(32.0 / mmap_sec),
    };

    // fork+exec(/bin/true) × 50 burst
    let fork_script = "i=0; while [ $i -lt 50 ]; do /bin/true; i=$((i+1)); done";
    let _ = sb
        .exec(make_req(OsCommand::Shell(fork_script.to_string())), None)
        .unwrap();
    let mut fork_ms = Vec::with_capacity(cli.rounds);
    for _ in 0..cli.rounds {
        let t0 = Instant::now();
        let o = sb
            .exec(make_req(OsCommand::Shell(fork_script.to_string())), None)
            .unwrap();
        assert_eq!(o.exit_code, 0);
        fork_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let fork_stats = summarize_ms(&fork_ms);
    let fork_exec_50x_true = SyscallBenchMetric {
        iterations: 50,
        guest_elapsed_ms: fork_stats.clone(),
        wall_ms: fork_stats.clone(),
        ops_per_sec: round2(50.0 / (fork_stats.median_ms / 1000.0).max(1e-9)),
        us_per_op: round3((fork_stats.median_ms * 1000.0) / 50.0),
    };

    // awk 200k loop (cold vs warm JIT + JIT telemetry delta)
    let awk_script =
        r#"awk 'BEGIN { s=0; for (i=1; i<=200000; i++) s = (s + i * 31) % 1000000007; print s }'"#;
    let jit_before: JitStatsSnapshot = sb.jit_stats();
    let t_awk_cold = Instant::now();
    let o_awk_cold = sb
        .exec(make_req(OsCommand::Shell(awk_script.to_string())), None)
        .unwrap();
    let awk_200k_cold_ms = round2(t_awk_cold.elapsed().as_secs_f64() * 1000.0);
    assert_eq!(o_awk_cold.exit_code, 0);

    let t_awk_warm = Instant::now();
    let o_awk_warm = sb
        .exec(make_req(OsCommand::Shell(awk_script.to_string())), None)
        .unwrap();
    let awk_200k_warm_ms = round2(t_awk_warm.elapsed().as_secs_f64() * 1000.0);
    assert_eq!(o_awk_warm.exit_code, 0);
    assert_eq!(o_awk_cold.stdout_bytes, o_awk_warm.stdout_bytes);
    let jit_after: JitStatsSnapshot = sb.jit_stats();

    let guest_syscalls = GuestSyscallReport {
        getpid_50k,
        clock_gettime_50k,
        pipe_pingpong_10k,
        mmap_4m_fault_8x,
        fork_exec_50x_true,
        awk_200k_cold_ms,
        awk_200k_warm_ms,
        jit_delta: JitStatsDelta {
            compiled_delta: jit_after.compiled.saturating_sub(jit_before.compiled),
            compile_ms_delta: round2(jit_after.compile_ms - jit_before.compile_ms),
            tier0_compiled: jit_after.tier0_compiled,
            tier1_upgraded: jit_after.tier1_upgraded,
            cache_hits: jit_after.cache_hits,
            disk_cache_hits: jit_after.disk_cache_hits,
        },
    };

    // 4b. Guest 9P Metadata & I/O Burst
    eprintln!("[4/5] VFS / VfsStageMirror / 9P2000.L / SqliteCowDisk...");
    sb.set_p9_profiling(true);
    let mnt_out = sb
        .exec(make_req(OsCommand::Shell("mount | grep 9p".to_string())), None)
        .unwrap();
    let mount_options = String::from_utf8_lossy(&mnt_out.stdout_bytes)
        .trim()
        .to_string();
    let negotiated_msize = sb.p9_profile_snapshot().negotiated_msize;

    let find_500_cold = run_p9_case(&sb, "find 500 cold", "find /work/tree500 -type f | wc -l", None);
    let find_500_warm = run_p9_case(&sb, "find 500 warm", "find /work/tree500 -type f | wc -l", None);
    let stat_500_cold = run_p9_case(&sb, "stat 500 cold", "ls -laR /work/tree500 >/dev/null", None);
    let stat_500_warm = run_p9_case(&sb, "stat 500 warm", "ls -laR /work/tree500 >/dev/null", None);
    let enoent_cmd =
        "i=0; while [ $i -lt 500 ]; do [ -e /work/tree500/no_such_file_$i ]; i=$((i+1)); done; true";
    let enoent_500_cold = run_p9_case(&sb, "enoent 500 cold", enoent_cmd, None);
    let enoent_500_warm = run_p9_case(&sb, "enoent 500 warm", enoent_cmd, None);
    let small_write_200 = run_p9_case(
        &sb,
        "small write 200",
        r#"i=0; while [ $i -lt 200 ]; do echo "hello $i" > /work/out/f_$i.txt; i=$((i+1)); done"#,
        None,
    );
    let small_read_200 = run_p9_case(
        &sb,
        "small read 200",
        "cat /work/out/f_*.txt | wc -c >/dev/null",
        None,
    );
    let stream_read_4m = run_p9_case(
        &sb,
        "stream read 4m",
        "dd if=/work/big_4m.bin of=/dev/null bs=262144 2>/dev/null",
        Some(4.0),
    );
    let stream_write_4m = run_p9_case(
        &sb,
        "stream write 4m",
        "dd if=/dev/zero of=/work/out_4m.bin bs=262144 count=16 2>/dev/null",
        Some(4.0),
    );

    let guest_9p = Guest9pReport {
        negotiated_msize,
        mount_options,
        find_500_cold,
        find_500_warm,
        stat_500_cold,
        stat_500_warm,
        enoent_500_cold,
        enoent_500_warm,
        small_write_200,
        small_read_200,
        stream_read_4m,
        stream_write_4m,
    };

    // 4d (part 1, 2 & 3 on main BusyBox VM): 9P copy_file_range 16 MiB CAS, tar 500-file, shell pipelines
    eprintln!(
        "[4d/5] Real-World Dev & Network Workloads (9P copy_file_range 16 MiB, tar, pipelines, 16 MiB HTTP RX+TX, Debian tools)..."
    );
    let copy_file_range_16m = bench_copy_file_range_16m(&sb, &prod_vfs, cli.rounds);
    let tar_workspace_500 = bench_tar_workspace_500(&sb);
    let shell_pipelines_500 = bench_shell_pipelines_500(&sb, cli.rounds);

    mem_samples.push(sample_memory("4. Post BusyBox workload suite"));
    sb.stop().unwrap();

    // 4d (part 4): Localhost HTTP 16 MiB RX + TX through SlirpNetStack (dedicated networked BusyBox VM)
    let (http_rx_16m, http_tx_16m) = bench_http_rx_tx_16m(&bundle_path, &cache_dir, &rt, cli.rounds);

    // 4a. VfsStageMirror (100-file and 500-file trees: MemoryVfs + SqliteVfs WAL)
    let vfs_stage_mirror = vec![
        bench_vfs_stage_mirror("MemoryVfs", false, 10, 10, cli.rounds),
        bench_vfs_stage_mirror("MemoryVfs", false, 25, 20, cli.rounds),
        bench_vfs_stage_mirror("SqliteVfs-WAL", true, 25, 20, cli.rounds),
    ];

    // 4c & 4d (part 5): Live Debian SqliteCowDisk + Debian dev tools (git/python3/sqlite3)
    let (sqlite_cow_disk, debian_dev_tools) = bench_sqlite_cow_disk(
        &bundle_path,
        debian_erofs.as_deref(),
        &cache_dir,
        &rt,
    );

    let real_world_workloads = RealWorldWorkloadsReport {
        http_rx_16m,
        http_tx_16m,
        copy_file_range_16m,
        tar_workspace_500,
        shell_pipelines_500,
        debian_dev_tools,
    };

    // 5. Memory Footprint Summary
    eprintln!("[5/5] Finalizing RSS & Report...");
    let mem_end = sample_memory("5. Post-suite final");
    mem_samples.push(mem_end.clone());

    let single_sample = &mem_samples[2];
    let single_vm_rss_delta_mib = round2(single_sample.resident_mib - mem_post_warmup.resident_mib);
    let single_vm_phys_delta_mib = match (
        single_sample.phys_footprint_mib,
        mem_post_warmup.phys_footprint_mib,
    ) {
        (Some(a), Some(b)) => Some(round2(a - b)),
        _ => None,
    };
    let per_extra_cow_vm_rss_mib =
        round2((mem_4x_vms.resident_mib - single_sample.resident_mib) / 3.0);
    let per_extra_cow_vm_phys_mib = match (
        mem_4x_vms.phys_footprint_mib,
        single_sample.phys_footprint_mib,
    ) {
        (Some(a), Some(b)) => Some(round2((a - b) / 3.0)),
        _ => None,
    };

    let memory_footprint = MemoryFootprintReport {
        samples: mem_samples,
        single_vm_rss_delta_mib,
        single_vm_phys_delta_mib,
        per_extra_cow_vm_rss_mib,
        per_extra_cow_vm_phys_mib,
        peak_rss_mib: mem_end.peak_rss_mib,
    };

    let report = OsE2eBenchReport {
        schema_version: 1,
        host_os: std::env::consts::OS.to_string(),
        host_arch: std::env::consts::ARCH.to_string(),
        host_cpus: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        wasmtime_version: "52.0.1".to_string(),
        bundle_path: bundle_path.display().to_string(),
        bundle_bytes,
        debian_erofs_path: debian_erofs.map(|p| p.display().to_string()),
        boot_snapshot,
        command_kwtty,
        guest_syscalls,
        vfs_stage_mirror,
        guest_9p,
        sqlite_cow_disk,
        real_world_workloads,
        memory_footprint,
    };

    let json = serde_json::to_string_pretty(&report).expect("serialize benchmark JSON");
    if let Some(ref out_path) = cli.json_out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).expect("create json output parent dir");
        }
        fs::write(out_path, &json).expect("write benchmark JSON");
        eprintln!("Wrote JSON report to {}", out_path.display());
    }

    if cli.json_only {
        println!("{json}");
    } else {
        println!("{}", format_markdown_summary(&report));
    }
}
