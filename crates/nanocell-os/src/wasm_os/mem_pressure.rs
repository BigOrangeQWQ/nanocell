// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! Cross-OS Global Memory Pressure Coordinator for `wasm-os` (256 / 512 MiB OOM-proof mode).
//!
//! Keeps `nanocell-os` within strict container and host memory budgets (down to 256 MiB / 512 MiB
//! containers) via:
//!
//! 1. **Cross-OS Host & Container Memory Probe ([`HostMemoryProbe`])**:
//!    - **Linux**: cgroup v2 (`/sys/fs/cgroup/memory.max`, `memory.high`, `memory.current`,
//!      walking `/proc/self/cgroup` hierarchy for nested Kubernetes/Docker/systemd limits) ->
//!      cgroup v1 fallback (`/sys/fs/cgroup/memory/memory.limit_in_bytes`, `memory.usage_in_bytes`) ->
//!      `/proc/meminfo` & `/proc/self/statm`.
//!    - **macOS**: `proc_pid_rusage` (`RUSAGE_INFO_V2`: `ri_phys_footprint` + `ri_resident_size`) +
//!      `sysctlbyname("hw.memsize")`.
//!    - **Windows**: `GlobalMemoryStatusEx` + `K32GetProcessMemoryInfo` via `kernel32.dll` (zero
//!      extra crate features, zero warnings).
//!    - **Explicit Override**: `NANOCELL_OS_MEM_BUDGET_MIB` environment variable.
//! 2. **Automatic Memory Profiles ([`MemProfile`] & [`MemProfileKnobs`])**:
//!    - [`MemProfile::Tiny256`] (`<= 320 MiB`)
//!    - [`MemProfile::Tight512`] (`<= 640 MiB`)
//!    - [`MemProfile::Standard`] (`> 640 MiB`)
//!
//!    returning exact recommended cache, pool, `kwemu` block-pool, and low-memory AOT knobs.
//! 3. **4-Stage Prioritized Shedding Coordinator ([`MemoryPressureCoordinator`])**:
//!    - [`PressureLevel::Normal`] (`< 70%`), [`PressureLevel::Soft`] (`>= 70%`),
//!      [`PressureLevel::Hard`] (`>= 85%`), [`PressureLevel::Critical`] (`>= 92%`).
//!    - Trait-based sheddable sinks ([`MemoryShedder`]) executed in strict ascending stage order:
//!      - Stage 1 ([`STAGE_STANDBY_VMS`]): standby VMs (`VmForkPool::evict_for_memory_pressure`)
//!      - Stage 2 ([`STAGE_HOST_CACHES`]): `GlobalJitModuleCache` LRU & `SqliteCowDisk` clean shards
//!      - Stage 3 ([`STAGE_GUEST_RECLAIM`]): guest `WASM_IRQ_DROP_CACHES` -> Balloon `wasm_mem_discard`
//!      - Stage 4 ([`STAGE_ADMISSION_GATE`]): admission backpressure (`try_acquire_spawn_permit`)
//!    - Zero-lock `< 5 ns` hot path ([`MemoryPressureCoordinator::cached_level`]) backed by an
//!      `AtomicU8` refreshed with a lock-free bounded minimum interval, plus pure-atomic telemetry.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard,
};
use std::time::{Duration, Instant};

/// Environment variable overriding the detected container/host memory budget in MiB.
pub const ENV_MEM_BUDGET_MIB: &str = "NANOCELL_OS_MEM_BUDGET_MIB";

/// One mebibyte in bytes.
pub const MIB: u64 = 1024 * 1024;

/// Upper bound (inclusive, in MiB) for [`MemProfile::Tiny256`].
pub const TINY_256_MAX_MIB: u64 = 320;

/// Upper bound (inclusive, in MiB) for [`MemProfile::Tight512`].
pub const TIGHT_512_MAX_MIB: u64 = 640;

/// Upper bound (inclusive, in MiB) for [`ContainerMemoryTier::Tiny256`].
pub const CONTAINER_TINY_256_MAX_MIB: u64 = 384;

/// Upper bound (inclusive, in MiB) for [`ContainerMemoryTier::Tight512`].
pub const CONTAINER_TIGHT_512_MAX_MIB: u64 = 768;

/// Upper bound (inclusive, in MiB) for [`ContainerMemoryTier::Medium`].
pub const CONTAINER_MEDIUM_MAX_MIB: u64 = 2048;

/// Fallback budget used only if every OS memory probe fails and no env override is set.
pub const DEFAULT_FALLBACK_LIMIT_BYTES: u64 = 512 * MIB;

/// Default minimum interval between OS memory probes on the hot path.
pub const DEFAULT_MIN_REFRESH_INTERVAL: Duration = Duration::from_millis(100);

/// Stage 1: Evict idle standby VMs (`VmForkPool::evict_for_memory_pressure`).
pub const STAGE_STANDBY_VMS: u8 = 1;
/// Stage 2: Trim host-side caches (`GlobalJitModuleCache` LRU & `SqliteCowDisk` clean shards).
pub const STAGE_HOST_CACHES: u8 = 2;
/// Stage 3: Reclaim guest Linux memory (`WASM_IRQ_DROP_CACHES` -> Balloon `wasm_mem_discard`).
pub const STAGE_GUEST_RECLAIM: u8 = 3;
/// Stage 4: Emergency reclaim & VM spawn admission backpressure.
pub const STAGE_ADMISSION_GATE: u8 = 4;

/// Cgroup v1 sentinel threshold above which `memory.limit_in_bytes` means "unlimited"
/// (typically `0x7fff_ffff_ffff_f000` = `9_223_372_036_854_771_712` on 64-bit Linux).
const CGROUP_UNLIMITED_THRESHOLD_BYTES: u64 = 1u64 << 58; // 256 PiB

// ---------------------------------------------------------------------------
// Panic-free local synchronization helpers (self-contained for standalone use)
// ---------------------------------------------------------------------------

#[inline]
fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[inline]
fn read_or_recover<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|e| e.into_inner())
}

#[inline]
fn write_or_recover<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|e| e.into_inner())
}

#[inline]
fn condvar_wait_timeout<'a, T>(
    cv: &Condvar,
    guard: MutexGuard<'a, T>,
    dur: Duration,
) -> (MutexGuard<'a, T>, bool) {
    match cv.wait_timeout(guard, dur) {
        Ok((g, res)) => (g, res.timed_out()),
        Err(e) => {
            let (g, res) = e.into_inner();
            (g, res.timed_out())
        }
    }
}

// ---------------------------------------------------------------------------
// Memory Profiles & Recommended Knobs
// ---------------------------------------------------------------------------

/// Coarse host/container memory tier used to size caches, pools, and AOT compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemProfile {
    /// Tight `<= 320 MiB` containers (e.g. 256 MiB edge/serverless sandboxes).
    Tiny256,
    /// Constrained `321..=640 MiB` containers (e.g. 512 MiB cloud workers).
    Tight512,
    /// Standard `> 640 MiB` containers, VMs, or developer workstations.
    Standard,
}

impl MemProfile {
    /// Classify a total/container memory limit in bytes into a [`MemProfile`].
    #[inline]
    pub fn from_limit_bytes(limit_bytes: u64) -> Self {
        if limit_bytes <= TINY_256_MAX_MIB * MIB {
            Self::Tiny256
        } else if limit_bytes <= TIGHT_512_MAX_MIB * MIB {
            Self::Tight512
        } else {
            Self::Standard
        }
    }

    /// Return the exact recommended runtime knobs for this memory profile.
    #[inline]
    pub const fn knobs(self) -> MemProfileKnobs {
        match self {
            Self::Tiny256 => MemProfileKnobs {
                profile: Self::Tiny256,
                max_warm_vms: 0,
                jit_cache_budget_bytes: 8 * 1024 * 1024,
                disk_clean_shard_budget_bytes: 2 * 1024 * 1024,
                low_mem_aot: true,
                kwemu_block_pool_bytes: 4 * 1024 * 1024,
            },
            Self::Tight512 => MemProfileKnobs {
                profile: Self::Tight512,
                max_warm_vms: 1,
                jit_cache_budget_bytes: 24 * 1024 * 1024,
                disk_clean_shard_budget_bytes: 8 * 1024 * 1024,
                low_mem_aot: true,
                kwemu_block_pool_bytes: 8 * 1024 * 1024,
            },
            Self::Standard => MemProfileKnobs {
                profile: Self::Standard,
                max_warm_vms: 4,
                jit_cache_budget_bytes: 64 * 1024 * 1024,
                disk_clean_shard_budget_bytes: 32 * 1024 * 1024,
                low_mem_aot: false,
                kwemu_block_pool_bytes: 16 * 1024 * 1024,
            },
        }
    }
}

/// Concrete sizing knobs derived from [`MemProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemProfileKnobs {
    pub profile: MemProfile,
    /// Maximum idle warm standby VMs retained in `VmForkPool`.
    pub max_warm_vms: usize,
    /// In-memory byte cap for `GlobalJitModuleCache`.
    pub jit_cache_budget_bytes: usize,
    /// Total byte cap across all `SqliteCowDisk` clean block cache shards.
    pub disk_clean_shard_budget_bytes: usize,
    /// Whether cold `.cwasm` precompilation must use low-memory sequential Cranelift mode.
    pub low_mem_aot: bool,
    /// Byte budget for `kwemu`'s guest block/translation pool.
    pub kwemu_block_pool_bytes: usize,
}

impl MemProfileKnobs {
    /// Detect the current host/container profile (honoring `NANOCELL_OS_MEM_BUDGET_MIB`)
    /// and return its recommended knobs.
    pub fn detect() -> Self {
        let snap = HostMemoryProbe::from_env().sample();
        MemProfile::from_limit_bytes(snap.limit_bytes).knobs()
    }
}

/// Container/host memory tier used for strict 256/512 MiB survival policies across
/// `kwemu` code cache, JIT module caches, file-backed `.cwasm` loading, and AOT compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContainerMemoryTier {
    /// Ultra-tight `<= 384 MiB` containers (e.g., 256 MiB edge/serverless sandboxes).
    Tiny256,
    /// Tight `385..=768 MiB` containers (e.g., 512 MiB cloud workers).
    Tight512,
    /// Medium `769..=2048 MiB` containers or small VMs (1–2 GiB).
    Medium,
    /// Large `> 2048 MiB` hosts or workstations (4+ GiB).
    Large,
}

impl ContainerMemoryTier {
    /// Classify a container/host memory limit in bytes into a [`ContainerMemoryTier`].
    #[inline]
    pub const fn from_limit_bytes(limit_bytes: u64) -> Self {
        if limit_bytes <= CONTAINER_TINY_256_MAX_MIB * MIB {
            Self::Tiny256
        } else if limit_bytes <= CONTAINER_TIGHT_512_MAX_MIB * MIB {
            Self::Tight512
        } else if limit_bytes <= CONTAINER_MEDIUM_MAX_MIB * MIB {
            Self::Medium
        } else {
            Self::Large
        }
    }

    /// Detect the current host/container memory tier (honoring `NANOCELL_OS_MEM_BUDGET_MIB`).
    pub fn detect() -> Self {
        let snap = HostMemoryProbe::from_env().sample();
        Self::from_limit_bytes(snap.limit_bytes)
    }

    /// Returns `true` for constrained 256/512 MiB container tiers (`<= 768 MiB`).
    #[inline]
    pub const fn is_constrained(&self) -> bool {
        matches!(self, Self::Tiny256 | Self::Tight512)
    }

    /// Recommended `kw.cache` guest translation cache size in MiB:
    /// - `Tiny256` (`<= 384 MiB`): locked to `9 MiB`
    /// - `Tight512` (`<= 768 MiB`): `12 MiB`
    /// - `Medium` (`<= 2 GiB`): `16 MiB`
    /// - `Large` (`> 2 GiB`): `24 MiB`
    #[inline]
    pub const fn kw_cache_mib(&self) -> u32 {
        match self {
            Self::Tiny256 => 9,
            Self::Tight512 => 12,
            Self::Medium => 16,
            Self::Large => 24,
        }
    }

    /// Strict byte cap for host JIT / Super-JIT module caches:
    /// - `Tiny256`: `16 MiB`
    /// - `Tight512`: `32 MiB`
    /// - `Medium`: `64 MiB`
    /// - `Large`: `128 MiB`
    #[inline]
    pub const fn jit_module_cache_budget_bytes(&self) -> usize {
        match self {
            Self::Tiny256 => 16 * 1024 * 1024,
            Self::Tight512 => 32 * 1024 * 1024,
            Self::Medium => 64 * 1024 * 1024,
            Self::Large => 128 * 1024 * 1024,
        }
    }

    /// Whether JIT / Super-JIT modules should be written atomically to disk `.cwasm` and
    /// loaded via `Module::deserialize_file` so cold code pages are OS-reclaimable file pages.
    #[inline]
    pub const fn prefer_file_backed_jit_mmap(&self) -> bool {
        matches!(self, Self::Tiny256 | Self::Tight512)
    }

    /// Whether `unkernel.cwasm` AOT compilation should default to `OptLevel::SpeedAndSize`.
    #[inline]
    pub const fn prefer_kernel_speed_and_size(&self) -> bool {
        matches!(self, Self::Tiny256 | Self::Tight512)
    }

    /// Whether cold `.cwasm` compilation must stay strictly out-of-process (`nanocell_cwasm_precompile`)
    /// so Cranelift's transient arenas are reclaimed by the OS on subprocess exit.
    #[inline]
    pub const fn prefer_subprocess_only_aot(&self) -> bool {
        matches!(self, Self::Tiny256 | Self::Tight512)
    }

    /// Whether on-demand async Wasm fibers should use [`ReclaimableHostStackCreator`]
    /// (`Config::with_host_stack`) so stack pages are `madvise`-reclaimed immediately on drop.
    #[inline]
    pub const fn prefer_reclaimable_host_stack(&self) -> bool {
        matches!(self, Self::Tiny256 | Self::Tight512)
    }
}

// ---------------------------------------------------------------------------
// Reclaimable Host Stack Telemetry (`Config::with_host_stack`)
// ---------------------------------------------------------------------------

/// Point-in-time atomic telemetry snapshot for custom reclaimable Wasmtime host stacks
/// (`Config::with_host_stack`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostStackTelemetrySnapshot {
    /// Number of currently live async fiber stacks allocated by the custom stack creator.
    pub active_stacks: usize,
    /// Number of `madvise`-reclaimed idle stack VA mappings parked for reuse.
    pub cached_idle_stacks: usize,
    /// Estimated currently resident bytes across all active custom host stacks.
    pub resident_bytes: u64,
    /// Peak resident bytes observed across custom host stacks.
    pub peak_resident_bytes: u64,
    /// Cumulative fresh `mmap` stack allocations.
    pub allocations_total: u64,
    /// Cumulative warm-VA stack reuses from the idle pool.
    pub reuses_total: u64,
    /// Cumulative `madvise` reclamation calls (`MADV_FREE_REUSABLE` / `MADV_DONTNEED`).
    pub reclaim_ops_total: u64,
    /// Cumulative stack bytes advised back to the OS.
    pub reclaimed_bytes_total: u64,
    /// Cumulative `munmap` releases (drop overflow or memory-pressure shed).
    pub unmaps_total: u64,
}

/// Lock-free atomic telemetry counters for [`crate::wasm_os::artifacts::ReclaimableHostStackCreator`].
#[derive(Debug, Default)]
pub struct HostStackTelemetry {
    active_stacks: AtomicUsize,
    cached_idle_stacks: AtomicUsize,
    resident_bytes: AtomicU64,
    peak_resident_bytes: AtomicU64,
    allocations_total: AtomicU64,
    reuses_total: AtomicU64,
    reclaim_ops_total: AtomicU64,
    reclaimed_bytes_total: AtomicU64,
    unmaps_total: AtomicU64,
}

impl HostStackTelemetry {
    /// Construct a fresh zeroed telemetry tracker (useful for isolated unit tests).
    pub const fn new() -> Self {
        Self {
            active_stacks: AtomicUsize::new(0),
            cached_idle_stacks: AtomicUsize::new(0),
            resident_bytes: AtomicU64::new(0),
            peak_resident_bytes: AtomicU64::new(0),
            allocations_total: AtomicU64::new(0),
            reuses_total: AtomicU64::new(0),
            reclaim_ops_total: AtomicU64::new(0),
            reclaimed_bytes_total: AtomicU64::new(0),
            unmaps_total: AtomicU64::new(0),
        }
    }

    #[inline]
    fn bump_resident_and_peak(&self, bytes: usize) {
        let next = self
            .resident_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed)
            .saturating_add(bytes as u64);
        let mut peak = self.peak_resident_bytes.load(Ordering::Relaxed);
        while next > peak {
            match self.peak_resident_bytes.compare_exchange_weak(
                peak,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(cur) => peak = cur,
            }
        }
    }

    /// Record a freshly `mmap`'d stack becoming active.
    #[inline]
    pub fn record_alloc(&self, stack_bytes: usize) {
        self.allocations_total.fetch_add(1, Ordering::Relaxed);
        self.active_stacks.fetch_add(1, Ordering::Relaxed);
        self.bump_resident_and_peak(stack_bytes);
    }

    /// Record a parked idle stack VA mapping being reused for a new fiber.
    #[inline]
    pub fn record_reuse(&self, stack_bytes: usize) {
        self.reuses_total.fetch_add(1, Ordering::Relaxed);
        self.cached_idle_stacks.fetch_sub(1, Ordering::Relaxed);
        self.active_stacks.fetch_add(1, Ordering::Relaxed);
        self.bump_resident_and_peak(stack_bytes);
    }

    /// Record an active stack finishing and advising its pages back to the OS.
    #[inline]
    pub fn record_drop_reclaimed(&self, stack_bytes: usize, parked_in_cache: bool) {
        self.active_stacks.fetch_sub(1, Ordering::Relaxed);
        let mut cur = self.resident_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(stack_bytes as u64);
            match self.resident_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.reclaim_ops_total.fetch_add(1, Ordering::Relaxed);
        self.reclaimed_bytes_total
            .fetch_add(stack_bytes as u64, Ordering::Relaxed);
        if parked_in_cache {
            self.cached_idle_stacks.fetch_add(1, Ordering::Relaxed);
        } else {
            self.unmaps_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Record an idle cached stack being unmapped (e.g. under memory pressure or creator drop).
    #[inline]
    pub fn record_idle_unmap(&self) {
        self.cached_idle_stacks.fetch_sub(1, Ordering::Relaxed);
        self.unmaps_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Capture a lock-free snapshot of all custom host-stack counters.
    #[inline]
    pub fn snapshot(&self) -> HostStackTelemetrySnapshot {
        HostStackTelemetrySnapshot {
            active_stacks: self.active_stacks.load(Ordering::Relaxed),
            cached_idle_stacks: self.cached_idle_stacks.load(Ordering::Relaxed),
            resident_bytes: self.resident_bytes.load(Ordering::Relaxed),
            peak_resident_bytes: self.peak_resident_bytes.load(Ordering::Relaxed),
            allocations_total: self.allocations_total.load(Ordering::Relaxed),
            reuses_total: self.reuses_total.load(Ordering::Relaxed),
            reclaim_ops_total: self.reclaim_ops_total.load(Ordering::Relaxed),
            reclaimed_bytes_total: self.reclaimed_bytes_total.load(Ordering::Relaxed),
            unmaps_total: self.unmaps_total.load(Ordering::Relaxed),
        }
    }
}

/// Process-wide singleton atomic telemetry for [`crate::wasm_os::artifacts::ReclaimableHostStackCreator`].
pub fn global_host_stack_telemetry() -> &'static HostStackTelemetry {
    static TELEMETRY: HostStackTelemetry = HostStackTelemetry::new();
    &TELEMETRY
}

// ---------------------------------------------------------------------------
// Cross-OS Memory Probe & Pure Parsers
// ---------------------------------------------------------------------------

/// Provenance of the effective memory limit reported by a probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LimitSource {
    /// Explicitly configured via `NANOCELL_OS_MEM_BUDGET_MIB`.
    EnvOverride,
    /// Linux cgroup v2 `memory.max`.
    CgroupV2Max,
    /// Linux cgroup v2 `memory.high` (when stricter than `memory.max`).
    CgroupV2High,
    /// Linux cgroup v1 `memory.limit_in_bytes`.
    CgroupV1,
    /// Physical host memory (`/proc/meminfo`, `sysctl hw.memsize`, `GlobalMemoryStatusEx`).
    HostPhysical,
    /// Safe fallback when no OS probe could determine a limit.
    FallbackDefault,
}

/// Point-in-time memory reading from the host or container runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryProbeSnapshot {
    /// Effective upper memory budget in bytes.
    pub limit_bytes: u64,
    /// Current memory usage counted against `limit_bytes` in bytes.
    pub usage_bytes: u64,
    /// Process resident set size (RSS) in bytes (when available).
    pub resident_bytes: u64,
    /// Process physical footprint in bytes (macOS `ri_phys_footprint`, Windows private commit,
    /// Linux cgroup current or RSS).
    pub phys_footprint_bytes: u64,
    /// Total physical RAM on the host machine in bytes (0 if unknown).
    pub host_total_bytes: u64,
    /// Available physical RAM on the host machine in bytes (0 if unknown).
    pub host_available_bytes: u64,
    /// Where `limit_bytes` came from.
    pub source: LimitSource,
}

impl MemoryProbeSnapshot {
    /// Usage expressed in permille (`0..=1000+`, where `700` == `70.0%`).
    /// Returns `0` if `limit_bytes == 0`.
    #[inline]
    pub fn usage_permille(&self) -> u32 {
        if self.limit_bytes == 0 {
            return 0;
        }
        let pm = (self.usage_bytes as u128)
            .saturating_mul(1000)
            .checked_div(self.limit_bytes as u128)
            .unwrap_or(0);
        pm.min(u32::MAX as u128) as u32
    }

    /// Usage ratio (`usage_bytes / limit_bytes`), or `0.0` if `limit_bytes == 0`.
    #[inline]
    pub fn usage_ratio(&self) -> f64 {
        if self.limit_bytes == 0 {
            return 0.0;
        }
        self.usage_bytes as f64 / self.limit_bytes as f64
    }

    /// Remaining headroom before hitting `limit_bytes`.
    #[inline]
    pub fn headroom_bytes(&self) -> u64 {
        self.limit_bytes.saturating_sub(self.usage_bytes)
    }

    /// Derived [`MemProfile`] for this snapshot's `limit_bytes`.
    #[inline]
    pub fn profile(&self) -> MemProfile {
        MemProfile::from_limit_bytes(self.limit_bytes)
    }

    /// Derived [`ContainerMemoryTier`] for this snapshot's `limit_bytes`.
    #[inline]
    pub fn container_tier(&self) -> ContainerMemoryTier {
        ContainerMemoryTier::from_limit_bytes(self.limit_bytes)
    }
}

/// Pluggable memory probe trait (implemented by [`HostMemoryProbe`] and test fakes).
pub trait MemoryProbe: Send + Sync {
    fn sample(&self) -> MemoryProbeSnapshot;
}

/// Parsed fields from Linux `/proc/meminfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcMeminfo {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// Parse `NANOCELL_OS_MEM_BUDGET_MIB` value (positive integer MiB -> bytes).
pub fn parse_env_budget_mib(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mib: u64 = trimmed.parse().ok()?;
    if mib == 0 {
        return None;
    }
    mib.checked_mul(MIB)
}

/// Parse a cgroup v2 or v1 memory limit file (`memory.max`, `memory.high`, `memory.limit_in_bytes`).
///
/// Returns `None` for `"max"`, empty/malformed text, `0`, or kernel unlimited sentinel values.
pub fn parse_cgroup_limit_value(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let bytes: u64 = trimmed.parse().ok()?;
    if bytes == 0 || bytes >= CGROUP_UNLIMITED_THRESHOLD_BYTES {
        return None;
    }
    Some(bytes)
}

/// Parse cgroup v2 `memory.max` and `memory.high` contents, choosing the tightest finite bound.
pub fn parse_cgroup_v2_limits(
    max_raw: Option<&str>,
    high_raw: Option<&str>,
) -> Option<(u64, LimitSource)> {
    let max_val = max_raw.and_then(parse_cgroup_limit_value);
    let high_val = high_raw.and_then(parse_cgroup_limit_value);
    match (max_val, high_val) {
        (Some(m), Some(h)) => {
            if h < m {
                Some((h, LimitSource::CgroupV2High))
            } else {
                Some((m, LimitSource::CgroupV2Max))
            }
        }
        (Some(m), None) => Some((m, LimitSource::CgroupV2Max)),
        (None, Some(h)) => Some((h, LimitSource::CgroupV2High)),
        (None, None) => None,
    }
}

/// Parse cgroup `memory.current` or `memory.usage_in_bytes`.
pub fn parse_cgroup_usage_value(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

/// Extract the unified cgroup v2 relative path from `/proc/self/cgroup` (line `0::<path>`).
pub fn parse_proc_self_cgroup_v2_path(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let mut parts = line.splitn(3, ':');
        let id = parts.next()?.trim();
        let controllers = parts.next()?.trim();
        let path = parts.next()?.trim();
        if id == "0" && controllers.is_empty() {
            let clean = path.trim_start_matches('/');
            return Some(clean.to_string());
        }
    }
    None
}

/// Extract the cgroup v1 `memory` controller relative path from `/proc/self/cgroup`.
pub fn parse_proc_self_cgroup_v1_mem_path(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let mut parts = line.splitn(3, ':');
        let _id = parts.next()?;
        let controllers = parts.next()?.trim();
        let path = parts.next()?.trim();
        if controllers.split(',').any(|c| c.trim() == "memory") {
            let clean = path.trim_start_matches('/');
            return Some(clean.to_string());
        }
    }
    None
}

/// Parse Linux `/proc/meminfo` (`MemTotal`, `MemAvailable`, with `MemFree + Buffers + Cached` fallback).
pub fn parse_proc_meminfo(raw: &str) -> ProcMeminfo {
    let mut total_kib: Option<u64> = None;
    let mut avail_kib: Option<u64> = None;
    let mut free_kib: u64 = 0;
    let mut buffers_kib: u64 = 0;
    let mut cached_kib: u64 = 0;

    for line in raw.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(num_str) = rest.split_whitespace().next() else {
            continue;
        };
        let Ok(val) = num_str.parse::<u64>() else {
            continue;
        };
        match key.trim() {
            "MemTotal" => total_kib = Some(val),
            "MemAvailable" => avail_kib = Some(val),
            "MemFree" => free_kib = val,
            "Buffers" => buffers_kib = val,
            "Cached" => cached_kib = val,
            _ => {}
        }
    }

    let total_bytes = total_kib.unwrap_or(0).saturating_mul(1024);
    let available_bytes = avail_kib
        .unwrap_or_else(|| free_kib.saturating_add(buffers_kib).saturating_add(cached_kib))
        .saturating_mul(1024);
    ProcMeminfo {
        total_bytes,
        available_bytes,
    }
}

/// Parse the resident page count (2nd field) from Linux `/proc/self/statm` and convert to bytes.
pub fn parse_proc_statm_rss_bytes(raw: &str, page_size: u64) -> Option<u64> {
    if page_size == 0 {
        return None;
    }
    let mut it = raw.split_whitespace();
    let _size_pages = it.next()?;
    let resident_pages: u64 = it.next()?.parse().ok()?;
    resident_pages.checked_mul(page_size)
}

/// Walk a cgroup v2 directory hierarchy from the process's leaf cgroup (from `/proc/self/cgroup`)
/// up to `v2_root`, returning the tightest finite `(limit_bytes, LimitSource)` and the leaf's
/// `memory.current` usage if present.
pub fn read_cgroup_v2_from_root(
    v2_root: &Path,
    proc_cgroup: Option<&str>,
) -> (Option<(u64, LimitSource)>, Option<u64>) {
    if !v2_root.join("cgroup.controllers").exists()
        && !v2_root.join("memory.max").exists()
        && !v2_root.join("memory.high").exists()
    {
        return (None, None);
    }

    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(rel) = proc_cgroup.and_then(parse_proc_self_cgroup_v2_path)
        && !rel.is_empty()
    {
        let mut cur = v2_root.join(rel);
        while cur.starts_with(v2_root) {
            dirs.push(cur.clone());
            if cur == v2_root {
                break;
            }
            if !cur.pop() {
                break;
            }
        }
    }
    if dirs.is_empty() || dirs.last().map(PathBuf::as_path) != Some(v2_root) {
        dirs.push(v2_root.to_path_buf());
    }

    let mut cg_limit: Option<(u64, LimitSource)> = None;
    let mut cg_usage: Option<u64> = None;

    for dir in &dirs {
        if cg_usage.is_none() {
            cg_usage = fs::read_to_string(dir.join("memory.current"))
                .ok()
                .and_then(|s| parse_cgroup_usage_value(&s));
        }
        let max_raw = fs::read_to_string(dir.join("memory.max")).ok();
        let high_raw = fs::read_to_string(dir.join("memory.high")).ok();
        if let Some((lim, src)) = parse_cgroup_v2_limits(max_raw.as_deref(), high_raw.as_deref()) {
            cg_limit = match cg_limit {
                Some((prev, prev_src)) if prev <= lim => Some((prev, prev_src)),
                _ => Some((lim, src)),
            };
        }
    }

    (cg_limit, cg_usage)
}

/// Walk a cgroup v1 `memory` controller hierarchy from the process's leaf cgroup up to `v1_root`,
/// returning the tightest finite limit strictly below `host_total` (if known) and `memory.usage_in_bytes`.
pub fn read_cgroup_v1_from_root(
    v1_root: &Path,
    proc_cgroup: Option<&str>,
    host_total: u64,
) -> (Option<(u64, LimitSource)>, Option<u64>) {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(rel) = proc_cgroup.and_then(parse_proc_self_cgroup_v1_mem_path)
        && !rel.is_empty()
    {
        let mut cur = v1_root.join(rel);
        while cur.starts_with(v1_root) {
            dirs.push(cur.clone());
            if cur == v1_root {
                break;
            }
            if !cur.pop() {
                break;
            }
        }
    }
    if dirs.is_empty() || dirs.last().map(PathBuf::as_path) != Some(v1_root) {
        dirs.push(v1_root.to_path_buf());
    }

    let mut cg_limit: Option<(u64, LimitSource)> = None;
    let mut cg_usage: Option<u64> = None;

    for dir in &dirs {
        if cg_usage.is_none() {
            cg_usage = fs::read_to_string(dir.join("memory.usage_in_bytes"))
                .ok()
                .and_then(|s| parse_cgroup_usage_value(&s));
        }
        if let Some(lim) = fs::read_to_string(dir.join("memory.limit_in_bytes"))
            .ok()
            .and_then(|s| parse_cgroup_limit_value(&s))
            && (host_total == 0 || lim < host_total)
        {
            cg_limit = match cg_limit {
                Some((prev, prev_src)) if prev <= lim => Some((prev, prev_src)),
                _ => Some((lim, LimitSource::CgroupV1)),
            };
        }
    }

    (cg_limit, cg_usage)
}

/// Real cross-OS host/container memory probe.
#[derive(Debug, Clone)]
pub struct HostMemoryProbe {
    env_budget_bytes: Option<u64>,
}

impl HostMemoryProbe {
    /// Construct a probe honoring `NANOCELL_OS_MEM_BUDGET_MIB` if set in the process environment.
    pub fn from_env() -> Self {
        let env_budget_bytes = std::env::var(ENV_MEM_BUDGET_MIB)
            .ok()
            .and_then(|v| parse_env_budget_mib(&v));
        Self { env_budget_bytes }
    }

    /// Construct a probe with an explicit optional budget override in bytes.
    pub const fn with_override(env_budget_bytes: Option<u64>) -> Self {
        Self { env_budget_bytes }
    }

    /// Return the configured override budget in bytes, if any.
    #[inline]
    pub const fn env_budget_bytes(&self) -> Option<u64> {
        self.env_budget_bytes
    }
}

impl Default for HostMemoryProbe {
    fn default() -> Self {
        Self::from_env()
    }
}

impl MemoryProbe for HostMemoryProbe {
    fn sample(&self) -> MemoryProbeSnapshot {
        sample_platform_memory(self.env_budget_bytes)
    }
}

// ---------------------------------------------------------------------------
// Platform-specific probe implementations
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn sample_platform_memory(env_budget_bytes: Option<u64>) -> MemoryProbeSnapshot {
    unsafe extern "C" {
        fn getpagesize() -> std::ffi::c_int;
    }

    let page_size = {
        // SAFETY: `getpagesize()` is an infallible POSIX/Linux call with no preconditions.
        let ps = unsafe { getpagesize() };
        if ps > 0 { ps as u64 } else { 4096 }
    };

    let meminfo = fs::read_to_string("/proc/meminfo")
        .map(|s| parse_proc_meminfo(&s))
        .unwrap_or_default();

    let process_rss = fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| parse_proc_statm_rss_bytes(&s, page_size))
        .unwrap_or(0);

    let proc_cgroup = fs::read_to_string("/proc/self/cgroup").ok();

    // 1. Try cgroup v2 first; 2. fall back to cgroup v1 if v2 reports no finite limit.
    let (mut cg_limit, mut cg_usage) =
        read_cgroup_v2_from_root(Path::new("/sys/fs/cgroup"), proc_cgroup.as_deref());
    if cg_limit.is_none() {
        let (v1_limit, v1_usage) = read_cgroup_v1_from_root(
            Path::new("/sys/fs/cgroup/memory"),
            proc_cgroup.as_deref(),
            meminfo.total_bytes,
        );
        cg_limit = v1_limit;
        if cg_usage.is_none() {
            cg_usage = v1_usage;
        }
    }

    let (limit_bytes, source, usage_bytes) = if let Some(env_lim) = env_budget_bytes {
        // Explicit env budget: track container usage if inside a bounded cgroup, else process RSS.
        let usage = if cg_limit.is_some() {
            cg_usage.unwrap_or(process_rss).max(process_rss)
        } else {
            process_rss
        };
        (env_lim, LimitSource::EnvOverride, usage)
    } else if let Some((lim, src)) = cg_limit {
        let usage = cg_usage.unwrap_or(process_rss).max(process_rss);
        (lim, src, usage)
    } else if meminfo.total_bytes > 0 {
        (meminfo.total_bytes, LimitSource::HostPhysical, process_rss)
    } else {
        (
            DEFAULT_FALLBACK_LIMIT_BYTES,
            LimitSource::FallbackDefault,
            process_rss,
        )
    };

    let phys_footprint_bytes = cg_usage.unwrap_or(process_rss);

    MemoryProbeSnapshot {
        limit_bytes,
        usage_bytes,
        resident_bytes: process_rss,
        phys_footprint_bytes,
        host_total_bytes: meminfo.total_bytes,
        host_available_bytes: meminfo.available_bytes,
        source,
    }
}

#[cfg(target_os = "macos")]
fn sample_platform_memory(env_budget_bytes: Option<u64>) -> MemoryProbeSnapshot {
    use std::ffi::{c_char, c_int, c_void};
    use std::mem::size_of;
    use std::ptr;

    const RUSAGE_INFO_V2: c_int = 2;

    /// Exact ABI layout of macOS `<sys/resource.h>` `struct rusage_info_v2`.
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
        fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
        fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
    }

    // 1. Query process footprint and RSS via `proc_pid_rusage(RUSAGE_INFO_V2)`.
    let mut rusage = RusageInfoV2::default();
    let pid = std::process::id() as c_int;
    // SAFETY: `rusage` has the exact `struct rusage_info_v2` layout and is properly aligned.
    let rc_rusage = unsafe {
        proc_pid_rusage(
            pid,
            RUSAGE_INFO_V2,
            (&raw mut rusage).cast::<c_void>(),
        )
    };
    let (resident_bytes, phys_footprint_bytes) = if rc_rusage == 0 {
        (rusage.ri_resident_size, rusage.ri_phys_footprint)
    } else {
        (0, 0)
    };

    // 2. Query total physical memory via `sysctlbyname("hw.memsize")`.
    let mut memsize: u64 = 0;
    let mut memsize_len: usize = size_of::<u64>();
    // SAFETY: `c"hw.memsize"` is NUL-terminated; `memsize` has size `memsize_len`.
    let rc_sysctl = unsafe {
        sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&raw mut memsize).cast::<c_void>(),
            &raw mut memsize_len,
            ptr::null_mut(),
            0,
        )
    };
    let host_total_bytes = if rc_sysctl == 0 && memsize_len == size_of::<u64>() {
        memsize
    } else {
        0
    };

    // Prefer `ri_phys_footprint` (macOS's true dirty + compressed footprint) with RSS fallback.
    let usage_bytes = if phys_footprint_bytes > 0 {
        phys_footprint_bytes
    } else {
        resident_bytes
    };

    let (limit_bytes, source) = if let Some(env_lim) = env_budget_bytes {
        (env_lim, LimitSource::EnvOverride)
    } else if host_total_bytes > 0 {
        (host_total_bytes, LimitSource::HostPhysical)
    } else {
        (DEFAULT_FALLBACK_LIMIT_BYTES, LimitSource::FallbackDefault)
    };

    MemoryProbeSnapshot {
        limit_bytes,
        usage_bytes,
        resident_bytes,
        phys_footprint_bytes,
        host_total_bytes,
        host_available_bytes: host_total_bytes.saturating_sub(usage_bytes),
        source,
    }
}

#[cfg(target_os = "windows")]
fn sample_platform_memory(env_budget_bytes: Option<u64>) -> MemoryProbeSnapshot {
    use std::ffi::c_void;
    use std::mem::size_of;

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    let mut status = MemoryStatusEx {
        dw_length: size_of::<MemoryStatusEx>() as u32,
        ..MemoryStatusEx::default()
    };
    // SAFETY: `status` has exact Win32 `MEMORYSTATUSEX` layout and `dw_length` set.
    let ok_status = unsafe { GlobalMemoryStatusEx(&raw mut status) } != 0;
    let host_total_bytes = if ok_status { status.ull_total_phys } else { 0 };
    let host_available_bytes = if ok_status { status.ull_avail_phys } else { 0 };

    let mut pmc = ProcessMemoryCounters {
        cb: size_of::<ProcessMemoryCounters>() as u32,
        ..ProcessMemoryCounters::default()
    };
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle valid for `K32GetProcessMemoryInfo`.
    let ok_pmc = unsafe {
        K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            &raw mut pmc,
            size_of::<ProcessMemoryCounters>() as u32,
        )
    } != 0;
    let (resident_bytes, phys_footprint_bytes) = if ok_pmc {
        (pmc.working_set_size as u64, pmc.pagefile_usage as u64)
    } else {
        (0, 0)
    };
    let usage_bytes = resident_bytes.max(phys_footprint_bytes);

    let (limit_bytes, source) = if let Some(env_lim) = env_budget_bytes {
        (env_lim, LimitSource::EnvOverride)
    } else if host_total_bytes > 0 {
        (host_total_bytes, LimitSource::HostPhysical)
    } else {
        (DEFAULT_FALLBACK_LIMIT_BYTES, LimitSource::FallbackDefault)
    };

    MemoryProbeSnapshot {
        limit_bytes,
        usage_bytes,
        resident_bytes,
        phys_footprint_bytes,
        host_total_bytes,
        host_available_bytes,
        source,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn sample_platform_memory(env_budget_bytes: Option<u64>) -> MemoryProbeSnapshot {
    let (limit_bytes, source) = match env_budget_bytes {
        Some(lim) => (lim, LimitSource::EnvOverride),
        None => (DEFAULT_FALLBACK_LIMIT_BYTES, LimitSource::FallbackDefault),
    };
    MemoryProbeSnapshot {
        limit_bytes,
        usage_bytes: 0,
        resident_bytes: 0,
        phys_footprint_bytes: 0,
        host_total_bytes: 0,
        host_available_bytes: 0,
        source,
    }
}

// ---------------------------------------------------------------------------
// Pressure Levels, Thresholds, and Sheddable Sinks
// ---------------------------------------------------------------------------

/// Discrete global memory pressure state.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PressureLevel {
    /// `< 70%` of effective memory budget.
    Normal = 0,
    /// `>= 70%` and `< 85%`: shed standby VMs and host caches.
    Soft = 1,
    /// `>= 85%` and `< 92%`: also trigger guest `drop_caches` / balloon discard.
    Hard = 2,
    /// `>= 92%`: aggressive full-stage reclaim + Stage 4 spawn admission backpressure.
    Critical = 3,
}

impl PressureLevel {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Normal,
            1 => Self::Soft,
            2 => Self::Hard,
            _ => Self::Critical,
        }
    }

    /// Classify a memory usage reading against configured thresholds.
    #[inline]
    pub fn classify(usage_bytes: u64, limit_bytes: u64, thresholds: PressureThresholds) -> Self {
        if limit_bytes == 0 {
            return Self::Normal;
        }
        let pm = ((usage_bytes as u128)
            .saturating_mul(1000)
            .checked_div(limit_bytes as u128)
            .unwrap_or(0))
        .min(u32::MAX as u128) as u32;
        if pm >= thresholds.critical_permille {
            Self::Critical
        } else if pm >= thresholds.hard_permille {
            Self::Hard
        } else if pm >= thresholds.soft_permille {
            Self::Soft
        } else {
            Self::Normal
        }
    }
}

/// Configurable permille thresholds (`0..=1000`) for pressure transitions and reclaim targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PressureThresholds {
    /// Entry threshold for [`PressureLevel::Soft`] (default `700` == 70%).
    pub soft_permille: u32,
    /// Entry threshold for [`PressureLevel::Hard`] (default `850` == 85%).
    pub hard_permille: u32,
    /// Entry threshold for [`PressureLevel::Critical`] (default `920` == 92%).
    pub critical_permille: u32,
    /// Target post-reclaim watermark (default `600` == 60% of budget).
    pub reclaim_target_permille: u32,
}

impl Default for PressureThresholds {
    fn default() -> Self {
        Self {
            soft_permille: 700,
            hard_permille: 850,
            critical_permille: 920,
            reclaim_target_permille: 600,
        }
    }
}

/// Trait implemented by any subsystem that can shed memory on demand.
///
/// Sinks are invoked in strict ascending `stage()` order:
/// - `1` ([`STAGE_STANDBY_VMS`]): standby VMs (`VmForkPool::evict_for_memory_pressure`)
/// - `2` ([`STAGE_HOST_CACHES`]): `GlobalJitModuleCache` LRU & `SqliteCowDisk` clean shards
/// - `3` ([`STAGE_GUEST_RECLAIM`]): guest `WASM_IRQ_DROP_CACHES` -> Balloon `wasm_mem_discard`
/// - `4` ([`STAGE_ADMISSION_GATE`]): emergency reclaim hooks
pub trait MemoryShedder: Send + Sync {
    fn stage(&self) -> u8;
    fn name(&self) -> &'static str;
    fn reclaim(&self, target_bytes: usize) -> usize;
}

/// Closure-backed [`MemoryShedder`] adapter for concise wiring into `vm_pool`, `jit`, `disk`, and `vm`.
pub struct FnShedder<F>
where
    F: Fn(usize) -> usize + Send + Sync,
{
    stage: u8,
    name: &'static str,
    f: F,
}

impl<F> FnShedder<F>
where
    F: Fn(usize) -> usize + Send + Sync,
{
    pub fn new(stage: u8, name: &'static str, f: F) -> Self {
        Self { stage, name, f }
    }
}

impl<F> MemoryShedder for FnShedder<F>
where
    F: Fn(usize) -> usize + Send + Sync,
{
    #[inline]
    fn stage(&self) -> u8 {
        self.stage
    }

    #[inline]
    fn name(&self) -> &'static str {
        self.name
    }

    #[inline]
    fn reclaim(&self, target_bytes: usize) -> usize {
        (self.f)(target_bytes)
    }
}

/// Opaque handle returned when registering a [`MemoryShedder`] with [`MemoryPressureCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShedderId(u64);

/// Outcome of a single shedding pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShedReport {
    pub level_before: PressureLevel,
    pub level_after: PressureLevel,
    pub target_bytes: usize,
    pub reclaimed_bytes: usize,
    pub stages_invoked_mask: u8,
    pub shedders_invoked: usize,
}

/// Error returned by Stage 4 admission control when memory remains [`PressureLevel::Critical`]
/// even after synchronous multi-stage reclamation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionDenied {
    pub level: PressureLevel,
    pub usage_bytes: u64,
    pub limit_bytes: u64,
    pub reclaimed_bytes: usize,
}

impl fmt::Display for AdmissionDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "VM spawn rejected by memory pressure gate (level={:?}, usage={} MiB / {} MiB, reclaimed={} KiB)",
            self.level,
            self.usage_bytes / MIB,
            self.limit_bytes / MIB,
            self.reclaimed_bytes / 1024,
        )
    }
}

impl std::error::Error for AdmissionDenied {}

/// RAII permit granting admission to spawn/boot a new VM instance.
///
/// Dropping the permit decrements the active spawn count and notifies any callers waiting
/// in [`MemoryPressureCoordinator::acquire_spawn_permit_timeout`].
pub struct SpawnPermit {
    coord: Arc<MemoryPressureCoordinator>,
}

impl fmt::Debug for SpawnPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpawnPermit")
            .field(
                "active_spawns",
                &self.coord.active_spawns.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl Drop for SpawnPermit {
    fn drop(&mut self) {
        self.coord.active_spawns.fetch_sub(1, Ordering::AcqRel);
        let _guard = lock_or_recover(&self.coord.admission_wait_lock);
        self.coord.admission_cv.notify_all();
    }
}

/// Pure-atomic telemetry snapshot exported by [`MemoryPressureCoordinator::telemetry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryTelemetrySnapshot {
    pub level: u8,
    pub shed_events: u64,
    pub bytes_reclaimed_total: u64,
    pub admissions_throttled: u64,
    pub admissions_granted: u64,
    pub probes_total: u64,
    pub active_spawns: usize,
    pub last_usage_bytes: u64,
    pub last_limit_bytes: u64,
    pub last_resident_bytes: u64,
    pub last_phys_footprint_bytes: u64,
    /// Cumulative bytes reclaimed per stage `[stage1, stage2, stage3, stage4]`.
    pub stage_reclaimed_bytes: [u64; 4],
}

impl MemoryTelemetrySnapshot {
    #[inline]
    pub const fn pressure_level(&self) -> PressureLevel {
        PressureLevel::from_u8(self.level)
    }
}

/// Configuration for [`MemoryPressureCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoordinatorConfig {
    pub thresholds: PressureThresholds,
    /// Minimum time between consecutive OS probe calls in `refresh_if_due()`.
    pub min_refresh_interval: Duration,
    /// Backoff slice while waiting for memory pressure to recede in `acquire_spawn_permit_timeout`.
    pub admission_retry_interval: Duration,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            thresholds: PressureThresholds::default(),
            min_refresh_interval: DEFAULT_MIN_REFRESH_INTERVAL,
            admission_retry_interval: Duration::from_millis(25),
        }
    }
}

struct RegisteredShedder {
    id: ShedderId,
    stage: u8,
    shedder: Arc<dyn MemoryShedder>,
}

/// Process-wide 4-stage memory pressure coordinator.
pub struct MemoryPressureCoordinator {
    probe: Arc<dyn MemoryProbe>,
    config: CoordinatorConfig,
    epoch: Instant,
    /// Cached pressure level read lock-free on the hot path (`< 5 ns`).
    cached_level: AtomicU8,
    /// Monotonic nanoseconds since `epoch` of the last completed probe (0 = never probed).
    last_refresh_ns: AtomicU64,
    /// Single-flight guard preventing thundering-herd OS probes.
    refresh_in_progress: AtomicBool,
    /// Serializes active shedding passes without blocking `cached_level()`.
    shed_gate: Mutex<()>,
    /// Registered shedders kept sorted by `(stage, id)`.
    shedders: RwLock<Vec<RegisteredShedder>>,
    next_shedder_id: AtomicU64,
    /// Stage 4 admission wait queue.
    admission_wait_lock: Mutex<()>,
    admission_cv: Condvar,
    active_spawns: AtomicUsize,
    // Pure-atomic telemetry counters.
    shed_events: AtomicU64,
    bytes_reclaimed_total: AtomicU64,
    admissions_throttled: AtomicU64,
    admissions_granted: AtomicU64,
    probes_total: AtomicU64,
    last_usage_bytes: AtomicU64,
    last_limit_bytes: AtomicU64,
    last_resident_bytes: AtomicU64,
    last_phys_footprint_bytes: AtomicU64,
    stage_reclaimed_bytes: [AtomicU64; 4],
}

impl MemoryPressureCoordinator {
    /// Construct a coordinator backed by [`HostMemoryProbe::from_env`] and default thresholds.
    pub fn from_env() -> Arc<Self> {
        Self::new(
            Arc::new(HostMemoryProbe::from_env()),
            CoordinatorConfig::default(),
        )
    }

    /// Construct a coordinator with a custom [`MemoryProbe`] and [`CoordinatorConfig`].
    pub fn new(probe: Arc<dyn MemoryProbe>, config: CoordinatorConfig) -> Arc<Self> {
        let initial = probe.sample();
        let level = PressureLevel::classify(
            initial.usage_bytes,
            initial.limit_bytes,
            config.thresholds,
        );
        Arc::new(Self {
            probe,
            config,
            epoch: Instant::now(),
            cached_level: AtomicU8::new(level.as_u8()),
            last_refresh_ns: AtomicU64::new(1),
            refresh_in_progress: AtomicBool::new(false),
            shed_gate: Mutex::new(()),
            shedders: RwLock::new(Vec::new()),
            next_shedder_id: AtomicU64::new(1),
            admission_wait_lock: Mutex::new(()),
            admission_cv: Condvar::new(),
            active_spawns: AtomicUsize::new(0),
            shed_events: AtomicU64::new(0),
            bytes_reclaimed_total: AtomicU64::new(0),
            admissions_throttled: AtomicU64::new(0),
            admissions_granted: AtomicU64::new(0),
            probes_total: AtomicU64::new(1),
            last_usage_bytes: AtomicU64::new(initial.usage_bytes),
            last_limit_bytes: AtomicU64::new(initial.limit_bytes),
            last_resident_bytes: AtomicU64::new(initial.resident_bytes),
            last_phys_footprint_bytes: AtomicU64::new(initial.phys_footprint_bytes),
            stage_reclaimed_bytes: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
        })
    }

    /// Zero-lock hot-path pressure check (`AtomicU8::load`, `< 5 ns`, zero syscalls).
    #[inline]
    pub fn cached_level(&self) -> PressureLevel {
        PressureLevel::from_u8(self.cached_level.load(Ordering::Relaxed))
    }

    /// Return the recommended [`MemProfile`] based on the latest sampled memory limit.
    #[inline]
    pub fn profile(&self) -> MemProfile {
        MemProfile::from_limit_bytes(self.last_limit_bytes.load(Ordering::Relaxed))
    }

    /// Return the recommended [`MemProfileKnobs`] for the detected host/container limit.
    #[inline]
    pub fn profile_knobs(&self) -> MemProfileKnobs {
        self.profile().knobs()
    }

    /// Return the [`ContainerMemoryTier`] based on the latest sampled memory limit.
    #[inline]
    pub fn container_tier(&self) -> ContainerMemoryTier {
        ContainerMemoryTier::from_limit_bytes(self.last_limit_bytes.load(Ordering::Relaxed))
    }

    /// Recommended `kw.cache` guest translation cache size in MiB for the active memory tier
    /// (`9 MiB` on `Tiny256`, `12 MiB` on `Tight512`, `16–24 MiB` on medium/large hosts).
    #[inline]
    pub fn kw_cache_mib(&self) -> u32 {
        self.container_tier().kw_cache_mib()
    }

    /// Strict byte budget for host JIT / Super-JIT module caches
    /// (`16 MiB` on `Tiny256`, `32 MiB` on `Tight512`, `64 MiB` on `Medium`, `128 MiB` on `Large`).
    #[inline]
    pub fn jit_module_cache_budget_bytes(&self) -> usize {
        self.container_tier().jit_module_cache_budget_bytes()
    }

    /// Whether JIT / Super-JIT modules should prefer file-backed `.cwasm` `Module::deserialize_file`
    /// loading (`true` on `Tiny256` / `Tight512`).
    #[inline]
    pub fn prefer_file_backed_jit_mmap(&self) -> bool {
        self.container_tier().prefer_file_backed_jit_mmap()
    }

    /// Whether kernel `.cwasm` AOT compilation should default to `OptLevel::SpeedAndSize`
    /// (`true` on `Tiny256` / `Tight512`).
    #[inline]
    pub fn prefer_kernel_speed_and_size(&self) -> bool {
        self.container_tier().prefer_kernel_speed_and_size()
    }

    /// Whether cold `.cwasm` compilation must avoid in-process Cranelift (`true` on `Tiny256` / `Tight512`).
    #[inline]
    pub fn prefer_subprocess_only_aot(&self) -> bool {
        self.container_tier().prefer_subprocess_only_aot()
    }

    /// Whether on-demand async Wasm fibers should use [`crate::wasm_os::artifacts::ReclaimableHostStackCreator`]
    /// (`true` on `Tiny256` / `Tight512`).
    #[inline]
    pub fn prefer_reclaimable_host_stack(&self) -> bool {
        self.container_tier().prefer_reclaimable_host_stack()
    }

    /// Lock-free snapshot of process-wide custom reclaimable host-stack telemetry.
    #[inline]
    pub fn host_stack_telemetry(&self) -> HostStackTelemetrySnapshot {
        global_host_stack_telemetry().snapshot()
    }

    /// Returns `true` once memory pressure reaches [`PressureLevel::Soft`] (`>= 70%`),
    /// signaling that unused AOT `.cwasm` packs should be evicted and `munmap`ped immediately.
    #[inline]
    pub fn should_evict_unused_aot_packs(&self) -> bool {
        self.cached_level() >= PressureLevel::Soft
    }

    /// Register a sheddable memory sink. Sinks are always invoked in ascending `stage()` order
    /// (and FIFO within the same stage).
    pub fn register_shedder(&self, shedder: Arc<dyn MemoryShedder>) -> ShedderId {
        let id = ShedderId(self.next_shedder_id.fetch_add(1, Ordering::Relaxed));
        let stage = shedder.stage();
        let mut list = write_or_recover(&self.shedders);
        list.push(RegisteredShedder { id, stage, shedder });
        list.sort_by_key(|entry| (entry.stage, entry.id.0));
        id
    }

    /// Convenience helper to register a closure as a [`MemoryShedder`].
    pub fn register_shedder_fn<F>(
        &self,
        stage: u8,
        name: &'static str,
        f: F,
    ) -> ShedderId
    where
        F: Fn(usize) -> usize + Send + Sync + 'static,
    {
        self.register_shedder(Arc::new(FnShedder::new(stage, name, f)))
    }

    /// Unregister a previously registered shedder by [`ShedderId`].
    pub fn unregister_shedder(&self, id: ShedderId) -> bool {
        let mut list = write_or_recover(&self.shedders);
        let before = list.len();
        list.retain(|entry| entry.id != id);
        list.len() != before
    }

    /// Unconditionally sample the OS/container probe and update cached state + telemetry.
    pub fn refresh_now(&self) -> (PressureLevel, MemoryProbeSnapshot) {
        let snap = self.probe.sample();
        let level = PressureLevel::classify(
            snap.usage_bytes,
            snap.limit_bytes,
            self.config.thresholds,
        );
        self.record_sample(level, snap);
        (level, snap)
    }

    /// Refresh the cached pressure level if at least `min_refresh_interval` has elapsed since
    /// the last probe; otherwise returns the cached level immediately without taking any lock.
    pub fn refresh_if_due(&self) -> PressureLevel {
        let min_ns = self.config.min_refresh_interval.as_nanos().min(u64::MAX as u128) as u64;
        let now_ns = self.monotonic_ns();
        let last_ns = self.last_refresh_ns.load(Ordering::Relaxed);
        if min_ns > 0 && now_ns.saturating_sub(last_ns) < min_ns {
            return self.cached_level();
        }
        if self
            .refresh_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return self.cached_level();
        }
        let (level, _) = self.refresh_now();
        self.refresh_in_progress.store(false, Ordering::Release);
        level
    }

    /// Fast per-command hook: refreshes at most once per `min_refresh_interval`, and if pressure
    /// is `Soft` or higher, triggers prioritized shedding in-place.
    pub fn check_and_reconcile_if_due(&self) -> PressureLevel {
        let level = self.refresh_if_due();
        if level >= PressureLevel::Soft {
            return self.reconcile_now().level_after;
        }
        level
    }

    /// Immediately sample memory and run prioritized multi-stage shedding if usage exceeds
    /// [`PressureLevel::Soft`].
    ///
    /// - `Normal`: no shedders invoked.
    /// - `Soft`: invokes Stage 1 (`standby VMs`) -> Stage 2 (`host caches`).
    /// - `Hard`: invokes Stage 1 -> Stage 2 -> Stage 3 (`guest drop_caches / balloon`).
    /// - `Critical`: invokes Stage 1 -> Stage 2 -> Stage 3 -> Stage 4 (`emergency`).
    ///
    /// Stops early as soon as cumulative reclaimed bytes meet `target_bytes`.
    pub fn reconcile_now(&self) -> ShedReport {
        let _gate = lock_or_recover(&self.shed_gate);
        let (level_before, snap) = self.refresh_now();
        if level_before == PressureLevel::Normal {
            return ShedReport {
                level_before,
                level_after: level_before,
                target_bytes: 0,
                reclaimed_bytes: 0,
                stages_invoked_mask: 0,
                shedders_invoked: 0,
            };
        }

        let max_stage = match level_before {
            PressureLevel::Normal => 0,
            PressureLevel::Soft => STAGE_HOST_CACHES,
            PressureLevel::Hard => STAGE_GUEST_RECLAIM,
            PressureLevel::Critical => u8::MAX,
        };

        let target_u64 = self.compute_reclaim_target(snap);
        let target_bytes = target_u64.min(usize::MAX as u64) as usize;

        // Snapshot matching shedders under read lock and release lock BEFORE invoking callbacks
        // so shedders can freely inspect telemetry or unregister/register without deadlocking.
        let candidates: Vec<Arc<dyn MemoryShedder>> = {
            let list = read_or_recover(&self.shedders);
            list.iter()
                .filter(|entry| entry.stage <= max_stage)
                .map(|entry| Arc::clone(&entry.shedder))
                .collect()
        };

        self.shed_events.fetch_add(1, Ordering::Relaxed);

        let mut reclaimed_total: usize = 0;
        let mut stages_mask: u8 = 0;
        let mut shedders_invoked: usize = 0;

        for shedder in candidates {
            let remaining = target_bytes.saturating_sub(reclaimed_total);
            if remaining == 0 {
                break;
            }
            let stage = shedder.stage();
            let got = shedder.reclaim(remaining);
            shedders_invoked += 1;
            if (1..=8).contains(&stage) {
                stages_mask |= 1u8 << (stage - 1);
            }
            if got > 0 {
                reclaimed_total = reclaimed_total.saturating_add(got);
                let bucket = (stage.clamp(1, 4) - 1) as usize;
                self.stage_reclaimed_bytes[bucket].fetch_add(got as u64, Ordering::Relaxed);
                self.bytes_reclaimed_total
                    .fetch_add(got as u64, Ordering::Relaxed);
            }
        }

        let (level_after, _) = self.refresh_now();
        if level_after < PressureLevel::Critical {
            let _wait_guard = lock_or_recover(&self.admission_wait_lock);
            self.admission_cv.notify_all();
        }

        ShedReport {
            level_before,
            level_after,
            target_bytes,
            reclaimed_bytes: reclaimed_total,
            stages_invoked_mask: stages_mask,
            shedders_invoked,
        }
    }

    /// Stage 4 non-blocking admission gate for spawning/booting a new VM.
    ///
    /// - Under `Normal` / `Soft` / `Hard`: immediately grants a [`SpawnPermit`] (triggers
    ///   best-effort shedding first if `Hard` so headroom is restored proactively).
    /// - Under `Critical`: runs a synchronous full-stage reclaim pass; if pressure drops below
    ///   `Critical`, grants a [`SpawnPermit`], otherwise increments `admissions_throttled` and
    ///   returns `Err(AdmissionDenied)`.
    pub fn try_acquire_spawn_permit(self: &Arc<Self>) -> Result<SpawnPermit, AdmissionDenied> {
        let level = self.refresh_if_due();
        let level = if level >= PressureLevel::Critical {
            // Re-verify fresh before rejecting or shedding.
            self.refresh_now().0
        } else {
            level
        };

        if level >= PressureLevel::Soft {
            let report = self.reconcile_now();
            if report.level_after >= PressureLevel::Critical {
                self.admissions_throttled.fetch_add(1, Ordering::Relaxed);
                return Err(AdmissionDenied {
                    level: report.level_after,
                    usage_bytes: self.last_usage_bytes.load(Ordering::Relaxed),
                    limit_bytes: self.last_limit_bytes.load(Ordering::Relaxed),
                    reclaimed_bytes: report.reclaimed_bytes,
                });
            }
        }

        self.active_spawns.fetch_add(1, Ordering::AcqRel);
        self.admissions_granted.fetch_add(1, Ordering::Relaxed);
        Ok(SpawnPermit {
            coord: Arc::clone(self),
        })
    }

    /// Stage 4 bounded-wait admission gate for spawning/booting a new VM.
    ///
    /// If memory is [`PressureLevel::Critical`] after synchronous reclamation, waits up to
    /// `max_wait` (retrying reclaim and waking immediately when concurrent spawns drop or
    /// shedding relieves pressure) before rejecting with [`AdmissionDenied`].
    pub fn acquire_spawn_permit_timeout(
        self: &Arc<Self>,
        max_wait: Duration,
    ) -> Result<SpawnPermit, AdmissionDenied> {
        if max_wait.is_zero() {
            return self.try_acquire_spawn_permit();
        }
        let deadline = Instant::now() + max_wait;
        let mut last_reclaimed: usize = 0;

        loop {
            match self.try_acquire_spawn_permit() {
                Ok(permit) => return Ok(permit),
                Err(denied) => {
                    last_reclaimed = last_reclaimed.saturating_add(denied.reclaimed_bytes);
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(AdmissionDenied {
                            reclaimed_bytes: last_reclaimed,
                            ..denied
                        });
                    }
                    let slice = (deadline - now).min(self.config.admission_retry_interval);
                    let guard = lock_or_recover(&self.admission_wait_lock);
                    let _ = condvar_wait_timeout(&self.admission_cv, guard, slice);
                }
            }
        }
    }

    /// Pure-atomic telemetry snapshot (zero locks).
    pub fn telemetry(&self) -> MemoryTelemetrySnapshot {
        MemoryTelemetrySnapshot {
            level: self.cached_level.load(Ordering::Relaxed),
            shed_events: self.shed_events.load(Ordering::Relaxed),
            bytes_reclaimed_total: self.bytes_reclaimed_total.load(Ordering::Relaxed),
            admissions_throttled: self.admissions_throttled.load(Ordering::Relaxed),
            admissions_granted: self.admissions_granted.load(Ordering::Relaxed),
            probes_total: self.probes_total.load(Ordering::Relaxed),
            active_spawns: self.active_spawns.load(Ordering::Relaxed),
            last_usage_bytes: self.last_usage_bytes.load(Ordering::Relaxed),
            last_limit_bytes: self.last_limit_bytes.load(Ordering::Relaxed),
            last_resident_bytes: self.last_resident_bytes.load(Ordering::Relaxed),
            last_phys_footprint_bytes: self.last_phys_footprint_bytes.load(Ordering::Relaxed),
            stage_reclaimed_bytes: [
                self.stage_reclaimed_bytes[0].load(Ordering::Relaxed),
                self.stage_reclaimed_bytes[1].load(Ordering::Relaxed),
                self.stage_reclaimed_bytes[2].load(Ordering::Relaxed),
                self.stage_reclaimed_bytes[3].load(Ordering::Relaxed),
            ],
        }
    }

    #[inline]
    fn monotonic_ns(&self) -> u64 {
        let elapsed = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        elapsed.max(1)
    }

    fn record_sample(&self, level: PressureLevel, snap: MemoryProbeSnapshot) {
        self.cached_level.store(level.as_u8(), Ordering::Release);
        self.last_usage_bytes
            .store(snap.usage_bytes, Ordering::Relaxed);
        self.last_limit_bytes
            .store(snap.limit_bytes, Ordering::Relaxed);
        self.last_resident_bytes
            .store(snap.resident_bytes, Ordering::Relaxed);
        self.last_phys_footprint_bytes
            .store(snap.phys_footprint_bytes, Ordering::Relaxed);
        self.probes_total.fetch_add(1, Ordering::Relaxed);
        self.last_refresh_ns
            .store(self.monotonic_ns(), Ordering::Release);
    }

    fn compute_reclaim_target(&self, snap: MemoryProbeSnapshot) -> u64 {
        let watermark = (snap.limit_bytes as u128)
            .saturating_mul(self.config.thresholds.reclaim_target_permille as u128)
            / 1000;
        let watermark = watermark.min(u64::MAX as u128) as u64;
        snap.usage_bytes.saturating_sub(watermark).max(MIB)
    }
}

/// Process-wide singleton [`MemoryPressureCoordinator`] initialized from [`HostMemoryProbe::from_env`].
pub fn global_memory_coordinator() -> &'static Arc<MemoryPressureCoordinator> {
    static GLOBAL: OnceLock<Arc<MemoryPressureCoordinator>> = OnceLock::new();
    GLOBAL.get_or_init(MemoryPressureCoordinator::from_env)
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    struct FakeProbe {
        limit: AtomicU64,
        usage: AtomicU64,
        samples: AtomicU64,
    }

    impl FakeProbe {
        fn new(limit_bytes: u64, usage_bytes: u64) -> Arc<Self> {
            Arc::new(Self {
                limit: AtomicU64::new(limit_bytes),
                usage: AtomicU64::new(usage_bytes),
                samples: AtomicU64::new(0),
            })
        }

        fn set_usage(&self, usage_bytes: u64) {
            self.usage.store(usage_bytes, Ordering::SeqCst);
        }

        fn sub_usage(&self, delta: u64) -> u64 {
            let mut cur = self.usage.load(Ordering::SeqCst);
            loop {
                let next = cur.saturating_sub(delta);
                match self
                    .usage
                    .compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst)
                {
                    Ok(_) => return cur - next,
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    impl MemoryProbe for FakeProbe {
        fn sample(&self) -> MemoryProbeSnapshot {
            self.samples.fetch_add(1, Ordering::Relaxed);
            let limit_bytes = self.limit.load(Ordering::SeqCst);
            let usage_bytes = self.usage.load(Ordering::SeqCst);
            MemoryProbeSnapshot {
                limit_bytes,
                usage_bytes,
                resident_bytes: usage_bytes,
                phys_footprint_bytes: usage_bytes,
                host_total_bytes: limit_bytes,
                host_available_bytes: limit_bytes.saturating_sub(usage_bytes),
                source: LimitSource::CgroupV2Max,
            }
        }
    }

    #[test]
    fn cgroup_v2_and_v1_parsers_handle_limits_high_max_and_sentinels() {
        assert_eq!(parse_cgroup_limit_value("max\n"), None);
        assert_eq!(parse_cgroup_limit_value("  MAX  "), None);
        assert_eq!(parse_cgroup_limit_value("0"), None);
        assert_eq!(parse_cgroup_limit_value(""), None);
        assert_eq!(parse_cgroup_limit_value("not-a-number"), None);
        // Linux cgroup v1 64-bit unlimited sentinel (PAGE_ALIGN(LLONG_MAX))
        assert_eq!(parse_cgroup_limit_value("9223372036854771712\n"), None);
        assert_eq!(
            parse_cgroup_limit_value("268435456\n"),
            Some(256 * MIB)
        );
        assert_eq!(
            parse_cgroup_limit_value("536870912"),
            Some(512 * MIB)
        );

        // cgroup v2 prefers tighter of memory.max and memory.high.
        assert_eq!(
            parse_cgroup_v2_limits(Some("536870912\n"), Some("max\n")),
            Some((512 * MIB, LimitSource::CgroupV2Max))
        );
        assert_eq!(
            parse_cgroup_v2_limits(Some("536870912\n"), Some("469762048\n")),
            Some((448 * MIB, LimitSource::CgroupV2High))
        );
        assert_eq!(
            parse_cgroup_v2_limits(Some("max\n"), Some("268435456\n")),
            Some((256 * MIB, LimitSource::CgroupV2High))
        );
        assert_eq!(
            parse_cgroup_v2_limits(Some("max\n"), Some("max\n")),
            None
        );
        assert_eq!(parse_cgroup_usage_value("134217728\n"), Some(128 * MIB));

        // `/proc/self/cgroup` parsing for unified v2 and legacy v1 memory controller.
        let v2_proc = "0::/kubepods.slice/kubepods-burstable.slice/pod123\n";
        assert_eq!(
            parse_proc_self_cgroup_v2_path(v2_proc).as_deref(),
            Some("kubepods.slice/kubepods-burstable.slice/pod123")
        );
        let v1_proc = "12:cpuset:/\n8:memory:/docker/abcdef012345\n1:name=systemd:/user.slice\n";
        assert_eq!(
            parse_proc_self_cgroup_v1_mem_path(v1_proc).as_deref(),
            Some("docker/abcdef012345")
        );
        assert_eq!(parse_proc_self_cgroup_v2_path(v1_proc), None);
    }

    #[test]
    fn proc_meminfo_statm_and_env_budget_parsers() {
        let meminfo = "\
MemTotal:         524288 kB
MemFree:           65536 kB
MemAvailable:     262144 kB
Buffers:           16384 kB
Cached:            98304 kB
";
        let parsed = parse_proc_meminfo(meminfo);
        assert_eq!(parsed.total_bytes, 512 * MIB);
        assert_eq!(parsed.available_bytes, 256 * MIB);

        // Fallback when MemAvailable is absent (older kernels).
        let old_meminfo = "MemTotal: 262144 kB\nMemFree: 32768 kB\nBuffers: 8192 kB\nCached: 24576 kB\n";
        let old_parsed = parse_proc_meminfo(old_meminfo);
        assert_eq!(old_parsed.total_bytes, 256 * MIB);
        assert_eq!(old_parsed.available_bytes, 64 * MIB);

        // `/proc/self/statm`: size resident shared text lib data dt
        assert_eq!(
            parse_proc_statm_rss_bytes("12000 4096 1024 512 0 3072 0\n", 4096),
            Some(16 * MIB)
        );
        assert_eq!(parse_proc_statm_rss_bytes("12000 4096", 0), None);
        assert_eq!(parse_proc_statm_rss_bytes("", 4096), None);

        // `NANOCELL_OS_MEM_BUDGET_MIB` parser.
        assert_eq!(parse_env_budget_mib("256"), Some(256 * MIB));
        assert_eq!(parse_env_budget_mib(" 512 \n"), Some(512 * MIB));
        assert_eq!(parse_env_budget_mib("0"), None);
        assert_eq!(parse_env_budget_mib("-128"), None);
        assert_eq!(parse_env_budget_mib("abc"), None);
        assert_eq!(parse_env_budget_mib(""), None);
    }

    #[test]
    fn profile_selection_and_recommended_knobs() {
        assert_eq!(MemProfile::from_limit_bytes(128 * MIB), MemProfile::Tiny256);
        assert_eq!(MemProfile::from_limit_bytes(256 * MIB), MemProfile::Tiny256);
        assert_eq!(MemProfile::from_limit_bytes(320 * MIB), MemProfile::Tiny256);

        assert_eq!(MemProfile::from_limit_bytes(321 * MIB), MemProfile::Tight512);
        assert_eq!(MemProfile::from_limit_bytes(512 * MIB), MemProfile::Tight512);
        assert_eq!(MemProfile::from_limit_bytes(640 * MIB), MemProfile::Tight512);

        assert_eq!(MemProfile::from_limit_bytes(641 * MIB), MemProfile::Standard);
        assert_eq!(MemProfile::from_limit_bytes(4096 * MIB), MemProfile::Standard);

        let tiny = MemProfile::Tiny256.knobs();
        let tight = MemProfile::Tight512.knobs();
        let std_k = MemProfile::Standard.knobs();

        assert_eq!(tiny.max_warm_vms, 0);
        assert!(tiny.low_mem_aot);
        assert!(tiny.jit_cache_budget_bytes < tight.jit_cache_budget_bytes);
        assert!(tiny.disk_clean_shard_budget_bytes < tight.disk_clean_shard_budget_bytes);
        assert!(tiny.kwemu_block_pool_bytes < tight.kwemu_block_pool_bytes);

        assert_eq!(tight.max_warm_vms, 1);
        assert!(tight.low_mem_aot);
        assert!(tight.jit_cache_budget_bytes < std_k.jit_cache_budget_bytes);
        assert!(tight.disk_clean_shard_budget_bytes < std_k.disk_clean_shard_budget_bytes);
        assert!(tight.kwemu_block_pool_bytes < std_k.kwemu_block_pool_bytes);

        assert!(std_k.max_warm_vms >= 4);
        assert!(!std_k.low_mem_aot);
    }

    #[test]
    fn pressure_level_classification_thresholds() {
        let th = PressureThresholds::default();
        let limit = 1000 * MIB;
        assert_eq!(PressureLevel::classify(0, limit, th), PressureLevel::Normal);
        assert_eq!(PressureLevel::classify(699 * MIB, limit, th), PressureLevel::Normal);
        assert_eq!(PressureLevel::classify(700 * MIB, limit, th), PressureLevel::Soft);
        assert_eq!(PressureLevel::classify(849 * MIB, limit, th), PressureLevel::Soft);
        assert_eq!(PressureLevel::classify(850 * MIB, limit, th), PressureLevel::Hard);
        assert_eq!(PressureLevel::classify(919 * MIB, limit, th), PressureLevel::Hard);
        assert_eq!(PressureLevel::classify(920 * MIB, limit, th), PressureLevel::Critical);
        assert_eq!(PressureLevel::classify(1100 * MIB, limit, th), PressureLevel::Critical);
        // Zero-limit safety (no div-by-zero).
        assert_eq!(PressureLevel::classify(512 * MIB, 0, th), PressureLevel::Normal);
    }

    #[test]
    fn multi_stage_shedding_respects_priority_order_and_early_exit() {
        let limit = 256 * MIB;
        let probe = FakeProbe::new(limit, 100 * MIB); // ~39% Normal
        let coord = MemoryPressureCoordinator::new(
            Arc::clone(&probe) as Arc<dyn MemoryProbe>,
            CoordinatorConfig {
                min_refresh_interval: Duration::ZERO,
                ..CoordinatorConfig::default()
            },
        );

        let log = Arc::new(Mutex::new(Vec::<(u8, &'static str, usize)>::new()));

        // Register out of order (stage 3, then 2, then 1) to verify strict priority sorting.
        let p3 = Arc::clone(&probe);
        let l3 = Arc::clone(&log);
        coord.register_shedder_fn(STAGE_GUEST_RECLAIM, "guest_drop_caches", move |target| {
            let got = (target.min((32 * MIB) as usize)) as u64;
            let actual = p3.sub_usage(got) as usize;
            lock_or_recover(&l3).push((STAGE_GUEST_RECLAIM, "guest_drop_caches", actual));
            actual
        });

        let p2 = Arc::clone(&probe);
        let l2 = Arc::clone(&log);
        coord.register_shedder_fn(STAGE_HOST_CACHES, "jit_and_disk_caches", move |target| {
            let got = (target.min((16 * MIB) as usize)) as u64;
            let actual = p2.sub_usage(got) as usize;
            lock_or_recover(&l2).push((STAGE_HOST_CACHES, "jit_and_disk_caches", actual));
            actual
        });

        let p1 = Arc::clone(&probe);
        let l1 = Arc::clone(&log);
        let id1 = coord.register_shedder_fn(STAGE_STANDBY_VMS, "standby_vms", move |target| {
            let got = (target.min((20 * MIB) as usize)) as u64;
            let actual = p1.sub_usage(got) as usize;
            lock_or_recover(&l1).push((STAGE_STANDBY_VMS, "standby_vms", actual));
            actual
        });

        // 1. Soft pressure (75% = 192 MiB): target is ~38.4 MiB -> Stage 1 (20 MiB) + Stage 2 (16 MiB).
        // Stage 3 must NOT be invoked under Soft pressure!
        probe.set_usage(192 * MIB);
        let report_soft = coord.reconcile_now();
        assert_eq!(report_soft.level_before, PressureLevel::Soft);
        assert_eq!(report_soft.level_after, PressureLevel::Normal);
        assert_eq!(report_soft.reclaimed_bytes, (36 * MIB) as usize);
        assert_eq!(report_soft.stages_invoked_mask, 0b0011);
        {
            let calls = lock_or_recover(&log);
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0].0, STAGE_STANDBY_VMS);
            assert_eq!(calls[1].0, STAGE_HOST_CACHES);
        }
        lock_or_recover(&log).clear();

        // 2. Hard pressure (88% = 225 MiB): target is ~71 MiB -> Stage 1 -> Stage 2 -> Stage 3 in exact order!
        probe.set_usage(225 * MIB);
        let report_hard = coord.reconcile_now();
        assert_eq!(report_hard.level_before, PressureLevel::Hard);
        assert_eq!(report_hard.level_after, PressureLevel::Normal);
        assert_eq!(report_hard.reclaimed_bytes, (68 * MIB) as usize);
        assert_eq!(report_hard.stages_invoked_mask, 0b0111);
        {
            let calls = lock_or_recover(&log);
            assert_eq!(calls.len(), 3);
            assert_eq!(calls[0].0, STAGE_STANDBY_VMS);
            assert_eq!(calls[1].0, STAGE_HOST_CACHES);
            assert_eq!(calls[2].0, STAGE_GUEST_RECLAIM);
        }
        lock_or_recover(&log).clear();

        // 3. Early exit when Stage 1 alone satisfies target (72% -> target ~30 MiB, wait: 70.5% = 180.5 MiB -> target ~27 MiB,
        // or set a bigger Stage 1): test unregister + early exit with a 64 MiB Stage 1 sink.
        assert!(coord.unregister_shedder(id1));
        assert!(!coord.unregister_shedder(id1));
        let p1_big = Arc::clone(&probe);
        let l1_big = Arc::clone(&log);
        coord.register_shedder_fn(STAGE_STANDBY_VMS, "big_standby_pool", move |target| {
            let actual = p1_big.sub_usage(target as u64) as usize;
            lock_or_recover(&l1_big).push((STAGE_STANDBY_VMS, "big_standby_pool", actual));
            actual
        });
        probe.set_usage(185 * MIB);
        let report_early = coord.reconcile_now();
        assert_eq!(report_early.level_before, PressureLevel::Soft);
        assert_eq!(report_early.level_after, PressureLevel::Normal);
        assert_eq!(report_early.shedders_invoked, 1);
        assert_eq!(report_early.stages_invoked_mask, 0b0001);

        let telem = coord.telemetry();
        assert_eq!(telem.shed_events, 3);
        assert!(telem.bytes_reclaimed_total >= (104 * MIB));
        assert!(telem.stage_reclaimed_bytes[0] > 0);
        assert!(telem.stage_reclaimed_bytes[1] > 0);
        assert!(telem.stage_reclaimed_bytes[2] > 0);
    }

    #[test]
    fn admission_gate_rejects_under_critical_and_recovers_after_reclaim() {
        let limit = 256 * MIB;
        let probe = FakeProbe::new(limit, 245 * MIB); // 95.7% Critical
        let coord = MemoryPressureCoordinator::new(
            Arc::clone(&probe) as Arc<dyn MemoryProbe>,
            CoordinatorConfig {
                min_refresh_interval: Duration::ZERO,
                admission_retry_interval: Duration::from_millis(5),
                ..CoordinatorConfig::default()
            },
        );

        // No shedders registered -> synchronous reclaim cannot relieve Critical -> rejected!
        let err = coord.try_acquire_spawn_permit().unwrap_err();
        assert_eq!(err.level, PressureLevel::Critical);
        assert_eq!(err.reclaimed_bytes, 0);
        assert_eq!(coord.telemetry().admissions_throttled, 1);
        assert_eq!(coord.telemetry().admissions_granted, 0);

        // Bounded-wait admission rejects after timeout if pressure stays Critical.
        let t0 = Instant::now();
        let err_wait = coord
            .acquire_spawn_permit_timeout(Duration::from_millis(25))
            .unwrap_err();
        assert_eq!(err_wait.level, PressureLevel::Critical);
        assert!(t0.elapsed() >= Duration::from_millis(15));
        assert!(coord.telemetry().admissions_throttled >= 2);

        // Now register a shedder that frees 64 MiB -> Critical drops to ~70% -> permit granted!
        let p = Arc::clone(&probe);
        coord.register_shedder_fn(STAGE_STANDBY_VMS, "standby_evict", move |_| {
            p.sub_usage(64 * MIB) as usize
        });

        let permit = coord
            .try_acquire_spawn_permit()
            .expect("admission must succeed once shedder relieves Critical pressure");
        assert_eq!(coord.telemetry().active_spawns, 1);
        assert_eq!(coord.telemetry().admissions_granted, 1);
        assert!(coord.cached_level() < PressureLevel::Critical);
        drop(permit);
        assert_eq!(coord.telemetry().active_spawns, 0);
    }

    #[test]
    fn admission_waiter_unblocks_when_background_thread_relieves_pressure() {
        let limit = 256 * MIB;
        let probe = FakeProbe::new(limit, 248 * MIB); // 96.8% Critical
        let coord = MemoryPressureCoordinator::new(
            Arc::clone(&probe) as Arc<dyn MemoryProbe>,
            CoordinatorConfig {
                min_refresh_interval: Duration::ZERO,
                admission_retry_interval: Duration::from_millis(5),
                ..CoordinatorConfig::default()
            },
        );

        let probe_bg = Arc::clone(&probe);
        let coord_bg = Arc::clone(&coord);
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            probe_bg.set_usage(120 * MIB);
            let _ = coord_bg.reconcile_now();
        });

        let permit = coord
            .acquire_spawn_permit_timeout(Duration::from_millis(500))
            .expect("waiting admission should succeed once pressure recedes");
        drop(permit);
        handle.join().unwrap();
        assert_eq!(coord.telemetry().admissions_granted, 1);
        assert!(coord.telemetry().admissions_throttled >= 1);
    }

    #[test]
    fn hot_path_throttling_and_concurrency_stress() {
        let limit = 512 * MIB;
        let probe = FakeProbe::new(limit, 400 * MIB); // 78% Soft
        let coord = MemoryPressureCoordinator::new(
            Arc::clone(&probe) as Arc<dyn MemoryProbe>,
            CoordinatorConfig {
                min_refresh_interval: Duration::from_secs(60),
                ..CoordinatorConfig::default()
            },
        );

        // Hot-path `cached_level()` + `refresh_if_due()` within interval must NOT re-probe.
        let initial_samples = probe.samples.load(Ordering::Relaxed);
        for _ in 0..10_000 {
            assert_eq!(coord.cached_level(), PressureLevel::Soft);
        }
        for _ in 0..1_000 {
            assert_eq!(coord.refresh_if_due(), PressureLevel::Soft);
        }
        assert_eq!(
            probe.samples.load(Ordering::Relaxed),
            initial_samples,
            "bounded min_refresh_interval must prevent redundant OS probes"
        );

        // Multi-threaded stress: concurrent register/unregister, reconcile, cached_level, permits.
        let p = Arc::clone(&probe);
        coord.register_shedder_fn(STAGE_HOST_CACHES, "stress_cache", move |target| {
            let chunk = target.min((4 * MIB) as usize) as u64;
            p.sub_usage(chunk) as usize
        });

        let threads = 8;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let c = Arc::clone(&coord);
            let pr = Arc::clone(&probe);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                for iter in 0..64 {
                    let _ = c.cached_level();
                    let _ = c.telemetry();
                    if (tid + iter) % 5 == 0 {
                        pr.set_usage(410 * MIB);
                        let _ = c.reconcile_now();
                    }
                    if (tid + iter) % 7 == 0 {
                        let id = c.register_shedder_fn(STAGE_STANDBY_VMS, "ephemeral", |_| 0);
                        let _ = c.reconcile_now();
                        c.unregister_shedder(id);
                    }
                    if let Ok(permit) = c.try_acquire_spawn_permit() {
                        drop(permit);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(coord.telemetry().active_spawns, 0);
        assert!(coord.telemetry().shed_events > 0);
    }

    #[test]
    fn cross_os_host_probe_is_safe_and_consistent() {
        let probe = HostMemoryProbe::with_override(None);
        let snap = probe.sample();
        assert!(snap.limit_bytes > 0, "host/container limit must be > 0");
        assert!(snap.usage_permille() <= 2000);
        let _profile = snap.profile();
        let _knobs = snap.profile().knobs();

        #[cfg(target_os = "macos")]
        {
            assert!(snap.host_total_bytes > 0, "sysctl hw.memsize must succeed on macOS");
            assert!(
                snap.phys_footprint_bytes > 0 || snap.resident_bytes > 0,
                "proc_pid_rusage must report non-zero process memory on macOS"
            );
        }

        // Env-style explicit override (256 MiB -> Tiny256).
        let tiny_probe = HostMemoryProbe::with_override(Some(256 * MIB));
        let tiny_snap = tiny_probe.sample();
        assert_eq!(tiny_snap.limit_bytes, 256 * MIB);
        assert_eq!(tiny_snap.source, LimitSource::EnvOverride);
        assert_eq!(tiny_snap.profile(), MemProfile::Tiny256);
        assert_eq!(tiny_snap.profile().knobs().max_warm_vms, 0);
        assert!(tiny_snap.profile().knobs().low_mem_aot);

        // Global coordinator singleton initializes cleanly.
        let g = global_memory_coordinator();
        let _ = g.cached_level();
        assert!(g.telemetry().last_limit_bytes > 0);
    }

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn nested_cgroup_v2_and_v1_directory_walk_picks_tightest_ancestor() {
        let base = std::env::temp_dir().join(format!(
            "nanocell_mem_pressure_test_{}_{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _guard = TempDirGuard(base.clone());

        // Cgroup v2 tree: parent pod has 256 MiB limit, leaf container has "max" and 180 MiB current.
        let v2_root = base.join("v2");
        let pod_dir = v2_root.join("kubepods.slice").join("pod1");
        let leaf_dir = pod_dir.join("container1");
        fs::create_dir_all(&leaf_dir).unwrap();
        fs::write(v2_root.join("cgroup.controllers"), "cpu memory\n").unwrap();
        fs::write(v2_root.join("memory.max"), "max\n").unwrap();
        fs::write(pod_dir.join("memory.max"), format!("{}\n", 256 * MIB)).unwrap();
        fs::write(pod_dir.join("memory.high"), format!("{}\n", 240 * MIB)).unwrap();
        fs::write(leaf_dir.join("memory.max"), "max\n").unwrap();
        fs::write(leaf_dir.join("memory.current"), format!("{}\n", 180 * MIB)).unwrap();

        let proc_cg = "0::/kubepods.slice/pod1/container1\n";
        let (lim, usage) = read_cgroup_v2_from_root(&v2_root, Some(proc_cg));
        assert_eq!(lim, Some((240 * MIB, LimitSource::CgroupV2High)));
        assert_eq!(usage, Some(180 * MIB));

        // Cgroup v1 fallback tree: leaf has 512 MiB limit & 300 MiB usage, host has 8 GiB.
        let v1_root = base.join("v1_mem");
        let v1_leaf = v1_root.join("docker").join("cid42");
        fs::create_dir_all(&v1_leaf).unwrap();
        fs::write(v1_root.join("memory.limit_in_bytes"), "9223372036854771712\n").unwrap();
        fs::write(
            v1_leaf.join("memory.limit_in_bytes"),
            format!("{}\n", 512 * MIB),
        )
        .unwrap();
        fs::write(
            v1_leaf.join("memory.usage_in_bytes"),
            format!("{}\n", 300 * MIB),
        )
        .unwrap();

        let proc_cg_v1 = "5:memory:/docker/cid42\n";
        let (v1_lim, v1_usage) =
            read_cgroup_v1_from_root(&v1_root, Some(proc_cg_v1), 8192 * MIB);
        assert_eq!(v1_lim, Some((512 * MIB, LimitSource::CgroupV1)));
        assert_eq!(v1_usage, Some(300 * MIB));
    }

    #[test]
    fn critical_cascade_invokes_all_four_stages_and_allows_reentrant_shedders() {
        let limit = 256 * MIB;
        let probe = FakeProbe::new(limit, 246 * MIB); // 96% Critical
        let coord = MemoryPressureCoordinator::new(
            Arc::clone(&probe) as Arc<dyn MemoryProbe>,
            CoordinatorConfig {
                min_refresh_interval: Duration::ZERO,
                ..CoordinatorConfig::default()
            },
        );

        let order = Arc::new(Mutex::new(Vec::<u8>::new()));
        for stage in [
            STAGE_ADMISSION_GATE,
            STAGE_GUEST_RECLAIM,
            STAGE_HOST_CACHES,
            STAGE_STANDBY_VMS,
        ] {
            let p = Arc::clone(&probe);
            let o = Arc::clone(&order);
            let c_weak = Arc::downgrade(&coord);
            coord.register_shedder_fn(stage, "stage_sink", move |_target| {
                // Prove zero-deadlock reentrancy: inspect coordinator & register/unregister while shedding.
                if let Some(c) = c_weak.upgrade() {
                    let _ = c.cached_level();
                    let _ = c.telemetry();
                    let tmp_id = c.register_shedder_fn(STAGE_ADMISSION_GATE, "reentrant", |_| 0);
                    assert!(c.unregister_shedder(tmp_id));
                }
                lock_or_recover(&o).push(stage);
                p.sub_usage(10 * MIB) as usize
            });
        }

        let report = coord.reconcile_now();
        assert_eq!(report.level_before, PressureLevel::Critical);
        assert_eq!(report.reclaimed_bytes, (40 * MIB) as usize);
        assert_eq!(report.stages_invoked_mask, 0b1111);
        assert_eq!(*lock_or_recover(&order), vec![1, 2, 3, 4]);
        let telem = coord.telemetry();
        assert_eq!(telem.stage_reclaimed_bytes, [10 * MIB; 4]);
    }

    #[test]
    fn refresh_if_due_honors_interval_expiry_and_cached_level_is_fast() {
        let limit = 512 * MIB;
        let probe = FakeProbe::new(limit, 100 * MIB);
        let coord = MemoryPressureCoordinator::new(
            Arc::clone(&probe) as Arc<dyn MemoryProbe>,
            CoordinatorConfig {
                min_refresh_interval: Duration::from_millis(15),
                ..CoordinatorConfig::default()
            },
        );

        let initial_samples = probe.samples.load(Ordering::Relaxed);
        probe.set_usage(400 * MIB); // Soft, but within 15ms refresh window.
        assert_eq!(coord.refresh_if_due(), PressureLevel::Normal);
        assert_eq!(probe.samples.load(Ordering::Relaxed), initial_samples);

        thread::sleep(Duration::from_millis(20));
        assert_eq!(coord.refresh_if_due(), PressureLevel::Soft);
        assert_eq!(probe.samples.load(Ordering::Relaxed), initial_samples + 1);

        // Smoke-check hot-path throughput: 1,000,000 `cached_level()` calls.
        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..1_000_000 {
            acc = acc.wrapping_add(std::hint::black_box(coord.cached_level()).as_u8() as u64);
        }
        let elapsed_ns = t0.elapsed().as_nanos();
        assert_eq!(acc, 1_000_000);
        // Sanity upper bound even in unoptimized debug builds (< 50 ns/op; < 1 ns/op in -O).
        assert!(
            elapsed_ns < 50_000_000,
            "cached_level() unexpectedly slow: {elapsed_ns} ns for 1M ops"
        );
    }

    #[test]
    fn container_memory_tier_and_coordinator_budget_policies_are_deterministic() {
        // Exact tier boundary checks.
        assert_eq!(
            ContainerMemoryTier::from_limit_bytes(256 * MIB),
            ContainerMemoryTier::Tiny256
        );
        assert_eq!(
            ContainerMemoryTier::from_limit_bytes(384 * MIB),
            ContainerMemoryTier::Tiny256
        );
        assert_eq!(
            ContainerMemoryTier::from_limit_bytes(385 * MIB),
            ContainerMemoryTier::Tight512
        );
        assert_eq!(
            ContainerMemoryTier::from_limit_bytes(512 * MIB),
            ContainerMemoryTier::Tight512
        );
        assert_eq!(
            ContainerMemoryTier::from_limit_bytes(768 * MIB),
            ContainerMemoryTier::Tight512
        );
        assert_eq!(
            ContainerMemoryTier::from_limit_bytes(769 * MIB),
            ContainerMemoryTier::Medium
        );
        assert_eq!(
            ContainerMemoryTier::from_limit_bytes(2048 * MIB),
            ContainerMemoryTier::Medium
        );
        assert_eq!(
            ContainerMemoryTier::from_limit_bytes(4096 * MIB),
            ContainerMemoryTier::Large
        );

        // Tier-level budget accessors.
        assert_eq!(ContainerMemoryTier::Tiny256.kw_cache_mib(), 9);
        assert_eq!(ContainerMemoryTier::Tight512.kw_cache_mib(), 12);
        assert_eq!(ContainerMemoryTier::Medium.kw_cache_mib(), 16);
        assert_eq!(ContainerMemoryTier::Large.kw_cache_mib(), 24);

        assert_eq!(
            ContainerMemoryTier::Tiny256.jit_module_cache_budget_bytes(),
            16 * 1024 * 1024
        );
        assert_eq!(
            ContainerMemoryTier::Tight512.jit_module_cache_budget_bytes(),
            32 * 1024 * 1024
        );
        assert_eq!(
            ContainerMemoryTier::Medium.jit_module_cache_budget_bytes(),
            64 * 1024 * 1024
        );
        assert_eq!(
            ContainerMemoryTier::Large.jit_module_cache_budget_bytes(),
            128 * 1024 * 1024
        );

        assert!(ContainerMemoryTier::Tiny256.prefer_file_backed_jit_mmap());
        assert!(ContainerMemoryTier::Tight512.prefer_file_backed_jit_mmap());
        assert!(!ContainerMemoryTier::Medium.prefer_file_backed_jit_mmap());
        assert!(!ContainerMemoryTier::Large.prefer_file_backed_jit_mmap());

        assert!(ContainerMemoryTier::Tiny256.prefer_kernel_speed_and_size());
        assert!(ContainerMemoryTier::Tight512.prefer_kernel_speed_and_size());
        assert!(!ContainerMemoryTier::Medium.prefer_kernel_speed_and_size());
        assert!(!ContainerMemoryTier::Large.prefer_kernel_speed_and_size());

        assert!(ContainerMemoryTier::Tiny256.prefer_subprocess_only_aot());
        assert!(ContainerMemoryTier::Tight512.prefer_subprocess_only_aot());
        assert!(!ContainerMemoryTier::Medium.prefer_subprocess_only_aot());
        assert!(!ContainerMemoryTier::Large.prefer_subprocess_only_aot());

        assert!(ContainerMemoryTier::Tiny256.prefer_reclaimable_host_stack());
        assert!(ContainerMemoryTier::Tight512.prefer_reclaimable_host_stack());
        assert!(!ContainerMemoryTier::Medium.prefer_reclaimable_host_stack());
        assert!(!ContainerMemoryTier::Large.prefer_reclaimable_host_stack());

        // Atomic host-stack telemetry lifecycle check.
        let stack_telem = HostStackTelemetry::new();
        stack_telem.record_alloc(256 * 1024);
        stack_telem.record_alloc(256 * 1024);
        let s1 = stack_telem.snapshot();
        assert_eq!(s1.active_stacks, 2);
        assert_eq!(s1.resident_bytes, 512 * 1024);
        assert_eq!(s1.peak_resident_bytes, 512 * 1024);
        assert_eq!(s1.allocations_total, 2);

        stack_telem.record_drop_reclaimed(256 * 1024, true);
        stack_telem.record_reuse(256 * 1024);
        stack_telem.record_drop_reclaimed(256 * 1024, true);
        stack_telem.record_drop_reclaimed(256 * 1024, false);
        stack_telem.record_idle_unmap();
        let s2 = stack_telem.snapshot();
        assert_eq!(s2.active_stacks, 0);
        assert_eq!(s2.cached_idle_stacks, 0);
        assert_eq!(s2.resident_bytes, 0);
        assert_eq!(s2.peak_resident_bytes, 512 * 1024);
        assert_eq!(s2.reuses_total, 1);
        assert_eq!(s2.reclaim_ops_total, 3);
        assert_eq!(s2.reclaimed_bytes_total, 768 * 1024);
        assert_eq!(s2.unmaps_total, 2);

        // Coordinator-level delegation + pressure-driven AOT pack eviction at Soft (70%).
        let probe_256 = FakeProbe::new(256 * MIB, 128 * MIB); // 50% Normal
        let coord_256 = MemoryPressureCoordinator::new(
            Arc::clone(&probe_256) as Arc<dyn MemoryProbe>,
            CoordinatorConfig {
                min_refresh_interval: Duration::ZERO,
                ..CoordinatorConfig::default()
            },
        );
        assert_eq!(coord_256.container_tier(), ContainerMemoryTier::Tiny256);
        assert_eq!(coord_256.kw_cache_mib(), 9);
        assert_eq!(coord_256.jit_module_cache_budget_bytes(), 16 * 1024 * 1024);
        assert!(coord_256.prefer_file_backed_jit_mmap());
        assert!(coord_256.prefer_kernel_speed_and_size());
        assert!(coord_256.prefer_subprocess_only_aot());
        assert!(!coord_256.should_evict_unused_aot_packs());

        // Crossing 70% -> PressureLevel::Soft triggers `should_evict_unused_aot_packs() == true`.
        probe_256.set_usage(180 * MIB); // 70.3% Soft
        let (lvl, _) = coord_256.refresh_now();
        assert_eq!(lvl, PressureLevel::Soft);
        assert!(coord_256.should_evict_unused_aot_packs());

        // Tight512 coordinator policy.
        let probe_512 = FakeProbe::new(512 * MIB, 200 * MIB);
        let coord_512 = MemoryPressureCoordinator::new(
            Arc::clone(&probe_512) as Arc<dyn MemoryProbe>,
            CoordinatorConfig::default(),
        );
        assert_eq!(coord_512.container_tier(), ContainerMemoryTier::Tight512);
        assert_eq!(coord_512.kw_cache_mib(), 12);
        assert_eq!(coord_512.jit_module_cache_budget_bytes(), 32 * 1024 * 1024);
        assert!(coord_512.prefer_file_backed_jit_mmap());
        assert!(coord_512.prefer_kernel_speed_and_size());

        // Large host coordinator policy.
        let probe_large = FakeProbe::new(8192 * MIB, 1024 * MIB);
        let coord_large = MemoryPressureCoordinator::new(
            Arc::clone(&probe_large) as Arc<dyn MemoryProbe>,
            CoordinatorConfig::default(),
        );
        assert_eq!(coord_large.container_tier(), ContainerMemoryTier::Large);
        assert_eq!(coord_large.kw_cache_mib(), 24);
        assert_eq!(
            coord_large.jit_module_cache_budget_bytes(),
            128 * 1024 * 1024
        );
        assert!(!coord_large.prefer_file_backed_jit_mmap());
        assert!(!coord_large.prefer_kernel_speed_and_size());
        assert!(!coord_large.should_evict_unused_aot_packs());
    }
}
