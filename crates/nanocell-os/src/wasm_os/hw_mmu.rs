// SPDX-License-Identifier: MIT
// Copyright (C) 2026 nanocell-labs
//! Cross-OS Hardware MMU (`CAP_HW_MMU`, bit 15 = 32768) 4 GiB `memory 1` (`env.guest_va`)
//! aperture controller for `nanocell-os`'s multi-`Store` cooperative fiber runtime.
//!
//! Uses 100% stock `crates.io` `wasmtime = "52.0.1"` public APIs:
//! - One 4 GiB `SharedMemory` (`MemoryType::shared(65536, 65536)`) per vCPU so every
//!   cooperative task `Store` on that vCPU shares the same `env.guest_va` handle.
//! - Immediately overlays the 4 GiB `SharedMemory` with `mmap(MAP_FIXED, PROT_NONE)` on
//!   Unix (`0` physical RAM until guest pages are mapped).
//! - **macOS**: aliases `memory 0` (`SharedMemory::data().as_ptr()`) into `memory 1` via
//!   `mach_vm_remap(..., copy=FALSE)` + `mprotect` (`16 KiB` gran on Apple Silicon, `4 KiB`
//!   on x86_64); unmaps with `mmap(MAP_PRIVATE | MAP_ANON | MAP_FIXED, PROT_NONE)`; discards
//!   `memory 0` with `madvise(MADV_FREE_REUSABLE)` / `MADV_FREE`.
//! - **Linux**: overlays `memory 0` with an anonymous `memfd_create` `MAP_SHARED | MAP_FIXED`
//!   backing at VM boot so `memory 1` aliases `memory 0` via `mmap(MAP_SHARED | MAP_FIXED,
//!   memfd, mem0_off)` (`4 KiB` gran) and `MMU_OP_DISCARD` reclaims physical pages via
//!   `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`.
//! - **Windows / other platforms**: cleanly disables hardware MMU (`gran = 0`, no 4 GiB
//!   `SharedMemory` allocated), falling back seamlessly to `kwemu`'s software D-TLB with
//!   zero warnings.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(any(target_os = "macos", target_os = "linux"))]
use wasmtime::MemoryType;
use wasmtime::{Engine, SharedMemory};

use crate::wasm_os::asid_cache::{
    AsidCacheStats, AsidMmuCache, BatchFlushReport, BatcherStats, CoalescedMmuBatcher, MmuOps,
    SwitchMode,
};
pub(crate) use crate::wasm_os::asid_cache::{
    BATCH_FLAG_DEFER, MAX_BATCH_ENTRIES, MMU_OP_BATCH, MMU_OP_EVICT_ASID, MMU_OP_SWITCH_ASID,
    MmuBatchEntry, SWITCH_FLAG_EVICT_OLD,
};
use crate::wasm_os::sync_util::lock_or_recover;

/// Fixed 4 GiB size of `memory 1` (`env.guest_va`, 65536 Wasm 64 KiB pages).
#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub(crate) const APERTURE_PAGES: u32 = 65_536;
#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub(crate) const APERTURE_BYTES: usize = 1usize << 32;

// `unkernel.kw_host_jit_mmu(op, a, b, c) -> i32` operation codes.
pub(crate) const MMU_OP_GRANULARITY: u32 = 0;
pub(crate) const MMU_OP_MAP: u32 = 1;
pub(crate) const MMU_OP_UNMAP: u32 = 2;
pub(crate) const MMU_OP_PROTECT: u32 = 3;
pub(crate) const MMU_OP_RESET: u32 = 4;
pub(crate) const MMU_OP_DISCARD: u32 = 5;

// Hardware protection levels encoded in `kw_host_jit_mmu`.
pub(crate) const MMU_PROT_NONE: u32 = 0;
pub(crate) const MMU_PROT_R: u32 = 1;
pub(crate) const MMU_PROT_RW: u32 = 2;

/// Internal sentinel protection for a range whose OS rollback failed after a partial
/// remap failure: never treated as valid/identical by `alias_map` or `protect`, and
/// always unmapped on `unmap` / `reset`.
const MMU_PROT_UNKNOWN: u32 = u32::MAX;

#[inline]
fn align_up_u64(v: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    v.checked_add(align - 1).map(|x| x & !(align - 1))
}

#[inline]
fn align_down_u64(v: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    v & !(align - 1)
}

/// Returns `true` unless the user explicitly disabled `CAP_HW_MMU` via
/// `NANOCELL_OS_HW_MMU=0|false|off|no`.
pub(crate) fn hw_mmu_enabled_by_env() -> bool {
    let Ok(raw) = std::env::var("NANOCELL_OS_HW_MMU") else {
        return true;
    };
    !matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    )
}

/// Per-VM `memory 0` (`env.memory`) aliasing backing shared by all vCPUs' `HwMmuAperture`s.
pub(crate) struct Mem0Backing {
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    base: usize,
    len: usize,
    page_size: u32,
    /// `true` once snapshot restore overlays `memory 0` with a file-backed `MAP_PRIVATE` CoW
    /// mapping. On macOS XNU, `madvise(MADV_FREE_REUSABLE)` skips shadowed file-backed CoW
    /// objects (`delta = 0`), so discard atomically replaces inward-aligned spans with fresh
    /// zero-fill anonymous pages (`mmap(MAP_PRIVATE | MAP_ANON | MAP_FIXED)`) to immediately
    /// return physical footprint to the host OS.
    file_backed_cow: AtomicBool,
    #[cfg(target_os = "linux")]
    memfd: i32,
}

impl Mem0Backing {
    /// Attach to a freshly allocated, idle `SharedMemory` (`vm.memory`) before any vCPU
    /// thread starts. Returns `None` on unsupported OSes (e.g. Windows), when disabled via
    /// `NANOCELL_OS_HW_MMU=0`, or if OS setup fails (triggering clean SW D-TLB fallback).
    pub(crate) fn attach(memory: &SharedMemory, memory_bytes: usize) -> Option<Arc<Self>> {
        if !hw_mmu_enabled_by_env() || memory_bytes == 0 {
            return None;
        }
        os::attach_mem0(memory, memory_bytes).map(Arc::new)
    }

    /// Record that `memory 0` was overlaid with a file-backed `MAP_PRIVATE` CoW snapshot image.
    pub(crate) fn mark_file_backed_cow(&self) {
        self.file_backed_cow.store(true, Ordering::Release);
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn is_file_backed_cow(&self) -> bool {
        self.file_backed_cow.load(Ordering::Acquire)
    }

    /// Returns `true` when `memory 0` is backed by a `MAP_SHARED` `memfd` overlay (Linux).
    /// Snapshot restore must populate `mem0` in-place rather than replacing the VMA with a
    /// `MAP_PRIVATE` file mapping so `memory 1` aliases remain coherent.
    pub(crate) fn uses_memfd_overlay(&self) -> bool {
        cfg!(target_os = "linux")
    }

    /// Reclaim physical host RAM for `memory 0` `[off, off + len)` by inward-aligning to the
    /// host OS page size (`16 KiB` on Apple Silicon macOS, `4 KiB` on Linux/x86_64) so partial
    /// sub-pages NEVER zero or corrupt adjacent live guest pages.
    ///
    /// Returns `(rc, advised_lo, advised_len)` where `rc == 1` on success (including safe
    /// no-op for sub-page ranges), `0` if out of range, `< 0` on OS error.
    pub(crate) fn discard_detailed(&self, off: u64, len: u64) -> (i32, u64, u64) {
        let psize = u64::from(self.page_size);
        if psize == 0 {
            return (0, 0, 0);
        }
        if len == 0 {
            return (1, 0, 0);
        }
        let Some(end) = off.checked_add(len) else {
            return (0, 0, 0);
        };
        if end > self.len as u64 {
            return (0, 0, 0);
        }
        let Some(lo) = align_up_u64(off, psize) else {
            return (1, 0, 0);
        };
        let hi = align_down_u64(end, psize);
        if hi <= lo {
            return (1, 0, 0);
        }
        let advised_len = hi - lo;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let rc = os::discard_mem0(self, lo, advised_len);
            if rc == 1 {
                (1, lo, advised_len)
            } else {
                (rc, 0, 0)
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (self.base, end, lo, advised_len);
            (1, 0, 0)
        }
    }

    /// Reclaim physical host RAM for `memory 0` `[off, off + len)` by inward-aligning to the
    /// host OS page size so sub-page slices never corrupt adjacent live data.
    /// Returns `1` on success (including safe no-op for sub-page ranges), `0` if out of range,
    /// `<0` on OS error.
    #[allow(dead_code)]
    pub(crate) fn discard(&self, off: u64, len: u64) -> i32 {
        self.discard_detailed(off, len).0
    }

    /// Return the inward-aligned host-page span `(lo, len)` strictly contained within
    /// `[off, off + len)` on `memory 0`, or `None` if out of range / zero full host pages.
    pub(crate) fn aligned_discard_span(&self, off: u64, len: u64) -> Option<(u64, u64)> {
        let psize = u64::from(self.page_size);
        if psize == 0 || len == 0 {
            return None;
        }
        let end = off.checked_add(len)?;
        if end > self.len as u64 {
            return None;
        }
        let lo = align_up_u64(off, psize)?;
        let hi = align_down_u64(end, psize);
        (hi > lo).then(|| (lo, hi - lo))
    }
}

#[cfg(target_os = "linux")]
impl Drop for Mem0Backing {
    fn drop(&mut self) {
        if self.memfd >= 0 {
            // SAFETY: `self.memfd` is an owned file descriptor created by `memfd_create`.
            unsafe {
                let _ = libc::close(self.memfd);
            }
        }
    }
}

/// Cumulative hardware-MMU syscall and fast-path skip counters for [`HwMmuAperture`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct HwMmuStats {
    /// Actual OS `mach_vm_remap` / `mmap(MAP_SHARED)` syscalls issued by `alias_map`.
    pub(crate) alias_map_syscalls: u64,
    /// `alias_map` calls satisfied with 0 OS syscalls (exact `(mem0_off, prot)` already live).
    pub(crate) alias_map_skipped_identical: u64,
    /// `alias_map` calls upgraded/downgraded via cheap `mprotect` (same `mem0_off`, new `prot`).
    pub(crate) alias_map_upgraded_to_protect: u64,
    /// Actual OS `mprotect` syscalls issued by `protect` (excluding `alias_map` upgrades).
    pub(crate) protect_syscalls: u64,
    /// `protect` calls satisfied with 0 OS syscalls (requested `prot` already active).
    pub(crate) protect_skipped_identical: u64,
    /// Actual OS `mmap(PROT_NONE)` syscalls issued by `unmap`.
    pub(crate) unmap_syscalls: u64,
    /// `unmap` calls satisfied with 0 OS syscalls (range already unmapped / `PROT_NONE`).
    pub(crate) unmap_skipped_empty: u64,
    /// Total `reset` calls that unmapped at least one live interval.
    pub(crate) reset_calls: u64,
    /// `reset` calls satisfied with 0 OS syscalls (aperture already empty).
    pub(crate) reset_skipped_empty: u64,
    /// Total coalesced OS `mmap(PROT_NONE)` syscalls issued across all `reset` calls.
    pub(crate) reset_coalesced_syscalls: u64,
    /// Total `MMU_OP_DISCARD` calls processed.
    pub(crate) discard_calls: u64,
    /// Total aligned `memory 0` bytes advised for physical RSS reclamation.
    pub(crate) discard_bytes_advised: u64,
    /// Total `memory 1` (`guest_va`) aliased bytes unmapped during `MMU_OP_DISCARD`.
    pub(crate) discard_mem1_unmapped_bytes: u64,
    /// Total `MMU_OP_SWITCH_ASID` context switches processed.
    pub(crate) asid_switches: u64,
    /// Total shared-RO granules kept live across `MMU_OP_SWITCH_ASID` with 0 OS syscalls.
    pub(crate) asid_kept_shared_ro_granules: u64,
    /// Total coalesced `MMU_OP_BATCH` flushes executed.
    pub(crate) batch_flushes: u64,
    /// Total logical MMU entries ingested via `MMU_OP_BATCH`.
    pub(crate) batch_enqueued_ops: u64,
}

/// Exact live mapping shadow interval in `memory 1`: `[va, va + len)` aliases
/// `memory 0` `[mem0_off, mem0_off + len)` linearly with hardware protection `prot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LiveInterval {
    len: u64,
    mem0_off: u64,
    prot: u32,
}

impl LiveInterval {
    #[inline]
    fn can_coalesce_with(self, self_va: u64, next_va: u64, next: LiveInterval) -> bool {
        self.prot != MMU_PROT_UNKNOWN
            && self.prot == next.prot
            && self_va.checked_add(self.len) == Some(next_va)
            && self.mem0_off.checked_add(self.len) == Some(next.mem0_off)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AliasClass {
    /// Entire range already aliases the exact same `(mem0_off, prot)` -> 0 OS syscalls.
    Identical,
    /// Entire range already aliases the exact same linear `mem0_off`, differing only in `prot`
    /// -> 1 cheap `mprotect` instead of `mach_vm_remap` / `mmap`.
    SameMem0DiffProt,
    /// Range is unmapped, maps a different `mem0_off`, or has unknown state -> full OS remap.
    NeedsRemap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtectClass {
    /// At least one byte is unmapped or in unknown state -> reject (`0`).
    Unmapped,
    /// Every byte is mapped and already has the requested `prot` -> 0 OS syscalls (`1`).
    AlreadyMatches,
    /// Every byte is mapped and at least one byte needs a `prot` change.
    NeedsProtect,
}

struct ApertureState {
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    base: usize,
    size: usize,
    /// Exact sorted, disjoint, PA+prot-coalesced live mapping shadow of `memory 1`:
    /// `start_va -> LiveInterval { len, mem0_off, prot }`.
    shadow: BTreeMap<u64, LiveInterval>,
    stats: HwMmuStats,
}

struct AsidController {
    cache: AsidMmuCache,
    batcher: CoalescedMmuBatcher,
}

impl AsidController {
    fn new(granularity: u64) -> Self {
        Self {
            cache: AsidMmuCache::with_default_slots(granularity, SwitchMode::LazyDemand),
            batcher: CoalescedMmuBatcher::new(),
        }
    }

    fn flush_into_cache<B: MmuOps>(&mut self, backend: &mut B) -> BatchFlushReport {
        self.batcher.flush_into_cache(&mut self.cache, backend)
    }
}

/// Internal low-level `MmuOps` adapter directly driving `HwMmuAperture`'s raw OS + shadow
/// path. Lock ordering invariant: callers ALWAYS hold `HwMmuAperture::asid` before acquiring
/// `HwMmuAperture::state` inside these methods.
struct RawApertureBackend<'a>(&'a HwMmuAperture);

impl MmuOps for RawApertureBackend<'_> {
    fn alias_map(&mut self, guest_va: u64, mem0_off: u64, len: u64, prot: u32) -> i32 {
        self.0.raw_alias_map(guest_va, mem0_off, len, prot)
    }

    fn unmap(&mut self, guest_va: u64, len: u64) -> i32 {
        self.0.raw_unmap(guest_va, len)
    }

    fn protect(&mut self, guest_va: u64, len: u64, prot: u32) -> i32 {
        self.0.raw_protect(guest_va, len, prot)
    }

    fn reset(&mut self) -> i32 {
        self.0.raw_reset()
    }
}

/// Per-vCPU 4 GiB `memory 1` (`env.guest_va`) hardware MMU aperture controller.
pub(crate) struct HwMmuAperture {
    mem0: Arc<Mem0Backing>,
    guest_va: SharedMemory,
    granularity: u32,
    page_size: u32,
    state: Mutex<ApertureState>,
    asid_active: AtomicBool,
    asid: Mutex<AsidController>,
}

impl HwMmuAperture {
    /// Allocate a 4 GiB `SharedMemory` for `env.guest_va` and immediately replace its VA
    /// range with `PROT_NONE` (`0` physical RAM). Returns `None` cleanly if unsupported or
    /// if the host cannot reserve the 4 GiB virtual aperture.
    pub(crate) fn new(engine: &Engine, mem0: Arc<Mem0Backing>) -> Option<Self> {
        os::new_aperture(engine, mem0)
    }

    #[inline]
    pub(crate) fn is_ready(&self) -> bool {
        self.granularity > 0
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn granularity(&self) -> u32 {
        self.granularity
    }

    #[inline]
    pub(crate) fn guest_va(&self) -> &SharedMemory {
        &self.guest_va
    }

    /// Return a snapshot of cumulative OS syscall and fast-path skip counters.
    #[allow(dead_code)]
    pub(crate) fn stats(&self) -> HwMmuStats {
        lock_or_recover(&self.state).stats
    }

    /// Reset cumulative statistics without modifying live hardware mappings.
    #[allow(dead_code)]
    pub(crate) fn reset_stats(&self) {
        {
            let mut ctrl = lock_or_recover(&self.asid);
            ctrl.cache.reset_stats();
            ctrl.batcher.reset_stats();
        }
        lock_or_recover(&self.state).stats = HwMmuStats::default();
    }

    /// Return cumulative Multi-ASID `switch_mm` cache statistics.
    #[allow(dead_code)]
    pub(crate) fn asid_stats(&self) -> AsidCacheStats {
        lock_or_recover(&self.asid).cache.stats()
    }

    /// Return cumulative coalesced MMU batcher statistics.
    #[allow(dead_code)]
    pub(crate) fn batch_stats(&self) -> BatcherStats {
        lock_or_recover(&self.asid).batcher.stats()
    }

    /// Transition from legacy single-shadow mode into Multi-ASID mode (caller MUST hold
    /// `self.asid`), seeding any already-live shadow granules into `ctrl.cache` so zero
    /// pre-switch mappings ever leak across processes.
    fn activate_asid_locked(&self, ctrl: &mut AsidController) {
        if self.asid_active.load(Ordering::Acquire) {
            return;
        }
        let gran = u64::from(self.granularity);
        let mut live_granules: Vec<(u64, u64, u32)> = Vec::new();
        let mut stale_unmaps: Vec<(u64, u64)> = Vec::new();
        {
            let st = lock_or_recover(&self.state);
            for (&va, &iv) in &st.shadow {
                if iv.prot == MMU_PROT_R || iv.prot == MMU_PROT_RW {
                    let mut off = 0u64;
                    while off < iv.len {
                        live_granules.push((va + off, iv.mem0_off + off, iv.prot));
                        off += gran;
                    }
                } else if iv.len > 0 {
                    stale_unmaps.push((va, iv.len));
                }
            }
        }
        for (va, len) in stale_unmaps {
            let _ = self.raw_unmap(va, len);
        }
        for (va, m0, prot) in live_granules {
            ctrl.cache.seed_live_granule(va, m0, prot);
        }
        self.asid_active.store(true, Ordering::Release);
    }

    /// Switch the active address space to `new_pgd` (`MMU_OP_SWITCH_ASID = 6`), computing
    /// the exact minimal hardware diff (0 OS syscalls for identical shared RO `.text`/
    /// `.rodata`/vDSO granules; coalesced `UNMAP`/`PROTECT`/`MAP` only for deltas).
    ///
    /// - When `(flags & SWITCH_FLAG_EVICT_OLD) != 0 && new_pgd == 0`, evicts `old_pgd`
    ///   only (`exit_mmap` / `kw_mm_release`).
    /// - Deterministically flushes any pending `CoalescedMmuBatcher` ops before switching.
    pub(crate) fn switch_asid(&self, new_pgd: u64, old_pgd: u64, flags: u64) -> i32 {
        if !self.is_ready() {
            return 0;
        }
        let mut ctrl = lock_or_recover(&self.asid);
        self.activate_asid_locked(&mut ctrl);

        let mut backend = RawApertureBackend(self);
        if !ctrl.batcher.is_empty() {
            let flush = ctrl.flush_into_cache(&mut backend);
            if flush.rc != 1 {
                return flush.rc;
            }
        }

        let evict_old = (flags & SWITCH_FLAG_EVICT_OLD) != 0;
        if evict_old && new_pgd == 0 {
            return ctrl.cache.evict_asid(old_pgd, &mut backend);
        }

        let mode_override = SwitchMode::from_switch_flags(flags);
        let report = ctrl
            .cache
            .switch_asid_with_mode(new_pgd, mode_override, &mut backend);

        if evict_old && old_pgd != 0 && old_pgd != new_pgd {
            let _ = ctrl.cache.evict_asid(old_pgd, &mut backend);
        }

        let mut st = lock_or_recover(&self.state);
        st.stats.asid_switches = st.stats.asid_switches.saturating_add(1);
        st.stats.asid_kept_shared_ro_granules = st
            .stats
            .asid_kept_shared_ro_granules
            .saturating_add(report.kept_shared_ro_granules as u64);
        1
    }

    /// Evict a dead process's ASID slot (`MMU_OP_EVICT_ASID = 8`, `exit_mmap`).
    pub(crate) fn evict_asid(&self, pgd: u64) -> i32 {
        if !self.is_ready() {
            return 0;
        }
        let mut ctrl = lock_or_recover(&self.asid);
        if !self.asid_active.load(Ordering::Acquire) {
            return 1;
        }
        let mut backend = RawApertureBackend(self);
        if !ctrl.batcher.is_empty() {
            let flush = ctrl.flush_into_cache(&mut backend);
            if flush.rc != 1 {
                return flush.rc;
            }
        }
        ctrl.cache.evict_asid(pgd, &mut backend)
    }

    /// Execute a coalesced batch of `MAP` / `UNMAP` / `PROTECT` (and optional `DISCARD`)
    /// descriptors (`MMU_OP_BATCH = 7`), merging adjacent 4 KiB / 16 KiB / 64 KiB ops into
    /// minimal contiguous OS syscalls before deterministic flush.
    pub(crate) fn exec_batch(&self, entries: &[MmuBatchEntry], flush_now: bool) -> i32 {
        if !self.is_ready() {
            return 0;
        }
        if entries.len() > MAX_BATCH_ENTRIES {
            return 0;
        }
        let mut ctrl = lock_or_recover(&self.asid);
        self.activate_asid_locked(&mut ctrl);
        let _ = ctrl.cache.ensure_active_pgd();

        let mut backend = RawApertureBackend(self);
        let mut enqueued = 0u64;
        let mut flushes = 0u64;

        for &entry in entries {
            if entry.op == MMU_OP_DISCARD {
                if !ctrl.batcher.is_empty() {
                    let f = ctrl.flush_into_cache(&mut backend);
                    flushes += 1;
                    if f.rc != 1 {
                        return f.rc;
                    }
                }
                if let Some((al_lo, al_len)) =
                    self.mem0.aligned_discard_span(entry.mem0_off, entry.len)
                {
                    let _ = ctrl
                        .cache
                        .invalidate_mem0_range(al_lo, al_len, &mut backend);
                    let _ = self.raw_unmap_aliases_for_mem0_range(al_lo, al_len);
                }
                let (rc, _lo, advised_len) =
                    self.mem0.discard_detailed(entry.mem0_off, entry.len);
                if rc != 1 {
                    return rc;
                }
                let mut st = lock_or_recover(&self.state);
                st.stats.discard_calls = st.stats.discard_calls.saturating_add(1);
                st.stats.discard_bytes_advised = st
                    .stats
                    .discard_bytes_advised
                    .saturating_add(advised_len);
                continue;
            }
            let rc = ctrl.batcher.enqueue_entry(entry);
            if rc != 1 {
                return rc;
            }
            enqueued += 1;
        }

        let mut final_rc = 1;
        if (flush_now || entries.is_empty()) && !ctrl.batcher.is_empty() {
            let f = ctrl.flush_into_cache(&mut backend);
            flushes += 1;
            final_rc = f.rc;
        }

        if enqueued > 0 || flushes > 0 {
            let mut st = lock_or_recover(&self.state);
            st.stats.batch_enqueued_ops = st.stats.batch_enqueued_ops.saturating_add(enqueued);
            st.stats.batch_flushes = st.stats.batch_flushes.saturating_add(flushes);
        }
        final_rc
    }

    /// Deterministically flush any deferred [`CoalescedMmuBatcher`] operations into live
    /// `memory 1` hardware mappings (0 syscalls if no operations are pending).
    pub(crate) fn flush_batch(&self) -> i32 {
        if !self.is_ready() || !self.asid_active.load(Ordering::Acquire) {
            return 1;
        }
        let mut ctrl = lock_or_recover(&self.asid);
        if ctrl.batcher.is_empty() {
            return 1;
        }
        let mut backend = RawApertureBackend(self);
        let f = ctrl.flush_into_cache(&mut backend);
        let mut st = lock_or_recover(&self.state);
        st.stats.batch_flushes = st.stats.batch_flushes.saturating_add(1);
        f.rc
    }

    /// Dispatch `unkernel.kw_host_jit_mmu(op, a, b, c) -> i32`.
    pub(crate) fn handle_op(&self, op: u32, a: u64, b: u64, c: u64) -> i32 {
        match op {
            MMU_OP_GRANULARITY => {
                if self.is_ready() {
                    self.granularity as i32
                } else {
                    0
                }
            }
            MMU_OP_MAP => {
                let len = c >> 8;
                let prot = (c & 0xff) as u32;
                self.alias_map(a, b, len, prot)
            }
            MMU_OP_UNMAP => self.unmap(a, b),
            MMU_OP_PROTECT => self.protect(a, b, c as u32),
            MMU_OP_RESET => self.reset(),
            MMU_OP_DISCARD => self.discard_mem0_and_aliases(a, b).0,
            MMU_OP_SWITCH_ASID => self.switch_asid(a, b, c),
            MMU_OP_BATCH => {
                if a == 0 && b == 0 {
                    self.flush_batch()
                } else {
                    // Guest memory-backed batches are decoded by `vm.rs` and dispatched to
                    // `exec_batch(&entries, flush_now)`.
                    0
                }
            }
            MMU_OP_EVICT_ASID => self.evict_asid(a),
            _ => -1,
        }
    }

    /// Unmap any `memory 1` (`guest_va`) alias intervals pointing into `memory 0`
    /// `[mem0_lo, mem0_lo + mem0_len)` (which must be host-page aligned) — across ALL
    /// cached ASIDs as well as live `memory 1` — so Darwin Mach VM shared aliases and
    /// Linux `MAP_SHARED` PTEs release physical page references cleanly before `madvise`
    /// / `fallocate(PUNCH_HOLE)`.
    ///
    /// Returns the total number of `memory 1` bytes unmapped.
    pub(crate) fn unmap_aliases_for_mem0_range(&self, mem0_lo: u64, mem0_len: u64) -> u64 {
        let gran = u64::from(self.granularity);
        if gran == 0 || mem0_len == 0 {
            return 0;
        }
        // Acquire `self.asid` BEFORE `self.state` to preserve strict lock ordering.
        let mut ctrl = lock_or_recover(&self.asid);
        let mut asid_unmapped_bytes = 0u64;
        if self.asid_active.load(Ordering::Acquire) {
            let mut backend = RawApertureBackend(self);
            if !ctrl.batcher.is_empty() {
                let _ = ctrl.flush_into_cache(&mut backend);
            }
            let before_active = ctrl.cache.hw_active_count();
            let _ = ctrl
                .cache
                .invalidate_mem0_range(mem0_lo, mem0_len, &mut backend);
            let removed = before_active.saturating_sub(ctrl.cache.hw_active_count()) as u64;
            asid_unmapped_bytes = removed.saturating_mul(gran);
            if asid_unmapped_bytes > 0 {
                let mut st = lock_or_recover(&self.state);
                st.stats.discard_mem1_unmapped_bytes = st
                    .stats
                    .discard_mem1_unmapped_bytes
                    .saturating_add(asid_unmapped_bytes);
            }
        }
        let raw_unmapped = self.raw_unmap_aliases_for_mem0_range(mem0_lo, mem0_len);
        asid_unmapped_bytes.saturating_add(raw_unmapped)
    }

    fn raw_unmap_aliases_for_mem0_range(&self, mem0_lo: u64, mem0_len: u64) -> u64 {
        let gran = u64::from(self.granularity);
        if gran == 0 || mem0_len == 0 {
            return 0;
        }
        let Some(mem0_hi) = mem0_lo.checked_add(mem0_len) else {
            return 0;
        };
        let mut st = lock_or_recover(&self.state);
        if st.shadow.is_empty() {
            return 0;
        }
        let mut to_unmap: Vec<(u64, u64)> = Vec::new();
        for (&va, &iv) in &st.shadow {
            if iv.prot == MMU_PROT_UNKNOWN || iv.len == 0 {
                continue;
            }
            let iv_m0_lo = iv.mem0_off;
            let iv_m0_hi = iv_m0_lo.saturating_add(iv.len);
            let ov_lo = iv_m0_lo.max(mem0_lo);
            let ov_hi = iv_m0_hi.min(mem0_hi);
            if ov_hi <= ov_lo {
                continue;
            }
            let va_lo = va.saturating_add(ov_lo - iv_m0_lo);
            let va_hi = va.saturating_add(ov_hi - iv_m0_lo);
            let Some(al_lo) = align_up_u64(va_lo, gran) else {
                continue;
            };
            let al_hi = align_down_u64(va_hi, gran);
            if al_hi > al_lo {
                to_unmap.push((al_lo, al_hi - al_lo));
            }
        }
        let mut unmapped_bytes = 0u64;
        for (va_lo, va_len) in to_unmap {
            if os::unmap(&st, va_lo, va_len) == 1 {
                shadow_remove(&mut st.shadow, va_lo, va_len);
                unmapped_bytes = unmapped_bytes.saturating_add(va_len);
            }
        }
        if unmapped_bytes > 0 {
            st.stats.discard_mem1_unmapped_bytes = st
                .stats
                .discard_mem1_unmapped_bytes
                .saturating_add(unmapped_bytes);
        }
        unmapped_bytes
    }

    /// Dual-memory `MMU_OP_DISCARD`: inward-aligns `[off, off + len)` to the host OS page
    /// granularity (`16 KiB` on Apple Silicon macOS so partial 4 KiB neighbor pages are NEVER
    /// zeroed), unmaps any stale `memory 1` (`guest_va`) aliases pointing at that physical span,
    /// and reclaims physical host RAM in `memory 0`.
    ///
    /// Returns `(rc, bytes_advised)`.
    pub(crate) fn discard_mem0_and_aliases(&self, off: u64, len: u64) -> (i32, u64) {
        if let Some((al_lo, al_len)) = self.mem0.aligned_discard_span(off, len) {
            let _ = self.unmap_aliases_for_mem0_range(al_lo, al_len);
        }
        let (rc, _lo, advised_len) = self.mem0.discard_detailed(off, len);
        if rc == 1 {
            let mut st = lock_or_recover(&self.state);
            st.stats.discard_calls = st.stats.discard_calls.saturating_add(1);
            st.stats.discard_bytes_advised = st
                .stats
                .discard_bytes_advised
                .saturating_add(advised_len);
        }
        (rc, advised_len)
    }

    /// Alias `memory 0` `[mem0_off, mem0_off + len)` into `memory 1` at
    /// `[guest_va, guest_va + len)`. Returns `1` on success, `0` if alignment/range/prot
    /// cannot be hardware-aliased, `<0` on OS error.
    pub(crate) fn alias_map(&self, guest_va: u64, mem0_off: u64, len: u64, prot: u32) -> i32 {
        if self.asid_active.load(Ordering::Acquire) {
            let mut ctrl = lock_or_recover(&self.asid);
            if self.asid_active.load(Ordering::Acquire) {
                let _ = ctrl.cache.ensure_active_pgd();
                let mut backend = RawApertureBackend(self);
                if !ctrl.batcher.is_empty() {
                    let f = ctrl.flush_into_cache(&mut backend);
                    if f.rc != 1 {
                        return f.rc;
                    }
                }
                return ctrl
                    .cache
                    .map_range(guest_va, mem0_off, len, prot, &mut backend);
            }
        }
        self.raw_alias_map(guest_va, mem0_off, len, prot)
    }

    fn raw_alias_map(&self, guest_va: u64, mem0_off: u64, len: u64, prot: u32) -> i32 {
        let gran = u64::from(self.granularity);
        if gran == 0 || len == 0 || (prot != MMU_PROT_R && prot != MMU_PROT_RW) {
            return 0;
        }
        if (guest_va & (gran - 1)) != 0 || (mem0_off & (gran - 1)) != 0 || (len & (gran - 1)) != 0
        {
            return 0;
        }
        let Some(va_end) = guest_va.checked_add(len) else {
            return 0;
        };
        let Some(m0_end) = mem0_off.checked_add(len) else {
            return 0;
        };

        let mut st = lock_or_recover(&self.state);
        if va_end > st.size as u64 || m0_end > self.mem0.len as u64 {
            return 0;
        }

        match shadow_classify_alias(&st.shadow, guest_va, mem0_off, len, prot) {
            AliasClass::Identical => {
                st.stats.alias_map_skipped_identical += 1;
                return 1;
            }
            AliasClass::SameMem0DiffProt => {
                if os::protect(&st, guest_va, len, prot) == 1 {
                    st.stats.alias_map_upgraded_to_protect += 1;
                    shadow_insert(&mut st.shadow, guest_va, len, mem0_off, prot);
                    return 1;
                }
                // Fall back to full OS `alias_map` if in-place `mprotect` is rejected
                // (e.g. max-protection cap on an exotic VM object).
            }
            AliasClass::NeedsRemap => {}
        }

        st.stats.alias_map_syscalls += 1;
        let rc = os::alias_map(&self.mem0, &st, guest_va, mem0_off, len, prot);
        if rc == 1 {
            shadow_insert(&mut st.shadow, guest_va, len, mem0_off, prot);
            1
        } else if rc == -2 {
            // `os::alias_map` rolled back a partial remap cleanly via `unmap` -> `PROT_NONE`.
            shadow_remove(&mut st.shadow, guest_va, len);
            -2
        } else if rc == -7 {
            // Rollback `unmap` also failed: mark unknown so `reset()` retries unmapping it
            // and neither `alias_map` nor `protect` ever assumes a valid mapping.
            shadow_insert(&mut st.shadow, guest_va, len, u64::MAX, MMU_PROT_UNKNOWN);
            -2
        } else {
            rc
        }
    }

    /// Unmap `[guest_va, guest_va + len)` in `memory 1`, restoring `PROT_NONE`.
    /// Skips the OS syscall completely if `[guest_va, guest_va + len)` is already unmapped.
    /// Returns `1` on success, `0` on unaligned/out-of-range, `<0` on OS error.
    pub(crate) fn unmap(&self, guest_va: u64, len: u64) -> i32 {
        if self.asid_active.load(Ordering::Acquire) {
            let mut ctrl = lock_or_recover(&self.asid);
            if self.asid_active.load(Ordering::Acquire) {
                let _ = ctrl.cache.ensure_active_pgd();
                let mut backend = RawApertureBackend(self);
                if !ctrl.batcher.is_empty() {
                    let f = ctrl.flush_into_cache(&mut backend);
                    if f.rc != 1 {
                        return f.rc;
                    }
                }
                return ctrl.cache.unmap_range(guest_va, len, &mut backend);
            }
        }
        self.raw_unmap(guest_va, len)
    }

    fn raw_unmap(&self, guest_va: u64, len: u64) -> i32 {
        let gran = u64::from(self.granularity);
        if gran == 0 || len == 0 {
            return 0;
        }
        if (guest_va & (gran - 1)) != 0 || (len & (gran - 1)) != 0 {
            return 0;
        }
        let Some(va_end) = guest_va.checked_add(len) else {
            return 0;
        };

        let mut st = lock_or_recover(&self.state);
        if va_end > st.size as u64 {
            return 0;
        }

        let Some((overlap_lo, overlap_hi)) = shadow_overlap_bounds(&st.shadow, guest_va, va_end)
        else {
            st.stats.unmap_skipped_empty += 1;
            return 1;
        };

        let unmap_lo = align_down_u64(overlap_lo, gran).max(guest_va);
        let unmap_hi = align_up_u64(overlap_hi, gran).unwrap_or(va_end).min(va_end);
        let unmap_len = unmap_hi - unmap_lo;

        st.stats.unmap_syscalls += 1;
        let rc = os::unmap(&st, unmap_lo, unmap_len);
        if rc == 1 {
            shadow_remove(&mut st.shadow, unmap_lo, unmap_len);
        }
        rc
    }

    /// Update hardware protection on `memory 1` `[guest_va, guest_va + len)`.
    /// `prot`: `0 = NONE`, `1 = R`, `2 = RW`.
    /// Skips the OS `mprotect` syscall if the entire range already has `prot`.
    /// Returns `1` on success, `0` if unaligned/out-of-range/unmapped/invalid prot, `<0` on OS error.
    pub(crate) fn protect(&self, guest_va: u64, len: u64, prot: u32) -> i32 {
        if self.asid_active.load(Ordering::Acquire) {
            let mut ctrl = lock_or_recover(&self.asid);
            if self.asid_active.load(Ordering::Acquire) {
                let _ = ctrl.cache.ensure_active_pgd();
                let mut backend = RawApertureBackend(self);
                if !ctrl.batcher.is_empty() {
                    let f = ctrl.flush_into_cache(&mut backend);
                    if f.rc != 1 {
                        return f.rc;
                    }
                }
                return ctrl.cache.protect_range(guest_va, len, prot, &mut backend);
            }
        }
        self.raw_protect(guest_va, len, prot)
    }

    fn raw_protect(&self, guest_va: u64, len: u64, prot: u32) -> i32 {
        let psize = u64::from(self.page_size);
        if psize == 0 || len == 0 || prot > MMU_PROT_RW {
            return 0;
        }
        if (guest_va & (psize - 1)) != 0 || (len & (psize - 1)) != 0 {
            return 0;
        }
        let Some(va_end) = guest_va.checked_add(len) else {
            return 0;
        };

        let mut st = lock_or_recover(&self.state);
        if va_end > st.size as u64 {
            return 0;
        }

        match shadow_classify_protect(&st.shadow, guest_va, len, prot) {
            // Security invariant (#216 P0-2): never allow `mprotect` on an unmapped `PROT_NONE`
            // slot, which on Unix would turn it into untracked private RW RAM escaping `reset()`.
            ProtectClass::Unmapped => return 0,
            ProtectClass::AlreadyMatches => {
                st.stats.protect_skipped_identical += 1;
                return 1;
            }
            ProtectClass::NeedsProtect => {}
        }

        st.stats.protect_syscalls += 1;
        let rc = os::protect(&st, guest_va, len, prot);
        if rc == 1 {
            shadow_update_prot(&mut st.shadow, guest_va, len, prot);
        }
        rc
    }

    /// Unmap all currently mapped ranges in `memory 1` back to `PROT_NONE` in O(mapped),
    /// coalescing VA-adjacent shadow intervals into minimal contiguous `mmap(PROT_NONE)`
    /// syscalls, clearing all cached ASID / pending batch state, and retaining any ranges
    /// whose unmap failed so subsequent `reset()` calls retry them.
    pub(crate) fn reset(&self) -> i32 {
        let mut ctrl = lock_or_recover(&self.asid);
        ctrl.batcher.clear();
        if self.asid_active.swap(false, Ordering::AcqRel) {
            let mut backend = RawApertureBackend(self);
            return ctrl.cache.reset_all(&mut backend);
        }
        self.raw_reset()
    }

    fn raw_reset(&self) -> i32 {
        let mut st = lock_or_recover(&self.state);
        if st.shadow.is_empty() {
            st.stats.reset_skipped_empty += 1;
            return 1;
        }

        st.stats.reset_calls += 1;
        let old = std::mem::take(&mut st.shadow);
        let mut failed: BTreeMap<u64, LiveInterval> = BTreeMap::new();
        let mut run_start: u64 = 0;
        let mut run_end: u64 = 0;
        let mut run_entries: Vec<(u64, LiveInterval)> = Vec::new();
        let mut syscalls: u64 = 0;

        for (va, iv) in old {
            let end = va.saturating_add(iv.len);
            if !run_entries.is_empty() && va > run_end {
                syscalls += 1;
                if os::unmap(&st, run_start, run_end - run_start) != 1 {
                    for (f_va, f_iv) in run_entries.drain(..) {
                        failed.insert(f_va, f_iv);
                    }
                } else {
                    run_entries.clear();
                }
                run_start = va;
                run_end = end;
            } else if run_entries.is_empty() {
                run_start = va;
                run_end = end;
            } else {
                run_end = run_end.max(end);
            }
            run_entries.push((va, iv));
        }

        if !run_entries.is_empty() {
            syscalls += 1;
            if os::unmap(&st, run_start, run_end - run_start) != 1 {
                for (f_va, f_iv) in run_entries.drain(..) {
                    failed.insert(f_va, f_iv);
                }
            }
        }

        st.stats.reset_coalesced_syscalls += syscalls;
        if !failed.is_empty() {
            // Retain failed ranges so subsequent `reset()` calls retry them (#216).
            st.shadow = failed;
            return -5;
        }
        1
    }

    #[cfg(test)]
    fn mapped_range_count(&self) -> usize {
        count_coalesced_va_runs(&lock_or_recover(&self.state).shadow)
    }

    #[cfg(test)]
    fn shadow_interval_count(&self) -> usize {
        lock_or_recover(&self.state).shadow.len()
    }
}

impl Drop for HwMmuAperture {
    fn drop(&mut self) {
        let _ = self.reset();
    }
}

/// Reclaim physical host RAM on a stock anonymous `SharedMemory` when `HwMmuAperture` is
/// inactive (e.g. `NANOCELL_OS_HW_MMU=0` or Windows). Inward-aligns `[off, off + len)` to the
/// host OS page size so partial sub-pages never corrupt live neighbor data.
///
/// Returns `(rc, bytes_advised)` where `rc == 1` on success, `0` on out-of-range, `< 0` on OS error.
pub(crate) fn discard_mem0_fallback_detailed(
    base: *const u8,
    mem_len: usize,
    off: u64,
    len: u64,
    file_backed_cow: bool,
) -> (i32, u64) {
    if len == 0 {
        return (1, 0);
    }
    let Some(end) = off.checked_add(len) else {
        return (0, 0);
    };
    if end > mem_len as u64 {
        return (0, 0);
    }
    os::discard_anonymous_fallback(base, off, end, file_backed_cow)
}

/// Reclaim physical host RAM on a stock anonymous `SharedMemory` when `HwMmuAperture` is
/// inactive (e.g. `NANOCELL_OS_HW_MMU=0` or non-macOS/Linux host). Inward-aligns `[off, off + len)`
/// to the host OS page size.
#[allow(dead_code)]
pub(crate) fn discard_mem0_fallback(base: *const u8, mem_len: usize, off: u64, len: u64) -> i32 {
    discard_mem0_fallback_detailed(base, mem_len, off, len, false).0
}

/// Classify a requested `alias_map(guest_va, mem0_off, len, prot)` against the live shadow.
fn shadow_classify_alias(
    map: &BTreeMap<u64, LiveInterval>,
    guest_va: u64,
    mem0_off: u64,
    len: u64,
    prot: u32,
) -> AliasClass {
    let va_end = guest_va.saturating_add(len);
    let mut cur = guest_va;
    let mut all_prot_match = true;
    while cur < va_end {
        let Some((&k, &iv)) = map.range(..=cur).next_back() else {
            return AliasClass::NeedsRemap;
        };
        let k_end = k.saturating_add(iv.len);
        if k_end <= cur || iv.prot == MMU_PROT_UNKNOWN {
            return AliasClass::NeedsRemap;
        }
        let cur_m0 = iv.mem0_off.saturating_add(cur - k);
        let want_m0 = mem0_off.saturating_add(cur - guest_va);
        if cur_m0 != want_m0 {
            return AliasClass::NeedsRemap;
        }
        if iv.prot != prot {
            all_prot_match = false;
        }
        cur = k_end.min(va_end);
    }
    if all_prot_match {
        AliasClass::Identical
    } else {
        AliasClass::SameMem0DiffProt
    }
}

/// Classify a requested `protect(guest_va, len, prot)` against the live shadow.
fn shadow_classify_protect(
    map: &BTreeMap<u64, LiveInterval>,
    guest_va: u64,
    len: u64,
    prot: u32,
) -> ProtectClass {
    let va_end = guest_va.saturating_add(len);
    let mut cur = guest_va;
    let mut all_match = true;
    while cur < va_end {
        let Some((&k, &iv)) = map.range(..=cur).next_back() else {
            return ProtectClass::Unmapped;
        };
        let k_end = k.saturating_add(iv.len);
        if k_end <= cur || iv.prot == MMU_PROT_UNKNOWN {
            return ProtectClass::Unmapped;
        }
        if iv.prot != prot {
            all_match = false;
        }
        cur = k_end.min(va_end);
    }
    if all_match {
        ProtectClass::AlreadyMatches
    } else {
        ProtectClass::NeedsProtect
    }
}

/// Return the clipped `[first_lo, last_hi)` span within `[start, end)` that overlaps at least
/// one live interval in `map`, or `None` if `[start, end)` is completely unmapped.
fn shadow_overlap_bounds(
    map: &BTreeMap<u64, LiveInterval>,
    start: u64,
    end: u64,
) -> Option<(u64, u64)> {
    if start >= end || map.is_empty() {
        return None;
    }
    let first_lo = if let Some((&k, &iv)) = map.range(..start).next_back()
        && k.saturating_add(iv.len) > start
    {
        start
    } else {
        let (&k, _) = map.range(start..end).next()?;
        k
    };
    let (&last_k, &last_iv) = map.range(..end).next_back()?;
    let last_hi = last_k.saturating_add(last_iv.len).min(end);
    debug_assert!(first_lo < last_hi);
    Some((first_lo, last_hi))
}

/// Insert `[start, start + len) -> (mem0_off, prot)` into the shadow map, replacing any
/// overlapping entries and coalescing with linearly-adjacent matching neighbors.
fn shadow_insert(
    map: &mut BTreeMap<u64, LiveInterval>,
    start: u64,
    len: u64,
    mem0_off: u64,
    prot: u32,
) {
    if len == 0 {
        return;
    }
    shadow_remove(map, start, len);

    let mut cur_start = start;
    let mut cur = LiveInterval {
        len,
        mem0_off,
        prot,
    };

    if let Some((&prev_va, &prev_iv)) = map.range(..cur_start).next_back()
        && prev_iv.can_coalesce_with(prev_va, cur_start, cur)
    {
        map.remove(&prev_va);
        cur_start = prev_va;
        cur = LiveInterval {
            len: prev_iv.len + cur.len,
            mem0_off: prev_iv.mem0_off,
            prot: cur.prot,
        };
    }

    let cur_end = cur_start.saturating_add(cur.len);
    if let Some(&next_iv) = map.get(&cur_end)
        && cur.can_coalesce_with(cur_start, cur_end, next_iv)
    {
        map.remove(&cur_end);
        cur.len += next_iv.len;
    }

    map.insert(cur_start, cur);
}

/// Update `prot` to `new_prot` across `[start, start + len)` (which must already be fully
/// covered in `map`), preserving exact per-sub-interval `mem0_off` offsets and coalescing.
fn shadow_update_prot(
    map: &mut BTreeMap<u64, LiveInterval>,
    start: u64,
    len: u64,
    new_prot: u32,
) {
    let end = start.saturating_add(len);
    let mut slices: Vec<(u64, u64, u64)> = Vec::new();
    let mut cur = start;
    while cur < end {
        let Some((&k, &iv)) = map.range(..=cur).next_back() else {
            break;
        };
        let k_end = k.saturating_add(iv.len);
        if k_end <= cur {
            break;
        }
        let slice_end = k_end.min(end);
        if iv.prot != new_prot {
            let slice_m0 = iv.mem0_off.saturating_add(cur - k);
            slices.push((cur, slice_end - cur, slice_m0));
        }
        cur = slice_end;
    }
    for (s_va, s_len, s_m0) in slices {
        shadow_insert(map, s_va, s_len, s_m0, new_prot);
    }
}

/// Subtract `[start, start + len)` from the live shadow map, splitting straddling intervals
/// with exact `mem0_off` adjustment on any trailing remainder.
fn shadow_remove(map: &mut BTreeMap<u64, LiveInterval>, start: u64, len: u64) {
    if len == 0 {
        return;
    }
    let end = start.saturating_add(len);

    if let Some((&k, &iv)) = map.range(..start).next_back() {
        let k_end = k.saturating_add(iv.len);
        if k_end > start {
            map.insert(
                k,
                LiveInterval {
                    len: start - k,
                    mem0_off: iv.mem0_off,
                    prot: iv.prot,
                },
            );
            if k_end > end {
                let right_off = end - k;
                map.insert(
                    end,
                    LiveInterval {
                        len: k_end - end,
                        mem0_off: iv.mem0_off.saturating_add(right_off),
                        prot: iv.prot,
                    },
                );
                return;
            }
        }
    }

    let keys: Vec<u64> = map.range(start..end).map(|(&k, _)| k).collect();
    for k in keys {
        if let Some(iv) = map.remove(&k) {
            let k_end = k.saturating_add(iv.len);
            if k_end > end {
                let right_off = end - k;
                map.insert(
                    end,
                    LiveInterval {
                        len: k_end - end,
                        mem0_off: iv.mem0_off.saturating_add(right_off),
                        prot: iv.prot,
                    },
                );
            }
        }
    }
}

/// Count maximal VA-contiguous mapped runs in `map` (the exact number of `mmap(PROT_NONE)`
/// syscalls `reset()` will emit).
#[cfg(test)]
fn count_coalesced_va_runs(map: &BTreeMap<u64, LiveInterval>) -> usize {
    let mut runs = 0usize;
    let mut cur_end: Option<u64> = None;
    for (&va, &iv) in map {
        let end = va.saturating_add(iv.len);
        match cur_end {
            Some(prev_end) if va <= prev_end => {
                cur_end = Some(prev_end.max(end));
            }
            _ => {
                runs += 1;
                cur_end = Some(end);
            }
        }
    }
    runs
}

// ===========================================================================
// Platform backend: macOS (mach_vm_remap + mprotect + mmap)
// ===========================================================================
#[cfg(target_os = "macos")]
mod os {
    use super::*;
    use std::ffi::c_void;

    const VM_FLAGS_FIXED: i32 = 0x0000;
    const VM_FLAGS_OVERWRITE: i32 = 0x4000;
    const VM_INHERIT_NONE: u32 = 2;
    const VM_PROT_READ: i32 = 1;
    const VM_PROT_WRITE: i32 = 2;
    const KERN_SUCCESS: i32 = 0;

    unsafe extern "C" {
        static mach_task_self_: u32;
        fn mach_vm_remap(
            target_task: u32,
            target_address: *mut u64,
            size: u64,
            mask: u64,
            flags: i32,
            src_task: u32,
            src_address: u64,
            copy: i32,
            cur_protection: *mut i32,
            max_protection: *mut i32,
            inheritance: u32,
        ) -> i32;
    }

    fn detect_page_size() -> Option<u32> {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is a thread-safe POSIX query.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if ps <= 0 || !(ps as usize).is_power_of_two() {
            return None;
        }
        u32::try_from(ps).ok()
    }

    fn prot_to_unix(prot: u32) -> i32 {
        match prot {
            MMU_PROT_NONE => libc::PROT_NONE,
            MMU_PROT_R => libc::PROT_READ,
            MMU_PROT_RW => libc::PROT_READ | libc::PROT_WRITE,
            _ => libc::PROT_NONE,
        }
    }

    pub(super) fn attach_mem0(memory: &SharedMemory, memory_bytes: usize) -> Option<Mem0Backing> {
        let page_size = detect_page_size()?;
        let base = memory.data().as_ptr() as usize;
        if !(base).is_multiple_of(page_size as usize)
            || !memory_bytes.is_multiple_of(page_size as usize)
        {
            return None;
        }
        Some(Mem0Backing {
            base,
            len: memory_bytes,
            page_size,
            file_backed_cow: AtomicBool::new(false),
        })
    }

    pub(super) fn new_aperture(engine: &Engine, mem0: Arc<Mem0Backing>) -> Option<HwMmuAperture> {
        let ty = MemoryType::shared(APERTURE_PAGES, APERTURE_PAGES).ok()?;
        let guest_va = SharedMemory::new(engine, ty).ok()?;
        let base = guest_va.data().as_ptr() as usize;
        if guest_va.data().len() != APERTURE_BYTES
            || !base.is_multiple_of(mem0.page_size as usize)
        {
            return None;
        }
        // Immediately overlay the 4 GiB range with `PROT_NONE` (0 physical RAM; Wasmtime's
        // `MmapMemory::drop` still cleanly `munmap`s the whole reservation when dropped).
        // SAFETY: `[base, base + APERTURE_BYTES)` is exclusively owned by the freshly
        // created `guest_va` `SharedMemory` before any task `Store` or JIT block binds it.
        let ptr = unsafe {
            libc::mmap(
                base as *mut c_void,
                APERTURE_BYTES,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr as usize != base {
            return None;
        }

        let gran = mem0.page_size;
        Some(HwMmuAperture {
            mem0,
            guest_va,
            granularity: gran,
            page_size: gran,
            state: Mutex::new(ApertureState {
                base,
                size: APERTURE_BYTES,
                shadow: BTreeMap::new(),
                stats: HwMmuStats::default(),
            }),
            asid_active: AtomicBool::new(false),
            asid: Mutex::new(AsidController::new(u64::from(gran))),
        })
    }

    pub(super) fn alias_map(
        mem0: &Mem0Backing,
        st: &ApertureState,
        guest_va: u64,
        mem0_off: u64,
        len: u64,
        prot: u32,
    ) -> i32 {
        // SAFETY: `mach_task_self_` is the current process's Mach task port.
        let task = unsafe { mach_task_self_ };
        let expected_target = (st.base as u64).wrapping_add(guest_va);
        let mut target = expected_target;
        let src = (mem0.base as u64).wrapping_add(mem0_off);
        let mut cur_prot: i32 = 0;
        let mut max_prot: i32 = 0;

        // SAFETY: Caller validated `[guest_va, guest_va + len) <= st.size`,
        // `[mem0_off, mem0_off + len) <= mem0.len`, and page alignment for both.
        let kr = unsafe {
            mach_vm_remap(
                task,
                &mut target,
                len,
                0,
                VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
                task,
                src,
                0, // copy = FALSE (shared zero-copy physical alias)
                &mut cur_prot,
                &mut max_prot,
                VM_INHERIT_NONE,
            )
        };
        if kr != KERN_SUCCESS || target != expected_target {
            return -(kr.abs().max(1));
        }

        let want_vm_prot = if prot == MMU_PROT_RW {
            VM_PROT_READ | VM_PROT_WRITE
        } else {
            VM_PROT_READ
        };
        if cur_prot != want_vm_prot {
            // SAFETY: `[target, target + len)` is a valid page-aligned alias inside `guest_va`.
            let rc = unsafe { libc::mprotect(target as *mut c_void, len as usize, prot_to_unix(prot)) };
            if rc != 0 {
                // Roll back the remapped alias so no untracked RW mapping survives on error (#216).
                if unmap(st, guest_va, len) == 1 {
                    return -2;
                }
                return -7;
            }
        }
        1
    }

    pub(super) fn unmap(st: &ApertureState, guest_va: u64, len: u64) -> i32 {
        let target = (st.base).wrapping_add(guest_va as usize) as *mut c_void;
        // SAFETY: `[target, target + len)` is page-aligned inside `guest_va`.
        let ptr = unsafe {
            libc::mmap(
                target,
                len as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr != target {
            return -3;
        }
        1
    }

    pub(super) fn protect(st: &ApertureState, guest_va: u64, len: u64, prot: u32) -> i32 {
        let target = (st.base).wrapping_add(guest_va as usize) as *mut c_void;
        // SAFETY: Caller verified `[guest_va, guest_va + len)` is page-aligned and mapped.
        let rc = unsafe { libc::mprotect(target, len as usize, prot_to_unix(prot)) };
        if rc != 0 {
            return -4;
        }
        1
    }

    fn madvise_discard(target: *mut c_void, len: usize, file_backed_cow: bool) -> i32 {
        if file_backed_cow {
            // Snapshot-restored `memory 0` uses a file-backed `MAP_PRIVATE` CoW mapping where
            // XNU's `MADV_FREE_REUSABLE` leaves shadowed CoW pages resident (`delta = 0`).
            // Atomically replacing the page-aligned free range with a fresh zero-fill anonymous
            // `PROT_READ | PROT_WRITE` mapping immediately drops macOS `phys_footprint`, keeps
            // the address range continuously mapped, and preserves live `mach_vm_remap` aliases
            // on other pages.
            // SAFETY: `[target, target + len)` is inward-aligned to host page size inside owned
            // guest RAM and all overlapping `memory 1` aliases were unmapped prior to discard.
            let ptr = unsafe {
                libc::mmap(
                    target,
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                    -1,
                    0,
                )
            };
            if ptr != libc::MAP_FAILED && ptr == target {
                return 1;
            }
        }
        // SAFETY: Caller inward-aligned `[target, target + len)` inside owned guest RAM.
        let rc = unsafe { libc::madvise(target, len, libc::MADV_FREE_REUSABLE) };
        if rc == 0 {
            return 1;
        }
        // SAFETY: Fallback Darwin `MADV_FREE` advisory discard on the same range.
        let rc2 = unsafe { libc::madvise(target, len, libc::MADV_FREE) };
        if rc2 == 0 { 1 } else { -6 }
    }

    pub(super) fn discard_mem0(mem0: &Mem0Backing, lo: u64, len: u64) -> i32 {
        let target = (mem0.base).wrapping_add(lo as usize) as *mut c_void;
        madvise_discard(target, len as usize, mem0.is_file_backed_cow())
    }

    pub(super) fn discard_anonymous_fallback(
        base: *const u8,
        off: u64,
        end: u64,
        file_backed_cow: bool,
    ) -> (i32, u64) {
        let Some(psize) = detect_page_size() else {
            return (0, 0);
        };
        let psize = u64::from(psize);
        let Some(abs_start) = (base as u64).checked_add(off) else {
            return (0, 0);
        };
        let Some(abs_end) = (base as u64).checked_add(end) else {
            return (0, 0);
        };
        let Some(lo) = align_up_u64(abs_start, psize) else {
            return (1, 0);
        };
        let hi = align_down_u64(abs_end, psize);
        if hi <= lo {
            return (1, 0);
        }
        let advised = hi - lo;
        let rc = madvise_discard(lo as usize as *mut c_void, advised as usize, file_backed_cow);
        if rc == 1 { (1, advised) } else { (rc, 0) }
    }
}

// ===========================================================================
// Platform backend: Linux (memfd_create + MAP_SHARED|MAP_FIXED + mprotect)
// ===========================================================================
#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::ffi::c_void;

    fn detect_page_size() -> Option<u32> {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is a thread-safe POSIX query.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if ps <= 0 || !(ps as usize).is_power_of_two() {
            return None;
        }
        u32::try_from(ps).ok()
    }

    fn prot_to_unix(prot: u32) -> i32 {
        match prot {
            MMU_PROT_NONE => libc::PROT_NONE,
            MMU_PROT_R => libc::PROT_READ,
            MMU_PROT_RW => libc::PROT_READ | libc::PROT_WRITE,
            _ => libc::PROT_NONE,
        }
    }

    pub(super) fn attach_mem0(memory: &SharedMemory, memory_bytes: usize) -> Option<Mem0Backing> {
        let page_size = detect_page_size()?;
        let base = memory.data().as_ptr() as usize;
        if !base.is_multiple_of(page_size as usize)
            || !memory_bytes.is_multiple_of(page_size as usize)
        {
            return None;
        }
        // SAFETY: `memfd_create` creates a private anonymous in-memory fd with CLOEXEC.
        let memfd = unsafe {
            libc::memfd_create(c"nanocell-mem0".as_ptr(), libc::MFD_CLOEXEC)
        };
        if memfd < 0 {
            return None;
        }
        // SAFETY: `memfd` is a valid open file descriptor.
        if unsafe { libc::ftruncate(memfd, memory_bytes as libc::off_t) } != 0 {
            unsafe {
                let _ = libc::close(memfd);
            }
            return None;
        }
        // Overlay the freshly allocated anonymous `SharedMemory` with the shared `memfd`
        // before any vCPU/instance runs so `memory 1` can alias any page via `MAP_SHARED`.
        // SAFETY: `[base, base + memory_bytes)` is exclusively owned by the fresh `SharedMemory`.
        let p = unsafe {
            libc::mmap(
                base as *mut c_void,
                memory_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_FIXED,
                memfd,
                0,
            )
        };
        if p == libc::MAP_FAILED || p as usize != base {
            unsafe {
                let _ = libc::close(memfd);
            }
            return None;
        }
        Some(Mem0Backing {
            base,
            len: memory_bytes,
            page_size,
            file_backed_cow: AtomicBool::new(false),
            memfd,
        })
    }

    pub(super) fn new_aperture(engine: &Engine, mem0: Arc<Mem0Backing>) -> Option<HwMmuAperture> {
        let ty = MemoryType::shared(APERTURE_PAGES, APERTURE_PAGES).ok()?;
        let guest_va = SharedMemory::new(engine, ty).ok()?;
        let base = guest_va.data().as_ptr() as usize;
        if guest_va.data().len() != APERTURE_BYTES
            || !base.is_multiple_of(mem0.page_size as usize)
        {
            return None;
        }
        // SAFETY: `[base, base + APERTURE_BYTES)` is exclusively owned by the freshly
        // created `guest_va` `SharedMemory` before any task `Store` binds it.
        let ptr = unsafe {
            libc::mmap(
                base as *mut c_void,
                APERTURE_BYTES,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr as usize != base {
            return None;
        }
        let gran = mem0.page_size;
        Some(HwMmuAperture {
            mem0,
            guest_va,
            granularity: gran,
            page_size: gran,
            state: Mutex::new(ApertureState {
                base,
                size: APERTURE_BYTES,
                shadow: BTreeMap::new(),
                stats: HwMmuStats::default(),
            }),
            asid_active: AtomicBool::new(false),
            asid: Mutex::new(AsidController::new(u64::from(gran))),
        })
    }

    pub(super) fn alias_map(
        mem0: &Mem0Backing,
        st: &ApertureState,
        guest_va: u64,
        mem0_off: u64,
        len: u64,
        prot: u32,
    ) -> i32 {
        let target = (st.base).wrapping_add(guest_va as usize) as *mut c_void;
        // SAFETY: Caller verified page alignment and bounds against `st.size` and `mem0.len`.
        let ptr = unsafe {
            libc::mmap(
                target,
                len as usize,
                prot_to_unix(prot),
                libc::MAP_SHARED | libc::MAP_FIXED,
                mem0.memfd,
                mem0_off as libc::off_t,
            )
        };
        if ptr == libc::MAP_FAILED || ptr != target {
            return -1;
        }
        1
    }

    pub(super) fn unmap(st: &ApertureState, guest_va: u64, len: u64) -> i32 {
        let target = (st.base).wrapping_add(guest_va as usize) as *mut c_void;
        // SAFETY: `[target, target + len)` is page-aligned inside `guest_va`.
        let ptr = unsafe {
            libc::mmap(
                target,
                len as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr != target {
            return -3;
        }
        1
    }

    pub(super) fn protect(st: &ApertureState, guest_va: u64, len: u64, prot: u32) -> i32 {
        let target = (st.base).wrapping_add(guest_va as usize) as *mut c_void;
        // SAFETY: Caller verified `[guest_va, guest_va + len)` is page-aligned and mapped.
        let rc = unsafe { libc::mprotect(target, len as usize, prot_to_unix(prot)) };
        if rc != 0 {
            return -4;
        }
        1
    }

    pub(super) fn discard_mem0(mem0: &Mem0Backing, lo: u64, len: u64) -> i32 {
        // SAFETY: `mem0.memfd` is an owned anonymous memfd and `[lo, lo + len)` is page-aligned.
        let rc = unsafe {
            libc::fallocate(
                mem0.memfd,
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                lo as libc::off_t,
                len as libc::off_t,
            )
        };
        if rc == 0 { 1 } else { -6 }
    }

    pub(super) fn discard_anonymous_fallback(
        base: *const u8,
        off: u64,
        end: u64,
        file_backed_cow: bool,
    ) -> (i32, u64) {
        let Some(psize) = detect_page_size() else {
            return (0, 0);
        };
        let psize = u64::from(psize);
        let Some(abs_start) = (base as u64).checked_add(off) else {
            return (0, 0);
        };
        let Some(abs_end) = (base as u64).checked_add(end) else {
            return (0, 0);
        };
        let Some(lo) = align_up_u64(abs_start, psize) else {
            return (1, 0);
        };
        let hi = align_down_u64(abs_end, psize);
        if hi <= lo {
            return (1, 0);
        }
        let advised = hi - lo;
        let target = lo as usize as *mut c_void;
        if file_backed_cow {
            // On a file-backed `MAP_PRIVATE` snapshot fallback, `MADV_DONTNEED` would revert
            // pages to the snapshot file instead of zero-filling; replace atomically with fresh
            // zero-fill anonymous memory so physical RAM drops cleanly.
            // SAFETY: `[lo, hi)` is page-aligned inside exclusively owned guest RAM.
            let ptr = unsafe {
                libc::mmap(
                    target,
                    advised as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                    -1,
                    0,
                )
            };
            if ptr != libc::MAP_FAILED && ptr == target {
                return (1, advised);
            }
        }
        // SAFETY: `[lo, hi)` is inward-aligned to host page size within guest anonymous RAM.
        let rc = unsafe { libc::madvise(target, advised as usize, libc::MADV_DONTNEED) };
        if rc == 0 { (1, advised) } else { (-6, 0) }
    }
}

// ===========================================================================
// Platform backend: Windows & other OSes (clean SW D-TLB fallback, gran = 0,
// VirtualAlloc(MEM_RESET) RSS reclamation on Windows)
// ===========================================================================
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod os {
    use super::*;

    #[cfg(target_os = "windows")]
    mod win32 {
        use core::ffi::c_void;

        pub const MEM_RESET: u32 = 0x0008_0000;
        pub const PAGE_READWRITE: u32 = 0x04;

        #[repr(C)]
        pub struct SystemInfo {
            pub oem_id: u32,
            pub page_size: u32,
            pub min_app_addr: *mut c_void,
            pub max_app_addr: *mut c_void,
            pub active_proc_mask: usize,
            pub num_processors: u32,
            pub processor_type: u32,
            pub alloc_granularity: u32,
            pub processor_level: u16,
            pub processor_revision: u16,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            pub fn GetSystemInfo(lp_system_info: *mut SystemInfo);
            pub fn VirtualAlloc(
                lp_address: *mut c_void,
                dw_size: usize,
                fl_allocation_type: u32,
                fl_protect: u32,
            ) -> *mut c_void;
        }
    }

    pub(super) fn attach_mem0(_memory: &SharedMemory, _memory_bytes: usize) -> Option<Mem0Backing> {
        None
    }

    pub(super) fn new_aperture(_engine: &Engine, _mem0: Arc<Mem0Backing>) -> Option<HwMmuAperture> {
        None
    }

    pub(super) fn alias_map(
        _mem0: &Mem0Backing,
        _st: &ApertureState,
        _guest_va: u64,
        _mem0_off: u64,
        _len: u64,
        _prot: u32,
    ) -> i32 {
        0
    }

    pub(super) fn unmap(_st: &ApertureState, _guest_va: u64, _len: u64) -> i32 {
        0
    }

    pub(super) fn protect(_st: &ApertureState, _guest_va: u64, _len: u64, _prot: u32) -> i32 {
        0
    }

    pub(super) fn discard_anonymous_fallback(
        base: *const u8,
        off: u64,
        end: u64,
        _file_backed_cow: bool,
    ) -> (i32, u64) {
        #[cfg(target_os = "windows")]
        {
            use core::ffi::c_void;
            // SAFETY: `SystemInfo` is a POD struct initialized by `GetSystemInfo`.
            let psize = unsafe {
                let mut info: win32::SystemInfo = std::mem::zeroed();
                win32::GetSystemInfo(&raw mut info);
                info.page_size
            };
            if psize == 0 || !psize.is_power_of_two() {
                return (1, 0);
            }
            let psize = u64::from(psize);
            let Some(abs_start) = (base as u64).checked_add(off) else {
                return (0, 0);
            };
            let Some(abs_end) = (base as u64).checked_add(end) else {
                return (0, 0);
            };
            let Some(lo) = align_up_u64(abs_start, psize) else {
                return (1, 0);
            };
            let hi = align_down_u64(abs_end, psize);
            if hi <= lo {
                return (1, 0);
            }
            let advised = hi - lo;
            // SAFETY: `[lo, hi)` is inward-aligned to Windows page size within owned guest RAM;
            // `VirtualAlloc(..., MEM_RESET, PAGE_READWRITE)` marks pages discardable without
            // releasing the VA reservation.
            let ptr = unsafe {
                win32::VirtualAlloc(
                    lo as usize as *mut c_void,
                    advised as usize,
                    win32::MEM_RESET,
                    win32::PAGE_READWRITE,
                )
            };
            if ptr.is_null() { (-6, 0) } else { (1, advised) }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (base, off, end);
            (1, 0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesced_range_tracking_handles_merges_splits_and_coverage() {
        let mut map = BTreeMap::new();
        // Adjacent linear (mem0_off + len) with same prot coalesces into 1 interval.
        shadow_insert(&mut map, 0x10000, 0x10000, 0x50000, MMU_PROT_R);
        shadow_insert(&mut map, 0x20000, 0x10000, 0x60000, MMU_PROT_R);
        assert_eq!(map.len(), 1);
        assert_eq!(
            map.get(&0x10000),
            Some(&LiveInterval {
                len: 0x20000,
                mem0_off: 0x50000,
                prot: MMU_PROT_R,
            })
        );

        assert_eq!(
            shadow_classify_alias(&map, 0x10000, 0x50000, 0x20000, MMU_PROT_R),
            AliasClass::Identical
        );
        assert_eq!(
            shadow_classify_alias(&map, 0x14000, 0x54000, 0x14000, MMU_PROT_R),
            AliasClass::Identical
        );
        assert_eq!(
            shadow_classify_alias(&map, 0x14000, 0x54000, 0x14000, MMU_PROT_RW),
            AliasClass::SameMem0DiffProt
        );
        assert_eq!(
            shadow_classify_alias(&map, 0x14000, 0x94000, 0x14000, MMU_PROT_R),
            AliasClass::NeedsRemap
        );
        assert_eq!(
            shadow_classify_protect(&map, 0x10000, 0x20000, MMU_PROT_R),
            ProtectClass::AlreadyMatches
        );
        assert_eq!(
            shadow_classify_protect(&map, 0x14000, 0x14000, MMU_PROT_RW),
            ProtectClass::NeedsProtect
        );
        assert_eq!(
            shadow_classify_protect(&map, 0x08000, 0x18000, MMU_PROT_R),
            ProtectClass::Unmapped
        );
        assert_eq!(
            shadow_classify_protect(&map, 0x20000, 0x14000, MMU_PROT_R),
            ProtectClass::Unmapped
        );

        // Update prot in the middle -> splits into 3 intervals with exact `mem0_off`.
        shadow_update_prot(&mut map, 0x18000, 0x8000, MMU_PROT_RW);
        assert_eq!(map.len(), 3);
        assert_eq!(
            map.get(&0x18000),
            Some(&LiveInterval {
                len: 0x8000,
                mem0_off: 0x58000,
                prot: MMU_PROT_RW,
            })
        );
        assert_eq!(
            map.get(&0x20000),
            Some(&LiveInterval {
                len: 0x10000,
                mem0_off: 0x60000,
                prot: MMU_PROT_R,
            })
        );
        // Full range still matches linear `mem0_off` with mixed prot -> `SameMem0DiffProt`.
        assert_eq!(
            shadow_classify_alias(&map, 0x10000, 0x50000, 0x20000, MMU_PROT_RW),
            AliasClass::SameMem0DiffProt
        );
        // Restoring middle back to `R` re-coalesces all 3 into 1 interval.
        shadow_update_prot(&mut map, 0x18000, 0x8000, MMU_PROT_R);
        assert_eq!(map.len(), 1);
        assert_eq!(
            map.get(&0x10000),
            Some(&LiveInterval {
                len: 0x20000,
                mem0_off: 0x50000,
                prot: MMU_PROT_R,
            })
        );

        // Punch a hole in the middle and verify exact right-hand `mem0_off` adjustment.
        shadow_remove(&mut map, 0x18000, 0x8000);
        assert_eq!(map.len(), 2);
        assert_eq!(
            map.get(&0x10000),
            Some(&LiveInterval {
                len: 0x8000,
                mem0_off: 0x50000,
                prot: MMU_PROT_R,
            })
        );
        assert_eq!(
            map.get(&0x20000),
            Some(&LiveInterval {
                len: 0x10000,
                mem0_off: 0x60000,
                prot: MMU_PROT_R,
            })
        );
        assert_eq!(shadow_overlap_bounds(&map, 0x18000, 0x20000), None);
        assert_eq!(
            shadow_overlap_bounds(&map, 0x08000, 0x38000),
            Some((0x10000, 0x30000))
        );
        assert_eq!(
            shadow_classify_protect(&map, 0x10000, 0x20000, MMU_PROT_R),
            ProtectClass::Unmapped
        );
        assert_eq!(
            shadow_classify_protect(&map, 0x10000, 0x8000, MMU_PROT_R),
            ProtectClass::AlreadyMatches
        );
        assert_eq!(
            shadow_classify_protect(&map, 0x20000, 0x10000, MMU_PROT_R),
            ProtectClass::AlreadyMatches
        );
    }

    #[test]
    fn shadow_reset_coalesces_adjacent_non_linear_and_mixed_prot_runs() {
        let mut map = BTreeMap::new();
        let gran = 0x4000u64;
        // 64 contiguous VA granules with non-linear mem0_off and alternating R / RW prots.
        for i in 0..64u64 {
            let va = 0x0010_0000 + i * gran;
            let m0 = ((63 - i) % 16) * gran;
            let prot = if i % 2 == 0 { MMU_PROT_R } else { MMU_PROT_RW };
            shadow_insert(&mut map, va, gran, m0, prot);
        }
        assert_eq!(map.len(), 64);
        // All 64 granules form 1 single VA-contiguous run for coalesced `reset()`.
        assert_eq!(count_coalesced_va_runs(&map), 1);

        // Add a second disjoint run of 4 non-linear granules -> 2 coalesced runs total.
        for i in 0..4u64 {
            let va = 0x0080_0000 + i * gran;
            shadow_insert(&mut map, va, gran, (i * 3) * gran, MMU_PROT_RW);
        }
        assert_eq!(map.len(), 68);
        assert_eq!(count_coalesced_va_runs(&map), 2);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn build_guest_va_rw_module(engine: &Engine, mem0_pages: u64) -> wasmtime::Module {
        use wasm_encoder::{
            CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
            ImportSection, Instruction, MemArg, MemArgTarget, MemoryType as EncMemType,
            Module as EncModule, TypeSection, ValType,
        };

        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([ValType::I32], [ValType::I64]); // read_va(va) -> i64
        types.ty().function([ValType::I32, ValType::I64], []); // write_va(va, val)
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemType {
                minimum: mem0_pages,
                maximum: Some(mem0_pages),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        imports.import(
            "env",
            "guest_va",
            EntityType::Memory(EncMemType {
                minimum: u64::from(APERTURE_PAGES),
                maximum: Some(u64::from(APERTURE_PAGES)),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0);
        funcs.function(1);
        m.section(&funcs);

        let mut exports = ExportSection::new();
        exports.export("read_va", ExportKind::Func, 0);
        exports.export("write_va", ExportKind::Func, 1);
        m.section(&exports);

        let mut code = CodeSection::new();
        let mut f_read = Function::new([]);
        f_read.instruction(&Instruction::LocalGet(0));
        f_read.instruction(&Instruction::I64Load(MemArg {
            offset: 0,
            align: 3,
            target: MemArgTarget::Memory(1),
            ordering: None,
        }));
        f_read.instruction(&Instruction::End);
        code.function(&f_read);

        let mut f_write = Function::new([]);
        f_write.instruction(&Instruction::LocalGet(0));
        f_write.instruction(&Instruction::LocalGet(1));
        f_write.instruction(&Instruction::I64Store(MemArg {
            offset: 0,
            align: 3,
            target: MemArgTarget::Memory(1),
            ordering: None,
        }));
        f_write.instruction(&Instruction::End);
        code.function(&f_write);
        m.section(&code);

        wasmtime::Module::new(engine, m.finish()).unwrap()
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn write_mem0_u64(mem0: &SharedMemory, off: u64, val: u64) {
        // SAFETY: Test owns `mem0` exclusively with no concurrent threads accessing `off..off+8`.
        unsafe {
            let ptr = mem0.data()[off as usize..off as usize + 8]
                .as_ptr()
                .cast::<u8>()
                .cast_mut();
            std::ptr::copy_nonoverlapping(&val.to_le_bytes()[0], ptr, 8);
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn read_mem0_u64(mem0: &SharedMemory, off: u64) -> u64 {
        let mut buf = [0u8; 8];
        // SAFETY: Test owns `mem0` exclusively with no concurrent threads accessing `off..off+8`.
        unsafe {
            let ptr = mem0.data()[off as usize..off as usize + 8]
                .as_ptr()
                .cast::<u8>();
            std::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), 8);
        }
        u64::from_le_bytes(buf)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn shared_memory_aperture_aliases_protects_resets_and_discards_across_stores() {
        use wasmtime::{Extern, Instance, Store};

        let engine = crate::wasm_os::vm::shared_engine().unwrap();
        let mem0_bytes = 256 * 1024usize;
        let mem0 = SharedMemory::new(&engine, MemoryType::shared(4, 4).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&mem0, mem0_bytes).expect("mem0 backing on Unix");
        let aperture = HwMmuAperture::new(&engine, Arc::clone(&backing)).expect("4 GiB aperture");
        let gran = u64::from(aperture.granularity());
        assert!(gran >= 4096 && gran.is_power_of_two());
        assert_eq!(aperture.handle_op(MMU_OP_GRANULARITY, 0, 0, 0), gran as i32);

        // Security invariant (#216 P0-2): `protect()` on unmapped slot MUST return 0.
        let va: u64 = 0x0010_0000;
        let m0_off: u64 = gran;
        assert_eq!(aperture.handle_op(MMU_OP_PROTECT, va, gran, MMU_PROT_RW as u64), 0);
        assert_eq!(aperture.mapped_range_count(), 0);

        write_mem0_u64(&mem0, m0_off, 0xDEAD_BEEF_CAFE_BABE);

        // Map `m0_off -> va` as read-only (`MMU_PROT_R`), then upgrade to RW via `MMU_OP_PROTECT`.
        assert_eq!(
            aperture.handle_op(MMU_OP_MAP, va, m0_off, (gran << 8) | u64::from(MMU_PROT_R)),
            1
        );
        assert_eq!(aperture.mapped_range_count(), 1);

        let module = build_guest_va_rw_module(&engine, 4);
        let imports = [
            Extern::SharedMemory(mem0.clone()),
            Extern::SharedMemory(aperture.guest_va().clone()),
        ];

        let mut store1 = Store::new(&engine, ());
        store1.set_epoch_deadline(u64::MAX);
        let inst1 = Instance::new(&mut store1, &module, &imports).unwrap();

        let mut store2 = Store::new(&engine, ());
        store2.set_epoch_deadline(u64::MAX);
        let inst2 = Instance::new(&mut store2, &module, &imports).unwrap();

        // Both Stores read the aliased sentinel from `memory 1` zero-copy!
        let r1 = inst1
            .get_typed_func::<i32, i64>(&mut store1, "read_va")
            .unwrap()
            .call(&mut store1, va as i32)
            .unwrap() as u64;
        let r2 = inst2
            .get_typed_func::<i32, i64>(&mut store2, "read_va")
            .unwrap()
            .call(&mut store2, va as i32)
            .unwrap() as u64;
        assert_eq!(r1, 0xDEAD_BEEF_CAFE_BABE);
        assert_eq!(r2, 0xDEAD_BEEF_CAFE_BABE);

        // Upgrade R -> RW, write via Store 2 (`memory 1`), observe immediately in `mem0` & Store 1!
        assert_eq!(
            aperture.handle_op(MMU_OP_PROTECT, va, gran, u64::from(MMU_PROT_RW)),
            1
        );
        let updated: u64 = 0x1122_3344_5566_7788;
        inst2
            .get_typed_func::<(i32, i64), ()>(&mut store2, "write_va")
            .unwrap()
            .call(&mut store2, (va as i32, updated as i64))
            .unwrap();
        let r1_after = inst1
            .get_typed_func::<i32, i64>(&mut store1, "read_va")
            .unwrap()
            .call(&mut store1, va as i32)
            .unwrap() as u64;
        assert_eq!(r1_after, updated);
        assert_eq!(read_mem0_u64(&mem0, m0_off), updated);

        // Reset unmaps all ranges and subsequent `protect()` is rejected again.
        assert_eq!(aperture.handle_op(MMU_OP_RESET, 0, 0, 0), 1);
        assert_eq!(aperture.mapped_range_count(), 0);
        assert_eq!(
            aperture.handle_op(MMU_OP_PROTECT, va, gran, u64::from(MMU_PROT_R)),
            0
        );

        // `MMU_OP_DISCARD` inward page alignment, sub-page no-op, and OOB rejection.
        assert_eq!(aperture.handle_op(MMU_OP_DISCARD, 0, gran, 0), 1);
        assert_eq!(aperture.handle_op(MMU_OP_DISCARD, 128, 256, 0), 1);
        assert_eq!(
            aperture.handle_op(MMU_OP_DISCARD, mem0_bytes as u64, gran, 0),
            0
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn identical_alias_map_skips_syscall_and_preserves_live_coherence() {
        use wasmtime::{Extern, Instance, Store};

        let engine = crate::wasm_os::vm::shared_engine().unwrap();
        let mem0_bytes = 256 * 1024usize;
        let mem0 = SharedMemory::new(&engine, MemoryType::shared(4, 4).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&mem0, mem0_bytes).expect("mem0 backing");
        let aperture = HwMmuAperture::new(&engine, Arc::clone(&backing)).expect("4 GiB aperture");
        let gran = u64::from(aperture.granularity());

        let va = 0x0020_0000u64;
        let m0_a = gran;
        let m0_b = 2 * gran;
        let m0_c = 3 * gran;
        write_mem0_u64(&mem0, m0_a, 0xAAAA_1111_2222_3333);
        write_mem0_u64(&mem0, m0_b, 0xBBBB_4444_5555_6666);
        write_mem0_u64(&mem0, m0_c, 0xCCCC_7777_8888_9999);

        let module = build_guest_va_rw_module(&engine, 4);
        let imports = [
            Extern::SharedMemory(mem0.clone()),
            Extern::SharedMemory(aperture.guest_va().clone()),
        ];
        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(u64::MAX);
        let inst = Instance::new(&mut store, &module, &imports).unwrap();
        let read_va = inst.get_typed_func::<i32, i64>(&mut store, "read_va").unwrap();
        let write_va = inst
            .get_typed_func::<(i32, i64), ()>(&mut store, "write_va")
            .unwrap();

        // First map of 2 contiguous granules: 1 OS syscall.
        assert_eq!(aperture.alias_map(va, m0_a, 2 * gran, MMU_PROT_RW), 1);
        let st = aperture.stats();
        assert_eq!(st.alias_map_syscalls, 1);
        assert_eq!(st.alias_map_skipped_identical, 0);

        // Identical full-range re-map -> 0 OS syscalls!
        assert_eq!(aperture.alias_map(va, m0_a, 2 * gran, MMU_PROT_RW), 1);
        let st = aperture.stats();
        assert_eq!(st.alias_map_syscalls, 1);
        assert_eq!(st.alias_map_skipped_identical, 1);

        // Identical sub-range re-map of the 2nd granule -> 0 OS syscalls!
        assert_eq!(aperture.alias_map(va + gran, m0_b, gran, MMU_PROT_RW), 1);
        let st = aperture.stats();
        assert_eq!(st.alias_map_syscalls, 1);
        assert_eq!(st.alias_map_skipped_identical, 2);

        // Live reads & writes through `memory 1` remain bit-exact and zero-copy coherent.
        assert_eq!(read_va.call(&mut store, va as i32).unwrap() as u64, 0xAAAA_1111_2222_3333);
        assert_eq!(
            read_va.call(&mut store, (va + gran) as i32).unwrap() as u64,
            0xBBBB_4444_5555_6666
        );
        let written = 0xFACE_B00C_1337_4242u64;
        write_va.call(&mut store, (va as i32, written as i64)).unwrap();
        assert_eq!(read_mem0_u64(&mem0, m0_a), written);

        // Remapping `va` to a DIFFERENT `mem0_off` (`m0_c`) MUST issue an OS remap syscall.
        assert_eq!(aperture.alias_map(va, m0_c, gran, MMU_PROT_RW), 1);
        let st = aperture.stats();
        assert_eq!(st.alias_map_syscalls, 2);
        assert_eq!(st.alias_map_skipped_identical, 2);
        assert_eq!(read_va.call(&mut store, va as i32).unwrap() as u64, 0xCCCC_7777_8888_9999);
        // Second granule still maps `m0_b` undisturbed.
        assert_eq!(
            read_va.call(&mut store, (va + gran) as i32).unwrap() as u64,
            0xBBBB_4444_5555_6666
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn same_mem0_prot_change_upgrades_via_mprotect_and_enforces_hw_fault() {
        use wasmtime::{Extern, Instance, Store};

        let engine = crate::wasm_os::vm::shared_engine().unwrap();
        let mem0_bytes = 256 * 1024usize;
        let mem0 = SharedMemory::new(&engine, MemoryType::shared(4, 4).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&mem0, mem0_bytes).expect("mem0 backing");
        let aperture = HwMmuAperture::new(&engine, Arc::clone(&backing)).expect("4 GiB aperture");
        let gran = u64::from(aperture.granularity());

        let va = 0x0030_0000u64;
        let m0_off = gran;
        let sentinel = 0x1234_5678_9ABC_DEF0u64;
        write_mem0_u64(&mem0, m0_off, sentinel);
        write_mem0_u64(&mem0, m0_off + gran, 0x5555_AAAA_5555_AAAA);

        let module = build_guest_va_rw_module(&engine, 4);
        let imports = [
            Extern::SharedMemory(mem0.clone()),
            Extern::SharedMemory(aperture.guest_va().clone()),
        ];
        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(u64::MAX);
        let inst = Instance::new(&mut store, &module, &imports).unwrap();
        let read_va = inst.get_typed_func::<i32, i64>(&mut store, "read_va").unwrap();
        let write_va = inst
            .get_typed_func::<(i32, i64), ()>(&mut store, "write_va")
            .unwrap();

        // 1. Map RO: read succeeds, write traps via real hardware RO protection fault!
        assert_eq!(aperture.alias_map(va, m0_off, gran, MMU_PROT_R), 1);
        assert_eq!(aperture.stats().alias_map_syscalls, 1);
        assert_eq!(read_va.call(&mut store, va as i32).unwrap() as u64, sentinel);
        assert!(
            write_va.call(&mut store, (va as i32, 0xBADu64 as i64)).is_err(),
            "write to MMU_PROT_R page must raise a real hardware protection fault"
        );
        assert_eq!(read_mem0_u64(&mem0, m0_off), sentinel);

        // 2. Call `alias_map` with same `mem0_off` and `MMU_PROT_RW` (RO -> RW COW upgrade):
        //    MUST upgrade via `mprotect`, NOT `mach_vm_remap` / `mmap`!
        assert_eq!(aperture.alias_map(va, m0_off, gran, MMU_PROT_RW), 1);
        let st = aperture.stats();
        assert_eq!(st.alias_map_syscalls, 1);
        assert_eq!(st.alias_map_upgraded_to_protect, 1);

        let mutated = 0x0F0E_0D0C_0B0A_0908u64;
        write_va.call(&mut store, (va as i32, mutated as i64)).unwrap();
        assert_eq!(read_mem0_u64(&mem0, m0_off), mutated);

        // 3. Downgrade back RW -> R via `alias_map` (e.g. W^X RW -> RX code seal):
        //    MUST downgrade via `mprotect` AND re-enforce hardware write fault!
        assert_eq!(aperture.alias_map(va, m0_off, gran, MMU_PROT_R), 1);
        let st = aperture.stats();
        assert_eq!(st.alias_map_syscalls, 1);
        assert_eq!(st.alias_map_upgraded_to_protect, 2);
        assert_eq!(read_va.call(&mut store, va as i32).unwrap() as u64, mutated);
        assert!(
            write_va.call(&mut store, (va as i32, 0x999u64 as i64)).is_err(),
            "write after RW -> R downgrade must trap via hardware protection"
        );
        assert_eq!(read_mem0_u64(&mem0, m0_off), mutated);

        // 4. Multi-granule mixed-prot span (`[va, va+gran) R` + `[va+gran, va+2*gran) RW`)
        //    aliased to contiguous `[m0_off, m0_off + 2*gran)` upgrades in 1 `mprotect`!
        assert_eq!(aperture.alias_map(va + gran, m0_off + gran, gran, MMU_PROT_RW), 1);
        assert_eq!(aperture.stats().alias_map_syscalls, 2);
        assert_eq!(aperture.shadow_interval_count(), 2);

        assert_eq!(aperture.alias_map(va, m0_off, 2 * gran, MMU_PROT_RW), 1);
        let st = aperture.stats();
        assert_eq!(st.alias_map_syscalls, 2);
        assert_eq!(st.alias_map_upgraded_to_protect, 3);
        // Both granules now share linear `mem0_off` and `RW`, coalesced into 1 interval!
        assert_eq!(aperture.shadow_interval_count(), 1);
        write_va.call(&mut store, (va as i32, 0x7777u64 as i64)).unwrap();
        assert_eq!(read_mem0_u64(&mem0, m0_off), 0x7777);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn redundant_protect_and_redundant_unmap_skip_os_syscalls() {
        use wasmtime::{Extern, Instance, Store};

        let engine = crate::wasm_os::vm::shared_engine().unwrap();
        let mem0_bytes = 256 * 1024usize;
        let mem0 = SharedMemory::new(&engine, MemoryType::shared(4, 4).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&mem0, mem0_bytes).expect("mem0 backing");
        let aperture = HwMmuAperture::new(&engine, Arc::clone(&backing)).expect("4 GiB aperture");
        let gran = u64::from(aperture.granularity());

        let va = 0x0040_0000u64;
        let m0_off = gran;
        write_mem0_u64(&mem0, m0_off, 0xCAFE_1234_5678_90AB);

        let module = build_guest_va_rw_module(&engine, 4);
        let imports = [
            Extern::SharedMemory(mem0.clone()),
            Extern::SharedMemory(aperture.guest_va().clone()),
        ];
        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(u64::MAX);
        let inst = Instance::new(&mut store, &module, &imports).unwrap();
        let read_va = inst.get_typed_func::<i32, i64>(&mut store, "read_va").unwrap();

        // Redundant `unmap` on already-empty slot skips OS syscall completely!
        assert_eq!(aperture.unmap(va, gran), 1);
        let st = aperture.stats();
        assert_eq!(st.unmap_syscalls, 0);
        assert_eq!(st.unmap_skipped_empty, 1);

        // Map R, then redundant `protect(..., R)` skips `mprotect`!
        assert_eq!(aperture.alias_map(va, m0_off, gran, MMU_PROT_R), 1);
        assert_eq!(aperture.protect(va, gran, MMU_PROT_R), 1);
        let st = aperture.stats();
        assert_eq!(st.protect_syscalls, 0);
        assert_eq!(st.protect_skipped_identical, 1);

        // Real `protect(..., RW)` issues 1 syscall; repeating it skips!
        assert_eq!(aperture.protect(va, gran, MMU_PROT_RW), 1);
        assert_eq!(aperture.protect(va, gran, MMU_PROT_RW), 1);
        let st = aperture.stats();
        assert_eq!(st.protect_syscalls, 1);
        assert_eq!(st.protect_skipped_identical, 2);

        // `protect(..., MMU_PROT_NONE)` revokes access while retaining alias; repeating skips!
        assert_eq!(aperture.protect(va, gran, MMU_PROT_NONE), 1);
        assert!(read_va.call(&mut store, va as i32).is_err());
        assert_eq!(aperture.protect(va, gran, MMU_PROT_NONE), 1);
        let st = aperture.stats();
        assert_eq!(st.protect_syscalls, 2);
        assert_eq!(st.protect_skipped_identical, 3);

        // Re-enabling same `mem0_off` as `R` via `alias_map` uses cheap `mprotect`!
        assert_eq!(aperture.alias_map(va, m0_off, gran, MMU_PROT_R), 1);
        assert_eq!(aperture.stats().alias_map_syscalls, 1);
        assert_eq!(aperture.stats().alias_map_upgraded_to_protect, 1);
        assert_eq!(
            read_va.call(&mut store, va as i32).unwrap() as u64,
            0xCAFE_1234_5678_90AB
        );

        // First `unmap` issues 1 OS syscall and restores `PROT_NONE`; second `unmap` skips!
        assert_eq!(aperture.unmap(va, gran), 1);
        assert!(read_va.call(&mut store, va as i32).is_err());
        assert_eq!(aperture.unmap(va, gran), 1);
        let st = aperture.stats();
        assert_eq!(st.unmap_syscalls, 1);
        assert_eq!(st.unmap_skipped_empty, 2);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn coalesced_reset_merges_contiguous_granules_into_single_unmap_syscall() {
        use wasmtime::{Extern, Instance, Store};

        let engine = crate::wasm_os::vm::shared_engine().unwrap();
        let mem0_bytes = 256 * 1024usize;
        let mem0 = SharedMemory::new(&engine, MemoryType::shared(4, 4).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&mem0, mem0_bytes).expect("mem0 backing");
        let aperture = HwMmuAperture::new(&engine, Arc::clone(&backing)).expect("4 GiB aperture");
        let gran = u64::from(aperture.granularity());
        let slots_in_mem0 = (mem0_bytes as u64) / gran;

        for s in 0..slots_in_mem0 {
            write_mem0_u64(&mem0, s * gran, 0xABCD_0000_0000_0000 | s);
        }

        let module = build_guest_va_rw_module(&engine, 4);
        let imports = [
            Extern::SharedMemory(mem0.clone()),
            Extern::SharedMemory(aperture.guest_va().clone()),
        ];
        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(u64::MAX);
        let inst = Instance::new(&mut store, &module, &imports).unwrap();
        let read_va = inst.get_typed_func::<i32, i64>(&mut store, "read_va").unwrap();

        // Map 64 contiguous VA granules with non-linear `mem0_off` and alternating R/RW prots
        // so every granule is a distinct shadow interval (64 shadow intervals, 1 contiguous VA run).
        let base_va = 0x0050_0000u64;
        for i in 0..64u64 {
            let va = base_va + i * gran;
            let m0 = ((63 - i) % slots_in_mem0) * gran;
            let prot = if i % 2 == 0 { MMU_PROT_R } else { MMU_PROT_RW };
            assert_eq!(aperture.alias_map(va, m0, gran, prot), 1);
        }
        assert_eq!(aperture.shadow_interval_count(), 64);
        assert_eq!(aperture.mapped_range_count(), 1);
        assert_eq!(
            read_va.call(&mut store, base_va as i32).unwrap() as u64,
            0xABCD_0000_0000_0000 | (63 % slots_in_mem0)
        );
        assert_eq!(
            read_va
                .call(&mut store, (base_va + 63 * gran) as i32)
                .unwrap() as u64,
            0xABCD_0000_0000_0000
        );

        // Coalesced `reset()` MUST unmap all 64 contiguous granules in 1 single OS syscall!
        assert_eq!(aperture.reset(), 1);
        let st = aperture.stats();
        assert_eq!(st.reset_calls, 1);
        assert_eq!(st.reset_coalesced_syscalls, 1);
        assert_eq!(st.reset_skipped_empty, 0);
        assert_eq!(aperture.shadow_interval_count(), 0);
        assert_eq!(aperture.mapped_range_count(), 0);

        // Verify real hardware `PROT_NONE` was restored at both ends of the 64-granule span!
        assert!(read_va.call(&mut store, base_va as i32).is_err());
        assert!(
            read_va
                .call(&mut store, (base_va + 63 * gran) as i32)
                .is_err()
        );

        // Calling `reset()` on an already-empty aperture issues 0 OS syscalls!
        assert_eq!(aperture.reset(), 1);
        let st = aperture.stats();
        assert_eq!(st.reset_calls, 1);
        assert_eq!(st.reset_coalesced_syscalls, 1);
        assert_eq!(st.reset_skipped_empty, 1);

        // Map 2 disjoint runs (4 granules each) -> `reset()` coalesces into exactly 2 syscalls!
        for i in 0..4u64 {
            assert_eq!(
                aperture.alias_map(0x0060_0000 + i * gran, ((i * 3) % slots_in_mem0) * gran, gran, MMU_PROT_R),
                1
            );
            assert_eq!(
                aperture.alias_map(0x0090_0000 + i * gran, ((i * 5 + 1) % slots_in_mem0) * gran, gran, MMU_PROT_RW),
                1
            );
        }
        assert_eq!(aperture.mapped_range_count(), 2);
        assert_eq!(aperture.reset(), 1);
        let st = aperture.stats();
        assert_eq!(st.reset_calls, 2);
        assert_eq!(st.reset_coalesced_syscalls, 3); // 1 + 2
        assert!(read_va.call(&mut store, 0x0060_0000).is_err());
        assert!(read_va.call(&mut store, 0x0090_0000).is_err());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn realistic_working_set_diff_achieves_over_85_percent_syscall_reduction() {
        let engine = crate::wasm_os::vm::shared_engine().unwrap();
        let mem0_bytes = 256 * 1024usize;
        let mem0 = SharedMemory::new(&engine, MemoryType::shared(4, 4).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&mem0, mem0_bytes).expect("mem0 backing");
        let aperture = HwMmuAperture::new(&engine, Arc::clone(&backing)).expect("4 GiB aperture");
        let gran = u64::from(aperture.granularity());
        let slots = (mem0_bytes as u64) / gran; // 16 slots @ 16 KiB, 64 slots @ 4 KiB
        let base_va = 0x00A0_0000u64;

        // Simulate a guest working set with 64 contiguous VA granules (e.g. BusyBox `.text`/
        // `.rodata` + JIT W^X pages) repeatedly hitting `kw_host_jit_mmu`:
        // - Round 0: cold map of 64 granules (64 remap syscalls)
        // - Rounds 1..=9: 9 waves of re-maps from small guest `hw_map_cache` collisions
        //   (9 * 64 = 576 identical maps), plus 32 redundant `protect`, 32 redundant `unmap`
        //   on untouched guard slots, and 16 W^X `R <-> RW` transitions, then 1 coalesced `reset`.
        for i in 0..64u64 {
            let va = base_va + i * gran;
            let m0 = ((63 - i) % slots) * gran;
            let prot = if i % 2 == 0 { MMU_PROT_R } else { MMU_PROT_RW };
            assert_eq!(aperture.alias_map(va, m0, gran, prot), 1);
        }
        for _round in 0..9 {
            for i in 0..64u64 {
                let va = base_va + i * gran;
                let m0 = ((63 - i) % slots) * gran;
                let prot = if i % 2 == 0 { MMU_PROT_R } else { MMU_PROT_RW };
                assert_eq!(aperture.alias_map(va, m0, gran, prot), 1);
            }
        }
        for i in 0..32u64 {
            let va = base_va + i * gran;
            let prot = if i % 2 == 0 { MMU_PROT_R } else { MMU_PROT_RW };
            assert_eq!(aperture.protect(va, gran, prot), 1);
            assert_eq!(aperture.unmap(0x0100_0000 + i * gran, gran), 1);
        }
        for i in 0..16u64 {
            let va = base_va + i * gran;
            let m0 = ((63 - i) % slots) * gran;
            let flipped = if i % 2 == 0 { MMU_PROT_RW } else { MMU_PROT_R };
            assert_eq!(aperture.alias_map(va, m0, gran, flipped), 1);
        }
        assert_eq!(aperture.reset(), 1);

        let st = aperture.stats();
        // Naive uncached implementation would execute:
        //   64 (cold) + 576 (collision re-maps) + 32 (protect) + 32 (unmap) + 16 (W^X remap) + 64 (uncoalesced reset) = 784 OS syscalls.
        // Upgraded aperture executes:
        //   64 (cold remap) + 16 (cheap mprotect upgrades) + 1 (coalesced reset) = 81 OS syscalls (-89.7%!).
        assert_eq!(st.alias_map_syscalls, 64);
        assert_eq!(st.alias_map_skipped_identical, 576);
        assert_eq!(st.alias_map_upgraded_to_protect, 16);
        assert_eq!(st.protect_syscalls, 0);
        assert_eq!(st.protect_skipped_identical, 32);
        assert_eq!(st.unmap_syscalls, 0);
        assert_eq!(st.unmap_skipped_empty, 32);
        assert_eq!(st.reset_coalesced_syscalls, 1);

        let total_actual_syscalls = st.alias_map_syscalls
            + st.alias_map_upgraded_to_protect
            + st.protect_syscalls
            + st.unmap_syscalls
            + st.reset_coalesced_syscalls;
        let naive_syscalls = 64 + 576 + 32 + 32 + 16 + 64;
        assert_eq!(total_actual_syscalls, 81);
        assert!(
            total_actual_syscalls * 100 <= naive_syscalls * 15,
            "expected >= 85% syscall reduction, got {total_actual_syscalls}/{naive_syscalls}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_cow_private_snapshot_overlay_aliases_cleanly_via_mach_vm_remap() {
        use std::io::Write;
        let engine = crate::wasm_os::vm::shared_engine().unwrap();
        let mem0_bytes = 256 * 1024usize;
        let mem0 = SharedMemory::new(&engine, MemoryType::shared(4, 4).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&mem0, mem0_bytes).unwrap();
        let aperture = HwMmuAperture::new(&engine, Arc::clone(&backing)).unwrap();
        let gran = u64::from(aperture.granularity());

        // Create a backing file and overlay it `MAP_PRIVATE | MAP_FIXED` onto `mem0` (just
        // like `restore_snapshot_memory` does on warm snapshot restore!).
        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("snap.raw");
        {
            let mut f = std::fs::File::create(&raw_path).unwrap();
            let mut img = vec![0u8; mem0_bytes];
            let off = gran as usize;
            img[off..off + 8].copy_from_slice(&0xCAFE_F00D_1234_5678u64.to_le_bytes());
            f.write_all(&img).unwrap();
        }
        let dst_ptr = mem0.data().as_ptr().cast::<u8>().cast_mut();
        // SAFETY: `mem0` is exclusively owned by this test.
        unsafe {
            crate::wasm_os::snapshot::map_cow_snapshot_into_memory(&raw_path, dst_ptr, mem0_bytes)
                .unwrap();
        }

        // Alias the CoW-mapped page into `memory 1` as RW, read through `memory 1`, mutate
        // through `memory 1`, and verify coherence with `mem0` AND immutability of `snap.raw`.
        let va: u64 = 0x0020_0000;
        let rc = aperture.handle_op(MMU_OP_MAP, va, gran, (gran << 8) | u64::from(MMU_PROT_RW));
        assert_eq!(rc, 1, "mach_vm_remap must succeed on MAP_PRIVATE CoW page");
        // SAFETY: `va` is mapped RW inside `aperture.guest_va()`.
        let got = unsafe {
            let p = aperture.guest_va().data()[va as usize..va as usize + 8]
                .as_ptr()
                .cast::<u8>();
            let mut buf = [0u8; 8];
            std::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), 8);
            u64::from_le_bytes(buf)
        };
        assert_eq!(got, 0xCAFE_F00D_1234_5678);

        let mutated = 0x8765_4321_ABCD_EF01u64;
        // SAFETY: `va` is mapped RW inside `aperture.guest_va()`.
        unsafe {
            let p = aperture.guest_va().data()[va as usize..va as usize + 8]
                .as_ptr()
                .cast::<u8>()
                .cast_mut();
            std::ptr::copy_nonoverlapping(&mutated.to_le_bytes()[0], p, 8);
        }
        let m0_got = read_mem0_u64(&mem0, gran);
        assert_eq!(
            m0_got, mutated,
            "write via memory 1 must be visible in mem0 (zero-copy alias)"
        );
        // Verify on-disk snapshot file was NOT modified.
        let disk_bytes = std::fs::read(&raw_path).unwrap();
        let disk_val =
            u64::from_le_bytes(disk_bytes[gran as usize..gran as usize + 8].try_into().unwrap());
        assert_eq!(disk_val, 0xCAFE_F00D_1234_5678);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn mmu_op_discard_reclaims_32mib_burst_on_mem0_and_mem1_preserving_subpage_neighbors() {
        use crate::wasm_os::mem_pressure::{HostMemoryProbe, MemoryProbe};

        let engine = crate::wasm_os::vm::shared_engine().unwrap();
        const BURST_BYTES: usize = 32 * 1024 * 1024;
        const GUARD_BYTES: usize = 64 * 1024;
        const TOTAL_BYTES: usize = BURST_BYTES + 2 * GUARD_BYTES;
        const TOTAL_PAGES: u32 = (TOTAL_BYTES / 65_536) as u32;

        let mem0 =
            SharedMemory::new(&engine, MemoryType::shared(TOTAL_PAGES, TOTAL_PAGES).unwrap())
                .unwrap();
        let backing = Mem0Backing::attach(&mem0, TOTAL_BYTES).unwrap();
        let aperture = HwMmuAperture::new(&engine, Arc::clone(&backing)).unwrap();
        let gran = u64::from(aperture.granularity());
        assert!(gran >= 4096 && gran.is_power_of_two());

        // Write sentinel values into the leading guard host page AND the trailing guard host page
        // (including all 4 KiB sub-pages inside the leading 16 KiB frame on Apple Silicon).
        let sentinel_pre = 0x1122_3344_5566_7788u64;
        let sentinel_sub = 0xAABB_CCDD_EEFF_0011u64;
        let sentinel_post = 0xDEAD_BEEF_CAFE_BABEu64;
        write_mem0_u64(&mem0, 0, sentinel_pre);
        if gran >= 16_384 {
            // Sub-page #1 (offset 4 KiB) inside the first 16 KiB host page: must NEVER be zeroed
            // by a sub-page discard touching only offset 0..4096 or 4096..12288!
            write_mem0_u64(&mem0, 4096, sentinel_sub);
            assert_eq!(aperture.handle_op(MMU_OP_DISCARD, 0, 4096, 0), 1);
            assert_eq!(aperture.handle_op(MMU_OP_DISCARD, 8192, 8192, 0), 1);
            assert_eq!(
                read_mem0_u64(&mem0, 0),
                sentinel_pre,
                "partial sub-page discard must NEVER zero live neighbor in 16 KiB host page"
            );
            assert_eq!(
                read_mem0_u64(&mem0, 4096),
                sentinel_sub,
                "partial sub-page discard must NEVER zero live sibling 4 KiB sub-page"
            );
        }
        let burst_off = GUARD_BYTES as u64;
        let post_off = (GUARD_BYTES + BURST_BYTES) as u64;
        write_mem0_u64(&mem0, post_off, sentinel_post);

        // Touch all 32 MiB of `mem0` with non-zero bytes and alias it into `memory 1` (`guest_va`).
        for off in (burst_off..post_off).step_by(4096) {
            write_mem0_u64(&mem0, off, off ^ 0x5A5A_A5A5_5A5A_A5A5);
        }
        let va_base = 0x0400_0000u64;
        assert_eq!(
            aperture.alias_map(va_base, burst_off, BURST_BYTES as u64, MMU_PROT_RW),
            1
        );
        assert_eq!(aperture.mapped_range_count(), 1);

        let probe = HostMemoryProbe::from_env();
        let before_snap = probe.sample();

        // Issue `MMU_OP_DISCARD` across a range that intentionally includes partial leading/trailing
        // sub-pages inside the guard frames: inward alignment must discard ONLY the aligned 32 MiB
        // burst (plus unmap its `memory 1` alias) while leaving guard sentinels 100% untouched!
        // Use a strictly sub-page margin (`4096` on 16/64 KiB hosts, `gran / 2` on 4 KiB hosts).
        let partial = if gran > 4096 { 4096 } else { gran / 2 };
        let rc = aperture.handle_op(
            MMU_OP_DISCARD,
            burst_off.saturating_sub(partial),
            BURST_BYTES as u64 + 2 * partial,
            0,
        );
        assert_eq!(rc, 1);

        let after_snap = probe.sample();
        let stats = aperture.stats();
        assert_eq!(
            stats.discard_mem1_unmapped_bytes, BURST_BYTES as u64,
            "MMU_OP_DISCARD must unmap all 32 MiB of stale memory 1 aliases: {stats:?}"
        );
        assert_eq!(
            stats.discard_bytes_advised, BURST_BYTES as u64,
            "MMU_OP_DISCARD must advise exact inward-aligned 32 MiB on memory 0: {stats:?}"
        );
        assert_eq!(
            aperture.mapped_range_count(),
            0,
            "memory 1 alias must be fully removed after MMU_OP_DISCARD"
        );
        // Verify guard sentinels outside the full-page discarded span survived intact!
        assert_eq!(read_mem0_u64(&mem0, 0), sentinel_pre);
        if gran >= 16_384 {
            assert_eq!(read_mem0_u64(&mem0, 4096), sentinel_sub);
        }
        assert_eq!(read_mem0_u64(&mem0, post_off), sentinel_post);

        let phys_delta_mib =
            before_snap.phys_footprint_bytes.saturating_sub(after_snap.phys_footprint_bytes)
                as f64
                / (1024.0 * 1024.0);
        eprintln!(
            "[hw_mmu MMU_OP_DISCARD 32MiB] gran={gran} advised={} MiB mem1_unmapped={} MiB phys_before={:.2} MiB phys_after={:.2} MiB reclaimed={:.2} MiB",
            stats.discard_bytes_advised / (1024 * 1024),
            stats.discard_mem1_unmapped_bytes / (1024 * 1024),
            before_snap.phys_footprint_bytes as f64 / (1024.0 * 1024.0),
            after_snap.phys_footprint_bytes as f64 / (1024.0 * 1024.0),
            phys_delta_mib,
        );
        #[cfg(target_os = "macos")]
        assert!(
            before_snap.phys_footprint_bytes > after_snap.phys_footprint_bytes,
            "expected macOS ri_phys_footprint to drop after 32 MiB MADV_FREE_REUSABLE discard (before={}, after={})",
            before_snap.phys_footprint_bytes,
            after_snap.phys_footprint_bytes
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn hw_mmu_asid_switch_preserves_shared_ro_and_isolates_private_pages_real_os() {
        use wasmtime::{Extern, Instance, Store};

        let engine = crate::wasm_os::vm::shared_engine().unwrap();
        let mem0_bytes = 512 * 1024usize;
        let mem0 = SharedMemory::new(&engine, MemoryType::shared(8, 8).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&mem0, mem0_bytes).expect("mem0 backing");
        let aperture = HwMmuAperture::new(&engine, Arc::clone(&backing)).expect("4 GiB aperture");
        let gran = u64::from(aperture.granularity());

        // Shared RO libc.so (4 granules) + private pages for Process A and Process B.
        let libc_va = 0x0700_0000u64;
        let libc_m0 = 0u64;
        for i in 0..4u64 {
            write_mem0_u64(&mem0, libc_m0 + i * gran, 0x11BC_0000_0000_0000 | i);
        }
        let priv_va = 0x0100_0000u64;
        let priv_m0_a = 8 * gran;
        let priv_m0_b = 10 * gran;
        write_mem0_u64(&mem0, priv_m0_a, 0xAAAA_1111_AAAA_1111);
        write_mem0_u64(&mem0, priv_m0_b, 0xBBBB_2222_BBBB_2222);

        let module = build_guest_va_rw_module(&engine, 8);
        let imports = [
            Extern::SharedMemory(mem0.clone()),
            Extern::SharedMemory(aperture.guest_va().clone()),
        ];
        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(u64::MAX);
        let inst = Instance::new(&mut store, &module, &imports).unwrap();
        let read_va = inst.get_typed_func::<i32, i64>(&mut store, "read_va").unwrap();
        let write_va = inst
            .get_typed_func::<(i32, i64), ()>(&mut store, "write_va")
            .unwrap();

        // Process A (PGD 0x1000): maps shared libc (RO) + private page (RW).
        assert_eq!(aperture.handle_op(MMU_OP_SWITCH_ASID, 0x1000, 0, 0), 1);
        assert_eq!(aperture.alias_map(libc_va, libc_m0, 4 * gran, MMU_PROT_R), 1);
        assert_eq!(aperture.alias_map(priv_va, priv_m0_a, gran, MMU_PROT_RW), 1);
        assert_eq!(
            read_va.call(&mut store, libc_va as i32).unwrap() as u64,
            0x11BC_0000_0000_0000
        );
        assert_eq!(
            read_va.call(&mut store, priv_va as i32).unwrap() as u64,
            0xAAAA_1111_AAAA_1111
        );

        // Cold switch to Process B (PGD 0x2000): unmaps A's pages strictly.
        assert_eq!(aperture.handle_op(MMU_OP_SWITCH_ASID, 0x2000, 0x1000, 0), 1);
        assert!(read_va.call(&mut store, priv_va as i32).is_err());
        assert_eq!(aperture.alias_map(libc_va, libc_m0, 4 * gran, MMU_PROT_R), 1);
        assert_eq!(aperture.alias_map(priv_va, priv_m0_b, gran, MMU_PROT_RW), 1);
        assert_eq!(
            read_va.call(&mut store, priv_va as i32).unwrap() as u64,
            0xBBBB_2222_BBBB_2222
        );

        // Warm switch B -> A: ALL 4 shared libc.so granules stay live with 0 OS map/unmap syscalls!
        // Only the 1 colliding private granule is unmapped (1 OS unmap syscall)!
        aperture.reset_stats();
        assert_eq!(aperture.handle_op(MMU_OP_SWITCH_ASID, 0x1000, 0x2000, 0), 1);
        let st = aperture.stats();
        assert_eq!(st.asid_switches, 1);
        assert_eq!(st.asid_kept_shared_ro_granules, 4);
        assert_eq!(st.alias_map_syscalls, 0);
        assert_eq!(st.unmap_syscalls, 1);
        // Process A immediately reads shared libc with 0 faults, and CANNOT read B's private page!
        assert_eq!(
            read_va.call(&mut store, libc_va as i32).unwrap() as u64,
            0x11BC_0000_0000_0000
        );
        assert!(write_va.call(&mut store, (libc_va as i32, 0)).is_err());
        assert!(read_va.call(&mut store, priv_va as i32).is_err());

        // `MMU_OP_DISCARD` on `libc_m0` purges BOTH active A and cached inactive B!
        assert_eq!(aperture.handle_op(MMU_OP_DISCARD, libc_m0, gran, 0), 1);
        assert!(read_va.call(&mut store, libc_va as i32).is_err());

        // `MMU_OP_EVICT_ASID` on active PGD 0x1000 resets live memory 1 cleanly.
        assert_eq!(aperture.handle_op(MMU_OP_EVICT_ASID, 0x1000, 0, 0), 1);
        assert_eq!(aperture.mapped_range_count(), 0);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn hw_mmu_coalesced_batch_64_page_relro_mprotect_and_munmap_real_syscalls() {
        use wasmtime::{Extern, Instance, Store};

        let engine = crate::wasm_os::vm::shared_engine().unwrap();
        let mem0_bytes = 2 * 1024 * 1024usize;
        let mem0 = SharedMemory::new(&engine, MemoryType::shared(32, 32).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&mem0, mem0_bytes).expect("mem0 backing");
        let aperture = HwMmuAperture::new(&engine, Arc::clone(&backing)).expect("4 GiB aperture");
        let gran = u64::from(aperture.granularity());
        let va_base = 0x0200_0000u64;

        let module = build_guest_va_rw_module(&engine, 32);
        let imports = [
            Extern::SharedMemory(mem0.clone()),
            Extern::SharedMemory(aperture.guest_va().clone()),
        ];
        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(u64::MAX);
        let inst = Instance::new(&mut store, &module, &imports).unwrap();
        let read_va = inst.get_typed_func::<i32, i64>(&mut store, "read_va").unwrap();
        let write_va = inst
            .get_typed_func::<(i32, i64), ()>(&mut store, "write_va")
            .unwrap();

        // 1. Coalesced 64-granule `MMU_OP_MAP` batch (submitted in reverse order -> 1 OS remap!).
        let map_entries: Vec<MmuBatchEntry> = (0..64u64)
            .rev()
            .map(|i| MmuBatchEntry {
                op: MMU_OP_MAP,
                prot: MMU_PROT_RW,
                guest_va: va_base + i * gran,
                mem0_off: i * gran,
                len: gran,
            })
            .collect();
        aperture.reset_stats();
        assert_eq!(aperture.exec_batch(&map_entries, true), 1);
        assert_eq!(aperture.stats().alias_map_syscalls, 1); // 64 -> 1!
        write_va
            .call(&mut store, (va_base as i32, 0x1234_5678_9ABC_DEF0u64 as i64))
            .unwrap();

        // 2. Dynamic-linker RELRO: 64 contiguous 4 KiB `mprotect(PROT_R)` ops -> 1 OS `mprotect`!
        let relro_entries: Vec<MmuBatchEntry> = (0..64u64)
            .map(|p| MmuBatchEntry {
                op: MMU_OP_PROTECT,
                prot: MMU_PROT_R,
                guest_va: va_base + p * 4096,
                mem0_off: 0,
                len: 4096,
            })
            .collect();
        aperture.reset_stats();
        assert_eq!(aperture.exec_batch(&relro_entries, true), 1);
        assert_eq!(aperture.stats().protect_syscalls, 1); // 64 -> 1 (-98.44%)!
        assert_eq!(
            read_va.call(&mut store, va_base as i32).unwrap() as u64,
            0x1234_5678_9ABC_DEF0
        );
        // Hardware RO protection MUST trap writes!
        assert!(write_va.call(&mut store, (va_base as i32, 0)).is_err());

        // 3. Allocator `munmap`: 64 contiguous granule `unmap` ops -> 1 OS `mmap(PROT_NONE)`!
        let unmap_entries: Vec<MmuBatchEntry> = (0..64u64)
            .rev()
            .map(|i| MmuBatchEntry {
                op: MMU_OP_UNMAP,
                prot: 0,
                guest_va: va_base + i * gran,
                mem0_off: 0,
                len: gran,
            })
            .collect();
        aperture.reset_stats();
        assert_eq!(aperture.exec_batch(&unmap_entries, true), 1);
        assert_eq!(aperture.stats().unmap_syscalls, 1); // 64 -> 1 (-98.44%)!
        assert!(read_va.call(&mut store, va_base as i32).is_err());
        assert_eq!(aperture.mapped_range_count(), 0);
    }
}
