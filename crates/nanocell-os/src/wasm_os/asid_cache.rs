// SPDX-License-Identifier: MIT
// Copyright (C) 2026 nanocell-labs
//! Multi-ASID `switch_mm` Hardware MMU Cache, 4 KiB Sub-Page Precision Engine,
//! Multi-Aperture Window Router, and Coalesced Batched `mmap`/`munmap`/`mprotect`
//! Shootdown Engine for `nanocell-os`.
//!
//! # Architecture
//! 1. **Multi-ASID `switch_mm` Cache ([`AsidMmuCache`])**:
//!    - Maintains an LRU cache of `DEFAULT_ASID_SLOTS` (16, configurable `1..=64`)
//!      recently active guest address spaces (`mm_pgd`) alongside the exact live
//!      shadow of `memory 1` (`hw_active`), a refcounted cross-process shared-RO
//!      index (`shared_ro`), and a reverse `mem0` index (`mem0_index`) for fast
//!      cross-ASID COW / `MMU_OP_DISCARD` invalidation.
//!    - On [`AsidMmuCache::switch_asid`], computes the exact minimal delta between
//!      `hw_active` and `target_pgd`:
//!      - Identical `(va_gran, mem0_off, prot)` (e.g. shared `.text`/`.rodata`/vDSO):
//!        **0 OS syscalls** (`UNMAP` and `MAP` skipped completely).
//!      - Same `(va_gran, mem0_off)`, changed `prot`: single coalesced `PROTECT`.
//!      - `old_pgd`-only or conflicting `mem0_off`: coalesced `UNMAP` (or atomic
//!        overwriting `MAP` in [`SwitchMode::EagerRemap`] with fail-closed rollback),
//!        enforcing **100% strict cross-process isolation (zero leakage)**.
//!    - **Exact 4 KiB Sub-Page Precision on 16 KiB (macOS Apple Silicon) / 64 KiB
//!      (Windows) Host Granules**: enforces the **strictest-subpage rule** for
//!      partially mapped, non-contiguous, or mixed-permission host granules:
//!      - All `G/4096` sub-pages linearly contiguous and readable (`>= R`) with at
//!        least one `R` sub-page -> hardware granule mapped `MMU_PROT_R` (writes
//!        trap to guest/SW-TLB; reads run at native hardware speed).
//!      - Any unmapped/`PROT_NONE` guard sub-page, non-contiguous physical offset,
//!        or unaligned physical base -> hardware granule revoked to `PROT_NONE`
//!        (zero guard-page or cross-process data leaks).
//! 2. **Multi-Aperture Window Reuse Router ([`MultiApertureRouter`])**:
//!    - When host memory / VA budget permits ([`ApertureBudget::from_host_memory_bytes`]),
//!      pins hot `mm_pgd`s across up to `MAX_MULTI_APERTURES` (4) independent 4 GiB
//!      `PROT_NONE` apertures (0 physical RAM for unmapped VA), making hot
//!      `cmd1 <-> cmd2` ping-pong switches a **0-OS-syscall** aperture swap while
//!      broadcasting `mem0` COW / discard invalidations across every aperture.
//! 3. **Coalesced Batched `mmap`/`munmap`/`mprotect` Engine ([`CoalescedMmuBatcher`])**:
//!    - Coalesces adjacent 4 KiB / 16 KiB / 64 KiB `map`, `unmap`, and `protect`
//!      operations (ascending, descending, or out-of-order) and folds overlapping
//!      superseding ops before flush, collapsing 64-page dynamic-linker RELRO
//!      `mprotect` or allocator `munmap` bursts into **1 single contiguous OS
//!      syscall** (10×–64× reduction in XNU `vm_map` lock contention & TLB shootdowns).
//!    - Flushes deterministically before guest re-entry, `switch_asid`, `evict_asid`,
//!      or `reset`.

use std::collections::{BTreeMap, BTreeSet};

/// Fixed 4 GiB size of `memory 1` (`env.guest_va`).
pub(crate) const APERTURE_BYTES: u64 = 1u64 << 32;

/// Architectural guest page size (ARM64 Linux 4 KiB).
pub(crate) const GUEST_PAGE_SIZE: u64 = 4096;

/// Maximum 4 KiB sub-pages inside a single host hardware granule (`64 KiB / 4 KiB = 16`).
pub(crate) const MAX_SUBPAGES_PER_GRANULE: usize = 16;

/// Default number of concurrently cached software ASIDs (`mm_struct` / `pgd`).
pub(crate) const DEFAULT_ASID_SLOTS: usize = 16;

/// Maximum multi-aperture window slots when host RAM budget permits.
pub(crate) const MAX_MULTI_APERTURES: usize = 4;

/// Maximum entries accepted by a single `MMU_OP_BATCH` descriptor array (32 KiB).
#[allow(dead_code)]
pub(crate) const MAX_BATCH_ENTRIES: usize = 1024;

/// Default legacy ASID token used when a guest issues `MAP`/`UNMAP`/`PROTECT`
/// without having called `MMU_OP_SWITCH_ASID`.
pub(crate) const LEGACY_DEFAULT_PGD: u64 = 0;

// Hardware protection levels matching `hw_mmu.rs` / `kw_host_jit_mmu`.
pub(crate) const MMU_PROT_NONE: u32 = 0;
pub(crate) const MMU_PROT_R: u32 = 1;
pub(crate) const MMU_PROT_RW: u32 = 2;

// `unkernel.kw_host_jit_mmu(op, a, b, c) -> i32` operation codes.
pub(crate) const MMU_OP_MAP: u32 = 1;
pub(crate) const MMU_OP_UNMAP: u32 = 2;
pub(crate) const MMU_OP_PROTECT: u32 = 3;
#[allow(dead_code)]
pub(crate) const MMU_OP_DISCARD: u32 = 5;
/// Switch active hardware-MMU ASID (`a = target_pgd`, `b = switch_flags`, `c = budget`).
#[allow(dead_code)]
pub(crate) const MMU_OP_SWITCH_ASID: u32 = 6;
/// Coalesced batch MMU operation (`a = mem0_buf_ptr`, `b = count`, `c = batch_flags`).
/// Calling with `a == 0 && b == 0` explicitly flushes any deferred batch ops.
#[allow(dead_code)]
pub(crate) const MMU_OP_BATCH: u32 = 7;
/// Evict a dead process's ASID slot (`exit_mmap`, `a = pgd`).
#[allow(dead_code)]
pub(crate) const MMU_OP_EVICT_ASID: u32 = 8;

/// `MMU_OP_SWITCH_ASID` (`op = 6`: `a = new_pgd, b = old_pgd, c = flags`) flag bits.
#[allow(dead_code)]
pub(crate) const SWITCH_FLAG_DEFAULT: u64 = 0;
/// Bit 0: evict `old_pgd` (`b`) from the ASID cache (e.g. `exit_mmap` / `kw_mm_release`).
/// When `new_pgd == 0` and this bit is set, evicts `old_pgd` without activating a new ASID.
#[allow(dead_code)]
pub(crate) const SWITCH_FLAG_EVICT_OLD: u64 = 1 << 0;
/// Bit 1: proactively re-map `new_pgd`'s cached working set in coalesced runs (`EagerRemap`).
pub(crate) const SWITCH_FLAG_EAGER_REMAP: u64 = 1 << 1;
/// Bit 2: explicitly select differential unmap + lazy demand paging (`LazyDemand`).
pub(crate) const SWITCH_FLAG_LAZY_DEMAND: u64 = 1 << 2;
/// Bits 16..31: optional `max_proactive_remaps` budget when `SWITCH_FLAG_EAGER_REMAP` is set
/// (`0` = unlimited).
pub(crate) const SWITCH_BUDGET_SHIFT: u32 = 16;
pub(crate) const SWITCH_BUDGET_MASK: u64 = 0xffff;

/// `MMU_OP_BATCH` `c` (`flags`) encodings.
#[allow(dead_code)]
pub(crate) const BATCH_FLAG_FLUSH_NOW: u64 = 0;
#[allow(dead_code)]
pub(crate) const BATCH_FLAG_DEFER: u64 = 1;

/// Low-level hardware MMU operations on `memory 1` (`env.guest_va`).
///
/// Mirrors the exact signatures and return-code conventions of `HwMmuAperture`
/// (`1` = success, `0` = invalid/unaligned/out-of-range, `< 0` = OS error).
pub(crate) trait MmuOps {
    /// Alias `[mem0_off, mem0_off + len)` into `memory 1` at `[guest_va, guest_va + len)`.
    fn alias_map(&mut self, guest_va: u64, mem0_off: u64, len: u64, prot: u32) -> i32;

    /// Unmap `[guest_va, guest_va + len)` in `memory 1` back to `PROT_NONE`.
    fn unmap(&mut self, guest_va: u64, len: u64) -> i32;

    /// Update hardware protection on already-mapped `[guest_va, guest_va + len)`.
    fn protect(&mut self, guest_va: u64, len: u64, prot: u32) -> i32;

    /// Unmap all currently mapped ranges in `memory 1` back to `PROT_NONE`.
    fn reset(&mut self) -> i32;
}

impl<T: MmuOps + ?Sized> MmuOps for &mut T {
    fn alias_map(&mut self, guest_va: u64, mem0_off: u64, len: u64, prot: u32) -> i32 {
        (**self).alias_map(guest_va, mem0_off, len, prot)
    }

    fn unmap(&mut self, guest_va: u64, len: u64) -> i32 {
        (**self).unmap(guest_va, len)
    }

    fn protect(&mut self, guest_va: u64, len: u64, prot: u32) -> i32 {
        (**self).protect(guest_va, len, prot)
    }

    fn reset(&mut self) -> i32 {
        (**self).reset()
    }
}

/// Strategy for handling `target_pgd`-only granules during [`AsidMmuCache::switch_asid`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SwitchMode {
    /// Proactively re-map `target_pgd`'s cached granules (coalesced into contiguous
    /// OS `alias_map` runs), optionally capped at `max_proactive_remaps` hottest /
    /// shared-RO granules.
    EagerRemap {
        /// Maximum number of missing `target_pgd` granules to proactively re-map
        /// per switch (`None` = re-map all cached granules of `target_pgd`).
        max_proactive_remaps: Option<usize>,
    },
    /// Differential unmap only: keep identical `(va_slot, mem0_off, prot)` mappings
    /// live (0 syscalls), update same-PA prot changes via `PROTECT`, and `UNMAP` all
    /// `current_pgd`-only or conflicting slots to `PROT_NONE`. `target_pgd`-only
    /// granules remain `PROT_NONE` until touched on demand.
    #[default]
    LazyDemand,
}

impl SwitchMode {
    /// Decode `MMU_OP_SWITCH_ASID` `c` (`flags`) into an optional mode override.
    pub(crate) fn from_switch_flags(flags: u64) -> Option<Self> {
        if (flags & SWITCH_FLAG_EAGER_REMAP) != 0 {
            let budget = (flags >> SWITCH_BUDGET_SHIFT) & SWITCH_BUDGET_MASK;
            Some(Self::EagerRemap {
                max_proactive_remaps: (budget > 0).then_some(budget as usize),
            })
        } else if (flags & SWITCH_FLAG_LAZY_DEMAND) != 0 {
            Some(Self::LazyDemand)
        } else {
            None
        }
    }
}

/// A single 4 KiB guest page mapping inside a wider (16 KiB / 64 KiB) host granule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SubPage4k {
    /// 4 KiB-aligned offset in `memory 0`.
    pub(crate) mem0_off: u64,
    /// Guest protection (`MMU_PROT_R` or `MMU_PROT_RW`).
    pub(crate) prot: u32,
}

/// Per-granule 4 KiB sub-page state stored inside an ASID table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GranuleLayout {
    /// Zero-allocation fast path: every 4 KiB sub-page inside `[va_gran, va_gran + gran)`
    /// linearly maps `[mem0_off, mem0_off + gran)` with identical protection `prot`.
    Uniform { mem0_off: u64, prot: u32 },
    /// Mixed 4 KiB sub-page table for 16 KiB (4 entries) or 64 KiB (16 entries) host
    /// granules. `None` represents an unmapped or `PROT_NONE` guard 4 KiB page.
    SubPages(Box<[Option<SubPage4k>]>),
}

impl GranuleLayout {
    /// Compute the strictest-subpage effective hardware `(mem0_off, prot)` mapping
    /// allowed in `memory 1` for a host granule of size `gran`.
    ///
    /// Security invariant:
    /// - Returns `Some((base_m0, min_prot))` ONLY when ALL `gran / 4096` sub-pages are
    ///   present (`>= MMU_PROT_R`), `base_m0` is `gran`-aligned, and sub-page `i` maps
    ///   exactly `base_m0 + i * 4096`.
    /// - Returns `None` whenever ANY sub-page is absent/`PROT_NONE`, non-contiguous in
    ///   `mem0`, or unaligned — forcing hardware `PROT_NONE` (handled by SW D-TLB) so
    ///   guard pages or foreign physical pages can NEVER be exposed.
    #[inline]
    pub(crate) fn effective_hw_mapping(&self, gran: u64) -> Option<(u64, u32)> {
        match self {
            Self::Uniform { mem0_off, prot } => Some((*mem0_off, *prot)),
            Self::SubPages(subs) => {
                let first = (*subs.first()?)?;
                let base_m0 = first.mem0_off;
                if (base_m0 & (gran - 1)) != 0 {
                    return None;
                }
                let mut min_prot = first.prot;
                for (i, slot) in subs.iter().enumerate() {
                    let sp = (*slot)?;
                    let want_m0 = base_m0.checked_add((i as u64) * GUEST_PAGE_SIZE)?;
                    if sp.mem0_off != want_m0 {
                        return None;
                    }
                    if sp.prot < MMU_PROT_R || sp.prot > MMU_PROT_RW {
                        return None;
                    }
                    if sp.prot < min_prot {
                        min_prot = sp.prot;
                    }
                }
                Some((base_m0, min_prot))
            }
        }
    }

    /// Expand a `Uniform` granule into explicit per-4K sub-pages.
    fn ensure_subpages(&mut self, sub_count: usize) -> &mut [Option<SubPage4k>] {
        if let Self::Uniform { mem0_off, prot } = *self {
            let mut v = Vec::with_capacity(sub_count);
            for i in 0..sub_count {
                v.push(Some(SubPage4k {
                    mem0_off: mem0_off + (i as u64) * GUEST_PAGE_SIZE,
                    prot,
                }));
            }
            *self = Self::SubPages(v.into_boxed_slice());
        }
        match self {
            Self::SubPages(subs) => subs,
            Self::Uniform { .. } => unreachable!(),
        }
    }

    /// Collapse `SubPages` back to `Uniform` if all sub-pages are linearly contiguous
    /// with identical protection; returns `true` if ALL sub-pages are `None` (empty).
    fn normalize_and_is_empty(&mut self, gran: u64) -> bool {
        let Self::SubPages(subs) = self else {
            return false;
        };
        if subs.iter().all(Option::is_none) {
            return true;
        }
        if let Some(first) = subs[0]
            && (first.mem0_off & (gran - 1)) == 0
        {
            let mut uniform = true;
            for (i, slot) in subs.iter().enumerate() {
                let Some(sp) = *slot else {
                    uniform = false;
                    break;
                };
                if sp.prot != first.prot || sp.mem0_off != first.mem0_off + (i as u64) * GUEST_PAGE_SIZE {
                    uniform = false;
                    break;
                }
            }
            if uniform {
                *self = Self::Uniform {
                    mem0_off: first.mem0_off,
                    prot: first.prot,
                };
            }
        }
        false
    }

    /// Collect all unique granule-aligned `mem0` bucket keys referenced by this granule
    /// into a stack buffer (zero heap allocation).
    fn mem0_buckets(&self, gran: u64) -> ([u64; MAX_SUBPAGES_PER_GRANULE], usize) {
        let mut out = [0u64; MAX_SUBPAGES_PER_GRANULE];
        let mut len = 0usize;
        match self {
            Self::Uniform { mem0_off, .. } => {
                out[0] = align_down(*mem0_off, gran);
                len = 1;
            }
            Self::SubPages(subs) => {
                for sp in subs.iter().flatten() {
                    let bucket = align_down(sp.mem0_off, gran);
                    if !out[..len].contains(&bucket) && len < MAX_SUBPAGES_PER_GRANULE {
                        out[len] = bucket;
                        len += 1;
                    }
                }
            }
        }
        (out, len)
    }

    /// Inspect the 4 KiB sub-page at index `sub_idx`.
    #[cfg(test)]
    pub(crate) fn subpage(&self, sub_idx: usize) -> Option<SubPage4k> {
        match self {
            Self::Uniform { mem0_off, prot } => Some(SubPage4k {
                mem0_off: mem0_off + (sub_idx as u64) * GUEST_PAGE_SIZE,
                prot: *prot,
            }),
            Self::SubPages(subs) => subs.get(sub_idx).copied().flatten(),
        }
    }
}

/// A single hardware-granule mapping currently resident in `memory 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SlotMapping {
    /// Offset in `memory 0` (`env.memory`), aligned to `granularity`.
    pub(crate) mem0_off: u64,
    /// Hardware protection (`MMU_PROT_R` or `MMU_PROT_RW`).
    pub(crate) prot: u32,
    /// True when this read-only mapping (`prot == MMU_PROT_R`) is shared at the
    /// exact same `(va_slot, mem0_off)` across at least two cached ASIDs.
    pub(crate) ro_shared: bool,
    /// Monotonic recency counter for hot working-set prioritization.
    pub(crate) last_touch: u64,
}

/// Per-ASID granule record holding exact 4 KiB layout + cached strictest-subpage
/// effective hardware mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AsidGranule {
    layout: GranuleLayout,
    effective: Option<(u64, u32)>,
    ro_shared: bool,
    last_touch: u64,
}

impl AsidGranule {
    #[inline]
    fn to_slot_mapping(&self) -> Option<SlotMapping> {
        let (mem0_off, prot) = self.effective?;
        Some(SlotMapping {
            mem0_off,
            prot,
            ro_shared: self.ro_shared,
            last_touch: self.last_touch,
        })
    }
}

/// Key identifying a potentially cross-process shared read-only hardware granule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SharedRoKey {
    pub(crate) va_slot: u64,
    pub(crate) mem0_off: u64,
}

/// Per-switch delta report returned by [`AsidMmuCache::switch_asid`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SwitchReport {
    /// Target `pgd` / ASID active after the switch.
    pub(crate) target_pgd: u64,
    /// True when `target_pgd` was already present in the ASID cache.
    pub(crate) cache_hit: bool,
    /// True when `target_pgd` was already the active ASID (0-syscall no-op).
    pub(crate) same_asid: bool,
    /// Granules kept live in `memory 1` with 0 syscalls (identical VA/PA/prot).
    pub(crate) kept_identical_granules: usize,
    /// Subset of `kept_identical_granules` that are cross-process `ro_shared`.
    pub(crate) kept_shared_ro_granules: usize,
    /// Granules updated in place via `PROTECT` (same VA & PA, changed prot).
    pub(crate) protected_granules: usize,
    /// Granules unmapped to `PROT_NONE` for strict isolation.
    pub(crate) unmapped_granules: usize,
    /// `target_pgd` granules proactively re-mapped on switch.
    pub(crate) remapped_granules: usize,
    /// Coalesced OS `unmap` syscalls issued during this switch.
    pub(crate) unmap_syscalls: usize,
    /// Coalesced OS `protect` syscalls issued during this switch.
    pub(crate) protect_syscalls: usize,
    /// Coalesced OS `alias_map` syscalls issued during this switch.
    pub(crate) map_syscalls: usize,
    /// Fail-safe OS `reset` syscalls issued during this switch (0 on normal path).
    pub(crate) reset_syscalls: usize,
}

impl SwitchReport {
    /// Total OS syscalls executed during this context switch.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn total_syscalls(&self) -> usize {
        self.unmap_syscalls + self.protect_syscalls + self.map_syscalls + self.reset_syscalls
    }
}

/// Cumulative counters across the lifetime of an [`AsidMmuCache`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AsidCacheStats {
    pub(crate) switches: u64,
    pub(crate) same_asid_switches: u64,
    pub(crate) cache_hits: u64,
    pub(crate) cache_misses: u64,
    pub(crate) asid_evictions: u64,
    pub(crate) kept_identical_granules: u64,
    pub(crate) kept_shared_ro_granules: u64,
    pub(crate) protected_granules: u64,
    pub(crate) unmapped_granules: u64,
    pub(crate) remapped_granules: u64,
    pub(crate) switch_unmap_syscalls: u64,
    pub(crate) switch_protect_syscalls: u64,
    pub(crate) switch_map_syscalls: u64,
    pub(crate) switch_reset_syscalls: u64,
    pub(crate) demand_map_syscalls: u64,
    pub(crate) demand_map_skips: u64,
    pub(crate) demand_protect_syscalls: u64,
    pub(crate) demand_protect_skips: u64,
    pub(crate) subpage_splits: u64,
    pub(crate) strictest_subpage_downgrades: u64,
    pub(crate) strictest_subpage_revocations: u64,
    pub(crate) invalidations_va: u64,
    pub(crate) invalidations_mem0: u64,
    pub(crate) invalidated_granules: u64,
}

#[derive(Debug)]
struct AsidEntry {
    lru_tick: u64,
    mappings: BTreeMap<u64, AsidGranule>,
}

/// Software Multi-ASID differential `memory 1` cache with 4 KiB sub-page precision
/// and cross-process shared-RO pinning.
///
/// # Safety Invariants
/// 1. **Zero Leakage**: At every quiescent point, `hw_active` is a strict subset of
///    `asids[current_pgd]`'s effective hardware mappings with identical `(mem0_off, prot)`
///    on every granule. When `current_pgd == None`, `hw_active` is empty.
/// 2. **4 KiB Strictest-Subpage Precision**: For every granule in `hw_active`, ALL
///    `gran / 4096` guest 4 KiB sub-pages in `asids[current_pgd]` are present, linearly
///    contiguous in `mem0`, and have permission `>= hw_active[va].prot`.
/// 3. **Shared RO Accuracy**: `shared_ro[(va_slot, mem0_off)]` equals the exact count
///    of cached ASIDs with `effective == Some((mem0_off, MMU_PROT_R))`, and `ro_shared`
///    is `true` iff `refcount >= 2`.
/// 4. **Reverse `mem0` Index**: `mem0_index[bucket]` contains every `(pgd, va_gran)`
///    whose layout references any 4 KiB page in `[bucket, bucket + gran)`.
#[derive(Debug)]
pub(crate) struct AsidMmuCache {
    granularity: u64,
    subpages_per_granule: usize,
    max_asids: usize,
    mode: SwitchMode,
    current_pgd: Option<u64>,
    lru_clock: u64,
    touch_clock: u64,
    /// Exact shadow of granules currently mapped in hardware `memory 1`.
    hw_active: BTreeMap<u64, SlotMapping>,
    /// Cached per-ASID mapping tables (`pgd -> AsidEntry`), bounded by `max_asids`.
    asids: BTreeMap<u64, AsidEntry>,
    /// Global refcounted index of read-only `(va_slot, mem0_off)` granules across ASIDs.
    shared_ro: BTreeMap<SharedRoKey, u32>,
    /// Reverse index `mem0_gran_bucket -> {(pgd, va_gran)}` for fast cross-ASID invalidation.
    mem0_index: BTreeMap<u64, BTreeSet<(u64, u64)>>,
    stats: AsidCacheStats,
}

impl AsidMmuCache {
    /// Create a new ASID cache with host hardware alias `granularity` (power of two in
    /// `4096..=65536`, e.g. 4096 Linux, 16384 Apple Silicon, 65536 Windows), maximum
    /// cached ASID slot count (`max_asids >= 1`), and [`SwitchMode`].
    pub(crate) fn new(granularity: u64, max_asids: usize, mode: SwitchMode) -> Self {
        assert!(
            granularity >= GUEST_PAGE_SIZE
                && granularity.is_power_of_two()
                && (granularity / GUEST_PAGE_SIZE) as usize <= MAX_SUBPAGES_PER_GRANULE,
            "granularity must be a power of two in 4096..=65536, got {granularity}"
        );
        assert!(max_asids > 0, "max_asids must be >= 1");
        Self {
            granularity,
            subpages_per_granule: (granularity / GUEST_PAGE_SIZE) as usize,
            max_asids,
            mode,
            current_pgd: None,
            lru_clock: 0,
            touch_clock: 0,
            hw_active: BTreeMap::new(),
            asids: BTreeMap::new(),
            shared_ro: BTreeMap::new(),
            mem0_index: BTreeMap::new(),
            stats: AsidCacheStats::default(),
        }
    }

    /// Create a cache with [`DEFAULT_ASID_SLOTS`] (16) slots and the given `mode`.
    pub(crate) fn with_default_slots(granularity: u64, mode: SwitchMode) -> Self {
        Self::new(granularity, DEFAULT_ASID_SLOTS, mode)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn granularity(&self) -> u64 {
        self.granularity
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn max_asids(&self) -> usize {
        self.max_asids
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn mode(&self) -> SwitchMode {
        self.mode
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn set_mode(&mut self, mode: SwitchMode) {
        self.mode = mode;
    }

    #[inline]
    pub(crate) fn current_pgd(&self) -> Option<u64> {
        self.current_pgd
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn cached_asid_count(&self) -> usize {
        self.asids.len()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn hw_active_count(&self) -> usize {
        self.hw_active.len()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn hw_active_slot(&self, va_slot: u64) -> Option<SlotMapping> {
        self.hw_active.get(&va_slot).copied()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn asid_slot_count(&self, pgd: u64) -> Option<usize> {
        self.asids.get(&pgd).map(|e| e.mappings.len())
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn asid_slot(&self, pgd: u64, va_slot: u64) -> Option<SlotMapping> {
        self.asids
            .get(&pgd)
            .and_then(|e| e.mappings.get(&va_slot))
            .and_then(AsidGranule::to_slot_mapping)
    }

    #[cfg(test)]
    pub(crate) fn asid_layout(&self, pgd: u64, va_slot: u64) -> Option<&GranuleLayout> {
        self.asids
            .get(&pgd)
            .and_then(|e| e.mappings.get(&va_slot))
            .map(|g| &g.layout)
    }

    #[allow(dead_code)]
    pub(crate) fn shared_ro_count(&self) -> usize {
        self.shared_ro.values().filter(|&&c| c >= 2).count()
    }

    #[allow(dead_code)]
    pub(crate) fn shared_ro_refcount(&self, va_slot: u64, mem0_off: u64) -> u32 {
        self.shared_ro
            .get(&SharedRoKey { va_slot, mem0_off })
            .copied()
            .unwrap_or(0)
    }

    #[allow(dead_code)]
    pub(crate) fn is_shared_ro(&self, va_slot: u64, mem0_off: u64) -> bool {
        self.shared_ro_refcount(va_slot, mem0_off) >= 2
    }

    #[inline]
    pub(crate) fn stats(&self) -> AsidCacheStats {
        self.stats
    }

    #[allow(dead_code)]
    pub(crate) fn reset_stats(&mut self) {
        self.stats = AsidCacheStats::default();
    }

    /// Ensure an active ASID exists (activating [`LEGACY_DEFAULT_PGD`] if none is active
    /// yet) so legacy guests that never issue `MMU_OP_SWITCH_ASID` work seamlessly.
    pub(crate) fn ensure_active_pgd(&mut self) -> u64 {
        if let Some(pgd) = self.current_pgd {
            return pgd;
        }
        self.lru_clock += 1;
        let tick = self.lru_clock;
        self.asids.entry(LEGACY_DEFAULT_PGD).or_insert(AsidEntry {
            lru_tick: tick,
            mappings: BTreeMap::new(),
        });
        self.current_pgd = Some(LEGACY_DEFAULT_PGD);
        LEGACY_DEFAULT_PGD
    }

    /// Synchronize an already-live hardware granule (e.g. mapped before the first
    /// `MMU_OP_SWITCH_ASID`) into the active ASID and `hw_active` shadow without
    /// issuing any OS syscall.
    pub(crate) fn seed_live_granule(&mut self, va_slot: u64, mem0_off: u64, prot: u32) {
        let gran = self.granularity;
        if (va_slot & (gran - 1)) != 0
            || (mem0_off & (gran - 1)) != 0
            || va_slot >= APERTURE_BYTES
            || (prot != MMU_PROT_R && prot != MMU_PROT_RW)
        {
            return;
        }
        let pgd = self.ensure_active_pgd();
        self.touch_clock += 1;
        let tick = self.touch_clock;
        let slot = self.set_asid_granule_layout(
            pgd,
            va_slot,
            GranuleLayout::Uniform { mem0_off, prot },
            tick,
        );
        if let Some(hw_slot) = slot {
            self.hw_active.insert(va_slot, hw_slot);
        }
    }

    /// Switch the active address space to `target_pgd` using the cache's configured
    /// [`SwitchMode`], applying the exact minimal hardware delta to `memory 1`.
    pub(crate) fn switch_asid<B: MmuOps>(&mut self, target_pgd: u64, backend: &mut B) -> SwitchReport {
        self.switch_asid_with_mode(target_pgd, None, backend)
    }

    /// Switch the active address space to `target_pgd` with an optional per-call
    /// [`SwitchMode`] override.
    ///
    /// Guarantees strict cross-process isolation: if any underlying OS `unmap` or
    /// `protect` fails, falls back to `backend.reset()` (fail-closed) so no stale
    /// mapping from the previous ASID can ever remain exposed.
    pub(crate) fn switch_asid_with_mode<B: MmuOps>(
        &mut self,
        target_pgd: u64,
        mode_override: Option<SwitchMode>,
        backend: &mut B,
    ) -> SwitchReport {
        let mode = mode_override.unwrap_or(self.mode);
        self.stats.switches += 1;
        let mut report = SwitchReport {
            target_pgd,
            ..SwitchReport::default()
        };

        // Fast path: switching to the already-active ASID is a 0-syscall no-op.
        if self.current_pgd == Some(target_pgd) && self.asids.contains_key(&target_pgd) {
            self.lru_clock += 1;
            if let Some(entry) = self.asids.get_mut(&target_pgd) {
                entry.lru_tick = self.lru_clock;
            }
            report.cache_hit = true;
            report.same_asid = true;
            report.kept_identical_granules = self.hw_active.len();
            report.kept_shared_ro_granules =
                self.hw_active.values().filter(|m| m.ro_shared).count();
            self.stats.same_asid_switches += 1;
            self.stats.cache_hits += 1;
            self.stats.kept_identical_granules += report.kept_identical_granules as u64;
            self.stats.kept_shared_ro_granules += report.kept_shared_ro_granules as u64;
            return report;
        }

        let cache_hit = self.asids.contains_key(&target_pgd);
        report.cache_hit = cache_hit;
        if cache_hit {
            self.stats.cache_hits += 1;
        } else {
            self.stats.cache_misses += 1;
            if self.asids.len() >= self.max_asids {
                self.evict_lru_victim(target_pgd);
            }
            self.asids.insert(
                target_pgd,
                AsidEntry {
                    lru_tick: 0,
                    mappings: BTreeMap::new(),
                },
            );
        }

        self.lru_clock += 1;
        if let Some(entry) = self.asids.get_mut(&target_pgd) {
            entry.lru_tick = self.lru_clock;
        }

        let target_map = &self.asids[&target_pgd].mappings;

        let mut to_unmap: Vec<u64> = Vec::new();
        let mut to_protect: Vec<(u64, SlotMapping)> = Vec::new();
        let mut candidate_remaps: Vec<(u64, SlotMapping, bool)> = Vec::new();

        // 1. Classify every granule currently live in `memory 1`.
        for (&va_slot, &hw_m) in &self.hw_active {
            match target_map.get(&va_slot).and_then(AsidGranule::to_slot_mapping) {
                Some(tgt_m) if tgt_m.mem0_off == hw_m.mem0_off && tgt_m.prot == hw_m.prot => {
                    // Exact match (e.g. shared RO `.text`/`.rodata`/vDSO): 0 OS syscalls!
                    report.kept_identical_granules += 1;
                    if tgt_m.ro_shared {
                        report.kept_shared_ro_granules += 1;
                    }
                }
                Some(tgt_m) if tgt_m.mem0_off == hw_m.mem0_off => {
                    // Same VA and same physical page, only protection differs: fast PROTECT.
                    to_protect.push((va_slot, tgt_m));
                }
                Some(tgt_m) => {
                    // Same VA, DIFFERENT physical page (private stack/heap collision).
                    match mode {
                        SwitchMode::EagerRemap { .. } => {
                            candidate_remaps.push((va_slot, tgt_m, true));
                        }
                        SwitchMode::LazyDemand => {
                            to_unmap.push(va_slot);
                        }
                    }
                }
                None => {
                    // Present in `memory 1` from previous ASID, absent (or mixed-subpage
                    // non-mappable) in `target_pgd`: MUST unmap immediately!
                    to_unmap.push(va_slot);
                }
            }
        }

        // 2. Collect `target_pgd`-only granules when in `EagerRemap` mode.
        if let SwitchMode::EagerRemap {
            max_proactive_remaps,
        } = mode
        {
            for (&va_slot, g_entry) in target_map {
                if !self.hw_active.contains_key(&va_slot)
                    && let Some(tgt_m) = g_entry.to_slot_mapping()
                {
                    candidate_remaps.push((va_slot, tgt_m, false));
                }
            }

            if let Some(limit) = max_proactive_remaps
                && candidate_remaps.len() > limit
            {
                candidate_remaps.sort_by(|a, b| {
                    b.1.ro_shared
                        .cmp(&a.1.ro_shared)
                        .then_with(|| b.1.last_touch.cmp(&a.1.last_touch))
                        .then_with(|| a.0.cmp(&b.0))
                });
                let dropped = candidate_remaps.split_off(limit);
                for (va_slot, _, overwrites_hw) in dropped {
                    if overwrites_hw {
                        to_unmap.push(va_slot);
                    }
                }
            }
            candidate_remaps.sort_by_key(|&(va, _, _)| va);
        }

        to_unmap.sort_unstable();
        to_protect.sort_by_key(|&(va, _)| va);

        // 3. Apply coalesced UNMAPs first so no stale mapping from previous ASID survives.
        let gran = self.granularity;
        if !to_unmap.is_empty() {
            let mut idx = 0;
            while idx < to_unmap.len() {
                let run_start = to_unmap[idx];
                let mut run_count = 1usize;
                while idx + run_count < to_unmap.len()
                    && to_unmap[idx + run_count] == run_start + (run_count as u64) * gran
                {
                    run_count += 1;
                }
                let run_len = (run_count as u64) * gran;
                let rc = backend.unmap(run_start, run_len);
                report.unmap_syscalls += 1;
                if rc == 1 {
                    for &va in &to_unmap[idx..idx + run_count] {
                        self.hw_active.remove(&va);
                    }
                    report.unmapped_granules += run_count;
                } else {
                    let _ = backend.reset();
                    report.reset_syscalls += 1;
                    self.hw_active.clear();
                    self.current_pgd = Some(target_pgd);
                    self.record_switch_stats(&report);
                    return report;
                }
                idx += run_count;
            }
        }

        // 4. Refresh `ro_shared` / `last_touch` metadata on kept identical slots.
        {
            let tgt_map = &self.asids[&target_pgd].mappings;
            for (&va_slot, hw_m) in &mut self.hw_active {
                if let Some(tgt_m) = tgt_map.get(&va_slot).and_then(AsidGranule::to_slot_mapping)
                    && tgt_m.mem0_off == hw_m.mem0_off
                    && tgt_m.prot == hw_m.prot
                {
                    *hw_m = tgt_m;
                }
            }
        }

        // 5. Apply coalesced in-place PROTECT updates.
        if !to_protect.is_empty() {
            let mut idx = 0;
            while idx < to_protect.len() {
                let (run_start, first_m) = to_protect[idx];
                let mut run_count = 1usize;
                while idx + run_count < to_protect.len() {
                    let (next_va, next_m) = to_protect[idx + run_count];
                    if next_va == run_start + (run_count as u64) * gran
                        && next_m.prot == first_m.prot
                    {
                        run_count += 1;
                    } else {
                        break;
                    }
                }
                let run_len = (run_count as u64) * gran;
                let rc = backend.protect(run_start, run_len, first_m.prot);
                report.protect_syscalls += 1;
                if rc == 1 {
                    for &(va, tgt_m) in &to_protect[idx..idx + run_count] {
                        self.hw_active.insert(va, tgt_m);
                    }
                    report.protected_granules += run_count;
                } else {
                    let urc = backend.unmap(run_start, run_len);
                    report.unmap_syscalls += 1;
                    if urc == 1 {
                        for &(va, _) in &to_protect[idx..idx + run_count] {
                            self.hw_active.remove(&va);
                        }
                        report.unmapped_granules += run_count;
                    } else {
                        let _ = backend.reset();
                        report.reset_syscalls += 1;
                        self.hw_active.clear();
                        self.current_pgd = Some(target_pgd);
                        self.record_switch_stats(&report);
                        return report;
                    }
                }
                idx += run_count;
            }
        }

        // 6. Apply coalesced proactive MAP runs in `EagerRemap` mode.
        if !candidate_remaps.is_empty() {
            let mut idx = 0;
            while idx < candidate_remaps.len() {
                let (run_va, first_m, _) = candidate_remaps[idx];
                let mut run_count = 1usize;
                while idx + run_count < candidate_remaps.len() {
                    let (next_va, next_m, _) = candidate_remaps[idx + run_count];
                    let off = (run_count as u64) * gran;
                    if next_va == run_va + off
                        && next_m.mem0_off == first_m.mem0_off + off
                        && next_m.prot == first_m.prot
                    {
                        run_count += 1;
                    } else {
                        break;
                    }
                }
                let run_len = (run_count as u64) * gran;
                let rc = backend.alias_map(run_va, first_m.mem0_off, run_len, first_m.prot);
                report.map_syscalls += 1;
                if rc == 1 {
                    for &(va, tgt_m, _) in &candidate_remaps[idx..idx + run_count] {
                        self.hw_active.insert(va, tgt_m);
                    }
                    report.remapped_granules += run_count;
                } else {
                    let any_overwrite = candidate_remaps[idx..idx + run_count]
                        .iter()
                        .any(|&(_, _, ow)| ow);
                    if any_overwrite {
                        let urc = backend.unmap(run_va, run_len);
                        report.unmap_syscalls += 1;
                        if urc == 1 {
                            for &(va, _, ow) in &candidate_remaps[idx..idx + run_count] {
                                if ow {
                                    self.hw_active.remove(&va);
                                    report.unmapped_granules += 1;
                                }
                            }
                        } else {
                            let _ = backend.reset();
                            report.reset_syscalls += 1;
                            self.hw_active.clear();
                            self.current_pgd = Some(target_pgd);
                            self.record_switch_stats(&report);
                            return report;
                        }
                    }
                }
                idx += run_count;
            }
        }

        self.current_pgd = Some(target_pgd);
        self.record_switch_stats(&report);
        report
    }

    /// Map `[guest_va, guest_va + len)` -> `[mem0_off, mem0_off + len)` with `prot`
    /// (`MMU_PROT_R` or `MMU_PROT_RW`) into the currently active ASID and `memory 1`.
    ///
    /// Supports both host-granule-aligned fast paths (16 KiB / 64 KiB) AND exact 4 KiB
    /// guest-page mappings (enforcing the strictest-subpage rule on partial or mixed
    /// host granules).
    ///
    /// Returns `1` on success, `0` on invalid alignment/range/prot, `-1` if no ASID is
    /// active, or `< 0` on OS error.
    pub(crate) fn map_range<B: MmuOps>(
        &mut self,
        guest_va: u64,
        mem0_off: u64,
        len: u64,
        prot: u32,
        backend: &mut B,
    ) -> i32 {
        let Some(pgd) = self.current_pgd else {
            return -1;
        };
        if !validate_4k_range(guest_va, len)
            || (mem0_off & (GUEST_PAGE_SIZE - 1)) != 0
            || mem0_off.checked_add(len).is_none()
            || (prot != MMU_PROT_R && prot != MMU_PROT_RW)
        {
            return 0;
        }

        let gran = self.granularity;
        let gran_mask = gran - 1;

        // Fast path: host-granule-aligned `guest_va`, `mem0_off`, and `len`.
        if (guest_va & gran_mask) == 0 && (mem0_off & gran_mask) == 0 && (len & gran_mask) == 0 {
            return self.map_aligned_granules(pgd, guest_va, mem0_off, len, prot, backend);
        }

        // Exact 4 KiB sub-page precision path on 16 KiB / 64 KiB hosts.
        self.map_4k_subpages(pgd, guest_va, mem0_off, len, prot, backend)
    }

    /// Unmap `[guest_va, guest_va + len)` from the currently active ASID and `memory 1`.
    ///
    /// Supports both host-granule-aligned ranges and 4 KiB sub-page unmaps (revoking
    /// any partially unmapped 16 KiB / 64 KiB host granule to `PROT_NONE` immediately
    /// under the strictest-subpage rule).
    pub(crate) fn unmap_range<B: MmuOps>(&mut self, guest_va: u64, len: u64, backend: &mut B) -> i32 {
        let Some(pgd) = self.current_pgd else {
            return -1;
        };
        if !validate_4k_range(guest_va, len) {
            return 0;
        }
        let gran_mask = self.granularity - 1;
        if (guest_va & gran_mask) == 0 && (len & gran_mask) == 0 {
            return self.invalidate_va_range(pgd, guest_va, len, backend);
        }
        self.unmap_4k_subpages(pgd, guest_va, len, backend)
    }

    /// Update hardware protection on `[guest_va, guest_va + len)` for the active ASID.
    ///
    /// Supports both host-granule-aligned ranges and 4 KiB sub-page `mprotect` (e.g.
    /// dynamic-linker RELRO or stack guard pages), enforcing the strictest-subpage rule
    /// on 16 KiB / 64 KiB host granules.
    pub(crate) fn protect_range<B: MmuOps>(
        &mut self,
        guest_va: u64,
        len: u64,
        prot: u32,
        backend: &mut B,
    ) -> i32 {
        let Some(pgd) = self.current_pgd else {
            return -1;
        };
        if !validate_4k_range(guest_va, len) || prot > MMU_PROT_RW {
            return 0;
        }
        if prot == MMU_PROT_NONE {
            return self.unmap_range(guest_va, len, backend);
        }

        let gran = self.granularity;
        let gran_mask = gran - 1;
        if (guest_va & gran_mask) == 0 && (len & gran_mask) == 0 {
            return self.protect_aligned_granules(pgd, guest_va, len, prot, backend);
        }
        self.protect_4k_subpages(pgd, guest_va, len, prot, backend)
    }

    /// Invalidate `[va, va + len)` (outward-aligned to `granularity`) in a specific
    /// `pgd` (e.g. `munmap`, `mremap`, PTE zap, `hwFlushRange`).
    ///
    /// - Removes matching granules from `asids[pgd]` and updates `shared_ro` / `mem0_index`.
    /// - If `pgd` is the currently active ASID, unmaps any live granules in `memory 1`
    ///   in coalesced runs (failing closed to `backend.reset()` on OS error).
    /// - If `pgd` is NOT active, leaves `memory 1` untouched (0 syscalls).
    pub(crate) fn invalidate_va_range<B: MmuOps>(
        &mut self,
        pgd: u64,
        va: u64,
        len: u64,
        backend: &mut B,
    ) -> i32 {
        if len == 0 || va >= APERTURE_BYTES {
            return 0;
        }
        let gran = self.granularity;
        let lo = align_down(va, gran);
        let hi_raw = va.saturating_add(len).min(APERTURE_BYTES);
        let hi = align_up(hi_raw, gran).unwrap_or(APERTURE_BYTES).min(APERTURE_BYTES);
        if hi <= lo {
            return 0;
        }

        self.stats.invalidations_va += 1;

        let keys: Vec<u64> = self
            .asids
            .get(&pgd)
            .map(|e| e.mappings.range(lo..hi).map(|(&k, _)| k).collect())
            .unwrap_or_default();

        for &va_slot in &keys {
            self.remove_asid_slot(pgd, va_slot);
            self.stats.invalidated_granules += 1;
        }

        if self.current_pgd == Some(pgd) {
            let hw_keys: Vec<u64> = self.hw_active.range(lo..hi).map(|(&k, _)| k).collect();
            return self.unmap_hw_slots(&hw_keys, backend);
        }

        1
    }

    /// Invalidate `[mem0_off, mem0_off + len)` across **ALL** cached ASIDs AND live
    /// `memory 1` (required on COW physical folio breaks, physical page free/reuse,
    /// and balloon `MMU_OP_DISCARD`).
    pub(crate) fn invalidate_mem0_range<B: MmuOps>(
        &mut self,
        mem0_off: u64,
        len: u64,
        backend: &mut B,
    ) -> i32 {
        if len == 0 {
            return 0;
        }
        let gran = self.granularity;
        let lo_gran = align_down(mem0_off, gran);
        let Some(end_raw) = mem0_off.checked_add(len) else {
            return 0;
        };
        let hi_gran = align_up(end_raw, gran).unwrap_or(u64::MAX);

        self.stats.invalidations_mem0 += 1;

        let mut affected: Vec<(u64, u64)> = Vec::new();
        for (_, pairs) in self.mem0_index.range(lo_gran..hi_gran) {
            affected.extend(pairs.iter().copied());
        }
        affected.sort_unstable();
        affected.dedup();

        let lo_4k = align_down(mem0_off, GUEST_PAGE_SIZE);
        let hi_4k = align_up(end_raw, GUEST_PAGE_SIZE).unwrap_or(u64::MAX);

        let mut hw_to_unmap: Vec<u64> = Vec::new();
        for (pgd, va_slot) in affected {
            let old_layout = self
                .asids
                .get(&pgd)
                .and_then(|e| e.mappings.get(&va_slot))
                .map(|g| g.layout.clone());
            let Some(layout) = old_layout else {
                continue;
            };

            match layout {
                GranuleLayout::Uniform { mem0_off: m0, .. } => {
                    // Check if `[m0, m0 + gran)` overlaps `[lo_4k, hi_4k)`.
                    if m0 < hi_4k && m0.saturating_add(gran) > lo_4k {
                        self.remove_asid_slot(pgd, va_slot);
                        self.stats.invalidated_granules += 1;
                        if self.current_pgd == Some(pgd) && self.hw_active.contains_key(&va_slot) {
                            hw_to_unmap.push(va_slot);
                        }
                    }
                }
                GranuleLayout::SubPages(mut subs) => {
                    let mut changed = false;
                    for slot in subs.iter_mut() {
                        if let Some(sp) = *slot
                            && sp.mem0_off < hi_4k
                            && sp.mem0_off.saturating_add(GUEST_PAGE_SIZE) > lo_4k
                        {
                            *slot = None;
                            changed = true;
                        }
                    }
                    if changed {
                        let mut new_layout = GranuleLayout::SubPages(subs);
                        let is_empty = new_layout.normalize_and_is_empty(gran);
                        self.stats.invalidated_granules += 1;
                        if is_empty {
                            self.remove_asid_slot(pgd, va_slot);
                            if self.current_pgd == Some(pgd) && self.hw_active.contains_key(&va_slot)
                            {
                                hw_to_unmap.push(va_slot);
                            }
                        } else {
                            self.touch_clock += 1;
                            let tick = self.touch_clock;
                            let new_eff =
                                self.set_asid_granule_layout(pgd, va_slot, new_layout, tick);
                            if self.current_pgd == Some(pgd)
                                && new_eff.is_none()
                                && self.hw_active.contains_key(&va_slot)
                            {
                                hw_to_unmap.push(va_slot);
                            }
                        }
                    }
                }
            }
        }

        if hw_to_unmap.is_empty() {
            return 1;
        }
        hw_to_unmap.sort_unstable();
        hw_to_unmap.dedup();
        self.unmap_hw_slots(&hw_to_unmap, backend)
    }

    /// Evict a process's ASID slot (e.g. Linux `exit_mmap` / process exit).
    pub(crate) fn evict_asid<B: MmuOps>(&mut self, pgd: u64, backend: &mut B) -> i32 {
        self.remove_asid_entry(pgd);
        if self.current_pgd == Some(pgd) {
            self.current_pgd = None;
            if !self.hw_active.is_empty() {
                let rc = backend.reset();
                self.hw_active.clear();
                return rc;
            }
        }
        1
    }

    /// Hard reset of `memory 1` and all cached ASID state (`MMU_OP_RESET`).
    pub(crate) fn reset_all<B: MmuOps>(&mut self, backend: &mut B) -> i32 {
        let rc = backend.reset();
        self.hw_active.clear();
        self.asids.clear();
        self.shared_ro.clear();
        self.mem0_index.clear();
        self.current_pgd = None;
        rc
    }

    /// Verify all internal data-structure, strictest-subpage, and zero-leakage
    /// isolation invariants.
    #[allow(dead_code)]
    pub(crate) fn verify_invariants(&self) -> Result<(), String> {
        let gran = self.granularity;
        let gran_mask = gran - 1;

        if self.asids.len() > self.max_asids {
            return Err(format!(
                "asids.len() {} exceeds max_asids {}",
                self.asids.len(),
                self.max_asids
            ));
        }

        // 1. Zero-leakage + strictest-subpage invariant on `hw_active`.
        match self.current_pgd {
            None => {
                if !self.hw_active.is_empty() {
                    return Err(format!(
                        "current_pgd is None but hw_active has {} slots",
                        self.hw_active.len()
                    ));
                }
            }
            Some(cur) => {
                let Some(entry) = self.asids.get(&cur) else {
                    return Err(format!("current_pgd {cur:#x} missing from asids map"));
                };
                for (&va, &hw_m) in &self.hw_active {
                    if (va & gran_mask) != 0 || va >= APERTURE_BYTES {
                        return Err(format!("unaligned/oob hw_active va {va:#x}"));
                    }
                    let Some(asid_g) = entry.mappings.get(&va) else {
                        return Err(format!(
                            "LEAK: hw_active va {va:#x} not present in current_pgd {cur:#x}"
                        ));
                    };
                    let Some((eff_m0, eff_prot)) = asid_g.layout.effective_hw_mapping(gran) else {
                        return Err(format!(
                            "SUBPAGE LEAK: hw_active va {va:#x} is mapped despite non-mappable subpages"
                        ));
                    };
                    if hw_m.mem0_off != eff_m0 || hw_m.prot != eff_prot {
                        return Err(format!(
                            "LEAK/MISMATCH at va {va:#x}: hw=({:#x}, {}) vs eff=({:#x}, {})",
                            hw_m.mem0_off, hw_m.prot, eff_m0, eff_prot
                        ));
                    }
                    if hw_m.ro_shared != asid_g.ro_shared {
                        return Err(format!(
                            "ro_shared mismatch at va {va:#x}: hw={} vs asid={}",
                            hw_m.ro_shared, asid_g.ro_shared
                        ));
                    }
                }
            }
        }

        // 2. Recompute expected `shared_ro` and `mem0_index` from scratch.
        let mut expected_ro: BTreeMap<SharedRoKey, u32> = BTreeMap::new();
        let mut expected_m0: BTreeMap<u64, BTreeSet<(u64, u64)>> = BTreeMap::new();

        for (&pgd, entry) in &self.asids {
            for (&va, g) in &entry.mappings {
                if (va & gran_mask) != 0 || va >= APERTURE_BYTES {
                    return Err(format!("unaligned/oob va {va:#x} in pgd {pgd:#x}"));
                }
                let recomputed_eff = g.layout.effective_hw_mapping(gran);
                if g.effective != recomputed_eff {
                    return Err(format!(
                        "cached effective mismatch at pgd {pgd:#x} va {va:#x}: cached={:?} recomputed={:?}",
                        g.effective, recomputed_eff
                    ));
                }
                let (buckets, n_buckets) = g.layout.mem0_buckets(gran);
                for &b in &buckets[..n_buckets] {
                    expected_m0.entry(b).or_default().insert((pgd, va));
                }
                if let Some((eff_m0, MMU_PROT_R)) = g.effective {
                    *expected_ro
                        .entry(SharedRoKey {
                            va_slot: va,
                            mem0_off: eff_m0,
                        })
                        .or_insert(0) += 1;
                }
            }
        }

        if self.shared_ro != expected_ro {
            return Err(format!(
                "shared_ro index mismatch: actual={:?} expected={:?}",
                self.shared_ro, expected_ro
            ));
        }
        if self.mem0_index != expected_m0 {
            return Err("mem0_index mismatch vs per-ASID tables".to_string());
        }

        // 3. Verify `ro_shared` flag on every granule of every ASID.
        for (&pgd, entry) in &self.asids {
            for (&va, g) in &entry.mappings {
                let expect_shared = match g.effective {
                    Some((eff_m0, MMU_PROT_R)) => {
                        expected_ro
                            .get(&SharedRoKey {
                                va_slot: va,
                                mem0_off: eff_m0,
                            })
                            .copied()
                            .unwrap_or(0)
                            >= 2
                    }
                    _ => false,
                };
                if g.ro_shared != expect_shared {
                    return Err(format!(
                        "ro_shared flag mismatch in pgd {pgd:#x} va {va:#x}: got {}, expected {expect_shared}",
                        g.ro_shared
                    ));
                }
            }
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Internal aligned & 4 KiB sub-page helpers
    // -----------------------------------------------------------------------

    fn map_aligned_granules<B: MmuOps>(
        &mut self,
        pgd: u64,
        guest_va: u64,
        mem0_off: u64,
        len: u64,
        prot: u32,
        backend: &mut B,
    ) -> i32 {
        let gran = self.granularity;
        let count = (len / gran) as usize;

        let mut all_identical = true;
        let mut all_same_pa = true;
        for i in 0..count {
            let off = (i as u64) * gran;
            let va = guest_va + off;
            let m0 = mem0_off + off;
            match self.hw_active.get(&va) {
                Some(hw_m) if hw_m.mem0_off == m0 && hw_m.prot == prot => {}
                Some(hw_m) if hw_m.mem0_off == m0 => {
                    all_identical = false;
                }
                _ => {
                    all_identical = false;
                    all_same_pa = false;
                    break;
                }
            }
        }

        if all_identical {
            self.stats.demand_map_skips += 1;
            self.touch_clock += 1;
            let tick = self.touch_clock;
            for i in 0..count {
                let off = (i as u64) * gran;
                let va = guest_va + off;
                let m0 = mem0_off + off;
                // Ensure ASID layout is also updated to Uniform (in case it previously held
                // mixed R+RW sub-pages whose effective prot happened to match R!).
                let needs_layout_update = self
                    .asids
                    .get(&pgd)
                    .and_then(|e| e.mappings.get(&va))
                    .is_none_or(|g| g.layout != GranuleLayout::Uniform { mem0_off: m0, prot });
                if needs_layout_update {
                    if let Some(slot) = self.set_asid_granule_layout(
                        pgd,
                        va,
                        GranuleLayout::Uniform { mem0_off: m0, prot },
                        tick,
                    ) {
                        self.hw_active.insert(va, slot);
                    }
                } else {
                    if let Some(hw_m) = self.hw_active.get_mut(&va) {
                        hw_m.last_touch = tick;
                    }
                    if let Some(entry) = self.asids.get_mut(&pgd)
                        && let Some(g) = entry.mappings.get_mut(&va)
                    {
                        g.last_touch = tick;
                    }
                }
            }
            return 1;
        }

        if all_same_pa {
            let rc = backend.protect(guest_va, len, prot);
            self.stats.demand_protect_syscalls += 1;
            if rc != 1 {
                return rc;
            }
            self.touch_clock += 1;
            let tick = self.touch_clock;
            for i in 0..count {
                let off = (i as u64) * gran;
                let va = guest_va + off;
                let m0 = mem0_off + off;
                if let Some(slot) = self.set_asid_granule_layout(
                    pgd,
                    va,
                    GranuleLayout::Uniform { mem0_off: m0, prot },
                    tick,
                ) {
                    self.hw_active.insert(va, slot);
                }
            }
            return 1;
        }

        let rc = backend.alias_map(guest_va, mem0_off, len, prot);
        self.stats.demand_map_syscalls += 1;
        if rc != 1 {
            return rc;
        }

        self.touch_clock += 1;
        let tick = self.touch_clock;
        for i in 0..count {
            let off = (i as u64) * gran;
            let va = guest_va + off;
            let m0 = mem0_off + off;
            if let Some(slot) = self.set_asid_granule_layout(
                pgd,
                va,
                GranuleLayout::Uniform { mem0_off: m0, prot },
                tick,
            ) {
                self.hw_active.insert(va, slot);
            }
        }
        1
    }

    fn map_4k_subpages<B: MmuOps>(
        &mut self,
        pgd: u64,
        guest_va: u64,
        mem0_off: u64,
        len: u64,
        prot: u32,
        backend: &mut B,
    ) -> i32 {
        let gran = self.granularity;
        let sub_count = self.subpages_per_granule;
        let va_end = guest_va + len;
        let first_gran = align_down(guest_va, gran);
        let last_gran = align_down(va_end - 1, gran);

        self.touch_clock += 1;
        let tick = self.touch_clock;

        let mut to_unmap: Vec<u64> = Vec::new();
        let mut to_protect: Vec<(u64, SlotMapping)> = Vec::new();
        let mut to_map: Vec<(u64, SlotMapping)> = Vec::new();

        let mut g_va = first_gran;
        while g_va <= last_gran {
            let mut layout = self
                .asids
                .get(&pgd)
                .and_then(|e| e.mappings.get(&g_va))
                .map(|g| g.layout.clone())
                .unwrap_or_else(|| GranuleLayout::SubPages(vec![None; sub_count].into_boxed_slice()));
            let was_uniform = matches!(layout, GranuleLayout::Uniform { .. });
            let subs = layout.ensure_subpages(sub_count);

            for (sub_i, slot) in subs.iter_mut().enumerate() {
                let page_va = g_va + (sub_i as u64) * GUEST_PAGE_SIZE;
                if page_va >= guest_va && page_va < va_end {
                    let page_m0 = mem0_off + (page_va - guest_va);
                    *slot = Some(SubPage4k {
                        mem0_off: page_m0,
                        prot,
                    });
                }
            }
            let _ = layout.normalize_and_is_empty(gran);
            if was_uniform && matches!(layout, GranuleLayout::SubPages(_)) {
                self.stats.subpage_splits += 1;
            }

            let new_slot = self.set_asid_granule_layout(pgd, g_va, layout, tick);
            let old_hw = self.hw_active.get(&g_va).copied();
            match (old_hw, new_slot) {
                (Some(hw), Some(ns)) if hw.mem0_off == ns.mem0_off && hw.prot == ns.prot => {
                    self.hw_active.insert(g_va, ns);
                }
                (Some(hw), Some(ns)) if hw.mem0_off == ns.mem0_off => {
                    if ns.prot < hw.prot {
                        self.stats.strictest_subpage_downgrades += 1;
                    }
                    to_protect.push((g_va, ns));
                }
                (_, Some(ns)) => {
                    to_map.push((g_va, ns));
                }
                (Some(_), None) => {
                    self.stats.strictest_subpage_revocations += 1;
                    to_unmap.push(g_va);
                }
                (None, None) => {}
            }

            match g_va.checked_add(gran) {
                Some(next) if next < APERTURE_BYTES => g_va = next,
                _ => break,
            }
        }

        self.apply_delta_ops(&to_unmap, &to_protect, &to_map, backend)
    }

    fn unmap_4k_subpages<B: MmuOps>(
        &mut self,
        pgd: u64,
        guest_va: u64,
        len: u64,
        backend: &mut B,
    ) -> i32 {
        let gran = self.granularity;
        let sub_count = self.subpages_per_granule;
        let va_end = guest_va + len;
        let first_gran = align_down(guest_va, gran);
        let last_gran = align_down(va_end - 1, gran);

        self.stats.invalidations_va += 1;
        self.touch_clock += 1;
        let tick = self.touch_clock;

        let mut hw_to_unmap: Vec<u64> = Vec::new();
        let mut g_va = first_gran;
        while g_va <= last_gran {
            let existing = self
                .asids
                .get(&pgd)
                .and_then(|e| e.mappings.get(&g_va))
                .map(|g| g.layout.clone());
            if let Some(mut layout) = existing {
                let was_uniform = matches!(layout, GranuleLayout::Uniform { .. });
                let subs = layout.ensure_subpages(sub_count);
                for (sub_i, slot) in subs.iter_mut().enumerate() {
                    let page_va = g_va + (sub_i as u64) * GUEST_PAGE_SIZE;
                    if page_va >= guest_va && page_va < va_end {
                        *slot = None;
                    }
                }
                let is_empty = layout.normalize_and_is_empty(gran);
                if was_uniform && !is_empty && matches!(layout, GranuleLayout::SubPages(_)) {
                    self.stats.subpage_splits += 1;
                }
                self.stats.invalidated_granules += 1;
                if is_empty {
                    self.remove_asid_slot(pgd, g_va);
                } else {
                    self.set_asid_granule_layout(pgd, g_va, layout, tick);
                }
                if self.hw_active.contains_key(&g_va) {
                    self.stats.strictest_subpage_revocations += 1;
                    hw_to_unmap.push(g_va);
                }
            }
            match g_va.checked_add(gran) {
                Some(next) if next < APERTURE_BYTES => g_va = next,
                _ => break,
            }
        }

        self.unmap_hw_slots(&hw_to_unmap, backend)
    }

    fn protect_aligned_granules<B: MmuOps>(
        &mut self,
        pgd: u64,
        guest_va: u64,
        len: u64,
        prot: u32,
        backend: &mut B,
    ) -> i32 {
        let gran = self.granularity;
        let count = (len / gran) as usize;

        // Require every granule in the range to be currently mapped in `asids[pgd]` (and live).
        let mut all_hw_match = true;
        for i in 0..count {
            let va = guest_va + (i as u64) * gran;
            let Some(hw_m) = self.hw_active.get(&va) else {
                return 0;
            };
            if hw_m.prot != prot {
                all_hw_match = false;
            }
        }

        if all_hw_match {
            self.stats.demand_protect_skips += 1;
            self.touch_clock += 1;
            let tick = self.touch_clock;
            for i in 0..count {
                let va = guest_va + (i as u64) * gran;
                let mem0_off = self.hw_active[&va].mem0_off;
                if let Some(slot) = self.set_asid_granule_layout(
                    pgd,
                    va,
                    GranuleLayout::Uniform { mem0_off, prot },
                    tick,
                ) {
                    self.hw_active.insert(va, slot);
                }
            }
            return 1;
        }

        let rc = backend.protect(guest_va, len, prot);
        self.stats.demand_protect_syscalls += 1;
        if rc != 1 {
            return rc;
        }

        self.touch_clock += 1;
        let tick = self.touch_clock;
        for i in 0..count {
            let va = guest_va + (i as u64) * gran;
            let mem0_off = self.hw_active[&va].mem0_off;
            if let Some(slot) = self.set_asid_granule_layout(
                pgd,
                va,
                GranuleLayout::Uniform { mem0_off, prot },
                tick,
            ) {
                self.hw_active.insert(va, slot);
            }
        }
        1
    }

    fn protect_4k_subpages<B: MmuOps>(
        &mut self,
        pgd: u64,
        guest_va: u64,
        len: u64,
        prot: u32,
        backend: &mut B,
    ) -> i32 {
        let gran = self.granularity;
        let sub_count = self.subpages_per_granule;
        let va_end = guest_va + len;
        let first_gran = align_down(guest_va, gran);
        let last_gran = align_down(va_end - 1, gran);

        // Pre-validate that every requested 4 KiB page is mapped in `asids[pgd]` (#216 P0-2).
        {
            let Some(entry) = self.asids.get(&pgd) else {
                return 0;
            };
            let mut g_va = first_gran;
            while g_va <= last_gran {
                let Some(g) = entry.mappings.get(&g_va) else {
                    return 0;
                };
                if let GranuleLayout::SubPages(ref subs) = g.layout {
                    for (sub_i, slot) in subs.iter().enumerate() {
                        let page_va = g_va + (sub_i as u64) * GUEST_PAGE_SIZE;
                        if page_va >= guest_va && page_va < va_end && slot.is_none() {
                            return 0;
                        }
                    }
                }
                match g_va.checked_add(gran) {
                    Some(next) if next < APERTURE_BYTES => g_va = next,
                    _ => break,
                }
            }
        }

        self.touch_clock += 1;
        let tick = self.touch_clock;

        let mut to_protect: Vec<(u64, SlotMapping)> = Vec::new();
        let mut to_map: Vec<(u64, SlotMapping)> = Vec::new();
        let mut to_unmap: Vec<u64> = Vec::new();

        let mut g_va = first_gran;
        while g_va <= last_gran {
            let mut layout = self.asids[&pgd].mappings[&g_va].layout.clone();
            let was_uniform = matches!(layout, GranuleLayout::Uniform { .. });
            let subs = layout.ensure_subpages(sub_count);
            for (sub_i, slot) in subs.iter_mut().enumerate() {
                let page_va = g_va + (sub_i as u64) * GUEST_PAGE_SIZE;
                if page_va >= guest_va && page_va < va_end
                    && let Some(sp) = slot.as_mut()
                {
                    sp.prot = prot;
                }
            }
            let _ = layout.normalize_and_is_empty(gran);
            if was_uniform && matches!(layout, GranuleLayout::SubPages(_)) {
                self.stats.subpage_splits += 1;
            }

            let new_slot = self.set_asid_granule_layout(pgd, g_va, layout, tick);
            let old_hw = self.hw_active.get(&g_va).copied();
            match (old_hw, new_slot) {
                (Some(hw), Some(ns)) if hw.mem0_off == ns.mem0_off && hw.prot == ns.prot => {
                    self.stats.demand_protect_skips += 1;
                    self.hw_active.insert(g_va, ns);
                }
                (Some(hw), Some(ns)) if hw.mem0_off == ns.mem0_off => {
                    if ns.prot < hw.prot {
                        self.stats.strictest_subpage_downgrades += 1;
                    }
                    to_protect.push((g_va, ns));
                }
                (_, Some(ns)) => {
                    to_map.push((g_va, ns));
                }
                (Some(_), None) => {
                    self.stats.strictest_subpage_revocations += 1;
                    to_unmap.push(g_va);
                }
                (None, None) => {}
            }

            match g_va.checked_add(gran) {
                Some(next) if next < APERTURE_BYTES => g_va = next,
                _ => break,
            }
        }

        self.apply_delta_ops(&to_unmap, &to_protect, &to_map, backend)
    }

    /// Coalesce and apply hardware unmap/protect/map deltas generated by 4 KiB sub-page ops.
    fn apply_delta_ops<B: MmuOps>(
        &mut self,
        to_unmap: &[u64],
        to_protect: &[(u64, SlotMapping)],
        to_map: &[(u64, SlotMapping)],
        backend: &mut B,
    ) -> i32 {
        let gran = self.granularity;

        if !to_unmap.is_empty() {
            let rc = self.unmap_hw_slots(to_unmap, backend);
            if rc != 1 {
                return rc;
            }
        }

        if !to_protect.is_empty() {
            let mut idx = 0;
            while idx < to_protect.len() {
                let (run_start, first_m) = to_protect[idx];
                let mut run_count = 1usize;
                while idx + run_count < to_protect.len() {
                    let (next_va, next_m) = to_protect[idx + run_count];
                    if next_va == run_start + (run_count as u64) * gran
                        && next_m.prot == first_m.prot
                    {
                        run_count += 1;
                    } else {
                        break;
                    }
                }
                let run_len = (run_count as u64) * gran;
                let rc = backend.protect(run_start, run_len, first_m.prot);
                self.stats.demand_protect_syscalls += 1;
                if rc != 1 {
                    let urc = backend.unmap(run_start, run_len);
                    if urc == 1 {
                        for &(va, _) in &to_protect[idx..idx + run_count] {
                            self.hw_active.remove(&va);
                        }
                    } else {
                        let _ = backend.reset();
                        self.hw_active.clear();
                    }
                    return rc;
                }
                for &(va, slot) in &to_protect[idx..idx + run_count] {
                    self.hw_active.insert(va, slot);
                }
                idx += run_count;
            }
        }

        if !to_map.is_empty() {
            let mut idx = 0;
            while idx < to_map.len() {
                let (run_va, first_m) = to_map[idx];
                let mut run_count = 1usize;
                while idx + run_count < to_map.len() {
                    let (next_va, next_m) = to_map[idx + run_count];
                    let off = (run_count as u64) * gran;
                    if next_va == run_va + off
                        && next_m.mem0_off == first_m.mem0_off + off
                        && next_m.prot == first_m.prot
                    {
                        run_count += 1;
                    } else {
                        break;
                    }
                }
                let run_len = (run_count as u64) * gran;
                let rc = backend.alias_map(run_va, first_m.mem0_off, run_len, first_m.prot);
                self.stats.demand_map_syscalls += 1;
                if rc != 1 {
                    return rc;
                }
                for &(va, slot) in &to_map[idx..idx + run_count] {
                    self.hw_active.insert(va, slot);
                }
                idx += run_count;
            }
        }

        1
    }

    fn record_switch_stats(&mut self, report: &SwitchReport) {
        self.stats.kept_identical_granules += report.kept_identical_granules as u64;
        self.stats.kept_shared_ro_granules += report.kept_shared_ro_granules as u64;
        self.stats.protected_granules += report.protected_granules as u64;
        self.stats.unmapped_granules += report.unmapped_granules as u64;
        self.stats.remapped_granules += report.remapped_granules as u64;
        self.stats.switch_unmap_syscalls += report.unmap_syscalls as u64;
        self.stats.switch_protect_syscalls += report.protect_syscalls as u64;
        self.stats.switch_map_syscalls += report.map_syscalls as u64;
        self.stats.switch_reset_syscalls += report.reset_syscalls as u64;
    }

    fn unmap_hw_slots<B: MmuOps>(&mut self, hw_keys: &[u64], backend: &mut B) -> i32 {
        if hw_keys.is_empty() {
            return 1;
        }
        let gran = self.granularity;
        let mut idx = 0;
        while idx < hw_keys.len() {
            let run_start = hw_keys[idx];
            let mut run_count = 1usize;
            while idx + run_count < hw_keys.len()
                && hw_keys[idx + run_count] == run_start + (run_count as u64) * gran
            {
                run_count += 1;
            }
            let run_len = (run_count as u64) * gran;
            let rc = backend.unmap(run_start, run_len);
            if rc != 1 {
                let _ = backend.reset();
                self.hw_active.clear();
                return rc;
            }
            for &va in &hw_keys[idx..idx + run_count] {
                self.hw_active.remove(&va);
            }
            idx += run_count;
        }
        1
    }

    fn set_asid_granule_layout(
        &mut self,
        pgd: u64,
        va_slot: u64,
        layout: GranuleLayout,
        last_touch: u64,
    ) -> Option<SlotMapping> {
        self.remove_asid_slot(pgd, va_slot);

        let gran = self.granularity;
        let effective = layout.effective_hw_mapping(gran);
        let (buckets, n_buckets) = layout.mem0_buckets(gran);
        for &bucket in &buckets[..n_buckets] {
            self.mem0_index
                .entry(bucket)
                .or_default()
                .insert((pgd, va_slot));
        }

        let ro_shared = if let Some((eff_m0, MMU_PROT_R)) = effective {
            let key = SharedRoKey {
                va_slot,
                mem0_off: eff_m0,
            };
            let count = self.shared_ro.entry(key).or_insert(0);
            *count += 1;
            let new_count = *count;
            if new_count == 2 {
                self.set_ro_shared_flag(va_slot, eff_m0, true);
            }
            new_count >= 2
        } else {
            false
        };

        let granule = AsidGranule {
            layout,
            effective,
            ro_shared,
            last_touch,
        };
        let slot = granule.to_slot_mapping();
        if let Some(entry) = self.asids.get_mut(&pgd) {
            entry.mappings.insert(va_slot, granule);
        }
        slot
    }

    fn remove_asid_slot(&mut self, pgd: u64, va_slot: u64) {
        let old = self
            .asids
            .get_mut(&pgd)
            .and_then(|entry| entry.mappings.remove(&va_slot));
        let Some(old) = old else {
            return;
        };

        let gran = self.granularity;
        let (buckets, n_buckets) = old.layout.mem0_buckets(gran);
        for &bucket in &buckets[..n_buckets] {
            if let Some(set) = self.mem0_index.get_mut(&bucket) {
                set.remove(&(pgd, va_slot));
                if set.is_empty() {
                    self.mem0_index.remove(&bucket);
                }
            }
        }

        if let Some((eff_m0, MMU_PROT_R)) = old.effective {
            let key = SharedRoKey {
                va_slot,
                mem0_off: eff_m0,
            };
            let new_count = if let Some(c) = self.shared_ro.get_mut(&key) {
                *c -= 1;
                *c
            } else {
                0
            };
            if new_count == 0 {
                self.shared_ro.remove(&key);
            } else if new_count == 1 {
                self.set_ro_shared_flag(va_slot, eff_m0, false);
            }
        }
    }

    fn set_ro_shared_flag(&mut self, va_slot: u64, mem0_off: u64, shared: bool) {
        let bucket = align_down(mem0_off, self.granularity);
        let owners: Vec<u64> = self
            .mem0_index
            .get(&bucket)
            .map(|pairs| {
                pairs
                    .iter()
                    .filter_map(|&(pgd, va)| if va == va_slot { Some(pgd) } else { None })
                    .collect()
            })
            .unwrap_or_default();

        for pgd in owners {
            if let Some(entry) = self.asids.get_mut(&pgd)
                && let Some(g) = entry.mappings.get_mut(&va_slot)
                && g.effective == Some((mem0_off, MMU_PROT_R))
            {
                g.ro_shared = shared;
            }
        }

        if let Some(hw_m) = self.hw_active.get_mut(&va_slot)
            && hw_m.mem0_off == mem0_off
            && hw_m.prot == MMU_PROT_R
        {
            hw_m.ro_shared = shared;
        }
    }

    fn remove_asid_entry(&mut self, pgd: u64) {
        let Some(entry) = self.asids.remove(&pgd) else {
            return;
        };
        let gran = self.granularity;
        for (va_slot, old) in entry.mappings {
            let (buckets, n_buckets) = old.layout.mem0_buckets(gran);
            for &bucket in &buckets[..n_buckets] {
                if let Some(set) = self.mem0_index.get_mut(&bucket) {
                    set.remove(&(pgd, va_slot));
                    if set.is_empty() {
                        self.mem0_index.remove(&bucket);
                    }
                }
            }
            if let Some((eff_m0, MMU_PROT_R)) = old.effective {
                let key = SharedRoKey {
                    va_slot,
                    mem0_off: eff_m0,
                };
                let new_count = if let Some(c) = self.shared_ro.get_mut(&key) {
                    *c -= 1;
                    *c
                } else {
                    0
                };
                if new_count == 0 {
                    self.shared_ro.remove(&key);
                } else if new_count == 1 {
                    self.set_ro_shared_flag(va_slot, eff_m0, false);
                }
            }
        }
    }

    fn evict_lru_victim(&mut self, exclude_pgd: u64) {
        let avoid_current = self.max_asids > 1;
        let victim = self
            .asids
            .iter()
            .filter(|&(&pgd, _)| {
                pgd != exclude_pgd && (!avoid_current || self.current_pgd != Some(pgd))
            })
            .min_by_key(|&(&pgd, e)| (e.lru_tick, pgd))
            .map(|(&pgd, _)| pgd);

        if let Some(v) = victim {
            self.remove_asid_entry(v);
            self.stats.asid_evictions += 1;
        }
    }
}

// ===========================================================================
// Multi-Aperture Window Reuse Router (Zero-Syscall Ping-Pong When RAM Permits)
// ===========================================================================

/// Host RAM / VA budget policy for multi-aperture `memory 1` window reuse.
#[allow(dead_code)]
pub(crate) struct ApertureBudget;

impl ApertureBudget {
    /// Choose the number of reusable 4 GiB `PROT_NONE` aperture windows based on host
    /// memory budget. Unmapped `PROT_NONE` reservations consume 0 physical RAM, but tight
    /// containers (`< 1 GiB`) stay strictly at `1` aperture to minimize VA/table overhead.
    #[allow(dead_code)]
    pub(crate) fn from_host_memory_bytes(host_mem_bytes: Option<u64>) -> usize {
        const GIB: u64 = 1024 * 1024 * 1024;
        match host_mem_bytes {
            Some(b) if b >= 4 * GIB => MAX_MULTI_APERTURES,
            Some(b) if b >= GIB => 2,
            _ => 1,
        }
    }
}

/// Per-switch report returned by [`MultiApertureRouter::switch_asid`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct MultiApertureSwitchReport {
    /// Selected aperture slot index (`0..aperture_count`).
    pub(crate) aperture_idx: usize,
    /// True when `target_pgd` was already pinned live in `aperture_idx` (0-syscall swap!).
    pub(crate) aperture_reuse_hit: bool,
    /// Underlying per-aperture delta switch report (all zeros on aperture reuse hit).
    pub(crate) switch_report: SwitchReport,
}

/// Coordinates `1..=MAX_MULTI_APERTURES` independent [`AsidMmuCache`] apertures,
/// turning hot `cmd1 <-> cmd2` ping-pong transitions into **0-syscall** aperture swaps
/// while broadcasting physical `mem0` COW / discard invalidations across all windows.
#[derive(Debug)]
#[allow(dead_code)]
pub(crate) struct MultiApertureRouter {
    apertures: Vec<AsidMmuCache>,
    aperture_lru: Vec<u64>,
    lru_clock: u64,
    active_aperture: usize,
    aperture_reuse_hits: u64,
    aperture_reassignments: u64,
}

#[allow(dead_code)]
impl MultiApertureRouter {
    /// Construct a router managing `num_apertures` (`1..=MAX_MULTI_APERTURES`) windows.
    pub(crate) fn new(
        num_apertures: usize,
        granularity: u64,
        asids_per_aperture: usize,
        mode: SwitchMode,
    ) -> Self {
        let count = num_apertures.clamp(1, MAX_MULTI_APERTURES);
        let apertures = (0..count)
            .map(|_| AsidMmuCache::new(granularity, asids_per_aperture, mode))
            .collect();
        Self {
            apertures,
            aperture_lru: vec![0; count],
            lru_clock: 0,
            active_aperture: 0,
            aperture_reuse_hits: 0,
            aperture_reassignments: 0,
        }
    }

    #[inline]
    pub(crate) fn aperture_count(&self) -> usize {
        self.apertures.len()
    }

    #[inline]
    pub(crate) fn active_aperture(&self) -> usize {
        self.active_aperture
    }

    #[inline]
    pub(crate) fn active_cache(&self) -> &AsidMmuCache {
        &self.apertures[self.active_aperture]
    }

    #[inline]
    pub(crate) fn active_cache_mut(&mut self) -> &mut AsidMmuCache {
        &mut self.apertures[self.active_aperture]
    }

    #[inline]
    pub(crate) fn aperture_reuse_hits(&self) -> u64 {
        self.aperture_reuse_hits
    }

    #[inline]
    pub(crate) fn aperture_reassignments(&self) -> u64 {
        self.aperture_reassignments
    }

    /// Switch to `target_pgd` across `backends` (`backends.len() == self.aperture_count()`).
    ///
    /// If `target_pgd` is already live as the active ASID of any aperture `i`, swaps
    /// `active_aperture = i` in **0 OS syscalls**! Otherwise selects an empty or LRU
    /// aperture and performs a minimal-diff [`AsidMmuCache::switch_asid`].
    pub(crate) fn switch_asid<B: MmuOps>(
        &mut self,
        target_pgd: u64,
        backends: &mut [B],
    ) -> MultiApertureSwitchReport {
        assert_eq!(backends.len(), self.apertures.len());
        self.lru_clock += 1;
        let tick = self.lru_clock;

        // 1. Check if `target_pgd` is ALREADY active in ANY aperture -> 0 OS syscalls!
        if let Some(idx) = self
            .apertures
            .iter()
            .position(|a| a.current_pgd() == Some(target_pgd))
        {
            self.active_aperture = idx;
            self.aperture_lru[idx] = tick;
            self.aperture_reuse_hits += 1;
            let report = self.apertures[idx].switch_asid(target_pgd, &mut backends[idx]);
            return MultiApertureSwitchReport {
                aperture_idx: idx,
                aperture_reuse_hit: true,
                switch_report: report,
            };
        }

        // 2. Otherwise prefer: (a) an aperture that already caches `target_pgd` warm,
        //    (b) an unused aperture (`current_pgd == None`), or (c) LRU aperture.
        let chosen = if let Some(idx) = self
            .apertures
            .iter()
            .position(|a| a.asid_slot_count(target_pgd).is_some())
        {
            idx
        } else if let Some(idx) = self.apertures.iter().position(|a| a.current_pgd().is_none()) {
            idx
        } else {
            self.aperture_lru
                .iter()
                .enumerate()
                .min_by_key(|&(i, &t)| (t, i))
                .map(|(i, _)| i)
                .unwrap_or(0)
        };

        self.active_aperture = chosen;
        self.aperture_lru[chosen] = tick;
        self.aperture_reassignments += 1;
        let report = self.apertures[chosen].switch_asid(target_pgd, &mut backends[chosen]);
        MultiApertureSwitchReport {
            aperture_idx: chosen,
            aperture_reuse_hit: false,
            switch_report: report,
        }
    }

    /// Broadcast physical `mem0` invalidation (COW break / balloon discard) across ALL
    /// apertures so zero stale physical aliases survive in inactive windows.
    pub(crate) fn invalidate_mem0_range<B: MmuOps>(
        &mut self,
        mem0_off: u64,
        len: u64,
        backends: &mut [B],
    ) -> i32 {
        assert_eq!(backends.len(), self.apertures.len());
        let mut final_rc = 1;
        for (ap, backend) in self.apertures.iter_mut().zip(backends.iter_mut()) {
            let rc = ap.invalidate_mem0_range(mem0_off, len, backend);
            if rc != 1 && final_rc == 1 {
                final_rc = rc;
            }
        }
        final_rc
    }

    /// Evict `pgd` from all apertures (`exit_mmap`).
    pub(crate) fn evict_asid<B: MmuOps>(&mut self, pgd: u64, backends: &mut [B]) -> i32 {
        assert_eq!(backends.len(), self.apertures.len());
        let mut final_rc = 1;
        for (ap, backend) in self.apertures.iter_mut().zip(backends.iter_mut()) {
            let rc = ap.evict_asid(pgd, backend);
            if rc != 1 && final_rc == 1 {
                final_rc = rc;
            }
        }
        final_rc
    }

    /// Hard-reset all apertures.
    pub(crate) fn reset_all<B: MmuOps>(&mut self, backends: &mut [B]) -> i32 {
        assert_eq!(backends.len(), self.apertures.len());
        let mut final_rc = 1;
        for (ap, backend) in self.apertures.iter_mut().zip(backends.iter_mut()) {
            let rc = ap.reset_all(backend);
            if rc != 1 && final_rc == 1 {
                final_rc = rc;
            }
        }
        self.active_aperture = 0;
        self.aperture_lru.fill(0);
        final_rc
    }
}

// ===========================================================================
// Coalesced Batched `mmap`/`munmap`/`mprotect` Shootdown Engine
// ===========================================================================

/// Fixed 32-byte little-endian wire descriptor for `MMU_OP_BATCH` (`op = 7`).
///
/// Layout (zero padding, naturally aligned):
/// - `[0..4]`:   `op` (`MMU_OP_MAP=1`, `MMU_OP_UNMAP=2`, `MMU_OP_PROTECT=3`, `MMU_OP_DISCARD=5`)
/// - `[4..8]`:   `prot` (`MMU_PROT_NONE=0`, `MMU_PROT_R=1`, `MMU_PROT_RW=2`)
/// - `[8..16]`:  `guest_va`
/// - `[16..24]`: `mem0_off`
/// - `[24..32]`: `len`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct MmuBatchEntry {
    pub(crate) op: u32,
    pub(crate) prot: u32,
    pub(crate) guest_va: u64,
    pub(crate) mem0_off: u64,
    pub(crate) len: u64,
}

impl MmuBatchEntry {
    pub(crate) const SIZE: usize = 32;

    #[inline]
    pub(crate) fn from_le_bytes(buf: &[u8; Self::SIZE]) -> Self {
        Self {
            op: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            prot: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            guest_va: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            mem0_off: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
            len: u64::from_le_bytes([
                buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
            ]),
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.prot.to_le_bytes());
        out[8..16].copy_from_slice(&self.guest_va.to_le_bytes());
        out[16..24].copy_from_slice(&self.mem0_off.to_le_bytes());
        out[24..32].copy_from_slice(&self.len.to_le_bytes());
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Map { mem0_off: u64, prot: u32 },
    Unmap,
    Protect { prot: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingInterval {
    len: u64,
    kind: PendingKind,
}

impl PendingInterval {
    #[inline]
    fn subslice(self, offset: u64, new_len: u64) -> Self {
        let kind = match self.kind {
            PendingKind::Map { mem0_off, prot } => PendingKind::Map {
                mem0_off: mem0_off.saturating_add(offset),
                prot,
            },
            PendingKind::Unmap => PendingKind::Unmap,
            PendingKind::Protect { prot } => PendingKind::Protect { prot },
        };
        Self { len: new_len, kind }
    }

    #[inline]
    fn can_coalesce_with(self, self_va: u64, next_va: u64, next: Self) -> bool {
        if self_va.checked_add(self.len) != Some(next_va) {
            return false;
        }
        match (self.kind, next.kind) {
            (
                PendingKind::Map {
                    mem0_off: m1,
                    prot: p1,
                },
                PendingKind::Map {
                    mem0_off: m2,
                    prot: p2,
                },
            ) => p1 == p2 && m1.checked_add(self.len) == Some(m2),
            (PendingKind::Unmap, PendingKind::Unmap) => true,
            (PendingKind::Protect { prot: p1 }, PendingKind::Protect { prot: p2 }) => p1 == p2,
            _ => false,
        }
    }
}

/// Summary returned by [`CoalescedMmuBatcher::flush_into_cache`] /
/// [`CoalescedMmuBatcher::flush_direct`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BatchFlushReport {
    /// `1` on full success, `0` on invalid op, `< 0` on OS error.
    pub(crate) rc: i32,
    /// Number of enqueued logical guest ops drained by this flush.
    pub(crate) ops_flushed: usize,
    /// Number of coalesced `unmap` calls emitted.
    pub(crate) emitted_unmaps: usize,
    /// Number of coalesced `protect` calls emitted.
    pub(crate) emitted_protects: usize,
    /// Number of coalesced `map` calls emitted.
    pub(crate) emitted_maps: usize,
}

impl BatchFlushReport {
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn total_emitted(&self) -> usize {
        self.emitted_unmaps + self.emitted_protects + self.emitted_maps
    }
}

/// Cumulative coalescing statistics for [`CoalescedMmuBatcher`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BatcherStats {
    pub(crate) enqueued_ops: u64,
    pub(crate) coalesced_merges: u64,
    pub(crate) superseded_ops: u64,
    pub(crate) flushes: u64,
    pub(crate) emitted_unmaps: u64,
    pub(crate) emitted_protects: u64,
    pub(crate) emitted_maps: u64,
}

impl BatcherStats {
    #[inline]
    pub(crate) fn total_emitted(&self) -> u64 {
        self.emitted_unmaps + self.emitted_protects + self.emitted_maps
    }

    /// Percentage reduction from logical enqueued ops to coalesced emitted ops.
    #[allow(dead_code)]
    pub(crate) fn reduction_pct(&self) -> f64 {
        if self.enqueued_ops == 0 {
            return 0.0;
        }
        100.0 * (1.0 - (self.total_emitted() as f64) / (self.enqueued_ops as f64))
    }
}

/// Coalesces adjacent 4 KiB / 16 KiB / 64 KiB `map`, `unmap`, and `protect` operations
/// (ascending, descending, or out-of-order) into minimal contiguous OS syscalls,
/// folding overlapping superseding operations before deterministic flush.
#[derive(Debug, Default)]
pub(crate) struct CoalescedMmuBatcher {
    /// Strictly disjoint, maximally coalesced pending intervals keyed by `start_va`.
    pending: BTreeMap<u64, PendingInterval>,
    queued_ops: usize,
    stats: BatcherStats,
}

impl CoalescedMmuBatcher {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn pending_intervals(&self) -> usize {
        self.pending.len()
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn queued_ops(&self) -> usize {
        self.queued_ops
    }

    #[inline]
    pub(crate) fn stats(&self) -> BatcherStats {
        self.stats
    }

    #[allow(dead_code)]
    pub(crate) fn reset_stats(&mut self) {
        self.stats = BatcherStats::default();
    }

    /// Discard all queued ops (e.g. immediately before a full `MMU_OP_RESET`).
    pub(crate) fn clear(&mut self) {
        self.pending.clear();
        self.queued_ops = 0;
    }

    /// Enqueue a `MAP` operation (`[guest_va, guest_va + len) -> [mem0_off, mem0_off + len)`).
    /// Returns `1` if accepted, `0` on invalid alignment/range/prot.
    pub(crate) fn enqueue_map(&mut self, guest_va: u64, mem0_off: u64, len: u64, prot: u32) -> i32 {
        if !validate_4k_range(guest_va, len)
            || (mem0_off & (GUEST_PAGE_SIZE - 1)) != 0
            || mem0_off.checked_add(len).is_none()
            || (prot != MMU_PROT_R && prot != MMU_PROT_RW)
        {
            return 0;
        }
        self.stats.enqueued_ops += 1;
        self.queued_ops += 1;
        self.insert_coalesced(
            guest_va,
            PendingInterval {
                len,
                kind: PendingKind::Map { mem0_off, prot },
            },
        );
        1
    }

    /// Enqueue an `UNMAP` operation on `[guest_va, guest_va + len)`.
    /// Returns `1` if accepted, `0` on invalid alignment/range.
    pub(crate) fn enqueue_unmap(&mut self, guest_va: u64, len: u64) -> i32 {
        if !validate_4k_range(guest_va, len) {
            return 0;
        }
        self.stats.enqueued_ops += 1;
        self.queued_ops += 1;
        self.insert_coalesced(
            guest_va,
            PendingInterval {
                len,
                kind: PendingKind::Unmap,
            },
        );
        1
    }

    /// Enqueue a `PROTECT` operation on `[guest_va, guest_va + len)`.
    ///
    /// Semantic folding rules (preserving exact program-order semantics):
    /// - Protecting a range that already has a pending `Unmap` is rejected with `0`
    ///   (security invariant `#216 P0-2`: never `mprotect` an unmapped region).
    /// - Protecting a range that has a pending `Map { mem0_off, .. }` with `R`/`RW`
    ///   folds into `Map { mem0_off, prot }` (eliminating the redundant `mprotect`!).
    /// - Protecting a range with `MMU_PROT_NONE` turns pending `Map` sub-ranges into
    ///   `Unmap` and updates remaining sub-ranges to `Protect { prot: MMU_PROT_NONE }`.
    pub(crate) fn enqueue_protect(&mut self, guest_va: u64, len: u64, prot: u32) -> i32 {
        if !validate_4k_range(guest_va, len) || prot > MMU_PROT_RW {
            return 0;
        }
        let end = guest_va + len;

        // Reject if any sub-range was explicitly unmapped earlier in this batch.
        if self.overlaps_unmap(guest_va, end) {
            return 0;
        }

        self.stats.enqueued_ops += 1;
        self.queued_ops += 1;

        // Collect sub-slices overlapping `[guest_va, end)` so pending `Map` intervals keep
        // their `mem0_off` while updating `prot`, and unqueued gaps become `Protect { prot }`.
        let mut updates: Vec<(u64, PendingInterval)> = Vec::new();
        let mut cur = guest_va;

        while cur < end {
            if let Some((&k, &iv)) = self.pending.range(..=cur).next_back()
                && k.saturating_add(iv.len) > cur
            {
                let k_end = k.saturating_add(iv.len);
                let seg_end = k_end.min(end);
                let seg_len = seg_end - cur;
                let folded = match iv.kind {
                    PendingKind::Map { mem0_off, .. } => {
                        let off = cur - k;
                        if prot == MMU_PROT_NONE {
                            PendingInterval {
                                len: seg_len,
                                kind: PendingKind::Unmap,
                            }
                        } else {
                            PendingInterval {
                                len: seg_len,
                                kind: PendingKind::Map {
                                    mem0_off: mem0_off + off,
                                    prot,
                                },
                            }
                        }
                    }
                    PendingKind::Protect { .. } => PendingInterval {
                        len: seg_len,
                        kind: PendingKind::Protect { prot },
                    },
                    PendingKind::Unmap => unreachable!("checked above"),
                };
                updates.push((cur, folded));
                cur = seg_end;
                continue;
            }

            let next_start = self
                .pending
                .range(cur..end)
                .next()
                .map(|(&k, _)| k)
                .unwrap_or(end);
            let gap_len = next_start - cur;
            updates.push((
                cur,
                PendingInterval {
                    len: gap_len,
                    kind: PendingKind::Protect { prot },
                },
            ));
            cur = next_start;
        }

        for (va, iv) in updates {
            self.insert_coalesced(va, iv);
        }
        1
    }

    /// Enqueue a single wire [`MmuBatchEntry`] (`MAP`, `UNMAP`, or `PROTECT`).
    pub(crate) fn enqueue_entry(&mut self, entry: MmuBatchEntry) -> i32 {
        match entry.op {
            MMU_OP_MAP => self.enqueue_map(entry.guest_va, entry.mem0_off, entry.len, entry.prot),
            MMU_OP_UNMAP => self.enqueue_unmap(entry.guest_va, entry.len),
            MMU_OP_PROTECT => self.enqueue_protect(entry.guest_va, entry.len, entry.prot),
            _ => 0,
        }
    }

    /// Flush all coalesced pending operations deterministically through `cache` + `backend`.
    ///
    /// Because all pending intervals are strictly VA-disjoint (any overlapping later op
    /// already folded/superseded earlier ops), emitting `Unmap` -> `Protect` -> `Map` is
    /// 100% semantically exact and eliminates cross-interval hazards.
    pub(crate) fn flush_into_cache<B: MmuOps>(
        &mut self,
        cache: &mut AsidMmuCache,
        backend: &mut B,
    ) -> BatchFlushReport {
        if self.pending.is_empty() {
            return BatchFlushReport {
                rc: 1,
                ..BatchFlushReport::default()
            };
        }

        let ops_flushed = self.queued_ops;
        self.queued_ops = 0;
        let drained = std::mem::take(&mut self.pending);
        self.stats.flushes += 1;

        let mut unmaps: Vec<(u64, u64)> = Vec::new();
        let mut protects: Vec<(u64, u64, u32)> = Vec::new();
        let mut maps: Vec<(u64, u64, u64, u32)> = Vec::new();

        for (va, iv) in drained {
            match iv.kind {
                PendingKind::Unmap => unmaps.push((va, iv.len)),
                PendingKind::Protect { prot } => protects.push((va, iv.len, prot)),
                PendingKind::Map { mem0_off, prot } => maps.push((va, mem0_off, iv.len, prot)),
            }
        }

        let mut report = BatchFlushReport {
            rc: 1,
            ops_flushed,
            ..BatchFlushReport::default()
        };

        for (va, len) in unmaps {
            let rc = cache.unmap_range(va, len, backend);
            report.emitted_unmaps += 1;
            self.stats.emitted_unmaps += 1;
            if rc != 1 {
                report.rc = rc;
                return report;
            }
        }

        for (va, len, prot) in protects {
            let rc = cache.protect_range(va, len, prot, backend);
            report.emitted_protects += 1;
            self.stats.emitted_protects += 1;
            if rc != 1 {
                report.rc = rc;
                return report;
            }
        }

        for (va, mem0_off, len, prot) in maps {
            let rc = cache.map_range(va, mem0_off, len, prot, backend);
            report.emitted_maps += 1;
            self.stats.emitted_maps += 1;
            if rc != 1 {
                report.rc = rc;
                return report;
            }
        }

        report
    }

    /// Flush all coalesced pending operations directly into a low-level [`MmuOps`] backend
    /// (for non-ASID direct callers).
    #[allow(dead_code)]
    pub(crate) fn flush_direct<B: MmuOps>(&mut self, backend: &mut B) -> BatchFlushReport {
        if self.pending.is_empty() {
            return BatchFlushReport {
                rc: 1,
                ..BatchFlushReport::default()
            };
        }

        let ops_flushed = self.queued_ops;
        self.queued_ops = 0;
        let drained = std::mem::take(&mut self.pending);
        self.stats.flushes += 1;

        let mut unmaps: Vec<(u64, u64)> = Vec::new();
        let mut protects: Vec<(u64, u64, u32)> = Vec::new();
        let mut maps: Vec<(u64, u64, u64, u32)> = Vec::new();

        for (va, iv) in drained {
            match iv.kind {
                PendingKind::Unmap => unmaps.push((va, iv.len)),
                PendingKind::Protect { prot } => protects.push((va, iv.len, prot)),
                PendingKind::Map { mem0_off, prot } => maps.push((va, mem0_off, iv.len, prot)),
            }
        }

        let mut report = BatchFlushReport {
            rc: 1,
            ops_flushed,
            ..BatchFlushReport::default()
        };

        for (va, len) in unmaps {
            let rc = backend.unmap(va, len);
            report.emitted_unmaps += 1;
            self.stats.emitted_unmaps += 1;
            if rc != 1 {
                report.rc = rc;
                return report;
            }
        }

        for (va, len, prot) in protects {
            let rc = backend.protect(va, len, prot);
            report.emitted_protects += 1;
            self.stats.emitted_protects += 1;
            if rc != 1 {
                report.rc = rc;
                return report;
            }
        }

        for (va, mem0_off, len, prot) in maps {
            let rc = backend.alias_map(va, mem0_off, len, prot);
            report.emitted_maps += 1;
            self.stats.emitted_maps += 1;
            if rc != 1 {
                report.rc = rc;
                return report;
            }
        }

        report
    }

    fn overlaps_unmap(&self, start: u64, end: u64) -> bool {
        if let Some((&k, &iv)) = self.pending.range(..start).next_back()
            && k.saturating_add(iv.len) > start
            && matches!(iv.kind, PendingKind::Unmap)
        {
            return true;
        }
        self.pending
            .range(start..end)
            .any(|(_, iv)| matches!(iv.kind, PendingKind::Unmap))
    }

    fn remove_range(&mut self, start: u64, len: u64) -> bool {
        if len == 0 {
            return false;
        }
        let end = start.saturating_add(len);
        let mut overlapped = false;

        if let Some((&k, &iv)) = self.pending.range(..start).next_back() {
            let k_end = k.saturating_add(iv.len);
            if k_end > start {
                overlapped = true;
                self.pending.insert(k, iv.subslice(0, start - k));
                if k_end > end {
                    let right_off = end - k;
                    self.pending.insert(end, iv.subslice(right_off, k_end - end));
                    return true;
                }
            }
        }

        let keys: Vec<u64> = self.pending.range(start..end).map(|(&k, _)| k).collect();
        for k in keys {
            overlapped = true;
            if let Some(iv) = self.pending.remove(&k) {
                let k_end = k.saturating_add(iv.len);
                if k_end > end {
                    let right_off = end - k;
                    self.pending.insert(end, iv.subslice(right_off, k_end - end));
                }
            }
        }
        overlapped
    }

    fn insert_coalesced(&mut self, start: u64, iv: PendingInterval) {
        if iv.len == 0 {
            return;
        }
        if self.remove_range(start, iv.len) {
            self.stats.superseded_ops += 1;
        }

        let mut cur_start = start;
        let mut cur = iv;

        if let Some((&prev_va, &prev_iv)) = self.pending.range(..cur_start).next_back()
            && prev_iv.can_coalesce_with(prev_va, cur_start, cur)
        {
            self.pending.remove(&prev_va);
            cur_start = prev_va;
            cur = PendingInterval {
                len: prev_iv.len + cur.len,
                kind: prev_iv.kind,
            };
            self.stats.coalesced_merges += 1;
        }

        let cur_end = cur_start.saturating_add(cur.len);
        if let Some(&next_iv) = self.pending.get(&cur_end)
            && cur.can_coalesce_with(cur_start, cur_end, next_iv)
        {
            self.pending.remove(&cur_end);
            cur.len += next_iv.len;
            self.stats.coalesced_merges += 1;
        }

        self.pending.insert(cur_start, cur);
    }
}

#[inline]
fn validate_4k_range(va: u64, len: u64) -> bool {
    let mask = GUEST_PAGE_SIZE - 1;
    if len == 0 || (va & mask) != 0 || (len & mask) != 0 {
        return false;
    }
    matches!(va.checked_add(len), Some(end) if end <= APERTURE_BYTES)
}

#[inline]
fn align_down(v: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    v & !(align - 1)
}

#[inline]
fn align_up(v: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    v.checked_add(align - 1).map(|x| x & !(align - 1))
}

// ===========================================================================
// Standalone Unit Tests, Fuzzers & Microbenchmarks
// ===========================================================================
#[cfg(test)]
mod tests {
    use super::*;

    /// Full physical-memory-backed mock of `memory 0` + `memory 1` hardware MMU.
    struct MockHwMmu {
        gran: u64,
        mem0: Vec<u8>,
        /// Live `memory 1` page table: `va_slot -> (mem0_off, prot)`.
        mem1: BTreeMap<u64, (u64, u32)>,
        map_calls: u64,
        unmap_calls: u64,
        protect_calls: u64,
        reset_calls: u64,
        mapped_granules: u64,
        unmapped_granules: u64,
        protected_granules: u64,
        reset_cleared_granules: u64,
        fail_next_map: bool,
        fail_next_unmap: bool,
        fail_next_protect: bool,
    }

    impl MockHwMmu {
        fn new(gran: u64, mem0_granules: usize) -> Self {
            Self {
                gran,
                mem0: vec![0u8; mem0_granules * gran as usize],
                mem1: BTreeMap::new(),
                map_calls: 0,
                unmap_calls: 0,
                protect_calls: 0,
                reset_calls: 0,
                mapped_granules: 0,
                unmapped_granules: 0,
                protected_granules: 0,
                reset_cleared_granules: 0,
                fail_next_map: false,
                fail_next_unmap: false,
                fail_next_protect: false,
            }
        }

        fn total_syscalls(&self) -> u64 {
            self.map_calls + self.unmap_calls + self.protect_calls + self.reset_calls
        }

        fn reset_counters(&mut self) {
            self.map_calls = 0;
            self.unmap_calls = 0;
            self.protect_calls = 0;
            self.reset_calls = 0;
            self.mapped_granules = 0;
            self.unmapped_granules = 0;
            self.protected_granules = 0;
            self.reset_cleared_granules = 0;
        }

        fn stamp_mem0_u64(&mut self, mem0_off: u64, val: u64) {
            let off = mem0_off as usize;
            self.mem0[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }

        fn read_va_u64(&self, guest_va: u64) -> Result<u64, &'static str> {
            let va_slot = align_down(guest_va, self.gran);
            let in_slot = (guest_va - va_slot) as usize;
            let &(mem0_off, prot) = self.mem1.get(&va_slot).ok_or("SIGSEGV: unmapped")?;
            if prot < MMU_PROT_R {
                return Err("SIGSEGV: PROT_NONE");
            }
            let off = mem0_off as usize + in_slot;
            Ok(u64::from_le_bytes(
                self.mem0[off..off + 8].try_into().unwrap(),
            ))
        }

        fn write_va_u64(&mut self, guest_va: u64, val: u64) -> Result<(), &'static str> {
            let va_slot = align_down(guest_va, self.gran);
            let in_slot = (guest_va - va_slot) as usize;
            let &(mem0_off, prot) = self.mem1.get(&va_slot).ok_or("SIGSEGV: unmapped")?;
            if prot != MMU_PROT_RW {
                return Err("SIGSEGV: write to read-only page");
            }
            let off = mem0_off as usize + in_slot;
            self.mem0[off..off + 8].copy_from_slice(&val.to_le_bytes());
            Ok(())
        }
    }

    impl MmuOps for MockHwMmu {
        fn alias_map(&mut self, guest_va: u64, mem0_off: u64, len: u64, prot: u32) -> i32 {
            self.map_calls += 1;
            if self.fail_next_map {
                self.fail_next_map = false;
                return -1;
            }
            let mask = self.gran - 1;
            if len == 0
                || (guest_va & mask) != 0
                || (mem0_off & mask) != 0
                || (len & mask) != 0
                || (prot != MMU_PROT_R && prot != MMU_PROT_RW)
            {
                return 0;
            }
            if guest_va.saturating_add(len) > APERTURE_BYTES
                || mem0_off.saturating_add(len) > self.mem0.len() as u64
            {
                return 0;
            }
            let n = len / self.gran;
            for i in 0..n {
                let off = i * self.gran;
                self.mem1.insert(guest_va + off, (mem0_off + off, prot));
            }
            self.mapped_granules += n;
            1
        }

        fn unmap(&mut self, guest_va: u64, len: u64) -> i32 {
            self.unmap_calls += 1;
            if self.fail_next_unmap {
                self.fail_next_unmap = false;
                return -2;
            }
            let mask = self.gran - 1;
            if len == 0
                || (guest_va & mask) != 0
                || (len & mask) != 0
                || guest_va.saturating_add(len) > APERTURE_BYTES
            {
                return 0;
            }
            let n = len / self.gran;
            for i in 0..n {
                self.mem1.remove(&(guest_va + i * self.gran));
            }
            self.unmapped_granules += n;
            1
        }

        fn protect(&mut self, guest_va: u64, len: u64, prot: u32) -> i32 {
            self.protect_calls += 1;
            if self.fail_next_protect {
                self.fail_next_protect = false;
                return -3;
            }
            let mask = self.gran - 1;
            if len == 0
                || (guest_va & mask) != 0
                || (len & mask) != 0
                || prot > MMU_PROT_RW
                || guest_va.saturating_add(len) > APERTURE_BYTES
            {
                return 0;
            }
            let n = len / self.gran;
            for i in 0..n {
                if !self.mem1.contains_key(&(guest_va + i * self.gran)) {
                    return 0;
                }
            }
            for i in 0..n {
                let va = guest_va + i * self.gran;
                if prot == MMU_PROT_NONE {
                    self.mem1.remove(&va);
                } else if let Some(entry) = self.mem1.get_mut(&va) {
                    entry.1 = prot;
                }
            }
            self.protected_granules += n;
            1
        }

        fn reset(&mut self) -> i32 {
            self.reset_calls += 1;
            self.reset_cleared_granules += self.mem1.len() as u64;
            self.mem1.clear();
            1
        }
    }

    struct Rng(u64);
    impl Rng {
        fn new(seed: u64) -> Self {
            Self(seed.max(1))
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn range(&mut self, n: usize) -> usize {
            (self.next_u64() as usize) % n
        }
    }

    #[test]
    fn shared_ro_zero_syscall_switch_and_strict_private_isolation() {
        let g = 16384u64;
        let mut hw = MockHwMmu::new(g, 128);
        let mut cache = AsidMmuCache::with_default_slots(g, SwitchMode::LazyDemand);

        let libc_va = 0x7000_0000u64;
        let libc_m0 = 0x0000_0000u64;
        let libc_slots = 16u64;
        for i in 0..libc_slots {
            hw.stamp_mem0_u64(libc_m0 + i * g, 0x11bc_0000 + i);
        }

        let priv_va_a = 0x1000_0000u64;
        let priv_m0_a = 32 * g;
        hw.stamp_mem0_u64(priv_m0_a, 0xaaaa_1111_aaaa_1111);

        let priv_va_b = 0x2000_0000u64;
        let priv_m0_b = 48 * g;
        hw.stamp_mem0_u64(priv_m0_b, 0xbbbb_2222_bbbb_2222);

        let r0 = cache.switch_asid(0x1000, &mut hw);
        assert!(!r0.cache_hit);
        assert_eq!(cache.map_range(libc_va, libc_m0, libc_slots * g, MMU_PROT_R, &mut hw), 1);
        assert_eq!(cache.map_range(priv_va_a, priv_m0_a, 4 * g, MMU_PROT_RW, &mut hw), 1);
        assert_eq!(cache.shared_ro_count(), 0);
        assert_eq!(hw.read_va_u64(libc_va).unwrap(), 0x11bc_0000);
        assert_eq!(hw.read_va_u64(priv_va_a).unwrap(), 0xaaaa_1111_aaaa_1111);
        assert!(hw.write_va_u64(libc_va, 0xdead).is_err());

        // Switch to cold Process B: MUST unmap everything from A.
        let r1 = cache.switch_asid(0x2000, &mut hw);
        assert!(!r1.cache_hit);
        assert_eq!(r1.kept_identical_granules, 0);
        assert_eq!(r1.unmapped_granules, 20);
        assert_eq!(r1.unmap_syscalls, 2);
        assert!(hw.read_va_u64(priv_va_a).is_err());
        assert!(hw.read_va_u64(libc_va).is_err());

        // Process B maps the exact same libc.so (RO) + private heap (RW).
        assert_eq!(cache.map_range(libc_va, libc_m0, libc_slots * g, MMU_PROT_R, &mut hw), 1);
        assert_eq!(cache.map_range(priv_va_b, priv_m0_b, 4 * g, MMU_PROT_RW, &mut hw), 1);
        assert_eq!(cache.shared_ro_count(), libc_slots as usize);
        assert!(cache.is_shared_ro(libc_va, libc_m0));
        cache.verify_invariants().unwrap();

        // Switch B -> A: ALL 16 libc.so granules stay live with 0 OS syscalls!
        hw.reset_counters();
        let r2 = cache.switch_asid(0x1000, &mut hw);
        assert!(r2.cache_hit);
        assert_eq!(r2.kept_identical_granules, 16);
        assert_eq!(r2.kept_shared_ro_granules, 16);
        assert_eq!(r2.unmapped_granules, 4);
        assert_eq!(r2.unmap_syscalls, 1);
        assert_eq!(hw.total_syscalls(), 1);
        assert_eq!(hw.read_va_u64(libc_va).unwrap(), 0x11bc_0000);
        assert!(hw.read_va_u64(priv_va_b).is_err());

        // Redundant map skips syscall.
        hw.reset_counters();
        assert_eq!(cache.map_range(libc_va, libc_m0, libc_slots * g, MMU_PROT_R, &mut hw), 1);
        assert_eq!(hw.total_syscalls(), 0);
        assert_eq!(cache.stats().demand_map_skips, 1);

        // Same-ASID switch is a 0-syscall no-op.
        let r3 = cache.switch_asid(0x1000, &mut hw);
        assert!(r3.same_asid);
        assert_eq!(r3.total_syscalls(), 0);
        cache.verify_invariants().unwrap();
    }

    #[test]
    fn strictest_subpage_4k_precision_on_16k_and_64k_hosts() {
        for &gran in &[16384u64, 65536u64] {
            let sub_count = (gran / GUEST_PAGE_SIZE) as u64;
            let mut hw = MockHwMmu::new(gran, 32);
            let mut cache = AsidMmuCache::with_default_slots(gran, SwitchMode::LazyDemand);

            let base_va = 0x3000_0000u64;
            let base_m0 = 2 * gran;
            for p in 0..sub_count {
                hw.stamp_mem0_u64(base_m0 + p * GUEST_PAGE_SIZE, 0x9000 + p);
            }

            cache.switch_asid(1, &mut hw);
            assert_eq!(cache.map_range(base_va, base_m0, gran, MMU_PROT_RW, &mut hw), 1);
            assert_eq!(hw.read_va_u64(base_va).unwrap(), 0x9000);
            assert!(hw.write_va_u64(base_va, 0x9001).is_ok());

            // 1. Dynamic-linker RELRO protects ONLY the first 4 KiB sub-page to RO:
            //    strictest-subpage rule MUST downgrade the entire host granule to MMU_PROT_R!
            hw.reset_counters();
            assert_eq!(
                cache.protect_range(base_va, GUEST_PAGE_SIZE, MMU_PROT_R, &mut hw),
                1
            );
            assert_eq!(hw.protect_calls, 1);
            assert_eq!(cache.hw_active_slot(base_va).unwrap().prot, MMU_PROT_R);
            assert!(hw.write_va_u64(base_va, 0xbad).is_err());
            assert_eq!(hw.read_va_u64(base_va + GUEST_PAGE_SIZE).unwrap(), 0x9001);
            assert_eq!(
                cache.asid_layout(1, base_va).unwrap().subpage(0).unwrap().prot,
                MMU_PROT_R
            );
            assert_eq!(
                cache.asid_layout(1, base_va).unwrap().subpage(1).unwrap().prot,
                MMU_PROT_RW
            );
            assert!(cache.stats().subpage_splits >= 1);
            assert!(cache.stats().strictest_subpage_downgrades >= 1);
            cache.verify_invariants().unwrap();

            // 2. Protecting the remaining (sub_count - 1) 4 KiB pages to RO collapses
            //    back to `GranuleLayout::Uniform` with 0 extra OS syscalls!
            hw.reset_counters();
            assert_eq!(
                cache.protect_range(
                    base_va + GUEST_PAGE_SIZE,
                    (sub_count - 1) * GUEST_PAGE_SIZE,
                    MMU_PROT_R,
                    &mut hw,
                ),
                1
            );
            assert_eq!(hw.total_syscalls(), 0);
            assert!(matches!(
                cache.asid_layout(1, base_va),
                Some(GranuleLayout::Uniform {
                    prot: MMU_PROT_R,
                    ..
                })
            ));
            cache.verify_invariants().unwrap();

            // 3. Guard page: `mprotect(base_va + 4K, 4K, PROT_NONE)` MUST immediately revoke
            //    the entire host granule to `PROT_NONE` (zero guard-page leakage!).
            hw.reset_counters();
            assert_eq!(
                cache.protect_range(base_va + GUEST_PAGE_SIZE, GUEST_PAGE_SIZE, MMU_PROT_NONE, &mut hw),
                1
            );
            assert_eq!(hw.unmap_calls, 1);
            assert!(cache.hw_active_slot(base_va).is_none());
            assert!(hw.read_va_u64(base_va).is_err());
            assert!(hw.read_va_u64(base_va + GUEST_PAGE_SIZE).is_err());
            assert!(cache.stats().strictest_subpage_revocations >= 1);
            cache.verify_invariants().unwrap();

            // 4. Attempting to `protect` the unmapped guard 4 KiB page MUST fail with `0`!
            assert_eq!(
                cache.protect_range(base_va + GUEST_PAGE_SIZE, GUEST_PAGE_SIZE, MMU_PROT_R, &mut hw),
                0
            );

            // 5. Incrementally mapping all `sub_count` contiguous 4 KiB pages one by one:
            //    stays `PROT_NONE` (0 syscalls) until the final 4 KiB completes the granule,
            //    then emits 1 single hardware `alias_map`!
            let va2 = 0x4000_0000u64;
            let m0_2 = 6 * gran;
            hw.stamp_mem0_u64(m0_2, 0xfeed_face);
            hw.reset_counters();
            for p in 0..sub_count - 1 {
                assert_eq!(
                    cache.map_range(
                        va2 + p * GUEST_PAGE_SIZE,
                        m0_2 + p * GUEST_PAGE_SIZE,
                        GUEST_PAGE_SIZE,
                        MMU_PROT_RW,
                        &mut hw
                    ),
                    1
                );
                assert_eq!(hw.total_syscalls(), 0);
                assert!(hw.read_va_u64(va2).is_err());
            }
            assert_eq!(
                cache.map_range(
                    va2 + (sub_count - 1) * GUEST_PAGE_SIZE,
                    m0_2 + (sub_count - 1) * GUEST_PAGE_SIZE,
                    GUEST_PAGE_SIZE,
                    MMU_PROT_RW,
                    &mut hw
                ),
                1
            );
            assert_eq!(hw.map_calls, 1);
            assert_eq!(hw.read_va_u64(va2).unwrap(), 0xfeed_face);

            // 6. Non-contiguous physical 4 KiB page inside a granule MUST keep HW `PROT_NONE`!
            let va3 = 0x5000_0000u64;
            hw.reset_counters();
            assert_eq!(
                cache.map_range(va3, 10 * gran, GUEST_PAGE_SIZE, MMU_PROT_RW, &mut hw),
                1
            );
            assert_eq!(
                cache.map_range(
                    va3 + GUEST_PAGE_SIZE,
                    12 * gran + GUEST_PAGE_SIZE, // discontinuous PA!
                    (sub_count - 1) * GUEST_PAGE_SIZE,
                    MMU_PROT_RW,
                    &mut hw
                ),
                1
            );
            assert_eq!(hw.total_syscalls(), 0);
            assert!(hw.read_va_u64(va3).is_err());
            cache.verify_invariants().unwrap();
        }
    }

    #[test]
    fn same_va_pa_prot_change_uses_fast_protect_zero_unmap_map() {
        let g = 4096u64;
        let mut hw = MockHwMmu::new(g, 32);
        let mut cache = AsidMmuCache::with_default_slots(
            g,
            SwitchMode::EagerRemap {
                max_proactive_remaps: None,
            },
        );

        let shared_va = 0x4000_0000u64;
        let shared_m0 = 4 * g;
        hw.stamp_mem0_u64(shared_m0, 0x5555_6666);

        cache.switch_asid(1, &mut hw);
        assert_eq!(cache.map_range(shared_va, shared_m0, 4 * g, MMU_PROT_RW, &mut hw), 1);
        assert!(hw.write_va_u64(shared_va, 0x7777_8888).is_ok());

        cache.switch_asid(2, &mut hw);
        assert_eq!(cache.map_range(shared_va, shared_m0, 4 * g, MMU_PROT_R, &mut hw), 1);
        assert!(hw.write_va_u64(shared_va, 0x9999).is_err());

        hw.reset_counters();
        let r_b_to_a = cache.switch_asid(1, &mut hw);
        assert_eq!(r_b_to_a.protected_granules, 4);
        assert_eq!(r_b_to_a.protect_syscalls, 1);
        assert_eq!(r_b_to_a.unmap_syscalls, 0);
        assert_eq!(r_b_to_a.map_syscalls, 0);
        assert!(hw.write_va_u64(shared_va, 0x1234_5678).is_ok());

        hw.reset_counters();
        let r_a_to_b = cache.switch_asid(2, &mut hw);
        assert_eq!(r_a_to_b.protected_granules, 4);
        assert_eq!(r_a_to_b.protect_syscalls, 1);
        assert_eq!(r_a_to_b.unmap_syscalls, 0);
        assert_eq!(r_a_to_b.map_syscalls, 0);
        assert!(hw.write_va_u64(shared_va, 0xdead).is_err());
        cache.verify_invariants().unwrap();
    }

    #[test]
    fn eager_remap_proactive_budget_prioritizes_shared_ro_and_unmaps_conflicts() {
        let g = 16384u64;
        let mut hw = MockHwMmu::new(g, 64);
        let mut cache = AsidMmuCache::with_default_slots(
            g,
            SwitchMode::EagerRemap {
                max_proactive_remaps: Some(2),
            },
        );

        let shared_va = 0x7000_0000u64;
        let conflict_va = 0x1000_0000u64;
        let cold_va = 0x2000_0000u64;

        hw.stamp_mem0_u64(0, 0x1111);
        hw.stamp_mem0_u64(g, 0x2222);
        hw.stamp_mem0_u64(2 * g, 0xaaaa);
        hw.stamp_mem0_u64(3 * g, 0xbbbb);
        hw.stamp_mem0_u64(4 * g, 0xcccc);
        hw.stamp_mem0_u64(5 * g, 0xdddd);

        cache.switch_asid(1, &mut hw);
        assert_eq!(cache.map_range(shared_va, 0, 2 * g, MMU_PROT_R, &mut hw), 1);
        assert_eq!(cache.map_range(conflict_va, 2 * g, g, MMU_PROT_RW, &mut hw), 1);
        assert_eq!(cache.map_range(cold_va, 4 * g, g, MMU_PROT_RW, &mut hw), 1);

        cache.switch_asid(2, &mut hw);
        assert_eq!(cache.map_range(shared_va, 0, 2 * g, MMU_PROT_R, &mut hw), 1);
        assert_eq!(cache.map_range(conflict_va, 3 * g, g, MMU_PROT_RW, &mut hw), 1);

        cache.switch_asid(3, &mut hw);
        assert_eq!(cache.map_range(conflict_va, 5 * g, g, MMU_PROT_RW, &mut hw), 1);

        let r = cache.switch_asid(1, &mut hw);
        assert_eq!(r.remapped_granules, 2);
        assert_eq!(r.unmapped_granules, 1);
        assert_eq!(hw.read_va_u64(shared_va).unwrap(), 0x1111);
        assert_eq!(hw.read_va_u64(shared_va + g).unwrap(), 0x2222);
        assert!(hw.read_va_u64(conflict_va).is_err());
        assert!(hw.read_va_u64(cold_va).is_err());
        cache.verify_invariants().unwrap();
    }

    #[test]
    fn invalidation_va_range_mem0_range_cow_balloon_and_evict_asid() {
        let g = 16384u64;
        let mut hw = MockHwMmu::new(g, 64);
        let mut cache = AsidMmuCache::with_default_slots(g, SwitchMode::LazyDemand);

        let shared_va = 0x7000_0000u64;
        let shared_m0 = 0u64;
        let cow_va = 0x3000_0000u64;
        let cow_m0 = 10 * g;

        hw.stamp_mem0_u64(shared_m0, 0x5050_5050);
        hw.stamp_mem0_u64(cow_m0, 0xc000_0001);

        for pgd in [10u64, 20, 30] {
            cache.switch_asid(pgd, &mut hw);
            assert_eq!(cache.map_range(shared_va, shared_m0, 4 * g, MMU_PROT_R, &mut hw), 1);
            assert_eq!(cache.map_range(cow_va, cow_m0, 2 * g, MMU_PROT_R, &mut hw), 1);
        }
        assert_eq!(cache.shared_ro_refcount(shared_va, shared_m0), 3);

        // Inactive ASID 10 unmaps 1 granule: 0 OS syscalls!
        hw.reset_counters();
        assert_eq!(cache.invalidate_va_range(10, shared_va + 123, 64, &mut hw), 1);
        assert_eq!(hw.total_syscalls(), 0);
        assert_eq!(cache.shared_ro_refcount(shared_va, shared_m0), 2);
        assert_eq!(hw.read_va_u64(shared_va).unwrap(), 0x5050_5050);

        // Active ASID 30 unmaps same granule -> refcount drops to 1 (`ro_shared` clears).
        assert_eq!(cache.invalidate_va_range(30, shared_va, g, &mut hw), 1);
        assert_eq!(cache.shared_ro_refcount(shared_va, shared_m0), 1);
        assert!(!cache.asid_slot(20, shared_va).unwrap().ro_shared);
        assert!(hw.read_va_u64(shared_va).is_err());

        // Cross-ASID `mem0` invalidation purges all 3 ASIDs + live memory 1.
        assert_eq!(cache.invalidate_mem0_range(cow_m0 + 100, g, &mut hw), 1);
        assert!(hw.read_va_u64(cow_va).is_err());
        assert!(hw.read_va_u64(cow_va + g).is_err());
        for pgd in [10u64, 20, 30] {
            assert!(cache.asid_slot(pgd, cow_va).is_none());
            assert!(cache.asid_slot(pgd, cow_va + g).is_none());
        }

        // Inactive `evict_asid`: 0 syscalls.
        hw.reset_counters();
        assert_eq!(cache.evict_asid(20, &mut hw), 1);
        assert_eq!(hw.total_syscalls(), 0);

        // Active `evict_asid`: resets memory 1.
        assert_eq!(cache.evict_asid(30, &mut hw), 1);
        assert_eq!(cache.current_pgd(), None);
        assert!(hw.mem1.is_empty());
        cache.verify_invariants().unwrap();
    }

    #[test]
    fn lru_eviction_at_16_slot_capacity_and_cross_platform_granularities() {
        for &gran in &[4096u64, 16384u64, 65536u64] {
            let mut hw = MockHwMmu::new(gran, 64);
            let mut cache = AsidMmuCache::with_default_slots(gran, SwitchMode::LazyDemand);
            let shared_va = 0x7000_0000u64;

            for pgd in 1..=16u64 {
                cache.switch_asid(pgd, &mut hw);
                assert_eq!(cache.map_range(shared_va, 0, gran, MMU_PROT_R, &mut hw), 1);
                assert_eq!(
                    cache.map_range(
                        0x1000_0000 + pgd * gran,
                        pgd * gran,
                        gran,
                        MMU_PROT_RW,
                        &mut hw
                    ),
                    1
                );
            }
            assert_eq!(cache.cached_asid_count(), 16);
            assert_eq!(cache.shared_ro_refcount(shared_va, 0), 16);

            // Touch PGD 1 so PGD 2..=5 become LRU victims.
            let r_hit = cache.switch_asid(1, &mut hw);
            assert!(r_hit.cache_hit);
            assert_eq!(r_hit.kept_shared_ro_granules, 1);

            for pgd in 17..=20u64 {
                let r = cache.switch_asid(pgd, &mut hw);
                assert!(!r.cache_hit);
                assert_eq!(cache.map_range(shared_va, 0, gran, MMU_PROT_R, &mut hw), 1);
                cache.verify_invariants().unwrap();
            }
            assert_eq!(cache.cached_asid_count(), 16);
            assert_eq!(cache.stats().asid_evictions, 4);
            assert!(cache.asid_slot_count(1).is_some());
            for evicted in 2..=5u64 {
                assert!(cache.asid_slot_count(evicted).is_none());
            }
            assert_eq!(cache.shared_ro_refcount(shared_va, 0), 16);
        }
    }

    #[test]
    fn os_error_injection_fails_closed_with_zero_leakage() {
        let g = 16384u64;
        let mut hw = MockHwMmu::new(g, 32);
        let mut cache = AsidMmuCache::with_default_slots(
            g,
            SwitchMode::EagerRemap {
                max_proactive_remaps: None,
            },
        );

        let va_priv = 0x1000_0000u64;
        let va_prot = 0x2000_0000u64;
        hw.stamp_mem0_u64(0, 0xaaaa);
        hw.stamp_mem0_u64(g, 0xbbbb);
        hw.stamp_mem0_u64(2 * g, 0xcccc);

        cache.switch_asid(1, &mut hw);
        assert_eq!(cache.map_range(va_priv, 0, g, MMU_PROT_RW, &mut hw), 1);
        assert_eq!(cache.map_range(va_prot, 2 * g, g, MMU_PROT_RW, &mut hw), 1);

        cache.switch_asid(2, &mut hw);
        assert_eq!(cache.map_range(va_priv, g, g, MMU_PROT_RW, &mut hw), 1);
        assert_eq!(cache.map_range(va_prot, 2 * g, g, MMU_PROT_R, &mut hw), 1);

        // Overwriting alias_map failure -> MUST unmap `va_priv` so Process 2 never leaks.
        hw.fail_next_map = true;
        let r_a = cache.switch_asid(1, &mut hw);
        assert!(hw.read_va_u64(va_priv).is_err());
        assert_eq!(r_a.unmap_syscalls, 1);
        cache.verify_invariants().unwrap();

        // Protect failure -> MUST unmap `va_prot` so stale RW never lingers.
        assert_eq!(cache.map_range(va_priv, 0, g, MMU_PROT_RW, &mut hw), 1);
        hw.fail_next_protect = true;
        let _ = cache.switch_asid(2, &mut hw);
        assert!(hw.read_va_u64(va_prot).is_err());
        assert_eq!(hw.read_va_u64(va_priv).unwrap(), 0xbbbb);
        cache.verify_invariants().unwrap();

        // Unmap failure -> MUST fail closed via `reset()`.
        hw.fail_next_unmap = true;
        let r_b = cache.switch_asid(3, &mut hw);
        assert_eq!(r_b.reset_syscalls, 1);
        assert!(hw.mem1.is_empty());
        cache.verify_invariants().unwrap();
    }

    #[test]
    fn multi_aperture_router_zero_syscall_ping_pong_and_cross_aperture_cow_invalidation() {
        assert_eq!(ApertureBudget::from_host_memory_bytes(Some(256 << 20)), 1);
        assert_eq!(ApertureBudget::from_host_memory_bytes(Some(512 << 20)), 1);
        assert_eq!(ApertureBudget::from_host_memory_bytes(Some(2 << 30)), 2);
        assert_eq!(ApertureBudget::from_host_memory_bytes(Some(8 << 30)), 4);

        let g = 16384u64;
        let mut backends = vec![MockHwMmu::new(g, 64), MockHwMmu::new(g, 64)];
        for b in &mut backends {
            b.stamp_mem0_u64(0, 0x1111);
            b.stamp_mem0_u64(g, 0x2222);
            b.stamp_mem0_u64(2 * g, 0x3333);
        }

        let mut router = MultiApertureRouter::new(2, g, 8, SwitchMode::LazyDemand);

        // Process 1 gets aperture 0, maps private stack at VA 0x1000_0000 -> m0=0 + COW page m0=2g.
        let r1 = router.switch_asid(0x100, &mut backends);
        assert_eq!(r1.aperture_idx, 0);
        assert!(!r1.aperture_reuse_hit);
        assert_eq!(
            router
                .active_cache_mut()
                .map_range(0x1000_0000, 0, g, MMU_PROT_RW, &mut backends[0]),
            1
        );
        assert_eq!(
            router
                .active_cache_mut()
                .map_range(0x2000_0000, 2 * g, g, MMU_PROT_R, &mut backends[0]),
            1
        );

        // Process 2 gets aperture 1, maps colliding private stack at SAME VA 0x1000_0000 -> m0=g + COW m0=2g.
        let r2 = router.switch_asid(0x200, &mut backends);
        assert_eq!(r2.aperture_idx, 1);
        assert!(!r2.aperture_reuse_hit);
        assert_eq!(
            router
                .active_cache_mut()
                .map_range(0x1000_0000, g, g, MMU_PROT_RW, &mut backends[1]),
            1
        );
        assert_eq!(
            router
                .active_cache_mut()
                .map_range(0x2000_0000, 2 * g, g, MMU_PROT_R, &mut backends[1]),
            1
        );

        // 100 ping-pong switches `0x100 <-> 0x200`: EVERY SINGLE ONE is 0 OS syscalls!
        for b in &mut backends {
            b.reset_counters();
        }
        for step in 0..100 {
            let target = if step % 2 == 0 { 0x100 } else { 0x200 };
            let rep = router.switch_asid(target, &mut backends);
            assert!(rep.aperture_reuse_hit);
            assert_eq!(rep.switch_report.total_syscalls(), 0);
            let want_val = if target == 0x100 { 0x1111 } else { 0x2222 };
            assert_eq!(
                backends[rep.aperture_idx].read_va_u64(0x1000_0000).unwrap(),
                want_val
            );
        }
        assert_eq!(backends[0].total_syscalls() + backends[1].total_syscalls(), 0);
        assert_eq!(router.aperture_reuse_hits(), 100);

        // Cross-aperture COW / `MMU_OP_DISCARD` on `2*g` MUST unmap BOTH apertures!
        assert_eq!(router.invalidate_mem0_range(2 * g, g, &mut backends), 1);
        assert!(backends[0].read_va_u64(0x2000_0000).is_err());
        assert!(backends[1].read_va_u64(0x2000_0000).is_err());
    }

    #[test]
    fn coalesced_batcher_relro_64_pages_and_munmap_bursts_64x_reduction() {
        let g = 16384u64; // 16 KiB Apple Silicon host
        let mut hw = MockHwMmu::new(g, 128);
        let mut cache = AsidMmuCache::with_default_slots(g, SwitchMode::LazyDemand);
        let mut batcher = CoalescedMmuBatcher::new();

        cache.switch_asid(0x1000, &mut hw);

        // 1. 64-page ELF `fault_around` `mmap` burst (64 × 16 KiB = 1 MiB, submitted in REVERSE order!):
        let map_va = 0x1000_0000u64;
        let map_m0 = 0u64;
        hw.reset_counters();
        for i in (0..64u64).rev() {
            let entry = MmuBatchEntry {
                op: MMU_OP_MAP,
                prot: MMU_PROT_RW,
                guest_va: map_va + i * g,
                mem0_off: map_m0 + i * g,
                len: g,
            };
            // Exercise wire LE round-trip too!
            let decoded = MmuBatchEntry::from_le_bytes(&entry.to_le_bytes());
            assert_eq!(decoded, entry);
            assert_eq!(batcher.enqueue_entry(decoded), 1);
        }
        assert_eq!(batcher.pending_intervals(), 1);
        let f_map = batcher.flush_into_cache(&mut cache, &mut hw);
        assert_eq!(f_map.rc, 1);
        assert_eq!(f_map.ops_flushed, 64);
        assert_eq!(f_map.emitted_maps, 1);
        assert_eq!(hw.map_calls, 1); // 64× reduction!
        assert_eq!(cache.hw_active_count(), 64);

        // 2. 64-page dynamic-linker RELRO `.data.rel.ro` `mprotect` burst
        //    (64 contiguous 4 KiB pages = 256 KiB = 16 × 16 KiB granules, out-of-order!):
        let relro_va = map_va;
        hw.reset_counters();
        for pass in [0u64, 1] {
            for idx in 0..32u64 {
                let page = idx * 2 + pass; // interleaved even then odd 4 KiB pages!
                assert_eq!(
                    batcher.enqueue_protect(
                        relro_va + page * GUEST_PAGE_SIZE,
                        GUEST_PAGE_SIZE,
                        MMU_PROT_R
                    ),
                    1
                );
            }
        }
        assert_eq!(batcher.pending_intervals(), 1);
        let f_relro = batcher.flush_into_cache(&mut cache, &mut hw);
        assert_eq!(f_relro.rc, 1);
        assert_eq!(f_relro.ops_flushed, 64);
        assert_eq!(f_relro.emitted_protects, 1);
        assert_eq!(hw.protect_calls, 1); // 64 ops -> 1 single mprotect syscall (98.4% reduction!)
        assert_eq!(cache.hw_active_slot(relro_va).unwrap().prot, MMU_PROT_R);
        assert_eq!(
            cache.hw_active_slot(relro_va + 15 * g).unwrap().prot,
            MMU_PROT_R
        );
        assert_eq!(
            cache.hw_active_slot(relro_va + 16 * g).unwrap().prot,
            MMU_PROT_RW
        );

        // 3. 64-page glibc/jemalloc/V8 GC `munmap` burst (64 × 16 KiB = 1 MiB, descending):
        hw.reset_counters();
        for i in (0..64u64).rev() {
            assert_eq!(batcher.enqueue_unmap(map_va + i * g, g), 1);
        }
        assert_eq!(batcher.pending_intervals(), 1);
        let f_unmap = batcher.flush_into_cache(&mut cache, &mut hw);
        assert_eq!(f_unmap.rc, 1);
        assert_eq!(f_unmap.ops_flushed, 64);
        assert_eq!(f_unmap.emitted_unmaps, 1);
        assert_eq!(hw.unmap_calls, 1); // 64× reduction!
        assert_eq!(cache.hw_active_count(), 0);

        // 4. Overlapping superseding ops folded before flush:
        //    Map(RW) + Protect(R) -> 1 single Map(R), 0 mprotect!
        hw.reset_counters();
        assert_eq!(batcher.enqueue_map(map_va, 0, 2 * g, MMU_PROT_RW), 1);
        assert_eq!(batcher.enqueue_protect(map_va, 2 * g, MMU_PROT_R), 1);
        let f_fold = batcher.flush_into_cache(&mut cache, &mut hw);
        assert_eq!(f_fold.rc, 1);
        assert_eq!(f_fold.emitted_maps, 1);
        assert_eq!(f_fold.emitted_protects, 0);
        assert_eq!(hw.map_calls, 1);
        assert_eq!(hw.protect_calls, 0);
        assert_eq!(cache.hw_active_slot(map_va).unwrap().prot, MMU_PROT_R);

        //    Map(RW) + Unmap -> 1 single Unmap, 0 map!
        hw.reset_counters();
        assert_eq!(batcher.enqueue_map(map_va + 4 * g, 4 * g, g, MMU_PROT_RW), 1);
        assert_eq!(batcher.enqueue_unmap(map_va + 4 * g, g), 1);
        //    Unmap + Protect on same VA -> rejected with `0` (#216 P0-2)!
        assert_eq!(batcher.enqueue_protect(map_va + 4 * g, g, MMU_PROT_R), 0);
        let f_cancel = batcher.flush_into_cache(&mut cache, &mut hw);
        assert_eq!(f_cancel.rc, 1);
        assert_eq!(f_cancel.emitted_maps, 0);
        assert_eq!(f_cancel.emitted_unmaps, 1);
        assert_eq!(hw.map_calls, 0);

        // Verify overall reduction across the 3 × 64-page bursts exceeds 95%!
        let st = batcher.stats();
        assert_eq!(f_map.total_emitted(), 1);
        assert_eq!(f_relro.total_emitted(), 1);
        assert_eq!(f_unmap.total_emitted(), 1);
        assert!(batcher.is_empty());
        assert_eq!(batcher.enqueue_unmap(map_va, g), 1);
        assert!(!batcher.is_empty());
        batcher.clear();
        assert!(batcher.is_empty());

        // Exercise SwitchMode::from_switch_flags + seed_live_granule + ensure_active_pgd.
        assert_eq!(SwitchMode::from_switch_flags(SWITCH_FLAG_DEFAULT), None);
        assert_eq!(
            SwitchMode::from_switch_flags(SWITCH_FLAG_LAZY_DEMAND),
            Some(SwitchMode::LazyDemand)
        );
        assert_eq!(
            SwitchMode::from_switch_flags(SWITCH_FLAG_EAGER_REMAP | (32u64 << SWITCH_BUDGET_SHIFT)),
            Some(SwitchMode::EagerRemap {
                max_proactive_remaps: Some(32)
            })
        );
        let mut seed_cache = AsidMmuCache::with_default_slots(g, SwitchMode::LazyDemand);
        assert_eq!(seed_cache.granularity(), g);
        assert_eq!(seed_cache.ensure_active_pgd(), LEGACY_DEFAULT_PGD);
        seed_cache.seed_live_granule(0x1000_0000, 0, MMU_PROT_R);
        assert_eq!(seed_cache.hw_active_count(), 1);
        seed_cache.verify_invariants().unwrap();

        println!(
            "\n=== CoalescedMmuBatcher Burst Proof (64p mmap + 64p RELRO mprotect + 64p munmap) ==="
        );
        println!(
            "Enqueued logical ops: {} | Emitted coalesced ops: {} (map={}, prot={}, unmap={}) | Reduction: {:.2}%",
            st.enqueued_ops,
            st.total_emitted(),
            st.emitted_maps,
            st.emitted_protects,
            st.emitted_unmaps,
            st.reduction_pct()
        );
        assert!(
            st.reduction_pct() >= 95.0,
            "expected >=95% coalescing reduction, got {:.2}%",
            st.reduction_pct()
        );
        cache.verify_invariants().unwrap();
    }

    #[test]
    fn fuzz_16_asid_zero_cross_process_memory_leaks() {
        let g = 16384u64;
        let num_shared = 16usize;
        let num_priv_frames = 128usize;
        let mut rng = Rng::new(0x5eed_c0de_2026_1717);

        for &mode in &[
            SwitchMode::LazyDemand,
            SwitchMode::EagerRemap {
                max_proactive_remaps: None,
            },
            SwitchMode::EagerRemap {
                max_proactive_remaps: Some(8),
            },
        ] {
            let mut hw = MockHwMmu::new(g, num_shared + num_priv_frames);
            let mut cache = AsidMmuCache::with_default_slots(g, mode);

            for s in 0..num_shared {
                hw.stamp_mem0_u64((s as u64) * g, 0x5a00_0000_0000_0000 | (s as u64));
            }

            // 20 processes churning a 16-slot cache.
            let pgds: Vec<u64> = (1..=20u64).map(|i| i * 0x1000).collect();
            let mut truth: BTreeMap<u64, BTreeMap<u64, (u64, u32, u64)>> =
                pgds.iter().map(|&p| (p, BTreeMap::new())).collect();
            let mut next_frame = num_shared;
            let mut gen_counter = 1u64;

            let shared_va_base = 0x7000_0000u64;
            let priv_va_base = 0x1000_0000u64;
            let num_priv_va_slots = 16usize;

            let mut cur_pgd = pgds[0];
            cache.switch_asid(cur_pgd, &mut hw);

            for _step in 0..2000 {
                let action = rng.range(100);
                if action < 30 {
                    cur_pgd = pgds[rng.range(pgds.len())];
                    cache.switch_asid(cur_pgd, &mut hw);
                } else if action < 55 {
                    let idx = rng.range(num_shared);
                    let va = shared_va_base + (idx as u64) * g;
                    let m0 = (idx as u64) * g;
                    let tag = 0x5a00_0000_0000_0000 | (idx as u64);
                    assert_eq!(cache.map_range(va, m0, g, MMU_PROT_R, &mut hw), 1);
                    truth.get_mut(&cur_pgd).unwrap().insert(va, (m0, MMU_PROT_R, tag));
                } else if action < 78 {
                    let va_idx = rng.range(num_priv_va_slots);
                    let va = priv_va_base + (va_idx as u64) * g;
                    let frame = num_shared + (next_frame % num_priv_frames);
                    next_frame += 1;
                    let m0 = (frame as u64) * g;

                    assert_eq!(cache.invalidate_mem0_range(m0, g, &mut hw), 1);
                    for map in truth.values_mut() {
                        map.retain(|_, v| v.0 != m0);
                    }

                    gen_counter += 1;
                    let tag = (cur_pgd << 32) | ((va_idx as u64) << 16) | (gen_counter & 0xffff);
                    hw.stamp_mem0_u64(m0, tag);

                    let prot = if rng.range(4) == 0 {
                        MMU_PROT_R
                    } else {
                        MMU_PROT_RW
                    };
                    assert_eq!(cache.map_range(va, m0, g, prot, &mut hw), 1);
                    truth.get_mut(&cur_pgd).unwrap().insert(va, (m0, prot, tag));

                    if prot == MMU_PROT_RW {
                        let new_tag = tag ^ 0x00ff_0000;
                        hw.write_va_u64(va, new_tag).unwrap();
                        truth.get_mut(&cur_pgd).unwrap().insert(va, (m0, prot, new_tag));
                    }
                } else if action < 88 {
                    let victim_pgd = pgds[rng.range(pgds.len())];
                    let va = if rng.range(2) == 0 {
                        shared_va_base + (rng.range(num_shared) as u64) * g
                    } else {
                        priv_va_base + (rng.range(num_priv_va_slots) as u64) * g
                    };
                    assert_eq!(cache.invalidate_va_range(victim_pgd, va, g, &mut hw), 1);
                    truth.get_mut(&victim_pgd).unwrap().remove(&va);
                } else if action < 95 {
                    let frame = num_shared + rng.range(num_priv_frames);
                    let m0 = (frame as u64) * g;
                    assert_eq!(cache.invalidate_mem0_range(m0, g, &mut hw), 1);
                    for map in truth.values_mut() {
                        map.retain(|_, v| v.0 != m0);
                    }
                } else {
                    let victim_pgd = pgds[rng.range(pgds.len())];
                    assert_eq!(cache.evict_asid(victim_pgd, &mut hw), 1);
                    truth.get_mut(&victim_pgd).unwrap().clear();
                    if victim_pgd == cur_pgd {
                        cur_pgd = pgds[rng.range(pgds.len())];
                        cache.switch_asid(cur_pgd, &mut hw);
                    }
                }

                cache.verify_invariants().unwrap();
                assert_eq!(cache.hw_active_count(), hw.mem1.len());

                let cur_truth = &truth[&cur_pgd];
                for (&va, &(hw_m0, hw_prot)) in &hw.mem1 {
                    let Some(&(exp_m0, exp_prot, exp_tag)) = cur_truth.get(&va) else {
                        panic!("CROSS-PROCESS LEAK: mode={mode:?} pgd={cur_pgd:#x} va={va:#x}");
                    };
                    assert_eq!(hw_m0, exp_m0);
                    assert_eq!(hw_prot, exp_prot);
                    assert_eq!(hw.read_va_u64(va).unwrap(), exp_tag);
                }
            }
        }
    }

    /// Microbenchmark simulating 1,000 `cmd1 | cmd2` ping-pong `switch_mm` transitions
    /// (shared libc.so + vDSO + `.rodata` + private heap/stack/pipe buffers) comparing:
    /// - Naive `MMU_OP_RESET` (full aperture teardown + fault-back)
    /// - Single-aperture `AsidMmuCache` (`LazyDemand` & `EagerRemap`)
    /// - 2-aperture `MultiApertureRouter` (0-syscall steady-state ping-pong!)
    #[test]
    fn benchmark_cmd1_pipe_cmd2_1000_ping_pong_switches() {
        let g = 16384u64;
        let num_switches = 1_000usize;

        // Shared RO: libc.so (48 granules = 768 KiB) + vDSO (1 granule)
        let libc_va = 0x7000_0000u64;
        let libc_m0 = 0u64;
        let libc_n = 48usize;
        let vdso_va = 0x7fff_0000u64;
        let vdso_m0 = 48 * g;

        // Private per-process working sets: .text (12 granules RO) + heap/stack/pipe (10 granules RW)
        let cmd1_pgd = 0x1111_0000u64;
        let cmd2_pgd = 0x2222_0000u64;
        let priv_text_va = 0x0040_0000u64;
        let priv_rw_va = 0x0100_0000u64;

        let build_touches = |is_cmd1: bool| -> Vec<(u64, u64, u32)> {
            let mut v = Vec::with_capacity(libc_n + 1 + 12 + 10);
            for i in 0..libc_n {
                v.push((libc_va + (i as u64) * g, libc_m0 + (i as u64) * g, MMU_PROT_R));
            }
            v.push((vdso_va, vdso_m0, MMU_PROT_R));
            let base_slot = if is_cmd1 { 64u64 } else { 128u64 };
            for i in 0..12u64 {
                v.push((priv_text_va + i * g, (base_slot + i) * g, MMU_PROT_R));
            }
            for i in 0..10u64 {
                v.push((priv_rw_va + i * g, (base_slot + 16 + i) * g, MMU_PROT_RW));
            }
            v
        };
        let t1 = build_touches(true);
        let t2 = build_touches(false);

        // 1. Naive `MMU_OP_RESET` baseline
        let mut naive_hw = MockHwMmu::new(g, 256);
        for step in 0..num_switches {
            let touches = if step % 2 == 0 { &t1 } else { &t2 };
            assert_eq!(naive_hw.reset(), 1);
            for &(va, m0, prot) in touches {
                if !naive_hw.mem1.contains_key(&va) {
                    assert_eq!(naive_hw.alias_map(va, m0, g, prot), 1);
                }
            }
        }
        let naive_syscalls = naive_hw.total_syscalls();

        // 2. Single-aperture `AsidMmuCache` (`LazyDemand`)
        let mut lazy_hw = MockHwMmu::new(g, 256);
        let mut lazy_cache = AsidMmuCache::with_default_slots(g, SwitchMode::LazyDemand);
        for step in 0..num_switches {
            let (pgd, touches) = if step % 2 == 0 {
                (cmd1_pgd, &t1)
            } else {
                (cmd2_pgd, &t2)
            };
            lazy_cache.switch_asid(pgd, &mut lazy_hw);
            for &(va, m0, prot) in touches {
                if lazy_cache.hw_active_slot(va).is_none() {
                    assert_eq!(lazy_cache.map_range(va, m0, g, prot, &mut lazy_hw), 1);
                }
            }
        }
        lazy_cache.verify_invariants().unwrap();
        let lazy_syscalls = lazy_hw.total_syscalls();

        // 3. Single-aperture `AsidMmuCache` (`EagerRemap` — coalesced runs!)
        let mut eager_hw = MockHwMmu::new(g, 256);
        let mut eager_cache = AsidMmuCache::with_default_slots(
            g,
            SwitchMode::EagerRemap {
                max_proactive_remaps: None,
            },
        );
        for step in 0..num_switches {
            let (pgd, touches) = if step % 2 == 0 {
                (cmd1_pgd, &t1)
            } else {
                (cmd2_pgd, &t2)
            };
            eager_cache.switch_asid(pgd, &mut eager_hw);
            for &(va, m0, prot) in touches {
                if eager_cache.hw_active_slot(va).is_none() {
                    assert_eq!(eager_cache.map_range(va, m0, g, prot, &mut eager_hw), 1);
                }
            }
        }
        eager_cache.verify_invariants().unwrap();
        let eager_syscalls = eager_hw.total_syscalls();

        // 4. 2-Aperture `MultiApertureRouter` (0-syscall steady-state ping-pong!)
        let mut multi_hw = vec![MockHwMmu::new(g, 256), MockHwMmu::new(g, 256)];
        let mut router = MultiApertureRouter::new(2, g, 16, SwitchMode::LazyDemand);
        for step in 0..num_switches {
            let (pgd, touches) = if step % 2 == 0 {
                (cmd1_pgd, &t1)
            } else {
                (cmd2_pgd, &t2)
            };
            let rep = router.switch_asid(pgd, &mut multi_hw);
            let ap_idx = rep.aperture_idx;
            for &(va, m0, prot) in touches {
                if router.active_cache().hw_active_slot(va).is_none() {
                    assert_eq!(
                        router
                            .active_cache_mut()
                            .map_range(va, m0, g, prot, &mut multi_hw[ap_idx]),
                        1
                    );
                }
            }
        }
        let multi_syscalls = multi_hw[0].total_syscalls() + multi_hw[1].total_syscalls();

        let lazy_red = 100.0 * (1.0 - (lazy_syscalls as f64) / (naive_syscalls as f64));
        let eager_red = 100.0 * (1.0 - (eager_syscalls as f64) / (naive_syscalls as f64));
        let multi_red = 100.0 * (1.0 - (multi_syscalls as f64) / (naive_syscalls as f64));

        println!(
            "\n=== cmd1 | cmd2 1,000 Ping-Pong switch_mm Benchmark (16 KiB gran) ==="
        );
        println!("Naive MMU_OP_RESET        : syscalls={naive_syscalls:>6}");
        println!(
            "ASID LazyDemand (1-ap)    : syscalls={lazy_syscalls:>6} | -{lazy_red:.2}% | kept_shared_ro={}",
            lazy_cache.stats().kept_shared_ro_granules
        );
        println!(
            "ASID EagerRemap (1-ap)    : syscalls={eager_syscalls:>6} | -{eager_red:.2}% | kept_shared_ro={}",
            eager_cache.stats().kept_shared_ro_granules
        );
        println!(
            "MultiApertureRouter (2-ap): syscalls={multi_syscalls:>6} | -{multi_red:.2}% | aperture_hits={}",
            router.aperture_reuse_hits()
        );

        assert!(lazy_red >= 65.0, "expected >=65% LazyDemand reduction, got {lazy_red:.2}%");
        assert!(eager_red >= 95.0, "expected >=95% EagerRemap reduction, got {eager_red:.2}%");
        assert!(multi_red >= 99.5, "expected >=99.5% 2-aperture reduction, got {multi_red:.2}%");
        assert_eq!(router.aperture_reuse_hits(), (num_switches - 2) as u64);
    }

    /// 4-process Linux build workload (`make -j4`: `bash`, `cc1`, `as`, `ld`) over 1,000 switches.
    #[test]
    fn benchmark_4proc_make_j4_1000_switches_syscall_reduction() {
        struct ProcProfile {
            pgd: u64,
            shared_ro: Vec<(u64, u64, usize)>,
            priv_text: (u64, u64, usize),
            priv_rw: (u64, u64, usize),
            quantum_shared_touches: usize,
            quantum_text_touches: usize,
            quantum_rw_touches: usize,
        }

        struct QuantumStep {
            pid: usize,
            touches: Vec<(u64, u64, u32)>,
            munmap_va: Option<u64>,
        }

        let g = 16384u64;
        let libc_seg = (0x7000_0000u64, 0u64, 64usize);
        let libtool_seg = (0x7100_0000u64, 64 * g, 32usize);

        let procs = [
            ProcProfile {
                pgd: 0x1000_0000,
                shared_ro: vec![libc_seg],
                priv_text: (0x0040_0000, 128 * g, 16),
                priv_rw: (0x0100_0000, 160 * g, 12),
                quantum_shared_touches: 24,
                quantum_text_touches: 8,
                quantum_rw_touches: 6,
            },
            ProcProfile {
                pgd: 0x2000_0000,
                shared_ro: vec![libc_seg, libtool_seg],
                priv_text: (0x0040_0000, 200 * g, 48),
                priv_rw: (0x0200_0000, 260 * g, 40),
                quantum_shared_touches: 48,
                quantum_text_touches: 24,
                quantum_rw_touches: 20,
            },
            ProcProfile {
                pgd: 0x3000_0000,
                shared_ro: vec![libc_seg, libtool_seg],
                priv_text: (0x0040_0000, 320 * g, 24),
                priv_rw: (0x0300_0000, 360 * g, 20),
                quantum_shared_touches: 36,
                quantum_text_touches: 12,
                quantum_rw_touches: 10,
            },
            ProcProfile {
                pgd: 0x4000_0000,
                shared_ro: vec![libc_seg, libtool_seg],
                priv_text: (0x0040_0000, 400 * g, 28),
                priv_rw: (0x0400_0000, 440 * g, 24),
                quantum_shared_touches: 40,
                quantum_text_touches: 16,
                quantum_rw_touches: 12,
            },
        ];

        let num_switches = 1_000usize;
        let mut rng = Rng::new(0x4d41_4b45_2d6a_3400);
        let mut schedule: Vec<QuantumStep> = Vec::with_capacity(num_switches);

        let mut prev_pid = 99usize;
        for step in 0..num_switches {
            let pid = loop {
                let r = rng.range(100);
                let cand = if r < 15 {
                    0
                } else if r < 55 {
                    1
                } else if r < 75 {
                    2
                } else {
                    3
                };
                if cand != prev_pid {
                    break cand;
                }
            };
            prev_pid = pid;
            let p = &procs[pid];
            let mut touches: Vec<(u64, u64, u32)> = Vec::new();
            let mut rem_shared = p.quantum_shared_touches;
            for &(va_b, m0_b, len_g) in &p.shared_ro {
                let take = rem_shared.min(len_g);
                for i in 0..take {
                    let off = (i as u64) * g;
                    touches.push((va_b + off, m0_b + off, MMU_PROT_R));
                }
                rem_shared = rem_shared.saturating_sub(take);
            }
            for i in 0..p.quantum_text_touches {
                let off = (i as u64) * g;
                touches.push((p.priv_text.0 + off, p.priv_text.1 + off, MMU_PROT_R));
            }
            for i in 0..p.quantum_rw_touches {
                let off = (i as u64) * g;
                touches.push((p.priv_rw.0 + off, p.priv_rw.1 + off, MMU_PROT_RW));
            }
            let munmap_va = if step > 0 && step % 50 == 0 {
                Some(p.priv_rw.0 + ((p.quantum_rw_touches - 1) as u64) * g)
            } else {
                None
            };
            schedule.push(QuantumStep {
                pid,
                touches,
                munmap_va,
            });
        }

        let mut naive_hw = MockHwMmu::new(g, 512);
        for q in &schedule {
            assert_eq!(naive_hw.reset(), 1);
            for &(va, m0, prot) in &q.touches {
                if !naive_hw.mem1.contains_key(&va) {
                    assert_eq!(naive_hw.alias_map(va, m0, g, prot), 1);
                }
            }
            if let Some(va) = q.munmap_va {
                assert_eq!(naive_hw.unmap(va, g), 1);
            }
        }
        let naive_syscalls = naive_hw.total_syscalls();

        let mut lazy_hw = MockHwMmu::new(g, 512);
        let mut lazy_cache = AsidMmuCache::with_default_slots(g, SwitchMode::LazyDemand);
        for q in &schedule {
            let p = &procs[q.pid];
            lazy_cache.switch_asid(p.pgd, &mut lazy_hw);
            for &(va, m0, prot) in &q.touches {
                if lazy_cache.hw_active_slot(va).is_none() {
                    assert_eq!(lazy_cache.map_range(va, m0, g, prot, &mut lazy_hw), 1);
                }
            }
            if let Some(va) = q.munmap_va {
                assert_eq!(lazy_cache.invalidate_va_range(p.pgd, va, g, &mut lazy_hw), 1);
            }
        }
        lazy_cache.verify_invariants().unwrap();
        let lazy_syscalls = lazy_hw.total_syscalls();

        let mut eager_hw = MockHwMmu::new(g, 512);
        let mut eager_cache = AsidMmuCache::with_default_slots(
            g,
            SwitchMode::EagerRemap {
                max_proactive_remaps: None,
            },
        );
        for q in &schedule {
            let p = &procs[q.pid];
            eager_cache.switch_asid(p.pgd, &mut eager_hw);
            for &(va, m0, prot) in &q.touches {
                if eager_cache.hw_active_slot(va).is_none() {
                    assert_eq!(eager_cache.map_range(va, m0, g, prot, &mut eager_hw), 1);
                }
            }
            if let Some(va) = q.munmap_va {
                assert_eq!(eager_cache.invalidate_va_range(p.pgd, va, g, &mut eager_hw), 1);
            }
        }
        eager_cache.verify_invariants().unwrap();
        let eager_syscalls = eager_hw.total_syscalls();

        let lazy_red = 100.0 * (1.0 - (lazy_syscalls as f64) / (naive_syscalls as f64));
        let eager_red = 100.0 * (1.0 - (eager_syscalls as f64) / (naive_syscalls as f64));

        println!(
            "\n=== 4-Process make -j4 1,000 Switches Benchmark (bash/cc1/as/ld, 16 KiB gran) ==="
        );
        println!("Naive hwFlushAll : syscalls={naive_syscalls:>6}");
        println!("ASID LazyDemand  : syscalls={lazy_syscalls:>6} | -{lazy_red:.2}%");
        println!("ASID EagerRemap  : syscalls={eager_syscalls:>6} | -{eager_red:.2}%");

        assert!(lazy_red >= 40.0);
        assert!(eager_red >= 90.0);
    }
}
