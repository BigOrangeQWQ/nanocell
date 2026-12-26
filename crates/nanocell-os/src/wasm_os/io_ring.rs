// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Nanocell Labs

//! VirtIO-style lock-free shared-memory I/O rings (`SqRing` / `CqRing`) operating
//! directly inside guest `memory 0` (`wasmtime::SharedMemory::data()` / `&[AtomicU8]`).
//!
//! Designed for 100% stock `wasmtime = "52.0.1"` on macOS, Linux, and Windows with
//! zero warnings under `RUSTFLAGS="-D warnings"` and `clippy`.
//!
//! ## ABI v1 Layout (exact byte parity with `unkernel/kernel/tools/io-ring/IO_RING_ABI.h`)
//!
//! - `0..128` (`128 B`): read-mostly header (`magic`, `version`, `sq_cap`, `cq_cap`,
//!   `sq_mask`, `cq_mask`, `sq_off`, `cq_off`, `region_bytes`, `features`)
//! - `128..256` (`128 B`): `SqRing` producer cache line (guest-written `sq_tail`, `kicks`)
//! - `256..384` (`128 B`): `SqRing` consumer cache line (host-written `sq_head`, `RING_F_HOST_POLLING`)
//! - `384..512` (`128 B`): `CqRing` producer cache line (host-written `cq_tail`, `overflow`, IRQ stats)
//! - `512..640` (`128 B`): `CqRing` consumer cache line (guest-written `cq_head`, `RING_F_GUEST_NEED_IRQ`)
//! - `640..cq_off`:        `IoRingSqe[sq_cap]` (`32 B` each, zero-padding little-endian)
//! - `cq_off..end`:        `IoRingCqe[cq_cap]` (`16 B` each, zero-padding little-endian)
//!
//! Using 128-byte cache-line separation eliminates false sharing on both 64 B (x86_64/ARM64)
//! and 128 B (Apple Silicon) cache hierarchies. For `sq_cap = cq_cap = 64`, the entire ring
//! occupies `3,712` bytes — fitting inside a single 4 KiB guest page.
//!
//! ## Host Security Invariants
//!
//! - Ring geometry (`sq_cap`, `cq_cap`, `sq_off`, `cq_off`) is validated once on
//!   [`SharedMemIoRing::attach`] and cached on the host — subsequent guest mutations to
//!   header bytes cannot redirect host accesses out of bounds.
//! - Guest-controlled `sq_tail` / `cq_head` are never trusted: index slots are always
//!   masked with power-of-2 `sq_mask` / `cq_mask`, batch counts are clamped to
//!   `<= max_batch.min(sq_cap)`, and any out-of-bounds `guest_addr + len` (including `u64`
//!   overflow) completes with `res = -EFAULT` (`-14`) per CQE without panicking.
//! - All guest memory reads/writes use atomic operations on `&[AtomicU8]`, preventing
//!   Rust data-race UB even under concurrent malicious guest writes.
//!
//! ## Exact `vm.rs` Wiring Hook (~30 lines)
//!
//! ```ignore
//! // 1. Add to `VmState`:
//! //    io_rings: Mutex<HashMap<u32, io_ring::RegisteredIoRing>>,
//! //    const IRQ_IO_RING_BIT: u32 = 1 << 15; // WASM_IRQ_IO_RING
//! //
//! // 2. Register 3 host imports in `build_base_linker`:
//! //    linker.func_wrap("unkernel", "wasm_io_ring_register",
//! //        |caller: Caller<'_, TaskStore>, ring_addr: i64, ring_bytes: i32, ring_id: i32| -> i32 {
//! //            let vm = &caller.data().vm;
//! //            match unsafe {
//! //                io_ring::RegisteredIoRing::validate_cells(
//! //                    vm.memory.data(),
//! //                    ring_addr as usize,
//! //                    ring_bytes as usize,
//! //                )
//! //            } {
//! //                Ok(reg) => { lock_or_recover(&vm.io_rings).insert(ring_id as u32, reg); 0 }
//! //                Err(e) => e.to_neg_errno(),
//! //            }
//! //        })?;
//! //
//! //    linker.func_wrap("unkernel", "wasm_io_ring_kick",
//! //        |caller: Caller<'_, TaskStore>, ring_id: i32, _flags: i32| -> i32 {
//! //            let vm = &caller.data().vm;
//! //            let Some(reg) = lock_or_recover(&vm.io_rings).get(&(ring_id as u32)).copied() else {
//! //                return -io_ring::ENODEV;
//! //            };
//! //            let ring = unsafe { reg.bind_cells(vm.memory.data()) };
//! //            let report = ring.drain_mixed_batch(
//! //                Some(&VmBlockAdapter(vm)),
//! //                vm.net.get().map(VmNetAdapter),
//! //                vm.vsock.get().map(VmVsockAdapter),
//! //                io_ring::IO_RING_MAX_BATCH,
//! //            );
//! //            if report.need_guest_irq {
//! //                vm.set_irq_bits(IRQ_IO_RING_BIT);
//! //            }
//! //            report.drained as i32
//! //        })?;
//! //
//! //    linker.func_wrap("unkernel", "wasm_io_ring_unregister",
//! //        |caller: Caller<'_, TaskStore>, ring_id: i32| -> i32 {
//! //            lock_or_recover(&caller.data().vm.io_rings).remove(&(ring_id as u32));
//! //            0
//! //        })?;
//! ```

use std::cell::UnsafeCell;
use std::fmt;
use std::mem::{align_of, offset_of, size_of};
use std::ops::{BitOr, Range};
use std::sync::Mutex;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering, fence};
use std::time::Instant;

use crate::wasm_os::kernel_wait::{DeviceIrqKind, DeviceIrqRouter, IrqRouteHint};

// ---------------------------------------------------------------------------
// 1. ABI v1 Constants & Exact Wire Layout
// ---------------------------------------------------------------------------

/// Magic number `"KWIR"` (`0x4B574952`) identifying a valid shared-memory I/O ring.
pub const IO_RING_MAGIC: u32 = 0x4B57_4952;
/// Shared-memory I/O ring ABI version.
pub const IO_RING_ABI_VERSION: u32 = 1;
/// Cache-line stride (`128 B`: covers both 64 B x86_64/ARM64 and 128 B Apple Silicon lines).
pub const IO_RING_CACHE_LINE: usize = 128;
/// Minimum supported power-of-2 ring capacity (`64` entries).
pub const IO_RING_MIN_CAP: u32 = 64;
/// Maximum supported power-of-2 ring capacity (`256` entries).
pub const IO_RING_MAX_CAP: u32 = 256;
/// Default/maximum SQEs drained per single `kick()`.
pub const IO_RING_MAX_BATCH: u32 = 64;
/// Fixed control region size (`128 B hdr + 256 B SqRing + 256 B CqRing = 640 B`).
pub const IO_RING_CTRL_BYTES: usize = 640;

/// Maximum per-SQE block transfer size (`16 MiB`, aligned with `vm.rs::MAX_IO_BYTES`).
pub const IO_RING_MAX_IO_BYTES: usize = 16 << 20;
/// Maximum Ethernet frame / LRO / TSO segment size (`65,560 B`, aligned with `vm.rs`).
pub const IO_RING_MAX_PACKET_BYTES: usize = 65_560;
/// Fixed `virtio_vsock_hdr` wire size (`44 B`, aligned with `vsock.rs`).
pub const IO_RING_VSOCK_HDR_BYTES: usize = 44;

/// Dedicated guest IRQ number (`WASM_IRQ_IO_RING = 15`, bit `1 << 15`).
pub const WASM_IRQ_IO_RING: u32 = 15;
/// Dedicated guest IRQ bit mask for `wasm_host_irqs`.
pub const IRQ_IO_RING_BIT: u32 = 1 << WASM_IRQ_IO_RING;

// Negotiated feature bits in `IoRingHeader::features`.
pub const IO_RING_F_BLOCK: u32 = 1 << 0;
pub const IO_RING_F_NET: u32 = 1 << 1;
pub const IO_RING_F_VSOCK: u32 = 1 << 2;
pub const IO_RING_F_IRQ_SUPPRESS: u32 = 1 << 3;

/// Set by the host in `SqRing.flags` while actively draining; guest skips `kick()` when set.
pub const RING_F_HOST_POLLING: u32 = 1 << 0;
/// Set by the guest in `CqRing.flags` when going idle; host raises guest IRQ only when set.
pub const RING_F_GUEST_NEED_IRQ: u32 = 1 << 1;
/// VirtIO-style adaptive completion threshold: when set in `CqRing.flags`, the host raises a
/// guest IRQ only when `cq_tail` crosses `cq_event_idx` (stored at byte offset `520`).
pub const RING_F_EVENT_IDX: u32 = 1 << 2;

// Unified SQE opcodes.
pub const OP_NOP: u8 = 0x00;
pub const OP_BLK_READ: u8 = 0x10;
pub const OP_BLK_WRITE: u8 = 0x11;
pub const OP_BLK_FLUSH: u8 = 0x12;
pub const OP_BLK_DISCARD: u8 = 0x13;
pub const OP_BLK_WRITE_ZEROES: u8 = 0x14;
pub const OP_NET_TX_FRAME: u8 = 0x20;
pub const OP_NET_RX_BUF: u8 = 0x21;
pub const OP_VSOCK_TX_PKT: u8 = 0x30;
pub const OP_VSOCK_RX_BUF: u8 = 0x31;

// Per-SQE flags.
pub const SQE_F_NONE: u8 = 0x00;
/// Block op: interpret `offset_or_port` as 512-byte sectors instead of raw byte offsets.
pub const SQE_F_OFFSET_SECTORS: u8 = 1 << 0;
/// Omit posting a CQE when `res >= 0` (errors always emit a CQE).
pub const SQE_F_SKIP_CQE_ON_OK: u8 = 1 << 1;
/// Ordering barrier hint: complete prior SQEs before this entry.
pub const SQE_F_DRAIN: u8 = 1 << 2;

// Per-CQE flags.
pub const CQE_F_NONE: u32 = 0;
/// Host has additional RX frames/packets queued; guest may re-arm immediately without IRQ.
pub const CQE_F_MORE: u32 = 1 << 0;
/// Block read hit a sparse hole and was zero-filled directly into guest memory.
pub const CQE_F_ZERO_FILLED: u32 = 1 << 1;
pub const CQE_F_SUBSYS_BLK: u32 = 1 << 8;
pub const CQE_F_SUBSYS_NET: u32 = 1 << 9;
pub const CQE_F_SUBSYS_VSOCK: u32 = 1 << 10;

// Linux errno constants (negated in `IoRingCqe::res`).
pub const EIO: i32 = 5;
pub const EAGAIN: i32 = 11;
pub const EFAULT: i32 = 14;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const ENOSPC: i32 = 28;
pub const EROFS: i32 = 30;
pub const EMSGSIZE: i32 = 90;
pub const EOPNOTSUPP: i32 = 95;

// Exact byte offsets inside the 640-byte control header (matching `IO_RING_ABI.h`).
const OFF_HDR_MAGIC: usize = 0;
const OFF_HDR_VERSION: usize = 4;
const OFF_HDR_SQ_CAP: usize = 8;
const OFF_HDR_CQ_CAP: usize = 12;
const OFF_HDR_SQ_MASK: usize = 16;
const OFF_HDR_CQ_MASK: usize = 20;
const OFF_HDR_SQ_OFF: usize = 24;
const OFF_HDR_CQ_OFF: usize = 28;
const OFF_HDR_REGION_BYTES: usize = 32;
const OFF_HDR_FEATURES: usize = 36;

const OFF_SQ_TAIL: usize = 128;
const OFF_SQ_KICKS: usize = 132;
const OFF_SQ_KICKS_SUPPRESSED: usize = 136;
const OFF_SQ_HEAD: usize = 256;
const OFF_SQ_FLAGS: usize = 260;
const OFF_SQ_DROPPED: usize = 264;

const OFF_CQ_TAIL: usize = 384;
const OFF_CQ_OVERFLOW: usize = 388;
const OFF_CQ_IRQS_RAISED: usize = 392;
const OFF_CQ_IRQS_SUPPRESSED: usize = 396;
const OFF_CQ_HEAD: usize = 512;
const OFF_CQ_FLAGS: usize = 516;
const OFF_CQ_EVENT_IDX: usize = 520;

/// Alias for [`IoRingSqe`].
pub type IoSqe = IoRingSqe;
/// Alias for [`IoRingCqe`].
pub type IoCqe = IoRingCqe;
/// Alias for [`SharedMemIoRing`].
pub type SharedIoRing<'a> = SharedMemIoRing<'a>;

/// VirtIO wraparound-safe `vring_need_event(event_idx, new_idx, old_idx)` predicate:
/// returns `true` iff advancing the producer cursor from `old_idx` to `new_idx` crosses past
/// `event_idx` (i.e. completion index `event_idx` was just published).
#[inline]
pub const fn vring_need_event(event_idx: u32, new_idx: u32, old_idx: u32) -> bool {
    new_idx.wrapping_sub(event_idx).wrapping_sub(1) < new_idx.wrapping_sub(old_idx)
}

// ---------------------------------------------------------------------------
// 1b. Adaptive NAPI / Event-Loop IRQ Moderation (`AdaptiveIrqCoalescer`)
// ---------------------------------------------------------------------------

/// Event urgency flags passed to [`AdaptiveIrqCoalescer::on_event`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IrqCoalesceFlags(u32);

impl IrqCoalesceFlags {
    /// Normal non-urgent burst data event (may be coalesced within budget).
    pub const NONE: Self = Self(0);
    /// TCP `PSH` or interactive message boundary: immediate flush when no IRQ is in flight.
    pub const PSH: Self = Self(1 << 0);
    /// TCP `FIN` / `SYN` / `RST` teardown/setup boundary: ALWAYS flushes immediately.
    pub const FIN: Self = Self(1 << 1);
    /// Control frame (ARP / DNS / ICMP / window update): ALWAYS flushes immediately.
    pub const CTRL: Self = Self(1 << 2);
    /// Guest is idle / queue transitioned from empty: ALWAYS flushes immediately (0 µs latency).
    pub const IDLE_GUEST: Self = Self(1 << 3);
    /// VirtIO `vring_need_event(event_idx, new_idx, old_idx)` crossed: ALWAYS flushes immediately.
    pub const EVENT_IDX_HIT: Self = Self(1 << 4);
    /// Earlier host->guest IRQ is still unread/in-flight in the guest's RX queue (NAPI active).
    pub const NAPI_IN_FLIGHT: Self = Self(1 << 5);

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for IrqCoalesceFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

/// Configuration for [`AdaptiveIrqCoalescer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqCoalesceConfig {
    /// Enable adaptive IRQ moderation (when `false`, every event raises an IRQ immediately).
    pub enabled: bool,
    /// Starting batch threshold when entering a burst (default: `8` events).
    pub min_coalesce_frames: u32,
    /// Upper adaptive batch threshold under sustained bursts (default: `32` events).
    pub max_coalesce_frames: u32,
    /// Bounded microsecond ceiling before pending coalesced events must flush (default: `50 µs`).
    pub max_coalesce_us: u64,
    /// Inter-arrival window distinguishing interactive RPCs from bursts (default: `250 µs`).
    /// Events arriving after `>= burst_detect_window_us` of quiet flush immediately (`0` delay).
    pub burst_detect_window_us: u64,
    /// Consecutive sub-window arrivals required before entering burst coalescing (default: `2`).
    pub burst_enter_streak: u32,
}

impl Default for IrqCoalesceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_coalesce_frames: 8,
            max_coalesce_frames: 32,
            max_coalesce_us: 50,
            burst_detect_window_us: 250,
            burst_enter_streak: 2,
        }
    }
}

impl IrqCoalesceConfig {
    /// Disabled baseline (every event raises an IRQ immediately, 0% suppression).
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            min_coalesce_frames: 1,
            max_coalesce_frames: 1,
            max_coalesce_us: 0,
            burst_detect_window_us: 0,
            burst_enter_streak: u32::MAX,
        }
    }
}

/// Reason an IRQ was raised immediately by [`AdaptiveIrqCoalescer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqFlushReason {
    CoalescingDisabled,
    IdleGuest,
    UrgentControl,
    TcpPush,
    EventIdxHit,
    BatchFull,
    BudgetExpired,
}

/// Decision returned by [`AdaptiveIrqCoalescer::on_event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqCoalesceDecision {
    RaiseImmediate(IrqFlushReason),
    Suppress,
}

impl IrqCoalesceDecision {
    #[inline]
    pub const fn should_raise(self) -> bool {
        matches!(self, Self::RaiseImmediate(_))
    }
}

/// Telemetry snapshot returned by [`AdaptiveIrqCoalescer::stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IrqCoalesceStats {
    pub total_events: u64,
    pub irqs_raised: u64,
    pub irqs_suppressed: u64,
    pub immediate_idle_flushes: u64,
    pub immediate_psh_flushes: u64,
    pub immediate_fin_ctrl_flushes: u64,
    pub event_idx_flushes: u64,
    pub batch_flushes: u64,
    pub budget_timeout_flushes: u64,
    pub napi_in_flight_suppressed: u64,
    pub current_target_batch: u32,
    pub pending_coalesced: u32,
}

impl IrqCoalesceStats {
    /// Percentage of host->guest IRQ opportunities suppressed by adaptive coalescing.
    #[inline]
    pub fn suppression_pct(&self) -> f64 {
        let total = self.irqs_raised + self.irqs_suppressed;
        if total == 0 {
            0.0
        } else {
            100.0 * (self.irqs_suppressed as f64) / (total as f64)
        }
    }
}

struct CoalesceInner {
    cfg: IrqCoalesceConfig,
    last_event_ns: u64,
    first_pending_ns: u64,
    pending: u32,
    burst_streak: u32,
    target_batch: u32,
    stats: IrqCoalesceStats,
}

/// Adaptive NAPI / event-loop IRQ coalescer paired with `vring_need_event`.
///
/// Coalesces bursts of small packets, timer ticks, and ring completions within a bounded
/// microsecond budget while guaranteeing immediate flush (`0` added latency) on:
/// - Single-packet interactive RPCs / idle guest (`IDLE_GUEST` or quiet gap `>= burst_detect_window_us`),
/// - TCP `FIN` / `SYN` / `RST` and control frames (`FIN` / `CTRL`),
/// - TCP `PSH` when no IRQ is already in flight (`PSH`),
/// - VirtIO `vring_need_event` crossings (`EVENT_IDX_HIT`).
pub struct AdaptiveIrqCoalescer {
    epoch: Instant,
    inner: Mutex<CoalesceInner>,
}

impl Default for AdaptiveIrqCoalescer {
    fn default() -> Self {
        Self::new(IrqCoalesceConfig::default())
    }
}

impl AdaptiveIrqCoalescer {
    pub fn new(mut cfg: IrqCoalesceConfig) -> Self {
        if cfg.min_coalesce_frames == 0 {
            cfg.min_coalesce_frames = 1;
        }
        if cfg.max_coalesce_frames < cfg.min_coalesce_frames {
            cfg.max_coalesce_frames = cfg.min_coalesce_frames;
        }
        let target_batch = cfg.min_coalesce_frames;
        Self {
            epoch: Instant::now(),
            inner: Mutex::new(CoalesceInner {
                cfg,
                last_event_ns: 0,
                first_pending_ns: 0,
                pending: 0,
                burst_streak: 0,
                target_batch,
                stats: IrqCoalesceStats {
                    current_target_batch: target_batch,
                    ..IrqCoalesceStats::default()
                },
            }),
        }
    }

    #[inline]
    fn now_ns(&self) -> u64 {
        (self.epoch.elapsed().as_nanos() as u64).saturating_add(1)
    }

    #[inline]
    fn lock(&self) -> std::sync::MutexGuard<'_, CoalesceInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_config(&self, mut cfg: IrqCoalesceConfig) {
        if cfg.min_coalesce_frames == 0 {
            cfg.min_coalesce_frames = 1;
        }
        if cfg.max_coalesce_frames < cfg.min_coalesce_frames {
            cfg.max_coalesce_frames = cfg.min_coalesce_frames;
        }
        let mut st = self.lock();
        st.cfg = cfg;
        st.target_batch = cfg.min_coalesce_frames;
        st.pending = 0;
        st.first_pending_ns = 0;
        st.burst_streak = 0;
        st.stats.current_target_batch = st.target_batch;
        st.stats.pending_coalesced = 0;
    }

    pub fn config(&self) -> IrqCoalesceConfig {
        self.lock().cfg
    }

    pub fn stats(&self) -> IrqCoalesceStats {
        let st = self.lock();
        let mut snap = st.stats;
        snap.current_target_batch = st.target_batch;
        snap.pending_coalesced = st.pending;
        snap
    }

    pub fn reset_stats(&self) {
        let mut st = self.lock();
        let tb = st.cfg.min_coalesce_frames;
        st.last_event_ns = 0;
        st.first_pending_ns = 0;
        st.pending = 0;
        st.burst_streak = 0;
        st.target_batch = tb;
        st.stats = IrqCoalesceStats {
            current_target_batch: tb,
            ..IrqCoalesceStats::default()
        };
    }

    #[inline]
    pub fn has_pending(&self) -> bool {
        self.lock().pending > 0
    }

    /// Record `event_count` newly produced packets/completions/timers with urgency `flags` and
    /// decide whether the host should raise a guest IRQ now or coalesce/suppress it.
    pub fn on_event(&self, event_count: u32, flags: IrqCoalesceFlags) -> IrqCoalesceDecision {
        let count = event_count.max(1);
        let now_ns = self.now_ns();
        let mut st = self.lock();
        st.stats.total_events += u64::from(count);

        if !st.cfg.enabled {
            st.pending = 0;
            st.first_pending_ns = 0;
            st.last_event_ns = now_ns;
            st.stats.irqs_raised += 1;
            return IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::CoalescingDisabled);
        }

        // 1. FIN / SYN / RST / CTRL frames ALWAYS flush immediately with 0 delay.
        if flags.contains(IrqCoalesceFlags::FIN) || flags.contains(IrqCoalesceFlags::CTRL) {
            st.pending = 0;
            st.first_pending_ns = 0;
            st.last_event_ns = now_ns;
            st.stats.irqs_raised += 1;
            st.stats.immediate_fin_ctrl_flushes += 1;
            return IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::UrgentControl);
        }

        // 2. VirtIO `vring_need_event` hit ALWAYS flushes immediately.
        if flags.contains(IrqCoalesceFlags::EVENT_IDX_HIT) {
            st.pending = 0;
            st.first_pending_ns = 0;
            st.last_event_ns = now_ns;
            st.stats.irqs_raised += 1;
            st.stats.event_idx_flushes += 1;
            return IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::EventIdxHit);
        }

        // 3. NAPI IRQ-in-flight suppression: an earlier IRQ is already pending/waking the guest
        //    and the guest has not drained the RX queue to empty yet -> skip redundant IRQ!
        if flags.contains(IrqCoalesceFlags::NAPI_IN_FLIGHT) {
            st.burst_streak = st.burst_streak.saturating_add(1);
            st.last_event_ns = now_ns;
            if st.target_batch < st.cfg.max_coalesce_frames {
                st.target_batch = (st.target_batch + 2).min(st.cfg.max_coalesce_frames);
            }
            st.stats.irqs_suppressed += 1;
            st.stats.napi_in_flight_suppressed += 1;
            return IrqCoalesceDecision::Suppress;
        }

        let quiet_gap = st.last_event_ns == 0
            || now_ns.saturating_sub(st.last_event_ns)
                >= st.cfg.burst_detect_window_us.saturating_mul(1_000);

        // 4. Explicit idle guest -> immediate IRQ (0 added latency!).
        if flags.contains(IrqCoalesceFlags::IDLE_GUEST) {
            if quiet_gap {
                st.burst_streak = 0;
                st.target_batch = st.cfg.min_coalesce_frames;
            }
            st.pending = 0;
            st.first_pending_ns = 0;
            st.last_event_ns = now_ns;
            st.stats.irqs_raised += 1;
            st.stats.immediate_idle_flushes += 1;
            return IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::IdleGuest);
        }

        // 5. TCP PSH when no IRQ is in flight -> immediate flush so RPC boundaries incur 0 delay.
        if flags.contains(IrqCoalesceFlags::PSH) {
            if quiet_gap {
                st.burst_streak = 0;
                st.target_batch = st.cfg.min_coalesce_frames;
            } else {
                st.burst_streak = st.burst_streak.saturating_add(1);
            }
            st.pending = 0;
            st.first_pending_ns = 0;
            st.last_event_ns = now_ns;
            st.stats.irqs_raised += 1;
            st.stats.immediate_psh_flushes += 1;
            return IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::TcpPush);
        }

        // 6. Quiet inter-arrival gap (>= burst_detect_window_us) -> interactive single packet,
        //    raise immediately with 0 added latency.
        if quiet_gap {
            st.burst_streak = 0;
            st.target_batch = st.cfg.min_coalesce_frames;
            st.pending = 0;
            st.first_pending_ns = 0;
            st.last_event_ns = now_ns;
            st.stats.irqs_raised += 1;
            st.stats.immediate_idle_flushes += 1;
            return IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::IdleGuest);
        }

        // 6. Active burst moderation (non-PSH data / timers / CQEs within burst_detect_window_us).
        st.burst_streak = st.burst_streak.saturating_add(1);
        st.last_event_ns = now_ns;

        if st.burst_streak < st.cfg.burst_enter_streak {
            st.pending = 0;
            st.first_pending_ns = 0;
            st.stats.irqs_raised += 1;
            st.stats.immediate_idle_flushes += 1;
            return IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::IdleGuest);
        }

        if st.pending == 0 {
            st.first_pending_ns = now_ns;
        }
        st.pending = st.pending.saturating_add(count);

        if st.pending >= st.target_batch {
            st.pending = 0;
            st.first_pending_ns = 0;
            st.target_batch = (st.target_batch + 4).min(st.cfg.max_coalesce_frames);
            st.stats.irqs_raised += 1;
            st.stats.batch_flushes += 1;
            return IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::BatchFull);
        }

        let budget_ns = st.cfg.max_coalesce_us.saturating_mul(1_000);
        if budget_ns == 0 || now_ns.saturating_sub(st.first_pending_ns) >= budget_ns {
            st.pending = 0;
            st.first_pending_ns = 0;
            st.stats.irqs_raised += 1;
            st.stats.budget_timeout_flushes += 1;
            return IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::BudgetExpired);
        }

        st.stats.irqs_suppressed += 1;
        IrqCoalesceDecision::Suppress
    }

    /// Check whether pending coalesced events have reached the bounded `max_coalesce_us`
    /// ceiling; if so, clears pending state and returns `true` so caller raises the IRQ.
    pub fn poll_flush_expired(&self) -> bool {
        let now_ns = self.now_ns();
        let mut st = self.lock();
        if st.pending == 0 {
            return false;
        }
        let budget_ns = st.cfg.max_coalesce_us.saturating_mul(1_000);
        if now_ns.saturating_sub(st.first_pending_ns) >= budget_ns {
            st.pending = 0;
            st.first_pending_ns = 0;
            st.stats.irqs_raised += 1;
            st.stats.budget_timeout_flushes += 1;
            true
        } else {
            false
        }
    }

    /// Unconditionally flush any pending coalesced events, returning `true` if an IRQ is due.
    pub fn force_flush_if_pending(&self) -> bool {
        let mut st = self.lock();
        if st.pending == 0 {
            return false;
        }
        st.pending = 0;
        st.first_pending_ns = 0;
        st.stats.irqs_raised += 1;
        st.stats.budget_timeout_flushes += 1;
        true
    }
}

/// Unified Submission Queue Entry (`32 B`, exact zero-padding little-endian).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoRingSqe {
    pub opcode: u8,
    pub flags: u8,
    pub dev_id: u16,
    pub len: u32,
    pub user_data: u64,
    pub guest_addr: u64,
    pub offset_or_port: u64,
}

/// Unified Completion Queue Entry (`16 B`, exact zero-padding little-endian).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoRingCqe {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

/// Exact `128 B` header mirror of `struct kw_io_ring_hdr` in `IO_RING_ABI.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoRingHeader {
    pub magic: u32,
    pub version: u32,
    pub sq_cap: u32,
    pub cq_cap: u32,
    pub sq_mask: u32,
    pub cq_mask: u32,
    pub sq_off: u32,
    pub cq_off: u32,
    pub region_bytes: u32,
    pub features: u32,
    pub _pad0: [u8; 88],
}

/// Exact `256 B` mirror of `struct kw_io_sq_ring` (2 × 128 B cache lines).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqRingLayout {
    pub tail: u32,
    pub kicks: u32,
    pub kicks_suppressed: u32,
    pub _reserved_prod: u32,
    pub _pad_prod: [u8; 112],
    pub head: u32,
    pub flags: u32,
    pub dropped: u32,
    pub _reserved_cons: u32,
    pub _pad_cons: [u8; 112],
}

/// Exact `256 B` mirror of `struct kw_io_cq_ring` (2 × 128 B cache lines).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CqRingLayout {
    pub tail: u32,
    pub overflow: u32,
    pub irqs_raised: u32,
    pub irqs_suppressed: u32,
    pub _pad_prod: [u8; 112],
    pub head: u32,
    pub flags: u32,
    pub _reserved_cons0: u32,
    pub _reserved_cons1: u32,
    pub _pad_cons: [u8; 112],
}

/// Fixed `640 B` control block mirror of `struct kw_io_ring_ctrl`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoRingCtrlLayout {
    pub hdr: IoRingHeader,
    pub sq: SqRingLayout,
    pub cq: CqRingLayout,
}

// Compile-time ABI size & field-offset verification (100% parity with `IO_RING_ABI.h`).
const _: () = {
    assert!(size_of::<IoRingHeader>() == 128);
    assert!(size_of::<SqRingLayout>() == 256);
    assert!(size_of::<CqRingLayout>() == 256);
    assert!(size_of::<IoRingCtrlLayout>() == IO_RING_CTRL_BYTES);
    assert!(size_of::<IoRingSqe>() == 32);
    assert!(size_of::<IoRingCqe>() == 16);

    assert!(offset_of!(IoRingCtrlLayout, hdr) == 0);
    assert!(offset_of!(IoRingCtrlLayout, sq) == 128);
    assert!(offset_of!(IoRingCtrlLayout, cq) == 384);
    assert!(offset_of!(SqRingLayout, tail) == 0);
    assert!(offset_of!(SqRingLayout, head) == 128);
    assert!(offset_of!(SqRingLayout, flags) == 132);
    assert!(offset_of!(CqRingLayout, tail) == 0);
    assert!(offset_of!(CqRingLayout, head) == 128);
    assert!(offset_of!(CqRingLayout, flags) == 132);
    assert!(offset_of!(CqRingLayout, _reserved_cons0) == 136);
    assert!(offset_of!(IoRingCtrlLayout, cq) + offset_of!(CqRingLayout, _reserved_cons0) == OFF_CQ_EVENT_IDX);

    assert!(offset_of!(IoRingSqe, opcode) == 0);
    assert!(offset_of!(IoRingSqe, flags) == 1);
    assert!(offset_of!(IoRingSqe, dev_id) == 2);
    assert!(offset_of!(IoRingSqe, len) == 4);
    assert!(offset_of!(IoRingSqe, user_data) == 8);
    assert!(offset_of!(IoRingSqe, guest_addr) == 16);
    assert!(offset_of!(IoRingSqe, offset_or_port) == 24);

    assert!(offset_of!(IoRingCqe, user_data) == 0);
    assert!(offset_of!(IoRingCqe, res) == 8);
    assert!(offset_of!(IoRingCqe, flags) == 12);
};

/// Compute the 128-byte-aligned byte offset of the CQ array for a given `sq_cap`.
#[inline]
pub const fn ring_cq_offset(sq_cap: u32) -> usize {
    let raw = IO_RING_CTRL_BYTES + (sq_cap as usize) * size_of::<IoRingSqe>();
    (raw + (IO_RING_CACHE_LINE - 1)) & !(IO_RING_CACHE_LINE - 1)
}

/// Compute total allocation size in bytes (128-byte aligned) for `(sq_cap, cq_cap)`.
#[inline]
pub const fn ring_region_size(sq_cap: u32, cq_cap: u32) -> usize {
    let raw = ring_cq_offset(sq_cap) + (cq_cap as usize) * size_of::<IoRingCqe>();
    (raw + (IO_RING_CACHE_LINE - 1)) & !(IO_RING_CACHE_LINE - 1)
}

// ---------------------------------------------------------------------------
// 2. Errors & Reports
// ---------------------------------------------------------------------------

/// Validation errors returned when attaching or registering a guest shared-memory ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingError {
    MisalignedBase,
    OutOfBounds,
    BadMagic(u32),
    UnsupportedVersion(u32),
    InvalidCapacity { sq_cap: u32, cq_cap: u32 },
    InvalidMask,
    InvalidLayout,
}

impl RingError {
    /// Convert a registration/validation error to a negated Linux errno.
    #[inline]
    pub const fn to_neg_errno(self) -> i32 {
        match self {
            Self::OutOfBounds => -EFAULT,
            Self::MisalignedBase
            | Self::BadMagic(_)
            | Self::UnsupportedVersion(_)
            | Self::InvalidCapacity { .. }
            | Self::InvalidMask
            | Self::InvalidLayout => -EINVAL,
        }
    }
}

impl fmt::Display for RingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MisalignedBase => write!(f, "ring base is not 128-byte aligned"),
            Self::OutOfBounds => write!(f, "ring region extends outside guest memory"),
            Self::BadMagic(m) => write!(f, "bad ring magic 0x{m:08x}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported ring ABI version {v}"),
            Self::InvalidCapacity { sq_cap, cq_cap } => {
                write!(f, "invalid ring capacities sq={sq_cap} cq={cq_cap}")
            }
            Self::InvalidMask => write!(f, "ring mask does not match cap - 1"),
            Self::InvalidLayout => write!(f, "invalid/overlapping SQ or CQ array layout"),
        }
    }
}

impl std::error::Error for RingError {}

/// Outcome of a single host batch drain (`kick()`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KickReport {
    /// Number of SQEs consumed in this drain call.
    pub drained: u32,
    /// Number of CQEs published to the completion ring.
    pub posted_cqes: u32,
    /// `true` iff the guest armed `RING_F_GUEST_NEED_IRQ` and the host must raise
    /// `WASM_IRQ_IO_RING` (or the subsystem IRQ).
    pub need_guest_irq: bool,
    /// `true` if additional SQEs remained pending when the batch cap or CQ full was reached.
    pub more_sqes_pending: bool,
    /// Number of SQEs completed with `-EFAULT` due to out-of-bounds guest pointers.
    pub fault_rejects: u32,
}

/// Telemetry counters observed in the ring control block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RingStats {
    pub sq_head: u32,
    pub sq_tail: u32,
    pub cq_head: u32,
    pub cq_tail: u32,
    pub sq_flags: u32,
    pub cq_flags: u32,
    pub sq_kicks: u32,
    pub sq_kicks_suppressed: u32,
    pub sq_dropped: u32,
    pub cq_overflow: u32,
    pub cq_irqs_raised: u32,
    pub cq_irqs_suppressed: u32,
}

/// Result returned by a per-SQE handler callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoRingCompletion {
    pub res: i32,
    pub flags: u32,
}

impl IoRingCompletion {
    #[inline]
    pub const fn ok(res: i32, flags: u32) -> Self {
        Self { res, flags }
    }

    #[inline]
    pub const fn err(errno: i32, flags: u32) -> Self {
        Self {
            res: -errno.abs(),
            flags,
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Atomic Shared-Memory Primitives (`&[AtomicU8]` / `&[UnsafeCell<u8>]`)
// ---------------------------------------------------------------------------

/// Strictly bounds-checked guest linear memory view (`&[AtomicU8]`).
///
/// All reads/writes are atomic and data-race-free under concurrent guest access.
#[derive(Clone, Copy)]
pub struct GuestMemoryView<'a> {
    mem: &'a [AtomicU8],
}

impl<'a> GuestMemoryView<'a> {
    #[inline]
    pub const fn new(mem: &'a [AtomicU8]) -> Self {
        Self { mem }
    }

    /// Wrap `wasmtime::SharedMemory::data()` (`&[UnsafeCell<u8>]`) as an atomic byte view.
    ///
    /// # Safety
    /// Every byte in `cells` must be backed by valid Wasm shared linear memory for `'a`
    /// and accessed concurrently only via atomic operations (which Wasmtime's `SharedMemory`
    /// and Wasm atomics uphold). `AtomicU8` has identical size (`1`), alignment (`1`), and
    /// `#[repr(transparent)]` layout to `UnsafeCell<u8>`.
    #[inline]
    pub unsafe fn from_shared_memory_cells(cells: &'a [UnsafeCell<u8>]) -> Self {
        const {
            assert!(size_of::<AtomicU8>() == size_of::<UnsafeCell<u8>>());
            assert!(align_of::<AtomicU8>() == align_of::<UnsafeCell<u8>>());
        }
        // SAFETY: Identical size, alignment, and transparent representation; caller guarantees
        // shared atomic access discipline for `'a`.
        let mem = unsafe { std::slice::from_raw_parts(cells.as_ptr().cast::<AtomicU8>(), cells.len()) };
        Self { mem }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.mem.len()
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.mem.is_empty()
    }

    #[inline]
    pub const fn as_slice(&self) -> &'a [AtomicU8] {
        self.mem
    }

    /// Validate that `[addr, addr + len)` is strictly within `[0, memory_bytes)` without
    /// integer overflow. Returns `None` (`-EFAULT`) if out of bounds.
    #[inline]
    pub fn checked_range(&self, addr: u64, len: u64) -> Option<Range<usize>> {
        let start = usize::try_from(addr).ok()?;
        let len_usize = usize::try_from(len).ok()?;
        let end = start.checked_add(len_usize)?;
        if end > self.mem.len() {
            return None;
        }
        Some(start..end)
    }

    /// Atomically read `[addr, addr + dst.len())` into `dst`. Returns `false` if OOB.
    pub fn read_bytes(&self, addr: usize, dst: &mut [u8]) -> bool {
        let Some(end) = addr.checked_add(dst.len()) else {
            return false;
        };
        let Some(slice) = self.mem.get(addr..end) else {
            return false;
        };
        atomic_copy_from_guest(slice, dst);
        true
    }

    /// Atomically write `src` into `[addr, addr + src.len())`. Returns `false` if OOB.
    pub fn write_bytes(&self, addr: usize, src: &[u8]) -> bool {
        let Some(end) = addr.checked_add(src.len()) else {
            return false;
        };
        let Some(slice) = self.mem.get(addr..end) else {
            return false;
        };
        atomic_copy_to_guest(slice, src);
        true
    }

    /// Atomically zero-fill `[addr, addr + len)`. Returns `false` if OOB.
    pub fn zero_bytes(&self, addr: usize, len: usize) -> bool {
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        let Some(slice) = self.mem.get(addr..end) else {
            return false;
        };
        atomic_zero_guest(slice);
        true
    }
}

#[inline]
fn atomic_copy_from_guest(src: &[AtomicU8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    let len = dst.len();
    let src_base = src.as_ptr();
    let dst_base = dst.as_mut_ptr();
    let mut off = 0usize;

    #[cfg(target_has_atomic = "64")]
    {
        while off < len && !((src_base as usize + off).is_multiple_of(8)) {
            dst[off] = src[off].load(Ordering::Relaxed);
            off += 1;
        }
        while len - off >= 32 {
            for k in 0..4 {
                let p = off + k * 8;
                // SAFETY: `p + 8 <= len == src.len() == dst.len()` and `src_base + p` is 8-byte aligned.
                unsafe {
                    let sptr = src_base.add(p).cast::<u64>().cast_mut();
                    let word = AtomicU64::from_ptr(sptr).load(Ordering::Relaxed);
                    std::ptr::write_unaligned(dst_base.add(p).cast::<u64>(), word);
                }
            }
            off += 32;
        }
        while len - off >= 8 {
            // SAFETY: `off + 8 <= len` and `src_base + off` is 8-byte aligned.
            unsafe {
                let sptr = src_base.add(off).cast::<u64>().cast_mut();
                let word = AtomicU64::from_ptr(sptr).load(Ordering::Relaxed);
                std::ptr::write_unaligned(dst_base.add(off).cast::<u64>(), word);
            }
            off += 8;
        }
    }

    while off < len && !((src_base as usize + off).is_multiple_of(4)) {
        dst[off] = src[off].load(Ordering::Relaxed);
        off += 1;
    }
    while len - off >= 4 {
        // SAFETY: `off + 4 <= len` and `src_base + off` is 4-byte aligned.
        unsafe {
            let sptr = src_base.add(off).cast::<u32>().cast_mut();
            let word = AtomicU32::from_ptr(sptr).load(Ordering::Relaxed);
            std::ptr::write_unaligned(dst_base.add(off).cast::<u32>(), word);
        }
        off += 4;
    }
    while off < len {
        dst[off] = src[off].load(Ordering::Relaxed);
        off += 1;
    }
}

#[inline]
fn atomic_copy_to_guest(dst: &[AtomicU8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    let len = src.len();
    let dst_base = dst.as_ptr();
    let src_base = src.as_ptr();
    let mut off = 0usize;

    #[cfg(target_has_atomic = "64")]
    {
        while off < len && !((dst_base as usize + off).is_multiple_of(8)) {
            dst[off].store(src[off], Ordering::Relaxed);
            off += 1;
        }
        while len - off >= 32 {
            for k in 0..4 {
                let p = off + k * 8;
                // SAFETY: `p + 8 <= len == dst.len() == src.len()` and `dst_base + p` is 8-byte aligned.
                unsafe {
                    let word = std::ptr::read_unaligned(src_base.add(p).cast::<u64>());
                    let dptr = dst_base.add(p).cast::<u64>().cast_mut();
                    AtomicU64::from_ptr(dptr).store(word, Ordering::Relaxed);
                }
            }
            off += 32;
        }
        while len - off >= 8 {
            // SAFETY: `off + 8 <= len` and `dst_base + off` is 8-byte aligned.
            unsafe {
                let word = std::ptr::read_unaligned(src_base.add(off).cast::<u64>());
                let dptr = dst_base.add(off).cast::<u64>().cast_mut();
                AtomicU64::from_ptr(dptr).store(word, Ordering::Relaxed);
            }
            off += 8;
        }
    }

    while off < len && !((dst_base as usize + off).is_multiple_of(4)) {
        dst[off].store(src[off], Ordering::Relaxed);
        off += 1;
    }
    while len - off >= 4 {
        // SAFETY: `off + 4 <= len` and `dst_base + off` is 4-byte aligned.
        unsafe {
            let word = std::ptr::read_unaligned(src_base.add(off).cast::<u32>());
            let dptr = dst_base.add(off).cast::<u32>().cast_mut();
            AtomicU32::from_ptr(dptr).store(word, Ordering::Relaxed);
        }
        off += 4;
    }
    while off < len {
        dst[off].store(src[off], Ordering::Relaxed);
        off += 1;
    }
}

#[inline]
fn atomic_zero_guest(dst: &[AtomicU8]) {
    let len = dst.len();
    let dst_base = dst.as_ptr();
    let mut off = 0usize;

    #[cfg(target_has_atomic = "64")]
    {
        while off < len && !((dst_base as usize + off).is_multiple_of(8)) {
            dst[off].store(0, Ordering::Relaxed);
            off += 1;
        }
        while len - off >= 32 {
            for k in 0..4 {
                let p = off + k * 8;
                // SAFETY: `p + 8 <= len == dst.len()` and `dst_base + p` is 8-byte aligned.
                unsafe {
                    let dptr = dst_base.add(p).cast::<u64>().cast_mut();
                    AtomicU64::from_ptr(dptr).store(0, Ordering::Relaxed);
                }
            }
            off += 32;
        }
        while len - off >= 8 {
            // SAFETY: `off + 8 <= len` and `dst_base + off` is 8-byte aligned.
            unsafe {
                let dptr = dst_base.add(off).cast::<u64>().cast_mut();
                AtomicU64::from_ptr(dptr).store(0, Ordering::Relaxed);
            }
            off += 8;
        }
    }

    while off < len && !((dst_base as usize + off).is_multiple_of(4)) {
        dst[off].store(0, Ordering::Relaxed);
        off += 1;
    }
    while len - off >= 4 {
        // SAFETY: `off + 4 <= len` and `dst_base + off` is 4-byte aligned.
        unsafe {
            let dptr = dst_base.add(off).cast::<u32>().cast_mut();
            AtomicU32::from_ptr(dptr).store(0, Ordering::Relaxed);
        }
        off += 4;
    }
    while off < len {
        dst[off].store(0, Ordering::Relaxed);
        off += 1;
    }
}

#[inline]
fn load_le_u32_relaxed(mem: &[AtomicU8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    atomic_copy_from_guest(&mem[off..off + 4], &mut b);
    u32::from_le_bytes(b)
}

#[inline]
fn store_le_u32_relaxed(mem: &[AtomicU8], off: usize, val: u32) {
    let b = val.to_le_bytes();
    atomic_copy_to_guest(&mem[off..off + 4], &b);
}

#[inline]
fn atomic_u32_ref(mem: &[AtomicU8], off: usize) -> &AtomicU32 {
    debug_assert!(off + 4 <= mem.len());
    let ptr = unsafe { mem.as_ptr().add(off) }.cast::<u32>().cast_mut();
    debug_assert!((ptr as usize).is_multiple_of(align_of::<AtomicU32>()));
    // SAFETY: Caller verified `off + 4 <= mem.len()` and 4-byte host pointer alignment
    // (guaranteed by `SharedMemIoRing::attach` requiring 128-byte aligned ring base & pointer).
    unsafe { AtomicU32::from_ptr(ptr) }
}

#[inline]
fn load_atomic_le_u32(mem: &[AtomicU8], off: usize, order: Ordering) -> u32 {
    u32::from_le(atomic_u32_ref(mem, off).load(order))
}

#[inline]
fn store_atomic_le_u32(mem: &[AtomicU8], off: usize, val: u32, order: Ordering) {
    atomic_u32_ref(mem, off).store(val.to_le(), order);
}

#[inline]
fn fetch_add_le_u32_relaxed(mem: &[AtomicU8], off: usize, delta: u32) {
    if delta == 0 {
        return;
    }
    #[cfg(target_endian = "little")]
    {
        atomic_u32_ref(mem, off).fetch_add(delta, Ordering::Relaxed);
    }
    #[cfg(target_endian = "big")]
    {
        let cur = load_atomic_le_u32(mem, off, Ordering::Relaxed);
        store_atomic_le_u32(mem, off, cur.wrapping_add(delta), Ordering::Relaxed);
    }
}

#[inline]
fn read_sqe_at(mem: &[AtomicU8], off: usize) -> IoRingSqe {
    debug_assert!(off + 32 <= mem.len());
    #[cfg(target_has_atomic = "64")]
    {
        let base = unsafe { mem.as_ptr().add(off) };
        if (base as usize).is_multiple_of(8) {
            // SAFETY: `off + 32 <= mem.len()` and `base` is 8-byte aligned.
            let (w0, w1, w2, w3) = unsafe {
                (
                    u64::from_le(AtomicU64::from_ptr(base.cast::<u64>().cast_mut()).load(Ordering::Relaxed)),
                    u64::from_le(AtomicU64::from_ptr(base.add(8).cast::<u64>().cast_mut()).load(Ordering::Relaxed)),
                    u64::from_le(AtomicU64::from_ptr(base.add(16).cast::<u64>().cast_mut()).load(Ordering::Relaxed)),
                    u64::from_le(AtomicU64::from_ptr(base.add(24).cast::<u64>().cast_mut()).load(Ordering::Relaxed)),
                )
            };
            return IoRingSqe {
                opcode: (w0 & 0xFF) as u8,
                flags: ((w0 >> 8) & 0xFF) as u8,
                dev_id: ((w0 >> 16) & 0xFFFF) as u16,
                len: (w0 >> 32) as u32,
                user_data: w1,
                guest_addr: w2,
                offset_or_port: w3,
            };
        }
    }
    let mut raw = [0u8; 32];
    atomic_copy_from_guest(&mem[off..off + 32], &mut raw);
    IoRingSqe {
        opcode: raw[0],
        flags: raw[1],
        dev_id: u16::from_le_bytes([raw[2], raw[3]]),
        len: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        user_data: u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]),
        guest_addr: u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]),
        offset_or_port: u64::from_le_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]),
    }
}

#[inline]
fn write_sqe_at(mem: &[AtomicU8], off: usize, sqe: &IoRingSqe) {
    debug_assert!(off + 32 <= mem.len());
    #[cfg(target_has_atomic = "64")]
    {
        let base = unsafe { mem.as_ptr().add(off) };
        if (base as usize).is_multiple_of(8) {
            let w0 = u64::from(sqe.opcode)
                | (u64::from(sqe.flags) << 8)
                | (u64::from(sqe.dev_id) << 16)
                | (u64::from(sqe.len) << 32);
            // SAFETY: `off + 32 <= mem.len()` and `base` is 8-byte aligned.
            unsafe {
                AtomicU64::from_ptr(base.cast::<u64>().cast_mut()).store(w0.to_le(), Ordering::Relaxed);
                AtomicU64::from_ptr(base.add(8).cast::<u64>().cast_mut()).store(sqe.user_data.to_le(), Ordering::Relaxed);
                AtomicU64::from_ptr(base.add(16).cast::<u64>().cast_mut()).store(sqe.guest_addr.to_le(), Ordering::Relaxed);
                AtomicU64::from_ptr(base.add(24).cast::<u64>().cast_mut()).store(sqe.offset_or_port.to_le(), Ordering::Relaxed);
            }
            return;
        }
    }
    let mut raw = [0u8; 32];
    raw[0] = sqe.opcode;
    raw[1] = sqe.flags;
    raw[2..4].copy_from_slice(&sqe.dev_id.to_le_bytes());
    raw[4..8].copy_from_slice(&sqe.len.to_le_bytes());
    raw[8..16].copy_from_slice(&sqe.user_data.to_le_bytes());
    raw[16..24].copy_from_slice(&sqe.guest_addr.to_le_bytes());
    raw[24..32].copy_from_slice(&sqe.offset_or_port.to_le_bytes());
    atomic_copy_to_guest(&mem[off..off + 32], &raw);
}

#[inline]
fn read_cqe_at(mem: &[AtomicU8], off: usize) -> IoRingCqe {
    debug_assert!(off + 16 <= mem.len());
    #[cfg(target_has_atomic = "64")]
    {
        let base = unsafe { mem.as_ptr().add(off) };
        if (base as usize).is_multiple_of(8) {
            // SAFETY: `off + 16 <= mem.len()` and `base` is 8-byte aligned.
            let (w0, w1) = unsafe {
                (
                    u64::from_le(AtomicU64::from_ptr(base.cast::<u64>().cast_mut()).load(Ordering::Relaxed)),
                    u64::from_le(AtomicU64::from_ptr(base.add(8).cast::<u64>().cast_mut()).load(Ordering::Relaxed)),
                )
            };
            return IoRingCqe {
                user_data: w0,
                res: (w1 as u32) as i32,
                flags: (w1 >> 32) as u32,
            };
        }
    }
    let mut raw = [0u8; 16];
    atomic_copy_from_guest(&mem[off..off + 16], &mut raw);
    IoRingCqe {
        user_data: u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]),
        res: i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        flags: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
    }
}

#[inline]
fn write_cqe_at(mem: &[AtomicU8], off: usize, cqe: &IoRingCqe) {
    debug_assert!(off + 16 <= mem.len());
    #[cfg(target_has_atomic = "64")]
    {
        let base = unsafe { mem.as_ptr().add(off) };
        if (base as usize).is_multiple_of(8) {
            let w1 = u64::from(cqe.res as u32) | (u64::from(cqe.flags) << 32);
            // SAFETY: `off + 16 <= mem.len()` and `base` is 8-byte aligned.
            unsafe {
                AtomicU64::from_ptr(base.cast::<u64>().cast_mut()).store(cqe.user_data.to_le(), Ordering::Relaxed);
                AtomicU64::from_ptr(base.add(8).cast::<u64>().cast_mut()).store(w1.to_le(), Ordering::Relaxed);
            }
            return;
        }
    }
    let mut raw = [0u8; 16];
    raw[0..8].copy_from_slice(&cqe.user_data.to_le_bytes());
    raw[8..12].copy_from_slice(&cqe.res.to_le_bytes());
    raw[12..16].copy_from_slice(&cqe.flags.to_le_bytes());
    atomic_copy_to_guest(&mem[off..off + 16], &raw);
}

// ---------------------------------------------------------------------------
// 4. Cached Ring Registration & `SharedMemIoRing` Host Batch Drain Engine
// ---------------------------------------------------------------------------

/// Immutable, host-validated ring geometry cached at `wasm_io_ring_register()` time.
///
/// Storing this descriptor in `VmState` guarantees that subsequent guest mutations to the
/// in-memory header cannot corrupt host array bounds or masks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisteredIoRing {
    pub ring_base: usize,
    pub sq_cap: u32,
    pub cq_cap: u32,
    pub sq_mask: u32,
    pub cq_mask: u32,
    pub sq_off: usize,
    pub cq_off: usize,
    pub region_bytes: usize,
    pub features: u32,
}

impl RegisteredIoRing {
    /// Validate a guest-initialized ring inside `mem` and return a cached descriptor.
    pub fn validate(
        mem: &[AtomicU8],
        ring_base: usize,
        declared_bytes: usize,
    ) -> Result<Self, RingError> {
        let ptr_addr = (mem.as_ptr() as usize).wrapping_add(ring_base);
        if !ring_base.is_multiple_of(IO_RING_CACHE_LINE)
            || !ptr_addr.is_multiple_of(align_of::<AtomicU32>())
        {
            return Err(RingError::MisalignedBase);
        }
        let ctrl_end = ring_base
            .checked_add(IO_RING_CTRL_BYTES)
            .ok_or(RingError::OutOfBounds)?;
        if ctrl_end > mem.len() || declared_bytes < IO_RING_CTRL_BYTES {
            return Err(RingError::OutOfBounds);
        }

        let magic = load_le_u32_relaxed(mem, ring_base + OFF_HDR_MAGIC);
        if magic != IO_RING_MAGIC {
            return Err(RingError::BadMagic(magic));
        }
        let version = load_le_u32_relaxed(mem, ring_base + OFF_HDR_VERSION);
        if version != IO_RING_ABI_VERSION {
            return Err(RingError::UnsupportedVersion(version));
        }

        let sq_cap = load_le_u32_relaxed(mem, ring_base + OFF_HDR_SQ_CAP);
        let cq_cap = load_le_u32_relaxed(mem, ring_base + OFF_HDR_CQ_CAP);
        if !sq_cap.is_power_of_two()
            || !(IO_RING_MIN_CAP..=IO_RING_MAX_CAP).contains(&sq_cap)
            || !cq_cap.is_power_of_two()
            || !(IO_RING_MIN_CAP..=IO_RING_MAX_CAP).contains(&cq_cap)
        {
            return Err(RingError::InvalidCapacity { sq_cap, cq_cap });
        }

        let sq_mask = load_le_u32_relaxed(mem, ring_base + OFF_HDR_SQ_MASK);
        let cq_mask = load_le_u32_relaxed(mem, ring_base + OFF_HDR_CQ_MASK);
        if sq_mask != sq_cap - 1 || cq_mask != cq_cap - 1 {
            return Err(RingError::InvalidMask);
        }

        let sq_off = load_le_u32_relaxed(mem, ring_base + OFF_HDR_SQ_OFF) as usize;
        let cq_off = load_le_u32_relaxed(mem, ring_base + OFF_HDR_CQ_OFF) as usize;
        let region_bytes = load_le_u32_relaxed(mem, ring_base + OFF_HDR_REGION_BYTES) as usize;
        let features = load_le_u32_relaxed(mem, ring_base + OFF_HDR_FEATURES);

        let sq_bytes = (sq_cap as usize) * size_of::<IoRingSqe>();
        let cq_bytes = (cq_cap as usize) * size_of::<IoRingCqe>();
        if sq_off < IO_RING_CTRL_BYTES
            || !sq_off.is_multiple_of(IO_RING_CACHE_LINE)
            || !cq_off.is_multiple_of(IO_RING_CACHE_LINE)
        {
            return Err(RingError::InvalidLayout);
        }
        let sq_end = sq_off.checked_add(sq_bytes).ok_or(RingError::InvalidLayout)?;
        if cq_off < sq_end {
            return Err(RingError::InvalidLayout);
        }
        let cq_end = cq_off.checked_add(cq_bytes).ok_or(RingError::InvalidLayout)?;
        if region_bytes < cq_end || region_bytes > declared_bytes {
            return Err(RingError::OutOfBounds);
        }
        let total_end = ring_base
            .checked_add(region_bytes)
            .ok_or(RingError::OutOfBounds)?;
        if total_end > mem.len() {
            return Err(RingError::OutOfBounds);
        }

        Ok(Self {
            ring_base,
            sq_cap,
            cq_cap,
            sq_mask,
            cq_mask,
            sq_off,
            cq_off,
            region_bytes,
            features,
        })
    }

    /// Convenience wrapper accepting `wasmtime::SharedMemory::data()`.
    ///
    /// # Safety
    /// Same requirements as [`GuestMemoryView::from_shared_memory_cells`].
    pub unsafe fn validate_cells(
        cells: &[UnsafeCell<u8>],
        ring_base: usize,
        declared_bytes: usize,
    ) -> Result<Self, RingError> {
        let view = unsafe { GuestMemoryView::from_shared_memory_cells(cells) };
        Self::validate(view.as_slice(), ring_base, declared_bytes)
    }

    /// Re-bind this validated descriptor to `mem` for a fast zero-allocation `kick()`.
    #[inline]
    pub fn bind<'a>(self, mem: &'a [AtomicU8]) -> Result<SharedMemIoRing<'a>, RingError> {
        let end = self
            .ring_base
            .checked_add(self.region_bytes)
            .ok_or(RingError::OutOfBounds)?;
        if end > mem.len() {
            return Err(RingError::OutOfBounds);
        }
        let ptr_addr = (mem.as_ptr() as usize).wrapping_add(self.ring_base);
        if !ptr_addr.is_multiple_of(align_of::<AtomicU32>()) {
            return Err(RingError::MisalignedBase);
        }
        Ok(SharedMemIoRing {
            mem: GuestMemoryView::new(mem),
            reg: self,
        })
    }

    /// Re-bind directly onto `wasmtime::SharedMemory::data()`.
    ///
    /// # Safety
    /// Same requirements as [`GuestMemoryView::from_shared_memory_cells`].
    #[inline]
    pub unsafe fn bind_cells<'a>(
        self,
        cells: &'a [UnsafeCell<u8>],
    ) -> Result<SharedMemIoRing<'a>, RingError> {
        let view = unsafe { GuestMemoryView::from_shared_memory_cells(cells) };
        self.bind(view.as_slice())
    }
}

/// Host-side shared-memory I/O ring handle operating directly on guest `memory 0`.
pub struct SharedMemIoRing<'a> {
    mem: GuestMemoryView<'a>,
    reg: RegisteredIoRing,
}

impl<'a> SharedMemIoRing<'a> {
    /// Validate and attach directly to a guest-initialized ring at `ring_base`.
    pub fn attach(mem: &'a [AtomicU8], ring_base: usize) -> Result<Self, RingError> {
        let declared = mem.len().saturating_sub(ring_base);
        let reg = RegisteredIoRing::validate(mem, ring_base, declared)?;
        Ok(Self {
            mem: GuestMemoryView::new(mem),
            reg,
        })
    }

    /// Validate and attach directly to `wasmtime::SharedMemory::data()`.
    ///
    /// # Safety
    /// Same requirements as [`GuestMemoryView::from_shared_memory_cells`].
    pub unsafe fn from_shared_memory_cells(
        cells: &'a [UnsafeCell<u8>],
        ring_base: usize,
    ) -> Result<Self, RingError> {
        let view = unsafe { GuestMemoryView::from_shared_memory_cells(cells) };
        Self::attach(view.as_slice(), ring_base)
    }

    /// Initialize a clean zeroed ring inside `mem` at `ring_base` (host/test helper matching
    /// `kw_io_ring_init_ctrl()` in `IO_RING_ABI.h`) and attach to it.
    pub fn init_in_place(
        mem: &'a [AtomicU8],
        ring_base: usize,
        sq_cap: u32,
        cq_cap: u32,
        features: u32,
    ) -> Result<Self, RingError> {
        let ptr_addr = (mem.as_ptr() as usize).wrapping_add(ring_base);
        if !ring_base.is_multiple_of(IO_RING_CACHE_LINE)
            || !ptr_addr.is_multiple_of(align_of::<AtomicU32>())
        {
            return Err(RingError::MisalignedBase);
        }
        if !sq_cap.is_power_of_two()
            || !(IO_RING_MIN_CAP..=IO_RING_MAX_CAP).contains(&sq_cap)
            || !cq_cap.is_power_of_two()
            || !(IO_RING_MIN_CAP..=IO_RING_MAX_CAP).contains(&cq_cap)
        {
            return Err(RingError::InvalidCapacity { sq_cap, cq_cap });
        }
        let sq_off = IO_RING_CTRL_BYTES;
        let cq_off = ring_cq_offset(sq_cap);
        let region_bytes = ring_region_size(sq_cap, cq_cap);
        let end = ring_base
            .checked_add(region_bytes)
            .ok_or(RingError::OutOfBounds)?;
        if end > mem.len() {
            return Err(RingError::OutOfBounds);
        }

        atomic_zero_guest(&mem[ring_base..end]);
        store_le_u32_relaxed(mem, ring_base + OFF_HDR_MAGIC, IO_RING_MAGIC);
        store_le_u32_relaxed(mem, ring_base + OFF_HDR_VERSION, IO_RING_ABI_VERSION);
        store_le_u32_relaxed(mem, ring_base + OFF_HDR_SQ_CAP, sq_cap);
        store_le_u32_relaxed(mem, ring_base + OFF_HDR_CQ_CAP, cq_cap);
        store_le_u32_relaxed(mem, ring_base + OFF_HDR_SQ_MASK, sq_cap - 1);
        store_le_u32_relaxed(mem, ring_base + OFF_HDR_CQ_MASK, cq_cap - 1);
        store_le_u32_relaxed(mem, ring_base + OFF_HDR_SQ_OFF, sq_off as u32);
        store_le_u32_relaxed(mem, ring_base + OFF_HDR_CQ_OFF, cq_off as u32);
        store_le_u32_relaxed(mem, ring_base + OFF_HDR_REGION_BYTES, region_bytes as u32);
        store_le_u32_relaxed(mem, ring_base + OFF_HDR_FEATURES, features);

        Self::attach(mem, ring_base)
    }

    #[inline]
    pub const fn descriptor(&self) -> RegisteredIoRing {
        self.reg
    }

    #[inline]
    pub const fn memory(&self) -> GuestMemoryView<'a> {
        self.mem
    }

    /// Snapshot current ring cursors, flags, and telemetry counters.
    pub fn stats(&self) -> RingStats {
        let base = self.reg.ring_base;
        let m = self.mem.as_slice();
        RingStats {
            sq_head: load_atomic_le_u32(m, base + OFF_SQ_HEAD, Ordering::Acquire),
            sq_tail: load_atomic_le_u32(m, base + OFF_SQ_TAIL, Ordering::Acquire),
            cq_head: load_atomic_le_u32(m, base + OFF_CQ_HEAD, Ordering::Acquire),
            cq_tail: load_atomic_le_u32(m, base + OFF_CQ_TAIL, Ordering::Acquire),
            sq_flags: load_atomic_le_u32(m, base + OFF_SQ_FLAGS, Ordering::Acquire),
            cq_flags: load_atomic_le_u32(m, base + OFF_CQ_FLAGS, Ordering::Acquire),
            sq_kicks: load_atomic_le_u32(m, base + OFF_SQ_KICKS, Ordering::Relaxed),
            sq_kicks_suppressed: load_atomic_le_u32(
                m,
                base + OFF_SQ_KICKS_SUPPRESSED,
                Ordering::Relaxed,
            ),
            sq_dropped: load_atomic_le_u32(m, base + OFF_SQ_DROPPED, Ordering::Relaxed),
            cq_overflow: load_atomic_le_u32(m, base + OFF_CQ_OVERFLOW, Ordering::Relaxed),
            cq_irqs_raised: load_atomic_le_u32(m, base + OFF_CQ_IRQS_RAISED, Ordering::Relaxed),
            cq_irqs_suppressed: load_atomic_le_u32(
                m,
                base + OFF_CQ_IRQS_SUPPRESSED,
                Ordering::Relaxed,
            ),
        }
    }

    /// Advertise `RING_F_HOST_POLLING` so the guest suppresses redundant `kick()` imports
    /// while a host worker thread is continuously polling this ring.
    #[inline]
    pub fn set_host_polling(&self, active: bool) {
        let base = self.reg.ring_base;
        let val = if active { RING_F_HOST_POLLING } else { 0 };
        store_atomic_le_u32(self.mem.as_slice(), base + OFF_SQ_FLAGS, val, Ordering::Release);
        fence(Ordering::SeqCst);
    }

    /// Clear `RING_F_HOST_POLLING` and perform the Dekker re-check on `sq_tail`.
    /// Returns `true` if new SQEs arrived concurrently and should be drained before sleeping.
    #[inline]
    pub fn leave_host_polling_has_pending(&self) -> bool {
        let base = self.reg.ring_base;
        let m = self.mem.as_slice();
        store_atomic_le_u32(m, base + OFF_SQ_FLAGS, 0, Ordering::Release);
        fence(Ordering::SeqCst);
        let sq_head = load_atomic_le_u32(m, base + OFF_SQ_HEAD, Ordering::Relaxed);
        let sq_tail = load_atomic_le_u32(m, base + OFF_SQ_TAIL, Ordering::Acquire);
        sq_tail != sq_head
    }

    /// Core lock-free SPSC batch drain engine.
    ///
    /// Drains up to `max_batch.clamp(1, sq_cap)` SQEs, posts CQEs with `Release` ordering,
    /// manages `RING_F_HOST_POLLING` when `manage_polling` is `true`, and checks
    /// `RING_F_GUEST_NEED_IRQ` (with a `SeqCst` fence) to report whether a guest IRQ is needed.
    pub fn drain_batch_with_mode(
        &self,
        max_batch: u32,
        manage_polling: bool,
        mut handler: impl FnMut(IoRingSqe, GuestMemoryView<'a>) -> IoRingCompletion,
    ) -> KickReport {
        let base = self.reg.ring_base;
        let m = self.mem.as_slice();
        let batch_limit = max_batch.clamp(1, self.reg.sq_cap);

        if manage_polling {
            // Advertising RING_F_HOST_POLLING only needs Release; the Dekker SeqCst fence
            // is required when clearing it before checking sq_tail.
            store_atomic_le_u32(m, base + OFF_SQ_FLAGS, RING_F_HOST_POLLING, Ordering::Release);
        }

        let mut report = KickReport::default();
        let mut sq_head = load_atomic_le_u32(m, base + OFF_SQ_HEAD, Ordering::Relaxed);
        let mut cq_tail = load_atomic_le_u32(m, base + OFF_CQ_TAIL, Ordering::Relaxed);
        let start_cq_tail = cq_tail;

        loop {
            let remaining_budget = batch_limit.saturating_sub(report.drained);
            if remaining_budget == 0 {
                let sq_tail = load_atomic_le_u32(m, base + OFF_SQ_TAIL, Ordering::Acquire);
                report.more_sqes_pending = sq_tail != sq_head;
                break;
            }

            let sq_tail = load_atomic_le_u32(m, base + OFF_SQ_TAIL, Ordering::Acquire);
            let raw_pending = sq_tail.wrapping_sub(sq_head);
            if raw_pending == 0 {
                if manage_polling {
                    // Dekker clear + re-check: catch any SQE submitted as we clear polling.
                    store_atomic_le_u32(m, base + OFF_SQ_FLAGS, 0, Ordering::Release);
                    fence(Ordering::SeqCst);
                    let recheck_tail = load_atomic_le_u32(m, base + OFF_SQ_TAIL, Ordering::Acquire);
                    if recheck_tail != sq_head {
                        self.set_host_polling(true);
                        continue;
                    }
                }
                report.more_sqes_pending = false;
                break;
            }

            // Never trust guest-written `sq_tail`: clamp pending count to `<= sq_cap`.
            let pending = if raw_pending > self.reg.sq_cap {
                fetch_add_le_u32_relaxed(m, base + OFF_SQ_DROPPED, raw_pending - self.reg.sq_cap);
                self.reg.sq_cap
            } else {
                raw_pending
            };

            // Never trust guest-written `cq_head`: compute free CQ slots safely.
            let cq_head = load_atomic_le_u32(m, base + OFF_CQ_HEAD, Ordering::Acquire);
            let cq_used = cq_tail.wrapping_sub(cq_head);
            let cq_free = if cq_used >= self.reg.cq_cap {
                fetch_add_le_u32_relaxed(m, base + OFF_CQ_OVERFLOW, 1);
                0
            } else {
                self.reg.cq_cap - cq_used
            };

            let step = pending.min(remaining_budget).min(cq_free);
            if step == 0 {
                report.more_sqes_pending = true;
                break;
            }

            for _ in 0..step {
                let sq_slot = (sq_head & self.reg.sq_mask) as usize;
                let sqe_off = base + self.reg.sq_off + sq_slot * size_of::<IoRingSqe>();
                let sqe = read_sqe_at(m, sqe_off);
                sq_head = sq_head.wrapping_add(1);

                let comp = handler(sqe, self.mem);
                if comp.res == -EFAULT {
                    report.fault_rejects += 1;
                }

                let skip_cqe = (sqe.flags & SQE_F_SKIP_CQE_ON_OK) != 0 && comp.res >= 0;
                if !skip_cqe {
                    let cq_slot = (cq_tail & self.reg.cq_mask) as usize;
                    let cqe_off = base + self.reg.cq_off + cq_slot * size_of::<IoRingCqe>();
                    let cqe = IoRingCqe {
                        user_data: sqe.user_data,
                        res: comp.res,
                        flags: comp.flags,
                    };
                    write_cqe_at(m, cqe_off, &cqe);
                    cq_tail = cq_tail.wrapping_add(1);
                    report.posted_cqes += 1;
                }
                report.drained += 1;
            }

            // Publish consumed SQEs and produced CQEs with Release semantics.
            store_atomic_le_u32(m, base + OFF_SQ_HEAD, sq_head, Ordering::Release);
            if report.posted_cqes > 0 {
                store_atomic_le_u32(m, base + OFF_CQ_TAIL, cq_tail, Ordering::Release);
            }

            // If we hit CQ backpressure or batch ceiling, stop here so caller can yield/raise IRQ.
            if step < pending || report.drained >= batch_limit {
                report.more_sqes_pending = true;
                break;
            }
        }

        if manage_polling {
            // Ensure polling flag is cleared on exit (idempotent if already cleared above).
            store_atomic_le_u32(m, base + OFF_SQ_FLAGS, 0, Ordering::Release);
        }

        if report.posted_cqes > 0 {
            // Dekker store-load fence: cq_tail publication is globally visible BEFORE checking
            // guest's RING_F_GUEST_NEED_IRQ / RING_F_EVENT_IDX arm flags.
            fence(Ordering::SeqCst);
            let cq_flags = load_atomic_le_u32(m, base + OFF_CQ_FLAGS, Ordering::Acquire);
            let need_irq = if (cq_flags & RING_F_EVENT_IDX) != 0 {
                let event_idx = load_atomic_le_u32(m, base + OFF_CQ_EVENT_IDX, Ordering::Acquire);
                vring_need_event(event_idx, cq_tail, start_cq_tail)
            } else {
                (cq_flags & RING_F_GUEST_NEED_IRQ) != 0
            };
            if need_irq {
                report.need_guest_irq = true;
                fetch_add_le_u32_relaxed(m, base + OFF_CQ_IRQS_RAISED, 1);
            } else {
                report.need_guest_irq = false;
                fetch_add_le_u32_relaxed(m, base + OFF_CQ_IRQS_SUPPRESSED, 1);
            }
        }

        report
    }

    /// Drain up to `max_batch` SQEs in one-shot `wasm_io_ring_kick()` mode (automatically
    /// brackets execution with `RING_F_HOST_POLLING` + Dekker re-check).
    #[inline]
    pub fn drain_batch(
        &self,
        max_batch: u32,
        handler: impl FnMut(IoRingSqe, GuestMemoryView<'a>) -> IoRingCompletion,
    ) -> KickReport {
        self.drain_batch_with_mode(max_batch, true, handler)
    }

    /// Drain up to `max_batch` SQEs combining `vring_need_event` / `RING_F_EVENT_IDX` with
    /// [`AdaptiveIrqCoalescer`] moderation.
    ///
    /// - If `RING_F_EVENT_IDX` is armed and `vring_need_event` fires, passes
    ///   [`IrqCoalesceFlags::EVENT_IDX_HIT`] to guarantee immediate IRQ delivery.
    /// - Otherwise moderates `RING_F_GUEST_NEED_IRQ` bursts within the coalescer's bounded
    ///   microsecond budget while flushing immediately on `extra_flags` (`PSH`/`FIN`/`IDLE_GUEST`).
    pub fn drain_batch_adaptive(
        &self,
        max_batch: u32,
        manage_polling: bool,
        coalescer: &AdaptiveIrqCoalescer,
        extra_flags: IrqCoalesceFlags,
        handler: impl FnMut(IoRingSqe, GuestMemoryView<'a>) -> IoRingCompletion,
    ) -> KickReport {
        let mut report = self.drain_batch_with_mode(max_batch, manage_polling, handler);
        if report.posted_cqes == 0 || !report.need_guest_irq {
            return report;
        }
        let base = self.reg.ring_base;
        let m = self.mem.as_slice();
        let cq_flags = load_atomic_le_u32(m, base + OFF_CQ_FLAGS, Ordering::Acquire);
        let flags = if (cq_flags & RING_F_EVENT_IDX) != 0 {
            extra_flags | IrqCoalesceFlags::EVENT_IDX_HIT
        } else {
            extra_flags
        };
        if !coalescer.on_event(report.posted_cqes, flags).should_raise() {
            report.need_guest_irq = false;
            fetch_add_le_u32_relaxed(m, base + OFF_CQ_IRQS_SUPPRESSED, 1);
        }
        report
    }

    /// Drain up to `max_batch` SQEs and, when an IRQ is due (after `vring_need_event` +
    /// optional [`AdaptiveIrqCoalescer`] moderation), route `WASM_IRQ_IO_RING` via
    /// [`DeviceIrqRouter`] using `IrqRouteHint::RingId(ring_id)` directly to the affine vCPU's
    /// `kw_irq_words[cpu]`.
    ///
    /// Returns `(report, Some(target_vcpu))` if an IRQ was raised, or `(report, None)` if suppressed.
    #[allow(clippy::too_many_arguments)]
    pub fn drain_batch_and_route_irq(
        &self,
        ring_id: u32,
        router: &DeviceIrqRouter,
        irq_words: &[&AtomicU32],
        coalescer: Option<&AdaptiveIrqCoalescer>,
        extra_flags: IrqCoalesceFlags,
        max_batch: u32,
        handler: impl FnMut(IoRingSqe, GuestMemoryView<'a>) -> IoRingCompletion,
    ) -> (KickReport, Option<usize>) {
        let report = match coalescer {
            Some(c) => self.drain_batch_adaptive(max_batch, true, c, extra_flags, handler),
            None => self.drain_batch(max_batch, handler),
        };
        if report.need_guest_irq {
            let cpu = router.route_irq_on_words(
                irq_words,
                DeviceIrqKind::IoRing,
                IrqRouteHint::RingId(ring_id),
            );
            (report, Some(cpu))
        } else {
            (report, None)
        }
    }

    /// Drain a batch of **Block I/O** SQEs (`READ` / `WRITE` / `FLUSH` / `DISCARD` /
    /// `WRITE_ZEROES` / `NOP`).
    pub fn drain_block_batch(
        &self,
        backend: &impl IoRingBlockBackend,
        max_batch: u32,
    ) -> KickReport {
        self.drain_block_batch_with_mode(backend, max_batch, true)
    }

    /// Drain a batch of **Block I/O** SQEs with explicit host-polling mode control.
    pub fn drain_block_batch_with_mode(
        &self,
        backend: &impl IoRingBlockBackend,
        max_batch: u32,
        manage_polling: bool,
    ) -> KickReport {
        let mut write_scratch: Vec<u8> = Vec::new();
        self.drain_batch_with_mode(max_batch, manage_polling, |sqe, mem| {
            dispatch_block_sqe(backend, sqe, mem, &mut write_scratch)
        })
    }

    /// Drain a batch of **Network** SQEs (`NET_TX_FRAME` / `NET_RX_BUF` / `NOP`).
    pub fn drain_net_batch(&self, backend: &impl IoRingNetBackend, max_batch: u32) -> KickReport {
        let mut large_scratch: Vec<u8> = Vec::new();
        self.drain_batch(max_batch, |sqe, mem| {
            dispatch_net_sqe(backend, sqe, mem, &mut large_scratch)
        })
    }

    /// Drain a batch of **AF_VSOCK** SQEs (`VSOCK_TX_PKT` / `VSOCK_RX_BUF` / `NOP`).
    pub fn drain_vsock_batch(
        &self,
        backend: &impl IoRingVsockBackend,
        max_batch: u32,
    ) -> KickReport {
        self.drain_vsock_batch_with_mode(backend, max_batch, true)
    }

    /// Drain a batch of **AF_VSOCK** SQEs with explicit host-polling mode control.
    pub fn drain_vsock_batch_with_mode(
        &self,
        backend: &impl IoRingVsockBackend,
        max_batch: u32,
        manage_polling: bool,
    ) -> KickReport {
        let mut payload_scratch: Vec<u8> = Vec::new();
        self.drain_batch_with_mode(max_batch, manage_polling, |sqe, mem| {
            dispatch_vsock_sqe(backend, sqe, mem, &mut payload_scratch)
        })
    }

    /// Drain a **mixed multi-subsystem** batch (Block + Net + Vsock multiplexed on one ring).
    pub fn drain_mixed_batch<B, N, V>(
        &self,
        blk: Option<&B>,
        net: Option<&N>,
        vsock: Option<&V>,
        max_batch: u32,
    ) -> KickReport
    where
        B: IoRingBlockBackend + ?Sized,
        N: IoRingNetBackend + ?Sized,
        V: IoRingVsockBackend + ?Sized,
    {
        let mut blk_scratch: Vec<u8> = Vec::new();
        let mut pkt_scratch: Vec<u8> = Vec::new();
        self.drain_batch(max_batch, |sqe, mem| match sqe.opcode {
            OP_NOP => IoRingCompletion::ok(0, CQE_F_NONE),
            OP_BLK_READ | OP_BLK_WRITE | OP_BLK_FLUSH | OP_BLK_DISCARD | OP_BLK_WRITE_ZEROES => {
                match blk {
                    Some(b) => dispatch_block_sqe(b, sqe, mem, &mut blk_scratch),
                    None => IoRingCompletion::err(ENODEV, CQE_F_SUBSYS_BLK),
                }
            }
            OP_NET_TX_FRAME | OP_NET_RX_BUF => match net {
                Some(n) => dispatch_net_sqe(n, sqe, mem, &mut pkt_scratch),
                None => IoRingCompletion::err(ENODEV, CQE_F_SUBSYS_NET),
            },
            OP_VSOCK_TX_PKT | OP_VSOCK_RX_BUF => match vsock {
                Some(v) => dispatch_vsock_sqe(v, sqe, mem, &mut pkt_scratch),
                None => IoRingCompletion::err(ENODEV, CQE_F_SUBSYS_VSOCK),
            },
            _ => IoRingCompletion::err(EOPNOTSUPP, CQE_F_NONE),
        })
    }
}

// ---------------------------------------------------------------------------
// 5. Concrete Subsystem Adapter Traits & Dispatchers (Block / Net / Vsock)
// ---------------------------------------------------------------------------

/// Host block device backend plugged into [`SharedMemIoRing::drain_block_batch`].
/// Maps 1:1 to `nanocell_os::wasm_os::disk::BlockDevice`.
pub trait IoRingBlockBackend {
    fn disk_size(&self, dev_id: u16) -> Option<u64>;
    fn is_read_only(&self, dev_id: u16) -> bool;

    /// Zero-copy streaming read: invokes `sink(slice)` for data spans and `zero_sink(len)`
    /// for sparse holes. Returns `Ok(())` or `Err(positive_linux_errno)`.
    fn read_streaming(
        &self,
        dev_id: u16,
        off: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]),
        zero_sink: &mut dyn FnMut(usize),
    ) -> Result<(), i32>;

    fn write_at(&self, dev_id: u16, off: u64, src: &[u8]) -> Result<(), i32>;
    fn flush(&self, dev_id: u16) -> Result<(), i32>;
    fn discard(&self, dev_id: u16, off: u64, len: u64) -> Result<(), i32>;
    fn write_zeroes(&self, dev_id: u16, off: u64, len: u64) -> Result<(), i32>;
}

/// Host SLiRP NAT network backend plugged into [`SharedMemIoRing::drain_net_batch`].
/// Maps 1:1 to `nanocell_os::wasm_os::net::SlirpNetStack`.
pub trait IoRingNetBackend {
    /// Transmit one Ethernet frame from guest. Returns `frame.len() as i32` or `-errno`.
    fn send_frame(&self, dev_id: u16, frame: &[u8]) -> i32;
    /// Length in bytes of the next queued RX frame, or `0` if empty.
    fn rx_pending_len(&self, dev_id: u16) -> usize;
    /// Dequeue the next RX frame if its length `<= max_cap` and pass its slice to `write`.
    /// Returns `frame_len as i32`, `-EAGAIN` if empty, or `-EMSGSIZE` if frame exceeds `max_cap`.
    fn recv_frame_into(
        &self,
        dev_id: u16,
        max_cap: usize,
        write: &mut dyn FnMut(&[u8]),
    ) -> i32;
}

/// Host AF_VSOCK backend plugged into [`SharedMemIoRing::drain_vsock_batch`].
/// Maps 1:1 to `nanocell_os::wasm_os::vsock::VsockHost`.
pub trait IoRingVsockBackend {
    /// Send a guest vsock packet (`44 B` header + payload). Returns `0` on success or `-errno`.
    fn send_pkt(&self, dev_id: u16, hdr: &[u8; IO_RING_VSOCK_HDR_BYTES], payload: &[u8]) -> i32;
    /// Length in bytes (`hdr + payload`) of the next queued RX packet, or `0` if empty.
    fn rx_pending_len(&self, dev_id: u16) -> usize;
    /// Dequeue the next RX packet if its length `<= max_cap` and pass its slice to `write`.
    /// Returns `pkt_len as i32`, `-EAGAIN` if empty, or `-EMSGSIZE` if packet exceeds `max_cap`.
    fn recv_pkt_into(
        &self,
        dev_id: u16,
        max_cap: usize,
        write: &mut dyn FnMut(&[u8]),
    ) -> i32;
}

fn dispatch_block_sqe<B: IoRingBlockBackend + ?Sized>(
    backend: &B,
    sqe: IoRingSqe,
    mem: GuestMemoryView<'_>,
    scratch: &mut Vec<u8>,
) -> IoRingCompletion {
    if sqe.opcode == OP_NOP {
        return IoRingCompletion::ok(0, CQE_F_SUBSYS_BLK);
    }
    let Some(disk_size) = backend.disk_size(sqe.dev_id) else {
        return IoRingCompletion::err(ENODEV, CQE_F_SUBSYS_BLK);
    };

    if sqe.opcode == OP_BLK_FLUSH {
        return match backend.flush(sqe.dev_id) {
            Ok(()) => IoRingCompletion::ok(0, CQE_F_SUBSYS_BLK),
            Err(e) => IoRingCompletion::err(e, CQE_F_SUBSYS_BLK),
        };
    }

    let len = sqe.len as usize;
    let byte_off = if (sqe.flags & SQE_F_OFFSET_SECTORS) != 0 {
        let Some(off) = sqe.offset_or_port.checked_mul(512) else {
            return IoRingCompletion::err(EIO, CQE_F_SUBSYS_BLK);
        };
        off
    } else {
        sqe.offset_or_port
    };

    match sqe.opcode {
        OP_BLK_READ => {
            // Check OOB guest buffer BEFORE disk range so adversarial guest pointers always yield -EFAULT.
            let Some(range) = mem.checked_range(sqe.guest_addr, u64::from(sqe.len)) else {
                return IoRingCompletion::err(EFAULT, CQE_F_SUBSYS_BLK);
            };
            if len > IO_RING_MAX_IO_BYTES {
                return IoRingCompletion::err(EINVAL, CQE_F_SUBSYS_BLK);
            }
            if byte_off > disk_size || (len as u64) > disk_size - byte_off {
                return IoRingCompletion::err(EIO, CQE_F_SUBSYS_BLK);
            }
            if len == 0 {
                return IoRingCompletion::ok(0, CQE_F_SUBSYS_BLK);
            }

            let dst_pos = std::cell::Cell::new(range.start);
            let saw_data = std::cell::Cell::new(false);
            let saw_zero = std::cell::Cell::new(false);
            let res = backend.read_streaming(
                sqe.dev_id,
                byte_off,
                len,
                &mut |src| {
                    let pos = dst_pos.get();
                    if !src.is_empty() && pos + src.len() <= range.end {
                        mem.write_bytes(pos, src);
                        dst_pos.set(pos + src.len());
                        saw_data.set(true);
                    }
                },
                &mut |zlen| {
                    let pos = dst_pos.get();
                    if zlen > 0 && pos + zlen <= range.end {
                        mem.zero_bytes(pos, zlen);
                        dst_pos.set(pos + zlen);
                        saw_zero.set(true);
                    }
                },
            );
            match res {
                Ok(()) if dst_pos.get() == range.end => {
                    let mut flags = CQE_F_SUBSYS_BLK;
                    if saw_zero.get() && !saw_data.get() {
                        flags |= CQE_F_ZERO_FILLED;
                    }
                    IoRingCompletion::ok(len as i32, flags)
                }
                Ok(()) => IoRingCompletion::err(EIO, CQE_F_SUBSYS_BLK),
                Err(e) => IoRingCompletion::err(e, CQE_F_SUBSYS_BLK),
            }
        }
        OP_BLK_WRITE => {
            let Some(range) = mem.checked_range(sqe.guest_addr, u64::from(sqe.len)) else {
                return IoRingCompletion::err(EFAULT, CQE_F_SUBSYS_BLK);
            };
            if backend.is_read_only(sqe.dev_id) {
                return IoRingCompletion::err(EROFS, CQE_F_SUBSYS_BLK);
            }
            if len > IO_RING_MAX_IO_BYTES {
                return IoRingCompletion::err(EINVAL, CQE_F_SUBSYS_BLK);
            }
            if byte_off > disk_size || (len as u64) > disk_size - byte_off {
                return IoRingCompletion::err(EIO, CQE_F_SUBSYS_BLK);
            }
            let chunk_cap = len.min(65_536);
            if scratch.len() < chunk_cap {
                scratch.resize(chunk_cap, 0);
            }
            let mut cur_guest = range.start;
            let mut cur_disk = byte_off;
            while cur_guest < range.end {
                let take = (range.end - cur_guest).min(chunk_cap);
                let chunk = &mut scratch[..take];
                mem.read_bytes(cur_guest, chunk);
                if let Err(e) = backend.write_at(sqe.dev_id, cur_disk, chunk) {
                    return IoRingCompletion::err(e, CQE_F_SUBSYS_BLK);
                }
                cur_guest += take;
                cur_disk += take as u64;
            }
            IoRingCompletion::ok(len as i32, CQE_F_SUBSYS_BLK)
        }
        OP_BLK_DISCARD => {
            if backend.is_read_only(sqe.dev_id) {
                return IoRingCompletion::err(EROFS, CQE_F_SUBSYS_BLK);
            }
            if byte_off > disk_size || u64::from(sqe.len) > disk_size - byte_off {
                return IoRingCompletion::err(EIO, CQE_F_SUBSYS_BLK);
            }
            match backend.discard(sqe.dev_id, byte_off, u64::from(sqe.len)) {
                Ok(()) => IoRingCompletion::ok(0, CQE_F_SUBSYS_BLK),
                Err(e) => IoRingCompletion::err(e, CQE_F_SUBSYS_BLK),
            }
        }
        OP_BLK_WRITE_ZEROES => {
            if backend.is_read_only(sqe.dev_id) {
                return IoRingCompletion::err(EROFS, CQE_F_SUBSYS_BLK);
            }
            if byte_off > disk_size || u64::from(sqe.len) > disk_size - byte_off {
                return IoRingCompletion::err(EIO, CQE_F_SUBSYS_BLK);
            }
            match backend.write_zeroes(sqe.dev_id, byte_off, u64::from(sqe.len)) {
                Ok(()) => IoRingCompletion::ok(0, CQE_F_SUBSYS_BLK),
                Err(e) => IoRingCompletion::err(e, CQE_F_SUBSYS_BLK),
            }
        }
        _ => IoRingCompletion::err(EOPNOTSUPP, CQE_F_SUBSYS_BLK),
    }
}

fn dispatch_net_sqe<N: IoRingNetBackend + ?Sized>(
    backend: &N,
    sqe: IoRingSqe,
    mem: GuestMemoryView<'_>,
    large_scratch: &mut Vec<u8>,
) -> IoRingCompletion {
    match sqe.opcode {
        OP_NOP => IoRingCompletion::ok(0, CQE_F_SUBSYS_NET),
        OP_NET_TX_FRAME => {
            let Some(range) = mem.checked_range(sqe.guest_addr, u64::from(sqe.len)) else {
                return IoRingCompletion::err(EFAULT, CQE_F_SUBSYS_NET);
            };
            let len = range.len();
            if len == 0 || len > IO_RING_MAX_PACKET_BYTES {
                return IoRingCompletion::err(EINVAL, CQE_F_SUBSYS_NET);
            }
            let rc = if len <= 2048 {
                let mut stack_buf = [0u8; 2048];
                let frame = &mut stack_buf[..len];
                mem.read_bytes(range.start, frame);
                backend.send_frame(sqe.dev_id, frame)
            } else {
                if large_scratch.len() < len {
                    large_scratch.resize(len, 0);
                }
                let frame = &mut large_scratch[..len];
                mem.read_bytes(range.start, frame);
                backend.send_frame(sqe.dev_id, frame)
            };
            IoRingCompletion {
                res: rc,
                flags: CQE_F_SUBSYS_NET,
            }
        }
        OP_NET_RX_BUF => {
            let Some(range) = mem.checked_range(sqe.guest_addr, u64::from(sqe.len)) else {
                return IoRingCompletion::err(EFAULT, CQE_F_SUBSYS_NET);
            };
            if range.is_empty() {
                return IoRingCompletion::err(EINVAL, CQE_F_SUBSYS_NET);
            }
            let cap = range.len().min(IO_RING_MAX_PACKET_BYTES);
            let mut wrote = false;
            let rc = backend.recv_frame_into(sqe.dev_id, cap, &mut |frame| {
                if frame.len() <= cap {
                    mem.write_bytes(range.start, frame);
                    wrote = true;
                }
            });
            let mut flags = CQE_F_SUBSYS_NET;
            if rc > 0 && wrote && backend.rx_pending_len(sqe.dev_id) > 0 {
                flags |= CQE_F_MORE;
            }
            IoRingCompletion { res: rc, flags }
        }
        _ => IoRingCompletion::err(EOPNOTSUPP, CQE_F_SUBSYS_NET),
    }
}

fn dispatch_vsock_sqe<V: IoRingVsockBackend + ?Sized>(
    backend: &V,
    sqe: IoRingSqe,
    mem: GuestMemoryView<'_>,
    payload_scratch: &mut Vec<u8>,
) -> IoRingCompletion {
    match sqe.opcode {
        OP_NOP => IoRingCompletion::ok(0, CQE_F_SUBSYS_VSOCK),
        OP_VSOCK_TX_PKT => {
            let Some(range) = mem.checked_range(sqe.guest_addr, u64::from(sqe.len)) else {
                return IoRingCompletion::err(EFAULT, CQE_F_SUBSYS_VSOCK);
            };
            let len = range.len();
            if !(IO_RING_VSOCK_HDR_BYTES..=IO_RING_VSOCK_HDR_BYTES + IO_RING_MAX_PACKET_BYTES)
                .contains(&len)
            {
                return IoRingCompletion::err(EINVAL, CQE_F_SUBSYS_VSOCK);
            }
            let mut hdr = [0u8; IO_RING_VSOCK_HDR_BYTES];
            mem.read_bytes(range.start, &mut hdr);
            let payload_len = len - IO_RING_VSOCK_HDR_BYTES;
            let rc = if payload_len == 0 {
                backend.send_pkt(sqe.dev_id, &hdr, &[])
            } else if payload_len <= 2048 {
                let mut stack_buf = [0u8; 2048];
                let payload = &mut stack_buf[..payload_len];
                mem.read_bytes(range.start + IO_RING_VSOCK_HDR_BYTES, payload);
                backend.send_pkt(sqe.dev_id, &hdr, payload)
            } else {
                if payload_scratch.len() < payload_len {
                    payload_scratch.resize(payload_len, 0);
                }
                let payload = &mut payload_scratch[..payload_len];
                mem.read_bytes(range.start + IO_RING_VSOCK_HDR_BYTES, payload);
                backend.send_pkt(sqe.dev_id, &hdr, payload)
            };
            if rc == 0 {
                IoRingCompletion::ok(len as i32, CQE_F_SUBSYS_VSOCK)
            } else {
                IoRingCompletion {
                    res: rc,
                    flags: CQE_F_SUBSYS_VSOCK,
                }
            }
        }
        OP_VSOCK_RX_BUF => {
            let Some(range) = mem.checked_range(sqe.guest_addr, u64::from(sqe.len)) else {
                return IoRingCompletion::err(EFAULT, CQE_F_SUBSYS_VSOCK);
            };
            if range.len() < IO_RING_VSOCK_HDR_BYTES {
                return IoRingCompletion::err(EINVAL, CQE_F_SUBSYS_VSOCK);
            }
            let cap = range
                .len()
                .min(IO_RING_VSOCK_HDR_BYTES + IO_RING_MAX_PACKET_BYTES);
            let mut wrote = false;
            let rc = backend.recv_pkt_into(sqe.dev_id, cap, &mut |pkt| {
                if pkt.len() <= cap {
                    mem.write_bytes(range.start, pkt);
                    wrote = true;
                }
            });
            let mut flags = CQE_F_SUBSYS_VSOCK;
            if rc > 0 && wrote && backend.rx_pending_len(sqe.dev_id) > 0 {
                flags |= CQE_F_MORE;
            }
            IoRingCompletion { res: rc, flags }
        }
        _ => IoRingCompletion::err(EOPNOTSUPP, CQE_F_SUBSYS_VSOCK),
    }
}

// ---------------------------------------------------------------------------
// 6. Guest-Side Reference SPSC Producer / Consumer Helper (Parity with C ABI)
// ---------------------------------------------------------------------------

/// Guest-side lock-free SPSC submission producer and completion consumer operating directly
/// on the same `&[AtomicU8]` shared memory (mirrors `kw_io_ring_submit_need_kick` and
/// `kw_io_ring_cq_arm_irq` in `IO_RING_ABI.h`).
pub struct GuestIoRing<'a> {
    mem: &'a [AtomicU8],
    reg: RegisteredIoRing,
    local_sq_tail: u32,
    local_cq_head: u32,
}

impl<'a> GuestIoRing<'a> {
    pub fn attach(mem: &'a [AtomicU8], ring_base: usize) -> Result<Self, RingError> {
        let declared = mem.len().saturating_sub(ring_base);
        let reg = RegisteredIoRing::validate(mem, ring_base, declared)?;
        let local_sq_tail = load_atomic_le_u32(mem, ring_base + OFF_SQ_TAIL, Ordering::Relaxed);
        let local_cq_head = load_atomic_le_u32(mem, ring_base + OFF_CQ_HEAD, Ordering::Relaxed);
        Ok(Self {
            mem,
            reg,
            local_sq_tail,
            local_cq_head,
        })
    }

    /// Stage one SQE in the submission ring without publishing `sq_tail` yet.
    /// Returns `false` if the SQ is full.
    pub fn try_stage_sqe(&mut self, sqe: IoRingSqe) -> bool {
        let sq_head = load_atomic_le_u32(
            self.mem,
            self.reg.ring_base + OFF_SQ_HEAD,
            Ordering::Acquire,
        );
        if self.local_sq_tail.wrapping_sub(sq_head) >= self.reg.sq_cap {
            return false;
        }
        let slot = (self.local_sq_tail & self.reg.sq_mask) as usize;
        let off = self.reg.ring_base + self.reg.sq_off + slot * size_of::<IoRingSqe>();
        write_sqe_at(self.mem, off, &sqe);
        self.local_sq_tail = self.local_sq_tail.wrapping_add(1);
        true
    }

    /// Publish all staged SQEs (`Release`), execute a `SeqCst` fence, and check
    /// `RING_F_HOST_POLLING` to decide whether a host `kick()` import is required.
    pub fn submit_need_kick(&self) -> bool {
        let base = self.reg.ring_base;
        store_atomic_le_u32(self.mem, base + OFF_SQ_TAIL, self.local_sq_tail, Ordering::Release);
        fence(Ordering::SeqCst);
        let hflags = load_atomic_le_u32(self.mem, base + OFF_SQ_FLAGS, Ordering::Acquire);
        if (hflags & RING_F_HOST_POLLING) != 0 {
            fetch_add_le_u32_relaxed(self.mem, base + OFF_SQ_KICKS_SUPPRESSED, 1);
            false
        } else {
            fetch_add_le_u32_relaxed(self.mem, base + OFF_SQ_KICKS, 1);
            true
        }
    }

    /// Pop up to `out.len()` CQEs and publish updated `cq_head` with `Release` semantics.
    pub fn drain_cqes(&mut self, out: &mut [IoRingCqe]) -> usize {
        let base = self.reg.ring_base;
        let cq_tail = load_atomic_le_u32(self.mem, base + OFF_CQ_TAIL, Ordering::Acquire);
        let avail = cq_tail.wrapping_sub(self.local_cq_head).min(self.reg.cq_cap) as usize;
        let take = avail.min(out.len());
        for dst in out.iter_mut().take(take) {
            let slot = (self.local_cq_head & self.reg.cq_mask) as usize;
            let off = base + self.reg.cq_off + slot * size_of::<IoRingCqe>();
            *dst = read_cqe_at(self.mem, off);
            self.local_cq_head = self.local_cq_head.wrapping_add(1);
        }
        if take > 0 {
            store_atomic_le_u32(self.mem, base + OFF_CQ_HEAD, self.local_cq_head, Ordering::Release);
        }
        take
    }

    /// Disarm guest IRQ notifications while actively polling CQEs.
    #[inline]
    pub fn disarm_irq(&self) {
        store_atomic_le_u32(
            self.mem,
            self.reg.ring_base + OFF_CQ_FLAGS,
            0,
            Ordering::Release,
        );
    }

    /// Current guest-side CQ consumer cursor (`cq_head`).
    #[inline]
    pub const fn cq_head(&self) -> u32 {
        self.local_cq_head
    }

    /// Current guest-side SQ producer cursor (`sq_tail`).
    #[inline]
    pub const fn sq_tail(&self) -> u32 {
        self.local_sq_tail
    }

    /// Arm adaptive VirtIO `event_idx` IRQ notification: the host suppresses all guest IRQs
    /// until `cq_tail` crosses past `event_idx` (e.g. `cq_head + batch_threshold - 1`).
    ///
    /// Executes a Dekker `SeqCst` re-check against `cq_tail`: returns `true` if `event_idx`
    /// has not yet been reached (safe to sleep), or `false` if completions already crossed
    /// `event_idx` (disarming IRQ so the caller drains immediately with zero lost wakeups).
    pub fn arm_irq_at_event_idx(&self, event_idx: u32) -> bool {
        let base = self.reg.ring_base;
        store_atomic_le_u32(
            self.mem,
            base + OFF_CQ_EVENT_IDX,
            event_idx,
            Ordering::Release,
        );
        store_atomic_le_u32(
            self.mem,
            base + OFF_CQ_FLAGS,
            RING_F_GUEST_NEED_IRQ | RING_F_EVENT_IDX,
            Ordering::Release,
        );
        fence(Ordering::SeqCst);
        let cq_tail = load_atomic_le_u32(self.mem, base + OFF_CQ_TAIL, Ordering::Acquire);
        let avail = cq_tail.wrapping_sub(self.local_cq_head);
        let needed = event_idx.wrapping_sub(self.local_cq_head);
        if needed >= self.reg.cq_cap || avail > needed {
            store_atomic_le_u32(self.mem, base + OFF_CQ_FLAGS, 0, Ordering::Release);
            return false;
        }
        true
    }

    /// Arm `RING_F_GUEST_NEED_IRQ` with the Dekker `SeqCst` re-check on `cq_tail`.
    /// Returns `true` if CQ is genuinely empty and guest may sleep; returns `false` if a CQE
    /// arrived concurrently (clearing the IRQ flag so caller drains immediately).
    pub fn arm_irq_and_recheck(&self) -> bool {
        let base = self.reg.ring_base;
        store_atomic_le_u32(
            self.mem,
            base + OFF_CQ_FLAGS,
            RING_F_GUEST_NEED_IRQ,
            Ordering::Release,
        );
        fence(Ordering::SeqCst);
        let cq_tail = load_atomic_le_u32(self.mem, base + OFF_CQ_TAIL, Ordering::Acquire);
        if cq_tail != self.local_cq_head {
            store_atomic_le_u32(self.mem, base + OFF_CQ_FLAGS, 0, Ordering::Release);
            return false;
        }
        true
    }
}

// ---------------------------------------------------------------------------
// 7. Unit Tests, Adversarial Fuzzing, Concurrency Stress & Microbenchmark
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Instant;

    /// 128-byte aligned simulated guest `memory 0` backed by `AtomicU8` (and convertible
    /// to/from `&[UnsafeCell<u8>]` to test `from_shared_memory_cells`).
    #[repr(align(128))]
    struct AlignedPage([AtomicU8; 4096]);

    struct TestGuestMemory {
        pages: Vec<AlignedPage>,
    }

    impl TestGuestMemory {
        fn new(bytes: usize) -> Self {
            let n_pages = bytes.div_ceil(4096);
            let mut pages = Vec::with_capacity(n_pages);
            for _ in 0..n_pages {
                pages.push(AlignedPage(std::array::from_fn(|_| AtomicU8::new(0))));
            }
            Self { pages }
        }

        fn as_slice(&self) -> &[AtomicU8] {
            let len = self.pages.len() * 4096;
            let ptr = self
                .pages
                .first()
                .map_or(std::ptr::NonNull::<AtomicU8>::dangling().as_ptr().cast_const(), |p| {
                    p.0.as_ptr()
                });
            // SAFETY: `AlignedPage` is `#[repr(align(128))]` wrapping `[AtomicU8; 4096]`
            // with size 4096 (exact multiple of 128), so `Vec<AlignedPage>` is contiguous.
            unsafe { std::slice::from_raw_parts(ptr, len) }
        }

        fn as_unsafe_cells(&self) -> &[UnsafeCell<u8>] {
            let s = self.as_slice();
            // SAFETY: `AtomicU8` and `UnsafeCell<u8>` are layout-identical.
            unsafe { std::slice::from_raw_parts(s.as_ptr().cast::<UnsafeCell<u8>>(), s.len()) }
        }
    }

    struct MemBlockBackend {
        disks: Vec<(Mutex<Vec<u8>>, bool)>,
        flushes: AtomicU64,
        discards: AtomicU64,
    }

    impl MemBlockBackend {
        fn new(sizes_and_ro: &[(usize, bool)]) -> Self {
            let disks = sizes_and_ro
                .iter()
                .map(|&(sz, ro)| (Mutex::new(vec![0u8; sz]), ro))
                .collect();
            Self {
                disks,
                flushes: AtomicU64::new(0),
                discards: AtomicU64::new(0),
            }
        }
    }

    impl IoRingBlockBackend for MemBlockBackend {
        fn disk_size(&self, dev_id: u16) -> Option<u64> {
            self.disks
                .get(dev_id as usize)
                .map(|(buf, _)| buf.lock().unwrap().len() as u64)
        }

        fn is_read_only(&self, dev_id: u16) -> bool {
            self.disks
                .get(dev_id as usize)
                .is_none_or(|(_, ro)| *ro)
        }

        fn read_streaming(
            &self,
            dev_id: u16,
            off: u64,
            len: usize,
            sink: &mut dyn FnMut(&[u8]),
            zero_sink: &mut dyn FnMut(usize),
        ) -> Result<(), i32> {
            let (buf, _) = self.disks.get(dev_id as usize).ok_or(ENODEV)?;
            let guard = buf.lock().unwrap();
            let start = off as usize;
            let end = start.checked_add(len).ok_or(EIO)?;
            let slice = guard.get(start..end).ok_or(EIO)?;
            if slice.iter().all(|&b| b == 0) {
                zero_sink(len);
            } else {
                sink(slice);
            }
            Ok(())
        }

        fn write_at(&self, dev_id: u16, off: u64, src: &[u8]) -> Result<(), i32> {
            let (buf, ro) = self.disks.get(dev_id as usize).ok_or(ENODEV)?;
            if *ro {
                return Err(EROFS);
            }
            let mut guard = buf.lock().unwrap();
            let start = off as usize;
            let end = start.checked_add(src.len()).ok_or(EIO)?;
            let dst = guard.get_mut(start..end).ok_or(EIO)?;
            dst.copy_from_slice(src);
            Ok(())
        }

        fn flush(&self, dev_id: u16) -> Result<(), i32> {
            let _ = self.disks.get(dev_id as usize).ok_or(ENODEV)?;
            self.flushes.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn discard(&self, dev_id: u16, off: u64, len: u64) -> Result<(), i32> {
            let (buf, ro) = self.disks.get(dev_id as usize).ok_or(ENODEV)?;
            if *ro {
                return Err(EROFS);
            }
            let mut guard = buf.lock().unwrap();
            let start = off as usize;
            let end = start.checked_add(len as usize).ok_or(EIO)?;
            let dst = guard.get_mut(start..end).ok_or(EIO)?;
            dst.fill(0);
            self.discards.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn write_zeroes(&self, dev_id: u16, off: u64, len: u64) -> Result<(), i32> {
            self.discard(dev_id, off, len)
        }
    }

    struct MockNetBackend {
        tx_frames: Mutex<Vec<Vec<u8>>>,
        rx_queue: Mutex<VecDeque<Vec<u8>>>,
    }

    impl MockNetBackend {
        fn new() -> Self {
            Self {
                tx_frames: Mutex::new(Vec::new()),
                rx_queue: Mutex::new(VecDeque::new()),
            }
        }
    }

    impl IoRingNetBackend for MockNetBackend {
        fn send_frame(&self, dev_id: u16, frame: &[u8]) -> i32 {
            if dev_id != 0 {
                return -ENODEV;
            }
            self.tx_frames.lock().unwrap().push(frame.to_vec());
            frame.len() as i32
        }

        fn rx_pending_len(&self, dev_id: u16) -> usize {
            if dev_id != 0 {
                return 0;
            }
            self.rx_queue
                .lock()
                .unwrap()
                .front()
                .map_or(0, Vec::len)
        }

        fn recv_frame_into(
            &self,
            dev_id: u16,
            max_cap: usize,
            write: &mut dyn FnMut(&[u8]),
        ) -> i32 {
            if dev_id != 0 {
                return -ENODEV;
            }
            let mut q = self.rx_queue.lock().unwrap();
            let Some(front) = q.front() else {
                return -EAGAIN;
            };
            if front.len() > max_cap {
                return -EMSGSIZE;
            }
            let frame = q.pop_front().unwrap();
            write(&frame);
            frame.len() as i32
        }
    }

    struct MockVsockBackend {
        tx_pkts: Mutex<Vec<([u8; IO_RING_VSOCK_HDR_BYTES], Vec<u8>)>>,
        rx_queue: Mutex<VecDeque<Vec<u8>>>,
        credit_full: AtomicBool,
    }

    impl MockVsockBackend {
        fn new() -> Self {
            Self {
                tx_pkts: Mutex::new(Vec::new()),
                rx_queue: Mutex::new(VecDeque::new()),
                credit_full: AtomicBool::new(false),
            }
        }
    }

    impl IoRingVsockBackend for MockVsockBackend {
        fn send_pkt(
            &self,
            dev_id: u16,
            hdr: &[u8; IO_RING_VSOCK_HDR_BYTES],
            payload: &[u8],
        ) -> i32 {
            if dev_id != 0 {
                return -ENODEV;
            }
            if self.credit_full.load(Ordering::Relaxed) {
                return -EAGAIN;
            }
            self.tx_pkts
                .lock()
                .unwrap()
                .push((*hdr, payload.to_vec()));
            0
        }

        fn rx_pending_len(&self, dev_id: u16) -> usize {
            if dev_id != 0 {
                return 0;
            }
            self.rx_queue
                .lock()
                .unwrap()
                .front()
                .map_or(0, Vec::len)
        }

        fn recv_pkt_into(
            &self,
            dev_id: u16,
            max_cap: usize,
            write: &mut dyn FnMut(&[u8]),
        ) -> i32 {
            if dev_id != 0 {
                return -ENODEV;
            }
            let mut q = self.rx_queue.lock().unwrap();
            let Some(front) = q.front() else {
                return -EAGAIN;
            };
            if front.len() > max_cap {
                return -EMSGSIZE;
            }
            let pkt = q.pop_front().unwrap();
            write(&pkt);
            pkt.len() as i32
        }
    }

    #[test]
    fn abi_geometry_and_single_page_fit() {
        assert_eq!(ring_cq_offset(64), 640 + 64 * 32);
        assert_eq!(ring_region_size(64, 64), 3712);
        assert!(ring_region_size(64, 64) <= 4096);
        assert_eq!(ring_region_size(128, 128), 6784);
        assert_eq!(ring_region_size(256, 256), 12928);

        let mem = TestGuestMemory::new(65_536);
        let ring = SharedMemIoRing::init_in_place(
            mem.as_slice(),
            4096,
            64,
            64,
            IO_RING_F_BLOCK | IO_RING_F_NET | IO_RING_F_VSOCK | IO_RING_F_IRQ_SUPPRESS,
        )
        .expect("init_in_place 64x64");
        assert_eq!(ring.descriptor().region_bytes, 3712);

        // Verify direct attachment from `&[UnsafeCell<u8>]` (Wasmtime `SharedMemory::data()`).
        let from_cells = unsafe { SharedMemIoRing::from_shared_memory_cells(mem.as_unsafe_cells(), 4096) }
            .expect("from_shared_memory_cells");
        assert_eq!(from_cells.descriptor(), ring.descriptor());
    }

    #[test]
    fn registration_validation_rejects_malformed_rings() {
        let mem = TestGuestMemory::new(65_536);

        // Misaligned base
        assert_eq!(
            SharedMemIoRing::init_in_place(mem.as_slice(), 64, 64, 64, 0).err(),
            Some(RingError::MisalignedBase)
        );
        // Invalid capacities (non-power-of-2, < 64, > 256)
        assert_eq!(
            SharedMemIoRing::init_in_place(mem.as_slice(), 4096, 32, 64, 0).err(),
            Some(RingError::InvalidCapacity { sq_cap: 32, cq_cap: 64 })
        );
        assert_eq!(
            SharedMemIoRing::init_in_place(mem.as_slice(), 4096, 96, 64, 0).err(),
            Some(RingError::InvalidCapacity { sq_cap: 96, cq_cap: 64 })
        );
        assert_eq!(
            SharedMemIoRing::init_in_place(mem.as_slice(), 4096, 64, 512, 0).err(),
            Some(RingError::InvalidCapacity { sq_cap: 64, cq_cap: 512 })
        );
        // Out-of-bounds placement
        assert_eq!(
            SharedMemIoRing::init_in_place(mem.as_slice(), 65_536 - 1024, 64, 64, 0).err(),
            Some(RingError::OutOfBounds)
        );

        // Mutate individual header fields and verify exact error codes.
        let _ = SharedMemIoRing::init_in_place(mem.as_slice(), 4096, 64, 64, 0).unwrap();
        store_le_u32_relaxed(mem.as_slice(), 4096 + OFF_HDR_VERSION, 99);
        assert_eq!(
            SharedMemIoRing::attach(mem.as_slice(), 4096).err(),
            Some(RingError::UnsupportedVersion(99))
        );
        store_le_u32_relaxed(mem.as_slice(), 4096 + OFF_HDR_VERSION, IO_RING_ABI_VERSION);
        store_le_u32_relaxed(mem.as_slice(), 4096 + OFF_HDR_SQ_MASK, 123);
        assert_eq!(
            SharedMemIoRing::attach(mem.as_slice(), 4096).err(),
            Some(RingError::InvalidMask)
        );
        store_le_u32_relaxed(mem.as_slice(), 4096 + OFF_HDR_SQ_MASK, 63);
        // Overlapping CQ array inside SQ array -> InvalidLayout
        store_le_u32_relaxed(mem.as_slice(), 4096 + OFF_HDR_CQ_OFF, 640);
        assert_eq!(
            SharedMemIoRing::attach(mem.as_slice(), 4096).err(),
            Some(RingError::InvalidLayout)
        );
    }

    #[test]
    fn net_and_vsock_edge_cases_and_skip_cqe_flag() {
        let mem = TestGuestMemory::new(128 * 1024);
        let ring_base = 4096;
        let buf_addr = 32_768usize;
        let ring = SharedMemIoRing::init_in_place(
            mem.as_slice(),
            ring_base,
            64,
            64,
            IO_RING_F_NET | IO_RING_F_VSOCK,
        )
        .unwrap();
        let mut guest = GuestIoRing::attach(mem.as_slice(), ring_base).unwrap();

        let net = MockNetBackend::new();
        let vsock = MockVsockBackend::new();

        // Net RX on empty queue -> -EAGAIN; Net RX with oversized frame -> -EMSGSIZE
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_NET_RX_BUF,
            flags: 0,
            dev_id: 0,
            len: 64,
            user_data: 1,
            guest_addr: buf_addr as u64,
            offset_or_port: 0,
        }));
        net.rx_queue.lock().unwrap().push_back(vec![0x55; 128]);
        let _ = guest.submit_need_kick();
        let rep = ring.drain_net_batch(&net, IO_RING_MAX_BATCH);
        assert_eq!(rep.drained, 1);
        let mut cqes = [IoRingCqe::default(); 8];
        assert_eq!(guest.drain_cqes(&mut cqes), 1);
        assert_eq!(cqes[0].res, -EMSGSIZE);
        // Frame must NOT have been dropped on -EMSGSIZE; a 256-byte RX buf receives it cleanly.
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_NET_RX_BUF,
            flags: 0,
            dev_id: 0,
            len: 256,
            user_data: 2,
            guest_addr: buf_addr as u64,
            offset_or_port: 0,
        }));
        // Empty queue on 2nd RX buf -> -EAGAIN
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_NET_RX_BUF,
            flags: 0,
            dev_id: 0,
            len: 256,
            user_data: 3,
            guest_addr: buf_addr as u64,
            offset_or_port: 0,
        }));
        // SQE_F_SKIP_CQE_ON_OK suppresses CQE on success
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_NET_TX_FRAME,
            flags: SQE_F_SKIP_CQE_ON_OK,
            dev_id: 0,
            len: 64,
            user_data: 4,
            guest_addr: buf_addr as u64,
            offset_or_port: 0,
        }));
        let _ = guest.submit_need_kick();
        let rep = ring.drain_net_batch(&net, IO_RING_MAX_BATCH);
        assert_eq!(rep.drained, 3);
        assert_eq!(rep.posted_cqes, 2); // SQE #4 succeeded and skipped its CQE
        assert_eq!(guest.drain_cqes(&mut cqes), 2);
        assert_eq!(cqes[0].res, 128);
        assert_eq!(cqes[0].flags & CQE_F_MORE, 0);
        assert_eq!(cqes[1].res, -EAGAIN);

        // Vsock edge cases: len < 44 -> -EINVAL, credit_full -> -EAGAIN (even with SKIP_CQE_ON_OK)
        vsock.credit_full.store(true, Ordering::Relaxed);
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_VSOCK_TX_PKT,
            flags: 0,
            dev_id: 0,
            len: 20, // < 44
            user_data: 10,
            guest_addr: buf_addr as u64,
            offset_or_port: 0,
        }));
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_VSOCK_TX_PKT,
            flags: SQE_F_SKIP_CQE_ON_OK,
            dev_id: 0,
            len: 64,
            user_data: 11,
            guest_addr: buf_addr as u64,
            offset_or_port: 0,
        }));
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_VSOCK_RX_BUF,
            flags: 0,
            dev_id: 0,
            len: 16, // < 44
            user_data: 12,
            guest_addr: buf_addr as u64,
            offset_or_port: 0,
        }));
        let _ = guest.submit_need_kick();
        let rep = ring.drain_vsock_batch(&vsock, IO_RING_MAX_BATCH);
        assert_eq!(rep.drained, 3);
        assert_eq!(rep.posted_cqes, 3); // Errors NEVER skip CQEs
        assert_eq!(guest.drain_cqes(&mut cqes), 3);
        assert_eq!(cqes[0].res, -EINVAL);
        assert_eq!(cqes[1].res, -EAGAIN);
        assert_eq!(cqes[2].res, -EINVAL);
    }

    #[test]
    fn host_polling_flag_suppresses_guest_kicks() {
        let mem = TestGuestMemory::new(65_536);
        let ring_base = 4096;
        let ring = SharedMemIoRing::init_in_place(mem.as_slice(), ring_base, 64, 64, IO_RING_F_BLOCK)
            .unwrap();
        let mut guest = GuestIoRing::attach(mem.as_slice(), ring_base).unwrap();

        // While host is idle (RING_F_HOST_POLLING == 0), guest MUST kick.
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_NOP,
            user_data: 1,
            ..IoRingSqe::default()
        }));
        assert!(guest.submit_need_kick());

        // When host advertises RING_F_HOST_POLLING, guest suppresses kicks completely.
        ring.set_host_polling(true);
        for id in 2..=10u64 {
            assert!(guest.try_stage_sqe(IoRingSqe {
                opcode: OP_NOP,
                user_data: id,
                ..IoRingSqe::default()
            }));
            assert!(!guest.submit_need_kick(), "kick should be suppressed while polling");
        }
        // Dekker leave check detects the 10 queued SQEs without any lost wakeup.
        assert!(ring.leave_host_polling_has_pending());
        let rep = ring.drain_batch(IO_RING_MAX_BATCH, |_, _| IoRingCompletion::ok(0, 0));
        assert_eq!(rep.drained, 10);
        let st = ring.stats();
        assert_eq!(st.sq_kicks, 1);
        assert_eq!(st.sq_kicks_suppressed, 9);
    }

    #[test]
    fn event_idx_adaptive_irq_suppression_and_u32_wraparound() {
        assert!(vring_need_event(9, 10, 0));
        assert!(!vring_need_event(9, 5, 0));
        assert!(vring_need_event(0, 1, 0));
        // Wraparound across u32::MAX: old = u32::MAX - 2, new = 3, event_idx = 0 -> crossed!
        assert!(vring_need_event(0, 3, u32::MAX - 2));
        assert!(!vring_need_event(5, 3, u32::MAX - 2));

        let mem = TestGuestMemory::new(65_536);
        let ring_base = 4096;
        let ring = SharedIoRing::init_in_place(
            mem.as_slice(),
            ring_base,
            64,
            64,
            IO_RING_F_BLOCK | IO_RING_F_IRQ_SUPPRESS,
        )
        .unwrap();
        let mut guest = GuestIoRing::attach(mem.as_slice(), ring_base).unwrap();

        // Guest arms event_idx = 15 (wants 1 coalesced IRQ once 16 CQEs are posted).
        assert!(guest.arm_irq_at_event_idx(15));

        // Drain 3 partial batches of 5 ops each (5, 10, 15 CQEs): ALL 3 IRQs must be suppressed!
        for batch in 0..3u64 {
            for i in 0..5u64 {
                assert!(guest.try_stage_sqe(IoSqe {
                    opcode: OP_NOP,
                    user_data: batch * 5 + i + 1,
                    ..IoSqe::default()
                }));
            }
            let _ = guest.submit_need_kick();
            let rep = ring.drain_batch(IO_RING_MAX_BATCH, |_, _| IoRingCompletion::ok(0, 0));
            assert_eq!(rep.drained, 5);
            assert!(
                !rep.need_guest_irq,
                "batch {batch} (cq_tail <= 15) must suppress IRQ"
            );
        }

        // 16th op pushes cq_tail from 15 -> 16, crossing event_idx = 15 -> raises exactly 1 IRQ!
        assert!(guest.try_stage_sqe(IoSqe {
            opcode: OP_NOP,
            user_data: 16,
            ..IoSqe::default()
        }));
        let _ = guest.submit_need_kick();
        let rep = ring.drain_batch(IO_RING_MAX_BATCH, |_, _| IoRingCompletion::ok(0, 0));
        assert_eq!(rep.drained, 1);
        assert!(rep.need_guest_irq, "crossing event_idx=15 must raise guest IRQ");

        // Re-arming at event_idx=15 before draining cq_head detects already-posted CQEs via Dekker!
        assert!(!guest.arm_irq_at_event_idx(15));
        let mut cqes = [IoCqe::default(); 32];
        assert_eq!(guest.drain_cqes(&mut cqes), 16);

        let st = ring.stats();
        assert_eq!(st.cq_irqs_raised, 1);
        assert_eq!(st.cq_irqs_suppressed, 3);
    }

    #[test]
    fn block_net_vsock_adapters_and_mixed_batch() {
        let mem = TestGuestMemory::new(256 * 1024);
        let ring_base = 4096;
        let data_base = 32768usize;
        let ring = SharedMemIoRing::init_in_place(
            mem.as_slice(),
            ring_base,
            64,
            64,
            IO_RING_F_BLOCK | IO_RING_F_NET | IO_RING_F_VSOCK,
        )
        .unwrap();
        let mut guest = GuestIoRing::attach(mem.as_slice(), ring_base).unwrap();

        let blk = MemBlockBackend::new(&[(65_536, true), (65_536, false)]);
        let net = MockNetBackend::new();
        let vsock = MockVsockBackend::new();

        // Populate a write buffer in guest memory for block dev 1.
        let pattern: Vec<u8> = (0usize..4096).map(|i| (i.wrapping_mul(31) ^ 0xA5) as u8).collect();
        ring.memory().write_bytes(data_base, &pattern);

        // Enqueue 2 RX net frames and 2 RX vsock packets on the host.
        net.rx_queue.lock().unwrap().push_back(vec![0x11; 64]);
        net.rx_queue.lock().unwrap().push_back(vec![0x22; 96]);
        let mut v_rx1 = vec![0u8; IO_RING_VSOCK_HDR_BYTES + 16];
        v_rx1[0..4].copy_from_slice(&2u32.to_le_bytes());
        v_rx1[IO_RING_VSOCK_HDR_BYTES..].fill(0x7E);
        let v_rx2 = vec![0x33u8; IO_RING_VSOCK_HDR_BYTES + 8];
        vsock.rx_queue.lock().unwrap().push_back(v_rx1.clone());
        vsock.rx_queue.lock().unwrap().push_back(v_rx2);

        // Prepare TX net frame and TX vsock packet in guest memory.
        let net_tx_addr = data_base + 8192;
        let net_rx_addr = data_base + 12288;
        let vsock_tx_addr = data_base + 16384;
        let vsock_rx_addr = data_base + 20480;
        let read_back_addr = data_base + 24576;
        let sparse_read_addr = data_base + 28672;
        ring.memory().write_bytes(net_tx_addr, &[0xAB; 128]);
        let mut v_tx = vec![0u8; IO_RING_VSOCK_HDR_BYTES + 24];
        v_tx[0] = 3;
        v_tx[IO_RING_VSOCK_HDR_BYTES..].fill(0x5C);
        ring.memory().write_bytes(vsock_tx_addr, &v_tx);

        // Stage a mixed batch:
        // 1) BLK_WRITE dev 1 @ sector 2 (1024 B offset), 4096 B
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_BLK_WRITE,
            flags: SQE_F_OFFSET_SECTORS,
            dev_id: 1,
            len: 4096,
            user_data: 1,
            guest_addr: data_base as u64,
            offset_or_port: 2,
        }));
        // 2) BLK_FLUSH dev 1
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_BLK_FLUSH,
            flags: 0,
            dev_id: 1,
            len: 0,
            user_data: 2,
            guest_addr: 0,
            offset_or_port: 0,
        }));
        // 3) BLK_READ dev 1 @ 1024 B offset, 4096 B
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_BLK_READ,
            flags: 0,
            dev_id: 1,
            len: 4096,
            user_data: 3,
            guest_addr: read_back_addr as u64,
            offset_or_port: 1024,
        }));
        // 4) BLK_WRITE to read-only dev 0 -> -EROFS
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_BLK_WRITE,
            flags: 0,
            dev_id: 0,
            len: 512,
            user_data: 4,
            guest_addr: data_base as u64,
            offset_or_port: 0,
        }));
        // 5) BLK_DISCARD dev 1 @ 1024, 4096 B -> zeroes range
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_BLK_DISCARD,
            flags: 0,
            dev_id: 1,
            len: 4096,
            user_data: 5,
            guest_addr: 0,
            offset_or_port: 1024,
        }));
        // 6) BLK_READ dev 1 @ 1024 after discard -> CQE_F_ZERO_FILLED
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_BLK_READ,
            flags: 0,
            dev_id: 1,
            len: 4096,
            user_data: 6,
            guest_addr: sparse_read_addr as u64,
            offset_or_port: 1024,
        }));
        // 7) NET_TX_FRAME
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_NET_TX_FRAME,
            flags: 0,
            dev_id: 0,
            len: 128,
            user_data: 7,
            guest_addr: net_tx_addr as u64,
            offset_or_port: 0,
        }));
        // 8) NET_RX_BUF (should set CQE_F_MORE because 2nd frame remains queued)
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_NET_RX_BUF,
            flags: 0,
            dev_id: 0,
            len: 2048,
            user_data: 8,
            guest_addr: net_rx_addr as u64,
            offset_or_port: 0,
        }));
        // 9) VSOCK_TX_PKT
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_VSOCK_TX_PKT,
            flags: 0,
            dev_id: 0,
            len: v_tx.len() as u32,
            user_data: 9,
            guest_addr: vsock_tx_addr as u64,
            offset_or_port: (1022u64 << 32) | 5000,
        }));
        // 10) VSOCK_RX_BUF (should set CQE_F_MORE because 2nd pkt remains queued)
        assert!(guest.try_stage_sqe(IoRingSqe {
            opcode: OP_VSOCK_RX_BUF,
            flags: 0,
            dev_id: 0,
            len: 2048,
            user_data: 10,
            guest_addr: vsock_rx_addr as u64,
            offset_or_port: 0,
        }));

        assert!(guest.arm_irq_and_recheck());
        assert!(guest.submit_need_kick());

        let report = ring.drain_mixed_batch(Some(&blk), Some(&net), Some(&vsock), IO_RING_MAX_BATCH);
        assert_eq!(report.drained, 10);
        assert_eq!(report.posted_cqes, 10);
        assert!(report.need_guest_irq);
        assert_eq!(report.fault_rejects, 0);

        let mut cqes = [IoRingCqe::default(); 16];
        assert_eq!(guest.drain_cqes(&mut cqes), 10);
        assert_eq!(cqes[0], IoRingCqe { user_data: 1, res: 4096, flags: CQE_F_SUBSYS_BLK });
        assert_eq!(cqes[1], IoRingCqe { user_data: 2, res: 0, flags: CQE_F_SUBSYS_BLK });
        assert_eq!(cqes[2], IoRingCqe { user_data: 3, res: 4096, flags: CQE_F_SUBSYS_BLK });
        assert_eq!(cqes[3], IoRingCqe { user_data: 4, res: -EROFS, flags: CQE_F_SUBSYS_BLK });
        assert_eq!(cqes[4], IoRingCqe { user_data: 5, res: 0, flags: CQE_F_SUBSYS_BLK });
        assert_eq!(
            cqes[5],
            IoRingCqe { user_data: 6, res: 4096, flags: CQE_F_SUBSYS_BLK | CQE_F_ZERO_FILLED }
        );
        assert_eq!(cqes[6], IoRingCqe { user_data: 7, res: 128, flags: CQE_F_SUBSYS_NET });
        assert_eq!(
            cqes[7],
            IoRingCqe { user_data: 8, res: 64, flags: CQE_F_SUBSYS_NET | CQE_F_MORE }
        );
        assert_eq!(
            cqes[8],
            IoRingCqe { user_data: 9, res: v_tx.len() as i32, flags: CQE_F_SUBSYS_VSOCK }
        );
        assert_eq!(
            cqes[9],
            IoRingCqe { user_data: 10, res: v_rx1.len() as i32, flags: CQE_F_SUBSYS_VSOCK | CQE_F_MORE }
        );

        let mut read_back = vec![0u8; 4096];
        ring.memory().read_bytes(read_back_addr, &mut read_back);
        assert_eq!(read_back, pattern);

        let mut got_net_rx = [0u8; 64];
        ring.memory().read_bytes(net_rx_addr, &mut got_net_rx);
        assert_eq!(got_net_rx, [0x11u8; 64]);

        let mut got_vsock_rx = vec![0u8; v_rx1.len()];
        ring.memory().read_bytes(vsock_rx_addr, &mut got_vsock_rx);
        assert_eq!(got_vsock_rx, v_rx1);
        assert_eq!(net.tx_frames.lock().unwrap().len(), 1);
        assert_eq!(vsock.tx_pkts.lock().unwrap().len(), 1);
        assert_eq!(blk.flushes.load(Ordering::Relaxed), 1);
        assert_eq!(blk.discards.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn adversarial_oob_guest_indices_lengths_and_corrupted_headers() {
        let mem = TestGuestMemory::new(65_536);
        let ring_base = 4096;
        let ring = SharedMemIoRing::init_in_place(
            mem.as_slice(),
            ring_base,
            64,
            64,
            IO_RING_F_BLOCK | IO_RING_F_NET | IO_RING_F_VSOCK,
        )
        .unwrap();
        let reg = ring.descriptor();
        let blk = MemBlockBackend::new(&[(65_536, false)]);
        let net = MockNetBackend::new();
        let vsock = MockVsockBackend::new();

        // 1. Adversarial guest mutates header magic/capacity/offsets AFTER registration:
        //    cached descriptor must remain immune!
        store_le_u32_relaxed(mem.as_slice(), ring_base + OFF_HDR_MAGIC, 0xDEAD_BEEF);
        store_le_u32_relaxed(mem.as_slice(), ring_base + OFF_HDR_SQ_CAP, 999_999);
        store_le_u32_relaxed(mem.as_slice(), ring_base + OFF_HDR_SQ_OFF, u32::MAX);
        // Re-binding a fresh attach fails, while the cached descriptor stays completely safe.
        assert_eq!(
            SharedMemIoRing::attach(mem.as_slice(), ring_base).err(),
            Some(RingError::BadMagic(0xDEAD_BEEF))
        );
        let safe_ring = reg.bind(mem.as_slice()).unwrap();

        // 2. Hostile guest writes OOB pointers, u64::MAX wraparound, and len exceeding mem_bytes.
        let hostile_sqes = [
            // Block read right past end of memory
            IoRingSqe {
                opcode: OP_BLK_READ,
                flags: 0,
                dev_id: 0,
                len: 4096,
                user_data: 101,
                guest_addr: 65_536 - 512,
                offset_or_port: 0,
            },
            // Block write with u64::MAX overflow
            IoRingSqe {
                opcode: OP_BLK_WRITE,
                flags: 0,
                dev_id: 0,
                len: 64,
                user_data: 102,
                guest_addr: u64::MAX - 16,
                offset_or_port: 0,
            },
            // Net TX pointing at 1 GiB OOB
            IoRingSqe {
                opcode: OP_NET_TX_FRAME,
                flags: 0,
                dev_id: 0,
                len: 1500,
                user_data: 103,
                guest_addr: 1u64 << 30,
                offset_or_port: 0,
            },
            // Net RX pointing at OOB
            IoRingSqe {
                opcode: OP_NET_RX_BUF,
                flags: 0,
                dev_id: 0,
                len: 2048,
                user_data: 104,
                guest_addr: 65_000,
                offset_or_port: 0,
            },
            // Vsock TX pointing at OOB
            IoRingSqe {
                opcode: OP_VSOCK_TX_PKT,
                flags: 0,
                dev_id: 0,
                len: 128,
                user_data: 105,
                guest_addr: 65_500,
                offset_or_port: 0,
            },
            // Vsock RX pointing at u64::MAX
            IoRingSqe {
                opcode: OP_VSOCK_RX_BUF,
                flags: 0,
                dev_id: 0,
                len: 128,
                user_data: 106,
                guest_addr: u64::MAX,
                offset_or_port: 0,
            },
        ];

        for (i, sqe) in hostile_sqes.iter().enumerate() {
            let off = ring_base + reg.sq_off + i * size_of::<IoRingSqe>();
            write_sqe_at(mem.as_slice(), off, sqe);
        }
        // Hostile guest ALSO lies about sq_tail = 1_000_000 (> sq_cap = 64)!
        store_atomic_le_u32(mem.as_slice(), ring_base + OFF_SQ_TAIL, 1_000_000, Ordering::Release);

        let report =
            safe_ring.drain_mixed_batch(Some(&blk), Some(&net), Some(&vsock), IO_RING_MAX_BATCH);
        // Must clamp strictly to sq_cap (64), never panic, and reject all 6 hostile SQEs with -EFAULT!
        assert_eq!(report.drained, 64);
        assert_eq!(report.posted_cqes, 64);
        assert_eq!(report.fault_rejects, 6);
        assert_eq!(safe_ring.stats().sq_dropped, 1_000_000 - 64);

        for (i, sqe) in hostile_sqes.iter().enumerate() {
            let cqe_off = ring_base + reg.cq_off + i * size_of::<IoRingCqe>();
            let cqe = read_cqe_at(mem.as_slice(), cqe_off);
            assert_eq!(cqe.user_data, sqe.user_data);
            assert_eq!(cqe.res, -EFAULT, "hostile SQE #{i} must return -EFAULT");
        }

        // 3. Hostile guest leaves CQ full (cq_head not advanced): host must NOT overwrite CQEs!
        let report_full =
            safe_ring.drain_mixed_batch(Some(&blk), Some(&net), Some(&vsock), IO_RING_MAX_BATCH);
        assert_eq!(report_full.drained, 0);
        assert_eq!(report_full.posted_cqes, 0);
        assert!(safe_ring.stats().cq_overflow >= 1);
    }

    #[test]
    fn wraparound_across_u32_max() {
        let mem = TestGuestMemory::new(128 * 1024);
        let ring_base = 4096;
        let ring = SharedMemIoRing::init_in_place(mem.as_slice(), ring_base, 64, 64, IO_RING_F_BLOCK)
            .unwrap();

        // Seed all 4 indices right before u32::MAX so both SQ and CQ wrap across 0!
        let start = u32::MAX - 17;
        store_atomic_le_u32(mem.as_slice(), ring_base + OFF_SQ_HEAD, start, Ordering::Relaxed);
        store_atomic_le_u32(mem.as_slice(), ring_base + OFF_SQ_TAIL, start, Ordering::Relaxed);
        store_atomic_le_u32(mem.as_slice(), ring_base + OFF_CQ_HEAD, start, Ordering::Relaxed);
        store_atomic_le_u32(mem.as_slice(), ring_base + OFF_CQ_TAIL, start, Ordering::Relaxed);

        let mut guest = GuestIoRing::attach(mem.as_slice(), ring_base).unwrap();
        let mut completed = 0u64;
        let mut next_cookie = 1u64;
        let mut cqe_buf = [IoRingCqe::default(); 64];

        for _round in 0..40 {
            for _ in 0..37 {
                assert!(guest.try_stage_sqe(IoRingSqe {
                    opcode: OP_NOP,
                    flags: 0,
                    dev_id: 0,
                    len: 0,
                    user_data: next_cookie,
                    guest_addr: 0,
                    offset_or_port: 0,
                }));
                next_cookie += 1;
            }
            let _ = guest.submit_need_kick();
            let rep = ring.drain_batch(IO_RING_MAX_BATCH, |sqe, _| {
                IoRingCompletion::ok((sqe.user_data & 0xFFFF) as i32, CQE_F_NONE)
            });
            assert_eq!(rep.drained, 37);

            let n = guest.drain_cqes(&mut cqe_buf);
            assert_eq!(n, 37);
            for cqe in &cqe_buf[..n] {
                completed += 1;
                assert_eq!(cqe.user_data, completed);
                assert_eq!(cqe.res, (completed & 0xFFFF) as i32);
            }
        }
        assert_eq!(completed, 40 * 37);
        // Verify all 4 counters wrapped cleanly past u32::MAX into small positive values.
        let st = ring.stats();
        assert_eq!(st.sq_head, start.wrapping_add(40 * 37));
        assert_eq!(st.sq_tail, st.sq_head);
        assert_eq!(st.cq_head, st.sq_head);
        assert_eq!(st.cq_tail, st.sq_head);
        assert!(st.sq_head < 2000);
    }

    #[test]
    fn multithread_spsc_100k_fuzz_and_kick_irq_suppression() {
        const TOTAL_OPS: u64 = 100_000;
        let mem = Arc::new(TestGuestMemory::new(512 * 1024));
        let ring_base = 4096;
        let data_base = 65_536usize;
        let _ = SharedMemIoRing::init_in_place(
            mem.as_slice(),
            ring_base,
            256,
            256,
            IO_RING_F_BLOCK | IO_RING_F_IRQ_SUPPRESS,
        )
        .unwrap();

        let done_flag = Arc::new(AtomicBool::new(false));
        let host_kicks_received = Arc::new(AtomicUsize::new(0));
        let host_wake = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let guest_wake = Arc::new((Mutex::new(false), std::sync::Condvar::new()));

        let mem_host = Arc::clone(&mem);
        let done_host = Arc::clone(&done_flag);
        let host_wake_c = Arc::clone(&host_wake);
        let guest_wake_c = Arc::clone(&guest_wake);

        // Host consumer thread: holds RING_F_HOST_POLLING across continuous batches,
        // suppressing guest kicks under sustained load while guaranteeing zero lost wakeups.
        let host_thread = thread::spawn(move || {
            let ring = SharedMemIoRing::attach(mem_host.as_slice(), ring_base).unwrap();
            let mut total_drained = 0u64;
            let mut empty_spins = 0u32;

            ring.set_host_polling(true);
            loop {
                let rep = ring.drain_batch_with_mode(IO_RING_MAX_BATCH, false, |sqe, view| {
                    // Mix valid buffer reads (verifying byte checksum) and occasional OOB probes.
                    if sqe.opcode == OP_BLK_READ {
                        let Some(range) = view.checked_range(sqe.guest_addr, u64::from(sqe.len))
                        else {
                            return IoRingCompletion::err(EFAULT, CQE_F_SUBSYS_BLK);
                        };
                        let mut buf = [0u8; 64];
                        let take = range.len().min(buf.len());
                        view.read_bytes(range.start, &mut buf[..take]);
                        let tag = (sqe.user_data & 0xFF) as u8;
                        buf[0] ^= tag;
                        view.write_bytes(range.start, &buf[..take]);
                        IoRingCompletion::ok(take as i32, CQE_F_SUBSYS_BLK)
                    } else {
                        IoRingCompletion::ok(0, CQE_F_NONE)
                    }
                });

                if rep.need_guest_irq {
                    let (lock, cv) = &*guest_wake_c;
                    let mut guard = lock.lock().unwrap();
                    *guard = true;
                    cv.notify_one();
                }

                if rep.drained > 0 {
                    total_drained += u64::from(rep.drained);
                    empty_spins = 0;
                    if total_drained >= TOTAL_OPS {
                        break;
                    }
                } else {
                    empty_spins += 1;
                    if empty_spins < 200 {
                        std::hint::spin_loop();
                        continue;
                    }
                    // Dekker leave-polling protocol before sleeping on host_wake.
                    if ring.leave_host_polling_has_pending() {
                        ring.set_host_polling(true);
                        empty_spins = 0;
                        continue;
                    }
                    if done_host.load(Ordering::Acquire) && total_drained >= TOTAL_OPS {
                        break;
                    }
                    let (lock, cv) = &*host_wake_c;
                    let mut guard = lock.lock().unwrap();
                    while !*guard && !done_host.load(Ordering::Acquire) {
                        let (g, _) = cv
                            .wait_timeout(guard, std::time::Duration::from_millis(1))
                            .unwrap();
                        guard = g;
                        if ring.leave_host_polling_has_pending() {
                            break;
                        }
                    }
                    *guard = false;
                    drop(guard);
                    ring.set_host_polling(true);
                    empty_spins = 0;
                }
            }
            ring.set_host_polling(false);
            total_drained
        });

        // Guest producer thread: submits 100,000 SQEs (including 1% adversarial OOB entries)
        // in batches of up to 32, verifying every single CQE arrives in exact order.
        let mut guest = GuestIoRing::attach(mem.as_slice(), ring_base).unwrap();
        let view = GuestMemoryView::new(mem.as_slice());
        let mut submitted = 0u64;
        let mut completed = 0u64;
        let mut expected_faults = 0u64;
        let mut observed_faults = 0u64;
        let mut cqe_buf = [IoRingCqe::default(); 64];

        guest.disarm_irq();
        while completed < TOTAL_OPS {
            // Submit a burst of up to 32 SQEs.
            let mut staged = 0u32;
            while submitted < TOTAL_OPS && staged < 32 {
                let id = submitted + 1;
                let is_oob = id % 100 == 0;
                let slot = (submitted % 256) as usize;
                let buf_addr = if is_oob {
                    (mem.as_slice().len() as u64) + 64
                } else {
                    let addr = data_base + slot * 64;
                    let init = [(id & 0xFF) as u8; 64];
                    view.write_bytes(addr, &init);
                    addr as u64
                };
                let sqe = IoRingSqe {
                    opcode: OP_BLK_READ,
                    flags: 0,
                    dev_id: 0,
                    len: 64,
                    user_data: id,
                    guest_addr: buf_addr,
                    offset_or_port: 0,
                };
                if !guest.try_stage_sqe(sqe) {
                    break;
                }
                if is_oob {
                    expected_faults += 1;
                }
                submitted += 1;
                staged += 1;
            }

            if staged > 0 && guest.submit_need_kick() {
                host_kicks_received.fetch_add(1, Ordering::Relaxed);
                let (lock, cv) = &*host_wake;
                let mut guard = lock.lock().unwrap();
                *guard = true;
                cv.notify_one();
            }

            // Reap available CQEs.
            let n = guest.drain_cqes(&mut cqe_buf);
            if n > 0 {
                for cqe in &cqe_buf[..n] {
                    completed += 1;
                    assert_eq!(cqe.user_data, completed);
                    if completed % 100 == 0 {
                        assert_eq!(cqe.res, -EFAULT);
                        observed_faults += 1;
                    } else {
                        assert_eq!(cqe.res, 64);
                    }
                }
            } else if submitted == TOTAL_OPS && guest.arm_irq_and_recheck() {
                let (lock, cv) = &*guest_wake;
                let mut guard = lock.lock().unwrap();
                if !*guard {
                    let (g, _) = cv
                        .wait_timeout(guard, std::time::Duration::from_millis(2))
                        .unwrap();
                    guard = g;
                }
                *guard = false;
                guest.disarm_irq();
            } else {
                std::hint::spin_loop();
            }
        }

        done_flag.store(true, Ordering::Release);
        {
            let (lock, cv) = &*host_wake;
            let mut guard = lock.lock().unwrap();
            *guard = true;
            cv.notify_one();
        }

        let host_total = host_thread.join().unwrap();
        assert_eq!(host_total, TOTAL_OPS);
        assert_eq!(completed, TOTAL_OPS);
        assert_eq!(observed_faults, expected_faults);

        let ring = SharedMemIoRing::attach(mem.as_slice(), ring_base).unwrap();
        let st = ring.stats();
        let total_submits = st.sq_kicks + st.sq_kicks_suppressed;
        assert!(total_submits > 0);
        // Under continuous host polling, the vast majority of guest kicks must be suppressed!
        assert!(
            st.sq_kicks_suppressed > st.sq_kicks,
            "expected RING_F_HOST_POLLING to suppress most kicks: kicks={}, suppressed={}",
            st.sq_kicks,
            st.sq_kicks_suppressed
        );
        // Guest polled without arming IRQ during steady state -> most host IRQs suppressed!
        assert!(
            st.cq_irqs_suppressed > st.cq_irqs_raised,
            "expected RING_F_GUEST_NEED_IRQ to suppress most IRQs: raised={}, suppressed={}",
            st.cq_irqs_raised,
            st.cq_irqs_suppressed
        );
        eprintln!(
            "[io_ring 100k fuzz] ops={} faults={} kicks={} suppressed={} ({:.1}% suppressed) | irqs_raised={} irqs_suppressed={} ({:.1}% suppressed)",
            TOTAL_OPS,
            observed_faults,
            st.sq_kicks,
            st.sq_kicks_suppressed,
            100.0 * f64::from(st.sq_kicks_suppressed) / f64::from(total_submits.max(1)),
            st.cq_irqs_raised,
            st.cq_irqs_suppressed,
            100.0 * f64::from(st.cq_irqs_suppressed)
                / f64::from((st.cq_irqs_raised + st.cq_irqs_suppressed).max(1))
        );
    }

    #[test]
    fn microbench_64op_batched_ring_kick_vs_64_individual_calls() {
        const BATCHES: usize = 2000;
        const BATCH_SIZE: usize = 64;
        const PAYLOAD_BYTES: usize = 512;

        let mem = TestGuestMemory::new(512 * 1024);
        let ring_base = 4096;
        let data_base = 65_536usize;
        let ring = SharedMemIoRing::init_in_place(
            mem.as_slice(),
            ring_base,
            64,
            64,
            IO_RING_F_BLOCK | IO_RING_F_VSOCK,
        )
        .unwrap();
        let mut guest = GuestIoRing::attach(mem.as_slice(), ring_base).unwrap();

        // Backing disk behind a realistic Mutex (amortized once per 64-op ring kick vs 64x indiv).
        let disk_mutex: Mutex<Vec<u8>> = Mutex::new((0..65_536).map(|i| (i & 0xFF) as u8).collect());
        struct GuardSliceDisk<'d>(std::sync::MutexGuard<'d, Vec<u8>>);
        impl IoRingBlockBackend for GuardSliceDisk<'_> {
            fn disk_size(&self, dev_id: u16) -> Option<u64> {
                (dev_id == 0).then_some(self.0.len() as u64)
            }
            fn is_read_only(&self, _dev_id: u16) -> bool {
                true
            }
            fn read_streaming(
                &self,
                _dev_id: u16,
                off: u64,
                len: usize,
                sink: &mut dyn FnMut(&[u8]),
                _zero_sink: &mut dyn FnMut(usize),
            ) -> Result<(), i32> {
                let s = off as usize;
                sink(&self.0[s..s + len]);
                Ok(())
            }
            fn write_at(&self, _dev_id: u16, _off: u64, _src: &[u8]) -> Result<(), i32> {
                Err(EROFS)
            }
            fn flush(&self, _dev_id: u16) -> Result<(), i32> {
                Ok(())
            }
            fn discard(&self, _dev_id: u16, _off: u64, _len: u64) -> Result<(), i32> {
                Err(EROFS)
            }
            fn write_zeroes(&self, _dev_id: u16, _off: u64, _len: u64) -> Result<(), i32> {
                Err(EROFS)
            }
        }

        let vsock_pkt = [0x5Au8; IO_RING_VSOCK_HDR_BYTES + 64]; // 108 B pkt
        let vsock_lock: Mutex<u64> = Mutex::new(0);
        struct GuardVsock<'d> {
            pkt: &'d [u8],
            _guard: std::sync::MutexGuard<'d, u64>,
        }
        impl IoRingVsockBackend for GuardVsock<'_> {
            fn send_pkt(&self, _: u16, _: &[u8; IO_RING_VSOCK_HDR_BYTES], _: &[u8]) -> i32 {
                0
            }
            fn rx_pending_len(&self, _: u16) -> usize {
                self.pkt.len()
            }
            fn recv_pkt_into(&self, _: u16, max_cap: usize, write: &mut dyn FnMut(&[u8])) -> i32 {
                if self.pkt.len() > max_cap {
                    return -EMSGSIZE;
                }
                write(self.pkt);
                self.pkt.len() as i32
            }
        }

        let view = GuestMemoryView::new(mem.as_slice());
        let mut cqe_buf = [IoRingCqe::default(); BATCH_SIZE];

        // 1A. Block 512 B READ baseline: 64 individual locked host calls per batch.
        let t0 = Instant::now();
        let mut indiv_blk_ops = 0u64;
        for _ in 0..BATCHES {
            for i in 0..BATCH_SIZE {
                let guard = disk_mutex.lock().unwrap();
                let off = i * PAYLOAD_BYTES;
                let dst = data_base + i * PAYLOAD_BYTES;
                let range = view.checked_range(dst as u64, PAYLOAD_BYTES as u64).unwrap();
                view.write_bytes(range.start, &guard[off..off + PAYLOAD_BYTES]);
                indiv_blk_ops += 1;
            }
        }
        let indiv_blk_ns = t0.elapsed().as_nanos();

        // 1B. Block 512 B READ ring: stage 64 SQEs, lock ONCE per kick().
        let t1 = Instant::now();
        let mut ring_blk_ops = 0u64;
        for _ in 0..BATCHES {
            for i in 0..BATCH_SIZE {
                assert!(guest.try_stage_sqe(IoRingSqe {
                    opcode: OP_BLK_READ,
                    flags: 0,
                    dev_id: 0,
                    len: PAYLOAD_BYTES as u32,
                    user_data: i as u64,
                    guest_addr: (data_base + i * PAYLOAD_BYTES) as u64,
                    offset_or_port: (i * PAYLOAD_BYTES) as u64,
                }));
            }
            let _ = guest.submit_need_kick();
            let rep = {
                let disk = GuardSliceDisk(disk_mutex.lock().unwrap());
                ring.drain_block_batch(&disk, BATCH_SIZE as u32)
            };
            assert_eq!(rep.drained as usize, BATCH_SIZE);
            let n = guest.drain_cqes(&mut cqe_buf);
            assert_eq!(n, BATCH_SIZE);
            ring_blk_ops += n as u64;
        }
        let ring_blk_ns = t1.elapsed().as_nanos();
        assert_eq!(indiv_blk_ops, ring_blk_ops);

        // 2A. Vsock 108 B RX baseline: 2 locked calls (rx_len + recv) x 64 = 128 calls/batch.
        let t2 = Instant::now();
        let mut indiv_vsock_ops = 0u64;
        for _ in 0..BATCHES {
            for i in 0..BATCH_SIZE {
                // Call 1: wasm_driver_vsock_rx_len()
                let pkt_len = {
                    let mut g = vsock_lock.lock().unwrap();
                    *g = g.wrapping_add(1);
                    vsock_pkt.len()
                };
                // Call 2: wasm_driver_vsock_recv()
                {
                    let mut g = vsock_lock.lock().unwrap();
                    *g = g.wrapping_add(1);
                    let dst = data_base + i * 256;
                    let range = view.checked_range(dst as u64, pkt_len as u64).unwrap();
                    view.write_bytes(range.start, &vsock_pkt);
                }
                indiv_vsock_ops += 1;
            }
        }
        let indiv_vsock_ns = t2.elapsed().as_nanos();

        // 2B. Vsock 108 B RX ring: stage 64 RX buffers, lock ONCE per kick().
        let t3 = Instant::now();
        let mut ring_vsock_ops = 0u64;
        for _ in 0..BATCHES {
            for i in 0..BATCH_SIZE {
                assert!(guest.try_stage_sqe(IoRingSqe {
                    opcode: OP_VSOCK_RX_BUF,
                    flags: 0,
                    dev_id: 0,
                    len: 256,
                    user_data: i as u64,
                    guest_addr: (data_base + i * 256) as u64,
                    offset_or_port: 0,
                }));
            }
            let _ = guest.submit_need_kick();
            let rep = {
                let mut g = vsock_lock.lock().unwrap();
                *g = g.wrapping_add(1);
                let vsock = GuardVsock {
                    pkt: &vsock_pkt,
                    _guard: g,
                };
                ring.drain_vsock_batch(&vsock, BATCH_SIZE as u32)
            };
            assert_eq!(rep.drained as usize, BATCH_SIZE);
            let n = guest.drain_cqes(&mut cqe_buf);
            assert_eq!(n, BATCH_SIZE);
            ring_vsock_ops += n as u64;
        }
        let ring_vsock_ns = t3.elapsed().as_nanos();
        assert_eq!(indiv_vsock_ops, ring_vsock_ops);

        eprintln!(
            "[io_ring bench | BLK 512B READ] {} ops ({}x64): indiv={:.2} ms ({:.1} ns/op) vs ring={:.2} ms ({:.1} ns/op) => {:.2}x",
            ring_blk_ops,
            BATCHES,
            indiv_blk_ns as f64 / 1e6,
            indiv_blk_ns as f64 / indiv_blk_ops as f64,
            ring_blk_ns as f64 / 1e6,
            ring_blk_ns as f64 / ring_blk_ops as f64,
            indiv_blk_ns as f64 / ring_blk_ns.max(1) as f64
        );
        eprintln!(
            "[io_ring bench | VSOCK 108B RX (2-call vs 1-kick)] {} ops ({}x64): indiv={:.2} ms ({:.1} ns/op) vs ring={:.2} ms ({:.1} ns/op) => {:.2}x",
            ring_vsock_ops,
            BATCHES,
            indiv_vsock_ns as f64 / 1e6,
            indiv_vsock_ns as f64 / indiv_vsock_ops as f64,
            ring_vsock_ns as f64 / 1e6,
            ring_vsock_ns as f64 / ring_vsock_ops as f64,
            indiv_vsock_ns as f64 / ring_vsock_ns.max(1) as f64
        );
    }

    #[test]
    fn adaptive_irq_coalescer_zero_latency_interactive_and_burst_suppression() {
        let coalescer = AdaptiveIrqCoalescer::new(IrqCoalesceConfig {
            enabled: true,
            min_coalesce_frames: 16,
            max_coalesce_frames: 32,
            max_coalesce_us: 2_000,
            burst_detect_window_us: 250,
            burst_enter_streak: 2,
        });

        // 1. Single-packet interactive RPC (idle guest) -> immediate IRQ (0 added latency!).
        assert_eq!(
            coalescer.on_event(1, IrqCoalesceFlags::IDLE_GUEST | IrqCoalesceFlags::PSH),
            IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::IdleGuest)
        );
        // Immediate TCP PSH -> immediate flush!
        assert_eq!(
            coalescer.on_event(1, IrqCoalesceFlags::PSH),
            IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::TcpPush)
        );
        // Immediate TCP FIN -> immediate flush!
        assert_eq!(
            coalescer.on_event(1, IrqCoalesceFlags::FIN),
            IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::UrgentControl)
        );
        // Immediate VirtIO vring_need_event hit -> immediate flush!
        assert_eq!(
            coalescer.on_event(1, IrqCoalesceFlags::EVENT_IDX_HIT),
            IrqCoalesceDecision::RaiseImmediate(IrqFlushReason::EventIdxHit)
        );

        // 2. Sustained burst of 2,048 small non-PSH events -> >90% IRQ suppression!
        coalescer.reset_stats();
        let mut raised = 0u64;
        for i in 0..2_048u32 {
            let flags = if i == 2_047 {
                IrqCoalesceFlags::FIN
            } else {
                IrqCoalesceFlags::NONE
            };
            if coalescer.on_event(1, flags).should_raise() {
                raised += 1;
            }
        }
        let st = coalescer.stats();
        assert_eq!(st.total_events, 2_048);
        assert_eq!(st.irqs_raised, raised);
        assert!(
            st.suppression_pct() >= 90.0,
            "expected >=90% burst IRQ suppression, got {:.1}% ({st:?})",
            st.suppression_pct()
        );
        assert_eq!(st.immediate_fin_ctrl_flushes, 1);

        // 3. Bounded microsecond budget expiry via `poll_flush_expired()`.
        let timed = AdaptiveIrqCoalescer::new(IrqCoalesceConfig {
            enabled: true,
            min_coalesce_frames: 64,
            max_coalesce_frames: 64,
            max_coalesce_us: 100,
            burst_detect_window_us: 5_000,
            burst_enter_streak: 1,
        });
        assert!(timed.on_event(1, IrqCoalesceFlags::NONE).should_raise()); // quiet start -> idle
        assert!(!timed.on_event(1, IrqCoalesceFlags::NONE).should_raise()); // coalesced
        assert!(timed.has_pending());
        thread::sleep(std::time::Duration::from_micros(250));
        assert!(timed.poll_flush_expired(), "pending event must flush once max_coalesce_us expires");
        assert!(!timed.has_pending());
    }

    #[test]
    fn io_ring_multi_queue_4vcpu_router_with_adaptive_event_idx() {
        use crate::wasm_os::kernel_wait::{DeviceIrqRouter, IrqRoutingMode};

        const NUM_RINGS: usize = 4;
        let mem = TestGuestMemory::new(256 * 1024);
        let router = DeviceIrqRouter::new(NUM_RINGS, IrqRoutingMode::MultiQueueRss);
        let irq_words: [AtomicU32; NUM_RINGS] = std::array::from_fn(|_| AtomicU32::new(0));
        let word_refs: Vec<&AtomicU32> = irq_words.iter().collect();

        let mut rings = Vec::with_capacity(NUM_RINGS);
        let mut guests = Vec::with_capacity(NUM_RINGS);
        let coalescers: Vec<AdaptiveIrqCoalescer> = (0..NUM_RINGS)
            .map(|_| AdaptiveIrqCoalescer::default())
            .collect();

        for r in 0..NUM_RINGS {
            let base = 4096 + r * 8192;
            rings.push(
                SharedMemIoRing::init_in_place(
                    mem.as_slice(),
                    base,
                    64,
                    64,
                    IO_RING_F_BLOCK | IO_RING_F_NET | IO_RING_F_IRQ_SUPPRESS,
                )
                .unwrap(),
            );
            guests.push(GuestIoRing::attach(mem.as_slice(), base).unwrap());
        }

        // Each ring arms VirtIO event_idx every 16 ops across 64 ops -> 4 IRQs per ring, routed
        // strictly to vCPU `r` (`RingId(r)` affinity).
        let mut cqe_buf = [IoRingCqe::default(); 32];
        for r in 0..NUM_RINGS {
            let mut target_hits = 0u32;
            for batch in 0..4u32 {
                let target_idx = guests[r].cq_head().wrapping_add(15);
                assert!(guests[r].arm_irq_at_event_idx(target_idx));
                for step in 0..4u32 {
                    for k in 0..4u32 {
                        assert!(guests[r].try_stage_sqe(IoRingSqe {
                            opcode: OP_NOP,
                            user_data: u64::from(batch * 16 + step * 4 + k + 1),
                            ..IoRingSqe::default()
                        }));
                    }
                    let _ = guests[r].submit_need_kick();
                    let (rep, routed_cpu) = rings[r].drain_batch_and_route_irq(
                        r as u32,
                        &router,
                        &word_refs,
                        Some(&coalescers[r]),
                        IrqCoalesceFlags::NONE,
                        IO_RING_MAX_BATCH,
                        |_, _| IoRingCompletion::ok(0, CQE_F_NONE),
                    );
                    assert_eq!(rep.drained, 4);
                    if step < 3 {
                        assert!(routed_cpu.is_none(), "intermediate step must suppress IRQ");
                    } else {
                        assert_eq!(routed_cpu, Some(r), "ring {r} must route strictly to vCPU {r}");
                        assert_ne!(
                            u32::from_le(irq_words[r].swap(0, Ordering::SeqCst))
                                & crate::wasm_os::kernel_wait::IRQ_IO_RING_BIT,
                            0
                        );
                        target_hits += 1;
                    }
                }
                assert_eq!(guests[r].drain_cqes(&mut cqe_buf), 16);
            }
            assert_eq!(target_hits, 4);
        }

        let st = router.stats();
        assert_eq!(st.per_vcpu_irqs, vec![4, 4, 4, 4]);
        assert_eq!(st.io_ring_irqs, 16);
    }
}
