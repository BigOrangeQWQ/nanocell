// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! Cooperative Wasmtime fiber switch slot, zero-allocation yield futures, lazy per-task JIT
//! generation bitset tracking, and bounded `TaskStore` pooling for `wasm-os`.
//!
//! Designed for 100% stock `wasmtime = "52.0.1"` on macOS, Linux, and Windows with zero `unsafe`
//! code and zero warnings under `RUSTFLAGS="-D warnings"`.
//!
//! ## Exact `vm.rs` Wiring Hook (~15 lines)
//!
//! ```ignore
//! // 1. In `Vcpu`: add `jit_tracker: Arc<TaskJitSyncTracker>` (shared with `SharedJitState`
//! //    compile/free hooks: `jit_tracker.publish_slot(slot)` / `jit_tracker.clear_slot(slot)`).
//! // 2. In `TaskStore`: add `jit_cursor: TaskJitCursor` (starts `DeferredUser` on fork/clone,
//! //    `KernelOnly` for kthreads; promoted via `jit_cursor.promote_to_user_active()` before
//! //    `kw_run` / JIT dispatch).
//! // 3. In `build_base_linker` (`wasm_switch_to`):
//! //    match tls_begin_switch(prev, next, is_new != 0, prev_dead != 0, saved_globals) {
//! //        FastSwitchDecision::SelfSwitch(p) => return Box::new(ZstReadyFuture::from_fast_slot()),
//! //        FastSwitchDecision::PrevDead      => return Box::new(ZstDeadFuture),
//! //        FastSwitchDecision::Yield         => { /* yield via InlineSwitchStateMachine */ }
//! //    }
//! //    // On resume: restore globals; only run `sync_task_async` when
//! //    // `vm.cpus[cpu_id].jit_tracker.needs_sync(&caller.data().jit_cursor)` is true!
//! // 4. In `run_vcpu_fiber_loop`:
//! //    let mut idle_stores: TaskStorePool<ReusableTaskStore> =
//! //        TaskStorePool::new(TaskStorePoolConfig::for_host_memory(vm.memory_mib, vm.cpus.len()));
//! //    // On fork: `idle_stores.checkout()`; on task_dead:
//! //    // `idle_stores.checkin(reusable, reusable.store.data().jit.live_instances(), exited)`.
//! ```

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};
use std::task::{Context, Poll};

// ---------------------------------------------------------------------------
// 1. Zero-Allocation `InlineYieldFuture` & `FiberSwitchSlot`
// ---------------------------------------------------------------------------

/// Maximum inline Wasm global slots stored without heap allocation per switch
/// (`__stack_pointer`, `current`, `kw_irq_flags`, `kw_irq_word`, plus spare headroom).
pub const MAX_INLINE_SWITCH_GLOBALS: usize = 8;

/// Maximum retained capacity of the per-vCPU `dropped_tasks` scratch buffer.
const MAX_DROPPED_SCRATCH_CAP: usize = 256;

/// Inline, Copy-able global register snapshot passed across `wasm_switch_to` with zero heap
/// allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InlineSwitchGlobals {
    pub values: [u64; MAX_INLINE_SWITCH_GLOBALS],
    pub len: u8,
}

impl Default for InlineSwitchGlobals {
    fn default() -> Self {
        Self {
            values: [0; MAX_INLINE_SWITCH_GLOBALS],
            len: 0,
        }
    }
}

impl InlineSwitchGlobals {
    /// Construct from a slice of up to [`MAX_INLINE_SWITCH_GLOBALS`] raw global values.
    #[inline]
    pub fn from_slice(src: &[u64]) -> Option<Self> {
        if src.len() > MAX_INLINE_SWITCH_GLOBALS {
            return None;
        }
        let mut values = [0u64; MAX_INLINE_SWITCH_GLOBALS];
        values[..src.len()].copy_from_slice(src);
        Some(Self {
            values,
            len: src.len() as u8,
        })
    }

    #[inline]
    pub fn as_slice(&self) -> &[u64] {
        &self.values[..usize::from(self.len)]
    }
}

/// Pending cooperative switch handed from a yielding Wasmtime fiber to the vCPU scheduler loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSwitch<G = InlineSwitchGlobals> {
    pub prev: i64,
    pub next: i64,
    pub is_new: bool,
    pub globals: G,
}

/// Resume message delivered from the vCPU scheduler loop back into the resumed fiber.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeMsg<G = InlineSwitchGlobals> {
    pub prev_task: i64,
    pub globals: G,
}

/// Synchronous pre-yield decision returned by [`FiberSwitchSlot::begin_switch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastSwitchDecision {
    /// `prev == next && !is_new && !prev_dead`: return `prev` immediately without suspending.
    SelfSwitch(i64),
    /// `prev_dead`: terminate the exiting fiber immediately without suspending.
    PrevDead,
    /// Normal cooperative handoff: suspend once and await [`ResumeMsg`].
    Yield,
}

/// Snapshot of cooperative fiber switch counters for diagnostics and benchmarking.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FiberSwitchStats {
    pub yield_switches: u64,
    pub fast_self_switches: u64,
    pub dead_task_exits: u64,
    pub dropped_reclaimed: u64,
}

/// Per-vCPU reusable cooperative switch slot replacing ad-hoc per-switch heap allocations.
///
/// One `FiberSwitchSlot` lives on each vCPU OS thread (inside a `RefCell` or `thread_local!`)
/// and is reused across the entire lifetime of the vCPU with zero steady-state allocations.
#[derive(Debug)]
pub struct FiberSwitchSlot<G = InlineSwitchGlobals> {
    pending_switch: Option<PendingSwitch<G>>,
    resume_msg: Option<ResumeMsg<G>>,
    dropped_tasks: Vec<i64>,
    yield_armed: bool,
    fast_return: Option<i64>,
    stats: FiberSwitchStats,
}

impl<G> Default for FiberSwitchSlot<G> {
    fn default() -> Self {
        Self::new()
    }
}

impl<G> FiberSwitchSlot<G> {
    /// Create a fresh switch slot with pre-reserved scratch capacity for dropped task IDs.
    pub fn new() -> Self {
        Self {
            pending_switch: None,
            resume_msg: None,
            dropped_tasks: Vec::with_capacity(16),
            yield_armed: false,
            fast_return: None,
            stats: FiberSwitchStats::default(),
        }
    }

    /// Clear transient switch state while preserving allocated scratch capacity.
    pub fn reset(&mut self) {
        self.pending_switch = None;
        self.resume_msg = None;
        self.dropped_tasks.clear();
        if self.dropped_tasks.capacity() > MAX_DROPPED_SCRATCH_CAP {
            self.dropped_tasks.shrink_to(MAX_DROPPED_SCRATCH_CAP);
        }
        self.yield_armed = false;
        self.fast_return = None;
    }

    /// Perform the synchronous pre-yield step of `wasm_switch_to`.
    ///
    /// Fast-paths self-switches (`prev == next`) and exiting tasks (`prev_dead`) so callers
    /// never construct or suspend a yield state machine when unnecessary.
    #[inline]
    pub fn begin_switch(
        &mut self,
        prev: i64,
        next: i64,
        is_new: bool,
        prev_dead: bool,
        globals: G,
    ) -> FastSwitchDecision {
        if prev == next && !is_new && !prev_dead {
            self.stats.fast_self_switches += 1;
            self.fast_return = Some(prev);
            return FastSwitchDecision::SelfSwitch(prev);
        }
        self.pending_switch = Some(PendingSwitch {
            prev,
            next,
            is_new,
            globals,
        });
        if prev_dead {
            self.stats.dead_task_exits += 1;
            return FastSwitchDecision::PrevDead;
        }
        self.stats.yield_switches += 1;
        self.yield_armed = true;
        FastSwitchDecision::Yield
    }

    /// Take the pending switch posted by the fiber that just yielded or exited.
    #[inline]
    pub fn take_pending(&mut self) -> Option<PendingSwitch<G>> {
        self.pending_switch.take()
    }

    /// Deposit the incoming [`ResumeMsg`] right before polling the target parked fiber.
    #[inline]
    pub fn deliver_resume(&mut self, msg: ResumeMsg<G>) {
        self.resume_msg = Some(msg);
    }

    /// Take the [`ResumeMsg`] after the fiber resumes from suspension.
    #[inline]
    pub fn take_resume(&mut self) -> Option<ResumeMsg<G>> {
        self.resume_msg.take()
    }

    /// Take the pre-recorded fast self-switch return value, if any.
    #[inline]
    pub fn take_fast_return(&mut self) -> Option<i64> {
        self.fast_return.take()
    }

    /// Record a task pointer passed to `wasm_stack_drop` for deferred fiber reclamation.
    #[inline]
    pub fn record_dropped(&mut self, task: i64) {
        self.dropped_tasks.push(task);
    }

    /// Drain dropped task pointers into caller-owned reusable scratch without reallocating.
    #[inline]
    pub fn drain_dropped_into(&mut self, out: &mut Vec<i64>) {
        if !self.dropped_tasks.is_empty() {
            self.stats.dropped_reclaimed += self.dropped_tasks.len() as u64;
            out.append(&mut self.dropped_tasks);
            if self.dropped_tasks.capacity() > MAX_DROPPED_SCRATCH_CAP {
                self.dropped_tasks.shrink_to(MAX_DROPPED_SCRATCH_CAP);
            }
        }
    }

    /// Return switch statistics observed on this vCPU slot.
    #[inline]
    pub fn stats(&self) -> FiberSwitchStats {
        self.stats
    }

    /// Internal poll helper for slot-armed ZST yields.
    #[inline]
    fn poll_armed_yield(&mut self) -> Poll<Option<ResumeMsg<G>>> {
        if self.yield_armed {
            self.yield_armed = false;
            return Poll::Pending;
        }
        Poll::Ready(self.resume_msg.take())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum YieldPhase {
    PendingYield,
    Resumed,
    Done,
}

/// Zero-allocation stack-inline cooperative yield [`Future`] borrowing a [`FiberSwitchSlot`].
///
/// Replaces per-switch boxed `async move` blocks: first `poll` yields `Poll::Pending` back to
/// the vCPU fiber scheduler; second `poll` harvests [`ResumeMsg<G>`] directly from the slot.
#[derive(Debug)]
pub struct InlineYieldFuture<'a, G = InlineSwitchGlobals> {
    slot: &'a RefCell<FiberSwitchSlot<G>>,
    phase: YieldPhase,
}

impl<'a, G> InlineYieldFuture<'a, G> {
    /// Construct a new inline yield future bound to `slot`.
    #[inline]
    pub fn new(slot: &'a RefCell<FiberSwitchSlot<G>>) -> Self {
        Self {
            slot,
            phase: YieldPhase::PendingYield,
        }
    }
}

impl<G> Unpin for InlineYieldFuture<'_, G> {}

impl<G> Future for InlineYieldFuture<'_, G> {
    type Output = Option<ResumeMsg<G>>;

    #[inline]
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.phase {
            YieldPhase::PendingYield => {
                self.phase = YieldPhase::Resumed;
                Poll::Pending
            }
            YieldPhase::Resumed => {
                self.phase = YieldPhase::Done;
                Poll::Ready(self.slot.borrow_mut().take_resume())
            }
            YieldPhase::Done => Poll::Ready(None),
        }
    }
}

thread_local! {
    static TLS_SWITCH_SLOT: RefCell<FiberSwitchSlot<InlineSwitchGlobals>> =
        RefCell::new(FiberSwitchSlot::new());
}

/// RAII scope guard that clears the thread-local [`FiberSwitchSlot`] on vCPU loop entry and exit.
pub struct TlsSwitchGuard;

impl TlsSwitchGuard {
    /// Enter a vCPU fiber loop scope, resetting any stale state in the thread-local switch slot.
    pub fn enter() -> Self {
        TLS_SWITCH_SLOT.with(|slot| slot.borrow_mut().reset());
        Self
    }
}

impl Drop for TlsSwitchGuard {
    fn drop(&mut self) {
        TLS_SWITCH_SLOT.with(|slot| slot.borrow_mut().reset());
    }
}

/// Access the current vCPU thread's [`FiberSwitchSlot`] without heap allocations.
#[inline]
pub fn with_tls_switch_slot<R>(f: impl FnOnce(&mut FiberSwitchSlot<InlineSwitchGlobals>) -> R) -> R {
    TLS_SWITCH_SLOT.with(|slot| f(&mut slot.borrow_mut()))
}

/// Zero-Sized (`size_of == 0`) cooperative yield [`Future`] backed by the current vCPU's
/// thread-local [`FiberSwitchSlot`].
///
/// Because `size_of::<ZstYieldFuture>() == 0`, even `Box::new(ZstYieldFuture)` (when required by
/// a `Box<dyn Future>` signature such as Wasmtime 52's `Linker::func_wrap_async`) performs
/// **zero** global allocator calls!
#[derive(Debug, Default, Clone, Copy)]
pub struct ZstYieldFuture;

impl Future for ZstYieldFuture {
    type Output = Option<ResumeMsg<InlineSwitchGlobals>>;

    #[inline]
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        TLS_SWITCH_SLOT.with(|slot| slot.borrow_mut().poll_armed_yield())
    }
}

/// Zero-Sized (`size_of == 0`) immediate-return [`Future`] for fast-path `wasm_switch_to`
/// self-switches (`prev == next`), allocating 0 heap bytes even inside `Box::new(...)`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ZstFastReturnFuture;

impl Future for ZstFastReturnFuture {
    type Output = Option<i64>;

    #[inline]
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(TLS_SWITCH_SLOT.with(|slot| slot.borrow_mut().take_fast_return()))
    }
}

/// Compact 3-phase switch state machine separating the hot cooperative yield path from the
/// rare cold JIT-sync future.
///
/// In `vm.rs`, embedding `sync_task_async` directly in an `async move` block forces every
/// `wasm_switch_to` to size and allocate its frame for the entire JIT-sync state machine even
/// when 99.9% of switches require no JIT sync. `InlineSwitchStateMachine` keeps the hot path
/// small and only touches `ColdSync` when [`TaskJitSyncTracker::needs_sync`] returns `true`.
pub enum InlineSwitchStateMachine<R, Y, FResume, S> {
    /// Immediate fast-path completion (`prev == next`, `prev_dead`, or `vm_exited`).
    Immediate(Option<R>),
    /// Hot cooperative yield waiting for the scheduler to resume this fiber.
    Yielding {
        yield_fut: Y,
        on_resume: Option<FResume>,
    },
    /// Rare cold path: user task resumed with dirty JIT slots that must be synced.
    ColdSync {
        sync_fut: Pin<Box<S>>,
        ready_value: Option<R>,
    },
    /// Terminal state after `Poll::Ready`.
    Done,
}

/// Result returned by the `on_resume` transition callback of [`InlineSwitchStateMachine`].
pub enum SwitchResumeAction<R, S> {
    /// Fast path: no JIT sync required; return `R` immediately with zero heap allocations.
    Ready(R),
    /// Cold path: drive `sync_fut` to completion before returning `ready_value`.
    RunColdSync {
        sync_fut: Pin<Box<S>>,
        ready_value: R,
    },
}

impl<R, Y, FResume, S> Unpin for InlineSwitchStateMachine<R, Y, FResume, S> where Y: Unpin {}

impl<R, E, Y, FResume, S> InlineSwitchStateMachine<Result<R, E>, Y, FResume, S>
where
    Y: Future + Unpin,
    FResume: FnOnce(Y::Output) -> SwitchResumeAction<Result<R, E>, S>,
    S: Future<Output = Result<(), E>>,
{
    /// Construct an immediate-completion switch future (zero yields, zero cold sync).
    #[inline]
    pub fn immediate(res: Result<R, E>) -> Self {
        Self::Immediate(Some(res))
    }

    /// Construct a yielding switch future with a post-resume transition callback.
    #[inline]
    pub fn yielding(yield_fut: Y, on_resume: FResume) -> Self {
        Self::Yielding {
            yield_fut,
            on_resume: Some(on_resume),
        }
    }
}

impl<R, Y, FResume, S, E> Future for InlineSwitchStateMachine<Result<R, E>, Y, FResume, S>
where
    Y: Future + Unpin,
    FResume: FnOnce(Y::Output) -> SwitchResumeAction<Result<R, E>, S>,
    S: Future<Output = Result<(), E>>,
{
    type Output = Result<R, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            match this {
                Self::Immediate(slot) => {
                    let res = slot
                        .take()
                        .expect("InlineSwitchStateMachine polled after completion");
                    *this = Self::Done;
                    return Poll::Ready(res);
                }
                Self::Yielding {
                    yield_fut,
                    on_resume,
                } => match Pin::new(yield_fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(msg) => {
                        let callback = on_resume
                            .take()
                            .expect("InlineSwitchStateMachine resume callback already consumed");
                        match callback(msg) {
                            SwitchResumeAction::Ready(res) => {
                                *this = Self::Done;
                                return Poll::Ready(res);
                            }
                            SwitchResumeAction::RunColdSync {
                                sync_fut,
                                ready_value,
                            } => {
                                *this = Self::ColdSync {
                                    sync_fut,
                                    ready_value: Some(ready_value),
                                };
                            }
                        }
                    }
                },
                Self::ColdSync {
                    sync_fut,
                    ready_value,
                } => match sync_fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(())) => {
                        let res = ready_value
                            .take()
                            .expect("InlineSwitchStateMachine cold sync polled after completion");
                        *this = Self::Done;
                        return Poll::Ready(res);
                    }
                    Poll::Ready(Err(err)) => {
                        *this = Self::Done;
                        return Poll::Ready(Err(err));
                    }
                },
                Self::Done => panic!("InlineSwitchStateMachine polled after completion"),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Lazy Per-Task JIT Generation Bitset (`TaskJitSyncTracker`)
// ---------------------------------------------------------------------------

/// Default initial slot capacity tracked in the compact bitset (1024 slots = 16 `u64` words).
pub const DEFAULT_JIT_TRACKER_SLOTS: usize = 1024;

/// Compact bounded mutation ring for `O(delta)` extraction when a task is only a few epochs
/// behind the vCPU's current JIT generation.
const JIT_DELTA_RING_LEN: usize = 256;

/// Execution role determining whether a Linux task needs JIT table synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskExecutionRole {
    /// Kernel thread (`kworker`, `io-wq`, `ksoftirqd`, `rcu_*`, idle) that never executes guest
    /// user code (`kw_run`) and therefore performs **0** JIT module instantiations.
    KernelOnly,
    /// Newly `fork()`ed/`clone()`d task (or recycled store) that has not yet entered user mode.
    /// Defers all JIT instantiations until [`TaskJitCursor::promote_to_user_active`] is called.
    DeferredUser,
    /// Task actively executing guest user code; syncs only the exact delta since `task_last_gen`.
    UserActive,
}

/// Kind of per-slot table mutation required to bring a task's indirect table up to date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotDeltaOp {
    /// Instantiate/install the latest compiled JIT module for `slot`.
    Install,
    /// Restore the original trampoline/fallback entry for a previously-installed freed `slot`.
    Clear,
}

/// Exact per-slot delta item emitted by [`TaskJitSyncTracker::collect_delta_into`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotDelta {
    pub slot: u32,
    pub generation: u64,
    pub op: SlotDeltaOp,
}

#[derive(Debug, Default)]
struct CompactBitset {
    words: Vec<u64>,
}

impl CompactBitset {
    fn with_bits(num_bits: usize) -> Self {
        let num_words = num_bits.div_ceil(64);
        Self {
            words: vec![0u64; num_words],
        }
    }

    #[inline]
    fn ensure_bit(&mut self, bit: usize) {
        let word_idx = bit >> 6;
        if word_idx >= self.words.len() {
            self.words.resize(word_idx + 1, 0);
        }
    }

    #[inline]
    fn set(&mut self, bit: usize) {
        self.ensure_bit(bit);
        self.words[bit >> 6] |= 1u64 << (bit & 63);
    }

    #[inline]
    fn clear(&mut self, bit: usize) {
        let word_idx = bit >> 6;
        if word_idx < self.words.len() {
            self.words[word_idx] &= !(1u64 << (bit & 63));
        }
    }

    #[inline]
    fn get(&self, bit: usize) -> bool {
        let word_idx = bit >> 6;
        word_idx < self.words.len() && ((self.words[word_idx] >> (bit & 63)) & 1) != 0
    }

    #[inline]
    fn count_ones(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    #[inline]
    fn for_each_set(&self, mut f: impl FnMut(usize)) {
        for (wi, &word) in self.words.iter().enumerate() {
            let mut w = word;
            let base = wi << 6;
            while w != 0 {
                let tz = w.trailing_zeros() as usize;
                f(base + tz);
                w &= w - 1;
            }
        }
    }
}

/// Per-task lazy JIT synchronization cursor embedded in `TaskStore`.
///
/// Tracks the task's execution role, last synced monotonic generation (`task_last_gen`), and a
/// compact bitset of slots already instantiated into this `Store`'s `__indirect_function_table`.
#[derive(Debug)]
pub struct TaskJitCursor {
    role: TaskExecutionRole,
    task_last_gen: u64,
    installed: CompactBitset,
}

impl Default for TaskJitCursor {
    fn default() -> Self {
        Self::new_deferred_user()
    }
}

impl TaskJitCursor {
    /// Create a cursor for a kernel thread (`kworker`, `io-wq`, etc.) that skips all JIT sync.
    pub fn new_kernel_thread() -> Self {
        Self {
            role: TaskExecutionRole::KernelOnly,
            task_last_gen: 0,
            installed: CompactBitset::default(),
        }
    }

    /// Create a cursor for a newly `fork()`ed/`clone()`d task that defers JIT sync until
    /// actual user-mode entry.
    pub fn new_deferred_user() -> Self {
        Self {
            role: TaskExecutionRole::DeferredUser,
            task_last_gen: 0,
            installed: CompactBitset::default(),
        }
    }

    /// Create a cursor immediately eligible for user-mode JIT sync.
    pub fn new_user_active() -> Self {
        Self {
            role: TaskExecutionRole::UserActive,
            task_last_gen: 0,
            installed: CompactBitset::default(),
        }
    }

    /// Promote a `DeferredUser` (or `KernelOnly` task after `kernel_execve`) to `UserActive`
    /// so the next sync installs only currently active dirty slots.
    #[inline]
    pub fn promote_to_user_active(&mut self) {
        self.role = TaskExecutionRole::UserActive;
    }

    /// Reset task role when a pooled `Store<TaskStore>` is recycled for a newly forked task.
    ///
    /// Preserves `task_last_gen` and `installed` so previously instantiated JIT modules remain
    /// warm in the `Store`'s function table and only incremental deltas are synced if/when the
    /// new task enters user mode!
    #[inline]
    pub fn reset_for_reused_store(&mut self, next_role: TaskExecutionRole) {
        self.role = next_role;
    }

    /// Return the current execution role of this task.
    #[inline]
    pub fn role(&self) -> TaskExecutionRole {
        self.role
    }

    /// Return `true` only when the task is actively running user code and eligible for JIT sync.
    #[inline]
    pub fn is_user_active(&self) -> bool {
        self.role == TaskExecutionRole::UserActive
    }

    /// Return the monotonic generation this task has synced up to.
    #[inline]
    pub fn last_gen(&self) -> u64 {
        self.task_last_gen
    }

    /// Return `true` if this task's `Store` currently has a JIT function installed in `slot`.
    #[inline]
    pub fn has_installed(&self, slot: u32) -> bool {
        self.installed.get(slot as usize)
    }

    /// Return the exact number of JIT slots currently installed in this task's `Store`.
    #[inline]
    pub fn live_installed_count(&self) -> usize {
        self.installed.count_ones()
    }

    /// Record that this task itself compiled and installed `slot` locally at `(prev_gen -> new_gen)`.
    ///
    /// If `task_last_gen == prev_gen`, advances `task_last_gen` to `new_gen` so the task avoids
    /// re-syncing its own compilation on the next switch.
    #[inline]
    pub fn record_local_compile(&mut self, slot: u32, prev_gen: u64, new_gen: u64) {
        self.role = TaskExecutionRole::UserActive;
        self.installed.set(slot as usize);
        if self.task_last_gen == prev_gen {
            self.task_last_gen = new_gen;
        }
    }

    /// Record that this task itself freed/cleared `slot` locally at `(prev_gen -> new_gen)`.
    #[inline]
    pub fn record_local_clear(&mut self, slot: u32, prev_gen: u64, new_gen: u64) {
        self.installed.clear(slot as usize);
        if self.task_last_gen == prev_gen {
            self.task_last_gen = new_gen;
        }
    }

    /// Mark a single slot delta as applied during transactional synchronization.
    #[inline]
    pub fn apply_delta_slot(&mut self, delta: SlotDelta) {
        match delta.op {
            SlotDeltaOp::Install => self.installed.set(delta.slot as usize),
            SlotDeltaOp::Clear => self.installed.clear(delta.slot as usize),
        }
    }

    /// Commit the synced generation after all planned deltas have been applied.
    #[inline]
    pub fn commit_gen(&mut self, generation: u64) {
        if generation > self.task_last_gen {
            self.task_last_gen = generation;
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct RingEntry {
    generation: u64,
    slot: u32,
}

#[derive(Debug)]
struct TrackerInner {
    generation: u64,
    slot_gen: Vec<u64>,
    active: CompactBitset,
    active_count: usize,
    ring: [RingEntry; JIT_DELTA_RING_LEN],
    ring_head: usize,
    ring_len: usize,
}

impl TrackerInner {
    fn new(initial_slots: usize) -> Self {
        let cap = initial_slots.max(64);
        Self {
            generation: 0,
            slot_gen: vec![0u64; cap],
            active: CompactBitset::with_bits(cap),
            active_count: 0,
            ring: [RingEntry::default(); JIT_DELTA_RING_LEN],
            ring_head: 0,
            ring_len: 0,
        }
    }

    #[inline]
    fn ensure_slot(&mut self, slot: usize) {
        if slot >= self.slot_gen.len() {
            let new_len = (slot + 1).next_power_of_two().max(64);
            self.slot_gen.resize(new_len, 0);
        }
        self.active.ensure_bit(slot);
    }

    #[inline]
    fn push_ring(&mut self, generation: u64, slot: u32) {
        self.ring[self.ring_head] = RingEntry { generation, slot };
        self.ring_head = (self.ring_head + 1) % JIT_DELTA_RING_LEN;
        if self.ring_len < JIT_DELTA_RING_LEN {
            self.ring_len += 1;
        }
    }

    #[inline]
    fn oldest_ring_gen(&self) -> Option<u64> {
        if self.ring_len == 0 {
            return None;
        }
        let oldest_idx = (self.ring_head + JIT_DELTA_RING_LEN - self.ring_len) % JIT_DELTA_RING_LEN;
        Some(self.ring[oldest_idx].generation)
    }
}

/// Per-vCPU lazy JIT slot generation & active-bitset registry.
///
/// Replaces eager per-`fork()` / per-switch JIT module instantiation:
/// - Lock-free `AtomicU64` fast check (`needs_sync`) returns `false` in ~1 ns for kernel
///   threads (`kworker`/`io-wq`), un-entered `fork()` children, and already-synced user tasks.
/// - On user-mode entry or dirty resume, computes the exact deduplicated delta of changed
///   slots since `task_last_gen`, skipping both unchanged slots and slots that were compiled
///   and freed before the task ever synced them.
#[derive(Debug)]
pub struct TaskJitSyncTracker {
    epoch: AtomicU64,
    inner: RwLock<TrackerInner>,
}

impl Default for TaskJitSyncTracker {
    fn default() -> Self {
        Self::new(DEFAULT_JIT_TRACKER_SLOTS)
    }
}

impl TaskJitSyncTracker {
    /// Create a tracker pre-sized for `initial_slot_capacity` JIT table slots.
    pub fn new(initial_slot_capacity: usize) -> Self {
        Self {
            epoch: AtomicU64::new(0),
            inner: RwLock::new(TrackerInner::new(initial_slot_capacity)),
        }
    }

    /// Current monotonic JIT generation (lock-free `Acquire` load).
    #[inline]
    pub fn current_gen(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Publish (compile or Tier-1 upgrade) `slot`, bumping the monotonic generation.
    ///
    /// Returns `(prev_gen, new_gen)`.
    pub fn publish_slot(&self, slot: u32) -> (u64, u64) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let idx = slot as usize;
        inner.ensure_slot(idx);
        let prev = inner.generation;
        let next = prev.checked_add(1).expect("JIT generation counter overflow");
        inner.generation = next;
        inner.slot_gen[idx] = next;
        if !inner.active.get(idx) {
            inner.active.set(idx);
            inner.active_count += 1;
        }
        inner.push_ring(next, slot);
        self.epoch.store(next, Ordering::Release);
        (prev, next)
    }

    /// Mark `slot` freed/inactive, bumping the monotonic generation.
    ///
    /// Returns `(prev_gen, new_gen)`.
    pub fn clear_slot(&self, slot: u32) -> (u64, u64) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let idx = slot as usize;
        inner.ensure_slot(idx);
        let prev = inner.generation;
        let next = prev.checked_add(1).expect("JIT generation counter overflow");
        inner.generation = next;
        inner.slot_gen[idx] = next;
        if inner.active.get(idx) {
            inner.active.clear(idx);
            inner.active_count = inner.active_count.saturating_sub(1);
        }
        inner.push_ring(next, slot);
        self.epoch.store(next, Ordering::Release);
        (prev, next)
    }

    /// Return `true` if `slot` currently holds an active compiled JIT module.
    pub fn is_slot_active(&self, slot: u32) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.active.get(slot as usize)
    }

    /// Return the number of currently active JIT slots.
    pub fn active_slot_count(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .active_count
    }

    /// Fast lock-free predicate deciding whether `cursor` needs JIT table synchronization.
    ///
    /// Always returns `false` for `KernelOnly` (`kworker`/`io-wq`) and `DeferredUser`
    /// (newly `fork()`ed/`clone()`d) tasks until they actually enter user mode.
    #[inline]
    pub fn needs_sync(&self, cursor: &TaskJitCursor) -> bool {
        cursor.is_user_active() && cursor.task_last_gen != self.epoch.load(Ordering::Acquire)
    }

    /// Plan the exact deduplicated slot delta required to bring `cursor` from `task_last_gen`
    /// to the tracker's current generation without mutating `cursor`.
    ///
    /// Returns the target generation to pass to [`TaskJitCursor::commit_gen`] once the caller
    /// applies each [`SlotDelta`] via [`TaskJitCursor::apply_delta_slot`].
    pub fn plan_delta_into(&self, cursor: &TaskJitCursor, out: &mut Vec<SlotDelta>) -> u64 {
        out.clear();
        if !cursor.is_user_active() {
            return cursor.task_last_gen;
        }
        let fast_gen = self.epoch.load(Ordering::Acquire);
        if cursor.task_last_gen == fast_gen {
            return fast_gen;
        }

        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let target_gen = inner.generation;
        if cursor.task_last_gen >= target_gen {
            return target_gen;
        }

        let since = cursor.task_last_gen;
        // Fast O(delta) ring path when every mutation since `since` is still in the ring.
        if let Some(oldest) = inner.oldest_ring_gen()
            && oldest <= since.saturating_add(1)
        {
            let start_idx =
                (inner.ring_head + JIT_DELTA_RING_LEN - inner.ring_len) % JIT_DELTA_RING_LEN;
            for step in 0..inner.ring_len {
                let entry = inner.ring[(start_idx + step) % JIT_DELTA_RING_LEN];
                if entry.generation <= since {
                    continue;
                }
                let idx = entry.slot as usize;
                // Deduplicate superseded updates: emit only the latest generation of each slot.
                if inner.slot_gen[idx] != entry.generation {
                    continue;
                }
                if inner.active.get(idx) {
                    out.push(SlotDelta {
                        slot: entry.slot,
                        generation: entry.generation,
                        op: SlotDeltaOp::Install,
                    });
                } else if cursor.installed.get(idx) {
                    out.push(SlotDelta {
                        slot: entry.slot,
                        generation: entry.generation,
                        op: SlotDeltaOp::Clear,
                    });
                }
            }
            return target_gen;
        }

        // Bitset fallback for large epoch gaps or freshly promoted `fork()` children:
        // 1. Scan only currently active slots via 64-bit `trailing_zeros()`.
        inner.active.for_each_set(|idx| {
            let sg = inner.slot_gen[idx];
            if sg > since {
                out.push(SlotDelta {
                    slot: idx as u32,
                    generation: sg,
                    op: SlotDeltaOp::Install,
                });
            }
        });
        // 2. Scan only slots this task previously installed that are now inactive/freed.
        cursor.installed.for_each_set(|idx| {
            if !inner.active.get(idx) {
                let sg = inner.slot_gen.get(idx).copied().unwrap_or(0);
                if sg > since {
                    out.push(SlotDelta {
                        slot: idx as u32,
                        generation: sg,
                        op: SlotDeltaOp::Clear,
                    });
                }
            }
        });

        target_gen
    }

    /// Convenience helper: plan the exact delta into `out`, mark every emitted slot on `cursor`,
    /// and advance `cursor.last_gen` to the tracker's target generation.
    pub fn collect_delta_into(&self, cursor: &mut TaskJitCursor, out: &mut Vec<SlotDelta>) -> u64 {
        let target_gen = self.plan_delta_into(cursor, out);
        if cursor.is_user_active() {
            for &delta in out.iter() {
                cursor.apply_delta_slot(delta);
            }
            cursor.commit_gen(target_gen);
        }
        target_gen
    }
}

// ---------------------------------------------------------------------------
// 3. Bounded `TaskStorePool<S>`
// ---------------------------------------------------------------------------

/// Default maximum idle pooled stores per vCPU on standard hosts (`<= 4` vCPUs).
pub const DEFAULT_MAX_POOLED_WORKERS_PER_CPU: usize = 32;
/// Default maximum live JIT instances retained in a pooled store before dropping it.
pub const DEFAULT_MAX_POOLED_STORE_INSTANCES: usize = 4096;
/// Default maximum total concurrent host fibers per vCPU.
pub const DEFAULT_MAX_ACTIVE_TASKS: usize = 1024;
/// Optional environment variable overriding `TaskStorePoolConfig::max_idle` (clamped `0..=256`).
pub const TASK_POOL_CAP_ENV: &str = "NANOCELL_OS_TASK_POOL_CAP";

/// Sizing and hygiene limits for [`TaskStorePool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskStorePoolConfig {
    /// Maximum number of idle `TaskStore`s retained per vCPU.
    pub max_idle: usize,
    /// Reject/drop a returning store whose accumulated JIT instances meet or exceed this cap.
    pub max_live_instances_per_store: usize,
    /// Hard cap on parked/active guest task fibers per vCPU.
    pub max_active_tasks: usize,
}

impl Default for TaskStorePoolConfig {
    fn default() -> Self {
        Self::standard(1)
    }
}

impl TaskStorePoolConfig {
    /// Preset for standard hosts (`> 512 MiB` guest/container RAM), matching `vm.rs`'s
    /// `MAX_POOLED_WORKERS_PER_CPU = 32` for 1–4 vCPUs and capping SMP fan-out above 4 vCPUs.
    pub fn standard(vcpus: usize) -> Self {
        Self {
            max_idle: if vcpus > 4 {
                8
            } else {
                DEFAULT_MAX_POOLED_WORKERS_PER_CPU
            },
            max_live_instances_per_store: DEFAULT_MAX_POOLED_STORE_INSTANCES,
            max_active_tasks: DEFAULT_MAX_ACTIVE_TASKS,
        }
    }

    /// Preset for tight-RAM containers (`<= 256 MiB`), capping idle 256 KiB fiber stacks to
    /// `<= 1 MiB` per vCPU (4 idle stores on 1–2 vCPUs, 2 idle stores on >2 vCPUs).
    pub fn tight_ram(vcpus: usize) -> Self {
        Self {
            max_idle: if vcpus > 2 { 2 } else { 4 },
            max_live_instances_per_store: 1024,
            max_active_tasks: DEFAULT_MAX_ACTIVE_TASKS,
        }
    }

    /// Automatically pick a pool profile for `memory_mib` and `vcpus`, honoring
    /// [`TASK_POOL_CAP_ENV`] if set to a valid integer (`0..=256`).
    pub fn for_host_memory(memory_mib: u32, vcpus: usize) -> Self {
        let mut cfg = Self::for_host_memory_no_env(memory_mib, vcpus);
        if let Ok(raw) = std::env::var(TASK_POOL_CAP_ENV)
            && let Ok(parsed) = raw.trim().parse::<usize>()
        {
            cfg.max_idle = parsed.min(256);
        }
        cfg
    }

    /// Deterministic memory-tier selector (independent of process environment).
    pub fn for_host_memory_no_env(memory_mib: u32, vcpus: usize) -> Self {
        if memory_mib <= 256 {
            Self::tight_ram(vcpus)
        } else if memory_mib <= 512 {
            Self {
                max_idle: if vcpus > 4 { 4 } else { 8 },
                max_live_instances_per_store: 2048,
                max_active_tasks: DEFAULT_MAX_ACTIVE_TASKS,
            }
        } else {
            Self::standard(vcpus)
        }
    }
}

/// Lifetime statistics for a [`TaskStorePool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TaskStorePoolStats {
    pub hits: u64,
    pub misses: u64,
    pub checkins: u64,
    pub dropped_full: u64,
    pub dropped_bloated: u64,
    pub dropped_exited: u64,
    pub current_idle: usize,
    pub peak_idle: usize,
}

/// Bounded LIFO pool of reusable Wasmtime `TaskStore` / fiber-worker slots with integrated
/// idle user-boundary fiber stack shedding ([`IdleFiberStackShedder`]).
///
/// Recycling stores LIFO keeps the warmest JIT function tables in cache and prevents
/// `mmap`/`munmap` churn of 256 KiB fiber stacks during `fork()` / `pthread_create()` bursts,
/// while bounding idle RAM footprint in `256/512 MiB` containers.
#[derive(Debug)]
pub struct TaskStorePool<S> {
    config: TaskStorePoolConfig,
    idle: Vec<S>,
    stats: TaskStorePoolStats,
    user_parking: IdleFiberStackShedder<S>,
}

impl<S> TaskStorePool<S> {
    /// Construct an empty bounded pool with `config` and default user-boundary shedding limits
    /// derived from `config`.
    pub fn new(config: TaskStorePoolConfig) -> Self {
        let shed_config = UserBoundaryShedConfig::from_pool_config(config);
        Self::with_user_boundary_shed_config(config, shed_config)
    }

    /// Construct a bounded pool with explicit [`TaskStorePoolConfig`] and
    /// [`UserBoundaryShedConfig`].
    pub fn with_user_boundary_shed_config(
        config: TaskStorePoolConfig,
        shed_config: UserBoundaryShedConfig,
    ) -> Self {
        Self {
            idle: Vec::with_capacity(config.max_idle.min(32)),
            config,
            stats: TaskStorePoolStats::default(),
            user_parking: IdleFiberStackShedder::new(shed_config),
        }
    }

    /// Construct a bounded pool sized automatically for `memory_mib` and `vcpus`, capping both
    /// idle warm stores and total resident user-boundary fiber stacks to `O(active_vcpus)`.
    pub fn for_host_memory(memory_mib: u32, vcpus: usize) -> Self {
        let pool_cfg = TaskStorePoolConfig::for_host_memory(memory_mib, vcpus);
        let shed_cfg = UserBoundaryShedConfig::for_host_memory(memory_mib, vcpus);
        Self::with_user_boundary_shed_config(pool_cfg, shed_cfg)
    }

    /// Deterministic host-memory constructor (ignoring process environment overrides).
    pub fn for_host_memory_no_env(memory_mib: u32, vcpus: usize) -> Self {
        let pool_cfg = TaskStorePoolConfig::for_host_memory_no_env(memory_mib, vcpus);
        let shed_cfg = UserBoundaryShedConfig::for_host_memory(memory_mib, vcpus);
        Self::with_user_boundary_shed_config(pool_cfg, shed_cfg)
    }

    /// Check out the most recently returned (warmest) idle store, if any.
    #[inline]
    pub fn checkout(&mut self) -> Option<S> {
        if let Some(store) = self.idle.pop() {
            self.stats.hits += 1;
            self.stats.current_idle = self.idle.len();
            Some(store)
        } else {
            self.stats.misses += 1;
            None
        }
    }

    /// Return a finished `TaskStore` to the pool.
    ///
    /// Returns `true` if retained in the pool, or `false` if dropped because the VM is exiting,
    /// the store accumulated too many live JIT instances, or the idle cap is full.
    #[inline]
    pub fn checkin(&mut self, store: S, live_instances: usize, vm_exited: bool) -> bool {
        if vm_exited {
            self.stats.dropped_exited += 1;
            drop(store);
            return false;
        }
        if live_instances >= self.config.max_live_instances_per_store {
            self.stats.dropped_bloated += 1;
            drop(store);
            return false;
        }
        if self.idle.len() >= self.config.max_idle {
            self.stats.dropped_full += 1;
            drop(store);
            return false;
        }
        self.idle.push(store);
        self.stats.checkins += 1;
        self.stats.current_idle = self.idle.len();
        if self.stats.current_idle > self.stats.peak_idle {
            self.stats.peak_idle = self.stats.current_idle;
        }
        self.record_resident_peak();
        true
    }

    /// Return `true` if a new fiber may be created given `parked_count` existing fibers.
    #[inline]
    pub fn can_spawn_new(&self, parked_count: usize) -> bool {
        parked_count < self.config.max_active_tasks
    }

    /// Shrink the idle pool to at most `new_cap` entries (e.g. under memory pressure), dropping
    /// the coldest (oldest) stores first and returning how many were evicted.
    pub fn trim_to(&mut self, new_cap: usize) -> usize {
        if self.idle.len() <= new_cap {
            return 0;
        }
        let drop_count = self.idle.len() - new_cap;
        self.idle.drain(..drop_count);
        self.stats.current_idle = self.idle.len();
        drop_count
    }

    /// Drop all idle stores immediately (e.g. on VM shutdown) and return how many were released.
    pub fn drain_idle(&mut self) -> usize {
        let count = self.idle.len();
        self.idle.clear();
        self.stats.current_idle = 0;
        count
    }

    #[inline]
    pub fn idle_len(&self) -> usize {
        self.idle.len()
    }

    #[inline]
    pub fn config(&self) -> TaskStorePoolConfig {
        self.config
    }

    #[inline]
    pub fn stats(&self) -> TaskStorePoolStats {
        self.stats
    }

    /// Return the configured user-boundary fiber stack shedding policy.
    #[inline]
    pub fn shed_config(&self) -> UserBoundaryShedConfig {
        self.user_parking.config
    }

    /// Total live native fiber stacks currently resident across both the hot idle pool and
    /// resident parked tasks.
    #[inline]
    pub fn total_resident_fiber_stacks(&self) -> usize {
        self.idle.len() + self.user_parking.resident_count
    }

    /// Number of parked tasks whose fiber stacks have been shed (holding only tiny metadata).
    #[inline]
    pub fn shed_parked_count(&self) -> usize {
        self.user_parking.shed_count
    }

    /// Total parked tasks tracked by the user-boundary parking table (resident + shed).
    #[inline]
    pub fn total_parked_count(&self) -> usize {
        self.user_parking.entries.len()
    }

    /// Estimated native fiber stack bytes currently resident in RAM.
    #[inline]
    pub fn estimated_resident_stack_bytes(&self) -> usize {
        self.total_resident_fiber_stacks()
            .saturating_mul(self.user_parking.config.estimated_stack_bytes)
    }

    /// Snapshot of idle user-boundary fiber stack shedding telemetry.
    pub fn shed_stats(&self) -> FiberStackShedStats {
        let mut s = self.user_parking.stats;
        s.current_parked = self.user_parking.entries.len();
        s.current_resident_parked = self.user_parking.resident_count;
        s.current_shed_parked = self.user_parking.shed_count;
        s.estimated_resident_bytes = self.estimated_resident_stack_bytes();
        s.estimated_saved_bytes = self
            .user_parking
            .shed_count
            .saturating_mul(self.user_parking.config.estimated_stack_bytes);
        s
    }

    #[inline]
    fn record_resident_peak(&mut self) {
        let total = self.total_resident_fiber_stacks();
        if total > self.user_parking.stats.peak_resident_stacks {
            self.user_parking.stats.peak_resident_stacks = total;
        }
    }

    /// Park a task in the user-boundary parking table and enforce the bounded resident fiber
    /// stack cap (`<= shed_config.max_resident_stacks`).
    ///
    /// - When `user_boundary_clean` is `true` (`kw_user_resume` clean kernel stack where `pt_regs`
    ///   and `task_struct` hold all architectural state), the shedder may detach and recycle or
    ///   release the task's Wasmtime fiber store once resident stacks exceed the cap, keeping
    ///   200+ parked `futex`/`epoll` threads bounded to `O(active_vcpus)` native fiber stacks.
    /// - When `user_boundary_clean` is `false` (task parked mid-kernel with live Wasm frames),
    ///   the fiber store is pinned resident and NEVER shed.
    #[allow(clippy::too_many_arguments)]
    pub fn park_user_boundary(
        &mut self,
        task_ptr: i64,
        last_cpu: u16,
        saved_globals: InlineSwitchGlobals,
        store: S,
        live_instances: usize,
        user_boundary_clean: bool,
        vm_exited: bool,
    ) {
        // Reclaim any prior entry for the same `task_ptr`.
        let _ = self.remove_parked_task(task_ptr, vm_exited);

        let park_seq = self.user_parking.next_seq;
        self.user_parking.next_seq = park_seq.wrapping_add(1);
        let meta = ParkedUserTaskMeta {
            task_ptr,
            last_cpu,
            saved_globals,
            park_seq,
            user_boundary_clean,
        };
        self.user_parking.stats.parked_total += 1;

        if !user_boundary_clean {
            self.user_parking.stats.parked_kernel_pinned += 1;
            self.user_parking.entries.insert(
                task_ptr,
                ParkedTaskRecord::Resident {
                    meta,
                    store,
                    live_instances,
                },
            );
            self.user_parking.resident_count += 1;
            self.record_resident_peak();
            return;
        }

        self.user_parking.stats.parked_user_boundary += 1;
        let max_resident = self.user_parking.config.max_resident_stacks.max(1);

        if self.user_parking.config.eager_shed_on_park {
            self.user_parking
                .entries
                .insert(task_ptr, ParkedTaskRecord::Shed { meta });
            self.user_parking.shed_count += 1;
            self.user_parking.stats.stacks_shed += 1;
            self.recycle_or_drop_shed_store(store, live_instances, vm_exited, max_resident);
            self.record_resident_peak();
            return;
        }

        // Reserve a small slice of `max_resident` for warm recycled `idle` stores so shed tasks
        // can rehydrate O(1) from the hot pool on wakeup without an `mmap` while guaranteeing
        // `idle.len() + resident_parked <= max_resident` at every instant.
        let idle_reserve = self.config.max_idle.min(max_resident / 2);
        let max_resident_parked = max_resident.saturating_sub(idle_reserve);

        self.user_parking.entries.insert(
            task_ptr,
            ParkedTaskRecord::Resident {
                meta,
                store,
                live_instances,
            },
        );
        self.user_parking.resident_count += 1;
        self.user_parking.lru_order.push_back((task_ptr, park_seq));

        while self.user_parking.resident_count > max_resident_parked
            || self.total_resident_fiber_stacks() > max_resident
        {
            let Some((shed_store, shed_live)) = self.user_parking.shed_oldest_clean_resident()
            else {
                break;
            };
            self.recycle_or_drop_shed_store(shed_store, shed_live, vm_exited, max_resident);
        }
        self.record_resident_peak();
    }

    #[inline]
    fn recycle_or_drop_shed_store(
        &mut self,
        store: S,
        live_instances: usize,
        vm_exited: bool,
        max_resident: usize,
    ) {
        if self.total_resident_fiber_stacks() < max_resident
            && self.checkin(store, live_instances, vm_exited)
        {
            self.user_parking.stats.stacks_recycled_to_pool += 1;
        } else {
            self.user_parking.stats.stacks_released_to_os += 1;
        }
    }

    /// Wake a previously parked task.
    ///
    /// - Returns [`WokenUserTask::Resident`] if the task retained its fiber store.
    /// - Returns [`WokenUserTask::RehydratedFromPool`] if its stack was shed and a warm store was
    ///   checked out O(1) from the bounded hot pool.
    /// - Returns [`WokenUserTask::NeedsFreshStore`] if its stack was shed and the hot pool is
    ///   currently empty.
    pub fn wake_user_boundary(&mut self, task_ptr: i64) -> Option<WokenUserTask<S>> {
        let record = self.user_parking.entries.remove(&task_ptr)?;
        match record {
            ParkedTaskRecord::Resident { meta, store, .. } => {
                self.user_parking.resident_count =
                    self.user_parking.resident_count.saturating_sub(1);
                self.user_parking.stats.wakes_resident += 1;
                Some(WokenUserTask::Resident { meta, store })
            }
            ParkedTaskRecord::Shed { meta } => {
                self.user_parking.shed_count = self.user_parking.shed_count.saturating_sub(1);
                if let Some(store) = self.checkout() {
                    self.user_parking.stats.wakes_rehydrated += 1;
                    Some(WokenUserTask::RehydratedFromPool { meta, store })
                } else {
                    self.user_parking.stats.wakes_fresh += 1;
                    Some(WokenUserTask::NeedsFreshStore { meta })
                }
            }
        }
    }

    /// Remove a dead/exited task from the user-boundary parking table, recycling its resident
    /// fiber store into the bounded hot pool when appropriate.
    pub fn remove_parked_task(&mut self, task_ptr: i64, vm_exited: bool) -> bool {
        let Some(record) = self.user_parking.entries.remove(&task_ptr) else {
            return false;
        };
        match record {
            ParkedTaskRecord::Resident {
                store,
                live_instances,
                ..
            } => {
                self.user_parking.resident_count =
                    self.user_parking.resident_count.saturating_sub(1);
                let max_resident = self.user_parking.config.max_resident_stacks.max(1);
                if self.total_resident_fiber_stacks() < max_resident {
                    let _ = self.checkin(store, live_instances, vm_exited);
                } else {
                    drop(store);
                }
            }
            ParkedTaskRecord::Shed { .. } => {
                self.user_parking.shed_count = self.user_parking.shed_count.saturating_sub(1);
            }
        }
        true
    }

    /// Explicitly shed clean user-boundary parked fiber stacks (and trim idle warm stores if
    /// needed) until `total_resident_fiber_stacks() <= target_max_resident`, returning the total
    /// number of native fiber stacks released.
    pub fn shed_idle_user_boundary_stacks(
        &mut self,
        target_max_resident: usize,
        vm_exited: bool,
    ) -> usize {
        let mut released = 0usize;
        while self.total_resident_fiber_stacks() > target_max_resident {
            if let Some((store, live_instances)) = self.user_parking.shed_oldest_clean_resident() {
                if self.total_resident_fiber_stacks() < target_max_resident
                    && self.checkin(store, live_instances, vm_exited)
                {
                    self.user_parking.stats.stacks_recycled_to_pool += 1;
                } else {
                    self.user_parking.stats.stacks_released_to_os += 1;
                    released += 1;
                }
            } else {
                break;
            }
        }
        if self.total_resident_fiber_stacks() > target_max_resident {
            let excess = self.total_resident_fiber_stacks() - target_max_resident;
            let new_idle = self.idle.len().saturating_sub(excess);
            let trimmed = self.trim_to(new_idle);
            self.user_parking.stats.stacks_released_to_os += trimmed as u64;
            released += trimmed;
        }
        released
    }
}

/// Thread-safe `Mutex`-guarded wrapper around [`TaskStorePool<S>`] for multi-vCPU or shared
/// worker-slot pools.
#[derive(Debug)]
pub struct SharedTaskStorePool<S> {
    inner: Mutex<TaskStorePool<S>>,
}

impl<S> SharedTaskStorePool<S> {
    pub fn new(config: TaskStorePoolConfig) -> Self {
        Self {
            inner: Mutex::new(TaskStorePool::new(config)),
        }
    }

    pub fn with_user_boundary_shed_config(
        config: TaskStorePoolConfig,
        shed_config: UserBoundaryShedConfig,
    ) -> Self {
        Self {
            inner: Mutex::new(TaskStorePool::with_user_boundary_shed_config(
                config,
                shed_config,
            )),
        }
    }

    pub fn for_host_memory(memory_mib: u32, vcpus: usize) -> Self {
        Self {
            inner: Mutex::new(TaskStorePool::for_host_memory(memory_mib, vcpus)),
        }
    }

    pub fn for_host_memory_no_env(memory_mib: u32, vcpus: usize) -> Self {
        Self {
            inner: Mutex::new(TaskStorePool::for_host_memory_no_env(memory_mib, vcpus)),
        }
    }

    pub fn checkout(&self) -> Option<S> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .checkout()
    }

    pub fn checkin(&self, store: S, live_instances: usize, vm_exited: bool) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .checkin(store, live_instances, vm_exited)
    }

    pub fn trim_to(&self, new_cap: usize) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .trim_to(new_cap)
    }

    pub fn drain_idle(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain_idle()
    }

    pub fn stats(&self) -> TaskStorePoolStats {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).stats()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn park_user_boundary(
        &self,
        task_ptr: i64,
        last_cpu: u16,
        saved_globals: InlineSwitchGlobals,
        store: S,
        live_instances: usize,
        user_boundary_clean: bool,
        vm_exited: bool,
    ) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .park_user_boundary(
                task_ptr,
                last_cpu,
                saved_globals,
                store,
                live_instances,
                user_boundary_clean,
                vm_exited,
            );
    }

    pub fn wake_user_boundary(&self, task_ptr: i64) -> Option<WokenUserTask<S>> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .wake_user_boundary(task_ptr)
    }

    pub fn remove_parked_task(&self, task_ptr: i64, vm_exited: bool) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove_parked_task(task_ptr, vm_exited)
    }

    pub fn shed_idle_user_boundary_stacks(
        &self,
        target_max_resident: usize,
        vm_exited: bool,
    ) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shed_idle_user_boundary_stacks(target_max_resident, vm_exited)
    }

    pub fn total_resident_fiber_stacks(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_resident_fiber_stacks()
    }

    pub fn shed_stats(&self) -> FiberStackShedStats {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shed_stats()
    }
}

/// Alias highlighting SMP cross-vCPU user-boundary parking pool semantics backed by
/// [`SharedTaskStorePool`].
pub type UserBoundaryParkingPool<S> = SharedTaskStorePool<S>;

// ---------------------------------------------------------------------------
// 4. Idle User-Boundary Fiber Stack Shedder (`IdleFiberStackShedder<S>`)
// ---------------------------------------------------------------------------

/// Default native fiber stack size assumed for memory accounting (256 KiB).
pub const DEFAULT_FIBER_STACK_BYTES: usize = 256 * 1024;

/// Sizing policy for [`IdleFiberStackShedder`] inside [`TaskStorePool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserBoundaryShedConfig {
    /// Maximum total resident native fiber stacks (`idle_pool + resident_parked`), capped to
    /// `min(max_resident, cpus * 4)` on 256/512 MiB containers.
    pub max_resident_stacks: usize,
    /// Estimated native stack size per resident Wasmtime fiber (bytes) for RAM telemetry.
    pub estimated_stack_bytes: usize,
    /// When `true`, immediately shed clean user-boundary tasks on park instead of holding a
    /// hot LRU window of resident parked tasks.
    pub eager_shed_on_park: bool,
}

impl Default for UserBoundaryShedConfig {
    fn default() -> Self {
        Self::for_host_memory(512, 1)
    }
}

impl UserBoundaryShedConfig {
    /// Automatically size resident fiber stack caps for `memory_mib` and `vcpus`, keeping
    /// parked user-boundary thread RAM strictly `O(active_vcpus)` (`<= cpus * 4`).
    pub fn for_host_memory(memory_mib: u32, vcpus: usize) -> Self {
        let cpus = vcpus.max(1);
        let smp_cap = cpus.saturating_mul(4);
        let max_resident_stacks = if memory_mib <= 256 {
            cpus.saturating_mul(2).min(smp_cap).clamp(2, 16)
        } else if memory_mib <= 512 {
            smp_cap.clamp(4, 32)
        } else {
            smp_cap.clamp(4, 64)
        };
        Self {
            max_resident_stacks,
            estimated_stack_bytes: DEFAULT_FIBER_STACK_BYTES,
            eager_shed_on_park: false,
        }
    }

    /// Construct a custom cap bounded by `min(max_resident, cpus * 4)`.
    pub fn capped_for_vcpus(max_resident: usize, vcpus: usize) -> Self {
        let cpus = vcpus.max(1);
        let cap = max_resident.min(cpus.saturating_mul(4)).max(1);
        Self {
            max_resident_stacks: cap,
            estimated_stack_bytes: DEFAULT_FIBER_STACK_BYTES,
            eager_shed_on_park: false,
        }
    }

    /// Derive a sensible shedding config when [`TaskStorePool::new`] is called directly.
    pub fn from_pool_config(pool_cfg: TaskStorePoolConfig) -> Self {
        Self {
            max_resident_stacks: pool_cfg.max_idle.max(4),
            estimated_stack_bytes: DEFAULT_FIBER_STACK_BYTES,
            eager_shed_on_park: false,
        }
    }
}

/// Compact metadata retained (~96 bytes) for a parked user-boundary task after its 256 KiB–1 MiB
/// native Wasmtime fiber stack has been shed and recycled/released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParkedUserTaskMeta {
    pub task_ptr: i64,
    pub last_cpu: u16,
    pub saved_globals: InlineSwitchGlobals,
    pub park_seq: u64,
    pub user_boundary_clean: bool,
}

/// Outcome returned by [`TaskStorePool::wake_user_boundary`].
#[derive(Debug, PartialEq, Eq)]
pub enum WokenUserTask<S> {
    /// Task still held its resident fiber store; resume immediately with zero overhead.
    Resident { meta: ParkedUserTaskMeta, store: S },
    /// Task's fiber stack had been shed; a warm store was checked out O(1) from the hot pool.
    RehydratedFromPool { meta: ParkedUserTaskMeta, store: S },
    /// Task's fiber stack had been shed and the hot pool was empty; caller should instantiate a
    /// fresh store and resume from `meta.saved_globals` + guest `pt_regs`.
    NeedsFreshStore { meta: ParkedUserTaskMeta },
}

impl<S> WokenUserTask<S> {
    #[inline]
    pub fn meta(&self) -> ParkedUserTaskMeta {
        match self {
            Self::Resident { meta, .. }
            | Self::RehydratedFromPool { meta, .. }
            | Self::NeedsFreshStore { meta } => *meta,
        }
    }
}

/// Lifetime statistics for [`IdleFiberStackShedder`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FiberStackShedStats {
    pub parked_total: u64,
    pub parked_user_boundary: u64,
    pub parked_kernel_pinned: u64,
    pub stacks_shed: u64,
    pub stacks_recycled_to_pool: u64,
    pub stacks_released_to_os: u64,
    pub wakes_resident: u64,
    pub wakes_rehydrated: u64,
    pub wakes_fresh: u64,
    pub current_parked: usize,
    pub current_resident_parked: usize,
    pub current_shed_parked: usize,
    pub peak_resident_stacks: usize,
    pub estimated_resident_bytes: usize,
    pub estimated_saved_bytes: usize,
}

#[derive(Debug)]
enum ParkedTaskRecord<S> {
    Resident {
        meta: ParkedUserTaskMeta,
        store: S,
        live_instances: usize,
    },
    Shed {
        meta: ParkedUserTaskMeta,
    },
}

/// Tracks parked tasks at clean user-mode boundaries (`kw_user_resume` empty kernel stack) and
/// sheds their Wasmtime fiber stacks LRU-first whenever resident stacks exceed budget.
///
/// Allocates zero heap memory until the first task is parked.
#[derive(Debug)]
pub struct IdleFiberStackShedder<S> {
    config: UserBoundaryShedConfig,
    entries: HashMap<i64, ParkedTaskRecord<S>>,
    lru_order: VecDeque<(i64, u64)>,
    next_seq: u64,
    resident_count: usize,
    shed_count: usize,
    stats: FiberStackShedStats,
}

impl<S> IdleFiberStackShedder<S> {
    /// Construct an empty shedder (0 heap allocations until first park).
    pub fn new(config: UserBoundaryShedConfig) -> Self {
        Self {
            config,
            entries: HashMap::new(),
            lru_order: VecDeque::new(),
            next_seq: 1,
            resident_count: 0,
            shed_count: 0,
            stats: FiberStackShedStats::default(),
        }
    }

    #[inline]
    pub fn config(&self) -> UserBoundaryShedConfig {
        self.config
    }

    #[inline]
    pub fn resident_count(&self) -> usize {
        self.resident_count
    }

    #[inline]
    pub fn shed_count(&self) -> usize {
        self.shed_count
    }

    #[inline]
    pub fn total_parked(&self) -> usize {
        self.entries.len()
    }

    /// Evict the oldest still-resident clean user-boundary task's fiber store, leaving its compact
    /// [`ParkedUserTaskMeta`] in place so it can be rehydrated transparently on wakeup.
    fn shed_oldest_clean_resident(&mut self) -> Option<(S, usize)> {
        while let Some((task_ptr, expected_seq)) = self.lru_order.pop_front() {
            let is_match = matches!(
                self.entries.get(&task_ptr),
                Some(ParkedTaskRecord::Resident { meta, .. })
                    if meta.park_seq == expected_seq && meta.user_boundary_clean
            );
            if !is_match {
                continue;
            }
            let Some(ParkedTaskRecord::Resident {
                meta,
                store,
                live_instances,
            }) = self.entries.remove(&task_ptr)
            else {
                unreachable!()
            };
            self.entries
                .insert(task_ptr, ParkedTaskRecord::Shed { meta });
            self.resident_count = self.resident_count.saturating_sub(1);
            self.shed_count += 1;
            self.stats.stacks_shed += 1;
            return Some((store, live_instances));
        }
        None
    }
}

// ---------------------------------------------------------------------------
// 5. `Send` Cross-vCPU Work-Stealing Fiber Queue (`WorkStealingFiberQueue<T>`)
// ---------------------------------------------------------------------------

/// `Send` Wasmtime fiber future type alias safe to migrate across SMP vCPU threads.
pub type SendTaskFiber<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Compile-time assertion helper verifying `T: Send`.
pub const fn assert_send<T: Send>() {}

/// Compile-time assertion helper verifying `T: Sync`.
pub const fn assert_sync<T: Sync>() {}

/// Telemetry snapshot for a [`WorkStealingFiberQueue`] or [`WorkStealingCluster`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkStealingStats {
    pub local_pushes: u64,
    pub local_pops: u64,
    pub steals_out: u64,
    pub steal_attempts: u64,
    pub steal_misses: u64,
    pub steal_batches: u64,
}

/// Cache-line-aligned (`128 B`) per-vCPU work-stealing deque for `Send` task fibers.
///
/// - **Owner (`push_local` / `pop_local`)**: LIFO at the bottom of the deque to maximize L1/L2
///   cache locality for recently-yielded tasks.
/// - **Thief (`steal_from` / `steal_batch_from`)**: FIFO from the top of the deque to balance
///   the oldest runnable tasks across SMP vCPUs, guarded by a lock-free `AtomicUsize` empty check
///   so idle stealers never contend on an empty victim's lock.
#[repr(align(128))]
#[derive(Debug)]
pub struct WorkStealingFiberQueue<T: Send> {
    approx_len: AtomicUsize,
    deque: Mutex<VecDeque<T>>,
    local_pushes: AtomicU64,
    local_pops: AtomicU64,
    steals_out: AtomicU64,
    steal_attempts: AtomicU64,
    steal_misses: AtomicU64,
    steal_batches: AtomicU64,
}

impl<T: Send> Default for WorkStealingFiberQueue<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Send> WorkStealingFiberQueue<T> {
    /// Create a fresh work-stealing queue.
    pub fn new() -> Self {
        Self::with_capacity(32)
    }

    /// Create a work-stealing queue with pre-reserved deque capacity.
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            approx_len: AtomicUsize::new(0),
            deque: Mutex::new(VecDeque::with_capacity(cap)),
            local_pushes: AtomicU64::new(0),
            local_pops: AtomicU64::new(0),
            steals_out: AtomicU64::new(0),
            steal_attempts: AtomicU64::new(0),
            steal_misses: AtomicU64::new(0),
            steal_batches: AtomicU64::new(0),
        }
    }

    /// Push a runnable task onto the local (LIFO) end of this vCPU's queue.
    #[inline]
    pub fn push_local(&self, item: T) {
        let mut q = self.deque.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(item);
        self.approx_len.store(q.len(), Ordering::Release);
        self.local_pushes.fetch_add(1, Ordering::Relaxed);
    }

    /// Push a batch of stolen or newly spawned tasks onto the local end in one lock acquisition.
    #[inline]
    pub fn push_local_batch(&self, items: impl IntoIterator<Item = T>) {
        let mut q = self.deque.lock().unwrap_or_else(|e| e.into_inner());
        let before = q.len();
        q.extend(items);
        let added = q.len().saturating_sub(before);
        self.approx_len.store(q.len(), Ordering::Release);
        if added > 0 {
            self.local_pushes.fetch_add(added as u64, Ordering::Relaxed);
        }
    }

    /// Pop the most recently pushed task (LIFO) from this vCPU's local queue for cache locality.
    #[inline]
    pub fn pop_local(&self) -> Option<T> {
        if self.approx_len.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut q = self.deque.lock().unwrap_or_else(|e| e.into_inner());
        let item = q.pop_back();
        self.approx_len.store(q.len(), Ordering::Release);
        if item.is_some() {
            self.local_pops.fetch_add(1, Ordering::Relaxed);
        }
        item
    }

    /// Steal the oldest runnable task (FIFO) from the top of this queue for SMP load balancing.
    #[inline]
    pub fn steal_from(&self) -> Option<T> {
        self.steal_attempts.fetch_add(1, Ordering::Relaxed);
        if self.approx_len.load(Ordering::Acquire) == 0 {
            self.steal_misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut q = self.deque.lock().unwrap_or_else(|e| e.into_inner());
        let item = q.pop_front();
        self.approx_len.store(q.len(), Ordering::Release);
        if item.is_some() {
            self.steals_out.fetch_add(1, Ordering::Relaxed);
        } else {
            self.steal_misses.fetch_add(1, Ordering::Relaxed);
        }
        item
    }

    /// Opportunistic non-blocking FIFO steal: skips contended victims immediately via `try_lock`.
    #[inline]
    pub fn try_steal_from(&self) -> Option<T> {
        self.steal_attempts.fetch_add(1, Ordering::Relaxed);
        if self.approx_len.load(Ordering::Acquire) == 0 {
            self.steal_misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let Ok(mut q) = self.deque.try_lock() else {
            self.steal_misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let item = q.pop_front();
        self.approx_len.store(q.len(), Ordering::Release);
        if item.is_some() {
            self.steals_out.fetch_add(1, Ordering::Relaxed);
        } else {
            self.steal_misses.fetch_add(1, Ordering::Relaxed);
        }
        item
    }

    /// Steal up to `min(max_batch, ceil(len / 2))` oldest runnable tasks (FIFO) in one lock
    /// acquisition, appending them to `out`.
    pub fn steal_batch_from(&self, max_batch: usize, out: &mut Vec<T>) -> usize {
        self.steal_attempts.fetch_add(1, Ordering::Relaxed);
        if max_batch == 0 || self.approx_len.load(Ordering::Acquire) == 0 {
            self.steal_misses.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let mut q = self.deque.lock().unwrap_or_else(|e| e.into_inner());
        let avail = q.len();
        if avail == 0 {
            self.approx_len.store(0, Ordering::Release);
            self.steal_misses.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let count = avail.div_ceil(2).min(max_batch);
        out.reserve(count);
        for _ in 0..count {
            if let Some(item) = q.pop_front() {
                out.push(item);
            }
        }
        self.approx_len.store(q.len(), Ordering::Release);
        self.steals_out.fetch_add(count as u64, Ordering::Relaxed);
        self.steal_batches.fetch_add(1, Ordering::Relaxed);
        count
    }

    /// Lock-free approximate queue depth (`Acquire` load).
    #[inline]
    pub fn approx_len(&self) -> usize {
        self.approx_len.load(Ordering::Acquire)
    }

    /// Lock-free approximate empty check.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.approx_len() == 0
    }

    /// Snapshot work-stealing telemetry for this vCPU deque.
    pub fn stats(&self) -> WorkStealingStats {
        WorkStealingStats {
            local_pushes: self.local_pushes.load(Ordering::Relaxed),
            local_pops: self.local_pops.load(Ordering::Relaxed),
            steals_out: self.steals_out.load(Ordering::Relaxed),
            steal_attempts: self.steal_attempts.load(Ordering::Relaxed),
            steal_misses: self.steal_misses.load(Ordering::Relaxed),
            steal_batches: self.steal_batches.load(Ordering::Relaxed),
        }
    }
}

/// Multi-vCPU sharded work-stealing cluster hosting one cache-line-aligned
/// [`WorkStealingFiberQueue<T>`] per SMP vCPU.
#[derive(Debug)]
pub struct WorkStealingCluster<T: Send> {
    queues: Box<[WorkStealingFiberQueue<T>]>,
}

impl<T: Send> WorkStealingCluster<T> {
    /// Construct a cluster with `num_vcpus` (clamped to `>= 1`) independent sharded queues.
    pub fn new(num_vcpus: usize) -> Self {
        let count = num_vcpus.max(1);
        let queues = (0..count)
            .map(|_| WorkStealingFiberQueue::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { queues }
    }

    #[inline]
    pub fn num_vcpus(&self) -> usize {
        self.queues.len()
    }

    #[inline]
    pub fn queue(&self, cpu_id: usize) -> &WorkStealingFiberQueue<T> {
        &self.queues[cpu_id % self.queues.len()]
    }

    #[inline]
    pub fn push_local(&self, cpu_id: usize, item: T) {
        self.queue(cpu_id).push_local(item);
    }

    #[inline]
    pub fn pop_local(&self, cpu_id: usize) -> Option<T> {
        self.queue(cpu_id).pop_local()
    }

    #[inline]
    pub fn steal_from(&self, victim_cpu: usize) -> Option<T> {
        self.queue(victim_cpu).steal_from()
    }

    /// Probe peer vCPUs round-robin starting from `*cursor` (skipping `thief_cpu` and skipping
    /// empty victims lock-free) and steal one oldest runnable task FIFO.
    pub fn steal_any(&self, thief_cpu: usize, cursor: &mut usize) -> Option<(usize, T)> {
        let n = self.queues.len();
        if n <= 1 {
            return None;
        }
        let thief = thief_cpu % n;
        let start = *cursor % n;
        for offset in 0..n {
            let victim = (start + offset) % n;
            if victim == thief {
                continue;
            }
            if self.queues[victim].is_empty() {
                continue;
            }
            if let Some(item) = self.queues[victim].steal_from() {
                *cursor = (victim + 1) % n;
                return Some((victim, item));
            }
        }
        *cursor = (start + 1) % n;
        None
    }

    /// Fast SMP dispatch primitive: pop locally (LIFO) for cache locality first; on local miss,
    /// steal FIFO from a peer vCPU.
    #[inline]
    pub fn pop_or_steal(&self, cpu_id: usize, cursor: &mut usize) -> Option<T> {
        if let Some(item) = self.pop_local(cpu_id) {
            return Some(item);
        }
        self.steal_any(cpu_id, cursor).map(|(_, item)| item)
    }

    /// Steal up to half of a busy victim's queue (capped by `max_batch`) directly into
    /// `thief_cpu`'s local queue, returning the number of migrated tasks.
    pub fn steal_batch_into_local(
        &self,
        thief_cpu: usize,
        max_batch: usize,
        cursor: &mut usize,
    ) -> usize {
        let n = self.queues.len();
        if n <= 1 || max_batch == 0 {
            return 0;
        }
        let thief = thief_cpu % n;
        let start = *cursor % n;
        let mut scratch = Vec::new();
        for offset in 0..n {
            let victim = (start + offset) % n;
            if victim == thief || self.queues[victim].is_empty() {
                continue;
            }
            let stolen = self.queues[victim].steal_batch_from(max_batch, &mut scratch);
            if stolen > 0 {
                self.queues[thief].push_local_batch(scratch);
                *cursor = (victim + 1) % n;
                return stolen;
            }
        }
        *cursor = (start + 1) % n;
        0
    }

    /// Sum of approximate queue depths across all vCPUs.
    pub fn total_approx_len(&self) -> usize {
        self.queues.iter().map(WorkStealingFiberQueue::approx_len).sum()
    }

    /// Aggregate work-stealing telemetry across all vCPU queues.
    pub fn cluster_stats(&self) -> WorkStealingStats {
        self.queues.iter().fold(WorkStealingStats::default(), |mut acc, q| {
            let s = q.stats();
            acc.local_pushes += s.local_pushes;
            acc.local_pops += s.local_pops;
            acc.steals_out += s.steals_out;
            acc.steal_attempts += s.steal_attempts;
            acc.steal_misses += s.steal_misses;
            acc.steal_batches += s.steal_batches;
            acc
        })
    }
}

// Compile-time `Send` / `Sync` guarantees for SMP cross-vCPU fiber scheduling & pooling.
const _: () = {
    assert_send::<TaskStorePool<SendTaskFiber<()>>>();
    assert_send::<SharedTaskStorePool<SendTaskFiber<()>>>();
    assert_sync::<SharedTaskStorePool<SendTaskFiber<()>>>();
    assert_send::<UserBoundaryParkingPool<SendTaskFiber<()>>>();
    assert_sync::<UserBoundaryParkingPool<SendTaskFiber<()>>>();
    assert_send::<IdleFiberStackShedder<SendTaskFiber<()>>>();
    assert_send::<WorkStealingFiberQueue<SendTaskFiber<()>>>();
    assert_sync::<WorkStealingFiberQueue<SendTaskFiber<()>>>();
    assert_send::<WorkStealingCluster<SendTaskFiber<()>>>();
    assert_sync::<WorkStealingCluster<SendTaskFiber<()>>>();
};

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::task::Waker;

    fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        Pin::new(fut).poll(&mut cx)
    }

    #[test]
    fn inline_yield_future_zero_alloc_poll_cycle() {
        // ZST futures guarantee `Box::new(...)` performs 0 heap allocations in Rust.
        assert_eq!(std::mem::size_of::<ZstYieldFuture>(), 0);
        assert_eq!(std::mem::size_of::<ZstFastReturnFuture>(), 0);

        let slot = RefCell::new(FiberSwitchSlot::<InlineSwitchGlobals>::new());
        let mut dropped_scratch = Vec::with_capacity(16);

        for round in 0..10_000i64 {
            let globals = InlineSwitchGlobals::from_slice(&[round as u64, 0xdead_beef]).unwrap();
            let decision = slot
                .borrow_mut()
                .begin_switch(round, round + 1, false, false, globals);
            assert_eq!(decision, FastSwitchDecision::Yield);

            let mut fut = InlineYieldFuture::new(&slot);
            assert_eq!(poll_once(&mut fut), Poll::Pending);

            let pending = slot.borrow_mut().take_pending().expect("pending switch");
            assert_eq!(pending.prev, round);
            assert_eq!(pending.next, round + 1);
            assert!(!pending.is_new);
            assert_eq!(pending.globals.as_slice(), &[round as u64, 0xdead_beef]);

            let resume_globals =
                InlineSwitchGlobals::from_slice(&[(round + 1) as u64, 0xcafe_babe]).unwrap();
            slot.borrow_mut().deliver_resume(ResumeMsg {
                prev_task: round + 1,
                globals: resume_globals,
            });
            slot.borrow_mut().record_dropped(round + 100_000);
            slot.borrow_mut().drain_dropped_into(&mut dropped_scratch);
            assert_eq!(dropped_scratch.as_slice(), &[round + 100_000]);
            dropped_scratch.clear();

            match poll_once(&mut fut) {
                Poll::Ready(Some(msg)) => {
                    assert_eq!(msg.prev_task, round + 1);
                    assert_eq!(msg.globals.as_slice(), &[(round + 1) as u64, 0xcafe_babe]);
                }
                other => panic!("expected Ready(Some(msg)), got {other:?}"),
            }
        }

        let stats = slot.borrow().stats();
        assert_eq!(stats.yield_switches, 10_000);
        assert_eq!(stats.dropped_reclaimed, 10_000);
        assert_eq!(stats.fast_self_switches, 0);
        assert_eq!(stats.dead_task_exits, 0);
    }

    #[test]
    fn zst_yield_future_roundtrip_and_fast_paths() {
        let _guard = TlsSwitchGuard::enter();

        // 1. Fast self-switch path (prev == next && !is_new && !prev_dead).
        let g0 = InlineSwitchGlobals::from_slice(&[1, 2, 3]).unwrap();
        let dec = with_tls_switch_slot(|s| s.begin_switch(42, 42, false, false, g0));
        assert_eq!(dec, FastSwitchDecision::SelfSwitch(42));
        let mut fast_fut: Pin<Box<dyn Future<Output = Option<i64>> + Send>> =
            Box::pin(ZstFastReturnFuture);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert_eq!(fast_fut.as_mut().poll(&mut cx), Poll::Ready(Some(42)));

        // 2. Normal cooperative yield via ZstYieldFuture (0-byte Box).
        let dec = with_tls_switch_slot(|s| s.begin_switch(10, 20, false, false, g0));
        assert_eq!(dec, FastSwitchDecision::Yield);
        let mut zst_fut: Pin<Box<dyn Future<Output = Option<ResumeMsg>> + Send>> =
            Box::pin(ZstYieldFuture);
        assert_eq!(zst_fut.as_mut().poll(&mut cx), Poll::Pending);

        let pending = with_tls_switch_slot(|s| s.take_pending()).unwrap();
        assert_eq!(pending.prev, 10);
        assert_eq!(pending.next, 20);
        with_tls_switch_slot(|s| {
            s.deliver_resume(ResumeMsg {
                prev_task: 99,
                globals: g0,
            })
        });
        assert_eq!(
            zst_fut.as_mut().poll(&mut cx),
            Poll::Ready(Some(ResumeMsg {
                prev_task: 99,
                globals: g0,
            }))
        );

        // 3. Exiting task fast path (prev_dead == true).
        let dec = with_tls_switch_slot(|s| s.begin_switch(20, 30, true, true, g0));
        assert_eq!(dec, FastSwitchDecision::PrevDead);
        let pending = with_tls_switch_slot(|s| s.take_pending()).unwrap();
        assert!(pending.is_new);
        assert_eq!(pending.next, 30);

        let stats = with_tls_switch_slot(|s| s.stats());
        assert_eq!(stats.fast_self_switches, 1);
        assert_eq!(stats.yield_switches, 1);
        assert_eq!(stats.dead_task_exits, 1);
    }

    #[test]
    fn inline_switch_state_machine_hot_and_cold_paths() {
        struct TwoPollSync {
            polled: bool,
            ran: Arc<AtomicUsize>,
        }
        impl Future for TwoPollSync {
            type Output = Result<(), &'static str>;
            fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                if !self.polled {
                    self.polled = true;
                    return Poll::Pending;
                }
                self.ran.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(()))
            }
        }

        let slot = RefCell::new(FiberSwitchSlot::<InlineSwitchGlobals>::new());
        let cold_runs = Arc::new(AtomicUsize::new(0));

        // Hot path: no JIT sync -> ColdSync never constructed or polled.
        let mut hot = InlineSwitchStateMachine::<
            Result<i64, &'static str>,
            InlineYieldFuture<'_, InlineSwitchGlobals>,
            _,
            TwoPollSync,
        >::yielding(InlineYieldFuture::new(&slot), |msg| {
            SwitchResumeAction::Ready(msg.map(|m| m.prev_task).ok_or("task_dead"))
        });
        assert_eq!(poll_once(&mut hot), Poll::Pending);
        slot.borrow_mut().deliver_resume(ResumeMsg {
            prev_task: 777,
            globals: InlineSwitchGlobals::default(),
        });
        assert_eq!(poll_once(&mut hot), Poll::Ready(Ok(777)));
        assert_eq!(cold_runs.load(Ordering::Relaxed), 0);

        // Cold path: dirty JIT slots trigger ColdSync before returning prev_task.
        let cold_runs_clone = Arc::clone(&cold_runs);
        let mut cold = InlineSwitchStateMachine::<
            Result<i64, &'static str>,
            InlineYieldFuture<'_, InlineSwitchGlobals>,
            _,
            TwoPollSync,
        >::yielding(InlineYieldFuture::new(&slot), move |msg| {
            let prev = msg.expect("resume msg").prev_task;
            SwitchResumeAction::RunColdSync {
                sync_fut: Box::pin(TwoPollSync {
                    polled: false,
                    ran: cold_runs_clone,
                }),
                ready_value: Ok(prev),
            }
        });
        assert_eq!(poll_once(&mut cold), Poll::Pending);
        slot.borrow_mut().deliver_resume(ResumeMsg {
            prev_task: 888,
            globals: InlineSwitchGlobals::default(),
        });
        // First resume transitions into ColdSync which returns Pending once.
        assert_eq!(poll_once(&mut cold), Poll::Pending);
        assert_eq!(cold_runs.load(Ordering::Relaxed), 0);
        // Second poll finishes ColdSync and yields Ok(888).
        assert_eq!(poll_once(&mut cold), Poll::Ready(Ok(888)));
        assert_eq!(cold_runs.load(Ordering::Relaxed), 1);

        // Immediate fast-path variant.
        let mut imm = InlineSwitchStateMachine::<
            Result<i64, &'static str>,
            InlineYieldFuture<'_, InlineSwitchGlobals>,
            fn(Option<ResumeMsg>) -> SwitchResumeAction<Result<i64, &'static str>, TwoPollSync>,
            TwoPollSync,
        >::immediate(Ok(555));
        assert_eq!(poll_once(&mut imm), Poll::Ready(Ok(555)));
    }

    #[test]
    fn jit_tracker_skips_kernel_threads_and_deferred_forks() {
        let tracker = TaskJitSyncTracker::new(128);
        let mut kworker = TaskJitCursor::new_kernel_thread();
        let mut forked_child = TaskJitCursor::new_deferred_user();
        let mut delta = Vec::new();

        // Publish slots 0..100, then free slots 0..25 before either task ever enters user mode.
        for s in 0..100u32 {
            tracker.publish_slot(s);
        }
        for s in 0..25u32 {
            tracker.clear_slot(s);
        }
        assert_eq!(tracker.active_slot_count(), 75);

        // Kernel thread (`kworker` / `io-wq`) NEVER syncs across any number of context switches.
        assert!(!tracker.needs_sync(&kworker));
        assert_eq!(tracker.collect_delta_into(&mut kworker, &mut delta), 0);
        assert!(delta.is_empty());
        assert_eq!(kworker.live_installed_count(), 0);

        // Newly forked task does 0 eager JIT instantiations while still in kernel/ret_from_fork.
        assert!(!tracker.needs_sync(&forked_child));
        assert_eq!(tracker.collect_delta_into(&mut forked_child, &mut delta), 0);
        assert!(delta.is_empty());

        // Once the child actually enters user mode, it syncs ONLY the 75 live slots (25..100),
        // completely skipping the 25 slots that were already freed!
        forked_child.promote_to_user_active();
        assert!(tracker.needs_sync(&forked_child));
        let synced_gen = tracker.collect_delta_into(&mut forked_child, &mut delta);
        assert_eq!(synced_gen, tracker.current_gen());
        assert_eq!(delta.len(), 75);
        assert!(delta.iter().all(|d| d.op == SlotDeltaOp::Install && d.slot >= 25));
        assert_eq!(forked_child.live_installed_count(), 75);
        assert!(!tracker.needs_sync(&forked_child));
    }

    #[test]
    fn jit_tracker_delta_only_dedup_clear_and_local_compile() {
        let tracker = TaskJitSyncTracker::new(64);
        let mut task_a = TaskJitCursor::new_user_active();
        let mut task_b = TaskJitCursor::new_user_active();
        let mut delta = Vec::new();

        // Task A compiles slot 5 locally -> advances its own gen without needing re-sync.
        let (p1, g1) = tracker.publish_slot(5);
        task_a.record_local_compile(5, p1, g1);
        assert!(!tracker.needs_sync(&task_a));
        assert!(task_a.has_installed(5));

        // Slot 5 is upgraded twice (Tier-0 -> Tier-1 -> recompiled) and slot 9 is compiled+freed.
        let (_, g2) = tracker.publish_slot(5);
        let (_, g3) = tracker.publish_slot(5);
        let _ = tracker.publish_slot(9);
        let _ = tracker.clear_slot(9);
        let (_, g6) = tracker.publish_slot(12);

        // Task B (still at gen 0) must get ONLY 2 deduplicated installs: (5 @ g3) and (12 @ g6).
        // Slot 9 was compiled and freed before Task B ever installed it -> skipped completely!
        assert!(tracker.needs_sync(&task_b));
        let gen_b = tracker.collect_delta_into(&mut task_b, &mut delta);
        assert_eq!(gen_b, g6);
        assert_eq!(
            delta,
            vec![
                SlotDelta {
                    slot: 5,
                    generation: g3,
                    op: SlotDeltaOp::Install,
                },
                SlotDelta {
                    slot: 12,
                    generation: g6,
                    op: SlotDeltaOp::Install,
                },
            ]
        );
        assert!(g2 < g3);
        assert_eq!(task_b.live_installed_count(), 2);

        // Now free slot 5: Task A (which installed slot 5) must receive Clear(5),
        // and also Install(12) which it hadn't seen yet.
        let (_, g7) = tracker.clear_slot(5);
        let gen_a = tracker.collect_delta_into(&mut task_a, &mut delta);
        assert_eq!(gen_a, g7);
        assert_eq!(
            delta,
            vec![
                SlotDelta {
                    slot: 12,
                    generation: g6,
                    op: SlotDeltaOp::Install,
                },
                SlotDelta {
                    slot: 5,
                    generation: g7,
                    op: SlotDeltaOp::Clear,
                },
            ]
        );
        assert!(!task_a.has_installed(5));
        assert!(task_a.has_installed(12));
        assert_eq!(task_a.live_installed_count(), 1);

        // Task B syncs again -> gets ONLY Clear(5).
        let _ = tracker.collect_delta_into(&mut task_b, &mut delta);
        assert_eq!(
            delta,
            vec![SlotDelta {
                slot: 5,
                generation: g7,
                op: SlotDeltaOp::Clear,
            }]
        );
        assert!(!task_b.has_installed(5));
        assert_eq!(task_b.live_installed_count(), 1);
    }

    #[test]
    fn jit_tracker_recycled_store_preserves_warm_slots_and_handles_large_gap() {
        let tracker = TaskJitSyncTracker::new(64);
        let mut cursor = TaskJitCursor::new_user_active();
        let mut delta = Vec::new();

        // Initial warm-up: slots 10, 20, 30 installed.
        tracker.publish_slot(10);
        tracker.publish_slot(20);
        tracker.publish_slot(30);
        tracker.collect_delta_into(&mut cursor, &mut delta);
        assert_eq!(delta.len(), 3);

        // Store is recycled for a new kernel thread -> 0 syncs even across >RING_LEN mutations!
        cursor.reset_for_reused_store(TaskExecutionRole::KernelOnly);
        for i in 0..400u32 {
            // Churn slot 2000+ to force ring wraparound and dynamic bitset growth.
            tracker.publish_slot(2000 + (i % 16));
        }
        // Also free previously-warm slot 20.
        tracker.clear_slot(20);
        assert!(!tracker.needs_sync(&cursor));

        // Recycled store is later handed to a user task -> bitset fallback syncs ONLY the
        // 16 new high slots + Clear(20), keeping slots 10 and 30 untouched & warm!
        cursor.promote_to_user_active();
        tracker.collect_delta_into(&mut cursor, &mut delta);
        let installs: Vec<u32> = delta
            .iter()
            .filter(|d| d.op == SlotDeltaOp::Install)
            .map(|d| d.slot)
            .collect();
        let clears: Vec<u32> = delta
            .iter()
            .filter(|d| d.op == SlotDeltaOp::Clear)
            .map(|d| d.slot)
            .collect();
        assert_eq!(installs.len(), 16);
        assert_eq!(installs[0], 2000);
        assert_eq!(installs[15], 2015);
        assert_eq!(clears, vec![20]);
        assert!(cursor.has_installed(10));
        assert!(!cursor.has_installed(20));
        assert!(cursor.has_installed(30));
        assert_eq!(cursor.live_installed_count(), 18);
    }

    #[test]
    fn task_store_pool_lifo_reuse_and_tight_ram_cap() {
        // Verify deterministic memory-tier sizing for 256 MiB / 512 MiB / standard hosts.
        let tight_up = TaskStorePoolConfig::for_host_memory_no_env(256, 1);
        assert_eq!(tight_up.max_idle, 4);
        assert_eq!(tight_up.max_live_instances_per_store, 1024);

        let tight_smp = TaskStorePoolConfig::for_host_memory_no_env(256, 4);
        assert_eq!(tight_smp.max_idle, 2);

        let med = TaskStorePoolConfig::for_host_memory_no_env(512, 2);
        assert_eq!(med.max_idle, 8);
        assert_eq!(med.max_live_instances_per_store, 2048);

        let std_up = TaskStorePoolConfig::for_host_memory_no_env(1024, 2);
        assert_eq!(std_up.max_idle, DEFAULT_MAX_POOLED_WORKERS_PER_CPU);

        // Exercise LIFO reuse, tight-RAM cap eviction, bloated store eviction, and trim.
        let mut pool: TaskStorePool<u32> = TaskStorePool::new(tight_up);
        assert_eq!(pool.checkout(), None);

        assert!(pool.checkin(1, 10, false));
        assert!(pool.checkin(2, 20, false));
        assert!(pool.checkin(3, 30, false));
        assert!(pool.checkin(4, 40, false));
        // 5th store exceeds tight_ram cap (4) -> dropped_full.
        assert!(!pool.checkin(5, 50, false));
        // Bloated store (>= 1024 live instances) -> dropped_bloated.
        assert!(!pool.checkin(6, 1024, false));
        // Exiting VM -> dropped_exited.
        assert!(!pool.checkin(7, 0, true));

        // LIFO order returns warmest store (4) first.
        assert_eq!(pool.checkout(), Some(4));
        assert_eq!(pool.checkout(), Some(3));
        assert_eq!(pool.idle_len(), 2);

        // Trim drops oldest idle store (1), retaining warmer store (2).
        assert_eq!(pool.trim_to(1), 1);
        assert_eq!(pool.checkout(), Some(2));
        assert_eq!(pool.checkout(), None);

        let stats = pool.stats();
        assert_eq!(stats.hits, 3);
        assert_eq!(stats.misses, 2);
        assert_eq!(stats.checkins, 4);
        assert_eq!(stats.dropped_full, 1);
        assert_eq!(stats.dropped_bloated, 1);
        assert_eq!(stats.dropped_exited, 1);
        assert_eq!(stats.peak_idle, 4);
        assert_eq!(stats.current_idle, 0);
    }

    #[test]
    fn multithread_stress_jit_tracker_and_shared_pool() {
        let tracker = Arc::new(TaskJitSyncTracker::new(256));
        let pool = Arc::new(SharedTaskStorePool::<usize>::new(
            TaskStorePoolConfig::for_host_memory_no_env(256, 4),
        ));

        // 2 writer threads publishing/clearing slots + 6 reader/worker threads syncing & pooling.
        let mut handles = Vec::new();
        for writer_id in 0..2u32 {
            let tracker = Arc::clone(&tracker);
            handles.push(std::thread::spawn(move || {
                for step in 0..500u32 {
                    let slot = (writer_id * 64) + (step % 64);
                    if step % 5 == 4 {
                        tracker.clear_slot(slot);
                    } else {
                        tracker.publish_slot(slot);
                    }
                }
            }));
        }

        for worker_id in 0..6usize {
            let tracker = Arc::clone(&tracker);
            let pool = Arc::clone(&pool);
            handles.push(std::thread::spawn(move || {
                let mut user_cursor = TaskJitCursor::new_user_active();
                let kthread_cursor = TaskJitCursor::new_kernel_thread();
                let mut delta = Vec::with_capacity(64);
                let mut prev_gen = 0u64;

                for iter in 0..400usize {
                    // Kernel thread must NEVER request JIT sync under concurrent writes.
                    assert!(!tracker.needs_sync(&kthread_cursor));

                    // User cursor monotonically catches up with valid deltas.
                    let g = tracker.collect_delta_into(&mut user_cursor, &mut delta);
                    assert!(g >= prev_gen);
                    prev_gen = g;

                    // Concurrent pool checkout/checkin under tight-RAM cap (max_idle == 2).
                    let token = pool.checkout().unwrap_or(worker_id * 1000 + iter);
                    let _ = pool.checkin(token, iter % 1200, false);
                }
            }));
        }

        for h in handles {
            h.join().expect("stress worker panicked");
        }

        // Final consistency check: a fresh user cursor matches tracker's active_slot_count().
        let mut verify_cursor = TaskJitCursor::new_user_active();
        let mut verify_delta = Vec::new();
        let final_gen = tracker.collect_delta_into(&mut verify_cursor, &mut verify_delta);
        assert_eq!(final_gen, tracker.current_gen());
        assert_eq!(verify_delta.len(), tracker.active_slot_count());
        assert_eq!(verify_cursor.live_installed_count(), tracker.active_slot_count());
        assert!(pool.stats().current_idle <= 2);
        assert!(pool.stats().hits > 0);
    }

    #[test]
    fn transactional_delta_retry_and_pool_drain_guards() {
        // InlineSwitchGlobals enforces MAX_INLINE_SWITCH_GLOBALS cleanly.
        assert!(InlineSwitchGlobals::from_slice(&[0u64; MAX_INLINE_SWITCH_GLOBALS + 1]).is_none());
        let g = InlineSwitchGlobals::from_slice(&[11, 22, 33]).unwrap();
        assert_eq!(g.as_slice(), &[11, 22, 33]);

        // Transactional plan_delta_into: if instantiation fails partway, cursor does NOT advance
        // `last_gen`, so the next sync still retries the unapplied slot.
        let tracker = TaskJitSyncTracker::new(64);
        let mut cursor = TaskJitCursor::new_user_active();
        let mut plan = Vec::new();
        tracker.publish_slot(1);
        let (_, g2) = tracker.publish_slot(2);

        let target = tracker.plan_delta_into(&cursor, &mut plan);
        assert_eq!(target, g2);
        assert_eq!(plan.len(), 2);
        // Apply only slot 1; simulate failure on slot 2 -> do NOT commit_gen(target).
        cursor.apply_delta_slot(plan[0]);
        assert!(cursor.has_installed(1));
        assert!(!cursor.has_installed(2));
        assert_eq!(cursor.last_gen(), 0);
        assert!(tracker.needs_sync(&cursor));

        // Retry succeeds and commits.
        let target2 = tracker.plan_delta_into(&cursor, &mut plan);
        for &d in &plan {
            cursor.apply_delta_slot(d);
        }
        cursor.commit_gen(target2);
        assert_eq!(cursor.last_gen(), g2);
        assert!(!tracker.needs_sync(&cursor));
        assert_eq!(cursor.live_installed_count(), 2);

        // Pool drain_idle & can_spawn_new boundary checks.
        let mut pool: TaskStorePool<u8> = TaskStorePool::new(TaskStorePoolConfig {
            max_idle: 4,
            max_live_instances_per_store: 16,
            max_active_tasks: 2,
        });
        assert!(pool.can_spawn_new(0));
        assert!(pool.can_spawn_new(1));
        assert!(!pool.can_spawn_new(2));
        assert!(pool.checkin(1, 0, false));
        assert!(pool.checkin(2, 0, false));
        assert_eq!(pool.drain_idle(), 2);
        assert_eq!(pool.idle_len(), 0);
    }

    #[test]
    fn work_stealing_fiber_queue_lifo_local_and_fifo_steal_semantics() {
        // Explicit compile-time Send/Sync verification for TaskStorePool and work-stealing types.
        assert_send::<TaskStorePool<SendTaskFiber<usize>>>();
        assert_send::<SharedTaskStorePool<SendTaskFiber<usize>>>();
        assert_sync::<SharedTaskStorePool<SendTaskFiber<usize>>>();
        assert_send::<UserBoundaryParkingPool<SendTaskFiber<usize>>>();
        assert_sync::<UserBoundaryParkingPool<SendTaskFiber<usize>>>();
        assert_send::<WorkStealingFiberQueue<SendTaskFiber<usize>>>();
        assert_sync::<WorkStealingFiberQueue<SendTaskFiber<usize>>>();
        assert_send::<WorkStealingCluster<SendTaskFiber<usize>>>();
        assert_sync::<WorkStealingCluster<SendTaskFiber<usize>>>();
        assert_eq!(std::mem::align_of::<WorkStealingFiberQueue<usize>>(), 128);

        let q: WorkStealingFiberQueue<usize> = WorkStealingFiberQueue::new();
        assert!(q.is_empty());
        assert_eq!(q.pop_local(), None);
        assert_eq!(q.steal_from(), None);

        // Push 1..=6 locally.
        for i in 1..=6 {
            q.push_local(i);
        }
        assert_eq!(q.approx_len(), 6);

        // Owner pops LIFO (cache-warmest item = 6).
        assert_eq!(q.pop_local(), Some(6));
        // Thief steals FIFO (oldest runnable item = 1).
        assert_eq!(q.steal_from(), Some(1));
        assert_eq!(q.try_steal_from(), Some(2));

        // Batch steal grabs ceil(3 / 2) = 2 oldest items (3, 4) in FIFO order.
        let mut stolen = Vec::new();
        assert_eq!(q.steal_batch_from(8, &mut stolen), 2);
        assert_eq!(stolen, vec![3, 4]);

        // Last remaining item (5) popped locally.
        assert_eq!(q.pop_local(), Some(5));
        assert!(q.is_empty());

        let stats = q.stats();
        assert_eq!(stats.local_pushes, 6);
        assert_eq!(stats.local_pops, 2);
        assert_eq!(stats.steals_out, 4);
        assert_eq!(stats.steal_batches, 1);
        assert_eq!(stats.steal_misses, 1);
    }

    #[test]
    fn multithread_4vcpu_send_task_fiber_work_stealing_load_balance() {
        const NUM_VCPUS: usize = 4;
        const TOTAL_FIBERS: usize = 2_000;

        let cluster = Arc::new(WorkStealingCluster::<SendTaskFiber<usize>>::new(NUM_VCPUS));

        // Enqueue ALL 2,000 `Send` TaskFibers onto vCPU 0 to simulate extreme burst imbalance.
        for id in 1..=TOTAL_FIBERS {
            let fiber: SendTaskFiber<usize> = Box::pin(async move { id });
            cluster.push_local(0, fiber);
        }
        assert_eq!(cluster.total_approx_len(), TOTAL_FIBERS);

        let completed = Arc::new(AtomicUsize::new(0));
        let checksum = Arc::new(AtomicUsize::new(0));
        let per_cpu_done: Arc<[AtomicUsize; NUM_VCPUS]> =
            Arc::new(std::array::from_fn(|_| AtomicUsize::new(0)));

        let mut handles = Vec::with_capacity(NUM_VCPUS);
        for cpu_id in 0..NUM_VCPUS {
            let cluster = Arc::clone(&cluster);
            let completed = Arc::clone(&completed);
            let checksum = Arc::clone(&checksum);
            let per_cpu_done = Arc::clone(&per_cpu_done);
            handles.push(std::thread::spawn(move || {
                let waker = Waker::noop();
                let mut cx = Context::from_waker(waker);
                let mut cursor = (cpu_id + 1) % NUM_VCPUS;

                while completed.load(Ordering::Acquire) < TOTAL_FIBERS {
                    // Prefer local LIFO pop; on local miss, steal a batch or single fiber FIFO.
                    let maybe_fiber = cluster.pop_local(cpu_id).or_else(|| {
                        if cluster.steal_batch_into_local(cpu_id, 16, &mut cursor) > 0 {
                            cluster.pop_local(cpu_id)
                        } else {
                            cluster.pop_or_steal(cpu_id, &mut cursor)
                        }
                    });
                    if let Some(mut fiber) = maybe_fiber {
                        match fiber.as_mut().poll(&mut cx) {
                            Poll::Ready(val) => {
                                checksum.fetch_add(val, Ordering::Relaxed);
                                per_cpu_done[cpu_id].fetch_add(1, Ordering::Relaxed);
                                completed.fetch_add(1, Ordering::Release);
                            }
                            Poll::Pending => cluster.push_local(cpu_id, fiber),
                        }
                    } else {
                        std::thread::yield_now();
                    }
                }
            }));
        }

        for h in handles {
            h.join().expect("vCPU worker panicked");
        }

        let expected_sum = TOTAL_FIBERS * (TOTAL_FIBERS + 1) / 2;
        assert_eq!(completed.load(Ordering::Acquire), TOTAL_FIBERS);
        assert_eq!(checksum.load(Ordering::Acquire), expected_sum);
        assert_eq!(cluster.total_approx_len(), 0);

        let stats = cluster.cluster_stats();
        let dist: Vec<usize> = per_cpu_done
            .iter()
            .map(|c| c.load(Ordering::Relaxed))
            .collect();
        let remote_executed: usize = dist[1..].iter().sum();
        assert!(
            stats.steals_out > 0 && remote_executed > 0,
            "expected peer vCPUs to steal SendTaskFibers from vCPU 0, dist={dist:?}, stats={stats:?}"
        );
        eprintln!(
            "[task_sched bench] 4-vCPU SendTaskFiber work-stealing: total={TOTAL_FIBERS}, per_cpu={dist:?}, steals_out={}, batches={}",
            stats.steals_out, stats.steal_batches
        );
    }

    #[derive(Debug)]
    struct TrackedFiberStack {
        id: usize,
        live_counter: Arc<AtomicUsize>,
    }

    impl TrackedFiberStack {
        fn allocate(id: usize, live_counter: &Arc<AtomicUsize>) -> Self {
            live_counter.fetch_add(1, Ordering::SeqCst);
            Self {
                id,
                live_counter: Arc::clone(live_counter),
            }
        }
    }

    impl Drop for TrackedFiberStack {
        fn drop(&mut self) {
            self.live_counter.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn idle_user_boundary_shedder_caps_200_parked_threads_to_o_active_vcpus() {
        const THREADS: usize = 200;
        const VCPUS: usize = 4;

        // 1. 256 MiB / 4-vCPU container: max_resident_stacks = 8 (<= 4 * 4 = 16 -> <= 2.0 MiB
        //    instead of 200 * 256 KiB = 50.0 MiB -> 96% fiber RAM reduction!).
        let live_256 = Arc::new(AtomicUsize::new(0));
        let mut pool_256: TaskStorePool<TrackedFiberStack> =
            TaskStorePool::for_host_memory_no_env(256, VCPUS);
        let cap_256 = pool_256.shed_config().max_resident_stacks;
        assert!(cap_256 <= VCPUS * 4);
        assert_eq!(cap_256, 8);

        let mut peak_live_256 = 0usize;
        for tid in 0..THREADS {
            let stack = TrackedFiberStack::allocate(tid, &live_256);
            let globals = InlineSwitchGlobals::from_slice(&[tid as u64, 0x1000 + tid as u64]).unwrap();
            pool_256.park_user_boundary(
                0x10_0000 + tid as i64,
                (tid % VCPUS) as u16,
                globals,
                stack,
                16,
                true,
                false,
            );
            let live_now = live_256.load(Ordering::SeqCst);
            peak_live_256 = peak_live_256.max(live_now);
            assert!(
                live_now <= cap_256,
                "live fiber stacks ({live_now}) exceeded 256 MiB cap ({cap_256}) at tid={tid}"
            );
            assert_eq!(pool_256.total_resident_fiber_stacks(), live_now);
        }

        let stats_256 = pool_256.shed_stats();
        assert_eq!(pool_256.total_parked_count(), THREADS);
        assert!(pool_256.total_resident_fiber_stacks() <= cap_256);
        assert_eq!(live_256.load(Ordering::SeqCst), pool_256.total_resident_fiber_stacks());
        assert!(stats_256.stacks_shed >= (THREADS - cap_256) as u64);
        assert!(stats_256.stacks_recycled_to_pool > 0);
        assert!(stats_256.stacks_released_to_os > 0);
        assert_eq!(
            stats_256.estimated_resident_bytes,
            pool_256.total_resident_fiber_stacks() * DEFAULT_FIBER_STACK_BYTES
        );
        assert!(stats_256.estimated_resident_bytes <= 2 * 1024 * 1024);

        // Verify waking a recently parked thread gets Resident, waking an older shed thread
        // rehydrates O(1) from the warm hot pool, and metadata/globals are preserved verbatim!
        let recent_ptr = 0x10_0000 + (THREADS - 1) as i64;
        match pool_256.wake_user_boundary(recent_ptr) {
            Some(WokenUserTask::Resident { meta, store }) => {
                assert_eq!(meta.task_ptr, recent_ptr);
                assert_eq!(meta.saved_globals.as_slice(), &[(THREADS - 1) as u64, 0x1000 + (THREADS - 1) as u64]);
                assert_eq!(store.id, THREADS - 1);
            }
            other => panic!("expected Resident wake for newest thread, got {other:?}"),
        }

        let oldest_ptr = 0x10_0000;
        match pool_256.wake_user_boundary(oldest_ptr) {
            Some(WokenUserTask::RehydratedFromPool { meta, .. }) => {
                assert_eq!(meta.task_ptr, oldest_ptr);
                assert_eq!(meta.saved_globals.as_slice(), &[0, 0x1000]);
            }
            other => panic!("expected RehydratedFromPool for shed thread, got {other:?}"),
        }

        // Verify non-user-boundary kernel-pinned tasks are NEVER shed even under shedding!
        let kernel_ptr = 0x20_0000i64;
        let kstack = TrackedFiberStack::allocate(9999, &live_256);
        pool_256.park_user_boundary(
            kernel_ptr,
            0,
            InlineSwitchGlobals::default(),
            kstack,
            0,
            false,
            false,
        );
        let _ = pool_256.shed_idle_user_boundary_stacks(0, false);
        match pool_256.wake_user_boundary(kernel_ptr) {
            Some(WokenUserTask::Resident { meta, store }) => {
                assert!(!meta.user_boundary_clean);
                assert_eq!(store.id, 9999);
            }
            other => panic!("kernel-pinned fiber must NEVER be shed, got {other:?}"),
        }

        // 2. 512 MiB / 4-vCPU container: max_resident_stacks = 16 (<= 4 * 4 = 16 -> <= 4.0 MiB
        //    vs 50.0 MiB naive -> 92% fiber RAM reduction!).
        let live_512 = Arc::new(AtomicUsize::new(0));
        let mut pool_512: TaskStorePool<TrackedFiberStack> =
            TaskStorePool::for_host_memory_no_env(512, VCPUS);
        let cap_512 = pool_512.shed_config().max_resident_stacks;
        assert_eq!(cap_512, VCPUS * 4);
        for tid in 0..THREADS {
            let stack = TrackedFiberStack::allocate(tid, &live_512);
            pool_512.park_user_boundary(
                0x30_0000 + tid as i64,
                (tid % VCPUS) as u16,
                InlineSwitchGlobals::default(),
                stack,
                8,
                true,
                false,
            );
            assert!(live_512.load(Ordering::SeqCst) <= cap_512);
        }
        let stats_512 = pool_512.shed_stats();
        assert_eq!(pool_512.total_parked_count(), THREADS);
        assert!(pool_512.total_resident_fiber_stacks() <= cap_512);

        // 3. Eager-shed mode on 256 MiB / 4-vCPU container: 0 resident parked stacks, only `max_idle` (2)
        //    warm pooled stacks retained (512 KiB vs 50.0 MiB = 99.0% RAM reduction!).
        let live_eager = Arc::new(AtomicUsize::new(0));
        let mut shed_eager = UserBoundaryShedConfig::for_host_memory(256, VCPUS);
        shed_eager.eager_shed_on_park = true;
        let mut pool_eager: TaskStorePool<TrackedFiberStack> =
            TaskStorePool::with_user_boundary_shed_config(
                TaskStorePoolConfig::for_host_memory_no_env(256, VCPUS),
                shed_eager,
            );
        for tid in 0..THREADS {
            let stack = TrackedFiberStack::allocate(tid, &live_eager);
            pool_eager.park_user_boundary(
                0x40_0000 + tid as i64,
                (tid % VCPUS) as u16,
                InlineSwitchGlobals::default(),
                stack,
                4,
                true,
                false,
            );
        }
        assert_eq!(pool_eager.shed_parked_count(), THREADS);
        assert_eq!(live_eager.load(Ordering::SeqCst), 2);

        let naive_kib = (THREADS * DEFAULT_FIBER_STACK_BYTES) / 1024;
        eprintln!(
            "[task_sched bench] 200 parked threads (4 vCPUs): naive={naive_kib} KiB | 256MiB cap={peak_live_256} stacks ({} KiB, {:.1}% saved) | 512MiB cap={} stacks ({} KiB, {:.1}% saved) | eager=2 stacks (512 KiB, 99.0% saved)",
            (peak_live_256 * DEFAULT_FIBER_STACK_BYTES) / 1024,
            100.0 * (1.0 - (peak_live_256 as f64 / THREADS as f64)),
            stats_512.peak_resident_stacks,
            (stats_512.peak_resident_stacks * DEFAULT_FIBER_STACK_BYTES) / 1024,
            100.0 * (1.0 - (stats_512.peak_resident_stacks as f64 / THREADS as f64)),
        );
    }

    #[test]
    fn smp_user_boundary_parking_pool_cross_vcpu_migration_and_pressure_shedding() {
        const VCPUS: usize = 4;
        const TASKS_PER_CPU: usize = 50; // 200 total concurrent parked tasks across 4 vCPUs

        let live = Arc::new(AtomicUsize::new(0));
        let pool = Arc::new(UserBoundaryParkingPool::<TrackedFiberStack>::for_host_memory_no_env(
            256, VCPUS,
        ));

        // 4 vCPU threads concurrently park 50 user-boundary tasks each (200 total).
        let mut park_handles = Vec::with_capacity(VCPUS);
        for cpu in 0..VCPUS {
            let pool = Arc::clone(&pool);
            let live = Arc::clone(&live);
            park_handles.push(std::thread::spawn(move || {
                for i in 0..TASKS_PER_CPU {
                    let tid = cpu * TASKS_PER_CPU + i;
                    let stack = TrackedFiberStack::allocate(tid, &live);
                    let g = InlineSwitchGlobals::from_slice(&[cpu as u64, tid as u64]).unwrap();
                    pool.park_user_boundary(
                        0x50_0000 + tid as i64,
                        cpu as u16,
                        g,
                        stack,
                        4,
                        true,
                        false,
                    );
                }
            }));
        }
        for h in park_handles {
            h.join().expect("park thread panicked");
        }

        // Resident stacks strictly bounded to <= 8 across all 200 parked tasks!
        assert!(pool.total_resident_fiber_stacks() <= 8);
        assert_eq!(live.load(Ordering::SeqCst), pool.total_resident_fiber_stacks());

        // Trigger explicit Stage-2 memory pressure shed down to 4 stacks.
        let _ = pool.shed_idle_user_boundary_stacks(4, false);
        assert!(pool.total_resident_fiber_stacks() <= 4);
        assert_eq!(live.load(Ordering::SeqCst), pool.total_resident_fiber_stacks());

        // Migrate & wake every task on a DIFFERENT peer vCPU `(cpu + 1) % 4`!
        let mut wake_handles = Vec::with_capacity(VCPUS);
        let woken_total = Arc::new(AtomicUsize::new(0));
        for target_cpu in 0..VCPUS {
            let pool = Arc::clone(&pool);
            let woken_total = Arc::clone(&woken_total);
            let src_cpu = (target_cpu + VCPUS - 1) % VCPUS;
            wake_handles.push(std::thread::spawn(move || {
                for i in 0..TASKS_PER_CPU {
                    let tid = src_cpu * TASKS_PER_CPU + i;
                    let ptr = 0x50_0000 + tid as i64;
                    let woken = pool.wake_user_boundary(ptr).expect("parked task present");
                    let meta = woken.meta();
                    assert_eq!(meta.task_ptr, ptr);
                    assert_eq!(meta.last_cpu, src_cpu as u16);
                    assert_eq!(meta.saved_globals.as_slice(), &[src_cpu as u64, tid as u64]);
                    woken_total.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }
        for h in wake_handles {
            h.join().expect("wake thread panicked");
        }

        assert_eq!(woken_total.load(Ordering::Relaxed), VCPUS * TASKS_PER_CPU);
        let final_stats = pool.shed_stats();
        assert_eq!(final_stats.current_parked, 0);
        assert_eq!(
            final_stats.wakes_resident + final_stats.wakes_rehydrated + final_stats.wakes_fresh,
            (VCPUS * TASKS_PER_CPU) as u64
        );
    }
}
