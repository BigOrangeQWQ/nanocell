// SPDX-License-Identifier: MIT
// Copyright (C) 2026 nanocell contributors
//
//! Dual-path Wasm 3.0 `stack-switching` runtime support for `nanocell-os` (`unkernel`).
//!
//! ## Architecture
//! When running a build-time wrapped `vmlinux32-cont.wasm` module (produced by
//! `unkernel/kernel/tools/stack-switch-wrap.mjs`) on a supported host target:
//!
//! - **Supported native path (`NativeWasmContinuations`)**:
//!   Enabled on `cfg(all(unix, target_arch = "x86_64", feature = "wasm-stack-switching"))`
//!   using 100% stock `crates.io` `wasmtime = "52.0.1"` (`Config::wasm_stack_switching(true)`
//!   paired with `Inlining::No`). Every vCPU owns **strictly ONE `Store`, ONE `Instance`,
//!   and ONE `__indirect_function_table`**, running all Linux tasks on that vCPU via
//!   in-Wasm Wasm 3.0 continuations (`switch` / `suspend` / `resume` + bounded LIFO
//!   continuation-stack recycling):
//!   - Saves `N × 500–800 KiB` of per-task `VMContext` dirty RAM across 200+ threads.
//!   - **Zero `sync_task_async` invariant**: every guest JIT block installed into the
//!     vCPU's single `__indirect_function_table` is immediately visible to all `N` tasks
//!     on that vCPU (`O(1)` vs `O(N × M)` JIT instantiation).
//!   - Intra-vCPU `switch_to` executes in ~15 ns pure in-Wasm (1-hop symmetric `switch`
//!     for already-live targets, 0 host exits).
//!
//! - **Fallback path (`HostTaskFiberFallback`)**:
//!   Cleanly selected on `aarch64`, Windows, non-feature builds, unwrapped `vmlinux32.wasm`
//!   images, or when explicitly opted out via `NANOCELL_OS_STACK_SWITCH=0|false|off|fiber`.
//!   Uses the existing cooperative Wasmtime `TaskFiber` loop without failing `Engine::new`.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use wasmtime::{Config, Inlining, PoolingAllocationConfig};

/// Exported vCPU continuation scheduler trampoline emitted by `stack-switch-wrap.mjs`.
pub const KW_VCPU_CONT_RUN_EXPORT: &str = "kw_vcpu_cont_run";

/// Exported continuation-slot drop helper (`(param i64)`) emitted by `stack-switch-wrap.mjs`.
pub const KW_CONT_DROP_TASK_EXPORT: &str = "kw_cont_drop_task";

/// Exported active parked-continuation counter (`() -> i32`) emitted by `stack-switch-wrap.mjs`.
pub const KW_CONT_ACTIVE_COUNT_EXPORT: &str = "kw_cont_active_count";

/// Exported LIFO recycled-stack pool depth (`() -> i32`) emitted by `stack-switch-wrap.mjs`.
pub const KW_CONT_POOL_COUNT_EXPORT: &str = "kw_cont_pool_count";

/// Custom section marker name written by `stack-switch-wrap.mjs` for O(1) module detection.
pub const KW_STACK_SWITCH_CUSTOM_SECTION: &str = "kw.stack_switch";

/// 4-byte magic prefix inside the `"kw.stack_switch"` custom section payload.
pub const KW_STACK_SWITCH_MAGIC: [u8; 4] = *b"KWSS";

/// Current binary metadata format version inside `"kw.stack_switch"`.
pub const KW_STACK_SWITCH_FORMAT_VERSION: u8 = 1;

/// Capability flag: SMP `unkernel.wasm_stack_drop` was eliminated and internalized.
pub const KW_SS_FLAG_HAS_STACK_DROP: u8 = 1 << 0;
/// Capability flag: `kw_resume` snapshot entry is wired into `$kw_cont_entry`.
pub const KW_SS_FLAG_HAS_RESUME: u8 = 1 << 1;
/// Capability flag: `kw_secondary_entry` SMP entry is wired into `$kw_cont_entry`.
pub const KW_SS_FLAG_HAS_SECONDARY_ENTRY: u8 = 1 << 2;
/// Capability flag: 1-hop symmetric `switch` fast path is emitted for `is_new == 0`.
pub const KW_SS_FLAG_HAS_SYMMETRIC_SWITCH: u8 = 1 << 3;
/// Capability flag: bounded in-Wasm LIFO continuation-stack recycling pool is emitted.
pub const KW_SS_FLAG_HAS_LIFO_RECYCLE_POOL: u8 = 1 << 4;

/// Default maximum continuation slots per vCPU (`$cont_slots` table size).
pub const MAX_CONTINUATION_SLOTS: u32 = 4096;

/// Default bounded LIFO warm-stack pool capacity per vCPU (matches `stack-switch-wrap.mjs`).
pub const DEFAULT_LIFO_RECYCLE_POOL_CAP: u32 = 16;

/// Minimum `PoolingAllocationConfig::max_tables_per_module` required by wrapped kernels:
/// `table[0]` (`__indirect_function_table`) + `table[1]` (`$cont_slots`) + `table[2]` (`$idle_pool`).
pub const WRAPPED_KERNEL_TABLES_PER_MODULE: u32 = 3;

/// Minimum `PoolingAllocationConfig::max_memories_per_module` required by wrapped kernels:
/// `memory[0]` (`env.memory`) + `memory[1]` (`$kw_cont_keys` 64 KiB private key table).
pub const WRAPPED_KERNEL_MEMORIES_PER_MODULE: u32 = 2;

/// Minimum `PoolingAllocationConfig::table_elements` accommodating both `__indirect_function_table`
/// (~11.3k entries in Linux 7.4 SMP) and `$cont_slots` (4096 entries).
pub const WRAPPED_KERNEL_MIN_TABLE_ELEMENTS: usize = 32_768;

/// Environment variable overriding stack-switching mode (`0|false|off|no|fiber` forces fallback;
/// `auto` or unset enables native continuations whenever host + module both support it).
pub const ENV_STACK_SWITCH: &str = "NANOCELL_OS_STACK_SWITCH";

/// Runtime task-switching execution mode selected for a vCPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StackSwitchMode {
    /// Single `Store` + single `Instance` + single `__indirect_function_table` per vCPU
    /// using stock Wasmtime 52 Wasm 3.0 `stack-switching` continuations.
    NativeWasmContinuations,
    /// Cooperative host-managed Wasmtime `TaskFiber` fallback (used on `aarch64`, Windows,
    /// non-feature builds, or unwrapped `vmlinux32.wasm` modules).
    HostTaskFiberFallback,
}

impl StackSwitchMode {
    /// Returns `true` when running in native Wasm 3.0 continuation mode.
    #[inline]
    pub const fn is_native_continuations(self) -> bool {
        matches!(self, Self::NativeWasmContinuations)
    }

    /// Returns `true` when running on the host `TaskFiber` fallback path.
    #[inline]
    pub const fn is_fiber_fallback(self) -> bool {
        matches!(self, Self::HostTaskFiberFallback)
    }
}

/// Detect whether this binary and target platform support stock Wasmtime 52.0.1
/// `WasmFeatures::STACK_SWITCHING` natively.
///
/// Stock Wasmtime 52.0.1 implements Cranelift stack switching on `x86_64` Unix
/// (Linux & macOS x86_64) when built with Wasmtime's `stack-switching` feature
/// (forwarded via `feature = "wasm-stack-switching"`). On `aarch64`, Windows, or
/// builds without that feature, this returns `false` so callers fall back cleanly
/// to [`StackSwitchMode::HostTaskFiberFallback`].
#[inline]
pub const fn detect_stack_switch_support() -> bool {
    cfg!(all(
        unix,
        target_arch = "x86_64",
        feature = "wasm-stack-switching"
    ))
}

/// Select the effective [`StackSwitchMode`] for `wasm_bytes` using the current host's
/// capabilities and optional `NANOCELL_OS_STACK_SWITCH` environment override.
pub fn select_stack_switch_mode(wasm_bytes: &[u8]) -> StackSwitchMode {
    let env_override = std::env::var(ENV_STACK_SWITCH).ok();
    select_stack_switch_mode_with_support(
        detect_stack_switch_support(),
        wasm_bytes,
        env_override.as_deref(),
    )
}

/// Deterministic helper for mode selection (used by [`select_stack_switch_mode`] and unit tests).
pub fn select_stack_switch_mode_with_support(
    host_supported: bool,
    wasm_bytes: &[u8],
    env_override: Option<&str>,
) -> StackSwitchMode {
    if let Some(raw) = env_override {
        match raw.trim().to_ascii_lowercase().as_str() {
            "0" | "false" | "off" | "no" | "fiber" | "fallback" => {
                return StackSwitchMode::HostTaskFiberFallback;
            }
            _ => {}
        }
    }
    if host_supported && is_continuation_wrapped_module(wasm_bytes) {
        StackSwitchMode::NativeWasmContinuations
    } else {
        StackSwitchMode::HostTaskFiberFallback
    }
}

/// Parsed metadata from the `"kw.stack_switch"` custom marker section written by
/// `stack-switch-wrap.mjs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackSwitchMetadata {
    pub format_version: u8,
    pub flags: u8,
    pub cont_table_size: u16,
    pub orig_imp_funcs: u32,
    pub eliminated_imports: u32,
}

impl StackSwitchMetadata {
    #[inline]
    pub const fn has_stack_drop(self) -> bool {
        (self.flags & KW_SS_FLAG_HAS_STACK_DROP) != 0
    }

    #[inline]
    pub const fn has_resume(self) -> bool {
        (self.flags & KW_SS_FLAG_HAS_RESUME) != 0
    }

    #[inline]
    pub const fn has_secondary_entry(self) -> bool {
        (self.flags & KW_SS_FLAG_HAS_SECONDARY_ENTRY) != 0
    }

    #[inline]
    pub const fn has_symmetric_switch(self) -> bool {
        (self.flags & KW_SS_FLAG_HAS_SYMMETRIC_SWITCH) != 0
    }

    #[inline]
    pub const fn has_lifo_recycle_pool(self) -> bool {
        (self.flags & KW_SS_FLAG_HAS_LIFO_RECYCLE_POOL) != 0
    }
}

/// Bounds-checked unsigned LEB128 reader for scanning top-level Wasm sections without
/// external dependencies.
fn read_uleb_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut val: u32 = 0;
    let mut shift: u32 = 0;
    loop {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        let low = u32::from(b & 0x7f);
        if shift >= 32 || (shift == 28 && low > 0x0f) {
            return None;
        }
        val |= low << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

fn read_wasm_str<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let len = read_uleb_u32(bytes, pos)? as usize;
    let end = pos.checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    std::str::from_utf8(slice).ok()
}

/// Parse the `"kw.stack_switch"` custom marker section payload if present and valid.
///
/// Never panics on malformed or truncated inputs.
pub fn parse_stack_switch_metadata(wasm_bytes: &[u8]) -> Option<StackSwitchMetadata> {
    if wasm_bytes.len() < 8 || &wasm_bytes[..8] != b"\0asm\x01\x00\x00\x00" {
        return None;
    }
    let mut pos = 8usize;
    while pos < wasm_bytes.len() {
        let sec_id = *wasm_bytes.get(pos)?;
        pos += 1;
        let sec_len = read_uleb_u32(wasm_bytes, &mut pos)? as usize;
        let sec_end = pos.checked_add(sec_len)?;
        if sec_end > wasm_bytes.len() {
            return None;
        }
        if sec_id == 0 {
            let mut cs = pos;
            if let Some(name) = read_wasm_str(wasm_bytes, &mut cs)
                && name == KW_STACK_SWITCH_CUSTOM_SECTION
            {
                let payload = wasm_bytes.get(cs..sec_end)?;
                if payload.len() >= 16 && payload[0..4] == KW_STACK_SWITCH_MAGIC {
                    return Some(StackSwitchMetadata {
                        format_version: payload[4],
                        flags: payload[5],
                        cont_table_size: u16::from_le_bytes([payload[6], payload[7]]),
                        orig_imp_funcs: u32::from_le_bytes([
                            payload[8],
                            payload[9],
                            payload[10],
                            payload[11],
                        ]),
                        eliminated_imports: u32::from_le_bytes([
                            payload[12],
                            payload[13],
                            payload[14],
                            payload[15],
                        ]),
                    });
                }
            }
        }
        pos = sec_end;
    }
    None
}

/// Detect whether `wasm_bytes` is a Wasm 3.0 continuation-wrapped kernel binary
/// (checks for the `"kw_vcpu_cont_run"` function export OR the `"kw.stack_switch"`
/// custom marker section).
///
/// Pure-Rust, zero-allocation, bounds-checked scanner (returns `false` on any
/// non-Wasm, truncated, or malformed input).
pub fn is_continuation_wrapped_module(wasm_bytes: &[u8]) -> bool {
    if wasm_bytes.len() < 8 || &wasm_bytes[..8] != b"\0asm\x01\x00\x00\x00" {
        return false;
    }
    let mut pos = 8usize;
    while pos < wasm_bytes.len() {
        let sec_id = wasm_bytes[pos];
        pos += 1;
        let Some(sec_len) = read_uleb_u32(wasm_bytes, &mut pos) else {
            return false;
        };
        let Some(sec_end) = pos.checked_add(sec_len as usize) else {
            return false;
        };
        if sec_end > wasm_bytes.len() {
            return false;
        }

        if sec_id == 0 {
            let mut cs = pos;
            if let Some(name) = read_wasm_str(wasm_bytes, &mut cs)
                && name == KW_STACK_SWITCH_CUSTOM_SECTION
            {
                return true;
            }
        } else if sec_id == 7 {
            // Export section: check for function export `"kw_vcpu_cont_run"` (kind 0x00).
            let mut es = pos;
            if let Some(count) = read_uleb_u32(wasm_bytes, &mut es) {
                for _ in 0..count {
                    let Some(name) = read_wasm_str(wasm_bytes, &mut es) else {
                        break;
                    };
                    let Some(&kind) = wasm_bytes.get(es) else {
                        break;
                    };
                    es += 1;
                    if read_uleb_u32(wasm_bytes, &mut es).is_none() {
                        break;
                    }
                    if kind == 0x00 && name == KW_VCPU_CONT_RUN_EXPORT {
                        return true;
                    }
                }
            }
        }

        pos = sec_end;
    }
    false
}

/// Recommended per-continuation Wasm stack limit (bytes).
///
/// Linux `arch/wasm` keeps its kernel C stack in linear memory (`__stack_pointer`),
/// so Wasm continuation frames stay shallow (`64 KiB` matches `vm.rs`).
pub const CONTINUATION_MAX_WASM_STACK_BYTES: usize = 64 * 1024;

/// Recommended native continuation stack size (bytes) for pooled Wasmtime stacks.
#[inline]
pub const fn recommended_continuation_stack_size() -> usize {
    #[cfg(debug_assertions)]
    {
        512 * 1024
    }
    #[cfg(not(debug_assertions))]
    {
        128 * 1024
    }
}

/// Configure a stock Wasmtime 52.0.1 [`Config`] (and optional [`PoolingAllocationConfig`])
/// for dual-path Wasm 3.0 stack switching.
///
/// - Always sets `config.compiler_inlining(Inlining::No)` (required by stock Wasmtime 52.0.1
///   stack switching AND prevents ~9.1 GiB Cranelift IR buffering on ~19k-function kernels).
/// - On supported targets (`cfg(all(unix, target_arch = "x86_64", feature = "wasm-stack-switching"))`),
///   enables `config.wasm_stack_switching(true)`, right-sizes `max_wasm_stack` /
///   `async_stack_size`, and right-sizes `pooling` for `max_tasks` pooled continuation stacks
///   plus the 3 tables (`__indirect_function_table`, `$cont_slots`, `$idle_pool`) and 2
///   memories (`env.memory`, `$kw_cont_keys`) needed by `vmlinux32-cont.wasm`.
/// - On unsupported targets (`aarch64`, Windows, or non-feature builds), leaves
///   `wasm_stack_switching` disabled so `Engine::new(config)` succeeds cleanly and returns
///   [`StackSwitchMode::HostTaskFiberFallback`].
pub fn configure_stack_switching_engine(
    config: &mut Config,
    pooling: Option<&mut PoolingAllocationConfig>,
    max_tasks: u32,
) -> StackSwitchMode {
    // Stock Wasmtime 52.0.1 stack switching requires `Inlining::No`, which also matches
    // `unkernel`'s mandatory compile-RAM setting.
    config.compiler_inlining(Inlining::No);
    config.max_wasm_stack(CONTINUATION_MAX_WASM_STACK_BYTES);

    let clamped_tasks = max_tasks.clamp(16, MAX_CONTINUATION_SLOTS);

    #[cfg(all(unix, target_arch = "x86_64", feature = "wasm-stack-switching"))]
    {
        // Stock Wasmtime 52.0.1 stack switching depends on function-references and exceptions
        // (both enabled via `wasmtime/gc` + `wasmtime/gc-null` in `wasm-os`).
        config.wasm_function_references(true);
        config.wasm_exceptions(true);
        config.wasm_stack_switching(true);
        config.async_stack_size(recommended_continuation_stack_size());
        if let Some(pool) = pooling {
            pool.total_stacks(clamped_tasks)
                .async_stack_keep_resident(16 * 1024)
                .max_tables_per_module(WRAPPED_KERNEL_TABLES_PER_MODULE)
                .max_memories_per_module(WRAPPED_KERNEL_MEMORIES_PER_MODULE)
                .table_elements(WRAPPED_KERNEL_MIN_TABLE_ELEMENTS);
        }
        StackSwitchMode::NativeWasmContinuations
    }

    #[cfg(not(all(unix, target_arch = "x86_64", feature = "wasm-stack-switching")))]
    {
        if let Some(pool) = pooling {
            pool.total_stacks(clamped_tasks)
                .async_stack_keep_resident(16 * 1024);
        }
        StackSwitchMode::HostTaskFiberFallback
    }
}

// ---------------------------------------------------------------------------
// Zero `sync_task_async` Invariant (`SingleStoreVcpuInvariant`)
// ---------------------------------------------------------------------------

/// Violation of the single-`Store` per-vCPU invariant in [`StackSwitchMode::NativeWasmContinuations`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SingleStoreInvariantError {
    MultipleStoresOnVcpu { stores: usize },
    MultipleInstancesOnVcpu { instances: usize },
    MultipleIndirectTablesOnVcpu { tables: usize },
    UnexpectedSyncTaskAsyncCall { calls: u64 },
}

impl fmt::Display for SingleStoreInvariantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultipleStoresOnVcpu { stores } => write!(
                f,
                "native continuation vCPU must own exactly 1 Store, observed {stores}"
            ),
            Self::MultipleInstancesOnVcpu { instances } => write!(
                f,
                "native continuation vCPU must own exactly 1 Instance, observed {instances}"
            ),
            Self::MultipleIndirectTablesOnVcpu { tables } => write!(
                f,
                "native continuation vCPU must own exactly 1 __indirect_function_table, observed {tables}"
            ),
            Self::UnexpectedSyncTaskAsyncCall { calls } => write!(
                f,
                "native continuation vCPU must perform 0 sync_task_async calls (shared table), observed {calls}"
            ),
        }
    }
}

impl std::error::Error for SingleStoreInvariantError {}

/// Documents and verifies the **Zero `sync_task_async` Invariant** of single-`Store`
/// per-vCPU Wasm 3.0 continuations:
///
/// Because all `N` Linux tasks on a vCPU execute inside the SAME `Store`, SAME `Instance`,
/// and SAME `__indirect_function_table`:
/// - Installing a freshly JIT-compiled guest block (`kw_host_jit_compile`) writes its
///   `funcref` into `__indirect_function_table` **once** (`O(1)`).
/// - Every task on that vCPU immediately observes the installed JIT entry on its next
///   `call_indirect` without ever cloning a `Store` or invoking `sync_task_async`
///   (eliminating `O(N × M)` JIT module instantiation and `N × 500–800 KiB` `VMContext`
///   dirty RAM).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SingleStoreVcpuInvariant {
    pub vcpu_id: u32,
    pub mode: StackSwitchMode,
    pub active_tasks: u32,
    pub stores_on_vcpu: usize,
    pub instances_on_vcpu: usize,
    pub indirect_tables_on_vcpu: usize,
    pub jit_blocks_installed: u32,
    pub sync_task_async_calls: u64,
}

impl SingleStoreVcpuInvariant {
    /// Construct a valid native-continuation vCPU snapshot (1 Store, 1 Instance,
    /// 1 `__indirect_function_table`, 0 `sync_task_async` calls regardless of `N` tasks
    /// or `M` installed JIT blocks).
    pub const fn native_vcpu(vcpu_id: u32, active_tasks: u32, jit_blocks_installed: u32) -> Self {
        Self {
            vcpu_id,
            mode: StackSwitchMode::NativeWasmContinuations,
            active_tasks,
            stores_on_vcpu: 1,
            instances_on_vcpu: 1,
            indirect_tables_on_vcpu: 1,
            jit_blocks_installed,
            sync_task_async_calls: 0,
        }
    }

    /// Estimate `VMContext` dirty RAM saved compared to multi-`Store` `TaskFiber` mode
    /// (assuming conservative `512 KiB` per extra `Store` `VMContext` + `VMFuncRef` table).
    pub const fn estimated_vmcontext_bytes_saved(&self) -> u64 {
        if !self.mode.is_native_continuations() || self.active_tasks <= 1 {
            return 0;
        }
        (self.active_tasks as u64 - 1) * (512 * 1024)
    }

    /// Estimate eliminated `O(N × M)` cross-`Store` JIT module instantiations.
    pub const fn estimated_eliminated_jit_syncs(&self) -> u64 {
        if !self.mode.is_native_continuations() || self.active_tasks <= 1 {
            return 0;
        }
        (self.active_tasks as u64 - 1) * (self.jit_blocks_installed as u64)
    }

    /// Verify all single-`Store` invariants when running in [`StackSwitchMode::NativeWasmContinuations`].
    pub fn verify(&self) -> Result<(), SingleStoreInvariantError> {
        if !self.mode.is_native_continuations() {
            return Ok(());
        }
        if self.stores_on_vcpu != 1 {
            return Err(SingleStoreInvariantError::MultipleStoresOnVcpu {
                stores: self.stores_on_vcpu,
            });
        }
        if self.instances_on_vcpu != 1 {
            return Err(SingleStoreInvariantError::MultipleInstancesOnVcpu {
                instances: self.instances_on_vcpu,
            });
        }
        if self.indirect_tables_on_vcpu != 1 {
            return Err(SingleStoreInvariantError::MultipleIndirectTablesOnVcpu {
                tables: self.indirect_tables_on_vcpu,
            });
        }
        if self.sync_task_async_calls != 0 {
            return Err(SingleStoreInvariantError::UnexpectedSyncTaskAsyncCall {
                calls: self.sync_task_async_calls,
            });
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// SMP User-Boundary Cross-vCPU Migration Contract
// ---------------------------------------------------------------------------

/// Safe cross-vCPU handoff token for a Linux task parked at a clean user-mode boundary
/// (`kw_user_resume` / `kw_park_user`, empty kernel continuation stack).
///
/// ## Why this contract exists
/// In [`StackSwitchMode::NativeWasmContinuations`], a suspended Wasm 3.0 continuation
/// `(ref $sym_cont)` lives inside one vCPU's `$cont_slots` table (`Store`-local, `!Send`).
/// Therefore:
/// 1. Any task with live kernel frames on its continuation stack MUST stay pinned to its
///    owning vCPU (`ARCH_TASKS_STAY_ON_CPU`).
/// 2. At a clean user-mode boundary (`kw_user_resume`), all architectural state resides in
///    guest linear-memory `pt_regs` and the continuation stack is semantically empty.
/// 3. Before migrating the task to another vCPU, the source vCPU drops its local slot via
///    `kw_cont_drop_task(task_ptr)` (clearing `$cont_slots[slot]` to `ref.null` and
///    optionally recycling the warm empty stack into the source vCPU's LIFO pool) and
///    emits this `Send + Sync` [`UserBoundaryContinuationSlot`] token.
/// 4. The destination vCPU validates the token through
///    [`SmpContinuationMigrationContract::accept_migration`] and launches the task on its own
///    single `Instance` as a fresh entry (`is_new = 1` -> `ret_from_fork` -> `kw_user_resume`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserBoundaryContinuationSlot {
    /// Guest `struct task_struct *` address (must be non-zero).
    pub task_ptr: u64,
    /// Guest `struct pt_regs *` address in shared linear memory (`env.memory`).
    pub pt_regs_addr: u64,
    /// Originating vCPU index that owned and cleared the continuation slot.
    pub source_vcpu: u32,
    /// Monotonic migration generation preventing stale/duplicate handoffs.
    pub generation: u64,
    /// Must be `true`: task is at `kw_user_resume` with an empty continuation stack.
    pub user_boundary_clean: bool,
    /// Must be `true`: source vCPU already invoked `kw_cont_drop_task(task_ptr)`.
    pub cont_slot_cleared: bool,
}

impl UserBoundaryContinuationSlot {
    /// Validate local structural preconditions before attempting cross-vCPU transfer.
    pub fn validate(&self) -> Result<(), MigrationViolation> {
        if self.task_ptr == 0 {
            return Err(MigrationViolation::NullTaskPointer);
        }
        if !self.user_boundary_clean {
            return Err(MigrationViolation::DirtyContinuationStack {
                task_ptr: self.task_ptr,
                source_vcpu: self.source_vcpu,
            });
        }
        if !self.cont_slot_cleared {
            return Err(MigrationViolation::SourceContinuationSlotNotCleared {
                task_ptr: self.task_ptr,
                source_vcpu: self.source_vcpu,
            });
        }
        Ok(())
    }
}

/// Typed violation returned by [`SmpContinuationMigrationContract`] when a cross-vCPU
/// migration would violate Wasm 3.0 single-`Store` continuation safety.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationViolation {
    NullTaskPointer,
    InvalidVcpuId { vcpu_id: u32, num_vcpus: u32 },
    DirtyContinuationStack { task_ptr: u64, source_vcpu: u32 },
    SourceContinuationSlotNotCleared { task_ptr: u64, source_vcpu: u32 },
    OwnershipMismatch { task_ptr: u64, expected_vcpu: u32, actual_vcpu: u32 },
    NoPendingHandoff { task_ptr: u64 },
    StaleGeneration { task_ptr: u64, expected: u64, got: u64 },
}

impl fmt::Display for MigrationViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NullTaskPointer => write!(f, "cannot migrate null task_struct pointer"),
            Self::InvalidVcpuId { vcpu_id, num_vcpus } => {
                write!(f, "vCPU {vcpu_id} out of range (num_vcpus={num_vcpus})")
            }
            Self::DirtyContinuationStack {
                task_ptr,
                source_vcpu,
            } => write!(
                f,
                "task {task_ptr:#x} on vCPU {source_vcpu} has a non-empty continuation stack (must stay pinned until kw_user_resume)"
            ),
            Self::SourceContinuationSlotNotCleared {
                task_ptr,
                source_vcpu,
            } => write!(
                f,
                "task {task_ptr:#x} continuation slot on source vCPU {source_vcpu} was not cleared via kw_cont_drop_task"
            ),
            Self::OwnershipMismatch {
                task_ptr,
                expected_vcpu,
                actual_vcpu,
            } => write!(
                f,
                "task {task_ptr:#x} is owned by vCPU {expected_vcpu}, not vCPU {actual_vcpu}"
            ),
            Self::NoPendingHandoff { task_ptr } => {
                write!(f, "no pending user-boundary migration handoff for task {task_ptr:#x}")
            }
            Self::StaleGeneration {
                task_ptr,
                expected,
                got,
            } => write!(
                f,
                "stale migration generation for task {task_ptr:#x}: expected {expected}, got {got}"
            ),
        }
    }
}

impl std::error::Error for MigrationViolation {}

/// Telemetry snapshot for [`SmpContinuationMigrationContract`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SmpMigrationStats {
    pub migrations_prepared: u64,
    pub migrations_completed: u64,
    pub migrations_rejected_dirty_stack: u64,
    pub migrations_rejected_unclear_slot: u64,
    pub same_vcpu_noops: u64,
    pub tasks_dropped: u64,
}

#[derive(Debug, Clone, Copy)]
struct TaskOwnershipRecord {
    owner_vcpu: u32,
    generation: u64,
    pending_handoff: Option<UserBoundaryContinuationSlot>,
}

/// Thread-safe (`Send + Sync`) coordinator enforcing the user-boundary SMP cross-vCPU
/// migration contract for single-`Store` per-vCPU Wasm 3.0 continuations.
#[derive(Debug)]
pub struct SmpContinuationMigrationContract {
    num_vcpus: u32,
    tasks: Mutex<HashMap<u64, TaskOwnershipRecord>>,
    migrations_prepared: AtomicU64,
    migrations_completed: AtomicU64,
    migrations_rejected_dirty_stack: AtomicU64,
    migrations_rejected_unclear_slot: AtomicU64,
    same_vcpu_noops: AtomicU64,
    tasks_dropped: AtomicU64,
}

impl SmpContinuationMigrationContract {
    /// Construct a new SMP migration contract coordinator for `num_vcpus` (`>= 1`).
    pub fn new(num_vcpus: u32) -> Self {
        Self {
            num_vcpus: num_vcpus.max(1),
            tasks: Mutex::new(HashMap::new()),
            migrations_prepared: AtomicU64::new(0),
            migrations_completed: AtomicU64::new(0),
            migrations_rejected_dirty_stack: AtomicU64::new(0),
            migrations_rejected_unclear_slot: AtomicU64::new(0),
            same_vcpu_noops: AtomicU64::new(0),
            tasks_dropped: AtomicU64::new(0),
        }
    }

    #[inline]
    pub const fn num_vcpus(&self) -> u32 {
        self.num_vcpus
    }

    fn check_vcpu(&self, vcpu_id: u32) -> Result<(), MigrationViolation> {
        if vcpu_id >= self.num_vcpus {
            return Err(MigrationViolation::InvalidVcpuId {
                vcpu_id,
                num_vcpus: self.num_vcpus,
            });
        }
        Ok(())
    }

    /// Register a newly forked/created task on `owner_vcpu`.
    pub fn register_task(&self, task_ptr: u64, owner_vcpu: u32) -> Result<(), MigrationViolation> {
        if task_ptr == 0 {
            return Err(MigrationViolation::NullTaskPointer);
        }
        self.check_vcpu(owner_vcpu)?;
        let mut map = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        map.insert(
            task_ptr,
            TaskOwnershipRecord {
                owner_vcpu,
                generation: 0,
                pending_handoff: None,
            },
        );
        Ok(())
    }

    /// Query which vCPU currently owns `task_ptr`.
    pub fn owner_vcpu(&self, task_ptr: u64) -> Option<u32> {
        let map = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        map.get(&task_ptr).map(|r| r.owner_vcpu)
    }

    /// Prepare a clean user-boundary cross-vCPU migration handoff on `source_vcpu`.
    ///
    /// Enforces:
    /// - `user_boundary_clean == true` (empty continuation stack at `kw_user_resume`).
    /// - `cont_slot_cleared == true` (`kw_cont_drop_task(task_ptr)` already ran on `source_vcpu`).
    /// - `source_vcpu` is the task's current owner.
    pub fn prepare_user_boundary_migration(
        &self,
        task_ptr: u64,
        pt_regs_addr: u64,
        source_vcpu: u32,
        user_boundary_clean: bool,
        cont_slot_cleared: bool,
    ) -> Result<UserBoundaryContinuationSlot, MigrationViolation> {
        if task_ptr == 0 {
            return Err(MigrationViolation::NullTaskPointer);
        }
        self.check_vcpu(source_vcpu)?;
        if !user_boundary_clean {
            self.migrations_rejected_dirty_stack
                .fetch_add(1, Ordering::Relaxed);
            return Err(MigrationViolation::DirtyContinuationStack {
                task_ptr,
                source_vcpu,
            });
        }
        if !cont_slot_cleared {
            self.migrations_rejected_unclear_slot
                .fetch_add(1, Ordering::Relaxed);
            return Err(MigrationViolation::SourceContinuationSlotNotCleared {
                task_ptr,
                source_vcpu,
            });
        }

        let mut map = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        let rec = map.entry(task_ptr).or_insert(TaskOwnershipRecord {
            owner_vcpu: source_vcpu,
            generation: 0,
            pending_handoff: None,
        });
        if rec.owner_vcpu != source_vcpu {
            return Err(MigrationViolation::OwnershipMismatch {
                task_ptr,
                expected_vcpu: rec.owner_vcpu,
                actual_vcpu: source_vcpu,
            });
        }
        rec.generation = rec.generation.saturating_add(1);
        let slot = UserBoundaryContinuationSlot {
            task_ptr,
            pt_regs_addr,
            source_vcpu,
            generation: rec.generation,
            user_boundary_clean: true,
            cont_slot_cleared: true,
        };
        rec.pending_handoff = Some(slot);
        self.migrations_prepared.fetch_add(1, Ordering::Relaxed);
        Ok(slot)
    }

    /// Accept a [`UserBoundaryContinuationSlot`] handoff on `target_vcpu`.
    ///
    /// Returns `true` when `target_vcpu` must launch the task on a fresh/recycled
    /// continuation (`is_new = 1` -> `ret_from_fork` / `kw_user_resume`), or `false`
    /// if `target_vcpu == slot.source_vcpu` (same-vCPU noop).
    pub fn accept_migration(
        &self,
        slot: UserBoundaryContinuationSlot,
        target_vcpu: u32,
    ) -> Result<bool, MigrationViolation> {
        self.check_vcpu(target_vcpu)?;
        if let Err(err) = slot.validate() {
            match err {
                MigrationViolation::DirtyContinuationStack { .. } => {
                    self.migrations_rejected_dirty_stack
                        .fetch_add(1, Ordering::Relaxed);
                }
                MigrationViolation::SourceContinuationSlotNotCleared { .. } => {
                    self.migrations_rejected_unclear_slot
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            return Err(err);
        }

        let mut map = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        let Some(rec) = map.get_mut(&slot.task_ptr) else {
            return Err(MigrationViolation::NoPendingHandoff {
                task_ptr: slot.task_ptr,
            });
        };
        let Some(pending) = rec.pending_handoff else {
            return Err(MigrationViolation::NoPendingHandoff {
                task_ptr: slot.task_ptr,
            });
        };
        if pending.generation != slot.generation {
            return Err(MigrationViolation::StaleGeneration {
                task_ptr: slot.task_ptr,
                expected: pending.generation,
                got: slot.generation,
            });
        }
        if rec.owner_vcpu != slot.source_vcpu {
            return Err(MigrationViolation::OwnershipMismatch {
                task_ptr: slot.task_ptr,
                expected_vcpu: rec.owner_vcpu,
                actual_vcpu: slot.source_vcpu,
            });
        }

        rec.pending_handoff = None;
        if target_vcpu == slot.source_vcpu {
            self.same_vcpu_noops.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        rec.owner_vcpu = target_vcpu;
        self.migrations_completed.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    /// Record permanent task teardown (`prev_dead == 1` or `release_task`).
    pub fn unregister_task(&self, task_ptr: u64) {
        let mut map = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        if map.remove(&task_ptr).is_some() {
            self.tasks_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Snapshot cumulative SMP migration contract telemetry.
    pub fn stats(&self) -> SmpMigrationStats {
        SmpMigrationStats {
            migrations_prepared: self.migrations_prepared.load(Ordering::Relaxed),
            migrations_completed: self.migrations_completed.load(Ordering::Relaxed),
            migrations_rejected_dirty_stack: self
                .migrations_rejected_dirty_stack
                .load(Ordering::Relaxed),
            migrations_rejected_unclear_slot: self
                .migrations_rejected_unclear_slot
                .load(Ordering::Relaxed),
            same_vcpu_noops: self.same_vcpu_noops.load(Ordering::Relaxed),
            tasks_dropped: self.tasks_dropped.load(Ordering::Relaxed),
        }
    }
}

/// Compile-time assertions guaranteeing [`UserBoundaryContinuationSlot`] and
/// [`SmpContinuationMigrationContract`] are safely `Send + Sync` across SMP vCPU threads.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<UserBoundaryContinuationSlot>();
    assert_send_sync::<SmpContinuationMigrationContract>();
};

#[cfg(test)]
mod tests {
    use super::*;

    fn push_uleb(buf: &mut Vec<u8>, mut v: u32) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            buf.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn push_section(buf: &mut Vec<u8>, id: u8, payload: &[u8]) {
        buf.push(id);
        push_uleb(buf, payload.len() as u32);
        buf.extend_from_slice(payload);
    }

    fn build_minimal_module(with_export: bool, with_marker: bool) -> Vec<u8> {
        let mut out = b"\0asm\x01\x00\x00\x00".to_vec();
        // Type section: 1 type `() -> ()`
        push_section(&mut out, 1, &[1, 0x60, 0, 0]);
        // Function section: 1 func of type 0
        push_section(&mut out, 3, &[1, 0]);
        if with_export {
            let mut ex = Vec::new();
            push_uleb(&mut ex, 1);
            push_uleb(&mut ex, KW_VCPU_CONT_RUN_EXPORT.len() as u32);
            ex.extend_from_slice(KW_VCPU_CONT_RUN_EXPORT.as_bytes());
            ex.push(0x00); // func
            push_uleb(&mut ex, 0);
            push_section(&mut out, 7, &ex);
        }
        // Code section: empty body
        push_section(&mut out, 10, &[1, 2, 0, 0x0b]);
        if with_marker {
            let mut cs = Vec::new();
            push_uleb(&mut cs, KW_STACK_SWITCH_CUSTOM_SECTION.len() as u32);
            cs.extend_from_slice(KW_STACK_SWITCH_CUSTOM_SECTION.as_bytes());
            cs.extend_from_slice(&KW_STACK_SWITCH_MAGIC);
            cs.push(KW_STACK_SWITCH_FORMAT_VERSION);
            cs.push(
                KW_SS_FLAG_HAS_STACK_DROP
                    | KW_SS_FLAG_HAS_RESUME
                    | KW_SS_FLAG_HAS_SYMMETRIC_SWITCH
                    | KW_SS_FLAG_HAS_LIFO_RECYCLE_POOL,
            );
            cs.extend_from_slice(&(MAX_CONTINUATION_SLOTS as u16).to_le_bytes());
            cs.extend_from_slice(&68u32.to_le_bytes());
            cs.extend_from_slice(&2u32.to_le_bytes());
            push_section(&mut out, 0, &cs);
        }
        out
    }

    #[test]
    fn platform_detection_matches_cfg_and_mode_selection() {
        let expected = cfg!(all(
            unix,
            target_arch = "x86_64",
            feature = "wasm-stack-switching"
        ));
        assert_eq!(detect_stack_switch_support(), expected);

        let wrapped = build_minimal_module(true, true);
        let unwrapped = build_minimal_module(false, false);

        assert_eq!(
            select_stack_switch_mode_with_support(true, &wrapped, None),
            StackSwitchMode::NativeWasmContinuations
        );
        assert_eq!(
            select_stack_switch_mode_with_support(false, &wrapped, None),
            StackSwitchMode::HostTaskFiberFallback
        );
        assert_eq!(
            select_stack_switch_mode_with_support(true, &unwrapped, None),
            StackSwitchMode::HostTaskFiberFallback
        );
        assert_eq!(
            select_stack_switch_mode_with_support(true, &wrapped, Some("0")),
            StackSwitchMode::HostTaskFiberFallback
        );
        assert_eq!(
            select_stack_switch_mode_with_support(true, &wrapped, Some("fiber")),
            StackSwitchMode::HostTaskFiberFallback
        );
        assert_eq!(
            select_stack_switch_mode_with_support(true, &wrapped, Some("auto")),
            StackSwitchMode::NativeWasmContinuations
        );
    }

    #[test]
    fn marker_and_export_detection_handles_all_cases_without_panicking() {
        let export_only = build_minimal_module(true, false);
        let marker_only = build_minimal_module(false, true);
        let both = build_minimal_module(true, true);
        let plain = build_minimal_module(false, false);

        assert!(is_continuation_wrapped_module(&export_only));
        assert!(is_continuation_wrapped_module(&marker_only));
        assert!(is_continuation_wrapped_module(&both));
        assert!(!is_continuation_wrapped_module(&plain));

        let meta = parse_stack_switch_metadata(&both).expect("valid KWSS marker");
        assert_eq!(meta.format_version, KW_STACK_SWITCH_FORMAT_VERSION);
        assert_eq!(meta.cont_table_size, MAX_CONTINUATION_SLOTS as u16);
        assert_eq!(meta.orig_imp_funcs, 68);
        assert_eq!(meta.eliminated_imports, 2);
        assert!(meta.has_stack_drop());
        assert!(meta.has_resume());
        assert!(meta.has_symmetric_switch());
        assert!(meta.has_lifo_recycle_pool());
        assert!(!meta.has_secondary_entry());

        // Malformed/truncated inputs must return false/None cleanly.
        for bad in [&b""[..], b"\0asm", b"\0asm\x01\x00\x00\x00\x07\xff\xff\xff\xff\xff"] {
            assert!(!is_continuation_wrapped_module(bad));
            assert!(parse_stack_switch_metadata(bad).is_none());
        }
    }

    #[test]
    fn configure_stack_switching_engine_builds_valid_stock_wasmtime_engine() {
        let mut cfg = Config::new();
        let mut pool = PoolingAllocationConfig::new();
        let mode = configure_stack_switching_engine(&mut cfg, Some(&mut pool), 256);
        assert_eq!(
            mode,
            if detect_stack_switch_support() {
                StackSwitchMode::NativeWasmContinuations
            } else {
                StackSwitchMode::HostTaskFiberFallback
            }
        );
        // Stock Wasmtime Engine::new must succeed cleanly on every platform (arm64/x64/Win).
        let engine = wasmtime::Engine::new(&cfg).expect("stock Wasmtime Engine::new must succeed");
        drop(engine);
    }

    #[test]
    fn zero_sync_task_async_invariant_enforced_for_single_store_vcpu() {
        let ok = SingleStoreVcpuInvariant::native_vcpu(0, 256, 4096);
        assert!(ok.verify().is_ok());
        assert_eq!(ok.estimated_vmcontext_bytes_saved(), 255 * 512 * 1024);
        assert_eq!(ok.estimated_eliminated_jit_syncs(), 255 * 4096);

        let mut bad_stores = ok;
        bad_stores.stores_on_vcpu = 2;
        assert_eq!(
            bad_stores.verify(),
            Err(SingleStoreInvariantError::MultipleStoresOnVcpu { stores: 2 })
        );

        let mut bad_sync = ok;
        bad_sync.sync_task_async_calls = 1;
        assert_eq!(
            bad_sync.verify(),
            Err(SingleStoreInvariantError::UnexpectedSyncTaskAsyncCall { calls: 1 })
        );

        let mut fallback = bad_sync;
        fallback.mode = StackSwitchMode::HostTaskFiberFallback;
        assert!(fallback.verify().is_ok());
        assert_eq!(fallback.estimated_vmcontext_bytes_saved(), 0);
        assert_eq!(fallback.estimated_eliminated_jit_syncs(), 0);
    }

    #[test]
    fn smp_continuation_migration_contract_enforces_clean_user_boundary() {
        let contract = SmpContinuationMigrationContract::new(4);
        let task = 0x1000_2000u64;
        let pt_regs = 0x1000_3f00u64;
        contract.register_task(task, 0).unwrap();
        assert_eq!(contract.owner_vcpu(task), Some(0));

        // 1. Dirty continuation stack MUST be rejected (task pinned via ARCH_TASKS_STAY_ON_CPU).
        assert_eq!(
            contract.prepare_user_boundary_migration(task, pt_regs, 0, false, true),
            Err(MigrationViolation::DirtyContinuationStack {
                task_ptr: task,
                source_vcpu: 0,
            })
        );

        // 2. Uncleared source continuation slot MUST be rejected.
        assert_eq!(
            contract.prepare_user_boundary_migration(task, pt_regs, 0, true, false),
            Err(MigrationViolation::SourceContinuationSlotNotCleared {
                task_ptr: task,
                source_vcpu: 0,
            })
        );

        // 3. Clean user-boundary handoff migrates ownership from vCPU 0 -> vCPU 2.
        let slot = contract
            .prepare_user_boundary_migration(task, pt_regs, 0, true, true)
            .expect("clean user boundary handoff must succeed");
        assert_eq!(slot.generation, 1);
        assert_eq!(contract.accept_migration(slot, 2), Ok(true));
        assert_eq!(contract.owner_vcpu(task), Some(2));

        // 4. Replaying an already-accepted handoff token MUST fail.
        assert_eq!(
            contract.accept_migration(slot, 3),
            Err(MigrationViolation::NoPendingHandoff { task_ptr: task })
        );

        // 5. Same-vCPU handoff is a safe noop (returns Ok(false)).
        let slot2 = contract
            .prepare_user_boundary_migration(task, pt_regs, 2, true, true)
            .unwrap();
        assert_eq!(contract.accept_migration(slot2, 2), Ok(false));

        // 6. Unregister task cleans up ownership record.
        contract.unregister_task(task);
        assert_eq!(contract.owner_vcpu(task), None);

        let stats = contract.stats();
        assert_eq!(stats.migrations_prepared, 2);
        assert_eq!(stats.migrations_completed, 1);
        assert_eq!(stats.migrations_rejected_dirty_stack, 1);
        assert_eq!(stats.migrations_rejected_unclear_slot, 1);
        assert_eq!(stats.same_vcpu_noops, 1);
        assert_eq!(stats.tasks_dropped, 1);
    }
}
