//! Core Wasmtime 52 `SharedMemory` Linux micro-VM host (`unkernel` ABI):
//! cooperative multi-`Store` task switching, WASI p1 shims, block devices, atomic IRQ
//! delivery, `vsock`, `9P2000.L` VFS mounts, `kwbox cmd` host commands, SLiRP NAT, and
//! Cranelift guest JIT.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::future::Future;
use std::hash::{BuildHasherDefault, Hasher};
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nanocell_engine::{NetworkPolicy, SharedVfs};
use wasmtime::{
    Caller, Config, Engine, Global, Inlining, Instance, InstancePre, Linker, MemoryType, Module,
    OptLevel, Result, SharedMemory, Store, StoreLimits, StoreLimitsBuilder, UpdateDeadline, Val,
    WasmBacktraceDetails, bail, format_err,
};

use crate::config::JitStatsSnapshot;
use crate::wasm_os::accel::{self, AccelHost, HostExtHandler, KwDaxInfo, KwElfNotifyEvent};
use crate::wasm_os::aot_pack::{self, BuildIdAotRegistry, LoadedAotPack};
use crate::wasm_os::artifacts::{self, ResolvedArtifacts};
use crate::wasm_os::cmd_bridge::{CmdBridgeServer, PostCommandHook};
use crate::wasm_os::dax_ro::{
    self, DaxConfig, DaxFileId, DaxRoSharedMap, DaxRoSharedRegion, DaxStatsSnapshot,
    DaxWindowManager,
};
use crate::wasm_os::disk::{BlockDevice, IoRingBlockAdapter, IoRingBlockStats};
use crate::wasm_os::fs9p::VfsP9Server;
use crate::wasm_os::hw_mmu::{self, HwMmuAperture, Mem0Backing};
use crate::wasm_os::io_ring::{
    self, IO_RING_MAX_BATCH, IRQ_IO_RING_BIT, IoRingNetBackend, RegisteredIoRing,
};
use crate::wasm_os::jit::{
    self, JitBudget, MAX_JIT_MODULE_BYTES, SharedJitState, TaskJitState, merge_jit_snapshots,
};
use crate::wasm_os::kernel_wait::ATOMIC_WAIT_IMPORT_MODULE;
use crate::wasm_os::kwtty::{KwttyExecOptions, KwttyExecResult, exec_subprocess};
use crate::wasm_os::mem_pressure::{
    HostMemoryProbe, LimitSource, MemProfile, MemoryPressureCoordinator, MemoryProbe,
    PressureLevel, STAGE_GUEST_RECLAIM, ShedderId, global_memory_coordinator,
};
use crate::wasm_os::net::SlirpNetStack;
use crate::wasm_os::snapshot::{SNAPSHOT_CHUNK_SIZE, VmSnapshot, capture_sparse_memory};
use crate::wasm_os::stack_switch::{
    self, MigrationViolation, SingleStoreVcpuInvariant, SmpContinuationMigrationContract,
    StackSwitchMode, UserBoundaryContinuationSlot,
};
use crate::wasm_os::sync_util::{fill_random_strict, lock_or_recover, read_or_recover, write_or_recover};
use crate::wasm_os::task_sched::{
    FastSwitchDecision, InlineSwitchGlobals, MAX_INLINE_SWITCH_GLOBALS, ResumeMsg,
    TaskStorePool, TaskStorePoolConfig, TlsSwitchGuard, ZstFastReturnFuture, ZstYieldFuture,
    with_tls_switch_slot,
};
use crate::wasm_os::vcpu_pool::{self, AtomicWaiter, VcpuJoinHandle, VcpuThreadPool};
use crate::wasm_os::vm_pool::{self, CowBackingImage, PooledVm};
use crate::wasm_os::vsock::{IoRingVsockAdapter, IoRingVsockStats, VSOCK_HEADER_SIZE, VsockHost};

// WASI p1 errno codes
const ESUCCESS: i32 = 0;
const EAGAIN: i32 = 6;
const EBADF: i32 = 8;
const EFAULT: i32 = 21;
const EINVAL: i32 = 28;
const WASI_EIO: i32 = 29;
const EMFILE: i32 = 33;
const ENOENT: i32 = 44;
const ENOTDIR: i32 = 54;
const EROFS: i32 = 69;

const EVENTTYPE_CLOCK: u8 = 0;
const EVENTTYPE_FD_READ: u8 = 1;
const EVENTTYPE_FD_WRITE: u8 = 2;
const SUBCLOCK_ABSTIME: u16 = 1;

const FILETYPE_CHARACTER_DEVICE: u8 = 2;
const FILETYPE_DIRECTORY: u8 = 3;
const FILETYPE_REGULAR_FILE: u8 = 4;

// Linux errno values returned from driver calls
const EIO: i32 = 5;
const ENODEV: i32 = 19;
const EINVAL_LINUX: i32 = 22;
const EROFS_LINUX: i32 = 30;
const EOPNOTSUPP: i32 = 95;

// Block driver ops
const OP_READ: u32 = 0;
const OP_WRITE: u32 = 1;
const OP_FLUSH: u32 = 2;
const OP_DISCARD: u32 = 3;
const OP_WRITE_ZEROES: u32 = 4;
const REQ_SEGS: usize = 32;

pub(crate) const MAX_VCPUS: u32 = 16;
pub(crate) const MIN_MEMORY_MIB: u32 = 48;
pub(crate) const MAX_MEMORY_MIB: u32 = 2048;

const MAX_IO_BYTES: usize = 16 << 20;
const MAX_IOVECS: usize = 1024;
const MAX_PACKET_BYTES: usize = 65_560;
const MAX_HOST_WORKERS: usize = 1024;
const MAX_IO_SCRATCH_CAP: usize = 128 * 1024;

thread_local! {
    static IO_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn with_io_scratch<R>(len: usize, f: impl FnOnce(&mut [u8]) -> R) -> R {
    IO_SCRATCH.with(|cell| {
        if let Ok(mut buf) = cell.try_borrow_mut() {
            if buf.len() < len {
                buf.resize(len, 0);
            }
            let result = f(&mut buf[..len]);
            if buf.capacity() > MAX_IO_SCRATCH_CAP {
                buf.truncate(MAX_IO_SCRATCH_CAP);
                buf.shrink_to(MAX_IO_SCRATCH_CAP);
            }
            result
        } else {
            let mut fallback = vec![0u8; len];
            f(&mut fallback)
        }
    })
}

const IRQ_NET_BIT: u32 = 1 << 2;
const IRQ_VSOCK_BIT: u32 = 1 << 6;
const IRQ_SNAPSHOT_BIT: u32 = 1 << 8;
const IRQ_DROP_CACHES_BIT: u32 = 1 << 11;

const NO_WAIT: u64 = u64::MAX;

/// Entry-mode constants for `stack-switch-wrap.mjs`'s exported `kw_vcpu_cont_run(mode, arg)`.
const KW_CONT_ENTRY_START: i32 = 0;
const KW_CONT_ENTRY_RESUME: i32 = 2;
const KW_CONT_ENTRY_SECONDARY_ENTRY: i32 = 3;

/// Select the effective [`StackSwitchMode`] for a VM from host support, module exports,
/// optional raw `.wasm` bytes (checked via [`stack_switch::is_continuation_wrapped_module`]),
/// and optional `NANOCELL_OS_STACK_SWITCH` override (`auto|1|0|fiber`).
pub(crate) fn select_vm_stack_switch_mode_with_support(
    host_supported: bool,
    module_has_cont_export: bool,
    raw_wasm_bytes: Option<&[u8]>,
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
    let wrapped = module_has_cont_export
        || raw_wasm_bytes.is_some_and(stack_switch::is_continuation_wrapped_module);
    if host_supported && wrapped {
        StackSwitchMode::NativeWasmContinuations
    } else {
        StackSwitchMode::HostTaskFiberFallback
    }
}

/// Detect the effective [`StackSwitchMode`] for a compiled kernel [`Module`] (and optional
/// raw `.wasm` bytes) using the current host's capabilities and `NANOCELL_OS_STACK_SWITCH`.
pub(crate) fn select_vm_stack_switch_mode(
    module: &Module,
    raw_wasm_bytes: Option<&[u8]>,
) -> StackSwitchMode {
    let env_override = std::env::var(stack_switch::ENV_STACK_SWITCH).ok();
    let has_export = module
        .get_export(stack_switch::KW_VCPU_CONT_RUN_EXPORT)
        .is_some();
    select_vm_stack_switch_mode_with_support(
        stack_switch::detect_stack_switch_support(),
        has_export,
        raw_wasm_bytes,
        env_override.as_deref(),
    )
}

/// Adaptive hot-spin window in `wait_irq_word`: when an IRQ arrived within `IRQ_HOT_WINDOW_NS`,
/// spin briefly up to `IRQ_ADAPTIVE_SPIN_NS` before parking in `__ulock_wait`/`SYS_futex`.
/// Eliminates OS thread sleep/wakeup tail spikes on interactive `kwtty`/`vsock` round-trips
/// while burning 0% CPU when idle (`> 2 ms` since last IRQ).
const IRQ_HOT_WINDOW_NS: u64 = 2_000_000; // 2 ms
const IRQ_ADAPTIVE_SPIN_NS: u64 = 200_000; // 200 us

/// Process-wide reusable vCPU OS thread pool auto-sized by [`MemoryPressureCoordinator`].
///
/// Tight-RAM `256/512 MiB` containers automatically cap OS thread stacks to `512 KiB` and
/// bound idle workers; standard hosts retain warm P-core interactive vCPU threads across VM
/// `stop()`/`Drop` so consecutive boots skip `pthread_create` + `munmap`.
pub(crate) fn global_vcpu_pool() -> &'static Arc<VcpuThreadPool> {
    static POOL: OnceLock<Arc<VcpuThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let coordinator = MemoryPressureCoordinator::from_env();
        let mut cfg = vm_pool::vcpu_pool_config_for_pressure(&coordinator);
        if let Ok(raw) = std::env::var(vcpu_pool::ENV_VCPU_POOL_MAX_IDLE)
            && let Ok(parsed) = raw.trim().parse::<usize>()
        {
            cfg.max_idle_threads = parsed.min(64);
            cfg.min_idle_threads = cfg.min_idle_threads.min(cfg.max_idle_threads);
        }
        Arc::new(VcpuThreadPool::new(cfg))
    })
}

pub(crate) fn base_vm_config() -> Config {
    let mut cfg = Config::new();
    cfg.wasm_threads(true);
    cfg.shared_memory(true);
    cfg.wasm_multi_memory(true);
    cfg.wasm_simd(true);
    cfg.wasm_relaxed_simd(true);
    cfg.wasm_tail_call(true);
    cfg.wasm_wide_arithmetic(true);
    cfg.wasm_branch_hinting(true);
    cfg.epoch_interruption(true);
    // Disable lazy table initialization so indirect calls (`call_indirect` / JIT chaining)
    // avoid per-call null-init branches.
    cfg.table_lazy_init(false);
    // Avoid per-module `.eh_frame` registration lock overhead and address-map bloat across
    // hundreds of JIT-compiled modules (Wasmtime requires native unwind info on Windows).
    #[cfg(not(windows))]
    cfg.native_unwind_info(false);
    cfg.wasm_backtrace_max_frames(None);
    cfg.wasm_backtrace_details(WasmBacktraceDetails::Disable);
    cfg.generate_address_map(false);
    // The Linux kernel keeps its C stack in linear memory, so Wasm fiber stacks stay shallow.
    // Release builds use 256 KiB fiber / 64 KiB Wasm stack (8x smaller than Wasmtime's 2 MiB
    // default while leaving safe headroom for Cranelift inside `kw_host_jit_compile`); debug
    // builds keep 1 MiB fiber stacks because unoptimized Cranelift frames are ~4x larger.
    #[cfg(all(unix, target_arch = "x86_64", feature = "wasm-stack-switching"))]
    {
        let _ = stack_switch::configure_stack_switching_engine(
            &mut cfg,
            None,
            stack_switch::MAX_CONTINUATION_SLOTS,
        );
    }
    cfg.max_wasm_stack(64 * 1024);
    #[cfg(not(debug_assertions))]
    cfg.async_stack_size(256 * 1024);
    #[cfg(debug_assertions)]
    cfg.async_stack_size(1024 * 1024);
    // SharedMemory is fixed-size (min == max); keep the base pointer immobile.
    // Disable Cranelift cross-function inlining (`Inlining::No`): `unkernel.wasm` is already
    // LLVM `-O2` + `wasm-opt` inlined, and `Inlining::Yes` buffers CLIF IR for all ~19k kernel
    // functions simultaneously (~9.1 GiB peak RSS vs ~300–450 MiB with `Inlining::No` and 2.15x
    // smaller `.cwasm` output).
    cfg.memory_may_move(false);
    cfg.compiler_inlining(Inlining::No);
    // SAFETY: Valid Cranelift throughput flags (no Spectre speculation barriers on bounds
    // checks; skip PACIASP/AUTIASP on aarch64 hot JIT leaves).
    unsafe {
        cfg.cranelift_flag_set("enable_heap_access_spectre_mitigation", "false");
        cfg.cranelift_flag_set("enable_table_access_spectre_mitigation", "false");
        #[cfg(target_arch = "aarch64")]
        cfg.cranelift_flag_set("sign_return_address", "false");
    }
    cfg
}

/// Dedicated multi-core Cranelift engine used only on cold `.cwasm` AOT kernel compilation.
pub(crate) fn cold_compile_engine() -> Result<Engine> {
    let mut cfg = base_vm_config();
    cfg.parallel_compilation(true);
    cfg.cranelift_opt_level(OptLevel::Speed);
    Engine::new(&cfg)
}

/// Default concurrent-VM headroom passed to [`artifacts::apply_pooling_allocation_config`]
/// (16 gives generous core-instance / table / fiber slots on 4+ GiB hosts while still capping
/// tightly on `<= 1 GiB` containers and auto-falling back to `OnDemand` below `384 MiB`).
const DEFAULT_POOLING_MAX_CONCURRENT_VMS: usize = 16;

fn detect_vm_host_memory_bytes() -> Option<u64> {
    let snap = HostMemoryProbe::from_env().sample();
    match snap.source {
        LimitSource::EnvOverride => (snap.limit_bytes > 0).then_some(snap.limit_bytes),
        LimitSource::CgroupV2Max | LimitSource::CgroupV2High | LimitSource::CgroupV1 => {
            if snap.limit_bytes == 0 {
                None
            } else if snap.host_available_bytes > 0 {
                Some(snap.limit_bytes.min(snap.host_available_bytes))
            } else {
                Some(snap.limit_bytes)
            }
        }
        LimitSource::HostPhysical => {
            if snap.host_available_bytes > 0 {
                Some(snap.host_available_bytes)
            } else if snap.limit_bytes > 0 {
                Some(snap.limit_bytes)
            } else {
                None
            }
        }
        LimitSource::FallbackDefault => None,
    }
}

/// Construct a Wasmtime 52 [`Engine`] for `wasm-os` micro-VMs, automatically wiring
/// [`artifacts::apply_pooling_allocation_config`] (respecting `NANOCELL_OS_POOLING` and
/// auto-falling back cleanly to `OnDemand` on `< 384 MiB` containers or restricted VA limits).
///
/// Returns `(engine, pooling_enabled)`.
pub(crate) fn build_vm_engine_for_memory(
    host_mem_bytes: Option<u64>,
    max_concurrent_vms: usize,
) -> Result<(Engine, bool)> {
    let mut cfg = base_vm_config();
    cfg.parallel_compilation(false);
    cfg.cranelift_opt_level(OptLevel::Speed);
    if let Some(mut pool) =
        artifacts::build_pooling_allocation_config(host_mem_bytes, max_concurrent_vms)
    {
        // `unkernel.wasm` exports ~19.8k functions, so its Wasmtime `VMContext` + `VMFuncRef`
        // layout (~500–800 KiB) exceeds the generic 256 KiB default; `max_core_instance_size`
        // in Wasmtime 52 is purely a per-module validation ceiling (0 extra VA reserved).
        pool.max_core_instance_size(2 * 1024 * 1024);
        #[cfg(all(unix, target_arch = "x86_64", feature = "wasm-stack-switching"))]
        {
            pool.max_tables_per_module(stack_switch::WRAPPED_KERNEL_TABLES_PER_MODULE)
                .max_memories_per_module(stack_switch::WRAPPED_KERNEL_MEMORIES_PER_MODULE)
                .table_elements(stack_switch::WRAPPED_KERNEL_MIN_TABLE_ELEMENTS);
        }
        cfg.async_stack_size(artifacts::pooling_async_stack_size(host_mem_bytes));
        cfg.allocation_strategy(wasmtime::InstanceAllocationStrategy::Pooling(pool));
        if let Ok(engine) = Engine::new(&cfg) {
            return Ok((engine, true));
        }
        // Safe automatic fallback to `OnDemand` if virtual address reservations fail
        // (e.g., strict `RLIMIT_AS` containers).
        let mut fallback = base_vm_config();
        fallback.parallel_compilation(false);
        fallback.cranelift_opt_level(OptLevel::Speed);
        let engine = Engine::new(&fallback)
            .map_err(|e| format_err!("failed to initialize Wasmtime engine: {e}"))?;
        return Ok((engine, false));
    }
    let engine = Engine::new(&cfg)
        .map_err(|e| format_err!("failed to initialize Wasmtime engine: {e}"))?;
    Ok((engine, false))
}

fn shared_engine_slot() -> &'static std::result::Result<(Engine, bool), String> {
    static ENGINE: OnceLock<std::result::Result<(Engine, bool), String>> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let max_vms = std::env::var("NANOCELL_OS_MAX_CONCURRENT_VMS")
            .ok()
            .and_then(|raw| raw.trim().parse::<usize>().ok())
            .map(|n| n.clamp(1, 64))
            .unwrap_or(DEFAULT_POOLING_MAX_CONCURRENT_VMS);
        build_vm_engine_for_memory(detect_vm_host_memory_bytes(), max_vms)
            .map_err(|e| e.to_string())
    })
}

/// Process-wide Wasmtime 52 [`Engine`] configured for `unkernel` shared-memory micro-VMs.
///
/// Uses `parallel_compilation(false)` so warm boots and single-function guest JIT compilations
/// never spawn a permanent global `rayon` thread pool, enables stock `PoolingAllocationConfig`
/// when RAM is `>= 384 MiB` (respecting `NANOCELL_OS_POOLING`), and retains `OptLevel::Speed`
/// (backtracking regalloc) for optimal ARM64-to-x86_64 guest JIT codegen.
pub(crate) fn shared_engine() -> Result<Engine> {
    shared_engine_slot()
        .as_ref()
        .map(|(engine, _)| engine.clone())
        .map_err(|e| format_err!("{e}"))
}

/// Returns `true` when the process-wide [`shared_engine`] was initialized with stock Wasmtime
/// `PoolingAllocationConfig`.
#[allow(dead_code)]
pub(crate) fn shared_engine_uses_pooling() -> bool {
    shared_engine_slot()
        .as_ref()
        .is_ok_and(|(_, pooling)| *pooling)
}

fn guest_range(memory: usize, addr: u64, len: u64, limit: usize) -> Option<Range<usize>> {
    let start = usize::try_from(addr).ok()?;
    let len = usize::try_from(len).ok()?;
    let end = start.checked_add(len)?;
    (len <= limit && end <= memory).then_some(start..end)
}

fn block_result(result: std::io::Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(e) if e.kind() == std::io::ErrorKind::StorageFull => -28, // ENOSPC
        Err(_) => -EIO,
    }
}

#[derive(Clone, Copy)]
enum GlobalKind {
    I32,
    I64,
    F32,
    F64,
}

impl GlobalKind {
    #[inline]
    fn from_val_type(vt: &wasmtime::ValType) -> Option<Self> {
        match vt {
            wasmtime::ValType::I32 => Some(Self::I32),
            wasmtime::ValType::I64 => Some(Self::I64),
            wasmtime::ValType::F32 => Some(Self::F32),
            wasmtime::ValType::F64 => Some(Self::F64),
            _ => None,
        }
    }

    #[inline]
    fn encode(v: Val) -> u64 {
        match v {
            Val::I32(x) => x as u32 as u64,
            Val::I64(x) => x as u64,
            Val::F32(x) => u64::from(x),
            Val::F64(x) => x,
            _ => 0,
        }
    }

    #[inline]
    fn decode(self, bits: u64) -> Val {
        match self {
            Self::I32 => Val::I32(bits as u32 as i32),
            Self::I64 => Val::I64(bits as i64),
            Self::F32 => Val::F32(bits as u32),
            Self::F64 => Val::F64(bits),
        }
    }
}

#[derive(Clone, Copy)]
enum GlobalVal {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
}

impl GlobalVal {
    fn from_wasm(v: Val) -> Self {
        match v {
            Val::I32(x) => Self::I32(x),
            Val::I64(x) => Self::I64(x),
            Val::F32(x) => Self::F32(x),
            Val::F64(x) => Self::F64(x),
            _ => Self::I32(0),
        }
    }

    fn to_wasm(self) -> Val {
        match self {
            Self::I32(x) => Val::I32(x),
            Self::I64(x) => Val::I64(x),
            Self::F32(x) => Val::F32(x),
            Self::F64(x) => Val::F64(x),
        }
    }
}

const MAX_INLINE_GLOBALS: usize = 16;

#[cfg(test)]
#[allow(clippy::large_enum_variant)]
enum CpuGlobals {
    Inline([GlobalVal; MAX_INLINE_GLOBALS], usize),
    Heap(Vec<GlobalVal>),
}

#[cfg(test)]
impl CpuGlobals {
    #[inline]
    fn as_slice(&self) -> &[GlobalVal] {
        match self {
            Self::Inline(arr, len) => &arr[..*len],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

// Rare overflow storage when a synthetic Wasm module exports more than
// `MAX_INLINE_SWITCH_GLOBALS` (8) mutable globals; untouched on real `unkernel.wasm` kernels.
thread_local! {
    static OVERFLOW_SWITCH_GLOBALS: RefCell<Option<Vec<GlobalVal>>> = const { RefCell::new(None) };
}

#[allow(clippy::large_enum_variant)]
enum GlobalHandles {
    Inline([Option<(Global, GlobalKind)>; MAX_INLINE_GLOBALS], usize),
    Heap(Vec<(Global, GlobalKind)>),
}

impl GlobalHandles {
    fn from_instance_cached(
        inst: &Instance,
        store: &mut Store<TaskStore>,
        cached_names: &OnceLock<Vec<String>>,
    ) -> Result<Self> {
        if let Some(names) = cached_names.get() {
            let mut inline = [None; MAX_INLINE_GLOBALS];
            let mut count = 0usize;
            let mut heap: Option<Vec<(Global, GlobalKind)>> = None;
            for name in names {
                if let Some(g) = inst.get_global(&mut *store, name) {
                    let ty = g.ty(&*store);
                    if matches!(ty.mutability(), wasmtime::Mutability::Var)
                        && let Some(kind) = GlobalKind::from_val_type(ty.content())
                    {
                        if let Some(vec) = heap.as_mut() {
                            vec.push((g, kind));
                        } else if count < MAX_INLINE_GLOBALS {
                            inline[count] = Some((g, kind));
                            count += 1;
                        } else {
                            let mut vec = Vec::with_capacity(names.len());
                            vec.extend(inline.into_iter().flatten());
                            vec.push((g, kind));
                            heap = Some(vec);
                        }
                    }
                }
            }
            return if let Some(vec) = heap {
                Ok(Self::Heap(vec))
            } else if count == 0 {
                bail!("wasm kernel exports no mutable globals for task switching");
            } else {
                Ok(Self::Inline(inline, count))
            };
        }

        let exported: Vec<(String, Global)> = inst
            .exports(&mut *store)
            .filter_map(|e| {
                let name = e.name().to_string();
                e.into_global().map(|g| (name, g))
            })
            .collect();
        let mut names = Vec::new();
        let mut inline = [None; MAX_INLINE_GLOBALS];
        let mut count = 0usize;
        let mut heap: Option<Vec<(Global, GlobalKind)>> = None;
        for (name, g) in exported {
            let ty = g.ty(&*store);
            if matches!(ty.mutability(), wasmtime::Mutability::Var)
                && let Some(kind) = GlobalKind::from_val_type(ty.content())
            {
                names.push(name);
                if let Some(vec) = heap.as_mut() {
                    vec.push((g, kind));
                } else if count < MAX_INLINE_GLOBALS {
                    inline[count] = Some((g, kind));
                    count += 1;
                } else {
                    let mut vec = Vec::with_capacity(MAX_INLINE_GLOBALS + 4);
                    vec.extend(inline.into_iter().flatten());
                    vec.push((g, kind));
                    heap = Some(vec);
                }
            }
        }
        let _ = cached_names.set(names);
        if let Some(vec) = heap {
            Ok(Self::Heap(vec))
        } else if count == 0 {
            bail!("wasm kernel exports no mutable globals for task switching");
        } else {
            Ok(Self::Inline(inline, count))
        }
    }

    #[cfg(test)]
    fn from_instance(inst: &Instance, store: &mut Store<TaskStore>) -> Result<Self> {
        let scratch = OnceLock::new();
        Self::from_instance_cached(inst, store, &scratch)
    }

    #[inline]
    fn get_typed(&self, idx: usize) -> Option<(Global, GlobalKind)> {
        match self {
            Self::Inline(arr, count) => (idx < *count).then(|| arr[idx]).flatten(),
            Self::Heap(v) => v.get(idx).copied(),
        }
    }

    /// Save all mutable kernel globals into a zero-allocation `InlineSwitchGlobals` snapshot
    /// (falling back to TLS overflow only for synthetic modules with `> 8` mutable globals).
    #[inline]
    fn save_inline(&self, caller: &Caller<'_, TaskStore>) -> InlineSwitchGlobals {
        match self {
            Self::Inline(arr, count) if *count <= MAX_INLINE_SWITCH_GLOBALS => {
                let mut values = [0u64; MAX_INLINE_SWITCH_GLOBALS];
                for (slot, entry) in values[..*count].iter_mut().zip(&arr[..*count]) {
                    // `get_numeric` invokes Wasmtime's internal `_ty` lookup once instead of twice.
                    *slot = match entry.and_then(|(g, _)| g.get_numeric(caller)) {
                        Some(v) => GlobalKind::encode(v),
                        None => 0,
                    };
                }
                InlineSwitchGlobals {
                    values,
                    len: *count as u8,
                }
            }
            Self::Inline(arr, count) => {
                let mut values = Vec::with_capacity(*count);
                for entry in &arr[..*count] {
                    values.push(match entry.and_then(|(g, _)| g.get_numeric(caller)) {
                        Some(v) => GlobalVal::from_wasm(v),
                        None => GlobalVal::I32(0),
                    });
                }
                OVERFLOW_SWITCH_GLOBALS.with(|cell| *cell.borrow_mut() = Some(values));
                InlineSwitchGlobals {
                    values: [0; MAX_INLINE_SWITCH_GLOBALS],
                    len: u8::MAX,
                }
            }
            Self::Heap(globals) => {
                let mut values = Vec::with_capacity(globals.len());
                for &(g, _) in globals {
                    values.push(match g.get_numeric(caller) {
                        Some(v) => GlobalVal::from_wasm(v),
                        None => GlobalVal::I32(0),
                    });
                }
                OVERFLOW_SWITCH_GLOBALS.with(|cell| *cell.borrow_mut() = Some(values));
                InlineSwitchGlobals {
                    values: [0; MAX_INLINE_SWITCH_GLOBALS],
                    len: u8::MAX,
                }
            }
        }
    }

    #[inline]
    fn restore_inline_caller(caller: &mut Caller<'_, TaskStore>, g: InlineSwitchGlobals) {
        if g.len == u8::MAX {
            if let Some(vals) = OVERFLOW_SWITCH_GLOBALS.with(|cell| cell.borrow_mut().take()) {
                for (idx, val) in vals.into_iter().enumerate() {
                    let Some((handle, _)) =
                        caller.data().globals.as_ref().and_then(|h| h.get_typed(idx))
                    else {
                        break;
                    };
                    let _ = handle.set(&mut *caller, val.to_wasm());
                }
            }
            return;
        }
        for (idx, &bits) in g.as_slice().iter().enumerate() {
            let Some((handle, kind)) =
                caller.data().globals.as_ref().and_then(|h| h.get_typed(idx))
            else {
                break;
            };
            let _ = handle.set(&mut *caller, kind.decode(bits));
        }
    }

    #[inline]
    fn restore_inline_store(store: &mut Store<TaskStore>, g: InlineSwitchGlobals) {
        if g.len == u8::MAX {
            if let Some(vals) = OVERFLOW_SWITCH_GLOBALS.with(|cell| cell.borrow_mut().take()) {
                for (idx, val) in vals.into_iter().enumerate() {
                    let Some((handle, _)) =
                        store.data().globals.as_ref().and_then(|h| h.get_typed(idx))
                    else {
                        break;
                    };
                    let _ = handle.set(&mut *store, val.to_wasm());
                }
            }
            return;
        }
        for (idx, &bits) in g.as_slice().iter().enumerate() {
            let Some((handle, kind)) =
                store.data().globals.as_ref().and_then(|h| h.get_typed(idx))
            else {
                break;
            };
            let _ = handle.set(&mut *store, kind.decode(bits));
        }
    }

    #[cfg(test)]
    #[inline]
    fn restore_store(store: &mut Store<TaskStore>, g: CpuGlobals) {
        for (idx, &val) in g.as_slice().iter().enumerate() {
            let Some((handle, _)) = store.data().globals.as_ref().and_then(|h| h.get_typed(idx))
            else {
                break;
            };
            let _ = handle.set(&mut *store, val.to_wasm());
        }
    }
}

/// Zero-sized (`size_of == 0`) immediate exit future for `wasm_switch_to` when the VM has exited
/// (`Box::new` performs zero global allocator calls).
struct ZstVmExitedFuture;

impl Future for ZstVmExitedFuture {
    type Output = Result<i64>;

    #[inline]
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(Err(format_err!("vm_exited")))
    }
}

/// Zero-sized (`size_of == 0`) immediate termination future for `wasm_switch_to` when `prev_dead != 0`.
struct ZstTaskDeadFuture;

impl Future for ZstTaskDeadFuture {
    type Output = Result<i64>;

    #[inline]
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(Err(format_err!("task_dead")))
    }
}

/// Zero-sized (`size_of == 0`) fast-return future for `wasm_switch_to` self-switches (`prev == next`),
/// backed by `task_sched::ZstFastReturnFuture`.
struct ZstSelfSwitchFuture;

impl Future for ZstSelfSwitchFuture {
    type Output = Result<i64>;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut inner = ZstFastReturnFuture;
        match Pin::new(&mut inner).poll(cx) {
            Poll::Ready(Some(prev)) => Poll::Ready(Ok(prev)),
            Poll::Ready(None) => Poll::Ready(Err(format_err!("task_dead"))),
            Poll::Pending => Poll::Pending,
        }
    }
}

type ColdJitSyncFuture<'a> = Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

enum CooperativeYieldState<'a> {
    Yielding {
        caller: Caller<'a, TaskStore>,
        yield_fut: ZstYieldFuture,
    },
    ColdJitSync {
        sync_fut: ColdJitSyncFuture<'a>,
        prev_task: i64,
    },
    Done,
}

/// Compact cooperative yield state machine backed by zero-sized `task_sched::ZstYieldFuture`.
///
/// Separates the hot cooperative yield path from the cold JIT-sync future so normal context
/// switches never embed or allocate `sync_task_async` when `TaskJitSyncTracker::needs_sync` is
/// `false`.
struct CooperativeYieldFuture<'a> {
    state: CooperativeYieldState<'a>,
}

impl<'a> Future for CooperativeYieldFuture<'a> {
    type Output = Result<i64>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                CooperativeYieldState::Yielding { yield_fut, .. } => {
                    match Pin::new(yield_fut).poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(opt_msg) => {
                            let CooperativeYieldState::Yielding { mut caller, .. } =
                                std::mem::replace(&mut this.state, CooperativeYieldState::Done)
                            else {
                                unreachable!()
                            };
                            let Some(msg) = opt_msg else {
                                return Poll::Ready(Err(format_err!("task_dead")));
                            };
                            if caller.data().vm.exited.load(Ordering::Acquire) {
                                return Poll::Ready(Err(format_err!("vm_exited")));
                            }
                            GlobalHandles::restore_inline_caller(&mut caller, msg.globals);
                            let (needs_jit_sync, cpu_id) = {
                                let data = caller.data();
                                let cpu_id = data.cpu_id;
                                // Zero `sync_task_async` invariant: native Wasm 3.0 continuations
                                // share a single `Store` + single `__indirect_function_table` per
                                // vCPU, so cross-`Store` JIT sync is bypassed completely.
                                let needs = !data.vm.stack_switch_mode.is_native_continuations()
                                    && data.jit.table.is_some()
                                    && data.vm.cpus[cpu_id].jit.needs_sync(&data.jit);
                                (needs, cpu_id)
                            };
                            if !needs_jit_sync {
                                return Poll::Ready(Ok(msg.prev_task));
                            }
                            let sync_fut: ColdJitSyncFuture<'a> = Box::pin(async move {
                                let vm = Arc::clone(&caller.data().vm);
                                vm.sync_task_async_calls.fetch_add(1, Ordering::Relaxed);
                                let guest_va =
                                    vm.cpus[cpu_id].hw_mmu.as_ref().map(|m| m.guest_va());
                                let mut task_jit = std::mem::take(&mut caller.data_mut().jit);
                                let sync_res = vm.cpus[cpu_id]
                                    .jit
                                    .sync_task_async(
                                        &mut caller,
                                        &vm.memory,
                                        guest_va,
                                        &mut task_jit,
                                    )
                                    .await;
                                caller.data_mut().jit = task_jit;
                                sync_res
                            });
                            this.state = CooperativeYieldState::ColdJitSync {
                                sync_fut,
                                prev_task: msg.prev_task,
                            };
                        }
                    }
                }
                CooperativeYieldState::ColdJitSync {
                    sync_fut,
                    prev_task,
                } => match sync_fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(())) => {
                        let ret = *prev_task;
                        this.state = CooperativeYieldState::Done;
                        return Poll::Ready(Ok(ret));
                    }
                    Poll::Ready(Err(err)) => {
                        this.state = CooperativeYieldState::Done;
                        return Poll::Ready(Err(err));
                    }
                },
                CooperativeYieldState::Done => {
                    return Poll::Ready(Err(format_err!("task_dead")));
                }
            }
        }
    }
}

struct CpuSwitchScopeGuard {
    _tls: TlsSwitchGuard,
}

impl CpuSwitchScopeGuard {
    fn enter() -> Self {
        OVERFLOW_SWITCH_GLOBALS.with(|cell| *cell.borrow_mut() = None);
        Self {
            _tls: TlsSwitchGuard::enter(),
        }
    }
}

impl Drop for CpuSwitchScopeGuard {
    fn drop(&mut self) {
        OVERFLOW_SWITCH_GLOBALS.with(|cell| *cell.borrow_mut() = None);
    }
}

struct ReusableTaskStore {
    store: Store<TaskStore>,
    ret_from_fork: wasmtime::TypedFunc<(i64, i64), ()>,
}

type TaskFiber = Pin<Box<dyn Future<Output = (Option<ReusableTaskStore>, Result<()>)>>>;

struct OpenInitrdFile {
    data: Arc<Vec<u8>>,
    pos: usize,
}

#[repr(align(128))]
struct Vcpu {
    started: AtomicBool,
    jit: SharedJitState,
    hw_mmu: Option<HwMmuAperture>,
    wait_addr: AtomicU64,
    /// `true` while this vCPU is parked inside native [`AtomicWaiter`] (`__ulock_wait` /
    /// `SYS_futex` / striped fallback) rather than Wasmtime's `SharedMemory` waiter table.
    wait_native: AtomicBool,
    last_monotonic_ns: AtomicU64,
    stores_created: AtomicUsize,
}


mod host_ext;
#[allow(unused_imports)]
pub(crate) use host_ext::HostExtStatsSnapshot;
#[allow(unused_imports)]
use host_ext::*;

struct VmState {
    engine: Engine,
    module: Module,
    stack_switch_mode: StackSwitchMode,
    single_store_cont_active: AtomicBool,
    sync_task_async_calls: AtomicU64,
    #[allow(dead_code)]
    smp_migration_contract: Arc<SmpContinuationMigrationContract>,
    instance_pre: OnceLock<InstancePre<TaskStore>>,
    mutable_global_names: OnceLock<Vec<String>>,
    /// Declared BEFORE `memory` so `DaxWindowManager::drop` restores `PROT_NONE` slots
    /// while `SharedMemory` is still mapped and alive.
    dax: VmDaxState,
    memory: SharedMemory,
    memory_bytes: usize,
    mem0_backing: Option<Arc<Mem0Backing>>,
    mem0_file_backed_cow: AtomicBool,
    /// True when the loaded kernel is a UP module without `__wasm_init_memory_flag`,
    /// whose active data segments and `(start $__wasm_init_memory)` unconditionally
    /// re-initialize `[0.._end)` on every new task `Store` instantiation.
    up_unguarded_init: bool,
    up_mem_initialized: AtomicBool,
    up_reinit_lock: RwLock<()>,
    boot_instant: Instant,
    monotonic_offset_ns: AtomicU64,
    last_irq_ns: AtomicU64,
    irq_spin_hits: AtomicU64,
    irq_sleep_waits: AtomicU64,
    discard_ops: AtomicU64,
    reclaimed_guest_bytes: AtomicU64,
    args: Vec<Vec<u8>>,
    initrd: Arc<Vec<u8>>,
    disks: Vec<Arc<dyn BlockDevice>>,
    irq_addr: AtomicUsize,
    kernel_end: AtomicUsize,
    fingerprint: Mutex<String>,
    jit_budget: Arc<Mutex<JitBudget>>,
    cpus: Vec<Vcpu>,
    open_files: Mutex<HashMap<u32, OpenInitrdFile>>,
    accel: AccelHost,
    host_ext_cfg: HostExtConfig,
    io_rings: Mutex<HashMap<u32, RegisteredIoRing>>,
    io_ring_blk: IoRingBlockAdapter,
    io_ring_vsock: OnceLock<IoRingVsockAdapter>,
    io_ring_kicks: AtomicU64,
    io_ring_irqs_raised: AtomicU64,
    io_ring_net_drained: AtomicU64,
    elf_buildid: ElfBuildIdState,
    vsock: OnceLock<Arc<VsockHost>>,
    net: OnceLock<Arc<SlirpNetStack>>,
    snapshot_waiter: Mutex<Option<mpsc::SyncSender<Result<VmSnapshot>>>>,
    vcpu_pool: Arc<VcpuThreadPool>,
    vcpu_handles: Mutex<Vec<VcpuJoinHandle<()>>>,
    workers: Mutex<Option<Arc<mpsc::Sender<()>>>>,
    workers_done: Mutex<mpsc::Receiver<()>>,
    exited: AtomicBool,
    stopped: AtomicBool,
}

const INLINE_IOVECS: usize = 16;

#[allow(clippy::large_enum_variant)]
enum IoVecs {
    Inline([Range<usize>; INLINE_IOVECS], usize),
    Heap(Vec<Range<usize>>),
}

impl IoVecs {
    #[inline]
    fn as_slice(&self) -> &[Range<usize>] {
        match self {
            Self::Inline(arr, len) => &arr[..*len],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

struct TaskStore {
    vm: Arc<VmState>,
    cpu_id: usize,
    globals: Option<GlobalHandles>,
    init_flag_val: i64,
    jit: TaskJitState,
    limits: StoreLimits,
}

impl accel::GuestMem for VmState {
    fn mem_len(&self) -> usize {
        self.host_accessible_memory_bytes()
    }

    fn mem_read(&self, addr: usize, dst: &mut [u8]) {
        VmState::mem_read(self, addr, dst);
    }

    fn mem_write(&self, addr: usize, src: &[u8]) {
        VmState::mem_write(self, addr, src);
    }
}

impl HostExtHandler for VmState {
    fn ext_capabilities(&self) -> u64 {
        let mut caps = 0u64;
        if self.host_ext_cfg.io_ring_enabled {
            caps |= accel::KWACCEL_CAP_IO_RING;
        }
        if self.host_ext_cfg.elf_buildid_enabled {
            caps |= accel::KWACCEL_CAP_ELF_BUILDID;
        }
        if self.dax.is_planned() {
            caps |= accel::KWACCEL_CAP_DAX_RO;
        }
        caps
    }

    fn io_ring_register(
        &self,
        ring_id: u32,
        ring_phys: u64,
        ring_bytes: u32,
        _features: u32,
    ) -> std::result::Result<(), i32> {
        if !self.host_ext_cfg.io_ring_enabled {
            return Err(-EOPNOTSUPP);
        }
        let ring_base = usize::try_from(ring_phys).map_err(|_| -io_ring::EFAULT)?;
        let limit = self.host_accessible_memory_bytes();
        let cells = &self.memory.data()[..limit];
        // SAFETY: `cells` is backed by Wasmtime `SharedMemory` (`UnsafeCell<u8>`) strictly
        // below any `PROT_NONE` DAX aperture and accessed via atomic operations only.
        let reg = unsafe {
            RegisteredIoRing::validate_cells(cells, ring_base, ring_bytes as usize)
        }
        .map_err(|e| e.to_neg_errno())?;
        let mut rings = lock_or_recover(&self.io_rings);
        if !rings.contains_key(&ring_id) && rings.len() >= MAX_REGISTERED_IO_RINGS {
            return Err(-28); // -ENOSPC
        }
        rings.insert(ring_id, reg);
        Ok(())
    }

    fn io_ring_kick(&self, ring_id: u32, _flags: u32) -> std::result::Result<u32, i32> {
        if !self.host_ext_cfg.io_ring_enabled {
            return Err(-EOPNOTSUPP);
        }
        let reg = lock_or_recover(&self.io_rings)
            .get(&ring_id)
            .copied()
            .ok_or(-ENODEV)?;
        let limit = self.host_accessible_memory_bytes();
        let cells = &self.memory.data()[..limit];
        // SAFETY: `cells` is backed by `SharedMemory` strictly below any `PROT_NONE` DAX aperture.
        let ring = unsafe { reg.bind_cells(cells) }.map_err(|e| e.to_neg_errno())?;

        self.io_ring_kicks.fetch_add(1, Ordering::Relaxed);
        let report = match ring_id {
            accel::KW_IO_RING_ID_BLOCK => {
                self.io_ring_blk.drain_ring(&ring, IO_RING_MAX_BATCH)
            }
            accel::KW_IO_RING_ID_NET => {
                if let Some(net) = self.net.get() {
                    let adapter = VmNetRingAdapter(net);
                    let rep = ring.drain_net_batch(&adapter, IO_RING_MAX_BATCH);
                    if rep.drained > 0 {
                        self.io_ring_net_drained
                            .fetch_add(u64::from(rep.drained), Ordering::Relaxed);
                    }
                    rep
                } else {
                    ring.drain_mixed_batch::<IoRingBlockAdapter, VmNetRingAdapter<'_>, IoRingVsockAdapter>(
                        None,
                        None,
                        None,
                        IO_RING_MAX_BATCH,
                    )
                }
            }
            accel::KW_IO_RING_ID_VSOCK => {
                if let Some(vsock) = self.io_ring_vsock.get() {
                    vsock.drain_ring(&ring, IO_RING_MAX_BATCH)
                } else {
                    ring.drain_mixed_batch::<IoRingBlockAdapter, VmNetRingAdapter<'_>, IoRingVsockAdapter>(
                        None,
                        None,
                        None,
                        IO_RING_MAX_BATCH,
                    )
                }
            }
            _ => {
                let net_adapter = self.net.get().map(VmNetRingAdapter);
                ring.drain_mixed_batch(
                    Some(&self.io_ring_blk),
                    net_adapter.as_ref(),
                    self.io_ring_vsock.get(),
                    IO_RING_MAX_BATCH,
                )
            }
        };

        if report.need_guest_irq {
            self.io_ring_irqs_raised.fetch_add(1, Ordering::Relaxed);
            self.set_irq_bits(IRQ_IO_RING_BIT);
        }
        Ok(report.drained)
    }

    fn io_ring_unregister(&self, ring_id: u32) -> std::result::Result<(), i32> {
        if !self.host_ext_cfg.io_ring_enabled {
            return Err(-EOPNOTSUPP);
        }
        lock_or_recover(&self.io_rings).remove(&ring_id);
        Ok(())
    }

    fn on_elf_map_notify(&self, ev: &KwElfNotifyEvent) -> std::result::Result<(), i32> {
        if !self.host_ext_cfg.elf_buildid_enabled {
            return Err(-EOPNOTSUPP);
        }
        self.elf_buildid.on_map(&self.engine, ev);
        Ok(())
    }

    fn on_elf_unmap_notify(&self, ev: &KwElfNotifyEvent) -> std::result::Result<(), i32> {
        if !self.host_ext_cfg.elf_buildid_enabled {
            return Err(-EOPNOTSUPP);
        }
        self.elf_buildid.on_unmap(ev);
        Ok(())
    }

    fn dax_info(&self) -> std::result::Result<KwDaxInfo, i32> {
        self.dax.dax_info(&self.memory, self.memory_bytes)
    }

    fn dax_bind_blk(&self, blk_dev: u32) -> std::result::Result<(u32, u64), i32> {
        self.dax.bind_blk(&self.memory, self.memory_bytes, blk_dev)
    }

    fn dax_map(
        &self,
        fd_id: u32,
        slot: u32,
        file_off: u64,
        len: u32,
    ) -> std::result::Result<(u32, u64), i32> {
        self.dax.map(fd_id, slot, file_off, len)
    }

    fn dax_unmap(&self, slot: u32) -> std::result::Result<(), i32> {
        self.dax.unmap(slot)
    }
}

impl VmState {
    fn single_store_vcpu_invariant(&self, cpu_id: usize) -> SingleStoreVcpuInvariant {
        let stores = self
            .cpus
            .get(cpu_id)
            .map_or(0, |c| c.stores_created.load(Ordering::Relaxed))
            .max(usize::from(self.single_store_cont_active.load(Ordering::Acquire)));
        let jit_blocks = self
            .cpus
            .get(cpu_id)
            .map_or(0, |c| c.jit.snapshot().compiled as u32);
        SingleStoreVcpuInvariant {
            vcpu_id: cpu_id as u32,
            mode: self.stack_switch_mode,
            active_tasks: 1,
            stores_on_vcpu: stores,
            instances_on_vcpu: stores,
            indirect_tables_on_vcpu: stores,
            jit_blocks_installed: jit_blocks,
            sync_task_async_calls: self.sync_task_async_calls.load(Ordering::Relaxed),
        }
    }

    #[inline]
    fn host_accessible_memory_bytes(&self) -> usize {
        self.dax.aperture_limit().min(self.memory_bytes)
    }

    fn buffer(&self, addr: u64, len: u64, limit: usize) -> Option<Range<usize>> {
        guest_range(self.host_accessible_memory_bytes(), addr, len, limit)
    }

    fn io_vectors(
        &self,
        table: u64,
        count: u32,
        wide: bool,
        budget: usize,
    ) -> Option<(IoVecs, usize)> {
        let count = count as usize;
        if count > MAX_IOVECS {
            return None;
        }
        let stride = if wide { 16 } else { 8 };
        let table = self.buffer(table, (count * stride) as u64, MAX_IOVECS * stride)?;
        let mut total = 0usize;
        if count <= INLINE_IOVECS {
            let mut inline: [Range<usize>; INLINE_IOVECS] = std::array::from_fn(|_| 0..0);
            for (idx, row) in table.step_by(stride).enumerate() {
                let (addr, len) = if wide {
                    (self.mem_read_u64(row), self.mem_read_u64(row + 8))
                } else {
                    (
                        u64::from(self.mem_read_u32(row)),
                        u64::from(self.mem_read_u32(row + 4)),
                    )
                };
                let range = self.buffer(addr, len, budget.checked_sub(total)?)?;
                total += range.len();
                inline[idx] = range;
            }
            return Some((IoVecs::Inline(inline, count), total));
        }
        let mut vectors = Vec::with_capacity(count);
        for row in table.step_by(stride) {
            let (addr, len) = if wide {
                (self.mem_read_u64(row), self.mem_read_u64(row + 8))
            } else {
                (
                    u64::from(self.mem_read_u32(row)),
                    u64::from(self.mem_read_u32(row + 4)),
                )
            };
            let range = self.buffer(addr, len, budget.checked_sub(total)?)?;
            total += range.len();
            vectors.push(range);
        }
        Some((IoVecs::Heap(vectors), total))
    }

    fn spawn_worker(
        self: &Arc<Self>,
        cpu_id: usize,
        name: String,
        run: impl FnOnce(&Arc<Self>) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        let (worker_permit, spawner_permit) = {
            let workers = lock_or_recover(&self.workers);
            let sender = workers.as_ref().ok_or_else(|| format_err!("vm_exited"))?;
            if Arc::strong_count(sender) > MAX_HOST_WORKERS {
                bail!("guest reached host worker limit ({MAX_HOST_WORKERS})");
            }
            (Arc::clone(sender), Arc::clone(sender))
        };
        let vm = Arc::clone(self);
        let handle = self
            .vcpu_pool
            .spawn_vcpu_named(cpu_id, Some(name), move || {
                struct WorkerExitGuard {
                    vm: Arc<VmState>,
                    _permit: Arc<mpsc::Sender<()>>,
                    completed_cleanly: bool,
                }
                impl Drop for WorkerExitGuard {
                    fn drop(&mut self) {
                        if !self.completed_cleanly && !self.vm.exited.load(Ordering::SeqCst) {
                            self.vm.trigger_exit();
                        }
                    }
                }

                let mut guard = WorkerExitGuard {
                    vm,
                    _permit: worker_permit,
                    completed_cleanly: false,
                };
                let result = run(&guard.vm);
                if !guard.vm.exited.load(Ordering::SeqCst) {
                    let is_task_dead = result
                        .as_ref()
                        .err()
                        .is_some_and(|e| e.root_cause().to_string() == "task_dead");
                    if !is_task_dead {
                        if std::env::var_os("NANOCELL_OS_DEBUG_VM_EXIT").is_some()
                            && let Err(ref err) = result
                        {
                            eprintln!(
                                "[nanocell-os] vCPU {cpu_id} exited with error: {err:#}"
                            );
                        }
                        guard.vm.trigger_exit();
                    }
                }
                guard.completed_cleanly = true;
                drop(guard);
            })
            .map_err(|e| format_err!("failed to dispatch vCPU {cpu_id} on vCPU thread pool: {e}"))?;

        // Record the join handle BEFORE dropping `spawner_permit` so `stop_workers()` is
        // guaranteed to observe and join every spawned vCPU task once `workers_done` closes.
        lock_or_recover(&self.vcpu_handles).push(handle);
        drop(spawner_permit);
        Ok(())
    }

    fn mem_read(&self, addr: usize, dst: &mut [u8]) {
        let len = dst.len();
        let Some(end) = addr.checked_add(len) else {
            return;
        };
        let Some(slice) = self.memory.data().get(addr..end) else {
            return;
        };
        let mut off = 0usize;
        #[cfg(target_has_atomic = "64")]
        {
            while off < len && !(slice[off].get() as usize).is_multiple_of(4) {
                // SAFETY: `slice` is a valid subslice of `SharedMemory::data()` (`UnsafeCell<u8>`).
                dst[off] = unsafe { AtomicU8::from_ptr(slice[off].get()).load(Ordering::Relaxed) };
                off += 1;
            }
            if len - off >= 4 && !(slice[off].get() as usize).is_multiple_of(8) {
                let word_ptr = slice[off..off + 4].as_ptr().cast::<u32>().cast_mut();
                // SAFETY: `word_ptr` is 4-byte aligned and backed by 4 contiguous `UnsafeCell<u8>` slots.
                let word = unsafe { AtomicU32::from_ptr(word_ptr).load(Ordering::Relaxed) };
                dst[off..off + 4].copy_from_slice(&word.to_ne_bytes());
                off += 4;
            }
            while len - off >= 32 {
                let base = slice[off..off + 32].as_ptr().cast::<u64>().cast_mut();
                // SAFETY: `base` is 8-byte aligned and backed by 32 contiguous `UnsafeCell<u8>` slots.
                unsafe {
                    let w0 = AtomicU64::from_ptr(base).load(Ordering::Relaxed);
                    let w1 = AtomicU64::from_ptr(base.add(1)).load(Ordering::Relaxed);
                    let w2 = AtomicU64::from_ptr(base.add(2)).load(Ordering::Relaxed);
                    let w3 = AtomicU64::from_ptr(base.add(3)).load(Ordering::Relaxed);
                    dst[off..off + 8].copy_from_slice(&w0.to_ne_bytes());
                    dst[off + 8..off + 16].copy_from_slice(&w1.to_ne_bytes());
                    dst[off + 16..off + 24].copy_from_slice(&w2.to_ne_bytes());
                    dst[off + 24..off + 32].copy_from_slice(&w3.to_ne_bytes());
                }
                off += 32;
            }
            while len - off >= 8 {
                let word_ptr = slice[off..off + 8].as_ptr().cast::<u64>().cast_mut();
                // SAFETY: `word_ptr` is 8-byte aligned and backed by 8 contiguous `UnsafeCell<u8>` slots.
                let word = unsafe { AtomicU64::from_ptr(word_ptr).load(Ordering::Relaxed) };
                dst[off..off + 8].copy_from_slice(&word.to_ne_bytes());
                off += 8;
            }
            if len - off >= 4 {
                let word_ptr = slice[off..off + 4].as_ptr().cast::<u32>().cast_mut();
                // SAFETY: `word_ptr` is 4-byte aligned and backed by 4 contiguous `UnsafeCell<u8>` slots.
                let word = unsafe { AtomicU32::from_ptr(word_ptr).load(Ordering::Relaxed) };
                dst[off..off + 4].copy_from_slice(&word.to_ne_bytes());
                off += 4;
            }
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            while off < len && !(slice[off].get() as usize).is_multiple_of(4) {
                dst[off] = unsafe { AtomicU8::from_ptr(slice[off].get()).load(Ordering::Relaxed) };
                off += 1;
            }
            while len - off >= 4 {
                let word_ptr = slice[off..off + 4].as_ptr().cast::<u32>().cast_mut();
                let word = unsafe { AtomicU32::from_ptr(word_ptr).load(Ordering::Relaxed) };
                dst[off..off + 4].copy_from_slice(&word.to_ne_bytes());
                off += 4;
            }
        }
        while off < len {
            // SAFETY: `off < slice.len()` and `UnsafeCell<u8>` supports relaxed atomic loads.
            dst[off] = unsafe { AtomicU8::from_ptr(slice[off].get()).load(Ordering::Relaxed) };
            off += 1;
        }
    }

    fn mem_write(&self, addr: usize, src: &[u8]) {
        let len = src.len();
        let Some(end) = addr.checked_add(len) else {
            return;
        };
        let Some(slice) = self.memory.data().get(addr..end) else {
            return;
        };
        let mut off = 0usize;
        #[cfg(target_has_atomic = "64")]
        {
            while off < len && !(slice[off].get() as usize).is_multiple_of(4) {
                // SAFETY: `slice` is a valid subslice of `SharedMemory::data()` (`UnsafeCell<u8>`).
                unsafe {
                    AtomicU8::from_ptr(slice[off].get()).store(src[off], Ordering::Relaxed);
                }
                off += 1;
            }
            if len - off >= 4 && !(slice[off].get() as usize).is_multiple_of(8) {
                let word = u32::from_ne_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
                let word_ptr = slice[off..off + 4].as_ptr().cast::<u32>().cast_mut();
                // SAFETY: `word_ptr` is 4-byte aligned and backed by 4 contiguous `UnsafeCell<u8>` slots.
                unsafe {
                    AtomicU32::from_ptr(word_ptr).store(word, Ordering::Relaxed);
                }
                off += 4;
            }
            while let Some(chunk) = src[off..].first_chunk::<32>() {
                let w0 = u64::from_ne_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
                ]);
                let w1 = u64::from_ne_bytes([
                    chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14],
                    chunk[15],
                ]);
                let w2 = u64::from_ne_bytes([
                    chunk[16], chunk[17], chunk[18], chunk[19], chunk[20], chunk[21], chunk[22],
                    chunk[23],
                ]);
                let w3 = u64::from_ne_bytes([
                    chunk[24], chunk[25], chunk[26], chunk[27], chunk[28], chunk[29], chunk[30],
                    chunk[31],
                ]);
                let base = slice[off..off + 32].as_ptr().cast::<u64>().cast_mut();
                // SAFETY: `base` is 8-byte aligned and backed by 32 contiguous `UnsafeCell<u8>` slots.
                unsafe {
                    AtomicU64::from_ptr(base).store(w0, Ordering::Relaxed);
                    AtomicU64::from_ptr(base.add(1)).store(w1, Ordering::Relaxed);
                    AtomicU64::from_ptr(base.add(2)).store(w2, Ordering::Relaxed);
                    AtomicU64::from_ptr(base.add(3)).store(w3, Ordering::Relaxed);
                }
                off += 32;
            }
            while let Some(chunk) = src[off..].first_chunk::<8>() {
                let word = u64::from_ne_bytes(*chunk);
                let word_ptr = slice[off..off + 8].as_ptr().cast::<u64>().cast_mut();
                // SAFETY: `word_ptr` is 8-byte aligned and backed by 8 contiguous `UnsafeCell<u8>` slots.
                unsafe {
                    AtomicU64::from_ptr(word_ptr).store(word, Ordering::Relaxed);
                }
                off += 8;
            }
            if len - off >= 4 {
                let word = u32::from_ne_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
                let word_ptr = slice[off..off + 4].as_ptr().cast::<u32>().cast_mut();
                // SAFETY: `word_ptr` is 4-byte aligned and backed by 4 contiguous `UnsafeCell<u8>` slots.
                unsafe {
                    AtomicU32::from_ptr(word_ptr).store(word, Ordering::Relaxed);
                }
                off += 4;
            }
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            while off < len && !(slice[off].get() as usize).is_multiple_of(4) {
                unsafe {
                    AtomicU8::from_ptr(slice[off].get()).store(src[off], Ordering::Relaxed);
                }
                off += 1;
            }
            while len - off >= 4 {
                let word = u32::from_ne_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
                let word_ptr = slice[off..off + 4].as_ptr().cast::<u32>().cast_mut();
                unsafe {
                    AtomicU32::from_ptr(word_ptr).store(word, Ordering::Relaxed);
                }
                off += 4;
            }
        }
        while off < len {
            // SAFETY: `off < slice.len()` and `UnsafeCell<u8>` supports relaxed atomic stores.
            unsafe {
                AtomicU8::from_ptr(slice[off].get()).store(src[off], Ordering::Relaxed);
            }
            off += 1;
        }
    }

    fn mem_zero(&self, addr: usize, len: usize) {
        if len == 0 {
            return;
        }
        let Some(end) = addr.checked_add(len) else {
            return;
        };
        let Some(slice) = self.memory.data().get(addr..end) else {
            return;
        };
        let mut off = 0usize;
        #[cfg(target_has_atomic = "64")]
        {
            while off < len && !(slice[off].get() as usize).is_multiple_of(4) {
                unsafe {
                    AtomicU8::from_ptr(slice[off].get()).store(0, Ordering::Relaxed);
                }
                off += 1;
            }
            if len - off >= 4 && !(slice[off].get() as usize).is_multiple_of(8) {
                let word_ptr = slice[off..off + 4].as_ptr().cast::<u32>().cast_mut();
                unsafe {
                    AtomicU32::from_ptr(word_ptr).store(0, Ordering::Relaxed);
                }
                off += 4;
            }
            while len - off >= 32 {
                let base = slice[off..off + 32].as_ptr().cast::<u64>().cast_mut();
                unsafe {
                    AtomicU64::from_ptr(base).store(0, Ordering::Relaxed);
                    AtomicU64::from_ptr(base.add(1)).store(0, Ordering::Relaxed);
                    AtomicU64::from_ptr(base.add(2)).store(0, Ordering::Relaxed);
                    AtomicU64::from_ptr(base.add(3)).store(0, Ordering::Relaxed);
                }
                off += 32;
            }
            while len - off >= 8 {
                let word_ptr = slice[off..off + 8].as_ptr().cast::<u64>().cast_mut();
                unsafe {
                    AtomicU64::from_ptr(word_ptr).store(0, Ordering::Relaxed);
                }
                off += 8;
            }
            if len - off >= 4 {
                let word_ptr = slice[off..off + 4].as_ptr().cast::<u32>().cast_mut();
                unsafe {
                    AtomicU32::from_ptr(word_ptr).store(0, Ordering::Relaxed);
                }
                off += 4;
            }
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            while off < len && !(slice[off].get() as usize).is_multiple_of(4) {
                unsafe {
                    AtomicU8::from_ptr(slice[off].get()).store(0, Ordering::Relaxed);
                }
                off += 1;
            }
            while len - off >= 4 {
                let word_ptr = slice[off..off + 4].as_ptr().cast::<u32>().cast_mut();
                unsafe {
                    AtomicU32::from_ptr(word_ptr).store(0, Ordering::Relaxed);
                }
                off += 4;
            }
        }
        while off < len {
            unsafe {
                AtomicU8::from_ptr(slice[off].get()).store(0, Ordering::Relaxed);
            }
            off += 1;
        }
    }

    fn read_cstr(&self, addr: usize, max_len: usize) -> String {
        if addr == 0 || addr >= self.memory_bytes || max_len == 0 {
            return String::new();
        }
        let take = max_len.min(self.memory_bytes - addr);
        let mut buf = vec![0u8; take];
        self.mem_read(addr, &mut buf);
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    }

    fn mem_read_u16(&self, addr: usize) -> u16 {
        let mut buf = [0u8; 2];
        self.mem_read(addr, &mut buf);
        u16::from_le_bytes(buf)
    }

    fn mem_read_u32(&self, addr: usize) -> u32 {
        let data = self.memory.data();
        if let Some(end) = addr.checked_add(4)
            && end <= data.len()
        {
            let word_ptr = data[addr..end].as_ptr().cast::<u32>().cast_mut();
            if (word_ptr as usize).is_multiple_of(4) {
                // SAFETY: `word_ptr` is 4-byte aligned, backed by 4 contiguous `UnsafeCell<u8>`
                // slots in `SharedMemory`, and supports relaxed 32-bit atomic loads.
                return u32::from_le(unsafe {
                    AtomicU32::from_ptr(word_ptr).load(Ordering::Relaxed)
                });
            }
        }
        let mut buf = [0u8; 4];
        self.mem_read(addr, &mut buf);
        u32::from_le_bytes(buf)
    }

    fn mem_read_u64(&self, addr: usize) -> u64 {
        #[cfg(target_has_atomic = "64")]
        {
            let data = self.memory.data();
            if let Some(end) = addr.checked_add(8)
                && end <= data.len()
            {
                let word_ptr = data[addr..end].as_ptr().cast::<u64>().cast_mut();
                if (word_ptr as usize).is_multiple_of(8) {
                    // SAFETY: `word_ptr` is 8-byte aligned, backed by 8 contiguous `UnsafeCell<u8>`
                    // slots in `SharedMemory`, and supports relaxed 64-bit atomic loads.
                    return u64::from_le(unsafe {
                        AtomicU64::from_ptr(word_ptr).load(Ordering::Relaxed)
                    });
                }
            }
        }
        let mut buf = [0u8; 8];
        self.mem_read(addr, &mut buf);
        u64::from_le_bytes(buf)
    }

    fn mem_write_u32(&self, addr: usize, v: u32) {
        let data = self.memory.data();
        if let Some(end) = addr.checked_add(4)
            && end <= data.len()
        {
            let word_ptr = data[addr..end].as_ptr().cast::<u32>().cast_mut();
            if (word_ptr as usize).is_multiple_of(4) {
                // SAFETY: `word_ptr` is 4-byte aligned, backed by 4 contiguous `UnsafeCell<u8>`
                // slots in `SharedMemory`, and supports relaxed 32-bit atomic stores.
                unsafe {
                    AtomicU32::from_ptr(word_ptr).store(v.to_le(), Ordering::Relaxed);
                }
                return;
            }
        }
        self.mem_write(addr, &v.to_le_bytes());
    }

    fn mem_write_u64(&self, addr: usize, v: u64) {
        #[cfg(target_has_atomic = "64")]
        {
            let data = self.memory.data();
            if let Some(end) = addr.checked_add(8)
                && end <= data.len()
            {
                let word_ptr = data[addr..end].as_ptr().cast::<u64>().cast_mut();
                if (word_ptr as usize).is_multiple_of(8) {
                    // SAFETY: `word_ptr` is 8-byte aligned, backed by 8 contiguous `UnsafeCell<u8>`
                    // slots in `SharedMemory`, and supports relaxed 64-bit atomic stores.
                    unsafe {
                        AtomicU64::from_ptr(word_ptr).store(v.to_le(), Ordering::Relaxed);
                    }
                    return;
                }
            }
        }
        self.mem_write(addr, &v.to_le_bytes());
    }

    #[inline]
    fn monotonic_ns_for_cpu(&self, cpu_id: usize) -> u64 {
        let raw = self
            .monotonic_offset_ns
            .load(Ordering::Relaxed)
            .saturating_add(self.boot_instant.elapsed().as_nanos() as u64);
        if let Some(cpu) = self.cpus.get(cpu_id) {
            let prev = cpu.last_monotonic_ns.load(Ordering::Relaxed);
            if raw > prev {
                cpu.last_monotonic_ns.store(raw, Ordering::Relaxed);
                raw
            } else {
                prev
            }
        } else {
            raw
        }
    }

    fn monotonic_ns(&self) -> u64 {
        let raw = self
            .monotonic_offset_ns
            .load(Ordering::Acquire)
            .saturating_add(self.boot_instant.elapsed().as_nanos() as u64);
        let max_cpu = self
            .cpus
            .iter()
            .map(|c| c.last_monotonic_ns.load(Ordering::Relaxed))
            .max()
            .unwrap_or(0);
        raw.max(max_cpu)
    }

    fn realtime_ns(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
    }

    fn atomic_word(&self, addr: usize) -> Option<&AtomicU32> {
        let data = self.memory.data();
        if addr == 0 || !addr.is_multiple_of(4) || addr > data.len().checked_sub(4)? {
            return None;
        }
        let word_ptr = data[addr..addr + 4].as_ptr().cast::<u32>().cast_mut();
        if !(word_ptr as usize).is_multiple_of(4) {
            return None;
        }
        // SAFETY: `word_ptr` is derived from a 4-byte `UnsafeCell<u8>` subslice of
        // `SharedMemory` (which never shrinks), verified 4-byte aligned, and tied to `&self`.
        Some(unsafe { AtomicU32::from_ptr(word_ptr) })
    }

    fn set_irq_bits(&self, bits: u32) {
        let _reinit_guard = self
            .up_unguarded_init
            .then(|| read_or_recover(&self.up_reinit_lock));
        let now_ns = self.boot_instant.elapsed().as_nanos() as u64;
        self.last_irq_ns.store(now_ns, Ordering::Relaxed);
        let addr = self.irq_addr.load(Ordering::Acquire);
        if let Some(word) = self.atomic_word(addr) {
            word.fetch_or(bits.to_le(), Ordering::SeqCst);
            let wait_target = addr as u64;
            let mut wake_native = false;
            let mut wake_wasm = false;
            for cpu in &self.cpus {
                if cpu.wait_addr.load(Ordering::SeqCst) == wait_target {
                    if cpu.wait_native.load(Ordering::SeqCst) {
                        wake_native = true;
                    } else {
                        wake_wasm = true;
                    }
                }
            }
            if wake_native {
                AtomicWaiter::wake_all_on(word);
            }
            if wake_wasm {
                let _ = self.memory.atomic_notify(wait_target, u32::MAX);
            }
        }
    }

    /// Reclaim physical host RAM for guest physical range `[addr, addr + len)` on BOTH
    /// `memory 0` AND any stale `memory 1` (`HwMmuAperture`) aliases across all vCPUs.
    ///
    /// Respects host OS page granularity (`16 KiB` on Apple Silicon macOS, `4 KiB` on
    /// Linux/x86_64, OS page size on Windows) via strict inward alignment so live neighbor
    /// guest pages are NEVER zeroed. Returns the number of host bytes advised.
    fn discard_guest_ram(&self, addr: u64, len: u64) -> std::result::Result<usize, i32> {
        if len == 0 {
            return Ok(0);
        }
        let accessible = self.host_accessible_memory_bytes();
        let Some(range) = guest_range(accessible, addr, len, accessible) else {
            return Err(-EINVAL_LINUX);
        };
        let off = range.start as u64;
        let bytes = range.len() as u64;

        let (rc, advised_bytes) = if let Some(ref backing) = self.mem0_backing {
            if let Some((al_lo, al_len)) = backing.aligned_discard_span(off, bytes) {
                for cpu in &self.cpus {
                    if let Some(ref mmu) = cpu.hw_mmu {
                        let _ = mmu.unmap_aliases_for_mem0_range(al_lo, al_len);
                    }
                }
            }
            let (rc, _lo, advised) = backing.discard_detailed(off, bytes);
            (rc, advised)
        } else {
            let (rc, advised) = hw_mmu::discard_mem0_fallback_detailed(
                self.memory.data().as_ptr().cast::<u8>(),
                accessible,
                off,
                bytes,
                self.mem0_file_backed_cow.load(Ordering::Acquire),
            );
            (rc, advised)
        };

        if rc >= 1 {
            self.discard_ops.fetch_add(1, Ordering::Relaxed);
            if advised_bytes > 0 {
                self.reclaimed_guest_bytes
                    .fetch_add(advised_bytes, Ordering::Relaxed);
            }
            Ok(advised_bytes as usize)
        } else {
            Err(-EIO)
        }
    }

    fn irq_callback(self: &Arc<Self>, bits: u32) -> Arc<dyn Fn() + Send + Sync> {
        let state = Arc::downgrade(self);
        Arc::new(move || {
            if let Some(st) = state.upgrade() {
                st.set_irq_bits(bits);
            }
        })
    }

    fn trigger_exit(&self) {
        if !self.exited.swap(true, Ordering::SeqCst) {
            lock_or_recover(&self.workers).take();
            if let Some(waiter) = lock_or_recover(&self.snapshot_waiter).take() {
                let _ = waiter.send(Err(format_err!("vm exited before snapshot consistent point")));
            }
            if let Some(vsock) = self.vsock.get() {
                vsock.shutdown();
            }
            if let Some(net) = self.net.get() {
                net.shutdown();
            }
            self.engine.increment_epoch();
            // Repeatedly notify parked atomic waits until every vCPU clears its wait address.
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                let mut waiting = false;
                for cpu in &self.cpus {
                    let addr = cpu.wait_addr.load(Ordering::SeqCst);
                    if addr != NO_WAIT {
                        if cpu.wait_native.load(Ordering::SeqCst) {
                            if let Some(word) = self.atomic_word(addr as usize) {
                                AtomicWaiter::wake_all_on(word);
                            }
                        } else {
                            let _ = self.memory.atomic_notify(addr, u32::MAX);
                        }
                        waiting = true;
                    }
                }
                if !waiting {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    fn stop_workers(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        self.trigger_exit();
        let deadline = Instant::now() + Duration::from_secs(5);
        let done_rx = lock_or_recover(&self.workers_done);
        while Instant::now() < deadline {
            let slice = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(25));
            match done_rx.recv_timeout(slice) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    self.engine.increment_epoch();
                }
            }
        }
        drop(done_rx);

        // Join every pooled vCPU task handle so each OS worker thread is guaranteed to have
        // returned to `self.vcpu_pool`'s LIFO idle stack before `stop()` / `Drop` returns.
        let handles = std::mem::take(&mut *lock_or_recover(&self.vcpu_handles));
        let join_deadline = Instant::now() + Duration::from_secs(2);
        for mut handle in handles {
            let rem = join_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                let _ = handle.try_join();
            } else {
                let _ = handle.join_timeout(rem);
            }
        }

        if let Some(vsock) = self.vsock.get() {
            vsock.wait_handlers(Duration::from_secs(2));
        }
        for disk in &self.disks {
            disk.close();
        }
    }

    /// Wait for host IRQs on `wasm_host_irqs` (`addr`) from WASI `poll_oneoff`.
    ///
    /// On UP VMs (`cpus.len() == 1`), only host threads ever wake `wasm_host_irqs`, so we wait
    /// directly via [`AtomicWaiter::wait_on`] (`__ulock_wait` on macOS, `SYS_futex` on Linux,
    /// cache-line-striped table on Windows). When an IRQ arrived recently (`< 2 ms`, e.g., during
    /// active interactive `kwtty` / `vsock` round-trips), we perform a brief adaptive user-space
    /// spin (up to `200 µs`, bounded by `timeout`) before sleeping in the OS kernel, eliminating
    /// macOS/Linux scheduler wakeup tail jitter while burning 0% CPU when idle.
    fn wait_irq_word(&self, cpu: usize, addr: usize, timeout: Duration) -> Result<i32> {
        if self.cpus.len() == 1
            && let Some(word) = self.atomic_word(addr)
        {
            if word.load(Ordering::Acquire) != 0 {
                return Ok(1); // NotEqual: IRQ already pending
            }
            if self.exited.load(Ordering::Acquire) {
                return Err(format_err!("vm_exited"));
            }
            if timeout.is_zero() {
                return Ok(2); // TimedOut
            }

            // Adaptive hot-spin: only spin when an IRQ fired within the last 2 ms.
            let now_ns = self.boot_instant.elapsed().as_nanos() as u64;
            let last_ns = self.last_irq_ns.load(Ordering::Relaxed);
            let mut remaining = timeout;
            if last_ns != 0 && now_ns.saturating_sub(last_ns) < IRQ_HOT_WINDOW_NS {
                let spin_budget_ns = (timeout.as_nanos() as u64).min(IRQ_ADAPTIVE_SPIN_NS);
                let spin_deadline_ns = now_ns.saturating_add(spin_budget_ns);
                let mut spins = 0u32;
                loop {
                    if word.load(Ordering::Acquire) != 0 {
                        self.irq_spin_hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(0); // Woken in userspace with 0 OS sleep syscalls
                    }
                    if self.exited.load(Ordering::Acquire) {
                        return Err(format_err!("vm_exited"));
                    }
                    spins += 1;
                    if (spins & 63) == 0 {
                        let cur_ns = self.boot_instant.elapsed().as_nanos() as u64;
                        if cur_ns >= spin_deadline_ns {
                            let spent = Duration::from_nanos(cur_ns.saturating_sub(now_ns));
                            remaining = timeout.saturating_sub(spent);
                            break;
                        }
                    }
                    std::hint::spin_loop();
                }
                if remaining.is_zero() {
                    return Ok(2); // TimedOut
                }
            }

            let vcpu = &self.cpus[cpu];
            // Publish `wait_native` BEFORE `wait_addr` so `set_irq_bits` / `trigger_exit`
            // seeing `wait_addr == addr` always dispatches `AtomicWaiter::wake_all_on`.
            vcpu.wait_native.store(true, Ordering::SeqCst);
            vcpu.wait_addr.store(addr as u64, Ordering::SeqCst);
            self.irq_sleep_waits.fetch_add(1, Ordering::Relaxed);
            let res = if self.exited.load(Ordering::SeqCst) {
                Err(format_err!("vm_exited"))
            } else {
                Ok(AtomicWaiter::wait_on(word, 0, Some(remaining)) as i32)
            };
            // Clear `wait_addr` BEFORE `wait_native` so concurrent wakers never observe
            // `wait_addr == addr` with `wait_native == false`.
            vcpu.wait_addr.store(NO_WAIT, Ordering::SeqCst);
            vcpu.wait_native.store(false, Ordering::SeqCst);
            if self.exited.load(Ordering::SeqCst) {
                return Err(format_err!("vm_exited"));
            }
            return res;
        }
        self.wait32(cpu, addr as u64, 0, Some(timeout))
    }

    fn wait32(
        &self,
        cpu: usize,
        addr: u64,
        expected: u32,
        timeout: Option<Duration>,
    ) -> Result<i32> {
        let slot = &self.cpus[cpu].wait_addr;
        slot.store(addr, Ordering::SeqCst);
        let result = if self.exited.load(Ordering::SeqCst) {
            Err(format_err!("vm_exited"))
        } else {
            self.memory
                .atomic_wait32(addr, expected, timeout)
                .map(|r| r as i32)
                .map_err(Into::into)
        };
        slot.store(NO_WAIT, Ordering::SeqCst);
        if self.exited.load(Ordering::SeqCst) {
            return Err(format_err!("vm_exited"));
        }
        result
    }

    fn wait64(
        &self,
        cpu: usize,
        addr: u64,
        expected: u64,
        timeout: Option<Duration>,
    ) -> Result<i32> {
        let slot = &self.cpus[cpu].wait_addr;
        slot.store(addr, Ordering::SeqCst);
        let result = if self.exited.load(Ordering::SeqCst) {
            Err(format_err!("vm_exited"))
        } else {
            self.memory
                .atomic_wait64(addr, expected, timeout)
                .map(|r| r as i32)
                .map_err(Into::into)
        };
        slot.store(NO_WAIT, Ordering::SeqCst);
        if self.exited.load(Ordering::SeqCst) {
            return Err(format_err!("vm_exited"));
        }
        result
    }
}

const MAX_CACHED_BASE_LINKERS: usize = 4;

mod linker;
use linker::build_linker;
#[cfg(test)]
use linker::cached_base_linker;

/// Drive a Wasmtime `*_async` setup call that never yields (`instantiate_async`,
/// `sync_task_async`) synchronously on the current thread.
fn block_on_ready<T>(fut: impl Future<Output = Result<T>>) -> Result<T> {
    let mut fut = std::pin::pin!(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(res) => res,
        Poll::Pending => bail!("unexpected async yield during synchronous task initialization"),
    }
}

fn instantiate_for_task(
    vm: &Arc<VmState>,
    cpu_id: usize,
) -> Result<(Store<TaskStore>, Instance)> {
    let limits = StoreLimitsBuilder::new()
        .memory_size(vm.memory_bytes + (64 << 20))
        .memories(0)
        .tables(64)
        .table_elements(65_536)
        .instances(32_768)
        .build();

    let mut store = Store::new(
        &vm.engine,
        TaskStore {
            vm: Arc::clone(vm),
            cpu_id,
            globals: None,
            init_flag_val: 0,
            jit: TaskJitState::with_budget(Arc::clone(&vm.jit_budget)),
            limits,
        },
    );
    store.limiter(|data| &mut data.limits);
    store.set_epoch_deadline(1);
    store.epoch_deadline_callback(|store_ctx| {
        if store_ctx.data().vm.exited.load(Ordering::Acquire) {
            return Err(format_err!("vm_exited"));
        }
        Ok(UpdateDeadline::Continue(1))
    });

    if vm.exited.load(Ordering::Acquire) {
        bail!("vm_exited");
    }
    let instantiate_once = |store: &mut Store<TaskStore>| -> Result<Instance> {
        if let Some(pre) = vm.instance_pre.get() {
            block_on_ready(pre.instantiate_async(store))
        } else {
            let linker = build_linker(vm, store)?;
            let pre = linker.instantiate_pre(&vm.module)?;
            let inst = block_on_ready(pre.instantiate_async(store))?;
            let _ = vm.instance_pre.set(pre);
            Ok(inst)
        }
    };

    let instance = if vm.up_unguarded_init && vm.up_mem_initialized.load(Ordering::Acquire) {
        // UP kernel without `__wasm_init_memory_flag`: active data segments and `(start)`
        // unconditionally overwrite `[0.._end)` on every instantiation. Preserve live kernel
        // `.data`/`.bss` (and serialize concurrent host IRQ updates via `up_reinit_lock`)
        // across secondary task `Store` instantiation.
        let _reinit_guard = write_or_recover(&vm.up_reinit_lock);
        let kend = vm.kernel_end.load(Ordering::Acquire);
        let protect_len = if kend > 0 {
            kend.div_ceil(65_536).saturating_mul(65_536)
        } else {
            16 << 20
        }
        .min(vm.memory_bytes);
        let mut saved = vec![0u8; protect_len];
        vm.mem_read(0, &mut saved);
        let inst_res = instantiate_once(&mut store);
        vm.mem_write(0, &saved);
        inst_res?
    } else {
        instantiate_once(&mut store)?
    };

    if vm.kernel_end.load(Ordering::Acquire) == 0 {
        let mut kend = instance
            .get_global(&mut store, "_end")
            .map(|g| match g.get(&mut store) {
                Val::I32(v) => v as u32 as usize,
                Val::I64(v) => v as usize,
                _ => 0,
            })
            .unwrap_or(0);
        if kend == 0 {
            kend = instance
                .get_global(&mut store, "__heap_base")
                .map(|g| match g.get(&mut store) {
                    Val::I32(v) => v as u32 as usize,
                    Val::I64(v) => v as usize,
                    _ => 0,
                })
                .unwrap_or(0);
        }
        if kend != 0 {
            vm.kernel_end.store(kend, Ordering::Release);
        }
    }
    if vm.up_unguarded_init {
        vm.up_mem_initialized.store(true, Ordering::Release);
    }

    let init_flag_val = instance
        .get_global(&mut store, "__wasm_init_memory_flag")
        .map(|g| match g.get(&mut store) {
            Val::I32(v) => i64::from(v),
            Val::I64(v) => v,
            _ => 0,
        })
        .unwrap_or(0);
    if vm.irq_addr.load(Ordering::Acquire) == 0
        && let Some(g) = instance.get_global(&mut store, "wasm_host_irqs")
    {
        let addr = match g.get(&mut store) {
            Val::I32(v) => v as u32 as usize,
            Val::I64(v) => v as usize,
            _ => 0,
        };
        if addr != 0 {
            vm.irq_addr.store(addr, Ordering::Release);
        }
    }

    let handles = GlobalHandles::from_instance_cached(&instance, &mut store, &vm.mutable_global_names)?;
    let table = instance.get_table(&mut store, "__indirect_function_table");
    store.data_mut().globals = Some(handles);
    store.data_mut().init_flag_val = init_flag_val;
    store.data_mut().jit.table = table;
    if let Some(cpu) = vm.cpus.get(cpu_id) {
        cpu.stores_created.fetch_add(1, Ordering::Relaxed);
    }

    // Defer `sync_task_async` lazily until `wasm_switch_to` resume or `kw_host_jit_compile`:
    // `kwemu`'s fallback table stubs safely hand back to the interpreter, avoiding wasted
    // JIT re-instantiation on freshly `fork()`ed tasks and kernel threads.
    Ok((store, instance))
}

fn start_forked_fiber(
    vm: &Arc<VmState>,
    cpu_id: usize,
    idle_stores: &mut TaskStorePool<ReusableTaskStore>,
    parked_count: usize,
    prev: i64,
    next: i64,
    globals: InlineSwitchGlobals,
) -> Result<TaskFiber> {
    let mut reusable = if let Some(mut pooled) = idle_stores.checkout() {
        pooled.store.data_mut().jit.reset_for_reused_store();
        pooled
    } else {
        if !idle_stores.can_spawn_new(parked_count) {
            bail!("guest reached host fiber limit ({MAX_HOST_WORKERS})");
        }
        let (mut store, instance) = instantiate_for_task(vm, cpu_id)?;
        let ret_from_fork =
            instance.get_typed_func::<(i64, i64), ()>(&mut store, "ret_from_fork")?;
        ReusableTaskStore {
            store,
            ret_from_fork,
        }
    };
    reusable.store.set_epoch_deadline(1);
    GlobalHandles::restore_inline_store(&mut reusable.store, globals);

    Ok(Box::pin(async move {
        let res = reusable
            .ret_from_fork
            .call_async(&mut reusable.store, (prev, next))
            .await;
        match res {
            Ok(()) => (
                None,
                Err(format_err!("task returned unexpectedly from ret_from_fork")),
            ),
            Err(e) if e.root_cause().to_string() == "task_dead" => {
                (Some(reusable), Err(e))
            }
            Err(e) => (None, Err(e)),
        }
    }))
}

/// Fast multiplicative hasher for kernel `task_struct*` pointers (`i64`) in the per-vCPU
/// fiber table, avoiding SipHash-1-3 on every `wasm_switch_to` context switch.
#[derive(Default)]
struct TaskPtrHasher(u64);

impl Hasher for TaskPtrHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x517c_c1b7_2722_0a95) ^ u64::from(b);
        }
    }

    #[inline]
    fn write_i64(&mut self, i: i64) {
        let mut x = i as u64;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        self.0 = x ^ (x >> 27);
    }
}

/// Single-`Store` + Single-`Instance` + Single-`__indirect_function_table` Wasm 3.0
/// `stack-switching` execution loop for one vCPU.
///
/// Invokes the wrapped kernel's exported `kw_vcpu_cont_run(entry_mode, initial_arg) -> i32`
/// trampoline directly inside this vCPU's sole `Store`/`Instance`:
/// - **0 per-task `Store` creation** (`stores_on_vcpu == 1`, `instances_on_vcpu == 1`).
/// - **Zero `sync_task_async` invariant**: every JIT block installed into this vCPU's single
///   `__indirect_function_table` is immediately visible to all tasks running on this vCPU.
/// - Cross-vCPU SMP migration is strictly gated through [`SmpContinuationMigrationContract`]
///   at the empty-stack `kw_user_resume` boundary via [`prepare_vcpu_cont_migration_handoff`].
fn run_vcpu_cont_loop(
    vm: &Arc<VmState>,
    cpu_id: usize,
    mut store: Store<TaskStore>,
    instance: Instance,
    entry_mode: i32,
    initial_arg: i64,
) -> Result<()> {
    let cont_run = instance
        .get_typed_func::<(i32, i64), i32>(&mut store, stack_switch::KW_VCPU_CONT_RUN_EXPORT)
        .map_err(|e| {
            format_err!(
                "continuation-wrapped kernel lacks exported {}: {e}",
                stack_switch::KW_VCPU_CONT_RUN_EXPORT
            )
        })?;

    vm.single_store_cont_active.store(true, Ordering::Release);
    let rc = block_on_ready(cont_run.call_async(&mut store, (entry_mode, initial_arg)))?;

    let inv = vm.single_store_vcpu_invariant(cpu_id);
    if let Err(err) = inv.verify() {
        bail!("single-Store Wasm 3.0 continuation invariant violated: {err}");
    }

    if rc == 0 {
        Ok(())
    } else {
        if !vm.exited.load(Ordering::Acquire) {
            vm.trigger_exit();
        }
        Err(format_err!("vm_exited"))
    }
}

/// Prepare a safe SMP cross-vCPU continuation migration handoff on `source_vcpu`:
/// - Rejects any task with a non-empty kernel continuation stack (`user_boundary_clean == false`)
///   WITHOUT dropping its live continuation slot.
/// - At a clean `kw_user_resume` empty-stack boundary, invokes the wrapped module's exported
///   `kw_cont_drop_task(task_ptr)` on `source_vcpu`'s single `Store` so `$cont_slots[slot]`
///   is cleared to `ref.null`, then mints a `Send + Sync` [`UserBoundaryContinuationSlot`]
///   through [`SmpContinuationMigrationContract`].
#[allow(dead_code)]
fn prepare_vcpu_cont_migration_handoff(
    contract: &SmpContinuationMigrationContract,
    store: &mut Store<TaskStore>,
    instance: &Instance,
    task_ptr: u64,
    pt_regs_addr: u64,
    source_vcpu: u32,
    user_boundary_clean: bool,
) -> std::result::Result<UserBoundaryContinuationSlot, MigrationViolation> {
    if !user_boundary_clean {
        return contract.prepare_user_boundary_migration(
            task_ptr,
            pt_regs_addr,
            source_vcpu,
            false,
            false,
        );
    }
    let cleared = if let Ok(drop_fn) =
        instance.get_typed_func::<i64, ()>(&mut *store, stack_switch::KW_CONT_DROP_TASK_EXPORT)
    {
        block_on_ready(drop_fn.call_async(&mut *store, task_ptr as i64)).is_ok()
    } else {
        false
    };
    contract.prepare_user_boundary_migration(
        task_ptr,
        pt_regs_addr,
        source_vcpu,
        true,
        cleared,
    )
}

/// Complete a validated user-boundary SMP migration on `target_vcpu`.
#[allow(dead_code)]
fn accept_vcpu_cont_migration_handoff(
    contract: &SmpContinuationMigrationContract,
    slot: UserBoundaryContinuationSlot,
    target_vcpu: u32,
) -> std::result::Result<bool, MigrationViolation> {
    contract.accept_migration(slot, target_vcpu)
}

/// Single-threaded cooperative Wasmtime Fiber scheduler for one vCPU.
/// Every Linux task on `cpu_id` runs as an async Wasmtime fiber on this OS thread, turning
/// `wasm_switch_to` into a ~40ns userspace stack switch with zero mutexes or `pthread_cond_signal`.
fn run_vcpu_fiber_loop(
    vm: &Arc<VmState>,
    cpu_id: usize,
    mut current: TaskFiber,
) -> Result<()> {
    let _guard = CpuSwitchScopeGuard::enter();
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut parked: HashMap<i64, TaskFiber, BuildHasherDefault<TaskPtrHasher>> =
        HashMap::with_capacity_and_hasher(32, BuildHasherDefault::default());
    let pool_cfg = TaskStorePoolConfig::for_host_memory(
        (vm.memory_bytes >> 20) as u32,
        vm.cpus.len(),
    );
    let mut idle_stores: TaskStorePool<ReusableTaskStore> = TaskStorePool::new(pool_cfg);
    let mut dropped_scratch: Vec<i64> = Vec::with_capacity(16);

    loop {
        if vm.exited.load(Ordering::Acquire) {
            return Err(format_err!("vm_exited"));
        }
        let poll_out = current.as_mut().poll(&mut cx);
        let pending = with_tls_switch_slot(|s| {
            s.drain_dropped_into(&mut dropped_scratch);
            s.take_pending()
        });
        if !dropped_scratch.is_empty() {
            for dead_task in dropped_scratch.drain(..) {
                parked.remove(&dead_task);
            }
        }

        match poll_out {
            Poll::Pending => {
                let Some(sw) = pending else {
                    bail!("vcpu fiber yielded without pending wasm_switch_to");
                };
                parked.insert(sw.prev, current);
                if sw.is_new {
                    parked.remove(&sw.next);
                    current = start_forked_fiber(
                        vm,
                        cpu_id,
                        &mut idle_stores,
                        parked.len(),
                        sw.prev,
                        sw.next,
                        sw.globals,
                    )?;
                } else {
                    let Some(next_fiber) = parked.remove(&sw.next) else {
                        if !vm.exited.load(Ordering::Acquire) {
                            vm.trigger_exit();
                        }
                        return Err(format_err!("vm_exited"));
                    };
                    with_tls_switch_slot(|s| {
                        s.deliver_resume(ResumeMsg {
                            prev_task: sw.prev,
                            globals: sw.globals,
                        });
                    });
                    current = next_fiber;
                }
            }
            Poll::Ready((maybe_reusable, res)) => {
                if let Some(reusable) = maybe_reusable {
                    let live = reusable.store.data().jit.live_instances();
                    idle_stores.checkin(reusable, live, vm.exited.load(Ordering::Acquire));
                }
                match pending {
                    Some(sw) => {
                        parked.remove(&sw.prev);
                        if sw.is_new {
                            parked.remove(&sw.next);
                            current = start_forked_fiber(
                                vm,
                                cpu_id,
                                &mut idle_stores,
                                parked.len(),
                                sw.prev,
                                sw.next,
                                sw.globals,
                            )?;
                        } else {
                            let Some(next_fiber) = parked.remove(&sw.next) else {
                                if !vm.exited.load(Ordering::Acquire) {
                                    vm.trigger_exit();
                                }
                                return Err(format_err!("vm_exited"));
                            };
                            with_tls_switch_slot(|s| {
                                s.deliver_resume(ResumeMsg {
                                    prev_task: sw.prev,
                                    globals: sw.globals,
                                });
                            });
                            current = next_fiber;
                        }
                    }
                    None => return res,
                }
            }
        }
    }
}

/// Append `psi=0` (and tight-RAM `kw.cache=9M` on `Tiny256` / `kw.cache=12M` on `Tight512`
/// containers) to the Linux kernel command line within `COMMAND_LINE_SIZE = 512`.
fn build_kernel_cmdline_for_profile(base: &str, profile: MemProfile) -> Vec<u8> {
    const MAX_CMDLINE_BYTES: usize = 511; // 512 including NUL terminator
    let trimmed = base.trim();
    let has_psi = trimmed.split_whitespace().any(|tok| tok.starts_with("psi="));
    let has_kw_cache = trimmed
        .split_whitespace()
        .any(|tok| tok.starts_with("kw.cache="));
    let mut cmd = trimmed.to_string();
    let append_opt = |cmd: &mut String, opt: &str| {
        if cmd.is_empty() {
            if opt.len() <= MAX_CMDLINE_BYTES {
                cmd.push_str(opt);
            }
        } else if cmd.len() + 1 + opt.len() <= MAX_CMDLINE_BYTES {
            cmd.push(' ');
            cmd.push_str(opt);
        }
    };
    if !has_psi {
        append_opt(&mut cmd, "psi=0");
    }
    if !has_kw_cache {
        match profile {
            MemProfile::Tiny256 => append_opt(&mut cmd, "kw.cache=9M"),
            MemProfile::Tight512 => append_opt(&mut cmd, "kw.cache=12M"),
            MemProfile::Standard => {}
        }
    }
    let mut out = cmd.into_bytes();
    out.push(0);
    out
}

#[cfg(test)]
fn build_kernel_cmdline(base: &str) -> Vec<u8> {
    build_kernel_cmdline_for_profile(base, MemProfile::Standard)
}

/// Restore guest linear memory from `snap` before starting secondary vCPUs or entering
/// `kw_resume`. Prefers a pinned [`CowBackingImage`] via `try_map_into_shared_memory`
/// (~0.05–0.15 ms on Unix, cleanly returns `false` on non-Unix), falling back to a path-based
/// CoW `.raw` overlay on Unix and finally to chunked `mem_zero` + `mem_write`.
fn restore_snapshot_memory(
    vm: &VmState,
    snap: &VmSnapshot,
    kernel_end: usize,
    cow_backing: Option<&CowBackingImage>,
    cow_raw_path: Option<&std::path::Path>,
) {
    // On Linux with `CAP_HW_MMU`, `mem0` is backed by a `MAP_SHARED` memfd so `memory 1`
    // can alias it; keep that memfd VMA intact and populate memory in-place instead of
    // replacing it with a `MAP_PRIVATE` file VMA.
    let preserve_memfd = vm
        .mem0_backing
        .as_ref()
        .is_some_and(|b| b.uses_memfd_overlay());
    if !preserve_memfd && let Some(backing) = cow_backing {
        // SAFETY: Called on the boot worker before any secondary vCPU is spawned or
        // `kw_resume` runs; `vm.memory` is exclusively owned by this boot thread.
        if unsafe { backing.try_map_into_shared_memory(&vm.memory) } {
            vm.mem0_file_backed_cow.store(true, Ordering::Release);
            if let Some(ref mem0) = vm.mem0_backing {
                mem0.mark_file_backed_cow();
            }
            return;
        }
    }
    #[cfg(unix)]
    if !preserve_memfd
        && let Some(raw_path) = cow_raw_path
        && raw_path.is_file()
    {
        let dst_ptr = vm.memory.data().as_ptr().cast::<u8>().cast_mut();
        // SAFETY: Called on the boot worker before any secondary vCPU is spawned or
        // `kw_resume` runs; `dst_ptr` points to the page-aligned `vm.memory_bytes` mapping.
        if unsafe {
            crate::wasm_os::snapshot::map_cow_snapshot_into_memory(
                raw_path,
                dst_ptr,
                vm.memory_bytes,
            )
        }
        .is_ok()
        {
            vm.mem0_file_backed_cow.store(true, Ordering::Release);
            if let Some(ref mem0) = vm.mem0_backing {
                mem0.mark_file_backed_cow();
            }
            return;
        }
    }
    #[cfg(not(unix))]
    let _ = cow_raw_path;

    // Fallback: overwrite active data segments initialized by `instantiate` up to `_end`
    // for chunks that are all-zero in the snapshot, then copy non-zero chunks.
    let accessible = vm.host_accessible_memory_bytes();
    let total_chunks = accessible / SNAPSHOT_CHUNK_SIZE;
    let mut present = vec![false; total_chunks];
    for (idx, _) in &snap.chunks {
        if let Some(slot) = present.get_mut(*idx as usize) {
            *slot = true;
        }
    }
    let used_chunks = if kernel_end > 0 {
        kernel_end.div_ceil(SNAPSHOT_CHUNK_SIZE).min(total_chunks)
    } else {
        total_chunks
    };
    for (c, &has_data) in present[..used_chunks].iter().enumerate() {
        if !has_data {
            vm.mem_zero(c * SNAPSHOT_CHUNK_SIZE, SNAPSHOT_CHUNK_SIZE);
        }
    }
    for (idx, chunk) in &snap.chunks {
        let off = (*idx as usize).saturating_mul(SNAPSHOT_CHUNK_SIZE);
        if off.saturating_add(SNAPSHOT_CHUNK_SIZE) <= accessible {
            vm.mem_write(off, &chunk[..]);
        }
    }
}

pub(crate) struct VmBootParams {
    pub artifacts: ResolvedArtifacts,
    pub disks: Vec<Arc<dyn BlockDevice>>,
    pub memory_mib: u32,
    pub cpus: u32,
    pub jit: bool,
    pub enable_network_device: bool,
    pub initial_network_policy: Arc<NetworkPolicy>,
    pub initial_vfs: SharedVfs,
    pub runtime_handle: tokio::runtime::Handle,
    pub on_after_host_cmd: PostCommandHook,
    /// When `true`, skip the standalone `kwtty` readiness probe (caller immediately executes
    /// its own batched bootstrap command with `connect_kwtty_retry`).
    pub skip_ready_probe: bool,
    /// Optional sparse VM snapshot to restore via `kw_resume` instead of cold booting `_start`.
    pub restore_snapshot: Option<Arc<VmSnapshot>>,
    /// Optional pinned sparse `.raw` CoW backing image for `< 0.15 ms` `MAP_PRIVATE` restore.
    pub cow_backing: Option<Arc<CowBackingImage>>,
    /// Optional reusable [`VcpuThreadPool`] (defaults to [`global_vcpu_pool`]).
    pub vcpu_pool: Option<Arc<VcpuThreadPool>>,
}

/// Live Wasmtime 52 Linux micro-VM instance.
pub(crate) struct VmInstance {
    state: Arc<VmState>,
    vsock: Arc<VsockHost>,
    p9: Arc<VfsP9Server>,
    net: Option<Arc<SlirpNetStack>>,
    cmd_bridge: Arc<CmdBridgeServer>,
    post_cmd_hook: Arc<RwLock<PostCommandHook>>,
    mem_shedder_id: Mutex<Option<ShedderId>>,
}

impl VmInstance {
    pub(crate) fn boot(params: VmBootParams) -> Result<Self> {
        Self::boot_with_shared_resources(params, None, None)
    }

    #[allow(dead_code)]
    pub(crate) fn boot_with_aot_registry(
        params: VmBootParams,
        aot_registry: Option<Arc<BuildIdAotRegistry>>,
    ) -> Result<Self> {
        Self::boot_with_shared_resources(params, aot_registry, None)
    }

    pub(crate) fn boot_with_shared_resources(
        params: VmBootParams,
        aot_registry: Option<Arc<BuildIdAotRegistry>>,
        dax_ro_shared_map: Option<Arc<DaxRoSharedMap>>,
    ) -> Result<Self> {
        if !(1..=MAX_VCPUS).contains(&params.cpus) {
            bail!("cpus {} out of range (1..={MAX_VCPUS})", params.cpus);
        }
        if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&params.memory_mib) {
            bail!(
                "memory_mib {} out of range ({MIN_MEMORY_MIB}..={MAX_MEMORY_MIB})",
                params.memory_mib
            );
        }

        let engine = shared_engine()?;
        let pages = params.memory_mib * 16; // 64 KiB Wasm pages
        let memory_bytes = (pages as usize) * 65_536;
        let memory = SharedMemory::new(&engine, MemoryType::shared(pages, pages)?)?;
        let mem0_backing = if params.jit {
            Mem0Backing::attach(&memory, memory_bytes)
        } else {
            None
        };
        let up_unguarded_init = params
            .artifacts
            .module
            .get_export("__wasm_init_memory_flag")
            .is_none();
        let stack_switch_mode = select_vm_stack_switch_mode(&params.artifacts.module, None);

        let (workers_tx, workers_rx) = mpsc::channel();
        let jit_budget = Arc::new(Mutex::new(JitBudget::default()));
        let vcpu_pool = params
            .vcpu_pool
            .unwrap_or_else(|| Arc::clone(global_vcpu_pool()));
        let host_ext_cfg = HostExtConfig::from_env();
        let dax_shared_map =
            dax_ro_shared_map.unwrap_or_else(dax_ro::global_dax_ro_shared_map);

        let mut dax_blk_files: HashMap<u32, Arc<File>> = HashMap::new();
        let mut dax_blk_regions: HashMap<u32, Arc<DaxRoSharedRegion>> = HashMap::new();
        if host_ext_cfg.dax_ro_mode != DaxRoMode::Disabled
            && let Some(ref distro_path) = params.artifacts.distro_file_path
            && params.disks.first().is_some_and(|d| d.read_only())
        {
            if let Ok(region) = dax_shared_map.get_or_map_path(distro_path)
                && !region.is_empty()
            {
                dax_blk_files.insert(0, Arc::clone(region.file()));
                dax_blk_regions.insert(0, region);
            } else if let Ok(handle) = dax_ro::DaxFileHandle::open_shared(distro_path)
                && !handle.is_empty()
            {
                dax_blk_files.insert(0, Arc::clone(handle.file()));
            }
        }
        let dax_planned = match host_ext_cfg.dax_ro_mode {
            DaxRoMode::Disabled => None,
            DaxRoMode::Auto if dax_blk_files.is_empty() => None,
            DaxRoMode::Auto | DaxRoMode::Force => select_dax_config_for_vm(params.memory_mib)
                .and_then(|cfg| {
                    let dax_base = memory_bytes.checked_sub(cfg.aperture_bytes)?;
                    // Never attach a DAX aperture over live pages in a legacy non-DAX snapshot.
                    if let Some(ref snap) = params.restore_snapshot
                        && snap.chunks.iter().any(|(idx, _)| {
                            (*idx as usize).saturating_mul(SNAPSHOT_CHUNK_SIZE) >= dax_base
                        })
                    {
                        return None;
                    }
                    Some((dax_base, cfg))
                }),
        };

        let io_ring_blk = IoRingBlockAdapter::new(params.disks.clone());

        let state = Arc::new(VmState {
            engine: engine.clone(),
            module: params.artifacts.module,
            stack_switch_mode,
            single_store_cont_active: AtomicBool::new(false),
            sync_task_async_calls: AtomicU64::new(0),
            smp_migration_contract: Arc::new(SmpContinuationMigrationContract::new(params.cpus)),
            instance_pre: OnceLock::new(),
            mutable_global_names: OnceLock::new(),
            dax: VmDaxState::with_shared_map(
                memory_bytes,
                dax_planned,
                dax_shared_map,
                dax_blk_regions,
                dax_blk_files,
            ),
            memory,
            memory_bytes,
            mem0_backing: mem0_backing.clone(),
            mem0_file_backed_cow: AtomicBool::new(false),
            up_unguarded_init,
            up_mem_initialized: AtomicBool::new(false),
            up_reinit_lock: RwLock::new(()),
            boot_instant: Instant::now(),
            monotonic_offset_ns: AtomicU64::new(0),
            last_irq_ns: AtomicU64::new(0),
            irq_spin_hits: AtomicU64::new(0),
            irq_sleep_waits: AtomicU64::new(0),
            discard_ops: AtomicU64::new(0),
            reclaimed_guest_bytes: AtomicU64::new(0),
            args: vec![
                b"vmlinux\0".to_vec(),
                build_kernel_cmdline_for_profile(
                    &params.artifacts.cmdline,
                    global_memory_coordinator().profile(),
                ),
            ],
            initrd: params.artifacts.initrd,
            disks: params.disks,
            irq_addr: AtomicUsize::new(0),
            kernel_end: AtomicUsize::new(0),
            fingerprint: Mutex::new(String::new()),
            jit_budget: Arc::clone(&jit_budget),
            cpus: (0..params.cpus)
                .map(|id| Vcpu {
                    started: AtomicBool::new(id == 0),
                    jit: SharedJitState::with_budget(params.jit, Arc::clone(&jit_budget)),
                    hw_mmu: mem0_backing
                        .as_ref()
                        .and_then(|b| HwMmuAperture::new(&engine, Arc::clone(b))),
                    wait_addr: AtomicU64::new(NO_WAIT),
                    wait_native: AtomicBool::new(false),
                    last_monotonic_ns: AtomicU64::new(0),
                    stores_created: AtomicUsize::new(0),
                })
                .collect(),
            open_files: Mutex::new(HashMap::new()),
            accel: AccelHost::new(),
            host_ext_cfg,
            io_rings: Mutex::new(HashMap::new()),
            io_ring_blk,
            io_ring_vsock: OnceLock::new(),
            io_ring_kicks: AtomicU64::new(0),
            io_ring_irqs_raised: AtomicU64::new(0),
            io_ring_net_drained: AtomicU64::new(0),
            elf_buildid: ElfBuildIdState::new(aot_registry.or_else(jit::aot_pack_registry)),
            vsock: OnceLock::new(),
            net: OnceLock::new(),
            snapshot_waiter: Mutex::new(None),
            vcpu_pool,
            vcpu_handles: Mutex::new(Vec::with_capacity(params.cpus as usize)),
            workers: Mutex::new(Some(Arc::new(workers_tx))),
            workers_done: Mutex::new(workers_rx),
            exited: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });

        let vsock = VsockHost::new(state.irq_callback(IRQ_VSOCK_BIT));
        let _ = state.vsock.set(Arc::clone(&vsock));
        let _ = state
            .io_ring_vsock
            .set(IoRingVsockAdapter::new(Arc::clone(&vsock)));

        let net = if params.enable_network_device {
            let stack = SlirpNetStack::new(
                params.initial_network_policy,
                state.irq_callback(IRQ_NET_BIT),
            );
            let _ = state.net.set(Arc::clone(&stack));
            Some(stack)
        } else {
            None
        };

        let p9 = VfsP9Server::attach(&vsock, params.initial_vfs);
        let post_cmd_hook: Arc<RwLock<PostCommandHook>> =
            Arc::new(RwLock::new(params.on_after_host_cmd));
        let delegating_hook: PostCommandHook = {
            let slot = Arc::clone(&post_cmd_hook);
            Arc::new(move || {
                let hook = Arc::clone(&*read_or_recover(&slot));
                hook();
            })
        };
        let cmd_bridge = CmdBridgeServer::attach(
            &vsock,
            params.runtime_handle,
            delegating_hook,
        );

        let restore_snapshot = params.restore_snapshot;
        let cow_backing = params.cow_backing;
        let (init_tx, init_rx) = mpsc::sync_channel::<std::result::Result<(), String>>(1);
        state
            .spawn_worker(0, "nanocell-os-boot".into(), move |vm| {
                let (mut store, instance) = match instantiate_for_task(vm, 0) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = init_tx.send(Err(e.to_string()));
                        return Err(e);
                    }
                };
                let export_addr = |store: &mut Store<TaskStore>, name: &str| -> usize {
                    instance
                        .get_global(&mut *store, name)
                        .map(|g| match g.get(&mut *store) {
                            Val::I32(v) => v as u32 as usize,
                            Val::I64(v) => v as usize,
                            _ => 0,
                        })
                        .unwrap_or(0)
                };
                let banner_addr = export_addr(&mut store, "linux_banner");
                let fingerprint = vm.read_cstr(banner_addr, 512).trim().to_string();
                *lock_or_recover(&vm.fingerprint) = fingerprint.clone();
                let mut kernel_end = export_addr(&mut store, "_end");
                if kernel_end == 0 {
                    kernel_end = export_addr(&mut store, "__heap_base");
                }
                vm.kernel_end.store(kernel_end, Ordering::Release);

                if let Some(snap) = restore_snapshot {
                    let restore_prep = (|| -> Result<wasmtime::TypedFunc<(), ()>> {
                        if snap.cpus != vm.cpus.len() as u32 {
                            bail!(
                                "snapshot CPU count mismatch (snap={}, vm={})",
                                snap.cpus,
                                vm.cpus.len()
                            );
                        }
                        if snap.memory_bytes != vm.memory_bytes {
                            bail!(
                                "snapshot memory size mismatch (snap={}, vm={})",
                                snap.memory_bytes,
                                vm.memory_bytes
                            );
                        }
                        if !snap.fingerprint.is_empty()
                            && !fingerprint.is_empty()
                            && snap.fingerprint != fingerprint
                        {
                            bail!("snapshot kernel fingerprint mismatch");
                        }
                        let kw_resume = instance
                            .get_typed_func::<(), ()>(&mut store, "kw_resume")
                            .map_err(|e| format_err!("kernel lacks kw_resume export: {e}"))?;

                        restore_snapshot_memory(
                            vm,
                            &snap,
                            kernel_end,
                            cow_backing.as_deref(),
                            None,
                        );
                        let irq_addr = vm.irq_addr.load(Ordering::Acquire);
                        if irq_addr != 0 {
                            vm.mem_write_u32(irq_addr, 0);
                        }
                        if let Some(vsock) = vm.vsock.get() {
                            vsock.restore_state(snap.vsock_guest_cid, snap.vsock_rx_max);
                        }
                        vm.accel.on_snapshot_restore();
                        lock_or_recover(&vm.io_rings).clear();
                        vm.elf_buildid.clear_on_snapshot_restore();
                        vm.dax.on_snapshot_restore(vm.memory_bytes);
                        if let (Some(net), Some(mac)) = (vm.net.get(), snap.net_mac) {
                            net.restore_mac(mac);
                        }
                        vm.monotonic_offset_ns
                            .store(snap.monotonic_ns, Ordering::Release);
                        for cpu in &vm.cpus {
                            cpu.last_monotonic_ns
                                .store(snap.monotonic_ns, Ordering::Relaxed);
                        }
                        Ok(kw_resume)
                    })();
                    match restore_prep {
                        Ok(kw_resume) => {
                            let _ = init_tx.send(Ok(()));
                            if vm.stack_switch_mode.is_native_continuations()
                                && instance
                                    .get_export(&mut store, stack_switch::KW_VCPU_CONT_RUN_EXPORT)
                                    .is_some()
                            {
                                return run_vcpu_cont_loop(
                                    vm,
                                    0,
                                    store,
                                    instance,
                                    KW_CONT_ENTRY_RESUME,
                                    0,
                                );
                            }
                            let initial: TaskFiber = Box::pin(async move {
                                let res = kw_resume.call_async(&mut store, ()).await;
                                (None, res)
                            });
                            return run_vcpu_fiber_loop(vm, 0, initial);
                        }
                        Err(e) => {
                            let _ = init_tx.send(Err(e.to_string()));
                            return Err(e);
                        }
                    }
                }

                if vm.stack_switch_mode.is_native_continuations()
                    && instance
                        .get_export(&mut store, stack_switch::KW_VCPU_CONT_RUN_EXPORT)
                        .is_some()
                {
                    let _ = init_tx.send(Ok(()));
                    return run_vcpu_cont_loop(vm, 0, store, instance, KW_CONT_ENTRY_START, 0);
                }

                let start_fn = match instance.get_typed_func::<(), ()>(&mut store, "_start") {
                    Ok(f) => f,
                    Err(e) => {
                        let _ = init_tx.send(Err(e.to_string()));
                        return Err(e);
                    }
                };
                let _ = init_tx.send(Ok(()));
                let initial: TaskFiber = Box::pin(async move {
                    let res = start_fn.call_async(&mut store, ()).await;
                    (None, res)
                });
                run_vcpu_fiber_loop(vm, 0, initial)
            })
            .inspect_err(|_| state.stop_workers())?;

        match init_rx.recv_timeout(Duration::from_secs(30)) {
            Ok(Ok(())) => {}
            Ok(Err(msg)) => {
                state.stop_workers();
                bail!("Wasm-Linux boot instance failed to initialize: {msg}");
            }
            Err(_) => {
                state.stop_workers();
                bail!("Wasm-Linux boot instance failed to initialize (timed out or panicked)");
            }
        }

        if !params.skip_ready_probe {
            // Wait until guest `kwtty` responds on vsock port 1022.
            let mut ready_probe = if params.cpus > 1 {
                KwttyExecOptions::simple("cat", ["/sys/devices/system/cpu/online"])
            } else {
                KwttyExecOptions::simple("true", Vec::<String>::new())
            };
            ready_probe.timeout_ms = Some(60_000);
            let probe = match exec_subprocess(&vsock, &ready_probe) {
                Ok(p) => p,
                Err(e) => {
                    state.stop_workers();
                    return Err(e.context("guest Linux failed to reach kwtty readiness"));
                }
            };
            if let Err(err) = validate_ready_probe(&probe, params.cpus) {
                state.stop_workers();
                return Err(err);
            }
        }

        let weak_state = Arc::downgrade(&state);
        let shedder_id = global_memory_coordinator().register_shedder_fn(
            STAGE_GUEST_RECLAIM,
            "vm_guest_page_reclaim",
            move |_target_bytes| {
                let Some(vm) = weak_state.upgrade() else {
                    return 0;
                };
                if vm.exited.load(Ordering::Acquire) {
                    return 0;
                }
                let before = vm.reclaimed_guest_bytes.load(Ordering::Acquire);
                vm.set_irq_bits(IRQ_DROP_CACHES_BIT);
                let deadline = Instant::now() + Duration::from_millis(10);
                while Instant::now() < deadline {
                    let cur = vm.reclaimed_guest_bytes.load(Ordering::Acquire);
                    if cur > before {
                        return cur.saturating_sub(before) as usize;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                vm.reclaimed_guest_bytes
                    .load(Ordering::Acquire)
                    .saturating_sub(before) as usize
            },
        );

        Ok(Self {
            state,
            vsock,
            p9,
            net,
            cmd_bridge,
            post_cmd_hook,
            mem_shedder_id: Mutex::new(Some(shedder_id)),
        })
    }

    /// Hot-swap the Build-ID AOT pack registry used by `KWACCEL_OP_ELF_MAP_NOTIFY` /
    /// `KWACCEL_OP_ELF_UNMAP_NOTIFY` (used for sandbox-explicit registries and standby checkouts).
    pub(crate) fn set_aot_registry(&self, registry: Option<Arc<BuildIdAotRegistry>>) {
        self.state.elf_buildid.set_registry(registry);
    }

    /// Return the active Build-ID AOT pack registry bound to this VM, if any.
    #[allow(dead_code)]
    pub(crate) fn aot_registry(&self) -> Option<Arc<BuildIdAotRegistry>> {
        self.state.elf_buildid.resolve_registry()
    }

    /// Return the shared immutable [`DaxRoSharedMap`] bound to this VM.
    #[allow(dead_code)]
    pub(crate) fn dax_ro_shared_map(&self) -> Arc<DaxRoSharedMap> {
        self.state.dax.shared_map()
    }

    /// Hot-swap the shared [`DaxRoSharedMap`] used by this VM (used on standby pool checkouts).
    pub(crate) fn set_dax_ro_shared_map(&self, shared_map: Arc<DaxRoSharedMap>) {
        self.state.dax.set_shared_map(shared_map);
    }

    /// Return the shared host read-only [`DaxRoSharedRegion`] bound to `blk_dev`, if any.
    #[allow(dead_code)]
    pub(crate) fn dax_ro_region(&self, blk_dev: u32) -> Option<Arc<DaxRoSharedRegion>> {
        self.state.dax.blk_region(blk_dev)
    }

    /// Selected Wasm 3.0 stack-switching execution mode for this VM.
    pub(crate) fn stack_switch_mode(&self) -> StackSwitchMode {
        self.state.stack_switch_mode
    }

    /// Returns `true` when this VM is actively executing inside the single-`Store` +
    /// single-`Instance` + single-`__indirect_function_table` Wasm 3.0 continuation trampoline.
    pub(crate) fn single_store_cont_active(&self) -> bool {
        self.state.single_store_cont_active.load(Ordering::Acquire)
    }

    /// Snapshot the live [`SingleStoreVcpuInvariant`] telemetry for `cpu_id`.
    #[allow(dead_code)]
    pub(crate) fn single_store_vcpu_invariant(
        &self,
        cpu_id: usize,
    ) -> Option<SingleStoreVcpuInvariant> {
        (cpu_id < self.state.cpus.len()).then(|| self.state.single_store_vcpu_invariant(cpu_id))
    }

    /// Trigger an idle/post-command guest RSS reclamation pass via `WASM_IRQ_DROP_CACHES`
    /// and Linux 7.4 `page_reporting` (`wasm_mem_discard()`), waiting up to `wait_budget`
    /// for reclaimed bytes to arrive and stabilize. Returns bytes advised during this pass.
    pub(crate) fn reclaim_idle_rss(&self, wait_budget: Duration) -> usize {
        if !self.is_alive() {
            return 0;
        }
        let before = self.state.reclaimed_guest_bytes.load(Ordering::Acquire);
        self.raise_drop_caches_irq();
        if !wait_budget.is_zero() {
            let deadline = Instant::now() + wait_budget;
            let mut last_seen = before;
            let mut stable_ticks = 0u32;
            while Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
                let cur = self.state.reclaimed_guest_bytes.load(Ordering::Acquire);
                if cur > last_seen {
                    last_seen = cur;
                    stable_ticks = 0;
                } else if cur > before {
                    stable_ticks += 1;
                    if stable_ticks >= 4 {
                        break;
                    }
                }
            }
        }
        self.state
            .reclaimed_guest_bytes
            .load(Ordering::Acquire)
            .saturating_sub(before) as usize
    }

    /// Return `(discard_ops, reclaimed_guest_bytes)` cumulative RSS reclamation telemetry.
    pub(crate) fn rss_reclaim_stats(&self) -> (u64, u64) {
        (
            self.state.discard_ops.load(Ordering::Relaxed),
            self.state.reclaimed_guest_bytes.load(Ordering::Relaxed),
        )
    }

    /// Return `(irq_spin_hits, irq_sleep_waits)` telemetry from `wait_irq_word`.
    #[allow(dead_code)]
    pub(crate) fn irq_wait_stats(&self) -> (u64, u64) {
        (
            self.state.irq_spin_hits.load(Ordering::Relaxed),
            self.state.irq_sleep_waits.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn is_alive(&self) -> bool {
        !self.state.exited.load(Ordering::SeqCst)
    }

    pub(crate) fn vsock(&self) -> &Arc<VsockHost> {
        &self.vsock
    }

    pub(crate) fn p9(&self) -> &Arc<VfsP9Server> {
        &self.p9
    }

    pub(crate) fn net(&self) -> Option<&Arc<SlirpNetStack>> {
        self.net.as_ref()
    }

    pub(crate) fn cmd_bridge(&self) -> &Arc<CmdBridgeServer> {
        &self.cmd_bridge
    }

    /// Hot-swap the post-command callback invoked after `kwbox cmd` / `kwwasi` offload calls
    /// (used when attaching a checked-out standby VM to a session's live sandbox).
    pub(crate) fn set_post_command_hook(&self, hook: PostCommandHook) {
        *write_or_recover(&self.post_cmd_hook) = hook;
    }

    pub(crate) fn raise_drop_caches_irq(&self) {
        self.state.set_irq_bits(IRQ_DROP_CACHES_BIT);
    }

    pub(crate) fn drop_guest_caches(&self) {
        self.raise_drop_caches_irq();
        let mut opts = KwttyExecOptions::simple(
            "/bin/sh",
            ["-c", "echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true"],
        );
        opts.cwd = Some("/".to_string());
        opts.user = Some("root".to_string());
        opts.timeout_ms = Some(5_000);
        let _ = exec_subprocess(&self.vsock, &opts);
    }

    pub(crate) fn sync_guest_filesystems(&self) {
        let mut opts = KwttyExecOptions::simple("/bin/sh", ["-c", "sync 2>/dev/null || true"]);
        opts.cwd = Some("/".to_string());
        opts.user = Some("root".to_string());
        opts.timeout_ms = Some(15_000);
        let _ = exec_subprocess(&self.vsock, &opts);
    }

    pub(crate) fn jit_stats(&self) -> JitStatsSnapshot {
        merge_jit_snapshots(self.state.cpus.iter().map(|cpu| cpu.jit.snapshot()))
    }

    /// Snapshot live telemetry for `KWACCEL_CAP_IO_RING | KWACCEL_CAP_ELF_BUILDID |
    /// KWACCEL_CAP_DAX_RO` host extensions on this VM.
    #[allow(dead_code)]
    pub(crate) fn host_ext_stats(&self) -> HostExtStatsSnapshot {
        let (dax_active, dax_stats, dax_bound_blks) = self.state.dax.snapshot_stats();
        HostExtStatsSnapshot {
            capabilities: self.state.accel.capabilities() | self.state.ext_capabilities(),
            io_ring_registered_count: lock_or_recover(&self.state.io_rings).len(),
            io_ring_kicks: self.state.io_ring_kicks.load(Ordering::Relaxed),
            io_ring_irqs_raised: self.state.io_ring_irqs_raised.load(Ordering::Relaxed),
            io_ring_blk: self.state.io_ring_blk.stats(),
            io_ring_vsock: self
                .state
                .io_ring_vsock
                .get()
                .map(IoRingVsockAdapter::stats),
            io_ring_net_drained: self.state.io_ring_net_drained.load(Ordering::Relaxed),
            elf_map_events: self.state.elf_buildid.map_events.load(Ordering::Relaxed),
            elf_unmap_events: self.state.elf_buildid.unmap_events.load(Ordering::Relaxed),
            elf_mm_exit_events: self
                .state
                .elf_buildid
                .mm_exit_events
                .load(Ordering::Relaxed),
            elf_build_id_events: self
                .state
                .elf_buildid
                .build_id_events
                .load(Ordering::Relaxed),
            elf_aot_pack_hits: self.state.elf_buildid.aot_pack_hits.load(Ordering::Relaxed),
            elf_aot_pack_invalidations: self
                .state
                .elf_buildid
                .aot_pack_invalidations
                .load(Ordering::Relaxed),
            elf_active_mappings: self.state.elf_buildid.active_mapping_count(),
            elf_last_map_event: lock_or_recover(&self.state.elf_buildid.last_map_event).clone(),
            elf_last_matched_build_id: lock_or_recover(
                &self.state.elf_buildid.last_matched_build_id,
            )
            .clone(),
            elf_last_matched_load_bias: *lock_or_recover(
                &self.state.elf_buildid.last_matched_load_bias,
            ),
            dax_active,
            dax_stats,
            dax_bound_blks,
            stack_switch_mode: self.state.stack_switch_mode,
            single_store_cont_active: self.state.single_store_cont_active.load(Ordering::Acquire),
            sync_task_async_calls: self.state.sync_task_async_calls.load(Ordering::Relaxed),
        }
    }

    /// Request a consistent sparse VM snapshot via `unkernel`'s `IRQ_SNAPSHOT_BIT` +
    /// `wasm_snapshot_point` protocol.
    pub(crate) fn take_snapshot(
        &self,
        shell_path: String,
        drop_caches: bool,
        timeout: Duration,
    ) -> Result<VmSnapshot> {
        if !self.is_alive() {
            bail!("snapshot: VM is not running");
        }
        if self.state.module.get_export("kw_resume").is_none() {
            bail!("snapshot: kernel lacks kw_resume export");
        }
        // Wait briefly for any trailing vsock teardown frames (e.g. from the readiness probe)
        // to drain before asking the guest kernel to park.
        let drain_deadline = Instant::now() + Duration::from_millis(250).min(timeout);
        while Instant::now() < drain_deadline {
            let vsock_busy = self.vsock.has_inflight_for_snapshot();
            let net_busy = self.net.as_ref().is_some_and(|n| n.rx_len() > 0);
            if !vsock_busy && !net_busy {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }

        let (tx, rx) = mpsc::sync_channel::<Result<VmSnapshot>>(1);
        {
            let mut slot = lock_or_recover(&self.state.snapshot_waiter);
            if slot.is_some() {
                bail!("snapshot: another snapshot is already in progress");
            }
            *slot = Some(tx);
        }

        let bits = IRQ_SNAPSHOT_BIT | if drop_caches { IRQ_DROP_CACHES_BIT } else { 0 };
        self.state.set_irq_bits(bits);

        match rx.recv_timeout(timeout) {
            Ok(Ok(mut snap)) => {
                snap.shell_path = shell_path;
                Ok(snap)
            }
            Ok(Err(e)) => Err(e),
            Err(_) => {
                lock_or_recover(&self.state.snapshot_waiter).take();
                bail!("snapshot: timed out waiting for guest consistent point");
            }
        }
    }

    pub(crate) fn stop(&self) {
        if let Some(id) = lock_or_recover(&self.mem_shedder_id).take() {
            global_memory_coordinator().unregister_shedder(id);
        }
        self.state.stop_workers();
        *write_or_recover(&self.post_cmd_hook) = Arc::new(|| {});
    }
}

impl Drop for VmInstance {
    fn drop(&mut self) {
        self.stop();
    }
}

impl PooledVm for VmInstance {
    fn is_ready(&self) -> bool {
        self.is_alive()
    }

    fn shutdown(self) {
        self.stop();
        if Arc::strong_count(&self.state) == 1 {
            let ptr = self.state.memory.data().as_ptr().cast::<u8>().cast_mut();
            let len = self.state.host_accessible_memory_bytes();
            // SAFETY: All vCPU worker threads have exited (`stop()` completed) and `self`
            // holds the sole remaining `Arc<VmState>`; `len` excludes any `PROT_NONE` DAX aperture.
            let _ = unsafe { vm_pool::advise_idle_discard(ptr, len) };
        }
    }

    fn on_park_idle(&self) {
        let ptr = self.state.memory.data().as_ptr().cast::<u8>().cast_mut();
        let len = self.state.host_accessible_memory_bytes();
        // SAFETY: Non-destructive LRU demotion hint (`MADV_COLD` on Linux, no-op on macOS/Windows).
        unsafe { vm_pool::advise_cold_live_memory(ptr, len) };
    }

    fn estimated_rss_bytes(&self) -> usize {
        #[cfg(unix)]
        {
            let ptr = self.state.memory.data().as_ptr().cast::<u8>();
            if let Ok((resident_pages, _)) =
                vm_pool::query_resident_pages_for_range(ptr, self.state.memory_bytes)
            {
                // SAFETY: `sysconf(_SC_PAGESIZE)` is thread-safe and returns host page size.
                let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                if page > 0 {
                    return resident_pages.saturating_mul(page as usize);
                }
            }
        }
        self.state.memory_bytes
    }
}

fn validate_ready_probe(probe: &KwttyExecResult, cpus: u32) -> Result<()> {
    if probe.timed_out || probe.aborted || probe.exit_code != Some(0) {
        bail!(
            "guest Linux readiness probe failed (timed_out={}, aborted={}, exit={:?}): {}",
            probe.timed_out,
            probe.aborted,
            probe.exit_code,
            probe.stderr_lossy().trim()
        );
    }
    if cpus > 1 {
        let online = probe.stdout_lossy();
        if online.trim() != format!("0-{}", cpus - 1) {
            bail!(
                "requested {} vCPUs, guest reports online CPUs {:?}",
                cpus,
                online.trim()
            );
        }
    }
    Ok(())
}


#[cfg(test)]
mod tests;
