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

/// Compute the safe process-wide JIT core-instance ceiling for a given Wasmtime pooling
/// `total_core_instances` limit, always reserving generous headroom exclusively for Linux
/// kernel task `Store` instantiations (`fork`/`clone`/vCPU bringup) so guest JIT blocks
/// can never trigger `maximum concurrent limit of N for core instances reached`.
pub(crate) fn jit_instance_cap_for_pool(total_core_instances: Option<usize>) -> usize {
    let Some(total) = total_core_instances else {
        return usize::MAX;
    };
    let kernel_headroom = if total <= 256 {
        total / 2
    } else {
        (total / 4).clamp(256, 2048)
    };
    total.saturating_sub(kernel_headroom)
}

fn build_vm_engine_for_memory_inner(
    host_mem_bytes: Option<u64>,
    max_concurrent_vms: usize,
) -> Result<(Engine, bool, Option<usize>)> {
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
        // Guest JIT blocks each instantiate a lightweight core `Instance` sharing `env.memory`
        // and `env.table` (0 pooled memories/tables). On >= 4 GiB hosts, give core-instance
        // metadata generous headroom (up to 16,384 slots) so multi-process workloads (CPython,
        // gVisor, heavy shell pipelines) retain high JIT coverage alongside concurrent tasks.
        let base_instances = pool.get_total_core_instances();
        let target_instances = if base_instances >= 1024 {
            base_instances.saturating_mul(4).min(16_384)
        } else {
            base_instances
        };
        pool.total_core_instances(target_instances);
        #[cfg(all(unix, target_arch = "x86_64", feature = "wasm-stack-switching"))]
        {
            pool.max_tables_per_module(stack_switch::WRAPPED_KERNEL_TABLES_PER_MODULE)
                .max_memories_per_module(stack_switch::WRAPPED_KERNEL_MEMORIES_PER_MODULE)
                .table_elements(stack_switch::WRAPPED_KERNEL_MIN_TABLE_ELEMENTS);
        }
        cfg.async_stack_size(artifacts::pooling_async_stack_size(host_mem_bytes));
        cfg.allocation_strategy(wasmtime::InstanceAllocationStrategy::Pooling(pool));
        if let Ok(engine) = Engine::new(&cfg) {
            return Ok((engine, true, Some(target_instances as usize)));
        }
        // Safe automatic fallback to `OnDemand` if virtual address reservations fail
        // (e.g., strict `RLIMIT_AS` containers).
        let mut fallback = base_vm_config();
        fallback.parallel_compilation(false);
        fallback.cranelift_opt_level(OptLevel::Speed);
        let engine = Engine::new(&fallback)
            .map_err(|e| format_err!("failed to initialize Wasmtime engine: {e}"))?;
        return Ok((engine, false, None));
    }
    let engine = Engine::new(&cfg)
        .map_err(|e| format_err!("failed to initialize Wasmtime engine: {e}"))?;
    Ok((engine, false, None))
}

/// Construct a Wasmtime 52 [`Engine`] for `wasm-os` micro-VMs, automatically wiring
/// [`artifacts::apply_pooling_allocation_config`] (respecting `NANOCELL_OS_POOLING` and
/// auto-falling back cleanly to `OnDemand` on `< 384 MiB` containers or restricted VA limits).
///
/// Returns `(engine, pooling_enabled)`.
#[allow(dead_code)]
pub(crate) fn build_vm_engine_for_memory(
    host_mem_bytes: Option<u64>,
    max_concurrent_vms: usize,
) -> Result<(Engine, bool)> {
    let (engine, pooling, _) =
        build_vm_engine_for_memory_inner(host_mem_bytes, max_concurrent_vms)?;
    Ok((engine, pooling))
}

struct SharedEngineState {
    engine: Engine,
    pooling: bool,
    pool_core_instances: Option<usize>,
}

fn shared_engine_slot() -> &'static std::result::Result<SharedEngineState, String> {
    static ENGINE: OnceLock<std::result::Result<SharedEngineState, String>> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let max_vms = std::env::var("NANOCELL_OS_MAX_CONCURRENT_VMS")
            .ok()
            .and_then(|raw| raw.trim().parse::<usize>().ok())
            .map(|n| n.clamp(1, 64))
            .unwrap_or(DEFAULT_POOLING_MAX_CONCURRENT_VMS);
        build_vm_engine_for_memory_inner(detect_vm_host_memory_bytes(), max_vms)
            .map(|(engine, pooling, pool_core_instances)| SharedEngineState {
                engine,
                pooling,
                pool_core_instances,
            })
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
        .map(|s| s.engine.clone())
        .map_err(|e| format_err!("{e}"))
}

/// Returns `true` when the process-wide [`shared_engine`] was initialized with stock Wasmtime
/// `PoolingAllocationConfig`.
#[allow(dead_code)]
pub(crate) fn shared_engine_uses_pooling() -> bool {
    shared_engine_slot()
        .as_ref()
        .is_ok_and(|s| s.pooling)
}

/// Maximum concurrent JIT core instances permitted across the process-wide [`shared_engine`],
/// guaranteeing reserved pooling headroom for Linux kernel task `Store`s.
pub(crate) fn shared_engine_jit_instance_cap() -> usize {
    let total = shared_engine_slot()
        .as_ref()
        .ok()
        .and_then(|s| s.pool_core_instances);
    jit_instance_cap_for_pool(total)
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

const MAX_REGISTERED_IO_RINGS: usize = 32;
const MAX_TRACKED_ELF_MAPPINGS: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DaxRoMode {
    Disabled,
    Auto,
    Force,
}

#[derive(Clone, Copy, Debug)]
struct HostExtConfig {
    io_ring_enabled: bool,
    elf_buildid_enabled: bool,
    dax_ro_mode: DaxRoMode,
}

impl HostExtConfig {
    fn from_env() -> Self {
        let parse_bool = |key: &str, default: bool| -> bool {
            match std::env::var(key) {
                Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                    "0" | "false" | "off" | "no" => false,
                    "1" | "true" | "on" | "yes" | "auto" => true,
                    _ => default,
                },
                Err(_) => default,
            }
        };
        let dax_ro_mode = match std::env::var("NANOCELL_OS_DAX_RO") {
            Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "0" | "false" | "off" | "no" => DaxRoMode::Disabled,
                "1" | "true" | "on" | "yes" | "force" => DaxRoMode::Force,
                _ => DaxRoMode::Auto,
            },
            Err(_) => DaxRoMode::Auto,
        };
        Self {
            io_ring_enabled: parse_bool("NANOCELL_OS_IO_RING", true),
            elf_buildid_enabled: parse_bool("NANOCELL_OS_ELF_BUILDID", true),
            dax_ro_mode,
        }
    }

    #[cfg(test)]
    fn disabled() -> Self {
        Self {
            io_ring_enabled: false,
            elf_buildid_enabled: false,
            dax_ro_mode: DaxRoMode::Disabled,
        }
    }
}

fn select_dax_config_for_vm(memory_mib: u32) -> Option<DaxConfig> {
    if !dax_ro::supports_zero_copy_dax() || memory_mib < 96 {
        return None;
    }
    if memory_mib <= 192 {
        DaxConfig::new(8 * 1024 * 1024, dax_ro::DEFAULT_SLOT_BYTES).ok()
    } else {
        Some(DaxConfig::for_memory_budget_mib(memory_mib))
    }
}

/// Thin [`IoRingNetBackend`] adapter bridging shared-memory `kwnet` rings (`ring_id = 1`)
/// into [`SlirpNetStack`] while preserving `-EAGAIN` empty semantics and `-EMSGSIZE`
/// fallback for 64 KiB RX GRO superframes.
struct VmNetRingAdapter<'a>(&'a Arc<SlirpNetStack>);

impl IoRingNetBackend for VmNetRingAdapter<'_> {
    fn send_frame(&self, dev_id: u16, frame: &[u8]) -> i32 {
        if dev_id != 0 {
            return -io_ring::ENODEV;
        }
        self.0.send_frame(frame);
        i32::try_from(frame.len()).unwrap_or(i32::MAX)
    }

    fn rx_pending_len(&self, dev_id: u16) -> usize {
        if dev_id != 0 {
            return 0;
        }
        self.0.rx_len()
    }

    fn recv_frame_into(
        &self,
        dev_id: u16,
        max_cap: usize,
        write: &mut dyn FnMut(&[u8]),
    ) -> i32 {
        if dev_id != 0 {
            return -io_ring::ENODEV;
        }
        let pending = self.0.rx_len();
        if pending == 0 {
            return -io_ring::EAGAIN;
        }
        if pending > max_cap {
            return -io_ring::EMSGSIZE;
        }
        let n = self.0.recv_frame_into(max_cap, |frame| write(frame));
        if n == 0 {
            -io_ring::EAGAIN
        } else {
            i32::try_from(n).unwrap_or(i32::MAX)
        }
    }
}

#[derive(Clone)]
struct TrackedElfMapping {
    build_id_hex: Option<String>,
    load_bias: u64,
    text_start: u64,
    text_len: u64,
    flags: u8,
    matched_pack: Option<Arc<LoadedAotPack>>,
}

struct ElfBuildIdState {
    aot_registry: RwLock<Option<Arc<BuildIdAotRegistry>>>,
    mappings: Mutex<HashMap<u64, Vec<TrackedElfMapping>>>,
    map_events: AtomicU64,
    unmap_events: AtomicU64,
    mm_exit_events: AtomicU64,
    build_id_events: AtomicU64,
    aot_pack_hits: AtomicU64,
    aot_pack_invalidations: AtomicU64,
    last_map_event: Mutex<Option<KwElfNotifyEvent>>,
    last_matched_build_id: Mutex<Option<String>>,
    last_matched_load_bias: Mutex<Option<u64>>,
}

impl ElfBuildIdState {
    fn new(aot_registry: Option<Arc<BuildIdAotRegistry>>) -> Self {
        Self {
            aot_registry: RwLock::new(aot_registry),
            mappings: Mutex::new(HashMap::new()),
            map_events: AtomicU64::new(0),
            unmap_events: AtomicU64::new(0),
            mm_exit_events: AtomicU64::new(0),
            build_id_events: AtomicU64::new(0),
            aot_pack_hits: AtomicU64::new(0),
            aot_pack_invalidations: AtomicU64::new(0),
            last_map_event: Mutex::new(None),
            last_matched_build_id: Mutex::new(None),
            last_matched_load_bias: Mutex::new(None),
        }
    }

    fn set_registry(&self, reg: Option<Arc<BuildIdAotRegistry>>) {
        *write_or_recover(&self.aot_registry) = reg;
    }

    fn resolve_registry(&self) -> Option<Arc<BuildIdAotRegistry>> {
        if let Some(reg) = read_or_recover(&self.aot_registry).as_ref() {
            return Some(Arc::clone(reg));
        }
        let discovered = jit::aot_pack_registry();
        if let Some(ref reg) = discovered {
            *write_or_recover(&self.aot_registry) = Some(Arc::clone(reg));
        }
        discovered
    }

    fn on_map(&self, engine: &Engine, ev: &KwElfNotifyEvent) {
        self.map_events.fetch_add(1, Ordering::Relaxed);
        *lock_or_recover(&self.last_map_event) = Some(ev.clone());

        let build_id_hex = ev.build_id_hex();
        if build_id_hex.is_some() {
            self.build_id_events.fetch_add(1, Ordering::Relaxed);
        }

        let matched_pack = build_id_hex.as_deref().and_then(|hex| {
            aot_pack::validate_build_id(hex).ok()?;
            let reg = self.resolve_registry()?;
            match reg.load_pack_zero_epoch(Some(engine), hex) {
                Ok(Some(pack)) => {
                    self.aot_pack_hits.fetch_add(1, Ordering::Relaxed);
                    *lock_or_recover(&self.last_matched_build_id) = Some(hex.to_string());
                    *lock_or_recover(&self.last_matched_load_bias) = Some(ev.load_bias);
                    Some(pack)
                }
                _ => None,
            }
        });

        let mut map = lock_or_recover(&self.mappings);
        let total: usize = map.values().map(Vec::len).sum();
        if total >= MAX_TRACKED_ELF_MAPPINGS {
            // Bounded FIFO/arbitrary eviction so adversarial guests cannot exhaust host RAM.
            if let Some(&evict_key) = map.keys().next() {
                map.remove(&evict_key);
            }
        }
        let entry = map.entry(ev.mm_pgd).or_default();
        entry.retain(|m| !(m.text_start == ev.text_start && m.text_len == ev.text_len));
        entry.push(TrackedElfMapping {
            build_id_hex,
            load_bias: ev.load_bias,
            text_start: ev.text_start,
            text_len: ev.text_len,
            flags: ev.flags,
            matched_pack,
        });
    }

    fn on_unmap(&self, ev: &KwElfNotifyEvent) {
        if ev.event_kind == accel::KW_ELF_EV_MM_EXIT {
            self.mm_exit_events.fetch_add(1, Ordering::Relaxed);
            let removed = lock_or_recover(&self.mappings).remove(&ev.mm_pgd);
            // Drop per-process `Arc<LoadedAotPack>` references before evaluating eviction so
            // packs no longer pinned by any live process drop to `strong_count == 1` immediately.
            let had_matched_pack = removed
                .as_ref()
                .is_some_and(|v| v.iter().any(|m| m.matched_pack.is_some()));
            drop(removed);
            if had_matched_pack {
                let coord = global_memory_coordinator();
                let pressure = coord.cached_level();
                let profile = coord.profile();
                if (pressure >= PressureLevel::Soft || profile != MemProfile::Standard)
                    && let Some(reg) = self.resolve_registry()
                {
                    let budget = match (profile, pressure) {
                        (_, p) if p >= PressureLevel::Soft => 0,
                        (MemProfile::Tiny256, _) => 0,
                        (MemProfile::Tight512, _) => 8 * 1024 * 1024,
                        _ => 32 * 1024 * 1024,
                    };
                    let _ = reg.evict_unused_packs(budget);
                }
            }
            return;
        }
        self.unmap_events.fetch_add(1, Ordering::Relaxed);
        let req_end = ev.text_start.saturating_add(ev.text_len);
        type InvalidatedAotMapping = (Option<String>, Option<Arc<LoadedAotPack>>, u64, u64);
        let mut invalidated: Vec<InvalidatedAotMapping> = Vec::new();
        {
            let mut map = lock_or_recover(&self.mappings);
            if let Some(entries) = map.get_mut(&ev.mm_pgd) {
                entries.retain(|m| {
                    let seg_end = m.text_start.saturating_add(m.text_len);
                    let overlaps = ev.text_len > 0 && ev.text_start < seg_end && req_end > m.text_start;
                    if overlaps {
                        let link_va = if (m.flags & accel::KW_ELF_NOTIFY_F_PIE) != 0 {
                            ev.text_start.saturating_sub(m.load_bias)
                        } else {
                            ev.text_start
                        };
                        invalidated.push((
                            m.build_id_hex.clone(),
                            m.matched_pack.clone(),
                            link_va,
                            ev.text_len,
                        ));
                    }
                    !overlaps
                });
                if entries.is_empty() {
                    map.remove(&ev.mm_pgd);
                }
            }
        }
        if !invalidated.is_empty() {
            let reg = self.resolve_registry();
            for (build_id, pack, link_va, len) in invalidated {
                let mut did_invalidate = false;
                if let Some(p) = pack
                    && p.invalidate_va_range(link_va, len)
                {
                    did_invalidate = true;
                }
                if let (Some(r), Some(hex)) = (&reg, build_id.as_deref())
                    && r.invalidate_ro_segment(hex, link_va, len) > 0
                {
                    did_invalidate = true;
                }
                if did_invalidate {
                    self.aot_pack_invalidations.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn clear_on_snapshot_restore(&self) {
        lock_or_recover(&self.mappings).clear();
    }

    fn active_mapping_count(&self) -> usize {
        lock_or_recover(&self.mappings).values().map(Vec::len).sum()
    }
}

struct VmDaxInner {
    planned: Option<(usize, DaxConfig)>,
    manager: Option<Arc<DaxWindowManager>>,
    shared_map: Arc<DaxRoSharedMap>,
    blk_regions: HashMap<u32, Arc<DaxRoSharedRegion>>,
    blk_files: HashMap<u32, Arc<File>>,
    blk_fd_ids: HashMap<u32, DaxFileId>,
}

/// Lazy, backwards-compatible zero-double-cache DAX RO aperture controller bound to `memory 0`.
///
/// The `PROT_NONE` aperture overlay is NOT applied until the guest kernel explicitly invokes
/// `KWACCEL_OP_DAX_INFO` (inside `setup_arch` before `paging_init`) or `KWACCEL_OP_DAX_BIND_BLK`.
/// Older kernels that never query `KWACCEL_CAP_DAX_RO` keep 100% of `memory 0` as normal RW RAM.
struct VmDaxState {
    aperture_limit: AtomicUsize,
    inner: Mutex<VmDaxInner>,
}

impl VmDaxState {
    #[cfg(test)]
    fn new(
        memory_bytes: usize,
        planned: Option<(usize, DaxConfig)>,
        blk_files: HashMap<u32, Arc<File>>,
    ) -> Self {
        Self::with_shared_map(
            memory_bytes,
            planned,
            dax_ro::global_dax_ro_shared_map(),
            HashMap::new(),
            blk_files,
        )
    }

    fn with_shared_map(
        memory_bytes: usize,
        planned: Option<(usize, DaxConfig)>,
        shared_map: Arc<DaxRoSharedMap>,
        blk_regions: HashMap<u32, Arc<DaxRoSharedRegion>>,
        blk_files: HashMap<u32, Arc<File>>,
    ) -> Self {
        Self {
            aperture_limit: AtomicUsize::new(memory_bytes),
            inner: Mutex::new(VmDaxInner {
                planned,
                manager: None,
                shared_map,
                blk_regions,
                blk_files,
                blk_fd_ids: HashMap::new(),
            }),
        }
    }

    fn shared_map(&self) -> Arc<DaxRoSharedMap> {
        Arc::clone(&lock_or_recover(&self.inner).shared_map)
    }

    fn set_shared_map(&self, shared_map: Arc<DaxRoSharedMap>) {
        lock_or_recover(&self.inner).shared_map = shared_map;
    }

    fn blk_region(&self, blk_dev: u32) -> Option<Arc<DaxRoSharedRegion>> {
        lock_or_recover(&self.inner).blk_regions.get(&blk_dev).cloned()
    }

    #[inline]
    fn aperture_limit(&self) -> usize {
        self.aperture_limit.load(Ordering::Acquire)
    }

    fn is_planned(&self) -> bool {
        lock_or_recover(&self.inner).planned.is_some()
    }

    fn has_blk_file(&self, blk_dev: u32) -> bool {
        lock_or_recover(&self.inner).blk_files.contains_key(&blk_dev)
    }

    fn ensure_attached(
        &self,
        memory: &SharedMemory,
        memory_bytes: usize,
    ) -> std::result::Result<Arc<DaxWindowManager>, i32> {
        let mut inner = lock_or_recover(&self.inner);
        if let Some(ref mgr) = inner.manager {
            return Ok(Arc::clone(mgr));
        }
        let Some((dax_base, cfg)) = inner.planned else {
            return Err(-EOPNOTSUPP);
        };
        let end = dax_base
            .checked_add(cfg.aperture_bytes)
            .ok_or(-EINVAL_LINUX)?;
        if end > memory_bytes {
            return Err(-EINVAL_LINUX);
        }
        // SAFETY: `[dax_base, dax_base + cfg.aperture_bytes)` lies strictly inside `memory`
        // (which is owned by `VmState` and declared AFTER `dax` so `DaxWindowManager::drop`
        // restores `PROT_NONE` while `memory` is still live), is page-aligned, and is reserved
        // immediately by guest Linux's `kw_host_ext_setup_early()` -> `memblock_reserve()`.
        let dax_ptr = unsafe {
            memory
                .data()
                .as_ptr()
                .cast::<u8>()
                .cast_mut()
                .add(dax_base)
        };
        let mgr = unsafe { DaxWindowManager::attach_borrowed(dax_ptr, dax_base as u64, cfg) }
            .map_err(|e| e.to_errno())?;
        let mgr = Arc::new(mgr);
        inner.manager = Some(Arc::clone(&mgr));
        self.aperture_limit.store(dax_base, Ordering::Release);
        Ok(mgr)
    }

    fn dax_info(&self, memory: &SharedMemory, memory_bytes: usize) -> std::result::Result<KwDaxInfo, i32> {
        let mgr = self.ensure_attached(memory, memory_bytes)?;
        let cfg = mgr.config();
        let flags = if mgr.is_zero_copy() {
            accel::KWDAX_F_ZERO_COPY
        } else {
            0
        };
        Ok(KwDaxInfo {
            base_addr: mgr.guest_base(),
            aperture_bytes: cfg.aperture_bytes as u64,
            slot_bytes: cfg.slot_bytes as u32,
            page_size: dax_ro::os_page_size() as u32,
            flags,
            reserved: 0,
        })
    }

    fn bind_blk(
        &self,
        memory: &SharedMemory,
        memory_bytes: usize,
        blk_dev: u32,
    ) -> std::result::Result<(u32, u64), i32> {
        let mgr = self.ensure_attached(memory, memory_bytes)?;
        let mut inner = lock_or_recover(&self.inner);
        if let Some(&fd_id) = inner.blk_fd_ids.get(&blk_dev) {
            return Ok((fd_id, 0));
        }
        let file = inner
            .blk_files
            .get(&blk_dev)
            .cloned()
            .ok_or(-ENODEV)?;
        let fd_id = mgr.register_file(file).map_err(|e| e.to_errno())?;
        inner.blk_fd_ids.insert(blk_dev, fd_id);
        Ok((fd_id, 0))
    }

    fn map(
        &self,
        fd_id: u32,
        slot: u32,
        file_off: u64,
        len: u32,
    ) -> std::result::Result<(u32, u64), i32> {
        let mgr = lock_or_recover(&self.inner)
            .manager
            .clone()
            .ok_or(-EOPNOTSUPP)?;
        let info = if slot == accel::KWDAX_SLOT_AUTO {
            mgr.map_or_get(fd_id, file_off, len as usize)
        } else {
            mgr.map_slot_at(slot as usize, fd_id, file_off, len as usize)
        }
        .map_err(|e| e.to_errno())?;
        Ok((info.slot_idx as u32, info.guest_addr))
    }

    fn unmap(&self, slot: u32) -> std::result::Result<(), i32> {
        let mgr = lock_or_recover(&self.inner)
            .manager
            .clone()
            .ok_or(-EOPNOTSUPP)?;
        mgr.evict_slot(slot as usize).map_err(|e| e.to_errno())?;
        Ok(())
    }

    fn on_snapshot_restore(&self, memory_bytes: usize) {
        let mut inner = lock_or_recover(&self.inner);
        inner.blk_fd_ids.clear();
        // Drop any old manager so mapped slots return to PROT_NONE cleanly; guest restore
        // notifiers will re-bind via KWACCEL_OP_DAX_INFO / KWACCEL_OP_DAX_BIND_BLK.
        inner.manager = None;
        self.aperture_limit.store(memory_bytes, Ordering::Release);
    }

    fn snapshot_stats(&self) -> (bool, Option<DaxStatsSnapshot>, usize) {
        let inner = lock_or_recover(&self.inner);
        let active = inner.manager.is_some();
        let stats = inner.manager.as_ref().map(|m| m.stats());
        let bound = inner.blk_fd_ids.len();
        (active, stats, bound)
    }
}

/// Point-in-time telemetry snapshot for `KWACCEL_CAP_IO_RING | KWACCEL_CAP_ELF_BUILDID |
/// KWACCEL_CAP_DAX_RO` host extensions on a live [`VmInstance`].
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub(crate) struct HostExtStatsSnapshot {
    pub capabilities: u64,
    pub io_ring_registered_count: usize,
    pub io_ring_kicks: u64,
    pub io_ring_irqs_raised: u64,
    pub io_ring_blk: IoRingBlockStats,
    pub io_ring_vsock: Option<IoRingVsockStats>,
    pub io_ring_net_drained: u64,
    pub elf_map_events: u64,
    pub elf_unmap_events: u64,
    pub elf_mm_exit_events: u64,
    pub elf_build_id_events: u64,
    pub elf_aot_pack_hits: u64,
    pub elf_aot_pack_invalidations: u64,
    pub elf_active_mappings: usize,
    pub elf_last_map_event: Option<KwElfNotifyEvent>,
    pub elf_last_matched_build_id: Option<String>,
    pub elf_last_matched_load_bias: Option<u64>,
    pub dax_active: bool,
    pub dax_stats: Option<DaxStatsSnapshot>,
    pub dax_bound_blks: usize,
    pub stack_switch_mode: StackSwitchMode,
    pub single_store_cont_active: bool,
    pub sync_task_async_calls: u64,
}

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

/// Return a cloned base [`Linker<TaskStore>`] pre-populated with all stateless host functions
/// for `engine`, cached across VM starts and warm-boot snapshot restores.
///
/// Note: `"env"."memory"` (`SharedMemory`) is unique per VM instance and is bound into the
/// cloned linker by [`build_linker`] before creating the per-VM [`InstancePre`], ensuring
/// distinct VMs never share guest linear memory.
fn cached_base_linker(engine: &Engine) -> Result<Linker<TaskStore>> {
    static CACHE: OnceLock<Mutex<VecDeque<Linker<TaskStore>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(VecDeque::new()));
    {
        let guard = lock_or_recover(cache);
        if let Some(existing) = guard.iter().find(|l| Engine::same(l.engine(), engine)) {
            return Ok(existing.clone());
        }
    }
    let built = build_base_linker(engine)?;
    {
        let mut guard = lock_or_recover(cache);
        if let Some(existing) = guard.iter().find(|l| Engine::same(l.engine(), engine)) {
            return Ok(existing.clone());
        }
        while guard.len() >= MAX_CACHED_BASE_LINKERS {
            guard.pop_front();
        }
        guard.push_back(built.clone());
    }
    Ok(built)
}

fn build_linker(vm: &Arc<VmState>, store: &Store<TaskStore>) -> Result<Linker<TaskStore>> {
    let mut linker = cached_base_linker(&vm.engine)?;
    // 1. Shared linear memory (per-VM; must never be shared across distinct VMs)
    linker.define(store, "env", "memory", vm.memory.clone())?;
    Ok(linker)
}

fn build_base_linker(engine: &Engine) -> Result<Linker<TaskStore>> {
    let mut linker: Linker<TaskStore> = Linker::new(engine);

    // 2. Cooperative single-thread Wasmtime Fiber task switching & SMP bringup
    linker.func_wrap_async(
        "unkernel",
        "wasm_switch_to",
        |caller: Caller<'_, TaskStore>,
         (prev, next, is_new, prev_dead): (i64, i64, i32, i32)|
         -> Box<dyn Future<Output = Result<i64>> + Send + '_> {
            if caller.data().vm.exited.load(Ordering::Acquire) {
                return Box::new(ZstVmExitedFuture);
            }
            if prev == next && is_new == 0 && prev_dead == 0 {
                with_tls_switch_slot(|s| {
                    let _ = s.begin_switch(prev, next, false, false, InlineSwitchGlobals::default());
                });
                return Box::new(ZstSelfSwitchFuture);
            }
            let Some(handles) = caller.data().globals.as_ref() else {
                return Box::new(async { Err(format_err!("task globals not initialized")) });
            };
            let saved_globals = handles.save_inline(&caller);
            let decision = with_tls_switch_slot(|s| {
                s.begin_switch(prev, next, is_new != 0, prev_dead != 0, saved_globals)
            });
            match decision {
                FastSwitchDecision::SelfSwitch(_) => Box::new(ZstSelfSwitchFuture),
                FastSwitchDecision::PrevDead => Box::new(ZstTaskDeadFuture),
                FastSwitchDecision::Yield => Box::new(CooperativeYieldFuture {
                    state: CooperativeYieldState::Yielding {
                        caller,
                        yield_fut: ZstYieldFuture,
                    },
                }),
            }
        },
    )?;

    linker.func_wrap(
        "unkernel",
        "wasm_stack_drop",
        |_caller: Caller<'_, TaskStore>, task: i64| {
            with_tls_switch_slot(|s| s.record_dropped(task));
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_init_flag",
        |caller: Caller<'_, TaskStore>| -> i64 { caller.data().init_flag_val },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_cpu_count",
        |caller: Caller<'_, TaskStore>| caller.data().vm.cpus.len() as i32,
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_cpu_start",
        |caller: Caller<'_, TaskStore>, id: i32, idle: i64| -> Result<i32> {
            let data = caller.data();
            let vm = &data.vm;
            let Ok(cpu_id) = usize::try_from(id) else {
                return Ok(-ENODEV);
            };
            let Some(cpu) = vm.cpus.get(cpu_id) else {
                return Ok(-ENODEV);
            };
            if data.cpu_id != 0 || cpu_id == 0 {
                return Ok(-ENODEV);
            }
            if vm
                .atomic_word(data.init_flag_val as usize)
                .is_none_or(|word| word.load(Ordering::Acquire) != 2u32.to_le())
            {
                bail!("cannot start vCPU {id}: shared kernel data not initialized");
            }
            if cpu.started.swap(true, Ordering::SeqCst) {
                return Ok(-ENODEV);
            }
            if let Err(err) =
                vm.spawn_worker(cpu_id, format!("nanocell-os-cpu-{id}"), move |vm| {
                    let (mut store, instance) = instantiate_for_task(vm, cpu_id)?;
                    if vm.stack_switch_mode.is_native_continuations()
                        && instance
                            .get_export(&mut store, stack_switch::KW_VCPU_CONT_RUN_EXPORT)
                            .is_some()
                    {
                        return run_vcpu_cont_loop(
                            vm,
                            cpu_id,
                            store,
                            instance,
                            KW_CONT_ENTRY_SECONDARY_ENTRY,
                            idle,
                        );
                    }
                    let entry = instance
                        .get_typed_func::<i64, ()>(&mut store, "kw_secondary_entry")?;
                    let initial: TaskFiber = Box::pin(async move {
                        let res = entry.call_async(&mut store, idle).await;
                        (None, res)
                    });
                    run_vcpu_fiber_loop(vm, cpu_id, initial)
                })
            {
                cpu.started.store(false, Ordering::SeqCst);
                return Err(err);
            }
            Ok(0)
        },
    )?;

    // Rewritten atomic wait imports
    linker.func_wrap(
        ATOMIC_WAIT_IMPORT_MODULE,
        "atomic_wait32",
        |caller: Caller<'_, TaskStore>,
         base: u32,
         expected: u32,
         ns: i64,
         offset: u64|
         -> Result<i32> {
            let addr = u64::from(base)
                .checked_add(offset)
                .ok_or(wasmtime::Trap::MemoryOutOfBounds)?;
            let data = caller.data();
            data.vm.wait32(
                data.cpu_id,
                addr,
                expected,
                (ns >= 0).then(|| Duration::from_nanos(ns as u64)),
            )
        },
    )?;
    linker.func_wrap(
        ATOMIC_WAIT_IMPORT_MODULE,
        "atomic_wait64",
        |caller: Caller<'_, TaskStore>,
         base: u32,
         expected: u64,
         ns: i64,
         offset: u64|
         -> Result<i32> {
            let addr = u64::from(base)
                .checked_add(offset)
                .ok_or(wasmtime::Trap::MemoryOutOfBounds)?;
            let data = caller.data();
            data.vm.wait64(
                data.cpu_id,
                addr,
                expected,
                (ns >= 0).then(|| Duration::from_nanos(ns as u64)),
            )
        },
    )?;

    linker.func_wrap(
        "unkernel",
        "wasm_snapshot_point",
        |caller: Caller<'_, TaskStore>,
         result: i32,
         blocker: i64,
         free_map: i64,
         free_bits: i64|
         -> i32 {
            let vm = &caller.data().vm;
            let Some(waiter) = lock_or_recover(&vm.snapshot_waiter).take() else {
                return -16; // -EBUSY
            };
            if result != 0 {
                let who = vm.read_cstr(blocker as usize, 64);
                let _ = waiter.send(Err(format_err!(
                    "snapshot: guest errno {}{}",
                    -result,
                    if !who.is_empty() && who != "-" {
                        format!(", {who} did not park")
                    } else {
                        String::new()
                    }
                )));
                return 0;
            }
            if let Some(vsock) = vm.vsock.get()
                && vsock.has_inflight_for_snapshot()
            {
                let _ = waiter.send(Err(format_err!("snapshot: vsock traffic in flight")));
                return -16;
            }
            if let Some(net) = vm.net.get()
                && net.rx_len() > 0
            {
                let _ = waiter.send(Err(format_err!("snapshot: network frames in flight")));
                return -16;
            }

            let free_bits_usize = usize::try_from(free_bits).unwrap_or(0);
            let free_bytes = if free_bits_usize > 0 && free_map > 0 {
                let nbytes = free_bits_usize.div_ceil(8);
                vm.buffer(free_map as u64, nbytes as u64, vm.memory_bytes)
                    .map(|r| {
                        let mut bm = vec![0u8; r.len()];
                        vm.mem_read(r.start, &mut bm);
                        bm
                    })
            } else {
                None
            };

            let accessible = vm.host_accessible_memory_bytes();
            let chunks = match capture_sparse_memory(
                vm.memory_bytes,
                free_bytes.as_deref(),
                free_bits_usize,
                |off, dst| {
                    if off >= accessible || off.saturating_add(dst.len()) > accessible {
                        dst.fill(0);
                    } else {
                        vm.mem_read(off, dst);
                    }
                },
            ) {
                Ok(c) => c,
                Err(e) => {
                    let _ = waiter.send(Err(e));
                    return -16;
                }
            };

            let (vsock_guest_cid, vsock_rx_max) = vm
                .vsock
                .get()
                .map(|v| v.snapshot_state())
                .unwrap_or((3, 65_536));
            let net_mac = vm.net.get().map(|n| n.mac());
            let fingerprint = lock_or_recover(&vm.fingerprint).clone();
            let snap = VmSnapshot {
                fingerprint,
                cpus: vm.cpus.len() as u32,
                memory_bytes: vm.memory_bytes,
                monotonic_ns: vm.monotonic_ns(),
                vsock_guest_cid,
                vsock_rx_max,
                net_mac,
                shell_path: String::new(),
                chunks,
            };
            let _ = waiter.send(Ok(snap));
            0
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_dump_stacktrace",
        |caller: Caller<'_, TaskStore>, buf: i64, max: i64| {
            if max > 0 {
                caller.data().vm.mem_write(buf as usize, &[0u8]);
            }
        },
    )?;
    linker.func_wrap("unkernel", "wasm_driver_console_size", || -> i32 {
        (120 << 16) | 40
    })?;
    linker.func_wrap("unkernel", "wasm_sync_begin", || {})?;
    linker.func_wrap("unkernel", "wasm_sync_end", || {})?;
    linker.func_wrap(
        "unkernel",
        "wasm_mem_discard",
        |caller: Caller<'_, TaskStore>, addr: i64, len: i64| -> i32 {
            if addr < 0 || len < 0 {
                return -EINVAL_LINUX;
            }
            if len == 0 {
                return 0;
            }
            let vm = &caller.data().vm;
            match vm.discard_guest_ram(addr as u64, len as u64) {
                Ok(_) => 0,
                Err(errno) => errno,
            }
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_accel_op",
        |caller: Caller<'_, TaskStore>, desc_ptr: i64| -> i32 {
            let vm = &caller.data().vm;
            vm.accel
                .execute_with_ext(vm.as_ref(), vm.as_ref(), desc_ptr as u64)
        },
    )?;

    // 3. Multi-disk block driver (dev 0 = RO distro EROFS, dev 1 = optional RW/SQLite data disk)
    linker.func_wrap(
        "unkernel",
        "wasm_driver_block_info",
        |caller: Caller<'_, TaskStore>, dev: i32, info_ptr: i64| -> i32 {
            let vm = &caller.data().vm;
            let Ok(idx) = usize::try_from(dev) else {
                return -ENODEV;
            };
            let Some(disk) = vm.disks.get(idx) else {
                return -ENODEV;
            };
            let Some(info) = vm.buffer(info_ptr as u64, 16, 16) else {
                return -EIO;
            };
            let p = info.start;
            let mut flags = disk.flags();
            if vm.host_ext_cfg.io_ring_enabled {
                flags |= accel::KWBLK_F_IO_RING;
            }
            if disk.read_only()
                && vm.dax.is_planned()
                && vm.dax.has_blk_file(idx as u32)
            {
                flags |= accel::KWBLK_F_DAX_RO;
            }
            vm.mem_write_u64(p, disk.size());
            vm.mem_write_u32(p + 8, flags);
            vm.mem_write_u32(p + 12, 512);
            0
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_block_submit",
        |caller: Caller<'_, TaskStore>, req_ptr: i64| -> i32 {
            let vm = &caller.data().vm;
            let Some(header) = vm.buffer(req_ptr as u64, REQ_SEGS as u64, REQ_SEGS) else {
                return -EIO;
            };
            let p = header.start;
            let dev = vm.mem_read_u32(p) as usize;
            let op = vm.mem_read_u32(p + 4);
            let bytes = vm.mem_read_u64(p + 16);
            let nseg = vm.mem_read_u32(p + 24);
            let Some(disk) = vm.disks.get(dev) else {
                return -ENODEV;
            };
            let off = if op == OP_FLUSH {
                0
            } else {
                let Some(offset) = vm
                    .mem_read_u64(p + 8)
                    .checked_mul(512)
                    .filter(|&offset| offset <= disk.size() && bytes <= disk.size() - offset)
                else {
                    return -EIO;
                };
                offset
            };
            match op {
                OP_READ | OP_WRITE => {
                    if bytes > MAX_IO_BYTES as u64 {
                        return -EIO;
                    }
                    if op == OP_WRITE && disk.read_only() {
                        return -EROFS_LINUX;
                    }
                    let Some((segments, total)) =
                        vm.io_vectors(header.end as u64, nseg, true, bytes as usize)
                    else {
                        return -EIO;
                    };
                    if total as u64 != bytes {
                        return -EIO;
                    }
                    let mut cur_off = off;
                    if op == OP_WRITE {
                        with_io_scratch(total.min(65_536), |scratch| {
                            for range in segments.as_slice() {
                                for addr in range.clone().step_by(65_536) {
                                    let chunk = &mut scratch[..(range.end - addr).min(65_536)];
                                    vm.mem_read(addr, chunk);
                                    if let Err(e) = disk.write_at(cur_off, chunk) {
                                        return block_result(Err(e));
                                    }
                                    cur_off += chunk.len() as u64;
                                }
                            }
                            0
                        })
                    } else {
                        // Zero-copy streaming read directly from mmap / CoW block buffers into
                        // guest SharedMemory (and direct relaxed zero-fill for sparse holes).
                        for range in segments.as_slice() {
                            let seg_len = range.len();
                            let dst_addr = std::cell::Cell::new(range.start);
                            let res = disk.read_streaming(
                                cur_off,
                                seg_len,
                                &mut |src| {
                                    let pos = dst_addr.get();
                                    vm.mem_write(pos, src);
                                    dst_addr.set(pos + src.len());
                                },
                                &mut |zlen| {
                                    let pos = dst_addr.get();
                                    vm.mem_zero(pos, zlen);
                                    dst_addr.set(pos + zlen);
                                },
                            );
                            if res.is_err() || dst_addr.get() != range.end {
                                return -EIO;
                            }
                            cur_off += seg_len as u64;
                        }
                        0
                    }
                }
                OP_FLUSH => block_result(disk.flush()),
                OP_DISCARD => {
                    if disk.read_only() {
                        return -EROFS_LINUX;
                    }
                    block_result(disk.discard(off, bytes))
                }
                OP_WRITE_ZEROES => {
                    if disk.read_only() {
                        return -EROFS_LINUX;
                    }
                    block_result(disk.write_zeroes(off, bytes))
                }
                _ => -EOPNOTSUPP,
            }
        },
    )?;
    linker.func_wrap("unkernel", "wasm_driver_block_reap", || -> i64 { 0 })?;

    // 4. Virtio-vsock host bridge (kwtty 1022, 9P VFS 564, kwbox cmd 1020)
    linker.func_wrap(
        "unkernel",
        "wasm_driver_vsock_init",
        |caller: Caller<'_, TaskStore>, guest_cid: i32, rx_max: i32| -> i32 {
            let vm = &caller.data().vm;
            match vm.vsock.get() {
                Some(vsock) => {
                    let rc = vsock.driver_init(guest_cid as u32, rx_max as u32);
                    if rc >= 0 && vm.host_ext_cfg.io_ring_enabled {
                        rc | (accel::KWVSOCK_F_IO_RING as i32)
                    } else {
                        rc
                    }
                }
                None => -ENODEV,
            }
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_vsock_send",
        |caller: Caller<'_, TaskStore>, hdr_ptr: i64, data_ptr: i64, len: i32| -> i32 {
            let vm = &caller.data().vm;
            let Some(vsock) = vm.vsock.get() else {
                return -ENODEV;
            };
            let Some(header) = vm.buffer(hdr_ptr as u64, VSOCK_HEADER_SIZE as u64, VSOCK_HEADER_SIZE)
            else {
                return -EIO;
            };
            let Some(data) = vm.buffer(data_ptr as u64, len as u64, MAX_PACKET_BYTES) else {
                return -EIO;
            };
            let mut hdr = [0u8; VSOCK_HEADER_SIZE];
            vm.mem_read(header.start, &mut hdr);
            vsock.driver_send_from_guest(&hdr, data.len(), |dst| {
                if !dst.is_empty() {
                    vm.mem_read(data.start, dst);
                }
            })
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_vsock_rx_len",
        |caller: Caller<'_, TaskStore>| -> i32 {
            caller
                .data()
                .vm
                .vsock
                .get()
                .map(|v| v.driver_rx_len())
                .unwrap_or(0)
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_vsock_recv",
        |caller: Caller<'_, TaskStore>, buf_ptr: i64, max: i32| -> i32 {
            let vm = &caller.data().vm;
            let limit = MAX_PACKET_BYTES + VSOCK_HEADER_SIZE;
            let Ok(max_usize) = usize::try_from(max) else {
                return -EIO;
            };
            let (dst_addr, cap) = if buf_ptr != 0 {
                let cap = max_usize.min(limit);
                let Some(range) = vm.buffer(buf_ptr as u64, cap as u64, limit) else {
                    return -EIO;
                };
                (range.start, cap)
            } else {
                (0, 0)
            };
            let Some(vsock) = vm.vsock.get() else {
                return 0;
            };
            vsock.driver_recv_into(cap, |slice| {
                if !slice.is_empty() {
                    vm.mem_write(dst_addr, slice);
                }
            })
        },
    )?;
    linker.func_wrap("unkernel", "wasm_driver_vsock_keep", |_: i32, _: i32| -> i32 {
        0
    })?;

    // 5. Cranelift guest JIT (kw_host_jit_*)
    linker.func_wrap(
        "unkernel",
        "kw_host_jit_caps",
        |caller: Caller<'_, TaskStore>| -> i32 {
            let data = caller.data();
            let has_table = data.jit.table.is_some();
            let cpu = &data.vm.cpus[data.cpu_id];
            let has_hw_mmu = cpu.hw_mmu.as_ref().is_some_and(|m| m.is_ready());
            cpu.jit.caps(has_table, false, has_hw_mmu)
        },
    )?;
    linker.func_wrap_async(
        "unkernel",
        "kw_host_jit_compile",
        |mut caller: Caller<'_, TaskStore>, (ptr, len, slot, flags): (i64, i64, i32, i32)| {
            Box::new(async move {
                let vm = Arc::clone(&caller.data().vm);
                let Some(range) = vm.buffer(ptr as u64, len as u64, MAX_JIT_MODULE_BYTES) else {
                    return -1;
                };
                let cpu_id = caller.data().cpu_id;
                if !vm.cpus[cpu_id].jit.accepts(range.len()) {
                    return -1;
                }
                let mut wasm_bytes = vec![0u8; range.len()];
                vm.mem_read(range.start, &mut wasm_bytes);
                let guest_va = vm.cpus[cpu_id].hw_mmu.as_ref().map(|m| m.guest_va());
                let mut task_jit = std::mem::take(&mut caller.data_mut().jit);
                let rc = vm.cpus[cpu_id]
                    .jit
                    .compile_async(
                        &mut caller,
                        &vm.engine,
                        &vm.memory,
                        guest_va,
                        &mut task_jit,
                        &wasm_bytes,
                        slot as u32,
                        flags,
                    )
                    .await;
                caller.data_mut().jit = task_jit;
                rc
            })
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "kw_host_jit_free",
        |mut caller: Caller<'_, TaskStore>, slot: i32| {
            let vm = Arc::clone(&caller.data().vm);
            let cpu_id = caller.data().cpu_id;
            let mut task_jit = std::mem::take(&mut caller.data_mut().jit);
            vm.cpus[cpu_id].jit.free(&mut caller, &mut task_jit, slot as u32);
            caller.data_mut().jit = task_jit;
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "kw_host_jit_mmu",
        |caller: Caller<'_, TaskStore>, op: u32, a: u64, b: u64, c: u64| -> i32 {
            let data = caller.data();
            if op == hw_mmu::MMU_OP_DISCARD {
                return match data.vm.discard_guest_ram(a, b) {
                    Ok(_) => 1,
                    Err(e) if e == -EINVAL_LINUX => 0,
                    Err(_) => -6,
                };
            }
            let Some(ref mmu) = data.vm.cpus[data.cpu_id].hw_mmu else {
                return 0;
            };
            if op == hw_mmu::MMU_OP_BATCH {
                if a == 0 && b == 0 {
                    return mmu.flush_batch();
                }
                let Ok(count) = usize::try_from(b) else {
                    return 0;
                };
                if count == 0 || count > hw_mmu::MAX_BATCH_ENTRIES {
                    return 0;
                }
                let byte_len = count * hw_mmu::MmuBatchEntry::SIZE;
                let Some(range) = data.vm.buffer(
                    a,
                    byte_len as u64,
                    hw_mmu::MAX_BATCH_ENTRIES * hw_mmu::MmuBatchEntry::SIZE,
                ) else {
                    return 0;
                };
                let entries = with_io_scratch(byte_len, |buf| {
                    data.vm.mem_read(range.start, buf);
                    let mut out = Vec::with_capacity(count);
                    for arr in buf.as_chunks::<{ hw_mmu::MmuBatchEntry::SIZE }>().0 {
                        out.push(hw_mmu::MmuBatchEntry::from_le_bytes(arr));
                    }
                    out
                });
                let flush_now = (c & hw_mmu::BATCH_FLAG_DEFER) == 0;
                // Handle any `MMU_OP_DISCARD` items via SMP-wide `discard_guest_ram` so every
                // vCPU's `HwMmuAperture` + ASID cache drops stale aliases before `madvise`.
                let mut seg_start = 0usize;
                for i in 0..entries.len() {
                    if entries[i].op == hw_mmu::MMU_OP_DISCARD {
                        if i > seg_start {
                            let rc = mmu.exec_batch(&entries[seg_start..i], true);
                            if rc != 1 {
                                return rc;
                            }
                        } else {
                            let rc = mmu.flush_batch();
                            if rc != 1 {
                                return rc;
                            }
                        }
                        match data.vm.discard_guest_ram(entries[i].mem0_off, entries[i].len) {
                            Ok(_) => {}
                            Err(e) if e == -EINVAL_LINUX => return 0,
                            Err(_) => return -6,
                        }
                        seg_start = i + 1;
                    }
                }
                if seg_start < entries.len() {
                    return mmu.exec_batch(&entries[seg_start..], flush_now);
                }
                return 1;
            }
            mmu.handle_op(op, a, b, c)
        },
    )?;

    // 6. Policy-enforced user-space SLiRP NAT network driver
    linker.func_wrap(
        "unkernel",
        "wasm_driver_net_init",
        |caller: Caller<'_, TaskStore>, mac_ptr: i64| -> i64 {
            let vm = &caller.data().vm;
            let Some(net) = vm.net.get() else {
                return -1;
            };
            let Some(range) = vm.buffer(mac_ptr as u64, 6, 6) else {
                return -i64::from(EIO);
            };
            vm.mem_write(range.start, &net.mac());
            0
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_net_rx_len",
        |caller: Caller<'_, TaskStore>| -> i64 {
            caller
                .data()
                .vm
                .net
                .get()
                .map(|n| n.rx_len() as i64)
                .unwrap_or(0)
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_net_recv",
        |caller: Caller<'_, TaskStore>, buf_ptr: i64, max: i64| -> i64 {
            let vm = &caller.data().vm;
            if max < 0
                || (buf_ptr != 0
                    && vm
                        .buffer(
                            buf_ptr as u64,
                            (max as u64).min(MAX_PACKET_BYTES as u64),
                            MAX_PACKET_BYTES,
                        )
                        .is_none())
            {
                return -i64::from(EIO);
            }
            let Some(net) = vm.net.get() else {
                return 0;
            };
            let cap = if buf_ptr != 0 {
                (max as usize).min(MAX_PACKET_BYTES)
            } else {
                0
            };
            let full_len = net.recv_frame_into(cap, |slice| {
                if buf_ptr != 0 && !slice.is_empty() {
                    vm.mem_write(buf_ptr as usize, slice);
                }
            });
            full_len as i64
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_net_send",
        |caller: Caller<'_, TaskStore>, buf_ptr: i64, len: i64| -> i64 {
            let vm = &caller.data().vm;
            let Some(net) = vm.net.get() else {
                return -1;
            };
            let Some(range) = vm.buffer(buf_ptr as u64, len as u64, MAX_PACKET_BYTES) else {
                return -i64::from(EIO);
            };
            if range.len() <= 2048 {
                let mut stack_buf = [0u8; 2048];
                let frame = &mut stack_buf[..range.len()];
                vm.mem_read(range.start, frame);
                net.send_frame(frame);
            } else {
                with_io_scratch(range.len(), |frame| {
                    vm.mem_read(range.start, frame);
                    net.send_frame(frame);
                });
            }
            len
        },
    )?;

    // 7. Disabled headless peripheral stubs
    linker.func_wrap("unkernel", "wasm_driver_fb_init", || -> i64 {
        -i64::from(ENODEV)
    })?;
    linker.func_wrap("unkernel", "wasm_driver_fb_mode", || -> i32 { 0 })?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_fb_attach",
        |_: i64, _: i32, _: i32, _: i32, _: i32| -> i32 { -ENODEV },
    )?;
    linker.func_wrap("unkernel", "wasm_driver_virtio_init", |_: i32| -> i32 { 0 })?;
    linker.func_wrap("unkernel", "wasm_driver_virtio_features", |_: i32| -> i64 {
        0
    })?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_virtio_set_features",
        |_: i32, _: i64| -> i32 { 0 },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_virtio_config",
        |_: i32, _: i32, _: i64, _: i32, _: i32| {},
    )?;
    linker.func_wrap("unkernel", "wasm_driver_virtio_status", |_: i32, _: i32| {})?;
    linker.func_wrap("unkernel", "wasm_driver_virtio_queue_max", |_: i32, _: i32| -> i32 {
        0
    })?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_virtio_queue_set",
        |_: i32, _: i32, _: i32, _: i64, _: i64, _: i64| -> i32 { -ENODEV },
    )?;
    linker.func_wrap("unkernel", "wasm_driver_virtio_notify", |_: i32, _: i32| {})?;
    linker.func_wrap("unkernel", "wasm_driver_virtio_interrupt", |_: i32| -> i32 {
        0
    })?;
    linker.func_wrap("unkernel", "wasm_driver_shm_init", |_: i32| -> i32 { -ENODEV })?;
    linker.func_wrap("unkernel", "wasm_driver_shm_request", |_: i64, _: i32| -> i32 {
        0
    })?;
    linker.func_wrap("unkernel", "wasm_driver_shm_reply", |_: i32, _: i32| {})?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_shm_attach",
        |_: i32, _: i32, _: i32, _: i64, _: i64, _: i32| {},
    )?;
    linker.func_wrap("unkernel", "wasm_driver_shm_detach", |_: i32| {})?;
    linker.func_wrap("unkernel", "wasm_driver_input_init", || -> i64 {
        -i64::from(ENODEV)
    })?;
    linker.func_wrap("unkernel", "wasm_driver_input_read", |_: i64, _: i64| -> i64 {
        0
    })?;
    linker.func_wrap("unkernel", "wasm_driver_input_state", |_: i32| {})?;
    linker.func_wrap("unkernel", "wasm_driver_sound_init", || -> i64 {
        -i64::from(ENODEV)
    })?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_sound_event",
        |_: i32, _: i32, _: i32, _: i32| {},
    )?;
    linker.func_wrap("unkernel", "wasm_driver_sound_write", |_: i64, _: i64| -> i64 {
        0
    })?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_sound_capture_event",
        |_: i32, _: i32, _: i32, _: i32| {},
    )?;
    linker.func_wrap("unkernel", "wasm_driver_sound_read", |_: i64, _: i64| -> i64 {
        0
    })?;
    linker.func_wrap("unkernel", "wasm_driver_serial_init", || -> i32 { -ENODEV })?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_serial_set_signals",
        |_: i32, _: i32| {},
    )?;
    linker.func_wrap("unkernel", "wasm_driver_serial_status", |_: i32| -> i32 {
        0
    })?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_serial_read",
        |_: i32, _: i64, _: i32| -> i32 { 0 },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_serial_write",
        |_: i32, _: i64, _: i32| -> i32 { 0 },
    )?;
    linker.func_wrap("unkernel", "wasm_driver_serial_open", |_: i32| -> i32 {
        -ENODEV
    })?;
    linker.func_wrap("unkernel", "wasm_driver_serial_close", |_: i32| {})?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_serial_config",
        |_: i32, _: i32, _: i32| {},
    )?;
    linker.func_wrap("unkernel", "wasm_driver_usb_init", || -> i32 { -ENODEV })?;
    linker.func_wrap("unkernel", "wasm_driver_usb_port", |_: i32| -> i32 { 0 })?;
    linker.func_wrap("unkernel", "wasm_driver_usb_cancel", |_: i32| {})?;
    linker.func_wrap("unkernel", "wasm_driver_usb_port_op", |_: i32, _: i32| -> i32 {
        0
    })?;
    linker.func_wrap("unkernel", "wasm_driver_usb_reap", |_: i64, _: i32| -> i32 {
        0
    })?;
    linker.func_wrap("unkernel", "wasm_driver_usb_changed", || -> i32 { 0 })?;
    linker.func_wrap("unkernel", "wasm_driver_usb_submit", |_: i64| -> i32 {
        -ENODEV
    })?;
    linker.func_wrap("unkernel", "wasm_driver_camera_init", || -> i64 {
        -i64::from(ENODEV)
    })?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_camera_frame",
        |_: i64, _: i64, _: i64, _: i64| -> i64 { 0 },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_camera_stream",
        |_: i32, _: i32, _: i32, _: i32, _: i32, _: i32, _: i32| {},
    )?;
    linker.func_wrap("unkernel", "wasm_driver_bt_init", || -> i32 { -ENODEV })?;
    linker.func_wrap("unkernel", "wasm_driver_bt_status", || -> i32 { 0 })?;
    linker.func_wrap("unkernel", "wasm_driver_bt_info", |_: i32| -> i32 { 0 })?;
    linker.func_wrap("unkernel", "wasm_driver_bt_rx_len", |_: i32| -> i32 { 0 })?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_bt_recv",
        |_: i32, _: i64, _: i32| -> i32 { 0 },
    )?;
    linker.func_wrap("unkernel", "wasm_driver_bt_open", |_: i32| -> i32 {
        -ENODEV
    })?;
    linker.func_wrap("unkernel", "wasm_driver_bt_close", |_: i32| {})?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_bt_send",
        |_: i32, _: i64, _: i32| -> i32 { -ENODEV },
    )?;

    // 8. Minimal WASI snapshot_preview1 (13 imports)
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "args_sizes_get",
        |caller: Caller<'_, TaskStore>, argc_ptr: u32, size_ptr: u32| -> i32 {
            let vm = &caller.data().vm;
            if vm.buffer(u64::from(argc_ptr), 4, 4).is_none()
                || vm.buffer(u64::from(size_ptr), 4, 4).is_none()
            {
                return EFAULT;
            }
            let total: usize = vm.args.iter().map(|a| a.len()).sum();
            vm.mem_write_u32(argc_ptr as usize, vm.args.len() as u32);
            vm.mem_write_u32(size_ptr as usize, total as u32);
            ESUCCESS
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "args_get",
        |caller: Caller<'_, TaskStore>, argv_ptr: u32, buf_ptr: u32| -> i32 {
            let vm = &caller.data().vm;
            let total: usize = vm.args.iter().map(|a| a.len()).sum();
            if vm
                .buffer(u64::from(argv_ptr), (4 * vm.args.len()) as u64, vm.memory_bytes)
                .is_none()
                || vm
                    .buffer(u64::from(buf_ptr), total as u64, vm.memory_bytes)
                    .is_none()
            {
                return EFAULT;
            }
            let mut ptr = buf_ptr as usize;
            for (i, a) in vm.args.iter().enumerate() {
                vm.mem_write_u32(argv_ptr as usize + 4 * i, ptr as u32);
                vm.mem_write(ptr, a);
                ptr += a.len();
            }
            ESUCCESS
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "clock_time_get",
        |caller: Caller<'_, TaskStore>, id: i32, _prec: i64, time_ptr: u32| -> i32 {
            let data = caller.data();
            let vm = &data.vm;
            if vm.buffer(u64::from(time_ptr), 8, 8).is_none() {
                return EFAULT;
            }
            let ns = match id {
                0 => vm.realtime_ns(),
                1..=3 => vm.monotonic_ns_for_cpu(data.cpu_id),
                _ => return EINVAL,
            };
            vm.mem_write_u64(time_ptr as usize, ns);
            ESUCCESS
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "random_get",
        |caller: Caller<'_, TaskStore>, buf: u32, len: u32| -> i32 {
            let vm = &caller.data().vm;
            let Some(range) = vm.buffer(u64::from(buf), u64::from(len), MAX_IO_BYTES) else {
                return EFAULT;
            };
            let mut scratch = [0u8; 4096];
            for addr in range.clone().step_by(4096) {
                let chunk = &mut scratch[..(range.end - addr).min(4096)];
                if fill_random_strict(chunk).is_err() {
                    return WASI_EIO;
                }
                vm.mem_write(addr, chunk);
            }
            ESUCCESS
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_write",
        |caller: Caller<'_, TaskStore>, fd: i32, iovs: u32, n: u32, nwritten: u32| -> i32 {
            if fd != 1 && fd != 2 {
                return EBADF;
            }
            let vm = &caller.data().vm;
            if vm.buffer(u64::from(nwritten), 4, 4).is_none() {
                return EFAULT;
            }
            let Some((vectors, total)) = vm.io_vectors(u64::from(iovs), n, false, MAX_IO_BYTES)
            else {
                return EFAULT;
            };
            static MIRROR_CONSOLE: OnceLock<bool> = OnceLock::new();
            if *MIRROR_CONSOLE.get_or_init(|| {
                std::env::var("NANOCELL_OS_CONSOLE").is_ok_and(|v| {
                    matches!(
                        v.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                })
            }) {
                use std::io::Write;
                let mut stderr = std::io::stderr().lock();
                for range in vectors.as_slice() {
                    if !range.is_empty() {
                        with_io_scratch(range.len().min(65_536), |buf| {
                            for addr in range.clone().step_by(65_536) {
                                let take = (range.end - addr).min(buf.len());
                                vm.mem_read(addr, &mut buf[..take]);
                                let _ = stderr.write_all(&buf[..take]);
                            }
                        });
                    }
                }
            }
            vm.mem_write_u32(nwritten as usize, total as u32);
            ESUCCESS
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_read",
        |caller: Caller<'_, TaskStore>, fd: i32, iovs: u32, n: u32, nread: u32| -> i32 {
            let vm = &caller.data().vm;
            if vm.buffer(u64::from(nread), 4, 4).is_none() {
                return EFAULT;
            }
            let Some((vectors, _)) = vm.io_vectors(u64::from(iovs), n, false, MAX_IO_BYTES) else {
                return EFAULT;
            };
            let mut total = 0u32;
            if fd == 0 {
                if n > 0 {
                    return EAGAIN;
                }
            } else {
                let mut files = lock_or_recover(&vm.open_files);
                let Some(f) = files.get_mut(&(fd as u32)) else {
                    return EBADF;
                };
                for range in vectors.as_slice() {
                    let avail = f.data.len().saturating_sub(f.pos);
                    let take = range.len().min(avail);
                    if take > 0 {
                        vm.mem_write(range.start, &f.data[f.pos..f.pos + take]);
                        f.pos += take;
                        total += take as u32;
                    }
                    if take < range.len() {
                        break;
                    }
                }
            }
            vm.mem_write_u32(nread as usize, total);
            ESUCCESS
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_close",
        |caller: Caller<'_, TaskStore>, fd: i32| -> i32 {
            if lock_or_recover(&caller.data().vm.open_files)
                .remove(&(fd as u32))
                .is_some()
            {
                ESUCCESS
            } else {
                EBADF
            }
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_filestat_get",
        |caller: Caller<'_, TaskStore>, fd: i32, buf: u32| -> i32 {
            let vm = &caller.data().vm;
            if vm.buffer(u64::from(buf), 64, 64).is_none() {
                return EFAULT;
            }
            let (ftype, size) = match fd {
                0..=2 => (FILETYPE_CHARACTER_DEVICE, 0u64),
                3 => (FILETYPE_DIRECTORY, 0u64),
                _ => {
                    let files = lock_or_recover(&vm.open_files);
                    let Some(f) = files.get(&(fd as u32)) else {
                        return EBADF;
                    };
                    (FILETYPE_REGULAR_FILE, f.data.len() as u64)
                }
            };
            let mut stat = [0u8; 64];
            stat[16] = ftype;
            stat[24..32].copy_from_slice(&1u64.to_le_bytes());
            stat[32..40].copy_from_slice(&size.to_le_bytes());
            vm.mem_write(buf as usize, &stat);
            ESUCCESS
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_prestat_get",
        |caller: Caller<'_, TaskStore>, fd: i32, buf: u32| -> i32 {
            if fd != 3 {
                return EBADF;
            }
            let vm = &caller.data().vm;
            let Some(range) = vm.buffer(u64::from(buf), 8, 8) else {
                return EFAULT;
            };
            vm.mem_write_u32(range.start, 0);
            vm.mem_write_u32(range.start + 4, 1);
            ESUCCESS
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "path_open",
        |caller: Caller<'_, TaskStore>,
         dirfd: i32,
         _dirflags: i32,
         path_ptr: u32,
         path_len: u32,
         oflags: i32,
         _rb: i64,
         _ri: i64,
         _fdflags: i32,
         opened_ptr: u32|
         -> i32 {
            if dirfd != 3 {
                return EBADF;
            }
            if (oflags & 9) != 0 {
                return EROFS;
            }
            let vm = &caller.data().vm;
            let Some(path) = vm.buffer(u64::from(path_ptr), u64::from(path_len), 4096) else {
                return EFAULT;
            };
            if vm.buffer(u64::from(opened_ptr), 4, 4).is_none() {
                return EFAULT;
            }
            let mut name_bytes = vec![0u8; path.len()];
            vm.mem_read(path.start, &mut name_bytes);
            let name = String::from_utf8_lossy(&name_bytes);
            let clean = name.trim_start_matches(['/', '.']);
            if clean != "initrd" || vm.initrd.is_empty() {
                return ENOENT;
            }
            if (oflags & 2) != 0 {
                return ENOTDIR;
            }
            let mut files = lock_or_recover(&vm.open_files);
            if files.len() >= 1024 {
                return EMFILE;
            }
            let mut new_fd = 4u32;
            while files.contains_key(&new_fd) {
                new_fd += 1;
            }
            files.insert(
                new_fd,
                OpenInitrdFile {
                    data: Arc::clone(&vm.initrd),
                    pos: 0,
                },
            );
            vm.mem_write_u32(opened_ptr as usize, new_fd);
            ESUCCESS
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "poll_oneoff",
        |caller: Caller<'_, TaskStore>,
         inp: u32,
         out: u32,
         nsubs: i32,
         nevents: u32|
         -> Result<i32> {
            let vm = &caller.data().vm;
            if vm.exited.load(Ordering::SeqCst) {
                return Err(format_err!("vm_exited"));
            }
            if !(1..=1024).contains(&nsubs) {
                return Ok(EINVAL);
            }
            if vm
                .buffer(u64::from(inp), 48 * nsubs as u64, 48 * 1024)
                .is_none()
                || vm
                    .buffer(u64::from(out), 32 * nsubs as u64, 32 * 1024)
                    .is_none()
                || vm.buffer(u64::from(nevents), 4, 4).is_none()
            {
                return Ok(EFAULT);
            }

            #[derive(Clone, Copy, Default)]
            struct Sub {
                userdata: u64,
                tag: u8,
                clock_or_fd: u32,
                deadline: u64,
            }
            const INLINE_SUBS: usize = 8;
            let cpu_id = caller.data().cpu_id;
            let n = nsubs as usize;
            let mut inline_subs = [Sub::default(); INLINE_SUBS];
            let mut heap_subs = if n > INLINE_SUBS {
                Vec::with_capacity(n)
            } else {
                Vec::new()
            };
            let read_sub = |i: usize| -> Sub {
                let b = inp as usize + 48 * i;
                let userdata = vm.mem_read_u64(b);
                let mut t = [0u8; 1];
                vm.mem_read(b + 8, &mut t);
                let tag = t[0];
                let clock_or_fd = vm.mem_read_u32(b + 16);
                let deadline = if tag == EVENTTYPE_CLOCK {
                    let timeout = vm.mem_read_u64(b + 24);
                    let flags = vm.mem_read_u16(b + 40);
                    let now = if clock_or_fd == 0 {
                        vm.realtime_ns()
                    } else {
                        vm.monotonic_ns_for_cpu(cpu_id)
                    };
                    if (flags & SUBCLOCK_ABSTIME) != 0 {
                        timeout
                    } else {
                        now.saturating_add(timeout)
                    }
                } else {
                    0
                };
                Sub {
                    userdata,
                    tag,
                    clock_or_fd,
                    deadline,
                }
            };
            if n <= INLINE_SUBS {
                for (i, slot) in inline_subs.iter_mut().take(n).enumerate() {
                    *slot = read_sub(i);
                }
            } else {
                for i in 0..n {
                    heap_subs.push(read_sub(i));
                }
            }
            let subs: &[Sub] = if n <= INLINE_SUBS {
                &inline_subs[..n]
            } else {
                &heap_subs
            };

            let mut inline_evs = [(0u64, 0u16, 0u8, 0u64); INLINE_SUBS];
            let mut heap_evs: Vec<(u64, u16, u8, u64)> = Vec::new();
            let collect_ready =
                |inline_evs: &mut [(u64, u16, u8, u64); INLINE_SUBS],
                 heap_evs: &mut Vec<(u64, u16, u8, u64)>|
                 -> usize {
                    heap_evs.clear();
                    let mut count = 0usize;
                    for s in subs {
                        let ev = if s.tag == EVENTTYPE_CLOCK {
                            let now = if s.clock_or_fd == 0 {
                                vm.realtime_ns()
                            } else {
                                vm.monotonic_ns_for_cpu(cpu_id)
                            };
                            (now >= s.deadline).then_some((s.userdata, 0u16, s.tag, 0u64))
                        } else if s.tag == EVENTTYPE_FD_READ && s.clock_or_fd == 0 {
                            None
                        } else if s.tag == EVENTTYPE_FD_WRITE
                            && (s.clock_or_fd == 1 || s.clock_or_fd == 2)
                        {
                            Some((s.userdata, 0u16, s.tag, 0u64))
                        } else {
                            Some((s.userdata, EBADF as u16, s.tag, 0u64))
                        };
                        if let Some(ev) = ev {
                            if n <= INLINE_SUBS {
                                inline_evs[count] = ev;
                            } else {
                                heap_evs.push(ev);
                            }
                            count += 1;
                        }
                    }
                    count
                };

            let mut ev_count = collect_ready(&mut inline_evs, &mut heap_evs);
            if ev_count == 0 && !vm.exited.load(Ordering::SeqCst) {
                let mut min_wait_ns = u64::MAX;
                for s in subs {
                    if s.tag == EVENTTYPE_CLOCK {
                        let now = if s.clock_or_fd == 0 {
                            vm.realtime_ns()
                        } else {
                            vm.monotonic_ns_for_cpu(cpu_id)
                        };
                        min_wait_ns = min_wait_ns.min(s.deadline.saturating_sub(now));
                    }
                }
                let addr = vm.irq_addr.load(Ordering::Acquire);
                let max_wait_ns = if addr != 0 { 1_000_000_000 } else { 50_000_000 };
                let wait = Duration::from_nanos(min_wait_ns.min(max_wait_ns));
                if !wait.is_zero() {
                    if addr != 0 {
                        let _ = vm.wait_irq_word(caller.data().cpu_id, addr, wait)?;
                    } else {
                        std::thread::sleep(wait);
                    }
                }
                ev_count = collect_ready(&mut inline_evs, &mut heap_evs);
            }

            if vm.exited.load(Ordering::SeqCst) {
                return Err(format_err!("vm_exited"));
            }
            let ready_slice = if n <= INLINE_SUBS {
                &inline_evs[..ev_count]
            } else {
                &heap_evs[..ev_count]
            };
            for (i, (ud, err, ty, nb)) in ready_slice.iter().enumerate() {
                let b = out as usize + 32 * i;
                let mut ev = [0u8; 32];
                ev[0..8].copy_from_slice(&ud.to_le_bytes());
                ev[8..10].copy_from_slice(&err.to_le_bytes());
                ev[10] = *ty;
                ev[16..24].copy_from_slice(&nb.to_le_bytes());
                vm.mem_write(b, &ev);
            }
            vm.mem_write_u32(nevents as usize, ev_count as u32);
            Ok(ESUCCESS)
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "sched_yield",
        |caller: Caller<'_, TaskStore>| -> Result<i32> {
            if caller.data().vm.exited.load(Ordering::SeqCst) {
                return Err(format_err!("vm_exited"));
            }
            Ok(ESUCCESS)
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "proc_exit",
        |caller: Caller<'_, TaskStore>, _code: i32| -> Result<()> {
            caller.data().vm.trigger_exit();
            Err(format_err!("vm_exited"))
        },
    )?;

    Ok(linker)
}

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
        let (mut store, instance) = match instantiate_for_task(vm, cpu_id) {
            Ok(pair) => pair,
            Err(first_err) => {
                // Reclaim pooled core instances from any cached idle stores and retry once.
                if idle_stores.drain_idle() > 0 {
                    instantiate_for_task(vm, cpu_id)?
                } else {
                    return Err(first_err);
                }
            }
        };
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
    let mut pool_cfg = TaskStorePoolConfig::for_host_memory(
        (vm.memory_bytes >> 20) as u32,
        vm.cpus.len(),
    );
    if shared_engine_uses_pooling() {
        let jit_cap = shared_engine_jit_instance_cap();
        let per_store_cap = (jit_cap / 16).clamp(64, 512);
        pool_cfg.max_live_instances_per_store =
            pool_cfg.max_live_instances_per_store.min(per_store_cap);
    }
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
mod tests {
    use super::*;

    fn mk_probe(
        stdout: &[u8],
        exit_code: Option<i32>,
        timed_out: bool,
        aborted: bool,
    ) -> KwttyExecResult {
        KwttyExecResult {
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit_code,
            signal: None,
            timed_out,
            aborted,
        }
    }

    #[test]
    fn validate_ready_probe_rejects_timeout_abort_and_nonzero_for_single_cpu() {
        assert!(validate_ready_probe(&mk_probe(b"", Some(0), false, false), 1).is_ok());
        assert!(validate_ready_probe(&mk_probe(b"", Some(124), true, false), 1).is_err());
        assert!(validate_ready_probe(&mk_probe(b"", Some(130), false, true), 1).is_err());
        assert!(validate_ready_probe(&mk_probe(b"", Some(1), false, false), 1).is_err());
        assert!(validate_ready_probe(&mk_probe(b"", None, false, false), 1).is_err());

        assert!(validate_ready_probe(&mk_probe(b"0-3\n", Some(0), false, false), 4).is_ok());
        assert!(validate_ready_probe(&mk_probe(b"0-1\n", Some(0), false, false), 4).is_err());
        assert!(validate_ready_probe(&mk_probe(b"0-3\n", Some(0), true, false), 4).is_err());
    }

    #[test]
    fn yield_to_scheduler_suspends_once_then_delivers_resume_msg() {
        assert_eq!(std::mem::size_of::<ZstYieldFuture>(), 0);
        assert_eq!(std::mem::size_of::<ZstSelfSwitchFuture>(), 0);
        assert_eq!(std::mem::size_of::<ZstTaskDeadFuture>(), 0);
        assert_eq!(std::mem::size_of::<ZstVmExitedFuture>(), 0);

        let _guard = CpuSwitchScopeGuard::enter();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let globals = InlineSwitchGlobals::from_slice(&[9]).unwrap();
        let decision = with_tls_switch_slot(|s| s.begin_switch(10, 20, false, false, globals));
        assert_eq!(decision, FastSwitchDecision::Yield);

        let mut fut = std::pin::pin!(ZstYieldFuture);
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        with_tls_switch_slot(|s| {
            s.deliver_resume(ResumeMsg {
                prev_task: 77,
                globals,
            });
        });
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Some(msg)) => {
                assert_eq!(msg.prev_task, 77);
                assert_eq!(msg.globals.as_slice(), &[9]);
            }
            _ => panic!("expected Ready(Some(ResumeMsg))"),
        }
    }

    #[test]
    fn cached_base_linker_reuses_engine_and_isolates_per_vm_shared_memory() {
        let engine = shared_engine().unwrap();
        let mut l1 = cached_base_linker(&engine).unwrap();
        let mut l2 = cached_base_linker(&engine).unwrap();
        assert!(Engine::same(l1.engine(), &engine));
        assert!(Engine::same(l2.engine(), &engine));

        let mem1 = SharedMemory::new(&engine, MemoryType::shared(1, 1).unwrap()).unwrap();
        let mem2 = SharedMemory::new(&engine, MemoryType::shared(1, 1).unwrap()).unwrap();
        // SAFETY: `mem1` and `mem2` are freshly allocated, unshared test memories.
        unsafe {
            mem1.data()[0].get().write(0x11);
            mem2.data()[0].get().write(0x22);
        }

        let wasm = b"\0asm\x01\0\0\0";
        let module = Module::new(&engine, wasm).unwrap();

        let (workers_tx1, workers_rx1) = mpsc::channel();
        let (workers_tx2, workers_rx2) = mpsc::channel();
        let mk_vm = |mem: SharedMemory, tx, rx| {
            let jit_budget = Arc::new(Mutex::new(JitBudget::default()));
            Arc::new(VmState {
                engine: engine.clone(),
                module: module.clone(),
                stack_switch_mode: StackSwitchMode::HostTaskFiberFallback,
                single_store_cont_active: AtomicBool::new(false),
                sync_task_async_calls: AtomicU64::new(0),
                smp_migration_contract: Arc::new(SmpContinuationMigrationContract::new(1)),
                instance_pre: OnceLock::new(),
                mutable_global_names: OnceLock::new(),
                dax: VmDaxState::new(65_536, None, HashMap::new()),
                memory: mem,
                memory_bytes: 65_536,
                mem0_backing: None,
                mem0_file_backed_cow: AtomicBool::new(false),
                up_unguarded_init: false,
                up_mem_initialized: AtomicBool::new(false),
                up_reinit_lock: RwLock::new(()),
                boot_instant: Instant::now(),
                monotonic_offset_ns: AtomicU64::new(0),
                last_irq_ns: AtomicU64::new(0),
                irq_spin_hits: AtomicU64::new(0),
                irq_sleep_waits: AtomicU64::new(0),
                discard_ops: AtomicU64::new(0),
                reclaimed_guest_bytes: AtomicU64::new(0),
                args: Vec::new(),
                initrd: Arc::new(Vec::new()),
                disks: Vec::new(),
                irq_addr: AtomicUsize::new(0),
                kernel_end: AtomicUsize::new(0),
                fingerprint: Mutex::new(String::new()),
                jit_budget: Arc::clone(&jit_budget),
                cpus: vec![Vcpu {
                    started: AtomicBool::new(true),
                    jit: SharedJitState::with_budget(false, jit_budget),
                    hw_mmu: None,
                    wait_addr: AtomicU64::new(NO_WAIT),
                    wait_native: AtomicBool::new(false),
                    last_monotonic_ns: AtomicU64::new(0),
                    stores_created: AtomicUsize::new(0),
                }],
                open_files: Mutex::new(HashMap::new()),
                accel: AccelHost::new(),
                host_ext_cfg: HostExtConfig::disabled(),
                io_rings: Mutex::new(HashMap::new()),
                io_ring_blk: IoRingBlockAdapter::new(Vec::new()),
                io_ring_vsock: OnceLock::new(),
                io_ring_kicks: AtomicU64::new(0),
                io_ring_irqs_raised: AtomicU64::new(0),
                io_ring_net_drained: AtomicU64::new(0),
                elf_buildid: ElfBuildIdState::new(None),
                vsock: OnceLock::new(),
                net: OnceLock::new(),
                snapshot_waiter: Mutex::new(None),
                vcpu_pool: Arc::clone(global_vcpu_pool()),
                vcpu_handles: Mutex::new(Vec::new()),
                workers: Mutex::new(Some(Arc::new(tx))),
                workers_done: Mutex::new(rx),
                exited: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
            })
        };

        let vm1 = mk_vm(mem1, workers_tx1, workers_rx1);
        let vm2 = mk_vm(mem2, workers_tx2, workers_rx2);

        let store1 = Store::new(
            &engine,
            TaskStore {
                vm: Arc::clone(&vm1),
                cpu_id: 0,
                globals: None,
                init_flag_val: 0,
                jit: TaskJitState::with_budget(Arc::clone(&vm1.jit_budget)),
                limits: StoreLimitsBuilder::new().build(),
            },
        );
        let store2 = Store::new(
            &engine,
            TaskStore {
                vm: Arc::clone(&vm2),
                cpu_id: 0,
                globals: None,
                init_flag_val: 0,
                jit: TaskJitState::with_budget(Arc::clone(&vm2.jit_budget)),
                limits: StoreLimitsBuilder::new().build(),
            },
        );

        l1.define(&store1, "env", "memory", vm1.memory.clone()).unwrap();
        l2.define(&store2, "env", "memory", vm2.memory.clone()).unwrap();
        let _pre1 = l1.instantiate_pre(&module).unwrap();
        let _pre2 = l2.instantiate_pre(&module).unwrap();

        let mut b1 = [0u8; 1];
        let mut b2 = [0u8; 1];
        vm1.mem_read(0, &mut b1);
        vm2.mem_read(0, &mut b2);
        assert_eq!(b1[0], 0x11);
        assert_eq!(b2[0], 0x22);
    }

    fn mk_test_vm(engine: &Engine, module: Module) -> Arc<VmState> {
        let mem = SharedMemory::new(engine, MemoryType::shared(1, 1).unwrap()).unwrap();
        let (workers_tx, workers_rx) = mpsc::channel();
        let jit_budget = Arc::new(Mutex::new(JitBudget::default()));
        let up_unguarded_init = module.get_export("__wasm_init_memory_flag").is_none();
        Arc::new(VmState {
            engine: engine.clone(),
            module,
            stack_switch_mode: StackSwitchMode::HostTaskFiberFallback,
            single_store_cont_active: AtomicBool::new(false),
            sync_task_async_calls: AtomicU64::new(0),
            smp_migration_contract: Arc::new(SmpContinuationMigrationContract::new(1)),
            instance_pre: OnceLock::new(),
            mutable_global_names: OnceLock::new(),
            dax: VmDaxState::new(65_536, None, HashMap::new()),
            memory: mem,
            memory_bytes: 65_536,
            mem0_backing: None,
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
            args: Vec::new(),
            initrd: Arc::new(Vec::new()),
            disks: Vec::new(),
            irq_addr: AtomicUsize::new(0),
            kernel_end: AtomicUsize::new(0),
            fingerprint: Mutex::new(String::new()),
            jit_budget: Arc::clone(&jit_budget),
            cpus: vec![Vcpu {
                started: AtomicBool::new(true),
                jit: SharedJitState::with_budget(false, jit_budget),
                hw_mmu: None,
                wait_addr: AtomicU64::new(NO_WAIT),
                wait_native: AtomicBool::new(false),
                last_monotonic_ns: AtomicU64::new(0),
                stores_created: AtomicUsize::new(0),
            }],
            open_files: Mutex::new(HashMap::new()),
            accel: AccelHost::new(),
            host_ext_cfg: HostExtConfig::disabled(),
            io_rings: Mutex::new(HashMap::new()),
            io_ring_blk: IoRingBlockAdapter::new(Vec::new()),
            io_ring_vsock: OnceLock::new(),
            io_ring_kicks: AtomicU64::new(0),
            io_ring_irqs_raised: AtomicU64::new(0),
            io_ring_net_drained: AtomicU64::new(0),
            elf_buildid: ElfBuildIdState::new(None),
            vsock: OnceLock::new(),
            net: OnceLock::new(),
            snapshot_waiter: Mutex::new(None),
            vcpu_pool: Arc::clone(global_vcpu_pool()),
            vcpu_handles: Mutex::new(Vec::new()),
            workers: Mutex::new(Some(Arc::new(workers_tx))),
            workers_done: Mutex::new(workers_rx),
            exited: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        })
    }

    fn encode_globals_module(mutable_count: usize, immutable_count: usize) -> Vec<u8> {
        use wasm_encoder::{
            ConstExpr, ExportKind, ExportSection, GlobalSection, GlobalType, Module as EncModule,
            ValType,
        };
        let mut m = EncModule::new();
        let mut globals = GlobalSection::new();
        let mut exports = ExportSection::new();
        for i in 0..mutable_count {
            globals.global(
                GlobalType {
                    val_type: ValType::I32,
                    mutable: true,
                    shared: false,
                },
                &ConstExpr::i32_const((i + 1) as i32),
            );
            exports.export(&format!("g{i}"), ExportKind::Global, i as u32);
        }
        for j in 0..immutable_count {
            let idx = mutable_count + j;
            globals.global(
                GlobalType {
                    val_type: ValType::I32,
                    mutable: false,
                    shared: false,
                },
                &ConstExpr::i32_const(999),
            );
            exports.export(&format!("c{j}"), ExportKind::Global, idx as u32);
        }
        m.section(&globals);
        m.section(&exports);
        m.finish()
    }

    #[test]
    fn global_handles_inline_and_heap_save_and_restore() {
        let engine = shared_engine().unwrap();

        // 1. Inline path: 2 mutable + 1 immutable global -> Inline([..], 2).
        let inline_mod = Module::new(&engine, encode_globals_module(2, 1)).unwrap();
        let vm_inline = mk_test_vm(&engine, inline_mod.clone());
        let mut store = Store::new(
            &engine,
            TaskStore {
                vm: Arc::clone(&vm_inline),
                cpu_id: 0,
                globals: None,
                init_flag_val: 0,
                jit: TaskJitState::with_budget(Arc::clone(&vm_inline.jit_budget)),
                limits: StoreLimitsBuilder::new().build(),
            },
        );
        let inst = block_on_ready(Instance::new_async(&mut store, &inline_mod, &[])).unwrap();
        let handles = GlobalHandles::from_instance(&inst, &mut store).unwrap();
        assert!(matches!(handles, GlobalHandles::Inline(_, 2)));
        store.data_mut().globals = Some(handles);

        let mut target = [GlobalVal::I32(0); MAX_INLINE_GLOBALS];
        target[0] = GlobalVal::I32(111);
        target[1] = GlobalVal::I32(222);
        GlobalHandles::restore_store(&mut store, CpuGlobals::Inline(target, 2));
        assert_eq!(inst.get_global(&mut store, "g0").unwrap().get(&mut store).unwrap_i32(), 111);
        assert_eq!(inst.get_global(&mut store, "g1").unwrap().get(&mut store).unwrap_i32(), 222);
        assert_eq!(inst.get_global(&mut store, "c0").unwrap().get(&mut store).unwrap_i32(), 999);

        // 2. Heap fallback path: MAX_INLINE_GLOBALS + 2 mutable globals -> Heap(vec).
        let heap_count = MAX_INLINE_GLOBALS + 2;
        let heap_mod = Module::new(&engine, encode_globals_module(heap_count, 0)).unwrap();
        let vm_heap = mk_test_vm(&engine, heap_mod.clone());
        let mut hstore = Store::new(
            &engine,
            TaskStore {
                vm: Arc::clone(&vm_heap),
                cpu_id: 0,
                globals: None,
                init_flag_val: 0,
                jit: TaskJitState::with_budget(Arc::clone(&vm_heap.jit_budget)),
                limits: StoreLimitsBuilder::new().build(),
            },
        );
        let hinst = block_on_ready(Instance::new_async(&mut hstore, &heap_mod, &[])).unwrap();
        let hhandles = GlobalHandles::from_instance(&hinst, &mut hstore).unwrap();
        assert!(matches!(hhandles, GlobalHandles::Heap(ref v) if v.len() == heap_count));
        hstore.data_mut().globals = Some(hhandles);

        let vals: Vec<GlobalVal> = (0..heap_count)
            .map(|i| GlobalVal::I32((1000 + i) as i32))
            .collect();
        GlobalHandles::restore_store(&mut hstore, CpuGlobals::Heap(vals));
        for i in 0..heap_count {
            assert_eq!(
                hinst
                    .get_global(&mut hstore, &format!("g{i}"))
                    .unwrap()
                    .get(&mut hstore)
                    .unwrap_i32(),
                (1000 + i) as i32
            );
        }
    }

    #[test]
    fn wasm_switch_to_self_switch_returns_prev_without_yielding() {
        use wasm_encoder::{
            CodeSection, ConstExpr, EntityType, ExportKind, ExportSection, Function,
            FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction,
            Module as EncModule, TypeSection, ValType,
        };
        let _guard = CpuSwitchScopeGuard::enter();
        let engine = shared_engine().unwrap();

        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        // type 0: (i64, i64, i32, i32) -> i64  (wasm_switch_to)
        types
            .ty()
            .function([ValType::I64, ValType::I64, ValType::I32, ValType::I32], [ValType::I64]);
        // type 1: (i64) -> i64  (self_switch)
        types.ty().function([ValType::I64], [ValType::I64]);
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("unkernel", "wasm_switch_to", EntityType::Function(0));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(1);
        m.section(&funcs);

        let mut globals = GlobalSection::new();
        globals.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(7),
        );
        m.section(&globals);

        let mut exports = ExportSection::new();
        exports.export("self_switch", ExportKind::Func, 1);
        exports.export("g0", ExportKind::Global, 0);
        m.section(&exports);

        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(0));
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);

        let module = Module::new(&engine, m.finish()).unwrap();
        let vm = mk_test_vm(&engine, module);
        let (mut store, instance) = instantiate_for_task(&vm, 0).unwrap();
        let self_switch = instance
            .get_typed_func::<i64, i64>(&mut store, "self_switch")
            .unwrap();

        let ret = block_on_ready(self_switch.call_async(&mut store, 42)).unwrap();
        assert_eq!(ret, 42);
        with_tls_switch_slot(|s| {
            assert!(s.take_pending().is_none());
            assert_eq!(s.stats().fast_self_switches, 1);
        });
    }

    #[test]
    fn run_vcpu_fiber_loop_drains_dropped_tasks_in_place_preserving_capacity() {
        let engine = shared_engine().unwrap();
        let module = Module::new(&engine, b"\0asm\x01\0\0\0").unwrap();
        let vm = mk_test_vm(&engine, module);

        let initial: TaskFiber = Box::pin(async {
            with_tls_switch_slot(|s| {
                s.record_dropped(101);
                s.record_dropped(202);
            });
            (None, Ok(()))
        });

        run_vcpu_fiber_loop(&vm, 0, initial).unwrap();
        let mut rem = Vec::new();
        with_tls_switch_slot(|s| s.drain_dropped_into(&mut rem));
        assert!(rem.is_empty());
    }

    #[test]
    fn build_kernel_cmdline_appends_psi_zero_once_and_respects_limit() {
        assert_eq!(
            build_kernel_cmdline("console=hvc0 rdinit=/init"),
            b"console=hvc0 rdinit=/init psi=0\0"
        );
        assert_eq!(build_kernel_cmdline(""), b"psi=0\0");
        assert_eq!(
            build_kernel_cmdline("console=hvc0 psi=1"),
            b"console=hvc0 psi=1\0"
        );
        let max_len = "a".repeat(510);
        let out = build_kernel_cmdline(&max_len);
        assert_eq!(out.len(), 511);
        assert_eq!(*out.last().unwrap(), 0);

        // Tight-RAM container profiles lock `kw.cache` (`9M` on Tiny256, `12M` on Tight512)
        // unless already explicitly configured in the kernel cmdline.
        assert_eq!(
            build_kernel_cmdline_for_profile("console=hvc0", MemProfile::Tiny256),
            b"console=hvc0 psi=0 kw.cache=9M\0"
        );
        assert_eq!(
            build_kernel_cmdline_for_profile("console=hvc0", MemProfile::Tight512),
            b"console=hvc0 psi=0 kw.cache=12M\0"
        );
        assert_eq!(
            build_kernel_cmdline_for_profile("console=hvc0 kw.cache=16M", MemProfile::Tiny256),
            b"console=hvc0 kw.cache=16M psi=0\0"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_snapshot_memory_overlays_cow_raw_image_into_shared_memory() {
        let engine = shared_engine().unwrap();
        let module = Module::new(&engine, b"\0asm\x01\0\0\0").unwrap();
        let vm = mk_test_vm(&engine, module);
        // Dirty chunk 0 in SharedMemory before restore.
        vm.mem_write(0, &[0xEEu8; 64]);

        let mut chunk0 = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        chunk0[0..4].copy_from_slice(b"COW!");
        chunk0[4096..4100].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let snap = VmSnapshot {
            fingerprint: "test".to_string(),
            cpus: 1,
            memory_bytes: SNAPSHOT_CHUNK_SIZE,
            monotonic_ns: 99,
            vsock_guest_cid: 3,
            vsock_rx_max: 65_536,
            net_mac: None,
            shell_path: "/bin/sh".to_string(),
            chunks: vec![(0, chunk0)],
        };

        let dir = tempfile::tempdir().unwrap();
        let raw_path = crate::wasm_os::snapshot::cow_raw_path(dir.path(), "vm-test");
        crate::wasm_os::snapshot::write_cow_raw_image(&raw_path, &snap).unwrap();

        restore_snapshot_memory(&vm, &snap, SNAPSHOT_CHUNK_SIZE, None, Some(&raw_path));

        let mut hdr = [0u8; 4];
        vm.mem_read(0, &mut hdr);
        assert_eq!(&hdr, b"COW!");
        assert_eq!(vm.mem_read_u32(4096), 0x1234_5678);
        // Guest writes into CoW-mapped SharedMemory must remain private and not mutate backing file.
        vm.mem_write(0, b"PRIV");
        let file_bytes = std::fs::read(&raw_path).unwrap();
        assert_eq!(&file_bytes[0..4], b"COW!");

        // Also verify pinned `CowBackingImage::try_map_into_shared_memory` fast path.
        let backing = CowBackingImage::open(&raw_path, SNAPSHOT_CHUNK_SIZE).unwrap();
        restore_snapshot_memory(&vm, &snap, SNAPSHOT_CHUNK_SIZE, Some(&backing), None);
        vm.mem_read(0, &mut hdr);
        assert_eq!(&hdr, b"COW!");
    }

    #[test]
    fn phase2_host_imports_accel_discard_and_jit_mmu_bind_and_execute() {
        use wasm_encoder::{
            CodeSection, ConstExpr, EntityType, ExportKind, ExportSection, Function,
            FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction,
            Module as EncModule, TypeSection, ValType,
        };
        let engine = shared_engine().unwrap();

        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        // type 0: (i64) -> i32  (wasm_driver_accel_op)
        types.ty().function([ValType::I64], [ValType::I32]);
        // type 1: (i64, i64) -> i32  (wasm_mem_discard)
        types
            .ty()
            .function([ValType::I64, ValType::I64], [ValType::I32]);
        // type 2: (i32, i64, i64, i64) -> i32  (kw_host_jit_mmu)
        types.ty().function(
            [ValType::I32, ValType::I64, ValType::I64, ValType::I64],
            [ValType::I32],
        );
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("unkernel", "wasm_driver_accel_op", EntityType::Function(0));
        imports.import("unkernel", "wasm_mem_discard", EntityType::Function(1));
        imports.import("unkernel", "kw_host_jit_mmu", EntityType::Function(2));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0);
        funcs.function(1);
        funcs.function(2);
        m.section(&funcs);

        let mut globals = GlobalSection::new();
        globals.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(0),
        );
        m.section(&globals);

        let mut exports = ExportSection::new();
        exports.export("call_accel", ExportKind::Func, 3);
        exports.export("call_discard", ExportKind::Func, 4);
        exports.export("call_mmu", ExportKind::Func, 5);
        exports.export("g0", ExportKind::Global, 0);
        m.section(&exports);

        let mut code = CodeSection::new();
        let mut f_accel = Function::new([]);
        f_accel.instruction(&Instruction::LocalGet(0));
        f_accel.instruction(&Instruction::Call(0));
        f_accel.instruction(&Instruction::End);
        code.function(&f_accel);

        let mut f_discard = Function::new([]);
        f_discard.instruction(&Instruction::LocalGet(0));
        f_discard.instruction(&Instruction::LocalGet(1));
        f_discard.instruction(&Instruction::Call(1));
        f_discard.instruction(&Instruction::End);
        code.function(&f_discard);

        let mut f_mmu = Function::new([]);
        f_mmu.instruction(&Instruction::LocalGet(0));
        f_mmu.instruction(&Instruction::LocalGet(1));
        f_mmu.instruction(&Instruction::LocalGet(2));
        f_mmu.instruction(&Instruction::LocalGet(3));
        f_mmu.instruction(&Instruction::Call(2));
        f_mmu.instruction(&Instruction::End);
        code.function(&f_mmu);
        m.section(&code);

        let module = Module::new(&engine, m.finish()).unwrap();
        let vm = mk_test_vm(&engine, module);
        let (mut store, instance) = instantiate_for_task(&vm, 0).unwrap();

        // 1. wasm_driver_accel_op(OP_QUERY = 0) writes epoch, max op size, and capability bitmap.
        let desc_ptr = 4096usize;
        vm.mem_zero(desc_ptr, accel::KWACCEL_DESC_SIZE);
        vm.mem_write_u32(desc_ptr, accel::KWACCEL_ABI_VERSION);
        vm.mem_write_u32(desc_ptr + 4, accel::KWACCEL_OP_QUERY);
        let call_accel = instance
            .get_typed_func::<i64, i32>(&mut store, "call_accel")
            .unwrap();
        let rc = block_on_ready(call_accel.call_async(&mut store, desc_ptr as i64)).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(vm.mem_read_u32(desc_ptr + 12), 1);
        assert_eq!(vm.mem_read_u32(desc_ptr + 96), accel::KWACCEL_MAX_OP_BYTES as u32);
        let caps = vm.mem_read_u64(desc_ptr + 104);
        assert_ne!(caps & accel::KWACCEL_CAP_SHA256, 0);
        assert_ne!(caps & accel::KWACCEL_CAP_AES_256_GCM, 0);

        // Snapshot restore invalidates handles and advances the restore epoch tag.
        vm.accel.on_snapshot_restore();
        vm.mem_write_u32(desc_ptr + 12, 0);
        let rc2 = block_on_ready(call_accel.call_async(&mut store, desc_ptr as i64)).unwrap();
        assert_eq!(rc2, 0);
        assert_eq!(vm.mem_read_u32(desc_ptr + 12), 2);

        // 2. wasm_mem_discard succeeds on in-bounds range and rejects OOB / negative args.
        let call_discard = instance
            .get_typed_func::<(i64, i64), i32>(&mut store, "call_discard")
            .unwrap();
        assert_eq!(
            block_on_ready(call_discard.call_async(&mut store, (0, 65_536))).unwrap(),
            0
        );
        assert_eq!(
            block_on_ready(call_discard.call_async(&mut store, (0, 0))).unwrap(),
            0
        );
        assert_eq!(
            block_on_ready(call_discard.call_async(&mut store, (65_536, 4096))).unwrap(),
            -EINVAL_LINUX
        );
        assert_eq!(
            block_on_ready(call_discard.call_async(&mut store, (-1, 4096))).unwrap(),
            -EINVAL_LINUX
        );

        // 3. kw_host_jit_mmu returns 0 when HW MMU is inactive and handles DISCARD fallback.
        let call_mmu = instance
            .get_typed_func::<(i32, i64, i64, i64), i32>(&mut store, "call_mmu")
            .unwrap();
        assert_eq!(
            block_on_ready(call_mmu.call_async(&mut store, (1, 0x1000, 0x2000, 3))).unwrap(),
            0
        );
        assert_eq!(
            block_on_ready(call_mmu.call_async(
                &mut store,
                (hw_mmu::MMU_OP_DISCARD as i32, 0, 65_536, 0)
            ))
            .unwrap(),
            1
        );
        // Inactive HW MMU returns 0 cleanly on `MMU_OP_SWITCH_ASID` / `MMU_OP_BATCH` / `MMU_OP_EVICT_ASID`.
        assert_eq!(
            block_on_ready(call_mmu.call_async(
                &mut store,
                (hw_mmu::MMU_OP_SWITCH_ASID as i32, 0x1000, 0, 0)
            ))
            .unwrap(),
            0
        );
        assert_eq!(
            block_on_ready(call_mmu.call_async(
                &mut store,
                (hw_mmu::MMU_OP_BATCH as i32, 0, 0, 0)
            ))
            .unwrap(),
            0
        );
        assert_eq!(
            block_on_ready(call_mmu.call_async(
                &mut store,
                (hw_mmu::MMU_OP_EVICT_ASID as i32, 0x1000, 0, 0)
            ))
            .unwrap(),
            0
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn kw_host_jit_mmu_asid_switch_and_packed_batch_e2e() {
        use wasm_encoder::{
            CodeSection, ConstExpr, EntityType, ExportKind, ExportSection, Function,
            FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction,
            Module as EncModule, TypeSection, ValType,
        };
        let engine = shared_engine().unwrap();

        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function(
            [ValType::I32, ValType::I64, ValType::I64, ValType::I64],
            [ValType::I32],
        );
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import("unkernel", "kw_host_jit_mmu", EntityType::Function(0));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);

        let mut globals = GlobalSection::new();
        globals.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(0),
        );
        m.section(&globals);

        let mut exports = ExportSection::new();
        exports.export("call_mmu", ExportKind::Func, 1);
        m.section(&exports);

        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::Call(0));
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);

        let module = Module::new(&engine, m.finish()).unwrap();
        // 32 Wasm pages = 2 MiB `memory 0` with live `HwMmuAperture` attached!
        let mem_bytes = 32 * 65_536usize;
        let mem = SharedMemory::new(&engine, MemoryType::shared(32, 32).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&mem, mem_bytes).expect("mem0 backing on Unix");
        let aperture = HwMmuAperture::new(&engine, Arc::clone(&backing)).expect("4 GiB aperture");
        let gran = u64::from(aperture.granularity());

        let (workers_tx, workers_rx) = mpsc::channel();
        let jit_budget = Arc::new(Mutex::new(JitBudget::default()));
        let vm = Arc::new(VmState {
            engine: engine.clone(),
            module: module.clone(),
            stack_switch_mode: StackSwitchMode::HostTaskFiberFallback,
            single_store_cont_active: AtomicBool::new(false),
            sync_task_async_calls: AtomicU64::new(0),
            smp_migration_contract: Arc::new(SmpContinuationMigrationContract::new(1)),
            instance_pre: OnceLock::new(),
            mutable_global_names: OnceLock::new(),
            dax: VmDaxState::new(mem_bytes, None, HashMap::new()),
            memory: mem,
            memory_bytes: mem_bytes,
            mem0_backing: Some(backing),
            mem0_file_backed_cow: AtomicBool::new(false),
            up_unguarded_init: true,
            up_mem_initialized: AtomicBool::new(false),
            up_reinit_lock: RwLock::new(()),
            boot_instant: Instant::now(),
            monotonic_offset_ns: AtomicU64::new(0),
            last_irq_ns: AtomicU64::new(0),
            irq_spin_hits: AtomicU64::new(0),
            irq_sleep_waits: AtomicU64::new(0),
            discard_ops: AtomicU64::new(0),
            reclaimed_guest_bytes: AtomicU64::new(0),
            args: Vec::new(),
            initrd: Arc::new(Vec::new()),
            disks: Vec::new(),
            irq_addr: AtomicUsize::new(0),
            kernel_end: AtomicUsize::new(0),
            fingerprint: Mutex::new(String::new()),
            jit_budget: Arc::clone(&jit_budget),
            cpus: vec![Vcpu {
                started: AtomicBool::new(true),
                jit: SharedJitState::with_budget(false, jit_budget),
                hw_mmu: Some(aperture),
                wait_addr: AtomicU64::new(NO_WAIT),
                wait_native: AtomicBool::new(false),
                last_monotonic_ns: AtomicU64::new(0),
                stores_created: AtomicUsize::new(0),
            }],
            open_files: Mutex::new(HashMap::new()),
            accel: AccelHost::new(),
            host_ext_cfg: HostExtConfig::disabled(),
            io_rings: Mutex::new(HashMap::new()),
            io_ring_blk: IoRingBlockAdapter::new(Vec::new()),
            io_ring_vsock: OnceLock::new(),
            io_ring_kicks: AtomicU64::new(0),
            io_ring_irqs_raised: AtomicU64::new(0),
            io_ring_net_drained: AtomicU64::new(0),
            elf_buildid: ElfBuildIdState::new(None),
            vsock: OnceLock::new(),
            net: OnceLock::new(),
            snapshot_waiter: Mutex::new(None),
            vcpu_pool: Arc::clone(global_vcpu_pool()),
            vcpu_handles: Mutex::new(Vec::new()),
            workers: Mutex::new(Some(Arc::new(workers_tx))),
            workers_done: Mutex::new(workers_rx),
            exited: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });

        let mut store = Store::new(
            &engine,
            TaskStore {
                vm: Arc::clone(&vm),
                cpu_id: 0,
                globals: None,
                init_flag_val: 0,
                jit: TaskJitState::with_budget(Arc::clone(&vm.jit_budget)),
                limits: StoreLimitsBuilder::new().build(),
            },
        );
        store.set_epoch_deadline(u64::MAX);
        let linker = build_linker(&vm, &store).unwrap();
        let pre = linker.instantiate_pre(&module).unwrap();
        let instance = block_on_ready(pre.instantiate_async(&mut store)).unwrap();
        let call_mmu = instance
            .get_typed_func::<(i32, i64, i64, i64), i32>(&mut store, "call_mmu")
            .unwrap();

        // 1. Activate ASID 0x1000 via `kw_host_jit_mmu(MMU_OP_SWITCH_ASID = 6)`.
        assert_eq!(
            block_on_ready(call_mmu.call_async(
                &mut store,
                (hw_mmu::MMU_OP_SWITCH_ASID as i32, 0x1000, 0, 0)
            ))
            .unwrap(),
            1
        );

        // 2. Pack 64 contiguous `MAP` descriptors into guest `memory 0` and execute via `MMU_OP_BATCH = 7`.
        let batch_buf = 0x1000usize;
        let va_base = 0x0500_0000u64;
        let data_m0_base = 4 * gran; // keep batch_buf at page 0 separate
        let mut raw = Vec::with_capacity(64 * hw_mmu::MmuBatchEntry::SIZE);
        for i in 0..64u64 {
            let e = hw_mmu::MmuBatchEntry {
                op: hw_mmu::MMU_OP_MAP,
                prot: hw_mmu::MMU_PROT_RW,
                guest_va: va_base + i * gran,
                mem0_off: data_m0_base + i * gran,
                len: gran,
            };
            raw.extend_from_slice(&e.to_le_bytes());
        }
        vm.mem_write(batch_buf, &raw);
        let mmu = vm.cpus[0].hw_mmu.as_ref().unwrap();
        mmu.reset_stats();
        assert_eq!(
            block_on_ready(call_mmu.call_async(
                &mut store,
                (hw_mmu::MMU_OP_BATCH as i32, batch_buf as i64, 64, 0)
            ))
            .unwrap(),
            1
        );
        assert_eq!(mmu.stats().alias_map_syscalls, 1);

        // 3. Pack 64 contiguous 4 KiB RELRO `PROTECT(R)` descriptors into guest `memory 0` -> 1 OS mprotect!
        raw.clear();
        for p in 0..64u64 {
            let e = hw_mmu::MmuBatchEntry {
                op: hw_mmu::MMU_OP_PROTECT,
                prot: hw_mmu::MMU_PROT_R,
                guest_va: va_base + p * 4096,
                mem0_off: 0,
                len: 4096,
            };
            raw.extend_from_slice(&e.to_le_bytes());
        }
        vm.mem_write(batch_buf, &raw);
        mmu.reset_stats();
        assert_eq!(
            block_on_ready(call_mmu.call_async(
                &mut store,
                (hw_mmu::MMU_OP_BATCH as i32, batch_buf as i64, 64, 0)
            ))
            .unwrap(),
            1
        );
        assert_eq!(mmu.stats().protect_syscalls, 1);

        // 4. Switch to ASID 0x2000, map same shared RO range, then switch back 0x2000 -> 0x1000:
        //    shared RO range stays live with 0 map/unmap syscalls!
        assert_eq!(
            block_on_ready(call_mmu.call_async(
                &mut store,
                (hw_mmu::MMU_OP_SWITCH_ASID as i32, 0x2000, 0x1000, 0)
            ))
            .unwrap(),
            1
        );
        assert_eq!(
            block_on_ready(call_mmu.call_async(
                &mut store,
                (
                    hw_mmu::MMU_OP_MAP as i32,
                    va_base as i64,
                    data_m0_base as i64,
                    (((64 * 4096u64) << 8) | u64::from(hw_mmu::MMU_PROT_R)) as i64,
                )
            ))
            .unwrap(),
            1
        );
        mmu.reset_stats();
        assert_eq!(
            block_on_ready(call_mmu.call_async(
                &mut store,
                (hw_mmu::MMU_OP_SWITCH_ASID as i32, 0x1000, 0x2000, 0)
            ))
            .unwrap(),
            1
        );
        let st = mmu.stats();
        assert_eq!(st.asid_switches, 1);
        assert_eq!(st.alias_map_syscalls, 0);
        assert_eq!(st.unmap_syscalls, 0);
        assert!(st.asid_kept_shared_ro_granules >= (64 * 4096) / gran);

        // 5. Evict ASID 0x1000 cleanly via `MMU_OP_EVICT_ASID = 8`.
        assert_eq!(
            block_on_ready(call_mmu.call_async(
                &mut store,
                (hw_mmu::MMU_OP_EVICT_ASID as i32, 0x1000, 0, 0)
            ))
            .unwrap(),
            1
        );
    }

    #[test]
    fn up_unguarded_active_data_and_start_preserve_live_kernel_memory_on_fork() {
        use wasm_encoder::{
            CodeSection, ConstExpr, DataSection, EntityType, ExportKind, ExportSection, Function,
            FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction,
            MemoryType as EncMemType, Module as EncModule, StartSection, TypeSection, ValType,
        };
        let engine = shared_engine().unwrap();

        // Build a synthetic UP kernel module (no `__wasm_init_memory_flag`) with:
        // - an active data segment writing 0x1111_1111 at offset 16
        // - a `(start)` function unconditionally zeroing [64..128) via `memory.fill`
        // - `_end` global = 4096
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([], []);
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);

        let mut globals = GlobalSection::new();
        globals.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(0),
        );
        globals.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: false,
                shared: false,
            },
            &ConstExpr::i32_const(4096),
        );
        m.section(&globals);

        let mut exports = ExportSection::new();
        exports.export("g0", ExportKind::Global, 0);
        exports.export("_end", ExportKind::Global, 1);
        m.section(&exports);

        m.section(&StartSection { function_index: 0 });

        let mut code = CodeSection::new();
        let mut f_start = Function::new([]);
        f_start.instruction(&Instruction::I32Const(64));
        f_start.instruction(&Instruction::I32Const(0));
        f_start.instruction(&Instruction::I32Const(64));
        f_start.instruction(&Instruction::MemoryFill(0));
        f_start.instruction(&Instruction::End);
        code.function(&f_start);
        m.section(&code);

        let mut data = DataSection::new();
        data.active(0, &ConstExpr::i32_const(16), 0x1111_1111u32.to_le_bytes());
        m.section(&data);

        let module = Module::new(&engine, m.finish()).unwrap();
        let vm = mk_test_vm(&engine, module);
        assert!(vm.up_unguarded_init);

        // First instantiation (boot): initializes active data (offset 16) and zeroes BSS (64).
        let (_store0, _inst0) = instantiate_for_task(&vm, 0).unwrap();
        assert_eq!(vm.mem_read_u32(16), 0x1111_1111);
        assert_eq!(vm.mem_read_u32(64), 0);

        // Simulate live kernel mutating `.data` (offset 16) and `.bss` (offset 64).
        vm.mem_write_u32(16, 0xAAAA_BBBB);
        vm.mem_write_u32(64, 0xCAFE_BABE);

        // Second instantiation (forked task Store): MUST preserve live kernel `.data` & `.bss`!
        let (_store1, _inst1) = instantiate_for_task(&vm, 0).unwrap();
        assert_eq!(vm.mem_read_u32(16), 0xAAAA_BBBB);
        assert_eq!(vm.mem_read_u32(64), 0xCAFE_BABE);
    }

    #[test]
    fn pooled_spawn_worker_isolates_panic_and_reuses_thread_with_zero_leaks() {
        let engine = shared_engine().unwrap();
        let module = Module::new(&engine, b"\0asm\x01\0\0\0").unwrap();
        let pool = Arc::new(VcpuThreadPool::new(vcpu_pool::VcpuPoolConfig {
            max_idle_threads: 2,
            min_idle_threads: 1,
            max_total_threads: Some(2),
            stack_size_bytes: vcpu_pool::TIGHT_RAM_STACK_SIZE_BYTES,
            idle_timeout: None,
            apply_vcpu_qos: true,
        }));

        let mk_vm_with_pool = |pool: &Arc<VcpuThreadPool>| -> Arc<VmState> {
            let mem = SharedMemory::new(&engine, MemoryType::shared(1, 1).unwrap()).unwrap();
            let (workers_tx, workers_rx) = mpsc::channel();
            let jit_budget = Arc::new(Mutex::new(JitBudget::default()));
            Arc::new(VmState {
                engine: engine.clone(),
                module: module.clone(),
                stack_switch_mode: StackSwitchMode::HostTaskFiberFallback,
                single_store_cont_active: AtomicBool::new(false),
                sync_task_async_calls: AtomicU64::new(0),
                smp_migration_contract: Arc::new(SmpContinuationMigrationContract::new(1)),
                instance_pre: OnceLock::new(),
                mutable_global_names: OnceLock::new(),
                dax: VmDaxState::new(65_536, None, HashMap::new()),
                memory: mem,
                memory_bytes: 65_536,
                mem0_backing: None,
                mem0_file_backed_cow: AtomicBool::new(false),
                up_unguarded_init: false,
                up_mem_initialized: AtomicBool::new(false),
                up_reinit_lock: RwLock::new(()),
                boot_instant: Instant::now(),
                monotonic_offset_ns: AtomicU64::new(0),
                last_irq_ns: AtomicU64::new(0),
                irq_spin_hits: AtomicU64::new(0),
                irq_sleep_waits: AtomicU64::new(0),
                discard_ops: AtomicU64::new(0),
                reclaimed_guest_bytes: AtomicU64::new(0),
                args: Vec::new(),
                initrd: Arc::new(Vec::new()),
                disks: Vec::new(),
                irq_addr: AtomicUsize::new(0),
                kernel_end: AtomicUsize::new(0),
                fingerprint: Mutex::new(String::new()),
                jit_budget: Arc::clone(&jit_budget),
                cpus: vec![Vcpu {
                    started: AtomicBool::new(true),
                    jit: SharedJitState::with_budget(false, jit_budget),
                    hw_mmu: None,
                    wait_addr: AtomicU64::new(NO_WAIT),
                    wait_native: AtomicBool::new(false),
                    last_monotonic_ns: AtomicU64::new(0),
                    stores_created: AtomicUsize::new(0),
                }],
                open_files: Mutex::new(HashMap::new()),
                accel: AccelHost::new(),
                host_ext_cfg: HostExtConfig::disabled(),
                io_rings: Mutex::new(HashMap::new()),
                io_ring_blk: IoRingBlockAdapter::new(Vec::new()),
                io_ring_vsock: OnceLock::new(),
                io_ring_kicks: AtomicU64::new(0),
                io_ring_irqs_raised: AtomicU64::new(0),
                io_ring_net_drained: AtomicU64::new(0),
                elf_buildid: ElfBuildIdState::new(None),
                vsock: OnceLock::new(),
                net: OnceLock::new(),
                snapshot_waiter: Mutex::new(None),
                vcpu_pool: Arc::clone(pool),
                vcpu_handles: Mutex::new(Vec::new()),
                workers: Mutex::new(Some(Arc::new(workers_tx))),
                workers_done: Mutex::new(workers_rx),
                exited: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
            })
        };

        // 1. Worker panicking triggers VM exit, does not poison pool, and returns OS thread.
        let vm_panic = mk_vm_with_pool(&pool);
        vm_panic
            .spawn_worker(0, "test-panic-vcpu".into(), |_vm| -> Result<()> {
                panic!("simulated vcpu panic");
            })
            .unwrap();
        vm_panic.stop_workers();
        assert!(vm_panic.exited.load(Ordering::Acquire));
        let st1 = pool.stats();
        assert_eq!(st1.spawned_threads, 1);
        assert_eq!(st1.active_threads, 0);
        assert_eq!(st1.idle_threads, 1);

        // 2. Subsequent VM deterministically reuses the exact same pooled OS thread.
        let vm_reuse = mk_vm_with_pool(&pool);
        let ran = Arc::new(AtomicBool::new(false));
        let ran_bg = Arc::clone(&ran);
        vm_reuse
            .spawn_worker(0, "test-reuse-vcpu".into(), move |_vm| -> Result<()> {
                ran_bg.store(true, Ordering::Release);
                Ok(())
            })
            .unwrap();
        vm_reuse.stop_workers();
        assert!(ran.load(Ordering::Acquire));
        let st2 = pool.stats();
        assert_eq!(st2.spawned_threads, 1);
        assert_eq!(st2.reused_dispatches, 1);
        assert_eq!(st2.active_threads, 0);
        assert_eq!(st2.idle_threads, 1);

        pool.shutdown();
        assert_eq!(pool.stats().live_threads, 0);
    }

    #[test]
    fn native_atomic_waiter_irq_wakeup_and_exit_unblock_up_vcpu() {
        let engine = shared_engine().unwrap();
        let module = Module::new(&engine, b"\0asm\x01\0\0\0").unwrap();
        let vm = mk_test_vm(&engine, module);
        let irq_off = 64usize;
        vm.irq_addr.store(irq_off, Ordering::Release);
        vm.mem_write_u32(irq_off, 0);

        // 1. Host `set_irq_bits` wakes parked UP `wait_irq_word` via native `__ulock`/`SYS_futex`.
        let vm_bg = Arc::clone(&vm);
        let waker = std::thread::spawn(move || {
            while vm_bg.cpus[0].wait_addr.load(Ordering::SeqCst) != irq_off as u64 {
                std::thread::yield_now();
            }
            assert!(vm_bg.cpus[0].wait_native.load(Ordering::SeqCst));
            let t0 = Instant::now();
            vm_bg.set_irq_bits(IRQ_VSOCK_BIT);
            t0
        });

        let rc = vm
            .wait_irq_word(0, irq_off, Duration::from_secs(2))
            .expect("native irq wait should succeed");
        let wake_sent = waker.join().unwrap();
        let wake_us = wake_sent.elapsed().as_micros();
        assert!(
            rc == vcpu_pool::AtomicWaitResult::Woken as i32
                || rc == vcpu_pool::AtomicWaitResult::NotEqual as i32,
            "unexpected wait_irq_word result: {rc}"
        );
        assert_ne!(vm.mem_read_u32(irq_off) & IRQ_VSOCK_BIT, 0);
        assert_eq!(vm.cpus[0].wait_addr.load(Ordering::SeqCst), NO_WAIT);
        assert!(!vm.cpus[0].wait_native.load(Ordering::SeqCst));
        eprintln!("[vm] native AtomicWaiter host->guest IRQ wakeup latency: {wake_us} us");

        // 2. `trigger_exit` cleanly unblocks a parked native IRQ waiter even when word == 0.
        vm.mem_write_u32(irq_off, 0);
        let vm_exit = Arc::clone(&vm);
        let killer = std::thread::spawn(move || {
            while vm_exit.cpus[0].wait_addr.load(Ordering::SeqCst) != irq_off as u64 {
                std::thread::yield_now();
            }
            vm_exit.trigger_exit();
        });
        let exit_res = vm.wait_irq_word(0, irq_off, Duration::from_secs(5));
        killer.join().unwrap();
        assert!(exit_res.is_err(), "trigger_exit must return vm_exited");
    }

    #[test]
    fn build_vm_engine_pooling_auto_fallback_and_compat_tag_parity() {
        // Ultra-tight 256 MiB container (< 384 MiB) falls back cleanly to OnDemand.
        let (eng_256, pooled_256) = build_vm_engine_for_memory(Some(256 << 20), 4).unwrap();
        assert!(
            !pooled_256,
            "256 MiB container must auto-fallback to OnDemand unless NANOCELL_OS_POOLING=1"
        );

        // Standard 8 GiB host enables PoolingAllocationConfig (unless NANOCELL_OS_POOLING=0).
        let (eng_8g, pooled_8g) = build_vm_engine_for_memory(Some(8 << 30), 4).unwrap();
        let env_disabled = std::env::var("NANOCELL_OS_POOLING")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "off" | "no"));
        if !env_disabled {
            assert!(pooled_8g, "8 GiB host should enable PoolingAllocationConfig");
        }

        // Precompile compatibility hash MUST match cold_compile_engine() so .cwasm AOT
        // artifacts compile on cold_compile_engine() and load zero-copy into shared_engine()!
        let cold = cold_compile_engine().unwrap();
        assert_eq!(
            artifacts::engine_compat_tag(&cold),
            artifacts::engine_compat_tag(&eng_256)
        );
        assert_eq!(
            artifacts::engine_compat_tag(&cold),
            artifacts::engine_compat_tag(&eng_8g)
        );
        let shared = shared_engine().unwrap();
        assert_eq!(
            artifacts::engine_compat_tag(&cold),
            artifacts::engine_compat_tag(&shared)
        );
    }

    #[test]
    fn vm_state_host_ext_wires_io_ring_elf_buildid_and_dax_ro_end_to_end() {
        use std::io::Write;
        use std::sync::atomic::AtomicU8;

        let engine = shared_engine().unwrap();
        let module = Module::new(&engine, b"\0asm\x01\0\0\0").unwrap();

        // 16 MiB SharedMemory: bottom 15 MiB normal guest RAM, top 1 MiB reserved for DAX aperture.
        let pages = 256u32; // 16 MiB
        let memory_bytes = (pages as usize) * 65_536;
        let mem = SharedMemory::new(&engine, MemoryType::shared(pages, pages).unwrap()).unwrap();

        // Create a 128 KiB RO backing file with deterministic pattern.
        let tmp = tempfile::tempdir().unwrap();
        let img_path = tmp.path().join("ro-test.img");
        let img_bytes: Vec<u8> = (0..(128 * 1024))
            .map(|i| ((i * 73 + 19) & 0xFF) as u8)
            .collect();
        std::fs::write(&img_path, &img_bytes).unwrap();
        let ro_file = Arc::new(File::open(&img_path).unwrap());
        let ro_disk: Arc<dyn BlockDevice> =
            Arc::new(crate::wasm_os::disk::ReadOnlyFileDisk::from_file(Arc::clone(&ro_file)).unwrap());

        let dax_cfg = DaxConfig::new(1024 * 1024, dax_ro::DEFAULT_SLOT_BYTES).unwrap();
        let dax_base = memory_bytes - dax_cfg.aperture_bytes;
        let mut blk_files = HashMap::new();
        blk_files.insert(0u32, Arc::clone(&ro_file));

        let (workers_tx, workers_rx) = mpsc::channel();
        let jit_budget = Arc::new(Mutex::new(JitBudget::default()));
        let vm = Arc::new(VmState {
            engine: engine.clone(),
            module,
            stack_switch_mode: StackSwitchMode::HostTaskFiberFallback,
            single_store_cont_active: AtomicBool::new(false),
            sync_task_async_calls: AtomicU64::new(0),
            smp_migration_contract: Arc::new(SmpContinuationMigrationContract::new(1)),
            instance_pre: OnceLock::new(),
            mutable_global_names: OnceLock::new(),
            dax: VmDaxState::new(memory_bytes, Some((dax_base, dax_cfg)), blk_files),
            memory: mem,
            memory_bytes,
            mem0_backing: None,
            mem0_file_backed_cow: AtomicBool::new(false),
            up_unguarded_init: false,
            up_mem_initialized: AtomicBool::new(false),
            up_reinit_lock: RwLock::new(()),
            boot_instant: Instant::now(),
            monotonic_offset_ns: AtomicU64::new(0),
            last_irq_ns: AtomicU64::new(0),
            irq_spin_hits: AtomicU64::new(0),
            irq_sleep_waits: AtomicU64::new(0),
            discard_ops: AtomicU64::new(0),
            reclaimed_guest_bytes: AtomicU64::new(0),
            args: Vec::new(),
            initrd: Arc::new(Vec::new()),
            disks: vec![Arc::clone(&ro_disk)],
            irq_addr: AtomicUsize::new(0),
            kernel_end: AtomicUsize::new(0),
            fingerprint: Mutex::new(String::new()),
            jit_budget: Arc::clone(&jit_budget),
            cpus: vec![Vcpu {
                started: AtomicBool::new(true),
                jit: SharedJitState::with_budget(false, jit_budget),
                hw_mmu: None,
                wait_addr: AtomicU64::new(NO_WAIT),
                wait_native: AtomicBool::new(false),
                last_monotonic_ns: AtomicU64::new(0),
                stores_created: AtomicUsize::new(0),
            }],
            open_files: Mutex::new(HashMap::new()),
            accel: AccelHost::new(),
            host_ext_cfg: HostExtConfig {
                io_ring_enabled: true,
                elf_buildid_enabled: true,
                dax_ro_mode: DaxRoMode::Force,
            },
            io_rings: Mutex::new(HashMap::new()),
            io_ring_blk: IoRingBlockAdapter::single(Arc::clone(&ro_disk)),
            io_ring_vsock: OnceLock::new(),
            io_ring_kicks: AtomicU64::new(0),
            io_ring_irqs_raised: AtomicU64::new(0),
            io_ring_net_drained: AtomicU64::new(0),
            elf_buildid: ElfBuildIdState::new(None),
            vsock: OnceLock::new(),
            net: OnceLock::new(),
            snapshot_waiter: Mutex::new(None),
            vcpu_pool: Arc::clone(global_vcpu_pool()),
            vcpu_handles: Mutex::new(Vec::new()),
            workers: Mutex::new(Some(Arc::new(workers_tx))),
            workers_done: Mutex::new(workers_rx),
            exited: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });

        let irq_off = 0x100usize;
        vm.irq_addr.store(irq_off, Ordering::Release);
        vm.mem_write_u32(irq_off, 0);

        // 1. QUERY advertises all 3 host-ext bits.
        let write_desc = |vm: &VmState, addr: usize, opcode: u32, handle: u32, in_addr: u64, in_len: u32, out_addr: u64, out_cap: u32, param: i32| {
            let mut raw = [0u8; accel::KWACCEL_DESC_SIZE];
            raw[0..4].copy_from_slice(&accel::KWACCEL_ABI_VERSION.to_le_bytes());
            raw[4..8].copy_from_slice(&opcode.to_le_bytes());
            raw[12..16].copy_from_slice(&handle.to_le_bytes());
            raw[16..24].copy_from_slice(&in_addr.to_le_bytes());
            raw[28..32].copy_from_slice(&in_len.to_le_bytes());
            raw[32..40].copy_from_slice(&out_addr.to_le_bytes());
            raw[44..48].copy_from_slice(&out_cap.to_le_bytes());
            raw[100..104].copy_from_slice(&param.to_le_bytes());
            vm.mem_write(addr, &raw);
        };

        let desc_addr = 0x200usize;
        write_desc(&vm, desc_addr, accel::KWACCEL_OP_QUERY, 0, 0, 0, 0, 0, 0);
        assert_eq!(vm.accel.execute_with_ext(vm.as_ref(), vm.as_ref(), desc_addr as u64), 0);
        let caps = vm.mem_read_u64(desc_addr + 104);
        assert_ne!(caps & accel::KWACCEL_CAP_IO_RING, 0);
        assert_ne!(caps & accel::KWACCEL_CAP_ELF_BUILDID, 0);
        assert_ne!(caps & accel::KWACCEL_CAP_DAX_RO, 0);

        // 2. IO_RING register + block READ SQE + kick + coalesced IRQ 15.
        let ring_base = 0x4000usize;
        let data_buf = 0x1_0000usize;
        let region_bytes = io_ring::ring_region_size(64, 64) as u32;
        {
            // SAFETY: Single-threaded test view over `SharedMemory::data()`.
            let cells: &[AtomicU8] = unsafe {
                std::slice::from_raw_parts(
                    vm.memory.data().as_ptr().cast::<AtomicU8>(),
                    vm.memory_bytes,
                )
            };
            let _ring = io_ring::SharedIoRing::init_in_place(
                cells,
                ring_base,
                64,
                64,
                io_ring::IO_RING_F_BLOCK | io_ring::IO_RING_F_IRQ_SUPPRESS,
            )
            .unwrap();
        }
        write_desc(
            &vm,
            desc_addr,
            accel::KWACCEL_OP_IORING_REGISTER,
            accel::KW_IO_RING_ID_BLOCK,
            ring_base as u64,
            region_bytes,
            0,
            0,
            (io_ring::IO_RING_F_BLOCK | io_ring::IO_RING_F_IRQ_SUPPRESS) as i32,
        );
        assert_eq!(vm.accel.execute_with_ext(vm.as_ref(), vm.as_ref(), desc_addr as u64), 0);

        {
            let cells: &[AtomicU8] = unsafe {
                std::slice::from_raw_parts(
                    vm.memory.data().as_ptr().cast::<AtomicU8>(),
                    vm.memory_bytes,
                )
            };
            let mut guest = io_ring::GuestIoRing::attach(cells, ring_base).unwrap();
            assert!(guest.try_stage_sqe(io_ring::IoRingSqe {
                opcode: io_ring::OP_BLK_READ,
                flags: io_ring::SQE_F_OFFSET_SECTORS,
                dev_id: 0,
                len: 4096,
                user_data: 0xCAFE_BABE,
                guest_addr: data_buf as u64,
                offset_or_port: 8, // sector 8 = byte 4096
            }));
            assert!(guest.submit_need_kick());
            // Arm guest VirtIO event_idx IRQ so kick raises WASM_IRQ_IO_RING (bit 15).
            assert!(guest.arm_irq_at_event_idx(0));
        }
        write_desc(
            &vm,
            desc_addr,
            accel::KWACCEL_OP_IORING_KICK,
            accel::KW_IO_RING_ID_BLOCK,
            0,
            0,
            0,
            0,
            0,
        );
        assert_eq!(vm.accel.execute_with_ext(vm.as_ref(), vm.as_ref(), desc_addr as u64), 1);
        assert_ne!(
            vm.mem_read_u32(irq_off) & IRQ_IO_RING_BIT,
            0,
            "expected WASM_IRQ_IO_RING (bit 15) raised when guest armed IRQ"
        );
        let mut read_back = vec![0u8; 4096];
        vm.mem_read(data_buf, &mut read_back);
        assert_eq!(read_back, &img_bytes[4096..8192]);

        // 3. ELF_MAP_NOTIFY binds matching BuildIdAotRegistry pack & ELF_UNMAP_NOTIFY invalidates it.
        let pack_dir = tmp.path().join("aot-packs");
        std::fs::create_dir_all(&pack_dir).unwrap();
        let build_id_bytes = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let build_id_hex = "1122334455667788";
        let tiny_wasm = b"\0asm\x01\0\0\0";
        let wasm_sha = artifacts::sha256_hex(tiny_wasm);
        let wasm_path = pack_dir.join(format!("pack-{build_id_hex}.wasm"));
        let mut f = File::create(&wasm_path).unwrap();
        f.write_all(tiny_wasm).unwrap();
        let manifest_json = serde_json::json!({
            "schema_version": 2,
            "build_id": build_id_hex,
            "build_id_source": "gnu_build_id",
            "pc_base": 0,
            "is_pie": true,
            "wasm_sha256": wasm_sha,
            "ro_text_ranges": [{
                "vaddr": 4096,
                "offset": 4096,
                "filesz": 4096,
                "memsz": 4096,
                "sha256": wasm_sha
            }],
            "func_table": [{
                "pc_offset": 4096,
                "guest_va": 4096,
                "size": 64,
                "export_name": "f_1000"
            }]
        });
        std::fs::write(
            pack_dir.join(format!("pack-{build_id_hex}.manifest.json")),
            serde_json::to_vec(&manifest_json).unwrap(),
        )
        .unwrap();
        let reg = Arc::new(BuildIdAotRegistry::new(&pack_dir));
        assert_eq!(reg.index_dir(&engine).unwrap(), 1);
        *write_or_recover(&vm.elf_buildid.aot_registry) = Some(Arc::clone(&reg));

        let mut raw_bid = [0u8; accel::KW_ELF_BUILD_ID_MAX];
        raw_bid[..8].copy_from_slice(&build_id_bytes);
        let map_ev = KwElfNotifyEvent {
            magic: accel::KW_ELF_NOTIFY_MAGIC,
            version: accel::KW_ELF_NOTIFY_VERSION,
            event_kind: accel::KW_ELF_EV_EXEC_MAP,
            elf_type: 3,
            build_id_len: 8,
            flags: accel::KW_ELF_NOTIFY_F_PIE
                | accel::KW_ELF_NOTIFY_F_HAS_BUILD_ID
                | accel::KW_ELF_NOTIFY_F_MAIN_EXE,
            mm_pgd: 0x0040_0000,
            load_bias: 0x0000_5555_0000_0000,
            text_start: 0x0000_5555_0000_1000,
            text_len: 0x1000,
            file_offset: 0x1000,
            pid: 99,
            _reserved: 0,
            build_id: raw_bid,
        };
        let ev_addr = 0x3000usize;
        vm.mem_write(ev_addr, &map_ev.encode());
        write_desc(
            &vm,
            desc_addr,
            accel::KWACCEL_OP_ELF_MAP_NOTIFY,
            0,
            ev_addr as u64,
            accel::KW_ELF_NOTIFY_EVENT_SIZE as u32,
            0,
            0,
            0,
        );
        assert_eq!(vm.accel.execute_with_ext(vm.as_ref(), vm.as_ref(), desc_addr as u64), 0);
        assert_eq!(vm.elf_buildid.map_events.load(Ordering::Relaxed), 1);
        assert_eq!(vm.elf_buildid.build_id_events.load(Ordering::Relaxed), 1);
        assert_eq!(vm.elf_buildid.aot_pack_hits.load(Ordering::Relaxed), 1);
        assert_eq!(vm.elf_buildid.active_mapping_count(), 1);

        let mut unmap_ev = map_ev.clone();
        unmap_ev.event_kind = accel::KW_ELF_EV_UNMAP_OR_SMC;
        vm.mem_write(ev_addr, &unmap_ev.encode());
        write_desc(
            &vm,
            desc_addr,
            accel::KWACCEL_OP_ELF_UNMAP_NOTIFY,
            0,
            ev_addr as u64,
            accel::KW_ELF_NOTIFY_EVENT_SIZE as u32,
            0,
            0,
            0,
        );
        assert_eq!(vm.accel.execute_with_ext(vm.as_ref(), vm.as_ref(), desc_addr as u64), 0);
        assert_eq!(vm.elf_buildid.unmap_events.load(Ordering::Relaxed), 1);
        assert_eq!(vm.elf_buildid.aot_pack_invalidations.load(Ordering::Relaxed), 1);
        assert_eq!(vm.elf_buildid.active_mapping_count(), 0);

        // 4. DAX_INFO (lazy attach) -> DAX_BIND_BLK -> DAX_MAP -> direct zero-copy read -> DAX_UNMAP.
        if dax_ro::supports_zero_copy_dax() {
            // Before DAX_INFO, aperture is NOT attached yet (backwards-compat with older kernels).
            assert_eq!(vm.host_accessible_memory_bytes(), memory_bytes);

            let info_addr = 0x3400usize;
            write_desc(
                &vm,
                desc_addr,
                accel::KWACCEL_OP_DAX_INFO,
                0,
                0,
                0,
                info_addr as u64,
                accel::KWDAX_INFO_SIZE as u32,
                0,
            );
            assert_eq!(vm.accel.execute_with_ext(vm.as_ref(), vm.as_ref(), desc_addr as u64), 0);
            assert_eq!(vm.host_accessible_memory_bytes(), dax_base);
            // Host buffer() must now strictly reject any pointer overlapping the PROT_NONE DAX aperture.
            assert!(vm.buffer(dax_base as u64, 64, 64).is_none());

            let mut info_raw = [0u8; accel::KWDAX_INFO_SIZE];
            vm.mem_read(info_addr, &mut info_raw);
            let info = KwDaxInfo::decode(&info_raw);
            assert_eq!(info.base_addr, dax_base as u64);
            assert_eq!(info.aperture_bytes, dax_cfg.aperture_bytes as u64);
            assert_eq!(info.slot_bytes, dax_ro::DEFAULT_SLOT_BYTES as u32);
            assert_ne!(info.flags & accel::KWDAX_F_ZERO_COPY, 0);

            // Bind blk_dev 0 -> fd_id >= 1, direct_base == 0.
            write_desc(&vm, desc_addr, accel::KWACCEL_OP_DAX_BIND_BLK, 0, 0, 0, 0, 0, 0);
            assert_eq!(vm.accel.execute_with_ext(vm.as_ref(), vm.as_ref(), desc_addr as u64), 0);
            let fd_id = vm.mem_read_u32(desc_addr + 96);
            assert!(fd_id >= 1);
            assert_eq!(vm.mem_read_u64(desc_addr + 104), 0);

            // Map second 64 KiB page of ro-test.img into slot AUTO.
            write_desc(
                &vm,
                desc_addr,
                accel::KWACCEL_OP_DAX_MAP,
                fd_id,
                65_536,
                65_536,
                0,
                0,
                accel::KWDAX_SLOT_AUTO as i32,
            );
            let slot = vm.accel.execute_with_ext(vm.as_ref(), vm.as_ref(), desc_addr as u64);
            assert!(slot >= 0, "expected slot >= 0, got {slot}");
            let linear_addr = vm.mem_read_u64(desc_addr + 104);
            assert_eq!(
                linear_addr,
                dax_base as u64 + (slot as u64) * (dax_ro::DEFAULT_SLOT_BYTES as u64)
            );
            // Verify mapped bytes directly inside SharedMemory match the host file byte-for-byte!
            let mut dax_read = vec![0u8; 65_536];
            vm.mem_read(linear_addr as usize, &mut dax_read);
            assert_eq!(dax_read, &img_bytes[65_536..131_072]);

            // Unmap slot cleanly back to PROT_NONE.
            write_desc(&vm, desc_addr, accel::KWACCEL_OP_DAX_UNMAP, slot as u32, 0, 0, 0, 0, 0);
            assert_eq!(vm.accel.execute_with_ext(vm.as_ref(), vm.as_ref(), desc_addr as u64), 0);
        }
    }

    #[test]
    fn stack_switch_mode_selection_and_zero_sync_task_async_cont_loop_invariant() {
        use wasm_encoder::{
            CodeSection, ConstExpr, ExportKind, ExportSection, Function, FunctionSection,
            GlobalSection, GlobalType, ImportSection, Instruction, MemoryType as EncMemType,
            Module as EncModule, TableSection, TableType, TypeSection, ValType,
        };

        // Build a synthetic continuation-wrapped module exporting:
        //   - mutable global `__stack_pointer`
        //   - table `__indirect_function_table`
        //   - `kw_vcpu_cont_run(mode: i32, arg: i64) -> i32` (stores `(mode, arg)` in mem[0..12], returns 0)
        //   - `kw_cont_drop_task(task: i64)` (stores `task` in mem[16..24] proving host invoked drop)
        let mut enc = EncModule::new();
        let mut types = TypeSection::new();
        // type 0: (i32, i64) -> i32 (`kw_vcpu_cont_run`)
        types.ty().function([ValType::I32, ValType::I64], [ValType::I32]);
        // type 1: (i64) -> () (`kw_cont_drop_task`)
        types.ty().function([ValType::I64], []);
        enc.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EncMemType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: true,
                page_size_log2: None,
            },
        );
        enc.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0);
        funcs.function(1);
        enc.section(&funcs);

        let mut tables = TableSection::new();
        tables.table(TableType {
            element_type: wasm_encoder::RefType::FUNCREF,
            minimum: 16,
            maximum: Some(16),
            table64: false,
            shared: false,
        });
        enc.section(&tables);

        let mut globals = GlobalSection::new();
        globals.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(4096),
        );
        enc.section(&globals);

        let mut exports = ExportSection::new();
        exports.export("__indirect_function_table", ExportKind::Table, 0);
        exports.export("__stack_pointer", ExportKind::Global, 0);
        exports.export(stack_switch::KW_VCPU_CONT_RUN_EXPORT, ExportKind::Func, 0);
        exports.export(stack_switch::KW_CONT_DROP_TASK_EXPORT, ExportKind::Func, 1);
        enc.section(&exports);

        let mut code = CodeSection::new();
        let mut f_run = Function::new([]);
        f_run.instruction(&Instruction::I32Const(0));
        f_run.instruction(&Instruction::LocalGet(0));
        f_run.instruction(&Instruction::I32Store(wasm_encoder::MemArg {
            offset: 0,
            align: 2,
            target: wasm_encoder::MemArgTarget::Memory(0),
            ordering: None,
        }));
        f_run.instruction(&Instruction::I32Const(8));
        f_run.instruction(&Instruction::LocalGet(1));
        f_run.instruction(&Instruction::I64Store(wasm_encoder::MemArg {
            offset: 0,
            align: 3,
            target: wasm_encoder::MemArgTarget::Memory(0),
            ordering: None,
        }));
        f_run.instruction(&Instruction::I32Const(0));
        f_run.instruction(&Instruction::End);
        code.function(&f_run);

        let mut f_drop = Function::new([]);
        f_drop.instruction(&Instruction::I32Const(16));
        f_drop.instruction(&Instruction::LocalGet(0));
        f_drop.instruction(&Instruction::I64Store(wasm_encoder::MemArg {
            offset: 0,
            align: 3,
            target: wasm_encoder::MemArgTarget::Memory(0),
            ordering: None,
        }));
        f_drop.instruction(&Instruction::End);
        code.function(&f_drop);
        enc.section(&code);

        let wrapped_wasm = enc.finish();
        assert!(stack_switch::is_continuation_wrapped_module(&wrapped_wasm));

        // 1. Mode selection matrix: Unix x86_64 + feature + wrapped -> Native;
        //    aarch64/Windows/unwrapped/env=0 -> HostTaskFiberFallback.
        assert_eq!(
            select_vm_stack_switch_mode_with_support(true, true, Some(&wrapped_wasm), Some("auto")),
            StackSwitchMode::NativeWasmContinuations
        );
        assert_eq!(
            select_vm_stack_switch_mode_with_support(true, true, Some(&wrapped_wasm), Some("1")),
            StackSwitchMode::NativeWasmContinuations
        );
        assert_eq!(
            select_vm_stack_switch_mode_with_support(true, true, Some(&wrapped_wasm), Some("0")),
            StackSwitchMode::HostTaskFiberFallback
        );
        assert_eq!(
            select_vm_stack_switch_mode_with_support(false, true, Some(&wrapped_wasm), Some("1")),
            StackSwitchMode::HostTaskFiberFallback
        );
        assert_eq!(
            select_vm_stack_switch_mode_with_support(true, false, Some(b"\0asm\x01\0\0\0"), None),
            StackSwitchMode::HostTaskFiberFallback
        );

        let engine = shared_engine().unwrap();
        let module = Module::new(&engine, &wrapped_wasm).unwrap();
        assert_eq!(
            select_vm_stack_switch_mode(&module, Some(&wrapped_wasm)),
            if stack_switch::detect_stack_switch_support() {
                StackSwitchMode::NativeWasmContinuations
            } else {
                StackSwitchMode::HostTaskFiberFallback
            }
        );

        // 2. Drive `run_vcpu_cont_loop` directly on a single-Store `VmState` configured in
        //    `NativeWasmContinuations` mode and verify the zero-`sync_task_async` invariant!
        let mem = SharedMemory::new(&engine, MemoryType::shared(1, 1).unwrap()).unwrap();
        let (workers_tx, workers_rx) = mpsc::channel();
        let jit_budget = Arc::new(Mutex::new(JitBudget::default()));
        let vm = Arc::new(VmState {
            engine: engine.clone(),
            module,
            stack_switch_mode: StackSwitchMode::NativeWasmContinuations,
            single_store_cont_active: AtomicBool::new(false),
            sync_task_async_calls: AtomicU64::new(0),
            smp_migration_contract: Arc::new(SmpContinuationMigrationContract::new(2)),
            instance_pre: OnceLock::new(),
            mutable_global_names: OnceLock::new(),
            dax: VmDaxState::new(65_536, None, HashMap::new()),
            memory: mem,
            memory_bytes: 65_536,
            mem0_backing: None,
            mem0_file_backed_cow: AtomicBool::new(false),
            up_unguarded_init: false,
            up_mem_initialized: AtomicBool::new(false),
            up_reinit_lock: RwLock::new(()),
            boot_instant: Instant::now(),
            monotonic_offset_ns: AtomicU64::new(0),
            last_irq_ns: AtomicU64::new(0),
            irq_spin_hits: AtomicU64::new(0),
            irq_sleep_waits: AtomicU64::new(0),
            discard_ops: AtomicU64::new(0),
            reclaimed_guest_bytes: AtomicU64::new(0),
            args: Vec::new(),
            initrd: Arc::new(Vec::new()),
            disks: Vec::new(),
            irq_addr: AtomicUsize::new(0),
            kernel_end: AtomicUsize::new(0),
            fingerprint: Mutex::new(String::new()),
            jit_budget: Arc::clone(&jit_budget),
            cpus: (0..2)
                .map(|id| Vcpu {
                    started: AtomicBool::new(id == 0),
                    jit: SharedJitState::with_budget(false, Arc::clone(&jit_budget)),
                    hw_mmu: None,
                    wait_addr: AtomicU64::new(NO_WAIT),
                    wait_native: AtomicBool::new(false),
                    last_monotonic_ns: AtomicU64::new(0),
                    stores_created: AtomicUsize::new(0),
                })
                .collect(),
            open_files: Mutex::new(HashMap::new()),
            accel: AccelHost::new(),
            host_ext_cfg: HostExtConfig::disabled(),
            io_rings: Mutex::new(HashMap::new()),
            io_ring_blk: IoRingBlockAdapter::new(Vec::new()),
            io_ring_vsock: OnceLock::new(),
            io_ring_kicks: AtomicU64::new(0),
            io_ring_irqs_raised: AtomicU64::new(0),
            io_ring_net_drained: AtomicU64::new(0),
            elf_buildid: ElfBuildIdState::new(None),
            vsock: OnceLock::new(),
            net: OnceLock::new(),
            snapshot_waiter: Mutex::new(None),
            vcpu_pool: Arc::clone(global_vcpu_pool()),
            vcpu_handles: Mutex::new(Vec::new()),
            workers: Mutex::new(Some(Arc::new(workers_tx))),
            workers_done: Mutex::new(workers_rx),
            exited: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });

        let (mut store, instance) = instantiate_for_task(&vm, 0).unwrap();

        // 3. Enforce SMP user-boundary migration contract:
        //    - dirty kernel continuation stack is rejected without calling `kw_cont_drop_task`
        //    - clean `kw_user_resume` boundary invokes `kw_cont_drop_task(task)` and migrates vCPU 0 -> 1
        let task_ptr = 0x0000_0000_1234_5678u64;
        let pt_regs = 0x0000_0000_1234_6000u64;
        vm.smp_migration_contract.register_task(task_ptr, 0).unwrap();
        assert_eq!(
            prepare_vcpu_cont_migration_handoff(
                &vm.smp_migration_contract,
                &mut store,
                &instance,
                task_ptr,
                pt_regs,
                0,
                false,
            ),
            Err(MigrationViolation::DirtyContinuationStack {
                task_ptr,
                source_vcpu: 0,
            })
        );
        assert_eq!(vm.mem_read_u64(16), 0, "dirty stack must NOT clear cont slot");

        let handoff = prepare_vcpu_cont_migration_handoff(
            &vm.smp_migration_contract,
            &mut store,
            &instance,
            task_ptr,
            pt_regs,
            0,
            true,
        )
        .expect("clean user-boundary handoff must succeed");
        assert_eq!(
            vm.mem_read_u64(16),
            task_ptr,
            "clean handoff must invoke kw_cont_drop_task(task_ptr) on source vCPU"
        );
        assert_eq!(
            accept_vcpu_cont_migration_handoff(&vm.smp_migration_contract, handoff, 1),
            Ok(true)
        );
        assert_eq!(vm.smp_migration_contract.owner_vcpu(task_ptr), Some(1));

        // 4. Execute `run_vcpu_cont_loop` on the single Store and verify telemetry + invariant!
        run_vcpu_cont_loop(&vm, 0, store, instance, KW_CONT_ENTRY_SECONDARY_ENTRY, 0xCAFE_BEEF)
            .expect("run_vcpu_cont_loop must succeed");
        assert!(vm.single_store_cont_active.load(Ordering::Acquire));
        assert_eq!(vm.mem_read_u32(0), KW_CONT_ENTRY_SECONDARY_ENTRY as u32);
        assert_eq!(vm.mem_read_u64(8), 0xCAFE_BEEF);

        let inv = vm.single_store_vcpu_invariant(0);
        assert!(inv.verify().is_ok());
        assert_eq!(inv.stores_on_vcpu, 1);
        assert_eq!(inv.instances_on_vcpu, 1);
        assert_eq!(inv.indirect_tables_on_vcpu, 1);
        assert_eq!(inv.sync_task_async_calls, 0);
    }

    #[test]
    fn tiny256_closed_loop_pressure_swap_discard_aot_and_host_stack_survival() {
        use crate::wasm_os::artifacts::ReclaimableHostStackCreator;
        use crate::wasm_os::mem_pressure::{
            ContainerMemoryTier, CoordinatorConfig, HostStackTelemetry, MIB,
            MemoryPressureCoordinator, MemoryProbeSnapshot, STAGE_HOST_CACHES,
        };
        use crate::wasm_os::swap_disk::HostSwapCacheManager;

        struct FakeProbe {
            limit_bytes: u64,
            usage_bytes: AtomicU64,
        }
        impl MemoryProbe for FakeProbe {
            fn sample(&self) -> MemoryProbeSnapshot {
                let usage = self.usage_bytes.load(Ordering::Acquire);
                MemoryProbeSnapshot {
                    limit_bytes: self.limit_bytes,
                    usage_bytes: usage,
                    resident_bytes: usage,
                    phys_footprint_bytes: usage,
                    host_total_bytes: self.limit_bytes,
                    host_available_bytes: self.limit_bytes.saturating_sub(usage),
                    source: LimitSource::EnvOverride,
                }
            }
        }

        // 1. ContainerMemoryTier::Tiny256 policy verification.
        let limit_256 = 256 * MIB;
        let tier = ContainerMemoryTier::from_limit_bytes(limit_256);
        assert_eq!(tier, ContainerMemoryTier::Tiny256);
        assert_eq!(tier.kw_cache_mib(), 9);
        assert!(tier.prefer_file_backed_jit_mmap());
        assert!(tier.prefer_reclaimable_host_stack());
        let cmdline = String::from_utf8(build_kernel_cmdline_for_profile(
            "console=hvc0",
            MemProfile::Tiny256,
        ))
        .unwrap();
        assert!(cmdline.contains("kw.cache=9M"));

        // 2. MemoryPressureCoordinator pinned to 256 MiB (`Tiny256`).
        let probe = Arc::new(FakeProbe {
            limit_bytes: limit_256,
            usage_bytes: AtomicU64::new(115 * MIB), // ~45% Normal
        });
        let coordinator = MemoryPressureCoordinator::new(
            Arc::clone(&probe) as Arc<dyn MemoryProbe>,
            CoordinatorConfig {
                min_refresh_interval: Duration::ZERO,
                ..CoordinatorConfig::default()
            },
        );
        assert_eq!(coordinator.profile(), MemProfile::Tiny256);
        assert_eq!(coordinator.refresh_now().0, PressureLevel::Normal);

        // 3. HostSwapDisk (256 MiB) write + byte-exact readback + hole-punch discard + 0-leak unlink.
        let tmp = tempfile::tempdir().unwrap();
        let swap_dir = tmp.path().join("swap");
        let swap_mgr = HostSwapCacheManager::new(&swap_dir);
        let swap_disk = Arc::new(swap_mgr.create_swap_disk(256).unwrap());
        let swap_path = swap_disk.path().to_path_buf();
        assert_eq!(swap_disk.size(), 256 * MIB);
        let spill_bytes = 4 * 1024 * 1024usize;
        let spill_off = 64 * 1024u64; // past 4 KiB swap header
        let pattern: Vec<u8> = (0..spill_bytes).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
        swap_disk.write_at(spill_off, &pattern).unwrap();
        let mut readback = vec![0u8; spill_bytes];
        swap_disk.read_at(spill_off, &mut readback).unwrap();
        assert_eq!(readback, pattern);
        swap_disk.discard(spill_off, spill_bytes as u64).unwrap();
        let swap_st = swap_disk.stats_snapshot();
        assert!(
            swap_st.written_bytes >= spill_bytes as u64,
            "expected >= {spill_bytes} written swap bytes (including 4 KiB swap header), got {}",
            swap_st.written_bytes
        );
        assert!(swap_st.discard_ops >= 1);
        assert_eq!(swap_st.discarded_bytes, spill_bytes as u64);
        swap_disk.read_at(spill_off, &mut readback).unwrap();
        assert!(
            readback.iter().all(|&b| b == 0),
            "discarded swap range must read back zeroed"
        );

        // 4. BuildIdAotRegistry (zero-epoch engine) Stage 2 shedder: evicts unused packs while
        //    sparing pinned packs, then cleanly drains to 0 on drop.
        let aot_dir = tmp.path().join("aot-packs");
        let aot_reg = Arc::new(BuildIdAotRegistry::new(&aot_dir));
        let tiny_wasm = b"\0asm\x01\0\0\0";
        let wasm_sha = artifacts::sha256_hex(tiny_wasm);
        let mk_manifest = |bid: &str| aot_pack::AotPackManifest {
            schema_version: aot_pack::MANIFEST_SCHEMA_VERSION_V2,
            build_id: bid.to_string(),
            build_id_source: aot_pack::BuildIdSource::GnuBuildId,
            elf_name: format!("bin-{bid}"),
            is_pie: false,
            load_vaddr: 0x0040_0000,
            entry_vaddr: 0x0040_0100,
            elf_entry: 0x0040_0100,
            pc_base: 0x0040_0000,
            abi_mode: "whole-elf-v2".to_string(),
            reg_abi: true,
            witness_global: aot_pack::DEFAULT_WITNESS_GLOBAL.to_string(),
            elf_base_global: None,
            wasm_file: format!("pack-{bid}.wasm"),
            wasm_sha256: wasm_sha.clone(),
            wasm_bytes: tiny_wasm.len() as u64,
            raw_wasm_bytes: tiny_wasm.len() as u64,
            wasm_opt_level: "none".to_string(),
            math_imports: Vec::new(),
            ro_text_ranges: vec![aot_pack::RoTextRange {
                vaddr: 0x0040_0000,
                offset: 0,
                filesz: 4096,
                memsz: 4096,
                sha256: wasm_sha.clone(),
            }],
            stats: aot_pack::AotPackStats::default(),
            func_table: vec![aot_pack::AotFunctionEntry {
                pc_offset: 0x100,
                guest_va: 0x0040_0100,
                size: 16,
                byte_len: 16,
                export_name: "f_400100".to_string(),
                symbol_name: "_start".to_string(),
                ..aot_pack::AotFunctionEntry::default()
            }],
        };
        let pack_pinned = aot_reg
            .precompile_and_register_zero_epoch(&mk_manifest("aaaa0001aaaa0001"), tiny_wasm)
            .unwrap();
        let pack_cold = aot_reg
            .precompile_and_register_zero_epoch(&mk_manifest("bbbb0002bbbb0002"), tiny_wasm)
            .unwrap();
        let cold_bytes = pack_cold.cwasm_bytes();
        drop(pack_cold); // now strong_count == 1 (evictable under pressure!)
        assert_eq!(aot_reg.stats().loaded_packs, 2);
        let aot_shed_id = coordinator.register_shedder(
            Arc::clone(&aot_reg) as Arc<dyn crate::wasm_os::mem_pressure::MemoryShedder>,
        );

        // 5. ReclaimableHostStackCreator Stage 2 shedder + real async stack alloc/reclaim/shed.
        let stack_tel = Arc::new(HostStackTelemetry::new());
        let stack_creator = Arc::new(ReclaimableHostStackCreator::with_telemetry(
            4,
            Arc::clone(&stack_tel),
        ));
        let stack_shed_id = coordinator.register_shedder(
            Arc::clone(&stack_creator) as Arc<dyn crate::wasm_os::mem_pressure::MemoryShedder>,
        );
        #[cfg(unix)]
        {
            use wasm_encoder::{
                CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
                Module as EncModule, TypeSection, ValType,
            };
            let mut enc = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([], [ValType::I32]);
            enc.section(&types);
            let mut funcs = FunctionSection::new();
            funcs.function(0);
            enc.section(&funcs);
            let mut exports = ExportSection::new();
            exports.export("ping", ExportKind::Func, 0);
            enc.section(&exports);
            let mut code = CodeSection::new();
            let mut f = Function::new([]);
            f.instruction(&Instruction::I32Const(42));
            f.instruction(&Instruction::End);
            code.function(&f);
            enc.section(&code);
            let probe_wasm = enc.finish();

            let mut sc_cfg = base_vm_config();
            sc_cfg.allocation_strategy(wasmtime::InstanceAllocationStrategy::OnDemand);
            let creator_dyn =
                Arc::clone(&stack_creator) as Arc<dyn wasmtime::StackCreator>;
            sc_cfg.with_host_stack(creator_dyn);
            let sc_eng = Engine::new(&sc_cfg).expect("Engine with ReclaimableHostStackCreator");
            let sc_mod = Module::new(&sc_eng, &probe_wasm).unwrap();
            let mut sc_store = Store::new(&sc_eng, ());
            sc_store.set_epoch_deadline(1);
            let inst = block_on_ready(wasmtime::Instance::new_async(&mut sc_store, &sc_mod, &[]))
                .expect("async instantiate using reclaimable host stack");
            let ping = inst.get_typed_func::<(), i32>(&mut sc_store, "ping").unwrap();
            assert_eq!(block_on_ready(ping.call_async(&mut sc_store, ())).unwrap(), 42);
            drop(sc_store);
            let st_snap = stack_creator.telemetry_snapshot();
            assert!(st_snap.allocations_total >= 1);
            assert!(st_snap.reclaim_ops_total >= 1);
            assert!(st_snap.reclaimed_bytes_total > 0);
            assert_eq!(st_snap.active_stacks, 0);
            assert_eq!(st_snap.resident_bytes, 0);
        }

        // 6. Stage 3 guest RSS reclamation (`MMU_OP_DISCARD` -> `VmState::discard_guest_ram`).
        let engine = shared_engine().unwrap();
        let module = Module::new(&engine, b"\0asm\x01\0\0\0").unwrap();
        let mem_bytes = 8 * 1024 * 1024usize; // 8 MiB SharedMemory
        let mem = SharedMemory::new(&engine, MemoryType::shared(128, 128).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&mem, mem_bytes);
        let aperture = backing
            .as_ref()
            .and_then(|b| HwMmuAperture::new(&engine, Arc::clone(b)));
        let (workers_tx, workers_rx) = mpsc::channel();
        let jit_budget = Arc::new(Mutex::new(JitBudget::default()));
        let vm = Arc::new(VmState {
            engine: engine.clone(),
            module,
            stack_switch_mode: StackSwitchMode::HostTaskFiberFallback,
            single_store_cont_active: AtomicBool::new(false),
            sync_task_async_calls: AtomicU64::new(0),
            smp_migration_contract: Arc::new(SmpContinuationMigrationContract::new(1)),
            instance_pre: OnceLock::new(),
            mutable_global_names: OnceLock::new(),
            dax: VmDaxState::new(mem_bytes, None, HashMap::new()),
            memory: mem,
            memory_bytes: mem_bytes,
            mem0_backing: backing,
            mem0_file_backed_cow: AtomicBool::new(false),
            up_unguarded_init: false,
            up_mem_initialized: AtomicBool::new(false),
            up_reinit_lock: RwLock::new(()),
            boot_instant: Instant::now(),
            monotonic_offset_ns: AtomicU64::new(0),
            last_irq_ns: AtomicU64::new(0),
            irq_spin_hits: AtomicU64::new(0),
            irq_sleep_waits: AtomicU64::new(0),
            discard_ops: AtomicU64::new(0),
            reclaimed_guest_bytes: AtomicU64::new(0),
            args: Vec::new(),
            initrd: Arc::new(Vec::new()),
            disks: Vec::new(),
            irq_addr: AtomicUsize::new(0),
            kernel_end: AtomicUsize::new(0),
            fingerprint: Mutex::new(String::new()),
            jit_budget: Arc::clone(&jit_budget),
            cpus: vec![Vcpu {
                started: AtomicBool::new(true),
                jit: SharedJitState::with_budget(false, jit_budget),
                hw_mmu: aperture,
                wait_addr: AtomicU64::new(NO_WAIT),
                wait_native: AtomicBool::new(false),
                last_monotonic_ns: AtomicU64::new(0),
                stores_created: AtomicUsize::new(0),
            }],
            open_files: Mutex::new(HashMap::new()),
            accel: AccelHost::new(),
            host_ext_cfg: HostExtConfig::disabled(),
            io_rings: Mutex::new(HashMap::new()),
            io_ring_blk: IoRingBlockAdapter::new(Vec::new()),
            io_ring_vsock: OnceLock::new(),
            io_ring_kicks: AtomicU64::new(0),
            io_ring_irqs_raised: AtomicU64::new(0),
            io_ring_net_drained: AtomicU64::new(0),
            elf_buildid: ElfBuildIdState::new(Some(Arc::clone(&aot_reg))),
            vsock: OnceLock::new(),
            net: OnceLock::new(),
            snapshot_waiter: Mutex::new(None),
            vcpu_pool: Arc::clone(global_vcpu_pool()),
            vcpu_handles: Mutex::new(Vec::new()),
            workers: Mutex::new(Some(Arc::new(workers_tx))),
            workers_done: Mutex::new(workers_rx),
            exited: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });

        // Dirty 4 MiB of guest RAM at `[2 MiB .. 6 MiB)` before pressure escalates.
        let dirty_start = 2 * 1024 * 1024usize;
        let dirty_len = 4 * 1024 * 1024usize;
        vm.mem_write(dirty_start, &vec![0xA5u8; dirty_len]);
        let vm_for_shed = Arc::clone(&vm);
        let guest_shed_id = coordinator.register_shedder_fn(
            STAGE_GUEST_RECLAIM,
            "tiny256_mmu_op_discard",
            move |_target| {
                vm_for_shed
                    .discard_guest_ram(dirty_start as u64, dirty_len as u64)
                    .unwrap_or(0)
            },
        );

        // 7. Escalate pressure to Hard (88% of 256 MiB) and run closed-loop shedding!
        probe.usage_bytes.store(225 * MIB, Ordering::Release);
        assert_eq!(coordinator.refresh_now().0, PressureLevel::Hard);
        let report = coordinator.reconcile_now();
        assert!(report.reclaimed_bytes >= dirty_len + cold_bytes as usize);
        assert_eq!(aot_reg.stats().loaded_packs, 1, "cold pack evicted, pinned pack spared");
        assert!(vm.discard_ops.load(Ordering::Relaxed) >= 1);
        assert_eq!(vm.reclaimed_guest_bytes.load(Ordering::Relaxed), dirty_len as u64);
        #[cfg(unix)]
        {
            let st_after = stack_creator.telemetry_snapshot();
            assert_eq!(st_after.cached_idle_stacks, 0, "idle host stack VA slots unmapped");
            assert!(st_after.unmaps_total >= 1);
        }

        // 8. Final cleanup & zero-leak assertions.
        drop(pack_pinned);
        let final_evict = aot_reg.evict_unused_packs(0);
        assert_eq!(final_evict.remaining_packs, 0);
        assert_eq!(final_evict.remaining_bytes, 0);
        assert_eq!(aot_reg.loaded_bytes(), 0);

        coordinator.unregister_shedder(aot_shed_id);
        coordinator.unregister_shedder(stack_shed_id);
        coordinator.unregister_shedder(guest_shed_id);
        let _ = STAGE_HOST_CACHES;

        // Closing/dropping `HostSwapDisk` must unlink its backing file completely (0 leaks!).
        swap_disk.close();
        drop(swap_disk);
        assert!(!swap_path.exists(), "HostSwapDisk backing file leaked after close");
        let leftovers: Vec<_> = std::fs::read_dir(&swap_dir)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .collect();
        assert!(leftovers.is_empty(), "swap dir must have 0 leftover files");
    }
}
