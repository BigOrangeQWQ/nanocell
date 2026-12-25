//! Core Wasmtime 51 `SharedMemory` Linux micro-VM host (`unkernel` ABI):
//! cooperative multi-`Store` task switching, WASI p1 shims, block devices, atomic IRQ
//! delivery, `vsock`, `9P2000.L` VFS mounts, `kwbox cmd` host commands, SLiRP NAT, and
//! Cranelift guest JIT.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::hash::{BuildHasherDefault, Hasher};
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nanocell_engine::{NetworkPolicy, SharedVfs};
#[cfg(not(debug_assertions))]
use wasmtime::Inlining;
use wasmtime::{
    Caller, Config, Engine, Global, Instance, InstancePre, Linker, MemoryType, Module, OptLevel,
    Result, SharedMemory, Store, StoreLimits, StoreLimitsBuilder, UpdateDeadline, Val, bail,
    format_err,
};

use crate::config::JitStatsSnapshot;
use crate::wasm_os::artifacts::ResolvedArtifacts;
use crate::wasm_os::cmd_bridge::{CmdBridgeServer, PostCommandHook};
use crate::wasm_os::disk::BlockDevice;
use crate::wasm_os::fs9p::VfsP9Server;
use crate::wasm_os::jit::{JitBudget, MAX_JIT_MODULE_BYTES, SharedJitState, TaskJitState, merge_jit_snapshots};
use crate::wasm_os::kernel_wait::ATOMIC_WAIT_IMPORT_MODULE;
use crate::wasm_os::kwtty::{KwttyExecOptions, KwttyExecResult, exec_subprocess};
use crate::wasm_os::net::SlirpNetStack;
use crate::wasm_os::snapshot::{SNAPSHOT_CHUNK_SIZE, VmSnapshot, capture_sparse_memory};
use crate::wasm_os::sync_util::{fill_random_strict, lock_or_recover};
use crate::wasm_os::vsock::{VSOCK_HEADER_SIZE, VsockHost};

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
const MAX_POOLED_WORKERS_PER_CPU: usize = 8;
const MAX_POOLED_STORE_INSTANCES: usize = 4096;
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

pub(crate) fn base_vm_config() -> Config {
    let mut cfg = Config::new();
    cfg.wasm_threads(true);
    cfg.shared_memory(true);
    cfg.wasm_multi_memory(false);
    cfg.wasm_simd(true);
    cfg.epoch_interruption(true);
    // SharedMemory is fixed-size (min == max); keeping the base pointer immobile and
    // enabling Cranelift cross-function inlining (in release builds where Cranelift itself
    // is optimized) accelerates `unkernel.wasm` hot loops with zero sandbox-safety trade-off.
    cfg.memory_may_move(false);
    #[cfg(not(debug_assertions))]
    cfg.compiler_inlining(Inlining::Yes);
    cfg
}

/// Dedicated multi-core Cranelift engine used only on cold `.cwasm` AOT kernel compilation.
pub(crate) fn cold_compile_engine() -> Result<Engine> {
    let mut cfg = base_vm_config();
    cfg.parallel_compilation(true);
    cfg.cranelift_opt_level(OptLevel::Speed);
    Engine::new(&cfg)
}

/// Process-wide Wasmtime 51 [`Engine`] configured for `unkernel` shared-memory micro-VMs.
///
/// Uses `parallel_compilation(false)` so warm boots and single-function guest JIT compilations
/// never spawn a permanent global `rayon` thread pool, while retaining `OptLevel::Speed`
/// (backtracking regalloc) for optimal ARM64-to-x86_64 guest JIT codegen.
pub(crate) fn shared_engine() -> Result<Engine> {
    static ENGINE: OnceLock<std::result::Result<Engine, String>> = OnceLock::new();
    let cached = ENGINE.get_or_init(|| {
        let mut cfg = base_vm_config();
        cfg.parallel_compilation(false);
        cfg.cranelift_opt_level(OptLevel::Speed);
        Engine::new(&cfg).map_err(|e| format!("failed to initialize Wasmtime engine: {e}"))
    });
    cached.clone().map_err(|e| format_err!("{e}"))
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

#[allow(clippy::large_enum_variant)]
enum CpuGlobals {
    Inline([GlobalVal; MAX_INLINE_GLOBALS], usize),
    Heap(Vec<GlobalVal>),
}

impl CpuGlobals {
    #[inline]
    fn as_slice(&self) -> &[GlobalVal] {
        match self {
            Self::Inline(arr, len) => &arr[..*len],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum GlobalHandles {
    Inline([Option<Global>; MAX_INLINE_GLOBALS], usize),
    Heap(Vec<Global>),
}

impl GlobalHandles {
    fn from_instance(inst: &Instance, store: &mut Store<TaskStore>) -> Result<Self> {
        let exported: Vec<Global> = inst
            .exports(&mut *store)
            .filter_map(|e| e.into_global())
            .collect();
        let mut inline = [None; MAX_INLINE_GLOBALS];
        let mut count = 0usize;
        let mut heap: Option<Vec<Global>> = None;
        for g in exported {
            let ty = g.ty(&*store);
            if matches!(ty.mutability(), wasmtime::Mutability::Var)
                && matches!(
                    ty.content(),
                    wasmtime::ValType::I32
                        | wasmtime::ValType::I64
                        | wasmtime::ValType::F32
                        | wasmtime::ValType::F64
                )
            {
                if let Some(vec) = heap.as_mut() {
                    vec.push(g);
                } else if count < MAX_INLINE_GLOBALS {
                    inline[count] = Some(g);
                    count += 1;
                } else {
                    let mut vec = Vec::with_capacity(MAX_INLINE_GLOBALS + 4);
                    vec.extend(inline.into_iter().flatten());
                    vec.push(g);
                    heap = Some(vec);
                }
            }
        }
        if let Some(vec) = heap {
            Ok(Self::Heap(vec))
        } else if count == 0 {
            bail!("wasm kernel exports no mutable globals for task switching");
        } else {
            Ok(Self::Inline(inline, count))
        }
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<Global> {
        match self {
            Self::Inline(arr, count) => (idx < *count).then(|| arr[idx]).flatten(),
            Self::Heap(v) => v.get(idx).copied(),
        }
    }

    #[inline]
    fn save_into(&self, caller: &Caller<'_, TaskStore>) -> CpuGlobals {
        match self {
            Self::Inline(arr, count) => {
                let mut out = [GlobalVal::I32(0); MAX_INLINE_GLOBALS];
                for (slot, handle) in out[..*count].iter_mut().zip(&arr[..*count]) {
                    // `get_numeric` invokes Wasmtime's internal `_ty` lookup once instead of twice.
                    *slot = match handle.and_then(|g| g.get_numeric(caller)) {
                        Some(v) => GlobalVal::from_wasm(v),
                        None => GlobalVal::I32(0),
                    };
                }
                CpuGlobals::Inline(out, *count)
            }
            Self::Heap(globals) => {
                let mut values = Vec::with_capacity(globals.len());
                for g in globals {
                    values.push(match g.get_numeric(caller) {
                        Some(v) => GlobalVal::from_wasm(v),
                        None => GlobalVal::I32(0),
                    });
                }
                CpuGlobals::Heap(values)
            }
        }
    }

    #[inline]
    fn restore_caller(caller: &mut Caller<'_, TaskStore>, g: CpuGlobals) {
        for (idx, &val) in g.as_slice().iter().enumerate() {
            let Some(handle) = caller.data().globals.as_ref().and_then(|h| h.get(idx)) else {
                break;
            };
            let _ = handle.set(&mut *caller, val.to_wasm());
        }
    }

    #[inline]
    fn restore_store(store: &mut Store<TaskStore>, g: CpuGlobals) {
        for (idx, &val) in g.as_slice().iter().enumerate() {
            let Some(handle) = store.data().globals.as_ref().and_then(|h| h.get(idx)) else {
                break;
            };
            let _ = handle.set(&mut *store, val.to_wasm());
        }
    }
}

struct ResumeMsg {
    prev_task: i64,
    globals: CpuGlobals,
}

struct PendingSwitch {
    prev: i64,
    next: i64,
    is_new: bool,
    globals: CpuGlobals,
}

#[derive(Default)]
struct CpuFiberMailbox {
    pending_switch: Option<PendingSwitch>,
    resume_msg: Option<ResumeMsg>,
    dropped_tasks: Vec<i64>,
}

thread_local! {
    static CPU_MAILBOX: RefCell<CpuFiberMailbox> = RefCell::new(CpuFiberMailbox::default());
}

struct CpuMailboxGuard;

impl CpuMailboxGuard {
    fn enter() -> Self {
        CPU_MAILBOX.with(|m| {
            let mut mb = m.borrow_mut();
            mb.pending_switch = None;
            mb.resume_msg = None;
            mb.dropped_tasks.clear();
        });
        Self
    }
}

impl Drop for CpuMailboxGuard {
    fn drop(&mut self) {
        CPU_MAILBOX.with(|m| {
            let mut mb = m.borrow_mut();
            mb.pending_switch = None;
            mb.resume_msg = None;
            mb.dropped_tasks.clear();
        });
    }
}

/// One-shot cooperative yield future that suspends the current Wasmtime fiber on its first
/// poll (handing control back to `run_vcpu_fiber_loop` in ~40ns with zero syscalls) and
/// delivers the incoming `ResumeMsg` on its second poll.
struct YieldToScheduler {
    yielded: bool,
}

impl Future for YieldToScheduler {
    type Output = Option<ResumeMsg>;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if !self.yielded {
            self.yielded = true;
            return Poll::Pending;
        }
        let msg = CPU_MAILBOX.with(|m| m.borrow_mut().resume_msg.take());
        Poll::Ready(msg)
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

struct Vcpu {
    started: AtomicBool,
    jit: SharedJitState,
    wait_addr: AtomicU64,
}

struct VmState {
    engine: Engine,
    module: Module,
    instance_pre: OnceLock<InstancePre<TaskStore>>,
    memory: SharedMemory,
    memory_bytes: usize,
    boot_instant: Instant,
    monotonic_offset_ns: AtomicU64,
    args: Vec<Vec<u8>>,
    initrd: Arc<Vec<u8>>,
    disks: Vec<Arc<dyn BlockDevice>>,
    irq_addr: AtomicUsize,
    kernel_end: AtomicUsize,
    fingerprint: Mutex<String>,
    jit_budget: Arc<Mutex<JitBudget>>,
    cpus: Vec<Vcpu>,
    open_files: Mutex<HashMap<u32, OpenInitrdFile>>,
    vsock: OnceLock<Arc<VsockHost>>,
    net: OnceLock<Arc<SlirpNetStack>>,
    snapshot_waiter: Mutex<Option<mpsc::SyncSender<Result<VmSnapshot>>>>,
    last_monotonic_ns: AtomicU64,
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

impl VmState {
    fn buffer(&self, addr: u64, len: u64, limit: usize) -> Option<Range<usize>> {
        guest_range(self.memory_bytes, addr, len, limit)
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
        name: String,
        stack_bytes: usize,
        run: impl FnOnce(&Arc<Self>) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        let worker = {
            let workers = lock_or_recover(&self.workers);
            let sender = workers.as_ref().ok_or_else(|| format_err!("vm_exited"))?;
            if Arc::strong_count(sender) > MAX_HOST_WORKERS {
                bail!("guest reached host worker limit ({MAX_HOST_WORKERS})");
            }
            Arc::clone(sender)
        };
        let vm = Arc::clone(self);
        std::thread::Builder::new()
            .name(name)
            .stack_size(stack_bytes)
            .spawn(move || {
                let result = run(&vm);
                if !vm.exited.load(Ordering::SeqCst) {
                    let is_task_dead = result
                        .as_ref()
                        .err()
                        .is_some_and(|e| e.root_cause().to_string() == "task_dead");
                    if !is_task_dead {
                        vm.trigger_exit();
                    }
                }
                drop(vm);
                drop(worker);
            })?;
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

    fn monotonic_ns(&self) -> u64 {
        let raw = self
            .monotonic_offset_ns
            .load(Ordering::Acquire)
            .saturating_add(self.boot_instant.elapsed().as_nanos() as u64);
        let prev = self.last_monotonic_ns.fetch_max(raw, Ordering::Relaxed);
        prev.max(raw)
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
        let addr = self.irq_addr.load(Ordering::Acquire);
        if let Some(word) = self.atomic_word(addr) {
            word.fetch_or(bits.to_le(), Ordering::SeqCst);
            let wait_target = addr as u64;
            if self
                .cpus
                .iter()
                .any(|cpu| cpu.wait_addr.load(Ordering::SeqCst) == wait_target)
            {
                let _ = self.memory.atomic_notify(wait_target, u32::MAX);
            }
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
                        let _ = self.memory.atomic_notify(addr, u32::MAX);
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
        if let Some(vsock) = self.vsock.get() {
            vsock.wait_handlers(Duration::from_secs(2));
        }
        for disk in &self.disks {
            disk.close();
        }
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
        |mut caller: Caller<'_, TaskStore>,
         (prev, next, is_new, prev_dead): (i64, i64, i32, i32)| {
            Box::new(async move {
                if caller.data().vm.exited.load(Ordering::Acquire) {
                    return Err(format_err!("vm_exited"));
                }
                if prev == next && is_new == 0 && prev_dead == 0 {
                    return Ok(prev);
                }
                let saved_globals = caller
                    .data()
                    .globals
                    .as_ref()
                    .ok_or_else(|| format_err!("task globals not initialized"))?
                    .save_into(&caller);

                CPU_MAILBOX.with(|m| {
                    m.borrow_mut().pending_switch = Some(PendingSwitch {
                        prev,
                        next,
                        is_new: is_new != 0,
                        globals: saved_globals,
                    });
                });

                if prev_dead != 0 {
                    return Err(format_err!("task_dead"));
                }

                let Some(msg) = (YieldToScheduler { yielded: false }).await else {
                    return Err(format_err!("task_dead"));
                };
                if caller.data().vm.exited.load(Ordering::Acquire) {
                    return Err(format_err!("vm_exited"));
                }
                GlobalHandles::restore_caller(&mut caller, msg.globals);
                let (needs_jit_sync, cpu_id) = {
                    let data = caller.data();
                    let cpu_id = data.cpu_id;
                    let needs = data.jit.table.is_some()
                        && data.vm.cpus[cpu_id].jit.needs_sync(&data.jit);
                    (needs, cpu_id)
                };
                if needs_jit_sync {
                    let vm = Arc::clone(&caller.data().vm);
                    let mut task_jit = std::mem::take(&mut caller.data_mut().jit);
                    let sync_res = vm.cpus[cpu_id]
                        .jit
                        .sync_task_async(&mut caller, &vm.memory, &mut task_jit)
                        .await;
                    caller.data_mut().jit = task_jit;
                    sync_res?;
                }
                Ok(msg.prev_task)
            })
        },
    )?;

    linker.func_wrap(
        "unkernel",
        "wasm_stack_drop",
        |_caller: Caller<'_, TaskStore>, task: i64| {
            CPU_MAILBOX.with(|m| m.borrow_mut().dropped_tasks.push(task));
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
                vm.spawn_worker(format!("nanocell-os-cpu-{id}"), 4 << 20, move |vm| {
                    let (mut store, instance) = instantiate_for_task(vm, cpu_id)?;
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

            let chunks = match capture_sparse_memory(
                vm.memory_bytes,
                free_bytes.as_deref(),
                free_bits_usize,
                |off, dst| vm.mem_read(off, dst),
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
            vm.mem_write_u64(p, disk.size());
            vm.mem_write_u32(p + 8, disk.flags());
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
            match caller.data().vm.vsock.get() {
                Some(vsock) => vsock.driver_init(guest_cid as u32, rx_max as u32),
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
            let has_table = caller.data().jit.table.is_some();
            let data = caller.data();
            data.vm.cpus[data.cpu_id].jit.caps(has_table, false)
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
                let mut task_jit = std::mem::take(&mut caller.data_mut().jit);
                let rc = vm.cpus[cpu_id]
                    .jit
                    .compile_async(
                        &mut caller,
                        &vm.engine,
                        &vm.memory,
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
            let Some(frame) = vm.net.get().and_then(|n| n.recv_frame()) else {
                return 0;
            };
            if buf_ptr != 0 {
                let n = frame.len().min(max as usize).min(MAX_PACKET_BYTES);
                vm.mem_write(buf_ptr as usize, &frame[..n]);
            }
            frame.len() as i64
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
            let vm = &caller.data().vm;
            if vm.buffer(u64::from(time_ptr), 8, 8).is_none() {
                return EFAULT;
            }
            let ns = match id {
                0 => vm.realtime_ns(),
                1..=3 => vm.monotonic_ns(),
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
            let Some((_vectors, total)) = vm.io_vectors(u64::from(iovs), n, false, MAX_IO_BYTES)
            else {
                return EFAULT;
            };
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

            struct Sub {
                userdata: u64,
                tag: u8,
                clock_or_fd: u32,
                deadline: u64,
            }
            let mut subs = Vec::with_capacity(nsubs as usize);
            for i in 0..(nsubs as usize) {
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
                        vm.monotonic_ns()
                    };
                    if (flags & SUBCLOCK_ABSTIME) != 0 {
                        timeout
                    } else {
                        now.saturating_add(timeout)
                    }
                } else {
                    0
                };
                subs.push(Sub {
                    userdata,
                    tag,
                    clock_or_fd,
                    deadline,
                });
            }

            let collect_ready = || -> Vec<(u64, u16, u8, u64)> {
                let mut evs = Vec::new();
                for s in &subs {
                    if s.tag == EVENTTYPE_CLOCK {
                        let now = if s.clock_or_fd == 0 {
                            vm.realtime_ns()
                        } else {
                            vm.monotonic_ns()
                        };
                        if now >= s.deadline {
                            evs.push((s.userdata, 0, s.tag, 0));
                        }
                    } else if s.tag == EVENTTYPE_FD_READ && s.clock_or_fd == 0 {
                        // Headless console stdin is never fed bytes.
                    } else if s.tag == EVENTTYPE_FD_WRITE
                        && (s.clock_or_fd == 1 || s.clock_or_fd == 2)
                    {
                        evs.push((s.userdata, 0, s.tag, 0));
                    } else {
                        evs.push((s.userdata, EBADF as u16, s.tag, 0));
                    }
                }
                evs
            };

            let mut events = collect_ready();
            if events.is_empty() && !vm.exited.load(Ordering::SeqCst) {
                let mut min_wait_ns = u64::MAX;
                for s in &subs {
                    if s.tag == EVENTTYPE_CLOCK {
                        let now = if s.clock_or_fd == 0 {
                            vm.realtime_ns()
                        } else {
                            vm.monotonic_ns()
                        };
                        min_wait_ns = min_wait_ns.min(s.deadline.saturating_sub(now));
                    }
                }
                let addr = vm.irq_addr.load(Ordering::Acquire);
                let max_wait_ns = if addr != 0 { 1_000_000_000 } else { 50_000_000 };
                let wait = Duration::from_nanos(min_wait_ns.min(max_wait_ns));
                if !wait.is_zero() {
                    if addr != 0 {
                        let _ = vm.wait32(caller.data().cpu_id, addr as u64, 0, Some(wait))?;
                    } else {
                        std::thread::sleep(wait);
                    }
                }
                events = collect_ready();
            }

            if vm.exited.load(Ordering::SeqCst) {
                return Err(format_err!("vm_exited"));
            }
            for (i, (ud, err, ty, nb)) in events.iter().enumerate() {
                let b = out as usize + 32 * i;
                let mut ev = [0u8; 32];
                ev[0..8].copy_from_slice(&ud.to_le_bytes());
                ev[8..10].copy_from_slice(&err.to_le_bytes());
                ev[10] = *ty;
                ev[16..24].copy_from_slice(&nb.to_le_bytes());
                vm.mem_write(b, &ev);
            }
            vm.mem_write_u32(nevents as usize, events.len() as u32);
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
    let instance = if let Some(pre) = vm.instance_pre.get() {
        block_on_ready(pre.instantiate_async(&mut store))?
    } else {
        let linker = build_linker(vm, &store)?;
        let pre = linker.instantiate_pre(&vm.module)?;
        let inst = block_on_ready(pre.instantiate_async(&mut store))?;
        let _ = vm.instance_pre.set(pre);
        inst
    };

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

    let handles = GlobalHandles::from_instance(&instance, &mut store)?;
    let table = instance.get_table(&mut store, "__indirect_function_table");
    store.data_mut().globals = Some(handles);
    store.data_mut().init_flag_val = init_flag_val;
    store.data_mut().jit.table = table;

    let mut task_jit = std::mem::take(&mut store.data_mut().jit);
    block_on_ready(vm.cpus[cpu_id].jit.sync_task_async(&mut store, &vm.memory, &mut task_jit))?;
    store.data_mut().jit = task_jit;

    Ok((store, instance))
}

fn start_forked_fiber(
    vm: &Arc<VmState>,
    cpu_id: usize,
    idle_stores: &mut Vec<ReusableTaskStore>,
    parked_count: usize,
    prev: i64,
    next: i64,
    globals: CpuGlobals,
) -> Result<TaskFiber> {
    let mut reusable = if let Some(pooled) = idle_stores.pop() {
        pooled
    } else {
        if parked_count >= MAX_HOST_WORKERS {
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
    let mut task_jit = std::mem::take(&mut reusable.store.data_mut().jit);
    let sync_res = block_on_ready(vm.cpus[cpu_id].jit.sync_task_async(
        &mut reusable.store,
        &vm.memory,
        &mut task_jit,
    ));
    reusable.store.data_mut().jit = task_jit;
    sync_res?;
    GlobalHandles::restore_store(&mut reusable.store, globals);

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

/// Single-threaded cooperative Wasmtime Fiber scheduler for one vCPU.
/// Every Linux task on `cpu_id` runs as an async Wasmtime fiber on this OS thread, turning
/// `wasm_switch_to` into a ~40ns userspace stack switch with zero mutexes or `pthread_cond_signal`.
fn run_vcpu_fiber_loop(
    vm: &Arc<VmState>,
    cpu_id: usize,
    mut current: TaskFiber,
) -> Result<()> {
    let _guard = CpuMailboxGuard::enter();
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut parked: HashMap<i64, TaskFiber, BuildHasherDefault<TaskPtrHasher>> =
        HashMap::with_capacity_and_hasher(32, BuildHasherDefault::default());
    let mut idle_stores: Vec<ReusableTaskStore> = Vec::new();
    let mut dropped_scratch: Vec<i64> = Vec::new();
    let max_pool = if vm.cpus.len() > 4 {
        4
    } else {
        MAX_POOLED_WORKERS_PER_CPU
    };

    loop {
        if vm.exited.load(Ordering::Acquire) {
            return Err(format_err!("vm_exited"));
        }
        let poll_out = current.as_mut().poll(&mut cx);
        let pending = CPU_MAILBOX.with(|m| {
            let mut mb = m.borrow_mut();
            if !mb.dropped_tasks.is_empty() {
                dropped_scratch.append(&mut mb.dropped_tasks);
            }
            mb.pending_switch.take()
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
                    CPU_MAILBOX.with(|m| {
                        m.borrow_mut().resume_msg = Some(ResumeMsg {
                            prev_task: sw.prev,
                            globals: sw.globals,
                        });
                    });
                    current = next_fiber;
                }
            }
            Poll::Ready((maybe_reusable, res)) => {
                if let Some(reusable) = maybe_reusable
                    && !vm.exited.load(Ordering::Acquire)
                    && idle_stores.len() < max_pool
                    && reusable.store.data().jit.live_instances() < MAX_POOLED_STORE_INSTANCES
                {
                    idle_stores.push(reusable);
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
                            CPU_MAILBOX.with(|m| {
                                m.borrow_mut().resume_msg = Some(ResumeMsg {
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
}

/// Live Wasmtime 51 Linux micro-VM instance.
pub(crate) struct VmInstance {
    state: Arc<VmState>,
    vsock: Arc<VsockHost>,
    p9: Arc<VfsP9Server>,
    net: Option<Arc<SlirpNetStack>>,
    cmd_bridge: Arc<CmdBridgeServer>,
}

impl VmInstance {
    pub(crate) fn boot(params: VmBootParams) -> Result<Self> {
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

        let (workers_tx, workers_rx) = mpsc::channel();
        let jit_budget = Arc::new(Mutex::new(JitBudget::default()));

        let state = Arc::new(VmState {
            engine: engine.clone(),
            module: params.artifacts.module,
            instance_pre: OnceLock::new(),
            memory,
            memory_bytes,
            boot_instant: Instant::now(),
            monotonic_offset_ns: AtomicU64::new(0),
            args: vec![
                b"vmlinux\0".to_vec(),
                format!("{}\0", params.artifacts.cmdline).into_bytes(),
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
                    wait_addr: AtomicU64::new(NO_WAIT),
                })
                .collect(),
            open_files: Mutex::new(HashMap::new()),
            vsock: OnceLock::new(),
            net: OnceLock::new(),
            snapshot_waiter: Mutex::new(None),
            last_monotonic_ns: AtomicU64::new(0),
            workers: Mutex::new(Some(Arc::new(workers_tx))),
            workers_done: Mutex::new(workers_rx),
            exited: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });

        let vsock = VsockHost::new(state.irq_callback(IRQ_VSOCK_BIT));
        let _ = state.vsock.set(Arc::clone(&vsock));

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
        let cmd_bridge = CmdBridgeServer::attach(
            &vsock,
            params.runtime_handle,
            params.on_after_host_cmd,
        );

        let restore_snapshot = params.restore_snapshot;
        let (init_tx, init_rx) = mpsc::sync_channel::<std::result::Result<(), String>>(1);
        state
            .spawn_worker("nanocell-os-boot".into(), 4 << 20, move |vm| {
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

                        // Overwrite active data segments initialized by `instantiate` up to `_end`
                        // for chunks that are all-zero in the snapshot, then copy non-zero chunks.
                        let total_chunks = vm.memory_bytes / SNAPSHOT_CHUNK_SIZE;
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
                            vm.mem_write((*idx as usize) * SNAPSHOT_CHUNK_SIZE, &chunk[..]);
                        }
                        let irq_addr = vm.irq_addr.load(Ordering::Acquire);
                        if irq_addr != 0 {
                            vm.mem_write_u32(irq_addr, 0);
                        }
                        if let Some(vsock) = vm.vsock.get() {
                            vsock.restore_state(snap.vsock_guest_cid, snap.vsock_rx_max);
                        }
                        if let (Some(net), Some(mac)) = (vm.net.get(), snap.net_mac) {
                            net.restore_mac(mac);
                        }
                        vm.monotonic_offset_ns
                            .store(snap.monotonic_ns, Ordering::Release);
                        Ok(kw_resume)
                    })();
                    match restore_prep {
                        Ok(kw_resume) => {
                            let _ = init_tx.send(Ok(()));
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

        Ok(Self {
            state,
            vsock,
            p9,
            net,
            cmd_bridge,
        })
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
        self.state.stop_workers();
    }
}

impl Drop for VmInstance {
    fn drop(&mut self) {
        self.stop();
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
        let _guard = CpuMailboxGuard::enter();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = std::pin::pin!(YieldToScheduler { yielded: false });

        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        CPU_MAILBOX.with(|m| {
            m.borrow_mut().resume_msg = Some(ResumeMsg {
                prev_task: 77,
                globals: CpuGlobals::Inline([GlobalVal::I32(9); MAX_INLINE_GLOBALS], 1),
            });
        });
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Some(msg)) => {
                assert_eq!(msg.prev_task, 77);
                assert_eq!(msg.globals.as_slice().len(), 1);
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
                instance_pre: OnceLock::new(),
                memory: mem,
                memory_bytes: 65_536,
                boot_instant: Instant::now(),
                monotonic_offset_ns: AtomicU64::new(0),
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
                    wait_addr: AtomicU64::new(NO_WAIT),
                }],
                open_files: Mutex::new(HashMap::new()),
                vsock: OnceLock::new(),
                net: OnceLock::new(),
                snapshot_waiter: Mutex::new(None),
                last_monotonic_ns: AtomicU64::new(0),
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
        Arc::new(VmState {
            engine: engine.clone(),
            module,
            instance_pre: OnceLock::new(),
            memory: mem,
            memory_bytes: 65_536,
            boot_instant: Instant::now(),
            monotonic_offset_ns: AtomicU64::new(0),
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
                wait_addr: AtomicU64::new(NO_WAIT),
            }],
            open_files: Mutex::new(HashMap::new()),
            vsock: OnceLock::new(),
            net: OnceLock::new(),
            snapshot_waiter: Mutex::new(None),
            last_monotonic_ns: AtomicU64::new(0),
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
        let _guard = CpuMailboxGuard::enter();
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
        CPU_MAILBOX.with(|m| {
            assert!(m.borrow().pending_switch.is_none());
        });
    }

    #[test]
    fn run_vcpu_fiber_loop_drains_dropped_tasks_in_place_preserving_capacity() {
        let engine = shared_engine().unwrap();
        let module = Module::new(&engine, b"\0asm\x01\0\0\0").unwrap();
        let vm = mk_test_vm(&engine, module);

        let initial: TaskFiber = Box::pin(async {
            CPU_MAILBOX.with(|m| {
                let mut mb = m.borrow_mut();
                mb.dropped_tasks.reserve(16);
                mb.dropped_tasks.push(101);
                mb.dropped_tasks.push(202);
            });
            (None, Ok(()))
        });

        run_vcpu_fiber_loop(&vm, 0, initial).unwrap();
        CPU_MAILBOX.with(|m| {
            let mb = m.borrow();
            assert!(mb.dropped_tasks.is_empty());
            assert!(mb.dropped_tasks.capacity() >= 16);
        });
    }
}
