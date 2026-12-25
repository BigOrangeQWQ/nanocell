//! Core Wasmtime 51 `SharedMemory` Linux micro-VM host (`unkernel` ABI):
//! cooperative multi-`Store` task switching, WASI p1 shims, block devices, atomic IRQ
//! delivery, `vsock`, `9P2000.L` VFS mounts, `kwbox cmd` host commands, SLiRP NAT, and
//! Cranelift guest JIT.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nanocell_engine::{NetworkPolicy, SharedVfs};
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
use crate::wasm_os::kwtty::{KwttyExecOptions, exec_subprocess};
use crate::wasm_os::net::SlirpNetStack;
use crate::wasm_os::sync_util::{fill_random, lock_or_recover};
use crate::wasm_os::vsock::{VSOCK_HEADER_SIZE, VsockHost};

// WASI p1 errno codes
const ESUCCESS: i32 = 0;
const EAGAIN: i32 = 6;
const EBADF: i32 = 8;
const EFAULT: i32 = 21;
const EINVAL: i32 = 28;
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
const MAX_PACKET_BYTES: usize = 65_536;
const MAX_HOST_WORKERS: usize = 256;

const IRQ_NET_BIT: u32 = 1 << 2;
const IRQ_VSOCK_BIT: u32 = 1 << 6;
const IRQ_DROP_CACHES_BIT: u32 = 1 << 11;

const NO_WAIT: u64 = u64::MAX;

fn base_vm_config() -> Config {
    let mut cfg = Config::new();
    cfg.wasm_threads(true);
    cfg.shared_memory(true);
    cfg.wasm_multi_memory(false);
    cfg.wasm_simd(true);
    cfg.epoch_interruption(true);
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
    fn from_wasm(v: Val) -> Option<Self> {
        match v {
            Val::I32(x) => Some(Self::I32(x)),
            Val::I64(x) => Some(Self::I64(x)),
            Val::F32(x) => Some(Self::F32(x)),
            Val::F64(x) => Some(Self::F64(x)),
            _ => None,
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

#[derive(Clone, Default)]
struct CpuGlobals {
    values: Vec<Option<GlobalVal>>,
}

#[derive(Clone)]
struct GlobalHandles {
    globals: Vec<Global>,
}

impl GlobalHandles {
    fn from_instance(inst: &Instance, store: &mut Store<TaskStore>) -> Result<Self> {
        let exported: Vec<Global> = inst
            .exports(&mut *store)
            .filter_map(|e| e.into_global())
            .collect();
        let mut globals = Vec::new();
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
                globals.push(g);
            }
        }
        if globals.is_empty() {
            bail!("wasm kernel exports no mutable globals for task switching");
        }
        Ok(Self { globals })
    }

    fn save(&self, caller: &mut Caller<'_, TaskStore>) -> CpuGlobals {
        let values = self
            .globals
            .iter()
            .map(|g| GlobalVal::from_wasm(g.get(&mut *caller)))
            .collect();
        CpuGlobals { values }
    }

    fn restore_caller(&self, caller: &mut Caller<'_, TaskStore>, g: CpuGlobals) {
        for (handle, val) in self.globals.iter().zip(g.values) {
            if let Some(val) = val {
                let _ = handle.set(&mut *caller, val.to_wasm());
            }
        }
    }

    fn restore_store(&self, store: &mut Store<TaskStore>, g: CpuGlobals) {
        for (handle, val) in self.globals.iter().zip(g.values) {
            if let Some(val) = val {
                let _ = handle.set(&mut *store, val.to_wasm());
            }
        }
    }
}

struct ResumeMsg {
    prev_task: i64,
    globals: CpuGlobals,
}

struct OpenInitrdFile {
    data: Arc<Vec<u8>>,
    pos: usize,
}

struct Vcpu {
    started: AtomicBool,
    resumers: Mutex<HashMap<i64, mpsc::SyncSender<ResumeMsg>>>,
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
    args: Vec<Vec<u8>>,
    initrd: Arc<Vec<u8>>,
    disks: Vec<Arc<dyn BlockDevice>>,
    irq_addr: AtomicUsize,
    jit_budget: Arc<Mutex<JitBudget>>,
    cpus: Vec<Vcpu>,
    open_files: Mutex<HashMap<u32, OpenInitrdFile>>,
    vsock: Mutex<Option<Arc<VsockHost>>>,
    net: Mutex<Option<Arc<SlirpNetStack>>>,
    last_monotonic_ns: AtomicU64,
    workers: Mutex<Option<Arc<mpsc::Sender<()>>>>,
    workers_done: Mutex<mpsc::Receiver<()>>,
    exited: AtomicBool,
    stopped: AtomicBool,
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
    ) -> Option<(Vec<Range<usize>>, usize)> {
        let count = count as usize;
        if count > MAX_IOVECS {
            return None;
        }
        let stride = if wide { 16 } else { 8 };
        let table = self.buffer(table, (count * stride) as u64, MAX_IOVECS * stride)?;
        let mut vectors = Vec::with_capacity(count);
        let mut total = 0usize;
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
        Some((vectors, total))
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
        let data = self.memory.data();
        if addr.saturating_add(dst.len()) > data.len() {
            return;
        }
        let mut off = 0usize;
        let len = dst.len();
        while off < len && !(data[addr + off].get() as usize).is_multiple_of(4) {
            // SAFETY: `addr + off < data.len()` and `SharedMemory::data()` backs shared linear
            // memory with valid byte-aligned `UnsafeCell<u8>` slots for atomic access.
            dst[off] =
                unsafe { AtomicU8::from_ptr(data[addr + off].get()).load(Ordering::Relaxed) };
            off += 1;
        }
        while len - off >= 4 {
            // Derive pointer from the full 4-byte subslice so provenance covers all 4 bytes.
            let word_ptr = data[addr + off..addr + off + 4]
                .as_ptr()
                .cast::<u32>()
                .cast_mut();
            // SAFETY: `word_ptr` is verified 4-byte aligned above, backed by 4 contiguous
            // `UnsafeCell<u8>` slots in `SharedMemory`, and shared Wasm memory supports relaxed
            // 32-bit atomic loads.
            let word = unsafe { AtomicU32::from_ptr(word_ptr).load(Ordering::Relaxed) };
            dst[off..off + 4].copy_from_slice(&word.to_ne_bytes());
            off += 4;
        }
        while off < len {
            // SAFETY: `addr + off < data.len()` and `UnsafeCell<u8>` allows atomic byte loads.
            dst[off] =
                unsafe { AtomicU8::from_ptr(data[addr + off].get()).load(Ordering::Relaxed) };
            off += 1;
        }
    }

    fn mem_write(&self, addr: usize, src: &[u8]) {
        let data = self.memory.data();
        if addr.saturating_add(src.len()) > data.len() {
            return;
        }
        let mut off = 0usize;
        let len = src.len();
        while off < len && !(data[addr + off].get() as usize).is_multiple_of(4) {
            // SAFETY: `addr + off < data.len()`; shared Wasm memory supports relaxed atomic writes.
            unsafe {
                AtomicU8::from_ptr(data[addr + off].get()).store(src[off], Ordering::Relaxed);
            }
            off += 1;
        }
        while len - off >= 4 {
            let word = u32::from_ne_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
            // Derive pointer from the full 4-byte subslice so provenance covers all 4 bytes.
            let word_ptr = data[addr + off..addr + off + 4]
                .as_ptr()
                .cast::<u32>()
                .cast_mut();
            // SAFETY: `word_ptr` is 4-byte aligned, backed by 4 contiguous `UnsafeCell<u8>`
            // slots in `SharedMemory`, and shared Wasm memory supports relaxed 32-bit stores.
            unsafe {
                AtomicU32::from_ptr(word_ptr).store(word, Ordering::Relaxed);
            }
            off += 4;
        }
        while off < len {
            // SAFETY: `addr + off < data.len()`; shared Wasm memory supports relaxed atomic writes.
            unsafe {
                AtomicU8::from_ptr(data[addr + off].get()).store(src[off], Ordering::Relaxed);
            }
            off += 1;
        }
    }

    fn mem_read_u16(&self, addr: usize) -> u16 {
        let mut buf = [0u8; 2];
        self.mem_read(addr, &mut buf);
        u16::from_le_bytes(buf)
    }

    fn mem_read_u32(&self, addr: usize) -> u32 {
        let mut buf = [0u8; 4];
        self.mem_read(addr, &mut buf);
        u32::from_le_bytes(buf)
    }

    fn mem_read_u64(&self, addr: usize) -> u64 {
        let mut buf = [0u8; 8];
        self.mem_read(addr, &mut buf);
        u64::from_le_bytes(buf)
    }

    fn mem_write_u32(&self, addr: usize, v: u32) {
        self.mem_write(addr, &v.to_le_bytes());
    }

    fn mem_write_u64(&self, addr: usize, v: u64) {
        self.mem_write(addr, &v.to_le_bytes());
    }

    fn monotonic_ns(&self) -> u64 {
        let raw = self.boot_instant.elapsed().as_nanos() as u64;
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
            let _ = self.memory.atomic_notify(addr as u64, u32::MAX);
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
            if let Some(vsock) = lock_or_recover(&self.vsock).as_ref() {
                vsock.shutdown();
            }
            if let Some(net) = lock_or_recover(&self.net).as_ref() {
                net.shutdown();
            }
            self.engine.increment_epoch();
            for cpu in &self.cpus {
                lock_or_recover(&cpu.resumers).clear();
            }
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
        let _ = lock_or_recover(&self.workers_done).recv_timeout(Duration::from_secs(5));
        if let Some(vsock) = lock_or_recover(&self.vsock).as_ref() {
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

fn build_linker(vm: &Arc<VmState>, store: &Store<TaskStore>) -> Result<Linker<TaskStore>> {
    let mut linker: Linker<TaskStore> = Linker::new(&vm.engine);

    // 1. Shared linear memory
    linker.define(store, "env", "memory", vm.memory.clone())?;

    // 2. Cooperative multi-Store task switching & SMP bringup
    linker.func_wrap(
        "unkernel",
        "wasm_switch_to",
        |mut caller: Caller<'_, TaskStore>,
         prev: i64,
         next: i64,
         is_new: i32,
         prev_dead: i32|
         -> Result<i64> {
            let vm = Arc::clone(&caller.data().vm);
            if vm.exited.load(Ordering::SeqCst) {
                return Err(format_err!("vm_exited"));
            }
            let cpu_id = caller.data().cpu_id;
            let cpu = &vm.cpus[cpu_id];
            let handles = caller
                .data()
                .globals
                .clone()
                .ok_or_else(|| format_err!("task globals not initialized"))?;
            let saved_globals = handles.save(&mut caller);

            let my_rx = if prev_dead == 0 {
                let (tx, rx) = mpsc::sync_channel::<ResumeMsg>(1);
                let mut parked = lock_or_recover(&cpu.resumers);
                if vm.exited.load(Ordering::SeqCst) {
                    bail!("vm_exited");
                }
                parked.insert(prev, tx);
                Some(rx)
            } else {
                lock_or_recover(&cpu.resumers).remove(&prev);
                None
            };

            if is_new != 0 {
                lock_or_recover(&cpu.resumers).remove(&next);
                vm.spawn_worker(format!("nanocell-kthread-{cpu_id}-{next:x}"), 2 << 20, move |vm| {
                    run_forked_task(vm, cpu_id, prev, next, saved_globals)
                })?;
            } else {
                let tx = lock_or_recover(&cpu.resumers).remove(&next);
                match tx {
                    Some(tx) => {
                        let _ = tx.send(ResumeMsg {
                            prev_task: prev,
                            globals: saved_globals,
                        });
                    }
                    None => {
                        if !vm.exited.load(Ordering::SeqCst) {
                            vm.trigger_exit();
                        }
                        return Err(format_err!("vm_exited"));
                    }
                }
            }

            if prev_dead != 0 {
                return Err(format_err!("task_dead"));
            }

            let rx = my_rx.ok_or_else(|| format_err!("missing resumer channel"))?;
            match rx.recv() {
                Ok(msg) => {
                    if vm.exited.load(Ordering::SeqCst) {
                        return Err(format_err!("vm_exited"));
                    }
                    handles.restore_caller(&mut caller, msg.globals);
                    let mut task_jit = std::mem::take(&mut caller.data_mut().jit);
                    let sync_res = cpu.jit.sync_task(&mut caller, &vm.memory, &mut task_jit);
                    caller.data_mut().jit = task_jit;
                    sync_res?;
                    Ok(msg.prev_task)
                }
                Err(_) => Err(format_err!("task_dead")),
            }
        },
    )?;

    linker.func_wrap(
        "unkernel",
        "wasm_stack_drop",
        |caller: Caller<'_, TaskStore>, task: i64| {
            let data = caller.data();
            lock_or_recover(&data.vm.cpus[data.cpu_id].resumers).remove(&task);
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
                vm.spawn_worker(format!("nanocell-os-cpu-{id}"), 2 << 20, move |vm| {
                    let (mut store, instance, _) = instantiate_for_task(vm, cpu_id)?;
                    instance
                        .get_typed_func::<i64, ()>(&mut store, "kw_secondary_entry")?
                        .call(&mut store, idle)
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
        |_: i32, _: i64, _: i64, _: i64| -> i32 { 0 },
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
                if bytes > MAX_IO_BYTES as u64 {
                    return -EIO;
                }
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
                    let mut scratch = vec![0u8; total.min(65_536)];
                    if op == OP_WRITE {
                        for range in segments {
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
                    } else {
                        for range in segments {
                            for addr in range.clone().step_by(65_536) {
                                let chunk = &mut scratch[..(range.end - addr).min(65_536)];
                                if disk.read_at(cur_off, chunk).is_err() {
                                    return -EIO;
                                }
                                vm.mem_write(addr, chunk);
                                cur_off += chunk.len() as u64;
                            }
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
            let guard = lock_or_recover(&caller.data().vm.vsock);
            match guard.as_ref() {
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
            let vsock = lock_or_recover(&vm.vsock).clone();
            let Some(vsock) = vsock else {
                return -ENODEV;
            };
            let Some(header) = vm.buffer(hdr_ptr as u64, VSOCK_HEADER_SIZE as u64, VSOCK_HEADER_SIZE)
            else {
                return -EIO;
            };
            let Some(data) = vm.buffer(data_ptr as u64, len as u64, MAX_PACKET_BYTES) else {
                return -EIO;
            };
            let mut pkt = vec![0u8; VSOCK_HEADER_SIZE + data.len()];
            vm.mem_read(header.start, &mut pkt[..VSOCK_HEADER_SIZE]);
            if !data.is_empty() {
                vm.mem_read(data.start, &mut pkt[VSOCK_HEADER_SIZE..]);
            }
            vsock.driver_send(&pkt)
        },
    )?;
    linker.func_wrap(
        "unkernel",
        "wasm_driver_vsock_rx_len",
        |caller: Caller<'_, TaskStore>| -> i32 {
            lock_or_recover(&caller.data().vm.vsock)
                .as_ref()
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
            if max < 0
                || (buf_ptr != 0
                    && vm
                        .buffer(buf_ptr as u64, (max as u64).min(limit as u64), limit)
                        .is_none())
            {
                return -EIO;
            }
            let pkt = lock_or_recover(&vm.vsock)
                .as_ref()
                .and_then(|v| v.driver_recv());
            let Some(pkt) = pkt else {
                return 0;
            };
            if buf_ptr != 0 {
                let n = pkt.len().min(max as usize).min(limit);
                vm.mem_write(buf_ptr as usize, &pkt[..n]);
            }
            pkt.len() as i32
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
    linker.func_wrap(
        "unkernel",
        "kw_host_jit_compile",
        |mut caller: Caller<'_, TaskStore>, ptr: i64, len: i64, slot: i32, flags: i32| -> i32 {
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
            let rc = vm.cpus[cpu_id].jit.compile(
                &mut caller,
                &vm.engine,
                &vm.memory,
                &mut task_jit,
                &wasm_bytes,
                slot as u32,
                flags,
            );
            caller.data_mut().jit = task_jit;
            rc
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
            let guard = lock_or_recover(&vm.net);
            let Some(net) = guard.as_ref() else {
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
            lock_or_recover(&caller.data().vm.net)
                .as_ref()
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
            let frame = lock_or_recover(&vm.net).as_ref().and_then(|n| n.recv_frame());
            let Some(frame) = frame else {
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
            let net = lock_or_recover(&vm.net).clone();
            let Some(net) = net else {
                return -1;
            };
            let Some(range) = vm.buffer(buf_ptr as u64, len as u64, MAX_PACKET_BYTES) else {
                return -i64::from(EIO);
            };
            let mut frame = vec![0u8; range.len()];
            vm.mem_read(range.start, &mut frame);
            net.send_frame(&frame);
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
                fill_random(chunk);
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
                for range in vectors {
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
                let wait = Duration::from_nanos(min_wait_ns.min(50_000_000));
                let addr = vm.irq_addr.load(Ordering::Acquire);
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

fn instantiate_for_task(
    vm: &Arc<VmState>,
    cpu_id: usize,
) -> Result<(Store<TaskStore>, Instance, GlobalHandles)> {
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
        if store_ctx.data().vm.exited.load(Ordering::SeqCst) {
            return Err(format_err!("vm_exited"));
        }
        Ok(UpdateDeadline::Continue(1))
    });

    if vm.exited.load(Ordering::SeqCst) {
        bail!("vm_exited");
    }
    let instance = if let Some(pre) = vm.instance_pre.get() {
        pre.instantiate(&mut store)?
    } else {
        let linker = build_linker(vm, &store)?;
        let pre = linker.instantiate_pre(&vm.module)?;
        let inst = pre.instantiate(&mut store)?;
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
    store.data_mut().globals = Some(handles.clone());
    store.data_mut().init_flag_val = init_flag_val;
    store.data_mut().jit.table = table;

    let mut task_jit = std::mem::take(&mut store.data_mut().jit);
    vm.cpus[cpu_id]
        .jit
        .sync_task(&mut store, &vm.memory, &mut task_jit)?;
    store.data_mut().jit = task_jit;

    Ok((store, instance, handles))
}

fn run_forked_task(
    vm: &Arc<VmState>,
    cpu_id: usize,
    prev: i64,
    next: i64,
    globals: CpuGlobals,
) -> Result<()> {
    let (mut store, instance, handles) = instantiate_for_task(vm, cpu_id)?;
    handles.restore_store(&mut store, globals);
    let ret_from_fork = instance.get_typed_func::<(i64, i64), ()>(&mut store, "ret_from_fork")?;
    ret_from_fork.call(&mut store, (prev, next))?;
    Ok(())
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
            args: vec![
                b"vmlinux\0".to_vec(),
                format!("{}\0", params.artifacts.cmdline).into_bytes(),
            ],
            initrd: params.artifacts.initrd,
            disks: params.disks,
            irq_addr: AtomicUsize::new(0),
            jit_budget: Arc::clone(&jit_budget),
            cpus: (0..params.cpus)
                .map(|id| Vcpu {
                    started: AtomicBool::new(id == 0),
                    resumers: Mutex::new(HashMap::new()),
                    jit: SharedJitState::with_budget(params.jit, Arc::clone(&jit_budget)),
                    wait_addr: AtomicU64::new(NO_WAIT),
                })
                .collect(),
            open_files: Mutex::new(HashMap::new()),
            vsock: Mutex::new(None),
            net: Mutex::new(None),
            last_monotonic_ns: AtomicU64::new(0),
            workers: Mutex::new(Some(Arc::new(workers_tx))),
            workers_done: Mutex::new(workers_rx),
            exited: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });

        let vsock = VsockHost::new(state.irq_callback(IRQ_VSOCK_BIT));
        *lock_or_recover(&state.vsock) = Some(Arc::clone(&vsock));

        let net = if params.enable_network_device {
            let stack = SlirpNetStack::new(
                params.initial_network_policy,
                state.irq_callback(IRQ_NET_BIT),
            );
            *lock_or_recover(&state.net) = Some(Arc::clone(&stack));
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

        let (init_tx, init_rx) = mpsc::sync_channel::<std::result::Result<(), String>>(1);
        state
            .spawn_worker("nanocell-os-boot".into(), 4 << 20, move |vm| {
                let (mut store, instance, _) = match instantiate_for_task(vm, 0) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = init_tx.send(Err(e.to_string()));
                        return Err(e);
                    }
                };
                let _ = init_tx.send(Ok(()));
                instance
                    .get_typed_func::<(), ()>(&mut store, "_start")?
                    .call(&mut store, ())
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
        if params.cpus > 1 {
            let online = probe.stdout_lossy();
            if probe.exit_code != Some(0) || online.trim() != format!("0-{}", params.cpus - 1) {
                state.stop_workers();
                bail!(
                    "requested {} vCPUs, guest reports online CPUs {:?}",
                    params.cpus,
                    online.trim()
                );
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
        opts.timeout_ms = Some(2_000);
        let _ = exec_subprocess(&self.vsock, &opts);
    }

    pub(crate) fn jit_stats(&self) -> JitStatsSnapshot {
        merge_jit_snapshots(self.state.cpus.iter().map(|cpu| cpu.jit.snapshot()))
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
