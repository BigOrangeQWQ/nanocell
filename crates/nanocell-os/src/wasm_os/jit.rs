//! Cranelift-backed `kw_host_jit_*` implementation for `unkernel`'s `kwemu` aarch64 JIT.
//!
//! Each compiled ARM64 basic block is emitted by the guest kernel as a small Wasm module
//! importing `env.memory` and `env.table` and exporting function `f`. Blocks are validated
//! structurally, compiled once via Wasmtime's Cranelift backend under a bounded budget, and
//! synchronized across per-task `Store`s using a lock-free epoch check on task resume.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use wasmtime::{
    AsContextMut, Engine, Extern, Instance, Module, Ref, Result, SharedMemory, Table, Val,
    format_err,
};

use crate::config::JitStatsSnapshot;
use crate::wasm_os::sync_util::lock_or_recover;

const CAP_AVAILABLE: i32 = 1;
const CAP_MEM32: i32 = 2;
const CAP_SHARED: i32 = 8;
const CAP_TABLE: i32 = 16;
const CAP_SIMD: i32 = 32;
const WARM_FLAG: i32 = 1;

pub(crate) const MAX_JIT_MODULE_BYTES: usize = 64 * 1024;
const MAX_JIT_FUNCTIONS: u32 = 8;
const MAX_JIT_ATTEMPTS: usize = 16_384;
const MAX_JIT_INPUT_BYTES: usize = 32 << 20;
const MAX_JIT_NATIVE_BYTES: usize = 128 << 20;
const MAX_JIT_INSTANCES: usize = 65_536;

struct JitSlotEntry {
    epoch: u64,
    module: Option<Module>,
    native_bytes: usize,
}

struct JitInner {
    slots: HashMap<u32, JitSlotEntry>,
    live_slots: usize,
    stats: JitStatsSnapshot,
}

#[derive(Default)]
pub(crate) struct JitBudget {
    attempts: usize,
    input_bytes: usize,
    native_bytes: usize,
    instances: usize,
}

impl JitBudget {
    fn accepts(&self, len: usize) -> bool {
        len > 0
            && len <= MAX_JIT_MODULE_BYTES
            && self.attempts < MAX_JIT_ATTEMPTS
            && len <= MAX_JIT_INPUT_BYTES.saturating_sub(self.input_bytes)
            && self.instances < MAX_JIT_INSTANCES
            && self.native_bytes < MAX_JIT_NATIVE_BYTES
    }

    fn take_instance(&mut self) -> bool {
        if self.instances >= MAX_JIT_INSTANCES {
            return false;
        }
        self.instances += 1;
        true
    }

    fn release_instances(&mut self, count: usize) {
        self.instances = self.instances.saturating_sub(count);
    }

    fn release_native_bytes(&mut self, bytes: usize) {
        self.native_bytes = self.native_bytes.saturating_sub(bytes);
    }
}

/// Per-vCPU JIT slot table synchronized across that vCPU's kernel task `Store`s.
pub(crate) struct SharedJitState {
    enabled: bool,
    budget: Arc<Mutex<JitBudget>>,
    epoch: AtomicU64,
    inner: Mutex<JitInner>,
}

/// Per-task (`Store`-local) mirror of `__indirect_function_table` JIT slots.
#[derive(Default)]
pub(crate) struct TaskJitState {
    pub table: Option<Table>,
    saved_originals: HashMap<u32, Ref>,
    synced_epoch: u64,
    budget: Option<Arc<Mutex<JitBudget>>>,
    live_instances: usize,
}

impl TaskJitState {
    pub(crate) fn with_budget(budget: Arc<Mutex<JitBudget>>) -> Self {
        Self {
            table: None,
            saved_originals: HashMap::new(),
            synced_epoch: 0,
            budget: Some(budget),
            live_instances: 0,
        }
    }
}

impl Drop for TaskJitState {
    fn drop(&mut self) {
        if self.live_instances > 0
            && let Some(ref budget) = self.budget
        {
            lock_or_recover(budget).release_instances(self.live_instances);
            self.live_instances = 0;
        }
    }
}

impl SharedJitState {
    pub(crate) fn with_budget(enabled: bool, budget: Arc<Mutex<JitBudget>>) -> Self {
        Self {
            enabled,
            budget,
            epoch: AtomicU64::new(0),
            inner: Mutex::new(JitInner {
                slots: HashMap::new(),
                live_slots: 0,
                stats: JitStatsSnapshot {
                    enabled,
                    ..JitStatsSnapshot::default()
                },
            }),
        }
    }

    pub(crate) fn accepts(&self, len: usize) -> bool {
        self.enabled && lock_or_recover(&self.budget).accepts(len)
    }

    pub(crate) fn snapshot(&self) -> JitStatsSnapshot {
        lock_or_recover(&self.inner).stats.clone()
    }

    /// Return the `kw_host_jit_caps()` capability bitmask.
    pub(crate) fn caps(&self, has_table: bool, memory64: bool) -> i32 {
        if !self.enabled || !has_table {
            return 0;
        }
        CAP_AVAILABLE | if memory64 { 0 } else { CAP_MEM32 } | CAP_SHARED | CAP_TABLE | CAP_SIMD
    }

    /// Lock-free fast-path check synchronizing newly compiled or freed JIT slots into `store`.
    pub(crate) fn sync_task<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        memory: &SharedMemory,
        task_jit: &mut TaskJitState,
    ) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let current_epoch = self.epoch.load(Ordering::Acquire);
        if task_jit.synced_epoch == current_epoch {
            return Ok(());
        }
        let Some(table) = task_jit.table else {
            task_jit.synced_epoch = current_epoch;
            return Ok(());
        };

        let updates: Vec<(u32, Option<Module>)> = {
            let inner = lock_or_recover(&self.inner);
            inner
                .slots
                .iter()
                .filter(|(_, e)| e.epoch > task_jit.synced_epoch)
                .map(|(&slot, e)| (slot, e.module.clone()))
                .collect()
        };

        for (slot, maybe_mod) in updates {
            let idx = u64::from(slot);
            if idx >= table.size(&store) {
                continue;
            }
            match maybe_mod {
                Some(module) => {
                    // JIT is a pure speedup: if instantiation hits a Store/budget cap, fall back
                    // to the original interpreter table entry instead of trapping the kernel.
                    if lock_or_recover(&self.budget).take_instance() {
                        match instantiate_jit_module(&mut store, memory, table, &module) {
                            Ok(func) => {
                                if !task_jit.saved_originals.contains_key(&slot)
                                    && let Some(orig) = table.get(&mut store, idx)
                                {
                                    task_jit.saved_originals.insert(slot, orig);
                                }
                                if table.set(&mut store, idx, Ref::Func(Some(func))).is_ok() {
                                    task_jit.live_instances += 1;
                                } else {
                                    lock_or_recover(&self.budget).release_instances(1);
                                }
                            }
                            Err(_) => {
                                lock_or_recover(&self.budget).release_instances(1);
                                if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                                    let _ = table.set(&mut store, idx, orig);
                                }
                            }
                        }
                    } else if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
                None => {
                    if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
            }
        }
        task_jit.synced_epoch = current_epoch;
        Ok(())
    }

    /// Validate, Cranelift-compile, and install a guest-emitted Wasm block into `slot`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn compile<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        engine: &Engine,
        memory: &SharedMemory,
        task_jit: &mut TaskJitState,
        wasm_bytes: &[u8],
        slot: u32,
        flags: i32,
    ) -> i32 {
        if !self.enabled {
            return -1;
        }
        {
            let mut budget = lock_or_recover(&self.budget);
            if !budget.accepts(wasm_bytes.len()) {
                return -1;
            }
            budget.attempts += 1;
            budget.input_bytes += wasm_bytes.len();
        }
        let t0 = Instant::now();
        let mut reserved_native_bytes = 0usize;
        let mut reserved_instance = false;
        let res = (|| -> Result<()> {
            let table = task_jit
                .table
                .ok_or_else(|| format_err!("kernel exports no __indirect_function_table"))?;
            if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_JIT_MODULE_BYTES {
                return Err(format_err!("bad jit module size {}", wasm_bytes.len()));
            }
            let idx = u64::from(slot);
            if idx >= table.size(&store) {
                return Err(format_err!("bad jit table slot {slot}"));
            }

            self.sync_task(&mut store, memory, task_jit)?;
            validate_jit_wasm(wasm_bytes)?;
            let module = Module::new(engine, wasm_bytes)?;
            let native_bytes = {
                let mut budget = lock_or_recover(&self.budget);
                let image = module.image_range();
                let bytes = (image.end as usize).saturating_sub(image.start as usize);
                if bytes > MAX_JIT_NATIVE_BYTES.saturating_sub(budget.native_bytes)
                    || !budget.take_instance()
                {
                    return Err(format_err!("guest JIT budget exhausted"));
                }
                budget.native_bytes += bytes;
                reserved_native_bytes = bytes;
                reserved_instance = true;
                bytes
            };
            let func = instantiate_jit_module(&mut store, memory, table, &module)?;

            if (flags & WARM_FLAG) != 0 {
                let ty = func.ty(&store);
                let args: Vec<Val> = ty
                    .params()
                    .map(|p| match p {
                        wasmtime::ValType::I32 => Val::I32(0),
                        wasmtime::ValType::I64 => Val::I64(0),
                        wasmtime::ValType::F32 => Val::F32(0),
                        wasmtime::ValType::F64 => Val::F64(0),
                        _ => Val::I64(0),
                    })
                    .collect();
                let mut results = vec![Val::I64(0); ty.results().len()];
                let _ = func.call(&mut store, &args, &mut results);
            }

            if !task_jit.saved_originals.contains_key(&slot)
                && let Some(orig) = table.get(&mut store, idx)
            {
                task_jit.saved_originals.insert(slot, orig);
            }
            table.set(&mut store, idx, Ref::Func(Some(func)))?;

            // Ownership of the reserved instance transfers to `task_jit` once installed.
            task_jit.live_instances += 1;
            reserved_instance = false;
            reserved_native_bytes = 0;

            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            let (new_epoch, replaced_native_bytes) = {
                let mut inner = lock_or_recover(&self.inner);
                let next_ep = self.epoch.load(Ordering::Relaxed) + 1;
                let prev_bytes = inner
                    .slots
                    .get(&slot)
                    .and_then(|prev| prev.module.is_some().then_some(prev.native_bytes));
                let replaced_bytes = match prev_bytes {
                    Some(bytes) => {
                        inner.stats.freed += 1;
                        bytes
                    }
                    None => {
                        inner.live_slots += 1;
                        0
                    }
                };
                inner.slots.insert(
                    slot,
                    JitSlotEntry {
                        epoch: next_ep,
                        module: Some(module),
                        native_bytes,
                    },
                );
                inner.stats.compiled += 1;
                inner.stats.compile_ms += ms;
                inner.stats.live = inner.live_slots as u64;
                if inner.stats.live > inner.stats.max_live {
                    inner.stats.max_live = inner.stats.live;
                }
                self.epoch.store(next_ep, Ordering::Release);
                (next_ep, replaced_bytes)
            };
            if replaced_native_bytes > 0 {
                lock_or_recover(&self.budget).release_native_bytes(replaced_native_bytes);
            }
            task_jit.synced_epoch = new_epoch;
            Ok(())
        })();

        match res {
            Ok(()) => 0,
            Err(_) => {
                if reserved_native_bytes > 0 || reserved_instance {
                    let mut budget = lock_or_recover(&self.budget);
                    budget.release_native_bytes(reserved_native_bytes);
                    if reserved_instance {
                        budget.release_instances(1);
                    }
                }
                lock_or_recover(&self.inner).stats.failed += 1;
                -1
            }
        }
    }

    /// Free `slot`, restoring the saved fallback table entry and broadcasting the epoch bump.
    pub(crate) fn free<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        task_jit: &mut TaskJitState,
        slot: u32,
    ) {
        if !self.enabled {
            return;
        }
        if let Some(table) = task_jit.table
            && let Some(orig) = task_jit.saved_originals.remove(&slot)
        {
            let _ = table.set(&mut store, u64::from(slot), orig);
        }
        let freed_bytes = {
            let mut inner = lock_or_recover(&self.inner);
            if let Some(entry) = inner.slots.get_mut(&slot)
                && entry.module.is_some()
            {
                let next_ep = self.epoch.load(Ordering::Relaxed) + 1;
                let bytes = std::mem::take(&mut entry.native_bytes);
                entry.module = None;
                entry.epoch = next_ep;
                inner.live_slots = inner.live_slots.saturating_sub(1);
                inner.stats.freed += 1;
                inner.stats.live = inner.live_slots as u64;
                self.epoch.store(next_ep, Ordering::Release);
                task_jit.synced_epoch = next_ep;
                bytes
            } else {
                0
            }
        };
        if freed_bytes > 0 {
            lock_or_recover(&self.budget).release_native_bytes(freed_bytes);
        }
    }
}

/// Merge per-vCPU JIT statistics into a single VM-wide [`JitStatsSnapshot`].
pub(crate) fn merge_jit_snapshots(
    iter: impl IntoIterator<Item = JitStatsSnapshot>,
) -> JitStatsSnapshot {
    iter.into_iter()
        .fold(JitStatsSnapshot::default(), |mut acc, cpu| {
            acc.enabled |= cpu.enabled;
            acc.compiled += cpu.compiled;
            acc.live += cpu.live;
            acc.max_live += cpu.max_live;
            acc.freed += cpu.freed;
            acc.failed += cpu.failed;
            acc.compile_ms += cpu.compile_ms;
            acc
        })
}

pub(crate) fn validate_jit_wasm(wasm_bytes: &[u8]) -> Result<()> {
    use wasmparser::{Operator, Parser, Payload};

    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_JIT_MODULE_BYTES {
        return Err(format_err!(
            "JIT module size {} exceeds limit {}",
            wasm_bytes.len(),
            MAX_JIT_MODULE_BYTES
        ));
    }

    let mut defined_functions: u32 = 0;
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        match payload? {
            Payload::MemorySection(_) => {
                return Err(format_err!("JIT module must not define local memories"));
            }
            Payload::TableSection(_) => {
                return Err(format_err!("JIT module must not define local tables"));
            }
            Payload::ElementSection(_) => {
                return Err(format_err!("JIT module must not define element segments"));
            }
            Payload::DataCountSection { .. } => {
                return Err(format_err!(
                    "JIT module must not define a data count section"
                ));
            }
            Payload::DataSection(_) => {
                return Err(format_err!("JIT module must not define data segments"));
            }
            Payload::StartSection { .. } => {
                return Err(format_err!("JIT module must not define a start section"));
            }
            Payload::FunctionSection(reader) if reader.count() > MAX_JIT_FUNCTIONS => {
                return Err(format_err!(
                    "JIT module defines {} functions (max {MAX_JIT_FUNCTIONS})",
                    reader.count()
                ));
            }
            Payload::CodeSectionStart { count, .. } if count > MAX_JIT_FUNCTIONS => {
                return Err(format_err!(
                    "JIT module code section has {count} functions (max {MAX_JIT_FUNCTIONS})"
                ));
            }
            Payload::CodeSectionEntry(body) => {
                defined_functions = defined_functions.saturating_add(1);
                if defined_functions > MAX_JIT_FUNCTIONS {
                    return Err(format_err!(
                        "JIT module exceeds {MAX_JIT_FUNCTIONS} defined functions"
                    ));
                }
                let mut ops = body.get_operators_reader()?;
                while !ops.eof() {
                    match ops.read()? {
                        Operator::MemoryGrow { .. } => {
                            return Err(format_err!("JIT module forbids memory.grow"));
                        }
                        Operator::TableGrow { .. } => {
                            return Err(format_err!("JIT module forbids table.grow"));
                        }
                        Operator::TableSet { .. }
                        | Operator::TableCopy { .. }
                        | Operator::TableInit { .. }
                        | Operator::TableFill { .. } => {
                            return Err(format_err!("JIT module forbids table mutation ops"));
                        }
                        Operator::MemoryAtomicWait32 { .. }
                        | Operator::MemoryAtomicWait64 { .. } => {
                            return Err(format_err!("JIT module forbids memory.atomic.wait"));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn instantiate_jit_module<T: 'static>(
    mut store: impl AsContextMut<Data = T>,
    memory: &SharedMemory,
    table: Table,
    module: &Module,
) -> Result<wasmtime::Func> {
    let mut imports = Vec::with_capacity(2);
    for imp in module.imports() {
        match (imp.module(), imp.name()) {
            ("env", "memory") => imports.push(Extern::SharedMemory(memory.clone())),
            ("env", "table") => imports.push(Extern::Table(table)),
            (m, n) => return Err(format_err!("unexpected jit import {m}.{n}")),
        }
    }
    let inst = Instance::new(&mut store, module, &imports)?;
    inst.get_func(&mut store, "f")
        .ok_or_else(|| format_err!("jit module exports no function 'f'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_budget_enforces_attempt_and_instance_limits() {
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let first = SharedJitState::with_budget(true, Arc::clone(&budget));
        let second = SharedJitState::with_budget(true, Arc::clone(&budget));
        assert!(first.accepts(16));
        assert_ne!(first.caps(true, false), 0);
        assert_eq!(first.caps(false, false), 0);
        budget.lock().unwrap().attempts = MAX_JIT_ATTEMPTS;
        assert!(!second.accepts(16));
    }

    #[test]
    fn rejects_oversized_or_memory_growing_jit_modules() {
        assert!(validate_jit_wasm(&vec![0u8; MAX_JIT_MODULE_BYTES + 1]).is_err());

        use wasm_encoder::{
            CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction, Module,
            TypeSection, ValType,
        };
        let mut m = Module::new();
        let mut types = TypeSection::new();
        types.ty().function([], []);
        m.section(&types);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);
        let mut exports = ExportSection::new();
        exports.export("f", ExportKind::Func, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new(Vec::<(u32, ValType)>::new());
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::MemoryGrow(0));
        f.instruction(&Instruction::Drop);
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);
        assert!(validate_jit_wasm(&m.finish()).is_err());
    }

    #[test]
    fn task_jit_state_drop_reclaims_instances_and_budget_releases_native_bytes() {
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        {
            let mut task_jit = TaskJitState::with_budget(Arc::clone(&budget));
            assert!(budget.lock().unwrap().take_instance());
            assert!(budget.lock().unwrap().take_instance());
            task_jit.live_instances = 2;
            assert_eq!(budget.lock().unwrap().instances, 2);
        }
        assert_eq!(budget.lock().unwrap().instances, 0);

        budget.lock().unwrap().native_bytes = 4096;
        budget.lock().unwrap().release_native_bytes(4096);
        assert_eq!(budget.lock().unwrap().native_bytes, 0);
    }
}
