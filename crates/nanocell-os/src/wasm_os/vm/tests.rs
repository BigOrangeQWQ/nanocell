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
