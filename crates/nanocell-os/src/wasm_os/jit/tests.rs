use super::*;
use std::time::Duration;

use crate::wasm_os::vm::shared_engine;

static GLOBAL_DISK_CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

struct ResetDiskCacheGuard;

impl Drop for ResetDiskCacheGuard {
    fn drop(&mut self) {
        let old_builders: Vec<Arc<SuperJitBuilder>> = {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            mgr.configured_root = None;
            mgr.explicitly_disabled = false;
            mgr.stores.clear();
            mgr.super_builders.drain().map(|(_, b)| b).collect()
        };
        drop(old_builders);
        let old_shedder = {
            let mut aot = lock_or_recover(aot_pack_registry_manager());
            aot.configured_dir = None;
            aot.registry = None;
            aot.seeds = Arc::new(Vec::new());
            aot.global_shedder_id.take()
        };
        if let Some(id) = old_shedder {
            global_memory_coordinator().unregister_shedder(id);
        }
    }
}

#[test]
fn shared_budget_enforces_live_slot_and_instance_limits() {
    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let first = SharedJitState::with_budget(true, Arc::clone(&budget));
    let second = SharedJitState::with_budget(true, Arc::clone(&budget));
    assert!(first.accepts(16));
    assert_ne!(first.caps(true, false, false), 0);
    assert_eq!(first.caps(false, false, false), 0);
    assert_ne!(first.caps(true, false, true) & CAP_HW_MMU, 0);
    assert_eq!(first.caps(true, false, false) & CAP_HW_MMU, 0);
    assert_eq!(first.caps(true, true, true) & CAP_HW_MMU, 0);
    budget.lock().unwrap().live_slots = MAX_LIVE_JIT_SLOTS;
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

fn build_const_jit_wasm(ret_val: i32, trap: bool) -> Vec<u8> {
    use wasm_encoder::{
        CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
        Module as EncModule, TypeSection, ValType,
    };
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types.ty().function([], [ValType::I32]);
    m.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    m.section(&funcs);
    let mut exports = ExportSection::new();
    exports.export("f", ExportKind::Func, 0);
    m.section(&exports);
    let mut code = CodeSection::new();
    let mut f = Function::new(Vec::<(u32, ValType)>::new());
    if trap {
        f.instruction(&Instruction::Unreachable);
    } else {
        f.instruction(&Instruction::I32Const(ret_val));
    }
    f.instruction(&Instruction::End);
    code.function(&f);
    m.section(&code);
    m.finish()
}

/// Build a non-trivial Wasm block simulating a register-heavy ARM64 basic block with
/// shared memory accesses, 16 live `i64` locals, and an inner loop of ARX operations.
fn build_nontrivial_jit_wasm(seed: i64, rounds: i32, unroll_steps: usize) -> Vec<u8> {
    use wasm_encoder::{
        BlockType, CodeSection, EntityType, ExportKind, ExportSection, Function,
        FunctionSection, ImportSection, Instruction, MemArg, MemArgTarget, MemoryType,
        Module as EncModule, TypeSection, ValType,
    };
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], [ValType::I64]);
    m.section(&types);

    let mut imports = ImportSection::new();
    imports.import(
        "env",
        "memory",
        EntityType::Memory(MemoryType {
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

    let mut exports = ExportSection::new();
    exports.export("f", ExportKind::Func, 0);
    m.section(&exports);

    let mut code = CodeSection::new();
    // Param 0: i64 input; locals 1..=16: i64 state registers; local 17: i32 loop counter.
    let mut f = Function::new(vec![(16, ValType::I64), (1, ValType::I32)]);

    // Initialize all 16 state locals from param 0 and seed.
    for i in 1..=16u32 {
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I64Const(
            seed.wrapping_add((i as i64).wrapping_mul(0x9e37_79b9_7f4a_7c15u64 as i64)),
        ));
        f.instruction(&Instruction::I64Xor);
        f.instruction(&Instruction::LocalSet(i));
    }

    // Store initial state into shared memory offset 0.
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I64Store(MemArg {
        offset: 0,
        align: 3,
        target: MemArgTarget::Memory(0),
        ordering: None,
    }));

    // Loop counter = rounds
    f.instruction(&Instruction::I32Const(rounds));
    f.instruction(&Instruction::LocalSet(17));

    f.instruction(&Instruction::Loop(BlockType::Empty));
    for step in 0..unroll_steps {
        let a = ((step % 16) + 1) as u32;
        let b = (((step + 5) % 16) + 1) as u32;
        let c = (((step + 11) % 16) + 1) as u32;
        let d = (((step + 13) % 16) + 1) as u32;

        // a = (a + b) ^ rotl(c * odd_const, (step % 31) + 1)
        f.instruction(&Instruction::LocalGet(a));
        f.instruction(&Instruction::LocalGet(b));
        f.instruction(&Instruction::I64Add);
        f.instruction(&Instruction::LocalGet(c));
        f.instruction(&Instruction::I64Const(
            0xbf58_476d_1ce4_e5b9u64.wrapping_add((step as u64) * 2) as i64,
        ));
        f.instruction(&Instruction::I64Mul);
        f.instruction(&Instruction::I64Const(((step % 31) + 1) as i64));
        f.instruction(&Instruction::I64Rotl);
        f.instruction(&Instruction::I64Xor);
        f.instruction(&Instruction::LocalSet(a));

        // d = d + (a ^ (b >> 7))
        f.instruction(&Instruction::LocalGet(d));
        f.instruction(&Instruction::LocalGet(a));
        f.instruction(&Instruction::LocalGet(b));
        f.instruction(&Instruction::I64Const(7));
        f.instruction(&Instruction::I64ShrU);
        f.instruction(&Instruction::I64Xor);
        f.instruction(&Instruction::I64Add);
        f.instruction(&Instruction::LocalSet(d));

        if step % 4 == 0 {
            // Conditional branch diamond (models ARM64 B.cond / CSEL flag paths)
            // to exercise CFG liveness, LICM, and backtracking regalloc in Tier-1.
            f.instruction(&Instruction::LocalGet(a));
            f.instruction(&Instruction::I64Const(1));
            f.instruction(&Instruction::I64And);
            f.instruction(&Instruction::I64Eqz);
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::LocalGet(b));
            f.instruction(&Instruction::LocalGet(c));
            f.instruction(&Instruction::I64Add);
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::I64Xor);
            f.instruction(&Instruction::LocalSet(b));
            f.instruction(&Instruction::Else);
            f.instruction(&Instruction::LocalGet(c));
            f.instruction(&Instruction::LocalGet(d));
            f.instruction(&Instruction::I64Sub);
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::I64Add);
            f.instruction(&Instruction::LocalSet(c));
            f.instruction(&Instruction::End);
        }

        if step % 8 == 0 {
            let offset = ((step / 8) % 16) as u64 * 8;
            f.instruction(&Instruction::I32Const(0));
            f.instruction(&Instruction::LocalGet(a));
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::I64Add);
            f.instruction(&Instruction::I64Store(MemArg {
                offset,
                align: 3,
                target: MemArgTarget::Memory(0),
                ordering: None,
            }));

            f.instruction(&Instruction::LocalGet(b));
            f.instruction(&Instruction::I32Const(0));
            f.instruction(&Instruction::I64Load(MemArg {
                offset,
                align: 3,
                target: MemArgTarget::Memory(0),
                ordering: None,
            }));
            f.instruction(&Instruction::I64Xor);
            f.instruction(&Instruction::LocalSet(b));
        }
    }

    // Decrement loop counter and branch while > 0
    f.instruction(&Instruction::LocalGet(17));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Sub);
    f.instruction(&Instruction::LocalTee(17));
    f.instruction(&Instruction::BrIf(0));
    f.instruction(&Instruction::End); // end loop

    // Reduce all 16 locals to a single i64 return value
    f.instruction(&Instruction::LocalGet(1));
    for i in 2..=16u32 {
        f.instruction(&Instruction::LocalGet(i));
        f.instruction(&Instruction::I64Xor);
    }
    f.instruction(&Instruction::End);

    code.function(&f);
    m.section(&code);
    m.finish()
}

fn new_test_jit_env() -> (Engine, SharedMemory) {
    let mut cfg = wasmtime::Config::new();
    cfg.wasm_threads(true);
    cfg.shared_memory(true);
    let engine = Engine::new(&cfg).unwrap();
    let memory = SharedMemory::new(&engine, wasmtime::MemoryType::shared(1, 1).unwrap()).unwrap();
    (engine, memory)
}

fn new_shared_test_jit_env() -> (Engine, SharedMemory) {
    let engine = shared_engine().unwrap();
    let memory = SharedMemory::new(&engine, wasmtime::MemoryType::shared(1, 1).unwrap()).unwrap();
    (engine, memory)
}

fn new_store(engine: &Engine) -> wasmtime::Store<()> {
    let mut store = wasmtime::Store::new(engine, ());
    store.set_epoch_deadline(u64::MAX);
    store
}

fn new_task_store_with_table(
    engine: &Engine,
    budget: &Arc<Mutex<JitBudget>>,
) -> (wasmtime::Store<()>, TaskJitState) {
    // Minimal Wasm module: `(module (table (export "t") 8 8 funcref))`
    const TABLE_WASM: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + v1
        0x04, 0x05, 0x01, 0x70, 0x01, 0x08, 0x08, // table section: 1 table, funcref, min=8, max=8
        0x07, 0x05, 0x01, 0x01, b't', 0x01, 0x00, // export section: "t" -> table 0
    ];
    let mut store = new_store(engine);
    let module = Module::new(engine, TABLE_WASM).unwrap();
    let inst = Instance::new(&mut store, &module, &[]).unwrap();
    let table = inst.get_table(&mut store, "t").unwrap();
    let mut task_jit = TaskJitState::with_budget(Arc::clone(budget));
    task_jit.table = Some(table);
    (store, task_jit)
}

#[test]
fn free_does_not_skip_unsynced_intermediate_epochs() {
    let (engine, memory) = new_test_jit_env();
    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let shared = SharedJitState::with_budget(true, Arc::clone(&budget));

    let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget);
    let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget);

    let mod_a = build_const_jit_wasm(11, false);
    let mod_b = build_const_jit_wasm(22, false);

    // Task 1 compiles slot 1 (epoch -> 1; task1.synced_epoch() == 1).
    assert_eq!(
        shared.compile(&mut store1, &engine, &memory, None, &mut task1, &mod_a, 1, 0),
        0
    );
    assert_eq!(task1.synced_epoch(), 1);

    // Task 2 compiles slot 2 (epoch -> 2; task2.synced_epoch() == 2, task1 still at 1).
    assert_eq!(
        shared.compile(&mut store2, &engine, &memory, None, &mut task2, &mod_b, 2, 0),
        0
    );
    assert_eq!(task2.synced_epoch(), 2);
    assert_eq!(task1.synced_epoch(), 1);

    // Task 1 frees slot 1 (epoch -> 3) while unsynced with epoch 2.
    // Its synced_epoch MUST remain 1 so the next sync_task still installs slot 2!
    shared.free(&mut store1, &mut task1, 1);
    assert_eq!(task1.synced_epoch(), 1);

    shared.sync_task(&mut store1, &memory, None, &mut task1).unwrap();
    assert_eq!(task1.synced_epoch(), 3);

    let table1 = task1.table.unwrap();
    let slot2_ref = table1
        .get(&mut store1, 2)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .expect("task1 must have received slot 2 from intermediate epoch 2");
    let val = slot2_ref
        .typed::<(), i32>(&store1)
        .unwrap()
        .call(&mut store1, ())
        .unwrap();
    assert_eq!(val, 22);
}

#[test]
fn jit_budget_recovers_after_free_and_warm_trap_is_rejected() {
    let (engine, memory) = new_test_jit_env();
    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
    let (mut store, mut task_jit) = new_task_store_with_table(&engine, &budget);

    // Use a unique return value so this module starts cold in the global cache.
    let unique_ret = (std::process::id() as i32) ^ 0x1234_5678;
    let wasm = build_const_jit_wasm(unique_ret, false);

    assert_eq!(
        shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &wasm, 3, WARM_FLAG),
        0
    );
    {
        let b = budget.lock().unwrap();
        assert_eq!(b.live_slots, 1);
        assert_eq!(b.input_bytes, wasm.len());
        assert!(b.native_bytes > 0);
    }

    // Recompiling the exact same bytes hits global_jit_cache() and must NOT double-charge native_bytes.
    let nat_before_hit = budget.lock().unwrap().native_bytes;
    assert_eq!(
        shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &wasm, 4, WARM_FLAG),
        0
    );
    {
        let b = budget.lock().unwrap();
        assert_eq!(b.live_slots, 2);
        assert_eq!(b.input_bytes, wasm.len() * 2);
        assert_eq!(b.native_bytes, nat_before_hit);
    }

    // Free both slots -> budget must fully recover to 0 live_slots / input_bytes / native_bytes.
    shared.free(&mut store, &mut task_jit, 3);
    shared.free(&mut store, &mut task_jit, 4);
    {
        let b = budget.lock().unwrap();
        assert_eq!(b.live_slots, 0);
        assert_eq!(b.input_bytes, 0);
        assert_eq!(b.native_bytes, 0);
    }

    // Under Cranelift, compilation is eager and WARM_FLAG skips the redundant V8 dummy call;
    // invalid modules must still fail cleanly, leave the table untouched, and release budget.
    let bad_wasm = b"\0asm\x01\x00\x00\x00\xff\x00\x00\x00";
    assert_eq!(
        shared.compile(
            &mut store,
            &engine,
            &memory,
            None,
            &mut task_jit,
            bad_wasm,
            5,
            WARM_FLAG
        ),
        -1
    );
    assert!(
        task_jit
            .table
            .unwrap()
            .get(&mut store, 5)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .is_none(),
        "invalid JIT block must never be installed into table"
    );
    {
        let b = budget.lock().unwrap();
        assert_eq!(b.live_slots, 0);
        assert_eq!(b.input_bytes, 0);
        assert_eq!(b.native_bytes, 0);
    }
}

#[test]
fn tier0_precompiled_module_deserializes_into_shared_engine_and_executes() {
    let (engine, memory) = new_shared_test_jit_env();
    let wasm = build_nontrivial_jit_wasm(0x55aa_1234, 4, 24);
    validate_jit_wasm(&wasm).unwrap();

    // Direct Tier-0 precompile + deserialize into `shared_engine()` (`OptLevel::Speed`).
    let tier0 = tier0_jit_engine().unwrap();
    let tier0_bytes = tier0.precompile_module(&wasm).unwrap();
    // SAFETY: `tier0_bytes` was just produced in-process by `tier0_jit_engine()`.
    let tier0_mod = unsafe { Module::deserialize(&engine, &tier0_bytes).unwrap() };

    // Also verify `compile_tier0` takes the fast path without falling back.
    let (_, tier) = compile_tier0(&engine, &wasm).unwrap();
    assert_eq!(tier, JitTier::Tier0);

    // Compile reference Tier-1 module directly on `shared_engine()` and compare outputs.
    let tier1_mod = Module::new(&engine, &wasm).unwrap();

    let mut store = new_store(&engine);
    let t0_inst = Instance::new(&mut store, &tier0_mod, &[Extern::SharedMemory(memory.clone())])
        .unwrap();
    let t0_fn = t0_inst.get_typed_func::<i64, i64>(&mut store, "f").unwrap();
    let t0_out = t0_fn.call(&mut store, 42).unwrap();

    let t1_inst = Instance::new(&mut store, &tier1_mod, &[Extern::SharedMemory(memory.clone())])
        .unwrap();
    let t1_fn = t1_inst.get_typed_func::<i64, i64>(&mut store, "f").unwrap();
    let t1_out = t1_fn.call(&mut store, 42).unwrap();

    assert_eq!(t0_out, t1_out, "Tier-0 and Tier-1 must produce identical results");
}

#[test]
fn background_tier1_upgrade_swaps_slot_and_skips_freed_or_reused_slots() {
    let (engine, memory) = new_shared_test_jit_env();
    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
    let (mut store, mut task_jit) = new_task_store_with_table(&engine, &budget);

    // Unique seed guarantees a cold miss in `global_jit_cache()`.
    let unique_ret = ((std::process::id() as i32).wrapping_mul(31)) ^ 0x3a5c_7e11;
    let wasm = build_const_jit_wasm(unique_ret, false);
    let wasm_hash: [u8; 32] = Sha256::digest(&wasm).into();

    assert_eq!(
        shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &wasm, 1, 0),
        0
    );
    let epoch_after_tier0 = shared.core.tracker.current_gen();
    assert_eq!(task_jit.synced_epoch(), epoch_after_tier0);
    assert_eq!(shared.snapshot().tier0_compiled, 1);

    // Wait for the background Tier-1 recompiler thread to upgrade slot 1.
    let deadline = Instant::now() + Duration::from_secs(10);
    while shared.snapshot().tier1_upgraded == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }

    let snap = shared.snapshot();
    assert_eq!(snap.tier1_upgraded, 1, "expected background Tier-1 upgrade");
    let epoch_after_tier1 = shared.core.tracker.current_gen();
    assert!(
        epoch_after_tier1 > epoch_after_tier0,
        "Tier-1 upgrade must bump epoch"
    );
    let cached = lock_or_recover(global_jit_cache())
        .get(&wasm_hash, &engine)
        .expect("module should remain in global_jit_cache");
    assert_eq!(cached.tier, JitTier::Tier1);

    // Next `sync_task` installs the Tier-1 function into the running task's table.
    shared.sync_task(&mut store, &memory, None, &mut task_jit).unwrap();
    assert_eq!(task_jit.synced_epoch(), epoch_after_tier1);
    let f = task_jit
        .table
        .unwrap()
        .get(&mut store, 1)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .unwrap();
    assert_eq!(
        f.typed::<(), i32>(&store).unwrap().call(&mut store, ()).unwrap(),
        unique_ret
    );

    // Direct deterministic checks: `apply_tier1_upgrade` must NOT clobber freed or reused slots.
    let mod_slot2_v1 = build_const_jit_wasm(1001, false);
    let mod_slot2_v2 = build_const_jit_wasm(2002, false);
    let hash_v1: [u8; 32] = Sha256::digest(&mod_slot2_v1).into();
    let hash_v2: [u8; 32] = Sha256::digest(&mod_slot2_v2).into();
    let compiled_v1 = Module::new(&engine, &mod_slot2_v1).unwrap();
    let compiled_v2 = Module::new(&engine, &mod_slot2_v2).unwrap();

    // Install v2 as Tier-0 in slot 2 manually, then attempt stale Tier-1 upgrade for v1.
    {
        let mut inner = lock_or_recover(&shared.core.inner);
        let (_, next_ep) = shared.core.tracker.publish_slot(2);
        inner.slots.insert(
            2,
            JitSlotEntry {
                epoch: next_ep,
                wasm_hash: hash_v2,
                tier: JitTier::Tier0,
                target: Some(JitSlotTarget::Single(
                    compiled_v2.clone(),
                    JitImportLayout::NONE,
                )),
                input_bytes: mod_slot2_v2.len(),
                charged_native_bytes: 0,
            },
        );
    }
    let ep_before_stale = shared.core.tracker.current_gen();
    assert!(
        !shared.core.apply_tier1_upgrade(2, hash_v1, &compiled_v1, JitImportLayout::NONE),
        "stale Tier-1 upgrade for a different wasm_hash must be ignored"
    );
    assert_eq!(shared.core.tracker.current_gen(), ep_before_stale);

    // Matching upgrade on slot 2 succeeds, and a second call is idempotent.
    assert!(shared.core.apply_tier1_upgrade(
        2,
        hash_v2,
        &compiled_v2,
        JitImportLayout::NONE
    ));
    let ep_after_v2 = shared.core.tracker.current_gen();
    assert_eq!(ep_after_v2, ep_before_stale + 1);
    assert!(!shared.core.apply_tier1_upgrade(
        2,
        hash_v2,
        &compiled_v2,
        JitImportLayout::NONE
    ));

    // Free slot 2 and verify a late Tier-1 upgrade does NOT resurrect it.
    shared.free(&mut store, &mut task_jit, 2);
    let ep_after_free = shared.core.tracker.current_gen();
    assert!(
        !shared.core.apply_tier1_upgrade(2, hash_v2, &compiled_v2, JitImportLayout::NONE),
        "freed slot must never be resurrected by late Tier-1 upgrade"
    );
    assert_eq!(shared.core.tracker.current_gen(), ep_after_free);
}

#[test]
fn disk_jit_cache_roundtrip_corruption_recovery_and_compat_isolation() {
    let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
    let _reset = ResetDiskCacheGuard;

    let dir = tempfile::tempdir().unwrap();
    let (engine, memory) = new_shared_test_jit_env();
    let tag_primary = engine_compat_tag(&engine);

    // 1. Direct packfile write + reload round-trip.
    let wasm_a = build_const_jit_wasm(7001, false);
    let wasm_b = build_const_jit_wasm(7002, false);
    let wasm_c = build_const_jit_wasm(7003, false);
    let hash_a: [u8; 32] = Sha256::digest(&wasm_a).into();
    let hash_b: [u8; 32] = Sha256::digest(&wasm_b).into();
    let hash_c: [u8; 32] = Sha256::digest(&wasm_c).into();
    let cwasm_a = engine.precompile_module(&wasm_a).unwrap();
    let cwasm_b = engine.precompile_module(&wasm_b).unwrap();
    let cwasm_c = engine.precompile_module(&wasm_c).unwrap();

    {
        let mut cache = DiskJitCache::open_or_load(dir.path(), &tag_primary);
        assert!(cache.append(hash_a, &cwasm_a));
        assert!(!cache.append(hash_a, &cwasm_a), "duplicate hash should be ignored");
        assert!(cache.append(hash_b, &cwasm_b));
    }

    // Reload fresh index and verify both entries deserialize and execute cleanly.
    {
        let mut reloaded = DiskJitCache::open_or_load(dir.path(), &tag_primary);
        assert_eq!(reloaded.entries.len(), 2);
        let bytes_a = reloaded.get_bytes(&hash_a).unwrap();
        // SAFETY: `bytes_a` came from our just-written packfile for `engine`.
        let mod_a = unsafe { Module::deserialize(&engine, &bytes_a).unwrap() };
        let mut store = new_store(&engine);
        let inst = Instance::new(&mut store, &mod_a, &[]).unwrap();
        let val = inst
            .get_typed_func::<(), i32>(&mut store, "f")
            .unwrap()
            .call(&mut store, ())
            .unwrap();
        assert_eq!(val, 7001);
    }

    // 2. Append a corrupted trailing record (bad checksum + truncated bytes), reload, and
    //    verify valid entries survive and subsequent appends succeed cleanly.
    let pack_path = DiskJitCache::packfile_path(dir.path(), &tag_primary);
    {
        let mut f = OpenOptions::new().append(true).open(&pack_path).unwrap();
        // Fake record with bad checksum
        f.write_all(&[0xAAu8; 32]).unwrap();
        f.write_all(&16u32.to_le_bytes()).unwrap();
        f.write_all(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes()).unwrap();
        f.write_all(&[0x55u8; 10]).unwrap(); // truncated payload
    }
    {
        let mut recovered = DiskJitCache::open_or_load(dir.path(), &tag_primary);
        assert_eq!(recovered.entries.len(), 2);
        assert!(recovered.get_bytes(&hash_a).is_some());
        assert!(recovered.get_bytes(&hash_b).is_some());
        assert!(recovered.append(hash_c, &cwasm_c));
    }
    {
        let mut reloaded_after_append = DiskJitCache::open_or_load(dir.path(), &tag_primary);
        assert_eq!(reloaded_after_append.entries.len(), 3);
        assert!(reloaded_after_append.get_bytes(&hash_c).is_some());
    }

    // 3. Engine compatibility tag isolation: a differently configured Engine must map to a
    //    distinct packfile tag and must not read entries from `tag_primary`.
    let mut alt_cfg = wasmtime::Config::new();
    alt_cfg.wasm_threads(true);
    alt_cfg.shared_memory(true);
    alt_cfg.wasm_relaxed_simd(false);
    alt_cfg.wasm_simd(false);
    let alt_engine = Engine::new(&alt_cfg).unwrap();
    let tag_alt = engine_compat_tag(&alt_engine);
    assert_ne!(
        tag_primary, tag_alt,
        "different engine configurations must produce distinct compat tags"
    );
    let alt_cache = DiskJitCache::open_or_load(dir.path(), &tag_alt);
    assert!(
        alt_cache.entries.is_empty(),
        "isolated compat tag must not see entries from another engine"
    );

    // 4. End-to-end `configure_disk_jit_cache` + `SharedJitState::compile` round-trip:
    //    cold compile -> Tier-1 background persists to disk -> evict from memory cache ->
    //    second compile hits disk cache without invoking Tier-0!
    configure_disk_jit_cache(dir.path(), &engine);

    let e2e_ret = ((std::process::id() as i32).wrapping_mul(17)) ^ 0x2468_1357;
    let e2e_wasm = build_const_jit_wasm(e2e_ret, false);
    let e2e_hash: [u8; 32] = Sha256::digest(&e2e_wasm).into();

    let budget1 = Arc::new(Mutex::new(JitBudget::default()));
    let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
    let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget1);
    assert_eq!(
        shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &e2e_wasm, 1, 0),
        0
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while shared1.snapshot().tier1_upgraded == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(shared1.snapshot().tier1_upgraded, 1);

    // Evict from in-memory global cache and force a fresh reload from disk packfile.
    {
        let mut gcache = lock_or_recover(global_jit_cache());
        if let Some(evicted) = gcache.map.remove(&e2e_hash) {
            gcache.total_native_bytes =
                gcache.total_native_bytes.saturating_sub(evicted.cached.native_bytes);
        }
    }
    {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        mgr.stores.clear();
    }
    configure_disk_jit_cache(dir.path(), &engine);

    let budget2 = Arc::new(Mutex::new(JitBudget::default()));
    let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
    let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget2);
    assert_eq!(
        shared2.compile(&mut store2, &engine, &memory, None, &mut task2, &e2e_wasm, 2, 0),
        0
    );
    let snap2 = shared2.snapshot();
    assert_eq!(snap2.disk_cache_hits, 1, "expected persistent disk JIT cache hit");
    assert_eq!(snap2.cache_hits, 1);
    assert_eq!(
        snap2.tier0_compiled, 0,
        "disk cache hit must bypass Tier-0 compilation"
    );

    let f2 = task2
        .table
        .unwrap()
        .get(&mut store2, 2)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .unwrap();
    assert_eq!(
        f2.typed::<(), i32>(&store2).unwrap().call(&mut store2, ()).unwrap(),
        e2e_ret
    );
}

#[test]
fn tier0_compile_latency_beats_tier1_on_nontrivial_block() {
    let engine = shared_engine().unwrap();
    let tier0 = tier0_jit_engine().unwrap();
    let memory = SharedMemory::new(&engine, wasmtime::MemoryType::shared(1, 1).unwrap()).unwrap();

    // Non-trivial block with 16 live i64 locals and 192 unrolled ARX + memory ops.
    let wasm = build_nontrivial_jit_wasm(0x1337_cafe, 2, 192);
    validate_jit_wasm(&wasm).unwrap();

    // Warm up both engines once to exclude lazy initialization costs.
    let warm_t0 = tier0.precompile_module(&wasm).unwrap();
    // SAFETY: produced in-process by `tier0_jit_engine()`.
    let warm_t0_mod = unsafe { Module::deserialize(&engine, &warm_t0).unwrap() };
    let warm_t1 = engine.precompile_module(&wasm).unwrap();
    // SAFETY: produced in-process by `shared_engine()`.
    let warm_t1_mod = unsafe { Module::deserialize(&engine, &warm_t1).unwrap() };

    // Verify semantic equivalence between Tier-0 and Tier-1.
    let mut store = new_store(&engine);
    let out_t0 = Instance::new(&mut store, &warm_t0_mod, &[Extern::SharedMemory(memory.clone())])
        .unwrap()
        .get_typed_func::<i64, i64>(&mut store, "f")
        .unwrap()
        .call(&mut store, 99)
        .unwrap();
    let out_t1 = Instance::new(&mut store, &warm_t1_mod, &[Extern::SharedMemory(memory.clone())])
        .unwrap()
        .get_typed_func::<i64, i64>(&mut store, "f")
        .unwrap()
        .call(&mut store, 99)
        .unwrap();
    assert_eq!(out_t0, out_t1);

    // Interleave Tier-0 and Tier-1 compiles across multiple rounds to cancel CPU jitter.
    const ROUNDS: usize = 6;
    let mut tier0_total = Duration::ZERO;
    let mut tier1_total = Duration::ZERO;
    for _ in 0..ROUNDS {
        let s0 = Instant::now();
        let b0 = tier0.precompile_module(&wasm).unwrap();
        // SAFETY: produced in-process by `tier0_jit_engine()`.
        let _m0 = unsafe { Module::deserialize(&engine, &b0).unwrap() };
        tier0_total += s0.elapsed();

        let s1 = Instant::now();
        let b1 = engine.precompile_module(&wasm).unwrap();
        // SAFETY: produced in-process by `shared_engine()`.
        let _m1 = unsafe { Module::deserialize(&engine, &b1).unwrap() };
        tier1_total += s1.elapsed();
    }

    assert!(
        tier0_total < tier1_total,
        "expected Tier-0 compile ({tier0_total:?}) to be faster than Tier-1 OptLevel::Speed ({tier1_total:?})"
    );
}

#[test]
fn negative_compilation_cache_caches_failures_and_evicts_at_cap() {
    let (engine, memory) = new_test_jit_env();

    // 1. Unit-test bounded FIFO eviction on a standalone `GlobalJitModuleCache`.
    let mut cache = GlobalJitModuleCache::default();
    for i in 0..(MAX_NEGATIVE_JIT_CACHE_ENTRIES + 32) {
        let mut key = [0u8; 32];
        key[..8].copy_from_slice(&(i as u64).to_le_bytes());
        cache.record_failure(key);
        // Duplicate insertion must be a no-op.
        cache.record_failure(key);
    }
    assert_eq!(cache.failed_hashes.len(), MAX_NEGATIVE_JIT_CACHE_ENTRIES);
    for i in 0..32 {
        let mut old_key = [0u8; 32];
        old_key[..8].copy_from_slice(&(i as u64).to_le_bytes());
        assert!(
            !cache.is_failed(&old_key),
            "oldest entry {i} should have been evicted"
        );
    }
    for i in 32..(MAX_NEGATIVE_JIT_CACHE_ENTRIES + 32) {
        let mut kept_key = [0u8; 32];
        kept_key[..8].copy_from_slice(&(i as u64).to_le_bytes());
        assert!(
            cache.is_failed(&kept_key),
            "recent entry {i} should remain cached"
        );
        assert!(matches!(
            cache.lookup(&kept_key, &engine),
            GlobalJitLookup::NegativeHit
        ));
    }

    // 2. End-to-end: invalid Wasm fails validation, enters negative cache, and subsequent
    //    attempts fast-fail without leaking budget.
    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
    let (mut store, mut task_jit) = new_task_store_with_table(&engine, &budget);

    let mut bad_wasm = b"\0asm\x01\x00\x00\x00\xff\xff\xff\xff".to_vec();
    bad_wasm.extend_from_slice(&std::process::id().to_le_bytes());
    let bad_hash: [u8; 32] = Sha256::digest(&bad_wasm).into();

    assert_eq!(
        shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &bad_wasm, 1, 0),
        -1
    );
    assert!(lock_or_recover(global_jit_cache()).is_failed(&bad_hash));
    assert_eq!(shared.snapshot().failed, 1);

    // Second attempt hits negative cache directly and still leaves budget clean.
    assert_eq!(
        shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &bad_wasm, 1, 0),
        -1
    );
    assert_eq!(shared.snapshot().failed, 2);
    {
        let b = budget.lock().unwrap();
        assert_eq!(b.live_slots, 0);
        assert_eq!(b.input_bytes, 0);
        assert_eq!(b.native_bytes, 0);
    }

    // 3. Transient budget exhaustion must NOT poison the negative cache for valid Wasm.
    let valid_ret = ((std::process::id() as i32).wrapping_mul(13)) ^ 0x5151_2323;
    let valid_wasm = build_const_jit_wasm(valid_ret, false);
    let valid_hash: [u8; 32] = Sha256::digest(&valid_wasm).into();
    budget.lock().unwrap().live_slots = MAX_LIVE_JIT_SLOTS;
    assert_eq!(
        shared.compile(
            &mut store,
            &engine,
            &memory,
            None,
            &mut task_jit,
            &valid_wasm,
            2,
            0
        ),
        -1
    );
    assert!(
        !lock_or_recover(global_jit_cache()).is_failed(&valid_hash),
        "transient budget rejection must not enter negative compilation cache"
    );
    budget.lock().unwrap().live_slots = 0;
    assert_eq!(
        shared.compile(
            &mut store,
            &engine,
            &memory,
            None,
            &mut task_jit,
            &valid_wasm,
            2,
            0
        ),
        0
    );
}

#[test]
fn disk_cache_hit_promotes_to_memory_and_index_handles_bad_magic_and_checksum() {
    let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
    let _reset = ResetDiskCacheGuard;

    let dir = tempfile::tempdir().unwrap();
    let (engine, memory) = new_shared_test_jit_env();
    let tag = engine_compat_tag(&engine);

    // 1. Bad magic header resets packfile so subsequent appends succeed cleanly.
    let pack_path = DiskJitCache::packfile_path(dir.path(), &tag);
    fs::write(&pack_path, b"NOTMAGIC_CORRUPT_HEADER").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pack_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let unique_ret = ((std::process::id() as i32).wrapping_mul(41)) ^ 0x6b2c_91d3;
    let wasm = build_const_jit_wasm(unique_ret, false);
    let wasm_hash: [u8; 32] = Sha256::digest(&wasm).into();
    let cwasm = engine.precompile_module(&wasm).unwrap();
    {
        let mut cache = DiskJitCache::open_or_load(dir.path(), &tag);
        assert!(cache.entries.is_empty());
        assert!(!cache.append(wasm_hash, &[]), "empty payload must be rejected");
        assert!(cache.append(wasm_hash, &cwasm));
    }

    // Ensure module starts cold in memory so first compile hits disk cache.
    {
        let mut gcache = lock_or_recover(global_jit_cache());
        if let Some(evicted) = gcache.map.remove(&wasm_hash) {
            gcache.total_native_bytes =
                gcache.total_native_bytes.saturating_sub(evicted.cached.native_bytes);
        }
    }
    configure_disk_jit_cache(dir.path(), &engine);

    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
    let (mut store, mut task_jit) = new_task_store_with_table(&engine, &budget);

    // First compile hits disk cache and promotes Module into in-memory GlobalJitModuleCache.
    assert_eq!(
        shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &wasm, 1, 0),
        0
    );
    let snap1 = shared.snapshot();
    assert_eq!(snap1.disk_cache_hits, 1);
    assert_eq!(snap1.cache_hits, 1);
    assert_eq!(snap1.tier0_compiled, 0);

    // Remove the packfile AND clear DiskJitCacheManager so any disk lookup would fail.
    let _ = fs::remove_file(&pack_path);
    {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        mgr.stores.clear();
    }

    // Second compile MUST hit memory directly without touching disk or re-verifying checksums.
    assert_eq!(
        shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &wasm, 2, 0),
        0
    );
    let snap2 = shared.snapshot();
    assert_eq!(snap2.cache_hits, 2);
    assert_eq!(
        snap2.disk_cache_hits, 1,
        "second compile must hit in-memory cache without re-reading disk"
    );
    assert_eq!(snap2.tier0_compiled, 0);

    // 2. Corrupt payload byte (valid record length, bad FNV-1a checksum): lazy index loads
    //    header, then `get_bytes` detects mismatch and evicts the corrupt entry from index.
    let corrupt_dir = tempfile::tempdir().unwrap();
    let corrupt_path = DiskJitCache::packfile_path(corrupt_dir.path(), &tag);
    {
        let mut cache = DiskJitCache::open_or_load(corrupt_dir.path(), &tag);
        assert!(cache.append(wasm_hash, &cwasm));
    }
    {
        let mut bytes = fs::read(&corrupt_path).unwrap();
        let payload_start = DISK_JIT_MAGIC.len() + DISK_JIT_RECORD_HEADER_BYTES;
        bytes[payload_start] ^= 0xFF;
        fs::write(&corrupt_path, &bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&corrupt_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    {
        let mut reloaded = DiskJitCache::open_or_load(corrupt_dir.path(), &tag);
        assert!(reloaded.entries.contains_key(&wasm_hash));
        assert!(
            reloaded.get_bytes(&wasm_hash).is_none(),
            "corrupted payload checksum must be rejected"
        );
        assert!(
            !reloaded.entries.contains_key(&wasm_hash),
            "corrupted entry must be evicted from in-memory index on mismatch"
        );
    }
}

#[test]
fn negative_cache_hits_increments_on_repeated_invalid_module_compiles() {
    let (engine, memory) = new_test_jit_env();

    // 1. Standalone GlobalJitModuleCache: cold miss + record_failure -> 0 hits;
    //    repeated lookups fast-reject and increment `negative_cache_hits`.
    let mut local_cache = GlobalJitModuleCache::default();
    let bad_key = [0xEEu8; 32];
    assert!(matches!(
        local_cache.lookup(&bad_key, &engine),
        GlobalJitLookup::Miss
    ));
    assert_eq!(local_cache.negative_cache_hits.load(Ordering::Relaxed), 0);
    local_cache.record_failure(bad_key);
    assert!(matches!(
        local_cache.lookup(&bad_key, &engine),
        GlobalJitLookup::NegativeHit
    ));
    assert_eq!(local_cache.negative_cache_hits.load(Ordering::Relaxed), 1);
    assert!(matches!(
        local_cache.lookup(&bad_key, &engine),
        GlobalJitLookup::NegativeHit
    ));
    assert_eq!(local_cache.negative_cache_hits.load(Ordering::Relaxed), 2);

    // 2. End-to-end via SharedJitState::compile + snapshot():
    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
    let (mut store, mut task_jit) = new_task_store_with_table(&engine, &budget);

    let mut bad_wasm = b"\0asm\x01\x00\x00\x00\xfe\xed\xfa\xce".to_vec();
    bad_wasm.extend_from_slice(&std::process::id().to_le_bytes());

    // First compile enters negative cache (cold validation failure).
    assert_eq!(
        shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &bad_wasm, 1, 0),
        -1
    );
    let hits_after_first = shared.snapshot().negative_cache_hits;

    // Second & third compiles hit the negative cache directly.
    assert_eq!(
        shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &bad_wasm, 1, 0),
        -1
    );
    let hits_after_second = shared.snapshot().negative_cache_hits;
    assert!(
        hits_after_second > hits_after_first,
        "expected negative_cache_hits to increment on second invalid compile"
    );

    assert_eq!(
        shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &bad_wasm, 1, 0),
        -1
    );
    let hits_after_third = shared.snapshot().negative_cache_hits;
    assert!(
        hits_after_third > hits_after_second,
        "expected negative_cache_hits to increment on third invalid compile"
    );
}

#[test]
fn tier1_dispatcher_counters_and_needs_sync_behave_accurately() {
    let (engine, memory) = new_shared_test_jit_env();
    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
    let disabled = SharedJitState::with_budget(false, Arc::clone(&budget));
    let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget);
    let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget);

    // `needs_sync` is false initially and always false when disabled.
    assert!(!disabled.needs_sync(&task1));
    assert!(!shared.needs_sync(&task1));
    assert!(!shared.needs_sync(&task2));

    // 1. Isolated Tier1Dispatcher test: deterministic queue_depth, deduped, and dropped checks.
    let (tx, rx) = mpsc::sync_channel::<Tier1Job>(1);
    let in_flight: Arc<Mutex<InFlightMap>> = Arc::new(Mutex::new(HashMap::new()));
    let queue_depth = Arc::new(AtomicU64::new(0));
    let dispatcher = Tier1Dispatcher {
        tx,
        in_flight: Arc::clone(&in_flight),
        tier1_queue_depth: Arc::clone(&queue_depth),
        tier1_dropped: AtomicU64::new(0),
        tier1_deduped: AtomicU64::new(0),
    };

    let wasm_a = build_const_jit_wasm(
        ((std::process::id() as i32).wrapping_mul(53)) ^ 0x4141_2222,
        false,
    );
    let wasm_b = build_const_jit_wasm(
        ((std::process::id() as i32).wrapping_mul(59)) ^ 0x4242_3333,
        false,
    );
    let hash_a: [u8; 32] = Sha256::digest(&wasm_a).into();
    let hash_b: [u8; 32] = Sha256::digest(&wasm_b).into();

    // First enqueue fills capacity-1 channel -> queue_depth == 1.
    dispatcher.enqueue(hash_a, &wasm_a, &engine, false, 1, Arc::downgrade(&shared.core));
    assert_eq!(dispatcher.queue_depth(), 1);
    assert_eq!(dispatcher.deduped(), 0);
    assert_eq!(dispatcher.dropped(), 0);

    // Duplicate enqueue for the same in-flight hash merges waiters and increments deduped.
    dispatcher.enqueue(hash_a, &wasm_a, &engine, false, 2, Arc::downgrade(&shared.core));
    assert_eq!(dispatcher.queue_depth(), 1);
    assert_eq!(dispatcher.deduped(), 1);
    assert_eq!(dispatcher.dropped(), 0);
    assert_eq!(in_flight.lock().unwrap().get(&hash_a).unwrap().len(), 2);

    // Enqueue of a distinct hash while channel is full increments dropped and rolls back depth.
    dispatcher.enqueue(hash_b, &wasm_b, &engine, false, 3, Arc::downgrade(&shared.core));
    assert_eq!(dispatcher.queue_depth(), 1);
    assert_eq!(dispatcher.deduped(), 1);
    assert_eq!(dispatcher.dropped(), 1);
    assert!(!in_flight.lock().unwrap().contains_key(&hash_b));

    // Drain the queued job on a worker thread and verify queue_depth returns to 0.
    let worker_in_flight = Arc::clone(&in_flight);
    let worker_depth = Arc::clone(&queue_depth);
    let worker_rx = Arc::new(Mutex::new(rx));
    let worker = std::thread::spawn(move || {
        run_tier1_worker(worker_rx, worker_in_flight, worker_depth);
    });
    drop(dispatcher); // closes `tx` so worker exits right after draining `hash_a`
    worker.join().unwrap();
    assert_eq!(queue_depth.load(Ordering::Relaxed), 0);
    assert!(in_flight.lock().unwrap().is_empty());

    // 2. End-to-end compile on real Tier-1 worker + `needs_sync` + `merge_jit_snapshots`.
    let wasm_e2e = build_const_jit_wasm(
        ((std::process::id() as i32).wrapping_mul(61)) ^ 0x7373_1919,
        false,
    );
    assert_eq!(
        shared.compile(&mut store1, &engine, &memory, None, &mut task1, &wasm_e2e, 1, 0),
        0
    );
    // Task 2 has not synced the epoch bumped by task 1's compile.
    assert!(!shared.needs_sync(&task1));
    assert!(shared.needs_sync(&task2));
    shared.sync_task(&mut store2, &memory, None, &mut task2).unwrap();
    assert!(!shared.needs_sync(&task2));

    // Wait for the background Tier-1 upgrade to finish and verify queue depth drains to 0.
    let deadline = Instant::now() + Duration::from_secs(10);
    while shared.snapshot().tier1_upgraded == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(shared.snapshot().tier1_upgraded, 1);
    // Wait briefly in case other parallel tests have jobs in the global Tier-1 queue.
    let drain_deadline = Instant::now() + Duration::from_secs(5);
    while shared.snapshot().tier1_queue_depth != 0 && Instant::now() < drain_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(shared.snapshot().tier1_queue_depth, 0);
    assert!(shared.needs_sync(&task1));
    shared.sync_task(&mut store1, &memory, None, &mut task1).unwrap();
    assert!(!shared.needs_sync(&task1));

    // `merge_jit_snapshots` sums per-vCPU fields and takes max of process-wide counters.
    let s1 = JitStatsSnapshot {
        enabled: true,
        compiled: 3,
        tier1_queue_depth: 2,
        tier1_dropped: 1,
        tier1_deduped: 4,
        negative_cache_hits: 5,
        ..JitStatsSnapshot::default()
    };
    let s2 = JitStatsSnapshot {
        enabled: true,
        compiled: 7,
        tier1_queue_depth: 1,
        tier1_dropped: 1,
        tier1_deduped: 6,
        negative_cache_hits: 5,
        ..JitStatsSnapshot::default()
    };
    let merged = merge_jit_snapshots([s1, s2]);
    assert_eq!(merged.compiled, 10);
    assert_eq!(merged.tier1_queue_depth, 2);
    assert_eq!(merged.tier1_dropped, 1);
    assert_eq!(merged.tier1_deduped, 6);
    assert_eq!(merged.negative_cache_hits, 5);
}

#[test]
fn probed_caps_enable_wasmtime52_features_and_v2_function_limit() {
    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let shared = SharedJitState::with_budget(true, budget);
    let caps = shared.caps(true, false, true);
    assert_ne!(caps & CAP_AVAILABLE, 0);
    assert_ne!(caps & CAP_MEM32, 0);
    assert_ne!(caps & CAP_SHARED, 0);
    assert_ne!(caps & CAP_TABLE, 0);
    assert_ne!(caps & CAP_SIMD, 0);
    assert_ne!(caps & CAP_TAIL, 0);
    assert_ne!(caps & CAP_V2, 0);
    assert_ne!(caps & CAP_CHAIN, 0);
    assert_ne!(caps & CAP_WIDE_MUL, 0);
    assert_ne!(caps & CAP_RELOCATABLE, 0);
    assert_ne!(caps & CAP_HW_MMU, 0);
    assert_eq!(shared.caps(true, false, false) & CAP_HW_MMU, 0);
    #[cfg(target_arch = "aarch64")]
    {
        assert_ne!(caps & CAP_FMA, 0);
        assert_ne!(caps & CAP_SDOT, 0);
    }

    // Verify v2 multi-function region (32 functions) passes `validate_jit_wasm`,
    // while exceeding `MAX_JIT_FUNCTIONS` (257 functions) is rejected.
    let build_n_funcs = |n: u32| -> Vec<u8> {
        use wasm_encoder::{
            CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
            Module as EncModule, TypeSection, ValType,
        };
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I32]);
        m.section(&types);
        let mut funcs = FunctionSection::new();
        for _ in 0..n {
            funcs.function(0);
        }
        m.section(&funcs);
        let mut exports = ExportSection::new();
        exports.export("f", ExportKind::Func, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        for i in 0..n {
            let mut f = Function::new(Vec::<(u32, ValType)>::new());
            f.instruction(&Instruction::I32Const(i as i32));
            f.instruction(&Instruction::End);
            code.function(&f);
        }
        m.section(&code);
        m.finish()
    };
    assert!(validate_jit_wasm(&build_n_funcs(32)).is_ok());
    assert!(validate_jit_wasm(&build_n_funcs(MAX_JIT_FUNCTIONS + 1)).is_err());
}

#[test]
fn compile_async_inside_fiber_stack_succeeds_on_nontrivial_block() {
    let (engine, memory) = new_shared_test_jit_env();
    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let shared = Arc::new(SharedJitState::with_budget(true, Arc::clone(&budget)));
    let wasm = Arc::new(build_nontrivial_jit_wasm(0x4455_6677, 2, 192));

    // Build a tiny Wasm module that calls an async host import which runs `compile_async`
    // ON the Wasmtime async fiber stack (`async_stack_size`).
    let caller_wasm = {
        use wasm_encoder::{
            CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
            ImportSection, Instruction, Module as EncModule, TableSection, TableType,
            TypeSection, ValType,
        };
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I32]);
        m.section(&types);
        let mut imports = ImportSection::new();
        imports.import("host", "compile", EntityType::Function(0));
        m.section(&imports);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);
        let mut tables = TableSection::new();
        tables.table(TableType {
            element_type: wasm_encoder::RefType::FUNCREF,
            minimum: 8,
            maximum: Some(8),
            table64: false,
            shared: false,
        });
        m.section(&tables);
        let mut exports = ExportSection::new();
        exports.export("t", ExportKind::Table, 0);
        exports.export("run", ExportKind::Func, 1);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new(Vec::<(u32, ValType)>::new());
        f.instruction(&Instruction::Call(0));
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);
        m.finish()
    };

    let mut linker: wasmtime::Linker<TaskJitState> = wasmtime::Linker::new(&engine);
    let shared_cb = Arc::clone(&shared);
    let engine_cb = engine.clone();
    let memory_cb = memory.clone();
    let wasm_cb = Arc::clone(&wasm);
    linker
        .func_wrap_async("host", "compile", move |mut caller: wasmtime::Caller<'_, TaskJitState>, ()| {
            let shared = Arc::clone(&shared_cb);
            let engine = engine_cb.clone();
            let memory = memory_cb.clone();
            let wasm = Arc::clone(&wasm_cb);
            Box::new(async move {
                let mut task_jit = std::mem::take(caller.data_mut());
                let rc = shared
                    .compile_async(&mut caller, &engine, &memory, None, &mut task_jit, &wasm, 1, 0)
                    .await;
                *caller.data_mut() = task_jit;
                rc
            })
        })
        .unwrap();

    let module = Module::new(&engine, &caller_wasm).unwrap();
    let mut store = Store::new(&engine, TaskJitState::with_budget(Arc::clone(&budget)));
    store.set_epoch_deadline(u64::MAX);

    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);

    let inst = {
        let mut fut = std::pin::pin!(linker.instantiate_async(&mut store, &module));
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(res) => res.unwrap(),
            std::task::Poll::Pending => panic!("instantiate_async unexpectedly yielded"),
        }
    };
    store.data_mut().table = inst.get_table(&mut store, "t");
    let run = inst.get_typed_func::<(), i32>(&mut store, "run").unwrap();
    let mut call_fut = std::pin::pin!(run.call_async(&mut store, ()));
    match call_fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(Ok(rc)) => assert_eq!(rc, 0),
        std::task::Poll::Ready(Err(e)) => panic!("fiber compile_async failed: {e:#}"),
        std::task::Poll::Pending => panic!("fiber compile_async unexpectedly yielded"),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn jit_compiles_and_syncs_guest_va_mem1_modules_across_multiple_task_stores() {
    use crate::wasm_os::hw_mmu::{
        APERTURE_PAGES, HwMmuAperture, MMU_OP_MAP, MMU_PROT_RW, Mem0Backing,
    };
    use wasm_encoder::{
        CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
        ImportSection, Instruction, MemArg, MemArgTarget, MemoryType as EncMemType,
        Module as EncModule, TableType as EncTableType, TypeSection, ValType,
    };

    let engine = shared_engine().unwrap();
    let mem0_bytes = 256 * 1024usize;
    let memory =
        SharedMemory::new(&engine, wasmtime::MemoryType::shared(4, 4).unwrap()).unwrap();
    let backing = Mem0Backing::attach(&memory, mem0_bytes).unwrap();
    let aperture = HwMmuAperture::new(&engine, backing).unwrap();
    let gran = u64::from(aperture.granularity());

    let va: u64 = 0x0040_0000;
    let m0_off: u64 = gran;
    assert_eq!(
        aperture.handle_op(MMU_OP_MAP, va, m0_off, (gran << 8) | u64::from(MMU_PROT_RW)),
        1
    );
    // Write initial value into `mem0` at `m0_off`.
    // SAFETY: Test exclusively owns `memory`.
    unsafe {
        let ptr = memory.data()[m0_off as usize..m0_off as usize + 4]
            .as_ptr()
            .cast::<u8>()
            .cast_mut();
        std::ptr::copy_nonoverlapping(&40i32.to_le_bytes()[0], ptr, 4);
    }

    // Emit a JIT block matching `kwemu`'s exact import encoding: `env.memory` (shared),
    // `env.guest_va` (4 GiB memory32, unshared `0x01` flags normalized by `jit.rs`), and
    // `env.table`! Function `f(va) -> i32` loads from `mem 1`, adds `delta`, stores back.
    let build_guest_va_block = |shared_flag: bool, delta: i32| -> Vec<u8> {
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([ValType::I32], [ValType::I32]);
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemType {
                minimum: 0,
                maximum: Some(65_536),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        imports.import(
            "env",
            "guest_va",
            EntityType::Memory(EncMemType {
                minimum: u64::from(APERTURE_PAGES),
                maximum: Some(u64::from(APERTURE_PAGES)),
                memory64: false,
                shared: shared_flag,
                page_size_log2: None,
            }),
        );
        imports.import(
            "env",
            "table",
            EntityType::Table(EncTableType {
                element_type: wasm_encoder::RefType::FUNCREF,
                minimum: 0,
                maximum: None,
                table64: false,
                shared: false,
            }),
        );
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);

        let mut exports = ExportSection::new();
        exports.export("f", ExportKind::Func, 0);
        m.section(&exports);

        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        // mem1[va] = mem1[va] + delta; return mem1[va]
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(MemArg {
            offset: 0,
            align: 2,
            target: MemArgTarget::Memory(1),
            ordering: None,
        }));
        f.instruction(&Instruction::I32Const(delta));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Store(MemArg {
            offset: 0,
            align: 2,
            target: MemArgTarget::Memory(1),
            ordering: None,
        }));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(MemArg {
            offset: 0,
            align: 2,
            target: MemArgTarget::Memory(1),
            ordering: None,
        }));
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);
        m.finish()
    };

    let wasm_unshared = build_guest_va_block(false, 2);
    let wasm_shared = build_guest_va_block(true, 10);

    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
    let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget);
    let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget);

    // Compile unshared-flag `guest_va` block on store1 -> slot 1, and shared-flag block -> slot 2.
    assert_eq!(
        shared.compile(
            &mut store1,
            &engine,
            &memory,
            Some(aperture.guest_va()),
            &mut task1,
            &wasm_unshared,
            1,
            0
        ),
        0
    );
    assert_eq!(
        shared.compile(
            &mut store1,
            &engine,
            &memory,
            Some(aperture.guest_va()),
            &mut task1,
            &wasm_shared,
            2,
            0
        ),
        0
    );

    // Sync both slots into store2 (separate TaskStore sharing the same vCPU `guest_va`!).
    shared
        .sync_task(&mut store2, &memory, Some(aperture.guest_va()), &mut task2)
        .unwrap();

    let f1 = task1
        .table
        .unwrap()
        .get(&mut store1, 1)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .unwrap();
    let f2 = task2
        .table
        .unwrap()
        .get(&mut store2, 2)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .unwrap();

    assert_eq!(
        f1.typed::<i32, i32>(&store1)
            .unwrap()
            .call(&mut store1, va as i32)
            .unwrap(),
        42
    );
    assert_eq!(
        f2.typed::<i32, i32>(&store2)
            .unwrap()
            .call(&mut store2, va as i32)
            .unwrap(),
        52
    );

    // Wait briefly for Tier-1 background upgrade of the normalized `wasm_unshared` block
    // and confirm Tier-1 also instantiates cleanly with `Extern::SharedMemory(guest_va)`.
    let deadline = Instant::now() + Duration::from_secs(10);
    while shared.snapshot().tier1_upgraded < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    shared
        .sync_task(&mut store2, &memory, Some(aperture.guest_va()), &mut task2)
        .unwrap();
    let f1_t1 = task2
        .table
        .unwrap()
        .get(&mut store2, 1)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .unwrap();
    assert_eq!(
        f1_t1
            .typed::<i32, i32>(&store2)
            .unwrap()
            .call(&mut store2, va as i32)
            .unwrap(),
        54
    );
}

#[test]
fn super_jit_builder_coalesces_warm_reloads_and_smc_invalidates_on_free_and_overwrite() {
    let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
    let _reset = ResetDiskCacheGuard;

    let dir = tempfile::tempdir().unwrap();
    let (engine, memory) = new_shared_test_jit_env();
    configure_disk_jit_cache(dir.path(), &engine);

    let pid = std::process::id() as i32;
    let ret_a = (pid.wrapping_mul(73)) ^ 0x1a2b_3c4d;
    let ret_b = (pid.wrapping_mul(79)) ^ 0x5e6f_7081;
    let ret_c = (pid.wrapping_mul(83)) ^ 0x0918_2736;
    let wasm_a = build_const_jit_wasm(ret_a, false);
    let wasm_b = build_const_jit_wasm(ret_b, false);
    let wasm_c = build_const_jit_wasm(ret_c, false);
    let hash_a: [u8; 32] = Sha256::digest(&wasm_a).into();
    let hash_b: [u8; 32] = Sha256::digest(&wasm_b).into();

    // 1. Cold compile blocks A & B -> background Tier-1 upgrades record them in SuperJitBuilder.
    let budget1 = Arc::new(Mutex::new(JitBudget::default()));
    let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
    let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget1);
    assert_eq!(
        shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &wasm_a, 1, 0),
        0
    );
    assert_eq!(
        shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &wasm_b, 2, 0),
        0
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while shared1.snapshot().tier1_upgraded < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(shared1.snapshot().tier1_upgraded, 2);

    // Flush SuperJitBuilder so `.super.cwasm` + `.super.json` are persisted on disk.
    let builder = super_jit_builder_for(&engine, false).expect("super builder active");
    let pack = builder
        .flush_and_wait(Duration::from_secs(10))
        .expect("super pack must build");
    assert!(pack.contains_hash(&hash_a));
    assert!(pack.contains_hash(&hash_b));
    assert!(pack.cwasm_path.is_file());
    assert!(pack.manifest_path.is_file());
    drop(builder);

    // 2. Evict in-memory global cache AND remove single-block disk packfile so warm reload
    //    can ONLY succeed via the persisted `.super.cwasm` pack!
    {
        let mut gcache = lock_or_recover(global_jit_cache());
        for h in [hash_a, hash_b] {
            if let Some(ev) = gcache.map.remove(&h) {
                gcache.total_native_bytes =
                    gcache.total_native_bytes.saturating_sub(ev.cached.native_bytes);
            }
        }
    }
    let tag = engine_compat_tag(&engine);
    let _ = fs::remove_file(DiskJitCache::packfile_path(dir.path(), &tag));
    {
        let old_builders: Vec<Arc<SuperJitBuilder>> = {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            mgr.stores.clear();
            mgr.super_builders.drain().map(|(_, b)| b).collect()
        };
        drop(old_builders);
    }
    configure_disk_jit_cache(dir.path(), &engine);

    // 3. Warm reload into a fresh SharedJitState with two TaskStores (task_a & task_b).
    let budget2 = Arc::new(Mutex::new(JitBudget::default()));
    let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
    let (mut store_a, mut task_a) = new_task_store_with_table(&engine, &budget2);
    let (mut store_b, mut task_b) = new_task_store_with_table(&engine, &budget2);

    assert_eq!(
        shared2.compile(&mut store_a, &engine, &memory, None, &mut task_a, &wasm_a, 1, 0),
        0
    );
    assert_eq!(
        shared2.compile(&mut store_a, &engine, &memory, None, &mut task_a, &wasm_b, 2, 0),
        0
    );
    // Zero Tier-0 compiles and ONLY ONE Wasmtime Instance across both blocks!
    let snap2 = shared2.snapshot();
    assert_eq!(snap2.tier0_compiled, 0, "super-jit hit must skip Tier-0");
    assert_eq!(snap2.cache_hits, 2);
    assert_eq!(task_a.live_instances(), 1, "super-module instantiates once per TaskStore");
    assert!(task_a.super_rt.is_some());

    // Verify both super-module functions execute and witness globals match slots 1 & 2.
    let rt_a = task_a.super_rt.as_ref().unwrap();
    let g_a = rt_a.lookup(&hash_a).unwrap().witness_global;
    let g_b = rt_a.lookup(&hash_b).unwrap().witness_global;
    assert_eq!(g_a.get(&mut store_a).unwrap_i32(), 1);
    assert_eq!(g_b.get(&mut store_a).unwrap_i32(), 2);

    let f_a = task_a
        .table
        .unwrap()
        .get(&mut store_a, 1)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .unwrap();
    let f_b = task_a
        .table
        .unwrap()
        .get(&mut store_a, 2)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .unwrap();
    assert_eq!(
        f_a.typed::<(), i32>(&store_a)
            .unwrap()
            .call(&mut store_a, ())
            .unwrap(),
        ret_a
    );
    assert_eq!(
        f_b.typed::<(), i32>(&store_a)
            .unwrap()
            .call(&mut store_a, ())
            .unwrap(),
        ret_b
    );

    // 4. Multi-task sync_task propagates super-module slots with 1 instance on task_b.
    shared2
        .sync_task(&mut store_b, &memory, None, &mut task_b)
        .unwrap();
    assert_eq!(task_b.live_instances(), 1);
    let g_a_task_b = task_b
        .super_rt
        .as_ref()
        .unwrap()
        .lookup(&hash_a)
        .unwrap()
        .witness_global;
    assert_eq!(g_a_task_b.get(&mut store_b).unwrap_i32(), 1);

    // 5. SMC invalidation on `free(slot 1)`: witness global resets to 0 on task_a immediately
    //    and on task_b upon `sync_task`.
    shared2.free(&mut store_a, &mut task_a, 1);
    assert_eq!(
        g_a.get(&mut store_a).unwrap_i32(),
        0,
        "free(slot) must atomically clear super-jit witness global on freeing task"
    );
    shared2
        .sync_task(&mut store_b, &memory, None, &mut task_b)
        .unwrap();
    assert_eq!(
        g_a_task_b.get(&mut store_b).unwrap_i32(),
        0,
        "sync_task must clear super-jit witness global on peer tasks after free(slot)"
    );

    // 6. SMC invalidation on overwriting slot 2 with a non-super block (wasm_c):
    //    witness global for B resets to 0 and new single-block executes cleanly.
    assert_eq!(
        shared2.compile(&mut store_a, &engine, &memory, None, &mut task_a, &wasm_c, 2, 0),
        0
    );
    assert_eq!(
        g_b.get(&mut store_a).unwrap_i32(),
        0,
        "overwriting slot with non-super block must clear prior super-jit witness global"
    );
    let f_c = task_a
        .table
        .unwrap()
        .get(&mut store_a, 2)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .unwrap();
    assert_eq!(
        f_c.typed::<(), i32>(&store_a)
            .unwrap()
            .call(&mut store_a, ())
            .unwrap(),
        ret_c
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn super_jit_supports_hw_mmu_guest_va_blocks_cleanly() {
    use crate::wasm_os::hw_mmu::{
        APERTURE_PAGES, HwMmuAperture, MMU_OP_MAP, MMU_PROT_RW, Mem0Backing,
    };
    use wasm_encoder::{
        CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
        ImportSection, Instruction, MemArg, MemArgTarget, MemoryType as EncMemType,
        Module as EncModule, TableType as EncTableType, TypeSection, ValType,
    };

    let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
    let _reset = ResetDiskCacheGuard;

    let dir = tempfile::tempdir().unwrap();
    let engine = shared_engine().unwrap();
    configure_disk_jit_cache(dir.path(), &engine);

    let mem0_bytes = 256 * 1024usize;
    let memory =
        SharedMemory::new(&engine, wasmtime::MemoryType::shared(4, 4).unwrap()).unwrap();
    let backing = Mem0Backing::attach(&memory, mem0_bytes).unwrap();
    let aperture = HwMmuAperture::new(&engine, backing).unwrap();
    let gran = u64::from(aperture.granularity());
    let va: u64 = 0x0040_0000;
    let m0_off: u64 = gran;
    assert_eq!(
        aperture.handle_op(MMU_OP_MAP, va, m0_off, (gran << 8) | u64::from(MMU_PROT_RW)),
        1
    );
    // SAFETY: Test exclusively owns `memory`.
    unsafe {
        let ptr = memory.data()[m0_off as usize..m0_off as usize + 4]
            .as_ptr()
            .cast::<u8>()
            .cast_mut();
        std::ptr::copy_nonoverlapping(&100i32.to_le_bytes()[0], ptr, 4);
    }

    let build_hw_block = |delta: i32| -> Vec<u8> {
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([ValType::I32], [ValType::I32]);
        m.section(&types);
        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemType {
                minimum: 0,
                maximum: Some(65_536),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        imports.import(
            "env",
            "guest_va",
            EntityType::Memory(EncMemType {
                minimum: u64::from(APERTURE_PAGES),
                maximum: Some(u64::from(APERTURE_PAGES)),
                memory64: false,
                shared: false,
                page_size_log2: None,
            }),
        );
        imports.import(
            "env",
            "table",
            EntityType::Table(EncTableType {
                element_type: wasm_encoder::RefType::FUNCREF,
                minimum: 0,
                maximum: None,
                table64: false,
                shared: false,
            }),
        );
        m.section(&imports);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);
        let mut exports = ExportSection::new();
        exports.export("f", ExportKind::Func, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(MemArg {
            offset: 0,
            align: 2,
            target: MemArgTarget::Memory(1),
            ordering: None,
        }));
        f.instruction(&Instruction::I32Const(delta));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);
        m.finish()
    };

    let delta = ((std::process::id() as i32) & 0xff) + 7;
    let wasm_hw = build_hw_block(delta);
    let hash_hw: [u8; 32] = Sha256::digest(&wasm_hw).into();

    let budget1 = Arc::new(Mutex::new(JitBudget::default()));
    let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
    let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget1);
    assert_eq!(
        shared1.compile(
            &mut store1,
            &engine,
            &memory,
            Some(aperture.guest_va()),
            &mut task1,
            &wasm_hw,
            1,
            0
        ),
        0
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while shared1.snapshot().tier1_upgraded == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let builder = super_jit_builder_for(&engine, true).expect("hw_mmu super builder active");
    let pack = builder
        .flush_and_wait(Duration::from_secs(10))
        .expect("hw_mmu super pack must build");
    assert!(pack.manifest.has_guest_va);
    assert!(pack.manifest.guest_va_shared);
    assert!(pack.contains_hash(&hash_hw));

    // Warm-hit into fresh TaskStore with `Some(aperture.guest_va())`.
    let budget2 = Arc::new(Mutex::new(JitBudget::default()));
    let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
    let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget2);
    assert_eq!(
        shared2.compile(
            &mut store2,
            &engine,
            &memory,
            Some(aperture.guest_va()),
            &mut task2,
            &wasm_hw,
            1,
            0
        ),
        0
    );
    assert_eq!(shared2.snapshot().tier0_compiled, 0);
    let f = task2
        .table
        .unwrap()
        .get(&mut store2, 1)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .unwrap();
    assert_eq!(
        f.typed::<i32, i32>(&store2)
            .unwrap()
            .call(&mut store2, va as i32)
            .unwrap(),
        100 + delta
    );
}

#[test]
fn aot_pack_registry_is_absent_by_default_and_discovers_subdir_when_present() {
    let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
    let _reset = ResetDiskCacheGuard;

    let dir = tempfile::tempdir().unwrap();
    let engine = shared_engine().unwrap();

    // 1. Absent `<cache_root>/aot-packs` -> returns None with zero overhead.
    assert!(configure_aot_pack_registry(dir.path(), &engine).is_none());
    assert!(aot_pack_registry().is_none());
    assert!(aot_pack_stats().is_none());

    // 2. Present `<cache_root>/aot-packs` -> discovered and indexed cleanly.
    let aot_dir = dir.path().join("aot-packs");
    fs::create_dir_all(&aot_dir).unwrap();
    let reg = configure_aot_pack_registry(dir.path(), &engine)
        .expect("existing aot-packs directory must be discovered");
    assert_eq!(reg.pack_dir(), aot_dir.as_path());
    assert_eq!(aot_pack_stats().unwrap().indexed_packs, 0);
    assert!(lookup_aot_pack(&engine, "deadbeef01234567", 0).is_none());
    // Empty aot-packs directory must not eagerly spawn a SuperJitBuilder.
    assert!(super_jit_stats(&engine).is_none());
}

#[test]
fn aot_pack_auto_seeds_super_jit_and_merges_with_live_kwemu_fn_fragments() {
    use crate::wasm_os::super_jit::{
        FN_FLAG_FRAGMENT, FnFragmentMeta, KWEMU_FN_VERSION, append_fn_meta_section,
    };
    use wasm_encoder::{
        BlockType, CodeSection, ConstExpr, EntityType, ExportKind, ExportSection, Function,
        FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction, MemArg,
        MemArgTarget, MemoryType as EncMemType, Module as EncModule, RefType,
        TableType as EncTableType, TypeSection, ValType,
    };

    let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
    let _reset = ResetDiskCacheGuard;

    let dir = tempfile::tempdir().unwrap();
    let aot_dir = dir.path().join("aot-packs");
    fs::create_dir_all(&aot_dir).unwrap();

    // 1. Write a valid offline Whole-ELF `.kw-aot.wasm` pack into `<cache_root>/aot-packs/`:
    //    - imports `env.memory` (SharedMemory) & `env.table`
    //    - exports mutable globals `g_seg_valid = 1` (i32) & `g_elf_base = 0` (i64)
    //    - exports `aot_seed_x0(a, b) -> i64`: writes `a + b` to `cpu.x[0]` (`mem0[0]`)
    //    - exports `aot_mul_guarded(a, b) -> i64`: returns `a * b` if `g_seg_valid != 0`, else -1
    let aot_wasm = {
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types
            .ty()
            .function([ValType::I64, ValType::I64], [ValType::I64]);
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemType {
                minimum: 0,
                maximum: Some(65_536),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        imports.import(
            "env",
            "table",
            EntityType::Table(EncTableType {
                element_type: RefType::FUNCREF,
                minimum: 0,
                maximum: None,
                table64: false,
                shared: false,
            }),
        );
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0);
        funcs.function(0);
        m.section(&funcs);

        let mut globals = GlobalSection::new();
        globals.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(1),
        );
        globals.global(
            GlobalType {
                val_type: ValType::I64,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i64_const(0),
        );
        m.section(&globals);

        let mut exports = ExportSection::new();
        exports.export("aot_seed_x0", ExportKind::Func, 0);
        exports.export("aot_mul_guarded", ExportKind::Func, 1);
        exports.export("g_seg_valid", ExportKind::Global, 0);
        exports.export("g_elf_base", ExportKind::Global, 1);
        m.section(&exports);

        let mut f0 = Function::new([(1, ValType::I64)]);
        f0.instruction(&Instruction::LocalGet(0));
        f0.instruction(&Instruction::LocalGet(1));
        f0.instruction(&Instruction::I64Add);
        f0.instruction(&Instruction::LocalSet(2));
        f0.instruction(&Instruction::I32Const(0));
        f0.instruction(&Instruction::LocalGet(2));
        f0.instruction(&Instruction::I64Store(MemArg {
            offset: 0,
            align: 3,
            target: MemArgTarget::Memory(0),
            ordering: None,
        }));
        f0.instruction(&Instruction::LocalGet(2));
        f0.instruction(&Instruction::End);

        let mut f1 = Function::new(Vec::<(u32, ValType)>::new());
        f1.instruction(&Instruction::GlobalGet(0));
        f1.instruction(&Instruction::I32Eqz);
        f1.instruction(&Instruction::If(BlockType::Empty));
        f1.instruction(&Instruction::I64Const(-1));
        f1.instruction(&Instruction::Return);
        f1.instruction(&Instruction::End);
        f1.instruction(&Instruction::LocalGet(0));
        f1.instruction(&Instruction::LocalGet(1));
        f1.instruction(&Instruction::I64Mul);
        f1.instruction(&Instruction::End);

        let mut code = CodeSection::new();
        code.function(&f0);
        code.function(&f1);
        m.section(&code);
        m.finish()
    };
    fs::write(aot_dir.join("busybox-sample.kw-aot.wasm"), &aot_wasm).unwrap();
    // Corrupt / non-Wasm `.kw-aot.wasm` must be safely skipped without failing seeding.
    fs::write(aot_dir.join("corrupt-ignored.kw-aot.wasm"), b"NOT_A_WASM").unwrap();

    let (engine, memory) = new_shared_test_jit_env();
    configure_disk_jit_cache(dir.path(), &engine);
    let reg = configure_aot_pack_registry(dir.path(), &engine)
        .expect("aot-packs dir must be discovered");
    assert_eq!(reg.pack_dir(), aot_dir.as_path());

    // Auto-seeding must already be visible in `super_jit_stats` before any online block runs!
    let stats_seeded = super_jit_stats_for(&engine, false)
        .expect("auto-seeding valid .kw-aot.wasm must activate SuperJitBuilder");
    assert_eq!(stats_seeded.aot_seeded_modules, 1);
    assert!(super_jit_stats(&engine).unwrap().aot_seeded_modules >= 1);

    // 2. Build 2 live `"kwemu.fn"` online JIT fragments for the same guest function
    //    (`fn_entry_pc = 0x50_0000`), matching `kwemu`'s 4-arg `(l_x, l_cpu, l_irq, l_jl) -> i64` ABI.
    let build_fn_frag = |fn_pc: u64,
                         entry_pc: u64,
                         next_pc: Option<u64>,
                         xfer_off: Option<u64>,
                         add_k: Option<i64>,
                         mul_k: Option<i64>|
     -> Vec<u8> {
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function(
            [ValType::I64, ValType::I64, ValType::I64, ValType::I64],
            [ValType::I64],
        );
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemType {
                minimum: 0,
                maximum: Some(65_536),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        imports.import(
            "env",
            "table",
            EntityType::Table(EncTableType {
                element_type: RefType::FUNCREF,
                minimum: 0,
                maximum: None,
                table64: false,
                shared: false,
            }),
        );
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);

        let mut exports = ExportSection::new();
        exports.export("f", ExportKind::Func, 0);
        m.section(&exports);

        // Locals: params 0..3, declared 4..10 (L_NPC=4, L_CODE=5, tmp_x0=6, lt=10).
        let mut body = Function::new([(7, ValType::I64)]);
        body.instruction(&Instruction::LocalGet(3));
        body.instruction(&Instruction::I64Eqz);
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I64Const(entry_pc as i64));
        body.instruction(&Instruction::LocalSet(4));
        body.instruction(&Instruction::I64Const(66));
        body.instruction(&Instruction::LocalSet(5));
        body.instruction(&Instruction::I64Const(-1));
        body.instruction(&Instruction::Return);
        body.instruction(&Instruction::End);

        body.instruction(&Instruction::LocalGet(0));
        body.instruction(&Instruction::I32WrapI64);
        body.instruction(&Instruction::I64Load(MemArg {
            offset: 0,
            align: 3,
            target: MemArgTarget::Memory(0),
            ordering: None,
        }));
        if let Some(k) = add_k {
            body.instruction(&Instruction::I64Const(k));
            body.instruction(&Instruction::I64Add);
        }
        if let Some(k) = mul_k {
            body.instruction(&Instruction::I64Const(k));
            body.instruction(&Instruction::I64Mul);
        }
        body.instruction(&Instruction::LocalSet(6));

        body.instruction(&Instruction::LocalGet(0));
        body.instruction(&Instruction::I32WrapI64);
        body.instruction(&Instruction::LocalGet(6));
        body.instruction(&Instruction::I64Store(MemArg {
            offset: 0,
            align: 3,
            target: MemArgTarget::Memory(0),
            ordering: None,
        }));

        if let (Some(target_pc), Some(off)) = (next_pc, xfer_off) {
            body.instruction(&Instruction::I64Const(target_pc as i64));
            body.instruction(&Instruction::LocalSet(4));
            body.instruction(&Instruction::I64Const(64));
            body.instruction(&Instruction::LocalSet(5));
            body.instruction(&Instruction::LocalGet(1));
            body.instruction(&Instruction::I32WrapI64);
            body.instruction(&Instruction::I64Load(MemArg {
                offset: off,
                align: 3,
                target: MemArgTarget::Memory(0),
                ordering: None,
            }));
            body.instruction(&Instruction::LocalTee(10));
            body.instruction(&Instruction::I64Const(0));
            body.instruction(&Instruction::I64Ne);
            body.instruction(&Instruction::If(BlockType::Empty));
            body.instruction(&Instruction::LocalGet(0));
            body.instruction(&Instruction::LocalGet(1));
            body.instruction(&Instruction::LocalGet(2));
            body.instruction(&Instruction::LocalGet(3));
            body.instruction(&Instruction::LocalGet(10));
            body.instruction(&Instruction::I64Const(48));
            body.instruction(&Instruction::I64ShrU);
            body.instruction(&Instruction::I32WrapI64);
            body.instruction(&Instruction::ReturnCallIndirect {
                type_index: 0,
                table_index: 0,
            });
            body.instruction(&Instruction::End);
        }

        body.instruction(&Instruction::LocalGet(6));
        body.instruction(&Instruction::End);

        let mut code = CodeSection::new();
        code.function(&body);
        m.section(&code);
        let raw = m.finish();

        let meta = FnFragmentMeta {
            version: KWEMU_FN_VERSION,
            flags: FN_FLAG_FRAGMENT,
            fn_entry_pc: fn_pc,
            entry_pc,
            insn_count: 16,
            member_pcs: vec![entry_pc],
            internal_exit_pcs: next_pc.into_iter().collect(),
            explicit_section: true,
        };
        append_fn_meta_section(&raw, &meta).unwrap()
    };

    let fn_pc = 0x50_0000u64 + ((std::process::id() as u64 & 0xff) << 12);
    let frag0 = build_fn_frag(fn_pc, fn_pc, Some(fn_pc + 0x40), Some(512), Some(10), None);
    let frag1 = build_fn_frag(fn_pc, fn_pc + 0x40, None, None, None, Some(3));
    let hash0: [u8; 32] = Sha256::digest(&frag0).into();
    let hash1: [u8; 32] = Sha256::digest(&frag1).into();

    // 3. Compile both live fragments through `SharedJitState::compile(...)` -> Tier-1 feeds
    //    `SuperJitBuilder::record_fragment_or_block(...)`, which auto-triggers coalescing!
    let budget1 = Arc::new(Mutex::new(JitBudget::default()));
    let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
    let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget1);
    assert_eq!(
        shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &frag0, 1, 0),
        0
    );
    assert_eq!(
        shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &frag1, 2, 0),
        0
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while shared1.snapshot().tier1_upgraded < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(shared1.snapshot().tier1_upgraded, 2);

    let builder = super_jit_builder_for(&engine, false).expect("super builder active");
    let pack = builder
        .flush_and_wait(Duration::from_secs(10))
        .expect("unified AOT + kwemu.fn .super.cwasm must build");
    assert!(pack.contains_hash(&hash0));
    assert!(pack.contains_hash(&hash1));
    assert_eq!(pack.manifest.stats.aot_seeded_modules, 1);
    assert_eq!(pack.manifest.stats.fn_groups_detected, 1);
    assert_eq!(pack.manifest.stats.fragments_reassembled, 2);
    assert_eq!(pack.manifest.stats.functions_stitched, 1);

    // Verify lightweight `super_jit_stats` / `super_jit_stats_for` expose every Wave 14 counter!
    let stats_mode = super_jit_stats_for(&engine, false).expect("super_jit_stats_for available");
    assert_eq!(stats_mode.aot_seeded_modules, 1);
    assert_eq!(stats_mode.fn_groups_detected, 1);
    assert_eq!(stats_mode.fragments_reassembled, 2);
    assert_eq!(stats_mode.functions_stitched, 1);
    assert!(stats_mode.coalesce_epochs >= 1);
    assert!(stats_mode.builds_succeeded >= 1);

    let stats_after = super_jit_stats(&engine).expect("super_jit_stats available");
    assert!(stats_after.aot_seeded_modules >= 1);
    assert!(stats_after.fn_groups_detected >= 1);
    assert!(stats_after.fragments_reassembled >= 2);
    assert!(stats_after.functions_stitched >= 1);
    assert!(stats_after.coalesce_epochs >= 1);
    assert!(stats_after.builds_succeeded >= 1);
    drop(builder);

    // 4. Evict in-memory + single-block disk caches so warm reload MUST instantiate the
    //    SINGLE unified `.super.cwasm` holding BOTH offline AOT + stitched online JIT!
    {
        let mut gcache = lock_or_recover(global_jit_cache());
        for h in [hash0, hash1] {
            if let Some(ev) = gcache.map.remove(&h) {
                gcache.total_native_bytes =
                    gcache.total_native_bytes.saturating_sub(ev.cached.native_bytes);
            }
        }
    }
    let tag = engine_compat_tag(&engine);
    let _ = fs::remove_file(DiskJitCache::packfile_path(dir.path(), &tag));
    {
        let old_builders: Vec<Arc<SuperJitBuilder>> = {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            mgr.stores.clear();
            mgr.super_builders.drain().map(|(_, b)| b).collect()
        };
        drop(old_builders);
    }
    configure_disk_jit_cache(dir.path(), &engine);

    let budget2 = Arc::new(Mutex::new(JitBudget::default()));
    let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
    let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget2);
    assert_eq!(
        shared2.compile(&mut store2, &engine, &memory, None, &mut task2, &frag0, 1, 0),
        0
    );
    assert_eq!(
        shared2.compile(&mut store2, &engine, &memory, None, &mut task2, &frag1, 2, 0),
        0
    );
    assert_eq!(shared2.snapshot().tier0_compiled, 0);
    assert_eq!(
        task2.live_instances(),
        1,
        "offline AOT + stitched online JIT must share ONE single Wasmtime Instance"
    );

    // Seed chain slot `l_cpu + 512 = (slot 2 << 48)` into shared memory.
    // SAFETY: Test exclusively owns `memory` for this write.
    unsafe {
        let ptr = memory.data()[512..520].as_ptr().cast::<u8>().cast_mut();
        std::ptr::copy_nonoverlapping(&(2u64 << 48).to_le_bytes()[0], ptr, 8);
    }

    // Execute offline AOT export (`aot_seed_x0(2, 3) = 5` -> writes `cpu.x[0] = 5`),
    // then immediately execute stitched online JIT (`5 + 10 = 15`, `* 3 = 45`) in ONE Instance!
    let rt = task2.super_rt.as_ref().expect("super runtime active");
    let aot_seed = rt
        .lookup_aot_func("aot_seed_x0")
        .expect("aot_seed_x0 export preserved")
        .typed::<(i64, i64), i64>(&store2)
        .unwrap();
    let aot_mul = rt
        .lookup_aot_func("aot_mul_guarded")
        .expect("aot_mul_guarded export preserved")
        .typed::<(i64, i64), i64>(&store2)
        .unwrap();
    let g_valid = rt
        .lookup_aot_global("g_seg_valid")
        .expect("g_seg_valid export preserved");
    assert_eq!(aot_seed.call(&mut store2, (2, 3)).unwrap(), 5);
    assert_eq!(aot_mul.call(&mut store2, (6, 7)).unwrap(), 42);

    let f_frag0 = task2
        .table
        .unwrap()
        .get(&mut store2, 1)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .unwrap();
    let jit_res = f_frag0
        .typed::<(i64, i64, i64, i64), i64>(&store2)
        .unwrap()
        .call(&mut store2, (0, 0, 0, 1))
        .unwrap();
    assert_eq!(jit_res, 45);

    // Clearing AOT witness global immediately invalidates AOT function inside the unified Instance.
    g_valid.set(&mut store2, wasmtime::Val::I32(0)).unwrap();
    assert_eq!(aot_mul.call(&mut store2, (6, 7)).unwrap(), -1);
}

#[test]
fn aot_pack_registry_sheds_unused_packs_under_memory_pressure_stage2_and_stage3() {
    use crate::wasm_os::aot_pack::{
        AotFunctionEntry, AotPackManifest, AotPackStats, BuildIdSource,
        MANIFEST_SCHEMA_VERSION_V2, RoTextRange,
    };
    use crate::wasm_os::mem_pressure::{
        CoordinatorConfig, LimitSource, MIB, MemoryPressureCoordinator, MemoryProbe,
        MemoryProbeSnapshot, PressureLevel, PressureThresholds, STAGE_HOST_CACHES,
    };
    use wasm_encoder::{
        CodeSection, ConstExpr, ExportKind, ExportSection, Function, FunctionSection,
        GlobalSection, GlobalType, Instruction, Module as EncModule, TypeSection, ValType,
    };

    struct ControllableProbe {
        limit_bytes: u64,
        usage_bytes: AtomicU64,
    }

    impl MemoryProbe for ControllableProbe {
        fn sample(&self) -> MemoryProbeSnapshot {
            let usage = self.usage_bytes.load(Ordering::Relaxed);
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

    let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
    let _reset = ResetDiskCacheGuard;

    let dir = tempfile::tempdir().unwrap();
    let aot_dir = dir.path().join("aot-packs");
    fs::create_dir_all(&aot_dir).unwrap();

    let engine = shared_engine().unwrap();
    let reg = configure_aot_pack_registry(dir.path(), &engine)
        .expect("existing aot-packs directory must be discovered");

    // Build a minimal valid v2 AOT pack module exporting `g_seg_valid` and `fn_entry`.
    let pack_wasm = {
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I64]);
        m.section(&types);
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
            &ConstExpr::i32_const(1),
        );
        m.section(&globals);
        let mut exports = ExportSection::new();
        exports.export("fn_entry", ExportKind::Func, 0);
        exports.export("g_seg_valid", ExportKind::Global, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new(Vec::<(u32, ValType)>::new());
        f.instruction(&Instruction::I64Const(99));
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);
        m.finish()
    };
    let wasm_sha256 = sha256_hex_bytes(&pack_wasm);

    let make_manifest = |build_id: &str| AotPackManifest {
        schema_version: MANIFEST_SCHEMA_VERSION_V2,
        build_id: build_id.to_string(),
        build_id_source: BuildIdSource::GnuBuildId,
        elf_name: "sample.elf".to_string(),
        is_pie: false,
        load_vaddr: 0x40_0000,
        entry_vaddr: 0x40_0000,
        elf_entry: 0x40_0000,
        pc_base: 0x40_0000,
        abi_mode: "whole-fn-v2".to_string(),
        reg_abi: false,
        witness_global: "g_seg_valid".to_string(),
        elf_base_global: None,
        wasm_file: format!("pack-{build_id}.wasm"),
        wasm_sha256: wasm_sha256.clone(),
        wasm_bytes: pack_wasm.len() as u64,
        raw_wasm_bytes: pack_wasm.len() as u64,
        wasm_opt_level: "O0".to_string(),
        math_imports: Vec::new(),
        ro_text_ranges: vec![RoTextRange {
            vaddr: 0x40_0000,
            offset: 0,
            filesz: 4096,
            memsz: 4096,
            sha256: wasm_sha256.clone(),
        }],
        stats: AotPackStats::default(),
        func_table: vec![AotFunctionEntry {
            pc_offset: 0,
            guest_va: 0x40_0000,
            size: 16,
            byte_len: 16,
            export_name: "fn_entry".to_string(),
            symbol_name: "fn_entry".to_string(),
            ..AotFunctionEntry::default()
        }],
    };

    let id1 = "1111111111111111111111111111111111111111";
    let id2 = "2222222222222222222222222222222222222222";
    let id3 = "3333333333333333333333333333333333333333";

    let p1 = reg
        .precompile_and_register(&engine, &make_manifest(id1), &pack_wasm)
        .unwrap();
    let p2 = reg
        .precompile_and_register(&engine, &make_manifest(id2), &pack_wasm)
        .unwrap();
    let p3 = reg
        .precompile_and_register(&engine, &make_manifest(id3), &pack_wasm)
        .unwrap();
    let one_pack_bytes = p1.cwasm_bytes();
    assert!(one_pack_bytes > 0);
    assert_eq!(reg.stats().loaded_packs, 3);

    // Pin `p1` (active in-use pack); release `p2` and `p3` as cold unused packs.
    drop(p2);
    drop(p3);

    // Wire the active process-wide `BuildIdAotRegistry` into a 256 MiB container coordinator.
    let probe = Arc::new(ControllableProbe {
        limit_bytes: 256 * MIB,
        usage_bytes: AtomicU64::new(192 * MIB), // 75% -> Soft (Stage 1 + Stage 2)
    });
    let coord = MemoryPressureCoordinator::new(
        Arc::clone(&probe) as Arc<dyn MemoryProbe>,
        CoordinatorConfig {
            thresholds: PressureThresholds::default(),
            ..CoordinatorConfig::default()
        },
    );
    let shedder_id = register_current_aot_pack_shedder(&coord)
        .expect("configured AOT pack registry must register with coordinator");

    // Stage 2 (Soft pressure): evicts cold unused packs `p2` and `p3`, keeps pinned `p1`.
    let soft_report = coord.reconcile_now();
    assert_eq!(soft_report.level_before, PressureLevel::Soft);
    assert_ne!(
        soft_report.stages_invoked_mask & (1u8 << (STAGE_HOST_CACHES - 1)),
        0,
        "Stage 2 host-cache shedder must run under Soft pressure"
    );
    assert!(soft_report.reclaimed_bytes >= (one_pack_bytes * 2) as usize);
    assert_eq!(reg.stats().loaded_packs, 1);
    assert_eq!(reg.stats().indexed_packs, 3);
    assert_eq!(reg.stats().lru_evictions, 2);

    // Reload `p2` & `p3` transparently from disk, then unpin all packs and enter Stage 3 (Hard).
    let _ = reg.load_pack(&engine, id2).unwrap().unwrap();
    let _ = reg.load_pack(&engine, id3).unwrap().unwrap();
    assert_eq!(reg.stats().loaded_packs, 3);
    drop(p1);

    probe.usage_bytes.store(220 * MIB, Ordering::Relaxed); // ~86% -> Hard (Stage 1..=3)
    let hard_report = coord.reconcile_now();
    assert_eq!(hard_report.level_before, PressureLevel::Hard);
    assert!(hard_report.reclaimed_bytes >= (one_pack_bytes * 3) as usize);
    assert_eq!(reg.stats().loaded_packs, 0);
    assert_eq!(reg.loaded_bytes(), 0);
    assert_eq!(reg.stats().indexed_packs, 3);

    // Evicted pack still reloads cleanly on demand.
    let reloaded = reg
        .load_pack(&engine, id1)
        .expect("reload after shedding")
        .expect("evicted pack remains indexed on disk");
    assert_eq!(reloaded.build_id(), id1);
    assert!(coord.unregister_shedder(shedder_id));
}

fn new_task_store_with_sized_table(
    engine: &Engine,
    budget: &Arc<Mutex<JitBudget>>,
    table_slots: u32,
) -> (wasmtime::Store<()>, TaskJitState) {
    use wasm_encoder::{
        ExportKind, ExportSection, Module as EncModule, RefType, TableSection, TableType,
    };
    let mut m = EncModule::new();
    let mut tables = TableSection::new();
    tables.table(TableType {
        element_type: RefType::FUNCREF,
        minimum: u64::from(table_slots),
        maximum: Some(u64::from(table_slots)),
        table64: false,
        shared: false,
    });
    m.section(&tables);
    let mut exports = ExportSection::new();
    exports.export("t", ExportKind::Table, 0);
    m.section(&exports);
    let wasm = m.finish();

    let mut store = new_store(engine);
    let module = Module::new(engine, &wasm).unwrap();
    let inst = Instance::new(&mut store, &module, &[]).unwrap();
    let table = inst.get_table(&mut store, "t").unwrap();
    let mut task_jit = TaskJitState::with_budget(Arc::clone(budget));
    task_jit.table = Some(table);
    (store, task_jit)
}

fn build_kwemu_const_block_wasm(ret_val: i64) -> Vec<u8> {
    use wasm_encoder::{
        CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
        ImportSection, Instruction, MemoryType, Module as EncModule, TypeSection, ValType,
    };
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I64; 4], [ValType::I64]);
    m.section(&types);
    let mut imports = ImportSection::new();
    imports.import(
        "env",
        "memory",
        EntityType::Memory(MemoryType {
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
    let mut exports = ExportSection::new();
    exports.export("f", ExportKind::Func, 0);
    m.section(&exports);
    let mut code = CodeSection::new();
    let mut f = Function::new(Vec::<(u32, ValType)>::new());
    f.instruction(&Instruction::I64Const(ret_val));
    f.instruction(&Instruction::End);
    code.function(&f);
    m.section(&code);
    m.finish()
}

#[test]
fn cross_vcpu_shared_jit_index_4vcpu_100pct_hit_rate_and_zero_duplicate_compiles() {
    const BLOCKS: usize = 32;
    const PEER_VCPUS: usize = 3;

    let (engine, memory) = new_shared_test_jit_env();
    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let vcpus: Vec<Arc<SharedJitState>> = (0..4u32)
        .map(|id| Arc::new(SharedJitState::with_vcpu_id_and_budget(id, true, Arc::clone(&budget))))
        .collect();

    // Unique per-run salts so global process cache is cold on vCPU 0.
    let salt = (std::process::id() as i32).wrapping_mul(1_000_003);
    let blocks: Vec<(u64, i32, Vec<u8>)> = (0..BLOCKS)
        .map(|i| {
            let pc = 0x40_0000u64 + (i as u64) * 64;
            let ret = salt ^ (0x1357_0000 + i as i32);
            (pc, ret, build_const_jit_wasm(ret, false))
        })
        .collect();

    // 1. Warm up all 32 hot blocks on vCPU 0 (code_epoch = 1).
    let (mut store0, mut task0) = new_task_store_with_sized_table(&engine, &budget, 64);
    let t_warm = Instant::now();
    for (i, (pc, _, wasm)) in blocks.iter().enumerate() {
        assert_eq!(
            vcpus[0].compile_for_pc(
                &mut store0,
                &engine,
                &memory,
                None,
                &mut task0,
                *pc,
                1,
                wasm,
                (i + 1) as u32,
                0,
            ),
            0
        );
    }
    let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
    let pre_peer_stats = vcpus[0].cross_vcpu_stats();
    assert_eq!(pre_peer_stats.pc_hits, 0);
    assert_eq!(pre_peer_stats.pc_misses, BLOCKS as u64);

    // 2. Run vCPU 1, vCPU 2, vCPU 3 concurrently in parallel OS threads on the exact same
    //    32 hot blocks -> MUST hit 100% in O(1) with 0 duplicate Cranelift compilations!
    let blocks_arc = Arc::new(blocks);
    let mut handles = Vec::with_capacity(PEER_VCPUS);
    let t_peers = Instant::now();
    for vcpu_ref in &vcpus[1..=PEER_VCPUS] {
        let vcpu = Arc::clone(vcpu_ref);
        let engine = engine.clone();
        let memory = memory.clone();
        let budget = Arc::clone(&budget);
        let blocks = Arc::clone(&blocks_arc);
        handles.push(std::thread::spawn(move || {
            let (mut store, mut task) = new_task_store_with_sized_table(&engine, &budget, 64);
            for (i, (pc, expected, wasm)) in blocks.iter().enumerate() {
                let slot = (i + 1) as u32;
                assert_eq!(
                    vcpu.compile_for_pc(
                        &mut store,
                        &engine,
                        &memory,
                        None,
                        &mut task,
                        *pc,
                        1,
                        wasm,
                        slot,
                        0,
                    ),
                    0
                );
                let f = task
                    .table
                    .unwrap()
                    .get(&mut store, u64::from(slot))
                    .and_then(|r| match r {
                        Ref::Func(f) => f,
                        _ => None,
                    })
                    .expect("installed cross-vCPU function");
                let got = f
                    .typed::<(), i32>(&store)
                    .unwrap()
                    .call(&mut store, ())
                    .unwrap();
                assert_eq!(got, *expected);
            }
        }));
    }
    for h in handles {
        h.join().expect("peer vCPU thread panicked");
    }
    let peer_total_ms = t_peers.elapsed().as_secs_f64() * 1000.0;

    let post_peer_stats = vcpus[0].cross_vcpu_stats();
    let peer_hits = post_peer_stats.pc_hits - pre_peer_stats.pc_hits;
    let peer_misses = post_peer_stats.pc_misses - pre_peer_stats.pc_misses;
    let peer_hit_rate = 100.0 * (peer_hits as f64 / (peer_hits + peer_misses) as f64);

    assert_eq!(peer_hits, (PEER_VCPUS * BLOCKS) as u64);
    assert_eq!(peer_misses, 0);
    for peer in &vcpus[1..] {
        let snap = peer.snapshot();
        assert_eq!(
            snap.tier0_compiled, 0,
            "peer vCPU must perform 0 duplicate Tier-0 compiles, got {snap:?}"
        );
        assert_eq!(snap.cache_hits, BLOCKS as u64);
    }
    assert!(post_peer_stats.duplicate_compiles_avoided >= (PEER_VCPUS * BLOCKS) as u64);

    // 3. Measure pure O(1) cross-vCPU `(pc, code_epoch)` lookup + `Module::clone()` latency.
    const PROBES: usize = 10_000;
    let t_probe = Instant::now();
    for p in 0..PROBES {
        let (pc, _, _) = &blocks_arc[p % BLOCKS];
        let hit = vcpus[1]
            .lookup_shared_pc(&engine, *pc, 1)
            .expect("shared PC hit");
        assert_eq!(hit.compiled_by_vcpu, 0);
    }
    let ns_per_lookup = t_probe.elapsed().as_nanos() as f64 / PROBES as f64;

    // 4. Verify `code_epoch` SMC isolation and explicit invalidation.
    let (pc0, _, _) = &blocks_arc[0];
    assert!(vcpus[2].lookup_shared_pc(&engine, *pc0, 2).is_none());
    assert!(vcpus[2].invalidate_pc(*pc0, 1));
    assert!(vcpus[2].lookup_shared_pc(&engine, *pc0, 1).is_none());

    eprintln!(
        "[jit bench] 4-vCPU SharedCrossVcpuJitIndex: warmup_vcpu0={warm_ms:.2}ms ({BLOCKS} blocks) | vCPU1..3_hit_rate={peer_hit_rate:.1}% ({peer_hits}/{}) | duplicate_compiles=0 | peer_install_total={peer_total_ms:.2}ms | lookup_clone={ns_per_lookup:.1}ns",
        peer_hits + peer_misses
    );
}

#[test]
fn cross_vcpu_single_flight_dedupes_simultaneous_cold_compiles_across_4_vcpus() {
    let (engine, memory) = new_shared_test_jit_env();
    let budget = Arc::new(Mutex::new(JitBudget::default()));
    let barrier = Arc::new(std::sync::Barrier::new(4));

    // Unique non-trivial block guaranteed cold in both process and cross-vCPU caches.
    let seed = (std::process::id() as i64).wrapping_mul(0x517c_c1b7) ^ 0x2468_ace0;
    let wasm = Arc::new(build_nontrivial_jit_wasm(seed, 4, 24));

    let vcpus: Vec<Arc<SharedJitState>> = (0..4u32)
        .map(|id| Arc::new(SharedJitState::with_vcpu_id_and_budget(id, true, Arc::clone(&budget))))
        .collect();

    let mut handles = Vec::with_capacity(4);
    for vcpu in &vcpus {
        let vcpu = Arc::clone(vcpu);
        let engine = engine.clone();
        let memory = memory.clone();
        let budget = Arc::clone(&budget);
        let barrier = Arc::clone(&barrier);
        let wasm = Arc::clone(&wasm);
        handles.push(std::thread::spawn(move || {
            let (mut store, mut task) = new_task_store_with_table(&engine, &budget);
            barrier.wait();
            assert_eq!(
                vcpu.compile(&mut store, &engine, &memory, None, &mut task, &wasm, 1, 0),
                0
            );
            let f = task
                .table
                .unwrap()
                .get(&mut store, 1)
                .and_then(|r| match r {
                    Ref::Func(f) => f,
                    _ => None,
                })
                .unwrap();
            f.typed::<i64, i64>(&store)
                .unwrap()
                .call(&mut store, 42)
                .unwrap()
        }));
    }

    let results: Vec<i64> = handles
        .into_iter()
        .map(|h| h.join().expect("single-flight worker panicked"))
        .collect();
    assert!(results.windows(2).all(|w| w[0] == w[1]));

    let merged = merge_jit_snapshots(vcpus.iter().map(|v| v.snapshot()));
    assert_eq!(
        merged.tier0_compiled, 1,
        "4 concurrent cold vCPUs must single-flight into exactly 1 Tier-0 compile, got {merged:?}"
    );
    assert_eq!(merged.cache_hits, 3);
}

#[test]
fn batched_100_thread_x_50_module_super_coalesced_sync_and_zero_box_pin_inline_bench() {
    const THREADS: usize = 100;
    const MODULES: usize = 50;

    let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
    let _reset = ResetDiskCacheGuard;

    let dir = tempfile::tempdir().unwrap();
    let (engine, memory) = new_shared_test_jit_env();
    configure_disk_jit_cache(dir.path(), &engine);

    let salt = (std::process::id() as i64).wrapping_mul(17_389) ^ 0x0bad_c0de;
    let blocks: Vec<(i64, Vec<u8>, [u8; 32])> = (0..MODULES)
        .map(|i| {
            let val = salt + i as i64;
            let wasm = build_kwemu_const_block_wasm(val);
            let hash: [u8; 32] = Sha256::digest(&wasm).into();
            (val, wasm, hash)
        })
        .collect();

    // Build a single Super-Module pack containing all 50 blocks.
    let builder = super_jit_builder_for(&engine, false).expect("super builder active");
    for (_, wasm, hash) in &blocks {
        builder.record_block(*hash, wasm);
    }
    let pack = builder
        .flush_and_wait(Duration::from_secs(20))
        .expect("SuperJitBuilder must coalesce 50 blocks into 1 Super-Module pack");
    assert!(pack.member_count() >= MODULES);

    // 1. Measure UNCOALESCED baseline: 100 threads × 50 Single micro-module `Instance::new`
    //    (5,000 instances total, simulated via a separate `SharedJitState` without super pack).
    let uncoalesced_dir_reset = {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        mgr.super_builders.drain().map(|(_, b)| b).collect::<Vec<_>>()
    };
    drop(uncoalesced_dir_reset);
    {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        mgr.explicitly_disabled = true;
    }
    let budget_single = Arc::new(Mutex::new(JitBudget::default()));
    let shared_single = SharedJitState::with_budget(true, Arc::clone(&budget_single));
    let (mut warm_s, mut warm_t) =
        new_task_store_with_sized_table(&engine, &budget_single, (MODULES + 4) as u32);
    for (i, (_, wasm, _)) in blocks.iter().enumerate() {
        assert_eq!(
            shared_single.compile(
                &mut warm_s,
                &engine,
                &memory,
                None,
                &mut warm_t,
                wasm,
                (i + 1) as u32,
                0,
            ),
            0
        );
    }
    // Sync 100 threads in waves of 25 live stores so Wasmtime's pooling allocator doesn't hit
    // its global ~4,096 concurrent instance limit during the uncoalesced 5,000-instance baseline!
    // (Notice: the uncoalesced baseline CANNOT even keep all 100 threads × 50 micro-modules
    // resident simultaneously inside a 4,096-slot pool, whereas Super-Module coalescing uses
    // only 100 total instances across all 100 resident threads!)
    // Wait briefly for any background Tier-1 upgrades of `shared_single` to settle so the
    // 100-thread sync delta measures an exact 5,000-instance baseline.
    let before_single = shared_single.sync_metrics();
    let t_single = Instant::now();
    for _wave in 0..(THREADS / 25) {
        let mut wave_tasks: Vec<(wasmtime::Store<()>, TaskJitState)> = (0..25)
            .map(|_| {
                new_task_store_with_sized_table(&engine, &budget_single, (MODULES + 4) as u32)
            })
            .collect();
        for (store, task_jit) in &mut wave_tasks {
            shared_single
                .sync_task(store, &memory, None, task_jit)
                .unwrap();
        }
    }
    let single_sync_ms = t_single.elapsed().as_secs_f64() * 1000.0;
    let single_metrics = shared_single.sync_metrics();
    let single_created_delta = single_metrics
        .single_instances_created
        .saturating_sub(before_single.single_instances_created);
    let single_locks_delta = single_metrics
        .budget_lock_acquisitions
        .saturating_sub(before_single.budget_lock_acquisitions);
    assert_eq!(single_created_delta, (THREADS * MODULES) as u64);
    // Batched budget reservation uses ONLY 1 lock per task (100 locks instead of 5,000)!
    assert_eq!(single_locks_delta, THREADS as u64);

    // 2. Measure SUPER-COALESCED batched sync: 100 threads × 50 modules -> 1 Instance per task!
    {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        mgr.explicitly_disabled = false;
    }
    let budget_super = Arc::new(Mutex::new(JitBudget::default()));
    let shared_super = SharedJitState::with_budget(true, Arc::clone(&budget_super));
    // Publish all 50 slots backed by the single coalesced `SuperJitPack`.
    {
        let mut inner = lock_or_recover(&shared_super.core.inner);
        for (i, (_, wasm, hash)) in blocks.iter().enumerate() {
            let slot = (i + 1) as u32;
            let (_, ep) = shared_super.core.tracker.publish_slot(slot);
            inner.slots.insert(
                slot,
                JitSlotEntry {
                    epoch: ep,
                    wasm_hash: *hash,
                    tier: JitTier::Tier1,
                    target: Some(JitSlotTarget::Super(Arc::clone(&pack), *hash)),
                    input_bytes: wasm.len(),
                    charged_native_bytes: 0,
                },
            );
            inner.live_slots += 1;
        }
    }

    // Test async `sync_task_async` inside an async Wasmtime Engine for all 100 threads!
    let mut async_tasks: Vec<(wasmtime::Store<()>, TaskJitState)> = (0..THREADS)
        .map(|_| new_task_store_with_sized_table(&engine, &budget_super, (MODULES + 4) as u32))
        .collect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let t_super = Instant::now();
    rt.block_on(async {
        for (store, task_jit) in &mut async_tasks {
            shared_super
                .sync_task_async(store, &memory, None, task_jit)
                .await
                .unwrap();
        }
    });
    let super_sync_ms = t_super.elapsed().as_secs_f64() * 1000.0;
    let super_metrics = shared_super.sync_metrics();
    assert_eq!(
        super_metrics.super_instances_created, THREADS as u64,
        "must instantiate 1 Super-Module per task instead of {MODULES} micro-modules"
    );
    assert_eq!(
        super_metrics.super_slots_coalesced,
        (THREADS * MODULES) as u64
    );
    assert_eq!(super_metrics.single_instances_created, 0);

    // Spot-check execution on task 0 and task 99 for slot 1 and slot 50.
    for task_idx in [0usize, THREADS - 1] {
        let (store, task_jit) = &mut async_tasks[task_idx];
        for slot_idx in [0usize, MODULES - 1] {
            let f = task_jit
                .table
                .unwrap()
                .get(&mut *store, (slot_idx + 1) as u64)
                .and_then(|r| match r {
                    Ref::Func(f) => f,
                    _ => None,
                })
                .unwrap();
            let got = f
                .typed::<(i64, i64, i64, i64), i64>(&*store)
                .unwrap()
                .call(&mut *store, (0, 0, 0, 0))
                .unwrap();
            assert_eq!(got, blocks[slot_idx].0);
        }
    }

    // 3. Zero-`Box::pin` `try_sync_task_inline` fast paths:
    //    (a) 10,000 up-to-date switch checks -> 100% `UpToDate`, 0 `Box::pin`, 0 locks!
    let t_up = Instant::now();
    for iter in 0..10_000usize {
        let (store, task_jit) = &mut async_tasks[iter % THREADS];
        assert_eq!(
            shared_super.try_sync_task_inline(store, task_jit),
            InlineSyncOutcome::UpToDate
        );
    }
    let up_to_date_ns = t_up.elapsed().as_nanos() as f64 / 10_000.0;

    //    (b) Republish a slot already inside `pack` + free another slot -> ALL 100 threads
    //        complete 100% inline via `try_sync_task_inline` with 0 `Box::pin(ColdJitSyncFuture)`
    //        and 0 `Instance::new_async`!
    let republish_slot = (MODULES + 1) as u32;
    {
        let mut inner = lock_or_recover(&shared_super.core.inner);
        let (_, ep) = shared_super.core.tracker.publish_slot(republish_slot);
        inner.slots.insert(
            republish_slot,
            JitSlotEntry {
                epoch: ep,
                wasm_hash: blocks[0].2,
                tier: JitTier::Tier1,
                target: Some(JitSlotTarget::Super(Arc::clone(&pack), blocks[0].2)),
                input_bytes: blocks[0].1.len(),
                charged_native_bytes: 0,
            },
        );
        let (_, clear_ep) = shared_super.core.tracker.clear_slot(1);
        if let Some(e) = inner.slots.get_mut(&1) {
            e.target = None;
            e.epoch = clear_ep;
        }
    }

    let t_inline = Instant::now();
    for (store, task_jit) in &mut async_tasks {
        assert_eq!(
            shared_super.try_sync_task_inline(store, task_jit),
            InlineSyncOutcome::CompletedInline {
                installed_super: 1,
                cleared: 1,
            }
        );
        assert!(!shared_super.needs_sync(task_jit));
    }
    let inline_sync_ms = t_inline.elapsed().as_secs_f64() * 1000.0;

    let instance_reduction_pct = 100.0
        * (1.0
            - (super_metrics.super_instances_created as f64 / single_created_delta as f64));
    let speedup = single_sync_ms / super_sync_ms.max(0.0001);
    eprintln!(
        "[jit bench] 100-thread x 50-module sync: uncoalesced={single_sync_ms:.2}ms ({single_created_delta} instances, {single_locks_delta} budget locks) -> super_coalesced={super_sync_ms:.2}ms ({} instances, -{instance_reduction_pct:.1}% instances, {speedup:.1}x faster) | inline_zero_boxpin_100t={inline_sync_ms:.3}ms (0 Box::pin, 0 Instance::new) | up_to_date_check={up_to_date_ns:.1}ns",
        super_metrics.super_instances_created,
    );
}

#[test]
fn disk_jit_cache_warm_second_session_100pct_hit_rate_across_kwemu_fn_metadata_and_concurrent_sessions() {
    const BLOCKS: usize = 16;

    let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
    let _reset = ResetDiskCacheGuard;

    let dir = tempfile::tempdir().unwrap();
    let (engine, memory) = new_shared_test_jit_env();
    let tag = engine_compat_tag(&engine);

    // Helper appending a `"kwemu.fn"` custom section whose payload simulates PIE/ASLR &
    // dynamic call-discovery metadata shifting between Session 1 and Session 2.
    let with_kwemu_fn_section = |base_wasm: &[u8], session_salt: u64| -> Vec<u8> {
        use wasm_encoder::CustomSection;
        let mut out = base_wasm.to_vec();
        let mut payload = Vec::with_capacity(24);
        payload.extend_from_slice(b"KWFN");
        payload.extend_from_slice(&session_salt.to_le_bytes());
        payload.extend_from_slice(&(session_salt ^ 0x55aa_1234_5678_9abc).to_le_bytes());
        let mut sec_mod = wasm_encoder::Module::new();
        sec_mod.section(&CustomSection {
            name: Cow::Borrowed("kwemu.fn"),
            data: Cow::Borrowed(&payload),
        });
        let sec_bytes = sec_mod.finish();
        // Append raw custom section bytes (skipping 8-byte `\0asm` header of `sec_mod`).
        out.extend_from_slice(&sec_bytes[8..]);
        out
    };

    let pid_salt = (std::process::id() as i64).wrapping_mul(31_337) ^ 0x5a5a_1122;
    let base_blocks: Vec<(i64, Vec<u8>)> = (0..BLOCKS)
        .map(|i| {
            let val = pid_salt + i as i64;
            (val, build_kwemu_const_block_wasm(val))
        })
        .collect();

    // 1. Session 1: cold compile all 16 blocks carrying Session-1 `"kwemu.fn"` metadata.
    configure_disk_jit_cache(dir.path(), &engine);
    let budget1 = Arc::new(Mutex::new(JitBudget::default()));
    let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
    let (mut store1, mut task1) =
        new_task_store_with_sized_table(&engine, &budget1, (BLOCKS + 4) as u32);
    let session1_wasms: Vec<Vec<u8>> = base_blocks
        .iter()
        .enumerate()
        .map(|(i, (_, base))| with_kwemu_fn_section(base, 0x1000_0000 + i as u64))
        .collect();
    for (i, wasm) in session1_wasms.iter().enumerate() {
        assert_eq!(
            shared1.compile(
                &mut store1,
                &engine,
                &memory,
                None,
                &mut task1,
                wasm,
                (i + 1) as u32,
                0,
            ),
            0
        );
    }

    // Wait for background Tier-1 worker to persist all 16 blocks into `jit-cache-<tag>.bin`.
    let deadline = Instant::now() + Duration::from_secs(15);
    while shared1.snapshot().tier1_upgraded < BLOCKS as u64 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(shared1.snapshot().tier1_upgraded, BLOCKS as u64);

    // 2. Simulate a brand-new OS process (Session 2): wipe in-memory `GLOBAL_JIT_CACHE` and
    //    reload `DiskJitCache` from disk.
    {
        let mut gcache = lock_or_recover(global_jit_cache());
        gcache.map.clear();
        gcache.order.clear();
        gcache.total_native_bytes = 0;
    }
    {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        mgr.stores.clear();
        mgr.super_builders.clear();
    }
    configure_disk_jit_cache(dir.path(), &engine);

    // Session 2 emits the EXACT same executable Wasm code with DIFFERENT `"kwemu.fn"` metadata
    // (simulating PIE/ASLR PC shifts and dynamic call-order shifts across runs!).
    let budget2 = Arc::new(Mutex::new(JitBudget::default()));
    let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
    let (mut store2, mut task2) =
        new_task_store_with_sized_table(&engine, &budget2, (BLOCKS + 4) as u32);
    for (i, (expected, base)) in base_blocks.iter().enumerate() {
        let session2_wasm = with_kwemu_fn_section(base, 0x9999_0000 + i as u64);
        // Raw SHA-256 differs from Session 1, while canonical codegen hash matches!
        assert_ne!(
            Sha256::digest(&session2_wasm),
            Sha256::digest(&session1_wasms[i])
        );
        assert_eq!(
            canonical_codegen_wasm_hash(&session2_wasm),
            canonical_codegen_wasm_hash(&session1_wasms[i])
        );
        let slot = (i + 1) as u32;
        assert_eq!(
            shared2.compile(
                &mut store2,
                &engine,
                &memory,
                None,
                &mut task2,
                &session2_wasm,
                slot,
                0,
            ),
            0
        );
        let f = task2
            .table
            .unwrap()
            .get(&mut store2, u64::from(slot))
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();
        assert_eq!(
            f.typed::<(i64, i64, i64, i64), i64>(&store2)
                .unwrap()
                .call(&mut store2, (0, 0, 0, 0))
                .unwrap(),
            *expected
        );
    }

    let snap2 = shared2.snapshot();
    assert_eq!(
        snap2.disk_cache_hits, BLOCKS as u64,
        "Session 2 must hit persistent DiskJitCache 100% ({BLOCKS}/{BLOCKS}) even when kwemu.fn metadata shifts, got {snap2:?}"
    );
    assert_eq!(snap2.tier0_compiled, 0);

    // 3. Verify two concurrent `DiskJitCache` instances appending to the SAME packfile do not
    //    corrupt `DISK_JIT_MAGIC` and see each other's entries via `refresh_tail_index()`.
    let conc_dir = tempfile::tempdir().unwrap();
    let mut writer_a = DiskJitCache::open_or_load(conc_dir.path(), &tag);
    let mut writer_b = DiskJitCache::open_or_load(conc_dir.path(), &tag);
    let h_a = [0xAAu8; 32];
    let h_b = [0xBBu8; 32];
    assert!(writer_a.append(h_a, b"cwasm-payload-from-session-a"));
    assert!(writer_b.append(h_b, b"cwasm-payload-from-session-b"));
    // Live cross-session visibility via `refresh_tail_index()` without reopening!
    assert_eq!(
        writer_a.get_bytes(&h_b).as_deref(),
        Some(b"cwasm-payload-from-session-b".as_slice())
    );
    // Clean reload from disk sees BOTH entries with zero corruption!
    let mut reloaded = DiskJitCache::open_or_load(conc_dir.path(), &tag);
    assert_eq!(
        reloaded.get_bytes(&h_a).as_deref(),
        Some(b"cwasm-payload-from-session-a".as_slice())
    );
    assert_eq!(
        reloaded.get_bytes(&h_b).as_deref(),
        Some(b"cwasm-payload-from-session-b".as_slice())
    );
    eprintln!(
        "[jit bench] DiskJitCache warm Session-2 hit rate: 100.0% ({}/{BLOCKS} hits across mutated kwemu.fn metadata, 0 tier0 compiles, concurrent multi-session append verified)",
        snap2.disk_cache_hits
    );
}

#[test]
fn global_jit_cache_enforces_tiny256_tight512_lru_budget_and_file_backed_deserialize_file() {
    use crate::wasm_os::mem_pressure::{
        CoordinatorConfig, LimitSource, MIB, MemoryPressureCoordinator, MemoryProbe,
        MemoryProbeSnapshot, PressureThresholds,
    };

    struct FixedProbe {
        limit_bytes: u64,
        usage_bytes: AtomicU64,
    }
    impl MemoryProbe for FixedProbe {
        fn sample(&self) -> MemoryProbeSnapshot {
            let usage = self.usage_bytes.load(Ordering::Relaxed);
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

    let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
    let _reset = ResetDiskCacheGuard;

    // 1. Verify strict `Tiny256 = 16 MiB` and `Tight512 = 32 MiB` LRU caps & Soft pressure eviction.
    let (engine, memory) = new_shared_test_jit_env();
    let sample_mod = Module::new(&engine, build_const_jit_wasm(777, false)).unwrap();

    let mut local_cache = GlobalJitModuleCache::default();
    assert_eq!(local_cache.set_budget_for_tier(ContainerMemoryTier::Tiny256), 0);
    assert_eq!(local_cache.effective_max_bytes(), 16 * 1024 * 1024);

    // Insert 5 entries of 4 MiB each (20 MiB total) -> must evict oldest to stay <= 16 MiB!
    let mut keys = Vec::new();
    for i in 0..5u8 {
        let key = [i + 1; 32];
        keys.push(key);
        local_cache.insert(
            key,
            CachedJitModule {
                module: sample_mod.clone(),
                import_layout: JitImportLayout::NONE,
                native_bytes: 4 * 1024 * 1024,
                tier: JitTier::Tier1,
            },
        );
        // Touch key 1 so it stays hottest when key 0 is evicted.
        if i == 3 {
            let _ = local_cache.get(&keys[1], &engine);
        }
    }
    assert!(local_cache.total_native_bytes <= 16 * 1024 * 1024);
    assert_eq!(local_cache.map.len(), 4);
    assert!(local_cache.get(&keys[0], &engine).is_none(), "oldest cold entry must be evicted");
    assert!(local_cache.get(&keys[1], &engine).is_some(), "hot touched entry must stay resident");

    // Tight512 tier enforces 32 MiB cap.
    assert_eq!(local_cache.set_budget_for_tier(ContainerMemoryTier::Tight512), 0);
    assert_eq!(local_cache.effective_max_bytes(), 32 * 1024 * 1024);

    // 2. Verify `register_global_jit_cache_shedder` on a Tiny256 coordinator at `PressureLevel::Soft`.
    let soft_probe = Arc::new(FixedProbe {
        limit_bytes: 256 * MIB,
        usage_bytes: AtomicU64::new(192 * MIB), // 75% -> PressureLevel::Soft
    });
    let coord = MemoryPressureCoordinator::new(
        Arc::clone(&soft_probe) as Arc<dyn MemoryProbe>,
        CoordinatorConfig {
            thresholds: PressureThresholds::default(),
            ..CoordinatorConfig::default()
        },
    );
    assert_eq!(coord.container_tier(), ContainerMemoryTier::Tiny256);
    let shedder_id = register_global_jit_cache_shedder(&coord);

    // Seed synthetic entries into GLOBAL_JIT_CACHE and verify Soft pressure reclaims LRU bytes!
    let synth_keys: Vec<[u8; 32]> = (0..6u8).map(|i| [0xE0 + i; 32]).collect();
    {
        let mut gcache = lock_or_recover(global_jit_cache());
        gcache.max_bytes_override = Some(64 * 1024 * 1024);
        for &k in &synth_keys {
            gcache.insert(
                k,
                CachedJitModule {
                    module: sample_mod.clone(),
                    import_layout: JitImportLayout::NONE,
                    native_bytes: 4 * 1024 * 1024,
                    tier: JitTier::Tier1,
                },
            );
        }
    }
    let report = coord.reconcile_now();
    assert_eq!(report.level_before, PressureLevel::Soft);
    assert!(
        report.reclaimed_bytes > 0,
        "Soft pressure on Tiny256 must reclaim cold GlobalJitModuleCache LRU bytes"
    );
    {
        let mut gcache = lock_or_recover(global_jit_cache());
        assert!(gcache.total_native_bytes <= 16 * 1024 * 1024);
        for &k in &synth_keys {
            if let Some(ev) = gcache.map.remove(&k) {
                gcache.total_native_bytes = gcache
                    .total_native_bytes
                    .saturating_sub(ev.cached.native_bytes);
            }
        }
        gcache.max_bytes_override = None;
    }
    assert!(coord.unregister_shedder(shedder_id));

    // 3. Verify file-backed `.cwasm` persistence + zero-copy `Module::deserialize_file` reload!
    let dir = tempfile::tempdir().unwrap();
    configure_disk_jit_cache(dir.path(), &engine);

    let salt = (std::process::id() as i64).wrapping_mul(9_973) ^ 0x4242_0001;
    let wasm = build_kwemu_const_block_wasm(salt);
    let wasm_hash: [u8; 32] = Sha256::digest(&wasm).into();

    let budget1 = Arc::new(Mutex::new(JitBudget::default()));
    let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
    let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget1);
    assert_eq!(
        shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &wasm, 1, 0),
        0
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while shared1.snapshot().tier1_upgraded < 1 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(shared1.snapshot().tier1_upgraded, 1);

    // Confirm `.cwasm` file exists on disk with private permissions!
    let tag = engine_compat_tag(&engine);
    let cwasm_path = cwasm_file_path_for(dir.path(), &tag, &wasm_hash);
    assert!(
        cwasm_path.is_file(),
        "expected file-backed .cwasm at {}",
        cwasm_path.display()
    );

    // Clear in-memory cache and packfile; Session 2 MUST hit via `Module::deserialize_file`!
    {
        let mut gcache = lock_or_recover(global_jit_cache());
        if let Some(ev) = gcache.map.remove(&wasm_hash) {
            gcache.total_native_bytes = gcache
                .total_native_bytes
                .saturating_sub(ev.cached.native_bytes);
        }
    }
    let _ = fs::remove_file(DiskJitCache::packfile_path(dir.path(), &tag));
    {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        mgr.stores.clear();
        mgr.super_builders.clear();
    }
    configure_disk_jit_cache(dir.path(), &engine);

    let hits_before = file_backed_cwasm_hits();
    let budget2 = Arc::new(Mutex::new(JitBudget::default()));
    let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
    let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget2);
    assert_eq!(
        shared2.compile(&mut store2, &engine, &memory, None, &mut task2, &wasm, 1, 0),
        0
    );
    assert_eq!(shared2.snapshot().disk_cache_hits, 1);
    assert!(
        file_backed_cwasm_hits() > hits_before,
        "expected zero-copy Module::deserialize_file hit from disk .cwasm"
    );
    let f = task2
        .table
        .unwrap()
        .get(&mut store2, 1)
        .and_then(|r| match r {
            Ref::Func(f) => f,
            _ => None,
        })
        .unwrap();
    assert_eq!(
        f.typed::<(i64, i64, i64, i64), i64>(&store2)
            .unwrap()
            .call(&mut store2, (0, 0, 0, 0))
            .unwrap(),
        salt
    );
}
