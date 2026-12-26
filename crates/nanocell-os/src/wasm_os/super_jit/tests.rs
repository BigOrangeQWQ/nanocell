use super::*;
use std::future::Future;
use std::sync::atomic::AtomicUsize;
use wasm_encoder::RefType;
use wasmtime::{
    Config, MemoryType as WtMemType, OptLevel, Store, TableType as WtTableType,
    WasmBacktraceDetails,
};

fn test_nanocell_engine(multi_memory: bool) -> Engine {
    let mut cfg = Config::new();
    cfg.wasm_threads(true);
    cfg.shared_memory(true);
    cfg.wasm_multi_memory(multi_memory);
    cfg.wasm_simd(true);
    cfg.wasm_relaxed_simd(true);
    cfg.wasm_tail_call(true);
    cfg.wasm_wide_arithmetic(true);
    cfg.wasm_branch_hinting(true);
    cfg.table_lazy_init(false);
    #[cfg(not(windows))]
    cfg.native_unwind_info(false);
    cfg.wasm_backtrace_max_frames(None);
    cfg.wasm_backtrace_details(WasmBacktraceDetails::Disable);
    cfg.generate_address_map(false);
    cfg.cranelift_opt_level(OptLevel::Speed);
    cfg.parallel_compilation(false);
    Engine::new(&cfg).expect("build test wasmtime 52 engine")
}

#[derive(Clone, Copy)]
struct SyntheticOpts<'a> {
    own_pc: Option<u64>,
    exit_targets: &'a [u64],
    return_val: i64,
    shared_mem0: bool,
    with_guest_va: bool,
    with_table: bool,
    table_before_mem: bool,
    with_branch_hint: bool,
    with_atomic_ops: bool,
}

/// Build a synthetic `kwemu`-style relocatable micro-module supporting `shared: true`
/// `env.memory`, optional `env.guest_va` (mem 1), optional `env.table`, atomic ops,
/// constant-PC `chainOut` (`tailCallSlot`), and Wasm 3.0 branch hints.
fn build_synthetic_module(opts: SyntheticOpts<'_>) -> Vec<u8> {
    let mut types = TypeSection::new();
    types.ty().function(
        [ValType::I64, ValType::I64, ValType::I64, ValType::I64],
        [ValType::I64],
    );

    let mem0_ty = MemoryType {
        minimum: 1,
        maximum: if opts.shared_mem0 { Some(16) } else { None },
        memory64: false,
        shared: opts.shared_mem0,
        page_size_log2: None,
    };
    let table_ty = TableType {
        element_type: RefType::FUNCREF,
        minimum: 0,
        maximum: None,
        table64: false,
        shared: false,
    };

    let mut imports = ImportSection::new();
    if opts.table_before_mem && opts.with_table {
        imports.import("env", "table", EntityType::Table(table_ty));
    }
    imports.import("env", "memory", EntityType::Memory(mem0_ty));
    if opts.with_guest_va {
        imports.import(
            "env",
            "guest_va",
            EntityType::Memory(MemoryType {
                minimum: 1,
                maximum: Some(65536),
                memory64: false,
                shared: false,
                page_size_log2: None,
            }),
        );
    }
    if !opts.table_before_mem && opts.with_table {
        imports.import("env", "table", EntityType::Table(table_ty));
    }

    let mut funcs = FunctionSection::new();
    funcs.function(0);

    let mut exports = ExportSection::new();
    exports.export("f", ExportKind::Func, 0);

    // Locals: params 0..3 (i64), locals 4..10 (i64) -> l_npc=4, l_code=5, lt=10.
    let mut body = Function::new([(7, ValType::I64)]);
    let mut hints = Vec::new();

    if let Some(pc) = opts.own_pc {
        body.instruction(&Instruction::LocalGet(3));
        body.instruction(&Instruction::I64Eqz);
        if opts.with_branch_hint {
            hints.push(EncBranchHint {
                branch_func_offset: body.byte_len() as u32,
                branch_hint_value: 0,
            });
        }
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::I64Const(pc as i64));
        body.instruction(&Instruction::LocalSet(L_NPC));
        body.instruction(&Instruction::I64Const(CODE_DONE_STOP as i64));
        body.instruction(&Instruction::LocalSet(L_CODE));
        body.instruction(&Instruction::I64Const(0));
        body.instruction(&Instruction::Return);
        body.instruction(&Instruction::End);
    }

    // Exercise SharedMemory atomic load/store (`memory 0`) to validate threads-safe abstract stack.
    if opts.with_atomic_ops && opts.shared_mem0 {
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I64AtomicLoad(MemArg {
            offset: 32,
            align: 3,
            target: EncMemArgTarget::Memory(0),
            ordering: None,
        }));
        body.instruction(&Instruction::I64Const(1));
        body.instruction(&Instruction::I64Add);
        body.instruction(&Instruction::I64AtomicStore(MemArg {
            offset: 32,
            align: 3,
            target: EncMemArgTarget::Memory(0),
            ordering: None,
        }));
    }

    // Exercise mem1 (`env.guest_va`) -> mem0 (`env.memory`) transfer.
    if opts.with_guest_va {
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I32Const(0));
        body.instruction(&Instruction::I64Load(MemArg {
            offset: 8,
            align: 3,
            target: EncMemArgTarget::Memory(1),
            ordering: None,
        }));
        body.instruction(&Instruction::I64Store(MemArg {
            offset: 16,
            align: 3,
            target: EncMemArgTarget::Memory(0),
            ordering: None,
        }));
    }

    if !opts.exit_targets.is_empty() && opts.with_table {
        for &tpc in opts.exit_targets {
            body.instruction(&Instruction::I64Const(tpc as i64));
            body.instruction(&Instruction::LocalSet(L_NPC));
            body.instruction(&Instruction::I64Const(CODE_DONE as i64));
            body.instruction(&Instruction::LocalSet(L_CODE));
        }
        body.instruction(&Instruction::LocalGet(0));
        body.instruction(&Instruction::I64Const(0));
        body.instruction(&Instruction::I64Ne);
        if opts.with_branch_hint {
            hints.push(EncBranchHint {
                branch_func_offset: body.byte_len() as u32,
                branch_hint_value: 1,
            });
        }
        body.instruction(&Instruction::If(BlockType::Empty));
        body.instruction(&Instruction::LocalGet(0));
        body.instruction(&Instruction::LocalSet(10));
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

    body.instruction(&Instruction::I64Const(opts.return_val));
    body.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&body);

    let mut bh_sec = BranchHints::new();
    if !hints.is_empty() {
        bh_sec.function_hints(0, hints);
    }

    let mut m = EncModule::new();
    m.section(&types);
    m.section(&imports);
    m.section(&funcs);
    m.section(&exports);
    if !bh_sec.is_empty() {
        m.section(&bh_sec);
    }
    m.section(&code);
    m.finish()
}

#[test]
fn test_shared_memory_super_link_and_live_direct_return_call_smc() {
    let m0 = build_synthetic_module(SyntheticOpts {
        own_pc: Some(0x1000),
        exit_targets: &[0x2000],
        return_val: 0xaaaa,
        shared_mem0: true,
        with_guest_va: false,
        with_table: true,
        table_before_mem: false,
        with_branch_hint: true,
        with_atomic_ops: true,
    });
    let m1 = build_synthetic_module(SyntheticOpts {
        own_pc: Some(0x2000),
        exit_targets: &[],
        return_val: 0x1111,
        shared_mem0: true,
        with_guest_va: false,
        with_table: true,
        table_before_mem: true, // reversed import order must unify seamlessly!
        with_branch_hint: true,
        with_atomic_ops: true,
    });
    let h0 = sha256_raw(&m0);
    let h1 = sha256_raw(&m1);
    let inputs = vec![
        InputModule::from_bytes(m0, 0),
        InputModule::from_bytes(m1, 1),
    ];

    let out = link_super_module(&inputs, &SuperLinkOptions::default()).unwrap();
    assert!(out.has_memory);
    assert!(out.is_mem32);
    assert!(out.is_shared_memory);
    assert!(!out.has_guest_va);
    assert!(out.has_table);
    assert_eq!(out.stats.merged_modules, 2);
    assert_eq!(out.stats.types_dedup, 1);
    assert_eq!(out.stats.rewritten_chain_sites, 1);
    assert_eq!(out.stats.direct_call_guards, 1);
    assert_eq!(count_branch_hints(&out.super_wasm).unwrap(), 4);

    // Confirm an actual direct `ReturnCall` instruction was emitted.
    let mut direct_rc_count = 0usize;
    for payload in Parser::new(0).parse_all(&out.super_wasm) {
        if let Payload::CodeSectionEntry(body) = payload.unwrap() {
            for op in body.get_operators_reader().unwrap() {
                if matches!(op.unwrap(), Operator::ReturnCall { .. }) {
                    direct_rc_count += 1;
                }
            }
        }
    }
    assert_eq!(direct_rc_count, 1);

    // Live Wasmtime 52.0.1 SharedMemory execution!
    let engine = test_nanocell_engine(false);
    let tmp = tempfile::tempdir().unwrap();
    let (pack, _) = SuperJitPack::build_and_save(
        tmp.path(),
        &engine,
        0x7ff,
        &inputs,
        &SuperLinkOptions::default(),
    )
    .unwrap();

    let shared_mem = SharedMemory::new(&engine, WtMemType::shared(1, 16).unwrap()).unwrap();
    let mut store = Store::new(&engine, ());
    let table = Table::new(
        &mut store,
        WtTableType::new(wasmtime::RefType::FUNCREF, 16, None).unwrap(),
        Ref::Func(None),
    )
    .unwrap();

    let mut rt = SuperJitRuntime::instantiate(
        &mut store,
        &pack,
        Some(MemoryImport::Shared(shared_mem.clone())),
        None,
        Some(table),
    )
    .unwrap();

    // Install f0 -> slot 1, f1 -> slot 2.
    let f0 = rt
        .install_member_in_slot(&mut store, &table, 1, &h0)
        .unwrap()
        .expect("f0 present");
    let _f1 = rt
        .install_member_in_slot(&mut store, &table, 2, &h1)
        .unwrap()
        .expect("f1 present");

    let f0_typed = f0.typed::<(i64, i64, i64, i64), i64>(&store).unwrap();
    // 1. Direct `return_call` fast path: `g1 == 2`, `lt = (2 << 48)` -> executes f1 (0x1111)
    //    and increments atomic counter at shared_mem[32] twice (once in f0, once in f1)!
    let res1 = f0_typed.call(&mut store, (2i64 << 48, 0, 0, 1)).unwrap();
    assert_eq!(res1, 0x1111);
    let counter = u64::from_le_bytes(
        shared_mem.data()[32..40]
            .iter()
            .map(|c| unsafe { *c.get() })
            .collect::<Vec<u8>>()
            .try_into()
            .unwrap(),
    );
    assert_eq!(counter, 2, "both f0 and f1 atomic increments must observe SharedMemory");

    // 2. Prove direct `return_call` REALLY bypassed env.table[2] while witness global == 2:
    //    replace table[2] with a sentinel returning 0x2222 WITHOUT clearing witness global.
    let smc_new_fn = Func::wrap(
        &mut store,
        |_: i64, _: i64, _: i64, _: i64| -> i64 { 0x2222 },
    );
    table
        .set(&mut store, 2, Ref::Func(Some(smc_new_fn)))
        .unwrap();
    let res_direct_proof = f0_typed.call(&mut store, (2i64 << 48, 0, 0, 1)).unwrap();
    assert_eq!(
        res_direct_proof, 0x1111,
        "direct return_call must bypass env.table while witness global == 2"
    );

    // 3. SMC invalidation via `clear_slot(2)` resets witness global to 0:
    //    the exact same call MUST fall back to `return_call_indirect` and return 0x2222!
    assert!(rt.clear_slot(&mut store, 2));
    let res_after_smc = f0_typed.call(&mut store, (2i64 << 48, 0, 0, 1)).unwrap();
    assert_eq!(
        res_after_smc, 0x2222,
        "SMC clear_slot must reset witness global and fall back to env.table"
    );

    // 4. Verify fiber-safe `instantiate_async` also works cleanly on a second Store!
    let mut store2 = Store::new(&engine, ());
    let table2 = Table::new(
        &mut store2,
        WtTableType::new(wasmtime::RefType::FUNCREF, 16, None).unwrap(),
        Ref::Func(None),
    )
    .unwrap();
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut rt2 = {
        let mut fut = std::pin::pin!(SuperJitRuntime::instantiate_async(
            &mut store2,
            &pack,
            Some(MemoryImport::Shared(shared_mem)),
            None,
            Some(table2),
        ));
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(res) => res.unwrap(),
            std::task::Poll::Pending => panic!("instantiate_async unexpectedly yielded"),
        }
    };
    let f0_s2 = rt2
        .install_member_in_slot(&mut store2, &table2, 1, &h0)
        .unwrap()
        .unwrap();
    let _ = rt2
        .install_member_in_slot(&mut store2, &table2, 2, &h1)
        .unwrap()
        .unwrap();
    let res_s2 = f0_s2
        .typed::<(i64, i64, i64, i64), i64>(&store2)
        .unwrap()
        .call(&mut store2, (2i64 << 48, 0, 0, 1))
        .unwrap();
    assert_eq!(res_s2, 0x1111);

    // 5. Overwriting slot 2 with f0's witness global automatically clears f1's witness global!
    let e0 = rt2.lookup(&h0).unwrap();
    assert!(rt2.bind_slot(&mut store2, 2, e0.witness_global));
    let e1 = rt2.lookup(&h1).unwrap();
    assert_eq!(
        e1.witness_global.get(&mut store2).unwrap_i32(),
        0,
        "bind_slot overwrite must clear prior resident's witness global"
    );
}

#[test]
fn test_multi_memory_shared_mem0_plus_guest_va_mem1_preserved() {
    let m0 = build_synthetic_module(SyntheticOpts {
        own_pc: Some(0x1000),
        exit_targets: &[0x2000],
        return_val: 11,
        shared_mem0: true,
        with_guest_va: true,
        with_table: true,
        table_before_mem: false,
        with_branch_hint: true,
        with_atomic_ops: false,
    });
    let m1 = build_synthetic_module(SyntheticOpts {
        own_pc: Some(0x2000),
        exit_targets: &[],
        return_val: 22,
        shared_mem0: true,
        with_guest_va: true,
        with_table: true,
        table_before_mem: false,
        with_branch_hint: true,
        with_atomic_ops: false,
    });
    let h0 = sha256_raw(&m0);
    let inputs = vec![
        InputModule::from_bytes(m0, 0),
        InputModule::from_bytes(m1, 1),
    ];

    let out = link_super_module(&inputs, &SuperLinkOptions::default()).unwrap();
    assert!(out.is_mem32);
    assert!(out.is_shared_memory);
    assert!(out.has_guest_va);
    assert!(!out.guest_va_shared);
    assert!(out.has_table);
    assert_eq!(out.stats.merged_modules, 2);
    assert_eq!(out.stats.types_dedup, 1);

    // Verify `env.memory` (shared mem 0), `env.guest_va` (mem 1), and `memarg.target == Memory(1)`.
    let mut saw_mem0_shared = false;
    let mut saw_mem1 = false;
    let mut mem1_loads = 0usize;
    for payload in Parser::new(0).parse_all(&out.super_wasm) {
        match payload.unwrap() {
            Payload::ImportSection(r) => {
                for imp in r.into_imports() {
                    let imp = imp.unwrap();
                    if imp.module == "env"
                        && imp.name == "memory"
                        && let TypeRef::Memory(mty) = imp.ty
                    {
                        saw_mem0_shared = mty.shared;
                    }
                    if imp.module == "env" && imp.name == "guest_va" {
                        saw_mem1 = true;
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                for op in body.get_operators_reader().unwrap() {
                    if let Operator::I64Load { memarg } = op.unwrap()
                        && memarg.target == ParseMemArgTarget::Memory(1)
                    {
                        mem1_loads += 1;
                    }
                }
            }
            _ => {}
        }
    }
    assert!(saw_mem0_shared);
    assert!(saw_mem1);
    assert_eq!(mem1_loads, 2);

    // Compile, instantiate, and execute live against SharedMemory (mem 0) + Memory (mem 1)!
    let engine = test_nanocell_engine(true);
    let tmp = tempfile::tempdir().unwrap();
    let (pack, _) = SuperJitPack::build_and_save(
        tmp.path(),
        &engine,
        0xfff,
        &inputs,
        &SuperLinkOptions::default(),
    )
    .unwrap();

    let shared_mem0 = SharedMemory::new(&engine, WtMemType::shared(1, 16).unwrap()).unwrap();
    let mut store = Store::new(&engine, ());
    let guest_va_mem1 = Memory::new(&mut store, WtMemType::new(1, Some(65536)).unwrap()).unwrap();
    let table = Table::new(
        &mut store,
        WtTableType::new(wasmtime::RefType::FUNCREF, 16, None).unwrap(),
        Ref::Func(None),
    )
    .unwrap();

    // Seed magic value in `guest_va[8..16]` and verify `f0` copies it into `shared_mem0[16..24]`.
    let magic: u64 = 0x1122_3344_5566_7788;
    guest_va_mem1.data_mut(&mut store)[8..16].copy_from_slice(&magic.to_le_bytes());

    let rt = SuperJitRuntime::instantiate(
        &mut store,
        &pack,
        Some(MemoryImport::Shared(shared_mem0.clone())),
        Some(MemoryImport::Unshared(guest_va_mem1)),
        Some(table),
    )
    .unwrap();
    let f0 = rt.lookup(&h0).unwrap().func;
    let rc = f0
        .typed::<(i64, i64, i64, i64), i64>(&store)
        .unwrap()
        .call(&mut store, (0, 0, 0, 1))
        .unwrap();
    assert_eq!(rc, 11);

    let copied = u64::from_le_bytes(
        shared_mem0.data()[16..24]
            .iter()
            .map(|c| unsafe { *c.get() })
            .collect::<Vec<u8>>()
            .try_into()
            .unwrap(),
    );
    assert_eq!(copied, magic);
}

#[test]
fn test_branch_hints_remapped_across_uleb_growth_and_direct_call() {
    // 135 modules forces function indices >= 128 (2-byte ULEB128 encoding in `return_call`).
    let mut inputs = Vec::with_capacity(135);
    for i in 0..135u64 {
        let pc = 0x10000 + i * 0x100;
        let next_pc = 0x10000 + ((i + 1) % 135) * 0x100;
        let bytes = build_synthetic_module(SyntheticOpts {
            own_pc: Some(pc),
            exit_targets: &[next_pc],
            return_val: i as i64,
            shared_mem0: true,
            with_guest_va: false,
            with_table: true,
            table_before_mem: false,
            with_branch_hint: true,
            with_atomic_ops: false,
        });
        inputs.push(InputModule::from_bytes(bytes, i as usize));
    }

    let out = link_super_module(&inputs, &SuperLinkOptions::default()).unwrap();
    assert_eq!(out.stats.merged_modules, 135);
    assert_eq!(out.stats.rewritten_chain_sites, 135);
    assert_eq!(out.stats.direct_call_guards, 135);
    assert_eq!(out.stats.branch_hints_in, 270);
    assert_eq!(out.stats.branch_hints_out, 405);
    assert_eq!(count_branch_hints(&out.super_wasm).unwrap(), 405);

    let engine = test_nanocell_engine(false);
    Module::new(&engine, &out.super_wasm)
        .expect("wasmtime 52 must compile 135-mod SharedMemory super-module with branch hints");
}

#[test]
fn test_pgo_tarjan_scc_pettis_hansen_layout() {
    let mk = |pc: u64, exits: &[u64], rv: i64| {
        build_synthetic_module(SyntheticOpts {
            own_pc: Some(pc),
            exit_targets: exits,
            return_val: rv,
            shared_mem0: true,
            with_guest_va: false,
            with_table: true,
            table_before_mem: false,
            with_branch_hint: false,
            with_atomic_ops: false,
        })
    };
    let m0 = mk(0x1000, &[], 0);
    let m1 = mk(0x2000, &[], 1);
    let m2 = mk(0x3000, &[0x4000, 0x4000], 2);
    let m3 = mk(0x4000, &[0x5000, 0x5000], 3);
    let m4 = mk(0x5000, &[0x6000, 0x6000, 0x6000], 4);
    let m5 = mk(0x6000, &[0x5000, 0x5000, 0x5000], 5);
    let h4 = sha256_hex(&m4);
    let h5 = sha256_hex(&m5);

    let inputs = vec![
        InputModule::from_bytes(m4, 0),
        InputModule::from_bytes(m0, 1),
        InputModule::from_bytes(m2, 2),
        InputModule::from_bytes(m1, 3),
        InputModule::from_bytes(m5, 4),
        InputModule::from_bytes(m3, 5),
    ];

    let out = link_super_module(&inputs, &SuperLinkOptions::default()).unwrap();
    assert_eq!(out.stats.merged_modules, 6);
    assert_eq!(out.stats.multi_node_sccs, 1);
    assert_eq!(out.stats.scc_count, 5);
    let pos4 = out.ordered_hashes.iter().position(|h| h == &h4).unwrap();
    let pos5 = out.ordered_hashes.iter().position(|h| h == &h5).unwrap();
    assert_eq!(pos4.abs_diff(pos5), 1, "hot SCC cycle members must be adjacent");
    assert!(
        out.stats.pgo_mean_span_bytes < out.stats.naive_mean_span_bytes,
        "expected PGO mean span ({}) < naive ({})",
        out.stats.pgo_mean_span_bytes,
        out.stats.naive_mean_span_bytes
    );
}

#[test]
fn test_super_pack_disk_save_load_roundtrip_integrity_and_pruning() {
    let engine = test_nanocell_engine(false);
    let tmp = tempfile::tempdir().unwrap();
    let caps = 0x4bffu32;

    let m0 = build_synthetic_module(SyntheticOpts {
        own_pc: Some(0x1000),
        exit_targets: &[0x2000],
        return_val: 0x3333,
        shared_mem0: true,
        with_guest_va: false,
        with_table: true,
        table_before_mem: false,
        with_branch_hint: true,
        with_atomic_ops: false,
    });
    let m1 = build_synthetic_module(SyntheticOpts {
        own_pc: Some(0x2000),
        exit_targets: &[],
        return_val: 0x4444,
        shared_mem0: true,
        with_guest_va: false,
        with_table: true,
        table_before_mem: false,
        with_branch_hint: true,
        with_atomic_ops: false,
    });
    let h0 = sha256_raw(&m0);
    let h1 = sha256_raw(&m1);
    let inputs = vec![
        InputModule::from_bytes(m0, 0),
        InputModule::from_bytes(m1, 1),
    ];

    // Pack key must be deterministic regardless of input hash order.
    let compat_tag = super_engine_compat_tag(&engine);
    let k_fwd = compute_super_pack_key(&compat_tag, caps, &[hex_encode(&h0), hex_encode(&h1)]);
    let k_rev = compute_super_pack_key(&compat_tag, caps, &[hex_encode(&h1), hex_encode(&h0)]);
    assert_eq!(k_fwd, k_rev);

    let (saved, precompile_ms) = SuperJitPack::build_and_save(
        tmp.path(),
        &engine,
        caps,
        &inputs,
        &SuperLinkOptions::default(),
    )
    .unwrap();
    assert_eq!(saved.pack_key, k_fwd);
    assert!(saved.cwasm_path.is_file());
    assert!(saved.manifest_path.is_file());
    assert!(precompile_ms >= 0.0);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cmode = fs::metadata(&saved.cwasm_path).unwrap().permissions().mode() & 0o777;
        let jmode = fs::metadata(&saved.manifest_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cmode, 0o600);
        assert_eq!(jmode, 0o600);
    }

    // Exact key reload with SHA-256 verification + zero-copy `Module::deserialize_file`.
    let reloaded = SuperJitPack::load_by_key(tmp.path(), &engine, caps, &k_fwd, true)
        .unwrap()
        .expect("saved pack must reload cleanly");
    assert_eq!(reloaded.member_count(), 2);
    assert!(reloaded.contains_hash(&h0));
    assert!(reloaded.contains_hash(&h1));

    // Wrong caps must not match.
    assert!(
        SuperJitPack::load_best_matching(tmp.path(), &engine, caps ^ 1, false)
            .unwrap()
            .is_none()
    );

    // Execute directly from the zero-copy reloaded `.super.cwasm`!
    let shared_mem = SharedMemory::new(&engine, WtMemType::shared(1, 16).unwrap()).unwrap();
    let mut store = Store::new(&engine, ());
    let table = Table::new(
        &mut store,
        WtTableType::new(wasmtime::RefType::FUNCREF, 16, None).unwrap(),
        Ref::Func(None),
    )
    .unwrap();
    let mut rt = SuperJitRuntime::instantiate(
        &mut store,
        &reloaded,
        Some(MemoryImport::Shared(shared_mem)),
        None,
        Some(table),
    )
    .unwrap();
    let f0 = rt
        .install_member_in_slot(&mut store, &table, 3, &h0)
        .unwrap()
        .unwrap();
    let _ = rt
        .install_member_in_slot(&mut store, &table, 4, &h1)
        .unwrap()
        .unwrap();
    let res = f0
        .typed::<(i64, i64, i64, i64), i64>(&store)
        .unwrap()
        .call(&mut store, (4i64 << 48, 0, 0, 1))
        .unwrap();
    assert_eq!(res, 0x4444);

    // Corrupt a byte in `.super.cwasm`: strict SHA-256 verification must reject it cleanly.
    let mut corrupted = fs::read(&saved.cwasm_path).unwrap();
    let mid = corrupted.len() / 2;
    corrupted[mid] ^= 0xff;
    write_atomic_private(&saved.cwasm_path, &corrupted).unwrap();
    assert!(
        SuperJitPack::load_by_key(tmp.path(), &engine, caps, &k_fwd, true)
            .unwrap()
            .is_none(),
        "corrupted .super.cwasm must be rejected under SHA-256 verification"
    );

    // Build 3 distinct packs and verify pruning keeps the largest 1.
    let tmp_prune = tempfile::tempdir().unwrap();
    for count in [1usize, 2, 3] {
        let mut batch = Vec::new();
        for i in 0..count {
            let bytes = build_synthetic_module(SyntheticOpts {
                own_pc: Some(0x8000 + (i as u64) * 0x100),
                exit_targets: &[],
                return_val: (100 + i) as i64,
                shared_mem0: true,
                with_guest_va: false,
                with_table: true,
                table_before_mem: false,
                with_branch_hint: false,
                with_atomic_ops: false,
            });
            batch.push(InputModule::from_bytes(bytes, i));
        }
        SuperJitPack::build_and_save(
            tmp_prune.path(),
            &engine,
            caps,
            &batch,
            &SuperLinkOptions::default(),
        )
        .unwrap();
    }
    let pruned = SuperJitPack::prune_old_packs(tmp_prune.path(), &compat_tag, caps, 1);
    assert_eq!(pruned, 2);
    let remaining = SuperJitPack::load_best_matching(tmp_prune.path(), &engine, caps, true)
        .unwrap()
        .expect("largest pack must remain after pruning");
    assert_eq!(remaining.member_count(), 3);
}

#[test]
fn test_background_super_jit_builder_coalescing_and_warm_reload() {
    let engine = test_nanocell_engine(false);
    let tmp = tempfile::tempdir().unwrap();
    let caps = 0x5555u32;

    let ready_hits = Arc::new(AtomicUsize::new(0));
    let ready_hits_cb = Arc::clone(&ready_hits);
    let on_ready: PackReadyCallback = Arc::new(move |_pack| {
        ready_hits_cb.fetch_add(1, Ordering::Relaxed);
    });

    let mut cfg = SuperJitBuilderConfig::new(tmp.path().to_path_buf(), caps);
    cfg.min_blocks = 16;
    cfg.coalesce_window = Duration::from_millis(25);
    cfg.verify_sha256_on_load = true;

    let builder = SuperJitBuilder::spawn(engine.clone(), cfg.clone(), Some(on_ready)).unwrap();
    assert_eq!(builder.generation(), 0);
    assert!(builder.latest_pack().is_none());

    // Feed 20 unique blocks + 3 duplicates asynchronously without blocking.
    // Blocks 0..19 chain `i -> i+1`; block 19 is terminal returning 519.
    let mut hashes = Vec::new();
    for i in 0..20u64 {
        let pc = 0x20000 + i * 0x100;
        let next_pc = 0x20000 + (i + 1) * 0x100;
        let exits: &[u64] = if i < 19 { &[next_pc] } else { &[] };
        let bytes = build_synthetic_module(SyntheticOpts {
            own_pc: Some(pc),
            exit_targets: exits,
            return_val: (500 + i) as i64,
            shared_mem0: true,
            with_guest_va: false,
            with_table: true,
            table_before_mem: false,
            with_branch_hint: true,
            with_atomic_ops: false,
        });
        hashes.push(sha256_raw(&bytes));
        assert!(builder.record_wasm(&bytes));
        if i < 3 {
            assert!(!builder.record_wasm(&bytes), "duplicate block must dedup");
        }
    }

    // Wait for background coalescer to finish compiling the single merged pack.
    let pack = builder
        .flush_and_wait(Duration::from_secs(15))
        .expect("background builder must publish SuperJitPack");
    assert!(builder.generation() >= 1);
    assert_eq!(pack.member_count(), 20);
    assert!(ready_hits.load(Ordering::Relaxed) >= 1);

    let st = builder.stats();
    assert_eq!(st.blocks_recorded, 20);
    assert_eq!(st.blocks_deduped, 3);
    assert!(st.builds_succeeded >= 1);
    assert_eq!(st.builds_failed, 0);
    assert_eq!(st.last_pack_members, 20);
    assert!(st.last_pack_cwasm_bytes > 0);

    // Execute block 18 -> terminal block 19 from the background-built pack.
    let shared_mem = SharedMemory::new(&engine, WtMemType::shared(1, 16).unwrap()).unwrap();
    let mut store = Store::new(&engine, ());
    let table = Table::new(
        &mut store,
        WtTableType::new(wasmtime::RefType::FUNCREF, 32, None).unwrap(),
        Ref::Func(None),
    )
    .unwrap();
    let mut rt = SuperJitRuntime::instantiate(
        &mut store,
        &pack,
        Some(MemoryImport::Shared(shared_mem)),
        None,
        Some(table),
    )
    .unwrap();
    let f18 = rt
        .install_member_in_slot(&mut store, &table, 1, &hashes[18])
        .unwrap()
        .unwrap();
    let _ = rt
        .install_member_in_slot(&mut store, &table, 2, &hashes[19])
        .unwrap()
        .unwrap();
    let res = f18
        .typed::<(i64, i64, i64, i64), i64>(&store)
        .unwrap()
        .call(&mut store, (2i64 << 48, 0, 0, 1))
        .unwrap();
    assert_eq!(res, 519);

    // Clean shutdown of builder #1, then verify warm startup reload in builder #2!
    drop(builder);

    let warm_builder = SuperJitBuilder::spawn(engine, cfg, None).unwrap();
    assert_eq!(warm_builder.generation(), 1);
    let warm_pack = warm_builder
        .latest_pack()
        .expect("warm builder must eagerly reload persisted .super.cwasm");
    assert_eq!(warm_pack.member_count(), 20);
    assert!(warm_builder.stats().warm_pack_loaded);
    assert_eq!(warm_builder.stats().builds_started, 0);
}

#[test]
fn test_sandbox_validation_skips_unsafe_modules_cleanly() {
    // Build an unsafe module containing `memory.grow` (forbidden in `nanocell-os`).
    let bad_wasm = {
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
            EntityType::Memory(MemoryType {
                minimum: 1,
                maximum: Some(16),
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
        let mut body = Function::new(Vec::<(u32, ValType)>::new());
        body.instruction(&Instruction::I32Const(1));
        body.instruction(&Instruction::MemoryGrow(0));
        body.instruction(&Instruction::I64ExtendI32S);
        body.instruction(&Instruction::End);
        let mut code = CodeSection::new();
        code.function(&body);
        m.section(&code);
        m.finish()
    };

    let good_wasm = build_synthetic_module(SyntheticOpts {
        own_pc: Some(0x3000),
        exit_targets: &[],
        return_val: 77,
        shared_mem0: true,
        with_guest_va: false,
        with_table: true,
        table_before_mem: false,
        with_branch_hint: false,
        with_atomic_ops: false,
    });

    let inputs = vec![
        InputModule::from_bytes(bad_wasm, 0),
        InputModule::from_bytes(good_wasm, 1),
    ];
    let out = link_super_module(&inputs, &SuperLinkOptions::default()).unwrap();
    assert_eq!(out.stats.merged_modules, 1);
    assert_eq!(out.stats.skipped_incompatible, 1);
}

// -----------------------------------------------------------------------
// Wave 14 Tests: `"kwemu.fn"` Wire Format, Fragment-to-Function Stitching,
// Zero-Spill `cpu.x[]` Cache + SMC, Continuous Epoch Coalescing,
// Hot-Core / Cold-Outlined Budget Split, and Unified JIT + Offline AOT Merge
// -----------------------------------------------------------------------

#[derive(Clone, Copy)]
enum RegOp {
    Add(i64),
    Mul(i64),
}

/// Build a realistic `kwemu` fragment micro-module carrying `"kwemu.fn"`, reading/updating
/// `cpu.x[0]` via `param 0` (`l_x`), optionally loading a chain slot from `l_cpu + xfer_off`
/// (`offset >= 256`, disjoint from `cpu.x[]`) and chaining via `tailCallSlot`, with optional
/// `env.guest_va` and Wasm 3.0 `metadata.code.branch_hint`.
#[allow(clippy::too_many_arguments)]
fn build_fn_fragment_module(
    fn_entry_pc: u64,
    entry_pc: u64,
    next_exit_pc: Option<u64>,
    xfer_slot_off: Option<u64>,
    reg_op: RegOp,
    insn_count: u32,
    extra_flags: u8,
    with_guest_va: bool,
    with_branch_hint: bool,
) -> Vec<u8> {
    let mut types = TypeSection::new();
    types.ty().function(
        [ValType::I64, ValType::I64, ValType::I64, ValType::I64],
        [ValType::I64],
    );

    let mut imports = ImportSection::new();
    imports.import(
        "env",
        "memory",
        EntityType::Memory(MemoryType {
            minimum: 1,
            maximum: Some(16),
            memory64: false,
            shared: true,
            page_size_log2: None,
        }),
    );
    if with_guest_va {
        imports.import(
            "env",
            "guest_va",
            EntityType::Memory(MemoryType {
                minimum: 1,
                maximum: Some(65536),
                memory64: false,
                shared: false,
                page_size_log2: None,
            }),
        );
    }
    imports.import(
        "env",
        "table",
        EntityType::Table(TableType {
            element_type: RefType::FUNCREF,
            minimum: 0,
            maximum: None,
            table64: false,
            shared: false,
        }),
    );

    let mut funcs = FunctionSection::new();
    funcs.function(0);

    let mut exports = ExportSection::new();
    exports.export("f", ExportKind::Func, 0);

    // Locals: params 0..3 (l_x, l_cpu, l_irq, l_jl), declared locals 4..10 (i64)
    // -> L_NPC = 4, L_CODE = 5, tmp_x0 = 6, lt = 10.
    let mut body = Function::new([(7, ValType::I64)]);
    let mut hints = Vec::new();

    // Standard stop guard recording own PC when budget (param 3) == 0.
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Eqz);
    if with_branch_hint {
        hints.push(EncBranchHint {
            branch_func_offset: body.byte_len() as u32,
            branch_hint_value: 0,
        });
    }
    body.instruction(&Instruction::If(BlockType::Empty));
    body.instruction(&Instruction::I64Const(entry_pc as i64));
    body.instruction(&Instruction::LocalSet(L_NPC));
    body.instruction(&Instruction::I64Const(CODE_DONE_STOP as i64));
    body.instruction(&Instruction::LocalSet(L_CODE));
    body.instruction(&Instruction::I64Const(-1));
    body.instruction(&Instruction::Return);
    body.instruction(&Instruction::End);

    // Load `cpu.x[0]` via `l_x` (param 0), apply `reg_op`, store back to `cpu.x[0]`.
    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::I32WrapI64);
    body.instruction(&Instruction::I64Load(MemArg {
        offset: 0,
        align: 3,
        target: EncMemArgTarget::Memory(0),
        ordering: None,
    }));
    match reg_op {
        RegOp::Add(k) => {
            body.instruction(&Instruction::I64Const(k));
            body.instruction(&Instruction::I64Add);
        }
        RegOp::Mul(k) => {
            body.instruction(&Instruction::I64Const(k));
            body.instruction(&Instruction::I64Mul);
        }
    }
    body.instruction(&Instruction::LocalSet(6));

    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::I32WrapI64);
    body.instruction(&Instruction::LocalGet(6));
    body.instruction(&Instruction::I64Store(MemArg {
        offset: 0,
        align: 3,
        target: EncMemArgTarget::Memory(0),
        ordering: None,
    }));

    if let (Some(target_pc), Some(xfer_off)) = (next_exit_pc, xfer_slot_off) {
        // Record constant exit PC & load chain slot from `l_cpu + xfer_off` (>= 256).
        body.instruction(&Instruction::I64Const(target_pc as i64));
        body.instruction(&Instruction::LocalSet(L_NPC));
        body.instruction(&Instruction::I64Const(CODE_DONE as i64));
        body.instruction(&Instruction::LocalSet(L_CODE));

        body.instruction(&Instruction::LocalGet(1));
        body.instruction(&Instruction::I32WrapI64);
        body.instruction(&Instruction::I64Load(MemArg {
            offset: xfer_off,
            align: 3,
            target: EncMemArgTarget::Memory(0),
            ordering: None,
        }));
        body.instruction(&Instruction::LocalTee(10));
        body.instruction(&Instruction::I64Const(0));
        body.instruction(&Instruction::I64Ne);
        if with_branch_hint {
            hints.push(EncBranchHint {
                branch_func_offset: body.byte_len() as u32,
                branch_hint_value: 1,
            });
        }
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

    // Fallback / terminal return: return updated `x0`.
    body.instruction(&Instruction::LocalGet(6));
    body.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&body);

    let mut bh_sec = BranchHints::new();
    if !hints.is_empty() {
        bh_sec.function_hints(0, hints);
    }

    let mut m = EncModule::new();
    m.section(&types);
    m.section(&imports);
    m.section(&funcs);
    m.section(&exports);
    if !bh_sec.is_empty() {
        m.section(&bh_sec);
    }
    m.section(&code);
    let raw_wasm = m.finish();

    let meta = FnFragmentMeta {
        version: KWEMU_FN_VERSION,
        flags: FN_FLAG_FRAGMENT | extra_flags,
        fn_entry_pc,
        entry_pc,
        insn_count,
        member_pcs: vec![entry_pc],
        internal_exit_pcs: next_exit_pc.into_iter().collect(),
        explicit_section: true,
    };
    append_fn_meta_section(&raw_wasm, &meta).unwrap()
}

fn read_shared_u64(mem: &SharedMemory, off: usize) -> u64 {
    u64::from_le_bytes(
        mem.data()[off..off + 8]
            .iter()
            .map(|c| unsafe { *c.get() })
            .collect::<Vec<u8>>()
            .try_into()
            .unwrap(),
    )
}

fn write_shared_u64(mem: &SharedMemory, off: usize, val: u64) {
    for (i, &b) in val.to_le_bytes().iter().enumerate() {
        unsafe {
            *mem.data()[off + i].get() = b;
        }
    }
}

#[test]
fn test_kwemu_fn_custom_section_wire_roundtrip_and_legacy_fallback() {
    let meta = FnFragmentMeta {
        version: KWEMU_FN_VERSION,
        flags: FN_FLAG_FRAGMENT | FN_FLAG_RO_SEALED,
        fn_entry_pc: 0x0000_0000_0040_1000,
        entry_pc: 0x0000_0000_0040_1080,
        insn_count: 42,
        member_pcs: vec![0x40_1080, 0x40_10a0, 0x40_10c0],
        internal_exit_pcs: vec![0x40_1100, 0x40_1140],
        explicit_section: true,
    };

    let payload = meta.encode_payload().unwrap();
    assert_eq!(payload.len(), 32 + 8 * (3 + 2));
    assert_eq!(&payload[0..4], b"KWFN");
    assert_eq!(payload[4], 1);
    assert_eq!(payload[5], FN_FLAG_FRAGMENT | FN_FLAG_RO_SEALED);
    assert_eq!(&payload[6..8], &[0, 0]);
    assert_eq!(
        u64::from_le_bytes(payload[8..16].try_into().unwrap()),
        0x40_1000
    );
    assert_eq!(
        u64::from_le_bytes(payload[16..24].try_into().unwrap()),
        0x40_1080
    );
    assert_eq!(
        u32::from_le_bytes(payload[24..28].try_into().unwrap()),
        42
    );
    assert_eq!(u16::from_le_bytes(payload[28..30].try_into().unwrap()), 3);
    assert_eq!(u16::from_le_bytes(payload[30..32].try_into().unwrap()), 2);

    let decoded = FnFragmentMeta::parse_payload(&payload).unwrap();
    assert_eq!(decoded, meta);
    assert!(decoded.is_fragment());
    assert!(decoded.is_ro_sealed());
    assert!(!decoded.is_complete());
    assert!(!decoded.is_cold_outline());

    // Roundtrip embedded in a real Wasm module with branch hints untouched.
    let base_wasm = build_synthetic_module(SyntheticOpts {
        own_pc: Some(0x40_1080),
        exit_targets: &[],
        return_val: 99,
        shared_mem0: true,
        with_guest_va: false,
        with_table: true,
        table_before_mem: false,
        with_branch_hint: true,
        with_atomic_ops: false,
    });
    assert!(parse_fn_meta_from_wasm(&base_wasm).unwrap().is_none());
    let tagged_wasm = append_fn_meta_section(&base_wasm, &meta).unwrap();
    assert_eq!(
        count_branch_hints(&tagged_wasm).unwrap(),
        count_branch_hints(&base_wasm).unwrap()
    );
    let parsed = parse_fn_meta_from_wasm(&tagged_wasm)
        .unwrap()
        .expect("kwemu.fn section must be found");
    assert_eq!(parsed, meta);

    // Corrupt payloads must fail cleanly.
    let mut bad_magic = payload.clone();
    bad_magic[0] = b'X';
    assert!(FnFragmentMeta::parse_payload(&bad_magic).is_err());

    let mut bad_ver = payload.clone();
    bad_ver[4] = 2;
    assert!(FnFragmentMeta::parse_payload(&bad_ver).is_err());

    let mut bad_res = payload.clone();
    bad_res[6] = 1;
    assert!(FnFragmentMeta::parse_payload(&bad_res).is_err());

    assert!(FnFragmentMeta::parse_payload(&payload[..payload.len() - 4]).is_err());
    let mut extra_tail = payload.clone();
    extra_tail.push(0);
    assert!(FnFragmentMeta::parse_payload(&extra_tail).is_err());

    // Legacy module without `"kwemu.fn"` falls back cleanly with `explicit_section == false`.
    let legacy_parsed = parse_single_module(&InputModule::from_bytes(base_wasm, 0), true).unwrap();
    assert!(!legacy_parsed.fn_meta.explicit_section);
    assert!(legacy_parsed.fn_meta.is_complete());
    assert!(!legacy_parsed.fn_meta.is_fragment());
    assert_eq!(legacy_parsed.fn_meta.entry_pc, 0x40_1080);
}

#[test]
fn test_three_fragments_stitch_into_one_fn_zero_spill_live_exec_and_smc() {
    let fn_pc = 0x4_0000;
    let f0_wasm = build_fn_fragment_module(
        fn_pc,
        0x4_0000,
        Some(0x4_0040),
        Some(512),
        RegOp::Add(10),
        20,
        0,
        false,
        true,
    );
    let f1_wasm = build_fn_fragment_module(
        fn_pc,
        0x4_0040,
        Some(0x4_0080),
        Some(520),
        RegOp::Mul(3),
        25,
        0,
        false,
        true,
    );
    let f2_wasm = build_fn_fragment_module(
        fn_pc,
        0x4_0080,
        None,
        None,
        RegOp::Add(7),
        15,
        0,
        false,
        true,
    );
    let h0 = sha256_raw(&f0_wasm);
    let h1 = sha256_raw(&f1_wasm);
    let h2 = sha256_raw(&f2_wasm);

    let inputs = vec![
        InputModule::from_bytes(f0_wasm, 0),
        InputModule::from_bytes(f1_wasm, 1),
        InputModule::from_bytes(f2_wasm, 2),
    ];

    let out = link_super_module(&inputs, &SuperLinkOptions::default()).unwrap();
    assert_eq!(out.stats.merged_modules, 3);
    assert_eq!(out.stats.fn_groups_detected, 1);
    assert_eq!(out.stats.fragments_reassembled, 3);
    assert_eq!(out.stats.functions_stitched, 1);
    assert_eq!(out.stats.hot_cold_outlined_fns, 0);
    assert_eq!(out.stats.intra_fn_hops_eliminated, 2);
    // 3 thin trampolines (f0..f2) + 1 unified stitched function ($fn_merged_0).
    assert_eq!(out.stats.total_functions, 4);
    assert!(count_branch_hints(&out.super_wasm).unwrap() >= 5);

    // Verify statically:
    // - f0..f2 are thin trampolines calling func 3 ($fn_merged_0)
    // - func 3 ($fn_merged_0) uses `loop + br_table + br`, ZERO `return_call` between
    //   fragments, and zero `i64.store offset=0` before the first intra-function `br`!
    let mut fn_idx = 0usize;
    let mut saw_loop = false;
    let mut saw_br_table = false;
    let mut stitched_return_calls = 0usize;
    let mut stitched_brs = 0usize;
    let mut stores_before_first_br = 0usize;
    let mut saw_first_br = false;
    for payload in Parser::new(0).parse_all(&out.super_wasm) {
        if let Payload::CodeSectionEntry(body) = payload.unwrap() {
            let ops: Vec<Operator<'_>> = body
                .get_operators_reader()
                .unwrap()
                .into_iter()
                .collect::<std::result::Result<_, _>>()
                .unwrap();
            if fn_idx < 3 {
                assert!(
                    ops.iter().any(|op| matches!(op, Operator::ReturnCall { function_index: 3 })),
                    "trampoline f{fn_idx} must tail-call unified stitched func 3"
                );
            } else if fn_idx == 3 {
                for op in &ops {
                    match op {
                        Operator::Loop { .. } => saw_loop = true,
                        Operator::BrTable { .. } => saw_br_table = true,
                        Operator::ReturnCall { .. } => stitched_return_calls += 1,
                        Operator::Br { .. } => {
                            stitched_brs += 1;
                            saw_first_br = true;
                        }
                        Operator::I64Store { memarg }
                            if !saw_first_br
                                && memarg.target == ParseMemArgTarget::Memory(0)
                                && memarg.offset == 0 =>
                        {
                            // Only the external `return` stop-path flush may store to cpu.x[0],
                            // NOT the main path before intra-function `br`!
                            stores_before_first_br += 1;
                        }
                        _ => {}
                    }
                }
            }
            fn_idx += 1;
        }
    }
    assert!(saw_loop && saw_br_table);
    assert_eq!(
        stitched_return_calls, 0,
        "stitched function must have ZERO inter-fragment return_call"
    );
    assert_eq!(stitched_brs, 2, "both intra-function hops must use `br $dispatch`");
    // Frag 0's stop-guard `return` emits 1 guarded flush store (only executed when budget==0);
    // Frag 0's main-path `cpu.x[0]` store before `br` was completely eliminated into `$rx_0`!
    assert_eq!(stores_before_first_br, 1);

    // Live Wasmtime 52.0.1 execution + SMC safety verification!
    let engine = test_nanocell_engine(false);
    let tmp = tempfile::tempdir().unwrap();
    let (pack, _) = SuperJitPack::build_and_save(
        tmp.path(),
        &engine,
        0x7ff,
        &inputs,
        &SuperLinkOptions::default(),
    )
    .unwrap();

    let shared_mem = SharedMemory::new(&engine, WtMemType::shared(1, 16).unwrap()).unwrap();
    let mut store = Store::new(&engine, ());
    let table = Table::new(
        &mut store,
        WtTableType::new(wasmtime::RefType::FUNCREF, 16, None).unwrap(),
        Ref::Func(None),
    )
    .unwrap();

    let mut rt = SuperJitRuntime::instantiate(
        &mut store,
        &pack,
        Some(MemoryImport::Shared(shared_mem.clone())),
        None,
        Some(table),
    )
    .unwrap();

    let f0 = rt
        .install_member_in_slot(&mut store, &table, 1, &h0)
        .unwrap()
        .unwrap();
    let f1 = rt
        .install_member_in_slot(&mut store, &table, 2, &h1)
        .unwrap()
        .unwrap();
    let _f2 = rt
        .install_member_in_slot(&mut store, &table, 3, &h2)
        .unwrap()
        .unwrap();

    // Populate `xfer` slots at l_cpu + 512 (slot 2) and l_cpu + 520 (slot 3).
    write_shared_u64(&shared_mem, 512, 2u64 << 48);
    write_shared_u64(&shared_mem, 520, 3u64 << 48);

    // 1. Full 3-fragment stitched execution: x0 = 5 -> +10 (15) -> *3 (45) -> +7 (52)!
    write_shared_u64(&shared_mem, 0, 5);
    let f0_typed = f0.typed::<(i64, i64, i64, i64), i64>(&store).unwrap();
    assert_eq!(f0_typed.call(&mut store, (0, 0, 0, 1)).unwrap(), 52);
    assert_eq!(read_shared_u64(&shared_mem, 0), 52);

    // 2. Direct external entry into middle fragment f1: x0 = 10 -> *3 (30) -> +7 (37)!
    write_shared_u64(&shared_mem, 0, 10);
    let f1_typed = f1.typed::<(i64, i64, i64, i64), i64>(&store).unwrap();
    assert_eq!(f1_typed.call(&mut store, (0, 0, 0, 1)).unwrap(), 37);
    assert_eq!(read_shared_u64(&shared_mem, 0), 37);

    // 3. Prove stitched `br $dispatch` completely bypassed `env.table[2]` while `$g_tidx` == 2:
    let smc_sentinel = Func::wrap(
        &mut store,
        |_: i64, _: i64, _: i64, _: i64| -> i64 { 0xDEAD },
    );
    table
        .set(&mut store, 2, Ref::Func(Some(smc_sentinel)))
        .unwrap();
    write_shared_u64(&shared_mem, 0, 5);
    assert_eq!(
        f0_typed.call(&mut store, (0, 0, 0, 1)).unwrap(),
        52,
        "stitched intra-function jump must bypass env.table while witness global is valid"
    );

    // 4. SMC invalidation via `clear_slot(2)`:
    //    f0 MUST flush its deferred dirty `cpu.x[0] == 15` to SharedMemory AND fall back to
    //    `env.table[2]` returning `0xDEAD`!
    assert!(rt.clear_slot(&mut store, 2));
    write_shared_u64(&shared_mem, 0, 5);
    assert_eq!(
        f0_typed.call(&mut store, (0, 0, 0, 1)).unwrap(),
        0xDEAD,
        "clear_slot must invalidate stitched intra-fn guard and fall back to env.table"
    );
    assert_eq!(
        read_shared_u64(&shared_mem, 0),
        15,
        "deferred dirty cpu.x[0] must be flushed to SharedMemory before SMC fallback"
    );
}

#[test]
fn test_continuous_epoch_evolution_two_to_three_fragments() {
    let engine = test_nanocell_engine(false);
    let tmp = tempfile::tempdir().unwrap();
    let caps = 0x6001u32;

    let fn_pc = 0x6_0000;
    let f0_wasm = build_fn_fragment_module(
        fn_pc,
        0x6_0000,
        Some(0x6_0040),
        Some(512),
        RegOp::Add(10),
        20,
        0,
        false,
        true,
    );
    let f1_wasm = build_fn_fragment_module(
        fn_pc,
        0x6_0040,
        Some(0x6_0080),
        Some(520),
        RegOp::Mul(3),
        25,
        0,
        false,
        true,
    );
    let f2_wasm = build_fn_fragment_module(
        fn_pc,
        0x6_0080,
        None,
        None,
        RegOp::Add(7),
        15,
        0,
        false,
        true,
    );
    let h0 = sha256_raw(&f0_wasm);
    let h1 = sha256_raw(&f1_wasm);
    let h2 = sha256_raw(&f2_wasm);

    let mut cfg = SuperJitBuilderConfig::new(tmp.path().to_path_buf(), caps);
    cfg.min_blocks = 2;
    cfg.coalesce_window = Duration::from_millis(20);
    let builder = SuperJitBuilder::spawn(engine.clone(), cfg, None).unwrap();

    // Epoch 1: arrive 2 fragments (f0 + f1) of fn 0x60000.
    assert!(builder.record_fragment_or_block(h0, &f0_wasm));
    assert!(builder.record_fragment_or_block(h1, &f1_wasm));
    let pack_e1 = builder
        .flush_and_wait(Duration::from_secs(15))
        .expect("Epoch 1 pack must build");
    assert_eq!(builder.generation(), 1);
    assert_eq!(pack_e1.member_count(), 2);
    assert_eq!(pack_e1.manifest.stats.functions_stitched, 1);
    assert_eq!(pack_e1.manifest.stats.fragments_reassembled, 2);
    assert_eq!(pack_e1.manifest.stats.intra_fn_hops_eliminated, 1);

    let st_e1 = builder.stats();
    assert_eq!(st_e1.coalesce_epochs, 1);
    assert_eq!(st_e1.functions_stitched, 1);
    assert_eq!(st_e1.fragments_reassembled, 2);
    let rec_e1 = builder.fn_group_snapshot(fn_pc).unwrap();
    assert_eq!(rec_e1.fragment_hashes.len(), 2);
    assert_eq!(rec_e1.epoch_version, 1);
    assert!(!rec_e1.complete, "0x60080 exit is still unresolved in Epoch 1");

    // Epoch 2: a SINGLE 3rd fragment (f2 at 0x60080) arrives later!
    // Even though `1 < min_blocks (2)`, FnCoalesceRegistry detects group growth & completion
    // and AUTOMATICALLY triggers Epoch 2 re-stitching!
    assert!(builder.record_fragment_or_block(h2, &f2_wasm));
    let deadline = Instant::now() + Duration::from_secs(15);
    while builder.generation() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        builder.generation() >= 2,
        "Epoch 2 must auto-trigger when a known fn group gains its 3rd fragment"
    );
    let pack_e2 = builder.latest_pack().unwrap();
    assert_eq!(pack_e2.member_count(), 3);
    assert_eq!(pack_e2.manifest.stats.fn_groups_detected, 1);
    assert_eq!(pack_e2.manifest.stats.functions_stitched, 1);
    assert_eq!(pack_e2.manifest.stats.fragments_reassembled, 3);
    assert_eq!(pack_e2.manifest.stats.intra_fn_hops_eliminated, 2);

    let st_e2 = builder.stats();
    assert_eq!(st_e2.coalesce_epochs, 2);
    assert_eq!(st_e2.fragments_reassembled, 3);
    assert_eq!(st_e2.intra_fn_hops_eliminated, 2);
    let rec_e2 = builder.fn_group_snapshot(fn_pc).unwrap();
    assert_eq!(rec_e2.fragment_hashes.len(), 3);
    assert_eq!(rec_e2.epoch_version, 2);
    assert!(rec_e2.complete);

    // Execute live on the upgraded Epoch 2 pack!
    let shared_mem = SharedMemory::new(&engine, WtMemType::shared(1, 16).unwrap()).unwrap();
    let mut store = Store::new(&engine, ());
    let table = Table::new(
        &mut store,
        WtTableType::new(wasmtime::RefType::FUNCREF, 16, None).unwrap(),
        Ref::Func(None),
    )
    .unwrap();
    let mut rt = SuperJitRuntime::instantiate(
        &mut store,
        &pack_e2,
        Some(MemoryImport::Shared(shared_mem.clone())),
        None,
        Some(table),
    )
    .unwrap();
    let f0 = rt
        .install_member_in_slot(&mut store, &table, 1, &h0)
        .unwrap()
        .unwrap();
    let _ = rt
        .install_member_in_slot(&mut store, &table, 2, &h1)
        .unwrap()
        .unwrap();
    let _ = rt
        .install_member_in_slot(&mut store, &table, 3, &h2)
        .unwrap()
        .unwrap();

    write_shared_u64(&shared_mem, 0, 5);
    write_shared_u64(&shared_mem, 512, 2u64 << 48);
    write_shared_u64(&shared_mem, 520, 3u64 << 48);
    let res = f0
        .typed::<(i64, i64, i64, i64), i64>(&store)
        .unwrap()
        .call(&mut store, (0, 0, 0, 1))
        .unwrap();
    assert_eq!(res, 52);
    assert_eq!(read_shared_u64(&shared_mem, 0), 52);
}

#[test]
fn test_over_budget_fn_splits_hot_core_and_cold_outlined_live() {
    // 5 fragments of 350 insns each (1750 > default 1000 insn budget):
    // Hot-Core stitches Frag 0 + Frag 1 (700 <= 1000);
    // Cold-Outlined keeps Frag 2, 3, 4 as individual helpers linked via guarded direct `return_call`.
    let fn_pc = 0x8_0000;
    let specs = [
        (0x8_0000u64, Some(0x8_0100), Some(512u64), 1i64, 0u8),
        (0x8_0100, Some(0x8_0200), Some(520), 2, 0),
        (0x8_0200, Some(0x8_0300), Some(528), 4, 0),
        (0x8_0300, Some(0x8_0400), Some(536), 8, 0),
        (0x8_0400, None, None, 16, FN_FLAG_COLD_OUTLINE),
    ];
    let mut inputs = Vec::new();
    let mut hashes = Vec::new();
    for (i, &(pc, next_pc, xfer_off, delta, flags)) in specs.iter().enumerate() {
        let bytes = build_fn_fragment_module(
            fn_pc,
            pc,
            next_pc,
            xfer_off,
            RegOp::Add(delta),
            350,
            flags,
            false,
            true,
        );
        hashes.push(sha256_raw(&bytes));
        inputs.push(InputModule::from_bytes(bytes, i));
    }

    let opts = SuperLinkOptions::default(); // max_merged_fn_insns = 1000
    let out = link_super_module(&inputs, &opts).unwrap();
    assert_eq!(out.stats.fn_groups_detected, 1);
    assert_eq!(out.stats.functions_stitched, 1);
    assert_eq!(
        out.stats.fragments_reassembled, 2,
        "Hot-Core must stop at 2*350=700 <= 1000 insns"
    );
    assert_eq!(
        out.stats.hot_cold_outlined_fns, 3,
        "Remaining 3 fragments must be cold-outlined"
    );
    assert_eq!(out.stats.intra_fn_hops_eliminated, 1);
    assert!(out.stats.direct_call_guards >= 4);
    assert!(count_branch_hints(&out.super_wasm).is_ok());

    // Execute live end-to-end across Hot-Core (0->1) + Cold-Outlined (2->3->4)!
    let engine = test_nanocell_engine(false);
    let tmp = tempfile::tempdir().unwrap();
    let (pack, _) =
        SuperJitPack::build_and_save(tmp.path(), &engine, 0x8001, &inputs, &opts).unwrap();

    let shared_mem = SharedMemory::new(&engine, WtMemType::shared(1, 16).unwrap()).unwrap();
    let mut store = Store::new(&engine, ());
    let table = Table::new(
        &mut store,
        WtTableType::new(wasmtime::RefType::FUNCREF, 16, None).unwrap(),
        Ref::Func(None),
    )
    .unwrap();
    let mut rt = SuperJitRuntime::instantiate(
        &mut store,
        &pack,
        Some(MemoryImport::Shared(shared_mem.clone())),
        None,
        Some(table),
    )
    .unwrap();

    let mut fns = Vec::new();
    for (i, h) in hashes.iter().enumerate() {
        let slot = (i + 1) as u32;
        fns.push(
            rt.install_member_in_slot(&mut store, &table, slot, h)
                .unwrap()
                .unwrap(),
        );
    }
    write_shared_u64(&shared_mem, 512, 2u64 << 48);
    write_shared_u64(&shared_mem, 520, 3u64 << 48);
    write_shared_u64(&shared_mem, 528, 4u64 << 48);
    write_shared_u64(&shared_mem, 536, 5u64 << 48);
    write_shared_u64(&shared_mem, 0, 1);

    let f0_typed = fns[0].typed::<(i64, i64, i64, i64), i64>(&store).unwrap();
    // 1 + 1 + 2 + 4 + 8 + 16 = 32
    assert_eq!(f0_typed.call(&mut store, (0, 0, 0, 1)).unwrap(), 32);
    assert_eq!(read_shared_u64(&shared_mem, 0), 32);

    // Verify SMC invalidation on Cold-Outlined helper slot 3 (Frag 2)!
    let smc_cold = Func::wrap(
        &mut store,
        |_: i64, _: i64, _: i64, _: i64| -> i64 { 0xC01D },
    );
    table.set(&mut store, 3, Ref::Func(Some(smc_cold))).unwrap();
    assert!(rt.clear_slot(&mut store, 3));
    write_shared_u64(&shared_mem, 0, 1);
    assert_eq!(f0_typed.call(&mut store, (0, 0, 0, 1)).unwrap(), 0xC01D);
    // Frag 0 (+1) + Frag 1 (+2) = 4 must have been flushed before Hot-Core -> Cold fallback!
    assert_eq!(read_shared_u64(&shared_mem, 0), 4);

    // Also check `max_fragments_per_fn` and `max_merged_fn_bytes` enforcement.
    let tight_opts = SuperLinkOptions {
        merge_budget: SuperMergeBudget {
            max_merged_fn_bytes: 1024 * 1024,
            max_merged_fn_insns: 100_000,
            max_fragments_per_fn: 3,
        },
        ..Default::default()
    };
    let out_tight = link_super_module(&inputs, &tight_opts).unwrap();
    assert_eq!(out_tight.stats.fragments_reassembled, 3);
    assert_eq!(out_tight.stats.hot_cold_outlined_fns, 2);

    let byte_opts = SuperLinkOptions {
        merge_budget: SuperMergeBudget {
            max_merged_fn_bytes: 1, // Forces every fragment over byte budget!
            max_merged_fn_insns: 100_000,
            max_fragments_per_fn: 32,
        },
        ..Default::default()
    };
    let out_byte = link_super_module(&inputs, &byte_opts).unwrap();
    assert_eq!(out_byte.stats.functions_stitched, 0);
    assert_eq!(out_byte.stats.hot_cold_outlined_fns, 5);
}

#[test]
fn test_unified_offline_aot_and_online_jit_merge_live() {
    // Build a multi-export Offline Whole-ELF AOT Wasm module with:
    // - `env.memory` (SharedMemory, mem 0), `env.guest_va` (mem 1), `env.table` (table 0)
    // - exported mutable globals `g_seg_valid = 1` (i32) and `g_elf_base = 0` (i64)
    // - exported functions `aot_add_and_store(i64, i64) -> i64` and `aot_mul(i64, i64) -> i64`
    let aot_wasm = {
        let mut types = TypeSection::new();
        types
            .ty()
            .function([ValType::I64, ValType::I64], [ValType::I64]);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(MemoryType {
                minimum: 1,
                maximum: Some(16),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        imports.import(
            "env",
            "guest_va",
            EntityType::Memory(MemoryType {
                minimum: 1,
                maximum: Some(65536),
                memory64: false,
                shared: false,
                page_size_log2: None,
            }),
        );
        imports.import(
            "env",
            "table",
            EntityType::Table(TableType {
                element_type: RefType::FUNCREF,
                minimum: 0,
                maximum: None,
                table64: false,
                shared: false,
            }),
        );

        let mut funcs = FunctionSection::new();
        funcs.function(0); // aot_add_and_store
        funcs.function(0); // aot_mul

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

        let mut exports = ExportSection::new();
        exports.export("aot_add_and_store", ExportKind::Func, 0);
        exports.export("aot_mul", ExportKind::Func, 1);
        exports.export("g_seg_valid", ExportKind::Global, 0);
        exports.export("g_elf_base", ExportKind::Global, 1);

        // func 0: computes `a + b + guest_va[8]`, stores into `env.memory[0]` (`cpu.x[0]`), returns it.
        let mut f0 = Function::new([(1, ValType::I64)]);
        f0.instruction(&Instruction::LocalGet(0));
        f0.instruction(&Instruction::LocalGet(1));
        f0.instruction(&Instruction::I64Add);
        f0.instruction(&Instruction::I32Const(8));
        f0.instruction(&Instruction::I64Load(MemArg {
            offset: 0,
            align: 3,
            target: EncMemArgTarget::Memory(1),
            ordering: None,
        }));
        f0.instruction(&Instruction::I64Add);
        f0.instruction(&Instruction::LocalTee(2));
        f0.instruction(&Instruction::Drop);
        f0.instruction(&Instruction::I32Const(0));
        f0.instruction(&Instruction::LocalGet(2));
        f0.instruction(&Instruction::I64Store(MemArg {
            offset: 0,
            align: 3,
            target: EncMemArgTarget::Memory(0),
            ordering: None,
        }));
        f0.instruction(&Instruction::LocalGet(2));
        f0.instruction(&Instruction::End);

        // func 1: returns `a * b` (if `g_seg_valid != 0`, else -1).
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

        let mut m = EncModule::new();
        m.section(&types);
        m.section(&imports);
        m.section(&funcs);
        m.section(&globals);
        m.section(&exports);
        m.section(&code);
        m.finish()
    };

    // Two online JIT fragments (same fn_entry_pc) that also import `env.guest_va`!
    let fn_pc = 0x9_0000;
    let jit0 = build_fn_fragment_module(
        fn_pc,
        0x9_0000,
        Some(0x9_0040),
        Some(512),
        RegOp::Add(10),
        18,
        0,
        true,
        true,
    );
    let jit1 = build_fn_fragment_module(
        fn_pc,
        0x9_0040,
        None,
        None,
        RegOp::Mul(3),
        22,
        0,
        true,
        true,
    );
    let h_jit0 = sha256_raw(&jit0);
    let h_jit1 = sha256_raw(&jit1);

    let engine = test_nanocell_engine(true);
    let tmp = tempfile::tempdir().unwrap();
    let caps = 0x9001u32;

    let mut cfg = SuperJitBuilderConfig::new(tmp.path().to_path_buf(), caps);
    cfg.min_blocks = 3;
    cfg.coalesce_window = Duration::from_millis(20);
    let builder = SuperJitBuilder::spawn(engine.clone(), cfg, None).unwrap();

    // Seed the offline Whole-ELF AOT module + record the 2 online JIT fragments!
    assert!(builder.seed_aot_wasm(&aot_wasm));
    assert!(builder.record_fragment_or_block(h_jit0, &jit0));
    assert!(builder.record_fragment_or_block(h_jit1, &jit1));

    let pack = builder
        .flush_and_wait(Duration::from_secs(15))
        .expect("unified AOT+JIT .super.cwasm must build");
    assert_eq!(pack.member_count(), 3);
    assert_eq!(pack.manifest.stats.aot_seeded_modules, 1);
    assert_eq!(pack.manifest.stats.functions_stitched, 1);
    assert_eq!(pack.manifest.stats.fragments_reassembled, 2);
    assert!(pack.manifest.is_shared_memory);
    assert!(pack.manifest.has_guest_va);
    assert!(pack.manifest.has_table);
    assert_eq!(builder.stats().aot_seeded_modules, 1);

    // Reload from disk via zero-copy mmap + SHA-256 verification!
    let reloaded = SuperJitPack::load_by_key(tmp.path(), &engine, caps, &pack.pack_key, true)
        .unwrap()
        .expect("unified AOT+JIT pack must reload cleanly from disk");

    // Instantiate ONCE: one VMContext, one SharedMemory, one guest_va, one table!
    let shared_mem = SharedMemory::new(&engine, WtMemType::shared(1, 16).unwrap()).unwrap();
    let mut store = Store::new(&engine, ());
    let guest_va = Memory::new(&mut store, WtMemType::new(1, Some(65536)).unwrap()).unwrap();
    let table = Table::new(
        &mut store,
        WtTableType::new(wasmtime::RefType::FUNCREF, 16, None).unwrap(),
        Ref::Func(None),
    )
    .unwrap();

    // Seed `guest_va[8..16] = 2`.
    guest_va.data_mut(&mut store)[8..16].copy_from_slice(&2u64.to_le_bytes());

    let mut rt = SuperJitRuntime::instantiate(
        &mut store,
        &reloaded,
        Some(MemoryImport::Shared(shared_mem.clone())),
        Some(MemoryImport::Unshared(guest_va)),
        Some(table),
    )
    .unwrap();

    // Verify AOT exported globals work inside the unified instance.
    let g_valid = rt.lookup_aot_global("g_seg_valid").expect("g_seg_valid");
    let g_base = rt.lookup_aot_global("g_elf_base").expect("g_elf_base");
    assert_eq!(g_valid.get(&mut store).unwrap_i32(), 1);
    g_base.set(&mut store, Val::I64(0x7f00_0000)).unwrap();
    assert_eq!(g_base.get(&mut store).unwrap_i64(), 0x7f00_0000);

    // 1. Execute offline AOT `aot_mul(6, 7) == 42`.
    let aot_mul = rt
        .lookup_aot_func("aot_mul")
        .expect("aot_mul")
        .typed::<(i64, i64), i64>(&store)
        .unwrap();
    assert_eq!(aot_mul.call(&mut store, (6, 7)).unwrap(), 42);

    // 2. Execute offline AOT `aot_add_and_store(1, 2)`:
    //    computes 1 + 2 + guest_va[8] (2) = 5 and writes `cpu.x[0] = 5` into SharedMemory!
    let aot_add = rt
        .lookup_aot_func("aot_add_and_store")
        .expect("aot_add_and_store")
        .typed::<(i64, i64), i64>(&store)
        .unwrap();
    assert_eq!(aot_add.call(&mut store, (1, 2)).unwrap(), 5);
    assert_eq!(read_shared_u64(&shared_mem, 0), 5);

    // 3. Immediately invoke the online stitched JIT function in the SAME Instance:
    //    reads `cpu.x[0] = 5` produced by AOT -> +10 (15) -> *3 (45)!
    let f_jit0 = rt
        .install_member_in_slot(&mut store, &table, 1, &h_jit0)
        .unwrap()
        .unwrap();
    let _ = rt
        .install_member_in_slot(&mut store, &table, 2, &h_jit1)
        .unwrap()
        .unwrap();
    write_shared_u64(&shared_mem, 512, 2u64 << 48);

    let jit_res = f_jit0
        .typed::<(i64, i64, i64, i64), i64>(&store)
        .unwrap()
        .call(&mut store, (0, 0, 0, 1))
        .unwrap();
    assert_eq!(jit_res, 45);
    assert_eq!(read_shared_u64(&shared_mem, 0), 45);

    // 4. Invalidate AOT witness global `g_seg_valid = 0` -> `aot_mul` returns -1!
    g_valid.set(&mut store, Val::I32(0)).unwrap();
    assert_eq!(aot_mul.call(&mut store, (6, 7)).unwrap(), -1);
}

#[test]
fn test_tier_aware_cache_budgets_file_backed_loading_and_soft_pressure_lru_eviction() {
    use crate::wasm_os::mem_pressure::{
        CoordinatorConfig, LimitSource, MIB, MemoryProbe, MemoryProbeSnapshot,
    };
    use std::sync::atomic::AtomicU64;

    struct TestProbe {
        limit: AtomicU64,
        usage: AtomicU64,
    }
    impl MemoryProbe for TestProbe {
        fn sample(&self) -> MemoryProbeSnapshot {
            let limit_bytes = self.limit.load(Ordering::SeqCst);
            let usage_bytes = self.usage.load(Ordering::SeqCst);
            MemoryProbeSnapshot {
                limit_bytes,
                usage_bytes,
                resident_bytes: usage_bytes,
                phys_footprint_bytes: usage_bytes,
                host_total_bytes: limit_bytes,
                host_available_bytes: limit_bytes.saturating_sub(usage_bytes),
                source: LimitSource::CgroupV2Max,
            }
        }
    }

    // 1. Verify exact tier budgets (`Tiny256 <= 16 MiB`, `Tight512 <= 32 MiB`).
    let tmp = tempfile::tempdir().unwrap();
    let cfg_tiny = SuperJitBuilderConfig::for_tier(
        tmp.path().to_path_buf(),
        0x9001,
        ContainerMemoryTier::Tiny256,
    );
    assert_eq!(cfg_tiny.max_cache_bytes, 16 * 1024 * 1024);
    assert!(cfg_tiny.max_blocks <= 128);

    let cfg_tight = SuperJitBuilderConfig::for_tier(
        tmp.path().to_path_buf(),
        0x9001,
        ContainerMemoryTier::Tight512,
    );
    assert_eq!(cfg_tight.max_cache_bytes, 32 * 1024 * 1024);
    assert!(cfg_tight.max_blocks <= 256);

    let cfg_large = SuperJitBuilderConfig::for_tier(
        tmp.path().to_path_buf(),
        0x9001,
        ContainerMemoryTier::Large,
    );
    assert_eq!(cfg_large.max_cache_bytes, 128 * 1024 * 1024);

    // 2. Build a file-backed `.super.cwasm` under a 256 MiB coordinator and verify
    //    automatic Stage 2 (`STAGE_HOST_CACHES`) LRU eviction at `PressureLevel::Soft (70%)`!
    let probe = Arc::new(TestProbe {
        limit: AtomicU64::new(256 * MIB),
        usage: AtomicU64::new(128 * MIB), // 50% Normal
    });
    let coord = MemoryPressureCoordinator::new(
        Arc::clone(&probe) as Arc<dyn MemoryProbe>,
        CoordinatorConfig {
            min_refresh_interval: Duration::ZERO,
            ..CoordinatorConfig::default()
        },
    );
    let engine = test_nanocell_engine(false);
    let caps = 0x9002;
    let mut cfg = SuperJitBuilderConfig::for_coordinator(
        tmp.path().to_path_buf(),
        caps,
        Arc::clone(&coord),
    );
    assert_eq!(cfg.max_cache_bytes, 16 * 1024 * 1024);
    cfg.min_blocks = 2;
    cfg.coalesce_window = Duration::from_millis(5);

    let builder = SuperJitBuilder::spawn(engine.clone(), cfg, None).unwrap();
    assert_eq!(builder.cache_budget_bytes(), 16 * 1024 * 1024);

    let mk_block = |pc: u64, next: Option<u64>, ret: i64| {
        let exits: Vec<u64> = next.into_iter().collect();
        build_synthetic_module(SyntheticOpts {
            own_pc: Some(pc),
            exit_targets: &exits,
            return_val: ret,
            shared_mem0: true,
            with_guest_va: false,
            with_table: true,
            table_before_mem: false,
            with_branch_hint: false,
            with_atomic_ops: false,
        })
    };
    let b0 = mk_block(0x5000, Some(0x5010), 1);
    let b1 = mk_block(0x5010, None, 2);
    assert!(builder.record_wasm(&b0));
    assert!(builder.record_wasm(&b1));

    let pack = builder
        .flush_and_wait(Duration::from_secs(10))
        .expect("file-backed super pack should build");
    assert!(pack.is_file_backed(), "super pack must be backed by disk .cwasm");
    assert!(pack.cwasm_bytes() > 0);
    assert!(builder.cached_bytes() > 0);
    assert!(builder.cached_bytes() <= builder.cache_budget_bytes());
    assert_eq!(builder.stats().file_backed_loads, 1);
    drop(pack);

    // Trigger PressureLevel::Soft (>= 70%: 185 MiB / 256 MiB = 72.3%)!
    probe.usage.store(185 * MIB, Ordering::SeqCst);
    let report = coord.reconcile_now();
    assert_eq!(report.level_before, PressureLevel::Soft);
    assert!(
        report.reclaimed_bytes > 0,
        "SuperJitBuilder Stage 2 shedder must reclaim LRU bytes at PressureLevel::Soft"
    );
    let stats_after = builder.stats();
    assert!(stats_after.lru_evictions > 0);
    assert!(stats_after.lru_evicted_bytes > 0);
    assert_eq!(builder.cached_bytes(), 0);
    assert!(builder.latest_pack().is_none());

    // 3. Enforce hard byte-budget cap with strict LRU eviction when recording blocks.
    let mut tiny_cap_cfg = SuperJitBuilderConfig::for_tier(
        tmp.path().to_path_buf(),
        0x9003,
        ContainerMemoryTier::Tiny256,
    );
    tiny_cap_cfg.min_blocks = 100; // keep accumulated in RAM without triggering background build
    tiny_cap_cfg.max_cache_bytes = b0.len() + b1.len() + 16;
    let capped_builder = SuperJitBuilder::spawn(engine, tiny_cap_cfg, None).unwrap();
    let b2 = mk_block(0x5020, None, 3);
    assert!(capped_builder.record_wasm(&b0));
    assert!(capped_builder.record_wasm(&b1));
    // Touch b0 so b1 becomes LRU, then insert b2 which exceeds the tiny cap -> b1 evicted!
    assert!(!capped_builder.record_wasm(&b0));
    assert!(capped_builder.record_wasm(&b2));
    assert!(capped_builder.cached_bytes() <= capped_builder.cache_budget_bytes());
    assert!(capped_builder.stats().lru_evictions >= 1);
}
