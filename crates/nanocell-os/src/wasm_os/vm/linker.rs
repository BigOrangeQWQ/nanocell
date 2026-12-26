// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! Wasmtime host import linker wiring for `unkernel` VM instances.

use super::*;

/// Return a cloned base [`Linker<TaskStore>`] pre-populated with all stateless host functions
/// for `engine`, cached across VM starts and warm-boot snapshot restores.
///
/// Note: `"env"."memory"` (`SharedMemory`) is unique per VM instance and is bound into the
/// cloned linker by [`build_linker`] before creating the per-VM [`InstancePre`], ensuring
/// distinct VMs never share guest linear memory.
pub(super) fn cached_base_linker(engine: &Engine) -> Result<Linker<TaskStore>> {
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

pub(super) fn build_linker(vm: &Arc<VmState>, store: &Store<TaskStore>) -> Result<Linker<TaskStore>> {
    let mut linker = cached_base_linker(&vm.engine)?;
    // 1. Shared linear memory (per-VM; must never be shared across distinct VMs)
    linker.define(store, "env", "memory", vm.memory.clone())?;
    Ok(linker)
}

pub(super) fn build_base_linker(engine: &Engine) -> Result<Linker<TaskStore>> {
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
