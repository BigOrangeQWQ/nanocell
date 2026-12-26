use super::*;

// ---------------------------------------------------------------------------
// Live Host Capability Probes (`kw_host_jit_caps`)
// ---------------------------------------------------------------------------

pub(super) fn push_uleb(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

pub(super) fn push_sleb_i32(out: &mut Vec<u8>, mut v: i32) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        } else {
            out.push(byte | 0x80);
        }
    }
}

pub(super) fn new_probe_store(engine: &Engine) -> Store<()> {
    let mut store = Store::new(engine, ());
    store.set_epoch_deadline(u64::MAX);
    store
}

pub(super) fn probe_simd(engine: &Engine) -> bool {
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&[0x01, 0x01, 0x7b]);
    body.extend_from_slice(&[0x42, 0x03, 0xfd, 0x12]);
    body.extend_from_slice(&[0x42, 0x04, 0xfd, 0x12]);
    body.extend_from_slice(&[0xfd, 0xce, 0x01]);
    body.extend_from_slice(&[0x41, 0x01, 0xfd, 0xcb, 0x01]);
    body.extend_from_slice(&[0x21, 0x00]);
    body.extend_from_slice(&[0x41, 0x00, 0x20, 0x00, 0xfd, 0x0b, 0x04, 0x00]);
    body.extend_from_slice(&[0x41, 0x00, 0xfd, 0x00, 0x04, 0x00]);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0xfd, 0x0e, 0x1a]);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0xfd, 0x0d]);
    body.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    body.push(0x1a);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0xfd, 0x52, 0x1a]);
    body.extend_from_slice(&[0x20, 0x00, 0xfd, 0x62, 0x1a]);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0xfd, 0xbc, 0x01, 0x1a]);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0xfd, 0xe4, 0x01, 0x1a]);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0xfd, 0xf2, 0x01, 0x1a]);
    body.extend_from_slice(&[0xfd, 0x1d, 0x00, 0x0b]);

    let mut wasm = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7e,
        0x03, 0x02, 0x01, 0x00,
        0x05, 0x03, 0x01, 0x00, 0x01,
        0x07, 0x05, 0x01, 0x01, b'f', 0x00, 0x00,
    ];
    let mut code = Vec::new();
    code.push(0x01);
    push_uleb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    wasm.push(0x0a);
    push_uleb(&mut wasm, code.len() as u32);
    wasm.extend_from_slice(&code);

    let Ok(module) = Module::new(engine, &wasm) else {
        return false;
    };
    let mut store = new_probe_store(engine);
    let Ok(inst) = Instance::new(&mut store, &module, &[]) else {
        return false;
    };
    inst.get_typed_func::<(), i64>(&mut store, "f")
        .and_then(|f| f.call(&mut store, ()))
        .ok()
        == Some(14)
}

pub(super) fn probe_fma(engine: &Engine) -> bool {
    fn fma_body(valtype: u8, op: u8) -> Vec<u8> {
        let (splat, lane) = if valtype == 0x7c {
            (0x14u8, 0x21u8)
        } else {
            (0x13u8, 0x1fu8)
        };
        let b = [
            0x00, 0x20, 0x00, 0xfd, splat, 0x20, 0x01, 0xfd, splat, 0x20, 0x02, 0xfd, splat, 0xfd,
            op, 0x02, 0xfd, lane, 0x00, 0x0b,
        ];
        let mut out = Vec::with_capacity(1 + b.len());
        out.push(b.len() as u8);
        out.extend_from_slice(&b);
        out
    }

    let mut wasm = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x0f, 0x02, 0x60, 0x03, 0x7c, 0x7c, 0x7c, 0x01, 0x7c, 0x60, 0x03, 0x7d, 0x7d, 0x7d,
        0x01, 0x7d,
        0x03, 0x05, 0x04, 0x00, 0x00, 0x01, 0x01,
        0x07, 0x11, 0x04, 0x01, b'a', 0x00, 0x00, 0x01, b'b', 0x00, 0x01, 0x01, b'c', 0x00, 0x02,
        0x01, b'd', 0x00, 0x03,
        0x0a, 0x55, 0x04,
    ];
    wasm.extend_from_slice(&fma_body(0x7c, 0x87));
    wasm.extend_from_slice(&fma_body(0x7c, 0x88));
    wasm.extend_from_slice(&fma_body(0x7d, 0x85));
    wasm.extend_from_slice(&fma_body(0x7d, 0x86));

    let Ok(module) = Module::new(engine, &wasm) else {
        return false;
    };
    let mut store = new_probe_store(engine);
    let Ok(inst) = Instance::new(&mut store, &module, &[]) else {
        return false;
    };
    let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
        inst.get_typed_func::<(f64, f64, f64), f64>(&mut store, "a"),
        inst.get_typed_func::<(f64, f64, f64), f64>(&mut store, "b"),
        inst.get_typed_func::<(f32, f32, f32), f32>(&mut store, "c"),
        inst.get_typed_func::<(f32, f32, f32), f32>(&mut store, "d"),
    ) else {
        return false;
    };
    let x: f64 = 1.0 + 2.0_f64.powi(-27);
    let y: f64 = 1.0 + 2.0_f64.powi(-26);
    let fx: f32 = 1.0 + 2.0_f32.powi(-12);
    let fy: f32 = 1.0 + 2.0_f32.powi(-11);
    let want_f64 = 2.0_f64.powi(-54);
    let want_f32 = 2.0_f32.powi(-24);

    a.call(&mut store, (x, x, -y)).ok() == Some(want_f64)
        && b.call(&mut store, (x, x, y)).ok() == Some(-want_f64)
        && c.call(&mut store, (fx, fx, -fy)).ok() == Some(want_f32)
        && d.call(&mut store, (fx, fx, fy)).ok() == Some(-want_f32)
}

pub(super) fn probe_sdot(engine: &Engine) -> bool {
    let a_bytes: [u8; 16] = [
        (-128i8) as u8, (-128i8) as u8, (-128i8) as u8, (-128i8) as u8,
        (-1i8) as u8, 127u8, (-128i8) as u8, 3u8,
        (-128i8) as u8, (-128i8) as u8, (-128i8) as u8, (-128i8) as u8,
        127u8, 127u8, 127u8, 127u8,
    ];
    let b_bytes: [u8; 16] = [
        (-128i8) as u8, (-128i8) as u8, (-128i8) as u8, (-128i8) as u8,
        (-2i8) as u8, (-3i8) as u8, 5u8, (-7i8) as u8,
        127u8, 127u8, 127u8, 127u8,
        (-128i8) as u8, (-128i8) as u8, (-128i8) as u8, (-128i8) as u8,
    ];
    let mut c_bytes = [0u8; 16];
    c_bytes[0..4].copy_from_slice(&1i32.to_le_bytes());
    c_bytes[4..8].copy_from_slice(&100i32.to_le_bytes());
    c_bytes[8..12].copy_from_slice(&0i32.to_le_bytes());
    c_bytes[12..16].copy_from_slice(&(-500i32).to_le_bytes());

    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&[0x01, 0x01, 0x7b]);
    body.extend_from_slice(&[0xfd, 0x0c]);
    body.extend_from_slice(&a_bytes);
    body.extend_from_slice(&[0xfd, 0x0c]);
    body.extend_from_slice(&b_bytes);
    body.extend_from_slice(&[0xfd, 0x0c]);
    body.extend_from_slice(&c_bytes);
    body.extend_from_slice(&[0xfd, 0x93, 0x02]);
    body.extend_from_slice(&[0x21, 0x00]);
    let expected: [i32; 4] = [65537, -940, -65024, -65524];
    for (lane, &want) in expected.iter().enumerate() {
        body.extend_from_slice(&[0x20, 0x00, 0xfd, 0x1b, lane as u8]);
        body.push(0x41);
        push_sleb_i32(&mut body, want);
        body.push(0x46);
        if lane > 0 {
            body.push(0x71);
        }
    }
    body.push(0x0b);

    let mut wasm = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00,
        0x07, 0x05, 0x01, 0x01, b'f', 0x00, 0x00,
    ];
    let mut code = Vec::new();
    code.push(0x01);
    push_uleb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    wasm.push(0x0a);
    push_uleb(&mut wasm, code.len() as u32);
    wasm.extend_from_slice(&code);

    let Ok(module) = Module::new(engine, &wasm) else {
        return false;
    };
    let mut store = new_probe_store(engine);
    let Ok(inst) = Instance::new(&mut store, &module, &[]) else {
        return false;
    };
    inst.get_typed_func::<(), i32>(&mut store, "f")
        .and_then(|f| f.call(&mut store, ()))
        .ok()
        == Some(1)
}

pub(super) fn probe_tail(engine: &Engine) -> bool {
    const TAIL_PROBE: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
        0x03, 0x04, 0x03, 0x00, 0x00, 0x00,
        0x04, 0x05, 0x01, 0x70, 0x01, 0x01, 0x01,
        0x07, 0x05, 0x01, 0x01, b'f', 0x00, 0x02,
        0x09, 0x07, 0x01, 0x00, 0x41, 0x00, 0x0b, 0x01, 0x01,
        0x0a, 0x1a, 0x03,
        0x07, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0b,
        0x06, 0x00, 0x20, 0x00, 0x12, 0x00, 0x0b,
        0x09, 0x00, 0x20, 0x00, 0x41, 0x00, 0x13, 0x00, 0x00, 0x0b,
    ];
    let Ok(module) = Module::new(engine, TAIL_PROBE) else {
        return false;
    };
    let mut store = new_probe_store(engine);
    let Ok(inst) = Instance::new(&mut store, &module, &[]) else {
        return false;
    };
    inst.get_typed_func::<i32, i32>(&mut store, "f")
        .and_then(|f| f.call(&mut store, 41))
        .ok()
        == Some(42)
}

pub(super) fn probe_wide_mul(engine: &Engine) -> bool {
    const WIDE_MUL_PROBE: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
        0x03, 0x02, 0x01, 0x00,
        0x07, 0x05, 0x01, 0x01, b'f', 0x00, 0x00,
        0x0a, 0x14, 0x01, 0x12, 0x00,
        0x42, 0x00, 0x42, 0x00, 0xfc, 0x15, 0x1a, 0x1a,
        0x42, 0x00, 0x42, 0x00, 0xfc, 0x16, 0x1a, 0x1a, 0x0b,
    ];
    let Ok(module) = Module::new(engine, WIDE_MUL_PROBE) else {
        return false;
    };
    let mut store = new_probe_store(engine);
    let Ok(inst) = Instance::new(&mut store, &module, &[]) else {
        return false;
    };
    inst.get_typed_func::<(), ()>(&mut store, "f")
        .and_then(|f| f.call(&mut store, ()))
        .is_ok()
}

/// Probe and cache dynamic Wasm feature capabilities supported by `vm::shared_engine()`.
pub(super) fn probed_shared_engine_caps() -> i32 {
    static CAPS: OnceLock<i32> = OnceLock::new();
    *CAPS.get_or_init(|| {
        let Ok(engine) = crate::wasm_os::vm::shared_engine() else {
            return CAP_SIMD;
        };
        let mut bits = CAP_RELOCATABLE;
        if probe_simd(&engine) {
            bits |= CAP_SIMD;
            if probe_fma(&engine) {
                bits |= CAP_FMA;
            }
            if probe_sdot(&engine) {
                bits |= CAP_SDOT;
            }
        }
        if probe_tail(&engine) {
            bits |= CAP_TAIL | CAP_V2 | CAP_CHAIN;
        }
        if probe_wide_mul(&engine) {
            bits |= CAP_WIDE_MUL;
        }
        bits
    })
}

pub(super) fn compile_tier0(engine: &Engine, wasm_bytes: &[u8]) -> Result<(Module, JitTier)> {
    if let Ok(tier0) = tier0_jit_engine()
        && let Ok(precompiled) = tier0.precompile_module(wasm_bytes)
        // SAFETY: `precompiled` was just produced in-process by `tier0_jit_engine()`.
        // Wasmtime's `Module::deserialize` validates compatibility with `engine` before loading.
        && let Ok(module) = unsafe { Module::deserialize(engine, &precompiled) }
    {
        return Ok((module, JitTier::Tier0));
    }
    // Fallback for custom engines whose configuration differs from `shared_engine()`.
    let module = Module::new(engine, wasm_bytes)?;
    Ok((module, JitTier::Tier1))
}

