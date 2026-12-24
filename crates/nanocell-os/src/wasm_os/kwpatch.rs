//! Parser for `unkernel.wasm` bundle custom sections, `KWP1` SMP kernel patches
//! (`unkernel.kernel.smp.kwpatch`), and mutable-global exporter for multi-instance
//! cooperative kernel task switching.

use std::collections::HashSet;

use sha2::{Digest, Sha256};
use wasm_encoder::reencode::{Reencode, RoundtripReencoder};
use wasm_encoder::{ExportKind, ExportSection, Module, RawSection};
use wasmparser::{ExternalKind, Parser, Payload, TypeRef};
use wasmtime::{Result, bail, format_err};

const MAX_MODULE_BYTES: usize = 128 << 20;
const MAX_RECORDS: usize = 1 << 20;
const BUNDLE_PREFIX: &str = "unkernel.";

fn end_at(start: usize, len: usize, end: usize) -> Result<usize> {
    start
        .checked_add(len)
        .filter(|&n| n <= end)
        .ok_or_else(|| format_err!("truncated kernel record"))
}

#[derive(Debug, Clone, Copy)]
struct Section {
    id: u8,
    start: usize,
    payload: usize,
    end: usize,
}

fn parse_sections(wasm: &[u8]) -> Result<Vec<Section>> {
    if wasm.len() > (256 << 20) || wasm.len() < 8 || &wasm[0..4] != b"\0asm" {
        bail!("invalid wasm header");
    }
    let mut p = 8usize;
    let mut out = Vec::new();
    while p < wasm.len() {
        let start = p;
        let id = *wasm.get(p).ok_or_else(|| format_err!("truncated section"))?;
        p += 1;
        let size = read_uleb_slice(wasm, &mut p)?;
        let end = p
            .checked_add(size)
            .ok_or_else(|| format_err!("section size overflow"))?;
        if end > wasm.len() {
            bail!("truncated wasm section {id}");
        }
        if out.len() >= 65_536 {
            bail!("too many wasm sections");
        }
        out.push(Section {
            id,
            start,
            payload: p,
            end,
        });
        p = end;
    }
    Ok(out)
}

fn read_uleb_slice(buf: &[u8], p: &mut usize) -> Result<usize> {
    Ok(usize::try_from(read_uleb_u64(buf, p)?)?)
}

fn read_uleb_u64(buf: &[u8], p: &mut usize) -> Result<u64> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*p).ok_or_else(|| format_err!("truncated uleb128"))?;
        *p += 1;
        if shift == 63 && b > 1 {
            bail!("uleb128 overflow");
        }
        v |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift >= 64 {
            bail!("uleb128 overflow");
        }
    }
    Ok(v)
}

fn read_sleb_i128(buf: &[u8], p: &mut usize) -> Result<i128> {
    let mut v = 0i128;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*p).ok_or_else(|| format_err!("truncated sleb128"))?;
        *p += 1;
        v |= i128::from(b & 0x7f) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if (b & 0x40) != 0 && shift < 128 {
                v |= !0i128 << shift;
            }
            break;
        }
        if shift >= 120 {
            bail!("sleb128 overflow");
        }
    }
    Ok(v)
}

fn write_uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn write_sleb(out: &mut Vec<u8>, mut v: i128) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        if done {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

fn parse_custom_name(wasm: &[u8], payload: usize, end: usize) -> Result<(&str, usize)> {
    let mut p = payload;
    let len = read_uleb_slice(wasm, &mut p)?;
    let name_end = end_at(p, len, end)?;
    let name = std::str::from_utf8(&wasm[p..name_end])
        .map_err(|_| format_err!("kernel bundle: invalid utf-8 custom section name"))?;
    Ok((name, name_end))
}

struct Reader<'a> {
    bytes: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, p: 0 }
    }

    fn uleb(&mut self) -> Result<u64> {
        read_uleb_u64(self.bytes, &mut self.p)
    }

    fn zig(&mut self) -> Result<i64> {
        let v = self.uleb()?;
        Ok(((v >> 1) as i64) ^ -((v & 1) as i64))
    }

    fn length(&mut self) -> Result<usize> {
        Ok(usize::try_from(self.uleb()?)?)
    }

    fn count(&mut self, width: usize) -> Result<usize> {
        let n = self.length()?;
        if n > MAX_RECORDS || n > (self.bytes.len().saturating_sub(self.p)) / width {
            bail!("invalid kernel record count");
        }
        Ok(n)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = end_at(self.p, n, self.bytes.len())?;
        let slice = &self.bytes[self.p..end];
        self.p = end;
        Ok(slice)
    }
}

struct Remap {
    funcs: Vec<i32>,
    globals: Vec<i32>,
    types: Vec<i32>,
    data: Vec<(i64, i64, i64)>,
}

fn decode_remap(r: &mut Reader<'_>) -> Result<Remap> {
    let mut read_map = || -> Result<Vec<i32>> {
        let n = r.count(1)?;
        let mut m = Vec::new();
        m.try_reserve_exact(n)?;
        let mut prev: i64 = -1;
        for _ in 0..n {
            let delta = r.zig()?;
            prev = (prev + 1)
                .checked_add(delta)
                .ok_or_else(|| format_err!("remap index overflow"))?;
            m.push(i32::try_from(prev)?);
        }
        Ok(m)
    };
    let funcs = read_map()?;
    let globals = read_map()?;
    let types = read_map()?;
    let nd = r.count(3)?;
    let mut data = Vec::new();
    data.try_reserve_exact(nd)?;
    let mut at: i64 = 0;
    for _ in 0..nd {
        at = at
            .checked_add(i64::try_from(r.uleb()?)?)
            .ok_or_else(|| format_err!("remap range overflow"))?;
        let start = at;
        at = at
            .checked_add(i64::try_from(r.uleb()?)?)
            .ok_or_else(|| format_err!("remap range overflow"))?;
        let end = at;
        let delta = r.zig()?;
        if start.checked_add(delta).is_none() || end.checked_add(delta).is_none() {
            bail!("remap delta overflow");
        }
        data.push((start, end, delta));
    }
    Ok(Remap {
        funcs,
        globals,
        types,
        data,
    })
}

fn map_data(data: &[(i64, i64, i64)], v: i64) -> i64 {
    let mut lo: isize = 0;
    let mut hi: isize = data.len() as isize - 1;
    while lo <= hi {
        let mid = ((lo + hi) >> 1) as usize;
        let (start, end, delta) = data[mid];
        if v < start {
            hi = mid as isize - 1;
        } else if v >= end {
            lo = mid as isize + 1;
        } else {
            return v + delta;
        }
    }
    v
}

#[derive(Clone, Copy)]
enum ImmKind {
    Func,
    Global,
    Type,
    BlockType,
    Offset,
    Const32,
    Const64,
}

fn walk_body<F>(w: &[u8], mut p: usize, end: usize, mut imm: F) -> Result<()>
where
    F: FnMut(ImmKind, i128, usize, usize),
{
    let w = &w[..end];
    let nl = read_uleb_slice(w, &mut p)?;
    for _ in 0..nl {
        let _ = read_uleb_slice(w, &mut p)?;
        p = end_at(p, 1, end)?;
    }
    while p < end {
        let op = w[p];
        p += 1;
        if op <= 1
            || op == 5
            || op == 11
            || op == 15
            || op == 26
            || op == 27
            || (69..=196).contains(&op)
            || op == 209
        {
            continue;
        }
        match op {
            2..=4 => {
                let b = *w
                    .get(p)
                    .ok_or_else(|| format_err!("truncated block type"))?;
                if b == 64 || (111..=127).contains(&b) {
                    p += 1;
                } else {
                    let s = p;
                    let v = read_sleb_i128(w, &mut p)?;
                    imm(ImmKind::BlockType, v, s, p);
                }
            }
            12 | 13 | 32 | 33 | 34 | 37 | 38 => {
                let _ = read_uleb_u64(w, &mut p)?;
            }
            14 => {
                let n = read_uleb_slice(w, &mut p)?;
                for _ in 0..=n {
                    let _ = read_uleb_u64(w, &mut p)?;
                }
            }
            16 | 18 | 210 => {
                let s = p;
                let v = i128::from(read_uleb_u64(w, &mut p)?);
                imm(ImmKind::Func, v, s, p);
            }
            17 | 19 => {
                let s = p;
                let v = i128::from(read_uleb_u64(w, &mut p)?);
                imm(ImmKind::Type, v, s, p);
                let _ = read_uleb_u64(w, &mut p)?;
            }
            28 => {
                let n = read_uleb_slice(w, &mut p)?;
                p = end_at(p, n, end)?;
            }
            35 | 36 => {
                let s = p;
                let v = i128::from(read_uleb_u64(w, &mut p)?);
                imm(ImmKind::Global, v, s, p);
            }
            63 | 64 => {
                let _ = read_uleb_u64(w, &mut p)?;
            }
            65 => {
                let s = p;
                let v = read_sleb_i128(w, &mut p)?;
                imm(ImmKind::Const32, v, s, p);
            }
            66 => {
                let s = p;
                let v = read_sleb_i128(w, &mut p)?;
                imm(ImmKind::Const64, v, s, p);
            }
            67 => p = end_at(p, 4, end)?,
            68 => p = end_at(p, 8, end)?,
            208 => p = end_at(p, 1, end)?,
            252 => {
                let sub = read_uleb_u64(w, &mut p)?;
                if sub <= 7 {
                    // no immediates
                } else if matches!(sub, 9 | 11 | 13 | 15 | 16 | 17) {
                    let _ = read_uleb_u64(w, &mut p)?;
                } else if matches!(sub, 8 | 10 | 12 | 14) {
                    let _ = read_uleb_u64(w, &mut p)?;
                    let _ = read_uleb_u64(w, &mut p)?;
                } else {
                    bail!("kremap: unknown opcode 0xfc {sub}");
                }
            }
            254 => {
                if read_uleb_u64(w, &mut p)? == 3 {
                    p = end_at(p, 1, end)?;
                } else {
                    if (read_uleb_u64(w, &mut p)? & 64) != 0 {
                        let _ = read_uleb_u64(w, &mut p)?;
                    }
                    let s = p;
                    let v = i128::from(read_uleb_u64(w, &mut p)?);
                    imm(ImmKind::Offset, v, s, p);
                }
            }
            40..=62 => {
                if (read_uleb_u64(w, &mut p)? & 64) != 0 {
                    let _ = read_uleb_u64(w, &mut p)?;
                }
                let s = p;
                let v = i128::from(read_uleb_u64(w, &mut p)?);
                imm(ImmKind::Offset, v, s, p);
            }
            _ => bail!("kremap: unknown opcode 0x{op:02x} at {}", p - 1),
        }
    }
    if p != end {
        bail!("truncated function body");
    }
    Ok(())
}

fn apply_remap(base: &[u8], m: &Remap) -> Result<Vec<u8>> {
    let sections = parse_sections(base)?;
    let Some(code) = sections.into_iter().find(|s| s.id == 10) else {
        return Ok(base.to_vec());
    };
    let mut p = code.payload;
    let n = read_uleb_slice(base, &mut p)?;
    let mut body = Vec::with_capacity((code.end - code.payload) + 65_536);
    write_uleb(&mut body, n as u64);
    let mut fn_buf = Vec::with_capacity(65_536);
    let has_data = !m.data.is_empty();
    let map_idx = |t: &[i32], v: i128| -> i128 {
        if v >= 0 && (v as usize) < t.len() {
            i128::from(t[v as usize])
        } else {
            v
        }
    };

    for _ in 0..n {
        let size = read_uleb_slice(base, &mut p)?;
        let start = p;
        if size > (4 << 20) {
            bail!("function exceeds remap limit");
        }
        let end = end_at(p, size, code.end)?;
        fn_buf.clear();
        let mut last = start;

        walk_body(base, start, end, |kind, v, s, e| {
            let nv = match kind {
                ImmKind::Func => map_idx(&m.funcs, v),
                ImmKind::Global => map_idx(&m.globals, v),
                ImmKind::Type | ImmKind::BlockType => map_idx(&m.types, v),
                ImmKind::Offset => {
                    if !has_data {
                        return;
                    }
                    i128::from(map_data(&m.data, v as i64))
                }
                ImmKind::Const32 | ImmKind::Const64 => {
                    if !has_data || v <= 0 || v > i128::from(u32::MAX) {
                        return;
                    }
                    i128::from(map_data(&m.data, v as i64))
                }
            };
            if nv == v {
                return;
            }
            fn_buf.extend_from_slice(&base[last..s]);
            match kind {
                ImmKind::Const32 | ImmKind::Const64 | ImmKind::BlockType => {
                    write_sleb(&mut fn_buf, nv);
                }
                _ => write_uleb(&mut fn_buf, nv as u64),
            }
            last = e;
        })?;

        fn_buf.extend_from_slice(&base[last..end]);
        write_uleb(&mut body, fn_buf.len() as u64);
        end_at(body.len(), fn_buf.len(), MAX_MODULE_BYTES)?;
        body.extend_from_slice(&fn_buf);
        p = end;
    }

    let mut out =
        Vec::with_capacity(base.len() + body.len().saturating_sub(code.end - code.payload) + 16);
    out.extend_from_slice(&base[0..code.start]);
    out.push(10);
    write_uleb(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out.extend_from_slice(&base[code.end..]);
    Ok(out)
}

fn apply_kernel_patch(base: &[u8], patch: &[u8], verify: bool) -> Result<Vec<u8>> {
    let mut r = Reader::new(patch);
    let magic = r.take(4)?;
    if magic != b"KWP1" {
        bail!("kernel patch: not a KWP1 patch");
    }
    let remap_flag = (r.uleb()? & 1) != 0;
    let base_len = r.length()?;
    let target_len = r.length()?;
    if target_len > MAX_MODULE_BYTES || base_len > MAX_MODULE_BYTES {
        bail!("kernel module exceeds size limit");
    }
    let base_sha256 = r.take(32)?;
    let target_sha256 = r.take(32)?;

    if base.len() != base_len {
        bail!(
            "kernel patch: base length {} != expected {}",
            base.len(),
            base_len
        );
    }
    if verify {
        let got = Sha256::digest(base);
        if got.as_slice() != base_sha256 {
            bail!("kernel patch: base SHA-256 mismatch");
        }
    }

    let remapped;
    let src: &[u8] = if remap_flag {
        let remap = decode_remap(&mut r)?;
        remapped = apply_remap(base, &remap)?;
        &remapped
    } else {
        base
    };

    let n = r.count(3)?;
    let mut ctrl = Vec::new();
    ctrl.try_reserve_exact(n)?;
    let mut produced = 0usize;
    let mut add_total = 0usize;
    for _ in 0..n {
        let add = r.length()?;
        let copy = r.length()?;
        let seek = r.zig()?;
        add_total = add_total
            .checked_add(add)
            .ok_or_else(|| format_err!("add_total overflow"))?;
        produced = end_at(end_at(produced, add, target_len)?, copy, target_len)?;
        ctrl.push((add, copy, seek));
    }

    if produced != target_len {
        bail!("kernel control lengths do not match target");
    }
    let mut diff = Vec::new();
    diff.try_reserve_exact(add_total)?;
    diff.resize(add_total, 0u8);
    let mut i = 0usize;
    while i < add_total {
        let previous = i;
        i = end_at(i, r.length()?, add_total)?;
        let lit = r.length()?;
        if lit > add_total - i || (previous == i && lit == 0) {
            bail!("kernel patch: corrupt difference bytes");
        }
        diff[i..i + lit].copy_from_slice(r.take(lit)?);
        i += lit;
    }

    let extra = &r.bytes[r.p..];
    if extra.len() != target_len - add_total {
        bail!("invalid kernel literal length");
    }
    let mut out = Vec::new();
    out.try_reserve_exact(target_len)?;
    out.resize(target_len, 0u8);
    let mut o = 0usize;
    let mut op: isize = 0;
    let mut dp = 0usize;
    let mut ep = 0usize;

    for (add, copy, seek) in ctrl {
        if o + add + copy > out.len()
            || op < 0
            || (op as usize) > src.len()
            || add > src.len() - (op as usize)
            || ep + copy > extra.len()
        {
            bail!("kernel patch: corrupt control tuple");
        }
        let opu = op as usize;
        for k in 0..add {
            out[o + k] = src[opu + k].wrapping_add(diff[dp + k]);
        }
        o += add;
        op += add as isize;
        dp += add;
        out[o..o + copy].copy_from_slice(&extra[ep..ep + copy]);
        o += copy;
        ep += copy;
        op = op
            .checked_add(isize::try_from(seek)?)
            .ok_or_else(|| format_err!("kernel patch seek overflow"))?;
    }

    if o != out.len() {
        bail!("kernel patch: short output ({o} != {})", out.len());
    }
    if verify {
        let got = Sha256::digest(&out);
        if got.as_slice() != target_sha256 {
            bail!("kernel patch: output SHA-256 mismatch");
        }
    }
    Ok(out)
}

/// Zero-copy view of sections inside a verified `unkernel.wasm` bundle.
pub(crate) struct BundleParts<'a> {
    core: Vec<&'a [u8]>,
    extra: Vec<&'a [u8]>,
    smp_patch: Option<&'a [u8]>,
    pub initrd: &'a [u8],
    pub cmdline: &'a str,
    pub datadisk: &'a [u8],
}

impl<'a> BundleParts<'a> {
    pub fn parse(bundle: &'a [u8]) -> Result<Self> {
        let sections = parse_sections(bundle)?;
        let mut parts = Self {
            core: vec![&bundle[..8]],
            extra: Vec::new(),
            smp_patch: None,
            initrd: &[],
            cmdline: "console=hvc0 rdinit=/init",
            datadisk: &[],
        };
        for s in sections {
            let section = &bundle[s.start..s.end];
            if s.id == 0 {
                let (name, data) = parse_custom_name(bundle, s.payload, s.end)?;
                let contents = &bundle[data..s.end];
                match name {
                    "unkernel.kernel.smp.kwpatch" => {
                        parts.smp_patch = Some(contents);
                        continue;
                    }
                    "unkernel.initrd" => parts.initrd = contents,
                    "unkernel.datadisk" => parts.datadisk = contents,
                    "unkernel.cmdline" => {
                        if let Ok(text) = std::str::from_utf8(contents) {
                            parts.cmdline = text;
                        }
                    }
                    _ => {}
                }
                if name.starts_with(BUNDLE_PREFIX) {
                    parts.extra.push(section);
                    continue;
                }
            }
            parts.core.push(section);
        }
        Ok(parts)
    }

    pub fn smp_kernel(&self) -> Result<Vec<u8>> {
        let base = self.core.concat();
        let mut smp = match self.smp_patch {
            Some(patch) => apply_kernel_patch(&base, patch, true)?,
            None => base,
        };
        for section in &self.extra {
            smp.extend_from_slice(section);
        }
        Ok(smp)
    }
}

/// Ensure every mutable global in a Wasm module is exported so the multi-instance task
/// scheduler can save and restore per-CPU Wasm globals across `wasm_switch_to` even when
/// upstream builds omit `--export-all`.
pub fn ensure_mutable_globals_exported(wasm: &[u8]) -> Result<Vec<u8>> {
    let mut imported_globals: u32 = 0;
    let mut mut_globals: Vec<u32> = Vec::new();
    let mut exported_globals: HashSet<u32> = HashSet::new();
    let mut existing_export_names: HashSet<String> = HashSet::new();

    for payload in Parser::new(0).parse_all(wasm) {
        match payload? {
            Payload::ImportSection(reader) => {
                for imp in reader.into_imports() {
                    let imp = imp?;
                    if let TypeRef::Global(gt) = imp.ty {
                        if gt.mutable {
                            mut_globals.push(imported_globals);
                        }
                        imported_globals = imported_globals
                            .checked_add(1)
                            .ok_or_else(|| format_err!("global index overflow"))?;
                    }
                }
            }
            Payload::GlobalSection(reader) => {
                for (i, glob) in reader.into_iter().enumerate() {
                    let glob = glob?;
                    if glob.ty.mutable {
                        let idx = imported_globals
                            .checked_add(u32::try_from(i)?)
                            .ok_or_else(|| format_err!("global index overflow"))?;
                        mut_globals.push(idx);
                    }
                }
            }
            Payload::ExportSection(reader) => {
                for exp in reader {
                    let exp = exp?;
                    existing_export_names.insert(exp.name.to_string());
                    if exp.kind == ExternalKind::Global {
                        exported_globals.insert(exp.index);
                    }
                }
            }
            _ => {}
        }
    }

    let missing: Vec<u32> = mut_globals
        .into_iter()
        .filter(|idx| !exported_globals.contains(idx))
        .collect();
    if missing.is_empty() {
        return Ok(wasm.to_vec());
    }

    let append_missing = |exports: &mut ExportSection, used: &mut HashSet<String>| {
        for &idx in &missing {
            let mut candidate = format!("__nanocell_os_mg_{idx}");
            let mut suffix = 0u32;
            while !used.insert(candidate.clone()) {
                suffix = suffix.saturating_add(1);
                candidate = format!("__nanocell_os_mg_{idx}_{suffix}");
            }
            exports.export(&candidate, ExportKind::Global, idx);
        }
    };

    let mut out = Module::new();
    let mut reencoder = RoundtripReencoder;
    let mut wrote_exports = false;

    for payload in Parser::new(0).parse_all(wasm) {
        let payload = payload?;
        match payload {
            Payload::ExportSection(reader) => {
                let mut exports = ExportSection::new();
                for exp in reader {
                    let exp = exp?;
                    let kind = reencoder.export_kind(exp.kind)?;
                    exports.export(exp.name, kind, exp.index);
                }
                append_missing(&mut exports, &mut existing_export_names);
                out.section(&exports);
                wrote_exports = true;
            }
            Payload::StartSection { .. }
            | Payload::ElementSection(_)
            | Payload::DataCountSection { .. }
            | Payload::CodeSectionStart { .. }
            | Payload::DataSection(_)
            | Payload::End(_) => {
                if !wrote_exports {
                    let mut exports = ExportSection::new();
                    append_missing(&mut exports, &mut existing_export_names);
                    out.section(&exports);
                    wrote_exports = true;
                }
                if let Some((id, range)) = payload.as_section() {
                    let start = usize::try_from(range.start)?;
                    let end = usize::try_from(range.end)?;
                    out.section(&RawSection {
                        id,
                        data: &wasm[start..end],
                    });
                }
            }
            other => {
                if let Some((id, range)) = other.as_section() {
                    let start = usize::try_from(range.start)?;
                    let end = usize::try_from(range.end)?;
                    out.section(&RawSection {
                        id,
                        data: &wasm[start..end],
                    });
                }
            }
        }
    }

    Ok(out.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_wasm_header_and_bounds() {
        assert!(BundleParts::parse(b"not-wasm").is_err());
        assert!(Reader::new(&[2, 0, 0]).count(3).is_err());
        assert!(Reader::new(&[0xff; 10]).uleb().is_err());
        assert!(end_at(usize::MAX, 1, 16).is_err());
    }

    #[test]
    fn exports_mutable_globals_even_without_existing_export_section() {
        use wasm_encoder::{ConstExpr, GlobalSection, GlobalType, ValType};
        use wasmparser::{Validator, WasmFeatures};

        let mut m = Module::new();
        let mut globals = GlobalSection::new();
        globals.global(
            GlobalType {
                val_type: ValType::V128,
                mutable: true,
                shared: false,
            },
            &ConstExpr::v128_const(0),
        );
        m.section(&globals);

        let rewritten = ensure_mutable_globals_exported(&m.finish()).unwrap();
        let mut validator =
            Validator::new_with_features(WasmFeatures::MUTABLE_GLOBAL | WasmFeatures::SIMD);
        validator.validate_all(&rewritten).unwrap();
    }

    #[test]
    fn unpacks_local_unkernel_bundle_if_present() {
        let candidate = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("packages")
            .join("runtime-wasm-os")
            .join("node_modules")
            .join("unkernel")
            .join("dist")
            .join("unkernel.wasm");
        if !candidate.exists() {
            return;
        }
        let bundle = std::fs::read(&candidate).unwrap();
        let parts = BundleParts::parse(&bundle).unwrap();
        let smp_wasm = parts.smp_kernel().unwrap();
        assert!(!smp_wasm.is_empty());
        assert!(!parts.initrd.is_empty());
        assert!(!parts.datadisk.is_empty());
        assert!(parts.cmdline.contains("console=hvc0"));
        let exported = ensure_mutable_globals_exported(&smp_wasm).unwrap();
        assert!(exported.len() >= smp_wasm.len());
    }
}
