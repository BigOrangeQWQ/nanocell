use super::*;

// ---------------------------------------------------------------------------
// Internal Parsing, Sandbox Validation & PC-Flow Analysis
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CanonFuncType {
    pub(super) params: Vec<ValType>,
    pub(super) results: Vec<ValType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ModKind {
    RegionV2,
    RegionV1,
    SelfLoop,
    SingleBlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExitKind {
    Done,
    Select,
    Side,
    Syscall,
}

impl ExitKind {
    pub(super) fn weight(self) -> f64 {
        match self {
            ExitKind::Done => 3.0,
            ExitKind::Select => 2.0,
            ExitKind::Side => 1.0,
            ExitKind::Syscall => 0.5,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct RawEdge {
    pub(super) fn_idx: usize,
    pub(super) target_pc: u64,
    pub(super) kind: ExitKind,
}

pub(super) struct ParsedGlobal {
    pub(super) ty: GlobalType,
    pub(super) init_expr: ConstExpr,
}

pub(super) struct ParsedFuncBody {
    pub(super) locals: Vec<(u32, ValType)>,
    pub(super) total_locals: u32,
    pub(super) body_bytes_len: usize,
    /// Byte offset of body start in original module (for relative branch-hint offsets).
    pub(super) body_start: u64,
    /// Raw slice range in `InputModule::wasm_bytes` for re-parsing operators during emit.
    pub(super) body_range: std::ops::Range<usize>,
}

pub(super) struct ParsedModule {
    pub(super) sha256: [u8; 32],
    pub(super) sha256_hex: String,
    pub(super) compile_idx: usize,
    pub(super) wasm_bytes: Vec<u8>,
    pub(super) mem0_ty: Option<MemoryType>,
    pub(super) guest_va_ty: Option<MemoryType>,
    pub(super) table_ty: Option<TableType>,
    pub(super) types: Vec<CanonFuncType>,
    pub(super) func_type_indices: Vec<u32>,
    pub(super) entry_func_idx: u32,
    pub(super) is_aot_module: bool,
    pub(super) exported_funcs: Vec<(String, u32)>,
    pub(super) exported_globals: Vec<(String, u32)>,
    pub(super) fn_meta: FnFragmentMeta,
    pub(super) globals: Vec<ParsedGlobal>,
    /// `local_func_idx -> (old_rel_offset -> taken)`
    pub(super) branch_hints: HashMap<u32, HashMap<u32, bool>>,
    pub(super) total_branch_hints: usize,
    pub(super) code_bytes: usize,
    pub(super) bodies: Vec<ParsedFuncBody>,
    pub(super) kind: ModKind,
    pub(super) has_loop: bool,
    pub(super) own_pcs: Vec<u64>,
    pub(super) raw_edges: Vec<RawEdge>,
}

#[derive(Debug, Clone)]
pub(super) enum AbsVal {
    Dyn,
    Const(u64),
    LNpc,
    Select(Option<u64>, Option<u64>),
}

impl AbsVal {
    pub(super) fn as_const(&self) -> Option<u64> {
        match *self {
            AbsVal::Const(v) => Some(v),
            _ => None,
        }
    }
}

pub(super) struct ControlFrame {
    pub(super) base: usize,
    pub(super) n_results: usize,
}

pub(super) struct IdentityReencode;

impl Reencode for IdentityReencode {
    type Error = std::convert::Infallible;
}

pub(super) struct SuperReencoder<'a> {
    pub(super) func_base: u32,
    pub(super) global_base: u32,
    pub(super) type_map: &'a [u32],
}

impl Reencode for SuperReencoder<'_> {
    type Error = std::convert::Infallible;

    fn function_index(
        &mut self,
        func: u32,
    ) -> std::result::Result<u32, reencode::Error<Self::Error>> {
        Ok(self.func_base + func)
    }

    fn global_index(
        &mut self,
        global: u32,
    ) -> std::result::Result<u32, reencode::Error<Self::Error>> {
        Ok(self.global_base + global)
    }

    fn type_index(&mut self, ty: u32) -> std::result::Result<u32, reencode::Error<Self::Error>> {
        Ok(self.type_map[ty as usize])
    }

    fn memory_index(
        &mut self,
        memory: u32,
    ) -> std::result::Result<u32, reencode::Error<Self::Error>> {
        Ok(memory)
    }

    fn table_index(
        &mut self,
        table: u32,
    ) -> std::result::Result<u32, reencode::Error<Self::Error>> {
        Ok(table)
    }
}

pub(super) fn convert_val_type(vt: wasmparser::ValType) -> Result<ValType> {
    let mut id = IdentityReencode;
    reencode::utils::val_type(&mut id, vt)
        .map_err(|e| format_err!("unsupported val type: {e}"))
}

pub(super) fn unify_memory_type(base: &mut MemoryType, incoming: MemoryType) -> bool {
    if base.memory64 != incoming.memory64
        || base.shared != incoming.shared
        || base.page_size_log2 != incoming.page_size_log2
    {
        return false;
    }
    if incoming.shared && incoming.maximum.is_none() {
        return false;
    }
    // WebAssembly import subtyping: a host memory satisfying both imports satisfies
    // `(min(min_a, min_b), max(max_a, max_b))` (with `None` = unbounded for unshared).
    base.minimum = base.minimum.min(incoming.minimum);
    base.maximum = match (base.maximum, incoming.maximum) {
        (Some(a), Some(b)) => Some(a.max(b)),
        _ if base.shared => return false,
        _ => None,
    };
    true
}

pub(super) fn unify_table_type(base: &mut TableType, incoming: TableType) -> bool {
    if base.table64 != incoming.table64
        || base.shared != incoming.shared
        || base.element_type != incoming.element_type
    {
        return false;
    }
    base.minimum = base.minimum.min(incoming.minimum);
    base.maximum = match (base.maximum, incoming.maximum) {
        (Some(a), Some(b)) => Some(a.max(b)),
        _ => None,
    };
    true
}

pub(super) fn parse_single_module(input: &InputModule, enforce_sandbox_ops: bool) -> Result<ParsedModule> {
    let bytes = &input.wasm_bytes;
    let max_bytes = if input.is_aot_seed {
        MAX_SUPER_AOT_MODULE_BYTES
    } else {
        MAX_SUPER_INPUT_MODULE_BYTES
    };
    let max_funcs = if input.is_aot_seed {
        MAX_SUPER_AOT_FUNCTIONS
    } else {
        MAX_SUPER_INPUT_FUNCTIONS
    };
    if bytes.is_empty() || (enforce_sandbox_ops && bytes.len() > max_bytes) {
        bail!("JIT/AOT module size {} exceeds limit {max_bytes}", bytes.len());
    }
    let mut id_re = IdentityReencode;

    let mut types: Vec<CanonFuncType> = Vec::new();
    let mut func_type_indices: Vec<u32> = Vec::new();
    let mut mem0_ty: Option<MemoryType> = None;
    let mut guest_va_ty: Option<MemoryType> = None;
    let mut table_ty: Option<TableType> = None;
    let mut globals: Vec<ParsedGlobal> = Vec::new();
    let mut entry_func_idx: Option<u32> = None;
    let mut exported_funcs: Vec<(String, u32)> = Vec::new();
    let mut exported_globals: Vec<(String, u32)> = Vec::new();
    let mut explicit_fn_meta: Option<FnFragmentMeta> = None;
    let mut branch_hints: HashMap<u32, HashMap<u32, bool>> = HashMap::new();
    let mut total_branch_hints = 0usize;
    let mut code_bytes = 0usize;
    let mut bodies: Vec<ParsedFuncBody> = Vec::new();

    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload.context("wasmparser parse error")?;
        match payload {
            Payload::TypeSection(reader) => {
                for rec_group in reader {
                    let rec_group = rec_group?;
                    for sub_ty in rec_group.into_types() {
                        match sub_ty.composite_type.inner {
                            CompositeInnerType::Func(func_ty) => {
                                let mut params = Vec::with_capacity(func_ty.params().len());
                                for &p in func_ty.params() {
                                    params.push(convert_val_type(p)?);
                                }
                                let mut results = Vec::with_capacity(func_ty.results().len());
                                for &r in func_ty.results() {
                                    results.push(convert_val_type(r)?);
                                }
                                types.push(CanonFuncType { params, results });
                            }
                            _ => bail!("non-function type in JIT module"),
                        }
                    }
                }
            }
            Payload::ImportSection(reader) => {
                let mut mem_count = 0u32;
                let mut table_count = 0u32;
                for imp in reader.into_imports() {
                    let imp = imp?;
                    match (imp.module, imp.name, imp.ty) {
                        ("env", "memory", TypeRef::Memory(mty)) if mem_count == 0 => {
                            let enc = reencode::utils::memory_type(&mut id_re, mty);
                            if enc.shared && enc.maximum.is_none() {
                                bail!("shared env.memory import must declare a maximum");
                            }
                            mem0_ty = Some(enc);
                            mem_count += 1;
                        }
                        ("env", "guest_va", TypeRef::Memory(mty)) if mem_count == 1 => {
                            let enc = reencode::utils::memory_type(&mut id_re, mty);
                            if enc.shared && enc.maximum.is_none() {
                                bail!("shared env.guest_va import must declare a maximum");
                            }
                            guest_va_ty = Some(enc);
                            mem_count += 1;
                        }
                        ("env", "table", TypeRef::Table(tty)) if table_count == 0 => {
                            let enc_ty = reencode::utils::table_type(&mut id_re, tty)
                                .map_err(|e| format_err!("table type reencode: {e}"))?;
                            table_ty = Some(enc_ty);
                            table_count += 1;
                        }
                        (m, n, _) => {
                            bail!("incompatible import {m}.{n} in JIT module");
                        }
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                if enforce_sandbox_ops && reader.count() > max_funcs {
                    bail!(
                        "JIT/AOT module defines {} functions (max {max_funcs})",
                        reader.count()
                    );
                }
                for ty_idx in reader {
                    func_type_indices.push(ty_idx?);
                }
            }
            Payload::TableSection(_)
            | Payload::MemorySection(_)
            | Payload::StartSection { .. }
            | Payload::ElementSection(_)
            | Payload::DataCountSection { .. }
            | Payload::DataSection(_)
            | Payload::TagSection(_) => {
                bail!("unsupported non-relocatable section in JIT module");
            }
            Payload::GlobalSection(reader) => {
                for g in reader {
                    let g = g?;
                    let ty = reencode::utils::global_type(&mut id_re, g.ty)
                        .map_err(|e| format_err!("global type reencode: {e}"))?;
                    let init_expr = reencode::utils::const_expr(&mut id_re, g.init_expr)
                        .map_err(|e| format_err!("const expr reencode: {e}"))?;
                    globals.push(ParsedGlobal { ty, init_expr });
                }
            }
            Payload::ExportSection(reader) => {
                for exp in reader {
                    let exp = exp?;
                    match exp.kind {
                        ExternalKind::Func => {
                            if exp.name == "f" {
                                entry_func_idx = Some(exp.index);
                            }
                            exported_funcs.push((exp.name.to_string(), exp.index));
                        }
                        ExternalKind::Global => {
                            exported_globals.push((exp.name.to_string(), exp.index));
                        }
                        _ => {}
                    }
                }
            }
            Payload::CustomSection(reader) => {
                if reader.name() == KWEMU_FN_SECTION_NAME {
                    explicit_fn_meta = Some(FnFragmentMeta::parse_payload(reader.data())?);
                } else if let KnownCustom::BranchHints(hints_reader) = reader.as_known() {
                    for bhf in hints_reader {
                        let bhf = bhf?;
                        let entry = branch_hints.entry(bhf.func).or_default();
                        for hint in bhf.hints {
                            let hint = hint?;
                            entry.insert(hint.func_offset, hint.taken);
                            total_branch_hints += 1;
                        }
                    }
                }
            }
            Payload::CodeSectionStart { count, size, .. } => {
                if enforce_sandbox_ops && count > max_funcs {
                    bail!("JIT/AOT module code section exceeds {max_funcs} functions");
                }
                code_bytes = size as usize;
            }
            Payload::CodeSectionEntry(body) => {
                let mut locals = Vec::new();
                let mut total_locals = 0u32;
                let locals_reader = body.get_locals_reader()?;
                for item in locals_reader {
                    let (count, vt) = item?;
                    locals.push((count, convert_val_type(vt)?));
                    total_locals = total_locals.saturating_add(count);
                }
                let range = body.range();
                let body_start = range.start;
                let body_range = (range.start as usize)..(range.end as usize);
                let body_bytes_len = body_range.len();
                bodies.push(ParsedFuncBody {
                    locals,
                    total_locals,
                    body_bytes_len,
                    body_start,
                    body_range,
                });
            }
            _ => {}
        }
    }

    let is_aot_module =
        input.is_aot_seed || (entry_func_idx.is_none() && !exported_funcs.is_empty());
    let Some(entry_func_idx) = entry_func_idx.or_else(|| {
        if is_aot_module {
            exported_funcs.first().map(|(_, idx)| *idx)
        } else {
            None
        }
    }) else {
        bail!("JIT/AOT module missing exported function");
    };
    if func_type_indices.len() != bodies.len() || bodies.is_empty() {
        bail!("JIT/AOT module function/code section mismatch");
    }
    if (entry_func_idx as usize) >= bodies.len() {
        bail!("JIT/AOT module exported entry index {entry_func_idx} out of range");
    }

    // Analyze PCs, constant-PC exits, and optional sandbox opcode rules across all bodies.
    let mut exact_own_pcs: HashSet<u64> = HashSet::new();
    let mut stop_pcs: HashSet<u64> = HashSet::new();
    let mut target_if_pcs: HashSet<u64> = HashSet::new();
    let mut handback_pcs: Vec<(u64, u64)> = Vec::new();
    let mut raw_exit_sites: Vec<(usize, ExitKind, Vec<u64>)> = Vec::new();
    let mut has_loop = false;
    let mut has_br_table = false;

    for (fi, fb) in bodies.iter().enumerate() {
        let fn_ty_idx = func_type_indices[fi] as usize;
        let fn_results = types.get(fn_ty_idx).map_or(0, |t| t.results.len());
        let body = wasmparser::FunctionBody::new(wasmparser::BinaryReader::new(
            &bytes[fb.body_range.clone()],
            fb.body_start,
        ));
        let ops = body.get_operators_reader()?;

        let mut stack: Vec<AbsVal> = Vec::with_capacity(32);
        let mut frames: Vec<ControlFrame> = vec![ControlFrame {
            base: 0,
            n_results: fn_results,
        }];
        let mut pending_npc: Option<AbsVal> = None;

        let pop1 = |stack: &mut Vec<AbsVal>, frames: &[ControlFrame]| -> AbsVal {
            let base = frames.last().map_or(0, |f| f.base);
            if stack.len() > base {
                stack.pop().unwrap_or(AbsVal::Dyn)
            } else {
                AbsVal::Dyn
            }
        };

        let mut commit_exit = |npc: &AbsVal, code_val: &AbsVal| {
            let Some(code_num) = code_val.as_const() else {
                return;
            };
            let mut targets = Vec::new();
            let mut is_select = false;
            match *npc {
                AbsVal::Const(pc) => targets.push(pc),
                AbsVal::Select(a, b) => {
                    is_select = true;
                    if let Some(pa) = a {
                        targets.push(pa);
                    }
                    if let Some(pb) = b {
                        targets.push(pb);
                    }
                }
                _ => {}
            }
            if targets.is_empty() {
                return;
            }
            if code_num == CODE_DONE_STOP || code_num == CODE_RETRY {
                for &pc in &targets {
                    stop_pcs.insert(pc);
                    exact_own_pcs.insert(pc);
                }
                return;
            }
            if code_num == CODE_V2_XFER {
                for &pc in &targets {
                    exact_own_pcs.insert(pc);
                }
                return;
            }
            if code_num == CODE_CHAIN {
                return;
            }
            if code_num < CODE_DONE {
                for &pc in &targets {
                    handback_pcs.push((pc, code_num));
                }
                return;
            }
            let kind = if code_num == CODE_DONE_SIDE || code_num >= CODE_SIDE {
                ExitKind::Side
            } else if code_num == CODE_SYSCALL {
                ExitKind::Syscall
            } else if is_select {
                ExitKind::Select
            } else {
                ExitKind::Done
            };
            raw_exit_sites.push((fi, kind, targets));
        };

        for op_res in ops {
            let op = op_res?;
            if enforce_sandbox_ops {
                match op {
                    Operator::MemoryGrow { .. } => bail!("JIT module forbids memory.grow"),
                    Operator::TableGrow { .. } => bail!("JIT module forbids table.grow"),
                    Operator::TableSet { .. }
                    | Operator::TableCopy { .. }
                    | Operator::TableInit { .. }
                    | Operator::TableFill { .. } => {
                        bail!("JIT module forbids table mutation ops")
                    }
                    Operator::MemoryAtomicWait32 { .. } | Operator::MemoryAtomicWait64 { .. } => {
                        bail!("JIT module forbids memory.atomic.wait")
                    }
                    _ => {}
                }
            }
            match op {
                Operator::Unreachable | Operator::Return => {
                    if let Some(top) = frames.last() {
                        stack.truncate(top.base);
                    }
                    pending_npc = None;
                }
                Operator::Nop | Operator::AtomicFence { .. } => {}
                Operator::Block { blockty }
                | Operator::Loop { blockty }
                | Operator::If { blockty } => {
                    if matches!(op, Operator::If { .. }) {
                        pop1(&mut stack, &frames);
                    }
                    if matches!(op, Operator::Loop { .. }) {
                        has_loop = true;
                    }
                    let (np, nr) = match blockty {
                        wasmparser::BlockType::Empty => (0, 0),
                        wasmparser::BlockType::Type(_) => (0, 1),
                        wasmparser::BlockType::FuncType(idx) => types
                            .get(idx as usize)
                            .map_or((0, 0), |t| (t.params.len(), t.results.len())),
                    };
                    let base = stack.len().saturating_sub(np);
                    frames.push(ControlFrame {
                        base,
                        n_results: nr,
                    });
                    pending_npc = None;
                }
                Operator::Else => {
                    if let Some(top) = frames.last() {
                        stack.truncate(top.base);
                    }
                    pending_npc = None;
                }
                Operator::End => {
                    if let Some(fin) = frames.pop() {
                        stack.truncate(fin.base);
                        for _ in 0..fin.n_results {
                            stack.push(AbsVal::Dyn);
                        }
                    }
                    pending_npc = None;
                }
                Operator::Br { .. } => {
                    if let Some(top) = frames.last() {
                        stack.truncate(top.base);
                    }
                    pending_npc = None;
                }
                Operator::BrIf { .. } => {
                    pop1(&mut stack, &frames);
                    pending_npc = None;
                }
                Operator::BrTable { .. } => {
                    has_br_table = true;
                    if let Some(top) = frames.last() {
                        stack.truncate(top.base);
                    }
                    pending_npc = None;
                }
                Operator::Call { function_index } | Operator::ReturnCall { function_index } => {
                    let (np, nr) = func_type_indices
                        .get(function_index as usize)
                        .and_then(|&ti| types.get(ti as usize))
                        .map_or((0, 0), |t| (t.params.len(), t.results.len()));
                    for _ in 0..np {
                        pop1(&mut stack, &frames);
                    }
                    if matches!(op, Operator::ReturnCall { .. }) {
                        if let Some(top) = frames.last() {
                            stack.truncate(top.base);
                        }
                        pending_npc = None;
                    } else {
                        for _ in 0..nr {
                            stack.push(AbsVal::Dyn);
                        }
                    }
                }
                Operator::CallIndirect { type_index, .. }
                | Operator::ReturnCallIndirect { type_index, .. } => {
                    let (np, nr) = types
                        .get(type_index as usize)
                        .map_or((0, 0), |t| (t.params.len(), t.results.len()));
                    for _ in 0..(np + 1) {
                        pop1(&mut stack, &frames);
                    }
                    if matches!(op, Operator::ReturnCallIndirect { .. }) {
                        if let Some(top) = frames.last() {
                            stack.truncate(top.base);
                        }
                        pending_npc = None;
                    } else {
                        for _ in 0..nr {
                            stack.push(AbsVal::Dyn);
                        }
                    }
                }
                Operator::Drop => {
                    pop1(&mut stack, &frames);
                }
                Operator::Select | Operator::TypedSelect { .. } => {
                    let _cond = pop1(&mut stack, &frames);
                    let b = pop1(&mut stack, &frames);
                    let a = pop1(&mut stack, &frames);
                    stack.push(AbsVal::Select(a.as_const(), b.as_const()));
                }
                Operator::LocalGet { local_index } => {
                    if local_index == L_NPC {
                        stack.push(AbsVal::LNpc);
                    } else {
                        stack.push(AbsVal::Dyn);
                    }
                }
                Operator::LocalSet { local_index } => {
                    let val = pop1(&mut stack, &frames);
                    if local_index == L_NPC {
                        pending_npc = Some(val);
                    } else if local_index == L_CODE {
                        if let Some(ref npc) = pending_npc {
                            commit_exit(npc, &val);
                        }
                        pending_npc = None;
                    }
                }
                Operator::LocalTee { local_index } => {
                    let val = pop1(&mut stack, &frames);
                    if local_index == L_NPC {
                        pending_npc = Some(val.clone());
                    } else if local_index == L_CODE {
                        if let Some(ref npc) = pending_npc {
                            commit_exit(npc, &val);
                        }
                        pending_npc = None;
                    }
                    stack.push(val);
                }
                Operator::I64Const { value } => {
                    stack.push(AbsVal::Const(value as u64));
                }
                Operator::I64Eq => {
                    let rhs = pop1(&mut stack, &frames);
                    let lhs = pop1(&mut stack, &frames);
                    match (&lhs, &rhs) {
                        (AbsVal::LNpc, AbsVal::Const(pc)) | (AbsVal::Const(pc), AbsVal::LNpc) => {
                            target_if_pcs.insert(*pc);
                        }
                        _ => {}
                    }
                    stack.push(AbsVal::Dyn);
                }
                Operator::GlobalGet { .. }
                | Operator::I32Const { .. }
                | Operator::F32Const { .. }
                | Operator::F64Const { .. }
                | Operator::V128Const { .. }
                | Operator::MemorySize { .. }
                | Operator::RefNull { .. }
                | Operator::RefFunc { .. } => {
                    stack.push(AbsVal::Dyn);
                }
                Operator::GlobalSet { .. } => {
                    pop1(&mut stack, &frames);
                }
                // Stores (including SharedMemory atomic stores) pop 2.
                Operator::I32Store { .. }
                | Operator::I64Store { .. }
                | Operator::F32Store { .. }
                | Operator::F64Store { .. }
                | Operator::I32Store8 { .. }
                | Operator::I32Store16 { .. }
                | Operator::I64Store8 { .. }
                | Operator::I64Store16 { .. }
                | Operator::I64Store32 { .. }
                | Operator::I32AtomicStore { .. }
                | Operator::I64AtomicStore { .. }
                | Operator::I32AtomicStore8 { .. }
                | Operator::I32AtomicStore16 { .. }
                | Operator::I64AtomicStore8 { .. }
                | Operator::I64AtomicStore16 { .. }
                | Operator::I64AtomicStore32 { .. }
                | Operator::V128Store { .. }
                | Operator::V128Store8Lane { .. }
                | Operator::V128Store16Lane { .. }
                | Operator::V128Store32Lane { .. }
                | Operator::V128Store64Lane { .. }
                | Operator::TableSet { .. } => {
                    pop1(&mut stack, &frames);
                    pop1(&mut stack, &frames);
                }
                Operator::MemoryCopy { .. }
                | Operator::MemoryFill { .. }
                | Operator::TableCopy { .. }
                | Operator::TableFill { .. } => {
                    pop1(&mut stack, &frames);
                    pop1(&mut stack, &frames);
                    pop1(&mut stack, &frames);
                }
                // Wide arithmetic (2 -> 2 or 4 -> 2).
                Operator::I64Add128 | Operator::I64Sub128 => {
                    for _ in 0..4 {
                        pop1(&mut stack, &frames);
                    }
                    stack.push(AbsVal::Dyn);
                    stack.push(AbsVal::Dyn);
                }
                Operator::I64MulWideS | Operator::I64MulWideU => {
                    pop1(&mut stack, &frames);
                    pop1(&mut stack, &frames);
                    stack.push(AbsVal::Dyn);
                    stack.push(AbsVal::Dyn);
                }
                // Ternary SIMD & atomic cmpxchg (3 -> 1).
                Operator::V128Bitselect
                | Operator::F32x4RelaxedMadd
                | Operator::F32x4RelaxedNmadd
                | Operator::F64x2RelaxedMadd
                | Operator::F64x2RelaxedNmadd
                | Operator::I8x16RelaxedLaneselect
                | Operator::I16x8RelaxedLaneselect
                | Operator::I32x4RelaxedLaneselect
                | Operator::I64x2RelaxedLaneselect
                | Operator::I32x4RelaxedDotI8x16I7x16AddS
                | Operator::I32AtomicRmwCmpxchg { .. }
                | Operator::I64AtomicRmwCmpxchg { .. }
                | Operator::I32AtomicRmw8CmpxchgU { .. }
                | Operator::I32AtomicRmw16CmpxchgU { .. }
                | Operator::I64AtomicRmw8CmpxchgU { .. }
                | Operator::I64AtomicRmw16CmpxchgU { .. }
                | Operator::I64AtomicRmw32CmpxchgU { .. } => {
                    pop1(&mut stack, &frames);
                    pop1(&mut stack, &frames);
                    pop1(&mut stack, &frames);
                    stack.push(AbsVal::Dyn);
                }
                // Unary loads (including atomic loads), conversions & checks (1 -> 1).
                Operator::I32Load { .. }
                | Operator::I64Load { .. }
                | Operator::F32Load { .. }
                | Operator::F64Load { .. }
                | Operator::I32Load8S { .. }
                | Operator::I32Load8U { .. }
                | Operator::I32Load16S { .. }
                | Operator::I32Load16U { .. }
                | Operator::I64Load8S { .. }
                | Operator::I64Load8U { .. }
                | Operator::I64Load16S { .. }
                | Operator::I64Load16U { .. }
                | Operator::I64Load32S { .. }
                | Operator::I64Load32U { .. }
                | Operator::I32AtomicLoad { .. }
                | Operator::I64AtomicLoad { .. }
                | Operator::I32AtomicLoad8U { .. }
                | Operator::I32AtomicLoad16U { .. }
                | Operator::I64AtomicLoad8U { .. }
                | Operator::I64AtomicLoad16U { .. }
                | Operator::I64AtomicLoad32U { .. }
                | Operator::V128Load { .. }
                | Operator::V128Load8x8S { .. }
                | Operator::V128Load8x8U { .. }
                | Operator::V128Load16x4S { .. }
                | Operator::V128Load16x4U { .. }
                | Operator::V128Load32x2S { .. }
                | Operator::V128Load32x2U { .. }
                | Operator::V128Load8Splat { .. }
                | Operator::V128Load16Splat { .. }
                | Operator::V128Load32Splat { .. }
                | Operator::V128Load64Splat { .. }
                | Operator::V128Load32Zero { .. }
                | Operator::V128Load64Zero { .. }
                | Operator::I32Eqz
                | Operator::I64Eqz
                | Operator::I32Clz
                | Operator::I32Ctz
                | Operator::I32Popcnt
                | Operator::I64Clz
                | Operator::I64Ctz
                | Operator::I64Popcnt
                | Operator::I32WrapI64
                | Operator::I64ExtendI32S
                | Operator::I64ExtendI32U
                | Operator::I32Extend8S
                | Operator::I32Extend16S
                | Operator::I64Extend8S
                | Operator::I64Extend16S
                | Operator::I64Extend32S
                | Operator::F32Abs
                | Operator::F32Neg
                | Operator::F32Ceil
                | Operator::F32Floor
                | Operator::F32Trunc
                | Operator::F32Nearest
                | Operator::F32Sqrt
                | Operator::F64Abs
                | Operator::F64Neg
                | Operator::F64Ceil
                | Operator::F64Floor
                | Operator::F64Trunc
                | Operator::F64Nearest
                | Operator::F64Sqrt
                | Operator::I32TruncF32S
                | Operator::I32TruncF32U
                | Operator::I32TruncF64S
                | Operator::I32TruncF64U
                | Operator::I64TruncF32S
                | Operator::I64TruncF32U
                | Operator::I64TruncF64S
                | Operator::I64TruncF64U
                | Operator::I32TruncSatF32S
                | Operator::I32TruncSatF32U
                | Operator::I32TruncSatF64S
                | Operator::I32TruncSatF64U
                | Operator::I64TruncSatF32S
                | Operator::I64TruncSatF32U
                | Operator::I64TruncSatF64S
                | Operator::I64TruncSatF64U
                | Operator::F32ConvertI32S
                | Operator::F32ConvertI32U
                | Operator::F32ConvertI64S
                | Operator::F32ConvertI64U
                | Operator::F32DemoteF64
                | Operator::F64ConvertI32S
                | Operator::F64ConvertI32U
                | Operator::F64ConvertI64S
                | Operator::F64ConvertI64U
                | Operator::F64PromoteF32
                | Operator::I32ReinterpretF32
                | Operator::I64ReinterpretF64
                | Operator::F32ReinterpretI32
                | Operator::F64ReinterpretI64
                | Operator::RefIsNull
                | Operator::TableGet { .. }
                | Operator::MemoryGrow { .. } => {
                    pop1(&mut stack, &frames);
                    stack.push(AbsVal::Dyn);
                }
                // Default binary ops (including atomic RMW add/sub/and/or/xor/xchg: 2 -> 1).
                _ => {
                    pop1(&mut stack, &frames);
                    pop1(&mut stack, &frames);
                    stack.push(AbsVal::Dyn);
                }
            }
        }
    }

    exact_own_pcs.extend(target_if_pcs.iter().copied());

    // Infer entry PC from handback if no stop/v2_xfer/targetIf PCs were present.
    if exact_own_pcs.is_empty() && !handback_pcs.is_empty() {
        let mut best: Option<u64> = None;
        for &(pc, op_idx) in &handback_pcs {
            if op_idx == 0 {
                best = Some(pc);
                break;
            }
            let cand = pc.wrapping_sub(4u64.wrapping_mul(op_idx));
            if best.is_none_or(|b| cand < b) {
                best = Some(cand);
            }
        }
        if let Some(pc) = best {
            exact_own_pcs.insert(pc);
        }
    }

    let is_v2 = bodies.len() > 1
        && func_type_indices.iter().all(|&t| t == 0)
        && bodies[0].total_locals == 0;
    let kind = if is_v2 {
        ModKind::RegionV2
    } else if stop_pcs.len() >= 2 || has_br_table || target_if_pcs.len() >= 2 {
        ModKind::RegionV1
    } else if stop_pcs.len() == 1 && has_loop {
        ModKind::SelfLoop
    } else {
        ModKind::SingleBlock
    };

    // Merge explicit `"kwemu.fn"` own PCs so PC-ownership resolution sees every fragment PC.
    if let Some(ref meta) = explicit_fn_meta {
        if meta.entry_pc != 0 {
            exact_own_pcs.insert(meta.entry_pc);
        }
        for &pc in &meta.member_pcs {
            exact_own_pcs.insert(pc);
        }
    }

    let mut own_pcs: Vec<u64> = exact_own_pcs.iter().copied().collect();
    own_pcs.sort_unstable();

    let mut raw_edges = Vec::new();
    let mut seen_entry_targets: HashSet<u64> = HashSet::new();
    for (fn_idx, kind, targets) in raw_exit_sites {
        for target_pc in targets {
            if !exact_own_pcs.contains(&target_pc) {
                if fn_idx == entry_func_idx as usize {
                    seen_entry_targets.insert(target_pc);
                }
                raw_edges.push(RawEdge {
                    fn_idx,
                    target_pc,
                    kind,
                });
            }
        }
    }

    let fn_meta = if let Some(meta) = explicit_fn_meta {
        for &exit_pc in &meta.internal_exit_pcs {
            if !exact_own_pcs.contains(&exit_pc) && seen_entry_targets.insert(exit_pc) {
                raw_edges.push(RawEdge {
                    fn_idx: entry_func_idx as usize,
                    target_pc: exit_pc,
                    kind: ExitKind::Done,
                });
            }
        }
        meta
    } else {
        FnFragmentMeta::inferred_legacy(&own_pcs, code_bytes)
    };

    Ok(ParsedModule {
        sha256: input.sha256,
        sha256_hex: input.sha256_hex(),
        compile_idx: input.compile_idx,
        wasm_bytes: input.wasm_bytes.clone(),
        mem0_ty,
        guest_va_ty,
        table_ty,
        types,
        func_type_indices,
        entry_func_idx,
        is_aot_module,
        exported_funcs,
        exported_globals,
        fn_meta,
        globals,
        branch_hints,
        total_branch_hints,
        code_bytes,
        bodies,
        kind,
        has_loop,
        own_pcs,
        raw_edges,
    })
}

// ---------------------------------------------------------------------------
// Tarjan SCC & Pettis-Hansen Hot-Chain PGO Module Ordering
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(super) struct WeightedEdge {
    pub(super) to: usize,
    pub(super) count: usize,
    pub(super) weight: f64,
}

pub(super) fn compute_tarjan_scc(n: usize, adj: &[Vec<WeightedEdge>]) -> Vec<Vec<usize>> {
    let mut next_index = 0i32;
    let mut indices = vec![-1i32; n];
    let mut lowlink = vec![0i32; n];
    let mut on_stack = vec![false; n];
    let mut stack: Vec<usize> = Vec::with_capacity(n);
    let mut sccs: Vec<Vec<usize>> = Vec::new();

    // Iterative Tarjan avoids recursion overflow on large module graphs.
    for start in 0..n {
        if indices[start] != -1 {
            continue;
        }
        let mut call_stack: Vec<(usize, usize)> = vec![(start, 0)];
        indices[start] = next_index;
        lowlink[start] = next_index;
        next_index += 1;
        stack.push(start);
        on_stack[start] = true;

        while let Some(frame) = call_stack.last_mut() {
            let u = frame.0;
            if frame.1 < adj[u].len() {
                let v = adj[u][frame.1].to;
                frame.1 += 1;
                if indices[v] == -1 {
                    indices[v] = next_index;
                    lowlink[v] = next_index;
                    next_index += 1;
                    stack.push(v);
                    on_stack[v] = true;
                    call_stack.push((v, 0));
                } else if on_stack[v] && indices[v] < lowlink[u] {
                    lowlink[u] = indices[v];
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last()
                    && lowlink[u] < lowlink[parent]
                {
                    lowlink[parent] = lowlink[u];
                }
                if lowlink[u] == indices[u] {
                    let mut comp = Vec::new();
                    while let Some(w) = stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == u {
                            break;
                        }
                    }
                    sccs.push(comp);
                }
            }
        }
    }
    sccs
}

pub(super) struct LayoutMetrics {
    pub(super) mean_span_bytes: f64,
    pub(super) within_64k_pct: f64,
    pub(super) adjacent_edges: usize,
}

pub(super) fn eval_layout_metrics(
    modules: &[ParsedModule],
    adj: &[Vec<WeightedEdge>],
    order: &[usize],
) -> LayoutMetrics {
    let n = modules.len();
    let mut offset = vec![0.0f64; n];
    let mut pos_of = vec![0usize; n];
    let mut cursor = 0.0f64;
    for (pos, &idx) in order.iter().enumerate() {
        pos_of[idx] = pos;
        let sz = modules[idx].code_bytes.max(1) as f64;
        offset[idx] = cursor + sz * 0.5;
        cursor += sz;
    }

    let mut span_sum = 0.0f64;
    let mut total_edges = 0usize;
    let mut within_64k = 0usize;
    let mut adjacent = 0usize;

    for u in 0..n {
        for e in &adj[u] {
            let dist = (offset[e.to] - offset[u]).abs();
            span_sum += dist * (e.count as f64);
            total_edges += e.count;
            if dist <= 65536.0 {
                within_64k += e.count;
            }
            if pos_of[e.to].abs_diff(pos_of[u]) == 1 {
                adjacent += e.count;
            }
        }
    }

    if total_edges == 0 {
        LayoutMetrics {
            mean_span_bytes: 0.0,
            within_64k_pct: 100.0,
            adjacent_edges: 0,
        }
    } else {
        LayoutMetrics {
            mean_span_bytes: span_sum / (total_edges as f64),
            within_64k_pct: (within_64k as f64) * 100.0 / (total_edges as f64),
            adjacent_edges: adjacent,
        }
    }
}

pub(super) struct PgoPlan {
    pub(super) order: Vec<usize>,
    pub(super) latest_pc_owner: HashMap<u64, usize>,
    pub(super) scc_count: usize,
    pub(super) multi_node_sccs: usize,
    pub(super) const_exit_sites: usize,
    pub(super) resolved_edges: usize,
    pub(super) naive_metrics: LayoutMetrics,
    pub(super) pgo_metrics: LayoutMetrics,
}

pub(super) fn compute_pgo_layout(modules: &[ParsedModule], enable_pgo: bool) -> PgoPlan {
    let n = modules.len();

    let mut latest_pc_owner: HashMap<u64, usize> = HashMap::new();
    for (i, m) in modules.iter().enumerate() {
        for &pc in &m.own_pcs {
            latest_pc_owner.insert(pc, i);
        }
    }

    let mut superseded = vec![false; n];
    let mut growth_generations = vec![1usize; n];
    for (i, m) in modules.iter().enumerate() {
        if m.own_pcs.is_empty() {
            continue;
        }
        let mut all_covered_later = true;
        let mut targets = HashSet::new();
        for &pc in &m.own_pcs {
            match latest_pc_owner.get(&pc) {
                Some(&latest) if latest > i => {
                    targets.insert(latest);
                }
                _ => {
                    all_covered_later = false;
                    break;
                }
            }
        }
        if all_covered_later {
            superseded[i] = true;
            for t in targets {
                growth_generations[t] += 1;
            }
        }
    }

    let mut adj_map: Vec<BTreeMap<usize, (usize, f64)>> = vec![BTreeMap::new(); n];
    let mut const_exit_sites = 0usize;
    let mut resolved_edges = 0usize;

    for (u, m) in modules.iter().enumerate() {
        for edge in &m.raw_edges {
            const_exit_sites += 1;
            if let Some(&v) = latest_pc_owner.get(&edge.target_pc)
                && v != u
            {
                resolved_edges += 1;
                let ent = adj_map[u].entry(v).or_insert((0, 0.0));
                ent.0 += 1;
                ent.1 += edge.kind.weight();
            }
        }
    }

    let mut in_deg = vec![0usize; n];
    let mut out_deg = vec![0usize; n];
    for (u, m) in adj_map.iter().enumerate() {
        for (&v, &(cnt, _)) in m {
            out_deg[u] += cnt;
            in_deg[v] += cnt;
        }
    }

    let max_compile_idx = modules
        .iter()
        .map(|m| m.compile_idx)
        .max()
        .unwrap_or(1)
        .max(1) as f64;
    let mut heat = vec![1.0f64; n];
    for (u, m) in modules.iter().enumerate() {
        let kind_bonus = match m.kind {
            ModKind::RegionV2 => 4.0,
            ModKind::RegionV1 => 3.5,
            ModKind::SelfLoop => 3.0,
            ModKind::SingleBlock => 1.0,
        };
        let earliness_bonus = 1.0 + 1.5 * (1.0 - (m.compile_idx as f64) / (max_compile_idx + 1.0));
        let growth_bonus = 1.0 + 0.85 * (growth_generations[u].saturating_sub(1) as f64);
        let loop_bonus = if m.has_loop { 1.5 } else { 1.0 };
        let degree_bonus = 1.0 + ((1 + in_deg[u] * 2 + out_deg[u]) as f64).log2();
        let member_bonus = 1.0 + 0.25 * (m.own_pcs.len().clamp(1, 16) as f64);
        let mut score =
            kind_bonus * earliness_bonus * growth_bonus * loop_bonus * degree_bonus * member_bonus;
        if superseded[u] {
            score *= 0.1;
        }
        heat[u] = score;
    }

    let adj: Vec<Vec<WeightedEdge>> = (0..n)
        .map(|u| {
            let mut edges: Vec<WeightedEdge> = adj_map[u]
                .iter()
                .map(|(&v, &(count, base_w))| WeightedEdge {
                    to: v,
                    count,
                    weight: base_w * (heat[u] * heat[v]).sqrt(),
                })
                .collect();
            edges.sort_by(|a, b| {
                b.weight
                    .total_cmp(&a.weight)
                    .then_with(|| b.count.cmp(&a.count))
                    .then_with(|| a.to.cmp(&b.to))
            });
            edges
        })
        .collect();

    let sccs = compute_tarjan_scc(n, &adj);
    let scc_count = sccs.len();
    let multi_node_sccs = sccs.iter().filter(|c| c.len() > 1).count();
    let naive_order: Vec<usize> = (0..n).collect();
    let naive_metrics = eval_layout_metrics(modules, &adj, &naive_order);

    if !enable_pgo || n <= 1 {
        let pgo_metrics = eval_layout_metrics(modules, &adj, &naive_order);
        return PgoPlan {
            order: naive_order,
            latest_pc_owner,
            scc_count,
            multi_node_sccs,
            const_exit_sites,
            resolved_edges,
            naive_metrics,
            pgo_metrics,
        };
    }

    let mut node_scc = vec![0usize; n];
    for (sid, comp) in sccs.iter().enumerate() {
        for &u in comp {
            node_scc[u] = sid;
        }
    }

    let mut scc_heat = vec![0.0f64; scc_count];
    let mut scc_adj: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); scc_count];
    let mut scc_rev_adj: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); scc_count];
    for (sid, comp) in sccs.iter().enumerate() {
        let mut h = 0.0f64;
        for &u in comp {
            h += heat[u];
            for e in &adj[u] {
                let tsid = node_scc[e.to];
                if tsid == sid {
                    h += e.weight * 0.5;
                } else {
                    *scc_adj[sid].entry(tsid).or_insert(0.0) += e.weight;
                    *scc_rev_adj[tsid].entry(sid).or_insert(0.0) += e.weight;
                }
            }
        }
        scc_heat[sid] = h;
    }

    let mut sccs_by_heat: Vec<usize> = (0..scc_count).collect();
    sccs_by_heat.sort_by(|&a, &b| {
        scc_heat[b]
            .total_cmp(&scc_heat[a])
            .then_with(|| sccs[b].len().cmp(&sccs[a].len()))
            .then_with(|| a.cmp(&b))
    });

    // Pettis-Hansen hot-chain SCC ordering.
    let mut scc_placed = vec![false; scc_count];
    let mut scc_order = Vec::with_capacity(scc_count);
    for seed in sccs_by_heat {
        if scc_placed[seed] {
            continue;
        }
        let mut cur = Some(seed);
        while let Some(c) = cur {
            if scc_placed[c] {
                break;
            }
            scc_placed[c] = true;
            scc_order.push(c);
            let mut best_next = None;
            let mut best_w = -1.0f64;
            for (&next_sid, &w) in &scc_adj[c] {
                if !scc_placed[next_sid] && w > best_w {
                    best_w = w;
                    best_next = Some(next_sid);
                }
            }
            if best_next.is_none() {
                for (&prev_sid, &w) in &scc_rev_adj[c] {
                    if !scc_placed[prev_sid] && w > best_w {
                        best_w = w;
                        best_next = Some(prev_sid);
                    }
                }
            }
            cur = best_next;
        }
    }

    // Weighted greedy hot-chain DFS inside each SCC.
    let mut final_order = Vec::with_capacity(n);
    let mut node_visited = vec![false; n];
    for sid in scc_order {
        let mut comp = sccs[sid].clone();
        let in_comp: HashSet<usize> = comp.iter().copied().collect();
        comp.sort_by(|&a, &b| {
            heat[b]
                .total_cmp(&heat[a])
                .then_with(|| modules[a].compile_idx.cmp(&modules[b].compile_idx))
        });
        for start_node in comp {
            if node_visited[start_node] {
                continue;
            }
            let mut dfs_stack = vec![start_node];
            while let Some(u) = dfs_stack.pop() {
                if node_visited[u] {
                    continue;
                }
                node_visited[u] = true;
                final_order.push(u);
                let nexts: Vec<usize> = adj[u]
                    .iter()
                    .filter(|e| in_comp.contains(&e.to) && !node_visited[e.to])
                    .map(|e| e.to)
                    .collect();
                for &v in nexts.iter().rev() {
                    dfs_stack.push(v);
                }
            }
        }
    }

    let pgo_metrics = eval_layout_metrics(modules, &adj, &final_order);
    PgoPlan {
        order: final_order,
        latest_pc_owner,
        scc_count,
        multi_node_sccs,
        const_exit_sites,
        resolved_edges,
        naive_metrics,
        pgo_metrics,
    }
}

// ---------------------------------------------------------------------------
// `tailCallSlot` Pattern Matcher & Unified Super-Module Emitter
// ---------------------------------------------------------------------------

pub(super) struct TailCallMatch {
    pub(super) len: usize,
    pub(super) lt_local: u32,
    pub(super) type_index: u32,
    pub(super) has_i32_wrap: bool,
}

/// Match `kwemu`'s `Emit.tailCallSlot(lt)` sequence:
/// `local.get 0; local.get 1; local.get 2; local.get 3; local.get $lt; i64.const 48; i64.shr_u; [i32.wrap_i64]; return_call_indirect type T table 0`
pub(super) fn match_tail_call_slot(ops: &[(Operator<'_>, u32)], i: usize) -> Option<TailCallMatch> {
    if i + 8 > ops.len() {
        return None;
    }
    if !matches!(ops[i].0, Operator::LocalGet { local_index: 0 })
        || !matches!(ops[i + 1].0, Operator::LocalGet { local_index: 1 })
        || !matches!(ops[i + 2].0, Operator::LocalGet { local_index: 2 })
        || !matches!(ops[i + 3].0, Operator::LocalGet { local_index: 3 })
    {
        return None;
    }
    let Operator::LocalGet {
        local_index: lt_local,
    } = ops[i + 4].0
    else {
        return None;
    };
    if !matches!(ops[i + 5].0, Operator::I64Const { value: 48 })
        || !matches!(ops[i + 6].0, Operator::I64ShrU)
    {
        return None;
    }
    if i + 9 <= ops.len()
        && matches!(ops[i + 7].0, Operator::I32WrapI64)
        && let Operator::ReturnCallIndirect {
            type_index,
            table_index: 0,
        } = ops[i + 8].0
    {
        return Some(TailCallMatch {
            len: 9,
            lt_local,
            type_index,
            has_i32_wrap: true,
        });
    }
    if let Operator::ReturnCallIndirect {
        type_index,
        table_index: 0,
    } = ops[i + 7].0
    {
        return Some(TailCallMatch {
            len: 8,
            lt_local,
            type_index,
            has_i32_wrap: false,
        });
    }
    None
}

pub(super) fn is_kwemu_entry_type(ty: &CanonFuncType) -> bool {
    ty.params == [ValType::I64, ValType::I64, ValType::I64, ValType::I64]
        && ty.results == [ValType::I64]
}

// ---------------------------------------------------------------------------
// Fragment-to-Function Reassembly Pass (`reassemble_fn_groups`) & Stitched
// Function Emission (Flat `loop + br_table` + Zero-Spill `cpu.x[]` Cache)
// ---------------------------------------------------------------------------

pub(super) struct StitchedFnGroup {
    pub(super) group_id: usize,
    #[allow(dead_code)]
    pub(super) fn_entry_pc: u64,
    /// Ordered module indices (`ord_j`) stitched into this unified function (`len >= 2`).
    pub(super) hot_core_ord: Vec<usize>,
    /// Ordered module indices (`ord_j`) outlined as individual helper functions (over budget
    /// or explicitly tagged `FN_FLAG_COLD_OUTLINE`).
    #[allow(dead_code)]
    pub(super) cold_outlined_ord: Vec<usize>,
}

pub(super) struct FnReassemblyPlan {
    pub(super) groups: Vec<StitchedFnGroup>,
    /// Maps `ord_j -> (group_idx, frag_idx_within_hot_core)` for every stitched fragment.
    pub(super) ord_to_stitched: HashMap<usize, (usize, u32)>,
    pub(super) fn_groups_detected: usize,
    pub(super) fragments_reassembled: usize,
    pub(super) functions_stitched: usize,
    pub(super) hot_cold_outlined_fns: usize,
}

pub(super) fn can_stitch_fragment(pm: &ParsedModule) -> bool {
    if pm.is_aot_module || !pm.fn_meta.is_fragment() || pm.fn_meta.fn_entry_pc == 0 {
        return false;
    }
    let entry_fi = pm.entry_func_idx as usize;
    let Some(&ty_idx) = pm.func_type_indices.get(entry_fi) else {
        return false;
    };
    let Some(ty) = pm.types.get(ty_idx as usize) else {
        return false;
    };
    if !is_kwemu_entry_type(ty) {
        return false;
    }
    // Reject non-nullable ref locals (cannot be zero-initialized if live-in across loop).
    for &(_, vt) in &pm.bodies[entry_fi].locals {
        if let ValType::Ref(rt) = vt
            && !rt.nullable
        {
            return false;
        }
    }
    true
}

/// Group input fragments by `fn_entry_pc`, enforce [`SuperMergeBudget`], and partition
/// over-budget giant functions into Hot-Core (stitched) + Cold-Outlined helper functions.
pub(super) fn reassemble_fn_groups(
    parsed_all: &[ParsedModule],
    plan: &PgoPlan,
    orig_to_ordered: &[usize],
    opts: &SuperLinkOptions,
) -> FnReassemblyPlan {
    let mut result = FnReassemblyPlan {
        groups: Vec::new(),
        ord_to_stitched: HashMap::new(),
        fn_groups_detected: 0,
        fragments_reassembled: 0,
        functions_stitched: 0,
        hot_cold_outlined_fns: 0,
    };
    if !opts.reassemble_fragments {
        return result;
    }

    let mut by_fn: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (ord_j, &orig_idx) in plan.order.iter().enumerate() {
        let pm = &parsed_all[orig_idx];
        if can_stitch_fragment(pm) {
            by_fn.entry(pm.fn_meta.fn_entry_pc).or_default().push(ord_j);
        }
    }

    let budget = opts.merge_budget;
    for (fn_entry_pc, mut members) in by_fn {
        if members.len() < 2 {
            continue;
        }
        result.fn_groups_detected += 1;

        let member_set: HashSet<usize> = members.iter().copied().collect();
        let mut intra_in_deg: HashMap<usize, usize> = HashMap::with_capacity(members.len());
        for &src_ord in &members {
            let src_orig = plan.order[src_ord];
            for edge in &parsed_all[src_orig].raw_edges {
                if let Some(&dst_orig) = plan.latest_pc_owner.get(&edge.target_pc) {
                    let dst_ord = orig_to_ordered[dst_orig];
                    if dst_ord != src_ord && member_set.contains(&dst_ord) {
                        *intra_in_deg.entry(dst_ord).or_insert(0) += 1;
                    }
                }
            }
        }

        // Prioritize entry fragment first, then non-cold fragments by intra-group hotness
        // (incoming edges), earliest compile_idx, and entry_pc for deterministic layout.
        members.sort_by(|&a, &b| {
            let pa = &parsed_all[plan.order[a]];
            let pb = &parsed_all[plan.order[b]];
            let a_is_entry = pa.fn_meta.entry_pc == fn_entry_pc && !pa.fn_meta.is_cold_outline();
            let b_is_entry = pb.fn_meta.entry_pc == fn_entry_pc && !pb.fn_meta.is_cold_outline();
            b_is_entry
                .cmp(&a_is_entry)
                .then_with(|| pa.fn_meta.is_cold_outline().cmp(&pb.fn_meta.is_cold_outline()))
                .then_with(|| {
                    intra_in_deg
                        .get(&b)
                        .copied()
                        .unwrap_or(0)
                        .cmp(&intra_in_deg.get(&a).copied().unwrap_or(0))
                })
                .then_with(|| pa.compile_idx.cmp(&pb.compile_idx))
                .then_with(|| pa.fn_meta.entry_pc.cmp(&pb.fn_meta.entry_pc))
        });

        let mut hot_core_ord = Vec::new();
        let mut cold_outlined_ord = Vec::new();
        let mut used_bytes = 0usize;
        let mut used_insns = 0u32;

        for ord_j in members {
            let pm = &parsed_all[plan.order[ord_j]];
            let frag_bytes = pm.bodies[pm.entry_func_idx as usize].body_bytes_len.max(1);
            let frag_insns = pm.fn_meta.insn_count;
            let fits_budget = !pm.fn_meta.is_cold_outline()
                && hot_core_ord.len() < budget.max_fragments_per_fn
                && used_bytes.saturating_add(frag_bytes) <= budget.max_merged_fn_bytes
                && used_insns.saturating_add(frag_insns) <= budget.max_merged_fn_insns;
            if fits_budget {
                used_bytes = used_bytes.saturating_add(frag_bytes);
                used_insns = used_insns.saturating_add(frag_insns);
                hot_core_ord.push(ord_j);
            } else {
                cold_outlined_ord.push(ord_j);
            }
        }

        result.hot_cold_outlined_fns += cold_outlined_ord.len();

        if hot_core_ord.len() >= 2 {
            let group_id = result.groups.len();
            for (frag_k, &ord_j) in hot_core_ord.iter().enumerate() {
                result.ord_to_stitched.insert(ord_j, (group_id, frag_k as u32));
            }
            result.functions_stitched += 1;
            result.fragments_reassembled += hot_core_ord.len();
            result.groups.push(StitchedFnGroup {
                group_id,
                fn_entry_pc,
                hot_core_ord,
                cold_outlined_ord,
            });
        }
    }

    result
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StackOrigin {
    Other,
    LX,
    LCpu,
    LCpuNonNeg,
    LIrq,
    SmallNonNeg,
}

#[derive(Default)]
pub(super) struct PtrLocalAliases {
    pub(super) x32: HashSet<u32>,
    pub(super) cpu32: HashSet<u32>,
    pub(super) irq32: HashSet<u32>,
    pub(super) param0_mutated: bool,
    pub(super) param1_mutated: bool,
    pub(super) param2_mutated: bool,
}

pub(super) fn find_ptr_aliases(ops: &[(Operator<'_>, u32)]) -> PtrLocalAliases {
    let mut aliases = PtrLocalAliases::default();
    let mut write_counts: HashMap<u32, usize> = HashMap::new();
    for (op, _) in ops {
        match *op {
            Operator::LocalSet { local_index } | Operator::LocalTee { local_index } => {
                *write_counts.entry(local_index).or_insert(0) += 1;
                if local_index == 0 {
                    aliases.param0_mutated = true;
                } else if local_index == 1 {
                    aliases.param1_mutated = true;
                } else if local_index == 2 {
                    aliases.param2_mutated = true;
                }
            }
            _ => {}
        }
    }
    for i in 2..ops.len() {
        let local_idx = match ops[i].0 {
            Operator::LocalSet { local_index } | Operator::LocalTee { local_index } => local_index,
            _ => continue,
        };
        if local_idx < 4 || write_counts.get(&local_idx).copied().unwrap_or(0) != 1 {
            continue;
        }
        if !matches!(ops[i - 1].0, Operator::I32WrapI64) {
            continue;
        }
        match ops[i - 2].0 {
            Operator::LocalGet { local_index: 0 } if !aliases.param0_mutated => {
                aliases.x32.insert(local_idx);
            }
            Operator::LocalGet { local_index: 1 } if !aliases.param1_mutated => {
                aliases.cpu32.insert(local_idx);
            }
            Operator::LocalGet { local_index: 2 } if !aliases.param2_mutated => {
                aliases.irq32.insert(local_idx);
            }
            _ => {}
        }
    }
    aliases
}

pub(super) fn pop_origin(stack: &mut Vec<StackOrigin>, frames: &[ControlFrame]) -> StackOrigin {
    let base = frames.last().map_or(0, |f| f.base);
    if stack.len() > base {
        stack.pop().unwrap_or(StackOrigin::Other)
    } else {
        StackOrigin::Other
    }
}

pub(super) fn peek_origin_from_top(stack: &[StackOrigin], frames: &[ControlFrame], depth: usize) -> StackOrigin {
    let base = frames.last().map_or(0, |f| f.base);
    if stack.len() > base + depth {
        stack[stack.len() - 1 - depth]
    } else {
        StackOrigin::Other
    }
}

pub(super) fn step_stack_origin(
    op: &Operator<'_>,
    stack: &mut Vec<StackOrigin>,
    frames: &mut Vec<ControlFrame>,
    types: &[CanonFuncType],
    func_type_indices: &[u32],
    aliases: &PtrLocalAliases,
) {
    match *op {
        Operator::Unreachable | Operator::Return => {
            if let Some(top) = frames.last() {
                stack.truncate(top.base);
            }
        }
        Operator::Nop | Operator::AtomicFence { .. } => {}
        Operator::Block { blockty } | Operator::Loop { blockty } | Operator::If { blockty } => {
            if matches!(op, Operator::If { .. }) {
                pop_origin(stack, frames);
            }
            let (np, nr) = match blockty {
                wasmparser::BlockType::Empty => (0, 0),
                wasmparser::BlockType::Type(_) => (0, 1),
                wasmparser::BlockType::FuncType(idx) => types
                    .get(idx as usize)
                    .map_or((0, 0), |t| (t.params.len(), t.results.len())),
            };
            let base = stack.len().saturating_sub(np);
            frames.push(ControlFrame {
                base,
                n_results: nr,
            });
        }
        Operator::Else => {
            if let Some(top) = frames.last() {
                stack.truncate(top.base);
            }
        }
        Operator::End => {
            if let Some(fin) = frames.pop() {
                stack.truncate(fin.base);
                for _ in 0..fin.n_results {
                    stack.push(StackOrigin::Other);
                }
            }
        }
        Operator::Br { .. } | Operator::BrTable { .. } => {
            if let Some(top) = frames.last() {
                stack.truncate(top.base);
            }
        }
        Operator::BrIf { .. } => {
            pop_origin(stack, frames);
        }
        Operator::Call { function_index } | Operator::ReturnCall { function_index } => {
            let (np, nr) = func_type_indices
                .get(function_index as usize)
                .and_then(|&ti| types.get(ti as usize))
                .map_or((0, 0), |t| (t.params.len(), t.results.len()));
            for _ in 0..np {
                pop_origin(stack, frames);
            }
            if matches!(op, Operator::ReturnCall { .. }) {
                if let Some(top) = frames.last() {
                    stack.truncate(top.base);
                }
            } else {
                for _ in 0..nr {
                    stack.push(StackOrigin::Other);
                }
            }
        }
        Operator::CallIndirect { type_index, .. }
        | Operator::ReturnCallIndirect { type_index, .. } => {
            let (np, nr) = types
                .get(type_index as usize)
                .map_or((0, 0), |t| (t.params.len(), t.results.len()));
            for _ in 0..(np + 1) {
                pop_origin(stack, frames);
            }
            if matches!(op, Operator::ReturnCallIndirect { .. }) {
                if let Some(top) = frames.last() {
                    stack.truncate(top.base);
                }
            } else {
                for _ in 0..nr {
                    stack.push(StackOrigin::Other);
                }
            }
        }
        Operator::Drop => {
            pop_origin(stack, frames);
        }
        Operator::Select | Operator::TypedSelect { .. } => {
            let _c = pop_origin(stack, frames);
            let _b = pop_origin(stack, frames);
            let _a = pop_origin(stack, frames);
            stack.push(StackOrigin::Other);
        }
        Operator::LocalGet { local_index } => {
            let orig = if local_index == 0 && !aliases.param0_mutated {
                StackOrigin::LX
            } else if local_index == 1 && !aliases.param1_mutated {
                StackOrigin::LCpu
            } else if local_index == 2 && !aliases.param2_mutated {
                StackOrigin::LIrq
            } else if aliases.x32.contains(&local_index) {
                StackOrigin::LX
            } else if aliases.cpu32.contains(&local_index) {
                StackOrigin::LCpu
            } else if aliases.irq32.contains(&local_index) {
                StackOrigin::LIrq
            } else {
                StackOrigin::Other
            };
            stack.push(orig);
        }
        Operator::LocalSet { .. } | Operator::GlobalSet { .. } => {
            pop_origin(stack, frames);
        }
        Operator::LocalTee { .. } => {
            let v = pop_origin(stack, frames);
            stack.push(v);
        }
        Operator::I32WrapI64 => {
            let v = pop_origin(stack, frames);
            let out = match v {
                StackOrigin::LX
                | StackOrigin::LCpu
                | StackOrigin::LCpuNonNeg
                | StackOrigin::LIrq
                | StackOrigin::SmallNonNeg => v,
                StackOrigin::Other => StackOrigin::Other,
            };
            stack.push(out);
        }
        Operator::I32Const { value } => {
            if (0..0x0100_0000).contains(&value) {
                stack.push(StackOrigin::SmallNonNeg);
            } else {
                stack.push(StackOrigin::Other);
            }
        }
        Operator::I64Const { value } => {
            if (0..0x0100_0000).contains(&value) {
                stack.push(StackOrigin::SmallNonNeg);
            } else {
                stack.push(StackOrigin::Other);
            }
        }
        Operator::I32And | Operator::I64And => {
            let b = pop_origin(stack, frames);
            let a = pop_origin(stack, frames);
            if a == StackOrigin::SmallNonNeg || b == StackOrigin::SmallNonNeg {
                stack.push(StackOrigin::SmallNonNeg);
            } else {
                stack.push(StackOrigin::Other);
            }
        }
        Operator::I32Add | Operator::I64Add => {
            let b = pop_origin(stack, frames);
            let a = pop_origin(stack, frames);
            let is_cpu = |o| matches!(o, StackOrigin::LCpu | StackOrigin::LCpuNonNeg);
            if (is_cpu(a) && b == StackOrigin::SmallNonNeg)
                || (is_cpu(b) && a == StackOrigin::SmallNonNeg)
            {
                stack.push(StackOrigin::LCpuNonNeg);
            } else {
                stack.push(StackOrigin::Other);
            }
        }
        Operator::GlobalGet { .. }
        | Operator::F32Const { .. }
        | Operator::F64Const { .. }
        | Operator::V128Const { .. }
        | Operator::MemorySize { .. }
        | Operator::RefNull { .. }
        | Operator::RefFunc { .. } => {
            stack.push(StackOrigin::Other);
        }
        Operator::I32Store { .. }
        | Operator::I64Store { .. }
        | Operator::F32Store { .. }
        | Operator::F64Store { .. }
        | Operator::I32Store8 { .. }
        | Operator::I32Store16 { .. }
        | Operator::I64Store8 { .. }
        | Operator::I64Store16 { .. }
        | Operator::I64Store32 { .. }
        | Operator::I32AtomicStore { .. }
        | Operator::I64AtomicStore { .. }
        | Operator::I32AtomicStore8 { .. }
        | Operator::I32AtomicStore16 { .. }
        | Operator::I64AtomicStore8 { .. }
        | Operator::I64AtomicStore16 { .. }
        | Operator::I64AtomicStore32 { .. }
        | Operator::V128Store { .. }
        | Operator::V128Store8Lane { .. }
        | Operator::V128Store16Lane { .. }
        | Operator::V128Store32Lane { .. }
        | Operator::V128Store64Lane { .. }
        | Operator::TableSet { .. } => {
            pop_origin(stack, frames);
            pop_origin(stack, frames);
        }
        Operator::MemoryCopy { .. }
        | Operator::MemoryFill { .. }
        | Operator::TableCopy { .. }
        | Operator::TableFill { .. } => {
            pop_origin(stack, frames);
            pop_origin(stack, frames);
            pop_origin(stack, frames);
        }
        Operator::I64Add128 | Operator::I64Sub128 => {
            for _ in 0..4 {
                pop_origin(stack, frames);
            }
            stack.push(StackOrigin::Other);
            stack.push(StackOrigin::Other);
        }
        Operator::I64MulWideS | Operator::I64MulWideU => {
            pop_origin(stack, frames);
            pop_origin(stack, frames);
            stack.push(StackOrigin::Other);
            stack.push(StackOrigin::Other);
        }
        Operator::V128Bitselect
        | Operator::F32x4RelaxedMadd
        | Operator::F32x4RelaxedNmadd
        | Operator::F64x2RelaxedMadd
        | Operator::F64x2RelaxedNmadd
        | Operator::I8x16RelaxedLaneselect
        | Operator::I16x8RelaxedLaneselect
        | Operator::I32x4RelaxedLaneselect
        | Operator::I64x2RelaxedLaneselect
        | Operator::I32x4RelaxedDotI8x16I7x16AddS
        | Operator::I32AtomicRmwCmpxchg { .. }
        | Operator::I64AtomicRmwCmpxchg { .. }
        | Operator::I32AtomicRmw8CmpxchgU { .. }
        | Operator::I32AtomicRmw16CmpxchgU { .. }
        | Operator::I64AtomicRmw8CmpxchgU { .. }
        | Operator::I64AtomicRmw16CmpxchgU { .. }
        | Operator::I64AtomicRmw32CmpxchgU { .. } => {
            pop_origin(stack, frames);
            pop_origin(stack, frames);
            pop_origin(stack, frames);
            stack.push(StackOrigin::Other);
        }
        Operator::I32Load { .. }
        | Operator::I64Load { .. }
        | Operator::F32Load { .. }
        | Operator::F64Load { .. }
        | Operator::I32Load8S { .. }
        | Operator::I32Load8U { .. }
        | Operator::I32Load16S { .. }
        | Operator::I32Load16U { .. }
        | Operator::I64Load8S { .. }
        | Operator::I64Load8U { .. }
        | Operator::I64Load16S { .. }
        | Operator::I64Load16U { .. }
        | Operator::I64Load32S { .. }
        | Operator::I64Load32U { .. }
        | Operator::I32AtomicLoad { .. }
        | Operator::I64AtomicLoad { .. }
        | Operator::I32AtomicLoad8U { .. }
        | Operator::I32AtomicLoad16U { .. }
        | Operator::I64AtomicLoad8U { .. }
        | Operator::I64AtomicLoad16U { .. }
        | Operator::I64AtomicLoad32U { .. }
        | Operator::V128Load { .. }
        | Operator::V128Load8x8S { .. }
        | Operator::V128Load8x8U { .. }
        | Operator::V128Load16x4S { .. }
        | Operator::V128Load16x4U { .. }
        | Operator::V128Load32x2S { .. }
        | Operator::V128Load32x2U { .. }
        | Operator::V128Load8Splat { .. }
        | Operator::V128Load16Splat { .. }
        | Operator::V128Load32Splat { .. }
        | Operator::V128Load64Splat { .. }
        | Operator::V128Load32Zero { .. }
        | Operator::V128Load64Zero { .. }
        | Operator::I32Eqz
        | Operator::I64Eqz
        | Operator::I32Clz
        | Operator::I32Ctz
        | Operator::I32Popcnt
        | Operator::I64Clz
        | Operator::I64Ctz
        | Operator::I64Popcnt
        | Operator::I64ExtendI32S
        | Operator::I64ExtendI32U
        | Operator::I32Extend8S
        | Operator::I32Extend16S
        | Operator::I64Extend8S
        | Operator::I64Extend16S
        | Operator::I64Extend32S
        | Operator::F32Abs
        | Operator::F32Neg
        | Operator::F32Ceil
        | Operator::F32Floor
        | Operator::F32Trunc
        | Operator::F32Nearest
        | Operator::F32Sqrt
        | Operator::F64Abs
        | Operator::F64Neg
        | Operator::F64Ceil
        | Operator::F64Floor
        | Operator::F64Trunc
        | Operator::F64Nearest
        | Operator::F64Sqrt
        | Operator::I32TruncF32S
        | Operator::I32TruncF32U
        | Operator::I32TruncF64S
        | Operator::I32TruncF64U
        | Operator::I64TruncF32S
        | Operator::I64TruncF32U
        | Operator::I64TruncF64S
        | Operator::I64TruncF64U
        | Operator::I32TruncSatF32S
        | Operator::I32TruncSatF32U
        | Operator::I32TruncSatF64S
        | Operator::I32TruncSatF64U
        | Operator::I64TruncSatF32S
        | Operator::I64TruncSatF32U
        | Operator::I64TruncSatF64S
        | Operator::I64TruncSatF64U
        | Operator::F32ConvertI32S
        | Operator::F32ConvertI32U
        | Operator::F32ConvertI64S
        | Operator::F32ConvertI64U
        | Operator::F32DemoteF64
        | Operator::F64ConvertI32S
        | Operator::F64ConvertI32U
        | Operator::F64ConvertI64S
        | Operator::F64ConvertI64U
        | Operator::F64PromoteF32
        | Operator::I32ReinterpretF32
        | Operator::I64ReinterpretF64
        | Operator::F32ReinterpretI32
        | Operator::F64ReinterpretI64
        | Operator::RefIsNull
        | Operator::TableGet { .. }
        | Operator::MemoryGrow { .. } => {
            pop_origin(stack, frames);
            stack.push(StackOrigin::Other);
        }
        _ => {
            pop_origin(stack, frames);
            pop_origin(stack, frames);
            stack.push(StackOrigin::Other);
        }
    }
}

pub(super) fn memarg_of_mem_op(op: &Operator<'_>) -> Option<(wasmparser::MemArg, bool, bool)> {
    // Returns `(memarg, is_store, is_atomic)`.
    match *op {
        Operator::I64Load { memarg }
        | Operator::I32Load { memarg }
        | Operator::F32Load { memarg }
        | Operator::F64Load { memarg }
        | Operator::I32Load8S { memarg }
        | Operator::I32Load8U { memarg }
        | Operator::I32Load16S { memarg }
        | Operator::I32Load16U { memarg }
        | Operator::I64Load8S { memarg }
        | Operator::I64Load8U { memarg }
        | Operator::I64Load16S { memarg }
        | Operator::I64Load16U { memarg }
        | Operator::I64Load32S { memarg }
        | Operator::I64Load32U { memarg }
        | Operator::V128Load { memarg }
        | Operator::V128Load8x8S { memarg }
        | Operator::V128Load8x8U { memarg }
        | Operator::V128Load16x4S { memarg }
        | Operator::V128Load16x4U { memarg }
        | Operator::V128Load32x2S { memarg }
        | Operator::V128Load32x2U { memarg }
        | Operator::V128Load8Splat { memarg }
        | Operator::V128Load16Splat { memarg }
        | Operator::V128Load32Splat { memarg }
        | Operator::V128Load64Splat { memarg }
        | Operator::V128Load32Zero { memarg }
        | Operator::V128Load64Zero { memarg } => Some((memarg, false, false)),
        Operator::I64Store { memarg }
        | Operator::I32Store { memarg }
        | Operator::F32Store { memarg }
        | Operator::F64Store { memarg }
        | Operator::I32Store8 { memarg }
        | Operator::I32Store16 { memarg }
        | Operator::I64Store8 { memarg }
        | Operator::I64Store16 { memarg }
        | Operator::I64Store32 { memarg }
        | Operator::V128Store { memarg }
        | Operator::V128Store8Lane { memarg, .. }
        | Operator::V128Store16Lane { memarg, .. }
        | Operator::V128Store32Lane { memarg, .. }
        | Operator::V128Store64Lane { memarg, .. } => Some((memarg, true, false)),
        Operator::I32AtomicLoad { memarg }
        | Operator::I64AtomicLoad { memarg }
        | Operator::I32AtomicLoad8U { memarg }
        | Operator::I32AtomicLoad16U { memarg }
        | Operator::I64AtomicLoad8U { memarg }
        | Operator::I64AtomicLoad16U { memarg }
        | Operator::I64AtomicLoad32U { memarg } => Some((memarg, false, true)),
        Operator::I32AtomicStore { memarg }
        | Operator::I64AtomicStore { memarg }
        | Operator::I32AtomicStore8 { memarg }
        | Operator::I32AtomicStore16 { memarg }
        | Operator::I64AtomicStore8 { memarg }
        | Operator::I64AtomicStore16 { memarg }
        | Operator::I64AtomicStore32 { memarg }
        | Operator::I32AtomicRmwAdd { memarg }
        | Operator::I64AtomicRmwAdd { memarg }
        | Operator::I32AtomicRmw8AddU { memarg }
        | Operator::I32AtomicRmw16AddU { memarg }
        | Operator::I64AtomicRmw8AddU { memarg }
        | Operator::I64AtomicRmw16AddU { memarg }
        | Operator::I64AtomicRmw32AddU { memarg }
        | Operator::I32AtomicRmwSub { memarg }
        | Operator::I64AtomicRmwSub { memarg }
        | Operator::I32AtomicRmw8SubU { memarg }
        | Operator::I32AtomicRmw16SubU { memarg }
        | Operator::I64AtomicRmw8SubU { memarg }
        | Operator::I64AtomicRmw16SubU { memarg }
        | Operator::I64AtomicRmw32SubU { memarg }
        | Operator::I32AtomicRmwAnd { memarg }
        | Operator::I64AtomicRmwAnd { memarg }
        | Operator::I32AtomicRmw8AndU { memarg }
        | Operator::I32AtomicRmw16AndU { memarg }
        | Operator::I64AtomicRmw8AndU { memarg }
        | Operator::I64AtomicRmw16AndU { memarg }
        | Operator::I64AtomicRmw32AndU { memarg }
        | Operator::I32AtomicRmwOr { memarg }
        | Operator::I64AtomicRmwOr { memarg }
        | Operator::I32AtomicRmw8OrU { memarg }
        | Operator::I32AtomicRmw16OrU { memarg }
        | Operator::I64AtomicRmw8OrU { memarg }
        | Operator::I64AtomicRmw16OrU { memarg }
        | Operator::I64AtomicRmw32OrU { memarg }
        | Operator::I32AtomicRmwXor { memarg }
        | Operator::I64AtomicRmwXor { memarg }
        | Operator::I32AtomicRmw8XorU { memarg }
        | Operator::I32AtomicRmw16XorU { memarg }
        | Operator::I64AtomicRmw8XorU { memarg }
        | Operator::I64AtomicRmw16XorU { memarg }
        | Operator::I64AtomicRmw32XorU { memarg }
        | Operator::I32AtomicRmwXchg { memarg }
        | Operator::I64AtomicRmwXchg { memarg }
        | Operator::I32AtomicRmw8XchgU { memarg }
        | Operator::I32AtomicRmw16XchgU { memarg }
        | Operator::I64AtomicRmw8XchgU { memarg }
        | Operator::I64AtomicRmw16XchgU { memarg }
        | Operator::I64AtomicRmw32XchgU { memarg }
        | Operator::I32AtomicRmwCmpxchg { memarg }
        | Operator::I64AtomicRmwCmpxchg { memarg }
        | Operator::I32AtomicRmw8CmpxchgU { memarg }
        | Operator::I32AtomicRmw16CmpxchgU { memarg }
        | Operator::I64AtomicRmw8CmpxchgU { memarg }
        | Operator::I64AtomicRmw16CmpxchgU { memarg }
        | Operator::I64AtomicRmw32CmpxchgU { memarg } => Some((memarg, true, true)),
        _ => None,
    }
}

pub(super) fn is_disjoint_from_cpu_x(origin: StackOrigin, memarg: wasmparser::MemArg) -> bool {
    if memarg.target != ParseMemArgTarget::Memory(0) {
        return true;
    }
    match origin {
        StackOrigin::LIrq => true,
        StackOrigin::LX | StackOrigin::LCpu | StackOrigin::LCpuNonNeg => memarg.offset >= 256,
        _ => false,
    }
}

pub(super) fn cpu_x_reg_slot(origin: StackOrigin, memarg: wasmparser::MemArg) -> Option<u32> {
    if memarg.target == ParseMemArgTarget::Memory(0)
        && origin == StackOrigin::LX
        && memarg.offset < 256
        && memarg.offset.is_multiple_of(8)
    {
        Some((memarg.offset / 8) as u32)
    } else {
        None
    }
}

pub(super) fn analyze_fn_group_reg_cache(
    parsed_all: &[ParsedModule],
    plan: &PgoPlan,
    hot_core_ord: &[usize],
    has_memory: bool,
) -> Result<Vec<u32>> {
    if !has_memory {
        return Ok(Vec::new());
    }
    let mut read_mask = 0u32;
    let mut write_mask = 0u32;
    let mut unsafe_mask = 0u32;

    for &ord_j in hot_core_ord {
        let pm = &parsed_all[plan.order[ord_j]];
        let fi = pm.entry_func_idx as usize;
        let fb = &pm.bodies[fi];
        let body = wasmparser::FunctionBody::new(wasmparser::BinaryReader::new(
            &pm.wasm_bytes[fb.body_range.clone()],
            fb.body_start,
        ));
        let mut ops: Vec<(Operator<'_>, u32)> = Vec::with_capacity(fb.body_bytes_len / 2);
        for item in body.get_operators_reader()?.into_iter_with_offsets() {
            let (op, abs_off) = item?;
            ops.push((op, (abs_off - fb.body_start) as u32));
        }
        let aliases = find_ptr_aliases(&ops);
        if aliases.param0_mutated {
            return Ok(Vec::new());
        }

        let mut stack: Vec<StackOrigin> = Vec::with_capacity(32);
        let mut frames: Vec<ControlFrame> = vec![ControlFrame {
            base: 0,
            n_results: 1,
        }];
        for (op, _) in &ops {
            match *op {
                Operator::I64Load { memarg } => {
                    let addr = peek_origin_from_top(&stack, &frames, 0);
                    if let Some(r) = cpu_x_reg_slot(addr, memarg) {
                        read_mask |= 1u32 << r;
                    }
                }
                Operator::I64Store { memarg } => {
                    let addr = peek_origin_from_top(&stack, &frames, 1);
                    if let Some(r) = cpu_x_reg_slot(addr, memarg) {
                        write_mask |= 1u32 << r;
                    }
                }
                _ => {
                    if let Some((memarg, is_store, _is_atomic)) = memarg_of_mem_op(op)
                        && memarg.target == ParseMemArgTarget::Memory(0)
                    {
                        let addr = peek_origin_from_top(&stack, &frames, usize::from(is_store));
                        if addr == StackOrigin::LX && memarg.offset < 256 {
                            let r0 = (memarg.offset / 8) as u32;
                            unsafe_mask |= 1u32 << r0;
                            if r0 + 1 < 32 {
                                unsafe_mask |= 1u32 << (r0 + 1);
                            }
                        }
                    }
                }
            }
            step_stack_origin(
                op,
                &mut stack,
                &mut frames,
                &pm.types,
                &pm.func_type_indices,
                &aliases,
            );
        }
    }

    let shared_mask = (read_mask & write_mask) & !unsafe_mask;
    let mut regs = Vec::new();
    for r in 0..32u32 {
        if (shared_mask & (1u32 << r)) != 0 {
            regs.push(r);
        }
    }
    Ok(regs)
}

pub(super) fn find_live_in_declared_locals(ops: &[(Operator<'_>, u32)], param_count: u32) -> Vec<u32> {
    let mut definitely_written: HashSet<u32> = HashSet::new();
    let mut live_in: HashSet<u32> = HashSet::new();
    let mut in_straight_line = true;

    for (op, _) in ops {
        match *op {
            Operator::LocalGet { local_index } => {
                if local_index >= param_count && !definitely_written.contains(&local_index) {
                    live_in.insert(local_index);
                }
            }
            Operator::LocalSet { local_index } | Operator::LocalTee { local_index } => {
                if in_straight_line && local_index >= param_count {
                    definitely_written.insert(local_index);
                }
            }
            Operator::Block { .. }
            | Operator::Loop { .. }
            | Operator::If { .. }
            | Operator::Else
            | Operator::Br { .. }
            | Operator::BrIf { .. }
            | Operator::BrTable { .. }
            | Operator::Return
            | Operator::ReturnCall { .. }
            | Operator::ReturnCallIndirect { .. }
            | Operator::Unreachable => {
                in_straight_line = false;
            }
            _ => {}
        }
    }
    let mut out: Vec<u32> = live_in.into_iter().collect();
    out.sort_unstable();
    out
}

pub(super) fn emit_zero_local(func: &mut Function, local_idx: u32, vt: ValType) {
    match vt {
        ValType::I32 => {
            func.instruction(&Instruction::I32Const(0));
        }
        ValType::I64 => {
            func.instruction(&Instruction::I64Const(0));
        }
        ValType::F32 => {
            func.instruction(&Instruction::F32Const(0.0f32.into()));
        }
        ValType::F64 => {
            func.instruction(&Instruction::F64Const(0.0f64.into()));
        }
        ValType::V128 => {
            func.instruction(&Instruction::V128Const(0));
        }
        ValType::Ref(rt) => {
            func.instruction(&Instruction::RefNull(rt.heap_type));
        }
    }
    func.instruction(&Instruction::LocalSet(local_idx));
}

pub(super) fn remap_local_inst<'a>(inst: Instruction<'a>, local_map: &[u32]) -> Instruction<'a> {
    match inst {
        Instruction::LocalGet(l) => Instruction::LocalGet(local_map[l as usize]),
        Instruction::LocalSet(l) => Instruction::LocalSet(local_map[l as usize]),
        Instruction::LocalTee(l) => Instruction::LocalTee(local_map[l as usize]),
        other => other,
    }
}

pub(super) fn emit_flush_dirty_regs(
    func: &mut Function,
    is_mem32: bool,
    rdirty_local: u32,
    r_shared_locals: &[(u32, u32)],
) {
    if r_shared_locals.is_empty() {
        return;
    }
    func.instruction(&Instruction::LocalGet(rdirty_local));
    func.instruction(&Instruction::If(BlockType::Empty));
    for &(reg, rx_local) in r_shared_locals {
        let mask = (1u32 << reg) as i32;
        func.instruction(&Instruction::LocalGet(rdirty_local));
        func.instruction(&Instruction::I32Const(mask));
        func.instruction(&Instruction::I32And);
        func.instruction(&Instruction::If(BlockType::Empty));
        func.instruction(&Instruction::LocalGet(0));
        if is_mem32 {
            func.instruction(&Instruction::I32WrapI64);
        }
        func.instruction(&Instruction::LocalGet(rx_local));
        func.instruction(&Instruction::I64Store(MemArg {
            offset: u64::from(reg) * 8,
            align: 3,
            target: EncMemArgTarget::Memory(0),
            ordering: None,
        }));
        func.instruction(&Instruction::End);
    }
    func.instruction(&Instruction::I32Const(0));
    func.instruction(&Instruction::LocalSet(rdirty_local));
    func.instruction(&Instruction::End);
}

pub(super) struct StitchedEmitContext<'a> {
    pub(super) parsed_all: &'a [ParsedModule],
    pub(super) plan: &'a PgoPlan,
    pub(super) orig_to_ordered: &'a [usize],
    pub(super) per_ord_type_map: &'a [Vec<u32>],
    pub(super) dedup_types: &'a [CanonFuncType],
    pub(super) func_base: &'a [u32],
    pub(super) global_base: &'a [u32],
    pub(super) entry_func_global: &'a [u32],
    pub(super) ord_to_stitched: &'a HashMap<usize, (usize, u32)>,
    pub(super) opts: &'a SuperLinkOptions,
    pub(super) has_memory: bool,
    pub(super) is_mem32: bool,
    pub(super) has_table: bool,
    pub(super) any_input_branch_hints: bool,
}

pub(super) struct StitchedEmitResult {
    pub(super) func: Function,
    pub(super) hints: Vec<EncBranchHint>,
    pub(super) rewritten_chain_sites: usize,
    pub(super) direct_call_guards: usize,
    pub(super) intra_fn_hops_eliminated: usize,
}

/// Emit ONE unified Wasm function `$fn_merged_{group_id}` stitching all fragments in
/// `group.hot_core_ord` via a flat `loop + br_table` dispatcher, shared typed local pool,
/// zero-spill `cpu.x[]` register shadow cache, SMC-safe `$g_tidx` intra-function `br $dispatch`
/// rewrites, and guarded direct `return_call` to cold-outlined / external targets.
pub(super) fn emit_stitched_fn_group(
    group: &StitchedFnGroup,
    ctx: &StitchedEmitContext<'_>,
) -> Result<StitchedEmitResult> {
    let m_count = group.hot_core_ord.len();
    let r_shared = analyze_fn_group_reg_cache(
        ctx.parsed_all,
        ctx.plan,
        &group.hot_core_ord,
        ctx.has_memory,
    )?;

    // Build shared typed local pool across all M fragments (params 0..3 = kwemu i64x4, param 4 = $frag_idx: i32).
    let mut max_by_type: Vec<(ValType, u32)> = Vec::new();
    let mut frag_local_types: Vec<Vec<ValType>> = Vec::with_capacity(m_count);

    for &ord_j in &group.hot_core_ord {
        let pm = &ctx.parsed_all[ctx.plan.order[ord_j]];
        let fb = &pm.bodies[pm.entry_func_idx as usize];
        let mut expanded = Vec::with_capacity(fb.total_locals as usize);
        let mut counts: HashMap<ValType, u32> = HashMap::new();
        for &(cnt, vt) in &fb.locals {
            for _ in 0..cnt {
                expanded.push(vt);
            }
            *counts.entry(vt).or_insert(0) += cnt;
        }
        for (vt, cnt) in counts {
            if let Some(slot) = max_by_type.iter_mut().find(|(t, _)| *t == vt) {
                slot.1 = slot.1.max(cnt);
            } else {
                max_by_type.push((vt, cnt));
            }
        }
        frag_local_types.push(expanded);
    }

    // Assign contiguous local indices starting at index 5.
    let mut next_local = 5u32;
    let mut type_pool_base: HashMap<ValType, u32> = HashMap::new();
    let mut declared_locals: Vec<(u32, ValType)> = Vec::new();
    for &(vt, cnt) in &max_by_type {
        if cnt > 0 {
            type_pool_base.insert(vt, next_local);
            declared_locals.push((cnt, vt));
            next_local += cnt;
        }
    }

    let mut local_maps: Vec<Vec<u32>> = Vec::with_capacity(m_count);
    for expanded in &frag_local_types {
        let mut map = Vec::with_capacity(4 + expanded.len());
        map.extend_from_slice(&[0, 1, 2, 3]);
        let mut used: HashMap<ValType, u32> = HashMap::new();
        for &vt in expanded {
            let offset = used.entry(vt).or_insert(0);
            let idx = type_pool_base[&vt] + *offset;
            *offset += 1;
            map.push(idx);
        }
        local_maps.push(map);
    }

    // Scratch local for `tailCallSlot` table-slot index extraction.
    let tidx_local = next_local;
    declared_locals.push((1, ValType::I32));
    next_local += 1;

    // Optional zero-spill `cpu.x[]` register shadow cache locals.
    let mut rvalid_local = 0u32;
    let mut rdirty_local = 0u32;
    let mut tmp_addr_local = 0u32;
    let mut r_shared_locals: Vec<(u32, u32)> = Vec::with_capacity(r_shared.len());
    let mut reg_to_local: HashMap<u32, u32> = HashMap::with_capacity(r_shared.len());
    if !r_shared.is_empty() {
        rvalid_local = next_local;
        rdirty_local = next_local + 1;
        declared_locals.push((2, ValType::I32));
        next_local += 2;

        tmp_addr_local = next_local;
        declared_locals.push((1, if ctx.is_mem32 { ValType::I32 } else { ValType::I64 }));
        next_local += 1;

        declared_locals.push((r_shared.len() as u32, ValType::I64));
        for &r in &r_shared {
            r_shared_locals.push((r, next_local));
            reg_to_local.insert(r, next_local);
            next_local += 1;
        }
    }

    let mut func = Function::new(declared_locals);
    let mut new_hints: Vec<EncBranchHint> = Vec::new();
    let mut rewritten_chain_sites = 0usize;
    let mut direct_call_guards = 0usize;
    let mut intra_fn_hops_eliminated = 0usize;

    // Emit outer `loop $dispatch` + nested `block $case_{M-1} .. block $case_0` + `br_table`.
    func.instruction(&Instruction::Loop(BlockType::Empty));
    for _ in 0..m_count {
        func.instruction(&Instruction::Block(BlockType::Empty));
    }
    func.instruction(&Instruction::LocalGet(4)); // $frag_idx
    let br_targets: Vec<u32> = (0..m_count as u32).collect();
    func.instruction(&Instruction::BrTable(br_targets.into(), 0));

    for (frag_k, &ord_j) in group.hot_core_ord.iter().enumerate() {
        let orig_idx = ctx.plan.order[ord_j];
        let pm = &ctx.parsed_all[orig_idx];
        let fi = pm.entry_func_idx as usize;
        let fb = &pm.bodies[fi];
        let tmap = &ctx.per_ord_type_map[ord_j];
        let lmap = &local_maps[frag_k];
        let old_fn_hints = pm.branch_hints.get(&(fi as u32));

        let mut reencoder = SuperReencoder {
            func_base: ctx.func_base[ord_j],
            global_base: ctx.global_base[ord_j],
            type_map: tmap,
        };

        // Close `$case_{frag_k}` so execution lands at Fragment `frag_k`.
        func.instruction(&Instruction::End);

        // Parse fragment operators with relative offsets.
        let body = wasmparser::FunctionBody::new(wasmparser::BinaryReader::new(
            &pm.wasm_bytes[fb.body_range.clone()],
            fb.body_start,
        ));
        let mut ops: Vec<(Operator<'_>, u32)> = Vec::with_capacity(fb.body_bytes_len / 2);
        for item in body.get_operators_reader()?.into_iter_with_offsets() {
            let (op, abs_off) = item?;
            ops.push((op, (abs_off - fb.body_start) as u32));
        }

        // Zero-initialize any declared locals that may be read before written in this fragment.
        for live_l in find_live_in_declared_locals(&ops, 4) {
            let decl_idx = (live_l - 4) as usize;
            if let Some(&vt) = frag_local_types[frag_k].get(decl_idx) {
                emit_zero_local(&mut func, lmap[live_l as usize], vt);
            }
        }

        // Rank target modules for this fragment, prioritizing same-group intra-function targets
        // first so intra-function hops are never truncated out by external edges.
        let mut target_map: BTreeMap<usize, (bool, usize, f64)> = BTreeMap::new();
        if ctx.opts.direct_calls && ctx.has_table && ctx.opts.max_direct_targets > 0 {
            for edge in &pm.raw_edges {
                if edge.fn_idx == fi
                    && let Some(&target_orig) = ctx.plan.latest_pc_owner.get(&edge.target_pc)
                    && target_orig != orig_idx
                {
                    let target_ord = ctx.orig_to_ordered[target_orig];
                    let same_group = ctx
                        .ord_to_stitched
                        .get(&target_ord)
                        .is_some_and(|&(gid, _)| gid == group.group_id);
                    let ent = target_map.entry(target_ord).or_insert((same_group, 0, 0.0));
                    ent.1 += 1;
                    ent.2 += edge.kind.weight();
                }
            }
        }
        let mut ranked_targets: Vec<(usize, bool, usize, f64)> = target_map
            .into_iter()
            .map(|(tm, (same_g, cnt, w))| (tm, same_g, cnt, w))
            .collect();
        ranked_targets.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.3.total_cmp(&a.3))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.0.cmp(&b.0))
        });
        let max_intra = ctx.opts.max_direct_targets.max(m_count);
        let mut intra_targets: Vec<(usize, u32)> = Vec::new();
        let mut ext_targets: Vec<usize> = Vec::new();
        for (tm, same_g, _, _) in ranked_targets {
            if same_g {
                if intra_targets.len() < max_intra
                    && let Some(&(_, dst_frag_idx)) = ctx.ord_to_stitched.get(&tm)
                {
                    intra_targets.push((tm, dst_frag_idx));
                }
            } else if ext_targets.len() < ctx.opts.max_direct_targets {
                ext_targets.push(tm);
            }
        }
        let has_targets = !intra_targets.is_empty() || !ext_targets.is_empty();

        // Wrap Fragment `frag_k`'s body in `block (result i64)` so all internal branch depths
        // remain 100% unchanged and function-level `br` exits straight to `flush + return`!
        func.instruction(&Instruction::Block(BlockType::Result(ValType::I64)));

        let aliases = find_ptr_aliases(&ops);
        let mut origin_stack: Vec<StackOrigin> = Vec::with_capacity(32);
        let mut origin_frames: Vec<ControlFrame> = vec![ControlFrame {
            base: 0,
            n_results: 1,
        }];
        let mut inner_d = 0usize;

        // Emit all operators except the final function-closing `End`.
        let body_op_len = ops.len().saturating_sub(1);
        let mut idx = 0usize;
        while idx < body_op_len {
            if has_targets
                && let Some(m) = match_tail_call_slot(&ops, idx)
            {
                let mapped_ti = tmap[m.type_index as usize];
                if ctx
                    .dedup_types
                    .get(mapped_ti as usize)
                    .is_some_and(is_kwemu_entry_type)
                {
                    // Extract 16-bit table slot index using the fragment's remapped `lt` local.
                    func.instruction(&Instruction::LocalGet(lmap[m.lt_local as usize]));
                    func.instruction(&Instruction::I64Const(48));
                    func.instruction(&Instruction::I64ShrU);
                    func.instruction(&Instruction::I32WrapI64);
                    func.instruction(&Instruction::LocalSet(tidx_local));

                    // 1. Intra-function targets: ZERO-SPILL, ZERO-CALL `local.set $frag_idx; br $dispatch`!
                    //    Protected by SMC witness global `$g_tidx_{tm_ord}` so `clear_slot()` cleanly
                    //    flushes dirty cached registers and falls back to `env.table`!
                    let dispatch_depth = ((inner_d + 1) + (m_count - frag_k)) as u32;
                    for &(tm_ord, dst_frag_idx) in &intra_targets {
                        func.instruction(&Instruction::LocalGet(tidx_local));
                        func.instruction(&Instruction::GlobalGet(tm_ord as u32));
                        func.instruction(&Instruction::I32Eq);
                        let if_off = func.byte_len() as u32;
                        if intra_targets.len() == 1
                            && ext_targets.is_empty()
                            && ctx.any_input_branch_hints
                        {
                            new_hints.push(EncBranchHint {
                                branch_func_offset: if_off,
                                branch_hint_value: 1,
                            });
                        }
                        func.instruction(&Instruction::If(BlockType::Empty));
                        func.instruction(&Instruction::I32Const(dst_frag_idx as i32));
                        func.instruction(&Instruction::LocalSet(4)); // $frag_idx
                        func.instruction(&Instruction::Br(dispatch_depth));
                        func.instruction(&Instruction::End);
                        intra_fn_hops_eliminated += 1;
                        direct_call_guards += 1;
                    }

                    // 2. Leaving `$fn_merged` (external direct call or SMC fallback): flush dirty `cpu.x[]`!
                    emit_flush_dirty_regs(&mut func, ctx.is_mem32, rdirty_local, &r_shared_locals);

                    // 3. External / Cold-Outlined targets inside the same Super-Module via direct `return_call`.
                    for &tm_ord in &ext_targets {
                        func.instruction(&Instruction::LocalGet(tidx_local));
                        func.instruction(&Instruction::GlobalGet(tm_ord as u32));
                        func.instruction(&Instruction::I32Eq);
                        let if_off = func.byte_len() as u32;
                        if intra_targets.is_empty()
                            && ext_targets.len() == 1
                            && ctx.any_input_branch_hints
                        {
                            new_hints.push(EncBranchHint {
                                branch_func_offset: if_off,
                                branch_hint_value: 1,
                            });
                        }
                        func.instruction(&Instruction::If(BlockType::Empty));
                        func.instruction(&Instruction::LocalGet(0));
                        func.instruction(&Instruction::LocalGet(1));
                        func.instruction(&Instruction::LocalGet(2));
                        func.instruction(&Instruction::LocalGet(3));
                        func.instruction(&Instruction::ReturnCall(ctx.entry_func_global[tm_ord]));
                        func.instruction(&Instruction::End);
                        direct_call_guards += 1;
                    }

                    // 4. Fallback `return_call_indirect` for SMC-invalidated / evicted / dynamic targets.
                    func.instruction(&Instruction::LocalGet(0));
                    func.instruction(&Instruction::LocalGet(1));
                    func.instruction(&Instruction::LocalGet(2));
                    func.instruction(&Instruction::LocalGet(3));
                    func.instruction(&Instruction::LocalGet(tidx_local));
                    if !m.has_i32_wrap {
                        func.instruction(&Instruction::I64ExtendI32U);
                    }
                    func.instruction(&Instruction::ReturnCallIndirect {
                        type_index: mapped_ti,
                        table_index: 0,
                    });

                    rewritten_chain_sites += 1;
                    if let Some(top) = origin_frames.last() {
                        origin_stack.truncate(top.base);
                    }
                    idx += m.len;
                    continue;
                }
            }

            let (ref op, old_rel_off) = ops[idx];
            let mut emitted_custom = false;

            if !r_shared_locals.is_empty() {
                match *op {
                    Operator::I64Load { memarg } => {
                        let addr = peek_origin_from_top(&origin_stack, &origin_frames, 0);
                        if let Some(r) = cpu_x_reg_slot(addr, memarg)
                            && let Some(&rx_local) = reg_to_local.get(&r)
                        {
                            let mask = (1u32 << r) as i32;
                            func.instruction(&Instruction::LocalSet(tmp_addr_local));
                            func.instruction(&Instruction::LocalGet(rvalid_local));
                            func.instruction(&Instruction::I32Const(mask));
                            func.instruction(&Instruction::I32And);
                            func.instruction(&Instruction::If(BlockType::Result(ValType::I64)));
                            func.instruction(&Instruction::LocalGet(rx_local));
                            func.instruction(&Instruction::Else);
                            func.instruction(&Instruction::LocalGet(tmp_addr_local));
                            func.instruction(&Instruction::I64Load(MemArg {
                                offset: memarg.offset,
                                align: u32::from(memarg.align),
                                target: EncMemArgTarget::Memory(0),
                                ordering: None,
                            }));
                            func.instruction(&Instruction::LocalTee(rx_local));
                            func.instruction(&Instruction::LocalGet(rvalid_local));
                            func.instruction(&Instruction::I32Const(mask));
                            func.instruction(&Instruction::I32Or);
                            func.instruction(&Instruction::LocalSet(rvalid_local));
                            func.instruction(&Instruction::End);
                            emitted_custom = true;
                        } else if !is_disjoint_from_cpu_x(addr, memarg)
                            && cpu_x_reg_slot(addr, memarg).is_none()
                        {
                            emit_flush_dirty_regs(
                                &mut func,
                                ctx.is_mem32,
                                rdirty_local,
                                &r_shared_locals,
                            );
                        }
                    }
                    Operator::I64Store { memarg } => {
                        let addr = peek_origin_from_top(&origin_stack, &origin_frames, 1);
                        if let Some(r) = cpu_x_reg_slot(addr, memarg)
                            && let Some(&rx_local) = reg_to_local.get(&r)
                        {
                            let mask = (1u32 << r) as i32;
                            func.instruction(&Instruction::LocalSet(rx_local));
                            func.instruction(&Instruction::Drop);
                            func.instruction(&Instruction::LocalGet(rvalid_local));
                            func.instruction(&Instruction::I32Const(mask));
                            func.instruction(&Instruction::I32Or);
                            func.instruction(&Instruction::LocalSet(rvalid_local));
                            func.instruction(&Instruction::LocalGet(rdirty_local));
                            func.instruction(&Instruction::I32Const(mask));
                            func.instruction(&Instruction::I32Or);
                            func.instruction(&Instruction::LocalSet(rdirty_local));
                            emitted_custom = true;
                        } else if !is_disjoint_from_cpu_x(addr, memarg)
                            && cpu_x_reg_slot(addr, memarg).is_none()
                        {
                            emit_flush_dirty_regs(
                                &mut func,
                                ctx.is_mem32,
                                rdirty_local,
                                &r_shared_locals,
                            );
                            func.instruction(&Instruction::I32Const(0));
                            func.instruction(&Instruction::LocalSet(rvalid_local));
                        }
                    }
                    Operator::Return
                    | Operator::ReturnCall { .. }
                    | Operator::ReturnCallIndirect { .. } => {
                        emit_flush_dirty_regs(
                            &mut func,
                            ctx.is_mem32,
                            rdirty_local,
                            &r_shared_locals,
                        );
                    }
                    Operator::Call { .. }
                    | Operator::CallIndirect { .. }
                    | Operator::MemoryCopy { .. }
                    | Operator::MemoryFill { .. } => {
                        emit_flush_dirty_regs(
                            &mut func,
                            ctx.is_mem32,
                            rdirty_local,
                            &r_shared_locals,
                        );
                        func.instruction(&Instruction::I32Const(0));
                        func.instruction(&Instruction::LocalSet(rvalid_local));
                    }
                    _ => {
                        if let Some((memarg, is_store, is_atomic)) = memarg_of_mem_op(op) {
                            let addr = peek_origin_from_top(
                                &origin_stack,
                                &origin_frames,
                                usize::from(is_store),
                            );
                            if is_atomic {
                                emit_flush_dirty_regs(
                                    &mut func,
                                    ctx.is_mem32,
                                    rdirty_local,
                                    &r_shared_locals,
                                );
                                if is_store {
                                    func.instruction(&Instruction::I32Const(0));
                                    func.instruction(&Instruction::LocalSet(rvalid_local));
                                }
                            } else if !is_disjoint_from_cpu_x(addr, memarg) {
                                let unshared_x = addr == StackOrigin::LX
                                    && memarg.offset < 256
                                    && !reg_to_local.contains_key(&((memarg.offset / 8) as u32));
                                if !unshared_x {
                                    emit_flush_dirty_regs(
                                        &mut func,
                                        ctx.is_mem32,
                                        rdirty_local,
                                        &r_shared_locals,
                                    );
                                    if is_store {
                                        func.instruction(&Instruction::I32Const(0));
                                        func.instruction(&Instruction::LocalSet(rvalid_local));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if !emitted_custom {
                let new_rel_off = func.byte_len() as u32;
                if let Some(map) = old_fn_hints
                    && let Some(&taken) = map.get(&old_rel_off)
                {
                    new_hints.push(EncBranchHint {
                        branch_func_offset: new_rel_off,
                        branch_hint_value: if taken { 1 } else { 0 },
                    });
                }
                let enc_inst = reencoder
                    .instruction(op.clone())
                    .map_err(|e| format_err!("reencode stitched instruction error: {e}"))?;
                let mapped_inst = remap_local_inst(enc_inst, lmap);
                func.instruction(&mapped_inst);
            }

            match *op {
                Operator::Block { .. } | Operator::Loop { .. } | Operator::If { .. } => {
                    inner_d += 1;
                }
                Operator::End => {
                    inner_d = inner_d.saturating_sub(1);
                }
                _ => {}
            }
            step_stack_origin(
                op,
                &mut origin_stack,
                &mut origin_frames,
                &pm.types,
                &pm.func_type_indices,
                &aliases,
            );
            idx += 1;
        }

        // Close Fragment `frag_k`'s `block (result i64)`, flush dirty `cpu.x[]`, and return!
        func.instruction(&Instruction::End);
        emit_flush_dirty_regs(&mut func, ctx.is_mem32, rdirty_local, &r_shared_locals);
        func.instruction(&Instruction::Return);
    }

    // Close `loop $dispatch`, emit unreachable (result i64), and close `$fn_merged_{group_id}`.
    func.instruction(&Instruction::End);
    func.instruction(&Instruction::Unreachable);
    func.instruction(&Instruction::End);

    Ok(StitchedEmitResult {
        func,
        hints: new_hints,
        rewritten_chain_sites,
        direct_call_guards,
        intra_fn_hops_eliminated,
    })
}

/// Link `N` relocatable `kwemu` JIT `.wasm` micro-modules (and optional seeded offline
/// Whole-ELF AOT modules) into one unified Super-Module `.wasm` preserving `SharedMemory`
/// (`shared: true`), optional `env.guest_va` (mem 1), optional `env.table` (table 0),
/// deduplicated types, `"kwemu.fn"` fragment-to-function stitching with tiered budget
/// Hot-Core/Cold-Outline splitting, PGO layout, SMC-safe `$g_tidx_j` globals, direct
/// `return_call` rewriting, and exact offset-remapped `metadata.code.branch_hint`.
pub fn link_super_module(
    inputs: &[InputModule],
    opts: &SuperLinkOptions,
) -> Result<SuperLinkOutput> {
    let t0 = Instant::now();
    if inputs.is_empty() {
        bail!("cannot link empty module list into super-module");
    }

    // Deduplicate by raw 32-byte SHA-256 preserving earliest compile_idx, then sort chronologically.
    let mut unique_inputs: Vec<&InputModule> = Vec::with_capacity(inputs.len());
    let mut seen_hashes: HashSet<[u8; 32]> = HashSet::with_capacity(inputs.len());
    for inp in inputs {
        if seen_hashes.insert(inp.sha256) {
            unique_inputs.push(inp);
        }
    }
    unique_inputs.sort_by_key(|m| m.compile_idx);

    let mut parsed_all: Vec<ParsedModule> = Vec::with_capacity(unique_inputs.len());
    let mut skipped_incompatible = 0usize;
    let mut canon_mem0: Option<MemoryType> = None;
    let mut guest_va_ty: Option<MemoryType> = None;
    let mut table_ty: Option<TableType> = None;

    for inp in &unique_inputs {
        match parse_single_module(inp, opts.enforce_sandbox_ops) {
            Ok(pm) => {
                let mut next_mem0 = canon_mem0;
                let mut next_gva = guest_va_ty;
                let mut next_table = table_ty;
                let mut compatible = true;

                if let Some(m0) = pm.mem0_ty {
                    if let Some(ref mut base_m0) = next_mem0 {
                        if !unify_memory_type(base_m0, m0) {
                            compatible = false;
                        }
                    } else {
                        next_mem0 = Some(m0);
                    }
                }
                if compatible && let Some(gva) = pm.guest_va_ty {
                    // `env.guest_va` occupies memory index 1, which requires `env.memory` at 0.
                    if next_mem0.is_none() {
                        compatible = false;
                    } else if let Some(ref mut existing) = next_gva {
                        if !unify_memory_type(existing, gva) {
                            compatible = false;
                        }
                    } else {
                        next_gva = Some(gva);
                    }
                }
                if compatible && let Some(tty) = pm.table_ty {
                    if let Some(ref mut existing) = next_table {
                        if !unify_table_type(existing, tty) {
                            compatible = false;
                        }
                    } else {
                        next_table = Some(tty);
                    }
                }
                if !compatible {
                    skipped_incompatible += 1;
                    continue;
                }
                canon_mem0 = next_mem0;
                guest_va_ty = next_gva;
                table_ty = next_table;
                parsed_all.push(pm);
            }
            Err(_) => {
                skipped_incompatible += 1;
            }
        }
    }

    if parsed_all.is_empty() {
        bail!("no compatible relocatable JIT/AOT modules found to merge");
    }

    let n = parsed_all.len();
    let has_memory = canon_mem0.is_some();
    let is_mem32 = canon_mem0.is_none_or(|m| !m.memory64);
    let is_shared_memory = canon_mem0.is_some_and(|m| m.shared);
    let has_guest_va = guest_va_ty.is_some();
    let guest_va_shared = guest_va_ty.is_some_and(|m| m.shared);
    let has_table = table_ty.is_some();
    let raw_wasm_bytes: usize = parsed_all.iter().map(|m| m.wasm_bytes.len()).sum();
    let aot_seeded_modules = parsed_all.iter().filter(|m| m.is_aot_module).count();

    // Step 1: Compute Tarjan SCC + Pettis-Hansen PGO layout.
    let plan = compute_pgo_layout(&parsed_all, opts.pgo_layout);
    let mut orig_to_ordered = vec![0usize; n];
    for (ord_pos, &orig_idx) in plan.order.iter().enumerate() {
        orig_to_ordered[orig_idx] = ord_pos;
    }

    // Step 1b: Group `"kwemu.fn"` fragments by `fn_entry_pc` and partition Hot-Core vs Cold-Outlined.
    let reassembly = reassemble_fn_groups(&parsed_all, &plan, &orig_to_ordered, opts);

    // Step 2: Deduplicate Type Section (seeding Type 0 with kwemu entry sig `(i64*4)->i64`).
    let mut dedup_types: Vec<CanonFuncType> = Vec::new();
    let mut type_to_id: HashMap<CanonFuncType, u32> = HashMap::new();
    let kwemu_entry_sig = CanonFuncType {
        params: vec![ValType::I64, ValType::I64, ValType::I64, ValType::I64],
        results: vec![ValType::I64],
    };
    let mut types_raw = 0usize;

    if parsed_all
        .iter()
        .any(|m| m.types.iter().any(is_kwemu_entry_type))
    {
        type_to_id.insert(kwemu_entry_sig.clone(), 0);
        dedup_types.push(kwemu_entry_sig);
    }

    let mut per_ord_type_map: Vec<Vec<u32>> = Vec::with_capacity(n);
    for &orig_idx in &plan.order {
        let pm = &parsed_all[orig_idx];
        types_raw += pm.types.len();
        let mut map = Vec::with_capacity(pm.types.len());
        for t in &pm.types {
            let id = if let Some(&existing) = type_to_id.get(t) {
                existing
            } else {
                let new_id = dedup_types.len() as u32;
                dedup_types.push(t.clone());
                type_to_id.insert(t.clone(), new_id);
                new_id
            };
            map.push(id);
        }
        per_ord_type_map.push(map);
    }

    // Register stitched dispatcher signature `(i64, i64, i64, i64, i32) -> i64` only when needed.
    let stitched_fn_type_id = if !reassembly.groups.is_empty() {
        let stitched_sig = CanonFuncType {
            params: vec![
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I32,
            ],
            results: vec![ValType::I64],
        };
        if let Some(&existing) = type_to_id.get(&stitched_sig) {
            Some(existing)
        } else {
            let new_id = dedup_types.len() as u32;
            dedup_types.push(stitched_sig.clone());
            type_to_id.insert(stitched_sig, new_id);
            Some(new_id)
        }
    } else {
        None
    };

    // Step 3: Assign unified function bases, stitched function indices, global bases, and entrypoints.
    let mut func_base: Vec<u32> = Vec::with_capacity(n);
    let mut entry_func_global: Vec<u32> = Vec::with_capacity(n);
    let mut global_base: Vec<u32> = Vec::with_capacity(n);
    let mut total_functions = 0u32;
    let mut next_global = n as u32; // Globals 0..N-1 are SMC witness globals `$g_tidx_j`.

    for &orig_idx in &plan.order {
        let pm = &parsed_all[orig_idx];
        func_base.push(total_functions);
        entry_func_global.push(total_functions + pm.entry_func_idx);
        total_functions += pm.bodies.len() as u32;
        global_base.push(next_global);
        next_global += pm.globals.len() as u32;
    }

    let stitched_fn_base = total_functions;
    total_functions += reassembly.groups.len() as u32;

    // Step 4: Emit Type, Import, Function, Global, Export sections.
    let mut type_sec = TypeSection::new();
    for t in &dedup_types {
        type_sec
            .ty()
            .function(t.params.iter().copied(), t.results.iter().copied());
    }

    let mut import_sec = ImportSection::new();
    if let Some(mem0_ty) = canon_mem0 {
        import_sec.import("env", "memory", EntityType::Memory(mem0_ty));
    }
    if let Some(gva) = guest_va_ty {
        import_sec.import("env", "guest_va", EntityType::Memory(gva));
    }
    if let Some(tty) = table_ty {
        import_sec.import("env", "table", EntityType::Table(tty));
    }

    let mut func_sec = FunctionSection::new();
    for (ord_j, &orig_idx) in plan.order.iter().enumerate() {
        let pm = &parsed_all[orig_idx];
        let tmap = &per_ord_type_map[ord_j];
        for &old_ti in &pm.func_type_indices {
            func_sec.function(tmap[old_ti as usize]);
        }
    }
    if let Some(stitched_ty) = stitched_fn_type_id {
        for _ in &reassembly.groups {
            func_sec.function(stitched_ty);
        }
    }

    let mut global_sec = GlobalSection::new();
    for _ in 0..n {
        global_sec.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(0),
        );
    }
    for &orig_idx in &plan.order {
        for g in &parsed_all[orig_idx].globals {
            global_sec.global(g.ty, &g.init_expr);
        }
    }

    let mut export_sec = ExportSection::new();
    let mut used_export_names: HashSet<String> = HashSet::with_capacity(n * 2);
    let mut ordered_hashes = Vec::with_capacity(n);
    let mut ordered_raw_hashes = Vec::with_capacity(n);
    for (ord_j, &orig_idx) in plan.order.iter().enumerate() {
        let f_name = format!("f{ord_j}");
        let g_name = format!("g{ord_j}");
        export_sec.export(&f_name, ExportKind::Func, entry_func_global[ord_j]);
        export_sec.export(&g_name, ExportKind::Global, ord_j as u32);
        used_export_names.insert(f_name);
        used_export_names.insert(g_name);
        ordered_hashes.push(parsed_all[orig_idx].sha256_hex.clone());
        ordered_raw_hashes.push(parsed_all[orig_idx].sha256);
    }

    // Preserve named function and global exports from any merged offline Whole-ELF AOT modules.
    let mut aot_func_exports: Vec<AotExportEntry> = Vec::new();
    let mut aot_global_exports: Vec<AotExportEntry> = Vec::new();
    for (ord_j, &orig_idx) in plan.order.iter().enumerate() {
        let pm = &parsed_all[orig_idx];
        if !pm.is_aot_module {
            continue;
        }
        for (orig_name, local_fn_idx) in &pm.exported_funcs {
            let export_name = if used_export_names.insert(orig_name.clone()) {
                orig_name.clone()
            } else {
                let mut cand = format!("aot{ord_j}_{orig_name}");
                let mut suffix = 1u32;
                while !used_export_names.insert(cand.clone()) {
                    cand = format!("aot{ord_j}_{orig_name}_{suffix}");
                    suffix += 1;
                }
                cand
            };
            export_sec.export(
                &export_name,
                ExportKind::Func,
                func_base[ord_j] + *local_fn_idx,
            );
            aot_func_exports.push(AotExportEntry {
                module_idx: ord_j as u32,
                orig_name: orig_name.clone(),
                export_name,
            });
        }
        for (orig_name, local_g_idx) in &pm.exported_globals {
            let export_name = if used_export_names.insert(orig_name.clone()) {
                orig_name.clone()
            } else {
                let mut cand = format!("aot{ord_j}_{orig_name}");
                let mut suffix = 1u32;
                while !used_export_names.insert(cand.clone()) {
                    cand = format!("aot{ord_j}_{orig_name}_{suffix}");
                    suffix += 1;
                }
                cand
            };
            export_sec.export(
                &export_name,
                ExportKind::Global,
                global_base[ord_j] + *local_g_idx,
            );
            aot_global_exports.push(AotExportEntry {
                module_idx: ord_j as u32,
                orig_name: orig_name.clone(),
                export_name,
            });
        }
    }

    // Step 5: Emit CodeSection + exact offset-remapped `metadata.code.branch_hint`.
    let any_input_branch_hints = parsed_all.iter().any(|m| m.total_branch_hints > 0);
    let branch_hints_in: usize = parsed_all.iter().map(|m| m.total_branch_hints).sum();
    let mut branch_hints_out = 0usize;
    let mut rewritten_chain_sites = 0usize;
    let mut direct_call_guards = 0usize;
    let mut intra_fn_hops_eliminated = 0usize;

    let mut code_sec = CodeSection::new();
    let mut branch_hints_sec = BranchHints::new();

    for (ord_j, &orig_idx) in plan.order.iter().enumerate() {
        let pm = &parsed_all[orig_idx];
        let tmap = &per_ord_type_map[ord_j];
        let mut reencoder = SuperReencoder {
            func_base: func_base[ord_j],
            global_base: global_base[ord_j],
            type_map: tmap,
        };

        // Aggregate resolved target modules per function in this module.
        let mut per_fn_targets: Vec<BTreeMap<usize, (usize, f64)>> =
            vec![BTreeMap::new(); pm.bodies.len()];
        if opts.direct_calls && has_table && opts.max_direct_targets > 0 {
            for edge in &pm.raw_edges {
                if let Some(&target_orig) = plan.latest_pc_owner.get(&edge.target_pc)
                    && target_orig != orig_idx
                {
                    let target_ord = orig_to_ordered[target_orig];
                    let ent = per_fn_targets[edge.fn_idx]
                        .entry(target_ord)
                        .or_insert((0, 0.0));
                    ent.0 += 1;
                    ent.1 += edge.kind.weight();
                }
            }
        }

        for (fi, fb) in pm.bodies.iter().enumerate() {
            // If this entry function was stitched into a unified `$fn_merged_{gid}`, emit a
            // thin ABI-compatible external entry trampoline (`return_call $fn_merged_{gid}`).
            if fi == pm.entry_func_idx as usize
                && let Some(&(group_id, frag_idx)) = reassembly.ord_to_stitched.get(&ord_j)
            {
                let mut tramp = Function::new(Vec::<(u32, ValType)>::new());
                tramp.instruction(&Instruction::LocalGet(0));
                tramp.instruction(&Instruction::LocalGet(1));
                tramp.instruction(&Instruction::LocalGet(2));
                tramp.instruction(&Instruction::LocalGet(3));
                tramp.instruction(&Instruction::I32Const(frag_idx as i32));
                tramp.instruction(&Instruction::ReturnCall(
                    stitched_fn_base + (group_id as u32),
                ));
                tramp.instruction(&Instruction::End);
                code_sec.function(&tramp);
                continue;
            }

            let global_func_idx = func_base[ord_j] + (fi as u32);
            let old_fn_hints = pm.branch_hints.get(&(fi as u32));

            let mut ranked_targets: Vec<(usize, usize, f64)> = per_fn_targets[fi]
                .iter()
                .map(|(&tm, &(cnt, w))| (tm, cnt, w))
                .collect();
            ranked_targets.sort_by(|a, b| {
                b.2.total_cmp(&a.2)
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(|| a.0.cmp(&b.0))
            });
            ranked_targets.truncate(opts.max_direct_targets);
            let target_mods: Vec<usize> = ranked_targets.into_iter().map(|(tm, _, _)| tm).collect();

            let body = wasmparser::FunctionBody::new(wasmparser::BinaryReader::new(
                &pm.wasm_bytes[fb.body_range.clone()],
                fb.body_start,
            ));
            let ops_reader = body.get_operators_reader()?;
            let mut ops: Vec<(Operator<'_>, u32)> = Vec::with_capacity(fb.body_bytes_len / 2);
            for item in ops_reader.into_iter_with_offsets() {
                let (op, abs_off) = item?;
                let rel_off = (abs_off - fb.body_start) as u32;
                ops.push((op, rel_off));
            }

            let mut has_rewritable_chain = false;
            if !target_mods.is_empty() {
                let mut k = 0;
                while k < ops.len() {
                    if let Some(m) = match_tail_call_slot(&ops, k) {
                        let mapped_ti = tmap[m.type_index as usize] as usize;
                        if dedup_types
                            .get(mapped_ti)
                            .is_some_and(is_kwemu_entry_type)
                        {
                            has_rewritable_chain = true;
                            break;
                        }
                        k += m.len;
                    } else {
                        k += 1;
                    }
                }
            }

            let mut locals = fb.locals.clone();
            let fn_param_count = pm.types[pm.func_type_indices[fi] as usize].params.len() as u32;
            let tidx_local = fn_param_count + fb.total_locals;
            if has_rewritable_chain {
                locals.push((1, ValType::I32));
            }

            let mut func = Function::new(locals);
            let mut new_hints: Vec<EncBranchHint> = Vec::new();

            let mut idx = 0usize;
            while idx < ops.len() {
                if has_rewritable_chain
                    && let Some(m) = match_tail_call_slot(&ops, idx)
                {
                    let mapped_ti = tmap[m.type_index as usize];
                    if dedup_types
                        .get(mapped_ti as usize)
                        .is_some_and(is_kwemu_entry_type)
                    {
                        // Extract 16-bit table slot index into scratch `$tidx_local`.
                        func.instruction(&Instruction::LocalGet(m.lt_local));
                        func.instruction(&Instruction::I64Const(48));
                        func.instruction(&Instruction::I64ShrU);
                        func.instruction(&Instruction::I32WrapI64);
                        func.instruction(&Instruction::LocalSet(tidx_local));

                        // Guarded direct `return_call $f_{tm}` for each matched target module.
                        for &tm in &target_mods {
                            func.instruction(&Instruction::LocalGet(tidx_local));
                            func.instruction(&Instruction::GlobalGet(tm as u32));
                            func.instruction(&Instruction::I32Eq);
                            let if_off = func.byte_len() as u32;
                            // For single-target sites, hint LIKELY (1) — NEVER 0 so Cranelift
                            // `Inlining::Yes` remains eligible!
                            if target_mods.len() == 1 && any_input_branch_hints {
                                new_hints.push(EncBranchHint {
                                    branch_func_offset: if_off,
                                    branch_hint_value: 1,
                                });
                            }
                            func.instruction(&Instruction::If(BlockType::Empty));
                            func.instruction(&Instruction::LocalGet(0));
                            func.instruction(&Instruction::LocalGet(1));
                            func.instruction(&Instruction::LocalGet(2));
                            func.instruction(&Instruction::LocalGet(3));
                            func.instruction(&Instruction::ReturnCall(entry_func_global[tm]));
                            func.instruction(&Instruction::End);
                            direct_call_guards += 1;
                        }

                        // Fallback: original `return_call_indirect` (handles unloaded,
                        // evicted, SMC-replaced, or dynamic indirect targets safely!).
                        func.instruction(&Instruction::LocalGet(0));
                        func.instruction(&Instruction::LocalGet(1));
                        func.instruction(&Instruction::LocalGet(2));
                        func.instruction(&Instruction::LocalGet(3));
                        func.instruction(&Instruction::LocalGet(tidx_local));
                        if !m.has_i32_wrap {
                            func.instruction(&Instruction::I64ExtendI32U);
                        }
                        func.instruction(&Instruction::ReturnCallIndirect {
                            type_index: mapped_ti,
                            table_index: 0,
                        });

                        rewritten_chain_sites += 1;
                        idx += m.len;
                        continue;
                    }
                }

                let (ref op, old_rel_off) = ops[idx];
                let new_rel_off = func.byte_len() as u32;
                if let Some(map) = old_fn_hints
                    && let Some(&taken) = map.get(&old_rel_off)
                {
                    new_hints.push(EncBranchHint {
                        branch_func_offset: new_rel_off,
                        branch_hint_value: if taken { 1 } else { 0 },
                    });
                }
                let enc_inst = reencoder
                    .instruction(op.clone())
                    .map_err(|e| format_err!("reencode instruction error: {e}"))?;
                func.instruction(&enc_inst);
                idx += 1;
            }

            if !new_hints.is_empty() {
                branch_hints_out += new_hints.len();
                branch_hints_sec.function_hints(global_func_idx, new_hints);
            }
            code_sec.function(&func);
        }
    }

    // Step 5b: Emit unified stitched functions `$fn_merged_{group_id}` in ascending func index order.
    if !reassembly.groups.is_empty() {
        let emit_ctx = StitchedEmitContext {
            parsed_all: &parsed_all,
            plan: &plan,
            orig_to_ordered: &orig_to_ordered,
            per_ord_type_map: &per_ord_type_map,
            dedup_types: &dedup_types,
            func_base: &func_base,
            global_base: &global_base,
            entry_func_global: &entry_func_global,
            ord_to_stitched: &reassembly.ord_to_stitched,
            opts,
            has_memory,
            is_mem32,
            has_table,
            any_input_branch_hints,
        };
        for group in &reassembly.groups {
            let global_func_idx = stitched_fn_base + (group.group_id as u32);
            let emitted = emit_stitched_fn_group(group, &emit_ctx)?;
            rewritten_chain_sites += emitted.rewritten_chain_sites;
            direct_call_guards += emitted.direct_call_guards;
            intra_fn_hops_eliminated += emitted.intra_fn_hops_eliminated;
            if !emitted.hints.is_empty() {
                branch_hints_out += emitted.hints.len();
                branch_hints_sec.function_hints(global_func_idx, emitted.hints);
            }
            code_sec.function(&emitted.func);
        }
    }

    let mut module = EncModule::new();
    module.section(&type_sec);
    if !import_sec.is_empty() {
        module.section(&import_sec);
    }
    module.section(&func_sec);
    module.section(&global_sec);
    module.section(&export_sec);
    if !branch_hints_sec.is_empty() {
        module.section(&branch_hints_sec);
    }
    module.section(&code_sec);

    let super_wasm = module.finish();
    let link_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let stats = SuperLinkStats {
        input_modules: inputs.len(),
        unique_modules: unique_inputs.len(),
        merged_modules: n,
        skipped_incompatible,
        total_functions: total_functions as usize,
        types_raw,
        types_dedup: dedup_types.len(),
        branch_hints_in,
        branch_hints_out,
        scc_count: plan.scc_count,
        multi_node_sccs: plan.multi_node_sccs,
        const_exit_sites: plan.const_exit_sites,
        resolved_edges: plan.resolved_edges,
        rewritten_chain_sites,
        direct_call_guards,
        naive_mean_span_bytes: plan.naive_metrics.mean_span_bytes,
        pgo_mean_span_bytes: plan.pgo_metrics.mean_span_bytes,
        naive_within_64k_pct: plan.naive_metrics.within_64k_pct,
        pgo_within_64k_pct: plan.pgo_metrics.within_64k_pct,
        naive_adjacent_edges: plan.naive_metrics.adjacent_edges,
        pgo_adjacent_edges: plan.pgo_metrics.adjacent_edges,
        raw_wasm_bytes,
        super_wasm_bytes: super_wasm.len(),
        link_ms,
        fn_groups_detected: reassembly.fn_groups_detected,
        fragments_reassembled: reassembly.fragments_reassembled,
        functions_stitched: reassembly.functions_stitched,
        hot_cold_outlined_fns: reassembly.hot_cold_outlined_fns,
        intra_fn_hops_eliminated,
        aot_seeded_modules,
    };

    Ok(SuperLinkOutput {
        super_wasm,
        ordered_hashes,
        ordered_raw_hashes,
        has_memory,
        is_mem32,
        is_shared_memory,
        has_guest_va,
        guest_va_shared,
        has_table,
        aot_func_exports,
        aot_global_exports,
        stats,
    })
}

/// Strictly validates and counts entries in a Wasm 3.0 `metadata.code.branch_hint` custom
/// section (multi-function, ascending `funcIdx`, ascending offsets pointing strictly at `if`
/// `0x04` or `br_if` `0x0d`, values `0 = unlikely` or `1 = likely`).
pub fn count_branch_hints(bytes: &[u8]) -> Result<u64> {
    if bytes.len() < 8 {
        bail!("module shorter than 8 bytes");
    }
    let mut at = 8usize;
    let read_uleb = |at: &mut usize| -> Result<usize> {
        let mut val = 0usize;
        let mut shift = 0u32;
        loop {
            let b = *bytes.get(*at).context("unexpected EOF in uleb128")?;
            *at += 1;
            val |= ((b & 0x7f) as usize) << shift;
            if b & 0x80 == 0 {
                return Ok(val);
            }
            shift += 7;
            if shift > 35 {
                bail!("uleb128 overflow");
            }
        }
    };

    let mut hints_by_func: Option<HashMap<usize, Vec<usize>>> = None;
    let mut total_hints = 0u64;
    let mut saw_code = false;

    while at < bytes.len() {
        let id = bytes[at];
        at += 1;
        let size = read_uleb(&mut at)?;
        let end = at.checked_add(size).context("section size overflow")?;
        if end > bytes.len() {
            bail!("section extends past EOF");
        }
        if id == 0 {
            let name_len = read_uleb(&mut at)?;
            let name = bytes
                .get(at..at + name_len)
                .context("custom section name out of bounds")?;
            at += name_len;
            if name == b"metadata.code.branch_hint" {
                if hints_by_func.is_some() || saw_code {
                    bail!("duplicate branch hint section or placed after code section");
                }
                let nfuncs = read_uleb(&mut at)?;
                if nfuncs == 0 {
                    bail!("empty branch hint section");
                }
                let mut map = HashMap::with_capacity(nfuncs);
                let mut last_func: isize = -1;
                for _ in 0..nfuncs {
                    let func_idx = read_uleb(&mut at)?;
                    if (func_idx as isize) <= last_func {
                        bail!("branch hint function indices not strictly ascending");
                    }
                    last_func = func_idx as isize;
                    let nhints = read_uleb(&mut at)?;
                    if nhints == 0 {
                        bail!("empty hint list for function {func_idx}");
                    }
                    let mut list = Vec::with_capacity(nhints);
                    for _ in 0..nhints {
                        let off = read_uleb(&mut at)?;
                        let hlen = read_uleb(&mut at)?;
                        let hval = *bytes.get(at).context("EOF in branch hint value")?;
                        at += 1;
                        if hlen != 1 || (hval != 0 && hval != 1) {
                            bail!(
                                "branch hint at {off} has invalid value {hval} (expected 0 or 1)"
                            );
                        }
                        list.push(off);
                    }
                    total_hints += list.len() as u64;
                    map.insert(func_idx, list);
                }
                if at != end {
                    bail!("branch hint section has trailing bytes");
                }
                hints_by_func = Some(map);
            }
        } else if id == 10 {
            saw_code = true;
            let nfuncs = read_uleb(&mut at)?;
            for func_idx in 0..nfuncs {
                let body_size = read_uleb(&mut at)?;
                let body_start = at;
                let body_end = body_start
                    .checked_add(body_size)
                    .context("function body size overflow")?;
                let mut cur = body_start;
                let ngroups = read_uleb(&mut cur)?;
                for _ in 0..ngroups {
                    let _count = read_uleb(&mut cur)?;
                    cur += 1; // valtype
                }
                let mut last = (cur - body_start) as isize - 1;
                if let Some(ref map) = hints_by_func
                    && let Some(list) = map.get(&func_idx)
                {
                    for &off in list {
                        let op = bytes.get(body_start + off).copied();
                        if (off as isize) <= last
                            || off >= body_size
                            || (op != Some(0x04) && op != Some(0x0d))
                        {
                            bail!(
                                "branch hint at func {func_idx} offset {off} is out of order or not at `if`/`br_if`"
                            );
                        }
                        last = off as isize;
                    }
                }
                at = body_end;
            }
            if let Some(ref map) = hints_by_func {
                for &func_idx in map.keys() {
                    if func_idx >= nfuncs {
                        bail!("branch hint refers to out-of-range function {func_idx}");
                    }
                }
            }
        }
        at = end;
    }

    if hints_by_func.is_some() && !saw_code {
        bail!("branch hint section without a code section");
    }
    Ok(total_hints)
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests (SharedMemory, Multi-Memory, Branch Hints, PGO,
// Direct return_call + SMC Fallback, Disk Round-Trip, Async Coalescer)
// ---------------------------------------------------------------------------


