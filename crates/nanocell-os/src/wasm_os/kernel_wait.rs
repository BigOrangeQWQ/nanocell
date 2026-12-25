//! Reencode kernel `memory.atomic.wait32` / `memory.atomic.wait64` instructions into host
//! imports so VM shutdown can wake sleeping vCPUs cleanly (Wasmtime epoch interruption alone
//! cannot wake a thread parked inside a native Wasm atomic wait).

use std::convert::Infallible;

use wasm_encoder::reencode::{Error, Reencode, utils};
use wasm_encoder::{
    CodeSection, EntityType, ImportSection, Instruction, MemArgTarget, Module, TypeSection, ValType,
};
use wasmparser::{FunctionBody, ImportSectionReader, Parser, TypeSectionReader};
use wasmtime::{Result, bail};

pub(crate) const ATOMIC_WAIT_IMPORT_MODULE: &str = "nanocell_os";

#[derive(Default)]
struct KernelWaitRewriter {
    wait32_type: u32,
    wait64_type: u32,
    saw_types: bool,
    saw_imports: bool,
}

impl Reencode for KernelWaitRewriter {
    type Error = Infallible;

    fn parse_type_section(
        &mut self,
        types: &mut TypeSection,
        section: TypeSectionReader<'_>,
    ) -> std::result::Result<(), Error<Infallible>> {
        self.saw_types = true;
        let mut count = 0u32;
        for group in section {
            let group = group?;
            count += group.types().len() as u32;
            self.parse_recursive_type_group(types.ty(), group)?;
        }
        self.wait32_type = count;
        types.ty().function(
            [ValType::I32, ValType::I32, ValType::I64, ValType::I64],
            [ValType::I32],
        );
        self.wait64_type = count + 1;
        types.ty().function(
            [ValType::I32, ValType::I64, ValType::I64, ValType::I64],
            [ValType::I32],
        );
        Ok(())
    }

    fn parse_import_section(
        &mut self,
        imports: &mut ImportSection,
        section: ImportSectionReader<'_>,
    ) -> std::result::Result<(), Error<Infallible>> {
        self.saw_imports = true;
        imports.import(
            ATOMIC_WAIT_IMPORT_MODULE,
            "atomic_wait32",
            EntityType::Function(self.wait32_type),
        );
        imports.import(
            ATOMIC_WAIT_IMPORT_MODULE,
            "atomic_wait64",
            EntityType::Function(self.wait64_type),
        );
        utils::parse_import_section(self, imports, section)
    }

    // Inserted imports take function indices 0 and 1; shift all original function indices by 2.
    fn function_index(&mut self, index: u32) -> std::result::Result<u32, Error<Infallible>> {
        Ok(index.saturating_add(2))
    }

    fn parse_function_body(
        &mut self,
        code: &mut CodeSection,
        body: FunctionBody<'_>,
    ) -> std::result::Result<(), Error<Infallible>> {
        let mut func = self.new_function_with_parsed_locals(&body)?;
        let mut ops = body.get_operators_reader()?;
        while !ops.eof() {
            match self.parse_instruction(&mut ops)? {
                Instruction::MemoryAtomicWait32(arg)
                    if arg.target == MemArgTarget::Memory(0) && arg.align <= 2 =>
                {
                    // Pass static offset separately so overflow trapping matches Wasm semantics.
                    func.instruction(&Instruction::I64Const(arg.offset as i64));
                    func.instruction(&Instruction::Call(0));
                }
                Instruction::MemoryAtomicWait64(arg)
                    if arg.target == MemArgTarget::Memory(0) && arg.align <= 3 =>
                {
                    func.instruction(&Instruction::I64Const(arg.offset as i64));
                    func.instruction(&Instruction::Call(1));
                }
                op => {
                    func.instruction(&op);
                }
            }
        }
        code.function(&func);
        Ok(())
    }
}

/// Rewrite all `memory.atomic.wait32` and `memory.atomic.wait64` instructions in `wasm`
/// to calls into `nanocell_os.{atomic_wait32,atomic_wait64}`.
pub(crate) fn interruptible_kernel(wasm: &[u8]) -> Result<Vec<u8>> {
    let mut module = Module::new();
    let mut rewriter = KernelWaitRewriter::default();
    rewriter.parse_core_module(&mut module, Parser::new(0), wasm)?;
    if !rewriter.saw_types || !rewriter.saw_imports {
        bail!("kernel module is missing required type or import section for atomic wait rewrite");
    }
    Ok(module.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_encoder::{ExportKind, ExportSection, Function, FunctionSection, MemArg, MemoryType};
    use wasmparser::{Operator, Payload, Validator, WasmFeatures};

    #[test]
    fn rewrites_atomic_wait32_and_wait64_to_nanocell_os_imports() -> Result<()> {
        let mut raw = Module::new();
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I32]);
        raw.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            MemoryType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: true,
                page_size_log2: None,
            },
        );
        raw.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0);
        funcs.function(0);
        raw.section(&funcs);

        let mut exports = ExportSection::new();
        exports.export("w32", ExportKind::Func, 0);
        exports.export("w64", ExportKind::Func, 1);
        raw.section(&exports);

        let mut code = CodeSection::new();
        let mut f0 = Function::new(Vec::<(u32, ValType)>::new());
        f0.instruction(&Instruction::I32Const(16));
        f0.instruction(&Instruction::I32Const(0));
        f0.instruction(&Instruction::I64Const(-1));
        f0.instruction(&Instruction::MemoryAtomicWait32(MemArg {
            offset: 4,
            align: 2,
            target: MemArgTarget::Memory(0),
            ordering: None,
        }));
        f0.instruction(&Instruction::End);
        code.function(&f0);

        let mut f1 = Function::new(Vec::<(u32, ValType)>::new());
        f1.instruction(&Instruction::I32Const(32));
        f1.instruction(&Instruction::I64Const(0));
        f1.instruction(&Instruction::I64Const(-1));
        f1.instruction(&Instruction::MemoryAtomicWait64(MemArg {
            offset: 8,
            align: 3,
            target: MemArgTarget::Memory(0),
            ordering: None,
        }));
        f1.instruction(&Instruction::End);
        code.function(&f1);
        raw.section(&code);

        let rewritten = interruptible_kernel(&raw.finish())?;
        let mut validator = Validator::new_with_features(WasmFeatures::THREADS);
        validator.validate_all(&rewritten)?;

        let mut saw_w32 = false;
        let mut saw_w64 = false;
        let mut saw_native = false;
        let mut calls = Vec::new();
        for payload in Parser::new(0).parse_all(&rewritten) {
            match payload? {
                Payload::ImportSection(reader) => {
                    for imp in reader.into_imports() {
                        let imp = imp?;
                        if imp.module == ATOMIC_WAIT_IMPORT_MODULE && imp.name == "atomic_wait32" {
                            saw_w32 = true;
                        }
                        if imp.module == ATOMIC_WAIT_IMPORT_MODULE && imp.name == "atomic_wait64" {
                            saw_w64 = true;
                        }
                    }
                }
                Payload::CodeSectionEntry(body) => {
                    let mut ops = body.get_operators_reader()?;
                    while !ops.eof() {
                        match ops.read()? {
                            Operator::MemoryAtomicWait32 { .. }
                            | Operator::MemoryAtomicWait64 { .. } => saw_native = true,
                            Operator::Call { function_index } => calls.push(function_index),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        assert!(saw_w32);
        assert!(saw_w64);
        assert!(!saw_native);
        assert_eq!(calls, vec![0, 1]);
        Ok(())
    }
}
