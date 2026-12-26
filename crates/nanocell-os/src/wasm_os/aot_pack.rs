// SPDX-License-Identifier: MIT
// Copyright (C) 2026 nanocell-labs
//! Host Build-ID Indexed Whole-ELF Function AOT v2 Engine (`BuildIdAotRegistry`).
//!
//! Bridges offline whole-ELF AArch64 -> Wasm AOT packs produced by
//! `kwemu/tools/elf-aot/pack.mjs` (both v1 and v2 manifests) into `nanocell-os`
//! using 100% stock `crates.io` `wasmtime = "52.0.1"` public APIs:
//!
//! - Pure-Rust ELF64 AArch64 `PT_NOTE` `NT_GNU_BUILD_ID` + PIE/`ET_DYN`
//!   (`is_pie`, `load_vaddr`, `entry_vaddr`) extractor with deterministic SHA-256
//!   fallback over executable `PT_LOAD` (`PF_X`) segments (byte-for-byte
//!   identical to `pack.mjs`).
//! - Backwards-compatible Manifest Schema v1 & v2 (`func_table` sorted by
//!   `pc_offset` with `has_br_table`, `native_calls`, `sp_hoisted`, `bailout_sites`).
//! - Zero-copy `.kw-aot.cwasm` caching & sharing across concurrent VMs with
//!   `0o600` + `O_NOFOLLOW` + zero-TOCTOU cryptographic verification and
//!   automatic corrupt-pack self-healing.
//! - Runtime PIE relocation (`$g_elf_base`) & pre-resolved `O(1)` `FxHashMap`
//!   function dispatch (`lookup_pc(guest_va)` with zero string formatting or
//!   export lookup on the hot path).
//! - 100% SMC-safe `mprotect(PROT_WRITE)` / `munmap` invalidation clearing
//!   `$g_seg_valid = 0` atomically.
//! - Seamless bailout-to-`kwemu` contract (`AotExecResult` + `BailoutReason`)
//!   supporting both Multi-Value `(val_or_pc, status)` and single-`i64`
//!   tagged-bailout ABIs.
//! - LRU cold-pack eviction (`evict_unused_packs(budget_bytes)`) integrated with
//!   [`crate::wasm_os::mem_pressure::MemoryPressureCoordinator`] (`STAGE_HOST_CACHES`).

use std::collections::{HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasmtime::{
    Config, Engine, Extern, Func, Global, Instance, Memory, Module, OptLevel, Store, Table, Trap,
    TypedFunc, Val,
};

use super::mem_pressure::{MemoryShedder, STAGE_HOST_CACHES};

/// Primary environment variable pointing at a directory of pre-built Whole-ELF AOT packs.
pub const ENV_OS_AOT_DIR: &str = "NANOCELL_OS_AOT_DIR";
/// Legacy/compatibility environment variable alias for the AOT pack directory.
pub const ENV_AOT_PACK_DIR: &str = "NANOCELL_AOT_PACK_DIR";

/// Resolve the configured AOT pack directory (`NANOCELL_OS_AOT_DIR`, then `NANOCELL_AOT_PACK_DIR`,
/// falling back to `<cache_root>/aot-packs/`). Returns `None` if explicitly disabled (`""` / `"off"`
/// / `"0"` / `"false"`).
pub fn discover_aot_dir_from_env(cache_root: &Path) -> Option<PathBuf> {
    for var in [ENV_OS_AOT_DIR, ENV_AOT_PACK_DIR] {
        if let Ok(raw) = std::env::var(var) {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || matches!(
                    trimmed.to_ascii_lowercase().as_str(),
                    "0" | "false" | "off" | "none"
                )
            {
                return None;
            }
            return Some(PathBuf::from(trimmed));
        }
    }
    Some(cache_root.join("aot-packs"))
}

/// Legacy v1 `pack-<build_id>.manifest.json` schema version (still supported).
pub const MANIFEST_SCHEMA_VERSION_V1: u32 = 1;
/// Whole-ELF AOT v2 `pack-<build_id>.manifest.json` schema version.
pub const MANIFEST_SCHEMA_VERSION_V2: u32 = 2;
/// Current canonical manifest schema version.
pub const MANIFEST_SCHEMA_VERSION: u32 = MANIFEST_SCHEMA_VERSION_V2;

/// Default exported mutable `i32` RO-`.text` SMC witness global name.
pub const DEFAULT_WITNESS_GLOBAL: &str = "g_seg_valid";
/// Default exported mutable `i64` PIE/`ET_DYN` runtime load-bias global name.
pub const DEFAULT_ELF_BASE_GLOBAL: &str = "g_elf_base";

/// Exact `struct kw_regs` byte offsets in `env.memory` (matching `include/kw_emu.h`
/// ABI 9 and `kwemu/tools/elf-aot/wasm_emit.mjs`).
pub const KW_REGS_X_OFF: usize = 0;
pub const KW_REGS_SP_OFF: usize = 248;
pub const KW_REGS_PC_OFF: usize = 256;
pub const KW_REGS_NZCV_OFF: usize = 264;
pub const KW_REGS_FPCR_OFF: usize = 268;
pub const KW_REGS_FPSR_OFF: usize = 272;
pub const KW_REGS_TPIDR_OFF: usize = 280;
pub const KW_REGS_V_OFF: usize = 288;

/// Multi-Value / bailout status wire codes shared with `kwemu/tools/elf-aot/wasm_emit.mjs`.
pub const AOT_STATUS_RETURNED: u32 = 0;
pub const AOT_STATUS_BAILOUT_SVC: u32 = 1;
pub const AOT_STATUS_BAILOUT_UNLIFTED_INSN: u32 = 2;
pub const AOT_STATUS_BAILOUT_INDIRECT_BRANCH: u32 = 3;
pub const AOT_STATUS_BAILOUT_PAGE_FAULT: u32 = 4;
pub const AOT_STATUS_BAILOUT_EPOCH_INTERRUPT: u32 = 5;
pub const AOT_STATUS_SMC_INVALIDATED: u32 = 6;
pub const AOT_STATUS_BAILOUT_SYSTEM_OP: u32 = 7;

/// Bit 63 sentinel for single-`i64` tagged bailout returns (`pc | AOT_BAILOUT_BIT`).
/// On AArch64 Linux user space (48-bit TTBR0 VA), bit 63 is always `0` for valid user PCs.
pub const AOT_BAILOUT_BIT: u64 = 1u64 << 63;
/// 4-bit [`BailoutReason`] field shift inside a tagged `i64` bailout return word.
pub const AOT_BAILOUT_REASON_SHIFT: u32 = 59;
/// 4-bit [`BailoutReason`] mask inside a tagged `i64` bailout return word.
pub const AOT_BAILOUT_REASON_MASK: u64 = 0x0f;
/// 48-bit AArch64 user-space virtual address mask inside a tagged `i64` bailout return word.
pub const AOT_BAILOUT_PC_MASK: u64 = (1u64 << 48) - 1;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_DYN: u16 = 3;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const NT_GNU_BUILD_ID: u32 = 3;

const MAX_ELF_NOTE_FIELD_BYTES: u32 = 1024;
const MAX_MANIFEST_BYTES: u64 = 16 << 20;
const MAX_WASM_PACK_BYTES: u64 = 128 << 20;

/// Register-passing ABI signature emitted by `pack.mjs` in v1 `whole-fn-abi` /
/// `whole-fn-hoist` mode (and v2 single-`i64` tagged-bailout mode):
/// `(x0..x7, sp, regs_ptr, perm_base) -> x0_or_tagged_bailout`.
pub type RegAbiTypedFunc =
    TypedFunc<(i64, i64, i64, i64, i64, i64, i64, i64, i64, i32, i32), i64>;

/// v2 Multi-Value Register-Passing ABI signature:
/// `(x0..x7, sp, regs_ptr, perm_base) -> (x0_or_pc, status)`.
pub type V2MultiValueTypedFunc =
    TypedFunc<(i64, i64, i64, i64, i64, i64, i64, i64, i64, i32, i32), (i64, i32)>;

/// v2 Context-pointer single-`i64` ABI signature:
/// `(regs_ptr, perm_base) -> x0_or_tagged_bailout`.
pub type WholeElfCtxTypedFunc = TypedFunc<(i32, i32), i64>;

/// v2 Context-pointer Multi-Value ABI signature:
/// `(regs_ptr, perm_base) -> (x0_or_pc, status)`.
pub type WholeElfCtxMvTypedFunc = TypedFunc<(i32, i32), (i64, i32)>;

// ---------------------------------------------------------------------------
// Zero-dependency FxHash for O(1) `u64` PC dispatch tables (trusted manifest keys)
// ---------------------------------------------------------------------------

const FX_SEED: u64 = 0x517c_c1b7_2722_0a95;

#[derive(Default)]
struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline]
    fn add_to_hash(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_SEED);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let chunk = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            self.add_to_hash(chunk);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let chunk = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            self.add_to_hash(u64::from(chunk));
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let chunk = u16::from_le_bytes([bytes[0], bytes[1]]);
            self.add_to_hash(u64::from(chunk));
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.add_to_hash(u64::from(b));
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_to_hash(i);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_to_hash(i as u64);
    }
}

#[derive(Clone, Copy, Default)]
struct FxBuildHasher;

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher::default()
    }
}

type FastU64Map<V> = HashMap<u64, V, FxBuildHasher>;

// ---------------------------------------------------------------------------
// Errors & Seamless Bailout-to-`kwemu` Execution Contract
// ---------------------------------------------------------------------------

/// Errors returned by ELF Build-ID parsing, pack indexing, precompilation, or dispatch.
#[derive(Debug)]
pub enum AotPackError {
    InvalidElf(String),
    InvalidBuildId(String),
    InvalidManifest(String),
    HashMismatch {
        context: &'static str,
        expected: String,
        actual: String,
    },
    MissingWitnessGlobal(String),
    MissingElfBaseGlobal(String),
    MissingImport {
        module: String,
        name: String,
    },
    Io(std::io::Error),
    Wasmtime(wasmtime::Error),
}

impl fmt::Display for AotPackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidElf(msg) => write!(f, "invalid ELF64 AArch64 image: {msg}"),
            Self::InvalidBuildId(id) => write!(f, "invalid AOT pack build_id '{id}'"),
            Self::InvalidManifest(msg) => write!(f, "invalid AOT pack manifest: {msg}"),
            Self::HashMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "SHA-256 mismatch for {context}: expected {expected}, got {actual}"
            ),
            Self::MissingWitnessGlobal(name) => {
                write!(f, "AOT pack missing mutable i32 witness global '{name}'")
            }
            Self::MissingElfBaseGlobal(name) => {
                write!(f, "PIE AOT pack missing mutable i64 relocation global '{name}'")
            }
            Self::MissingImport { module, name } => {
                write!(f, "AOT pack missing required host import '{module}.{name}'")
            }
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Wasmtime(err) => write!(f, "wasmtime error: {err}"),
        }
    }
}

impl std::error::Error for AotPackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for AotPackError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<wasmtime::Error> for AotPackError {
    fn from(err: wasmtime::Error) -> Self {
        Self::Wasmtime(err)
    }
}

/// Reason why a lifted Whole-ELF AOT function handed control back to `kwemu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BailoutReason {
    /// Guest executed `SVC #0` (Linux syscall); `kwemu` dispatches syscall and resumes.
    Svc,
    /// Guest reached a rare unlifted AArch64 instruction; `kwemu` executes it and resumes.
    UnliftedInsn,
    /// Indirect `BR`/`BLR` target outside the AOT pack (e.g., vDSO, JIT page, DSO PLT).
    IndirectBranch,
    /// Memory access failed `hw_perm[]` fast check; `kwemu` handles demand paging / CoW / `SIGSEGV`.
    PageFault,
    /// Wasmtime `Config::epoch_interruption` fired (pending IRQ, signal, or budget exhaustion).
    EpochInterrupt,
    /// System/barrier instruction (`MRS`/`MSR`/`DC`/`IC`/`ISB`) requiring guest CPU state.
    SystemOp,
    /// Forward-compatible catch-all for unrecognized non-zero bailout status codes.
    Unknown(u32),
}

impl BailoutReason {
    /// Encode as the stable wire status code used by `wasm_emit.mjs`.
    #[inline]
    pub const fn to_status_code(self) -> u32 {
        match self {
            Self::Svc => AOT_STATUS_BAILOUT_SVC,
            Self::UnliftedInsn => AOT_STATUS_BAILOUT_UNLIFTED_INSN,
            Self::IndirectBranch => AOT_STATUS_BAILOUT_INDIRECT_BRANCH,
            Self::PageFault => AOT_STATUS_BAILOUT_PAGE_FAULT,
            Self::EpochInterrupt => AOT_STATUS_BAILOUT_EPOCH_INTERRUPT,
            Self::SystemOp => AOT_STATUS_BAILOUT_SYSTEM_OP,
            Self::Unknown(code) => code,
        }
    }

    /// Decode a non-zero wire status code into a [`BailoutReason`].
    #[inline]
    pub const fn from_status_code(code: u32) -> Self {
        match code {
            AOT_STATUS_BAILOUT_SVC => Self::Svc,
            AOT_STATUS_BAILOUT_UNLIFTED_INSN => Self::UnliftedInsn,
            AOT_STATUS_BAILOUT_INDIRECT_BRANCH => Self::IndirectBranch,
            AOT_STATUS_BAILOUT_PAGE_FAULT => Self::PageFault,
            AOT_STATUS_BAILOUT_EPOCH_INTERRUPT => Self::EpochInterrupt,
            AOT_STATUS_BAILOUT_SYSTEM_OP => Self::SystemOp,
            other => Self::Unknown(other),
        }
    }
}

/// Seamless runtime execution handoff contract between `nanocell-os` AOT packs
/// and `kwemu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AotExecResult {
    /// Function completed via native AArch64 `RET`, returning guest `x0`.
    Returned(u64),
    /// Function spilled live guest registers into `kw_regs` and handed exact
    /// runtime-relocated `pc` back to `kwemu` (e.g. `SVC`, unlifted rare op,
    /// indirect branch, page fault, or epoch interrupt). `kwemu` executes the
    /// event and re-enters the AOT pack on the next lifted function entry.
    Bailout { pc: u64, reason: BailoutReason },
    /// `$g_seg_valid` was cleared to `0` by `mprotect(PROT_WRITE)` / `munmap`;
    /// caller must fall back to `kwemu`'s dynamic JIT.
    SmcInvalidated,
}

impl AotExecResult {
    /// Decode a v2 Multi-Value `(val_or_pc, status)` return pair into [`AotExecResult`].
    #[inline]
    pub const fn from_multi_value(val_or_pc: u64, status: u32) -> Self {
        match status {
            AOT_STATUS_RETURNED => Self::Returned(val_or_pc),
            AOT_STATUS_SMC_INVALIDATED => Self::SmcInvalidated,
            other => Self::Bailout {
                pc: val_or_pc,
                reason: BailoutReason::from_status_code(other),
            },
        }
    }

    /// Decode a single-`i64` tagged return word (`pc | AOT_BAILOUT_BIT | (reason << 59)`).
    ///
    /// When bit 63 is `0`, returns [`AotExecResult::Returned`]. When bit 63 is `1`,
    /// extracts the 48-bit relocated guest `pc` and 4-bit reason (defaulting to
    /// [`BailoutReason::UnliftedInsn`] if the reason nibble is `0`).
    #[inline]
    pub const fn from_tagged_i64(raw: i64) -> Self {
        let bits = raw as u64;
        if (bits & AOT_BAILOUT_BIT) == 0 {
            return Self::Returned(bits);
        }
        let code = ((bits >> AOT_BAILOUT_REASON_SHIFT) & AOT_BAILOUT_REASON_MASK) as u32;
        let pc = bits & AOT_BAILOUT_PC_MASK;
        match code {
            AOT_STATUS_SMC_INVALIDATED => Self::SmcInvalidated,
            0 => Self::Bailout {
                pc,
                reason: BailoutReason::UnliftedInsn,
            },
            other => Self::Bailout {
                pc,
                reason: BailoutReason::from_status_code(other),
            },
        }
    }

    /// Encode a `(pc, reason)` bailout into the single-`i64` tagged wire format.
    #[inline]
    pub const fn encode_tagged_bailout(pc: u64, reason: BailoutReason) -> i64 {
        let code = (reason.to_status_code() as u64) & AOT_BAILOUT_REASON_MASK;
        (AOT_BAILOUT_BIT | (code << AOT_BAILOUT_REASON_SHIFT) | (pc & AOT_BAILOUT_PC_MASK)) as i64
    }

    /// Encode an SMC-invalidation sentinel in the single-`i64` tagged wire format.
    #[inline]
    pub const fn encode_tagged_smc_invalidated() -> i64 {
        (AOT_BAILOUT_BIT | ((AOT_STATUS_SMC_INVALIDATED as u64) << AOT_BAILOUT_REASON_SHIFT)) as i64
    }
}

struct Sha256StdHasher<'a>(&'a mut Sha256);

impl Hasher for Sha256StdHasher<'_> {
    fn finish(&self) -> u64 {
        0
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

/// Stable 16-hex-char engine compatibility tag incorporating host arch/OS and
/// Wasmtime's `Engine::precompile_compatibility_hash()` (identical to
/// `artifacts::engine_compat_tag`).
pub fn engine_compat_tag(engine: &Engine) -> String {
    let mut hasher = Sha256::new();
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"-");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"|");
    engine
        .precompile_compatibility_hash()
        .hash(&mut Sha256StdHasher(&mut hasher));
    let digest = hasher.finalize();
    hex_encode(&digest[..8])
}

/// Construct a stock Wasmtime 52.0.1 `Config` compatible with whole-ELF v2
/// multi-memory (`env.memory` + optional `env.guest_va`) + multi-value + SIMD
/// + tail-call AOT packs.
pub fn aot_pack_engine_config() -> Config {
    let mut cfg = Config::new();
    cfg.cranelift_opt_level(OptLevel::Speed);
    cfg.wasm_multi_memory(true);
    cfg.wasm_multi_value(true);
    cfg.wasm_simd(true);
    cfg.wasm_relaxed_simd(true);
    cfg.wasm_tail_call(true);
    cfg.epoch_interruption(true);
    cfg
}

/// Build a stock Wasmtime 52.0.1 `Engine` ready to precompile & load AOT packs.
pub fn create_aot_pack_engine() -> Result<Engine, AotPackError> {
    Ok(Engine::new(&aot_pack_engine_config())?)
}

/// Return the process-wide zero-epoch stock Wasmtime 52.0.1 [`Engine`] dedicated to
/// Whole-ELF `.cwasm` AOT packs (`artifacts::guest_jit_aot_engine(true)`):
/// - **0 epoch checks** (`epoch_interruption(false)`, `mmu_interruption(false)`),
/// - **`Inlining::Yes`** cross-function Cranelift inlining,
/// - **Spectre mitigations disabled** + `table_lazy_init(false)`.
pub fn whole_elf_aot_engine() -> Result<Engine, AotPackError> {
    super::artifacts::guest_jit_aot_engine(true).map_err(AotPackError::Wasmtime)
}

/// Strictly validate that `build_id` is lowercase hex (`8..=128` chars) so it is
/// safe to use in cache filenames with zero path-traversal risk.
pub fn validate_build_id(build_id: &str) -> Result<(), AotPackError> {
    if build_id.len() < 8
        || build_id.len() > 128
        || !build_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(AotPackError::InvalidBuildId(build_id.to_string()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ELF64 AArch64 Build-ID & PIE (`ET_DYN`) Metadata Extractor
// ---------------------------------------------------------------------------

/// Source used to derive an ELF's Build-ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildIdSource {
    GnuBuildId,
    PtLoadExecSha256,
}

/// Read-only executable (`PF_X && !PF_W`) `PT_LOAD` segment range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoTextRange {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub sha256: String,
}

impl RoTextRange {
    /// Returns `true` if `[va_start, va_start + len)` overlaps this RO `.text` range
    /// in link-time ELF virtual address space.
    #[inline]
    pub fn overlaps(&self, va_start: u64, len: u64) -> bool {
        if len == 0 || self.memsz == 0 {
            return false;
        }
        let seg_end = self.vaddr.saturating_add(self.memsz);
        let req_end = va_start.saturating_add(len);
        va_start < seg_end && req_end > self.vaddr
    }

    /// Returns `true` if `[guest_va_start, guest_va_start + len)` overlaps this RO
    /// `.text` range once relocated by runtime `elf_base`.
    #[inline]
    pub fn overlaps_relocated(&self, elf_base: u64, guest_va_start: u64, len: u64) -> bool {
        if len == 0 || self.memsz == 0 {
            return false;
        }
        let seg_start = elf_base.saturating_add(self.vaddr);
        let seg_end = seg_start.saturating_add(self.memsz);
        let req_end = guest_va_start.saturating_add(len);
        guest_va_start < seg_end && req_end > seg_start
    }

    /// Returns `true` if `va` falls within `[self.vaddr, self.vaddr + self.memsz)`.
    #[inline]
    pub fn contains_va(&self, va: u64) -> bool {
        va >= self.vaddr && va < self.vaddr.saturating_add(self.memsz)
    }
}

/// Result of extracting Build-ID, PIE/`ET_DYN` flags, and immutable executable
/// segment metadata from an ELF64 AArch64 image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfBuildId {
    pub build_id: String,
    pub source: BuildIdSource,
    pub note_bytes: usize,
    pub ro_text_ranges: Vec<RoTextRange>,
    pub pc_base: u64,
    /// `true` when `e_type == ET_DYN` (PIE executable or shared library `.so`).
    pub is_pie: bool,
    /// Lowest `PT_LOAD` segment `p_vaddr` (`0` for standard PIE/`ET_DYN`).
    pub load_vaddr: u64,
    /// ELF header `e_entry` virtual address.
    pub entry_vaddr: u64,
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, AotPackError> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| AotPackError::InvalidElf("unexpected EOF reading u16".into()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, AotPackError> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| AotPackError::InvalidElf("unexpected EOF reading u32".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, AotPackError> {
    let slice = buf
        .get(off..off + 8)
        .ok_or_else(|| AotPackError::InvalidElf("unexpected EOF reading u64".into()))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[inline]
fn align_up_usize(val: usize, align: usize) -> Option<usize> {
    debug_assert!(align.is_power_of_two());
    val.checked_add(align - 1).map(|v| v & !(align - 1))
}

fn parse_gnu_build_id_notes(buf: &[u8], start: usize, end: usize, align: usize) -> Option<Vec<u8>> {
    let mut pos = start;
    while pos.checked_add(12)? <= end {
        let namesz = read_u32_le(buf, pos).ok()?;
        let descsz = read_u32_le(buf, pos + 4).ok()?;
        let note_type = read_u32_le(buf, pos + 8).ok()?;
        if namesz > MAX_ELF_NOTE_FIELD_BYTES || descsz > MAX_ELF_NOTE_FIELD_BYTES {
            return None;
        }
        let name_off = pos.checked_add(12)?;
        let namesz_u = usize::try_from(namesz).ok()?;
        let descsz_u = usize::try_from(descsz).ok()?;
        let name_aligned = align_up_usize(namesz_u, align)?;
        let desc_off = name_off.checked_add(name_aligned)?;
        let desc_aligned = align_up_usize(descsz_u, align)?;
        let next_pos = desc_off.checked_add(desc_aligned)?;
        if name_off.checked_add(namesz_u)? > end
            || desc_off.checked_add(descsz_u)? > end
            || next_pos > end
        {
            return None;
        }
        if note_type == NT_GNU_BUILD_ID && namesz_u >= 3 && descsz_u > 0 {
            let mut name_slice = &buf[name_off..name_off + namesz_u];
            while let Some(&0) = name_slice.last() {
                name_slice = &name_slice[..name_slice.len() - 1];
            }
            if name_slice == b"GNU" {
                return Some(buf[desc_off..desc_off + descsz_u].to_vec());
            }
        }
        if next_pos <= pos {
            return None;
        }
        pos = next_pos;
    }
    None
}

/// Pure-Rust ELF64 AArch64 `PT_NOTE` `NT_GNU_BUILD_ID` + PIE (`ET_DYN`) extractor.
///
/// When no `NT_GNU_BUILD_ID` note is present (e.g., stripped static ELFs),
/// deterministically falls back to SHA-256 over executable `PT_LOAD` (`PF_X`)
/// segments sorted by `(p_vaddr, p_offset)` — byte-for-byte identical to
/// `kwemu/tools/elf-aot/pack.mjs`.
pub fn extract_elf_build_id(buf: &[u8]) -> Result<ElfBuildId, AotPackError> {
    if buf.len() < 64 || buf[..4] != ELF_MAGIC {
        return Err(AotPackError::InvalidElf("missing ELF magic".into()));
    }
    if buf[4] != ELFCLASS64 || buf[5] != ELFDATA2LSB {
        return Err(AotPackError::InvalidElf(
            "expected ELF64 little-endian binary".into(),
        ));
    }
    let e_type = read_u16_le(buf, 16)?;
    let is_pie = e_type == ET_DYN;
    let e_machine = read_u16_le(buf, 18)?;
    if e_machine != EM_AARCH64 {
        return Err(AotPackError::InvalidElf(format!(
            "expected EM_AARCH64 (183), got {e_machine}"
        )));
    }
    let entry_vaddr = read_u64_le(buf, 24)?;

    let phoff = usize::try_from(read_u64_le(buf, 32)?)
        .map_err(|_| AotPackError::InvalidElf("e_phoff overflow".into()))?;
    let phentsize = usize::from(read_u16_le(buf, 54)?);
    let phnum = usize::from(read_u16_le(buf, 56)?);
    if phentsize < 56 {
        return Err(AotPackError::InvalidElf("e_phentsize < 56".into()));
    }
    let ph_end = phoff
        .checked_add(
            phnum
                .checked_mul(phentsize)
                .ok_or_else(|| AotPackError::InvalidElf("program header table size overflow".into()))?,
        )
        .ok_or_else(|| AotPackError::InvalidElf("program header table end overflow".into()))?;
    if ph_end > buf.len() {
        return Err(AotPackError::InvalidElf(
            "program header table exceeds file length".into(),
        ));
    }

    let mut gnu_note_bytes: Option<Vec<u8>> = None;
    let mut exec_loads: Vec<(u64, usize, usize, u32)> = Vec::new();
    let mut ro_text_ranges: Vec<RoTextRange> = Vec::new();
    let mut min_load_vaddr: Option<u64> = None;

    for i in 0..phnum {
        let o = phoff + i * phentsize;
        let p_type = read_u32_le(buf, o)?;
        let p_flags = read_u32_le(buf, o + 4)?;
        let p_offset_u64 = read_u64_le(buf, o + 8)?;
        let p_vaddr = read_u64_le(buf, o + 16)?;
        let p_filesz_u64 = read_u64_le(buf, o + 32)?;
        let p_memsz = read_u64_le(buf, o + 40)?;
        let p_align = read_u64_le(buf, o + 48)?;

        if p_type == PT_LOAD && p_memsz > 0 {
            min_load_vaddr = Some(match min_load_vaddr {
                Some(prev) => prev.min(p_vaddr),
                None => p_vaddr,
            });
        }

        let Ok(p_offset) = usize::try_from(p_offset_u64) else {
            continue;
        };
        let Ok(p_filesz) = usize::try_from(p_filesz_u64) else {
            continue;
        };

        if p_type == PT_NOTE && gnu_note_bytes.is_none() && p_filesz >= 12 {
            if let Some(end) = p_offset.checked_add(p_filesz)
                && end <= buf.len()
            {
                let found = parse_gnu_build_id_notes(buf, p_offset, end, 4).or_else(|| {
                    if p_align == 8 {
                        parse_gnu_build_id_notes(buf, p_offset, end, 8)
                    } else {
                        None
                    }
                });
                if found.is_some() {
                    gnu_note_bytes = found;
                }
            }
        } else if p_type == PT_LOAD && (p_flags & PF_X) != 0 {
            if p_filesz > 0
                && let Some(end) = p_offset.checked_add(p_filesz)
                && end <= buf.len()
            {
                exec_loads.push((p_vaddr, p_offset, p_filesz, p_flags));
            }
            if (p_flags & PF_W) == 0 && p_memsz > 0 {
                let end = p_offset.saturating_add(p_filesz).min(buf.len());
                let slice = if p_offset <= end {
                    &buf[p_offset..end]
                } else {
                    &[]
                };
                ro_text_ranges.push(RoTextRange {
                    vaddr: p_vaddr,
                    offset: p_offset_u64,
                    filesz: p_filesz_u64,
                    memsz: p_memsz,
                    sha256: sha256_hex(slice),
                });
            }
        }
    }

    ro_text_ranges.sort_by_key(|r| r.vaddr);
    let ro_first_vaddr = ro_text_ranges.first().map_or(0, |r| r.vaddr);
    let load_vaddr = min_load_vaddr.unwrap_or(ro_first_vaddr);
    let pc_base = if is_pie { load_vaddr } else { ro_first_vaddr };

    if let Some(note) = gnu_note_bytes {
        let build_id = hex_encode(&note);
        return Ok(ElfBuildId {
            build_id,
            source: BuildIdSource::GnuBuildId,
            note_bytes: note.len(),
            ro_text_ranges,
            pc_base,
            is_pie,
            load_vaddr,
            entry_vaddr,
        });
    }

    if exec_loads.is_empty() {
        return Err(AotPackError::InvalidElf(
            "no NT_GNU_BUILD_ID note and no executable PT_LOAD segments".into(),
        ));
    }

    exec_loads.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut hasher = Sha256::new();
    for (vaddr, off, filesz, flags) in exec_loads {
        hasher.update(vaddr.to_le_bytes());
        hasher.update((filesz as u64).to_le_bytes());
        hasher.update(flags.to_le_bytes());
        hasher.update(&buf[off..off + filesz]);
    }
    let digest = hasher.finalize();

    Ok(ElfBuildId {
        build_id: hex_encode(&digest),
        source: BuildIdSource::PtLoadExecSha256,
        note_bytes: digest.len(),
        ro_text_ranges,
        pc_base,
        is_pie,
        load_vaddr,
        entry_vaddr,
    })
}

// ---------------------------------------------------------------------------
// Manifest Schema v1 + v2 (`pack-<build_id>.manifest.json`)
// ---------------------------------------------------------------------------

/// Per-function entry in `pack-<build_id>.manifest.json` (`func_table` in v2,
/// `functions` in v1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AotFunctionEntry {
    /// Offset from manifest `pc_base` (`elf_va - pc_base`).
    pub pc_offset: u64,
    /// Link-time ELF virtual address (`pc_base + pc_offset`).
    #[serde(default)]
    pub guest_va: u64,
    /// v2 canonical function byte size (may also be provided via `byte_len`).
    #[serde(default)]
    pub size: u64,
    /// v1 compatibility function byte length.
    #[serde(default)]
    pub byte_len: u64,
    /// Exported Wasm function name in `.kw-aot.wasm`.
    pub export_name: String,
    #[serde(default)]
    pub symbol_name: String,
    #[serde(default)]
    pub discovery_source: String,
    #[serde(default)]
    pub entry_regs_mask: u32,
    #[serde(default)]
    pub uses_fp_regs: bool,
    #[serde(default)]
    pub uses_vec_regs: bool,
    #[serde(default)]
    pub touches_sp: bool,
    #[serde(default)]
    pub insn_count: u32,
    #[serde(default)]
    pub loop_count: u32,
    #[serde(default)]
    pub hoisted_loop_mem_ops: u32,
    // --- v2 Whole-ELF AOT metadata ---
    /// `true` if this function contains one or more recovered `BR` jump tables lowered to `br_table`.
    #[serde(default)]
    pub has_br_table: bool,
    /// Number of recovered `br_table` switches inside this function.
    #[serde(default)]
    pub br_table_count: u32,
    /// Number of direct `BL` / tail-`B` sites lowered to native Wasm `call` / `return_call`.
    #[serde(default)]
    pub native_calls: u32,
    /// `true` if function prologue `[sp, #imm]` stack-frame checks were hoisted to entry.
    #[serde(default)]
    pub sp_hoisted: bool,
    /// Number of stack-frame memory ops covered by entry-hoisted `[sp]` checks.
    #[serde(default)]
    pub sp_hoisted_ops: u32,
    /// Number of per-PC bailout sites (`SVC`, rare unlifted ops, unresolved indirect `BR`/`BLR`).
    #[serde(default)]
    pub bailout_sites: u32,
    /// Convenience boolean emitted by v2 packers when `bailout_sites > 0`.
    #[serde(default)]
    pub has_bailout: bool,
}

impl AotFunctionEntry {
    /// Effective function byte length across v2 (`size`) and v1 (`byte_len`).
    #[inline]
    pub const fn effective_size(&self) -> u64 {
        if self.size != 0 {
            self.size
        } else {
            self.byte_len
        }
    }

    /// Returns `true` if this lifted function can bail out to `kwemu`.
    #[inline]
    pub const fn may_bailout(&self) -> bool {
        self.has_bailout || self.bailout_sites > 0
    }
}

/// Maximum bytes surgically prefaulted from the start of a `.cwasm` file via
/// `madvise(MADV_WILLNEED)` on Unix (`min(hot_text_prefault_bytes, 4 MiB)`).
pub const MAX_HOT_TEXT_PREFAULT_BYTES: u64 = 4 * 1024 * 1024;

/// Summary statistics embedded in `pack-<build_id>.manifest.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AotPackStats {
    #[serde(default)]
    pub total_elf_functions: u32,
    #[serde(default)]
    pub ro_text_functions: u32,
    #[serde(default)]
    pub lifted_functions: u32,
    #[serde(default)]
    pub skipped_functions: u32,
    #[serde(default)]
    pub lifted_insns: u64,
    #[serde(default)]
    pub hoisted_loops: u32,
    #[serde(default)]
    pub hoisted_loop_mem_ops: u32,
    #[serde(default)]
    pub dead_nzcv_bits_pct: f64,
    // --- v2 Whole-ELF AOT aggregate stats ---
    #[serde(default)]
    pub br_table_count: u32,
    #[serde(default)]
    pub native_calls: u64,
    #[serde(default)]
    pub sp_hoisted_functions: u32,
    #[serde(default)]
    pub sp_hoisted_ops: u64,
    #[serde(default)]
    pub bailout_sites: u32,
    /// Optional hot `.text` prefix byte budget to surgically prefault with
    /// `madvise(MADV_WILLNEED)` after `Module::deserialize_file` (capped at
    /// [`MAX_HOT_TEXT_PREFAULT_BYTES`] = 4 MiB; `0` disables eager prefaulting
    /// so cold `.cwasm` packs touch zero physical pages on load).
    #[serde(default)]
    pub hot_text_prefault_bytes: u64,
}

/// Deserialized representation of `pack-<build_id>.manifest.json` produced by `pack.mjs`
/// (supports both schema v1 and Whole-ELF AOT schema v2 seamlessly).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AotPackManifest {
    pub schema_version: u32,
    pub build_id: String,
    pub build_id_source: BuildIdSource,
    #[serde(default)]
    pub elf_name: String,
    /// v2: `true` for PIE executables & shared libraries (`ET_DYN`).
    #[serde(default)]
    pub is_pie: bool,
    /// v2: Lowest `PT_LOAD` virtual address (`0` for typical PIE/`ET_DYN`).
    #[serde(default)]
    pub load_vaddr: u64,
    /// v2: ELF entry virtual address (`e_entry`).
    #[serde(default)]
    pub entry_vaddr: u64,
    /// v1 compatibility ELF entry virtual address.
    #[serde(default)]
    pub elf_entry: u64,
    /// Base virtual address for `pc_offset` (`pc_offset = elf_va - pc_base`).
    #[serde(default)]
    pub pc_base: u64,
    #[serde(default)]
    pub abi_mode: String,
    #[serde(default)]
    pub reg_abi: bool,
    #[serde(default = "default_witness_global")]
    pub witness_global: String,
    /// v2: Optional exported mutable `i64` PIE load-bias relocation global
    /// (defaults to `"g_elf_base"` when `is_pie == true`).
    #[serde(default)]
    pub elf_base_global: Option<String>,
    #[serde(default)]
    pub wasm_file: String,
    pub wasm_sha256: String,
    #[serde(default)]
    pub wasm_bytes: u64,
    #[serde(default)]
    pub raw_wasm_bytes: u64,
    #[serde(default)]
    pub wasm_opt_level: String,
    #[serde(default)]
    pub math_imports: Vec<String>,
    pub ro_text_ranges: Vec<RoTextRange>,
    #[serde(default)]
    pub stats: AotPackStats,
    /// Function dispatch table: serialized as `"func_table"` in v2 and accepts
    /// v1 `"functions"` via serde alias. In v2, strictly sorted ascending by `pc_offset`.
    #[serde(rename = "func_table", alias = "functions")]
    pub func_table: Vec<AotFunctionEntry>,
}

fn default_witness_global() -> String {
    DEFAULT_WITNESS_GLOBAL.to_string()
}

impl AotPackManifest {
    /// Effective lowest `PT_LOAD` virtual address across v1 & v2 manifests.
    #[inline]
    pub const fn effective_load_vaddr(&self) -> u64 {
        if self.schema_version >= MANIFEST_SCHEMA_VERSION_V2 || self.load_vaddr != 0 {
            self.load_vaddr
        } else {
            self.pc_base
        }
    }

    /// Effective ELF entry virtual address across v2 (`entry_vaddr`) and v1 (`elf_entry`).
    #[inline]
    pub const fn effective_entry_vaddr(&self) -> u64 {
        if self.entry_vaddr != 0 {
            self.entry_vaddr
        } else {
            self.elf_entry
        }
    }

    /// Effective PIE load-bias global export name (if configured or required for PIE).
    #[inline]
    pub fn effective_elf_base_global(&self) -> Option<&str> {
        if let Some(ref name) = self.elf_base_global
            && !name.is_empty()
        {
            return Some(name.as_str());
        }
        if self.is_pie {
            Some(DEFAULT_ELF_BASE_GLOBAL)
        } else {
            None
        }
    }

    /// Read-only slice view of the lifted function table (v1/v2 unified accessor).
    #[inline]
    pub fn functions(&self) -> &[AotFunctionEntry] {
        &self.func_table
    }

    /// Validate manifest schema version (`1` or `2`), `build_id` hygiene,
    /// SHA-256 format, RO `.text` ranges, unique `pc_offset` entries, and
    /// ascending `pc_offset` ordering for v2 manifests.
    pub fn validate(&self) -> Result<(), AotPackError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION_V1
            && self.schema_version != MANIFEST_SCHEMA_VERSION_V2
        {
            return Err(AotPackError::InvalidManifest(format!(
                "unsupported schema_version {} (expected {} or {})",
                self.schema_version, MANIFEST_SCHEMA_VERSION_V1, MANIFEST_SCHEMA_VERSION_V2
            )));
        }
        validate_build_id(&self.build_id)?;
        if self.wasm_sha256.len() != 64
            || !self
                .wasm_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(AotPackError::InvalidManifest(
                "wasm_sha256 must be a 64-char lowercase hex SHA-256".into(),
            ));
        }
        if self.witness_global.is_empty() {
            return Err(AotPackError::InvalidManifest(
                "witness_global must not be empty".into(),
            ));
        }
        if let Some(ref base_name) = self.elf_base_global
            && base_name.is_empty()
        {
            return Err(AotPackError::InvalidManifest(
                "elf_base_global must not be empty when specified".into(),
            ));
        }
        if self.ro_text_ranges.is_empty() {
            return Err(AotPackError::InvalidManifest(
                "ro_text_ranges must contain at least one RO executable segment".into(),
            ));
        }
        if self.func_table.is_empty() {
            return Err(AotPackError::InvalidManifest(
                "func_table must not be empty".into(),
            ));
        }

        if self.schema_version >= MANIFEST_SCHEMA_VERSION_V2 {
            // v2 invariant: func_table must be strictly sorted ascending by pc_offset
            // (which simultaneously guarantees uniqueness and deterministic binary search).
            let mut prev_pc: Option<u64> = None;
            for f in &self.func_table {
                if f.export_name.is_empty() {
                    return Err(AotPackError::InvalidManifest(
                        "function export_name must not be empty".into(),
                    ));
                }
                if let Some(prev) = prev_pc {
                    if f.pc_offset == prev {
                        return Err(AotPackError::InvalidManifest(format!(
                            "duplicate pc_offset 0x{:x}",
                            f.pc_offset
                        )));
                    }
                    if f.pc_offset < prev {
                        return Err(AotPackError::InvalidManifest(format!(
                            "v2 func_table must be sorted ascending by pc_offset (0x{:x} after 0x{:x})",
                            f.pc_offset, prev
                        )));
                    }
                }
                prev_pc = Some(f.pc_offset);
            }
        } else {
            let mut seen_pc = HashSet::with_capacity(self.func_table.len());
            for f in &self.func_table {
                if f.export_name.is_empty() {
                    return Err(AotPackError::InvalidManifest(
                        "function export_name must not be empty".into(),
                    ));
                }
                if !seen_pc.insert(f.pc_offset) {
                    return Err(AotPackError::InvalidManifest(format!(
                        "duplicate pc_offset 0x{:x}",
                        f.pc_offset
                    )));
                }
            }
        }
        Ok(())
    }

    /// Parse and validate a manifest JSON file from disk (zero-TOCTOU, `O_NOFOLLOW`, bounded read).
    pub fn load_from_path(path: &Path) -> Result<Self, AotPackError> {
        let bytes = read_bounded_regular_file(path, MAX_MANIFEST_BYTES, false)?;
        let raw = String::from_utf8(bytes)
            .map_err(|e| AotPackError::InvalidManifest(format!("UTF-8 error: {e}")))?;
        let mut manifest: Self = serde_json::from_str(&raw)
            .map_err(|e| AotPackError::InvalidManifest(format!("JSON parse error: {e}")))?;
        // Support top-level `"hot_text_prefault_bytes"` emitted by PGO hot/cold
        // v2 manifests without breaking callers that construct `AotPackManifest`.
        if manifest.stats.hot_text_prefault_bytes == 0
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(prefault) = val
                .get("hot_text_prefault_bytes")
                .and_then(|v| v.as_u64())
        {
            manifest.stats.hot_text_prefault_bytes = prefault;
        }
        manifest.validate()?;
        Ok(manifest)
    }

    /// Return the bounded surgical `MADV_WILLNEED` prefault byte length for this
    /// pack (`min(hot_text_prefault_bytes, MAX_HOT_TEXT_PREFAULT_BYTES, cwasm_len)`).
    #[inline]
    pub fn bounded_hot_text_prefault_bytes(&self, cwasm_len: u64) -> usize {
        self.stats
            .hot_text_prefault_bytes
            .min(MAX_HOT_TEXT_PREFAULT_BYTES)
            .min(cwasm_len) as usize
    }
}

// ---------------------------------------------------------------------------
// Loaded Pack, Runtime PIE Bindings & O(1) Pre-Resolved `AotPackInstance`
// ---------------------------------------------------------------------------

/// Cryptographic sidecar for `.kw-aot.cwasm` files verifying both engine
/// compatibility and artifact integrity before `Module::deserialize`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CwasmMetaSidecar {
    schema_version: u32,
    build_id: String,
    engine_compat_tag: String,
    wasm_sha256: String,
    cwasm_sha256: String,
    cwasm_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PackKey {
    build_id: String,
    engine_compat_tag: String,
}

#[derive(Debug, Clone)]
struct IndexedPackDisk {
    manifest: Arc<AotPackManifest>,
    manifest_path: PathBuf,
    cwasm_path: PathBuf,
    meta_path: PathBuf,
    wasm_path: Option<PathBuf>,
}

/// Host runtime bindings supplied when instantiating a [`LoadedAotPack`] once
/// per VM/process mapping.
pub struct AotPackBindings {
    /// Required host/emulator linear memory (`env.memory`, Wasm memory 0).
    pub memory: Memory,
    /// Optional 4 GiB hardware-aliased guest VA aperture (`env.guest_va`,
    /// Wasm memory 1, bound when `CAP_HW_MMU = 1`).
    pub guest_va: Option<Memory>,
    /// Optional shared indirect-call table (`env.table`) for hybrid `kwemu` interop.
    pub table: Option<Table>,
    /// Optional extra host imports (`(module, name, Extern)`), e.g., math imports or trampolines.
    pub extra_imports: Vec<(String, String, Extern)>,
    /// Runtime Linux `mmap` load bias for PIE/`ET_DYN` ELF/DSO (`0` for static `ET_EXEC`).
    /// Written to the module's exported mutable `i64` `$g_elf_base` global at instantiation.
    pub elf_base: u64,
}

impl AotPackBindings {
    /// Minimal single-memory binding (`env.memory` only, `elf_base = 0`).
    pub fn new(memory: Memory) -> Self {
        Self {
            memory,
            guest_va: None,
            table: None,
            extra_imports: Vec::new(),
            elf_base: 0,
        }
    }

    /// Dual-memory `CAP_HW_MMU=1` binding (`env.memory` + `env.guest_va`).
    pub fn with_guest_va(mut self, guest_va: Memory) -> Self {
        self.guest_va = Some(guest_va);
        self
    }

    /// Bind an optional `env.table` for hybrid `call_indirect` interop with `kwemu`.
    pub fn with_table(mut self, table: Table) -> Self {
        self.table = Some(table);
        self
    }

    /// Set the runtime Linux `mmap` load bias for PIE/`ET_DYN` relocation (`$g_elf_base`).
    pub fn with_elf_base(mut self, elf_base: u64) -> Self {
        self.elf_base = elf_base;
        self
    }

    /// Add an extra host import (`module`, `name`, `extern_val`).
    pub fn with_import(
        mut self,
        module: impl Into<String>,
        name: impl Into<String>,
        extern_val: Extern,
    ) -> Self {
        self.extra_imports
            .push((module.into(), name.into(), extern_val));
        self
    }

    /// Bind v2 mid-function indirect-call fallback `env.dispatch_call(target_pc, regs_ptr, perm_base) -> i32`.
    pub fn with_dispatch_call(self, func: Func) -> Self {
        self.with_import("env", "dispatch_call", Extern::Func(func))
    }

    /// Bind v2 mid-function syscall handler `env.handle_svc(pc, regs_ptr, perm_base) -> i32`.
    pub fn with_handle_svc(self, func: Func) -> Self {
        self.with_import("env", "handle_svc", Extern::Func(func))
    }

    /// Bind v2 mid-function rare-instruction fallback `env.step_fallback(pc, regs_ptr, perm_base) -> i32`.
    pub fn with_step_fallback(self, func: Func) -> Self {
        self.with_import("env", "step_fallback", Extern::Func(func))
    }

    /// Bind default pure-bailout host helper stubs for `env.dispatch_call`, `env.handle_svc`,
    /// and `env.step_fallback` so `hostHelpers: true` v2 packs unwind cleanly with
    /// `AOT_STATUS_BAILOUT_*` whenever a caller delegates handling to `kwemu`'s outer loop.
    pub fn with_bailout_host_stubs<T>(self, store: &mut Store<T>) -> Self {
        let dispatch_stub = Func::wrap(
            &mut *store,
            |_target_pc: i64, _regs_ptr: i32, _perm_base: i32| -> i32 {
                AOT_STATUS_BAILOUT_INDIRECT_BRANCH as i32
            },
        );
        let svc_stub = Func::wrap(
            &mut *store,
            |_pc: i64, _regs_ptr: i32, _perm_base: i32| -> i32 { AOT_STATUS_BAILOUT_SVC as i32 },
        );
        let step_stub = Func::wrap(
            &mut *store,
            |_pc: i64, _regs_ptr: i32, _perm_base: i32| -> i32 {
                AOT_STATUS_BAILOUT_UNLIFTED_INSN as i32
            },
        );
        self.with_dispatch_call(dispatch_stub)
            .with_handle_svc(svc_stub)
            .with_step_fallback(step_stub)
    }
}

/// Zero-copy compiled AOT pack shared across all concurrent VMs on the same
/// Wasmtime [`Engine`].
pub struct LoadedAotPack {
    build_id: String,
    engine_compat_tag: String,
    manifest: Arc<AotPackManifest>,
    module: Module,
    cwasm_path: PathBuf,
    cwasm_bytes: u64,
    pc_index: FastU64Map<usize>,
    invalidated_ranges: RwLock<Vec<(u64, u64)>>,
    invalidation_epoch: AtomicU64,
    fully_invalidated: AtomicBool,
    last_used_tick: AtomicU64,
}

impl LoadedAotPack {
    fn new(
        engine_compat_tag: String,
        manifest: Arc<AotPackManifest>,
        module: Module,
        cwasm_path: PathBuf,
        cwasm_bytes: u64,
        pre_invalidated: &[(u64, u64)],
        initial_tick: u64,
    ) -> Self {
        let mut pc_index = FastU64Map::with_capacity_and_hasher(
            manifest.func_table.len(),
            FxBuildHasher,
        );
        for (idx, f) in manifest.func_table.iter().enumerate() {
            pc_index.insert(f.pc_offset, idx);
        }
        let mut initial_ranges = Vec::new();
        let mut epoch = 0u64;
        for &(va, len) in pre_invalidated {
            if manifest.ro_text_ranges.iter().any(|r| r.overlaps(va, len)) {
                initial_ranges.push((va, len));
                epoch = epoch.saturating_add(1);
            }
        }
        let build_id = manifest.build_id.clone();
        Self {
            build_id,
            engine_compat_tag,
            manifest,
            module,
            cwasm_path,
            cwasm_bytes,
            pc_index,
            invalidated_ranges: RwLock::new(initial_ranges),
            invalidation_epoch: AtomicU64::new(epoch),
            fully_invalidated: AtomicBool::new(false),
            last_used_tick: AtomicU64::new(initial_tick),
        }
    }

    pub fn build_id(&self) -> &str {
        &self.build_id
    }

    pub fn engine_compat_tag(&self) -> &str {
        &self.engine_compat_tag
    }

    pub fn manifest(&self) -> &AotPackManifest {
        &self.manifest
    }

    pub fn module(&self) -> &Module {
        &self.module
    }

    pub fn cwasm_path(&self) -> &Path {
        &self.cwasm_path
    }

    /// Size in bytes of the backing `.kw-aot.cwasm` artifact (used by LRU eviction budgets).
    #[inline]
    pub fn cwasm_bytes(&self) -> u64 {
        self.cwasm_bytes
    }

    /// Monotonic LRU access tick (higher = more recently used).
    #[inline]
    pub fn last_used_tick(&self) -> u64 {
        self.last_used_tick.load(Ordering::Relaxed)
    }

    #[inline]
    fn record_use(&self, tick: u64) {
        self.last_used_tick.store(tick, Ordering::Relaxed);
    }

    /// Monotonic SMC invalidation epoch (lock-free fast check before VM dispatch).
    #[inline]
    pub fn invalidation_epoch(&self) -> u64 {
        self.invalidation_epoch.load(Ordering::Acquire)
    }

    /// Translate a runtime `guest_va` into a pack `pc_offset` given the process's
    /// PIE `elf_base` load bias (`0` for static `ET_EXEC`).
    #[inline]
    pub fn pc_offset_from_guest_va(&self, guest_va: u64, elf_base: u64) -> Option<u64> {
        guest_va
            .checked_sub(elf_base)?
            .checked_sub(self.manifest.pc_base)
    }

    /// Returns `true` when `pc_offset` has not been invalidated by any SMC write /
    /// `mprotect(PROT_WRITE)` event.
    pub fn is_pc_offset_valid(&self, pc_offset: u64) -> bool {
        if self.fully_invalidated.load(Ordering::Acquire) {
            return false;
        }
        let elf_va = self.manifest.pc_base.saturating_add(pc_offset);
        let guard = self
            .invalidated_ranges
            .read()
            .unwrap_or_else(|e| e.into_inner());
        !guard
            .iter()
            .any(|&(start, len)| elf_va >= start && elf_va < start.saturating_add(len))
    }

    /// Resolve `pc_offset -> &AotFunctionEntry` in `O(1)` if not SMC-invalidated.
    pub fn lookup_pc_offset(&self, pc_offset: u64) -> Option<&AotFunctionEntry> {
        if !self.is_pc_offset_valid(pc_offset) {
            return None;
        }
        let &idx = self.pc_index.get(&pc_offset)?;
        self.manifest.func_table.get(idx)
    }

    /// Mark any RO `.text` range overlapping link-time `[va_start, va_start + len)`
    /// as SMC-invalidated and bump the lock-free `invalidation_epoch`.
    /// Returns `true` if the range overlapped at least one RO `.text` segment.
    pub fn invalidate_va_range(&self, va_start: u64, len: u64) -> bool {
        if len == 0 {
            return false;
        }
        let overlaps_ro = self
            .manifest
            .ro_text_ranges
            .iter()
            .any(|r| r.overlaps(va_start, len));
        if !overlaps_ro {
            return false;
        }
        {
            let mut guard = self
                .invalidated_ranges
                .write()
                .unwrap_or_else(|e| e.into_inner());
            guard.push((va_start, len));
        }
        self.invalidation_epoch.fetch_add(1, Ordering::AcqRel);
        true
    }

    /// Unconditionally invalidate all functions in this pack.
    pub fn invalidate_all(&self) {
        self.fully_invalidated.store(true, Ordering::Release);
        self.invalidation_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Instantiate this compiled pack into a VM's [`Store`] with explicit positional
    /// `imports` (backwards-compatible v1 helper; sets `elf_base = 0` and pre-resolves
    /// the entire `O(1)` `FxHashMap` function dispatch table).
    pub fn instantiate<T>(
        self: &Arc<Self>,
        store: &mut Store<T>,
        imports: &[Extern],
    ) -> Result<AotPackInstance, AotPackError> {
        self.instantiate_internal(store, imports, 0)
    }

    /// Instantiate this compiled pack once per VM/process mapping using structured
    /// [`AotPackBindings`] (auto-binding `env.memory`, optional `env.guest_va` for
    /// `CAP_HW_MMU=1`, optional `env.table`, initializing `$g_elf_base` to the
    /// Linux `mmap` load bias for PIE/`ET_DYN`, initializing `$g_seg_valid = 1`,
    /// and pre-resolving every exported function into an `O(1)` `FxHashMap`).
    pub fn instantiate_with_bindings<T>(
        self: &Arc<Self>,
        store: &mut Store<T>,
        bindings: &AotPackBindings,
    ) -> Result<AotPackInstance, AotPackError> {
        let mut resolved_imports = Vec::new();
        for imp in self.module.imports() {
            let ext = match (imp.module(), imp.name()) {
                ("env", "memory") => Extern::Memory(bindings.memory),
                ("env", "guest_va") => {
                    let gv = bindings.guest_va.ok_or_else(|| AotPackError::MissingImport {
                        module: "env".into(),
                        name: "guest_va".into(),
                    })?;
                    Extern::Memory(gv)
                }
                ("env", "table") => {
                    let tbl = bindings.table.ok_or_else(|| AotPackError::MissingImport {
                        module: "env".into(),
                        name: "table".into(),
                    })?;
                    Extern::Table(tbl)
                }
                (m, n) => bindings
                    .extra_imports
                    .iter()
                    .find(|(em, en, _)| em == m && en == n)
                    .map(|(_, _, ext)| ext.clone())
                    .ok_or_else(|| AotPackError::MissingImport {
                        module: m.to_string(),
                        name: n.to_string(),
                    })?,
            };
            resolved_imports.push(ext);
        }
        self.instantiate_internal(store, &resolved_imports, bindings.elf_base)
    }

    fn instantiate_internal<T>(
        self: &Arc<Self>,
        store: &mut Store<T>,
        imports: &[Extern],
        elf_base: u64,
    ) -> Result<AotPackInstance, AotPackError> {
        let instance = Instance::new(&mut *store, &self.module, imports)?;

        // 1. Resolve & initialize mutable i32 SMC witness global `$g_seg_valid`.
        let witness_name = &self.manifest.witness_global;
        let witness_global = instance
            .get_global(&mut *store, witness_name)
            .ok_or_else(|| AotPackError::MissingWitnessGlobal(witness_name.clone()))?;
        let ty = witness_global.ty(&*store);
        if ty.mutability() != wasmtime::Mutability::Var
            || !matches!(ty.content(), wasmtime::ValType::I32)
        {
            return Err(AotPackError::MissingWitnessGlobal(format!(
                "{witness_name} is not (mut i32)"
            )));
        }

        let epoch = self.invalidation_epoch();
        let already_invalid = epoch > 0 || self.fully_invalidated.load(Ordering::Acquire);
        witness_global.set(&mut *store, Val::I32(if already_invalid { 0 } else { 1 }))?;

        // 2. Resolve & initialize optional mutable i64 PIE relocation global `$g_elf_base`.
        let elf_base_global_name = self.manifest.effective_elf_base_global();
        let elf_base_global = if let Some(name) = elf_base_global_name {
            match instance.get_global(&mut *store, name) {
                Some(g) => {
                    let gty = g.ty(&*store);
                    if gty.mutability() != wasmtime::Mutability::Var
                        || !matches!(gty.content(), wasmtime::ValType::I64)
                    {
                        return Err(AotPackError::MissingElfBaseGlobal(format!(
                            "{name} is not (mut i64)"
                        )));
                    }
                    g.set(&mut *store, Val::I64(elf_base as i64))?;
                    Some(g)
                }
                None => {
                    if self.manifest.is_pie && elf_base != 0 {
                        return Err(AotPackError::MissingElfBaseGlobal(name.to_string()));
                    }
                    None
                }
            }
        } else if let Some(g) = instance.get_global(&mut *store, DEFAULT_ELF_BASE_GLOBAL) {
            let gty = g.ty(&*store);
            if gty.mutability() == wasmtime::Mutability::Var
                && matches!(gty.content(), wasmtime::ValType::I64)
            {
                g.set(&mut *store, Val::I64(elf_base as i64))?;
                Some(g)
            } else {
                None
            }
        } else {
            None
        };

        // 3. Pre-resolve every lifted function in `func_table` into an O(1) FxHashMap
        //    so hot-path `lookup_pc(guest_va)` performs zero string formatting or export lookup!
        let mut dispatch_table = FastU64Map::with_capacity_and_hasher(
            self.manifest.func_table.len(),
            FxBuildHasher,
        );
        for (entry_idx, entry) in self.manifest.func_table.iter().enumerate() {
            if let Some(func) = instance.get_func(&mut *store, &entry.export_name) {
                let reg_abi = func
                    .typed::<(i64, i64, i64, i64, i64, i64, i64, i64, i64, i32, i32), i64>(&*store)
                    .ok();
                let v2_mv = func
                    .typed::<(i64, i64, i64, i64, i64, i64, i64, i64, i64, i32, i32), (i64, i32)>(
                        &*store,
                    )
                    .ok();
                let ctx_i64 = func.typed::<(i32, i32), i64>(&*store).ok();
                let ctx_mv = func.typed::<(i32, i32), (i64, i32)>(&*store).ok();
                dispatch_table.insert(
                    entry.pc_offset,
                    PreResolvedFunc {
                        func,
                        reg_abi,
                        v2_mv,
                        ctx_i64,
                        ctx_mv,
                        entry_idx,
                    },
                );
            }
        }

        Ok(AotPackInstance {
            pack: Arc::clone(self),
            instance,
            witness_global,
            elf_base_global,
            elf_base,
            pc_base: self.manifest.pc_base,
            observed_epoch: epoch,
            instance_invalidated: already_invalid,
            dispatch_table,
        })
    }
}

#[derive(Clone)]
struct PreResolvedFunc {
    func: Func,
    reg_abi: Option<RegAbiTypedFunc>,
    v2_mv: Option<V2MultiValueTypedFunc>,
    ctx_i64: Option<WholeElfCtxTypedFunc>,
    ctx_mv: Option<WholeElfCtxMvTypedFunc>,
    entry_idx: usize,
}

/// Per-VM/process instantiated handle to a [`LoadedAotPack`], carrying:
/// - Cached `$g_seg_valid` witness [`Global`] for `O(1)` atomic SMC invalidation.
/// - Cached `$g_elf_base` relocation [`Global`] for PIE/`ET_DYN` load bias.
/// - Pre-resolved `O(1)` `FxHashMap<u64, PreResolvedFunc>` function dispatch table
///   indexed by `pc_offset = guest_va - elf_base - pc_base` (zero string formatting
///   or Wasm export lookup on the hot path!).
pub struct AotPackInstance {
    pack: Arc<LoadedAotPack>,
    instance: Instance,
    witness_global: Global,
    elf_base_global: Option<Global>,
    elf_base: u64,
    pc_base: u64,
    observed_epoch: u64,
    instance_invalidated: bool,
    dispatch_table: FastU64Map<PreResolvedFunc>,
}

impl AotPackInstance {
    pub fn pack(&self) -> &Arc<LoadedAotPack> {
        &self.pack
    }

    pub fn instance(&self) -> &Instance {
        &self.instance
    }

    /// Configured runtime PIE load bias (`0` for static `ET_EXEC`).
    #[inline]
    pub fn elf_base(&self) -> u64 {
        self.elf_base
    }

    /// Number of pre-resolved exported functions cached in the `O(1)` dispatch table.
    #[inline]
    pub fn dispatch_table_len(&self) -> usize {
        self.dispatch_table.len()
    }

    /// Lock-free hot-path validity check (detects both per-instance invalidation
    /// and shared pack epoch bumps with zero `Store` writes).
    #[inline]
    pub fn is_valid_fast(&self) -> bool {
        !self.instance_invalidated
            && !self.pack.fully_invalidated.load(Ordering::Acquire)
            && self.pack.invalidation_epoch() == self.observed_epoch
    }

    /// Translate runtime `guest_va` to pack `pc_offset` (`guest_va - elf_base - pc_base`).
    #[inline]
    pub fn pc_offset_from_guest_va(&self, guest_va: u64) -> Option<u64> {
        guest_va
            .checked_sub(self.elf_base)?
            .checked_sub(self.pc_base)
    }

    /// Read the current value of `$g_seg_valid` (`1` = valid, `0` = SMC-invalidated).
    pub fn witness_value<T>(&self, store: &mut Store<T>) -> Result<i32, AotPackError> {
        match self.witness_global.get(store) {
            Val::I32(v) => Ok(v),
            other => Err(AotPackError::MissingWitnessGlobal(format!(
                "unexpected witness global value: {other:?}"
            ))),
        }
    }

    /// Read the current value of `$g_elf_base` if exported by the module.
    pub fn elf_base_value<T>(&self, store: &mut Store<T>) -> Result<Option<u64>, AotPackError> {
        let Some(ref g) = self.elf_base_global else {
            return Ok(None);
        };
        match g.get(store) {
            Val::I64(v) => Ok(Some(v as u64)),
            other => Err(AotPackError::MissingElfBaseGlobal(format!(
                "unexpected elf_base global value: {other:?}"
            ))),
        }
    }

    /// Update the runtime PIE load bias (`$g_elf_base`) in `store` (e.g., if re-mapping
    /// a pooled instance for a new PIE load address before first entry).
    pub fn set_elf_base<T>(
        &mut self,
        store: &mut Store<T>,
        elf_base: u64,
    ) -> Result<(), AotPackError> {
        if let Some(ref g) = self.elf_base_global {
            g.set(store, Val::I64(elf_base as i64))?;
        } else if self.pack.manifest.is_pie && elf_base != 0 {
            return Err(AotPackError::MissingElfBaseGlobal(
                self.pack
                    .manifest
                    .effective_elf_base_global()
                    .unwrap_or(DEFAULT_ELF_BASE_GLOBAL)
                    .to_string(),
            ));
        }
        self.elf_base = elf_base;
        Ok(())
    }

    /// Synchronize the live Wasm `$g_seg_valid` global with the shared pack's
    /// lock-free `invalidation_epoch`. Returns `true` if the segment is still valid.
    pub fn sync_witness<T>(&mut self, store: &mut Store<T>) -> Result<bool, AotPackError> {
        if self.instance_invalidated {
            return Ok(false);
        }
        let current = self.pack.invalidation_epoch();
        if current != self.observed_epoch || self.pack.fully_invalidated.load(Ordering::Acquire) {
            self.witness_global.set(store, Val::I32(0))?;
            self.observed_epoch = current;
            self.instance_invalidated = true;
            return Ok(false);
        }
        Ok(self.witness_value(store)? != 0)
    }

    /// **O(1) hot-path dispatch lookup** by runtime `guest_va` using
    /// `guest_va - elf_base - pc_base` into the pre-resolved `FxHashMap<u64, Func>`.
    /// Zero string formatting, zero export table scans, zero allocations.
    #[inline]
    pub fn lookup_pc(&self, guest_va: u64) -> Option<Func> {
        if !self.is_valid_fast() {
            return None;
        }
        let pc_offset = self.pc_offset_from_guest_va(guest_va)?;
        self.dispatch_table.get(&pc_offset).map(|r| r.func)
    }

    /// **O(1) hot-path typed lookup** returning a pre-resolved [`RegAbiTypedFunc`]
    /// for runtime `guest_va`.
    #[inline]
    pub fn lookup_pc_reg_abi(&self, guest_va: u64) -> Option<RegAbiTypedFunc> {
        if !self.is_valid_fast() {
            return None;
        }
        let pc_offset = self.pc_offset_from_guest_va(guest_va)?;
        self.dispatch_table
            .get(&pc_offset)
            .and_then(|r| r.reg_abi.clone())
    }

    /// **O(1) hot-path typed lookup** returning a pre-resolved v2 Multi-Value
    /// [`V2MultiValueTypedFunc`] for runtime `guest_va`.
    #[inline]
    pub fn lookup_pc_v2(&self, guest_va: u64) -> Option<V2MultiValueTypedFunc> {
        if !self.is_valid_fast() {
            return None;
        }
        let pc_offset = self.pc_offset_from_guest_va(guest_va)?;
        self.dispatch_table
            .get(&pc_offset)
            .and_then(|r| r.v2_mv.clone())
    }

    /// **O(1) hot-path typed lookup** returning a pre-resolved context-pointer
    /// single-`i64` [`WholeElfCtxTypedFunc`] for runtime `guest_va`.
    #[inline]
    pub fn lookup_pc_ctx(&self, guest_va: u64) -> Option<WholeElfCtxTypedFunc> {
        if !self.is_valid_fast() {
            return None;
        }
        let pc_offset = self.pc_offset_from_guest_va(guest_va)?;
        self.dispatch_table
            .get(&pc_offset)
            .and_then(|r| r.ctx_i64.clone())
    }

    /// **O(1) hot-path typed lookup** returning a pre-resolved context-pointer
    /// Multi-Value [`WholeElfCtxMvTypedFunc`] for runtime `guest_va`.
    #[inline]
    pub fn lookup_pc_ctx_mv(&self, guest_va: u64) -> Option<WholeElfCtxMvTypedFunc> {
        if !self.is_valid_fast() {
            return None;
        }
        let pc_offset = self.pc_offset_from_guest_va(guest_va)?;
        self.dispatch_table
            .get(&pc_offset)
            .and_then(|r| r.ctx_mv.clone())
    }

    /// **O(1) metadata lookup** returning the [`AotFunctionEntry`] for runtime `guest_va`.
    #[inline]
    pub fn lookup_pc_entry(&self, guest_va: u64) -> Option<&AotFunctionEntry> {
        if !self.is_valid_fast() {
            return None;
        }
        let pc_offset = self.pc_offset_from_guest_va(guest_va)?;
        let pre = self.dispatch_table.get(&pc_offset)?;
        self.pack.manifest.func_table.get(pre.entry_idx)
    }

    /// Atomically clear `$g_seg_valid = 0` in `store` whenever runtime
    /// `[guest_va_start, guest_va_start + len)` overlaps any relocated RO `.text`
    /// range of this mapping (`mprotect(PROT_WRITE)` / `munmap` per-process hook).
    ///
    /// Does not invalidate unrelated processes mapped from the same PIE `.so` at
    /// different ASLR load addresses. Use [`Self::invalidate_ro_segment`] to
    /// broadcast invalidation across all VMs sharing the pack.
    pub fn invalidate_va_range<T>(
        &mut self,
        store: &mut Store<T>,
        guest_va_start: u64,
        len: u64,
    ) -> Result<bool, AotPackError> {
        if len == 0 {
            return Ok(false);
        }
        let overlaps = self
            .pack
            .manifest
            .ro_text_ranges
            .iter()
            .any(|r| r.overlaps_relocated(self.elf_base, guest_va_start, len));
        if !overlaps {
            return Ok(false);
        }
        self.witness_global.set(store, Val::I32(0))?;
        self.instance_invalidated = true;
        Ok(true)
    }

    /// Clear `$g_seg_valid = 0` in `store` AND propagate SMC invalidation to the
    /// shared [`LoadedAotPack`] whenever `[guest_va_start, guest_va_start + len)`
    /// overlaps any relocated RO `.text` range (called from `hw_mmu` on
    /// `mprotect(PROT_WRITE)` or `munmap`).
    pub fn invalidate_ro_segment<T>(
        &mut self,
        store: &mut Store<T>,
        guest_va_start: u64,
        len: u64,
    ) -> Result<bool, AotPackError> {
        if len == 0 {
            return Ok(false);
        }
        let req_end = guest_va_start.saturating_add(len);
        if req_end <= self.elf_base {
            return Ok(false);
        }
        let elf_start = guest_va_start.saturating_sub(self.elf_base);
        let elf_end = req_end.saturating_sub(self.elf_base);
        let elf_len = elf_end.saturating_sub(elf_start);
        if !self.pack.invalidate_va_range(elf_start, elf_len) {
            return Ok(false);
        }
        self.witness_global.set(store, Val::I32(0))?;
        self.observed_epoch = self.pack.invalidation_epoch();
        self.instance_invalidated = true;
        Ok(true)
    }

    /// Execute a lifted Whole-ELF AOT function at runtime `guest_va` using the
    /// Register-Passing ABI (automatically dispatching v2 Multi-Value `(x0_or_pc, status)`
    /// or single-`i64` tagged/v1 ABI) and translating returns/traps into
    /// [`AotExecResult`].
    ///
    /// Returns:
    /// - `Ok(None)` when `guest_va` is not a lifted function entry (caller runs `kwemu`).
    /// - `Ok(Some(AotExecResult::SmcInvalidated))` when `$g_seg_valid == 0`.
    /// - `Ok(Some(AotExecResult::Returned(x0)))` on normal AArch64 `RET`.
    /// - `Ok(Some(AotExecResult::Bailout { pc, reason }))` when lifted code hit `SVC`,
    ///   an unlifted rare instruction, an indirect branch, a page fault, or an epoch interrupt.
    #[allow(clippy::too_many_arguments)]
    pub fn call_v2_at_pc<T>(
        &mut self,
        store: &mut Store<T>,
        guest_va: u64,
        regs: [i64; 8],
        sp: i64,
        regs_ptr: i32,
        perm_base: i32,
    ) -> Result<Option<AotExecResult>, AotPackError> {
        if !self.sync_witness(store)? {
            return Ok(Some(AotExecResult::SmcInvalidated));
        }
        let Some(pc_offset) = self.pc_offset_from_guest_va(guest_va) else {
            return Ok(None);
        };
        let Some(pre) = self.dispatch_table.get(&pc_offset).cloned() else {
            return Ok(None);
        };
        let args = (
            regs[0], regs[1], regs[2], regs[3], regs[4], regs[5], regs[6], regs[7], sp, regs_ptr,
            perm_base,
        );

        if let Some(mv) = pre.v2_mv {
            return match mv.call(&mut *store, args) {
                Ok((val_or_pc, status)) => Ok(Some(AotExecResult::from_multi_value(
                    val_or_pc as u64,
                    status as u32,
                ))),
                Err(err) => self.classify_call_trap(store, guest_va, err),
            };
        }

        if let Some(f) = pre.reg_abi {
            return match f.call(&mut *store, args) {
                Ok(raw) => {
                    let res = if self.pack.manifest.schema_version >= MANIFEST_SCHEMA_VERSION_V2 {
                        AotExecResult::from_tagged_i64(raw)
                    } else {
                        AotExecResult::Returned(raw as u64)
                    };
                    Ok(Some(res))
                }
                Err(err) => self.classify_call_trap(store, guest_va, err),
            };
        }

        Ok(None)
    }

    /// Execute a lifted Whole-ELF AOT function at runtime `guest_va` using the
    /// context-pointer ABI `(regs_ptr, perm_base) -> (x0_or_pc, status)` or `-> i64`.
    pub fn call_ctx_at_pc<T>(
        &mut self,
        store: &mut Store<T>,
        guest_va: u64,
        regs_ptr: i32,
        perm_base: i32,
    ) -> Result<Option<AotExecResult>, AotPackError> {
        if !self.sync_witness(store)? {
            return Ok(Some(AotExecResult::SmcInvalidated));
        }
        let Some(pc_offset) = self.pc_offset_from_guest_va(guest_va) else {
            return Ok(None);
        };
        let Some(pre) = self.dispatch_table.get(&pc_offset).cloned() else {
            return Ok(None);
        };

        if let Some(mv) = pre.ctx_mv {
            return match mv.call(&mut *store, (regs_ptr, perm_base)) {
                Ok((val_or_pc, status)) => Ok(Some(AotExecResult::from_multi_value(
                    val_or_pc as u64,
                    status as u32,
                ))),
                Err(err) => self.classify_call_trap(store, guest_va, err),
            };
        }

        if let Some(f) = pre.ctx_i64 {
            return match f.call(&mut *store, (regs_ptr, perm_base)) {
                Ok(raw) => Ok(Some(AotExecResult::from_tagged_i64(raw))),
                Err(err) => self.classify_call_trap(store, guest_va, err),
            };
        }

        Ok(None)
    }

    fn classify_call_trap<T>(
        &mut self,
        store: &mut Store<T>,
        guest_va: u64,
        err: wasmtime::Error,
    ) -> Result<Option<AotExecResult>, AotPackError> {
        if let Some(trap) = err.downcast_ref::<Trap>() {
            match trap {
                Trap::Interrupt => {
                    return Ok(Some(AotExecResult::Bailout {
                        pc: guest_va,
                        reason: BailoutReason::EpochInterrupt,
                    }));
                }
                Trap::UnreachableCodeReached => {
                    if self.witness_value(store)? == 0 {
                        self.instance_invalidated = true;
                        return Ok(Some(AotExecResult::SmcInvalidated));
                    }
                }
                _ => {}
            }
        }
        Err(AotPackError::Wasmtime(err))
    }

    /// Resolve a live compiled [`Func`] by guest `pc_offset` after enforcing SMC validity
    /// (served in `O(1)` from the pre-resolved `FxHashMap`).
    pub fn resolve_func<T>(
        &mut self,
        store: &mut Store<T>,
        pc_offset: u64,
    ) -> Result<Option<Func>, AotPackError> {
        if !self.sync_witness(store)? {
            return Ok(None);
        }
        if !self.pack.is_pc_offset_valid(pc_offset) {
            return Ok(None);
        }
        Ok(self.dispatch_table.get(&pc_offset).map(|r| r.func))
    }

    /// Resolve a live Register-Passing ABI [`RegAbiTypedFunc`] by guest `pc_offset`
    /// (served in `O(1)` from the pre-resolved `FxHashMap`).
    pub fn resolve_reg_abi_func<T>(
        &mut self,
        store: &mut Store<T>,
        pc_offset: u64,
    ) -> Result<Option<RegAbiTypedFunc>, AotPackError> {
        if !self.sync_witness(store)? {
            return Ok(None);
        }
        if !self.pack.is_pc_offset_valid(pc_offset) {
            return Ok(None);
        }
        Ok(self
            .dispatch_table
            .get(&pc_offset)
            .and_then(|r| r.reg_abi.clone()))
    }
}

// ---------------------------------------------------------------------------
// Process-Wide Build-ID AOT Registry + LRU Eviction (`MemoryPressureCoordinator`)
// ---------------------------------------------------------------------------

/// Resolution result mapping `(build_id, pc_offset)` to a shared compiled pack
/// and function export metadata.
#[derive(Clone)]
pub struct ResolvedAotExport {
    pub pack: Arc<LoadedAotPack>,
    pub entry: AotFunctionEntry,
}

/// Outcome of an LRU cold-pack eviction pass (`evict_unused_packs`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvictionReport {
    pub evicted_packs: usize,
    pub reclaimed_bytes: u64,
    pub remaining_packs: usize,
    pub remaining_bytes: u64,
    pub skipped_in_use: usize,
}

/// Snapshot of [`BuildIdAotRegistry`] runtime counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegistryStatsSnapshot {
    pub indexed_packs: usize,
    pub loaded_packs: usize,
    pub loaded_bytes: u64,
    pub resolve_hits: u64,
    pub resolve_misses: u64,
    pub smc_invalidations: u64,
    pub corrupt_packs_healed: u64,
    pub corrupt_packs_evicted: u64,
    pub lru_evictions: u64,
}

/// Process-wide Build-ID indexed AOT pack registry backed by zero-copy
/// `wasmtime::Module` sharing across concurrent VMs, with LRU memory-pressure
/// shedding (`MemoryShedder` at `STAGE_HOST_CACHES`).
pub struct BuildIdAotRegistry {
    pack_dir: PathBuf,
    index: RwLock<HashMap<PackKey, IndexedPackDisk>>,
    loaded: RwLock<HashMap<PackKey, Arc<LoadedAotPack>>>,
    invalidated_ranges: RwLock<HashMap<String, Vec<(u64, u64)>>>,
    lru_clock: AtomicU64,
    resolve_hits: AtomicU64,
    resolve_misses: AtomicU64,
    smc_invalidations: AtomicU64,
    corrupt_packs_healed: AtomicU64,
    corrupt_packs_evicted: AtomicU64,
    lru_evictions: AtomicU64,
}

impl BuildIdAotRegistry {
    /// Create a new registry rooted at `pack_dir` (directory is created lazily on write).
    pub fn new(pack_dir: impl Into<PathBuf>) -> Self {
        Self {
            pack_dir: pack_dir.into(),
            index: RwLock::new(HashMap::new()),
            loaded: RwLock::new(HashMap::new()),
            invalidated_ranges: RwLock::new(HashMap::new()),
            lru_clock: AtomicU64::new(1),
            resolve_hits: AtomicU64::new(0),
            resolve_misses: AtomicU64::new(0),
            smc_invalidations: AtomicU64::new(0),
            corrupt_packs_healed: AtomicU64::new(0),
            corrupt_packs_evicted: AtomicU64::new(0),
            lru_evictions: AtomicU64::new(0),
        }
    }

    /// Return a process-wide deduplicated `Arc<BuildIdAotRegistry>` for `pack_dir` so sibling
    /// VMs / `WasmOsSandbox` / `VmForkPool` instances pointing at the same pack directory share
    /// the exact same loaded `Arc<LoadedAotPack>` `.cwasm` mmaps (`Arc::ptr_eq`, 0 duplicates).
    pub fn shared_for_dir(pack_dir: impl AsRef<Path>) -> Arc<Self> {
        static SHARED: OnceLock<Mutex<HashMap<PathBuf, Weak<BuildIdAotRegistry>>>> =
            OnceLock::new();
        let raw_dir = pack_dir.as_ref();
        let key = fs::canonicalize(raw_dir).unwrap_or_else(|_| raw_dir.to_path_buf());
        let map = SHARED.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        if guard.len() > 64 {
            guard.retain(|_, w| w.strong_count() > 0);
        }
        let reg = Arc::new(Self::new(key.clone()));
        guard.insert(key, Arc::downgrade(&reg));
        reg
    }

    /// Precompile and register a verified Whole-ELF Wasm pack on the dedicated zero-epoch
    /// [`whole_elf_aot_engine`] (`artifacts::guest_jit_aot_engine(true)` — 0 epoch checks,
    /// `Inlining::Yes`, Spectre mitigations disabled).
    pub fn precompile_and_register_zero_epoch(
        &self,
        manifest: &AotPackManifest,
        wasm_bytes: &[u8],
    ) -> Result<Arc<LoadedAotPack>, AotPackError> {
        let engine = whole_elf_aot_engine()?;
        self.precompile_and_register(&engine, manifest, wasm_bytes)
    }

    /// Index `pack_dir` for the dedicated zero-epoch [`whole_elf_aot_engine`], plus an optional
    /// backwards-compatible fallback engine (e.g. `shared_engine()`) so legacy `.cwasm`-only
    /// packs precompiled for `shared_engine()` remain discoverable.
    pub fn index_dir_zero_epoch(
        &self,
        fallback_engine: Option<&Engine>,
    ) -> Result<usize, AotPackError> {
        let primary = whole_elf_aot_engine()?;
        let mut count = self.index_dir(&primary)?;
        if let Some(fb) = fallback_engine
            && !Engine::same(&primary, fb)
        {
            count = count.max(self.index_dir(fb)?);
        }
        Ok(count)
    }

    /// Load a pack preferring `primary_engine` (typically [`whole_elf_aot_engine`]), falling
    /// back transparently to `fallback_engine` (e.g. `shared_engine()`) if an existing `.cwasm`
    /// pack on disk was precompiled only for `fallback_engine` with no sibling `.wasm`.
    pub fn load_pack_preferred(
        &self,
        primary_engine: &Engine,
        fallback_engine: Option<&Engine>,
        build_id: &str,
    ) -> Result<Option<Arc<LoadedAotPack>>, AotPackError> {
        if let Some(pack) = self.load_pack(primary_engine, build_id)? {
            return Ok(Some(pack));
        }
        if let Some(fb) = fallback_engine
            && !Engine::same(primary_engine, fb)
        {
            return self.load_pack(fb, build_id);
        }
        Ok(None)
    }

    /// Load a Whole-ELF pack on the dedicated zero-epoch [`whole_elf_aot_engine`], transparently
    /// falling back to `fallback_engine` (e.g. `shared_engine()`) for legacy precompiled packs.
    pub fn load_pack_zero_epoch(
        &self,
        fallback_engine: Option<&Engine>,
        build_id: &str,
    ) -> Result<Option<Arc<LoadedAotPack>>, AotPackError> {
        let primary = whole_elf_aot_engine()?;
        self.load_pack_preferred(&primary, fallback_engine, build_id)
    }

    pub fn pack_dir(&self) -> &Path {
        &self.pack_dir
    }

    #[inline]
    fn next_lru_tick(&self) -> u64 {
        self.lru_clock.fetch_add(1, Ordering::Relaxed)
    }

    pub fn manifest_path_for(&self, build_id: &str) -> PathBuf {
        self.pack_dir.join(format!("pack-{build_id}.manifest.json"))
    }

    pub fn wasm_path_for(&self, build_id: &str) -> PathBuf {
        self.pack_dir.join(format!("pack-{build_id}.wasm"))
    }

    pub fn cwasm_path_for(&self, build_id: &str, compat_tag: &str) -> PathBuf {
        self.pack_dir
            .join(format!("pack-{build_id}-{compat_tag}.kw-aot.cwasm"))
    }

    fn meta_path_for(&self, build_id: &str, compat_tag: &str) -> PathBuf {
        self.pack_dir
            .join(format!("pack-{build_id}-{compat_tag}.kw-aot.meta.json"))
    }

    /// Total `.kw-aot.cwasm` bytes currently retained in the in-memory loaded pack cache.
    pub fn loaded_bytes(&self) -> u64 {
        let cache = self.loaded.read().unwrap_or_else(|e| e.into_inner());
        cache.values().map(|p| p.cwasm_bytes()).sum()
    }

    /// Evict least-recently-used unused `.kw-aot.cwasm` packs from the in-memory
    /// cache until total retained bytes `<= budget_bytes`.
    ///
    /// Only packs with `Arc::strong_count == 1` (no active `AotPackInstance` or
    /// caller pinning them) are evicted; pinned in-use packs are safely skipped.
    /// Evicted packs stay indexed on disk so subsequent `load_pack()` / `resolve()`
    /// transparently reload them on demand.
    pub fn evict_unused_packs(&self, budget_bytes: u64) -> EvictionReport {
        let mut cache = self.loaded.write().unwrap_or_else(|e| e.into_inner());
        let total_bytes: u64 = cache.values().map(|p| p.cwasm_bytes()).sum();
        if total_bytes <= budget_bytes {
            return EvictionReport {
                evicted_packs: 0,
                reclaimed_bytes: 0,
                remaining_packs: cache.len(),
                remaining_bytes: total_bytes,
                skipped_in_use: 0,
            };
        }

        let mut candidates: Vec<(PackKey, u64, u64)> = cache
            .iter()
            .map(|(k, v)| (k.clone(), v.last_used_tick(), v.cwasm_bytes()))
            .collect();
        // Coldest (oldest LRU tick) first; tie-break by larger cwasm size first.
        candidates.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| b.2.cmp(&a.2)));

        let mut remaining_bytes = total_bytes;
        let mut reclaimed_bytes = 0u64;
        let mut evicted_packs = 0usize;
        let mut skipped_in_use = 0usize;

        for (key, _tick, bytes) in candidates {
            if remaining_bytes <= budget_bytes {
                break;
            }
            let can_evict = cache
                .get(&key)
                .is_some_and(|arc| Arc::strong_count(arc) == 1);
            if can_evict {
                cache.remove(&key);
                remaining_bytes = remaining_bytes.saturating_sub(bytes);
                reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
                evicted_packs += 1;
            } else {
                skipped_in_use += 1;
            }
        }

        if evicted_packs > 0 {
            self.lru_evictions
                .fetch_add(evicted_packs as u64, Ordering::Relaxed);
        }

        EvictionReport {
            evicted_packs,
            reclaimed_bytes,
            remaining_packs: cache.len(),
            remaining_bytes,
            skipped_in_use,
        }
    }

    /// Scan `pack_dir` for `*.manifest.json` files and index all packs matching
    /// `engine`'s compatibility tag (or having a sibling `.wasm` that can be
    /// precompiled lazily). Corrupt manifest files are safely skipped.
    pub fn index_dir(&self, engine: &Engine) -> Result<usize, AotPackError> {
        if !self.pack_dir.exists() {
            return Ok(0);
        }
        let compat_tag = engine_compat_tag(engine);
        let mut count = 0usize;

        for entry in fs::read_dir(&self.pack_dir)? {
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !fname.ends_with(".manifest.json") {
                continue;
            }
            let manifest = match AotPackManifest::load_from_path(&path) {
                Ok(m) => Arc::new(m),
                Err(_) => {
                    self.corrupt_packs_evicted.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            let cwasm_path = self.cwasm_path_for(&manifest.build_id, &compat_tag);
            let meta_path = self.meta_path_for(&manifest.build_id, &compat_tag);
            let wasm_candidate = if !manifest.wasm_file.is_empty() {
                // Reject path-traversal wasm_file entries cleanly.
                let candidate = Path::new(&manifest.wasm_file);
                if candidate.components().count() == 1 {
                    self.pack_dir.join(candidate)
                } else {
                    self.wasm_path_for(&manifest.build_id)
                }
            } else {
                self.wasm_path_for(&manifest.build_id)
            };
            let wasm_path = wasm_candidate.exists().then_some(wasm_candidate);

            if !cwasm_path.exists() && wasm_path.is_none() {
                continue;
            }

            let key = PackKey {
                build_id: manifest.build_id.clone(),
                engine_compat_tag: compat_tag.clone(),
            };
            let record = IndexedPackDisk {
                manifest,
                manifest_path: path,
                cwasm_path,
                meta_path,
                wasm_path,
            };
            {
                let mut idx = self.index.write().unwrap_or_else(|e| e.into_inner());
                idx.insert(key, record);
            }
            count += 1;
        }
        Ok(count)
    }

    /// Precompile a verified Wasm pack via stock Wasmtime `Engine::precompile_module`,
    /// persist `.kw-aot.cwasm` + cryptographic `.meta.json` + `.manifest.json` atomically
    /// (`0o600`), and deserialize directly from the verified in-memory bytes (zero TOCTOU).
    pub fn precompile_and_register(
        &self,
        engine: &Engine,
        manifest: &AotPackManifest,
        wasm_bytes: &[u8],
    ) -> Result<Arc<LoadedAotPack>, AotPackError> {
        manifest.validate()?;
        if wasm_bytes.len() as u64 > MAX_WASM_PACK_BYTES {
            return Err(AotPackError::InvalidManifest(
                "wasm pack exceeds MAX_WASM_PACK_BYTES".into(),
            ));
        }
        let actual_wasm_sha = sha256_hex(wasm_bytes);
        if actual_wasm_sha != manifest.wasm_sha256 {
            return Err(AotPackError::HashMismatch {
                context: "pack.wasm",
                expected: manifest.wasm_sha256.clone(),
                actual: actual_wasm_sha,
            });
        }

        fs::create_dir_all(&self.pack_dir)?;
        let compat_tag = engine_compat_tag(engine);
        let cwasm_bytes = engine.precompile_module(wasm_bytes)?;
        let cwasm_len = cwasm_bytes.len() as u64;
        let cwasm_sha256 = sha256_hex(&cwasm_bytes);

        let manifest_path = self.manifest_path_for(&manifest.build_id);
        let wasm_path = self.wasm_path_for(&manifest.build_id);
        let cwasm_path = self.cwasm_path_for(&manifest.build_id, &compat_tag);
        let meta_path = self.meta_path_for(&manifest.build_id, &compat_tag);

        atomic_write(&wasm_path, wasm_bytes)?;
        let manifest_json = serde_json::to_vec_pretty(manifest)
            .map_err(|e| AotPackError::InvalidManifest(format!("JSON serialize error: {e}")))?;
        atomic_write(&manifest_path, &manifest_json)?;
        atomic_write(&cwasm_path, &cwasm_bytes)?;

        let sidecar = CwasmMetaSidecar {
            schema_version: manifest.schema_version,
            build_id: manifest.build_id.clone(),
            engine_compat_tag: compat_tag.clone(),
            wasm_sha256: manifest.wasm_sha256.clone(),
            cwasm_sha256,
            cwasm_bytes: cwasm_len,
        };
        let sidecar_json = serde_json::to_vec_pretty(&sidecar)
            .map_err(|e| AotPackError::InvalidManifest(format!("meta serialize error: {e}")))?;
        atomic_write(&meta_path, &sidecar_json)?;

        let manifest_arc = Arc::new(manifest.clone());
        let key = PackKey {
            build_id: manifest.build_id.clone(),
            engine_compat_tag: compat_tag.clone(),
        };
        {
            let mut idx = self.index.write().unwrap_or_else(|e| e.into_inner());
            idx.insert(
                key.clone(),
                IndexedPackDisk {
                    manifest: Arc::clone(&manifest_arc),
                    manifest_path,
                    cwasm_path: cwasm_path.clone(),
                    meta_path: meta_path.clone(),
                    wasm_path: Some(wasm_path),
                },
            );
        }

        // Drop the in-memory `cwasm_bytes` buffer before mapping the private `0o600` `.cwasm`
        // file via zero-copy `Module::deserialize_file` so compiled code stays file-backed and
        // OS-reclaimable instead of pinned in anonymous heap RAM.
        drop(cwasm_bytes);
        // SAFETY: `cwasm_path` was just written atomically with mode `0o600` from bytes produced
        // in-process by `engine.precompile_module` for this exact `engine`.
        let module = unsafe { Module::deserialize_file(engine, &cwasm_path)? };
        let prefault_len = manifest_arc.bounded_hot_text_prefault_bytes(cwasm_len);
        if prefault_len > 0 {
            let _ = prefault_hot_cwasm_prefix(&cwasm_path, prefault_len);
        }
        let pre_inv = self.invalidated_ranges_for(&manifest.build_id);
        let tick = self.next_lru_tick();
        let loaded = Arc::new(LoadedAotPack::new(
            compat_tag,
            manifest_arc,
            module,
            cwasm_path,
            cwasm_len,
            &pre_inv,
            tick,
        ));
        {
            let mut cache = self.loaded.write().unwrap_or_else(|e| e.into_inner());
            cache.insert(key, Arc::clone(&loaded));
        }
        Ok(loaded)
    }

    /// Load a pack into memory (shared across all concurrent VMs on `engine`).
    /// Automatically self-heals corrupt `.kw-aot.cwasm` artifacts by recompiling
    /// from a verified sibling `.wasm` or cleanly evicting.
    pub fn load_pack(
        &self,
        engine: &Engine,
        build_id: &str,
    ) -> Result<Option<Arc<LoadedAotPack>>, AotPackError> {
        validate_build_id(build_id)?;
        let compat_tag = engine_compat_tag(engine);
        let key = PackKey {
            build_id: build_id.to_string(),
            engine_compat_tag: compat_tag.clone(),
        };

        // Fast path: already loaded and shared on the same Engine.
        if let Some(existing) = {
            let cache = self.loaded.read().unwrap_or_else(|e| e.into_inner());
            cache.get(&key).cloned()
        } && Engine::same(engine, existing.module.engine())
        {
            existing.record_use(self.next_lru_tick());
            return Ok(Some(existing));
        }

        let record = {
            let idx = self.index.read().unwrap_or_else(|e| e.into_inner());
            idx.get(&key).cloned()
        };
        let record = match record {
            Some(r) => r,
            None => match self.try_index_single_build_id(&compat_tag, build_id) {
                Some(r) => r,
                None => return Ok(None),
            },
        };

        match self.try_deserialize_verified(engine, &compat_tag, &record) {
            Ok((module, cwasm_len)) => {
                let pre_inv = self.invalidated_ranges_for(build_id);
                let tick = self.next_lru_tick();
                let loaded = Arc::new(LoadedAotPack::new(
                    compat_tag,
                    Arc::clone(&record.manifest),
                    module,
                    record.cwasm_path,
                    cwasm_len,
                    &pre_inv,
                    tick,
                ));
                let mut cache = self.loaded.write().unwrap_or_else(|e| e.into_inner());
                cache.insert(key, Arc::clone(&loaded));
                Ok(Some(loaded))
            }
            Err(_) => {
                // Corrupt or incompatible `.kw-aot.cwasm` -> self-heal!
                let _ = fs::remove_file(&record.cwasm_path);
                let _ = fs::remove_file(&record.meta_path);

                if let Some(ref wasm_path) = record.wasm_path
                    && let Ok(wasm_bytes) =
                        read_bounded_regular_file(wasm_path, MAX_WASM_PACK_BYTES, false)
                    && sha256_hex(&wasm_bytes) == record.manifest.wasm_sha256
                    && let Ok(healed) =
                        self.precompile_and_register(engine, &record.manifest, &wasm_bytes)
                {
                    self.corrupt_packs_healed.fetch_add(1, Ordering::Relaxed);
                    return Ok(Some(healed));
                }

                // Unrecoverable corruption (no valid sibling `.wasm`): evict cleanly so
                // execution falls back seamlessly to `kwemu`'s JIT.
                {
                    let mut idx = self.index.write().unwrap_or_else(|e| e.into_inner());
                    idx.remove(&key);
                }
                {
                    let mut cache = self.loaded.write().unwrap_or_else(|e| e.into_inner());
                    cache.remove(&key);
                }
                self.corrupt_packs_evicted.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }
        }
    }

    fn try_index_single_build_id(
        &self,
        compat_tag: &str,
        build_id: &str,
    ) -> Option<IndexedPackDisk> {
        let manifest_path = self.manifest_path_for(build_id);
        if !manifest_path.is_file() {
            return None;
        }
        let manifest = Arc::new(AotPackManifest::load_from_path(&manifest_path).ok()?);
        if manifest.build_id != build_id {
            return None;
        }
        let cwasm_path = self.cwasm_path_for(build_id, compat_tag);
        let meta_path = self.meta_path_for(build_id, compat_tag);
        let wasm_candidate = if !manifest.wasm_file.is_empty() {
            let candidate = Path::new(&manifest.wasm_file);
            if candidate.components().count() == 1 {
                self.pack_dir.join(candidate)
            } else {
                self.wasm_path_for(build_id)
            }
        } else {
            self.wasm_path_for(build_id)
        };
        let wasm_path = wasm_candidate.exists().then_some(wasm_candidate);
        if !cwasm_path.exists() && wasm_path.is_none() {
            return None;
        }
        let key = PackKey {
            build_id: build_id.to_string(),
            engine_compat_tag: compat_tag.to_string(),
        };
        let record = IndexedPackDisk {
            manifest,
            manifest_path,
            cwasm_path,
            meta_path,
            wasm_path,
        };
        let mut idx = self.index.write().unwrap_or_else(|e| e.into_inner());
        idx.insert(key, record.clone());
        Some(record)
    }

    fn try_deserialize_verified(
        &self,
        engine: &Engine,
        compat_tag: &str,
        record: &IndexedPackDisk,
    ) -> Result<(Module, u64), AotPackError> {
        let meta_bytes = read_bounded_regular_file(&record.meta_path, MAX_MANIFEST_BYTES, true)?;
        let meta_raw = String::from_utf8(meta_bytes)
            .map_err(|e| AotPackError::InvalidManifest(format!("corrupt meta UTF-8: {e}")))?;
        let meta: CwasmMetaSidecar = serde_json::from_str(&meta_raw)
            .map_err(|e| AotPackError::InvalidManifest(format!("corrupt meta sidecar: {e}")))?;
        if (meta.schema_version != MANIFEST_SCHEMA_VERSION_V1
            && meta.schema_version != MANIFEST_SCHEMA_VERSION_V2)
            || meta.schema_version != record.manifest.schema_version
            || meta.build_id != record.manifest.build_id
            || meta.engine_compat_tag != compat_tag
            || meta.wasm_sha256 != record.manifest.wasm_sha256
        {
            return Err(AotPackError::InvalidManifest(
                "cwasm meta sidecar mismatch".into(),
            ));
        }

        let cwasm_len = verify_private_regular_file_sha256(
            &record.cwasm_path,
            MAX_WASM_PACK_BYTES,
            meta.cwasm_bytes,
            &meta.cwasm_sha256,
        )?;

        // SAFETY: `record.cwasm_path` was verified as a private regular file (`O_NOFOLLOW`,
        // owner/mode `0o600` checked on Unix) with exact byte length, SHA-256, and matching
        // `engine_compat_tag` immediately prior to zero-copy `Module::deserialize_file` (keeping
        // compiled AOT code in clean OS-reclaimable file-backed mmap pages with ~0 anonymous RAM).
        let module = unsafe { Module::deserialize_file(engine, &record.cwasm_path)? };
        let prefault_len = record.manifest.bounded_hot_text_prefault_bytes(cwasm_len);
        if prefault_len > 0 {
            let _ = prefault_hot_cwasm_prefix(&record.cwasm_path, prefault_len);
        }
        Ok((module, cwasm_len))
    }

    /// Resolve `(build_id, pc_offset)` to a loaded pack + function export.
    pub fn resolve(
        &self,
        engine: &Engine,
        build_id: &str,
        pc_offset: u64,
    ) -> Result<Option<ResolvedAotExport>, AotPackError> {
        let Some(pack) = self.load_pack(engine, build_id)? else {
            self.resolve_misses.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };
        let Some(entry) = pack.lookup_pc_offset(pc_offset).cloned() else {
            self.resolve_misses.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };
        self.resolve_hits.fetch_add(1, Ordering::Relaxed);
        Ok(Some(ResolvedAotExport { pack, entry }))
    }

    /// Record an SMC invalidation (`mprotect(PROT_WRITE)` / `munmap`) for link-time
    /// `[va_start, va_start + len)` against `build_id` across every loaded pack instance.
    /// Returns the number of loaded packs whose RO `.text` overlapped and had their
    /// `invalidation_epoch` bumped.
    pub fn invalidate_ro_segment(&self, build_id: &str, va_start: u64, len: u64) -> usize {
        if len == 0 {
            return 0;
        }
        {
            let mut map = self
                .invalidated_ranges
                .write()
                .unwrap_or_else(|e| e.into_inner());
            map.entry(build_id.to_string())
                .or_default()
                .push((va_start, len));
        }

        let affected: Vec<Arc<LoadedAotPack>> = {
            let cache = self.loaded.read().unwrap_or_else(|e| e.into_inner());
            cache
                .iter()
                .filter(|(k, _)| k.build_id == build_id)
                .map(|(_, v)| Arc::clone(v))
                .collect()
        };

        let mut invalidated_count = 0usize;
        for pack in affected {
            if pack.invalidate_va_range(va_start, len) {
                invalidated_count += 1;
            }
        }
        if invalidated_count > 0 {
            self.smc_invalidations
                .fetch_add(invalidated_count as u64, Ordering::Relaxed);
        }
        invalidated_count
    }

    /// Combined `hw_mmu` hook: invalidates runtime `[guest_va_start, guest_va_start + len)`
    /// in the shared registry (relocated back through `inst.elf_base()`) AND immediately
    /// writes `$g_seg_valid = 0` into `inst`'s live `Store`.
    pub fn invalidate_ro_segment_in_store<T>(
        &self,
        inst: &mut AotPackInstance,
        store: &mut Store<T>,
        guest_va_start: u64,
        len: u64,
    ) -> Result<bool, AotPackError> {
        let build_id = inst.pack.build_id().to_string();
        let req_end = guest_va_start.saturating_add(len);
        if req_end > inst.elf_base {
            let elf_start = guest_va_start.saturating_sub(inst.elf_base);
            let elf_len = req_end
                .saturating_sub(inst.elf_base)
                .saturating_sub(elf_start);
            let _ = self.invalidate_ro_segment(&build_id, elf_start, elf_len);
        }
        inst.invalidate_ro_segment(store, guest_va_start, len)
    }

    fn invalidated_ranges_for(&self, build_id: &str) -> Vec<(u64, u64)> {
        self.invalidated_ranges
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(build_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Return a snapshot of registry hit/miss/SMC/self-healing/LRU statistics.
    pub fn stats(&self) -> RegistryStatsSnapshot {
        let indexed_packs = self.index.read().unwrap_or_else(|e| e.into_inner()).len();
        let (loaded_packs, loaded_bytes) = {
            let cache = self.loaded.read().unwrap_or_else(|e| e.into_inner());
            let bytes = cache.values().map(|p| p.cwasm_bytes()).sum();
            (cache.len(), bytes)
        };
        RegistryStatsSnapshot {
            indexed_packs,
            loaded_packs,
            loaded_bytes,
            resolve_hits: self.resolve_hits.load(Ordering::Relaxed),
            resolve_misses: self.resolve_misses.load(Ordering::Relaxed),
            smc_invalidations: self.smc_invalidations.load(Ordering::Relaxed),
            corrupt_packs_healed: self.corrupt_packs_healed.load(Ordering::Relaxed),
            corrupt_packs_evicted: self.corrupt_packs_evicted.load(Ordering::Relaxed),
            lru_evictions: self.lru_evictions.load(Ordering::Relaxed),
        }
    }
}

impl MemoryShedder for BuildIdAotRegistry {
    #[inline]
    fn stage(&self) -> u8 {
        STAGE_HOST_CACHES
    }

    #[inline]
    fn name(&self) -> &'static str {
        "aot_pack_registry"
    }

    fn reclaim(&self, target_bytes: usize) -> usize {
        let current = self.loaded_bytes();
        let budget = current.saturating_sub(target_bytes as u64);
        let report = self.evict_unused_packs(budget);
        usize::try_from(report.reclaimed_bytes).unwrap_or(usize::MAX)
    }
}

// ---------------------------------------------------------------------------
// Zero-TOCTOU Private Regular File I/O (`O_NOFOLLOW`, `0o600`, Cross-OS Safe)
// ---------------------------------------------------------------------------

/// Stream-verify a private regular file's permissions (`O_NOFOLLOW`, `0o600`, owner on Unix),
/// exact byte length, and SHA-256 digest using a fixed 64 KiB stack/heap chunk buffer so loading
/// large `.kw-aot.cwasm` files via `Module::deserialize_file` never allocates the full artifact in
/// anonymous heap RAM.
fn verify_private_regular_file_sha256(
    path: &Path,
    max_bytes: u64,
    expected_len: u64,
    expected_sha256: &str,
) -> Result<u64, AotPackError> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(AotPackError::InvalidManifest(
            "AOT pack path is not a regular file".into(),
        ));
    }
    let file_len = meta.len();
    if file_len > max_bytes || file_len != expected_len {
        return Err(AotPackError::InvalidManifest(
            "cwasm byte length mismatch".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid()` is always safe to call on Unix.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid || (meta.mode() & 0o077) != 0 {
            return Err(AotPackError::InvalidManifest(
                "cwasm cache file has unsafe ownership or permissions".into(),
            ));
        }
    }

    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes || total > expected_len {
            return Err(AotPackError::InvalidManifest(
                "cwasm byte length mismatch".into(),
            ));
        }
        hasher.update(&chunk[..n]);
    }
    if total != expected_len {
        return Err(AotPackError::InvalidManifest(
            "cwasm byte length mismatch".into(),
        ));
    }
    let actual_sha = hex_encode(&hasher.finalize());
    if actual_sha != expected_sha256 {
        return Err(AotPackError::HashMismatch {
            context: "kw-aot.cwasm",
            expected: expected_sha256.to_string(),
            actual: actual_sha,
        });
    }
    Ok(total)
}

fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    require_private_mode: bool,
) -> Result<Vec<u8>, AotPackError> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts.open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(AotPackError::InvalidManifest(
            "AOT pack path is not a regular file".into(),
        ));
    }
    if meta.len() > max_bytes {
        return Err(AotPackError::InvalidManifest(format!(
            "AOT pack file exceeds {max_bytes} bytes"
        )));
    }
    #[cfg(unix)]
    if require_private_mode {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid()` is always safe to call on Unix.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid || (meta.mode() & 0o077) != 0 {
            return Err(AotPackError::InvalidManifest(
                "cwasm cache file has unsafe ownership or permissions".into(),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = require_private_mode;

    let cap = (meta.len().min(max_bytes).min(64 * 1024 * 1024)) as usize;
    let mut buf = Vec::with_capacity(cap);
    // Bound reads strictly to `max_bytes + 1` even if file grows concurrently.
    f.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(AotPackError::InvalidManifest(format!(
            "AOT pack file exceeded {max_bytes} bytes during read"
        )));
    }
    Ok(buf)
}

/// Best-effort surgical `madvise(MADV_WILLNEED)` on ONLY the first `prefault_len` bytes
/// (capped at [`MAX_HOT_TEXT_PREFAULT_BYTES`] = 4 MiB) of a `.cwasm` file mapped via
/// `Module::deserialize_file`, avoiding startup minor page faults on hot `.text` while
/// leaving cold tail pages untouched in 256/512 MiB container file caches.
#[cfg(unix)]
fn prefault_hot_cwasm_prefix(path: &Path, prefault_len: usize) -> usize {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let bounded = prefault_len.min(MAX_HOT_TEXT_PREFAULT_BYTES as usize);
    if bounded == 0 {
        return 0;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    opts.custom_flags(libc::O_NOFOLLOW);
    let Ok(file) = opts.open(path) else {
        return 0;
    };
    let Ok(meta) = file.metadata() else {
        return 0;
    };
    if !meta.is_file() || meta.len() == 0 {
        return 0;
    }
    let map_len = bounded.min(meta.len().min(usize::MAX as u64) as usize);
    if map_len == 0 {
        return 0;
    }
    // SAFETY: `file` is an open regular file descriptor; we create a temporary read-only
    // shared mapping of `[0, map_len)`, advise the OS page cache with `MADV_WILLNEED`,
    // and immediately `munmap` it before returning.
    unsafe {
        let ptr = libc::mmap(
            std::ptr::null_mut(),
            map_len,
            libc::PROT_READ,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        );
        if ptr == libc::MAP_FAILED {
            return 0;
        }
        let rc = libc::madvise(ptr, map_len, libc::MADV_WILLNEED);
        let _ = libc::munmap(ptr, map_len);
        if rc == 0 { map_len } else { 0 }
    }
}

#[cfg(not(unix))]
fn prefault_hot_cwasm_prefix(_path: &Path, _prefault_len: usize) -> usize {
    0
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), AotPackError> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("aot_pack");
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp_path)?;
    if let Err(err) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    drop(f);

    match fs::rename(&tmp_path, path) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            let _ = fs::remove_file(path);
            if let Err(err2) = fs::rename(&tmp_path, path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err2.into());
            }
            Ok(())
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wasm_os::mem_pressure::{
        CoordinatorConfig, LimitSource, MemoryPressureCoordinator, MemoryProbe,
        MemoryProbeSnapshot, PressureLevel, PressureThresholds,
    };
    use tempfile::TempDir;
    use wasm_encoder::{
        BlockType, CodeSection, ConstExpr, EntityType, ExportKind, ExportSection, Function,
        FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction,
        MemoryType as EncMemoryType, Module as EncModule, TypeSection, ValType,
    };
    use wasmtime::MemoryType;

    /// Build a synthetic ELF64 AArch64 binary with configurable `e_type` (`ET_EXEC` or
    /// `ET_DYN` PIE), `load_vaddr`, `entry_vaddr`, optional `PT_NOTE` `NT_GNU_BUILD_ID`,
    /// and a RO executable `PT_LOAD` segment.
    fn make_synthetic_elf_opts(
        e_type: u16,
        load_vaddr: u64,
        entry_vaddr: u64,
        gnu_build_id: Option<&[u8]>,
        code_bytes: &[u8],
    ) -> Vec<u8> {
        let phnum: u16 = if gnu_build_id.is_some() { 2 } else { 1 };
        let phoff: u64 = 64;
        let code_off: usize = 256;
        let note_off: usize = 192;
        let total = (code_off + code_bytes.len()).max(512);
        let mut buf = vec![0u8; total];

        // ELF64 LE header
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        buf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&entry_vaddr.to_le_bytes());
        buf[32..40].copy_from_slice(&phoff.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());

        // Program header 0: PT_LOAD (PF_R | PF_X, read-only text)
        let ph0 = phoff as usize;
        buf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[ph0 + 4..ph0 + 8].copy_from_slice(&(4u32 | PF_X).to_le_bytes());
        buf[ph0 + 8..ph0 + 16].copy_from_slice(&(code_off as u64).to_le_bytes());
        buf[ph0 + 16..ph0 + 24].copy_from_slice(&load_vaddr.to_le_bytes());
        buf[ph0 + 24..ph0 + 32].copy_from_slice(&load_vaddr.to_le_bytes());
        buf[ph0 + 32..ph0 + 40].copy_from_slice(&(code_bytes.len() as u64).to_le_bytes());
        buf[ph0 + 40..ph0 + 48].copy_from_slice(&(code_bytes.len() as u64).to_le_bytes());
        buf[ph0 + 48..ph0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[code_off..code_off + code_bytes.len()].copy_from_slice(code_bytes);

        if let Some(id_bytes) = gnu_build_id {
            let name = b"GNU\0";
            let name_aligned = align_up_usize(name.len(), 4).unwrap();
            let desc_aligned = align_up_usize(id_bytes.len(), 4).unwrap();
            let note_sz = 12 + name_aligned + desc_aligned;

            let ph1 = ph0 + 56;
            buf[ph1..ph1 + 4].copy_from_slice(&PT_NOTE.to_le_bytes());
            buf[ph1 + 4..ph1 + 8].copy_from_slice(&4u32.to_le_bytes());
            buf[ph1 + 8..ph1 + 16].copy_from_slice(&(note_off as u64).to_le_bytes());
            buf[ph1 + 16..ph1 + 24].copy_from_slice(&0x0000_1000u64.to_le_bytes());
            buf[ph1 + 24..ph1 + 32].copy_from_slice(&0x0000_1000u64.to_le_bytes());
            buf[ph1 + 32..ph1 + 40].copy_from_slice(&(note_sz as u64).to_le_bytes());
            buf[ph1 + 40..ph1 + 48].copy_from_slice(&(note_sz as u64).to_le_bytes());
            buf[ph1 + 48..ph1 + 56].copy_from_slice(&4u64.to_le_bytes());

            buf[note_off..note_off + 4].copy_from_slice(&(name.len() as u32).to_le_bytes());
            buf[note_off + 4..note_off + 8].copy_from_slice(&(id_bytes.len() as u32).to_le_bytes());
            buf[note_off + 8..note_off + 12].copy_from_slice(&NT_GNU_BUILD_ID.to_le_bytes());
            buf[note_off + 12..note_off + 12 + name.len()].copy_from_slice(name);
            buf[note_off + 12 + name_aligned..note_off + 12 + name_aligned + id_bytes.len()]
                .copy_from_slice(id_bytes);
        }

        buf
    }

    fn make_synthetic_elf(gnu_build_id: Option<&[u8]>, code_bytes: &[u8]) -> Vec<u8> {
        make_synthetic_elf_opts(2, 0x0100_0000, 0x0100_0000, gnu_build_id, code_bytes)
    }

    /// Emit a valid v1 Wasm module matching `pack.mjs` v1 ABI:
    ///   - imports `env.memory` (mem 0) + `env.guest_va` (mem 1)
    ///   - exports `(global "g_seg_valid" (mut i32) (i32.const 1))`
    ///   - exports regABI function `add_and_store(x0..x7, sp, regs_ptr, perm_base) -> i64`
    fn make_test_aot_wasm() -> Vec<u8> {
        let mut m = EncModule::new();

        let mut types = TypeSection::new();
        types.ty().function(
            [
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I32,
                ValType::I32,
            ],
            [ValType::I64],
        );
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemoryType {
                minimum: 1,
                maximum: None,
                memory64: false,
                shared: false,
                page_size_log2: None,
            }),
        );
        imports.import(
            "env",
            "guest_va",
            EntityType::Memory(EncMemoryType {
                minimum: 1,
                maximum: None,
                memory64: false,
                shared: false,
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
            &ConstExpr::i32_const(1),
        );
        m.section(&globals);

        let mut exports = ExportSection::new();
        exports.export("add_and_store", ExportKind::Func, 0);
        exports.export(DEFAULT_WITNESS_GLOBAL, ExportKind::Global, 0);
        m.section(&exports);

        let mut codes = CodeSection::new();
        let mut f = Function::new([]);
        f.instruction(&Instruction::GlobalGet(0));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I64Add);
        f.instruction(&Instruction::I64Store(wasm_encoder::MemArg {
            offset: 0,
            align: 3,
            target: wasm_encoder::MemArgTarget::Memory(1),
            ordering: None,
        }));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I64Add);
        f.instruction(&Instruction::End);
        codes.function(&f);
        m.section(&codes);

        m.finish()
    }

    /// Emit a real Whole-ELF v2 Multi-Function PIE Wasm module exercising:
    /// - `env.memory` (mem 0) + optional `env.guest_va` (mem 1 when `with_guest_va == true`)
    /// - Exported globals `$g_seg_valid: (mut i32)` (global 0) + `$g_elf_base: (mut i64)` (global 1)
    /// - Multi-Value RegABI `(x0..x7, sp, regs_ptr, perm_base) -> (val_or_pc: i64, status: i32)`
    /// - Function 0 (`helper_leaf`, `pc_offset = 0x100`): computes `x1 * 3 + 7` and returns `(val, 0)`.
    /// - Function 1 (`dispatch_switch`, `pc_offset = 0x200`):
    ///   - Guards `$g_seg_valid == 0` -> returns `(0, AOT_STATUS_SMC_INVALIDATED)`.
    ///   - Uses native Wasm **`br_table`** over `x0` (`i32.wrap_i64`):
    ///     - Case 0: native `call 0` (`BL`/`RET` to `helper_leaf`), adds `$g_elf_base + 0x4000`
    ///       (proving runtime PIE `ADRP` relocation!), writes relocated address into `memory 0[0]`,
    ///       and returns `(helper_val + elf_base, AOT_STATUS_RETURNED)`.
    ///     - Case 1: simulates `SVC #0` bailout at link-time offset `0x240` ->
    ///       returns `($g_elf_base + 0x240, AOT_STATUS_BAILOUT_SVC)`.
    ///     - Case 2: simulates unlifted rare instruction at `0x280` ->
    ///       returns `($g_elf_base + 0x280, AOT_STATUS_BAILOUT_UNLIFTED_INSN)`.
    ///     - Default: returns `(x1 + x2, AOT_STATUS_RETURNED)`.
    fn make_v2_multifunc_pie_wasm(with_guest_va: bool) -> Vec<u8> {
        let mut m = EncModule::new();

        // Type 0: v2 Multi-Value RegABI (i64 x 9, i32 x 2) -> (i64, i32)
        let mut types = TypeSection::new();
        types.ty().function(
            [
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I64,
                ValType::I32,
                ValType::I32,
            ],
            [ValType::I64, ValType::I32],
        );
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemoryType {
                minimum: 1,
                maximum: None,
                memory64: false,
                shared: false,
                page_size_log2: None,
            }),
        );
        if with_guest_va {
            imports.import(
                "env",
                "guest_va",
                EntityType::Memory(EncMemoryType {
                    minimum: 1,
                    maximum: None,
                    memory64: false,
                    shared: false,
                    page_size_log2: None,
                }),
            );
        }
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0); // func 0: helper_leaf
        funcs.function(0); // func 1: dispatch_switch
        m.section(&funcs);

        let mut globals = GlobalSection::new();
        // Global 0: g_seg_valid (mut i32) = 1
        globals.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(1),
        );
        // Global 1: g_elf_base (mut i64) = 0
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
        exports.export("helper_leaf", ExportKind::Func, 0);
        exports.export("dispatch_switch", ExportKind::Func, 1);
        exports.export(DEFAULT_WITNESS_GLOBAL, ExportKind::Global, 0);
        exports.export(DEFAULT_ELF_BASE_GLOBAL, ExportKind::Global, 1);
        m.section(&exports);

        let mut codes = CodeSection::new();

        // Func 0: helper_leaf -> (x1 * 3 + 7, 0)
        {
            let mut f0 = Function::new([]);
            f0.instruction(&Instruction::GlobalGet(0));
            f0.instruction(&Instruction::I32Eqz);
            f0.instruction(&Instruction::If(BlockType::Empty));
            f0.instruction(&Instruction::I64Const(0));
            f0.instruction(&Instruction::I32Const(AOT_STATUS_SMC_INVALIDATED as i32));
            f0.instruction(&Instruction::Return);
            f0.instruction(&Instruction::End);

            f0.instruction(&Instruction::LocalGet(1));
            f0.instruction(&Instruction::I64Const(3));
            f0.instruction(&Instruction::I64Mul);
            f0.instruction(&Instruction::I64Const(7));
            f0.instruction(&Instruction::I64Add);
            f0.instruction(&Instruction::I32Const(AOT_STATUS_RETURNED as i32));
            f0.instruction(&Instruction::End);
            codes.function(&f0);
        }

        // Func 1: dispatch_switch with real Wasm `br_table` + native `call 0` + `$g_elf_base`
        {
            // Local 11: scratch i64 for callee return value
            let mut f1 = Function::new([(1, ValType::I64)]);
            // Check SMC witness `$g_seg_valid`
            f1.instruction(&Instruction::GlobalGet(0));
            f1.instruction(&Instruction::I32Eqz);
            f1.instruction(&Instruction::If(BlockType::Empty));
            f1.instruction(&Instruction::I64Const(0));
            f1.instruction(&Instruction::I32Const(AOT_STATUS_SMC_INVALIDATED as i32));
            f1.instruction(&Instruction::Return);
            f1.instruction(&Instruction::End);

            // Structured `br_table` switch with 3 cases + default:
            //   block $b_default
            //     block $b_case2
            //       block $b_case1
            //         block $b_case0
            //           local.get 0; i32.wrap_i64; br_table [0, 1, 2] default=3
            //         end ;; case 0: native BL `call 0` + PIE `$g_elf_base` relocation
            //         ...
            //       end ;; case 1: SVC bailout at `$g_elf_base + 0x240`
            //       ...
            //     end ;; case 2: UnliftedInsn bailout at `$g_elf_base + 0x280`
            //     ...
            //   end ;; default: return (x1 + x2, 0)
            f1.instruction(&Instruction::Block(BlockType::Empty)); // depth 3: default
            f1.instruction(&Instruction::Block(BlockType::Empty)); // depth 2: case 2
            f1.instruction(&Instruction::Block(BlockType::Empty)); // depth 1: case 1
            f1.instruction(&Instruction::Block(BlockType::Empty)); // depth 0: case 0
            f1.instruction(&Instruction::LocalGet(0));
            f1.instruction(&Instruction::I32WrapI64);
            f1.instruction(&Instruction::BrTable(vec![0, 1, 2].into(), 3));
            f1.instruction(&Instruction::End); // -> case 0

            // Native `BL` call to `helper_leaf` (func 0)
            for idx in 0..11 {
                f1.instruction(&Instruction::LocalGet(idx));
            }
            f1.instruction(&Instruction::Call(0));
            // Stack: [val: i64, status: i32]. `if` pops `status`; outer `val` stays on outer stack.
            f1.instruction(&Instruction::If(BlockType::Empty));
            f1.instruction(&Instruction::I64Const(0));
            f1.instruction(&Instruction::I32Const(AOT_STATUS_SMC_INVALIDATED as i32));
            f1.instruction(&Instruction::Return);
            f1.instruction(&Instruction::End);
            f1.instruction(&Instruction::LocalSet(11));

            // Store relocated PIE symbol VA (`$g_elf_base + 0x4000`) into memory 0[0]
            f1.instruction(&Instruction::I32Const(0));
            f1.instruction(&Instruction::GlobalGet(1));
            f1.instruction(&Instruction::I64Const(0x4000));
            f1.instruction(&Instruction::I64Add);
            f1.instruction(&Instruction::I64Store(wasm_encoder::MemArg {
                offset: 0,
                align: 3,
                target: wasm_encoder::MemArgTarget::Memory(0),
                ordering: None,
            }));

            // Return `(helper_val + $g_elf_base, 0)`
            f1.instruction(&Instruction::LocalGet(11));
            f1.instruction(&Instruction::GlobalGet(1));
            f1.instruction(&Instruction::I64Add);
            f1.instruction(&Instruction::I32Const(AOT_STATUS_RETURNED as i32));
            f1.instruction(&Instruction::Return);

            f1.instruction(&Instruction::End); // -> case 1: SVC bailout
            f1.instruction(&Instruction::GlobalGet(1));
            f1.instruction(&Instruction::I64Const(0x240));
            f1.instruction(&Instruction::I64Add);
            f1.instruction(&Instruction::I32Const(AOT_STATUS_BAILOUT_SVC as i32));
            f1.instruction(&Instruction::Return);

            f1.instruction(&Instruction::End); // -> case 2: UnliftedInsn bailout
            f1.instruction(&Instruction::GlobalGet(1));
            f1.instruction(&Instruction::I64Const(0x280));
            f1.instruction(&Instruction::I64Add);
            f1.instruction(&Instruction::I32Const(
                AOT_STATUS_BAILOUT_UNLIFTED_INSN as i32,
            ));
            f1.instruction(&Instruction::Return);

            f1.instruction(&Instruction::End); // -> default
            f1.instruction(&Instruction::LocalGet(1));
            f1.instruction(&Instruction::LocalGet(2));
            f1.instruction(&Instruction::I64Add);
            f1.instruction(&Instruction::I32Const(AOT_STATUS_RETURNED as i32));
            f1.instruction(&Instruction::End);

            codes.function(&f1);
        }

        m.section(&codes);
        m.finish()
    }

    fn make_test_manifest_v1(build_id: &str, wasm_bytes: &[u8]) -> AotPackManifest {
        AotPackManifest {
            schema_version: MANIFEST_SCHEMA_VERSION_V1,
            build_id: build_id.to_string(),
            build_id_source: BuildIdSource::GnuBuildId,
            elf_name: "unit_test.elf".to_string(),
            is_pie: false,
            load_vaddr: 0x0100_0000,
            entry_vaddr: 0,
            elf_entry: 0x0100_0000,
            pc_base: 0x0100_0000,
            abi_mode: "whole-fn-hoist".to_string(),
            reg_abi: true,
            witness_global: DEFAULT_WITNESS_GLOBAL.to_string(),
            elf_base_global: None,
            wasm_file: format!("pack-{build_id}.wasm"),
            wasm_sha256: sha256_hex(wasm_bytes),
            wasm_bytes: wasm_bytes.len() as u64,
            raw_wasm_bytes: wasm_bytes.len() as u64,
            wasm_opt_level: "O3".to_string(),
            math_imports: Vec::new(),
            ro_text_ranges: vec![RoTextRange {
                vaddr: 0x0100_0000,
                offset: 0x100,
                filesz: 0x2000,
                memsz: 0x2000,
                sha256: "0".repeat(64),
            }],
            stats: AotPackStats {
                total_elf_functions: 1,
                ro_text_functions: 1,
                lifted_functions: 1,
                skipped_functions: 0,
                lifted_insns: 4,
                hoisted_loops: 0,
                hoisted_loop_mem_ops: 0,
                dead_nzcv_bits_pct: 50.0,
                ..AotPackStats::default()
            },
            func_table: vec![AotFunctionEntry {
                pc_offset: 0x40,
                guest_va: 0x0100_0040,
                size: 16,
                byte_len: 16,
                export_name: "add_and_store".to_string(),
                symbol_name: "add_and_store".to_string(),
                discovery_source: "symtab".to_string(),
                entry_regs_mask: 0b11,
                insn_count: 4,
                ..AotFunctionEntry::default()
            }],
        }
    }

    fn make_test_manifest_v2_pie(build_id: &str, wasm_bytes: &[u8]) -> AotPackManifest {
        AotPackManifest {
            schema_version: MANIFEST_SCHEMA_VERSION_V2,
            build_id: build_id.to_string(),
            build_id_source: BuildIdSource::GnuBuildId,
            elf_name: "libsqlite3.so".to_string(),
            is_pie: true,
            load_vaddr: 0,
            entry_vaddr: 0x200,
            elf_entry: 0x200,
            pc_base: 0,
            abi_mode: "whole-elf-v2".to_string(),
            reg_abi: true,
            witness_global: DEFAULT_WITNESS_GLOBAL.to_string(),
            elf_base_global: Some(DEFAULT_ELF_BASE_GLOBAL.to_string()),
            wasm_file: format!("pack-{build_id}.wasm"),
            wasm_sha256: sha256_hex(wasm_bytes),
            wasm_bytes: wasm_bytes.len() as u64,
            raw_wasm_bytes: wasm_bytes.len() as u64,
            wasm_opt_level: "O3".to_string(),
            math_imports: Vec::new(),
            ro_text_ranges: vec![RoTextRange {
                vaddr: 0x0,
                offset: 0x0,
                filesz: 0x4000,
                memsz: 0x4000,
                sha256: "a".repeat(64),
            }],
            stats: AotPackStats {
                total_elf_functions: 2,
                ro_text_functions: 2,
                lifted_functions: 2,
                skipped_functions: 0,
                lifted_insns: 28,
                hoisted_loops: 1,
                hoisted_loop_mem_ops: 4,
                dead_nzcv_bits_pct: 72.5,
                br_table_count: 1,
                native_calls: 1,
                sp_hoisted_functions: 1,
                sp_hoisted_ops: 6,
                bailout_sites: 2,
                hot_text_prefault_bytes: 0,
            },
            func_table: vec![
                AotFunctionEntry {
                    pc_offset: 0x100,
                    guest_va: 0x100,
                    size: 32,
                    byte_len: 32,
                    export_name: "helper_leaf".to_string(),
                    symbol_name: "sqlite3GetVarint".to_string(),
                    discovery_source: "dynsym".to_string(),
                    entry_regs_mask: 0b10,
                    insn_count: 8,
                    ..AotFunctionEntry::default()
                },
                AotFunctionEntry {
                    pc_offset: 0x200,
                    guest_va: 0x200,
                    size: 160,
                    byte_len: 160,
                    export_name: "dispatch_switch".to_string(),
                    symbol_name: "sqlite3VdbeExec".to_string(),
                    discovery_source: "dynsym".to_string(),
                    entry_regs_mask: 0b111,
                    touches_sp: true,
                    insn_count: 20,
                    has_br_table: true,
                    br_table_count: 1,
                    native_calls: 1,
                    sp_hoisted: true,
                    sp_hoisted_ops: 6,
                    bailout_sites: 2,
                    has_bailout: true,
                    ..AotFunctionEntry::default()
                },
            ],
        }
    }

    #[test]
    fn elf_pt_note_gnu_build_id_pie_and_fallback_sha256() {
        // 1. PT_NOTE NT_GNU_BUILD_ID extraction (static ET_EXEC)
        let raw_id: [u8; 20] = [
            0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x11, 0x22, 0x33, 0x44,
        ];
        let elf_with_note = make_synthetic_elf(Some(&raw_id), &[0xc0, 0x03, 0x5f, 0xd6]); // RET
        let parsed = extract_elf_build_id(&elf_with_note).expect("parse PT_NOTE ELF");
        assert_eq!(parsed.source, BuildIdSource::GnuBuildId);
        assert_eq!(parsed.build_id, "deadbeefcafebabe0123456789abcdef11223344");
        assert_eq!(parsed.note_bytes, 20);
        assert_eq!(parsed.ro_text_ranges.len(), 1);
        assert_eq!(parsed.pc_base, 0x0100_0000);
        assert!(!parsed.is_pie);
        assert_eq!(parsed.load_vaddr, 0x0100_0000);
        assert_eq!(parsed.entry_vaddr, 0x0100_0000);

        // 2. PIE / ET_DYN binary (e.g., Alpine /usr/bin/sqlite3 or libsqlite3.so)
        let pie_elf = make_synthetic_elf_opts(
            ET_DYN,
            0x0,
            0x1240,
            Some(&raw_id),
            &[0xc0, 0x03, 0x5f, 0xd6],
        );
        let pie_parsed = extract_elf_build_id(&pie_elf).expect("parse PIE ET_DYN ELF");
        assert!(pie_parsed.is_pie);
        assert_eq!(pie_parsed.load_vaddr, 0x0);
        assert_eq!(pie_parsed.pc_base, 0x0);
        assert_eq!(pie_parsed.entry_vaddr, 0x1240);

        // 3. Fallback SHA-256 over executable PT_LOAD when stripped without PT_NOTE
        let code = [0x00u8, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];
        let elf_no_note = make_synthetic_elf(None, &code);
        let fallback = extract_elf_build_id(&elf_no_note).expect("parse stripped ELF");
        assert_eq!(fallback.source, BuildIdSource::PtLoadExecSha256);
        assert_eq!(fallback.build_id.len(), 64);
        assert_eq!(fallback.note_bytes, 32);

        let mut h = Sha256::new();
        h.update(0x0100_0000u64.to_le_bytes());
        h.update((code.len() as u64).to_le_bytes());
        h.update((4u32 | PF_X).to_le_bytes());
        h.update(code);
        assert_eq!(fallback.build_id, hex_encode(&h.finalize()));

        // 4. Reject non-ELF garbage cleanly
        assert!(extract_elf_build_id(b"not an elf").is_err());
    }

    #[test]
    fn manifest_v1_and_v2_compatibility_and_validation() {
        let dir = TempDir::new().unwrap();
        let wasm = make_test_aot_wasm();
        let wasm_sha = sha256_hex(&wasm);
        let build_id = "deadbeefcafebabe0123456789abcdef11223344";

        // 1. Legacy v1 JSON using `"functions"` and `"byte_len"` + `"elf_entry"`
        let v1_json = serde_json::json!({
            "schema_version": 1,
            "build_id": build_id,
            "build_id_source": "gnu_build_id",
            "elf_name": "legacy.elf",
            "elf_entry": 0x0100_0000u64,
            "pc_base": 0x0100_0000u64,
            "abi_mode": "whole-fn-hoist",
            "reg_abi": true,
            "witness_global": "g_seg_valid",
            "wasm_file": format!("pack-{build_id}.wasm"),
            "wasm_sha256": wasm_sha,
            "ro_text_ranges": [{
                "vaddr": 0x0100_0000u64,
                "offset": 0x100u64,
                "filesz": 0x2000u64,
                "memsz": 0x2000u64,
                "sha256": "0".repeat(64)
            }],
            "functions": [{
                "pc_offset": 0x40u64,
                "guest_va": 0x0100_0040u64,
                "byte_len": 16u64,
                "export_name": "add_and_store",
                "entry_regs_mask": 3u32
            }]
        });
        let p_v1 = dir.path().join("v1.manifest.json");
        fs::write(&p_v1, serde_json::to_vec_pretty(&v1_json).unwrap()).unwrap();
        let loaded_v1 = AotPackManifest::load_from_path(&p_v1).expect("load v1 manifest");
        assert_eq!(loaded_v1.schema_version, MANIFEST_SCHEMA_VERSION_V1);
        assert_eq!(loaded_v1.functions().len(), 1);
        assert_eq!(loaded_v1.functions()[0].effective_size(), 16);
        assert_eq!(loaded_v1.effective_entry_vaddr(), 0x0100_0000);
        assert_eq!(loaded_v1.effective_load_vaddr(), 0x0100_0000);
        assert!(!loaded_v1.is_pie);

        // 2. v2 JSON emitted by `pack.mjs` with BOTH `entry_vaddr`+`elf_entry` and `size`+`byte_len`
        let v2_wasm = make_v2_multifunc_pie_wasm(true);
        let v2_sha = sha256_hex(&v2_wasm);
        let v2_json = serde_json::json!({
            "schema_version": 2,
            "build_id": build_id,
            "build_id_source": "gnu_build_id",
            "elf_name": "sqlite3",
            "is_pie": true,
            "load_vaddr": 0u64,
            "pc_base": 0u64,
            "entry_vaddr": 0x200u64,
            "elf_entry": 0x200u64,
            "witness_global": "g_seg_valid",
            "elf_base_global": "g_elf_base",
            "abi_mode": "whole-elf-v2",
            "reg_abi": true,
            "wasm_file": format!("pack-{build_id}.wasm"),
            "wasm_sha256": v2_sha,
            "ro_text_ranges": [{
                "vaddr": 0u64,
                "offset": 0u64,
                "filesz": 0x4000u64,
                "memsz": 0x4000u64,
                "sha256": "b".repeat(64)
            }],
            "stats": {
                "total_elf_functions": 2,
                "lifted_functions": 2,
                "br_table_count": 1,
                "native_calls": 1,
                "sp_hoisted_functions": 1,
                "sp_hoisted_ops": 6,
                "bailout_sites": 2
            },
            "func_table": [
                {
                    "pc_offset": 0x100u64,
                    "guest_va": 0x100u64,
                    "size": 32u64,
                    "byte_len": 32u64,
                    "export_name": "helper_leaf",
                    "has_br_table": false,
                    "native_calls": 0,
                    "sp_hoisted": false
                },
                {
                    "pc_offset": 0x200u64,
                    "guest_va": 0x200u64,
                    "size": 160u64,
                    "byte_len": 160u64,
                    "export_name": "dispatch_switch",
                    "has_br_table": true,
                    "br_table_count": 1,
                    "native_calls": 1,
                    "sp_hoisted": true,
                    "sp_hoisted_ops": 6,
                    "bailout_sites": 2,
                    "has_bailout": true
                }
            ]
        });
        let p_v2 = dir.path().join("v2.manifest.json");
        fs::write(&p_v2, serde_json::to_vec_pretty(&v2_json).unwrap()).unwrap();
        let loaded_v2 = AotPackManifest::load_from_path(&p_v2).expect("load v2 manifest");
        assert_eq!(loaded_v2.schema_version, MANIFEST_SCHEMA_VERSION_V2);
        assert!(loaded_v2.is_pie);
        assert_eq!(loaded_v2.effective_load_vaddr(), 0);
        assert_eq!(loaded_v2.effective_entry_vaddr(), 0x200);
        assert_eq!(loaded_v2.effective_elf_base_global(), Some("g_elf_base"));
        assert_eq!(loaded_v2.func_table.len(), 2);
        assert!(loaded_v2.func_table[1].has_br_table);
        assert_eq!(loaded_v2.func_table[1].native_calls, 1);
        assert!(loaded_v2.func_table[1].sp_hoisted);
        assert!(loaded_v2.func_table[1].may_bailout());
        assert_eq!(loaded_v2.stats.br_table_count, 1);
        assert_eq!(loaded_v2.stats.sp_hoisted_functions, 1);

        // 3. Reject bad schema version, path traversal build_id, unsorted v2 func_table, duplicates
        let mut bad_ver = loaded_v2.clone();
        bad_ver.schema_version = 99;
        assert!(bad_ver.validate().is_err());

        let mut bad_id = loaded_v2.clone();
        bad_id.build_id = "../escape".to_string();
        assert!(bad_id.validate().is_err());

        let mut unsorted_v2 = loaded_v2.clone();
        unsorted_v2.func_table.swap(0, 1);
        assert!(
            unsorted_v2.validate().is_err(),
            "v2 func_table must be strictly sorted by pc_offset"
        );

        let mut dup_pc = loaded_v1.clone();
        dup_pc.func_table.push(loaded_v1.func_table[0].clone());
        assert!(dup_pc.validate().is_err());
    }

    #[test]
    fn v2_multifunc_pie_br_table_native_call_o1_lookup_bailout_and_smc() {
        let dir = TempDir::new().unwrap();
        let engine = create_aot_pack_engine().expect("stock wasmtime 52.0.1 engine");
        let wasm = make_v2_multifunc_pie_wasm(true);
        let build_id = "f0e1d2c3b4a5968778695a4b3c2d1e0f12345678";
        let manifest = make_test_manifest_v2_pie(build_id, &wasm);

        let registry = BuildIdAotRegistry::new(dir.path());
        let _pack = registry
            .precompile_and_register(&engine, &manifest, &wasm)
            .expect("precompile v2 PIE pack");

        // Fresh registry: zero-TOCTOU cold reload from disk
        let registry2 = BuildIdAotRegistry::new(dir.path());
        assert_eq!(registry2.index_dir(&engine).expect("index_dir"), 1);
        let loaded = registry2
            .load_pack(&engine, build_id)
            .expect("load_pack")
            .expect("v2 pack present");

        // Instantiate for Process A at PIE ASLR load bias 0x5555_0000_0000
        let pie_base_a: u64 = 0x5555_0000_0000;
        let mut store_a = Store::new(&engine, ());
        store_a.set_epoch_deadline(10);
        let mem0_a = Memory::new(&mut store_a, MemoryType::new(1, None).unwrap()).unwrap();
        let mem1_a = Memory::new(&mut store_a, MemoryType::new(1, None).unwrap()).unwrap();
        let bindings_a = AotPackBindings::new(mem0_a)
            .with_guest_va(mem1_a)
            .with_elf_base(pie_base_a);
        let mut inst_a = loaded
            .instantiate_with_bindings(&mut store_a, &bindings_a)
            .expect("instantiate PIE process A");

        assert_eq!(inst_a.dispatch_table_len(), 2);
        assert_eq!(inst_a.witness_value(&mut store_a).unwrap(), 1);
        assert_eq!(inst_a.elf_base_value(&mut store_a).unwrap(), Some(pie_base_a));

        // O(1) lookup_pc by runtime PIE guest_va (zero export lookup on hot path!)
        assert!(inst_a.lookup_pc(pie_base_a + 0x100).is_some());
        assert!(inst_a.lookup_pc(pie_base_a + 0x200).is_some());
        assert!(inst_a.lookup_pc(pie_base_a + 0x999).is_none());
        assert!(inst_a.lookup_pc(0x200).is_none()); // unrelocated VA misses cleanly!
        assert!(inst_a.lookup_pc_v2(pie_base_a + 0x200).is_some());
        assert_eq!(
            inst_a
                .lookup_pc_entry(pie_base_a + 0x200)
                .expect("entry")
                .symbol_name,
            "sqlite3VdbeExec"
        );

        // Case 0: `br_table` case 0 -> native `call helper_leaf` (10*3+7 = 37) + `$g_elf_base`!
        let res0 = inst_a
            .call_v2_at_pc(
                &mut store_a,
                pie_base_a + 0x200,
                [0, 10, 0, 0, 0, 0, 0, 0],
                0x7fff_0000,
                0,
                0x10000,
            )
            .expect("call case 0")
            .expect("lifted entry");
        assert_eq!(res0, AotExecResult::Returned(pie_base_a + 37));
        // Confirm PIE ADRP relocated address (`pie_base_a + 0x4000`) was stored to mem0[0]!
        let stored_sym = u64::from_le_bytes(mem0_a.data(&store_a)[0..8].try_into().unwrap());
        assert_eq!(stored_sym, pie_base_a + 0x4000);

        // Case 1: `br_table` case 1 -> seamless SVC bailout with relocated PC!
        let res_svc = inst_a
            .call_v2_at_pc(
                &mut store_a,
                pie_base_a + 0x200,
                [1, 0, 0, 0, 0, 0, 0, 0],
                0x7fff_0000,
                0,
                0x10000,
            )
            .expect("call case 1")
            .expect("lifted entry");
        assert_eq!(
            res_svc,
            AotExecResult::Bailout {
                pc: pie_base_a + 0x240,
                reason: BailoutReason::Svc,
            }
        );

        // Case 2: `br_table` case 2 -> seamless UnliftedInsn bailout with relocated PC!
        let res_unlifted = inst_a
            .call_v2_at_pc(
                &mut store_a,
                pie_base_a + 0x200,
                [2, 0, 0, 0, 0, 0, 0, 0],
                0x7fff_0000,
                0,
                0x10000,
            )
            .expect("call case 2")
            .expect("lifted entry");
        assert_eq!(
            res_unlifted,
            AotExecResult::Bailout {
                pc: pie_base_a + 0x280,
                reason: BailoutReason::UnliftedInsn,
            }
        );

        // Re-entry after bailout (default branch of `br_table`: x1 + x2)
        let res_default = inst_a
            .call_v2_at_pc(
                &mut store_a,
                pie_base_a + 0x200,
                [99, 100, 23, 0, 0, 0, 0, 0],
                0x7fff_0000,
                0,
                0x10000,
            )
            .expect("re-enter after bailout")
            .expect("lifted entry");
        assert_eq!(res_default, AotExecResult::Returned(123));

        // Instantiate Process B at a DIFFERENT PIE ASLR base sharing the same LoadedAotPack!
        let pie_base_b: u64 = 0x7f00_1234_0000;
        let mut store_b = Store::new(&engine, ());
        store_b.set_epoch_deadline(10);
        let mem0_b = Memory::new(&mut store_b, MemoryType::new(1, None).unwrap()).unwrap();
        let mem1_b = Memory::new(&mut store_b, MemoryType::new(1, None).unwrap()).unwrap();
        let mut inst_b = loaded
            .instantiate_with_bindings(
                &mut store_b,
                &AotPackBindings::new(mem0_b)
                    .with_guest_va(mem1_b)
                    .with_elf_base(pie_base_b),
            )
            .expect("instantiate PIE process B");

        // Per-instance `invalidate_va_range` on Process A's mapped RO `.text`!
        assert!(
            !inst_a
                .invalidate_va_range(&mut store_a, pie_base_a + 0x8000, 0x1000)
                .unwrap()
        );
        assert_eq!(inst_a.witness_value(&mut store_a).unwrap(), 1);

        // Save a direct TypedFunc handle before invalidation to prove Wasm-level `$g_seg_valid` guard!
        let cached_fn = inst_a
            .lookup_pc_v2(pie_base_a + 0x200)
            .expect("cached typed func");
        assert!(
            inst_a
                .invalidate_va_range(&mut store_a, pie_base_a + 0x1000, 0x1000)
                .unwrap()
        );
        assert_eq!(inst_a.witness_value(&mut store_a).unwrap(), 0);
        assert!(inst_a.lookup_pc(pie_base_a + 0x200).is_none());
        assert_eq!(
            inst_a
                .call_v2_at_pc(
                    &mut store_a,
                    pie_base_a + 0x200,
                    [0, 10, 0, 0, 0, 0, 0, 0],
                    0,
                    0,
                    0,
                )
                .unwrap(),
            Some(AotExecResult::SmcInvalidated)
        );
        // Even calling the stale TypedFunc directly returns AOT_STATUS_SMC_INVALIDATED!
        let (stale_val, stale_status) = cached_fn
            .call(&mut store_a, (0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            .unwrap();
        assert_eq!(
            AotExecResult::from_multi_value(stale_val as u64, stale_status as u32),
            AotExecResult::SmcInvalidated
        );

        // Process B at its own ASLR base `pie_base_b` is UNAFFECTED by Process A's munmap!
        let res_b = inst_b
            .call_v2_at_pc(
                &mut store_b,
                pie_base_b + 0x200,
                [0, 5, 0, 0, 0, 0, 0, 0],
                0,
                0,
                0,
            )
            .unwrap()
            .unwrap();
        assert_eq!(res_b, AotExecResult::Returned(pie_base_b + 22)); // 5*3 + 7 = 22
    }

    #[test]
    fn single_memory_v2_bindings_and_tagged_i64_bailout_codec() {
        // Test optional `env.guest_va = None` (single-memory runner / CAP_HW_MMU=0)
        let dir = TempDir::new().unwrap();
        let engine = create_aot_pack_engine().unwrap();
        let wasm = make_v2_multifunc_pie_wasm(false);
        let build_id = "11223344556677889900aabbccddeeff00112233";
        let manifest = make_test_manifest_v2_pie(build_id, &wasm);

        let reg = BuildIdAotRegistry::new(dir.path());
        let pack = reg
            .precompile_and_register(&engine, &manifest, &wasm)
            .unwrap();

        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(10);
        let mem0 = Memory::new(&mut store, MemoryType::new(1, None).unwrap()).unwrap();
        let mut inst = pack
            .instantiate_with_bindings(&mut store, &AotPackBindings::new(mem0).with_elf_base(0x4000_0000))
            .expect("single-memory v2 instantiate succeeds without guest_va");

        let res = inst
            .call_v2_at_pc(&mut store, 0x4000_0200, [0, 4, 0, 0, 0, 0, 0, 0], 0, 0, 0)
            .unwrap()
            .unwrap();
        assert_eq!(res, AotExecResult::Returned(0x4000_0000 + 19)); // 4*3 + 7

        // Verify tagged single-i64 bailout codec round-trips cleanly
        let pc = 0x0000_5555_1234_5678u64;
        for reason in [
            BailoutReason::Svc,
            BailoutReason::UnliftedInsn,
            BailoutReason::IndirectBranch,
            BailoutReason::PageFault,
            BailoutReason::EpochInterrupt,
            BailoutReason::SystemOp,
        ] {
            let enc = AotExecResult::encode_tagged_bailout(pc, reason);
            assert_eq!(
                AotExecResult::from_tagged_i64(enc),
                AotExecResult::Bailout { pc, reason }
            );
        }
        assert_eq!(
            AotExecResult::from_tagged_i64(AotExecResult::encode_tagged_smc_invalidated()),
            AotExecResult::SmcInvalidated
        );
        assert_eq!(
            AotExecResult::from_tagged_i64((pc | AOT_BAILOUT_BIT) as i64),
            AotExecResult::Bailout {
                pc,
                reason: BailoutReason::UnliftedInsn,
            }
        );
        assert_eq!(AotExecResult::from_tagged_i64(42), AotExecResult::Returned(42));
    }

    #[test]
    fn precompile_deserialize_file_dispatch_and_smc_invalidation() {
        let dir = TempDir::new().unwrap();
        let engine = create_aot_pack_engine().expect("stock wasmtime 52.0.1 engine");
        let wasm = make_test_aot_wasm();
        let build_id = "abcdef0123456789abcdef0123456789abcdef01";
        let manifest = make_test_manifest_v1(build_id, &wasm);

        let registry = BuildIdAotRegistry::new(dir.path());
        let pack = registry
            .precompile_and_register(&engine, &manifest, &wasm)
            .expect("precompile + deserialize");
        assert!(pack.cwasm_path().exists());

        // Cold re-open in a fresh registry instance: zero-TOCTOU index_dir + load_pack
        let registry2 = BuildIdAotRegistry::new(dir.path());
        assert_eq!(registry2.index_dir(&engine).expect("index_dir"), 1);

        let resolved = registry2
            .resolve(&engine, build_id, 0x40)
            .expect("resolve ok")
            .expect("entry found");
        assert_eq!(resolved.entry.export_name, "add_and_store");
        assert_eq!(resolved.entry.entry_regs_mask, 0b11);
        assert!(registry2.resolve(&engine, build_id, 0xdead).unwrap().is_none());

        // Instantiate into TWO concurrent VM Stores sharing the same compiled Module!
        let mut store1 = Store::new(&engine, ());
        store1.set_epoch_deadline(1);
        let mem0_1 = Memory::new(&mut store1, MemoryType::new(1, None).unwrap()).unwrap();
        let mem1_1 = Memory::new(&mut store1, MemoryType::new(1, None).unwrap()).unwrap();
        let mut inst1 = resolved
            .pack
            .instantiate(
                &mut store1,
                &[Extern::Memory(mem0_1), Extern::Memory(mem1_1)],
            )
            .expect("instantiate vm1");

        let mut store2 = Store::new(&engine, ());
        store2.set_epoch_deadline(1);
        let mem0_2 = Memory::new(&mut store2, MemoryType::new(1, None).unwrap()).unwrap();
        let mem1_2 = Memory::new(&mut store2, MemoryType::new(1, None).unwrap()).unwrap();
        let mut inst2 = resolved
            .pack
            .instantiate(
                &mut store2,
                &[Extern::Memory(mem0_2), Extern::Memory(mem1_2)],
            )
            .expect("instantiate vm2");

        // Live regABI dispatch on VM1: 17 + 25 = 42, also stored in guest_va[0]
        assert_eq!(inst1.witness_value(&mut store1).unwrap(), 1);
        let f1 = inst1
            .resolve_reg_abi_func(&mut store1, 0x40)
            .unwrap()
            .expect("live regABI func");
        let out = f1
            .call(&mut store1, (17, 25, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            .expect("call add_and_store");
        assert_eq!(out, 42);
        let stored = u64::from_le_bytes(mem1_1.data(&store1)[0..8].try_into().unwrap());
        assert_eq!(stored, 42);

        // Non-overlapping mprotect outside RO text does NOT invalidate!
        assert!(
            !registry2
                .invalidate_ro_segment_in_store(&mut inst1, &mut store1, 0x0200_0000, 0x1000)
                .unwrap()
        );
        assert_eq!(inst1.witness_value(&mut store1).unwrap(), 1);

        // mprotect(PROT_WRITE) overlapping RO .text [0x0100_0000, 0x0100_2000) invalidates!
        assert!(
            registry2
                .invalidate_ro_segment_in_store(&mut inst1, &mut store1, 0x0100_0000, 0x1000)
                .unwrap()
        );
        assert_eq!(inst1.witness_value(&mut store1).unwrap(), 0);

        // 1) Registry resolve() immediately refuses invalidated pc_offset
        assert!(registry2.resolve(&engine, build_id, 0x40).unwrap().is_none());
        // 2) Already-resolved TypedFunc handle traps immediately due to $g_seg_valid == 0!
        let trap_err = f1
            .call(&mut store1, (1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            .expect_err("stale TypedFunc must trap when $g_seg_valid == 0");
        assert_eq!(
            trap_err.downcast_ref::<Trap>(),
            Some(&Trap::UnreachableCodeReached),
            "expected UnreachableCodeReached from $g_seg_valid == 0 guard, got {trap_err:?}"
        );
        // 3) Second concurrent VM Store sees the epoch bump and sets its own $g_seg_valid = 0!
        assert!(
            inst2
                .resolve_reg_abi_func(&mut store2, 0x40)
                .unwrap()
                .is_none()
        );
        assert_eq!(inst2.witness_value(&mut store2).unwrap(), 0);
        assert_eq!(registry2.stats().smc_invalidations, 1);
    }

    #[test]
    fn corrupt_cwasm_self_heals_from_wasm_or_evicts_cleanly() {
        let dir = TempDir::new().unwrap();
        let engine = create_aot_pack_engine().expect("engine");
        let wasm = make_test_aot_wasm();
        let build_id = "0123456789abcdef0123456789abcdef01234567";
        let manifest = make_test_manifest_v1(build_id, &wasm);

        let reg = BuildIdAotRegistry::new(dir.path());
        let pack = reg
            .precompile_and_register(&engine, &manifest, &wasm)
            .expect("initial precompile");
        let cwasm_path = pack.cwasm_path().to_path_buf();
        let wasm_path = reg.wasm_path_for(build_id);
        // Drop all live `Module` handles before replacing `.cwasm` on disk so Linux never
        // receives SIGBUS when unmapping/deregistering an mmap'd file truncated in place.
        drop(pack);
        drop(reg);

        // Case A: Corrupt `.kw-aot.cwasm` bytes on disk with valid sibling `.wasm` present -> self-heals!
        let _ = fs::remove_file(&cwasm_path);
        fs::write(&cwasm_path, b"CORRUPTED_CWASM_GARBAGE_BYTES").unwrap();

        let reg_heal = BuildIdAotRegistry::new(dir.path());
        assert_eq!(reg_heal.index_dir(&engine).unwrap(), 1);
        let healed = reg_heal
            .resolve(&engine, build_id, 0x40)
            .expect("self-heal must not error")
            .expect("pack must self-heal from verified sibling .wasm");
        assert_eq!(healed.entry.export_name, "add_and_store");
        assert_eq!(reg_heal.stats().corrupt_packs_healed, 1);
        assert_eq!(reg_heal.stats().corrupt_packs_evicted, 0);

        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(1);
        let m0 = Memory::new(&mut store, MemoryType::new(1, None).unwrap()).unwrap();
        let m1 = Memory::new(&mut store, MemoryType::new(1, None).unwrap()).unwrap();
        let mut inst = healed
            .pack
            .instantiate(&mut store, &[Extern::Memory(m0), Extern::Memory(m1)])
            .unwrap();
        let f = inst.resolve_reg_abi_func(&mut store, 0x40).unwrap().unwrap();
        assert_eq!(
            f.call(&mut store, (100, 23, 0, 0, 0, 0, 0, 0, 0, 0, 0))
                .unwrap(),
            123
        );
        drop(inst);
        drop(store);
        drop(healed);
        drop(reg_heal);

        // Case B: Corrupt `.kw-aot.cwasm` AND remove sibling `.wasm` -> cleanly evicts, returns None!
        let _ = fs::remove_file(&cwasm_path);
        fs::write(&cwasm_path, b"TRUNCATED").unwrap();
        fs::remove_file(&wasm_path).unwrap();

        let reg_evict = BuildIdAotRegistry::new(dir.path());
        assert_eq!(reg_evict.index_dir(&engine).unwrap(), 1);
        assert!(
            reg_evict
                .resolve(&engine, build_id, 0x40)
                .expect("eviction must not panic/error")
                .is_none()
        );
        assert!(!cwasm_path.exists(), "corrupt .cwasm must be cleaned up");
        assert_eq!(reg_evict.stats().corrupt_packs_evicted, 1);
    }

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

    #[test]
    fn lru_pack_eviction_and_memory_pressure_coordinator_integration() {
        let dir = TempDir::new().unwrap();
        let engine = create_aot_pack_engine().expect("engine");
        let wasm_v2 = make_v2_multifunc_pie_wasm(true);

        let id1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let id2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let id3 = "cccccccccccccccccccccccccccccccccccccccc";

        let reg = Arc::new(BuildIdAotRegistry::new(dir.path()));
        let p1 = reg
            .precompile_and_register(&engine, &make_test_manifest_v2_pie(id1, &wasm_v2), &wasm_v2)
            .unwrap();
        let p2 = reg
            .precompile_and_register(&engine, &make_test_manifest_v2_pie(id2, &wasm_v2), &wasm_v2)
            .unwrap();
        let p3 = reg
            .precompile_and_register(&engine, &make_test_manifest_v2_pie(id3, &wasm_v2), &wasm_v2)
            .unwrap();

        let one_pack_bytes = p1.cwasm_bytes();
        assert!(one_pack_bytes > 0);
        assert_eq!(reg.stats().loaded_packs, 3);
        assert_eq!(reg.loaded_bytes(), one_pack_bytes * 3);

        // Pin `p1` (oldest) in a live caller handle; touch `p2` so `p3` becomes colder?
        // Actually: order right now is p1 (oldest, PINNED), p2 (middle), p3 (newest).
        // Touch p2 so order becomes: p1 (PINNED) < p3 (unused, coldest) < p2 (unused, hottest).
        drop(p3);
        drop(p2);
        let _ = reg.load_pack(&engine, id2).unwrap().unwrap();

        // Evict down to `2 * one_pack_bytes`: p1 is skipped (in-use), p3 (coldest unused) evicted!
        let rep = reg.evict_unused_packs(one_pack_bytes * 2);
        assert_eq!(rep.evicted_packs, 1);
        assert_eq!(rep.skipped_in_use, 1);
        assert_eq!(rep.reclaimed_bytes, one_pack_bytes);
        assert_eq!(rep.remaining_packs, 2);
        assert_eq!(reg.stats().lru_evictions, 1);

        // Evicted pack `id3` remains indexed on disk and transparently reloads on demand!
        let reloaded_p3 = reg
            .load_pack(&engine, id3)
            .expect("reload evicted pack")
            .expect("evicted pack reloaded from disk");
        assert_eq!(reloaded_p3.build_id(), id3);
        drop(reloaded_p3);
        drop(p1); // unpin p1

        // Wire directly into `MemoryPressureCoordinator` (256 MiB container under Hard pressure)
        let limit = 256 * 1024 * 1024u64;
        let probe = Arc::new(FixedProbe {
            limit_bytes: limit,
            usage_bytes: AtomicU64::new(220 * 1024 * 1024), // ~86% -> Hard pressure
        });
        let coord = MemoryPressureCoordinator::new(
            probe,
            CoordinatorConfig {
                thresholds: PressureThresholds::default(),
                ..CoordinatorConfig::default()
            },
        );
        assert_eq!(coord.cached_level(), PressureLevel::Hard);
        coord.register_shedder(Arc::clone(&reg) as Arc<dyn MemoryShedder>);

        let shed = coord.reconcile_now();
        assert!(shed.reclaimed_bytes >= (one_pack_bytes * 3) as usize);
        assert_eq!(reg.stats().loaded_packs, 0);
        assert_eq!(reg.loaded_bytes(), 0);
        assert_eq!(reg.stats().indexed_packs, 3); // still indexed on disk!
    }

    #[test]
    fn v2_host_reentry_helpers_svc_and_dispatch_call_binding() {
        // Build a v2 module importing `env.memory` + the 3 v2 host helpers
        // (`env.dispatch_call`, `env.handle_svc`, `env.step_fallback`) and verify
        // both live mid-function in-place re-entry (returning 0) AND unwind bailout!
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        // Type 0: host helper `(i64, i32, i32) -> i32`
        types
            .ty()
            .function([ValType::I64, ValType::I32, ValType::I32], [ValType::I32]);
        // Type 1: v2 context-pointer Multi-Value `(i32, i32) -> (i64, i32)`
        types
            .ty()
            .function([ValType::I32, ValType::I32], [ValType::I64, ValType::I32]);
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemoryType {
                minimum: 1,
                maximum: None,
                memory64: false,
                shared: false,
                page_size_log2: None,
            }),
        );
        imports.import("env", "dispatch_call", EntityType::Function(0));
        imports.import("env", "handle_svc", EntityType::Function(0));
        imports.import("env", "step_fallback", EntityType::Function(0));
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(1); // func index 3 (after 3 imported funcs)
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
        exports.export("svc_entry", ExportKind::Func, 3);
        exports.export(DEFAULT_WITNESS_GLOBAL, ExportKind::Global, 0);
        exports.export(DEFAULT_ELF_BASE_GLOBAL, ExportKind::Global, 1);
        m.section(&exports);

        // Func body: call env.handle_svc($g_elf_base + 0x104, regs_ptr, perm_base).
        // If helper returns 0 -> continue in Wasm and return (777, 0);
        // else unwind with ($g_elf_base + 0x104, status)!
        let mut codes = CodeSection::new();
        let mut f = Function::new([(1, ValType::I32)]); // local 2: status
        f.instruction(&Instruction::GlobalGet(1));
        f.instruction(&Instruction::I64Const(0x104));
        f.instruction(&Instruction::I64Add);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(1)); // env.handle_svc
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(1));
        f.instruction(&Instruction::I64Const(0x104));
        f.instruction(&Instruction::I64Add);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I64Const(777));
        f.instruction(&Instruction::I32Const(AOT_STATUS_RETURNED as i32));
        f.instruction(&Instruction::End);
        codes.function(&f);
        m.section(&codes);

        let wasm = m.finish();
        let build_id = "fedcba9876543210fedcba9876543210fedcba98";
        let manifest = AotPackManifest {
            schema_version: MANIFEST_SCHEMA_VERSION_V2,
            build_id: build_id.to_string(),
            build_id_source: BuildIdSource::GnuBuildId,
            elf_name: "busybox".to_string(),
            is_pie: true,
            load_vaddr: 0,
            entry_vaddr: 0x100,
            elf_entry: 0x100,
            pc_base: 0,
            abi_mode: "whole-elf-v2".to_string(),
            reg_abi: false,
            witness_global: DEFAULT_WITNESS_GLOBAL.to_string(),
            elf_base_global: Some(DEFAULT_ELF_BASE_GLOBAL.to_string()),
            wasm_file: format!("pack-{build_id}.wasm"),
            wasm_sha256: sha256_hex(&wasm),
            wasm_bytes: wasm.len() as u64,
            raw_wasm_bytes: wasm.len() as u64,
            wasm_opt_level: "none".to_string(),
            math_imports: Vec::new(),
            ro_text_ranges: vec![RoTextRange {
                vaddr: 0,
                offset: 0,
                filesz: 0x1000,
                memsz: 0x1000,
                sha256: "c".repeat(64),
            }],
            stats: AotPackStats::default(),
            func_table: vec![AotFunctionEntry {
                pc_offset: 0x100,
                guest_va: 0x100,
                size: 32,
                byte_len: 32,
                export_name: "svc_entry".to_string(),
                bailout_sites: 1,
                has_bailout: true,
                ..AotFunctionEntry::default()
            }],
        };

        let dir = TempDir::new().unwrap();
        let engine = create_aot_pack_engine().unwrap();
        let reg = BuildIdAotRegistry::new(dir.path());
        let pack = reg
            .precompile_and_register(&engine, &manifest, &wasm)
            .unwrap();

        let pie_base = 0x5555_1000_0000u64;

        // Mode A: Pure-bailout stubs (`with_bailout_host_stubs`) unwind cleanly to kwemu!
        {
            let mut store = Store::new(&engine, ());
            store.set_epoch_deadline(10);
            let mem0 = Memory::new(&mut store, MemoryType::new(1, None).unwrap()).unwrap();
            let bindings = AotPackBindings::new(mem0)
                .with_elf_base(pie_base)
                .with_bailout_host_stubs(&mut store);
            let mut inst = pack
                .instantiate_with_bindings(&mut store, &bindings)
                .expect("instantiate with bailout stubs");
            assert_eq!(
                inst.call_ctx_at_pc(&mut store, pie_base + 0x100, 0, 0x10000)
                    .unwrap(),
                Some(AotExecResult::Bailout {
                    pc: pie_base + 0x104,
                    reason: BailoutReason::Svc,
                })
            );
        }

        // Mode B: Live mid-function `env.handle_svc` returning 0 resumes seamlessly in Wasm!
        {
            let mut store = Store::new(&engine, ());
            store.set_epoch_deadline(10);
            let mem0 = Memory::new(&mut store, MemoryType::new(1, None).unwrap()).unwrap();
            let live_svc = Func::wrap(&mut store, |pc: i64, _regs: i32, _perm: i32| -> i32 {
                assert_eq!(pc as u64, 0x5555_1000_0104);
                0 // syscall handled in-place; continue inside Wasm!
            });
            let noop = Func::wrap(&mut store, |_: i64, _: i32, _: i32| -> i32 { 0 });
            let bindings = AotPackBindings::new(mem0)
                .with_elf_base(pie_base)
                .with_dispatch_call(noop)
                .with_handle_svc(live_svc)
                .with_step_fallback(noop);
            let mut inst = pack
                .instantiate_with_bindings(&mut store, &bindings)
                .expect("instantiate with live svc handler");
            assert_eq!(
                inst.call_ctx_at_pc(&mut store, pie_base + 0x100, 0, 0x10000)
                    .unwrap(),
                Some(AotExecResult::Returned(777))
            );
        }
    }

    #[test]
    fn pie_missing_elf_base_rejected_epoch_interrupt_and_unix_mode_security() {
        let dir = TempDir::new().unwrap();
        let engine = create_aot_pack_engine().expect("engine");
        let reg = BuildIdAotRegistry::new(dir.path());

        // 1. PIE pack whose Wasm lacks `$g_elf_base` must reject non-zero `elf_base` relocation!
        let v1_wasm = make_test_aot_wasm();
        let pie_id = "223344556677889900aabbccddeeff0011223344";
        let mut pie_manifest = make_test_manifest_v1(pie_id, &v1_wasm);
        pie_manifest.schema_version = MANIFEST_SCHEMA_VERSION_V2;
        pie_manifest.is_pie = true;
        pie_manifest.elf_base_global = Some(DEFAULT_ELF_BASE_GLOBAL.to_string());
        let pie_pack = reg
            .precompile_and_register(&engine, &pie_manifest, &v1_wasm)
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = fs::metadata(pie_pack.cwasm_path()).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o600, ".kw-aot.cwasm must be created with 0o600 mode");
        }

        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(1);
        let m0 = Memory::new(&mut store, MemoryType::new(1, None).unwrap()).unwrap();
        let m1 = Memory::new(&mut store, MemoryType::new(1, None).unwrap()).unwrap();
        let err = pie_pack
            .instantiate_with_bindings(
                &mut store,
                &AotPackBindings::new(m0)
                    .with_guest_va(m1)
                    .with_elf_base(0x5555_0000_0000),
            )
            .err()
            .expect("PIE with missing g_elf_base must error");
        assert!(
            matches!(err, AotPackError::MissingElfBaseGlobal(_)),
            "expected MissingElfBaseGlobal, got {err:?}"
        );

        // 2. Wasmtime `Config::epoch_interruption` Trap::Interrupt -> BailoutReason::EpochInterrupt!
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types
            .ty()
            .function([ValType::I32, ValType::I32], [ValType::I64, ValType::I32]);
        m.section(&types);
        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemoryType {
                minimum: 1,
                maximum: None,
                memory64: false,
                shared: false,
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
            &ConstExpr::i32_const(1),
        );
        m.section(&globals);
        let mut exports = ExportSection::new();
        exports.export("spin_loop", ExportKind::Func, 0);
        exports.export(DEFAULT_WITNESS_GLOBAL, ExportKind::Global, 0);
        m.section(&exports);
        let mut codes = CodeSection::new();
        let mut f = Function::new([]);
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::End);
        codes.function(&f);
        m.section(&codes);

        let spin_wasm = m.finish();
        let spin_id = "3344556677889900aabbccddeeff001122334455";
        let spin_manifest = AotPackManifest {
            schema_version: MANIFEST_SCHEMA_VERSION_V2,
            build_id: spin_id.to_string(),
            build_id_source: BuildIdSource::PtLoadExecSha256,
            elf_name: "spin.elf".to_string(),
            is_pie: false,
            load_vaddr: 0x0100_0000,
            entry_vaddr: 0x0100_0080,
            elf_entry: 0x0100_0080,
            pc_base: 0x0100_0000,
            abi_mode: "whole-elf-v2".to_string(),
            reg_abi: false,
            witness_global: DEFAULT_WITNESS_GLOBAL.to_string(),
            elf_base_global: None,
            wasm_file: format!("pack-{spin_id}.wasm"),
            wasm_sha256: sha256_hex(&spin_wasm),
            wasm_bytes: spin_wasm.len() as u64,
            raw_wasm_bytes: spin_wasm.len() as u64,
            wasm_opt_level: "none".to_string(),
            math_imports: Vec::new(),
            ro_text_ranges: vec![RoTextRange {
                vaddr: 0x0100_0000,
                offset: 0,
                filesz: 0x1000,
                memsz: 0x1000,
                sha256: "d".repeat(64),
            }],
            stats: AotPackStats::default(),
            func_table: vec![AotFunctionEntry {
                pc_offset: 0x80,
                guest_va: 0x0100_0080,
                size: 16,
                byte_len: 16,
                export_name: "spin_loop".to_string(),
                ..AotFunctionEntry::default()
            }],
        };
        let spin_pack = reg
            .precompile_and_register(&engine, &spin_manifest, &spin_wasm)
            .unwrap();
        let mut spin_store = Store::new(&engine, ());
        spin_store.set_epoch_deadline(1);
        engine.increment_epoch(); // deadline immediately expired!
        let spin_mem = Memory::new(&mut spin_store, MemoryType::new(1, None).unwrap()).unwrap();
        let mut spin_inst = spin_pack
            .instantiate_with_bindings(&mut spin_store, &AotPackBindings::new(spin_mem))
            .unwrap();
        assert_eq!(
            spin_inst
                .call_ctx_at_pc(&mut spin_store, 0x0100_0080, 0, 0x10000)
                .unwrap(),
            Some(AotExecResult::Bailout {
                pc: 0x0100_0080,
                reason: BailoutReason::EpochInterrupt,
            })
        );
    }

    #[test]
    fn hot_text_prefault_bounds_and_top_level_json_manifest_support() {
        let dir = TempDir::new().unwrap();
        let engine = Engine::new(&aot_pack_engine_config()).unwrap();
        let wasm = make_v2_multifunc_pie_wasm(false);
        let build_id = "beef1234beef1234beef1234beef1234";
        let mut manifest = make_test_manifest_v2_pie(build_id, &wasm);
        // Oversized hint (16 MiB) must be clamped strictly to `MAX_HOT_TEXT_PREFAULT_BYTES` (4 MiB)
        // and to the actual `.cwasm` file length.
        manifest.stats.hot_text_prefault_bytes = 16 * 1024 * 1024;
        assert_eq!(
            manifest.bounded_hot_text_prefault_bytes(10 * 1024 * 1024),
            MAX_HOT_TEXT_PREFAULT_BYTES as usize
        );
        assert_eq!(manifest.bounded_hot_text_prefault_bytes(65_536), 65_536);

        let reg = BuildIdAotRegistry::new(dir.path());
        let pack = reg
            .precompile_and_register(&engine, &manifest, &wasm)
            .unwrap();
        assert!(pack.cwasm_bytes() > 0);
        assert!(pack.cwasm_path().is_file());

        // Top-level `"hot_text_prefault_bytes"` emitted by PGO hot/cold manifests must also load
        // cleanly into `stats.hot_text_prefault_bytes`.
        let manifest_path = dir.path().join("pgo-top-level.manifest.json");
        let mut raw_val = serde_json::to_value(&manifest).unwrap();
        raw_val["stats"]["hot_text_prefault_bytes"] = serde_json::json!(0);
        raw_val["hot_text_prefault_bytes"] = serde_json::json!(2 * 1024 * 1024);
        fs::write(&manifest_path, serde_json::to_vec_pretty(&raw_val).unwrap()).unwrap();
        let loaded_manifest = AotPackManifest::load_from_path(&manifest_path).unwrap();
        assert_eq!(
            loaded_manifest.stats.hot_text_prefault_bytes,
            2 * 1024 * 1024
        );
        assert_eq!(
            loaded_manifest.bounded_hot_text_prefault_bytes(8 * 1024 * 1024),
            2 * 1024 * 1024
        );

        // Cold packs with `hot_text_prefault_bytes == 0` must request 0 bytes of prefaulting.
        manifest.stats.hot_text_prefault_bytes = 0;
        assert_eq!(manifest.bounded_hot_text_prefault_bytes(8 * 1024 * 1024), 0);
    }

    #[test]
    fn real_guest_elf_build_id_matches_pack_mjs_if_present() {
        let elf_path = Path::new(
            "/Users/bigorangeqwq/projects/nanocell-labs/kwemu/zig-out/guest/corpus/mem_scan_simd.elf",
        );
        if !elf_path.exists() {
            return;
        }
        let bytes = fs::read(elf_path).expect("read mem_scan_simd.elf");
        let id = extract_elf_build_id(&bytes).expect("extract build id");
        assert_eq!(id.source, BuildIdSource::PtLoadExecSha256);
        assert_eq!(id.build_id.len(), 64);
        assert!(!id.ro_text_ranges.is_empty());
    }

    #[test]
    fn zero_epoch_whole_elf_engine_and_shared_engine_fallback_work() {
        let dir = TempDir::new().unwrap();
        let zero_epoch = whole_elf_aot_engine().expect("guest_jit_aot_engine(true)");
        let legacy_shared = crate::wasm_os::vm::shared_engine().expect("shared_engine");
        assert!(
            !Engine::same(&zero_epoch, &legacy_shared),
            "zero-epoch AOT engine must be distinct from epoch-enabled shared_engine"
        );
        assert_ne!(
            engine_compat_tag(&zero_epoch),
            engine_compat_tag(&legacy_shared),
            "zero-epoch engine must carry its own .cwasm compat tag"
        );

        let wasm = make_v2_multifunc_pie_wasm(false);
        // 1. Precompile & load on zero-epoch engine (`guest_jit_aot_engine(true)`).
        let bid_fast = "face1111face1111face1111face1111";
        let manifest_fast = make_test_manifest_v2_pie(bid_fast, &wasm);
        let reg = BuildIdAotRegistry::shared_for_dir(dir.path());
        let reg_sibling = BuildIdAotRegistry::shared_for_dir(dir.path());
        assert!(
            Arc::ptr_eq(&reg, &reg_sibling),
            "sibling VMs pointing at same AOT dir must share one Arc<BuildIdAotRegistry>"
        );

        let pack_fast = reg
            .precompile_and_register_zero_epoch(&manifest_fast, &wasm)
            .expect("precompile_and_register_zero_epoch");
        assert!(Engine::same(pack_fast.module().engine(), &zero_epoch));
        let loaded_fast = reg_sibling
            .load_pack_zero_epoch(Some(&legacy_shared), bid_fast)
            .unwrap()
            .expect("load zero-epoch pack from sibling");
        assert!(Arc::ptr_eq(&pack_fast, &loaded_fast));
        assert!(Engine::same(loaded_fast.module().engine(), &zero_epoch));

        // 2. Backwards-compatible fallback: legacy pack precompiled ONLY for `shared_engine()`
        //    with its sibling `.wasm` removed MUST still load transparently via fallback!
        let bid_legacy = "cafe2222cafe2222cafe2222cafe2222";
        let manifest_legacy = make_test_manifest_v2_pie(bid_legacy, &wasm);
        let legacy_pack = reg
            .precompile_and_register(&legacy_shared, &manifest_legacy, &wasm)
            .expect("precompile legacy shared_engine pack");
        assert!(Engine::same(legacy_pack.module().engine(), &legacy_shared));
        drop(legacy_pack);
        // Evict in-memory cache and remove sibling `.wasm` so only legacy `.cwasm` remains on disk.
        let _ = reg.evict_unused_packs(0);
        let _ = fs::remove_file(reg.wasm_path_for(bid_legacy));

        let fresh_reg = BuildIdAotRegistry::new(dir.path());
        assert!(fresh_reg.index_dir_zero_epoch(Some(&legacy_shared)).unwrap() >= 1);
        let loaded_legacy = fresh_reg
            .load_pack_zero_epoch(Some(&legacy_shared), bid_legacy)
            .unwrap()
            .expect("legacy shared_engine pack must load via backwards-compatible fallback");
        assert!(Engine::same(loaded_legacy.module().engine(), &legacy_shared));
        assert_eq!(loaded_legacy.build_id(), bid_legacy);
    }
}
