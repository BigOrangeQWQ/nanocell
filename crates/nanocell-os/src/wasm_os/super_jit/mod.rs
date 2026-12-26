// SPDX-License-Identifier: MIT
// Copyright (C) 2026 nanocell-labs
//! Super-Module AOT `DiskJitCache` Engine for `nanocell-os`.
//!
//! Merges `N` relocatable `kwemu` guest JIT `.wasm` micro-modules into a single
//! unified Super-Module `.wasm` and persists it as a zero-copy mmap-backed
//! `.super.cwasm` + `.super.json` pair on disk:
//! - Preserves `nanocell-os`'s **`SharedMemory` (`shared: true`)** `env.memory`
//!   (mem 0), optional **`env.guest_va`** (mem 1), and optional **`env.table`**
//!   (table 0) in a single unified `VMContext`.
//! - Deduplicates the type section (Type 0 = kwemu entry `(i64, i64, i64, i64) -> i64`)
//!   and enforces `nanocell-os` sandbox validation on every input micro-module.
//! - Orders modules via iterative **Tarjan SCC + weighted Pettis-Hansen hot-chain
//!   PGO clustering** to maximize L1i locality and fall-throughs.
//! - Rewires resolved constant-PC inter-module `chainOut` (`tailCallSlot`) exits
//!   from `return_call_indirect` into guarded direct Wasm `return_call`, protected
//!   by per-module SMC-safe mutable globals `$g_tidx_j` (exports `f0..f{N-1}`,
//!   `g0..g{N-1}`, initialized to `0`, bound on slot install, reset to `0` on
//!   `clear_slot` / slot overwrite).
//! - Remaps and preserves Wasm 3.0 `metadata.code.branch_hint` custom sections
//!   with exact byte offsets across ULEB128 growth and direct-call insertion.
//! - Loads persisted `.super.cwasm` packs via zero-copy `Module::deserialize_file`,
//!   instantiates ONCE per `Store` (sync `Instance::new` or fiber-safe async
//!   `Instance::new_async`), and coalesces Tier-1 hot blocks asynchronously in a
//!   non-blocking background [`SuperJitBuilder`] worker thread.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::hash::Hash;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::wasm_os::mem_pressure::{
    ContainerMemoryTier, MemoryPressureCoordinator, PressureLevel, STAGE_HOST_CACHES, ShedderId,
    global_memory_coordinator,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasm_encoder::reencode::{self, Reencode};
use wasm_encoder::{
    BlockType, BranchHint as EncBranchHint, BranchHints, CodeSection, ConstExpr, CustomSection,
    EntityType, ExportKind, ExportSection, Function, FunctionSection, GlobalSection, GlobalType,
    ImportSection, Instruction, MemArg, MemArgTarget as EncMemArgTarget, MemoryType,
    Module as EncModule, Section, TableType, TypeSection, ValType,
};
use wasmparser::{
    CompositeInnerType, ExternalKind, KnownCustom, MemArgTarget as ParseMemArgTarget, Operator,
    Parser, Payload, TypeRef,
};
use wasmtime::error::Context;
use wasmtime::{
    AsContextMut, Engine, Extern, Func, Global, Instance, Memory, Module, Ref, Result,
    SharedMemory, Table, Val, bail, format_err,
};

// `kwemu` JIT core locals & exit result codes (`src/emu/jitcore.zig`).
const L_NPC: u32 = 4;
const L_CODE: u32 = 5;
const CODE_DONE: u64 = 64;
const CODE_DONE_SIDE: u64 = 65;
const CODE_DONE_STOP: u64 = 66;
const CODE_SYSCALL: u64 = 67;
const CODE_RETRY: u64 = 68;
const CODE_CHAIN: u64 = 69;
const CODE_V2_XFER: u64 = 70;
const CODE_SIDE: u64 = 128;

/// Schema version for on-disk `.super.json` manifests.
pub const SUPER_JIT_MANIFEST_VERSION: u32 = 1;

/// Custom section name for `kwemu` fragment-to-function provenance metadata.
pub const KWEMU_FN_SECTION_NAME: &str = "kwemu.fn";
/// Magic header bytes inside `"kwemu.fn"` custom section payload.
pub const KWEMU_FN_MAGIC: [u8; 4] = *b"KWFN";
/// Wire format version for `"kwemu.fn"` custom section payload.
pub const KWEMU_FN_VERSION: u8 = 1;
const KWEMU_FN_HEADER_LEN: usize = 32;

/// Fragment metadata flag: complete standalone guest function.
pub const FN_FLAG_COMPLETE: u8 = 1 << 0;
/// Fragment metadata flag: partial fragment of a guest function (`fn_entry_pc`).
pub const FN_FLAG_FRAGMENT: u8 = 1 << 1;
/// Fragment metadata flag: cold fragment eligible for outlining outside hot core.
pub const FN_FLAG_COLD_OUTLINE: u8 = 1 << 2;
/// Fragment metadata flag: read-only sealed `.text` provenance.
pub const FN_FLAG_RO_SEALED: u8 = 1 << 3;

/// Default maximum summed Wasm code bytes in one stitched function (48 KiB).
pub const DEFAULT_MAX_MERGED_FN_BYTES: usize = 48 * 1024;
/// Default maximum summed guest instructions in one stitched function.
pub const DEFAULT_MAX_MERGED_FN_INSNS: u32 = 1000;
/// Default maximum fragments stitched into one unified function.
pub const DEFAULT_MAX_FRAGMENTS_PER_FN: usize = 32;

/// Maximum accepted size of a single input JIT micro-module (matches `jit.rs`).
pub const MAX_SUPER_INPUT_MODULE_BYTES: usize = 64 * 1024;
/// Maximum defined functions in a single input JIT micro-module (matches `jit.rs`).
pub const MAX_SUPER_INPUT_FUNCTIONS: u32 = 256;
/// Maximum accepted size of a seeded offline Whole-ELF AOT Wasm module (16 MiB).
pub const MAX_SUPER_AOT_MODULE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum defined functions in a seeded offline Whole-ELF AOT Wasm module.
pub const MAX_SUPER_AOT_FUNCTIONS: u32 = 65536;
/// Default minimum unique hot blocks before background coalescing triggers a build.
pub const DEFAULT_MIN_COALESCE_BLOCKS: usize = 16;
/// Default maximum unique blocks merged into a single background Super-Module pack.
pub const DEFAULT_MAX_COALESCE_BLOCKS: usize = 512;
/// Default coalescing window after reaching `min_blocks` to absorb compilation bursts.
pub const DEFAULT_COALESCE_WINDOW_MS: u64 = 250;
/// Default maximum persisted `.super.{cwasm,json}` packs retained per `(compat_tag, caps)`.
pub const DEFAULT_MAX_PACKS_PER_KEY: usize = 4;

/// Strict Super-JIT cache budget for a given [`ContainerMemoryTier`]
/// (`16 MiB` on `Tiny256`, `32 MiB` on `Tight512`, `64 MiB` on `Medium`, `128 MiB` on `Large`).
#[inline]
pub const fn super_cache_budget_bytes_for_tier(tier: ContainerMemoryTier) -> usize {
    tier.jit_module_cache_budget_bytes()
}

const SUPER_CWASM_EXT: &str = ".super.cwasm";
const SUPER_JSON_EXT: &str = ".super.json";
const SUPER_FILE_PREFIX: &str = "super-jit-";

// ---------------------------------------------------------------------------
// Self-Contained Utility Helpers (Zero Internal Coupling, Cross-Platform)
// ---------------------------------------------------------------------------

use crate::wasm_os::sync_util::{condvar_wait, condvar_wait_timeout, lock_or_recover};

/// Encode raw bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a 64-character lowercase/uppercase SHA-256 hex string into `[u8; 32]`.
pub fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = nibble(raw[i * 2])?;
        let lo = nibble(raw[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn sha256_raw(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&sha256_raw(bytes))
}

fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut f = open_private_read_file(path)
        .with_context(|| format!("failed to open {} for SHA-256 verification", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(hex_encode(&digest))
}

/// Stable 16-char compatibility tag incorporating host arch/OS and Wasmtime's exact
/// `Engine::precompile_compatibility_hash()` (delegates to `artifacts::engine_compat_tag`).
pub fn super_engine_compat_tag(engine: &Engine) -> String {
    crate::wasm_os::artifacts::engine_compat_tag(engine)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn verify_private_regular_file(path: &Path) -> std::io::Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: `libc::geteuid` is an infallible POSIX syscall with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid || (meta.permissions().mode() & 0o077) != 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

fn open_private_read_file(path: &Path) -> std::io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "super-jit cache path is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: `libc::geteuid` is an infallible POSIX syscall with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid || (meta.permissions().mode() & 0o077) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "super-jit cache file owner or permissions are not private",
            ));
        }
    }
    Ok(file)
}

fn write_atomic_private(dest: &Path, data: &[u8]) -> Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp-{}-{seq}-{nanos:08x}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let write_res = (|| -> Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        #[cfg(windows)]
        if dest.exists() {
            let _ = fs::remove_file(dest);
        }
        fs::rename(&tmp_path, dest)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(target_os = "macos")]
fn set_super_jit_background_qos() {
    // QOS_CLASS_UTILITY (0x11) steers background Super-Module linking/Cranelift onto Apple
    // Silicon E-cores while avoiding XNU background-priority starvation.
    const QOS_CLASS_UTILITY: u32 = 0x11;
    unsafe extern "C" {
        fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
    }
    // SAFETY: Advisory macOS pthread QoS hint for the current worker thread.
    unsafe {
        let _ = pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0);
    }
}

#[cfg(not(target_os = "macos"))]
fn set_super_jit_background_qos() {}

// ---------------------------------------------------------------------------
// `"kwemu.fn"` Custom Section Wire Format & Tiered Function-Size Budget
// ---------------------------------------------------------------------------

/// Decoded provenance metadata from a `"kwemu.fn"` Wasm custom section (v1, little-endian)
/// or an inferred single-entry fallback for legacy micro-modules without `"kwemu.fn"`.
///
/// Exact v1 binary wire format (payload bytes inside custom section `"kwemu.fn"`):
/// - `0..4`: `magic = b"KWFN"`
/// - `4`: `version = 1`
/// - `5`: `flags` (`FN_FLAG_COMPLETE`, `FN_FLAG_FRAGMENT`, `FN_FLAG_COLD_OUTLINE`, `FN_FLAG_RO_SEALED`)
/// - `6..8`: `reserved = 0` (`u16` LE)
/// - `8..16`: `fn_entry_pc: u64` LE
/// - `16..24`: `entry_pc: u64` LE
/// - `24..28`: `insn_count: u32` LE
/// - `28..30`: `n_members: u16` LE
/// - `30..32`: `n_internal_exits: u16` LE
/// - `32..`: `member_pcs: [u64; n_members]` LE followed by `internal_exit_pcs: [u64; n_internal_exits]` LE
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnFragmentMeta {
    pub version: u8,
    pub flags: u8,
    pub fn_entry_pc: u64,
    pub entry_pc: u64,
    pub insn_count: u32,
    pub member_pcs: Vec<u64>,
    pub internal_exit_pcs: Vec<u64>,
    /// `true` if decoded from an explicit `"kwemu.fn"` custom section; `false` if inferred
    /// for a legacy micro-module without `"kwemu.fn"`.
    pub explicit_section: bool,
}

impl FnFragmentMeta {
    /// Parse a `"kwemu.fn"` v1 custom section payload (exact little-endian wire format).
    pub fn parse_payload(data: &[u8]) -> Result<Self> {
        if data.len() < KWEMU_FN_HEADER_LEN {
            bail!(
                "kwemu.fn payload too short: {} bytes (need at least {KWEMU_FN_HEADER_LEN})",
                data.len()
            );
        }
        if data[0..4] != KWEMU_FN_MAGIC {
            bail!("kwemu.fn invalid magic: {:?}", &data[0..4]);
        }
        let version = data[4];
        if version != KWEMU_FN_VERSION {
            bail!("kwemu.fn unsupported version {version} (expected {KWEMU_FN_VERSION})");
        }
        let flags = data[5];
        let reserved = u16::from_le_bytes([data[6], data[7]]);
        if reserved != 0 {
            bail!("kwemu.fn non-zero reserved field: 0x{reserved:04x}");
        }
        let fn_entry_pc = u64::from_le_bytes(
            <[u8; 8]>::try_from(&data[8..16]).context("kwemu.fn fn_entry_pc bytes")?,
        );
        let entry_pc = u64::from_le_bytes(
            <[u8; 8]>::try_from(&data[16..24]).context("kwemu.fn entry_pc bytes")?,
        );
        let insn_count = u32::from_le_bytes(
            <[u8; 4]>::try_from(&data[24..28]).context("kwemu.fn insn_count bytes")?,
        );
        let n_members = u16::from_le_bytes([data[28], data[29]]) as usize;
        let n_internal_exits = u16::from_le_bytes([data[30], data[31]]) as usize;

        let total_pcs = n_members
            .checked_add(n_internal_exits)
            .context("kwemu.fn pc count overflow")?;
        let expected_len = total_pcs
            .checked_mul(8)
            .and_then(|n| n.checked_add(KWEMU_FN_HEADER_LEN))
            .context("kwemu.fn payload length overflow")?;
        if data.len() != expected_len {
            bail!(
                "kwemu.fn payload length mismatch: got {}, expected {expected_len} (n_members={n_members}, n_internal_exits={n_internal_exits})",
                data.len()
            );
        }

        let mut cursor = KWEMU_FN_HEADER_LEN;
        let mut member_pcs = Vec::with_capacity(n_members);
        for _ in 0..n_members {
            member_pcs.push(u64::from_le_bytes(
                <[u8; 8]>::try_from(&data[cursor..cursor + 8])
                    .context("kwemu.fn member_pc bytes")?,
            ));
            cursor += 8;
        }
        let mut internal_exit_pcs = Vec::with_capacity(n_internal_exits);
        for _ in 0..n_internal_exits {
            internal_exit_pcs.push(u64::from_le_bytes(
                <[u8; 8]>::try_from(&data[cursor..cursor + 8])
                    .context("kwemu.fn internal_exit_pc bytes")?,
            ));
            cursor += 8;
        }

        Ok(Self {
            version,
            flags,
            fn_entry_pc,
            entry_pc,
            insn_count,
            member_pcs,
            internal_exit_pcs,
            explicit_section: true,
        })
    }

    /// Encode this metadata into the exact `"kwemu.fn"` v1 binary payload.
    pub fn encode_payload(&self) -> Result<Vec<u8>> {
        if self.version != KWEMU_FN_VERSION {
            bail!(
                "kwemu.fn cannot encode unsupported version {} (expected {KWEMU_FN_VERSION})",
                self.version
            );
        }
        let n_members = u16::try_from(self.member_pcs.len())
            .map_err(|_| format_err!("kwemu.fn member_pcs count exceeds u16::MAX"))?;
        let n_internal_exits = u16::try_from(self.internal_exit_pcs.len())
            .map_err(|_| format_err!("kwemu.fn internal_exit_pcs count exceeds u16::MAX"))?;

        let total_len =
            KWEMU_FN_HEADER_LEN + 8 * (self.member_pcs.len() + self.internal_exit_pcs.len());
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&KWEMU_FN_MAGIC);
        out.push(self.version);
        out.push(self.flags);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.fn_entry_pc.to_le_bytes());
        out.extend_from_slice(&self.entry_pc.to_le_bytes());
        out.extend_from_slice(&self.insn_count.to_le_bytes());
        out.extend_from_slice(&n_members.to_le_bytes());
        out.extend_from_slice(&n_internal_exits.to_le_bytes());
        for &pc in &self.member_pcs {
            out.extend_from_slice(&pc.to_le_bytes());
        }
        for &pc in &self.internal_exit_pcs {
            out.extend_from_slice(&pc.to_le_bytes());
        }
        Ok(out)
    }

    /// Build a `wasm_encoder::CustomSection` ready to append to a Wasm module.
    pub fn encode_custom_section(&self) -> Result<CustomSection<'static>> {
        let payload = self.encode_payload()?;
        Ok(CustomSection {
            name: Cow::Borrowed(KWEMU_FN_SECTION_NAME),
            data: Cow::Owned(payload),
        })
    }

    /// Construct an inferred single-entry fallback for legacy blocks lacking `"kwemu.fn"`.
    pub fn inferred_legacy(own_pcs: &[u64], code_bytes: usize) -> Self {
        let entry_pc = own_pcs.first().copied().unwrap_or(0);
        Self {
            version: KWEMU_FN_VERSION,
            flags: FN_FLAG_COMPLETE,
            fn_entry_pc: entry_pc,
            entry_pc,
            insn_count: (code_bytes / 16).max(1) as u32,
            member_pcs: own_pcs.to_vec(),
            internal_exit_pcs: Vec::new(),
            explicit_section: false,
        }
    }

    #[inline]
    pub fn is_complete(&self) -> bool {
        (self.flags & FN_FLAG_COMPLETE) != 0
    }

    #[inline]
    pub fn is_fragment(&self) -> bool {
        (self.flags & FN_FLAG_FRAGMENT) != 0
    }

    #[inline]
    pub fn is_cold_outline(&self) -> bool {
        (self.flags & FN_FLAG_COLD_OUTLINE) != 0
    }

    #[inline]
    pub fn is_ro_sealed(&self) -> bool {
        (self.flags & FN_FLAG_RO_SEALED) != 0
    }
}

/// Lightweight scan extracting the `"kwemu.fn"` custom section (if present) from raw Wasm bytes.
pub fn parse_fn_meta_from_wasm(wasm_bytes: &[u8]) -> Result<Option<FnFragmentMeta>> {
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload.context("wasmparser scan error")?;
        if let Payload::CustomSection(reader) = payload
            && reader.name() == KWEMU_FN_SECTION_NAME
        {
            return FnFragmentMeta::parse_payload(reader.data()).map(Some);
        }
    }
    Ok(None)
}

/// Append a valid `"kwemu.fn"` Wasm custom section to the end of `wasm_bytes` without
/// altering Code section or `metadata.code.branch_hint` offsets.
pub fn append_fn_meta_section(wasm_bytes: &[u8], meta: &FnFragmentMeta) -> Result<Vec<u8>> {
    let sec = meta.encode_custom_section()?;
    let mut out = Vec::with_capacity(wasm_bytes.len() + sec.data.len() + 16);
    out.extend_from_slice(wasm_bytes);
    sec.append_to(&mut out);
    Ok(out)
}

/// Tiered function-size budget governing Fragment-to-Function stitching so giant functions
/// (e.g. `sqlite3VdbeExec`) split cleanly into Hot-Core + Cold-Outlined helpers without
/// triggering Cranelift `regalloc2` memory spikes on constrained 256/512 MiB containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuperMergeBudget {
    /// Maximum summed Wasm code bytes in one stitched function (default: 48 KiB).
    pub max_merged_fn_bytes: usize,
    /// Maximum summed guest instructions in one stitched function (default: 1000).
    pub max_merged_fn_insns: u32,
    /// Maximum fragments stitched into a single unified function (default: 32).
    pub max_fragments_per_fn: usize,
}

impl Default for SuperMergeBudget {
    fn default() -> Self {
        Self {
            max_merged_fn_bytes: DEFAULT_MAX_MERGED_FN_BYTES,
            max_merged_fn_insns: DEFAULT_MAX_MERGED_FN_INSNS,
            max_fragments_per_fn: DEFAULT_MAX_FRAGMENTS_PER_FN,
        }
    }
}

/// Mapping of a preserved named function or global export from a seeded offline AOT module
/// inside a unified Super-Module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AotExportEntry {
    pub module_idx: u32,
    pub orig_name: String,
    pub export_name: String,
}

/// Tracks all fragments discovered so far for a single guest function (`fn_entry_pc`) across
/// continuous coalescing epochs in [`SuperJitBuilder`].
#[derive(Debug, Clone)]
pub struct FnGroupRecord {
    pub fn_entry_pc: u64,
    pub fragment_hashes: Vec<[u8; 32]>,
    pub fragment_entry_pcs: Vec<u64>,
    pub total_insns: u32,
    pub total_wasm_bytes: usize,
    pub epoch_version: u64,
    pub heat: u64,
    pub dirty: bool,
    pub complete: bool,
    pub known_member_pcs: HashSet<u64>,
    pub unresolved_internal_exits: HashSet<u64>,
}

/// Live per-function fragment registry (`fn_entry_pc -> FnGroupRecord`) driving continuous
/// iterative `fn` coalescing across epochs in [`SuperJitBuilder`].
#[derive(Debug, Clone, Default)]
pub struct FnCoalesceRegistry {
    pub groups: BTreeMap<u64, FnGroupRecord>,
}

impl FnCoalesceRegistry {
    /// Register a newly observed fragment and return `(became_remerge_candidate, total_fragments)`.
    fn record_fragment(
        &mut self,
        wasm_hash: [u8; 32],
        meta: &FnFragmentMeta,
        wasm_len: usize,
    ) -> (bool, usize) {
        if !meta.is_fragment() || meta.fn_entry_pc == 0 {
            return (false, 0);
        }
        let rec = self
            .groups
            .entry(meta.fn_entry_pc)
            .or_insert_with(|| FnGroupRecord {
                fn_entry_pc: meta.fn_entry_pc,
                fragment_hashes: Vec::new(),
                fragment_entry_pcs: Vec::new(),
                total_insns: 0,
                total_wasm_bytes: 0,
                epoch_version: 0,
                heat: 0,
                dirty: false,
                complete: false,
                known_member_pcs: HashSet::new(),
                unresolved_internal_exits: HashSet::new(),
            });

        rec.heat = rec.heat.saturating_add(1);
        if rec.fragment_hashes.contains(&wasm_hash) {
            return (false, rec.fragment_hashes.len());
        }

        rec.fragment_hashes.push(wasm_hash);
        rec.fragment_entry_pcs.push(meta.entry_pc);
        rec.total_insns = rec.total_insns.saturating_add(meta.insn_count);
        rec.total_wasm_bytes = rec.total_wasm_bytes.saturating_add(wasm_len);
        rec.dirty = true;

        if meta.entry_pc != 0 {
            rec.known_member_pcs.insert(meta.entry_pc);
            rec.unresolved_internal_exits.remove(&meta.entry_pc);
        }
        for &pc in &meta.member_pcs {
            rec.known_member_pcs.insert(pc);
            rec.unresolved_internal_exits.remove(&pc);
        }
        for &exit_pc in &meta.internal_exit_pcs {
            if !rec.known_member_pcs.contains(&exit_pc) {
                rec.unresolved_internal_exits.insert(exit_pc);
            }
        }
        rec.complete = rec.unresolved_internal_exits.is_empty() && rec.fragment_hashes.len() >= 2;

        let n = rec.fragment_hashes.len();
        let trigger = n >= 2 && (rec.epoch_version > 0 || rec.complete);
        (trigger, n)
    }

    fn mark_epoch_published(&mut self) {
        for rec in self.groups.values_mut() {
            if rec.dirty && rec.fragment_hashes.len() >= 2 {
                rec.dirty = false;
                rec.epoch_version = rec.epoch_version.saturating_add(1);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public Linker, Runtime & Persistent Pack Types
// ---------------------------------------------------------------------------

/// Input relocatable `kwemu` JIT micro-module (or seeded offline Whole-ELF AOT module)
/// to be linked into a unified Super-Module.
#[derive(Debug, Clone)]
pub struct InputModule {
    pub sha256: [u8; 32],
    pub wasm_bytes: Vec<u8>,
    pub compile_idx: usize,
    /// When `true`, allows multi-export offline Whole-ELF AOT modules above the 64 KiB
    /// micro-block cap and preserves their named function and global exports.
    pub is_aot_seed: bool,
}

impl InputModule {
    pub fn from_bytes(wasm_bytes: Vec<u8>, compile_idx: usize) -> Self {
        let sha256 = sha256_raw(&wasm_bytes);
        Self {
            sha256,
            wasm_bytes,
            compile_idx,
            is_aot_seed: false,
        }
    }

    pub fn from_hash_and_bytes(sha256: [u8; 32], wasm_bytes: Vec<u8>, compile_idx: usize) -> Self {
        Self {
            sha256,
            wasm_bytes,
            compile_idx,
            is_aot_seed: false,
        }
    }

    /// Construct an input representing a seeded offline Whole-ELF AOT Wasm module.
    pub fn from_aot_bytes(wasm_bytes: Vec<u8>, compile_idx: usize) -> Self {
        let sha256 = sha256_raw(&wasm_bytes);
        Self {
            sha256,
            wasm_bytes,
            compile_idx,
            is_aot_seed: true,
        }
    }

    /// Construct an input representing a seeded offline Whole-ELF AOT Wasm module with a
    /// precomputed SHA-256 digest.
    pub fn from_aot_hash_and_bytes(
        sha256: [u8; 32],
        wasm_bytes: Vec<u8>,
        compile_idx: usize,
    ) -> Self {
        Self {
            sha256,
            wasm_bytes,
            compile_idx,
            is_aot_seed: true,
        }
    }

    pub fn sha256_hex(&self) -> String {
        hex_encode(&self.sha256)
    }
}

/// Options controlling Super-Module linking, PGO layout, fragment reassembly, and direct calls.
#[derive(Debug, Clone)]
pub struct SuperLinkOptions {
    /// Maximum guarded direct `return_call` targets emitted per `chainOut` site (default: 4).
    pub max_direct_targets: usize,
    /// Enable iterative Tarjan SCC + Pettis-Hansen hot-chain PGO module ordering (default: true).
    pub pgo_layout: bool,
    /// Rewrite resolved constant-PC `return_call_indirect` into guarded direct `return_call` (default: true).
    pub direct_calls: bool,
    /// Enforce `nanocell-os` sandbox validation on every input micro-module (default: true).
    pub enforce_sandbox_ops: bool,
    /// Enable `"kwemu.fn"` fragment-to-function reassembly into unified stitched Wasm functions (default: true).
    pub reassemble_fragments: bool,
    /// Tiered function-size budget for fragment stitching vs Hot-Core + Cold-Outlined splitting.
    pub merge_budget: SuperMergeBudget,
}

impl Default for SuperLinkOptions {
    fn default() -> Self {
        Self {
            max_direct_targets: 4,
            pgo_layout: true,
            direct_calls: true,
            enforce_sandbox_ops: true,
            reassemble_fragments: true,
            merge_budget: SuperMergeBudget::default(),
        }
    }
}

/// Telemetry emitted by [`link_super_module`] and persisted in [`SuperJitManifest`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SuperLinkStats {
    pub input_modules: usize,
    pub unique_modules: usize,
    pub merged_modules: usize,
    pub skipped_incompatible: usize,
    pub total_functions: usize,
    pub types_raw: usize,
    pub types_dedup: usize,
    pub branch_hints_in: usize,
    pub branch_hints_out: usize,
    pub scc_count: usize,
    pub multi_node_sccs: usize,
    pub const_exit_sites: usize,
    pub resolved_edges: usize,
    pub rewritten_chain_sites: usize,
    pub direct_call_guards: usize,
    pub naive_mean_span_bytes: f64,
    pub pgo_mean_span_bytes: f64,
    pub naive_within_64k_pct: f64,
    pub pgo_within_64k_pct: f64,
    pub naive_adjacent_edges: usize,
    pub pgo_adjacent_edges: usize,
    pub raw_wasm_bytes: usize,
    pub super_wasm_bytes: usize,
    pub link_ms: f64,
    #[serde(default)]
    pub fn_groups_detected: usize,
    #[serde(default)]
    pub fragments_reassembled: usize,
    #[serde(default)]
    pub functions_stitched: usize,
    #[serde(default)]
    pub hot_cold_outlined_fns: usize,
    #[serde(default)]
    pub intra_fn_hops_eliminated: usize,
    #[serde(default)]
    pub aot_seeded_modules: usize,
}

/// Result of linking `N` relocatable JIT micro-modules (and optional offline AOT modules)
/// into one unified Super-Module `.wasm`.
#[derive(Debug, Clone)]
pub struct SuperLinkOutput {
    pub super_wasm: Vec<u8>,
    /// Ordered SHA-256 hex hashes matching exports `f0..f{N-1}` and witness globals `g0..g{N-1}`.
    pub ordered_hashes: Vec<String>,
    /// Ordered raw 32-byte SHA-256 digests matching `ordered_hashes`.
    pub ordered_raw_hashes: Vec<[u8; 32]>,
    pub has_memory: bool,
    pub is_mem32: bool,
    pub is_shared_memory: bool,
    pub has_guest_va: bool,
    pub guest_va_shared: bool,
    pub has_table: bool,
    /// Preserved named function exports from any merged offline Whole-ELF AOT modules.
    pub aot_func_exports: Vec<AotExportEntry>,
    /// Preserved named global exports from any merged offline Whole-ELF AOT modules.
    pub aot_global_exports: Vec<AotExportEntry>,
    pub stats: SuperLinkStats,
}

/// Memory extern passed when instantiating a Super-Module (`SharedMemory` or unshared `Memory`).
#[derive(Clone)]
pub enum MemoryImport {
    Shared(SharedMemory),
    Unshared(Memory),
}

impl MemoryImport {
    fn into_extern(self) -> Extern {
        match self {
            Self::Shared(m) => Extern::SharedMemory(m),
            Self::Unshared(m) => Extern::Memory(m),
        }
    }
}

impl From<SharedMemory> for MemoryImport {
    fn from(m: SharedMemory) -> Self {
        Self::Shared(m)
    }
}

impl From<Memory> for MemoryImport {
    fn from(m: Memory) -> Self {
        Self::Unshared(m)
    }
}

/// On-disk JSON manifest paired with `<pack_key>.super.cwasm`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperJitManifest {
    pub version: u32,
    pub pack_key: String,
    pub engine_compat_tag: String,
    pub caps: u32,
    pub has_memory: bool,
    pub is_mem32: bool,
    pub is_shared_memory: bool,
    pub has_guest_va: bool,
    pub guest_va_shared: bool,
    pub has_table: bool,
    pub cwasm_bytes: u64,
    pub cwasm_sha256: String,
    pub created_unix_ms: u64,
    /// Ordered SHA-256 hex hashes matching exports `f0..f{N-1}` and globals `g0..g{N-1}`.
    pub hashes: Vec<String>,
    /// Named function exports preserved from any seeded offline Whole-ELF AOT modules.
    #[serde(default)]
    pub aot_func_exports: Vec<AotExportEntry>,
    /// Named global exports preserved from any seeded offline Whole-ELF AOT modules.
    #[serde(default)]
    pub aot_global_exports: Vec<AotExportEntry>,
    pub stats: SuperLinkStats,
}

/// Compute the deterministic on-disk pack key for `(engine_compat_tag, caps, block hashes)`.
///
/// The key is independent of input ordering because member hashes are sorted and deduplicated
/// before hashing.
pub fn compute_super_pack_key(compat_tag: &str, caps: u32, hashes: &[String]) -> String {
    let mut sorted: Vec<&str> = hashes.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut hasher = Sha256::new();
    hasher.update(SUPER_JIT_MANIFEST_VERSION.to_le_bytes());
    hasher.update(compat_tag.as_bytes());
    hasher.update(b"|");
    hasher.update(caps.to_le_bytes());
    hasher.update(b"|");
    for h in sorted {
        hasher.update(h.as_bytes());
        hasher.update(b"\n");
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let short = hex_encode(&digest[..8]);
    format!("{SUPER_FILE_PREFIX}{compat_tag}-{caps:x}-{short}")
}

/// Zero-copy mmap-backed precompiled Super-Module pack (`Send + Sync`, cheaply shared across
/// all vCPUs and per-task `Store`s via `Arc<SuperJitPack>`).
#[derive(Clone)]
pub struct SuperJitPack {
    pub pack_key: String,
    pub cwasm_path: PathBuf,
    pub manifest_path: PathBuf,
    pub manifest: SuperJitManifest,
    pub module: Module,
    /// Maps raw 32-byte block SHA-256 -> member index `j` (`f{j}`, `g{j}`).
    hash_index: HashMap<[u8; 32], u32>,
}

impl SuperJitPack {
    /// Returns the number of merged JIT micro-modules in this pack.
    pub fn member_count(&self) -> usize {
        self.manifest.hashes.len()
    }

    /// O(1) membership check by raw 32-byte SHA-256 block hash.
    pub fn contains_hash(&self, wasm_hash: &[u8; 32]) -> bool {
        self.hash_index.contains_key(wasm_hash)
    }

    /// O(1) member index lookup (`f{j}`, `g{j}`) by raw 32-byte SHA-256 block hash.
    pub fn member_index(&self, wasm_hash: &[u8; 32]) -> Option<u32> {
        self.hash_index.get(wasm_hash).copied()
    }

    /// Return the underlying precompiled Wasmtime [`Module`] (backed by mmap'd `.super.cwasm`).
    pub fn module(&self) -> &Module {
        &self.module
    }

    /// Returns `true` when this pack is backed by a clean, OS-reclaimable file-backed
    /// `.super.cwasm` loaded via `Module::deserialize_file`.
    pub fn is_file_backed(&self) -> bool {
        self.cwasm_path.is_file()
    }

    /// Return the on-disk `.super.cwasm` byte size recorded in the manifest.
    pub fn cwasm_bytes(&self) -> u64 {
        self.manifest.cwasm_bytes
    }

    /// Link `inputs`, precompile via `engine.precompile_module`, atomically persist
    /// `.super.cwasm` + `.super.json` under `cache_dir` (0600 private), drop in-memory
    /// `.wasm`/`.cwasm` buffers immediately, and reload `.super.cwasm` via zero-copy
    /// `Module::deserialize_file` so cold code pages are OS-reclaimable clean file pages.
    pub fn build_and_save(
        cache_dir: &Path,
        engine: &Engine,
        caps: u32,
        inputs: &[InputModule],
        opts: &SuperLinkOptions,
    ) -> Result<(Self, f64)> {
        let linked = link_super_module(inputs, opts)?;
        let SuperLinkOutput {
            super_wasm,
            ordered_hashes,
            ordered_raw_hashes: _,
            has_memory,
            is_mem32,
            is_shared_memory,
            has_guest_va,
            guest_va_shared,
            has_table,
            aot_func_exports,
            aot_global_exports,
            stats,
        } = linked;
        let compat_tag = super_engine_compat_tag(engine);
        let pack_key = compute_super_pack_key(&compat_tag, caps, &ordered_hashes);
        let cwasm_path = cache_dir.join(format!("{pack_key}{SUPER_CWASM_EXT}"));
        let manifest_path = cache_dir.join(format!("{pack_key}{SUPER_JSON_EXT}"));

        let t_pre = Instant::now();
        let cwasm_bytes = engine
            .precompile_module(&super_wasm)
            .context("failed to precompile super-module .cwasm")?;
        // Release linked `.wasm` bytes immediately before disk serialization / mmap.
        drop(super_wasm);
        let precompile_ms = t_pre.elapsed().as_secs_f64() * 1000.0;
        let cwasm_len = cwasm_bytes.len() as u64;
        let cwasm_sha256 = sha256_hex(&cwasm_bytes);

        // Persist `.super.cwasm` BEFORE `.super.json` so readers never observe a dangling manifest,
        // then drop the anonymous `Vec<u8>` buffer IMMEDIATELY before `Module::deserialize_file`.
        write_atomic_private(&cwasm_path, &cwasm_bytes)?;
        drop(cwasm_bytes);
        if global_memory_coordinator().prefer_file_backed_jit_mmap() {
            crate::wasm_os::artifacts::trim_process_memory_after_aot();
        }

        let manifest = SuperJitManifest {
            version: SUPER_JIT_MANIFEST_VERSION,
            pack_key: pack_key.clone(),
            engine_compat_tag: compat_tag,
            caps,
            has_memory,
            is_mem32,
            is_shared_memory,
            has_guest_va,
            guest_va_shared,
            has_table,
            cwasm_bytes: cwasm_len,
            cwasm_sha256,
            created_unix_ms: now_unix_ms(),
            hashes: ordered_hashes,
            aot_func_exports,
            aot_global_exports,
            stats,
        };

        let json_bytes = serde_json::to_vec(&manifest)
            .context("failed to serialize super-module manifest JSON")?;
        write_atomic_private(&manifest_path, &json_bytes)?;
        drop(json_bytes);

        // SAFETY: `cwasm_path` was just atomically written in-process by `engine.precompile_module`
        // with private 0600 permissions; Wasmtime validates compatibility headers on deserialize.
        let module = unsafe { Module::deserialize_file(engine, &cwasm_path) }
            .with_context(|| format!("failed to deserialize {}", cwasm_path.display()))?;

        let hash_index = build_hash_index(&manifest.hashes)?;
        Ok((
            Self {
                pack_key,
                cwasm_path,
                manifest_path,
                manifest,
                module,
                hash_index,
            },
            precompile_ms,
        ))
    }

    /// Load a specific persisted pack by exact `pack_key` via zero-copy `Module::deserialize_file`.
    ///
    /// When `verify_sha256` is `false` (fast warm-boot path), file ownership/mode (`0600`),
    /// symlink rejection, manifest metadata (`version`, `engine_compat_tag`, `caps`), and exact
    /// `.super.cwasm` byte length are verified without faulting cold mmap pages into RAM.
    /// When `verify_sha256` is `true`, the full `.super.cwasm` SHA-256 digest is also verified.
    pub fn load_by_key(
        cache_dir: &Path,
        engine: &Engine,
        caps: u32,
        pack_key: &str,
        verify_sha256: bool,
    ) -> Result<Option<Self>> {
        let compat_tag = super_engine_compat_tag(engine);
        let manifest_path = cache_dir.join(format!("{pack_key}{SUPER_JSON_EXT}"));
        let cwasm_path = cache_dir.join(format!("{pack_key}{SUPER_CWASM_EXT}"));
        Self::load_pair(
            &manifest_path,
            &cwasm_path,
            engine,
            &compat_tag,
            caps,
            verify_sha256,
        )
    }

    /// Scan `cache_dir` for all persisted packs matching `(engine_compat_tag, caps)` and load
    /// the largest (tie-broken by newest `created_unix_ms`) valid pack via zero-copy
    /// `Module::deserialize_file`.
    pub fn load_best_matching(
        cache_dir: &Path,
        engine: &Engine,
        caps: u32,
        verify_sha256: bool,
    ) -> Result<Option<Self>> {
        let compat_tag = super_engine_compat_tag(engine);
        let prefix = format!("{SUPER_FILE_PREFIX}{compat_tag}-{caps:x}-");
        let entries = match fs::read_dir(cache_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };

        let mut candidates: Vec<(usize, u64, PathBuf, PathBuf)> = Vec::new();
        for ent in entries.flatten() {
            let path = ent.path();
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !fname.starts_with(&prefix) || !fname.ends_with(SUPER_JSON_EXT) {
                continue;
            }
            if !verify_private_regular_file(&path).unwrap_or(false) {
                continue;
            }
            let Ok(raw) = read_private_file_bytes(&path) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_slice::<SuperJitManifest>(&raw) else {
                continue;
            };
            if manifest.version != SUPER_JIT_MANIFEST_VERSION
                || manifest.engine_compat_tag != compat_tag
                || manifest.caps != caps
                || manifest.hashes.is_empty()
            {
                continue;
            }
            let stem = &fname[..fname.len() - SUPER_JSON_EXT.len()];
            let cwasm_path = cache_dir.join(format!("{stem}{SUPER_CWASM_EXT}"));
            candidates.push((
                manifest.hashes.len(),
                manifest.created_unix_ms,
                path,
                cwasm_path,
            ));
        }

        // Prefer pack covering the most blocks, then most recently built.
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        for (_, _, manifest_path, cwasm_path) in candidates {
            if let Ok(Some(pack)) = Self::load_pair(
                &manifest_path,
                &cwasm_path,
                engine,
                &compat_tag,
                caps,
                verify_sha256,
            ) {
                return Ok(Some(pack));
            }
        }
        Ok(None)
    }

    /// Prune excess `.super.{cwasm,json}` packs for `(compat_tag, caps)` beyond `keep_max`,
    /// retaining the packs covering the most blocks (tie-broken by newest timestamp).
    pub fn prune_old_packs(
        cache_dir: &Path,
        compat_tag: &str,
        caps: u32,
        keep_max: usize,
    ) -> usize {
        let prefix = format!("{SUPER_FILE_PREFIX}{compat_tag}-{caps:x}-");
        let Ok(entries) = fs::read_dir(cache_dir) else {
            return 0;
        };

        let mut packs: Vec<(usize, u64, PathBuf, PathBuf)> = Vec::new();
        for ent in entries.flatten() {
            let path = ent.path();
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !fname.starts_with(&prefix) || !fname.ends_with(SUPER_JSON_EXT) {
                continue;
            }
            let stem = &fname[..fname.len() - SUPER_JSON_EXT.len()];
            let cwasm_path = cache_dir.join(format!("{stem}{SUPER_CWASM_EXT}"));
            let (members, created) = read_private_file_bytes(&path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<SuperJitManifest>(&raw).ok())
                .map(|m| (m.hashes.len(), m.created_unix_ms))
                .unwrap_or((0, 0));
            packs.push((members, created, path, cwasm_path));
        }

        if packs.len() <= keep_max {
            return 0;
        }
        packs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let mut removed = 0usize;
        for (_, _, json_path, cwasm_path) in packs.into_iter().skip(keep_max) {
            let _ = fs::remove_file(&json_path);
            let _ = fs::remove_file(&cwasm_path);
            removed += 1;
        }
        removed
    }

    fn load_pair(
        manifest_path: &Path,
        cwasm_path: &Path,
        engine: &Engine,
        expected_compat_tag: &str,
        expected_caps: u32,
        verify_sha256: bool,
    ) -> Result<Option<Self>> {
        if !verify_private_regular_file(manifest_path)? || !verify_private_regular_file(cwasm_path)?
        {
            return Ok(None);
        }
        let raw_json = match read_private_file_bytes(manifest_path) {
            Ok(b) => b,
            Err(_) => return Ok(None),
        };
        let manifest: SuperJitManifest = match serde_json::from_slice(&raw_json) {
            Ok(m) => m,
            Err(_) => return Ok(None),
        };
        if manifest.version != SUPER_JIT_MANIFEST_VERSION
            || manifest.engine_compat_tag != expected_compat_tag
            || manifest.caps != expected_caps
            || manifest.hashes.is_empty()
        {
            return Ok(None);
        }
        let cwasm_meta = fs::metadata(cwasm_path)?;
        if cwasm_meta.len() != manifest.cwasm_bytes {
            return Ok(None);
        }
        if verify_sha256 {
            let actual_sha = sha256_file_hex(cwasm_path)?;
            if actual_sha != manifest.cwasm_sha256 {
                return Ok(None);
            }
        }
        let hash_index = build_hash_index(&manifest.hashes)?;
        // SAFETY: `cwasm_path` passed private owner/mode (`0600`) and non-symlink checks,
        // matches `engine_compat_tag(engine)` and exact byte size (plus optional SHA-256),
        // and Wasmtime verifies ELF/precompile compatibility headers before mapping.
        let module = unsafe { Module::deserialize_file(engine, cwasm_path) }
            .with_context(|| format!("failed to deserialize {}", cwasm_path.display()))?;

        Ok(Some(Self {
            pack_key: manifest.pack_key.clone(),
            cwasm_path: cwasm_path.to_path_buf(),
            manifest_path: manifest_path.to_path_buf(),
            manifest,
            module,
            hash_index,
        }))
    }
}

fn read_private_file_bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut f = open_private_read_file(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

fn build_hash_index(hashes: &[String]) -> Result<HashMap<[u8; 32], u32>> {
    let mut map = HashMap::with_capacity(hashes.len());
    for (j, hex) in hashes.iter().enumerate() {
        let raw = hex_decode_32(hex)
            .ok_or_else(|| format_err!("invalid SHA-256 hex in super-jit manifest: '{hex}'"))?;
        map.insert(raw, j as u32);
    }
    Ok(map)
}

/// Cached entry for one member of a live instantiated [`SuperJitRuntime`].
#[derive(Clone)]
pub struct SuperJitEntry {
    pub member_idx: u32,
    pub func: Func,
    pub witness_global: Global,
}

/// Live instantiated Super-Module bound to a single `Store` (e.g. per-task `TaskJitState`).
///
/// Instantiated ONCE via [`Self::instantiate`] or [`Self::instantiate_async`]; subsequent
/// block lookups, table installs, and SMC invalidations execute in O(1) time with zero
/// per-block `Instance::new` overhead.
pub struct SuperJitRuntime {
    pub pack_key: String,
    /// Maps raw 32-byte block SHA-256 -> `(member_idx, entry_func f{j}, witness_global g{j})`.
    pub entries: HashMap<[u8; 32], SuperJitEntry>,
    /// Tracks which active JIT table slot currently owns a Super-Module member's witness global
    /// so `clear_slot(slot)` or slot overwrite atomically resets `$g_tidx_j = 0`.
    pub slot_to_global: HashMap<u32, Global>,
    /// Named function exports preserved from any seeded offline Whole-ELF AOT modules merged
    /// into this unified Super-Module instance.
    pub aot_funcs: HashMap<String, Func>,
    /// Named global exports preserved from any seeded offline Whole-ELF AOT modules merged
    /// into this unified Super-Module instance.
    pub aot_globals: HashMap<String, Global>,
}

impl SuperJitRuntime {
    fn resolve_imports(
        module: &Module,
        memory: Option<MemoryImport>,
        guest_va: Option<MemoryImport>,
        table: Option<Table>,
    ) -> Result<Vec<Extern>> {
        let mut imports_vec = Vec::with_capacity(3);
        for imp in module.imports() {
            match (imp.module(), imp.name()) {
                ("env", "memory") => {
                    let Some(mem0) = memory.clone() else {
                        bail!("super-module imports env.memory but no memory extern was provided");
                    };
                    imports_vec.push(mem0.into_extern());
                }
                ("env", "guest_va") => {
                    let Some(mem1) = guest_va.clone() else {
                        bail!(
                            "super-module imports env.guest_va but hardware MMU memory 1 was not provided"
                        );
                    };
                    imports_vec.push(mem1.into_extern());
                }
                ("env", "table") => {
                    let Some(tbl) = table else {
                        bail!(
                            "super-module imports env.table but no indirect function table was provided"
                        );
                    };
                    imports_vec.push(Extern::Table(tbl));
                }
                (m, n) => bail!("unexpected super-module import {m}.{n}"),
            }
        }
        Ok(imports_vec)
    }

    fn collect_exports<T>(
        mut store: impl AsContextMut<Data = T>,
        instance: &Instance,
        pack_key: String,
        manifest: &SuperJitManifest,
    ) -> Result<Self> {
        let hashes = &manifest.hashes;
        let mut entries = HashMap::with_capacity(hashes.len());
        for (j, hex) in hashes.iter().enumerate() {
            let raw_hash = hex_decode_32(hex)
                .ok_or_else(|| format_err!("invalid member SHA-256 hex '{hex}'"))?;
            let f_name = format!("f{j}");
            let g_name = format!("g{j}");
            let func = instance
                .get_func(&mut store, &f_name)
                .with_context(|| format!("super-module missing export '{f_name}'"))?;
            let witness_global = instance
                .get_global(&mut store, &g_name)
                .with_context(|| format!("super-module missing export '{g_name}'"))?;
            entries.insert(
                raw_hash,
                SuperJitEntry {
                    member_idx: j as u32,
                    func,
                    witness_global,
                },
            );
        }
        let mut aot_funcs = HashMap::with_capacity(manifest.aot_func_exports.len());
        for aot_exp in &manifest.aot_func_exports {
            let func = instance
                .get_func(&mut store, &aot_exp.export_name)
                .with_context(|| {
                    format!(
                        "super-module missing merged AOT func export '{}'",
                        aot_exp.export_name
                    )
                })?;
            aot_funcs.insert(aot_exp.export_name.clone(), func);
        }
        let mut aot_globals = HashMap::with_capacity(manifest.aot_global_exports.len());
        for aot_exp in &manifest.aot_global_exports {
            let global = instance
                .get_global(&mut store, &aot_exp.export_name)
                .with_context(|| {
                    format!(
                        "super-module missing merged AOT global export '{}'",
                        aot_exp.export_name
                    )
                })?;
            aot_globals.insert(aot_exp.export_name.clone(), global);
        }
        Ok(Self {
            pack_key,
            entries,
            slot_to_global: HashMap::new(),
            aot_funcs,
            aot_globals,
        })
    }

    /// Synchronously instantiate a [`SuperJitPack`] ONCE against `memory` (`SharedMemory` or
    /// unshared `Memory`), optional `guest_va` (mem 1), and optional `table` (table 0).
    pub fn instantiate<T>(
        mut store: impl AsContextMut<Data = T>,
        pack: &SuperJitPack,
        memory: Option<MemoryImport>,
        guest_va: Option<MemoryImport>,
        table: Option<Table>,
    ) -> Result<Self> {
        let imports_vec = Self::resolve_imports(&pack.module, memory, guest_va, table)?;
        let instance = Instance::new(&mut store, &pack.module, &imports_vec)
            .context("failed to instantiate super-module")?;
        Self::collect_exports(store, &instance, pack.pack_key.clone(), &pack.manifest)
    }

    /// Async fiber-safe variant of [`Self::instantiate`] using `Instance::new_async` (for
    /// `nanocell-os`'s `compile_async` / `sync_task_async`).
    pub async fn instantiate_async<T: Send>(
        mut store: impl AsContextMut<Data = T> + Send,
        pack: &SuperJitPack,
        memory: Option<MemoryImport>,
        guest_va: Option<MemoryImport>,
        table: Option<Table>,
    ) -> Result<Self> {
        let imports_vec = Self::resolve_imports(&pack.module, memory, guest_va, table)?;
        let instance = Instance::new_async(&mut store, &pack.module, &imports_vec)
            .await
            .context("failed to instantiate super-module async")?;
        Self::collect_exports(store, &instance, pack.pack_key.clone(), &pack.manifest)
    }

    /// O(1) lookup by raw 32-byte SHA-256 block hash.
    pub fn lookup(&self, wasm_hash: &[u8; 32]) -> Option<SuperJitEntry> {
        self.entries.get(wasm_hash).cloned()
    }

    /// O(1) lookup by 64-char SHA-256 hex string.
    pub fn lookup_hex(&self, sha256_hex: &str) -> Option<SuperJitEntry> {
        let raw = hex_decode_32(sha256_hex)?;
        self.lookup(&raw)
    }

    /// O(1) lookup of a merged offline AOT exported function by its export name.
    pub fn lookup_aot_func(&self, name: &str) -> Option<Func> {
        self.aot_funcs.get(name).copied()
    }

    /// O(1) lookup of a merged offline AOT exported global by its export name.
    pub fn lookup_aot_global(&self, name: &str) -> Option<Global> {
        self.aot_globals.get(name).copied()
    }

    /// Clear any previous Super-Module witness global associated with `slot`.
    ///
    /// Must be called on BOTH `kw_host_jit_free(slot)` AND before installing a non-Super-Module
    /// block into `slot` (SMC / eviction safety). Returns `true` if a witness global was reset.
    pub fn clear_slot<T>(&mut self, mut store: impl AsContextMut<Data = T>, slot: u32) -> bool {
        if let Some(old_global) = self.slot_to_global.remove(&slot)
            && matches!(old_global.get(&mut store), Val::I32(v) if v == slot as i32)
        {
            return old_global.set(&mut store, Val::I32(0)).is_ok();
        }
        false
    }

    /// Bind a Super-Module member's witness global `$g_tidx_j` to `slot`.
    ///
    /// Automatically clears any previous member occupying `slot` first so slot overwrites
    /// never leave a stale witness global active. Slot `0` is rejected because `0` is the
    /// uninstalled/invalidated sentinel.
    pub fn bind_slot<T>(
        &mut self,
        mut store: impl AsContextMut<Data = T>,
        slot: u32,
        global: Global,
    ) -> bool {
        self.clear_slot(&mut store, slot);
        if slot == 0 || slot > i32::MAX as u32 {
            return false;
        }
        if global.set(&mut store, Val::I32(slot as i32)).is_ok() {
            self.slot_to_global.insert(slot, global);
            true
        } else {
            false
        }
    }

    /// O(1) install of a Super-Module member (if present) into `table[slot]` and `$g_tidx_j`.
    ///
    /// On a miss, returns `Ok(None)` without mutating `table` or witness globals.
    pub fn install_member_in_slot<T>(
        &mut self,
        mut store: impl AsContextMut<Data = T>,
        table: &Table,
        slot: u32,
        wasm_hash: &[u8; 32],
    ) -> Result<Option<Func>> {
        let Some(entry) = self.entries.get(wasm_hash).cloned() else {
            return Ok(None);
        };
        if slot == 0 || u64::from(slot) >= table.size(&store) {
            bail!("super-jit install slot {slot} out of bounds");
        }
        self.clear_slot(&mut store, slot);
        table.set(&mut store, u64::from(slot), Ref::Func(Some(entry.func)))?;
        self.bind_slot(&mut store, slot, entry.witness_global);
        Ok(Some(entry.func))
    }

    /// Reset every active witness global back to `0` (e.g. on full JIT cache flush).
    pub fn clear_all_slots<T>(&mut self, mut store: impl AsContextMut<Data = T>) {
        let slots: Vec<(u32, Global)> = self.slot_to_global.drain().collect();
        for (slot, global) in slots {
            if matches!(global.get(&mut store), Val::I32(v) if v == slot as i32) {
                let _ = global.set(&mut store, Val::I32(0));
            }
        }
    }
}


mod builder;
mod linker;

#[allow(unused_imports)]
pub use builder::{SuperJitBuilder, SuperJitBuilderConfig, SuperJitBuilderStats, SuperJitStats};
#[allow(unused_imports)]
pub use linker::{count_branch_hints, link_super_module};
#[allow(unused_imports)]
use builder::*;
#[allow(unused_imports)]
use linker::*;

#[cfg(test)]
mod tests;
