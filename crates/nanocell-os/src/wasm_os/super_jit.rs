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
use std::hash::{Hash, Hasher};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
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

#[inline]
fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[inline]
fn condvar_wait<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cv.wait(guard).unwrap_or_else(|e| e.into_inner())
}

#[inline]
fn condvar_wait_timeout<'a, T>(
    cv: &Condvar,
    guard: MutexGuard<'a, T>,
    dur: Duration,
) -> (MutexGuard<'a, T>, bool) {
    match cv.wait_timeout(guard, dur) {
        Ok((g, res)) => (g, res.timed_out()),
        Err(e) => {
            let (g, res) = e.into_inner();
            (g, res.timed_out())
        }
    }
}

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

struct Sha256StdHasher<'a>(&'a mut Sha256);

impl Hasher for Sha256StdHasher<'_> {
    fn finish(&self) -> u64 {
        0
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
}

/// Stable 16-char compatibility tag incorporating host arch/OS and Wasmtime's exact
/// `Engine::precompile_compatibility_hash()` (matches `artifacts::engine_compat_tag`).
pub fn super_engine_compat_tag(engine: &Engine) -> String {
    let mut hasher = Sha256::new();
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"-");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"|");
    engine
        .precompile_compatibility_hash()
        .hash(&mut Sha256StdHasher(&mut hasher));
    let digest: [u8; 32] = hasher.finalize().into();
    hex_encode(&digest[..8])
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

// ---------------------------------------------------------------------------
// Background Batch Coalescer (`SuperJitBuilder`)
// ---------------------------------------------------------------------------

/// Configuration for the asynchronous [`SuperJitBuilder`] batch coalescer.
#[derive(Clone)]
pub struct SuperJitBuilderConfig {
    pub cache_dir: PathBuf,
    pub caps: u32,
    /// Minimum unique hot blocks collected before triggering a background Super-Module build.
    pub min_blocks: usize,
    /// Hard upper bound on unique blocks coalesced into a single Super-Module build.
    pub max_blocks: usize,
    /// Brief coalescing delay after reaching `min_blocks` so bursts merge into 1 `.super.cwasm`.
    pub coalesce_window: Duration,
    /// Linking options forwarded to [`link_super_module`].
    pub link_options: SuperLinkOptions,
    /// Maximum persisted packs kept on disk for `(compat_tag, caps)`.
    pub max_packs_on_disk: usize,
    /// Whether to verify `.super.cwasm` SHA-256 on initial startup discovery.
    pub verify_sha256_on_load: bool,
    /// Strict byte ceiling for total in-memory cached `.super.cwasm` packs + accumulated inputs
    /// (`<= 16 MiB` on `Tiny256`, `<= 32 MiB` on `Tight512`, `64 MiB` on `Medium`, `128 MiB` on `Large`).
    pub max_cache_bytes: usize,
    /// Optional memory pressure coordinator used for automatic Stage 2 (`STAGE_HOST_CACHES`)
    /// LRU eviction at `PressureLevel::Soft (70%)`.
    pub memory_coordinator: Option<Arc<MemoryPressureCoordinator>>,
}

impl std::fmt::Debug for SuperJitBuilderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SuperJitBuilderConfig")
            .field("cache_dir", &self.cache_dir)
            .field("caps", &self.caps)
            .field("min_blocks", &self.min_blocks)
            .field("max_blocks", &self.max_blocks)
            .field("coalesce_window", &self.coalesce_window)
            .field("link_options", &self.link_options)
            .field("max_packs_on_disk", &self.max_packs_on_disk)
            .field("verify_sha256_on_load", &self.verify_sha256_on_load)
            .field("max_cache_bytes", &self.max_cache_bytes)
            .field("has_memory_coordinator", &self.memory_coordinator.is_some())
            .finish()
    }
}

impl SuperJitBuilderConfig {
    /// Construct a tier-aware configuration automatically sized to the active host/container
    /// memory tier from [`global_memory_coordinator`].
    pub fn new(cache_dir: PathBuf, caps: u32) -> Self {
        let coord = Arc::clone(global_memory_coordinator());
        Self::for_coordinator(cache_dir, caps, coord)
    }

    /// Construct a configuration bound to an explicit [`MemoryPressureCoordinator`] for
    /// tier-aware cache budgets and automatic `PressureLevel::Soft (70%)` LRU eviction.
    pub fn for_coordinator(
        cache_dir: PathBuf,
        caps: u32,
        coordinator: Arc<MemoryPressureCoordinator>,
    ) -> Self {
        let tier = coordinator.container_tier();
        let mut cfg = Self::for_tier(cache_dir, caps, tier);
        cfg.memory_coordinator = Some(coordinator);
        cfg
    }

    /// Construct a configuration sized for a specific [`ContainerMemoryTier`] without binding a
    /// coordinator (useful for deterministic tier policy tests).
    pub fn for_tier(cache_dir: PathBuf, caps: u32, tier: ContainerMemoryTier) -> Self {
        let (max_blocks, max_packs_on_disk) = match tier {
            ContainerMemoryTier::Tiny256 => (128, 2),
            ContainerMemoryTier::Tight512 => (256, 3),
            ContainerMemoryTier::Medium | ContainerMemoryTier::Large => {
                (DEFAULT_MAX_COALESCE_BLOCKS, DEFAULT_MAX_PACKS_PER_KEY)
            }
        };
        Self {
            cache_dir,
            caps,
            min_blocks: DEFAULT_MIN_COALESCE_BLOCKS,
            max_blocks,
            coalesce_window: Duration::from_millis(DEFAULT_COALESCE_WINDOW_MS),
            link_options: SuperLinkOptions::default(),
            max_packs_on_disk,
            verify_sha256_on_load: false,
            max_cache_bytes: super_cache_budget_bytes_for_tier(tier),
            memory_coordinator: None,
        }
    }
}

/// Snapshot of [`SuperJitBuilder`] background coalescing and build activity.
#[derive(Debug, Clone, Default)]
pub struct SuperJitBuilderStats {
    pub blocks_recorded: u64,
    pub blocks_deduped: u64,
    pub blocks_skipped_oversized: u64,
    pub builds_started: u64,
    pub builds_succeeded: u64,
    pub builds_failed: u64,
    pub total_link_ms: f64,
    pub total_precompile_ms: f64,
    pub last_pack_members: usize,
    pub last_pack_cwasm_bytes: u64,
    pub pending_blocks: usize,
    pub warm_pack_loaded: bool,
    pub fn_groups_detected: usize,
    pub fragments_reassembled: usize,
    pub functions_stitched: usize,
    pub hot_cold_outlined_fns: usize,
    pub intra_fn_hops_eliminated: usize,
    pub aot_seeded_modules: u64,
    pub coalesce_epochs: u64,
    pub cache_budget_bytes: usize,
    pub cached_bytes: usize,
    pub lru_evictions: u64,
    pub lru_evicted_bytes: u64,
    pub file_backed_loads: u64,
}

/// Alias for [`SuperJitBuilderStats`] exposing unified Super-JIT telemetry.
pub type SuperJitStats = SuperJitBuilderStats;

/// Optional callback invoked on the background worker thread whenever a new [`SuperJitPack`]
/// finishes compiling and is published.
pub type PackReadyCallback = Arc<dyn Fn(Arc<SuperJitPack>) + Send + Sync>;

struct CachedInputEntry {
    module: InputModule,
    last_used_seq: u64,
}

struct CachedPackEntry {
    pack: Arc<SuperJitPack>,
    bytes: usize,
    last_used_seq: u64,
}

struct BuilderSharedState {
    /// All unique relocatable blocks, fragments, and seeded offline AOT modules accumulated
    /// for the current Super-Module generation, each tagged with an LRU recency sequence.
    accumulated: Vec<CachedInputEntry>,
    accumulated_bytes: usize,
    seen_hashes: HashSet<[u8; 32]>,
    /// File-backed `SuperJitPack` LRU cache bounded by `max_cache_bytes`.
    pack_lru: VecDeque<CachedPackEntry>,
    pack_cache_bytes: usize,
    lru_clock: u64,
    max_cache_bytes: usize,
    /// Live per-function fragment registry driving continuous iterative `fn` coalescing.
    fn_registry: FnCoalesceRegistry,
    fn_remerge_pending: bool,
    aot_seeded_count: usize,
    pending_new_blocks: usize,
    next_compile_idx: usize,
    flush_requested: bool,
    building: bool,
    shutdown: bool,
    latest_pack: Option<Arc<SuperJitPack>>,
    stats: SuperJitBuilderStats,
}

impl BuilderSharedState {
    #[inline]
    fn next_lru_seq(&mut self) -> u64 {
        self.lru_clock = self.lru_clock.wrapping_add(1);
        self.lru_clock
    }

    #[inline]
    fn total_cached_bytes(&self) -> usize {
        self.accumulated_bytes.saturating_add(self.pack_cache_bytes)
    }

    #[inline]
    fn sync_cached_bytes_stat(&mut self) {
        self.stats.cached_bytes = self.total_cached_bytes();
    }

    fn insert_pack(&mut self, pack: Arc<SuperJitPack>) {
        let bytes = pack.manifest.cwasm_bytes.min(usize::MAX as u64) as usize;
        let seq = self.next_lru_seq();
        if let Some(pos) = self
            .pack_lru
            .iter()
            .position(|entry| entry.pack.pack_key == pack.pack_key)
        {
            if let Some(mut existing) = self.pack_lru.remove(pos) {
                self.pack_cache_bytes = self.pack_cache_bytes.saturating_sub(existing.bytes);
                existing.pack = Arc::clone(&pack);
                existing.bytes = bytes;
                existing.last_used_seq = seq;
                self.pack_cache_bytes = self.pack_cache_bytes.saturating_add(bytes);
                self.pack_lru.push_back(existing);
            }
        } else {
            self.pack_cache_bytes = self.pack_cache_bytes.saturating_add(bytes);
            self.pack_lru.push_back(CachedPackEntry {
                pack: Arc::clone(&pack),
                bytes,
                last_used_seq: seq,
            });
        }
        self.latest_pack = Some(pack);
        self.enforce_budget();
    }

    fn evict_one_lru_pack(&mut self, allow_evict_latest: bool) -> usize {
        let latest_key = self.latest_pack.as_ref().map(|p| p.pack_key.as_str());
        let candidate_idx = self
            .pack_lru
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                allow_evict_latest || Some(entry.pack.pack_key.as_str()) != latest_key
            })
            .min_by_key(|(_, entry)| entry.last_used_seq)
            .map(|(idx, _)| idx);

        let Some(idx) = candidate_idx else {
            return 0;
        };
        let Some(removed) = self.pack_lru.remove(idx) else {
            return 0;
        };
        self.pack_cache_bytes = self.pack_cache_bytes.saturating_sub(removed.bytes);
        if self
            .latest_pack
            .as_ref()
            .is_some_and(|p| p.pack_key == removed.pack.pack_key)
        {
            self.latest_pack = self
                .pack_lru
                .iter()
                .max_by_key(|entry| entry.last_used_seq)
                .map(|entry| Arc::clone(&entry.pack));
        }
        self.stats.lru_evictions = self.stats.lru_evictions.saturating_add(1);
        self.stats.lru_evicted_bytes = self
            .stats
            .lru_evicted_bytes
            .saturating_add(removed.bytes as u64);
        self.sync_cached_bytes_stat();
        removed.bytes
    }

    fn evict_one_lru_input(&mut self) -> usize {
        // Evict least-recently-used non-AOT inputs first, then LRU seeded AOT inputs if needed.
        let idx = self
            .accumulated
            .iter()
            .enumerate()
            .filter(|(_, entry)| !entry.module.is_aot_seed)
            .min_by_key(|(_, entry)| entry.last_used_seq)
            .or_else(|| {
                self.accumulated
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, entry)| entry.last_used_seq)
            })
            .map(|(idx, _)| idx);

        let Some(idx) = idx else {
            return 0;
        };
        let removed = self.accumulated.remove(idx);
        let bytes = removed.module.wasm_bytes.len();
        self.accumulated_bytes = self.accumulated_bytes.saturating_sub(bytes);
        self.seen_hashes.remove(&removed.module.sha256);
        if removed.module.is_aot_seed {
            self.aot_seeded_count = self.aot_seeded_count.saturating_sub(1);
        }
        if self.pending_new_blocks > 0 {
            self.pending_new_blocks = self.pending_new_blocks.min(self.accumulated.len());
            self.stats.pending_blocks = self.pending_new_blocks;
        }
        self.stats.lru_evictions = self.stats.lru_evictions.saturating_add(1);
        self.stats.lru_evicted_bytes = self.stats.lru_evicted_bytes.saturating_add(bytes as u64);
        self.sync_cached_bytes_stat();
        bytes
    }

    fn enforce_budget(&mut self) -> usize {
        if self.total_cached_bytes() <= self.max_cache_bytes {
            self.sync_cached_bytes_stat();
            return 0;
        }
        let excess = self.total_cached_bytes().saturating_sub(self.max_cache_bytes);
        self.evict_lru_bytes(excess)
    }

    fn evict_lru_bytes(&mut self, target_bytes: usize) -> usize {
        if target_bytes == 0 {
            return 0;
        }
        let mut reclaimed = 0usize;
        // 1. Evict older non-active file-backed packs first.
        while reclaimed < target_bytes {
            let freed = self.evict_one_lru_pack(false);
            if freed == 0 {
                break;
            }
            reclaimed = reclaimed.saturating_add(freed);
        }
        // 2. Evict least-recently-used accumulated raw `.wasm` inputs.
        while reclaimed < target_bytes {
            let freed = self.evict_one_lru_input();
            if freed == 0 {
                break;
            }
            reclaimed = reclaimed.saturating_add(freed);
        }
        // 3. Under heavy pressure or oversized pack, evict even the latest pack so its `.super.cwasm`
        //    can `munmap` cleanly once no live `Store` holds it.
        while reclaimed < target_bytes {
            let freed = self.evict_one_lru_pack(true);
            if freed == 0 {
                break;
            }
            reclaimed = reclaimed.saturating_add(freed);
        }
        self.sync_cached_bytes_stat();
        reclaimed
    }
}

/// Non-blocking background Super-Module batch coalescer for Tier-1 hot blocks.
///
/// vCPU threads call [`Self::record_block`] in O(1) without blocking; once at least
/// `min_blocks` unique blocks arrive (and after the brief `coalesce_window` settles), a
/// single low-priority background thread (`nanocell-os-super-jit`) links all accumulated
/// blocks, precompiles one `.super.cwasm`, writes it atomically to disk, and publishes the
/// mmap-backed `Arc<SuperJitPack>` atomically.
pub struct SuperJitBuilder {
    shared: Arc<(Mutex<BuilderSharedState>, Condvar)>,
    generation: Arc<AtomicU64>,
    max_blocks: usize,
    min_blocks: usize,
    max_cache_bytes: usize,
    memory_coordinator: Option<Arc<MemoryPressureCoordinator>>,
    shedder_id: Option<ShedderId>,
    worker: Option<JoinHandle<()>>,
}

impl SuperJitBuilder {
    /// Spawn a background [`SuperJitBuilder`] worker thread, eagerly discovering and zero-copy
    /// loading any existing matching `.super.cwasm` pack in `config.cache_dir`.
    pub fn spawn(
        engine: Engine,
        config: SuperJitBuilderConfig,
        on_ready: Option<PackReadyCallback>,
    ) -> Result<Self> {
        let min_blocks = config.min_blocks.max(1);
        let max_blocks = config.max_blocks.max(min_blocks);
        let max_cache_bytes = config.max_cache_bytes.max(1);
        let memory_coordinator = config.memory_coordinator.clone();

        // Warm startup discovery: zero-copy `Module::deserialize_file` of the best cached pack.
        let warm_pack = SuperJitPack::load_best_matching(
            &config.cache_dir,
            &engine,
            config.caps,
            config.verify_sha256_on_load,
        )
        .ok()
        .flatten()
        .map(Arc::new);

        let mut initial_stats = SuperJitBuilderStats {
            cache_budget_bytes: max_cache_bytes,
            ..SuperJitBuilderStats::default()
        };
        let mut state = BuilderSharedState {
            accumulated: Vec::new(),
            accumulated_bytes: 0,
            seen_hashes: HashSet::new(),
            pack_lru: VecDeque::new(),
            pack_cache_bytes: 0,
            lru_clock: 0,
            max_cache_bytes,
            fn_registry: FnCoalesceRegistry::default(),
            fn_remerge_pending: false,
            aot_seeded_count: 0,
            pending_new_blocks: 0,
            next_compile_idx: 0,
            flush_requested: false,
            building: false,
            shutdown: false,
            latest_pack: None,
            stats: SuperJitBuilderStats::default(),
        };

        let initial_gen = if let Some(pack) = warm_pack {
            initial_stats.warm_pack_loaded = true;
            initial_stats.file_backed_loads = 1;
            initial_stats.last_pack_members = pack.member_count();
            initial_stats.last_pack_cwasm_bytes = pack.manifest.cwasm_bytes;
            state.stats = initial_stats;
            state.insert_pack(pack);
            if state.latest_pack.is_some() { 1 } else { 0 }
        } else {
            state.stats = initial_stats;
            0
        };

        let shared = Arc::new((Mutex::new(state), Condvar::new()));
        let generation = Arc::new(AtomicU64::new(initial_gen));

        // Register automatic Stage 2 (`STAGE_HOST_CACHES`) LRU eviction at `PressureLevel::Soft (70%)`.
        let shedder_id = memory_coordinator.as_ref().map(|coord| {
            let weak_shared = Arc::downgrade(&shared);
            coord.register_shedder_fn(STAGE_HOST_CACHES, "super_jit_cache", move |target_bytes| {
                let Some(shared) = weak_shared.upgrade() else {
                    return 0;
                };
                let mut st = lock_or_recover(&shared.0);
                st.evict_lru_bytes(target_bytes)
            })
        });

        let worker_shared = Arc::clone(&shared);
        let worker_gen = Arc::clone(&generation);
        let worker = std::thread::Builder::new()
            .name("nanocell-os-super-jit".to_string())
            .spawn(move || {
                set_super_jit_background_qos();
                run_super_jit_worker(
                    engine,
                    config,
                    min_blocks,
                    max_blocks,
                    worker_shared,
                    worker_gen,
                    on_ready,
                );
            })
            .context("failed to spawn nanocell-os-super-jit worker thread")?;

        Ok(Self {
            shared,
            generation,
            max_blocks,
            min_blocks,
            max_cache_bytes,
            memory_coordinator,
            shedder_id,
            worker: Some(worker),
        })
    }

    /// Lock-free generation counter bumped whenever a new [`SuperJitPack`] is published.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Return the configured strict byte budget for this builder's Super-JIT cache.
    #[inline]
    pub fn cache_budget_bytes(&self) -> usize {
        self.max_cache_bytes
    }

    /// Return the current total bytes tracked across cached packs and accumulated inputs.
    pub fn cached_bytes(&self) -> usize {
        lock_or_recover(&self.shared.0).total_cached_bytes()
    }

    /// Evict least-recently-used Super-JIT entries until at least `target_bytes` have been freed.
    pub fn evict_lru_bytes(&self, target_bytes: usize) -> usize {
        let mut st = lock_or_recover(&self.shared.0);
        st.evict_lru_bytes(target_bytes)
    }

    /// Return the latest mmap-backed [`SuperJitPack`] (warm-loaded or background-built),
    /// refreshing its LRU recency.
    pub fn latest_pack(&self) -> Option<Arc<SuperJitPack>> {
        let mut st = lock_or_recover(&self.shared.0);
        let pack = st.latest_pack.clone();
        if let Some(ref p) = pack {
            let seq = st.next_lru_seq();
            if let Some(entry) = st
                .pack_lru
                .iter_mut()
                .find(|entry| entry.pack.pack_key == p.pack_key)
            {
                entry.last_used_seq = seq;
            }
        }
        pack
    }

    /// Record a Tier-1 relocatable JIT block or `"kwemu.fn"` fragment without blocking the
    /// calling vCPU.
    ///
    /// Automatically updates [`FnCoalesceRegistry`] when `"kwemu.fn"` metadata is present and
    /// triggers continuous iterative re-stitching when a function group gains new fragments.
    /// Enforces the tier-aware `max_cache_bytes` budget and trims LRU entries under
    /// `PressureLevel::Soft` (`>= 70%`).
    /// Returns `true` if newly enqueued, or `false` if deduplicated, oversized, or capped.
    pub fn record_block(&self, wasm_hash: [u8; 32], wasm_bytes: &[u8]) -> bool {
        if wasm_bytes.is_empty()
            || wasm_bytes.len() > MAX_SUPER_INPUT_MODULE_BYTES
            || wasm_bytes.len() > self.max_cache_bytes
        {
            lock_or_recover(&self.shared.0).stats.blocks_skipped_oversized += 1;
            return false;
        }
        // Lightweight custom-section scan outside the lock so vCPUs never hold the mutex
        // during Wasm section header iteration.
        let fn_meta = parse_fn_meta_from_wasm(wasm_bytes).ok().flatten();
        let soft_pressure = self
            .memory_coordinator
            .as_ref()
            .is_some_and(|c| c.cached_level() >= PressureLevel::Soft);

        let mut st = lock_or_recover(&self.shared.0);
        if st.shutdown {
            return false;
        }
        if st.seen_hashes.contains(&wasm_hash) {
            let seq = st.next_lru_seq();
            if let Some(entry) = st
                .accumulated
                .iter_mut()
                .find(|entry| entry.module.sha256 == wasm_hash)
            {
                entry.last_used_seq = seq;
            }
            st.stats.blocks_deduped += 1;
            return false;
        }
        if soft_pressure && st.total_cached_bytes() >= self.max_cache_bytes / 2 {
            let target = wasm_bytes
                .len()
                .max(st.total_cached_bytes().saturating_sub(self.max_cache_bytes / 2));
            let _ = st.evict_lru_bytes(target);
        }
        // Keep room for `max_blocks` online JIT blocks independent of any seeded AOT modules.
        let online_count = st.accumulated.len().saturating_sub(st.aot_seeded_count);
        if online_count >= self.max_blocks {
            return false;
        }
        let compile_idx = st.next_compile_idx;
        st.next_compile_idx += 1;
        let seq = st.next_lru_seq();
        st.seen_hashes.insert(wasm_hash);
        st.accumulated_bytes = st.accumulated_bytes.saturating_add(wasm_bytes.len());
        st.accumulated.push(CachedInputEntry {
            module: InputModule::from_hash_and_bytes(wasm_hash, wasm_bytes.to_vec(), compile_idx),
            last_used_seq: seq,
        });
        st.stats.blocks_recorded += 1;
        let _ = st.enforce_budget();

        let mut trigger_fn_remerge = false;
        if let Some(ref meta) = fn_meta {
            let (should_remerge, _) =
                st.fn_registry
                    .record_fragment(wasm_hash, meta, wasm_bytes.len());
            st.stats.fn_groups_detected = st
                .fn_registry
                .groups
                .values()
                .filter(|g| g.fragment_hashes.len() >= 2)
                .count();
            if should_remerge {
                trigger_fn_remerge = true;
            }
        }

        // Only count as pending if not already covered by the active pack.
        let already_in_pack = st
            .latest_pack
            .as_ref()
            .is_some_and(|p| p.contains_hash(&wasm_hash));
        if !already_in_pack {
            st.pending_new_blocks += 1;
            st.stats.pending_blocks = st.pending_new_blocks;
            if trigger_fn_remerge {
                st.fn_remerge_pending = true;
            }
            if st.pending_new_blocks >= self.min_blocks
                || st.fn_remerge_pending
                || online_count + 1 >= self.max_blocks
            {
                self.shared.1.notify_all();
            }
        }
        true
    }

    /// Record a `"kwemu.fn"` fragment or legacy relocatable JIT block into the continuous
    /// coalescing pipeline (explicit alias of [`Self::record_block`]).
    pub fn record_fragment_or_block(&self, wasm_hash: [u8; 32], wasm_bytes: &[u8]) -> bool {
        self.record_block(wasm_hash, wasm_bytes)
    }

    /// Seed an offline Whole-ELF AOT Wasm module into this builder so subsequent Super-Module
    /// epochs merge the offline AOT module and dynamically discovered online JIT blocks /
    /// stitched functions into ONE unified `.super.cwasm` sharing one `VMContext`,
    /// `env.memory`, `env.guest_va`, and `env.table`.
    pub fn seed_aot_module(&self, wasm_hash: [u8; 32], wasm_bytes: &[u8]) -> bool {
        if wasm_bytes.is_empty()
            || wasm_bytes.len() > MAX_SUPER_AOT_MODULE_BYTES
            || wasm_bytes.len() > self.max_cache_bytes
        {
            lock_or_recover(&self.shared.0).stats.blocks_skipped_oversized += 1;
            return false;
        }
        let mut st = lock_or_recover(&self.shared.0);
        if st.shutdown {
            return false;
        }
        if st.seen_hashes.contains(&wasm_hash) {
            let seq = st.next_lru_seq();
            if let Some(entry) = st
                .accumulated
                .iter_mut()
                .find(|entry| entry.module.sha256 == wasm_hash)
            {
                entry.last_used_seq = seq;
            }
            st.stats.blocks_deduped += 1;
            return false;
        }
        let compile_idx = st.next_compile_idx;
        st.next_compile_idx += 1;
        let seq = st.next_lru_seq();
        st.seen_hashes.insert(wasm_hash);
        st.accumulated_bytes = st.accumulated_bytes.saturating_add(wasm_bytes.len());
        st.accumulated.push(CachedInputEntry {
            module: InputModule::from_aot_hash_and_bytes(
                wasm_hash,
                wasm_bytes.to_vec(),
                compile_idx,
            ),
            last_used_seq: seq,
        });
        st.aot_seeded_count += 1;
        st.stats.aot_seeded_modules += 1;
        let _ = st.enforce_budget();

        let already_in_pack = st
            .latest_pack
            .as_ref()
            .is_some_and(|p| p.contains_hash(&wasm_hash));
        if !already_in_pack {
            st.pending_new_blocks += 1;
            st.stats.pending_blocks = st.pending_new_blocks;
            if st.pending_new_blocks >= self.min_blocks {
                self.shared.1.notify_all();
            }
        }
        true
    }

    /// Convenience wrapper computing SHA-256 and calling [`Self::seed_aot_module`].
    pub fn seed_aot_wasm(&self, wasm_bytes: &[u8]) -> bool {
        self.seed_aot_module(sha256_raw(wasm_bytes), wasm_bytes)
    }

    /// Convenience wrapper computing SHA-256 and calling [`Self::record_block`].
    pub fn record_wasm(&self, wasm_bytes: &[u8]) -> bool {
        self.record_block(sha256_raw(wasm_bytes), wasm_bytes)
    }

    /// Snapshot the current [`FnGroupRecord`] for `fn_entry_pc` (if tracked).
    pub fn fn_group_snapshot(&self, fn_entry_pc: u64) -> Option<FnGroupRecord> {
        lock_or_recover(&self.shared.0)
            .fn_registry
            .groups
            .get(&fn_entry_pc)
            .cloned()
    }

    /// Return the total number of distinct `fn_entry_pc` groups currently tracked.
    pub fn fn_group_count(&self) -> usize {
        lock_or_recover(&self.shared.0).fn_registry.groups.len()
    }

    /// Wake the background worker immediately if any unbuilt blocks are pending.
    pub fn trigger_build(&self) {
        let mut st = lock_or_recover(&self.shared.0);
        if st.pending_new_blocks > 0 || st.fn_remerge_pending {
            st.flush_requested = true;
            self.shared.1.notify_all();
        }
    }

    /// Request an immediate build of any pending blocks and wait up to `timeout` for the
    /// background worker to publish the resulting pack.
    pub fn flush_and_wait(&self, timeout: Duration) -> Option<Arc<SuperJitPack>> {
        let deadline = Instant::now() + timeout;
        let mut st = lock_or_recover(&self.shared.0);
        if st.pending_new_blocks > 0 || st.fn_remerge_pending {
            st.flush_requested = true;
            self.shared.1.notify_all();
        }
        while (st.pending_new_blocks > 0 || st.fn_remerge_pending || st.building) && !st.shutdown {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, timed_out) = condvar_wait_timeout(&self.shared.1, st, deadline - now);
            st = guard;
            if timed_out {
                break;
            }
        }
        st.latest_pack.clone()
    }

    /// Convenience alias for [`Self::flush_and_wait`] returning `true` when a pack is published.
    pub fn flush_now(&self, timeout: Duration) -> bool {
        self.flush_and_wait(timeout).is_some()
    }

    /// Return a point-in-time telemetry snapshot of background coalescing and builds.
    pub fn stats(&self) -> SuperJitBuilderStats {
        lock_or_recover(&self.shared.0).stats.clone()
    }
}

impl Drop for SuperJitBuilder {
    fn drop(&mut self) {
        if let (Some(coord), Some(id)) = (&self.memory_coordinator, self.shedder_id.take()) {
            let _ = coord.unregister_shedder(id);
        }
        {
            let mut st = lock_or_recover(&self.shared.0);
            st.shutdown = true;
            self.shared.1.notify_all();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn run_super_jit_worker(
    engine: Engine,
    config: SuperJitBuilderConfig,
    min_blocks: usize,
    max_blocks: usize,
    shared: Arc<(Mutex<BuilderSharedState>, Condvar)>,
    generation: Arc<AtomicU64>,
    on_ready: Option<PackReadyCallback>,
) {
    let compat_tag = super_engine_compat_tag(&engine);
    loop {
        // 1. Wait until shutdown, flush_requested, continuous fn re-merge, or `pending_new_blocks >= min_blocks`.
        let snapshot: Vec<InputModule> = {
            let mut st = lock_or_recover(&shared.0);
            while !st.shutdown
                && !(st.flush_requested && (st.pending_new_blocks > 0 || st.fn_remerge_pending))
                && !st.fn_remerge_pending
                && st.pending_new_blocks < min_blocks
            {
                st = condvar_wait(&shared.1, st);
            }
            if st.shutdown {
                break;
            }

            // 2. Coalescing grace window so rapid bursts (e.g. awk loop compiling 139 blocks or
            //    multiple sibling fragments arriving together) merge into a single Super-Module.
            let online_count = st.accumulated.len().saturating_sub(st.aot_seeded_count);
            if !st.flush_requested
                && !config.coalesce_window.is_zero()
                && online_count < max_blocks
            {
                let deadline = Instant::now() + config.coalesce_window;
                while !st.shutdown
                    && !st.flush_requested
                    && st.accumulated.len().saturating_sub(st.aot_seeded_count) < max_blocks
                {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (guard, timed_out) = condvar_wait_timeout(&shared.1, st, deadline - now);
                    st = guard;
                    if timed_out {
                        break;
                    }
                }
                if st.shutdown {
                    break;
                }
            }

            if (st.pending_new_blocks == 0 && !st.fn_remerge_pending) || st.accumulated.is_empty() {
                st.flush_requested = false;
                st.fn_remerge_pending = false;
                continue;
            }

            st.building = true;
            st.flush_requested = false;
            st.fn_remerge_pending = false;
            st.pending_new_blocks = 0;
            st.stats.pending_blocks = 0;
            st.stats.builds_started += 1;
            st.accumulated
                .iter()
                .map(|entry| entry.module.clone())
                .collect()
        };

        // 3. Link + reassemble fragments + precompile + atomically save + zero-copy deserialize OUTSIDE the lock!
        let build_res = SuperJitPack::build_and_save(
            &config.cache_dir,
            &engine,
            config.caps,
            &snapshot,
            &config.link_options,
        );
        drop(snapshot);

        let ready_pack = {
            let mut st = lock_or_recover(&shared.0);
            match build_res {
                Ok((pack, precompile_ms)) => {
                    st.stats.builds_succeeded += 1;
                    st.stats.coalesce_epochs += 1;
                    st.stats.file_backed_loads += 1;
                    st.stats.total_link_ms += pack.manifest.stats.link_ms;
                    st.stats.total_precompile_ms += precompile_ms;
                    st.stats.last_pack_members = pack.member_count();
                    st.stats.last_pack_cwasm_bytes = pack.manifest.cwasm_bytes;
                    st.stats.fn_groups_detected = pack.manifest.stats.fn_groups_detected;
                    st.stats.fragments_reassembled = pack.manifest.stats.fragments_reassembled;
                    st.stats.functions_stitched = pack.manifest.stats.functions_stitched;
                    st.stats.hot_cold_outlined_fns = pack.manifest.stats.hot_cold_outlined_fns;
                    st.stats.intra_fn_hops_eliminated = pack.manifest.stats.intra_fn_hops_eliminated;
                    st.stats.aot_seeded_modules = pack.manifest.stats.aot_seeded_modules as u64;
                    st.fn_registry.mark_epoch_published();
                    let arc_pack = Arc::new(pack);
                    st.insert_pack(Arc::clone(&arc_pack));
                    generation.fetch_add(1, Ordering::Release);
                    st.latest_pack.clone()
                }
                Err(_) => {
                    st.stats.builds_failed += 1;
                    None
                }
            }
        };

        if let Some(pack) = ready_pack {
            if config.max_packs_on_disk > 0 {
                let _ = SuperJitPack::prune_old_packs(
                    &config.cache_dir,
                    &compat_tag,
                    config.caps,
                    config.max_packs_on_disk,
                );
            }
            if let Some(ref cb) = on_ready {
                cb(pack);
            }
        }

        {
            let mut st = lock_or_recover(&shared.0);
            st.building = false;
            shared.1.notify_all();
        }
    }
}

// ---------------------------------------------------------------------------
// Internal Parsing, Sandbox Validation & PC-Flow Analysis
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CanonFuncType {
    params: Vec<ValType>,
    results: Vec<ValType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModKind {
    RegionV2,
    RegionV1,
    SelfLoop,
    SingleBlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitKind {
    Done,
    Select,
    Side,
    Syscall,
}

impl ExitKind {
    fn weight(self) -> f64 {
        match self {
            ExitKind::Done => 3.0,
            ExitKind::Select => 2.0,
            ExitKind::Side => 1.0,
            ExitKind::Syscall => 0.5,
        }
    }
}

#[derive(Debug, Clone)]
struct RawEdge {
    fn_idx: usize,
    target_pc: u64,
    kind: ExitKind,
}

struct ParsedGlobal {
    ty: GlobalType,
    init_expr: ConstExpr,
}

struct ParsedFuncBody {
    locals: Vec<(u32, ValType)>,
    total_locals: u32,
    body_bytes_len: usize,
    /// Byte offset of body start in original module (for relative branch-hint offsets).
    body_start: u64,
    /// Raw slice range in `InputModule::wasm_bytes` for re-parsing operators during emit.
    body_range: std::ops::Range<usize>,
}

struct ParsedModule {
    sha256: [u8; 32],
    sha256_hex: String,
    compile_idx: usize,
    wasm_bytes: Vec<u8>,
    mem0_ty: Option<MemoryType>,
    guest_va_ty: Option<MemoryType>,
    table_ty: Option<TableType>,
    types: Vec<CanonFuncType>,
    func_type_indices: Vec<u32>,
    entry_func_idx: u32,
    is_aot_module: bool,
    exported_funcs: Vec<(String, u32)>,
    exported_globals: Vec<(String, u32)>,
    fn_meta: FnFragmentMeta,
    globals: Vec<ParsedGlobal>,
    /// `local_func_idx -> (old_rel_offset -> taken)`
    branch_hints: HashMap<u32, HashMap<u32, bool>>,
    total_branch_hints: usize,
    code_bytes: usize,
    bodies: Vec<ParsedFuncBody>,
    kind: ModKind,
    has_loop: bool,
    own_pcs: Vec<u64>,
    raw_edges: Vec<RawEdge>,
}

#[derive(Debug, Clone)]
enum AbsVal {
    Dyn,
    Const(u64),
    LNpc,
    Select(Option<u64>, Option<u64>),
}

impl AbsVal {
    fn as_const(&self) -> Option<u64> {
        match *self {
            AbsVal::Const(v) => Some(v),
            _ => None,
        }
    }
}

struct ControlFrame {
    base: usize,
    n_results: usize,
}

struct IdentityReencode;

impl Reencode for IdentityReencode {
    type Error = std::convert::Infallible;
}

struct SuperReencoder<'a> {
    func_base: u32,
    global_base: u32,
    type_map: &'a [u32],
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

fn convert_val_type(vt: wasmparser::ValType) -> Result<ValType> {
    let mut id = IdentityReencode;
    reencode::utils::val_type(&mut id, vt)
        .map_err(|e| format_err!("unsupported val type: {e}"))
}

fn unify_memory_type(base: &mut MemoryType, incoming: MemoryType) -> bool {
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

fn unify_table_type(base: &mut TableType, incoming: TableType) -> bool {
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

fn parse_single_module(input: &InputModule, enforce_sandbox_ops: bool) -> Result<ParsedModule> {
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
struct WeightedEdge {
    to: usize,
    count: usize,
    weight: f64,
}

fn compute_tarjan_scc(n: usize, adj: &[Vec<WeightedEdge>]) -> Vec<Vec<usize>> {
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

struct LayoutMetrics {
    mean_span_bytes: f64,
    within_64k_pct: f64,
    adjacent_edges: usize,
}

fn eval_layout_metrics(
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

struct PgoPlan {
    order: Vec<usize>,
    latest_pc_owner: HashMap<u64, usize>,
    scc_count: usize,
    multi_node_sccs: usize,
    const_exit_sites: usize,
    resolved_edges: usize,
    naive_metrics: LayoutMetrics,
    pgo_metrics: LayoutMetrics,
}

fn compute_pgo_layout(modules: &[ParsedModule], enable_pgo: bool) -> PgoPlan {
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

struct TailCallMatch {
    len: usize,
    lt_local: u32,
    type_index: u32,
    has_i32_wrap: bool,
}

/// Match `kwemu`'s `Emit.tailCallSlot(lt)` sequence:
/// `local.get 0; local.get 1; local.get 2; local.get 3; local.get $lt; i64.const 48; i64.shr_u; [i32.wrap_i64]; return_call_indirect type T table 0`
fn match_tail_call_slot(ops: &[(Operator<'_>, u32)], i: usize) -> Option<TailCallMatch> {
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

fn is_kwemu_entry_type(ty: &CanonFuncType) -> bool {
    ty.params == [ValType::I64, ValType::I64, ValType::I64, ValType::I64]
        && ty.results == [ValType::I64]
}

// ---------------------------------------------------------------------------
// Fragment-to-Function Reassembly Pass (`reassemble_fn_groups`) & Stitched
// Function Emission (Flat `loop + br_table` + Zero-Spill `cpu.x[]` Cache)
// ---------------------------------------------------------------------------

struct StitchedFnGroup {
    group_id: usize,
    #[allow(dead_code)]
    fn_entry_pc: u64,
    /// Ordered module indices (`ord_j`) stitched into this unified function (`len >= 2`).
    hot_core_ord: Vec<usize>,
    /// Ordered module indices (`ord_j`) outlined as individual helper functions (over budget
    /// or explicitly tagged `FN_FLAG_COLD_OUTLINE`).
    #[allow(dead_code)]
    cold_outlined_ord: Vec<usize>,
}

struct FnReassemblyPlan {
    groups: Vec<StitchedFnGroup>,
    /// Maps `ord_j -> (group_idx, frag_idx_within_hot_core)` for every stitched fragment.
    ord_to_stitched: HashMap<usize, (usize, u32)>,
    fn_groups_detected: usize,
    fragments_reassembled: usize,
    functions_stitched: usize,
    hot_cold_outlined_fns: usize,
}

fn can_stitch_fragment(pm: &ParsedModule) -> bool {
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
fn reassemble_fn_groups(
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
enum StackOrigin {
    Other,
    LX,
    LCpu,
    LCpuNonNeg,
    LIrq,
    SmallNonNeg,
}

#[derive(Default)]
struct PtrLocalAliases {
    x32: HashSet<u32>,
    cpu32: HashSet<u32>,
    irq32: HashSet<u32>,
    param0_mutated: bool,
    param1_mutated: bool,
    param2_mutated: bool,
}

fn find_ptr_aliases(ops: &[(Operator<'_>, u32)]) -> PtrLocalAliases {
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

fn pop_origin(stack: &mut Vec<StackOrigin>, frames: &[ControlFrame]) -> StackOrigin {
    let base = frames.last().map_or(0, |f| f.base);
    if stack.len() > base {
        stack.pop().unwrap_or(StackOrigin::Other)
    } else {
        StackOrigin::Other
    }
}

fn peek_origin_from_top(stack: &[StackOrigin], frames: &[ControlFrame], depth: usize) -> StackOrigin {
    let base = frames.last().map_or(0, |f| f.base);
    if stack.len() > base + depth {
        stack[stack.len() - 1 - depth]
    } else {
        StackOrigin::Other
    }
}

fn step_stack_origin(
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

fn memarg_of_mem_op(op: &Operator<'_>) -> Option<(wasmparser::MemArg, bool, bool)> {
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

fn is_disjoint_from_cpu_x(origin: StackOrigin, memarg: wasmparser::MemArg) -> bool {
    if memarg.target != ParseMemArgTarget::Memory(0) {
        return true;
    }
    match origin {
        StackOrigin::LIrq => true,
        StackOrigin::LX | StackOrigin::LCpu | StackOrigin::LCpuNonNeg => memarg.offset >= 256,
        _ => false,
    }
}

fn cpu_x_reg_slot(origin: StackOrigin, memarg: wasmparser::MemArg) -> Option<u32> {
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

fn analyze_fn_group_reg_cache(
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

fn find_live_in_declared_locals(ops: &[(Operator<'_>, u32)], param_count: u32) -> Vec<u32> {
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

fn emit_zero_local(func: &mut Function, local_idx: u32, vt: ValType) {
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

fn remap_local_inst<'a>(inst: Instruction<'a>, local_map: &[u32]) -> Instruction<'a> {
    match inst {
        Instruction::LocalGet(l) => Instruction::LocalGet(local_map[l as usize]),
        Instruction::LocalSet(l) => Instruction::LocalSet(local_map[l as usize]),
        Instruction::LocalTee(l) => Instruction::LocalTee(local_map[l as usize]),
        other => other,
    }
}

fn emit_flush_dirty_regs(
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

struct StitchedEmitContext<'a> {
    parsed_all: &'a [ParsedModule],
    plan: &'a PgoPlan,
    orig_to_ordered: &'a [usize],
    per_ord_type_map: &'a [Vec<u32>],
    dedup_types: &'a [CanonFuncType],
    func_base: &'a [u32],
    global_base: &'a [u32],
    entry_func_global: &'a [u32],
    ord_to_stitched: &'a HashMap<usize, (usize, u32)>,
    opts: &'a SuperLinkOptions,
    has_memory: bool,
    is_mem32: bool,
    has_table: bool,
    any_input_branch_hints: bool,
}

struct StitchedEmitResult {
    func: Function,
    hints: Vec<EncBranchHint>,
    rewritten_chain_sites: usize,
    direct_call_guards: usize,
    intra_fn_hops_eliminated: usize,
}

/// Emit ONE unified Wasm function `$fn_merged_{group_id}` stitching all fragments in
/// `group.hot_core_ord` via a flat `loop + br_table` dispatcher, shared typed local pool,
/// zero-spill `cpu.x[]` register shadow cache, SMC-safe `$g_tidx` intra-function `br $dispatch`
/// rewrites, and guarded direct `return_call` to cold-outlined / external targets.
fn emit_stitched_fn_group(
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

#[cfg(test)]
mod tests {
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
}
