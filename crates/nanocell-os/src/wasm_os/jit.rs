//! Cranelift-backed `kw_host_jit_*` implementation for `unkernel`'s `kwemu` aarch64 JIT.
//!
//! Each compiled ARM64 basic block is emitted by the guest kernel as a small Wasm module
//! importing `env.memory` and `env.table` and exporting function `f`. Blocks are validated
//! structurally, compiled through a two-tier Cranelift pipeline under a bounded budget, and
//! synchronized across per-task `Store`s using a lock-free epoch check on task resume:
//!
//! - **Tier-0 Fast Baseline** (`tier0_jit_engine()`): `OptLevel::None` + `single_pass` regalloc
//!   with alias analysis and LICM disabled, precompiled and deserialized directly into the
//!   ABI-compatible `shared_engine()` (`OptLevel::Speed`) for low-latency first execution.
//! - **Tier-1 Background Optimizing Recompiler**: a lazy process-wide worker thread
//!   (`nanocell-os-jit-tier1`) recompiles blocks with full `OptLevel::Speed` backtracking
//!   regalloc, upgrades the process-wide cache, persists compiled artifacts to the disk JIT
//!   packfile, and atomically swaps live matching slots via an epoch bump.
//! - **Persistent Disk JIT Cache**: append-only binary packfile keyed by
//!   `Engine::precompile_compatibility_hash()` with lazy per-hash deserialization on hit.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak, mpsc};
use std::time::Instant;

use sha2::{Digest, Sha256};
use wasmtime::{
    AsContextMut, Engine, Extern, Instance, Module, OptLevel, Ref, Result, SharedMemory, Table,
    Val, format_err,
};

use crate::config::JitStatsSnapshot;
use crate::paths::{expand_tilde, resolve_os_image_cache_dir};
use crate::wasm_os::artifacts::engine_compat_tag;
use crate::wasm_os::sync_util::lock_or_recover;

const CAP_AVAILABLE: i32 = 1;
const CAP_MEM32: i32 = 2;
const CAP_SHARED: i32 = 8;
const CAP_TABLE: i32 = 16;
const CAP_SIMD: i32 = 32;
const WARM_FLAG: i32 = 1;

pub(crate) const MAX_JIT_MODULE_BYTES: usize = 64 * 1024;
const MAX_JIT_FUNCTIONS: u32 = 8;
const MAX_LIVE_JIT_SLOTS: usize = 16_384;
const MAX_JIT_INPUT_BYTES: usize = 32 << 20;
const MAX_JIT_NATIVE_BYTES: usize = 128 << 20;
const MAX_JIT_INSTANCES: usize = 65_536;
const MAX_GLOBAL_JIT_CACHE_ENTRIES: usize = 2048;
const MAX_GLOBAL_JIT_CACHE_BYTES: usize = 64 << 20;
const MAX_NEGATIVE_JIT_CACHE_ENTRIES: usize = 256;

const TIER1_QUEUE_CAP: usize = 256;
const MAX_WAITERS_PER_HASH: usize = 64;

const DISK_JIT_MAGIC: &[u8; 8] = b"NCJIT01\0";
const DISK_JIT_RECORD_HEADER_BYTES: usize = 32 + 4 + 8;
const MAX_DISK_JIT_CACHE_BYTES: usize = 64 << 20;
const MAX_DISK_JIT_CACHE_ENTRIES: usize = 2048;
const MAX_DISK_JIT_ENTRY_BYTES: usize = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JitTier {
    Tier0,
    Tier1,
}

#[derive(Clone, Copy)]
enum JitImportLayout {
    None,
    Mem,
    Table,
    MemTable,
    TableMem,
}

#[derive(Clone)]
struct CachedJitModule {
    module: Module,
    import_layout: JitImportLayout,
    native_bytes: usize,
    tier: JitTier,
}

enum GlobalJitLookup {
    Hit(CachedJitModule),
    NegativeHit,
    Miss,
}

#[derive(Default)]
struct GlobalJitModuleCache {
    map: HashMap<[u8; 32], CachedJitModule>,
    order: VecDeque<[u8; 32]>,
    total_native_bytes: usize,
    /// Bounded negative compilation/validation cache so malformed or invalid Wasm blocks
    /// do not repeatedly re-enter validation or Cranelift.
    failed_hashes: HashSet<[u8; 32]>,
    failed_order: VecDeque<[u8; 32]>,
    negative_cache_hits: AtomicU64,
}

impl GlobalJitModuleCache {
    fn get(&self, key: &[u8; 32], engine: &Engine) -> Option<CachedJitModule> {
        let entry = self.map.get(key)?;
        Engine::same(engine, entry.module.engine()).then(|| entry.clone())
    }

    fn lookup(&self, key: &[u8; 32], engine: &Engine) -> GlobalJitLookup {
        if let Some(hit) = self.get(key, engine) {
            return GlobalJitLookup::Hit(hit);
        }
        if self.failed_hashes.contains(key) {
            self.negative_cache_hits.fetch_add(1, Ordering::Relaxed);
            return GlobalJitLookup::NegativeHit;
        }
        GlobalJitLookup::Miss
    }

    #[cfg(test)]
    fn is_failed(&self, key: &[u8; 32]) -> bool {
        self.failed_hashes.contains(key)
    }

    fn record_failure(&mut self, key: [u8; 32]) {
        if self.map.contains_key(&key) {
            return;
        }
        if self.failed_hashes.insert(key) {
            self.failed_order.push_back(key);
            while self.failed_hashes.len() > MAX_NEGATIVE_JIT_CACHE_ENTRIES {
                let Some(evict_key) = self.failed_order.pop_front() else {
                    break;
                };
                self.failed_hashes.remove(&evict_key);
            }
        }
    }

    fn insert(&mut self, key: [u8; 32], entry: CachedJitModule) {
        if entry.native_bytes > MAX_GLOBAL_JIT_CACHE_BYTES {
            return;
        }
        self.failed_hashes.remove(&key);
        if let Some(prev) = self.map.get(&key) {
            // Never downgrade an existing Tier-1 entry for the same engine back to Tier-0.
            if prev.tier == JitTier::Tier1
                && entry.tier == JitTier::Tier0
                && Engine::same(prev.module.engine(), entry.module.engine())
            {
                return;
            }
        }
        if let Some(prev) = self.map.insert(key, entry.clone()) {
            self.total_native_bytes = self.total_native_bytes.saturating_sub(prev.native_bytes);
            self.total_native_bytes = self.total_native_bytes.saturating_add(entry.native_bytes);
            return;
        }
        self.total_native_bytes = self.total_native_bytes.saturating_add(entry.native_bytes);
        self.order.push_back(key);
        while self.map.len() > MAX_GLOBAL_JIT_CACHE_ENTRIES
            || self.total_native_bytes > MAX_GLOBAL_JIT_CACHE_BYTES
        {
            let Some(evict_key) = self.order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.map.remove(&evict_key) {
                self.total_native_bytes =
                    self.total_native_bytes.saturating_sub(evicted.native_bytes);
            }
        }
    }
}

static GLOBAL_JIT_CACHE: OnceLock<Mutex<GlobalJitModuleCache>> = OnceLock::new();

fn global_jit_cache() -> &'static Mutex<GlobalJitModuleCache> {
    GLOBAL_JIT_CACHE.get_or_init(|| Mutex::new(GlobalJitModuleCache::default()))
}

/// Fast Tier-0 Cranelift baseline [`Engine`] configured to be binary ABI-compatible with
/// `vm::shared_engine()` (`OptLevel::Speed`), using `OptLevel::None` + single-pass regalloc
/// and disabling LICM and alias analysis to minimize first-compile latency.
fn tier0_jit_engine() -> Result<Engine> {
    static ENGINE: OnceLock<std::result::Result<Engine, String>> = OnceLock::new();
    let cached = ENGINE.get_or_init(|| {
        let mut cfg = crate::wasm_os::vm::base_vm_config();
        cfg.parallel_compilation(false);
        cfg.cranelift_opt_level(OptLevel::None);
        // SAFETY: Valid Cranelift backend settings that only trade codegen optimization effort
        // for compile speed while preserving full ABI compatibility with `shared_engine()`.
        unsafe {
            cfg.cranelift_flag_set("regalloc_algorithm", "single_pass");
            cfg.cranelift_flag_set("enable_alias_analysis", "false");
            cfg.cranelift_flag_set("enable_licm", "false");
        }
        Engine::new(&cfg).map_err(|e| format!("failed to initialize Tier-0 JIT engine: {e}"))
    });
    cached.clone().map_err(|e| format_err!("{e}"))
}

fn compile_tier0(engine: &Engine, wasm_bytes: &[u8]) -> Result<(Module, JitTier)> {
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

// ---------------------------------------------------------------------------
// Persistent Disk JIT Cache
// ---------------------------------------------------------------------------

fn fnv1a_64_record(hash: &[u8; 32], len: u32, payload: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = OFFSET_BASIS;
    for &b in hash
        .iter()
        .chain(len.to_le_bytes().iter())
        .chain(payload.iter())
    {
        h ^= u64::from(b);
        h = h.wrapping_mul(PRIME);
    }
    h
}

fn open_private_read_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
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
            "JIT cache path is not a regular file",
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
                "JIT cache file owner or permissions are not private",
            ));
        }
    }
    Ok(file)
}

fn open_private_append_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "JIT cache path is not a regular file",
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
                "JIT cache file owner or permissions are not private",
            ));
        }
    }
    Ok(file)
}

fn truncate_private_file(path: &Path, new_len: u64) {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    if let Ok(file) = opts.open(path) {
        let _ = file.set_len(new_len);
    }
}

#[derive(Clone, Copy)]
struct DiskJitIndexEntry {
    offset: u64,
    len: u32,
    checksum: u64,
}

struct DiskJitCache {
    path: PathBuf,
    read_file: Option<File>,
    entries: HashMap<[u8; 32], DiskJitIndexEntry>,
    file_bytes: usize,
    initialized_header: bool,
    writable: bool,
}

impl DiskJitCache {
    fn packfile_path(cache_root: &Path, compat_tag: &str) -> PathBuf {
        cache_root.join(format!("jit-cache-{compat_tag}.bin"))
    }

    fn open_or_load(cache_root: &Path, compat_tag: &str) -> Self {
        let path = Self::packfile_path(cache_root, compat_tag);
        let mut file = match open_private_read_file(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Self {
                    path,
                    read_file: None,
                    entries: HashMap::new(),
                    file_bytes: 0,
                    initialized_header: false,
                    writable: true,
                };
            }
            Err(_) => {
                // Path exists but is not a private regular file (e.g. symlink or loose perms).
                return Self {
                    path,
                    read_file: None,
                    entries: HashMap::new(),
                    file_bytes: 0,
                    initialized_header: false,
                    writable: false,
                };
            }
        };

        let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if file_len == 0 {
            return Self {
                path,
                read_file: Some(file),
                entries: HashMap::new(),
                file_bytes: 0,
                initialized_header: false,
                writable: true,
            };
        }

        let effective_len = file_len.min(MAX_DISK_JIT_CACHE_BYTES as u64);
        let mut magic = [0u8; 8];
        if effective_len < DISK_JIT_MAGIC.len() as u64
            || file.read_exact(&mut magic).is_err()
            || &magic != DISK_JIT_MAGIC
        {
            // Invalid header: reset to empty so future appends write a clean packfile.
            drop(file);
            truncate_private_file(&path, 0);
            return Self {
                path,
                read_file: None,
                entries: HashMap::new(),
                file_bytes: 0,
                initialized_header: false,
                writable: true,
            };
        }

        // Lazy header-only scan: seek past payloads so startup is O(entries) instead of reading
        // and checksumming up to 64 MiB eagerly into RAM. Full FNV-1a checksum is verified on hit.
        let mut entries = HashMap::new();
        let mut pos = DISK_JIT_MAGIC.len() as u64;
        let mut stopped_on_corruption = false;
        let mut hdr = [0u8; DISK_JIT_RECORD_HEADER_BYTES];

        while pos < effective_len && entries.len() < MAX_DISK_JIT_CACHE_ENTRIES {
            let Some(hdr_end) = pos.checked_add(DISK_JIT_RECORD_HEADER_BYTES as u64) else {
                stopped_on_corruption = true;
                break;
            };
            if hdr_end > effective_len || file.read_exact(&mut hdr).is_err() {
                stopped_on_corruption = true;
                break;
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&hdr[0..32]);
            let len = u32::from_le_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]);
            let checksum = u64::from_le_bytes([
                hdr[36], hdr[37], hdr[38], hdr[39], hdr[40], hdr[41], hdr[42], hdr[43],
            ]);
            let payload_len = len as usize;
            if payload_len == 0 || payload_len > MAX_DISK_JIT_ENTRY_BYTES {
                stopped_on_corruption = true;
                break;
            }
            let Some(rec_end) = hdr_end.checked_add(u64::from(len)) else {
                stopped_on_corruption = true;
                break;
            };
            if rec_end > effective_len {
                stopped_on_corruption = true;
                break;
            }
            if file.seek(SeekFrom::Start(rec_end)).is_err() {
                stopped_on_corruption = true;
                break;
            }
            entries.insert(
                hash,
                DiskJitIndexEntry {
                    offset: hdr_end,
                    len,
                    checksum,
                },
            );
            pos = rec_end;
        }

        // Trim corrupted/truncated trailing bytes so future appends remain readable on reload.
        let tracked_file_bytes = if stopped_on_corruption && pos < file_len {
            truncate_private_file(&path, pos);
            pos as usize
        } else if pos < file_len {
            // File already reached max size/entries cap without corruption; preserve actual
            // file length so `append` never computes an incorrect payload offset.
            usize::try_from(file_len).unwrap_or(MAX_DISK_JIT_CACHE_BYTES)
        } else {
            pos as usize
        };

        Self {
            path,
            read_file: Some(file),
            entries,
            file_bytes: tracked_file_bytes,
            initialized_header: true,
            writable: true,
        }
    }

    fn get_bytes(&mut self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        let entry = *self.entries.get(hash)?;
        let file = match self.read_file.as_mut() {
            Some(f) => f,
            None => {
                let f = open_private_read_file(&self.path).ok()?;
                self.read_file.insert(f)
            }
        };
        let mut buf = vec![0u8; entry.len as usize];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            if file.read_exact_at(&mut buf, entry.offset).is_err() {
                self.entries.remove(hash);
                return None;
            }
        }
        #[cfg(not(unix))]
        {
            if file.seek(SeekFrom::Start(entry.offset)).is_err()
                || file.read_exact(&mut buf).is_err()
            {
                self.entries.remove(hash);
                return None;
            }
        }
        if fnv1a_64_record(hash, entry.len, &buf) != entry.checksum {
            self.entries.remove(hash);
            return None;
        }
        Some(buf)
    }

    fn remove_in_memory(&mut self, hash: &[u8; 32]) {
        self.entries.remove(hash);
    }

    fn append(&mut self, hash: [u8; 32], cwasm_bytes: &[u8]) -> bool {
        if !self.writable
            || self.entries.contains_key(&hash)
            || self.entries.len() >= MAX_DISK_JIT_CACHE_ENTRIES
            || cwasm_bytes.is_empty()
            || cwasm_bytes.len() > MAX_DISK_JIT_ENTRY_BYTES
        {
            return false;
        }
        let Ok(len_u32) = u32::try_from(cwasm_bytes.len()) else {
            return false;
        };
        let header_bytes = if self.initialized_header {
            0
        } else {
            DISK_JIT_MAGIC.len()
        };
        let record_bytes = DISK_JIT_RECORD_HEADER_BYTES + cwasm_bytes.len();
        let total_write = header_bytes + record_bytes;
        if self.file_bytes.saturating_add(total_write) > MAX_DISK_JIT_CACHE_BYTES {
            return false;
        }

        if let Some(parent) = self.path.parent()
            && fs::create_dir_all(parent).is_err()
        {
            return false;
        }

        let checksum = fnv1a_64_record(&hash, len_u32, cwasm_bytes);
        let mut buf = Vec::with_capacity(total_write);
        if !self.initialized_header {
            buf.extend_from_slice(DISK_JIT_MAGIC);
        }
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(&len_u32.to_le_bytes());
        buf.extend_from_slice(&checksum.to_le_bytes());
        buf.extend_from_slice(cwasm_bytes);

        let Ok(mut file) = open_private_append_file(&self.path) else {
            return false;
        };
        if file.write_all(&buf).is_err() {
            return false;
        }

        let payload_offset =
            (self.file_bytes + header_bytes + DISK_JIT_RECORD_HEADER_BYTES) as u64;
        self.initialized_header = true;
        self.file_bytes = self.file_bytes.saturating_add(buf.len());
        self.entries.insert(
            hash,
            DiskJitIndexEntry {
                offset: payload_offset,
                len: len_u32,
                checksum,
            },
        );
        true
    }
}

#[derive(Default)]
struct DiskJitCacheManager {
    configured_root: Option<PathBuf>,
    explicitly_disabled: bool,
    stores: HashMap<String, DiskJitCache>,
}

impl DiskJitCacheManager {
    fn resolve_root(&mut self) -> Option<PathBuf> {
        if self.explicitly_disabled {
            return None;
        }
        if let Some(ref root) = self.configured_root {
            return Some(root.clone());
        }
        if let Ok(raw) = std::env::var("NANOCELL_JIT_CACHE_DIR") {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("0")
                || trimmed.eq_ignore_ascii_case("off")
                || trimmed.eq_ignore_ascii_case("false")
                || trimmed.eq_ignore_ascii_case("none")
            {
                self.explicitly_disabled = true;
                return None;
            }
            if !trimmed.is_empty() {
                let root = expand_tilde(Path::new(trimmed));
                self.configured_root = Some(root.clone());
                return Some(root);
            }
        }
        #[cfg(not(test))]
        {
            let root = resolve_os_image_cache_dir(None, None);
            self.configured_root = Some(root.clone());
            Some(root)
        }
        #[cfg(test)]
        {
            // Keep unit tests isolated unless explicitly configured via `configure_disk_jit_cache`.
            let _ = resolve_os_image_cache_dir;
            None
        }
    }

    fn store_for_engine_mut(&mut self, engine: &Engine) -> Option<&mut DiskJitCache> {
        let root = self.resolve_root()?;
        let tag = engine_compat_tag(engine);
        Some(
            self.stores
                .entry(tag.clone())
                .or_insert_with(|| DiskJitCache::open_or_load(&root, &tag)),
        )
    }
}

fn disk_jit_cache_manager() -> &'static Mutex<DiskJitCacheManager> {
    static MGR: OnceLock<Mutex<DiskJitCacheManager>> = OnceLock::new();
    MGR.get_or_init(|| Mutex::new(DiskJitCacheManager::default()))
}

/// Configure (and lazily load the index for) the persistent disk JIT packfile cache at
/// `<cache_root>/jit-cache-<compat_tag>.bin`, keyed by `Engine::precompile_compatibility_hash()`.
#[allow(dead_code)]
pub(crate) fn configure_disk_jit_cache(cache_root: &Path, engine: &Engine) {
    let tag = engine_compat_tag(engine);
    let mut mgr = lock_or_recover(disk_jit_cache_manager());
    mgr.explicitly_disabled = false;
    if mgr.configured_root.as_deref() != Some(cache_root) {
        mgr.configured_root = Some(cache_root.to_path_buf());
        mgr.stores.clear();
    }
    mgr.stores
        .entry(tag.clone())
        .or_insert_with(|| DiskJitCache::open_or_load(cache_root, &tag));
}

fn try_load_from_disk_cache(
    engine: &Engine,
    wasm_hash: &[u8; 32],
) -> Option<(Module, JitImportLayout, usize)> {
    let raw_bytes = {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        mgr.store_for_engine_mut(engine)?.get_bytes(wasm_hash)?
    };
    // Deserialize outside the disk cache lock so concurrent lookups/appends never block.
    // SAFETY: `raw_bytes` was loaded from a private `0600` owner-verified packfile keyed by
    // `engine_compat_tag(engine)` and checksum-verified with FNV-1a 64-bit; Wasmtime validates
    // ELF/header compatibility before mapping executable code.
    let module = match unsafe { Module::deserialize(engine, &raw_bytes) } {
        Ok(m) => m,
        Err(_) => {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            if let Some(store) = mgr.store_for_engine_mut(engine) {
                store.remove_in_memory(wasm_hash);
            }
            return None;
        }
    };
    let import_layout = inspect_jit_import_layout(&module).ok()?;
    let image = module.image_range();
    let native_bytes = (image.end as usize).saturating_sub(image.start as usize);
    Some((module, import_layout, native_bytes))
}

fn persist_tier1_to_disk_cache(engine: &Engine, wasm_hash: [u8; 32], precompiled: &[u8]) {
    let mut mgr = lock_or_recover(disk_jit_cache_manager());
    if let Some(store) = mgr.store_for_engine_mut(engine) {
        store.append(wasm_hash, precompiled);
    }
}

// ---------------------------------------------------------------------------
// Tier-1 Background Optimizing Recompiler
// ---------------------------------------------------------------------------

struct Tier1Job {
    wasm_hash: [u8; 32],
    wasm_bytes: Vec<u8>,
    engine: Engine,
}

type WaiterList = Vec<(Weak<SharedJitCore>, u32)>;
type InFlightMap = HashMap<[u8; 32], WaiterList>;

struct Tier1Dispatcher {
    tx: mpsc::SyncSender<Tier1Job>,
    in_flight: Arc<Mutex<InFlightMap>>,
    tier1_queue_depth: Arc<AtomicU64>,
    tier1_dropped: AtomicU64,
    tier1_deduped: AtomicU64,
}

impl Tier1Dispatcher {
    fn enqueue(
        &self,
        wasm_hash: [u8; 32],
        wasm_bytes: &[u8],
        engine: &Engine,
        slot: u32,
        core: Weak<SharedJitCore>,
    ) {
        let mut in_flight = lock_or_recover(&self.in_flight);
        if let Some(waiters) = in_flight.get_mut(&wasm_hash) {
            self.tier1_deduped.fetch_add(1, Ordering::Relaxed);
            if waiters.len() < MAX_WAITERS_PER_HASH
                && !waiters
                    .iter()
                    .any(|(w, s)| *s == slot && Weak::ptr_eq(w, &core))
            {
                waiters.push((core, slot));
            }
            return;
        }

        in_flight.insert(wasm_hash, vec![(core, slot)]);
        let job = Tier1Job {
            wasm_hash,
            wasm_bytes: wasm_bytes.to_vec(),
            engine: engine.clone(),
        };
        // Increment before `try_send` so the worker thread can never underflow on immediate dequeue.
        self.tier1_queue_depth.fetch_add(1, Ordering::Relaxed);
        if let Err(err) = self.tx.try_send(job) {
            // Queue full or worker unavailable: never block guest execution.
            self.tier1_queue_depth.fetch_sub(1, Ordering::Relaxed);
            in_flight.remove(&wasm_hash);
            if matches!(err, mpsc::TrySendError::Full(_)) {
                self.tier1_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn queue_depth(&self) -> u64 {
        self.tier1_queue_depth.load(Ordering::Relaxed)
    }

    fn dropped(&self) -> u64 {
        self.tier1_dropped.load(Ordering::Relaxed)
    }

    fn deduped(&self) -> u64 {
        self.tier1_deduped.load(Ordering::Relaxed)
    }
}

static TIER1_DISPATCHER: OnceLock<Option<Tier1Dispatcher>> = OnceLock::new();

fn tier1_dispatcher_if_init() -> Option<&'static Tier1Dispatcher> {
    TIER1_DISPATCHER.get().and_then(Option::as_ref)
}

fn tier1_dispatcher() -> Option<&'static Tier1Dispatcher> {
    TIER1_DISPATCHER
        .get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<Tier1Job>(TIER1_QUEUE_CAP);
            let in_flight: Arc<Mutex<InFlightMap>> = Arc::new(Mutex::new(HashMap::new()));
            let tier1_queue_depth = Arc::new(AtomicU64::new(0));
            let worker_in_flight = Arc::clone(&in_flight);
            let worker_queue_depth = Arc::clone(&tier1_queue_depth);
            let spawned = std::thread::Builder::new()
                .name("nanocell-os-jit-tier1".to_string())
                .spawn(move || run_tier1_worker(rx, worker_in_flight, worker_queue_depth));
            spawned.ok().map(|_| Tier1Dispatcher {
                tx,
                in_flight,
                tier1_queue_depth,
                tier1_dropped: AtomicU64::new(0),
                tier1_deduped: AtomicU64::new(0),
            })
        })
        .as_ref()
}

fn run_tier1_worker(
    rx: mpsc::Receiver<Tier1Job>,
    in_flight: Arc<Mutex<InFlightMap>>,
    tier1_queue_depth: Arc<AtomicU64>,
) {
    while let Ok(job) = rx.recv() {
        tier1_queue_depth.fetch_sub(1, Ordering::Relaxed);
        let Tier1Job {
            wasm_hash,
            wasm_bytes,
            engine,
        } = job;

        // Reuse existing Tier-1 module if already upgraded for this engine.
        let cached_t1 = lock_or_recover(global_jit_cache())
            .get(&wasm_hash, &engine)
            .filter(|entry| entry.tier == JitTier::Tier1);

        let compiled = if let Some(hit) = cached_t1 {
            Ok((hit.module, hit.import_layout))
        } else {
            compile_tier1_and_persist(wasm_hash, &wasm_bytes, &engine)
        };

        // Remove from `in_flight` AFTER updating `global_jit_cache()` so any foreground thread
        // arriving later observes `Tier1` immediately without re-enqueueing.
        let waiters = lock_or_recover(&in_flight)
            .remove(&wasm_hash)
            .unwrap_or_default();

        if let Ok((tier1_mod, import_layout)) = compiled {
            for (weak_core, slot) in waiters {
                if let Some(core) = weak_core.upgrade() {
                    core.apply_tier1_upgrade(slot, wasm_hash, &tier1_mod, import_layout);
                }
            }
        }
    }
}

fn compile_tier1_and_persist(
    wasm_hash: [u8; 32],
    wasm_bytes: &[u8],
    engine: &Engine,
) -> Result<(Module, JitImportLayout)> {
    let precompiled = engine.precompile_module(wasm_bytes)?;
    // SAFETY: `precompiled` was just produced in-process by `engine.precompile_module`.
    let module = unsafe { Module::deserialize(engine, &precompiled)? };
    let import_layout = inspect_jit_import_layout(&module)?;
    let image = module.image_range();
    let native_bytes = (image.end as usize).saturating_sub(image.start as usize);

    lock_or_recover(global_jit_cache()).insert(
        wasm_hash,
        CachedJitModule {
            module: module.clone(),
            import_layout,
            native_bytes,
            tier: JitTier::Tier1,
        },
    );

    persist_tier1_to_disk_cache(engine, wasm_hash, &precompiled);

    Ok((module, import_layout))
}

fn enqueue_tier1_upgrade(
    wasm_hash: [u8; 32],
    wasm_bytes: &[u8],
    engine: &Engine,
    slot: u32,
    core: Weak<SharedJitCore>,
) {
    // Fast path: if Tier-1 already finished concurrently, apply it directly.
    if let Some(hit) = lock_or_recover(global_jit_cache())
        .get(&wasm_hash, engine)
        .filter(|entry| entry.tier == JitTier::Tier1)
    {
        if let Some(live_core) = core.upgrade() {
            live_core.apply_tier1_upgrade(slot, wasm_hash, &hit.module, hit.import_layout);
        }
        return;
    }

    let Some(dispatcher) = tier1_dispatcher() else {
        return;
    };

    dispatcher.enqueue(wasm_hash, wasm_bytes, engine, slot, core);
}

enum CompileSource {
    MemoryHit(JitTier),
    DiskHit,
    Tier0Compiled,
    Tier1Fallback,
}

struct ResolvedJitModule {
    wasm_hash: [u8; 32],
    module: Module,
    import_layout: JitImportLayout,
    charge_native_bytes: usize,
    source: CompileSource,
}

/// Resolve a guest-emitted Wasm block through:
/// 1. Process-wide in-memory `GlobalJitModuleCache` (positive + bounded negative cache)
/// 2. Persistent disk Tier-1 packfile cache (promotes hit directly into in-memory cache so
///    subsequent lookups never re-read disk or re-verify checksums)
/// 3. Tier-0 fast baseline Cranelift compile (`OptLevel::None` + single-pass regalloc)
fn resolve_or_compile_jit_module(engine: &Engine, wasm_bytes: &[u8]) -> Result<ResolvedJitModule> {
    let wasm_hash: [u8; 32] = Sha256::digest(wasm_bytes).into();
    match lock_or_recover(global_jit_cache()).lookup(&wasm_hash, engine) {
        GlobalJitLookup::Hit(hit) => {
            // Global cache holds an already-resident shared Module Arc; do not double-charge.
            return Ok(ResolvedJitModule {
                wasm_hash,
                module: hit.module,
                import_layout: hit.import_layout,
                charge_native_bytes: 0,
                source: CompileSource::MemoryHit(hit.tier),
            });
        }
        GlobalJitLookup::NegativeHit => {
            return Err(format_err!(
                "JIT block previously failed validation or compilation"
            ));
        }
        GlobalJitLookup::Miss => {}
    }

    if let Err(err) = validate_jit_wasm(wasm_bytes) {
        lock_or_recover(global_jit_cache()).record_failure(wasm_hash);
        return Err(err);
    }

    // 2. Check persistent disk Tier-1 JIT packfile cache (lazy deserialize on hit).
    if let Some((module, import_layout, bytes)) = try_load_from_disk_cache(engine, &wasm_hash) {
        lock_or_recover(global_jit_cache()).insert(
            wasm_hash,
            CachedJitModule {
                module: module.clone(),
                import_layout,
                native_bytes: bytes,
                tier: JitTier::Tier1,
            },
        );
        return Ok(ResolvedJitModule {
            wasm_hash,
            module,
            import_layout,
            charge_native_bytes: bytes,
            source: CompileSource::DiskHit,
        });
    }

    // 3. Fast Tier-0 baseline compile (OptLevel::None + single_pass regalloc).
    let (module, tier) = match compile_tier0(engine, wasm_bytes) {
        Ok(res) => res,
        Err(err) => {
            lock_or_recover(global_jit_cache()).record_failure(wasm_hash);
            return Err(err);
        }
    };
    let import_layout = match inspect_jit_import_layout(&module) {
        Ok(layout) => layout,
        Err(err) => {
            lock_or_recover(global_jit_cache()).record_failure(wasm_hash);
            return Err(err);
        }
    };
    let image = module.image_range();
    let bytes = (image.end as usize).saturating_sub(image.start as usize);
    lock_or_recover(global_jit_cache()).insert(
        wasm_hash,
        CachedJitModule {
            module: module.clone(),
            import_layout,
            native_bytes: bytes,
            tier,
        },
    );
    let source = match tier {
        JitTier::Tier0 => CompileSource::Tier0Compiled,
        JitTier::Tier1 => CompileSource::Tier1Fallback,
    };
    Ok(ResolvedJitModule {
        wasm_hash,
        module,
        import_layout,
        charge_native_bytes: bytes,
        source,
    })
}

// ---------------------------------------------------------------------------
// Per-vCPU & Per-Task JIT State
// ---------------------------------------------------------------------------

struct JitSlotEntry {
    epoch: u64,
    wasm_hash: [u8; 32],
    tier: JitTier,
    module: Option<Module>,
    import_layout: JitImportLayout,
    input_bytes: usize,
    charged_native_bytes: usize,
}

struct JitInner {
    slots: HashMap<u32, JitSlotEntry>,
    /// Monotonically ordered `(epoch, slot)` changelog enabling `O(delta)` task sync.
    changelog: Vec<(u64, u32)>,
    live_slots: usize,
    stats: JitStatsSnapshot,
}

impl JitInner {
    fn record_epoch(&mut self, epoch: u64, slot: u32) {
        self.changelog.push((epoch, slot));
        if self.changelog.len() > self.slots.len().saturating_mul(2).saturating_add(256) {
            self.changelog.clear();
            self.changelog
                .extend(self.slots.iter().map(|(&s, e)| (e.epoch, s)));
            self.changelog.sort_unstable_by_key(|&(ep, _)| ep);
        }
    }
}

#[derive(Default)]
pub(crate) struct JitBudget {
    live_slots: usize,
    input_bytes: usize,
    native_bytes: usize,
    instances: usize,
}

impl JitBudget {
    fn accepts(&self, len: usize) -> bool {
        len > 0
            && len <= MAX_JIT_MODULE_BYTES
            && self.live_slots < MAX_LIVE_JIT_SLOTS
            && len <= MAX_JIT_INPUT_BYTES.saturating_sub(self.input_bytes)
            && self.instances < MAX_JIT_INSTANCES
            && self.native_bytes < MAX_JIT_NATIVE_BYTES
    }

    fn take_instance(&mut self) -> bool {
        if self.instances >= MAX_JIT_INSTANCES {
            return false;
        }
        self.instances += 1;
        true
    }

    fn release_instances(&mut self, count: usize) {
        self.instances = self.instances.saturating_sub(count);
    }

    fn release_slot(&mut self, input_bytes: usize, native_bytes: usize) {
        self.live_slots = self.live_slots.saturating_sub(1);
        self.input_bytes = self.input_bytes.saturating_sub(input_bytes);
        self.native_bytes = self.native_bytes.saturating_sub(native_bytes);
    }

    fn release_input_bytes(&mut self, bytes: usize) {
        self.input_bytes = self.input_bytes.saturating_sub(bytes);
    }

    fn release_native_bytes(&mut self, bytes: usize) {
        self.native_bytes = self.native_bytes.saturating_sub(bytes);
    }
}

struct SharedJitCore {
    enabled: bool,
    budget: Arc<Mutex<JitBudget>>,
    epoch: AtomicU64,
    inner: Mutex<JitInner>,
}

impl SharedJitCore {
    fn apply_tier1_upgrade(
        &self,
        slot: u32,
        wasm_hash: [u8; 32],
        tier1_module: &Module,
        import_layout: JitImportLayout,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        let mut inner = lock_or_recover(&self.inner);
        let Some(entry) = inner.slots.get_mut(&slot) else {
            return false;
        };
        if entry.module.is_none() || entry.wasm_hash != wasm_hash || entry.tier == JitTier::Tier1 {
            return false;
        }
        let prev_ep = self.epoch.load(Ordering::Relaxed);
        let next_ep = prev_ep + 1;
        entry.module = Some(tier1_module.clone());
        entry.import_layout = import_layout;
        entry.tier = JitTier::Tier1;
        entry.epoch = next_ep;
        inner.record_epoch(next_ep, slot);
        inner.stats.tier1_upgraded += 1;
        self.epoch.store(next_ep, Ordering::Release);
        true
    }
}

/// Per-vCPU JIT slot table synchronized across that vCPU's kernel task `Store`s.
pub(crate) struct SharedJitState {
    core: Arc<SharedJitCore>,
}

/// Per-task (`Store`-local) mirror of `__indirect_function_table` JIT slots.
#[derive(Default)]
pub(crate) struct TaskJitState {
    pub table: Option<Table>,
    saved_originals: HashMap<u32, Ref>,
    synced_epoch: u64,
    budget: Option<Arc<Mutex<JitBudget>>>,
    live_instances: usize,
}

impl TaskJitState {
    pub(crate) fn with_budget(budget: Arc<Mutex<JitBudget>>) -> Self {
        Self {
            table: None,
            saved_originals: HashMap::new(),
            synced_epoch: 0,
            budget: Some(budget),
            live_instances: 0,
        }
    }

    pub(crate) fn live_instances(&self) -> usize {
        self.live_instances
    }
}

impl Drop for TaskJitState {
    fn drop(&mut self) {
        if self.live_instances > 0
            && let Some(ref budget) = self.budget
        {
            lock_or_recover(budget).release_instances(self.live_instances);
            self.live_instances = 0;
        }
    }
}

impl SharedJitState {
    pub(crate) fn with_budget(enabled: bool, budget: Arc<Mutex<JitBudget>>) -> Self {
        Self {
            core: Arc::new(SharedJitCore {
                enabled,
                budget,
                epoch: AtomicU64::new(0),
                inner: Mutex::new(JitInner {
                    slots: HashMap::new(),
                    changelog: Vec::new(),
                    live_slots: 0,
                    stats: JitStatsSnapshot {
                        enabled,
                        ..JitStatsSnapshot::default()
                    },
                }),
            }),
        }
    }

    pub(crate) fn accepts(&self, len: usize) -> bool {
        self.core.enabled && lock_or_recover(&self.core.budget).accepts(len)
    }

    pub(crate) fn snapshot(&self) -> JitStatsSnapshot {
        let mut snap = lock_or_recover(&self.core.inner).stats.clone();
        if self.core.enabled {
            if let Some(dispatcher) = tier1_dispatcher_if_init() {
                snap.tier1_queue_depth = dispatcher.queue_depth();
                snap.tier1_dropped = dispatcher.dropped();
                snap.tier1_deduped = dispatcher.deduped();
            }
            if let Some(cache) = GLOBAL_JIT_CACHE.get() {
                snap.negative_cache_hits =
                    lock_or_recover(cache).negative_cache_hits.load(Ordering::Relaxed);
            }
        }
        snap
    }

    /// Lock-free epoch check indicating whether `task_jit` has pending slot updates to sync.
    #[inline]
    pub(crate) fn needs_sync(&self, task_jit: &TaskJitState) -> bool {
        self.core.enabled && task_jit.synced_epoch != self.core.epoch.load(Ordering::Acquire)
    }

    /// Return the `kw_host_jit_caps()` capability bitmask.
    pub(crate) fn caps(&self, has_table: bool, memory64: bool) -> i32 {
        if !self.core.enabled || !has_table {
            return 0;
        }
        CAP_AVAILABLE | if memory64 { 0 } else { CAP_MEM32 } | CAP_SHARED | CAP_TABLE | CAP_SIMD
    }

    /// Lock-free fast-path check synchronizing newly compiled, upgraded, or freed JIT slots into
    /// `store`.
    #[cfg(test)]
    pub(crate) fn sync_task<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        memory: &SharedMemory,
        task_jit: &mut TaskJitState,
    ) -> Result<()> {
        if !self.core.enabled {
            return Ok(());
        }
        let current_epoch = self.core.epoch.load(Ordering::Acquire);
        if task_jit.synced_epoch == current_epoch {
            return Ok(());
        }
        let Some(table) = task_jit.table else {
            task_jit.synced_epoch = current_epoch;
            return Ok(());
        };

        type SlotUpdate = (u32, Option<(Module, JitImportLayout)>);
        let (updates, target_epoch): (Vec<SlotUpdate>, u64) = {
            let inner = lock_or_recover(&self.core.inner);
            let start = inner
                .changelog
                .partition_point(|&(ep, _)| ep <= task_jit.synced_epoch);
            let mut list = Vec::with_capacity(inner.changelog.len().saturating_sub(start));
            for &(ep, slot) in &inner.changelog[start..] {
                if let Some(entry) = inner.slots.get(&slot)
                    && entry.epoch == ep
                {
                    list.push((
                        slot,
                        entry
                            .module
                            .as_ref()
                            .map(|m| (m.clone(), entry.import_layout)),
                    ));
                }
            }
            let target = inner
                .changelog
                .last()
                .map(|&(ep, _)| ep)
                .unwrap_or(current_epoch);
            (list, target)
        };

        for (slot, maybe_mod) in updates {
            let idx = u64::from(slot);
            if idx >= table.size(&store) {
                continue;
            }
            match maybe_mod {
                Some((module, import_layout)) => {
                    // JIT is a pure speedup: if instantiation hits a Store/budget cap, fall back
                    // to the original interpreter table entry instead of trapping the kernel.
                    if lock_or_recover(&self.core.budget).take_instance() {
                        match instantiate_jit_module(
                            &mut store,
                            memory,
                            table,
                            &module,
                            import_layout,
                        ) {
                            Ok(func) => {
                                if !task_jit.saved_originals.contains_key(&slot)
                                    && let Some(orig) = table.get(&mut store, idx)
                                {
                                    task_jit.saved_originals.insert(slot, orig);
                                }
                                if table.set(&mut store, idx, Ref::Func(Some(func))).is_ok() {
                                    task_jit.live_instances += 1;
                                } else {
                                    lock_or_recover(&self.core.budget).release_instances(1);
                                }
                            }
                            Err(_) => {
                                lock_or_recover(&self.core.budget).release_instances(1);
                                if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                                    let _ = table.set(&mut store, idx, orig);
                                }
                            }
                        }
                    } else if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
                None => {
                    if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
            }
        }
        task_jit.synced_epoch = target_epoch;
        Ok(())
    }

    /// Validate, Cranelift-compile (Tier-0 fast baseline with async Tier-1 upgrade and disk cache
    /// reuse), and install a guest-emitted Wasm block into `slot`.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn compile<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        engine: &Engine,
        memory: &SharedMemory,
        task_jit: &mut TaskJitState,
        wasm_bytes: &[u8],
        slot: u32,
        flags: i32,
    ) -> i32 {
        if !self.core.enabled {
            return -1;
        }
        {
            let mut budget = lock_or_recover(&self.core.budget);
            if !budget.accepts(wasm_bytes.len()) {
                return -1;
            }
            budget.live_slots += 1;
            budget.input_bytes += wasm_bytes.len();
        }
        let mut reserved_slot = true;
        let mut reserved_input_bytes = wasm_bytes.len();
        let t0 = Instant::now();
        let mut reserved_native_bytes = 0usize;
        let mut reserved_instance = false;
        let res = (|| -> Result<()> {
            let table = task_jit
                .table
                .ok_or_else(|| format_err!("kernel exports no __indirect_function_table"))?;
            if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_JIT_MODULE_BYTES {
                return Err(format_err!("bad jit module size {}", wasm_bytes.len()));
            }
            let idx = u64::from(slot);
            if idx >= table.size(&store) {
                return Err(format_err!("bad jit table slot {slot}"));
            }

            self.sync_task(&mut store, memory, task_jit)?;

            let ResolvedJitModule {
                wasm_hash,
                module,
                import_layout,
                charge_native_bytes,
                source,
            } = resolve_or_compile_jit_module(engine, wasm_bytes)?;

            let tier = match source {
                CompileSource::MemoryHit(t) => t,
                CompileSource::DiskHit | CompileSource::Tier1Fallback => JitTier::Tier1,
                CompileSource::Tier0Compiled => JitTier::Tier0,
            };

            {
                let mut budget = lock_or_recover(&self.core.budget);
                if (charge_native_bytes > 0
                    && charge_native_bytes
                        > MAX_JIT_NATIVE_BYTES.saturating_sub(budget.native_bytes))
                    || !budget.take_instance()
                {
                    return Err(format_err!("guest JIT budget exhausted"));
                }
                budget.native_bytes += charge_native_bytes;
                reserved_native_bytes = charge_native_bytes;
                reserved_instance = true;
            }
            let func = instantiate_jit_module(&mut store, memory, table, &module, import_layout)?;

            if (flags & WARM_FLAG) != 0 {
                let ty = func.ty(&store);
                let args: Vec<Val> = ty
                    .params()
                    .map(|p| match p {
                        wasmtime::ValType::I32 => Val::I32(0),
                        wasmtime::ValType::I64 => Val::I64(0),
                        wasmtime::ValType::F32 => Val::F32(0),
                        wasmtime::ValType::F64 => Val::F64(0),
                        _ => Val::I64(0),
                    })
                    .collect();
                let mut results = vec![Val::I64(0); ty.results().len()];
                func.call(&mut store, &args, &mut results)?;
            }

            if !task_jit.saved_originals.contains_key(&slot)
                && let Some(orig) = table.get(&mut store, idx)
            {
                task_jit.saved_originals.insert(slot, orig);
            }
            table.set(&mut store, idx, Ref::Func(Some(func)))?;

            // Ownership of the reserved slot, input/native bytes, and instance transfers on install.
            task_jit.live_instances += 1;
            reserved_instance = false;
            reserved_native_bytes = 0;
            reserved_input_bytes = 0;
            reserved_slot = false;

            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            let (prev_ep, new_epoch, replaced) = {
                let mut inner = lock_or_recover(&self.core.inner);
                let prev_ep = self.core.epoch.load(Ordering::Relaxed);
                let next_ep = prev_ep + 1;
                let prev_live = inner.slots.get(&slot).and_then(|prev| {
                    prev.module
                        .is_some()
                        .then_some((prev.input_bytes, prev.charged_native_bytes))
                });
                let replaced = match prev_live {
                    Some((in_bytes, nat_bytes)) => {
                        inner.stats.freed += 1;
                        Some((in_bytes, nat_bytes))
                    }
                    None => {
                        inner.live_slots += 1;
                        None
                    }
                };
                inner.slots.insert(
                    slot,
                    JitSlotEntry {
                        epoch: next_ep,
                        wasm_hash,
                        tier,
                        module: Some(module),
                        import_layout,
                        input_bytes: wasm_bytes.len(),
                        charged_native_bytes: charge_native_bytes,
                    },
                );
                inner.record_epoch(next_ep, slot);
                inner.stats.compiled += 1;
                inner.stats.compile_ms += ms;
                match source {
                    CompileSource::MemoryHit(_) => {
                        inner.stats.cache_hits += 1;
                    }
                    CompileSource::DiskHit => {
                        inner.stats.cache_hits += 1;
                        inner.stats.disk_cache_hits += 1;
                    }
                    CompileSource::Tier0Compiled => {
                        inner.stats.tier0_compiled += 1;
                    }
                    CompileSource::Tier1Fallback => {}
                }
                inner.stats.live = inner.live_slots as u64;
                if inner.stats.live > inner.stats.max_live {
                    inner.stats.max_live = inner.stats.live;
                }
                self.core.epoch.store(next_ep, Ordering::Release);
                (prev_ep, next_ep, replaced)
            };
            if let Some((prev_in, prev_nat)) = replaced {
                lock_or_recover(&self.core.budget).release_slot(prev_in, prev_nat);
            }
            if task_jit.synced_epoch == prev_ep {
                task_jit.synced_epoch = new_epoch;
            }

            // Enqueue background Tier-1 optimization AFTER `slots` contains the new entry so the
            // worker is guaranteed to observe the installed `(slot, wasm_hash)` on completion.
            if tier == JitTier::Tier0 {
                enqueue_tier1_upgrade(
                    wasm_hash,
                    wasm_bytes,
                    engine,
                    slot,
                    Arc::downgrade(&self.core),
                );
            }
            Ok(())
        })();

        match res {
            Ok(()) => 0,
            Err(_) => {
                if reserved_slot
                    || reserved_input_bytes > 0
                    || reserved_native_bytes > 0
                    || reserved_instance
                {
                    let mut budget = lock_or_recover(&self.core.budget);
                    if reserved_slot {
                        budget.live_slots = budget.live_slots.saturating_sub(1);
                    }
                    budget.release_input_bytes(reserved_input_bytes);
                    budget.release_native_bytes(reserved_native_bytes);
                    if reserved_instance {
                        budget.release_instances(1);
                    }
                }
                lock_or_recover(&self.core.inner).stats.failed += 1;
                -1
            }
        }
    }

    /// Async variant of [`Self::sync_task`] safe to invoke inside an active Wasmtime fiber
    /// (`call_async` / `func_wrap_async`).
    pub(crate) async fn sync_task_async<T: Send + 'static>(
        &self,
        mut store: impl AsContextMut<Data = T> + Send,
        memory: &SharedMemory,
        task_jit: &mut TaskJitState,
    ) -> Result<()> {
        if !self.core.enabled {
            return Ok(());
        }
        let current_epoch = self.core.epoch.load(Ordering::Acquire);
        if task_jit.synced_epoch == current_epoch {
            return Ok(());
        }
        let Some(table) = task_jit.table else {
            task_jit.synced_epoch = current_epoch;
            return Ok(());
        };

        type SlotUpdate = (u32, Option<(Module, JitImportLayout)>);
        let (updates, target_epoch): (Vec<SlotUpdate>, u64) = {
            let inner = lock_or_recover(&self.core.inner);
            let start = inner
                .changelog
                .partition_point(|&(ep, _)| ep <= task_jit.synced_epoch);
            let mut list = Vec::with_capacity(inner.changelog.len().saturating_sub(start));
            for &(ep, slot) in &inner.changelog[start..] {
                if let Some(entry) = inner.slots.get(&slot)
                    && entry.epoch == ep
                {
                    list.push((
                        slot,
                        entry
                            .module
                            .as_ref()
                            .map(|m| (m.clone(), entry.import_layout)),
                    ));
                }
            }
            let target = inner
                .changelog
                .last()
                .map(|&(ep, _)| ep)
                .unwrap_or(current_epoch);
            (list, target)
        };

        for (slot, maybe_mod) in updates {
            let idx = u64::from(slot);
            if idx >= table.size(&store) {
                continue;
            }
            match maybe_mod {
                Some((module, import_layout)) => {
                    if lock_or_recover(&self.core.budget).take_instance() {
                        match instantiate_jit_module_async(
                            &mut store,
                            memory,
                            table,
                            &module,
                            import_layout,
                        )
                        .await
                        {
                            Ok(func) => {
                                if !task_jit.saved_originals.contains_key(&slot)
                                    && let Some(orig) = table.get(&mut store, idx)
                                {
                                    task_jit.saved_originals.insert(slot, orig);
                                }
                                if table.set(&mut store, idx, Ref::Func(Some(func))).is_ok() {
                                    task_jit.live_instances += 1;
                                } else {
                                    lock_or_recover(&self.core.budget).release_instances(1);
                                }
                            }
                            Err(_) => {
                                lock_or_recover(&self.core.budget).release_instances(1);
                                if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                                    let _ = table.set(&mut store, idx, orig);
                                }
                            }
                        }
                    } else if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
                None => {
                    if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
            }
        }
        task_jit.synced_epoch = target_epoch;
        Ok(())
    }

    /// Async variant of [`Self::compile`] safe to invoke inside an active Wasmtime fiber
    /// (`func_wrap_async`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn compile_async<T: Send + 'static>(
        &self,
        mut store: impl AsContextMut<Data = T> + Send,
        engine: &Engine,
        memory: &SharedMemory,
        task_jit: &mut TaskJitState,
        wasm_bytes: &[u8],
        slot: u32,
        flags: i32,
    ) -> i32 {
        if !self.core.enabled {
            return -1;
        }
        {
            let mut budget = lock_or_recover(&self.core.budget);
            if !budget.accepts(wasm_bytes.len()) {
                return -1;
            }
            budget.live_slots += 1;
            budget.input_bytes += wasm_bytes.len();
        }
        let mut reserved_slot = true;
        let mut reserved_input_bytes = wasm_bytes.len();
        let t0 = Instant::now();
        let mut reserved_native_bytes = 0usize;
        let mut reserved_instance = false;
        let res = async {
            let table = task_jit
                .table
                .ok_or_else(|| format_err!("kernel exports no __indirect_function_table"))?;
            if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_JIT_MODULE_BYTES {
                return Err(format_err!("bad jit module size {}", wasm_bytes.len()));
            }
            let idx = u64::from(slot);
            if idx >= table.size(&store) {
                return Err(format_err!("bad jit table slot {slot}"));
            }

            self.sync_task_async(&mut store, memory, task_jit).await?;

            let ResolvedJitModule {
                wasm_hash,
                module,
                import_layout,
                charge_native_bytes,
                source,
            } = resolve_or_compile_jit_module(engine, wasm_bytes)?;

            let tier = match source {
                CompileSource::MemoryHit(t) => t,
                CompileSource::DiskHit | CompileSource::Tier1Fallback => JitTier::Tier1,
                CompileSource::Tier0Compiled => JitTier::Tier0,
            };

            {
                let mut budget = lock_or_recover(&self.core.budget);
                if (charge_native_bytes > 0
                    && charge_native_bytes
                        > MAX_JIT_NATIVE_BYTES.saturating_sub(budget.native_bytes))
                    || !budget.take_instance()
                {
                    return Err(format_err!("guest JIT budget exhausted"));
                }
                budget.native_bytes += charge_native_bytes;
                reserved_native_bytes = charge_native_bytes;
                reserved_instance = true;
            }
            let func =
                instantiate_jit_module_async(&mut store, memory, table, &module, import_layout)
                    .await?;

            if (flags & WARM_FLAG) != 0 {
                let ty = func.ty(&store);
                let args: Vec<Val> = ty
                    .params()
                    .map(|p| match p {
                        wasmtime::ValType::I32 => Val::I32(0),
                        wasmtime::ValType::I64 => Val::I64(0),
                        wasmtime::ValType::F32 => Val::F32(0),
                        wasmtime::ValType::F64 => Val::F64(0),
                        _ => Val::I64(0),
                    })
                    .collect();
                let mut results = vec![Val::I64(0); ty.results().len()];
                func.call_async(&mut store, &args, &mut results).await?;
            }

            if !task_jit.saved_originals.contains_key(&slot)
                && let Some(orig) = table.get(&mut store, idx)
            {
                task_jit.saved_originals.insert(slot, orig);
            }
            table.set(&mut store, idx, Ref::Func(Some(func)))?;

            task_jit.live_instances += 1;
            reserved_instance = false;
            reserved_native_bytes = 0;
            reserved_input_bytes = 0;
            reserved_slot = false;

            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            let (prev_ep, new_epoch, replaced) = {
                let mut inner = lock_or_recover(&self.core.inner);
                let prev_ep = self.core.epoch.load(Ordering::Relaxed);
                let next_ep = prev_ep + 1;
                let prev_live = inner.slots.get(&slot).and_then(|prev| {
                    prev.module
                        .is_some()
                        .then_some((prev.input_bytes, prev.charged_native_bytes))
                });
                let replaced = match prev_live {
                    Some((in_bytes, nat_bytes)) => {
                        inner.stats.freed += 1;
                        Some((in_bytes, nat_bytes))
                    }
                    None => {
                        inner.live_slots += 1;
                        None
                    }
                };
                inner.slots.insert(
                    slot,
                    JitSlotEntry {
                        epoch: next_ep,
                        wasm_hash,
                        tier,
                        module: Some(module),
                        import_layout,
                        input_bytes: wasm_bytes.len(),
                        charged_native_bytes: charge_native_bytes,
                    },
                );
                inner.record_epoch(next_ep, slot);
                inner.stats.compiled += 1;
                inner.stats.compile_ms += ms;
                match source {
                    CompileSource::MemoryHit(_) => {
                        inner.stats.cache_hits += 1;
                    }
                    CompileSource::DiskHit => {
                        inner.stats.cache_hits += 1;
                        inner.stats.disk_cache_hits += 1;
                    }
                    CompileSource::Tier0Compiled => {
                        inner.stats.tier0_compiled += 1;
                    }
                    CompileSource::Tier1Fallback => {}
                }
                inner.stats.live = inner.live_slots as u64;
                if inner.stats.live > inner.stats.max_live {
                    inner.stats.max_live = inner.stats.live;
                }
                self.core.epoch.store(next_ep, Ordering::Release);
                (prev_ep, next_ep, replaced)
            };
            if let Some((prev_in, prev_nat)) = replaced {
                lock_or_recover(&self.core.budget).release_slot(prev_in, prev_nat);
            }
            if task_jit.synced_epoch == prev_ep {
                task_jit.synced_epoch = new_epoch;
            }

            if tier == JitTier::Tier0 {
                enqueue_tier1_upgrade(
                    wasm_hash,
                    wasm_bytes,
                    engine,
                    slot,
                    Arc::downgrade(&self.core),
                );
            }
            Ok(())
        }
        .await;

        match res {
            Ok(()) => 0,
            Err(_) => {
                if reserved_slot
                    || reserved_input_bytes > 0
                    || reserved_native_bytes > 0
                    || reserved_instance
                {
                    let mut budget = lock_or_recover(&self.core.budget);
                    if reserved_slot {
                        budget.live_slots = budget.live_slots.saturating_sub(1);
                    }
                    budget.release_input_bytes(reserved_input_bytes);
                    budget.release_native_bytes(reserved_native_bytes);
                    if reserved_instance {
                        budget.release_instances(1);
                    }
                }
                lock_or_recover(&self.core.inner).stats.failed += 1;
                -1
            }
        }
    }

    /// Free `slot`, restoring the saved fallback table entry and broadcasting the epoch bump.
    pub(crate) fn free<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        task_jit: &mut TaskJitState,
        slot: u32,
    ) {
        if !self.core.enabled {
            return;
        }
        if let Some(table) = task_jit.table
            && let Some(orig) = task_jit.saved_originals.remove(&slot)
        {
            let _ = table.set(&mut store, u64::from(slot), orig);
        }
        let freed = {
            let mut inner = lock_or_recover(&self.core.inner);
            if let Some(entry) = inner.slots.get_mut(&slot)
                && entry.module.is_some()
            {
                let prev_ep = self.core.epoch.load(Ordering::Relaxed);
                let next_ep = prev_ep + 1;
                let input_bytes = std::mem::take(&mut entry.input_bytes);
                let native_bytes = std::mem::take(&mut entry.charged_native_bytes);
                entry.module = None;
                entry.epoch = next_ep;
                inner.record_epoch(next_ep, slot);
                inner.live_slots = inner.live_slots.saturating_sub(1);
                inner.stats.freed += 1;
                inner.stats.live = inner.live_slots as u64;
                self.core.epoch.store(next_ep, Ordering::Release);
                if task_jit.synced_epoch == prev_ep {
                    task_jit.synced_epoch = next_ep;
                }
                Some((input_bytes, native_bytes))
            } else {
                None
            }
        };
        if let Some((input_bytes, native_bytes)) = freed {
            lock_or_recover(&self.core.budget).release_slot(input_bytes, native_bytes);
        }
    }
}

/// Merge per-vCPU JIT statistics into a single VM-wide [`JitStatsSnapshot`].
///
/// Per-vCPU counters are summed; process-wide observability counters (`tier1_queue_depth`,
/// `tier1_dropped`, `tier1_deduped`, `negative_cache_hits`) use `.max(...)` so multi-vCPU
/// snapshots do not over-count shared global state.
pub(crate) fn merge_jit_snapshots(
    iter: impl IntoIterator<Item = JitStatsSnapshot>,
) -> JitStatsSnapshot {
    iter.into_iter()
        .fold(JitStatsSnapshot::default(), |mut acc, cpu| {
            acc.enabled |= cpu.enabled;
            acc.compiled += cpu.compiled;
            acc.live += cpu.live;
            acc.max_live += cpu.max_live;
            acc.freed += cpu.freed;
            acc.failed += cpu.failed;
            acc.compile_ms += cpu.compile_ms;
            acc.tier0_compiled += cpu.tier0_compiled;
            acc.tier1_upgraded += cpu.tier1_upgraded;
            acc.cache_hits += cpu.cache_hits;
            acc.disk_cache_hits += cpu.disk_cache_hits;
            acc.tier1_queue_depth = acc.tier1_queue_depth.max(cpu.tier1_queue_depth);
            acc.tier1_dropped = acc.tier1_dropped.max(cpu.tier1_dropped);
            acc.tier1_deduped = acc.tier1_deduped.max(cpu.tier1_deduped);
            acc.negative_cache_hits = acc.negative_cache_hits.max(cpu.negative_cache_hits);
            acc
        })
}

pub(crate) fn validate_jit_wasm(wasm_bytes: &[u8]) -> Result<()> {
    use wasmparser::{Operator, Parser, Payload};

    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_JIT_MODULE_BYTES {
        return Err(format_err!(
            "JIT module size {} exceeds limit {}",
            wasm_bytes.len(),
            MAX_JIT_MODULE_BYTES
        ));
    }

    let mut defined_functions: u32 = 0;
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        match payload? {
            Payload::MemorySection(_) => {
                return Err(format_err!("JIT module must not define local memories"));
            }
            Payload::TableSection(_) => {
                return Err(format_err!("JIT module must not define local tables"));
            }
            Payload::ElementSection(_) => {
                return Err(format_err!("JIT module must not define element segments"));
            }
            Payload::DataCountSection { .. } => {
                return Err(format_err!(
                    "JIT module must not define a data count section"
                ));
            }
            Payload::DataSection(_) => {
                return Err(format_err!("JIT module must not define data segments"));
            }
            Payload::StartSection { .. } => {
                return Err(format_err!("JIT module must not define a start section"));
            }
            Payload::FunctionSection(reader) if reader.count() > MAX_JIT_FUNCTIONS => {
                return Err(format_err!(
                    "JIT module defines {} functions (max {MAX_JIT_FUNCTIONS})",
                    reader.count()
                ));
            }
            Payload::CodeSectionStart { count, .. } if count > MAX_JIT_FUNCTIONS => {
                return Err(format_err!(
                    "JIT module code section has {count} functions (max {MAX_JIT_FUNCTIONS})"
                ));
            }
            Payload::CodeSectionEntry(body) => {
                defined_functions = defined_functions.saturating_add(1);
                if defined_functions > MAX_JIT_FUNCTIONS {
                    return Err(format_err!(
                        "JIT module exceeds {MAX_JIT_FUNCTIONS} defined functions"
                    ));
                }
                let mut ops = body.get_operators_reader()?;
                while !ops.eof() {
                    match ops.read()? {
                        Operator::MemoryGrow { .. } => {
                            return Err(format_err!("JIT module forbids memory.grow"));
                        }
                        Operator::TableGrow { .. } => {
                            return Err(format_err!("JIT module forbids table.grow"));
                        }
                        Operator::TableSet { .. }
                        | Operator::TableCopy { .. }
                        | Operator::TableInit { .. }
                        | Operator::TableFill { .. } => {
                            return Err(format_err!("JIT module forbids table mutation ops"));
                        }
                        Operator::MemoryAtomicWait32 { .. }
                        | Operator::MemoryAtomicWait64 { .. } => {
                            return Err(format_err!("JIT module forbids memory.atomic.wait"));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn inspect_jit_import_layout(module: &Module) -> Result<JitImportLayout> {
    let mut first: Option<bool> = None; // true = memory, false = table
    let mut second: Option<bool> = None;
    for imp in module.imports() {
        let is_mem = match (imp.module(), imp.name()) {
            ("env", "memory") => true,
            ("env", "table") => false,
            (m, n) => return Err(format_err!("unexpected jit import {m}.{n}")),
        };
        if first.is_none() {
            first = Some(is_mem);
        } else if second.is_none() && first != Some(is_mem) {
            second = Some(is_mem);
        } else {
            return Err(format_err!(
                "unexpected duplicate or extra jit import {}.{}",
                imp.module(),
                imp.name()
            ));
        }
    }
    Ok(match (first, second) {
        (None, _) => JitImportLayout::None,
        (Some(true), None) => JitImportLayout::Mem,
        (Some(false), None) => JitImportLayout::Table,
        (Some(true), Some(false)) => JitImportLayout::MemTable,
        (Some(false), Some(true)) => JitImportLayout::TableMem,
        _ => unreachable!(),
    })
}

#[cfg(test)]
fn instantiate_jit_module<T: 'static>(
    mut store: impl AsContextMut<Data = T>,
    memory: &SharedMemory,
    table: Table,
    module: &Module,
    layout: JitImportLayout,
) -> Result<wasmtime::Func> {
    let inst = match layout {
        JitImportLayout::None => Instance::new(&mut store, module, &[])?,
        JitImportLayout::Mem => {
            Instance::new(&mut store, module, &[Extern::SharedMemory(memory.clone())])?
        }
        JitImportLayout::Table => Instance::new(&mut store, module, &[Extern::Table(table)])?,
        JitImportLayout::MemTable => Instance::new(
            &mut store,
            module,
            &[Extern::SharedMemory(memory.clone()), Extern::Table(table)],
        )?,
        JitImportLayout::TableMem => Instance::new(
            &mut store,
            module,
            &[Extern::Table(table), Extern::SharedMemory(memory.clone())],
        )?,
    };
    inst.get_func(&mut store, "f")
        .ok_or_else(|| format_err!("jit module exports no function 'f'"))
}

async fn instantiate_jit_module_async<T: Send + 'static>(
    mut store: impl AsContextMut<Data = T> + Send,
    memory: &SharedMemory,
    table: Table,
    module: &Module,
    layout: JitImportLayout,
) -> Result<wasmtime::Func> {
    let inst = match layout {
        JitImportLayout::None => Instance::new_async(&mut store, module, &[]).await?,
        JitImportLayout::Mem => {
            Instance::new_async(&mut store, module, &[Extern::SharedMemory(memory.clone())])
                .await?
        }
        JitImportLayout::Table => {
            Instance::new_async(&mut store, module, &[Extern::Table(table)]).await?
        }
        JitImportLayout::MemTable => {
            Instance::new_async(
                &mut store,
                module,
                &[Extern::SharedMemory(memory.clone()), Extern::Table(table)],
            )
            .await?
        }
        JitImportLayout::TableMem => {
            Instance::new_async(
                &mut store,
                module,
                &[Extern::Table(table), Extern::SharedMemory(memory.clone())],
            )
            .await?
        }
    };
    inst.get_func(&mut store, "f")
        .ok_or_else(|| format_err!("jit module exports no function 'f'"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::wasm_os::vm::shared_engine;

    static GLOBAL_DISK_CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct ResetDiskCacheGuard;

    impl Drop for ResetDiskCacheGuard {
        fn drop(&mut self) {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            mgr.configured_root = None;
            mgr.explicitly_disabled = false;
            mgr.stores.clear();
        }
    }

    #[test]
    fn shared_budget_enforces_live_slot_and_instance_limits() {
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let first = SharedJitState::with_budget(true, Arc::clone(&budget));
        let second = SharedJitState::with_budget(true, Arc::clone(&budget));
        assert!(first.accepts(16));
        assert_ne!(first.caps(true, false), 0);
        assert_eq!(first.caps(false, false), 0);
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

        // Task 1 compiles slot 1 (epoch -> 1; task1.synced_epoch == 1).
        assert_eq!(
            shared.compile(&mut store1, &engine, &memory, &mut task1, &mod_a, 1, 0),
            0
        );
        assert_eq!(task1.synced_epoch, 1);

        // Task 2 compiles slot 2 (epoch -> 2; task2.synced_epoch == 2, task1 still at 1).
        assert_eq!(
            shared.compile(&mut store2, &engine, &memory, &mut task2, &mod_b, 2, 0),
            0
        );
        assert_eq!(task2.synced_epoch, 2);
        assert_eq!(task1.synced_epoch, 1);

        // Task 1 frees slot 1 (epoch -> 3) while unsynced with epoch 2.
        // Its synced_epoch MUST remain 1 so the next sync_task still installs slot 2!
        shared.free(&mut store1, &mut task1, 1);
        assert_eq!(task1.synced_epoch, 1);

        shared.sync_task(&mut store1, &memory, &mut task1).unwrap();
        assert_eq!(task1.synced_epoch, 3);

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
            shared.compile(&mut store, &engine, &memory, &mut task_jit, &wasm, 3, WARM_FLAG),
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
            shared.compile(&mut store, &engine, &memory, &mut task_jit, &wasm, 4, WARM_FLAG),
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

        // A trapping JIT block with WARM_FLAG must fail compile, leave table untouched, and release budget.
        let trap_wasm = build_const_jit_wasm(0, true);
        assert_eq!(
            shared.compile(
                &mut store,
                &engine,
                &memory,
                &mut task_jit,
                &trap_wasm,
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
            "trapping JIT block must never be installed into table"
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
            shared.compile(&mut store, &engine, &memory, &mut task_jit, &wasm, 1, 0),
            0
        );
        let epoch_after_tier0 = shared.core.epoch.load(Ordering::Acquire);
        assert_eq!(task_jit.synced_epoch, epoch_after_tier0);
        assert_eq!(shared.snapshot().tier0_compiled, 1);

        // Wait for the background Tier-1 recompiler thread to upgrade slot 1.
        let deadline = Instant::now() + Duration::from_secs(10);
        while shared.snapshot().tier1_upgraded == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }

        let snap = shared.snapshot();
        assert_eq!(snap.tier1_upgraded, 1, "expected background Tier-1 upgrade");
        let epoch_after_tier1 = shared.core.epoch.load(Ordering::Acquire);
        assert!(
            epoch_after_tier1 > epoch_after_tier0,
            "Tier-1 upgrade must bump epoch"
        );
        let cached = lock_or_recover(global_jit_cache())
            .get(&wasm_hash, &engine)
            .expect("module should remain in global_jit_cache");
        assert_eq!(cached.tier, JitTier::Tier1);

        // Next `sync_task` installs the Tier-1 function into the running task's table.
        shared.sync_task(&mut store, &memory, &mut task_jit).unwrap();
        assert_eq!(task_jit.synced_epoch, epoch_after_tier1);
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
            let next_ep = shared.core.epoch.load(Ordering::Relaxed) + 1;
            inner.slots.insert(
                2,
                JitSlotEntry {
                    epoch: next_ep,
                    wasm_hash: hash_v2,
                    tier: JitTier::Tier0,
                    module: Some(compiled_v2.clone()),
                    import_layout: JitImportLayout::None,
                    input_bytes: mod_slot2_v2.len(),
                    charged_native_bytes: 0,
                },
            );
            inner.record_epoch(next_ep, 2);
            shared.core.epoch.store(next_ep, Ordering::Release);
        }
        let ep_before_stale = shared.core.epoch.load(Ordering::Acquire);
        assert!(
            !shared.core.apply_tier1_upgrade(2, hash_v1, &compiled_v1, JitImportLayout::None),
            "stale Tier-1 upgrade for a different wasm_hash must be ignored"
        );
        assert_eq!(shared.core.epoch.load(Ordering::Acquire), ep_before_stale);

        // Matching upgrade on slot 2 succeeds, and a second call is idempotent.
        assert!(shared.core.apply_tier1_upgrade(
            2,
            hash_v2,
            &compiled_v2,
            JitImportLayout::None
        ));
        let ep_after_v2 = shared.core.epoch.load(Ordering::Acquire);
        assert_eq!(ep_after_v2, ep_before_stale + 1);
        assert!(!shared.core.apply_tier1_upgrade(
            2,
            hash_v2,
            &compiled_v2,
            JitImportLayout::None
        ));

        // Free slot 2 and verify a late Tier-1 upgrade does NOT resurrect it.
        shared.free(&mut store, &mut task_jit, 2);
        let ep_after_free = shared.core.epoch.load(Ordering::Acquire);
        assert!(
            !shared.core.apply_tier1_upgrade(2, hash_v2, &compiled_v2, JitImportLayout::None),
            "freed slot must never be resurrected by late Tier-1 upgrade"
        );
        assert_eq!(shared.core.epoch.load(Ordering::Acquire), ep_after_free);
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
            shared1.compile(&mut store1, &engine, &memory, &mut task1, &e2e_wasm, 1, 0),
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
                    gcache.total_native_bytes.saturating_sub(evicted.native_bytes);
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
            shared2.compile(&mut store2, &engine, &memory, &mut task2, &e2e_wasm, 2, 0),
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
            shared.compile(&mut store, &engine, &memory, &mut task_jit, &bad_wasm, 1, 0),
            -1
        );
        assert!(lock_or_recover(global_jit_cache()).is_failed(&bad_hash));
        assert_eq!(shared.snapshot().failed, 1);

        // Second attempt hits negative cache directly and still leaves budget clean.
        assert_eq!(
            shared.compile(&mut store, &engine, &memory, &mut task_jit, &bad_wasm, 1, 0),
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
                    gcache.total_native_bytes.saturating_sub(evicted.native_bytes);
            }
        }
        configure_disk_jit_cache(dir.path(), &engine);

        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
        let (mut store, mut task_jit) = new_task_store_with_table(&engine, &budget);

        // First compile hits disk cache and promotes Module into in-memory GlobalJitModuleCache.
        assert_eq!(
            shared.compile(&mut store, &engine, &memory, &mut task_jit, &wasm, 1, 0),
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
            shared.compile(&mut store, &engine, &memory, &mut task_jit, &wasm, 2, 0),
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
            shared.compile(&mut store, &engine, &memory, &mut task_jit, &bad_wasm, 1, 0),
            -1
        );
        let hits_after_first = shared.snapshot().negative_cache_hits;

        // Second & third compiles hit the negative cache directly.
        assert_eq!(
            shared.compile(&mut store, &engine, &memory, &mut task_jit, &bad_wasm, 1, 0),
            -1
        );
        let hits_after_second = shared.snapshot().negative_cache_hits;
        assert!(
            hits_after_second > hits_after_first,
            "expected negative_cache_hits to increment on second invalid compile"
        );

        assert_eq!(
            shared.compile(&mut store, &engine, &memory, &mut task_jit, &bad_wasm, 1, 0),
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
        dispatcher.enqueue(hash_a, &wasm_a, &engine, 1, Arc::downgrade(&shared.core));
        assert_eq!(dispatcher.queue_depth(), 1);
        assert_eq!(dispatcher.deduped(), 0);
        assert_eq!(dispatcher.dropped(), 0);

        // Duplicate enqueue for the same in-flight hash merges waiters and increments deduped.
        dispatcher.enqueue(hash_a, &wasm_a, &engine, 2, Arc::downgrade(&shared.core));
        assert_eq!(dispatcher.queue_depth(), 1);
        assert_eq!(dispatcher.deduped(), 1);
        assert_eq!(dispatcher.dropped(), 0);
        assert_eq!(in_flight.lock().unwrap().get(&hash_a).unwrap().len(), 2);

        // Enqueue of a distinct hash while channel is full increments dropped and rolls back depth.
        dispatcher.enqueue(hash_b, &wasm_b, &engine, 3, Arc::downgrade(&shared.core));
        assert_eq!(dispatcher.queue_depth(), 1);
        assert_eq!(dispatcher.deduped(), 1);
        assert_eq!(dispatcher.dropped(), 1);
        assert!(!in_flight.lock().unwrap().contains_key(&hash_b));

        // Drain the queued job on a worker thread and verify queue_depth returns to 0.
        let worker_in_flight = Arc::clone(&in_flight);
        let worker_depth = Arc::clone(&queue_depth);
        let worker = std::thread::spawn(move || {
            run_tier1_worker(rx, worker_in_flight, worker_depth);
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
            shared.compile(&mut store1, &engine, &memory, &mut task1, &wasm_e2e, 1, 0),
            0
        );
        // Task 2 has not synced the epoch bumped by task 1's compile.
        assert!(!shared.needs_sync(&task1));
        assert!(shared.needs_sync(&task2));
        shared.sync_task(&mut store2, &memory, &mut task2).unwrap();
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
        shared.sync_task(&mut store1, &memory, &mut task1).unwrap();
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
}
