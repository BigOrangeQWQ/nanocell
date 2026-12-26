use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::path::{
    iter_segments, join_normalized_child, next_segment, normalize_path, normalize_path_cow,
    resolve_symlink_target, resolve_symlink_with_remaining, split_normalized_parent,
};
use crate::schema::{DEFAULT_CHUNK_SIZE, ROOT_INO, SCHEMA_VERSION, VFS_SCHEMA_SQL};
use crate::types::{
    DiffEntry, DiffNodeSummary, FileType, GcResult, MkdirOptions, PathResolveOutcome, RmOptions,
    SnapshotInfo, Vfs, VfsChange, VfsChangeOp, VfsDirent, VfsQuota, VfsStat, WhiteoutEntry,
    WhiteoutKind, WriteFileOptions, diff_sorted_trees, now_ms, run_transaction,
};

const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const MAX_SYMLINK_DEPTH: usize = 40;
const MIN_CHUNK_SIZE: usize = 512;
const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024; // 16 MiB upper bound against corrupt DB OOM
const MAX_SYMLINK_TARGET_LEN: usize = 64 * 1024; // 64 KiB cap on symlink target strings
const MAX_UNBOUNDED_READ_BYTES: usize = 256 * 1024 * 1024; // 256 MiB safety ceiling for single-shot read_file when quota is unset
const MAX_CHANGES_ROWS: i64 = 10_000;
const CHANGES_PRUNE_INTERVAL: i64 = 1_024;
const MAX_DIRENT_CACHE_ENTRIES: usize = 4_096;
const MAX_KNOWN_MEMORY_BLOBS: usize = 4_096;
const MAX_RECURSIVE_RM_DEPTH: i64 = 1_024;
const DEFAULT_FILE_MODE: u32 = 0o644;
const DEFAULT_DIR_MODE: u32 = 0o755;
const DEFAULT_SYMLINK_MODE: u32 = 0o777;
const MAX_SAFE_OFFSET: u64 = (1u64 << 53) - 1;
const CACHE_UNKNOWN: u8 = 0;
const CACHE_FALSE: u8 = 1;
const CACHE_TRUE: u8 = 2;

#[derive(Debug, Clone, Default)]
pub struct SqliteVfsOptions {
    /// Path to SQLite database file, or `None` for `:memory:`.
    pub filename: Option<PathBuf>,
    /// Chunk size in bytes for CAS splitting. Default: 64 KiB.
    pub chunk_size: Option<usize>,
    /// Optional resource guardrails.
    pub quota: VfsQuota,
    /// Enable WAL journal mode for file-backed databases. Default: `true`.
    pub wal: Option<bool>,
}

#[derive(Debug, Clone)]
pub(crate) struct NodeRow {
    pub(crate) ino: i64,
    pub(crate) file_type: FileType,
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) size: u64,
    pub(crate) nlink: u32,
    pub(crate) target: Option<String>,
    pub(crate) atime_ms: i64,
    pub(crate) mtime_ms: i64,
    pub(crate) ctime_ms: i64,
    pub(crate) rev: i64,
}

impl NodeRow {
    fn from_row_offset(row: &rusqlite::Row<'_>, offset: usize) -> rusqlite::Result<Self> {
        let type_str = row.get_ref(offset + 1)?.as_str()?;
        let file_type = FileType::from_db(type_str).unwrap_or(FileType::File);
        let raw_size: i64 = row.get(offset + 5)?;
        if raw_size < 0 {
            return Err(rusqlite::Error::IntegralValueOutOfRange(
                offset + 5,
                raw_size,
            ));
        }
        Ok(Self {
            ino: row.get(offset)?,
            file_type,
            mode: row.get::<_, i64>(offset + 2)? as u32,
            uid: row.get::<_, i64>(offset + 3)? as u32,
            gid: row.get::<_, i64>(offset + 4)? as u32,
            size: raw_size as u64,
            nlink: row.get::<_, i64>(offset + 6)?.max(0) as u32,
            target: row.get(offset + 7)?,
            atime_ms: row.get(offset + 8)?,
            mtime_ms: row.get(offset + 9)?,
            ctime_ms: row.get(offset + 10)?,
            rev: row.get(offset + 11)?,
        })
    }

    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Self::from_row_offset(row, 0)
    }

    pub(crate) fn to_stat(&self) -> VfsStat {
        VfsStat {
            ino: self.ino,
            file_type: self.file_type,
            mode: self.mode,
            size: self.size,
            uid: self.uid,
            gid: self.gid,
            nlink: self.nlink,
            atime_ms: self.atime_ms,
            mtime_ms: self.mtime_ms,
            ctime_ms: self.ctime_ms,
            rev: self.rev,
        }
    }
}

pub(crate) type TreeFullHashEntry = (FileType, u64, Option<String>);
type CommitChildRow = (String, i64, FileType, u32, u64, Option<String>);

#[derive(Debug, Clone)]
pub(crate) struct TreeCommitEntry {
    pub(crate) path: String,
    pub(crate) ino: i64,
    pub(crate) file_type: FileType,
    pub(crate) mode: u32,
    pub(crate) size: u64,
    pub(crate) target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotChunkRef {
    idx: u64,
    hash: String,
    length: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotNodeRecord {
    #[serde(rename = "type")]
    file_type: FileType,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    target: Option<String>,
    mtime_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunks: Option<Vec<SnapshotChunkRef>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotWhiteoutRecord {
    path: String,
    kind: WhiteoutKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotPayload {
    nodes: BTreeMap<String, SnapshotNodeRecord>,
    whiteouts: Vec<SnapshotWhiteoutRecord>,
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(data);
    let mut out = [0u8; 64];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    String::from_utf8(out.to_vec()).expect("hex lookup table only produces valid ASCII UTF-8")
}

/// Fast 128-bit non-cryptographic chunk hash (two independent 64-bit wymix lanes) writing
/// ASCII hex directly into a stack `[u8; 32]` (zero heap allocation). Used solely for
/// ephemeral `:memory:` SQLite VFS blob deduplication (~10x faster than SHA-256 on 64 KiB
/// chunks). File-backed databases always use cryptographic SHA-256 for persistent/TS interop.
#[inline]
fn fast_hash128_hex_bytes(data: &[u8]) -> [u8; 32] {
    #[inline(always)]
    fn wymix(a: u64, b: u64) -> u64 {
        let p = (a as u128).wrapping_mul(b as u128);
        (p as u64) ^ ((p >> 64) as u64)
    }

    const P1: u64 = 0xa076_1d64_78bd_642f;
    const P2: u64 = 0xe703_7ed1_a0b4_28db;
    const P3: u64 = 0x8ebc_6af0_9c88_c6e3;
    const P4: u64 = 0x5899_65cc_7537_4cc3;
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let len = data.len() as u64;
    let mut h1 = P1 ^ len;
    let mut h2 = P2 ^ len.rotate_left(32);

    let (chunks, rem) = data.as_chunks::<16>();
    for c in chunks {
        let w0 = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        let w1 = u64::from_le_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]);
        h1 = wymix(h1 ^ w0, P2 ^ w1);
        h2 = wymix(h2 ^ w1, P3 ^ w0);
    }
    let mut tail0 = 0u64;
    let mut tail1 = 0u64;
    if let Some((first8, rest)) = rem.split_first_chunk::<8>() {
        tail0 = u64::from_le_bytes(*first8);
        for (i, &b) in rest.iter().enumerate() {
            tail1 |= (b as u64) << (i * 8);
        }
    } else {
        for (i, &b) in rem.iter().enumerate() {
            tail0 |= (b as u64) << (i * 8);
        }
    }
    h1 = wymix(h1 ^ tail0 ^ P4, P1 ^ tail1 ^ len);
    h2 = wymix(h2 ^ tail1 ^ P1, P4 ^ tail0 ^ len);
    // Final avalanche cross-mix.
    let lo = wymix(h1 ^ P3, h2 ^ P2);
    let hi = wymix(h2 ^ P4, h1 ^ P1);

    let mut out = [0u8; 32];
    let bytes_lo = lo.to_be_bytes();
    let bytes_hi = hi.to_be_bytes();
    for i in 0..8 {
        out[i * 2] = HEX[(bytes_hi[i] >> 4) as usize];
        out[i * 2 + 1] = HEX[(bytes_hi[i] & 0x0f) as usize];
        out[16 + i * 2] = HEX[(bytes_lo[i] >> 4) as usize];
        out[16 + i * 2 + 1] = HEX[(bytes_lo[i] & 0x0f) as usize];
    }
    out
}

#[inline]
fn is_all_zero_words(data: &[u8]) -> bool {
    let (chunks, rem) = data.as_chunks::<8>();
    chunks.iter().all(|c| u64::from_ne_bytes(*c) == 0) && rem.iter().all(|&b| b == 0)
}

#[inline]
fn zero_default_chunk_fast_hash() -> [u8; 32] {
    static ZERO_HASH: OnceLock<[u8; 32]> = OnceLock::new();
    *ZERO_HASH.get_or_init(|| {
        let zeroes = vec![0u8; DEFAULT_CHUNK_SIZE];
        fast_hash128_hex_bytes(&zeroes)
    })
}

#[inline]
fn fast_memory_chunk_hash(data: &[u8]) -> [u8; 32] {
    if data.len() == DEFAULT_CHUNK_SIZE && is_all_zero_words(data) {
        return zero_default_chunk_fast_hash();
    }
    fast_hash128_hex_bytes(data)
}

fn content_digest(node: &SnapshotNodeRecord) -> Option<String> {
    match node.file_type {
        FileType::Dir => None,
        FileType::Symlink => Some(format!("symlink:{}", node.target.as_deref().unwrap_or(""))),
        FileType::File => {
            let chunks = node.chunks.as_deref().unwrap_or(&[]);
            if chunks.is_empty() {
                Some("empty".to_string())
            } else if chunks.len() == 1 {
                Some(chunks[0].hash.clone())
            } else {
                let joined = chunks
                    .iter()
                    .map(|c| format!("{}:{}:{}", c.idx, c.hash, c.length))
                    .collect::<Vec<_>>()
                    .join("|");
                Some(sha256_hex(joined.as_bytes()))
            }
        }
    }
}

#[derive(Default)]
struct WhiteoutIndex {
    entries: BTreeMap<String, WhiteoutKind>,
    child_whiteouts: HashMap<String, HashSet<String>>,
}

impl WhiteoutIndex {
    fn insert(&mut self, path: String, kind: WhiteoutKind) {
        let prev = self.entries.insert(path.clone(), kind);
        if path == "/" {
            return;
        }
        let (parent, name) = split_normalized_parent(&path);
        match (prev, kind) {
            (Some(WhiteoutKind::Whiteout), WhiteoutKind::Opaque) => {
                if let Some(set) = self.child_whiteouts.get_mut(parent) {
                    set.remove(name);
                    if set.is_empty() {
                        self.child_whiteouts.remove(parent);
                    }
                }
            }
            (_, WhiteoutKind::Whiteout) => {
                self.child_whiteouts
                    .entry(parent.to_string())
                    .or_default()
                    .insert(name.to_string());
            }
            _ => {}
        }
    }

    fn remove(&mut self, norm_path: &str) {
        if let Some(prev) = self.entries.remove(norm_path)
            && prev == WhiteoutKind::Whiteout
            && norm_path != "/"
        {
            let (parent, name) = split_normalized_parent(norm_path);
            if let Some(set) = self.child_whiteouts.get_mut(parent) {
                set.remove(name);
                if set.is_empty() {
                    self.child_whiteouts.remove(parent);
                }
            }
        }
    }

    fn remove_under(&mut self, norm_prefix: &str) {
        self.remove(norm_prefix);
        let range_start = format!("{norm_prefix}/");
        let range_end = format!("{norm_prefix}0");
        let to_remove: Vec<String> = self
            .entries
            .range::<str, _>((
                Bound::Included(range_start.as_str()),
                Bound::Excluded(range_end.as_str()),
            ))
            .map(|(k, _)| k.clone())
            .collect();
        for key in to_remove {
            self.remove(&key);
        }
    }
}

/// Lock-free atomic empty-state flags shared between [`SqliteVfs`] and [`SqliteVfsCore`].
///
/// For in-memory SQLite DBs (including the default `OverlayVfs` CoW upper layer and default
/// root mounts), concurrent `&self` readers can inspect clean/empty state via `Acquire` atomic
/// loads without acquiring the `SqliteVfsCore` mutex.
struct SqliteFastFlags {
    is_memory: bool,
    non_root_nodes_cache: AtomicU8,
    whiteouts_cache: AtomicU8,
    symlinks_cache: AtomicU8,
}

impl SqliteFastFlags {
    fn new(is_memory: bool) -> Self {
        let init = if is_memory { CACHE_FALSE } else { CACHE_UNKNOWN };
        Self {
            is_memory,
            non_root_nodes_cache: AtomicU8::new(init),
            whiteouts_cache: AtomicU8::new(init),
            symlinks_cache: AtomicU8::new(init),
        }
    }

    #[inline]
    fn fast_has_non_root_nodes(&self) -> Option<bool> {
        if !self.is_memory {
            return None;
        }
        match self.non_root_nodes_cache.load(Ordering::Acquire) {
            CACHE_FALSE => Some(false),
            CACHE_TRUE => Some(true),
            _ => None,
        }
    }

    #[inline]
    fn fast_has_whiteouts(&self) -> Option<bool> {
        if !self.is_memory {
            return None;
        }
        match self.whiteouts_cache.load(Ordering::Acquire) {
            CACHE_FALSE => Some(false),
            CACHE_TRUE => Some(true),
            _ => None,
        }
    }

    #[inline]
    fn fast_has_symlinks(&self) -> Option<bool> {
        if !self.is_memory {
            return None;
        }
        if self.non_root_nodes_cache.load(Ordering::Acquire) == CACHE_FALSE {
            return Some(false);
        }
        match self.symlinks_cache.load(Ordering::Acquire) {
            CACHE_FALSE => Some(false),
            CACHE_TRUE => Some(true),
            _ => None,
        }
    }
}

struct SqliteVfsCore {
    conn: Connection,
    is_memory: bool,
    chunk_size: usize,
    quota: VfsQuota,
    open_inode_refs: HashMap<i64, usize>,
    tx_depth: usize,
    /// Fast-path empty-state hints (validated via `PRAGMA data_version` on file-backed DBs).
    flags: Arc<SqliteFastFlags>,
    /// Lazy O(1) quota counters (validated against `PRAGMA data_version` for file-backed DBs).
    cached_node_count: Cell<Option<usize>>,
    cached_total_file_size: Cell<Option<u64>>,
    cached_data_version: Cell<Option<i64>>,
    /// In-memory revision counter for `:memory:` DBs (avoids per-write `vfs_meta` read/write round-trip).
    cached_rev: Cell<Option<i64>>,
    /// Tracks approximate uncollected orphan blob bytes under `max_total_size` to trigger inline GC.
    pending_orphan_bytes: Cell<u64>,
    /// Bounded zero-allocation O(1) `(parent_ino -> name -> Option<NodeRow>)` cache invalidated on structural mutations.
    dirent_cache: RefCell<HashMap<i64, HashMap<String, Option<NodeRow>>>>,
    /// Secondary `ino -> [(parent_ino, name)]` index for O(1) in-place metadata updates on data-only writes.
    dirent_cache_by_ino: RefCell<HashMap<i64, Vec<(i64, String)>>>,
    dirent_cache_entries: Cell<usize>,
    /// Bounded dedup set of 128-bit ASCII hex blob hashes already inserted into `:memory:` `vfs_blobs`.
    /// Cleared on `gc()`, inline orphan reclamation, `rollback_tx()`, `rollback()`, `clear_all_data()`,
    /// and any external `PRAGMA data_version` change.
    known_memory_blobs: RefCell<HashSet<[u8; 32]>>,
    /// Cached metadata for the most recently written inode so sequential `write_inode_at_named`
    /// calls skip redundant `SELECT ... FROM vfs_nodes WHERE ino = ?1` queries.
    last_write_node: RefCell<Option<NodeRow>>,
    /// Lazy O(1) in-memory mirror of `vfs_whiteouts` (exact path -> kind, and parent -> direct child whiteouts).
    whiteout_index: RefCell<Option<WhiteoutIndex>>,
    /// Zero-SQL in-memory snapshots taken while an in-memory DB has no non-root nodes and no whiteouts.
    empty_snapshots: HashMap<String, SnapshotInfo>,
    /// Zero-JSON, zero-WAL in-memory ephemeral snapshots (for internal `__nanocell_*` guards)
    /// that avoid serializing `tree_json` and writing/deleting rows in `vfs_snapshots`.
    ephemeral_snapshots: HashMap<String, (SnapshotInfo, SnapshotPayload)>,
}

impl SqliteVfsCore {
    fn new(opts: SqliteVfsOptions) -> VfsResult<Self> {
        let (is_memory, conn) = match opts.filename.as_deref() {
            Some(p) if p.as_os_str() != ":memory:" => (false, Connection::open(p)?),
            _ => (true, Connection::open_in_memory()?),
        };

        if is_memory {
            conn.execute_batch(
                "PRAGMA foreign_keys = ON;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA locking_mode = EXCLUSIVE;
                 PRAGMA synchronous = OFF;
                 PRAGMA cache_size = -16000;",
            )?;
        } else {
            conn.execute_batch(
                "PRAGMA foreign_keys = ON;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA cache_size = -16000;
                 PRAGMA mmap_size = 67108864;",
            )?;
            if opts.wal.unwrap_or(true) {
                conn.execute_batch(
                    "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;",
                )?;
            }
        }
        conn.execute_batch(VFS_SCHEMA_SQL)?;

        let flags = Arc::new(SqliteFastFlags::new(is_memory));
        let mut vfs = Self {
            conn,
            is_memory,
            chunk_size: DEFAULT_CHUNK_SIZE,
            quota: opts.quota,
            open_inode_refs: HashMap::new(),
            tx_depth: 0,
            flags,
            cached_node_count: Cell::new(None),
            cached_total_file_size: Cell::new(None),
            cached_data_version: Cell::new(None),
            cached_rev: Cell::new(None),
            pending_orphan_bytes: Cell::new(0),
            dirent_cache: RefCell::new(HashMap::new()),
            dirent_cache_by_ino: RefCell::new(HashMap::new()),
            dirent_cache_entries: Cell::new(0),
            known_memory_blobs: RefCell::new(HashSet::new()),
            last_write_node: RefCell::new(None),
            whiteout_index: RefCell::new(None),
            empty_snapshots: HashMap::new(),
            ephemeral_snapshots: HashMap::new(),
        };

        if let Some(existing) = vfs.get_meta("chunk_size")? {
            let parsed = existing.parse::<usize>().map_err(|_| {
                VfsError::new(VfsErrorCode::Einval, "corrupt chunk_size in vfs_meta")
            })?;
            if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&parsed) {
                return Err(VfsError::new(
                    VfsErrorCode::Einval,
                    format!(
                        "corrupt chunk_size in vfs_meta: {parsed} (must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE})"
                    ),
                ));
            }
            vfs.chunk_size = parsed;
        } else {
            let cs = opts.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
            if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&cs) {
                return Err(VfsError::new(
                    VfsErrorCode::Einval,
                    format!(
                        "chunkSize must be an integer between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}"
                    ),
                ));
            }
            vfs.chunk_size = cs;
            vfs.set_meta("schema_version", &SCHEMA_VERSION.to_string())?;
            vfs.set_meta("rev", "0")?;
            vfs.set_meta("chunk_size", &cs.to_string())?;
        }

        if is_memory {
            let initial_rev = vfs
                .get_meta("rev")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            vfs.cached_rev.set(Some(initial_rev));
        }

        vfs.ensure_root_node()?;
        Ok(vfs)
    }

    fn run_tx<T>(&mut self, f: impl FnOnce(&mut Self) -> VfsResult<T>) -> VfsResult<T> {
        self.begin_tx()?;
        match f(self) {
            Ok(val) => {
                self.commit_tx()?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.rollback_tx();
                Err(err)
            }
        }
    }

    #[inline]
    fn clear_last_write_node_if(&self, ino: i64) {
        let mut slot = self.last_write_node.borrow_mut();
        if slot.as_ref().is_some_and(|n| n.ino == ino) {
            *slot = None;
        }
    }

    #[inline]
    fn invalidate_lookup_cache(&self) {
        *self.last_write_node.borrow_mut() = None;
        if self.dirent_cache_entries.get() > 0 {
            self.dirent_cache.borrow_mut().clear();
            self.dirent_cache_by_ino.borrow_mut().clear();
            self.dirent_cache_entries.set(0);
        }
    }

    /// Update any cached `NodeRow` entries matching `ino` in O(1) without clearing unrelated directories.
    #[inline]
    fn update_cached_node(&self, ino: i64, mut update: impl FnMut(&mut NodeRow)) {
        if self.dirent_cache_entries.get() == 0 {
            return;
        }
        let by_ino = self.dirent_cache_by_ino.borrow();
        let Some(locs) = by_ino.get(&ino) else {
            return;
        };
        let mut cache = self.dirent_cache.borrow_mut();
        for (parent_ino, name) in locs {
            if let Some(dir_map) = cache.get_mut(parent_ino)
                && let Some(Some(node)) = dir_map.get_mut(name)
                && node.ino == ino
            {
                update(node);
            }
        }
    }

    #[inline]
    fn invalidate_nodes_cache(&self) {
        self.flags
            .non_root_nodes_cache
            .store(CACHE_UNKNOWN, Ordering::Release);
        self.invalidate_lookup_cache();
    }

    #[inline]
    fn invalidate_all_caches(&self) {
        self.flags
            .non_root_nodes_cache
            .store(CACHE_UNKNOWN, Ordering::Release);
        self.flags
            .whiteouts_cache
            .store(CACHE_UNKNOWN, Ordering::Release);
        self.flags
            .symlinks_cache
            .store(CACHE_UNKNOWN, Ordering::Release);
        self.cached_node_count.set(None);
        self.cached_total_file_size.set(None);
        if !self.is_memory {
            self.cached_rev.set(None);
        } else {
            self.known_memory_blobs.borrow_mut().clear();
        }
        self.invalidate_lookup_cache();
        *self.whiteout_index.borrow_mut() = None;
    }

    #[inline]
    pub(crate) fn sync_external_cache(&self) -> VfsResult<()> {
        if self.is_memory {
            return Ok(());
        }
        let mut stmt = self.conn.prepare_cached("PRAGMA data_version")?;
        let dv: i64 = stmt.query_row([], |r| r.get(0))?;
        if self.cached_data_version.get() != Some(dv) {
            self.cached_data_version.set(Some(dv));
            self.invalidate_all_caches();
        }
        Ok(())
    }

    #[inline]
    fn adjust_cached_node_count(&self, delta: isize) {
        if let Some(cur) = self.cached_node_count.get() {
            self.cached_node_count
                .set(Some(cur.saturating_add_signed(delta)));
        }
    }

    #[inline]
    fn adjust_cached_total_file_size(&self, old_size: u64, new_size: u64) {
        if let Some(cur) = self.cached_total_file_size.get() {
            self.cached_total_file_size
                .set(Some(cur.saturating_sub(old_size).saturating_add(new_size)));
        }
    }

    fn ensure_whiteout_index_synced(&self) -> VfsResult<()> {
        if self.whiteout_index.borrow().is_some() {
            return Ok(());
        }
        let mut idx = WhiteoutIndex::default();
        let mut stmt = self
            .conn
            .prepare_cached("SELECT path, kind FROM vfs_whiteouts")?;
        let rows = stmt.query_map([], |r| {
            let path: String = r.get(0)?;
            let kind_str: String = r.get(1)?;
            Ok((
                path,
                WhiteoutKind::from_db(&kind_str).unwrap_or(WhiteoutKind::Whiteout),
            ))
        })?;
        for row in rows {
            let (path, kind) = row?;
            idx.insert(path, kind);
        }
        self.flags.whiteouts_cache.store(
            if idx.entries.is_empty() {
                CACHE_FALSE
            } else {
                CACHE_TRUE
            },
            Ordering::Release,
        );
        *self.whiteout_index.borrow_mut() = Some(idx);
        Ok(())
    }

    /// O(1) lookup of whiteout kind assuming `sync_external_cache()` was already called once
    /// for the current operation.
    pub(crate) fn get_whiteout_kind_synced(&self, norm_path: &str) -> VfsResult<Option<WhiteoutKind>> {
        if !self.has_whiteouts_synced()? {
            return Ok(None);
        }
        self.ensure_whiteout_index_synced()?;
        Ok(self
            .whiteout_index
            .borrow()
            .as_ref()
            .and_then(|idx| idx.entries.get(norm_path).copied()))
    }

    /// O(1) lookup of whiteout kind for an already-normalized path (zero SQL when cached).
    pub(crate) fn get_whiteout_kind(&self, norm_path: &str) -> VfsResult<Option<WhiteoutKind>> {
        self.sync_external_cache()?;
        self.get_whiteout_kind_synced(norm_path)
    }

    /// Zero-clone O(1) access to direct child whiteout names under `norm_dir`.
    pub(crate) fn with_child_whiteout_names<R>(
        &self,
        norm_dir: &str,
        f: impl FnOnce(Option<&HashSet<String>>) -> R,
    ) -> VfsResult<R> {
        self.sync_external_cache()?;
        if !self.has_whiteouts_synced()? {
            return Ok(f(None));
        }
        self.ensure_whiteout_index_synced()?;
        let guard = self.whiteout_index.borrow();
        let set = guard
            .as_ref()
            .and_then(|idx| idx.child_whiteouts.get(norm_dir));
        Ok(f(set))
    }

    /// Returns `(has_non_root_nodes, has_whiteouts)` with at most ONE `PRAGMA data_version` sync.
    pub(crate) fn staged_state_synced(&self) -> VfsResult<(bool, bool)> {
        self.sync_external_cache()?;
        Ok((self.has_non_root_nodes_synced()?, self.has_whiteouts_synced()?))
    }

    pub(crate) fn has_non_root_nodes_synced(&self) -> VfsResult<bool> {
        match self.flags.non_root_nodes_cache.load(Ordering::Acquire) {
            CACHE_FALSE => return Ok(false),
            CACHE_TRUE => return Ok(true),
            _ => {}
        }
        let mut stmt = self
            .conn
            .prepare_cached("SELECT 1 FROM vfs_nodes WHERE ino != ?1 LIMIT 1")?;
        let exists = stmt
            .query_row(params![ROOT_INO], |r| r.get::<_, i64>(0))
            .optional()?
            .is_some();
        self.flags.non_root_nodes_cache.store(
            if exists { CACHE_TRUE } else { CACHE_FALSE },
            Ordering::Release,
        );
        Ok(exists)
    }

    /// Returns `true` if any node other than the root directory (`/`) exists in this SQLite VFS.
    /// Zero-SQL O(1) fast path for in-memory DBs and `PRAGMA data_version`-validated cache for file DBs.
    pub fn has_non_root_nodes(&self) -> VfsResult<bool> {
        self.sync_external_cache()?;
        self.has_non_root_nodes_synced()
    }

    /// Returns `true` if any symlink node exists in this SQLite VFS (zero-SQL O(1) fast path).
    pub fn has_symlinks(&self) -> VfsResult<bool> {
        self.sync_external_cache()?;
        if self.flags.non_root_nodes_cache.load(Ordering::Acquire) == CACHE_FALSE {
            return Ok(false);
        }
        match self.flags.symlinks_cache.load(Ordering::Acquire) {
            CACHE_FALSE => return Ok(false),
            CACHE_TRUE => return Ok(true),
            _ => {}
        }
        let mut stmt = self
            .conn
            .prepare_cached("SELECT 1 FROM vfs_nodes WHERE type = 'symlink' LIMIT 1")?;
        let exists = stmt
            .query_row([], |r| r.get::<_, i64>(0))
            .optional()?
            .is_some();
        self.flags.symlinks_cache.store(
            if exists { CACHE_TRUE } else { CACHE_FALSE },
            Ordering::Release,
        );
        Ok(exists)
    }

    fn get_meta(&self, key: &str) -> VfsResult<Option<String>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT v FROM vfs_meta WHERE k = ?1")?;
        let val = stmt.query_row(params![key], |r| r.get(0)).optional()?;
        Ok(val)
    }

    fn set_meta(&self, key: &str, value: &str) -> VfsResult<()> {
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO vfs_meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        )?;
        stmt.execute(params![key, value])?;
        Ok(())
    }

    fn ensure_root_node(&self) -> VfsResult<()> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT ino FROM vfs_nodes WHERE ino = ?1")?;
        let exists: Option<i64> = stmt.query_row(params![ROOT_INO], |r| r.get(0)).optional()?;
        if exists.is_none() {
            let now = now_ms();
            self.conn.execute(
                "INSERT INTO vfs_nodes (ino, type, mode, uid, gid, size, nlink, target, atime_ms, mtime_ms, ctime_ms, rev)
                 VALUES (?1, 'dir', ?2, 0, 0, 0, 2, NULL, ?3, ?4, ?5, 0)",
                params![ROOT_INO, DEFAULT_DIR_MODE as i64, now, now, now],
            )?;
        }
        Ok(())
    }

    fn prune_changes_if_needed(&self, latest_rev: i64) -> VfsResult<()> {
        if latest_rev > MAX_CHANGES_ROWS && latest_rev % CHANGES_PRUNE_INTERVAL == 0 {
            let cutoff = latest_rev - MAX_CHANGES_ROWS;
            let mut del = self
                .conn
                .prepare_cached("DELETE FROM vfs_changes WHERE rev <= ?1")?;
            del.execute(params![cutoff])?;
        }
        Ok(())
    }

    fn next_rev_raw(&self, path: &str, op: VfsChangeOp, file_type: FileType, now: i64) -> VfsResult<i64> {
        let next: i64 = if self.is_memory {
            let cur = self.cached_rev.get().unwrap_or(0);
            let next = cur + 1;
            self.cached_rev.set(Some(next));
            next
        } else {
            let mut stmt = self.conn.prepare_cached(
                "INSERT INTO vfs_meta (k, v) VALUES ('rev', '1')
                 ON CONFLICT(k) DO UPDATE SET v = CAST(CAST(vfs_meta.v AS INTEGER) + 1 AS TEXT)
                 RETURNING CAST(v AS INTEGER)",
            )?;
            stmt.query_row([], |r| r.get(0))?
        };
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO vfs_changes (rev, path, op, type, mtime_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        stmt.execute(params![next, path, op.as_str(), file_type.as_str(), now])?;
        self.prune_changes_if_needed(next)?;
        Ok(next)
    }

    fn next_rev(&self, path: &str, op: VfsChangeOp, file_type: FileType, now: i64) -> VfsResult<i64> {
        self.invalidate_lookup_cache();
        self.next_rev_raw(path, op, file_type, now)
    }

    pub(crate) fn get_node(&self, ino: i64) -> VfsResult<Option<NodeRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT ino, type, mode, uid, gid, size, nlink, target, atime_ms, mtime_ms, ctime_ms, rev
             FROM vfs_nodes WHERE ino = ?1",
        )?;
        let row = stmt
            .query_row(params![ino], NodeRow::from_row)
            .optional()?;
        Ok(row)
    }

    fn lookup_child(&self, parent_ino: i64, name: &str) -> VfsResult<Option<i64>> {
        if let Some(node) = self.lookup_child_node(parent_ino, name)? {
            return Ok(Some(node.ino));
        }
        Ok(None)
    }

    /// Lookup a direct child node assuming `sync_external_cache()` was already called once
    /// for the current operation (avoids $O(D)$ redundant `PRAGMA data_version` queries on file DBs).
    pub(crate) fn lookup_child_node_synced(
        &self,
        parent_ino: i64,
        name: &str,
    ) -> VfsResult<Option<NodeRow>> {
        if self.dirent_cache_entries.get() > 0 {
            let cache = self.dirent_cache.borrow();
            if let Some(dir_map) = cache.get(&parent_ino)
                && let Some(hit) = dir_map.get(name)
            {
                return Ok(hit.clone());
            }
        }
        let mut stmt = self.conn.prepare_cached(
            "SELECT n.ino, n.type, n.mode, n.uid, n.gid, n.size, n.nlink, n.target, n.atime_ms, n.mtime_ms, n.ctime_ms, n.rev
             FROM vfs_dirents d
             JOIN vfs_nodes n ON n.ino = d.ino
             WHERE d.parent_ino = ?1 AND d.name = ?2",
        )?;
        let row = stmt
            .query_row(params![parent_ino, name], NodeRow::from_row)
            .optional()?;
        let mut cache = self.dirent_cache.borrow_mut();
        if self.dirent_cache_entries.get() >= MAX_DIRENT_CACHE_ENTRIES {
            cache.clear();
            self.dirent_cache_by_ino.borrow_mut().clear();
            self.dirent_cache_entries.set(0);
        }
        let dir_map = cache.entry(parent_ino).or_default();
        if dir_map.insert(name.to_string(), row.clone()).is_none() {
            self.dirent_cache_entries
                .set(self.dirent_cache_entries.get() + 1);
            if let Some(ref node) = row {
                self.dirent_cache_by_ino
                    .borrow_mut()
                    .entry(node.ino)
                    .or_default()
                    .push((parent_ino, name.to_string()));
            }
        }
        Ok(row)
    }

    pub(crate) fn lookup_child_node(&self, parent_ino: i64, name: &str) -> VfsResult<Option<NodeRow>> {
        self.sync_external_cache()?;
        self.lookup_child_node_synced(parent_ino, name)
    }

    fn check_node_quota(&self, additional: usize) -> VfsResult<()> {
        if let Some(max_nodes) = self.quota.max_nodes {
            self.sync_external_cache()?;
            let current = match self.cached_node_count.get() {
                Some(c) => c,
                None => {
                    let mut stmt = self
                        .conn
                        .prepare_cached("SELECT COUNT(*) FROM vfs_nodes")?;
                    let c = stmt.query_row([], |r| r.get::<_, i64>(0))? as usize;
                    self.cached_node_count.set(Some(c));
                    c
                }
            };
            if current + additional > max_nodes {
                return Err(VfsError::new(
                    VfsErrorCode::Enospc,
                    format!("maxNodes quota exceeded ({max_nodes})"),
                ));
            }
        }
        Ok(())
    }

    fn check_size_quota(&self, new_size: u64, old_size: u64, path: &str) -> VfsResult<()> {
        if let Some(max_file) = self.quota.max_file_size
            && new_size > max_file
        {
            return Err(VfsError::new(
                VfsErrorCode::Enospc,
                format!("maxFileSize quota exceeded ({max_file})"),
            )
            .with_path(path));
        }
        if let Some(max_total) = self.quota.max_total_size {
            self.sync_external_cache()?;
            let current_total = match self.cached_total_file_size.get() {
                Some(s) => s,
                None => {
                    let mut stmt = self.conn.prepare_cached(
                        "SELECT COALESCE(SUM(size), 0) FROM vfs_nodes WHERE type = 'file'",
                    )?;
                    let s = stmt.query_row([], |r| r.get::<_, i64>(0))? as u64;
                    self.cached_total_file_size.set(Some(s));
                    s
                }
            };
            let next_total = current_total
                .saturating_sub(old_size)
                .saturating_add(new_size);
            if next_total > max_total {
                return Err(VfsError::new(
                    VfsErrorCode::Enospc,
                    format!("maxTotalSize quota exceeded ({max_total})"),
                )
                .with_path(path));
            }
        }
        Ok(())
    }

    /// Zero-allocation node resolution when caller does not need the canonical path string
    /// (stat/lstat/exists/read_file/readdir/open_inode). Syncs external cache once per call.
    fn resolve_node_only(
        &self,
        input_path: &str,
        follow_last: bool,
        depth: usize,
    ) -> VfsResult<NodeRow> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(
                VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                    .with_path(input_path),
            );
        }
        if depth == 0 {
            self.sync_external_cache()?;
        }
        let norm = normalize_path_cow(input_path)?;
        if norm == "/" {
            return self.get_node(ROOT_INO)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "root inode missing").with_path("/")
            });
        }

        let mut current_node: Option<NodeRow> = None;
        let mut current_ino = ROOT_INO;
        let mut acc_end = 0usize;
        let mut rest = &norm[1..];

        while !rest.is_empty() {
            let (part, remaining) = next_segment(rest);
            let is_last = remaining.is_empty();
            if let Some(ref parent) = current_node
                && parent.file_type != FileType::Dir
            {
                return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                    .with_path(&norm[..acc_end]));
            }

            let child_node = self
                .lookup_child_node_synced(current_ino, part)?
                .ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                        .with_path(input_path)
                })?;

            acc_end += 1 + part.len();

            if child_node.file_type == FileType::Symlink && (!is_last || follow_last) {
                let target = child_node.target.as_deref().unwrap_or("");
                let next_input =
                    resolve_symlink_with_remaining(&norm[..acc_end], target, remaining)?;
                return self.resolve_node_only(&next_input, follow_last, depth + 1);
            }

            current_ino = child_node.ino;
            current_node = Some(child_node);
            rest = remaining;
        }

        current_node.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory").with_path(input_path)
        })
    }

    fn resolve_node(
        &self,
        input_path: &str,
        follow_last: bool,
        depth: usize,
    ) -> VfsResult<(NodeRow, String)> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(
                VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                    .with_path(input_path),
            );
        }
        if depth == 0 {
            self.sync_external_cache()?;
        }
        let norm = normalize_path_cow(input_path)?;
        if norm == "/" {
            let root = self
                .get_node(ROOT_INO)?
                .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "root inode missing").with_path("/"))?;
            return Ok((root, "/".to_string()));
        }

        let mut current_node: Option<NodeRow> = None;
        let mut current_ino = ROOT_INO;
        let mut acc_end = 0usize;
        let mut rest = &norm[1..];

        while !rest.is_empty() {
            let (part, remaining) = next_segment(rest);
            let is_last = remaining.is_empty();
            if let Some(ref parent) = current_node
                && parent.file_type != FileType::Dir
            {
                return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                    .with_path(&norm[..acc_end]));
            }

            let child_node = self
                .lookup_child_node_synced(current_ino, part)?
                .ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                        .with_path(input_path)
                })?;

            acc_end += 1 + part.len();

            if child_node.file_type == FileType::Symlink && (!is_last || follow_last) {
                let target = child_node.target.as_deref().unwrap_or("");
                let next_input =
                    resolve_symlink_with_remaining(&norm[..acc_end], target, remaining)?;
                return self.resolve_node(&next_input, follow_last, depth + 1);
            }

            current_ino = child_node.ino;
            current_node = Some(child_node);
            rest = remaining;
        }

        let final_node = current_node.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory").with_path(input_path)
        })?;
        Ok((final_node, norm.into_owned()))
    }

    fn resolve_parent(&self, input_path: &str) -> VfsResult<(NodeRow, String, String)> {
        let norm = normalize_path_cow(input_path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot resolve parent of root")
                    .with_path("/"),
            );
        }
        let (parent_path, name) = split_normalized_parent(&norm);
        let (parent_node, canonical_parent) = self.resolve_node(parent_path, true, 0)?;
        if parent_node.file_type != FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(parent_path),
            );
        }
        let canonical_path = join_normalized_child(&canonical_parent, name);
        Ok((parent_node, name.to_string(), canonical_path))
    }

    fn check_symlink_target_len(&self, target: &str, path: &str) -> VfsResult<()> {
        let len = target.len();
        if len > MAX_SYMLINK_TARGET_LEN {
            return Err(VfsError::new(
                VfsErrorCode::Enametoolong,
                format!("symlink target exceeds maximum length ({MAX_SYMLINK_TARGET_LEN} bytes)"),
            )
            .with_path(path));
        }
        if let Some(max_file) = self.quota.max_file_size
            && (len as u64) > max_file
        {
            return Err(VfsError::new(
                VfsErrorCode::Enospc,
                format!("maxFileSize quota exceeded ({max_file})"),
            )
            .with_path(path));
        }
        Ok(())
    }

    /// Record replaced/deleted file bytes and automatically reclaim orphan CAS blobs inside
    /// the current transaction when `max_total_size` is configured so repeated overwrites
    /// cannot bypass `maxTotalSize` by accumulating uncollected rows in `vfs_blobs`.
    fn note_orphan_bytes(&self, bytes: u64) -> VfsResult<()> {
        let Some(max_total) = self.quota.max_total_size else {
            return Ok(());
        };
        if bytes == 0 {
            return Ok(());
        }
        let next = self.pending_orphan_bytes.get().saturating_add(bytes);
        let threshold = (max_total / 2).max(1);
        if next >= threshold {
            self.reclaim_unreferenced_blobs_inline()?;
            self.pending_orphan_bytes.set(0);
        } else {
            self.pending_orphan_bytes.set(next);
        }
        Ok(())
    }

    fn reclaim_unreferenced_blobs_inline(&self) -> VfsResult<()> {
        let has_snapshots = !self.ephemeral_snapshots.is_empty() || {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT 1 FROM vfs_snapshots LIMIT 1")?;
            stmt.query_row([], |r| r.get::<_, i64>(0))
                .optional()?
                .is_some()
        };
        if !has_snapshots {
            let mut del = self.conn.prepare_cached(
                "DELETE FROM vfs_blobs
                 WHERE NOT EXISTS (SELECT 1 FROM vfs_chunks c WHERE c.hash = vfs_blobs.hash)",
            )?;
            del.execute([])?;
            if self.is_memory {
                self.known_memory_blobs.borrow_mut().clear();
            }
            return Ok(());
        }
        #[derive(Deserialize)]
        struct SnapChunk {
            hash: String,
        }
        #[derive(Deserialize)]
        struct SnapNode {
            chunks: Option<Vec<SnapChunk>>,
        }
        #[derive(Deserialize)]
        struct SnapPayload {
            nodes: HashMap<String, SnapNode>,
        }
        self.conn.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS _gc_snap_hashes (hash TEXT PRIMARY KEY);
             DELETE FROM _gc_snap_hashes;",
        )?;
        {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT tree_json FROM vfs_snapshots")?;
            let mut ins = self
                .conn
                .prepare_cached("INSERT OR IGNORE INTO _gc_snap_hashes (hash) VALUES (?1)")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let json: String = row.get(0)?;
                if let Ok(payload) = serde_json::from_str::<SnapPayload>(&json) {
                    for node in payload.nodes.values() {
                        if let Some(chunks) = &node.chunks {
                            for ch in chunks {
                                ins.execute(params![ch.hash])?;
                            }
                        }
                    }
                }
            }
            for (_, payload) in self.ephemeral_snapshots.values() {
                for node in payload.nodes.values() {
                    if let Some(chunks) = &node.chunks {
                        for ch in chunks {
                            ins.execute(params![ch.hash])?;
                        }
                    }
                }
            }
        }
        let mut del = self.conn.prepare_cached(
            "DELETE FROM vfs_blobs
             WHERE NOT EXISTS (SELECT 1 FROM vfs_chunks c WHERE c.hash = vfs_blobs.hash)
               AND NOT EXISTS (SELECT 1 FROM _gc_snap_hashes s WHERE s.hash = vfs_blobs.hash)",
        )?;
        del.execute([])?;
        self.conn.execute("DELETE FROM _gc_snap_hashes", [])?;
        if self.is_memory {
            self.known_memory_blobs.borrow_mut().clear();
        }
        Ok(())
    }

    /// Enforce physical CAS blob storage ceiling when `max_total_size` is configured so
    /// snapshot-pinned blobs + uncollected orphans cannot grow without bound.
    fn check_physical_blob_quota(&self, incoming_bytes: u64, path: &str) -> VfsResult<()> {
        let Some(max_total) = self.quota.max_total_size else {
            return Ok(());
        };
        if incoming_bytes == 0 {
            return Ok(());
        }
        // Fast check: only inspect physical `vfs_blobs` when there are snapshots or pending orphans.
        if self.pending_orphan_bytes.get() == 0 && self.ephemeral_snapshots.is_empty() {
            let has_snaps = {
                let mut stmt = self
                    .conn
                    .prepare_cached("SELECT 1 FROM vfs_snapshots LIMIT 1")?;
                stmt.query_row([], |r| r.get::<_, i64>(0))
                    .optional()?
                    .is_some()
            };
            if !has_snaps {
                return Ok(());
            }
        }
        let mut blob_bytes: u64 = {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT COALESCE(SUM(size), 0) FROM vfs_blobs")?;
            stmt.query_row([], |r| r.get::<_, i64>(0))?.max(0) as u64
        };
        let physical_cap = max_total.saturating_mul(2);
        if blob_bytes.saturating_add(incoming_bytes) > physical_cap {
            self.reclaim_unreferenced_blobs_inline()?;
            self.pending_orphan_bytes.set(0);
            let mut stmt = self
                .conn
                .prepare_cached("SELECT COALESCE(SUM(size), 0) FROM vfs_blobs")?;
            blob_bytes = stmt.query_row([], |r| r.get::<_, i64>(0))?.max(0) as u64;
            if blob_bytes.saturating_add(incoming_bytes) > physical_cap {
                return Err(VfsError::new(
                    VfsErrorCode::Enospc,
                    format!(
                        "maxTotalSize physical blob quota exceeded ({physical_cap} bytes including snapshots)"
                    ),
                )
                .with_path(path));
            }
        }
        Ok(())
    }

    #[inline]
    fn put_chunk_blob_with_stmt(
        &self,
        blob_ins: &mut rusqlite::CachedStatement<'_>,
        slice: &[u8],
        on_hash: impl FnOnce(&str) -> VfsResult<()>,
    ) -> VfsResult<()> {
        if self.is_memory {
            let hash_bytes = fast_memory_chunk_hash(slice);
            let hash_str = std::str::from_utf8(&hash_bytes)
                .expect("hex lookup table only produces valid ASCII UTF-8");
            let already_known = self.known_memory_blobs.borrow().contains(&hash_bytes);
            if !already_known {
                blob_ins.execute(params![hash_str, slice.len() as i64, slice])?;
                let mut known = self.known_memory_blobs.borrow_mut();
                if known.len() < MAX_KNOWN_MEMORY_BLOBS {
                    known.insert(hash_bytes);
                }
            }
            on_hash(hash_str)
        } else {
            let hash = sha256_hex(slice);
            blob_ins.execute(params![hash.as_str(), slice.len() as i64, slice])?;
            on_hash(hash.as_str())
        }
    }

    fn put_blob(&self, data: &[u8]) -> VfsResult<String> {
        let mut stmt = self.conn.prepare_cached(
            "INSERT OR IGNORE INTO vfs_blobs (hash, size, data) VALUES (?1, ?2, ?3)",
        )?;
        let mut out_hash = String::new();
        self.put_chunk_blob_with_stmt(&mut stmt, data, |h| {
            out_hash.push_str(h);
            Ok(())
        })?;
        Ok(out_hash)
    }

    fn write_all_chunks(&self, ino: i64, data: &[u8], clear_existing: bool) -> VfsResult<()> {
        if clear_existing {
            let mut del = self
                .conn
                .prepare_cached("DELETE FROM vfs_chunks WHERE ino = ?1")?;
            del.execute(params![ino])?;
        }
        if data.is_empty() {
            return Ok(());
        }
        // Hoist prepared statements outside the chunk loop (saves 2x per-chunk statement lookups).
        let mut blob_ins = self.conn.prepare_cached(
            "INSERT OR IGNORE INTO vfs_blobs (hash, size, data) VALUES (?1, ?2, ?3)",
        )?;
        let mut chunk_ins = self.conn.prepare_cached(
            "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)",
        )?;
        let mut chunk_idx = 0i64;
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + self.chunk_size).min(data.len());
            let slice = &data[offset..end];
            self.put_chunk_blob_with_stmt(&mut blob_ins, slice, |hash_str| {
                chunk_ins.execute(params![ino, chunk_idx, hash_str, slice.len() as i64])?;
                Ok(())
            })?;
            chunk_idx += 1;
            offset = end;
        }
        Ok(())
    }

    fn read_chunk_bytes(&self, ino: i64, chunk_idx: u64) -> VfsResult<Option<Vec<u8>>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT b.data FROM vfs_chunks c JOIN vfs_blobs b ON b.hash = c.hash WHERE c.ino = ?1 AND c.chunk_idx = ?2",
        )?;
        let data: Option<Vec<u8>> = stmt
            .query_row(params![ino, chunk_idx as i64], |r| r.get(0))
            .optional()?;
        Ok(data)
    }

    pub(crate) fn read_node_at_into(
        &self,
        node: &NodeRow,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<usize> {
        if offset > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "offset exceeds safe integer range",
            )
            .with_syscall("readInodeAt"));
        }
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_syscall("readInodeAt"),
            );
        }
        if offset >= node.size || dst.is_empty() {
            return Ok(0);
        }

        let actual_len = (dst.len() as u64).min(node.size - offset) as usize;
        let cs = self.chunk_size as u64;
        let start_chunk = offset / cs;
        let end_chunk = (offset + actual_len as u64 - 1) / cs;

        let mut stmt = self.conn.prepare_cached(
            "SELECT c.chunk_idx, b.data
             FROM vfs_chunks c
             JOIN vfs_blobs b ON b.hash = c.hash
             WHERE c.ino = ?1 AND c.chunk_idx BETWEEN ?2 AND ?3
             ORDER BY c.chunk_idx ASC",
        )?;
        let mut rows = stmt.query(params![node.ino, start_chunk as i64, end_chunk as i64])?;
        let mut filled_to = 0usize;
        while let Some(row) = rows.next()? {
            let idx = row.get::<_, i64>(0)? as u64;
            let chunk = row.get_ref(1)?.as_blob().map_err(|e| {
                VfsError::new(VfsErrorCode::Eio, format!("blob read error: {e}"))
            })?;
            let chunk_start = idx * cs;
            let read_from = offset.saturating_sub(chunk_start) as usize;
            let read_to = ((offset + actual_len as u64) - chunk_start).min(cs) as usize;
            let dst_off = (chunk_start + read_from as u64 - offset) as usize;
            if dst_off > filled_to {
                dst[filled_to..dst_off].fill(0);
                filled_to = dst_off;
            }
            if read_from < chunk.len() && read_to > read_from {
                let slice_len = read_to - read_from;
                let avail = slice_len.min(chunk.len() - read_from);
                dst[dst_off..dst_off + avail]
                    .copy_from_slice(&chunk[read_from..read_from + avail]);
                filled_to = dst_off + avail;
            }
        }
        if filled_to < actual_len {
            dst[filled_to..actual_len].fill(0);
        }
        Ok(actual_len)
    }

    pub(crate) fn read_node_at(
        &self,
        node: &NodeRow,
        offset: u64,
        length: usize,
    ) -> VfsResult<Vec<u8>> {
        if offset > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "offset exceeds safe integer range",
            )
            .with_syscall("readInodeAt"));
        }
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_syscall("readInodeAt"),
            );
        }
        if offset >= node.size || length == 0 {
            return Ok(Vec::new());
        }
        let actual_len_u64 = (length as u64).min(node.size - offset);
        let max_alloc = self
            .quota
            .max_file_size
            .map(|m| (m as usize).max(MAX_UNBOUNDED_READ_BYTES))
            .unwrap_or(MAX_UNBOUNDED_READ_BYTES) as u64;
        if actual_len_u64 > max_alloc {
            return Err(VfsError::new(
                VfsErrorCode::Efbig,
                format!(
                    "requested read size ({actual_len_u64} bytes) exceeds safe allocation limit ({max_alloc} bytes)"
                ),
            )
            .with_syscall("readInodeAt"));
        }
        let actual_len = actual_len_u64 as usize;
        let mut out = Vec::new();
        out.try_reserve_exact(actual_len).map_err(|_| {
            VfsError::new(
                VfsErrorCode::Efbig,
                format!("failed to allocate {actual_len} bytes for read"),
            )
            .with_syscall("readInodeAt")
        })?;
        out.resize(actual_len, 0);
        let n = self.read_node_at_into(node, offset, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    fn create_node(
        &self,
        file_type: FileType,
        mode: u32,
        size: u64,
        rev: i64,
        now: i64,
        target: Option<&str>,
    ) -> VfsResult<i64> {
        self.check_node_quota(1)?;
        let nlink = if file_type == FileType::Dir { 2i64 } else { 1i64 };
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO vfs_nodes (type, mode, uid, gid, size, nlink, target, atime_ms, mtime_ms, ctime_ms, rev)
             VALUES (?1, ?2, 0, 0, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        stmt.execute(params![
            file_type.as_str(),
            mode as i64,
            size as i64,
            nlink,
            target,
            now,
            now,
            now,
            rev
        ])?;
        self.flags
            .non_root_nodes_cache
            .store(CACHE_TRUE, Ordering::Release);
        if file_type == FileType::Symlink {
            self.flags
                .symlinks_cache
                .store(CACHE_TRUE, Ordering::Release);
        }
        self.adjust_cached_node_count(1);
        if file_type == FileType::File {
            self.adjust_cached_total_file_size(0, size);
        }
        Ok(self.conn.last_insert_rowid())
    }

    fn decrement_and_maybe_delete_node(&self, ino: i64) -> VfsResult<()> {
        let Some(node) = self.get_node(ino)? else {
            return Ok(());
        };
        let open_refs = self.open_inode_refs.get(&ino).copied().unwrap_or(0);
        if node.file_type == FileType::Dir {
            if open_refs > 0 {
                let mut stmt = self
                    .conn
                    .prepare_cached("UPDATE vfs_nodes SET nlink = 0 WHERE ino = ?1")?;
                stmt.execute(params![ino])?;
            } else {
                let mut stmt = self
                    .conn
                    .prepare_cached("DELETE FROM vfs_nodes WHERE ino = ?1")?;
                stmt.execute(params![ino])?;
                self.invalidate_nodes_cache();
                self.adjust_cached_node_count(-1);
            }
            return Ok(());
        }
        let next_nlink = node.nlink.saturating_sub(1);
        if next_nlink == 0 && open_refs == 0 {
            let mut stmt = self
                .conn
                .prepare_cached("DELETE FROM vfs_nodes WHERE ino = ?1")?;
            stmt.execute(params![ino])?;
            self.invalidate_nodes_cache();
            self.adjust_cached_node_count(-1);
            if node.file_type == FileType::File {
                self.adjust_cached_total_file_size(node.size, 0);
                self.note_orphan_bytes(node.size)?;
            }
        } else {
            let mut stmt = self
                .conn
                .prepare_cached("UPDATE vfs_nodes SET nlink = ?1 WHERE ino = ?2")?;
            stmt.execute(params![next_nlink as i64, ino])?;
            self.clear_last_write_node_if(ino);
        }
        Ok(())
    }

    fn write_inode_at_named(
        &mut self,
        ino: i64,
        offset: u64,
        data: &[u8],
        change_path: &str,
    ) -> VfsResult<usize> {
        if offset > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Efbig,
                "offset exceeds safe integer range",
            )
            .with_syscall("writeInodeAt"));
        }
        let end_off = offset.checked_add(data.len() as u64).ok_or_else(|| {
            VfsError::new(
                VfsErrorCode::Efbig,
                "write offset + length exceeds safe integer range",
            )
            .with_syscall("writeInodeAt")
        })?;
        if end_off > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Efbig,
                "write offset + length exceeds safe integer range",
            )
            .with_syscall("writeInodeAt"));
        }

        self.run_tx(|this| {
            this.sync_external_cache()?;
            let cached_node = {
                let slot = this.last_write_node.borrow();
                slot.as_ref().filter(|n| n.ino == ino).cloned()
            };
            let mut node = match cached_node {
                Some(n) => n,
                None => this.get_node(ino)?.ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                        .with_syscall("writeInodeAt")
                })?,
            };
            if node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_syscall("writeInodeAt"),
                );
            }
            if data.is_empty() {
                return Ok(0);
            }

            let old_size = node.size;
            let new_size = old_size.max(end_off);
            this.check_size_quota(new_size, old_size, change_path)?;
            this.check_physical_blob_quota(data.len() as u64, change_path)?;

            let cs = this.chunk_size as u64;
            let start_chunk = offset / cs;
            let end_chunk = (end_off - 1) / cs;

            let mut blob_ins = this.conn.prepare_cached(
                "INSERT OR IGNORE INTO vfs_blobs (hash, size, data) VALUES (?1, ?2, ?3)",
            )?;
            let mut read_chunk_stmt = this.conn.prepare_cached(
                "SELECT b.data FROM vfs_chunks c JOIN vfs_blobs b ON b.hash = c.hash WHERE c.ino = ?1 AND c.chunk_idx = ?2",
            )?;
            let mut upsert = this.conn.prepare_cached(
                "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(ino, chunk_idx) DO UPDATE SET hash = excluded.hash, length = excluded.length",
            )?;
            let mut scratch: Vec<u8> = Vec::new();

            for idx in start_chunk..=end_chunk {
                let chunk_base = idx * cs;
                let target_len = cs.min(new_size - chunk_base) as usize;
                let write_start = offset.saturating_sub(chunk_base) as usize;
                let write_end = (end_off - chunk_base).min(target_len as u64) as usize;
                let src_start = (chunk_base + write_start as u64 - offset) as usize;
                let copy_len = write_end - write_start;

                if write_start == 0 && write_end == target_len {
                    // Full-chunk overwrite: zero heap allocation and zero chunk read query.
                    let slice = &data[src_start..src_start + copy_len];
                    this.put_chunk_blob_with_stmt(&mut blob_ins, slice, |hash_str| {
                        upsert.execute(params![ino, idx as i64, hash_str, slice.len() as i64])?;
                        Ok(())
                    })?;
                } else {
                    scratch.clear();
                    scratch.resize(target_len, 0);
                    if chunk_base < old_size {
                        let _ = read_chunk_stmt
                            .query_row(params![ino, idx as i64], |r| {
                                let existing = r.get_ref(0)?.as_blob()?;
                                let copy_n = existing.len().min(target_len);
                                scratch[..copy_n].copy_from_slice(&existing[..copy_n]);
                                Ok(())
                            })
                            .optional()?;
                    }
                    scratch[write_start..write_end]
                        .copy_from_slice(&data[src_start..src_start + copy_len]);
                    this.put_chunk_blob_with_stmt(&mut blob_ins, &scratch, |hash_str| {
                        upsert.execute(params![
                            ino,
                            idx as i64,
                            hash_str,
                            scratch.len() as i64
                        ])?;
                        Ok(())
                    })?;
                }
            }
            drop(upsert);
            drop(read_chunk_stmt);
            drop(blob_ins);

            let now = now_ms();
            let rev = this.next_rev_raw(change_path, VfsChangeOp::Modify, FileType::File, now)?;
            let mut upd = this.conn.prepare_cached(
                "UPDATE vfs_nodes SET size = ?1, mtime_ms = ?2, ctime_ms = ?3, rev = ?4 WHERE ino = ?5",
            )?;
            upd.execute(params![new_size as i64, now, now, rev, ino])?;
            this.update_cached_node(ino, |n| {
                n.size = new_size;
                n.mtime_ms = now;
                n.ctime_ms = now;
                n.rev = rev;
            });
            node.size = new_size;
            node.mtime_ms = now;
            node.ctime_ms = now;
            node.rev = rev;
            *this.last_write_node.borrow_mut() = Some(node);
            this.adjust_cached_total_file_size(old_size, new_size);
            if offset < old_size {
                let overwritten = old_size.min(end_off).saturating_sub(offset);
                this.note_orphan_bytes(overwritten)?;
            }
            Ok(data.len())
        })
    }

    fn truncate_inode_named(&mut self, ino: i64, length: u64, change_path: &str) -> VfsResult<()> {
        if length > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Efbig,
                "truncate length exceeds safe integer range",
            )
            .with_syscall("truncateInode"));
        }

        self.run_tx(|this| {
            let node = this.get_node(ino)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                    .with_syscall("truncateInode")
            })?;
            if node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_syscall("truncateInode"),
                );
            }
            let old_size = node.size;
            if length == old_size {
                return Ok(());
            }

            this.check_size_quota(length, old_size, change_path)?;

            if length == 0 {
                let mut del = this
                    .conn
                    .prepare_cached("DELETE FROM vfs_chunks WHERE ino = ?1")?;
                del.execute(params![ino])?;
            } else if length < old_size {
                let cs = this.chunk_size as u64;
                let last_idx = (length - 1) / cs;
                {
                    let mut del = this
                        .conn
                        .prepare_cached("DELETE FROM vfs_chunks WHERE ino = ?1 AND chunk_idx > ?2")?;
                    del.execute(params![ino, last_idx as i64])?;
                }
                let keep_len = (length - last_idx * cs) as usize;
                if let Some(existing) = this.read_chunk_bytes(ino, last_idx)?
                    && existing.len() > keep_len
                {
                    let sliced = &existing[..keep_len];
                    let hash = this.put_blob(sliced)?;
                    let mut upsert = this.conn.prepare_cached(
                        "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(ino, chunk_idx) DO UPDATE SET hash = excluded.hash, length = excluded.length",
                    )?;
                    upsert.execute(params![ino, last_idx as i64, hash, sliced.len() as i64])?;
                }
            }

            let now = now_ms();
            let rev = this.next_rev_raw(change_path, VfsChangeOp::Modify, FileType::File, now)?;
            let mut upd = this.conn.prepare_cached(
                "UPDATE vfs_nodes SET size = ?1, mtime_ms = ?2, ctime_ms = ?3, rev = ?4 WHERE ino = ?5",
            )?;
            upd.execute(params![length as i64, now, now, rev, ino])?;
            this.update_cached_node(ino, |n| {
                n.size = length;
                n.mtime_ms = now;
                n.ctime_ms = now;
                n.rev = rev;
            });
            this.clear_last_write_node_if(ino);
            this.adjust_cached_total_file_size(old_size, length);
            if length < old_size {
                this.note_orphan_bytes(old_size - length)?;
            }
            Ok(())
        })
    }

    pub(crate) fn open_existing_inode(&mut self, ino: i64) -> i64 {
        *self.open_inode_refs.entry(ino).or_insert(0) += 1;
        ino
    }

    pub(crate) fn mkdir_under_ino(
        &mut self,
        parent_ino: i64,
        name: &str,
        canonical_path: &str,
        mode: u32,
    ) -> VfsResult<i64> {
        let now = now_ms();
        let rev = self.next_rev(canonical_path, VfsChangeOp::Create, FileType::Dir, now)?;
        let ino = self.create_node(FileType::Dir, mode, 0, rev, now, None)?;
        {
            let mut ins = self.conn.prepare_cached(
                "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
            )?;
            ins.execute(params![parent_ino, name, ino])?;
        }
        {
            let mut upd = self.conn.prepare_cached(
                "UPDATE vfs_nodes SET nlink = nlink + 1, mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
            )?;
            upd.execute(params![now, now, rev, parent_ino])?;
        }
        Ok(ino)
    }

    /// Stream bytes from `reader` directly into `self.chunk_size`-aligned CAS blobs/chunks
    /// under `parent_ino` in O(chunk_size) RAM instead of buffering the entire file.
    pub(crate) fn write_file_from_reader_under_ino(
        &mut self,
        parent_ino: i64,
        name: &str,
        canonical_path: &str,
        mode: u32,
        mut reader: impl std::io::Read,
    ) -> VfsResult<i64> {
        let now = now_ms();
        let rev = self.next_rev(canonical_path, VfsChangeOp::Create, FileType::File, now)?;
        let ino = self.create_node(FileType::File, mode, 0, rev, now, None)?;
        {
            let mut ins = self.conn.prepare_cached(
                "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
            )?;
            ins.execute(params![parent_ino, name, ino])?;
        }

        let mut total_size = 0u64;
        let mut chunk_idx = 0u64;
        let mut buf = vec![0u8; self.chunk_size];
        let mut blob_ins = self.conn.prepare_cached(
            "INSERT OR IGNORE INTO vfs_blobs (hash, size, data) VALUES (?1, ?2, ?3)",
        )?;
        let mut chunk_ins = self.conn.prepare_cached(
            "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)",
        )?;
        loop {
            let mut filled = 0usize;
            while filled < self.chunk_size {
                match reader.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            if filled == 0 {
                break;
            }
            let next_total = total_size + filled as u64;
            self.check_size_quota(next_total, total_size, canonical_path)?;
            let slice = &buf[..filled];
            self.put_chunk_blob_with_stmt(&mut blob_ins, slice, |hash_str| {
                chunk_ins.execute(params![ino, chunk_idx as i64, hash_str, filled as i64])?;
                Ok(())
            })?;
            self.adjust_cached_total_file_size(total_size, next_total);
            total_size = next_total;
            chunk_idx += 1;
        }
        drop(chunk_ins);
        drop(blob_ins);

        if total_size > 0 {
            let mut upd = self
                .conn
                .prepare_cached("UPDATE vfs_nodes SET size = ?1 WHERE ino = ?2")?;
            upd.execute(params![total_size as i64, ino])?;
        }
        {
            let mut upd_p = self.conn.prepare_cached(
                "UPDATE vfs_nodes SET mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
            )?;
            upd_p.execute(params![now, now, rev, parent_ino])?;
        }
        Ok(ino)
    }

    /// Stream an inode's file content directly to `writer` chunk-by-chunk in O(chunk_size) RAM,
    /// zero-filling any sparse holes to match exact POSIX `read` semantics.
    pub(crate) fn stream_inode_to_writer(
        &self,
        ino: i64,
        file_size: u64,
        writer: &mut impl std::io::Write,
    ) -> VfsResult<()> {
        if file_size == 0 {
            return Ok(());
        }
        let cs = self.chunk_size as u64;
        let zeros = [0u8; 16 * 1024];
        let write_zeros = |mut count: u64, w: &mut dyn std::io::Write| -> VfsResult<()> {
            while count > 0 {
                let n = (count as usize).min(zeros.len());
                w.write_all(&zeros[..n])?;
                count -= n as u64;
            }
            Ok(())
        };

        let mut stmt = self.conn.prepare_cached(
            "SELECT c.chunk_idx, b.data
             FROM vfs_chunks c
             JOIN vfs_blobs b ON b.hash = c.hash
             WHERE c.ino = ?1
             ORDER BY c.chunk_idx ASC",
        )?;
        let mut rows = stmt.query(params![ino])?;
        let mut cursor = 0u64;
        while let Some(row) = rows.next()? {
            let chunk_idx = row.get::<_, i64>(0)? as u64;
            let chunk_start = chunk_idx.saturating_mul(cs);
            if chunk_start >= file_size {
                break;
            }
            if chunk_start > cursor {
                write_zeros(chunk_start - cursor, writer)?;
                cursor = chunk_start;
            }
            let blob = row.get_ref(1)?.as_blob().map_err(rusqlite::Error::from)?;
            let max_in_file = (file_size - cursor) as usize;
            let to_write = blob.len().min(max_in_file);
            if to_write > 0 {
                writer.write_all(&blob[..to_write])?;
                cursor += to_write as u64;
            }
        }
        if cursor < file_size {
            write_zeros(file_size - cursor, writer)?;
        }
        Ok(())
    }

    /// Bulk-load commit metadata for every non-root node in 1 SQL query, already ordered
    /// shallowest-first (BFS), avoiding O(U log U) sorting and O(U * D) per-file path lookups.
    pub(crate) fn list_all_tree_commit_entries(&self) -> VfsResult<Vec<TreeCommitEntry>> {
        if !self.has_non_root_nodes()? {
            return Ok(Vec::new());
        }
        let mut children_by_parent: HashMap<i64, Vec<CommitChildRow>> = HashMap::new();
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT d.parent_ino, d.name, d.ino, n.type, n.mode, n.size, n.target
                 FROM vfs_dirents d
                 JOIN vfs_nodes n ON n.ino = d.ino
                 ORDER BY d.parent_ino ASC, d.name ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                let type_str = r.get_ref(3)?.as_str()?;
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    FileType::from_db(type_str).unwrap_or(FileType::File),
                    r.get::<_, i64>(4)? as u32,
                    r.get::<_, i64>(5)? as u64,
                    r.get::<_, Option<String>>(6)?,
                ))
            })?;
            for row in rows {
                let (parent_ino, name, ino, ft, mode, size, target) = row?;
                children_by_parent
                    .entry(parent_ino)
                    .or_default()
                    .push((name, ino, ft, mode, size, target));
            }
        }
        let mut out = Vec::new();
        let mut queue = VecDeque::new();
        queue.push_back((ROOT_INO, "/".to_string()));
        while let Some((dir_ino, dir_path)) = queue.pop_front() {
            if let Some(children) = children_by_parent.remove(&dir_ino) {
                for (name, ino, ft, mode, size, target) in children {
                    let full = join_normalized_child(&dir_path, &name);
                    if ft == FileType::Dir {
                        queue.push_back((ino, full.clone()));
                    }
                    out.push(TreeCommitEntry {
                        path: full,
                        ino,
                        file_type: ft,
                        mode,
                        size,
                        target,
                    });
                }
            }
        }
        Ok(out)
    }

    pub(crate) fn write_file_under_ino(
        &mut self,
        parent_ino: i64,
        name: &str,
        canonical_path: &str,
        data: &[u8],
        mode: u32,
    ) -> VfsResult<i64> {
        let now = now_ms();
        self.check_size_quota(data.len() as u64, 0, canonical_path)?;
        self.check_physical_blob_quota(data.len() as u64, canonical_path)?;
        let rev = self.next_rev(canonical_path, VfsChangeOp::Create, FileType::File, now)?;
        let ino = self.create_node(FileType::File, mode, data.len() as u64, rev, now, None)?;
        {
            let mut ins = self.conn.prepare_cached(
                "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
            )?;
            ins.execute(params![parent_ino, name, ino])?;
        }
        self.write_all_chunks(ino, data, false)?;
        {
            let mut upd_p = self.conn.prepare_cached(
                "UPDATE vfs_nodes SET mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
            )?;
            upd_p.execute(params![now, now, rev, parent_ino])?;
        }
        Ok(ino)
    }

    /// Overwrite an already-resolved regular file inode in place without re-walking its path
    /// and without invalidating unrelated directories in `dirent_cache`.
    pub(crate) fn overwrite_file_node(
        &mut self,
        existing_node: &NodeRow,
        canonical_path: &str,
        data: &[u8],
        mode: Option<u32>,
    ) -> VfsResult<()> {
        let now = now_ms();
        self.check_size_quota(data.len() as u64, existing_node.size, canonical_path)?;
        self.check_physical_blob_quota(data.len() as u64, canonical_path)?;
        let rev = self.next_rev_raw(canonical_path, VfsChangeOp::Modify, FileType::File, now)?;
        self.write_all_chunks(existing_node.ino, data, true)?;
        let next_mode = mode.unwrap_or(existing_node.mode);
        let mut upd = self.conn.prepare_cached(
            "UPDATE vfs_nodes SET size = ?1, mode = ?2, mtime_ms = ?3, ctime_ms = ?4, rev = ?5 WHERE ino = ?6",
        )?;
        upd.execute(params![
            data.len() as i64,
            next_mode as i64,
            now,
            now,
            rev,
            existing_node.ino
        ])?;
        self.update_cached_node(existing_node.ino, |n| {
            n.size = data.len() as u64;
            n.mode = next_mode;
            n.mtime_ms = now;
            n.ctime_ms = now;
            n.rev = rev;
        });
        self.clear_last_write_node_if(existing_node.ino);
        self.adjust_cached_total_file_size(existing_node.size, data.len() as u64);
        self.note_orphan_bytes(existing_node.size)?;
        Ok(())
    }

    pub(crate) fn symlink_under_ino(
        &mut self,
        parent_ino: i64,
        name: &str,
        canonical_path: &str,
        target: &str,
    ) -> VfsResult<i64> {
        self.check_symlink_target_len(target, canonical_path)?;
        let now = now_ms();
        let rev = self.next_rev(canonical_path, VfsChangeOp::Create, FileType::Symlink, now)?;
        let ino = self.create_node(
            FileType::Symlink,
            DEFAULT_SYMLINK_MODE,
            target.len() as u64,
            rev,
            now,
            Some(target),
        )?;
        {
            let mut ins = self.conn.prepare_cached(
                "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
            )?;
            ins.execute(params![parent_ino, name, ino])?;
        }
        Ok(ino)
    }

    /// Bulk-clear all non-root nodes, dirents, chunks, and whiteouts in a single transaction
    /// (O(1) SQL statements instead of O(N*D) recursive `rm`).
    pub(crate) fn clear_all_data(&mut self) -> VfsResult<()> {
        self.run_tx(|this| {
            let now = now_ms();
            let rev = this.next_rev("/", VfsChangeOp::Modify, FileType::Dir, now)?;
            this.conn.execute("DELETE FROM vfs_dirents", [])?;
            this.conn.execute("DELETE FROM vfs_chunks", [])?;
            this.conn
                .execute("DELETE FROM vfs_nodes WHERE ino != ?1", params![ROOT_INO])?;
            this.conn.execute("DELETE FROM vfs_whiteouts", [])?;
            this.conn.execute(
                "UPDATE vfs_nodes SET nlink = 2, mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
                params![now, now, rev, ROOT_INO],
            )?;
            this.open_inode_refs.clear();
            this.invalidate_all_caches();
            this.flags
                .non_root_nodes_cache
                .store(CACHE_FALSE, Ordering::Release);
            this.flags
                .whiteouts_cache
                .store(CACHE_FALSE, Ordering::Release);
            this.flags
                .symlinks_cache
                .store(CACHE_FALSE, Ordering::Release);
            this.cached_node_count.set(Some(1));
            this.cached_total_file_size.set(Some(0));
            if this.quota.max_total_size.is_some() {
                this.reclaim_unreferenced_blobs_inline()?;
                this.pending_orphan_bytes.set(0);
            }
            Ok(())
        })
    }

    /// Bulk-load `(path, FileType)` for every non-root node in 2 SQL queries (O(N), zero path re-resolution).
    pub(crate) fn list_all_tree_entries(&self) -> VfsResult<Vec<(String, FileType)>> {
        if !self.has_non_root_nodes()? {
            return Ok(Vec::new());
        }
        let mut children_by_parent: HashMap<i64, Vec<(String, i64, FileType)>> = HashMap::new();
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT d.parent_ino, d.name, d.ino, n.type
                 FROM vfs_dirents d
                 JOIN vfs_nodes n ON n.ino = d.ino
                 ORDER BY d.parent_ino ASC, d.name ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                let type_str = r.get_ref(3)?.as_str()?;
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    FileType::from_db(type_str).unwrap_or(FileType::File),
                ))
            })?;
            for row in rows {
                let (parent_ino, name, ino, ft) = row?;
                children_by_parent
                    .entry(parent_ino)
                    .or_default()
                    .push((name, ino, ft));
            }
        }
        let mut out = Vec::new();
        let mut queue = VecDeque::new();
        queue.push_back((ROOT_INO, "/".to_string()));
        while let Some((dir_ino, dir_path)) = queue.pop_front() {
            if let Some(children) = children_by_parent.get(&dir_ino) {
                for (name, ino, ft) in children {
                    let full = join_normalized_child(&dir_path, name);
                    if *ft == FileType::Dir {
                        queue.push_back((*ino, full.clone()));
                    }
                    out.push((full, *ft));
                }
            }
        }
        Ok(out)
    }

    /// Bulk-load full-file SHA-256 tree summaries for `OverlayVfs::diff_from_lower`:
    /// reuses `vfs_chunks.hash` directly for single-chunk files (<= 64 KiB) with zero blob reads!
    pub(crate) fn walk_tree_with_full_hashes(
        &self,
    ) -> VfsResult<BTreeMap<String, TreeFullHashEntry>> {
        if !self.has_non_root_nodes()? {
            return Ok(BTreeMap::new());
        }
        let mut node_map: HashMap<i64, (FileType, u64, Option<String>)> = HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT ino, type, size, target FROM vfs_nodes WHERE ino != ?1")?;
            let rows = stmt.query_map(params![ROOT_INO], |r| {
                let type_str = r.get_ref(1)?.as_str()?;
                Ok((
                    r.get::<_, i64>(0)?,
                    FileType::from_db(type_str).unwrap_or(FileType::File),
                    r.get::<_, i64>(2)? as u64,
                    r.get::<_, Option<String>>(3)?,
                ))
            })?;
            for row in rows {
                let (ino, ft, size, target) = row?;
                node_map.insert(ino, (ft, size, target));
            }
        }
        let mut children_by_parent: HashMap<i64, Vec<(String, i64)>> = HashMap::new();
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT parent_ino, name, ino FROM vfs_dirents ORDER BY parent_ino ASC, name ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
            })?;
            for row in rows {
                let (parent_ino, name, ino) = row?;
                children_by_parent
                    .entry(parent_ino)
                    .or_default()
                    .push((name, ino));
            }
        }
        let mut chunks_by_ino: HashMap<i64, Vec<(u64, String)>> = HashMap::new();
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT ino, chunk_idx, hash FROM vfs_chunks ORDER BY ino ASC, chunk_idx ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, String>(2)?))
            })?;
            for row in rows {
                let (ino, idx, hash) = row?;
                chunks_by_ino.entry(ino).or_default().push((idx, hash));
            }
        }

        let mut map = BTreeMap::new();
        let mut queue = VecDeque::new();
        queue.push_back((ROOT_INO, "/".to_string()));
        while let Some((dir_ino, dir_path)) = queue.pop_front() {
            if let Some(children) = children_by_parent.get(&dir_ino) {
                for (name, child_ino) in children {
                    let Some((ft, size, target)) = node_map.get(child_ino) else {
                        continue;
                    };
                    let full = join_normalized_child(&dir_path, name);
                    match ft {
                        FileType::Dir => {
                            map.insert(full.clone(), (FileType::Dir, 0, None));
                            queue.push_back((*child_ino, full));
                        }
                        FileType::Symlink => {
                            let t = target.as_deref().unwrap_or("");
                            map.insert(
                                full,
                                (FileType::Symlink, t.len() as u64, Some(format!("symlink:{t}"))),
                            );
                        }
                        FileType::File => {
                            let hash = if *size == 0 {
                                EMPTY_SHA256_HEX.to_string()
                            } else if !self.is_memory
                                && let Some(chunks) = chunks_by_ino.get(child_ino)
                                && chunks.len() == 1
                                && chunks[0].0 == 0
                            {
                                // Single contiguous chunk at idx 0: its CAS SHA-256 IS the whole-file SHA-256!
                                chunks[0].1.clone()
                            } else {
                                // Multi-chunk or sparse file: stream chunks directly into SHA-256
                                // in O(chunk_size) RAM instead of reading the whole file.
                                struct Sha256Writer(Sha256);
                                impl std::io::Write for Sha256Writer {
                                    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                                        self.0.update(buf);
                                        Ok(buf.len())
                                    }
                                    fn flush(&mut self) -> std::io::Result<()> {
                                        Ok(())
                                    }
                                }
                                let mut w = Sha256Writer(Sha256::new());
                                self.stream_inode_to_writer(*child_ino, *size, &mut w)?;
                                let digest = w.0.finalize();
                                let mut hex = String::with_capacity(digest.len() * 2);
                                for b in digest {
                                    use std::fmt::Write as _;
                                    let _ = write!(hex, "{b:02x}");
                                }
                                hex
                            };
                            map.insert(full, (FileType::File, *size, Some(hash)));
                        }
                    }
                }
            }
        }
        Ok(map)
    }

    fn mkdir_single(&mut self, norm_path: &str, mode: u32) -> VfsResult<()> {
        let (parent_node, name, canonical_path) = self.resolve_parent(norm_path)?;
        if self.lookup_child(parent_node.ino, &name)?.is_some() {
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path(norm_path)
                .with_syscall("mkdir"));
        }
        self.mkdir_under_ino(parent_node.ino, &name, &canonical_path, mode)?;
        Ok(())
    }

    /// O(1) index-assisted check whether `dir_ino` contains at least one child entry.
    pub(crate) fn has_children_inode(&self, dir_ino: i64) -> VfsResult<bool> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT 1 FROM vfs_dirents WHERE parent_ino = ?1 LIMIT 1")?;
        Ok(stmt
            .query_row(params![dir_ino], |r| r.get::<_, i64>(0))
            .optional()?
            .is_some())
    }

    /// Bulk recursive directory removal inside caller's transaction:
    /// 1 recursive CTE query collects the subtree, followed by batched dirent/node deletions,
    /// a single `vfs_meta('rev')` update, and a single surviving parent update.
    fn remove_dir_recursive_by_ino(
        &mut self,
        root_ino: i64,
        root_parent_ino: i64,
        root_name: String,
        root_canonical: String,
    ) -> VfsResult<()> {
        struct SubEntry {
            ino: i64,
            path: String,
            file_type: FileType,
            size: u64,
            nlink: i64,
        }

        // Collect all subtree entries (root + all descendants) in a single recursive CTE query
        // with a depth guard against cyclic corruption in untrusted persisted databases.
        let entries: Vec<SubEntry> = {
            let mut stmt = self.conn.prepare_cached(
                "WITH RECURSIVE sub(ino, path, type, size, nlink, depth) AS (
                     SELECT ino, ?2, type, size, nlink, 0 FROM vfs_nodes WHERE ino = ?1
                     UNION ALL
                     SELECT n.ino,
                            CASE WHEN sub.path = '/' THEN '/' || d.name ELSE sub.path || '/' || d.name END,
                            n.type, n.size, n.nlink, sub.depth + 1
                     FROM sub
                     JOIN vfs_dirents d ON d.parent_ino = sub.ino
                     JOIN vfs_nodes n ON n.ino = d.ino
                     WHERE sub.type = 'dir' AND sub.depth < ?3
                 )
                 SELECT ino, path, type, size, nlink FROM sub",
            )?;
            stmt.query_map(params![root_ino, root_canonical, MAX_RECURSIVE_RM_DEPTH], |r| {
                let type_str: String = r.get(2)?;
                Ok(SubEntry {
                    ino: r.get(0)?,
                    path: r.get(1)?,
                    file_type: FileType::from_db(&type_str).unwrap_or(FileType::File),
                    size: r.get::<_, i64>(3)?.max(0) as u64,
                    nlink: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?
        };

        if entries.is_empty() {
            return Ok(());
        }

        self.invalidate_lookup_cache();
        let now = now_ms();
        let current_rev = if self.is_memory {
            self.cached_rev.get().unwrap_or(0)
        } else {
            self.get_meta("rev")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0)
        };
        let final_rev = current_rev + entries.len() as i64;
        if self.is_memory {
            self.cached_rev.set(Some(final_rev));
        } else {
            self.set_meta("rev", &final_rev.to_string())?;
        }

        // Emit delete change records in post-order (children before parents) using one rev update.
        {
            let mut ins = self.conn.prepare_cached(
                "INSERT INTO vfs_changes (rev, path, op, type, mtime_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            let mut rev = current_rev;
            for entry in entries.iter().rev() {
                rev += 1;
                ins.execute(params![
                    rev,
                    entry.path,
                    VfsChangeOp::Delete.as_str(),
                    entry.file_type.as_str(),
                    now
                ])?;
            }
        }

        // Remove the root dirent linking `root_parent_ino -> root_ino`.
        {
            let mut del = self
                .conn
                .prepare_cached("DELETE FROM vfs_dirents WHERE parent_ino = ?1 AND name = ?2")?;
            del.execute(params![root_parent_ino, root_name])?;
        }

        // Aggregate per-inode link decrements and collect subtree directory inodes.
        let mut dir_inos: Vec<i64> = Vec::new();
        let mut inode_decrements: HashMap<i64, (i64, FileType, u64, i64)> =
            HashMap::with_capacity(entries.len());
        for e in &entries {
            if e.file_type == FileType::Dir {
                dir_inos.push(e.ino);
            }
            inode_decrements
                .entry(e.ino)
                .and_modify(|v| v.0 += 1)
                .or_insert((1, e.file_type, e.size, e.nlink));
        }

        // Delete all dirents belonging to directories inside the removed subtree in batches.
        const BATCH: usize = 500;
        for chunk in dir_inos.chunks(BATCH) {
            let mut sql = String::from("DELETE FROM vfs_dirents WHERE parent_ino IN (");
            for (i, _) in chunk.iter().enumerate() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push('?');
            }
            sql.push(')');
            let mut stmt = self.conn.prepare(&sql)?;
            stmt.execute(rusqlite::params_from_iter(chunk.iter()))?;
        }

        // Split nodes into fully deleted vs. surviving (hardlinked outside subtree or open handles).
        let mut delete_inos: Vec<i64> = Vec::new();
        let mut deleted_count = 0isize;
        let mut freed_file_bytes = 0u64;
        let mut upd_nlink = self
            .conn
            .prepare_cached("UPDATE vfs_nodes SET nlink = ?1 WHERE ino = ?2")?;

        for (ino, (decr, ft, size, initial_nlink)) in inode_decrements {
            let remaining = if ft == FileType::Dir {
                0
            } else {
                (initial_nlink - decr).max(0)
            };
            if remaining == 0 {
                if self.open_inode_refs.get(&ino).copied().unwrap_or(0) > 0 {
                    upd_nlink.execute(params![0i64, ino])?;
                } else {
                    delete_inos.push(ino);
                    deleted_count += 1;
                    if ft == FileType::File {
                        freed_file_bytes = freed_file_bytes.saturating_add(size);
                    }
                }
            } else {
                upd_nlink.execute(params![remaining, ino])?;
            }
        }
        drop(upd_nlink);

        for chunk in delete_inos.chunks(BATCH) {
            let mut sql = String::from("DELETE FROM vfs_nodes WHERE ino IN (");
            for (i, _) in chunk.iter().enumerate() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push('?');
            }
            sql.push(')');
            let mut stmt = self.conn.prepare(&sql)?;
            stmt.execute(rusqlite::params_from_iter(chunk.iter()))?;
        }

        if deleted_count > 0 {
            self.invalidate_nodes_cache();
            self.adjust_cached_node_count(-deleted_count);
            if freed_file_bytes > 0 {
                self.adjust_cached_total_file_size(freed_file_bytes, 0);
                self.note_orphan_bytes(freed_file_bytes)?;
            }
        }
        self.prune_changes_if_needed(final_rev)?;

        // Update the surviving parent directory once.
        {
            let mut upd = self.conn.prepare_cached(
                "UPDATE vfs_nodes SET nlink = MAX(2, nlink - 1), mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
            )?;
            upd.execute(params![now, now, final_rev, root_parent_ino])?;
        }
        Ok(())
    }

    fn capture_tree_payload(&self) -> VfsResult<SnapshotPayload> {
        let mut node_map: HashMap<i64, NodeRow> = HashMap::new();
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT ino, type, mode, uid, gid, size, nlink, target, atime_ms, mtime_ms, ctime_ms, rev
                 FROM vfs_nodes WHERE ino != ?1",
            )?;
            let rows = stmt.query_map(params![ROOT_INO], NodeRow::from_row)?;
            for row in rows {
                let node = row?;
                node_map.insert(node.ino, node);
            }
        }
        let mut children_by_parent: HashMap<i64, Vec<(String, i64)>> = HashMap::new();
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT parent_ino, name, ino FROM vfs_dirents ORDER BY parent_ino ASC, name ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
            })?;
            for row in rows {
                let (parent_ino, name, ino) = row?;
                children_by_parent
                    .entry(parent_ino)
                    .or_default()
                    .push((name, ino));
            }
        }
        let mut chunks_by_ino: HashMap<i64, Vec<SnapshotChunkRef>> = HashMap::new();
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT ino, chunk_idx, hash, length FROM vfs_chunks ORDER BY ino ASC, chunk_idx ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    SnapshotChunkRef {
                        idx: r.get::<_, i64>(1)? as u64,
                        hash: r.get(2)?,
                        length: r.get::<_, i64>(3)? as usize,
                    },
                ))
            })?;
            for row in rows {
                let (ino, chunk) = row?;
                chunks_by_ino.entry(ino).or_default().push(chunk);
            }
        }

        let mut nodes = BTreeMap::new();
        let mut queue = VecDeque::new();
        queue.push_back((ROOT_INO, "/".to_string()));

        while let Some((dir_ino, dir_path)) = queue.pop_front() {
            if let Some(entries) = children_by_parent.get(&dir_ino) {
                for (name, child_ino) in entries {
                    let Some(entry) = node_map.get(child_ino) else {
                        continue;
                    };
                    let full_path = join_normalized_child(&dir_path, name);
                    let chunks = if entry.file_type == FileType::File {
                        Some(chunks_by_ino.remove(child_ino).unwrap_or_default())
                    } else {
                        None
                    };
                    let rec = SnapshotNodeRecord {
                        file_type: entry.file_type,
                        mode: entry.mode,
                        uid: entry.uid,
                        gid: entry.gid,
                        size: entry.size,
                        target: entry.target.clone(),
                        mtime_ms: entry.mtime_ms,
                        chunks,
                    };
                    nodes.insert(full_path.clone(), rec);
                    if entry.file_type == FileType::Dir {
                        queue.push_back((entry.ino, full_path));
                    }
                }
            }
        }

        let whiteouts = self
            .list_whiteouts()?
            .into_iter()
            .map(|w| SnapshotWhiteoutRecord {
                path: w.path,
                kind: w.kind,
            })
            .collect();

        Ok(SnapshotPayload { nodes, whiteouts })
    }

    fn load_snapshot_payload(&self, snapshot_id: &str) -> VfsResult<SnapshotPayload> {
        if self.empty_snapshots.contains_key(snapshot_id) {
            return Ok(SnapshotPayload {
                nodes: BTreeMap::new(),
                whiteouts: Vec::new(),
            });
        }
        if let Some((_, payload)) = self.ephemeral_snapshots.get(snapshot_id) {
            return Ok(payload.clone());
        }
        let mut stmt = self
            .conn
            .prepare_cached("SELECT tree_json FROM vfs_snapshots WHERE id = ?1")?;
        let json: Option<String> = stmt
            .query_row(params![snapshot_id], |r| r.get(0))
            .optional()?;
        let json = json.ok_or_else(|| {
            VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {snapshot_id}"),
            )
            .with_syscall("snapshot")
        })?;
        let payload: SnapshotPayload = serde_json::from_str(&json)?;
        Ok(payload)
    }

    // ==================== Whiteouts (for OverlayVfs) ====================

    pub fn set_whiteout(&mut self, path: &str, kind: WhiteoutKind) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        let now = now_ms();
        let rev = self.next_rev(
            &norm,
            VfsChangeOp::Delete,
            if kind == WhiteoutKind::Opaque {
                FileType::Dir
            } else {
                FileType::File
            },
            now,
        )?;
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO vfs_whiteouts (path, kind, rev, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(path) DO UPDATE SET kind = excluded.kind, rev = excluded.rev, created_at = excluded.created_at",
        )?;
        stmt.execute(params![norm, kind.as_str(), rev, now])?;
        self.flags
            .whiteouts_cache
            .store(CACHE_TRUE, Ordering::Release);
        if let Some(idx) = self.whiteout_index.borrow_mut().as_mut() {
            idx.insert(norm, kind);
        }
        Ok(())
    }

    pub fn clear_whiteout(&mut self, path: &str) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        let mut stmt = self
            .conn
            .prepare_cached("DELETE FROM vfs_whiteouts WHERE path = ?1")?;
        stmt.execute(params![norm])?;
        let mut cleared_empty = false;
        if let Some(idx) = self.whiteout_index.borrow_mut().as_mut() {
            idx.remove(&norm);
            cleared_empty = idx.entries.is_empty();
        }
        if cleared_empty {
            self.flags
                .whiteouts_cache
                .store(CACHE_FALSE, Ordering::Release);
        } else if self.whiteout_index.borrow().is_none() {
            self.flags
                .whiteouts_cache
                .store(CACHE_UNKNOWN, Ordering::Release);
        }
        Ok(())
    }

    pub fn clear_whiteouts_under(&mut self, prefix: &str) -> VfsResult<()> {
        let norm = normalize_path_cow(prefix)?;
        if norm == "/" {
            self.conn.execute("DELETE FROM vfs_whiteouts", [])?;
            self.flags
                .whiteouts_cache
                .store(CACHE_FALSE, Ordering::Release);
            if let Some(idx) = self.whiteout_index.borrow_mut().as_mut() {
                idx.entries.clear();
                idx.child_whiteouts.clear();
            }
            return Ok(());
        }
        let range_start = format!("{norm}/");
        let range_end = format!("{norm}0");
        let mut stmt = self.conn.prepare_cached(
            "DELETE FROM vfs_whiteouts WHERE path = ?1 OR (path >= ?2 AND path < ?3)",
        )?;
        stmt.execute(params![norm.as_ref(), range_start, range_end])?;
        let mut cleared_empty = false;
        if let Some(idx) = self.whiteout_index.borrow_mut().as_mut() {
            idx.remove_under(&norm);
            cleared_empty = idx.entries.is_empty();
        }
        if cleared_empty {
            self.flags
                .whiteouts_cache
                .store(CACHE_FALSE, Ordering::Release);
        } else if self.whiteout_index.borrow().is_none() {
            self.flags
                .whiteouts_cache
                .store(CACHE_UNKNOWN, Ordering::Release);
        }
        Ok(())
    }

    pub fn get_whiteout(&self, path: &str) -> VfsResult<Option<WhiteoutEntry>> {
        if !self.has_whiteouts()? {
            return Ok(None);
        }
        let norm = normalize_path_cow(path)?;
        let mut stmt = self.conn.prepare_cached(
            "SELECT path, kind, rev, created_at FROM vfs_whiteouts WHERE path = ?1",
        )?;
        let row = stmt
            .query_row(params![norm.as_ref()], |r| {
                let kind_str: String = r.get(1)?;
                Ok(WhiteoutEntry {
                    path: r.get(0)?,
                    kind: WhiteoutKind::from_db(&kind_str).unwrap_or(WhiteoutKind::Whiteout),
                    rev: r.get(2)?,
                    created_at: r.get(3)?,
                })
            })
            .optional()?;
        Ok(row)
    }

    pub(crate) fn has_whiteouts_synced(&self) -> VfsResult<bool> {
        match self.flags.whiteouts_cache.load(Ordering::Acquire) {
            CACHE_FALSE => return Ok(false),
            CACHE_TRUE => return Ok(true),
            _ => {}
        }
        let mut stmt = self
            .conn
            .prepare_cached("SELECT 1 FROM vfs_whiteouts LIMIT 1")?;
        let exists = stmt.query_row([], |r| r.get::<_, i64>(0)).optional()?.is_some();
        self.flags.whiteouts_cache.store(
            if exists { CACHE_TRUE } else { CACHE_FALSE },
            Ordering::Release,
        );
        Ok(exists)
    }

    pub fn has_whiteouts(&self) -> VfsResult<bool> {
        self.sync_external_cache()?;
        self.has_whiteouts_synced()
    }

    /// Return the direct child names under `dir_path` that have a `Whiteout` tombstone (O(1) via in-memory index).
    pub fn list_child_whiteout_names(&self, dir_path: &str) -> VfsResult<HashSet<String>> {
        let norm = normalize_path_cow(dir_path)?;
        self.with_child_whiteout_names(&norm, |opt| opt.cloned().unwrap_or_default())
    }

    pub fn list_whiteouts(&self) -> VfsResult<Vec<WhiteoutEntry>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT path, kind, rev, created_at FROM vfs_whiteouts ORDER BY path ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let kind_str: String = r.get(1)?;
                Ok(WhiteoutEntry {
                    path: r.get(0)?,
                    kind: WhiteoutKind::from_db(&kind_str).unwrap_or(WhiteoutKind::Whiteout),
                    rev: r.get(2)?,
                    created_at: r.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn write_file_inner(
        &mut self,
        path: &str,
        data: &[u8],
        opts: WriteFileOptions,
        depth: usize,
    ) -> VfsResult<()> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(
                VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                    .with_path(path)
                    .with_syscall("writeFile"),
            );
        }
        let norm = normalize_path_cow(path)?.into_owned();
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "cannot write to root directory")
                    .with_path(path)
                    .with_syscall("writeFile"),
            );
        }
        if opts.recursive {
            let parent = split_normalized_parent(&norm).0;
            if parent != "/" {
                self.mkdir(
                    parent,
                    MkdirOptions {
                        recursive: true,
                        mode: None,
                    },
                )?;
            }
        }

        let (parent_node, name, canonical_path) = self.resolve_parent(&norm)?;
        let existing_node = self.lookup_child_node(parent_node.ino, &name)?;
        let now = now_ms();

        if let Some(existing_node) = existing_node {
            if existing_node.file_type == FileType::Symlink {
                let target = existing_node.target.as_deref().unwrap_or("");
                let target_path = resolve_symlink_target(&canonical_path, target)?;
                return self.write_file_inner(&target_path, data, opts, depth + 1);
            }
            if existing_node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_path(path)
                        .with_syscall("writeFile"),
                );
            }

            return self.overwrite_file_node(&existing_node, &canonical_path, data, opts.mode);
        }

        self.check_size_quota(data.len() as u64, 0, &canonical_path)?;
        self.check_physical_blob_quota(data.len() as u64, &canonical_path)?;
        let rev = self.next_rev(&canonical_path, VfsChangeOp::Create, FileType::File, now)?;
        let ino = self.create_node(
            FileType::File,
            opts.mode.unwrap_or(DEFAULT_FILE_MODE),
            data.len() as u64,
            rev,
            now,
            None,
        )?;
        {
            let mut ins = self.conn.prepare_cached(
                "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
            )?;
            ins.execute(params![parent_node.ino, name, ino])?;
        }
        self.write_all_chunks(ino, data, false)?;
        {
            let mut upd_p = self.conn.prepare_cached(
                "UPDATE vfs_nodes SET mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
            )?;
            upd_p.execute(params![now, now, rev, parent_node.ino])?;
        }
        Ok(())
    }

    fn copy_file_inner(
        &mut self,
        src_node: &NodeRow,
        dst: &str,
        depth: usize,
    ) -> VfsResult<u64> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(
                VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                    .with_path(dst)
                    .with_syscall("copyFile"),
            );
        }
        let (parent_node, name, canonical_path) = self.resolve_parent(dst)?;
        let existing_node = self.lookup_child_node(parent_node.ino, &name)?;
        let now = now_ms();
        let src_size = src_node.size;

        if let Some(existing_node) = existing_node {
            if existing_node.file_type == FileType::Symlink {
                let target = existing_node.target.as_deref().unwrap_or("");
                let target_path = resolve_symlink_target(&canonical_path, target)?;
                return self.copy_file_inner(src_node, &target_path, depth + 1);
            }
            if existing_node.file_type == FileType::Dir {
                return Err(VfsError::new(
                    VfsErrorCode::Eisdir,
                    "cannot overwrite directory with copyFile",
                )
                .with_path(dst)
                .with_syscall("copyFile"));
            }
            let ino = existing_node.ino;
            self.check_size_quota(src_size, existing_node.size, &canonical_path)?;
            let rev =
                self.next_rev_raw(&canonical_path, VfsChangeOp::Modify, FileType::File, now)?;
            if ino != src_node.ino {
                if existing_node.size > 0 {
                    let mut del = self
                        .conn
                        .prepare_cached("DELETE FROM vfs_chunks WHERE ino = ?1")?;
                    del.execute(params![ino])?;
                }
                if src_size > 0 {
                    let mut ins = self.conn.prepare_cached(
                        "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length)
                         SELECT ?1, chunk_idx, hash, length FROM vfs_chunks WHERE ino = ?2",
                    )?;
                    ins.execute(params![ino, src_node.ino])?;
                }
            }
            {
                let mut upd = self.conn.prepare_cached(
                    "UPDATE vfs_nodes SET size = ?1, mode = ?2, mtime_ms = ?3, ctime_ms = ?4, rev = ?5 WHERE ino = ?6",
                )?;
                upd.execute(params![
                    src_size as i64,
                    src_node.mode as i64,
                    now,
                    now,
                    rev,
                    ino
                ])?;
            }
            self.update_cached_node(ino, |n| {
                n.size = src_size;
                n.mode = src_node.mode;
                n.mtime_ms = now;
                n.ctime_ms = now;
                n.rev = rev;
            });
            self.clear_last_write_node_if(ino);
            self.adjust_cached_total_file_size(existing_node.size, src_size);
            if ino != src_node.ino && existing_node.size > 0 {
                self.note_orphan_bytes(existing_node.size)?;
            }
            return Ok(src_size);
        }

        self.check_size_quota(src_size, 0, &canonical_path)?;
        let rev = self.next_rev(&canonical_path, VfsChangeOp::Create, FileType::File, now)?;
        let dst_ino = self.create_node(FileType::File, src_node.mode, src_size, rev, now, None)?;
        {
            let mut ins = self.conn.prepare_cached(
                "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
            )?;
            ins.execute(params![parent_node.ino, name, dst_ino])?;
        }
        if src_size > 0 {
            let mut ins = self.conn.prepare_cached(
                "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length)
                 SELECT ?1, chunk_idx, hash, length FROM vfs_chunks WHERE ino = ?2",
            )?;
            ins.execute(params![dst_ino, src_node.ino])?;
        }
        {
            let mut upd_p = self.conn.prepare_cached(
                "UPDATE vfs_nodes SET mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
            )?;
            upd_p.execute(params![now, now, rev, parent_node.ino])?;
        }
        Ok(src_size)
    }

    /// Write raw bytes into `dst_ino` inside an already-open SQLite transaction, updating
    /// `cur_dst_size` in place so sequential unaligned slices preserve partial chunks.
    fn write_bytes_to_inode_tx(
        &self,
        dst_ino: i64,
        cur_dst_size: &mut u64,
        offset: u64,
        data: &[u8],
    ) -> VfsResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        let end_off = offset + data.len() as u64;
        let old_size = *cur_dst_size;
        let new_size = old_size.max(end_off);
        let cs = self.chunk_size as u64;
        let start_chunk = offset / cs;
        let end_chunk = (end_off - 1) / cs;

        let mut blob_ins = self.conn.prepare_cached(
            "INSERT OR IGNORE INTO vfs_blobs (hash, size, data) VALUES (?1, ?2, ?3)",
        )?;
        let mut read_chunk_stmt = self.conn.prepare_cached(
            "SELECT b.data FROM vfs_chunks c JOIN vfs_blobs b ON b.hash = c.hash WHERE c.ino = ?1 AND c.chunk_idx = ?2",
        )?;
        let mut upsert = self.conn.prepare_cached(
            "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(ino, chunk_idx) DO UPDATE SET hash = excluded.hash, length = excluded.length",
        )?;
        let mut scratch: Vec<u8> = Vec::new();

        for idx in start_chunk..=end_chunk {
            let chunk_base = idx * cs;
            let target_len = cs.min(new_size - chunk_base) as usize;
            let write_start = offset.saturating_sub(chunk_base) as usize;
            let write_end = (end_off - chunk_base).min(target_len as u64) as usize;
            let src_start = (chunk_base + write_start as u64 - offset) as usize;
            let copy_len = write_end - write_start;

            if write_start == 0 && write_end == target_len {
                let slice = &data[src_start..src_start + copy_len];
                self.put_chunk_blob_with_stmt(&mut blob_ins, slice, |hash_str| {
                    upsert.execute(params![dst_ino, idx as i64, hash_str, slice.len() as i64])?;
                    Ok(())
                })?;
            } else {
                scratch.clear();
                scratch.resize(target_len, 0);
                if chunk_base < old_size {
                    let _ = read_chunk_stmt
                        .query_row(params![dst_ino, idx as i64], |r| {
                            let existing = r.get_ref(0)?.as_blob()?;
                            let copy_n = existing.len().min(target_len);
                            scratch[..copy_n].copy_from_slice(&existing[..copy_n]);
                            Ok(())
                        })
                        .optional()?;
                }
                scratch[write_start..write_end]
                    .copy_from_slice(&data[src_start..src_start + copy_len]);
                self.put_chunk_blob_with_stmt(&mut blob_ins, &scratch, |hash_str| {
                    upsert.execute(params![
                        dst_ino,
                        idx as i64,
                        hash_str,
                        scratch.len() as i64
                    ])?;
                    Ok(())
                })?;
            }
        }
        *cur_dst_size = new_size;
        Ok(())
    }

    fn copy_inode_range_tx(
        &self,
        src_node: &NodeRow,
        src_off: u64,
        dst_node: &NodeRow,
        dst_off: u64,
        len: u64,
        change_path: &str,
        syscall: &str,
    ) -> VfsResult<u64> {
        if src_node.file_type == FileType::Dir || dst_node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_syscall(syscall),
            );
        }
        if src_off > MAX_SAFE_OFFSET || dst_off > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Efbig,
                "copy_file_range offset exceeds safe integer range",
            )
            .with_syscall(syscall));
        }
        if len == 0 || src_off >= src_node.size {
            return Ok(0);
        }
        let to_copy = len.min(src_node.size - src_off);
        let dst_end = dst_off.checked_add(to_copy).ok_or_else(|| {
            VfsError::new(
                VfsErrorCode::Efbig,
                "copy_file_range offset + length exceeds safe integer range",
            )
            .with_syscall(syscall)
        })?;
        if dst_end > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Efbig,
                "copy_file_range offset + length exceeds safe integer range",
            )
            .with_syscall(syscall));
        }
        if src_node.ino == dst_node.ino {
            let src_end = src_off + to_copy;
            if src_end > dst_off && src_off < dst_end {
                return Err(VfsError::new(
                    VfsErrorCode::Einval,
                    "overlapping copy_file_range on same file",
                )
                .with_syscall(syscall));
            }
        }

        let old_dst_size = dst_node.size;
        let new_dst_size = old_dst_size.max(dst_end);
        self.check_size_quota(new_dst_size, old_dst_size, change_path)?;

        let cs = self.chunk_size as u64;
        if src_off == 0 && dst_off == 0 && to_copy == src_node.size && old_dst_size <= to_copy {
            // Fast path 1: whole-file O(1) CAS chunk reflink (0 blob reads/writes/hashes).
            if old_dst_size > 0 {
                let mut del = self
                    .conn
                    .prepare_cached("DELETE FROM vfs_chunks WHERE ino = ?1")?;
                del.execute(params![dst_node.ino])?;
            }
            let mut ins = self.conn.prepare_cached(
                "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length)
                 SELECT ?1, chunk_idx, hash, length FROM vfs_chunks WHERE ino = ?2",
            )?;
            ins.execute(params![dst_node.ino, src_node.ino])?;
        } else if src_off.is_multiple_of(cs) && dst_off.is_multiple_of(cs) {
            // Fast path 2: chunk-aligned CAS range reflink (0 blob copies for all full chunks
            // plus the final partial chunk when extending/replacing up to EOF).
            let src_start_idx = src_off / cs;
            let dst_start_idx = dst_off / cs;
            let idx_delta = (dst_start_idx as i64) - (src_start_idx as i64);
            let full_chunks = to_copy / cs;
            let tail_bytes = to_copy % cs;
            let tail_is_cas =
                tail_bytes > 0 && src_off + to_copy == src_node.size && dst_end >= old_dst_size;
            let cas_chunks = full_chunks + u64::from(tail_is_cas);

            if cas_chunks > 0 {
                let src_cas_end = src_start_idx + cas_chunks - 1;
                let dst_cas_end = dst_start_idx + cas_chunks - 1;
                if dst_off < old_dst_size {
                    let mut del = self.conn.prepare_cached(
                        "DELETE FROM vfs_chunks WHERE ino = ?1 AND chunk_idx BETWEEN ?2 AND ?3",
                    )?;
                    del.execute(params![
                        dst_node.ino,
                        dst_start_idx as i64,
                        dst_cas_end as i64
                    ])?;
                }
                let mut ins = self.conn.prepare_cached(
                    "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length)
                     SELECT ?1, chunk_idx + ?2, hash, length
                     FROM vfs_chunks
                     WHERE ino = ?3 AND chunk_idx BETWEEN ?4 AND ?5",
                )?;
                ins.execute(params![
                    dst_node.ino,
                    idx_delta,
                    src_node.ino,
                    src_start_idx as i64,
                    src_cas_end as i64
                ])?;
            }

            if tail_bytes > 0 && !tail_is_cas {
                self.check_physical_blob_quota(tail_bytes, change_path)?;
                let tail_src_off = src_off + full_chunks * cs;
                let tail_dst_off = dst_off + full_chunks * cs;
                let mut tail_buf = vec![0u8; tail_bytes as usize];
                let n = self.read_node_at_into(src_node, tail_src_off, &mut tail_buf)?;
                let mut cur_size = old_dst_size.max(tail_dst_off);
                self.write_bytes_to_inode_tx(dst_node.ino, &mut cur_size, tail_dst_off, &tail_buf[..n])?;
            }
        } else {
            // General path: unaligned byte range inside a single atomic SQLite transaction.
            self.check_physical_blob_quota(to_copy, change_path)?;
            let step_cap = (to_copy as usize).min(self.chunk_size);
            let mut buf = vec![0u8; step_cap];
            let mut cur_size = old_dst_size;
            let mut copied = 0u64;
            while copied < to_copy {
                let step = ((to_copy - copied) as usize).min(buf.len());
                let n = self.read_node_at_into(src_node, src_off + copied, &mut buf[..step])?;
                if n == 0 {
                    break;
                }
                self.write_bytes_to_inode_tx(
                    dst_node.ino,
                    &mut cur_size,
                    dst_off + copied,
                    &buf[..n],
                )?;
                copied += n as u64;
            }
        }

        let now = now_ms();
        let rev = self.next_rev_raw(change_path, VfsChangeOp::Modify, FileType::File, now)?;
        {
            let mut upd = self.conn.prepare_cached(
                "UPDATE vfs_nodes SET size = ?1, mtime_ms = ?2, ctime_ms = ?3, rev = ?4 WHERE ino = ?5",
            )?;
            upd.execute(params![new_dst_size as i64, now, now, rev, dst_node.ino])?;
        }
        self.update_cached_node(dst_node.ino, |n| {
            n.size = new_dst_size;
            n.mtime_ms = now;
            n.ctime_ms = now;
            n.rev = rev;
        });
        self.clear_last_write_node_if(dst_node.ino);
        self.adjust_cached_total_file_size(old_dst_size, new_dst_size);
        if dst_off < old_dst_size {
            let overwritten = old_dst_size.min(dst_end).saturating_sub(dst_off);
            self.note_orphan_bytes(overwritten)?;
        }
        Ok(to_copy)
    }
}

impl SqliteVfsCore {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        let node = self.resolve_node_only(path, true, 0)?;
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readFile"),
            );
        }
        if node.size == 0 {
            return Ok(Vec::new());
        }
        self.read_node_at(&node, 0, node.size as usize)
    }

    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        self.run_tx(|this| this.write_file_inner(path, data, opts, 0))
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.run_tx(|this| match this.resolve_node(path, true, 0) {
            Ok((node, canonical_path)) => {
                if node.file_type == FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("appendFile"),
                    );
                }
                this.write_inode_at_named(node.ino, node.size, data, &canonical_path)?;
                Ok(())
            }
            Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                this.write_file_inner(path, data, WriteFileOptions::default(), 0)
            }
            Err(e) => Err(e),
        })
    }

    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        self.run_tx(|this| {
            let (node, canonical_path) = this.resolve_node(path, true, 0)?;
            if node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_path(path)
                        .with_syscall("truncate"),
                );
            }
            this.truncate_inode_named(node.ino, length, &canonical_path)
        })
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let node = self.resolve_node_only(path, true, 0)?;
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readAt"),
            );
        }
        self.read_node_at(&node, offset, length)
    }

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let node = self.resolve_node_only(path, true, 0)?;
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readAt"),
            );
        }
        self.read_node_at_into(&node, offset, dst)
    }

    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.run_tx(|this| {
            let (node, canonical_path) = this.resolve_node(path, true, 0)?;
            if node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_path(path)
                        .with_syscall("writeAt"),
                );
            }
            this.write_inode_at_named(node.ino, offset, data, &canonical_path)
        })
    }

    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        let norm = normalize_path_cow(path)?.into_owned();
        if norm == "/" {
            if opts.recursive {
                return Ok(());
            }
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path("/")
                .with_syscall("mkdir"));
        }

        self.run_tx(|this| {
            let mode = opts.mode.unwrap_or(DEFAULT_DIR_MODE);
            if opts.recursive {
                let mut cur_ino = ROOT_INO;
                let mut cur_path = String::with_capacity(norm.len());
                for part in iter_segments(&norm) {
                    let next_path = if cur_path.is_empty() {
                        format!("/{part}")
                    } else {
                        format!("{cur_path}/{part}")
                    };
                    if let Some(child) = this.lookup_child_node(cur_ino, part)? {
                        let resolved = if child.file_type == FileType::Symlink {
                            let target = child.target.as_deref().unwrap_or("");
                            let target_path = resolve_symlink_target(&next_path, target)?;
                            let (node, canonical) = this.resolve_node(&target_path, true, 1)?;
                            (node, canonical)
                        } else {
                            (child, next_path)
                        };
                        if resolved.0.file_type != FileType::Dir {
                            return Err(VfsError::new(
                                VfsErrorCode::Eexist,
                                "non-directory exists at path",
                            )
                            .with_path(&resolved.1)
                            .with_syscall("mkdir"));
                        }
                        cur_ino = resolved.0.ino;
                        cur_path = resolved.1;
                    } else {
                        cur_ino = this.mkdir_under_ino(cur_ino, part, &next_path, mode)?;
                        cur_path = next_path;
                    }
                }
                return Ok(());
            }
            this.mkdir_single(&norm, mode)
        })
    }

    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        let node = self.resolve_node_only(path, true, 0)?;
        if node.file_type != FileType::Dir {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                .with_path(path)
                .with_syscall("readdir"));
        }
        self.readdir_inode(node.ino)
    }

    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot remove root directory")
                    .with_path("/")
                    .with_syscall("rmdir"),
            );
        }
        let (node, _) = self.resolve_node(&norm, false, 0)?;
        if node.file_type != FileType::Dir {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                .with_path(path)
                .with_syscall("rmdir"));
        }
        if recursive {
            return self.rm(
                &norm,
                RmOptions {
                    recursive: true,
                    force: false,
                },
            );
        }

        self.run_tx(|this| {
            if this.has_children_inode(node.ino)? {
                return Err(
                    VfsError::new(VfsErrorCode::Enotempty, "directory not empty")
                        .with_path(path)
                        .with_syscall("rmdir"),
                );
            }
            let (parent_node, name, canonical_path) = this.resolve_parent(&norm)?;
            let now = now_ms();
            let rev = this.next_rev(&canonical_path, VfsChangeOp::Delete, FileType::Dir, now)?;
            {
                let mut del = this
                    .conn
                    .prepare_cached("DELETE FROM vfs_dirents WHERE parent_ino = ?1 AND name = ?2")?;
                del.execute(params![parent_node.ino, name])?;
            }
            this.decrement_and_maybe_delete_node(node.ino)?;
            {
                let mut upd = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET nlink = MAX(2, nlink - 1), mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
                )?;
                upd.execute(params![now, now, rev, parent_node.ino])?;
            }
            Ok(())
        })
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let node = self.resolve_node_only(path, true, 0)?;
        Ok(node.to_stat())
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let node = self.resolve_node_only(path, false, 0)?;
        Ok(node.to_stat())
    }

    fn exists(&mut self, path: &str) -> bool {
        self.resolve_node_only(path, true, 0).is_ok()
    }

    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        let norm = normalize_path_cow(path)?.into_owned();
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "cannot unlink root directory")
                    .with_path("/")
                    .with_syscall("unlink"),
            );
        }
        self.run_tx(|this| {
            let (parent_node, name, canonical_path) = this.resolve_parent(&norm)?;
            let child = this
                .lookup_child_node(parent_node.ino, &name)?
                .ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                        .with_path(path)
                        .with_syscall("unlink")
                })?;
            if child.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "cannot unlink a directory")
                        .with_path(path)
                        .with_syscall("unlink"),
                );
            }
            let now = now_ms();
            let rev =
                this.next_rev(&canonical_path, VfsChangeOp::Delete, child.file_type, now)?;
            {
                let mut del = this
                    .conn
                    .prepare_cached("DELETE FROM vfs_dirents WHERE parent_ino = ?1 AND name = ?2")?;
                del.execute(params![parent_node.ino, name])?;
            }
            this.decrement_and_maybe_delete_node(child.ino)?;
            {
                let mut upd = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
                )?;
                upd.execute(params![now, now, rev, parent_node.ino])?;
            }
            Ok(())
        })
    }

    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        let norm = normalize_path_cow(path)?.into_owned();
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot remove root directory")
                    .with_path("/")
                    .with_syscall("rm"),
            );
        }

        self.run_tx(|this| {
            let (parent_node, name, canonical_path) = match this.resolve_parent(&norm) {
                Ok(v) => v,
                Err(e) if opts.force && e.is_code(VfsErrorCode::Enoent) => return Ok(()),
                Err(e) => return Err(e),
            };
            let node = match this.lookup_child_node(parent_node.ino, &name)? {
                Some(n) => n,
                None if opts.force => return Ok(()),
                None => {
                    return Err(
                        VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                            .with_path(path)
                            .with_syscall("rm"),
                    );
                }
            };
            if node.file_type != FileType::Dir {
                return this.unlink(&norm);
            }
            if !opts.recursive {
                return Err(VfsError::new(
                    VfsErrorCode::Eisdir,
                    "is a directory (use recursive: true)",
                )
                .with_path(path)
                .with_syscall("rm"));
            }
            this.remove_dir_recursive_by_ino(node.ino, parent_node.ino, name, canonical_path)
        })
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        let src_norm = normalize_path_cow(old_path)?.into_owned();
        let dst_norm = normalize_path_cow(new_path)?.into_owned();
        if src_norm == "/" || dst_norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot rename root directory")
                    .with_path(old_path)
                    .with_syscall("rename"),
            );
        }
        if src_norm == dst_norm {
            self.resolve_node(&src_norm, false, 0)?;
            return Ok(());
        }

        self.run_tx(|this| {
            let (src_parent, src_name, src_canonical) = this.resolve_parent(&src_norm)?;
            let src_node = this
                .lookup_child_node(src_parent.ino, &src_name)?
                .ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                        .with_path(old_path)
                        .with_syscall("rename")
                })?;
            let src_ino = src_node.ino;

            let (dst_parent, dst_name, dst_canonical) = this.resolve_parent(&dst_norm)?;

            if src_node.file_type == FileType::Dir
                && (dst_canonical == src_canonical
                    || dst_canonical.starts_with(&format!("{src_canonical}/")))
            {
                return Err(
                    VfsError::new(VfsErrorCode::Einval, "cannot move a directory into itself")
                        .with_path(new_path)
                        .with_syscall("rename"),
                );
            }

            if let Some(existing_dst) = this.lookup_child_node(dst_parent.ino, &dst_name)? {
                let existing_dst_ino = existing_dst.ino;
                if existing_dst_ino == src_ino {
                    return Ok(());
                }
                if existing_dst.file_type == FileType::Dir {
                    if src_node.file_type != FileType::Dir {
                        return Err(VfsError::new(
                            VfsErrorCode::Eisdir,
                            "cannot overwrite directory with non-directory",
                        )
                        .with_path(new_path)
                        .with_syscall("rename"));
                    }
                    if this.has_children_inode(existing_dst_ino)? {
                        return Err(VfsError::new(
                            VfsErrorCode::Enotempty,
                            "target directory not empty",
                        )
                        .with_path(new_path)
                        .with_syscall("rename"));
                    }
                } else if src_node.file_type == FileType::Dir {
                    return Err(VfsError::new(
                        VfsErrorCode::Enotdir,
                        "cannot overwrite non-directory with directory",
                    )
                    .with_path(new_path)
                    .with_syscall("rename"));
                }

                {
                    let mut del = this.conn.prepare_cached(
                        "DELETE FROM vfs_dirents WHERE parent_ino = ?1 AND name = ?2",
                    )?;
                    del.execute(params![dst_parent.ino, dst_name])?;
                }
                this.decrement_and_maybe_delete_node(existing_dst_ino)?;
            }

            let now = now_ms();
            let rev =
                this.next_rev(&dst_canonical, VfsChangeOp::Rename, src_node.file_type, now)?;

            {
                let mut del = this
                    .conn
                    .prepare_cached("DELETE FROM vfs_dirents WHERE parent_ino = ?1 AND name = ?2")?;
                del.execute(params![src_parent.ino, src_name])?;
            }
            {
                let mut ins = this.conn.prepare_cached(
                    "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
                )?;
                ins.execute(params![dst_parent.ino, dst_name, src_ino])?;
            }
            {
                let mut upd = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET ctime_ms = ?1, rev = ?2 WHERE ino = ?3",
                )?;
                upd.execute(params![now, rev, src_ino])?;
            }
            {
                let mut upd_sp = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
                )?;
                upd_sp.execute(params![now, now, rev, src_parent.ino])?;
                if dst_parent.ino != src_parent.ino {
                    upd_sp.execute(params![now, now, rev, dst_parent.ino])?;
                }
            }
            Ok(())
        })
    }

    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.copy_file_reflink(src, dst).map(|_| ())
    }

    fn copy_file_reflink(&mut self, src: &str, dst: &str) -> VfsResult<u64> {
        self.run_tx(|this| {
            let (src_node, _) = this.resolve_node(src, true, 0)?;
            if src_node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "cannot copyFile a directory")
                        .with_path(src)
                        .with_syscall("copyFileReflink"),
                );
            }
            this.copy_file_inner(&src_node, dst, 0)
        })
    }

    fn copy_file_range(
        &mut self,
        src: &str,
        src_off: u64,
        dst: &str,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        self.run_tx(|this| {
            let (src_node, _) = this.resolve_node(src, true, 0)?;
            if src_node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_path(src)
                        .with_syscall("copyFileRange"),
                );
            }
            let (dst_node, dst_canonical) = this.resolve_node(dst, true, 0)?;
            if dst_node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_path(dst)
                        .with_syscall("copyFileRange"),
                );
            }
            this.copy_inode_range_tx(
                &src_node,
                src_off,
                &dst_node,
                dst_off,
                len,
                &dst_canonical,
                "copyFileRange",
            )
        })
    }

    fn copy_inode_range(
        &mut self,
        src_ino: i64,
        src_off: u64,
        dst_ino: i64,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        self.run_tx(|this| {
            this.sync_external_cache()?;
            let src_node = this.get_node(src_ino)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {src_ino}"))
                    .with_syscall("copyInodeRange")
            })?;
            let dst_node = this.get_node(dst_ino)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {dst_ino}"))
                    .with_syscall("copyInodeRange")
            })?;
            let change_path = format!("inode:{dst_ino}");
            this.copy_inode_range_tx(
                &src_node,
                src_off,
                &dst_node,
                dst_off,
                len,
                &change_path,
                "copyInodeRange",
            )
        })
    }

    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        self.run_tx(|this| {
            let (node, canonical_path) = this.resolve_node(path, true, 0)?;
            let now = now_ms();
            let masked = mode & 0o7777;
            let rev =
                this.next_rev_raw(&canonical_path, VfsChangeOp::Chmod, node.file_type, now)?;
            let mut upd = this.conn.prepare_cached(
                "UPDATE vfs_nodes SET mode = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
            )?;
            upd.execute(params![masked as i64, now, rev, node.ino])?;
            this.update_cached_node(node.ino, |n| {
                n.mode = masked;
                n.ctime_ms = now;
                n.rev = rev;
            });
            this.clear_last_write_node_if(node.ino);
            Ok(())
        })
    }

    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        self.run_tx(|this| {
            let (node, _) = this.resolve_node(path, true, 0)?;
            let mut upd = this
                .conn
                .prepare_cached("UPDATE vfs_nodes SET atime_ms = ?1, mtime_ms = ?2 WHERE ino = ?3")?;
            upd.execute(params![atime_ms, mtime_ms, node.ino])?;
            this.update_cached_node(node.ino, |n| {
                n.atime_ms = atime_ms;
                n.mtime_ms = mtime_ms;
            });
            this.clear_last_write_node_if(node.ino);
            Ok(())
        })
    }

    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        self.check_symlink_target_len(target, link_path)?;
        let norm = normalize_path(link_path)?;
        if norm == "/" {
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path("/")
                .with_syscall("symlink"));
        }
        self.run_tx(|this| {
            let (parent_node, name, canonical_path) = this.resolve_parent(&norm)?;
            if this.lookup_child(parent_node.ino, &name)?.is_some() {
                return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                    .with_path(link_path)
                    .with_syscall("symlink"));
            }
            let now = now_ms();
            let rev =
                this.next_rev(&canonical_path, VfsChangeOp::Create, FileType::Symlink, now)?;
            let ino = this.create_node(
                FileType::Symlink,
                DEFAULT_SYMLINK_MODE,
                target.len() as u64,
                rev,
                now,
                Some(target),
            )?;
            {
                let mut ins = this.conn.prepare_cached(
                    "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
                )?;
                ins.execute(params![parent_node.ino, name, ino])?;
            }
            Ok(())
        })
    }

    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        let (node, _) = self.resolve_node(path, false, 0)?;
        if node.file_type != FileType::Symlink {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "invalid argument (not a symlink)")
                    .with_path(path)
                    .with_syscall("readlink"),
            );
        }
        Ok(node.target.unwrap_or_default())
    }

    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        let (_, canonical_path) = self.resolve_node(path, true, 0)?;
        Ok(canonical_path)
    }

    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        self.run_tx(|this| {
            let (node, _) = this.resolve_node(existing_path, false, 0)?;
            if node.file_type == FileType::Dir {
                return Err(VfsError::new(
                    VfsErrorCode::Eacces,
                    "hard links to directories are not permitted",
                )
                .with_path(existing_path)
                .with_syscall("link"));
            }
            let (parent_node, name, canonical_path) = this.resolve_parent(new_path)?;
            if this.lookup_child(parent_node.ino, &name)?.is_some() {
                return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                    .with_path(new_path)
                    .with_syscall("link"));
            }
            let now = now_ms();
            let rev =
                this.next_rev(&canonical_path, VfsChangeOp::Create, node.file_type, now)?;
            {
                let mut ins = this.conn.prepare_cached(
                    "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
                )?;
                ins.execute(params![parent_node.ino, name, node.ino])?;
            }
            {
                let mut upd = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET nlink = nlink + 1, ctime_ms = ?1, rev = ?2 WHERE ino = ?3",
                )?;
                upd.execute(params![now, rev, node.ino])?;
            }
            Ok(())
        })
    }

    fn begin_tx(&mut self) -> VfsResult<()> {
        let depth = self.tx_depth;
        if depth == 0 {
            self.conn.execute_batch("BEGIN IMMEDIATE")?;
        } else {
            self.conn
                .execute_batch(&format!("SAVEPOINT vfs_sp_{depth}"))?;
        }
        self.tx_depth += 1;
        Ok(())
    }

    fn commit_tx(&mut self) -> VfsResult<()> {
        if self.tx_depth == 0 {
            return Ok(());
        }
        let next_depth = self.tx_depth - 1;
        if next_depth == 0 {
            self.conn.execute_batch("COMMIT")?;
        } else {
            self.conn
                .execute_batch(&format!("RELEASE SAVEPOINT vfs_sp_{next_depth}"))?;
        }
        self.tx_depth = next_depth;
        Ok(())
    }

    fn rollback_tx(&mut self) -> VfsResult<()> {
        if self.tx_depth == 0 {
            return Ok(());
        }
        let depth = self.tx_depth - 1;
        let res = if depth == 0 {
            self.conn.execute_batch("ROLLBACK")
        } else {
            self.conn.execute_batch(&format!(
                "ROLLBACK TO SAVEPOINT vfs_sp_{depth}; RELEASE SAVEPOINT vfs_sp_{depth}"
            ))
        };
        self.tx_depth = depth;
        if self.is_memory {
            // Re-sync cached_rev from max(vfs_changes) or vfs_meta on rollback.
            let max_change: i64 = self
                .conn
                .query_row("SELECT COALESCE(MAX(rev), 0) FROM vfs_changes", [], |r| {
                    r.get(0)
                })
                .unwrap_or(0);
            let meta_rev = self
                .get_meta("rev")
                .ok()
                .flatten()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            self.cached_rev.set(Some(max_change.max(meta_rev)));
        }
        self.invalidate_all_caches();
        res?;
        Ok(())
    }

    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        let is_ephemeral = name.is_some_and(|n| n.starts_with("__nanocell_"));
        if (self.is_memory || is_ephemeral)
            && !self.has_non_root_nodes()?
            && !self.has_whiteouts()?
        {
            let id = Uuid::new_v4().to_string();
            let rev = self.get_rev()?;
            let info = SnapshotInfo {
                id: id.clone(),
                name: name.map(|s| s.to_string()),
                rev,
                created_at: now_ms(),
                node_count: 0,
            };
            self.empty_snapshots.insert(id, info.clone());
            return Ok(info);
        }
        if is_ephemeral {
            let id = Uuid::new_v4().to_string();
            let rev = self.get_rev()?;
            let created_at = now_ms();
            let payload = self.capture_tree_payload()?;
            let node_count = payload.nodes.len();
            let info = SnapshotInfo {
                id: id.clone(),
                name: name.map(|s| s.to_string()),
                rev,
                created_at,
                node_count,
            };
            self.ephemeral_snapshots.insert(id, (info.clone(), payload));
            return Ok(info);
        }
        self.run_tx(|this| {
            let id = Uuid::new_v4().to_string();
            let rev = this.get_rev()?;
            let created_at = now_ms();
            let payload = this.capture_tree_payload()?;
            let node_count = payload.nodes.len();
            let tree_json = serde_json::to_string(&payload)?;
            let mut stmt = this.conn.prepare_cached(
                "INSERT INTO vfs_snapshots (id, name, rev, created_at, node_count, tree_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            stmt.execute(params![
                id,
                name,
                rev,
                created_at,
                node_count as i64,
                tree_json
            ])?;
            Ok(SnapshotInfo {
                id,
                name: name.map(|s| s.to_string()),
                rev,
                created_at,
                node_count,
            })
        })
    }

    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, name, rev, created_at, node_count FROM vfs_snapshots ORDER BY created_at ASC, rev ASC",
        )?;
        let mut rows = stmt
            .query_map([], |r| {
                Ok(SnapshotInfo {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    rev: r.get(2)?,
                    created_at: r.get(3)?,
                    node_count: r.get::<_, i64>(4)? as usize,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if !self.empty_snapshots.is_empty() || !self.ephemeral_snapshots.is_empty() {
            rows.extend(self.empty_snapshots.values().cloned());
            rows.extend(
                self.ephemeral_snapshots
                    .values()
                    .map(|(info, _)| info.clone()),
            );
            rows.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.rev.cmp(&b.rev)));
        }
        Ok(rows)
    }

    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        if self.empty_snapshots.contains_key(snapshot_id)
            && !self.has_non_root_nodes()?
            && !self.has_whiteouts()?
        {
            return Ok(());
        }
        self.run_tx(|this| {
            let payload = this.load_snapshot_payload(snapshot_id)?;
            let now = now_ms();
            let rev = this.next_rev("/", VfsChangeOp::Modify, FileType::Dir, now)?;

            this.conn.execute("DELETE FROM vfs_dirents", [])?;
            this.conn.execute("DELETE FROM vfs_chunks", [])?;
            this.conn
                .execute("DELETE FROM vfs_nodes WHERE ino != ?1", params![ROOT_INO])?;
            this.conn.execute("DELETE FROM vfs_whiteouts", [])?;
            this.conn.execute(
                "UPDATE vfs_nodes SET nlink = 2, mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
                params![now, now, rev, ROOT_INO],
            )?;

            let mut path_to_ino: HashMap<&str, i64> = HashMap::with_capacity(payload.nodes.len() + 1);
            path_to_ino.insert("/", ROOT_INO);

            // Normalized POSIX paths in a `BTreeMap` are already in valid parent-before-child
            // topological order because every ancestor is a strict prefix of its descendants.
            for (full_path, rec) in &payload.nodes {
                let (parent_path, name) = split_normalized_parent(full_path);
                let parent_ino = *path_to_ino.get(parent_path).ok_or_else(|| {
                    VfsError::new(
                        VfsErrorCode::Einval,
                        format!("corrupt snapshot: missing parent for {full_path}"),
                    )
                })?;
                let nlink = if rec.file_type == FileType::Dir {
                    2i64
                } else {
                    1i64
                };
                {
                    let mut ins = this.conn.prepare_cached(
                        "INSERT INTO vfs_nodes (type, mode, uid, gid, size, nlink, target, atime_ms, mtime_ms, ctime_ms, rev)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    )?;
                    ins.execute(params![
                        rec.file_type.as_str(),
                        rec.mode as i64,
                        rec.uid as i64,
                        rec.gid as i64,
                        rec.size as i64,
                        nlink,
                        rec.target,
                        rec.mtime_ms,
                        rec.mtime_ms,
                        now,
                        rev
                    ])?;
                }
                let ino = this.conn.last_insert_rowid();
                path_to_ino.insert(full_path.as_str(), ino);
                {
                    let mut ins_d = this.conn.prepare_cached(
                        "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
                    )?;
                    ins_d.execute(params![parent_ino, name, ino])?;
                }
                if rec.file_type == FileType::File
                    && let Some(chunks) = &rec.chunks
                {
                    let mut ins_c = this.conn.prepare_cached(
                        "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)",
                    )?;
                    for ch in chunks {
                        ins_c.execute(params![
                            ino,
                            ch.idx as i64,
                            ch.hash,
                            ch.length as i64
                        ])?;
                    }
                }
            }

            {
                let mut ins_w = this.conn.prepare_cached(
                    "INSERT INTO vfs_whiteouts (path, kind, rev, created_at) VALUES (?1, ?2, ?3, ?4)",
                )?;
                for w in &payload.whiteouts {
                    ins_w.execute(params![w.path, w.kind.as_str(), rev, now])?;
                }
            }
            this.open_inode_refs.clear();
            this.invalidate_all_caches();
            Ok(())
        })
    }

    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        let from_payload = self.load_snapshot_payload(from_snapshot_id)?;
        let to_payload = match to_snapshot_id {
            Some(id) => self.load_snapshot_payload(id)?,
            None => self.capture_tree_payload()?,
        };

        Ok(diff_sorted_trees(
            &from_payload.nodes,
            &to_payload.nodes,
            |node| DiffNodeSummary {
                file_type: node.file_type,
                mode: node.mode,
                size: node.size,
                hash: content_digest(node),
            },
        ))
    }

    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        if self.empty_snapshots.remove(snapshot_id).is_some()
            || self.ephemeral_snapshots.remove(snapshot_id).is_some()
        {
            return Ok(());
        }
        let changes = self
            .conn
            .execute("DELETE FROM vfs_snapshots WHERE id = ?1", params![snapshot_id])?;
        if changes == 0 {
            return Err(VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {snapshot_id}"),
            )
            .with_syscall("deleteSnapshot"));
        }
        Ok(())
    }

    fn get_rev(&mut self) -> VfsResult<i64> {
        if self.is_memory
            && let Some(rev) = self.cached_rev.get()
        {
            return Ok(rev);
        }
        Ok(self
            .get_meta("rev")?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0))
    }

    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT rev, path, op, type, mtime_ms FROM vfs_changes WHERE rev > ?1 ORDER BY rev ASC",
        )?;
        let rows = stmt
            .query_map(params![rev], |r| {
                let op_str: String = r.get(2)?;
                let type_str: String = r.get(3)?;
                Ok(VfsChange {
                    rev: r.get(0)?,
                    path: r.get(1)?,
                    op: VfsChangeOp::from_db(&op_str).unwrap_or(VfsChangeOp::Modify),
                    file_type: FileType::from_db(&type_str).unwrap_or(FileType::File),
                    mtime_ms: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn gc(&mut self) -> VfsResult<GcResult> {
        #[derive(Deserialize)]
        struct GcSnapshotChunk {
            hash: String,
        }
        #[derive(Deserialize)]
        struct GcSnapshotNode {
            chunks: Option<Vec<GcSnapshotChunk>>,
        }
        #[derive(Deserialize)]
        struct GcSnapshotPayload {
            nodes: HashMap<String, GcSnapshotNode>,
        }

        self.run_tx(|this| {
            let has_snapshots = !this.ephemeral_snapshots.is_empty() || {
                let mut stmt = this
                    .conn
                    .prepare_cached("SELECT 1 FROM vfs_snapshots LIMIT 1")?;
                stmt.query_row([], |r| r.get::<_, i64>(0))
                    .optional()?
                    .is_some()
            };

            if !has_snapshots {
                // Zero-snapshot fast path: O(1) Rust memory, 1-2 bulk SQL queries.
                let (removed_blobs, freed_bytes): (i64, i64) = {
                    let mut stmt = this.conn.prepare_cached(
                        "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM vfs_blobs b
                         WHERE NOT EXISTS (SELECT 1 FROM vfs_chunks c WHERE c.hash = b.hash)",
                    )?;
                    stmt.query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?
                };
                if removed_blobs > 0 {
                    let mut del = this.conn.prepare_cached(
                        "DELETE FROM vfs_blobs
                         WHERE NOT EXISTS (SELECT 1 FROM vfs_chunks c WHERE c.hash = vfs_blobs.hash)",
                    )?;
                    del.execute([])?;
                }
                if this.is_memory {
                    this.known_memory_blobs.borrow_mut().clear();
                }
                this.pending_orphan_bytes.set(0);
                // Prune old change log entries beyond `MAX_CHANGES_ROWS`.
                let latest_rev = this.get_rev()?;
                if latest_rev > MAX_CHANGES_ROWS {
                    let _ = this.conn.execute(
                        "DELETE FROM vfs_changes WHERE rev <= ?1",
                        params![latest_rev - MAX_CHANGES_ROWS],
                    );
                }
                return Ok(GcResult {
                    removed_blobs: removed_blobs as usize,
                    freed_bytes: freed_bytes as u64,
                });
            }

            // Stream snapshots one row at a time into a transient TEMP TABLE so peak Rust RAM
            // stays O(single snapshot) and dead blobs are deleted in a single bulk SQL statement.
            this.conn.execute_batch(
                "CREATE TEMP TABLE IF NOT EXISTS _gc_snap_hashes (hash TEXT PRIMARY KEY);
                 DELETE FROM _gc_snap_hashes;",
            )?;
            {
                let mut stmt = this
                    .conn
                    .prepare_cached("SELECT tree_json FROM vfs_snapshots")?;
                let mut ins = this.conn.prepare_cached(
                    "INSERT OR IGNORE INTO _gc_snap_hashes (hash) VALUES (?1)",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let json: String = row.get(0)?;
                    let payload: GcSnapshotPayload = serde_json::from_str(&json)?;
                    for node in payload.nodes.values() {
                        if let Some(chunks) = &node.chunks {
                            for ch in chunks {
                                ins.execute(params![ch.hash])?;
                            }
                        }
                    }
                }
                for (_, payload) in this.ephemeral_snapshots.values() {
                    for node in payload.nodes.values() {
                        if let Some(chunks) = &node.chunks {
                            for ch in chunks {
                                ins.execute(params![ch.hash])?;
                            }
                        }
                    }
                }
            }

            let (removed_blobs, freed_bytes): (i64, i64) = {
                let mut stmt = this.conn.prepare_cached(
                    "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM vfs_blobs b
                     WHERE NOT EXISTS (SELECT 1 FROM vfs_chunks c WHERE c.hash = b.hash)
                       AND NOT EXISTS (SELECT 1 FROM _gc_snap_hashes s WHERE s.hash = b.hash)",
                )?;
                stmt.query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?
            };
            if removed_blobs > 0 {
                let mut del = this.conn.prepare_cached(
                    "DELETE FROM vfs_blobs
                     WHERE NOT EXISTS (SELECT 1 FROM vfs_chunks c WHERE c.hash = vfs_blobs.hash)
                       AND NOT EXISTS (SELECT 1 FROM _gc_snap_hashes s WHERE s.hash = vfs_blobs.hash)",
                )?;
                del.execute([])?;
            }
            this.conn.execute("DELETE FROM _gc_snap_hashes", [])?;
            if this.is_memory {
                this.known_memory_blobs.borrow_mut().clear();
            }
            this.pending_orphan_bytes.set(0);
            let latest_rev = this.get_rev()?;
            if latest_rev > MAX_CHANGES_ROWS {
                let _ = this.conn.execute(
                    "DELETE FROM vfs_changes WHERE rev <= ?1",
                    params![latest_rev - MAX_CHANGES_ROWS],
                );
            }
            Ok(GcResult {
                removed_blobs: removed_blobs as usize,
                freed_bytes: freed_bytes as u64,
            })
        })
    }

    // ==================== InodeVfs ====================

    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        let node = self.resolve_node_only(path, follow_last, 0)?;
        *self.open_inode_refs.entry(node.ino).or_insert(0) += 1;
        Ok(node.ino)
    }

    fn open_inode_with_stat(
        &mut self,
        path: &str,
        follow_last: bool,
        _read: bool,
        _write: bool,
    ) -> VfsResult<(i64, VfsStat)> {
        let node = self.resolve_node_only(path, follow_last, 0)?;
        let st = node.to_stat();
        *self.open_inode_refs.entry(node.ino).or_insert(0) += 1;
        Ok((node.ino, st))
    }

    fn close_inode(&mut self, ino: i64) {
        self.clear_last_write_node_if(ino);
        let cur = self.open_inode_refs.get(&ino).copied().unwrap_or(0);
        if cur <= 1 {
            self.open_inode_refs.remove(&ino);
            if let Ok(Some(node)) = self.get_node(ino)
                && node.nlink == 0
            {
                let _ = self
                    .conn
                    .execute("DELETE FROM vfs_nodes WHERE ino = ?1", params![ino]);
                self.invalidate_nodes_cache();
                self.adjust_cached_node_count(-1);
                if node.file_type == FileType::File {
                    self.adjust_cached_total_file_size(node.size, 0);
                }
            }
        } else {
            self.open_inode_refs.insert(ino, cur - 1);
        }
    }

    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        self.sync_external_cache()?;
        if let Some(ref cached) = *self.last_write_node.borrow()
            && cached.ino == ino
        {
            return Ok(cached.to_stat());
        }
        let node = self.get_node(ino)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                .with_syscall("statInode")
        })?;
        Ok(node.to_stat())
    }

    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let node = self.get_node(ino)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                .with_syscall("readInodeAt")
        })?;
        self.read_node_at_into(&node, offset, dst)
    }

    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let node = self.get_node(ino)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                .with_syscall("readInodeAt")
        })?;
        self.read_node_at(&node, offset, length)
    }

    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let path = format!("<ino:{ino}>");
        self.write_inode_at_named(ino, offset, data, &path)
    }

    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        let path = format!("<ino:{ino}>");
        self.run_tx(|this| {
            let st = this.stat_inode(ino)?;
            if st.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_syscall("appendInode"),
                );
            }
            this.write_inode_at_named(ino, st.size, data, &path)
        })
    }

    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        let path = format!("<ino:{ino}>");
        self.truncate_inode_named(ino, length, &path)
    }

    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        let node = self.get_node(ino)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                .with_syscall("readdirInode")
        })?;
        if node.file_type != FileType::Dir {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                .with_syscall("readdirInode"));
        }
        let mut stmt = self.conn.prepare_cached(
            "SELECT d.name, d.ino, n.type
             FROM vfs_dirents d
             JOIN vfs_nodes n ON n.ino = d.ino
             WHERE d.parent_ino = ?1
             ORDER BY d.name ASC",
        )?;
        let rows = stmt
            .query_map(params![ino], |r| {
                let type_str: String = r.get(2)?;
                Ok(VfsDirent {
                    name: r.get(0)?,
                    ino: r.get(1)?,
                    file_type: FileType::from_db(&type_str).unwrap_or(FileType::File),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn probe_path(&mut self, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> {
        if norm_path == "/" {
            let root = self
                .get_node(ROOT_INO)?
                .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "root inode missing").with_path("/"))?;
            return Ok(PathResolveOutcome::Direct {
                stat: Some(root.to_stat()),
            });
        }
        if !self.has_non_root_nodes()? {
            return Ok(PathResolveOutcome::Direct { stat: None });
        }
        let mut current_node: Option<NodeRow> = None;
        let mut current_ino = ROOT_INO;
        let mut acc_end = 0usize;
        let mut rest = &norm_path[1..];
        while !rest.is_empty() {
            let (part, remaining) = next_segment(rest);
            let is_last = remaining.is_empty();
            if let Some(ref parent) = current_node
                && parent.file_type != FileType::Dir
            {
                return Ok(PathResolveOutcome::NotDir {
                    at_path: norm_path[..acc_end].to_string(),
                });
            }
            let Some(child_node) = self.lookup_child_node_synced(current_ino, part)? else {
                return Ok(PathResolveOutcome::Direct { stat: None });
            };
            acc_end += 1 + part.len();
            if child_node.file_type == FileType::Symlink && (!is_last || follow_last) {
                return Ok(PathResolveOutcome::Symlink {
                    link_path: norm_path[..acc_end].to_string(),
                    target: child_node.target.unwrap_or_default(),
                    remaining: remaining.to_string(),
                    mount_local: false,
                });
            }
            current_ino = child_node.ino;
            current_node = Some(child_node);
            rest = remaining;
        }
        Ok(PathResolveOutcome::Direct {
            stat: current_node.map(|n| n.to_stat()),
        })
    }
}

/// Thread-safe (`Send + Sync`) SQLite-backed Content-Addressable POSIX VFS.
///
/// Wraps [`SqliteVfsCore`] inside a `Mutex` so `SqliteVfs` satisfies `Vfs: Send + Sync`
/// with zero `unsafe` code. `&mut self` operations bypass atomic locking via `Mutex::get_mut()`,
/// while concurrent `&self` shared reads acquire the inner mutex cleanly.
pub struct SqliteVfs {
    chunk_size: usize,
    flags: Arc<SqliteFastFlags>,
    core: Mutex<SqliteVfsCore>,
}

impl SqliteVfs {
    pub fn new(opts: SqliteVfsOptions) -> VfsResult<Self> {
        let core = SqliteVfsCore::new(opts)?;
        let flags = Arc::clone(&core.flags);
        Ok(Self {
            chunk_size: core.chunk_size,
            flags,
            core: Mutex::new(core),
        })
    }

    pub fn in_memory() -> VfsResult<Self> {
        Self::new(SqliteVfsOptions::default())
    }

    #[inline]
    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    #[inline]
    fn lock_core(&self) -> MutexGuard<'_, SqliteVfsCore> {
        self.core.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[inline]
    fn core_mut(&mut self) -> &mut SqliteVfsCore {
        self.core.get_mut().unwrap_or_else(|e| e.into_inner())
    }

    #[inline]
    pub(crate) fn sync_external_cache(&self) -> VfsResult<()> {
        if self.flags.is_memory {
            return Ok(());
        }
        self.lock_core().sync_external_cache()
    }

    #[inline]
    pub(crate) fn get_whiteout_kind_synced(&self, norm_path: &str) -> VfsResult<Option<WhiteoutKind>> {
        if self.flags.fast_has_whiteouts() == Some(false) {
            return Ok(None);
        }
        self.lock_core().get_whiteout_kind_synced(norm_path)
    }

    #[inline]
    pub(crate) fn get_whiteout_kind(&self, norm_path: &str) -> VfsResult<Option<WhiteoutKind>> {
        if self.flags.fast_has_whiteouts() == Some(false) {
            return Ok(None);
        }
        self.lock_core().get_whiteout_kind(norm_path)
    }

    pub(crate) fn with_child_whiteout_names<R>(
        &self,
        norm_dir: &str,
        f: impl FnOnce(Option<&HashSet<String>>) -> R,
    ) -> VfsResult<R> {
        if self.flags.fast_has_whiteouts() == Some(false) {
            return Ok(f(None));
        }
        self.lock_core().with_child_whiteout_names(norm_dir, f)
    }

    #[inline]
    pub(crate) fn staged_state_synced(&self) -> VfsResult<(bool, bool)> {
        if let (Some(nr), Some(wh)) = (
            self.flags.fast_has_non_root_nodes(),
            self.flags.fast_has_whiteouts(),
        ) {
            return Ok((nr, wh));
        }
        self.lock_core().staged_state_synced()
    }

    #[inline]
    pub(crate) fn has_non_root_nodes_synced(&self) -> VfsResult<bool> {
        if let Some(nr) = self.flags.fast_has_non_root_nodes() {
            return Ok(nr);
        }
        self.lock_core().has_non_root_nodes_synced()
    }

    /// Returns `true` if any node other than the root directory (`/`) exists in this SQLite VFS.
    pub fn has_non_root_nodes(&self) -> VfsResult<bool> {
        if let Some(nr) = self.flags.fast_has_non_root_nodes() {
            return Ok(nr);
        }
        self.lock_core().has_non_root_nodes()
    }

    /// Returns `true` if any symlink node exists in this SQLite VFS.
    pub fn has_symlinks(&self) -> VfsResult<bool> {
        if let Some(sym) = self.flags.fast_has_symlinks() {
            return Ok(sym);
        }
        self.lock_core().has_symlinks()
    }

    pub(crate) fn get_node(&self, ino: i64) -> VfsResult<Option<NodeRow>> {
        self.lock_core().get_node(ino)
    }

    pub(crate) fn lookup_child_node_synced(
        &self,
        parent_ino: i64,
        name: &str,
    ) -> VfsResult<Option<NodeRow>> {
        self.lock_core().lookup_child_node_synced(parent_ino, name)
    }

    pub(crate) fn lookup_child_node(&self, parent_ino: i64, name: &str) -> VfsResult<Option<NodeRow>> {
        self.lock_core().lookup_child_node(parent_ino, name)
    }

    pub(crate) fn read_node_at_into(
        &self,
        node: &NodeRow,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<usize> {
        self.lock_core().read_node_at_into(node, offset, dst)
    }

    pub(crate) fn read_node_at(
        &self,
        node: &NodeRow,
        offset: u64,
        length: usize,
    ) -> VfsResult<Vec<u8>> {
        self.lock_core().read_node_at(node, offset, length)
    }

    pub(crate) fn open_existing_inode(&mut self, ino: i64) -> i64 {
        self.core_mut().open_existing_inode(ino)
    }

    pub(crate) fn mkdir_under_ino(
        &mut self,
        parent_ino: i64,
        name: &str,
        canonical_path: &str,
        mode: u32,
    ) -> VfsResult<i64> {
        self.core_mut()
            .mkdir_under_ino(parent_ino, name, canonical_path, mode)
    }

    pub(crate) fn write_file_from_reader_under_ino(
        &mut self,
        parent_ino: i64,
        name: &str,
        canonical_path: &str,
        mode: u32,
        reader: impl std::io::Read,
    ) -> VfsResult<i64> {
        self.core_mut()
            .write_file_from_reader_under_ino(parent_ino, name, canonical_path, mode, reader)
    }

    pub(crate) fn stream_inode_to_writer(
        &self,
        ino: i64,
        file_size: u64,
        writer: &mut impl std::io::Write,
    ) -> VfsResult<()> {
        self.lock_core()
            .stream_inode_to_writer(ino, file_size, writer)
    }

    pub(crate) fn list_all_tree_commit_entries(&self) -> VfsResult<Vec<TreeCommitEntry>> {
        self.lock_core().list_all_tree_commit_entries()
    }

    pub(crate) fn write_file_under_ino(
        &mut self,
        parent_ino: i64,
        name: &str,
        canonical_path: &str,
        data: &[u8],
        mode: u32,
    ) -> VfsResult<i64> {
        self.core_mut()
            .write_file_under_ino(parent_ino, name, canonical_path, data, mode)
    }

    pub(crate) fn overwrite_file_node(
        &mut self,
        existing_node: &NodeRow,
        canonical_path: &str,
        data: &[u8],
        mode: Option<u32>,
    ) -> VfsResult<()> {
        self.core_mut()
            .overwrite_file_node(existing_node, canonical_path, data, mode)
    }

    pub(crate) fn symlink_under_ino(
        &mut self,
        parent_ino: i64,
        name: &str,
        canonical_path: &str,
        target: &str,
    ) -> VfsResult<i64> {
        self.core_mut()
            .symlink_under_ino(parent_ino, name, canonical_path, target)
    }

    pub(crate) fn clear_all_data(&mut self) -> VfsResult<()> {
        self.core_mut().clear_all_data()
    }

    pub(crate) fn list_all_tree_entries(&self) -> VfsResult<Vec<(String, FileType)>> {
        self.lock_core().list_all_tree_entries()
    }

    pub(crate) fn walk_tree_with_full_hashes(
        &self,
    ) -> VfsResult<BTreeMap<String, TreeFullHashEntry>> {
        self.lock_core().walk_tree_with_full_hashes()
    }

    pub(crate) fn has_children_inode(&self, dir_ino: i64) -> VfsResult<bool> {
        self.lock_core().has_children_inode(dir_ino)
    }

    pub(crate) fn readdir_inode_shared(&self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        self.lock_core().readdir_inode(ino)
    }

    // ==================== Whiteouts (for OverlayVfs) ====================

    pub fn set_whiteout(&mut self, path: &str, kind: WhiteoutKind) -> VfsResult<()> {
        self.core_mut().set_whiteout(path, kind)
    }

    pub fn clear_whiteout(&mut self, path: &str) -> VfsResult<()> {
        self.core_mut().clear_whiteout(path)
    }

    pub fn clear_whiteouts_under(&mut self, prefix: &str) -> VfsResult<()> {
        self.core_mut().clear_whiteouts_under(prefix)
    }

    pub fn get_whiteout(&self, path: &str) -> VfsResult<Option<WhiteoutEntry>> {
        self.lock_core().get_whiteout(path)
    }

    #[inline]
    pub(crate) fn has_whiteouts_synced(&self) -> VfsResult<bool> {
        if let Some(wh) = self.flags.fast_has_whiteouts() {
            return Ok(wh);
        }
        self.lock_core().has_whiteouts_synced()
    }

    pub fn has_whiteouts(&self) -> VfsResult<bool> {
        if let Some(wh) = self.flags.fast_has_whiteouts() {
            return Ok(wh);
        }
        self.lock_core().has_whiteouts()
    }

    pub fn list_child_whiteout_names(&self, dir_path: &str) -> VfsResult<HashSet<String>> {
        self.lock_core().list_child_whiteout_names(dir_path)
    }

    pub fn list_whiteouts(&self) -> VfsResult<Vec<WhiteoutEntry>> {
        self.lock_core().list_whiteouts()
    }

    /// Convenience transaction wrapper with `&mut Self`.
    pub fn transaction<T>(&mut self, f: impl FnOnce(&mut Self) -> VfsResult<T>) -> VfsResult<T> {
        run_transaction(self, f)
    }
}

impl Vfs for SqliteVfs {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        self.core_mut().read_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        self.core_mut().write_file(path, data, opts)
    }
    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.core_mut().append_file(path, data)
    }
    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        self.core_mut().truncate(path, length)
    }
    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.core_mut().read_at(path, offset, length)
    }
    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.core_mut().read_at_into(path, offset, dst)
    }
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.core_mut().write_at(path, offset, data)
    }
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        self.core_mut().mkdir(path, opts)
    }
    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        self.core_mut().readdir(path)
    }
    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        self.core_mut().rmdir(path, recursive)
    }
    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.core_mut().stat(path)
    }
    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.core_mut().lstat(path)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.core_mut().exists(path)
    }
    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        self.core_mut().unlink(path)
    }
    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        self.core_mut().rm(path, opts)
    }
    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        self.core_mut().rename(old_path, new_path)
    }
    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.core_mut().copy_file(src, dst)
    }
    fn copy_file_reflink(&mut self, src: &str, dst: &str) -> VfsResult<u64> {
        self.core_mut().copy_file_reflink(src, dst)
    }
    fn copy_file_range(
        &mut self,
        src: &str,
        src_off: u64,
        dst: &str,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        self.core_mut()
            .copy_file_range(src, src_off, dst, dst_off, len)
    }
    fn copy_inode_range(
        &mut self,
        src_ino: i64,
        src_off: u64,
        dst_ino: i64,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        self.core_mut()
            .copy_inode_range(src_ino, src_off, dst_ino, dst_off, len)
    }
    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        self.core_mut().chmod(path, mode)
    }
    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        self.core_mut().utimes(path, atime_ms, mtime_ms)
    }
    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        self.core_mut().symlink(target, link_path)
    }
    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        self.core_mut().readlink(path)
    }
    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        self.core_mut().realpath(path)
    }
    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        self.core_mut().link(existing_path, new_path)
    }
    fn begin_tx(&mut self) -> VfsResult<()> {
        self.core_mut().begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        self.core_mut().commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.core_mut().rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        self.core_mut().snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        self.core_mut().list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.core_mut().rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        self.core_mut().diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.core_mut().delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> VfsResult<i64> {
        self.core_mut().get_rev()
    }
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        self.core_mut().get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<GcResult> {
        self.core_mut().gc()
    }
    fn may_have_cross_mount_symlinks(&self) -> bool {
        self.has_symlinks().unwrap_or(true)
    }
    fn may_have_any_symlinks(&self) -> bool {
        self.has_symlinks().unwrap_or(true)
    }
    fn is_symlink_confined_to_prefix(&self, _norm_prefix: &str) -> bool {
        !self.has_symlinks().unwrap_or(true)
    }
    fn path_has_no_symlinks(&self, _norm_path: &str) -> bool {
        !self.has_symlinks().unwrap_or(true)
    }
    fn supports_inode(&self) -> bool {
        true
    }
    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        self.core_mut().open_inode(path, follow_last)
    }
    fn open_inode_with_stat(
        &mut self,
        path: &str,
        follow_last: bool,
        read: bool,
        write: bool,
    ) -> VfsResult<(i64, VfsStat)> {
        self.core_mut()
            .open_inode_with_stat(path, follow_last, read, write)
    }
    fn close_inode(&mut self, ino: i64) {
        self.core_mut().close_inode(ino);
    }
    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        self.core_mut().stat_inode(ino)
    }
    fn stat_inode_shared(&self, ino: i64) -> VfsResult<Option<VfsStat>> {
        Ok(Some(self.lock_core().stat_inode(ino)?))
    }
    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.core_mut().read_inode_at(ino, offset, length)
    }
    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.core_mut().read_inode_at_into(ino, offset, dst)
    }
    fn read_inode_at_into_shared(
        &self,
        ino: i64,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        Ok(Some(
            self.lock_core().read_inode_at_into(ino, offset, dst)?,
        ))
    }
    fn stat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        Ok(Some(self.lock_core().stat(path)?))
    }
    fn lstat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        Ok(Some(self.lock_core().lstat(path)?))
    }
    fn exists_shared(&self, path: &str) -> Option<bool> {
        Some(self.lock_core().exists(path))
    }
    fn readdir_shared(&self, path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        Ok(Some(self.lock_core().readdir(path)?))
    }
    fn readlink_shared(&self, path: &str) -> VfsResult<Option<String>> {
        Ok(Some(self.lock_core().readlink(path)?))
    }
    fn read_at_into_shared(
        &self,
        path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        Ok(Some(self.lock_core().read_at_into(path, offset, dst)?))
    }
    fn read_file_shared(&self, path: &str) -> VfsResult<Option<Vec<u8>>> {
        Ok(Some(self.lock_core().read_file(path)?))
    }
    fn probe_path_shared(
        &self,
        norm_path: &str,
        follow_last: bool,
    ) -> VfsResult<Option<PathResolveOutcome>> {
        if norm_path != "/" && self.flags.fast_has_non_root_nodes() == Some(false) {
            return Ok(Some(PathResolveOutcome::Direct { stat: None }));
        }
        Ok(Some(self.lock_core().probe_path(norm_path, follow_last)?))
    }
    fn get_rev_shared(&self) -> VfsResult<Option<i64>> {
        Ok(Some(self.lock_core().get_rev()?))
    }
    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.core_mut().write_inode_at(ino, offset, data)
    }
    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        self.core_mut().append_inode(ino, data)
    }
    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        self.core_mut().truncate_inode(ino, length)
    }
    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        self.core_mut().readdir_inode(ino)
    }
    fn probe_path(&mut self, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> {
        self.core_mut().probe_path(norm_path, follow_last)
    }
}

#[cfg(test)]
mod ephemeral_snapshot_tests {
    use super::*;

    #[test]
    fn ephemeral_snapshot_skips_vfs_snapshots_table_pins_gc_and_rolls_back() {
        use std::time::Instant;

        let mut vfs = SqliteVfs::new(SqliteVfsOptions::default()).unwrap();
        run_transaction(&mut vfs, |v| {
            for i in 0..500 {
                v.write_file(
                    &format!("/work/f_{i:03}.txt"),
                    b"original-content",
                    WriteFileOptions {
                        recursive: true,
                        mode: None,
                    },
                )?;
            }
            Ok(())
        })
        .unwrap();

        let t_persisted = Instant::now();
        let persisted = vfs.snapshot(Some("user-snap")).unwrap();
        vfs.delete_snapshot(&persisted.id).unwrap();
        let persisted_ms = t_persisted.elapsed().as_secs_f64() * 1000.0;

        let t_ephemeral = Instant::now();
        let snap = vfs.snapshot(Some("__nanocell_os_escalation")).unwrap();
        let ephemeral_ms = t_ephemeral.elapsed().as_secs_f64() * 1000.0;
        println!(
            "[sqlite_vfs 500-file snapshot] persisted_json_tx={persisted_ms:.2}ms ephemeral_inmem={ephemeral_ms:.2}ms"
        );

        // Verify zero rows were written into the SQLite `vfs_snapshots` table.
        let persisted_rows: i64 = vfs
            .lock_core()
            .conn
            .query_row("SELECT COUNT(*) FROM vfs_snapshots", [], |r| r.get(0))
            .unwrap();
        assert_eq!(persisted_rows, 0);

        // Overwrite file and run GC while ephemeral snapshot is alive: original blob must stay pinned.
        vfs.write_file("/work/f_000.txt", b"mutated", WriteFileOptions::default())
            .unwrap();
        let _ = vfs.gc().unwrap();

        // Rollback restores original content cleanly and delete releases ephemeral entry.
        vfs.rollback(&snap.id).unwrap();
        assert_eq!(vfs.read_file("/work/f_000.txt").unwrap(), b"original-content");
        vfs.delete_snapshot(&snap.id).unwrap();
    }
}

#[cfg(test)]
mod cas_reflink_tests {
    use super::*;
    use std::time::Instant;

    fn make_unique_payload(size: usize) -> Vec<u8> {
        // Distinct 64 KiB chunks so every chunk hashes to a unique CAS blob (no intra-file dedup).
        let mut buf = vec![0u8; size];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for chunk in buf.chunks_mut(8) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let v = x.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
        buf
    }

    fn blob_stats(vfs: &SqliteVfs) -> (i64, i64) {
        vfs.lock_core()
            .conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM vfs_blobs",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    }

    #[test]
    fn sqlite_cas_reflink_16mib_is_zero_copy_zero_extra_storage_and_gc_safe() {
        let mut vfs = SqliteVfs::new(SqliteVfsOptions::default()).unwrap();
        let size = 16 * 1024 * 1024;
        let payload = make_unique_payload(size);
        vfs.write_file(
            "/work/src.bin",
            &payload,
            WriteFileOptions {
                recursive: true,
                mode: Some(0o640),
            },
        )
        .unwrap();

        let (blobs_before, bytes_before) = blob_stats(&vfs);
        assert_eq!(blobs_before, (size / DEFAULT_CHUNK_SIZE) as i64);
        assert_eq!(bytes_before, size as i64);

        // Baseline: traditional read_file + write_file copy of 16 MiB.
        let t_rw = Instant::now();
        let read_bytes = vfs.read_file("/work/src.bin").unwrap();
        vfs.write_file("/work/rw_copy.bin", &read_bytes, WriteFileOptions::default())
            .unwrap();
        let rw_ms = t_rw.elapsed().as_secs_f64() * 1000.0;
        vfs.unlink("/work/rw_copy.bin").unwrap();

        // Fast path 1: whole-file O(1) CAS reflink.
        let t_reflink = Instant::now();
        let copied = vfs
            .copy_file_reflink("/work/src.bin", "/work/reflink.bin")
            .unwrap();
        let reflink_ms = t_reflink.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(copied, size as u64);

        let (blobs_after, bytes_after) = blob_stats(&vfs);
        assert_eq!(blobs_after, blobs_before, "0 extra CAS blobs on reflink");
        assert_eq!(bytes_after, bytes_before, "0 extra blob bytes on reflink");

        // Fast path 2: inode-level whole-file copy_inode_range (9P copy_file_range path).
        vfs.write_file("/work/range.bin", &[], WriteFileOptions::default())
            .unwrap();
        let src_ino = vfs.open_inode("/work/src.bin", true).unwrap();
        let dst_ino = vfs.open_inode("/work/range.bin", true).unwrap();
        let t_range = Instant::now();
        let range_copied = vfs
            .copy_inode_range(src_ino, 0, dst_ino, 0, size as u64)
            .unwrap();
        let range_ms = t_range.elapsed().as_secs_f64() * 1000.0;
        vfs.close_inode(src_ino);
        vfs.close_inode(dst_ino);
        assert_eq!(range_copied, size as u64);

        let (blobs_after_range, bytes_after_range) = blob_stats(&vfs);
        assert_eq!(blobs_after_range, blobs_before);
        assert_eq!(bytes_after_range, bytes_before);

        println!(
            "[sqlite_vfs 16 MiB copy] read+write={rw_ms:.3}ms copy_file_reflink={reflink_ms:.3}ms copy_inode_range={range_ms:.3}ms blob_delta={} bytes_delta={}",
            blobs_after - blobs_before,
            bytes_after - bytes_before
        );

        // Verify metadata (mode preserved on copy_file_reflink) and exact contents.
        assert_eq!(vfs.stat("/work/reflink.bin").unwrap().mode, 0o640);
        assert_eq!(vfs.read_file("/work/reflink.bin").unwrap(), payload);
        assert_eq!(vfs.read_file("/work/range.bin").unwrap(), payload);

        // Delete src + run GC -> shared CAS blobs MUST stay pinned for dst!
        vfs.unlink("/work/src.bin").unwrap();
        let gc1 = vfs.gc().unwrap();
        assert_eq!(gc1.removed_blobs, 0);
        assert_eq!(gc1.freed_bytes, 0);
        assert_eq!(vfs.read_file("/work/reflink.bin").unwrap(), payload);

        // CoW isolation: mutate 1 byte of reflink.bin; range.bin stays untouched and only 1 new
        // 64 KiB blob is added.
        let flipped = payload[0] ^ 0xff;
        vfs.write_at("/work/reflink.bin", 0, &[flipped]).unwrap();
        let (blobs_after_cow, _) = blob_stats(&vfs);
        assert_eq!(blobs_after_cow, blobs_before + 1);
        assert_eq!(vfs.read_at("/work/reflink.bin", 0, 1).unwrap(), vec![flipped]);
        assert_eq!(vfs.read_at("/work/range.bin", 0, 1).unwrap(), vec![payload[0]]);

        // Snapshot pins blobs even after all live files are deleted.
        let snap = vfs.snapshot(Some("pin")).unwrap();
        vfs.unlink("/work/reflink.bin").unwrap();
        vfs.unlink("/work/range.bin").unwrap();
        let gc2 = vfs.gc().unwrap();
        assert_eq!(gc2.removed_blobs, 0);

        // Deleting snapshot + GC frees 100% of CAS blobs.
        vfs.delete_snapshot(&snap.id).unwrap();
        let gc3 = vfs.gc().unwrap();
        assert_eq!(gc3.removed_blobs as i64, blobs_after_cow);
        let (blobs_final, bytes_final) = blob_stats(&vfs);
        assert_eq!(blobs_final, 0);
        assert_eq!(bytes_final, 0);
    }

    #[test]
    fn sqlite_cas_copy_file_range_aligned_unaligned_sparse_and_quotas() {
        let mut vfs = SqliteVfs::new(SqliteVfsOptions::default()).unwrap();
        let cs = DEFAULT_CHUNK_SIZE;
        let payload = make_unique_payload(cs * 3 + 1234);
        vfs.write_file("/a.bin", &payload, WriteFileOptions::default())
            .unwrap();
        vfs.write_file("/b.bin", &[], WriteFileOptions::default())
            .unwrap();

        let (blobs0, _) = blob_stats(&vfs);
        // Chunk-aligned copy of chunks 1..3 + EOF tail into offset 64 KiB (sparse hole at chunk 0).
        let n = vfs
            .copy_file_range("/a.bin", cs as u64, "/b.bin", cs as u64, (cs * 2 + 1234) as u64)
            .unwrap();
        assert_eq!(n, (cs * 2 + 1234) as u64);
        assert_eq!(blob_stats(&vfs).0, blobs0, "aligned range + EOF tail uses 0 new blobs");
        let b_data = vfs.read_file("/b.bin").unwrap();
        assert_eq!(b_data.len(), cs * 3 + 1234);
        assert!(b_data[..cs].iter().all(|&b| b == 0));
        assert_eq!(&b_data[cs..], &payload[cs..]);

        // Unaligned partial range overwrite in the middle of b.bin.
        let unaligned_n = vfs
            .copy_file_range("/a.bin", 777, "/b.bin", 555, 70_000)
            .unwrap();
        assert_eq!(unaligned_n, 70_000);
        assert_eq!(
            vfs.read_at("/b.bin", 555, 70_000).unwrap(),
            payload[777..777 + 70_000]
        );

        // Overlapping same-file range returns EINVAL; non-overlapping same-file succeeds.
        let overlap_err = vfs
            .copy_file_range("/a.bin", 0, "/a.bin", 100, 1000)
            .unwrap_err();
        assert!(overlap_err.is_code(VfsErrorCode::Einval));
        let self_n = vfs
            .copy_file_range("/a.bin", 0, "/a.bin", (cs * 4) as u64, cs as u64)
            .unwrap();
        assert_eq!(self_n, cs as u64);
        assert_eq!(
            vfs.read_at("/a.bin", (cs * 4) as u64, cs).unwrap(),
            payload[..cs]
        );

        // Quota enforcement on copy_file_reflink (max_total_size & max_nodes).
        let mut qvfs = SqliteVfs::new(SqliteVfsOptions {
            quota: VfsQuota {
                max_file_size: Some(128 * 1024),
                max_total_size: Some(150 * 1024),
                max_nodes: Some(3),
            },
            ..Default::default()
        })
        .unwrap();
        qvfs.write_file("/big", &vec![1u8; 100 * 1024], WriteFileOptions::default())
            .unwrap();
        let err = qvfs.copy_file_reflink("/big", "/big2").unwrap_err();
        assert!(err.is_code(VfsErrorCode::Enospc));
    }
}
