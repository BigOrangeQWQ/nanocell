// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Nanocell Labs

//! Lazy HTTP-Range sparse-file EROFS block device (`/dev/wda`).
//!
//! Cold container deploys only touch ~4–8 MiB of a 74–220 MiB distro EROFS image at boot.
//! [`LazyRangeDisk`] backs [`BlockDevice`] with:
//! - A local sparse file (`<base>.erofs.sparse`) allocating disk blocks only for fetched chunks.
//! - A checksummed, atomically-persisted presence bitmap (`<base>.erofs.bitmap`) surviving
//!   process restarts with zero redundant fetches.
//! - Aligned `128 KiB` on-demand chunk fetching via a pluggable [`ChunkFetcher`] trait
//!   (including [`HttpRangeFetcher`] built on `hyper` + `tokio-rustls` + `nanocell-engine`).
//! - Contiguous miss coalescing, optional 1-chunk inline read-ahead, optional per-chunk SHA-256
//!   verification against a [`ChunkManifest`], bounded LRU disk-cache eviction with OS hole
//!   punching (`FALLOC_FL_PUNCH_HOLE` / `F_PUNCHHOLE`), and lock-free single-flight
//!   deduplication so concurrent vCPUs reading the same cold chunk issue only 1 fetch.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use nanocell_engine::{
    ParsedHttpProxy, build_tls_connector, establish_http_connect_tunnel, parse_http_proxy,
    tls_server_name_from_host,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use url::Url;

use crate::wasm_os::disk::{BlockDevice, F_ANY_CPU, F_RO};
use crate::wasm_os::sync_util::{condvar_wait, lock_or_recover};

/// Default aligned fetch chunk size (`128 KiB`).
pub const DEFAULT_CHUNK_SIZE: usize = 128 * 1024;
/// Minimum supported chunk size (`4 KiB`, matching EROFS / guest page size).
pub const MIN_CHUNK_SIZE: usize = 4096;
/// Maximum supported chunk size (`4 MiB`).
pub const MAX_CHUNK_SIZE: usize = 4 * 1024 * 1024;
/// Default maximum contiguous chunks coalesced into one `fetch_range` call (`2 MiB` at 128 KiB).
pub const DEFAULT_MAX_COALESCE_CHUNKS: usize = 16;
/// Default inline read-ahead chunks folded into a cold miss fetch.
pub const DEFAULT_READ_AHEAD_CHUNKS: usize = 1;

const BITMAP_MAGIC: &[u8; 8] = b"NCLZBM01";
const BITMAP_HEADER_LEN: usize = 8 + 8 + 4 + 4 + 32; // magic + total_size + chunk_size + num_chunks + sha256
const MAX_DISK_SIZE: u64 = 64 << 30;
const MAX_REDIRECTS: usize = 8;
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_HTTP_MAX_RETRIES: usize = 2;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

// ==================== Pluggable Chunk Fetcher Trait ====================

/// Byte-range backing store for [`LazyRangeDisk`].
pub trait ChunkFetcher: Send + Sync {
    /// Fetch the exact byte range `[offset, offset + len)`.
    ///
    /// Implementations must return a `Vec<u8>` of length `len` or an `io::Error`.
    fn fetch_range(&self, offset: u64, len: usize) -> io::Result<Vec<u8>>;
}

// ==================== Chunk Manifest (SHA-256 Verification) ====================

/// Per-chunk SHA-256 integrity manifest for a lazy-fetched EROFS image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkManifest {
    pub total_size: u64,
    pub chunk_size: usize,
    /// Lowercase 64-character hex SHA-256 digest for each chunk `0..num_chunks`.
    pub chunk_sha256: Vec<String>,
    #[serde(skip)]
    decoded: Vec<[u8; 32]>,
}

impl ChunkManifest {
    /// Build a manifest directly from complete image bytes (useful for offline publishing & tests).
    pub fn from_bytes(data: &[u8], chunk_size: usize) -> io::Result<Self> {
        validate_geometry(data.len() as u64, chunk_size)?;
        let mut chunk_sha256 = Vec::with_capacity(data.len().div_ceil(chunk_size));
        let mut decoded = Vec::with_capacity(data.len().div_ceil(chunk_size));
        for chunk in data.chunks(chunk_size) {
            let digest: [u8; 32] = Sha256::digest(chunk).into();
            chunk_sha256.push(encode_hex(&digest));
            decoded.push(digest);
        }
        Ok(Self {
            total_size: data.len() as u64,
            chunk_size,
            chunk_sha256,
            decoded,
        })
    }

    /// Build a manifest from precomputed raw 32-byte SHA-256 digests.
    pub fn from_hashes(total_size: u64, chunk_size: usize, hashes: Vec<[u8; 32]>) -> io::Result<Self> {
        validate_geometry(total_size, chunk_size)?;
        let expected = num_chunks_for(total_size, chunk_size);
        if hashes.len() as u64 != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "manifest chunk hash count mismatch: got {}, expected {expected}",
                    hashes.len()
                ),
            ));
        }
        let chunk_sha256 = hashes.iter().map(|h| encode_hex(h)).collect();
        Ok(Self {
            total_size,
            chunk_size,
            chunk_sha256,
            decoded: hashes,
        })
    }

    /// Parse and validate a JSON-encoded chunk manifest.
    pub fn from_json_slice(raw: &[u8]) -> io::Result<Self> {
        let mut parsed: Self = serde_json::from_slice(raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid manifest JSON: {e}")))?;
        validate_geometry(parsed.total_size, parsed.chunk_size)?;
        let expected = num_chunks_for(parsed.total_size, parsed.chunk_size);
        if parsed.chunk_sha256.len() as u64 != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "manifest hash count mismatch: got {}, expected {expected}",
                    parsed.chunk_sha256.len()
                ),
            ));
        }
        let mut decoded = Vec::with_capacity(parsed.chunk_sha256.len());
        for (idx, hex) in parsed.chunk_sha256.iter().enumerate() {
            let bytes = decode_hex_32(hex).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid SHA-256 hex at chunk {idx}"),
                )
            })?;
            decoded.push(bytes);
        }
        parsed.decoded = decoded;
        Ok(parsed)
    }

    /// Serialize this manifest to JSON bytes.
    pub fn to_json_vec(&self) -> io::Result<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|e| io::Error::other(format!("serialize manifest JSON: {e}")))
    }

    /// Verify a single chunk's payload against its expected SHA-256 digest.
    pub fn verify_chunk(&self, chunk_idx: u64, data: &[u8]) -> io::Result<()> {
        let idx = usize::try_from(chunk_idx).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "chunk index overflow")
        })?;
        let expected = self.decoded.get(idx).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("chunk {chunk_idx} out of manifest range"),
            )
        })?;
        let actual: [u8; 32] = Sha256::digest(data).into();
        if actual != *expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "chunk {chunk_idx} SHA-256 mismatch (got {}, expected {})",
                    encode_hex(&actual),
                    encode_hex(expected)
                ),
            ));
        }
        Ok(())
    }
}

// ==================== Configuration & Telemetry ====================

/// Configuration for [`LazyRangeDisk`].
#[derive(Debug, Clone)]
pub struct LazyRangeDiskConfig {
    /// Logical byte length of the remote EROFS image.
    pub total_size: u64,
    /// Aligned fetch chunk size in bytes (power of two in `4 KiB..=4 MiB`, default `128 KiB`).
    pub chunk_size: usize,
    /// Local sparse file path (`<base>.erofs.sparse`).
    pub sparse_path: PathBuf,
    /// Local persisted chunk bitmap path (`<base>.erofs.bitmap`).
    pub bitmap_path: PathBuf,
    /// Optional bounded disk cache budget in bytes; when exceeded, LRU unpinned chunks are evicted.
    pub max_cached_bytes: Option<u64>,
    /// Number of contiguous cold chunks to prefetch inline on a miss (default `1`).
    pub read_ahead_chunks: usize,
    /// Maximum contiguous cold chunks coalesced into a single `fetch_range` call (default `16`).
    pub max_coalesce_chunks: usize,
    /// Optional per-chunk SHA-256 verification manifest.
    pub manifest: Option<Arc<ChunkManifest>>,
    /// Atomically persist `.erofs.bitmap` after each completed fetch batch (default `true`).
    pub sync_bitmap_on_fetch: bool,
    /// Call `sync_all()` on the temporary bitmap before atomic rename (default `true`).
    pub fsync_bitmap: bool,
}

impl LazyRangeDiskConfig {
    /// Construct a default configuration deriving `<base>.erofs.sparse` and `<base>.erofs.bitmap`.
    pub fn from_base_path(base_path: impl AsRef<Path>, total_size: u64) -> Self {
        let base = base_path.as_ref();
        let mut sparse_os = base.as_os_str().to_os_string();
        sparse_os.push(".erofs.sparse");
        let mut bitmap_os = base.as_os_str().to_os_string();
        bitmap_os.push(".erofs.bitmap");
        Self {
            total_size,
            chunk_size: DEFAULT_CHUNK_SIZE,
            sparse_path: PathBuf::from(sparse_os),
            bitmap_path: PathBuf::from(bitmap_os),
            max_cached_bytes: None,
            read_ahead_chunks: DEFAULT_READ_AHEAD_CHUNKS,
            max_coalesce_chunks: DEFAULT_MAX_COALESCE_CHUNKS,
            manifest: None,
            sync_bitmap_on_fetch: true,
            fsync_bitmap: true,
        }
    }
}

/// Snapshot of runtime cache & fetch statistics for [`LazyRangeDisk`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LazyRangeDiskStats {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub fetch_requests: u64,
    pub chunks_fetched: u64,
    pub read_ahead_chunks_fetched: u64,
    pub bytes_fetched: u64,
    pub single_flight_waits: u64,
    pub hash_failures: u64,
    pub evictions: u64,
    pub present_chunks: u64,
    pub present_bytes: u64,
    pub total_chunks: u64,
}

#[derive(Default)]
struct AtomicStats {
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    fetch_requests: AtomicU64,
    chunks_fetched: AtomicU64,
    read_ahead_chunks_fetched: AtomicU64,
    bytes_fetched: AtomicU64,
    single_flight_waits: AtomicU64,
    hash_failures: AtomicU64,
    evictions: AtomicU64,
}

// ==================== Chunk Bitmap & Single-Flight State ====================

#[derive(Clone)]
struct ChunkBitmap {
    num_chunks: usize,
    bytes: Vec<u8>,
    present_count: usize,
}

impl ChunkBitmap {
    fn new_empty(num_chunks: usize) -> Self {
        Self {
            num_chunks,
            bytes: vec![0u8; num_chunks.div_ceil(8)],
            present_count: 0,
        }
    }

    #[inline]
    fn is_set(&self, idx: usize) -> bool {
        if idx >= self.num_chunks {
            return false;
        }
        (self.bytes[idx >> 3] & (1u8 << (idx & 7))) != 0
    }

    #[inline]
    fn set(&mut self, idx: usize) -> bool {
        if idx >= self.num_chunks {
            return false;
        }
        let mask = 1u8 << (idx & 7);
        let slot = &mut self.bytes[idx >> 3];
        if (*slot & mask) == 0 {
            *slot |= mask;
            self.present_count += 1;
            true
        } else {
            false
        }
    }

    #[inline]
    fn clear(&mut self, idx: usize) -> bool {
        if idx >= self.num_chunks {
            return false;
        }
        let mask = 1u8 << (idx & 7);
        let slot = &mut self.bytes[idx >> 3];
        if (*slot & mask) != 0 {
            *slot &= !mask;
            self.present_count = self.present_count.saturating_sub(1);
            true
        } else {
            false
        }
    }

    fn encode(&self, total_size: u64, chunk_size: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(BITMAP_HEADER_LEN + self.bytes.len());
        let mut header_prefix = [0u8; 24];
        header_prefix[0..8].copy_from_slice(BITMAP_MAGIC);
        header_prefix[8..16].copy_from_slice(&total_size.to_le_bytes());
        header_prefix[16..20].copy_from_slice(&(chunk_size as u32).to_le_bytes());
        header_prefix[20..24].copy_from_slice(&(self.num_chunks as u32).to_le_bytes());

        let mut hasher = Sha256::new();
        hasher.update(header_prefix);
        hasher.update(&self.bytes);
        let digest: [u8; 32] = hasher.finalize().into();

        out.extend_from_slice(&header_prefix);
        out.extend_from_slice(&digest);
        out.extend_from_slice(&self.bytes);
        out
    }

    fn decode(raw: &[u8], expected_total_size: u64, expected_chunk_size: usize) -> Option<Self> {
        let expected_chunks = usize::try_from(num_chunks_for(expected_total_size, expected_chunk_size)).ok()?;
        let expected_byte_len = expected_chunks.div_ceil(8);
        if raw.len() != BITMAP_HEADER_LEN + expected_byte_len {
            return None;
        }
        if &raw[0..8] != BITMAP_MAGIC {
            return None;
        }
        let total_size = u64::from_le_bytes(raw[8..16].try_into().ok()?);
        let chunk_size = u32::from_le_bytes(raw[16..20].try_into().ok()?) as usize;
        let num_chunks = u32::from_le_bytes(raw[20..24].try_into().ok()?) as usize;
        if total_size != expected_total_size
            || chunk_size != expected_chunk_size
            || num_chunks != expected_chunks
        {
            return None;
        }

        let expected_digest = &raw[24..56];
        let payload = &raw[56..];
        let mut hasher = Sha256::new();
        hasher.update(&raw[0..24]);
        hasher.update(payload);
        let actual_digest: [u8; 32] = hasher.finalize().into();
        if actual_digest.as_slice() != expected_digest {
            return None;
        }

        // Reject unused trailing bits if set (corrupted file).
        let rem_bits = num_chunks & 7;
        if rem_bits != 0 {
            let valid_mask = (1u8 << rem_bits) - 1;
            if (*payload.last()? & !valid_mask) != 0 {
                return None;
            }
        }

        let present_count: usize = payload.iter().map(|b| b.count_ones() as usize).sum();
        Some(Self {
            num_chunks,
            bytes: payload.to_vec(),
            present_count,
        })
    }
}

struct InFlightSlot {
    result: Mutex<Option<Result<(), (io::ErrorKind, String)>>>,
    cv: Condvar,
}

impl InFlightSlot {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, res: Result<(), (io::ErrorKind, String)>) {
        let mut guard = lock_or_recover(&self.result);
        if guard.is_none() {
            *guard = Some(res);
            self.cv.notify_all();
        }
    }

    fn wait(&self) -> io::Result<()> {
        let mut guard = lock_or_recover(&self.result);
        while guard.is_none() {
            guard = condvar_wait(&self.cv, guard);
        }
        match guard.as_ref().expect("slot completed") {
            Ok(()) => Ok(()),
            Err((kind, msg)) => Err(io::Error::new(*kind, msg.clone())),
        }
    }
}

struct ChunkState {
    bitmap: ChunkBitmap,
    in_flight: HashMap<usize, Arc<InFlightSlot>>,
    pinned: HashMap<usize, usize>,
    lru_clock: u64,
    last_used: Vec<u64>,
}

impl ChunkState {
    fn new(bitmap: ChunkBitmap) -> Self {
        let num_chunks = bitmap.num_chunks;
        let mut last_used = vec![0u64; num_chunks];
        // Give previously-persisted chunks an initial monotonic LRU rank so evictions are deterministic.
        let mut clock = 0u64;
        for (idx, slot) in last_used.iter_mut().enumerate() {
            if bitmap.is_set(idx) {
                clock += 1;
                *slot = clock;
            }
        }
        Self {
            bitmap,
            in_flight: HashMap::new(),
            pinned: HashMap::new(),
            lru_clock: clock,
            last_used,
        }
    }

    fn touch(&mut self, chunk_idx: usize) {
        self.lru_clock = self.lru_clock.wrapping_add(1).max(1);
        self.last_used[chunk_idx] = self.lru_clock;
    }

    fn pin_range(&mut self, start: usize, end: usize) {
        for c in start..=end {
            *self.pinned.entry(c).or_insert(0) += 1;
        }
    }

    fn unpin_range(&mut self, start: usize, end: usize) {
        for c in start..=end {
            if let Some(cnt) = self.pinned.get_mut(&c) {
                *cnt -= 1;
                if *cnt == 0 {
                    self.pinned.remove(&c);
                }
            }
        }
    }

    fn select_eviction_victims(&self, max_present: usize) -> Vec<usize> {
        if self.bitmap.present_count <= max_present {
            return Vec::new();
        }
        let need = self.bitmap.present_count - max_present;
        let mut candidates: Vec<(u64, usize)> = Vec::new();
        for idx in 0..self.bitmap.num_chunks {
            if self.bitmap.is_set(idx)
                && !self.pinned.contains_key(&idx)
                && !self.in_flight.contains_key(&idx)
            {
                candidates.push((self.last_used[idx], idx));
            }
        }
        candidates.sort_unstable_by_key(|&(ts, idx)| (ts, idx));
        candidates.into_iter().take(need).map(|(_, idx)| idx).collect()
    }
}

struct ChunkPinGuard<'a> {
    disk: &'a LazyRangeDisk,
    start: usize,
    end: usize,
}

impl Drop for ChunkPinGuard<'_> {
    fn drop(&mut self) {
        let mut st = lock_or_recover(&self.disk.state);
        st.unpin_range(self.start, self.end);
    }
}

struct InFlightGuard<'a> {
    disk: &'a LazyRangeDisk,
    start: usize,
    end: usize,
    slot: Arc<InFlightSlot>,
    completed: bool,
}

impl<'a> InFlightGuard<'a> {
    fn finish_ok(mut self, newly_marked: &mut usize) {
        {
            let mut st = lock_or_recover(&self.disk.state);
            for c in self.start..=self.end {
                if st.bitmap.set(c) {
                    *newly_marked += 1;
                }
                st.touch(c);
                st.in_flight.remove(&c);
            }
        }
        self.completed = true;
        self.slot.complete(Ok(()));
    }

    fn finish_err(mut self, err: &io::Error) {
        {
            let mut st = lock_or_recover(&self.disk.state);
            for c in self.start..=self.end {
                st.in_flight.remove(&c);
            }
        }
        self.completed = true;
        self.slot.complete(Err((err.kind(), err.to_string())));
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            let mut st = lock_or_recover(&self.disk.state);
            for c in self.start..=self.end {
                st.in_flight.remove(&c);
            }
            drop(st);
            self.slot.complete(Err((
                io::ErrorKind::Other,
                "lazy_erofs fetch aborted unexpectedly".to_string(),
            )));
        }
    }
}

// ==================== LazyRangeDisk ====================

/// Lazy on-demand HTTP-Range sparse-file EROFS [`BlockDevice`].
pub struct LazyRangeDisk {
    total_size: u64,
    chunk_size: usize,
    num_chunks: usize,
    max_cached_chunks: Option<usize>,
    read_ahead_chunks: usize,
    max_coalesce_chunks: usize,
    sync_bitmap_on_fetch: bool,
    fsync_bitmap: bool,
    sparse_path: PathBuf,
    bitmap_path: PathBuf,
    file: File,
    fetcher: Arc<dyn ChunkFetcher>,
    manifest: Option<Arc<ChunkManifest>>,
    state: Mutex<ChunkState>,
    bitmap_io_lock: Mutex<()>,
    stats: AtomicStats,
}

impl LazyRangeDisk {
    /// Open or create a lazy sparse-file EROFS disk backed by `fetcher`.
    ///
    /// If `<bitmap_path>` and `<sparse_path>` already exist with matching geometry and a valid
    /// bitmap SHA-256 checksum, previously fetched chunks are immediately available with zero
    /// network traffic. Corrupt or mismatched cache state self-heals cleanly.
    pub fn open(config: LazyRangeDiskConfig, fetcher: Arc<dyn ChunkFetcher>) -> io::Result<Self> {
        validate_geometry(config.total_size, config.chunk_size)?;
        let num_chunks = usize::try_from(num_chunks_for(config.total_size, config.chunk_size))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many chunks"))?;

        if let Some(ref manifest) = config.manifest
            && (manifest.total_size != config.total_size || manifest.chunk_size != config.chunk_size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "manifest geometry ({}B / {}B chunks) mismatches disk config ({}B / {}B chunks)",
                    manifest.total_size, manifest.chunk_size, config.total_size, config.chunk_size
                ),
            ));
        }

        if let Some(parent) = config.sparse_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        if let Some(parent) = config.bitmap_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let existing_bitmap = fs::read(&config.bitmap_path)
            .ok()
            .and_then(|raw| ChunkBitmap::decode(&raw, config.total_size, config.chunk_size));

        let sparse_len_matches = fs::metadata(&config.sparse_path)
            .ok()
            .is_some_and(|m| m.is_file() && m.len() == config.total_size);

        let (file, bitmap, needs_bitmap_reset) = match (existing_bitmap, sparse_len_matches) {
            (Some(bm), true) => {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&config.sparse_path)?;
                (file, bm, false)
            }
            _ => {
                // Fresh or self-healed sparse file: truncating to 0 then extending to `total_size`
                // guarantees zero allocated disk blocks (all holes) on Unix/APFS/ext4/NTFS.
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&config.sparse_path)?;
                file.set_len(config.total_size)?;
                (file, ChunkBitmap::new_empty(num_chunks), true)
            }
        };

        let max_cached_chunks = config
            .max_cached_bytes
            .map(|b| ((b / config.chunk_size as u64) as usize).max(1));

        let disk = Self {
            total_size: config.total_size,
            chunk_size: config.chunk_size,
            num_chunks,
            max_cached_chunks,
            read_ahead_chunks: config.read_ahead_chunks,
            max_coalesce_chunks: config.max_coalesce_chunks.max(1),
            sync_bitmap_on_fetch: config.sync_bitmap_on_fetch,
            fsync_bitmap: config.fsync_bitmap,
            sparse_path: config.sparse_path,
            bitmap_path: config.bitmap_path,
            file,
            fetcher,
            manifest: config.manifest,
            state: Mutex::new(ChunkState::new(bitmap)),
            bitmap_io_lock: Mutex::new(()),
            stats: AtomicStats::default(),
        };

        if needs_bitmap_reset {
            disk.persist_bitmap()?;
        }

        Ok(disk)
    }

    /// Logical image size in bytes.
    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    /// Aligned fetch chunk size in bytes.
    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// Total number of chunks covering the image.
    pub fn num_chunks(&self) -> u64 {
        self.num_chunks as u64
    }

    /// Path to the local sparse file backing this disk.
    pub fn sparse_path(&self) -> &Path {
        &self.sparse_path
    }

    /// Path to the persisted chunk presence bitmap file.
    pub fn bitmap_path(&self) -> &Path {
        &self.bitmap_path
    }

    /// Number of chunks currently cached locally.
    pub fn present_chunks(&self) -> usize {
        lock_or_recover(&self.state).bitmap.present_count
    }

    /// Returns `true` if `chunk_idx` is currently cached in the local sparse file.
    pub fn is_chunk_present(&self, chunk_idx: u64) -> bool {
        let Ok(idx) = usize::try_from(chunk_idx) else {
            return false;
        };
        lock_or_recover(&self.state).bitmap.is_set(idx)
    }

    /// Snapshot current fetch, cache-hit, single-flight, and eviction telemetry.
    pub fn stats(&self) -> LazyRangeDiskStats {
        let present_chunks = {
            let st = lock_or_recover(&self.state);
            st.bitmap.present_count as u64
        };
        let present_bytes = present_chunks
            .saturating_mul(self.chunk_size as u64)
            .min(self.total_size);
        LazyRangeDiskStats {
            cache_hits: self.stats.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.stats.cache_misses.load(Ordering::Relaxed),
            fetch_requests: self.stats.fetch_requests.load(Ordering::Relaxed),
            chunks_fetched: self.stats.chunks_fetched.load(Ordering::Relaxed),
            read_ahead_chunks_fetched: self.stats.read_ahead_chunks_fetched.load(Ordering::Relaxed),
            bytes_fetched: self.stats.bytes_fetched.load(Ordering::Relaxed),
            single_flight_waits: self.stats.single_flight_waits.load(Ordering::Relaxed),
            hash_failures: self.stats.hash_failures.load(Ordering::Relaxed),
            evictions: self.stats.evictions.load(Ordering::Relaxed),
            present_chunks,
            present_bytes,
            total_chunks: self.num_chunks as u64,
        }
    }

    /// Proactively warm all chunks overlapping `[off, off + len)`.
    pub fn prefetch_range(&self, off: u64, len: u64) -> io::Result<()> {
        let end = off
            .checked_add(len)
            .filter(|&e| e <= self.total_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "prefetch outside disk"))?;
        if len == 0 {
            return Ok(());
        }
        let first_chunk = (off / self.chunk_size as u64) as usize;
        let last_chunk = ((end - 1) / self.chunk_size as u64) as usize;
        let _pin = self.ensure_chunks_pinned(first_chunk, last_chunk)?;
        Ok(())
    }

    /// Atomically persist the current chunk presence bitmap to `<bitmap_path>`.
    pub fn persist_bitmap(&self) -> io::Result<()> {
        let _io_guard = lock_or_recover(&self.bitmap_io_lock);
        // Re-snapshot under `state` while holding `bitmap_io_lock` so concurrent fetch
        // completions never regress the on-disk bitmap to an older state.
        let encoded = {
            let st = lock_or_recover(&self.state);
            st.bitmap.encode(self.total_size, self.chunk_size)
        };
        write_atomic(&self.bitmap_path, &encoded, self.fsync_bitmap)
    }

    #[inline]
    fn chunk_byte_range(&self, chunk_idx: usize) -> (u64, usize) {
        let start = (chunk_idx as u64) * (self.chunk_size as u64);
        let end = start.saturating_add(self.chunk_size as u64).min(self.total_size);
        (start, (end - start) as usize)
    }

    /// Ensure every chunk in `start_chunk..=end_chunk` is present in the local sparse file
    /// and pinned against LRU eviction until the returned guard is dropped.
    fn ensure_chunks_pinned(
        &self,
        start_chunk: usize,
        end_chunk: usize,
    ) -> io::Result<ChunkPinGuard<'_>> {
        let pin_guard = {
            let mut st = lock_or_recover(&self.state);
            st.pin_range(start_chunk, end_chunk);
            ChunkPinGuard {
                disk: self,
                start: start_chunk,
                end: end_chunk,
            }
        };

        let mut recorded_initial_access = false;

        loop {
            enum Action {
                AllPresent,
                Wait(Arc<InFlightSlot>),
                Fetch {
                    run_start: usize,
                    run_end: usize,
                    demand_end: usize,
                    slot: Arc<InFlightSlot>,
                },
            }

            let action = {
                let mut st = lock_or_recover(&self.state);
                let mut first_absent: Option<usize> = None;
                let mut first_in_flight: Option<Arc<InFlightSlot>> = None;

                for c in start_chunk..=end_chunk {
                    if st.bitmap.is_set(c) {
                        continue;
                    }
                    if let Some(slot) = st.in_flight.get(&c) {
                        if first_in_flight.is_none() {
                            first_in_flight = Some(Arc::clone(slot));
                        }
                    } else {
                        first_absent = Some(c);
                        break;
                    }
                }

                if first_absent.is_none() && first_in_flight.is_none() {
                    for c in start_chunk..=end_chunk {
                        st.touch(c);
                    }
                    if !recorded_initial_access {
                        self.stats
                            .cache_hits
                            .fetch_add((end_chunk - start_chunk + 1) as u64, Ordering::Relaxed);
                    }
                    Action::AllPresent
                } else if let Some(run_start) = first_absent {
                    recorded_initial_access = true;
                    // Coalesce contiguous absent chunks within `[run_start..=end_chunk]`.
                    let max_run = self
                        .max_coalesce_chunks
                        .min(self.max_cached_chunks.unwrap_or(usize::MAX));
                    let mut run_end = run_start;
                    while run_end < end_chunk
                        && (run_end - run_start + 1) < max_run
                        && !st.bitmap.is_set(run_end + 1)
                        && !st.in_flight.contains_key(&(run_end + 1))
                    {
                        run_end += 1;
                    }
                    let demand_end = run_end;

                    // Fold optional inline read-ahead into the same contiguous fetch request,
                    // avoiding extra network round-trips while respecting cache budget & bounds.
                    if self.read_ahead_chunks > 0 {
                        let ra_limit = (demand_end + self.read_ahead_chunks)
                            .min(self.num_chunks - 1)
                            .min(run_start + max_run - 1);
                        let budget_headroom = self.max_cached_chunks.map_or(usize::MAX, |cap| {
                            let demand_chunks = demand_end - run_start + 1;
                            cap.saturating_sub(demand_chunks)
                        });
                        let mut ra_added = 0usize;
                        while run_end < ra_limit
                            && ra_added < budget_headroom
                            && !st.bitmap.is_set(run_end + 1)
                            && !st.in_flight.contains_key(&(run_end + 1))
                        {
                            run_end += 1;
                            ra_added += 1;
                        }
                    }

                    let slot = Arc::new(InFlightSlot::new());
                    for c in run_start..=run_end {
                        st.in_flight.insert(c, Arc::clone(&slot));
                    }
                    self.stats
                        .cache_misses
                        .fetch_add((demand_end - run_start + 1) as u64, Ordering::Relaxed);
                    Action::Fetch {
                        run_start,
                        run_end,
                        demand_end,
                        slot,
                    }
                } else {
                    recorded_initial_access = true;
                    self.stats.single_flight_waits.fetch_add(1, Ordering::Relaxed);
                    Action::Wait(first_in_flight.expect("in_flight present"))
                }
            };

            match action {
                Action::AllPresent => return Ok(pin_guard),
                Action::Wait(slot) => {
                    slot.wait()?;
                }
                Action::Fetch {
                    run_start,
                    run_end,
                    demand_end,
                    slot,
                } => {
                    let guard = InFlightGuard {
                        disk: self,
                        start: run_start,
                        end: run_end,
                        slot,
                        completed: false,
                    };
                    let (fetch_off, _) = self.chunk_byte_range(run_start);
                    let (last_off, last_len) = self.chunk_byte_range(run_end);
                    let fetch_len = usize::try_from((last_off + last_len as u64) - fetch_off)
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidInput, "fetch span overflow")
                        })?;

                    self.stats.fetch_requests.fetch_add(1, Ordering::Relaxed);
                    let data = match self.fetcher.fetch_range(fetch_off, fetch_len) {
                        Ok(d) => d,
                        Err(e) => {
                            guard.finish_err(&e);
                            return Err(e);
                        }
                    };

                    if data.len() != fetch_len {
                        let e = io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!(
                                "chunk fetcher returned {} bytes for offset {fetch_off}, expected {fetch_len}",
                                data.len()
                            ),
                        );
                        guard.finish_err(&e);
                        return Err(e);
                    }

                    // Verify every chunk against the SHA-256 manifest BEFORE touching disk or bitmap.
                    if let Some(ref manifest) = self.manifest {
                        let mut rel = 0usize;
                        for c in run_start..=run_end {
                            let (_, clen) = self.chunk_byte_range(c);
                            if let Err(e) = manifest.verify_chunk(c as u64, &data[rel..rel + clen]) {
                                self.stats.hash_failures.fetch_add(1, Ordering::Relaxed);
                                guard.finish_err(&e);
                                return Err(e);
                            }
                            rel += clen;
                        }
                    }

                    // Write verified range into the sparse file at its exact offset.
                    if let Err(e) = file_write_all_at(&self.file, &data, fetch_off) {
                        guard.finish_err(&e);
                        return Err(e);
                    }

                    let mut newly_marked = 0usize;
                    guard.finish_ok(&mut newly_marked);

                    let total_run_chunks = (run_end - run_start + 1) as u64;
                    let ra_chunks = run_end.saturating_sub(demand_end) as u64;
                    self.stats
                        .chunks_fetched
                        .fetch_add(total_run_chunks, Ordering::Relaxed);
                    if ra_chunks > 0 {
                        self.stats
                            .read_ahead_chunks_fetched
                            .fetch_add(ra_chunks, Ordering::Relaxed);
                    }
                    self.stats
                        .bytes_fetched
                        .fetch_add(fetch_len as u64, Ordering::Relaxed);

                    self.evict_excess_chunks();

                    if self.sync_bitmap_on_fetch && newly_marked > 0 {
                        self.persist_bitmap()?;
                    }
                }
            }
        }
    }

    fn evict_excess_chunks(&self) {
        let Some(cap) = self.max_cached_chunks else {
            return;
        };
        let evicted: Vec<(u64, usize)> = {
            let mut st = lock_or_recover(&self.state);
            let victims = st.select_eviction_victims(cap);
            let mut ranges = Vec::with_capacity(victims.len());
            for idx in victims {
                if st.bitmap.clear(idx) {
                    ranges.push(self.chunk_byte_range(idx));
                }
            }
            ranges
        };

        if evicted.is_empty() {
            return;
        }
        self.stats
            .evictions
            .fetch_add(evicted.len() as u64, Ordering::Relaxed);

        for (off, len) in evicted {
            punch_sparse_hole_best_effort(&self.file, off, len as u64);
        }
    }

    fn read_windowed(&self, mut off: u64, mut dst: &mut [u8]) -> io::Result<()> {
        let end = off
            .checked_add(dst.len() as u64)
            .filter(|&e| e <= self.total_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read outside disk"))?;
        let _ = end;
        if dst.is_empty() {
            return Ok(());
        }

        // Bound each window to `max_cached_chunks` (when configured) so huge reads never
        // pin more chunks simultaneously than the configured disk cache budget.
        let window_chunks = self
            .max_cached_chunks
            .unwrap_or(usize::MAX)
            .max(1);

        while !dst.is_empty() {
            let first_chunk = (off / self.chunk_size as u64) as usize;
            let req_last_chunk = ((off + dst.len() as u64 - 1) / self.chunk_size as u64) as usize;
            let win_last_chunk = req_last_chunk.min(first_chunk.saturating_add(window_chunks - 1));
            let win_end_byte = (((win_last_chunk as u64) + 1) * (self.chunk_size as u64))
                .min(self.total_size);
            let take = ((win_end_byte - off) as usize).min(dst.len());

            let _pin = self.ensure_chunks_pinned(first_chunk, win_last_chunk)?;
            file_read_exact_at(&self.file, &mut dst[..take], off)?;

            off += take as u64;
            dst = &mut dst[take..];
        }
        Ok(())
    }
}

impl BlockDevice for LazyRangeDisk {
    fn size(&self) -> u64 {
        self.total_size
    }

    fn read_only(&self) -> bool {
        true
    }

    fn flags(&self) -> u32 {
        F_RO | F_ANY_CPU
    }

    fn read_at(&self, off: u64, dst: &mut [u8]) -> io::Result<()> {
        self.read_windowed(off, dst)
    }

    fn read_streaming(
        &self,
        mut off: u64,
        mut len: usize,
        sink: &mut dyn FnMut(&[u8]),
        zero_sink: &mut dyn FnMut(usize),
    ) -> io::Result<()> {
        let _ = zero_sink;
        if off
            .checked_add(len as u64)
            .is_none_or(|e| e > self.total_size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read outside disk",
            ));
        }
        if len == 0 {
            return Ok(());
        }

        let window_chunks = self.max_cached_chunks.unwrap_or(usize::MAX).max(1);
        let mut scratch = vec![0u8; self.chunk_size.min(128 * 1024)];

        while len > 0 {
            let first_chunk = (off / self.chunk_size as u64) as usize;
            let req_last_chunk = ((off + len as u64 - 1) / self.chunk_size as u64) as usize;
            let win_last_chunk = req_last_chunk.min(first_chunk.saturating_add(window_chunks - 1));
            let win_end_byte = (((win_last_chunk as u64) + 1) * (self.chunk_size as u64))
                .min(self.total_size);
            let mut win_rem = ((win_end_byte - off) as usize).min(len);

            let _pin = self.ensure_chunks_pinned(first_chunk, win_last_chunk)?;
            while win_rem > 0 {
                let take = win_rem.min(scratch.len());
                file_read_exact_at(&self.file, &mut scratch[..take], off)?;
                sink(&scratch[..take]);
                off += take as u64;
                len -= take;
                win_rem -= take;
            }
        }
        Ok(())
    }

    fn write_at(&self, _off: u64, _src: &[u8]) -> io::Result<()> {
        Err(erofs_error())
    }

    fn flush(&self) -> io::Result<()> {
        self.file.sync_data()?;
        self.persist_bitmap()
    }

    fn discard(&self, _off: u64, _len: u64) -> io::Result<()> {
        Err(erofs_error())
    }

    fn write_zeroes(&self, _off: u64, _len: u64) -> io::Result<()> {
        Err(erofs_error())
    }

    fn close(&self) {
        let _ = self.persist_bitmap();
    }
}

impl Drop for LazyRangeDisk {
    fn drop(&mut self) {
        self.close();
    }
}

// ==================== HTTP Byte-Range Fetcher (hyper + tokio-rustls) ====================

/// Configuration for [`HttpRangeFetcher`].
#[derive(Debug, Clone)]
pub struct HttpRangeFetcherConfig {
    pub url: String,
    pub timeout: Duration,
    pub max_retries: usize,
    /// Allow plaintext `http://` to non-loopback hosts (default `false`; loopback HTTP is always allowed).
    pub allow_insecure_http: bool,
    pub user_agent: String,
}

impl HttpRangeFetcherConfig {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_retries: DEFAULT_HTTP_MAX_RETRIES,
            allow_insecure_http: false,
            user_agent: "nanocell-os/0.3-lazy-erofs".to_string(),
        }
    }
}

/// Real HTTP/HTTPS `Range: bytes=start-end` [`ChunkFetcher`] built on `hyper`, `tokio`, and
/// `nanocell-engine`'s TLS + proxy helpers (zero extra crate dependencies).
pub struct HttpRangeFetcher {
    config: HttpRangeFetcherConfig,
    runtime: tokio::runtime::Handle,
}

impl HttpRangeFetcher {
    pub fn new(config: HttpRangeFetcherConfig, runtime: tokio::runtime::Handle) -> io::Result<Self> {
        validate_http_url(&config.url, config.allow_insecure_http)?;
        Ok(Self { config, runtime })
    }

    /// Discover the remote EROFS image's total byte size via `Range: bytes=0-0` (or `HEAD`).
    pub fn probe_size(&self) -> io::Result<u64> {
        self.runtime
            .block_on(probe_remote_size(&self.config))
    }
}

impl ChunkFetcher for HttpRangeFetcher {
    fn fetch_range(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut last_err: Option<io::Error> = None;
        for attempt in 0..=self.config.max_retries {
            match self
                .runtime
                .block_on(fetch_http_range_once(&self.config, offset, len))
            {
                Ok(bytes) => return Ok(bytes),
                Err(err) => {
                    let retryable = matches!(
                        err.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::Interrupted
                    );
                    last_err = Some(err);
                    if !retryable || attempt == self.config.max_retries {
                        break;
                    }
                    let backoff = Duration::from_millis(50u64 << attempt.min(4));
                    std::thread::sleep(backoff);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("HTTP range fetch failed")))
    }
}

trait AsyncStream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}
impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}

struct TokioIo<T>(T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        // SAFETY: `ReadBuf::uninit` only writes initialized bytes and advances `filled`.
        let filled = unsafe {
            let mut tbuf = ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        // SAFETY: `poll_read` initialized `filled` bytes.
        unsafe {
            buf.advance(filled);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_loopback_host(host: &str) -> bool {
    let bare = strip_ipv6_brackets(host).to_ascii_lowercase();
    bare == "localhost" || bare == "127.0.0.1" || bare == "::1"
}

fn validate_http_url(raw: &str, allow_insecure_http: bool) -> io::Result<Url> {
    let parsed = Url::parse(raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid URL {raw:?}: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URL missing host"))?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_insecure_http || is_loopback_host(host) => Ok(parsed),
        "http" => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing insecure non-loopback HTTP URL {raw:?}"),
        )),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported URL scheme {other:?}"),
        )),
    }
}

fn validate_redirect(initial_was_https: bool, next_raw: &str, allow_insecure_http: bool) -> io::Result<Url> {
    let next = validate_http_url(next_raw, allow_insecure_http)?;
    if initial_was_https {
        if next.scheme() != "https" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing HTTPS-to-HTTP redirect downgrade",
            ));
        }
        if let Some(host) = next.host_str()
            && is_loopback_host(host)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing HTTPS redirect to loopback host",
            ));
        }
    }
    Ok(next)
}

fn should_bypass_proxy(host: &str) -> bool {
    if is_loopback_host(host) {
        return true;
    }
    let raw = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    if raw.trim().is_empty() {
        return false;
    }
    let h = strip_ipv6_brackets(host.trim()).to_ascii_lowercase();
    for item in raw.split(',') {
        let token = strip_ipv6_brackets(item.trim()).to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        if token == "*" {
            return true;
        }
        let stripped = token.trim_start_matches('.');
        if h == stripped || h.ends_with(&format!(".{stripped}")) {
            return true;
        }
    }
    false
}

fn resolve_proxy(url: &Url) -> Option<ParsedHttpProxy> {
    let host = url.host_str()?;
    if should_bypass_proxy(host) {
        return None;
    }
    let raw = if url.scheme() == "https" {
        std::env::var("HTTPS_PROXY")
            .or_else(|_| std::env::var("https_proxy"))
            .or_else(|_| std::env::var("HTTP_PROXY"))
            .or_else(|_| std::env::var("http_proxy"))
            .ok()
    } else {
        std::env::var("HTTP_PROXY")
            .or_else(|_| std::env::var("http_proxy"))
            .ok()
    }?;
    parse_http_proxy(raw.trim()).ok()
}

async fn send_http_request(
    config: &HttpRangeFetcherConfig,
    method: &str,
    range_header: Option<&str>,
) -> io::Result<http::Response<hyper::body::Incoming>> {
    let mut current = validate_http_url(&config.url, config.allow_insecure_http)?;
    let initial_was_https = current.scheme() == "https";

    for _ in 0..=MAX_REDIRECTS {
        let use_tls = current.scheme() == "https";
        let host = current
            .host_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URL missing host"))?
            .to_string();
        let connect_host = strip_ipv6_brackets(&host);
        let port = current.port_or_known_default().unwrap_or(if use_tls {
            443
        } else {
            80
        });
        let authority = format!("{host}:{port}");
        let proxy = resolve_proxy(&current);

        let connect_fut = async {
            let stream: Box<dyn AsyncStream> = match (&proxy, use_tls) {
                (Some(p), true) => {
                    let tcp = establish_http_connect_tunnel(p, &authority)
                        .await
                        .map_err(|e| io::Error::other(format!("proxy CONNECT failed: {e}")))?;
                    let connector = build_tls_connector()
                        .map_err(|e| io::Error::other(format!("TLS init failed: {e}")))?;
                    let server_name = tls_server_name_from_host(&host)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS SNI: {e}")))?;
                    Box::new(connector.connect(server_name, tcp).await?)
                }
                (Some(p), false) => Box::new(
                    TcpStream::connect((strip_ipv6_brackets(p.host.as_str()), p.port)).await?,
                ),
                (None, true) => {
                    let tcp = TcpStream::connect((connect_host, port)).await?;
                    let connector = build_tls_connector()
                        .map_err(|e| io::Error::other(format!("TLS init failed: {e}")))?;
                    let server_name = tls_server_name_from_host(&host)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS SNI: {e}")))?;
                    Box::new(connector.connect(server_name, tcp).await?)
                }
                (None, false) => Box::new(TcpStream::connect((connect_host, port)).await?),
            };
            let (sender, conn) = hyper::client::conn::http1::Builder::new()
                .handshake(TokioIo(stream))
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e.to_string()))?;
            Ok::<_, io::Error>((sender, conn))
        };

        let (mut sender, conn) = tokio::time::timeout(config.timeout, connect_fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP connect timed out"))??;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let target_uri = if proxy.is_some() && !use_tls {
            current.as_str().to_string()
        } else {
            match current.query() {
                Some(q) => format!("{}?{q}", current.path()),
                None => current.path().to_string(),
            }
        };
        let host_header = match current.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let mut req_builder = Request::builder()
            .method(method)
            .uri(target_uri)
            .header("Host", host_header)
            .header("User-Agent", config.user_agent.as_str())
            .header("Connection", "close");
        if let Some(range) = range_header {
            req_builder = req_builder.header("Range", range);
        }
        if let Some(auth) = proxy
            .as_ref()
            .filter(|_| !use_tls)
            .and_then(|p| p.basic_auth.as_deref())
        {
            req_builder = req_builder.header("Proxy-Authorization", auth);
        }
        let req = req_builder
            .body(Empty::<Bytes>::new())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let resp = tokio::time::timeout(config.timeout, sender.send_request(req))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP request timed out"))?
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e.to_string()))?;

        let status = resp.status();
        if status.is_redirection()
            && let Some(loc) = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
        {
            let next = current.join(loc).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("bad redirect {loc:?}: {e}"))
            })?;
            current = validate_redirect(initial_was_https, next.as_str(), config.allow_insecure_http)?;
            continue;
        }
        return Ok(resp);
    }

    Err(io::Error::other("too many HTTP redirects"))
}

async fn fetch_http_range_once(
    config: &HttpRangeFetcherConfig,
    offset: u64,
    len: usize,
) -> io::Result<Vec<u8>> {
    let end_inclusive = offset
        .checked_add(len as u64 - 1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "range end overflow"))?;
    let range_hdr = format!("bytes={offset}-{end_inclusive}");
    let mut resp = send_http_request(config, "GET", Some(&range_hdr)).await?;
    let status = resp.status();

    match status {
        StatusCode::PARTIAL_CONTENT => {
            if let Some(cr) = resp
                .headers()
                .get(http::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
            {
                let expected_prefix = format!("bytes {offset}-{end_inclusive}/");
                if !cr.starts_with(&expected_prefix) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected Content-Range {cr:?}, expected prefix {expected_prefix:?}"),
                    ));
                }
            }
        }
        StatusCode::OK if offset == 0 => {
            // Some servers return 200 OK if the requested range equals the entire resource;
            // we still enforce exact byte length `len` below.
        }
        s if s.is_server_error() => {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("HTTP server error {s} for {range_hdr}"),
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP Range {range_hdr} returned unexpected status {other}"),
            ));
        }
    }

    let mut buf = Vec::with_capacity(len);
    while let Some(frame) = tokio::time::timeout(config.timeout, resp.body_mut().frame())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP body read timed out"))?
    {
        let frame =
            frame.map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e.to_string()))?;
        if let Some(chunk) = frame.data_ref() {
            if buf.len().saturating_add(chunk.len()) > len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("HTTP Range {range_hdr} returned more than {len} bytes"),
                ));
            }
            buf.extend_from_slice(chunk);
        }
    }

    if buf.len() != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("HTTP Range {range_hdr} returned {} bytes, expected {len}", buf.len()),
        ));
    }
    Ok(buf)
}

async fn probe_remote_size(config: &HttpRangeFetcherConfig) -> io::Result<u64> {
    let resp = send_http_request(config, "GET", Some("bytes=0-0")).await?;
    if resp.status() == StatusCode::PARTIAL_CONTENT
        && let Some(cr) = resp
            .headers()
            .get(http::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
        && let Some((_, total_str)) = cr.rsplit_once('/')
        && let Ok(total) = total_str.trim().parse::<u64>()
        && total > 0
    {
        return Ok(total);
    }

    let head = send_http_request(config, "HEAD", None).await?;
    if head.status().is_success()
        && let Some(cl) = head
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
        && let Ok(total) = cl.trim().parse::<u64>()
        && total > 0
    {
        return Ok(total);
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "remote server did not report total size via Content-Range or Content-Length",
    ))
}

// ==================== Platform File & Helper Primitives ====================

fn validate_geometry(total_size: u64, chunk_size: usize) -> io::Result<()> {
    if total_size == 0 || total_size > MAX_DISK_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid lazy EROFS total_size {total_size}"),
        ));
    }
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) || !chunk_size.is_power_of_two() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid chunk_size {chunk_size} (must be power of two in {MIN_CHUNK_SIZE}..={MAX_CHUNK_SIZE})"
            ),
        ));
    }
    Ok(())
}

#[inline]
fn num_chunks_for(total_size: u64, chunk_size: usize) -> u64 {
    total_size.div_ceil(chunk_size as u64)
}

fn file_read_exact_at(file: &File, dst: &mut [u8], off: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(dst, off)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut pos = 0usize;
        while pos < dst.len() {
            let n = file.seek_read(&mut dst[pos..], off + pos as u64)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading sparse EROFS file",
                ));
            }
            pos += n;
        }
        Ok(())
    }
}

fn file_write_all_at(file: &File, src: &[u8], off: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(src, off)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut pos = 0usize;
        while pos < src.len() {
            let n = file.seek_write(&src[pos..], off + pos as u64)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short write to sparse EROFS file",
                ));
            }
            pos += n;
        }
        Ok(())
    }
}

fn punch_sparse_hole_best_effort(file: &File, off: u64, len: u64) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `file` is a valid open file descriptor; `fallocate` returns -1 on unsupported FS.
        unsafe {
            let _ = libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                off as libc::off_t,
                len as libc::off_t,
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let mut punch = libc::fpunchhole_t {
            fp_flags: 0,
            reserved: 0,
            fp_offset: off as libc::off_t,
            fp_length: len as libc::off_t,
        };
        // SAFETY: `file` is a valid open file descriptor and `punch` is a valid `fpunchhole_t`.
        unsafe {
            let _ = libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &mut punch);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (file, off, len);
    }
}

fn erofs_error() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EROFS)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "read-only disk")
    }
}

fn write_atomic(dest: &Path, data: &[u8], fsync: bool) -> io::Result<()> {
    use std::io::Write;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp-{}-{seq}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let res = (|| -> io::Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        if fsync {
            f.sync_all()?;
        }
        drop(f);
        fs::rename(&tmp_path, dest)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ==================== Unit Tests ====================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Barrier;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Deterministic synthetic EROFS image generator with distinct bytes per offset.
    fn make_synthetic_image(len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, b) in out.iter_mut().enumerate() {
            // Mix chunk index and offset so every byte is uniquely verifiable.
            *b = ((i.wrapping_mul(31) ^ (i >> 8) ^ (i >> 17)) & 0xff) as u8;
        }
        // Stamp EROFS v1 superblock magic at offset 1024 if image is large enough.
        if len >= 1028 {
            out[1024..1028].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
        }
        out
    }

    struct MockFetcher {
        image: Arc<Vec<u8>>,
        calls: Mutex<Vec<(u64, usize)>>,
        delay: Duration,
        corrupt_chunk: Mutex<Option<(usize, usize)>>, // (chunk_idx, chunk_size)
        fail_all: AtomicBool,
    }

    impl MockFetcher {
        fn new(image: Arc<Vec<u8>>) -> Self {
            Self {
                image,
                calls: Mutex::new(Vec::new()),
                delay: Duration::ZERO,
                corrupt_chunk: Mutex::new(None),
                fail_all: AtomicBool::new(false),
            }
        }

        fn with_delay(mut self, delay: Duration) -> Self {
            self.delay = delay;
            self
        }

        fn call_count(&self) -> usize {
            self.calls.lock().unwrap().len()
        }

        fn recorded_calls(&self) -> Vec<(u64, usize)> {
            self.calls.lock().unwrap().clone()
        }

        fn set_corrupt_chunk(&self, target: Option<(usize, usize)>) {
            *self.corrupt_chunk.lock().unwrap() = target;
        }
    }

    impl ChunkFetcher for MockFetcher {
        fn fetch_range(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
            self.calls.lock().unwrap().push((offset, len));
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }
            if self.fail_all.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "injected fetch error",
                ));
            }
            let start = offset as usize;
            let end = start + len;
            let mut buf = self.image[start..end].to_vec();
            if let Some((bad_chunk, chunk_size)) = *self.corrupt_chunk.lock().unwrap() {
                let bad_off = bad_chunk * chunk_size;
                if bad_off >= start && bad_off < end {
                    buf[bad_off - start] ^= 0xFF;
                }
            }
            Ok(buf)
        }
    }

    #[test]
    fn sparse_hole_preservation_only_allocates_touched_chunks() {
        let dir = tempfile::tempdir().unwrap();
        // 16 MiB logical EROFS image; we will only read two tiny regions.
        let total = 16 * 1024 * 1024usize;
        let img = Arc::new(make_synthetic_image(total));
        let fetcher = Arc::new(MockFetcher::new(Arc::clone(&img)));

        let mut cfg = LazyRangeDiskConfig::from_base_path(dir.path().join("alpine"), total as u64);
        cfg.read_ahead_chunks = 0;
        cfg.fsync_bitmap = false;
        let disk = LazyRangeDisk::open(cfg, fetcher.clone()).unwrap();

        let mut sb = vec![0u8; 4096];
        disk.read_at(1024, &mut sb).unwrap();
        assert_eq!(&sb[..4], &0xE0F5_E1E2u32.to_le_bytes());
        assert_eq!(sb, img[1024..1024 + 4096]);

        let mid_off = 8 * 1024 * 1024 + 512;
        let mut mid = vec![0u8; 8192];
        disk.read_at(mid_off as u64, &mut mid).unwrap();
        assert_eq!(mid, img[mid_off..mid_off + 8192]);

        let st = disk.stats();
        assert_eq!(st.present_chunks, 2);
        assert_eq!(st.bytes_fetched, 2 * DEFAULT_CHUNK_SIZE as u64);
        assert_eq!(fetcher.call_count(), 2);

        let meta = fs::metadata(disk.sparse_path()).unwrap();
        assert_eq!(meta.len(), total as u64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let allocated_bytes = meta.blocks() * 512;
            // Logical size is 16 MiB, only 256 KiB was written; sparse holes must keep
            // allocated physical blocks far below the 16 MiB logical length.
            assert!(
                allocated_bytes < (total as u64) / 4,
                "expected sparse file allocation << 16 MiB, got {allocated_bytes} bytes"
            );
        }
    }

    #[test]
    fn single_flight_concurrent_fetch_deduplication() {
        let dir = tempfile::tempdir().unwrap();
        let total = 2 * 1024 * 1024usize;
        let img = Arc::new(make_synthetic_image(total));
        let fetcher = Arc::new(MockFetcher::new(Arc::clone(&img)).with_delay(Duration::from_millis(40)));

        let mut cfg = LazyRangeDiskConfig::from_base_path(dir.path().join("sf"), total as u64);
        cfg.read_ahead_chunks = 0;
        cfg.fsync_bitmap = false;
        let disk = Arc::new(LazyRangeDisk::open(cfg, fetcher.clone()).unwrap());

        const THREADS: usize = 8;
        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::with_capacity(THREADS);
        for t in 0..THREADS {
            let disk = Arc::clone(&disk);
            let barrier = Arc::clone(&barrier);
            let img = Arc::clone(&img);
            handles.push(std::thread::spawn(move || {
                // Every vCPU reads an overlapping slice inside chunk 3 simultaneously.
                let off = (3 * DEFAULT_CHUNK_SIZE + t * 1024) as u64;
                let mut buf = vec![0u8; 4096];
                barrier.wait();
                disk.read_at(off, &mut buf).unwrap();
                assert_eq!(buf, img[off as usize..off as usize + 4096]);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let st = disk.stats();
        assert_eq!(fetcher.call_count(), 1, "8 concurrent vCPUs must issue ONLY 1 fetch");
        assert_eq!(st.fetch_requests, 1);
        assert_eq!(st.chunks_fetched, 1);
        assert_eq!(st.single_flight_waits, (THREADS - 1) as u64);

        // Verify single-flight error propagation never hangs waiters.
        fetcher.fail_all.store(true, Ordering::Release);
        let err_barrier = Arc::new(Barrier::new(4));
        let mut err_handles = Vec::new();
        for _ in 0..4 {
            let disk = Arc::clone(&disk);
            let b = Arc::clone(&err_barrier);
            err_handles.push(std::thread::spawn(move || {
                let mut buf = [0u8; 64];
                b.wait();
                disk.read_at((5 * DEFAULT_CHUNK_SIZE) as u64, &mut buf)
            }));
        }
        for h in err_handles {
            assert!(h.join().unwrap().is_err());
        }
        assert!(!disk.is_chunk_present(5));
    }

    #[test]
    fn coalesces_contiguous_misses_and_handles_multi_chunk_and_tail_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        // Deliberately non-chunk-aligned total size (3.5 chunks + 777 bytes).
        let total = 3 * DEFAULT_CHUNK_SIZE + 65_536 + 777;
        let img = Arc::new(make_synthetic_image(total));
        let fetcher = Arc::new(MockFetcher::new(Arc::clone(&img)));

        let mut cfg = LazyRangeDiskConfig::from_base_path(dir.path().join("coal"), total as u64);
        cfg.read_ahead_chunks = 0;
        cfg.fsync_bitmap = false;
        let disk = LazyRangeDisk::open(cfg, fetcher.clone()).unwrap();

        // Single read starting mid-chunk 0 and ending mid-chunk 2 (300 KiB across 3 chunks).
        let start = DEFAULT_CHUNK_SIZE / 2 + 13;
        let len = 300 * 1024;
        let mut buf = vec![0u8; len];
        disk.read_at(start as u64, &mut buf).unwrap();
        assert_eq!(buf, img[start..start + len]);

        // Must coalesce chunks 0, 1, 2 into ONE 384 KiB fetch!
        assert_eq!(fetcher.recorded_calls(), vec![(0, 3 * DEFAULT_CHUNK_SIZE)]);

        // Now read across the chunk 2 -> partial tail chunk 3 boundary to exact EOF.
        let tail_start = 3 * DEFAULT_CHUNK_SIZE - 500;
        let tail_len = total - tail_start;
        let mut tail = vec![0u8; tail_len];
        disk.read_at(tail_start as u64, &mut tail).unwrap();
        assert_eq!(tail, img[tail_start..total]);
        assert_eq!(
            fetcher.recorded_calls()[1],
            ((3 * DEFAULT_CHUNK_SIZE) as u64, 65_536 + 777)
        );
    }

    #[test]
    fn read_ahead_prefetches_next_chunk_in_single_request() {
        let dir = tempfile::tempdir().unwrap();
        let total = 8 * DEFAULT_CHUNK_SIZE;
        let img = Arc::new(make_synthetic_image(total));
        let fetcher = Arc::new(MockFetcher::new(Arc::clone(&img)));

        let mut cfg = LazyRangeDiskConfig::from_base_path(dir.path().join("ra"), total as u64);
        cfg.read_ahead_chunks = 1;
        cfg.fsync_bitmap = false;
        let disk = LazyRangeDisk::open(cfg, fetcher.clone()).unwrap();

        // Read 4 KiB in chunk 0 -> fetches chunks 0 and 1 together in 1 request!
        let mut b0 = vec![0u8; 4096];
        disk.read_at(0, &mut b0).unwrap();
        assert_eq!(b0, img[0..4096]);
        assert_eq!(fetcher.recorded_calls(), vec![(0, 2 * DEFAULT_CHUNK_SIZE)]);
        assert!(disk.is_chunk_present(0));
        assert!(disk.is_chunk_present(1));
        assert_eq!(disk.stats().read_ahead_chunks_fetched, 1);

        // Subsequent read in chunk 1 hits local sparse file with 0 additional fetches!
        let mut b1 = vec![0u8; 4096];
        disk.read_at(DEFAULT_CHUNK_SIZE as u64 + 123, &mut b1).unwrap();
        assert_eq!(b1, img[DEFAULT_CHUNK_SIZE + 123..DEFAULT_CHUNK_SIZE + 123 + 4096]);
        assert_eq!(fetcher.call_count(), 1);
        assert_eq!(disk.stats().cache_hits, 1);
    }

    #[test]
    fn bitmap_persists_across_reopen_and_self_heals_on_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let total = 8 * DEFAULT_CHUNK_SIZE;
        let img = Arc::new(make_synthetic_image(total));
        let base = dir.path().join("persist");

        {
            let fetcher = Arc::new(MockFetcher::new(Arc::clone(&img)));
            let mut cfg = LazyRangeDiskConfig::from_base_path(&base, total as u64);
            cfg.read_ahead_chunks = 0;
            cfg.fsync_bitmap = true;
            let disk = LazyRangeDisk::open(cfg, fetcher.clone()).unwrap();
            let mut buf = vec![0u8; 4096];
            disk.read_at(0, &mut buf).unwrap();
            disk.read_at((5 * DEFAULT_CHUNK_SIZE) as u64, &mut buf).unwrap();
            assert_eq!(fetcher.call_count(), 2);
        }

        // Reopen: chunks 0 and 5 must be served with ZERO fetches!
        let bitmap_path;
        {
            let fetcher2 = Arc::new(MockFetcher::new(Arc::clone(&img)));
            let mut cfg = LazyRangeDiskConfig::from_base_path(&base, total as u64);
            cfg.read_ahead_chunks = 0;
            bitmap_path = cfg.bitmap_path.clone();
            let disk = LazyRangeDisk::open(cfg, fetcher2.clone()).unwrap();
            assert!(disk.is_chunk_present(0));
            assert!(disk.is_chunk_present(5));
            assert!(!disk.is_chunk_present(1));

            let mut buf = vec![0u8; 4096];
            disk.read_at(0, &mut buf).unwrap();
            assert_eq!(buf, img[0..4096]);
            disk.read_at((5 * DEFAULT_CHUNK_SIZE) as u64, &mut buf).unwrap();
            assert_eq!(buf, img[5 * DEFAULT_CHUNK_SIZE..5 * DEFAULT_CHUNK_SIZE + 4096]);
            assert_eq!(fetcher2.call_count(), 0);
        }

        // Corrupt bitmap checksum -> reopen must self-heal cleanly and refetch on demand.
        let mut raw_bm = fs::read(&bitmap_path).unwrap();
        raw_bm[30] ^= 0xAA;
        fs::write(&bitmap_path, &raw_bm).unwrap();

        let fetcher3 = Arc::new(MockFetcher::new(Arc::clone(&img)));
        let mut cfg = LazyRangeDiskConfig::from_base_path(&base, total as u64);
        cfg.read_ahead_chunks = 0;
        let disk = LazyRangeDisk::open(cfg, fetcher3.clone()).unwrap();
        assert_eq!(disk.present_chunks(), 0);
        let mut buf = vec![0u8; 4096];
        disk.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, img[0..4096]);
        assert_eq!(fetcher3.call_count(), 1);
    }

    #[test]
    fn sha256_manifest_rejects_corrupt_chunk_without_poisoning_cache() {
        let dir = tempfile::tempdir().unwrap();
        let total = 4 * DEFAULT_CHUNK_SIZE + 12_345;
        let img = Arc::new(make_synthetic_image(total));
        let manifest = ChunkManifest::from_bytes(&img, DEFAULT_CHUNK_SIZE).unwrap();

        // Also exercise JSON round-trip of ChunkManifest.
        let json = manifest.to_json_vec().unwrap();
        let manifest = Arc::new(ChunkManifest::from_json_slice(&json).unwrap());

        let fetcher = Arc::new(MockFetcher::new(Arc::clone(&img)));
        fetcher.set_corrupt_chunk(Some((2, DEFAULT_CHUNK_SIZE)));

        let mut cfg = LazyRangeDiskConfig::from_base_path(dir.path().join("sha"), total as u64);
        cfg.read_ahead_chunks = 0;
        cfg.manifest = Some(manifest);
        cfg.fsync_bitmap = false;
        let disk = LazyRangeDisk::open(cfg, fetcher.clone()).unwrap();

        let mut buf = vec![0u8; 4096];
        let err = disk
            .read_at((2 * DEFAULT_CHUNK_SIZE + 100) as u64, &mut buf)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!disk.is_chunk_present(2));
        assert_eq!(disk.stats().hash_failures, 1);

        // Fix corruption and verify retry succeeds cleanly.
        fetcher.set_corrupt_chunk(None);
        disk.read_at((2 * DEFAULT_CHUNK_SIZE + 100) as u64, &mut buf)
            .unwrap();
        assert_eq!(
            buf,
            img[2 * DEFAULT_CHUNK_SIZE + 100..2 * DEFAULT_CHUNK_SIZE + 100 + 4096]
        );
        assert!(disk.is_chunk_present(2));
    }

    #[test]
    fn bounded_disk_cache_evicts_lru_chunks_and_refetches_on_demand() {
        let dir = tempfile::tempdir().unwrap();
        let total = 6 * DEFAULT_CHUNK_SIZE;
        let img = Arc::new(make_synthetic_image(total));
        let fetcher = Arc::new(MockFetcher::new(Arc::clone(&img)));

        let mut cfg = LazyRangeDiskConfig::from_base_path(dir.path().join("lru"), total as u64);
        cfg.read_ahead_chunks = 0;
        cfg.max_cached_bytes = Some((3 * DEFAULT_CHUNK_SIZE) as u64);
        cfg.fsync_bitmap = false;
        let disk = LazyRangeDisk::open(cfg, fetcher.clone()).unwrap();

        let mut buf = vec![0u8; 1024];
        disk.read_at(0, &mut buf).unwrap(); // chunk 0
        disk.read_at(DEFAULT_CHUNK_SIZE as u64, &mut buf).unwrap(); // chunk 1
        disk.read_at((2 * DEFAULT_CHUNK_SIZE) as u64, &mut buf).unwrap(); // chunk 2
        // Re-touch chunk 0 so chunk 1 becomes the LRU victim.
        disk.read_at(64, &mut buf).unwrap();

        // Reading chunk 3 must evict chunk 1!
        disk.read_at((3 * DEFAULT_CHUNK_SIZE) as u64, &mut buf).unwrap();
        assert_eq!(disk.present_chunks(), 3);
        assert!(disk.is_chunk_present(0));
        assert!(!disk.is_chunk_present(1), "chunk 1 should be evicted as LRU");
        assert!(disk.is_chunk_present(2));
        assert!(disk.is_chunk_present(3));
        assert_eq!(disk.stats().evictions, 1);

        // Re-reading evicted chunk 1 refetches cleanly and returns exact bytes.
        disk.read_at((DEFAULT_CHUNK_SIZE + 7) as u64, &mut buf)
            .unwrap();
        assert_eq!(buf, img[DEFAULT_CHUNK_SIZE + 7..DEFAULT_CHUNK_SIZE + 7 + 1024]);
        assert!(disk.is_chunk_present(1));
        assert_eq!(disk.present_chunks(), 3);
    }

    #[test]
    fn block_device_read_streaming_and_read_only_enforcement() {
        let dir = tempfile::tempdir().unwrap();
        let total = 4 * DEFAULT_CHUNK_SIZE;
        let img = Arc::new(make_synthetic_image(total));
        let fetcher = Arc::new(MockFetcher::new(Arc::clone(&img)));

        let mut cfg = LazyRangeDiskConfig::from_base_path(dir.path().join("blk"), total as u64);
        cfg.read_ahead_chunks = 0;
        cfg.fsync_bitmap = false;
        let disk = LazyRangeDisk::open(cfg, fetcher).unwrap();

        assert_eq!(disk.size(), total as u64);
        assert!(disk.read_only());
        assert_eq!(disk.flags(), F_RO | F_ANY_CPU);
        assert!(disk.write_at(0, &[1, 2, 3]).is_err());
        assert!(disk.discard(0, 4096).is_err());
        assert!(disk.write_zeroes(0, 4096).is_err());
        assert!(disk.read_at(total as u64, &mut [0u8; 1]).is_err());

        // Stream 200 KiB across chunk 1 -> chunk 2 boundary.
        let off = (DEFAULT_CHUNK_SIZE + 5000) as u64;
        let len = 200 * 1024;
        let streamed = std::cell::RefCell::new(Vec::new());
        disk.read_streaming(
            off,
            len,
            &mut |slice| streamed.borrow_mut().extend_from_slice(slice),
            &mut |zeros| streamed.borrow_mut().extend(std::iter::repeat_n(0u8, zeros)),
        )
        .unwrap();
        assert_eq!(streamed.into_inner(), img[off as usize..off as usize + len]);
        disk.flush().unwrap();
    }

    #[test]
    fn http_range_fetcher_live_loopback_server() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let total = 5 * DEFAULT_CHUNK_SIZE + 4096;
        let img = Arc::new(make_synthetic_image(total));
        let manifest = Arc::new(ChunkManifest::from_bytes(&img, DEFAULT_CHUNK_SIZE).unwrap());
        let wire_bytes = Arc::new(AtomicU64::new(0));
        let req_count = Arc::new(AtomicU64::new(0));

        let (addr, server_handle) = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let img_srv = Arc::clone(&img);
            let wire_srv = Arc::clone(&wire_bytes);
            let req_srv = Arc::clone(&req_count);

            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let img_c = Arc::clone(&img_srv);
                    let wire_c = Arc::clone(&wire_srv);
                    let req_c = Arc::clone(&req_srv);
                    tokio::spawn(async move {
                        let mut req_buf = vec![0u8; 4096];
                        let Ok(n) = sock.read(&mut req_buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req_c.fetch_add(1, Ordering::Relaxed);
                        let req_str = String::from_utf8_lossy(&req_buf[..n]);
                        let first_line = req_str.lines().next().unwrap_or("");
                        let is_head = first_line.starts_with("HEAD ");
                        let range_line = req_str
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                            .and_then(|l| l.split_once(':'))
                            .map(|(_, v)| v.trim().to_string());

                        if is_head {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                                img_c.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            return;
                        }

                        if let Some(range) = range_line
                            && let Some(spec) = range.strip_prefix("bytes=")
                            && let Some((s, e)) = spec.split_once('-')
                            && let (Ok(start), Ok(end_inc)) = (s.parse::<usize>(), e.parse::<usize>())
                            && start <= end_inc
                            && end_inc < img_c.len()
                        {
                            let slice = &img_c[start..=end_inc];
                            wire_c.fetch_add(slice.len() as u64, Ordering::Relaxed);
                            let hdr = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end_inc}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                img_c.len(),
                                slice.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(slice).await;
                        } else {
                            let _ = sock
                                .write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    });
                }
            });
            (addr, handle)
        });

        let url = format!("http://{addr}/alpine.erofs");
        let http_fetcher = Arc::new(
            HttpRangeFetcher::new(HttpRangeFetcherConfig::new(url), rt.handle().clone()).unwrap(),
        );

        // Verify remote size discovery via Content-Range probe.
        assert_eq!(http_fetcher.probe_size().unwrap(), total as u64);

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = LazyRangeDiskConfig::from_base_path(dir.path().join("http"), total as u64);
        cfg.read_ahead_chunks = 1;
        cfg.manifest = Some(manifest);
        cfg.fsync_bitmap = false;
        let disk = LazyRangeDisk::open(cfg, http_fetcher).unwrap();

        // Read EROFS superblock (chunk 0 + 1-chunk read-ahead = chunk 0 & 1) and tail chunk 5.
        let mut sb = vec![0u8; 4096];
        disk.read_at(1024, &mut sb).unwrap();
        assert_eq!(sb, img[1024..1024 + 4096]);

        let mut tail = vec![0u8; 4096];
        let tail_off = (5 * DEFAULT_CHUNK_SIZE) as u64;
        disk.read_at(tail_off, &mut tail).unwrap();
        assert_eq!(tail, img[tail_off as usize..tail_off as usize + 4096]);

        // Only 2 chunks (256 KiB) + 4 KiB tail (+ 1 byte probe) crossed the wire, NOT the full image!
        let transferred = wire_bytes.load(Ordering::Relaxed);
        assert_eq!(transferred, 1 + 2 * DEFAULT_CHUNK_SIZE as u64 + 4096);
        assert!(transferred < total as u64 / 2);
        assert_eq!(req_count.load(Ordering::Relaxed), 3); // 1 probe + 2 range fetches

        server_handle.abort();
    }
}
