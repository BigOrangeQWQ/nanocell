//! Sparse VM memory & device snapshot capture, restore, and warm-boot snapshot cache
//! compatible with `unkernel`'s `wasm_snapshot_point` / `kw_resume` ABI.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasmtime::{Result, bail, format_err};

use crate::wasm_os::sync_util::{fill_random_best_effort, lock_or_recover};

pub(crate) const SNAPSHOT_PAGE_SIZE: usize = 4096;
pub(crate) const SNAPSHOT_CHUNK_SIZE: usize = 65_536;
const SNAPSHOT_FILE_MAGIC: &[u8; 8] = b"NCSNP01\0";
const SNAPSHOT_FORMAT_VERSION: u32 = 2;
const MAX_SNAPSHOT_HEADER_BYTES: usize = 64 * 1024;
const MAX_SNAPSHOT_CPUS: u32 = 64;
const MAX_SNAPSHOT_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SNAPSHOT_FINGERPRINT_BYTES: usize = 256;
const FNV1A_64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;
const MAX_IN_MEMORY_WARM_SNAPSHOTS: usize = 4;

/// Sparse in-memory VM snapshot captured at `unkernel`'s `wasm_snapshot_point`
/// consistent point and restorable via `kw_resume`.
pub(crate) struct VmSnapshot {
    pub fingerprint: String,
    pub cpus: u32,
    pub memory_bytes: usize,
    pub monotonic_ns: u64,
    pub vsock_guest_cid: u32,
    pub vsock_rx_max: u32,
    pub net_mac: Option<[u8; 6]>,
    pub shell_path: String,
    /// Non-zero 64 KiB guest memory chunks `(chunk_index, bytes)`.
    pub chunks: Vec<(u32, Box<[u8; SNAPSHOT_CHUNK_SIZE]>)>,
}

impl VmSnapshot {
    #[cfg(test)]
    pub(crate) fn active_bytes(&self) -> usize {
        self.chunks.len().saturating_mul(SNAPSHOT_CHUNK_SIZE)
    }
}

#[derive(Serialize, Deserialize)]
struct SnapshotFileHeader {
    version: u32,
    key_hash: String,
    fingerprint: String,
    cpus: u32,
    memory_bytes: usize,
    monotonic_ns: u64,
    vsock_guest_cid: u32,
    vsock_rx_max: u32,
    net_mac: Option<[u8; 6]>,
    shell_path: String,
    chunk_count: u32,
    chunks_checksum: u64,
}

#[inline]
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

fn compute_chunks_checksum(chunks: &[(u32, Box<[u8; SNAPSHOT_CHUNK_SIZE]>)]) -> u64 {
    let mut hash = FNV1A_64_OFFSET_BASIS;
    for (idx, chunk) in chunks {
        hash = fnv1a_update(hash, &idx.to_le_bytes());
        hash = fnv1a_update(hash, &chunk[..]);
    }
    hash
}

#[inline]
fn is_zero_chunk(buf: &[u8; SNAPSHOT_CHUNK_SIZE]) -> bool {
    let (words, rem) = buf.as_chunks::<8>();
    words.iter().all(|w| u64::from_ne_bytes(*w) == 0) && rem.iter().all(|&b| b == 0)
}

#[inline]
fn page_is_free(free_map: &[u8], free_bits: usize, page_idx: usize) -> bool {
    if page_idx >= free_bits {
        return false;
    }
    let byte_idx = page_idx >> 3;
    byte_idx < free_map.len() && (free_map[byte_idx] & (1u8 << (page_idx & 7))) != 0
}

/// Capture non-free, non-zero 64 KiB chunks from guest linear memory.
///
/// `free_map` / `free_bits` is the guest Linux buddy-allocator free-page bitmap passed to
/// `wasm_snapshot_point` (1 bit per 4 KiB page; set bit = free page). Chunks whose 16 pages
/// are all marked free are skipped without even reading guest memory.
pub(crate) fn capture_sparse_memory(
    memory_bytes: usize,
    free_map: Option<&[u8]>,
    free_bits: usize,
    mut read_chunk: impl FnMut(usize, &mut [u8; SNAPSHOT_CHUNK_SIZE]),
) -> Result<Vec<(u32, Box<[u8; SNAPSHOT_CHUNK_SIZE]>)>> {
    if memory_bytes == 0 || !memory_bytes.is_multiple_of(SNAPSHOT_CHUNK_SIZE) {
        bail!("snapshot memory size {memory_bytes} must be a non-zero multiple of 64 KiB");
    }
    let total_chunks = memory_bytes / SNAPSHOT_CHUNK_SIZE;
    let pages_per_chunk = SNAPSHOT_CHUNK_SIZE / SNAPSHOT_PAGE_SIZE; // 16
    let mut chunks = Vec::new();
    let mut scratch = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);

    let mut chunk_idx = 0usize;
    while chunk_idx < total_chunks {
        let base_page = chunk_idx * pages_per_chunk;
        let mut free_mask: u16 = 0;
        if let Some(bm) = free_map
            && free_bits > base_page
        {
            let byte_off = base_page >> 3;
            // Hierarchical u64-word fast skip: 64 consecutive free pages = 4 consecutive
            // 64 KiB chunks (256 KiB) skipped in one step without reading guest memory.
            if chunk_idx + 4 <= total_chunks
                && base_page + 64 <= free_bits
                && byte_off + 8 <= bm.len()
                && u64::from_le_bytes([
                    bm[byte_off],
                    bm[byte_off + 1],
                    bm[byte_off + 2],
                    bm[byte_off + 3],
                    bm[byte_off + 4],
                    bm[byte_off + 5],
                    bm[byte_off + 6],
                    bm[byte_off + 7],
                ]) == u64::MAX
            {
                chunk_idx += 4;
                continue;
            }
            // Fast path when all 16 bits lie inside `free_bits` and `bm` (16 pages = 2 bytes).
            if base_page + pages_per_chunk <= free_bits && byte_off + 2 <= bm.len() {
                free_mask = u16::from_le_bytes([bm[byte_off], bm[byte_off + 1]]);
            } else {
                for p in 0..pages_per_chunk {
                    if page_is_free(bm, free_bits, base_page + p) {
                        free_mask |= 1u16 << p;
                    }
                }
            }
            if free_mask == u16::MAX {
                chunk_idx += 1;
                continue;
            }
        }

        read_chunk(chunk_idx * SNAPSHOT_CHUNK_SIZE, &mut scratch);

        // Zero any individual free 4 KiB pages within a partially occupied chunk so
        // restored guest memory never retains stale free-page noise.
        if free_mask != 0 {
            for p in 0..pages_per_chunk {
                if (free_mask & (1u16 << p)) != 0 {
                    let off = p * SNAPSHOT_PAGE_SIZE;
                    scratch[off..off + SNAPSHOT_PAGE_SIZE].fill(0);
                }
            }
        }

        if !is_zero_chunk(&scratch) {
            let chunk_buf = std::mem::replace(&mut scratch, Box::new([0u8; SNAPSHOT_CHUNK_SIZE]));
            chunks.push((chunk_idx as u32, chunk_buf));
        }
        chunk_idx += 1;
    }

    Ok(chunks)
}

/// Compute a deterministic cache key for a VFS-independent warm-boot base snapshot.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_warm_snapshot_key(
    kernel_sha256: &str,
    cmdline: &str,
    distro_identity: Option<&str>,
    cpus: u32,
    memory_mib: u32,
    enable_network: bool,
    has_datadisk: bool,
    is_named_distro: bool,
) -> String {
    let mut h = Sha256::new();
    h.update(b"nanocell-warm-snap-v2\0");
    h.update(kernel_sha256.as_bytes());
    h.update(b"\0");
    h.update(cmdline.as_bytes());
    h.update(b"\0");
    h.update(distro_identity.unwrap_or("none").as_bytes());
    h.update(b"\0");
    h.update(cpus.to_le_bytes());
    h.update(memory_mib.to_le_bytes());
    h.update([u8::from(enable_network), u8::from(has_datadisk), u8::from(is_named_distro)]);
    let digest = h.finalize();
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[derive(Default)]
struct InMemorySnapshotCache {
    map: HashMap<(PathBuf, String), Arc<VmSnapshot>>,
    order: VecDeque<(PathBuf, String)>,
}

impl InMemorySnapshotCache {
    fn get(&self, cache_root: &Path, key: &str) -> Option<Arc<VmSnapshot>> {
        self.map
            .get(&(cache_root.to_path_buf(), key.to_string()))
            .cloned()
    }

    fn insert(&mut self, cache_root: &Path, key: String, snap: Arc<VmSnapshot>) {
        let entry_key = (cache_root.to_path_buf(), key);
        if self.map.insert(entry_key.clone(), snap).is_some() {
            return;
        }
        self.order.push_back(entry_key);
        while self.map.len() > MAX_IN_MEMORY_WARM_SNAPSHOTS {
            let Some(evict) = self.order.pop_front() else {
                break;
            };
            self.map.remove(&evict);
        }
    }
}

fn memory_snapshot_cache() -> &'static Mutex<InMemorySnapshotCache> {
    static CACHE: OnceLock<Mutex<InMemorySnapshotCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(InMemorySnapshotCache::default()))
}

fn snapshot_file_path(cache_root: &Path, key: &str) -> PathBuf {
    cache_root
        .join("snapshots")
        .join(format!("warm-boot-{key}.ncsnap"))
}

/// Look up a warm-boot base snapshot in process memory first, then on disk under `cache_root`.
pub(crate) fn load_warm_snapshot(cache_root: &Path, key: &str) -> Option<Arc<VmSnapshot>> {
    if let Some(hit) = lock_or_recover(memory_snapshot_cache()).get(cache_root, key) {
        return Some(hit);
    }
    let path = snapshot_file_path(cache_root, key);
    let snap = match read_snapshot_file(&path, key) {
        Ok(s) => Arc::new(s),
        Err(_) => return None,
    };
    lock_or_recover(memory_snapshot_cache()).insert(cache_root, key.to_string(), Arc::clone(&snap));
    Some(snap)
}

/// Store a warm-boot base snapshot in process memory and persist atomically and durably to disk.
///
/// Warm snapshots are atomic and durable best-effort performance caches: disk persistence
/// failures are ignored so VM startup always succeeds and falls back to cold boot if needed.
pub(crate) fn store_warm_snapshot(cache_root: &Path, key: &str, snap: Arc<VmSnapshot>) {
    lock_or_recover(memory_snapshot_cache()).insert(cache_root, key.to_string(), Arc::clone(&snap));
    let path = snapshot_file_path(cache_root, key);
    let _ = write_snapshot_file(&path, key, &snap);
}

/// Write a warm-boot snapshot file atomically and durably (temp file + `sync_all` + atomic
/// `rename` + best-effort Unix parent directory `sync_all`).
///
/// Warm snapshots are atomic and durable best-effort performance caches.
pub(crate) fn write_snapshot_file(path: &Path, key: &str, snap: &VmSnapshot) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let header = SnapshotFileHeader {
        version: SNAPSHOT_FORMAT_VERSION,
        key_hash: key.to_string(),
        fingerprint: snap.fingerprint.clone(),
        cpus: snap.cpus,
        memory_bytes: snap.memory_bytes,
        monotonic_ns: snap.monotonic_ns,
        vsock_guest_cid: snap.vsock_guest_cid,
        vsock_rx_max: snap.vsock_rx_max,
        net_mac: snap.net_mac,
        shell_path: snap.shell_path.clone(),
        chunk_count: u32::try_from(snap.chunks.len())
            .map_err(|_| format_err!("snapshot chunk count overflow"))?,
        chunks_checksum: compute_chunks_checksum(&snap.chunks),
    };
    let hdr_bytes = serde_json::to_vec(&header)?;
    let hdr_len = u32::try_from(hdr_bytes.len())
        .map_err(|_| format_err!("snapshot header too large"))?;

    let mut rand = [0u8; 6];
    fill_random_best_effort(&mut rand);
    let tmp_name = format!(
        ".tmp-snap-{}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        std::process::id(),
        rand[0],
        rand[1],
        rand[2],
        rand[3],
        rand[4],
        rand[5]
    );
    let tmp_path = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);

    let write_res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(SNAPSHOT_FILE_MAGIC)?;
        f.write_all(&hdr_len.to_le_bytes())?;
        f.write_all(&hdr_bytes)?;
        for (idx, chunk) in &snap.chunks {
            f.write_all(&idx.to_le_bytes())?;
            f.write_all(&chunk[..])?;
        }
        f.flush()?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

pub(crate) fn read_snapshot_file(path: &Path, expected_key: &str) -> Result<VmSnapshot> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let mut prefix = [0u8; 12];
    f.read_exact(&mut prefix)?;
    if &prefix[..8] != SNAPSHOT_FILE_MAGIC {
        bail!("invalid snapshot file magic");
    }
    let hdr_len = u32::from_le_bytes([prefix[8], prefix[9], prefix[10], prefix[11]]) as usize;
    if hdr_len == 0 || hdr_len > MAX_SNAPSHOT_HEADER_BYTES {
        bail!("invalid snapshot header length {hdr_len}");
    }
    let mut hdr_bytes = vec![0u8; hdr_len];
    f.read_exact(&mut hdr_bytes)?;
    let hdr: SnapshotFileHeader = serde_json::from_slice(&hdr_bytes)?;
    if hdr.version != SNAPSHOT_FORMAT_VERSION {
        bail!("unsupported snapshot format version {}", hdr.version);
    }
    if hdr.key_hash != expected_key {
        bail!("snapshot key mismatch");
    }
    if !(1..=MAX_SNAPSHOT_CPUS).contains(&hdr.cpus) {
        bail!("invalid snapshot CPU count {}", hdr.cpus);
    }
    if hdr.memory_bytes == 0
        || !hdr.memory_bytes.is_multiple_of(SNAPSHOT_CHUNK_SIZE)
        || (hdr.memory_bytes as u64) > MAX_SNAPSHOT_MEMORY_BYTES
    {
        bail!("invalid snapshot memory size {}", hdr.memory_bytes);
    }
    if hdr.fingerprint.len() > MAX_SNAPSHOT_FINGERPRINT_BYTES {
        bail!(
            "snapshot fingerprint too long ({} bytes)",
            hdr.fingerprint.len()
        );
    }
    let total_chunks = hdr.memory_bytes / SNAPSHOT_CHUNK_SIZE;
    let chunk_count = hdr.chunk_count as usize;
    if chunk_count > total_chunks {
        bail!("snapshot chunk count {chunk_count} exceeds total chunks {total_chunks}");
    }
    let expected_len = 12u64
        .checked_add(hdr_len as u64)
        .and_then(|n| n.checked_add((chunk_count as u64).checked_mul((4 + SNAPSHOT_CHUNK_SIZE) as u64)?))
        .ok_or_else(|| format_err!("snapshot file size overflow"))?;
    if file_len != expected_len {
        bail!("snapshot file truncated or trailing bytes (got {file_len}, expected {expected_len})");
    }

    let mut chunks = Vec::with_capacity(chunk_count);
    let mut idx_bytes = [0u8; 4];
    let mut prev_idx: Option<u32> = None;
    let mut checksum = FNV1A_64_OFFSET_BASIS;
    for _ in 0..chunk_count {
        f.read_exact(&mut idx_bytes)?;
        let idx = u32::from_le_bytes(idx_bytes);
        if idx as usize >= total_chunks {
            bail!("snapshot chunk index {idx} out of range ({total_chunks})");
        }
        if !prev_idx.is_none_or(|p| idx > p) {
            bail!("snapshot chunk index {idx} is duplicate or out of order");
        }
        prev_idx = Some(idx);
        let mut buf = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        f.read_exact(&mut buf[..])?;
        checksum = fnv1a_update(checksum, &idx_bytes);
        checksum = fnv1a_update(checksum, &buf[..]);
        chunks.push((idx, buf));
    }
    if checksum != hdr.chunks_checksum {
        bail!(
            "snapshot chunks checksum mismatch (got {checksum:#018x}, expected {:#018x})",
            hdr.chunks_checksum
        );
    }

    Ok(VmSnapshot {
        fingerprint: hdr.fingerprint,
        cpus: hdr.cpus,
        memory_bytes: hdr.memory_bytes,
        monotonic_ns: hdr.monotonic_ns,
        vsock_guest_cid: hdr.vsock_guest_cid,
        vsock_rx_max: hdr.vsock_rx_max,
        net_mac: hdr.net_mac,
        shell_path: hdr.shell_path,
        chunks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_capture_skips_free_bitmap_and_zero_chunks() {
        // 4 chunks = 256 KiB = 64 pages (8 bitmap bytes)
        let mut mem = vec![0u8; 4 * SNAPSHOT_CHUNK_SIZE];
        // Chunk 0: non-zero data in page 0 and page 1, but page 1 is marked free in bitmap
        mem[0] = 0xAB;
        mem[SNAPSHOT_PAGE_SIZE + 17] = 0xCD;
        // Chunk 1: all 16 pages marked free even though memory has stale bytes
        mem[SNAPSHOT_CHUNK_SIZE + 5] = 0xEF;
        // Chunk 2: all zeroes, not free -> skipped by zero check
        // Chunk 3: non-zero byte at end, not free -> kept
        mem[4 * SNAPSHOT_CHUNK_SIZE - 1] = 0x42;

        let mut free_map = [0u8; 8];
        // Mark page 1 free (chunk 0)
        free_map[0] = 1 << 1;
        // Mark all 16 pages of chunk 1 (pages 16..32 = bytes 2..4) free
        free_map[2] = 0xff;
        free_map[3] = 0xff;

        let mut chunks_read = 0usize;
        let captured = capture_sparse_memory(
            mem.len(),
            Some(&free_map),
            64,
            |off, dst| {
                chunks_read += 1;
                dst.copy_from_slice(&mem[off..off + SNAPSHOT_CHUNK_SIZE]);
            },
        )
        .unwrap();

        // Chunk 1 must be skipped completely without calling read_chunk!
        assert_eq!(chunks_read, 3);
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0].0, 0);
        assert_eq!(captured[0].1[0], 0xAB);
        // Free page 1 inside chunk 0 must be zeroed!
        assert_eq!(captured[0].1[SNAPSHOT_PAGE_SIZE + 17], 0);
        assert_eq!(captured[1].0, 3);
        assert_eq!(captured[1].1[SNAPSHOT_CHUNK_SIZE - 1], 0x42);
    }

    #[test]
    fn snapshot_file_round_trip_and_corruption_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snapshots").join("test.ncsnap");
        let mut chunk = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        chunk[0] = 0x11;
        chunk[1234] = 0x77;
        chunk[SNAPSHOT_CHUNK_SIZE - 1] = 0x99;

        let snap = VmSnapshot {
            fingerprint: "Linux version 7.0-unkernel".to_string(),
            cpus: 1,
            memory_bytes: 16 * SNAPSHOT_CHUNK_SIZE,
            monotonic_ns: 42_000_000,
            vsock_guest_cid: 3,
            vsock_rx_max: 65_536,
            net_mac: Some([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]),
            shell_path: "/bin/sh".to_string(),
            chunks: vec![(5, chunk)],
        };

        write_snapshot_file(&path, "key-abc", &snap).unwrap();
        let loaded = read_snapshot_file(&path, "key-abc").unwrap();
        assert_eq!(loaded.fingerprint, snap.fingerprint);
        assert_eq!(loaded.cpus, 1);
        assert_eq!(loaded.memory_bytes, snap.memory_bytes);
        assert_eq!(loaded.monotonic_ns, 42_000_000);
        assert_eq!(loaded.vsock_guest_cid, 3);
        assert_eq!(loaded.vsock_rx_max, 65_536);
        assert_eq!(loaded.net_mac, Some([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]));
        assert_eq!(loaded.chunks.len(), 1);
        assert_eq!(loaded.active_bytes(), SNAPSHOT_CHUNK_SIZE);
        assert_eq!(loaded.chunks[0].0, 5);
        assert_eq!(loaded.chunks[0].1[1234], 0x77);

        // Wrong key rejected
        assert!(read_snapshot_file(&path, "wrong-key").is_err());

        // Truncated file rejected
        let raw = fs::read(&path).unwrap();
        fs::write(&path, &raw[..raw.len() - 10]).unwrap();
        assert!(read_snapshot_file(&path, "key-abc").is_err());
    }

    fn make_test_snap(chunks: Vec<(u32, Box<[u8; SNAPSHOT_CHUNK_SIZE]>)>) -> VmSnapshot {
        VmSnapshot {
            fingerprint: "Linux version 7.0-unkernel".to_string(),
            cpus: 1,
            memory_bytes: 16 * SNAPSHOT_CHUNK_SIZE,
            monotonic_ns: 1_000,
            vsock_guest_cid: 3,
            vsock_rx_max: 65_536,
            net_mac: None,
            shell_path: "/bin/sh".to_string(),
            chunks,
        }
    }

    #[test]
    fn snapshot_file_rejects_duplicate_and_out_of_order_chunk_indices() {
        let dir = tempfile::tempdir().unwrap();

        let mut c1 = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        c1[0] = 1;
        let mut c2 = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        c2[0] = 2;

        // Duplicate chunk index (3, 3)
        let dup_path = dir.path().join("dup.ncsnap");
        let dup_snap = make_test_snap(vec![(3, c1.clone()), (3, c2.clone())]);
        write_snapshot_file(&dup_path, "k", &dup_snap).unwrap();
        let err = read_snapshot_file(&dup_path, "k").err().unwrap().to_string();
        assert!(err.contains("duplicate or out of order"), "unexpected err: {err}");

        // Out-of-order chunk index (5, 2)
        let ooo_path = dir.path().join("ooo.ncsnap");
        let ooo_snap = make_test_snap(vec![(5, c1), (2, c2)]);
        write_snapshot_file(&ooo_path, "k", &ooo_snap).unwrap();
        let err = read_snapshot_file(&ooo_path, "k").err().unwrap().to_string();
        assert!(err.contains("duplicate or out of order"), "unexpected err: {err}");
    }

    #[test]
    fn snapshot_file_rejects_corrupt_chunk_payload_checksum() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corrupt.ncsnap");
        let mut c = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        c[100] = 0x5A;
        let snap = make_test_snap(vec![(2, c)]);
        write_snapshot_file(&path, "k", &snap).unwrap();

        let mut raw = fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(&path, &raw).unwrap();

        let err = read_snapshot_file(&path, "k").err().unwrap().to_string();
        assert!(err.contains("checksum mismatch"), "unexpected err: {err}");
    }

    #[test]
    fn snapshot_file_rejects_invalid_header_bounds() {
        let dir = tempfile::tempdir().unwrap();

        // cpus == 0
        let p = dir.path().join("cpus0.ncsnap");
        let mut snap = make_test_snap(vec![]);
        snap.cpus = 0;
        write_snapshot_file(&p, "k", &snap).unwrap();
        assert!(read_snapshot_file(&p, "k").is_err());

        // cpus == 65 (> 64)
        let p = dir.path().join("cpus65.ncsnap");
        let mut snap = make_test_snap(vec![]);
        snap.cpus = 65;
        write_snapshot_file(&p, "k", &snap).unwrap();
        assert!(read_snapshot_file(&p, "k").is_err());

        // memory_bytes == 0
        let p = dir.path().join("mem0.ncsnap");
        let mut snap = make_test_snap(vec![]);
        snap.memory_bytes = 0;
        write_snapshot_file(&p, "k", &snap).unwrap();
        assert!(read_snapshot_file(&p, "k").is_err());

        // memory_bytes unaligned
        let p = dir.path().join("mem_unaligned.ncsnap");
        let mut snap = make_test_snap(vec![]);
        snap.memory_bytes = SNAPSHOT_CHUNK_SIZE + 1;
        write_snapshot_file(&p, "k", &snap).unwrap();
        assert!(read_snapshot_file(&p, "k").is_err());

        // memory_bytes > 4 GiB (write custom header directly on 64-bit)
        #[cfg(target_pointer_width = "64")]
        {
            let p = dir.path().join("mem_huge.ncsnap");
            let mut snap = make_test_snap(vec![]);
            snap.memory_bytes = (4usize << 30) + SNAPSHOT_CHUNK_SIZE;
            write_snapshot_file(&p, "k", &snap).unwrap();
            assert!(read_snapshot_file(&p, "k").is_err());
        }

        // fingerprint > 256 bytes
        let p = dir.path().join("fp_long.ncsnap");
        let mut snap = make_test_snap(vec![]);
        snap.fingerprint = "x".repeat(MAX_SNAPSHOT_FINGERPRINT_BYTES + 1);
        write_snapshot_file(&p, "k", &snap).unwrap();
        assert!(read_snapshot_file(&p, "k").is_err());
    }

    #[test]
    fn sparse_capture_hierarchical_u64_skips_four_free_chunks_without_reads() {
        // 6 chunks = 384 KiB = 96 pages (12 bitmap bytes)
        // Chunk 0: occupied
        // Chunks 1..5 (4 consecutive chunks = 64 consecutive pages = 8 bytes of 0xFF): all free
        // Chunk 5: occupied
        let mut mem = vec![0xAAu8; 6 * SNAPSHOT_CHUNK_SIZE];
        mem[0] = 0x11;
        mem[5 * SNAPSHOT_CHUNK_SIZE] = 0x55;

        let mut free_map = [0u8; 12];
        // Chunks 1..5 cover pages 16..80 -> bytes 2..10
        for b in &mut free_map[2..10] {
            *b = 0xFF;
        }

        let mut read_offsets = Vec::new();
        let captured = capture_sparse_memory(mem.len(), Some(&free_map), 96, |off, dst| {
            read_offsets.push(off);
            dst.copy_from_slice(&mem[off..off + SNAPSHOT_CHUNK_SIZE]);
        })
        .unwrap();

        // Only chunk 0 and chunk 5 should be read; chunks 1..5 skipped in a single u64 step.
        assert_eq!(read_offsets, vec![0, 5 * SNAPSHOT_CHUNK_SIZE]);
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0].0, 0);
        assert_eq!(captured[0].1[0], 0x11);
        assert_eq!(captured[1].0, 5);
        assert_eq!(captured[1].1[0], 0x55);
    }
}
