//! Sparse VM memory & device snapshot capture, restore, and warm-boot snapshot cache
//! compatible with `unkernel`'s `wasm_snapshot_point` / `kw_resume` ABI.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    layer_meta: Option<SnapshotLayerMeta>,
}

/// Deterministic cache key for layered read-only distro base snapshots (`alpine.erofs`,
/// `debian.erofs`, or initramfs-only `busybox`).
///
/// Keyed strictly over `(kernel_bundle_sha256, distro_erofs_digest, distro_name, mem_mib,
/// cpus, hw_mmu_enabled)` so changing either the kernel bundle OR the `.erofs` image digest
/// (or VM topology / HW-MMU mode) immediately invalidates stale snapshots.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct DistroSnapshotKey {
    /// SHA-256 hex digest of `unkernel.wasm`.
    pub kernel_bundle_sha256: String,
    /// Verified SHA-256 hex digest or stable fingerprint of the read-only `.erofs` distro image
    /// (e.g. `alpine.erofs`, `debian.erofs`), or `"initramfs-only"` for BusyBox.
    pub distro_erofs_digest: String,
    /// Normalized distro identifier (`"debian"`, `"alpine"`, `"busybox"`, etc.).
    pub distro_name: String,
    /// Guest linear memory size in MiB.
    pub mem_mib: u32,
    /// Guest vCPU count.
    pub cpus: u32,
    /// Whether `CAP_HW_MMU` (4 GiB `memory 1` guest VA aperture) was enabled.
    pub hw_mmu_enabled: bool,
}

#[allow(dead_code)]
impl DistroSnapshotKey {
    pub(crate) fn new(
        kernel_bundle_sha256: impl Into<String>,
        distro_erofs_digest: impl Into<String>,
        distro_name: impl Into<String>,
        mem_mib: u32,
        cpus: u32,
        hw_mmu_enabled: bool,
    ) -> Self {
        Self {
            kernel_bundle_sha256: kernel_bundle_sha256.into().trim().to_ascii_lowercase(),
            distro_erofs_digest: distro_erofs_digest.into().trim().to_ascii_lowercase(),
            distro_name: distro_name.into().trim().to_ascii_lowercase(),
            mem_mib,
            cpus,
            hw_mmu_enabled,
        }
    }

    /// Compute a stable 32-hex-char SHA-256 cache key isolating layered distro snapshots.
    pub(crate) fn cache_key(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"nanocell-layered-distro-snap-v1\0");
        h.update(self.kernel_bundle_sha256.as_bytes());
        h.update(b"\0");
        h.update(self.distro_erofs_digest.as_bytes());
        h.update(b"\0");
        h.update(self.distro_name.as_bytes());
        h.update(b"\0");
        h.update(self.mem_mib.to_le_bytes());
        h.update(self.cpus.to_le_bytes());
        h.update([u8::from(self.hw_mmu_enabled)]);
        let digest = h.finalize();
        let mut hex = String::with_capacity(32);
        for b in &digest[..16] {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    /// Resolve a stable `.erofs` digest/fingerprint for a distro image file:
    /// prefers a verified 64-char SHA-256 digest when provided; otherwise computes a
    /// content-verified SHA-256 fingerprint over the file so any image change invalidates
    /// cached distro snapshots.
    pub(crate) fn erofs_digest_or_fingerprint(
        erofs_path: &Path,
        verified_sha256: Option<&str>,
    ) -> Result<String> {
        if let Some(sha) = verified_sha256 {
            let trimmed = sha.trim();
            if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(trimmed.to_ascii_lowercase());
            }
        }
        let mut file = File::open(erofs_path)?;
        let len = file.metadata()?.len();
        let mut hasher = Sha256::new();
        hasher.update(b"erofs-fp-v1\0");
        hasher.update(len.to_le_bytes());
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(hex)
    }
}

/// Clean post-restore mount-sync contract ensuring mutable persistent disks (`SqliteCowDisk`
/// / ext4 writable overlay upper layer) are NEVER frozen inside a read-only distro base snapshot.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MountSyncContract {
    /// Snapshot captured after read-only distro `.erofs` rootfs boot and pre-data-mount
    /// readiness, with the user's mutable `SqliteCowDisk` detached/excluded. On CoW restore,
    /// the host attaches the fresh session `SqliteCowDisk` and guest init mounts + syncs the
    /// writable upper layer after `kw_resume`.
    AttachMutableDiskPostRestore,
    /// Initramfs-only BusyBox snapshot (no `.erofs` lower layer or mutable data disk).
    InitramfsOnly,
}

/// Layering & data-safety metadata persisted in the `.ncsnap` header of distro base snapshots.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SnapshotLayerMeta {
    pub key: DistroSnapshotKey,
    /// Hard safety invariant: MUST be `true` so user mutable persistent data (`SqliteCowDisk`)
    /// is never captured in frozen guest page cache or dirty block buffers.
    pub mutable_data_disk_excluded: bool,
    /// Explicit post-restore mount-sync contract between host block layer and guest init.
    pub mount_sync_contract: MountSyncContract,
    /// True when the read-only distro `.erofs` rootfs was mounted read-only prior to capture.
    pub distro_ro_mounted: bool,
    /// Guest init checkpoint phase recorded at capture (e.g. `"distro-ro-ready"`).
    pub capture_phase: String,
}

#[allow(dead_code)]
impl SnapshotLayerMeta {
    /// Construct validated metadata for a read-only distro base snapshot (`alpine.erofs`,
    /// `debian.erofs`) with `mutable_data_disk_excluded = true` and the post-restore
    /// mutable-disk attach/mount-sync contract.
    pub(crate) fn for_readonly_distro(key: DistroSnapshotKey) -> Self {
        Self {
            key,
            mutable_data_disk_excluded: true,
            mount_sync_contract: MountSyncContract::AttachMutableDiskPostRestore,
            distro_ro_mounted: true,
            capture_phase: "distro-ro-ready".to_string(),
        }
    }

    /// Construct metadata for an initramfs-only BusyBox base snapshot.
    pub(crate) fn for_initramfs_only(key: DistroSnapshotKey) -> Self {
        Self {
            key,
            mutable_data_disk_excluded: true,
            mount_sync_contract: MountSyncContract::InitramfsOnly,
            distro_ro_mounted: false,
            capture_phase: "initramfs-ready".to_string(),
        }
    }

    /// Enforce layering safety invariants and strict key/digest match against `expected`.
    pub(crate) fn validate_for_key(&self, expected: &DistroSnapshotKey) -> Result<()> {
        if !self.mutable_data_disk_excluded {
            bail!(
                "refusing layered distro snapshot without mutable_data_disk_excluded = true (user persistent data must never be frozen)"
            );
        }
        if self.key.kernel_bundle_sha256.is_empty() || self.key.distro_erofs_digest.is_empty() {
            bail!("layered distro snapshot metadata missing kernel or distro digest");
        }
        if self.key.kernel_bundle_sha256 != expected.kernel_bundle_sha256 {
            bail!(
                "layered distro snapshot kernel SHA-256 mismatch (got {}, expected {})",
                self.key.kernel_bundle_sha256,
                expected.kernel_bundle_sha256
            );
        }
        if self.key.distro_erofs_digest != expected.distro_erofs_digest {
            bail!(
                "layered distro snapshot .erofs digest mismatch (got {}, expected {})",
                self.key.distro_erofs_digest,
                expected.distro_erofs_digest
            );
        }
        if self.key != *expected {
            bail!(
                "layered distro snapshot key mismatch (distro={}/{}, mem={}MiB/{}MiB, cpus={}/{}, hw_mmu={}/{})",
                self.key.distro_name,
                expected.distro_name,
                self.key.mem_mib,
                expected.mem_mib,
                self.key.cpus,
                expected.cpus,
                self.key.hw_mmu_enabled,
                expected.hw_mmu_enabled
            );
        }
        if self.distro_ro_mounted
            && self.mount_sync_contract != MountSyncContract::AttachMutableDiskPostRestore
        {
            bail!(
                "read-only distro snapshot must declare AttachMutableDiskPostRestore mount-sync contract"
            );
        }
        Ok(())
    }
}

/// Layered distro base snapshot combining sparse memory/device state with verified layering metadata.
#[allow(dead_code)]
pub(crate) struct LayeredVmSnapshot {
    pub snapshot: VmSnapshot,
    pub layer_meta: SnapshotLayerMeta,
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

/// Path to the sparse raw guest-memory image sidecar used for `< 5 ms` OS CoW
/// (`MAP_PRIVATE` / `FILE_MAP_COPY`) instant restore.
#[allow(dead_code)]
pub(crate) fn cow_raw_path(cache_root: &Path, key: &str) -> PathBuf {
    cache_root
        .join("snapshots")
        .join(format!("warm-boot-{key}.raw"))
}

/// Path to a layered read-only distro snapshot metadata + sparse chunks archive (`.ncsnap`).
#[allow(dead_code)]
pub(crate) fn distro_snapshot_path(cache_root: &Path, key: &DistroSnapshotKey) -> PathBuf {
    let hash = key.cache_key();
    cache_root
        .join("snapshots")
        .join(format!("distro-{hash}.ncsnap"))
}

/// Path to the sparse CoW raw memory sidecar (`.ncsnap.raw`) paired with a layered distro
/// snapshot for zero-copy `MAP_PRIVATE | MAP_FIXED` multi-VM instant restore.
#[allow(dead_code)]
pub(crate) fn distro_cow_raw_path(cache_root: &Path, key: &DistroSnapshotKey) -> PathBuf {
    let hash = key.cache_key();
    cache_root
        .join("snapshots")
        .join(format!("distro-{hash}.ncsnap.raw"))
}

/// Atomically publish a content-addressed immutable snapshot file (`tmp_path -> dest`).
/// On Windows, renaming over an existing mapped/open file returns `PermissionDenied` or
/// `AlreadyExists`; because the destination is content-addressed and immutable, clean up
/// `tmp_path` and succeed when `dest` already exists.
fn publish_immutable_file(tmp_path: &Path, dest: &Path) -> Result<()> {
    match fs::rename(tmp_path, dest) {
        Ok(()) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
            ) && dest.exists() =>
        {
            let _ = fs::remove_file(tmp_path);
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    }
    #[cfg(unix)]
    {
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Materialize a sparse raw memory file (`memory_bytes` logical length, zero chunks left as
/// filesystem holes) atomically and durably so Unix hosts can restore guest memory in ~0.1 ms
/// via `mmap(MAP_PRIVATE | MAP_FIXED)` without copying or touching clean pages.
pub(crate) fn write_cow_raw_image(raw_path: &Path, snap: &VmSnapshot) -> Result<()> {
    if snap.memory_bytes == 0 || !snap.memory_bytes.is_multiple_of(SNAPSHOT_CHUNK_SIZE) {
        bail!("invalid snapshot memory size {}", snap.memory_bytes);
    }
    if let Some(parent) = raw_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut rand = [0u8; 6];
    fill_random_best_effort(&mut rand);
    let tmp_name = format!(
        ".tmp-raw-{}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        std::process::id(),
        rand[0],
        rand[1],
        rand[2],
        rand[3],
        rand[4],
        rand[5]
    );
    let tmp_path = raw_path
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
        // Set full logical length first so trailing zero chunks stay sparse holes.
        f.set_len(snap.memory_bytes as u64)?;
        let mut cur_pos: u64 = 0;
        for (idx, chunk) in &snap.chunks {
            let off = (*idx as u64)
                .checked_mul(SNAPSHOT_CHUNK_SIZE as u64)
                .ok_or_else(|| format_err!("snapshot chunk offset overflow"))?;
            if off + (SNAPSHOT_CHUNK_SIZE as u64) > snap.memory_bytes as u64 {
                bail!("snapshot chunk {idx} out of memory bounds");
            }
            if off != cur_pos {
                f.seek(SeekFrom::Start(off))?;
            }
            f.write_all(&chunk[..])?;
            cur_pos = off + SNAPSHOT_CHUNK_SIZE as u64;
        }
        f.sync_all()?;
        drop(f);
        publish_immutable_file(&tmp_path, raw_path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Overlay a sparse raw snapshot image onto `[dst_ptr, dst_ptr + memory_bytes)` via
/// `mmap(MAP_PRIVATE | MAP_FIXED)` for `< 0.15 ms` zero-copy OS CoW restore on Unix.
///
/// # Safety
/// - `dst_ptr` must be the base of an existing valid, page-aligned Wasm linear memory
///   mapping of at least `memory_bytes` bytes (e.g. `SharedMemory::data().as_ptr()` right
///   after `SharedMemory::new` and before any other thread accesses the memory).
/// - No other thread may concurrently read or write `[dst_ptr, dst_ptr + memory_bytes)`.
#[cfg(unix)]
pub(crate) unsafe fn map_cow_snapshot_into_memory(
    raw_path: &Path,
    dst_ptr: *mut u8,
    memory_bytes: usize,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;

    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        bail!("failed to query host page size for CoW snapshot mmap");
    }
    let page = page_size as usize;
    if dst_ptr.is_null()
        || !(dst_ptr as usize).is_multiple_of(page)
        || memory_bytes == 0
        || !memory_bytes.is_multiple_of(page)
    {
        bail!(
            "CoW snapshot mmap requires non-null page-aligned target (ptr={dst_ptr:p}, len={memory_bytes}, page={page})"
        );
    }

    let file = File::open(raw_path)?;
    let meta_len = file.metadata()?.len();
    if meta_len != memory_bytes as u64 {
        bail!(
            "CoW snapshot raw image size mismatch (file={meta_len}, expected={memory_bytes})"
        );
    }

    let mapped = unsafe {
        libc::mmap(
            dst_ptr as *mut libc::c_void,
            memory_bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            file.as_raw_fd(),
            0,
        )
    };
    if mapped == libc::MAP_FAILED || mapped != dst_ptr as *mut libc::c_void {
        return Err(format_err!(
            "mmap(MAP_PRIVATE|MAP_FIXED) failed for CoW snapshot: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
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
    // Lazily materialize sparse CoW `.raw` sidecar if absent so subsequent boots can mmap it.
    let raw = cow_raw_path(cache_root, key);
    if !raw.exists() {
        let _ = write_cow_raw_image(&raw, &snap);
    }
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
    let raw = cow_raw_path(cache_root, key);
    let _ = write_cow_raw_image(&raw, &snap);
}

/// Write a warm-boot snapshot file atomically and durably (temp file + `sync_all` + atomic
/// `rename` + best-effort Unix parent directory `sync_all`).
///
/// Warm snapshots are atomic and durable best-effort performance caches.
pub(crate) fn write_snapshot_file(path: &Path, key: &str, snap: &VmSnapshot) -> Result<()> {
    write_snapshot_file_with_meta(path, key, snap, None)
}

fn write_snapshot_file_with_meta(
    path: &Path,
    key: &str,
    snap: &VmSnapshot,
    layer_meta: Option<SnapshotLayerMeta>,
) -> Result<()> {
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
        layer_meta,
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
        let file = opts.open(&tmp_path)?;
        let mut f = BufWriter::with_capacity(256 * 1024, file);
        f.write_all(SNAPSHOT_FILE_MAGIC)?;
        f.write_all(&hdr_len.to_le_bytes())?;
        f.write_all(&hdr_bytes)?;
        for (idx, chunk) in &snap.chunks {
            f.write_all(&idx.to_le_bytes())?;
            f.write_all(&chunk[..])?;
        }
        f.flush()?;
        let file = f.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        drop(file);
        publish_immutable_file(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

pub(crate) fn read_snapshot_file(path: &Path, expected_key: &str) -> Result<VmSnapshot> {
    read_snapshot_file_with_meta(path, expected_key).map(|(snap, _)| snap)
}

fn read_snapshot_file_with_meta(
    path: &Path,
    expected_key: &str,
) -> Result<(VmSnapshot, Option<SnapshotLayerMeta>)> {
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut f = BufReader::with_capacity(256 * 1024, file);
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

    Ok((
        VmSnapshot {
            fingerprint: hdr.fingerprint,
            cpus: hdr.cpus,
            memory_bytes: hdr.memory_bytes,
            monotonic_ns: hdr.monotonic_ns,
            vsock_guest_cid: hdr.vsock_guest_cid,
            vsock_rx_max: hdr.vsock_rx_max,
            net_mac: hdr.net_mac,
            shell_path: hdr.shell_path,
            chunks,
        },
        hdr.layer_meta,
    ))
}

/// Atomically persist a layered read-only distro base snapshot (`.ncsnap` + sparse `.ncsnap.raw`)
/// after enforcing `mutable_data_disk_excluded = true` and topology consistency.
#[allow(dead_code)]
pub(crate) fn write_layered_distro_snapshot(
    cache_root: &Path,
    meta: &SnapshotLayerMeta,
    snap: &VmSnapshot,
) -> Result<(PathBuf, PathBuf)> {
    meta.validate_for_key(&meta.key)?;
    if snap.cpus != meta.key.cpus {
        bail!(
            "layered distro snapshot CPU count mismatch (snap={}, meta={})",
            snap.cpus,
            meta.key.cpus
        );
    }
    let expected_mem = usize::try_from(meta.key.mem_mib)
        .ok()
        .and_then(|m| m.checked_mul(1024 * 1024))
        .ok_or_else(|| format_err!("invalid layered distro snapshot mem_mib {}", meta.key.mem_mib))?;
    if expected_mem == 0 || snap.memory_bytes != expected_mem {
        bail!(
            "layered distro snapshot memory_bytes mismatch (snap={}, expected={} for {} MiB)",
            snap.memory_bytes,
            expected_mem,
            meta.key.mem_mib
        );
    }

    let key_hash = meta.key.cache_key();
    let snap_path = distro_snapshot_path(cache_root, &meta.key);
    let raw_path = distro_cow_raw_path(cache_root, &meta.key);
    write_snapshot_file_with_meta(&snap_path, &key_hash, snap, Some(meta.clone()))?;
    write_cow_raw_image(&raw_path, snap)?;
    Ok((snap_path, raw_path))
}

/// Read and strictly validate a layered read-only distro base snapshot against `expected_key`,
/// rejecting any kernel bundle or `.erofs` digest mismatch or missing `mutable_data_disk_excluded`
/// safety flag. Lazily materializes `.ncsnap.raw` if absent so callers can CoW-restore immediately.
#[allow(dead_code)]
pub(crate) fn read_layered_distro_snapshot(
    cache_root: &Path,
    expected_key: &DistroSnapshotKey,
) -> Result<LayeredVmSnapshot> {
    let key_hash = expected_key.cache_key();
    let snap_path = distro_snapshot_path(cache_root, expected_key);
    let (snapshot, layer_meta) = read_snapshot_file_with_meta(&snap_path, &key_hash)?;
    let layer_meta = layer_meta
        .ok_or_else(|| format_err!("layered distro snapshot missing SnapshotLayerMeta header"))?;
    layer_meta.validate_for_key(expected_key)?;

    let raw_path = distro_cow_raw_path(cache_root, expected_key);
    if !raw_path.exists() {
        let _ = write_cow_raw_image(&raw_path, &snapshot);
    }
    Ok(LayeredVmSnapshot {
        snapshot,
        layer_meta,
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

    #[cfg(unix)]
    #[test]
    fn cow_raw_image_maps_privately_and_isolates_writes_from_backing_file() {
        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("snapshots").join("cow-test.raw");
        let mut c0 = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        c0[0] = 0xAA;
        c0[4096] = 0xBB;
        let mut c3 = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        c3[SNAPSHOT_CHUNK_SIZE - 1] = 0xCC;

        let snap = VmSnapshot {
            fingerprint: "test".to_string(),
            cpus: 1,
            memory_bytes: 4 * SNAPSHOT_CHUNK_SIZE,
            monotonic_ns: 0,
            vsock_guest_cid: 3,
            vsock_rx_max: 65_536,
            net_mac: None,
            shell_path: "/bin/sh".to_string(),
            chunks: vec![(0, c0), (3, c3)],
        };

        write_cow_raw_image(&raw_path, &snap).unwrap();
        assert_eq!(fs::metadata(&raw_path).unwrap().len(), snap.memory_bytes as u64);

        // Allocate an anonymous region standing in for Wasmtime SharedMemory::data()
        // and overlay it with the sparse CoW raw snapshot.
        let len = snap.memory_bytes;
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        unsafe {
            map_cow_snapshot_into_memory(&raw_path, base as *mut u8, len).unwrap();
            let view = std::slice::from_raw_parts_mut(base as *mut u8, len);
            assert_eq!(view[0], 0xAA);
            assert_eq!(view[4096], 0xBB);
            // Sparse holes (chunks 1 & 2) must read as zero.
            assert_eq!(view[SNAPSHOT_CHUNK_SIZE + 123], 0);
            assert_eq!(view[2 * SNAPSHOT_CHUNK_SIZE + 7], 0);
            assert_eq!(view[len - 1], 0xCC);
            // Mutate mapped memory privately — backing file must remain unmodified!
            view[0] = 0x11;
            view[SNAPSHOT_CHUNK_SIZE + 123] = 0x22;
            assert_eq!(libc::munmap(base, len), 0);
        }

        let on_disk = fs::read(&raw_path).unwrap();
        assert_eq!(on_disk[0], 0xAA, "MAP_PRIVATE write must not touch backing raw file");
        assert_eq!(on_disk[SNAPSHOT_CHUNK_SIZE + 123], 0);
        assert_eq!(on_disk[len - 1], 0xCC);
    }

    #[test]
    fn layered_distro_snapshot_key_isolation_and_digest_invalidation() {
        let kernel_v1 = "a".repeat(64);
        let kernel_v2 = "b".repeat(64);
        let debian_v1 = "1".repeat(64);
        let debian_v2 = "2".repeat(64);
        let alpine_v1 = "3".repeat(64);

        let base = DistroSnapshotKey::new(&kernel_v1, &debian_v1, "debian", 256, 1, true);
        let same_case_norm = DistroSnapshotKey::new(
            kernel_v1.to_ascii_uppercase(),
            debian_v1.to_ascii_uppercase(),
            "DEBIAN",
            256,
            1,
            true,
        );
        assert_eq!(base.cache_key(), same_case_norm.cache_key());

        // Changing ANY tuple dimension produces a strictly distinct cache key:
        let diff_kernel = DistroSnapshotKey::new(&kernel_v2, &debian_v1, "debian", 256, 1, true);
        let diff_erofs = DistroSnapshotKey::new(&kernel_v1, &debian_v2, "debian", 256, 1, true);
        let diff_distro = DistroSnapshotKey::new(&kernel_v1, &alpine_v1, "alpine", 256, 1, true);
        let diff_mem = DistroSnapshotKey::new(&kernel_v1, &debian_v1, "debian", 512, 1, true);
        let diff_cpus = DistroSnapshotKey::new(&kernel_v1, &debian_v1, "debian", 256, 2, true);
        let diff_hw_mmu = DistroSnapshotKey::new(&kernel_v1, &debian_v1, "debian", 256, 1, false);

        let keys = [
            base.cache_key(),
            diff_kernel.cache_key(),
            diff_erofs.cache_key(),
            diff_distro.cache_key(),
            diff_mem.cache_key(),
            diff_cpus.cache_key(),
            diff_hw_mmu.cache_key(),
        ];
        let unique: std::collections::HashSet<&String> = keys.iter().collect();
        assert_eq!(
            unique.len(),
            keys.len(),
            "every DistroSnapshotKey dimension must yield a distinct cache key"
        );

        // File fingerprint invalidation when .erofs bytes change on disk.
        let dir = tempfile::tempdir().unwrap();
        let erofs = dir.path().join("debian.erofs");
        fs::write(&erofs, b"erofs-image-v1-payload").unwrap();
        let fp1 = DistroSnapshotKey::erofs_digest_or_fingerprint(&erofs, None).unwrap();
        fs::write(&erofs, b"erofs-image-v2-payload").unwrap();
        let fp2 = DistroSnapshotKey::erofs_digest_or_fingerprint(&erofs, None).unwrap();
        assert_ne!(fp1, fp2);
        assert_eq!(
            DistroSnapshotKey::erofs_digest_or_fingerprint(&erofs, Some(&debian_v1)).unwrap(),
            debian_v1
        );
    }

    #[test]
    fn layered_distro_snapshot_roundtrip_safety_contract_and_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        let kernel_v1 = "a".repeat(64);
        let kernel_v2 = "b".repeat(64);
        let debian_v1 = "c".repeat(64);
        let debian_v2 = "d".repeat(64);

        let key = DistroSnapshotKey::new(&kernel_v1, &debian_v1, "debian", 1, 1, true);
        let meta = SnapshotLayerMeta::for_readonly_distro(key.clone());
        assert!(meta.mutable_data_disk_excluded);
        assert_eq!(
            meta.mount_sync_contract,
            MountSyncContract::AttachMutableDiskPostRestore
        );

        let mut c0 = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        c0[0] = 0xDE;
        c0[1024] = 0xAD;
        let mut c15 = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        c15[SNAPSHOT_CHUNK_SIZE - 1] = 0xEF;

        // 1 MiB = 16 * 64 KiB chunks.
        let snap = VmSnapshot {
            fingerprint: "Linux version 7.4-unkernel-debian".to_string(),
            cpus: 1,
            memory_bytes: 16 * SNAPSHOT_CHUNK_SIZE,
            monotonic_ns: 248_000_000,
            vsock_guest_cid: 3,
            vsock_rx_max: 65_536,
            net_mac: Some([0x52, 0x54, 0x00, 0xde, 0xbe, 0x01]),
            shell_path: "/bin/bash".to_string(),
            chunks: vec![(0, c0), (15, c15)],
        };

        // Safety contract: refusing to write a layered snapshot if mutable data disk wasn't excluded.
        let mut unsafe_meta = meta.clone();
        unsafe_meta.mutable_data_disk_excluded = false;
        assert!(write_layered_distro_snapshot(dir.path(), &unsafe_meta, &snap).is_err());

        // Write valid `.ncsnap` + `.ncsnap.raw` pair and roundtrip.
        let (snap_path, raw_path) =
            write_layered_distro_snapshot(dir.path(), &meta, &snap).unwrap();
        assert!(snap_path.is_file());
        assert!(raw_path.is_file());
        assert!(raw_path.to_string_lossy().ends_with(".ncsnap.raw"));
        assert_eq!(fs::metadata(&raw_path).unwrap().len(), snap.memory_bytes as u64);

        let loaded = read_layered_distro_snapshot(dir.path(), &key).unwrap();
        assert_eq!(loaded.layer_meta, meta);
        assert_eq!(loaded.snapshot.shell_path, "/bin/bash");
        assert_eq!(loaded.snapshot.chunks.len(), 2);
        assert_eq!(loaded.snapshot.chunks[0].1[0], 0xDE);
        assert_eq!(loaded.snapshot.chunks[1].1[SNAPSHOT_CHUNK_SIZE - 1], 0xEF);

        // Strict invalidation: kernel digest change -> miss/error.
        let key_new_kernel = DistroSnapshotKey::new(&kernel_v2, &debian_v1, "debian", 1, 1, true);
        assert!(read_layered_distro_snapshot(dir.path(), &key_new_kernel).is_err());

        // Strict invalidation: .erofs digest change -> miss/error.
        let key_new_erofs = DistroSnapshotKey::new(&kernel_v1, &debian_v2, "debian", 1, 1, true);
        assert!(read_layered_distro_snapshot(dir.path(), &key_new_erofs).is_err());

        // Strict invalidation: even if an attacker copies the old `.ncsnap` file to the new
        // key's path, header validation rejects the mismatched key_hash / kernel / .erofs digest!
        let forged_path = distro_snapshot_path(dir.path(), &key_new_erofs);
        fs::copy(&snap_path, &forged_path).unwrap();
        assert!(read_layered_distro_snapshot(dir.path(), &key_new_erofs).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn layered_distro_sparse_cow_raw_restores_multiple_isolated_vms() {
        let dir = tempfile::tempdir().unwrap();
        let key = DistroSnapshotKey::new("1".repeat(64), "2".repeat(64), "alpine", 1, 1, true);
        let meta = SnapshotLayerMeta::for_readonly_distro(key.clone());

        let mut c0 = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        c0[0] = 0xA1;
        c0[8192] = 0xB2;
        let mut c7 = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
        c7[4096] = 0xC3;

        let mem_bytes = 16 * SNAPSHOT_CHUNK_SIZE; // 1 MiB
        let snap = VmSnapshot {
            fingerprint: "Linux version 7.4-unkernel-alpine".to_string(),
            cpus: 1,
            memory_bytes: mem_bytes,
            monotonic_ns: 95_000_000,
            vsock_guest_cid: 3,
            vsock_rx_max: 65_536,
            net_mac: None,
            shell_path: "/bin/sh".to_string(),
            chunks: vec![(0, c0), (7, c7)],
        };

        let (_snap_path, raw_path) =
            write_layered_distro_snapshot(dir.path(), &meta, &snap).unwrap();

        // Map the same `.ncsnap.raw` into TWO independent VM linear memory regions simultaneously
        // via `MAP_PRIVATE | MAP_FIXED` and verify full CoW isolation across VM A, VM B, and disk.
        let alloc_anon = || unsafe {
            let p = libc::mmap(
                std::ptr::null_mut(),
                mem_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(p, libc::MAP_FAILED);
            p as *mut u8
        };
        let vm_a = alloc_anon();
        let vm_b = alloc_anon();

        unsafe {
            map_cow_snapshot_into_memory(&raw_path, vm_a, mem_bytes).unwrap();
            map_cow_snapshot_into_memory(&raw_path, vm_b, mem_bytes).unwrap();

            let slice_a = std::slice::from_raw_parts_mut(vm_a, mem_bytes);
            let slice_b = std::slice::from_raw_parts_mut(vm_b, mem_bytes);

            // Both VMs see identical initial distro state and zero-filled sparse holes.
            assert_eq!(slice_a[0], 0xA1);
            assert_eq!(slice_b[0], 0xA1);
            assert_eq!(slice_a[7 * SNAPSHOT_CHUNK_SIZE + 4096], 0xC3);
            assert_eq!(slice_b[7 * SNAPSHOT_CHUNK_SIZE + 4096], 0xC3);
            assert_eq!(slice_a[3 * SNAPSHOT_CHUNK_SIZE + 17], 0);
            assert_eq!(slice_b[3 * SNAPSHOT_CHUNK_SIZE + 17], 0);

            // Mutate VM A and VM B independently — zero cross-VM leakage!
            slice_a[0] = 0x11;
            slice_a[3 * SNAPSHOT_CHUNK_SIZE + 17] = 0x44;
            slice_b[0] = 0x22;
            slice_b[7 * SNAPSHOT_CHUNK_SIZE + 4096] = 0x99;

            assert_eq!(slice_a[0], 0x11);
            assert_eq!(slice_b[0], 0x22);
            assert_eq!(slice_a[7 * SNAPSHOT_CHUNK_SIZE + 4096], 0xC3);
            assert_eq!(slice_b[3 * SNAPSHOT_CHUNK_SIZE + 17], 0);

            assert_eq!(libc::munmap(vm_a as *mut libc::c_void, mem_bytes), 0);
            assert_eq!(libc::munmap(vm_b as *mut libc::c_void, mem_bytes), 0);
        }

        // Backing `.ncsnap.raw` remains bit-for-bit untouched.
        let backing = fs::read(&raw_path).unwrap();
        assert_eq!(backing[0], 0xA1);
        assert_eq!(backing[3 * SNAPSHOT_CHUNK_SIZE + 17], 0);
        assert_eq!(backing[7 * SNAPSHOT_CHUNK_SIZE + 4096], 0xC3);
    }
}
