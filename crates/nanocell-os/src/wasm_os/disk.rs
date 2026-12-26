//! Block device abstractions (`/dev/wda` read-only distro image, `/dev/wdb` persistent ext4
//! overlay disk), `KWSPARS1` (raw or gzip) template decoder, cross-process disk locking, and
//! compact SQLite sparse 4 KiB block storage compatible with `@nanocell/runtime-wasm-os`.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::bufread::MultiGzDecoder;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use wasmtime::{Result, bail, format_err};

use crate::wasm_os::dax_ro;
use crate::wasm_os::io_ring;
use crate::wasm_os::sync_util::{
    fill_random_best_effort, lock_or_recover, read_or_recover, write_or_recover,
};

pub(crate) const F_RO: u32 = 1;
pub(crate) const F_FLUSH: u32 = 2;
pub(crate) const F_DISCARD: u32 = 4;
pub(crate) const F_WRITE_ZEROES: u32 = 8;
pub(crate) const F_ANY_CPU: u32 = 16;
pub(crate) const F_ANY_CPU_RW: u32 = 32;

pub(crate) const COMPACT_BLOCK_SIZE: usize = 4096;
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const DATA_DISK_IDENTITY_PREFIX: &str = "kwdata-v1";
const KWSPARSE_MAGIC: &[u8; 8] = b"KWSPARS1";
const KWSPARSE_HEADER: usize = 24;
const MAX_DISK_SIZE: u64 = 64 << 30;
const MAX_MEM_COW_BLOCKS: usize = (256 << 20) / COMPACT_BLOCK_SIZE;
/// Bounded dirty-block write-back coalescing threshold (2048 × 4 KiB = 8 MiB per disk).
/// Writes flush automatically once dirty entries exceed this bound, or atomically on `flush()`/`Drop`.
const DIRTY_FLUSH_THRESHOLD: usize = 2048;
/// Bounded recycled 4 KiB block buffer pool per disk (max 512 × 4 KiB = 2 MiB) to eliminate
/// per-block heap allocator churn on hot sequential writes.
const MAX_FREE_BLOCK_BUFS: usize = 512;
const CLEAN_BLOCK_CACHE_CAPACITY: usize = 1024;
const CLEAN_CACHE_SHARDS: usize = 16;
const CLEAN_SHARD_CAPACITY: usize = CLEAN_BLOCK_CACHE_CAPACITY / CLEAN_CACHE_SHARDS;
const SQLITE_READ_BATCH_MAX: u64 = 64;
const SQLITE_UPSERT_BATCH_ROWS: usize = 16;
const SQLITE_UPSERT_BATCH_SQL: &str = "INSERT OR REPLACE INTO blocks (idx, data) VALUES \
    (?1,?2),(?3,?4),(?5,?6),(?7,?8),(?9,?10),(?11,?12),(?13,?14),(?15,?16),\
    (?17,?18),(?19,?20),(?21,?22),(?23,?24),(?25,?26),(?27,?28),(?29,?30),(?31,?32)";

/// Host block device bridged to `wasm_driver_block_*`.
pub(crate) trait BlockDevice: Send + Sync {
    fn size(&self) -> u64;
    fn read_only(&self) -> bool;
    fn flags(&self) -> u32 {
        if self.read_only() {
            F_RO
        } else {
            F_FLUSH | F_DISCARD | F_WRITE_ZEROES
        }
    }
    fn read_at(&self, off: u64, dst: &mut [u8]) -> io::Result<()>;
    /// Zero-copy read helper: invokes `sink(slice)` for contiguous data chunks and
    /// `zero_sink(len)` for known-zero sparse regions, eliminating intermediate scratch copies.
    #[allow(dead_code)]
    fn read_streaming(
        &self,
        off: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]),
        zero_sink: &mut dyn FnMut(usize),
    ) -> io::Result<()> {
        let _ = zero_sink;
        if off
            .checked_add(len as u64)
            .is_none_or(|e| e > self.size())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read outside disk",
            ));
        }
        let mut scratch = [0u8; 65_536];
        let mut cur_off = off;
        let mut remaining = len;
        while remaining > 0 {
            let take = remaining.min(scratch.len());
            self.read_at(cur_off, &mut scratch[..take])?;
            sink(&scratch[..take]);
            cur_off += take as u64;
            remaining -= take;
        }
        Ok(())
    }
    fn write_at(&self, off: u64, src: &[u8]) -> io::Result<()>;
    fn flush(&self) -> io::Result<()>;
    fn discard(&self, off: u64, len: u64) -> io::Result<()>;
    fn write_zeroes(&self, off: u64, len: u64) -> io::Result<()>;
    fn close(&self);
}

pub(crate) fn file_read_exact_at(file: &File, dst: &mut [u8], off: u64) -> io::Result<()> {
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
                    "unexpected EOF reading block device",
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
                    "short write to block device",
                ));
            }
            pos += n;
        }
        Ok(())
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

fn is_zero_slice(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<8>();
    chunks.iter().all(|c| u64::from_ne_bytes(*c) == 0) && rem.iter().all(|&b| b == 0)
}

fn make_identity(disk_size: u64) -> String {
    format!("{DATA_DISK_IDENTITY_PREFIX} size={disk_size} bs={COMPACT_BLOCK_SIZE}")
}

/// Returns `true` if `path` exists and begins with the 16-byte SQLite 3 file header.
pub(crate) fn is_sqlite_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 16];
    f.read_exact(&mut magic).is_ok() && &magic == SQLITE_HEADER_MAGIC
}

// ==================== Cross-Process Disk Lock (<path>.lock) ====================

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LockPayload {
    pid: u32,
    token: String,
    created_at: u64,
}

fn in_process_locks() -> &'static Mutex<HashSet<PathBuf>> {
    static LOCKS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn normalize_lock_key(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let canonical = match (abs.parent(), abs.file_name()) {
        (Some(parent), Some(name)) => fs::canonicalize(parent)
            .map(|p| p.join(name))
            .unwrap_or(abs),
        _ => fs::canonicalize(&abs).unwrap_or(abs),
    };
    #[cfg(windows)]
    {
        PathBuf::from(canonical.to_string_lossy().to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        canonical
    }
}

enum LockAcquireError {
    Busy(String),
    Fatal(wasmtime::Error),
}

fn acquire_os_lock_file(
    lock_path: &Path,
    resolved: &Path,
) -> std::result::Result<File, LockAcquireError> {
    let mut token_bytes = [0u8; 12];
    fill_random_best_effort(&mut token_bytes);
    let token: String = token_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let payload = serde_json::to_string(&LockPayload {
        pid: std::process::id(),
        token,
        created_at,
    })
    .map_err(|e| LockAcquireError::Fatal(e.into()))?;

    for _attempt in 0..4 {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|e| LockAcquireError::Fatal(e.into()))?;

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(LockAcquireError::Busy(format!(
                    "persistent OS Sandbox disk {} is already locked ({})",
                    resolved.display(),
                    lock_path.display()
                )));
            }
            Err(TryLockError::Error(e)) => {
                return Err(LockAcquireError::Fatal(e.into()));
            }
        }

        // Verify the locked file descriptor still refers to the live directory entry at
        // `lock_path` in case an external tool unlinked/replaced the lockfile before locking.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let fd_meta = file
                .metadata()
                .map_err(|e| LockAcquireError::Fatal(e.into()))?;
            let path_meta = match fs::metadata(lock_path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(LockAcquireError::Fatal(e.into())),
            };
            if fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino() {
                continue;
            }
        }

        // Hold the OS exclusive lock and rewrite diagnostic metadata in-place without ever
        // unlinking the lockfile out from under concurrent waiters.
        file.set_len(0)
            .and_then(|()| file.seek(SeekFrom::Start(0)))
            .and_then(|_| file.write_all(payload.as_bytes()))
            .and_then(|()| file.sync_all())
            .map_err(|e| LockAcquireError::Fatal(e.into()))?;

        return Ok(file);
    }

    Err(LockAcquireError::Busy(format!(
        "persistent OS Sandbox disk {} is already locked ({})",
        resolved.display(),
        lock_path.display()
    )))
}

/// Exclusive cross-process + in-process lockfile guard (`<path>.lock`).
pub(crate) struct DiskLockGuard {
    lock_key: PathBuf,
    lock_file: Mutex<Option<File>>,
}

impl DiskLockGuard {
    pub(crate) fn acquire(disk_path: &Path) -> Result<Self> {
        match Self::try_acquire(disk_path) {
            Ok(guard) => Ok(guard),
            Err(LockAcquireError::Busy(msg)) => bail!("{msg}"),
            Err(LockAcquireError::Fatal(err)) => Err(err),
        }
    }

    /// Acquire the lock, polling briefly up to `timeout` if another thread or process
    /// currently holds it (used for shared cache/artifact download coordination).
    pub(crate) fn acquire_wait(disk_path: &Path, timeout: Duration) -> Result<Self> {
        let deadline = Instant::now() + timeout;
        loop {
            match Self::try_acquire(disk_path) {
                Ok(guard) => return Ok(guard),
                Err(LockAcquireError::Fatal(err)) => return Err(err),
                Err(LockAcquireError::Busy(msg)) => {
                    let now = Instant::now();
                    if now >= deadline {
                        bail!("{msg}");
                    }
                    std::thread::sleep(Duration::from_millis(50).min(deadline - now));
                }
            }
        }
    }

    fn try_acquire(disk_path: &Path) -> std::result::Result<Self, LockAcquireError> {
        let resolved = if disk_path.is_absolute() {
            disk_path.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(disk_path)
        };
        if let Some(parent) = resolved.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| LockAcquireError::Fatal(e.into()))?;
        }

        let lock_key = normalize_lock_key(&resolved);
        let mut lock_os = resolved.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);

        {
            let mut set = lock_or_recover(in_process_locks());
            if !set.insert(lock_key.clone()) {
                return Err(LockAcquireError::Busy(format!(
                    "persistent OS Sandbox disk {} is already in use in this process",
                    resolved.display()
                )));
            }
        }

        match acquire_os_lock_file(&lock_path, &resolved) {
            Ok(file) => Ok(Self {
                lock_key,
                lock_file: Mutex::new(Some(file)),
            }),
            Err(err) => {
                lock_or_recover(in_process_locks()).remove(&lock_key);
                Err(err)
            }
        }
    }

    pub(crate) fn release(&self) {
        let Some(file) = lock_or_recover(&self.lock_file).take() else {
            return;
        };
        // Release the OS kernel lock before clearing the in-process guard so a waiting
        // thread in this process never observes `WouldBlock` right after winning the set.
        let _ = file.unlock();
        drop(file);
        lock_or_recover(in_process_locks()).remove(&self.lock_key);
    }
}

impl Drop for DiskLockGuard {
    fn drop(&mut self) {
        self.release();
    }
}

// ==================== KWSPARS1 Decoder ====================

pub(crate) struct KwsparseImage {
    pub size: u64,
    pub blocks_4k: Vec<(u64, [u8; COMPACT_BLOCK_SIZE])>,
}

/// Decode a `KWSPARS1` (raw or gzip-compressed) sparse disk template into 4 KiB non-zero blocks.
pub(crate) fn decode_kwsparse_4k(raw_or_gz: &[u8]) -> Result<KwsparseImage> {
    if raw_or_gz.is_empty() {
        bail!("bundle contains no unkernel.datadisk template");
    }
    if raw_or_gz.starts_with(&[0x1f, 0x8b]) {
        let mut gz = MultiGzDecoder::new(raw_or_gz.take(64 * 1024));
        if gz.header().is_none() {
            bail!("invalid or oversized gzip disk header");
        }
        gz.get_mut().set_limit(u64::MAX);
        let img = decode_kwsparse_reader(&mut gz)?;
        if !gz.into_inner().into_inner().is_empty() {
            bail!("trailing gzip disk data");
        }
        Ok(img)
    } else {
        decode_kwsparse_reader(&mut &*raw_or_gz)
    }
}

fn decode_kwsparse_reader(reader: &mut impl Read) -> Result<KwsparseImage> {
    let mut header = [0u8; KWSPARSE_HEADER];
    reader.read_exact(&mut header)?;
    if &header[..8] != KWSPARSE_MAGIC {
        bail!("not a KWSPARS1 disk template");
    }
    let size = u64::from_le_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15],
    ]);
    let block = u32::from_le_bytes([header[16], header[17], header[18], header[19]]) as usize;
    let count = u32::from_le_bytes([header[20], header[21], header[22], header[23]]) as usize;
    let total_blocks = if block == 0 {
        0
    } else {
        size.div_ceil(block as u64)
    };

    if size == 0
        || size > MAX_DISK_SIZE
        || !(COMPACT_BLOCK_SIZE..=(1 << 20)).contains(&block)
        || !block.is_power_of_two()
        || !block.is_multiple_of(COMPACT_BLOCK_SIZE)
        || count as u64 > total_blocks
        || count > (256 << 20) / block
    {
        bail!("invalid or unsupported KWSPARS1 disk geometry (size={size}, block={block})");
    }

    let mut offsets = Vec::new();
    offsets.try_reserve_exact(count)?;
    for _ in 0..count {
        let mut bytes = [0u8; 8];
        reader.read_exact(&mut bytes)?;
        let index = u64::from_le_bytes(bytes);
        if index >= total_blocks || offsets.last().is_some_and(|&last| index <= last) {
            bail!("invalid sparse disk block index");
        }
        offsets.push(index);
    }

    let sub_count = block / COMPACT_BLOCK_SIZE;
    let mut buf = vec![0u8; block];
    let mut blocks_4k = Vec::with_capacity(count);
    for index in offsets {
        reader.read_exact(&mut buf)?;
        let base_idx = index
            .checked_mul(sub_count as u64)
            .ok_or_else(|| format_err!("sparse disk block index overflow"))?;
        for j in 0..sub_count {
            let sub = &buf[j * COMPACT_BLOCK_SIZE..(j + 1) * COMPACT_BLOCK_SIZE];
            if !is_zero_slice(sub) {
                let mut arr = [0u8; COMPACT_BLOCK_SIZE];
                arr.copy_from_slice(sub);
                blocks_4k.push((base_idx + j as u64, arr));
            }
        }
    }
    if reader.read(&mut [0u8; 1])? != 0 {
        bail!("trailing bytes in KWSPARS1 template");
    }
    Ok(KwsparseImage { size, blocks_4k })
}

// ==================== Read-Only File Disk (/dev/wda) ====================

#[cfg(unix)]
struct ReadOnlyMmap {
    ptr: *const u8,
    len: usize,
}

// SAFETY: `ReadOnlyMmap` maps an immutable `PROT_READ | MAP_SHARED` region of the backing
// file held alive by `ReadOnlyFileDisk::file` and is only ever accessed through `&[u8]`
// until unmapped in `Drop`.
#[cfg(unix)]
unsafe impl Send for ReadOnlyMmap {}
#[cfg(unix)]
unsafe impl Sync for ReadOnlyMmap {}

#[cfg(unix)]
impl ReadOnlyMmap {
    fn map_file(file: &File, size: u64) -> Option<Self> {
        use std::os::unix::io::AsRawFd;
        if size == 0 {
            return None;
        }
        let len = usize::try_from(size).ok()?;
        // SAFETY: `file` is a valid open file descriptor and `len > 0`.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr.is_null() {
            return None;
        }
        Some(Self {
            ptr: ptr as *const u8,
            len,
        })
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to a valid read-only mapping of `self.len` bytes
        // for the lifetime of `self`.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

#[cfg(unix)]
impl Drop for ReadOnlyMmap {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` came from a successful `libc::mmap`.
        unsafe {
            let _ = libc::munmap(self.ptr as *mut libc::c_void, self.len);
        }
    }
}

pub(crate) struct ReadOnlyFileDisk {
    #[cfg(unix)]
    mmap: Option<ReadOnlyMmap>,
    file: Arc<File>,
    size: u64,
}

impl ReadOnlyFileDisk {
    pub(crate) fn from_file(file: Arc<File>) -> Result<Self> {
        let size = file.metadata()?.len();
        #[cfg(unix)]
        let mmap = ReadOnlyMmap::map_file(&file, size);
        Ok(Self {
            #[cfg(unix)]
            mmap,
            file,
            size,
        })
    }
}

impl BlockDevice for ReadOnlyFileDisk {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        true
    }

    fn flags(&self) -> u32 {
        F_RO | F_ANY_CPU
    }

    fn read_at(&self, off: u64, dst: &mut [u8]) -> io::Result<()> {
        #[cfg(unix)]
        if let Some(ref mmap) = self.mmap {
            let end = off
                .checked_add(dst.len() as u64)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read outside disk"))?;
            if end > self.size {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading block device",
                ));
            }
            dst.copy_from_slice(&mmap.as_slice()[off as usize..end as usize]);
            return Ok(());
        }
        file_read_exact_at(&self.file, dst, off)
    }

    fn read_streaming(
        &self,
        off: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]),
        zero_sink: &mut dyn FnMut(usize),
    ) -> io::Result<()> {
        let _ = zero_sink;
        let end = off
            .checked_add(len as u64)
            .filter(|&e| e <= self.size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read outside disk"))?;
        if len == 0 {
            return Ok(());
        }
        #[cfg(unix)]
        if let Some(ref mmap) = self.mmap {
            sink(&mmap.as_slice()[off as usize..end as usize]);
            return Ok(());
        }
        #[cfg(not(unix))]
        let _ = end;
        let mut scratch = [0u8; 65_536];
        let mut cur_off = off;
        let mut remaining = len;
        while remaining > 0 {
            let take = remaining.min(scratch.len());
            file_read_exact_at(&self.file, &mut scratch[..take], cur_off)?;
            sink(&scratch[..take]);
            cur_off += take as u64;
            remaining -= take;
        }
        Ok(())
    }

    fn write_at(&self, _off: u64, _src: &[u8]) -> io::Result<()> {
        Err(erofs_error())
    }

    fn flush(&self) -> io::Result<()> {
        Ok(())
    }

    fn discard(&self, _off: u64, _len: u64) -> io::Result<()> {
        Err(erofs_error())
    }

    fn write_zeroes(&self, _off: u64, _len: u64) -> io::Result<()> {
        Err(erofs_error())
    }

    fn close(&self) {}
}

// ==================== Legacy Raw Writable File Disk ====================

pub(crate) struct RawFileDisk {
    file: File,
    size: u64,
    closed: AtomicBool,
    writes: Mutex<()>,
    lock: Mutex<Option<DiskLockGuard>>,
}

impl RawFileDisk {
    fn open(path: &Path, lock: DiskLockGuard) -> Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            file,
            size,
            closed: AtomicBool::new(false),
            writes: Mutex::new(()),
            lock: Mutex::new(Some(lock)),
        })
    }
}

impl BlockDevice for RawFileDisk {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        false
    }

    fn flags(&self) -> u32 {
        F_FLUSH | F_DISCARD | F_WRITE_ZEROES | F_ANY_CPU_RW
    }

    fn read_at(&self, off: u64, dst: &mut [u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        file_read_exact_at(&self.file, dst, off)
    }

    fn write_at(&self, off: u64, src: &[u8]) -> io::Result<()> {
        let _g = lock_or_recover(&self.writes);
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        if off
            .checked_add(src.len() as u64)
            .is_none_or(|e| e > self.size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write outside disk",
            ));
        }
        file_write_all_at(&self.file, src, off)
    }

    fn flush(&self) -> io::Result<()> {
        let _g = lock_or_recover(&self.writes);
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        self.file.sync_data()
    }

    fn discard(&self, off: u64, len: u64) -> io::Result<()> {
        self.write_zeroes(off, len)
    }

    fn write_zeroes(&self, mut off: u64, mut len: u64) -> io::Result<()> {
        let _g = lock_or_recover(&self.writes);
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        if off.checked_add(len).is_none_or(|e| e > self.size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write_zeroes outside disk",
            ));
        }
        let zeros = [0u8; 65_536];
        while len > 0 {
            let n = len.min(zeros.len() as u64) as usize;
            file_write_all_at(&self.file, &zeros[..n], off)?;
            off += n as u64;
            len -= n as u64;
        }
        Ok(())
    }

    fn close(&self) {
        let _g = lock_or_recover(&self.writes);
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.file.sync_data();
        if let Some(lock) = lock_or_recover(&self.lock).take() {
            lock.release();
        }
    }
}

impl Drop for RawFileDisk {
    fn drop(&mut self) {
        self.close();
    }
}

// ==================== Ephemeral In-Memory Sparse CoW Disk ====================

pub(crate) struct MemCowDisk {
    size: u64,
    max_blocks: usize,
    blocks: RwLock<HashMap<u64, Box<[u8; COMPACT_BLOCK_SIZE]>>>,
}

impl MemCowDisk {
    pub(crate) fn from_kwsparse(template: &[u8]) -> Result<Self> {
        let img = decode_kwsparse_4k(template)?;
        let mut map = HashMap::with_capacity(img.blocks_4k.len());
        for (idx, data) in img.blocks_4k {
            map.insert(idx, Box::new(data));
        }
        Ok(Self {
            size: img.size,
            max_blocks: MAX_MEM_COW_BLOCKS,
            blocks: RwLock::new(map),
        })
    }
}

impl BlockDevice for MemCowDisk {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        false
    }

    fn flags(&self) -> u32 {
        F_FLUSH | F_DISCARD | F_WRITE_ZEROES | F_ANY_CPU_RW
    }

    fn read_at(&self, mut off: u64, mut dst: &mut [u8]) -> io::Result<()> {
        if off
            .checked_add(dst.len() as u64)
            .is_none_or(|e| e > self.size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read outside disk",
            ));
        }
        let blocks = read_or_recover(&self.blocks);
        while !dst.is_empty() {
            let blk = off / COMPACT_BLOCK_SIZE as u64;
            let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
            let take = (COMPACT_BLOCK_SIZE - in_blk).min(dst.len());
            if let Some(buf) = blocks.get(&blk) {
                dst[..take].copy_from_slice(&buf[in_blk..in_blk + take]);
            } else {
                dst[..take].fill(0);
            }
            off += take as u64;
            dst = &mut dst[take..];
        }
        Ok(())
    }

    fn read_streaming(
        &self,
        mut off: u64,
        mut len: usize,
        sink: &mut dyn FnMut(&[u8]),
        zero_sink: &mut dyn FnMut(usize),
    ) -> io::Result<()> {
        if off
            .checked_add(len as u64)
            .is_none_or(|e| e > self.size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read outside disk",
            ));
        }
        let blocks = read_or_recover(&self.blocks);
        let mut zero_run = 0usize;
        while len > 0 {
            let blk = off / COMPACT_BLOCK_SIZE as u64;
            let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
            let take = (COMPACT_BLOCK_SIZE - in_blk).min(len);
            if let Some(buf) = blocks.get(&blk) {
                if zero_run > 0 {
                    zero_sink(zero_run);
                    zero_run = 0;
                }
                sink(&buf[in_blk..in_blk + take]);
            } else {
                zero_run += take;
            }
            off += take as u64;
            len -= take;
        }
        if zero_run > 0 {
            zero_sink(zero_run);
        }
        Ok(())
    }

    fn write_at(&self, mut off: u64, mut src: &[u8]) -> io::Result<()> {
        if off
            .checked_add(src.len() as u64)
            .is_none_or(|e| e > self.size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write outside disk",
            ));
        }
        let mut blocks = write_or_recover(&self.blocks);
        while !src.is_empty() {
            let blk = off / COMPACT_BLOCK_SIZE as u64;
            let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
            let take = (COMPACT_BLOCK_SIZE - in_blk).min(src.len());
            let full_block = in_blk == 0 && take == COMPACT_BLOCK_SIZE;
            let num_blocks = blocks.len();
            match blocks.entry(blk) {
                Entry::Occupied(mut occ) => {
                    if full_block && is_zero_slice(&src[..take]) {
                        occ.remove();
                    } else {
                        let buf = occ.get_mut();
                        buf[in_blk..in_blk + take].copy_from_slice(&src[..take]);
                        if is_zero_slice(buf.as_slice()) {
                            occ.remove();
                        }
                    }
                }
                Entry::Vacant(vac) => {
                    if !is_zero_slice(&src[..take]) {
                        if num_blocks >= self.max_blocks {
                            return Err(io::Error::new(
                                io::ErrorKind::StorageFull,
                                "ephemeral disk memory budget exhausted",
                            ));
                        }
                        let mut buf = Box::new([0u8; COMPACT_BLOCK_SIZE]);
                        buf[in_blk..in_blk + take].copy_from_slice(&src[..take]);
                        vac.insert(buf);
                    }
                }
            }
            off += take as u64;
            src = &src[take..];
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        Ok(())
    }

    fn discard(&self, off: u64, len: u64) -> io::Result<()> {
        self.write_zeroes(off, len)
    }

    fn write_zeroes(&self, mut off: u64, mut len: u64) -> io::Result<()> {
        if off.checked_add(len).is_none_or(|e| e > self.size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write_zeroes outside disk",
            ));
        }
        let mut blocks = write_or_recover(&self.blocks);
        while len > 0 {
            let blk = off / COMPACT_BLOCK_SIZE as u64;
            let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
            let take = ((COMPACT_BLOCK_SIZE - in_blk) as u64).min(len) as usize;
            if in_blk == 0 && take == COMPACT_BLOCK_SIZE {
                blocks.remove(&blk);
            } else if let Some(entry) = blocks.get_mut(&blk) {
                entry[in_blk..in_blk + take].fill(0);
                if is_zero_slice(entry.as_slice()) {
                    blocks.remove(&blk);
                }
            }
            off += take as u64;
            len -= take as u64;
        }
        Ok(())
    }

    fn close(&self) {}
}

// ==================== Compact SQLite Sparse 4 KiB Block Disk ====================

enum DirtyState {
    Data(Box<[u8; COMPACT_BLOCK_SIZE]>),
    Deleted,
}

struct ClockSlot {
    blk: Option<u64>,
    referenced: bool,
    data: Box<[u8; COMPACT_BLOCK_SIZE]>,
}

/// O(1) fixed-capacity 2-hand Clock cache that reuses `Box<[u8; 4096]>` buffers in-place
/// on eviction and invalidation (zero heap churn once warm).
struct CleanBlockCache {
    slots: Vec<ClockSlot>,
    index: HashMap<u64, usize>,
    free_slots: Vec<usize>,
    hand: usize,
    capacity: usize,
}

impl CleanBlockCache {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            slots: Vec::new(),
            index: HashMap::new(),
            free_slots: Vec::new(),
            hand: 0,
            capacity: cap,
        }
    }

    #[inline]
    fn get(&mut self, blk: u64) -> Option<&[u8; COMPACT_BLOCK_SIZE]> {
        let &slot_idx = self.index.get(&blk)?;
        let slot = &mut self.slots[slot_idx];
        slot.referenced = true;
        Some(&slot.data)
    }

    fn acquire_slot_for_copy(&mut self, blk: u64) -> usize {
        if let Some(&slot_idx) = self.index.get(&blk) {
            return slot_idx;
        }
        if let Some(slot_idx) = self.free_slots.pop() {
            self.slots[slot_idx].blk = Some(blk);
            self.index.insert(blk, slot_idx);
            return slot_idx;
        }
        if self.slots.len() < self.capacity {
            let slot_idx = self.slots.len();
            self.slots.push(ClockSlot {
                blk: Some(blk),
                referenced: true,
                data: Box::new([0u8; COMPACT_BLOCK_SIZE]),
            });
            self.index.insert(blk, slot_idx);
            return slot_idx;
        }
        self.evict_slot(blk)
    }

    fn evict_slot(&mut self, blk: u64) -> usize {
        let len = self.slots.len();
        let gap = (len / 4).max(1);
        loop {
            let evict_idx = self.hand;
            let clear_idx = (evict_idx + gap) % len;
            self.hand = (evict_idx + 1) % len;
            self.slots[clear_idx].referenced = false;
            if !self.slots[evict_idx].referenced {
                if let Some(old_blk) = self.slots[evict_idx].blk.replace(blk) {
                    self.index.remove(&old_blk);
                }
                self.index.insert(blk, evict_idx);
                return evict_idx;
            }
            self.slots[evict_idx].referenced = false;
        }
    }

    fn insert_slice(&mut self, blk: u64, src: &[u8]) {
        let slot_idx = self.acquire_slot_for_copy(blk);
        let slot = &mut self.slots[slot_idx];
        slot.data.copy_from_slice(src);
        slot.referenced = true;
    }

    fn insert_zero(&mut self, blk: u64) {
        let slot_idx = self.acquire_slot_for_copy(blk);
        let slot = &mut self.slots[slot_idx];
        slot.data.fill(0);
        slot.referenced = true;
    }

    fn insert_boxed(
        &mut self,
        blk: u64,
        data: Box<[u8; COMPACT_BLOCK_SIZE]>,
    ) -> Option<Box<[u8; COMPACT_BLOCK_SIZE]>> {
        if let Some(&slot_idx) = self.index.get(&blk) {
            let slot = &mut self.slots[slot_idx];
            let old = std::mem::replace(&mut slot.data, data);
            slot.referenced = true;
            return Some(old);
        }
        if let Some(slot_idx) = self.free_slots.pop() {
            let slot = &mut self.slots[slot_idx];
            slot.blk = Some(blk);
            let old = std::mem::replace(&mut slot.data, data);
            slot.referenced = true;
            self.index.insert(blk, slot_idx);
            return Some(old);
        }
        if self.slots.len() < self.capacity {
            let slot_idx = self.slots.len();
            self.slots.push(ClockSlot {
                blk: Some(blk),
                referenced: true,
                data,
            });
            self.index.insert(blk, slot_idx);
            return None;
        }
        let slot_idx = self.evict_slot(blk);
        let slot = &mut self.slots[slot_idx];
        let old = std::mem::replace(&mut slot.data, data);
        slot.referenced = true;
        Some(old)
    }

    #[inline]
    fn len(&self) -> usize {
        self.index.len()
    }

    #[inline]
    fn invalidate(&mut self, blk: u64) -> bool {
        if let Some(slot_idx) = self.index.remove(&blk) {
            let slot = &mut self.slots[slot_idx];
            slot.blk = None;
            slot.referenced = false;
            self.free_slots.push(slot_idx);
            true
        } else {
            false
        }
    }

    fn clear(&mut self) {
        self.slots.clear();
        self.index.clear();
        self.free_slots.clear();
        self.hand = 0;
    }
}

struct DirtyStateMap {
    closed: bool,
    stored: HashSet<u64>,
    dirty: HashMap<u64, DirtyState>,
    /// Snapshot of dirty blocks currently committing to SQLite while `dirty` is unlocked for
    /// concurrent readers/writers. Checked after `dirty` so newer writes override in-flight ones.
    flushing: Option<Arc<HashMap<u64, DirtyState>>>,
    /// Bounded recycled 4 KiB block buffers to avoid allocator churn across sequential writes.
    free_bufs: Vec<Box<[u8; COMPACT_BLOCK_SIZE]>>,
}

impl DirtyStateMap {
    #[inline]
    fn alloc_buf(&mut self) -> Box<[u8; COMPACT_BLOCK_SIZE]> {
        self.free_bufs
            .pop()
            .unwrap_or_else(|| Box::new([0u8; COMPACT_BLOCK_SIZE]))
    }

    #[inline]
    fn recycle_buf(&mut self, buf: Box<[u8; COMPACT_BLOCK_SIZE]>) {
        if self.free_bufs.len() < MAX_FREE_BLOCK_BUFS {
            self.free_bufs.push(buf);
        }
    }

    #[inline]
    fn get_pending(&self, blk: u64) -> Option<&DirtyState> {
        self.dirty
            .get(&blk)
            .or_else(|| self.flushing.as_ref().and_then(|f| f.get(&blk)))
    }

    #[inline]
    fn is_stored_or_flushing_data(&self, blk: u64) -> bool {
        self.stored.contains(&blk)
            || self
                .flushing
                .as_ref()
                .is_some_and(|f| matches!(f.get(&blk), Some(DirtyState::Data(_))))
    }
}

struct SqliteDbInner {
    conn: Option<Connection>,
    generation: u64,
}

enum SqliteReadKind {
    Data,
    EmptyZero,
    Missing,
}

/// Compact single-file SQLite sparse block device compatible with
/// `packages/runtime-wasm-os/src/sqlite-overlay-store.ts`.
///
/// Strict lock ordering (never violate to prevent deadlocks):
/// `flush_lock (Mutex) -> dirty (RwLock) -> db (Mutex) -> clean_shards[i] (Mutex)`
pub(crate) struct SqliteCowDisk {
    size: u64,
    flush_lock: Mutex<()>,
    dirty: RwLock<DirtyStateMap>,
    db: Mutex<SqliteDbInner>,
    clean_shards: [Mutex<CleanBlockCache>; CLEAN_CACHE_SHARDS],
    clean_shard_counts: [AtomicUsize; CLEAN_CACHE_SHARDS],
    lock: Mutex<Option<DiskLockGuard>>,
}

fn init_sqlite_schema(conn: &Connection) -> rusqlite::Result<()> {
    // `PRAGMA page_size = 16384` only takes effect on newly created empty databases before
    // tables are created (existing 4 KiB-page persistent disks keep their page size unchanged
    // and remain 100% compatible). Fitting 3x 4 KiB blocks inline per 16 KiB B-tree leaf page
    // eliminates SQLite overflow pages and halves WAL write amplification.
    // `PRAGMA locking_mode = EXCLUSIVE` is safe because `SqliteCowDisk` holds `<path>.lock`
    // exclusively for the lifetime of the open connection.
    conn.execute_batch(
        "PRAGMA page_size = 16384;
         PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA locking_mode = EXCLUSIVE;
         PRAGMA wal_autocheckpoint = 4096;
         PRAGMA busy_timeout = 5000;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -32000;
         PRAGMA mmap_size = 67108864;
         CREATE TABLE IF NOT EXISTS meta (
             key TEXT PRIMARY KEY,
             val TEXT NOT NULL
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS blocks (
             idx INTEGER PRIMARY KEY,
             data BLOB NOT NULL
         );",
    )
}

fn seed_sqlite_connection(conn: &mut Connection, img: &KwsparseImage) -> Result<()> {
    init_sqlite_schema(conn)?;
    let identity = make_identity(img.size);
    let mut uid_bytes = [0u8; 16];
    fill_random_best_effort(&mut uid_bytes);
    let uid: String = uid_bytes.iter().map(|b| format!("{b:02x}")).collect();

    let tx = conn.transaction()?;
    tx.execute_batch("DELETE FROM blocks; DELETE FROM meta;")?;
    {
        let mut stmt = tx.prepare("INSERT OR REPLACE INTO blocks (idx, data) VALUES (?1, ?2)")?;
        for (idx, data) in &img.blocks_4k {
            stmt.execute(params![*idx as i64, data.as_slice()])?;
        }
    }
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, val) VALUES ('identity', ?1)",
        params![identity],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, val) VALUES ('size', ?1)",
        params![img.size.to_string()],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, val) VALUES ('initialized', '1')",
        [],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, val) VALUES ('uid', ?1)",
        params![uid],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, val) VALUES ('gen', '0')",
        [],
    )?;
    tx.commit()?;
    Ok(())
}

fn cleanup_sqlite_sidecars(path: &Path) {
    let _ = fs::remove_file(path);
    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    let _ = fs::remove_file(wal);
    let mut shm = path.as_os_str().to_os_string();
    shm.push("-shm");
    let _ = fs::remove_file(shm);
}

fn seed_compact_file(disk_path: &Path, template: &[u8]) -> Result<()> {
    let img = decode_kwsparse_4k(template)?;
    if let Some(parent) = disk_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut suffix = [0u8; 6];
    fill_random_best_effort(&mut suffix);
    let hex: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_os = disk_path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp-{}-{hex}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let seed_res = (|| -> Result<()> {
        let mut conn = Connection::open(&tmp_path)?;
        seed_sqlite_connection(&mut conn, &img)?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        drop(conn);
        // Prefer atomic hard link so two racing processes never overwrite an initialized disk.
        match fs::hard_link(&tmp_path, disk_path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                cleanup_sqlite_sidecars(&tmp_path);
            }
            Err(_) => {
                fs::rename(&tmp_path, disk_path)?;
            }
        }
        Ok(())
    })();

    if seed_res.is_err() {
        cleanup_sqlite_sidecars(&tmp_path);
    }
    seed_res
}

impl SqliteCowDisk {
    fn open_locked(
        disk_path: &Path,
        template: &[u8],
        lock: DiskLockGuard,
    ) -> Result<Self> {
        if !disk_path.exists() {
            seed_compact_file(disk_path, template)?;
        }

        let mut conn = Connection::open(disk_path)?;
        init_sqlite_schema(&conn)?;

        let get_meta = |c: &Connection, key: &str| -> rusqlite::Result<Option<String>> {
            c.query_row(
                "SELECT val FROM meta WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()
        };

        let initialized = get_meta(&conn, "initialized")?.as_deref() == Some("1");
        let size_opt = get_meta(&conn, "size")?.and_then(|s| s.parse::<u64>().ok());

        if !initialized || size_opt.is_none_or(|s| s == 0) {
            let img = decode_kwsparse_4k(template)?;
            seed_sqlite_connection(&mut conn, &img)?;
        }

        let size = get_meta(&conn, "size")?
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&s| s > 0 && s <= MAX_DISK_SIZE)
            .ok_or_else(|| format_err!("invalid compact data disk size metadata"))?;
        let generation = get_meta(&conn, "gen")?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let mut stored = HashSet::new();
        {
            let mut stmt = conn.prepare("SELECT idx FROM blocks")?;
            let rows = stmt.query_map([], |row| row.get::<_, i64>(0))?;
            for r in rows {
                let idx = r?;
                if idx >= 0 {
                    stored.insert(idx as u64);
                }
            }
        }

        Ok(Self {
            size,
            flush_lock: Mutex::new(()),
            dirty: RwLock::new(DirtyStateMap {
                closed: false,
                stored,
                dirty: HashMap::new(),
                flushing: None,
                free_bufs: Vec::new(),
            }),
            db: Mutex::new(SqliteDbInner {
                conn: Some(conn),
                generation,
            }),
            clean_shards: std::array::from_fn(|_| {
                Mutex::new(CleanBlockCache::new(CLEAN_SHARD_CAPACITY))
            }),
            clean_shard_counts: std::array::from_fn(|_| AtomicUsize::new(0)),
            lock: Mutex::new(Some(lock)),
        })
    }

    #[inline]
    fn shard_index(blk: u64) -> usize {
        (blk as usize) & (CLEAN_CACHE_SHARDS - 1)
    }

    /// Invalidate every block in `start_blk..=end_blk` whose shard bit is set in `touched_shards`,
    /// skipping empty clean-cache shards lock-free and locking each non-empty shard at most once.
    fn invalidate_clean_range(&self, start_blk: u64, end_blk: u64, mut touched_shards: u16) {
        const _: () = assert!(CLEAN_CACHE_SHARDS == 16);
        let mask = (CLEAN_CACHE_SHARDS as u64) - 1;
        while touched_shards != 0 {
            let shard = touched_shards.trailing_zeros() as usize;
            touched_shards &= touched_shards - 1;
            if self.clean_shard_counts[shard].load(Ordering::Relaxed) == 0 {
                continue;
            }
            let delta = ((shard as u64) + (CLEAN_CACHE_SHARDS as u64) - (start_blk & mask)) & mask;
            let Some(mut blk) = start_blk.checked_add(delta) else {
                continue;
            };
            if blk <= end_blk {
                let mut cache = lock_or_recover(&self.clean_shards[shard]);
                loop {
                    cache.invalidate(blk);
                    match blk.checked_add(CLEAN_CACHE_SHARDS as u64) {
                        Some(next) if next <= end_blk => blk = next,
                        _ => break,
                    }
                }
                self.clean_shard_counts[shard].store(cache.len(), Ordering::Relaxed);
            }
        }
    }

    /// Reclaim memory from clean read-cache shards and recycled dirty buffers under Stage 2
    /// host memory pressure.
    #[allow(dead_code)]
    pub(crate) fn trim_clean_cache(&self, target_bytes: usize) -> usize {
        let mut reclaimed = 0usize;
        for shard_idx in 0..CLEAN_CACHE_SHARDS {
            if reclaimed >= target_bytes && target_bytes > 0 {
                break;
            }
            if self.clean_shard_counts[shard_idx].load(Ordering::Relaxed) == 0 {
                continue;
            }
            let mut cache = lock_or_recover(&self.clean_shards[shard_idx]);
            let freed_slots = cache.slots.len();
            cache.clear();
            self.clean_shard_counts[shard_idx].store(0, Ordering::Relaxed);
            reclaimed = reclaimed.saturating_add(freed_slots * COMPACT_BLOCK_SIZE);
        }
        if target_bytes == 0 || reclaimed < target_bytes {
            let mut state = write_or_recover(&self.dirty);
            let freed_bufs = state.free_bufs.len();
            state.free_bufs.clear();
            state.free_bufs.shrink_to_fit();
            reclaimed = reclaimed.saturating_add(freed_bufs * COMPACT_BLOCK_SIZE);
        }
        reclaimed
    }

    fn query_block_from_db(
        db: &SqliteDbInner,
        blk: u64,
        dst: &mut [u8; COMPACT_BLOCK_SIZE],
    ) -> io::Result<SqliteReadKind> {
        let conn = db
            .conn
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"))?;
        let mut stmt = conn
            .prepare_cached("SELECT data FROM blocks WHERE idx = ?1")
            .map_err(|e| io::Error::other(format!("sqlite prepare block read: {e}")))?;
        let mut rows = stmt
            .query(params![blk as i64])
            .map_err(|e| io::Error::other(format!("sqlite block read failed: {e}")))?;
        match rows
            .next()
            .map_err(|e| io::Error::other(format!("sqlite block read failed: {e}")))?
        {
            Some(row) => {
                let blob = row
                    .get_ref(0)
                    .map_err(|e| io::Error::other(format!("sqlite block read failed: {e}")))?
                    .as_blob()
                    .map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("corrupt sqlite disk block {blk}: {e}"),
                        )
                    })?;
                if blob.is_empty() {
                    // Cross-runtime compatibility with TS SqliteOverlayStore's 0-byte EMPTY_BLOCK.
                    dst.fill(0);
                    Ok(SqliteReadKind::EmptyZero)
                } else if blob.len() != COMPACT_BLOCK_SIZE {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "corrupt sqlite disk block {blk}: expected {COMPACT_BLOCK_SIZE} bytes, got {}",
                            blob.len()
                        ),
                    ))
                } else {
                    dst.copy_from_slice(blob);
                    Ok(SqliteReadKind::Data)
                }
            }
            None => {
                dst.fill(0);
                Ok(SqliteReadKind::Missing)
            }
        }
    }

    /// Read a contiguous range `[start_blk..=end_blk]` from SQLite in one B-tree range scan
    /// under a single `db` lock, returning each present block's `(blk, Some(data) | None /* empty zero */)`.
    fn query_blocks_range_from_db(
        db: &SqliteDbInner,
        start_blk: u64,
        end_blk: u64,
        out: &mut Vec<(u64, Option<Box<[u8; COMPACT_BLOCK_SIZE]>>)>,
    ) -> io::Result<()> {
        out.clear();
        let conn = db
            .conn
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"))?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT idx, data FROM blocks WHERE idx >= ?1 AND idx <= ?2 ORDER BY idx",
            )
            .map_err(|e| io::Error::other(format!("sqlite prepare block range read: {e}")))?;
        let mut rows = stmt
            .query(params![start_blk as i64, end_blk as i64])
            .map_err(|e| io::Error::other(format!("sqlite block range read failed: {e}")))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| io::Error::other(format!("sqlite block range read failed: {e}")))?
        {
            let idx = row
                .get::<_, i64>(0)
                .map_err(|e| io::Error::other(format!("sqlite block range idx failed: {e}")))?;
            if idx < 0 {
                continue;
            }
            let blk = idx as u64;
            let blob = row
                .get_ref(1)
                .map_err(|e| io::Error::other(format!("sqlite block range read failed: {e}")))?
                .as_blob()
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("corrupt sqlite disk block {blk}: {e}"),
                    )
                })?;
            if blob.is_empty() {
                out.push((blk, None));
            } else if blob.len() != COMPACT_BLOCK_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "corrupt sqlite disk block {blk}: expected {COMPACT_BLOCK_SIZE} bytes, got {}",
                        blob.len()
                    ),
                ));
            } else {
                let mut buf = Box::new([0u8; COMPACT_BLOCK_SIZE]);
                buf.copy_from_slice(blob);
                out.push((blk, Some(buf)));
            }
        }
        Ok(())
    }

    /// Read a single 4 KiB block while the caller holds `self.dirty` (read or write).
    /// Lock ordering: caller holds `dirty` -> checks `clean_shards[shard]` -> on miss releases
    /// shard lock, acquires `db`, releases `db`, then re-acquires `clean_shards[shard]` to populate.
    fn read_block_with_dirty_lock(
        &self,
        state: &DirtyStateMap,
        blk: u64,
        dst: &mut [u8; COMPACT_BLOCK_SIZE],
    ) -> io::Result<()> {
        if state.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        if let Some(ds) = state.get_pending(blk) {
            match ds {
                DirtyState::Data(buf) => dst.copy_from_slice(buf.as_slice()),
                DirtyState::Deleted => dst.fill(0),
            }
            return Ok(());
        }
        if !state.stored.contains(&blk) {
            dst.fill(0);
            return Ok(());
        }
        let shard = &self.clean_shards[Self::shard_index(blk)];
        {
            let mut cache = lock_or_recover(shard);
            if let Some(cached) = cache.get(blk) {
                dst.copy_from_slice(cached.as_slice());
                return Ok(());
            }
        }
        // Cache miss: query SQLite while still holding `dirty` so no concurrent writer can
        // mutate `blk` and race a stale block into `clean_shards[shard]`.
        let kind = {
            let db = lock_or_recover(&self.db);
            Self::query_block_from_db(&db, blk, dst)?
        };
        match kind {
            SqliteReadKind::Data => {
                let mut cache = lock_or_recover(shard);
                cache.insert_slice(blk, dst);
                self.clean_shard_counts[Self::shard_index(blk)]
                    .store(cache.len(), Ordering::Relaxed);
            }
            SqliteReadKind::EmptyZero => {
                let mut cache = lock_or_recover(shard);
                cache.insert_zero(blk);
                self.clean_shard_counts[Self::shard_index(blk)]
                    .store(cache.len(), Ordering::Relaxed);
            }
            SqliteReadKind::Missing => {}
        }
        Ok(())
    }

    /// Commit `batch` to SQLite in ascending `idx` B-tree order using multi-row batched
    /// `INSERT OR REPLACE` and contiguous range `DELETE` statements inside a single atomic
    /// `BEGIN IMMEDIATE ... COMMIT` transaction, without holding `self.dirty`.
    fn commit_batch_to_sqlite(&self, batch: &HashMap<u64, DirtyState>) -> io::Result<()> {
        let mut upserts: Vec<(u64, &[u8])> = Vec::with_capacity(batch.len());
        let mut deletes: Vec<u64> = Vec::new();
        for (&idx, ds) in batch {
            match ds {
                DirtyState::Data(buf) => upserts.push((idx, buf.as_slice())),
                DirtyState::Deleted => deletes.push(idx),
            }
        }
        // Ascending `INTEGER PRIMARY KEY` order hits SQLite's right-edge sequential B-tree
        // append fast path (minimal page splits, optimal fill factor, smaller WAL).
        upserts.sort_unstable_by_key(|&(idx, _)| idx);
        deletes.sort_unstable();
        let had_deletes = !deletes.is_empty();

        let mut db = lock_or_recover(&self.db);
        let next_gen = db.generation.saturating_add(1);
        {
            let conn = db
                .conn
                .as_mut()
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"))?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| io::Error::other(format!("sqlite begin tx: {e}")))?;
            {
                if upserts.len() >= SQLITE_UPSERT_BATCH_ROWS {
                    let mut upsert_batch = tx
                        .prepare_cached(SQLITE_UPSERT_BATCH_SQL)
                        .map_err(|e| io::Error::other(format!("sqlite prepare batch upsert: {e}")))?;
                    for chunk in upserts.as_chunks::<SQLITE_UPSERT_BATCH_ROWS>().0 {
                        for (slot, &(idx, slice)) in chunk.iter().enumerate() {
                            let param_base = slot * 2 + 1;
                            upsert_batch
                                .raw_bind_parameter(param_base, idx as i64)
                                .map_err(|e| io::Error::other(format!("sqlite bind idx: {e}")))?;
                            upsert_batch
                                .raw_bind_parameter(param_base + 1, slice)
                                .map_err(|e| io::Error::other(format!("sqlite bind data: {e}")))?;
                        }
                        upsert_batch
                            .raw_execute()
                            .map_err(|e| io::Error::other(format!("sqlite batch upsert: {e}")))?;
                    }
                }
                let rem_start =
                    (upserts.len() / SQLITE_UPSERT_BATCH_ROWS) * SQLITE_UPSERT_BATCH_ROWS;
                if rem_start < upserts.len() {
                    let mut upsert_one = tx
                        .prepare_cached("INSERT OR REPLACE INTO blocks (idx, data) VALUES (?1, ?2)")
                        .map_err(|e| io::Error::other(format!("sqlite prepare upsert: {e}")))?;
                    for &(idx, slice) in &upserts[rem_start..] {
                        upsert_one
                            .execute(params![idx as i64, slice])
                            .map_err(|e| io::Error::other(format!("sqlite upsert: {e}")))?;
                    }
                }
                if !deletes.is_empty() {
                    let mut del_one = tx
                        .prepare_cached("DELETE FROM blocks WHERE idx = ?1")
                        .map_err(|e| io::Error::other(format!("sqlite prepare delete: {e}")))?;
                    let mut del_range = tx
                        .prepare_cached("DELETE FROM blocks WHERE idx >= ?1 AND idx <= ?2")
                        .map_err(|e| {
                            io::Error::other(format!("sqlite prepare range delete: {e}"))
                        })?;
                    let mut i = 0usize;
                    while i < deletes.len() {
                        let lo = deletes[i];
                        let mut hi = lo;
                        while i + 1 < deletes.len() && deletes[i + 1] == hi + 1 {
                            i += 1;
                            hi = deletes[i];
                        }
                        if hi == lo {
                            del_one
                                .execute(params![lo as i64])
                                .map_err(|e| io::Error::other(format!("sqlite delete: {e}")))?;
                        } else {
                            del_range
                                .execute(params![lo as i64, hi as i64])
                                .map_err(|e| {
                                    io::Error::other(format!("sqlite range delete: {e}"))
                                })?;
                        }
                        i += 1;
                    }
                }
            }
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, val) VALUES ('gen', ?1)",
                params![next_gen.to_string()],
            )
            .map_err(|e| io::Error::other(format!("sqlite meta gen: {e}")))?;
            tx.commit()
                .map_err(|e| io::Error::other(format!("sqlite commit: {e}")))?;
        }
        db.generation = next_gen;
        if had_deletes && let Some(conn) = db.conn.as_ref() {
            let _ = conn.execute_batch("PRAGMA incremental_vacuum(64);");
        }
        Ok(())
    }

    /// Non-blocking flush: swaps `dirty` into `flushing` under a brief write lock, releases
    /// `dirty` during the SQLite transaction so concurrent readers proceed unblocked with full
    /// atomic visibility, then re-acquires `dirty` briefly to promote committed blocks.
    fn flush_nonblocking(&self) -> io::Result<()> {
        let _flush_guard = lock_or_recover(&self.flush_lock);
        let batch = {
            let mut state = write_or_recover(&self.dirty);
            if state.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
            }
            if state.dirty.is_empty() {
                return Ok(());
            }
            let batch = Arc::new(std::mem::take(&mut state.dirty));
            state.flushing = Some(Arc::clone(&batch));
            batch
        };

        let commit_res = self.commit_batch_to_sqlite(&batch);

        let mut state = write_or_recover(&self.dirty);
        state.flushing = None;
        let owned_batch = Arc::try_unwrap(batch)
            .ok()
            .expect("flushing batch has no external Arc references while dirty write lock is held");

        if let Err(err) = commit_res {
            // Roll back uncommitted entries into `state.dirty` without clobbering newer writes.
            for (idx, ds) in owned_batch {
                state.dirty.entry(idx).or_insert(ds);
            }
            return Err(err);
        }

        let mut by_shard: [Vec<(u64, DirtyState)>; CLEAN_CACHE_SHARDS] =
            std::array::from_fn(|_| Vec::new());
        let mut recycled: Vec<Box<[u8; COMPACT_BLOCK_SIZE]>> = Vec::new();
        for (idx, ds) in owned_batch {
            match &ds {
                DirtyState::Data(_) => {
                    state.stored.insert(idx);
                }
                DirtyState::Deleted => {
                    state.stored.remove(&idx);
                }
            }
            // Only populate clean cache if no concurrent writer overwrote `idx` during commit.
            if !state.dirty.contains_key(&idx) {
                let shard = Self::shard_index(idx);
                // Cap clean-cache data insertions per shard to shard capacity so huge sequential
                // flushes don't churn the Clock cache; recycle excess buffers into `free_bufs`.
                match ds {
                    DirtyState::Data(buf) => {
                        if by_shard[shard].len() < CLEAN_SHARD_CAPACITY {
                            by_shard[shard].push((idx, DirtyState::Data(buf)));
                        } else if recycled.len() + state.free_bufs.len() < MAX_FREE_BLOCK_BUFS {
                            recycled.push(buf);
                        }
                    }
                    DirtyState::Deleted => {
                        if self.clean_shard_counts[shard].load(Ordering::Relaxed) > 0 {
                            by_shard[shard].push((idx, DirtyState::Deleted));
                        }
                    }
                }
            } else if let DirtyState::Data(buf) = ds
                && recycled.len() + state.free_bufs.len() < MAX_FREE_BLOCK_BUFS
            {
                recycled.push(buf);
            }
        }
        for (shard_idx, entries) in by_shard.into_iter().enumerate() {
            if entries.is_empty() {
                continue;
            }
            let mut cache = lock_or_recover(&self.clean_shards[shard_idx]);
            for (idx, ds) in entries {
                match ds {
                    DirtyState::Data(buf) => {
                        if let Some(old) = cache.insert_boxed(idx, buf)
                            && recycled.len() + state.free_bufs.len() < MAX_FREE_BLOCK_BUFS
                        {
                            recycled.push(old);
                        }
                    }
                    DirtyState::Deleted => {
                        cache.invalidate(idx);
                    }
                }
            }
            self.clean_shard_counts[shard_idx].store(cache.len(), Ordering::Relaxed);
        }
        for buf in recycled {
            state.recycle_buf(buf);
        }
        Ok(())
    }
}

impl BlockDevice for SqliteCowDisk {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        false
    }

    fn flags(&self) -> u32 {
        F_FLUSH | F_DISCARD | F_WRITE_ZEROES | F_ANY_CPU_RW
    }

    fn read_at(&self, mut off: u64, mut dst: &mut [u8]) -> io::Result<()> {
        if off
            .checked_add(dst.len() as u64)
            .is_none_or(|e| e > self.size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read outside disk",
            ));
        }
        let state = read_or_recover(&self.dirty);
        if state.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        let mut scratch = [0u8; COMPACT_BLOCK_SIZE];
        while !dst.is_empty() {
            let blk = off / COMPACT_BLOCK_SIZE as u64;
            let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
            let take = (COMPACT_BLOCK_SIZE - in_blk).min(dst.len());
            self.read_block_with_dirty_lock(&state, blk, &mut scratch)?;
            dst[..take].copy_from_slice(&scratch[in_blk..in_blk + take]);
            off += take as u64;
            dst = &mut dst[take..];
        }
        Ok(())
    }

    fn read_streaming(
        &self,
        mut off: u64,
        mut len: usize,
        sink: &mut dyn FnMut(&[u8]),
        zero_sink: &mut dyn FnMut(usize),
    ) -> io::Result<()> {
        if off
            .checked_add(len as u64)
            .is_none_or(|e| e > self.size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read outside disk",
            ));
        }
        let state = read_or_recover(&self.dirty);
        if state.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        let mut scratch = [0u8; COMPACT_BLOCK_SIZE];
        let mut batch_rows: Vec<(u64, Option<Box<[u8; COMPACT_BLOCK_SIZE]>>)> = Vec::new();
        let mut zero_run = 0usize;
        while len > 0 {
            let blk = off / COMPACT_BLOCK_SIZE as u64;
            let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
            let take = (COMPACT_BLOCK_SIZE - in_blk).min(len);
            if let Some(ds) = state.get_pending(blk) {
                match ds {
                    DirtyState::Data(buf) => {
                        if zero_run > 0 {
                            zero_sink(zero_run);
                            zero_run = 0;
                        }
                        sink(&buf[in_blk..in_blk + take]);
                    }
                    DirtyState::Deleted => {
                        zero_run += take;
                    }
                }
            } else if !state.stored.contains(&blk) {
                zero_run += take;
            } else {
                let shard = &self.clean_shards[Self::shard_index(blk)];
                let hit = {
                    let mut cache = lock_or_recover(shard);
                    if let Some(cached) = cache.get(blk) {
                        if zero_run > 0 {
                            zero_sink(zero_run);
                            zero_run = 0;
                        }
                        sink(&cached[in_blk..in_blk + take]);
                        true
                    } else {
                        false
                    }
                };
                if !hit {
                    // Check if at least one more contiguous stored block in this request is also
                    // cold so we can batch the whole run in a single SQLite B-tree range scan.
                    let last_req_blk = (off + len as u64 - 1) / COMPACT_BLOCK_SIZE as u64;
                    let max_batch_end = last_req_blk.min(blk.saturating_add(SQLITE_READ_BATCH_MAX - 1));
                    let mut run_end = blk;
                    while run_end < max_batch_end {
                        let next_blk = run_end + 1;
                        if state.get_pending(next_blk).is_some()
                            || !state.stored.contains(&next_blk)
                        {
                            break;
                        }
                        run_end = next_blk;
                    }
                    if run_end > blk {
                        {
                            let db = lock_or_recover(&self.db);
                            Self::query_blocks_range_from_db(&db, blk, run_end, &mut batch_rows)?;
                        }
                        let mut row_pos = 0usize;
                        for cur_blk in blk..=run_end {
                            let cur_in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
                            let cur_take = (COMPACT_BLOCK_SIZE - cur_in_blk).min(len);
                            let cur_shard = &self.clean_shards[Self::shard_index(cur_blk)];
                            if row_pos < batch_rows.len() && batch_rows[row_pos].0 == cur_blk {
                                let (_, entry) = &mut batch_rows[row_pos];
                                row_pos += 1;
                                if let Some(boxed) = entry.take() {
                                    if zero_run > 0 {
                                        zero_sink(zero_run);
                                        zero_run = 0;
                                    }
                                    sink(&boxed[cur_in_blk..cur_in_blk + cur_take]);
                                    let mut cache = lock_or_recover(cur_shard);
                                    let _ = cache.insert_boxed(cur_blk, boxed);
                                    self.clean_shard_counts[Self::shard_index(cur_blk)]
                                        .store(cache.len(), Ordering::Relaxed);
                                } else {
                                    zero_run += cur_take;
                                    let mut cache = lock_or_recover(cur_shard);
                                    cache.insert_zero(cur_blk);
                                    self.clean_shard_counts[Self::shard_index(cur_blk)]
                                        .store(cache.len(), Ordering::Relaxed);
                                }
                            } else {
                                zero_run += cur_take;
                            }
                            off += cur_take as u64;
                            len -= cur_take;
                        }
                        continue;
                    }

                    let kind = {
                        let db = lock_or_recover(&self.db);
                        Self::query_block_from_db(&db, blk, &mut scratch)?
                    };
                    match kind {
                        SqliteReadKind::Data => {
                            if zero_run > 0 {
                                zero_sink(zero_run);
                                zero_run = 0;
                            }
                            sink(&scratch[in_blk..in_blk + take]);
                            let mut cache = lock_or_recover(shard);
                            cache.insert_slice(blk, &scratch);
                            self.clean_shard_counts[Self::shard_index(blk)]
                                .store(cache.len(), Ordering::Relaxed);
                        }
                        SqliteReadKind::EmptyZero => {
                            zero_run += take;
                            let mut cache = lock_or_recover(shard);
                            cache.insert_zero(blk);
                            self.clean_shard_counts[Self::shard_index(blk)]
                                .store(cache.len(), Ordering::Relaxed);
                        }
                        SqliteReadKind::Missing => {
                            zero_run += take;
                        }
                    }
                }
            }
            off += take as u64;
            len -= take;
        }
        if zero_run > 0 {
            zero_sink(zero_run);
        }
        Ok(())
    }

    fn write_at(&self, mut off: u64, mut src: &[u8]) -> io::Result<()> {
        if off
            .checked_add(src.len() as u64)
            .is_none_or(|e| e > self.size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write outside disk",
            ));
        }
        let mut state = write_or_recover(&self.dirty);
        if state.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        let mut first_touched: Option<u64> = None;
        let mut last_touched: u64 = 0;
        let mut touched_shards: u16 = 0;
        let loop_res: io::Result<()> = (|| {
            while !src.is_empty() {
                let blk = off / COMPACT_BLOCK_SIZE as u64;
                let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
                let take = (COMPACT_BLOCK_SIZE - in_blk).min(src.len());
                if in_blk == 0 && take == COMPACT_BLOCK_SIZE {
                    if is_zero_slice(&src[..take]) {
                        if state.is_stored_or_flushing_data(blk) {
                            state.dirty.insert(blk, DirtyState::Deleted);
                        } else {
                            state.dirty.remove(&blk);
                        }
                    } else if let Some(DirtyState::Data(buf)) = state.dirty.get_mut(&blk) {
                        buf.copy_from_slice(&src[..take]);
                    } else {
                        let mut buf = state.alloc_buf();
                        buf.copy_from_slice(&src[..take]);
                        state.dirty.insert(blk, DirtyState::Data(buf));
                    }
                } else if let Some(DirtyState::Data(buf)) = state.dirty.get_mut(&blk) {
                    buf[in_blk..in_blk + take].copy_from_slice(&src[..take]);
                    if is_zero_slice(buf.as_slice()) {
                        if state.is_stored_or_flushing_data(blk) {
                            if let Some(DirtyState::Data(old)) =
                                state.dirty.insert(blk, DirtyState::Deleted)
                            {
                                state.recycle_buf(old);
                            }
                        } else if let Some(DirtyState::Data(old)) = state.dirty.remove(&blk) {
                            state.recycle_buf(old);
                        }
                    }
                } else {
                    let mut buf = state.alloc_buf();
                    self.read_block_with_dirty_lock(&state, blk, &mut buf)?;
                    buf[in_blk..in_blk + take].copy_from_slice(&src[..take]);
                    if is_zero_slice(buf.as_slice()) {
                        state.recycle_buf(buf);
                        if state.is_stored_or_flushing_data(blk) {
                            state.dirty.insert(blk, DirtyState::Deleted);
                        } else {
                            state.dirty.remove(&blk);
                        }
                    } else {
                        state.dirty.insert(blk, DirtyState::Data(buf));
                    }
                }
                if first_touched.is_none() {
                    first_touched = Some(blk);
                }
                last_touched = blk;
                touched_shards |= 1u16 << Self::shard_index(blk);
                off += take as u64;
                src = &src[take..];
            }
            Ok(())
        })();
        if let Some(start_blk) = first_touched {
            self.invalidate_clean_range(start_blk, last_touched, touched_shards);
        }
        loop_res?;
        let need_flush = state.dirty.len() > DIRTY_FLUSH_THRESHOLD;
        drop(state);
        if need_flush {
            self.flush_nonblocking()?;
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        self.flush_nonblocking()
    }

    fn discard(&self, off: u64, len: u64) -> io::Result<()> {
        self.write_zeroes(off, len)
    }

    fn write_zeroes(&self, mut off: u64, mut len: u64) -> io::Result<()> {
        if off.checked_add(len).is_none_or(|e| e > self.size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write_zeroes outside disk",
            ));
        }
        let mut state = write_or_recover(&self.dirty);
        if state.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        let mut first_touched: Option<u64> = None;
        let mut last_touched: u64 = 0;
        let mut touched_shards: u16 = 0;
        let mut mark_touched = |blk: u64| {
            if first_touched.is_none() {
                first_touched = Some(blk);
            }
            last_touched = blk;
            touched_shards |= 1u16 << Self::shard_index(blk);
        };
        let loop_res: io::Result<()> = (|| {
            while len > 0 {
                let blk = off / COMPACT_BLOCK_SIZE as u64;
                let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
                let take = ((COMPACT_BLOCK_SIZE - in_blk) as u64).min(len) as usize;
                if in_blk == 0 && take == COMPACT_BLOCK_SIZE {
                    if state.is_stored_or_flushing_data(blk) {
                        state.dirty.insert(blk, DirtyState::Deleted);
                        mark_touched(blk);
                    } else if state.dirty.remove(&blk).is_some() {
                        mark_touched(blk);
                    }
                } else if let Some(DirtyState::Data(buf)) = state.dirty.get_mut(&blk) {
                    buf[in_blk..in_blk + take].fill(0);
                    if is_zero_slice(buf.as_slice()) {
                        if state.is_stored_or_flushing_data(blk) {
                            state.dirty.insert(blk, DirtyState::Deleted);
                        } else {
                            state.dirty.remove(&blk);
                        }
                    }
                    mark_touched(blk);
                } else if state.get_pending(blk).is_some() || state.stored.contains(&blk) {
                    let mut buf = Box::new([0u8; COMPACT_BLOCK_SIZE]);
                    self.read_block_with_dirty_lock(&state, blk, &mut buf)?;
                    buf[in_blk..in_blk + take].fill(0);
                    if is_zero_slice(buf.as_slice()) {
                        if state.is_stored_or_flushing_data(blk) {
                            state.dirty.insert(blk, DirtyState::Deleted);
                        } else {
                            state.dirty.remove(&blk);
                        }
                    } else {
                        state.dirty.insert(blk, DirtyState::Data(buf));
                    }
                    mark_touched(blk);
                }
                off += take as u64;
                len -= take as u64;
            }
            Ok(())
        })();
        if let Some(start_blk) = first_touched {
            self.invalidate_clean_range(start_blk, last_touched, touched_shards);
        }
        loop_res?;
        let need_flush = state.dirty.len() > DIRTY_FLUSH_THRESHOLD;
        drop(state);
        if need_flush {
            self.flush_nonblocking()?;
        }
        Ok(())
    }

    fn close(&self) {
        let _ = self.flush_nonblocking();
        let conn_to_close = {
            let _flush_guard = lock_or_recover(&self.flush_lock);
            let mut state = write_or_recover(&self.dirty);
            if !state.closed && !state.dirty.is_empty() {
                let batch = std::mem::take(&mut state.dirty);
                let _ = self.commit_batch_to_sqlite(&batch);
            }
            state.closed = true;
            state.free_bufs.clear();
            let conn = lock_or_recover(&self.db).conn.take();
            for (idx, shard) in self.clean_shards.iter().enumerate() {
                lock_or_recover(shard).clear();
                self.clean_shard_counts[idx].store(0, Ordering::Relaxed);
            }
            conn
        };
        if let Some(conn) = conn_to_close {
            let _ =
                conn.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);");
            drop(conn);
        }
        if let Some(lock) = lock_or_recover(&self.lock).take() {
            lock.release();
        }
    }
}

impl Drop for SqliteCowDisk {
    fn drop(&mut self) {
        self.close();
    }
}

/// Open (or lazily seed and open) a persistent data disk at `disk_path`:
/// - Legacy raw ext4 images (non-SQLite) remain readable/writable via [`RawFileDisk`].
/// - New and existing compact SQLite sparse disks use [`SqliteCowDisk`] (~2-4 MiB on disk
///   for a 4 GiB logical ext4 volume).
pub(crate) fn open_persistent_data_disk(
    disk_path: &Path,
    template: &[u8],
) -> Result<Arc<dyn BlockDevice>> {
    let lock = DiskLockGuard::acquire(disk_path)?;
    let is_empty_file =
        disk_path.exists() && fs::metadata(disk_path).is_ok_and(|m| m.len() == 0);
    if disk_path.exists() && !is_empty_file && !is_sqlite_file(disk_path) {
        let disk = RawFileDisk::open(disk_path, lock)?;
        return Ok(Arc::new(disk));
    }
    let disk = SqliteCowDisk::open_locked(disk_path, template, lock)?;
    Ok(Arc::new(disk))
}

/// Open an empty 64-shard sparse in-memory [`BlockDevice`] (`EphemeralRamDisk`) with a hard
/// `quota_bytes` resident memory cap, `0.00 ms` flush, and zero SQLite overhead for ephemeral
/// scratch disks.
#[allow(dead_code)]
pub(crate) fn open_ephemeral_ram_disk(
    size_bytes: u64,
    quota_bytes: usize,
) -> Result<Arc<dyn BlockDevice>> {
    let disk = super::ram_disk::EphemeralRamDisk::new(size_bytes, quota_bytes)?;
    Ok(Arc::new(disk))
}

/// Open an ephemeral 64-shard sparse in-memory [`BlockDevice`] seeded from a `KWSPARS1`
/// (raw or gzip) template while enforcing a hard `quota_bytes` resident memory cap.
#[allow(dead_code)]
pub(crate) fn open_ephemeral_ram_disk_from_kwsparse(
    template: &[u8],
    quota_bytes: usize,
) -> Result<Arc<dyn BlockDevice>> {
    let disk = super::ram_disk::EphemeralRamDisk::from_kwsparse(template, quota_bytes)?;
    Ok(Arc::new(disk))
}

/// Open a lazy on-demand HTTP-Range sparse-file EROFS [`BlockDevice`] (`LazyRangeDisk`) with
/// zero-overhead passthrough to `BlockDevice` (`F_RO | F_ANY_CPU`).
#[allow(dead_code)]
pub(crate) fn open_lazy_erofs_disk(
    config: super::lazy_erofs::LazyRangeDiskConfig,
    fetcher: Arc<dyn super::lazy_erofs::ChunkFetcher>,
) -> Result<Arc<dyn BlockDevice>> {
    let disk = super::lazy_erofs::LazyRangeDisk::open(config, fetcher)?;
    Ok(Arc::new(disk))
}

// ==================== DAX Zero-Double-Cache Read-Only Disk (/dev/wda) ====================

#[allow(dead_code)]
enum DaxDiskBacking {
    /// Active zero-copy `MAP_SHARED | PROT_READ` DAX window with transparent fallback if all
    /// aperture slots are momentarily pinned (`DaxError::AllSlotsPinned`).
    Dax {
        window: dax_ro::DaxRoWindow,
        fallback: ReadOnlyFileDisk,
    },
    /// Automatic fallback when running on non-zero-copy hosts (e.g. Windows), empty files, or
    /// when the supplied [`dax_ro::DaxAperture`] is full/unavailable.
    Fallback(ReadOnlyFileDisk),
}

/// Read-only [`BlockDevice`] backed by [`dax_ro::DaxRoWindow`] + [`dax_ro::DaxAperture`] with
/// automatic fallback to [`ReadOnlyFileDisk`].
///
/// Maps read-only `.erofs` images (`alpine.erofs`, `debian.erofs`) through a deduplicated
/// [`dax_ro::DaxFileHandle`] into hardware-enforced `PROT_READ` `MAP_SHARED` OS page-cache
/// slots so multiple concurrent VMs share a single physical OS page-cache copy with zero `pread`
/// syscalls and zero per-VM buffer duplication.
#[allow(dead_code)]
pub(crate) struct DaxReadOnlyFileDisk {
    handle: Arc<dax_ro::DaxFileHandle>,
    backing: DaxDiskBacking,
}

#[allow(dead_code)]
impl DaxReadOnlyFileDisk {
    /// Open `path` strictly read-only via the shared [`dax_ro::DaxFileHandle`] registry and attach
    /// it to `aperture` (or a fresh owned `DaxAperture` when `None`), falling back cleanly to
    /// [`ReadOnlyFileDisk`] on Windows or when the aperture is unavailable/full.
    pub(crate) fn open(
        path: &Path,
        aperture: Option<Arc<dax_ro::DaxAperture>>,
    ) -> Result<Self> {
        let handle = dax_ro::DaxFileHandle::open_shared(path)
            .map_err(|e| format_err!("open DAX read-only disk {}: {e}", path.display()))?;
        Self::from_handle(handle, aperture)
    }

    /// Wrap an already-opened read-only host [`File`] in a [`DaxReadOnlyFileDisk`], deduplicating
    /// by inode on Unix and automatically falling back to [`ReadOnlyFileDisk`] if DAX is
    /// unavailable.
    pub(crate) fn from_file(
        file: Arc<File>,
        aperture: Option<Arc<dax_ro::DaxAperture>>,
    ) -> Result<Self> {
        let handle = dax_ro::DaxFileHandle::from_file(file)
            .map_err(|e| format_err!("register DAX read-only disk file: {e}"))?;
        Self::from_handle(handle, aperture)
    }

    /// Attach an existing shared [`dax_ro::DaxFileHandle`] into `aperture` (or a new owned
    /// default aperture when `None`), automatically falling back to [`ReadOnlyFileDisk`] on
    /// non-zero-copy platforms, zero-byte files, or when aperture registration fails.
    pub(crate) fn from_handle(
        handle: Arc<dax_ro::DaxFileHandle>,
        aperture: Option<Arc<dax_ro::DaxAperture>>,
    ) -> Result<Self> {
        let fallback = ReadOnlyFileDisk::from_file(Arc::clone(handle.file()))?;
        let backing = if dax_ro::supports_zero_copy_dax() && !handle.is_empty() {
            let resolved_aperture = match aperture {
                Some(ap) => Some(ap),
                None => dax_ro::DaxAperture::new_owned(dax_ro::DaxConfig::tiny_256())
                    .ok()
                    .map(Arc::new),
            };
            match resolved_aperture
                .and_then(|ap| dax_ro::DaxRoWindow::attach(ap, Arc::clone(&handle)).ok())
            {
                Some(window) => DaxDiskBacking::Dax { window, fallback },
                None => DaxDiskBacking::Fallback(fallback),
            }
        } else {
            DaxDiskBacking::Fallback(fallback)
        };
        Ok(Self { handle, backing })
    }

    /// Shared deduplicated [`dax_ro::DaxFileHandle`] backing this read-only disk.
    #[inline]
    pub(crate) fn file_handle(&self) -> &Arc<dax_ro::DaxFileHandle> {
        &self.handle
    }

    /// Returns `true` when zero-copy `PROT_READ` DAX window reads are active (`false` in fallback
    /// mode).
    #[inline]
    pub(crate) fn is_dax_active(&self) -> bool {
        matches!(self.backing, DaxDiskBacking::Dax { .. })
    }

    /// Expose [`dax_ro::DaxWindowInfo`] so guest/host code can map read-only blocks zero-copy
    /// directly from the shared DAX aperture (`None` when running in fallback mode).
    #[inline]
    pub(crate) fn dax_window_info(&self) -> Option<dax_ro::DaxWindowInfo> {
        match &self.backing {
            DaxDiskBacking::Dax { window, .. } => Some(window.window_info()),
            DaxDiskBacking::Fallback(_) => None,
        }
    }

    /// Access the underlying [`dax_ro::DaxRoWindow`] when DAX is active.
    #[inline]
    pub(crate) fn dax_window(&self) -> Option<&dax_ro::DaxRoWindow> {
        match &self.backing {
            DaxDiskBacking::Dax { window, .. } => Some(window),
            DaxDiskBacking::Fallback(_) => None,
        }
    }

    /// Snapshot live DAX telemetry from the bound aperture (`None` when running in fallback mode).
    #[inline]
    pub(crate) fn dax_stats(&self) -> Option<dax_ro::DaxStatsSnapshot> {
        match &self.backing {
            DaxDiskBacking::Dax { window, .. } => Some(window.stats()),
            DaxDiskBacking::Fallback(_) => None,
        }
    }
}

impl BlockDevice for DaxReadOnlyFileDisk {
    fn size(&self) -> u64 {
        self.handle.len()
    }

    fn read_only(&self) -> bool {
        true
    }

    fn flags(&self) -> u32 {
        F_RO | F_ANY_CPU
    }

    fn read_at(&self, off: u64, dst: &mut [u8]) -> io::Result<()> {
        match &self.backing {
            DaxDiskBacking::Dax { window, fallback } => match window.read_at(off, dst) {
                Ok(()) => Ok(()),
                Err(dax_ro::DaxError::AllSlotsPinned) => fallback.read_at(off, dst),
                Err(dax_ro::DaxError::OutOfBounds { .. }) => Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading DAX block device",
                )),
                Err(dax_ro::DaxError::Io(e)) => Err(e),
                Err(other) => Err(io::Error::other(other.to_string())),
            },
            DaxDiskBacking::Fallback(fallback) => fallback.read_at(off, dst),
        }
    }

    fn read_streaming(
        &self,
        off: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]),
        zero_sink: &mut dyn FnMut(usize),
    ) -> io::Result<()> {
        match &self.backing {
            DaxDiskBacking::Dax { window, fallback } => {
                let mut emitted = 0usize;
                match window.read_streaming(off, len, &mut |chunk| {
                    emitted += chunk.len();
                    sink(chunk);
                }) {
                    Ok(()) => Ok(()),
                    Err(dax_ro::DaxError::AllSlotsPinned) => fallback.read_streaming(
                        off + emitted as u64,
                        len - emitted,
                        sink,
                        zero_sink,
                    ),
                    Err(dax_ro::DaxError::OutOfBounds { .. }) => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "read outside disk",
                    )),
                    Err(dax_ro::DaxError::Io(e)) => Err(e),
                    Err(other) => Err(io::Error::other(other.to_string())),
                }
            }
            DaxDiskBacking::Fallback(fallback) => {
                fallback.read_streaming(off, len, sink, zero_sink)
            }
        }
    }

    fn write_at(&self, _off: u64, _src: &[u8]) -> io::Result<()> {
        Err(erofs_error())
    }

    fn flush(&self) -> io::Result<()> {
        Ok(())
    }

    fn discard(&self, _off: u64, _len: u64) -> io::Result<()> {
        Err(erofs_error())
    }

    fn write_zeroes(&self, _off: u64, _len: u64) -> io::Result<()> {
        Err(erofs_error())
    }

    fn close(&self) {}
}

/// Open a read-only `.erofs` image as a zero-double-cache [`DaxReadOnlyFileDisk`] (automatically
/// sharing one deduplicated [`dax_ro::DaxFileHandle`] and host OS page-cache copy across
/// concurrent VMs, with clean automatic fallback to [`ReadOnlyFileDisk`] on Windows or when DAX
/// aperture resources are unavailable).
#[allow(dead_code)]
pub(crate) fn open_dax_readonly_disk(
    path: &Path,
    aperture: Option<Arc<dax_ro::DaxAperture>>,
) -> Result<Arc<DaxReadOnlyFileDisk>> {
    Ok(Arc::new(DaxReadOnlyFileDisk::open(path, aperture)?))
}

// ==================== Lock-Free Shared I/O Ring Block Adapter & Driver ====================

#[allow(dead_code)]
#[inline]
fn io_error_to_linux_errno(err: &io::Error) -> i32 {
    #[cfg(unix)]
    if let Some(raw) = err.raw_os_error() {
        if raw == libc::EROFS {
            return io_ring::EROFS;
        }
        if raw == libc::ENOSPC {
            return io_ring::ENOSPC;
        }
        if raw == libc::EINVAL {
            return io_ring::EINVAL;
        }
        if raw == libc::EAGAIN {
            return io_ring::EAGAIN;
        }
        if raw == libc::ENODEV {
            return io_ring::ENODEV;
        }
        if raw == libc::EFAULT {
            return io_ring::EFAULT;
        }
        if raw == libc::EOPNOTSUPP {
            return io_ring::EOPNOTSUPP;
        }
        if raw == libc::EMSGSIZE {
            return io_ring::EMSGSIZE;
        }
    }
    match err.kind() {
        io::ErrorKind::StorageFull => io_ring::ENOSPC,
        io::ErrorKind::ReadOnlyFilesystem | io::ErrorKind::PermissionDenied => io_ring::EROFS,
        io::ErrorKind::InvalidInput => io_ring::EINVAL,
        io::ErrorKind::WouldBlock => io_ring::EAGAIN,
        io::ErrorKind::Unsupported => io_ring::EOPNOTSUPP,
        _ => io_ring::EIO,
    }
}

/// Atomic runtime telemetry snapshot for [`IoRingBlockAdapter`] / [`IoRingBlockDriver`].
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct IoRingBlockStats {
    pub ops_drained: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub flushes: u64,
    pub discards: u64,
    pub write_zeroes: u64,
    pub kicks: u64,
    pub irqs_raised: u64,
    pub irqs_suppressed: u64,
}

/// Lock-free [`io_ring::IoRingBlockBackend`] adapter draining batched [`io_ring::IoSqe`] commands
/// (`READ` / `WRITE` / `FLUSH` / `DISCARD` / `WRITE_ZEROES` / `NOP`) directly against any slice of
/// `Arc<dyn BlockDevice>` with zero per-op host-call lock overhead.
#[allow(dead_code)]
pub(crate) struct IoRingBlockAdapter {
    devices: Box<[Arc<dyn BlockDevice>]>,
    ops_drained: AtomicU64,
    bytes_read: AtomicU64,
    bytes_written: AtomicU64,
    flushes: AtomicU64,
    discards: AtomicU64,
    write_zeroes: AtomicU64,
    kicks: AtomicU64,
    irqs_raised: AtomicU64,
    irqs_suppressed: AtomicU64,
}

#[allow(dead_code)]
impl IoRingBlockAdapter {
    /// Construct a multi-device block I/O ring adapter (`dev_id = 0..devices.len()`).
    pub(crate) fn new(devices: Vec<Arc<dyn BlockDevice>>) -> Self {
        Self {
            devices: devices.into_boxed_slice(),
            ops_drained: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
            flushes: AtomicU64::new(0),
            discards: AtomicU64::new(0),
            write_zeroes: AtomicU64::new(0),
            kicks: AtomicU64::new(0),
            irqs_raised: AtomicU64::new(0),
            irqs_suppressed: AtomicU64::new(0),
        }
    }

    /// Construct a single-device block I/O ring adapter bound to `dev_id = 0`.
    pub(crate) fn single(dev: Arc<dyn BlockDevice>) -> Self {
        Self::new(vec![dev])
    }

    /// Number of attached block devices (`dev_id < device_count()`).
    #[inline]
    pub(crate) fn device_count(&self) -> usize {
        self.devices.len()
    }

    /// Drain up to `max_batch` block SQEs in one-shot `kick()` mode (bracketing execution with
    /// `RING_F_HOST_POLLING` + Dekker re-check and adaptive `RING_F_EVENT_IDX` /
    /// `RING_F_GUEST_NEED_IRQ` IRQ suppression).
    pub(crate) fn drain_ring(
        &self,
        ring: &io_ring::SharedIoRing<'_>,
        max_batch: u32,
    ) -> io_ring::KickReport {
        self.kicks.fetch_add(1, Ordering::Relaxed);
        let report = ring.drain_block_batch(self, max_batch);
        self.record_report(report);
        report
    }

    /// Drain up to `max_batch` block SQEs while the caller holds `RING_F_HOST_POLLING` across
    /// continuous polling iterations (suppressing guest kicks with zero polling-flag churn).
    pub(crate) fn drain_ring_polling(
        &self,
        ring: &io_ring::SharedIoRing<'_>,
        max_batch: u32,
    ) -> io_ring::KickReport {
        let report = ring.drain_block_batch_with_mode(self, max_batch, false);
        self.record_report(report);
        report
    }

    /// Drain all currently pending block SQEs in bounded batches of `max_batch`, accumulating
    /// completion counts and preserving any coalesced `need_guest_irq` requirement.
    pub(crate) fn drain_all(
        &self,
        ring: &io_ring::SharedIoRing<'_>,
        max_batch: u32,
    ) -> io_ring::KickReport {
        let mut total = io_ring::KickReport::default();
        loop {
            let step = self.drain_ring(ring, max_batch);
            total.drained = total.drained.saturating_add(step.drained);
            total.posted_cqes = total.posted_cqes.saturating_add(step.posted_cqes);
            total.fault_rejects = total.fault_rejects.saturating_add(step.fault_rejects);
            total.need_guest_irq |= step.need_guest_irq;
            total.more_sqes_pending = step.more_sqes_pending;
            if step.drained == 0 || !step.more_sqes_pending {
                break;
            }
        }
        total
    }

    #[inline]
    fn record_report(&self, report: io_ring::KickReport) {
        if report.drained > 0 {
            self.ops_drained
                .fetch_add(u64::from(report.drained), Ordering::Relaxed);
        }
        if report.posted_cqes > 0 {
            if report.need_guest_irq {
                self.irqs_raised.fetch_add(1, Ordering::Relaxed);
            } else {
                self.irqs_suppressed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Snapshot current block I/O ring adapter telemetry.
    pub(crate) fn stats(&self) -> IoRingBlockStats {
        IoRingBlockStats {
            ops_drained: self.ops_drained.load(Ordering::Relaxed),
            bytes_read: self.bytes_read.load(Ordering::Relaxed),
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
            flushes: self.flushes.load(Ordering::Relaxed),
            discards: self.discards.load(Ordering::Relaxed),
            write_zeroes: self.write_zeroes.load(Ordering::Relaxed),
            kicks: self.kicks.load(Ordering::Relaxed),
            irqs_raised: self.irqs_raised.load(Ordering::Relaxed),
            irqs_suppressed: self.irqs_suppressed.load(Ordering::Relaxed),
        }
    }
}

impl io_ring::IoRingBlockBackend for IoRingBlockAdapter {
    #[inline]
    fn disk_size(&self, dev_id: u16) -> Option<u64> {
        self.devices.get(dev_id as usize).map(|d| d.size())
    }

    #[inline]
    fn is_read_only(&self, dev_id: u16) -> bool {
        self.devices
            .get(dev_id as usize)
            .is_none_or(|d| d.read_only())
    }

    fn read_streaming(
        &self,
        dev_id: u16,
        off: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]),
        zero_sink: &mut dyn FnMut(usize),
    ) -> std::result::Result<(), i32> {
        let dev = self
            .devices
            .get(dev_id as usize)
            .ok_or(io_ring::ENODEV)?;
        dev.read_streaming(off, len, sink, zero_sink)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        self.bytes_read.fetch_add(len as u64, Ordering::Relaxed);
        Ok(())
    }

    fn write_at(
        &self,
        dev_id: u16,
        off: u64,
        src: &[u8],
    ) -> std::result::Result<(), i32> {
        let dev = self
            .devices
            .get(dev_id as usize)
            .ok_or(io_ring::ENODEV)?;
        dev.write_at(off, src)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        self.bytes_written
            .fetch_add(src.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn flush(&self, dev_id: u16) -> std::result::Result<(), i32> {
        let dev = self
            .devices
            .get(dev_id as usize)
            .ok_or(io_ring::ENODEV)?;
        dev.flush().map_err(|e| io_error_to_linux_errno(&e))?;
        self.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn discard(&self, dev_id: u16, off: u64, len: u64) -> std::result::Result<(), i32> {
        let dev = self
            .devices
            .get(dev_id as usize)
            .ok_or(io_ring::ENODEV)?;
        dev.discard(off, len)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        self.discards.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn write_zeroes(&self, dev_id: u16, off: u64, len: u64) -> std::result::Result<(), i32> {
        let dev = self
            .devices
            .get(dev_id as usize)
            .ok_or(io_ring::ENODEV)?;
        dev.write_zeroes(off, len)
            .map_err(|e| io_error_to_linux_errno(&e))?;
        self.write_zeroes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// Composable block I/O ring driver combining [`IoRingBlockAdapter`] with a coalesced guest IRQ
/// delivery hook (`WASM_IRQ_IO_RING`).
#[allow(dead_code)]
pub(crate) struct IoRingBlockDriver {
    adapter: IoRingBlockAdapter,
    raise_irq: Arc<dyn Fn() + Send + Sync>,
    max_batch: u32,
}

#[allow(dead_code)]
impl IoRingBlockDriver {
    pub(crate) fn new(
        devices: Vec<Arc<dyn BlockDevice>>,
        raise_irq: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            adapter: IoRingBlockAdapter::new(devices),
            raise_irq,
            max_batch: io_ring::IO_RING_MAX_BATCH,
        }
    }

    pub(crate) fn single(
        dev: Arc<dyn BlockDevice>,
        raise_irq: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self::new(vec![dev], raise_irq)
    }

    pub(crate) fn with_max_batch(mut self, max_batch: u32) -> Self {
        self.max_batch = max_batch.clamp(1, io_ring::IO_RING_MAX_CAP);
        self
    }

    #[inline]
    pub(crate) fn adapter(&self) -> &IoRingBlockAdapter {
        &self.adapter
    }

    /// Handle a guest `wasm_io_ring_kick()` call: drains a batch of SQEs directly against the
    /// bound [`BlockDevice`]s and fires `raise_irq` only when `report.need_guest_irq` is `true`.
    pub(crate) fn handle_kick(&self, ring: &io_ring::SharedIoRing<'_>) -> io_ring::KickReport {
        let report = self.adapter.drain_ring(ring, self.max_batch);
        if report.need_guest_irq {
            (self.raise_irq)();
        }
        report
    }

    /// Execute one non-blocking host-polling drain step while `RING_F_HOST_POLLING` is active.
    pub(crate) fn poll_once(&self, ring: &io_ring::SharedIoRing<'_>) -> io_ring::KickReport {
        let report = self.adapter.drain_ring_polling(ring, self.max_batch);
        if report.need_guest_irq {
            (self.raise_irq)();
        }
        report
    }

    #[inline]
    pub(crate) fn stats(&self) -> IoRingBlockStats {
        self.adapter.stats()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_kwsparse() -> Vec<u8> {
        let mut raw = KWSPARSE_MAGIC.to_vec();
        let size = (COMPACT_BLOCK_SIZE * 4) as u64;
        raw.extend_from_slice(&size.to_le_bytes());
        raw.extend_from_slice(&(COMPACT_BLOCK_SIZE as u32).to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&1u64.to_le_bytes()); // block index 1
        let mut blk = vec![0u8; COMPACT_BLOCK_SIZE];
        blk[..5].copy_from_slice(b"hello");
        raw.extend_from_slice(&blk);
        raw
    }

    #[test]
    fn sqlite_cow_disk_seeds_persists_discards_and_locks() {
        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("debian-data.img");
        let tpl = sample_kwsparse();

        let d1 = open_persistent_data_disk(&disk_path, &tpl).unwrap();
        assert!(is_sqlite_file(&disk_path));
        assert_eq!(d1.size(), (COMPACT_BLOCK_SIZE * 4) as u64);

        // Concurrent open in same process must be rejected by the lockfile.
        assert!(open_persistent_data_disk(&disk_path, &tpl).is_err());

        let mut buf = [0u8; 5];
        d1.read_at(COMPACT_BLOCK_SIZE as u64, &mut buf).unwrap();
        assert_eq!(&buf, b"hello");

        d1.write_at(100, b"world").unwrap();
        d1.discard(COMPACT_BLOCK_SIZE as u64, COMPACT_BLOCK_SIZE as u64)
            .unwrap();
        d1.flush().unwrap();
        d1.close();
        drop(d1);

        // Re-open after clean close and verify persistence + discard.
        let d2 = open_persistent_data_disk(&disk_path, &tpl).unwrap();
        d2.read_at(100, &mut buf).unwrap();
        assert_eq!(&buf, b"world");
        d2.read_at(COMPACT_BLOCK_SIZE as u64, &mut buf).unwrap();
        assert_eq!(&buf, &[0u8; 5]);
        d2.close();

        // Operations on a closed SQLite disk must fail with BrokenPipe.
        assert_eq!(
            d2.read_at(0, &mut buf).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            d2.write_at(0, b"fail").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            d2.flush().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn disk_lock_guard_normalizes_paths_and_waits_for_release() {
        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("shared.img");
        let alias_path = dir.path().join(".").join("shared.img");

        let g1 = DiskLockGuard::acquire(&disk_path).unwrap();
        // Equivalent normalized path must still be rejected in-process.
        assert!(DiskLockGuard::acquire(&alias_path).is_err());

        let wait_path = disk_path.clone();
        let waiter = std::thread::spawn(move || {
            DiskLockGuard::acquire_wait(&wait_path, Duration::from_secs(2))
        });
        std::thread::sleep(Duration::from_millis(80));
        g1.release();
        let g2 = waiter.join().unwrap().unwrap();
        g2.release();
    }

    #[test]
    fn disk_lock_guard_enforces_kernel_lock_and_rewrites_unlocked_stale_file() {
        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("kernel-locked.img");
        let lock_path = dir.path().join("kernel-locked.img.lock");

        // An unlocked stale lockfile (even with garbage or another PID) is taken over in-place.
        fs::write(&lock_path, b"stale-corrupt-payload").unwrap();
        let g1 = DiskLockGuard::acquire(&disk_path).unwrap();
        let payload: LockPayload =
            serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        assert_eq!(payload.pid, std::process::id());
        g1.release();

        // While an external handle holds an OS kernel lock on the lockfile, DiskLockGuard must
        // refuse to steal it even if the file contains a dead PID payload.
        let mut ext = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        ext.try_lock().unwrap();
        ext.set_len(0).unwrap();
        ext.write_all(br#"{"pid":99999999,"token":"dead","createdAt":0}"#)
            .unwrap();
        assert!(DiskLockGuard::acquire(&disk_path).is_err());

        // Releasing the OS kernel lock allows immediate acquisition.
        ext.unlock().unwrap();
        drop(ext);
        let g2 = DiskLockGuard::acquire(&disk_path).unwrap();
        g2.release();
    }

    #[test]
    fn mem_cow_disk_handles_reads_writes_and_discard() {
        let tpl = sample_kwsparse();
        let disk = MemCowDisk::from_kwsparse(&tpl).unwrap();
        let mut buf = [0u8; 5];
        disk.read_at(COMPACT_BLOCK_SIZE as u64, &mut buf).unwrap();
        assert_eq!(&buf, b"hello");
        disk.write_at(0, b"abcde").unwrap();
        disk.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"abcde");
        disk.discard(0, COMPACT_BLOCK_SIZE as u64).unwrap();
        disk.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, &[0u8; 5]);
    }

    #[test]
    fn sqlite_cow_disk_reads_zero_byte_empty_blob_as_zeros() {
        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("ts-compat.img");
        let tpl = sample_kwsparse();

        let d1 = open_persistent_data_disk(&disk_path, &tpl).unwrap();
        d1.close();
        drop(d1);

        // Insert a 0-byte BLOB matching TS SqliteOverlayStore's EMPTY_BLOCK sentinel.
        {
            let conn = Connection::open(&disk_path).unwrap();
            let empty_blob: &[u8] = &[];
            conn.execute(
                "INSERT OR REPLACE INTO blocks (idx, data) VALUES (?1, ?2)",
                params![2i64, empty_blob],
            )
            .unwrap();
        }

        let d2 = open_persistent_data_disk(&disk_path, &tpl).unwrap();
        let mut buf = [0xAAu8; 32];
        d2.read_at((COMPACT_BLOCK_SIZE * 2) as u64, &mut buf)
            .unwrap();
        assert_eq!(buf, [0u8; 32]);
        d2.close();
    }

    #[test]
    fn open_persistent_data_disk_reseeds_zero_byte_file_as_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("empty.img");
        File::create(&disk_path).unwrap();
        assert_eq!(fs::metadata(&disk_path).unwrap().len(), 0);

        let tpl = sample_kwsparse();
        let disk = open_persistent_data_disk(&disk_path, &tpl).unwrap();
        assert!(is_sqlite_file(&disk_path));
        assert_eq!(disk.size(), (COMPACT_BLOCK_SIZE * 4) as u64);
        let mut buf = [0u8; 5];
        disk.read_at(COMPACT_BLOCK_SIZE as u64, &mut buf).unwrap();
        assert_eq!(&buf, b"hello");
        disk.close();
    }

    #[test]
    fn raw_file_disk_rejects_io_after_close_and_ro_flags_include_any_cpu() {
        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("legacy-raw.img");
        fs::write(&raw_path, vec![0x5Au8; COMPACT_BLOCK_SIZE]).unwrap();

        let ro_file = Arc::new(File::open(&raw_path).unwrap());
        let ro_disk = ReadOnlyFileDisk::from_file(ro_file).unwrap();
        assert_eq!(ro_disk.flags(), F_RO | F_ANY_CPU);

        let tpl = sample_kwsparse();
        let disk = open_persistent_data_disk(&raw_path, &tpl).unwrap();
        assert!(!is_sqlite_file(&raw_path));
        let mut buf = [0u8; 4];
        disk.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0x5Au8; 4]);
        disk.close();

        assert_eq!(
            disk.read_at(0, &mut buf).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            disk.write_at(0, b"nope").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            disk.flush().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            disk.write_zeroes(0, 4).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            disk.discard(0, 4).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn mem_cow_disk_partial_zero_write_at_cap_does_not_fail() {
        let mut map = HashMap::new();
        let non_zero = [1u8; COMPACT_BLOCK_SIZE];
        map.insert(0, Box::new(non_zero));
        map.insert(1, Box::new(non_zero));
        let disk = MemCowDisk {
            size: 4 * COMPACT_BLOCK_SIZE as u64,
            max_blocks: 2,
            blocks: RwLock::new(map),
        };
        let unwritten_off = 2 * COMPACT_BLOCK_SIZE as u64 + 16;
        // Partial all-zero write into an unwritten block at capacity must succeed as a no-op.
        disk.write_at(unwritten_off, &[0u8; 64]).unwrap();
        assert_eq!(disk.blocks.read().unwrap().len(), 2);
        // Non-zero write into an unwritten block at capacity must still fail with StorageFull.
        assert_eq!(
            disk.write_at(unwritten_off, b"x").unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
    }

    #[test]
    fn decode_kwsparse_supports_multi_member_gzip_and_non_block_multiple_size() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let mut raw = KWSPARSE_MAGIC.to_vec();
        let size = (COMPACT_BLOCK_SIZE * 2 + 512) as u64; // non-block-multiple: 3 blocks via div_ceil
        raw.extend_from_slice(&size.to_le_bytes());
        raw.extend_from_slice(&(COMPACT_BLOCK_SIZE as u32).to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&2u64.to_le_bytes()); // tail block index 2 (valid with div_ceil)
        let mut blk = vec![0u8; COMPACT_BLOCK_SIZE];
        blk[..4].copy_from_slice(b"tail");
        raw.extend_from_slice(&blk);

        // Split raw stream across two concatenated gzip members.
        let split = KWSPARSE_HEADER + 8;
        let mut gz_combined = Vec::new();
        {
            let mut enc1 = GzEncoder::new(&mut gz_combined, Compression::fast());
            enc1.write_all(&raw[..split]).unwrap();
            enc1.finish().unwrap();
        }
        {
            let mut enc2 = GzEncoder::new(&mut gz_combined, Compression::fast());
            enc2.write_all(&raw[split..]).unwrap();
            enc2.finish().unwrap();
        }

        let img = decode_kwsparse_4k(&gz_combined).unwrap();
        assert_eq!(img.size, size);
        assert_eq!(img.blocks_4k.len(), 1);
        assert_eq!(img.blocks_4k[0].0, 2);
        assert_eq!(&img.blocks_4k[0].1[..4], b"tail");
    }

    #[test]
    fn read_streaming_matches_read_at_across_ro_mmap_mem_cow_and_sqlite_cow() {
        use std::cell::RefCell;

        let collect_stream = |dev: &dyn BlockDevice, off: u64, len: usize| -> (Vec<u8>, usize) {
            let out = RefCell::new(Vec::new());
            let zeros = RefCell::new(0usize);
            dev.read_streaming(
                off,
                len,
                &mut |chunk| out.borrow_mut().extend_from_slice(chunk),
                &mut |z| {
                    *zeros.borrow_mut() += z;
                    let mut v = out.borrow_mut();
                    let new_len = v.len() + z;
                    v.resize(new_len, 0);
                },
            )
            .unwrap();
            (out.into_inner(), zeros.into_inner())
        };

        let dir = tempfile::tempdir().unwrap();
        let ro_path = dir.path().join("ro-mmap.img");
        let ro_data: Vec<u8> = (0..(COMPACT_BLOCK_SIZE * 3 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        fs::write(&ro_path, &ro_data).unwrap();
        let ro_disk = ReadOnlyFileDisk::from_file(Arc::new(File::open(&ro_path).unwrap())).unwrap();
        #[cfg(unix)]
        assert!(ro_disk.mmap.is_some());

        let (streamed, zero_bytes) = collect_stream(&ro_disk, 17, ro_data.len() - 34);
        assert_eq!(zero_bytes, 0);
        assert_eq!(streamed, &ro_data[17..ro_data.len() - 17]);

        // MemCowDisk: sparse blocks invoke zero_sink, populated blocks invoke sink.
        let tpl = sample_kwsparse();
        let mem = MemCowDisk::from_kwsparse(&tpl).unwrap();
        mem.write_at(COMPACT_BLOCK_SIZE as u64 * 3 + 10, b"end!").unwrap();
        let mut expected = vec![0u8; mem.size() as usize];
        mem.read_at(0, &mut expected).unwrap();
        let (mem_streamed, mem_zeros) = collect_stream(&mem, 0, mem.size() as usize);
        assert_eq!(mem_streamed, expected);
        assert_eq!(mem_zeros, COMPACT_BLOCK_SIZE * 2);

        // SqliteCowDisk: exercises SQLite cold read, clean Clock cache hit, dirty data,
        // dirty deleted, and sparse absent blocks.
        let sq_path = dir.path().join("stream-sqlite.img");
        let sq = open_persistent_data_disk(&sq_path, &tpl).unwrap();
        sq.write_at(COMPACT_BLOCK_SIZE as u64 * 2 + 5, b"dirty").unwrap();
        sq.write_at(COMPACT_BLOCK_SIZE as u64 * 2 + 5, b"DIRTY").unwrap(); // in-place dirty overwrite
        sq.discard(0, COMPACT_BLOCK_SIZE as u64).unwrap();
        let mut sq_expected = vec![0u8; sq.size() as usize];
        sq.read_at(0, &mut sq_expected).unwrap();
        let (sq_streamed, sq_zeros) = collect_stream(sq.as_ref(), 0, sq.size() as usize);
        assert_eq!(sq_streamed, sq_expected);
        assert_eq!(sq_zeros, COMPACT_BLOCK_SIZE * 2);
        sq.close();
    }

    #[test]
    fn clean_block_cache_two_hand_clock_reuses_buffers_and_invalidates_o1() {
        let mut cache = CleanBlockCache::new(4);
        for blk in 0..4u64 {
            let mut buf = [0u8; COMPACT_BLOCK_SIZE];
            buf[0] = blk as u8;
            cache.insert_slice(blk, &buf);
        }
        assert_eq!(cache.slots.len(), 4);
        let ptrs_before: Vec<*const u8> = cache.slots.iter().map(|s| s.data.as_ptr()).collect();

        // Touch block 0 so it stays hot; insert new blocks triggering eviction with buffer reuse.
        assert_eq!(cache.get(0).unwrap()[0], 0);
        for blk in 4..8u64 {
            let mut buf = [0u8; COMPACT_BLOCK_SIZE];
            buf[0] = blk as u8;
            cache.insert_slice(blk, &buf);
        }
        assert_eq!(cache.slots.len(), 4);
        let ptrs_after: Vec<*const u8> = cache.slots.iter().map(|s| s.data.as_ptr()).collect();
        assert_eq!(
            ptrs_before, ptrs_after,
            "eviction must reuse Box<[u8; 4096]> buffers in-place without reallocating"
        );

        // Invalidate one entry and confirm next insert reuses the freed slot.
        let some_blk = *cache.index.keys().next().unwrap();
        cache.invalidate(some_blk);
        assert!(cache.get(some_blk).is_none());
        assert_eq!(cache.free_slots.len(), 1);
        cache.insert_zero(99);
        assert!(cache.free_slots.is_empty());
        assert_eq!(cache.get(99).unwrap()[0], 0);
        assert_eq!(cache.slots.len(), 4);
    }

    fn sample_kwsparse_blocks(total_blocks: usize) -> Vec<u8> {
        let mut raw = KWSPARSE_MAGIC.to_vec();
        let size = (COMPACT_BLOCK_SIZE * total_blocks) as u64;
        raw.extend_from_slice(&size.to_le_bytes());
        raw.extend_from_slice(&(COMPACT_BLOCK_SIZE as u32).to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes()); // zero initial non-zero blocks
        raw
    }

    fn make_versioned_block(blk: u64, version: u64) -> [u8; COMPACT_BLOCK_SIZE] {
        let tag = (blk << 32) | (version & 0xFFFF_FFFF) | (1u64 << 63);
        let bytes = tag.to_le_bytes();
        let mut out = [0u8; COMPACT_BLOCK_SIZE];
        for chunk in out.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&bytes);
        }
        out
    }

    #[test]
    fn sqlite_cow_disk_sharded_clean_cache_invalidation_never_returns_stale_data() {
        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("sharded-invalidation.img");
        let tpl = sample_kwsparse_blocks(32);
        let lock = DiskLockGuard::acquire(&disk_path).unwrap();
        let disk = SqliteCowDisk::open_locked(&disk_path, &tpl, lock).unwrap();

        let mut buf = [0u8; COMPACT_BLOCK_SIZE];

        // Exercise all 16 clean cache shards (blocks 0..32 cover every shard twice).
        for blk in 0..32u64 {
            let off = blk * COMPACT_BLOCK_SIZE as u64;
            let pattern_a = make_versioned_block(blk, 1);
            let pattern_b = make_versioned_block(blk, 2);

            // 1. Write A -> read returns A from dirty map.
            disk.write_at(off, &pattern_a).unwrap();
            disk.read_at(off, &mut buf).unwrap();
            assert_eq!(buf, pattern_a, "dirty read mismatch for block {blk}");

            // 2. Flush -> moves A into SQLite + clean shard; read hits clean shard.
            disk.flush().unwrap();
            assert!(disk.dirty.read().unwrap().dirty.is_empty());
            assert!(
                disk.clean_shards[SqliteCowDisk::shard_index(blk)]
                    .lock()
                    .unwrap()
                    .get(blk)
                    .is_some(),
                "flushed block {blk} should populate its clean shard"
            );
            disk.read_at(off, &mut buf).unwrap();
            assert_eq!(buf, pattern_a, "clean shard read mismatch for block {blk}");

            // 3. Overwrite with B (full block for even, partial for odd) -> must invalidate shard.
            if blk % 2 == 0 {
                disk.write_at(off, &pattern_b).unwrap();
            } else {
                disk.write_at(off + 16, &pattern_b[16..1024]).unwrap();
            }
            assert!(
                disk.clean_shards[SqliteCowDisk::shard_index(blk)]
                    .lock()
                    .unwrap()
                    .get(blk)
                    .is_none(),
                "overwrite must invalidate clean shard for block {blk}"
            );
            disk.read_at(off, &mut buf).unwrap();
            if blk % 2 == 0 {
                assert_eq!(buf, pattern_b, "post-overwrite read mismatch for block {blk}");
            } else {
                assert_eq!(&buf[..16], &pattern_a[..16]);
                assert_eq!(&buf[16..1024], &pattern_b[16..1024]);
                assert_eq!(&buf[1024..], &pattern_a[1024..]);
            }

            // 4. Flush again, then discard -> must invalidate shard and read zeros before & after flush.
            disk.flush().unwrap();
            disk.discard(off, COMPACT_BLOCK_SIZE as u64).unwrap();
            assert!(
                disk.clean_shards[SqliteCowDisk::shard_index(blk)]
                    .lock()
                    .unwrap()
                    .get(blk)
                    .is_none(),
                "discard must invalidate clean shard for block {blk}"
            );
            disk.read_at(off, &mut buf).unwrap();
            assert_eq!(buf, [0u8; COMPACT_BLOCK_SIZE], "post-discard dirty read must be zero");
            disk.flush().unwrap();
            disk.read_at(off, &mut buf).unwrap();
            assert_eq!(buf, [0u8; COMPACT_BLOCK_SIZE], "post-discard flushed read must be zero");
        }

        disk.close();
        drop(disk);

        // Reopen from SQLite and verify all discarded blocks remained zero on disk.
        let reopened = open_persistent_data_disk(&disk_path, &tpl).unwrap();
        for blk in 0..32u64 {
            reopened
                .read_at(blk * COMPACT_BLOCK_SIZE as u64, &mut buf)
                .unwrap();
            assert_eq!(buf, [0u8; COMPACT_BLOCK_SIZE]);
        }
        reopened.close();
    }

    #[test]
    fn sqlite_cow_disk_concurrent_reads_with_writer_flushes_preserve_integrity() {
        use std::sync::Barrier;

        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("concurrent-stress.img");
        let total_blocks = 64usize;
        let tpl = sample_kwsparse_blocks(total_blocks);
        let disk = open_persistent_data_disk(&disk_path, &tpl).unwrap();

        // Seed blocks 0..32 as immutable reference blocks and 32..64 as initial mutable blocks.
        for blk in 0..total_blocks as u64 {
            let block = make_versioned_block(blk, 1);
            disk.write_at(blk * COMPACT_BLOCK_SIZE as u64, &block)
                .unwrap();
        }
        disk.flush().unwrap();

        let reader_count = 6usize;
        let barrier = Arc::new(Barrier::new(reader_count + 1));
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::with_capacity(reader_count + 1);

        // Spawn writer thread mutating blocks 32..64 with versioned full blocks, flushes, and discards.
        {
            let disk = Arc::clone(&disk);
            let barrier = Arc::clone(&barrier);
            let stop = Arc::clone(&stop);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let mut version = 2u64;
                for round in 0..80u64 {
                    let blk = 32 + (round % 32);
                    let off = blk * COMPACT_BLOCK_SIZE as u64;
                    if round % 7 == 0 {
                        disk.discard(off, COMPACT_BLOCK_SIZE as u64).unwrap();
                    } else {
                        let data = make_versioned_block(blk, version);
                        disk.write_at(off, &data).unwrap();
                        version += 1;
                    }
                    if round % 10 == 0 {
                        disk.flush().unwrap();
                    }
                }
                disk.flush().unwrap();
                stop.store(true, Ordering::Release);
            }));
        }

        // Spawn 6 concurrent reader threads verifying 100% integrity across all 16 shards.
        for tid in 0..reader_count {
            let disk = Arc::clone(&disk);
            let barrier = Arc::clone(&barrier);
            let stop = Arc::clone(&stop);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let mut buf = [0u8; COMPACT_BLOCK_SIZE];
                let mut iter = 0u64;
                while !stop.load(Ordering::Acquire) || iter < 150 {
                    // Check an immutable block in 0..32 (concurrent clean-cache hits & misses).
                    let ro_blk = (iter.wrapping_mul(7) + tid as u64 * 5) % 32;
                    let expected_ro = make_versioned_block(ro_blk, 1);
                    disk.read_at(ro_blk * COMPACT_BLOCK_SIZE as u64, &mut buf)
                        .unwrap();
                    assert_eq!(buf, expected_ro, "corrupt immutable block {ro_blk}");

                    // Check a mutable block in 32..64: must be either all-zero (discarded) or
                    // a single un-torn consistent version tag across all 512 u64 words.
                    let rw_blk = 32 + ((iter.wrapping_mul(11) + tid as u64 * 3) % 32);
                    disk.read_at(rw_blk * COMPACT_BLOCK_SIZE as u64, &mut buf)
                        .unwrap();
                    let first_word = u64::from_le_bytes(buf[0..8].try_into().unwrap());
                    if first_word == 0 {
                        assert!(
                            is_zero_slice(&buf),
                            "torn zero/non-zero read on mutable block {rw_blk}"
                        );
                    } else {
                        let expected_blk = (first_word & !(1u64 << 63)) >> 32;
                        assert_eq!(
                            expected_blk, rw_blk,
                            "wrong block tag on mutable block {rw_blk}"
                        );
                        for chunk in buf.as_chunks::<8>().0 {
                            let w = u64::from_le_bytes(*chunk);
                            assert_eq!(w, first_word, "torn version read on block {rw_blk}");
                        }
                    }
                    iter += 1;
                }
            }));
        }

        for h in handles {
            h.join().expect("concurrent worker thread panicked");
        }
        disk.close();
    }

    #[test]
    fn sqlite_cow_disk_batched_invalidation_and_grouped_flush_across_all_shards() {
        use std::sync::Barrier;

        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("batched-shards.img");
        const BLOCKS: usize = 64; // 256 KiB = 4 blocks per shard across all 16 shards
        const TOTAL_BYTES: usize = BLOCKS * COMPACT_BLOCK_SIZE;
        let tpl = sample_kwsparse_blocks(BLOCKS);
        let lock = DiskLockGuard::acquire(&disk_path).unwrap();
        let disk = Arc::new(SqliteCowDisk::open_locked(&disk_path, &tpl, lock).unwrap());

        let build_contiguous = |version: u64| -> Vec<u8> {
            let mut out = vec![0u8; TOTAL_BYTES];
            for blk in 0..BLOCKS as u64 {
                let block = make_versioned_block(blk, version);
                let start = blk as usize * COMPACT_BLOCK_SIZE;
                out[start..start + COMPACT_BLOCK_SIZE].copy_from_slice(&block);
            }
            out
        };

        // 1. Contiguous 256 KiB write (v1) + grouped flush populates every one of the 16 shards.
        let v1 = build_contiguous(1);
        disk.write_at(0, &v1).unwrap();
        disk.flush().unwrap();
        for blk in 0..BLOCKS as u64 {
            let mut shard = disk.clean_shards[SqliteCowDisk::shard_index(blk)]
                .lock()
                .unwrap();
            let cached = shard
                .get(blk)
                .expect("grouped flush must populate every clean shard");
            assert_eq!(cached.as_slice(), &make_versioned_block(blk, 1));
        }

        // 2. Contiguous 256 KiB overwrite (v2) must batch-invalidate all 64 blocks across all 16 shards.
        let v2 = build_contiguous(2);
        disk.write_at(0, &v2).unwrap();
        for blk in 0..BLOCKS as u64 {
            assert!(
                disk.clean_shards[SqliteCowDisk::shard_index(blk)]
                    .lock()
                    .unwrap()
                    .get(blk)
                    .is_none(),
                "contiguous 256 KiB write_at left stale clean-cache entry for block {blk}"
            );
        }
        let mut read_buf = vec![0u8; TOTAL_BYTES];
        disk.read_at(0, &mut read_buf).unwrap();
        assert_eq!(read_buf, v2);

        // Flush v2 and confirm all 16 shards hold v2.
        disk.flush().unwrap();
        for blk in 0..BLOCKS as u64 {
            let mut shard = disk.clean_shards[SqliteCowDisk::shard_index(blk)]
                .lock()
                .unwrap();
            let cached = shard
                .get(blk)
                .expect("flush must repopulate clean shard with v2");
            assert_eq!(cached.as_slice(), &make_versioned_block(blk, 2));
        }

        // 3. Unaligned multi-block write_zeroes spanning all 16 shards (blocks 5..=25).
        let zero_off = 5 * COMPACT_BLOCK_SIZE as u64 + 512;
        let zero_len = 20 * COMPACT_BLOCK_SIZE as u64; // ends at block 25 + 512
        disk.write_zeroes(zero_off, zero_len).unwrap();
        for blk in 5..=25u64 {
            assert!(
                disk.clean_shards[SqliteCowDisk::shard_index(blk)]
                    .lock()
                    .unwrap()
                    .get(blk)
                    .is_none(),
                "unaligned write_zeroes left stale clean-cache entry for block {blk}"
            );
        }
        // Blocks outside [5..=25] remain cached and valid.
        for blk in [0u64, 4, 26, 63] {
            assert!(
                disk.clean_shards[SqliteCowDisk::shard_index(blk)]
                    .lock()
                    .unwrap()
                    .get(blk)
                    .is_some(),
                "untouched block {blk} should remain in clean shard"
            );
        }
        let mut expected_after_partial_zero = v2.clone();
        expected_after_partial_zero[zero_off as usize..(zero_off + zero_len) as usize].fill(0);
        disk.read_at(0, &mut read_buf).unwrap();
        assert_eq!(read_buf, expected_after_partial_zero);

        // Flush partial zeroes, then full 256 KiB write_zeroes + flush.
        disk.flush().unwrap();
        disk.write_zeroes(0, TOTAL_BYTES as u64).unwrap();
        for blk in 0..BLOCKS as u64 {
            assert!(
                disk.clean_shards[SqliteCowDisk::shard_index(blk)]
                    .lock()
                    .unwrap()
                    .get(blk)
                    .is_none(),
                "full 256 KiB write_zeroes left stale clean-cache entry for block {blk}"
            );
        }
        disk.read_at(0, &mut read_buf).unwrap();
        assert!(is_zero_slice(&read_buf));
        disk.flush().unwrap();
        for blk in 0..BLOCKS as u64 {
            assert!(
                disk.clean_shards[SqliteCowDisk::shard_index(blk)]
                    .lock()
                    .unwrap()
                    .get(blk)
                    .is_none(),
                "flushed write_zeroes must keep clean shard empty for block {blk}"
            );
        }

        // 4. Concurrent reads during repeated 256 KiB writes, write_zeroes, and flushes.
        let reader_count = 4usize;
        let barrier = Arc::new(Barrier::new(reader_count + 1));
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::with_capacity(reader_count + 1);

        {
            let disk = Arc::clone(&disk);
            let barrier = Arc::clone(&barrier);
            let stop = Arc::clone(&stop);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for round in 1..=24u64 {
                    if round % 4 == 0 {
                        disk.write_zeroes(0, TOTAL_BYTES as u64).unwrap();
                    } else {
                        let data = build_contiguous(round + 10);
                        disk.write_at(0, &data).unwrap();
                    }
                    if round % 2 == 0 {
                        disk.flush().unwrap();
                    }
                }
                disk.flush().unwrap();
                stop.store(true, Ordering::Release);
            }));
        }

        for tid in 0..reader_count {
            let disk = Arc::clone(&disk);
            let barrier = Arc::clone(&barrier);
            let stop = Arc::clone(&stop);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let mut buf = vec![0u8; TOTAL_BYTES];
                let mut iter = 0u64;
                while !stop.load(Ordering::Acquire) || iter < 40 {
                    // Whole-256 KiB atomic snapshot read (single dirty.read() lock):
                    // every block in a single read_at call must come from the same round!
                    disk.read_at(0, &mut buf).unwrap();
                    let first_word = u64::from_le_bytes(buf[0..8].try_into().unwrap());
                    if first_word == 0 {
                        assert!(
                            is_zero_slice(&buf),
                            "reader {tid} observed torn/stale non-zero block during write_zeroes"
                        );
                    } else {
                        let version = first_word & 0xFFFF_FFFF;
                        for blk in 0..BLOCKS as u64 {
                            let expected = make_versioned_block(blk, version);
                            let start = blk as usize * COMPACT_BLOCK_SIZE;
                            assert_eq!(
                                &buf[start..start + COMPACT_BLOCK_SIZE],
                                &expected,
                                "reader {tid} observed stale/torn block {blk} (expected version {version})"
                            );
                        }
                    }
                    iter += 1;
                }
            }));
        }

        for h in handles {
            h.join().expect("concurrent batched shard worker panicked");
        }
        disk.close();
    }

    #[test]
    fn sqlite_cow_disk_batched_cold_range_read_and_inflight_flush_zero_override() {
        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("sqlite-batch-inflight.img");
        let tpl = sample_kwsparse_blocks(128);
        let lock = DiskLockGuard::acquire(&disk_path).unwrap();
        let disk = SqliteCowDisk::open_locked(&disk_path, &tpl, lock).unwrap();

        // Clear seeded blocks so blocks 3 and 28 are unstored zeroes.
        disk.write_zeroes(0, 128 * COMPACT_BLOCK_SIZE as u64).unwrap();
        disk.flush().unwrap();

        // 1. Write 24 contiguous blocks with distinct patterns, flush to SQLite, and drop clean
        //    caches so `read_streaming` exercises the batched SQLite range query.
        let mut expected = vec![0u8; 24 * COMPACT_BLOCK_SIZE];
        for blk in 0..24usize {
            let pat = ((blk + 1) * 7) as u8;
            expected[blk * COMPACT_BLOCK_SIZE..(blk + 1) * COMPACT_BLOCK_SIZE].fill(pat);
        }
        disk.write_at(4 * COMPACT_BLOCK_SIZE as u64, &expected).unwrap();
        disk.flush().unwrap();
        for shard in &disk.clean_shards {
            shard.lock().unwrap().clear();
        }

        let streamed = std::cell::RefCell::new(Vec::with_capacity(
            expected.len() + 2 * COMPACT_BLOCK_SIZE,
        ));
        disk.read_streaming(
            3 * COMPACT_BLOCK_SIZE as u64,
            26 * COMPACT_BLOCK_SIZE,
            &mut |bytes| streamed.borrow_mut().extend_from_slice(bytes),
            &mut |zlen| {
                let mut v = streamed.borrow_mut();
                let new_len = v.len() + zlen;
                v.resize(new_len, 0);
            },
        )
        .unwrap();
        let streamed = streamed.into_inner();
        assert!(is_zero_slice(&streamed[..COMPACT_BLOCK_SIZE]));
        assert_eq!(
            &streamed[COMPACT_BLOCK_SIZE..COMPACT_BLOCK_SIZE + expected.len()],
            expected.as_slice()
        );
        assert!(is_zero_slice(
            &streamed[COMPACT_BLOCK_SIZE + expected.len()..]
        ));

        // 2. Simulate an in-flight flush of an unstored block `blk = 40` while a concurrent writer
        //    zeros `blk = 40` via `write_at`: `dirty` must record `DirtyState::Deleted` so the
        //    block does not resurrect after the in-flight batch commits.
        let blk = 40u64;
        let mut inflight = HashMap::new();
        inflight.insert(blk, DirtyState::Data(Box::new([0xCC; COMPACT_BLOCK_SIZE])));
        {
            let mut st = disk.dirty.write().unwrap();
            assert!(!st.stored.contains(&blk));
            st.flushing = Some(Arc::new(inflight));
        }

        let mut read_back = [0u8; COMPACT_BLOCK_SIZE];
        disk.read_at(blk * COMPACT_BLOCK_SIZE as u64, &mut read_back)
            .unwrap();
        assert_eq!(read_back, [0xCC; COMPACT_BLOCK_SIZE]);

        let zeroes = [0u8; COMPACT_BLOCK_SIZE];
        disk.write_at(blk * COMPACT_BLOCK_SIZE as u64, &zeroes)
            .unwrap();
        {
            let mut st = disk.dirty.write().unwrap();
            assert!(
                matches!(st.dirty.get(&blk), Some(DirtyState::Deleted)),
                "zero-writing a block present in `flushing` must record DirtyState::Deleted"
            );
            // Simulate completion of the in-flight commit inserting `blk` into `stored`.
            st.flushing = None;
            st.stored.insert(blk);
        }

        disk.read_at(blk * COMPACT_BLOCK_SIZE as u64, &mut read_back)
            .unwrap();
        assert_eq!(read_back, [0u8; COMPACT_BLOCK_SIZE]);
        disk.flush().unwrap();
        assert!(!disk.dirty.read().unwrap().stored.contains(&blk));
        disk.close();
    }

    #[test]
    fn writable_and_readonly_disks_advertise_any_cpu_flags() {
        let dir = tempfile::tempdir().unwrap();
        let tpl = sample_kwsparse();

        // ReadOnlyFileDisk advertises F_RO | F_ANY_CPU (never F_ANY_CPU_RW).
        let ro_path = dir.path().join("ro.img");
        fs::write(&ro_path, vec![0u8; COMPACT_BLOCK_SIZE]).unwrap();
        let ro = ReadOnlyFileDisk::from_file(Arc::new(File::open(&ro_path).unwrap())).unwrap();
        assert_eq!(ro.flags(), F_RO | F_ANY_CPU);

        // RawFileDisk advertises F_ANY_CPU_RW.
        let raw_path = dir.path().join("raw.img");
        fs::write(&raw_path, vec![0u8; COMPACT_BLOCK_SIZE]).unwrap();
        let raw = open_persistent_data_disk(&raw_path, &tpl).unwrap();
        assert_ne!(raw.flags() & F_ANY_CPU_RW, 0);
        assert_eq!(raw.flags() & F_RO, 0);
        raw.close();

        // SqliteCowDisk advertises F_ANY_CPU_RW.
        let sqlite_path = dir.path().join("cow.sqlite");
        let sqlite = open_persistent_data_disk(&sqlite_path, &tpl).unwrap();
        assert_ne!(sqlite.flags() & F_ANY_CPU_RW, 0);
        assert_eq!(sqlite.flags() & F_RO, 0);
        sqlite.close();

        // MemCowDisk advertises F_ANY_CPU_RW.
        let mem = MemCowDisk::from_kwsparse(&tpl).unwrap();
        assert_ne!(mem.flags() & F_ANY_CPU_RW, 0);
        assert_eq!(mem.flags() & F_RO, 0);
    }

    #[test]
    fn open_ephemeral_ram_disk_implements_block_device_sparse_rw_discard_and_quota() {
        let size = 1024 * 1024u64; // 1 MiB virtual scratch disk
        let quota = 3 * COMPACT_BLOCK_SIZE; // 3 blocks (12 KiB) hard RAM quota
        let disk = open_ephemeral_ram_disk(size, quota).unwrap();

        assert_eq!(disk.size(), size);
        assert!(!disk.read_only());
        assert_eq!(
            disk.flags(),
            F_FLUSH | F_DISCARD | F_WRITE_ZEROES | F_ANY_CPU_RW
        );

        // Sparse hole reads return all zeroes without consuming quota.
        let mut hole = vec![0xAAu8; 8192];
        disk.read_at(COMPACT_BLOCK_SIZE as u64 * 10, &mut hole)
            .unwrap();
        assert!(hole.iter().all(|&b| b == 0));

        // Write 3 distinct non-zero blocks -> fills exact quota.
        let blk0 = [0x11u8; COMPACT_BLOCK_SIZE];
        let blk1 = [0x22u8; COMPACT_BLOCK_SIZE];
        let blk2 = [0x33u8; COMPACT_BLOCK_SIZE];
        disk.write_at(0, &blk0).unwrap();
        disk.write_at(COMPACT_BLOCK_SIZE as u64, &blk1).unwrap();
        disk.write_at(COMPACT_BLOCK_SIZE as u64 * 2, &blk2).unwrap();

        let mut verify = [0u8; COMPACT_BLOCK_SIZE];
        disk.read_at(COMPACT_BLOCK_SIZE as u64, &mut verify).unwrap();
        assert_eq!(verify, blk1);

        // 4th distinct block must fail with StorageFull (hard quota enforced).
        let err = disk
            .write_at(COMPACT_BLOCK_SIZE as u64 * 3, &[0x44u8; COMPACT_BLOCK_SIZE])
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);

        // Flush is an instant 0.00 ms no-op.
        disk.flush().unwrap();

        // Discarding block 1 reclaims quota immediately so block 3 succeeds.
        disk.discard(COMPACT_BLOCK_SIZE as u64, COMPACT_BLOCK_SIZE as u64)
            .unwrap();
        disk.read_at(COMPACT_BLOCK_SIZE as u64, &mut verify).unwrap();
        assert!(is_zero_slice(&verify));

        let blk3 = [0x44u8; COMPACT_BLOCK_SIZE];
        disk.write_at(COMPACT_BLOCK_SIZE as u64 * 3, &blk3).unwrap();
        disk.read_at(COMPACT_BLOCK_SIZE as u64 * 3, &mut verify)
            .unwrap();
        assert_eq!(verify, blk3);

        // Seeded KWSPARS1 ephemeral RAM disk constructor.
        let tpl = sample_kwsparse();
        let seeded = open_ephemeral_ram_disk_from_kwsparse(&tpl, 2 * COMPACT_BLOCK_SIZE).unwrap();
        let mut greeting = [0u8; 5];
        seeded
            .read_at(COMPACT_BLOCK_SIZE as u64, &mut greeting)
            .unwrap();
        assert_eq!(&greeting, b"hello");

        disk.close();
        seeded.close();
    }

    #[test]
    fn open_lazy_erofs_disk_returns_readonly_block_device() {
        struct SliceFetcher(Vec<u8>);
        impl super::super::lazy_erofs::ChunkFetcher for SliceFetcher {
            fn fetch_range(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
                let start = offset as usize;
                Ok(self.0[start..start + len].to_vec())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..(16 * 1024)).map(|i| ((i * 37) & 0xFF) as u8).collect();
        let mut cfg = super::super::lazy_erofs::LazyRangeDiskConfig::from_base_path(
            dir.path().join("lazy-test"),
            data.len() as u64,
        );
        cfg.chunk_size = 4096;
        cfg.fsync_bitmap = false;

        let dev = open_lazy_erofs_disk(cfg, Arc::new(SliceFetcher(data.clone()))).unwrap();
        assert_eq!(dev.size(), data.len() as u64);
        assert!(dev.read_only());
        assert_eq!(dev.flags(), F_RO | F_ANY_CPU);

        let mut out = vec![0u8; 5000];
        dev.read_at(1000, &mut out).unwrap();
        assert_eq!(out, &data[1000..6000]);
        assert!(dev.write_at(0, b"nope").is_err());
        dev.close();
    }

    #[test]
    fn dax_readonly_disk_shares_file_handle_and_physical_pages_across_two_vms() {
        let dir = tempfile::tempdir().unwrap();
        let erofs_path = dir.path().join("alpine.erofs");
        let slot_bytes = dax_ro::os_page_size().max(dax_ro::DEFAULT_SLOT_BYTES);
        let total_len = slot_bytes * 2 + 1234;
        let mut image: Vec<u8> = (0..total_len)
            .map(|i| ((i.wrapping_mul(37)) ^ (i >> 7)) as u8)
            .collect();
        let sentinel_off = 256usize;
        image[sentinel_off..sentinel_off + 8].copy_from_slice(b"EROFSDAX");
        fs::write(&erofs_path, &image).unwrap();

        // Two concurrent VMs independently opening the same `.erofs` image with separate apertures.
        let vm1 = open_dax_readonly_disk(&erofs_path, None).unwrap();
        let vm2 = open_dax_readonly_disk(&erofs_path, None).unwrap();

        // Exact same deduplicated `DaxFileHandle` & underlying `File` shared across both VMs!
        assert!(Arc::ptr_eq(vm1.file_handle(), vm2.file_handle()));
        assert!(Arc::ptr_eq(vm1.file_handle().file(), vm2.file_handle().file()));
        assert_eq!(vm1.size(), total_len as u64);
        assert!(vm1.read_only());
        assert_eq!(vm1.flags(), F_RO | F_ANY_CPU);

        if dax_ro::supports_zero_copy_dax() {
            assert!(vm1.is_dax_active());
            assert!(vm2.is_dax_active());
            let info1 = vm1.dax_window_info().expect("VM 1 DAX window info");
            let info2 = vm2.dax_window_info().expect("VM 2 DAX window info");
            assert!(info1.zero_copy_active);
            assert!(info2.zero_copy_active);
            assert_eq!(info1.file_len, total_len as u64);
            assert_eq!(info2.file_len, total_len as u64);
            assert_ne!(info1.host_base_addr, info2.host_base_addr);
        }

        // Cross-slot unaligned read + tail read on both VMs directly from pinned PROT_READ slices.
        let cross_off = (slot_bytes - 333) as u64;
        let cross_len = slot_bytes + 333 + 1234;
        let mut buf1 = vec![0u8; cross_len];
        let mut buf2 = vec![0u8; cross_len];
        vm1.read_at(cross_off, &mut buf1).unwrap();
        vm2.read_at(cross_off, &mut buf2).unwrap();
        assert_eq!(buf1, &image[cross_off as usize..]);
        assert_eq!(buf2, &image[cross_off as usize..]);

        // Zero-copy `read_streaming` across full image matches byte-for-byte.
        let streamed = std::cell::RefCell::new(Vec::with_capacity(total_len));
        vm1.read_streaming(
            0,
            total_len,
            &mut |chunk| streamed.borrow_mut().extend_from_slice(chunk),
            &mut |z| {
                let mut v = streamed.borrow_mut();
                let new_len = v.len() + z;
                v.resize(new_len, 0);
            },
        )
        .unwrap();
        assert_eq!(streamed.into_inner(), image);

        // Read-only immutability enforced across write_at / discard / write_zeroes.
        assert!(vm1.write_at(0, b"corrupt!").is_err());
        assert!(vm1.discard(0, 4096).is_err());
        assert!(vm1.write_zeroes(0, 4096).is_err());
        vm1.flush().unwrap();

        // Live OS physical page-cache sharing proof on Unix: pinning slot 0 in both VMs and
        // mutating the host file in-place makes the update instantaneously visible in BOTH VMs'
        // already-pinned `PROT_READ` slices with 0 `pread` syscalls!
        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        ))]
        {
            let pin1 = vm1
                .dax_window()
                .unwrap()
                .map_and_pin_slot(0, slot_bytes)
                .unwrap();
            let pin2 = vm2
                .dax_window()
                .unwrap()
                .map_and_pin_slot(0, slot_bytes)
                .unwrap();
            assert_ne!(pin1.as_ptr(), pin2.as_ptr());
            assert_eq!(&pin1.as_slice()[sentinel_off..sentinel_off + 8], b"EROFSDAX");
            assert_eq!(&pin2.as_slice()[sentinel_off..sentinel_off + 8], b"EROFSDAX");

            {
                let mut writer = OpenOptions::new().write(true).open(&erofs_path).unwrap();
                writer.seek(SeekFrom::Start(sentinel_off as u64)).unwrap();
                writer.write_all(b"1PHYSPAG").unwrap();
                writer.flush().unwrap();
            }
            assert_eq!(&pin1.as_slice()[sentinel_off..sentinel_off + 8], b"1PHYSPAG");
            assert_eq!(&pin2.as_slice()[sentinel_off..sentinel_off + 8], b"1PHYSPAG");

            let st1 = vm1.dax_stats().unwrap();
            assert!(st1.dax_hits >= 1);
            assert!(st1.bytes_saved_vs_copy >= total_len as u64);
        }

        vm1.close();
        vm2.close();
    }

    #[test]
    fn dax_readonly_disk_falls_back_gracefully_when_aperture_is_full_or_pinned() {
        let dir = tempfile::tempdir().unwrap();
        let slot_bytes = dax_ro::os_page_size().max(dax_ro::DEFAULT_SLOT_BYTES);

        // 1. Empty 0-byte image falls back cleanly to ReadOnlyFileDisk without error.
        let empty_path = dir.path().join("empty.erofs");
        File::create(&empty_path).unwrap();
        let empty_disk = open_dax_readonly_disk(&empty_path, None).unwrap();
        assert!(!empty_disk.is_dax_active());
        assert!(empty_disk.dax_window_info().is_none());
        assert_eq!(empty_disk.size(), 0);

        // 2. Single-slot aperture whose only slot is pinned: `DaxReadOnlyFileDisk::read_at` and
        //    `read_streaming` transparently fall back instead of failing with `AllSlotsPinned`!
        let img_path = dir.path().join("pinned-fallback.erofs");
        let data: Vec<u8> = (0..(slot_bytes * 2)).map(|i| (i.wrapping_mul(13)) as u8).collect();
        fs::write(&img_path, &data).unwrap();

        let tiny_cfg = dax_ro::DaxConfig::new(slot_bytes, slot_bytes).unwrap();
        let tiny_ap = Arc::new(dax_ro::DaxAperture::new_owned(tiny_cfg).unwrap());
        let disk = open_dax_readonly_disk(&img_path, Some(Arc::clone(&tiny_ap))).unwrap();

        if let Some(win) = disk.dax_window() {
            // Pin the only slot in the aperture with chunk 0.
            let _pin = win.map_and_pin_slot(0, slot_bytes).unwrap();
            // Reading chunk 1 would fail with `AllSlotsPinned` in DAX, so fallback must serve it!
            let mut chunk1 = vec![0u8; slot_bytes];
            disk.read_at(slot_bytes as u64, &mut chunk1).unwrap();
            assert_eq!(chunk1, &data[slot_bytes..]);

            // Cross-slot streaming read spanning pinned slot 0 + fallback slot 1 must emit exact bytes.
            let streamed = std::cell::RefCell::new(Vec::with_capacity(data.len()));
            disk.read_streaming(
                0,
                data.len(),
                &mut |s| streamed.borrow_mut().extend_from_slice(s),
                &mut |z| {
                    let mut v = streamed.borrow_mut();
                    let n = v.len() + z;
                    v.resize(n, 0);
                },
            )
            .unwrap();
            assert_eq!(streamed.into_inner(), data);
        }
    }

    #[test]
    fn io_ring_block_adapter_end_to_end_with_dax_ro_mem_cow_and_ephemeral_ram_disk() {
        use std::sync::atomic::AtomicU8;

        #[repr(align(128))]
        struct AlignedPage([AtomicU8; 4096]);
        let pages: Vec<AlignedPage> = (0..64)
            .map(|_| AlignedPage(std::array::from_fn(|_| AtomicU8::new(0))))
            .collect();
        // SAFETY: `AlignedPage` is `#[repr(align(128))]` wrapping `[AtomicU8; 4096]` (size 4096,
        // exact multiple of 128), so `Vec<AlignedPage>` is contiguous in memory.
        let mem: &[AtomicU8] = unsafe {
            std::slice::from_raw_parts(pages[0].0.as_ptr(), pages.len() * 4096)
        };
        let ring_base = 4096usize;
        let data_base = 32_768usize;
        let ring = io_ring::SharedIoRing::init_in_place(
            mem,
            ring_base,
            64,
            64,
            io_ring::IO_RING_F_BLOCK | io_ring::IO_RING_F_IRQ_SUPPRESS,
        )
        .unwrap();
        let mut guest = io_ring::GuestIoRing::attach(mem, ring_base).unwrap();

        // dev 0: DAX RO EROFS disk
        let dir = tempfile::tempdir().unwrap();
        let ro_path = dir.path().join("ro.erofs");
        let ro_bytes: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 29) & 0xFF) as u8).collect();
        fs::write(&ro_path, &ro_bytes).unwrap();
        let dev0: Arc<dyn BlockDevice> = open_dax_readonly_disk(&ro_path, None).unwrap();

        // dev 1: MemCowDisk
        let dev1: Arc<dyn BlockDevice> = Arc::new(MemCowDisk::from_kwsparse(&sample_kwsparse()).unwrap());

        // dev 2: EphemeralRamDisk (1 MiB logical, 2-block = 8 KiB quota)
        let dev2: Arc<dyn BlockDevice> = open_ephemeral_ram_disk(1024 * 1024, 2 * COMPACT_BLOCK_SIZE).unwrap();

        let irqs = Arc::new(AtomicU64::new(0));
        let irqs_c = Arc::clone(&irqs);
        let driver = IoRingBlockDriver::new(
            vec![dev0, dev1, dev2],
            Arc::new(move || {
                irqs_c.fetch_add(1, Ordering::Relaxed);
            }),
        );

        let write_pat: Vec<u8> = (0..4096).map(|i| (i ^ 0x5C) as u8).collect();
        ring.memory().write_bytes(data_base, &write_pat);

        let ro_dst = data_base + 8192;
        let mem_dst = data_base + 16_384;
        let ram_dst = data_base + 24_576;
        let zero_dst = data_base + 32_768;

        // Arm event_idx = 8 so 1 coalesced IRQ fires on the 9-op batch!
        assert!(guest.arm_irq_at_event_idx(8));

        // 1) Read 4096 B from DAX RO dev 0 @ offset 4096
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_READ,
            flags: 0,
            dev_id: 0,
            len: 4096,
            user_data: 1,
            guest_addr: ro_dst as u64,
            offset_or_port: 4096,
        }));
        // 2) Write to DAX RO dev 0 -> -EROFS
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_WRITE,
            flags: 0,
            dev_id: 0,
            len: 512,
            user_data: 2,
            guest_addr: data_base as u64,
            offset_or_port: 0,
        }));
        // 3) Write 4096 B to MemCowDisk dev 1 @ sector 0
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_WRITE,
            flags: io_ring::SQE_F_OFFSET_SECTORS,
            dev_id: 1,
            len: 4096,
            user_data: 3,
            guest_addr: data_base as u64,
            offset_or_port: 0,
        }));
        // 4) Read back 4096 B from MemCowDisk dev 1
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_READ,
            flags: 0,
            dev_id: 1,
            len: 4096,
            user_data: 4,
            guest_addr: mem_dst as u64,
            offset_or_port: 0,
        }));
        // 5) Write 4096 B to EphemeralRamDisk dev 2 @ block 0 + block 1 (fills 8 KiB quota)
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_WRITE,
            flags: 0,
            dev_id: 2,
            len: 4096,
            user_data: 5,
            guest_addr: data_base as u64,
            offset_or_port: 0,
        }));
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_WRITE,
            flags: 0,
            dev_id: 2,
            len: 4096,
            user_data: 6,
            guest_addr: data_base as u64,
            offset_or_port: 4096,
        }));
        // 7) 3rd distinct block write on dev 2 exceeds 8 KiB quota -> -ENOSPC
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_WRITE,
            flags: 0,
            dev_id: 2,
            len: 4096,
            user_data: 7,
            guest_addr: data_base as u64,
            offset_or_port: 8192,
        }));
        // 8) Discard block 0 on dev 2 and read back -> CQE_F_ZERO_FILLED
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_DISCARD,
            flags: 0,
            dev_id: 2,
            len: 4096,
            user_data: 8,
            guest_addr: 0,
            offset_or_port: 0,
        }));
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_READ,
            flags: 0,
            dev_id: 2,
            len: 4096,
            user_data: 9,
            guest_addr: zero_dst as u64,
            offset_or_port: 0,
        }));

        assert!(guest.submit_need_kick());
        let rep = driver.handle_kick(&ring);
        assert_eq!(rep.drained, 9);
        assert_eq!(rep.posted_cqes, 9);
        assert!(rep.need_guest_irq);
        assert_eq!(irqs.load(Ordering::Relaxed), 1);

        let mut cqes = [io_ring::IoCqe::default(); 16];
        assert_eq!(guest.drain_cqes(&mut cqes), 9);
        assert_eq!(cqes[0].res, 4096);
        assert_eq!(cqes[1].res, -io_ring::EROFS);
        assert_eq!(cqes[2].res, 4096);
        assert_eq!(cqes[3].res, 4096);
        assert_eq!(cqes[4].res, 4096);
        assert_eq!(cqes[5].res, 4096);
        assert_eq!(cqes[6].res, -io_ring::ENOSPC);
        assert_eq!(cqes[7].res, 0);
        assert_eq!(cqes[8].res, 4096);
        assert_ne!(cqes[8].flags & io_ring::CQE_F_ZERO_FILLED, 0);

        // Verify byte-exact payloads + flush + read back block 1 on dev 2 + OOB -EFAULT.
        let mut got_ro = vec![0u8; 4096];
        ring.memory().read_bytes(ro_dst, &mut got_ro);
        assert_eq!(got_ro, &ro_bytes[4096..8192]);

        let mut got_mem = vec![0u8; 4096];
        ring.memory().read_bytes(mem_dst, &mut got_mem);
        assert_eq!(got_mem, write_pat);

        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_READ,
            flags: 0,
            dev_id: 2,
            len: 4096,
            user_data: 10,
            guest_addr: ram_dst as u64,
            offset_or_port: 4096,
        }));
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_FLUSH,
            flags: 0,
            dev_id: 2,
            len: 0,
            user_data: 11,
            guest_addr: 0,
            offset_or_port: 0,
        }));
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_BLK_READ,
            flags: 0,
            dev_id: 0,
            len: 4096,
            user_data: 12,
            guest_addr: (mem.len() as u64) - 64,
            offset_or_port: 0,
        }));
        guest.disarm_irq();
        let _ = guest.submit_need_kick();
        let rep2 = driver.handle_kick(&ring);
        assert_eq!(rep2.drained, 3);
        assert_eq!(rep2.fault_rejects, 1);
        assert!(!rep2.need_guest_irq);
        assert_eq!(irqs.load(Ordering::Relaxed), 1);

        assert_eq!(guest.drain_cqes(&mut cqes), 3);
        assert_eq!(cqes[0].res, 4096);
        assert_eq!(cqes[1].res, 0);
        assert_eq!(cqes[2].res, -io_ring::EFAULT);

        let mut got_ram = vec![0u8; 4096];
        ring.memory().read_bytes(ram_dst, &mut got_ram);
        assert_eq!(got_ram, write_pat);

        let st = driver.stats();
        assert_eq!(st.ops_drained, 12);
        assert_eq!(st.flushes, 1);
        assert_eq!(st.discards, 1);
        assert_eq!(st.irqs_raised, 1);
        assert_eq!(st.irqs_suppressed, 1);
    }

    #[test]
    fn sqlite_cow_disk_8mib_seq_write_throughput_and_discard_bench() {
        let dir = tempfile::tempdir().unwrap();
        let disk_path = dir.path().join("bench-8mib.sqlite");
        const TOTAL_BYTES: usize = 8 * 1024 * 1024;
        const TOTAL_BLOCKS: usize = TOTAL_BYTES / COMPACT_BLOCK_SIZE; // 2048 blocks
        const CHUNK_BYTES: usize = 64 * 1024;
        let tpl = sample_kwsparse_blocks(TOTAL_BLOCKS + 64);

        let disk = open_persistent_data_disk(&disk_path, &tpl).unwrap();
        let mut payload = vec![0u8; TOTAL_BYTES];
        for (i, chunk) in payload
            .as_chunks_mut::<COMPACT_BLOCK_SIZE>()
            .0
            .iter_mut()
            .enumerate()
        {
            let tag = ((i as u64).wrapping_add(1)).to_le_bytes();
            chunk[..8].copy_from_slice(&tag);
            chunk[COMPACT_BLOCK_SIZE - 8..].copy_from_slice(&tag);
            chunk[64] = ((i * 31 + 7) & 0xFF) as u8 | 1;
        }

        // Measure 3 rounds of 8 MiB sequential 64 KiB writes + atomic flush().
        let mut best_mib_s = 0.0f64;
        let mut last_write_ms = 0.0f64;
        let mut last_flush_ms = 0.0f64;
        for round in 0..3u8 {
            if round > 0 {
                for chunk in payload.as_chunks_mut::<COMPACT_BLOCK_SIZE>().0 {
                    chunk[16] = round;
                }
            }
            let t0 = Instant::now();
            for (ci, chunk) in payload.as_chunks::<CHUNK_BYTES>().0.iter().enumerate() {
                disk.write_at((ci * CHUNK_BYTES) as u64, chunk).unwrap();
            }
            let write_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let tf = Instant::now();
            disk.flush().unwrap();
            let flush_ms = tf.elapsed().as_secs_f64() * 1000.0;
            let total_ms = write_ms + flush_ms;
            let mib_s = 8.0 / (total_ms / 1000.0).max(1e-9);
            best_mib_s = best_mib_s.max(mib_s);
            last_write_ms = write_ms;
            last_flush_ms = flush_ms;
            eprintln!(
                "[sqlite_cow_disk 8MiB] round={round} write={write_ms:.2}ms flush={flush_ms:.2}ms total={total_ms:.2}ms => {mib_s:.1} MiB/s (db={} KiB)",
                fs::metadata(&disk_path).map(|m| m.len() / 1024).unwrap_or(0)
            );
        }

        // Verify full 8 MiB readback integrity after reopen!
        disk.close();
        drop(disk);
        let reopened = open_persistent_data_disk(&disk_path, &tpl).unwrap();
        let mut readback = vec![0u8; TOTAL_BYTES];
        reopened.read_at(0, &mut readback).unwrap();
        assert_eq!(readback, payload, "8 MiB write+flush must persist byte-for-byte");

        // Measure 8 MiB contiguous discard() + flush() and verify zeroed!
        let td = Instant::now();
        reopened.discard(0, TOTAL_BYTES as u64).unwrap();
        reopened.flush().unwrap();
        let discard_ms = td.elapsed().as_secs_f64() * 1000.0;
        reopened.read_at(0, &mut readback).unwrap();
        assert!(is_zero_slice(&readback), "discarded 8 MiB must read as zeroes");
        reopened.close();
        eprintln!(
            "[sqlite_cow_disk 8MiB] best={best_mib_s:.1} MiB/s (last write={last_write_ms:.2}ms flush={last_flush_ms:.2}ms) discard+flush={discard_ms:.2}ms"
        );
    }

    #[test]
    fn io_ring_block_batched_benchmark_mem_cow_and_ephemeral_ram_disk() {
        use std::sync::atomic::AtomicU8;

        const BATCHES: usize = 256;
        const BATCH_SIZE: usize = 64;
        const TOTAL_OPS: usize = BATCHES * BATCH_SIZE; // 16,384 ops (64 MiB per disk)
        const IO_LEN: usize = COMPACT_BLOCK_SIZE; // 4 KiB
        const DISK_BLOCKS: usize = 64; // 256 KiB working set

        #[repr(align(128))]
        struct AlignedPage([AtomicU8; 4096]);
        let pages: Vec<AlignedPage> = (0..128)
            .map(|_| AlignedPage(std::array::from_fn(|_| AtomicU8::new(0))))
            .collect();
        // SAFETY: `AlignedPage` is `#[repr(align(128))]` wrapping `[AtomicU8; 4096]` (size 4096,
        // exact multiple of 128), so `Vec<AlignedPage>` is contiguous in memory.
        let mem: &[AtomicU8] = unsafe {
            std::slice::from_raw_parts(pages[0].0.as_ptr(), pages.len() * 4096)
        };
        let ring_base = 4096usize;
        let data_base = 65_536usize;

        let run_bench = |name: &str, dev: Arc<dyn BlockDevice>| -> (f64, f64, u64, u64) {
            // Seed 64 non-zero 4 KiB blocks.
            for blk in 0..DISK_BLOCKS {
                let block = [(blk as u8).wrapping_mul(17) ^ 0xA5; IO_LEN];
                dev.write_at((blk * IO_LEN) as u64, &block).unwrap();
            }

            let ring = io_ring::SharedIoRing::init_in_place(
                mem,
                ring_base,
                64,
                64,
                io_ring::IO_RING_F_BLOCK | io_ring::IO_RING_F_IRQ_SUPPRESS,
            )
            .unwrap();
            let mut guest = io_ring::GuestIoRing::attach(mem, ring_base).unwrap();
            let irqs = Arc::new(AtomicU64::new(0));
            let irqs_c = Arc::clone(&irqs);
            let driver = IoRingBlockDriver::single(
                dev,
                Arc::new(move || {
                    irqs_c.fetch_add(1, Ordering::Relaxed);
                }),
            );

            let mut cqe_buf = [io_ring::IoCqe::default(); BATCH_SIZE];
            let mut kicks = 0u64;

            // Adaptive event_idx + polling: arm 1 coalesced IRQ at the very end, zero per-op kicks!
            let start = Instant::now();
            ring.set_host_polling(true);
            for b in 0..BATCHES {
                if b + 1 == BATCHES {
                    let target = guest.cq_head().wrapping_add((BATCH_SIZE - 1) as u32);
                    assert!(guest.arm_irq_at_event_idx(target));
                } else {
                    guest.disarm_irq();
                }
                for i in 0..BATCH_SIZE {
                    let blk = (b + i) % DISK_BLOCKS;
                    assert!(guest.try_stage_sqe(io_ring::IoSqe {
                        opcode: io_ring::OP_BLK_READ,
                        flags: 0,
                        dev_id: 0,
                        len: IO_LEN as u32,
                        user_data: (b * BATCH_SIZE + i) as u64,
                        guest_addr: (data_base + i * IO_LEN) as u64,
                        offset_or_port: (blk * IO_LEN) as u64,
                    }));
                }
                if guest.submit_need_kick() {
                    kicks += 1;
                }
                let rep = driver.poll_once(&ring);
                assert_eq!(rep.drained as usize, BATCH_SIZE);
                assert_eq!(guest.drain_cqes(&mut cqe_buf), BATCH_SIZE);
                assert_eq!(cqe_buf[0].res, IO_LEN as i32);
            }
            ring.set_host_polling(false);
            let elapsed = start.elapsed();

            // Spot-check byte-exact content of the final read slot.
            let mut verify = [0u8; IO_LEN];
            let last_blk = ((BATCHES - 1) + (BATCH_SIZE - 1)) % DISK_BLOCKS;
            ring.memory()
                .read_bytes(data_base + (BATCH_SIZE - 1) * IO_LEN, &mut verify);
            assert_eq!(verify, [(last_blk as u8).wrapping_mul(17) ^ 0xA5; IO_LEN]);

            let total_bytes = (TOTAL_OPS * IO_LEN) as f64;
            let gb_per_s = total_bytes / elapsed.as_secs_f64() / 1e9;
            let st = ring.stats();
            let total_irqs = irqs.load(Ordering::Relaxed);
            assert_eq!(total_irqs, 1, "{name}: expected exactly 1 coalesced final IRQ");
            assert_eq!(st.cq_irqs_suppressed as usize, BATCHES - 1);
            let kick_reduction_pct = 100.0 * (1.0 - (kicks as f64 / TOTAL_OPS as f64));
            let irq_reduction_pct = 100.0 * (1.0 - (total_irqs as f64 / TOTAL_OPS as f64));
            assert!(kick_reduction_pct >= 99.0);
            assert!(irq_reduction_pct >= 99.0);
            eprintln!(
                "[io_ring block bench | {name}] ops={TOTAL_OPS} ({:.0} MiB) elapsed={:.2}ms throughput={gb_per_s:.2} GB/s kicks={kicks}/{TOTAL_OPS} ({kick_reduction_pct:.2}% reduction) irqs={total_irqs}/{TOTAL_OPS} ({irq_reduction_pct:.2}% reduction)",
                total_bytes / (1024.0 * 1024.0),
                elapsed.as_secs_f64() * 1e3,
            );
            (gb_per_s, irq_reduction_pct, kicks, total_irqs)
        };

        let mem_cow: Arc<dyn BlockDevice> =
            Arc::new(MemCowDisk::from_kwsparse(&sample_kwsparse_blocks(DISK_BLOCKS)).unwrap());
        let ram_disk = open_ephemeral_ram_disk(
            (DISK_BLOCKS * IO_LEN) as u64,
            DISK_BLOCKS * IO_LEN,
        )
        .unwrap();

        let (mem_gbs, mem_irq_red, _, _) = run_bench("MemCowDisk", mem_cow);
        let (ram_gbs, ram_irq_red, _, _) = run_bench("EphemeralRamDisk", ram_disk);
        assert!(mem_gbs > 0.0 && ram_gbs > 0.0);
        assert!(mem_irq_red >= 99.9 && ram_irq_red >= 99.9);
    }
}
