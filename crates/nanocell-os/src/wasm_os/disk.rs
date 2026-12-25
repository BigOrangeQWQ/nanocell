//! Block device abstractions (`/dev/wda` read-only distro image, `/dev/wdb` persistent ext4
//! overlay disk), `KWSPARS1` (raw or gzip) template decoder, cross-process disk locking, and
//! compact SQLite sparse 4 KiB block storage compatible with `@nanocell/runtime-wasm-os`.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::bufread::MultiGzDecoder;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use wasmtime::{Result, bail, format_err};

use crate::wasm_os::sync_util::{
    fill_random_best_effort, lock_or_recover, read_or_recover, write_or_recover,
};

pub(crate) const F_RO: u32 = 1;
pub(crate) const F_FLUSH: u32 = 2;
pub(crate) const F_DISCARD: u32 = 4;
pub(crate) const F_WRITE_ZEROES: u32 = 8;
pub(crate) const F_ANY_CPU: u32 = 16;

pub(crate) const COMPACT_BLOCK_SIZE: usize = 4096;
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const DATA_DISK_IDENTITY_PREFIX: &str = "kwdata-v1";
const KWSPARSE_MAGIC: &[u8; 8] = b"KWSPARS1";
const KWSPARSE_HEADER: usize = 24;
const MAX_DISK_SIZE: u64 = 64 << 30;
const MAX_MEM_COW_BLOCKS: usize = (256 << 20) / COMPACT_BLOCK_SIZE;
const DIRTY_FLUSH_THRESHOLD: usize = 512;
const CLEAN_BLOCK_CACHE_CAPACITY: usize = 1024;
const CLEAN_CACHE_SHARDS: usize = 16;
const CLEAN_SHARD_CAPACITY: usize = CLEAN_BLOCK_CACHE_CAPACITY / CLEAN_CACHE_SHARDS;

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

    fn insert_boxed(&mut self, blk: u64, data: Box<[u8; COMPACT_BLOCK_SIZE]>) {
        if let Some(&slot_idx) = self.index.get(&blk) {
            let slot = &mut self.slots[slot_idx];
            slot.data = data;
            slot.referenced = true;
            return;
        }
        if let Some(slot_idx) = self.free_slots.pop() {
            let slot = &mut self.slots[slot_idx];
            slot.blk = Some(blk);
            slot.data = data;
            slot.referenced = true;
            self.index.insert(blk, slot_idx);
            return;
        }
        if self.slots.len() < self.capacity {
            let slot_idx = self.slots.len();
            self.slots.push(ClockSlot {
                blk: Some(blk),
                referenced: true,
                data,
            });
            self.index.insert(blk, slot_idx);
            return;
        }
        let slot_idx = self.evict_slot(blk);
        let slot = &mut self.slots[slot_idx];
        slot.data = data;
        slot.referenced = true;
    }

    #[inline]
    fn invalidate(&mut self, blk: u64) {
        if let Some(slot_idx) = self.index.remove(&blk) {
            let slot = &mut self.slots[slot_idx];
            slot.blk = None;
            slot.referenced = false;
            self.free_slots.push(slot_idx);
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
/// `dirty (RwLock) -> db (Mutex) -> clean_shards[i] (Mutex)`
pub(crate) struct SqliteCowDisk {
    size: u64,
    dirty: RwLock<DirtyStateMap>,
    db: Mutex<SqliteDbInner>,
    clean_shards: [Mutex<CleanBlockCache>; CLEAN_CACHE_SHARDS],
    lock: Mutex<Option<DiskLockGuard>>,
}

fn init_sqlite_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA page_size = 4096;
         PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -16000;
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
            dirty: RwLock::new(DirtyStateMap {
                closed: false,
                stored,
                dirty: HashMap::new(),
            }),
            db: Mutex::new(SqliteDbInner {
                conn: Some(conn),
                generation,
            }),
            clean_shards: std::array::from_fn(|_| {
                Mutex::new(CleanBlockCache::new(CLEAN_SHARD_CAPACITY))
            }),
            lock: Mutex::new(Some(lock)),
        })
    }

    #[inline]
    fn shard_index(blk: u64) -> usize {
        (blk as usize) & (CLEAN_CACHE_SHARDS - 1)
    }

    /// Invalidate every block in `start_blk..=end_blk` whose shard bit is set in `touched_shards`,
    /// locking each touched clean-cache shard at most once with zero heap allocation.
    fn invalidate_clean_range(&self, start_blk: u64, end_blk: u64, mut touched_shards: u16) {
        const _: () = assert!(CLEAN_CACHE_SHARDS == 16);
        let mask = (CLEAN_CACHE_SHARDS as u64) - 1;
        while touched_shards != 0 {
            let shard = touched_shards.trailing_zeros() as usize;
            touched_shards &= touched_shards - 1;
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
            }
        }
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
        if let Some(ds) = state.dirty.get(&blk) {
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
                lock_or_recover(shard).insert_slice(blk, dst);
            }
            SqliteReadKind::EmptyZero => {
                lock_or_recover(shard).insert_zero(blk);
            }
            SqliteReadKind::Missing => {}
        }
        Ok(())
    }

    /// Flush all dirty blocks to SQLite while the caller holds `self.dirty.write()`.
    /// Lock ordering: `dirty (write) -> db` (released) -> `clean_shards[i]` (one at a time).
    fn flush_locked(&self, state: &mut DirtyStateMap) -> io::Result<()> {
        if state.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        if state.dirty.is_empty() {
            return Ok(());
        }
        let mut had_deletes = false;
        {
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
                    let mut upsert = tx
                        .prepare_cached(
                            "INSERT OR REPLACE INTO blocks (idx, data) VALUES (?1, ?2)",
                        )
                        .map_err(|e| io::Error::other(format!("sqlite prepare upsert: {e}")))?;
                    let mut del = tx
                        .prepare_cached("DELETE FROM blocks WHERE idx = ?1")
                        .map_err(|e| io::Error::other(format!("sqlite prepare delete: {e}")))?;
                    // Dirty blocks are already normalized on write: Data(_) is guaranteed non-zero.
                    for (&idx, ds) in &state.dirty {
                        match ds {
                            DirtyState::Data(buf) => {
                                upsert
                                    .execute(params![idx as i64, buf.as_slice()])
                                    .map_err(|e| io::Error::other(format!("sqlite upsert: {e}")))?;
                            }
                            DirtyState::Deleted => {
                                del.execute(params![idx as i64])
                                    .map_err(|e| io::Error::other(format!("sqlite delete: {e}")))?;
                                had_deletes = true;
                            }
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
        }

        // Update in-memory dirty/stored/clean_shards tracking only after SQLite commit succeeds.
        // Group updates by clean-cache shard so each touched shard mutex is acquired at most once.
        let drained = std::mem::take(&mut state.dirty);
        let mut by_shard: [Vec<(u64, DirtyState)>; CLEAN_CACHE_SHARDS] =
            std::array::from_fn(|_| Vec::new());
        for (idx, ds) in drained {
            match &ds {
                DirtyState::Data(_) => {
                    state.stored.insert(idx);
                }
                DirtyState::Deleted => {
                    state.stored.remove(&idx);
                }
            }
            by_shard[Self::shard_index(idx)].push((idx, ds));
        }
        for (shard_idx, entries) in by_shard.into_iter().enumerate() {
            if entries.is_empty() {
                continue;
            }
            let mut cache = lock_or_recover(&self.clean_shards[shard_idx]);
            for (idx, ds) in entries {
                match ds {
                    DirtyState::Data(buf) => cache.insert_boxed(idx, buf),
                    DirtyState::Deleted => cache.invalidate(idx),
                }
            }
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
        let mut zero_run = 0usize;
        while len > 0 {
            let blk = off / COMPACT_BLOCK_SIZE as u64;
            let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
            let take = (COMPACT_BLOCK_SIZE - in_blk).min(len);
            if let Some(ds) = state.dirty.get(&blk) {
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
                            lock_or_recover(shard).insert_slice(blk, &scratch);
                        }
                        SqliteReadKind::EmptyZero => {
                            zero_run += take;
                            lock_or_recover(shard).insert_zero(blk);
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
                        if state.stored.contains(&blk) {
                            state.dirty.insert(blk, DirtyState::Deleted);
                        } else {
                            state.dirty.remove(&blk);
                        }
                    } else if let Some(DirtyState::Data(buf)) = state.dirty.get_mut(&blk) {
                        buf.copy_from_slice(&src[..take]);
                    } else {
                        let mut buf = Box::new([0u8; COMPACT_BLOCK_SIZE]);
                        buf.copy_from_slice(&src[..take]);
                        state.dirty.insert(blk, DirtyState::Data(buf));
                    }
                } else if let Some(DirtyState::Data(buf)) = state.dirty.get_mut(&blk) {
                    buf[in_blk..in_blk + take].copy_from_slice(&src[..take]);
                    if is_zero_slice(buf.as_slice()) {
                        if state.stored.contains(&blk) {
                            state.dirty.insert(blk, DirtyState::Deleted);
                        } else {
                            state.dirty.remove(&blk);
                        }
                    }
                } else {
                    let mut buf = Box::new([0u8; COMPACT_BLOCK_SIZE]);
                    self.read_block_with_dirty_lock(&state, blk, &mut buf)?;
                    buf[in_blk..in_blk + take].copy_from_slice(&src[..take]);
                    if is_zero_slice(buf.as_slice()) {
                        if state.stored.contains(&blk) {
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
        if state.dirty.len() >= DIRTY_FLUSH_THRESHOLD {
            self.flush_locked(&mut state)?;
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        let mut state = write_or_recover(&self.dirty);
        self.flush_locked(&mut state)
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
                    if state.stored.contains(&blk) {
                        state.dirty.insert(blk, DirtyState::Deleted);
                        mark_touched(blk);
                    } else if state.dirty.remove(&blk).is_some() {
                        mark_touched(blk);
                    }
                } else if let Some(DirtyState::Data(buf)) = state.dirty.get_mut(&blk) {
                    buf[in_blk..in_blk + take].fill(0);
                    if is_zero_slice(buf.as_slice()) {
                        if state.stored.contains(&blk) {
                            state.dirty.insert(blk, DirtyState::Deleted);
                        } else {
                            state.dirty.remove(&blk);
                        }
                    }
                    mark_touched(blk);
                } else if state.dirty.contains_key(&blk) || state.stored.contains(&blk) {
                    let mut buf = Box::new([0u8; COMPACT_BLOCK_SIZE]);
                    self.read_block_with_dirty_lock(&state, blk, &mut buf)?;
                    buf[in_blk..in_blk + take].fill(0);
                    if is_zero_slice(buf.as_slice()) {
                        if state.stored.contains(&blk) {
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
        if state.dirty.len() >= DIRTY_FLUSH_THRESHOLD {
            self.flush_locked(&mut state)?;
        }
        Ok(())
    }

    fn close(&self) {
        let conn_to_close = {
            let mut state = write_or_recover(&self.dirty);
            if !state.closed {
                let _ = self.flush_locked(&mut state);
                state.closed = true;
            }
            let conn = lock_or_recover(&self.db).conn.take();
            for shard in &self.clean_shards {
                lock_or_recover(shard).clear();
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
}
