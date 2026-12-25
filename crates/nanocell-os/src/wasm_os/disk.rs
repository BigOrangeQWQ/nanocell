//! Block device abstractions (`/dev/wda` read-only distro image, `/dev/wdb` persistent ext4
//! overlay disk), `KWSPARS1` (raw or gzip) template decoder, cross-process disk locking, and
//! compact SQLite sparse 4 KiB block storage compatible with `@nanocell/runtime-wasm-os`.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::bufread::GzDecoder;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use wasmtime::{Result, bail, format_err};

use crate::wasm_os::sync_util::{fill_random, lock_or_recover};

pub(crate) const F_RO: u32 = 1;
pub(crate) const F_FLUSH: u32 = 2;
pub(crate) const F_DISCARD: u32 = 4;
pub(crate) const F_WRITE_ZEROES: u32 = 8;

pub(crate) const COMPACT_BLOCK_SIZE: usize = 4096;
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const DATA_DISK_IDENTITY_PREFIX: &str = "kwdata-v1";
const KWSPARSE_MAGIC: &[u8; 8] = b"KWSPARS1";
const KWSPARSE_HEADER: usize = 24;
const MAX_DISK_SIZE: u64 = 64 << 30;
const MAX_MEM_COW_BLOCKS: usize = (256 << 20) / COMPACT_BLOCK_SIZE;
const DIRTY_FLUSH_THRESHOLD: usize = 512;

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
    buf.iter().all(|&b| b == 0)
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

fn active_lock_tokens() -> &'static Mutex<HashSet<String>> {
    static TOKENS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    TOKENS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn process_start_ms() -> u64 {
    static START_MS: OnceLock<u64> = OnceLock::new();
    *START_MS.get_or_init(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    })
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

fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if raw_pid <= 0 {
            return false;
        }
        // SAFETY: kill(raw_pid, 0) with a validated positive pid_t only probes process
        // existence and delivers no signal.
        let rc = unsafe { libc::kill(raw_pid, 0) };
        if rc == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const STILL_ACTIVE: u32 = 259;
        // SAFETY: OpenProcess is a standard Win32 query; returned non-null handles are closed.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if !handle.is_null() {
            let mut exit_code: u32 = 0;
            // SAFETY: `handle` is valid and `&mut exit_code` points to writable stack storage.
            let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
            // SAFETY: handle is valid and owned here.
            unsafe {
                CloseHandle(handle);
            }
            ok != 0 && exit_code == STILL_ACTIVE
        } else {
            // ERROR_ACCESS_DENIED (5) means the process exists under another token.
            io::Error::last_os_error().raw_os_error() == Some(5)
        }
    }
}

enum LockAcquireError {
    Busy(String),
    Fatal(wasmtime::Error),
}

/// Exclusive cross-process + in-process lockfile guard (`<path>.lock`).
pub(crate) struct DiskLockGuard {
    lock_key: PathBuf,
    lock_path: PathBuf,
    token: String,
    released: Mutex<bool>,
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
        // Initialize process start timestamp before creating any lockfile.
        let _ = process_start_ms();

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

        let mut token_bytes = [0u8; 12];
        fill_random(&mut token_bytes);
        let token: String = token_bytes.iter().map(|b| format!("{b:02x}")).collect();
        lock_or_recover(active_lock_tokens()).insert(token.clone());

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let payload = match serde_json::to_string(&LockPayload {
            pid: std::process::id(),
            token: token.clone(),
            created_at,
        }) {
            Ok(p) => p,
            Err(err) => {
                lock_or_recover(active_lock_tokens()).remove(&token);
                lock_or_recover(in_process_locks()).remove(&lock_key);
                return Err(LockAcquireError::Fatal(err.into()));
            }
        };

        for _attempt in 0..2 {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    if let Err(err) = f.write_all(payload.as_bytes()).and_then(|()| f.sync_all()) {
                        drop(f);
                        let _ = fs::remove_file(&lock_path);
                        lock_or_recover(active_lock_tokens()).remove(&token);
                        lock_or_recover(in_process_locks()).remove(&lock_key);
                        return Err(LockAcquireError::Fatal(err.into()));
                    }
                    return Ok(Self {
                        lock_key,
                        lock_path,
                        token,
                        released: Mutex::new(false),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if !try_clean_stale_lock(&lock_path) {
                        lock_or_recover(active_lock_tokens()).remove(&token);
                        lock_or_recover(in_process_locks()).remove(&lock_key);
                        return Err(LockAcquireError::Busy(format!(
                            "persistent OS Sandbox disk {} is already locked ({})",
                            resolved.display(),
                            lock_path.display()
                        )));
                    }
                }
                Err(e) => {
                    lock_or_recover(active_lock_tokens()).remove(&token);
                    lock_or_recover(in_process_locks()).remove(&lock_key);
                    return Err(LockAcquireError::Fatal(e.into()));
                }
            }
        }

        lock_or_recover(active_lock_tokens()).remove(&token);
        lock_or_recover(in_process_locks()).remove(&lock_key);
        Err(LockAcquireError::Busy(format!(
            "persistent OS Sandbox disk {} is already locked ({})",
            resolved.display(),
            lock_path.display()
        )))
    }

    pub(crate) fn release(&self) {
        let mut released = lock_or_recover(&self.released);
        if *released {
            return;
        }
        *released = true;
        drop(released);

        if let Ok(raw) = fs::read_to_string(&self.lock_path)
            && let Ok(parsed) = serde_json::from_str::<LockPayload>(&raw)
            && parsed.token == self.token
        {
            let _ = fs::remove_file(&self.lock_path);
        }
        lock_or_recover(active_lock_tokens()).remove(&self.token);
        lock_or_recover(in_process_locks()).remove(&self.lock_key);
    }
}

impl Drop for DiskLockGuard {
    fn drop(&mut self) {
        self.release();
    }
}

fn try_clean_stale_lock(lock_path: &Path) -> bool {
    let raw = match fs::read_to_string(lock_path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    let parsed: LockPayload = match serde_json::from_str(&raw) {
        Ok(p) => p,
        Err(_) => {
            let stale = fs::metadata(lock_path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .is_some_and(|age| age > Duration::from_secs(5));
            if stale {
                let _ = fs::remove_file(lock_path);
                return true;
            }
            return false;
        }
    };
    if parsed.pid == std::process::id() {
        // Never remove a lock belonging to an active in-process holder or created during
        // this process's lifetime (which could race across alias paths or symlinks).
        if lock_or_recover(active_lock_tokens()).contains(&parsed.token)
            || parsed.created_at >= process_start_ms()
        {
            return false;
        }
        let _ = fs::remove_file(lock_path);
        return true;
    }
    if is_process_alive(parsed.pid) {
        return false;
    }
    let _ = fs::remove_file(lock_path);
    true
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
        let mut gz = GzDecoder::new(raw_or_gz.take(64 * 1024));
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

    if size == 0
        || size > MAX_DISK_SIZE
        || !(COMPACT_BLOCK_SIZE..=(1 << 20)).contains(&block)
        || !block.is_power_of_two()
        || !block.is_multiple_of(COMPACT_BLOCK_SIZE)
        || count as u64 > size / block as u64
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
        if index >= size / block as u64 || offsets.last().is_some_and(|&last| index <= last) {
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

pub(crate) struct ReadOnlyFileDisk {
    file: Arc<File>,
    size: u64,
}

impl ReadOnlyFileDisk {
    pub(crate) fn from_file(file: Arc<File>) -> Result<Self> {
        let size = file.metadata()?.len();
        Ok(Self { file, size })
    }
}

impl BlockDevice for ReadOnlyFileDisk {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        true
    }

    fn read_at(&self, off: u64, dst: &mut [u8]) -> io::Result<()> {
        file_read_exact_at(&self.file, dst, off)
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
        file_read_exact_at(&self.file, dst, off)
    }

    fn write_at(&self, off: u64, src: &[u8]) -> io::Result<()> {
        let _g = lock_or_recover(&self.writes);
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
        self.file.sync_data()
    }

    fn discard(&self, off: u64, len: u64) -> io::Result<()> {
        self.write_zeroes(off, len)
    }

    fn write_zeroes(&self, mut off: u64, mut len: u64) -> io::Result<()> {
        let _g = lock_or_recover(&self.writes);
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
        let _ = self.file.sync_data();
        if let Some(lock) = lock_or_recover(&self.lock).take() {
            lock.release();
        }
    }
}

// ==================== Ephemeral In-Memory Sparse CoW Disk ====================

pub(crate) struct MemCowDisk {
    size: u64,
    blocks: Mutex<HashMap<u64, Box<[u8; COMPACT_BLOCK_SIZE]>>>,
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
            blocks: Mutex::new(map),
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
        let blocks = lock_or_recover(&self.blocks);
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
        let mut blocks = lock_or_recover(&self.blocks);
        while !src.is_empty() {
            let blk = off / COMPACT_BLOCK_SIZE as u64;
            let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
            let take = (COMPACT_BLOCK_SIZE - in_blk).min(src.len());
            if in_blk == 0 && take == COMPACT_BLOCK_SIZE && is_zero_slice(&src[..take]) {
                blocks.remove(&blk);
            } else {
                if !blocks.contains_key(&blk) && blocks.len() >= MAX_MEM_COW_BLOCKS {
                    return Err(io::Error::new(
                        io::ErrorKind::StorageFull,
                        "ephemeral disk memory budget exhausted",
                    ));
                }
                let entry = blocks
                    .entry(blk)
                    .or_insert_with(|| Box::new([0u8; COMPACT_BLOCK_SIZE]));
                entry[in_blk..in_blk + take].copy_from_slice(&src[..take]);
                if is_zero_slice(entry.as_slice()) {
                    blocks.remove(&blk);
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
        let mut blocks = lock_or_recover(&self.blocks);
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

struct SqliteDiskInner {
    conn: Option<Connection>,
    stored: HashSet<u64>,
    dirty: HashMap<u64, DirtyState>,
    generation: u64,
}

/// Compact single-file SQLite sparse block device compatible with
/// `packages/runtime-wasm-os/src/sqlite-overlay-store.ts`.
pub(crate) struct SqliteCowDisk {
    size: u64,
    inner: Mutex<SqliteDiskInner>,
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
    fill_random(&mut uid_bytes);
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
    fill_random(&mut suffix);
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
            inner: Mutex::new(SqliteDiskInner {
                conn: Some(conn),
                stored,
                dirty: HashMap::new(),
                generation,
            }),
            lock: Mutex::new(Some(lock)),
        })
    }

    fn read_block_locked(inner: &SqliteDiskInner, blk: u64, dst: &mut [u8; COMPACT_BLOCK_SIZE]) -> io::Result<()> {
        let Some(conn) = inner.conn.as_ref() else {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        };
        if let Some(state) = inner.dirty.get(&blk) {
            match state {
                DirtyState::Data(buf) => dst.copy_from_slice(buf.as_slice()),
                DirtyState::Deleted => dst.fill(0),
            }
            return Ok(());
        }
        if !inner.stored.contains(&blk) {
            dst.fill(0);
            return Ok(());
        }
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT data FROM blocks WHERE idx = ?1",
                params![blk as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| io::Error::other(format!("sqlite block read failed: {e}")))?;
        match blob {
            Some(b) if b.len() == COMPACT_BLOCK_SIZE => dst.copy_from_slice(&b),
            Some(b) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "corrupt sqlite disk block {blk}: expected {COMPACT_BLOCK_SIZE} bytes, got {}",
                        b.len()
                    ),
                ));
            }
            None => dst.fill(0),
        }
        Ok(())
    }

    fn flush_locked(inner: &mut SqliteDiskInner) -> io::Result<()> {
        let Some(conn) = inner.conn.as_mut() else {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        };
        if inner.dirty.is_empty() {
            return Ok(());
        }
        let mut had_deletes = false;
        let next_gen = inner.generation.saturating_add(1);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| io::Error::other(format!("sqlite begin tx: {e}")))?;
        {
            let mut upsert = tx
                .prepare_cached("INSERT OR REPLACE INTO blocks (idx, data) VALUES (?1, ?2)")
                .map_err(|e| io::Error::other(format!("sqlite prepare upsert: {e}")))?;
            let mut del = tx
                .prepare_cached("DELETE FROM blocks WHERE idx = ?1")
                .map_err(|e| io::Error::other(format!("sqlite prepare delete: {e}")))?;
            for (&idx, state) in &inner.dirty {
                match state {
                    DirtyState::Data(buf) => {
                        if is_zero_slice(buf.as_slice()) {
                            del.execute(params![idx as i64])
                                .map_err(|e| io::Error::other(format!("sqlite delete: {e}")))?;
                            had_deletes = true;
                        } else {
                            upsert
                                .execute(params![idx as i64, buf.as_slice()])
                                .map_err(|e| io::Error::other(format!("sqlite upsert: {e}")))?;
                        }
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

        // Update in-memory dirty/stored tracking only after the SQLite transaction commits.
        for (idx, state) in inner.dirty.drain() {
            match state {
                DirtyState::Data(buf) if !is_zero_slice(buf.as_slice()) => {
                    inner.stored.insert(idx);
                }
                DirtyState::Data(_) | DirtyState::Deleted => {
                    inner.stored.remove(&idx);
                }
            }
        }
        inner.generation = next_gen;

        if had_deletes {
            let _ = conn.execute_batch("PRAGMA incremental_vacuum;");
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
        let inner = lock_or_recover(&self.inner);
        if inner.conn.is_none() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        let mut scratch = [0u8; COMPACT_BLOCK_SIZE];
        while !dst.is_empty() {
            let blk = off / COMPACT_BLOCK_SIZE as u64;
            let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
            let take = (COMPACT_BLOCK_SIZE - in_blk).min(dst.len());
            Self::read_block_locked(&inner, blk, &mut scratch)?;
            dst[..take].copy_from_slice(&scratch[in_blk..in_blk + take]);
            off += take as u64;
            dst = &mut dst[take..];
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
        let mut inner = lock_or_recover(&self.inner);
        if inner.conn.is_none() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        while !src.is_empty() {
            let blk = off / COMPACT_BLOCK_SIZE as u64;
            let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
            let take = (COMPACT_BLOCK_SIZE - in_blk).min(src.len());
            if in_blk == 0 && take == COMPACT_BLOCK_SIZE {
                if is_zero_slice(&src[..take]) {
                    if inner.stored.contains(&blk) {
                        inner.dirty.insert(blk, DirtyState::Deleted);
                    } else {
                        inner.dirty.remove(&blk);
                    }
                } else {
                    let mut buf = Box::new([0u8; COMPACT_BLOCK_SIZE]);
                    buf.copy_from_slice(&src[..take]);
                    inner.dirty.insert(blk, DirtyState::Data(buf));
                }
            } else {
                let mut buf = Box::new([0u8; COMPACT_BLOCK_SIZE]);
                Self::read_block_locked(&inner, blk, &mut buf)?;
                buf[in_blk..in_blk + take].copy_from_slice(&src[..take]);
                if is_zero_slice(buf.as_slice()) {
                    if inner.stored.contains(&blk) {
                        inner.dirty.insert(blk, DirtyState::Deleted);
                    } else {
                        inner.dirty.remove(&blk);
                    }
                } else {
                    inner.dirty.insert(blk, DirtyState::Data(buf));
                }
            }
            off += take as u64;
            src = &src[take..];
        }
        if inner.dirty.len() >= DIRTY_FLUSH_THRESHOLD {
            Self::flush_locked(&mut inner)?;
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        let mut inner = lock_or_recover(&self.inner);
        Self::flush_locked(&mut inner)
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
        let mut inner = lock_or_recover(&self.inner);
        if inner.conn.is_none() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disk closed"));
        }
        while len > 0 {
            let blk = off / COMPACT_BLOCK_SIZE as u64;
            let in_blk = (off % COMPACT_BLOCK_SIZE as u64) as usize;
            let take = ((COMPACT_BLOCK_SIZE - in_blk) as u64).min(len) as usize;
            if in_blk == 0 && take == COMPACT_BLOCK_SIZE {
                if inner.stored.contains(&blk) {
                    inner.dirty.insert(blk, DirtyState::Deleted);
                } else {
                    inner.dirty.remove(&blk);
                }
            } else if inner.dirty.contains_key(&blk) || inner.stored.contains(&blk) {
                let mut buf = Box::new([0u8; COMPACT_BLOCK_SIZE]);
                Self::read_block_locked(&inner, blk, &mut buf)?;
                buf[in_blk..in_blk + take].fill(0);
                if is_zero_slice(buf.as_slice()) {
                    if inner.stored.contains(&blk) {
                        inner.dirty.insert(blk, DirtyState::Deleted);
                    } else {
                        inner.dirty.remove(&blk);
                    }
                } else {
                    inner.dirty.insert(blk, DirtyState::Data(buf));
                }
            }
            off += take as u64;
            len -= take as u64;
        }
        if inner.dirty.len() >= DIRTY_FLUSH_THRESHOLD {
            Self::flush_locked(&mut inner)?;
        }
        Ok(())
    }

    fn close(&self) {
        let mut inner = lock_or_recover(&self.inner);
        if inner.conn.is_some() {
            let _ = Self::flush_locked(&mut inner);
        }
        if let Some(conn) = inner.conn.take() {
            let _ = conn.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);");
            drop(conn);
        }
        drop(inner);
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
    if disk_path.exists() && !is_sqlite_file(disk_path) {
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
}
