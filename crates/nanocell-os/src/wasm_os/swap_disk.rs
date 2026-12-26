// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! Host cache-directory backed sparse swap block device (`HostSwapDisk`) and quota/reaper
//! coordinator (`HostSwapCacheManager`) for `wasm-os`.
//!
//! Each Linux micro-VM receives a private, sparse, pre-formatted Linux v1 swap image
//! (`<swap_cache_dir>/kwswap-<pid>-<vm_id>.img`, mode `0o600` on Unix) exposed through `kwblk`
//! with `F_DISCARD | F_WRITE_ZEROES | F_ANY_CPU | F_ANY_CPU_RW`:
//!
//! - **Zero anonymous RAM buffering**: `read_at` / `write_at` issue positional `pread` / `pwrite`
//!   (`seek_read` / `seek_write` on Windows) directly against the OS file descriptor so guest
//!   swap traffic never bloats host `phys_footprint`.
//! - **Sparse on creation**: logical capacity is `[256 MiB, 16384 MiB]` (default `256 MiB`),
//!   while only the 4 KiB `SWAPSPACE2` header is physically allocated until pages swap out.
//! - **Cross-OS sparse hole-punching**: `discard()` and `write_zeroes()` punch real holes back
//!   to the host filesystem (`fcntl(F_PUNCHHOLE)` on macOS APFS, `fallocate(FALLOC_FL_PUNCH_HOLE
//!   | FALLOC_FL_KEEP_SIZE)` on Linux, `DeviceIoControl(FSCTL_SET_ZERO_DATA)` on Windows) so
//!   freed guest swap slots immediately reclaim host disk blocks.
//! - **Strict capacity & quota enforcement + auto-reap**: out-of-range writes fail cleanly with
//!   `StorageFull` (`-ENOSPC`), optional directory-wide total capacity quotas cap concurrent VMs,
//!   startup reaping unlinks orphaned `kwswap-<dead_pid>-*.img` files left by crashed hosts, and
//!   `close()` / `Drop` unlinks the backing file immediately.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use serde::{Deserialize, Serialize};

use crate::wasm_os::disk::{
    BlockDevice, F_ANY_CPU, F_ANY_CPU_RW, F_DISCARD, F_WRITE_ZEROES, file_read_exact_at,
};
use crate::wasm_os::sync_util::{
    fill_random_best_effort, lock_or_recover, read_or_recover, write_or_recover,
};

use crate::config::{MAX_SWAP_MIB, MIN_SWAP_MIB};
/// Optional environment variable capping aggregate swap capacity (MiB) across concurrent VMs
/// sharing the same swap cache directory.
pub const ENV_SWAP_QUOTA_MIB: &str = "NANOCELL_OS_SWAP_QUOTA_MIB";

pub(crate) const SWAP_PAGE_SIZE: usize = 4096;
pub(crate) const SWAP_HEADER_VERSION: u32 = 1;
pub(crate) const SWAP_HEADER_MAGIC: &[u8; 10] = b"SWAPSPACE2";
pub(crate) const SWAP_VOLUME_LABEL: &str = "kwswap";
pub(crate) const SWAP_FILE_PREFIX: &str = "kwswap-";
pub(crate) const SWAP_FILE_SUFFIX: &str = ".img";

static GLOBAL_VM_SWAP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Live telemetry snapshot for an attached [`HostSwapDisk`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapDiskStatsSnapshot {
    /// Host sparse backing file path (`<swap_cache_dir>/kwswap-<pid>-<vm_id>.img`).
    pub path: PathBuf,
    /// Configured logical swap capacity in bytes (`swap_mib * 1 MiB`).
    pub capacity_bytes: u64,
    /// Cumulative bytes written by the guest into swap.
    pub written_bytes: u64,
    /// Cumulative bytes read by the guest from swap.
    pub read_bytes: u64,
    /// Cumulative bytes discarded / hole-punched back to the host filesystem.
    pub discarded_bytes: u64,
    /// Cumulative number of discard / hole-punch requests handled.
    pub discard_ops: u64,
    /// Current physical host disk bytes allocated (`st_blocks * 512` on Unix).
    pub allocated_disk_bytes: u64,
    /// Whether the underlying host filesystem supported native sparse hole-punching.
    pub hole_punch_supported: bool,
}

/// Summary returned by [`HostSwapCacheManager::reap_stale_swap_files`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SwapReapReport {
    pub scanned_files: usize,
    pub reaped_files: usize,
    pub reclaimed_bytes: u64,
    pub skipped_live: usize,
}

/// Validate `swap_mib` against the strict `[MIN_SWAP_MIB, MAX_SWAP_MIB]` (`256..=16384`) range
/// and return the logical capacity in bytes.
pub(crate) fn validate_swap_mib(swap_mib: u32) -> io::Result<u64> {
    if swap_mib < MIN_SWAP_MIB {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("wasmOs.swapMib must be at least {MIN_SWAP_MIB} MiB (got {swap_mib})"),
        ));
    }
    if swap_mib > MAX_SWAP_MIB {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("wasmOs.swapMib must be at most {MAX_SWAP_MIB} MiB (got {swap_mib})"),
        ));
    }
    Ok(u64::from(swap_mib) << 20)
}

/// Build an exact Linux 7.4-valid 4 KiB v1 `union swap_header` (`SWAPSPACE2`).
///
/// Layout (`PAGE_SIZE = 4096`, `include/linux/swap.h`):
/// - `0..1024`: `bootbits` (zeros)
/// - `1024..1028`: `version = 1` (LE `u32`)
/// - `1028..1032`: `last_page = (capacity_bytes / 4096) - 1` (LE `u32`)
/// - `1032..1036`: `nr_badpages = 0` (LE `u32`)
/// - `1036..1052`: `sws_uuid` (16 random bytes with RFC 4122 v4 bits)
/// - `1052..1068`: `sws_volume` (16-byte NUL-padded label, e.g. `"kwswap\0..."`)
/// - `1068..4086`: padding / `badpages` (zeros)
/// - `4086..4096`: `"SWAPSPACE2"` magic (10 bytes)
pub(crate) fn build_linux_swap_header_v1(
    capacity_bytes: u64,
    label: &str,
) -> io::Result<[u8; SWAP_PAGE_SIZE]> {
    let min_bytes = u64::from(MIN_SWAP_MIB) << 20;
    let max_bytes = u64::from(MAX_SWAP_MIB) << 20;
    if capacity_bytes < min_bytes
        || capacity_bytes > max_bytes
        || !capacity_bytes.is_multiple_of(SWAP_PAGE_SIZE as u64)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "swap capacity {capacity_bytes} bytes must be page-aligned within {min_bytes}..={max_bytes}"
            ),
        ));
    }
    let total_pages = capacity_bytes / (SWAP_PAGE_SIZE as u64);
    let last_page = u32::try_from(total_pages - 1).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("swap capacity {capacity_bytes} exceeds v1 swap page limit"),
        )
    })?;

    let mut hdr = [0u8; SWAP_PAGE_SIZE];
    hdr[1024..1028].copy_from_slice(&SWAP_HEADER_VERSION.to_le_bytes());
    hdr[1028..1032].copy_from_slice(&last_page.to_le_bytes());
    hdr[1032..1036].copy_from_slice(&0u32.to_le_bytes());

    let mut uuid = [0u8; 16];
    fill_random_best_effort(&mut uuid);
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    hdr[1036..1052].copy_from_slice(&uuid);

    let label_bytes = label.as_bytes();
    let copy_len = label_bytes.len().min(15);
    hdr[1052..1052 + copy_len].copy_from_slice(&label_bytes[..copy_len]);

    hdr[4086..4096].copy_from_slice(SWAP_HEADER_MAGIC);
    Ok(hdr)
}

#[inline]
fn is_zero_slice(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<8>();
    chunks.iter().all(|c| u64::from_ne_bytes(*c) == 0) && rem.iter().all(|&b| b == 0)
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
                    "short write to host swap disk",
                ));
            }
            pos += n;
        }
        Ok(())
    }
}

fn write_zero_bytes_at(file: &File, mut off: u64, mut len: u64) -> io::Result<()> {
    static CHUNK: [u8; 65_536] = [0u8; 65_536];
    while len > 0 {
        let take = len.min(CHUNK.len() as u64) as usize;
        file_write_all_at(file, &CHUNK[..take], off)?;
        off += take as u64;
        len -= take as u64;
    }
    Ok(())
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "DeviceIoControl"]
    fn win32_device_io_control(
        h_device: *mut std::ffi::c_void,
        dw_io_control_code: u32,
        lp_in_buffer: *const std::ffi::c_void,
        n_in_buffer_size: u32,
        lp_out_buffer: *mut std::ffi::c_void,
        n_out_buffer_size: u32,
        lp_bytes_returned: *mut u32,
        lp_overlapped: *mut std::ffi::c_void,
    ) -> i32;

    #[link_name = "GetCompressedFileSizeW"]
    fn win32_get_compressed_file_size_w(
        lp_file_name: *const u16,
        lp_file_size_high: *mut u32,
    ) -> u32;
}

fn mark_file_sparse_os(file: &File) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
        let mut bytes_returned: u32 = 0;
        // SAFETY: `file.as_raw_handle()` is a valid open file handle; `FSCTL_SET_SPARSE`
        // accepts null input/output pointers and writes `bytes_returned`.
        let ok = unsafe {
            win32_device_io_control(
                file.as_raw_handle(),
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        ok != 0
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        true
    }
}

/// Punch a filesystem-aligned sparse hole in `file` at `[off, off + len)`.
///
/// Returns `Ok(true)` if the OS natively punched a sparse hole, `Ok(false)` if the underlying
/// filesystem does not support hole-punching, or `Err(e)` on a hard I/O error.
fn punch_hole_os(file: &File, off: u64, len: u64) -> io::Result<bool> {
    if len == 0 {
        return Ok(true);
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let off_i64 = i64::try_from(off)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "punch offset overflow"))?;
        let len_i64 = i64::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "punch length overflow"))?;
        // macOS `<sys/fcntl.h>`: `F_PUNCHHOLE = 99`, `struct fpunchhole`.
        const F_PUNCHHOLE_CMD: libc::c_int = 99;
        #[repr(C)]
        struct FPunchHole {
            fp_flags: u32,
            reserved: u32,
            fp_offset: libc::off_t,
            fp_length: libc::off_t,
        }
        let mut cmd = FPunchHole {
            fp_flags: 0,
            reserved: 0,
            fp_offset: off_i64,
            fp_length: len_i64,
        };
        // SAFETY: `file.as_raw_fd()` is a valid writable file descriptor and `cmd` matches
        // macOS `struct fpunchhole` ABI (`F_PUNCHHOLE = 99`).
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), F_PUNCHHOLE_CMD, &mut cmd) };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::EINVAL | libc::ENOSYS)
        ) {
            return Ok(false);
        }
        Err(err)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::io::AsRawFd;
        let off_i64 = i64::try_from(off)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "punch offset overflow"))?;
        let len_i64 = i64::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "punch length overflow"))?;
        // SAFETY: `file.as_raw_fd()` is a valid writable file descriptor.
        let rc = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                off_i64,
                len_i64,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
        ) {
            return Ok(false);
        }
        Err(err)
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawHandle;
        const FSCTL_SET_ZERO_DATA: u32 = 0x0009_80C8;
        #[repr(C)]
        struct FileZeroDataInformation {
            file_offset: i64,
            beyond_final_zero: i64,
        }
        let end = off
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "punch range overflow"))?;
        let info = FileZeroDataInformation {
            file_offset: i64::try_from(off)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "punch offset overflow"))?,
            beyond_final_zero: i64::try_from(end)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "punch end overflow"))?,
        };
        let mut bytes_returned: u32 = 0;
        // SAFETY: `file.as_raw_handle()` is a valid writable handle and `info` matches Win32
        // `FILE_ZERO_DATA_INFORMATION`.
        let ok = unsafe {
            win32_device_io_control(
                file.as_raw_handle(),
                FSCTL_SET_ZERO_DATA,
                (&info as *const FileZeroDataInformation).cast(),
                std::mem::size_of::<FileZeroDataInformation>() as u32,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        Ok(ok != 0)
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "android",
        target_os = "windows"
    )))]
    {
        let _ = (file, off, len);
        Ok(false)
    }
}

fn allocated_disk_bytes_os(file: &File, path: &Path) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        file.metadata()
            .map(|m| m.blocks().saturating_mul(512))
            .unwrap_or(0)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const INVALID_FILE_SIZE: u32 = u32::MAX;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut high: u32 = 0;
        // SAFETY: `wide` is NUL-terminated UTF-16 and `high` is a valid out pointer.
        let low = unsafe { win32_get_compressed_file_size_w(wide.as_ptr(), &mut high) };
        if low != INVALID_FILE_SIZE || io::Error::last_os_error().raw_os_error() == Some(0) {
            return (u64::from(high) << 32) | u64::from(low);
        }
        file.metadata().map(|m| m.len()).unwrap_or(0)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        file.metadata().map(|m| m.len()).unwrap_or(0)
    }
}

/// Parse `<pid>` from a canonical swap file name `kwswap-<pid>-<vm_id>.img`.
pub(crate) fn parse_swap_filename_pid(file_name: &str) -> Option<u32> {
    let rest = file_name
        .strip_prefix(SWAP_FILE_PREFIX)?
        .strip_suffix(SWAP_FILE_SUFFIX)?;
    let (pid_str, vm_id) = rest.split_once('-')?;
    if vm_id.is_empty() {
        return None;
    }
    let pid = pid_str.parse::<u32>().ok()?;
    (pid > 0).then_some(pid)
}

#[cfg(unix)]
fn is_pid_dead_unix(pid: u32) -> bool {
    // Reject `pid == 0` and values above `pid_t::MAX` so `kill(pid, 0)` can never target process
    // groups (`0` or negative values) or broadcast (`-1`).
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid_t <= 0 {
        return false;
    }
    // SAFETY: `pid_t > 0` and signal `0` performs only an existence check with no signal delivered.
    let rc = unsafe { libc::kill(pid_t, 0) };
    if rc == 0 {
        return false;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(windows)]
fn is_swap_file_unheld_windows(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .is_ok()
}

fn create_private_sparse_swap_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(0);
    }
    let file = opts.open(path)?;
    let _ = mark_file_sparse_os(&file);
    Ok(file)
}

// ==================== HostSwapCacheManager & Quota Ledger ====================

struct SwapQuotaState {
    total_quota_bytes: Option<u64>,
    reserved_bytes: u64,
    active_disks: usize,
}

struct SwapQuotaReservation {
    ledger: Arc<Mutex<SwapQuotaState>>,
    bytes: u64,
    released: AtomicBool,
}

impl SwapQuotaReservation {
    fn release(&self) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut st = lock_or_recover(&self.ledger);
        st.reserved_bytes = st.reserved_bytes.saturating_sub(self.bytes);
        st.active_disks = st.active_disks.saturating_sub(1);
    }
}

impl Drop for SwapQuotaReservation {
    fn drop(&mut self) {
        self.release();
    }
}

/// Manages a host swap cache directory, enforcing optional aggregate capacity quotas across
/// concurrent VMs and reaping stale `kwswap-<dead_pid>-*.img` files left behind by crashed hosts.
pub(crate) struct HostSwapCacheManager {
    cache_dir: PathBuf,
    ledger: Arc<Mutex<SwapQuotaState>>,
    reaped_on_startup: AtomicBool,
}

impl HostSwapCacheManager {
    /// Create a manager for `cache_dir` with no aggregate directory quota.
    #[allow(dead_code)]
    pub(crate) fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self::with_quota(cache_dir, None)
    }

    /// Create a manager for `cache_dir` with an optional directory-wide capacity cap in bytes.
    pub(crate) fn with_quota(cache_dir: impl Into<PathBuf>, total_quota_bytes: Option<u64>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            ledger: Arc::new(Mutex::new(SwapQuotaState {
                total_quota_bytes,
                reserved_bytes: 0,
                active_disks: 0,
            })),
            reaped_on_startup: AtomicBool::new(false),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    #[allow(dead_code)]
    pub(crate) fn total_quota_bytes(&self) -> Option<u64> {
        lock_or_recover(&self.ledger).total_quota_bytes
    }

    #[allow(dead_code)]
    pub(crate) fn reserved_bytes(&self) -> u64 {
        lock_or_recover(&self.ledger).reserved_bytes
    }

    #[allow(dead_code)]
    pub(crate) fn active_disks(&self) -> usize {
        lock_or_recover(&self.ledger).active_disks
    }

    /// Scan `dir` and unlink orphaned `kwswap-<dead_pid>-*.img` files left by crashed host
    /// processes without disturbing swap files belonging to live processes (including the current
    /// process).
    pub(crate) fn reap_stale_swap_files(dir: &Path) -> io::Result<SwapReapReport> {
        let mut report = SwapReapReport::default();
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(report),
            Err(e) => return Err(e),
        };
        let self_pid = std::process::id();

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let Some(pid) = parse_swap_filename_pid(name_str) else {
                continue;
            };
            report.scanned_files += 1;

            if pid == self_pid {
                report.skipped_live += 1;
                continue;
            }

            let path = entry.path();
            #[cfg(unix)]
            let stale = is_pid_dead_unix(pid);
            #[cfg(windows)]
            let stale = is_swap_file_unheld_windows(&path);
            #[cfg(not(any(unix, windows)))]
            let stale = false;

            if !stale {
                report.skipped_live += 1;
                continue;
            }

            let bytes = fs::metadata(&path)
                .map(|m| {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        m.blocks().saturating_mul(512)
                    }
                    #[cfg(not(unix))]
                    {
                        m.len()
                    }
                })
                .unwrap_or(0);
            if fs::remove_file(&path).is_ok() {
                report.reaped_files += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
            }
        }
        Ok(report)
    }

    /// Reap stale swap files inside this manager's configured cache directory.
    #[allow(dead_code)]
    pub(crate) fn reap_stale(&self) -> io::Result<SwapReapReport> {
        Self::reap_stale_swap_files(&self.cache_dir)
    }

    /// Create a fresh, private (`0o600`), sparse, `SWAPSPACE2`-formatted [`HostSwapDisk`] with
    /// exact logical capacity `swap_mib * 1 MiB`.
    pub(crate) fn create_swap_disk(&self, swap_mib: u32) -> io::Result<HostSwapDisk> {
        let capacity_bytes = validate_swap_mib(swap_mib)?;

        // Reap any crashed-host orphans once per manager startup before allocating.
        if !self.reaped_on_startup.swap(true, Ordering::AcqRel) {
            let _ = Self::reap_stale_swap_files(&self.cache_dir);
        }

        // Enforce optional directory-wide quota atomically before creating the file.
        let reservation = {
            let mut st = lock_or_recover(&self.ledger);
            if let Some(limit) = st.total_quota_bytes {
                let next = st.reserved_bytes.checked_add(capacity_bytes);
                if next.is_none_or(|n| n > limit) {
                    return Err(io::Error::new(
                        io::ErrorKind::StorageFull,
                        format!(
                            "swap cache directory quota exceeded (requested {} MiB, reserved {} MiB, quota {} MiB)",
                            capacity_bytes >> 20,
                            st.reserved_bytes >> 20,
                            limit >> 20
                        ),
                    ));
                }
            }
            st.reserved_bytes = st.reserved_bytes.saturating_add(capacity_bytes);
            st.active_disks += 1;
            SwapQuotaReservation {
                ledger: Arc::clone(&self.ledger),
                bytes: capacity_bytes,
                released: AtomicBool::new(false),
            }
        };

        fs::create_dir_all(&self.cache_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.cache_dir, fs::Permissions::from_mode(0o700));
        }

        let header = build_linux_swap_header_v1(capacity_bytes, SWAP_VOLUME_LABEL)?;
        let pid = std::process::id();

        let (path, file) = {
            let mut created = None;
            let mut last_err = None;
            for _attempt in 0..8 {
                let vm_id = GLOBAL_VM_SWAP_SEQ.fetch_add(1, Ordering::Relaxed);
                let mut nonce = [0u8; 4];
                fill_random_best_effort(&mut nonce);
                let suffix = u32::from_le_bytes(nonce);
                let candidate = self.cache_dir.join(format!(
                    "{SWAP_FILE_PREFIX}{pid}-{vm_id:04x}{suffix:08x}{SWAP_FILE_SUFFIX}"
                ));
                match create_private_sparse_swap_file(&candidate) {
                    Ok(f) => {
                        created = Some((candidate, f));
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            match created {
                Some(pair) => pair,
                None => {
                    return Err(last_err.unwrap_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "could not allocate unique swap filename",
                        )
                    }));
                }
            }
        };

        if let Err(err) = file
            .set_len(capacity_bytes)
            .and_then(|()| file_write_all_at(&file, &header, 0))
        {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(err);
        }

        Ok(HostSwapDisk {
            path,
            capacity_bytes,
            file: RwLock::new(Some(file)),
            closed: AtomicBool::new(false),
            written_bytes: AtomicU64::new(SWAP_PAGE_SIZE as u64),
            read_bytes: AtomicU64::new(0),
            discarded_bytes: AtomicU64::new(0),
            discard_ops: AtomicU64::new(0),
            hole_punch_supported: AtomicBool::new(cfg!(any(
                target_os = "macos",
                target_os = "linux",
                target_os = "android",
                target_os = "windows"
            ))),
            quota: Some(reservation),
        })
    }
}

/// Parse optional aggregate directory quota in bytes from `NANOCELL_OS_SWAP_QUOTA_MIB`.
pub(crate) fn swap_quota_bytes_from_env() -> Option<u64> {
    let raw = std::env::var(ENV_SWAP_QUOTA_MIB).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mib = trimmed.parse::<u64>().ok()?;
    (mib > 0).then(|| mib.saturating_mul(1u64 << 20))
}

/// Return a process-shared [`HostSwapCacheManager`] keyed by canonical swap directory path so
/// concurrent VMs share quota accounting and run startup stale-PID reaping once per directory.
pub(crate) fn global_swap_manager_for_dir(dir: &Path) -> Arc<HostSwapCacheManager> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Arc<HostSwapCacheManager>>>> = OnceLock::new();
    let map = REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
    let key = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut guard = lock_or_recover(map);
    Arc::clone(guard.entry(key).or_insert_with(|| {
        Arc::new(HostSwapCacheManager::with_quota(
            dir.to_path_buf(),
            swap_quota_bytes_from_env(),
        ))
    }))
}

// ==================== HostSwapDisk (BlockDevice) ====================

/// Sparse, host cache-directory backed Linux v1 swap block device (`BlockDevice`).
pub(crate) struct HostSwapDisk {
    path: PathBuf,
    capacity_bytes: u64,
    file: RwLock<Option<File>>,
    closed: AtomicBool,
    written_bytes: AtomicU64,
    read_bytes: AtomicU64,
    discarded_bytes: AtomicU64,
    discard_ops: AtomicU64,
    hole_punch_supported: AtomicBool,
    quota: Option<SwapQuotaReservation>,
}

impl HostSwapDisk {
    /// Host backing file path (`<swap_cache_dir>/kwswap-<pid>-<vm_id>.img`).
    #[allow(dead_code)]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Return current physical host disk bytes allocated to the sparse swap file.
    pub(crate) fn allocated_disk_bytes(&self) -> u64 {
        let guard = read_or_recover(&self.file);
        let Some(ref file) = *guard else {
            return 0;
        };
        allocated_disk_bytes_os(file, &self.path)
    }

    /// Capture a live [`SwapDiskStatsSnapshot`] telemetry summary.
    pub(crate) fn stats_snapshot(&self) -> SwapDiskStatsSnapshot {
        SwapDiskStatsSnapshot {
            path: self.path.clone(),
            capacity_bytes: self.capacity_bytes,
            written_bytes: self.written_bytes.load(Ordering::Relaxed),
            read_bytes: self.read_bytes.load(Ordering::Relaxed),
            discarded_bytes: self.discarded_bytes.load(Ordering::Relaxed),
            discard_ops: self.discard_ops.load(Ordering::Relaxed),
            allocated_disk_bytes: self.allocated_disk_bytes(),
            hole_punch_supported: self.hole_punch_supported.load(Ordering::Relaxed),
        }
    }

    fn check_bounds(&self, off: u64, len: u64, write_op: bool) -> io::Result<()> {
        let end = off.checked_add(len);
        if end.is_none_or(|e| e > self.capacity_bytes) {
            return Err(if write_op {
                io::Error::new(
                    io::ErrorKind::StorageFull,
                    format!(
                        "swap write outside capacity ({off}..+{len} > {})",
                        self.capacity_bytes
                    ),
                )
            } else {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "swap access outside capacity ({off}..+{len} > {})",
                        self.capacity_bytes
                    ),
                )
            });
        }
        Ok(())
    }

    /// Punch sparse holes over `[off, off + len)`. When `guarantee_zeroes` is `true`
    /// (`write_zeroes`), any unaligned head/tail or unsupported hole-punch falls back to explicit
    /// zero-byte writes so reads are guaranteed to observe zero bytes.
    fn punch_or_zero(&self, off: u64, len: u64, guarantee_zeroes: bool) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "swap disk closed",
            ));
        }
        self.check_bounds(off, len, guarantee_zeroes)?;
        if len == 0 {
            return Ok(());
        }

        let guard = read_or_recover(&self.file);
        let Some(ref file) = *guard else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "swap disk closed",
            ));
        };

        let end = off + len;
        let block = SWAP_PAGE_SIZE as u64;
        let aligned_start = off.next_multiple_of(block);
        let aligned_end = end & !(block - 1);

        // Zero any sub-page leading head when `write_zeroes` requires exact zeroes.
        if guarantee_zeroes && aligned_start > off {
            let head_end = aligned_start.min(end);
            write_zero_bytes_at(file, off, head_end - off)?;
            self.written_bytes
                .fetch_add(head_end - off, Ordering::Relaxed);
        }

        // Punch the page-aligned interior via OS hole-punch primitive.
        if aligned_end > aligned_start {
            let punch_len = aligned_end - aligned_start;
            let punched = punch_hole_os(file, aligned_start, punch_len)?;
            if punched {
                self.hole_punch_supported.store(true, Ordering::Relaxed);
                self.discarded_bytes.fetch_add(punch_len, Ordering::Relaxed);
                self.discard_ops.fetch_add(1, Ordering::Relaxed);
            } else {
                self.hole_punch_supported.store(false, Ordering::Relaxed);
                if guarantee_zeroes {
                    write_zero_bytes_at(file, aligned_start, punch_len)?;
                    self.written_bytes.fetch_add(punch_len, Ordering::Relaxed);
                } else {
                    self.discarded_bytes.fetch_add(punch_len, Ordering::Relaxed);
                    self.discard_ops.fetch_add(1, Ordering::Relaxed);
                }
            }
        } else if !guarantee_zeroes {
            // Sub-page discard: count op cleanly without punching across page boundaries.
            self.discard_ops.fetch_add(1, Ordering::Relaxed);
        }

        // Zero any sub-page trailing tail when `write_zeroes` requires exact zeroes.
        if guarantee_zeroes && aligned_end >= aligned_start && end > aligned_end {
            let tail_start = aligned_end.max(off);
            if end > tail_start {
                write_zero_bytes_at(file, tail_start, end - tail_start)?;
                self.written_bytes
                    .fetch_add(end - tail_start, Ordering::Relaxed);
            }
        }

        Ok(())
    }
}

impl BlockDevice for HostSwapDisk {
    fn size(&self) -> u64 {
        self.capacity_bytes
    }

    fn read_only(&self) -> bool {
        false
    }

    fn flags(&self) -> u32 {
        F_DISCARD | F_WRITE_ZEROES | F_ANY_CPU | F_ANY_CPU_RW
    }

    fn read_at(&self, off: u64, dst: &mut [u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "swap disk closed",
            ));
        }
        self.check_bounds(off, dst.len() as u64, false)?;
        if dst.is_empty() {
            return Ok(());
        }
        let guard = read_or_recover(&self.file);
        let Some(ref file) = *guard else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "swap disk closed",
            ));
        };
        file_read_exact_at(file, dst, off)?;
        self.read_bytes
            .fetch_add(dst.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn read_streaming(
        &self,
        off: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]),
        zero_sink: &mut dyn FnMut(usize),
    ) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "swap disk closed",
            ));
        }
        self.check_bounds(off, len as u64, false)?;
        if len == 0 {
            return Ok(());
        }
        let guard = read_or_recover(&self.file);
        let Some(ref file) = *guard else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "swap disk closed",
            ));
        };
        let mut scratch = [0u8; 65_536];
        let mut cur_off = off;
        let mut remaining = len;
        while remaining > 0 {
            let take = remaining.min(scratch.len());
            file_read_exact_at(file, &mut scratch[..take], cur_off)?;
            if is_zero_slice(&scratch[..take]) {
                zero_sink(take);
            } else {
                sink(&scratch[..take]);
            }
            cur_off += take as u64;
            remaining -= take;
        }
        self.read_bytes.fetch_add(len as u64, Ordering::Relaxed);
        Ok(())
    }

    fn write_at(&self, off: u64, src: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "swap disk closed",
            ));
        }
        self.check_bounds(off, src.len() as u64, true)?;
        if src.is_empty() {
            return Ok(());
        }
        let guard = read_or_recover(&self.file);
        let Some(ref file) = *guard else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "swap disk closed",
            ));
        };
        file_write_all_at(file, src, off)?;
        self.written_bytes
            .fetch_add(src.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "swap disk closed",
            ));
        }
        // Swap is ephemeral scratch backed by OS page cache; no host fsync barrier needed.
        Ok(())
    }

    fn discard(&self, off: u64, len: u64) -> io::Result<()> {
        self.punch_or_zero(off, len, false)
    }

    fn write_zeroes(&self, off: u64, len: u64) -> io::Result<()> {
        self.punch_or_zero(off, len, true)
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        // Close the OS handle before unlinking so Windows deletes the file immediately.
        let file = write_or_recover(&self.file).take();
        drop(file);
        let _ = fs::remove_file(&self.path);
        if let Some(ref q) = self.quota {
            q.release();
        }
    }
}

impl Drop for HostSwapDisk {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn swap_mib_validation_enforces_256_to_16384_range() {
        for bad in [0u32, 1, 4, 64, 128, 255, MAX_SWAP_MIB + 1, u32::MAX] {
            let err = validate_swap_mib(bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        assert_eq!(validate_swap_mib(256).unwrap(), 256u64 << 20);
        assert_eq!(validate_swap_mib(512).unwrap(), 512u64 << 20);
        assert_eq!(validate_swap_mib(1024).unwrap(), 1024u64 << 20);
        assert_eq!(validate_swap_mib(MAX_SWAP_MIB).unwrap(), u64::from(MAX_SWAP_MIB) << 20);
    }

    #[test]
    fn linux_swap_v1_header_layout_and_label_are_exact() {
        let cap = 256u64 << 20;
        let hdr = build_linux_swap_header_v1(cap, SWAP_VOLUME_LABEL).unwrap();
        assert_eq!(hdr.len(), 4096);
        // Bootbits (0..1024) are zeroed.
        assert!(hdr[0..1024].iter().all(|&b| b == 0));
        // version = 1 at 1024..1028
        assert_eq!(u32::from_le_bytes(hdr[1024..1028].try_into().unwrap()), 1);
        // last_page = (256 MiB / 4 KiB) - 1 = 65535 at 1028..1032
        assert_eq!(
            u32::from_le_bytes(hdr[1028..1032].try_into().unwrap()),
            (cap / 4096) as u32 - 1
        );
        // nr_badpages = 0 at 1032..1036
        assert_eq!(u32::from_le_bytes(hdr[1032..1036].try_into().unwrap()), 0);
        // sws_uuid at 1036..1052 is non-zero RFC 4122 v4
        let uuid = &hdr[1036..1052];
        assert!(uuid.iter().any(|&b| b != 0));
        assert_eq!(uuid[6] & 0xf0, 0x40);
        assert_eq!(uuid[8] & 0xc0, 0x80);
        // sws_volume at 1052..1068 is "kwswap" NUL-padded
        assert_eq!(&hdr[1052..1058], b"kwswap");
        assert!(hdr[1058..1068].iter().all(|&b| b == 0));
        // Padding / badpages (1068..4086) are zeroed (and do not collide with ext4/erofs labels)
        assert!(hdr[1068..4086].iter().all(|&b| b == 0));
        // Magic at 4086..4096 is "SWAPSPACE2"
        assert_eq!(&hdr[4086..4096], b"SWAPSPACE2");
    }

    #[test]
    fn sparse_allocation_permissions_and_drop_unlink() {
        let dir = tempdir().unwrap();
        let mgr = HostSwapCacheManager::new(dir.path());
        let disk = mgr.create_swap_disk(256).unwrap();
        let path = disk.path().to_path_buf();

        assert!(path.exists());
        assert_eq!(disk.size(), 256u64 << 20);
        assert!(!disk.read_only());
        assert_eq!(
            disk.flags() & (F_DISCARD | F_WRITE_ZEROES | F_ANY_CPU | F_ANY_CPU_RW),
            F_DISCARD | F_WRITE_ZEROES | F_ANY_CPU | F_ANY_CPU_RW
        );

        // Verify strict 0o600 permissions on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "swap file must be private 0o600, got {mode:o}");
        }

        // Verify header is readable through `BlockDevice::read_at`.
        let mut hdr = [0u8; 4096];
        disk.read_at(0, &mut hdr).unwrap();
        assert_eq!(&hdr[4086..4096], b"SWAPSPACE2");
        assert_eq!(&hdr[1052..1058], b"kwswap");

        // Sparse check: allocated physical blocks must be tiny relative to 256 MiB logical size.
        let stats = disk.stats_snapshot();
        assert_eq!(stats.capacity_bytes, 256u64 << 20);
        assert!(
            stats.allocated_disk_bytes <= 1 << 20,
            "expected sparse allocation << 256 MiB, got {} bytes",
            stats.allocated_disk_bytes
        );

        // Drop must close and unlink the file immediately, leaving zero leftovers.
        drop(disk);
        assert!(!path.exists(), "Drop must unlink swap backing file");
        assert_eq!(mgr.active_disks(), 0);
        assert_eq!(mgr.reserved_bytes(), 0);
    }

    #[test]
    fn strict_capacity_and_directory_quota_enforcement() {
        let dir = tempdir().unwrap();
        let mgr = HostSwapCacheManager::with_quota(dir.path(), Some(512u64 << 20));

        // Reject < 256 MiB immediately.
        assert_eq!(
            mgr.create_swap_disk(0).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            mgr.create_swap_disk(128).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );

        let d1 = mgr.create_swap_disk(256).unwrap();
        let d2 = mgr.create_swap_disk(256).unwrap();
        assert_eq!(mgr.active_disks(), 2);
        assert_eq!(mgr.reserved_bytes(), 512u64 << 20);

        // 3rd VM exceeds the 512 MiB directory-wide quota.
        let err = mgr.create_swap_disk(256).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);

        // Out-of-range writes against d1 fail cleanly with StorageFull (-ENOSPC) and never grow
        // the backing file beyond configured capacity.
        let cap = d1.size();
        let oob = d1.write_at(cap, &[0xAB; 4096]).unwrap_err();
        assert_eq!(oob.kind(), io::ErrorKind::StorageFull);
        let straddle = d1.write_at(cap - 2048, &[0xCD; 4096]).unwrap_err();
        assert_eq!(straddle.kind(), io::ErrorKind::StorageFull);
        assert_eq!(fs::metadata(d1.path()).unwrap().len(), cap);

        // Dropping d2 frees its quota slot so a new 256 MiB disk succeeds.
        drop(d2);
        assert_eq!(mgr.active_disks(), 1);
        assert_eq!(mgr.reserved_bytes(), 256u64 << 20);
        let d3 = mgr.create_swap_disk(256).unwrap();
        drop(d3);
        drop(d1);
        assert_eq!(mgr.active_disks(), 0);
        assert_eq!(mgr.reserved_bytes(), 0);
    }

    #[test]
    fn discard_and_write_zeroes_punch_holes_and_reclaim_disk_blocks() {
        let dir = tempdir().unwrap();
        let mgr = HostSwapCacheManager::new(dir.path());
        let disk = mgr.create_swap_disk(256).unwrap();

        let region_off: u64 = 1 << 20; // 1 MiB offset (well past header)
        let region_len: usize = 8 << 20; // 8 MiB payload
        let payload = vec![0x5Au8; region_len];
        disk.write_at(region_off, &payload).unwrap();

        let mut verify = vec![0u8; 4096];
        disk.read_at(region_off, &mut verify).unwrap();
        assert!(verify.iter().all(|&b| b == 0x5A));

        let alloc_after_write = disk.allocated_disk_bytes();
        assert!(
            alloc_after_write >= (4 << 20),
            "expected physical blocks allocated after 8 MiB write, got {alloc_after_write}"
        );

        // Punch the entire 8 MiB region via `discard()`.
        disk.discard(region_off, region_len as u64).unwrap();
        let stats_after_discard = disk.stats_snapshot();
        assert_eq!(stats_after_discard.discarded_bytes, region_len as u64);
        assert!(stats_after_discard.discard_ops >= 1);

        // On APFS / ext4 / XFS / tmpfs / NTFS sparse files, punching the hole reclaims physical
        // disk blocks AND reading back returns zeroes.
        if stats_after_discard.hole_punch_supported {
            assert!(
                stats_after_discard.allocated_disk_bytes < alloc_after_write / 2,
                "hole punch should reclaim host disk blocks (before={alloc_after_write}, after={})",
                stats_after_discard.allocated_disk_bytes
            );
            disk.read_at(region_off, &mut verify).unwrap();
            assert!(
                verify.iter().all(|&b| b == 0),
                "punched swap range must read back as zeroes"
            );
        }

        // Also test `write_zeroes` across unaligned head + aligned middle + unaligned tail.
        let unaligned_off = (16u64 << 20) + 512;
        let unaligned_len = (2u64 << 20) + 1024;
        disk.write_at(unaligned_off, &vec![0xEEu8; unaligned_len as usize])
            .unwrap();
        disk.write_zeroes(unaligned_off, unaligned_len).unwrap();
        let mut check = vec![0xFFu8; unaligned_len as usize];
        disk.read_at(unaligned_off, &mut check).unwrap();
        assert!(
            check.iter().all(|&b| b == 0),
            "write_zeroes must zero unaligned head, punched middle, and unaligned tail"
        );
    }

    #[test]
    fn stale_pid_reaper_removes_orphans_without_touching_live_files() {
        let dir = tempdir().unwrap();
        let mgr = HostSwapCacheManager::new(dir.path());

        // Live swap disk belonging to the current process.
        let live_disk = mgr.create_swap_disk(256).unwrap();
        let live_path = live_disk.path().to_path_buf();

        // Unrelated file in the same directory must never be touched.
        let unrelated = dir.path().join("README.txt");
        fs::write(&unrelated, b"keep me").unwrap();

        // Create a synthetic orphan owned by a dead PID (on Unix, pick a high unused PID).
        #[cfg(unix)]
        let dead_pid = {
            let mut candidate = 999_991u32;
            while !is_pid_dead_unix(candidate) && candidate > 100_000 {
                candidate -= 1;
            }
            assert!(is_pid_dead_unix(candidate), "failed to find unused PID");
            candidate
        };
        #[cfg(not(unix))]
        let dead_pid = 999_991u32;

        let orphan = dir
            .path()
            .join(format!("{SWAP_FILE_PREFIX}{dead_pid}-deadvm01{SWAP_FILE_SUFFIX}"));
        fs::write(&orphan, vec![0x42u8; 8192]).unwrap();

        let report = HostSwapCacheManager::reap_stale_swap_files(dir.path()).unwrap();
        assert_eq!(report.scanned_files, 2);
        assert_eq!(report.reaped_files, 1);
        assert_eq!(report.skipped_live, 1);
        assert!(!orphan.exists(), "stale orphan swap file must be reaped");
        assert!(live_path.exists(), "live swap file must NOT be touched");
        assert!(unrelated.exists(), "unrelated file must NOT be touched");

        drop(live_disk);
        assert!(!live_path.exists());
    }

    fn local_linux74_swap_bundle() -> Option<PathBuf> {
        let candidates = [
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("..")
                .join("unkernel")
                .join("vendor")
                .join("build")
                .join("bundle")
                .join("unkernel.wasm"),
            PathBuf::from(
                "/Users/bigorangeqwq/projects/nanocell-labs/unkernel/vendor/build/bundle/unkernel.wasm",
            ),
        ];
        candidates.into_iter().find(|p| p.is_file())
    }

    #[test]
    fn live_linux74_host_swap_activates_spills_without_oom_and_unlinks_on_drop() {
        use crate::config::{
            OsCommand, OsErrorKind, OsExecRequest, OsFsPolicy, OsPersistSetting, WasmOsConfig,
        };
        use crate::wasm_os::{WasmOsSandbox, WasmOsSandboxParams};
        use nanocell_engine::{NetworkPolicy, new_shared_vfs};
        use nanocell_vfs::MemoryVfs;
        use std::collections::BTreeMap;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let cache_dir = tempdir().unwrap();
        let swap_dir = tempdir().unwrap();

        // 1. Strict < 256 MiB rejection at WasmOsSandbox::new (including 0 and 128).
        for bad_mib in [0u32, 64, 128, 255] {
            let err = WasmOsSandbox::new(WasmOsSandboxParams {
                config: WasmOsConfig {
                    distro: Some("busybox".to_string()),
                    memory_mib: Some(128),
                    swap_mib: Some(bad_mib),
                    swap_cache_dir: Some(swap_dir.path().to_path_buf()),
                    offline: true,
                    ..WasmOsConfig::default()
                },
                mount_path: "/work".to_string(),
                vfs_base_prefix: "/work".to_string(),
                home_dir: None,
                extra_mounts: Vec::new(),
                default_vfs: new_shared_vfs(Box::new(MemoryVfs::new())),
                default_network_policy: Arc::new(NetworkPolicy::default()),
                cache_dir: Some(cache_dir.path().to_path_buf()),
                data_dir: None,
                runtime_handle: rt.handle().clone(),
            })
            .err()
            .expect("swap_mib < 256 must fail with InvalidArg");
            assert_eq!(err.kind, OsErrorKind::InvalidArg);
        }

        let Some(bundle_path) = local_linux74_swap_bundle() else {
            return;
        };

        let make_req = |cmd: &str| OsExecRequest {
            command: OsCommand::Shell(cmd.to_string()),
            cwd: Some("/work".to_string()),
            env: BTreeMap::new(),
            stdin: Vec::new(),
            timeout_ms: Some(60_000),
            max_output_bytes: 256 * 1024,
            capture_output: true,
            atomic: false,
            rollback_on_non_zero_exit: false,
            fs_policy: OsFsPolicy::default(),
            network_policy: Arc::new(NetworkPolicy {
                allow_network: false,
                ..NetworkPolicy::default()
            }),
            abort_flag: None,
            on_stdout_chunk: None,
            on_stderr_chunk: None,
            cli_handler: None,
            cli_commands: Vec::new(),
        };

        let configured_swap_mib: u32 = 256;
        let expected_proc_swaps_kb: u64 = (u64::from(configured_swap_mib) * 1024) - 4;

        let mut vfs_inner = MemoryVfs::new();
        nanocell_vfs::Vfs::mkdir(
            &mut vfs_inner,
            "/work",
            nanocell_vfs::MkdirOptions {
                recursive: true,
                ..Default::default()
            },
        )
        .unwrap();
        let shared_vfs = new_shared_vfs(Box::new(vfs_inner));

        let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some("busybox".to_string()),
                memory_mib: Some(128),
                cpus: Some(1),
                jit: true,
                persist: Some(OsPersistSetting::Bool(false)),
                bundle_path: Some(bundle_path),
                distro_path: None,
                distro_cache_dir: Some(cache_dir.path().to_path_buf()),
                artifact_base_url: None,
                offline: true,
                network: false,
                swap_mib: Some(configured_swap_mib),
                swap_cache_dir: Some(swap_dir.path().to_path_buf()),
            },
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: shared_vfs,
            default_network_policy: Arc::new(NetworkPolicy {
                allow_network: false,
                ..NetworkPolicy::default()
            }),
            cache_dir: Some(cache_dir.path().to_path_buf()),
            data_dir: None,
            runtime_handle: rt.handle().clone(),
        })
        .unwrap();

        // 2. Verify `/proc/swaps` activates `/dev/wd*` at exact configured 256 MiB capacity.
        let swaps_out = sandbox.exec(make_req("cat /proc/swaps"), None).unwrap();
        assert_eq!(
            swaps_out.exit_code,
            0,
            "cat /proc/swaps failed: {}",
            String::from_utf8_lossy(&swaps_out.stderr_bytes)
        );
        let swaps_txt = String::from_utf8_lossy(&swaps_out.stdout_bytes);
        eprintln!("[swap_disk live] initial /proc/swaps:\n{swaps_txt}");

        let swap_line = swaps_txt
            .lines()
            .find(|l| l.starts_with("/dev/wd"))
            .unwrap_or_else(|| panic!("expected active /dev/wd* in /proc/swaps, got:\n{swaps_txt}"));
        let cols: Vec<&str> = swap_line.split_whitespace().collect();
        assert!(cols.len() >= 4, "unexpected /proc/swaps row: {swap_line}");
        assert_eq!(cols[1], "partition");
        let reported_kb: u64 = cols[2].parse().unwrap();
        assert_eq!(
            reported_kb, expected_proc_swaps_kb,
            "expected {expected_proc_swaps_kb} KiB (256 MiB - 4 KiB header), got {reported_kb}"
        );

        let stats_before = sandbox
            .swap_stats()
            .expect("swap_stats() must be Some while booted");
        assert_eq!(
            stats_before.capacity_bytes,
            u64::from(configured_swap_mib) << 20
        );
        assert!(stats_before.path.starts_with(swap_dir.path()));
        assert!(stats_before.path.exists());
        assert!(
            stats_before.allocated_disk_bytes <= 2 << 20,
            "initial sparse swap allocation should be tiny, got {} bytes",
            stats_before.allocated_disk_bytes
        );

        // 3. Spill memory inside the tight 128 MiB guest into host swap without OOM.
        // Mount a 180 MiB tmpfs and write 112 MiB of incompressible data so Linux swaps
        // anonymous/shmem pages out cleanly to `/dev/wd*`.
        let spill_cmd = "\
            mkdir -p /tmp/swapspill && \
            mount -t tmpfs -o size=180M tmpfs /tmp/swapspill && \
            dd if=/dev/urandom of=/tmp/swapspill/blob bs=1M count=112 2>/dev/null && \
            cat /proc/swaps && \
            rm -f /tmp/swapspill/blob && \
            umount /tmp/swapspill && \
            rmdir /tmp/swapspill";
        let spill_out = sandbox.exec(make_req(spill_cmd), None).unwrap();
        assert_eq!(
            spill_out.exit_code,
            0,
            "tight-RAM memory spill must succeed without OOM (stderr: {})",
            String::from_utf8_lossy(&spill_out.stderr_bytes)
        );
        let spill_swaps = String::from_utf8_lossy(&spill_out.stdout_bytes);
        eprintln!("[swap_disk live] during-spill /proc/swaps:\n{spill_swaps}");

        let spill_row = spill_swaps
            .lines()
            .find(|l| l.starts_with("/dev/wd"))
            .unwrap_or_else(|| panic!("missing /dev/wd* row after spill:\n{spill_swaps}"));
        let spill_cols: Vec<&str> = spill_row.split_whitespace().collect();
        let used_kb: u64 = spill_cols[3].parse().unwrap();
        assert!(
            used_kb > 0,
            "expected > 0 KiB swapped out during 112 MiB spill on 128 MiB guest:\n{spill_swaps}"
        );

        let stats_after = sandbox.swap_stats().unwrap();
        eprintln!(
            "[swap_disk live] stats_after: written={} B, read={} B, discarded={} B ({} ops), alloc={} B (before={} B)",
            stats_after.written_bytes,
            stats_after.read_bytes,
            stats_after.discarded_bytes,
            stats_after.discard_ops,
            stats_after.allocated_disk_bytes,
            stats_before.allocated_disk_bytes
        );
        assert!(
            stats_after.written_bytes > (1 << 20),
            "expected > 1 MiB written to HostSwapDisk, got {} bytes",
            stats_after.written_bytes
        );

        let swap_file_path = stats_after.path.clone();

        // 4. Dropping the sandbox must close & unlink the swap file cleanly (0 leftovers).
        drop(sandbox);
        assert!(
            !swap_file_path.exists(),
            "swap backing file {} must be unlinked on sandbox Drop",
            swap_file_path.display()
        );
        let leftovers: Vec<_> = fs::read_dir(swap_dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected 0 leftover files in swap_cache_dir after Drop, found: {leftovers:?}"
        );
    }
}
