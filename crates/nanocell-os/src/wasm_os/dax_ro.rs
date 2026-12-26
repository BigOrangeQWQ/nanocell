// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Nanocell Labs

//! Zero-double-cache Direct-Access Read-Only (`DAX`) window manager (`dax_ro`).
//!
//! Reading a 100 MiB read-only EROFS image or host dataset inside a Linux micro-VM
//! normally occupies 100 MiB in the host OS page cache **plus** 100 MiB copied into
//! guest Linux `memory 0` page cache (`2x` physical RAM, and `100 MiB * N` across `N`
//! concurrent containers), starving `256/512 MiB` low-RAM containers.
//!
//! [`DaxWindowManager`] eliminates that duplicate guest page cache by carving a fixed-size
//! virtual aperture (e.g. `16-64 MiB`, sliced into `64 KiB` / `256 KiB` LRU slots) inside a
//! guest Wasmtime `SharedMemory` (`memory 0` reserved DAX region or `memory 1` / dedicated
//! DAX linear memory):
//!
//! - **Unix (`macOS` / `Linux` 64-bit)**:
//!   - Maps host read-only file ranges directly into DAX slots via
//!     `mmap(slot_ptr, map_len, PROT_READ, MAP_SHARED | MAP_FIXED, fd, file_off)`:
//!     - **0 `memcpy`**, **0 duplicate guest page cache**, and **OS-shared physical pages**
//!       across 100+ concurrent VMs.
//!     - **Hardware-enforced `PROT_READ`**: any guest write into a DAX slot traps in hardware
//!       (`SIGSEGV` / `SIGBUS`) instead of corrupting the host file.
//!     - **Clean `PROT_NONE` restoration**: evicting a slot, unregistering a file, or dropping
//!       the manager overlays `PROT_NONE` (`MAP_PRIVATE | MAP_ANON | MAP_FIXED`) over the slot,
//!       preventing stale-page leakage and preserving Wasmtime's virtual reservation for clean
//!       `SharedMemory` teardown.
//! - **Windows / `wasm32` / other platforms**:
//!   - Clean, zero-`unsafe` read-only slice fallback ([`supports_zero_copy_dax`] returns `false`)
//!     using bounded per-slot `Arc<[u8]>` buffers populated on demand so the exact same LRU,
//!     pinning, bounds-checking, and telemetry API compiles with zero warnings everywhere.
//!
//! ## Exact `vm.rs` / Stock `wasmtime = "52.0.1"` Wiring Hook (~15 lines)
//!
//! ```ignore
//! // 1. Reserve a `16-64 MiB` page-aligned virtual window inside `memory 0` (top of guest RAM,
//! //    paired with kernel `memblock_reserve(dax_base, dax_size)` in `arch/wasm/kernel/setup.c`)
//! //    or a dedicated `wasmtime::SharedMemory::new(&engine, MemoryType::shared(pages, pages))`:
//! let dax_cfg = DaxConfig::for_memory_budget_mib(memory_mib);
//! let dax_base_ptr = unsafe {
//!     vm.memory.data().as_ptr().cast::<u8>().cast_mut().add(dax_guest_offset as usize)
//! };
//! // SAFETY: `[dax_base_ptr, dax_base_ptr + dax_cfg.aperture_bytes())` is reserved exclusively
//! // for DAX inside `vm.memory`, page-aligned, and outlives `dax_mgr`.
//! let dax = Arc::new(unsafe {
//!     DaxWindowManager::attach_borrowed(dax_base_ptr, dax_guest_offset, dax_cfg)?
//! });
//!
//! // 2. Register read-only EROFS / dataset files once at VM boot (or on 9P RO open):
//! let erofs_file_id = dax.register_file(Arc::clone(&ro_erofs_file))?;
//!
//! // 3. Bind host imports in `build_base_linker` (module `"unkernel"`):
//! //    - `wasm_dax_info(info_ptr) -> i32`
//! //    - `wasm_dax_map(slot: u32, fd_id: u32, file_off: u64, len: u32) -> i32`
//! //      => dax.handle_host_dax_map(slot, fd_id, file_off, len)
//! //    - `wasm_dax_unmap(slot: u32) -> i32`
//! //      => dax.handle_host_dax_unmap(slot)
//! //    - `wasm_dax_bind_blk(blk_dev: u32, fd_id_out: u64) -> i32`
//! ```

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

/// Default DAX virtual aperture size (`16 MiB`), tuned for `256 MiB` low-RAM containers.
pub const DEFAULT_APERTURE_BYTES: usize = 16 * 1024 * 1024;
/// Recommended DAX aperture size for `512 MiB` containers (`32 MiB`).
pub const TIGHT_512_APERTURE_BYTES: usize = 32 * 1024 * 1024;
/// Recommended DAX aperture size for standard `> 640 MiB` containers (`64 MiB`).
pub const STANDARD_APERTURE_BYTES: usize = 64 * 1024 * 1024;
/// Hard ceiling on a single VM's DAX aperture (`256 MiB`).
pub const MAX_APERTURE_BYTES: usize = 256 * 1024 * 1024;

/// Default DAX slot granularity (`64 KiB`, matching one Wasm page and cleanly divisible by both
/// `4 KiB` Linux pages and `16 KiB` Apple Silicon pages).
pub const DEFAULT_SLOT_BYTES: usize = 64 * 1024;
/// Large DAX slot granularity (`256 KiB`) for `32-64 MiB` apertures with fewer `mmap` calls.
pub const LARGE_SLOT_BYTES: usize = 256 * 1024;
/// Maximum supported DAX slot size (`4 MiB`).
pub const MAX_SLOT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum simultaneously registered read-only files per [`DaxWindowManager`].
pub const MAX_REGISTERED_FILES: usize = 4096;

/// Sentinel slot argument for [`DaxWindowManager::handle_host_dax_map`] requesting host-side LRU
/// slot selection instead of explicit guest slot placement.
pub const DAX_SLOT_AUTO: u32 = u32::MAX;

/// Opaque non-zero identifier for a read-only host file registered with [`DaxWindowManager`].
pub type DaxFileId = u32;

// Negative Linux errnos returned by host-ABI helpers (`unkernel.wasm_dax_*`).
const ERRNO_ENOENT: i32 = -2;
const ERRNO_EIO: i32 = -5;
const ERRNO_EBUSY: i32 = -16;
const ERRNO_EINVAL: i32 = -22;
const ERRNO_ENOSPC: i32 = -28;
const ERRNO_ERANGE: i32 = -34;
const ERRNO_EOPNOTSUPP: i32 = -95;

// ---------------------------------------------------------------------------
// Panic-free lock recovery helper (self-contained)
// ---------------------------------------------------------------------------

#[inline]
fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[inline]
fn align_up_usize(val: usize, align: usize) -> Option<usize> {
    debug_assert!(align.is_power_of_two());
    val.checked_add(align - 1).map(|v| v & !(align - 1))
}

// ---------------------------------------------------------------------------
// Platform capability & POSIX mmap backend
// ---------------------------------------------------------------------------

/// Returns `true` when this host OS supports true zero-copy `mmap(PROT_READ, MAP_SHARED |
/// MAP_FIXED)` DAX mappings (macOS and 64-bit Linux), or `false` when using the safe fallback.
#[inline]
pub const fn supports_zero_copy_dax() -> bool {
    cfg!(any(
        target_os = "macos",
        all(target_os = "linux", target_pointer_width = "64")
    ))
}

/// Returns the host OS virtual memory page size in bytes (`16_384` on Apple Silicon macOS,
/// `4_096` on x86_64 macOS / standard Linux / Windows fallback).
#[inline]
pub fn os_page_size() -> usize {
    os::page_size()
}

#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", target_pointer_width = "64")
))]
mod os {
    use core::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::unix::io::AsRawFd;
    use std::sync::OnceLock;

    const PROT_NONE: i32 = 0x0;
    const PROT_READ: i32 = 0x1;

    const MAP_SHARED: i32 = 0x0001;
    const MAP_PRIVATE: i32 = 0x0002;
    const MAP_FIXED: i32 = 0x0010;

    #[cfg(target_os = "macos")]
    const MAP_ANON: i32 = 0x1000;
    #[cfg(target_os = "linux")]
    const MAP_ANON: i32 = 0x0020;

    #[cfg(target_os = "macos")]
    const SC_PAGESIZE: i32 = 29;
    #[cfg(target_os = "linux")]
    const SC_PAGESIZE: i32 = 30;

    const MAP_FAILED: *mut c_void = (!0usize) as *mut c_void;

    unsafe extern "C" {
        fn sysconf(name: i32) -> isize;
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
    }

    pub(super) fn page_size() -> usize {
        static CACHED: OnceLock<usize> = OnceLock::new();
        *CACHED.get_or_init(|| {
            // SAFETY: `sysconf(_SC_PAGESIZE)` is a thread-safe POSIX query.
            let raw = unsafe { sysconf(SC_PAGESIZE) };
            if raw >= 4096 && (raw as usize).is_power_of_two() {
                raw as usize
            } else {
                4096
            }
        })
    }

    /// Reserve an anonymous `PROT_NONE` virtual aperture (`0` physical RAM).
    pub(super) fn reserve_aperture(len: usize) -> io::Result<*mut u8> {
        // SAFETY: `addr = NULL` lets the OS pick a fresh page-aligned virtual range backed by
        // `PROT_NONE` anonymous reservation; `len` is validated non-zero and page-aligned.
        let ptr = unsafe {
            mmap(
                core::ptr::null_mut(),
                len,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANON,
                -1,
                0,
            )
        };
        if ptr == MAP_FAILED || ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(ptr.cast::<u8>())
    }

    /// Release an owned virtual aperture created by [`reserve_aperture`].
    ///
    /// # Safety
    /// `[base, base + len)` must be an owned reservation returned by [`reserve_aperture`] and no
    /// references into it may remain live.
    pub(super) unsafe fn release_aperture(base: *mut u8, len: usize) {
        // SAFETY: Caller guarantees ownership and exclusive teardown.
        unsafe {
            let _ = munmap(base.cast::<c_void>(), len);
        }
    }

    /// Overlay `[addr, addr + len)` with `PROT_NONE` (`MAP_PRIVATE | MAP_ANON | MAP_FIXED`),
    /// discarding any previous file mapping without releasing the surrounding virtual reservation.
    ///
    /// # Safety
    /// `[addr, addr + len)` must be page-aligned within the manager's aperture and unpinned.
    pub(super) unsafe fn reset_to_prot_none(addr: *mut u8, len: usize) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        let target = addr.cast::<c_void>();
        // SAFETY: Caller verified page alignment, aperture bounds, and zero active pins.
        let ptr = unsafe {
            mmap(
                target,
                len,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANON | MAP_FIXED,
                -1,
                0,
            )
        };
        if ptr == MAP_FAILED || ptr != target {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Map `[file_off, file_off + map_len)` of read-only `file` directly into
    /// `[addr, addr + map_len)` with hardware-enforced `PROT_READ` (`MAP_SHARED | MAP_FIXED`).
    ///
    /// # Safety
    /// `[addr, addr + map_len)` must be page-aligned inside the manager's aperture, `file_off`
    /// must be page-aligned, and no active pin may observe stale contents in that slot.
    pub(super) unsafe fn map_ro_file_fixed(
        addr: *mut u8,
        map_len: usize,
        file: &File,
        file_off: u64,
    ) -> io::Result<()> {
        let off_i64 = i64::try_from(file_off).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "file offset exceeds i64::MAX")
        })?;
        let target = addr.cast::<c_void>();
        // SAFETY: `file` holds a live open fd; caller validated page alignment, bounds, and
        // exclusive ownership of the target slot.
        let ptr = unsafe {
            mmap(
                target,
                map_len,
                PROT_READ,
                MAP_SHARED | MAP_FIXED,
                file.as_raw_fd(),
                off_i64,
            )
        };
        if ptr == MAP_FAILED || ptr != target {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Map `[0, map_len)` of read-only `file` into a single host-wide `PROT_READ | MAP_SHARED`
    /// region shared across sibling VMs (0 duplicate host physical pages).
    pub(super) fn map_ro_file_shared(file: &File, map_len: usize) -> io::Result<*const u8> {
        // SAFETY: `file` holds a live open fd and `map_len > 0`; `addr = NULL` lets the kernel
        // choose a fresh read-only shared virtual mapping backed directly by the host page cache.
        let ptr = unsafe {
            mmap(
                core::ptr::null_mut(),
                map_len,
                PROT_READ,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == MAP_FAILED || ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(ptr.cast::<u8>().cast_const())
    }

    /// Unmap a host-wide read-only mapping created by [`map_ro_file_shared`].
    ///
    /// # Safety
    /// `[ptr, ptr + map_len)` must have been returned by [`map_ro_file_shared`] with no remaining
    /// live references into it.
    pub(super) unsafe fn unmap_ro_file_shared(ptr: *const u8, map_len: usize) {
        if !ptr.is_null() && map_len > 0 {
            // SAFETY: Caller guarantees exclusive teardown of this shared mapping.
            unsafe {
                let _ = munmap(ptr.cast_mut().cast::<c_void>(), map_len);
            }
        }
    }
}

#[cfg(not(any(
    target_os = "macos",
    all(target_os = "linux", target_pointer_width = "64")
)))]
mod os {
    use std::fs::File;
    use std::io::{self, Read, Seek, SeekFrom};

    pub(super) fn page_size() -> usize {
        4096
    }

    /// Safe portable fallback reader for Windows / `wasm32` / other hosts.
    pub(super) fn read_file_range_fallback(
        file: &File,
        file_off: u64,
        len: usize,
    ) -> io::Result<Vec<u8>> {
        let mut handle = file.try_clone()?;
        handle.seek(SeekFrom::Start(file_off))?;
        let mut buf = vec![0u8; len];
        handle.read_exact(&mut buf)?;
        Ok(buf)
    }
}

// ---------------------------------------------------------------------------
// Configuration, Errors & Telemetry
// ---------------------------------------------------------------------------

/// Configuration for [`DaxWindowManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaxConfig {
    /// Total virtual aperture size in bytes (must be a non-zero multiple of `slot_bytes`).
    pub aperture_bytes: usize,
    /// Size of each fixed LRU slot in bytes (power of two, multiple of [`os_page_size`]).
    pub slot_bytes: usize,
}

impl Default for DaxConfig {
    fn default() -> Self {
        Self::tiny_256()
    }
}

impl DaxConfig {
    /// Construct and validate a custom [`DaxConfig`].
    pub fn new(aperture_bytes: usize, slot_bytes: usize) -> Result<Self, DaxError> {
        let cfg = Self {
            aperture_bytes,
            slot_bytes,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Preset for `<= 320 MiB` containers (`16 MiB` aperture, `64 KiB` slots = `256` slots).
    #[inline]
    pub const fn tiny_256() -> Self {
        Self {
            aperture_bytes: DEFAULT_APERTURE_BYTES,
            slot_bytes: DEFAULT_SLOT_BYTES,
        }
    }

    /// Preset for `321..=640 MiB` containers (`32 MiB` aperture, `256 KiB` slots = `128` slots).
    #[inline]
    pub const fn tight_512() -> Self {
        Self {
            aperture_bytes: TIGHT_512_APERTURE_BYTES,
            slot_bytes: LARGE_SLOT_BYTES,
        }
    }

    /// Preset for standard `> 640 MiB` containers (`64 MiB` aperture, `256 KiB` slots = `256` slots).
    #[inline]
    pub const fn standard() -> Self {
        Self {
            aperture_bytes: STANDARD_APERTURE_BYTES,
            slot_bytes: LARGE_SLOT_BYTES,
        }
    }

    /// Select the recommended preset for a guest/container memory budget in MiB.
    #[inline]
    pub const fn for_memory_budget_mib(memory_mib: u32) -> Self {
        if memory_mib <= 320 {
            Self::tiny_256()
        } else if memory_mib <= 640 {
            Self::tight_512()
        } else {
            Self::standard()
        }
    }

    /// Number of fixed-size LRU slots in this aperture.
    #[inline]
    pub const fn num_slots(&self) -> usize {
        self.aperture_bytes / self.slot_bytes
    }

    /// Validate all geometry and OS page-alignment invariants.
    pub fn validate(&self) -> Result<(), DaxError> {
        let page = os_page_size();
        if self.slot_bytes == 0 || !self.slot_bytes.is_power_of_two() {
            return Err(DaxError::InvalidConfig("slot_bytes must be a power of two"));
        }
        if self.slot_bytes < page {
            return Err(DaxError::InvalidConfig(
                "slot_bytes must be >= host OS page size",
            ));
        }
        if self.slot_bytes > MAX_SLOT_BYTES {
            return Err(DaxError::InvalidConfig("slot_bytes exceeds MAX_SLOT_BYTES"));
        }
        if self.aperture_bytes == 0 || self.aperture_bytes > MAX_APERTURE_BYTES {
            return Err(DaxError::InvalidConfig(
                "aperture_bytes must be in 1..=MAX_APERTURE_BYTES",
            ));
        }
        if self.aperture_bytes < self.slot_bytes
            || !self.aperture_bytes.is_multiple_of(self.slot_bytes)
        {
            return Err(DaxError::InvalidConfig(
                "aperture_bytes must be a non-zero multiple of slot_bytes",
            ));
        }
        Ok(())
    }
}

/// Errors returned by [`DaxWindowManager`] operations.
#[derive(Debug)]
pub enum DaxError {
    /// Invalid aperture or slot geometry configuration.
    InvalidConfig(&'static str),
    /// An address, offset, or length violated host OS page alignment.
    UnalignedAddress {
        kind: &'static str,
        value: u64,
        align: u64,
    },
    /// File range or length exceeded file bounds or slot capacity.
    OutOfBounds {
        offset: u64,
        len: u64,
        limit: u64,
    },
    /// Slot index was `>= num_slots`.
    InvalidSlot { slot: usize, num_slots: usize },
    /// Referenced [`DaxFileId`] is not registered.
    UnknownFile(DaxFileId),
    /// Registered file table is full ([`MAX_REGISTERED_FILES`]).
    TooManyFiles,
    /// Target path or file descriptor is not a regular file.
    NotARegularFile,
    /// Slot cannot be evicted, remapped, or unregistered while pinned.
    SlotPinned { slot: usize, pins: u32 },
    /// Every slot in the aperture is currently pinned; no eviction victim exists.
    AllSlotsPinned,
    /// Underlying OS `mmap` / file I/O error.
    Io(io::Error),
}

impl DaxError {
    /// Convert this error into a Linux negative errno suitable for `unkernel.wasm_dax_*` returns.
    #[inline]
    pub fn to_errno(&self) -> i32 {
        match self {
            Self::InvalidConfig(_)
            | Self::UnalignedAddress { .. }
            | Self::InvalidSlot { .. }
            | Self::NotARegularFile => ERRNO_EINVAL,
            Self::OutOfBounds { .. } => ERRNO_ERANGE,
            Self::UnknownFile(_) => ERRNO_ENOENT,
            Self::TooManyFiles => ERRNO_ENOSPC,
            Self::SlotPinned { .. } | Self::AllSlotsPinned => ERRNO_EBUSY,
            Self::Io(e) => match e.kind() {
                io::ErrorKind::NotFound => ERRNO_ENOENT,
                io::ErrorKind::InvalidInput => ERRNO_EINVAL,
                io::ErrorKind::Unsupported => ERRNO_EOPNOTSUPP,
                _ => ERRNO_EIO,
            },
        }
    }
}

impl fmt::Display for DaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid DAX config: {msg}"),
            Self::UnalignedAddress { kind, value, align } => {
                write!(f, "unaligned DAX {kind} {value:#x} (must align to {align:#x})")
            }
            Self::OutOfBounds { offset, len, limit } => write!(
                f,
                "DAX range [{offset:#x}, +{len:#x}) out of bounds (limit {limit:#x})"
            ),
            Self::InvalidSlot { slot, num_slots } => {
                write!(f, "invalid DAX slot {slot} (num_slots = {num_slots})")
            }
            Self::UnknownFile(id) => write!(f, "unknown DAX file id {id}"),
            Self::TooManyFiles => write!(f, "DAX registered file limit ({MAX_REGISTERED_FILES}) reached"),
            Self::NotARegularFile => write!(f, "DAX backing handle must be a regular file"),
            Self::SlotPinned { slot, pins } => {
                write!(f, "DAX slot {slot} is pinned ({pins} active pin(s))")
            }
            Self::AllSlotsPinned => write!(f, "all DAX slots are currently pinned"),
            Self::Io(e) => write!(f, "DAX I/O error: {e}"),
        }
    }
}

impl std::error::Error for DaxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for DaxError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Point-in-time atomic telemetry snapshot for [`DaxWindowManager`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaxStatsSnapshot {
    /// Whether this manager uses true Unix zero-copy `mmap` DAX (`true`) or fallback (`false`).
    pub zero_copy_active: bool,
    /// Host OS page size enforced for alignment checks.
    pub os_page_size: usize,
    /// Configured virtual aperture size in bytes.
    pub aperture_bytes: usize,
    /// Configured slot size in bytes.
    pub slot_bytes: usize,
    /// Total number of slots in the aperture.
    pub num_slots: usize,
    /// Requests served directly from an already-mapped slot (0 `mmap` syscalls).
    pub dax_hits: u64,
    /// Requests that required mapping a host file range into a free or evicted slot.
    pub dax_misses: u64,
    /// Previously mapped slots evicted (and restored to `PROT_NONE`) to make room or clear.
    pub dax_evictions: u64,
    /// Cumulative bytes served zero-copy directly from host page cache without copying into guest
    /// `memory 0` page cache (`0` on non-zero-copy fallback platforms).
    pub bytes_saved_vs_copy: u64,
    /// Number of currently mapped slots.
    pub active_mappings: u64,
    /// Number of currently pinned slots.
    pub pinned_slots: u64,
}

impl DaxStatsSnapshot {
    /// Cache hit rate in permille (`0..=1000`), or `0` when no requests have occurred yet.
    #[inline]
    pub fn hit_rate_permille(&self) -> u32 {
        let total = self.dax_hits.saturating_add(self.dax_misses);
        if total == 0 {
            return 0;
        }
        ((u128::from(self.dax_hits) * 1000) / u128::from(total)) as u32
    }
}

/// Metadata describing a resolved DAX mapping in the aperture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaxMappingInfo {
    /// Slot index in `0..num_slots`.
    pub slot_idx: usize,
    /// Byte offset inside the DAX aperture (`slot_idx * slot_bytes`).
    pub slot_offset: usize,
    /// Guest linear-memory address (`aperture_guest_offset + slot_offset`).
    pub guest_addr: u64,
    /// Registered host file identifier.
    pub file_id: DaxFileId,
    /// Page-aligned offset inside the host file.
    pub file_off: u64,
    /// Valid readable byte count requested (`<= slot_bytes`, `<= file_len - file_off`).
    pub valid_len: usize,
    /// OS-page-aligned byte length mapped by `mmap` (`>= valid_len`, `<= slot_bytes`).
    pub mapped_len: usize,
    /// `true` if served from an existing live slot without issuing a new `mmap`.
    pub cache_hit: bool,
}

// ---------------------------------------------------------------------------
// Internal Slot & Aperture Representation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SlotKey {
    file_id: DaxFileId,
    file_off: u64,
}

struct RegisteredFile {
    file: Arc<File>,
    len: u64,
}

struct SlotEntry {
    /// Active mapping key when occupied.
    key: Option<SlotKey>,
    /// Retained handle keeping the host fd valid while mapped.
    file: Option<Arc<File>>,
    /// Requested valid byte count (`<= mapped_len <= slot_bytes`).
    valid_len: usize,
    /// Page-aligned mapped byte length in the OS page table (`0` when unmapped).
    mapped_len: usize,
    /// Monotonic LRU access tick (higher = more recently used).
    last_used_tick: u64,
    /// Active concurrent reader pins; slots with `pin_count > 0` are immune to eviction.
    pin_count: u32,
    /// Safe read-only fallback payload used only on non-zero-copy platforms.
    #[cfg(not(any(
        target_os = "macos",
        all(target_os = "linux", target_pointer_width = "64")
    )))]
    fallback_buf: Option<Arc<[u8]>>,
}

impl SlotEntry {
    fn empty() -> Self {
        Self {
            key: None,
            file: None,
            valid_len: 0,
            mapped_len: 0,
            last_used_tick: 0,
            pin_count: 0,
            #[cfg(not(any(
                target_os = "macos",
                all(target_os = "linux", target_pointer_width = "64")
            )))]
            fallback_buf: None,
        }
    }
}

enum ApertureOwnership {
    /// Borrowed slice inside an external linear memory (e.g. Wasmtime `SharedMemory`).
    /// `Drop` restores all mapped slots to `PROT_NONE` without calling `munmap`.
    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", target_pointer_width = "64")
    ))]
    Borrowed,
    /// Owned `PROT_NONE` reservation created by [`DaxWindowManager::new_owned`].
    /// `Drop` restores all mapped slots to `PROT_NONE` and releases the reservation via `munmap`.
    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", target_pointer_width = "64")
    ))]
    Owned,
    /// Safe non-Unix fallback with no raw pointer ownership.
    #[cfg(not(any(
        target_os = "macos",
        all(target_os = "linux", target_pointer_width = "64")
    )))]
    Fallback,
}

struct DaxInner {
    next_file_id: DaxFileId,
    files: HashMap<DaxFileId, RegisteredFile>,
    slots: Vec<SlotEntry>,
    /// Fast O(1) lookup from `(file_id, file_off)` to slot index.
    index: HashMap<SlotKey, usize>,
    lru_clock: u64,
}

/// Direct-Access Read-Only (`DAX`) aperture manager for zero-double-cache guest file reads.
///
/// Thread-safe (`Send + Sync`): multiple vCPU threads can look up, pin, and read disjoint or
/// shared read-only slots concurrently while unpinned cold slots are evicted by LRU.
pub struct DaxWindowManager {
    /// Base virtual address of the aperture on Unix (`0` on non-Unix fallback).
    base_addr: usize,
    /// Guest linear-memory address corresponding to aperture offset `0`.
    guest_base: u64,
    config: DaxConfig,
    page_size: usize,
    ownership: ApertureOwnership,
    inner: Mutex<DaxInner>,
    // Lock-free atomic telemetry counters.
    dax_hits: AtomicU64,
    dax_misses: AtomicU64,
    dax_evictions: AtomicU64,
    bytes_saved_vs_copy: AtomicU64,
    active_mappings: AtomicU64,
    pinned_slots: AtomicU64,
}

// SAFETY: `DaxWindowManager` owns or exclusively manages its virtual aperture, synchronizes all
// `mmap`/slot table mutations behind `inner: Mutex<DaxInner>`, and only exposes read-only slices
// for slots held at `pin_count > 0` for the lifetime of a [`DaxPinGuard`].
unsafe impl Send for DaxWindowManager {}
// SAFETY: Shared references perform all slot/file mutations under `inner`, while pinned read-only
// slices point to immutable OS-enforced `PROT_READ` mappings (or immutable `Arc<[u8]>` buffers on
// fallback platforms) that cannot be unmapped or overwritten while pinned.
unsafe impl Sync for DaxWindowManager {}

impl DaxWindowManager {
    /// Create a [`DaxWindowManager`] backed by its own freshly reserved virtual aperture.
    ///
    /// - On **macOS / 64-bit Linux**: reserves `config.aperture_bytes` as `PROT_NONE` (`0`
    ///   physical RAM) via `mmap(MAP_PRIVATE | MAP_ANON)`.
    /// - On **Windows / `wasm32` / other platforms**: initializes the safe read-only fallback
    ///   (`0` bytes pre-allocated).
    pub fn new_owned(config: DaxConfig) -> Result<Self, DaxError> {
        config.validate()?;
        let page_size = os_page_size();
        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        ))]
        let (base_addr, ownership) = {
            let ptr = os::reserve_aperture(config.aperture_bytes)?;
            (ptr as usize, ApertureOwnership::Owned)
        };
        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        let (base_addr, ownership) = (0usize, ApertureOwnership::Fallback);

        Ok(Self::from_parts(
            base_addr,
            0,
            config,
            page_size,
            ownership,
        ))
    }

    /// Attach a [`DaxWindowManager`] onto an externally owned, page-aligned linear-memory region
    /// (for example, a reserved high slice of Wasmtime's `SharedMemory` `memory 0` or a dedicated
    /// `SharedMemory` `memory 1` / `memory 2` DAX aperture).
    ///
    /// On Unix, immediately overlays the entire `[base_ptr, base_ptr + config.aperture_bytes)`
    /// range with `PROT_NONE` (`0` physical host RAM). On `Drop`, every mapped slot is restored
    /// to `PROT_NONE` without calling `munmap`, leaving the caller's virtual reservation intact.
    ///
    /// # Safety
    /// - `base_ptr` must be non-null (on Unix) and aligned to [`os_page_size`].
    /// - `[base_ptr, base_ptr + config.aperture_bytes)` must reside inside a live virtual
    ///   reservation owned by the caller that strictly outlives the returned [`DaxWindowManager`].
    /// - No other code may concurrently `mmap`, `mprotect`, or write into that address range
    ///   while this [`DaxWindowManager`] is active.
    pub unsafe fn attach_borrowed(
        base_ptr: *mut u8,
        guest_base: u64,
        config: DaxConfig,
    ) -> Result<Self, DaxError> {
        config.validate()?;
        let page_size = os_page_size();
        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        ))]
        let (base_addr, ownership) = {
            let addr = base_ptr as usize;
            if addr == 0
                || !addr.is_multiple_of(page_size)
                || addr.checked_add(config.aperture_bytes).is_none()
            {
                return Err(DaxError::UnalignedAddress {
                    kind: "aperture_base",
                    value: addr as u64,
                    align: page_size as u64,
                });
            }
            // SAFETY: Caller contract guarantees `[base_ptr, base_ptr + aperture_bytes)` is
            // exclusively reserved for DAX and page-aligned.
            unsafe {
                os::reset_to_prot_none(base_ptr, config.aperture_bytes)?;
            }
            (addr, ApertureOwnership::Borrowed)
        };
        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        let (base_addr, ownership) = {
            let _ = base_ptr;
            (0usize, ApertureOwnership::Fallback)
        };

        Ok(Self::from_parts(
            base_addr,
            guest_base,
            config,
            page_size,
            ownership,
        ))
    }

    fn from_parts(
        base_addr: usize,
        guest_base: u64,
        config: DaxConfig,
        page_size: usize,
        ownership: ApertureOwnership,
    ) -> Self {
        let num_slots = config.num_slots();
        let mut slots = Vec::with_capacity(num_slots);
        for _ in 0..num_slots {
            slots.push(SlotEntry::empty());
        }
        Self {
            base_addr,
            guest_base,
            config,
            page_size,
            ownership,
            inner: Mutex::new(DaxInner {
                next_file_id: 1,
                files: HashMap::new(),
                slots,
                index: HashMap::with_capacity(num_slots),
                lru_clock: 0,
            }),
            dax_hits: AtomicU64::new(0),
            dax_misses: AtomicU64::new(0),
            dax_evictions: AtomicU64::new(0),
            bytes_saved_vs_copy: AtomicU64::new(0),
            active_mappings: AtomicU64::new(0),
            pinned_slots: AtomicU64::new(0),
        }
    }

    /// Return this manager's validated [`DaxConfig`].
    #[inline]
    pub const fn config(&self) -> DaxConfig {
        self.config
    }

    /// Return the guest linear-memory base address of aperture offset `0`.
    #[inline]
    pub const fn guest_base(&self) -> u64 {
        self.guest_base
    }

    /// Return `true` when zero-copy hardware-enforced `PROT_READ` `mmap` DAX is active.
    #[inline]
    pub const fn is_zero_copy(&self) -> bool {
        supports_zero_copy_dax()
    }

    /// Return the host virtual base pointer of the DAX aperture (`None` on fallback platforms).
    #[inline]
    pub fn host_base_ptr(&self) -> Option<*const u8> {
        if self.base_addr == 0 {
            None
        } else {
            Some(self.base_addr as *const u8)
        }
    }

    /// Return the host virtual pointer for a specific slot (`None` if out of range or fallback).
    #[inline]
    pub fn slot_host_ptr(&self, slot_idx: usize) -> Option<*const u8> {
        if self.base_addr == 0 || slot_idx >= self.config.num_slots() {
            return None;
        }
        Some((self.base_addr + slot_idx * self.config.slot_bytes) as *const u8)
    }

    /// Snapshot current lock-free atomic telemetry counters.
    pub fn stats(&self) -> DaxStatsSnapshot {
        DaxStatsSnapshot {
            zero_copy_active: self.is_zero_copy(),
            os_page_size: self.page_size,
            aperture_bytes: self.config.aperture_bytes,
            slot_bytes: self.config.slot_bytes,
            num_slots: self.config.num_slots(),
            dax_hits: self.dax_hits.load(Ordering::Relaxed),
            dax_misses: self.dax_misses.load(Ordering::Relaxed),
            dax_evictions: self.dax_evictions.load(Ordering::Relaxed),
            bytes_saved_vs_copy: self.bytes_saved_vs_copy.load(Ordering::Relaxed),
            active_mappings: self.active_mappings.load(Ordering::Relaxed),
            pinned_slots: self.pinned_slots.load(Ordering::Relaxed),
        }
    }

    /// Open `path` strictly read-only (`File::open`) and register it as a DAX backing file.
    pub fn register_path(&self, path: impl AsRef<Path>) -> Result<DaxFileId, DaxError> {
        let file = File::open(path.as_ref())?;
        self.register_file(Arc::new(file))
    }

    /// Register an already-opened read-only host regular [`File`] and return its [`DaxFileId`].
    pub fn register_file(&self, file: Arc<File>) -> Result<DaxFileId, DaxError> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(DaxError::NotARegularFile);
        }
        let len = meta.len();
        let mut inner = lock_or_recover(&self.inner);
        if inner.files.len() >= MAX_REGISTERED_FILES {
            return Err(DaxError::TooManyFiles);
        }
        // Allocate a unique non-zero DaxFileId (wrapping safely if ever needed).
        let mut candidate = inner.next_file_id;
        for _ in 0..=MAX_REGISTERED_FILES {
            if candidate != 0 && !inner.files.contains_key(&candidate) {
                inner.next_file_id = candidate.wrapping_add(1).max(1);
                inner.files.insert(candidate, RegisteredFile { file, len });
                return Ok(candidate);
            }
            candidate = candidate.wrapping_add(1).max(1);
        }
        Err(DaxError::TooManyFiles)
    }

    /// Return the registered byte length of `file_id`, if present.
    pub fn file_len(&self, file_id: DaxFileId) -> Option<u64> {
        lock_or_recover(&self.inner)
            .files
            .get(&file_id)
            .map(|f| f.len)
    }

    /// Unregister `file_id`, evicting all of its currently mapped slots (restoring `PROT_NONE`).
    ///
    /// Fails with [`DaxError::SlotPinned`] without modifying any state if any slot referencing
    /// `file_id` is currently pinned. Returns the number of evicted slots on success.
    pub fn unregister_file(&self, file_id: DaxFileId) -> Result<usize, DaxError> {
        let mut inner = lock_or_recover(&self.inner);
        if !inner.files.contains_key(&file_id) {
            return Err(DaxError::UnknownFile(file_id));
        }
        // Fail fast before mutating anything if any slot for this file is pinned.
        for (idx, slot) in inner.slots.iter().enumerate() {
            if slot.key.is_some_and(|k| k.file_id == file_id) && slot.pin_count > 0 {
                return Err(DaxError::SlotPinned {
                    slot: idx,
                    pins: slot.pin_count,
                });
            }
        }
        let mut evicted = 0usize;
        for idx in 0..inner.slots.len() {
            if inner.slots[idx].key.is_some_and(|k| k.file_id == file_id) {
                self.evict_slot_locked(&mut inner, idx)?;
                evicted += 1;
            }
        }
        inner.files.remove(&file_id);
        Ok(evicted)
    }

    /// Map `[file_off, file_off + len)` of `file_id` into an LRU-chosen slot (or reuse an
    /// existing matching slot on cache hit). Does not leave the slot pinned.
    pub fn map_or_get(
        &self,
        file_id: DaxFileId,
        file_off: u64,
        len: usize,
    ) -> Result<DaxMappingInfo, DaxError> {
        let mut inner = lock_or_recover(&self.inner);
        self.map_lru_locked(&mut inner, file_id, file_off, len, false)
    }

    /// Map `[file_off, file_off + len)` of `file_id` into an LRU-chosen slot (or reuse a live
    /// hit) and return an RAII [`DaxPinGuard`] that pins the slot against concurrent eviction and
    /// exposes a safe read-only byte slice (`&[u8]`).
    pub fn map_and_pin(
        &self,
        file_id: DaxFileId,
        file_off: u64,
        len: usize,
    ) -> Result<DaxPinGuard<'_>, DaxError> {
        let mut inner = lock_or_recover(&self.inner);
        let info = self.map_lru_locked(&mut inner, file_id, file_off, len, true)?;
        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        let fallback_buf = inner.slots[info.slot_idx]
            .fallback_buf
            .clone()
            .ok_or_else(|| {
                DaxError::Io(io::Error::other("missing fallback buffer on mapped slot"))
            })?;

        Ok(DaxPinGuard {
            mgr: self,
            info,
            #[cfg(not(any(
                target_os = "macos",
                all(target_os = "linux", target_pointer_width = "64")
            )))]
            fallback_buf,
        })
    }

    /// Map `[file_off, file_off + len)` of `file_id` into an explicit guest-selected `slot_idx`
    /// (`0..num_slots`).
    ///
    /// - Returns a cache hit (0 syscalls) if `slot_idx` already maps the same `(file_id,
    ///   file_off)` with `valid_len >= len`.
    /// - Rejects with [`DaxError::SlotPinned`] if `slot_idx` is currently pinned with a different
    ///   mapping or smaller length.
    /// - Otherwise evicts any previous mapping in `slot_idx` (restoring `PROT_NONE` over unused
    ///   tail pages) and maps the requested range.
    pub fn map_slot_at(
        &self,
        slot_idx: usize,
        file_id: DaxFileId,
        file_off: u64,
        len: usize,
    ) -> Result<DaxMappingInfo, DaxError> {
        let mut inner = lock_or_recover(&self.inner);
        self.map_explicit_locked(&mut inner, slot_idx, file_id, file_off, len, false)
    }

    /// Explicitly pin an occupied slot against eviction (for guest FFI callers across Wasm).
    pub fn pin_slot(&self, slot_idx: usize) -> Result<u32, DaxError> {
        let mut inner = lock_or_recover(&self.inner);
        let num_slots = inner.slots.len();
        let slot = inner
            .slots
            .get_mut(slot_idx)
            .ok_or(DaxError::InvalidSlot { slot: slot_idx, num_slots })?;
        if slot.key.is_none() {
            return Err(DaxError::InvalidSlot {
                slot: slot_idx,
                num_slots,
            });
        }
        let next = slot
            .pin_count
            .checked_add(1)
            .ok_or(DaxError::InvalidConfig("slot pin_count overflow"))?;
        if slot.pin_count == 0 {
            self.pinned_slots.fetch_add(1, Ordering::Relaxed);
        }
        slot.pin_count = next;
        Ok(next)
    }

    /// Release one explicit pin on `slot_idx`.
    pub fn unpin_slot(&self, slot_idx: usize) -> Result<u32, DaxError> {
        let mut inner = lock_or_recover(&self.inner);
        let num_slots = inner.slots.len();
        let slot = inner
            .slots
            .get_mut(slot_idx)
            .ok_or(DaxError::InvalidSlot { slot: slot_idx, num_slots })?;
        if slot.pin_count == 0 {
            return Err(DaxError::InvalidConfig("unpin_slot called on unpinned slot"));
        }
        slot.pin_count -= 1;
        if slot.pin_count == 0 {
            self.pinned_slots.fetch_sub(1, Ordering::Relaxed);
        }
        Ok(slot.pin_count)
    }

    /// Evict a single slot back to `PROT_NONE`. Fails with [`DaxError::SlotPinned`] if pinned.
    /// Returns `true` if a live mapping was evicted, or `false` if the slot was already empty.
    pub fn evict_slot(&self, slot_idx: usize) -> Result<bool, DaxError> {
        let mut inner = lock_or_recover(&self.inner);
        let num_slots = inner.slots.len();
        let slot = inner
            .slots
            .get(slot_idx)
            .ok_or(DaxError::InvalidSlot { slot: slot_idx, num_slots })?;
        if slot.key.is_none() {
            return Ok(false);
        }
        if slot.pin_count > 0 {
            return Err(DaxError::SlotPinned {
                slot: slot_idx,
                pins: slot.pin_count,
            });
        }
        self.evict_slot_locked(&mut inner, slot_idx)?;
        Ok(true)
    }

    /// Evict all unpinned slots back to `PROT_NONE`. Returns `(evicted_count, skipped_pinned_count)`.
    pub fn evict_all_unpinned(&self) -> Result<(usize, usize), DaxError> {
        let mut inner = lock_or_recover(&self.inner);
        let mut evicted = 0usize;
        let mut skipped = 0usize;
        for idx in 0..inner.slots.len() {
            if inner.slots[idx].key.is_none() {
                continue;
            }
            if inner.slots[idx].pin_count > 0 {
                skipped += 1;
                continue;
            }
            self.evict_slot_locked(&mut inner, idx)?;
            evicted += 1;
        }
        Ok((evicted, skipped))
    }

    /// Host-ABI dispatch helper for `unkernel.wasm_dax_map(slot, fd_id, file_off, len) -> i32`.
    ///
    /// - When `slot == DAX_SLOT_AUTO` (`u32::MAX`), selects a slot via LRU.
    /// - Otherwise maps into explicit slot `slot`.
    /// - Returns the resolved `slot_idx as i32` (`>= 0`) on success, or a negative Linux errno.
    pub fn handle_host_dax_map(
        &self,
        slot: u32,
        fd_id: u32,
        file_off: u64,
        len: u32,
    ) -> i32 {
        let res = if slot == DAX_SLOT_AUTO {
            self.map_or_get(fd_id, file_off, len as usize)
        } else {
            self.map_slot_at(slot as usize, fd_id, file_off, len as usize)
        };
        match res {
            Ok(info) => i32::try_from(info.slot_idx).unwrap_or(ERRNO_ERANGE),
            Err(err) => err.to_errno(),
        }
    }

    /// Host-ABI dispatch helper for `unkernel.wasm_dax_unmap(slot) -> i32`.
    ///
    /// Returns `0` on success or a negative Linux errno (`-EINVAL`, `-EBUSY`, `-EIO`).
    pub fn handle_host_dax_unmap(&self, slot: u32) -> i32 {
        match self.evict_slot(slot as usize) {
            Ok(_) => 0,
            Err(err) => err.to_errno(),
        }
    }

    // -----------------------------------------------------------------------
    // Core locked implementation
    // -----------------------------------------------------------------------

    fn validate_range(
        &self,
        inner: &DaxInner,
        file_id: DaxFileId,
        file_off: u64,
        len: usize,
    ) -> Result<(Arc<File>, usize), DaxError> {
        let page = self.page_size as u64;
        if !file_off.is_multiple_of(page) {
            return Err(DaxError::UnalignedAddress {
                kind: "file_off",
                value: file_off,
                align: page,
            });
        }
        if len == 0 || len > self.config.slot_bytes {
            return Err(DaxError::OutOfBounds {
                offset: file_off,
                len: len as u64,
                limit: self.config.slot_bytes as u64,
            });
        }
        let reg = inner
            .files
            .get(&file_id)
            .ok_or(DaxError::UnknownFile(file_id))?;
        let end = file_off.checked_add(len as u64).ok_or(DaxError::OutOfBounds {
            offset: file_off,
            len: len as u64,
            limit: reg.len,
        })?;
        if end > reg.len {
            return Err(DaxError::OutOfBounds {
                offset: file_off,
                len: len as u64,
                limit: reg.len,
            });
        }
        let mapped_len = align_up_usize(len, self.page_size)
            .filter(|&m| m <= self.config.slot_bytes)
            .ok_or(DaxError::OutOfBounds {
                offset: file_off,
                len: len as u64,
                limit: self.config.slot_bytes as u64,
            })?;
        Ok((Arc::clone(&reg.file), mapped_len))
    }

    fn bump_tick(inner: &mut DaxInner) -> u64 {
        inner.lru_clock = inner.lru_clock.wrapping_add(1).max(1);
        inner.lru_clock
    }

    fn make_mapping_info(
        &self,
        slot_idx: usize,
        key: SlotKey,
        valid_len: usize,
        mapped_len: usize,
        cache_hit: bool,
    ) -> DaxMappingInfo {
        let slot_offset = slot_idx * self.config.slot_bytes;
        DaxMappingInfo {
            slot_idx,
            slot_offset,
            guest_addr: self.guest_base.saturating_add(slot_offset as u64),
            file_id: key.file_id,
            file_off: key.file_off,
            valid_len,
            mapped_len,
            cache_hit,
        }
    }

    fn map_lru_locked(
        &self,
        inner: &mut DaxInner,
        file_id: DaxFileId,
        file_off: u64,
        len: usize,
        pin: bool,
    ) -> Result<DaxMappingInfo, DaxError> {
        let (file, mapped_len) = self.validate_range(inner, file_id, file_off, len)?;
        let key = SlotKey { file_id, file_off };

        // Fast path: check O(1) index for an existing mapping of `(file_id, file_off)`.
        if let Some(&slot_idx) = inner.index.get(&key) {
            let slot_valid = inner.slots[slot_idx].valid_len;
            if slot_valid >= len {
                let tick = Self::bump_tick(inner);
                let slot = &mut inner.slots[slot_idx];
                slot.last_used_tick = tick;
                let existing_mapped = slot.mapped_len;
                if pin {
                    let next = slot
                        .pin_count
                        .checked_add(1)
                        .ok_or(DaxError::InvalidConfig("slot pin_count overflow"))?;
                    if slot.pin_count == 0 {
                        self.pinned_slots.fetch_add(1, Ordering::Relaxed);
                    }
                    slot.pin_count = next;
                }
                self.dax_hits.fetch_add(1, Ordering::Relaxed);
                if self.is_zero_copy() {
                    self.bytes_saved_vs_copy
                        .fetch_add(len as u64, Ordering::Relaxed);
                }
                return Ok(self.make_mapping_info(slot_idx, key, len, existing_mapped, true));
            }
            // Existing mapping covers a shorter prefix than requested; upgrade in-place if unpinned.
            if inner.slots[slot_idx].pin_count > 0 {
                return Err(DaxError::SlotPinned {
                    slot: slot_idx,
                    pins: inner.slots[slot_idx].pin_count,
                });
            }
            return self.install_into_slot_locked(
                inner, slot_idx, key, file, len, mapped_len, pin,
            );
        }

        // Miss: choose first free slot, or the least-recently-used unpinned slot.
        let victim_idx = self.select_victim_slot(inner)?;
        self.install_into_slot_locked(inner, victim_idx, key, file, len, mapped_len, pin)
    }

    fn map_explicit_locked(
        &self,
        inner: &mut DaxInner,
        slot_idx: usize,
        file_id: DaxFileId,
        file_off: u64,
        len: usize,
        pin: bool,
    ) -> Result<DaxMappingInfo, DaxError> {
        let num_slots = inner.slots.len();
        if slot_idx >= num_slots {
            return Err(DaxError::InvalidSlot {
                slot: slot_idx,
                num_slots,
            });
        }
        let (file, mapped_len) = self.validate_range(inner, file_id, file_off, len)?;
        let key = SlotKey { file_id, file_off };

        // Check if this exact slot already holds a sufficient mapping for `key`.
        if inner.slots[slot_idx].key == Some(key) && inner.slots[slot_idx].valid_len >= len {
            let tick = Self::bump_tick(inner);
            let slot = &mut inner.slots[slot_idx];
            slot.last_used_tick = tick;
            let existing_mapped = slot.mapped_len;
            if pin {
                let next = slot
                    .pin_count
                    .checked_add(1)
                    .ok_or(DaxError::InvalidConfig("slot pin_count overflow"))?;
                if slot.pin_count == 0 {
                    self.pinned_slots.fetch_add(1, Ordering::Relaxed);
                }
                slot.pin_count = next;
            }
            self.dax_hits.fetch_add(1, Ordering::Relaxed);
            if self.is_zero_copy() {
                self.bytes_saved_vs_copy
                    .fetch_add(len as u64, Ordering::Relaxed);
            }
            return Ok(self.make_mapping_info(slot_idx, key, len, existing_mapped, true));
        }

        if inner.slots[slot_idx].pin_count > 0 {
            return Err(DaxError::SlotPinned {
                slot: slot_idx,
                pins: inner.slots[slot_idx].pin_count,
            });
        }
        self.install_into_slot_locked(inner, slot_idx, key, file, len, mapped_len, pin)
    }

    fn select_victim_slot(&self, inner: &DaxInner) -> Result<usize, DaxError> {
        let mut best: Option<(usize, u64)> = None;
        for (idx, slot) in inner.slots.iter().enumerate() {
            if slot.key.is_none() {
                return Ok(idx);
            }
            if slot.pin_count > 0 {
                continue;
            }
            match best {
                None => best = Some((idx, slot.last_used_tick)),
                Some((_, best_tick)) if slot.last_used_tick < best_tick => {
                    best = Some((idx, slot.last_used_tick));
                }
                _ => {}
            }
        }
        best.map(|(idx, _)| idx).ok_or(DaxError::AllSlotsPinned)
    }

    #[allow(clippy::too_many_arguments)]
    fn install_into_slot_locked(
        &self,
        inner: &mut DaxInner,
        slot_idx: usize,
        key: SlotKey,
        file: Arc<File>,
        valid_len: usize,
        mapped_len: usize,
        pin: bool,
    ) -> Result<DaxMappingInfo, DaxError> {
        debug_assert_eq!(inner.slots[slot_idx].pin_count, 0);

        // Evict any prior mapping in `slot_idx` first so unused tail pages always return to
        // `PROT_NONE` (never leaking pages from the previous file occupant!).
        if inner.slots[slot_idx].key.is_some() {
            self.evict_slot_locked(inner, slot_idx)?;
        }

        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        ))]
        {
            let slot_ptr = (self.base_addr + slot_idx * self.config.slot_bytes) as *mut u8;
            // SAFETY: `slot_ptr` is page-aligned inside our aperture, `mapped_len <= slot_bytes`
            // is page-aligned, `key.file_off` is page-aligned, and `pin_count == 0`.
            unsafe {
                os::map_ro_file_fixed(slot_ptr, mapped_len, &file, key.file_off)?;
            }
        }

        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        let fallback_arc: Arc<[u8]> = {
            let bytes = os::read_file_range_fallback(&file, key.file_off, valid_len)?;
            Arc::from(bytes.into_boxed_slice())
        };

        let tick = Self::bump_tick(inner);
        let slot = &mut inner.slots[slot_idx];
        slot.key = Some(key);
        slot.file = Some(file);
        slot.valid_len = valid_len;
        slot.mapped_len = mapped_len;
        slot.last_used_tick = tick;
        if pin {
            slot.pin_count = 1;
            self.pinned_slots.fetch_add(1, Ordering::Relaxed);
        }
        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        {
            slot.fallback_buf = Some(fallback_arc);
        }

        // Index only points to the newest slot for `key` (explicit callers may intentionally map
        // the same key into two different slots, and `evict_slot_locked` checks index ownership).
        inner.index.insert(key, slot_idx);

        self.active_mappings.fetch_add(1, Ordering::Relaxed);
        self.dax_misses.fetch_add(1, Ordering::Relaxed);
        if self.is_zero_copy() {
            self.bytes_saved_vs_copy
                .fetch_add(valid_len as u64, Ordering::Relaxed);
        }

        Ok(self.make_mapping_info(slot_idx, key, valid_len, mapped_len, false))
    }

    fn evict_slot_locked(&self, inner: &mut DaxInner, slot_idx: usize) -> Result<(), DaxError> {
        let old_mapped = inner.slots[slot_idx].mapped_len;
        let old_key = inner.slots[slot_idx].key;

        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        ))]
        if old_mapped > 0 {
            let slot_ptr = (self.base_addr + slot_idx * self.config.slot_bytes) as *mut u8;
            // SAFETY: `[slot_ptr, slot_ptr + old_mapped)` is page-aligned inside our aperture and
            // caller verified `pin_count == 0` (or `Drop` owns exclusive access).
            unsafe {
                os::reset_to_prot_none(slot_ptr, old_mapped)?;
            }
        }
        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        let _ = old_mapped;

        if let Some(key) = old_key
            && inner.index.get(&key) == Some(&slot_idx)
        {
            inner.index.remove(&key);
        }

        let slot = &mut inner.slots[slot_idx];
        slot.key = None;
        slot.file = None;
        slot.valid_len = 0;
        slot.mapped_len = 0;
        slot.last_used_tick = 0;
        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        {
            slot.fallback_buf = None;
        }

        if old_key.is_some() {
            self.active_mappings.fetch_sub(1, Ordering::Relaxed);
            self.dax_evictions.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

impl Drop for DaxWindowManager {
    fn drop(&mut self) {
        let mut inner = lock_or_recover(&self.inner);
        for idx in 0..inner.slots.len() {
            if inner.slots[idx].key.is_some() {
                // Force-restore every active slot back to `PROT_NONE` on VM teardown.
                let _ = self.evict_slot_locked(&mut inner, idx);
            }
        }
        inner.files.clear();
        inner.index.clear();

        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        ))]
        match self.ownership {
            ApertureOwnership::Owned => {
                // SAFETY: `self.base_addr` was allocated by `os::reserve_aperture` and `&mut self`
                // guarantees no `DaxPinGuard` or other reference remains live.
                unsafe {
                    os::release_aperture(self.base_addr as *mut u8, self.config.aperture_bytes);
                }
            }
            ApertureOwnership::Borrowed => {
                // All mapped slots were restored to `PROT_NONE`; leave Wasmtime's reservation intact.
            }
        }
        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        let ApertureOwnership::Fallback = self.ownership;
    }
}

// ---------------------------------------------------------------------------
// RAII Pinned Read-Only Slot Guard
// ---------------------------------------------------------------------------

/// RAII guard holding a read-only pin on a single DAX slot.
///
/// While alive, the slot cannot be evicted, remapped, or unregistered, making [`Self::as_slice`]
/// 100% sound across concurrent threads. Automatically releases the pin on [`Drop`].
pub struct DaxPinGuard<'a> {
    mgr: &'a DaxWindowManager,
    info: DaxMappingInfo,
    #[cfg(not(any(
        target_os = "macos",
        all(target_os = "linux", target_pointer_width = "64")
    )))]
    fallback_buf: Arc<[u8]>,
}

impl<'a> DaxPinGuard<'a> {
    /// Metadata describing the pinned slot mapping.
    #[inline]
    pub const fn info(&self) -> DaxMappingInfo {
        self.info
    }

    /// Slot index in `0..num_slots`.
    #[inline]
    pub const fn slot_idx(&self) -> usize {
        self.info.slot_idx
    }

    /// Byte offset inside the DAX aperture (`slot_idx * slot_bytes`).
    #[inline]
    pub const fn slot_offset(&self) -> usize {
        self.info.slot_offset
    }

    /// Guest linear-memory address (`aperture_guest_offset + slot_offset`).
    #[inline]
    pub const fn guest_addr(&self) -> u64 {
        self.info.guest_addr
    }

    /// Valid readable byte count (`<= slot_bytes`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.info.valid_len
    }

    /// Always `false` because empty mappings are rejected at map time.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.info.valid_len == 0
    }

    /// Raw read-only pointer to the start of the mapped bytes.
    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.as_slice().as_ptr()
    }

    /// Safe read-only byte slice into the pinned DAX slot.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        ))]
        {
            let ptr = (self.mgr.base_addr + self.info.slot_offset) as *const u8;
            // SAFETY: The slot is mapped `PROT_READ` for at least `self.info.valid_len` bytes,
            // pinned (`pin_count > 0`) for `'a`, and borrowed from `self.mgr` for `'a`.
            unsafe { core::slice::from_raw_parts(ptr, self.info.valid_len) }
        }
        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        {
            &self.fallback_buf[..self.info.valid_len]
        }
    }
}

impl Drop for DaxPinGuard<'_> {
    fn drop(&mut self) {
        let mut inner = lock_or_recover(&self.mgr.inner);
        if let Some(slot) = inner.slots.get_mut(self.info.slot_idx)
            && slot.pin_count > 0
        {
            slot.pin_count -= 1;
            if slot.pin_count == 0 {
                self.mgr.pinned_slots.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shared Read-Only File Handle & Composable DAX Window (`DaxAperture` / `DaxRoWindow`)
// ---------------------------------------------------------------------------

/// Alias for [`DaxWindowManager`] representing a VM's or host's virtual DAX aperture.
pub type DaxAperture = DaxWindowManager;

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DaxFileKey {
    dev: u64,
    ino: u64,
    len: u64,
}

#[cfg(not(unix))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DaxFileKey {
    path: std::path::PathBuf,
    len: u64,
}

fn shared_file_registry() -> &'static Mutex<HashMap<DaxFileKey, Weak<DaxFileHandle>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<DaxFileKey, Weak<DaxFileHandle>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Deduplicated, immutable read-only host file handle shared across concurrent VMs.
///
/// Opening the same read-only `.erofs` image from multiple concurrent VMs via
/// [`DaxFileHandle::open_shared`] (or [`DaxFileHandle::from_file`] on Unix) returns the exact
/// same `Arc<DaxFileHandle>` (and underlying `Arc<File>`), ensuring every VM maps the single
/// shared host OS page-cache copy with zero duplicate file descriptors or buffers.
pub struct DaxFileHandle {
    file: Arc<File>,
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl DaxFileHandle {
    /// Open `path` strictly read-only (`File::open`) and deduplicate against already-open
    /// live [`DaxFileHandle`] instances referring to the same host file.
    pub fn open_shared(path: impl AsRef<Path>) -> Result<Arc<Self>, DaxError> {
        let path = path.as_ref();
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(DaxError::NotARegularFile);
        }
        let len = meta.len();

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let dev = meta.dev();
            let ino = meta.ino();
            let key = DaxFileKey { dev, ino, len };
            let mut reg = lock_or_recover(shared_file_registry());
            if let Some(existing) = reg.get(&key).and_then(Weak::upgrade) {
                return Ok(existing);
            }
            if reg.len() > 256 {
                reg.retain(|_, w| w.strong_count() > 0);
            }
            let handle = Arc::new(Self {
                file: Arc::new(file),
                len,
                dev,
                ino,
            });
            reg.insert(key, Arc::downgrade(&handle));
            Ok(handle)
        }

        #[cfg(not(unix))]
        {
            let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            let key = DaxFileKey {
                path: canonical,
                len,
            };
            let mut reg = lock_or_recover(shared_file_registry());
            if let Some(existing) = reg.get(&key).and_then(Weak::upgrade) {
                return Ok(existing);
            }
            if reg.len() > 256 {
                reg.retain(|_, w| w.strong_count() > 0);
            }
            let handle = Arc::new(Self {
                file: Arc::new(file),
                len,
            });
            reg.insert(key, Arc::downgrade(&handle));
            Ok(handle)
        }
    }

    /// Wrap an already-opened read-only regular [`File`], deduplicating by `(dev, ino, len)`
    /// on Unix so concurrent VMs opening the same inode converge on a single [`DaxFileHandle`].
    pub fn from_file(file: Arc<File>) -> Result<Arc<Self>, DaxError> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(DaxError::NotARegularFile);
        }
        let len = meta.len();

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let dev = meta.dev();
            let ino = meta.ino();
            let key = DaxFileKey { dev, ino, len };
            let mut reg = lock_or_recover(shared_file_registry());
            if let Some(existing) = reg.get(&key).and_then(Weak::upgrade) {
                return Ok(existing);
            }
            if reg.len() > 256 {
                reg.retain(|_, w| w.strong_count() > 0);
            }
            let handle = Arc::new(Self {
                file,
                len,
                dev,
                ino,
            });
            reg.insert(key, Arc::downgrade(&handle));
            Ok(handle)
        }

        #[cfg(not(unix))]
        {
            Ok(Arc::new(Self { file, len }))
        }
    }

    /// Underlying shared read-only host [`File`].
    #[inline]
    pub fn file(&self) -> &Arc<File> {
        &self.file
    }

    /// File length in bytes observed when the handle was registered.
    #[inline]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Returns `true` if the backing file is zero bytes long.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Host inode identity `(dev, ino)` on Unix, or `(len, 0)` on non-Unix platforms.
    #[inline]
    pub const fn identity(&self) -> (u64, u64) {
        #[cfg(unix)]
        {
            (self.dev, self.ino)
        }
        #[cfg(not(unix))]
        {
            (self.len, 0)
        }
    }
}

/// Read-only metadata snapshot describing a live [`DaxRoWindow`] bound to a [`DaxAperture`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaxWindowInfo {
    /// Registered file identifier inside the bound [`DaxAperture`].
    pub file_id: DaxFileId,
    /// Backing read-only image length in bytes.
    pub file_len: u64,
    /// Guest linear-memory base address of aperture offset `0`.
    pub guest_base: u64,
    /// Total virtual aperture size in bytes.
    pub aperture_bytes: usize,
    /// Fixed LRU slot granularity in bytes.
    pub slot_bytes: usize,
    /// Total number of slots in the bound aperture.
    pub num_slots: usize,
    /// `true` when zero-copy hardware-enforced `PROT_READ` `mmap` DAX is active.
    pub zero_copy_active: bool,
    /// Host OS virtual memory page size in bytes.
    pub os_page_size: usize,
    /// Host virtual base address of the aperture (`None` on non-zero-copy fallback platforms).
    pub host_base_addr: Option<usize>,
}

/// Composable read-only Direct-Access (`DAX`) window binding a shared [`DaxFileHandle`] into a
/// [`DaxAperture`].
///
/// Serves arbitrary unaligned/cross-slot reads directly from pinned `PROT_READ` `MAP_SHARED`
/// slots (zero `pread` syscalls and zero per-VM buffer duplication on macOS/Linux) and
/// automatically unregisters its [`DaxFileId`] on [`Drop`].
pub struct DaxRoWindow {
    aperture: Arc<DaxAperture>,
    handle: Arc<DaxFileHandle>,
    file_id: DaxFileId,
}

impl DaxRoWindow {
    /// Open `path` via [`DaxFileHandle::open_shared`] and bind it into `aperture`.
    pub fn open(aperture: Arc<DaxAperture>, path: impl AsRef<Path>) -> Result<Self, DaxError> {
        let handle = DaxFileHandle::open_shared(path)?;
        Self::attach(aperture, handle)
    }

    /// Bind an existing shared [`DaxFileHandle`] into `aperture`.
    pub fn attach(
        aperture: Arc<DaxAperture>,
        handle: Arc<DaxFileHandle>,
    ) -> Result<Self, DaxError> {
        let file_id = aperture.register_file(Arc::clone(handle.file()))?;
        Ok(Self {
            aperture,
            handle,
            file_id,
        })
    }

    /// Registered [`DaxFileId`] inside the bound [`DaxAperture`].
    #[inline]
    pub const fn file_id(&self) -> DaxFileId {
        self.file_id
    }

    /// Total byte length of the backing read-only image.
    #[inline]
    pub fn len(&self) -> u64 {
        self.handle.len()
    }

    /// Returns `true` if the backing file is zero bytes long.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.handle.is_empty()
    }

    /// Shared underlying [`DaxFileHandle`].
    #[inline]
    pub fn handle(&self) -> &Arc<DaxFileHandle> {
        &self.handle
    }

    /// Bound [`DaxAperture`].
    #[inline]
    pub fn aperture(&self) -> &Arc<DaxAperture> {
        &self.aperture
    }

    /// Snapshot of window geometry and guest/host mapping metadata.
    #[inline]
    pub fn window_info(&self) -> DaxWindowInfo {
        let cfg = self.aperture.config();
        DaxWindowInfo {
            file_id: self.file_id,
            file_len: self.handle.len(),
            guest_base: self.aperture.guest_base(),
            aperture_bytes: cfg.aperture_bytes,
            slot_bytes: cfg.slot_bytes,
            num_slots: cfg.num_slots(),
            zero_copy_active: self.aperture.is_zero_copy(),
            os_page_size: os_page_size(),
            host_base_addr: self.aperture.host_base_ptr().map(|p| p as usize),
        }
    }

    /// Telemetry snapshot from the underlying [`DaxAperture`].
    #[inline]
    pub fn stats(&self) -> DaxStatsSnapshot {
        self.aperture.stats()
    }

    /// Map and pin an OS-page-aligned range `[file_off, file_off + len)` directly in a DAX slot
    /// for zero-copy read-only slice access.
    #[inline]
    pub fn map_and_pin_slot(
        &self,
        file_off: u64,
        len: usize,
    ) -> Result<DaxPinGuard<'_>, DaxError> {
        self.aperture.map_and_pin(self.file_id, file_off, len)
    }

    /// Read arbitrary `[off, off + dst.len())` bytes directly from pinned `PROT_READ` DAX slots
    /// without issuing `pread` syscalls or allocating per-VM scratch buffers.
    pub fn read_at(&self, off: u64, dst: &mut [u8]) -> Result<(), DaxError> {
        let file_len = self.handle.len();
        let len = dst.len();
        let end = off.checked_add(len as u64).ok_or(DaxError::OutOfBounds {
            offset: off,
            len: len as u64,
            limit: file_len,
        })?;
        if end > file_len {
            return Err(DaxError::OutOfBounds {
                offset: off,
                len: len as u64,
                limit: file_len,
            });
        }
        if len == 0 {
            return Ok(());
        }

        let slot_bytes = self.aperture.config().slot_bytes as u64;
        let mut cur_off = off;
        let mut copied = 0usize;
        while copied < len {
            let slot_base = (cur_off / slot_bytes) * slot_bytes;
            let in_slot = (cur_off - slot_base) as usize;
            let map_len = (file_len - slot_base).min(slot_bytes) as usize;
            let take = (map_len - in_slot).min(len - copied);
            let pin = self.aperture.map_and_pin(self.file_id, slot_base, map_len)?;
            dst[copied..copied + take].copy_from_slice(&pin.as_slice()[in_slot..in_slot + take]);
            cur_off += take as u64;
            copied += take;
        }
        Ok(())
    }

    /// Stream `[off, off + len)` directly from pinned `PROT_READ` DAX slot slices into `sink`
    /// with zero intermediate host buffer copies.
    pub fn read_streaming(
        &self,
        off: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]),
    ) -> Result<(), DaxError> {
        let file_len = self.handle.len();
        let end = off.checked_add(len as u64).ok_or(DaxError::OutOfBounds {
            offset: off,
            len: len as u64,
            limit: file_len,
        })?;
        if end > file_len {
            return Err(DaxError::OutOfBounds {
                offset: off,
                len: len as u64,
                limit: file_len,
            });
        }
        if len == 0 {
            return Ok(());
        }

        let slot_bytes = self.aperture.config().slot_bytes as u64;
        let mut cur_off = off;
        let mut emitted = 0usize;
        while emitted < len {
            let slot_base = (cur_off / slot_bytes) * slot_bytes;
            let in_slot = (cur_off - slot_base) as usize;
            let map_len = (file_len - slot_base).min(slot_bytes) as usize;
            let take = (map_len - in_slot).min(len - emitted);
            let pin = self.aperture.map_and_pin(self.file_id, slot_base, map_len)?;
            sink(&pin.as_slice()[in_slot..in_slot + take]);
            cur_off += take as u64;
            emitted += take;
        }
        Ok(())
    }
}

impl Drop for DaxRoWindow {
    fn drop(&mut self) {
        let _ = self.aperture.unregister_file(self.file_id);
    }
}

// ---------------------------------------------------------------------------
// Cross-VM Immutable Read-Only Mapping Registry (`DaxRoSharedMap`)
// ---------------------------------------------------------------------------

/// Point-in-time telemetry snapshot for [`DaxRoSharedMap`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaxRoSharedMapStats {
    /// Total distinct host read-only mappings created by this registry (1 per unique RO file).
    pub host_mmaps_created: u64,
    /// Cumulative cross-VM cache hits that reused an existing `Arc<DaxRoSharedRegion>` with
    /// zero additional `mmap` syscalls or host RAM duplication.
    pub cache_hits: u64,
    /// Number of currently live shared read-only regions referenced by one or more VMs.
    pub active_entries: usize,
    /// Total bytes across all currently live shared read-only regions.
    pub active_mapped_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SharedRegionKey {
    id_hi: u64,
    id_lo: u64,
    len: u64,
}

impl SharedRegionKey {
    #[inline]
    fn from_handle(handle: &Arc<DaxFileHandle>) -> Self {
        #[cfg(unix)]
        {
            let (dev, ino) = handle.identity();
            Self {
                id_hi: dev,
                id_lo: ino,
                len: handle.len(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                id_hi: Arc::as_ptr(handle) as usize as u64,
                id_lo: 0,
                len: handle.len(),
            }
        }
    }
}

/// Immutable host-wide read-only mapping (`PROT_READ | MAP_SHARED` on macOS/Linux, shared
/// `Arc<[u8]>` fallback on non-Unix) shared across sibling VMs via [`DaxRoSharedMap`].
///
/// Dropping the last `Arc<DaxRoSharedRegion>` automatically `munmap`s the host mapping with
/// zero leaked descriptors or virtual address space.
pub struct DaxRoSharedRegion {
    handle: Arc<DaxFileHandle>,
    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", target_pointer_width = "64")
    ))]
    ptr: *const u8,
    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", target_pointer_width = "64")
    ))]
    len: usize,
    #[cfg(not(any(
        target_os = "macos",
        all(target_os = "linux", target_pointer_width = "64")
    )))]
    fallback_bytes: Arc<[u8]>,
}

// SAFETY: `DaxRoSharedRegion` holds an immutable `PROT_READ | MAP_SHARED` mapping (or immutable
// `Arc<[u8]>`) whose backing file descriptor is retained in `self.handle` until `Drop`.
unsafe impl Send for DaxRoSharedRegion {}
// SAFETY: Shared references only expose immutable read-only slices `&[u8]`.
unsafe impl Sync for DaxRoSharedRegion {}

impl DaxRoSharedRegion {
    fn map_handle(handle: Arc<DaxFileHandle>) -> Result<Self, DaxError> {
        let len_u64 = handle.len();
        let len = usize::try_from(len_u64).map_err(|_| DaxError::OutOfBounds {
            offset: 0,
            len: len_u64,
            limit: usize::MAX as u64,
        })?;

        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        ))]
        {
            let ptr = if len == 0 {
                core::ptr::NonNull::<u8>::dangling().as_ptr().cast_const()
            } else {
                os::map_ro_file_shared(handle.file(), len)?
            };
            Ok(Self { handle, ptr, len })
        }

        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        {
            let bytes = if len == 0 {
                Vec::new()
            } else {
                os::read_file_range_fallback(handle.file(), 0, len)?
            };
            Ok(Self {
                handle,
                fallback_bytes: Arc::from(bytes.into_boxed_slice()),
            })
        }
    }

    /// Underlying deduplicated [`DaxFileHandle`].
    #[inline]
    pub fn handle(&self) -> &Arc<DaxFileHandle> {
        &self.handle
    }

    /// Underlying shared read-only host [`File`].
    #[inline]
    pub fn file(&self) -> &Arc<File> {
        self.handle.file()
    }

    /// Byte length of the mapped immutable read-only image.
    #[inline]
    pub fn len(&self) -> usize {
        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        ))]
        {
            self.len
        }
        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        {
            self.fallback_bytes.len()
        }
    }

    /// Returns `true` when the mapped file is 0 bytes long.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` when backed by a true OS `PROT_READ | MAP_SHARED` host `mmap`.
    #[inline]
    pub const fn is_zero_copy_mmap(&self) -> bool {
        supports_zero_copy_dax()
    }

    /// Host virtual base pointer of the shared read-only mapping.
    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        ))]
        {
            self.ptr
        }
        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        {
            self.fallback_bytes.as_ptr()
        }
    }

    /// Read-only view of the entire shared immutable image.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        ))]
        {
            if self.len == 0 {
                &[]
            } else {
                // SAFETY: `self.ptr` is a valid `PROT_READ | MAP_SHARED` mapping of `self.len`
                // bytes whose lifetime is tied to `self`.
                unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
            }
        }
        #[cfg(not(any(
            target_os = "macos",
            all(target_os = "linux", target_pointer_width = "64")
        )))]
        {
            &self.fallback_bytes
        }
    }
}

#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", target_pointer_width = "64")
))]
impl Drop for DaxRoSharedRegion {
    fn drop(&mut self) {
        if self.len > 0 {
            // SAFETY: `self.ptr` was mapped by `os::map_ro_file_shared` and `Drop` runs only
            // when the final `Arc<DaxRoSharedRegion>` reference is released.
            unsafe {
                os::unmap_ro_file_shared(self.ptr, self.len);
            }
        }
    }
}

/// Cross-VM registry deduplicating immutable read-only `.so` / binary / EROFS host mappings so
/// multiple concurrent `WasmOsSandbox` / `VmForkPool` sibling VMs share ONE host physical `mmap`
/// copy (`Arc::ptr_eq` + zero duplicate host `mmap` syscalls).
pub struct DaxRoSharedMap {
    entries: Mutex<HashMap<SharedRegionKey, Weak<DaxRoSharedRegion>>>,
    host_mmaps_created: AtomicU64,
    cache_hits: AtomicU64,
}

impl Default for DaxRoSharedMap {
    fn default() -> Self {
        Self::new()
    }
}

impl DaxRoSharedMap {
    /// Construct an empty cross-VM read-only shared mapping registry.
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            host_mmaps_created: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
        }
    }

    /// Open `path` read-only via [`DaxFileHandle::open_shared`] and return the shared
    /// `Arc<DaxRoSharedRegion>`, creating at most ONE host `PROT_READ | MAP_SHARED` mapping per
    /// unique immutable file across all sibling VMs sharing this registry.
    pub fn get_or_map_path(&self, path: impl AsRef<Path>) -> Result<Arc<DaxRoSharedRegion>, DaxError> {
        let handle = DaxFileHandle::open_shared(path)?;
        self.get_or_map_handle(handle)
    }

    /// Return the shared `Arc<DaxRoSharedRegion>` for an already-opened [`DaxFileHandle`],
    /// reusing any live mapping (`Arc::ptr_eq`) without creating a duplicate host `mmap`.
    pub fn get_or_map_handle(
        &self,
        handle: Arc<DaxFileHandle>,
    ) -> Result<Arc<DaxRoSharedRegion>, DaxError> {
        let key = SharedRegionKey::from_handle(&handle);
        let mut entries = lock_or_recover(&self.entries);
        if let Some(existing) = entries.get(&key).and_then(Weak::upgrade) {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(existing);
        }
        if entries.len() > 256 {
            entries.retain(|_, w| w.strong_count() > 0);
        }
        let region = Arc::new(DaxRoSharedRegion::map_handle(handle)?);
        entries.insert(key, Arc::downgrade(&region));
        self.host_mmaps_created.fetch_add(1, Ordering::Relaxed);
        Ok(region)
    }

    /// Snapshot live telemetry for this cross-VM shared RO registry.
    pub fn stats(&self) -> DaxRoSharedMapStats {
        let mut entries = lock_or_recover(&self.entries);
        entries.retain(|_, w| w.strong_count() > 0);
        let mut active_entries = 0usize;
        let mut active_mapped_bytes = 0u64;
        for weak in entries.values() {
            if let Some(region) = weak.upgrade() {
                active_entries += 1;
                active_mapped_bytes = active_mapped_bytes.saturating_add(region.len() as u64);
            }
        }
        DaxRoSharedMapStats {
            host_mmaps_created: self.host_mmaps_created.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            active_entries,
            active_mapped_bytes,
        }
    }
}

/// Process-wide singleton [`DaxRoSharedMap`] shared by default across sibling `WasmOsSandbox`
/// and `VmForkPool` instances.
pub fn global_dax_ro_shared_map() -> Arc<DaxRoSharedMap> {
    static GLOBAL: OnceLock<Arc<DaxRoSharedMap>> = OnceLock::new();
    Arc::clone(GLOBAL.get_or_init(|| Arc::new(DaxRoSharedMap::new())))
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempFileGuard {
        path: PathBuf,
    }

    impl TempFileGuard {
        fn new(name: &str, bytes: &[u8]) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("nanocell_dax_ro_{pid}_{seq}_{name}.bin"));
            let mut f = File::create(&path).expect("create temp file");
            f.write_all(bytes).expect("write temp file");
            f.sync_all().expect("sync temp file");
            Self { path }
        }
    }

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn make_pattern(size: usize, seed: u8) -> Vec<u8> {
        let mut out = vec![0u8; size];
        for (i, b) in out.iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 8) as u8);
        }
        out
    }

    #[test]
    fn config_validation_and_presets() {
        let page = os_page_size();
        assert!(page >= 4096 && page.is_power_of_two());

        assert_eq!(DaxConfig::tiny_256().aperture_bytes, 16 * 1024 * 1024);
        assert_eq!(DaxConfig::tiny_256().slot_bytes, 64 * 1024);
        assert_eq!(DaxConfig::tiny_256().num_slots(), 256);
        assert_eq!(DaxConfig::for_memory_budget_mib(256), DaxConfig::tiny_256());
        assert_eq!(DaxConfig::for_memory_budget_mib(512), DaxConfig::tight_512());
        assert_eq!(DaxConfig::for_memory_budget_mib(1024), DaxConfig::standard());

        assert!(DaxConfig::new(256 * 1024, 64 * 1024).is_ok());
        // Non-power-of-two slot size rejected.
        assert!(matches!(
            DaxConfig::new(300 * 1024, 48 * 1024),
            Err(DaxError::InvalidConfig(_))
        ));
        // Slot smaller than OS page size rejected.
        assert!(matches!(
            DaxConfig::new(64 * 1024, page / 2),
            Err(DaxError::InvalidConfig(_))
        ));
        // Aperture not a multiple of slot size rejected.
        assert!(matches!(
            DaxConfig::new(96 * 1024, 64 * 1024),
            Err(DaxError::InvalidConfig(_))
        ));
    }

    #[test]
    fn alignment_oob_and_slot_bounds_rejected() {
        let page = os_page_size();
        let slot_bytes = page.max(64 * 1024);
        let cfg = DaxConfig::new(slot_bytes * 2, slot_bytes).unwrap();
        let mgr = DaxWindowManager::new_owned(cfg).unwrap();

        let data = make_pattern(slot_bytes * 2 + 1234, 0x11);
        let tf = TempFileGuard::new("bounds", &data);
        let fid = mgr.register_path(&tf.path).unwrap();
        assert_eq!(mgr.file_len(fid), Some(data.len() as u64));

        // Unaligned file_off rejected.
        assert!(matches!(
            mgr.map_or_get(fid, 512, 4096),
            Err(DaxError::UnalignedAddress { kind: "file_off", .. })
        ));
        // Zero length rejected.
        assert!(matches!(
            mgr.map_or_get(fid, 0, 0),
            Err(DaxError::OutOfBounds { .. })
        ));
        // Length exceeding slot_bytes rejected.
        assert!(matches!(
            mgr.map_or_get(fid, 0, slot_bytes + 1),
            Err(DaxError::OutOfBounds { .. })
        ));
        // file_off + len > file_len rejected.
        assert!(matches!(
            mgr.map_or_get(fid, (slot_bytes * 2) as u64, 1235),
            Err(DaxError::OutOfBounds { .. })
        ));
        // Exact tail length succeeds!
        let tail = mgr.map_and_pin(fid, (slot_bytes * 2) as u64, 1234).unwrap();
        assert_eq!(tail.as_slice(), &data[slot_bytes * 2..]);
        drop(tail);

        // Invalid slot index rejected.
        assert!(matches!(
            mgr.map_slot_at(2, fid, 0, 4096),
            Err(DaxError::InvalidSlot { slot: 2, num_slots: 2 })
        ));
        // Unknown file id rejected.
        assert!(matches!(
            mgr.map_or_get(999, 0, 4096),
            Err(DaxError::UnknownFile(999))
        ));
        // Host ABI returns negative Linux errnos.
        assert_eq!(mgr.handle_host_dax_map(99, fid, 0, 4096), ERRNO_EINVAL);
        assert_eq!(mgr.handle_host_dax_map(DAX_SLOT_AUTO, 999, 0, 4096), ERRNO_ENOENT);
        assert_eq!(
            mgr.handle_host_dax_map(DAX_SLOT_AUTO, fid, (slot_bytes * 2) as u64, 4096),
            ERRNO_ERANGE
        );
    }

    #[test]
    fn lru_eviction_pinning_and_telemetry_counters() {
        let slot_bytes = os_page_size().max(64 * 1024);
        let cfg = DaxConfig::new(slot_bytes * 2, slot_bytes).unwrap();
        let mgr = DaxWindowManager::new_owned(cfg).unwrap();

        let data = make_pattern(slot_bytes * 4, 0x33);
        let tf = TempFileGuard::new("lru", &data);
        let fid = mgr.register_path(&tf.path).unwrap();

        // Map chunk 0 (slot 0) and chunk 1 (slot 1): 2 misses.
        let g0 = mgr.map_and_pin(fid, 0, slot_bytes).unwrap();
        assert_eq!(g0.as_slice(), &data[..slot_bytes]);
        assert!(!g0.info().cache_hit);

        let g1 = mgr.map_and_pin(fid, slot_bytes as u64, slot_bytes).unwrap();
        assert_eq!(g1.as_slice(), &data[slot_bytes..slot_bytes * 2]);
        assert_ne!(g0.slot_idx(), g1.slot_idx());

        // While BOTH slots are pinned, mapping chunk 2 MUST fail with AllSlotsPinned!
        assert!(matches!(
            mgr.map_and_pin(fid, (slot_bytes * 2) as u64, slot_bytes),
            Err(DaxError::AllSlotsPinned)
        ));
        // Unregistering a file with pinned slots MUST fail with SlotPinned!
        assert!(matches!(
            mgr.unregister_file(fid),
            Err(DaxError::SlotPinned { .. })
        ));
        // Concurrent second pin on the SAME slot succeeds as a cache hit!
        let g0_dup = mgr.map_and_pin(fid, 0, slot_bytes).unwrap();
        assert!(g0_dup.info().cache_hit);
        assert_eq!(g0_dup.slot_idx(), g0.slot_idx());
        drop(g0_dup);

        // Drop g0 (keeping g1 pinned): g0's slot is now the only unpinned victim, even though g0
        // was touched more recently than g1!
        let g0_slot = g0.slot_idx();
        let g1_slot = g1.slot_idx();
        drop(g0);

        let g2 = mgr
            .map_and_pin(fid, (slot_bytes * 2) as u64, slot_bytes)
            .unwrap();
        assert_eq!(g2.slot_idx(), g0_slot, "must evict unpinned slot, never pinned g1");
        assert_eq!(g2.as_slice(), &data[slot_bytes * 2..slot_bytes * 3]);

        // Unpin both g1 and g2; touch g1 so g1 becomes MRU and g2 becomes LRU.
        drop(g1);
        drop(g2);
        let hit = mgr.map_or_get(fid, slot_bytes as u64, slot_bytes).unwrap();
        assert!(hit.cache_hit);
        assert_eq!(hit.slot_idx, g1_slot);

        // Mapping chunk 3 must evict LRU slot (`g0_slot`, which holds chunk 2), keeping g1_slot!
        let m3 = mgr.map_or_get(fid, (slot_bytes * 3) as u64, slot_bytes).unwrap();
        assert!(!m3.cache_hit);
        assert_eq!(m3.slot_idx, g0_slot);

        let st = mgr.stats();
        assert_eq!(st.dax_hits, 2);
        assert_eq!(st.dax_misses, 4);
        assert_eq!(st.dax_evictions, 2);
        assert_eq!(st.active_mappings, 2);
        assert_eq!(st.pinned_slots, 0);
        assert_eq!(st.hit_rate_permille(), 333);
        if supports_zero_copy_dax() {
            assert_eq!(st.bytes_saved_vs_copy, (6 * slot_bytes) as u64);
        } else {
            assert_eq!(st.bytes_saved_vs_copy, 0);
        }

        // Unregister cleanly evicts all remaining slots.
        assert_eq!(mgr.unregister_file(fid).unwrap(), 2);
        assert_eq!(mgr.stats().active_mappings, 0);
        assert_eq!(mgr.stats().dax_evictions, 4);
    }

    #[test]
    fn explicit_pin_unpin_evict_all_and_host_abi_roundtrip() {
        let slot_bytes = os_page_size().max(64 * 1024);
        let cfg = DaxConfig::new(slot_bytes * 3, slot_bytes).unwrap();
        let mgr = DaxWindowManager::new_owned(cfg).unwrap();

        let data = make_pattern(slot_bytes * 3, 0x91);
        let tf = TempFileGuard::new("host_abi", &data);
        let fid = mgr.register_path(&tf.path).unwrap();

        // Explicit slot 0 via host ABI + auto-LRU slot via DAX_SLOT_AUTO.
        let s0 = mgr.handle_host_dax_map(0, fid, 0, slot_bytes as u32);
        assert_eq!(s0, 0);
        let s_auto = mgr.handle_host_dax_map(
            DAX_SLOT_AUTO,
            fid,
            slot_bytes as u64,
            slot_bytes as u32,
        );
        assert_eq!(s_auto, 1);

        // Pin slot 0 explicitly: eviction via host ABI must return -EBUSY.
        assert_eq!(mgr.pin_slot(0).unwrap(), 1);
        assert_eq!(mgr.handle_host_dax_unmap(0), ERRNO_EBUSY);
        assert_eq!(mgr.evict_all_unpinned().unwrap(), (1, 1));
        assert_eq!(mgr.stats().active_mappings, 1);
        assert_eq!(mgr.stats().pinned_slots, 1);

        // Unpin slot 0: eviction succeeds via host ABI.
        assert_eq!(mgr.unpin_slot(0).unwrap(), 0);
        assert_eq!(mgr.handle_host_dax_unmap(0), 0);
        assert_eq!(mgr.stats().active_mappings, 0);
        assert_eq!(mgr.stats().pinned_slots, 0);
    }

    #[test]
    fn concurrent_readers_and_lru_churn_are_thread_safe() {
        let slot_bytes = os_page_size().max(64 * 1024);
        let cfg = DaxConfig::new(slot_bytes * 4, slot_bytes).unwrap();
        let mgr = Arc::new(DaxWindowManager::new_owned(cfg).unwrap());

        let num_chunks = 8usize;
        let data = Arc::new(make_pattern(slot_bytes * num_chunks, 0xC3));
        let tf = TempFileGuard::new("concurrent", &data);
        let fid = mgr.register_path(&tf.path).unwrap();

        let mut handles = Vec::new();
        for tid in 0..4usize {
            let mgr_c = Arc::clone(&mgr);
            let data_c = Arc::clone(&data);
            handles.push(std::thread::spawn(move || {
                for step in 0..32usize {
                    let chunk = (tid * 3 + step) % num_chunks;
                    let off = (chunk * slot_bytes) as u64;
                    match mgr_c.map_and_pin(fid, off, slot_bytes) {
                        Ok(guard) => {
                            let expected = &data_c[chunk * slot_bytes..(chunk + 1) * slot_bytes];
                            assert_eq!(guard.as_slice()[0], expected[0]);
                            assert_eq!(guard.as_slice()[slot_bytes - 1], expected[slot_bytes - 1]);
                            assert_eq!(guard.as_slice(), expected);
                        }
                        Err(DaxError::AllSlotsPinned) => {
                            // Legal when all 4 slots are momentarily pinned by sibling threads.
                            std::thread::yield_now();
                        }
                        Err(other) => panic!("unexpected concurrent DAX error: {other}"),
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("worker thread panicked");
        }
        assert_eq!(mgr.stats().pinned_slots, 0);
    }

    #[test]
    fn dax_file_handle_deduplicates_and_ro_window_reads_cross_slot_ranges() {
        let slot_bytes = os_page_size().max(64 * 1024);
        let data = make_pattern(slot_bytes * 2 + 3777, 0x6D);
        let tf = TempFileGuard::new("ro_window", &data);

        // Two independent opens of the same file converge on the exact same `Arc<DaxFileHandle>`.
        let h1 = DaxFileHandle::open_shared(&tf.path).unwrap();
        let h2 = DaxFileHandle::open_shared(&tf.path).unwrap();
        assert!(Arc::ptr_eq(&h1, &h2));
        assert!(Arc::ptr_eq(h1.file(), h2.file()));
        assert_eq!(h1.len(), data.len() as u64);

        let cfg = DaxConfig::new(slot_bytes * 2, slot_bytes).unwrap();
        let ap = Arc::new(DaxAperture::new_owned(cfg).unwrap());
        {
            let win = DaxRoWindow::attach(Arc::clone(&ap), Arc::clone(&h1)).unwrap();
            let info = win.window_info();
            assert_eq!(info.file_len, data.len() as u64);
            assert_eq!(info.slot_bytes, slot_bytes);
            assert_eq!(info.num_slots, 2);
            assert_eq!(info.zero_copy_active, supports_zero_copy_dax());

            // Unaligned cross-slot read spanning slot 0 -> slot 1 -> partial tail slot 2.
            let start = slot_bytes - 513;
            let len = slot_bytes + 513 + 3777;
            let mut out = vec![0u8; len];
            win.read_at(start as u64, &mut out).unwrap();
            assert_eq!(out, &data[start..start + len]);

            // Streaming read across the entire file matches byte-for-byte.
            let mut streamed = Vec::with_capacity(data.len());
            win.read_streaming(0, data.len(), &mut |chunk| {
                streamed.extend_from_slice(chunk);
            })
            .unwrap();
            assert_eq!(streamed, data);

            // Out-of-bounds read rejected cleanly.
            let mut oob = [0u8; 8];
            assert!(matches!(
                win.read_at(data.len() as u64 - 4, &mut oob),
                Err(DaxError::OutOfBounds { .. })
            ));
        }
        // Dropping `DaxRoWindow` automatically unregisters the file and evicts its slots.
        assert_eq!(ap.stats().active_mappings, 0);
        assert_eq!(ap.stats().pinned_slots, 0);
    }

    #[test]
    fn dax_ro_shared_map_deduplicates_host_mmaps_across_sibling_vms() {
        let slot_bytes = os_page_size().max(64 * 1024);
        let data = make_pattern(slot_bytes * 2, 0x3C);
        let tf = TempFileGuard::new("shared_ro_map", &data);

        let shared = Arc::new(DaxRoSharedMap::new());
        // Simulate 3 concurrent sibling VMs binding the exact same RO EROFS / .so file.
        let r1 = shared.get_or_map_path(&tf.path).unwrap();
        let r2 = shared.get_or_map_path(&tf.path).unwrap();
        let r3 = shared
            .get_or_map_handle(DaxFileHandle::open_shared(&tf.path).unwrap())
            .unwrap();

        assert!(Arc::ptr_eq(&r1, &r2));
        assert!(Arc::ptr_eq(&r2, &r3));
        assert!(Arc::ptr_eq(r1.handle(), r2.handle()));
        assert_eq!(r1.as_ptr(), r2.as_ptr());
        assert_eq!(r1.as_slice(), data.as_slice());

        let stats = shared.stats();
        assert_eq!(
            stats.host_mmaps_created, 1,
            "3 sibling VMs must create strictly 1 host mmap (zero duplicates)"
        );
        assert_eq!(stats.cache_hits, 2);
        assert_eq!(stats.active_entries, 1);
        assert_eq!(stats.active_mapped_bytes, data.len() as u64);

        // Dropping all sibling references cleanly releases the shared mapping (0 leaks).
        drop(r1);
        drop(r2);
        drop(r3);
        let after = shared.stats();
        assert_eq!(after.active_entries, 0);
        assert_eq!(after.active_mapped_bytes, 0);
    }

    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", target_pointer_width = "64")
    ))]
    mod unix_hardware_tests {
        use super::*;
        use std::fs::OpenOptions;
        use std::io::{Seek, SeekFrom};

        unsafe extern "C" {
            fn fork() -> i32;
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            fn _exit(status: i32) -> !;
        }

        /// Spawn an isolated child process performing `op` (which must only touch raw pointers /
        /// registers — async-signal-safe) and assert the OS kernel killed it via a hardware memory
        /// protection signal (`SIGSEGV` or `SIGBUS`).
        fn assert_hardware_trap(op: impl FnOnce()) {
            // SAFETY: Child executes only a volatile memory access + `_exit(0)`.
            let pid = unsafe { fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                op();
                // SAFETY: Async-signal-safe immediate termination if no trap occurred.
                unsafe { _exit(0) };
            }
            let mut status: i32 = 0;
            // SAFETY: Waiting on our direct child `pid`.
            let waited = unsafe { waitpid(pid, &mut status, 0) };
            assert_eq!(waited, pid, "waitpid failed");

            // POSIX `WIFSIGNALED(status)`: low 7 bits are signal number (non-zero and != 0x7f).
            let sig = status & 0x7f;
            assert!(
                sig != 0 && sig != 0x7f,
                "expected hardware trap signal (SIGSEGV/SIGBUS), child exited normally with status={status:#x}"
            );
            // SIGSEGV = 11 on both macOS and Linux; SIGBUS = 10 on macOS, 7 on Linux.
            #[cfg(target_os = "macos")]
            assert!(
                sig == 11 || sig == 10,
                "unexpected signal {sig} (expected SIGSEGV=11 or SIGBUS=10)"
            );
            #[cfg(target_os = "linux")]
            assert!(
                sig == 11 || sig == 7,
                "unexpected signal {sig} (expected SIGSEGV=11 or SIGBUS=7)"
            );
        }

        #[test]
        fn zero_copy_shared_across_two_vms_and_prot_read_enforced() {
            assert!(supports_zero_copy_dax());
            let slot_bytes = os_page_size().max(64 * 1024);
            let cfg = DaxConfig::new(slot_bytes * 4, slot_bytes).unwrap();

            let mut data = make_pattern(slot_bytes * 2, 0x5A);
            let sentinel_off = 128usize;
            data[sentinel_off..sentinel_off + 8].copy_from_slice(b"DAXZERO1");
            let tf = TempFileGuard::new("shared_two_vms", &data);

            // Simulate TWO independent VMs with completely separate virtual apertures.
            let vm_a = DaxWindowManager::new_owned(cfg).unwrap();
            let vm_b = DaxWindowManager::new_owned(cfg).unwrap();
            let fid_a = vm_a.register_path(&tf.path).unwrap();
            let fid_b = vm_b.register_path(&tf.path).unwrap();

            let pin_a = vm_a.map_and_pin(fid_a, 0, slot_bytes).unwrap();
            let pin_b = vm_b.map_and_pin(fid_b, 0, slot_bytes).unwrap();

            // Distinct virtual addresses across VM A and VM B.
            assert_ne!(pin_a.as_ptr(), pin_b.as_ptr());
            assert_eq!(&pin_a.as_slice()[sentinel_off..sentinel_off + 8], b"DAXZERO1");
            assert_eq!(&pin_b.as_slice()[sentinel_off..sentinel_off + 8], b"DAXZERO1");

            // Hardware `PROT_READ` enforcement: a guest write into VM A's DAX slot MUST trap!
            let ro_ptr = pin_a.as_ptr().cast_mut();
            assert_hardware_trap(|| {
                // SAFETY: Intentionally writing to a `PROT_READ` mapping inside a forked child
                // to prove hardware MMU write protection.
                unsafe {
                    core::ptr::write_volatile(ro_ptr.add(sentinel_off), 0xFF);
                }
            });

            // Verify host file was NOT corrupted by the trapped write attempt.
            assert_eq!(&pin_a.as_slice()[sentinel_off..sentinel_off + 8], b"DAXZERO1");

            // Zero-copy physical page-cache sharing proof:
            // Updating the underlying host file in-place (OS page cache) becomes immediately
            // visible in BOTH VM A and VM B with ZERO `pread` and ZERO `memcpy`!
            {
                let mut writer = OpenOptions::new().write(true).open(&tf.path).unwrap();
                writer.seek(SeekFrom::Start(sentinel_off as u64)).unwrap();
                writer.write_all(b"LIVEPAGE").unwrap();
                writer.flush().unwrap();
            }
            assert_eq!(&pin_a.as_slice()[sentinel_off..sentinel_off + 8], b"LIVEPAGE");
            assert_eq!(&pin_b.as_slice()[sentinel_off..sentinel_off + 8], b"LIVEPAGE");
        }

        #[test]
        fn lru_eviction_and_drop_restore_prot_none_on_borrowed_aperture() {
            let slot_bytes = os_page_size().max(64 * 1024);
            let aperture_bytes = slot_bytes * 2;
            let cfg = DaxConfig::new(aperture_bytes, slot_bytes).unwrap();

            // Allocate a host virtual reservation simulating a Wasmtime `SharedMemory` slice.
            let borrowed_base = os::reserve_aperture(aperture_bytes).unwrap();
            let guest_base = 0x1000_0000u64;

            let data = make_pattern(slot_bytes * 3, 0x77);
            let tf = TempFileGuard::new("evict_drop", &data);

            {
                // SAFETY: `borrowed_base` is page-aligned, exclusively reserved for this test, and
                // outlives `mgr`.
                let mgr = unsafe {
                    DaxWindowManager::attach_borrowed(borrowed_base, guest_base, cfg).unwrap()
                };
                let fid = mgr.register_path(&tf.path).unwrap();

                // Map chunk 0 into explicit slot 0 (readable).
                let info0 = mgr.map_slot_at(0, fid, 0, slot_bytes).unwrap();
                assert_eq!(info0.guest_addr, guest_base);
                let slot0_ptr = mgr.slot_host_ptr(0).unwrap();
                // SAFETY: Slot 0 is mapped `PROT_READ` and uncontended in this test.
                let first_byte = unsafe { core::ptr::read_volatile(slot0_ptr) };
                assert_eq!(first_byte, data[0]);

                // Evict slot 0 -> MUST restore `PROT_NONE` (read traps in forked child!).
                assert!(mgr.evict_slot(0).unwrap());
                assert_hardware_trap(|| {
                    // SAFETY: Reading evicted `PROT_NONE` slot inside forked child.
                    unsafe {
                        let _ = core::ptr::read_volatile(slot0_ptr);
                    }
                });

                // Map chunk 1 into slot 1, then drop `mgr` -> Drop MUST restore `PROT_NONE`!
                let info1 = mgr
                    .map_slot_at(1, fid, slot_bytes as u64, slot_bytes)
                    .unwrap();
                assert_eq!(info1.guest_addr, guest_base + slot_bytes as u64);
                let slot1_ptr = mgr.slot_host_ptr(1).unwrap();
                // SAFETY: Slot 1 is mapped `PROT_READ`.
                assert_eq!(unsafe { core::ptr::read_volatile(slot1_ptr) }, data[slot_bytes]);
            }

            // After `Drop` of `mgr`, the borrowed reservation still exists, and slot 1 MUST be
            // `PROT_NONE` (read traps!).
            let slot1_after_drop = unsafe { borrowed_base.add(slot_bytes) };
            assert_hardware_trap(|| {
                // SAFETY: Reading `PROT_NONE` slot after `DaxWindowManager::drop` inside child.
                unsafe {
                    let _ = core::ptr::read_volatile(slot1_after_drop);
                }
            });

            // Cleanly release the simulated Wasmtime reservation.
            // SAFETY: Owned solely by this test; `mgr` has been dropped.
            unsafe {
                os::release_aperture(borrowed_base, aperture_bytes);
            }
        }

        #[test]
        fn partial_tail_mapping_keeps_unused_slot_tail_prot_none() {
            let page = os_page_size();
            let slot_bytes = page * 4;
            let cfg = DaxConfig::new(slot_bytes, slot_bytes).unwrap();
            let mgr = DaxWindowManager::new_owned(cfg).unwrap();

            // File A fills the entire slot (4 pages); File B is only 100 bytes (< 1 page).
            let full_data = make_pattern(slot_bytes, 0xAA);
            let tiny_data = b"tiny-tail-file-content".to_vec();
            let tf_full = TempFileGuard::new("full_slot", &full_data);
            let tf_tiny = TempFileGuard::new("tiny_tail", &tiny_data);

            let fid_full = mgr.register_path(&tf_full.path).unwrap();
            let fid_tiny = mgr.register_path(&tf_tiny.path).unwrap();

            // First map the full 4-page file into slot 0.
            let p_full = mgr.map_and_pin(fid_full, 0, slot_bytes).unwrap();
            assert_eq!(p_full.as_slice()[page * 2], full_data[page * 2]);
            drop(p_full);

            // Now evict and replace slot 0 with the tiny 22-byte file (maps only 1 OS page).
            let p_tiny = mgr.map_and_pin(fid_tiny, 0, tiny_data.len()).unwrap();
            assert_eq!(p_tiny.as_slice(), tiny_data.as_slice());
            assert_eq!(p_tiny.info().mapped_len, page);

            // Page 2 of slot 0 MUST be `PROT_NONE` (no stale leakage from File A!).
            let stale_page_ptr = unsafe { mgr.slot_host_ptr(0).unwrap().add(page * 2) };
            assert_hardware_trap(|| {
                // SAFETY: Proving unused tail page beyond `mapped_len` was restored to `PROT_NONE`.
                unsafe {
                    let _ = core::ptr::read_volatile(stale_page_ptr);
                }
            });
        }
    }
}
