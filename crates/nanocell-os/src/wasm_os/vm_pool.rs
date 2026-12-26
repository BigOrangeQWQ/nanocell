// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! Pre-warmed `< 5 ms` Copy-on-Write (CoW) VM Fork Pool for `wasm-os`.
//!
//! Turns multi-tenant / multi-agent Linux micro-VM creation into an O(1), zero-lock-contention
//! standby checkout with **80%+ RSS reduction** across concurrent VMs:
//!
//! 1. **Shared Immutable Backing ([`SharedVmTemplate`])**:
//!    - ONE pre-compiled `.cwasm` kernel [`wasmtime::Module`] (`Arc`-shared inside Wasmtime).
//!    - ONE read-only EROFS rootfs [`ReadOnlyFileDisk`] (ONE `PROT_READ | MAP_SHARED`
//!      `ReadOnlyMmap` + ONE open FD shared across every pooled VM).
//!    - ONE sparse `.raw` CoW snapshot backing file descriptor ([`CowBackingImage`]), mapped
//!      into each VM's [`wasmtime::SharedMemory`] via `mmap(MAP_PRIVATE | MAP_FIXED)` on Unix
//!      with zero per-fork `open()`/`close()` syscalls and zero dirty-page copying.
//!    - Shared process-wide `GlobalJitModuleCache` & persistent disk JIT packfile via the
//!      shared [`wasmtime::Engine`].
//! 2. **Bounded Warm Standby Pool ([`VmForkPool`])**:
//!    - Generic over the VM instance type `T: PooledVm` so it unit-tests standalone with mock
//!      VMs and wires into `vm.rs` via a 10-line adapter.
//!    - Lock-free bounded MPMC ring buffer ([`LockFreeStandbyQueue`]) for zero-contention O(1)
//!      [`VmForkPool::checkout`] with microsecond latency telemetry (`checkout_latency_us`).
//!    - Background replenisher maintaining `min_warm..=max_warm` pre-restored instances,
//!      scaling up on bursts and backing off exponentially on transient spawn errors.
//!    - Strict multi-tenant isolation: checkouts are strictly one-way (mutated tenant VMs are
//!      never recycled back into the pool).
//!    - Idle memory reclamation (`madvise(MADV_FREE_REUSABLE)` on macOS, `madvise(MADV_DONTNEED)`
//!      on Linux/Unix) on unused snapshot holes and evicted/discarded standby VMs.
//!    - Template-key generation invalidation, idle TTL eviction, memory-pressure eviction, and
//!      graceful shutdown with zero leaked threads, mappings, or file descriptors.

use std::cell::UnsafeCell;
use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nanocell_engine::{NetworkPolicy, new_shared_vfs};
use nanocell_vfs::MemoryVfs;
use wasmtime::{Engine, Module, Result, SharedMemory, bail, format_err};

use crate::wasm_os::artifacts::ResolvedArtifacts;
use crate::wasm_os::cmd_bridge::PostCommandHook;
use crate::wasm_os::disk::{BlockDevice, ReadOnlyFileDisk};
use crate::wasm_os::jit::configure_disk_jit_cache;
use crate::wasm_os::mem_pressure::{
    MIB, MemProfile, MemoryPressureCoordinator, PressureLevel, STAGE_STANDBY_VMS, ShedderId,
};
use crate::wasm_os::snapshot::{SNAPSHOT_CHUNK_SIZE, VmSnapshot, cow_raw_path, write_cow_raw_image};
use crate::wasm_os::sync_util::{
    condvar_wait_timeout, lock_or_recover, read_or_recover, write_or_recover,
};
use crate::wasm_os::vcpu_pool::{
    VcpuJoinHandle, VcpuPoolConfig, VcpuPoolError, VcpuThreadPool, apply_background_compiler_qos,
};
use crate::wasm_os::vm::{VmBootParams, VmInstance, global_vcpu_pool};

/// Environment variable enabling opt-in process-wide pre-warmed CoW standby VM pooling
/// (`1` / `true` / `yes` / `on`) for [`crate::wasm_os::WasmOsSandbox`].
pub const ENV_VM_POOL: &str = "NANOCELL_OS_VM_POOL";

/// Returns `true` when `NANOCELL_OS_VM_POOL` is set to a truthy value (`1`/`true`/`yes`/`on`).
#[inline]
pub fn vm_pool_enabled_from_env() -> bool {
    std::env::var(ENV_VM_POOL).is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

#[inline]
fn atomic_saturating_sub(atom: &AtomicUsize, delta: usize) {
    let mut cur = atom.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(delta);
        match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

#[inline]
fn atomic_step_up_capped(atom: &AtomicUsize, cap: usize) {
    let mut cur = atom.load(Ordering::Acquire);
    loop {
        if cur >= cap {
            return;
        }
        match atom.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

#[inline]
fn atomic_step_down_floored(atom: &AtomicUsize, floor: usize) {
    let mut cur = atom.load(Ordering::Acquire);
    loop {
        if cur <= floor {
            return;
        }
        match atom.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

// ---------------------------------------------------------------------------
// OS Page-Size, CoW Overlay & Idle Memory Reclamation Helpers
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[inline]
fn host_page_size() -> io::Result<usize> {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is thread-safe and returns the constant OS page size.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(page as usize)
}

#[cfg(unix)]
#[inline]
fn align_range_inward(ptr: *mut u8, len: usize, page: usize) -> Option<(*mut libc::c_void, usize)> {
    if ptr.is_null() || len == 0 || page == 0 || !page.is_power_of_two() {
        return None;
    }
    let start_addr = ptr as usize;
    let end_addr = start_addr.checked_add(len)?;
    let mask = page - 1;
    let aligned_start = start_addr.checked_add(mask)? & !mask;
    let aligned_end = end_addr & !mask;
    if aligned_end <= aligned_start {
        return None;
    }
    Some((
        aligned_start as *mut libc::c_void,
        aligned_end - aligned_start,
    ))
}

/// Discard physical backing pages for an idle, unused, or evicted VM memory range via
/// `madvise` (`MADV_FREE_REUSABLE` -> `MADV_FREE` -> `MADV_DONTNEED` on macOS;
/// `MADV_DONTNEED` on Linux/other Unix).
///
/// # Safety
/// - `[ptr, ptr + len)` must be a valid mapped virtual memory range belonging to the current
///   process.
/// - **Destructive on dirty pages**: this call MAY zero anonymous pages or revert dirty
///   `MAP_PRIVATE` file-backed pages back to the backing file. Call ONLY on:
///   1. Known-free / unpopulated guest memory holes,
///   2. Evicted / shutting-down / pre-drop VM memory after all vCPU threads have stopped, or
///   3. Pre-overlay memory immediately before a fresh `MAP_PRIVATE | MAP_FIXED` remap.
pub(crate) unsafe fn advise_idle_discard(ptr: *mut u8, len: usize) -> io::Result<()> {
    #[cfg(unix)]
    {
        let page = host_page_size()?;
        let Some((aligned_ptr, aligned_len)) = align_range_inward(ptr, len, page) else {
            return Ok(());
        };

        #[cfg(target_os = "macos")]
        {
            // SAFETY: `aligned_ptr` is page-aligned and `[aligned_ptr, aligned_ptr + aligned_len)`
            // lies strictly inside the caller-validated `[ptr, ptr + len)` mapping.
            let rc = unsafe { libc::madvise(aligned_ptr, aligned_len, libc::MADV_FREE_REUSABLE) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINVAL) {
                let rc_free = unsafe { libc::madvise(aligned_ptr, aligned_len, libc::MADV_FREE) };
                if rc_free == 0 {
                    return Ok(());
                }
                let rc_dn =
                    unsafe { libc::madvise(aligned_ptr, aligned_len, libc::MADV_DONTNEED) };
                if rc_dn == 0 {
                    return Ok(());
                }
                return Err(io::Error::last_os_error());
            }
            Err(err)
        }

        #[cfg(not(target_os = "macos"))]
        {
            // SAFETY: `aligned_ptr` is page-aligned and lies strictly inside `[ptr, ptr + len)`.
            let rc = unsafe { libc::madvise(aligned_ptr, aligned_len, libc::MADV_DONTNEED) };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (ptr, len);
        Ok(())
    }
}

/// Non-destructive cold hint for a live warm standby VM sitting idle in the pool.
///
/// On Linux (5.4+), issues `madvise(MADV_COLD)` to demote inactive standby pages toward the
/// tail of the LRU without losing dirty kernel state. On platforms without a non-destructive
/// cold hint (including macOS), this is a safe no-op so live standby memory is never lost.
///
/// # Safety
/// - `[ptr, ptr + len)` must be a valid mapped virtual memory range belonging to the current
///   process.
pub(crate) unsafe fn advise_cold_live_memory(ptr: *mut u8, len: usize) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(page) = host_page_size()
            && let Some((aligned_ptr, aligned_len)) = align_range_inward(ptr, len, page)
        {
            // SAFETY: `MADV_COLD` is strictly non-destructive on Linux (demotes LRU priority).
            let _ = unsafe { libc::madvise(aligned_ptr, aligned_len, libc::MADV_COLD) };
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ptr, len);
    }
}

/// Reclaim physical pages across every unpopulated 64 KiB sparse zero hole of `snap` in
/// `[base_ptr, base_ptr + memory_bytes)` via [`advise_idle_discard`], leaving every populated
/// chunk in `snap.chunks` completely untouched.
///
/// Returns the total number of bytes advised.
///
/// # Safety
/// - `[base_ptr, base_ptr + memory_bytes)` must be a valid page-aligned VM linear memory
///   mapping matching `snap.memory_bytes`, with no concurrent vCPU mutations to the unpopulated
///   hole regions.
pub(crate) unsafe fn advise_reclaim_unused_holes(
    base_ptr: *mut u8,
    memory_bytes: usize,
    snap: &VmSnapshot,
) -> usize {
    if base_ptr.is_null()
        || memory_bytes == 0
        || memory_bytes != snap.memory_bytes
        || !memory_bytes.is_multiple_of(SNAPSHOT_CHUNK_SIZE)
    {
        return 0;
    }

    let total_chunks = memory_bytes / SNAPSHOT_CHUNK_SIZE;
    let mut populated = vec![false; total_chunks];
    for (idx, _) in &snap.chunks {
        if let Some(slot) = populated.get_mut(*idx as usize) {
            *slot = true;
        }
    }

    let mut advised_bytes = 0usize;
    let mut chunk_idx = 0usize;
    while chunk_idx < total_chunks {
        if populated[chunk_idx] {
            chunk_idx += 1;
            continue;
        }
        let run_start = chunk_idx;
        while chunk_idx < total_chunks && !populated[chunk_idx] {
            chunk_idx += 1;
        }
        let byte_off = run_start * SNAPSHOT_CHUNK_SIZE;
        let run_bytes = (chunk_idx - run_start) * SNAPSHOT_CHUNK_SIZE;
        // SAFETY: `byte_off + run_bytes <= memory_bytes` and covers only chunks absent from
        // `snap.chunks`.
        let hole_ptr = unsafe { base_ptr.add(byte_off) };
        if unsafe { advise_idle_discard(hole_ptr, run_bytes) }.is_ok() {
            advised_bytes += run_bytes;
        }
    }
    advised_bytes
}

/// Query `(resident_pages, total_pages)` for `[ptr, ptr + len)` via `libc::mincore` on Unix.
///
/// Useful for RSS telemetry and verifying CoW / `madvise` physical-page reclamation.
#[cfg(unix)]
pub(crate) fn query_resident_pages_for_range(ptr: *const u8, len: usize) -> io::Result<(usize, usize)> {
    let page = host_page_size()?;
    if ptr.is_null() || len == 0 {
        return Ok((0, 0));
    }
    let start_addr = ptr as usize;
    let end_addr = start_addr
        .checked_add(len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "address overflow"))?;
    let aligned_start = start_addr & !(page - 1);
    let aligned_end = end_addr
        .checked_add(page - 1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "alignment overflow"))?
        & !(page - 1);
    let aligned_len = aligned_end - aligned_start;
    let total_pages = aligned_len / page;
    if total_pages == 0 {
        return Ok((0, 0));
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    let mut vec = vec![0 as libc::c_char; total_pages];
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
    let mut vec = vec![0u8; total_pages];

    // SAFETY: `aligned_start` is page-aligned and `vec` has length `(aligned_len + page - 1) / page`.
    let rc = unsafe {
        libc::mincore(
            aligned_start as *mut libc::c_void,
            aligned_len,
            vec.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let resident = vec.iter().filter(|&&b| (b & 1) != 0).count();
    Ok((resident, total_pages))
}

// ---------------------------------------------------------------------------
// Shared Immutable Backing: CowBackingImage & SharedVmTemplate
// ---------------------------------------------------------------------------

/// Pinned read-only file descriptor to a sparse `.raw` guest-memory snapshot sidecar.
///
/// Sharing a single [`CowBackingImage`] across all pooled VMs eliminates per-fork `open()` /
/// `fstat()` / `close()` syscalls, pins the inode against concurrent snapshot rotation, and
/// guarantees the OS file descriptor closes cleanly when the owning [`SharedVmTemplate`] drops.
pub(crate) struct CowBackingImage {
    path: PathBuf,
    file: Arc<File>,
    memory_bytes: usize,
}

impl CowBackingImage {
    /// Open an existing sparse `.raw` CoW snapshot image and validate its size and alignment.
    pub(crate) fn open(path: impl Into<PathBuf>, expected_memory_bytes: usize) -> Result<Self> {
        let path = path.into();
        if expected_memory_bytes == 0
            || !expected_memory_bytes.is_multiple_of(SNAPSHOT_CHUNK_SIZE)
        {
            bail!(
                "CoW backing memory size {expected_memory_bytes} must be a non-zero multiple of 64 KiB"
            );
        }
        #[cfg(unix)]
        {
            let page = host_page_size()
                .map_err(|e| format_err!("failed to query host page size: {e}"))?;
            if !expected_memory_bytes.is_multiple_of(page) {
                bail!(
                    "CoW backing memory size {expected_memory_bytes} is not a multiple of host page size {page}"
                );
            }
        }
        let file = File::open(&path)
            .map_err(|e| format_err!("failed to open CoW snapshot image {}: {e}", path.display()))?;
        let meta_len = file.metadata()?.len();
        if meta_len != expected_memory_bytes as u64 {
            bail!(
                "CoW snapshot image {} size mismatch (file={meta_len}, expected={expected_memory_bytes})",
                path.display()
            );
        }
        Ok(Self {
            path,
            file: Arc::new(file),
            memory_bytes: expected_memory_bytes,
        })
    }

    /// Open the sparse `.raw` CoW sidecar under `cache_root` for `key`, materializing it
    /// atomically from `snap` if missing or stale in size.
    pub(crate) fn open_or_materialize(
        cache_root: &Path,
        key: &str,
        snap: &VmSnapshot,
    ) -> Result<Self> {
        let raw_path = cow_raw_path(cache_root, key);
        if let Ok(existing) = Self::open(&raw_path, snap.memory_bytes) {
            return Ok(existing);
        }
        write_cow_raw_image(&raw_path, snap)?;
        Self::open(raw_path, snap.memory_bytes)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn file(&self) -> &Arc<File> {
        &self.file
    }

    pub(crate) fn memory_bytes(&self) -> usize {
        self.memory_bytes
    }

    /// Overlay this sparse raw snapshot image onto `[dst_ptr, dst_ptr + memory_bytes)` via
    /// `mmap(MAP_PRIVATE | MAP_FIXED)` directly from the pinned FD (~0.05–0.15 ms, zero
    /// `open()`/`close()`, zero page copies).
    ///
    /// # Safety
    /// - `dst_ptr` must be the page-aligned base of an existing Wasm linear memory mapping of
    ///   at least `memory_bytes` bytes.
    /// - No other thread may concurrently access `[dst_ptr, dst_ptr + memory_bytes)`.
    #[cfg(unix)]
    pub(crate) unsafe fn map_into_memory(
        &self,
        dst_ptr: *mut u8,
        memory_bytes: usize,
    ) -> Result<()> {
        use std::os::unix::io::AsRawFd;

        if memory_bytes != self.memory_bytes {
            bail!(
                "CoW mmap length mismatch (requested={memory_bytes}, backing={})",
                self.memory_bytes
            );
        }
        let page = host_page_size()
            .map_err(|e| format_err!("failed to query host page size for CoW mmap: {e}"))?;
        if dst_ptr.is_null()
            || !(dst_ptr as usize).is_multiple_of(page)
            || memory_bytes == 0
            || !memory_bytes.is_multiple_of(page)
        {
            bail!(
                "CoW mmap requires non-null page-aligned target (ptr={dst_ptr:p}, len={memory_bytes}, page={page})"
            );
        }

        // SAFETY: Caller guarantees exclusive access to the existing valid mapping at `dst_ptr`
        // for `memory_bytes` bytes; `self.file` is a valid open read-only FD of exact length
        // `self.memory_bytes`.
        let mapped = unsafe {
            libc::mmap(
                dst_ptr as *mut libc::c_void,
                memory_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_FIXED,
                self.file.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED || mapped != dst_ptr as *mut libc::c_void {
            return Err(format_err!(
                "mmap(MAP_PRIVATE|MAP_FIXED) from pinned CoW FD failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    /// Overlay this sparse raw snapshot image onto a freshly allocated Wasmtime 52
    /// [`SharedMemory`] via `MAP_PRIVATE | MAP_FIXED`.
    ///
    /// # Safety
    /// - Must be called before any secondary vCPU thread is spawned or any Wasm code accesses
    ///   `mem`.
    #[cfg(unix)]
    pub(crate) unsafe fn map_into_shared_memory(&self, mem: &SharedMemory) -> Result<()> {
        let data = mem.data();
        let len = data.len();
        let dst_ptr = data.as_ptr().cast::<u8>().cast_mut();
        // SAFETY: Forwarded from caller's exclusive-access invariant on `mem`.
        unsafe { self.map_into_memory(dst_ptr, len) }
    }

    /// Cross-platform CoW overlay helper for `vm.rs::restore_snapshot_memory`: overlays this
    /// pinned `.raw` FD onto `mem` via `MAP_PRIVATE | MAP_FIXED` on Unix and returns `true` on
    /// hit, or returns `false` cleanly on non-Unix (Windows) so the caller falls back to
    /// chunked snapshot restore with zero `#[cfg]` boilerplate.
    ///
    /// # Safety
    /// - Must be called before any secondary vCPU thread is spawned or any Wasm code accesses
    ///   `mem`.
    pub(crate) unsafe fn try_map_into_shared_memory(&self, mem: &SharedMemory) -> bool {
        #[cfg(unix)]
        {
            // SAFETY: Forwarded from caller's exclusive-access invariant on `mem`.
            unsafe { self.map_into_shared_memory(mem) }.is_ok()
        }
        #[cfg(not(unix))]
        {
            let _ = mem;
            false
        }
    }
}

/// Immutable, share-everything backing bundle owned once per template key and shared across
/// all pooled VMs forked from it.
///
/// Sharing one `Arc<SharedVmTemplate>` across N concurrent micro-VMs guarantees:
/// - **1× `.cwasm` kernel `Module`** (executable native code pages shared via Wasmtime `Arc`).
/// - **1× `ReadOnlyMmap` EROFS rootfs** (`Arc<ReadOnlyFileDisk>`, 1 open FD + 1 `MAP_SHARED`).
/// - **1× sparse `.raw` CoW backing FD** (`Arc<CowBackingImage>`, 1 open FD, `MAP_PRIVATE` per VM).
/// - **1× shared `GlobalJitModuleCache`** (all VMs run on the same `wasmtime::Engine` with
///   disk JIT cache configured against `cache_root`).
pub(crate) struct SharedVmTemplate {
    template_key: String,
    engine: Engine,
    artifacts: ResolvedArtifacts,
    rootfs_disk: Option<Arc<ReadOnlyFileDisk>>,
    extra_ro_disks: Vec<Arc<dyn BlockDevice>>,
    snapshot: Arc<VmSnapshot>,
    cow_backing: Option<Arc<CowBackingImage>>,
    memory_mib: u32,
    cpus: u32,
    jit: bool,
    enable_network: bool,
    jit_cache_configured: bool,
    created_at: Instant,
}

/// Parameters for constructing a [`SharedVmTemplate`].
pub(crate) struct SharedVmTemplateParams<'a> {
    pub template_key: String,
    pub engine: Engine,
    pub artifacts: ResolvedArtifacts,
    pub snapshot: Arc<VmSnapshot>,
    pub cache_root: &'a Path,
    pub extra_ro_disks: Vec<Arc<dyn BlockDevice>>,
    pub memory_mib: u32,
    pub cpus: u32,
    pub jit: bool,
    pub enable_network: bool,
}

impl SharedVmTemplate {
    /// Construct a [`SharedVmTemplate`], configuring the shared disk/in-memory
    /// `GlobalJitModuleCache`, opening the EROFS rootfs ONCE into a shared [`ReadOnlyFileDisk`]
    /// (`ReadOnlyMmap`), and pinning ONE [`CowBackingImage`] FD for the sparse `.raw` sidecar.
    pub(crate) fn new(params: SharedVmTemplateParams<'_>) -> Result<Self> {
        if !Engine::same(&params.engine, params.artifacts.module.engine()) {
            bail!("SharedVmTemplate engine must match ResolvedArtifacts kernel module engine");
        }
        let expected_bytes = (params.memory_mib as usize)
            .checked_mul(1024 * 1024)
            .ok_or_else(|| format_err!("memory_mib overflow"))?;
        if params.snapshot.memory_bytes != expected_bytes {
            bail!(
                "SharedVmTemplate snapshot memory mismatch (snap={}, config={expected_bytes})",
                params.snapshot.memory_bytes
            );
        }
        if params.snapshot.cpus != params.cpus {
            bail!(
                "SharedVmTemplate snapshot CPU mismatch (snap={}, config={})",
                params.snapshot.cpus,
                params.cpus
            );
        }

        // Bind all VMs forked from this template to the same process-wide GlobalJitModuleCache
        // and persistent disk JIT packfile under `cache_root`.
        configure_disk_jit_cache(params.cache_root, &params.engine);

        // Open the read-only EROFS distro rootfs ONCE so every pooled VM shares one FD and one
        // `PROT_READ | MAP_SHARED` `ReadOnlyMmap`.
        let rootfs_disk = if let Some(ref distro_path) = params.artifacts.distro_file_path {
            let file = File::open(distro_path).map_err(|e| {
                format_err!("open shared EROFS rootfs {}: {e}", distro_path.display())
            })?;
            Some(Arc::new(ReadOnlyFileDisk::from_file(Arc::new(file))?))
        } else {
            None
        };

        // Pin ONE open FD to the sparse `.raw` CoW backing image (materializing lazily if
        // absent; best-effort so non-Unix or read-only caches still fall back to chunked restore).
        let cow_backing = CowBackingImage::open_or_materialize(
            params.cache_root,
            &params.template_key,
            &params.snapshot,
        )
        .ok()
        .map(Arc::new);

        Ok(Self {
            template_key: params.template_key,
            engine: params.engine,
            artifacts: params.artifacts,
            rootfs_disk,
            extra_ro_disks: params.extra_ro_disks,
            snapshot: params.snapshot,
            cow_backing,
            memory_mib: params.memory_mib,
            cpus: params.cpus,
            jit: params.jit,
            enable_network: params.enable_network,
            jit_cache_configured: true,
            created_at: Instant::now(),
        })
    }

    /// Construct a [`SharedVmTemplate`] directly from already-opened shared backing handles.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_backing(
        template_key: String,
        engine: Engine,
        artifacts: ResolvedArtifacts,
        rootfs_disk: Option<Arc<ReadOnlyFileDisk>>,
        extra_ro_disks: Vec<Arc<dyn BlockDevice>>,
        snapshot: Arc<VmSnapshot>,
        cow_backing: Option<Arc<CowBackingImage>>,
        memory_mib: u32,
        cpus: u32,
        jit: bool,
        enable_network: bool,
    ) -> Result<Self> {
        if !Engine::same(&engine, artifacts.module.engine()) {
            bail!("SharedVmTemplate engine must match ResolvedArtifacts kernel module engine");
        }
        Ok(Self {
            template_key,
            engine,
            artifacts,
            rootfs_disk,
            extra_ro_disks,
            snapshot,
            cow_backing,
            memory_mib,
            cpus,
            jit,
            enable_network,
            jit_cache_configured: false,
            created_at: Instant::now(),
        })
    }

    pub(crate) fn template_key(&self) -> &str {
        &self.template_key
    }

    pub(crate) fn engine(&self) -> &Engine {
        &self.engine
    }

    pub(crate) fn artifacts(&self) -> &ResolvedArtifacts {
        &self.artifacts
    }

    pub(crate) fn module(&self) -> &Module {
        &self.artifacts.module
    }

    pub(crate) fn rootfs_disk(&self) -> Option<&Arc<ReadOnlyFileDisk>> {
        self.rootfs_disk.as_ref()
    }

    pub(crate) fn snapshot(&self) -> &Arc<VmSnapshot> {
        &self.snapshot
    }

    pub(crate) fn cow_backing(&self) -> Option<&Arc<CowBackingImage>> {
        self.cow_backing.as_ref()
    }

    pub(crate) fn memory_mib(&self) -> u32 {
        self.memory_mib
    }

    pub(crate) fn memory_bytes(&self) -> usize {
        self.snapshot.memory_bytes
    }

    pub(crate) fn cpus(&self) -> u32 {
        self.cpus
    }

    pub(crate) fn jit(&self) -> bool {
        self.jit
    }

    pub(crate) fn enable_network(&self) -> bool {
        self.enable_network
    }

    pub(crate) fn jit_cache_configured(&self) -> bool {
        self.jit_cache_configured
    }

    pub(crate) fn created_at(&self) -> Instant {
        self.created_at
    }

    /// Return cloned `Arc<dyn BlockDevice>` handles sharing this template's single
    /// `ReadOnlyMmap` EROFS rootfs and extra read-only disks (zero extra FDs or mmaps).
    pub(crate) fn shared_disks(&self) -> Vec<Arc<dyn BlockDevice>> {
        let mut disks: Vec<Arc<dyn BlockDevice>> =
            Vec::with_capacity(self.extra_ro_disks.len() + usize::from(self.rootfs_disk.is_some()));
        if let Some(ref rootfs) = self.rootfs_disk {
            disks.push(Arc::clone(rootfs) as Arc<dyn BlockDevice>);
        }
        for extra in &self.extra_ro_disks {
            disks.push(Arc::clone(extra));
        }
        disks
    }

    /// Attempt to overlay this template's pinned sparse `.raw` CoW backing image onto `mem`
    /// via `MAP_PRIVATE | MAP_FIXED`. Returns `true` on zero-copy CoW hit, or `false` when
    /// the caller should fall back to chunked snapshot restore.
    ///
    /// # Safety
    /// - Caller must guarantee exclusive access to `mem` (no concurrent vCPUs or Wasm execution).
    pub(crate) unsafe fn map_cow_into_shared_memory(&self, mem: &SharedMemory) -> bool {
        self.cow_backing
            .as_ref()
            // SAFETY: Caller guarantees exclusive access to `mem`.
            .is_some_and(|cow| unsafe { cow.try_map_into_shared_memory(mem) })
    }
}

// ---------------------------------------------------------------------------
// Generic Poolable VM Contract & Configuration
// ---------------------------------------------------------------------------

/// Lifecycle contract implemented by pooled micro-VM instances (or mock VMs in unit tests).
pub(crate) trait PooledVm: Send + 'static {
    /// Returns `true` while this pre-warmed standby VM is alive and ready for instant checkout.
    fn is_ready(&self) -> bool;

    /// Stop worker threads and reclaim idle memory (e.g., via [`advise_idle_discard`]) when
    /// a standby VM is evicted, invalidated, or dropped during pool shutdown.
    fn shutdown(self);

    /// Optional non-destructive hint invoked right before placing a newly warmed VM into the
    /// standby queue (e.g., [`advise_cold_live_memory`] or [`advise_reclaim_unused_holes`]).
    fn on_park_idle(&self) {}

    /// Estimated private RSS bytes held by this standby VM for memory-pressure eviction.
    fn estimated_rss_bytes(&self) -> usize {
        0
    }
}

/// Factory creating fresh CoW-restored standby instances from a [`SharedVmTemplate`].
pub(crate) trait VmFactory<T: PooledVm>: Send + Sync + 'static {
    fn spawn_warm(&self, template: &Arc<SharedVmTemplate>) -> Result<T>;
}

impl<T, F> VmFactory<T> for F
where
    T: PooledVm,
    F: Fn(&Arc<SharedVmTemplate>) -> Result<T> + Send + Sync + 'static,
{
    fn spawn_warm(&self, template: &Arc<SharedVmTemplate>) -> Result<T> {
        (self)(template)
    }
}

/// Configuration for `VmForkPool`.
#[derive(Debug, Clone)]
pub struct VmPoolConfig {
    /// Minimum standby VMs maintained proactively by the background replenisher.
    pub min_warm: usize,
    /// Hard upper bound on standby VMs held in the pool (`max_warm >= min_warm`).
    pub max_warm: usize,
    /// Maximum time an unused standby VM stays in the pool before TTL eviction.
    pub idle_ttl: Duration,
    /// Soft/hard private RSS budget across all parked standby VMs (`0` = unlimited).
    pub max_standby_rss_bytes: usize,
    /// Periodic background maintenance interval for TTL and health sweeps.
    pub maintenance_interval: Duration,
    /// Base backoff after a background warm-spawn error.
    pub failure_backoff_base: Duration,
    /// Maximum backoff after repeated consecutive background warm-spawn errors.
    pub failure_backoff_max: Duration,
}

impl Default for VmPoolConfig {
    fn default() -> Self {
        Self {
            min_warm: 2,
            max_warm: 4,
            idle_ttl: Duration::from_secs(300),
            max_standby_rss_bytes: 256 << 20,
            maintenance_interval: Duration::from_secs(5),
            failure_backoff_base: Duration::from_millis(50),
            failure_backoff_max: Duration::from_secs(5),
        }
    }
}

impl VmPoolConfig {
    /// Derive a standby pool configuration sized for `coordinator`'s container/host memory tier.
    pub(crate) fn for_pressure(coordinator: &MemoryPressureCoordinator) -> Self {
        match coordinator.profile() {
            MemProfile::Tiny256 => Self {
                min_warm: 1,
                max_warm: 1,
                idle_ttl: Duration::from_secs(60),
                max_standby_rss_bytes: 48 << 20,
                ..Self::default()
            },
            MemProfile::Tight512 => Self {
                min_warm: 1,
                max_warm: 2,
                idle_ttl: Duration::from_secs(120),
                max_standby_rss_bytes: 96 << 20,
                ..Self::default()
            },
            MemProfile::Standard => Self::default(),
        }
    }

    fn validated(mut self) -> Self {
        if self.max_warm < self.min_warm {
            self.max_warm = self.min_warm;
        }
        if self.maintenance_interval.is_zero() {
            self.maintenance_interval = Duration::from_millis(10);
        }
        if self.failure_backoff_base.is_zero() {
            self.failure_backoff_base = Duration::from_millis(5);
        }
        if self.failure_backoff_max < self.failure_backoff_base {
            self.failure_backoff_max = self.failure_backoff_base;
        }
        self
    }
}

/// Origin of a checked-out VM returned by `VmForkPool::checkout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckoutOrigin {
    /// Popped in O(1) from the pre-warmed lock-free standby queue.
    WarmPoolHit,
    /// Standby queue was empty (burst > capacity or still warming); spawned on demand.
    ColdOnDemandFallback,
}

/// A VM checked out from [`VmForkPool`] along with exact latency and template metadata.
pub(crate) struct CheckedOutVm<T> {
    pub vm: T,
    pub template: Arc<SharedVmTemplate>,
    pub origin: CheckoutOrigin,
    pub checkout_latency_us: u64,
    pub standby_age_us: u64,
}

/// Point-in-time snapshot of `VmForkPool` operational and latency metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VmPoolMetricsSnapshot {
    pub pool_hits: u64,
    pub pool_misses: u64,
    pub warm_spawns_succeeded: u64,
    pub warm_spawns_failed: u64,
    pub evicted_ttl: u64,
    pub evicted_memory_pressure: u64,
    pub evicted_template_invalidation: u64,
    pub evicted_unhealthy: u64,
    pub evicted_shutdown: u64,
    pub refills_rejected_pressure: u64,
    pub current_warm: usize,
    pub current_standby_rss_bytes: usize,
    pub last_checkout_latency_us: u64,
    pub min_checkout_latency_us: u64,
    pub max_checkout_latency_us: u64,
    pub avg_checkout_latency_us: u64,
    pub template_generation: u64,
}

// ---------------------------------------------------------------------------
// Lock-Free Bounded MPMC Standby Ring Buffer (Vyukov)
// ---------------------------------------------------------------------------

#[repr(align(64))]
struct CachePadded<T>(T);

struct RingSlot<T> {
    sequence: AtomicUsize,
    value: UnsafeCell<MaybeUninit<T>>,
}

/// Bounded lock-free MPMC ring buffer providing O(1), zero-mutex-contention standby
/// checkouts under high concurrency.
struct LockFreeStandbyQueue<T> {
    slots: Box<[RingSlot<T>]>,
    mask: usize,
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
}

// SAFETY: Ownership of `T` is transferred exclusively across threads via acquire/release
// sequence transitions on each slot.
unsafe impl<T: Send> Send for LockFreeStandbyQueue<T> {}
unsafe impl<T: Send> Sync for LockFreeStandbyQueue<T> {}

impl<T> LockFreeStandbyQueue<T> {
    fn with_min_capacity(min_cap: usize) -> Self {
        // Vyukov MPMC requires a power-of-two capacity >= 2 so `pos + 1` never collides with
        // `pos + cap` on wrap-around.
        let cap = min_cap.max(2).next_power_of_two();
        let slots = (0..cap)
            .map(|i| RingSlot {
                sequence: AtomicUsize::new(i),
                value: UnsafeCell::new(MaybeUninit::uninit()),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            slots,
            mask: cap - 1,
            head: CachePadded(AtomicUsize::new(0)),
            tail: CachePadded(AtomicUsize::new(0)),
        }
    }

    fn try_push(&self, value: T) -> std::result::Result<(), T> {
        let mut pos = self.tail.0.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos) as isize;
            if diff == 0 {
                match self.tail.0.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: Exclusive producer ownership of `slot` for cycle `pos`.
                        unsafe {
                            (*slot.value.get()).write(value);
                        }
                        slot.sequence.store(pos.wrapping_add(1), Ordering::Release);
                        return Ok(());
                    }
                    Err(actual) => pos = actual,
                }
            } else if diff < 0 {
                return Err(value);
            } else {
                pos = self.tail.0.load(Ordering::Relaxed);
            }
        }
    }

    fn try_pop(&self) -> Option<T> {
        let mut pos = self.head.0.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos.wrapping_add(1)) as isize;
            if diff == 0 {
                match self.head.0.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: `seq == pos + 1` with Acquire synchronizes-with the
                        // producer's `write` + Release store; we have exclusive ownership.
                        let value = unsafe { (*slot.value.get()).assume_init_read() };
                        slot.sequence
                            .store(pos.wrapping_add(self.mask).wrapping_add(1), Ordering::Release);
                        return Some(value);
                    }
                    Err(actual) => pos = actual,
                }
            } else if diff < 0 {
                return None;
            } else {
                pos = self.head.0.load(Ordering::Relaxed);
            }
        }
    }
}

impl<T> Drop for LockFreeStandbyQueue<T> {
    fn drop(&mut self) {
        while self.try_pop().is_some() {}
    }
}

// ---------------------------------------------------------------------------
// Bounded Pre-Warmed CoW VM Fork Pool (`VmForkPool<T>`)
// ---------------------------------------------------------------------------

struct WarmEntry<T: PooledVm> {
    vm: T,
    template: Arc<SharedVmTemplate>,
    generation: u64,
    created_at: Instant,
    rss_bytes: usize,
}

#[derive(Default)]
struct PoolMetrics {
    pool_hits: AtomicU64,
    pool_misses: AtomicU64,
    warm_spawns_succeeded: AtomicU64,
    warm_spawns_failed: AtomicU64,
    evicted_ttl: AtomicU64,
    evicted_memory_pressure: AtomicU64,
    evicted_template_invalidation: AtomicU64,
    evicted_unhealthy: AtomicU64,
    evicted_shutdown: AtomicU64,
    refills_rejected_pressure: AtomicU64,
    last_checkout_latency_us: AtomicU64,
    min_checkout_latency_us: AtomicU64,
    max_checkout_latency_us: AtomicU64,
    total_checkout_latency_us: AtomicU64,
}

impl PoolMetrics {
    fn new() -> Self {
        Self {
            min_checkout_latency_us: AtomicU64::new(u64::MAX),
            ..Self::default()
        }
    }

    #[inline]
    fn record_checkout(&self, origin: CheckoutOrigin, latency_us: u64) {
        match origin {
            CheckoutOrigin::WarmPoolHit => {
                self.pool_hits.fetch_add(1, Ordering::Relaxed);
            }
            CheckoutOrigin::ColdOnDemandFallback => {
                self.pool_misses.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.last_checkout_latency_us
            .store(latency_us, Ordering::Relaxed);
        self.min_checkout_latency_us
            .fetch_min(latency_us, Ordering::Relaxed);
        self.max_checkout_latency_us
            .fetch_max(latency_us, Ordering::Relaxed);
        self.total_checkout_latency_us
            .fetch_add(latency_us, Ordering::Relaxed);
    }

    fn snapshot(
        &self,
        current_warm: usize,
        current_standby_rss_bytes: usize,
        template_generation: u64,
    ) -> VmPoolMetricsSnapshot {
        let pool_hits = self.pool_hits.load(Ordering::Relaxed);
        let pool_misses = self.pool_misses.load(Ordering::Relaxed);
        let total = pool_hits.saturating_add(pool_misses);
        let total_lat = self.total_checkout_latency_us.load(Ordering::Relaxed);
        let min_lat = if total == 0 {
            0
        } else {
            let raw = self.min_checkout_latency_us.load(Ordering::Relaxed);
            if raw == u64::MAX { 0 } else { raw }
        };
        VmPoolMetricsSnapshot {
            pool_hits,
            pool_misses,
            warm_spawns_succeeded: self.warm_spawns_succeeded.load(Ordering::Relaxed),
            warm_spawns_failed: self.warm_spawns_failed.load(Ordering::Relaxed),
            evicted_ttl: self.evicted_ttl.load(Ordering::Relaxed),
            evicted_memory_pressure: self.evicted_memory_pressure.load(Ordering::Relaxed),
            evicted_template_invalidation: self
                .evicted_template_invalidation
                .load(Ordering::Relaxed),
            evicted_unhealthy: self.evicted_unhealthy.load(Ordering::Relaxed),
            evicted_shutdown: self.evicted_shutdown.load(Ordering::Relaxed),
            refills_rejected_pressure: self.refills_rejected_pressure.load(Ordering::Relaxed),
            current_warm,
            current_standby_rss_bytes,
            last_checkout_latency_us: self.last_checkout_latency_us.load(Ordering::Relaxed),
            min_checkout_latency_us: min_lat,
            max_checkout_latency_us: self.max_checkout_latency_us.load(Ordering::Relaxed),
            avg_checkout_latency_us: total_lat.checked_div(total).unwrap_or(0),
            template_generation,
        }
    }
}

struct ActiveTemplateSlot {
    generation: u64,
    template: Option<Arc<SharedVmTemplate>>,
}

struct PoolInner<T: PooledVm> {
    config: VmPoolConfig,
    factory: Arc<dyn VmFactory<T>>,
    pressure: Arc<MemoryPressureCoordinator>,
    vcpu_pool: Arc<VcpuThreadPool>,
    owns_vcpu_pool: bool,
    queue: LockFreeStandbyQueue<WarmEntry<T>>,
    active: RwLock<ActiveTemplateSlot>,
    current_generation: AtomicU64,
    warm_count: AtomicUsize,
    desired_warm: AtomicUsize,
    standby_rss_bytes: AtomicUsize,
    last_vm_rss_bytes: AtomicUsize,
    shutdown: AtomicBool,
    // Dekker-synchronized wake signalling so `checkout()` takes ZERO locks while the
    // background replenisher is active and never loses a wakeup when it is parked.
    wake_requested: AtomicBool,
    replenisher_parked: AtomicBool,
    wake_mu: Mutex<()>,
    wake_cv: Condvar,
    // Optional notification for callers waiting on `wait_for_warm`.
    ready_mu: Mutex<()>,
    ready_cv: Condvar,
    metrics: PoolMetrics,
}

impl<T: PooledVm> PoolInner<T> {
    /// Zero-lock ~1 ns cached pressure check backed by [`MemoryPressureCoordinator::cached_level`].
    #[inline]
    fn check_pressure_cached(&self) -> PressureLevel {
        self.pressure.cached_level()
    }

    fn notify_replenisher(&self) {
        self.wake_requested.store(true, Ordering::SeqCst);
        if self.replenisher_parked.load(Ordering::SeqCst) {
            let _g = lock_or_recover(&self.wake_mu);
            self.wake_cv.notify_one();
        }
    }

    fn notify_replenisher_all(&self) {
        self.wake_requested.store(true, Ordering::SeqCst);
        let _g = lock_or_recover(&self.wake_mu);
        self.wake_cv.notify_all();
    }

    fn notify_ready_waiters(&self) {
        let _g = lock_or_recover(&self.ready_mu);
        self.ready_cv.notify_all();
    }

    #[inline]
    fn pop_accounted(&self) -> Option<WarmEntry<T>> {
        let entry = self.queue.try_pop()?;
        self.warm_count.fetch_sub(1, Ordering::AcqRel);
        if entry.rss_bytes > 0 {
            atomic_saturating_sub(&self.standby_rss_bytes, entry.rss_bytes);
        }
        Some(entry)
    }

    /// Push `entry` into the lock-free queue if within `max_warm`. On failure (full), returns
    /// the entry so the caller can shut it down outside any lock.
    #[inline]
    fn try_push_accounted(&self, entry: WarmEntry<T>) -> std::result::Result<(), WarmEntry<T>> {
        if self.config.max_warm == 0 {
            return Err(entry);
        }
        // Reserve a count slot below `max_warm` before enqueuing.
        let mut cur = self.warm_count.load(Ordering::Acquire);
        loop {
            if cur >= self.config.max_warm {
                return Err(entry);
            }
            match self.warm_count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }

        let rss = entry.rss_bytes;
        match self.queue.try_push(entry) {
            Ok(()) => {
                if rss > 0 {
                    self.standby_rss_bytes.fetch_add(rss, Ordering::AcqRel);
                }
                Ok(())
            }
            Err(returned) => {
                self.warm_count.fetch_sub(1, Ordering::AcqRel);
                Err(returned)
            }
        }
    }

    #[inline]
    fn can_fit_another_standby(&self) -> bool {
        let cap = self.config.max_warm;
        if cap == 0 {
            return false;
        }
        let target = match self.check_pressure_cached() {
            PressureLevel::Normal => self
                .desired_warm
                .load(Ordering::Acquire)
                .clamp(self.config.min_warm, cap),
            // Stage 1 (Soft): keep at most `min_warm`, never grow burst watermark.
            PressureLevel::Soft => self.config.min_warm.min(cap),
            // Stage 2/3 (Hard / Critical): reject background refill until pressure subsides.
            PressureLevel::Hard | PressureLevel::Critical => return false,
        };
        if self.warm_count.load(Ordering::Acquire) >= target {
            return false;
        }
        let budget = self.config.max_standby_rss_bytes;
        if budget == 0 {
            return true;
        }
        let cur_rss = self.standby_rss_bytes.load(Ordering::Acquire);
        let est_next = self.last_vm_rss_bytes.load(Ordering::Acquire);
        cur_rss.saturating_add(est_next) <= budget
    }

    /// Stage 1 shedding: shrink the standby pool down to `max_keep` (typically `min_warm`),
    /// returning `(evicted_count, reclaimed_rss_bytes)`.
    fn shrink_to_warm_limit(&self, max_keep: usize) -> (usize, usize) {
        let clamped_keep = max_keep.min(self.config.max_warm);
        self.desired_warm.store(clamped_keep, Ordering::Release);
        let mut evicted = 0usize;
        let mut reclaimed_bytes = 0usize;
        while self.warm_count.load(Ordering::Acquire) > clamped_keep {
            let Some(entry) = self.pop_accounted() else {
                break;
            };
            reclaimed_bytes = reclaimed_bytes.saturating_add(entry.rss_bytes);
            entry.vm.shutdown();
            drop(entry.template);
            self.metrics
                .evicted_memory_pressure
                .fetch_add(1, Ordering::Relaxed);
            evicted += 1;
        }
        (evicted, reclaimed_bytes)
    }

    /// Stage 2/3 shedding: drain all idle standby VMs (invoking [`PooledVm::shutdown`], which
    /// discards guest pages via `advise_idle_discard` / `madvise(MADV_DONTNEED)`), returning
    /// `(evicted_count, reclaimed_rss_bytes)`.
    fn evict_all_for_pressure(&self) -> (usize, usize) {
        self.desired_warm
            .store(self.config.min_warm, Ordering::Release);
        let mut evicted = 0usize;
        let mut reclaimed_bytes = 0usize;
        while let Some(entry) = self.pop_accounted() {
            reclaimed_bytes = reclaimed_bytes.saturating_add(entry.rss_bytes);
            entry.vm.shutdown();
            drop(entry.template);
            self.metrics
                .evicted_memory_pressure
                .fetch_add(1, Ordering::Relaxed);
            evicted += 1;
        }
        (evicted, reclaimed_bytes)
    }

    fn drain_all(&self, counter: &AtomicU64) -> usize {
        let mut drained = 0usize;
        while let Some(entry) = self.pop_accounted() {
            entry.vm.shutdown();
            drop(entry.template);
            counter.fetch_add(1, Ordering::Relaxed);
            drained += 1;
        }
        drained
    }

    fn sweep_maintenance(&self) -> usize {
        let count = self.warm_count.load(Ordering::Acquire);
        if count == 0 {
            return 0;
        }
        let active_gen = self.current_generation.load(Ordering::Acquire);
        let budget = self.config.max_standby_rss_bytes;
        let ttl = self.config.idle_ttl;
        let mut evicted = 0usize;
        let mut saw_ttl = false;

        for _ in 0..count {
            let Some(entry) = self.pop_accounted() else {
                break;
            };
            if self.shutdown.load(Ordering::Acquire) {
                entry.vm.shutdown();
                self.metrics
                    .evicted_shutdown
                    .fetch_add(1, Ordering::Relaxed);
                evicted += 1;
                continue;
            }
            if entry.generation != active_gen {
                entry.vm.shutdown();
                self.metrics
                    .evicted_template_invalidation
                    .fetch_add(1, Ordering::Relaxed);
                evicted += 1;
                continue;
            }
            if entry.created_at.elapsed() > ttl {
                entry.vm.shutdown();
                self.metrics.evicted_ttl.fetch_add(1, Ordering::Relaxed);
                evicted += 1;
                saw_ttl = true;
                continue;
            }
            if !entry.vm.is_ready() {
                entry.vm.shutdown();
                self.metrics
                    .evicted_unhealthy
                    .fetch_add(1, Ordering::Relaxed);
                evicted += 1;
                continue;
            }
            if budget > 0
                && self
                    .standby_rss_bytes
                    .load(Ordering::Acquire)
                    .saturating_add(entry.rss_bytes)
                    > budget
            {
                entry.vm.shutdown();
                self.metrics
                    .evicted_memory_pressure
                    .fetch_add(1, Ordering::Relaxed);
                evicted += 1;
                continue;
            }
            if let Err(returned) = self.try_push_accounted(entry) {
                returned.vm.shutdown();
                self.metrics
                    .evicted_memory_pressure
                    .fetch_add(1, Ordering::Relaxed);
                evicted += 1;
            }
        }

        // If entries sat idle long enough to expire by TTL, step burst watermark back toward
        // `min_warm`.
        if saw_ttl {
            atomic_step_down_floored(&self.desired_warm, self.config.min_warm);
        }
        evicted
    }

    fn evict_to_rss_budget(&self, target_standby_rss_bytes: usize) -> usize {
        // Step desired watermark back to `min_warm` under explicit memory pressure.
        self.desired_warm
            .store(self.config.min_warm, Ordering::Release);

        let mut evicted = 0usize;
        while self.standby_rss_bytes.load(Ordering::Acquire) > target_standby_rss_bytes {
            let Some(entry) = self.pop_accounted() else {
                break;
            };
            entry.vm.shutdown();
            self.metrics
                .evicted_memory_pressure
                .fetch_add(1, Ordering::Relaxed);
            evicted += 1;
        }
        // When caller explicitly requests `target == 0` even if mock/unaccounted VMs report
        // 0 RSS, drain all parked standby VMs cleanly.
        if target_standby_rss_bytes == 0 {
            evicted += self.drain_all(&self.metrics.evicted_memory_pressure);
        }
        evicted
    }
}

fn replenisher_loop<T: PooledVm>(inner: Arc<PoolInner<T>>) {
    let _ = apply_background_compiler_qos();
    let mut consecutive_failures: u32 = 0;
    let mut last_sweep = Instant::now();

    loop {
        if inner.shutdown.load(Ordering::Acquire) {
            break;
        }

        if last_sweep.elapsed() >= inner.config.maintenance_interval {
            let _ = inner.sweep_maintenance();
            last_sweep = Instant::now();
        }

        if inner.shutdown.load(Ordering::Acquire) {
            break;
        }

        // Poll cached/rate-limited host memory pressure and enforce Stage 1/2/3 standby policy.
        match inner.pressure.refresh_if_due() {
            PressureLevel::Normal => {}
            PressureLevel::Soft => {
                if inner.warm_count.load(Ordering::Acquire) > inner.config.min_warm {
                    let _ = inner.shrink_to_warm_limit(inner.config.min_warm);
                }
            }
            PressureLevel::Hard | PressureLevel::Critical => {
                if inner.warm_count.load(Ordering::Acquire) > 0 {
                    let _ = inner.evict_all_for_pressure();
                }
                if inner.config.min_warm > 0 {
                    inner
                        .metrics
                        .refills_rejected_pressure
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        if inner.can_fit_another_standby() {
            let snapshot_active = {
                let guard = read_or_recover(&inner.active);
                guard.template.clone().map(|t| (guard.generation, t))
            };

            if let Some((spawn_gen, template)) = snapshot_active {
                // Spawn strictly OUTSIDE all locks so checkout & template invalidation never block.
                match inner.factory.spawn_warm(&template) {
                    Ok(vm) => {
                        consecutive_failures = 0;
                        let rss = vm.estimated_rss_bytes();
                        if rss > 0 {
                            inner.last_vm_rss_bytes.store(rss, Ordering::Release);
                        }
                        let still_valid = !inner.shutdown.load(Ordering::Acquire)
                            && inner.current_generation.load(Ordering::Acquire) == spawn_gen
                            && vm.is_ready();

                        let budget = inner.config.max_standby_rss_bytes;
                        let fits_budget = budget == 0
                            || inner
                                .standby_rss_bytes
                                .load(Ordering::Acquire)
                                .saturating_add(rss)
                                <= budget;
                        let under_hard_pressure =
                            inner.check_pressure_cached() >= PressureLevel::Hard;

                        if !still_valid {
                            vm.shutdown();
                            if inner.shutdown.load(Ordering::Acquire) {
                                inner
                                    .metrics
                                    .evicted_shutdown
                                    .fetch_add(1, Ordering::Relaxed);
                            } else if inner.current_generation.load(Ordering::Acquire) != spawn_gen
                            {
                                inner
                                    .metrics
                                    .evicted_template_invalidation
                                    .fetch_add(1, Ordering::Relaxed);
                            } else {
                                inner
                                    .metrics
                                    .evicted_unhealthy
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }

                        if !fits_budget || under_hard_pressure {
                            vm.shutdown();
                            inner
                                .metrics
                                .evicted_memory_pressure
                                .fetch_add(1, Ordering::Relaxed);
                            if under_hard_pressure {
                                inner
                                    .metrics
                                    .refills_rejected_pressure
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        } else {
                            vm.on_park_idle();
                            let entry = WarmEntry {
                                vm,
                                template,
                                generation: spawn_gen,
                                created_at: Instant::now(),
                                rss_bytes: rss,
                            };
                            if let Err(returned) = inner.try_push_accounted(entry) {
                                returned.vm.shutdown();
                            } else {
                                inner
                                    .metrics
                                    .warm_spawns_succeeded
                                    .fetch_add(1, Ordering::Relaxed);
                                inner.notify_ready_waiters();
                                // Re-check immediately so we top up to `desired_warm` without sleeping.
                                continue;
                            }
                        }
                    }
                    Err(_) => {
                        inner
                            .metrics
                            .warm_spawns_failed
                            .fetch_add(1, Ordering::Relaxed);
                        consecutive_failures = consecutive_failures.saturating_add(1);
                    }
                }
            }
        }

        // Compute sleep duration: exponential backoff on spawn failure, otherwise maintenance period.
        let wait_dur = if consecutive_failures > 0 {
            let shift = (consecutive_failures - 1).min(16);
            let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
            inner
                .config
                .failure_backoff_base
                .saturating_mul(mult)
                .min(inner.config.failure_backoff_max)
        } else {
            inner.config.maintenance_interval
        };

        // Dekker handshake: mark parked BEFORE checking `wake_requested` / shutdown / work.
        let guard = lock_or_recover(&inner.wake_mu);
        inner.replenisher_parked.store(true, Ordering::SeqCst);
        let should_sleep = !inner.shutdown.load(Ordering::SeqCst)
            && !inner.wake_requested.swap(false, Ordering::SeqCst)
            && (consecutive_failures > 0 || !inner.can_fit_another_standby());
        if should_sleep {
            let (_guard, _) = condvar_wait_timeout(&inner.wake_cv, guard, wait_dur);
        }
        inner.replenisher_parked.store(false, Ordering::SeqCst);
    }
}

/// Derive a [`VcpuPoolConfig`] sized for `coordinator`'s detected container/host memory budget.
///
/// Tight-RAM containers (`<= 512 MiB` / [`MemProfile::Tiny256`] / [`MemProfile::Tight512`])
/// automatically cap OS worker thread stacks to `512 KiB` (`TIGHT_RAM_STACK_SIZE_BYTES`) and
/// bound idle worker count so pooled VMs avoid OS `pthread_create` and 8 MiB stack bloat.
pub(crate) fn vcpu_pool_config_for_pressure(
    coordinator: &MemoryPressureCoordinator,
) -> VcpuPoolConfig {
    let limit_bytes = coordinator.telemetry().last_limit_bytes;
    let budget_mib = (limit_bytes / MIB).min(u32::MAX as u64) as u32;
    match coordinator.profile() {
        MemProfile::Tiny256 | MemProfile::Tight512 => VcpuPoolConfig::tight_ram(budget_mib.max(1)),
        MemProfile::Standard => VcpuPoolConfig::standard(),
    }
}

/// Convenience alias for [`VmForkPool`].
pub(crate) type VmPool<T = VmInstance> = VmForkPool<T>;

/// Bounded, lock-free pre-warmed CoW VM fork pool.
///
/// Checkouts are O(1) and lock-free on warm pool hits, falling back transparently to on-demand
/// spawning during bursts exceeding `max_warm`. Background replenishment keeps
/// `min_warm..=max_warm` fresh CoW standbys ready while automatically enforcing template-key
/// invalidation, idle TTL, private RSS budgets, and live 4-stage [`MemoryPressureCoordinator`]
/// shedding with an integrated reusable [`VcpuThreadPool`].
pub(crate) struct VmForkPool<T: PooledVm = VmInstance> {
    inner: Arc<PoolInner<T>>,
    shedder_id: Mutex<Option<ShedderId>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl<T: PooledVm> VmForkPool<T> {
    /// Create a new [`VmForkPool`] backed by `template` with a default
    /// [`MemoryPressureCoordinator`] and pressure-sized [`VcpuThreadPool`].
    pub(crate) fn new<F: VmFactory<T>>(
        template: Arc<SharedVmTemplate>,
        config: VmPoolConfig,
        factory: F,
    ) -> Self {
        Self::with_pressure_coordinator(
            template,
            config,
            factory,
            MemoryPressureCoordinator::from_env(),
        )
    }

    /// Create a new [`VmForkPool`] wired to an explicit [`MemoryPressureCoordinator`] and a
    /// matching pressure-sized reusable [`VcpuThreadPool`].
    pub(crate) fn with_pressure_coordinator<F: VmFactory<T>>(
        template: Arc<SharedVmTemplate>,
        config: VmPoolConfig,
        factory: F,
        coordinator: Arc<MemoryPressureCoordinator>,
    ) -> Self {
        let vcpu_pool = Arc::new(VcpuThreadPool::new(vcpu_pool_config_for_pressure(
            &coordinator,
        )));
        Self::build(template, config, factory, coordinator, vcpu_pool, true)
    }

    /// Create a new [`VmForkPool`] wired to both an explicit [`MemoryPressureCoordinator`] and a
    /// caller-managed reusable [`VcpuThreadPool`].
    pub(crate) fn with_pressure_and_vcpu_pool<F: VmFactory<T>>(
        template: Arc<SharedVmTemplate>,
        config: VmPoolConfig,
        factory: F,
        coordinator: Arc<MemoryPressureCoordinator>,
        vcpu_pool: Arc<VcpuThreadPool>,
    ) -> Self {
        Self::build(template, config, factory, coordinator, vcpu_pool, false)
    }

    fn build<F: VmFactory<T>>(
        template: Arc<SharedVmTemplate>,
        config: VmPoolConfig,
        factory: F,
        coordinator: Arc<MemoryPressureCoordinator>,
        vcpu_pool: Arc<VcpuThreadPool>,
        owns_vcpu_pool: bool,
    ) -> Self {
        let config = config.validated();
        let queue_cap = config.max_warm.max(2);
        let initial_desired = config.min_warm;
        let inner = Arc::new(PoolInner {
            config,
            factory: Arc::new(factory),
            pressure: coordinator,
            vcpu_pool,
            owns_vcpu_pool,
            queue: LockFreeStandbyQueue::with_min_capacity(queue_cap),
            active: RwLock::new(ActiveTemplateSlot {
                generation: 1,
                template: Some(template),
            }),
            current_generation: AtomicU64::new(1),
            warm_count: AtomicUsize::new(0),
            desired_warm: AtomicUsize::new(initial_desired),
            standby_rss_bytes: AtomicUsize::new(0),
            last_vm_rss_bytes: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
            wake_requested: AtomicBool::new(true),
            replenisher_parked: AtomicBool::new(false),
            wake_mu: Mutex::new(()),
            wake_cv: Condvar::new(),
            ready_mu: Mutex::new(()),
            ready_cv: Condvar::new(),
            metrics: PoolMetrics::new(),
        });

        // Register a clean Weak-backed shedding callback so `MemoryPressureCoordinator` can shed
        // standby VMs across Stage 1 (Soft -> shrink to `min_warm`) and Stage 2/3 (Hard/Critical
        // -> drain all idle standbys & discard pages via `madvise`) with zero reference cycles.
        let weak_inner: Weak<PoolInner<T>> = Arc::downgrade(&inner);
        let shedder_id = inner.pressure.register_shedder_fn(
            STAGE_STANDBY_VMS,
            "vm_pool.standby_vms",
            move |_target_bytes| {
                let Some(pool) = weak_inner.upgrade() else {
                    return 0;
                };
                if pool.shutdown.load(Ordering::Acquire) {
                    return 0;
                }
                match pool.check_pressure_cached() {
                    PressureLevel::Normal => 0,
                    PressureLevel::Soft => pool.shrink_to_warm_limit(pool.config.min_warm).1,
                    PressureLevel::Hard | PressureLevel::Critical => {
                        pool.evict_all_for_pressure().1
                    }
                }
            },
        );

        let worker = if inner.config.max_warm > 0 {
            let inner_bg = Arc::clone(&inner);
            thread::Builder::new()
                .name("nanocell-vm-pool".into())
                .spawn(move || replenisher_loop(inner_bg))
                .ok()
        } else {
            None
        };

        Self {
            inner,
            shedder_id: Mutex::new(Some(shedder_id)),
            worker: Mutex::new(worker),
        }
    }

    /// Return the [`MemoryPressureCoordinator`] governing this pool.
    #[inline]
    pub(crate) fn pressure_coordinator(&self) -> &Arc<MemoryPressureCoordinator> {
        &self.inner.pressure
    }

    /// Zero-lock ~1 ns cached pressure check for this pool.
    #[inline]
    pub(crate) fn check_pressure(&self) -> PressureLevel {
        self.inner.check_pressure_cached()
    }

    /// Return the reusable [`VcpuThreadPool`] associated with this VM pool.
    #[inline]
    pub(crate) fn vcpu_pool(&self) -> &Arc<VcpuThreadPool> {
        &self.inner.vcpu_pool
    }

    /// Dispatch a vCPU worker task onto this pool's reusable [`VcpuThreadPool`] (`~14.7 µs`
    /// checkout, `512 KiB` stack on `<= 512 MiB` tight-RAM containers).
    pub(crate) fn spawn_vcpu<F, R>(
        &self,
        vcpu_index: usize,
        f: F,
    ) -> std::result::Result<VcpuJoinHandle<R>, VcpuPoolError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.inner.vcpu_pool.spawn_vcpu(vcpu_index, f)
    }

    /// Instant O(1) lock-free checkout of a fresh CoW micro-VM instance.
    ///
    /// - **Warm hit**: pops directly from the lock-free standby queue (0 mutex contention on
    ///   active replenisher, `< 5 ms` — typically `< 0.05 ms`!).
    /// - **Burst miss**: transparently spawns a fresh instance from the active
    ///   [`SharedVmTemplate`] and raises the adaptive warm watermark up toward `max_warm`
    ///   (suppressed automatically under host memory pressure).
    pub(crate) fn checkout(&self) -> Result<CheckedOutVm<T>> {
        let started = Instant::now();
        if self.inner.shutdown.load(Ordering::Acquire) {
            bail!("VM fork pool is shut down");
        }

        let pressure = self.inner.check_pressure_cached();
        if let Some(hit) = self.try_pop_valid_warm(started) {
            return Ok(hit);
        }

        // Pool miss (burst > max_warm or still cold): raise adaptive watermark toward max_warm
        // only while pressure is Normal, and suppress background refill under Hard/Critical.
        match pressure {
            PressureLevel::Normal => {
                let max_w = self.inner.config.max_warm;
                if max_w > self.inner.config.min_warm {
                    atomic_step_up_capped(&self.inner.desired_warm, max_w);
                }
                self.inner.notify_replenisher();
            }
            PressureLevel::Soft => {
                self.inner.notify_replenisher();
            }
            PressureLevel::Hard | PressureLevel::Critical => {
                self.inner
                    .metrics
                    .refills_rejected_pressure
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        let template = {
            let guard = read_or_recover(&self.inner.active);
            guard
                .template
                .clone()
                .ok_or_else(|| format_err!("VM fork pool has no active template"))?
        };
        if self.inner.shutdown.load(Ordering::Acquire) {
            bail!("VM fork pool is shut down");
        }

        let vm = self.inner.factory.spawn_warm(&template)?;
        let rss = vm.estimated_rss_bytes();
        if rss > 0 {
            self.inner.last_vm_rss_bytes.store(rss, Ordering::Release);
        }
        let latency_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        self.inner
            .metrics
            .record_checkout(CheckoutOrigin::ColdOnDemandFallback, latency_us);

        Ok(CheckedOutVm {
            vm,
            template,
            origin: CheckoutOrigin::ColdOnDemandFallback,
            checkout_latency_us: latency_us,
            standby_age_us: 0,
        })
    }

    /// Non-blocking warm-only checkout. Returns `None` immediately when no ready standby VM is
    /// queued (never spawns synchronously on the caller's thread).
    pub(crate) fn try_checkout_warm(&self) -> Option<CheckedOutVm<T>> {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return None;
        }
        self.try_pop_valid_warm(Instant::now())
    }

    fn try_pop_valid_warm(&self, started: Instant) -> Option<CheckedOutVm<T>> {
        let active_gen = self.inner.current_generation.load(Ordering::Acquire);
        let ttl = self.inner.config.idle_ttl;

        while let Some(entry) = self.inner.pop_accounted() {
            if entry.generation != active_gen {
                entry.vm.shutdown();
                self.inner
                    .metrics
                    .evicted_template_invalidation
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let age = entry.created_at.elapsed();
            if age > ttl {
                entry.vm.shutdown();
                self.inner
                    .metrics
                    .evicted_ttl
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if !entry.vm.is_ready() {
                entry.vm.shutdown();
                self.inner
                    .metrics
                    .evicted_unhealthy
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let pressure = self.inner.check_pressure_cached();
            if pressure < PressureLevel::Hard {
                let target = if pressure == PressureLevel::Soft {
                    self.inner.config.min_warm
                } else {
                    self.inner.desired_warm.load(Ordering::Acquire)
                };
                if self.inner.warm_count.load(Ordering::Acquire) < target {
                    self.inner.notify_replenisher();
                }
            } else {
                self.inner
                    .metrics
                    .refills_rejected_pressure
                    .fetch_add(1, Ordering::Relaxed);
            }

            let latency_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
            let standby_age_us = age.as_micros().min(u128::from(u64::MAX)) as u64;
            self.inner
                .metrics
                .record_checkout(CheckoutOrigin::WarmPoolHit, latency_us);

            return Some(CheckedOutVm {
                vm: entry.vm,
                template: entry.template,
                origin: CheckoutOrigin::WarmPoolHit,
                checkout_latency_us: latency_us,
                standby_age_us,
            });
        }
        None
    }

    /// Request background pre-warming up to `target` standbys (clamped to `min_warm..=max_warm`,
    /// or suppressed while host memory pressure is [`PressureLevel::Hard`]/[`PressureLevel::Critical`]).
    pub(crate) fn prewarm(&self, target: usize) {
        if self.inner.shutdown.load(Ordering::Acquire) || self.inner.config.max_warm == 0 {
            return;
        }
        let pressure = self.inner.check_pressure_cached();
        if pressure >= PressureLevel::Hard {
            self.inner
                .metrics
                .refills_rejected_pressure
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let cap = if pressure == PressureLevel::Soft {
            self.inner.config.min_warm
        } else {
            self.inner.config.max_warm
        };
        let clamped = target.clamp(self.inner.config.min_warm, cap);
        self.inner.desired_warm.store(clamped, Ordering::Release);
        self.inner.notify_replenisher();
    }

    /// Update the pool's active template if `template.template_key()` differs from the current
    /// template key.
    ///
    /// When the key changes, bumps the generation, immediately drains and shuts down all stale
    /// standby VMs (releasing old `SharedVmTemplate` references, `.raw` FDs, and `ReadOnlyMmap`
    /// handles), and wakes the replenisher to pre-warm the new template.
    ///
    /// Returns `(changed, evicted_count)`.
    pub(crate) fn update_template(&self, template: Arc<SharedVmTemplate>) -> (bool, usize) {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return (false, 0);
        }
        {
            let guard = read_or_recover(&self.inner.active);
            if guard
                .template
                .as_ref()
                .is_some_and(|cur| cur.template_key() == template.template_key())
            {
                return (false, 0);
            }
        }
        (true, self.replace_template(template))
    }

    /// Unconditionally replace the active template, bumping generation, evicting all stale
    /// standby VMs, and triggering background pre-warming for the new template.
    pub(crate) fn replace_template(&self, template: Arc<SharedVmTemplate>) -> usize {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return 0;
        }
        let old_template = {
            let mut guard = write_or_recover(&self.inner.active);
            let next_gen = guard.generation.saturating_add(1);
            guard.generation = next_gen;
            self.inner
                .current_generation
                .store(next_gen, Ordering::SeqCst);
            guard.template.replace(template)
        };
        // Drop previous template outside the write lock.
        drop(old_template);

        let evicted = self
            .inner
            .drain_all(&self.inner.metrics.evicted_template_invalidation);
        self.inner.notify_replenisher();
        evicted
    }

    /// Return the currently active [`SharedVmTemplate`], if the pool has not been shut down.
    pub(crate) fn active_template(&self) -> Option<Arc<SharedVmTemplate>> {
        read_or_recover(&self.inner.active).template.clone()
    }

    /// Return the currently active template key, if the pool has not been shut down.
    pub(crate) fn active_template_key(&self) -> Option<String> {
        read_or_recover(&self.inner.active)
            .template
            .as_ref()
            .map(|t| t.template_key().to_string())
    }

    /// Proactively evict expired, unhealthy, stale-generation, or over-budget standby VMs.
    pub(crate) fn evict_expired(&self) -> usize {
        self.inner.sweep_maintenance()
    }

    /// Immediately evict oldest standby VMs (reclaiming their memory via `PooledVm::shutdown`)
    /// until pooled standby RSS is at or below `target_standby_rss_bytes`.
    pub(crate) fn evict_for_memory_pressure(&self, target_standby_rss_bytes: usize) -> usize {
        self.inner.evict_to_rss_budget(target_standby_rss_bytes)
    }

    /// Wait up to `timeout` until at least `min_count` standby VMs are queued (or `max_warm`).
    pub(crate) fn wait_for_warm(&self, min_count: usize, timeout: Duration) -> bool {
        let goal = min_count.min(self.inner.config.max_warm);
        if goal == 0 || self.inner.warm_count.load(Ordering::Acquire) >= goal {
            return true;
        }
        let deadline = Instant::now() + timeout;
        let mut guard = lock_or_recover(&self.inner.ready_mu);
        while self.inner.warm_count.load(Ordering::Acquire) < goal
            && !self.inner.shutdown.load(Ordering::Acquire)
        {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next_guard, timed_out) =
                condvar_wait_timeout(&self.inner.ready_cv, guard, deadline - now);
            guard = next_guard;
            if timed_out {
                break;
            }
        }
        self.inner.warm_count.load(Ordering::Acquire) >= goal
    }

    /// Return a lock-free snapshot of pool hit/miss, eviction, RSS, and checkout latency metrics.
    pub(crate) fn metrics(&self) -> VmPoolMetricsSnapshot {
        self.inner.metrics.snapshot(
            self.inner.warm_count.load(Ordering::Acquire),
            self.inner.standby_rss_bytes.load(Ordering::Acquire),
            self.inner.current_generation.load(Ordering::Acquire),
        )
    }

    /// Gracefully stop the background replenisher, drain and shut down every standby VM, and
    /// release the active [`SharedVmTemplate`] (closing shared FDs and unmapping rootfs).
    ///
    /// Idempotent and automatically invoked on `Drop`.
    pub(crate) fn shutdown(&self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        self.inner
            .current_generation
            .fetch_add(1, Ordering::SeqCst);
        if let Some(id) = lock_or_recover(&self.shedder_id).take() {
            self.inner.pressure.unregister_shedder(id);
        }
        self.inner.notify_replenisher_all();
        self.inner.notify_ready_waiters();

        if let Some(handle) = lock_or_recover(&self.worker).take() {
            let _ = handle.join();
        }

        // Drain any standbys remaining after the background worker has joined.
        let _ = self.inner.drain_all(&self.inner.metrics.evicted_shutdown);

        // Shut down our privately owned reusable vCPU thread pool (never touch caller-shared pools).
        if self.inner.owns_vcpu_pool {
            self.inner.vcpu_pool.shutdown();
        }

        // Release active template reference so `.raw` CoW FD & `ReadOnlyMmap` close promptly.
        let old_template = {
            let mut guard = write_or_recover(&self.inner.active);
            guard.template.take()
        };
        drop(old_template);
    }
}

impl<T: PooledVm> Drop for VmForkPool<T> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Spawn a clean, VFS-independent, network-isolated CoW standby [`VmInstance`] from
/// `template` onto `vcpu_pool` for [`VmForkPool`].
///
/// Standby VMs boot via `kw_resume` + pinned [`CowBackingImage`] `MAP_PRIVATE | MAP_FIXED`
/// with an empty placeholder `MemoryVfs` and `allow_network = false`; when checked out by a
/// [`crate::wasm_os::WasmOsSandbox`], the session immediately binds its own live `SharedVfs`,
/// `NetworkPolicy`, and `cmd_bridge` hook with zero cross-tenant state sharing.
pub(crate) fn spawn_live_standby_vm(
    template: &Arc<SharedVmTemplate>,
    runtime_handle: tokio::runtime::Handle,
    vcpu_pool: Arc<VcpuThreadPool>,
) -> Result<VmInstance> {
    let placeholder_vfs = new_shared_vfs(Box::new(MemoryVfs::new()));
    let locked_down_net = Arc::new(NetworkPolicy {
        allow_network: false,
        ..NetworkPolicy::default()
    });
    let noop_hook: PostCommandHook = Arc::new(|| {});
    VmInstance::boot(VmBootParams {
        artifacts: template.artifacts().clone(),
        disks: template.shared_disks(),
        memory_mib: template.memory_mib(),
        cpus: template.cpus(),
        jit: template.jit(),
        enable_network_device: template.enable_network(),
        initial_network_policy: locked_down_net,
        initial_vfs: placeholder_vfs,
        runtime_handle,
        on_after_host_cmd: noop_hook,
        skip_ready_probe: true,
        restore_snapshot: Some(Arc::clone(template.snapshot())),
        cow_backing: template.cow_backing().cloned(),
        vcpu_pool: Some(vcpu_pool),
    })
}

impl VmForkPool<VmInstance> {
    /// Create a live [`VmForkPool`] backed by `template`, wired to
    /// [`MemoryPressureCoordinator::from_env`] and the shared process-wide
    /// [`global_vcpu_pool`].
    pub(crate) fn new_live(
        template: Arc<SharedVmTemplate>,
        config: VmPoolConfig,
        runtime_handle: tokio::runtime::Handle,
    ) -> Self {
        let coordinator = MemoryPressureCoordinator::from_env();
        let vcpu_pool = Arc::clone(global_vcpu_pool());
        let vcpu_for_factory = Arc::clone(&vcpu_pool);
        Self::with_pressure_and_vcpu_pool(
            template,
            config,
            move |tpl: &Arc<SharedVmTemplate>| {
                spawn_live_standby_vm(tpl, runtime_handle.clone(), Arc::clone(&vcpu_for_factory))
            },
            coordinator,
            vcpu_pool,
        )
    }
}

const MAX_GLOBAL_VM_POOLS: usize = 4;

/// Process-wide keyed registry of live [`VmForkPool`]s used when `NANOCELL_OS_VM_POOL=1` is
/// enabled, bounded to [`MAX_GLOBAL_VM_POOLS`] distinct template keys.
pub(crate) struct GlobalVmPoolRegistry {
    entries: Mutex<VecDeque<(String, Arc<VmForkPool<VmInstance>>)>>,
}

impl GlobalVmPoolRegistry {
    fn new() -> Self {
        Self {
            entries: Mutex::new(VecDeque::new()),
        }
    }

    /// Look up an existing [`VmForkPool`] by its exact template key.
    pub(crate) fn get(&self, template_key: &str) -> Option<Arc<VmForkPool<VmInstance>>> {
        let guard = lock_or_recover(&self.entries);
        guard
            .iter()
            .find(|(k, _)| k == template_key)
            .map(|(_, p)| Arc::clone(p))
    }

    /// Look up an existing [`VmForkPool`] for `template.template_key()` or create and start
    /// warming a new live pool under `config`.
    pub(crate) fn get_or_create(
        &self,
        template: Arc<SharedVmTemplate>,
        config: VmPoolConfig,
        runtime_handle: tokio::runtime::Handle,
    ) -> Arc<VmForkPool<VmInstance>> {
        let key = template.template_key().to_string();
        if let Some(existing) = self.get(&key) {
            return existing;
        }
        let created = Arc::new(VmForkPool::new_live(template, config, runtime_handle));
        let evicted = {
            let mut guard = lock_or_recover(&self.entries);
            if let Some((_, existing)) = guard.iter().find(|(k, _)| k == &key) {
                let existing = Arc::clone(existing);
                drop(guard);
                created.shutdown();
                return existing;
            }
            let mut evicted = Vec::new();
            while guard.len() >= MAX_GLOBAL_VM_POOLS {
                if let Some((_, old)) = guard.pop_front() {
                    evicted.push(old);
                }
            }
            guard.push_back((key, Arc::clone(&created)));
            evicted
        };
        for old in evicted {
            old.shutdown();
        }
        created
    }

    /// Remove and shut down all registered global pools (useful for clean shutdown/tests).
    #[allow(dead_code)]
    pub(crate) fn shutdown_all(&self) {
        let drained: Vec<_> = {
            let mut guard = lock_or_recover(&self.entries);
            guard.drain(..).map(|(_, p)| p).collect()
        };
        for pool in drained {
            pool.shutdown();
        }
    }
}

/// Process-wide lazily initialized [`GlobalVmPoolRegistry`] backing `NANOCELL_OS_VM_POOL=1`.
pub(crate) fn global_vm_pool() -> &'static GlobalVmPoolRegistry {
    static REGISTRY: OnceLock<GlobalVmPoolRegistry> = OnceLock::new();
    REGISTRY.get_or_init(GlobalVmPoolRegistry::new)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::fs;
    use std::sync::atomic::AtomicUsize;

    use wasmtime::Config;
    #[cfg(unix)]
    use wasmtime::MemoryType;

    fn test_engine() -> Engine {
        let mut cfg = Config::new();
        cfg.wasm_threads(true);
        cfg.shared_memory(true);
        cfg.parallel_compilation(false);
        Engine::new(&cfg).expect("create test engine")
    }

    fn make_test_snapshot(memory_bytes: usize, populated_chunks: &[u32]) -> Arc<VmSnapshot> {
        let mut chunks = Vec::with_capacity(populated_chunks.len());
        for &idx in populated_chunks {
            let mut buf = Box::new([0u8; SNAPSHOT_CHUNK_SIZE]);
            let tag = idx.to_le_bytes();
            buf[0..4].copy_from_slice(&tag);
            buf[4096..4100].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
            buf[SNAPSHOT_CHUNK_SIZE - 4..].copy_from_slice(&tag);
            chunks.push((idx, buf));
        }
        Arc::new(VmSnapshot {
            fingerprint: "Linux version 7.4-unkernel-test".to_string(),
            cpus: 1,
            memory_bytes,
            monotonic_ns: 123_456,
            vsock_guest_cid: 3,
            vsock_rx_max: 65_536,
            net_mac: Some([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]),
            shell_path: "/bin/sh".to_string(),
            chunks,
        })
    }

    fn make_test_template(
        dir: &Path,
        engine: &Engine,
        key: &str,
        memory_mib: u32,
        populated_chunks: &[u32],
    ) -> Arc<SharedVmTemplate> {
        let module = Module::new(engine, b"\0asm\x01\0\0\0").expect("minimal wasm module");
        let distro_path = dir.join(format!("rootfs-{key}.erofs"));
        if !distro_path.exists() {
            let mut rootfs_bytes = vec![0u8; 64 * 1024];
            rootfs_bytes[1024..1028].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
            fs::write(&distro_path, &rootfs_bytes).expect("write test rootfs");
        }
        let artifacts = ResolvedArtifacts {
            module,
            initrd: Arc::new(vec![1, 2, 3, 4]),
            datadisk_template: Arc::new(Vec::new()),
            cmdline: "console=hvc0".to_string(),
            kernel_sha256: format!("sha256-{key}"),
            distro_file_path: Some(distro_path),
            distro_name: Some("alpine".to_string()),
            distro_sha256: Some(format!("distro-{key}")),
        };
        let memory_bytes = (memory_mib as usize) * 1024 * 1024;
        let snap = make_test_snapshot(memory_bytes, populated_chunks);
        Arc::new(
            SharedVmTemplate::new(SharedVmTemplateParams {
                template_key: key.to_string(),
                engine: engine.clone(),
                artifacts,
                snapshot: snap,
                cache_root: dir,
                extra_ro_disks: Vec::new(),
                memory_mib,
                cpus: 1,
                jit: true,
                enable_network: false,
            })
            .expect("build SharedVmTemplate"),
        )
    }

    struct MockVm {
        id: usize,
        template_key: String,
        ready: Arc<AtomicBool>,
        rss_bytes: usize,
        shutdown_counter: Arc<AtomicUsize>,
        parked_counter: Arc<AtomicUsize>,
    }

    impl PooledVm for MockVm {
        fn is_ready(&self) -> bool {
            self.ready.load(Ordering::Acquire)
        }

        fn shutdown(self) {
            self.shutdown_counter.fetch_add(1, Ordering::AcqRel);
        }

        fn on_park_idle(&self) {
            self.parked_counter.fetch_add(1, Ordering::AcqRel);
        }

        fn estimated_rss_bytes(&self) -> usize {
            self.rss_bytes
        }
    }

    #[test]
    fn shared_vm_template_reuses_single_module_rootfs_mmap_and_cow_fd() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine();
        let tpl = make_test_template(dir.path(), &engine, "tpl-share-1", 1, &[0, 3, 7]);

        assert_eq!(tpl.template_key(), "tpl-share-1");
        assert!(tpl.jit_cache_configured());
        assert!(Engine::same(tpl.engine(), tpl.module().engine()));
        assert_eq!(tpl.memory_mib(), 1);
        assert_eq!(tpl.memory_bytes(), 1024 * 1024);
        assert_eq!(tpl.cpus(), 1);
        assert!(tpl.jit());
        assert!(!tpl.enable_network());
        assert!(tpl.created_at().elapsed() < Duration::from_secs(10));

        // Rootfs is opened ONCE and shared via Arc across all VMs.
        let rootfs = tpl.rootfs_disk().expect("shared rootfs");
        assert_eq!(tpl.artifacts().kernel_sha256, "sha256-tpl-share-1");
        let disks_a = tpl.shared_disks();
        let disks_b = tpl.shared_disks();
        assert_eq!(disks_a.len(), 1);
        assert_eq!(disks_b.len(), 1);
        assert!(Arc::ptr_eq(&disks_a[0], &disks_b[0]));
        assert_eq!(disks_a[0].size(), rootfs.size());

        // Sparse CoW .raw image is materialized and pinned via ONE shared FD.
        let cow = tpl.cow_backing().expect("pinned CoW backing");
        assert!(cow.path().is_file());
        assert_eq!(cow.memory_bytes(), 1024 * 1024);
        assert!(Arc::ptr_eq(cow.file(), tpl.cow_backing().unwrap().file()));

        // `with_backing` constructor shares existing pre-opened backing handles directly.
        let tpl_reuse = SharedVmTemplate::with_backing(
            "tpl-share-reuse".to_string(),
            engine.clone(),
            tpl.artifacts().clone(),
            Some(Arc::clone(rootfs)),
            Vec::new(),
            Arc::clone(tpl.snapshot()),
            Some(Arc::clone(cow)),
            1,
            1,
            true,
            false,
        )
        .unwrap();
        assert!(!tpl_reuse.jit_cache_configured());
        assert!(Arc::ptr_eq(
            tpl_reuse.rootfs_disk().unwrap(),
            tpl.rootfs_disk().unwrap()
        ));
        assert!(Arc::ptr_eq(
            tpl_reuse.cow_backing().unwrap(),
            tpl.cow_backing().unwrap()
        ));
    }

    #[test]
    fn unhealthy_eviction_spawn_backoff_and_passthrough_mode() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine();
        let tpl = make_test_template(dir.path(), &engine, "tpl-resilience", 1, &[0]);

        // 1. Unhealthy standby VM is transparently evicted on checkout without failing caller.
        let ready_flags: Arc<Mutex<Vec<Arc<AtomicBool>>>> = Arc::new(Mutex::new(Vec::new()));
        let spawn_attempts = Arc::new(AtomicUsize::new(0));
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let parked = Arc::new(AtomicUsize::new(0));

        let flags_f = Arc::clone(&ready_flags);
        let attempts_f = Arc::clone(&spawn_attempts);
        let shutdowns_f = Arc::clone(&shutdowns);
        let parked_f = Arc::clone(&parked);

        let pool = VmForkPool::new(
            Arc::clone(&tpl),
            VmPoolConfig {
                min_warm: 2,
                max_warm: 2,
                idle_ttl: Duration::from_secs(60),
                max_standby_rss_bytes: 0,
                maintenance_interval: Duration::from_millis(20),
                failure_backoff_base: Duration::from_millis(10),
                failure_backoff_max: Duration::from_millis(40),
            },
            move |t: &Arc<SharedVmTemplate>| {
                let attempt = attempts_f.fetch_add(1, Ordering::AcqRel);
                // First attempt transiently fails -> exercises exponential backoff & recovery.
                if attempt == 0 {
                    bail!("transient test spawn failure");
                }
                let ready = Arc::new(AtomicBool::new(true));
                lock_or_recover(&flags_f).push(Arc::clone(&ready));
                Ok(MockVm {
                    id: attempt,
                    template_key: t.template_key().to_string(),
                    ready,
                    rss_bytes: 1 << 20,
                    shutdown_counter: Arc::clone(&shutdowns_f),
                    parked_counter: Arc::clone(&parked_f),
                })
            },
        );

        assert!(pool.wait_for_warm(2, Duration::from_secs(2)));
        assert!(pool.metrics().warm_spawns_failed >= 1);

        // Poison the first standby VM so `is_ready()` returns false.
        {
            let flags = lock_or_recover(&ready_flags);
            flags[0].store(false, Ordering::Release);
        }
        let co = pool.checkout().unwrap();
        assert!(co.vm.is_ready());
        assert!(pool.metrics().evicted_unhealthy >= 1);
        co.vm.shutdown();
        pool.shutdown();

        // 2. Pass-through mode (`max_warm = 0`) spawns directly without background standbys.
        let pt_shutdowns = Arc::new(AtomicUsize::new(0));
        let pt_parked = Arc::new(AtomicUsize::new(0));
        let pt_pool = VmForkPool::new(
            tpl,
            VmPoolConfig {
                min_warm: 0,
                max_warm: 0,
                ..VmPoolConfig::default()
            },
            move |t: &Arc<SharedVmTemplate>| {
                Ok(MockVm {
                    id: 99,
                    template_key: t.template_key().to_string(),
                    ready: Arc::new(AtomicBool::new(true)),
                    rss_bytes: 0,
                    shutdown_counter: Arc::clone(&pt_shutdowns),
                    parked_counter: Arc::clone(&pt_parked),
                })
            },
        );
        assert!(pt_pool.try_checkout_warm().is_none());
        let co = pt_pool.checkout().unwrap();
        assert_eq!(co.origin, CheckoutOrigin::ColdOnDemandFallback);
        assert_eq!(co.standby_age_us, 0);
        assert_eq!(co.vm.id, 99);
        co.vm.shutdown();
        pt_pool.shutdown();
    }

    #[test]
    fn background_refill_maintains_min_warm_and_bounded_max_warm() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine();
        let tpl = make_test_template(dir.path(), &engine, "tpl-refill", 1, &[0]);

        let next_id = Arc::new(AtomicUsize::new(1));
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let parked = Arc::new(AtomicUsize::new(0));

        let next_id_f = Arc::clone(&next_id);
        let shutdowns_f = Arc::clone(&shutdowns);
        let parked_f = Arc::clone(&parked);

        let pool = VmForkPool::new(
            Arc::clone(&tpl),
            VmPoolConfig {
                min_warm: 3,
                max_warm: 5,
                idle_ttl: Duration::from_secs(60),
                max_standby_rss_bytes: 0,
                maintenance_interval: Duration::from_millis(20),
                ..VmPoolConfig::default()
            },
            move |t: &Arc<SharedVmTemplate>| {
                Ok(MockVm {
                    id: next_id_f.fetch_add(1, Ordering::Relaxed),
                    template_key: t.template_key().to_string(),
                    ready: Arc::new(AtomicBool::new(true)),
                    rss_bytes: 4 << 20,
                    shutdown_counter: Arc::clone(&shutdowns_f),
                    parked_counter: Arc::clone(&parked_f),
                })
            },
        );

        assert!(pool.wait_for_warm(3, Duration::from_secs(2)));
        let m = pool.metrics();
        assert_eq!(m.current_warm, 3);
        assert!(parked.load(Ordering::Acquire) >= 3);

        // Requesting prewarm above max_warm must clamp strictly at max_warm = 5.
        pool.prewarm(12);
        assert!(pool.wait_for_warm(5, Duration::from_secs(2)));
        thread::sleep(Duration::from_millis(30));
        assert_eq!(pool.metrics().current_warm, 5);

        // Drain 4 VMs -> instant hits, then background replenisher tops back up.
        let mut ids = HashSet::new();
        for _ in 0..4 {
            let co = pool.checkout().unwrap();
            assert_eq!(co.origin, CheckoutOrigin::WarmPoolHit);
            assert_eq!(co.vm.template_key, "tpl-refill");
            assert!(co.standby_age_us < 60_000_000);
            assert!(ids.insert(co.vm.id));
            co.vm.shutdown();
        }
        assert!(pool.wait_for_warm(3, Duration::from_secs(2)));
        assert!(pool.metrics().current_warm >= 3);
        assert!(pool.metrics().current_warm <= 5);

        pool.shutdown();
        assert_eq!(pool.metrics().current_warm, 0);
    }

    #[test]
    fn concurrent_checkout_burst_is_lock_free_and_measures_latency() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine();
        let tpl = make_test_template(dir.path(), &engine, "tpl-burst", 1, &[0]);

        let next_id = Arc::new(AtomicUsize::new(1));
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let parked = Arc::new(AtomicUsize::new(0));

        let next_id_f = Arc::clone(&next_id);
        let shutdowns_f = Arc::clone(&shutdowns);
        let parked_f = Arc::clone(&parked);

        let pool = Arc::new(VmForkPool::new(
            Arc::clone(&tpl),
            VmPoolConfig {
                min_warm: 4,
                max_warm: 8,
                idle_ttl: Duration::from_secs(60),
                max_standby_rss_bytes: 0,
                maintenance_interval: Duration::from_millis(20),
                ..VmPoolConfig::default()
            },
            move |t: &Arc<SharedVmTemplate>| {
                Ok(MockVm {
                    id: next_id_f.fetch_add(1, Ordering::Relaxed),
                    template_key: t.template_key().to_string(),
                    ready: Arc::new(AtomicBool::new(true)),
                    rss_bytes: 2 << 20,
                    shutdown_counter: Arc::clone(&shutdowns_f),
                    parked_counter: Arc::clone(&parked_f),
                })
            },
        ));

        assert!(pool.wait_for_warm(4, Duration::from_secs(2)));

        // Launch 16 concurrent threads simultaneously against a pool with 4 warm standbys
        // so both O(1) warm hits AND burst on-demand fallbacks execute concurrently.
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let mut handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let p = Arc::clone(&pool);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                let co = p.checkout().expect("checkout succeeds");
                let id = co.vm.id;
                let origin = co.origin;
                let lat_us = co.checkout_latency_us;
                co.vm.shutdown();
                (id, origin, lat_us)
            }));
        }

        let mut seen_ids = HashSet::new();
        let mut warm_hits = 0usize;
        let mut max_warm_hit_us = 0u64;
        for h in handles {
            let (id, origin, lat_us) = h.join().unwrap();
            assert!(seen_ids.insert(id), "duplicate VM id {id} checked out!");
            if origin == CheckoutOrigin::WarmPoolHit {
                warm_hits += 1;
                max_warm_hit_us = max_warm_hit_us.max(lat_us);
            }
        }

        assert_eq!(seen_ids.len(), 16);
        assert!(warm_hits >= 4, "expected >= 4 warm hits, got {warm_hits}");
        // Warm hits must be well below the 5 ms target (typically < 100 us).
        assert!(
            max_warm_hit_us < 5_000,
            "warm checkout latency {max_warm_hit_us} us exceeded 5 ms"
        );

        let m = pool.metrics();
        eprintln!(
            "[vm_pool] 16-thread burst: warm_hits={warm_hits}/16, max_warm_hit={max_warm_hit_us} us, min/avg/max={}/{}/{} us",
            m.min_checkout_latency_us, m.avg_checkout_latency_us, m.max_checkout_latency_us
        );
        assert_eq!(m.pool_hits + m.pool_misses, 16);
        assert_eq!(m.pool_hits as usize, warm_hits);
        assert!(m.max_checkout_latency_us >= m.min_checkout_latency_us);

        // Pool recovers and refills after burst.
        assert!(pool.wait_for_warm(4, Duration::from_secs(2)));
        pool.shutdown();
    }

    #[test]
    fn template_key_invalidation_evicts_stale_vms_and_drops_old_backing_fd() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine();
        let tpl_v1 = make_test_template(dir.path(), &engine, "key-v1", 1, &[0, 1]);
        let tpl_v2 = make_test_template(dir.path(), &engine, "key-v2", 1, &[2, 3]);

        let weak_tpl_v1 = Arc::downgrade(&tpl_v1);
        let weak_fd_v1 = Arc::downgrade(tpl_v1.cow_backing().unwrap().file());
        let weak_rootfs_v1 = Arc::downgrade(tpl_v1.rootfs_disk().unwrap());

        let next_id = Arc::new(AtomicUsize::new(1));
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let parked = Arc::new(AtomicUsize::new(0));
        let slow_v1_gate = Arc::new(AtomicBool::new(false));

        let next_id_f = Arc::clone(&next_id);
        let shutdowns_f = Arc::clone(&shutdowns);
        let parked_f = Arc::clone(&parked);
        let gate_f = Arc::clone(&slow_v1_gate);

        let pool = VmForkPool::new(
            tpl_v1,
            VmPoolConfig {
                min_warm: 3,
                max_warm: 4,
                idle_ttl: Duration::from_secs(60),
                max_standby_rss_bytes: 0,
                maintenance_interval: Duration::from_millis(15),
                ..VmPoolConfig::default()
            },
            move |t: &Arc<SharedVmTemplate>| {
                if t.template_key() == "key-v1" && gate_f.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(25));
                }
                Ok(MockVm {
                    id: next_id_f.fetch_add(1, Ordering::Relaxed),
                    template_key: t.template_key().to_string(),
                    ready: Arc::new(AtomicBool::new(true)),
                    rss_bytes: 4 << 20,
                    shutdown_counter: Arc::clone(&shutdowns_f),
                    parked_counter: Arc::clone(&parked_f),
                })
            },
        );

        assert!(pool.wait_for_warm(3, Duration::from_secs(2)));
        assert_eq!(pool.active_template_key().as_deref(), Some("key-v1"));

        // Same key is a no-op.
        let tpl_v1_dup = make_test_template(dir.path(), &engine, "key-v1", 1, &[0, 1]);
        let (changed, evicted) = pool.update_template(tpl_v1_dup);
        assert!(!changed);
        assert_eq!(evicted, 0);

        // Switch to key-v2 -> evicts all V1 standbys immediately and drops V1 backing FD/mmap.
        let (changed, evicted) = pool.update_template(Arc::clone(&tpl_v2));
        assert!(changed);
        assert_eq!(evicted, 3);
        assert_eq!(pool.active_template_key().as_deref(), Some("key-v2"));
        assert!(pool.metrics().evicted_template_invalidation >= 3);
        assert!(shutdowns.load(Ordering::Acquire) >= 3);

        // Wait for V2 standbys to refill and verify old V1 template, CoW FD, and rootfs mmap
        // have zero remaining strong references (no FD or mmap leaks!).
        assert!(pool.wait_for_warm(3, Duration::from_secs(2)));
        assert!(
            weak_tpl_v1.upgrade().is_none(),
            "old SharedVmTemplate leaked"
        );
        assert!(weak_fd_v1.upgrade().is_none(), "old CoW backing FD leaked");
        assert!(
            weak_rootfs_v1.upgrade().is_none(),
            "old ReadOnlyMmap rootfs leaked"
        );

        // Every checkout must return V2, never stale V1.
        for _ in 0..3 {
            let co = pool.checkout().unwrap();
            assert_eq!(co.vm.template_key, "key-v2");
            assert_eq!(co.template.template_key(), "key-v2");
            co.vm.shutdown();
        }

        // Also test mid-flight spawn race: trigger a slow spawn on V1, invalidate to V2 while
        // the spawn is still running, and verify the late V1 instance is discarded immediately.
        let tpl_v1_late = make_test_template(dir.path(), &engine, "key-v1", 1, &[0, 1]);
        slow_v1_gate.store(true, Ordering::Release);
        let _ = pool.replace_template(tpl_v1_late);
        thread::sleep(Duration::from_millis(8)); // replenisher now inside slow V1 spawn
        let _ = pool.replace_template(Arc::clone(&tpl_v2));
        slow_v1_gate.store(false, Ordering::Release);
        assert!(pool.wait_for_warm(3, Duration::from_secs(2)));
        for _ in 0..3 {
            let co = pool.checkout().unwrap();
            assert_eq!(
                co.vm.template_key, "key-v2",
                "mid-flight stale V1 leaked into pool"
            );
            co.vm.shutdown();
        }

        pool.shutdown();
    }

    #[test]
    fn idle_ttl_eviction_reclaims_expired_standby_vms() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine();
        let tpl = make_test_template(dir.path(), &engine, "tpl-ttl", 1, &[0]);

        let next_id = Arc::new(AtomicUsize::new(1));
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let parked = Arc::new(AtomicUsize::new(0));

        let next_id_f = Arc::clone(&next_id);
        let shutdowns_f = Arc::clone(&shutdowns);
        let parked_f = Arc::clone(&parked);

        let pool = VmForkPool::new(
            tpl,
            VmPoolConfig {
                min_warm: 2,
                max_warm: 2,
                idle_ttl: Duration::from_millis(45),
                max_standby_rss_bytes: 0,
                maintenance_interval: Duration::from_millis(15),
                ..VmPoolConfig::default()
            },
            move |t: &Arc<SharedVmTemplate>| {
                Ok(MockVm {
                    id: next_id_f.fetch_add(1, Ordering::Relaxed),
                    template_key: t.template_key().to_string(),
                    ready: Arc::new(AtomicBool::new(true)),
                    rss_bytes: 2 << 20,
                    shutdown_counter: Arc::clone(&shutdowns_f),
                    parked_counter: Arc::clone(&parked_f),
                })
            },
        );

        assert!(pool.wait_for_warm(2, Duration::from_secs(2)));
        let initial_spawns = pool.metrics().warm_spawns_succeeded;
        assert!(initial_spawns >= 2);

        // Wait past idle_ttl + maintenance cycle so the initial VMs are TTL-evicted & replaced.
        thread::sleep(Duration::from_millis(120));
        let _ = pool.evict_expired();

        let m = pool.metrics();
        assert!(
            m.evicted_ttl >= 2,
            "expected >= 2 TTL evictions, got {}",
            m.evicted_ttl
        );
        assert!(shutdowns.load(Ordering::Acquire) >= 2);

        // Fresh checkout must return a newly warmed VM (id > 2), never an expired one.
        let co = pool.checkout().unwrap();
        assert!(co.vm.id > 2, "checked out stale expired VM id {}", co.vm.id);
        co.vm.shutdown();

        pool.shutdown();
    }

    #[test]
    fn memory_pressure_eviction_enforces_rss_budget() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine();
        let tpl = make_test_template(dir.path(), &engine, "tpl-rss", 1, &[0]);

        let next_id = Arc::new(AtomicUsize::new(1));
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let parked = Arc::new(AtomicUsize::new(0));

        let next_id_f = Arc::clone(&next_id);
        let shutdowns_f = Arc::clone(&shutdowns);
        let parked_f = Arc::clone(&parked);

        let vm_rss = 10 << 20; // 10 MiB per standby VM
        let pool = VmForkPool::new(
            tpl,
            VmPoolConfig {
                min_warm: 4,
                max_warm: 4,
                idle_ttl: Duration::from_secs(60),
                max_standby_rss_bytes: 25 << 20, // Fits at most 2 VMs (20 MiB <= 25 MiB)
                maintenance_interval: Duration::from_secs(5),
                ..VmPoolConfig::default()
            },
            move |t: &Arc<SharedVmTemplate>| {
                Ok(MockVm {
                    id: next_id_f.fetch_add(1, Ordering::Relaxed),
                    template_key: t.template_key().to_string(),
                    ready: Arc::new(AtomicBool::new(true)),
                    rss_bytes: vm_rss,
                    shutdown_counter: Arc::clone(&shutdowns_f),
                    parked_counter: Arc::clone(&parked_f),
                })
            },
        );

        assert!(pool.wait_for_warm(2, Duration::from_secs(2)));
        thread::sleep(Duration::from_millis(40));
        let m = pool.metrics();
        assert_eq!(m.current_warm, 2);
        assert_eq!(m.current_standby_rss_bytes, 20 << 20);

        // Explicit memory-pressure shed down to 10 MiB evicts exactly 1 VM.
        let evicted_one = pool.evict_for_memory_pressure(10 << 20);
        assert_eq!(evicted_one, 1);
        assert_eq!(pool.metrics().current_warm, 1);
        assert_eq!(pool.metrics().current_standby_rss_bytes, 10 << 20);

        // Shed all the way to 0 bytes evicts the last VM cleanly.
        let evicted_rest = pool.evict_for_memory_pressure(0);
        assert_eq!(evicted_rest, 1);
        assert_eq!(pool.metrics().current_warm, 0);
        assert_eq!(pool.metrics().current_standby_rss_bytes, 0);
        assert!(shutdowns.load(Ordering::Acquire) >= 2);

        pool.shutdown();
    }

    #[test]
    fn graceful_shutdown_drains_pool_releases_template_and_rejects_checkout() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine();
        let tpl = make_test_template(dir.path(), &engine, "tpl-shutdown", 1, &[0]);
        let weak_tpl = Arc::downgrade(&tpl);
        let weak_fd = Arc::downgrade(tpl.cow_backing().unwrap().file());

        let shutdowns = Arc::new(AtomicUsize::new(0));
        let parked = Arc::new(AtomicUsize::new(0));
        let shutdowns_f = Arc::clone(&shutdowns);
        let parked_f = Arc::clone(&parked);

        let pool = VmForkPool::new(
            tpl,
            VmPoolConfig {
                min_warm: 3,
                max_warm: 3,
                ..VmPoolConfig::default()
            },
            move |t: &Arc<SharedVmTemplate>| {
                Ok(MockVm {
                    id: 1,
                    template_key: t.template_key().to_string(),
                    ready: Arc::new(AtomicBool::new(true)),
                    rss_bytes: 1 << 20,
                    shutdown_counter: Arc::clone(&shutdowns_f),
                    parked_counter: Arc::clone(&parked_f),
                })
            },
        );

        assert!(pool.wait_for_warm(3, Duration::from_secs(2)));
        pool.shutdown();
        // Idempotent second shutdown must not panic or double-shutdown.
        pool.shutdown();

        assert_eq!(pool.metrics().current_warm, 0);
        assert_eq!(pool.metrics().current_standby_rss_bytes, 0);
        assert!(pool.metrics().evicted_shutdown >= 3);
        assert!(shutdowns.load(Ordering::Acquire) >= 3);
        assert!(weak_tpl.upgrade().is_none());
        assert!(weak_fd.upgrade().is_none());
        assert!(pool.active_template().is_none());
        assert!(pool.try_checkout_warm().is_none());
        assert!(pool.checkout().is_err());
    }

    #[test]
    fn lock_free_standby_queue_concurrent_stress_preserves_every_item() {
        let q = Arc::new(LockFreeStandbyQueue::<usize>::with_min_capacity(16));
        let producers = 4usize;
        let consumers = 4usize;
        let per_producer = 500usize;
        let total = producers * per_producer;
        let consumed_count = Arc::new(AtomicUsize::new(0));
        let consumed_sum = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for p in 0..producers {
            let q = Arc::clone(&q);
            handles.push(thread::spawn(move || {
                for i in 0..per_producer {
                    let val = p * per_producer + i + 1;
                    let mut v = val;
                    loop {
                        match q.try_push(v) {
                            Ok(()) => break,
                            Err(ret) => {
                                v = ret;
                                thread::yield_now();
                            }
                        }
                    }
                }
            }));
        }
        for _ in 0..consumers {
            let q = Arc::clone(&q);
            let cnt = Arc::clone(&consumed_count);
            let sum = Arc::clone(&consumed_sum);
            handles.push(thread::spawn(move || {
                while cnt.load(Ordering::Acquire) < total {
                    if let Some(v) = q.try_pop() {
                        sum.fetch_add(v, Ordering::Relaxed);
                        cnt.fetch_add(1, Ordering::AcqRel);
                    } else {
                        thread::yield_now();
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(consumed_count.load(Ordering::Acquire), total);
        let expected_sum = total * (total + 1) / 2;
        assert_eq!(consumed_sum.load(Ordering::Relaxed), expected_sum);
        assert!(q.try_pop().is_none());
    }

    #[test]
    fn advise_helpers_handle_null_and_zero_length_safely_cross_platform() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine();
        let tpl = make_test_template(dir.path(), &engine, "tpl-advise-noop", 1, &[0]);
        // SAFETY: Null pointer with zero length is an explicit early-return no-op.
        unsafe {
            assert!(advise_idle_discard(std::ptr::null_mut(), 0).is_ok());
            advise_cold_live_memory(std::ptr::null_mut(), 0);
            assert_eq!(
                advise_reclaim_unused_holes(std::ptr::null_mut(), 0, tpl.snapshot()),
                0
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn cow_map_private_multi_vm_isolation_and_rss_reclamation() {
        const MEMORY_MIB: u32 = 16; // 16 MiB per VM (256 × 64 KiB chunks)
        const MEMORY_BYTES: usize = (MEMORY_MIB as usize) * 1024 * 1024;
        const VM_COUNT: usize = 8; // 128 MiB aggregate virtual RAM across 8 VMs

        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine();
        // Only 16 chunks (1 MiB) populated out of 16 MiB (93.75% sparse zero holes).
        let populated: Vec<u32> = (0..16).map(|i| i * 8).collect();
        let tpl = make_test_template(dir.path(), &engine, "tpl-cow-8vm", MEMORY_MIB, &populated);
        let cow = tpl.cow_backing().expect("CoW backing FD");
        let raw_path = cow.path().to_path_buf();

        struct RealSharedMemVm {
            mem: SharedMemory,
            memory_bytes: usize,
        }

        impl PooledVm for RealSharedMemVm {
            fn is_ready(&self) -> bool {
                true
            }

            fn shutdown(self) {
                let ptr = self.mem.data().as_ptr().cast::<u8>().cast_mut();
                // SAFETY: Exclusive ownership of `self.mem` on teardown.
                let _ = unsafe { advise_idle_discard(ptr, self.memory_bytes) };
                drop(self.mem);
            }

            fn on_park_idle(&self) {
                let ptr = self.mem.data().as_ptr().cast::<u8>().cast_mut();
                // SAFETY: Valid mapped `SharedMemory` range; non-destructive cold hint.
                unsafe { advise_cold_live_memory(ptr, self.memory_bytes) };
            }

            fn estimated_rss_bytes(&self) -> usize {
                // Only touched private pages count toward private RSS.
                1 << 20
            }
        }

        let pages = MEMORY_MIB * 16; // 64 KiB Wasm pages
        let overlay_latencies_us = Arc::new(Mutex::new(Vec::<u64>::new()));
        let overlay_lat_f = Arc::clone(&overlay_latencies_us);
        let pool = VmForkPool::new(
            Arc::clone(&tpl),
            VmPoolConfig {
                min_warm: 4,
                max_warm: VM_COUNT,
                idle_ttl: Duration::from_secs(60),
                max_standby_rss_bytes: 0,
                maintenance_interval: Duration::from_secs(5),
                ..VmPoolConfig::default()
            },
            move |t: &Arc<SharedVmTemplate>| {
                let t0 = Instant::now();
                let mem = SharedMemory::new(t.engine(), MemoryType::shared(pages, pages)?)?;
                // SAFETY: Freshly allocated `SharedMemory` with exclusive owner before publication.
                let mapped = unsafe { t.map_cow_into_shared_memory(&mem) };
                if !mapped {
                    bail!("expected CoW MAP_PRIVATE overlay hit");
                }
                let base_ptr = mem.data().as_ptr().cast::<u8>().cast_mut();
                // SAFETY: Reclaim only unpopulated sparse holes before parking.
                let _ = unsafe { advise_reclaim_unused_holes(base_ptr, t.memory_bytes(), t.snapshot()) };
                lock_or_recover(&overlay_lat_f).push(t0.elapsed().as_micros() as u64);
                Ok(RealSharedMemVm {
                    mem,
                    memory_bytes: t.memory_bytes(),
                })
            },
        );

        pool.prewarm(VM_COUNT);
        assert!(pool.wait_for_warm(VM_COUNT, Duration::from_secs(10)));

        // Check out all 8 CoW-forked VMs simultaneously and verify < 5 ms checkout latency.
        let mut vms = Vec::with_capacity(VM_COUNT);
        let mut max_co_us = 0u64;
        for _ in 0..VM_COUNT {
            let co = pool.checkout().unwrap();
            assert_eq!(co.origin, CheckoutOrigin::WarmPoolHit);
            max_co_us = max_co_us.max(co.checkout_latency_us);
            assert!(
                co.checkout_latency_us < 5_000,
                "CoW checkout took {} us (target < 5000 us)",
                co.checkout_latency_us
            );
            vms.push(co);
        }

        // Verify all 8 VMs initially see identical snapshot pages and zero holes, then write a
        // unique tenant secret to each VM's chunk 0 and chunk 64 (1 page dirtied per chunk).
        for (vm_idx, co) in vms.iter().enumerate() {
            let base = co.vm.mem.data().as_ptr().cast::<u8>().cast_mut();
            // SAFETY: Single-threaded verification over each VM's own `SharedMemory`.
            let slice = unsafe { std::slice::from_raw_parts_mut(base, MEMORY_BYTES) };

            // Populated chunk 0 matches snapshot header.
            assert_eq!(&slice[0..4], &0u32.to_le_bytes());
            assert_eq!(&slice[4096..4100], &0xCAFE_BABEu32.to_le_bytes());
            // Unpopulated hole chunk 1 is all zero.
            assert_eq!(&slice[SNAPSHOT_CHUNK_SIZE..SNAPSHOT_CHUNK_SIZE + 8], &[0u8; 8]);

            // Write tenant-unique private payload (triggers CoW ONLY on this single page).
            let marker = format!("TENANT-{vm_idx:02}");
            slice[0..marker.len()].copy_from_slice(marker.as_bytes());
            slice[64 * SNAPSHOT_CHUNK_SIZE..64 * SNAPSHOT_CHUNK_SIZE + marker.len()]
                .copy_from_slice(marker.as_bytes());
        }

        // Verify strict CoW isolation across all 8 VMs: each sees ONLY its own secret,
        // untouched populated chunks still hold original snapshot data, and sparse holes stay 0.
        let mut total_resident_pages = 0usize;
        let mut total_virtual_pages = 0usize;
        for (vm_idx, co) in vms.iter().enumerate() {
            let base = co.vm.mem.data().as_ptr().cast::<u8>();
            // SAFETY: Valid `MEMORY_BYTES` mapping owned by `co.vm.mem`.
            let slice = unsafe { std::slice::from_raw_parts(base, MEMORY_BYTES) };
            let expected = format!("TENANT-{vm_idx:02}");
            assert_eq!(&slice[0..expected.len()], expected.as_bytes());
            assert_eq!(
                &slice[64 * SNAPSHOT_CHUNK_SIZE..64 * SNAPSHOT_CHUNK_SIZE + expected.len()],
                expected.as_bytes()
            );
            // Untouched populated chunk 16 (idx=16 -> 3rd populated entry) still matches snapshot.
            let c16 = 16 * SNAPSHOT_CHUNK_SIZE;
            assert_eq!(&slice[c16..c16 + 4], &16u32.to_le_bytes());
            assert_eq!(&slice[c16 + 4096..c16 + 4100], &0xCAFE_BABEu32.to_le_bytes());

            // Verify unused sparse holes (e.g. chunks 128..256) were NOT needlessly faulted in.
            let (res, tot) = query_resident_pages_for_range(base, MEMORY_BYTES).unwrap();
            total_resident_pages += res;
            total_virtual_pages += tot;
        }

        // Across 128 MiB of virtual RAM (8 × 16 MiB), only a tiny fraction of pages were
        // faulted (< 20% of aggregate virtual pages -> > 80% memory savings vs eager copy!).
        let savings_pct =
            100.0 * (1.0 - (total_resident_pages as f64 / total_virtual_pages as f64));
        let overlays = lock_or_recover(&overlay_latencies_us).clone();
        let avg_overlay_us = overlays
            .iter()
            .sum::<u64>()
            .checked_div(overlays.len() as u64)
            .unwrap_or(0);
        eprintln!(
            "[vm_pool] 8x16MiB CoW SharedMemory: resident={total_resident_pages}/{total_virtual_pages} pages ({savings_pct:.1}% RSS savings), avg_cow_fork={avg_overlay_us} us, max_warm_checkout={max_co_us} us"
        );
        assert!(
            total_resident_pages * 5 < total_virtual_pages,
            "expected >80% sparse CoW residency savings, got {total_resident_pages}/{total_virtual_pages} resident pages"
        );

        // Backing `.raw` snapshot file on disk MUST remain 100% unmodified!
        let disk_hdr = fs::read(&raw_path).unwrap();
        assert_eq!(&disk_hdr[0..4], &0u32.to_le_bytes());
        assert_eq!(&disk_hdr[4096..4100], &0xCAFE_BABEu32.to_le_bytes());

        // Tear down all checked-out VMs (invoking `advise_idle_discard`) and shut down pool.
        for co in vms {
            co.vm.shutdown();
        }
        pool.shutdown();
    }

    #[test]
    fn vm_pool_sheds_standby_vms_and_gates_refill_across_pressure_stages_and_uses_vcpu_pool() {
        use crate::wasm_os::mem_pressure::{
            CoordinatorConfig, LimitSource, MemoryProbe, MemoryProbeSnapshot,
        };
        use crate::wasm_os::vcpu_pool::TIGHT_RAM_STACK_SIZE_BYTES;

        struct TestProbe {
            limit: AtomicU64,
            usage: AtomicU64,
        }

        impl MemoryProbe for TestProbe {
            fn sample(&self) -> MemoryProbeSnapshot {
                let limit_bytes = self.limit.load(Ordering::SeqCst);
                let usage_bytes = self.usage.load(Ordering::SeqCst);
                MemoryProbeSnapshot {
                    limit_bytes,
                    usage_bytes,
                    resident_bytes: usage_bytes,
                    phys_footprint_bytes: usage_bytes,
                    host_total_bytes: limit_bytes,
                    host_available_bytes: limit_bytes.saturating_sub(usage_bytes),
                    source: LimitSource::CgroupV2Max,
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine();
        let tpl = make_test_template(dir.path(), &engine, "tpl-pressure-live", 1, &[0]);

        // 512 MiB tight-RAM container budget starting at Normal (50% = 256 MiB).
        let probe = Arc::new(TestProbe {
            limit: AtomicU64::new(512 * MIB),
            usage: AtomicU64::new(256 * MIB),
        });
        let coordinator = MemoryPressureCoordinator::new(
            Arc::clone(&probe) as Arc<dyn MemoryProbe>,
            CoordinatorConfig {
                min_refresh_interval: Duration::from_millis(5),
                ..CoordinatorConfig::default()
            },
        );

        let next_id = Arc::new(AtomicUsize::new(1));
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let parked = Arc::new(AtomicUsize::new(0));

        let next_id_f = Arc::clone(&next_id);
        let shutdowns_f = Arc::clone(&shutdowns);
        let parked_f = Arc::clone(&parked);

        let vm_rss = 8 << 20; // 8 MiB per standby VM
        let pool = VmPool::with_pressure_coordinator(
            tpl,
            VmPoolConfig {
                min_warm: 2,
                max_warm: 4,
                idle_ttl: Duration::from_secs(60),
                max_standby_rss_bytes: 0,
                maintenance_interval: Duration::from_millis(15),
                ..VmPoolConfig::default()
            },
            move |t: &Arc<SharedVmTemplate>| {
                Ok(MockVm {
                    id: next_id_f.fetch_add(1, Ordering::Relaxed),
                    template_key: t.template_key().to_string(),
                    ready: Arc::new(AtomicBool::new(true)),
                    rss_bytes: vm_rss,
                    shutdown_counter: Arc::clone(&shutdowns_f),
                    parked_counter: Arc::clone(&parked_f),
                })
            },
            Arc::clone(&coordinator),
        );

        // Tight-RAM 512 MiB coordinator must auto-configure 512 KiB vCPU worker stacks.
        assert_eq!(
            pool.vcpu_pool().config().stack_size_bytes,
            TIGHT_RAM_STACK_SIZE_BYTES
        );
        assert_eq!(pool.check_pressure(), PressureLevel::Normal);
        assert!(Arc::ptr_eq(pool.pressure_coordinator(), &coordinator));

        // Verify reusable vCPU worker thread dispatch recycles the exact OS ThreadId.
        let tid1 = pool
            .spawn_vcpu(0, || thread::current().id())
            .expect("spawn_vcpu 1")
            .join()
            .expect("join 1");
        let tid2 = pool
            .spawn_vcpu(0, || thread::current().id())
            .expect("spawn_vcpu 2")
            .join()
            .expect("join 2");
        assert_eq!(tid1, tid2, "VmPool vCPU thread pool should reuse OS thread");
        assert_eq!(pool.vcpu_pool().stats().reused_dispatches, 1);

        // Prewarm up to max_warm = 4 under Normal pressure.
        pool.prewarm(4);
        assert!(pool.wait_for_warm(4, Duration::from_secs(2)));
        assert_eq!(pool.metrics().current_warm, 4);

        // Stage 1 (Soft: 75% usage): coordinator callback shrinks standby pool to min_warm = 2.
        probe.usage.store(384 * MIB, Ordering::SeqCst);
        let soft_report = coordinator.reconcile_now();
        assert_eq!(soft_report.level_before, PressureLevel::Soft);
        assert_eq!(soft_report.reclaimed_bytes, 2 * vm_rss);
        assert_eq!(pool.metrics().current_warm, 2);
        assert_eq!(shutdowns.load(Ordering::Acquire), 2);

        // Stage 2 (Hard: 88% usage): coordinator callback drains ALL idle standby VMs and
        // background refill stays suppressed while Hard pressure persists.
        probe.usage.store(450 * MIB, Ordering::SeqCst);
        let hard_report = coordinator.reconcile_now();
        assert_eq!(hard_report.level_before, PressureLevel::Hard);
        assert_eq!(hard_report.reclaimed_bytes, 2 * vm_rss);
        assert_eq!(pool.metrics().current_warm, 0);
        assert_eq!(pool.metrics().current_standby_rss_bytes, 0);
        assert_eq!(shutdowns.load(Ordering::Acquire), 4);

        // Wait across multiple maintenance cycles and attempt prewarm -> refill MUST be rejected.
        pool.prewarm(4);
        thread::sleep(Duration::from_millis(50));
        assert_eq!(pool.metrics().current_warm, 0);
        assert!(pool.metrics().refills_rejected_pressure >= 1);

        // Stage 3 (Critical: 95% usage): refill remains strictly rejected.
        probe.usage.store(490 * MIB, Ordering::SeqCst);
        let crit_report = coordinator.reconcile_now();
        assert_eq!(crit_report.level_before, PressureLevel::Critical);
        pool.prewarm(4);
        thread::sleep(Duration::from_millis(40));
        assert_eq!(pool.metrics().current_warm, 0);

        // Pressure subsides back to Normal (40% usage) -> background refill resumes automatically.
        probe.usage.store(200 * MIB, Ordering::SeqCst);
        let (lvl, _) = coordinator.refresh_now();
        assert_eq!(lvl, PressureLevel::Normal);
        pool.prewarm(2);
        assert!(pool.wait_for_warm(2, Duration::from_secs(2)));
        assert_eq!(pool.metrics().current_warm, 2);

        pool.shutdown();
        assert!(pool.vcpu_pool().stats().is_shutdown);
    }
}
