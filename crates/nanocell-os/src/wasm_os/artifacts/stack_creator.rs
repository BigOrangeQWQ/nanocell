use super::*;

// ==================== Custom Reclaimable Host StackCreator ====================

#[cfg(unix)]
#[allow(dead_code)]
pub(super) fn unix_host_page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is an infallible POSIX query.
        let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if raw > 0 { raw as usize } else { 4096 }
    })
}

#[cfg(unix)]
#[allow(dead_code)]
pub(super) fn round_up_to_page_size(size: usize, page_size: usize) -> Result<usize> {
    if size == 0 {
        return Ok(page_size);
    }
    let with_extra = size
        .checked_add(page_size - 1)
        .ok_or_else(|| format_err!("host stack size overflow ({size})"))?;
    Ok(with_extra & !(page_size - 1))
}

#[cfg(unix)]
#[allow(dead_code)]
pub(super) unsafe fn advise_stack_reclaim(stack_base: *mut u8, stack_size: usize) {
    if stack_base.is_null() || stack_size == 0 {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: Caller guarantees `[stack_base .. stack_base + stack_size)` is a valid
        // page-aligned anonymous private `mmap` region with no live references.
        let rc = unsafe {
            libc::madvise(
                stack_base.cast::<libc::c_void>(),
                stack_size,
                libc::MADV_FREE_REUSABLE,
            )
        };
        if rc != 0 {
            let _ = unsafe {
                libc::madvise(
                    stack_base.cast::<libc::c_void>(),
                    stack_size,
                    libc::MADV_FREE,
                )
            };
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        // SAFETY: On Linux/BSD, `MADV_DONTNEED` immediately drops anonymous private pages from
        // RSS and guarantees fresh zero-filled pages on subsequent demand faults.
        let _ = unsafe {
            libc::madvise(
                stack_base.cast::<libc::c_void>(),
                stack_size,
                libc::MADV_DONTNEED,
            )
        };
    }
}

#[cfg(unix)]
#[allow(dead_code)]
pub(super) struct RawMmapHostStack {
    pub(super) mapping_base: *mut u8,
    pub(super) mapping_len: usize,
    pub(super) guard_size: usize,
    pub(super) stack_size: usize,
}

// SAFETY: `RawMmapHostStack` owns an exclusive anonymous `mmap` region with no aliasing pointers.
#[cfg(unix)]
unsafe impl Send for RawMmapHostStack {}
// SAFETY: `RawMmapHostStack` is only mutated when uniquely owned (or under `idle_pool` mutex).
#[cfg(unix)]
unsafe impl Sync for RawMmapHostStack {}

#[cfg(unix)]
#[allow(dead_code)]
impl RawMmapHostStack {
    pub(super) fn allocate(requested_size: usize) -> Result<Self> {
        let page_size = unix_host_page_size();
        let stack_size = round_up_to_page_size(requested_size, page_size)?;
        let guard_size = page_size;
        let mapping_len = stack_size
            .checked_add(guard_size)
            .ok_or_else(|| format_err!("host stack mapping size overflow ({stack_size})"))?;

        // SAFETY: Requesting anonymous private memory with `PROT_NONE` so the bottom guard page
        // remains unmapped/inaccessible; we then `mprotect` only the usable stack region above it.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mapping_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(format_err!(
                "mmap({mapping_len}) for reclaimable host stack failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mapping_base = raw.cast::<u8>();
        let stack_base = mapping_base.wrapping_byte_add(guard_size);
        // SAFETY: `[stack_base .. stack_base + stack_size)` lies strictly within the fresh
        // `mmap` region and is page-aligned.
        let rc = unsafe {
            libc::mprotect(
                stack_base.cast::<libc::c_void>(),
                stack_size,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: Clean rollback of the `mmap` created above.
            unsafe {
                let _ = libc::munmap(raw, mapping_len);
            }
            return Err(format_err!(
                "mprotect({stack_size}) for reclaimable host stack failed: {err}"
            ));
        }

        Ok(Self {
            mapping_base,
            mapping_len,
            guard_size,
            stack_size,
        })
    }

    pub(super) fn stack_base(&self) -> *mut u8 {
        self.mapping_base.wrapping_byte_add(self.guard_size)
    }

    pub(super) fn prepare_for_reuse(&self, zeroed: bool) -> Result<()> {
        let stack_base = self.stack_base();
        #[cfg(target_os = "macos")]
        {
            // SAFETY: Mark the advised region reusable again on Darwin Mach VM.
            let _ = unsafe {
                libc::madvise(
                    stack_base.cast::<libc::c_void>(),
                    self.stack_size,
                    libc::MADV_FREE_REUSE,
                )
            };
        }
        // On Linux, `MADV_DONTNEED` on anonymous private mappings already guarantees zero-filled
        // demand pages. On macOS/BSD, `MADV_FREE_REUSABLE` may retain prior bytes if the kernel
        // has not reclaimed the pages yet, so when `zeroed` is requested we atomically replace
        // the usable stack range with fresh zero-on-demand anonymous pages via `MAP_FIXED`.
        #[cfg(not(target_os = "linux"))]
        if zeroed {
            // SAFETY: `[stack_base .. stack_base + stack_size)` is exclusively owned by this
            // idle stack mapping, page-aligned, and strictly above the `PROT_NONE` guard page.
            let remapped = unsafe {
                libc::mmap(
                    stack_base.cast::<libc::c_void>(),
                    self.stack_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                    -1,
                    0,
                )
            };
            if remapped == libc::MAP_FAILED {
                return Err(format_err!(
                    "MAP_FIXED zero-reset for reused host stack failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        #[cfg(target_os = "linux")]
        let _ = (zeroed, stack_base);
        Ok(())
    }

    pub(super) fn unmap(self) {
        // SAFETY: `self` exclusively owns `[mapping_base .. mapping_base + mapping_len)`.
        unsafe {
            let _ = libc::munmap(self.mapping_base.cast::<libc::c_void>(), self.mapping_len);
        }
    }
}

pub(super) enum StackTelemetrySink {
    Global(&'static HostStackTelemetry),
    Local(Arc<HostStackTelemetry>),
}

impl StackTelemetrySink {
    #[inline]
    pub(super) fn get(&self) -> &HostStackTelemetry {
        match self {
            Self::Global(t) => t,
            Self::Local(t) => t,
        }
    }
}

#[cfg(unix)]
#[allow(dead_code)]
pub(super) struct ReclaimableHostStackInner {
    pub(super) max_cached_stacks: usize,
    pub(super) idle_pool: Mutex<Vec<RawMmapHostStack>>,
    pub(super) telemetry: StackTelemetrySink,
}

#[cfg(unix)]
impl Drop for ReclaimableHostStackInner {
    fn drop(&mut self) {
        let mut pool = lock_or_recover(&self.idle_pool);
        for raw in pool.drain(..) {
            self.telemetry.get().record_idle_unmap();
            raw.unmap();
        }
    }
}

#[cfg(unix)]
#[allow(dead_code)]
pub(super) struct ReclaimableHostStackMemory {
    pub(super) raw: Option<RawMmapHostStack>,
    pub(super) inner: Arc<ReclaimableHostStackInner>,
}

// SAFETY: `ReclaimableHostStackMemory` satisfies Wasmtime's `StackMemory` contract:
// - `range()` is page-aligned on both ends and excludes the `PROT_NONE` bottom guard page.
// - `top()` equals `range().end as *mut u8` (page-aligned top of usable stack).
// - `guard_range()` covers the bottom `PROT_NONE` guard page `[mapping_base .. stack_base)`.
// - Exclusively owned by Wasmtime until dropped.
#[cfg(unix)]
unsafe impl StackMemory for ReclaimableHostStackMemory {
    fn top(&self) -> *mut u8 {
        let raw = self.raw.as_ref().expect("active stack mapping present");
        raw.mapping_base.wrapping_byte_add(raw.mapping_len)
    }

    fn range(&self) -> Range<usize> {
        let raw = self.raw.as_ref().expect("active stack mapping present");
        let start = raw.stack_base() as usize;
        let end = raw.mapping_base.wrapping_byte_add(raw.mapping_len) as usize;
        start..end
    }

    fn guard_range(&self) -> Range<*mut u8> {
        let raw = self.raw.as_ref().expect("active stack mapping present");
        raw.mapping_base..raw.stack_base()
    }
}

#[cfg(unix)]
impl Drop for ReclaimableHostStackMemory {
    fn drop(&mut self) {
        let Some(raw) = self.raw.take() else {
            return;
        };
        let stack_size = raw.stack_size;
        // SAFETY: Wasmtime has finished executing on this stack and is dropping it; advising
        // the usable pages immediately returns dirty RSS to the OS (`MADV_FREE_REUSABLE` on
        // macOS, `MADV_DONTNEED` on Linux).
        unsafe {
            advise_stack_reclaim(raw.stack_base(), stack_size);
        }

        let parked = {
            let mut pool = lock_or_recover(&self.inner.idle_pool);
            if pool.len() < self.inner.max_cached_stacks {
                pool.push(raw);
                true
            } else {
                drop(pool);
                raw.unmap();
                false
            }
        };
        self.inner
            .telemetry
            .get()
            .record_drop_reclaimed(stack_size, parked);
    }
}

/// Custom Wasmtime 52.0.1 [`StackCreator`] wired via `Config::with_host_stack` for tight-RAM
/// (`Tiny256` / `Tight512`) containers and opted-in on-demand engines.
///
/// - **Unix (macOS + Linux)**: allocates page-aligned anonymous `mmap` stacks with a `PROT_NONE`
///   bottom guard page, advises pages back to the OS (`MADV_FREE_REUSABLE` on macOS,
///   `MADV_DONTNEED` on Linux) immediately on drop, optionally retains a bounded warm-VA idle
///   pool (0 resident bytes), implements [`MemoryShedder`] to `munmap` idle stacks under
///   pressure, and exports lock-free atomic telemetry into [`crate::wasm_os::mem_pressure`].
/// - **Windows**: Wasmtime 52.0.1's Windows fiber backend does not support custom stack memories
///   (`FiberStack::from_custom` returns `ERROR_NOT_SUPPORTED`), so [`apply_reclaimable_host_stack`]
///   cleanly skips `Config::with_host_stack` on Windows while keeping this type cross-platform.
#[allow(dead_code)]
pub struct ReclaimableHostStackCreator {
    #[cfg(unix)]
    pub(super) inner: Arc<ReclaimableHostStackInner>,
    #[cfg(not(unix))]
    pub(super) telemetry: StackTelemetrySink,
}

#[allow(dead_code)]
impl ReclaimableHostStackCreator {
    /// Construct a creator backed by the process-wide [`global_host_stack_telemetry`].
    pub fn new(max_cached_stacks: usize) -> Self {
        Self::new_with_sink(
            max_cached_stacks,
            StackTelemetrySink::Global(global_host_stack_telemetry()),
        )
    }

    /// Construct a creator backed by an isolated [`HostStackTelemetry`] instance (for tests).
    pub fn with_telemetry(max_cached_stacks: usize, telemetry: Arc<HostStackTelemetry>) -> Self {
        Self::new_with_sink(max_cached_stacks, StackTelemetrySink::Local(telemetry))
    }

    pub(super) fn new_with_sink(max_cached_stacks: usize, telemetry: StackTelemetrySink) -> Self {
        #[cfg(unix)]
        {
            Self {
                inner: Arc::new(ReclaimableHostStackInner {
                    max_cached_stacks,
                    idle_pool: Mutex::new(Vec::with_capacity(max_cached_stacks.min(16))),
                    telemetry,
                }),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = max_cached_stacks;
            Self { telemetry }
        }
    }

    /// Lock-free telemetry snapshot for stacks managed by this creator.
    pub fn telemetry_snapshot(&self) -> HostStackTelemetrySnapshot {
        #[cfg(unix)]
        {
            self.inner.telemetry.get().snapshot()
        }
        #[cfg(not(unix))]
        {
            self.telemetry.get().snapshot()
        }
    }

    /// Unmap parked idle host-stack VA mappings up to at least `target_bytes` (or all if
    /// `target_bytes == usize::MAX`), returning total stack bytes unmapped.
    pub fn reclaim_idle_stacks(&self, target_bytes: usize) -> usize {
        #[cfg(unix)]
        {
            if target_bytes == 0 {
                return 0;
            }
            let mut to_unmap = Vec::new();
            let mut reclaimed = 0usize;
            {
                let mut pool = lock_or_recover(&self.inner.idle_pool);
                while reclaimed < target_bytes {
                    let Some(raw) = pool.pop() else {
                        break;
                    };
                    reclaimed = reclaimed.saturating_add(raw.stack_size);
                    to_unmap.push(raw);
                }
            }
            for raw in to_unmap {
                self.inner.telemetry.get().record_idle_unmap();
                raw.unmap();
            }
            reclaimed
        }
        #[cfg(not(unix))]
        {
            let _ = target_bytes;
            0
        }
    }
}

// SAFETY: On Unix, `new_stack` returns a `ReclaimableHostStackMemory` backed by a fresh or
// zero-reset anonymous `mmap` with a `PROT_NONE` bottom guard page and page-aligned bounds.
// On non-Unix (Windows), returns an explicit `Err` because Wasmtime's Windows fiber backend
// rejects custom stack memories.
unsafe impl StackCreator for ReclaimableHostStackCreator {
    fn new_stack(&self, size: usize, zeroed: bool) -> Result<Box<dyn StackMemory>> {
        #[cfg(unix)]
        {
            let page_size = unix_host_page_size();
            let aligned_size = round_up_to_page_size(size, page_size)?;
            let reused = {
                let mut pool = lock_or_recover(&self.inner.idle_pool);
                pool.iter()
                    .position(|s| s.stack_size == aligned_size)
                    .map(|idx| pool.swap_remove(idx))
            };
            if let Some(raw) = reused {
                if let Err(err) = raw.prepare_for_reuse(zeroed) {
                    self.inner.telemetry.get().record_idle_unmap();
                    raw.unmap();
                    return Err(err);
                }
                self.inner.telemetry.get().record_reuse(raw.stack_size);
                return Ok(Box::new(ReclaimableHostStackMemory {
                    raw: Some(raw),
                    inner: Arc::clone(&self.inner),
                }));
            }

            let raw = RawMmapHostStack::allocate(aligned_size)?;
            self.inner.telemetry.get().record_alloc(raw.stack_size);
            Ok(Box::new(ReclaimableHostStackMemory {
                raw: Some(raw),
                inner: Arc::clone(&self.inner),
            }))
        }
        #[cfg(not(unix))]
        {
            let _ = (size, zeroed);
            bail!("custom Wasmtime host stacks are only supported on Unix targets")
        }
    }
}

impl MemoryShedder for ReclaimableHostStackCreator {
    #[inline]
    fn stage(&self) -> u8 {
        STAGE_HOST_CACHES
    }

    #[inline]
    fn name(&self) -> &'static str {
        "reclaimable_host_stacks"
    }

    #[inline]
    fn reclaim(&self, target_bytes: usize) -> usize {
        self.reclaim_idle_stacks(target_bytes)
    }
}

/// Decide whether to attach [`ReclaimableHostStackCreator`] (`Config::with_host_stack`) for
/// `host_mem_bytes` and optional [`ENV_RECLAIMABLE_HOST_STACK`] override (`auto|1|0`).
///
/// Always returns `false` on Windows (where Wasmtime uses native Windows fibers).
#[allow(dead_code)]
pub fn should_use_reclaimable_host_stack(
    host_mem_bytes: Option<u64>,
    env_override: Option<&str>,
) -> bool {
    #[cfg(not(unix))]
    {
        let _ = (host_mem_bytes, env_override);
        false
    }
    #[cfg(unix)]
    {
        if let Some(raw) = env_override {
            match raw.trim().to_ascii_lowercase().as_str() {
                "0" | "false" | "off" | "no" => return false,
                "1" | "true" | "on" | "yes" | "force" => return true,
                "" | "auto" => {}
                _ => {}
            }
        }
        host_mem_bytes
            .is_some_and(|b| ContainerMemoryTier::from_limit_bytes(b).prefer_reclaimable_host_stack())
    }
}

/// Attach a [`ReclaimableHostStackCreator`] to `cfg` via `Config::with_host_stack` when
/// [`should_use_reclaimable_host_stack`] returns `true`, returning the attached creator.
#[allow(dead_code)]
pub fn apply_reclaimable_host_stack_with_env(
    cfg: &mut Config,
    host_mem_bytes: Option<u64>,
    env_override: Option<&str>,
) -> Option<Arc<ReclaimableHostStackCreator>> {
    if !should_use_reclaimable_host_stack(host_mem_bytes, env_override) {
        return None;
    }
    let max_cached = if host_mem_bytes
        .is_some_and(|b| ContainerMemoryTier::from_limit_bytes(b) == ContainerMemoryTier::Tiny256)
    {
        2
    } else {
        DEFAULT_MAX_CACHED_HOST_STACKS
    };
    let creator = Arc::new(ReclaimableHostStackCreator::new(max_cached));
    cfg.with_host_stack(Arc::clone(&creator) as Arc<dyn StackCreator>);
    Some(creator)
}

/// Attach [`ReclaimableHostStackCreator`] to `cfg` honoring [`ENV_RECLAIMABLE_HOST_STACK`].
#[allow(dead_code)]
pub fn apply_reclaimable_host_stack(
    cfg: &mut Config,
    host_mem_bytes: Option<u64>,
) -> Option<Arc<ReclaimableHostStackCreator>> {
    let raw = std::env::var(ENV_RECLAIMABLE_HOST_STACK).ok();
    apply_reclaimable_host_stack_with_env(cfg, host_mem_bytes, raw.as_deref())
}

