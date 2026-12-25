//! Shared pure-Rust in-process runtime primitives: Monty memory tracking allocator,
//! script abort handle, UTF-8 safe output capture, and VFS abstraction trait.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use nanocell_engine::{HttpErrorKind, OutputChunkCallback, SharedVfs, align_utf8_boundary};
use nanocell_vfs::{
    MkdirOptions, RmOptions, VfsDirent, VfsError, VfsErrorCode, VfsResult, VfsStat,
    WriteFileOptions, join_path, normalize_path,
};
use tokio::sync::Notify;

// ==================== Thread-Scoped Monty Memory Accounting ====================

thread_local! {
    static TRACK_MONTY_ALLOC: Cell<bool> = const { Cell::new(false) };
    static THREAD_MONTY_BYTES: Cell<usize> = const { Cell::new(0) };
}

static MONTY_ALLOCATOR_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Returns `true` if [`MontyTrackingAllocator`] is active as the process global allocator.
pub fn is_monty_allocator_installed() -> bool {
    MONTY_ALLOCATOR_INSTALLED.load(Ordering::Relaxed)
}

/// Run `f` with thread-scoped Monty memory tracking temporarily suspended so cross-thread
/// host allocations/drops (e.g. PTC payloads moving between Monty and Tokio threads) do not
/// skew `monty_types::LIVE_MEMORY`.
pub fn without_monty_tracking<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            TRACK_MONTY_ALLOC.with(|c| c.set(self.0));
        }
    }
    let prev = TRACK_MONTY_ALLOC.with(|c| c.replace(false));
    let _restore = Restore(prev);
    f()
}

/// Global allocator wrapper delegating to `System` while tracking live bytes only on
/// threads actively running a Monty Python sandbox (single TLS bool check on other threads).
///
/// shortcut: `monty_types::LIVE_MEMORY` is an upstream process-global atomic shared by all
/// concurrent Monty threads; upgrade to per-VM accounting once upstream `monty` supports it.
pub struct MontyTrackingAllocator;

fn saturating_sub_live(sz: usize) {
    let mut cur = monty_types::LIVE_MEMORY.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(sz);
        match monty_types::LIVE_MEMORY.compare_exchange_weak(
            cur,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

// SAFETY: Delegates directly to `std::alloc::System` with identical layout invariants and
// updates thread-local / relaxed atomic counters without performing allocations.
//
// IMPORTANT: All `GlobalAlloc` methods MUST be `#[inline(never)]`. Under LTO on
// `aarch64-unknown-linux-gnu` cdylibs (`nanocell-napi` / `nanocell-ffi`), inlining
// `TRACK_MONTY_ALLOC` / `THREAD_MONTY_BYTES` TLS accesses into Wasmtime's async fiber
// functions (e.g. `ConcurrentInstance::run_on_worker`, `BlockingContext::block_on`) allows
// LLVM to hoist `mrs xN, tpidr_el0` across `wasmtime_fiber_switch`. When Tokio resumes the
// fiber on another OS thread, `_dl_tlsdesc_dynamic` returns an offset relative to the new
// thread's `TPIDR_EL0`, which added to the stale cached `TPIDR_EL0` causes an immediate
// `SIGSEGV`.
unsafe impl GlobalAlloc for MontyTrackingAllocator {
    #[inline(never)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !MONTY_ALLOCATOR_INSTALLED.load(Ordering::Relaxed) {
            MONTY_ALLOCATOR_INSTALLED.store(true, Ordering::Relaxed);
        }
        // SAFETY: Forwarded directly to the system allocator with caller-verified layout.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && TRACK_MONTY_ALLOC.with(Cell::get) {
            let sz = layout.size();
            monty_types::LIVE_MEMORY.fetch_add(sz, Ordering::Relaxed);
            THREAD_MONTY_BYTES.with(|c| c.set(c.get().saturating_add(sz)));
        }
        ptr
    }

    #[inline(never)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if TRACK_MONTY_ALLOC.with(Cell::get) {
            let sz = layout.size();
            saturating_sub_live(sz);
            THREAD_MONTY_BYTES.with(|c| c.set(c.get().saturating_sub(sz)));
        }
        // SAFETY: Forwarded directly to the system allocator with caller-verified pointer and layout.
        unsafe { System.dealloc(ptr, layout) };
    }

    #[inline(never)]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forwarded directly to the system allocator with caller-verified layout.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() && TRACK_MONTY_ALLOC.with(Cell::get) {
            let sz = layout.size();
            monty_types::LIVE_MEMORY.fetch_add(sz, Ordering::Relaxed);
            THREAD_MONTY_BYTES.with(|c| c.set(c.get().saturating_add(sz)));
        }
        ptr
    }

    #[inline(never)]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Forwarded directly to the system allocator with caller-verified pointer and sizes.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && TRACK_MONTY_ALLOC.with(Cell::get) {
            let old_sz = layout.size();
            if new_size >= old_sz {
                let diff = new_size - old_sz;
                monty_types::LIVE_MEMORY.fetch_add(diff, Ordering::Relaxed);
                THREAD_MONTY_BYTES.with(|c| c.set(c.get().saturating_add(diff)));
            } else {
                let diff = old_sz - new_size;
                saturating_sub_live(diff);
                THREAD_MONTY_BYTES.with(|c| c.set(c.get().saturating_sub(diff)));
            }
        }
        new_ptr
    }
}

/// RAII guard enabling thread-scoped Monty memory accounting for one execution.
pub struct MontyAllocGuard;

impl MontyAllocGuard {
    pub fn enter() -> Self {
        monty_types::BASELINE_MEMORY.store(0, Ordering::Relaxed);
        THREAD_MONTY_BYTES.with(|c| c.set(0));
        TRACK_MONTY_ALLOC.with(|c| c.set(true));
        Self
    }
}

impl Drop for MontyAllocGuard {
    fn drop(&mut self) {
        TRACK_MONTY_ALLOC.with(|c| c.set(false));
        let residual = THREAD_MONTY_BYTES.with(|c| c.replace(0));
        if residual > 0 {
            saturating_sub_live(residual);
        }
    }
}

// ==================== Lightweight Script Abort Handle ====================

/// Lightweight atomic abort handle for in-process QuickJS & Monty script executions.
#[derive(Clone)]
pub struct ScriptAbortHandle {
    aborted: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl Default for ScriptAbortHandle {
    fn default() -> Self {
        Self {
            aborted: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }
    }
}

impl ScriptAbortHandle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }

    pub fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.aborted)
    }

    pub fn notify_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    /// Asynchronously wait until [`Self::abort`] is invoked (zero polling).
    pub async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_aborted() {
                return;
            }
            notified.await;
        }
    }
}

/// Lock-free, cloneable cooperative cancellation token supporting parent-to-child propagation.
#[derive(Debug, Clone)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
    parents: Vec<(Arc<AtomicBool>, Option<Arc<Notify>>)>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
            parents: Vec::new(),
        }
    }
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
            || self.parents.iter().any(|(p, _)| p.load(Ordering::Acquire))
    }

    /// Create a child token that observes this token and all of its ancestors.
    pub fn child(&self) -> Self {
        let mut parents = Vec::with_capacity(self.parents.len() + 1);
        parents.extend(self.parents.iter().cloned());
        parents.push((Arc::clone(&self.cancelled), Some(Arc::clone(&self.notify))));
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
            parents,
        }
    }

    /// Return a cloned token that also observes an external atomic flag.
    pub fn with_parent_flag(&self, flag: Arc<AtomicBool>) -> Self {
        let mut next = self.clone();
        next.parents.push((flag, None));
        next
    }

    /// Return a cloned token that also observes a [`ScriptAbortHandle`] with zero-polling wakeups.
    pub fn with_parent_abort(&self, abort: &ScriptAbortHandle) -> Self {
        let mut next = self.clone();
        next.parents
            .push((abort.flag(), Some(abort.notify_handle())));
        next
    }

    /// Asynchronously wait until this token or any ancestor is cancelled.
    ///
    /// Uses `tokio::sync::Notify` directly (zero polling) whenever all ancestors have
    /// notify handles, falling back to a short periodic check only if a raw atomic flag
    /// was attached via [`Self::with_parent_flag`].
    pub async fn cancelled(&self) {
        let has_unnotified_parent = self.parents.iter().any(|(_, n)| n.is_none());
        let mut notifies: Vec<Arc<Notify>> = Vec::with_capacity(1 + self.parents.len());
        notifies.push(Arc::clone(&self.notify));
        for (_, n) in &self.parents {
            if let Some(n) = n {
                notifies.push(Arc::clone(n));
            }
        }

        loop {
            if self.is_cancelled() {
                return;
            }
            let mut futs: Vec<_> = notifies
                .iter()
                .map(|n| Box::pin(n.notified()))
                .collect();
            for f in &mut futs {
                f.as_mut().enable();
            }
            if self.is_cancelled() {
                return;
            }
            let wait_any = poll_fn(|cx| {
                for f in &mut futs {
                    if f.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(());
                    }
                }
                Poll::Pending
            });
            if has_unnotified_parent {
                tokio::select! {
                    () = wait_any => {}
                    () = tokio::time::sleep(std::time::Duration::from_millis(15)) => {}
                }
            } else {
                wait_any.await;
            }
        }
    }
}

/// Convert [`HttpErrorKind`] to its canonical snake_case string without `serde_json` overhead.
pub(crate) const fn http_error_kind_str(kind: HttpErrorKind) -> &'static str {
    match kind {
        HttpErrorKind::PolicyDenied => "policy_denied",
        HttpErrorKind::InvalidUrl => "invalid_url",
        HttpErrorKind::Timeout => "timeout",
        HttpErrorKind::Aborted => "aborted",
        HttpErrorKind::TooManyRedirects => "too_many_redirects",
        HttpErrorKind::BodyTooLarge => "body_too_large",
        HttpErrorKind::Connection => "connection",
        HttpErrorKind::Protocol => "protocol",
    }
}

// ==================== UTF-8 Safe Output Capture ====================

pub struct ScriptOutputCapture {
    max_bytes: usize,
    buf: Vec<u8>,
    truncated: bool,
    on_chunk: Option<OutputChunkCallback>,
}

impl ScriptOutputCapture {
    pub fn new(max_bytes: usize, on_chunk: Option<OutputChunkCallback>) -> Self {
        Self {
            max_bytes,
            buf: Vec::new(),
            truncated: false,
            on_chunk,
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Some(cb) = &self.on_chunk {
            cb(data);
        }
        if self.truncated || self.max_bytes == 0 {
            if self.max_bytes == 0 {
                self.truncated = true;
            }
            return;
        }
        let rem = self.max_bytes.saturating_sub(self.buf.len());
        if data.len() <= rem {
            self.buf.extend_from_slice(data);
        } else {
            if rem > 0 {
                let cut = align_utf8_boundary(data, rem);
                self.buf.extend_from_slice(&data[..cut]);
            }
            self.truncated = true;
        }
    }

    pub fn into_parts(self) -> (String, bool) {
        let len = align_utf8_boundary(&self.buf, self.buf.len());
        let text = String::from_utf8_lossy(&self.buf[..len]).into_owned();
        (text, self.truncated)
    }

    pub fn take_parts(&mut self) -> (String, bool) {
        let buf = std::mem::take(&mut self.buf);
        let len = align_utf8_boundary(&buf, buf.len());
        let text = String::from_utf8_lossy(&buf[..len]).into_owned();
        let truncated = std::mem::replace(&mut self.truncated, false);
        (text, truncated)
    }
}

/// Extract captured stdout/stderr from a shared `ScriptOutputCapture`, falling back to
/// locking and draining the buffer if any lingering `Arc` clone still exists.
pub(crate) fn finalize_output_capture(
    cap: Arc<std::sync::Mutex<ScriptOutputCapture>>,
) -> (String, bool) {
    match Arc::try_unwrap(cap) {
        Ok(m) => m
            .into_inner()
            .map(ScriptOutputCapture::into_parts)
            .unwrap_or_default(),
        Err(arc) => arc
            .lock()
            .map(|mut g| g.take_parts())
            .unwrap_or_default(),
    }
}

// ==================== Pure-Rust In-Process VFS Abstraction ====================

/// Backend-agnostic synchronous VFS operations consumed by in-process QuickJS & Monty runtimes.
pub trait InProcessVfsOps: Send + Sync {
    fn read_file(&self, path: &str) -> VfsResult<Vec<u8>>;
    fn read_text_file(&self, path: &str) -> VfsResult<String>;
    fn write_file(&self, path: &str, data: &[u8]) -> VfsResult<()>;
    fn append_file(&self, path: &str, data: &[u8]) -> VfsResult<()>;
    fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize>;
    fn exists(&self, path: &str) -> VfsResult<bool>;
    fn stat(&self, path: &str) -> VfsResult<VfsStat>;
    fn lstat(&self, path: &str) -> VfsResult<VfsStat>;
    fn readdir(&self, path: &str) -> VfsResult<Vec<VfsDirent>>;
    fn mkdir(&self, path: &str, recursive: bool) -> VfsResult<()>;
    fn rm(&self, path: &str, recursive: bool, force: bool) -> VfsResult<()>;
    fn unlink(&self, path: &str) -> VfsResult<()>;
    fn rmdir(&self, path: &str) -> VfsResult<()>;
    fn rename(&self, from: &str, to: &str) -> VfsResult<()>;
    fn symlink(&self, target: &str, link_path: &str) -> VfsResult<()>;
    fn readlink(&self, path: &str) -> VfsResult<String>;
    fn realpath(&self, path: &str) -> VfsResult<String> {
        normalize_path(path)
    }
}

/// Resolve a potentially relative path against `cwd` inside the virtual filesystem.
///
/// Rejects empty paths, embedded NUL bytes, overlong segments, and excessive depth instead
/// of silently falling back to `"/"` or `cwd`.
pub fn resolve_vfs_path(cwd: &str, raw: &str) -> VfsResult<String> {
    if raw.is_empty() {
        return Err(VfsError::new(
            VfsErrorCode::Einval,
            "VFS path cannot be empty",
        ));
    }
    if raw.contains('\0') {
        return Err(VfsError::new(
            VfsErrorCode::Einval,
            "VFS path cannot contain NUL byte",
        ));
    }
    if raw.starts_with('/') {
        normalize_path(raw)
    } else {
        join_path(&[cwd, raw])
    }
}

fn lock_err() -> VfsError {
    VfsError::new(VfsErrorCode::Eio, "VFS mutex poisoned")
}

/// Direct in-process wrapper around [`SharedVfs`].
#[derive(Clone)]
pub struct SharedVfsInProcessAdapter(pub SharedVfs);

impl InProcessVfsOps for SharedVfsInProcessAdapter {
    fn read_file(&self, path: &str) -> VfsResult<Vec<u8>> {
        self.0.lock().map_err(|_| lock_err())?.read_file(path)
    }

    fn read_text_file(&self, path: &str) -> VfsResult<String> {
        self.0.lock().map_err(|_| lock_err())?.read_text_file(path)
    }

    fn write_file(&self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.0
            .lock()
            .map_err(|_| lock_err())?
            .write_file(path, data, WriteFileOptions::default())
    }

    fn append_file(&self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.0
            .lock()
            .map_err(|_| lock_err())?
            .append_file(path, data)
    }

    fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.0
            .lock()
            .map_err(|_| lock_err())?
            .write_at(path, offset, data)
    }

    fn exists(&self, path: &str) -> VfsResult<bool> {
        Ok(self.0.lock().map_err(|_| lock_err())?.exists(path))
    }

    fn stat(&self, path: &str) -> VfsResult<VfsStat> {
        self.0.lock().map_err(|_| lock_err())?.stat(path)
    }

    fn lstat(&self, path: &str) -> VfsResult<VfsStat> {
        self.0.lock().map_err(|_| lock_err())?.lstat(path)
    }

    fn readdir(&self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        self.0.lock().map_err(|_| lock_err())?.readdir(path)
    }

    fn mkdir(&self, path: &str, recursive: bool) -> VfsResult<()> {
        self.0.lock().map_err(|_| lock_err())?.mkdir(
            path,
            MkdirOptions {
                recursive,
                mode: None,
            },
        )
    }

    fn rm(&self, path: &str, recursive: bool, force: bool) -> VfsResult<()> {
        self.0
            .lock()
            .map_err(|_| lock_err())?
            .rm(path, RmOptions { recursive, force })
    }

    fn unlink(&self, path: &str) -> VfsResult<()> {
        self.0.lock().map_err(|_| lock_err())?.unlink(path)
    }

    fn rmdir(&self, path: &str) -> VfsResult<()> {
        self.0.lock().map_err(|_| lock_err())?.rmdir(path, false)
    }

    fn rename(&self, from: &str, to: &str) -> VfsResult<()> {
        self.0.lock().map_err(|_| lock_err())?.rename(from, to)
    }

    fn symlink(&self, target: &str, link_path: &str) -> VfsResult<()> {
        self.0
            .lock()
            .map_err(|_| lock_err())?
            .symlink(target, link_path)
    }

    fn readlink(&self, path: &str) -> VfsResult<String> {
        self.0.lock().map_err(|_| lock_err())?.readlink(path)
    }

    fn realpath(&self, path: &str) -> VfsResult<String> {
        self.0.lock().map_err(|_| lock_err())?.realpath(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_vfs_path_rejects_empty_nul_and_overlong_segments() {
        assert_eq!(resolve_vfs_path("/work", "a/b.txt").unwrap(), "/work/a/b.txt");
        assert_eq!(resolve_vfs_path("/work", "/etc/hosts").unwrap(), "/etc/hosts");
        assert_eq!(resolve_vfs_path("/work", ".").unwrap(), "/work");

        assert!(resolve_vfs_path("/work", "").is_err());
        assert!(resolve_vfs_path("/work", "foo\0bar").is_err());
        assert!(resolve_vfs_path("/work", "/foo\0bar").is_err());
        let long_seg = "a".repeat(300);
        assert!(resolve_vfs_path("/work", &long_seg).is_err());
        assert!(resolve_vfs_path("/work", &format!("/{long_seg}")).is_err());
    }
}
