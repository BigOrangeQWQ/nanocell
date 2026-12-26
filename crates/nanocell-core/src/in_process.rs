//! Shared pure-Rust in-process runtime primitives: Monty memory tracking allocator,
//! script abort handle, UTF-8 safe output capture, and VFS abstraction trait.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
/// Process-wide count of threads currently inside a [`MontyAllocGuard`].
/// Allows non-Monty allocations to bypass dynamic TLS lookups with a single relaxed load.
static ACTIVE_MONTY_TRACKERS: AtomicUsize = AtomicUsize::new(0);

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
        if !ptr.is_null()
            && ACTIVE_MONTY_TRACKERS.load(Ordering::Relaxed) != 0
            && TRACK_MONTY_ALLOC.with(Cell::get)
        {
            let sz = layout.size();
            monty_types::LIVE_MEMORY.fetch_add(sz, Ordering::Relaxed);
            THREAD_MONTY_BYTES.with(|c| c.set(c.get().saturating_add(sz)));
        }
        ptr
    }

    #[inline(never)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ACTIVE_MONTY_TRACKERS.load(Ordering::Relaxed) != 0 && TRACK_MONTY_ALLOC.with(Cell::get) {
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
        if !ptr.is_null()
            && ACTIVE_MONTY_TRACKERS.load(Ordering::Relaxed) != 0
            && TRACK_MONTY_ALLOC.with(Cell::get)
        {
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
        if !new_ptr.is_null()
            && ACTIVE_MONTY_TRACKERS.load(Ordering::Relaxed) != 0
            && TRACK_MONTY_ALLOC.with(Cell::get)
        {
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
        ACTIVE_MONTY_TRACKERS.fetch_add(1, Ordering::Relaxed);
        TRACK_MONTY_ALLOC.with(|c| c.set(true));
        Self
    }
}

impl Drop for MontyAllocGuard {
    fn drop(&mut self) {
        TRACK_MONTY_ALLOC.with(|c| c.set(false));
        ACTIVE_MONTY_TRACKERS.fetch_sub(1, Ordering::Relaxed);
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

#[derive(Debug)]
struct CancelInner {
    cancelled: AtomicBool,
    notify: Notify,
}

#[derive(Debug, Clone)]
enum CancelParent {
    Inner(Arc<CancelInner>),
    External(Arc<AtomicBool>, Option<Arc<Notify>>),
}

impl CancelParent {
    #[inline]
    fn is_cancelled(&self) -> bool {
        match self {
            Self::Inner(inner) => inner.cancelled.load(Ordering::Acquire),
            Self::External(flag, _) => flag.load(Ordering::Acquire),
        }
    }

    #[inline]
    fn notify(&self) -> Option<&Notify> {
        match self {
            Self::Inner(inner) => Some(&inner.notify),
            Self::External(_, n) => n.as_deref(),
        }
    }
}

/// Lock-free, cloneable cooperative cancellation token supporting parent-to-child propagation.
#[derive(Debug, Clone)]
pub struct CancelToken {
    inner: Arc<CancelInner>,
    parents: Vec<CancelParent>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self {
            inner: Arc::new(CancelInner {
                cancelled: AtomicBool::new(false),
                notify: Notify::new(),
            }),
            parents: Vec::new(),
        }
    }
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::Release);
        self.inner.notify.notify_waiters();
    }

    #[inline]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
            || self.parents.iter().any(CancelParent::is_cancelled)
    }

    /// Create a child token that observes this token and all of its ancestors.
    pub fn child(&self) -> Self {
        let mut parents = Vec::with_capacity(self.parents.len() + 1);
        parents.extend(self.parents.iter().cloned());
        parents.push(CancelParent::Inner(Arc::clone(&self.inner)));
        Self {
            inner: Arc::new(CancelInner {
                cancelled: AtomicBool::new(false),
                notify: Notify::new(),
            }),
            parents,
        }
    }

    /// Return a cloned token that also observes an external atomic flag.
    pub fn with_parent_flag(&self, flag: Arc<AtomicBool>) -> Self {
        let mut next = self.clone();
        next.parents.push(CancelParent::External(flag, None));
        next
    }

    /// Return a cloned token that also observes a [`ScriptAbortHandle`] with zero-polling wakeups.
    pub fn with_parent_abort(&self, abort: &ScriptAbortHandle) -> Self {
        let mut next = self.clone();
        next.parents.push(CancelParent::External(
            abort.flag(),
            Some(abort.notify_handle()),
        ));
        next
    }

    /// Asynchronously wait until this token or any ancestor is cancelled.
    ///
    /// Uses `tokio::sync::Notify` directly (zero polling) whenever all ancestors have
    /// notify handles, falling back to a short periodic check only if a raw atomic flag
    /// was attached via [`Self::with_parent_flag`].
    pub async fn cancelled(&self) {
        // Zero-allocation fast path when this token has no ancestors.
        if self.parents.is_empty() {
            loop {
                let notified = self.inner.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.inner.cancelled.load(Ordering::Acquire) {
                    return;
                }
                notified.await;
            }
        }

        let has_unnotified_parent = self.parents.iter().any(|p| p.notify().is_none());

        loop {
            if self.is_cancelled() {
                return;
            }
            let mut futs = Vec::with_capacity(1 + self.parents.len());
            futs.push(Box::pin(self.inner.notify.notified()));
            for parent in &self.parents {
                if let Some(n) = parent.notify() {
                    futs.push(Box::pin(n.notified()));
                }
            }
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
        (owned_bytes_to_utf8_string(self.buf), self.truncated)
    }

    pub fn take_parts(&mut self) -> (String, bool) {
        let buf = std::mem::take(&mut self.buf);
        let truncated = std::mem::replace(&mut self.truncated, false);
        (owned_bytes_to_utf8_string(buf), truncated)
    }
}

/// Convert an owned byte buffer truncated to a valid trailing UTF-8 boundary into a `String`
/// with zero copy when valid UTF-8, falling back to lossy conversion only on invalid sequences.
#[inline]
fn owned_bytes_to_utf8_string(mut buf: Vec<u8>) -> String {
    let len = align_utf8_boundary(&buf, buf.len());
    buf.truncate(len);
    match String::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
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

    #[tokio::test]
    async fn cancel_token_and_output_capture_preserve_semantics() {
        // Zero-alloc root cancel fast path + child propagation
        let root = CancelToken::new();
        let child = root.child();
        let root_clone = root.clone();
        let waiter = tokio::spawn(async move { root_clone.cancelled().await });
        let child_clone = child.clone();
        let child_waiter = tokio::spawn(async move { child_clone.cancelled().await });
        tokio::task::yield_now().await;
        assert!(!child.is_cancelled());
        root.cancel();
        waiter.await.unwrap();
        child_waiter.await.unwrap();
        assert!(child.is_cancelled());

        // Output capture valid UTF-8 zero-copy + invalid UTF-8 lossy fallback + boundary alignment
        let mut cap = ScriptOutputCapture::new(16, None);
        cap.push("hello world".as_bytes());
        assert_eq!(cap.into_parts(), ("hello world".to_string(), false));

        let mut cap_lossy = ScriptOutputCapture::new(32, None);
        cap_lossy.push(&[b'a', 0xff, b'b']);
        let (s, trunc) = cap_lossy.into_parts();
        assert!(!trunc);
        assert_eq!(s, "a\u{FFFD}b");
    }
}
