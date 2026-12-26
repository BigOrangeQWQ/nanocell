use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use wasmtime_wasi::cli::{IsTerminal, StdinStream, StdoutStream};

pub const PIPE_HIGH_WATER: usize = 64 * 1024;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// Guardrail ceiling for `drain_all_async()` so unbounded pipes (`yes | <cmd>`) cannot OOM the host.
pub const MAX_DRAIN_PIPE_BYTES: usize = crate::registry::DEFAULT_MEMORY_LIMIT_BYTES;

#[derive(Clone)]
pub struct ProgressNotifier {
    seq: Arc<AtomicU64>,
    tx: Arc<watch::Sender<u64>>,
}

impl ProgressNotifier {
    pub fn new() -> (Self, watch::Receiver<u64>) {
        let (tx, rx) = watch::channel(0u64);
        (
            Self {
                seq: Arc::new(AtomicU64::new(0)),
                tx: Arc::new(tx),
            },
            rx,
        )
    }

    pub fn bump(&self) {
        let next = self.seq.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let _ = self.tx.send_replace(next);
    }

    #[inline]
    pub fn seq(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }
}

/// Inline small-vec waker storage: zero heap allocations for the 99.9% single-reader /
/// single-writer pipe case, seamlessly promoting to `Vec<Waker>` under concurrent waiters.
#[derive(Default)]
enum WakerList {
    #[default]
    Empty,
    One(Waker),
    Many(Vec<Waker>),
}

impl WakerList {
    #[inline]
    fn register(&mut self, waker: &Waker) {
        match self {
            Self::Empty => *self = Self::One(waker.clone()),
            Self::One(existing) => {
                if !existing.will_wake(waker) {
                    let prev = std::mem::replace(existing, waker.clone());
                    *self = Self::Many(vec![prev, waker.clone()]);
                }
            }
            Self::Many(list) => {
                if !list.iter().any(|w| w.will_wake(waker)) {
                    list.push(waker.clone());
                }
            }
        }
    }

    #[inline]
    fn take(&mut self) -> Self {
        std::mem::take(self)
    }

    #[inline]
    fn wake_all(self) {
        match self {
            Self::Empty => {}
            Self::One(w) => w.wake(),
            Self::Many(list) => {
                for w in list {
                    w.wake();
                }
            }
        }
    }
}

struct PipeInner {
    buf: VecDeque<u8>,
    /// Optional zero-copy immutable backing buffer (e.g. pinned N-API `Buffer` for large `stdin`).
    shared_read: Option<(Arc<dyn AsRef<[u8]> + Send + Sync>, usize)>,
    high_water: usize,
    closed_write: bool,
    closed_read: bool,
    broken_pipe: bool,
    read_wakers: WakerList,
    write_wakers: WakerList,
}

#[inline]
fn maybe_shrink_empty_buf(buf: &mut VecDeque<u8>, high_water: usize) {
    if buf.is_empty() && buf.capacity() > high_water.saturating_mul(2) {
        buf.shrink_to_fit();
    }
}

/// Bounded in-memory async byte pipe shared between Wasmtime components,
/// `nanocell:host/process`, and `/dev/fd/<n>` virtual pipe devices.
#[derive(Clone)]
pub struct BytePipe {
    inner: Arc<Mutex<PipeInner>>,
    notifier: Option<ProgressNotifier>,
}

impl BytePipe {
    pub fn new(notifier: Option<ProgressNotifier>) -> Self {
        Self::with_capacity(PIPE_HIGH_WATER, notifier)
    }

    pub fn with_capacity(high_water: usize, notifier: Option<ProgressNotifier>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PipeInner {
                buf: VecDeque::new(),
                shared_read: None,
                high_water: high_water.max(1024),
                closed_write: false,
                closed_read: false,
                broken_pipe: false,
                read_wakers: WakerList::Empty,
                write_wakers: WakerList::Empty,
            })),
            notifier,
        }
    }

    /// Create a closed-write `BytePipe` backed directly by a shared immutable byte buffer
    /// (zero host-side `memcpy` — reads stream directly into guest linear memory).
    pub fn from_shared_bytes(buf: Arc<dyn AsRef<[u8]> + Send + Sync>) -> Self {
        let has_bytes = !buf.as_ref().as_ref().is_empty();
        Self {
            inner: Arc::new(Mutex::new(PipeInner {
                buf: VecDeque::new(),
                shared_read: if has_bytes { Some((buf, 0)) } else { None },
                high_water: PIPE_HIGH_WATER,
                closed_write: true,
                closed_read: false,
                broken_pipe: false,
                read_wakers: WakerList::Empty,
                write_wakers: WakerList::Empty,
            })),
            notifier: None,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let buf = if bytes.is_empty() {
            VecDeque::new()
        } else {
            VecDeque::from(bytes.to_vec())
        };
        Self {
            inner: Arc::new(Mutex::new(PipeInner {
                buf,
                shared_read: None,
                high_water: bytes.len().max(PIPE_HIGH_WATER),
                closed_write: true,
                closed_read: false,
                broken_pipe: false,
                read_wakers: WakerList::Empty,
                write_wakers: WakerList::Empty,
            })),
            notifier: None,
        }
    }

    fn notify_progress(&self) {
        if let Some(n) = &self.notifier {
            n.bump();
        }
    }

    pub fn had_broken_pipe(&self) -> bool {
        crate::lock_or_recover(&self.inner).broken_pipe
    }

    pub fn is_read_closed(&self) -> bool {
        crate::lock_or_recover(&self.inner).closed_read
    }

    pub fn try_write_chunk(&self, data: &[u8]) -> Result<bool, String> {
        let mut g = crate::lock_or_recover(&self.inner);
        if g.closed_read {
            g.broken_pipe = true;
            return Err("EPIPE: broken pipe".to_string());
        }
        if !g.buf.is_empty() && g.buf.len() + data.len() > g.high_water {
            return Ok(false);
        }
        g.buf.extend(data);
        let wakers = g.read_wakers.take();
        drop(g);
        wakers.wake_all();
        self.notify_progress();
        Ok(true)
    }

    /// Synchronous write from a brush builtin into a host-kernel pipe (allows up to 16 MiB
    /// guardrail buffer so synchronous `std::io::Write` builtins like `echo`/`printf` never
    /// fail with `WouldBlock`, while external Wasm children still obey 64 KiB async backpressure).
    pub fn try_write_guest_pipe(&self, data: &[u8]) -> Result<(), String> {
        const MAX_GUEST_PIPE_BYTES: usize = 16 * 1024 * 1024;
        let mut g = crate::lock_or_recover(&self.inner);
        if g.closed_read {
            g.broken_pipe = true;
            return Err("EPIPE: broken pipe".to_string());
        }
        if g.buf.len().saturating_add(data.len()) > MAX_GUEST_PIPE_BYTES {
            return Err("ENOMEM: host pipe buffer limit exceeded".to_string());
        }
        g.buf.extend(data);
        let wakers = g.read_wakers.take();
        drop(g);
        wakers.wake_all();
        self.notify_progress();
        Ok(())
    }

    pub fn close_write(&self) {
        let mut g = crate::lock_or_recover(&self.inner);
        if !g.closed_write {
            g.closed_write = true;
            let wakers = g.read_wakers.take();
            drop(g);
            wakers.wake_all();
            self.notify_progress();
        }
    }

    pub fn close_read(&self) {
        let mut g = crate::lock_or_recover(&self.inner);
        g.shared_read = None;
        g.buf.clear();
        g.buf.shrink_to_fit();
        if !g.closed_read {
            g.closed_read = true;
            let wakers = g.write_wakers.take();
            drop(g);
            wakers.wake_all();
            self.notify_progress();
        }
    }

    pub fn abort(&self) {
        let mut g = crate::lock_or_recover(&self.inner);
        g.shared_read = None;
        g.buf.clear();
        g.buf.shrink_to_fit();
        g.closed_write = true;
        g.closed_read = true;
        let rw = g.read_wakers.take();
        let ww = g.write_wakers.take();
        drop(g);
        rw.wake_all();
        ww.wake_all();
        self.notify_progress();
    }

    pub fn try_read_chunk(&self, max_bytes: usize) -> PipeReadState {
        let mut g = crate::lock_or_recover(&self.inner);
        if let Some((shared, off)) = g.shared_read.as_mut() {
            let slice = shared.as_ref().as_ref();
            if *off < slice.len() {
                let n = (slice.len() - *off).min(max_bytes.max(1));
                let out = slice[*off..*off + n].to_vec();
                *off += n;
                if *off >= slice.len() {
                    g.shared_read = None;
                }
                drop(g);
                self.notify_progress();
                return PipeReadState::Data(out);
            }
            g.shared_read = None;
        }
        if !g.buf.is_empty() {
            let n = g.buf.len().min(max_bytes.max(1));
            let mut out = Vec::with_capacity(n);
            let (front, back) = g.buf.as_slices();
            let n1 = front.len().min(n);
            out.extend_from_slice(&front[..n1]);
            let rem = n - n1;
            if rem > 0 {
                out.extend_from_slice(&back[..rem]);
            }
            g.buf.drain(..n);
            let hw = g.high_water;
            maybe_shrink_empty_buf(&mut g.buf, hw);
            let wakers = if g.buf.len() < hw {
                g.write_wakers.take()
            } else {
                WakerList::Empty
            };
            drop(g);
            wakers.wake_all();
            self.notify_progress();
            return PipeReadState::Data(out);
        }
        if g.closed_write {
            PipeReadState::Eof
        } else {
            PipeReadState::Pending
        }
    }

    /// Poll a chunk asynchronously (for `StreamProducer` on `/dev/fd/<n>` or `/dev/stdin`).
    pub fn poll_read_slice(&self, cx: &mut Context<'_>, dst: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut g = crate::lock_or_recover(&self.inner);
        if let Some((shared, off)) = g.shared_read.as_mut() {
            let slice = shared.as_ref().as_ref();
            if *off < slice.len() {
                let n = (slice.len() - *off).min(dst.len());
                dst[..n].copy_from_slice(&slice[*off..*off + n]);
                *off += n;
                if *off >= slice.len() {
                    g.shared_read = None;
                }
                drop(g);
                self.notify_progress();
                return Poll::Ready(Ok(n));
            }
            g.shared_read = None;
        }
        if !g.buf.is_empty() {
            let to_read = g.buf.len().min(dst.len());
            let (front, back) = g.buf.as_slices();
            let n1 = front.len().min(to_read);
            dst[..n1].copy_from_slice(&front[..n1]);
            let rem = to_read - n1;
            if rem > 0 {
                dst[n1..to_read].copy_from_slice(&back[..rem]);
            }
            g.buf.drain(..to_read);
            let hw = g.high_water;
            maybe_shrink_empty_buf(&mut g.buf, hw);
            let wakers = if g.buf.len() < hw {
                g.write_wakers.take()
            } else {
                WakerList::Empty
            };
            drop(g);
            wakers.wake_all();
            self.notify_progress();
            return Poll::Ready(Ok(to_read));
        }
        if g.closed_write {
            return Poll::Ready(Ok(0));
        }
        g.read_wakers.register(cx.waker());
        Poll::Pending
    }

    /// Poll writing bytes asynchronously (for `StreamConsumer` on `/dev/fd/<n>` or `/dev/stdout`).
    pub fn poll_write_slice(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut g = crate::lock_or_recover(&self.inner);
        if g.closed_read {
            g.broken_pipe = true;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "broken pipe",
            )));
        }
        if g.buf.len() >= g.high_water {
            g.write_wakers.register(cx.waker());
            return Poll::Pending;
        }
        let avail = (g.high_water - g.buf.len()).max(1);
        let n = data.len().min(avail);
        g.buf.extend(&data[..n]);
        let wakers = g.read_wakers.take();
        drop(g);
        wakers.wake_all();
        self.notify_progress();
        Poll::Ready(Ok(n))
    }

    /// Async write all bytes into the pipe (with backpressure).
    pub async fn write_all_async(&self, data: &[u8]) -> bool {
        let mut pos = 0;
        while pos < data.len() {
            let slice = &data[pos..];
            let res = std::future::poll_fn(|cx| self.poll_write_slice(cx, slice)).await;
            match res {
                Ok(0) | Err(_) => return false,
                Ok(n) => pos += n,
            }
        }
        true
    }

    /// Wait asynchronously until the pipe either has at least 1 unread byte (returning `true`
    /// without consuming data) or its write end is closed with no unread data remaining (`false`).
    pub async fn peek_has_data(&self) -> bool {
        std::future::poll_fn(|cx| {
            let mut g = crate::lock_or_recover(&self.inner);
            let has_shared = g
                .shared_read
                .as_ref()
                .is_some_and(|(shared, off)| *off < shared.as_ref().as_ref().len());
            if !g.buf.is_empty() || has_shared {
                return Poll::Ready(true);
            }
            if g.closed_write {
                return Poll::Ready(false);
            }
            g.read_wakers.register(cx.waker());
            Poll::Pending
        })
        .await
    }

    /// Poll draining buffered bytes directly into `out` (up to `max_bytes` total), avoiding
    /// intermediate 64 KiB scratch buffers and enabling zero-copy transfer on closed buffers.
    fn poll_drain_into(&self, cx: &mut Context<'_>, out: &mut Vec<u8>, max_bytes: usize) -> Poll<bool> {
        let mut g = crate::lock_or_recover(&self.inner);
        let mut remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            g.shared_read = None;
            g.buf.clear();
            g.buf.shrink_to_fit();
            let wakers = if !g.closed_read {
                g.closed_read = true;
                g.write_wakers.take()
            } else {
                WakerList::Empty
            };
            drop(g);
            wakers.wake_all();
            self.notify_progress();
            return Poll::Ready(false);
        }

        let mut progressed = false;

        if let Some((shared, off)) = g.shared_read.as_mut() {
            let slice = shared.as_ref().as_ref();
            if *off < slice.len() {
                let n = (slice.len() - *off).min(remaining);
                out.extend_from_slice(&slice[*off..*off + n]);
                *off += n;
                remaining -= n;
                progressed = true;
                if *off >= slice.len() {
                    g.shared_read = None;
                }
            } else {
                g.shared_read = None;
            }
        }

        if remaining > 0 && !g.buf.is_empty() {
            // Zero-copy fast path: closed contiguous buffer fits entirely in `out`.
            if out.is_empty() && g.closed_write && g.buf.len() <= remaining && g.buf.as_slices().1.is_empty() {
                *out = Vec::from(std::mem::take(&mut g.buf));
                drop(g);
                self.notify_progress();
                return Poll::Ready(false);
            }
            let to_read = g.buf.len().min(remaining);
            out.reserve(to_read);
            let (front, back) = g.buf.as_slices();
            let n1 = front.len().min(to_read);
            out.extend_from_slice(&front[..n1]);
            let rem = to_read - n1;
            if rem > 0 {
                out.extend_from_slice(&back[..rem]);
            }
            g.buf.drain(..to_read);
            remaining -= to_read;
            progressed = true;
            let hw = g.high_water;
            maybe_shrink_empty_buf(&mut g.buf, hw);
        }

        if remaining == 0 {
            // Reached cap: close read end so upstream receives EPIPE instead of OOMing host.
            g.shared_read = None;
            g.buf.clear();
            g.buf.shrink_to_fit();
            let wakers = if !g.closed_read {
                g.closed_read = true;
                g.write_wakers.take()
            } else {
                WakerList::Empty
            };
            drop(g);
            wakers.wake_all();
            if progressed {
                self.notify_progress();
            }
            return Poll::Ready(false);
        }

        if progressed {
            let wakers = if g.buf.len() < g.high_water {
                g.write_wakers.take()
            } else {
                WakerList::Empty
            };
            let done = g.closed_write && g.buf.is_empty() && g.shared_read.is_none();
            drop(g);
            wakers.wake_all();
            self.notify_progress();
            return Poll::Ready(!done);
        }

        if g.closed_write {
            return Poll::Ready(false);
        }
        g.read_wakers.register(cx.waker());
        Poll::Pending
    }

    /// Drain bytes from the pipe up to `max_bytes`, closing the read end if exceeded so upstream
    /// receives `EPIPE` rather than exhausting host memory.
    pub async fn drain_bounded_async(&self, max_bytes: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while std::future::poll_fn(|cx| self.poll_drain_into(cx, &mut out, max_bytes)).await {}
        out
    }

    /// Drain all bytes from the pipe until write-end closes (capped at [`MAX_DRAIN_PIPE_BYTES`]).
    pub async fn drain_all_async(&self) -> Vec<u8> {
        self.drain_bounded_async(MAX_DRAIN_PIPE_BYTES).await
    }
}

pub enum PipeReadState {
    Data(Vec<u8>),
    Pending,
    Eof,
}

pub struct PipeReader(pub BytePipe);

impl AsyncRead for PipeReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let unfilled = buf.initialize_unfilled();
        if unfilled.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let max = unfilled.len().min(64 * 1024);
        match self.0.poll_read_slice(cx, &mut unfilled[..max]) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub struct PipeWriter(pub BytePipe);

impl AsyncWrite for PipeWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_write_slice(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.close_write();
        Poll::Ready(Ok(()))
    }
}

impl IsTerminal for BytePipe {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl StdinStream for BytePipe {
    fn async_stream(&self) -> Box<dyn AsyncRead + Send + Sync> {
        Box::new(PipeReader(self.clone()))
    }
}

impl StdoutStream for BytePipe {
    fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
        Box::new(PipeWriter(self.clone()))
    }
}

/// Align a byte cut point so multi-byte UTF-8 characters (CJK / Emoji) are never split.
pub fn align_utf8_boundary(bytes: &[u8], max_len: usize) -> usize {
    if max_len >= bytes.len() {
        return bytes.len();
    }
    let mut end = max_len;
    // Back up past any UTF-8 continuation bytes (0b10xx_xxxx)
    while end > 0 && (bytes[end] & 0b1100_0000) == 0b1000_0000 {
        end -= 1;
    }
    end
}

pub type OutputChunkCallback = Arc<dyn Fn(&[u8]) + Send + Sync>;

struct CaptureInner {
    buf: Vec<u8>,
    max_bytes: usize,
    truncated: bool,
    on_chunk: Option<OutputChunkCallback>,
}

/// Bounded UTF-8-safe output capture for top-level stdout/stderr (matching `HostByteSink`).
#[derive(Clone)]
pub struct BoundedCapture {
    inner: Arc<Mutex<CaptureInner>>,
}

impl BoundedCapture {
    pub fn new(max_bytes: usize, on_chunk: Option<OutputChunkCallback>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CaptureInner {
                buf: Vec::new(),
                max_bytes,
                truncated: false,
                on_chunk,
            })),
        }
    }

    pub fn push(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let cb = {
            let mut g = crate::lock_or_recover(&self.inner);
            if g.truncated {
                if g.on_chunk.is_none() {
                    return;
                }
            } else if g.buf.len() < g.max_bytes {
                let remaining = g.max_bytes - g.buf.len();
                if data.len() <= remaining {
                    g.buf.extend_from_slice(data);
                } else {
                    let cut = align_utf8_boundary(data, remaining);
                    g.buf.extend_from_slice(&data[..cut]);
                    g.truncated = true;
                }
            } else {
                g.truncated = true;
            }
            g.on_chunk.clone()
        };
        if let Some(f) = cb {
            f(data);
        }
    }

    /// Take ownership of the captured bytes without cloning (zero-copy handoff to N-API external buffer).
    pub fn take_bytes(&self) -> (Vec<u8>, bool) {
        let mut g = crate::lock_or_recover(&self.inner);
        (std::mem::take(&mut g.buf), g.truncated)
    }
}

struct BoundedCaptureWriter(BoundedCapture);

impl AsyncWrite for BoundedCaptureWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.push(data);
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl IsTerminal for BoundedCapture {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl StdoutStream for BoundedCapture {
    fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
        Box::new(BoundedCaptureWriter(self.clone()))
    }
}

#[cfg(test)]
mod pipe_tests {
    use super::*;

    #[tokio::test]
    async fn try_read_chunk_handles_ring_wraparound_and_drain_bounded_caps() {
        let pipe = BytePipe::new(None);
        pipe.try_write_guest_pipe(b"0123456789").unwrap();
        assert!(matches!(pipe.try_read_chunk(6), PipeReadState::Data(d) if d == b"012345"));
        pipe.try_write_guest_pipe(b"abcdef").unwrap();
        pipe.close_write();
        assert!(matches!(pipe.try_read_chunk(20), PipeReadState::Data(d) if d == b"6789abcdef"));
        assert!(matches!(pipe.try_read_chunk(4), PipeReadState::Eof));

        let pipe2 = BytePipe::new(None);
        pipe2.try_write_guest_pipe(&vec![b'x'; 2048]).unwrap();
        let drained = pipe2.drain_bounded_async(512).await;
        assert_eq!(drained.len(), 512);
        assert!(pipe2.is_read_closed());
    }

    #[tokio::test]
    async fn concurrent_writers_never_deadlock_on_full_pipe() {
        let pipe = BytePipe::with_capacity(1024, None);
        let mut writers = Vec::new();
        for i in 0..6u8 {
            let p = pipe.clone();
            writers.push(tokio::spawn(async move {
                let payload = vec![b'a' + i; 4096];
                assert!(p.write_all_async(&payload).await);
            }));
        }
        let reader_pipe = pipe.clone();
        let reader = tokio::spawn(async move { reader_pipe.drain_all_async().await });

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for w in writers {
                w.await.unwrap();
            }
            pipe.close_write();
            let all = reader.await.unwrap();
            assert_eq!(all.len(), 6 * 4096);
        })
        .await
        .expect("concurrent pipe writers must not deadlock");
    }

    #[tokio::test]
    async fn close_read_and_abort_reclaim_buffer_and_wake_blocked_writers() {
        let pipe = BytePipe::with_capacity(1024, None);
        pipe.try_write_guest_pipe(&vec![b'z'; 512 * 1024]).unwrap();
        let w1 = {
            let p = pipe.clone();
            tokio::spawn(async move { p.write_all_async(&vec![b'y'; 4096]).await })
        };
        let w2 = {
            let p = pipe.clone();
            tokio::spawn(async move { p.write_all_async(&vec![b'x'; 4096]).await })
        };
        tokio::task::yield_now().await;
        pipe.close_read();
        let (r1, r2) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            (w1.await.unwrap(), w2.await.unwrap())
        })
        .await
        .expect("blocked writers must wake immediately on close_read");
        assert!(!r1 && !r2);
        assert!(pipe.had_broken_pipe());
        let cap = crate::lock_or_recover(&pipe.inner).buf.capacity();
        assert_eq!(cap, 0, "close_read must release buffered memory immediately");
    }

    #[test]
    fn bounded_capture_does_not_append_after_utf8_boundary_truncation() {
        let cap = BoundedCapture::new(5, None);
        // "ab" (2 bytes) + "中" (3 bytes) + "文" (3 bytes) = 8 bytes.
        // Max 5 bytes -> "ab中" fits (5 bytes)? Let's test max 4 bytes:
        // "ab" (2 bytes) + "中" (3 bytes) -> boundary aligns back to 2 bytes ("ab"), truncated = true!
        let cap4 = BoundedCapture::new(4, None);
        cap4.push("ab中文".as_bytes());
        // Even though buf.len() == 2 < 4, a subsequent small chunk MUST NOT be appended out of order!
        cap4.push(b"XY");
        let (bytes, truncated) = cap4.take_bytes();
        assert!(truncated);
        assert_eq!(bytes, b"ab");

        // Exact fit without truncation still accepts no further bytes once full.
        cap.push("ab中".as_bytes());
        cap.push(b"Z");
        let (bytes2, truncated2) = cap.take_bytes();
        assert!(truncated2);
        assert_eq!(bytes2, "ab中".as_bytes());
    }

    #[tokio::test]
    async fn progress_notifier_lock_free_seq_and_zero_copy_drain() {
        let (notifier, mut rx) = ProgressNotifier::new();
        assert_eq!(notifier.seq(), 0);
        notifier.bump();
        assert_eq!(notifier.seq(), 1);
        assert_eq!(*rx.borrow_and_update(), 1);

        // Empty closed pipe drains with zero bytes and no extra capacity.
        let empty = BytePipe::from_bytes(&[]);
        let d = empty.drain_all_async().await;
        assert!(d.is_empty());
        assert_eq!(d.capacity(), 0);

        // Contiguous closed pipe transfers backing Vec cleanly.
        let payload = vec![b'k'; 128 * 1024];
        let full = BytePipe::from_bytes(&payload);
        let drained = full.drain_all_async().await;
        assert_eq!(drained.len(), payload.len());
        assert_eq!(drained, payload);

        // Shared bytes drain respects max_bytes cap and closes read end.
        let shared: Arc<dyn AsRef<[u8]> + Send + Sync> = Arc::new(vec![b's'; 4096]);
        let sp = BytePipe::from_shared_bytes(shared);
        let capped = sp.drain_bounded_async(1000).await;
        assert_eq!(capped.len(), 1000);
        assert!(sp.is_read_closed());
    }
}
