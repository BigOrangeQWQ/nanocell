use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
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
    tx: Arc<watch::Sender<u64>>,
}

impl ProgressNotifier {
    pub fn new() -> (Self, watch::Receiver<u64>) {
        let (tx, rx) = watch::channel(0u64);
        (Self { tx: Arc::new(tx) }, rx)
    }

    pub fn bump(&self) {
        self.tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub fn seq(&self) -> u64 {
        *self.tx.borrow()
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
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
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
                read_waker: None,
                write_waker: None,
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
                read_waker: None,
                write_waker: None,
            })),
            notifier: None,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let pipe = Self::with_capacity(bytes.len().max(PIPE_HIGH_WATER), None);
        if !bytes.is_empty() {
            let mut g = crate::lock_or_recover(&pipe.inner);
            g.buf.extend(bytes);
        }
        pipe.close_write();
        pipe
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
        if let Some(w) = g.read_waker.take() {
            w.wake();
        }
        drop(g);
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
        if let Some(w) = g.read_waker.take() {
            w.wake();
        }
        drop(g);
        self.notify_progress();
        Ok(())
    }

    pub fn close_write(&self) {
        let mut g = crate::lock_or_recover(&self.inner);
        if !g.closed_write {
            g.closed_write = true;
            if let Some(w) = g.read_waker.take() {
                w.wake();
            }
            drop(g);
            self.notify_progress();
        }
    }

    pub fn close_read(&self) {
        let mut g = crate::lock_or_recover(&self.inner);
        g.shared_read = None;
        if !g.closed_read {
            g.closed_read = true;
            if let Some(w) = g.write_waker.take() {
                w.wake();
            }
            drop(g);
            self.notify_progress();
        }
    }

    pub fn abort(&self) {
        let mut g = crate::lock_or_recover(&self.inner);
        g.shared_read = None;
        g.closed_write = true;
        g.closed_read = true;
        if let Some(w) = g.read_waker.take() {
            w.wake();
        }
        if let Some(w) = g.write_waker.take() {
            w.wake();
        }
        drop(g);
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
            let mut out = vec![0u8; n];
            let (front, back) = g.buf.as_slices();
            let n1 = front.len().min(n);
            out[..n1].copy_from_slice(&front[..n1]);
            let rem = n - n1;
            if rem > 0 {
                out[n1..n].copy_from_slice(&back[..rem]);
            }
            g.buf.drain(..n);
            if g.buf.len() < g.high_water {
                if let Some(w) = g.write_waker.take() {
                    w.wake();
                }
            }
            drop(g);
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
            if g.buf.len() < g.high_water {
                if let Some(w) = g.write_waker.take() {
                    w.wake();
                }
            }
            drop(g);
            self.notify_progress();
            return Poll::Ready(Ok(to_read));
        }
        if g.closed_write {
            return Poll::Ready(Ok(0));
        }
        g.read_waker = Some(cx.waker().clone());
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
            g.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let avail = (g.high_water - g.buf.len()).max(1);
        let n = data.len().min(avail);
        g.buf.extend(&data[..n]);
        if let Some(w) = g.read_waker.take() {
            w.wake();
        }
        drop(g);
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
            g.read_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Drain bytes from the pipe up to `max_bytes`, closing the read end if exceeded so upstream
    /// receives `EPIPE` rather than exhausting host memory.
    pub async fn drain_bounded_async(&self, max_bytes: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            if out.len() >= max_bytes {
                self.close_read();
                break;
            }
            let remaining = max_bytes - out.len();
            let read_len = buf.len().min(remaining);
            let res = std::future::poll_fn(|cx| self.poll_read_slice(cx, &mut buf[..read_len])).await;
            match res {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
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
            if g.buf.len() < g.max_bytes {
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
}
