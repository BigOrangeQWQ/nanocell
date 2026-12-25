//! Panic-free synchronization, bounded queues, worker permits, and CSPRNG helpers
//! shared across the `wasm-os` backend.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

/// Acquire a mutex guard, recovering cleanly if a previous holder panicked.
pub(crate) fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Acquire an `RwLock` read guard, recovering cleanly if poisoned.
pub(crate) fn read_or_recover<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|e| e.into_inner())
}

/// Acquire an `RwLock` write guard, recovering cleanly if poisoned.
pub(crate) fn write_or_recover<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|e| e.into_inner())
}

/// Wait on a `Condvar` without panicking on poison.
pub(crate) fn condvar_wait<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cv.wait(guard).unwrap_or_else(|e| e.into_inner())
}

/// Wait on a `Condvar` with a timeout without panicking on poison.
pub(crate) fn condvar_wait_timeout<'a, T>(
    cv: &Condvar,
    guard: MutexGuard<'a, T>,
    dur: Duration,
) -> (MutexGuard<'a, T>, bool) {
    match cv.wait_timeout(guard, dur) {
        Ok((g, res)) => (g, res.timed_out()),
        Err(e) => {
            let (g, res) = e.into_inner();
            (g, res.timed_out())
        }
    }
}

/// Fill `dst` with cryptographically strong random bytes from the OS CSPRNG.
/// Returns an error if the OS entropy source fails (never falls back to a weak PRNG).
pub(crate) fn fill_random_strict(dst: &mut [u8]) -> std::io::Result<()> {
    getrandom::fill(dst).map_err(|e| std::io::Error::other(format!("OS CSPRNG unavailable: {e}")))
}

/// Fill `dst` with best-effort random bytes for non-security uses (temp filenames,
/// non-cryptographic IDs, TCP ISS fallback), falling back to an atomic time-mixed
/// PRNG if the OS entropy source transiently fails.
pub(crate) fn fill_random_best_effort(dst: &mut [u8]) {
    if getrandom::fill(dst).is_ok() {
        return;
    }
    static COUNTER: AtomicUsize = AtomicUsize::new(1);
    let mut state = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15)
        ^ (COUNTER.fetch_add(1, Ordering::Relaxed) as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    for chunk in dst.chunks_mut(8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

/// Bounded concurrency counter whose permits stay live until the worker exits.
#[derive(Default)]
pub(crate) struct Workers(AtomicUsize);

impl Workers {
    pub(crate) fn acquire(self: &Arc<Self>, limit: usize) -> Option<WorkerPermit> {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            match self
                .0
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(WorkerPermit(Arc::clone(self))),
                Err(actual) => cur = actual,
            }
        }
    }

    pub(crate) fn wait_zero(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while self.0.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

pub(crate) struct WorkerPermit(Arc<Workers>);

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::Release);
    }
}

/// Bounded packet/frame queue preventing runaway host memory growth if the guest stalls.
#[derive(Default)]
pub(crate) struct FrameQueue {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl FrameQueue {
    const MAX_FRAMES: usize = 512;
    const MAX_BYTES: usize = 2 << 20;
    const ORDERED_CTRL_FRAME_SLACK: usize = 128;
    const ORDERED_CTRL_BYTE_SLACK: usize = 16 * 1024;

    pub(crate) fn can_push(&self, len: usize) -> bool {
        self.frames.len() < Self::MAX_FRAMES && len <= Self::MAX_BYTES.saturating_sub(self.bytes)
    }

    pub(crate) fn push(&mut self, frame: Vec<u8>) -> bool {
        if !self.can_push(frame.len()) {
            return false;
        }
        self.bytes += frame.len();
        self.frames.push_back(frame);
        true
    }

    /// Enqueue a small stream-ordered control frame (such as `OP_SHUTDOWN`) behind
    /// pending data frames so it cannot overtake earlier `OP_RW` payloads even when
    /// the data queue is at its regular cap.
    pub(crate) fn push_ordered_ctrl(&mut self, frame: Vec<u8>) -> bool {
        let max_frames = Self::MAX_FRAMES + Self::ORDERED_CTRL_FRAME_SLACK;
        let max_bytes = Self::MAX_BYTES + Self::ORDERED_CTRL_BYTE_SLACK;
        if self.frames.len() >= max_frames || frame.len() > max_bytes.saturating_sub(self.bytes) {
            return false;
        }
        self.bytes += frame.len();
        self.frames.push_back(frame);
        true
    }

    pub(crate) fn front(&self) -> Option<&Vec<u8>> {
        self.frames.front()
    }

    pub(crate) fn pop_front(&mut self) -> Option<Vec<u8>> {
        let frame = self.frames.pop_front()?;
        self.bytes = self.bytes.saturating_sub(frame.len());
        Some(frame)
    }

    pub(crate) fn clear(&mut self) {
        self.frames.clear();
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_queue_enforces_frame_and_byte_caps() {
        let mut q = FrameQueue::default();
        assert!(q.can_push(1024));
        assert!(!q.push(vec![0u8; FrameQueue::MAX_BYTES + 1]));
        for _ in 0..FrameQueue::MAX_FRAMES {
            assert!(q.push(vec![1u8; 4]));
        }
        assert!(!q.push(vec![1u8; 4]));
        assert_eq!(q.pop_front().unwrap().len(), 4);
        assert!(q.push(vec![2u8; 4]));
        q.clear();
        assert!(q.front().is_none());
        assert!(q.push(vec![3u8; FrameQueue::MAX_BYTES]));
    }

    #[test]
    fn workers_enforce_limit_and_release_on_drop() {
        let w = Arc::new(Workers::default());
        let p1 = w.acquire(2).unwrap();
        let p2 = w.acquire(2).unwrap();
        assert!(w.acquire(2).is_none());
        drop(p1);
        let p3 = w.acquire(2).unwrap();
        drop(p2);
        drop(p3);
        w.wait_zero(Duration::from_millis(100));
    }
}
