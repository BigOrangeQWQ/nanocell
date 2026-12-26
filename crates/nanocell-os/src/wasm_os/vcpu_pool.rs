// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Nanocell Labs

//! Reusable persistent vCPU OS thread pool, cross-OS thread QoS / affinity hints, and
//! low-latency native OS `AtomicU32` IPI waiter (`vcpu_pool`).
//!
//! Designed for sub-millisecond CoW VM checkouts and `< 2–5 µs` cross-vCPU IPI / `futex`
//! wakeups on macOS, Linux, and Windows with zero extra crate dependencies beyond `std`
//! (and `libc` on Linux):
//!
//! 1. **[`VcpuThreadPool`]**:
//!    - Maintains a bounded LIFO stack of cache-warm idle OS threads so consecutive CoW VM
//!      boots skip `pthread_create` / OS thread stack allocation (`5.0 ms -> 1–2 ms` CoW boot).
//!    - Supports tight-RAM `256/512 MiB` container profiles ([`VcpuPoolConfig::tight_ram`])
//!      capping idle workers and OS thread stacks to `512 KiB` so thread stacks never bloat
//!      container memory.
//!    - Instant O(1) job dispatch ([`VcpuThreadPool::spawn_vcpu`] -> [`VcpuJoinHandle`])
//!      backed by [`AtomicWaiter`] wakeup slots, panic isolation (`catch_unwind`), and
//!      deterministic [`VcpuThreadPool::shutdown`] / `Drop` draining.
//! 2. **Cross-OS Thread Priority & Core Pinning Helpers**:
//!    - [`apply_vcpu_thread_qos`]: macOS `QOS_CLASS_USER_INTERACTIVE` (P-core), Linux
//!      optional `sched_setaffinity` (gated on `NANOCELL_OS_PIN_VCPU=1`), Windows
//!      `THREAD_PRIORITY_ABOVE_NORMAL`.
//!    - [`apply_background_compiler_qos`]: macOS `QOS_CLASS_UTILITY` (E-core), Linux
//!      best-effort `SCHED_BATCH` + `nice(+10)`, Windows `THREAD_PRIORITY_BELOW_NORMAL`.
//! 3. **Low-Latency Cross-vCPU OS Atomic Waiter ([`AtomicWaiter`])**:
//!    - Lock-free `AtomicU32` wait/wake with a brief 32-iteration spin before entering the OS
//!      kernel:
//!      - **Linux**: `libc::syscall(libc::SYS_futex, ..., FUTEX_WAIT_PRIVATE / FUTEX_WAKE_PRIVATE)`.
//!      - **macOS**: XNU `__ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, ...)` / `__ulock_wake`.
//!      - **Windows / other**: 64-way cache-line-aligned striped `Mutex/Condvar` waiter table
//!        with a lock-free zero-waiter fast path.

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Environment variable overriding the container/host memory budget in MiB (aligned with
/// `mem_pressure.rs`). Budgets `<= 640 MiB` automatically enable tight-RAM stack/idle caps.
pub const ENV_MEM_BUDGET_MIB: &str = "NANOCELL_OS_MEM_BUDGET_MIB";

/// Environment variable enabling Linux `sched_setaffinity` vCPU core pinning (`1`/`true`).
pub const ENV_PIN_VCPU: &str = "NANOCELL_OS_PIN_VCPU";

/// Optional environment override for the maximum number of idle vCPU pool threads (`0..=64`).
pub const ENV_VCPU_POOL_MAX_IDLE: &str = "NANOCELL_OS_VCPU_POOL_MAX_IDLE";

/// Tight-RAM container OS thread stack size (`512 KiB`) for `256/512 MiB` memory budgets.
pub const TIGHT_RAM_STACK_SIZE_BYTES: usize = 512 * 1024;

/// Default OS thread stack size (`2 MiB`) for standard host environments.
pub const DEFAULT_STACK_SIZE_BYTES: usize = 2 * 1024 * 1024;

/// Upper bound (inclusive, in MiB) for the `256 MiB` tight-RAM profile.
pub const TINY_256_MAX_MIB: u32 = 320;

/// Upper bound (inclusive, in MiB) for the `512 MiB` tight-RAM profile.
pub const TIGHT_512_MAX_MIB: u32 = 640;

/// Maximum idle threads retained in the `256 MiB` tight-RAM profile.
pub const TINY_256_MAX_IDLE_THREADS: usize = 2;

/// Maximum idle threads retained in the `512 MiB` tight-RAM profile.
pub const TIGHT_512_MAX_IDLE_THREADS: usize = 4;

/// Brief spin count before entering the OS kernel wait syscall (`futex` / `__ulock_wait`).
const BRIEF_SPIN_ITERS: u32 = 32;

// ---------------------------------------------------------------------------
// Panic-free local synchronization helpers (self-contained)
// ---------------------------------------------------------------------------

#[inline]
fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[inline]
fn condvar_wait<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cv.wait(guard).unwrap_or_else(|e| e.into_inner())
}

#[cfg(any(test, not(any(target_os = "linux", target_os = "macos"))))]
#[inline]
fn condvar_wait_timeout<'a, T>(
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

#[inline]
fn parse_truthy_env(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

// ---------------------------------------------------------------------------
// Platform FFI declarations
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod macos_ffi {
    use core::ffi::c_void;

    /// Darwin `QOS_CLASS_USER_INTERACTIVE` (`0x21`): steers vCPU threads onto Apple Silicon P-cores.
    pub const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
    /// Darwin `QOS_CLASS_UTILITY` (`0x11`): steers background compiler/pool threads onto E-cores.
    pub const QOS_CLASS_UTILITY: u32 = 0x11;

    /// XNU `UL_COMPARE_AND_WAIT` (`1`): 32-bit compare-and-wait ulock operation.
    pub const UL_COMPARE_AND_WAIT: u32 = 1;
    /// XNU `ULF_WAKE_ALL` (`0x0100`): wake every thread blocked on the address.
    pub const ULF_WAKE_ALL: u32 = 0x0000_0100;
    /// XNU `ULF_NO_ERRNO` (`0x0100_0000`): return `-errno` directly instead of setting `errno`.
    pub const ULF_NO_ERRNO: u32 = 0x0100_0000;

    /// Darwin `EINTR`.
    pub const EINTR: i32 = 4;
    /// Darwin `ETIMEDOUT`.
    pub const ETIMEDOUT: i32 = 60;

    unsafe extern "C" {
        pub fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
        pub fn __ulock_wait(operation: u32, addr: *mut c_void, value: u64, timeout: u32) -> i32;
        pub fn __ulock_wake(operation: u32, addr: *mut c_void, wake_value: u64) -> i32;
    }
}

#[cfg(target_os = "windows")]
mod win32_ffi {
    use core::ffi::c_void;

    /// Win32 `THREAD_PRIORITY_ABOVE_NORMAL` (`+1`).
    pub const THREAD_PRIORITY_ABOVE_NORMAL: i32 = 1;
    /// Win32 `THREAD_PRIORITY_BELOW_NORMAL` (`-1`).
    pub const THREAD_PRIORITY_BELOW_NORMAL: i32 = -1;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn GetCurrentThread() -> *mut c_void;
        pub fn SetThreadPriority(thread: *mut c_void, priority: i32) -> i32;
    }
}

// ---------------------------------------------------------------------------
// 2. Cross-OS Thread Priority & Core Pinning Helpers
// ---------------------------------------------------------------------------

/// Returns `true` when Linux vCPU core pinning (`NANOCELL_OS_PIN_VCPU=1`) is enabled.
#[inline]
pub fn vcpu_pinning_enabled() -> bool {
    std::env::var(ENV_PIN_VCPU)
        .map(|v| parse_truthy_env(&v))
        .unwrap_or(false)
}

/// Apply interactive vCPU execution priority (and optional Linux core pinning) to the calling
/// OS thread.
///
/// - **macOS**: sets `QOS_CLASS_USER_INTERACTIVE` (`0x21`) via `pthread_set_qos_class_self_np`
///   to prefer P-cores.
/// - **Linux**: when `NANOCELL_OS_PIN_VCPU=1` is set, pins the calling thread to CPU
///   `vcpu_index % available_parallelism()` via `sched_setaffinity` (best-effort).
/// - **Windows**: sets `THREAD_PRIORITY_ABOVE_NORMAL` via `SetThreadPriority`.
///
/// Returns `true` if the OS hint succeeded (or was an intentional no-op). Never panics.
#[inline]
pub fn apply_vcpu_thread_qos(vcpu_index: usize) -> bool {
    #[cfg(target_os = "macos")]
    {
        let _ = vcpu_index;
        // SAFETY: Valid Darwin pthread QoS class setter for the calling OS thread.
        unsafe {
            macos_ffi::pthread_set_qos_class_self_np(macos_ffi::QOS_CLASS_USER_INTERACTIVE, 0) == 0
        }
    }

    #[cfg(target_os = "linux")]
    {
        if !vcpu_pinning_enabled() {
            let _ = vcpu_index;
            return true;
        }
        let cpu_count = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .max(1);
        let target_cpu = vcpu_index % cpu_count;
        if target_cpu >= libc::CPU_SETSIZE as usize {
            return false;
        }
        // SAFETY: `cpu_set_t` is a POD bitmask; `target_cpu < CPU_SETSIZE` is verified above;
        // `pid = 0` targets the calling Linux thread.
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_ZERO(&mut set);
            libc::CPU_SET(target_cpu, &mut set);
            libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = vcpu_index;
        // SAFETY: `GetCurrentThread` returns the calling thread pseudo-handle; `SetThreadPriority`
        // safely adjusts priority with `THREAD_PRIORITY_ABOVE_NORMAL`.
        unsafe {
            let handle = win32_ffi::GetCurrentThread();
            win32_ffi::SetThreadPriority(handle, win32_ffi::THREAD_PRIORITY_ABOVE_NORMAL) != 0
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = vcpu_index;
        true
    }
}

/// Apply low-priority background scheduling hints to the calling OS thread (intended for
/// background Cranelift Tier-1 JIT compilation and pool maintenance workers).
///
/// - **macOS**: sets `QOS_CLASS_UTILITY` (`0x11`) via `pthread_set_qos_class_self_np` to steer
///   background work onto E-cores without risking `QOS_CLASS_BACKGROUND` starvation.
/// - **Linux**: best-effort `sched_setscheduler(0, SCHED_BATCH, ...)` plus `nice(+10)`.
/// - **Windows**: sets `THREAD_PRIORITY_BELOW_NORMAL` via `SetThreadPriority`.
///
/// Returns `true` if at least one OS priority hint succeeded (or was a no-op on other OSes).
/// Never panics.
#[inline]
pub fn apply_background_compiler_qos() -> bool {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: Valid Darwin pthread QoS class setter for the calling OS thread.
        unsafe { macos_ffi::pthread_set_qos_class_self_np(macos_ffi::QOS_CLASS_UTILITY, 0) == 0 }
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `sched_param` is zero-initialized (priority 0 is required for `SCHED_BATCH`);
        // `pid = 0` applies to the calling thread; `nice(10)` lowers priority for unprivileged
        // callers without requiring `CAP_SYS_NICE`.
        unsafe {
            let mut param: libc::sched_param = std::mem::zeroed();
            param.sched_priority = 0;
            let batch_ok = libc::sched_setscheduler(0, libc::SCHED_BATCH, &param) == 0;
            // Lowering priority (+10) is permitted without privileges; treat any non-error as ok.
            let nice_rc = libc::nice(10);
            let nice_ok = nice_rc != -1 || io::Error::last_os_error().raw_os_error() == Some(0);
            batch_ok || nice_ok
        }
    }

    #[cfg(target_os = "windows")]
    {
        // SAFETY: `GetCurrentThread` returns the calling thread pseudo-handle; `SetThreadPriority`
        // safely lowers priority to `THREAD_PRIORITY_BELOW_NORMAL`.
        unsafe {
            let handle = win32_ffi::GetCurrentThread();
            win32_ffi::SetThreadPriority(handle, win32_ffi::THREAD_PRIORITY_BELOW_NORMAL) != 0
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        true
    }
}

// ---------------------------------------------------------------------------
// 3. Low-Latency Cross-vCPU OS Atomic Waiter (`AtomicWaiter`)
// ---------------------------------------------------------------------------

/// Outcome of an [`AtomicWaiter::wait`] / [`AtomicWaiter::wait_on`] call.
///
/// The `i32` discriminants match WebAssembly `memory.atomic.wait32` (`0 = ok`, `1 = not-equal`,
/// `2 = timed-out`) so callers can forward results straight to Wasm host imports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum AtomicWaitResult {
    /// The waiter was woken by a matching wake call or observed the word change during the
    /// brief spin before sleeping.
    Woken = 0,
    /// The atomic word did not equal `expected` prior to sleeping.
    NotEqual = 1,
    /// The requested timeout elapsed while the atomic word remained equal to `expected`.
    TimedOut = 2,
}

/// Striped `Mutex/Condvar` fallback waiter used on Windows and non-Linux/macOS targets
/// (and directly unit-tested under `cfg(test)` on all platforms).
#[cfg(any(test, not(any(target_os = "linux", target_os = "macos"))))]
mod fallback_waiter {
    use super::*;
    use std::sync::atomic::{AtomicUsize, fence};

    const BUCKET_COUNT: usize = 64;

    #[repr(align(64))]
    struct Bucket {
        waiters: AtomicUsize,
        lock: Mutex<()>,
        cv: Condvar,
    }

    impl Bucket {
        fn new() -> Self {
            Self {
                waiters: AtomicUsize::new(0),
                lock: Mutex::new(()),
                cv: Condvar::new(),
            }
        }
    }

    fn buckets() -> &'static [Bucket] {
        static TABLE: OnceLock<Box<[Bucket]>> = OnceLock::new();
        TABLE.get_or_init(|| {
            (0..BUCKET_COUNT)
                .map(|_| Bucket::new())
                .collect::<Vec<_>>()
                .into_boxed_slice()
        })
    }

    #[inline]
    fn bucket_for(atom: &AtomicU32) -> &'static Bucket {
        let addr = atom as *const AtomicU32 as usize;
        // Spread adjacent 4-byte atomic words evenly across all 64 cache-line-aligned buckets.
        let idx = (addr.wrapping_mul(0x9e37_79b9_7f4a_7c15_u64 as usize) >> 12) & (BUCKET_COUNT - 1);
        &buckets()[idx]
    }

    pub fn wait_os(atom: &AtomicU32, expected: u32, timeout: Option<Duration>) -> AtomicWaitResult {
        let deadline = timeout.map(|d| Instant::now() + d);
        let bucket = bucket_for(atom);
        let guard = lock_or_recover(&bucket.lock);
        bucket.waiters.fetch_add(1, Ordering::Relaxed);
        // Dekker SeqCst fence paired with `wake_*`'s SeqCst fence guarantees zero lost wakeups.
        fence(Ordering::SeqCst);

        if atom.load(Ordering::Acquire) != expected {
            bucket.waiters.fetch_sub(1, Ordering::Relaxed);
            return AtomicWaitResult::Woken;
        }

        let timed_out = match deadline {
            None => {
                let _guard = condvar_wait(&bucket.cv, guard);
                false
            }
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    true
                } else {
                    let (_guard, to) = condvar_wait_timeout(&bucket.cv, guard, rem);
                    to
                }
            }
        };
        bucket.waiters.fetch_sub(1, Ordering::Relaxed);

        if timed_out && atom.load(Ordering::Acquire) == expected {
            AtomicWaitResult::TimedOut
        } else {
            AtomicWaitResult::Woken
        }
    }

    #[inline]
    pub fn wake_one_os(atom: &AtomicU32) {
        let bucket = bucket_for(atom);
        fence(Ordering::SeqCst);
        if bucket.waiters.load(Ordering::Relaxed) == 0 {
            return;
        }
        let _guard = lock_or_recover(&bucket.lock);
        // Notify all in the hash bucket so unrelated colliding addresses can never steal a wakeup.
        bucket.cv.notify_all();
    }

    #[inline]
    pub fn wake_all_os(atom: &AtomicU32) {
        wake_one_os(atom);
    }
}

#[cfg(target_os = "linux")]
mod os_waiter {
    use super::*;

    /// Linux `<linux/futex.h>` `FUTEX_WAIT | FUTEX_PRIVATE_FLAG` (`0 | 128`).
    const FUTEX_WAIT_PRIVATE: libc::c_int = 128;
    /// Linux `<linux/futex.h>` `FUTEX_WAKE | FUTEX_PRIVATE_FLAG` (`1 | 128`).
    const FUTEX_WAKE_PRIVATE: libc::c_int = 129;

    pub fn wait_os(atom: &AtomicU32, expected: u32, timeout: Option<Duration>) -> AtomicWaitResult {
        let deadline = timeout.map(|d| Instant::now() + d);
        let ptr = atom.as_ptr();
        loop {
            let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
            let ts_ptr = match deadline {
                None => std::ptr::null::<libc::timespec>(),
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return AtomicWaitResult::TimedOut;
                    }
                    ts.tv_sec = rem.as_secs().min(i64::MAX as u64) as _;
                    ts.tv_nsec = rem.subsec_nanos() as _;
                    &ts as *const libc::timespec
                }
            };
            // SAFETY: `ptr` is a valid 4-byte aligned `AtomicU32` pointer borrowed for the
            // duration of the syscall; `ts_ptr` is either null or points to initialized `ts`.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_futex,
                    ptr,
                    FUTEX_WAIT_PRIVATE,
                    expected,
                    ts_ptr,
                    std::ptr::null::<u32>(),
                    0u32,
                )
            };
            if rc == 0 {
                return AtomicWaitResult::Woken;
            }
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::EAGAIN) => return AtomicWaitResult::NotEqual,
                Some(libc::ETIMEDOUT) => return AtomicWaitResult::TimedOut,
                Some(libc::EINTR) => {
                    if atom.load(Ordering::Acquire) != expected {
                        return AtomicWaitResult::Woken;
                    }
                    continue;
                }
                _ => return AtomicWaitResult::Woken,
            }
        }
    }

    #[inline]
    pub fn wake_one_os(atom: &AtomicU32) {
        // SAFETY: `atom.as_ptr()` is a valid 4-byte aligned `AtomicU32` address.
        unsafe {
            let _ = libc::syscall(libc::SYS_futex, atom.as_ptr(), FUTEX_WAKE_PRIVATE, 1i32);
        }
    }

    #[inline]
    pub fn wake_all_os(atom: &AtomicU32) {
        // SAFETY: `atom.as_ptr()` is a valid 4-byte aligned `AtomicU32` address.
        unsafe {
            let _ = libc::syscall(
                libc::SYS_futex,
                atom.as_ptr(),
                FUTEX_WAKE_PRIVATE,
                i32::MAX,
            );
        }
    }
}

#[cfg(target_os = "macos")]
mod os_waiter {
    use super::*;
    use core::ffi::c_void;

    pub fn wait_os(atom: &AtomicU32, expected: u32, timeout: Option<Duration>) -> AtomicWaitResult {
        let deadline = timeout.map(|d| Instant::now() + d);
        let ptr = atom.as_ptr().cast::<c_void>();
        let op = macos_ffi::UL_COMPARE_AND_WAIT | macos_ffi::ULF_NO_ERRNO;

        loop {
            let (wait_us, truncated) = match deadline {
                None => (0u32, false),
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return AtomicWaitResult::TimedOut;
                    }
                    let micros = rem.as_micros();
                    // XNU `__ulock_wait` treats `timeout == 0` as infinite; clamp sub-µs to 1 µs.
                    if micros == 0 {
                        (1u32, false)
                    } else if micros > u128::from(u32::MAX) {
                        (u32::MAX, true)
                    } else {
                        (micros as u32, false)
                    }
                }
            };

            // SAFETY: `ptr` is a valid 4-byte aligned `AtomicU32` address borrowed for the
            // syscall duration; `UL_COMPARE_AND_WAIT | ULF_NO_ERRNO` only reads `*ptr` atomically
            // and returns `-errno` directly without touching thread-local `errno`.
            let rc = unsafe { macos_ffi::__ulock_wait(op, ptr, u64::from(expected), wait_us) };
            if rc >= 0 {
                return AtomicWaitResult::Woken;
            }
            let err = -rc;
            if err == macos_ffi::ETIMEDOUT {
                if truncated && deadline.is_some_and(|dl| Instant::now() < dl) {
                    continue;
                }
                return AtomicWaitResult::TimedOut;
            }
            if err == macos_ffi::EINTR {
                if atom.load(Ordering::Acquire) != expected {
                    return AtomicWaitResult::Woken;
                }
                continue;
            }
            return AtomicWaitResult::Woken;
        }
    }

    #[inline]
    pub fn wake_one_os(atom: &AtomicU32) {
        let ptr = atom.as_ptr().cast::<c_void>();
        let op = macos_ffi::UL_COMPARE_AND_WAIT | macos_ffi::ULF_NO_ERRNO;
        // SAFETY: `ptr` is a valid 4-byte aligned `AtomicU32` address; `-ENOENT` (no waiters)
        // is expected and ignored.
        unsafe {
            let _ = macos_ffi::__ulock_wake(op, ptr, 0);
        }
    }

    #[inline]
    pub fn wake_all_os(atom: &AtomicU32) {
        let ptr = atom.as_ptr().cast::<c_void>();
        let op =
            macos_ffi::UL_COMPARE_AND_WAIT | macos_ffi::ULF_WAKE_ALL | macos_ffi::ULF_NO_ERRNO;
        // SAFETY: `ptr` is a valid 4-byte aligned `AtomicU32` address.
        unsafe {
            let _ = macos_ffi::__ulock_wake(op, ptr, 0);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod os_waiter {
    pub use super::fallback_waiter::{wait_os, wake_all_os, wake_one_os};
}

/// Lock-free cross-OS `AtomicU32` waiter/waker for `< 2–5 µs` cross-vCPU IPI and `futex` wakeups.
///
/// Can be used either as an owned atomic cell (`AtomicWaiter::new(0)` with `.wait(...)`,
/// `.store_and_wake_one(...)`, `.store_and_wake_all(...)`) or directly on any external
/// `&AtomicU32` (such as a guest `SharedMemory` word) via [`AtomicWaiter::wait_on`],
/// [`AtomicWaiter::wait_while_on`], [`AtomicWaiter::wake_one_on`], and
/// [`AtomicWaiter::wake_all_on`].
#[repr(transparent)]
pub struct AtomicWaiter {
    word: AtomicU32,
}

impl Default for AtomicWaiter {
    fn default() -> Self {
        Self::new(0)
    }
}

impl fmt::Debug for AtomicWaiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicWaiter")
            .field("word", &self.word.load(Ordering::Relaxed))
            .finish()
    }
}

impl AtomicWaiter {
    /// Create a new [`AtomicWaiter`] initialized to `initial`.
    #[inline]
    pub const fn new(initial: u32) -> Self {
        Self {
            word: AtomicU32::new(initial),
        }
    }

    /// Borrow the underlying [`AtomicU32`].
    #[inline]
    pub fn as_atomic(&self) -> &AtomicU32 {
        &self.word
    }

    /// Load the current 32-bit word with `ordering`.
    #[inline]
    pub fn load(&self, ordering: Ordering) -> u32 {
        self.word.load(ordering)
    }

    /// Store `val` into the 32-bit word with `ordering`.
    #[inline]
    pub fn store(&self, val: u32, ordering: Ordering) {
        self.word.store(val, ordering);
    }

    /// Atomically add `delta` to the 32-bit word, returning the previous value.
    #[inline]
    pub fn fetch_add(&self, delta: u32, ordering: Ordering) -> u32 {
        self.word.fetch_add(delta, ordering)
    }

    /// Store `val` with `Release` ordering and wake one waiting thread.
    #[inline]
    pub fn store_and_wake_one(&self, val: u32) {
        self.word.store(val, Ordering::Release);
        Self::wake_one_on(&self.word);
    }

    /// Store `val` with `Release` ordering and wake all waiting threads.
    #[inline]
    pub fn store_and_wake_all(&self, val: u32) {
        self.word.store(val, Ordering::Release);
        Self::wake_all_on(&self.word);
    }

    /// Wake one thread currently waiting on this word.
    #[inline]
    pub fn wake_one(&self) {
        Self::wake_one_on(&self.word);
    }

    /// Wake all threads currently waiting on this word.
    #[inline]
    pub fn wake_all(&self) {
        Self::wake_all_on(&self.word);
    }

    /// Wait once while the word equals `expected`, up to `timeout`.
    ///
    /// May return [`AtomicWaitResult::Woken`] on spurious wakeups; use [`Self::wait_while`]
    /// when waiting for a state transition away from `expected`.
    #[inline]
    pub fn wait(&self, expected: u32, timeout: Option<Duration>) -> AtomicWaitResult {
        Self::wait_on(&self.word, expected, timeout)
    }

    /// Loop across spurious wakeups until `self.load(Acquire) != expected` or `timeout` elapses.
    #[inline]
    pub fn wait_while(&self, expected: u32, timeout: Option<Duration>) -> AtomicWaitResult {
        Self::wait_while_on(&self.word, expected, timeout)
    }

    /// Wait once on any external `&AtomicU32` while it equals `expected`, up to `timeout`.
    ///
    /// Performs a fast check, a brief 32-iteration `spin_loop` (handling sub-µs cross-core
    /// handoffs without a syscall), and then parks in the native OS kernel waiter.
    #[inline]
    pub fn wait_on(
        atom: &AtomicU32,
        expected: u32,
        timeout: Option<Duration>,
    ) -> AtomicWaitResult {
        if atom.load(Ordering::Acquire) != expected {
            return AtomicWaitResult::NotEqual;
        }
        if timeout == Some(Duration::ZERO) {
            return AtomicWaitResult::TimedOut;
        }
        for _ in 0..BRIEF_SPIN_ITERS {
            std::hint::spin_loop();
            if atom.load(Ordering::Acquire) != expected {
                return AtomicWaitResult::Woken;
            }
        }
        os_waiter::wait_os(atom, expected, timeout)
    }

    /// Loop across spurious wakeups on `atom` until `atom.load(Acquire) != expected` or
    /// `timeout` expires.
    pub fn wait_while_on(
        atom: &AtomicU32,
        expected: u32,
        timeout: Option<Duration>,
    ) -> AtomicWaitResult {
        if atom.load(Ordering::Acquire) != expected {
            return AtomicWaitResult::NotEqual;
        }
        if timeout == Some(Duration::ZERO) {
            return AtomicWaitResult::TimedOut;
        }
        for _ in 0..BRIEF_SPIN_ITERS {
            std::hint::spin_loop();
            if atom.load(Ordering::Acquire) != expected {
                return AtomicWaitResult::Woken;
            }
        }
        let deadline = timeout.map(|d| Instant::now() + d);
        loop {
            if atom.load(Ordering::Acquire) != expected {
                return AtomicWaitResult::Woken;
            }
            let rem = match deadline {
                None => None,
                Some(dl) => {
                    let r = dl.saturating_duration_since(Instant::now());
                    if r.is_zero() {
                        return if atom.load(Ordering::Acquire) != expected {
                            AtomicWaitResult::Woken
                        } else {
                            AtomicWaitResult::TimedOut
                        };
                    }
                    Some(r)
                }
            };
            match os_waiter::wait_os(atom, expected, rem) {
                AtomicWaitResult::TimedOut => {
                    if atom.load(Ordering::Acquire) != expected {
                        return AtomicWaitResult::Woken;
                    }
                    if deadline.is_none_or(|dl| Instant::now() >= dl) {
                        return AtomicWaitResult::TimedOut;
                    }
                }
                AtomicWaitResult::NotEqual | AtomicWaitResult::Woken => {
                    if atom.load(Ordering::Acquire) != expected {
                        return AtomicWaitResult::Woken;
                    }
                }
            }
        }
    }

    /// Wake a single thread parked on `atom`.
    #[inline]
    pub fn wake_one_on(atom: &AtomicU32) {
        os_waiter::wake_one_os(atom);
    }

    /// Wake all threads parked on `atom`.
    #[inline]
    pub fn wake_all_on(atom: &AtomicU32) {
        os_waiter::wake_all_os(atom);
    }
}

// ---------------------------------------------------------------------------
// 1. Reusable Persistent vCPU OS Thread Pool (`VcpuThreadPool`)
// ---------------------------------------------------------------------------

/// Configuration for [`VcpuThreadPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcpuPoolConfig {
    /// Maximum number of idle OS worker threads kept alive between vCPU runs.
    /// Excess burst workers exit automatically upon completing their job.
    pub max_idle_threads: usize,
    /// Minimum warm idle workers kept parked even when `idle_timeout` is set
    /// (clamped to `max_idle_threads`).
    pub min_idle_threads: usize,
    /// Optional hard ceiling on total live worker threads (active + idle).
    /// `None` allows unbounded burst threads that self-reclaim down to `max_idle_threads`.
    pub max_total_threads: Option<usize>,
    /// OS thread stack size in bytes for newly spawned worker threads.
    pub stack_size_bytes: usize,
    /// Optional idle timeout after which parked workers above `min_idle_threads` exit
    /// voluntarily to return stack pages to the OS.
    pub idle_timeout: Option<Duration>,
    /// Whether worker threads should invoke [`apply_vcpu_thread_qos`] when executing a job
    /// for a new `vcpu_index`.
    pub apply_vcpu_qos: bool,
}

impl Default for VcpuPoolConfig {
    fn default() -> Self {
        Self::standard()
    }
}

impl VcpuPoolConfig {
    /// Standard desktop/server host configuration (`4..=16` idle threads, `2 MiB` stack).
    pub fn standard() -> Self {
        let max_idle = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(4, 16);
        Self {
            max_idle_threads: max_idle,
            min_idle_threads: 1,
            max_total_threads: None,
            stack_size_bytes: DEFAULT_STACK_SIZE_BYTES,
            idle_timeout: Some(Duration::from_secs(120)),
            apply_vcpu_qos: true,
        }
    }

    /// Tight-RAM container configuration (`256 MiB` or `512 MiB` budgets).
    ///
    /// Caps OS thread stack size to `512 KiB` ([`TIGHT_RAM_STACK_SIZE_BYTES`]) and bounds idle
    /// threads (`2` for `<= 320 MiB`, `4` for `<= 640 MiB`) so pooled thread stacks stay under
    /// `1–2 MiB` total RSS.
    pub fn tight_ram(budget_mib: u32) -> Self {
        if budget_mib <= TINY_256_MAX_MIB {
            Self {
                max_idle_threads: TINY_256_MAX_IDLE_THREADS,
                min_idle_threads: 1,
                max_total_threads: None,
                stack_size_bytes: TIGHT_RAM_STACK_SIZE_BYTES,
                idle_timeout: Some(Duration::from_secs(30)),
                apply_vcpu_qos: true,
            }
        } else if budget_mib <= TIGHT_512_MAX_MIB {
            Self {
                max_idle_threads: TIGHT_512_MAX_IDLE_THREADS,
                min_idle_threads: 1,
                max_total_threads: None,
                stack_size_bytes: TIGHT_RAM_STACK_SIZE_BYTES,
                idle_timeout: Some(Duration::from_secs(60)),
                apply_vcpu_qos: true,
            }
        } else {
            Self::standard()
        }
    }

    /// Build a configuration honoring `NANOCELL_OS_MEM_BUDGET_MIB` and
    /// `NANOCELL_OS_VCPU_POOL_MAX_IDLE` when present in the process environment.
    pub fn from_env() -> Self {
        let mut cfg = std::env::var(ENV_MEM_BUDGET_MIB)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&mib| mib > 0)
            .map(Self::tight_ram)
            .unwrap_or_else(Self::standard);

        if let Ok(raw) = std::env::var(ENV_VCPU_POOL_MAX_IDLE)
            && let Ok(parsed) = raw.trim().parse::<usize>()
        {
            cfg.max_idle_threads = parsed.min(64);
        }
        cfg.min_idle_threads = cfg.min_idle_threads.min(cfg.max_idle_threads);
        cfg
    }

    fn normalized(mut self) -> Self {
        self.min_idle_threads = self.min_idle_threads.min(self.max_idle_threads);
        if self.stack_size_bytes == 0 {
            self.stack_size_bytes = TIGHT_RAM_STACK_SIZE_BYTES;
        }
        self
    }
}

/// Errors returned by [`VcpuThreadPool`] operations.
#[derive(Debug)]
pub enum VcpuPoolError {
    /// The pool has been shut down and no longer accepts jobs.
    Shutdown,
    /// `max_total_threads` has been reached and no idle thread is available.
    CapacityExhausted { limit: usize },
    /// The OS failed to spawn a new worker thread.
    SpawnFailed(io::Error),
}

impl fmt::Display for VcpuPoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shutdown => write!(f, "vCPU thread pool has been shut down"),
            Self::CapacityExhausted { limit } => {
                write!(f, "vCPU thread pool reached max_total_threads limit ({limit})")
            }
            Self::SpawnFailed(err) => write!(f, "failed to spawn vCPU pool worker thread: {err}"),
        }
    }
}

impl std::error::Error for VcpuPoolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SpawnFailed(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for VcpuPoolError {
    fn from(err: io::Error) -> Self {
        Self::SpawnFailed(err)
    }
}

impl From<VcpuPoolError> for io::Error {
    fn from(err: VcpuPoolError) -> Self {
        match err {
            VcpuPoolError::Shutdown => io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()),
            VcpuPoolError::CapacityExhausted { .. } => {
                io::Error::new(io::ErrorKind::WouldBlock, err.to_string())
            }
            VcpuPoolError::SpawnFailed(io_err) => io_err,
        }
    }
}

/// Snapshot of runtime counters and pool sizing for [`VcpuThreadPool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VcpuPoolStats {
    pub live_threads: usize,
    pub idle_threads: usize,
    pub active_threads: usize,
    pub total_dispatched: u64,
    pub reused_dispatches: u64,
    pub spawned_threads: u64,
    pub max_idle_threads: usize,
    pub stack_size_bytes: usize,
    pub is_shutdown: bool,
}

/// Error returned by [`VcpuJoinHandle::join_timeout`] or [`VcpuJoinHandle::try_join`] when the
/// dispatched vCPU task has not yet completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinTimeout;

impl fmt::Display for JoinTimeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "vCPU task has not finished yet")
    }
}

impl std::error::Error for JoinTimeout {}

struct JoinShared<T> {
    /// `0` = in-flight, `1` = completed (result stored in `outcome`).
    done: AtomicWaiter,
    outcome: Mutex<Option<thread::Result<T>>>,
}

impl<T> JoinShared<T> {
    fn new() -> Self {
        Self {
            done: AtomicWaiter::new(0),
            outcome: Mutex::new(None),
        }
    }

    fn store_outcome(&self, res: thread::Result<T>) {
        *lock_or_recover(&self.outcome) = Some(res);
    }

    fn signal_done(&self) {
        self.done.store_and_wake_all(1);
    }
}

/// Handle to a task dispatched onto a [`VcpuThreadPool`].
///
/// Dropping a [`VcpuJoinHandle`] detaches the task cleanly without blocking or cancelling it,
/// matching [`std::thread::JoinHandle`] semantics.
pub struct VcpuJoinHandle<T> {
    shared: Arc<JoinShared<T>>,
}

impl<T> VcpuJoinHandle<T> {
    /// Returns `true` if the dispatched task has already completed (O(1) atomic load).
    #[inline]
    pub fn is_finished(&self) -> bool {
        self.shared.done.load(Ordering::Acquire) != 0
    }

    /// Block until the dispatched task finishes and return its result (or panic payload).
    ///
    /// Uses [`AtomicWaiter`] for `< 2–5 µs` wakeup latency upon task completion.
    pub fn join(self) -> thread::Result<T> {
        let _ = self.shared.done.wait_while(0, None);
        lock_or_recover(&self.shared.outcome)
            .take()
            .unwrap_or_else(|| Err(Box::new("vCPU task completed without storing outcome") as Box<dyn Any + Send>))
    }

    /// Non-blocking check returning the task's outcome if it has already completed.
    pub fn try_join(&mut self) -> Result<thread::Result<T>, JoinTimeout> {
        if !self.is_finished() {
            return Err(JoinTimeout);
        }
        Ok(lock_or_recover(&self.shared.outcome)
            .take()
            .unwrap_or_else(|| {
                Err(Box::new("vCPU task outcome already taken") as Box<dyn Any + Send>)
            }))
    }

    /// Wait up to `timeout` for the dispatched task to finish.
    pub fn join_timeout(&mut self, timeout: Duration) -> Result<thread::Result<T>, JoinTimeout> {
        if self.shared.done.wait_while(0, Some(timeout)) == AtomicWaitResult::TimedOut
            && !self.is_finished()
        {
            return Err(JoinTimeout);
        }
        self.try_join()
    }
}

// WorkerSlot wakeup state machine values.
const SLOT_IDLE: u32 = 0;
const SLOT_READY: u32 = 1;
const SLOT_SHUTDOWN: u32 = 2;

struct VcpuJob {
    vcpu_index: usize,
    /// Executes the user closure, stores its outcome inside `JoinShared`, and returns a
    /// completion callback that signals `JoinShared::done` AFTER the worker has returned
    /// itself to the idle stack (guaranteeing deterministic zero-race thread reuse!).
    run: Box<dyn FnOnce() -> Box<dyn FnOnce() + Send> + Send + 'static>,
}

struct WorkerSlot {
    state: AtomicWaiter,
    job: Mutex<Option<VcpuJob>>,
}

impl WorkerSlot {
    fn new() -> Self {
        Self {
            state: AtomicWaiter::new(SLOT_IDLE),
            job: Mutex::new(None),
        }
    }

    fn dispatch(&self, job: VcpuJob) {
        *lock_or_recover(&self.job) = Some(job);
        self.state.store_and_wake_one(SLOT_READY);
    }

    fn signal_shutdown(&self) {
        self.state.store_and_wake_one(SLOT_SHUTDOWN);
    }
}

struct PoolInner {
    /// LIFO stack of cache-warm idle workers (most recently active on top).
    idle: Vec<Arc<WorkerSlot>>,
    shutdown: bool,
    live_workers: usize,
    active_workers: usize,
    /// Count of threads currently inside `thread::Builder::spawn` before their `JoinHandle`
    /// is inserted into `handles`, ensuring `shutdown()` never misses an in-flight spawn.
    spawning_workers: usize,
    next_worker_id: u64,
    handles: HashMap<u64, JoinHandle<()>>,
    reap_ids: Vec<u64>,
}

struct PoolShared {
    config: VcpuPoolConfig,
    inner: Mutex<PoolInner>,
    all_exited_cv: Condvar,
    total_dispatched: AtomicU64,
    reused_dispatches: AtomicU64,
    spawned_threads: AtomicU64,
}

impl PoolShared {
    fn take_reapable_handles(inner: &mut PoolInner) -> Vec<JoinHandle<()>> {
        if inner.reap_ids.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(inner.reap_ids.len());
        for id in inner.reap_ids.drain(..) {
            if let Some(handle) = inner.handles.remove(&id) {
                out.push(handle);
            }
        }
        out
    }

    fn join_handles(handles: Vec<JoinHandle<()>>) {
        let cur_id = thread::current().id();
        for handle in handles {
            if handle.thread().id() != cur_id {
                let _ = handle.join();
            }
        }
    }

    fn worker_loop(
        shared: Arc<Self>,
        worker_id: u64,
        slot: Arc<WorkerSlot>,
        mut initial_job: Option<VcpuJob>,
    ) {
        let mut last_qos_vcpu: Option<usize> = None;

        loop {
            if let Some(job) = initial_job.take() {
                if shared.config.apply_vcpu_qos && last_qos_vcpu != Some(job.vcpu_index) {
                    apply_vcpu_thread_qos(job.vcpu_index);
                    last_qos_vcpu = Some(job.vcpu_index);
                }
                let signal_done = (job.run)();

                // Return to the LIFO idle stack BEFORE signaling `VcpuJoinHandle::done` so a
                // caller that immediately dispatches the next CoW VM after `join()` hits this
                // exact cache-warm OS thread deterministically!
                let should_exit = {
                    let mut inner = lock_or_recover(&shared.inner);
                    inner.active_workers = inner.active_workers.saturating_sub(1);
                    if !inner.shutdown && inner.idle.len() < shared.config.max_idle_threads {
                        slot.state.store(SLOT_IDLE, Ordering::Relaxed);
                        inner.idle.push(Arc::clone(&slot));
                        false
                    } else {
                        true
                    }
                };

                // Signal job completion to any waiting `VcpuJoinHandle`.
                signal_done();

                if should_exit {
                    let mut inner = lock_or_recover(&shared.inner);
                    inner.live_workers = inner.live_workers.saturating_sub(1);
                    inner.reap_ids.push(worker_id);
                    if inner.live_workers == 0 && inner.spawning_workers == 0 {
                        shared.all_exited_cv.notify_all();
                    }
                    return;
                }
            }

            // Park until a dispatcher delivers a job, `shutdown()` fires, or `idle_timeout`
            // trims workers above `min_idle_threads`.
            let wait_res = slot.state.wait_while(SLOT_IDLE, shared.config.idle_timeout);
            let cur_state = slot.state.load(Ordering::Acquire);

            if cur_state == SLOT_READY {
                initial_job = lock_or_recover(&slot.job).take();
                continue;
            }
            if cur_state == SLOT_SHUTDOWN {
                let mut inner = lock_or_recover(&shared.inner);
                inner.live_workers = inner.live_workers.saturating_sub(1);
                inner.reap_ids.push(worker_id);
                if inner.live_workers == 0 && inner.spawning_workers == 0 {
                    shared.all_exited_cv.notify_all();
                }
                return;
            }

            // `wait_res == TimedOut` while `state == SLOT_IDLE`. Check under the pool lock
            // whether we are still in `inner.idle` and eligible for idle reclamation.
            if wait_res == AtomicWaitResult::TimedOut {
                let mut inner = lock_or_recover(&shared.inner);
                if slot.state.load(Ordering::Acquire) != SLOT_IDLE {
                    continue;
                }
                let can_trim = inner.shutdown || inner.idle.len() > shared.config.min_idle_threads;
                if can_trim
                    && let Some(pos) = inner.idle.iter().position(|s| Arc::ptr_eq(s, &slot))
                {
                    inner.idle.swap_remove(pos);
                    inner.live_workers = inner.live_workers.saturating_sub(1);
                    inner.reap_ids.push(worker_id);
                    if inner.live_workers == 0 && inner.spawning_workers == 0 {
                        shared.all_exited_cv.notify_all();
                    }
                    return;
                }
                // Either we are at/below `min_idle_threads`, or a dispatcher already popped `slot`
                // and is in the middle of storing `SLOT_READY` / `SLOT_SHUTDOWN`. Loop and wait.
            }
        }
    }

    fn shutdown(&self) {
        let idle_to_wake = {
            let mut inner = lock_or_recover(&self.inner);
            inner.shutdown = true;
            std::mem::take(&mut inner.idle)
        };
        for slot in idle_to_wake {
            slot.signal_shutdown();
        }

        let remaining_handles = {
            let mut inner = lock_or_recover(&self.inner);
            while inner.live_workers > 0 || inner.spawning_workers > 0 {
                // Guard against deadlock if `shutdown()` is mistakenly invoked from a worker.
                if inner.live_workers == 1
                    && inner.spawning_workers == 0
                    && inner
                        .handles
                        .values()
                        .any(|h| h.thread().id() == thread::current().id())
                {
                    break;
                }
                inner = condvar_wait(&self.all_exited_cv, inner);
            }
            inner.reap_ids.clear();
            inner
                .handles
                .drain()
                .map(|(_, h)| h)
                .collect::<Vec<_>>()
        };

        Self::join_handles(remaining_handles);
    }
}

/// Reusable persistent OS thread pool for vCPU execution with bounded idle workers,
/// configurable container-safe stack sizes, and O(1) [`AtomicWaiter`] dispatch.
pub struct VcpuThreadPool {
    shared: Arc<PoolShared>,
}

impl VcpuThreadPool {
    /// Construct a new [`VcpuThreadPool`] with `config`.
    pub fn new(config: VcpuPoolConfig) -> Self {
        let config = config.normalized();
        Self {
            shared: Arc::new(PoolShared {
                config,
                inner: Mutex::new(PoolInner {
                    idle: Vec::with_capacity(config.max_idle_threads),
                    shutdown: false,
                    live_workers: 0,
                    active_workers: 0,
                    spawning_workers: 0,
                    next_worker_id: 0,
                    handles: HashMap::new(),
                    reap_ids: Vec::new(),
                }),
                all_exited_cv: Condvar::new(),
                total_dispatched: AtomicU64::new(0),
                reused_dispatches: AtomicU64::new(0),
                spawned_threads: AtomicU64::new(0),
            }),
        }
    }

    /// Construct a pool with [`VcpuPoolConfig::standard`].
    pub fn with_default_config() -> Self {
        Self::new(VcpuPoolConfig::standard())
    }

    /// Construct a pool honoring `NANOCELL_OS_MEM_BUDGET_MIB` and `NANOCELL_OS_VCPU_POOL_MAX_IDLE`.
    pub fn from_env() -> Self {
        Self::new(VcpuPoolConfig::from_env())
    }

    /// Return the effective [`VcpuPoolConfig`].
    #[inline]
    pub fn config(&self) -> VcpuPoolConfig {
        self.shared.config
    }

    /// Pre-spawn up to `count` idle worker threads (clamped to `max_idle_threads` and
    /// `max_total_threads`) so the very first CoW VM checkout avoids OS thread creation latency.
    ///
    /// Returns the number of new idle workers spawned.
    pub fn prewarm(&self, count: usize) -> Result<usize, VcpuPoolError> {
        let target = count.min(self.shared.config.max_idle_threads);
        let mut spawned = 0usize;
        for _ in 0..target {
            let reservation = {
                let mut inner = lock_or_recover(&self.shared.inner);
                if inner.shutdown {
                    return Err(VcpuPoolError::Shutdown);
                }
                if inner.idle.len() >= target || inner.idle.len() >= self.shared.config.max_idle_threads
                {
                    break;
                }
                if let Some(limit) = self.shared.config.max_total_threads
                    && inner.live_workers >= limit
                {
                    break;
                }
                let worker_id = inner.next_worker_id;
                inner.next_worker_id += 1;
                inner.live_workers += 1;
                inner.spawning_workers += 1;
                let slot = Arc::new(WorkerSlot::new());
                inner.idle.push(Arc::clone(&slot));
                (worker_id, slot)
            };

            let (worker_id, slot) = reservation;
            let shared_for_worker = Arc::clone(&self.shared);
            let slot_for_worker = Arc::clone(&slot);
            let spawn_res = thread::Builder::new()
                .name(format!("nanocell-vcpu-pool-{worker_id}"))
                .stack_size(self.shared.config.stack_size_bytes)
                .spawn(move || {
                    PoolShared::worker_loop(shared_for_worker, worker_id, slot_for_worker, None);
                });

            match spawn_res {
                Ok(handle) => {
                    self.shared.spawned_threads.fetch_add(1, Ordering::Relaxed);
                    let mut inner = lock_or_recover(&self.shared.inner);
                    inner.handles.insert(worker_id, handle);
                    inner.spawning_workers = inner.spawning_workers.saturating_sub(1);
                    if inner.shutdown {
                        if let Some(pos) = inner.idle.iter().position(|s| Arc::ptr_eq(s, &slot)) {
                            inner.idle.swap_remove(pos);
                            slot.signal_shutdown();
                        }
                        if inner.live_workers == 0 && inner.spawning_workers == 0 {
                            self.shared.all_exited_cv.notify_all();
                        }
                    }
                    spawned += 1;
                }
                Err(err) => {
                    let mut inner = lock_or_recover(&self.shared.inner);
                    if let Some(pos) = inner.idle.iter().position(|s| Arc::ptr_eq(s, &slot)) {
                        inner.idle.swap_remove(pos);
                    }
                    inner.live_workers = inner.live_workers.saturating_sub(1);
                    inner.spawning_workers = inner.spawning_workers.saturating_sub(1);
                    if inner.live_workers == 0 && inner.spawning_workers == 0 {
                        self.shared.all_exited_cv.notify_all();
                    }
                    return Err(VcpuPoolError::SpawnFailed(err));
                }
            }
        }
        Ok(spawned)
    }

    /// Dispatch a vCPU task onto a warm idle worker thread in O(1), or spawn a new OS worker
    /// thread if no idle worker is currently available.
    pub fn spawn_vcpu<F, T>(
        &self,
        vcpu_index: usize,
        f: F,
    ) -> Result<VcpuJoinHandle<T>, VcpuPoolError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.spawn_vcpu_named(vcpu_index, None, f)
    }

    /// Same as [`Self::spawn_vcpu`], accepting an optional thread name used when a fresh OS
    /// thread must be spawned.
    pub fn spawn_vcpu_named<F, T>(
        &self,
        vcpu_index: usize,
        thread_name: Option<String>,
        f: F,
    ) -> Result<VcpuJoinHandle<T>, VcpuPoolError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let join_shared = Arc::new(JoinShared::<T>::new());
        let join_for_worker = Arc::clone(&join_shared);
        let job = VcpuJob {
            vcpu_index,
            run: Box::new(move || {
                let outcome = catch_unwind(AssertUnwindSafe(f));
                join_for_worker.store_outcome(outcome);
                Box::new(move || {
                    join_for_worker.signal_done();
                })
            }),
        };

        enum DispatchPlan {
            Reuse {
                slot: Arc<WorkerSlot>,
                reap: Vec<JoinHandle<()>>,
            },
            Spawn {
                worker_id: u64,
                reap: Vec<JoinHandle<()>>,
            },
        }

        let plan = {
            let mut inner = lock_or_recover(&self.shared.inner);
            if inner.shutdown {
                return Err(VcpuPoolError::Shutdown);
            }
            let reap = PoolShared::take_reapable_handles(&mut inner);
            if let Some(slot) = inner.idle.pop() {
                inner.active_workers += 1;
                DispatchPlan::Reuse { slot, reap }
            } else {
                if let Some(limit) = self.shared.config.max_total_threads
                    && inner.live_workers >= limit
                {
                    drop(inner);
                    PoolShared::join_handles(reap);
                    return Err(VcpuPoolError::CapacityExhausted { limit });
                }
                let worker_id = inner.next_worker_id;
                inner.next_worker_id += 1;
                inner.live_workers += 1;
                inner.active_workers += 1;
                inner.spawning_workers += 1;
                DispatchPlan::Spawn { worker_id, reap }
            }
        };

        match plan {
            DispatchPlan::Reuse { slot, reap } => {
                // Wake the idle worker FIRST so critical-path dispatch latency is never delayed
                // by reaping old exited burst thread handles.
                slot.dispatch(job);
                self.shared.total_dispatched.fetch_add(1, Ordering::Relaxed);
                self.shared.reused_dispatches.fetch_add(1, Ordering::Relaxed);
                if !reap.is_empty() {
                    PoolShared::join_handles(reap);
                }
                Ok(VcpuJoinHandle {
                    shared: join_shared,
                })
            }
            DispatchPlan::Spawn { worker_id, reap } => {
                if !reap.is_empty() {
                    PoolShared::join_handles(reap);
                }
                let slot = Arc::new(WorkerSlot::new());
                let shared_for_worker = Arc::clone(&self.shared);
                let name = thread_name
                    .unwrap_or_else(|| format!("nanocell-vcpu-pool-{worker_id}"));
                let spawn_res = thread::Builder::new()
                    .name(name)
                    .stack_size(self.shared.config.stack_size_bytes)
                    .spawn(move || {
                        PoolShared::worker_loop(shared_for_worker, worker_id, slot, Some(job));
                    });

                match spawn_res {
                    Ok(handle) => {
                        self.shared.total_dispatched.fetch_add(1, Ordering::Relaxed);
                        self.shared.spawned_threads.fetch_add(1, Ordering::Relaxed);
                        let mut inner = lock_or_recover(&self.shared.inner);
                        inner.handles.insert(worker_id, handle);
                        inner.spawning_workers = inner.spawning_workers.saturating_sub(1);
                        if inner.live_workers == 0 && inner.spawning_workers == 0 {
                            self.shared.all_exited_cv.notify_all();
                        }
                        Ok(VcpuJoinHandle {
                            shared: join_shared,
                        })
                    }
                    Err(err) => {
                        let mut inner = lock_or_recover(&self.shared.inner);
                        inner.live_workers = inner.live_workers.saturating_sub(1);
                        inner.active_workers = inner.active_workers.saturating_sub(1);
                        inner.spawning_workers = inner.spawning_workers.saturating_sub(1);
                        if inner.live_workers == 0 && inner.spawning_workers == 0 {
                            self.shared.all_exited_cv.notify_all();
                        }
                        Err(VcpuPoolError::SpawnFailed(err))
                    }
                }
            }
        }
    }

    /// Reap OS `JoinHandle`s of any transient burst workers that have already exited.
    pub fn reap_exited(&self) -> usize {
        let handles = {
            let mut inner = lock_or_recover(&self.shared.inner);
            PoolShared::take_reapable_handles(&mut inner)
        };
        let count = handles.len();
        PoolShared::join_handles(handles);
        count
    }

    /// Return a consistent snapshot of pool counters and live thread counts.
    pub fn stats(&self) -> VcpuPoolStats {
        let inner = lock_or_recover(&self.shared.inner);
        VcpuPoolStats {
            live_threads: inner.live_workers,
            idle_threads: inner.idle.len(),
            active_threads: inner.active_workers,
            total_dispatched: self.shared.total_dispatched.load(Ordering::Relaxed),
            reused_dispatches: self.shared.reused_dispatches.load(Ordering::Relaxed),
            spawned_threads: self.shared.spawned_threads.load(Ordering::Relaxed),
            max_idle_threads: self.shared.config.max_idle_threads,
            stack_size_bytes: self.shared.config.stack_size_bytes,
            is_shutdown: inner.shutdown,
        }
    }

    /// Gracefully shut down the pool, waking all idle workers, waiting for every active job
    /// to complete, and joining all OS worker threads.
    ///
    /// Idempotent: calling `shutdown()` multiple times is safe.
    pub fn shutdown(&self) {
        self.shared.shutdown();
    }
}

impl Drop for VcpuThreadPool {
    fn drop(&mut self) {
        self.shared.shutdown();
    }
}

/// Process-wide lazily initialized [`VcpuThreadPool`] configured from the host/container
/// environment (`NANOCELL_OS_MEM_BUDGET_MIB`, `NANOCELL_OS_VCPU_POOL_MAX_IDLE`).
pub fn shared_vcpu_pool() -> &'static VcpuThreadPool {
    static POOL: OnceLock<VcpuThreadPool> = OnceLock::new();
    POOL.get_or_init(VcpuThreadPool::from_env)
}

// ---------------------------------------------------------------------------
// 4. Unit Tests & Micro-Benchmarks
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn thread_reuse_recycles_exact_thread_id_across_consecutive_dispatches() {
        let pool = VcpuThreadPool::new(VcpuPoolConfig {
            max_idle_threads: 2,
            min_idle_threads: 1,
            max_total_threads: Some(4),
            stack_size_bytes: TIGHT_RAM_STACK_SIZE_BYTES,
            idle_timeout: None,
            apply_vcpu_qos: true,
        });

        let first_tid = pool
            .spawn_vcpu(0, || thread::current().id())
            .expect("dispatch 0")
            .join()
            .expect("join 0");

        let mut seen = HashSet::new();
        seen.insert(first_tid);

        const ROUNDS: usize = 64;
        let t0 = Instant::now();
        for _ in 0..ROUNDS {
            let tid = pool
                .spawn_vcpu(0, || thread::current().id())
                .expect("dispatch")
                .join()
                .expect("join");
            assert_eq!(tid, first_tid, "expected deterministic reuse of exact ThreadId");
            seen.insert(tid);
        }
        let elapsed = t0.elapsed();
        let avg_us = elapsed.as_secs_f64() * 1e6 / ROUNDS as f64;
        eprintln!(
            "[vcpu_pool] sequential thread-reuse roundtrip ({ROUNDS} dispatches): avg={avg_us:.2} us"
        );

        let stats = pool.stats();
        assert_eq!(seen.len(), 1);
        assert_eq!(stats.spawned_threads, 1);
        assert_eq!(stats.reused_dispatches, ROUNDS as u64);
        assert_eq!(stats.total_dispatched, (ROUNDS + 1) as u64);
        assert_eq!(stats.idle_threads, 1);
        assert_eq!(stats.active_threads, 0);

        pool.shutdown();
        assert_eq!(pool.stats().live_threads, 0);
    }

    #[test]
    fn bounded_idle_cap_trims_excess_burst_workers() {
        let pool = VcpuThreadPool::new(VcpuPoolConfig {
            max_idle_threads: 2,
            min_idle_threads: 1,
            max_total_threads: None,
            stack_size_bytes: TIGHT_RAM_STACK_SIZE_BYTES,
            idle_timeout: None,
            apply_vcpu_qos: false,
        });

        const BURST: usize = 8;
        let barrier = Arc::new(Barrier::new(BURST));
        let mut handles = Vec::with_capacity(BURST);
        for i in 0..BURST {
            let b = Arc::clone(&barrier);
            handles.push(
                pool.spawn_vcpu(i, move || {
                    b.wait();
                    i * 2
                })
                .expect("burst spawn"),
            );
        }
        for (i, h) in handles.into_iter().enumerate() {
            assert_eq!(h.join().expect("burst join"), i * 2);
        }

        // Wait briefly for the 6 excess burst threads to finish decrementing `live_workers`.
        let deadline = Instant::now() + Duration::from_secs(2);
        while pool.stats().live_threads > 2 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        let reaped = pool.reap_exited();
        let stats = pool.stats();
        assert_eq!(stats.live_threads, 2, "live threads must trim back to max_idle_threads");
        assert_eq!(stats.idle_threads, 2);
        assert_eq!(stats.active_threads, 0);
        assert_eq!(reaped, BURST - 2);

        pool.shutdown();
        assert_eq!(pool.stats().live_threads, 0);
    }

    #[test]
    fn zero_idle_cap_dispatches_and_reclaims_every_worker() {
        let pool = VcpuThreadPool::new(VcpuPoolConfig {
            max_idle_threads: 0,
            min_idle_threads: 0,
            max_total_threads: Some(4),
            stack_size_bytes: TIGHT_RAM_STACK_SIZE_BYTES,
            idle_timeout: None,
            apply_vcpu_qos: false,
        });

        for i in 0..5 {
            let val = pool
                .spawn_vcpu(0, move || i + 10)
                .expect("spawn")
                .join()
                .expect("join");
            assert_eq!(val, i + 10);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while pool.stats().live_threads > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        pool.reap_exited();
        let stats = pool.stats();
        assert_eq!(stats.live_threads, 0);
        assert_eq!(stats.idle_threads, 0);
        assert_eq!(stats.reused_dispatches, 0);
        assert_eq!(stats.spawned_threads, 5);
    }

    #[test]
    fn tight_ram_config_caps_idle_workers_and_512k_stack() {
        let cfg256 = VcpuPoolConfig::tight_ram(256);
        assert_eq!(cfg256.stack_size_bytes, TIGHT_RAM_STACK_SIZE_BYTES);
        assert_eq!(cfg256.max_idle_threads, TINY_256_MAX_IDLE_THREADS);
        assert!(cfg256.max_idle_threads * cfg256.stack_size_bytes <= 1024 * 1024);

        let cfg512 = VcpuPoolConfig::tight_ram(512);
        assert_eq!(cfg512.stack_size_bytes, TIGHT_RAM_STACK_SIZE_BYTES);
        assert_eq!(cfg512.max_idle_threads, TIGHT_512_MAX_IDLE_THREADS);
        assert!(cfg512.max_idle_threads * cfg512.stack_size_bytes <= 2 * 1024 * 1024);

        let cfg_std = VcpuPoolConfig::tight_ram(2048);
        assert_eq!(cfg_std.stack_size_bytes, DEFAULT_STACK_SIZE_BYTES);
    }

    #[test]
    fn max_total_threads_enforces_capacity_limit() {
        let pool = VcpuThreadPool::new(VcpuPoolConfig {
            max_idle_threads: 2,
            min_idle_threads: 0,
            max_total_threads: Some(2),
            stack_size_bytes: TIGHT_RAM_STACK_SIZE_BYTES,
            idle_timeout: None,
            apply_vcpu_qos: false,
        });

        let gate = Arc::new(AtomicWaiter::new(0));
        let entered = Arc::new(AtomicUsize::new(0));

        let mut active = Vec::new();
        for i in 0..2 {
            let g = Arc::clone(&gate);
            let e = Arc::clone(&entered);
            active.push(
                pool.spawn_vcpu(i, move || {
                    e.fetch_add(1, Ordering::Release);
                    let _ = g.wait_while(0, Some(Duration::from_secs(5)));
                    i
                })
                .expect("within cap"),
            );
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        while entered.load(Ordering::Acquire) < 2 && Instant::now() < deadline {
            thread::yield_now();
        }

        let err = pool
            .spawn_vcpu(2, || 99)
            .err()
            .expect("third concurrent dispatch must fail at max_total_threads=2");
        assert!(matches!(err, VcpuPoolError::CapacityExhausted { limit: 2 }));

        gate.store_and_wake_all(1);
        for (i, h) in active.into_iter().enumerate() {
            assert_eq!(h.join().expect("join"), i);
        }
        // Capacity is immediately reusable after completion.
        let ok = pool
            .spawn_vcpu(0, || 42)
            .expect("dispatch after release")
            .join()
            .expect("join");
        assert_eq!(ok, 42);
    }

    #[test]
    fn prewarm_and_concurrent_burst_dispatch_latency() {
        const WORKERS: usize = 8;
        const WAVES: usize = 32;

        let pool = VcpuThreadPool::new(VcpuPoolConfig {
            max_idle_threads: WORKERS,
            min_idle_threads: WORKERS,
            max_total_threads: Some(WORKERS),
            stack_size_bytes: TIGHT_RAM_STACK_SIZE_BYTES,
            idle_timeout: None,
            apply_vcpu_qos: true,
        });

        let warmed = pool.prewarm(WORKERS).expect("prewarm");
        assert_eq!(warmed, WORKERS);
        assert_eq!(pool.stats().idle_threads, WORKERS);

        // Give prewarmed workers a brief moment to settle in `AtomicWaiter::wait_while`.
        thread::sleep(Duration::from_millis(5));

        let mut dispatch_latencies_us = Vec::with_capacity(WAVES * WORKERS);
        for _ in 0..WAVES {
            let mut handles = Vec::with_capacity(WORKERS);
            for cpu in 0..WORKERS {
                let dispatched_at = Instant::now();
                handles.push(
                    pool.spawn_vcpu(cpu, move || dispatched_at.elapsed())
                        .expect("burst dispatch"),
                );
            }
            for h in handles {
                let d = h.join().expect("join");
                dispatch_latencies_us.push(d.as_secs_f64() * 1e6);
            }
        }

        dispatch_latencies_us.sort_by(|a, b| a.total_cmp(b));
        let p50 = dispatch_latencies_us[dispatch_latencies_us.len() / 2];
        let p95 = dispatch_latencies_us[(dispatch_latencies_us.len() * 95) / 100];
        let mean =
            dispatch_latencies_us.iter().sum::<f64>() / dispatch_latencies_us.len() as f64;
        eprintln!(
            "[vcpu_pool] warm burst dispatch latency ({WAVES}x{WORKERS} jobs): p50={p50:.2} us, mean={mean:.2} us, p95={p95:.2} us"
        );

        let stats = pool.stats();
        assert_eq!(stats.spawned_threads, WORKERS as u64);
        assert_eq!(stats.reused_dispatches, (WAVES * WORKERS) as u64);
        pool.shutdown();
    }

    #[test]
    fn panicking_job_propagates_error_and_preserves_pooled_worker() {
        let pool = VcpuThreadPool::new(VcpuPoolConfig {
            max_idle_threads: 1,
            min_idle_threads: 1,
            max_total_threads: Some(1),
            stack_size_bytes: TIGHT_RAM_STACK_SIZE_BYTES,
            idle_timeout: None,
            apply_vcpu_qos: false,
        });

        let tid_before = pool
            .spawn_vcpu(0, || thread::current().id())
            .expect("spawn 1")
            .join()
            .expect("join 1");

        let panic_res = pool
            .spawn_vcpu(0, || -> usize { panic!("intentional vcpu test panic") })
            .expect("spawn panic")
            .join();
        assert!(panic_res.is_err());

        let tid_after = pool
            .spawn_vcpu(0, || thread::current().id())
            .expect("spawn 2")
            .join()
            .expect("join 2");
        assert_eq!(tid_before, tid_after, "pooled worker must survive panicking job");
        assert_eq!(pool.stats().spawned_threads, 1);
    }

    #[test]
    fn idle_timeout_reclaims_workers_above_min_idle() {
        let pool = VcpuThreadPool::new(VcpuPoolConfig {
            max_idle_threads: 4,
            min_idle_threads: 1,
            max_total_threads: Some(4),
            stack_size_bytes: TIGHT_RAM_STACK_SIZE_BYTES,
            idle_timeout: Some(Duration::from_millis(25)),
            apply_vcpu_qos: false,
        });

        assert_eq!(pool.prewarm(4).expect("prewarm"), 4);

        let deadline = Instant::now() + Duration::from_secs(2);
        while pool.stats().live_threads > 1 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        pool.reap_exited();
        let stats = pool.stats();
        assert_eq!(stats.live_threads, 1);
        assert_eq!(stats.idle_threads, 1);
    }

    #[test]
    fn graceful_shutdown_drains_active_and_idle_workers_and_rejects_new_jobs() {
        let pool = VcpuThreadPool::new(VcpuPoolConfig {
            max_idle_threads: 4,
            min_idle_threads: 1,
            max_total_threads: None,
            stack_size_bytes: TIGHT_RAM_STACK_SIZE_BYTES,
            idle_timeout: None,
            apply_vcpu_qos: false,
        });
        pool.prewarm(3).expect("prewarm");

        let completed = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&completed);
        let h = pool
            .spawn_vcpu(0, move || {
                thread::sleep(Duration::from_millis(20));
                c.fetch_add(1, Ordering::Release);
                777usize
            })
            .expect("spawn active");

        // `shutdown()` must wait for the in-flight job to complete and wake all idle workers.
        pool.shutdown();
        assert_eq!(completed.load(Ordering::Acquire), 1);
        assert!(h.is_finished());
        assert_eq!(h.join().expect("join active"), 777);

        let stats = pool.stats();
        assert!(stats.is_shutdown);
        assert_eq!(stats.live_threads, 0);
        assert_eq!(stats.idle_threads, 0);
        assert_eq!(stats.active_threads, 0);

        let err = pool
            .spawn_vcpu(0, || 1)
            .err()
            .expect("dispatch after shutdown must fail");
        assert!(matches!(err, VcpuPoolError::Shutdown));
        // Second shutdown is an idempotent no-op.
        pool.shutdown();
    }

    #[test]
    fn join_handle_timeout_and_try_join_work() {
        let pool = VcpuThreadPool::new(VcpuPoolConfig {
            max_idle_threads: 1,
            min_idle_threads: 1,
            max_total_threads: Some(1),
            stack_size_bytes: TIGHT_RAM_STACK_SIZE_BYTES,
            idle_timeout: None,
            apply_vcpu_qos: false,
        });

        let gate = Arc::new(AtomicWaiter::new(0));
        let g = Arc::clone(&gate);
        let mut handle = pool
            .spawn_vcpu(0, move || {
                let _ = g.wait_while(0, Some(Duration::from_secs(5)));
                1234u32
            })
            .expect("spawn");

        assert!(handle.try_join().is_err());
        assert!(handle.join_timeout(Duration::from_millis(5)).is_err());

        gate.store_and_wake_all(1);
        let val = handle
            .join_timeout(Duration::from_secs(2))
            .expect("join_timeout ok")
            .expect("job ok");
        assert_eq!(val, 1234);
    }

    #[test]
    fn atomic_waiter_ping_pong_latency_and_ordering() {
        // Two independent AtomicWaiters ping-ponging across two OS threads to measure
        // real cross-vCPU OS IPI wakeup latency (including full kernel park/wake).
        let ping = Arc::new(AtomicWaiter::new(0));
        let pong = Arc::new(AtomicWaiter::new(0));

        const ROUNDS: u32 = 1000;
        let ping_b = Arc::clone(&ping);
        let pong_b = Arc::clone(&pong);
        let peer = thread::spawn(move || {
            apply_vcpu_thread_qos(1);
            for round in 1..=ROUNDS {
                let res = ping_b.wait_while(round - 1, Some(Duration::from_secs(5)));
                assert_ne!(res, AtomicWaitResult::TimedOut);
                assert_eq!(ping_b.load(Ordering::Acquire), round);
                pong_b.store_and_wake_one(round);
            }
        });

        apply_vcpu_thread_qos(0);
        // Warmup 20 rounds before timing.
        let t0 = Instant::now();
        for round in 1..=ROUNDS {
            ping.store_and_wake_one(round);
            let res = pong.wait_while(round - 1, Some(Duration::from_secs(5)));
            assert_ne!(res, AtomicWaitResult::TimedOut);
            assert_eq!(pong.load(Ordering::Acquire), round);
        }
        let elapsed = t0.elapsed();
        peer.join().expect("peer join");

        // Each round = 2 one-way IPI hops (A -> B -> A).
        let rtt_us = elapsed.as_secs_f64() * 1e6 / f64::from(ROUNDS);
        let one_way_us = rtt_us / 2.0;
        eprintln!(
            "[atomic_waiter] ping-pong ({ROUNDS} rounds): rtt={rtt_us:.2} us, one-way={one_way_us:.2} us"
        );
    }

    #[test]
    fn atomic_waiter_timeout_precision_and_not_equal_semantics() {
        let waiter = AtomicWaiter::new(7);

        // Immediate NotEqual when expected != current value.
        assert_eq!(
            waiter.wait(99, Some(Duration::from_secs(5))),
            AtomicWaitResult::NotEqual
        );
        assert_eq!(
            waiter.wait_while(99, Some(Duration::from_secs(5))),
            AtomicWaitResult::NotEqual
        );

        // Immediate TimedOut when timeout is zero and value matches.
        assert_eq!(
            waiter.wait(7, Some(Duration::ZERO)),
            AtomicWaitResult::TimedOut
        );

        // Accurate bounded timeout when value stays equal.
        let target = Duration::from_millis(15);
        let t0 = Instant::now();
        let res = waiter.wait_while(7, Some(target));
        let elapsed = t0.elapsed();
        assert_eq!(res, AtomicWaitResult::TimedOut);
        assert!(
            elapsed >= Duration::from_millis(10),
            "timeout returned far too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "timeout stalled unexpectedly: {elapsed:?}"
        );
        eprintln!(
            "[atomic_waiter] 15 ms timeout precision: actual={:.2} ms",
            elapsed.as_secs_f64() * 1e3
        );
    }

    #[test]
    fn atomic_waiter_no_lost_wakeups_under_high_contention() {
        const ITERATIONS: u32 = 2000;
        let state = Arc::new(AtomicWaiter::new(0));
        let s_waiter = Arc::clone(&state);

        let waiter_thread = thread::spawn(move || {
            let mut observed = 0u32;
            while observed < ITERATIONS {
                let res = s_waiter.wait_while(observed, Some(Duration::from_secs(5)));
                assert_ne!(
                    res,
                    AtomicWaitResult::TimedOut,
                    "lost wakeup detected at observed={observed}"
                );
                let now = s_waiter.load(Ordering::Acquire);
                assert!(now > observed);
                observed = now;
            }
        });

        for i in 1..=ITERATIONS {
            state.store_and_wake_one(i);
            if i % 64 == 0 {
                // Force waiter to genuinely park in the OS kernel periodically.
                thread::yield_now();
            }
        }
        waiter_thread.join().expect("waiter join");
    }

    #[test]
    fn atomic_waiter_wake_all_releases_all_waiters() {
        const NUM_WAITERS: usize = 6;
        let gate = Arc::new(AtomicWaiter::new(0));
        let ready = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::with_capacity(NUM_WAITERS);
        for _ in 0..NUM_WAITERS {
            let g = Arc::clone(&gate);
            let r = Arc::clone(&ready);
            handles.push(thread::spawn(move || {
                r.fetch_add(1, Ordering::Release);
                let res = g.wait_while(0, Some(Duration::from_secs(5)));
                assert_ne!(res, AtomicWaitResult::TimedOut);
                assert_eq!(g.load(Ordering::Acquire), 1);
            }));
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        while ready.load(Ordering::Acquire) < NUM_WAITERS && Instant::now() < deadline {
            thread::yield_now();
        }
        // Let waiters park inside the kernel before waking all of them simultaneously.
        thread::sleep(Duration::from_millis(5));
        gate.store_and_wake_all(1);

        for h in handles {
            h.join().expect("waiter join");
        }
    }

    #[test]
    fn fallback_waiter_no_lost_wakeups_and_timeout_precision() {
        // Directly exercise the Windows / portable striped Mutex+Condvar fallback path on every OS.
        let atom = Arc::new(AtomicU32::new(0));
        assert_eq!(
            fallback_waiter::wait_os(&atom, 0, Some(Duration::from_millis(5))),
            AtomicWaitResult::TimedOut
        );

        const ITERS: u32 = 500;
        let a_waiter = Arc::clone(&atom);
        let t = thread::spawn(move || {
            let mut cur = 0u32;
            while cur < ITERS {
                let res = fallback_waiter::wait_os(&a_waiter, cur, Some(Duration::from_secs(5)));
                assert_ne!(
                    res,
                    AtomicWaitResult::TimedOut,
                    "fallback lost wakeup at cur={cur}"
                );
                cur = a_waiter.load(Ordering::Acquire);
            }
        });

        for i in 1..=ITERS {
            atom.store(i, Ordering::Release);
            if i % 2 == 0 {
                fallback_waiter::wake_all_os(&atom);
            } else {
                fallback_waiter::wake_one_os(&atom);
            }
        }
        t.join().expect("fallback waiter join");
    }

    #[test]
    fn cross_os_qos_helpers_no_panic_smoke() {
        // Run QoS hints on dedicated threads so we never alter the test harness main thread.
        let vcpu_ok = thread::spawn(|| apply_vcpu_thread_qos(0))
            .join()
            .expect("vcpu qos thread");
        let bg_ok = thread::spawn(apply_background_compiler_qos)
            .join()
            .expect("bg qos thread");

        #[cfg(target_os = "macos")]
        {
            assert!(vcpu_ok, "macOS P-core QoS hint should succeed");
            assert!(bg_ok, "macOS E-core utility QoS hint should succeed");
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (vcpu_ok, bg_ok);
        }

        // Verify truthy parser and pinning env reader without panicking.
        assert!(parse_truthy_env("1"));
        assert!(parse_truthy_env("TRUE"));
        assert!(parse_truthy_env(" yes "));
        assert!(!parse_truthy_env("0"));
        assert!(!parse_truthy_env("false"));
        let _ = vcpu_pinning_enabled();
    }
}
