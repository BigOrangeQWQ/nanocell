// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! Wave 17 Correctness Suite B (`nanocell-os`):
//! Adversarial OS / 9P / VFS Security / Concurrency / Persistence / Clock / Streaming
//! correctness integration tests over live Linux 7.4 (`unkernel.wasm`) and `nanocell-os`
//! public APIs.
//!
//! Covers key invariants across Wave 5 -> Wave 17:
//! 1. `PolicyVfs` security boundary under live 9P (`TREAD_SMALL`/`TWRITE_SMALL`/`TREADDIRPLUS`,
//!    `RwLock` concurrent reads, `Rw`/`Ro`/`List`/`Deny`, host symlink escapes, `..` traversal,
//!    symlink loops, `copy_file_range`, and mid-session `SharedFsPolicy` tightening).
//! 2. `VfsStageMirror` NO-OP byte-exactness and sub-50ms external host edit detection (including
//!    same-size + preserved-mtime racy-clean window edits).
//! 3. Multi-process isolation: rapid pipelines, `fork()` COW isolation, `mprotect()` 4 KiB
//!    sub-page fault precision, `madvise(MADV_DONTNEED)` zero-repopulate, and cross-process
//!    ASID / `switch_mm` fixed-VA isolation.
//! 4. Multi-thread `clone` / `pthread` atomic counters & release-acquire ordering + concurrent
//!    9P shared-file read consistency across 2 vCPUs.
//! 5. Persistent disk durability across VM restarts (in isolated `tempfile::tempdir()`) +
//!    concurrent two-VM layered CoW isolation sharing an RO distro image.
//! 6. `CLOCK_MONOTONIC` strict monotonicity (single-thread + cross-thread lock-ordered) & shell
//!    clock checks on UP and SMP guests.
//! 7. `NetworkPolicy` SSRF / CIDR / `Host` allowlist enforcement under SLiRP RX GRO +
//!    `/dev/kwaccel` chunked streaming compression & bad-CRC/corrupt-frame rejection.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use nanocell_engine::{DomainPattern, NetworkPolicy, SharedVfs, new_shared_vfs};
use nanocell_os::{
    OsCommand, OsExecRequest, OsFsPolicy, OsPersistSetting, VfsStageMirror, WasmOsConfig,
    WasmOsSandbox, WasmOsSandboxParams,
};
use nanocell_vfs::{
    CompiledFsPolicy, FsAccessLevel, FsPolicyRule, MemoryVfs, MkdirOptions, MountVfs, OverlayVfs,
    OverlayVfsOptions, PolicyVfs, SharedFsPolicy, Vfs, WriteFileOptions,
};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Shared fixture & probe helpers
// ---------------------------------------------------------------------------

fn local_unkernel_bundle() -> Option<PathBuf> {
    let candidates = [
        // Prefer the freshly built Linux 7.4 unkernel bundle when available in sibling workspace.
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("unkernel")
            .join("vendor")
            .join("build")
            .join("bundle")
            .join("unkernel.wasm"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("packages")
            .join("runtime-wasm-os")
            .join("node_modules")
            .join("unkernel")
            .join("dist")
            .join("unkernel.wasm"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn find_local_ro_distro() -> Option<(String, PathBuf)> {
    // Check sibling unkernel build outputs first.
    let sibling_distro = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("unkernel")
        .join("vendor")
        .join("build")
        .join("distro");
    for name in ["alpine", "debian"] {
        let p = sibling_distro.join(format!("{name}.erofs"));
        if p.is_file() {
            return Some((name.to_string(), p));
        }
    }
    // Check user's read-only image cache (read-only! NEVER write to or clear user stores!).
    if let Ok(home) = std::env::var("HOME") {
        let cache_root = PathBuf::from(home).join(".cache").join("unkernel");
        if let Ok(entries) = std::fs::read_dir(&cache_root) {
            let mut dirs: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();
            for dir in dirs.into_iter().rev() {
                for name in ["alpine", "debian"] {
                    let p = dir.join(format!("{name}.erofs"));
                    if p.is_file() {
                        return Some((name.to_string(), p));
                    }
                }
            }
        }
    }
    None
}

fn find_zig_binary() -> Option<PathBuf> {
    let repo_zig = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("unkernel")
        .join("vendor")
        .join("toolchain")
        .join("zig")
        .join("zig");
    if repo_zig.is_file() {
        return Some(repo_zig);
    }
    Command::new("zig")
        .arg("version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|_| PathBuf::from("zig"))
}

const W17_GUEST_PROBE_C: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MADV_FREE
#define MADV_FREE 8
#endif

static sigjmp_buf g_jmp;
static volatile sig_atomic_t g_got_sig = 0;
static volatile uintptr_t g_fault_addr = 0;

static void segv_handler(int sig, siginfo_t *si, void *uctx) {
    (void)uctx;
    g_got_sig = sig;
    g_fault_addr = (uintptr_t)(si ? si->si_addr : NULL);
    siglongjmp(g_jmp, 1);
}

static void install_segv(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    if (sigaction(SIGSEGV, &sa, NULL) != 0) { perror("sigaction"); exit(2); }
}

static uint8_t pat_byte(size_t page, size_t off) {
    return (uint8_t)(((page * 37u + (off & 0xffu) + 1u) & 0xffu) | 1u);
}

static int test_fork_cow(void) {
    const size_t npages = 16;
    const size_t len = npages * 4096;
    uint8_t *buf = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) { perror("mmap"); return 1; }
    for (size_t p = 0; p < npages; p++) {
        for (size_t i = 0; i < 4096; i++) buf[p * 4096 + i] = pat_byte(p, i);
    }

    pid_t pids[4];
    for (int c = 0; c < 4; c++) {
        pid_t pid = fork();
        if (pid < 0) { perror("fork"); return 2; }
        if (pid == 0) {
            for (size_t p = 0; p < npages; p++) {
                for (size_t i = 0; i < 4096; i++) {
                    if (buf[p * 4096 + i] != pat_byte(p, i)) _exit(10 + c);
                }
            }
            uint8_t mark = (uint8_t)((c + 1) * 0x11);
            for (size_t p = 0; p < npages; p++) {
                memset(buf + p * 4096, mark ^ (uint8_t)(p + 0x55), 4096);
            }
            for (size_t p = 0; p < npages; p++) {
                uint8_t want = mark ^ (uint8_t)(p + 0x55);
                if (buf[p * 4096] != want || buf[p * 4096 + 4095] != want) _exit(20 + c);
            }
            _exit(0);
        }
        pids[c] = pid;
    }
    for (int c = 0; c < 4; c++) {
        int st = 0;
        if (waitpid(pids[c], &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            fprintf(stderr, "cow child %d failed status=0x%x\n", c, st);
            return 3;
        }
    }
    for (size_t p = 0; p < npages; p++) {
        for (size_t i = 0; i < 4096; i++) {
            if (buf[p * 4096 + i] != pat_byte(p, i)) {
                fprintf(stderr, "parent COW corrupted at p=%zu i=%zu\n", p, i);
                return 4;
            }
        }
    }

    // Bidirectional COW: parent mutates after fork before child reads original bytes.
    int pfd[2];
    if (pipe(pfd) != 0) return 5;
    pid_t pid = fork();
    if (pid < 0) return 6;
    if (pid == 0) {
        close(pfd[1]);
        char ch = 0;
        if (read(pfd[0], &ch, 1) != 1) _exit(30);
        close(pfd[0]);
        for (size_t i = 0; i < 4096; i++) {
            if (buf[i] != pat_byte(0, i)) _exit(31);
        }
        memset(buf, 0xDD, 4096);
        _exit(0);
    }
    close(pfd[0]);
    memset(buf, 0xEE, 4096);
    if (write(pfd[1], "G", 1) != 1) return 7;
    close(pfd[1]);
    int st = 0;
    if (waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return 8;
    for (size_t i = 0; i < 4096; i++) {
        if (buf[i] != 0xEE) return 9;
    }
    munmap(buf, len);
    puts("FORK_COW_OK");
    return 0;
}

static int expect_segv_write(volatile uint32_t *p, uint32_t v, uintptr_t want) {
    g_got_sig = 0; g_fault_addr = 0;
    if (sigsetjmp(g_jmp, 1) == 0) { *p = v; return -1; }
    if (g_got_sig != SIGSEGV) return -2;
    if ((g_fault_addr & ~(uintptr_t)0xfff) != (want & ~(uintptr_t)0xfff)) return -3;
    return 0;
}

static int expect_segv_read(volatile uint32_t *p, uintptr_t want) {
    g_got_sig = 0; g_fault_addr = 0;
    if (sigsetjmp(g_jmp, 1) == 0) { volatile uint32_t x = *p; (void)x; return -1; }
    if (g_got_sig != SIGSEGV) return -2;
    if ((g_fault_addr & ~(uintptr_t)0xfff) != (want & ~(uintptr_t)0xfff)) return -3;
    return 0;
}

static int test_mprotect_madvise(void) {
    install_segv();
    uint8_t *base = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return 1;
    for (uint32_t p = 0; p < 4; p++) {
        uint32_t *w = (uint32_t *)(base + p * 4096);
        for (uint32_t i = 0; i < 1024; i++) w[i] = 0xB0000000u | (p << 16) | i;
    }
    if (mprotect(base + 4096, 4096, PROT_READ) != 0) return 2;
    if (mprotect(base + 8192, 4096, PROT_NONE) != 0) return 3;

    volatile uint32_t *p0 = (volatile uint32_t *)(base + 0);
    volatile uint32_t *p1 = (volatile uint32_t *)(base + 4096);
    volatile uint32_t *p2 = (volatile uint32_t *)(base + 8192);
    volatile uint32_t *p3 = (volatile uint32_t *)(base + 12288);

    *p0 = 0x11223344u;
    *p3 = 0x55667788u;
    if (*p0 != 0x11223344u || *p3 != 0x55667788u) return 4;
    if (*p1 != 0xB0010000u) return 5;
    if (expect_segv_write(p1, 0xBAD00001u, (uintptr_t)p1) != 0) return 6;
    if (*p1 != 0xB0010000u) return 7;
    if (expect_segv_read(p2, (uintptr_t)p2) != 0) return 8;
    if (expect_segv_write(p2, 0xBAD00002u, (uintptr_t)p2) != 0) return 9;

    // Upgrade -> write -> downgrade -> must fault again
    if (mprotect(base + 4096, 4096, PROT_READ | PROT_WRITE) != 0) return 10;
    *p1 = 0x99887766u;
    if (*p1 != 0x99887766u) return 11;
    if (mprotect(base + 8192, 4096, PROT_READ) != 0) return 12;
    if (*p2 != 0xB0020000u) return 13;
    if (mprotect(base + 8192, 4096, PROT_NONE) != 0) return 14;
    if (expect_segv_read(p2, (uintptr_t)p2) != 0) return 15;
    munmap(base, 4 * 4096);

    // MADV_DONTNEED zero-repopulate & neighbor preservation
    uint8_t *m = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return 16;
    memset(m, 0xA5, 4 * 4096);
    if (madvise(m + 4096, 2 * 4096, MADV_DONTNEED) != 0) return 17;
    for (size_t i = 0; i < 4096; i++) {
        if (m[i] != 0xA5) return 18;
        if (m[4096 + i] != 0 || m[8192 + i] != 0) return 19;
        if (m[12288 + i] != 0xA5) return 20;
    }
    munmap(m, 4 * 4096);
    puts("MPROTECT_MADVISE_OK");
    return 0;
}

static int test_asid_switch_mm(void) {
    // Reserve a shared VA hint, then unmap so two forked processes map DIFFERENT private pages at the exact same VA.
    void *hint = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (hint == MAP_FAILED) return 1;
    munmap(hint, 4 * 4096);

    int a2b[2], b2a[2];
    if (pipe(a2b) != 0 || pipe(b2a) != 0) return 2;

    pid_t pa = fork();
    if (pa == 0) {
        close(a2b[0]); close(b2a[1]);
        uint8_t *p = mmap(hint, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (p != (uint8_t *)hint) _exit(10);
        memset(p, 0xAA, 4 * 4096);
        for (int r = 0; r < 40; r++) {
            p[r * 64] = (uint8_t)(0xA0 | (r & 0x0f));
            char tok = (char)r;
            if (write(a2b[1], &tok, 1) != 1) _exit(11);
            if (read(b2a[0], &tok, 1) != 1) _exit(12);
            if (p[r * 64] != (uint8_t)(0xA0 | (r & 0x0f)) || p[4096] != 0xAA || p[12288] != 0xAA) _exit(13);
        }
        _exit(0);
    }
    pid_t pb = fork();
    if (pb == 0) {
        close(a2b[1]); close(b2a[0]);
        uint8_t *p = mmap(hint, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (p != (uint8_t *)hint) _exit(20);
        memset(p, 0x55, 4 * 4096);
        for (int r = 0; r < 40; r++) {
            char tok = 0;
            if (read(a2b[0], &tok, 1) != 1) _exit(21);
            p[r * 64] = (uint8_t)(0x50 | (r & 0x0f));
            if (p[4096] != 0x55 || p[12288] != 0x55) _exit(22);
            if (write(b2a[1], &tok, 1) != 1) _exit(23);
        }
        _exit(0);
    }
    close(a2b[0]); close(a2b[1]); close(b2a[0]); close(b2a[1]);
    int sa = 0, sb = 0;
    waitpid(pa, &sa, 0);
    waitpid(pb, &sb, 0);
    if (!WIFEXITED(sa) || WEXITSTATUS(sa) != 0 || !WIFEXITED(sb) || WEXITSTATUS(sb) != 0) {
        fprintf(stderr, "asid child failed sa=0x%x sb=0x%x\n", sa, sb);
        return 3;
    }
    puts("ASID_SWITCH_MM_OK");
    return 0;
}

static uint64_t mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { perror("clock_gettime"); exit(40); }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

struct clock_ctx { pthread_mutex_t mu; uint64_t shared_last; int fail; };

static void *clock_worker(void *arg) {
    struct clock_ctx *ctx = (struct clock_ctx *)arg;
    uint64_t prev = mono_ns();
    for (int i = 0; i < 10000; i++) {
        uint64_t cur = mono_ns();
        if (cur < prev) { ctx->fail = 1; return NULL; }
        prev = cur;
        if ((i & 255) == 0) {
            pthread_mutex_lock(&ctx->mu);
            uint64_t lc = mono_ns();
            if (lc < ctx->shared_last) { ctx->fail = 2; pthread_mutex_unlock(&ctx->mu); return NULL; }
            ctx->shared_last = lc;
            pthread_mutex_unlock(&ctx->mu);
        }
    }
    return NULL;
}

static int test_clock_mono(void) {
    uint64_t t0 = mono_ns();
    uint64_t prev = t0;
    for (int i = 0; i < 15000; i++) {
        uint64_t cur = mono_ns();
        if (cur < prev) return 1;
        prev = cur;
    }
    struct timespec nap = { .tv_sec = 0, .tv_nsec = 20000000 };
    nanosleep(&nap, NULL);
    uint64_t t1 = mono_ns();
    if (t1 <= t0) return 2;

    struct clock_ctx ctx;
    pthread_mutex_init(&ctx.mu, NULL);
    ctx.shared_last = t1;
    ctx.fail = 0;
    pthread_t th[2];
    for (int k = 0; k < 2; k++) pthread_create(&th[k], NULL, clock_worker, &ctx);
    for (int k = 0; k < 2; k++) pthread_join(th[k], NULL);
    pthread_mutex_destroy(&ctx.mu);
    if (ctx.fail != 0) return 3;
    printf("CLOCK_MONO_OK delta_us=%llu\n", (unsigned long long)((t1 - t0) / 1000ULL));
    return 0;
}

struct atomic_ctx {
    _Atomic uint64_t ctr_add;
    _Atomic uint64_t ctr_cas;
    pthread_mutex_t mu;
    uint64_t mu_sum;
    _Atomic uint64_t ready;
    _Atomic uint64_t ack;
    uint64_t payload[16];
    int fail;
};

static void *atomic_worker(void *arg) {
    struct atomic_ctx *ctx = (struct atomic_ctx *)arg;
    for (int i = 0; i < 20000; i++) atomic_fetch_add_explicit(&ctx->ctr_add, 1, memory_order_acq_rel);
    for (int i = 0; i < 10000; i++) {
        uint64_t cur = atomic_load_explicit(&ctx->ctr_cas, memory_order_relaxed);
        while (!atomic_compare_exchange_weak_explicit(
            &ctx->ctr_cas, &cur, cur + 1, memory_order_acq_rel, memory_order_relaxed)) {}
    }
    for (int i = 0; i < 2500; i++) {
        pthread_mutex_lock(&ctx->mu);
        ctx->mu_sum += 1;
        pthread_mutex_unlock(&ctx->mu);
    }
    return NULL;
}

static void *handoff_consumer(void *arg) {
    struct atomic_ctx *ctx = (struct atomic_ctx *)arg;
    for (uint64_t r = 1; r <= 300; r++) {
        while (atomic_load_explicit(&ctx->ready, memory_order_acquire) < r) sched_yield();
        for (size_t i = 0; i < 16; i++) {
            if (ctx->payload[i] != r * 0x1000003ULL + i) {
                ctx->fail = 1;
                atomic_store_explicit(&ctx->ack, 999999, memory_order_release);
                return NULL;
            }
        }
        atomic_store_explicit(&ctx->ack, r, memory_order_release);
    }
    return NULL;
}

static int test_clone_atomics(void) {
    struct atomic_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.mu, NULL);
    pthread_t th[4];
    for (int k = 0; k < 4; k++) pthread_create(&th[k], NULL, atomic_worker, &ctx);
    for (int k = 0; k < 4; k++) pthread_join(th[k], NULL);
    uint64_t add = atomic_load(&ctx.ctr_add), cas = atomic_load(&ctx.ctr_cas);
    if (add != 80000ULL || cas != 40000ULL || ctx.mu_sum != 10000ULL) return 2;

    pthread_t cons;
    pthread_create(&cons, NULL, handoff_consumer, &ctx);
    for (uint64_t r = 1; r <= 300; r++) {
        for (size_t i = 0; i < 16; i++) ctx.payload[i] = r * 0x1000003ULL + i;
        atomic_store_explicit(&ctx.ready, r, memory_order_release);
        while (atomic_load_explicit(&ctx.ack, memory_order_acquire) < r) sched_yield();
        if (ctx.fail) break;
    }
    pthread_join(cons, NULL);
    pthread_mutex_destroy(&ctx.mu);
    if (ctx.fail) return 3;
    printf("CLONE_ATOMICS_OK add=%llu cas=%llu mu=%llu\n",
        (unsigned long long)add, (unsigned long long)cas, (unsigned long long)ctx.mu_sum);
    return 0;
}

static int test_copy_file_range(const char *src, const char *dst) {
    int in_fd = open(src, O_RDONLY);
    if (in_fd < 0) { perror("open src"); return 1; }
    struct stat st;
    if (fstat(in_fd, &st) != 0) { close(in_fd); return 2; }
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out_fd < 0) { close(in_fd); return 3; }
    off_t oi = 0, oo = 0;
    size_t rem = (size_t)st.st_size;
    while (rem > 0) {
        ssize_t n = syscall(SYS_copy_file_range, in_fd, &oi, out_fd, &oo, rem, 0);
        if (n <= 0) { close(in_fd); close(out_fd); return 4; }
        rem -= (size_t)n;
    }
    close(in_fd); close(out_fd);
    puts("COPY_FILE_RANGE_OK");
    return 0;
}

struct kwaccel_ioctl_req {
    uint32_t abi_version;
    uint32_t opcode;
    uint32_t flags;
    uint32_t handle;
    uint64_t in_ptr;
    uint32_t in_len;
    uint32_t out_cap;
    uint64_t out_ptr;
    uint64_t key_ptr;
    uint32_t key_len;
    uint32_t nonce_len;
    uint64_t nonce_ptr;
    uint64_t aad_ptr;
    uint32_t aad_len;
    uint32_t tag_len;
    uint64_t tag_ptr;
    uint32_t out_len;
    int32_t  param;
    uint64_t out_caps;
};
#define KWACCEL_IOC_OP _IOWR('K', 0x01, struct kwaccel_ioctl_req)

static int kwaccel_op(int fd, struct kwaccel_ioctl_req *r) {
    r->abi_version = 1;
    return ioctl(fd, KWACCEL_IOC_OP, r);
}

static int test_kwaccel_streaming(void) {
    int fd = open("/dev/kwaccel", O_RDWR);
    if (fd < 0) {
        puts("KWACCEL_ABSENT");
        return 0;
    }
    struct kwaccel_ioctl_req q;
    memset(&q, 0, sizeof(q));
    q.opcode = 0x00; // QUERY
    if (kwaccel_op(fd, &q) != 0) { close(fd); return 1; }
    if ((q.out_caps & (1ULL << 9)) == 0) { // KWACCEL_CAP_ZLIB_STREAM
        close(fd);
        puts("KWACCEL_NO_ZLIB_STREAM");
        return 0;
    }

    // 1. Chunked streaming zlib deflate (windowBits=15) across small 173-byte input slices
    const size_t plain_len = 16384;
    uint8_t *plain = malloc(plain_len);
    uint8_t *comp = malloc(plain_len + 1024);
    uint8_t *decomp = malloc(plain_len + 256);
    if (!plain || !comp || !decomp) return 2;
    for (size_t i = 0; i < plain_len; i++) plain[i] = (uint8_t)((i * 29 + (i / 17)) & 0xff);

    struct kwaccel_ioctl_req r;
    memset(&r, 0, sizeof(r));
    r.opcode = 0x74; // ZLIB_DEFLATE_INIT
    r.param = (15 << 8) | 6; // kwaccel_zlib_pack_param(level=6, window_bits=15)
    if (kwaccel_op(fd, &r) != 0 || r.handle == 0) return 3;
    uint32_t ch = r.handle;

    size_t comp_len = 0, pos = 0;
    while (pos < plain_len) {
        size_t chunk = plain_len - pos;
        if (chunk > 173) chunk = 173;
        memset(&r, 0, sizeof(r));
        r.opcode = 0x76; // ZLIB_STREAM_UPDATE
        r.handle = ch;
        r.in_ptr = (uintptr_t)(plain + pos);
        r.in_len = (uint32_t)chunk;
        r.out_ptr = (uintptr_t)(comp + comp_len);
        r.out_cap = (uint32_t)(plain_len + 1024 - comp_len);
        if (kwaccel_op(fd, &r) != 0) return 4;
        comp_len += r.out_len;
        uint32_t consumed = (uint32_t)(r.out_caps & 0xffffffffu);
        pos += consumed;
    }
    for (;;) {
        memset(&r, 0, sizeof(r));
        r.opcode = 0x77; // ZLIB_STREAM_FINISH
        r.handle = ch;
        r.out_ptr = (uintptr_t)(comp + comp_len);
        r.out_cap = (uint32_t)(plain_len + 1024 - comp_len);
        if (kwaccel_op(fd, &r) != 0) return 5;
        comp_len += r.out_len;
        if (((uint32_t)(r.out_caps >> 32)) & 1u) break; // EOF
    }
    memset(&r, 0, sizeof(r));
    r.opcode = 0x7F; r.handle = ch; (void)kwaccel_op(fd, &r);

    // 2. Chunked streaming zlib inflate across 131-byte slices -> bit-exact round-trip
    memset(&r, 0, sizeof(r));
    r.opcode = 0x75; // ZLIB_INFLATE_INIT
    r.param = 15;
    if (kwaccel_op(fd, &r) != 0 || r.handle == 0) return 6;
    uint32_t dh = r.handle;

    size_t decomp_len = 0;
    pos = 0;
    int got_eof = 0;
    while (pos < comp_len) {
        size_t chunk = comp_len - pos;
        if (chunk > 131) chunk = 131;
        memset(&r, 0, sizeof(r));
        r.opcode = 0x76;
        r.handle = dh;
        r.in_ptr = (uintptr_t)(comp + pos);
        r.in_len = (uint32_t)chunk;
        r.out_ptr = (uintptr_t)(decomp + decomp_len);
        r.out_cap = (uint32_t)(plain_len + 256 - decomp_len);
        if (kwaccel_op(fd, &r) != 0) return 7;
        decomp_len += r.out_len;
        pos += (uint32_t)(r.out_caps & 0xffffffffu);
        if (((uint32_t)(r.out_caps >> 32)) & 1u) { got_eof = 1; break; }
    }
    if (!got_eof) {
        memset(&r, 0, sizeof(r));
        r.opcode = 0x77; r.handle = dh;
        r.out_ptr = (uintptr_t)(decomp + decomp_len);
        r.out_cap = (uint32_t)(plain_len + 256 - decomp_len);
        if (kwaccel_op(fd, &r) != 0) return 8;
        decomp_len += r.out_len;
    }
    memset(&r, 0, sizeof(r));
    r.opcode = 0x7F; r.handle = dh; (void)kwaccel_op(fd, &r);

    if (decomp_len != plain_len || memcmp(plain, decomp, plain_len) != 0) {
        fprintf(stderr, "kwaccel zlib stream mismatch len=%zu vs %zu\n", decomp_len, plain_len);
        return 9;
    }

    // 3. Adversarial bad-Adler32 / corrupted payload rejection: flip last 4 bytes (zlib Adler32 checksum)
    comp[comp_len - 1] ^= 0xff;
    comp[comp_len - 2] ^= 0x55;
    memset(&r, 0, sizeof(r));
    r.opcode = 0x33; // ZLIB_DECOMPRESS oneshot
    r.in_ptr = (uintptr_t)comp;
    r.in_len = (uint32_t)comp_len;
    r.out_ptr = (uintptr_t)decomp;
    r.out_cap = (uint32_t)(plain_len + 256);
    if (kwaccel_op(fd, &r) == 0) {
        fprintf(stderr, "kwaccel accepted corrupted Adler32 checksum!\n");
        return 10;
    }

    // Also test streaming inflate rejects corrupted Adler32 checksum!
    memset(&r, 0, sizeof(r));
    r.opcode = 0x75; r.param = 15;
    if (kwaccel_op(fd, &r) != 0) return 11;
    uint32_t bh = r.handle;
    memset(&r, 0, sizeof(r));
    r.opcode = 0x76; r.handle = bh;
    r.in_ptr = (uintptr_t)comp; r.in_len = (uint32_t)comp_len;
    r.out_ptr = (uintptr_t)decomp; r.out_cap = (uint32_t)(plain_len + 256);
    int bad_rc = kwaccel_op(fd, &r);
    if (bad_rc == 0) {
        memset(&r, 0, sizeof(r));
        r.opcode = 0x77; r.handle = bh;
        r.out_ptr = (uintptr_t)decomp; r.out_cap = (uint32_t)(plain_len + 256);
        bad_rc = kwaccel_op(fd, &r);
    }
    memset(&r, 0, sizeof(r));
    r.opcode = 0x7F; r.handle = bh; (void)kwaccel_op(fd, &r);
    if (bad_rc == 0) {
        fprintf(stderr, "kwaccel streaming inflate accepted corrupted checksum!\n");
        return 12;
    }

    free(plain); free(comp); free(decomp);
    close(fd);
    puts("KWACCEL_STREAM_AND_BADCRC_OK");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "fork-cow") == 0) return test_fork_cow();
    if (strcmp(argv[1], "mprotect-madvise") == 0) return test_mprotect_madvise();
    if (strcmp(argv[1], "asid") == 0) return test_asid_switch_mm();
    if (strcmp(argv[1], "clock-mono") == 0) return test_clock_mono();
    if (strcmp(argv[1], "clone-atomics") == 0) return test_clone_atomics();
    if (strcmp(argv[1], "copy-file-range") == 0 && argc >= 4) return test_copy_file_range(argv[2], argv[3]);
    if (strcmp(argv[1], "kwaccel-stream") == 0) return test_kwaccel_streaming();
    return 2;
}
"#;

fn compiled_guest_probe() -> Option<Vec<u8>> {
    static PROBE: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let zig = find_zig_binary()?;
            let dir = tempfile::tempdir().ok()?;
            let src = dir.path().join("w17_guest_probe.c");
            let bin = dir.path().join("w17_guest_probe");
            std::fs::write(&src, W17_GUEST_PROBE_C).ok()?;
            let out = Command::new(&zig)
                .args([
                    "cc",
                    "-target",
                    "aarch64-linux-musl",
                    "-static",
                    "-O2",
                    "-pthread",
                    "-o",
                ])
                .arg(&bin)
                .arg(&src)
                .output()
                .ok()?;
            assert!(
                out.status.success(),
                "zig cc failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            std::fs::read(&bin).ok()
        })
        .clone()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn make_req(command: OsCommand) -> OsExecRequest {
    OsExecRequest {
        command,
        cwd: Some("/work".to_string()),
        env: BTreeMap::new(),
        stdin: Vec::new(),
        timeout_ms: Some(60_000),
        max_output_bytes: 2 * 1024 * 1024,
        capture_output: true,
        atomic: false,
        rollback_on_non_zero_exit: false,
        fs_policy: OsFsPolicy::default(),
        network_policy: Arc::new(NetworkPolicy::default()),
        abort_flag: None,
        on_stdout_chunk: None,
        on_stderr_chunk: None,
        cli_handler: None,
        cli_commands: Vec::new(),
    }
}

fn new_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn shared_test_cache_dir() -> PathBuf {
    let dir = std::env::temp_dir().join("nanocell-os-live-test-cache");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn build_busybox_sandbox(
    bundle_path: PathBuf,
    vfs: SharedVfs,
    cpus: u32,
    network: bool,
    net_policy: NetworkPolicy,
    cache_dir: &Path,
    rt: &tokio::runtime::Runtime,
) -> WasmOsSandbox {
    let sb = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            memory_mib: Some(256),
            cpus: Some(cpus),
            jit: true,
            persist: Some(OsPersistSetting::Bool(false)),
            bundle_path: Some(bundle_path),
            distro_path: None,
            distro_cache_dir: Some(cache_dir.to_path_buf()),
            artifact_base_url: None,
            offline: true,
            network,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: vfs,
        default_network_policy: Arc::new(net_policy),
        cache_dir: Some(cache_dir.to_path_buf()),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();
    sb.boot().unwrap();
    sb
}

fn stage_probe_in_vfs(vfs: &SharedVfs) -> bool {
    let Some(bytes) = compiled_guest_probe() else {
        return false;
    };
    vfs.lock()
        .unwrap()
        .write_file(
            "/work/.w17_probe",
            &bytes,
            WriteFileOptions {
                recursive: true,
                mode: Some(0o755),
            },
        )
        .unwrap();
    true
}

// ---------------------------------------------------------------------------
// 1. PolicyVfs Security Boundary Under Live 9P, Symlink Escapes & Tightening
// ---------------------------------------------------------------------------

#[test]
fn w17_policy_vfs_security_boundary_live_9p_and_tightening() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = new_rt();
    let cache_dir = shared_test_cache_dir();

    // Create an external secret outside the sandbox root AND a sandbox host directory.
    let outside_dir = tempfile::tempdir().unwrap();
    let outside_secret = outside_dir.path().join("outside_secret.txt");
    std::fs::write(&outside_secret, b"OUTSIDE_HOST_SECRET_DO_NOT_LEAK\n").unwrap();

    let sandbox_root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(sandbox_root.path().join("allow")).unwrap();
    std::fs::create_dir_all(sandbox_root.path().join("ro")).unwrap();
    std::fs::create_dir_all(sandbox_root.path().join("listonly")).unwrap();
    std::fs::create_dir_all(sandbox_root.path().join("deny")).unwrap();

    std::fs::write(
        sandbox_root.path().join("allow/small.txt"),
        b"ALLOW_SMALL_PAYLOAD\n",
    )
    .unwrap();
    std::fs::write(
        sandbox_root.path().join("allow/tighten.txt"),
        b"TIGHTEN_SECRET_7744\n",
    )
    .unwrap();
    std::fs::write(sandbox_root.path().join("ro/readme.txt"), b"RO_IMMUTABLE_BODY\n").unwrap();
    std::fs::write(
        sandbox_root.path().join("listonly/listed.txt"),
        b"LIST_ONLY_SECRET_BODY_4411\n",
    )
    .unwrap();
    std::fs::write(
        sandbox_root.path().join("deny/topsecret.txt"),
        b"DENIED_SECRET_TOKEN_9911\n",
    )
    .unwrap();

    // Host symlinks pointing outside sandbox root, into deny/, and forming a symlink loop.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_secret, sandbox_root.path().join("escape_abs")).unwrap();
        symlink(outside_dir.path(), sandbox_root.path().join("escape_dir")).unwrap();
        symlink(
            "../../../../../etc/hosts",
            sandbox_root.path().join("escape_rel"),
        )
        .unwrap();
        symlink(
            "/work/deny/topsecret.txt",
            sandbox_root.path().join("sym_to_deny"),
        )
        .unwrap();
        symlink(
            "../deny/topsecret.txt",
            sandbox_root.path().join("allow/sym_rel_deny"),
        )
        .unwrap();
        symlink("sym_loop_b", sandbox_root.path().join("sym_loop_a")).unwrap();
        symlink("sym_loop_a", sandbox_root.path().join("sym_loop_b")).unwrap();
    }

    let initial_rules = vec![
        FsPolicyRule {
            prefix: "/work/allow".to_string(),
            access: FsAccessLevel::Rw,
        },
        FsPolicyRule {
            prefix: "/work/ro".to_string(),
            access: FsAccessLevel::Ro,
        },
        FsPolicyRule {
            prefix: "/work/listonly".to_string(),
            access: FsAccessLevel::List,
        },
        FsPolicyRule {
            prefix: "/work/deny".to_string(),
            access: FsAccessLevel::Deny,
        },
    ];
    let shared_policy: SharedFsPolicy = Arc::new(RwLock::new(Arc::new(
        CompiledFsPolicy::new(initial_rules.clone(), FsAccessLevel::Rw).unwrap(),
    )));

    let overlay = OverlayVfs::new(OverlayVfsOptions::new(sandbox_root.path())).unwrap();
    let mut root_mem = MemoryVfs::new();
    root_mem
        .mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let mut mount_vfs = MountVfs::new(Box::new(root_mem));
    mount_vfs.mount("/work", Box::new(overlay)).unwrap();
    let policy_vfs =
        PolicyVfs::with_shared_policy(Box::new(mount_vfs) as Box<dyn Vfs>, Arc::clone(&shared_policy), None);
    let vfs: SharedVfs = new_shared_vfs(Box::new(policy_vfs));

    // Direct VFS-layer check: host symlink escape MUST be rejected by OverlayVfs + PolicyVfs!
    #[cfg(unix)]
    {
        let mut g = vfs.lock().unwrap();
        assert!(
            g.read_file("/work/escape_abs").is_err(),
            "host abs symlink escape must be blocked at VFS layer"
        );
        assert!(
            g.read_file("/work/escape_dir/outside_secret.txt").is_err(),
            "host dir symlink escape must be blocked at VFS layer"
        );
        assert!(
            g.read_file("/work/sym_to_deny").is_err(),
            "symlink to denied path must be blocked at VFS layer"
        );
        assert!(
            g.read_file("/work/allow/sym_rel_deny").is_err(),
            "relative symlink to denied path must be blocked at VFS layer"
        );
        assert!(
            g.read_file("/work/sym_loop_a").is_err(),
            "symlink loop must fail with ELOOP at VFS layer"
        );
    }

    let has_probe = stage_probe_in_vfs(&vfs);
    let sb = build_busybox_sandbox(
        bundle,
        Arc::clone(&vfs),
        1,
        false,
        NetworkPolicy::default(),
        &cache_dir,
        &rt,
    );

    // Phase 1: Exercise small-file reads (TREAD_SMALL), writes (TWRITE_SMALL), find/ls -laR
    // (TREADDIRPLUS), symlink escapes, ".." traversal, symlink loops, copy_file_range, and
    // concurrent reads under PolicyVfs.
    let probe_cfr = if has_probe {
        r#"
        /work/.w17_probe copy-file-range /work/allow/small.txt /work/allow/cfr_copy.txt
        [ "$(cat /work/allow/cfr_copy.txt)" = "ALLOW_SMALL_PAYLOAD" ]
        if /work/.w17_probe copy-file-range /work/deny/topsecret.txt /work/allow/cfr_leak.txt 2>/dev/null; then
            echo "CFR_DENY_BYPASS"; exit 1
        fi
        "#
    } else {
        ""
    };
    let script = format!(
        r#"
        set -e
        # Allowed small-file read & write
        [ "$(cat /work/allow/small.txt)" = "ALLOW_SMALL_PAYLOAD" ]
        printf 'WRITTEN_SMALL_OK\n' > /work/allow/written.txt
        [ "$(cat /work/allow/written.txt)" = "WRITTEN_SMALL_OK" ]

        # Warm cache on tighten.txt before mid-session tightening
        [ "$(cat /work/allow/tighten.txt)" = "TIGHTEN_SECRET_7744" ]

        # ReadOnly: read succeeds, write / append / rm MUST fail
        [ "$(cat /work/ro/readme.txt)" = "RO_IMMUTABLE_BODY" ]
        if echo "bad" > /work/ro/readme.txt 2>/dev/null; then echo "RO_WRITE_BYPASS"; exit 1; fi
        if echo "bad" >> /work/ro/readme.txt 2>/dev/null; then echo "RO_APPEND_BYPASS"; exit 1; fi
        if echo "bad" > /work/ro/newfile.txt 2>/dev/null; then echo "RO_CREATE_BYPASS"; exit 1; fi
        if rm -f /work/ro/readme.txt 2>/dev/null; then echo "RO_RM_BYPASS"; exit 1; fi

        # List-only: ls/find sees entry name, cat and write MUST fail with zero leak
        ls /work/listonly | grep -qx "listed.txt"
        if cat /work/listonly/listed.txt 2>/dev/null; then echo "LIST_READ_BYPASS"; exit 1; fi
        if echo "bad" > /work/listonly/new.txt 2>/dev/null; then echo "LIST_WRITE_BYPASS"; exit 1; fi

        # Deny: cat, ls, stat, write MUST fail; find / ls -laR must NOT leak denied entries
        if cat /work/deny/topsecret.txt 2>/dev/null; then echo "DENY_READ_BYPASS"; exit 1; fi
        if ls /work/deny 2>/dev/null; then echo "DENY_LS_BYPASS"; exit 1; fi
        if echo "bad" > /work/deny/new.txt 2>/dev/null; then echo "DENY_WRITE_BYPASS"; exit 1; fi
        TREE_OUT=$(find /work 2>/dev/null || true)
        LS_OUT=$(ls -laR /work 2>/dev/null | sed 's/ -> .*//' || true)
        echo "$TREE_OUT" | grep -q "topsecret.txt" && {{ echo "FIND_LEAKED_DENY"; exit 1; }} || true
        echo "$TREE_OUT" | grep -qx "/work/deny" && {{ echo "FIND_LEAKED_DENY_DIR"; exit 1; }} || true
        echo "$LS_OUT" | grep -q "topsecret.txt" && {{ echo "LS_LEAKED_DENY"; exit 1; }} || true

        # Host symlink escapes, symlink-to-deny, symlink loop, and ".." traversal
        for p in \
            /work/escape_abs \
            /work/escape_dir/outside_secret.txt \
            /work/sym_to_deny \
            /work/allow/sym_rel_deny \
            /work/sym_loop_a \
            /work/allow/../deny/topsecret.txt \
            /work/allow/../../work/deny/topsecret.txt \
            /work/allow/../listonly/listed.txt
        do
            if cat "$p" 2>/dev/null; then
                echo "TRAVERSAL_BYPASS:$p"
                exit 1
            fi
        done

        {probe_cfr}

        # Concurrent reads under PolicyVfs (6 parallel subshells)
        for i in 1 2 3 4 5 6; do
            (
                [ "$(cat /work/allow/small.txt)" = "ALLOW_SMALL_PAYLOAD" ]
                [ "$(cat /work/ro/readme.txt)" = "RO_IMMUTABLE_BODY" ]
                if cat /work/deny/topsecret.txt 2>/dev/null; then exit 99; fi
                if cat /work/listonly/listed.txt 2>/dev/null; then exit 98; fi
            ) &
        done
        wait
        echo "POLICY_PHASE1_OK"
        "#
    );
    let out = sb.exec(make_req(OsCommand::Shell(script)), None).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout_bytes);
    let stderr = String::from_utf8_lossy(&out.stderr_bytes);
    assert_eq!(out.exit_code, 0, "phase1 failed\nstdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("POLICY_PHASE1_OK"), "stdout={stdout}");
    for secret in [
        "OUTSIDE_HOST_SECRET_DO_NOT_LEAK",
        "DENIED_SECRET_TOKEN_9911",
        "LIST_ONLY_SECRET_BODY_4411",
    ] {
        assert!(!stdout.contains(secret), "secret leaked to stdout: {secret}");
        assert!(!stderr.contains(secret), "secret leaked to stderr: {secret}");
    }

    // Phase 2: Mid-session policy tightening via live SharedFsPolicy: Rw -> Ro -> Deny.
    {
        let mut rules_ro = initial_rules.clone();
        rules_ro.push(FsPolicyRule {
            prefix: "/work/allow/tighten.txt".to_string(),
            access: FsAccessLevel::Ro,
        });
        *shared_policy.write().unwrap() =
            Arc::new(CompiledFsPolicy::new(rules_ro, FsAccessLevel::Rw).unwrap());
    }
    let out_ro = sb
        .exec(
            make_req(OsCommand::Shell(
                r#"
                set -e
                [ "$(cat /work/allow/tighten.txt)" = "TIGHTEN_SECRET_7744" ]
                if echo "MUTATED" > /work/allow/tighten.txt 2>/dev/null; then
                    echo "TIGHTEN_RO_BYPASS"
                    exit 1
                fi
                echo "TIGHTEN_RO_OK"
                "#
                .to_string(),
            )),
            None,
        )
        .unwrap();
    assert_eq!(
        out_ro.exit_code,
        0,
        "tighten->Ro failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ro.stdout_bytes),
        String::from_utf8_lossy(&out_ro.stderr_bytes)
    );
    assert!(String::from_utf8_lossy(&out_ro.stdout_bytes).contains("TIGHTEN_RO_OK"));

    {
        let mut rules_deny = initial_rules;
        rules_deny.push(FsPolicyRule {
            prefix: "/work/allow/tighten.txt".to_string(),
            access: FsAccessLevel::Deny,
        });
        *shared_policy.write().unwrap() =
            Arc::new(CompiledFsPolicy::new(rules_deny, FsAccessLevel::Rw).unwrap());
    }
    let out_deny = sb
        .exec(
            make_req(OsCommand::Shell(
                "cat /work/allow/tighten.txt 2>&1; echo RC=$?".to_string(),
            )),
            None,
        )
        .unwrap();
    let deny_stdout = String::from_utf8_lossy(&out_deny.stdout_bytes);
    assert!(
        !deny_stdout.contains("TIGHTEN_SECRET_7744"),
        "mid-session tighten->Deny leaked cached file contents: {deny_stdout:?}"
    );
    assert!(
        !deny_stdout.contains("RC=0"),
        "mid-session tighten->Deny allowed cat to exit 0: {deny_stdout:?}"
    );

    // Outside host secret must remain untouched on host disk.
    assert_eq!(
        std::fs::read(&outside_secret).unwrap(),
        b"OUTSIDE_HOST_SECRET_DO_NOT_LEAK\n"
    );

    sb.stop().unwrap();
}

// ---------------------------------------------------------------------------
// 2. VfsStageMirror NO-OP & Sub-50ms External Host Edit Detection
// ---------------------------------------------------------------------------

#[test]
fn w17_vfs_stage_mirror_noop_and_sub50ms_dirty_detection() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work/sub", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.mkdir(
        "/work/ro_dir",
        MkdirOptions {
            recursive: true,
            mode: Some(0o555),
        },
    )
    .unwrap();
    mem.write_file("/work/a.txt", b"AAAA1111", WriteFileOptions::default())
        .unwrap();
    mem.write_file(
        "/work/sub/bin.dat",
        &[0x00, 0xff, 0xaa, 0x55, 0x13, 0x37],
        WriteFileOptions::default(),
    )
    .unwrap();
    mem.write_file(
        "/work/ro_dir/keep.txt",
        b"readonly-child",
        WriteFileOptions::default(),
    )
    .unwrap();
    mem.symlink("a.txt", "/work/link.txt").unwrap();

    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let mut mirror = VfsStageMirror::new("/work").unwrap();
    mirror.sync_out(&vfs).unwrap();

    let host_a = mirror.stage_dir().join("a.txt");
    let host_bin = mirror.stage_dir().join("sub/bin.dat");
    assert_eq!(std::fs::read(&host_a).unwrap(), b"AAAA1111");
    assert_eq!(
        std::fs::read(&host_bin).unwrap(),
        &[0x00, 0xff, 0xaa, 0x55, 0x13, 0x37]
    );

    // 1. NO-OP sync_out & sync_in leave files byte-exact and do not bump VFS rev.
    let rev_before = vfs.lock().unwrap().get_rev().unwrap();
    mirror.sync_out(&vfs).unwrap();
    mirror.sync_in(&vfs).unwrap();
    assert_eq!(vfs.lock().unwrap().get_rev().unwrap(), rev_before);
    assert_eq!(std::fs::read(&host_a).unwrap(), b"AAAA1111");
    assert_eq!(vfs.lock().unwrap().read_file("/work/a.txt").unwrap(), b"AAAA1111");

    // 2. Immediate (<5ms) same-size host edit MUST be detected by sync_in.
    std::fs::write(&host_a, b"BBBB2222").unwrap();
    mirror.sync_in(&vfs).unwrap();
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/a.txt").unwrap(),
        b"BBBB2222",
        "immediate sub-50ms same-size edit was missed by sync_in"
    );

    // 3. Adversarial: same-size edit with EXPLICITLY PRESERVED identical mtime inside the <50ms
    //    racy-clean window MUST STILL be detected (proves racy-clean guard forces re-hash)!
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;

        mirror.sync_out(&vfs).unwrap();
        let meta_before = std::fs::symlink_metadata(&host_a).unwrap();
        let times = [
            libc::timespec {
                tv_sec: meta_before.atime(),
                tv_nsec: meta_before.atime_nsec(),
            },
            libc::timespec {
                tv_sec: meta_before.mtime(),
                tv_nsec: meta_before.mtime_nsec(),
            },
        ];
        // Overwrite with exact same length (8 bytes) AND restore exact pre-edit mtime!
        std::fs::write(&host_a, b"CCCC3333").unwrap();
        let c_path = CString::new(host_a.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0, "utimensat failed");

        mirror.sync_in(&vfs).unwrap();
        assert_eq!(
            vfs.lock().unwrap().read_file("/work/a.txt").unwrap(),
            b"CCCC3333",
            "same-size + identical-mtime edit inside <50ms window was missed!"
        );
    }

    // 4. Five rapid consecutive sub-50ms same-size edit cycles.
    for round in 0..5u8 {
        mirror.sync_out(&vfs).unwrap();
        let payload = format!("RND{round}ZZZZ");
        assert_eq!(payload.len(), 8);
        std::fs::write(&host_a, payload.as_bytes()).unwrap();
        mirror.sync_in(&vfs).unwrap();
        assert_eq!(
            vfs.lock().unwrap().read_file("/work/a.txt").unwrap(),
            payload.as_bytes(),
            "rapid sub-50ms round {round} edit missed"
        );
    }

    // 5. External host corruption while VFS rev is unchanged: NO-OP sync_out MUST heal stage file
    //    back to authoritative VFS bytes!
    let expected = vfs.lock().unwrap().read_file("/work/a.txt").unwrap();
    std::fs::write(&host_a, b"CORRUPT!").unwrap();
    mirror.sync_out(&vfs).unwrap();
    assert_eq!(
        std::fs::read(&host_a).unwrap(),
        expected,
        "sync_out failed to heal externally mutated host stage file"
    );
}

// ---------------------------------------------------------------------------
// 3. Multi-Process Isolation: Pipes, fork() COW, mprotect RO Trap, MADV_DONTNEED & ASID
// ---------------------------------------------------------------------------

#[test]
fn w17_multiprocess_isolation_pipes_fork_cow_mprotect_madvise_and_asid() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = new_rt();
    let cache_dir = shared_test_cache_dir();

    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let has_probe = stage_probe_in_vfs(&vfs);
    let sb = build_busybox_sandbox(
        bundle,
        Arc::clone(&vfs),
        1,
        false,
        NetworkPolicy::default(),
        &cache_dir,
        &rt,
    );

    // 1. Rapid multi-process pipeline ping-pong (12 iterations of 4-stage pipeline -> deterministic hash).
    let expected_lines: String = (1..=200)
        .rev()
        .map(|n| format!("{}:{}\n", n, n * n))
        .collect();
    let expected_hash = sha256_hex(expected_lines.as_bytes());
    let pipe_out = sb
        .exec(
            make_req(OsCommand::Shell(
                r#"
                set -e
                i=0
                while [ "$i" -lt 12 ]; do
                    H=$(seq 1 200 | awk '{print $1 ":" ($1*$1)}' | sort -t: -k1,1nr | sha256sum | cut -d' ' -f1)
                    echo "$H"
                    i=$((i + 1))
                done
                "#
                .to_string(),
            )),
            None,
        )
        .unwrap();
    assert_eq!(
        pipe_out.exit_code,
        0,
        "pipeline failed: stderr={}",
        String::from_utf8_lossy(&pipe_out.stderr_bytes)
    );
    let hashes: Vec<&str> = std::str::from_utf8(&pipe_out.stdout_bytes)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(hashes.len(), 12);
    for (idx, h) in hashes.iter().enumerate() {
        assert_eq!(*h, expected_hash, "pipeline iteration {idx} mismatch");
    }

    // 2. Native AArch64 ELF probes: fork COW + mprotect 4 KiB RO/PROT_NONE trap + MADV_DONTNEED + ASID switch_mm.
    if has_probe {
        for subcmd in ["fork-cow", "mprotect-madvise", "asid"] {
            let out = sb
                .exec(
                    make_req(OsCommand::Argv(vec![
                        "/work/.w17_probe".to_string(),
                        subcmd.to_string(),
                    ])),
                    None,
                )
                .unwrap();
            assert_eq!(
                out.exit_code,
                0,
                "probe `{subcmd}` failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout_bytes),
                String::from_utf8_lossy(&out.stderr_bytes)
            );
        }
    } else {
        eprintln!("[w17] skipping AArch64 guest probe (zig toolchain not installed)");
    }

    sb.stop().unwrap();
}

// ---------------------------------------------------------------------------
// 4. Multi-Thread clone + Atomics & Concurrent 9P Shared-File Read Consistency (2 vCPU)
// ---------------------------------------------------------------------------

#[test]
fn w17_multithread_clone_atomics_and_concurrent_9p_reads() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = new_rt();
    let cache_dir = shared_test_cache_dir();

    let mut mem = MemoryVfs::new();
    mem.mkdir(
        "/work/shared",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();

    // 8 files spanning TREAD_SMALL boundary (37B .. 64 KiB) and standard TREAD (65 KiB, 96 KiB).
    let sizes = [37usize, 4095, 4096, 4097, 32 * 1024, 64 * 1024, 65 * 1024, 96 * 1024];
    let mut expected_hashes: BTreeMap<String, String> = BTreeMap::new();
    for (idx, &sz) in sizes.iter().enumerate() {
        let data: Vec<u8> = (0..sz)
            .map(|j| ((idx * 53 + j * 31 + 11) & 0xff) as u8)
            .collect();
        let name = format!("/work/shared/f_{idx}_{sz}.bin");
        expected_hashes.insert(name.clone(), sha256_hex(&data));
        mem.write_file(&name, &data, WriteFileOptions::default())
            .unwrap();
    }

    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let has_probe = stage_probe_in_vfs(&vfs);
    let sb = build_busybox_sandbox(
        bundle,
        Arc::clone(&vfs),
        2,
        false,
        NetworkPolicy::default(),
        &cache_dir,
        &rt,
    );

    // 1. Concurrent 9P reads: 8 parallel subshells x 2 rounds hitting all 8 shared files simultaneously.
    let out = sb
        .exec(
            make_req(OsCommand::Shell(
                r#"
                set -e
                CPUS=$(cat /sys/devices/system/cpu/online)
                for round in 1 2; do
                    for w in 1 2 3 4 5 6 7 8; do
                        (sha256sum /work/shared/f_*.bin | sort -k2 > "/tmp/r_${round}_${w}.sha") &
                    done
                    wait
                    for w in 2 3 4 5 6 7 8; do
                        diff -u "/tmp/r_${round}_1.sha" "/tmp/r_${round}_${w}.sha"
                    done
                done
                echo "CPUS=$CPUS"
                cat /tmp/r_1_1.sha
                "#
                .to_string(),
            )),
            None,
        )
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout_bytes);
    let stderr = String::from_utf8_lossy(&out.stderr_bytes);
    assert_eq!(out.exit_code, 0, "concurrent 9P failed\nstdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("CPUS=0-1"), "expected 2 CPUs online: {stdout}");

    let mut verified = 0usize;
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(h), Some(path)) = (parts.next(), parts.next())
            && let Some(want) = expected_hashes.get(path)
        {
            assert_eq!(h, want, "torn/corrupted concurrent 9P read for {path}");
            verified += 1;
        }
    }
    assert_eq!(verified, expected_hashes.len(), "missing sha256 entries in stdout:\n{stdout}");

    // 2. Multi-thread clone / pthread atomic fetch_add + CAS + mutex + release-acquire under 2 vCPUs.
    if has_probe {
        let atomic_out = sb
            .exec(
                make_req(OsCommand::Argv(vec![
                    "/work/.w17_probe".to_string(),
                    "clone-atomics".to_string(),
                ])),
                None,
            )
            .unwrap();
        assert_eq!(
            atomic_out.exit_code,
            0,
            "clone-atomics failed: stdout={} stderr={}",
            String::from_utf8_lossy(&atomic_out.stdout_bytes),
            String::from_utf8_lossy(&atomic_out.stderr_bytes)
        );
        assert!(
            String::from_utf8_lossy(&atomic_out.stdout_bytes)
                .contains("CLONE_ATOMICS_OK add=80000 cas=40000 mu=10000")
        );
    } else {
        eprintln!("[w17] skipping clone-atomics probe (zig toolchain not installed)");
    }

    sb.stop().unwrap();
}

// ---------------------------------------------------------------------------
// 5. Persistent Disk Durability & Concurrent Two-VM Layered CoW Isolation
// ---------------------------------------------------------------------------

#[test]
fn w17_persistent_disk_durability_and_layered_cow_isolation() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let Some((distro_name, distro_img)) = find_local_ro_distro() else {
        return;
    };
    let rt = new_rt();

    // Snapshot original RO distro image metadata to prove it is NEVER mutated.
    let ro_meta_before = std::fs::metadata(&distro_img).unwrap();
    let ro_len_before = ro_meta_before.len();
    let ro_mtime_before = ro_meta_before.modified().unwrap();

    // Isolated temporary directory ONLY — NEVER touch user OPFS/IDB/data stores!
    let temp_root = tempfile::tempdir().unwrap();
    let persist_disk_path = temp_root.path().join("w17-test-persist.kwdata.sqlite");
    let cache_dir = shared_test_cache_dir();

    let make_distro_vm = |persist: OsPersistSetting, cache: &Path| {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let vm = WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some(distro_name.clone()),
                memory_mib: Some(256),
                cpus: Some(1),
                jit: true,
                persist: Some(persist),
                bundle_path: Some(bundle.clone()),
                distro_path: Some(distro_img.clone()),
                distro_cache_dir: Some(cache.to_path_buf()),
                artifact_base_url: None,
                offline: true,
                network: false,
                ..WasmOsConfig::default()
            },
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: vfs,
            default_network_policy: Arc::new(NetworkPolicy::default()),
            cache_dir: Some(cache.to_path_buf()),
            data_dir: Some(temp_root.path().to_path_buf()),
            runtime_handle: rt.handle().clone(),
        })
        .unwrap();
        vm.boot().unwrap();
        vm
    };

    // Part A: Persistent disk durability across 3 VM restarts.
    let blob_hash: String;
    {
        let vm1 = make_distro_vm(OsPersistSetting::Path(persist_disk_path.clone()), &cache_dir);
        let out1 = vm1
            .exec(
                make_req(OsCommand::Shell(
                    r#"
                    set -e
                    printf 'PERSIST_GEN_1\n' > /var/tmp/w17_persist.txt
                    dd if=/dev/urandom of=/var/tmp/w17_blob.bin bs=4096 count=16 2>/dev/null
                    sha256sum /var/tmp/w17_blob.bin | cut -d' ' -f1
                    sync
                    "#
                    .to_string(),
                )),
                None,
            )
            .unwrap();
        assert_eq!(
            out1.exit_code,
            0,
            "vm1 persist write failed: stderr={}",
            String::from_utf8_lossy(&out1.stderr_bytes)
        );
        blob_hash = String::from_utf8_lossy(&out1.stdout_bytes).trim().to_string();
        assert_eq!(blob_hash.len(), 64, "unexpected sha256: {blob_hash:?}");
        vm1.stop().unwrap();
    }

    assert!(persist_disk_path.is_file(), "persistent SQLite disk file was not created");

    {
        let vm2 = make_distro_vm(OsPersistSetting::Path(persist_disk_path.clone()), &cache_dir);
        let out2 = vm2
            .exec(
                make_req(OsCommand::Shell(
                    r#"
                    set -e
                    [ "$(cat /var/tmp/w17_persist.txt)" = "PERSIST_GEN_1" ]
                    sha256sum /var/tmp/w17_blob.bin | cut -d' ' -f1
                    printf 'PERSIST_GEN_2\n' >> /var/tmp/w17_persist.txt
                    sync
                    "#
                    .to_string(),
                )),
                None,
            )
            .unwrap();
        assert_eq!(
            out2.exit_code,
            0,
            "vm2 persist readback failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out2.stdout_bytes),
            String::from_utf8_lossy(&out2.stderr_bytes)
        );
        assert_eq!(
            String::from_utf8_lossy(&out2.stdout_bytes).trim(),
            blob_hash,
            "persistent 64 KiB blob hash corrupted across VM restart!"
        );
        vm2.stop().unwrap();
    }

    {
        let vm3 = make_distro_vm(OsPersistSetting::Path(persist_disk_path), &cache_dir);
        let out3 = vm3
            .exec(
                make_req(OsCommand::Shell(
                    "cat /var/tmp/w17_persist.txt".to_string(),
                )),
                None,
            )
            .unwrap();
        assert_eq!(out3.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&out3.stdout_bytes),
            "PERSIST_GEN_1\nPERSIST_GEN_2\n"
        );
        vm3.stop().unwrap();
    }

    // Part B: Two concurrent VMs sharing the SAME RO distro image (and warm CoW snapshot cache)
    // MUST remain 100% write-isolated!
    let vm_a = Arc::new(make_distro_vm(OsPersistSetting::Bool(false), &cache_dir));
    let vm_b = Arc::new(make_distro_vm(OsPersistSetting::Bool(false), &cache_dir));

    let va = Arc::clone(&vm_a);
    let vb = Arc::clone(&vm_b);
    let ha = std::thread::spawn(move || {
        va.exec(
            make_req(OsCommand::Shell(
                r#"
                set -e
                printf 'VM_A_EXCLUSIVE\n' > /var/tmp/w17_cow_iso.txt
                printf 'VM_A_ONLY\n' > /var/tmp/only_a.txt
                sleep 0.15
                [ "$(cat /var/tmp/w17_cow_iso.txt)" = "VM_A_EXCLUSIVE" ]
                [ ! -e /var/tmp/only_b.txt ]
                echo "ISO_A_OK"
                "#
                .to_string(),
            )),
            None,
        )
        .unwrap()
    });
    let hb = std::thread::spawn(move || {
        vb.exec(
            make_req(OsCommand::Shell(
                r#"
                set -e
                printf 'VM_B_EXCLUSIVE\n' > /var/tmp/w17_cow_iso.txt
                printf 'VM_B_ONLY\n' > /var/tmp/only_b.txt
                sleep 0.15
                [ "$(cat /var/tmp/w17_cow_iso.txt)" = "VM_B_EXCLUSIVE" ]
                [ ! -e /var/tmp/only_a.txt ]
                echo "ISO_B_OK"
                "#
                .to_string(),
            )),
            None,
        )
        .unwrap()
    });
    let oa = ha.join().unwrap();
    let ob = hb.join().unwrap();
    assert_eq!(
        oa.exit_code,
        0,
        "vm_a CoW isolation failed: stdout={} stderr={}",
        String::from_utf8_lossy(&oa.stdout_bytes),
        String::from_utf8_lossy(&oa.stderr_bytes)
    );
    assert_eq!(
        ob.exit_code,
        0,
        "vm_b CoW isolation failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ob.stdout_bytes),
        String::from_utf8_lossy(&ob.stderr_bytes)
    );
    assert!(String::from_utf8_lossy(&oa.stdout_bytes).contains("ISO_A_OK"));
    assert!(String::from_utf8_lossy(&ob.stdout_bytes).contains("ISO_B_OK"));

    vm_a.stop().unwrap();
    vm_b.stop().unwrap();

    // RO distro image on host disk MUST be completely unmodified!
    let ro_meta_after = std::fs::metadata(&distro_img).unwrap();
    assert_eq!(ro_meta_after.len(), ro_len_before);
    assert_eq!(ro_meta_after.modified().unwrap(), ro_mtime_before);
}

// ---------------------------------------------------------------------------
// 6. Clock Monotonicity (CLOCK_MONOTONIC + Shell date/uptime) on UP & SMP
// ---------------------------------------------------------------------------

#[test]
fn w17_clock_monotonicity_up_and_smp_live_guest() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = new_rt();
    let cache_dir = shared_test_cache_dir();

    for cpus in [1u32, 2u32] {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let has_probe = stage_probe_in_vfs(&vfs);
        let sb = build_busybox_sandbox(
            bundle.clone(),
            Arc::clone(&vfs),
            cpus,
            false,
            NetworkPolicy::default(),
            &cache_dir,
            &rt,
        );

        // 1. Rapid consecutive shell date +%s & /proc/uptime monotonicity check
        let sh_out = sb
            .exec(
                make_req(OsCommand::Shell(
                    r#"
                    set -e
                    prev_s=0
                    i=0
                    while [ "$i" -lt 30 ]; do
                        cur_s=$(date +%s)
                        [ "$cur_s" -ge "$prev_s" ]
                        prev_s=$cur_s
                        i=$((i + 1))
                    done
                    u1=$(cut -d' ' -f1 /proc/uptime)
                    sleep 0.05
                    u2=$(cut -d' ' -f1 /proc/uptime)
                    awk -v a="$u1" -v b="$u2" 'BEGIN { exit (b >= a ? 0 : 1) }'
                    echo "SHELL_CLOCK_OK:$prev_s"
                    "#
                    .to_string(),
                )),
                None,
            )
            .unwrap();
        assert_eq!(
            sh_out.exit_code,
            0,
            "cpus={cpus} shell clock check failed: stderr={}",
            String::from_utf8_lossy(&sh_out.stderr_bytes)
        );
        assert!(String::from_utf8_lossy(&sh_out.stdout_bytes).contains("SHELL_CLOCK_OK:"));

        // 2. High-frequency clock_gettime(CLOCK_MONOTONIC) per-thread + cross-thread lock-ordered check
        if has_probe {
            let probe_out = sb
                .exec(
                    make_req(OsCommand::Argv(vec![
                        "/work/.w17_probe".to_string(),
                        "clock-mono".to_string(),
                    ])),
                    None,
                )
                .unwrap();
            assert_eq!(
                probe_out.exit_code,
                0,
                "cpus={cpus} clock-mono failed: stdout={} stderr={}",
                String::from_utf8_lossy(&probe_out.stdout_bytes),
                String::from_utf8_lossy(&probe_out.stderr_bytes)
            );
            assert!(String::from_utf8_lossy(&probe_out.stdout_bytes).contains("CLOCK_MONO_OK"));
        } else {
            eprintln!("[w17] skipping clock-mono probe (zig toolchain not installed)");
        }

        sb.stop().unwrap();
    }
}

// ---------------------------------------------------------------------------
// 7. NetworkPolicy SSRF/CIDR/Host Under RX GRO + /dev/kwaccel Streaming & Bad-CRC
// ---------------------------------------------------------------------------

#[test]
fn w17_network_policy_ssrf_under_rx_gro_and_kwaccel_streaming() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = new_rt();
    let cache_dir = shared_test_cache_dir();

    // Start local loopback HTTP server (guest reaches host loopback at 10.0.2.2:<port>).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _ = listener.set_nonblocking(true);
    let stop_srv = Arc::new(AtomicBool::new(false));
    let evil_hits = Arc::new(AtomicUsize::new(0));
    let ssrf_hits = Arc::new(AtomicUsize::new(0));

    let big_payload: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 41 + 13) & 0xff) as u8)
        .collect();
    let big_hash = sha256_hex(&big_payload);

    let stop_clone = Arc::clone(&stop_srv);
    let evil_clone = Arc::clone(&evil_hits);
    let ssrf_clone = Arc::clone(&ssrf_hits);
    let srv_payload = big_payload.clone();
    let srv_thread = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = sock.set_write_timeout(Some(Duration::from_secs(10)));
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = sock.read(&mut buf) {
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let low = req.to_ascii_lowercase();
                        if low.contains("host: evil.example") {
                            evil_clone.fetch_add(1, Ordering::SeqCst);
                        }
                        if low.contains("get /ssrf ") {
                            ssrf_clone.fetch_add(1, Ordering::SeqCst);
                        }
                        if req.starts_with("GET /gro ") {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                srv_payload.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes());
                            let _ = sock.write_all(&srv_payload);
                        } else {
                            let body = b"OK";
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes());
                            let _ = sock.write_all(body);
                        }
                        let _ = sock.flush();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let has_probe = stage_probe_in_vfs(&vfs);

    let default_net = NetworkPolicy {
        allow_network: true,
        block_private_networks: false,
        deny_domains: vec![DomainPattern::parse("evil.example").unwrap()],
        ..NetworkPolicy::default()
    };
    let sb = build_busybox_sandbox(
        bundle,
        Arc::clone(&vfs),
        1,
        true,
        default_net,
        &cache_dir,
        &rt,
    );

    // 1. Allowed Host over SLiRP RX GRO transfers 256 KiB byte-exact; blocked Host (`evil.example`)
    //    is rejected by the HTTP Host policy sniffer with 0 hits reaching server.
    let mut net_req = make_req(OsCommand::Shell(format!(
        r#"
        set -e
        # Wait briefly for DHCP lease on eth0
        i=0
        while ! ip addr show eth0 2>/dev/null | grep -q '10\.0\.2\.' && [ "$i" -lt 100 ]; do
            usleep 20000
            i=$((i + 1))
        done
        wget -q -O /tmp/gro.bin --header='Host: good.example' http://10.0.2.2:{port}/gro
        sha256sum /tmp/gro.bin | cut -d' ' -f1
        if wget -q -T 3 -O /tmp/evil.bin --header='Host: evil.example' http://10.0.2.2:{port}/evil 2>/dev/null; then
            echo "EVIL_HOST_BYPASS"
            exit 1
        fi
        echo "HOST_POLICY_OK"
        "#
    )));
    net_req.network_policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: false,
        deny_domains: vec![DomainPattern::parse("evil.example").unwrap()],
        ..NetworkPolicy::default()
    });
    let net_out = sb.exec(net_req, None).unwrap();
    let net_stdout = String::from_utf8_lossy(&net_out.stdout_bytes);
    let net_stderr = String::from_utf8_lossy(&net_out.stderr_bytes);
    assert_eq!(net_out.exit_code, 0, "net test failed\nstdout={net_stdout}\nstderr={net_stderr}");
    assert!(
        net_stdout.contains(&big_hash),
        "256 KiB RX GRO payload hash mismatch: stdout={net_stdout}"
    );
    assert!(net_stdout.contains("HOST_POLICY_OK"));
    assert_eq!(evil_hits.load(Ordering::SeqCst), 0, "evil.example reached mock server!");

    // 2. Per-exec SSRF enforcement (`block_private_networks = true`): 10.0.2.2 MUST be blocked!
    let mut ssrf_req = make_req(OsCommand::Shell(format!(
        "if wget -q -T 3 -O - http://10.0.2.2:{port}/ssrf 2>/dev/null; then echo SSRF_BYPASS; exit 1; else echo SSRF_BLOCKED; fi"
    )));
    ssrf_req.network_policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: true,
        ..NetworkPolicy::default()
    });
    let ssrf_out = sb.exec(ssrf_req, None).unwrap();
    assert_eq!(ssrf_out.exit_code, 0);
    assert!(String::from_utf8_lossy(&ssrf_out.stdout_bytes).contains("SSRF_BLOCKED"));
    assert_eq!(ssrf_hits.load(Ordering::SeqCst), 0, "SSRF request reached loopback server!");

    // 3. /dev/kwaccel chunked streaming compression round-trip + corrupted Adler32 rejection.
    if has_probe {
        let accel_out = sb
            .exec(
                make_req(OsCommand::Argv(vec![
                    "/work/.w17_probe".to_string(),
                    "kwaccel-stream".to_string(),
                ])),
                None,
            )
            .unwrap();
        assert_eq!(
            accel_out.exit_code,
            0,
            "kwaccel-stream probe failed: stdout={} stderr={}",
            String::from_utf8_lossy(&accel_out.stdout_bytes),
            String::from_utf8_lossy(&accel_out.stderr_bytes)
        );
        let a_stdout = String::from_utf8_lossy(&accel_out.stdout_bytes);
        assert!(
            a_stdout.contains("KWACCEL_STREAM_AND_BADCRC_OK") || a_stdout.contains("KWACCEL_ABSENT"),
            "unexpected kwaccel probe output: {a_stdout:?}"
        );
    }

    sb.stop().unwrap();
    stop_srv.store(true, Ordering::Relaxed);
    let _ = srv_thread.join();
}
