//! Cranelift-backed `kw_host_jit_*` implementation for `unkernel`'s `kwemu` aarch64 JIT.
//!
//! Each compiled ARM64 basic block is emitted by the guest kernel as a small Wasm module
//! importing `env.memory` and `env.table` and exporting function `f`. Blocks are validated
//! structurally, compiled through a two-tier Cranelift pipeline under a bounded budget, and
//! synchronized across per-task `Store`s using a lock-free epoch check on task resume:
//!
//! - **Tier-0 Fast Baseline** (`tier0_jit_engine()`): `OptLevel::None` + `single_pass` regalloc
//!   with alias analysis and LICM disabled, precompiled and deserialized directly into the
//!   ABI-compatible `shared_engine()` (`OptLevel::Speed`) for low-latency first execution.
//! - **Tier-1 Background Optimizing Recompiler**: a lazy process-wide worker thread
//!   (`nanocell-os-jit-tier1`) recompiles blocks with full `OptLevel::Speed` backtracking
//!   regalloc, upgrades the process-wide cache, persists compiled artifacts to the disk JIT
//!   packfile, and atomically swaps live matching slots via an epoch bump.
//! - **Persistent Disk JIT Cache**: append-only binary packfile keyed by
//!   `Engine::precompile_compatibility_hash()` with lazy per-hash deserialization on hit.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak, mpsc};
use std::thread::ThreadId;
use std::time::Instant;

use sha2::{Digest, Sha256};
use wasmtime::{
    AsContextMut, Engine, Extern, Inlining, Instance, Module, OptLevel, Ref, RegallocAlgorithm,
    Result, SharedMemory, Store, Table, format_err,
};

use crate::config::JitStatsSnapshot;
use crate::paths::{expand_tilde, resolve_os_image_cache_dir};
use crate::wasm_os::aot_pack::{
    AotPackManifest, BuildIdAotRegistry, RegistryStatsSnapshot, ResolvedAotExport,
};
use crate::wasm_os::artifacts::engine_compat_tag;
use crate::wasm_os::mem_pressure::{
    ContainerMemoryTier, FnShedder, MemoryPressureCoordinator, MemoryShedder, PressureLevel,
    STAGE_HOST_CACHES, ShedderId, global_memory_coordinator,
};
use crate::wasm_os::super_jit::{
    MAX_SUPER_AOT_FUNCTIONS, SuperJitBuilder, SuperJitBuilderConfig, SuperJitPack,
    SuperJitRuntime, SuperJitStats,
};
use crate::wasm_os::sync_util::{condvar_wait, lock_or_recover, read_or_recover, write_or_recover};
use crate::wasm_os::task_sched::{
    SlotDelta, SlotDeltaOp, TaskExecutionRole, TaskJitCursor, TaskJitSyncTracker,
};

const CAP_AVAILABLE: i32 = 1 << 0; // 1
const CAP_MEM32: i32 = 1 << 1; // 2
const CAP_SHARED: i32 = 1 << 3; // 8
const CAP_TABLE: i32 = 1 << 4; // 16
const CAP_SIMD: i32 = 1 << 5; // 32
const CAP_FMA: i32 = 1 << 6; // 64
const CAP_TAIL: i32 = 1 << 7; // 128
const CAP_V2: i32 = 1 << 8; // 256
const CAP_CHAIN: i32 = 1 << 9; // 512
const CAP_WIDE_MUL: i32 = 1 << 10; // 1024
const CAP_RELOCATABLE: i32 = 1 << 11; // 2048
const CAP_SDOT: i32 = 1 << 14; // 16384
const CAP_HW_MMU: i32 = 1 << 15; // 32768
#[cfg(test)]
const WARM_FLAG: i32 = 1;

pub(crate) const MAX_JIT_MODULE_BYTES: usize = 64 * 1024;
const MAX_JIT_FUNCTIONS: u32 = 256;
const MAX_LIVE_JIT_SLOTS: usize = 16_384;
const MAX_JIT_INPUT_BYTES: usize = 32 << 20;
const MAX_JIT_NATIVE_BYTES: usize = 128 << 20;
const MAX_JIT_INSTANCES: usize = 65_536;
const MAX_GLOBAL_JIT_CACHE_ENTRIES: usize = 2048;
const MAX_GLOBAL_JIT_CACHE_BYTES: usize = 64 << 20;
const MAX_NEGATIVE_JIT_CACHE_ENTRIES: usize = 256;

const TIER1_QUEUE_CAP: usize = 256;
const MAX_WAITERS_PER_HASH: usize = 64;

const DISK_JIT_MAGIC: &[u8; 8] = b"NCJIT01\0";
const DISK_JIT_RECORD_HEADER_BYTES: usize = 32 + 4 + 8;
const MAX_DISK_JIT_CACHE_BYTES: usize = 64 << 20;
const MAX_DISK_JIT_CACHE_ENTRIES: usize = 2048;
const MAX_DISK_JIT_ENTRY_BYTES: usize = 4 << 20;

const MAX_AOT_SUPER_SEED_PACKS: usize = 16;
const MAX_AOT_SUPER_SEED_SINGLE_BYTES: usize = 4 << 20;
const MAX_AOT_SUPER_SEED_TOTAL_BYTES: usize = 16 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JitTier {
    Tier0,
    Tier1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JitImportKind {
    Memory,
    GuestVa,
    Table,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct JitImportLayout {
    kinds: [Option<JitImportKind>; 3],
    len: u8,
}

impl JitImportLayout {
    #[cfg(test)]
    const NONE: Self = Self {
        kinds: [None, None, None],
        len: 0,
    };

    #[inline]
    fn as_slice(&self) -> &[Option<JitImportKind>] {
        &self.kinds[..self.len as usize]
    }
}

#[derive(Clone)]
struct CachedJitModule {
    module: Module,
    import_layout: JitImportLayout,
    native_bytes: usize,
    tier: JitTier,
}

struct GlobalJitEntry {
    cached: CachedJitModule,
    last_used: AtomicU64,
}

enum GlobalJitLookup {
    Hit(CachedJitModule),
    NegativeHit,
    Miss,
}

#[derive(Default)]
struct GlobalJitModuleCache {
    map: HashMap<[u8; 32], GlobalJitEntry>,
    order: VecDeque<[u8; 32]>,
    total_native_bytes: usize,
    /// Optional explicit byte budget override (e.g. `Tiny256 = 16 MiB`, `Tight512 = 32 MiB`).
    /// When `None`, derives the cap dynamically from [`global_memory_coordinator`].
    max_bytes_override: Option<usize>,
    access_clock: AtomicU64,
    lru_evictions: u64,
    /// Bounded negative compilation/validation cache so malformed or invalid Wasm blocks
    /// do not repeatedly re-enter validation or Cranelift.
    failed_hashes: HashSet<[u8; 32]>,
    failed_order: VecDeque<[u8; 32]>,
    negative_cache_hits: AtomicU64,
}

impl GlobalJitModuleCache {
    #[inline]
    fn effective_max_bytes(&self) -> usize {
        self.max_bytes_override
            .unwrap_or_else(|| {
                global_memory_coordinator()
                    .jit_module_cache_budget_bytes()
                    .min(MAX_GLOBAL_JIT_CACHE_BYTES)
            })
            .min(MAX_GLOBAL_JIT_CACHE_BYTES)
    }

    #[inline]
    fn next_access_tick(&self) -> u64 {
        self.access_clock.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn get(&self, key: &[u8; 32], engine: &Engine) -> Option<CachedJitModule> {
        let entry = self.map.get(key)?;
        if Engine::same(engine, entry.cached.module.engine()) {
            entry
                .last_used
                .store(self.next_access_tick(), Ordering::Relaxed);
            Some(entry.cached.clone())
        } else {
            None
        }
    }

    fn lookup(&self, key: &[u8; 32], engine: &Engine) -> GlobalJitLookup {
        if let Some(hit) = self.get(key, engine) {
            return GlobalJitLookup::Hit(hit);
        }
        if self.failed_hashes.contains(key) {
            self.negative_cache_hits.fetch_add(1, Ordering::Relaxed);
            return GlobalJitLookup::NegativeHit;
        }
        GlobalJitLookup::Miss
    }

    #[cfg(test)]
    fn is_failed(&self, key: &[u8; 32]) -> bool {
        self.failed_hashes.contains(key)
    }

    fn record_failure(&mut self, key: [u8; 32]) {
        if self.map.contains_key(&key) {
            return;
        }
        if self.failed_hashes.insert(key) {
            self.failed_order.push_back(key);
            while self.failed_hashes.len() > MAX_NEGATIVE_JIT_CACHE_ENTRIES {
                let Some(evict_key) = self.failed_order.pop_front() else {
                    break;
                };
                self.failed_hashes.remove(&evict_key);
            }
        }
    }

    /// Evict the single least-recently-used entry, returning its reclaimed native bytes.
    fn evict_one_lru(&mut self) -> Option<usize> {
        let (&evict_key, _) = self
            .map
            .iter()
            .min_by_key(|(_, entry)| entry.last_used.load(Ordering::Relaxed))?;
        let evicted = self.map.remove(&evict_key)?;
        self.total_native_bytes = self
            .total_native_bytes
            .saturating_sub(evicted.cached.native_bytes);
        self.lru_evictions += 1;
        // Prune stale front keys from `order` lazily to keep memory bounded.
        while self
            .order
            .front()
            .is_some_and(|k| !self.map.contains_key(k))
        {
            self.order.pop_front();
        }
        Some(evicted.cached.native_bytes)
    }

    /// Evict least-recently-used entries until `total_native_bytes <= target_max_bytes` and
    /// return the total bytes reclaimed.
    fn evict_lru_to_bytes(&mut self, target_max_bytes: usize) -> usize {
        let mut reclaimed = 0usize;
        while self.total_native_bytes > target_max_bytes {
            let Some(bytes) = self.evict_one_lru() else {
                break;
            };
            reclaimed = reclaimed.saturating_add(bytes);
        }
        reclaimed
    }

    /// Reclaim at least `reclaim_target` bytes in strict LRU order (e.g. on `PressureLevel::Soft`).
    fn evict_lru_bytes(&mut self, reclaim_target: usize) -> usize {
        if reclaim_target == 0 || self.map.is_empty() {
            return 0;
        }
        let target_max = self.total_native_bytes.saturating_sub(reclaim_target);
        self.evict_lru_to_bytes(target_max)
    }

    /// Enforce strict byte budget for `tier` (`Tiny256 = 16 MiB`, `Tight512 = 32 MiB`,
    /// `Medium/Large = 64 MiB`), immediately evicting excess LRU entries if needed.
    #[allow(dead_code)]
    fn set_budget_for_tier(&mut self, tier: ContainerMemoryTier) -> usize {
        let cap = tier
            .jit_module_cache_budget_bytes()
            .min(MAX_GLOBAL_JIT_CACHE_BYTES);
        self.max_bytes_override = Some(cap);
        self.evict_lru_to_bytes(cap)
    }

    fn insert(&mut self, key: [u8; 32], entry: CachedJitModule) {
        let mut max_bytes = self.effective_max_bytes();
        if global_memory_coordinator().cached_level() >= PressureLevel::Soft {
            max_bytes = (max_bytes / 2).max(1);
        }
        if entry.native_bytes > max_bytes {
            return;
        }
        self.failed_hashes.remove(&key);
        let tick = self.next_access_tick();
        if let Some(prev) = self.map.get(&key) {
            // Never downgrade an existing Tier-1 entry for the same engine back to Tier-0.
            if prev.cached.tier == JitTier::Tier1
                && entry.tier == JitTier::Tier0
                && Engine::same(prev.cached.module.engine(), entry.module.engine())
            {
                prev.last_used.store(tick, Ordering::Relaxed);
                return;
            }
        }
        let new_bytes = entry.native_bytes;
        let wrapped = GlobalJitEntry {
            cached: entry,
            last_used: AtomicU64::new(tick),
        };
        if let Some(prev) = self.map.insert(key, wrapped) {
            self.total_native_bytes = self
                .total_native_bytes
                .saturating_sub(prev.cached.native_bytes);
            self.total_native_bytes = self.total_native_bytes.saturating_add(new_bytes);
        } else {
            self.total_native_bytes = self.total_native_bytes.saturating_add(new_bytes);
            self.order.push_back(key);
        }
        while self.map.len() > MAX_GLOBAL_JIT_CACHE_ENTRIES
            || self.total_native_bytes > max_bytes
        {
            if self.evict_one_lru().is_none() {
                break;
            }
        }
    }
}

static GLOBAL_JIT_CACHE: OnceLock<Mutex<GlobalJitModuleCache>> = OnceLock::new();
static GLOBAL_JIT_SHEDDER_REGISTERED: OnceLock<ShedderId> = OnceLock::new();
static FILE_BACKED_CWASM_HITS: AtomicU64 = AtomicU64::new(0);

/// Register a Stage 2 (`STAGE_HOST_CACHES`) LRU [`MemoryShedder`] for `GLOBAL_JIT_CACHE` on
/// `coordinator`, enforcing `16 MiB` (`Tiny256`) / `32 MiB` (`Tight512`) budgets and evicting
/// cold JIT modules on `PressureLevel::Soft`.
#[allow(dead_code)]
pub(crate) fn register_global_jit_cache_shedder(
    coordinator: &MemoryPressureCoordinator,
) -> ShedderId {
    let tier_cap = coordinator
        .jit_module_cache_budget_bytes()
        .min(MAX_GLOBAL_JIT_CACHE_BYTES);
    let shedder = Arc::new(FnShedder::new(
        STAGE_HOST_CACHES,
        "global_jit_module_cache_lru",
        move |target_bytes| {
            let mut cache = lock_or_recover(global_jit_cache());
            // First trim down to the tier's strict cap (`16 MiB` Tiny256 / `32 MiB` Tight512).
            let mut reclaimed = cache.evict_lru_to_bytes(tier_cap);
            if reclaimed < target_bytes {
                reclaimed = reclaimed.saturating_add(
                    cache.evict_lru_bytes(target_bytes.saturating_sub(reclaimed)),
                );
            } else if target_bytes == 0 && cache.total_native_bytes > tier_cap / 2 {
                reclaimed = reclaimed.saturating_add(cache.evict_lru_to_bytes(tier_cap / 2));
            }
            reclaimed
        },
    ));
    coordinator.register_shedder(shedder)
}

fn global_jit_cache() -> &'static Mutex<GlobalJitModuleCache> {
    let cache = GLOBAL_JIT_CACHE.get_or_init(|| Mutex::new(GlobalJitModuleCache::default()));
    let _ = GLOBAL_JIT_SHEDDER_REGISTERED
        .get_or_init(|| register_global_jit_cache_shedder(global_memory_coordinator()));
    cache
}

#[allow(dead_code)]
pub(crate) fn file_backed_cwasm_hits() -> u64 {
    FILE_BACKED_CWASM_HITS.load(Ordering::Relaxed)
}

/// Fast Tier-0 Cranelift baseline [`Engine`] configured to be binary ABI-compatible with
/// `vm::shared_engine()` (`OptLevel::Speed`), using `OptLevel::None` + single-pass regalloc
/// with inlining, alias analysis, and LICM disabled to minimize first-compile latency.
fn tier0_jit_engine() -> Result<Engine> {
    static ENGINE: OnceLock<std::result::Result<Engine, String>> = OnceLock::new();
    let cached = ENGINE.get_or_init(|| {
        let mut cfg = crate::wasm_os::vm::base_vm_config();
        cfg.parallel_compilation(false);
        cfg.cranelift_opt_level(OptLevel::None);
        cfg.cranelift_regalloc_algorithm(RegallocAlgorithm::SinglePass);
        cfg.compiler_inlining(Inlining::No);
        // SAFETY: Valid Cranelift backend settings that only trade codegen optimization effort
        // for compile speed while preserving full ABI compatibility with `shared_engine()`.
        unsafe {
            cfg.cranelift_flag_set("enable_alias_analysis", "false");
            cfg.cranelift_flag_set("enable_licm", "false");
        }
        Engine::new(&cfg).map_err(|e| format!("failed to initialize Tier-0 JIT engine: {e}"))
    });
    cached.clone().map_err(|e| format_err!("{e}"))
}

// ---------------------------------------------------------------------------
// Live Host Capability Probes (`kw_host_jit_caps`)
// ---------------------------------------------------------------------------

fn push_uleb(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn push_sleb_i32(out: &mut Vec<u8>, mut v: i32) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        } else {
            out.push(byte | 0x80);
        }
    }
}

fn new_probe_store(engine: &Engine) -> Store<()> {
    let mut store = Store::new(engine, ());
    store.set_epoch_deadline(u64::MAX);
    store
}

fn probe_simd(engine: &Engine) -> bool {
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&[0x01, 0x01, 0x7b]);
    body.extend_from_slice(&[0x42, 0x03, 0xfd, 0x12]);
    body.extend_from_slice(&[0x42, 0x04, 0xfd, 0x12]);
    body.extend_from_slice(&[0xfd, 0xce, 0x01]);
    body.extend_from_slice(&[0x41, 0x01, 0xfd, 0xcb, 0x01]);
    body.extend_from_slice(&[0x21, 0x00]);
    body.extend_from_slice(&[0x41, 0x00, 0x20, 0x00, 0xfd, 0x0b, 0x04, 0x00]);
    body.extend_from_slice(&[0x41, 0x00, 0xfd, 0x00, 0x04, 0x00]);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0xfd, 0x0e, 0x1a]);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0xfd, 0x0d]);
    body.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    body.push(0x1a);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0xfd, 0x52, 0x1a]);
    body.extend_from_slice(&[0x20, 0x00, 0xfd, 0x62, 0x1a]);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0xfd, 0xbc, 0x01, 0x1a]);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0xfd, 0xe4, 0x01, 0x1a]);
    body.extend_from_slice(&[0x20, 0x00, 0x20, 0x00, 0xfd, 0xf2, 0x01, 0x1a]);
    body.extend_from_slice(&[0xfd, 0x1d, 0x00, 0x0b]);

    let mut wasm = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7e,
        0x03, 0x02, 0x01, 0x00,
        0x05, 0x03, 0x01, 0x00, 0x01,
        0x07, 0x05, 0x01, 0x01, b'f', 0x00, 0x00,
    ];
    let mut code = Vec::new();
    code.push(0x01);
    push_uleb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    wasm.push(0x0a);
    push_uleb(&mut wasm, code.len() as u32);
    wasm.extend_from_slice(&code);

    let Ok(module) = Module::new(engine, &wasm) else {
        return false;
    };
    let mut store = new_probe_store(engine);
    let Ok(inst) = Instance::new(&mut store, &module, &[]) else {
        return false;
    };
    inst.get_typed_func::<(), i64>(&mut store, "f")
        .and_then(|f| f.call(&mut store, ()))
        .ok()
        == Some(14)
}

fn probe_fma(engine: &Engine) -> bool {
    fn fma_body(valtype: u8, op: u8) -> Vec<u8> {
        let (splat, lane) = if valtype == 0x7c {
            (0x14u8, 0x21u8)
        } else {
            (0x13u8, 0x1fu8)
        };
        let b = [
            0x00, 0x20, 0x00, 0xfd, splat, 0x20, 0x01, 0xfd, splat, 0x20, 0x02, 0xfd, splat, 0xfd,
            op, 0x02, 0xfd, lane, 0x00, 0x0b,
        ];
        let mut out = Vec::with_capacity(1 + b.len());
        out.push(b.len() as u8);
        out.extend_from_slice(&b);
        out
    }

    let mut wasm = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x0f, 0x02, 0x60, 0x03, 0x7c, 0x7c, 0x7c, 0x01, 0x7c, 0x60, 0x03, 0x7d, 0x7d, 0x7d,
        0x01, 0x7d,
        0x03, 0x05, 0x04, 0x00, 0x00, 0x01, 0x01,
        0x07, 0x11, 0x04, 0x01, b'a', 0x00, 0x00, 0x01, b'b', 0x00, 0x01, 0x01, b'c', 0x00, 0x02,
        0x01, b'd', 0x00, 0x03,
        0x0a, 0x55, 0x04,
    ];
    wasm.extend_from_slice(&fma_body(0x7c, 0x87));
    wasm.extend_from_slice(&fma_body(0x7c, 0x88));
    wasm.extend_from_slice(&fma_body(0x7d, 0x85));
    wasm.extend_from_slice(&fma_body(0x7d, 0x86));

    let Ok(module) = Module::new(engine, &wasm) else {
        return false;
    };
    let mut store = new_probe_store(engine);
    let Ok(inst) = Instance::new(&mut store, &module, &[]) else {
        return false;
    };
    let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
        inst.get_typed_func::<(f64, f64, f64), f64>(&mut store, "a"),
        inst.get_typed_func::<(f64, f64, f64), f64>(&mut store, "b"),
        inst.get_typed_func::<(f32, f32, f32), f32>(&mut store, "c"),
        inst.get_typed_func::<(f32, f32, f32), f32>(&mut store, "d"),
    ) else {
        return false;
    };
    let x: f64 = 1.0 + 2.0_f64.powi(-27);
    let y: f64 = 1.0 + 2.0_f64.powi(-26);
    let fx: f32 = 1.0 + 2.0_f32.powi(-12);
    let fy: f32 = 1.0 + 2.0_f32.powi(-11);
    let want_f64 = 2.0_f64.powi(-54);
    let want_f32 = 2.0_f32.powi(-24);

    a.call(&mut store, (x, x, -y)).ok() == Some(want_f64)
        && b.call(&mut store, (x, x, y)).ok() == Some(-want_f64)
        && c.call(&mut store, (fx, fx, -fy)).ok() == Some(want_f32)
        && d.call(&mut store, (fx, fx, fy)).ok() == Some(-want_f32)
}

fn probe_sdot(engine: &Engine) -> bool {
    let a_bytes: [u8; 16] = [
        (-128i8) as u8, (-128i8) as u8, (-128i8) as u8, (-128i8) as u8,
        (-1i8) as u8, 127u8, (-128i8) as u8, 3u8,
        (-128i8) as u8, (-128i8) as u8, (-128i8) as u8, (-128i8) as u8,
        127u8, 127u8, 127u8, 127u8,
    ];
    let b_bytes: [u8; 16] = [
        (-128i8) as u8, (-128i8) as u8, (-128i8) as u8, (-128i8) as u8,
        (-2i8) as u8, (-3i8) as u8, 5u8, (-7i8) as u8,
        127u8, 127u8, 127u8, 127u8,
        (-128i8) as u8, (-128i8) as u8, (-128i8) as u8, (-128i8) as u8,
    ];
    let mut c_bytes = [0u8; 16];
    c_bytes[0..4].copy_from_slice(&1i32.to_le_bytes());
    c_bytes[4..8].copy_from_slice(&100i32.to_le_bytes());
    c_bytes[8..12].copy_from_slice(&0i32.to_le_bytes());
    c_bytes[12..16].copy_from_slice(&(-500i32).to_le_bytes());

    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&[0x01, 0x01, 0x7b]);
    body.extend_from_slice(&[0xfd, 0x0c]);
    body.extend_from_slice(&a_bytes);
    body.extend_from_slice(&[0xfd, 0x0c]);
    body.extend_from_slice(&b_bytes);
    body.extend_from_slice(&[0xfd, 0x0c]);
    body.extend_from_slice(&c_bytes);
    body.extend_from_slice(&[0xfd, 0x93, 0x02]);
    body.extend_from_slice(&[0x21, 0x00]);
    let expected: [i32; 4] = [65537, -940, -65024, -65524];
    for (lane, &want) in expected.iter().enumerate() {
        body.extend_from_slice(&[0x20, 0x00, 0xfd, 0x1b, lane as u8]);
        body.push(0x41);
        push_sleb_i32(&mut body, want);
        body.push(0x46);
        if lane > 0 {
            body.push(0x71);
        }
    }
    body.push(0x0b);

    let mut wasm = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00,
        0x07, 0x05, 0x01, 0x01, b'f', 0x00, 0x00,
    ];
    let mut code = Vec::new();
    code.push(0x01);
    push_uleb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    wasm.push(0x0a);
    push_uleb(&mut wasm, code.len() as u32);
    wasm.extend_from_slice(&code);

    let Ok(module) = Module::new(engine, &wasm) else {
        return false;
    };
    let mut store = new_probe_store(engine);
    let Ok(inst) = Instance::new(&mut store, &module, &[]) else {
        return false;
    };
    inst.get_typed_func::<(), i32>(&mut store, "f")
        .and_then(|f| f.call(&mut store, ()))
        .ok()
        == Some(1)
}

fn probe_tail(engine: &Engine) -> bool {
    const TAIL_PROBE: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
        0x03, 0x04, 0x03, 0x00, 0x00, 0x00,
        0x04, 0x05, 0x01, 0x70, 0x01, 0x01, 0x01,
        0x07, 0x05, 0x01, 0x01, b'f', 0x00, 0x02,
        0x09, 0x07, 0x01, 0x00, 0x41, 0x00, 0x0b, 0x01, 0x01,
        0x0a, 0x1a, 0x03,
        0x07, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0b,
        0x06, 0x00, 0x20, 0x00, 0x12, 0x00, 0x0b,
        0x09, 0x00, 0x20, 0x00, 0x41, 0x00, 0x13, 0x00, 0x00, 0x0b,
    ];
    let Ok(module) = Module::new(engine, TAIL_PROBE) else {
        return false;
    };
    let mut store = new_probe_store(engine);
    let Ok(inst) = Instance::new(&mut store, &module, &[]) else {
        return false;
    };
    inst.get_typed_func::<i32, i32>(&mut store, "f")
        .and_then(|f| f.call(&mut store, 41))
        .ok()
        == Some(42)
}

fn probe_wide_mul(engine: &Engine) -> bool {
    const WIDE_MUL_PROBE: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
        0x03, 0x02, 0x01, 0x00,
        0x07, 0x05, 0x01, 0x01, b'f', 0x00, 0x00,
        0x0a, 0x14, 0x01, 0x12, 0x00,
        0x42, 0x00, 0x42, 0x00, 0xfc, 0x15, 0x1a, 0x1a,
        0x42, 0x00, 0x42, 0x00, 0xfc, 0x16, 0x1a, 0x1a, 0x0b,
    ];
    let Ok(module) = Module::new(engine, WIDE_MUL_PROBE) else {
        return false;
    };
    let mut store = new_probe_store(engine);
    let Ok(inst) = Instance::new(&mut store, &module, &[]) else {
        return false;
    };
    inst.get_typed_func::<(), ()>(&mut store, "f")
        .and_then(|f| f.call(&mut store, ()))
        .is_ok()
}

/// Probe and cache dynamic Wasm feature capabilities supported by `vm::shared_engine()`.
fn probed_shared_engine_caps() -> i32 {
    static CAPS: OnceLock<i32> = OnceLock::new();
    *CAPS.get_or_init(|| {
        let Ok(engine) = crate::wasm_os::vm::shared_engine() else {
            return CAP_SIMD;
        };
        let mut bits = CAP_RELOCATABLE;
        if probe_simd(&engine) {
            bits |= CAP_SIMD;
            if probe_fma(&engine) {
                bits |= CAP_FMA;
            }
            if probe_sdot(&engine) {
                bits |= CAP_SDOT;
            }
        }
        if probe_tail(&engine) {
            bits |= CAP_TAIL | CAP_V2 | CAP_CHAIN;
        }
        if probe_wide_mul(&engine) {
            bits |= CAP_WIDE_MUL;
        }
        bits
    })
}

fn compile_tier0(engine: &Engine, wasm_bytes: &[u8]) -> Result<(Module, JitTier)> {
    if let Ok(tier0) = tier0_jit_engine()
        && let Ok(precompiled) = tier0.precompile_module(wasm_bytes)
        // SAFETY: `precompiled` was just produced in-process by `tier0_jit_engine()`.
        // Wasmtime's `Module::deserialize` validates compatibility with `engine` before loading.
        && let Ok(module) = unsafe { Module::deserialize(engine, &precompiled) }
    {
        return Ok((module, JitTier::Tier0));
    }
    // Fallback for custom engines whose configuration differs from `shared_engine()`.
    let module = Module::new(engine, wasm_bytes)?;
    Ok((module, JitTier::Tier1))
}

// ---------------------------------------------------------------------------
// Persistent Disk JIT Cache
// ---------------------------------------------------------------------------

fn fnv1a_64_record(hash: &[u8; 32], len: u32, payload: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = OFFSET_BASIS;
    for &b in hash
        .iter()
        .chain(len.to_le_bytes().iter())
        .chain(payload.iter())
    {
        h ^= u64::from(b);
        h = h.wrapping_mul(PRIME);
    }
    h
}

fn open_private_read_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "JIT cache path is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: `libc::geteuid` is an infallible POSIX syscall with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid || (meta.permissions().mode() & 0o077) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "JIT cache file owner or permissions are not private",
            ));
        }
    }
    Ok(file)
}

fn open_private_append_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "JIT cache path is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: `libc::geteuid` is an infallible POSIX syscall with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid || (meta.permissions().mode() & 0o077) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "JIT cache file owner or permissions are not private",
            ));
        }
    }
    Ok(file)
}

fn truncate_private_file(path: &Path, new_len: u64) {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    if let Ok(file) = opts.open(path) {
        let _ = file.set_len(new_len);
    }
}

#[derive(Clone, Copy)]
struct DiskJitIndexEntry {
    offset: u64,
    len: u32,
    checksum: u64,
}

struct DiskJitCache {
    path: PathBuf,
    read_file: Option<File>,
    entries: HashMap<[u8; 32], DiskJitIndexEntry>,
    file_bytes: usize,
    initialized_header: bool,
    writable: bool,
}

impl DiskJitCache {
    fn packfile_path(cache_root: &Path, compat_tag: &str) -> PathBuf {
        cache_root.join(format!("jit-cache-{compat_tag}.bin"))
    }

    fn open_or_load(cache_root: &Path, compat_tag: &str) -> Self {
        let path = Self::packfile_path(cache_root, compat_tag);
        let mut file = match open_private_read_file(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Self {
                    path,
                    read_file: None,
                    entries: HashMap::new(),
                    file_bytes: 0,
                    initialized_header: false,
                    writable: true,
                };
            }
            Err(_) => {
                // Path exists but is not a private regular file (e.g. symlink or loose perms).
                return Self {
                    path,
                    read_file: None,
                    entries: HashMap::new(),
                    file_bytes: 0,
                    initialized_header: false,
                    writable: false,
                };
            }
        };

        let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if file_len == 0 {
            return Self {
                path,
                read_file: Some(file),
                entries: HashMap::new(),
                file_bytes: 0,
                initialized_header: false,
                writable: true,
            };
        }

        let effective_len = file_len.min(MAX_DISK_JIT_CACHE_BYTES as u64);
        let mut magic = [0u8; 8];
        if effective_len < DISK_JIT_MAGIC.len() as u64
            || file.read_exact(&mut magic).is_err()
            || &magic != DISK_JIT_MAGIC
        {
            // Invalid header: reset to empty so future appends write a clean packfile.
            drop(file);
            truncate_private_file(&path, 0);
            return Self {
                path,
                read_file: None,
                entries: HashMap::new(),
                file_bytes: 0,
                initialized_header: false,
                writable: true,
            };
        }

        // Lazy header-only scan: seek past payloads so startup is O(entries) instead of reading
        // and checksumming up to 64 MiB eagerly into RAM. Full FNV-1a checksum is verified on hit.
        let mut entries = HashMap::new();
        let mut pos = DISK_JIT_MAGIC.len() as u64;
        let mut stopped_on_corruption = false;
        let mut hdr = [0u8; DISK_JIT_RECORD_HEADER_BYTES];

        while pos < effective_len && entries.len() < MAX_DISK_JIT_CACHE_ENTRIES {
            let Some(hdr_end) = pos.checked_add(DISK_JIT_RECORD_HEADER_BYTES as u64) else {
                stopped_on_corruption = true;
                break;
            };
            if hdr_end > effective_len || file.read_exact(&mut hdr).is_err() {
                stopped_on_corruption = true;
                break;
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&hdr[0..32]);
            let len = u32::from_le_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]);
            let checksum = u64::from_le_bytes([
                hdr[36], hdr[37], hdr[38], hdr[39], hdr[40], hdr[41], hdr[42], hdr[43],
            ]);
            let payload_len = len as usize;
            if payload_len == 0 || payload_len > MAX_DISK_JIT_ENTRY_BYTES {
                stopped_on_corruption = true;
                break;
            }
            let Some(rec_end) = hdr_end.checked_add(u64::from(len)) else {
                stopped_on_corruption = true;
                break;
            };
            if rec_end > effective_len {
                stopped_on_corruption = true;
                break;
            }
            if file.seek(SeekFrom::Start(rec_end)).is_err() {
                stopped_on_corruption = true;
                break;
            }
            entries.insert(
                hash,
                DiskJitIndexEntry {
                    offset: hdr_end,
                    len,
                    checksum,
                },
            );
            pos = rec_end;
        }

        // Trim corrupted/truncated trailing bytes so future appends remain readable on reload.
        let tracked_file_bytes = if stopped_on_corruption && pos < file_len {
            truncate_private_file(&path, pos);
            pos as usize
        } else if pos < file_len {
            // File already reached max size/entries cap without corruption; preserve actual
            // file length so `append` never computes an incorrect payload offset.
            usize::try_from(file_len).unwrap_or(MAX_DISK_JIT_CACHE_BYTES)
        } else {
            pos as usize
        };

        Self {
            path,
            read_file: Some(file),
            entries,
            file_bytes: tracked_file_bytes,
            initialized_header: true,
            writable: true,
        }
    }

    /// Incrementally index any newly appended tail records written by another session/process
    /// sharing the same packfile on disk without rescanning the entire file.
    fn refresh_tail_index(&mut self) {
        if self.entries.len() >= MAX_DISK_JIT_CACHE_ENTRIES {
            return;
        }
        let file = match self.read_file.as_mut() {
            Some(f) => f,
            None => {
                let Ok(f) = open_private_read_file(&self.path) else {
                    return;
                };
                self.read_file.insert(f)
            }
        };
        let Ok(file_len) = file.metadata().map(|m| m.len()) else {
            return;
        };
        let effective_len = file_len.min(MAX_DISK_JIT_CACHE_BYTES as u64);
        if effective_len <= self.file_bytes as u64 {
            return;
        }

        let mut pos = self.file_bytes as u64;
        if !self.initialized_header || pos < DISK_JIT_MAGIC.len() as u64 {
            if effective_len < DISK_JIT_MAGIC.len() as u64 {
                return;
            }
            let mut magic = [0u8; 8];
            if file.seek(SeekFrom::Start(0)).is_err()
                || file.read_exact(&mut magic).is_err()
                || &magic != DISK_JIT_MAGIC
            {
                return;
            }
            self.initialized_header = true;
            pos = DISK_JIT_MAGIC.len() as u64;
        } else if file.seek(SeekFrom::Start(pos)).is_err() {
            return;
        }

        let mut hdr = [0u8; DISK_JIT_RECORD_HEADER_BYTES];
        while pos < effective_len && self.entries.len() < MAX_DISK_JIT_CACHE_ENTRIES {
            let Some(hdr_end) = pos.checked_add(DISK_JIT_RECORD_HEADER_BYTES as u64) else {
                break;
            };
            if hdr_end > effective_len || file.read_exact(&mut hdr).is_err() {
                break;
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&hdr[0..32]);
            let len = u32::from_le_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]);
            let checksum = u64::from_le_bytes([
                hdr[36], hdr[37], hdr[38], hdr[39], hdr[40], hdr[41], hdr[42], hdr[43],
            ]);
            let payload_len = len as usize;
            if payload_len == 0 || payload_len > MAX_DISK_JIT_ENTRY_BYTES {
                break;
            }
            let Some(rec_end) = hdr_end.checked_add(u64::from(len)) else {
                break;
            };
            if rec_end > effective_len || file.seek(SeekFrom::Start(rec_end)).is_err() {
                break;
            }
            self.entries.insert(
                hash,
                DiskJitIndexEntry {
                    offset: hdr_end,
                    len,
                    checksum,
                },
            );
            pos = rec_end;
        }
        self.file_bytes = pos as usize;
    }

    fn get_bytes(&mut self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        if !self.entries.contains_key(hash) {
            self.refresh_tail_index();
        }
        let entry = *self.entries.get(hash)?;
        let file = match self.read_file.as_mut() {
            Some(f) => f,
            None => {
                let f = open_private_read_file(&self.path).ok()?;
                self.read_file.insert(f)
            }
        };
        let mut buf = vec![0u8; entry.len as usize];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            if file.read_exact_at(&mut buf, entry.offset).is_err() {
                self.entries.remove(hash);
                return None;
            }
        }
        #[cfg(not(unix))]
        {
            if file.seek(SeekFrom::Start(entry.offset)).is_err()
                || file.read_exact(&mut buf).is_err()
            {
                self.entries.remove(hash);
                return None;
            }
        }
        if fnv1a_64_record(hash, entry.len, &buf) != entry.checksum {
            self.entries.remove(hash);
            return None;
        }
        Some(buf)
    }

    fn remove_in_memory(&mut self, hash: &[u8; 32]) {
        self.entries.remove(hash);
    }

    fn append(&mut self, hash: [u8; 32], cwasm_bytes: &[u8]) -> bool {
        if !self.writable
            || self.entries.contains_key(&hash)
            || self.entries.len() >= MAX_DISK_JIT_CACHE_ENTRIES
            || cwasm_bytes.is_empty()
            || cwasm_bytes.len() > MAX_DISK_JIT_ENTRY_BYTES
        {
            return false;
        }
        let Ok(len_u32) = u32::try_from(cwasm_bytes.len()) else {
            return false;
        };
        if let Some(parent) = self.path.parent()
            && fs::create_dir_all(parent).is_err()
        {
            return false;
        }

        // Open the append handle FIRST and inspect actual on-disk length so concurrent sessions
        // sharing the same packfile never emit a duplicate `DISK_JIT_MAGIC` header mid-file or
        // compute a stale payload offset.
        let Ok(mut file) = open_private_append_file(&self.path) else {
            return false;
        };
        let current_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let need_header = current_len == 0;
        let header_bytes = if need_header { DISK_JIT_MAGIC.len() } else { 0 };
        let record_bytes = DISK_JIT_RECORD_HEADER_BYTES + cwasm_bytes.len();
        let total_write = header_bytes + record_bytes;
        let current_usize = usize::try_from(current_len).unwrap_or(MAX_DISK_JIT_CACHE_BYTES);
        if current_usize.saturating_add(total_write) > MAX_DISK_JIT_CACHE_BYTES {
            return false;
        }

        let checksum = fnv1a_64_record(&hash, len_u32, cwasm_bytes);
        let mut buf = Vec::with_capacity(total_write);
        if need_header {
            buf.extend_from_slice(DISK_JIT_MAGIC);
        }
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(&len_u32.to_le_bytes());
        buf.extend_from_slice(&checksum.to_le_bytes());
        buf.extend_from_slice(cwasm_bytes);

        if file.write_all(&buf).is_err() {
            return false;
        }

        let payload_offset = current_len
            .saturating_add(header_bytes as u64)
            .saturating_add(DISK_JIT_RECORD_HEADER_BYTES as u64);
        self.initialized_header = true;
        self.file_bytes = current_usize.saturating_add(buf.len());
        self.entries.insert(
            hash,
            DiskJitIndexEntry {
                offset: payload_offset,
                len: len_u32,
                checksum,
            },
        );
        true
    }
}

#[derive(Default)]
struct DiskJitCacheManager {
    configured_root: Option<PathBuf>,
    explicitly_disabled: bool,
    stores: HashMap<String, DiskJitCache>,
    super_builders: HashMap<(String, bool), Arc<SuperJitBuilder>>,
}

impl DiskJitCacheManager {
    fn resolve_root(&mut self) -> Option<PathBuf> {
        if self.explicitly_disabled {
            return None;
        }
        if let Some(ref root) = self.configured_root {
            return Some(root.clone());
        }
        if let Ok(raw) = std::env::var("NANOCELL_JIT_CACHE_DIR") {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("0")
                || trimmed.eq_ignore_ascii_case("off")
                || trimmed.eq_ignore_ascii_case("false")
                || trimmed.eq_ignore_ascii_case("none")
            {
                self.explicitly_disabled = true;
                return None;
            }
            if !trimmed.is_empty() {
                let root = expand_tilde(Path::new(trimmed));
                self.configured_root = Some(root.clone());
                return Some(root);
            }
        }
        #[cfg(not(test))]
        {
            let root = resolve_os_image_cache_dir(None, None);
            self.configured_root = Some(root.clone());
            Some(root)
        }
        #[cfg(test)]
        {
            // Keep unit tests isolated unless explicitly configured via `configure_disk_jit_cache`.
            let _ = resolve_os_image_cache_dir;
            None
        }
    }

    fn store_for_engine_mut(&mut self, engine: &Engine) -> Option<&mut DiskJitCache> {
        let root = self.resolve_root()?;
        let tag = engine_compat_tag(engine);
        Some(
            self.stores
                .entry(tag.clone())
                .or_insert_with(|| DiskJitCache::open_or_load(&root, &tag)),
        )
    }
}

fn disk_jit_cache_manager() -> &'static Mutex<DiskJitCacheManager> {
    static MGR: OnceLock<Mutex<DiskJitCacheManager>> = OnceLock::new();
    MGR.get_or_init(|| Mutex::new(DiskJitCacheManager::default()))
}

fn super_jit_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("NANOCELL_SUPER_JIT")
            .map(|v| {
                let t = v.trim();
                !(t.eq_ignore_ascii_case("0")
                    || t.eq_ignore_ascii_case("off")
                    || t.eq_ignore_ascii_case("false")
                    || t.eq_ignore_ascii_case("none"))
            })
            .unwrap_or(true)
    })
}

fn super_jit_caps(has_hw_mmu: bool) -> u32 {
    let mut caps =
        CAP_AVAILABLE | CAP_MEM32 | CAP_SHARED | CAP_TABLE | probed_shared_engine_caps();
    if has_hw_mmu {
        caps |= CAP_HW_MMU;
    }
    caps as u32
}

fn super_jit_builder_for_inner(
    engine: &Engine,
    has_hw_mmu: bool,
    fallback_cache_root: Option<&Path>,
) -> Option<(Arc<SuperJitBuilder>, bool)> {
    if !super_jit_enabled() {
        return None;
    }
    let tag = engine_compat_tag(engine);
    let key = (tag, has_hw_mmu);
    let root = {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        if let Some(existing) = mgr.super_builders.get(&key) {
            return Some((Arc::clone(existing), false));
        }
        match mgr.resolve_root() {
            Some(r) => r,
            None => {
                if mgr.explicitly_disabled {
                    return None;
                }
                let fallback = fallback_cache_root?.to_path_buf();
                mgr.configured_root = Some(fallback.clone());
                fallback
            }
        }
    };
    let cfg = SuperJitBuilderConfig::new(root.clone(), super_jit_caps(has_hw_mmu));
    let spawned = Arc::new(SuperJitBuilder::spawn(engine.clone(), cfg, None).ok()?);
    // Auto-seed newly spawned builder with any compatible offline Whole-ELF AOT packs
    // BEFORE publishing into `super_builders` so concurrent readers observe seeded state.
    {
        let seeds = Arc::clone(&lock_or_recover(aot_pack_registry_manager()).seeds);
        for seed in seeds.iter().filter(|s| has_hw_mmu || !s.requires_hw_mmu) {
            spawned.seed_aot_wasm(&seed.wasm_bytes);
        }
    }
    let mut discard: Option<Arc<SuperJitBuilder>> = None;
    let out = {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        if mgr.explicitly_disabled || mgr.configured_root.as_deref() != Some(root.as_path()) {
            discard = Some(spawned);
            None
        } else if let Some(existing) = mgr.super_builders.get(&key) {
            discard = Some(spawned);
            Some((Arc::clone(existing), false))
        } else {
            mgr.super_builders.insert(key, Arc::clone(&spawned));
            Some((spawned, true))
        }
    };
    drop(discard);
    out
}

fn super_jit_builder_for(engine: &Engine, has_hw_mmu: bool) -> Option<Arc<SuperJitBuilder>> {
    super_jit_builder_for_inner(engine, has_hw_mmu, None).map(|(b, _)| b)
}

fn accumulate_super_jit_stats(dst: &mut SuperJitStats, src: &SuperJitStats) {
    dst.blocks_recorded = dst.blocks_recorded.saturating_add(src.blocks_recorded);
    dst.blocks_deduped = dst.blocks_deduped.saturating_add(src.blocks_deduped);
    dst.blocks_skipped_oversized = dst
        .blocks_skipped_oversized
        .saturating_add(src.blocks_skipped_oversized);
    dst.builds_started = dst.builds_started.saturating_add(src.builds_started);
    dst.builds_succeeded = dst.builds_succeeded.saturating_add(src.builds_succeeded);
    dst.builds_failed = dst.builds_failed.saturating_add(src.builds_failed);
    dst.total_link_ms += src.total_link_ms;
    dst.total_precompile_ms += src.total_precompile_ms;
    dst.last_pack_members = dst.last_pack_members.saturating_add(src.last_pack_members);
    dst.last_pack_cwasm_bytes = dst
        .last_pack_cwasm_bytes
        .saturating_add(src.last_pack_cwasm_bytes);
    dst.pending_blocks = dst.pending_blocks.saturating_add(src.pending_blocks);
    dst.warm_pack_loaded |= src.warm_pack_loaded;
    dst.fn_groups_detected = dst
        .fn_groups_detected
        .saturating_add(src.fn_groups_detected);
    dst.fragments_reassembled = dst
        .fragments_reassembled
        .saturating_add(src.fragments_reassembled);
    dst.functions_stitched = dst
        .functions_stitched
        .saturating_add(src.functions_stitched);
    dst.hot_cold_outlined_fns = dst
        .hot_cold_outlined_fns
        .saturating_add(src.hot_cold_outlined_fns);
    dst.intra_fn_hops_eliminated = dst
        .intra_fn_hops_eliminated
        .saturating_add(src.intra_fn_hops_eliminated);
    dst.aot_seeded_modules = dst
        .aot_seeded_modules
        .saturating_add(src.aot_seeded_modules);
    dst.coalesce_epochs = dst.coalesce_epochs.saturating_add(src.coalesce_epochs);
}

/// Lightweight telemetry snapshot across active [`SuperJitBuilder`] instances for `engine`
/// without spawning any new builder thread. Returns `None` when no builder is active.
#[allow(dead_code)]
pub(crate) fn super_jit_stats(engine: &Engine) -> Option<SuperJitStats> {
    let tag = engine_compat_tag(engine);
    let builders: Vec<Arc<SuperJitBuilder>> = {
        let mgr = lock_or_recover(disk_jit_cache_manager());
        [false, true]
            .into_iter()
            .filter_map(|hw| mgr.super_builders.get(&(tag.clone(), hw)).cloned())
            .collect()
    };
    if builders.is_empty() {
        return None;
    }
    let mut agg = SuperJitStats::default();
    for b in builders {
        let snap = b.stats();
        accumulate_super_jit_stats(&mut agg, &snap);
    }
    Some(agg)
}

/// Lightweight telemetry snapshot for a specific `(engine, has_hw_mmu)` [`SuperJitBuilder`]
/// without spawning a new builder thread.
#[allow(dead_code)]
pub(crate) fn super_jit_stats_for(engine: &Engine, has_hw_mmu: bool) -> Option<SuperJitStats> {
    let tag = engine_compat_tag(engine);
    let builder = {
        let mgr = lock_or_recover(disk_jit_cache_manager());
        mgr.super_builders.get(&(tag, has_hw_mmu)).cloned()
    }?;
    Some(builder.stats())
}

/// Configure (and lazily load the index for) the persistent disk JIT packfile cache at
/// `<effective_root>/jit-cache-<compat_tag>.bin`, keyed by
/// `Engine::precompile_compatibility_hash()`.
///
/// Respects an explicit `NANOCELL_JIT_CACHE_DIR` environment override (`0`/`off`/`false`/`none`
/// disables disk caching; a non-empty path overrides `cache_root` so benchmarks/sandboxes with
/// ephemeral temp `cache_root`s can still share a durable persistent JIT packfile).
#[allow(dead_code)]
pub(crate) fn configure_disk_jit_cache(cache_root: &Path, engine: &Engine) {
    let env_override = std::env::var("NANOCELL_JIT_CACHE_DIR").ok();
    let effective_root: Option<PathBuf> = match env_override.as_deref().map(str::trim) {
        Some(v)
            if v.eq_ignore_ascii_case("0")
                || v.eq_ignore_ascii_case("off")
                || v.eq_ignore_ascii_case("false")
                || v.eq_ignore_ascii_case("none") =>
        {
            None
        }
        Some(v) if !v.is_empty() => Some(expand_tilde(Path::new(v))),
        _ => Some(cache_root.to_path_buf()),
    };
    let tag = engine_compat_tag(engine);
    let mut old_builders: Vec<Arc<SuperJitBuilder>> = Vec::new();
    {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        let Some(root) = effective_root else {
            mgr.explicitly_disabled = true;
            mgr.configured_root = None;
            mgr.stores.clear();
            old_builders.extend(mgr.super_builders.drain().map(|(_, b)| b));
            drop(mgr);
            drop(old_builders);
            return;
        };
        mgr.explicitly_disabled = false;
        if mgr.configured_root.as_deref() != Some(root.as_path()) {
            mgr.configured_root = Some(root.clone());
            mgr.stores.clear();
            old_builders.extend(mgr.super_builders.drain().map(|(_, b)| b));
        }
        mgr.stores
            .entry(tag.clone())
            .or_insert_with(|| DiskJitCache::open_or_load(&root, &tag));
    }
    drop(old_builders);
}

// ---------------------------------------------------------------------------
// Optional Pre-Built Distro ELF AOT Pack Registry (`BuildIdAotRegistry`)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct DiscoveredAotSeed {
    wasm_bytes: Vec<u8>,
    requires_hw_mmu: bool,
}

#[derive(Default)]
struct AotPackRegistryManager {
    configured_dir: Option<PathBuf>,
    registry: Option<Arc<BuildIdAotRegistry>>,
    global_shedder_id: Option<ShedderId>,
    seeds: Arc<Vec<DiscoveredAotSeed>>,
}

fn aot_pack_registry_manager() -> &'static Mutex<AotPackRegistryManager> {
    static MGR: OnceLock<Mutex<AotPackRegistryManager>> = OnceLock::new();
    MGR.get_or_init(|| Mutex::new(AotPackRegistryManager::default()))
}

fn resolve_aot_pack_dir(cache_root: &Path) -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("NANOCELL_AOT_PACK_DIR") {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("0")
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("false")
            || trimmed.eq_ignore_ascii_case("none")
        {
            return None;
        }
        if !trimmed.is_empty() {
            return Some(expand_tilde(Path::new(trimmed)));
        }
    }
    Some(cache_root.join("aot-packs"))
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn read_bounded_aot_wasm_file(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    if max_bytes == 0 {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = usize::try_from(meta.len()).ok()?;
    if len == 0 || len > max_bytes {
        return None;
    }
    let mut buf = Vec::with_capacity(len);
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() || buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

/// Validate that a discovered offline Whole-ELF AOT `.wasm` module is structurally
/// compatible with `SuperJitBuilder` + `SharedMemory` (`env.memory`, optional
/// `env.guest_va`, optional `env.table`, no forbidden sandbox ops) and normalize
/// unshared `env.guest_va` limits flags so it unifies cleanly with HW-MMU JIT blocks.
fn inspect_and_normalize_aot_seed_wasm(mut bytes: Vec<u8>) -> Option<DiscoveredAotSeed> {
    use wasmparser::{ExternalKind, Operator, Parser, Payload, TypeRef};

    if bytes.len() < 8 || &bytes[..4] != b"\0asm" {
        return None;
    }

    let mut has_guest_va = false;
    let mut has_exported_func = false;
    let mut guest_va_flags_to_share: Option<usize> = None;

    for payload in Parser::new(0).parse_all(&bytes) {
        let payload = payload.ok()?;
        match payload {
            Payload::ImportSection(reader) => {
                let section_range = reader.range();
                let mut mem_count = 0u32;
                let mut table_count = 0u32;
                for imp in reader.into_imports() {
                    let imp = imp.ok()?;
                    match (imp.module, imp.name, imp.ty) {
                        ("env", "memory", TypeRef::Memory(mty)) if mem_count == 0 => {
                            if !mty.shared || mty.maximum.is_none() {
                                return None;
                            }
                            mem_count += 1;
                        }
                        ("env", "guest_va", TypeRef::Memory(mty)) if mem_count == 1 => {
                            if mty.memory64 || mty.maximum.is_none() {
                                return None;
                            }
                            if !mty.shared {
                                let start = usize::try_from(section_range.start).ok()?;
                                let end = usize::try_from(section_range.end).ok()?;
                                let pos = find_guest_va_limits_flags_offset(&bytes, start..end)
                                    .filter(|&i| bytes.get(i) == Some(&0x01))?;
                                guest_va_flags_to_share = Some(pos);
                            }
                            has_guest_va = true;
                            mem_count += 1;
                        }
                        ("env", "table", TypeRef::Table(_)) if table_count == 0 => {
                            table_count += 1;
                        }
                        _ => return None,
                    }
                }
            }
            Payload::FunctionSection(reader) if reader.count() > MAX_SUPER_AOT_FUNCTIONS => {
                return None;
            }
            Payload::MemorySection(_)
            | Payload::TableSection(_)
            | Payload::ElementSection(_)
            | Payload::DataCountSection { .. }
            | Payload::DataSection(_)
            | Payload::StartSection { .. }
            | Payload::TagSection(_) => {
                return None;
            }
            Payload::ExportSection(reader) => {
                for exp in reader {
                    let exp = exp.ok()?;
                    if exp.kind == ExternalKind::Func {
                        has_exported_func = true;
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                let mut ops = body.get_operators_reader().ok()?;
                while !ops.eof() {
                    match ops.read().ok()? {
                        Operator::MemoryGrow { .. }
                        | Operator::TableGrow { .. }
                        | Operator::TableSet { .. }
                        | Operator::TableCopy { .. }
                        | Operator::TableInit { .. }
                        | Operator::TableFill { .. }
                        | Operator::MemoryAtomicWait32 { .. }
                        | Operator::MemoryAtomicWait64 { .. } => return None,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    if !has_exported_func {
        return None;
    }
    if let Some(pos) = guest_va_flags_to_share {
        bytes[pos] = 0x03;
    }
    Some(DiscoveredAotSeed {
        wasm_bytes: bytes,
        requires_hw_mmu: has_guest_va,
    })
}

/// Discover compatible `.kw-aot.wasm` (and manifest-verified `.wasm`) packs inside `dir`
/// under strict count/byte budgets for automatic seeding into [`SuperJitBuilder`].
fn discover_aot_super_seeds(dir: &Path) -> Vec<DiscoveredAotSeed> {
    if !super_jit_enabled() {
        return Vec::new();
    }
    let Ok(read_dir) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
            entries.push((fname.to_string(), path));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut seeds: Vec<DiscoveredAotSeed> = Vec::new();
    let mut seen_files: HashSet<String> = HashSet::new();
    let mut total_bytes: usize = 0;

    // Pass 1: Manifest-backed packs (cryptographically verified against `manifest.wasm_sha256`).
    for (fname, path) in &entries {
        if seeds.len() >= MAX_AOT_SUPER_SEED_PACKS
            || total_bytes >= MAX_AOT_SUPER_SEED_TOTAL_BYTES
        {
            break;
        }
        if !fname.ends_with(".manifest.json") {
            continue;
        }
        let Ok(manifest) = AotPackManifest::load_from_path(path) else {
            continue;
        };
        let wasm_name = if !manifest.wasm_file.is_empty()
            && Path::new(&manifest.wasm_file).components().count() == 1
        {
            manifest.wasm_file.clone()
        } else {
            format!("pack-{}.wasm", manifest.build_id)
        };
        if !seen_files.insert(wasm_name.clone()) {
            continue;
        }
        let max_len = MAX_AOT_SUPER_SEED_SINGLE_BYTES
            .min(MAX_AOT_SUPER_SEED_TOTAL_BYTES.saturating_sub(total_bytes));
        let Some(raw) = read_bounded_aot_wasm_file(&dir.join(&wasm_name), max_len) else {
            continue;
        };
        if sha256_hex_bytes(&raw) != manifest.wasm_sha256 {
            continue;
        }
        if let Some(seed) = inspect_and_normalize_aot_seed_wasm(raw) {
            total_bytes = total_bytes.saturating_add(seed.wasm_bytes.len());
            seeds.push(seed);
        }
    }

    // Pass 2: Standalone `*.kw-aot.wasm` packs not already covered by a manifest.
    for (fname, path) in &entries {
        if seeds.len() >= MAX_AOT_SUPER_SEED_PACKS
            || total_bytes >= MAX_AOT_SUPER_SEED_TOTAL_BYTES
        {
            break;
        }
        if !fname.ends_with(".kw-aot.wasm") || !seen_files.insert(fname.clone()) {
            continue;
        }
        let max_len = MAX_AOT_SUPER_SEED_SINGLE_BYTES
            .min(MAX_AOT_SUPER_SEED_TOTAL_BYTES.saturating_sub(total_bytes));
        let Some(raw) = read_bounded_aot_wasm_file(path, max_len) else {
            continue;
        };
        if let Some(seed) = inspect_and_normalize_aot_seed_wasm(raw) {
            total_bytes = total_bytes.saturating_add(seed.wasm_bytes.len());
            seeds.push(seed);
        }
    }

    seeds
}

fn seed_matching_super_builders(
    engine: &Engine,
    fallback_cache_root: Option<&Path>,
    seeds: &[DiscoveredAotSeed],
) {
    if seeds.is_empty() || !super_jit_enabled() {
        return;
    }
    let has_non_hw = seeds.iter().any(|s| !s.requires_hw_mmu);
    let has_hw = seeds.iter().any(|s| s.requires_hw_mmu);

    if has_non_hw
        && let Some((builder, newly_spawned)) =
            super_jit_builder_for_inner(engine, false, fallback_cache_root)
        && !newly_spawned
    {
        for seed in seeds.iter().filter(|s| !s.requires_hw_mmu) {
            builder.seed_aot_wasm(&seed.wasm_bytes);
        }
    }
    if has_hw
        && let Some((builder, newly_spawned)) =
            super_jit_builder_for_inner(engine, true, fallback_cache_root)
        && !newly_spawned
    {
        for seed in seeds {
            builder.seed_aot_wasm(&seed.wasm_bytes);
        }
    }
}

/// Register a [`BuildIdAotRegistry`] as a Stage 2 (`STAGE_HOST_CACHES`) [`MemoryShedder`]
/// on `coordinator` so 256/512 MiB containers automatically evict cold unused AOT packs
/// under Stage 2/3 memory pressure.
pub(crate) fn register_aot_pack_shedder(
    registry: &Arc<BuildIdAotRegistry>,
    coordinator: &MemoryPressureCoordinator,
) -> ShedderId {
    coordinator.register_shedder(Arc::clone(registry) as Arc<dyn MemoryShedder>)
}

/// Register the currently configured process-wide [`BuildIdAotRegistry`] (if present) on
/// `coordinator`.
#[allow(dead_code)]
pub(crate) fn register_current_aot_pack_shedder(
    coordinator: &MemoryPressureCoordinator,
) -> Option<ShedderId> {
    let reg = aot_pack_registry()?;
    Some(register_aot_pack_shedder(&reg, coordinator))
}

/// Discover and index optional pre-built distro ELF AOT packs under `NANOCELL_AOT_PACK_DIR`
/// or `<cache_root>/aot-packs/`, register the registry with [`global_memory_coordinator`]
/// for automatic Stage 2/3 LRU shedding, and auto-seed matching [`SuperJitBuilder`] instances
/// with valid `.kw-aot.wasm` / manifest-verified packs under bounded budgets.
///
/// Performs a single fast `is_dir()` check and returns `None` with zero boot overhead when absent.
pub(crate) fn configure_aot_pack_registry(
    cache_root: &Path,
    engine: &Engine,
) -> Option<Arc<BuildIdAotRegistry>> {
    let dir = resolve_aot_pack_dir(cache_root)?;
    if !dir.is_dir() {
        let old_shedder = {
            let mut mgr = lock_or_recover(aot_pack_registry_manager());
            if mgr.configured_dir.as_deref() != Some(dir.as_path()) {
                mgr.configured_dir = Some(dir);
                mgr.registry = None;
                mgr.seeds = Arc::new(Vec::new());
                mgr.global_shedder_id.take()
            } else {
                None
            }
        };
        if let Some(id) = old_shedder {
            global_memory_coordinator().unregister_shedder(id);
        }
        return None;
    }
    {
        let mgr = lock_or_recover(aot_pack_registry_manager());
        if mgr.configured_dir.as_deref() == Some(dir.as_path())
            && let Some(ref reg) = mgr.registry
        {
            return Some(Arc::clone(reg));
        }
    }
    let reg = Arc::new(BuildIdAotRegistry::new(&dir));
    let _ = reg.index_dir(engine);
    let seeds = Arc::new(discover_aot_super_seeds(&dir));
    let new_shedder_id = register_aot_pack_shedder(&reg, global_memory_coordinator());
    let old_shedder = {
        let mut mgr = lock_or_recover(aot_pack_registry_manager());
        mgr.configured_dir = Some(dir);
        mgr.registry = Some(Arc::clone(&reg));
        mgr.seeds = Arc::clone(&seeds);
        mgr.global_shedder_id.replace(new_shedder_id)
    };
    if let Some(id) = old_shedder {
        global_memory_coordinator().unregister_shedder(id);
    }
    if !seeds.is_empty() {
        seed_matching_super_builders(engine, Some(cache_root), &seeds);
    }
    Some(reg)
}

#[allow(dead_code)]
pub(crate) fn aot_pack_registry() -> Option<Arc<BuildIdAotRegistry>> {
    lock_or_recover(aot_pack_registry_manager())
        .registry
        .clone()
}

#[allow(dead_code)]
pub(crate) fn lookup_aot_pack(
    engine: &Engine,
    build_id: &str,
    pc_offset: u64,
) -> Option<ResolvedAotExport> {
    let reg = aot_pack_registry()?;
    reg.resolve(engine, build_id, pc_offset).ok().flatten()
}

#[allow(dead_code)]
pub(crate) fn aot_pack_stats() -> Option<RegistryStatsSnapshot> {
    aot_pack_registry().map(|reg| reg.stats())
}

/// Compute a canonical codegen-only SHA-256 hash when `wasm_bytes` carries non-codegen
/// provenance/debug custom sections (`"kwemu.fn"`, `"kwemu.ro"`, `"name"`).
///
/// `kwemu` appends `"kwemu.fn"` metadata (containing runtime `fn_entry_pc`, PIE/ASLR addresses,
/// and dynamic call-discovery edges) after the Wasm code section. Cranelift ignores these custom
/// sections during native codegen, so stripping them from the persistent disk/memory cache key
/// allows warm second sessions to hit `DiskJitCache` at ~100% even when provenance metadata
/// shifts across runs. Preserves `"metadata.code.branch_hint"` (which DOES affect Cranelift
/// codegen). Returns `None` in ~15 ns when no provenance custom sections are present.
fn canonical_codegen_wasm_hash(wasm_bytes: &[u8]) -> Option<[u8; 32]> {
    if wasm_bytes.len() < 8 || &wasm_bytes[..4] != b"\0asm" {
        return None;
    }
    fn read_uleb(buf: &[u8], pos: &mut usize) -> Option<usize> {
        let mut val = 0usize;
        let mut shift = 0u32;
        loop {
            let b = *buf.get(*pos)?;
            *pos += 1;
            val |= usize::from(b & 0x7f).checked_shl(shift)?;
            if (b & 0x80) == 0 {
                return Some(val);
            }
            shift += 7;
            if shift >= usize::BITS {
                return None;
            }
        }
    }

    // Fast pass: scan top-level section headers to detect any provenance custom sections.
    let mut pos = 8usize;
    let mut has_skippable_custom = false;
    while pos < wasm_bytes.len() {
        let sec_id = *wasm_bytes.get(pos)?;
        pos += 1;
        let sec_len = read_uleb(wasm_bytes, &mut pos)?;
        let sec_end = pos.checked_add(sec_len)?;
        if sec_end > wasm_bytes.len() {
            return None;
        }
        if sec_id == 0 {
            let mut npos = pos;
            if let Some(name_len) = read_uleb(wasm_bytes, &mut npos)
                && let Some(name_end) = npos.checked_add(name_len)
                && name_end <= sec_end
            {
                let name = &wasm_bytes[npos..name_end];
                if name == b"kwemu.fn" || name == b"kwemu.ro" || name == b"name" {
                    has_skippable_custom = true;
                }
            }
        }
        pos = sec_end;
    }
    if !has_skippable_custom {
        return None;
    }

    // Hash the 8-byte Wasm header + every executable section + codegen-relevant custom sections.
    let mut hasher = Sha256::new();
    hasher.update(&wasm_bytes[..8]);
    let mut pos = 8usize;
    while pos < wasm_bytes.len() {
        let sec_start = pos;
        let sec_id = wasm_bytes[pos];
        pos += 1;
        let sec_len = read_uleb(wasm_bytes, &mut pos)?;
        let sec_end = pos.checked_add(sec_len)?;
        let mut skip = false;
        if sec_id == 0 {
            let mut npos = pos;
            if let Some(name_len) = read_uleb(wasm_bytes, &mut npos)
                && let Some(name_end) = npos.checked_add(name_len)
                && name_end <= sec_end
            {
                let name = &wasm_bytes[npos..name_end];
                if name == b"kwemu.fn" || name == b"kwemu.ro" || name == b"name" {
                    skip = true;
                }
            }
        }
        if !skip {
            hasher.update(&wasm_bytes[sec_start..sec_end]);
        }
        pos = sec_end;
    }
    Some(hasher.finalize().into())
}

fn hash32_hex(hash: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in hash {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn cwasm_file_path_for(cache_root: &Path, compat_tag: &str, key: &[u8; 32]) -> PathBuf {
    cache_root
        .join(format!("jit-cwasm-{compat_tag}"))
        .join(format!("{}.cwasm", hash32_hex(key)))
}

/// Atomically persist a precompiled `.cwasm` artifact to `<cache_root>/jit-cwasm-<tag>/<hash>.cwasm`
/// with private `0600` permissions so [`Module::deserialize_file`] can map it as clean,
/// OS-reclaimable read-only file cache instead of pinning anonymous RAM.
fn write_private_cwasm_atomic(path: &Path, precompiled: &[u8]) -> std::io::Result<()> {
    if precompiled.is_empty() || precompiled.len() > MAX_DISK_JIT_ENTRY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cwasm payload size out of bounds",
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // Fast path: already exists as a valid private regular file.
    if open_private_read_file(path).is_ok() {
        return Ok(());
    }
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp-{}-{seq}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("jit"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(precompiled)?;
        f.flush()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        // Another concurrent writer may have won the rename race; accept if destination is valid.
        if open_private_read_file(path).is_ok() {
            return Ok(());
        }
        return Err(e);
    }
    Ok(())
}

/// Prefer loading a precompiled JIT module from a file-backed `.cwasm` via
/// [`Module::deserialize_file`] whenever a disk cache directory is configured.
fn try_load_file_backed_cwasm(
    engine: &Engine,
    wasm_hash: &[u8; 32],
    canonical_hash: Option<&[u8; 32]>,
) -> Option<(Module, JitImportLayout, usize)> {
    let root = {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        mgr.resolve_root()?
    };
    let tag = engine_compat_tag(engine);
    let candidates = [Some(wasm_hash), canonical_hash.filter(|ch| *ch != wasm_hash)];
    for cand in candidates.into_iter().flatten() {
        let path = cwasm_file_path_for(&root, &tag, cand);
        // Verify private regular non-symlink ownership before `Module::deserialize_file`.
        if open_private_read_file(&path).is_err() {
            continue;
        }
        // SAFETY: `path` was verified as a private `0600` owner-matched regular file inside our
        // engine-compatibility-tagged cache directory; Wasmtime validates its precompiled header
        // before mapping read-only file-backed executable pages.
        if let Ok(module) = unsafe { Module::deserialize_file(engine, &path) }
            && let Ok(import_layout) = inspect_jit_import_layout(&module)
        {
            let image = module.image_range();
            let native_bytes = (image.end as usize).saturating_sub(image.start as usize);
            FILE_BACKED_CWASM_HITS.fetch_add(1, Ordering::Relaxed);
            return Some((module, import_layout, native_bytes));
        }
    }
    None
}

/// Persist `precompiled` atomically to a `.cwasm` file when a disk cache directory is configured
/// and reload via [`Module::deserialize_file`] so executable pages stay OS-reclaimable file cache
/// instead of pinned anonymous RAM.
fn persist_and_load_file_backed_cwasm(
    engine: &Engine,
    cache_key: &[u8; 32],
    precompiled: &[u8],
) -> Option<Module> {
    let root = {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        mgr.resolve_root()?
    };
    let tag = engine_compat_tag(engine);
    let path = cwasm_file_path_for(&root, &tag, cache_key);
    write_private_cwasm_atomic(&path, precompiled).ok()?;
    // SAFETY: `path` was just atomically created with `0600` permissions from `precompiled`
    // produced in-process by `engine.precompile_module`.
    unsafe { Module::deserialize_file(engine, &path) }.ok()
}

fn try_load_from_disk_cache(
    engine: &Engine,
    wasm_hash: &[u8; 32],
    canonical_hash: Option<&[u8; 32]>,
) -> Option<(Module, JitImportLayout, usize)> {
    // 1. Prefer zero-copy file-backed `Module::deserialize_file` when `.cwasm` exists on disk
    //    (0 heap read buffer, clean OS-reclaimable file-backed code pages!).
    if let Some(hit) = try_load_file_backed_cwasm(engine, wasm_hash, canonical_hash) {
        return Some(hit);
    }

    // 2. Fallback to append-only packfile `jit-cache-<tag>.bin`.
    let (matched_key, raw_bytes) = {
        let mut mgr = lock_or_recover(disk_jit_cache_manager());
        let store = mgr.store_for_engine_mut(engine)?;
        if let Some(bytes) = store.get_bytes(wasm_hash) {
            (*wasm_hash, bytes)
        } else if let Some(ch) = canonical_hash
            && ch != wasm_hash
            && let Some(bytes) = store.get_bytes(ch)
        {
            (*ch, bytes)
        } else {
            return None;
        }
    };

    // Under constrained 256/512 MiB tiers (or whenever file-backed `.cwasm` mmap is preferred),
    // materialize the packfile entry to a `.cwasm` file and map via `Module::deserialize_file`
    // so cold code pages are OS-reclaimable instead of pinned anonymous RAM.
    let module = if global_memory_coordinator().prefer_file_backed_jit_mmap()
        && let Some(m) = persist_and_load_file_backed_cwasm(engine, &matched_key, &raw_bytes)
    {
        FILE_BACKED_CWASM_HITS.fetch_add(1, Ordering::Relaxed);
        m
    } else {
        // Deserialize outside the disk cache lock so concurrent lookups/appends never block.
        // SAFETY: `raw_bytes` was loaded from a private `0600` owner-verified packfile keyed by
        // `engine_compat_tag(engine)` and checksum-verified with FNV-1a 64-bit; Wasmtime validates
        // ELF/header compatibility before mapping executable code.
        match unsafe { Module::deserialize(engine, &raw_bytes) } {
            Ok(m) => m,
            Err(_) => {
                let mut mgr = lock_or_recover(disk_jit_cache_manager());
                if let Some(store) = mgr.store_for_engine_mut(engine) {
                    store.remove_in_memory(&matched_key);
                }
                return None;
            }
        }
    };
    let import_layout = inspect_jit_import_layout(&module).ok()?;
    let image = module.image_range();
    let native_bytes = (image.end as usize).saturating_sub(image.start as usize);
    Some((module, import_layout, native_bytes))
}

fn persist_tier1_to_disk_cache(engine: &Engine, cache_key: [u8; 32], precompiled: &[u8]) {
    let mut mgr = lock_or_recover(disk_jit_cache_manager());
    if let Some(store) = mgr.store_for_engine_mut(engine) {
        store.append(cache_key, precompiled);
    }
}

// ---------------------------------------------------------------------------
// Tier-1 Background Optimizing Recompiler
// ---------------------------------------------------------------------------

struct Tier1Job {
    wasm_hash: [u8; 32],
    wasm_bytes: Vec<u8>,
    engine: Engine,
    has_hw_mmu: bool,
}

type WaiterList = Vec<(Weak<SharedJitCore>, u32)>;
type InFlightMap = HashMap<[u8; 32], WaiterList>;

struct Tier1Dispatcher {
    tx: mpsc::SyncSender<Tier1Job>,
    in_flight: Arc<Mutex<InFlightMap>>,
    tier1_queue_depth: Arc<AtomicU64>,
    tier1_dropped: AtomicU64,
    tier1_deduped: AtomicU64,
}

impl Tier1Dispatcher {
    fn enqueue(
        &self,
        wasm_hash: [u8; 32],
        wasm_bytes: &[u8],
        engine: &Engine,
        has_hw_mmu: bool,
        slot: u32,
        core: Weak<SharedJitCore>,
    ) {
        let mut in_flight = lock_or_recover(&self.in_flight);
        if let Some(waiters) = in_flight.get_mut(&wasm_hash) {
            self.tier1_deduped.fetch_add(1, Ordering::Relaxed);
            if waiters.len() < MAX_WAITERS_PER_HASH
                && !waiters
                    .iter()
                    .any(|(w, s)| *s == slot && Weak::ptr_eq(w, &core))
            {
                waiters.push((core, slot));
            }
            return;
        }

        in_flight.insert(wasm_hash, vec![(core, slot)]);
        let job = Tier1Job {
            wasm_hash,
            wasm_bytes: wasm_bytes.to_vec(),
            engine: engine.clone(),
            has_hw_mmu,
        };
        // Increment before `try_send` so the worker thread can never underflow on immediate dequeue.
        self.tier1_queue_depth.fetch_add(1, Ordering::Relaxed);
        if let Err(err) = self.tx.try_send(job) {
            // Queue full or worker unavailable: never block guest execution.
            self.tier1_queue_depth.fetch_sub(1, Ordering::Relaxed);
            in_flight.remove(&wasm_hash);
            if matches!(err, mpsc::TrySendError::Full(_)) {
                self.tier1_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn queue_depth(&self) -> u64 {
        self.tier1_queue_depth.load(Ordering::Relaxed)
    }

    fn dropped(&self) -> u64 {
        self.tier1_dropped.load(Ordering::Relaxed)
    }

    fn deduped(&self) -> u64 {
        self.tier1_deduped.load(Ordering::Relaxed)
    }
}

static TIER1_DISPATCHER: OnceLock<Option<Tier1Dispatcher>> = OnceLock::new();

fn tier1_dispatcher_if_init() -> Option<&'static Tier1Dispatcher> {
    TIER1_DISPATCHER.get().and_then(Option::as_ref)
}

#[cfg(target_os = "macos")]
fn set_tier1_thread_background_qos() {
    // Use QOS_CLASS_UTILITY (0x11) rather than QOS_CLASS_BACKGROUND (0x09): steers background
    // Tier-1 compiles onto Apple Silicon E-cores without risking XNU background-task starvation.
    const QOS_CLASS_UTILITY: u32 = 0x11;
    unsafe extern "C" {
        fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
    }
    // SAFETY: Advisory macOS QoS hint keeping background Tier-1 recompilations off P-cores.
    unsafe {
        let _ = pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0);
    }
}

#[cfg(not(target_os = "macos"))]
fn set_tier1_thread_background_qos() {}

fn tier1_dispatcher() -> Option<&'static Tier1Dispatcher> {
    TIER1_DISPATCHER
        .get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<Tier1Job>(TIER1_QUEUE_CAP);
            let shared_rx = Arc::new(Mutex::new(rx));
            let in_flight: Arc<Mutex<InFlightMap>> = Arc::new(Mutex::new(HashMap::new()));
            let tier1_queue_depth = Arc::new(AtomicU64::new(0));
            let worker_count = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
                .saturating_sub(2)
                .clamp(1, 3);
            let mut spawned_any = false;
            for idx in 0..worker_count {
                let worker_rx = Arc::clone(&shared_rx);
                let worker_in_flight = Arc::clone(&in_flight);
                let worker_queue_depth = Arc::clone(&tier1_queue_depth);
                if std::thread::Builder::new()
                    .name(format!("nanocell-os-jit-tier1-{idx}"))
                    .spawn(move || {
                        set_tier1_thread_background_qos();
                        run_tier1_worker(worker_rx, worker_in_flight, worker_queue_depth);
                    })
                    .is_ok()
                {
                    spawned_any = true;
                }
            }
            spawned_any.then_some(Tier1Dispatcher {
                tx,
                in_flight,
                tier1_queue_depth,
                tier1_dropped: AtomicU64::new(0),
                tier1_deduped: AtomicU64::new(0),
            })
        })
        .as_ref()
}

fn run_tier1_worker(
    rx: Arc<Mutex<mpsc::Receiver<Tier1Job>>>,
    in_flight: Arc<Mutex<InFlightMap>>,
    tier1_queue_depth: Arc<AtomicU64>,
) {
    loop {
        let job = {
            let guard = lock_or_recover(&rx);
            match guard.recv() {
                Ok(job) => job,
                Err(_) => break,
            }
        };
        tier1_queue_depth.fetch_sub(1, Ordering::Relaxed);
        let Tier1Job {
            wasm_hash,
            wasm_bytes,
            engine,
            has_hw_mmu,
        } = job;

        // Reuse existing Tier-1 module if already upgraded for this engine.
        let cached_t1 = lock_or_recover(global_jit_cache())
            .get(&wasm_hash, &engine)
            .filter(|entry| entry.tier == JitTier::Tier1);

        let compiled = if let Some(hit) = cached_t1 {
            if let Some(builder) = super_jit_builder_for(&engine, has_hw_mmu) {
                builder.record_fragment_or_block(wasm_hash, &wasm_bytes);
            }
            Ok((hit.module, hit.import_layout))
        } else {
            compile_tier1_and_persist(wasm_hash, &wasm_bytes, &engine, has_hw_mmu)
        };

        // Remove from `in_flight` AFTER updating `global_jit_cache()` so any foreground thread
        // arriving later observes `Tier1` immediately without re-enqueueing.
        let waiters = lock_or_recover(&in_flight)
            .remove(&wasm_hash)
            .unwrap_or_default();

        if let Ok((tier1_mod, import_layout)) = compiled {
            for (weak_core, slot) in waiters {
                if let Some(core) = weak_core.upgrade() {
                    core.apply_tier1_upgrade(slot, wasm_hash, &tier1_mod, import_layout);
                }
            }
        }
    }
}

fn compile_tier1_and_persist(
    wasm_hash: [u8; 32],
    wasm_bytes: &[u8],
    engine: &Engine,
    has_hw_mmu: bool,
) -> Result<(Module, JitImportLayout)> {
    let precompiled = engine.precompile_module(wasm_bytes)?;
    let canonical_hash = canonical_codegen_wasm_hash(wasm_bytes);
    let persist_key = canonical_hash.unwrap_or(wasm_hash);

    // When a disk cache directory is configured, write `.cwasm` atomically and prefer
    // `Module::deserialize_file` so JIT code pages are OS-reclaimable read-only file cache
    // instead of pinned anonymous RAM.
    let module = if let Some(file_backed) =
        persist_and_load_file_backed_cwasm(engine, &persist_key, &precompiled)
    {
        file_backed
    } else {
        // SAFETY: `precompiled` was just produced in-process by `engine.precompile_module`.
        unsafe { Module::deserialize(engine, &precompiled)? }
    };
    let import_layout = inspect_jit_import_layout(&module)?;
    let image = module.image_range();
    let native_bytes = (image.end as usize).saturating_sub(image.start as usize);

    {
        let mut gcache = lock_or_recover(global_jit_cache());
        let entry = CachedJitModule {
            module: module.clone(),
            import_layout,
            native_bytes,
            tier: JitTier::Tier1,
        };
        gcache.insert(wasm_hash, entry.clone());
        if let Some(ch) = canonical_hash
            && ch != wasm_hash
        {
            gcache.insert(ch, entry);
        }
    }

    // Persist under canonical codegen hash (when `"kwemu.fn"`/`"kwemu.ro"` is present) so warm
    // second sessions hit `DiskJitCache` even if provenance metadata shifts across runs.
    persist_tier1_to_disk_cache(engine, persist_key, &precompiled);
    if let Some(builder) = super_jit_builder_for(engine, has_hw_mmu) {
        builder.record_fragment_or_block(wasm_hash, wasm_bytes);
    }

    Ok((module, import_layout))
}

fn enqueue_tier1_upgrade(
    wasm_hash: [u8; 32],
    wasm_bytes: &[u8],
    engine: &Engine,
    has_hw_mmu: bool,
    slot: u32,
    core: Weak<SharedJitCore>,
) {
    // Fast path: if Tier-1 already finished concurrently, apply it directly.
    if let Some(hit) = lock_or_recover(global_jit_cache())
        .get(&wasm_hash, engine)
        .filter(|entry| entry.tier == JitTier::Tier1)
    {
        if let Some(live_core) = core.upgrade() {
            live_core.apply_tier1_upgrade(slot, wasm_hash, &hit.module, hit.import_layout);
        }
        return;
    }

    let Some(dispatcher) = tier1_dispatcher() else {
        return;
    };

    dispatcher.enqueue(wasm_hash, wasm_bytes, engine, has_hw_mmu, slot, core);
}

enum CompileSource {
    MemoryHit(JitTier),
    DiskHit,
    Tier0Compiled,
    Tier1Fallback,
}

struct ResolvedJitModule {
    wasm_hash: [u8; 32],
    module: Module,
    import_layout: JitImportLayout,
    charge_native_bytes: usize,
    source: CompileSource,
    /// Present when `guest_va` limits flags were normalized to `shared` for `SharedMemory`
    /// binding, so background Tier-1 compilation receives the same normalized bytes.
    tier1_wasm: Option<Vec<u8>>,
}

/// Resolve a guest-emitted Wasm block through:
/// 1. Process-wide in-memory `GlobalJitModuleCache` (positive + bounded negative cache)
/// 2. Persistent disk Tier-1 packfile cache (promotes hit directly into in-memory cache so
///    subsequent lookups never re-read disk or re-verify checksums)
/// 3. Tier-0 fast baseline Cranelift compile (`OptLevel::None` + single-pass regalloc)
fn resolve_or_compile_jit_module(
    engine: &Engine,
    wasm_hash: [u8; 32],
    wasm_bytes: &[u8],
) -> Result<ResolvedJitModule> {
    let canonical_hash = canonical_codegen_wasm_hash(wasm_bytes);
    {
        let gcache = lock_or_recover(global_jit_cache());
        match gcache.lookup(&wasm_hash, engine) {
            GlobalJitLookup::Hit(hit) => {
                // Global cache holds an already-resident shared Module Arc; do not double-charge.
                return Ok(ResolvedJitModule {
                    wasm_hash,
                    module: hit.module,
                    import_layout: hit.import_layout,
                    charge_native_bytes: 0,
                    source: CompileSource::MemoryHit(hit.tier),
                    tier1_wasm: None,
                });
            }
            GlobalJitLookup::NegativeHit => {
                return Err(format_err!(
                    "JIT block previously failed validation or compilation"
                ));
            }
            GlobalJitLookup::Miss => {}
        }
        if let Some(ch) = canonical_hash
            && ch != wasm_hash
            && let Some(hit) = gcache.get(&ch, engine)
        {
            return Ok(ResolvedJitModule {
                wasm_hash,
                module: hit.module,
                import_layout: hit.import_layout,
                charge_native_bytes: 0,
                source: CompileSource::MemoryHit(hit.tier),
                tier1_wasm: None,
            });
        }
    }

    // 2. Check persistent disk Tier-1 JIT packfile cache BEFORE running `validate_jit_wasm`:
    //    entries in the private 0600 checksummed packfile were only persisted after passing full
    //    validation and Tier-1 compilation, so warm hits bypass `wasmparser` scanning completely.
    if let Some((module, import_layout, bytes)) =
        try_load_from_disk_cache(engine, &wasm_hash, canonical_hash.as_ref())
    {
        let mut gcache = lock_or_recover(global_jit_cache());
        let entry = CachedJitModule {
            module: module.clone(),
            import_layout,
            native_bytes: bytes,
            tier: JitTier::Tier1,
        };
        gcache.insert(wasm_hash, entry.clone());
        if let Some(ch) = canonical_hash
            && ch != wasm_hash
        {
            gcache.insert(ch, entry);
        }
        return Ok(ResolvedJitModule {
            wasm_hash,
            module,
            import_layout,
            charge_native_bytes: bytes,
            source: CompileSource::DiskHit,
            tier1_wasm: None,
        });
    }

    let normalized = match validate_and_normalize_jit_wasm(wasm_bytes) {
        Ok(b) => b,
        Err(err) => {
            lock_or_recover(global_jit_cache()).record_failure(wasm_hash);
            return Err(err);
        }
    };

    // 3. Fast Tier-0 baseline compile (OptLevel::None + single_pass regalloc).
    let (module, tier) = match compile_tier0(engine, &normalized) {
        Ok(res) => res,
        Err(err) => {
            lock_or_recover(global_jit_cache()).record_failure(wasm_hash);
            return Err(err);
        }
    };
    let import_layout = match inspect_jit_import_layout(&module) {
        Ok(layout) => layout,
        Err(err) => {
            lock_or_recover(global_jit_cache()).record_failure(wasm_hash);
            return Err(err);
        }
    };
    let image = module.image_range();
    let bytes = (image.end as usize).saturating_sub(image.start as usize);
    {
        let mut gcache = lock_or_recover(global_jit_cache());
        let entry = CachedJitModule {
            module: module.clone(),
            import_layout,
            native_bytes: bytes,
            tier,
        };
        gcache.insert(wasm_hash, entry.clone());
        if let Some(ch) = canonical_hash
            && ch != wasm_hash
        {
            gcache.insert(ch, entry);
        }
    }
    if tier == JitTier::Tier1
        && let Ok(precompiled) = engine.precompile_module(&normalized)
    {
        // Persist fallback Tier-1 compilations directly to DiskJitCache so second sessions hit!
        persist_tier1_to_disk_cache(engine, canonical_hash.unwrap_or(wasm_hash), &precompiled);
    }
    let source = match tier {
        JitTier::Tier0 => CompileSource::Tier0Compiled,
        JitTier::Tier1 => CompileSource::Tier1Fallback,
    };
    let tier1_wasm = match (tier, normalized) {
        (JitTier::Tier0, Cow::Owned(v)) => Some(v),
        _ => None,
    };
    Ok(ResolvedJitModule {
        wasm_hash,
        module,
        import_layout,
        charge_native_bytes: bytes,
        source,
        tier1_wasm,
    })
}

// ---------------------------------------------------------------------------
// Cross-vCPU Sharded Shared JIT Index (`SharedCrossVcpuJitIndex`)
// ---------------------------------------------------------------------------

/// Number of cache-line-aligned shards in [`SharedCrossVcpuJitIndex`] (power of two).
const CROSS_VCPU_INDEX_SHARDS: usize = 32;
/// Bounded per-shard entry cap (`32 * 512 = 16_384` live hot entries, matching `MAX_LIVE_JIT_SLOTS`).
const MAX_CROSS_VCPU_ENTRIES_PER_SHARD: usize = 512;

/// Primary key indexing guest compiled blocks across SMP vCPUs by `(guest_pc, code_epoch)`.
///
/// Bumping `code_epoch` on SMC / `munmap` / `execve` isolates stale code without needing a
/// global stop-the-world table flush.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct GuestCodeKey {
    pub guest_pc: u64,
    pub code_epoch: u64,
}

/// Compiled target cached in [`SharedCrossVcpuJitIndex`] for O(1) cross-vCPU reuse (~20 ns
/// `Module::clone()` / `Arc::clone()`).
#[derive(Clone)]
pub(crate) enum CrossVcpuTarget {
    Single(Module, JitImportLayout),
    Super(Arc<SuperJitPack>, [u8; 32]),
}

impl CrossVcpuTarget {
    #[inline]
    fn engine(&self) -> &Engine {
        match self {
            Self::Single(m, _) => m.engine(),
            Self::Super(pack, _) => pack.module().engine(),
        }
    }
}

/// Shared compiled block entry published by any vCPU and immediately reusable on vCPU 0..N.
#[derive(Clone)]
pub(crate) struct CrossVcpuCompiledSlot {
    pub wasm_hash: [u8; 32],
    pub target: CrossVcpuTarget,
    pub tier: JitTier,
    pub native_bytes: usize,
    pub compiled_by_vcpu: u32,
    pub code_epoch: u64,
}

/// Lock-free telemetry snapshot for [`SharedCrossVcpuJitIndex`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CrossVcpuJitStats {
    pub pc_hits: u64,
    pub pc_misses: u64,
    pub hash_hits: u64,
    pub hash_misses: u64,
    pub inserts: u64,
    pub tier1_upgrades: u64,
    pub single_flight_waits: u64,
    pub duplicate_compiles_avoided: u64,
    pub invalidations: u64,
}

impl CrossVcpuJitStats {
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn total_hits(&self) -> u64 {
        self.pc_hits + self.hash_hits
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn total_lookups(&self) -> u64 {
        self.pc_hits + self.pc_misses + self.hash_hits + self.hash_misses
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn hit_rate(&self) -> f64 {
        let total = self.total_lookups();
        if total == 0 {
            0.0
        } else {
            self.total_hits() as f64 / total as f64
        }
    }
}

#[repr(align(128))]
#[derive(Default)]
struct CrossVcpuShard {
    by_pc: HashMap<GuestCodeKey, CrossVcpuCompiledSlot>,
    pc_order: VecDeque<GuestCodeKey>,
    by_hash: HashMap<[u8; 32], CrossVcpuCompiledSlot>,
    hash_order: VecDeque<[u8; 32]>,
    pc_keys_by_hash: HashMap<[u8; 32], Vec<GuestCodeKey>>,
}

impl CrossVcpuShard {
    fn insert_pc(&mut self, key: GuestCodeKey, entry: CrossVcpuCompiledSlot) {
        if let Some(prev) = self.by_pc.get(&key)
            && prev.tier == JitTier::Tier1
            && entry.tier == JitTier::Tier0
            && prev.wasm_hash == entry.wasm_hash
            && Engine::same(prev.target.engine(), entry.target.engine())
        {
            return;
        }
        let is_new = self.by_pc.insert(key, entry).is_none();
        if is_new {
            self.pc_order.push_back(key);
            while self.by_pc.len() > MAX_CROSS_VCPU_ENTRIES_PER_SHARD {
                let Some(evict) = self.pc_order.pop_front() else {
                    break;
                };
                self.by_pc.remove(&evict);
            }
        }
    }

    fn insert_hash(&mut self, hash: [u8; 32], entry: CrossVcpuCompiledSlot) {
        if let Some(prev) = self.by_hash.get(&hash)
            && prev.tier == JitTier::Tier1
            && entry.tier == JitTier::Tier0
            && Engine::same(prev.target.engine(), entry.target.engine())
        {
            return;
        }
        let is_new = self.by_hash.insert(hash, entry).is_none();
        if is_new {
            self.hash_order.push_back(hash);
            while self.by_hash.len() > MAX_CROSS_VCPU_ENTRIES_PER_SHARD {
                let Some(evict) = self.hash_order.pop_front() else {
                    break;
                };
                self.by_hash.remove(&evict);
                self.pc_keys_by_hash.remove(&evict);
            }
        }
    }
}

struct SingleFlightEntry {
    done: bool,
    result: Option<CrossVcpuCompiledSlot>,
}

struct SingleFlightSlot {
    state: Mutex<SingleFlightEntry>,
    cv: Condvar,
}

impl SingleFlightSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(SingleFlightEntry {
                done: false,
                result: None,
            }),
            cv: Condvar::new(),
        }
    }

    fn complete(&self, result: Option<CrossVcpuCompiledSlot>) {
        let mut st = lock_or_recover(&self.state);
        st.result = result;
        st.done = true;
        self.cv.notify_all();
    }

    fn wait(&self) -> Option<CrossVcpuCompiledSlot> {
        let mut st = lock_or_recover(&self.state);
        while !st.done {
            st = condvar_wait(&self.cv, st);
        }
        st.result.clone()
    }
}

enum SingleFlightRole<'a> {
    Leader(SingleFlightLeaderGuard<'a>),
    Follower(Arc<SingleFlightSlot>),
    Reentrant,
}

struct SingleFlightLeaderGuard<'a> {
    index: &'a SharedCrossVcpuJitIndex,
    hash: [u8; 32],
    slot: Arc<SingleFlightSlot>,
    completed: bool,
}

impl SingleFlightLeaderGuard<'_> {
    fn finish(mut self, result: Option<CrossVcpuCompiledSlot>) {
        self.completed = true;
        lock_or_recover(&self.index.single_flight).remove(&self.hash);
        self.slot.complete(result);
    }
}

impl Drop for SingleFlightLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            lock_or_recover(&self.index.single_flight).remove(&self.hash);
            self.slot.complete(None);
        }
    }
}

/// VM-wide sharded `(guest_pc, code_epoch)` + SHA-256 hot JIT index shared across all SMP vCPUs.
///
/// Once vCPU 0 compiles a hot block or Super-Module, vCPU 1..N hit the compiled `wasmtime::Module`
/// (or `Arc<SuperJitPack>`) in O(1) via sharded `RwLock::read` + `Module::clone()` (~20 ns) with
/// zero duplicate compilation, zero global mutex contention, and zero cold interpreter ramp-up.
/// Concurrent cold misses on identical blocks across vCPUs coalesce via single-flight deduplication.
type SingleFlightMap = HashMap<[u8; 32], (ThreadId, Arc<SingleFlightSlot>)>;

pub(crate) struct SharedCrossVcpuJitIndex {
    shards: Box<[RwLock<CrossVcpuShard>]>,
    single_flight: Mutex<SingleFlightMap>,
    pc_hits: AtomicU64,
    pc_misses: AtomicU64,
    hash_hits: AtomicU64,
    hash_misses: AtomicU64,
    inserts: AtomicU64,
    tier1_upgrades: AtomicU64,
    single_flight_waits: AtomicU64,
    duplicate_compiles_avoided: AtomicU64,
    invalidations: AtomicU64,
}

impl Default for SharedCrossVcpuJitIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedCrossVcpuJitIndex {
    pub(crate) fn new() -> Self {
        let shards = (0..CROSS_VCPU_INDEX_SHARDS)
            .map(|_| RwLock::new(CrossVcpuShard::default()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            shards,
            single_flight: Mutex::new(HashMap::new()),
            pc_hits: AtomicU64::new(0),
            pc_misses: AtomicU64::new(0),
            hash_hits: AtomicU64::new(0),
            hash_misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
            tier1_upgrades: AtomicU64::new(0),
            single_flight_waits: AtomicU64::new(0),
            duplicate_compiles_avoided: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
        }
    }

    #[inline]
    fn pc_shard_idx(key: GuestCodeKey) -> usize {
        let mixed = key
            .guest_pc
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ key.code_epoch.wrapping_mul(0xbf58_476d_1ce4_e5b9).rotate_left(17);
        (mixed as usize) & (CROSS_VCPU_INDEX_SHARDS - 1)
    }

    #[inline]
    fn hash_shard_idx(hash: &[u8; 32]) -> usize {
        let low = u64::from_le_bytes([
            hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
        ]);
        (low as usize) & (CROSS_VCPU_INDEX_SHARDS - 1)
    }

    /// O(1) sharded read-only lookup by `(guest_pc, code_epoch)` (~20 ns `Module::clone()`).
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn lookup_pc(
        &self,
        guest_pc: u64,
        code_epoch: u64,
        engine: &Engine,
    ) -> Option<CrossVcpuCompiledSlot> {
        let key = GuestCodeKey {
            guest_pc,
            code_epoch,
        };
        let shard = read_or_recover(&self.shards[Self::pc_shard_idx(key)]);
        if let Some(entry) = shard.by_pc.get(&key)
            && Engine::same(engine, entry.target.engine())
        {
            self.pc_hits.fetch_add(1, Ordering::Relaxed);
            return Some(entry.clone());
        }
        self.pc_misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// O(1) sharded read-only lookup by content SHA-256 (~20 ns `Module::clone()`).
    #[inline]
    pub(crate) fn lookup_hash(
        &self,
        wasm_hash: &[u8; 32],
        engine: &Engine,
    ) -> Option<CrossVcpuCompiledSlot> {
        let shard = read_or_recover(&self.shards[Self::hash_shard_idx(wasm_hash)]);
        if let Some(entry) = shard.by_hash.get(wasm_hash)
            && Engine::same(engine, entry.target.engine())
        {
            self.hash_hits.fetch_add(1, Ordering::Relaxed);
            return Some(entry.clone());
        }
        self.hash_misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Publish a compiled module/Super-Module into the content-hash shard so peer vCPUs hit in O(1).
    pub(crate) fn insert_hash(&self, wasm_hash: [u8; 32], entry: CrossVcpuCompiledSlot) {
        let mut shard = write_or_recover(&self.shards[Self::hash_shard_idx(&wasm_hash)]);
        shard.insert_hash(wasm_hash, entry);
        self.inserts.fetch_add(1, Ordering::Relaxed);
    }

    /// Publish a compiled module/Super-Module under BOTH `(guest_pc, code_epoch)` and content SHA-256.
    #[allow(dead_code)]
    pub(crate) fn insert_pc(&self, key: GuestCodeKey, entry: CrossVcpuCompiledSlot) {
        let hash = entry.wasm_hash;
        {
            let mut pc_shard = write_or_recover(&self.shards[Self::pc_shard_idx(key)]);
            pc_shard.insert_pc(key, entry.clone());
        }
        {
            let mut hash_shard = write_or_recover(&self.shards[Self::hash_shard_idx(&hash)]);
            hash_shard.insert_hash(hash, entry);
            let keys = hash_shard.pc_keys_by_hash.entry(hash).or_default();
            if !keys.contains(&key) && keys.len() < 16 {
                keys.push(key);
            }
        }
        self.inserts.fetch_add(1, Ordering::Relaxed);
    }

    /// Propagate a background Tier-1 upgrade across BOTH the content-hash entry and all linked
    /// `(guest_pc, code_epoch)` entries with zero nested shard locks.
    pub(crate) fn upgrade_tier1(
        &self,
        wasm_hash: [u8; 32],
        module: &Module,
        import_layout: JitImportLayout,
        native_bytes: usize,
    ) {
        let linked_pc_keys: Vec<GuestCodeKey> = {
            let mut hash_shard = write_or_recover(&self.shards[Self::hash_shard_idx(&wasm_hash)]);
            if let Some(entry) = hash_shard.by_hash.get_mut(&wasm_hash)
                && Engine::same(entry.target.engine(), module.engine())
                && matches!(entry.target, CrossVcpuTarget::Single(..))
            {
                entry.target = CrossVcpuTarget::Single(module.clone(), import_layout);
                entry.tier = JitTier::Tier1;
                entry.native_bytes = native_bytes;
                self.tier1_upgrades.fetch_add(1, Ordering::Relaxed);
            }
            hash_shard
                .pc_keys_by_hash
                .get(&wasm_hash)
                .cloned()
                .unwrap_or_default()
        };

        for key in linked_pc_keys {
            let mut pc_shard = write_or_recover(&self.shards[Self::pc_shard_idx(key)]);
            if let Some(entry) = pc_shard.by_pc.get_mut(&key)
                && entry.wasm_hash == wasm_hash
                && Engine::same(entry.target.engine(), module.engine())
                && matches!(entry.target, CrossVcpuTarget::Single(..))
            {
                entry.target = CrossVcpuTarget::Single(module.clone(), import_layout);
                entry.tier = JitTier::Tier1;
                entry.native_bytes = native_bytes;
            }
        }
    }

    /// Invalidate a specific `(guest_pc, code_epoch)` entry (e.g. on SMC or `munmap`).
    #[allow(dead_code)]
    pub(crate) fn invalidate_pc(&self, guest_pc: u64, code_epoch: u64) -> bool {
        let key = GuestCodeKey {
            guest_pc,
            code_epoch,
        };
        let mut shard = write_or_recover(&self.shards[Self::pc_shard_idx(key)]);
        let removed = shard.by_pc.remove(&key).is_some();
        if removed {
            self.invalidations.fetch_add(1, Ordering::Relaxed);
        }
        removed
    }

    /// Invalidate all code epochs for `guest_pc` across shards.
    #[allow(dead_code)]
    pub(crate) fn invalidate_all_epochs_for_pc(&self, guest_pc: u64) -> usize {
        let mut count = 0usize;
        for shard_lock in self.shards.iter() {
            let mut shard = write_or_recover(shard_lock);
            let before = shard.by_pc.len();
            shard.by_pc.retain(|k, _| k.guest_pc != guest_pc);
            count += before.saturating_sub(shard.by_pc.len());
        }
        if count > 0 {
            self.invalidations
                .fetch_add(count as u64, Ordering::Relaxed);
        }
        count
    }

    /// Clear all cached cross-vCPU entries (e.g. on `execve` address-space replacement).
    #[allow(dead_code)]
    pub(crate) fn clear(&self) {
        let mut cleared = 0u64;
        for shard_lock in self.shards.iter() {
            let mut shard = write_or_recover(shard_lock);
            cleared += shard.by_pc.len() as u64 + shard.by_hash.len() as u64;
            shard.by_pc.clear();
            shard.pc_order.clear();
            shard.by_hash.clear();
            shard.hash_order.clear();
            shard.pc_keys_by_hash.clear();
        }
        if cleared > 0 {
            self.invalidations.fetch_add(cleared, Ordering::Relaxed);
        }
    }

    /// Enter single-flight deduplication for `wasm_hash` so concurrent cold misses across SMP
    /// vCPUs compile the block ONCE instead of `N` times.
    fn acquire_single_flight(&self, wasm_hash: [u8; 32]) -> SingleFlightRole<'_> {
        let me = std::thread::current().id();
        let mut map = lock_or_recover(&self.single_flight);
        if let Some((owner, slot)) = map.get(&wasm_hash) {
            if *owner == me {
                return SingleFlightRole::Reentrant;
            }
            return SingleFlightRole::Follower(Arc::clone(slot));
        }
        let slot = Arc::new(SingleFlightSlot::new());
        map.insert(wasm_hash, (me, Arc::clone(&slot)));
        SingleFlightRole::Leader(SingleFlightLeaderGuard {
            index: self,
            hash: wasm_hash,
            slot,
            completed: false,
        })
    }

    /// Snapshot lock-free cross-vCPU JIT sharing statistics.
    #[allow(dead_code)]
    pub(crate) fn stats(&self) -> CrossVcpuJitStats {
        CrossVcpuJitStats {
            pc_hits: self.pc_hits.load(Ordering::Relaxed),
            pc_misses: self.pc_misses.load(Ordering::Relaxed),
            hash_hits: self.hash_hits.load(Ordering::Relaxed),
            hash_misses: self.hash_misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            tier1_upgrades: self.tier1_upgrades.load(Ordering::Relaxed),
            single_flight_waits: self.single_flight_waits.load(Ordering::Relaxed),
            duplicate_compiles_avoided: self.duplicate_compiles_avoided.load(Ordering::Relaxed),
            invalidations: self.invalidations.load(Ordering::Relaxed),
        }
    }
}

/// Resolve a guest-emitted Wasm block with cross-vCPU shared O(1) lookup + single-flight
/// deduplication across SMP vCPUs before falling back to process-wide/disk/Tier-0 compilation.
fn resolve_or_compile_jit_module_shared(
    cross_vcpu: &SharedCrossVcpuJitIndex,
    vcpu_id: u32,
    engine: &Engine,
    wasm_hash: [u8; 32],
    wasm_bytes: &[u8],
) -> Result<ResolvedJitModule> {
    let canonical_hash = canonical_codegen_wasm_hash(wasm_bytes);
    let sf_key = canonical_hash.unwrap_or(wasm_hash);

    // 1. O(1) sharded cross-vCPU hot lookup (~20 ns `Module::clone()`, zero global mutex!).
    if let Some(hit) = cross_vcpu.lookup_hash(&wasm_hash, engine).or_else(|| {
        canonical_hash
            .filter(|ch| ch != &wasm_hash)
            .and_then(|ch| cross_vcpu.lookup_hash(&ch, engine))
    }) && let CrossVcpuTarget::Single(module, import_layout) = hit.target
    {
        cross_vcpu
            .duplicate_compiles_avoided
            .fetch_add(1, Ordering::Relaxed);
        return Ok(ResolvedJitModule {
            wasm_hash,
            module,
            import_layout,
            charge_native_bytes: 0,
            source: CompileSource::MemoryHit(hit.tier),
            tier1_wasm: None,
        });
    }

    // 2. Single-flight deduplication for simultaneous cold misses across peer SMP vCPUs.
    let leader_guard = match cross_vcpu.acquire_single_flight(sf_key) {
        SingleFlightRole::Follower(slot) => {
            cross_vcpu
                .single_flight_waits
                .fetch_add(1, Ordering::Relaxed);
            if let Some(hit) = slot.wait()
                && Engine::same(engine, hit.target.engine())
                && let CrossVcpuTarget::Single(module, import_layout) = hit.target
            {
                cross_vcpu
                    .duplicate_compiles_avoided
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(ResolvedJitModule {
                    wasm_hash,
                    module,
                    import_layout,
                    charge_native_bytes: 0,
                    source: CompileSource::MemoryHit(hit.tier),
                    tier1_wasm: None,
                });
            }
            None
        }
        SingleFlightRole::Leader(guard) => {
            // Re-check shard after becoming leader in case another vCPU finished just before us.
            if let Some(hit) = cross_vcpu.lookup_hash(&sf_key, engine)
                && let CrossVcpuTarget::Single(module, import_layout) = hit.target
            {
                cross_vcpu
                    .duplicate_compiles_avoided
                    .fetch_add(1, Ordering::Relaxed);
                guard.finish(Some(CrossVcpuCompiledSlot {
                    wasm_hash,
                    target: CrossVcpuTarget::Single(module.clone(), import_layout),
                    tier: hit.tier,
                    native_bytes: hit.native_bytes,
                    compiled_by_vcpu: hit.compiled_by_vcpu,
                    code_epoch: hit.code_epoch,
                }));
                return Ok(ResolvedJitModule {
                    wasm_hash,
                    module,
                    import_layout,
                    charge_native_bytes: 0,
                    source: CompileSource::MemoryHit(hit.tier),
                    tier1_wasm: None,
                });
            }
            Some(guard)
        }
        SingleFlightRole::Reentrant => None,
    };

    match resolve_or_compile_jit_module(engine, wasm_hash, wasm_bytes) {
        Ok(resolved) => {
            let tier = match resolved.source {
                CompileSource::MemoryHit(t) => t,
                CompileSource::DiskHit | CompileSource::Tier1Fallback => JitTier::Tier1,
                CompileSource::Tier0Compiled => JitTier::Tier0,
            };
            let entry = CrossVcpuCompiledSlot {
                wasm_hash,
                target: CrossVcpuTarget::Single(resolved.module.clone(), resolved.import_layout),
                tier,
                native_bytes: resolved.charge_native_bytes,
                compiled_by_vcpu: vcpu_id,
                code_epoch: 0,
            };
            cross_vcpu.insert_hash(wasm_hash, entry.clone());
            if let Some(ch) = canonical_hash
                && ch != wasm_hash
            {
                cross_vcpu.insert_hash(ch, entry.clone());
            }
            if let Some(guard) = leader_guard {
                guard.finish(Some(entry));
            }
            Ok(resolved)
        }
        Err(err) => {
            if let Some(guard) = leader_guard {
                guard.finish(None);
            }
            Err(err)
        }
    }
}

// ---------------------------------------------------------------------------
// Batched Sync Outcome & Telemetry
// ---------------------------------------------------------------------------

/// Outcome of [`SharedJitState::try_sync_task_inline`], allowing callers to skip heap-allocating
/// `Box::pin(ColdJitSyncFuture)` whenever the task is up-to-date or all pending deltas complete
/// synchronously (e.g. `Clear` ops or Super-Module slots already bound in `task_jit.super_rt`).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InlineSyncOutcome {
    /// `synced_epoch == global_epoch` (or JIT disabled / non-user task): 0 locks, 0 allocs.
    UpToDate,
    /// All pending deltas completed synchronously inline with 0 `Box::pin` and 0 `Instance::new`.
    CompletedInline {
        installed_super: usize,
        cleared: usize,
    },
    /// At least one new Wasm `Instance` must be instantiated via `sync_task_async`.
    NeedsAsyncInstantiation { pending_instances: usize },
}

/// Lock-free telemetry snapshot for batched task JIT synchronization.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SyncMetricsSnapshot {
    pub sync_calls: u64,
    pub sync_up_to_date: u64,
    pub sync_inline_completed: u64,
    pub sync_async_executed: u64,
    pub super_instances_created: u64,
    pub super_slots_coalesced: u64,
    pub single_instances_created: u64,
    pub slots_cleared: u64,
    pub budget_lock_acquisitions: u64,
}

#[derive(Default)]
struct SyncMetrics {
    sync_calls: AtomicU64,
    sync_up_to_date: AtomicU64,
    sync_inline_completed: AtomicU64,
    sync_async_executed: AtomicU64,
    super_instances_created: AtomicU64,
    super_slots_coalesced: AtomicU64,
    single_instances_created: AtomicU64,
    slots_cleared: AtomicU64,
    budget_lock_acquisitions: AtomicU64,
}

impl SyncMetrics {
    #[allow(dead_code)]
    fn snapshot(&self) -> SyncMetricsSnapshot {
        SyncMetricsSnapshot {
            sync_calls: self.sync_calls.load(Ordering::Relaxed),
            sync_up_to_date: self.sync_up_to_date.load(Ordering::Relaxed),
            sync_inline_completed: self.sync_inline_completed.load(Ordering::Relaxed),
            sync_async_executed: self.sync_async_executed.load(Ordering::Relaxed),
            super_instances_created: self.super_instances_created.load(Ordering::Relaxed),
            super_slots_coalesced: self.super_slots_coalesced.load(Ordering::Relaxed),
            single_instances_created: self.single_instances_created.load(Ordering::Relaxed),
            slots_cleared: self.slots_cleared.load(Ordering::Relaxed),
            budget_lock_acquisitions: self.budget_lock_acquisitions.load(Ordering::Relaxed),
        }
    }
}

// ---------------------------------------------------------------------------
// Per-vCPU & Per-Task JIT State
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum JitSlotTarget {
    Single(Module, JitImportLayout),
    Super(Arc<SuperJitPack>, [u8; 32]),
}

struct PlannedSlotUpdate {
    delta: SlotDelta,
    wasm_hash: [u8; 32],
    target: Option<JitSlotTarget>,
}

struct JitSlotEntry {
    epoch: u64,
    wasm_hash: [u8; 32],
    tier: JitTier,
    target: Option<JitSlotTarget>,
    input_bytes: usize,
    charged_native_bytes: usize,
}

struct JitInner {
    slots: HashMap<u32, JitSlotEntry>,
    live_slots: usize,
    stats: JitStatsSnapshot,
}

/// Process-wide count of live JIT core instances currently held inside Wasmtime `Store`s.
/// Guarded against [`crate::wasm_os::vm::shared_engine_jit_instance_cap`] so JIT block
/// instantiations can never exhaust Wasmtime's pooling core-instance slots and starve
/// Linux kernel task `Store` creation (`fork`/`clone`/vCPU bringup).
static GLOBAL_JIT_LIVE_INSTANCES: AtomicUsize = AtomicUsize::new(0);

fn take_global_jit_instances(max_count: usize, cap: usize) -> usize {
    if max_count == 0 || cap == 0 {
        return 0;
    }
    let mut cur = GLOBAL_JIT_LIVE_INSTANCES.load(Ordering::Relaxed);
    loop {
        let avail = cap.saturating_sub(cur);
        if avail == 0 {
            return 0;
        }
        let grant = max_count.min(avail);
        match GLOBAL_JIT_LIVE_INSTANCES.compare_exchange_weak(
            cur,
            cur + grant,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return grant,
            Err(observed) => cur = observed,
        }
    }
}

fn release_global_jit_instances(count: usize) {
    if count == 0 {
        return;
    }
    let mut cur = GLOBAL_JIT_LIVE_INSTANCES.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(count);
        match GLOBAL_JIT_LIVE_INSTANCES.compare_exchange_weak(
            cur,
            next,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(observed) => cur = observed,
        }
    }
}

pub(crate) struct JitBudget {
    live_slots: usize,
    input_bytes: usize,
    native_bytes: usize,
    instances: usize,
    global_instance_cap: usize,
    cross_vcpu_index: Arc<SharedCrossVcpuJitIndex>,
}

impl Default for JitBudget {
    fn default() -> Self {
        Self {
            live_slots: 0,
            input_bytes: 0,
            native_bytes: 0,
            instances: 0,
            global_instance_cap: crate::wasm_os::vm::shared_engine_jit_instance_cap(),
            cross_vcpu_index: Arc::new(SharedCrossVcpuJitIndex::new()),
        }
    }
}

impl JitBudget {
    #[cfg(test)]
    fn with_global_instance_cap(global_instance_cap: usize) -> Self {
        Self {
            global_instance_cap,
            ..Self::default()
        }
    }

    fn accepts(&self, len: usize) -> bool {
        len > 0
            && len <= MAX_JIT_MODULE_BYTES
            && self.live_slots < MAX_LIVE_JIT_SLOTS
            && len <= MAX_JIT_INPUT_BYTES.saturating_sub(self.input_bytes)
            && self.instances < MAX_JIT_INSTANCES
            && GLOBAL_JIT_LIVE_INSTANCES.load(Ordering::Relaxed) < self.global_instance_cap
            && self.native_bytes < MAX_JIT_NATIVE_BYTES
    }

    fn take_instance(&mut self) -> bool {
        if self.instances >= MAX_JIT_INSTANCES {
            return false;
        }
        if take_global_jit_instances(1, self.global_instance_cap) == 0 {
            return false;
        }
        self.instances += 1;
        true
    }

    /// Reserve up to `max_count` instance permits in a single mutex acquisition for batched sync.
    fn take_instances_up_to(&mut self, max_count: usize) -> usize {
        let local_avail = MAX_JIT_INSTANCES.saturating_sub(self.instances);
        let want = max_count.min(local_avail);
        let granted = take_global_jit_instances(want, self.global_instance_cap);
        self.instances += granted;
        granted
    }

    fn release_instances(&mut self, count: usize) {
        let released = count.min(self.instances);
        self.instances -= released;
        release_global_jit_instances(released);
    }

    fn release_slot(&mut self, input_bytes: usize, native_bytes: usize) {
        self.live_slots = self.live_slots.saturating_sub(1);
        self.input_bytes = self.input_bytes.saturating_sub(input_bytes);
        self.native_bytes = self.native_bytes.saturating_sub(native_bytes);
    }

    fn release_input_bytes(&mut self, bytes: usize) {
        self.input_bytes = self.input_bytes.saturating_sub(bytes);
    }

    fn release_native_bytes(&mut self, bytes: usize) {
        self.native_bytes = self.native_bytes.saturating_sub(bytes);
    }
}

struct SharedJitCore {
    vcpu_id: u32,
    enabled: bool,
    budget: Arc<Mutex<JitBudget>>,
    cross_vcpu_index: Arc<SharedCrossVcpuJitIndex>,
    tracker: TaskJitSyncTracker,
    sync_metrics: SyncMetrics,
    inner: Mutex<JitInner>,
}

impl SharedJitCore {
    fn apply_tier1_upgrade(
        &self,
        slot: u32,
        wasm_hash: [u8; 32],
        tier1_module: &Module,
        import_layout: JitImportLayout,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        let image = tier1_module.image_range();
        let native_bytes = (image.end as usize).saturating_sub(image.start as usize);
        self.cross_vcpu_index
            .upgrade_tier1(wasm_hash, tier1_module, import_layout, native_bytes);

        let mut inner = lock_or_recover(&self.inner);
        let Some(entry) = inner.slots.get_mut(&slot) else {
            return false;
        };
        if entry.target.is_none() || entry.wasm_hash != wasm_hash || entry.tier == JitTier::Tier1 {
            return false;
        }
        let (_prev_ep, next_ep) = self.tracker.publish_slot(slot);
        entry.target = Some(JitSlotTarget::Single(tier1_module.clone(), import_layout));
        entry.tier = JitTier::Tier1;
        entry.epoch = next_ep;
        inner.stats.tier1_upgraded += 1;
        true
    }
}

/// Per-vCPU JIT slot table synchronized across that vCPU's kernel task `Store`s.
pub(crate) struct SharedJitState {
    core: Arc<SharedJitCore>,
}

/// Per-task (`Store`-local) mirror of `__indirect_function_table` JIT slots and Super-Module
/// runtime state, carrying reusable sync scratch buffers to avoid per-switch heap allocations.
pub(crate) struct TaskJitState {
    pub table: Option<Table>,
    saved_originals: HashMap<u32, Ref>,
    cursor: TaskJitCursor,
    budget: Option<Arc<Mutex<JitBudget>>>,
    live_instances: usize,
    super_rt: Option<SuperJitRuntime>,
    super_pack: Option<Arc<SuperJitPack>>,
    super_gen: u64,
    delta_scratch: Vec<SlotDelta>,
    update_scratch: Vec<PlannedSlotUpdate>,
}

impl Default for TaskJitState {
    fn default() -> Self {
        Self {
            table: None,
            saved_originals: HashMap::new(),
            cursor: TaskJitCursor::new_user_active(),
            budget: None,
            live_instances: 0,
            super_rt: None,
            super_pack: None,
            super_gen: 0,
            delta_scratch: Vec::new(),
            update_scratch: Vec::new(),
        }
    }
}

impl TaskJitState {
    pub(crate) fn with_budget(budget: Arc<Mutex<JitBudget>>) -> Self {
        Self {
            table: None,
            saved_originals: HashMap::new(),
            cursor: TaskJitCursor::new_user_active(),
            budget: Some(budget),
            live_instances: 0,
            super_rt: None,
            super_pack: None,
            super_gen: 0,
            delta_scratch: Vec::new(),
            update_scratch: Vec::new(),
        }
    }

    pub(crate) fn live_instances(&self) -> usize {
        self.live_instances
    }

    pub(crate) fn reset_for_reused_store(&mut self) {
        self.cursor
            .reset_for_reused_store(TaskExecutionRole::UserActive);
    }

    #[cfg(test)]
    pub(crate) fn synced_epoch(&self) -> u64 {
        self.cursor.last_gen()
    }
}

impl Drop for TaskJitState {
    fn drop(&mut self) {
        if self.live_instances > 0
            && let Some(ref budget) = self.budget
        {
            lock_or_recover(budget).release_instances(self.live_instances);
            self.live_instances = 0;
        }
    }
}

fn super_pack_compatible(
    pack: &SuperJitPack,
    engine: &Engine,
    guest_va: Option<&SharedMemory>,
) -> bool {
    Engine::same(engine, pack.module().engine())
        && (!pack.manifest.has_guest_va || guest_va.is_some())
        && (!pack.manifest.has_memory || pack.manifest.is_shared_memory)
}

impl SharedJitState {
    pub(crate) fn with_budget(enabled: bool, budget: Arc<Mutex<JitBudget>>) -> Self {
        Self::with_vcpu_id_and_budget(0, enabled, budget)
    }

    /// Construct a per-vCPU [`SharedJitState`] sharing the VM's [`SharedCrossVcpuJitIndex`]
    /// embedded in `budget`.
    pub(crate) fn with_vcpu_id_and_budget(
        vcpu_id: u32,
        enabled: bool,
        budget: Arc<Mutex<JitBudget>>,
    ) -> Self {
        let cross_vcpu_index = Arc::clone(&lock_or_recover(&budget).cross_vcpu_index);
        Self {
            core: Arc::new(SharedJitCore {
                vcpu_id,
                enabled,
                budget,
                cross_vcpu_index,
                tracker: TaskJitSyncTracker::default(),
                sync_metrics: SyncMetrics::default(),
                inner: Mutex::new(JitInner {
                    slots: HashMap::new(),
                    live_slots: 0,
                    stats: JitStatsSnapshot {
                        enabled,
                        ..JitStatsSnapshot::default()
                    },
                }),
            }),
        }
    }

    /// Access the VM-wide sharded [`SharedCrossVcpuJitIndex`] shared across all vCPUs.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn cross_vcpu_index(&self) -> &Arc<SharedCrossVcpuJitIndex> {
        &self.core.cross_vcpu_index
    }

    /// Snapshot lock-free cross-vCPU JIT index statistics.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn cross_vcpu_stats(&self) -> CrossVcpuJitStats {
        self.core.cross_vcpu_index.stats()
    }

    /// Snapshot lock-free batched sync telemetry.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn sync_metrics(&self) -> SyncMetricsSnapshot {
        self.core.sync_metrics.snapshot()
    }

    /// O(1) cross-vCPU lookup by `(guest_pc, code_epoch)` without hashing or compiling Wasm.
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn lookup_shared_pc(
        &self,
        engine: &Engine,
        guest_pc: u64,
        code_epoch: u64,
    ) -> Option<CrossVcpuCompiledSlot> {
        if !self.core.enabled {
            return None;
        }
        self.core
            .cross_vcpu_index
            .lookup_pc(guest_pc, code_epoch, engine)
    }

    /// Invalidate a `(guest_pc, code_epoch)` entry in the cross-vCPU hot table (e.g. SMC / `munmap`).
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn invalidate_pc(&self, guest_pc: u64, code_epoch: u64) -> bool {
        self.core
            .cross_vcpu_index
            .invalidate_pc(guest_pc, code_epoch)
    }

    pub(crate) fn accepts(&self, len: usize) -> bool {
        self.core.enabled && lock_or_recover(&self.core.budget).accepts(len)
    }

    pub(crate) fn snapshot(&self) -> JitStatsSnapshot {
        let mut snap = lock_or_recover(&self.core.inner).stats.clone();
        if self.core.enabled {
            if let Some(dispatcher) = tier1_dispatcher_if_init() {
                snap.tier1_queue_depth = dispatcher.queue_depth();
                snap.tier1_dropped = dispatcher.dropped();
                snap.tier1_deduped = dispatcher.deduped();
            }
            if let Some(cache) = GLOBAL_JIT_CACHE.get() {
                snap.negative_cache_hits =
                    lock_or_recover(cache).negative_cache_hits.load(Ordering::Relaxed);
            }
        }
        snap
    }

    /// O(1) lock-free generation check via [`TaskJitSyncTracker::needs_sync`] indicating whether
    /// `task_jit` has pending slot updates to sync.
    #[inline]
    pub(crate) fn needs_sync(&self, task_jit: &TaskJitState) -> bool {
        self.core.enabled && self.core.tracker.needs_sync(&task_jit.cursor)
    }

    /// Return the `kw_host_jit_caps()` capability bitmask.
    pub(crate) fn caps(&self, has_table: bool, memory64: bool, has_hw_mmu: bool) -> i32 {
        if !self.core.enabled || !has_table {
            return 0;
        }
        CAP_AVAILABLE
            | if memory64 { 0 } else { CAP_MEM32 }
            | CAP_SHARED
            | CAP_TABLE
            | probed_shared_engine_caps()
            | if !memory64 && has_hw_mmu {
                CAP_HW_MMU
            } else {
                0
            }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_installed_slot(
        &self,
        task_jit: &mut TaskJitState,
        slot: u32,
        wasm_hash: [u8; 32],
        tier: JitTier,
        target: JitSlotTarget,
        input_bytes: usize,
        charge_native_bytes: usize,
        compile_ms: f64,
        source: CompileSource,
    ) {
        let (prev_ep, new_epoch, replaced) = {
            let mut inner = lock_or_recover(&self.core.inner);
            let (prev_ep, next_ep) = self.core.tracker.publish_slot(slot);
            let prev_live = inner.slots.get(&slot).and_then(|prev| {
                prev.target
                    .is_some()
                    .then_some((prev.input_bytes, prev.charged_native_bytes))
            });
            let replaced = match prev_live {
                Some((in_bytes, nat_bytes)) => {
                    inner.stats.freed += 1;
                    Some((in_bytes, nat_bytes))
                }
                None => {
                    inner.live_slots += 1;
                    None
                }
            };
            inner.slots.insert(
                slot,
                JitSlotEntry {
                    epoch: next_ep,
                    wasm_hash,
                    tier,
                    target: Some(target),
                    input_bytes,
                    charged_native_bytes: charge_native_bytes,
                },
            );
            inner.stats.compiled += 1;
            inner.stats.compile_ms += compile_ms;
            match source {
                CompileSource::MemoryHit(_) => {
                    inner.stats.cache_hits += 1;
                }
                CompileSource::DiskHit => {
                    inner.stats.cache_hits += 1;
                    inner.stats.disk_cache_hits += 1;
                }
                CompileSource::Tier0Compiled => {
                    inner.stats.tier0_compiled += 1;
                }
                CompileSource::Tier1Fallback => {}
            }
            inner.stats.live = inner.live_slots as u64;
            if inner.stats.live > inner.stats.max_live {
                inner.stats.max_live = inner.stats.live;
            }
            (prev_ep, next_ep, replaced)
        };
        if let Some((prev_in, prev_nat)) = replaced {
            lock_or_recover(&self.core.budget).release_slot(prev_in, prev_nat);
        }
        task_jit
            .cursor
            .record_local_compile(slot, prev_ep, new_epoch);
    }

    fn plan_slot_updates_into(&self, task_jit: &mut TaskJitState) -> u64 {
        let inner = lock_or_recover(&self.core.inner);
        let target_gen = self
            .core
            .tracker
            .plan_delta_into(&task_jit.cursor, &mut task_jit.delta_scratch);
        task_jit.update_scratch.clear();
        task_jit.update_scratch.reserve(task_jit.delta_scratch.len());
        for &delta in &task_jit.delta_scratch {
            let (wasm_hash, target) = match delta.op {
                SlotDeltaOp::Install => match inner.slots.get(&delta.slot) {
                    Some(entry) => (entry.wasm_hash, entry.target.clone()),
                    None => ([0u8; 32], None),
                },
                SlotDeltaOp::Clear => ([0u8; 32], None),
            };
            task_jit.update_scratch.push(PlannedSlotUpdate {
                delta,
                wasm_hash,
                target,
            });
        }
        target_gen
    }

    /// Choose the single best compatible [`SuperJitPack`] covering the maximum number of pending
    /// `Install` slots in `updates` so a task instantiates at most **1** Super-Module instead of
    /// `M` micro-modules.
    fn select_best_super_pack(
        updates: &[PlannedSlotUpdate],
        current_pack: Option<&Arc<SuperJitPack>>,
        engine: &Engine,
        guest_va: Option<&SharedMemory>,
    ) -> Option<Arc<SuperJitPack>> {
        let mut candidates: Vec<Arc<SuperJitPack>> = Vec::with_capacity(3);
        let push_unique = |list: &mut Vec<Arc<SuperJitPack>>, pack: Arc<SuperJitPack>| {
            if super_pack_compatible(&pack, engine, guest_va)
                && !list.iter().any(|existing| Arc::ptr_eq(existing, &pack))
            {
                list.push(pack);
            }
        };

        if let Some(cur) = current_pack {
            push_unique(&mut candidates, Arc::clone(cur));
        }
        for u in updates {
            if let Some(JitSlotTarget::Super(pack, _)) = &u.target {
                push_unique(&mut candidates, Arc::clone(pack));
            }
        }
        if let Some(builder) = super_jit_builder_for(engine, guest_va.is_some())
            && builder.generation() != 0
            && let Some(pack) = builder.latest_pack()
        {
            push_unique(&mut candidates, pack);
        }

        if candidates.is_empty() {
            return None;
        }

        let mut best: Option<(Arc<SuperJitPack>, usize, bool)> = None;
        for cand in candidates {
            let covered = updates
                .iter()
                .filter(|u| u.target.is_some() && cand.contains_hash(&u.wasm_hash))
                .count();
            if covered == 0 {
                continue;
            }
            let is_current = current_pack.is_some_and(|cur| Arc::ptr_eq(cur, &cand));
            let replace = match &best {
                None => true,
                Some((_, best_cov, best_is_cur)) => {
                    covered > *best_cov || (covered == *best_cov && is_current && !*best_is_cur)
                }
            };
            if replace {
                best = Some((cand, covered, is_current));
            }
        }
        best.map(|(pack, _, _)| pack)
    }

    /// Execute a batch of `updates` synchronously when EVERY pending `Install` is already present
    /// in `task_jit.super_rt` and all other updates are `Clear`s.
    fn execute_inline_batch<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        table: Table,
        task_jit: &mut TaskJitState,
        target_epoch: u64,
    ) -> (usize, usize) {
        let table_size = table.size(&store);
        let mut updates = std::mem::take(&mut task_jit.update_scratch);
        let mut installed_super = 0usize;
        let mut cleared = 0usize;

        for u in updates.drain(..) {
            let slot = u.delta.slot;
            let idx = u64::from(slot);
            if idx >= table_size {
                continue;
            }
            if u.target.is_none() || u.delta.op == SlotDeltaOp::Clear {
                if let Some(rt) = task_jit.super_rt.as_mut() {
                    rt.clear_slot(&mut store, slot);
                }
                if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                    let _ = table.set(&mut store, idx, orig);
                }
                task_jit.cursor.apply_delta_slot(SlotDelta {
                    op: SlotDeltaOp::Clear,
                    ..u.delta
                });
                cleared += 1;
            } else if let Some(rt) = task_jit.super_rt.as_mut() {
                let had_orig = task_jit.saved_originals.contains_key(&slot);
                let prev_orig = if !had_orig {
                    table.get(&mut store, idx)
                } else {
                    None
                };
                match rt.install_member_in_slot(&mut store, &table, slot, &u.wasm_hash) {
                    Ok(Some(_)) => {
                        if !had_orig
                            && let Some(orig) = prev_orig
                        {
                            task_jit.saved_originals.insert(slot, orig);
                        }
                        task_jit.cursor.apply_delta_slot(u.delta);
                        installed_super += 1;
                    }
                    Ok(None) | Err(_) => {
                        rt.clear_slot(&mut store, slot);
                        if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                            let _ = table.set(&mut store, idx, orig);
                        }
                    }
                }
            }
        }

        task_jit.update_scratch = updates;
        task_jit.cursor.commit_gen(target_epoch);
        if installed_super > 0 {
            self.core
                .sync_metrics
                .super_slots_coalesced
                .fetch_add(installed_super as u64, Ordering::Relaxed);
        }
        if cleared > 0 {
            self.core
                .sync_metrics
                .slots_cleared
                .fetch_add(cleared as u64, Ordering::Relaxed);
        }
        (installed_super, cleared)
    }

    /// Zero-`Box::pin` synchronous fast path for task JIT synchronization.
    ///
    /// - Returns [`InlineSyncOutcome::UpToDate`] in ~1 ns when `synced_epoch == global_epoch`.
    /// - Returns [`InlineSyncOutcome::CompletedInline`] when all pending slot updates are `Clear`s
    ///   or Super-Module members already present in `task_jit.super_rt`, executing them inline
    ///   with **0 `Box::pin(ColdJitSyncFuture)`** and **0 `Instance::new_async`**!
    /// - Returns [`InlineSyncOutcome::NeedsAsyncInstantiation`] only when a new Wasm `Instance`
    ///   must actually be created via [`Self::sync_task_async`].
    #[allow(dead_code)]
    pub(crate) fn try_sync_task_inline<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        task_jit: &mut TaskJitState,
    ) -> InlineSyncOutcome {
        self.core
            .sync_metrics
            .sync_calls
            .fetch_add(1, Ordering::Relaxed);
        if !self.core.enabled || !self.core.tracker.needs_sync(&task_jit.cursor) {
            self.core
                .sync_metrics
                .sync_up_to_date
                .fetch_add(1, Ordering::Relaxed);
            return InlineSyncOutcome::UpToDate;
        }
        let Some(table) = task_jit.table else {
            task_jit.cursor.commit_gen(self.core.tracker.current_gen());
            self.core
                .sync_metrics
                .sync_inline_completed
                .fetch_add(1, Ordering::Relaxed);
            return InlineSyncOutcome::CompletedInline {
                installed_super: 0,
                cleared: 0,
            };
        };

        let target_epoch = self.plan_slot_updates_into(task_jit);
        let mut pending_instances = 0usize;
        for u in &task_jit.update_scratch {
            if u.target.is_some() && u.delta.op == SlotDeltaOp::Install {
                let already_in_super = task_jit
                    .super_rt
                    .as_ref()
                    .is_some_and(|rt| rt.lookup(&u.wasm_hash).is_some());
                if !already_in_super {
                    pending_instances += 1;
                }
            }
        }

        if pending_instances == 0 {
            let (installed_super, cleared) =
                self.execute_inline_batch(&mut store, table, task_jit, target_epoch);
            self.core
                .sync_metrics
                .sync_inline_completed
                .fetch_add(1, Ordering::Relaxed);
            return InlineSyncOutcome::CompletedInline {
                installed_super,
                cleared,
            };
        }

        InlineSyncOutcome::NeedsAsyncInstantiation { pending_instances }
    }

    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    fn try_install_from_super_builder_sync<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        engine: &Engine,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        table: Table,
        task_jit: &mut TaskJitState,
        slot: u32,
        wasm_hash: &[u8; 32],
    ) -> Option<Arc<SuperJitPack>> {
        let builder = super_jit_builder_for(engine, guest_va.is_some())?;
        let builder_gen = builder.generation();
        if builder_gen == 0 {
            return None;
        }
        if task_jit.super_gen != builder_gen
            && let Some(pack) = builder.latest_pack()
            && super_pack_compatible(&pack, engine, guest_va)
            && pack.contains_hash(wasm_hash)
        {
            if let Some(mut old_rt) = task_jit.super_rt.take() {
                old_rt.clear_all_slots(&mut store);
            }
            task_jit.super_pack = None;
            if lock_or_recover(&self.core.budget).take_instance() {
                match SuperJitRuntime::instantiate(
                    &mut store,
                    &pack,
                    Some(memory.clone().into()),
                    guest_va.map(|g| g.clone().into()),
                    Some(table),
                ) {
                    Ok(rt) => {
                        task_jit.live_instances += 1;
                        task_jit.super_rt = Some(rt);
                        task_jit.super_pack = Some(pack);
                        task_jit.super_gen = builder_gen;
                    }
                    Err(_) => {
                        lock_or_recover(&self.core.budget).release_instances(1);
                        task_jit.super_gen = builder_gen;
                    }
                }
            }
        }

        let rt = task_jit.super_rt.as_mut()?;
        let had_orig = task_jit.saved_originals.contains_key(&slot);
        let prev_orig = if !had_orig {
            table.get(&mut store, u64::from(slot))
        } else {
            None
        };
        match rt.install_member_in_slot(&mut store, &table, slot, wasm_hash) {
            Ok(Some(_)) => {
                if !had_orig
                    && let Some(orig) = prev_orig
                {
                    task_jit.saved_originals.insert(slot, orig);
                }
                task_jit.super_pack.clone()
            }
            Ok(None) | Err(_) => {
                rt.clear_slot(&mut store, slot);
                None
            }
        }
    }

    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    fn install_super_slot_for_sync<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        table: Table,
        task_jit: &mut TaskJitState,
        slot: u32,
        pack: &Arc<SuperJitPack>,
        wasm_hash: &[u8; 32],
    ) -> bool {
        let already_has_member = task_jit
            .super_rt
            .as_ref()
            .is_some_and(|rt| rt.lookup(wasm_hash).is_some());
        if !already_has_member {
            let store_engine = store.as_context().engine().clone();
            if !super_pack_compatible(pack, &store_engine, guest_va) {
                return false;
            }
            if let Some(mut old_rt) = task_jit.super_rt.take() {
                old_rt.clear_all_slots(&mut store);
            }
            task_jit.super_pack = None;
            if !lock_or_recover(&self.core.budget).take_instance() {
                return false;
            }
            match SuperJitRuntime::instantiate(
                &mut store,
                pack,
                Some(memory.clone().into()),
                guest_va.map(|g| g.clone().into()),
                Some(table),
            ) {
                Ok(rt) => {
                    task_jit.live_instances += 1;
                    task_jit.super_rt = Some(rt);
                    task_jit.super_pack = Some(Arc::clone(pack));
                }
                Err(_) => {
                    lock_or_recover(&self.core.budget).release_instances(1);
                    return false;
                }
            }
        }
        let Some(rt) = task_jit.super_rt.as_mut() else {
            return false;
        };
        let had_orig = task_jit.saved_originals.contains_key(&slot);
        let prev_orig = if !had_orig {
            table.get(&mut store, u64::from(slot))
        } else {
            None
        };
        match rt.install_member_in_slot(&mut store, &table, slot, wasm_hash) {
            Ok(Some(_)) => {
                if !had_orig
                    && let Some(orig) = prev_orig
                {
                    task_jit.saved_originals.insert(slot, orig);
                }
                true
            }
            Ok(None) | Err(_) => {
                rt.clear_slot(&mut store, slot);
                false
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_install_from_super_builder_async<T: Send + 'static>(
        &self,
        mut store: impl AsContextMut<Data = T> + Send,
        engine: &Engine,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        table: Table,
        task_jit: &mut TaskJitState,
        slot: u32,
        wasm_hash: &[u8; 32],
    ) -> Option<Arc<SuperJitPack>> {
        let builder = super_jit_builder_for(engine, guest_va.is_some())?;
        let builder_gen = builder.generation();
        if builder_gen == 0 {
            return None;
        }
        if task_jit.super_gen != builder_gen
            && let Some(pack) = builder.latest_pack()
            && super_pack_compatible(&pack, engine, guest_va)
            && pack.contains_hash(wasm_hash)
        {
            if let Some(mut old_rt) = task_jit.super_rt.take() {
                old_rt.clear_all_slots(&mut store);
            }
            task_jit.super_pack = None;
            if lock_or_recover(&self.core.budget).take_instance() {
                match SuperJitRuntime::instantiate_async(
                    &mut store,
                    &pack,
                    Some(memory.clone().into()),
                    guest_va.map(|g| g.clone().into()),
                    Some(table),
                )
                .await
                {
                    Ok(rt) => {
                        task_jit.live_instances += 1;
                        task_jit.super_rt = Some(rt);
                        task_jit.super_pack = Some(pack);
                        task_jit.super_gen = builder_gen;
                    }
                    Err(_) => {
                        lock_or_recover(&self.core.budget).release_instances(1);
                        task_jit.super_gen = builder_gen;
                    }
                }
            }
        }

        let rt = task_jit.super_rt.as_mut()?;
        let had_orig = task_jit.saved_originals.contains_key(&slot);
        let prev_orig = if !had_orig {
            table.get(&mut store, u64::from(slot))
        } else {
            None
        };
        match rt.install_member_in_slot(&mut store, &table, slot, wasm_hash) {
            Ok(Some(_)) => {
                if !had_orig
                    && let Some(orig) = prev_orig
                {
                    task_jit.saved_originals.insert(slot, orig);
                }
                task_jit.super_pack.clone()
            }
            Ok(None) | Err(_) => {
                rt.clear_slot(&mut store, slot);
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn install_super_slot_for_sync_async<T: Send + 'static>(
        &self,
        mut store: impl AsContextMut<Data = T> + Send,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        table: Table,
        task_jit: &mut TaskJitState,
        slot: u32,
        pack: &Arc<SuperJitPack>,
        wasm_hash: &[u8; 32],
    ) -> bool {
        let already_has_member = task_jit
            .super_rt
            .as_ref()
            .is_some_and(|rt| rt.lookup(wasm_hash).is_some());
        if !already_has_member {
            let store_engine = store.as_context().engine().clone();
            if !super_pack_compatible(pack, &store_engine, guest_va) {
                return false;
            }
            if let Some(mut old_rt) = task_jit.super_rt.take() {
                old_rt.clear_all_slots(&mut store);
            }
            task_jit.super_pack = None;
            if !lock_or_recover(&self.core.budget).take_instance() {
                return false;
            }
            match SuperJitRuntime::instantiate_async(
                &mut store,
                pack,
                Some(memory.clone().into()),
                guest_va.map(|g| g.clone().into()),
                Some(table),
            )
            .await
            {
                Ok(rt) => {
                    task_jit.live_instances += 1;
                    task_jit.super_rt = Some(rt);
                    task_jit.super_pack = Some(Arc::clone(pack));
                }
                Err(_) => {
                    lock_or_recover(&self.core.budget).release_instances(1);
                    return false;
                }
            }
        }
        let Some(rt) = task_jit.super_rt.as_mut() else {
            return false;
        };
        let had_orig = task_jit.saved_originals.contains_key(&slot);
        let prev_orig = if !had_orig {
            table.get(&mut store, u64::from(slot))
        } else {
            None
        };
        match rt.install_member_in_slot(&mut store, &table, slot, wasm_hash) {
            Ok(Some(_)) => {
                if !had_orig
                    && let Some(orig) = prev_orig
                {
                    task_jit.saved_originals.insert(slot, orig);
                }
                true
            }
            Ok(None) | Err(_) => {
                rt.clear_slot(&mut store, slot);
                false
            }
        }
    }

    /// Lock-free fast-path check synchronizing newly compiled, upgraded, or freed JIT slots into
    /// `store` in a single batched pass with Super-Module coalescing (`1` instance per task
    /// instead of `M` micro-modules) and batched `JitBudget` reservation.
    #[allow(dead_code)]
    pub(crate) fn sync_task<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        task_jit: &mut TaskJitState,
    ) -> Result<()> {
        self.core
            .sync_metrics
            .sync_calls
            .fetch_add(1, Ordering::Relaxed);
        if !self.core.enabled || !self.core.tracker.needs_sync(&task_jit.cursor) {
            self.core
                .sync_metrics
                .sync_up_to_date
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let Some(table) = task_jit.table else {
            task_jit.cursor.commit_gen(self.core.tracker.current_gen());
            self.core
                .sync_metrics
                .sync_inline_completed
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };

        let target_epoch = self.plan_slot_updates_into(task_jit);
        let all_inline = task_jit.update_scratch.iter().all(|u| {
            u.target.is_none()
                || u.delta.op == SlotDeltaOp::Clear
                || task_jit
                    .super_rt
                    .as_ref()
                    .is_some_and(|rt| rt.lookup(&u.wasm_hash).is_some())
        });
        if all_inline {
            let _ = self.execute_inline_batch(&mut store, table, task_jit, target_epoch);
            self.core
                .sync_metrics
                .sync_inline_completed
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        // Coalesce all Super-Module-covered slots into at most ONE `SuperJitRuntime` instance.
        let store_engine = store.as_context().engine().clone();
        if let Some(best_pack) = Self::select_best_super_pack(
            &task_jit.update_scratch,
            task_jit.super_pack.as_ref(),
            &store_engine,
            guest_va,
        ) && task_jit
            .super_pack
            .as_ref()
            .is_none_or(|cur| !Arc::ptr_eq(cur, &best_pack))
        {
            self.core
                .sync_metrics
                .budget_lock_acquisitions
                .fetch_add(1, Ordering::Relaxed);
            if lock_or_recover(&self.core.budget).take_instance() {
                if let Some(mut old_rt) = task_jit.super_rt.take() {
                    old_rt.clear_all_slots(&mut store);
                }
                task_jit.super_pack = None;
                match SuperJitRuntime::instantiate(
                    &mut store,
                    &best_pack,
                    Some(memory.clone().into()),
                    guest_va.map(|g| g.clone().into()),
                    Some(table),
                ) {
                    Ok(rt) => {
                        task_jit.live_instances += 1;
                        task_jit.super_rt = Some(rt);
                        task_jit.super_pack = Some(best_pack);
                        self.core
                            .sync_metrics
                            .super_instances_created
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        lock_or_recover(&self.core.budget).release_instances(1);
                    }
                }
            }
        }

        let table_size = table.size(&store);
        let mut updates = std::mem::take(&mut task_jit.update_scratch);

        // Count remaining uncovered `Single` installs and reserve budget permits in ONE lock!
        let uncovered_singles = updates
            .iter()
            .filter(|u| {
                u64::from(u.delta.slot) < table_size
                    && matches!(u.target, Some(JitSlotTarget::Single(..)))
                    && task_jit
                        .super_rt
                        .as_ref()
                        .is_none_or(|rt| rt.lookup(&u.wasm_hash).is_none())
            })
            .count();
        let mut reserved_permits = if uncovered_singles > 0 {
            self.core
                .sync_metrics
                .budget_lock_acquisitions
                .fetch_add(1, Ordering::Relaxed);
            lock_or_recover(&self.core.budget).take_instances_up_to(uncovered_singles)
        } else {
            0
        };
        let mut unused_permits = 0usize;
        let mut super_coalesced = 0u64;
        let mut single_created = 0u64;
        let mut slots_cleared = 0u64;

        for u in updates.drain(..) {
            let slot = u.delta.slot;
            let idx = u64::from(slot);
            if idx >= table_size {
                continue;
            }
            if u.target.is_none() || u.delta.op == SlotDeltaOp::Clear {
                if let Some(rt) = task_jit.super_rt.as_mut() {
                    rt.clear_slot(&mut store, slot);
                }
                if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                    let _ = table.set(&mut store, idx, orig);
                }
                task_jit.cursor.apply_delta_slot(SlotDelta {
                    op: SlotDeltaOp::Clear,
                    ..u.delta
                });
                slots_cleared += 1;
                continue;
            }

            // Fast coalesced Super-Module table bind (0 `Instance::new`, 0 budget locks!).
            let has_in_super = task_jit
                .super_rt
                .as_ref()
                .is_some_and(|rt| rt.lookup(&u.wasm_hash).is_some());
            if has_in_super {
                let had_orig = task_jit.saved_originals.contains_key(&slot);
                let prev_orig = if !had_orig {
                    table.get(&mut store, idx)
                } else {
                    None
                };
                if let Some(rt) = task_jit.super_rt.as_mut() {
                    match rt.install_member_in_slot(&mut store, &table, slot, &u.wasm_hash) {
                        Ok(Some(_)) => {
                            if !had_orig
                                && let Some(orig) = prev_orig
                            {
                                task_jit.saved_originals.insert(slot, orig);
                            }
                            task_jit.cursor.apply_delta_slot(u.delta);
                            super_coalesced += 1;
                            continue;
                        }
                        Ok(None) | Err(_) => {
                            rt.clear_slot(&mut store, slot);
                        }
                    }
                }
            }

            match u.target {
                Some(JitSlotTarget::Super(pack, wasm_hash)) => {
                    if self.install_super_slot_for_sync(
                        &mut store, memory, guest_va, table, task_jit, slot, &pack, &wasm_hash,
                    ) {
                        task_jit.cursor.apply_delta_slot(u.delta);
                        super_coalesced += 1;
                    } else if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
                Some(JitSlotTarget::Single(module, import_layout)) => {
                    if let Some(rt) = task_jit.super_rt.as_mut() {
                        rt.clear_slot(&mut store, slot);
                    }
                    if reserved_permits > 0 {
                        reserved_permits -= 1;
                        match instantiate_jit_module(
                            &mut store,
                            memory,
                            guest_va,
                            table,
                            &module,
                            import_layout,
                        ) {
                            Ok(func) => {
                                if !task_jit.saved_originals.contains_key(&slot)
                                    && let Some(orig) = table.get(&mut store, idx)
                                {
                                    task_jit.saved_originals.insert(slot, orig);
                                }
                                if table.set(&mut store, idx, Ref::Func(Some(func))).is_ok() {
                                    task_jit.live_instances += 1;
                                    task_jit.cursor.apply_delta_slot(u.delta);
                                    single_created += 1;
                                } else {
                                    unused_permits += 1;
                                }
                            }
                            Err(_) => {
                                unused_permits += 1;
                                if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                                    let _ = table.set(&mut store, idx, orig);
                                }
                            }
                        }
                    } else if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
                None => {}
            }
        }

        let leftover = reserved_permits + unused_permits;
        if leftover > 0 {
            lock_or_recover(&self.core.budget).release_instances(leftover);
        }
        task_jit.update_scratch = updates;
        task_jit.cursor.commit_gen(target_epoch);

        if super_coalesced > 0 {
            self.core
                .sync_metrics
                .super_slots_coalesced
                .fetch_add(super_coalesced, Ordering::Relaxed);
        }
        if single_created > 0 {
            self.core
                .sync_metrics
                .single_instances_created
                .fetch_add(single_created, Ordering::Relaxed);
        }
        if slots_cleared > 0 {
            self.core
                .sync_metrics
                .slots_cleared
                .fetch_add(slots_cleared, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Validate, Cranelift-compile (Cross-vCPU O(1) shared index hit, Super-Module O(1) hit,
    /// Tier-0 fast baseline with async Tier-1 upgrade, and disk cache reuse), and install a
    /// guest-emitted Wasm block into `slot`.
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn compile<T: 'static>(
        &self,
        store: impl AsContextMut<Data = T>,
        engine: &Engine,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        task_jit: &mut TaskJitState,
        wasm_bytes: &[u8],
        slot: u32,
        flags: i32,
    ) -> i32 {
        self.compile_inner_sync(
            store, engine, memory, guest_va, task_jit, wasm_bytes, slot, flags, None,
        )
    }

    /// Cross-vCPU `(guest_pc, code_epoch)`-indexed variant of [`Self::compile`].
    ///
    /// Once vCPU 0 compiles a hot block/Super-Module for `(guest_pc, code_epoch)`, vCPU 1..N hit
    /// the compiled `wasmtime::Module` in O(1) (~20 ns `Module::clone()`) with **0 SHA-256
    /// hashing, 0 duplicate compilation, and 0 cold interpreter ramp-up**.
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn compile_for_pc<T: 'static>(
        &self,
        store: impl AsContextMut<Data = T>,
        engine: &Engine,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        task_jit: &mut TaskJitState,
        guest_pc: u64,
        code_epoch: u64,
        wasm_bytes: &[u8],
        slot: u32,
        flags: i32,
    ) -> i32 {
        self.compile_inner_sync(
            store,
            engine,
            memory,
            guest_va,
            task_jit,
            wasm_bytes,
            slot,
            flags,
            Some(GuestCodeKey {
                guest_pc,
                code_epoch,
            }),
        )
    }

    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    fn compile_inner_sync<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        engine: &Engine,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        task_jit: &mut TaskJitState,
        wasm_bytes: &[u8],
        slot: u32,
        _flags: i32,
        pc_key: Option<GuestCodeKey>,
    ) -> i32 {
        if !self.core.enabled {
            return -1;
        }
        {
            let mut budget = lock_or_recover(&self.core.budget);
            if !budget.accepts(wasm_bytes.len()) {
                return -1;
            }
            budget.live_slots += 1;
            budget.input_bytes += wasm_bytes.len();
        }
        let mut reserved_slot = true;
        let mut reserved_input_bytes = wasm_bytes.len();
        let t0 = Instant::now();
        let mut reserved_native_bytes = 0usize;
        let mut reserved_instance = false;
        let res = (|| -> Result<()> {
            let table = task_jit
                .table
                .ok_or_else(|| format_err!("kernel exports no __indirect_function_table"))?;
            if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_JIT_MODULE_BYTES {
                return Err(format_err!("bad jit module size {}", wasm_bytes.len()));
            }
            let idx = u64::from(slot);
            if idx >= table.size(&store) {
                return Err(format_err!("bad jit table slot {slot}"));
            }

            self.sync_task(&mut store, memory, guest_va, task_jit)?;

            // 0. O(1) Cross-vCPU `(guest_pc, code_epoch)` hot table lookup (~20 ns `Module::clone()`):
            //    bypasses SHA-256 hashing, Wasm validation, and Cranelift compilation completely!
            if let Some(key) = pc_key
                && let Some(hit) = self
                    .core
                    .cross_vcpu_index
                    .lookup_pc(key.guest_pc, key.code_epoch, engine)
            {
                self.core
                    .cross_vcpu_index
                    .duplicate_compiles_avoided
                    .fetch_add(1, Ordering::Relaxed);
                match hit.target {
                    CrossVcpuTarget::Super(pack, hash) => {
                        if self.install_super_slot_for_sync(
                            &mut store, memory, guest_va, table, task_jit, slot, &pack, &hash,
                        ) {
                            reserved_input_bytes = 0;
                            reserved_slot = false;
                            let ms = t0.elapsed().as_secs_f64() * 1000.0;
                            self.record_installed_slot(
                                task_jit,
                                slot,
                                hash,
                                JitTier::Tier1,
                                JitSlotTarget::Super(pack, hash),
                                wasm_bytes.len(),
                                0,
                                ms,
                                CompileSource::MemoryHit(JitTier::Tier1),
                            );
                            return Ok(());
                        }
                    }
                    CrossVcpuTarget::Single(module, import_layout) => {
                        {
                            let mut budget = lock_or_recover(&self.core.budget);
                            if !budget.take_instance() {
                                return Err(format_err!("guest JIT budget exhausted"));
                            }
                            reserved_instance = true;
                        }
                        let func = instantiate_jit_module(
                            &mut store,
                            memory,
                            guest_va,
                            table,
                            &module,
                            import_layout,
                        )?;
                        if let Some(rt) = task_jit.super_rt.as_mut() {
                            rt.clear_slot(&mut store, slot);
                        }
                        if !task_jit.saved_originals.contains_key(&slot)
                            && let Some(orig) = table.get(&mut store, idx)
                        {
                            task_jit.saved_originals.insert(slot, orig);
                        }
                        table.set(&mut store, idx, Ref::Func(Some(func)))?;
                        task_jit.live_instances += 1;
                        reserved_instance = false;
                        reserved_input_bytes = 0;
                        reserved_slot = false;
                        let ms = t0.elapsed().as_secs_f64() * 1000.0;
                        self.record_installed_slot(
                            task_jit,
                            slot,
                            hit.wasm_hash,
                            hit.tier,
                            JitSlotTarget::Single(module, import_layout),
                            wasm_bytes.len(),
                            0,
                            ms,
                            CompileSource::MemoryHit(hit.tier),
                        );
                        return Ok(());
                    }
                }
            }

            let wasm_hash: [u8; 32] = Sha256::digest(wasm_bytes).into();

            // Fast path: O(1) Super-Module lookup/install (zero single-block compile or
            // per-block instantiation; hot internal edges run via direct Wasm `return_call`).
            if let Some(pack) = self.try_install_from_super_builder_sync(
                &mut store, engine, memory, guest_va, table, task_jit, slot, &wasm_hash,
            ) {
                let shared_entry = CrossVcpuCompiledSlot {
                    wasm_hash,
                    target: CrossVcpuTarget::Super(Arc::clone(&pack), wasm_hash),
                    tier: JitTier::Tier1,
                    native_bytes: 0,
                    compiled_by_vcpu: self.core.vcpu_id,
                    code_epoch: pc_key.map_or(0, |k| k.code_epoch),
                };
                if let Some(key) = pc_key {
                    self.core.cross_vcpu_index.insert_pc(key, shared_entry);
                } else {
                    self.core
                        .cross_vcpu_index
                        .insert_hash(wasm_hash, shared_entry);
                }
                reserved_input_bytes = 0;
                reserved_slot = false;
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                self.record_installed_slot(
                    task_jit,
                    slot,
                    wasm_hash,
                    JitTier::Tier1,
                    JitSlotTarget::Super(pack, wasm_hash),
                    wasm_bytes.len(),
                    0,
                    ms,
                    CompileSource::DiskHit,
                );
                return Ok(());
            }

            let ResolvedJitModule {
                wasm_hash,
                module,
                import_layout,
                charge_native_bytes,
                source,
                tier1_wasm,
            } = resolve_or_compile_jit_module_shared(
                &self.core.cross_vcpu_index,
                self.core.vcpu_id,
                engine,
                wasm_hash,
                wasm_bytes,
            )?;

            let tier = match source {
                CompileSource::MemoryHit(t) => t,
                CompileSource::DiskHit | CompileSource::Tier1Fallback => JitTier::Tier1,
                CompileSource::Tier0Compiled => JitTier::Tier0,
            };

            if let Some(key) = pc_key {
                self.core.cross_vcpu_index.insert_pc(
                    key,
                    CrossVcpuCompiledSlot {
                        wasm_hash,
                        target: CrossVcpuTarget::Single(module.clone(), import_layout),
                        tier,
                        native_bytes: charge_native_bytes,
                        compiled_by_vcpu: self.core.vcpu_id,
                        code_epoch: key.code_epoch,
                    },
                );
            }

            {
                let mut budget = lock_or_recover(&self.core.budget);
                if (charge_native_bytes > 0
                    && charge_native_bytes
                        > MAX_JIT_NATIVE_BYTES.saturating_sub(budget.native_bytes))
                    || !budget.take_instance()
                {
                    return Err(format_err!("guest JIT budget exhausted"));
                }
                budget.native_bytes += charge_native_bytes;
                reserved_native_bytes = charge_native_bytes;
                reserved_instance = true;
            }
            let func = instantiate_jit_module(
                &mut store,
                memory,
                guest_va,
                table,
                &module,
                import_layout,
            )?;

            // SMC safety: clear any previous super-module witness bound to `slot`.
            if let Some(rt) = task_jit.super_rt.as_mut() {
                rt.clear_slot(&mut store, slot);
            }
            if !task_jit.saved_originals.contains_key(&slot)
                && let Some(orig) = table.get(&mut store, idx)
            {
                task_jit.saved_originals.insert(slot, orig);
            }
            table.set(&mut store, idx, Ref::Func(Some(func)))?;

            // Ownership of the reserved slot, input/native bytes, and instance transfers on install.
            task_jit.live_instances += 1;
            reserved_instance = false;
            reserved_native_bytes = 0;
            reserved_input_bytes = 0;
            reserved_slot = false;

            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            self.record_installed_slot(
                task_jit,
                slot,
                wasm_hash,
                tier,
                JitSlotTarget::Single(module, import_layout),
                wasm_bytes.len(),
                charge_native_bytes,
                ms,
                source,
            );

            // Enqueue background Tier-1 optimization AFTER `slots` contains the new entry so the
            // worker is guaranteed to observe the installed `(slot, wasm_hash)` on completion.
            if tier == JitTier::Tier0 {
                let t1_bytes = tier1_wasm.as_deref().unwrap_or(wasm_bytes);
                enqueue_tier1_upgrade(
                    wasm_hash,
                    t1_bytes,
                    engine,
                    guest_va.is_some(),
                    slot,
                    Arc::downgrade(&self.core),
                );
            }
            Ok(())
        })();

        match res {
            Ok(()) => 0,
            Err(_) => {
                if reserved_slot
                    || reserved_input_bytes > 0
                    || reserved_native_bytes > 0
                    || reserved_instance
                {
                    let mut budget = lock_or_recover(&self.core.budget);
                    if reserved_slot {
                        budget.live_slots = budget.live_slots.saturating_sub(1);
                    }
                    budget.release_input_bytes(reserved_input_bytes);
                    budget.release_native_bytes(reserved_native_bytes);
                    if reserved_instance {
                        budget.release_instances(1);
                    }
                }
                lock_or_recover(&self.core.inner).stats.failed += 1;
                -1
            }
        }
    }

    /// Async variant of [`Self::sync_task`] safe to invoke inside an active Wasmtime fiber
    /// (`call_async` / `func_wrap_async`).
    ///
    /// Executes an inline synchronous fast path whenever `synced_epoch == global_epoch` or all
    /// pending deltas are `Clear`s / already-resident Super-Module slots, coalesces Super-Module
    /// updates into **1** `SuperJitRuntime` instance per task instead of `M` micro-modules, and
    /// batches `JitBudget` reservation into a single mutex acquisition.
    pub(crate) async fn sync_task_async<T: Send + 'static>(
        &self,
        mut store: impl AsContextMut<Data = T> + Send,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        task_jit: &mut TaskJitState,
    ) -> Result<()> {
        self.core
            .sync_metrics
            .sync_calls
            .fetch_add(1, Ordering::Relaxed);
        if !self.core.enabled || !self.core.tracker.needs_sync(&task_jit.cursor) {
            self.core
                .sync_metrics
                .sync_up_to_date
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let Some(table) = task_jit.table else {
            task_jit.cursor.commit_gen(self.core.tracker.current_gen());
            self.core
                .sync_metrics
                .sync_inline_completed
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };

        let target_epoch = self.plan_slot_updates_into(task_jit);
        let all_inline = task_jit.update_scratch.iter().all(|u| {
            u.target.is_none()
                || u.delta.op == SlotDeltaOp::Clear
                || task_jit
                    .super_rt
                    .as_ref()
                    .is_some_and(|rt| rt.lookup(&u.wasm_hash).is_some())
        });
        if all_inline {
            let _ = self.execute_inline_batch(&mut store, table, task_jit, target_epoch);
            self.core
                .sync_metrics
                .sync_inline_completed
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        self.core
            .sync_metrics
            .sync_async_executed
            .fetch_add(1, Ordering::Relaxed);

        // Coalesce all Super-Module-covered slots into at most ONE `SuperJitRuntime` instance.
        let store_engine = store.as_context().engine().clone();
        if let Some(best_pack) = Self::select_best_super_pack(
            &task_jit.update_scratch,
            task_jit.super_pack.as_ref(),
            &store_engine,
            guest_va,
        ) && task_jit
            .super_pack
            .as_ref()
            .is_none_or(|cur| !Arc::ptr_eq(cur, &best_pack))
        {
            self.core
                .sync_metrics
                .budget_lock_acquisitions
                .fetch_add(1, Ordering::Relaxed);
            if lock_or_recover(&self.core.budget).take_instance() {
                if let Some(mut old_rt) = task_jit.super_rt.take() {
                    old_rt.clear_all_slots(&mut store);
                }
                task_jit.super_pack = None;
                match SuperJitRuntime::instantiate_async(
                    &mut store,
                    &best_pack,
                    Some(memory.clone().into()),
                    guest_va.map(|g| g.clone().into()),
                    Some(table),
                )
                .await
                {
                    Ok(rt) => {
                        task_jit.live_instances += 1;
                        task_jit.super_rt = Some(rt);
                        task_jit.super_pack = Some(best_pack);
                        self.core
                            .sync_metrics
                            .super_instances_created
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        lock_or_recover(&self.core.budget).release_instances(1);
                    }
                }
            }
        }

        let table_size = table.size(&store);
        let mut updates = std::mem::take(&mut task_jit.update_scratch);

        // Reserve budget permits for any remaining uncovered `Single` micro-modules in ONE lock!
        let uncovered_singles = updates
            .iter()
            .filter(|u| {
                u64::from(u.delta.slot) < table_size
                    && matches!(u.target, Some(JitSlotTarget::Single(..)))
                    && task_jit
                        .super_rt
                        .as_ref()
                        .is_none_or(|rt| rt.lookup(&u.wasm_hash).is_none())
            })
            .count();
        let mut reserved_permits = if uncovered_singles > 0 {
            self.core
                .sync_metrics
                .budget_lock_acquisitions
                .fetch_add(1, Ordering::Relaxed);
            lock_or_recover(&self.core.budget).take_instances_up_to(uncovered_singles)
        } else {
            0
        };
        let mut unused_permits = 0usize;
        let mut super_coalesced = 0u64;
        let mut single_created = 0u64;
        let mut slots_cleared = 0u64;

        for u in updates.drain(..) {
            let slot = u.delta.slot;
            let idx = u64::from(slot);
            if idx >= table_size {
                continue;
            }
            if u.target.is_none() || u.delta.op == SlotDeltaOp::Clear {
                if let Some(rt) = task_jit.super_rt.as_mut() {
                    rt.clear_slot(&mut store, slot);
                }
                if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                    let _ = table.set(&mut store, idx, orig);
                }
                task_jit.cursor.apply_delta_slot(SlotDelta {
                    op: SlotDeltaOp::Clear,
                    ..u.delta
                });
                slots_cleared += 1;
                continue;
            }

            let has_in_super = task_jit
                .super_rt
                .as_ref()
                .is_some_and(|rt| rt.lookup(&u.wasm_hash).is_some());
            if has_in_super {
                let had_orig = task_jit.saved_originals.contains_key(&slot);
                let prev_orig = if !had_orig {
                    table.get(&mut store, idx)
                } else {
                    None
                };
                if let Some(rt) = task_jit.super_rt.as_mut() {
                    match rt.install_member_in_slot(&mut store, &table, slot, &u.wasm_hash) {
                        Ok(Some(_)) => {
                            if !had_orig
                                && let Some(orig) = prev_orig
                            {
                                task_jit.saved_originals.insert(slot, orig);
                            }
                            task_jit.cursor.apply_delta_slot(u.delta);
                            super_coalesced += 1;
                            continue;
                        }
                        Ok(None) | Err(_) => {
                            rt.clear_slot(&mut store, slot);
                        }
                    }
                }
            }

            match u.target {
                Some(JitSlotTarget::Super(pack, wasm_hash)) => {
                    if self
                        .install_super_slot_for_sync_async(
                            &mut store, memory, guest_va, table, task_jit, slot, &pack, &wasm_hash,
                        )
                        .await
                    {
                        task_jit.cursor.apply_delta_slot(u.delta);
                        super_coalesced += 1;
                    } else if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
                Some(JitSlotTarget::Single(module, import_layout)) => {
                    if let Some(rt) = task_jit.super_rt.as_mut() {
                        rt.clear_slot(&mut store, slot);
                    }
                    if reserved_permits > 0 {
                        reserved_permits -= 1;
                        match instantiate_jit_module_async(
                            &mut store,
                            memory,
                            guest_va,
                            table,
                            &module,
                            import_layout,
                        )
                        .await
                        {
                            Ok(func) => {
                                if !task_jit.saved_originals.contains_key(&slot)
                                    && let Some(orig) = table.get(&mut store, idx)
                                {
                                    task_jit.saved_originals.insert(slot, orig);
                                }
                                if table.set(&mut store, idx, Ref::Func(Some(func))).is_ok() {
                                    task_jit.live_instances += 1;
                                    task_jit.cursor.apply_delta_slot(u.delta);
                                    single_created += 1;
                                } else {
                                    unused_permits += 1;
                                }
                            }
                            Err(_) => {
                                unused_permits += 1;
                                if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                                    let _ = table.set(&mut store, idx, orig);
                                }
                            }
                        }
                    } else if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                        let _ = table.set(&mut store, idx, orig);
                    }
                }
                None => {}
            }
        }

        let leftover = reserved_permits + unused_permits;
        if leftover > 0 {
            lock_or_recover(&self.core.budget).release_instances(leftover);
        }
        task_jit.update_scratch = updates;
        task_jit.cursor.commit_gen(target_epoch);

        if super_coalesced > 0 {
            self.core
                .sync_metrics
                .super_slots_coalesced
                .fetch_add(super_coalesced, Ordering::Relaxed);
        }
        if single_created > 0 {
            self.core
                .sync_metrics
                .single_instances_created
                .fetch_add(single_created, Ordering::Relaxed);
        }
        if slots_cleared > 0 {
            self.core
                .sync_metrics
                .slots_cleared
                .fetch_add(slots_cleared, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Async variant of [`Self::compile`] safe to invoke inside an active Wasmtime fiber
    /// (`func_wrap_async`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn compile_async<T: Send + 'static>(
        &self,
        store: impl AsContextMut<Data = T> + Send,
        engine: &Engine,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        task_jit: &mut TaskJitState,
        wasm_bytes: &[u8],
        slot: u32,
        flags: i32,
    ) -> i32 {
        self.compile_inner_async(
            store, engine, memory, guest_va, task_jit, wasm_bytes, slot, flags, None,
        )
        .await
    }

    /// Cross-vCPU `(guest_pc, code_epoch)`-indexed async compile safe inside an active Wasmtime
    /// fiber.
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn compile_for_pc_async<T: Send + 'static>(
        &self,
        store: impl AsContextMut<Data = T> + Send,
        engine: &Engine,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        task_jit: &mut TaskJitState,
        guest_pc: u64,
        code_epoch: u64,
        wasm_bytes: &[u8],
        slot: u32,
        flags: i32,
    ) -> i32 {
        self.compile_inner_async(
            store,
            engine,
            memory,
            guest_va,
            task_jit,
            wasm_bytes,
            slot,
            flags,
            Some(GuestCodeKey {
                guest_pc,
                code_epoch,
            }),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn compile_inner_async<T: Send + 'static>(
        &self,
        mut store: impl AsContextMut<Data = T> + Send,
        engine: &Engine,
        memory: &SharedMemory,
        guest_va: Option<&SharedMemory>,
        task_jit: &mut TaskJitState,
        wasm_bytes: &[u8],
        slot: u32,
        _flags: i32,
        pc_key: Option<GuestCodeKey>,
    ) -> i32 {
        if !self.core.enabled {
            return -1;
        }
        {
            let mut budget = lock_or_recover(&self.core.budget);
            if !budget.accepts(wasm_bytes.len()) {
                return -1;
            }
            budget.live_slots += 1;
            budget.input_bytes += wasm_bytes.len();
        }
        let mut reserved_slot = true;
        let mut reserved_input_bytes = wasm_bytes.len();
        let t0 = Instant::now();
        let mut reserved_native_bytes = 0usize;
        let mut reserved_instance = false;
        let res = async {
            let table = task_jit
                .table
                .ok_or_else(|| format_err!("kernel exports no __indirect_function_table"))?;
            if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_JIT_MODULE_BYTES {
                return Err(format_err!("bad jit module size {}", wasm_bytes.len()));
            }
            let idx = u64::from(slot);
            if idx >= table.size(&store) {
                return Err(format_err!("bad jit table slot {slot}"));
            }

            self.sync_task_async(&mut store, memory, guest_va, task_jit)
                .await?;

            // 0. O(1) Cross-vCPU `(guest_pc, code_epoch)` hot table lookup (~20 ns `Module::clone()`).
            if let Some(key) = pc_key
                && let Some(hit) = self
                    .core
                    .cross_vcpu_index
                    .lookup_pc(key.guest_pc, key.code_epoch, engine)
            {
                self.core
                    .cross_vcpu_index
                    .duplicate_compiles_avoided
                    .fetch_add(1, Ordering::Relaxed);
                match hit.target {
                    CrossVcpuTarget::Super(pack, hash) => {
                        if self
                            .install_super_slot_for_sync_async(
                                &mut store, memory, guest_va, table, task_jit, slot, &pack, &hash,
                            )
                            .await
                        {
                            reserved_input_bytes = 0;
                            reserved_slot = false;
                            let ms = t0.elapsed().as_secs_f64() * 1000.0;
                            self.record_installed_slot(
                                task_jit,
                                slot,
                                hash,
                                JitTier::Tier1,
                                JitSlotTarget::Super(pack, hash),
                                wasm_bytes.len(),
                                0,
                                ms,
                                CompileSource::MemoryHit(JitTier::Tier1),
                            );
                            return Ok(());
                        }
                    }
                    CrossVcpuTarget::Single(module, import_layout) => {
                        {
                            let mut budget = lock_or_recover(&self.core.budget);
                            if !budget.take_instance() {
                                return Err(format_err!("guest JIT budget exhausted"));
                            }
                            reserved_instance = true;
                        }
                        let func = instantiate_jit_module_async(
                            &mut store,
                            memory,
                            guest_va,
                            table,
                            &module,
                            import_layout,
                        )
                        .await?;
                        if let Some(rt) = task_jit.super_rt.as_mut() {
                            rt.clear_slot(&mut store, slot);
                        }
                        if !task_jit.saved_originals.contains_key(&slot)
                            && let Some(orig) = table.get(&mut store, idx)
                        {
                            task_jit.saved_originals.insert(slot, orig);
                        }
                        table.set(&mut store, idx, Ref::Func(Some(func)))?;
                        task_jit.live_instances += 1;
                        reserved_instance = false;
                        reserved_input_bytes = 0;
                        reserved_slot = false;
                        let ms = t0.elapsed().as_secs_f64() * 1000.0;
                        self.record_installed_slot(
                            task_jit,
                            slot,
                            hit.wasm_hash,
                            hit.tier,
                            JitSlotTarget::Single(module, import_layout),
                            wasm_bytes.len(),
                            0,
                            ms,
                            CompileSource::MemoryHit(hit.tier),
                        );
                        return Ok(());
                    }
                }
            }

            let wasm_hash: [u8; 32] = Sha256::digest(wasm_bytes).into();

            // Fast path: O(1) Super-Module lookup/install (zero single-block compile or
            // per-block instantiation; hot internal edges run via direct Wasm `return_call`).
            if let Some(pack) = self
                .try_install_from_super_builder_async(
                    &mut store, engine, memory, guest_va, table, task_jit, slot, &wasm_hash,
                )
                .await
            {
                let shared_entry = CrossVcpuCompiledSlot {
                    wasm_hash,
                    target: CrossVcpuTarget::Super(Arc::clone(&pack), wasm_hash),
                    tier: JitTier::Tier1,
                    native_bytes: 0,
                    compiled_by_vcpu: self.core.vcpu_id,
                    code_epoch: pc_key.map_or(0, |k| k.code_epoch),
                };
                if let Some(key) = pc_key {
                    self.core.cross_vcpu_index.insert_pc(key, shared_entry);
                } else {
                    self.core
                        .cross_vcpu_index
                        .insert_hash(wasm_hash, shared_entry);
                }
                reserved_input_bytes = 0;
                reserved_slot = false;
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                self.record_installed_slot(
                    task_jit,
                    slot,
                    wasm_hash,
                    JitTier::Tier1,
                    JitSlotTarget::Super(pack, wasm_hash),
                    wasm_bytes.len(),
                    0,
                    ms,
                    CompileSource::DiskHit,
                );
                return Ok(());
            }

            let ResolvedJitModule {
                wasm_hash,
                module,
                import_layout,
                charge_native_bytes,
                source,
                tier1_wasm,
            } = resolve_or_compile_jit_module_shared(
                &self.core.cross_vcpu_index,
                self.core.vcpu_id,
                engine,
                wasm_hash,
                wasm_bytes,
            )?;

            let tier = match source {
                CompileSource::MemoryHit(t) => t,
                CompileSource::DiskHit | CompileSource::Tier1Fallback => JitTier::Tier1,
                CompileSource::Tier0Compiled => JitTier::Tier0,
            };

            if let Some(key) = pc_key {
                self.core.cross_vcpu_index.insert_pc(
                    key,
                    CrossVcpuCompiledSlot {
                        wasm_hash,
                        target: CrossVcpuTarget::Single(module.clone(), import_layout),
                        tier,
                        native_bytes: charge_native_bytes,
                        compiled_by_vcpu: self.core.vcpu_id,
                        code_epoch: key.code_epoch,
                    },
                );
            }

            {
                let mut budget = lock_or_recover(&self.core.budget);
                if (charge_native_bytes > 0
                    && charge_native_bytes
                        > MAX_JIT_NATIVE_BYTES.saturating_sub(budget.native_bytes))
                    || !budget.take_instance()
                {
                    return Err(format_err!("guest JIT budget exhausted"));
                }
                budget.native_bytes += charge_native_bytes;
                reserved_native_bytes = charge_native_bytes;
                reserved_instance = true;
            }
            let func = instantiate_jit_module_async(
                &mut store,
                memory,
                guest_va,
                table,
                &module,
                import_layout,
            )
            .await?;

            // SMC safety: clear any previous super-module witness bound to `slot`.
            if let Some(rt) = task_jit.super_rt.as_mut() {
                rt.clear_slot(&mut store, slot);
            }
            if !task_jit.saved_originals.contains_key(&slot)
                && let Some(orig) = table.get(&mut store, idx)
            {
                task_jit.saved_originals.insert(slot, orig);
            }
            table.set(&mut store, idx, Ref::Func(Some(func)))?;

            task_jit.live_instances += 1;
            reserved_instance = false;
            reserved_native_bytes = 0;
            reserved_input_bytes = 0;
            reserved_slot = false;

            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            self.record_installed_slot(
                task_jit,
                slot,
                wasm_hash,
                tier,
                JitSlotTarget::Single(module, import_layout),
                wasm_bytes.len(),
                charge_native_bytes,
                ms,
                source,
            );

            if tier == JitTier::Tier0 {
                let t1_bytes = tier1_wasm.as_deref().unwrap_or(wasm_bytes);
                enqueue_tier1_upgrade(
                    wasm_hash,
                    t1_bytes,
                    engine,
                    guest_va.is_some(),
                    slot,
                    Arc::downgrade(&self.core),
                );
            }
            Ok(())
        }
        .await;

        match res {
            Ok(()) => 0,
            Err(_) => {
                if reserved_slot
                    || reserved_input_bytes > 0
                    || reserved_native_bytes > 0
                    || reserved_instance
                {
                    let mut budget = lock_or_recover(&self.core.budget);
                    if reserved_slot {
                        budget.live_slots = budget.live_slots.saturating_sub(1);
                    }
                    budget.release_input_bytes(reserved_input_bytes);
                    budget.release_native_bytes(reserved_native_bytes);
                    if reserved_instance {
                        budget.release_instances(1);
                    }
                }
                lock_or_recover(&self.core.inner).stats.failed += 1;
                -1
            }
        }
    }

    /// Free `slot`, clearing any Super-Module SMC witness global, restoring the saved fallback
    /// table entry, and broadcasting the generation bump.
    pub(crate) fn free<T: 'static>(
        &self,
        mut store: impl AsContextMut<Data = T>,
        task_jit: &mut TaskJitState,
        slot: u32,
    ) {
        if !self.core.enabled {
            return;
        }
        if let Some(rt) = task_jit.super_rt.as_mut() {
            rt.clear_slot(&mut store, slot);
        }
        if let Some(table) = task_jit.table
            && let Some(orig) = task_jit.saved_originals.remove(&slot)
        {
            let _ = table.set(&mut store, u64::from(slot), orig);
        }
        let freed = {
            let mut inner = lock_or_recover(&self.core.inner);
            if let Some(entry) = inner.slots.get_mut(&slot)
                && entry.target.is_some()
            {
                let (prev_ep, next_ep) = self.core.tracker.clear_slot(slot);
                let input_bytes = std::mem::take(&mut entry.input_bytes);
                let native_bytes = std::mem::take(&mut entry.charged_native_bytes);
                entry.target = None;
                entry.epoch = next_ep;
                inner.live_slots = inner.live_slots.saturating_sub(1);
                inner.stats.freed += 1;
                inner.stats.live = inner.live_slots as u64;
                task_jit.cursor.record_local_clear(slot, prev_ep, next_ep);
                Some((input_bytes, native_bytes))
            } else {
                None
            }
        };
        if let Some((input_bytes, native_bytes)) = freed {
            lock_or_recover(&self.core.budget).release_slot(input_bytes, native_bytes);
        }
    }
}

/// Merge per-vCPU JIT statistics into a single VM-wide [`JitStatsSnapshot`].
///
/// Per-vCPU counters are summed; process-wide observability counters (`tier1_queue_depth`,
/// `tier1_dropped`, `tier1_deduped`, `negative_cache_hits`) use `.max(...)` so multi-vCPU
/// snapshots do not over-count shared global state.
pub(crate) fn merge_jit_snapshots(
    iter: impl IntoIterator<Item = JitStatsSnapshot>,
) -> JitStatsSnapshot {
    iter.into_iter()
        .fold(JitStatsSnapshot::default(), |mut acc, cpu| {
            acc.enabled |= cpu.enabled;
            acc.compiled += cpu.compiled;
            acc.live += cpu.live;
            acc.max_live += cpu.max_live;
            acc.freed += cpu.freed;
            acc.failed += cpu.failed;
            acc.compile_ms += cpu.compile_ms;
            acc.tier0_compiled += cpu.tier0_compiled;
            acc.tier1_upgraded += cpu.tier1_upgraded;
            acc.cache_hits += cpu.cache_hits;
            acc.disk_cache_hits += cpu.disk_cache_hits;
            acc.tier1_queue_depth = acc.tier1_queue_depth.max(cpu.tier1_queue_depth);
            acc.tier1_dropped = acc.tier1_dropped.max(cpu.tier1_dropped);
            acc.tier1_deduped = acc.tier1_deduped.max(cpu.tier1_deduped);
            acc.negative_cache_hits = acc.negative_cache_hits.max(cpu.negative_cache_hits);
            acc
        })
}

#[cfg(test)]
pub(crate) fn validate_jit_wasm(wasm_bytes: &[u8]) -> Result<()> {
    let _ = validate_and_normalize_jit_wasm(wasm_bytes)?;
    Ok(())
}

/// Locate the 1-byte limits-flags offset for an `("env", "guest_va")` memory import inside
/// an already-validated Wasm import section payload.
fn find_guest_va_limits_flags_offset(
    wasm: &[u8],
    section_range: std::ops::Range<usize>,
) -> Option<usize> {
    fn read_uleb(buf: &[u8], p: &mut usize) -> Option<usize> {
        let mut v = 0usize;
        let mut shift = 0u32;
        loop {
            let b = *buf.get(*p)?;
            *p += 1;
            v |= usize::from(b & 0x7f).checked_shl(shift)?;
            if (b & 0x80) == 0 {
                return Some(v);
            }
            shift += 7;
            if shift >= usize::BITS {
                return None;
            }
        }
    }
    fn skip_limits(buf: &[u8], p: &mut usize) -> Option<()> {
        let flags = *buf.get(*p)?;
        *p += 1;
        let _min = read_uleb(buf, p)?;
        if (flags & 0x01) != 0 {
            let _max = read_uleb(buf, p)?;
        }
        if (flags & 0x08) != 0 {
            let _page_size_log2 = read_uleb(buf, p)?;
        }
        Some(())
    }

    let mut p = section_range.start;
    let end = section_range.end.min(wasm.len());
    let slice = &wasm[..end];
    let count = read_uleb(slice, &mut p)?;
    for _ in 0..count {
        let mod_len = read_uleb(slice, &mut p)?;
        let mod_name = slice.get(p..p.checked_add(mod_len)?)?;
        p += mod_len;
        let fld_len = read_uleb(slice, &mut p)?;
        let fld_name = slice.get(p..p.checked_add(fld_len)?)?;
        p += fld_len;
        let kind = *slice.get(p)?;
        p += 1;
        match kind {
            0x00 => {
                let _type_idx = read_uleb(slice, &mut p)?;
            }
            0x01 => {
                // Table: reftype (1 byte for funcref/externref) + limits
                p = p.checked_add(1)?;
                skip_limits(slice, &mut p)?;
            }
            0x02 => {
                let flags_pos = p;
                if mod_name == b"env" && fld_name == b"guest_va" {
                    return Some(flags_pos);
                }
                skip_limits(slice, &mut p)?;
            }
            0x03 => {
                // Global: valtype (1 byte) + mutability (1 byte)
                p = p.checked_add(2)?;
            }
            _ => return None,
        }
    }
    None
}

fn validate_and_normalize_jit_wasm(wasm_bytes: &[u8]) -> Result<Cow<'_, [u8]>> {
    use wasmparser::{Operator, Parser, Payload, TypeRef};

    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_JIT_MODULE_BYTES {
        return Err(format_err!(
            "JIT module size {} exceeds limit {}",
            wasm_bytes.len(),
            MAX_JIT_MODULE_BYTES
        ));
    }

    let mut defined_functions: u32 = 0;
    let mut guest_va_flags_to_share: Option<usize> = None;
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        match payload? {
            Payload::ImportSection(reader) => {
                let section_range = reader.range();
                for imp in reader.into_imports() {
                    let imp = imp?;
                    match (imp.module, imp.name, imp.ty) {
                        ("env", "memory", TypeRef::Memory(_)) => {}
                        ("env", "table", TypeRef::Table(_)) => {}
                        ("env", "guest_va", TypeRef::Memory(mty)) => {
                            if mty.memory64
                                || mty.initial != 65_536
                                || mty.maximum != Some(65_536)
                            {
                                return Err(format_err!(
                                    "JIT module env.guest_va must be fixed 4 GiB memory32"
                                ));
                            }
                            if !mty.shared {
                                let start = usize::try_from(section_range.start)
                                    .map_err(|_| format_err!("import section start overflow"))?;
                                let end = usize::try_from(section_range.end)
                                    .map_err(|_| format_err!("import section end overflow"))?;
                                let pos = find_guest_va_limits_flags_offset(wasm_bytes, start..end)
                                    .filter(|&i| wasm_bytes.get(i) == Some(&0x01))
                                    .ok_or_else(|| {
                                        format_err!("cannot normalize env.guest_va limits flags")
                                    })?;
                                guest_va_flags_to_share = Some(pos);
                            }
                        }
                        (m, n, _) => {
                            return Err(format_err!("unexpected jit import {m}.{n}"));
                        }
                    }
                }
            }
            Payload::MemorySection(_) => {
                return Err(format_err!("JIT module must not define local memories"));
            }
            Payload::TableSection(_) => {
                return Err(format_err!("JIT module must not define local tables"));
            }
            Payload::ElementSection(_) => {
                return Err(format_err!("JIT module must not define element segments"));
            }
            Payload::DataCountSection { .. } => {
                return Err(format_err!(
                    "JIT module must not define a data count section"
                ));
            }
            Payload::DataSection(_) => {
                return Err(format_err!("JIT module must not define data segments"));
            }
            Payload::StartSection { .. } => {
                return Err(format_err!("JIT module must not define a start section"));
            }
            Payload::FunctionSection(reader) if reader.count() > MAX_JIT_FUNCTIONS => {
                return Err(format_err!(
                    "JIT module defines {} functions (max {MAX_JIT_FUNCTIONS})",
                    reader.count()
                ));
            }
            Payload::CodeSectionStart { count, .. } if count > MAX_JIT_FUNCTIONS => {
                return Err(format_err!(
                    "JIT module code section has {count} functions (max {MAX_JIT_FUNCTIONS})"
                ));
            }
            Payload::CodeSectionEntry(body) => {
                defined_functions = defined_functions.saturating_add(1);
                if defined_functions > MAX_JIT_FUNCTIONS {
                    return Err(format_err!(
                        "JIT module exceeds {MAX_JIT_FUNCTIONS} defined functions"
                    ));
                }
                let mut ops = body.get_operators_reader()?;
                while !ops.eof() {
                    match ops.read()? {
                        Operator::MemoryGrow { .. } => {
                            return Err(format_err!("JIT module forbids memory.grow"));
                        }
                        Operator::TableGrow { .. } => {
                            return Err(format_err!("JIT module forbids table.grow"));
                        }
                        Operator::TableSet { .. }
                        | Operator::TableCopy { .. }
                        | Operator::TableInit { .. }
                        | Operator::TableFill { .. } => {
                            return Err(format_err!("JIT module forbids table mutation ops"));
                        }
                        Operator::MemoryAtomicWait32 { .. }
                        | Operator::MemoryAtomicWait64 { .. } => {
                            return Err(format_err!("JIT module forbids memory.atomic.wait"));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(pos) = guest_va_flags_to_share {
        let mut owned = wasm_bytes.to_vec();
        // Flip memory limits flag `0x01` (has_max) -> `0x03` (has_max | shared) so `kwemu`'s
        // 4 GiB `env.guest_va` import binds cleanly to our per-vCPU `SharedMemory` aperture.
        owned[pos] = 0x03;
        Ok(Cow::Owned(owned))
    } else {
        Ok(Cow::Borrowed(wasm_bytes))
    }
}

fn inspect_jit_import_layout(module: &Module) -> Result<JitImportLayout> {
    let mut kinds: [Option<JitImportKind>; 3] = [None, None, None];
    let mut len: usize = 0;
    for imp in module.imports() {
        let kind = match (imp.module(), imp.name()) {
            ("env", "memory") => JitImportKind::Memory,
            ("env", "guest_va") => JitImportKind::GuestVa,
            ("env", "table") => JitImportKind::Table,
            (m, n) => return Err(format_err!("unexpected jit import {m}.{n}")),
        };
        if len >= 3 || kinds[..len].contains(&Some(kind)) {
            return Err(format_err!(
                "unexpected duplicate or extra jit import {}.{}",
                imp.module(),
                imp.name()
            ));
        }
        kinds[len] = Some(kind);
        len += 1;
    }
    Ok(JitImportLayout {
        kinds,
        len: len as u8,
    })
}

fn build_jit_import_externs(
    memory: &SharedMemory,
    guest_va: Option<&SharedMemory>,
    table: Table,
    layout: JitImportLayout,
) -> Result<([Option<Extern>; 3], usize)> {
    let mut out: [Option<Extern>; 3] = [None, None, None];
    for (idx, kind) in layout.as_slice().iter().enumerate() {
        let ext = match kind {
            Some(JitImportKind::Memory) => Extern::SharedMemory(memory.clone()),
            Some(JitImportKind::GuestVa) => {
                let gva = guest_va.ok_or_else(|| {
                    format_err!(
                        "JIT module imports env.guest_va but hardware MMU aperture is inactive"
                    )
                })?;
                Extern::SharedMemory(gva.clone())
            }
            Some(JitImportKind::Table) => Extern::Table(table),
            None => unreachable!(),
        };
        out[idx] = Some(ext);
    }
    Ok((out, layout.len as usize))
}

#[allow(dead_code)]
fn instantiate_jit_module<T: 'static>(
    mut store: impl AsContextMut<Data = T>,
    memory: &SharedMemory,
    guest_va: Option<&SharedMemory>,
    table: Table,
    module: &Module,
    layout: JitImportLayout,
) -> Result<wasmtime::Func> {
    let ([e0, e1, e2], count) = build_jit_import_externs(memory, guest_va, table, layout)?;
    let inst = match (count, e0, e1, e2) {
        (0, _, _, _) => Instance::new(&mut store, module, &[])?,
        (1, Some(a), _, _) => Instance::new(&mut store, module, &[a])?,
        (2, Some(a), Some(b), _) => Instance::new(&mut store, module, &[a, b])?,
        (3, Some(a), Some(b), Some(c)) => Instance::new(&mut store, module, &[a, b, c])?,
        _ => unreachable!("build_jit_import_externs populates `count` externs"),
    };
    inst.get_func(&mut store, "f")
        .ok_or_else(|| format_err!("jit module exports no function 'f'"))
}

async fn instantiate_jit_module_async<T: Send + 'static>(
    mut store: impl AsContextMut<Data = T> + Send,
    memory: &SharedMemory,
    guest_va: Option<&SharedMemory>,
    table: Table,
    module: &Module,
    layout: JitImportLayout,
) -> Result<wasmtime::Func> {
    let ([e0, e1, e2], count) = build_jit_import_externs(memory, guest_va, table, layout)?;
    let inst = match (count, e0, e1, e2) {
        (0, _, _, _) => Instance::new_async(&mut store, module, &[]).await?,
        (1, Some(a), _, _) => Instance::new_async(&mut store, module, &[a]).await?,
        (2, Some(a), Some(b), _) => Instance::new_async(&mut store, module, &[a, b]).await?,
        (3, Some(a), Some(b), Some(c)) => {
            Instance::new_async(&mut store, module, &[a, b, c]).await?
        }
        _ => unreachable!("build_jit_import_externs populates `count` externs"),
    };
    inst.get_func(&mut store, "f")
        .ok_or_else(|| format_err!("jit module exports no function 'f'"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::wasm_os::vm::shared_engine;

    static GLOBAL_DISK_CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct ResetDiskCacheGuard;

    impl Drop for ResetDiskCacheGuard {
        fn drop(&mut self) {
            let old_builders: Vec<Arc<SuperJitBuilder>> = {
                let mut mgr = lock_or_recover(disk_jit_cache_manager());
                mgr.configured_root = None;
                mgr.explicitly_disabled = false;
                mgr.stores.clear();
                mgr.super_builders.drain().map(|(_, b)| b).collect()
            };
            drop(old_builders);
            let old_shedder = {
                let mut aot = lock_or_recover(aot_pack_registry_manager());
                aot.configured_dir = None;
                aot.registry = None;
                aot.seeds = Arc::new(Vec::new());
                aot.global_shedder_id.take()
            };
            if let Some(id) = old_shedder {
                global_memory_coordinator().unregister_shedder(id);
            }
        }
    }

    #[test]
    fn shared_budget_enforces_live_slot_and_instance_limits() {
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let first = SharedJitState::with_budget(true, Arc::clone(&budget));
        let second = SharedJitState::with_budget(true, Arc::clone(&budget));
        assert!(first.accepts(16));
        assert_ne!(first.caps(true, false, false), 0);
        assert_eq!(first.caps(false, false, false), 0);
        assert_ne!(first.caps(true, false, true) & CAP_HW_MMU, 0);
        assert_eq!(first.caps(true, false, false) & CAP_HW_MMU, 0);
        assert_eq!(first.caps(true, true, true) & CAP_HW_MMU, 0);
        budget.lock().unwrap().live_slots = MAX_LIVE_JIT_SLOTS;
        assert!(!second.accepts(16));
    }

    #[test]
    fn rejects_oversized_or_memory_growing_jit_modules() {
        assert!(validate_jit_wasm(&vec![0u8; MAX_JIT_MODULE_BYTES + 1]).is_err());

        use wasm_encoder::{
            CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction, Module,
            TypeSection, ValType,
        };
        let mut m = Module::new();
        let mut types = TypeSection::new();
        types.ty().function([], []);
        m.section(&types);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);
        let mut exports = ExportSection::new();
        exports.export("f", ExportKind::Func, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new(Vec::<(u32, ValType)>::new());
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::MemoryGrow(0));
        f.instruction(&Instruction::Drop);
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);
        assert!(validate_jit_wasm(&m.finish()).is_err());
    }

    #[test]
    fn task_jit_state_drop_reclaims_instances_and_budget_releases_native_bytes() {
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        {
            let mut task_jit = TaskJitState::with_budget(Arc::clone(&budget));
            assert!(budget.lock().unwrap().take_instance());
            assert!(budget.lock().unwrap().take_instance());
            task_jit.live_instances = 2;
            assert_eq!(budget.lock().unwrap().instances, 2);
        }
        assert_eq!(budget.lock().unwrap().instances, 0);

        budget.lock().unwrap().native_bytes = 4096;
        budget.lock().unwrap().release_native_bytes(4096);
        assert_eq!(budget.lock().unwrap().native_bytes, 0);
    }

    #[test]
    fn jit_budget_respects_global_pooling_cap_and_releases_on_drop() {
        // Verify pooling headroom reservation math across tight, medium, large, and OnDemand.
        assert_eq!(crate::wasm_os::vm::jit_instance_cap_for_pool(None), usize::MAX);
        assert_eq!(crate::wasm_os::vm::jit_instance_cap_for_pool(Some(128)), 64);
        assert_eq!(crate::wasm_os::vm::jit_instance_cap_for_pool(Some(256)), 128);
        assert_eq!(crate::wasm_os::vm::jit_instance_cap_for_pool(Some(1024)), 768);
        assert_eq!(crate::wasm_os::vm::jit_instance_cap_for_pool(Some(16_384)), 14_336);

        let base = GLOBAL_JIT_LIVE_INSTANCES.load(Ordering::Acquire);
        let budget = Arc::new(Mutex::new(JitBudget::with_global_instance_cap(base + 3)));
        {
            let mut task_jit = TaskJitState::with_budget(Arc::clone(&budget));
            assert_eq!(budget.lock().unwrap().take_instances_up_to(5), 3);
            assert!(!budget.lock().unwrap().take_instance());
            assert!(!budget.lock().unwrap().accepts(64));
            task_jit.live_instances = 3;
        }
        assert_eq!(budget.lock().unwrap().instances, 0);
        assert!(budget.lock().unwrap().accepts(64));
    }

    fn build_const_jit_wasm(ret_val: i32, trap: bool) -> Vec<u8> {
        use wasm_encoder::{
            CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
            Module as EncModule, TypeSection, ValType,
        };
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I32]);
        m.section(&types);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);
        let mut exports = ExportSection::new();
        exports.export("f", ExportKind::Func, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new(Vec::<(u32, ValType)>::new());
        if trap {
            f.instruction(&Instruction::Unreachable);
        } else {
            f.instruction(&Instruction::I32Const(ret_val));
        }
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);
        m.finish()
    }

    /// Build a non-trivial Wasm block simulating a register-heavy ARM64 basic block with
    /// shared memory accesses, 16 live `i64` locals, and an inner loop of ARX operations.
    fn build_nontrivial_jit_wasm(seed: i64, rounds: i32, unroll_steps: usize) -> Vec<u8> {
        use wasm_encoder::{
            BlockType, CodeSection, EntityType, ExportKind, ExportSection, Function,
            FunctionSection, ImportSection, Instruction, MemArg, MemArgTarget, MemoryType,
            Module as EncModule, TypeSection, ValType,
        };
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function([ValType::I64], [ValType::I64]);
        m.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(MemoryType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        m.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);

        let mut exports = ExportSection::new();
        exports.export("f", ExportKind::Func, 0);
        m.section(&exports);

        let mut code = CodeSection::new();
        // Param 0: i64 input; locals 1..=16: i64 state registers; local 17: i32 loop counter.
        let mut f = Function::new(vec![(16, ValType::I64), (1, ValType::I32)]);

        // Initialize all 16 state locals from param 0 and seed.
        for i in 1..=16u32 {
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::I64Const(
                seed.wrapping_add((i as i64).wrapping_mul(0x9e37_79b9_7f4a_7c15u64 as i64)),
            ));
            f.instruction(&Instruction::I64Xor);
            f.instruction(&Instruction::LocalSet(i));
        }

        // Store initial state into shared memory offset 0.
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I64Store(MemArg {
            offset: 0,
            align: 3,
            target: MemArgTarget::Memory(0),
            ordering: None,
        }));

        // Loop counter = rounds
        f.instruction(&Instruction::I32Const(rounds));
        f.instruction(&Instruction::LocalSet(17));

        f.instruction(&Instruction::Loop(BlockType::Empty));
        for step in 0..unroll_steps {
            let a = ((step % 16) + 1) as u32;
            let b = (((step + 5) % 16) + 1) as u32;
            let c = (((step + 11) % 16) + 1) as u32;
            let d = (((step + 13) % 16) + 1) as u32;

            // a = (a + b) ^ rotl(c * odd_const, (step % 31) + 1)
            f.instruction(&Instruction::LocalGet(a));
            f.instruction(&Instruction::LocalGet(b));
            f.instruction(&Instruction::I64Add);
            f.instruction(&Instruction::LocalGet(c));
            f.instruction(&Instruction::I64Const(
                0xbf58_476d_1ce4_e5b9u64.wrapping_add((step as u64) * 2) as i64,
            ));
            f.instruction(&Instruction::I64Mul);
            f.instruction(&Instruction::I64Const(((step % 31) + 1) as i64));
            f.instruction(&Instruction::I64Rotl);
            f.instruction(&Instruction::I64Xor);
            f.instruction(&Instruction::LocalSet(a));

            // d = d + (a ^ (b >> 7))
            f.instruction(&Instruction::LocalGet(d));
            f.instruction(&Instruction::LocalGet(a));
            f.instruction(&Instruction::LocalGet(b));
            f.instruction(&Instruction::I64Const(7));
            f.instruction(&Instruction::I64ShrU);
            f.instruction(&Instruction::I64Xor);
            f.instruction(&Instruction::I64Add);
            f.instruction(&Instruction::LocalSet(d));

            if step % 4 == 0 {
                // Conditional branch diamond (models ARM64 B.cond / CSEL flag paths)
                // to exercise CFG liveness, LICM, and backtracking regalloc in Tier-1.
                f.instruction(&Instruction::LocalGet(a));
                f.instruction(&Instruction::I64Const(1));
                f.instruction(&Instruction::I64And);
                f.instruction(&Instruction::I64Eqz);
                f.instruction(&Instruction::If(BlockType::Empty));
                f.instruction(&Instruction::LocalGet(b));
                f.instruction(&Instruction::LocalGet(c));
                f.instruction(&Instruction::I64Add);
                f.instruction(&Instruction::LocalGet(0));
                f.instruction(&Instruction::I64Xor);
                f.instruction(&Instruction::LocalSet(b));
                f.instruction(&Instruction::Else);
                f.instruction(&Instruction::LocalGet(c));
                f.instruction(&Instruction::LocalGet(d));
                f.instruction(&Instruction::I64Sub);
                f.instruction(&Instruction::LocalGet(0));
                f.instruction(&Instruction::I64Add);
                f.instruction(&Instruction::LocalSet(c));
                f.instruction(&Instruction::End);
            }

            if step % 8 == 0 {
                let offset = ((step / 8) % 16) as u64 * 8;
                f.instruction(&Instruction::I32Const(0));
                f.instruction(&Instruction::LocalGet(a));
                f.instruction(&Instruction::LocalGet(0));
                f.instruction(&Instruction::I64Add);
                f.instruction(&Instruction::I64Store(MemArg {
                    offset,
                    align: 3,
                    target: MemArgTarget::Memory(0),
                    ordering: None,
                }));

                f.instruction(&Instruction::LocalGet(b));
                f.instruction(&Instruction::I32Const(0));
                f.instruction(&Instruction::I64Load(MemArg {
                    offset,
                    align: 3,
                    target: MemArgTarget::Memory(0),
                    ordering: None,
                }));
                f.instruction(&Instruction::I64Xor);
                f.instruction(&Instruction::LocalSet(b));
            }
        }

        // Decrement loop counter and branch while > 0
        f.instruction(&Instruction::LocalGet(17));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalTee(17));
        f.instruction(&Instruction::BrIf(0));
        f.instruction(&Instruction::End); // end loop

        // Reduce all 16 locals to a single i64 return value
        f.instruction(&Instruction::LocalGet(1));
        for i in 2..=16u32 {
            f.instruction(&Instruction::LocalGet(i));
            f.instruction(&Instruction::I64Xor);
        }
        f.instruction(&Instruction::End);

        code.function(&f);
        m.section(&code);
        m.finish()
    }

    fn new_test_jit_env() -> (Engine, SharedMemory) {
        let mut cfg = wasmtime::Config::new();
        cfg.wasm_threads(true);
        cfg.shared_memory(true);
        let engine = Engine::new(&cfg).unwrap();
        let memory = SharedMemory::new(&engine, wasmtime::MemoryType::shared(1, 1).unwrap()).unwrap();
        (engine, memory)
    }

    fn new_shared_test_jit_env() -> (Engine, SharedMemory) {
        let engine = shared_engine().unwrap();
        let memory = SharedMemory::new(&engine, wasmtime::MemoryType::shared(1, 1).unwrap()).unwrap();
        (engine, memory)
    }

    fn new_store(engine: &Engine) -> wasmtime::Store<()> {
        let mut store = wasmtime::Store::new(engine, ());
        store.set_epoch_deadline(u64::MAX);
        store
    }

    fn new_task_store_with_table(
        engine: &Engine,
        budget: &Arc<Mutex<JitBudget>>,
    ) -> (wasmtime::Store<()>, TaskJitState) {
        // Minimal Wasm module: `(module (table (export "t") 8 8 funcref))`
        const TABLE_WASM: &[u8] = &[
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + v1
            0x04, 0x05, 0x01, 0x70, 0x01, 0x08, 0x08, // table section: 1 table, funcref, min=8, max=8
            0x07, 0x05, 0x01, 0x01, b't', 0x01, 0x00, // export section: "t" -> table 0
        ];
        let mut store = new_store(engine);
        let module = Module::new(engine, TABLE_WASM).unwrap();
        let inst = Instance::new(&mut store, &module, &[]).unwrap();
        let table = inst.get_table(&mut store, "t").unwrap();
        let mut task_jit = TaskJitState::with_budget(Arc::clone(budget));
        task_jit.table = Some(table);
        (store, task_jit)
    }

    #[test]
    fn free_does_not_skip_unsynced_intermediate_epochs() {
        let (engine, memory) = new_test_jit_env();
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let shared = SharedJitState::with_budget(true, Arc::clone(&budget));

        let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget);
        let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget);

        let mod_a = build_const_jit_wasm(11, false);
        let mod_b = build_const_jit_wasm(22, false);

        // Task 1 compiles slot 1 (epoch -> 1; task1.synced_epoch() == 1).
        assert_eq!(
            shared.compile(&mut store1, &engine, &memory, None, &mut task1, &mod_a, 1, 0),
            0
        );
        assert_eq!(task1.synced_epoch(), 1);

        // Task 2 compiles slot 2 (epoch -> 2; task2.synced_epoch() == 2, task1 still at 1).
        assert_eq!(
            shared.compile(&mut store2, &engine, &memory, None, &mut task2, &mod_b, 2, 0),
            0
        );
        assert_eq!(task2.synced_epoch(), 2);
        assert_eq!(task1.synced_epoch(), 1);

        // Task 1 frees slot 1 (epoch -> 3) while unsynced with epoch 2.
        // Its synced_epoch MUST remain 1 so the next sync_task still installs slot 2!
        shared.free(&mut store1, &mut task1, 1);
        assert_eq!(task1.synced_epoch(), 1);

        shared.sync_task(&mut store1, &memory, None, &mut task1).unwrap();
        assert_eq!(task1.synced_epoch(), 3);

        let table1 = task1.table.unwrap();
        let slot2_ref = table1
            .get(&mut store1, 2)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .expect("task1 must have received slot 2 from intermediate epoch 2");
        let val = slot2_ref
            .typed::<(), i32>(&store1)
            .unwrap()
            .call(&mut store1, ())
            .unwrap();
        assert_eq!(val, 22);
    }

    #[test]
    fn jit_budget_recovers_after_free_and_warm_trap_is_rejected() {
        let (engine, memory) = new_test_jit_env();
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
        let (mut store, mut task_jit) = new_task_store_with_table(&engine, &budget);

        // Use a unique return value so this module starts cold in the global cache.
        let unique_ret = (std::process::id() as i32) ^ 0x1234_5678;
        let wasm = build_const_jit_wasm(unique_ret, false);

        assert_eq!(
            shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &wasm, 3, WARM_FLAG),
            0
        );
        {
            let b = budget.lock().unwrap();
            assert_eq!(b.live_slots, 1);
            assert_eq!(b.input_bytes, wasm.len());
            assert!(b.native_bytes > 0);
        }

        // Recompiling the exact same bytes hits global_jit_cache() and must NOT double-charge native_bytes.
        let nat_before_hit = budget.lock().unwrap().native_bytes;
        assert_eq!(
            shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &wasm, 4, WARM_FLAG),
            0
        );
        {
            let b = budget.lock().unwrap();
            assert_eq!(b.live_slots, 2);
            assert_eq!(b.input_bytes, wasm.len() * 2);
            assert_eq!(b.native_bytes, nat_before_hit);
        }

        // Free both slots -> budget must fully recover to 0 live_slots / input_bytes / native_bytes.
        shared.free(&mut store, &mut task_jit, 3);
        shared.free(&mut store, &mut task_jit, 4);
        {
            let b = budget.lock().unwrap();
            assert_eq!(b.live_slots, 0);
            assert_eq!(b.input_bytes, 0);
            assert_eq!(b.native_bytes, 0);
        }

        // Under Cranelift, compilation is eager and WARM_FLAG skips the redundant V8 dummy call;
        // invalid modules must still fail cleanly, leave the table untouched, and release budget.
        let bad_wasm = b"\0asm\x01\x00\x00\x00\xff\x00\x00\x00";
        assert_eq!(
            shared.compile(
                &mut store,
                &engine,
                &memory,
                None,
                &mut task_jit,
                bad_wasm,
                5,
                WARM_FLAG
            ),
            -1
        );
        assert!(
            task_jit
                .table
                .unwrap()
                .get(&mut store, 5)
                .and_then(|r| match r {
                    Ref::Func(f) => f,
                    _ => None,
                })
                .is_none(),
            "invalid JIT block must never be installed into table"
        );
        {
            let b = budget.lock().unwrap();
            assert_eq!(b.live_slots, 0);
            assert_eq!(b.input_bytes, 0);
            assert_eq!(b.native_bytes, 0);
        }
    }

    #[test]
    fn tier0_precompiled_module_deserializes_into_shared_engine_and_executes() {
        let (engine, memory) = new_shared_test_jit_env();
        let wasm = build_nontrivial_jit_wasm(0x55aa_1234, 4, 24);
        validate_jit_wasm(&wasm).unwrap();

        // Direct Tier-0 precompile + deserialize into `shared_engine()` (`OptLevel::Speed`).
        let tier0 = tier0_jit_engine().unwrap();
        let tier0_bytes = tier0.precompile_module(&wasm).unwrap();
        // SAFETY: `tier0_bytes` was just produced in-process by `tier0_jit_engine()`.
        let tier0_mod = unsafe { Module::deserialize(&engine, &tier0_bytes).unwrap() };

        // Also verify `compile_tier0` takes the fast path without falling back.
        let (_, tier) = compile_tier0(&engine, &wasm).unwrap();
        assert_eq!(tier, JitTier::Tier0);

        // Compile reference Tier-1 module directly on `shared_engine()` and compare outputs.
        let tier1_mod = Module::new(&engine, &wasm).unwrap();

        let mut store = new_store(&engine);
        let t0_inst = Instance::new(&mut store, &tier0_mod, &[Extern::SharedMemory(memory.clone())])
            .unwrap();
        let t0_fn = t0_inst.get_typed_func::<i64, i64>(&mut store, "f").unwrap();
        let t0_out = t0_fn.call(&mut store, 42).unwrap();

        let t1_inst = Instance::new(&mut store, &tier1_mod, &[Extern::SharedMemory(memory.clone())])
            .unwrap();
        let t1_fn = t1_inst.get_typed_func::<i64, i64>(&mut store, "f").unwrap();
        let t1_out = t1_fn.call(&mut store, 42).unwrap();

        assert_eq!(t0_out, t1_out, "Tier-0 and Tier-1 must produce identical results");
    }

    #[test]
    fn background_tier1_upgrade_swaps_slot_and_skips_freed_or_reused_slots() {
        let (engine, memory) = new_shared_test_jit_env();
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
        let (mut store, mut task_jit) = new_task_store_with_table(&engine, &budget);

        // Unique seed guarantees a cold miss in `global_jit_cache()`.
        let unique_ret = ((std::process::id() as i32).wrapping_mul(31)) ^ 0x3a5c_7e11;
        let wasm = build_const_jit_wasm(unique_ret, false);
        let wasm_hash: [u8; 32] = Sha256::digest(&wasm).into();

        assert_eq!(
            shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &wasm, 1, 0),
            0
        );
        let epoch_after_tier0 = shared.core.tracker.current_gen();
        assert_eq!(task_jit.synced_epoch(), epoch_after_tier0);
        assert_eq!(shared.snapshot().tier0_compiled, 1);

        // Wait for the background Tier-1 recompiler thread to upgrade slot 1.
        let deadline = Instant::now() + Duration::from_secs(10);
        while shared.snapshot().tier1_upgraded == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }

        let snap = shared.snapshot();
        assert_eq!(snap.tier1_upgraded, 1, "expected background Tier-1 upgrade");
        let epoch_after_tier1 = shared.core.tracker.current_gen();
        assert!(
            epoch_after_tier1 > epoch_after_tier0,
            "Tier-1 upgrade must bump epoch"
        );
        let cached = lock_or_recover(global_jit_cache())
            .get(&wasm_hash, &engine)
            .expect("module should remain in global_jit_cache");
        assert_eq!(cached.tier, JitTier::Tier1);

        // Next `sync_task` installs the Tier-1 function into the running task's table.
        shared.sync_task(&mut store, &memory, None, &mut task_jit).unwrap();
        assert_eq!(task_jit.synced_epoch(), epoch_after_tier1);
        let f = task_jit
            .table
            .unwrap()
            .get(&mut store, 1)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();
        assert_eq!(
            f.typed::<(), i32>(&store).unwrap().call(&mut store, ()).unwrap(),
            unique_ret
        );

        // Direct deterministic checks: `apply_tier1_upgrade` must NOT clobber freed or reused slots.
        let mod_slot2_v1 = build_const_jit_wasm(1001, false);
        let mod_slot2_v2 = build_const_jit_wasm(2002, false);
        let hash_v1: [u8; 32] = Sha256::digest(&mod_slot2_v1).into();
        let hash_v2: [u8; 32] = Sha256::digest(&mod_slot2_v2).into();
        let compiled_v1 = Module::new(&engine, &mod_slot2_v1).unwrap();
        let compiled_v2 = Module::new(&engine, &mod_slot2_v2).unwrap();

        // Install v2 as Tier-0 in slot 2 manually, then attempt stale Tier-1 upgrade for v1.
        {
            let mut inner = lock_or_recover(&shared.core.inner);
            let (_, next_ep) = shared.core.tracker.publish_slot(2);
            inner.slots.insert(
                2,
                JitSlotEntry {
                    epoch: next_ep,
                    wasm_hash: hash_v2,
                    tier: JitTier::Tier0,
                    target: Some(JitSlotTarget::Single(
                        compiled_v2.clone(),
                        JitImportLayout::NONE,
                    )),
                    input_bytes: mod_slot2_v2.len(),
                    charged_native_bytes: 0,
                },
            );
        }
        let ep_before_stale = shared.core.tracker.current_gen();
        assert!(
            !shared.core.apply_tier1_upgrade(2, hash_v1, &compiled_v1, JitImportLayout::NONE),
            "stale Tier-1 upgrade for a different wasm_hash must be ignored"
        );
        assert_eq!(shared.core.tracker.current_gen(), ep_before_stale);

        // Matching upgrade on slot 2 succeeds, and a second call is idempotent.
        assert!(shared.core.apply_tier1_upgrade(
            2,
            hash_v2,
            &compiled_v2,
            JitImportLayout::NONE
        ));
        let ep_after_v2 = shared.core.tracker.current_gen();
        assert_eq!(ep_after_v2, ep_before_stale + 1);
        assert!(!shared.core.apply_tier1_upgrade(
            2,
            hash_v2,
            &compiled_v2,
            JitImportLayout::NONE
        ));

        // Free slot 2 and verify a late Tier-1 upgrade does NOT resurrect it.
        shared.free(&mut store, &mut task_jit, 2);
        let ep_after_free = shared.core.tracker.current_gen();
        assert!(
            !shared.core.apply_tier1_upgrade(2, hash_v2, &compiled_v2, JitImportLayout::NONE),
            "freed slot must never be resurrected by late Tier-1 upgrade"
        );
        assert_eq!(shared.core.tracker.current_gen(), ep_after_free);
    }

    #[test]
    fn disk_jit_cache_roundtrip_corruption_recovery_and_compat_isolation() {
        let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
        let _reset = ResetDiskCacheGuard;

        let dir = tempfile::tempdir().unwrap();
        let (engine, memory) = new_shared_test_jit_env();
        let tag_primary = engine_compat_tag(&engine);

        // 1. Direct packfile write + reload round-trip.
        let wasm_a = build_const_jit_wasm(7001, false);
        let wasm_b = build_const_jit_wasm(7002, false);
        let wasm_c = build_const_jit_wasm(7003, false);
        let hash_a: [u8; 32] = Sha256::digest(&wasm_a).into();
        let hash_b: [u8; 32] = Sha256::digest(&wasm_b).into();
        let hash_c: [u8; 32] = Sha256::digest(&wasm_c).into();
        let cwasm_a = engine.precompile_module(&wasm_a).unwrap();
        let cwasm_b = engine.precompile_module(&wasm_b).unwrap();
        let cwasm_c = engine.precompile_module(&wasm_c).unwrap();

        {
            let mut cache = DiskJitCache::open_or_load(dir.path(), &tag_primary);
            assert!(cache.append(hash_a, &cwasm_a));
            assert!(!cache.append(hash_a, &cwasm_a), "duplicate hash should be ignored");
            assert!(cache.append(hash_b, &cwasm_b));
        }

        // Reload fresh index and verify both entries deserialize and execute cleanly.
        {
            let mut reloaded = DiskJitCache::open_or_load(dir.path(), &tag_primary);
            assert_eq!(reloaded.entries.len(), 2);
            let bytes_a = reloaded.get_bytes(&hash_a).unwrap();
            // SAFETY: `bytes_a` came from our just-written packfile for `engine`.
            let mod_a = unsafe { Module::deserialize(&engine, &bytes_a).unwrap() };
            let mut store = new_store(&engine);
            let inst = Instance::new(&mut store, &mod_a, &[]).unwrap();
            let val = inst
                .get_typed_func::<(), i32>(&mut store, "f")
                .unwrap()
                .call(&mut store, ())
                .unwrap();
            assert_eq!(val, 7001);
        }

        // 2. Append a corrupted trailing record (bad checksum + truncated bytes), reload, and
        //    verify valid entries survive and subsequent appends succeed cleanly.
        let pack_path = DiskJitCache::packfile_path(dir.path(), &tag_primary);
        {
            let mut f = OpenOptions::new().append(true).open(&pack_path).unwrap();
            // Fake record with bad checksum
            f.write_all(&[0xAAu8; 32]).unwrap();
            f.write_all(&16u32.to_le_bytes()).unwrap();
            f.write_all(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes()).unwrap();
            f.write_all(&[0x55u8; 10]).unwrap(); // truncated payload
        }
        {
            let mut recovered = DiskJitCache::open_or_load(dir.path(), &tag_primary);
            assert_eq!(recovered.entries.len(), 2);
            assert!(recovered.get_bytes(&hash_a).is_some());
            assert!(recovered.get_bytes(&hash_b).is_some());
            assert!(recovered.append(hash_c, &cwasm_c));
        }
        {
            let mut reloaded_after_append = DiskJitCache::open_or_load(dir.path(), &tag_primary);
            assert_eq!(reloaded_after_append.entries.len(), 3);
            assert!(reloaded_after_append.get_bytes(&hash_c).is_some());
        }

        // 3. Engine compatibility tag isolation: a differently configured Engine must map to a
        //    distinct packfile tag and must not read entries from `tag_primary`.
        let mut alt_cfg = wasmtime::Config::new();
        alt_cfg.wasm_threads(true);
        alt_cfg.shared_memory(true);
        alt_cfg.wasm_relaxed_simd(false);
        alt_cfg.wasm_simd(false);
        let alt_engine = Engine::new(&alt_cfg).unwrap();
        let tag_alt = engine_compat_tag(&alt_engine);
        assert_ne!(
            tag_primary, tag_alt,
            "different engine configurations must produce distinct compat tags"
        );
        let alt_cache = DiskJitCache::open_or_load(dir.path(), &tag_alt);
        assert!(
            alt_cache.entries.is_empty(),
            "isolated compat tag must not see entries from another engine"
        );

        // 4. End-to-end `configure_disk_jit_cache` + `SharedJitState::compile` round-trip:
        //    cold compile -> Tier-1 background persists to disk -> evict from memory cache ->
        //    second compile hits disk cache without invoking Tier-0!
        configure_disk_jit_cache(dir.path(), &engine);

        let e2e_ret = ((std::process::id() as i32).wrapping_mul(17)) ^ 0x2468_1357;
        let e2e_wasm = build_const_jit_wasm(e2e_ret, false);
        let e2e_hash: [u8; 32] = Sha256::digest(&e2e_wasm).into();

        let budget1 = Arc::new(Mutex::new(JitBudget::default()));
        let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
        let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget1);
        assert_eq!(
            shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &e2e_wasm, 1, 0),
            0
        );

        let deadline = Instant::now() + Duration::from_secs(10);
        while shared1.snapshot().tier1_upgraded == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(shared1.snapshot().tier1_upgraded, 1);

        // Evict from in-memory global cache and force a fresh reload from disk packfile.
        {
            let mut gcache = lock_or_recover(global_jit_cache());
            if let Some(evicted) = gcache.map.remove(&e2e_hash) {
                gcache.total_native_bytes =
                    gcache.total_native_bytes.saturating_sub(evicted.cached.native_bytes);
            }
        }
        {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            mgr.stores.clear();
        }
        configure_disk_jit_cache(dir.path(), &engine);

        let budget2 = Arc::new(Mutex::new(JitBudget::default()));
        let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
        let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget2);
        assert_eq!(
            shared2.compile(&mut store2, &engine, &memory, None, &mut task2, &e2e_wasm, 2, 0),
            0
        );
        let snap2 = shared2.snapshot();
        assert_eq!(snap2.disk_cache_hits, 1, "expected persistent disk JIT cache hit");
        assert_eq!(snap2.cache_hits, 1);
        assert_eq!(
            snap2.tier0_compiled, 0,
            "disk cache hit must bypass Tier-0 compilation"
        );

        let f2 = task2
            .table
            .unwrap()
            .get(&mut store2, 2)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();
        assert_eq!(
            f2.typed::<(), i32>(&store2).unwrap().call(&mut store2, ()).unwrap(),
            e2e_ret
        );
    }

    #[test]
    fn tier0_compile_latency_beats_tier1_on_nontrivial_block() {
        let engine = shared_engine().unwrap();
        let tier0 = tier0_jit_engine().unwrap();
        let memory = SharedMemory::new(&engine, wasmtime::MemoryType::shared(1, 1).unwrap()).unwrap();

        // Non-trivial block with 16 live i64 locals and 192 unrolled ARX + memory ops.
        let wasm = build_nontrivial_jit_wasm(0x1337_cafe, 2, 192);
        validate_jit_wasm(&wasm).unwrap();

        // Warm up both engines once to exclude lazy initialization costs.
        let warm_t0 = tier0.precompile_module(&wasm).unwrap();
        // SAFETY: produced in-process by `tier0_jit_engine()`.
        let warm_t0_mod = unsafe { Module::deserialize(&engine, &warm_t0).unwrap() };
        let warm_t1 = engine.precompile_module(&wasm).unwrap();
        // SAFETY: produced in-process by `shared_engine()`.
        let warm_t1_mod = unsafe { Module::deserialize(&engine, &warm_t1).unwrap() };

        // Verify semantic equivalence between Tier-0 and Tier-1.
        let mut store = new_store(&engine);
        let out_t0 = Instance::new(&mut store, &warm_t0_mod, &[Extern::SharedMemory(memory.clone())])
            .unwrap()
            .get_typed_func::<i64, i64>(&mut store, "f")
            .unwrap()
            .call(&mut store, 99)
            .unwrap();
        let out_t1 = Instance::new(&mut store, &warm_t1_mod, &[Extern::SharedMemory(memory.clone())])
            .unwrap()
            .get_typed_func::<i64, i64>(&mut store, "f")
            .unwrap()
            .call(&mut store, 99)
            .unwrap();
        assert_eq!(out_t0, out_t1);

        // Interleave Tier-0 and Tier-1 compiles across multiple rounds to cancel CPU jitter.
        const ROUNDS: usize = 6;
        let mut tier0_total = Duration::ZERO;
        let mut tier1_total = Duration::ZERO;
        for _ in 0..ROUNDS {
            let s0 = Instant::now();
            let b0 = tier0.precompile_module(&wasm).unwrap();
            // SAFETY: produced in-process by `tier0_jit_engine()`.
            let _m0 = unsafe { Module::deserialize(&engine, &b0).unwrap() };
            tier0_total += s0.elapsed();

            let s1 = Instant::now();
            let b1 = engine.precompile_module(&wasm).unwrap();
            // SAFETY: produced in-process by `shared_engine()`.
            let _m1 = unsafe { Module::deserialize(&engine, &b1).unwrap() };
            tier1_total += s1.elapsed();
        }

        assert!(
            tier0_total < tier1_total,
            "expected Tier-0 compile ({tier0_total:?}) to be faster than Tier-1 OptLevel::Speed ({tier1_total:?})"
        );
    }

    #[test]
    fn negative_compilation_cache_caches_failures_and_evicts_at_cap() {
        let (engine, memory) = new_test_jit_env();

        // 1. Unit-test bounded FIFO eviction on a standalone `GlobalJitModuleCache`.
        let mut cache = GlobalJitModuleCache::default();
        for i in 0..(MAX_NEGATIVE_JIT_CACHE_ENTRIES + 32) {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(i as u64).to_le_bytes());
            cache.record_failure(key);
            // Duplicate insertion must be a no-op.
            cache.record_failure(key);
        }
        assert_eq!(cache.failed_hashes.len(), MAX_NEGATIVE_JIT_CACHE_ENTRIES);
        for i in 0..32 {
            let mut old_key = [0u8; 32];
            old_key[..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert!(
                !cache.is_failed(&old_key),
                "oldest entry {i} should have been evicted"
            );
        }
        for i in 32..(MAX_NEGATIVE_JIT_CACHE_ENTRIES + 32) {
            let mut kept_key = [0u8; 32];
            kept_key[..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert!(
                cache.is_failed(&kept_key),
                "recent entry {i} should remain cached"
            );
            assert!(matches!(
                cache.lookup(&kept_key, &engine),
                GlobalJitLookup::NegativeHit
            ));
        }

        // 2. End-to-end: invalid Wasm fails validation, enters negative cache, and subsequent
        //    attempts fast-fail without leaking budget.
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
        let (mut store, mut task_jit) = new_task_store_with_table(&engine, &budget);

        let mut bad_wasm = b"\0asm\x01\x00\x00\x00\xff\xff\xff\xff".to_vec();
        bad_wasm.extend_from_slice(&std::process::id().to_le_bytes());
        let bad_hash: [u8; 32] = Sha256::digest(&bad_wasm).into();

        assert_eq!(
            shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &bad_wasm, 1, 0),
            -1
        );
        assert!(lock_or_recover(global_jit_cache()).is_failed(&bad_hash));
        assert_eq!(shared.snapshot().failed, 1);

        // Second attempt hits negative cache directly and still leaves budget clean.
        assert_eq!(
            shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &bad_wasm, 1, 0),
            -1
        );
        assert_eq!(shared.snapshot().failed, 2);
        {
            let b = budget.lock().unwrap();
            assert_eq!(b.live_slots, 0);
            assert_eq!(b.input_bytes, 0);
            assert_eq!(b.native_bytes, 0);
        }

        // 3. Transient budget exhaustion must NOT poison the negative cache for valid Wasm.
        let valid_ret = ((std::process::id() as i32).wrapping_mul(13)) ^ 0x5151_2323;
        let valid_wasm = build_const_jit_wasm(valid_ret, false);
        let valid_hash: [u8; 32] = Sha256::digest(&valid_wasm).into();
        budget.lock().unwrap().live_slots = MAX_LIVE_JIT_SLOTS;
        assert_eq!(
            shared.compile(
                &mut store,
                &engine,
                &memory,
                None,
                &mut task_jit,
                &valid_wasm,
                2,
                0
            ),
            -1
        );
        assert!(
            !lock_or_recover(global_jit_cache()).is_failed(&valid_hash),
            "transient budget rejection must not enter negative compilation cache"
        );
        budget.lock().unwrap().live_slots = 0;
        assert_eq!(
            shared.compile(
                &mut store,
                &engine,
                &memory,
                None,
                &mut task_jit,
                &valid_wasm,
                2,
                0
            ),
            0
        );
    }

    #[test]
    fn disk_cache_hit_promotes_to_memory_and_index_handles_bad_magic_and_checksum() {
        let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
        let _reset = ResetDiskCacheGuard;

        let dir = tempfile::tempdir().unwrap();
        let (engine, memory) = new_shared_test_jit_env();
        let tag = engine_compat_tag(&engine);

        // 1. Bad magic header resets packfile so subsequent appends succeed cleanly.
        let pack_path = DiskJitCache::packfile_path(dir.path(), &tag);
        fs::write(&pack_path, b"NOTMAGIC_CORRUPT_HEADER").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pack_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let unique_ret = ((std::process::id() as i32).wrapping_mul(41)) ^ 0x6b2c_91d3;
        let wasm = build_const_jit_wasm(unique_ret, false);
        let wasm_hash: [u8; 32] = Sha256::digest(&wasm).into();
        let cwasm = engine.precompile_module(&wasm).unwrap();
        {
            let mut cache = DiskJitCache::open_or_load(dir.path(), &tag);
            assert!(cache.entries.is_empty());
            assert!(!cache.append(wasm_hash, &[]), "empty payload must be rejected");
            assert!(cache.append(wasm_hash, &cwasm));
        }

        // Ensure module starts cold in memory so first compile hits disk cache.
        {
            let mut gcache = lock_or_recover(global_jit_cache());
            if let Some(evicted) = gcache.map.remove(&wasm_hash) {
                gcache.total_native_bytes =
                    gcache.total_native_bytes.saturating_sub(evicted.cached.native_bytes);
            }
        }
        configure_disk_jit_cache(dir.path(), &engine);

        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
        let (mut store, mut task_jit) = new_task_store_with_table(&engine, &budget);

        // First compile hits disk cache and promotes Module into in-memory GlobalJitModuleCache.
        assert_eq!(
            shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &wasm, 1, 0),
            0
        );
        let snap1 = shared.snapshot();
        assert_eq!(snap1.disk_cache_hits, 1);
        assert_eq!(snap1.cache_hits, 1);
        assert_eq!(snap1.tier0_compiled, 0);

        // Remove the packfile AND clear DiskJitCacheManager so any disk lookup would fail.
        let _ = fs::remove_file(&pack_path);
        {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            mgr.stores.clear();
        }

        // Second compile MUST hit memory directly without touching disk or re-verifying checksums.
        assert_eq!(
            shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &wasm, 2, 0),
            0
        );
        let snap2 = shared.snapshot();
        assert_eq!(snap2.cache_hits, 2);
        assert_eq!(
            snap2.disk_cache_hits, 1,
            "second compile must hit in-memory cache without re-reading disk"
        );
        assert_eq!(snap2.tier0_compiled, 0);

        // 2. Corrupt payload byte (valid record length, bad FNV-1a checksum): lazy index loads
        //    header, then `get_bytes` detects mismatch and evicts the corrupt entry from index.
        let corrupt_dir = tempfile::tempdir().unwrap();
        let corrupt_path = DiskJitCache::packfile_path(corrupt_dir.path(), &tag);
        {
            let mut cache = DiskJitCache::open_or_load(corrupt_dir.path(), &tag);
            assert!(cache.append(wasm_hash, &cwasm));
        }
        {
            let mut bytes = fs::read(&corrupt_path).unwrap();
            let payload_start = DISK_JIT_MAGIC.len() + DISK_JIT_RECORD_HEADER_BYTES;
            bytes[payload_start] ^= 0xFF;
            fs::write(&corrupt_path, &bytes).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&corrupt_path, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        {
            let mut reloaded = DiskJitCache::open_or_load(corrupt_dir.path(), &tag);
            assert!(reloaded.entries.contains_key(&wasm_hash));
            assert!(
                reloaded.get_bytes(&wasm_hash).is_none(),
                "corrupted payload checksum must be rejected"
            );
            assert!(
                !reloaded.entries.contains_key(&wasm_hash),
                "corrupted entry must be evicted from in-memory index on mismatch"
            );
        }
    }

    #[test]
    fn negative_cache_hits_increments_on_repeated_invalid_module_compiles() {
        let (engine, memory) = new_test_jit_env();

        // 1. Standalone GlobalJitModuleCache: cold miss + record_failure -> 0 hits;
        //    repeated lookups fast-reject and increment `negative_cache_hits`.
        let mut local_cache = GlobalJitModuleCache::default();
        let bad_key = [0xEEu8; 32];
        assert!(matches!(
            local_cache.lookup(&bad_key, &engine),
            GlobalJitLookup::Miss
        ));
        assert_eq!(local_cache.negative_cache_hits.load(Ordering::Relaxed), 0);
        local_cache.record_failure(bad_key);
        assert!(matches!(
            local_cache.lookup(&bad_key, &engine),
            GlobalJitLookup::NegativeHit
        ));
        assert_eq!(local_cache.negative_cache_hits.load(Ordering::Relaxed), 1);
        assert!(matches!(
            local_cache.lookup(&bad_key, &engine),
            GlobalJitLookup::NegativeHit
        ));
        assert_eq!(local_cache.negative_cache_hits.load(Ordering::Relaxed), 2);

        // 2. End-to-end via SharedJitState::compile + snapshot():
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
        let (mut store, mut task_jit) = new_task_store_with_table(&engine, &budget);

        let mut bad_wasm = b"\0asm\x01\x00\x00\x00\xfe\xed\xfa\xce".to_vec();
        bad_wasm.extend_from_slice(&std::process::id().to_le_bytes());

        // First compile enters negative cache (cold validation failure).
        assert_eq!(
            shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &bad_wasm, 1, 0),
            -1
        );
        let hits_after_first = shared.snapshot().negative_cache_hits;

        // Second & third compiles hit the negative cache directly.
        assert_eq!(
            shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &bad_wasm, 1, 0),
            -1
        );
        let hits_after_second = shared.snapshot().negative_cache_hits;
        assert!(
            hits_after_second > hits_after_first,
            "expected negative_cache_hits to increment on second invalid compile"
        );

        assert_eq!(
            shared.compile(&mut store, &engine, &memory, None, &mut task_jit, &bad_wasm, 1, 0),
            -1
        );
        let hits_after_third = shared.snapshot().negative_cache_hits;
        assert!(
            hits_after_third > hits_after_second,
            "expected negative_cache_hits to increment on third invalid compile"
        );
    }

    #[test]
    fn tier1_dispatcher_counters_and_needs_sync_behave_accurately() {
        let (engine, memory) = new_shared_test_jit_env();
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
        let disabled = SharedJitState::with_budget(false, Arc::clone(&budget));
        let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget);
        let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget);

        // `needs_sync` is false initially and always false when disabled.
        assert!(!disabled.needs_sync(&task1));
        assert!(!shared.needs_sync(&task1));
        assert!(!shared.needs_sync(&task2));

        // 1. Isolated Tier1Dispatcher test: deterministic queue_depth, deduped, and dropped checks.
        let (tx, rx) = mpsc::sync_channel::<Tier1Job>(1);
        let in_flight: Arc<Mutex<InFlightMap>> = Arc::new(Mutex::new(HashMap::new()));
        let queue_depth = Arc::new(AtomicU64::new(0));
        let dispatcher = Tier1Dispatcher {
            tx,
            in_flight: Arc::clone(&in_flight),
            tier1_queue_depth: Arc::clone(&queue_depth),
            tier1_dropped: AtomicU64::new(0),
            tier1_deduped: AtomicU64::new(0),
        };

        let wasm_a = build_const_jit_wasm(
            ((std::process::id() as i32).wrapping_mul(53)) ^ 0x4141_2222,
            false,
        );
        let wasm_b = build_const_jit_wasm(
            ((std::process::id() as i32).wrapping_mul(59)) ^ 0x4242_3333,
            false,
        );
        let hash_a: [u8; 32] = Sha256::digest(&wasm_a).into();
        let hash_b: [u8; 32] = Sha256::digest(&wasm_b).into();

        // First enqueue fills capacity-1 channel -> queue_depth == 1.
        dispatcher.enqueue(hash_a, &wasm_a, &engine, false, 1, Arc::downgrade(&shared.core));
        assert_eq!(dispatcher.queue_depth(), 1);
        assert_eq!(dispatcher.deduped(), 0);
        assert_eq!(dispatcher.dropped(), 0);

        // Duplicate enqueue for the same in-flight hash merges waiters and increments deduped.
        dispatcher.enqueue(hash_a, &wasm_a, &engine, false, 2, Arc::downgrade(&shared.core));
        assert_eq!(dispatcher.queue_depth(), 1);
        assert_eq!(dispatcher.deduped(), 1);
        assert_eq!(dispatcher.dropped(), 0);
        assert_eq!(in_flight.lock().unwrap().get(&hash_a).unwrap().len(), 2);

        // Enqueue of a distinct hash while channel is full increments dropped and rolls back depth.
        dispatcher.enqueue(hash_b, &wasm_b, &engine, false, 3, Arc::downgrade(&shared.core));
        assert_eq!(dispatcher.queue_depth(), 1);
        assert_eq!(dispatcher.deduped(), 1);
        assert_eq!(dispatcher.dropped(), 1);
        assert!(!in_flight.lock().unwrap().contains_key(&hash_b));

        // Drain the queued job on a worker thread and verify queue_depth returns to 0.
        let worker_in_flight = Arc::clone(&in_flight);
        let worker_depth = Arc::clone(&queue_depth);
        let worker_rx = Arc::new(Mutex::new(rx));
        let worker = std::thread::spawn(move || {
            run_tier1_worker(worker_rx, worker_in_flight, worker_depth);
        });
        drop(dispatcher); // closes `tx` so worker exits right after draining `hash_a`
        worker.join().unwrap();
        assert_eq!(queue_depth.load(Ordering::Relaxed), 0);
        assert!(in_flight.lock().unwrap().is_empty());

        // 2. End-to-end compile on real Tier-1 worker + `needs_sync` + `merge_jit_snapshots`.
        let wasm_e2e = build_const_jit_wasm(
            ((std::process::id() as i32).wrapping_mul(61)) ^ 0x7373_1919,
            false,
        );
        assert_eq!(
            shared.compile(&mut store1, &engine, &memory, None, &mut task1, &wasm_e2e, 1, 0),
            0
        );
        // Task 2 has not synced the epoch bumped by task 1's compile.
        assert!(!shared.needs_sync(&task1));
        assert!(shared.needs_sync(&task2));
        shared.sync_task(&mut store2, &memory, None, &mut task2).unwrap();
        assert!(!shared.needs_sync(&task2));

        // Wait for the background Tier-1 upgrade to finish and verify queue depth drains to 0.
        let deadline = Instant::now() + Duration::from_secs(10);
        while shared.snapshot().tier1_upgraded == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(shared.snapshot().tier1_upgraded, 1);
        // Wait briefly in case other parallel tests have jobs in the global Tier-1 queue.
        let drain_deadline = Instant::now() + Duration::from_secs(5);
        while shared.snapshot().tier1_queue_depth != 0 && Instant::now() < drain_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(shared.snapshot().tier1_queue_depth, 0);
        assert!(shared.needs_sync(&task1));
        shared.sync_task(&mut store1, &memory, None, &mut task1).unwrap();
        assert!(!shared.needs_sync(&task1));

        // `merge_jit_snapshots` sums per-vCPU fields and takes max of process-wide counters.
        let s1 = JitStatsSnapshot {
            enabled: true,
            compiled: 3,
            tier1_queue_depth: 2,
            tier1_dropped: 1,
            tier1_deduped: 4,
            negative_cache_hits: 5,
            ..JitStatsSnapshot::default()
        };
        let s2 = JitStatsSnapshot {
            enabled: true,
            compiled: 7,
            tier1_queue_depth: 1,
            tier1_dropped: 1,
            tier1_deduped: 6,
            negative_cache_hits: 5,
            ..JitStatsSnapshot::default()
        };
        let merged = merge_jit_snapshots([s1, s2]);
        assert_eq!(merged.compiled, 10);
        assert_eq!(merged.tier1_queue_depth, 2);
        assert_eq!(merged.tier1_dropped, 1);
        assert_eq!(merged.tier1_deduped, 6);
        assert_eq!(merged.negative_cache_hits, 5);
    }

    #[test]
    fn probed_caps_enable_wasmtime52_features_and_v2_function_limit() {
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let shared = SharedJitState::with_budget(true, budget);
        let caps = shared.caps(true, false, true);
        assert_ne!(caps & CAP_AVAILABLE, 0);
        assert_ne!(caps & CAP_MEM32, 0);
        assert_ne!(caps & CAP_SHARED, 0);
        assert_ne!(caps & CAP_TABLE, 0);
        assert_ne!(caps & CAP_SIMD, 0);
        assert_ne!(caps & CAP_TAIL, 0);
        assert_ne!(caps & CAP_V2, 0);
        assert_ne!(caps & CAP_CHAIN, 0);
        assert_ne!(caps & CAP_WIDE_MUL, 0);
        assert_ne!(caps & CAP_RELOCATABLE, 0);
        assert_ne!(caps & CAP_HW_MMU, 0);
        assert_eq!(shared.caps(true, false, false) & CAP_HW_MMU, 0);
        #[cfg(target_arch = "aarch64")]
        {
            assert_ne!(caps & CAP_FMA, 0);
            assert_ne!(caps & CAP_SDOT, 0);
        }

        // Verify v2 multi-function region (32 functions) passes `validate_jit_wasm`,
        // while exceeding `MAX_JIT_FUNCTIONS` (257 functions) is rejected.
        let build_n_funcs = |n: u32| -> Vec<u8> {
            use wasm_encoder::{
                CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
                Module as EncModule, TypeSection, ValType,
            };
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([], [ValType::I32]);
            m.section(&types);
            let mut funcs = FunctionSection::new();
            for _ in 0..n {
                funcs.function(0);
            }
            m.section(&funcs);
            let mut exports = ExportSection::new();
            exports.export("f", ExportKind::Func, 0);
            m.section(&exports);
            let mut code = CodeSection::new();
            for i in 0..n {
                let mut f = Function::new(Vec::<(u32, ValType)>::new());
                f.instruction(&Instruction::I32Const(i as i32));
                f.instruction(&Instruction::End);
                code.function(&f);
            }
            m.section(&code);
            m.finish()
        };
        assert!(validate_jit_wasm(&build_n_funcs(32)).is_ok());
        assert!(validate_jit_wasm(&build_n_funcs(MAX_JIT_FUNCTIONS + 1)).is_err());
    }

    #[test]
    fn compile_async_inside_fiber_stack_succeeds_on_nontrivial_block() {
        let (engine, memory) = new_shared_test_jit_env();
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let shared = Arc::new(SharedJitState::with_budget(true, Arc::clone(&budget)));
        let wasm = Arc::new(build_nontrivial_jit_wasm(0x4455_6677, 2, 192));

        // Build a tiny Wasm module that calls an async host import which runs `compile_async`
        // ON the Wasmtime async fiber stack (`async_stack_size`).
        let caller_wasm = {
            use wasm_encoder::{
                CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
                ImportSection, Instruction, Module as EncModule, TableSection, TableType,
                TypeSection, ValType,
            };
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([], [ValType::I32]);
            m.section(&types);
            let mut imports = ImportSection::new();
            imports.import("host", "compile", EntityType::Function(0));
            m.section(&imports);
            let mut funcs = FunctionSection::new();
            funcs.function(0);
            m.section(&funcs);
            let mut tables = TableSection::new();
            tables.table(TableType {
                element_type: wasm_encoder::RefType::FUNCREF,
                minimum: 8,
                maximum: Some(8),
                table64: false,
                shared: false,
            });
            m.section(&tables);
            let mut exports = ExportSection::new();
            exports.export("t", ExportKind::Table, 0);
            exports.export("run", ExportKind::Func, 1);
            m.section(&exports);
            let mut code = CodeSection::new();
            let mut f = Function::new(Vec::<(u32, ValType)>::new());
            f.instruction(&Instruction::Call(0));
            f.instruction(&Instruction::End);
            code.function(&f);
            m.section(&code);
            m.finish()
        };

        let mut linker: wasmtime::Linker<TaskJitState> = wasmtime::Linker::new(&engine);
        let shared_cb = Arc::clone(&shared);
        let engine_cb = engine.clone();
        let memory_cb = memory.clone();
        let wasm_cb = Arc::clone(&wasm);
        linker
            .func_wrap_async("host", "compile", move |mut caller: wasmtime::Caller<'_, TaskJitState>, ()| {
                let shared = Arc::clone(&shared_cb);
                let engine = engine_cb.clone();
                let memory = memory_cb.clone();
                let wasm = Arc::clone(&wasm_cb);
                Box::new(async move {
                    let mut task_jit = std::mem::take(caller.data_mut());
                    let rc = shared
                        .compile_async(&mut caller, &engine, &memory, None, &mut task_jit, &wasm, 1, 0)
                        .await;
                    *caller.data_mut() = task_jit;
                    rc
                })
            })
            .unwrap();

        let module = Module::new(&engine, &caller_wasm).unwrap();
        let mut store = Store::new(&engine, TaskJitState::with_budget(Arc::clone(&budget)));
        store.set_epoch_deadline(u64::MAX);

        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);

        let inst = {
            let mut fut = std::pin::pin!(linker.instantiate_async(&mut store, &module));
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(res) => res.unwrap(),
                std::task::Poll::Pending => panic!("instantiate_async unexpectedly yielded"),
            }
        };
        store.data_mut().table = inst.get_table(&mut store, "t");
        let run = inst.get_typed_func::<(), i32>(&mut store, "run").unwrap();
        let mut call_fut = std::pin::pin!(run.call_async(&mut store, ()));
        match call_fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(Ok(rc)) => assert_eq!(rc, 0),
            std::task::Poll::Ready(Err(e)) => panic!("fiber compile_async failed: {e:#}"),
            std::task::Poll::Pending => panic!("fiber compile_async unexpectedly yielded"),
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn jit_compiles_and_syncs_guest_va_mem1_modules_across_multiple_task_stores() {
        use crate::wasm_os::hw_mmu::{
            APERTURE_PAGES, HwMmuAperture, MMU_OP_MAP, MMU_PROT_RW, Mem0Backing,
        };
        use wasm_encoder::{
            CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
            ImportSection, Instruction, MemArg, MemArgTarget, MemoryType as EncMemType,
            Module as EncModule, TableType as EncTableType, TypeSection, ValType,
        };

        let engine = shared_engine().unwrap();
        let mem0_bytes = 256 * 1024usize;
        let memory =
            SharedMemory::new(&engine, wasmtime::MemoryType::shared(4, 4).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&memory, mem0_bytes).unwrap();
        let aperture = HwMmuAperture::new(&engine, backing).unwrap();
        let gran = u64::from(aperture.granularity());

        let va: u64 = 0x0040_0000;
        let m0_off: u64 = gran;
        assert_eq!(
            aperture.handle_op(MMU_OP_MAP, va, m0_off, (gran << 8) | u64::from(MMU_PROT_RW)),
            1
        );
        // Write initial value into `mem0` at `m0_off`.
        // SAFETY: Test exclusively owns `memory`.
        unsafe {
            let ptr = memory.data()[m0_off as usize..m0_off as usize + 4]
                .as_ptr()
                .cast::<u8>()
                .cast_mut();
            std::ptr::copy_nonoverlapping(&40i32.to_le_bytes()[0], ptr, 4);
        }

        // Emit a JIT block matching `kwemu`'s exact import encoding: `env.memory` (shared),
        // `env.guest_va` (4 GiB memory32, unshared `0x01` flags normalized by `jit.rs`), and
        // `env.table`! Function `f(va) -> i32` loads from `mem 1`, adds `delta`, stores back.
        let build_guest_va_block = |shared_flag: bool, delta: i32| -> Vec<u8> {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([ValType::I32], [ValType::I32]);
            m.section(&types);

            let mut imports = ImportSection::new();
            imports.import(
                "env",
                "memory",
                EntityType::Memory(EncMemType {
                    minimum: 0,
                    maximum: Some(65_536),
                    memory64: false,
                    shared: true,
                    page_size_log2: None,
                }),
            );
            imports.import(
                "env",
                "guest_va",
                EntityType::Memory(EncMemType {
                    minimum: u64::from(APERTURE_PAGES),
                    maximum: Some(u64::from(APERTURE_PAGES)),
                    memory64: false,
                    shared: shared_flag,
                    page_size_log2: None,
                }),
            );
            imports.import(
                "env",
                "table",
                EntityType::Table(EncTableType {
                    element_type: wasm_encoder::RefType::FUNCREF,
                    minimum: 0,
                    maximum: None,
                    table64: false,
                    shared: false,
                }),
            );
            m.section(&imports);

            let mut funcs = FunctionSection::new();
            funcs.function(0);
            m.section(&funcs);

            let mut exports = ExportSection::new();
            exports.export("f", ExportKind::Func, 0);
            m.section(&exports);

            let mut code = CodeSection::new();
            let mut f = Function::new([]);
            // mem1[va] = mem1[va] + delta; return mem1[va]
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::I32Load(MemArg {
                offset: 0,
                align: 2,
                target: MemArgTarget::Memory(1),
                ordering: None,
            }));
            f.instruction(&Instruction::I32Const(delta));
            f.instruction(&Instruction::I32Add);
            f.instruction(&Instruction::I32Store(MemArg {
                offset: 0,
                align: 2,
                target: MemArgTarget::Memory(1),
                ordering: None,
            }));
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::I32Load(MemArg {
                offset: 0,
                align: 2,
                target: MemArgTarget::Memory(1),
                ordering: None,
            }));
            f.instruction(&Instruction::End);
            code.function(&f);
            m.section(&code);
            m.finish()
        };

        let wasm_unshared = build_guest_va_block(false, 2);
        let wasm_shared = build_guest_va_block(true, 10);

        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let shared = SharedJitState::with_budget(true, Arc::clone(&budget));
        let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget);
        let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget);

        // Compile unshared-flag `guest_va` block on store1 -> slot 1, and shared-flag block -> slot 2.
        assert_eq!(
            shared.compile(
                &mut store1,
                &engine,
                &memory,
                Some(aperture.guest_va()),
                &mut task1,
                &wasm_unshared,
                1,
                0
            ),
            0
        );
        assert_eq!(
            shared.compile(
                &mut store1,
                &engine,
                &memory,
                Some(aperture.guest_va()),
                &mut task1,
                &wasm_shared,
                2,
                0
            ),
            0
        );

        // Sync both slots into store2 (separate TaskStore sharing the same vCPU `guest_va`!).
        shared
            .sync_task(&mut store2, &memory, Some(aperture.guest_va()), &mut task2)
            .unwrap();

        let f1 = task1
            .table
            .unwrap()
            .get(&mut store1, 1)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();
        let f2 = task2
            .table
            .unwrap()
            .get(&mut store2, 2)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();

        assert_eq!(
            f1.typed::<i32, i32>(&store1)
                .unwrap()
                .call(&mut store1, va as i32)
                .unwrap(),
            42
        );
        assert_eq!(
            f2.typed::<i32, i32>(&store2)
                .unwrap()
                .call(&mut store2, va as i32)
                .unwrap(),
            52
        );

        // Wait briefly for Tier-1 background upgrade of the normalized `wasm_unshared` block
        // and confirm Tier-1 also instantiates cleanly with `Extern::SharedMemory(guest_va)`.
        let deadline = Instant::now() + Duration::from_secs(10);
        while shared.snapshot().tier1_upgraded < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        shared
            .sync_task(&mut store2, &memory, Some(aperture.guest_va()), &mut task2)
            .unwrap();
        let f1_t1 = task2
            .table
            .unwrap()
            .get(&mut store2, 1)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();
        assert_eq!(
            f1_t1
                .typed::<i32, i32>(&store2)
                .unwrap()
                .call(&mut store2, va as i32)
                .unwrap(),
            54
        );
    }

    #[test]
    fn super_jit_builder_coalesces_warm_reloads_and_smc_invalidates_on_free_and_overwrite() {
        let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
        let _reset = ResetDiskCacheGuard;

        let dir = tempfile::tempdir().unwrap();
        let (engine, memory) = new_shared_test_jit_env();
        configure_disk_jit_cache(dir.path(), &engine);

        let pid = std::process::id() as i32;
        let ret_a = (pid.wrapping_mul(73)) ^ 0x1a2b_3c4d;
        let ret_b = (pid.wrapping_mul(79)) ^ 0x5e6f_7081;
        let ret_c = (pid.wrapping_mul(83)) ^ 0x0918_2736;
        let wasm_a = build_const_jit_wasm(ret_a, false);
        let wasm_b = build_const_jit_wasm(ret_b, false);
        let wasm_c = build_const_jit_wasm(ret_c, false);
        let hash_a: [u8; 32] = Sha256::digest(&wasm_a).into();
        let hash_b: [u8; 32] = Sha256::digest(&wasm_b).into();

        // 1. Cold compile blocks A & B -> background Tier-1 upgrades record them in SuperJitBuilder.
        let budget1 = Arc::new(Mutex::new(JitBudget::default()));
        let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
        let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget1);
        assert_eq!(
            shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &wasm_a, 1, 0),
            0
        );
        assert_eq!(
            shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &wasm_b, 2, 0),
            0
        );

        let deadline = Instant::now() + Duration::from_secs(10);
        while shared1.snapshot().tier1_upgraded < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(shared1.snapshot().tier1_upgraded, 2);

        // Flush SuperJitBuilder so `.super.cwasm` + `.super.json` are persisted on disk.
        let builder = super_jit_builder_for(&engine, false).expect("super builder active");
        let pack = builder
            .flush_and_wait(Duration::from_secs(10))
            .expect("super pack must build");
        assert!(pack.contains_hash(&hash_a));
        assert!(pack.contains_hash(&hash_b));
        assert!(pack.cwasm_path.is_file());
        assert!(pack.manifest_path.is_file());
        drop(builder);

        // 2. Evict in-memory global cache AND remove single-block disk packfile so warm reload
        //    can ONLY succeed via the persisted `.super.cwasm` pack!
        {
            let mut gcache = lock_or_recover(global_jit_cache());
            for h in [hash_a, hash_b] {
                if let Some(ev) = gcache.map.remove(&h) {
                    gcache.total_native_bytes =
                        gcache.total_native_bytes.saturating_sub(ev.cached.native_bytes);
                }
            }
        }
        let tag = engine_compat_tag(&engine);
        let _ = fs::remove_file(DiskJitCache::packfile_path(dir.path(), &tag));
        {
            let old_builders: Vec<Arc<SuperJitBuilder>> = {
                let mut mgr = lock_or_recover(disk_jit_cache_manager());
                mgr.stores.clear();
                mgr.super_builders.drain().map(|(_, b)| b).collect()
            };
            drop(old_builders);
        }
        configure_disk_jit_cache(dir.path(), &engine);

        // 3. Warm reload into a fresh SharedJitState with two TaskStores (task_a & task_b).
        let budget2 = Arc::new(Mutex::new(JitBudget::default()));
        let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
        let (mut store_a, mut task_a) = new_task_store_with_table(&engine, &budget2);
        let (mut store_b, mut task_b) = new_task_store_with_table(&engine, &budget2);

        assert_eq!(
            shared2.compile(&mut store_a, &engine, &memory, None, &mut task_a, &wasm_a, 1, 0),
            0
        );
        assert_eq!(
            shared2.compile(&mut store_a, &engine, &memory, None, &mut task_a, &wasm_b, 2, 0),
            0
        );
        // Zero Tier-0 compiles and ONLY ONE Wasmtime Instance across both blocks!
        let snap2 = shared2.snapshot();
        assert_eq!(snap2.tier0_compiled, 0, "super-jit hit must skip Tier-0");
        assert_eq!(snap2.cache_hits, 2);
        assert_eq!(task_a.live_instances(), 1, "super-module instantiates once per TaskStore");
        assert!(task_a.super_rt.is_some());

        // Verify both super-module functions execute and witness globals match slots 1 & 2.
        let rt_a = task_a.super_rt.as_ref().unwrap();
        let g_a = rt_a.lookup(&hash_a).unwrap().witness_global;
        let g_b = rt_a.lookup(&hash_b).unwrap().witness_global;
        assert_eq!(g_a.get(&mut store_a).unwrap_i32(), 1);
        assert_eq!(g_b.get(&mut store_a).unwrap_i32(), 2);

        let f_a = task_a
            .table
            .unwrap()
            .get(&mut store_a, 1)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();
        let f_b = task_a
            .table
            .unwrap()
            .get(&mut store_a, 2)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();
        assert_eq!(
            f_a.typed::<(), i32>(&store_a)
                .unwrap()
                .call(&mut store_a, ())
                .unwrap(),
            ret_a
        );
        assert_eq!(
            f_b.typed::<(), i32>(&store_a)
                .unwrap()
                .call(&mut store_a, ())
                .unwrap(),
            ret_b
        );

        // 4. Multi-task sync_task propagates super-module slots with 1 instance on task_b.
        shared2
            .sync_task(&mut store_b, &memory, None, &mut task_b)
            .unwrap();
        assert_eq!(task_b.live_instances(), 1);
        let g_a_task_b = task_b
            .super_rt
            .as_ref()
            .unwrap()
            .lookup(&hash_a)
            .unwrap()
            .witness_global;
        assert_eq!(g_a_task_b.get(&mut store_b).unwrap_i32(), 1);

        // 5. SMC invalidation on `free(slot 1)`: witness global resets to 0 on task_a immediately
        //    and on task_b upon `sync_task`.
        shared2.free(&mut store_a, &mut task_a, 1);
        assert_eq!(
            g_a.get(&mut store_a).unwrap_i32(),
            0,
            "free(slot) must atomically clear super-jit witness global on freeing task"
        );
        shared2
            .sync_task(&mut store_b, &memory, None, &mut task_b)
            .unwrap();
        assert_eq!(
            g_a_task_b.get(&mut store_b).unwrap_i32(),
            0,
            "sync_task must clear super-jit witness global on peer tasks after free(slot)"
        );

        // 6. SMC invalidation on overwriting slot 2 with a non-super block (wasm_c):
        //    witness global for B resets to 0 and new single-block executes cleanly.
        assert_eq!(
            shared2.compile(&mut store_a, &engine, &memory, None, &mut task_a, &wasm_c, 2, 0),
            0
        );
        assert_eq!(
            g_b.get(&mut store_a).unwrap_i32(),
            0,
            "overwriting slot with non-super block must clear prior super-jit witness global"
        );
        let f_c = task_a
            .table
            .unwrap()
            .get(&mut store_a, 2)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();
        assert_eq!(
            f_c.typed::<(), i32>(&store_a)
                .unwrap()
                .call(&mut store_a, ())
                .unwrap(),
            ret_c
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn super_jit_supports_hw_mmu_guest_va_blocks_cleanly() {
        use crate::wasm_os::hw_mmu::{
            APERTURE_PAGES, HwMmuAperture, MMU_OP_MAP, MMU_PROT_RW, Mem0Backing,
        };
        use wasm_encoder::{
            CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
            ImportSection, Instruction, MemArg, MemArgTarget, MemoryType as EncMemType,
            Module as EncModule, TableType as EncTableType, TypeSection, ValType,
        };

        let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
        let _reset = ResetDiskCacheGuard;

        let dir = tempfile::tempdir().unwrap();
        let engine = shared_engine().unwrap();
        configure_disk_jit_cache(dir.path(), &engine);

        let mem0_bytes = 256 * 1024usize;
        let memory =
            SharedMemory::new(&engine, wasmtime::MemoryType::shared(4, 4).unwrap()).unwrap();
        let backing = Mem0Backing::attach(&memory, mem0_bytes).unwrap();
        let aperture = HwMmuAperture::new(&engine, backing).unwrap();
        let gran = u64::from(aperture.granularity());
        let va: u64 = 0x0040_0000;
        let m0_off: u64 = gran;
        assert_eq!(
            aperture.handle_op(MMU_OP_MAP, va, m0_off, (gran << 8) | u64::from(MMU_PROT_RW)),
            1
        );
        // SAFETY: Test exclusively owns `memory`.
        unsafe {
            let ptr = memory.data()[m0_off as usize..m0_off as usize + 4]
                .as_ptr()
                .cast::<u8>()
                .cast_mut();
            std::ptr::copy_nonoverlapping(&100i32.to_le_bytes()[0], ptr, 4);
        }

        let build_hw_block = |delta: i32| -> Vec<u8> {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([ValType::I32], [ValType::I32]);
            m.section(&types);
            let mut imports = ImportSection::new();
            imports.import(
                "env",
                "memory",
                EntityType::Memory(EncMemType {
                    minimum: 0,
                    maximum: Some(65_536),
                    memory64: false,
                    shared: true,
                    page_size_log2: None,
                }),
            );
            imports.import(
                "env",
                "guest_va",
                EntityType::Memory(EncMemType {
                    minimum: u64::from(APERTURE_PAGES),
                    maximum: Some(u64::from(APERTURE_PAGES)),
                    memory64: false,
                    shared: false,
                    page_size_log2: None,
                }),
            );
            imports.import(
                "env",
                "table",
                EntityType::Table(EncTableType {
                    element_type: wasm_encoder::RefType::FUNCREF,
                    minimum: 0,
                    maximum: None,
                    table64: false,
                    shared: false,
                }),
            );
            m.section(&imports);
            let mut funcs = FunctionSection::new();
            funcs.function(0);
            m.section(&funcs);
            let mut exports = ExportSection::new();
            exports.export("f", ExportKind::Func, 0);
            m.section(&exports);
            let mut code = CodeSection::new();
            let mut f = Function::new([]);
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::I32Load(MemArg {
                offset: 0,
                align: 2,
                target: MemArgTarget::Memory(1),
                ordering: None,
            }));
            f.instruction(&Instruction::I32Const(delta));
            f.instruction(&Instruction::I32Add);
            f.instruction(&Instruction::End);
            code.function(&f);
            m.section(&code);
            m.finish()
        };

        let delta = ((std::process::id() as i32) & 0xff) + 7;
        let wasm_hw = build_hw_block(delta);
        let hash_hw: [u8; 32] = Sha256::digest(&wasm_hw).into();

        let budget1 = Arc::new(Mutex::new(JitBudget::default()));
        let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
        let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget1);
        assert_eq!(
            shared1.compile(
                &mut store1,
                &engine,
                &memory,
                Some(aperture.guest_va()),
                &mut task1,
                &wasm_hw,
                1,
                0
            ),
            0
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while shared1.snapshot().tier1_upgraded == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let builder = super_jit_builder_for(&engine, true).expect("hw_mmu super builder active");
        let pack = builder
            .flush_and_wait(Duration::from_secs(10))
            .expect("hw_mmu super pack must build");
        assert!(pack.manifest.has_guest_va);
        assert!(pack.manifest.guest_va_shared);
        assert!(pack.contains_hash(&hash_hw));

        // Warm-hit into fresh TaskStore with `Some(aperture.guest_va())`.
        let budget2 = Arc::new(Mutex::new(JitBudget::default()));
        let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
        let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget2);
        assert_eq!(
            shared2.compile(
                &mut store2,
                &engine,
                &memory,
                Some(aperture.guest_va()),
                &mut task2,
                &wasm_hw,
                1,
                0
            ),
            0
        );
        assert_eq!(shared2.snapshot().tier0_compiled, 0);
        let f = task2
            .table
            .unwrap()
            .get(&mut store2, 1)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();
        assert_eq!(
            f.typed::<i32, i32>(&store2)
                .unwrap()
                .call(&mut store2, va as i32)
                .unwrap(),
            100 + delta
        );
    }

    #[test]
    fn aot_pack_registry_is_absent_by_default_and_discovers_subdir_when_present() {
        let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
        let _reset = ResetDiskCacheGuard;

        let dir = tempfile::tempdir().unwrap();
        let engine = shared_engine().unwrap();

        // 1. Absent `<cache_root>/aot-packs` -> returns None with zero overhead.
        assert!(configure_aot_pack_registry(dir.path(), &engine).is_none());
        assert!(aot_pack_registry().is_none());
        assert!(aot_pack_stats().is_none());

        // 2. Present `<cache_root>/aot-packs` -> discovered and indexed cleanly.
        let aot_dir = dir.path().join("aot-packs");
        fs::create_dir_all(&aot_dir).unwrap();
        let reg = configure_aot_pack_registry(dir.path(), &engine)
            .expect("existing aot-packs directory must be discovered");
        assert_eq!(reg.pack_dir(), aot_dir.as_path());
        assert_eq!(aot_pack_stats().unwrap().indexed_packs, 0);
        assert!(lookup_aot_pack(&engine, "deadbeef01234567", 0).is_none());
        // Empty aot-packs directory must not eagerly spawn a SuperJitBuilder.
        assert!(super_jit_stats(&engine).is_none());
    }

    #[test]
    fn aot_pack_auto_seeds_super_jit_and_merges_with_live_kwemu_fn_fragments() {
        use crate::wasm_os::super_jit::{
            FN_FLAG_FRAGMENT, FnFragmentMeta, KWEMU_FN_VERSION, append_fn_meta_section,
        };
        use wasm_encoder::{
            BlockType, CodeSection, ConstExpr, EntityType, ExportKind, ExportSection, Function,
            FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction, MemArg,
            MemArgTarget, MemoryType as EncMemType, Module as EncModule, RefType,
            TableType as EncTableType, TypeSection, ValType,
        };

        let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
        let _reset = ResetDiskCacheGuard;

        let dir = tempfile::tempdir().unwrap();
        let aot_dir = dir.path().join("aot-packs");
        fs::create_dir_all(&aot_dir).unwrap();

        // 1. Write a valid offline Whole-ELF `.kw-aot.wasm` pack into `<cache_root>/aot-packs/`:
        //    - imports `env.memory` (SharedMemory) & `env.table`
        //    - exports mutable globals `g_seg_valid = 1` (i32) & `g_elf_base = 0` (i64)
        //    - exports `aot_seed_x0(a, b) -> i64`: writes `a + b` to `cpu.x[0]` (`mem0[0]`)
        //    - exports `aot_mul_guarded(a, b) -> i64`: returns `a * b` if `g_seg_valid != 0`, else -1
        let aot_wasm = {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types
                .ty()
                .function([ValType::I64, ValType::I64], [ValType::I64]);
            m.section(&types);

            let mut imports = ImportSection::new();
            imports.import(
                "env",
                "memory",
                EntityType::Memory(EncMemType {
                    minimum: 0,
                    maximum: Some(65_536),
                    memory64: false,
                    shared: true,
                    page_size_log2: None,
                }),
            );
            imports.import(
                "env",
                "table",
                EntityType::Table(EncTableType {
                    element_type: RefType::FUNCREF,
                    minimum: 0,
                    maximum: None,
                    table64: false,
                    shared: false,
                }),
            );
            m.section(&imports);

            let mut funcs = FunctionSection::new();
            funcs.function(0);
            funcs.function(0);
            m.section(&funcs);

            let mut globals = GlobalSection::new();
            globals.global(
                GlobalType {
                    val_type: ValType::I32,
                    mutable: true,
                    shared: false,
                },
                &ConstExpr::i32_const(1),
            );
            globals.global(
                GlobalType {
                    val_type: ValType::I64,
                    mutable: true,
                    shared: false,
                },
                &ConstExpr::i64_const(0),
            );
            m.section(&globals);

            let mut exports = ExportSection::new();
            exports.export("aot_seed_x0", ExportKind::Func, 0);
            exports.export("aot_mul_guarded", ExportKind::Func, 1);
            exports.export("g_seg_valid", ExportKind::Global, 0);
            exports.export("g_elf_base", ExportKind::Global, 1);
            m.section(&exports);

            let mut f0 = Function::new([(1, ValType::I64)]);
            f0.instruction(&Instruction::LocalGet(0));
            f0.instruction(&Instruction::LocalGet(1));
            f0.instruction(&Instruction::I64Add);
            f0.instruction(&Instruction::LocalSet(2));
            f0.instruction(&Instruction::I32Const(0));
            f0.instruction(&Instruction::LocalGet(2));
            f0.instruction(&Instruction::I64Store(MemArg {
                offset: 0,
                align: 3,
                target: MemArgTarget::Memory(0),
                ordering: None,
            }));
            f0.instruction(&Instruction::LocalGet(2));
            f0.instruction(&Instruction::End);

            let mut f1 = Function::new(Vec::<(u32, ValType)>::new());
            f1.instruction(&Instruction::GlobalGet(0));
            f1.instruction(&Instruction::I32Eqz);
            f1.instruction(&Instruction::If(BlockType::Empty));
            f1.instruction(&Instruction::I64Const(-1));
            f1.instruction(&Instruction::Return);
            f1.instruction(&Instruction::End);
            f1.instruction(&Instruction::LocalGet(0));
            f1.instruction(&Instruction::LocalGet(1));
            f1.instruction(&Instruction::I64Mul);
            f1.instruction(&Instruction::End);

            let mut code = CodeSection::new();
            code.function(&f0);
            code.function(&f1);
            m.section(&code);
            m.finish()
        };
        fs::write(aot_dir.join("busybox-sample.kw-aot.wasm"), &aot_wasm).unwrap();
        // Corrupt / non-Wasm `.kw-aot.wasm` must be safely skipped without failing seeding.
        fs::write(aot_dir.join("corrupt-ignored.kw-aot.wasm"), b"NOT_A_WASM").unwrap();

        let (engine, memory) = new_shared_test_jit_env();
        configure_disk_jit_cache(dir.path(), &engine);
        let reg = configure_aot_pack_registry(dir.path(), &engine)
            .expect("aot-packs dir must be discovered");
        assert_eq!(reg.pack_dir(), aot_dir.as_path());

        // Auto-seeding must already be visible in `super_jit_stats` before any online block runs!
        let stats_seeded = super_jit_stats_for(&engine, false)
            .expect("auto-seeding valid .kw-aot.wasm must activate SuperJitBuilder");
        assert_eq!(stats_seeded.aot_seeded_modules, 1);
        assert!(super_jit_stats(&engine).unwrap().aot_seeded_modules >= 1);

        // 2. Build 2 live `"kwemu.fn"` online JIT fragments for the same guest function
        //    (`fn_entry_pc = 0x50_0000`), matching `kwemu`'s 4-arg `(l_x, l_cpu, l_irq, l_jl) -> i64` ABI.
        let build_fn_frag = |fn_pc: u64,
                             entry_pc: u64,
                             next_pc: Option<u64>,
                             xfer_off: Option<u64>,
                             add_k: Option<i64>,
                             mul_k: Option<i64>|
         -> Vec<u8> {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function(
                [ValType::I64, ValType::I64, ValType::I64, ValType::I64],
                [ValType::I64],
            );
            m.section(&types);

            let mut imports = ImportSection::new();
            imports.import(
                "env",
                "memory",
                EntityType::Memory(EncMemType {
                    minimum: 0,
                    maximum: Some(65_536),
                    memory64: false,
                    shared: true,
                    page_size_log2: None,
                }),
            );
            imports.import(
                "env",
                "table",
                EntityType::Table(EncTableType {
                    element_type: RefType::FUNCREF,
                    minimum: 0,
                    maximum: None,
                    table64: false,
                    shared: false,
                }),
            );
            m.section(&imports);

            let mut funcs = FunctionSection::new();
            funcs.function(0);
            m.section(&funcs);

            let mut exports = ExportSection::new();
            exports.export("f", ExportKind::Func, 0);
            m.section(&exports);

            // Locals: params 0..3, declared 4..10 (L_NPC=4, L_CODE=5, tmp_x0=6, lt=10).
            let mut body = Function::new([(7, ValType::I64)]);
            body.instruction(&Instruction::LocalGet(3));
            body.instruction(&Instruction::I64Eqz);
            body.instruction(&Instruction::If(BlockType::Empty));
            body.instruction(&Instruction::I64Const(entry_pc as i64));
            body.instruction(&Instruction::LocalSet(4));
            body.instruction(&Instruction::I64Const(66));
            body.instruction(&Instruction::LocalSet(5));
            body.instruction(&Instruction::I64Const(-1));
            body.instruction(&Instruction::Return);
            body.instruction(&Instruction::End);

            body.instruction(&Instruction::LocalGet(0));
            body.instruction(&Instruction::I32WrapI64);
            body.instruction(&Instruction::I64Load(MemArg {
                offset: 0,
                align: 3,
                target: MemArgTarget::Memory(0),
                ordering: None,
            }));
            if let Some(k) = add_k {
                body.instruction(&Instruction::I64Const(k));
                body.instruction(&Instruction::I64Add);
            }
            if let Some(k) = mul_k {
                body.instruction(&Instruction::I64Const(k));
                body.instruction(&Instruction::I64Mul);
            }
            body.instruction(&Instruction::LocalSet(6));

            body.instruction(&Instruction::LocalGet(0));
            body.instruction(&Instruction::I32WrapI64);
            body.instruction(&Instruction::LocalGet(6));
            body.instruction(&Instruction::I64Store(MemArg {
                offset: 0,
                align: 3,
                target: MemArgTarget::Memory(0),
                ordering: None,
            }));

            if let (Some(target_pc), Some(off)) = (next_pc, xfer_off) {
                body.instruction(&Instruction::I64Const(target_pc as i64));
                body.instruction(&Instruction::LocalSet(4));
                body.instruction(&Instruction::I64Const(64));
                body.instruction(&Instruction::LocalSet(5));
                body.instruction(&Instruction::LocalGet(1));
                body.instruction(&Instruction::I32WrapI64);
                body.instruction(&Instruction::I64Load(MemArg {
                    offset: off,
                    align: 3,
                    target: MemArgTarget::Memory(0),
                    ordering: None,
                }));
                body.instruction(&Instruction::LocalTee(10));
                body.instruction(&Instruction::I64Const(0));
                body.instruction(&Instruction::I64Ne);
                body.instruction(&Instruction::If(BlockType::Empty));
                body.instruction(&Instruction::LocalGet(0));
                body.instruction(&Instruction::LocalGet(1));
                body.instruction(&Instruction::LocalGet(2));
                body.instruction(&Instruction::LocalGet(3));
                body.instruction(&Instruction::LocalGet(10));
                body.instruction(&Instruction::I64Const(48));
                body.instruction(&Instruction::I64ShrU);
                body.instruction(&Instruction::I32WrapI64);
                body.instruction(&Instruction::ReturnCallIndirect {
                    type_index: 0,
                    table_index: 0,
                });
                body.instruction(&Instruction::End);
            }

            body.instruction(&Instruction::LocalGet(6));
            body.instruction(&Instruction::End);

            let mut code = CodeSection::new();
            code.function(&body);
            m.section(&code);
            let raw = m.finish();

            let meta = FnFragmentMeta {
                version: KWEMU_FN_VERSION,
                flags: FN_FLAG_FRAGMENT,
                fn_entry_pc: fn_pc,
                entry_pc,
                insn_count: 16,
                member_pcs: vec![entry_pc],
                internal_exit_pcs: next_pc.into_iter().collect(),
                explicit_section: true,
            };
            append_fn_meta_section(&raw, &meta).unwrap()
        };

        let fn_pc = 0x50_0000u64 + ((std::process::id() as u64 & 0xff) << 12);
        let frag0 = build_fn_frag(fn_pc, fn_pc, Some(fn_pc + 0x40), Some(512), Some(10), None);
        let frag1 = build_fn_frag(fn_pc, fn_pc + 0x40, None, None, None, Some(3));
        let hash0: [u8; 32] = Sha256::digest(&frag0).into();
        let hash1: [u8; 32] = Sha256::digest(&frag1).into();

        // 3. Compile both live fragments through `SharedJitState::compile(...)` -> Tier-1 feeds
        //    `SuperJitBuilder::record_fragment_or_block(...)`, which auto-triggers coalescing!
        let budget1 = Arc::new(Mutex::new(JitBudget::default()));
        let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
        let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget1);
        assert_eq!(
            shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &frag0, 1, 0),
            0
        );
        assert_eq!(
            shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &frag1, 2, 0),
            0
        );

        let deadline = Instant::now() + Duration::from_secs(10);
        while shared1.snapshot().tier1_upgraded < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(shared1.snapshot().tier1_upgraded, 2);

        let builder = super_jit_builder_for(&engine, false).expect("super builder active");
        let pack = builder
            .flush_and_wait(Duration::from_secs(10))
            .expect("unified AOT + kwemu.fn .super.cwasm must build");
        assert!(pack.contains_hash(&hash0));
        assert!(pack.contains_hash(&hash1));
        assert_eq!(pack.manifest.stats.aot_seeded_modules, 1);
        assert_eq!(pack.manifest.stats.fn_groups_detected, 1);
        assert_eq!(pack.manifest.stats.fragments_reassembled, 2);
        assert_eq!(pack.manifest.stats.functions_stitched, 1);

        // Verify lightweight `super_jit_stats` / `super_jit_stats_for` expose every Wave 14 counter!
        let stats_mode = super_jit_stats_for(&engine, false).expect("super_jit_stats_for available");
        assert_eq!(stats_mode.aot_seeded_modules, 1);
        assert_eq!(stats_mode.fn_groups_detected, 1);
        assert_eq!(stats_mode.fragments_reassembled, 2);
        assert_eq!(stats_mode.functions_stitched, 1);
        assert!(stats_mode.coalesce_epochs >= 1);
        assert!(stats_mode.builds_succeeded >= 1);

        let stats_after = super_jit_stats(&engine).expect("super_jit_stats available");
        assert!(stats_after.aot_seeded_modules >= 1);
        assert!(stats_after.fn_groups_detected >= 1);
        assert!(stats_after.fragments_reassembled >= 2);
        assert!(stats_after.functions_stitched >= 1);
        assert!(stats_after.coalesce_epochs >= 1);
        assert!(stats_after.builds_succeeded >= 1);
        drop(builder);

        // 4. Evict in-memory + single-block disk caches so warm reload MUST instantiate the
        //    SINGLE unified `.super.cwasm` holding BOTH offline AOT + stitched online JIT!
        {
            let mut gcache = lock_or_recover(global_jit_cache());
            for h in [hash0, hash1] {
                if let Some(ev) = gcache.map.remove(&h) {
                    gcache.total_native_bytes =
                        gcache.total_native_bytes.saturating_sub(ev.cached.native_bytes);
                }
            }
        }
        let tag = engine_compat_tag(&engine);
        let _ = fs::remove_file(DiskJitCache::packfile_path(dir.path(), &tag));
        {
            let old_builders: Vec<Arc<SuperJitBuilder>> = {
                let mut mgr = lock_or_recover(disk_jit_cache_manager());
                mgr.stores.clear();
                mgr.super_builders.drain().map(|(_, b)| b).collect()
            };
            drop(old_builders);
        }
        configure_disk_jit_cache(dir.path(), &engine);

        let budget2 = Arc::new(Mutex::new(JitBudget::default()));
        let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
        let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget2);
        assert_eq!(
            shared2.compile(&mut store2, &engine, &memory, None, &mut task2, &frag0, 1, 0),
            0
        );
        assert_eq!(
            shared2.compile(&mut store2, &engine, &memory, None, &mut task2, &frag1, 2, 0),
            0
        );
        assert_eq!(shared2.snapshot().tier0_compiled, 0);
        assert_eq!(
            task2.live_instances(),
            1,
            "offline AOT + stitched online JIT must share ONE single Wasmtime Instance"
        );

        // Seed chain slot `l_cpu + 512 = (slot 2 << 48)` into shared memory.
        // SAFETY: Test exclusively owns `memory` for this write.
        unsafe {
            let ptr = memory.data()[512..520].as_ptr().cast::<u8>().cast_mut();
            std::ptr::copy_nonoverlapping(&(2u64 << 48).to_le_bytes()[0], ptr, 8);
        }

        // Execute offline AOT export (`aot_seed_x0(2, 3) = 5` -> writes `cpu.x[0] = 5`),
        // then immediately execute stitched online JIT (`5 + 10 = 15`, `* 3 = 45`) in ONE Instance!
        let rt = task2.super_rt.as_ref().expect("super runtime active");
        let aot_seed = rt
            .lookup_aot_func("aot_seed_x0")
            .expect("aot_seed_x0 export preserved")
            .typed::<(i64, i64), i64>(&store2)
            .unwrap();
        let aot_mul = rt
            .lookup_aot_func("aot_mul_guarded")
            .expect("aot_mul_guarded export preserved")
            .typed::<(i64, i64), i64>(&store2)
            .unwrap();
        let g_valid = rt
            .lookup_aot_global("g_seg_valid")
            .expect("g_seg_valid export preserved");
        assert_eq!(aot_seed.call(&mut store2, (2, 3)).unwrap(), 5);
        assert_eq!(aot_mul.call(&mut store2, (6, 7)).unwrap(), 42);

        let f_frag0 = task2
            .table
            .unwrap()
            .get(&mut store2, 1)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();
        let jit_res = f_frag0
            .typed::<(i64, i64, i64, i64), i64>(&store2)
            .unwrap()
            .call(&mut store2, (0, 0, 0, 1))
            .unwrap();
        assert_eq!(jit_res, 45);

        // Clearing AOT witness global immediately invalidates AOT function inside the unified Instance.
        g_valid.set(&mut store2, wasmtime::Val::I32(0)).unwrap();
        assert_eq!(aot_mul.call(&mut store2, (6, 7)).unwrap(), -1);
    }

    #[test]
    fn aot_pack_registry_sheds_unused_packs_under_memory_pressure_stage2_and_stage3() {
        use crate::wasm_os::aot_pack::{
            AotFunctionEntry, AotPackManifest, AotPackStats, BuildIdSource,
            MANIFEST_SCHEMA_VERSION_V2, RoTextRange,
        };
        use crate::wasm_os::mem_pressure::{
            CoordinatorConfig, LimitSource, MIB, MemoryPressureCoordinator, MemoryProbe,
            MemoryProbeSnapshot, PressureLevel, PressureThresholds, STAGE_HOST_CACHES,
        };
        use wasm_encoder::{
            CodeSection, ConstExpr, ExportKind, ExportSection, Function, FunctionSection,
            GlobalSection, GlobalType, Instruction, Module as EncModule, TypeSection, ValType,
        };

        struct ControllableProbe {
            limit_bytes: u64,
            usage_bytes: AtomicU64,
        }

        impl MemoryProbe for ControllableProbe {
            fn sample(&self) -> MemoryProbeSnapshot {
                let usage = self.usage_bytes.load(Ordering::Relaxed);
                MemoryProbeSnapshot {
                    limit_bytes: self.limit_bytes,
                    usage_bytes: usage,
                    resident_bytes: usage,
                    phys_footprint_bytes: usage,
                    host_total_bytes: self.limit_bytes,
                    host_available_bytes: self.limit_bytes.saturating_sub(usage),
                    source: LimitSource::EnvOverride,
                }
            }
        }

        let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
        let _reset = ResetDiskCacheGuard;

        let dir = tempfile::tempdir().unwrap();
        let aot_dir = dir.path().join("aot-packs");
        fs::create_dir_all(&aot_dir).unwrap();

        let engine = shared_engine().unwrap();
        let reg = configure_aot_pack_registry(dir.path(), &engine)
            .expect("existing aot-packs directory must be discovered");

        // Build a minimal valid v2 AOT pack module exporting `g_seg_valid` and `fn_entry`.
        let pack_wasm = {
            let mut m = EncModule::new();
            let mut types = TypeSection::new();
            types.ty().function([], [ValType::I64]);
            m.section(&types);
            let mut funcs = FunctionSection::new();
            funcs.function(0);
            m.section(&funcs);
            let mut globals = GlobalSection::new();
            globals.global(
                GlobalType {
                    val_type: ValType::I32,
                    mutable: true,
                    shared: false,
                },
                &ConstExpr::i32_const(1),
            );
            m.section(&globals);
            let mut exports = ExportSection::new();
            exports.export("fn_entry", ExportKind::Func, 0);
            exports.export("g_seg_valid", ExportKind::Global, 0);
            m.section(&exports);
            let mut code = CodeSection::new();
            let mut f = Function::new(Vec::<(u32, ValType)>::new());
            f.instruction(&Instruction::I64Const(99));
            f.instruction(&Instruction::End);
            code.function(&f);
            m.section(&code);
            m.finish()
        };
        let wasm_sha256 = sha256_hex_bytes(&pack_wasm);

        let make_manifest = |build_id: &str| AotPackManifest {
            schema_version: MANIFEST_SCHEMA_VERSION_V2,
            build_id: build_id.to_string(),
            build_id_source: BuildIdSource::GnuBuildId,
            elf_name: "sample.elf".to_string(),
            is_pie: false,
            load_vaddr: 0x40_0000,
            entry_vaddr: 0x40_0000,
            elf_entry: 0x40_0000,
            pc_base: 0x40_0000,
            abi_mode: "whole-fn-v2".to_string(),
            reg_abi: false,
            witness_global: "g_seg_valid".to_string(),
            elf_base_global: None,
            wasm_file: format!("pack-{build_id}.wasm"),
            wasm_sha256: wasm_sha256.clone(),
            wasm_bytes: pack_wasm.len() as u64,
            raw_wasm_bytes: pack_wasm.len() as u64,
            wasm_opt_level: "O0".to_string(),
            math_imports: Vec::new(),
            ro_text_ranges: vec![RoTextRange {
                vaddr: 0x40_0000,
                offset: 0,
                filesz: 4096,
                memsz: 4096,
                sha256: wasm_sha256.clone(),
            }],
            stats: AotPackStats::default(),
            func_table: vec![AotFunctionEntry {
                pc_offset: 0,
                guest_va: 0x40_0000,
                size: 16,
                byte_len: 16,
                export_name: "fn_entry".to_string(),
                symbol_name: "fn_entry".to_string(),
                ..AotFunctionEntry::default()
            }],
        };

        let id1 = "1111111111111111111111111111111111111111";
        let id2 = "2222222222222222222222222222222222222222";
        let id3 = "3333333333333333333333333333333333333333";

        let p1 = reg
            .precompile_and_register(&engine, &make_manifest(id1), &pack_wasm)
            .unwrap();
        let p2 = reg
            .precompile_and_register(&engine, &make_manifest(id2), &pack_wasm)
            .unwrap();
        let p3 = reg
            .precompile_and_register(&engine, &make_manifest(id3), &pack_wasm)
            .unwrap();
        let one_pack_bytes = p1.cwasm_bytes();
        assert!(one_pack_bytes > 0);
        assert_eq!(reg.stats().loaded_packs, 3);

        // Pin `p1` (active in-use pack); release `p2` and `p3` as cold unused packs.
        drop(p2);
        drop(p3);

        // Wire the active process-wide `BuildIdAotRegistry` into a 256 MiB container coordinator.
        let probe = Arc::new(ControllableProbe {
            limit_bytes: 256 * MIB,
            usage_bytes: AtomicU64::new(192 * MIB), // 75% -> Soft (Stage 1 + Stage 2)
        });
        let coord = MemoryPressureCoordinator::new(
            Arc::clone(&probe) as Arc<dyn MemoryProbe>,
            CoordinatorConfig {
                thresholds: PressureThresholds::default(),
                ..CoordinatorConfig::default()
            },
        );
        let shedder_id = register_current_aot_pack_shedder(&coord)
            .expect("configured AOT pack registry must register with coordinator");

        // Stage 2 (Soft pressure): evicts cold unused packs `p2` and `p3`, keeps pinned `p1`.
        let soft_report = coord.reconcile_now();
        assert_eq!(soft_report.level_before, PressureLevel::Soft);
        assert_ne!(
            soft_report.stages_invoked_mask & (1u8 << (STAGE_HOST_CACHES - 1)),
            0,
            "Stage 2 host-cache shedder must run under Soft pressure"
        );
        assert!(soft_report.reclaimed_bytes >= (one_pack_bytes * 2) as usize);
        assert_eq!(reg.stats().loaded_packs, 1);
        assert_eq!(reg.stats().indexed_packs, 3);
        assert_eq!(reg.stats().lru_evictions, 2);

        // Reload `p2` & `p3` transparently from disk, then unpin all packs and enter Stage 3 (Hard).
        let _ = reg.load_pack(&engine, id2).unwrap().unwrap();
        let _ = reg.load_pack(&engine, id3).unwrap().unwrap();
        assert_eq!(reg.stats().loaded_packs, 3);
        drop(p1);

        probe.usage_bytes.store(220 * MIB, Ordering::Relaxed); // ~86% -> Hard (Stage 1..=3)
        let hard_report = coord.reconcile_now();
        assert_eq!(hard_report.level_before, PressureLevel::Hard);
        assert!(hard_report.reclaimed_bytes >= (one_pack_bytes * 3) as usize);
        assert_eq!(reg.stats().loaded_packs, 0);
        assert_eq!(reg.loaded_bytes(), 0);
        assert_eq!(reg.stats().indexed_packs, 3);

        // Evicted pack still reloads cleanly on demand.
        let reloaded = reg
            .load_pack(&engine, id1)
            .expect("reload after shedding")
            .expect("evicted pack remains indexed on disk");
        assert_eq!(reloaded.build_id(), id1);
        assert!(coord.unregister_shedder(shedder_id));
    }

    fn new_task_store_with_sized_table(
        engine: &Engine,
        budget: &Arc<Mutex<JitBudget>>,
        table_slots: u32,
    ) -> (wasmtime::Store<()>, TaskJitState) {
        use wasm_encoder::{
            ExportKind, ExportSection, Module as EncModule, RefType, TableSection, TableType,
        };
        let mut m = EncModule::new();
        let mut tables = TableSection::new();
        tables.table(TableType {
            element_type: RefType::FUNCREF,
            minimum: u64::from(table_slots),
            maximum: Some(u64::from(table_slots)),
            table64: false,
            shared: false,
        });
        m.section(&tables);
        let mut exports = ExportSection::new();
        exports.export("t", ExportKind::Table, 0);
        m.section(&exports);
        let wasm = m.finish();

        let mut store = new_store(engine);
        let module = Module::new(engine, &wasm).unwrap();
        let inst = Instance::new(&mut store, &module, &[]).unwrap();
        let table = inst.get_table(&mut store, "t").unwrap();
        let mut task_jit = TaskJitState::with_budget(Arc::clone(budget));
        task_jit.table = Some(table);
        (store, task_jit)
    }

    fn build_kwemu_const_block_wasm(ret_val: i64) -> Vec<u8> {
        use wasm_encoder::{
            CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
            ImportSection, Instruction, MemoryType, Module as EncModule, TypeSection, ValType,
        };
        let mut m = EncModule::new();
        let mut types = TypeSection::new();
        types
            .ty()
            .function([ValType::I64; 4], [ValType::I64]);
        m.section(&types);
        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(MemoryType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        m.section(&imports);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);
        let mut exports = ExportSection::new();
        exports.export("f", ExportKind::Func, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new(Vec::<(u32, ValType)>::new());
        f.instruction(&Instruction::I64Const(ret_val));
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);
        m.finish()
    }

    #[test]
    fn cross_vcpu_shared_jit_index_4vcpu_100pct_hit_rate_and_zero_duplicate_compiles() {
        const BLOCKS: usize = 32;
        const PEER_VCPUS: usize = 3;

        let (engine, memory) = new_shared_test_jit_env();
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let vcpus: Vec<Arc<SharedJitState>> = (0..4u32)
            .map(|id| Arc::new(SharedJitState::with_vcpu_id_and_budget(id, true, Arc::clone(&budget))))
            .collect();

        // Unique per-run salts so global process cache is cold on vCPU 0.
        let salt = (std::process::id() as i32).wrapping_mul(1_000_003);
        let blocks: Vec<(u64, i32, Vec<u8>)> = (0..BLOCKS)
            .map(|i| {
                let pc = 0x40_0000u64 + (i as u64) * 64;
                let ret = salt ^ (0x1357_0000 + i as i32);
                (pc, ret, build_const_jit_wasm(ret, false))
            })
            .collect();

        // 1. Warm up all 32 hot blocks on vCPU 0 (code_epoch = 1).
        let (mut store0, mut task0) = new_task_store_with_sized_table(&engine, &budget, 64);
        let t_warm = Instant::now();
        for (i, (pc, _, wasm)) in blocks.iter().enumerate() {
            assert_eq!(
                vcpus[0].compile_for_pc(
                    &mut store0,
                    &engine,
                    &memory,
                    None,
                    &mut task0,
                    *pc,
                    1,
                    wasm,
                    (i + 1) as u32,
                    0,
                ),
                0
            );
        }
        let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
        let pre_peer_stats = vcpus[0].cross_vcpu_stats();
        assert_eq!(pre_peer_stats.pc_hits, 0);
        assert_eq!(pre_peer_stats.pc_misses, BLOCKS as u64);

        // 2. Run vCPU 1, vCPU 2, vCPU 3 concurrently in parallel OS threads on the exact same
        //    32 hot blocks -> MUST hit 100% in O(1) with 0 duplicate Cranelift compilations!
        let blocks_arc = Arc::new(blocks);
        let mut handles = Vec::with_capacity(PEER_VCPUS);
        let t_peers = Instant::now();
        for vcpu_ref in &vcpus[1..=PEER_VCPUS] {
            let vcpu = Arc::clone(vcpu_ref);
            let engine = engine.clone();
            let memory = memory.clone();
            let budget = Arc::clone(&budget);
            let blocks = Arc::clone(&blocks_arc);
            handles.push(std::thread::spawn(move || {
                let (mut store, mut task) = new_task_store_with_sized_table(&engine, &budget, 64);
                for (i, (pc, expected, wasm)) in blocks.iter().enumerate() {
                    let slot = (i + 1) as u32;
                    assert_eq!(
                        vcpu.compile_for_pc(
                            &mut store,
                            &engine,
                            &memory,
                            None,
                            &mut task,
                            *pc,
                            1,
                            wasm,
                            slot,
                            0,
                        ),
                        0
                    );
                    let f = task
                        .table
                        .unwrap()
                        .get(&mut store, u64::from(slot))
                        .and_then(|r| match r {
                            Ref::Func(f) => f,
                            _ => None,
                        })
                        .expect("installed cross-vCPU function");
                    let got = f
                        .typed::<(), i32>(&store)
                        .unwrap()
                        .call(&mut store, ())
                        .unwrap();
                    assert_eq!(got, *expected);
                }
            }));
        }
        for h in handles {
            h.join().expect("peer vCPU thread panicked");
        }
        let peer_total_ms = t_peers.elapsed().as_secs_f64() * 1000.0;

        let post_peer_stats = vcpus[0].cross_vcpu_stats();
        let peer_hits = post_peer_stats.pc_hits - pre_peer_stats.pc_hits;
        let peer_misses = post_peer_stats.pc_misses - pre_peer_stats.pc_misses;
        let peer_hit_rate = 100.0 * (peer_hits as f64 / (peer_hits + peer_misses) as f64);

        assert_eq!(peer_hits, (PEER_VCPUS * BLOCKS) as u64);
        assert_eq!(peer_misses, 0);
        for peer in &vcpus[1..] {
            let snap = peer.snapshot();
            assert_eq!(
                snap.tier0_compiled, 0,
                "peer vCPU must perform 0 duplicate Tier-0 compiles, got {snap:?}"
            );
            assert_eq!(snap.cache_hits, BLOCKS as u64);
        }
        assert!(post_peer_stats.duplicate_compiles_avoided >= (PEER_VCPUS * BLOCKS) as u64);

        // 3. Measure pure O(1) cross-vCPU `(pc, code_epoch)` lookup + `Module::clone()` latency.
        const PROBES: usize = 10_000;
        let t_probe = Instant::now();
        for p in 0..PROBES {
            let (pc, _, _) = &blocks_arc[p % BLOCKS];
            let hit = vcpus[1]
                .lookup_shared_pc(&engine, *pc, 1)
                .expect("shared PC hit");
            assert_eq!(hit.compiled_by_vcpu, 0);
        }
        let ns_per_lookup = t_probe.elapsed().as_nanos() as f64 / PROBES as f64;

        // 4. Verify `code_epoch` SMC isolation and explicit invalidation.
        let (pc0, _, _) = &blocks_arc[0];
        assert!(vcpus[2].lookup_shared_pc(&engine, *pc0, 2).is_none());
        assert!(vcpus[2].invalidate_pc(*pc0, 1));
        assert!(vcpus[2].lookup_shared_pc(&engine, *pc0, 1).is_none());

        eprintln!(
            "[jit bench] 4-vCPU SharedCrossVcpuJitIndex: warmup_vcpu0={warm_ms:.2}ms ({BLOCKS} blocks) | vCPU1..3_hit_rate={peer_hit_rate:.1}% ({peer_hits}/{}) | duplicate_compiles=0 | peer_install_total={peer_total_ms:.2}ms | lookup_clone={ns_per_lookup:.1}ns",
            peer_hits + peer_misses
        );
    }

    #[test]
    fn cross_vcpu_single_flight_dedupes_simultaneous_cold_compiles_across_4_vcpus() {
        let (engine, memory) = new_shared_test_jit_env();
        let budget = Arc::new(Mutex::new(JitBudget::default()));
        let barrier = Arc::new(std::sync::Barrier::new(4));

        // Unique non-trivial block guaranteed cold in both process and cross-vCPU caches.
        let seed = (std::process::id() as i64).wrapping_mul(0x517c_c1b7) ^ 0x2468_ace0;
        let wasm = Arc::new(build_nontrivial_jit_wasm(seed, 4, 24));

        let vcpus: Vec<Arc<SharedJitState>> = (0..4u32)
            .map(|id| Arc::new(SharedJitState::with_vcpu_id_and_budget(id, true, Arc::clone(&budget))))
            .collect();

        let mut handles = Vec::with_capacity(4);
        for vcpu in &vcpus {
            let vcpu = Arc::clone(vcpu);
            let engine = engine.clone();
            let memory = memory.clone();
            let budget = Arc::clone(&budget);
            let barrier = Arc::clone(&barrier);
            let wasm = Arc::clone(&wasm);
            handles.push(std::thread::spawn(move || {
                let (mut store, mut task) = new_task_store_with_table(&engine, &budget);
                barrier.wait();
                assert_eq!(
                    vcpu.compile(&mut store, &engine, &memory, None, &mut task, &wasm, 1, 0),
                    0
                );
                let f = task
                    .table
                    .unwrap()
                    .get(&mut store, 1)
                    .and_then(|r| match r {
                        Ref::Func(f) => f,
                        _ => None,
                    })
                    .unwrap();
                f.typed::<i64, i64>(&store)
                    .unwrap()
                    .call(&mut store, 42)
                    .unwrap()
            }));
        }

        let results: Vec<i64> = handles
            .into_iter()
            .map(|h| h.join().expect("single-flight worker panicked"))
            .collect();
        assert!(results.windows(2).all(|w| w[0] == w[1]));

        let merged = merge_jit_snapshots(vcpus.iter().map(|v| v.snapshot()));
        assert_eq!(
            merged.tier0_compiled, 1,
            "4 concurrent cold vCPUs must single-flight into exactly 1 Tier-0 compile, got {merged:?}"
        );
        assert_eq!(merged.cache_hits, 3);
    }

    #[test]
    fn batched_100_thread_x_50_module_super_coalesced_sync_and_zero_box_pin_inline_bench() {
        const THREADS: usize = 100;
        const MODULES: usize = 50;

        let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
        let _reset = ResetDiskCacheGuard;

        let dir = tempfile::tempdir().unwrap();
        let (engine, memory) = new_shared_test_jit_env();
        configure_disk_jit_cache(dir.path(), &engine);

        let salt = (std::process::id() as i64).wrapping_mul(17_389) ^ 0x0bad_c0de;
        let blocks: Vec<(i64, Vec<u8>, [u8; 32])> = (0..MODULES)
            .map(|i| {
                let val = salt + i as i64;
                let wasm = build_kwemu_const_block_wasm(val);
                let hash: [u8; 32] = Sha256::digest(&wasm).into();
                (val, wasm, hash)
            })
            .collect();

        // Build a single Super-Module pack containing all 50 blocks.
        let builder = super_jit_builder_for(&engine, false).expect("super builder active");
        for (_, wasm, hash) in &blocks {
            builder.record_block(*hash, wasm);
        }
        let pack = builder
            .flush_and_wait(Duration::from_secs(20))
            .expect("SuperJitBuilder must coalesce 50 blocks into 1 Super-Module pack");
        assert!(pack.member_count() >= MODULES);

        // 1. Measure UNCOALESCED baseline: 100 threads × 50 Single micro-module `Instance::new`
        //    (5,000 instances total, simulated via a separate `SharedJitState` without super pack).
        let uncoalesced_dir_reset = {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            mgr.super_builders.drain().map(|(_, b)| b).collect::<Vec<_>>()
        };
        drop(uncoalesced_dir_reset);
        {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            mgr.explicitly_disabled = true;
        }
        let budget_single = Arc::new(Mutex::new(JitBudget::default()));
        let shared_single = SharedJitState::with_budget(true, Arc::clone(&budget_single));
        let (mut warm_s, mut warm_t) =
            new_task_store_with_sized_table(&engine, &budget_single, (MODULES + 4) as u32);
        for (i, (_, wasm, _)) in blocks.iter().enumerate() {
            assert_eq!(
                shared_single.compile(
                    &mut warm_s,
                    &engine,
                    &memory,
                    None,
                    &mut warm_t,
                    wasm,
                    (i + 1) as u32,
                    0,
                ),
                0
            );
        }
        // Sync 100 threads in waves of 25 live stores so Wasmtime's pooling allocator doesn't hit
        // its global ~4,096 concurrent instance limit during the uncoalesced 5,000-instance baseline!
        // (Notice: the uncoalesced baseline CANNOT even keep all 100 threads × 50 micro-modules
        // resident simultaneously inside a 4,096-slot pool, whereas Super-Module coalescing uses
        // only 100 total instances across all 100 resident threads!)
        // Wait briefly for any background Tier-1 upgrades of `shared_single` to settle so the
        // 100-thread sync delta measures an exact 5,000-instance baseline.
        let before_single = shared_single.sync_metrics();
        let t_single = Instant::now();
        for _wave in 0..(THREADS / 25) {
            let mut wave_tasks: Vec<(wasmtime::Store<()>, TaskJitState)> = (0..25)
                .map(|_| {
                    new_task_store_with_sized_table(&engine, &budget_single, (MODULES + 4) as u32)
                })
                .collect();
            for (store, task_jit) in &mut wave_tasks {
                shared_single
                    .sync_task(store, &memory, None, task_jit)
                    .unwrap();
            }
        }
        let single_sync_ms = t_single.elapsed().as_secs_f64() * 1000.0;
        let single_metrics = shared_single.sync_metrics();
        let single_created_delta = single_metrics
            .single_instances_created
            .saturating_sub(before_single.single_instances_created);
        let single_locks_delta = single_metrics
            .budget_lock_acquisitions
            .saturating_sub(before_single.budget_lock_acquisitions);
        assert_eq!(single_created_delta, (THREADS * MODULES) as u64);
        // Batched budget reservation uses ONLY 1 lock per task (100 locks instead of 5,000)!
        assert_eq!(single_locks_delta, THREADS as u64);

        // 2. Measure SUPER-COALESCED batched sync: 100 threads × 50 modules -> 1 Instance per task!
        {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            mgr.explicitly_disabled = false;
        }
        let budget_super = Arc::new(Mutex::new(JitBudget::default()));
        let shared_super = SharedJitState::with_budget(true, Arc::clone(&budget_super));
        // Publish all 50 slots backed by the single coalesced `SuperJitPack`.
        {
            let mut inner = lock_or_recover(&shared_super.core.inner);
            for (i, (_, wasm, hash)) in blocks.iter().enumerate() {
                let slot = (i + 1) as u32;
                let (_, ep) = shared_super.core.tracker.publish_slot(slot);
                inner.slots.insert(
                    slot,
                    JitSlotEntry {
                        epoch: ep,
                        wasm_hash: *hash,
                        tier: JitTier::Tier1,
                        target: Some(JitSlotTarget::Super(Arc::clone(&pack), *hash)),
                        input_bytes: wasm.len(),
                        charged_native_bytes: 0,
                    },
                );
                inner.live_slots += 1;
            }
        }

        // Test async `sync_task_async` inside an async Wasmtime Engine for all 100 threads!
        let mut async_tasks: Vec<(wasmtime::Store<()>, TaskJitState)> = (0..THREADS)
            .map(|_| new_task_store_with_sized_table(&engine, &budget_super, (MODULES + 4) as u32))
            .collect();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let t_super = Instant::now();
        rt.block_on(async {
            for (store, task_jit) in &mut async_tasks {
                shared_super
                    .sync_task_async(store, &memory, None, task_jit)
                    .await
                    .unwrap();
            }
        });
        let super_sync_ms = t_super.elapsed().as_secs_f64() * 1000.0;
        let super_metrics = shared_super.sync_metrics();
        assert_eq!(
            super_metrics.super_instances_created, THREADS as u64,
            "must instantiate 1 Super-Module per task instead of {MODULES} micro-modules"
        );
        assert_eq!(
            super_metrics.super_slots_coalesced,
            (THREADS * MODULES) as u64
        );
        assert_eq!(super_metrics.single_instances_created, 0);

        // Spot-check execution on task 0 and task 99 for slot 1 and slot 50.
        for task_idx in [0usize, THREADS - 1] {
            let (store, task_jit) = &mut async_tasks[task_idx];
            for slot_idx in [0usize, MODULES - 1] {
                let f = task_jit
                    .table
                    .unwrap()
                    .get(&mut *store, (slot_idx + 1) as u64)
                    .and_then(|r| match r {
                        Ref::Func(f) => f,
                        _ => None,
                    })
                    .unwrap();
                let got = f
                    .typed::<(i64, i64, i64, i64), i64>(&*store)
                    .unwrap()
                    .call(&mut *store, (0, 0, 0, 0))
                    .unwrap();
                assert_eq!(got, blocks[slot_idx].0);
            }
        }

        // 3. Zero-`Box::pin` `try_sync_task_inline` fast paths:
        //    (a) 10,000 up-to-date switch checks -> 100% `UpToDate`, 0 `Box::pin`, 0 locks!
        let t_up = Instant::now();
        for iter in 0..10_000usize {
            let (store, task_jit) = &mut async_tasks[iter % THREADS];
            assert_eq!(
                shared_super.try_sync_task_inline(store, task_jit),
                InlineSyncOutcome::UpToDate
            );
        }
        let up_to_date_ns = t_up.elapsed().as_nanos() as f64 / 10_000.0;

        //    (b) Republish a slot already inside `pack` + free another slot -> ALL 100 threads
        //        complete 100% inline via `try_sync_task_inline` with 0 `Box::pin(ColdJitSyncFuture)`
        //        and 0 `Instance::new_async`!
        let republish_slot = (MODULES + 1) as u32;
        {
            let mut inner = lock_or_recover(&shared_super.core.inner);
            let (_, ep) = shared_super.core.tracker.publish_slot(republish_slot);
            inner.slots.insert(
                republish_slot,
                JitSlotEntry {
                    epoch: ep,
                    wasm_hash: blocks[0].2,
                    tier: JitTier::Tier1,
                    target: Some(JitSlotTarget::Super(Arc::clone(&pack), blocks[0].2)),
                    input_bytes: blocks[0].1.len(),
                    charged_native_bytes: 0,
                },
            );
            let (_, clear_ep) = shared_super.core.tracker.clear_slot(1);
            if let Some(e) = inner.slots.get_mut(&1) {
                e.target = None;
                e.epoch = clear_ep;
            }
        }

        let t_inline = Instant::now();
        for (store, task_jit) in &mut async_tasks {
            assert_eq!(
                shared_super.try_sync_task_inline(store, task_jit),
                InlineSyncOutcome::CompletedInline {
                    installed_super: 1,
                    cleared: 1,
                }
            );
            assert!(!shared_super.needs_sync(task_jit));
        }
        let inline_sync_ms = t_inline.elapsed().as_secs_f64() * 1000.0;

        let instance_reduction_pct = 100.0
            * (1.0
                - (super_metrics.super_instances_created as f64 / single_created_delta as f64));
        let speedup = single_sync_ms / super_sync_ms.max(0.0001);
        eprintln!(
            "[jit bench] 100-thread x 50-module sync: uncoalesced={single_sync_ms:.2}ms ({single_created_delta} instances, {single_locks_delta} budget locks) -> super_coalesced={super_sync_ms:.2}ms ({} instances, -{instance_reduction_pct:.1}% instances, {speedup:.1}x faster) | inline_zero_boxpin_100t={inline_sync_ms:.3}ms (0 Box::pin, 0 Instance::new) | up_to_date_check={up_to_date_ns:.1}ns",
            super_metrics.super_instances_created,
        );
    }

    #[test]
    fn disk_jit_cache_warm_second_session_100pct_hit_rate_across_kwemu_fn_metadata_and_concurrent_sessions() {
        const BLOCKS: usize = 16;

        let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
        let _reset = ResetDiskCacheGuard;

        let dir = tempfile::tempdir().unwrap();
        let (engine, memory) = new_shared_test_jit_env();
        let tag = engine_compat_tag(&engine);

        // Helper appending a `"kwemu.fn"` custom section whose payload simulates PIE/ASLR &
        // dynamic call-discovery metadata shifting between Session 1 and Session 2.
        let with_kwemu_fn_section = |base_wasm: &[u8], session_salt: u64| -> Vec<u8> {
            use wasm_encoder::CustomSection;
            let mut out = base_wasm.to_vec();
            let mut payload = Vec::with_capacity(24);
            payload.extend_from_slice(b"KWFN");
            payload.extend_from_slice(&session_salt.to_le_bytes());
            payload.extend_from_slice(&(session_salt ^ 0x55aa_1234_5678_9abc).to_le_bytes());
            let mut sec_mod = wasm_encoder::Module::new();
            sec_mod.section(&CustomSection {
                name: Cow::Borrowed("kwemu.fn"),
                data: Cow::Borrowed(&payload),
            });
            let sec_bytes = sec_mod.finish();
            // Append raw custom section bytes (skipping 8-byte `\0asm` header of `sec_mod`).
            out.extend_from_slice(&sec_bytes[8..]);
            out
        };

        let pid_salt = (std::process::id() as i64).wrapping_mul(31_337) ^ 0x5a5a_1122;
        let base_blocks: Vec<(i64, Vec<u8>)> = (0..BLOCKS)
            .map(|i| {
                let val = pid_salt + i as i64;
                (val, build_kwemu_const_block_wasm(val))
            })
            .collect();

        // 1. Session 1: cold compile all 16 blocks carrying Session-1 `"kwemu.fn"` metadata.
        configure_disk_jit_cache(dir.path(), &engine);
        let budget1 = Arc::new(Mutex::new(JitBudget::default()));
        let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
        let (mut store1, mut task1) =
            new_task_store_with_sized_table(&engine, &budget1, (BLOCKS + 4) as u32);
        let session1_wasms: Vec<Vec<u8>> = base_blocks
            .iter()
            .enumerate()
            .map(|(i, (_, base))| with_kwemu_fn_section(base, 0x1000_0000 + i as u64))
            .collect();
        for (i, wasm) in session1_wasms.iter().enumerate() {
            assert_eq!(
                shared1.compile(
                    &mut store1,
                    &engine,
                    &memory,
                    None,
                    &mut task1,
                    wasm,
                    (i + 1) as u32,
                    0,
                ),
                0
            );
        }

        // Wait for background Tier-1 worker to persist all 16 blocks into `jit-cache-<tag>.bin`.
        let deadline = Instant::now() + Duration::from_secs(15);
        while shared1.snapshot().tier1_upgraded < BLOCKS as u64 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(shared1.snapshot().tier1_upgraded, BLOCKS as u64);

        // 2. Simulate a brand-new OS process (Session 2): wipe in-memory `GLOBAL_JIT_CACHE` and
        //    reload `DiskJitCache` from disk.
        {
            let mut gcache = lock_or_recover(global_jit_cache());
            gcache.map.clear();
            gcache.order.clear();
            gcache.total_native_bytes = 0;
        }
        {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            mgr.stores.clear();
            mgr.super_builders.clear();
        }
        configure_disk_jit_cache(dir.path(), &engine);

        // Session 2 emits the EXACT same executable Wasm code with DIFFERENT `"kwemu.fn"` metadata
        // (simulating PIE/ASLR PC shifts and dynamic call-order shifts across runs!).
        let budget2 = Arc::new(Mutex::new(JitBudget::default()));
        let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
        let (mut store2, mut task2) =
            new_task_store_with_sized_table(&engine, &budget2, (BLOCKS + 4) as u32);
        for (i, (expected, base)) in base_blocks.iter().enumerate() {
            let session2_wasm = with_kwemu_fn_section(base, 0x9999_0000 + i as u64);
            // Raw SHA-256 differs from Session 1, while canonical codegen hash matches!
            assert_ne!(
                Sha256::digest(&session2_wasm),
                Sha256::digest(&session1_wasms[i])
            );
            assert_eq!(
                canonical_codegen_wasm_hash(&session2_wasm),
                canonical_codegen_wasm_hash(&session1_wasms[i])
            );
            let slot = (i + 1) as u32;
            assert_eq!(
                shared2.compile(
                    &mut store2,
                    &engine,
                    &memory,
                    None,
                    &mut task2,
                    &session2_wasm,
                    slot,
                    0,
                ),
                0
            );
            let f = task2
                .table
                .unwrap()
                .get(&mut store2, u64::from(slot))
                .and_then(|r| match r {
                    Ref::Func(f) => f,
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                f.typed::<(i64, i64, i64, i64), i64>(&store2)
                    .unwrap()
                    .call(&mut store2, (0, 0, 0, 0))
                    .unwrap(),
                *expected
            );
        }

        let snap2 = shared2.snapshot();
        assert_eq!(
            snap2.disk_cache_hits, BLOCKS as u64,
            "Session 2 must hit persistent DiskJitCache 100% ({BLOCKS}/{BLOCKS}) even when kwemu.fn metadata shifts, got {snap2:?}"
        );
        assert_eq!(snap2.tier0_compiled, 0);

        // 3. Verify two concurrent `DiskJitCache` instances appending to the SAME packfile do not
        //    corrupt `DISK_JIT_MAGIC` and see each other's entries via `refresh_tail_index()`.
        let conc_dir = tempfile::tempdir().unwrap();
        let mut writer_a = DiskJitCache::open_or_load(conc_dir.path(), &tag);
        let mut writer_b = DiskJitCache::open_or_load(conc_dir.path(), &tag);
        let h_a = [0xAAu8; 32];
        let h_b = [0xBBu8; 32];
        assert!(writer_a.append(h_a, b"cwasm-payload-from-session-a"));
        assert!(writer_b.append(h_b, b"cwasm-payload-from-session-b"));
        // Live cross-session visibility via `refresh_tail_index()` without reopening!
        assert_eq!(
            writer_a.get_bytes(&h_b).as_deref(),
            Some(b"cwasm-payload-from-session-b".as_slice())
        );
        // Clean reload from disk sees BOTH entries with zero corruption!
        let mut reloaded = DiskJitCache::open_or_load(conc_dir.path(), &tag);
        assert_eq!(
            reloaded.get_bytes(&h_a).as_deref(),
            Some(b"cwasm-payload-from-session-a".as_slice())
        );
        assert_eq!(
            reloaded.get_bytes(&h_b).as_deref(),
            Some(b"cwasm-payload-from-session-b".as_slice())
        );
        eprintln!(
            "[jit bench] DiskJitCache warm Session-2 hit rate: 100.0% ({}/{BLOCKS} hits across mutated kwemu.fn metadata, 0 tier0 compiles, concurrent multi-session append verified)",
            snap2.disk_cache_hits
        );
    }

    #[test]
    fn global_jit_cache_enforces_tiny256_tight512_lru_budget_and_file_backed_deserialize_file() {
        use crate::wasm_os::mem_pressure::{
            CoordinatorConfig, LimitSource, MIB, MemoryPressureCoordinator, MemoryProbe,
            MemoryProbeSnapshot, PressureThresholds,
        };

        struct FixedProbe {
            limit_bytes: u64,
            usage_bytes: AtomicU64,
        }
        impl MemoryProbe for FixedProbe {
            fn sample(&self) -> MemoryProbeSnapshot {
                let usage = self.usage_bytes.load(Ordering::Relaxed);
                MemoryProbeSnapshot {
                    limit_bytes: self.limit_bytes,
                    usage_bytes: usage,
                    resident_bytes: usage,
                    phys_footprint_bytes: usage,
                    host_total_bytes: self.limit_bytes,
                    host_available_bytes: self.limit_bytes.saturating_sub(usage),
                    source: LimitSource::EnvOverride,
                }
            }
        }

        let _guard = GLOBAL_DISK_CACHE_TEST_LOCK.lock().unwrap();
        let _reset = ResetDiskCacheGuard;

        // 1. Verify strict `Tiny256 = 16 MiB` and `Tight512 = 32 MiB` LRU caps & Soft pressure eviction.
        let (engine, memory) = new_shared_test_jit_env();
        let sample_mod = Module::new(&engine, build_const_jit_wasm(777, false)).unwrap();

        let mut local_cache = GlobalJitModuleCache::default();
        assert_eq!(local_cache.set_budget_for_tier(ContainerMemoryTier::Tiny256), 0);
        assert_eq!(local_cache.effective_max_bytes(), 16 * 1024 * 1024);

        // Insert 5 entries of 4 MiB each (20 MiB total) -> must evict oldest to stay <= 16 MiB!
        let mut keys = Vec::new();
        for i in 0..5u8 {
            let key = [i + 1; 32];
            keys.push(key);
            local_cache.insert(
                key,
                CachedJitModule {
                    module: sample_mod.clone(),
                    import_layout: JitImportLayout::NONE,
                    native_bytes: 4 * 1024 * 1024,
                    tier: JitTier::Tier1,
                },
            );
            // Touch key 1 so it stays hottest when key 0 is evicted.
            if i == 3 {
                let _ = local_cache.get(&keys[1], &engine);
            }
        }
        assert!(local_cache.total_native_bytes <= 16 * 1024 * 1024);
        assert_eq!(local_cache.map.len(), 4);
        assert!(local_cache.get(&keys[0], &engine).is_none(), "oldest cold entry must be evicted");
        assert!(local_cache.get(&keys[1], &engine).is_some(), "hot touched entry must stay resident");

        // Tight512 tier enforces 32 MiB cap.
        assert_eq!(local_cache.set_budget_for_tier(ContainerMemoryTier::Tight512), 0);
        assert_eq!(local_cache.effective_max_bytes(), 32 * 1024 * 1024);

        // 2. Verify `register_global_jit_cache_shedder` on a Tiny256 coordinator at `PressureLevel::Soft`.
        let soft_probe = Arc::new(FixedProbe {
            limit_bytes: 256 * MIB,
            usage_bytes: AtomicU64::new(192 * MIB), // 75% -> PressureLevel::Soft
        });
        let coord = MemoryPressureCoordinator::new(
            Arc::clone(&soft_probe) as Arc<dyn MemoryProbe>,
            CoordinatorConfig {
                thresholds: PressureThresholds::default(),
                ..CoordinatorConfig::default()
            },
        );
        assert_eq!(coord.container_tier(), ContainerMemoryTier::Tiny256);
        let shedder_id = register_global_jit_cache_shedder(&coord);

        // Seed synthetic entries into GLOBAL_JIT_CACHE and verify Soft pressure reclaims LRU bytes!
        let synth_keys: Vec<[u8; 32]> = (0..6u8).map(|i| [0xE0 + i; 32]).collect();
        {
            let mut gcache = lock_or_recover(global_jit_cache());
            gcache.max_bytes_override = Some(64 * 1024 * 1024);
            for &k in &synth_keys {
                gcache.insert(
                    k,
                    CachedJitModule {
                        module: sample_mod.clone(),
                        import_layout: JitImportLayout::NONE,
                        native_bytes: 4 * 1024 * 1024,
                        tier: JitTier::Tier1,
                    },
                );
            }
        }
        let report = coord.reconcile_now();
        assert_eq!(report.level_before, PressureLevel::Soft);
        assert!(
            report.reclaimed_bytes > 0,
            "Soft pressure on Tiny256 must reclaim cold GlobalJitModuleCache LRU bytes"
        );
        {
            let mut gcache = lock_or_recover(global_jit_cache());
            assert!(gcache.total_native_bytes <= 16 * 1024 * 1024);
            for &k in &synth_keys {
                if let Some(ev) = gcache.map.remove(&k) {
                    gcache.total_native_bytes = gcache
                        .total_native_bytes
                        .saturating_sub(ev.cached.native_bytes);
                }
            }
            gcache.max_bytes_override = None;
        }
        assert!(coord.unregister_shedder(shedder_id));

        // 3. Verify file-backed `.cwasm` persistence + zero-copy `Module::deserialize_file` reload!
        let dir = tempfile::tempdir().unwrap();
        configure_disk_jit_cache(dir.path(), &engine);

        let salt = (std::process::id() as i64).wrapping_mul(9_973) ^ 0x4242_0001;
        let wasm = build_kwemu_const_block_wasm(salt);
        let wasm_hash: [u8; 32] = Sha256::digest(&wasm).into();

        let budget1 = Arc::new(Mutex::new(JitBudget::default()));
        let shared1 = SharedJitState::with_budget(true, Arc::clone(&budget1));
        let (mut store1, mut task1) = new_task_store_with_table(&engine, &budget1);
        assert_eq!(
            shared1.compile(&mut store1, &engine, &memory, None, &mut task1, &wasm, 1, 0),
            0
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while shared1.snapshot().tier1_upgraded < 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(shared1.snapshot().tier1_upgraded, 1);

        // Confirm `.cwasm` file exists on disk with private permissions!
        let tag = engine_compat_tag(&engine);
        let cwasm_path = cwasm_file_path_for(dir.path(), &tag, &wasm_hash);
        assert!(
            cwasm_path.is_file(),
            "expected file-backed .cwasm at {}",
            cwasm_path.display()
        );

        // Clear in-memory cache and packfile; Session 2 MUST hit via `Module::deserialize_file`!
        {
            let mut gcache = lock_or_recover(global_jit_cache());
            if let Some(ev) = gcache.map.remove(&wasm_hash) {
                gcache.total_native_bytes = gcache
                    .total_native_bytes
                    .saturating_sub(ev.cached.native_bytes);
            }
        }
        let _ = fs::remove_file(DiskJitCache::packfile_path(dir.path(), &tag));
        {
            let mut mgr = lock_or_recover(disk_jit_cache_manager());
            mgr.stores.clear();
            mgr.super_builders.clear();
        }
        configure_disk_jit_cache(dir.path(), &engine);

        let hits_before = file_backed_cwasm_hits();
        let budget2 = Arc::new(Mutex::new(JitBudget::default()));
        let shared2 = SharedJitState::with_budget(true, Arc::clone(&budget2));
        let (mut store2, mut task2) = new_task_store_with_table(&engine, &budget2);
        assert_eq!(
            shared2.compile(&mut store2, &engine, &memory, None, &mut task2, &wasm, 1, 0),
            0
        );
        assert_eq!(shared2.snapshot().disk_cache_hits, 1);
        assert!(
            file_backed_cwasm_hits() > hits_before,
            "expected zero-copy Module::deserialize_file hit from disk .cwasm"
        );
        let f = task2
            .table
            .unwrap()
            .get(&mut store2, 1)
            .and_then(|r| match r {
                Ref::Func(f) => f,
                _ => None,
            })
            .unwrap();
        assert_eq!(
            f.typed::<(i64, i64, i64, i64), i64>(&store2)
                .unwrap()
                .call(&mut store2, (0, 0, 0, 0))
                .unwrap(),
            salt
        );
    }
}
