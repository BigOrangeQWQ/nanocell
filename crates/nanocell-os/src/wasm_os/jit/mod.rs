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
use std::sync::atomic::{AtomicU64, Ordering};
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


mod cross_vcpu;
mod disk_cache;
mod probes;

#[allow(unused_imports)]
pub(crate) use cross_vcpu::{
    CrossVcpuCompiledSlot, CrossVcpuJitStats, CrossVcpuTarget, GuestCodeKey, InlineSyncOutcome,
    SharedCrossVcpuJitIndex, SyncMetricsSnapshot,
};
#[allow(unused_imports)]
pub(crate) use disk_cache::{
    aot_pack_registry, aot_pack_stats, configure_aot_pack_registry, configure_disk_jit_cache,
    lookup_aot_pack, register_aot_pack_shedder, register_current_aot_pack_shedder,
    super_jit_stats, super_jit_stats_for,
};
#[allow(unused_imports)]
use cross_vcpu::*;
#[allow(unused_imports)]
use disk_cache::*;
#[allow(unused_imports)]
use probes::*;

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

pub(crate) struct JitBudget {
    live_slots: usize,
    input_bytes: usize,
    native_bytes: usize,
    instances: usize,
    cross_vcpu_index: Arc<SharedCrossVcpuJitIndex>,
}

impl Default for JitBudget {
    fn default() -> Self {
        Self {
            live_slots: 0,
            input_bytes: 0,
            native_bytes: 0,
            instances: 0,
            cross_vcpu_index: Arc::new(SharedCrossVcpuJitIndex::new()),
        }
    }
}

impl JitBudget {
    fn accepts(&self, len: usize) -> bool {
        len > 0
            && len <= MAX_JIT_MODULE_BYTES
            && self.live_slots < MAX_LIVE_JIT_SLOTS
            && len <= MAX_JIT_INPUT_BYTES.saturating_sub(self.input_bytes)
            && self.instances < MAX_JIT_INSTANCES
            && self.native_bytes < MAX_JIT_NATIVE_BYTES
    }

    fn take_instance(&mut self) -> bool {
        if self.instances >= MAX_JIT_INSTANCES {
            return false;
        }
        self.instances += 1;
        true
    }

    /// Reserve up to `max_count` instance permits in a single mutex acquisition for batched sync.
    fn take_instances_up_to(&mut self, max_count: usize) -> usize {
        let avail = MAX_JIT_INSTANCES.saturating_sub(self.instances);
        let granted = max_count.min(avail);
        self.instances += granted;
        granted
    }

    fn release_instances(&mut self, count: usize) {
        self.instances = self.instances.saturating_sub(count);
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
mod tests;
