use super::*;

// ---------------------------------------------------------------------------
// Cross-vCPU Sharded Shared JIT Index (`SharedCrossVcpuJitIndex`)
// ---------------------------------------------------------------------------

/// Number of cache-line-aligned shards in [`SharedCrossVcpuJitIndex`] (power of two).
pub(super) const CROSS_VCPU_INDEX_SHARDS: usize = 32;
/// Bounded per-shard entry cap (`32 * 512 = 16_384` live hot entries, matching `MAX_LIVE_JIT_SLOTS`).
pub(super) const MAX_CROSS_VCPU_ENTRIES_PER_SHARD: usize = 512;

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
    pub(super) fn engine(&self) -> &Engine {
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
pub(super) struct CrossVcpuShard {
    pub(super) by_pc: HashMap<GuestCodeKey, CrossVcpuCompiledSlot>,
    pub(super) pc_order: VecDeque<GuestCodeKey>,
    pub(super) by_hash: HashMap<[u8; 32], CrossVcpuCompiledSlot>,
    pub(super) hash_order: VecDeque<[u8; 32]>,
    pub(super) pc_keys_by_hash: HashMap<[u8; 32], Vec<GuestCodeKey>>,
}

impl CrossVcpuShard {
    pub(super) fn insert_pc(&mut self, key: GuestCodeKey, entry: CrossVcpuCompiledSlot) {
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

    pub(super) fn insert_hash(&mut self, hash: [u8; 32], entry: CrossVcpuCompiledSlot) {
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

pub(super) struct SingleFlightEntry {
    pub(super) done: bool,
    pub(super) result: Option<CrossVcpuCompiledSlot>,
}

pub(super) struct SingleFlightSlot {
    pub(super) state: Mutex<SingleFlightEntry>,
    pub(super) cv: Condvar,
}

impl SingleFlightSlot {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(SingleFlightEntry {
                done: false,
                result: None,
            }),
            cv: Condvar::new(),
        }
    }

    pub(super) fn complete(&self, result: Option<CrossVcpuCompiledSlot>) {
        let mut st = lock_or_recover(&self.state);
        st.result = result;
        st.done = true;
        self.cv.notify_all();
    }

    pub(super) fn wait(&self) -> Option<CrossVcpuCompiledSlot> {
        let mut st = lock_or_recover(&self.state);
        while !st.done {
            st = condvar_wait(&self.cv, st);
        }
        st.result.clone()
    }
}

pub(super) enum SingleFlightRole<'a> {
    Leader(SingleFlightLeaderGuard<'a>),
    Follower(Arc<SingleFlightSlot>),
    Reentrant,
}

pub(super) struct SingleFlightLeaderGuard<'a> {
    pub(super) index: &'a SharedCrossVcpuJitIndex,
    pub(super) hash: [u8; 32],
    pub(super) slot: Arc<SingleFlightSlot>,
    pub(super) completed: bool,
}

impl SingleFlightLeaderGuard<'_> {
    pub(super) fn finish(mut self, result: Option<CrossVcpuCompiledSlot>) {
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
pub(super) type SingleFlightMap = HashMap<[u8; 32], (ThreadId, Arc<SingleFlightSlot>)>;

pub(crate) struct SharedCrossVcpuJitIndex {
    pub(super) shards: Box<[RwLock<CrossVcpuShard>]>,
    pub(super) single_flight: Mutex<SingleFlightMap>,
    pub(super) pc_hits: AtomicU64,
    pub(super) pc_misses: AtomicU64,
    pub(super) hash_hits: AtomicU64,
    pub(super) hash_misses: AtomicU64,
    pub(super) inserts: AtomicU64,
    pub(super) tier1_upgrades: AtomicU64,
    pub(super) single_flight_waits: AtomicU64,
    pub(super) duplicate_compiles_avoided: AtomicU64,
    pub(super) invalidations: AtomicU64,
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
    pub(super) fn pc_shard_idx(key: GuestCodeKey) -> usize {
        let mixed = key
            .guest_pc
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ key.code_epoch.wrapping_mul(0xbf58_476d_1ce4_e5b9).rotate_left(17);
        (mixed as usize) & (CROSS_VCPU_INDEX_SHARDS - 1)
    }

    #[inline]
    pub(super) fn hash_shard_idx(hash: &[u8; 32]) -> usize {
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
    pub(super) fn acquire_single_flight(&self, wasm_hash: [u8; 32]) -> SingleFlightRole<'_> {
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
pub(super) fn resolve_or_compile_jit_module_shared(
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
pub(super) struct SyncMetrics {
    pub(super) sync_calls: AtomicU64,
    pub(super) sync_up_to_date: AtomicU64,
    pub(super) sync_inline_completed: AtomicU64,
    pub(super) sync_async_executed: AtomicU64,
    pub(super) super_instances_created: AtomicU64,
    pub(super) super_slots_coalesced: AtomicU64,
    pub(super) single_instances_created: AtomicU64,
    pub(super) slots_cleared: AtomicU64,
    pub(super) budget_lock_acquisitions: AtomicU64,
}

impl SyncMetrics {
    #[allow(dead_code)]
    pub(super) fn snapshot(&self) -> SyncMetricsSnapshot {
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

