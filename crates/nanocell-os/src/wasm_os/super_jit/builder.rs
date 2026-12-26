use super::*;

// ---------------------------------------------------------------------------
// Background Batch Coalescer (`SuperJitBuilder`)
// ---------------------------------------------------------------------------

/// Configuration for the asynchronous [`SuperJitBuilder`] batch coalescer.
#[derive(Clone)]
pub struct SuperJitBuilderConfig {
    pub cache_dir: PathBuf,
    pub caps: u32,
    /// Minimum unique hot blocks collected before triggering a background Super-Module build.
    pub min_blocks: usize,
    /// Hard upper bound on unique blocks coalesced into a single Super-Module build.
    pub max_blocks: usize,
    /// Brief coalescing delay after reaching `min_blocks` so bursts merge into 1 `.super.cwasm`.
    pub coalesce_window: Duration,
    /// Linking options forwarded to [`link_super_module`].
    pub link_options: SuperLinkOptions,
    /// Maximum persisted packs kept on disk for `(compat_tag, caps)`.
    pub max_packs_on_disk: usize,
    /// Whether to verify `.super.cwasm` SHA-256 on initial startup discovery.
    pub verify_sha256_on_load: bool,
    /// Strict byte ceiling for total in-memory cached `.super.cwasm` packs + accumulated inputs
    /// (`<= 16 MiB` on `Tiny256`, `<= 32 MiB` on `Tight512`, `64 MiB` on `Medium`, `128 MiB` on `Large`).
    pub max_cache_bytes: usize,
    /// Optional memory pressure coordinator used for automatic Stage 2 (`STAGE_HOST_CACHES`)
    /// LRU eviction at `PressureLevel::Soft (70%)`.
    pub memory_coordinator: Option<Arc<MemoryPressureCoordinator>>,
}

impl std::fmt::Debug for SuperJitBuilderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SuperJitBuilderConfig")
            .field("cache_dir", &self.cache_dir)
            .field("caps", &self.caps)
            .field("min_blocks", &self.min_blocks)
            .field("max_blocks", &self.max_blocks)
            .field("coalesce_window", &self.coalesce_window)
            .field("link_options", &self.link_options)
            .field("max_packs_on_disk", &self.max_packs_on_disk)
            .field("verify_sha256_on_load", &self.verify_sha256_on_load)
            .field("max_cache_bytes", &self.max_cache_bytes)
            .field("has_memory_coordinator", &self.memory_coordinator.is_some())
            .finish()
    }
}

impl SuperJitBuilderConfig {
    /// Construct a tier-aware configuration automatically sized to the active host/container
    /// memory tier from [`global_memory_coordinator`].
    pub fn new(cache_dir: PathBuf, caps: u32) -> Self {
        let coord = Arc::clone(global_memory_coordinator());
        Self::for_coordinator(cache_dir, caps, coord)
    }

    /// Construct a configuration bound to an explicit [`MemoryPressureCoordinator`] for
    /// tier-aware cache budgets and automatic `PressureLevel::Soft (70%)` LRU eviction.
    pub fn for_coordinator(
        cache_dir: PathBuf,
        caps: u32,
        coordinator: Arc<MemoryPressureCoordinator>,
    ) -> Self {
        let tier = coordinator.container_tier();
        let mut cfg = Self::for_tier(cache_dir, caps, tier);
        cfg.memory_coordinator = Some(coordinator);
        cfg
    }

    /// Construct a configuration sized for a specific [`ContainerMemoryTier`] without binding a
    /// coordinator (useful for deterministic tier policy tests).
    pub fn for_tier(cache_dir: PathBuf, caps: u32, tier: ContainerMemoryTier) -> Self {
        let (max_blocks, max_packs_on_disk) = match tier {
            ContainerMemoryTier::Tiny256 => (128, 2),
            ContainerMemoryTier::Tight512 => (256, 3),
            ContainerMemoryTier::Medium | ContainerMemoryTier::Large => {
                (DEFAULT_MAX_COALESCE_BLOCKS, DEFAULT_MAX_PACKS_PER_KEY)
            }
        };
        Self {
            cache_dir,
            caps,
            min_blocks: DEFAULT_MIN_COALESCE_BLOCKS,
            max_blocks,
            coalesce_window: Duration::from_millis(DEFAULT_COALESCE_WINDOW_MS),
            link_options: SuperLinkOptions::default(),
            max_packs_on_disk,
            verify_sha256_on_load: false,
            max_cache_bytes: super_cache_budget_bytes_for_tier(tier),
            memory_coordinator: None,
        }
    }
}

/// Snapshot of [`SuperJitBuilder`] background coalescing and build activity.
#[derive(Debug, Clone, Default)]
pub struct SuperJitBuilderStats {
    pub blocks_recorded: u64,
    pub blocks_deduped: u64,
    pub blocks_skipped_oversized: u64,
    pub builds_started: u64,
    pub builds_succeeded: u64,
    pub builds_failed: u64,
    pub total_link_ms: f64,
    pub total_precompile_ms: f64,
    pub last_pack_members: usize,
    pub last_pack_cwasm_bytes: u64,
    pub pending_blocks: usize,
    pub warm_pack_loaded: bool,
    pub fn_groups_detected: usize,
    pub fragments_reassembled: usize,
    pub functions_stitched: usize,
    pub hot_cold_outlined_fns: usize,
    pub intra_fn_hops_eliminated: usize,
    pub aot_seeded_modules: u64,
    pub coalesce_epochs: u64,
    pub cache_budget_bytes: usize,
    pub cached_bytes: usize,
    pub lru_evictions: u64,
    pub lru_evicted_bytes: u64,
    pub file_backed_loads: u64,
}

/// Alias for [`SuperJitBuilderStats`] exposing unified Super-JIT telemetry.
pub type SuperJitStats = SuperJitBuilderStats;

/// Optional callback invoked on the background worker thread whenever a new [`SuperJitPack`]
/// finishes compiling and is published.
pub type PackReadyCallback = Arc<dyn Fn(Arc<SuperJitPack>) + Send + Sync>;

pub(super) struct CachedInputEntry {
    pub(super) module: InputModule,
    pub(super) last_used_seq: u64,
}

pub(super) struct CachedPackEntry {
    pub(super) pack: Arc<SuperJitPack>,
    pub(super) bytes: usize,
    pub(super) last_used_seq: u64,
}

pub(super) struct BuilderSharedState {
    /// All unique relocatable blocks, fragments, and seeded offline AOT modules accumulated
    /// for the current Super-Module generation, each tagged with an LRU recency sequence.
    pub(super) accumulated: Vec<CachedInputEntry>,
    pub(super) accumulated_bytes: usize,
    pub(super) seen_hashes: HashSet<[u8; 32]>,
    /// File-backed `SuperJitPack` LRU cache bounded by `max_cache_bytes`.
    pub(super) pack_lru: VecDeque<CachedPackEntry>,
    pub(super) pack_cache_bytes: usize,
    pub(super) lru_clock: u64,
    pub(super) max_cache_bytes: usize,
    /// Live per-function fragment registry driving continuous iterative `fn` coalescing.
    pub(super) fn_registry: FnCoalesceRegistry,
    pub(super) fn_remerge_pending: bool,
    pub(super) aot_seeded_count: usize,
    pub(super) pending_new_blocks: usize,
    pub(super) next_compile_idx: usize,
    pub(super) flush_requested: bool,
    pub(super) building: bool,
    pub(super) shutdown: bool,
    pub(super) latest_pack: Option<Arc<SuperJitPack>>,
    pub(super) stats: SuperJitBuilderStats,
}

impl BuilderSharedState {
    #[inline]
    pub(super) fn next_lru_seq(&mut self) -> u64 {
        self.lru_clock = self.lru_clock.wrapping_add(1);
        self.lru_clock
    }

    #[inline]
    pub(super) fn total_cached_bytes(&self) -> usize {
        self.accumulated_bytes.saturating_add(self.pack_cache_bytes)
    }

    #[inline]
    pub(super) fn sync_cached_bytes_stat(&mut self) {
        self.stats.cached_bytes = self.total_cached_bytes();
    }

    pub(super) fn insert_pack(&mut self, pack: Arc<SuperJitPack>) {
        let bytes = pack.manifest.cwasm_bytes.min(usize::MAX as u64) as usize;
        let seq = self.next_lru_seq();
        if let Some(pos) = self
            .pack_lru
            .iter()
            .position(|entry| entry.pack.pack_key == pack.pack_key)
        {
            if let Some(mut existing) = self.pack_lru.remove(pos) {
                self.pack_cache_bytes = self.pack_cache_bytes.saturating_sub(existing.bytes);
                existing.pack = Arc::clone(&pack);
                existing.bytes = bytes;
                existing.last_used_seq = seq;
                self.pack_cache_bytes = self.pack_cache_bytes.saturating_add(bytes);
                self.pack_lru.push_back(existing);
            }
        } else {
            self.pack_cache_bytes = self.pack_cache_bytes.saturating_add(bytes);
            self.pack_lru.push_back(CachedPackEntry {
                pack: Arc::clone(&pack),
                bytes,
                last_used_seq: seq,
            });
        }
        self.latest_pack = Some(pack);
        self.enforce_budget();
    }

    pub(super) fn evict_one_lru_pack(&mut self, allow_evict_latest: bool) -> usize {
        let latest_key = self.latest_pack.as_ref().map(|p| p.pack_key.as_str());
        let candidate_idx = self
            .pack_lru
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                allow_evict_latest || Some(entry.pack.pack_key.as_str()) != latest_key
            })
            .min_by_key(|(_, entry)| entry.last_used_seq)
            .map(|(idx, _)| idx);

        let Some(idx) = candidate_idx else {
            return 0;
        };
        let Some(removed) = self.pack_lru.remove(idx) else {
            return 0;
        };
        self.pack_cache_bytes = self.pack_cache_bytes.saturating_sub(removed.bytes);
        if self
            .latest_pack
            .as_ref()
            .is_some_and(|p| p.pack_key == removed.pack.pack_key)
        {
            self.latest_pack = self
                .pack_lru
                .iter()
                .max_by_key(|entry| entry.last_used_seq)
                .map(|entry| Arc::clone(&entry.pack));
        }
        self.stats.lru_evictions = self.stats.lru_evictions.saturating_add(1);
        self.stats.lru_evicted_bytes = self
            .stats
            .lru_evicted_bytes
            .saturating_add(removed.bytes as u64);
        self.sync_cached_bytes_stat();
        removed.bytes
    }

    pub(super) fn evict_one_lru_input(&mut self) -> usize {
        // Evict least-recently-used non-AOT inputs first, then LRU seeded AOT inputs if needed.
        let idx = self
            .accumulated
            .iter()
            .enumerate()
            .filter(|(_, entry)| !entry.module.is_aot_seed)
            .min_by_key(|(_, entry)| entry.last_used_seq)
            .or_else(|| {
                self.accumulated
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, entry)| entry.last_used_seq)
            })
            .map(|(idx, _)| idx);

        let Some(idx) = idx else {
            return 0;
        };
        let removed = self.accumulated.remove(idx);
        let bytes = removed.module.wasm_bytes.len();
        self.accumulated_bytes = self.accumulated_bytes.saturating_sub(bytes);
        self.seen_hashes.remove(&removed.module.sha256);
        if removed.module.is_aot_seed {
            self.aot_seeded_count = self.aot_seeded_count.saturating_sub(1);
        }
        if self.pending_new_blocks > 0 {
            self.pending_new_blocks = self.pending_new_blocks.min(self.accumulated.len());
            self.stats.pending_blocks = self.pending_new_blocks;
        }
        self.stats.lru_evictions = self.stats.lru_evictions.saturating_add(1);
        self.stats.lru_evicted_bytes = self.stats.lru_evicted_bytes.saturating_add(bytes as u64);
        self.sync_cached_bytes_stat();
        bytes
    }

    pub(super) fn enforce_budget(&mut self) -> usize {
        if self.total_cached_bytes() <= self.max_cache_bytes {
            self.sync_cached_bytes_stat();
            return 0;
        }
        let excess = self.total_cached_bytes().saturating_sub(self.max_cache_bytes);
        self.evict_lru_bytes(excess)
    }

    pub(super) fn evict_lru_bytes(&mut self, target_bytes: usize) -> usize {
        if target_bytes == 0 {
            return 0;
        }
        let mut reclaimed = 0usize;
        // 1. Evict older non-active file-backed packs first.
        while reclaimed < target_bytes {
            let freed = self.evict_one_lru_pack(false);
            if freed == 0 {
                break;
            }
            reclaimed = reclaimed.saturating_add(freed);
        }
        // 2. Evict least-recently-used accumulated raw `.wasm` inputs.
        while reclaimed < target_bytes {
            let freed = self.evict_one_lru_input();
            if freed == 0 {
                break;
            }
            reclaimed = reclaimed.saturating_add(freed);
        }
        // 3. Under heavy pressure or oversized pack, evict even the latest pack so its `.super.cwasm`
        //    can `munmap` cleanly once no live `Store` holds it.
        while reclaimed < target_bytes {
            let freed = self.evict_one_lru_pack(true);
            if freed == 0 {
                break;
            }
            reclaimed = reclaimed.saturating_add(freed);
        }
        self.sync_cached_bytes_stat();
        reclaimed
    }
}

/// Non-blocking background Super-Module batch coalescer for Tier-1 hot blocks.
///
/// vCPU threads call [`Self::record_block`] in O(1) without blocking; once at least
/// `min_blocks` unique blocks arrive (and after the brief `coalesce_window` settles), a
/// single low-priority background thread (`nanocell-os-super-jit`) links all accumulated
/// blocks, precompiles one `.super.cwasm`, writes it atomically to disk, and publishes the
/// mmap-backed `Arc<SuperJitPack>` atomically.
pub struct SuperJitBuilder {
    pub(super) shared: Arc<(Mutex<BuilderSharedState>, Condvar)>,
    pub(super) generation: Arc<AtomicU64>,
    pub(super) max_blocks: usize,
    pub(super) min_blocks: usize,
    pub(super) max_cache_bytes: usize,
    pub(super) memory_coordinator: Option<Arc<MemoryPressureCoordinator>>,
    pub(super) shedder_id: Option<ShedderId>,
    pub(super) worker: Option<JoinHandle<()>>,
}

impl SuperJitBuilder {
    /// Spawn a background [`SuperJitBuilder`] worker thread, eagerly discovering and zero-copy
    /// loading any existing matching `.super.cwasm` pack in `config.cache_dir`.
    pub fn spawn(
        engine: Engine,
        config: SuperJitBuilderConfig,
        on_ready: Option<PackReadyCallback>,
    ) -> Result<Self> {
        let min_blocks = config.min_blocks.max(1);
        let max_blocks = config.max_blocks.max(min_blocks);
        let max_cache_bytes = config.max_cache_bytes.max(1);
        let memory_coordinator = config.memory_coordinator.clone();

        // Warm startup discovery: zero-copy `Module::deserialize_file` of the best cached pack.
        let warm_pack = SuperJitPack::load_best_matching(
            &config.cache_dir,
            &engine,
            config.caps,
            config.verify_sha256_on_load,
        )
        .ok()
        .flatten()
        .map(Arc::new);

        let mut initial_stats = SuperJitBuilderStats {
            cache_budget_bytes: max_cache_bytes,
            ..SuperJitBuilderStats::default()
        };
        let mut state = BuilderSharedState {
            accumulated: Vec::new(),
            accumulated_bytes: 0,
            seen_hashes: HashSet::new(),
            pack_lru: VecDeque::new(),
            pack_cache_bytes: 0,
            lru_clock: 0,
            max_cache_bytes,
            fn_registry: FnCoalesceRegistry::default(),
            fn_remerge_pending: false,
            aot_seeded_count: 0,
            pending_new_blocks: 0,
            next_compile_idx: 0,
            flush_requested: false,
            building: false,
            shutdown: false,
            latest_pack: None,
            stats: SuperJitBuilderStats::default(),
        };

        let initial_gen = if let Some(pack) = warm_pack {
            initial_stats.warm_pack_loaded = true;
            initial_stats.file_backed_loads = 1;
            initial_stats.last_pack_members = pack.member_count();
            initial_stats.last_pack_cwasm_bytes = pack.manifest.cwasm_bytes;
            state.stats = initial_stats;
            state.insert_pack(pack);
            if state.latest_pack.is_some() { 1 } else { 0 }
        } else {
            state.stats = initial_stats;
            0
        };

        let shared = Arc::new((Mutex::new(state), Condvar::new()));
        let generation = Arc::new(AtomicU64::new(initial_gen));

        // Register automatic Stage 2 (`STAGE_HOST_CACHES`) LRU eviction at `PressureLevel::Soft (70%)`.
        let shedder_id = memory_coordinator.as_ref().map(|coord| {
            let weak_shared = Arc::downgrade(&shared);
            coord.register_shedder_fn(STAGE_HOST_CACHES, "super_jit_cache", move |target_bytes| {
                let Some(shared) = weak_shared.upgrade() else {
                    return 0;
                };
                let mut st = lock_or_recover(&shared.0);
                st.evict_lru_bytes(target_bytes)
            })
        });

        let worker_shared = Arc::clone(&shared);
        let worker_gen = Arc::clone(&generation);
        let worker = std::thread::Builder::new()
            .name("nanocell-os-super-jit".to_string())
            .spawn(move || {
                set_super_jit_background_qos();
                run_super_jit_worker(
                    engine,
                    config,
                    min_blocks,
                    max_blocks,
                    worker_shared,
                    worker_gen,
                    on_ready,
                );
            })
            .context("failed to spawn nanocell-os-super-jit worker thread")?;

        Ok(Self {
            shared,
            generation,
            max_blocks,
            min_blocks,
            max_cache_bytes,
            memory_coordinator,
            shedder_id,
            worker: Some(worker),
        })
    }

    /// Lock-free generation counter bumped whenever a new [`SuperJitPack`] is published.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Return the configured strict byte budget for this builder's Super-JIT cache.
    #[inline]
    pub fn cache_budget_bytes(&self) -> usize {
        self.max_cache_bytes
    }

    /// Return the current total bytes tracked across cached packs and accumulated inputs.
    pub fn cached_bytes(&self) -> usize {
        lock_or_recover(&self.shared.0).total_cached_bytes()
    }

    /// Evict least-recently-used Super-JIT entries until at least `target_bytes` have been freed.
    pub fn evict_lru_bytes(&self, target_bytes: usize) -> usize {
        let mut st = lock_or_recover(&self.shared.0);
        st.evict_lru_bytes(target_bytes)
    }

    /// Return the latest mmap-backed [`SuperJitPack`] (warm-loaded or background-built),
    /// refreshing its LRU recency.
    pub fn latest_pack(&self) -> Option<Arc<SuperJitPack>> {
        let mut st = lock_or_recover(&self.shared.0);
        let pack = st.latest_pack.clone();
        if let Some(ref p) = pack {
            let seq = st.next_lru_seq();
            if let Some(entry) = st
                .pack_lru
                .iter_mut()
                .find(|entry| entry.pack.pack_key == p.pack_key)
            {
                entry.last_used_seq = seq;
            }
        }
        pack
    }

    /// Record a Tier-1 relocatable JIT block or `"kwemu.fn"` fragment without blocking the
    /// calling vCPU.
    ///
    /// Automatically updates [`FnCoalesceRegistry`] when `"kwemu.fn"` metadata is present and
    /// triggers continuous iterative re-stitching when a function group gains new fragments.
    /// Enforces the tier-aware `max_cache_bytes` budget and trims LRU entries under
    /// `PressureLevel::Soft` (`>= 70%`).
    /// Returns `true` if newly enqueued, or `false` if deduplicated, oversized, or capped.
    pub fn record_block(&self, wasm_hash: [u8; 32], wasm_bytes: &[u8]) -> bool {
        if wasm_bytes.is_empty()
            || wasm_bytes.len() > MAX_SUPER_INPUT_MODULE_BYTES
            || wasm_bytes.len() > self.max_cache_bytes
        {
            lock_or_recover(&self.shared.0).stats.blocks_skipped_oversized += 1;
            return false;
        }
        // Lightweight custom-section scan outside the lock so vCPUs never hold the mutex
        // during Wasm section header iteration.
        let fn_meta = parse_fn_meta_from_wasm(wasm_bytes).ok().flatten();
        let soft_pressure = self
            .memory_coordinator
            .as_ref()
            .is_some_and(|c| c.cached_level() >= PressureLevel::Soft);

        let mut st = lock_or_recover(&self.shared.0);
        if st.shutdown {
            return false;
        }
        if st.seen_hashes.contains(&wasm_hash) {
            let seq = st.next_lru_seq();
            if let Some(entry) = st
                .accumulated
                .iter_mut()
                .find(|entry| entry.module.sha256 == wasm_hash)
            {
                entry.last_used_seq = seq;
            }
            st.stats.blocks_deduped += 1;
            return false;
        }
        if soft_pressure && st.total_cached_bytes() >= self.max_cache_bytes / 2 {
            let target = wasm_bytes
                .len()
                .max(st.total_cached_bytes().saturating_sub(self.max_cache_bytes / 2));
            let _ = st.evict_lru_bytes(target);
        }
        // Keep room for `max_blocks` online JIT blocks independent of any seeded AOT modules.
        let online_count = st.accumulated.len().saturating_sub(st.aot_seeded_count);
        if online_count >= self.max_blocks {
            return false;
        }
        let compile_idx = st.next_compile_idx;
        st.next_compile_idx += 1;
        let seq = st.next_lru_seq();
        st.seen_hashes.insert(wasm_hash);
        st.accumulated_bytes = st.accumulated_bytes.saturating_add(wasm_bytes.len());
        st.accumulated.push(CachedInputEntry {
            module: InputModule::from_hash_and_bytes(wasm_hash, wasm_bytes.to_vec(), compile_idx),
            last_used_seq: seq,
        });
        st.stats.blocks_recorded += 1;
        let _ = st.enforce_budget();

        let mut trigger_fn_remerge = false;
        if let Some(ref meta) = fn_meta {
            let (should_remerge, _) =
                st.fn_registry
                    .record_fragment(wasm_hash, meta, wasm_bytes.len());
            st.stats.fn_groups_detected = st
                .fn_registry
                .groups
                .values()
                .filter(|g| g.fragment_hashes.len() >= 2)
                .count();
            if should_remerge {
                trigger_fn_remerge = true;
            }
        }

        // Only count as pending if not already covered by the active pack.
        let already_in_pack = st
            .latest_pack
            .as_ref()
            .is_some_and(|p| p.contains_hash(&wasm_hash));
        if !already_in_pack {
            st.pending_new_blocks += 1;
            st.stats.pending_blocks = st.pending_new_blocks;
            if trigger_fn_remerge {
                st.fn_remerge_pending = true;
            }
            if st.pending_new_blocks >= self.min_blocks
                || st.fn_remerge_pending
                || online_count + 1 >= self.max_blocks
            {
                self.shared.1.notify_all();
            }
        }
        true
    }

    /// Record a `"kwemu.fn"` fragment or legacy relocatable JIT block into the continuous
    /// coalescing pipeline (explicit alias of [`Self::record_block`]).
    pub fn record_fragment_or_block(&self, wasm_hash: [u8; 32], wasm_bytes: &[u8]) -> bool {
        self.record_block(wasm_hash, wasm_bytes)
    }

    /// Seed an offline Whole-ELF AOT Wasm module into this builder so subsequent Super-Module
    /// epochs merge the offline AOT module and dynamically discovered online JIT blocks /
    /// stitched functions into ONE unified `.super.cwasm` sharing one `VMContext`,
    /// `env.memory`, `env.guest_va`, and `env.table`.
    pub fn seed_aot_module(&self, wasm_hash: [u8; 32], wasm_bytes: &[u8]) -> bool {
        if wasm_bytes.is_empty()
            || wasm_bytes.len() > MAX_SUPER_AOT_MODULE_BYTES
            || wasm_bytes.len() > self.max_cache_bytes
        {
            lock_or_recover(&self.shared.0).stats.blocks_skipped_oversized += 1;
            return false;
        }
        let mut st = lock_or_recover(&self.shared.0);
        if st.shutdown {
            return false;
        }
        if st.seen_hashes.contains(&wasm_hash) {
            let seq = st.next_lru_seq();
            if let Some(entry) = st
                .accumulated
                .iter_mut()
                .find(|entry| entry.module.sha256 == wasm_hash)
            {
                entry.last_used_seq = seq;
            }
            st.stats.blocks_deduped += 1;
            return false;
        }
        let compile_idx = st.next_compile_idx;
        st.next_compile_idx += 1;
        let seq = st.next_lru_seq();
        st.seen_hashes.insert(wasm_hash);
        st.accumulated_bytes = st.accumulated_bytes.saturating_add(wasm_bytes.len());
        st.accumulated.push(CachedInputEntry {
            module: InputModule::from_aot_hash_and_bytes(
                wasm_hash,
                wasm_bytes.to_vec(),
                compile_idx,
            ),
            last_used_seq: seq,
        });
        st.aot_seeded_count += 1;
        st.stats.aot_seeded_modules += 1;
        let _ = st.enforce_budget();

        let already_in_pack = st
            .latest_pack
            .as_ref()
            .is_some_and(|p| p.contains_hash(&wasm_hash));
        if !already_in_pack {
            st.pending_new_blocks += 1;
            st.stats.pending_blocks = st.pending_new_blocks;
            if st.pending_new_blocks >= self.min_blocks {
                self.shared.1.notify_all();
            }
        }
        true
    }

    /// Convenience wrapper computing SHA-256 and calling [`Self::seed_aot_module`].
    pub fn seed_aot_wasm(&self, wasm_bytes: &[u8]) -> bool {
        self.seed_aot_module(sha256_raw(wasm_bytes), wasm_bytes)
    }

    /// Convenience wrapper computing SHA-256 and calling [`Self::record_block`].
    pub fn record_wasm(&self, wasm_bytes: &[u8]) -> bool {
        self.record_block(sha256_raw(wasm_bytes), wasm_bytes)
    }

    /// Snapshot the current [`FnGroupRecord`] for `fn_entry_pc` (if tracked).
    pub fn fn_group_snapshot(&self, fn_entry_pc: u64) -> Option<FnGroupRecord> {
        lock_or_recover(&self.shared.0)
            .fn_registry
            .groups
            .get(&fn_entry_pc)
            .cloned()
    }

    /// Return the total number of distinct `fn_entry_pc` groups currently tracked.
    pub fn fn_group_count(&self) -> usize {
        lock_or_recover(&self.shared.0).fn_registry.groups.len()
    }

    /// Wake the background worker immediately if any unbuilt blocks are pending.
    pub fn trigger_build(&self) {
        let mut st = lock_or_recover(&self.shared.0);
        if st.pending_new_blocks > 0 || st.fn_remerge_pending {
            st.flush_requested = true;
            self.shared.1.notify_all();
        }
    }

    /// Request an immediate build of any pending blocks and wait up to `timeout` for the
    /// background worker to publish the resulting pack.
    pub fn flush_and_wait(&self, timeout: Duration) -> Option<Arc<SuperJitPack>> {
        let deadline = Instant::now() + timeout;
        let mut st = lock_or_recover(&self.shared.0);
        if st.pending_new_blocks > 0 || st.fn_remerge_pending {
            st.flush_requested = true;
            self.shared.1.notify_all();
        }
        while (st.pending_new_blocks > 0 || st.fn_remerge_pending || st.building) && !st.shutdown {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, timed_out) = condvar_wait_timeout(&self.shared.1, st, deadline - now);
            st = guard;
            if timed_out {
                break;
            }
        }
        st.latest_pack.clone()
    }

    /// Convenience alias for [`Self::flush_and_wait`] returning `true` when a pack is published.
    pub fn flush_now(&self, timeout: Duration) -> bool {
        self.flush_and_wait(timeout).is_some()
    }

    /// Return a point-in-time telemetry snapshot of background coalescing and builds.
    pub fn stats(&self) -> SuperJitBuilderStats {
        lock_or_recover(&self.shared.0).stats.clone()
    }
}

impl Drop for SuperJitBuilder {
    fn drop(&mut self) {
        if let (Some(coord), Some(id)) = (&self.memory_coordinator, self.shedder_id.take()) {
            let _ = coord.unregister_shedder(id);
        }
        {
            let mut st = lock_or_recover(&self.shared.0);
            st.shutdown = true;
            self.shared.1.notify_all();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

pub(super) fn run_super_jit_worker(
    engine: Engine,
    config: SuperJitBuilderConfig,
    min_blocks: usize,
    max_blocks: usize,
    shared: Arc<(Mutex<BuilderSharedState>, Condvar)>,
    generation: Arc<AtomicU64>,
    on_ready: Option<PackReadyCallback>,
) {
    let compat_tag = super_engine_compat_tag(&engine);
    loop {
        // 1. Wait until shutdown, flush_requested, continuous fn re-merge, or `pending_new_blocks >= min_blocks`.
        let snapshot: Vec<InputModule> = {
            let mut st = lock_or_recover(&shared.0);
            while !st.shutdown
                && !(st.flush_requested && (st.pending_new_blocks > 0 || st.fn_remerge_pending))
                && !st.fn_remerge_pending
                && st.pending_new_blocks < min_blocks
            {
                st = condvar_wait(&shared.1, st);
            }
            if st.shutdown {
                break;
            }

            // 2. Coalescing grace window so rapid bursts (e.g. awk loop compiling 139 blocks or
            //    multiple sibling fragments arriving together) merge into a single Super-Module.
            let online_count = st.accumulated.len().saturating_sub(st.aot_seeded_count);
            if !st.flush_requested
                && !config.coalesce_window.is_zero()
                && online_count < max_blocks
            {
                let deadline = Instant::now() + config.coalesce_window;
                while !st.shutdown
                    && !st.flush_requested
                    && st.accumulated.len().saturating_sub(st.aot_seeded_count) < max_blocks
                {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (guard, timed_out) = condvar_wait_timeout(&shared.1, st, deadline - now);
                    st = guard;
                    if timed_out {
                        break;
                    }
                }
                if st.shutdown {
                    break;
                }
            }

            if (st.pending_new_blocks == 0 && !st.fn_remerge_pending) || st.accumulated.is_empty() {
                st.flush_requested = false;
                st.fn_remerge_pending = false;
                continue;
            }

            st.building = true;
            st.flush_requested = false;
            st.fn_remerge_pending = false;
            st.pending_new_blocks = 0;
            st.stats.pending_blocks = 0;
            st.stats.builds_started += 1;
            st.accumulated
                .iter()
                .map(|entry| entry.module.clone())
                .collect()
        };

        // 3. Link + reassemble fragments + precompile + atomically save + zero-copy deserialize OUTSIDE the lock!
        let build_res = SuperJitPack::build_and_save(
            &config.cache_dir,
            &engine,
            config.caps,
            &snapshot,
            &config.link_options,
        );
        drop(snapshot);

        let ready_pack = {
            let mut st = lock_or_recover(&shared.0);
            match build_res {
                Ok((pack, precompile_ms)) => {
                    st.stats.builds_succeeded += 1;
                    st.stats.coalesce_epochs += 1;
                    st.stats.file_backed_loads += 1;
                    st.stats.total_link_ms += pack.manifest.stats.link_ms;
                    st.stats.total_precompile_ms += precompile_ms;
                    st.stats.last_pack_members = pack.member_count();
                    st.stats.last_pack_cwasm_bytes = pack.manifest.cwasm_bytes;
                    st.stats.fn_groups_detected = pack.manifest.stats.fn_groups_detected;
                    st.stats.fragments_reassembled = pack.manifest.stats.fragments_reassembled;
                    st.stats.functions_stitched = pack.manifest.stats.functions_stitched;
                    st.stats.hot_cold_outlined_fns = pack.manifest.stats.hot_cold_outlined_fns;
                    st.stats.intra_fn_hops_eliminated = pack.manifest.stats.intra_fn_hops_eliminated;
                    st.stats.aot_seeded_modules = pack.manifest.stats.aot_seeded_modules as u64;
                    st.fn_registry.mark_epoch_published();
                    let arc_pack = Arc::new(pack);
                    st.insert_pack(Arc::clone(&arc_pack));
                    generation.fetch_add(1, Ordering::Release);
                    st.latest_pack.clone()
                }
                Err(_) => {
                    st.stats.builds_failed += 1;
                    None
                }
            }
        };

        if let Some(pack) = ready_pack {
            if config.max_packs_on_disk > 0 {
                let _ = SuperJitPack::prune_old_packs(
                    &config.cache_dir,
                    &compat_tag,
                    config.caps,
                    config.max_packs_on_disk,
                );
            }
            if let Some(ref cb) = on_ready {
                cb(pack);
            }
        }

        {
            let mut st = lock_or_recover(&shared.0);
            st.building = false;
            shared.1.notify_all();
        }
    }
}

