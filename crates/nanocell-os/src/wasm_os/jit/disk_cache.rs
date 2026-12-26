use super::*;

// ---------------------------------------------------------------------------
// Persistent Disk JIT Cache
// ---------------------------------------------------------------------------

pub(super) fn fnv1a_64_record(hash: &[u8; 32], len: u32, payload: &[u8]) -> u64 {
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

pub(super) fn open_private_read_file(path: &Path) -> std::io::Result<File> {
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

pub(super) fn open_private_append_file(path: &Path) -> std::io::Result<File> {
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

pub(super) fn truncate_private_file(path: &Path, new_len: u64) {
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
pub(super) struct DiskJitIndexEntry {
    pub(super) offset: u64,
    pub(super) len: u32,
    pub(super) checksum: u64,
}

pub(super) struct DiskJitCache {
    pub(super) path: PathBuf,
    pub(super) read_file: Option<File>,
    pub(super) entries: HashMap<[u8; 32], DiskJitIndexEntry>,
    pub(super) file_bytes: usize,
    pub(super) initialized_header: bool,
    pub(super) writable: bool,
}

impl DiskJitCache {
    pub(super) fn packfile_path(cache_root: &Path, compat_tag: &str) -> PathBuf {
        cache_root.join(format!("jit-cache-{compat_tag}.bin"))
    }

    pub(super) fn open_or_load(cache_root: &Path, compat_tag: &str) -> Self {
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
    pub(super) fn refresh_tail_index(&mut self) {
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

    pub(super) fn get_bytes(&mut self, hash: &[u8; 32]) -> Option<Vec<u8>> {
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

    pub(super) fn remove_in_memory(&mut self, hash: &[u8; 32]) {
        self.entries.remove(hash);
    }

    pub(super) fn append(&mut self, hash: [u8; 32], cwasm_bytes: &[u8]) -> bool {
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
pub(super) struct DiskJitCacheManager {
    pub(super) configured_root: Option<PathBuf>,
    pub(super) explicitly_disabled: bool,
    pub(super) stores: HashMap<String, DiskJitCache>,
    pub(super) super_builders: HashMap<(String, bool), Arc<SuperJitBuilder>>,
}

impl DiskJitCacheManager {
    pub(super) fn resolve_root(&mut self) -> Option<PathBuf> {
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

    pub(super) fn store_for_engine_mut(&mut self, engine: &Engine) -> Option<&mut DiskJitCache> {
        let root = self.resolve_root()?;
        let tag = engine_compat_tag(engine);
        Some(
            self.stores
                .entry(tag.clone())
                .or_insert_with(|| DiskJitCache::open_or_load(&root, &tag)),
        )
    }
}

pub(super) fn disk_jit_cache_manager() -> &'static Mutex<DiskJitCacheManager> {
    static MGR: OnceLock<Mutex<DiskJitCacheManager>> = OnceLock::new();
    MGR.get_or_init(|| Mutex::new(DiskJitCacheManager::default()))
}

pub(super) fn super_jit_enabled() -> bool {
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

pub(super) fn super_jit_caps(has_hw_mmu: bool) -> u32 {
    let mut caps =
        CAP_AVAILABLE | CAP_MEM32 | CAP_SHARED | CAP_TABLE | probed_shared_engine_caps();
    if has_hw_mmu {
        caps |= CAP_HW_MMU;
    }
    caps as u32
}

pub(super) fn super_jit_builder_for_inner(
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

pub(super) fn super_jit_builder_for(engine: &Engine, has_hw_mmu: bool) -> Option<Arc<SuperJitBuilder>> {
    super_jit_builder_for_inner(engine, has_hw_mmu, None).map(|(b, _)| b)
}

pub(super) fn accumulate_super_jit_stats(dst: &mut SuperJitStats, src: &SuperJitStats) {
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
pub(super) struct DiscoveredAotSeed {
    pub(super) wasm_bytes: Vec<u8>,
    pub(super) requires_hw_mmu: bool,
}

#[derive(Default)]
pub(super) struct AotPackRegistryManager {
    pub(super) configured_dir: Option<PathBuf>,
    pub(super) registry: Option<Arc<BuildIdAotRegistry>>,
    pub(super) global_shedder_id: Option<ShedderId>,
    pub(super) seeds: Arc<Vec<DiscoveredAotSeed>>,
}

pub(super) fn aot_pack_registry_manager() -> &'static Mutex<AotPackRegistryManager> {
    static MGR: OnceLock<Mutex<AotPackRegistryManager>> = OnceLock::new();
    MGR.get_or_init(|| Mutex::new(AotPackRegistryManager::default()))
}

pub(super) fn resolve_aot_pack_dir(cache_root: &Path) -> Option<PathBuf> {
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

pub(super) fn sha256_hex_bytes(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub(super) fn read_bounded_aot_wasm_file(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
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
pub(super) fn inspect_and_normalize_aot_seed_wasm(mut bytes: Vec<u8>) -> Option<DiscoveredAotSeed> {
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
pub(super) fn discover_aot_super_seeds(dir: &Path) -> Vec<DiscoveredAotSeed> {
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

pub(super) fn seed_matching_super_builders(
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
pub(super) fn canonical_codegen_wasm_hash(wasm_bytes: &[u8]) -> Option<[u8; 32]> {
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

pub(super) fn hash32_hex(hash: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in hash {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub(super) fn cwasm_file_path_for(cache_root: &Path, compat_tag: &str, key: &[u8; 32]) -> PathBuf {
    cache_root
        .join(format!("jit-cwasm-{compat_tag}"))
        .join(format!("{}.cwasm", hash32_hex(key)))
}

/// Atomically persist a precompiled `.cwasm` artifact to `<cache_root>/jit-cwasm-<tag>/<hash>.cwasm`
/// with private `0600` permissions so [`Module::deserialize_file`] can map it as clean,
/// OS-reclaimable read-only file cache instead of pinning anonymous RAM.
pub(super) fn write_private_cwasm_atomic(path: &Path, precompiled: &[u8]) -> std::io::Result<()> {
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
pub(super) fn try_load_file_backed_cwasm(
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
pub(super) fn persist_and_load_file_backed_cwasm(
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

pub(super) fn try_load_from_disk_cache(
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

pub(super) fn persist_tier1_to_disk_cache(engine: &Engine, cache_key: [u8; 32], precompiled: &[u8]) {
    let mut mgr = lock_or_recover(disk_jit_cache_manager());
    if let Some(store) = mgr.store_for_engine_mut(engine) {
        store.append(cache_key, precompiled);
    }
}

