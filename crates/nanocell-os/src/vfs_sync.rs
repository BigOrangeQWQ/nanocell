//! Bidirectional incremental staging mirror between a Nanocell [`SharedVfs`] subtree and a
//! private host directory for host-process **Native OS Backend** execution, plus `PolicyVfs`
//! host path derivation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nanocell_engine::SharedVfs;
use nanocell_vfs::{
    FileType, FsAccessLevel, MkdirOptions, RmOptions, VfsChangeOp, VfsRwLock, VfsStat,
    WriteFileOptions, is_normalized_subpath_or_equal, normalize_path, run_transaction,
};
use sha2::{Digest, Sha256};

use crate::config::{OsError, OsFsPolicy, OsResult};

const MAX_STAGE_DEPTH: usize = 64;
const MAX_STAGE_ENTRIES: usize = 100_000;
const MAX_STAGE_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_DELTA_CHANGES: usize = 1024;

#[cfg(unix)]
const RACY_CLEAN_MARGIN: Duration = Duration::from_millis(50);
#[cfg(not(unix))]
const RACY_CLEAN_MARGIN: Duration = Duration::from_secs(2);

/// Host file stat fingerprint used to skip redundant SHA-256 hashing on unchanged non-racy files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostFileFp {
    len: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    ctime_sec: i64,
    ctime_nsec: u32,
    dev: u64,
    ino: u64,
}

/// Cached VFS entry metadata used to skip redundant `vfs.read_file` + SHA-256 during `sync_out`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum VfsEntryStamp {
    Dir {
        mode: u32,
    },
    Symlink {
        target: String,
    },
    File {
        ino: i64,
        rev: i64,
        size: u64,
        mtime_ms: i64,
        ctime_ms: i64,
        mode: u32,
        hash: [u8; 32],
    },
}

impl VfsEntryStamp {
    fn to_entry_meta(&self) -> EntryMeta {
        match self {
            Self::Dir { mode } => EntryMeta {
                kind: EntryKind::Dir,
                mode: *mode,
            },
            Self::Symlink { target } => EntryMeta {
                kind: EntryKind::Symlink {
                    target: target.clone(),
                },
                mode: 0o777,
            },
            Self::File { mode, hash, .. } => EntryMeta {
                kind: EntryKind::File {
                    hash: *hash,
                    host_fp: None,
                },
                mode: *mode,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryKind {
    Dir,
    File {
        hash: [u8; 32],
        host_fp: Option<HostFileFp>,
    },
    Symlink {
        target: String,
    },
    Skipped,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EntryMeta {
    kind: EntryKind,
    mode: u32,
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn read_file_bounded(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.len() > MAX_STAGE_FILE_BYTES {
        return Ok(None);
    }
    let file = fs::File::open(path)?;
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(4 * 1024 * 1024));
    let mut limited = file.take(MAX_STAGE_FILE_BYTES + 1);
    limited.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STAGE_FILE_BYTES {
        return Ok(None);
    }
    Ok(Some(bytes))
}

fn system_time_to_sec_nsec(t: SystemTime) -> (i64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            (-(d.as_secs() as i64), d.subsec_nanos())
        }
    }
}

fn sec_nsec_to_system_time(sec: i64, nsec: u32) -> Option<SystemTime> {
    if sec >= 0 {
        UNIX_EPOCH.checked_add(Duration::new(sec as u64, nsec))
    } else {
        UNIX_EPOCH.checked_sub(Duration::new(sec.unsigned_abs(), nsec))
    }
}

fn host_file_fp(meta: &fs::Metadata) -> Option<HostFileFp> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(HostFileFp {
            len: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec().max(0) as u32,
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec().max(0) as u32,
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        let (mtime_sec, mtime_nsec) = system_time_to_sec_nsec(meta.modified().ok()?);
        Some(HostFileFp {
            len: meta.len(),
            mtime_sec,
            mtime_nsec,
            ctime_sec: 0,
            ctime_nsec: 0,
            dev: 0,
            ino: 0,
        })
    }
}

/// Returns the cached SHA-256 digest when `meta` matches `prev`'s host stat fingerprint, mode,
/// and is strictly older than the racy-clean margin before `last_sync_wall`.
fn try_reuse_host_hash(
    fp: HostFileFp,
    cur_mode: u32,
    prev: Option<&EntryMeta>,
    last_sync_wall: Option<SystemTime>,
    now: SystemTime,
) -> Option<[u8; 32]> {
    if fp.len > MAX_STAGE_FILE_BYTES {
        return None;
    }
    let prev = prev?;
    let EntryKind::File {
        hash,
        host_fp: Some(prev_fp),
    } = prev.kind
    else {
        return None;
    };
    if prev_fp != fp {
        return None;
    }
    #[cfg(unix)]
    if (prev.mode & 0o777) != (cur_mode & 0o777) {
        return None;
    }
    #[cfg(not(unix))]
    let _ = cur_mode;

    let sync_wall = last_sync_wall?;
    let mtime_sys = sec_nsec_to_system_time(fp.mtime_sec, fp.mtime_nsec)?;
    let safe_after = mtime_sys.checked_add(RACY_CLEAN_MARGIN)?;
    if safe_after <= sync_wall && safe_after <= now {
        Some(hash)
    } else {
        None
    }
}

fn vfs_file_stamp_matches(
    st: &VfsStat,
    prev: Option<&VfsEntryStamp>,
    last_sync_epoch_ms: Option<i64>,
) -> Option<[u8; 32]> {
    let VfsEntryStamp::File {
        ino,
        rev,
        size,
        mtime_ms,
        ctime_ms,
        mode,
        hash,
    } = prev?
    else {
        return None;
    };
    if st.ino != *ino
        || st.rev != *rev
        || st.size != *size
        || st.mtime_ms != *mtime_ms
        || st.ctime_ms != *ctime_ms
        || (st.mode & 0o7777) != *mode
    {
        return None;
    }
    // `rev > 0` is strictly monotonic on every SqliteVfs/MemoryVfs mutation (exact match).
    // For `rev == 0` (e.g. OverlayVfs lower host files), require mtime to be safely past racy window.
    if st.rev > 0 {
        return Some(*hash);
    }
    let sync_ms = last_sync_epoch_ms?;
    if st.mtime_ms.saturating_add(1_000) <= sync_ms {
        Some(*hash)
    } else {
        None
    }
}

fn dir_is_readonly_host(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o700) != 0o700
    }
    #[cfg(not(unix))]
    {
        meta.permissions().readonly()
    }
}

pub(crate) fn rel_from_prefix<'a>(guest_path: &'a str, prefix: &str) -> Option<&'a str> {
    if !is_normalized_subpath_or_equal(guest_path, prefix) {
        return None;
    }
    if guest_path == prefix {
        return Some("");
    }
    if prefix == "/" {
        Some(guest_path.trim_start_matches('/'))
    } else {
        guest_path.get(prefix.len() + 1..)
    }
}

fn join_guest(base: &str, rel: &str) -> String {
    if rel.is_empty() {
        return base.to_string();
    }
    if base == "/" {
        format!("/{rel}")
    } else {
        format!("{base}/{rel}")
    }
}

/// Safely join a `/`-delimited relative guest path onto `base`, rejecting traversal (`..`),
/// NUL bytes, Windows drive prefixes/backslashes, or any non-normal path component.
pub(crate) fn join_host_rel(base: &Path, rel: &str) -> OsResult<PathBuf> {
    let mut out = base.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." || seg.contains('\0') {
            return Err(OsError::invalid_arg(format!(
                "unsafe relative path segment '{seg}' in '{rel}'"
            )));
        }
        #[cfg(windows)]
        if seg.contains('\\') || seg.contains(':') {
            return Err(OsError::invalid_arg(format!(
                "Windows-unsafe path segment '{seg}' in '{rel}'"
            )));
        }
        let mut comps = Path::new(seg).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) => out.push(seg),
            _ => {
                return Err(OsError::invalid_arg(format!(
                    "non-normal path segment '{seg}' in '{rel}'"
                )));
            }
        }
    }
    Ok(out)
}

/// Verify that no existing component along `base -> target` (inclusive of parents, optionally
/// inclusive of `target` itself) is a symlink or Windows NTFS reparse point.
fn ensure_no_reparse_ancestors(base: &Path, rel: &str) -> OsResult<()> {
    let mut cur = base.to_path_buf();
    let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() <= 1 {
        return Ok(());
    }
    for seg in &segs[..segs.len() - 1] {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && is_symlink_or_reparse(&meta)
        {
            return Err(OsError::runtime(format!(
                "refusing to traverse symlink/reparse point ancestor {cur:?} inside OS stage dir"
            )));
        }
    }
    Ok(())
}

/// Host filesystem allow/deny path sets derived from a session's `PolicyVfs` rules relative to
/// `host_work_dir` (corresponding to `vfs_base_prefix`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedHostPolicyPaths {
    pub read_only_paths: Vec<PathBuf>,
    pub writable_paths: Vec<PathBuf>,
    pub deny_paths: Vec<PathBuf>,
    pub workspace_read_only: bool,
    pub workspace_access: FsAccessLevel,
    /// Deduplicated per-path rules sorted shallowest-to-deepest so child rules override parents.
    pub ordered_rules: Vec<(PathBuf, FsAccessLevel)>,
}

impl Default for DerivedHostPolicyPaths {
    fn default() -> Self {
        Self {
            read_only_paths: Vec::new(),
            writable_paths: Vec::new(),
            deny_paths: Vec::new(),
            workspace_read_only: false,
            workspace_access: FsAccessLevel::Rw,
            ordered_rules: Vec::new(),
        }
    }
}

/// Derive host-side `ro`, `rw`, and `deny` path constraints from `policy` relative to
/// `host_work_dir` (mapped to `vfs_base_prefix`), preserving `PolicyVfs` longest-prefix and
/// first-match precedence for duplicate prefixes.
pub fn derive_host_policy_paths(
    policy: &OsFsPolicy,
    host_work_dir: &Path,
    vfs_base_prefix: &str,
) -> DerivedHostPolicyPaths {
    let norm_base = normalize_path(vfs_base_prefix).unwrap_or_else(|_| "/work".to_string());
    let mut workspace_access = policy.default_access;
    let mut best_covering_len = 0usize;

    // First-match deduplication on normalized guest prefix (matching `CompiledFsPolicy`).
    let mut seen_prefixes: BTreeSet<String> = BTreeSet::new();
    let mut child_rules: Vec<(usize, String, PathBuf, FsAccessLevel)> = Vec::new();

    for rule in &policy.rules {
        let Ok(norm_rule) = normalize_path(&rule.prefix) else {
            continue;
        };
        if !seen_prefixes.insert(norm_rule.clone()) {
            continue;
        }
        if is_normalized_subpath_or_equal(&norm_base, &norm_rule)
            && norm_rule.len() > best_covering_len
        {
            best_covering_len = norm_rule.len();
            workspace_access = rule.access;
        }
        if let Some(rel) = rel_from_prefix(&norm_rule, &norm_base)
            && !rel.is_empty()
            && let Ok(target) = join_host_rel(host_work_dir, rel)
        {
            let depth = rel.split('/').filter(|s| !s.is_empty()).count();
            child_rules.push((depth, norm_rule, target, rule.access));
        }
    }

    child_rules.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut ro = Vec::new();
    let mut rw = Vec::new();
    let mut deny = Vec::new();
    let mut ordered_rules = Vec::with_capacity(child_rules.len());

    for (_, _, target, access) in child_rules {
        match access {
            FsAccessLevel::Deny | FsAccessLevel::List => deny.push(target.clone()),
            FsAccessLevel::Ro => ro.push(target.clone()),
            FsAccessLevel::Rw => rw.push(target.clone()),
        }
        ordered_rules.push((target, access));
    }

    DerivedHostPolicyPaths {
        read_only_paths: ro,
        writable_paths: rw,
        deny_paths: deny,
        workspace_read_only: !matches!(workspace_access, FsAccessLevel::Rw),
        workspace_access,
        ordered_rules,
    }
}

/// Incremental bidirectional directory mirror between a Nanocell VFS subtree and a private
/// host staging directory.
pub struct VfsStageMirror {
    stage_dir: PathBuf,
    vfs_base_prefix: String,
    last_snapshot: BTreeMap<String, EntryMeta>,
    last_vfs_stamps: BTreeMap<String, VfsEntryStamp>,
    readonly_dirs: BTreeSet<String>,
    last_vfs_rev: Option<i64>,
    last_vfs_weak: Option<Weak<VfsRwLock<Box<dyn nanocell_vfs::Vfs>>>>,
    last_sync_wall: Option<SystemTime>,
    /// Stat fingerprint of `self.stage_dir` root directory after the last clean sync,
    /// used to detect external root-level creations/deletions in O(1).
    last_stage_root_fp: Option<HostFileFp>,
    /// Strictly monotonic flag set to `true` the first time `stage_dir()` is handed out.
    /// Never cleared back to `false`, so once any caller or sandbox process holds a path into
    /// `stage_dir`, every subsequent `sync_out` verifies host files and heals in-place edits
    /// (including post-`sync_in` external writes or failed-exec rollbacks).
    stage_dir_exposed: AtomicBool,
    synced_once: bool,
    disposed: bool,
}

impl VfsStageMirror {
    /// Create a new private (`0o700` on Unix) staging directory mirroring `vfs_base_prefix`.
    pub fn new(vfs_base_prefix: &str) -> OsResult<Self> {
        let norm_prefix = normalize_path(vfs_base_prefix)
            .map_err(|e| OsError::invalid_arg(format!("invalid vfsBasePrefix: {e}")))?;
        let base = tempfile::Builder::new()
            .prefix("nanocell-os-stage-")
            .tempdir()
            .map_err(|e| OsError::runtime(format!("create OS stage dir failed: {e}")))?
            .keep();
        let stage_dir = canonicalize_clean(&base);
        Ok(Self {
            stage_dir,
            vfs_base_prefix: norm_prefix,
            last_snapshot: BTreeMap::new(),
            last_vfs_stamps: BTreeMap::new(),
            readonly_dirs: BTreeSet::new(),
            last_vfs_rev: None,
            last_vfs_weak: None,
            last_sync_wall: None,
            last_stage_root_fp: None,
            stage_dir_exposed: AtomicBool::new(false),
            synced_once: false,
            disposed: false,
        })
    }

    pub fn stage_dir(&self) -> &Path {
        self.stage_dir_exposed.store(true, AtomicOrdering::Release);
        &self.stage_dir
    }

    #[inline]
    fn current_stage_root_fp(&self) -> Option<HostFileFp> {
        fs::symlink_metadata(&self.stage_dir)
            .ok()
            .and_then(|m| host_file_fp(&m))
    }

    #[inline]
    fn stage_root_unchanged(&self) -> bool {
        matches!(
            (self.last_stage_root_fp, self.current_stage_root_fp()),
            (Some(prev), Some(cur)) if prev == cur
        )
    }

    #[inline]
    fn last_sync_epoch_ms(&self) -> Option<i64> {
        self.last_sync_wall.map(|t| {
            let (sec, nsec) = system_time_to_sec_nsec(t);
            sec.saturating_mul(1_000)
                .saturating_add((nsec / 1_000_000) as i64)
        })
    }

    #[inline]
    fn is_same_vfs(&self, vfs: &SharedVfs) -> bool {
        self.last_vfs_weak
            .as_ref()
            .is_some_and(|w| w.strong_count() > 0 && std::ptr::eq(w.as_ptr(), Arc::as_ptr(vfs)))
    }

    /// Materialize the current VFS subtree (`vfs_base_prefix`) into `stage_dir`, updating only
    /// changed entries and pruning deleted ones.
    pub fn sync_out(&mut self, vfs: &SharedVfs) -> OsResult<()> {
        let last_sync_ms = self.last_sync_epoch_ms();
        let same_vfs = self.is_same_vfs(vfs);
        let mut next_vfs_stamps: BTreeMap<String, VfsEntryStamp> = BTreeMap::new();
        let mut changed_contents: HashMap<String, Vec<u8>> = HashMap::new();
        let cur_rev: Option<i64>;

        let mut used_delta = false;
        let mut rev_unchanged = false;
        let mut delta_applied_rels: Option<BTreeSet<String>> = None;
        // 1. Try lock-free / shared-read revision check first (`vfs.read()`) so unchanged
        //    VFS syncs never contend with concurrent readers on the write lock.
        let shared_rev = {
            let guard = vfs
                .read()
                .map_err(|_| OsError::runtime("VFS rwlock poisoned during sync_out"))?;
            guard.get_rev_shared().ok().flatten()
        };

        let mut delta_changes: Option<Vec<nanocell_vfs::VfsChange>> = None;
        if let Some(r) = shared_rev {
            cur_rev = Some(r);
            if self.synced_once && same_vfs {
                if cur_rev == self.last_vfs_rev {
                    rev_unchanged = true;
                    used_delta = true;
                } else if let Some(prev_r) = self.last_vfs_rev
                    && r > prev_r
                {
                    let mut guard = vfs
                        .lock()
                        .map_err(|_| OsError::runtime("VFS mutex poisoned during sync_out"))?;
                    delta_changes = guard.get_changes_since(prev_r).ok();
                }
            }
        } else {
            let mut guard = vfs
                .lock()
                .map_err(|_| OsError::runtime("VFS mutex poisoned during sync_out"))?;
            cur_rev = guard.get_rev().ok();
            if self.synced_once && same_vfs && cur_rev.is_some() {
                if cur_rev == self.last_vfs_rev {
                    rev_unchanged = true;
                    used_delta = true;
                } else if let (Some(prev_r), Some(cur_r)) = (self.last_vfs_rev, cur_rev)
                    && cur_r > prev_r
                {
                    delta_changes = guard.get_changes_since(prev_r).ok();
                }
            }
        }

        // O(1) NO-OP fast path: VFS revision is unchanged AND `stage_dir` has not been exposed
        // since the last clean sync AND `stage_dir` root metadata is unchanged -> 0 host scans,
        // 0 SHA-256 hashes, 0 write locks!
        if rev_unchanged {
            if !self.stage_dir_exposed.load(AtomicOrdering::Acquire) && self.stage_root_unchanged()
            {
                return Ok(());
            }
            next_vfs_stamps = self.last_vfs_stamps.clone();
        }

        // 2. Apply incremental delta under a shared read lock (`vfs.read()`) so concurrent
        //    VFS readers run in parallel with delta `lstat`/`read_file`/SHA-256 hashing.
        if !used_delta
            && let Some(changes) = delta_changes
        {
            let mut affected_rels: BTreeSet<String> = BTreeSet::new();
            let mut can_apply_delta = true;
            for ch in changes {
                let Ok(norm_ch) = normalize_path(&ch.path) else {
                    continue;
                };
                if let Some(rel) = rel_from_prefix(&norm_ch, &self.vfs_base_prefix) {
                    if ch.op == VfsChangeOp::Rename
                        || (ch.op == VfsChangeOp::Delete && ch.file_type == FileType::Dir)
                        || rel.is_empty()
                    {
                        can_apply_delta = false;
                        break;
                    }
                    affected_rels.insert(rel.to_string());
                    if affected_rels.len() > MAX_DELTA_CHANGES {
                        can_apply_delta = false;
                        break;
                    }
                } else if is_normalized_subpath_or_equal(&self.vfs_base_prefix, &norm_ch) {
                    // An ancestor of `vfs_base_prefix` changed (e.g. rename/delete).
                    can_apply_delta = false;
                    break;
                }
            }

            if can_apply_delta {
                let mut candidate_stamps = self.last_vfs_stamps.clone();
                let mut candidate_contents: HashMap<String, Vec<u8>> = HashMap::new();
                let shared_ok = {
                    let guard = vfs
                        .read()
                        .map_err(|_| OsError::runtime("VFS rwlock poisoned during sync_out"))?;
                    apply_delta_shared(
                        &**guard,
                        &self.vfs_base_prefix,
                        &affected_rels,
                        last_sync_ms,
                        &mut candidate_stamps,
                        &mut candidate_contents,
                    )
                };
                if shared_ok {
                    next_vfs_stamps = candidate_stamps;
                    changed_contents = candidate_contents;
                    delta_applied_rels = Some(affected_rels);
                    used_delta = true;
                } else {
                    let mut guard = vfs
                        .lock()
                        .map_err(|_| OsError::runtime("VFS mutex poisoned during sync_out"))?;
                    next_vfs_stamps = self.last_vfs_stamps.clone();
                    apply_delta_mut(
                        &mut **guard,
                        &self.vfs_base_prefix,
                        &affected_rels,
                        last_sync_ms,
                        &mut next_vfs_stamps,
                        &mut changed_contents,
                    );
                    delta_applied_rels = Some(affected_rels);
                    used_delta = true;
                }
            }
        }

        // 3. Full tree walk under a shared read lock (`vfs.read()`), falling back to `&mut`
        //    only if a custom backend does not implement the shared read methods.
        if !used_delta {
            let mut candidate_stamps: BTreeMap<String, VfsEntryStamp> = BTreeMap::new();
            let mut candidate_contents: HashMap<String, Vec<u8>> = HashMap::new();
            let shared_ok = {
                let guard = vfs
                    .read()
                    .map_err(|_| OsError::runtime("VFS rwlock poisoned during sync_out"))?;
                match guard.exists_shared(&self.vfs_base_prefix) {
                    Some(true) => walk_vfs_cached_shared(
                        &**guard,
                        &self.vfs_base_prefix,
                        "",
                        0,
                        &self.last_vfs_stamps,
                        last_sync_ms,
                        &mut candidate_stamps,
                        &mut candidate_contents,
                    ),
                    Some(false) => true,
                    None => false,
                }
            };
            if shared_ok {
                next_vfs_stamps = candidate_stamps;
                changed_contents = candidate_contents;
            } else {
                let mut guard = vfs
                    .lock()
                    .map_err(|_| OsError::runtime("VFS mutex poisoned during sync_out"))?;
                if guard.exists(&self.vfs_base_prefix) {
                    walk_vfs_cached(
                        &mut **guard,
                        &self.vfs_base_prefix,
                        "",
                        0,
                        &self.last_vfs_stamps,
                        last_sync_ms,
                        &mut next_vfs_stamps,
                        &mut changed_contents,
                    );
                }
            }
        }

        // O(delta) clean-stage incremental host update: when `stage_dir` has not been exposed
        // since the last clean sync, there are no read-only dirs to unlock, and only a small set
        // of VFS paths changed, update ONLY those paths on disk without scanning all untouched files!
        if let Some(affected_rels) = delta_applied_rels
            && self.readonly_dirs.is_empty()
            && !self.stage_dir_exposed.load(AtomicOrdering::Acquire)
            && self.stage_root_unchanged()
        {
            clear_readonly_attr(&self.stage_dir);
            let mut ro_dirs_added = false;
            for rel in &affected_rels {
                let full = join_host_rel(&self.stage_dir, rel)?;
                ensure_no_reparse_ancestors(&self.stage_dir, rel)?;
                match next_vfs_stamps.get(rel) {
                    None => {
                        remove_path_any(&full).map_err(|e| {
                            OsError::runtime(format!("remove stale stage path {full:?}: {e}"))
                        })?;
                        self.last_snapshot.remove(rel);
                    }
                    Some(stamp) => {
                        let meta = stamp.to_entry_meta();
                        match &meta.kind {
                            EntryKind::Dir => {
                                if let Some(prev) = self.last_snapshot.get(rel)
                                    && !matches!(prev.kind, EntryKind::Dir)
                                {
                                    remove_path_any(&full).map_err(|e| {
                                        OsError::runtime(format!(
                                            "replace non-dir stage path {full:?}: {e}"
                                        ))
                                    })?;
                                }
                                fs::create_dir_all(&full).map_err(|e| {
                                    OsError::runtime(format!("create stage dir {full:?}: {e}"))
                                })?;
                                let final_mode = if meta.mode == 0 { 0o755 } else { meta.mode };
                                if (final_mode & 0o700) != 0o700 {
                                    self.readonly_dirs.insert(rel.clone());
                                    ro_dirs_added = true;
                                }
                                set_host_mode(&full, final_mode);
                                self.last_snapshot.insert(rel.clone(), meta);
                            }
                            EntryKind::Symlink { target } => {
                                remove_path_any(&full).map_err(|e| {
                                    OsError::runtime(format!(
                                        "remove old stage symlink {full:?}: {e}"
                                    ))
                                })?;
                                if let Some(parent) = full.parent() {
                                    fs::create_dir_all(parent).map_err(|e| {
                                        OsError::runtime(format!(
                                            "create stage parent {parent:?}: {e}"
                                        ))
                                    })?;
                                }
                                if create_host_symlink(target, &full).is_ok() {
                                    self.last_snapshot.insert(rel.clone(), meta);
                                }
                            }
                            EntryKind::File { hash, .. } => {
                                if let Some(prev) = self.last_snapshot.get(rel)
                                    && !matches!(prev.kind, EntryKind::File { .. })
                                {
                                    remove_path_any(&full).map_err(|e| {
                                        OsError::runtime(format!(
                                            "replace non-file stage path {full:?}: {e}"
                                        ))
                                    })?;
                                } else if full.exists() {
                                    clear_readonly_attr(&full);
                                }
                                if let Some(parent) = full.parent() {
                                    fs::create_dir_all(parent).map_err(|e| {
                                        OsError::runtime(format!(
                                            "create stage parent {parent:?}: {e}"
                                        ))
                                    })?;
                                }
                                // Ensure newly-created ancestor directories are also recorded in `last_snapshot`.
                                let mut cur_anc = String::new();
                                let segs: Vec<&str> = rel.split('/').collect();
                                for &seg in &segs[..segs.len().saturating_sub(1)] {
                                    if !cur_anc.is_empty() {
                                        cur_anc.push('/');
                                    }
                                    cur_anc.push_str(seg);
                                    if !self.last_snapshot.contains_key(&cur_anc)
                                        && let Some(anc_stamp) = next_vfs_stamps.get(&cur_anc)
                                    {
                                        self.last_snapshot
                                            .insert(cur_anc.clone(), anc_stamp.to_entry_meta());
                                    }
                                }
                                let bytes_opt = if let Some(b) = changed_contents.remove(rel) {
                                    Some(b)
                                } else {
                                    let guest = join_guest(&self.vfs_base_prefix, rel);
                                    match vfs.read().ok().and_then(|g| g.read_file_shared(&guest).ok()) {
                                        Some(Some(b)) => Some(b),
                                        Some(None) => {
                                            vfs.lock().ok().and_then(|mut g| g.read_file(&guest).ok())
                                        }
                                        None => None,
                                    }
                                };
                                if let Some(bytes) = bytes_opt {
                                    fs::write(&full, &bytes).map_err(|e| {
                                        OsError::runtime(format!("write stage file {full:?}: {e}"))
                                    })?;
                                    let effective_mode =
                                        if meta.mode == 0 { 0o644 } else { meta.mode };
                                    set_host_mode(&full, effective_mode);
                                    let written_meta = fs::symlink_metadata(&full).ok();
                                    let stored_mode = if cfg!(unix) {
                                        effective_mode
                                    } else {
                                        written_meta
                                            .as_ref()
                                            .map(|m| host_mode(m, 0o644))
                                            .unwrap_or(0o644)
                                    };
                                    let stored_fp = written_meta.as_ref().and_then(host_file_fp);
                                    self.last_snapshot.insert(
                                        rel.clone(),
                                        EntryMeta {
                                            kind: EntryKind::File {
                                                hash: *hash,
                                                host_fp: stored_fp,
                                            },
                                            mode: stored_mode,
                                        },
                                    );
                                }
                            }
                            EntryKind::Skipped | EntryKind::Other => {}
                        }
                    }
                }
            }
            let _ = ro_dirs_added;
            self.last_vfs_stamps = next_vfs_stamps;
            self.last_vfs_rev = cur_rev;
            self.last_vfs_weak = Some(Arc::downgrade(vfs));
            self.last_sync_wall = Some(SystemTime::now());
            self.last_stage_root_fp = self.current_stage_root_fp();
            self.synced_once = true;
            return Ok(());
        }

        // 0. Temporarily unlock previously known read-only stage directories (shallowest first)
        //    so directory reads, pruning, and child updates succeed without an extra full-tree walk.
        clear_readonly_attr(&self.stage_dir);
        if !self.readonly_dirs.is_empty() {
            let mut ro_sorted: Vec<&String> = self.readonly_dirs.iter().collect();
            ro_sorted.sort_by_key(|a| a.len());
            for rel in ro_sorted {
                if let Ok(full) = join_host_rel(&self.stage_dir, rel) {
                    clear_readonly_attr(&full);
                }
            }
        }

        let now = SystemTime::now();
        let (on_disk, host_ro_dirs) =
            scan_host_dir_cached(&self.stage_dir, &self.last_snapshot, self.last_sync_wall, now);

        // Unlock any additional read-only directories discovered during the host scan.
        if !host_ro_dirs.is_empty() {
            let mut ro_sorted = host_ro_dirs;
            ro_sorted.sort_by_key(|a| a.len());
            for rel in ro_sorted {
                if let Ok(full) = join_host_rel(&self.stage_dir, &rel) {
                    clear_readonly_attr(&full);
                }
            }
        }

        let desired: BTreeMap<String, EntryMeta> = next_vfs_stamps
            .iter()
            .map(|(k, stamp)| (k.clone(), stamp.to_entry_meta()))
            .collect();

        // 1. Prune removed paths (deepest first), including unexpected special files (FIFOs).
        let mut to_remove: Vec<&String> = on_disk
            .keys()
            .filter(|rel| !desired.contains_key(*rel))
            .collect();
        to_remove.sort_by_key(|a| std::cmp::Reverse(a.len()));
        for rel in to_remove {
            let full = join_host_rel(&self.stage_dir, rel)?;
            remove_path_any(&full)
                .map_err(|e| OsError::runtime(format!("remove stale stage path {full:?}: {e}")))?;
        }

        // 2. Materialize directories (shallowest first) with writable permissions so child
        //    entries can be created before restrictive directory modes are applied in Step 4.
        let mut dirs: Vec<(&String, &EntryMeta)> = desired
            .iter()
            .filter(|(_, m)| matches!(m.kind, EntryKind::Dir))
            .collect();
        dirs.sort_by_key(|(k, _)| k.len());
        for &(rel, meta) in &dirs {
            let full = join_host_rel(&self.stage_dir, rel)?;
            ensure_no_reparse_ancestors(&self.stage_dir, rel)?;
            let already_dir = on_disk
                .get(rel)
                .is_some_and(|prev| matches!(prev.kind, EntryKind::Dir));
            if !already_dir {
                if on_disk.contains_key(rel) {
                    remove_path_any(&full).map_err(|e| {
                        OsError::runtime(format!("replace non-dir stage path {full:?}: {e}"))
                    })?;
                }
                fs::create_dir_all(&full)
                    .map_err(|e| OsError::runtime(format!("create stage dir {full:?}: {e}")))?;
            }
            let temp_mode = if meta.mode == 0 {
                0o755
            } else {
                meta.mode | 0o700
            };
            let need_chmod = !already_dir
                || on_disk
                    .get(rel)
                    .is_some_and(|prev| (prev.mode & 0o777) != (temp_mode & 0o777));
            if need_chmod {
                set_host_mode(&full, temp_mode);
            }
        }

        // 3. Materialize files and symlinks.
        let mut next_snapshot: BTreeMap<String, EntryMeta> = BTreeMap::new();
        for (rel, meta) in &desired {
            if matches!(meta.kind, EntryKind::Dir) {
                next_snapshot.insert(rel.clone(), meta.clone());
            }
        }

        for (rel, meta) in &desired {
            match &meta.kind {
                EntryKind::Dir | EntryKind::Skipped | EntryKind::Other => {}
                EntryKind::Symlink { target } => {
                    let full = join_host_rel(&self.stage_dir, rel)?;
                    ensure_no_reparse_ancestors(&self.stage_dir, rel)?;
                    if let Some(prev) = on_disk.get(rel)
                        && matches!(&prev.kind, EntryKind::Symlink { target: t } if t == target)
                    {
                        next_snapshot.insert(rel.clone(), prev.clone());
                        continue;
                    }
                    remove_path_any(&full).map_err(|e| {
                        OsError::runtime(format!("remove old stage symlink {full:?}: {e}"))
                    })?;
                    if let Some(parent) = full.parent() {
                        fs::create_dir_all(parent).map_err(|e| {
                            OsError::runtime(format!("create stage parent {parent:?}: {e}"))
                        })?;
                    }
                    if create_host_symlink(target, &full).is_ok() {
                        next_snapshot.insert(rel.clone(), meta.clone());
                    }
                }
                EntryKind::File { hash, .. } => {
                    let full = join_host_rel(&self.stage_dir, rel)?;
                    ensure_no_reparse_ancestors(&self.stage_dir, rel)?;
                    let mode_matches = |prev: &EntryMeta| {
                        if cfg!(unix) {
                            (prev.mode & 0o777) == (meta.mode & 0o777)
                        } else {
                            true
                        }
                    };
                    if let Some(prev) = on_disk.get(rel)
                        && matches!(&prev.kind, EntryKind::File { hash: h, .. } if h == hash)
                        && mode_matches(prev)
                    {
                        next_snapshot.insert(rel.clone(), prev.clone());
                        continue;
                    }
                    if let Some(prev) = on_disk.get(rel)
                        && !matches!(prev.kind, EntryKind::File { .. })
                    {
                        remove_path_any(&full).map_err(|e| {
                            OsError::runtime(format!("replace non-file stage path {full:?}: {e}"))
                        })?;
                    } else if full.exists() {
                        clear_readonly_attr(&full);
                    }
                    if let Some(parent) = full.parent() {
                        fs::create_dir_all(parent).map_err(|e| {
                            OsError::runtime(format!("create stage parent {parent:?}: {e}"))
                        })?;
                    }
                    // Use pre-read changed bytes if available; otherwise fetch on demand
                    // (e.g., if host file was deleted/modified externally while VFS was unchanged).
                    let bytes_opt = if let Some(b) = changed_contents.remove(rel) {
                        Some(b)
                    } else {
                        let guest = join_guest(&self.vfs_base_prefix, rel);
                        match vfs.read().ok().and_then(|g| g.read_file_shared(&guest).ok()) {
                            Some(Some(b)) => Some(b),
                            Some(None) => vfs.lock().ok().and_then(|mut g| g.read_file(&guest).ok()),
                            None => None,
                        }
                    };
                    if let Some(bytes) = bytes_opt {
                        fs::write(&full, &bytes).map_err(|e| {
                            OsError::runtime(format!("write stage file {full:?}: {e}"))
                        })?;
                        let effective_mode = if meta.mode == 0 { 0o644 } else { meta.mode };
                        set_host_mode(&full, effective_mode);
                        let written_meta = fs::symlink_metadata(&full).ok();
                        let stored_mode = if cfg!(unix) {
                            effective_mode
                        } else {
                            written_meta
                                .as_ref()
                                .map(|m| host_mode(m, 0o644))
                                .unwrap_or(0o644)
                        };
                        let stored_fp = written_meta.as_ref().and_then(host_file_fp);
                        next_snapshot.insert(
                            rel.clone(),
                            EntryMeta {
                                kind: EntryKind::File {
                                    hash: *hash,
                                    host_fp: stored_fp,
                                },
                                mode: stored_mode,
                            },
                        );
                    }
                }
            }
        }

        // 4. Apply final directory modes (deepest first) after all children exist, tracking
        //    any read-only directories so future `sync_out` calls unlock only them.
        let mut next_readonly_dirs = BTreeSet::new();
        for &(rel, meta) in dirs.iter().rev() {
            let final_mode = if meta.mode == 0 { 0o755 } else { meta.mode };
            if (final_mode & 0o700) != 0o700 {
                next_readonly_dirs.insert(rel.clone());
            }
            let full = join_host_rel(&self.stage_dir, rel)?;
            let need_chmod = (final_mode & 0o700) != 0o700
                || on_disk
                    .get(rel)
                    .is_none_or(|prev| (prev.mode & 0o777) != (final_mode & 0o777));
            if need_chmod {
                set_host_mode(&full, final_mode);
            }
        }

        self.last_snapshot = next_snapshot;
        self.last_vfs_stamps = next_vfs_stamps;
        self.readonly_dirs = next_readonly_dirs;
        self.last_vfs_rev = cur_rev;
        self.last_vfs_weak = Some(Arc::downgrade(vfs));
        self.last_sync_wall = Some(SystemTime::now());
        self.last_stage_root_fp = self.current_stage_root_fp();
        self.synced_once = true;
        Ok(())
    }

    /// Diff `stage_dir` against the pre-exec snapshot and apply additions, edits, and deletions
    /// back into `vfs` (honoring `PolicyVfs`) inside a single batched VFS transaction.
    pub fn sync_in(&mut self, vfs: &SharedVfs) -> OsResult<()> {
        let now = SystemTime::now();
        let (after, mut modified_bytes, host_ro_dirs) = scan_host_dir_for_sync_in(
            &self.stage_dir,
            &self.last_snapshot,
            self.last_sync_wall,
            now,
        );
        let before = &self.last_snapshot;

        let mut deleted: Vec<String> = Vec::new();
        let mut retained_from_before: BTreeMap<String, EntryMeta> = BTreeMap::new();
        for (rel, prev_meta) in before {
            if !after.contains_key(rel) {
                let confirmed_not_found = match join_host_rel(&self.stage_dir, rel) {
                    Ok(full) => matches!(
                        fs::symlink_metadata(&full),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    ),
                    Err(_) => false,
                };
                if confirmed_not_found {
                    deleted.push(rel.clone());
                } else {
                    retained_from_before.insert(rel.clone(), prev_meta.clone());
                }
            }
        }
        deleted.sort_by_key(|a| std::cmp::Reverse(a.len()));

        enum DirSyncOp {
            Chmod { rel: String, mode: u32 },
            Mkdir { rel: String, mode: u32, replace_non_dir: bool },
        }
        let mut dir_ops: Vec<DirSyncOp> = Vec::new();
        {
            let mut dirs: Vec<(&String, &EntryMeta)> = after
                .iter()
                .filter(|(_, m)| matches!(m.kind, EntryKind::Dir))
                .collect();
            dirs.sort_by_key(|(k, _)| k.len());
            for (rel, meta) in dirs {
                let prev = before.get(rel);
                if let Some(p) = prev
                    && matches!(p.kind, EntryKind::Dir)
                {
                    if (p.mode & 0o777) != (meta.mode & 0o777) {
                        dir_ops.push(DirSyncOp::Chmod {
                            rel: rel.clone(),
                            mode: meta.mode & 0o7777,
                        });
                    }
                    continue;
                }
                dir_ops.push(DirSyncOp::Mkdir {
                    rel: rel.clone(),
                    mode: meta.mode & 0o7777,
                    replace_non_dir: prev.is_some(),
                });
            }
        }

        enum EntrySyncOp {
            Symlink {
                rel: String,
                target: String,
            },
            File {
                rel: String,
                hash: [u8; 32],
                mode: u32,
                replace_non_file: bool,
                had_prev: bool,
                bytes: Option<Vec<u8>>,
            },
        }
        let mut entry_ops: Vec<EntrySyncOp> = Vec::new();
        for (rel, meta) in &after {
            let prev = before.get(rel);
            match &meta.kind {
                EntryKind::Dir | EntryKind::Skipped | EntryKind::Other => {}
                EntryKind::Symlink { target } => {
                    if let Some(p) = prev
                        && matches!(&p.kind, EntryKind::Symlink { target: t } if t == target)
                    {
                        continue;
                    }
                    entry_ops.push(EntrySyncOp::Symlink {
                        rel: rel.clone(),
                        target: target.clone(),
                    });
                }
                EntryKind::File { hash, .. } => {
                    let mode_same = if cfg!(unix) {
                        prev.is_some_and(|p| (p.mode & 0o777) == (meta.mode & 0o777))
                    } else {
                        true
                    };
                    if let Some(p) = prev
                        && matches!(&p.kind, EntryKind::File { hash: h, .. } if h == hash)
                        && mode_same
                    {
                        continue;
                    }
                    let replace_non_file =
                        prev.is_some_and(|p| !matches!(p.kind, EntryKind::File { .. }));
                    let bytes = modified_bytes.remove(rel);
                    entry_ops.push(EntrySyncOp::File {
                        rel: rel.clone(),
                        hash: *hash,
                        mode: meta.mode & 0o7777,
                        replace_non_file,
                        had_prev: prev.is_some(),
                        bytes,
                    });
                }
            }
        }

        // Fast path: when the host command made zero filesystem mutations, skip locking VFS
        // and avoid opening an empty SQLite transaction completely.
        if !deleted.is_empty() || !dir_ops.is_empty() || !entry_ops.is_empty() {
            let mut guard = vfs
                .lock()
                .map_err(|_| OsError::runtime("VFS mutex poisoned during sync_in"))?;

            let mut touched_rels: Vec<(String, Option<[u8; 32]>)> = Vec::new();
            let base_prefix = &self.vfs_base_prefix;
            let stage_dir = &self.stage_dir;

            let _ = run_transaction(&mut **guard, |vfs_tx| {
                for rel in &deleted {
                    let guest = join_guest(base_prefix, rel);
                    let _ = vfs_tx.rm(
                        &guest,
                        RmOptions {
                            recursive: true,
                            force: true,
                        },
                    );
                }

                for op in &dir_ops {
                    match op {
                        DirSyncOp::Chmod { rel, mode } => {
                            let guest = join_guest(base_prefix, rel);
                            let _ = vfs_tx.chmod(&guest, *mode);
                            touched_rels.push((rel.clone(), None));
                        }
                        DirSyncOp::Mkdir {
                            rel,
                            mode,
                            replace_non_dir,
                        } => {
                            let guest = join_guest(base_prefix, rel);
                            if *replace_non_dir {
                                let _ = vfs_tx.rm(
                                    &guest,
                                    RmOptions {
                                        recursive: true,
                                        force: true,
                                    },
                                );
                            }
                            let _ = vfs_tx.mkdir(
                                &guest,
                                MkdirOptions {
                                    recursive: true,
                                    mode: Some(*mode),
                                },
                            );
                            touched_rels.push((rel.clone(), None));
                        }
                    }
                }

                for op in entry_ops {
                    match op {
                        EntrySyncOp::Symlink { rel, target } => {
                            let guest = join_guest(base_prefix, &rel);
                            let _ = vfs_tx.rm(
                                &guest,
                                RmOptions {
                                    recursive: true,
                                    force: true,
                                },
                            );
                            let _ = vfs_tx.symlink(&target, &guest);
                            touched_rels.push((rel, None));
                        }
                        EntrySyncOp::File {
                            rel,
                            hash,
                            mode,
                            replace_non_file,
                            had_prev,
                            bytes,
                        } => {
                            let guest = join_guest(base_prefix, &rel);
                            if replace_non_file {
                                let _ = vfs_tx.rm(
                                    &guest,
                                    RmOptions {
                                        recursive: true,
                                        force: true,
                                    },
                                );
                            }
                            // Reuse single-pass bytes captured during host scan whenever present.
                            let data_opt = match bytes {
                                Some(b) => Some(b),
                                None => join_host_rel(stage_dir, &rel)
                                    .ok()
                                    .and_then(|full| read_file_bounded(&full).ok().flatten()),
                            };
                            if let Some(data) = data_opt {
                                #[cfg(unix)]
                                let write_mode = Some(mode);
                                #[cfg(not(unix))]
                                let write_mode = if had_prev { None } else { Some(mode) };
                                #[cfg(unix)]
                                let _ = had_prev;
                                let _ = vfs_tx.write_file(
                                    &guest,
                                    &data,
                                    WriteFileOptions {
                                        recursive: true,
                                        mode: write_mode,
                                    },
                                );
                                touched_rels.push((rel, Some(hash)));
                            }
                        }
                    }
                }
                Ok(())
            });

            // Keep `last_vfs_stamps` and `last_vfs_rev` coherent with the committed VFS state.
            for rel in &deleted {
                self.last_vfs_stamps.remove(rel);
            }
            for (rel, known_hash) in touched_rels {
                let guest = join_guest(&self.vfs_base_prefix, &rel);
                match guard.lstat(&guest) {
                    Ok(st) => match st.file_type {
                        FileType::Dir => {
                            self.last_vfs_stamps.insert(
                                rel,
                                VfsEntryStamp::Dir {
                                    mode: st.mode & 0o7777,
                                },
                            );
                        }
                        FileType::Symlink => {
                            if let Ok(target) = guard.readlink(&guest) {
                                self.last_vfs_stamps
                                    .insert(rel, VfsEntryStamp::Symlink { target });
                            } else {
                                self.last_vfs_stamps.remove(&rel);
                            }
                        }
                        FileType::File => {
                            if let Some(hash) = known_hash {
                                self.last_vfs_stamps.insert(
                                    rel,
                                    VfsEntryStamp::File {
                                        ino: st.ino,
                                        rev: st.rev,
                                        size: st.size,
                                        mtime_ms: st.mtime_ms,
                                        ctime_ms: st.ctime_ms,
                                        mode: st.mode & 0o7777,
                                        hash,
                                    },
                                );
                            } else {
                                self.last_vfs_stamps.remove(&rel);
                            }
                        }
                    },
                    Err(_) => {
                        self.last_vfs_stamps.remove(&rel);
                    }
                }
            }
            self.last_vfs_rev = guard.get_rev().ok();
            self.last_vfs_weak = Some(Arc::downgrade(vfs));
        }

        let mut next_snapshot = BTreeMap::new();
        for (rel, meta) in after {
            if matches!(meta.kind, EntryKind::Skipped) {
                if let Some(prev) = before.get(&rel) {
                    next_snapshot.insert(rel, prev.clone());
                }
            } else {
                next_snapshot.insert(rel, meta);
            }
        }
        for (rel, prev) in retained_from_before {
            let ancestor_is_non_dir = rel.match_indices('/').any(|(idx, _)| {
                next_snapshot
                    .get(&rel[..idx])
                    .is_some_and(|m| !matches!(m.kind, EntryKind::Dir))
            });
            if !ancestor_is_non_dir {
                next_snapshot.entry(rel).or_insert(prev);
            }
        }
        self.last_snapshot = next_snapshot;
        self.readonly_dirs.extend(host_ro_dirs);
        self.last_sync_wall = Some(SystemTime::now());
        self.last_stage_root_fp = self.current_stage_root_fp();
        Ok(())
    }

    pub fn cleanup(&mut self) {
        if self.disposed {
            return;
        }
        self.disposed = true;
        remove_dir_with_retries(&self.stage_dir);
    }
}

impl Drop for VfsStageMirror {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn apply_delta_shared(
    vfs: &dyn nanocell_vfs::Vfs,
    base_prefix: &str,
    affected_rels: &BTreeSet<String>,
    last_sync_ms: Option<i64>,
    next_vfs_stamps: &mut BTreeMap<String, VfsEntryStamp>,
    changed_contents: &mut HashMap<String, Vec<u8>>,
) -> bool {
    for rel in affected_rels {
        let mut cur_anc = String::new();
        let segs: Vec<&str> = rel.split('/').collect();
        for &seg in &segs[..segs.len().saturating_sub(1)] {
            if !cur_anc.is_empty() {
                cur_anc.push('/');
            }
            cur_anc.push_str(seg);
            if !next_vfs_stamps.contains_key(&cur_anc) {
                let anc_guest = join_guest(base_prefix, &cur_anc);
                match vfs.lstat_shared(&anc_guest) {
                    Ok(None) => return false,
                    Ok(Some(st)) if st.file_type == FileType::Dir => {
                        next_vfs_stamps.insert(
                            cur_anc.clone(),
                            VfsEntryStamp::Dir {
                                mode: st.mode & 0o7777,
                            },
                        );
                    }
                    _ => {}
                }
            }
        }

        let guest = join_guest(base_prefix, rel);
        match vfs.lstat_shared(&guest) {
            Ok(None) => return false,
            Ok(Some(st)) => match st.file_type {
                FileType::Dir => {
                    next_vfs_stamps.insert(
                        rel.clone(),
                        VfsEntryStamp::Dir {
                            mode: st.mode & 0o7777,
                        },
                    );
                }
                FileType::Symlink => match vfs.readlink_shared(&guest) {
                    Ok(None) => return false,
                    Ok(Some(target)) => {
                        next_vfs_stamps.insert(rel.clone(), VfsEntryStamp::Symlink { target });
                    }
                    Err(_) => {}
                },
                FileType::File => {
                    if st.size > MAX_STAGE_FILE_BYTES {
                        next_vfs_stamps.remove(rel);
                    } else if vfs_file_stamp_matches(&st, next_vfs_stamps.get(rel), last_sync_ms)
                        .is_none()
                    {
                        match vfs.read_file_shared(&guest) {
                            Ok(None) => return false,
                            Ok(Some(bytes)) => {
                                let hash = sha256_bytes(&bytes);
                                next_vfs_stamps.insert(
                                    rel.clone(),
                                    VfsEntryStamp::File {
                                        ino: st.ino,
                                        rev: st.rev,
                                        size: st.size,
                                        mtime_ms: st.mtime_ms,
                                        ctime_ms: st.ctime_ms,
                                        mode: st.mode & 0o7777,
                                        hash,
                                    },
                                );
                                changed_contents.insert(rel.clone(), bytes);
                            }
                            Err(_) => {}
                        }
                    }
                }
            },
            Err(_) => {
                next_vfs_stamps.remove(rel);
            }
        }
    }
    true
}

fn apply_delta_mut(
    vfs: &mut dyn nanocell_vfs::Vfs,
    base_prefix: &str,
    affected_rels: &BTreeSet<String>,
    last_sync_ms: Option<i64>,
    next_vfs_stamps: &mut BTreeMap<String, VfsEntryStamp>,
    changed_contents: &mut HashMap<String, Vec<u8>>,
) {
    for rel in affected_rels {
        let mut cur_anc = String::new();
        let segs: Vec<&str> = rel.split('/').collect();
        for &seg in &segs[..segs.len().saturating_sub(1)] {
            if !cur_anc.is_empty() {
                cur_anc.push('/');
            }
            cur_anc.push_str(seg);
            if !next_vfs_stamps.contains_key(&cur_anc) {
                let anc_guest = join_guest(base_prefix, &cur_anc);
                if let Ok(st) = vfs.lstat(&anc_guest)
                    && st.file_type == FileType::Dir
                {
                    next_vfs_stamps.insert(
                        cur_anc.clone(),
                        VfsEntryStamp::Dir {
                            mode: st.mode & 0o7777,
                        },
                    );
                }
            }
        }

        let guest = join_guest(base_prefix, rel);
        match vfs.lstat(&guest) {
            Ok(st) => match st.file_type {
                FileType::Dir => {
                    next_vfs_stamps.insert(
                        rel.clone(),
                        VfsEntryStamp::Dir {
                            mode: st.mode & 0o7777,
                        },
                    );
                }
                FileType::Symlink => {
                    if let Ok(target) = vfs.readlink(&guest) {
                        next_vfs_stamps.insert(rel.clone(), VfsEntryStamp::Symlink { target });
                    }
                }
                FileType::File => {
                    if st.size > MAX_STAGE_FILE_BYTES {
                        next_vfs_stamps.remove(rel);
                    } else if vfs_file_stamp_matches(&st, next_vfs_stamps.get(rel), last_sync_ms)
                        .is_none()
                        && let Ok(bytes) = vfs.read_file(&guest)
                    {
                        let hash = sha256_bytes(&bytes);
                        next_vfs_stamps.insert(
                            rel.clone(),
                            VfsEntryStamp::File {
                                ino: st.ino,
                                rev: st.rev,
                                size: st.size,
                                mtime_ms: st.mtime_ms,
                                ctime_ms: st.ctime_ms,
                                mode: st.mode & 0o7777,
                                hash,
                            },
                        );
                        changed_contents.insert(rel.clone(), bytes);
                    }
                }
            },
            Err(_) => {
                next_vfs_stamps.remove(rel);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_vfs_cached_shared(
    vfs: &dyn nanocell_vfs::Vfs,
    base_prefix: &str,
    rel_dir: &str,
    depth: usize,
    prev_stamps: &BTreeMap<String, VfsEntryStamp>,
    last_sync_epoch_ms: Option<i64>,
    out_stamps: &mut BTreeMap<String, VfsEntryStamp>,
    changed_contents: &mut HashMap<String, Vec<u8>>,
) -> bool {
    if depth >= MAX_STAGE_DEPTH || out_stamps.len() >= MAX_STAGE_ENTRIES {
        return true;
    }
    let guest_dir = join_guest(base_prefix, rel_dir);
    let entries = match vfs.readdir_shared(&guest_dir) {
        Ok(Some(e)) => e,
        Ok(None) => return false,
        Err(_) => return true,
    };
    for entry in entries {
        if out_stamps.len() >= MAX_STAGE_ENTRIES {
            break;
        }
        let rel = if rel_dir.is_empty() {
            entry.name.clone()
        } else {
            format!("{rel_dir}/{}", entry.name)
        };
        let guest = join_guest(base_prefix, &rel);
        let st = match vfs.lstat_shared(&guest) {
            Ok(Some(s)) => s,
            Ok(None) => return false,
            Err(_) => continue,
        };
        match st.file_type {
            FileType::Dir => {
                out_stamps.insert(
                    rel.clone(),
                    VfsEntryStamp::Dir {
                        mode: st.mode & 0o7777,
                    },
                );
                if !walk_vfs_cached_shared(
                    vfs,
                    base_prefix,
                    &rel,
                    depth + 1,
                    prev_stamps,
                    last_sync_epoch_ms,
                    out_stamps,
                    changed_contents,
                ) {
                    return false;
                }
            }
            FileType::Symlink => match vfs.readlink_shared(&guest) {
                Ok(Some(target)) => {
                    out_stamps.insert(rel, VfsEntryStamp::Symlink { target });
                }
                Ok(None) => return false,
                Err(_) => {}
            },
            FileType::File => {
                if st.size > MAX_STAGE_FILE_BYTES {
                    continue;
                }
                if let Some(cached_hash) =
                    vfs_file_stamp_matches(&st, prev_stamps.get(&rel), last_sync_epoch_ms)
                {
                    out_stamps.insert(
                        rel,
                        VfsEntryStamp::File {
                            ino: st.ino,
                            rev: st.rev,
                            size: st.size,
                            mtime_ms: st.mtime_ms,
                            ctime_ms: st.ctime_ms,
                            mode: st.mode & 0o7777,
                            hash: cached_hash,
                        },
                    );
                } else {
                    match vfs.read_file_shared(&guest) {
                        Ok(Some(bytes)) => {
                            let hash = sha256_bytes(&bytes);
                            out_stamps.insert(
                                rel.clone(),
                                VfsEntryStamp::File {
                                    ino: st.ino,
                                    rev: st.rev,
                                    size: st.size,
                                    mtime_ms: st.mtime_ms,
                                    ctime_ms: st.ctime_ms,
                                    mode: st.mode & 0o7777,
                                    hash,
                                },
                            );
                            changed_contents.insert(rel, bytes);
                        }
                        Ok(None) => return false,
                        Err(_) => {}
                    }
                }
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn walk_vfs_cached(
    vfs: &mut dyn nanocell_vfs::Vfs,
    base_prefix: &str,
    rel_dir: &str,
    depth: usize,
    prev_stamps: &BTreeMap<String, VfsEntryStamp>,
    last_sync_epoch_ms: Option<i64>,
    out_stamps: &mut BTreeMap<String, VfsEntryStamp>,
    changed_contents: &mut HashMap<String, Vec<u8>>,
) {
    if depth >= MAX_STAGE_DEPTH || out_stamps.len() >= MAX_STAGE_ENTRIES {
        return;
    }
    let guest_dir = join_guest(base_prefix, rel_dir);
    let Ok(entries) = vfs.readdir(&guest_dir) else {
        return;
    };
    for entry in entries {
        if out_stamps.len() >= MAX_STAGE_ENTRIES {
            break;
        }
        let rel = if rel_dir.is_empty() {
            entry.name.clone()
        } else {
            format!("{rel_dir}/{}", entry.name)
        };
        let guest = join_guest(base_prefix, &rel);
        let Ok(st) = vfs.lstat(&guest) else {
            continue;
        };
        match st.file_type {
            FileType::Dir => {
                out_stamps.insert(
                    rel.clone(),
                    VfsEntryStamp::Dir {
                        mode: st.mode & 0o7777,
                    },
                );
                walk_vfs_cached(
                    vfs,
                    base_prefix,
                    &rel,
                    depth + 1,
                    prev_stamps,
                    last_sync_epoch_ms,
                    out_stamps,
                    changed_contents,
                );
            }
            FileType::Symlink => {
                if let Ok(target) = vfs.readlink(&guest) {
                    out_stamps.insert(rel, VfsEntryStamp::Symlink { target });
                }
            }
            FileType::File => {
                if st.size > MAX_STAGE_FILE_BYTES {
                    continue;
                }
                if let Some(cached_hash) =
                    vfs_file_stamp_matches(&st, prev_stamps.get(&rel), last_sync_epoch_ms)
                {
                    out_stamps.insert(
                        rel,
                        VfsEntryStamp::File {
                            ino: st.ino,
                            rev: st.rev,
                            size: st.size,
                            mtime_ms: st.mtime_ms,
                            ctime_ms: st.ctime_ms,
                            mode: st.mode & 0o7777,
                            hash: cached_hash,
                        },
                    );
                } else if let Ok(bytes) = vfs.read_file(&guest) {
                    let hash = sha256_bytes(&bytes);
                    out_stamps.insert(
                        rel.clone(),
                        VfsEntryStamp::File {
                            ino: st.ino,
                            rev: st.rev,
                            size: st.size,
                            mtime_ms: st.mtime_ms,
                            ctime_ms: st.ctime_ms,
                            mode: st.mode & 0o7777,
                            hash,
                        },
                    );
                    changed_contents.insert(rel, bytes);
                }
            }
        }
    }
}

fn scan_host_dir_cached(
    root: &Path,
    prev_snapshot: &BTreeMap<String, EntryMeta>,
    last_sync_wall: Option<SystemTime>,
    now: SystemTime,
) -> (BTreeMap<String, EntryMeta>, Vec<String>) {
    let mut out = BTreeMap::new();
    let mut ro_dirs = Vec::new();
    scan_host_dir_rec(
        root,
        "",
        0,
        prev_snapshot,
        last_sync_wall,
        now,
        &mut out,
        None,
        &mut ro_dirs,
    );
    (out, ro_dirs)
}

type HostDirScanResult = (BTreeMap<String, EntryMeta>, HashMap<String, Vec<u8>>, Vec<String>);

fn scan_host_dir_for_sync_in(
    root: &Path,
    prev_snapshot: &BTreeMap<String, EntryMeta>,
    last_sync_wall: Option<SystemTime>,
    now: SystemTime,
) -> HostDirScanResult {
    let mut out = BTreeMap::new();
    let mut modified_bytes = HashMap::new();
    let mut ro_dirs = Vec::new();
    scan_host_dir_rec(
        root,
        "",
        0,
        prev_snapshot,
        last_sync_wall,
        now,
        &mut out,
        Some(&mut modified_bytes),
        &mut ro_dirs,
    );
    (out, modified_bytes, ro_dirs)
}

#[allow(clippy::too_many_arguments)]
fn scan_host_dir_rec(
    dir: &Path,
    rel_dir: &str,
    depth: usize,
    prev_snapshot: &BTreeMap<String, EntryMeta>,
    last_sync_wall: Option<SystemTime>,
    now: SystemTime,
    out: &mut BTreeMap<String, EntryMeta>,
    mut modified_bytes: Option<&mut HashMap<String, Vec<u8>>>,
    ro_dirs: &mut Vec<String>,
) {
    if depth >= MAX_STAGE_DEPTH || out.len() >= MAX_STAGE_ENTRIES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_STAGE_ENTRIES {
            break;
        }
        // Skip non-UTF8 filenames rather than corrupting them via lossy replacement (`U+FFFD`).
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let abs = entry.path();
        let rel = if rel_dir.is_empty() {
            name
        } else {
            format!("{rel_dir}/{name}")
        };
        let Ok(meta) = fs::symlink_metadata(&abs) else {
            continue;
        };
        let ft = meta.file_type();
        if is_symlink_or_reparse(&meta) {
            if let Ok(target) = fs::read_link(&abs) {
                out.insert(
                    rel,
                    EntryMeta {
                        kind: EntryKind::Symlink {
                            target: target.to_string_lossy().into_owned(),
                        },
                        mode: 0o777,
                    },
                );
            } else {
                out.insert(
                    rel,
                    EntryMeta {
                        kind: EntryKind::Other,
                        mode: 0,
                    },
                );
            }
        } else if ft.is_dir() {
            if dir_is_readonly_host(&meta) {
                ro_dirs.push(rel.clone());
            }
            out.insert(
                rel.clone(),
                EntryMeta {
                    kind: EntryKind::Dir,
                    mode: host_mode(&meta, 0o755),
                },
            );
            scan_host_dir_rec(
                &abs,
                &rel,
                depth + 1,
                prev_snapshot,
                last_sync_wall,
                now,
                out,
                modified_bytes.as_deref_mut(),
                ro_dirs,
            );
        } else if ft.is_file() {
            let cur_mode = host_mode(&meta, 0o644);
            let fp = host_file_fp(&meta);
            let prev = prev_snapshot.get(&rel);
            if let Some(fp_val) = fp
                && let Some(cached_hash) =
                    try_reuse_host_hash(fp_val, cur_mode, prev, last_sync_wall, now)
            {
                out.insert(
                    rel,
                    EntryMeta {
                        kind: EntryKind::File {
                            hash: cached_hash,
                            host_fp: Some(fp_val),
                        },
                        mode: cur_mode,
                    },
                );
                continue;
            }
            match read_file_bounded(&abs) {
                Ok(Some(bytes)) => {
                    let hash = sha256_bytes(&bytes);
                    if let Some(buf_map) = modified_bytes.as_deref_mut() {
                        let hash_changed = !matches!(
                            prev.map(|p| &p.kind),
                            Some(EntryKind::File { hash: h, .. }) if *h == hash
                        );
                        let mode_changed = cfg!(unix)
                            && prev.is_some_and(|p| (p.mode & 0o777) != (cur_mode & 0o777));
                        if hash_changed || mode_changed || prev.is_none() {
                            buf_map.insert(rel.clone(), bytes);
                        }
                    }
                    out.insert(
                        rel,
                        EntryMeta {
                            kind: EntryKind::File { hash, host_fp: fp },
                            mode: cur_mode,
                        },
                    );
                }
                Ok(None) | Err(_) => {
                    // Explicitly mark oversized (>MAX_STAGE_FILE_BYTES) or unreadable
                    // regular files so `sync_in` never treats them as deleted.
                    out.insert(
                        rel,
                        EntryMeta {
                            kind: EntryKind::Skipped,
                            mode: cur_mode,
                        },
                    );
                }
            }
        } else {
            // Track FIFOs / sockets / special nodes so `sync_out` unlinks them before writing.
            out.insert(
                rel,
                EntryMeta {
                    kind: EntryKind::Other,
                    mode: 0,
                },
            );
        }
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn clear_readonly_attr(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_symlink_or_reparse(&meta) {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            let needed = if meta.is_dir() { 0o700 } else { 0o600 };
            if (mode & needed) != needed {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | needed));
            }
        }
        #[cfg(windows)]
        {
            let mut perms = meta.permissions();
            if perms.readonly() {
                // On Windows, `set_readonly(false)` only clears `FILE_ATTRIBUTE_READONLY` (no Unix world-writable effect).
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
        }
    }
}

fn clear_readonly_recursive(dir: &Path, depth: usize) {
    if depth >= MAX_STAGE_DEPTH {
        return;
    }
    clear_readonly_attr(dir);
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                clear_readonly_recursive(&p, depth + 1);
            } else {
                clear_readonly_attr(&p);
            }
        }
    }
}

#[cfg(unix)]
fn host_mode(meta: &fs::Metadata, _fallback: u32) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn host_mode(meta: &fs::Metadata, fallback: u32) -> u32 {
    if meta.permissions().readonly() {
        fallback & !0o222
    } else {
        fallback
    }
}

#[cfg(unix)]
fn set_host_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777));
}

#[cfg(not(unix))]
fn set_host_mode(_path: &Path, _mode: u32) {}

#[cfg(unix)]
fn create_host_symlink(target: &str, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn create_host_symlink(target: &str, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_file(target, link)
}

fn remove_path_any(path: &Path) -> std::io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if is_symlink_or_reparse(&meta) {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
            // Windows NTFS junctions and directory symlinks require `remove_dir` (never `remove_dir_all`!).
            if (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                return fs::remove_dir(path);
            }
        }
        return fs::remove_file(path);
    }
    if meta.file_type().is_dir() {
        clear_readonly_recursive(path, 0);
        fs::remove_dir_all(path)
    } else {
        clear_readonly_attr(path);
        fs::remove_file(path)
    }
}

/// Remove a temporary directory with short backoff retries for Windows delayed handle release
/// and read-only file cleanup (e.g., `.git/objects/pack/*`).
pub(crate) fn remove_dir_with_retries(dir: &Path) {
    if fs::symlink_metadata(dir).is_err() {
        return;
    }
    let delays_ms = [0u64, 50, 120, 250];
    for delay in delays_ms {
        if delay > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
        clear_readonly_recursive(dir, 0);
        if fs::remove_dir_all(dir).is_ok() || fs::symlink_metadata(dir).is_err() {
            return;
        }
    }
}

/// Canonicalize `path` while stripping the Windows `\\?\` extended verbatim prefix so host tools
/// and sandbox runners receive standard paths.
pub(crate) fn canonicalize_clean(path: &Path) -> PathBuf {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        let s = resolved.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\")
            && !stripped.starts_with("UNC\\")
        {
            return PathBuf::from(stripped);
        }
    }
    resolved
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanocell_vfs::{MemoryVfs, Vfs};
    use nanocell_engine::new_shared_vfs;

    #[test]
    fn derives_host_policy_paths_correctly() {
        let policy = OsFsPolicy {
            default_access: FsAccessLevel::Rw,
            rules: vec![
                nanocell_vfs::FsPolicyRule {
                    prefix: "/work/secrets".to_string(),
                    access: FsAccessLevel::Deny,
                },
                nanocell_vfs::FsPolicyRule {
                    prefix: "/work/readonly".to_string(),
                    access: FsAccessLevel::Ro,
                },
                nanocell_vfs::FsPolicyRule {
                    prefix: "/work/readonly/writable".to_string(),
                    access: FsAccessLevel::Rw,
                },
            ],
        };
        let host = PathBuf::from("/tmp/ws");
        let derived = derive_host_policy_paths(&policy, &host, "/work");
        assert!(!derived.workspace_read_only);
        assert_eq!(derived.deny_paths, vec![host.join("secrets")]);
        assert_eq!(derived.read_only_paths, vec![host.join("readonly")]);
        assert_eq!(
            derived.writable_paths,
            vec![host.join("readonly").join("writable")]
        );
    }

    #[test]
    fn stage_mirror_round_trips_edits_and_deletions() {
        let mut mem = MemoryVfs::new();
        mem.write_file(
            "/work/hello.txt",
            b"v1",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        mem.write_file(
            "/work/remove.txt",
            b"bye",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        let shared: SharedVfs = new_shared_vfs(Box::new(mem));

        let mut mirror = VfsStageMirror::new("/work").unwrap();
        mirror.sync_out(&shared).unwrap();
        assert_eq!(
            fs::read(mirror.stage_dir().join("hello.txt")).unwrap(),
            b"v1"
        );

        fs::write(mirror.stage_dir().join("hello.txt"), b"v2").unwrap();
        fs::write(mirror.stage_dir().join("added.txt"), b"new").unwrap();
        fs::remove_file(mirror.stage_dir().join("remove.txt")).unwrap();

        mirror.sync_in(&shared).unwrap();
        let mut g = shared.lock().unwrap();
        assert_eq!(g.read_file("/work/hello.txt").unwrap(), b"v2");
        assert_eq!(g.read_file("/work/added.txt").unwrap(), b"new");
        assert!(!g.exists("/work/remove.txt"));
    }

    #[test]
    fn join_host_rel_rejects_traversal_and_windows_drive_injection() {
        let base = PathBuf::from("/tmp/stage");
        assert!(join_host_rel(&base, "../escape.txt").is_err());
        assert!(join_host_rel(&base, "a/../../escape.txt").is_err());
        assert!(join_host_rel(&base, "ok/sub.txt").is_ok());
        #[cfg(windows)]
        {
            assert!(join_host_rel(&base, r"C:\Users\victim\pwn.txt").is_err());
            assert!(join_host_rel(&base, r"sub\..\escape.txt").is_err());
        }
    }

    #[test]
    fn derive_host_policy_preserves_deny_workspace_and_first_match_order() {
        let policy = OsFsPolicy {
            default_access: FsAccessLevel::Deny,
            rules: vec![
                nanocell_vfs::FsPolicyRule {
                    prefix: "/work/a".to_string(),
                    access: FsAccessLevel::Ro,
                },
                nanocell_vfs::FsPolicyRule {
                    prefix: "/work/a".to_string(),
                    access: FsAccessLevel::Rw,
                },
                nanocell_vfs::FsPolicyRule {
                    prefix: "/work/a/sub".to_string(),
                    access: FsAccessLevel::Rw,
                },
            ],
        };
        let host = PathBuf::from("/tmp/ws");
        let derived = derive_host_policy_paths(&policy, &host, "/work");
        assert_eq!(derived.workspace_access, FsAccessLevel::Deny);
        assert!(derived.workspace_read_only);
        assert_eq!(
            derived.ordered_rules,
            vec![
                (host.join("a"), FsAccessLevel::Ro),
                (host.join("a").join("sub"), FsAccessLevel::Rw),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn sync_out_handles_readonly_directories_updates_and_cleanup() {
        use std::os::unix::fs::PermissionsExt;

        let mut mem = MemoryVfs::new();
        mem.mkdir(
            "/work/ro_dir/nested",
            MkdirOptions {
                recursive: true,
                mode: Some(0o755),
            },
        )
        .unwrap();
        mem.write_file(
            "/work/ro_dir/nested/file.txt",
            b"v1",
            WriteFileOptions {
                recursive: true,
                mode: Some(0o444),
            },
        )
        .unwrap();
        mem.chmod("/work/ro_dir/nested", 0o555).unwrap();
        mem.chmod("/work/ro_dir", 0o555).unwrap();
        let shared: SharedVfs = new_shared_vfs(Box::new(mem));

        let mut mirror = VfsStageMirror::new("/work").unwrap();
        let stage_path = mirror.stage_dir().to_path_buf();
        mirror.sync_out(&shared).unwrap();

        let nested_file = stage_path.join("ro_dir/nested/file.txt");
        assert_eq!(fs::read(&nested_file).unwrap(), b"v1");
        assert_eq!(
            fs::symlink_metadata(stage_path.join("ro_dir"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
        assert_eq!(
            fs::symlink_metadata(stage_path.join("ro_dir/nested"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );

        // Update file inside read-only dir in VFS and re-sync out without EACCES.
        shared
            .lock()
            .unwrap()
            .write_file(
                "/work/ro_dir/nested/file.txt",
                b"v2",
                WriteFileOptions {
                    recursive: false,
                    mode: Some(0o444),
                },
            )
            .unwrap();
        mirror.sync_out(&shared).unwrap();
        assert_eq!(fs::read(&nested_file).unwrap(), b"v2");
        assert_eq!(
            fs::symlink_metadata(stage_path.join("ro_dir"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );

        mirror.cleanup();
        assert!(!stage_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn sync_in_does_not_delete_unreadable_chmod_000_file_from_vfs() {
        use std::os::unix::fs::PermissionsExt;

        // SAFETY: `libc::geteuid` is an infallible POSIX query.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let mut mem = MemoryVfs::new();
        mem.write_file(
            "/work/secret.txt",
            b"keep-me",
            WriteFileOptions {
                recursive: true,
                mode: Some(0o644),
            },
        )
        .unwrap();
        let shared: SharedVfs = new_shared_vfs(Box::new(mem));

        let mut mirror = VfsStageMirror::new("/work").unwrap();
        mirror.sync_out(&shared).unwrap();

        let host_file = mirror.stage_dir().join("secret.txt");
        fs::set_permissions(&host_file, fs::Permissions::from_mode(0o000)).unwrap();

        // File became unreadable on disk (`chmod 000`) -> must NOT be deleted from VFS.
        mirror.sync_in(&shared).unwrap();
        assert_eq!(
            shared.lock().unwrap().read_file("/work/secret.txt").unwrap(),
            b"keep-me"
        );

        // Once actually removed from disk, subsequent `sync_in` deletes it from VFS.
        fs::set_permissions(&host_file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&host_file).unwrap();
        mirror.sync_in(&shared).unwrap();
        assert!(!shared.lock().unwrap().exists("/work/secret.txt"));
    }

    #[test]
    fn stage_mirror_incremental_delta_sync_and_batched_sqlite_commit() {
        use nanocell_vfs::{SqliteVfs, SqliteVfsOptions};
        use std::time::Instant;

        let db_dir = tempfile::tempdir().unwrap();
        let db_path = db_dir.path().join("vfs.sqlite");
        let mut sqlite = SqliteVfs::new(SqliteVfsOptions {
            filename: Some(db_path),
            ..SqliteVfsOptions::default()
        })
        .unwrap();
        run_transaction(&mut sqlite, |vfs| {
            for i in 0..500 {
                vfs.write_file(
                    &format!("/work/file_{i:03}.txt"),
                    format!("initial payload {i:04} {}", "x".repeat(4096)).as_bytes(),
                    WriteFileOptions {
                        recursive: true,
                        mode: Some(0o644),
                    },
                )?;
            }
            Ok(())
        })
        .unwrap();
        let shared: SharedVfs = new_shared_vfs(Box::new(sqlite));
        let mut mirror = VfsStageMirror::new("/work").unwrap();

        let t_cold_out = Instant::now();
        mirror.sync_out(&shared).unwrap();
        let cold_out_ms = t_cold_out.elapsed().as_secs_f64() * 1000.0;

        // Simulate time past the racy-clean margin so host stat-cache hits on unchanged files.
        mirror.last_sync_wall = Some(SystemTime::now() + RACY_CLEAN_MARGIN + Duration::from_secs(1));

        let t_noop_out = Instant::now();
        mirror.sync_out(&shared).unwrap();
        let noop_out_ms = t_noop_out.elapsed().as_secs_f64() * 1000.0;

        mirror.last_sync_wall = Some(SystemTime::now() + RACY_CLEAN_MARGIN + Duration::from_secs(1));

        // Modify 1 file in VFS -> delta sync_out should update only that file.
        shared
            .lock()
            .unwrap()
            .write_file(
                "/work/file_042.txt",
                b"updated via delta",
                WriteFileOptions {
                    recursive: false,
                    mode: Some(0o644),
                },
            )
            .unwrap();
        let t_delta_out = Instant::now();
        mirror.sync_out(&shared).unwrap();
        let delta_out_ms = t_delta_out.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(
            fs::read(mirror.stage_dir().join("file_042.txt")).unwrap(),
            b"updated via delta"
        );
        assert!(
            fs::read(mirror.stage_dir().join("file_000.txt"))
                .unwrap()
                .starts_with(b"initial payload 0000")
        );

        // Zero-change sync_in (non-racy host stat cache hit -> 0 SHA-256, 0 VFS lock/tx).
        mirror.last_sync_wall = Some(SystemTime::now() + RACY_CLEAN_MARGIN + Duration::from_secs(1));
        let t_noop_in = Instant::now();
        mirror.sync_in(&shared).unwrap();
        let noop_in_ms = t_noop_in.elapsed().as_secs_f64() * 1000.0;

        // Modify 50 files on disk -> batched single-transaction sync_in to file-backed SqliteVfs.
        mirror.last_sync_wall = Some(SystemTime::now() + RACY_CLEAN_MARGIN + Duration::from_secs(1));
        for i in 0..50 {
            fs::write(
                mirror.stage_dir().join(format!("file_{i:03}.txt")),
                format!("host edit {i}"),
            )
            .unwrap();
        }
        fs::remove_file(mirror.stage_dir().join("file_499.txt")).unwrap();
        let t_batch_in = Instant::now();
        mirror.sync_in(&shared).unwrap();
        let batch_in_ms = t_batch_in.elapsed().as_secs_f64() * 1000.0;

        println!(
            "[vfs_sync 500x4KiB file-SqliteVfs] cold_out={cold_out_ms:.2}ms noop_out={noop_out_ms:.2}ms delta1_out={delta_out_ms:.2}ms noop_in={noop_in_ms:.2}ms batch50_in={batch_in_ms:.2}ms"
        );

        let mut g = shared.lock().unwrap();
        assert_eq!(g.read_file("/work/file_000.txt").unwrap(), b"host edit 0");
        assert_eq!(g.read_file("/work/file_049.txt").unwrap(), b"host edit 49");
        assert!(
            g.read_file("/work/file_050.txt")
                .unwrap()
                .starts_with(b"initial payload 0050")
        );
        assert!(!g.exists("/work/file_499.txt"));
    }

    #[test]
    fn stage_mirror_noop_sync_out_is_o1_sub_200us_and_still_catches_external_edits() {
        use std::time::Instant;

        let mut mem = MemoryVfs::new();
        for i in 0..500 {
            mem.write_file(
                &format!("/work/file_{i:03}.txt"),
                format!("payload-{i:04}-{}", "a".repeat(4096)).as_bytes(),
                WriteFileOptions {
                    recursive: true,
                    mode: Some(0o644),
                },
            )
            .unwrap();
        }
        let shared: SharedVfs = new_shared_vfs(Box::new(mem));
        let mut mirror = VfsStageMirror::new("/work").unwrap();
        mirror.sync_out(&shared).unwrap();

        // Immediately inside the 50 ms RACY_CLEAN_MARGIN window (NO artificial wall-clock jump!),
        // NO-OP sync_out must hit the O(1) clean fast path in well under 0.2 ms.
        let noop_iters = 20usize;
        let t_noop = Instant::now();
        for _ in 0..noop_iters {
            mirror.sync_out(&shared).unwrap();
        }
        let noop_avg_ms = t_noop.elapsed().as_secs_f64() * 1000.0 / noop_iters as f64;
        println!("[vfs_sync 500x4KiB MemoryVfs] immediate_noop_out={noop_avg_ms:.4}ms");
        assert!(
            noop_avg_ms < 0.2,
            "expected NO-OP sync_out < 0.2 ms, got {noop_avg_ms:.4} ms"
        );

        // 1-file VFS delta on clean stage must also stay fast (O(delta), not O(500)).
        shared
            .lock()
            .unwrap()
            .write_file(
                "/work/file_123.txt",
                b"delta-updated",
                WriteFileOptions {
                    recursive: false,
                    mode: Some(0o644),
                },
            )
            .unwrap();
        let t_delta = Instant::now();
        mirror.sync_out(&shared).unwrap();
        let delta_ms = t_delta.elapsed().as_secs_f64() * 1000.0;
        println!("[vfs_sync 500x4KiB MemoryVfs] clean_delta1_out={delta_ms:.4}ms");

        // Now simulate an external host edit within < 50 ms with IDENTICAL byte length!
        let stage_path = mirror.stage_dir().to_path_buf();
        assert_eq!(
            fs::read(stage_path.join("file_123.txt")).unwrap(),
            b"delta-updated"
        );
        fs::write(stage_path.join("file_123.txt"), b"DELTA-CORRUPT").unwrap();
        // sync_out MUST catch the exposed external edit and restore VFS content!
        mirror.sync_out(&shared).unwrap();
        assert_eq!(
            fs::read(stage_path.join("file_123.txt")).unwrap(),
            b"delta-updated"
        );

        // And an immediate same-length edit synced IN within < 50 ms MUST be detected by sync_in!
        fs::write(stage_path.join("file_123.txt"), b"SAME-LEN-EDIT").unwrap();
        mirror.sync_in(&shared).unwrap();
        assert_eq!(
            shared.read().unwrap().read_file_shared("/work/file_123.txt").unwrap(),
            Some(b"SAME-LEN-EDIT".to_vec())
        );

        // Even AFTER a clean `sync_in`, a caller holding the cached `stage_path` who mutates
        // an existing file in-place without calling `stage_dir()` again MUST still be healed
        // by the next `sync_out`!
        fs::write(stage_path.join("file_123.txt"), b"POST-IN-CORR!").unwrap();
        mirror.sync_out(&shared).unwrap();
        assert_eq!(
            fs::read(stage_path.join("file_123.txt")).unwrap(),
            b"SAME-LEN-EDIT",
            "post-sync_in in-place host corruption must be healed by sync_out"
        );
    }
}
