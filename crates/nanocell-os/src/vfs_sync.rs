//! Bidirectional incremental staging mirror between a Nanocell [`SharedVfs`] subtree and a
//! private host directory for host-process **Native OS Backend** execution, plus `PolicyVfs`
//! host path derivation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};

use nanocell_engine::SharedVfs;
use nanocell_vfs::{
    FileType, FsAccessLevel, MkdirOptions, RmOptions, WriteFileOptions,
    is_normalized_subpath_or_equal, normalize_path,
};
use sha2::{Digest, Sha256};

use crate::config::{OsError, OsFsPolicy, OsResult};

const MAX_STAGE_DEPTH: usize = 64;
const MAX_STAGE_ENTRIES: usize = 100_000;
const MAX_STAGE_FILE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryKind {
    Dir,
    File { hash: [u8; 32] },
    Symlink { target: String },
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

fn sha256_file_bounded(path: &Path) -> std::io::Result<Option<[u8; 32]>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.len() > MAX_STAGE_FILE_BYTES {
        return Ok(None);
    }
    let file = fs::File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_STAGE_FILE_BYTES {
            return Ok(None);
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(Some(out))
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
            disposed: false,
        })
    }

    pub fn stage_dir(&self) -> &Path {
        &self.stage_dir
    }

    /// Materialize the current VFS subtree (`vfs_base_prefix`) into `stage_dir`, updating only
    /// changed entries and pruning deleted ones.
    pub fn sync_out(&mut self, vfs: &SharedVfs) -> OsResult<()> {
        let mut desired: BTreeMap<String, (EntryMeta, Option<Vec<u8>>)> = BTreeMap::new();
        {
            let mut guard = vfs
                .lock()
                .map_err(|_| OsError::runtime("VFS mutex poisoned during sync_out"))?;
            if guard.exists(&self.vfs_base_prefix) {
                walk_vfs(&mut **guard, &self.vfs_base_prefix, "", 0, &mut desired);
            }
        }

        // 0. Temporarily make existing stage directories writable so pruning and child
        //    updates inside read-only (`0o555` / `0o500`) directories succeed.
        ensure_stage_dirs_writable(&self.stage_dir, 0);

        let on_disk = scan_host_dir(&self.stage_dir);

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
            .filter(|(_, (m, _))| matches!(m.kind, EntryKind::Dir))
            .map(|(k, (m, _))| (k, m))
            .collect();
        dirs.sort_by_key(|(k, _)| k.len());
        for &(rel, meta) in &dirs {
            let full = join_host_rel(&self.stage_dir, rel)?;
            ensure_no_reparse_ancestors(&self.stage_dir, rel)?;
            if let Some(prev) = on_disk.get(rel)
                && !matches!(prev.kind, EntryKind::Dir)
            {
                remove_path_any(&full).map_err(|e| {
                    OsError::runtime(format!("replace non-dir stage path {full:?}: {e}"))
                })?;
            }
            fs::create_dir_all(&full)
                .map_err(|e| OsError::runtime(format!("create stage dir {full:?}: {e}")))?;
            let temp_mode = if meta.mode == 0 {
                0o755
            } else {
                meta.mode | 0o700
            };
            set_host_mode(&full, temp_mode);
        }

        // 3. Materialize files and symlinks.
        let mut next_snapshot: BTreeMap<String, EntryMeta> = BTreeMap::new();
        for (rel, (meta, _)) in &desired {
            if matches!(meta.kind, EntryKind::Dir) {
                next_snapshot.insert(rel.clone(), meta.clone());
            }
        }

        for (rel, (meta, content)) in &desired {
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
                EntryKind::File { hash } => {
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
                        && matches!(&prev.kind, EntryKind::File { hash: h } if h == hash)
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
                    if let Some(bytes) = content {
                        fs::write(&full, bytes).map_err(|e| {
                            OsError::runtime(format!("write stage file {full:?}: {e}"))
                        })?;
                        let effective_mode = if meta.mode == 0 { 0o644 } else { meta.mode };
                        set_host_mode(&full, effective_mode);
                        let stored_mode = if cfg!(unix) {
                            effective_mode
                        } else {
                            fs::symlink_metadata(&full)
                                .map(|m| host_mode(&m, 0o644))
                                .unwrap_or(0o644)
                        };
                        next_snapshot.insert(
                            rel.clone(),
                            EntryMeta {
                                kind: EntryKind::File { hash: *hash },
                                mode: stored_mode,
                            },
                        );
                    }
                }
            }
        }

        // 4. Apply final directory modes (deepest first) after all children exist.
        for &(rel, meta) in dirs.iter().rev() {
            let full = join_host_rel(&self.stage_dir, rel)?;
            set_host_mode(&full, if meta.mode == 0 { 0o755 } else { meta.mode });
        }

        self.last_snapshot = next_snapshot;
        Ok(())
    }

    /// Diff `stage_dir` against the pre-exec snapshot and apply additions, edits, and deletions
    /// back into `vfs` (honoring `PolicyVfs`).
    pub fn sync_in(&mut self, vfs: &SharedVfs) -> OsResult<()> {
        let after = scan_host_dir(&self.stage_dir);
        let before = &self.last_snapshot;

        let mut deleted: Vec<&String> = Vec::new();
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
                    deleted.push(rel);
                } else {
                    retained_from_before.insert(rel.clone(), prev_meta.clone());
                }
            }
        }
        deleted.sort_by_key(|a| std::cmp::Reverse(a.len()));

        let mut dirs: Vec<(&String, &EntryMeta)> = after
            .iter()
            .filter(|(_, m)| matches!(m.kind, EntryKind::Dir))
            .collect();
        dirs.sort_by_key(|(k, _)| k.len());

        let mut guard = vfs
            .lock()
            .map_err(|_| OsError::runtime("VFS mutex poisoned during sync_in"))?;

        for rel in deleted {
            let guest = join_guest(&self.vfs_base_prefix, rel);
            let _ = guard.rm(
                &guest,
                RmOptions {
                    recursive: true,
                    force: true,
                },
            );
        }

        for (rel, meta) in dirs {
            let guest = join_guest(&self.vfs_base_prefix, rel);
            let prev = before.get(rel);
            if let Some(p) = prev
                && matches!(p.kind, EntryKind::Dir)
            {
                if (p.mode & 0o777) != (meta.mode & 0o777) {
                    let _ = guard.chmod(&guest, meta.mode & 0o7777);
                }
                continue;
            }
            if prev.is_some() {
                let _ = guard.rm(
                    &guest,
                    RmOptions {
                        recursive: true,
                        force: true,
                    },
                );
            }
            let _ = guard.mkdir(
                &guest,
                MkdirOptions {
                    recursive: true,
                    mode: Some(meta.mode & 0o7777),
                },
            );
        }

        for (rel, meta) in &after {
            let guest = join_guest(&self.vfs_base_prefix, rel);
            let prev = before.get(rel);
            match &meta.kind {
                EntryKind::Dir | EntryKind::Skipped | EntryKind::Other => {}
                EntryKind::Symlink { target } => {
                    if let Some(p) = prev
                        && matches!(&p.kind, EntryKind::Symlink { target: t } if t == target)
                    {
                        continue;
                    }
                    let _ = guard.rm(
                        &guest,
                        RmOptions {
                            recursive: true,
                            force: true,
                        },
                    );
                    let _ = guard.symlink(target, &guest);
                }
                EntryKind::File { hash } => {
                    let mode_same = if cfg!(unix) {
                        prev.is_some_and(|p| (p.mode & 0o777) == (meta.mode & 0o777))
                    } else {
                        true
                    };
                    if let Some(p) = prev
                        && matches!(&p.kind, EntryKind::File { hash: h } if h == hash)
                        && mode_same
                    {
                        continue;
                    }
                    if let Some(p) = prev
                        && !matches!(p.kind, EntryKind::File { .. })
                    {
                        let _ = guard.rm(
                            &guest,
                            RmOptions {
                                recursive: true,
                                force: true,
                            },
                        );
                    }
                    if let Ok(full) = join_host_rel(&self.stage_dir, rel)
                        && fs::symlink_metadata(&full)
                            .is_ok_and(|m| m.is_file() && m.len() <= MAX_STAGE_FILE_BYTES)
                        && let Ok(bytes) = fs::read(&full)
                    {
                        #[cfg(unix)]
                        let write_mode = Some(meta.mode & 0o7777);
                        #[cfg(not(unix))]
                        let write_mode = if prev.is_some() {
                            None
                        } else {
                            Some(meta.mode & 0o7777)
                        };
                        let _ = guard.write_file(
                            &guest,
                            &bytes,
                            WriteFileOptions {
                                recursive: true,
                                mode: write_mode,
                            },
                        );
                    }
                }
            }
        }

        drop(guard);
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

fn walk_vfs(
    vfs: &mut dyn nanocell_vfs::Vfs,
    base_prefix: &str,
    rel_dir: &str,
    depth: usize,
    out: &mut BTreeMap<String, (EntryMeta, Option<Vec<u8>>)>,
) {
    if depth >= MAX_STAGE_DEPTH || out.len() >= MAX_STAGE_ENTRIES {
        return;
    }
    let guest_dir = join_guest(base_prefix, rel_dir);
    let Ok(entries) = vfs.readdir(&guest_dir) else {
        return;
    };
    for entry in entries {
        if out.len() >= MAX_STAGE_ENTRIES {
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
                out.insert(
                    rel.clone(),
                    (
                        EntryMeta {
                            kind: EntryKind::Dir,
                            mode: st.mode & 0o7777,
                        },
                        None,
                    ),
                );
                walk_vfs(vfs, base_prefix, &rel, depth + 1, out);
            }
            FileType::Symlink => {
                if let Ok(target) = vfs.readlink(&guest) {
                    out.insert(
                        rel,
                        (
                            EntryMeta {
                                kind: EntryKind::Symlink { target },
                                mode: 0o777,
                            },
                            None,
                        ),
                    );
                }
            }
            FileType::File => {
                if st.size > MAX_STAGE_FILE_BYTES {
                    continue;
                }
                if let Ok(bytes) = vfs.read_file(&guest) {
                    let hash = sha256_bytes(&bytes);
                    out.insert(
                        rel,
                        (
                            EntryMeta {
                                kind: EntryKind::File { hash },
                                mode: st.mode & 0o7777,
                            },
                            Some(bytes),
                        ),
                    );
                }
            }
        }
    }
}

fn scan_host_dir(root: &Path) -> BTreeMap<String, EntryMeta> {
    let mut out = BTreeMap::new();
    scan_host_dir_rec(root, "", 0, &mut out);
    out
}

fn scan_host_dir_rec(
    dir: &Path,
    rel_dir: &str,
    depth: usize,
    out: &mut BTreeMap<String, EntryMeta>,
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
            out.insert(
                rel.clone(),
                EntryMeta {
                    kind: EntryKind::Dir,
                    mode: host_mode(&meta, 0o755),
                },
            );
            scan_host_dir_rec(&abs, &rel, depth + 1, out);
        } else if ft.is_file() {
            match sha256_file_bounded(&abs) {
                Ok(Some(hash)) => {
                    out.insert(
                        rel,
                        EntryMeta {
                            kind: EntryKind::File { hash },
                            mode: host_mode(&meta, 0o644),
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
                            mode: host_mode(&meta, 0o644),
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

fn ensure_stage_dirs_writable(dir: &Path, depth: usize) {
    if depth >= MAX_STAGE_DEPTH {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(dir)
        && !is_symlink_or_reparse(&meta)
        && meta.is_dir()
    {
        clear_readonly_attr(dir);
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(child_meta) = fs::symlink_metadata(&p)
                && !is_symlink_or_reparse(&child_meta)
                && child_meta.is_dir()
            {
                ensure_stage_dirs_writable(&p, depth + 1);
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
}
