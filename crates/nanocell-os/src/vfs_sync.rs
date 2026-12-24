//! Bidirectional incremental staging mirror between a Nanocell [`SharedVfs`] subtree and a
//! private host directory for host-process **Native OS Backend** execution, plus `PolicyVfs`
//! host path derivation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use nanocell_engine::SharedVfs;
use nanocell_vfs::{
    FileType, FsAccessLevel, MkdirOptions, RmOptions, WriteFileOptions, normalize_path,
};
use sha2::{Digest, Sha256};

use crate::config::{OsError, OsFsPolicy, OsResult};

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryKind {
    Dir,
    File { hash: [u8; 32] },
    Symlink { target: String },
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

fn is_subpath_or_equal(candidate: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    candidate == prefix
        || candidate
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn rel_from_prefix<'a>(guest_path: &'a str, prefix: &str) -> Option<&'a str> {
    if !is_subpath_or_equal(guest_path, prefix) {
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

fn join_host_rel(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        out.push(seg);
    }
    out
}

/// Host filesystem allow/deny path sets derived from a session's `PolicyVfs` rules relative to
/// `host_work_dir` (corresponding to `vfs_base_prefix`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DerivedHostPolicyPaths {
    pub read_only_paths: Vec<PathBuf>,
    pub writable_paths: Vec<PathBuf>,
    pub deny_paths: Vec<PathBuf>,
    pub workspace_read_only: bool,
}

/// Derive host-side `ro`, `rw`, and `deny` path constraints from `policy` relative to
/// `host_work_dir` (mapped to `vfs_base_prefix`).
pub fn derive_host_policy_paths(
    policy: &OsFsPolicy,
    host_work_dir: &Path,
    vfs_base_prefix: &str,
) -> DerivedHostPolicyPaths {
    let norm_base = normalize_path(vfs_base_prefix).unwrap_or_else(|_| "/work".to_string());
    let mut workspace_read_only = !matches!(policy.default_access, FsAccessLevel::Rw);
    let mut best_covering_len = 0usize;

    let mut ro = BTreeSet::new();
    let mut rw = BTreeSet::new();
    let mut deny = BTreeSet::new();

    for rule in &policy.rules {
        let Ok(norm_rule) = normalize_path(&rule.prefix) else {
            continue;
        };
        if (norm_rule == norm_base || is_subpath_or_equal(&norm_base, &norm_rule))
            && norm_rule.len() >= best_covering_len
        {
            best_covering_len = norm_rule.len();
            workspace_read_only = !matches!(rule.access, FsAccessLevel::Rw);
        }
        if let Some(rel) = rel_from_prefix(&norm_rule, &norm_base)
            && !rel.is_empty()
        {
            let target = join_host_rel(host_work_dir, rel);
            match rule.access {
                FsAccessLevel::Deny | FsAccessLevel::List => {
                    deny.insert(target);
                }
                FsAccessLevel::Ro => {
                    ro.insert(target);
                }
                FsAccessLevel::Rw => {
                    rw.insert(target);
                }
            }
        }
    }

    DerivedHostPolicyPaths {
        read_only_paths: ro.into_iter().collect(),
        writable_paths: rw.into_iter().collect(),
        deny_paths: deny.into_iter().collect(),
        workspace_read_only,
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
    /// Create a new private staging directory mirroring `vfs_base_prefix`.
    pub fn new(vfs_base_prefix: &str) -> OsResult<Self> {
        let norm_prefix = normalize_path(vfs_base_prefix)
            .map_err(|e| OsError::invalid_arg(format!("invalid vfsBasePrefix: {e}")))?;
        let base = std::env::temp_dir().join(format!("nanocell-os-stage-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base)
            .map_err(|e| OsError::runtime(format!("create OS stage dir failed: {e}")))?;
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
                walk_vfs(&mut **guard, &self.vfs_base_prefix, "", &mut desired);
            }
        }

        let on_disk = scan_host_dir(&self.stage_dir);

        // 1. Prune removed paths (deepest first).
        let mut to_remove: Vec<&String> = on_disk
            .keys()
            .filter(|rel| !desired.contains_key(*rel))
            .collect();
        to_remove.sort_by_key(|a| std::cmp::Reverse(a.len()));
        for rel in to_remove {
            let full = join_host_rel(&self.stage_dir, rel);
            let _ = remove_path_any(&full);
        }

        // 2. Materialize directories (shallowest first).
        let mut dirs: Vec<(&String, &EntryMeta)> = desired
            .iter()
            .filter(|(_, (m, _))| matches!(m.kind, EntryKind::Dir))
            .map(|(k, (m, _))| (k, m))
            .collect();
        dirs.sort_by_key(|(k, _)| k.len());
        for (rel, meta) in dirs {
            let full = join_host_rel(&self.stage_dir, rel);
            if let Some(prev) = on_disk.get(rel)
                && !matches!(prev.kind, EntryKind::Dir)
            {
                let _ = remove_path_any(&full);
            }
            fs::create_dir_all(&full)
                .map_err(|e| OsError::runtime(format!("create stage dir {full:?}: {e}")))?;
            set_host_mode(&full, if meta.mode == 0 { 0o755 } else { meta.mode });
        }

        // 3. Materialize files and symlinks.
        for (rel, (meta, content)) in &desired {
            match &meta.kind {
                EntryKind::Dir => {}
                EntryKind::Symlink { target } => {
                    if let Some(prev) = on_disk.get(rel)
                        && matches!(&prev.kind, EntryKind::Symlink { target: t } if t == target)
                    {
                        continue;
                    }
                    let full = join_host_rel(&self.stage_dir, rel);
                    let _ = remove_path_any(&full);
                    if let Some(parent) = full.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = create_host_symlink(target, &full);
                }
                EntryKind::File { hash } => {
                    if let Some(prev) = on_disk.get(rel)
                        && matches!(&prev.kind, EntryKind::File { hash: h } if h == hash)
                        && (prev.mode & 0o777) == (meta.mode & 0o777)
                    {
                        continue;
                    }
                    let full = join_host_rel(&self.stage_dir, rel);
                    if let Some(prev) = on_disk.get(rel)
                        && !matches!(prev.kind, EntryKind::File { .. })
                    {
                        let _ = remove_path_any(&full);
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
                        set_host_mode(&full, if meta.mode == 0 { 0o644 } else { meta.mode });
                    }
                }
            }
        }

        self.last_snapshot = scan_host_dir(&self.stage_dir);
        Ok(())
    }

    /// Diff `stage_dir` against the pre-exec snapshot and apply additions, edits, and deletions
    /// back into `vfs` (honoring `PolicyVfs`).
    pub fn sync_in(&mut self, vfs: &SharedVfs) -> OsResult<()> {
        let after = scan_host_dir(&self.stage_dir);
        let before = &self.last_snapshot;

        let mut deleted: Vec<&String> = before
            .keys()
            .filter(|rel| !after.contains_key(*rel))
            .collect();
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
                EntryKind::Dir => {}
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
                    if let Some(p) = prev
                        && matches!(&p.kind, EntryKind::File { hash: h } if h == hash)
                        && (p.mode & 0o777) == (meta.mode & 0o777)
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
                    let full = join_host_rel(&self.stage_dir, rel);
                    if let Ok(bytes) = fs::read(&full) {
                        let _ = guard.write_file(
                            &guest,
                            &bytes,
                            WriteFileOptions {
                                recursive: true,
                                mode: Some(meta.mode & 0o7777),
                            },
                        );
                    }
                }
            }
        }

        drop(guard);
        self.last_snapshot = after;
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
    out: &mut BTreeMap<String, (EntryMeta, Option<Vec<u8>>)>,
) {
    let guest_dir = join_guest(base_prefix, rel_dir);
    let Ok(entries) = vfs.readdir(&guest_dir) else {
        return;
    };
    for entry in entries {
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
                walk_vfs(vfs, base_prefix, &rel, out);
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
    scan_host_dir_rec(root, "", &mut out);
    out
}

fn scan_host_dir_rec(dir: &Path, rel_dir: &str, out: &mut BTreeMap<String, EntryMeta>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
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
        if ft.is_symlink() {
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
            }
        } else if ft.is_dir() {
            out.insert(
                rel.clone(),
                EntryMeta {
                    kind: EntryKind::Dir,
                    mode: host_mode(&meta, 0o755),
                },
            );
            scan_host_dir_rec(&abs, &rel, out);
        } else if ft.is_file()
            && let Ok(bytes) = fs::read(&abs)
        {
            out.insert(
                rel,
                EntryMeta {
                    kind: EntryKind::File {
                        hash: sha256_bytes(&bytes),
                    },
                    mode: host_mode(&meta, 0o644),
                },
            );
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
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(_) => Ok(()),
    }
}

/// Remove a temporary directory with short backoff retries for Windows delayed handle release.
pub(crate) fn remove_dir_with_retries(dir: &Path) {
    if !dir.exists() {
        return;
    }
    let delays_ms = [0u64, 50, 120, 250];
    for delay in delays_ms {
        if delay > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
        if fs::remove_dir_all(dir).is_ok() || !dir.exists() {
            return;
        }
    }
}

/// Canonicalize `path` while stripping the Windows `\\?\` extended verbatim prefix so child
/// processes like `cmd.exe` and `bwrap`/`sandbox-exec` receive standard paths.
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
    use std::sync::{Arc, Mutex};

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
        let shared: SharedVfs = Arc::new(Mutex::new(Box::new(mem)));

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
}
