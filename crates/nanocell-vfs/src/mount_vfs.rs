use std::collections::{BTreeMap, HashMap};

use uuid::Uuid;

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::memory_vfs::MemoryVfs;
use crate::path::{
    is_host_namespace_path, is_normalized_subpath_or_equal, join_path, normalize_path,
    resolve_symlink_target, split_path,
};
use crate::policy_vfs::{FsAccessLevel, PolicyVfs, PolicyVfsOptions};
use crate::types::{
    DiffEntry, FileType, GcResult, MkdirOptions, RmOptions, SharedVfsHandle, SnapshotInfo, Vfs,
    VfsChange, VfsDirent, VfsStat, WriteFileOptions, now_ms,
};

const MAX_SYMLINK_DEPTH: usize = 40;
const MAX_REV_CHECKPOINTS: usize = 256;

struct MountEntry {
    id: u64,
    mount_point: String,
    vfs: Box<dyn Vfs>,
    virtual_mount: bool,
    exclude_from_diff: bool,
    alias: bool,
}

impl MountEntry {
    fn is_tracked(&self) -> bool {
        !self.virtual_mount && !self.alias
    }
}

struct CompositeSnapshot {
    info: SnapshotInfo,
    child_snapshots: HashMap<String, String>,
}

/// Composes multiple VFS instances under a unified POSIX mount table
/// (e.g. `/` -> `SqliteVfs`, `/repo` -> `OverlayVfs`, `/tmp` -> `MemoryVfs`).
pub struct MountVfs {
    mounts: Vec<MountEntry>,
    next_mount_id: u64,
    snapshots: HashMap<String, CompositeSnapshot>,
    composite_rev: i64,
    last_tracked_revs: HashMap<u64, i64>,
    rev_checkpoints: BTreeMap<i64, HashMap<u64, i64>>,
    evicted_through_rev: Option<i64>,
    has_multi_mount_history: bool,
    next_virtual_ino: i64,
    virtual_inodes: HashMap<i64, (String, String, i64)>,
}

impl MountVfs {
    pub fn new(root: Box<dyn Vfs>) -> Self {
        Self {
            mounts: vec![MountEntry {
                id: 1,
                mount_point: "/".to_string(),
                vfs: root,
                virtual_mount: false,
                exclude_from_diff: false,
                alias: false,
            }],
            next_mount_id: 2,
            snapshots: HashMap::new(),
            composite_rev: 0,
            last_tracked_revs: HashMap::new(),
            rev_checkpoints: BTreeMap::new(),
            evicted_through_rev: None,
            has_multi_mount_history: false,
            next_virtual_ino: 1,
            virtual_inodes: HashMap::new(),
        }
    }

    pub fn mount(&mut self, mount_point: &str, vfs: Box<dyn Vfs>) -> VfsResult<()> {
        self.mount_inner(mount_point, vfs, false, false, false)
    }

    /// Mount an ephemeral writable `tmpfs` (such as default `/tmp` backed by `MemoryVfs`).
    ///
    /// Participates in `snapshot`/`rollback` (so atomic executions clean up scratch files on
    /// error/timeout), is excluded from `diff()` (so temporary files never pollute workspace
    /// diffs), and is NOT returned by `virtual_mount_points()` (preserving strict `PolicyVfs`
    /// default-deny isolation).
    pub fn mount_tmpfs(&mut self, mount_point: &str, vfs: Box<dyn Vfs>) -> VfsResult<()> {
        self.mount_inner(mount_point, vfs, false, true, false)
    }

    /// Mount an ephemeral virtual filesystem (such as `/usr/bin`) that is visible to
    /// reads/stats/readdir across the VFS but excluded from snapshots, diffs, revisions,
    /// transactions, and GC so it never perturbs user/workspace VFS state.
    pub fn mount_virtual(&mut self, mount_point: &str, vfs: Box<dyn Vfs>) -> VfsResult<()> {
        self.mount_inner(mount_point, vfs, true, true, false)
    }

    /// Mount an alias sharing an already-mounted backend instance. Like virtual mounts,
    /// aliases are excluded from transactions, snapshots, diffs, revisions, and GC so the
    /// underlying storage is never double-counted or double-transacted; unlike virtual mounts,
    /// aliases are not listed by [`Self::virtual_mount_points`].
    pub fn mount_alias(&mut self, mount_point: &str, vfs: Box<dyn Vfs>) -> VfsResult<()> {
        self.mount_inner(mount_point, vfs, false, true, true)
    }

    /// Populate and mount (or atomically replace) a read-only virtual in-memory directory
    /// (such as `/usr/bin` or `<home>/nanocell/tools`) excluded from snapshots and diffs.
    pub fn mount_virtual_files<I>(&mut self, mount_point: &str, files: I, mode: u32) -> VfsResult<()>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let norm = normalize_path(mount_point)?;
        if norm == "/" || norm == "/dev" || norm.starts_with("/dev/") {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                format!("cannot mount virtual files at reserved path '{norm}'"),
            ));
        }
        let mut mem = MemoryVfs::new();
        let mut sorted: Vec<(String, String)> = files.into_iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, content) in sorted {
            let rel = name.trim_start_matches('/');
            if rel.is_empty() {
                continue;
            }
            let file_path = format!("/{rel}");
            mem.write_file(
                &file_path,
                content.as_bytes(),
                WriteFileOptions {
                    recursive: true,
                    mode: Some(mode),
                },
            )?;
        }
        let ro_policy = PolicyVfs::new(
            mem,
            PolicyVfsOptions {
                rules: Vec::new(),
                default_access: FsAccessLevel::Ro,
                on_audit: None,
            },
        )?;
        self.mount_virtual(&norm, Box::new(ro_policy))
    }

    /// Return the normalized mount points of all currently registered read-only virtual layers
    /// (e.g. `/usr/bin`, `/usr/lib/nanocell`, `<homeDir>/nanocell/tools`).
    pub fn virtual_mount_points(&self) -> Vec<String> {
        let mut points: Vec<String> = self
            .mounts
            .iter()
            .filter(|m| m.virtual_mount)
            .map(|m| m.mount_point.clone())
            .collect();
        points.sort();
        points.dedup();
        points
    }

    fn mount_inner(
        &mut self,
        mount_point: &str,
        vfs: Box<dyn Vfs>,
        virtual_mount: bool,
        exclude_from_diff: bool,
        alias: bool,
    ) -> VfsResult<()> {
        let norm = normalize_path(mount_point)?;
        let replaced_tracked = self
            .mounts
            .iter()
            .any(|m| m.mount_point == norm && m.is_tracked());
        self.mounts.retain(|m| m.mount_point != norm);
        let id = self.next_mount_id;
        self.next_mount_id += 1;
        if (!virtual_mount && !alias && norm != "/") || replaced_tracked {
            self.has_multi_mount_history = true;
        }
        self.mounts.push(MountEntry {
            id,
            mount_point: norm,
            vfs,
            virtual_mount,
            exclude_from_diff,
            alias,
        });
        self.mounts
            .sort_by(|a, b| b.mount_point.len().cmp(&a.mount_point.len()));
        Ok(())
    }

    pub fn unmount(&mut self, mount_point: &str) -> VfsResult<()> {
        let norm = normalize_path(mount_point)?;
        if norm == "/" {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "cannot unmount root (\"/\")",
            ));
        }
        let was_tracked = self
            .mounts
            .iter()
            .find(|m| m.mount_point == norm)
            .map(MountEntry::is_tracked);
        let before = self.mounts.len();
        self.mounts.retain(|m| m.mount_point != norm);
        if self.mounts.len() == before {
            return Err(
                VfsError::new(VfsErrorCode::Enoent, format!("no mount at {norm}"))
                    .with_path(&norm),
            );
        }
        if was_tracked == Some(true) {
            self.has_multi_mount_history = true;
        }
        Ok(())
    }

    pub fn mount_points(&self) -> Vec<&str> {
        self.mounts.iter().map(|m| m.mount_point.as_str()).collect()
    }

    fn route_direct_idx(&self, norm_path: &str) -> VfsResult<(usize, String)> {
        for (idx, entry) in self.mounts.iter().enumerate() {
            if is_normalized_subpath_or_equal(norm_path, &entry.mount_point) {
                let inner_path = if entry.mount_point == "/" {
                    norm_path.to_string()
                } else if norm_path == entry.mount_point {
                    "/".to_string()
                } else {
                    norm_path[entry.mount_point.len()..].to_string()
                };
                return Ok((idx, inner_path));
            }
        }
        Err(
            VfsError::new(VfsErrorCode::Enoent, "no matching mount").with_path(norm_path),
        )
    }

    fn is_virtual_mount_ancestor(&self, norm_path: &str) -> VfsResult<bool> {
        if norm_path == "/" {
            return Ok(true);
        }
        for m in &self.mounts {
            if m.mount_point != "/"
                && m.mount_point != norm_path
                && is_normalized_subpath_or_equal(&m.mount_point, norm_path)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn is_active_mount_point(&self, norm_path: &str) -> bool {
        self.mounts
            .iter()
            .any(|m| m.mount_point != "/" && m.mount_point == norm_path)
    }

    fn resolve_across_mounts(
        &mut self,
        input_path: &str,
        follow_last: bool,
        depth: usize,
    ) -> VfsResult<(usize, String, String)> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(
                VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                    .with_path(input_path),
            );
        }
        let norm = normalize_path(input_path)?;
        if norm == "/" {
            let (idx, inner) = self.route_direct_idx("/")?;
            return Ok((idx, inner, "/".to_string()));
        }

        let parts = split_path(&norm)?;
        let mut acc = String::new();
        for (i, part) in parts.iter().enumerate() {
            let is_last = i == parts.len() - 1;
            acc.push('/');
            acc.push_str(part);
            let (idx, inner) = self.route_direct_idx(&acc)?;
            match self.mounts[idx].vfs.lstat(&inner) {
                Ok(lst) => {
                    if lst.file_type == FileType::Symlink && (!is_last || follow_last) {
                        let target = self.mounts[idx].vfs.readlink(&inner)?;
                        let resolved_target = resolve_symlink_target(&acc, &target)?;
                        let remaining = &parts[i + 1..];
                        let next_input = if remaining.is_empty() {
                            resolved_target
                        } else {
                            let mut segs: Vec<&str> = Vec::with_capacity(remaining.len() + 1);
                            segs.push(&resolved_target);
                            for r in remaining {
                                segs.push(r.as_str());
                            }
                            join_path(&segs)?
                        };
                        return self.resolve_across_mounts(&next_input, follow_last, depth + 1);
                    }
                }
                Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                    if self.is_virtual_mount_ancestor(&acc)? {
                        continue;
                    }
                    let (d_idx, d_inner) = self.route_direct_idx(&norm)?;
                    return Ok((d_idx, d_inner, norm));
                }
                Err(e) => return Err(e),
            }
        }
        let (idx, inner) = self.route_direct_idx(&acc)?;
        Ok((idx, inner, acc))
    }

    fn mount_idx_by_point(&self, mp: &str) -> Option<usize> {
        self.mounts.iter().position(|m| m.mount_point == mp)
    }

    fn direct_child_mount_names(&self, norm_dir: &str) -> VfsResult<Vec<String>> {
        let mut names = BTreeMap::new();
        for entry in &self.mounts {
            if entry.mount_point == "/" || entry.mount_point == norm_dir {
                continue;
            }
            if !is_normalized_subpath_or_equal(&entry.mount_point, norm_dir) {
                continue;
            }
            let rel = if norm_dir == "/" {
                &entry.mount_point[1..]
            } else {
                &entry.mount_point[norm_dir.len() + 1..]
            };
            if let Some(first) = rel.split('/').next() {
                names.insert(first.to_string(), ());
            }
        }
        Ok(names.into_keys().collect())
    }
}

impl Vfs for MountVfs {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        let (idx, inner, _) = self.resolve_across_mounts(path, true, 0)?;
        self.mounts[idx].vfs.read_file(&inner)
    }

    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        let (idx, inner, _) = self.resolve_across_mounts(path, true, 0)?;
        self.mounts[idx].vfs.write_file(&inner, data, opts)
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        let (idx, inner, _) = self.resolve_across_mounts(path, true, 0)?;
        self.mounts[idx].vfs.append_file(&inner, data)
    }

    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        let (idx, inner, _) = self.resolve_across_mounts(path, true, 0)?;
        self.mounts[idx].vfs.truncate(&inner, length)
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let (idx, inner, _) = self.resolve_across_mounts(path, true, 0)?;
        self.mounts[idx].vfs.read_at(&inner, offset, length)
    }

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let (idx, inner, _) = self.resolve_across_mounts(path, true, 0)?;
        self.mounts[idx].vfs.read_at_into(&inner, offset, dst)
    }

    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let (idx, inner, _) = self.resolve_across_mounts(path, true, 0)?;
        self.mounts[idx].vfs.write_at(&inner, offset, data)
    }

    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        let (idx, inner, _) = self.resolve_across_mounts(path, false, 0)?;
        self.mounts[idx].vfs.mkdir(&inner, opts)
    }

    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        let (idx, inner, resolved) = self.resolve_across_mounts(path, true, 0)?;
        let mut merged: BTreeMap<String, VfsDirent> = BTreeMap::new();
        match self.mounts[idx].vfs.readdir(&inner) {
            Ok(list) => {
                for e in list {
                    merged.insert(e.name.clone(), e);
                }
            }
            Err(e) if e.is_code(VfsErrorCode::Enoent) && self.is_virtual_mount_ancestor(&resolved)? => {}
            Err(e) => return Err(e),
        }
        for name in self.direct_child_mount_names(&resolved)? {
            merged.entry(name.clone()).or_insert(VfsDirent {
                name,
                file_type: FileType::Dir,
                ino: 0,
            });
        }
        Ok(merged.into_values().collect())
    }

    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if self.is_active_mount_point(&norm) {
            return Err(
                VfsError::new(VfsErrorCode::Eacces, "cannot remove active mount point")
                    .with_path(path)
                    .with_syscall("rmdir"),
            );
        }
        let (idx, inner, _) = self.resolve_across_mounts(&norm, false, 0)?;
        self.mounts[idx].vfs.rmdir(&inner, recursive)
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let (idx, inner, resolved) = self.resolve_across_mounts(path, true, 0)?;
        match self.mounts[idx].vfs.stat(&inner) {
            Ok(st) => Ok(st),
            Err(e) if e.is_code(VfsErrorCode::Enoent) && self.is_virtual_mount_ancestor(&resolved)? => {
                Ok(VfsStat {
                    ino: 0,
                    file_type: FileType::Dir,
                    mode: 0o755,
                    size: 0,
                    uid: 0,
                    gid: 0,
                    nlink: 2,
                    atime_ms: 0,
                    mtime_ms: 0,
                    ctime_ms: 0,
                    rev: 0,
                })
            }
            Err(e) => Err(e),
        }
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let (idx, inner, resolved) = self.resolve_across_mounts(path, false, 0)?;
        match self.mounts[idx].vfs.lstat(&inner) {
            Ok(st) => Ok(st),
            Err(e) if e.is_code(VfsErrorCode::Enoent) && self.is_virtual_mount_ancestor(&resolved)? => {
                Ok(VfsStat {
                    ino: 0,
                    file_type: FileType::Dir,
                    mode: 0o755,
                    size: 0,
                    uid: 0,
                    gid: 0,
                    nlink: 2,
                    atime_ms: 0,
                    mtime_ms: 0,
                    ctime_ms: 0,
                    rev: 0,
                })
            }
            Err(e) => Err(e),
        }
    }

    fn exists(&mut self, path: &str) -> bool {
        self.stat(path).is_ok()
    }

    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if self.is_active_mount_point(&norm) {
            return Err(
                VfsError::new(VfsErrorCode::Eacces, "cannot unlink active mount point")
                    .with_path(path)
                    .with_syscall("unlink"),
            );
        }
        let (idx, inner, _) = self.resolve_across_mounts(&norm, false, 0)?;
        self.mounts[idx].vfs.unlink(&inner)
    }

    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if self.is_active_mount_point(&norm) {
            return Err(
                VfsError::new(VfsErrorCode::Eacces, "cannot remove active mount point")
                    .with_path(path)
                    .with_syscall("rm"),
            );
        }
        let (idx, inner, _) = self.resolve_across_mounts(&norm, false, 0)?;
        self.mounts[idx].vfs.rm(&inner, opts)
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        let old_norm = normalize_path(old_path)?;
        let new_norm = normalize_path(new_path)?;
        if self.is_active_mount_point(&old_norm) || self.is_active_mount_point(&new_norm) {
            return Err(
                VfsError::new(VfsErrorCode::Eacces, "cannot rename active mount point")
                    .with_path(old_path)
                    .with_syscall("rename"),
            );
        }
        let (src_idx, src_inner, _) = self.resolve_across_mounts(&old_norm, false, 0)?;
        let (dst_idx, dst_inner, _) = self.resolve_across_mounts(&new_norm, false, 0)?;
        if src_idx == dst_idx {
            return self.mounts[src_idx].vfs.rename(&src_inner, &dst_inner);
        }
        let st = self.mounts[src_idx].vfs.lstat(&src_inner)?;
        match st.file_type {
            FileType::File => {
                let bytes = self.mounts[src_idx].vfs.read_file(&src_inner)?;
                self.mounts[dst_idx].vfs.write_file(
                    &dst_inner,
                    &bytes,
                    WriteFileOptions {
                        mode: Some(st.mode),
                        recursive: false,
                    },
                )?;
                self.mounts[src_idx].vfs.unlink(&src_inner)?;
                Ok(())
            }
            FileType::Symlink => {
                let target = self.mounts[src_idx].vfs.readlink(&src_inner)?;
                self.mounts[dst_idx].vfs.symlink(&target, &dst_inner)?;
                self.mounts[src_idx].vfs.unlink(&src_inner)?;
                Ok(())
            }
            FileType::Dir => Err(VfsError::new(
                VfsErrorCode::Einval,
                "cross-mount directory rename not supported",
            )
            .with_path(old_path)
            .with_syscall("rename")),
        }
    }

    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        let (src_idx, src_inner, _) = self.resolve_across_mounts(src, true, 0)?;
        let (dst_idx, dst_inner, _) = self.resolve_across_mounts(dst, true, 0)?;
        if src_idx == dst_idx {
            return self.mounts[src_idx].vfs.copy_file(&src_inner, &dst_inner);
        }
        let bytes = self.mounts[src_idx].vfs.read_file(&src_inner)?;
        let st = self.mounts[src_idx].vfs.stat(&src_inner)?;
        self.mounts[dst_idx].vfs.write_file(
            &dst_inner,
            &bytes,
            WriteFileOptions {
                mode: Some(st.mode),
                recursive: false,
            },
        )
    }

    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        let (idx, inner, _) = self.resolve_across_mounts(path, true, 0)?;
        self.mounts[idx].vfs.chmod(&inner, mode)
    }

    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        let (idx, inner, _) = self.resolve_across_mounts(path, true, 0)?;
        self.mounts[idx].vfs.utimes(&inner, atime_ms, mtime_ms)
    }

    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        let (idx, inner, _) = self.resolve_across_mounts(link_path, false, 0)?;
        self.mounts[idx].vfs.symlink(target, &inner)
    }

    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        let (idx, inner, _) = self.resolve_across_mounts(path, false, 0)?;
        self.mounts[idx].vfs.readlink(&inner)
    }

    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        let (_, _, resolved) = self.resolve_across_mounts(path, true, 0)?;
        Ok(resolved)
    }

    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        let (src_idx, src_inner, _) = self.resolve_across_mounts(existing_path, false, 0)?;
        let (dst_idx, dst_inner, _) = self.resolve_across_mounts(new_path, false, 0)?;
        if src_idx != dst_idx {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "cannot create hardlink across mount boundaries",
            )
            .with_path(new_path)
            .with_syscall("link"));
        }
        self.mounts[src_idx].vfs.link(&src_inner, &dst_inner)
    }

    fn begin_tx(&mut self) -> VfsResult<()> {
        for m in &mut self.mounts {
            if !m.is_tracked() {
                continue;
            }
            m.vfs.begin_tx()?;
        }
        Ok(())
    }

    fn commit_tx(&mut self) -> VfsResult<()> {
        for m in &mut self.mounts {
            if !m.is_tracked() {
                continue;
            }
            m.vfs.commit_tx()?;
        }
        Ok(())
    }

    fn rollback_tx(&mut self) -> VfsResult<()> {
        for m in &mut self.mounts {
            if !m.is_tracked() {
                continue;
            }
            let _ = m.vfs.rollback_tx();
        }
        Ok(())
    }

    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        let id = Uuid::new_v4().to_string();
        let mut child_snapshots = HashMap::new();
        let mut total_nodes = 0usize;
        let mut total_rev = 0i64;
        for m in &mut self.mounts {
            if !m.is_tracked() {
                continue;
            }
            let info = m.vfs.snapshot(name)?;
            total_nodes += info.node_count;
            total_rev += info.rev;
            child_snapshots.insert(m.mount_point.clone(), info.id);
        }
        let info = SnapshotInfo {
            id: id.clone(),
            name: name.map(|s| s.to_string()),
            rev: total_rev,
            created_at: now_ms(),
            node_count: total_nodes,
        };
        self.snapshots.insert(
            id,
            CompositeSnapshot {
                info: info.clone(),
                child_snapshots,
            },
        );
        Ok(info)
    }

    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        let mut list: Vec<SnapshotInfo> = self.snapshots.values().map(|s| s.info.clone()).collect();
        list.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(list)
    }

    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        let child_snaps = self
            .snapshots
            .get(snapshot_id)
            .ok_or_else(|| {
                VfsError::new(
                    VfsErrorCode::Enoent,
                    format!("snapshot not found: {snapshot_id}"),
                )
            })?
            .child_snapshots
            .clone();
        for m in &mut self.mounts {
            if !m.is_tracked() {
                continue;
            }
            if let Some(cid) = child_snaps.get(&m.mount_point) {
                m.vfs.rollback(cid)?;
            }
        }
        Ok(())
    }

    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        let from_children = self
            .snapshots
            .get(from_snapshot_id)
            .ok_or_else(|| {
                VfsError::new(
                    VfsErrorCode::Enoent,
                    format!("snapshot not found: {from_snapshot_id}"),
                )
            })?
            .child_snapshots
            .clone();
        let to_children = match to_snapshot_id {
            Some(id) => Some(
                self.snapshots
                    .get(id)
                    .ok_or_else(|| {
                        VfsError::new(VfsErrorCode::Enoent, format!("snapshot not found: {id}"))
                    })?
                    .child_snapshots
                    .clone(),
            ),
            None => None,
        };

        let mut all_diffs = Vec::new();
        for m in &mut self.mounts {
            // Snapshot diffs cover sandbox + workspace mounts only; exclude virtual mounts
            // (e.g. `/usr/bin`), aliases, ephemeral tmpfs mounts (`/tmp`), and `/host` mounts
            // so shared overlays, host trees, and scratch temp files are never duplicated.
            if !m.is_tracked() || m.exclude_from_diff || is_host_namespace_path(&m.mount_point) {
                continue;
            }
            if let Some(from_cid) = from_children.get(&m.mount_point) {
                let to_cid = to_children
                    .as_ref()
                    .and_then(|map| map.get(&m.mount_point))
                    .map(|s| s.as_str());
                let diffs = m.vfs.diff(from_cid, to_cid)?;
                for mut d in diffs {
                    if m.mount_point != "/" {
                        d.path = join_path(&[&m.mount_point, &d.path])?;
                    }
                    all_diffs.push(d);
                }
            }
        }
        all_diffs.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(all_diffs)
    }

    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        let snap = self.snapshots.remove(snapshot_id).ok_or_else(|| {
            VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {snapshot_id}"),
            )
        })?;
        for m in &mut self.mounts {
            if !m.is_tracked() {
                continue;
            }
            if let Some(cid) = snap.child_snapshots.get(&m.mount_point) {
                let _ = m.vfs.delete_snapshot(cid);
            }
        }
        Ok(())
    }

    fn get_rev(&mut self) -> VfsResult<i64> {
        let mut total = 0i64;
        let mut per_mount = HashMap::new();
        for m in &mut self.mounts {
            if !m.is_tracked() {
                continue;
            }
            let r = m.vfs.get_rev()?;
            per_mount.insert(m.id, r);
            total += r;
        }
        if self.rev_checkpoints.is_empty() && self.evicted_through_rev.is_none() {
            self.composite_rev = total;
            self.last_tracked_revs = per_mount.clone();
            self.rev_checkpoints.insert(self.composite_rev, per_mount);
        } else if per_mount != self.last_tracked_revs {
            let delta: i64 = per_mount
                .iter()
                .map(|(id, &r)| {
                    let prev = self.last_tracked_revs.get(id).copied().unwrap_or(0);
                    (r - prev).max(0)
                })
                .sum();
            self.composite_rev += delta.max(1);
            self.last_tracked_revs = per_mount.clone();
            self.rev_checkpoints.insert(self.composite_rev, per_mount);
            while self.rev_checkpoints.len() > MAX_REV_CHECKPOINTS {
                if let Some(first_key) = self.rev_checkpoints.keys().next().copied() {
                    self.rev_checkpoints.remove(&first_key);
                    self.evicted_through_rev = Some(first_key);
                } else {
                    break;
                }
            }
        }
        Ok(self.composite_rev)
    }

    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        let checkpoint = if rev <= 0 {
            None
        } else if let Some(map) = self.rev_checkpoints.get(&rev) {
            Some(map.clone())
        } else if self.evicted_through_rev.is_some_and(|ev| rev <= ev) {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                format!(
                    "revision checkpoint {rev} has been evicted; call get_rev() to establish a fresh checkpoint"
                ),
            )
            .with_syscall("getChangesSince"));
        } else if self.has_multi_mount_history {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                format!("unknown multi-mount revision checkpoint {rev}"),
            )
            .with_syscall("getChangesSince"));
        } else {
            None
        };
        let mut out = Vec::new();
        for m in &mut self.mounts {
            if !m.is_tracked() {
                continue;
            }
            let mount_since = match &checkpoint {
                Some(map) => map.get(&m.id).copied().unwrap_or(0),
                None => rev.max(0),
            };
            for mut ch in m.vfs.get_changes_since(mount_since)? {
                if m.mount_point != "/" {
                    ch.path = join_path(&[&m.mount_point, &ch.path])?;
                }
                out.push(ch);
            }
        }
        out.sort_by(|a, b| a.rev.cmp(&b.rev));
        Ok(out)
    }

    fn gc(&mut self) -> VfsResult<GcResult> {
        let mut res = GcResult::default();
        for m in &mut self.mounts {
            if !m.is_tracked() {
                continue;
            }
            let g = m.vfs.gc()?;
            res.removed_blobs += g.removed_blobs;
            res.freed_bytes += g.freed_bytes;
        }
        Ok(res)
    }

    fn supports_inode(&self) -> bool {
        true
    }

    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        let (idx, inner, resolved) = self.resolve_across_mounts(path, follow_last, 0)?;
        if !self.mounts[idx].vfs.supports_inode() {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "mounted backend does not support inode handles",
            )
            .with_path(path));
        }
        let inner_ino = self.mounts[idx].vfs.open_inode(&inner, follow_last)?;
        let mp = self.mounts[idx].mount_point.clone();
        let v_ino = self.next_virtual_ino;
        self.next_virtual_ino += 1;
        self.virtual_inodes.insert(v_ino, (mp, resolved, inner_ino));
        Ok(v_ino)
    }

    fn close_inode(&mut self, ino: i64) {
        if let Some((mp, _, inner_ino)) = self.virtual_inodes.remove(&ino) {
            if let Some(idx) = self.mount_idx_by_point(&mp) {
                self.mounts[idx].vfs.close_inode(inner_ino);
            }
        }
    }

    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        let (mp, _, inner_ino) = self
            .virtual_inodes
            .get(&ino)
            .cloned()
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}")))?;
        let idx = self
            .mount_idx_by_point(&mp)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "mount removed"))?;
        self.mounts[idx].vfs.stat_inode(inner_ino)
    }

    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let (mp, _, inner_ino) = self
            .virtual_inodes
            .get(&ino)
            .cloned()
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}")))?;
        let idx = self
            .mount_idx_by_point(&mp)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "mount removed"))?;
        self.mounts[idx]
            .vfs
            .read_inode_at(inner_ino, offset, length)
    }

    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let (mp, _, inner_ino) = self
            .virtual_inodes
            .get(&ino)
            .cloned()
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}")))?;
        let idx = self
            .mount_idx_by_point(&mp)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "mount removed"))?;
        self.mounts[idx]
            .vfs
            .read_inode_at_into(inner_ino, offset, dst)
    }

    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let (mp, _, inner_ino) = self
            .virtual_inodes
            .get(&ino)
            .cloned()
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}")))?;
        let idx = self
            .mount_idx_by_point(&mp)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "mount removed"))?;
        self.mounts[idx].vfs.write_inode_at(inner_ino, offset, data)
    }

    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        let (mp, _, inner_ino) = self
            .virtual_inodes
            .get(&ino)
            .cloned()
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}")))?;
        let idx = self
            .mount_idx_by_point(&mp)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "mount removed"))?;
        self.mounts[idx].vfs.append_inode(inner_ino, data)
    }

    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        let (mp, _, inner_ino) = self
            .virtual_inodes
            .get(&ino)
            .cloned()
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}")))?;
        let idx = self
            .mount_idx_by_point(&mp)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "mount removed"))?;
        self.mounts[idx].vfs.truncate_inode(inner_ino, length)
    }

    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        let (mp, full_path, inner_ino) = self
            .virtual_inodes
            .get(&ino)
            .cloned()
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}")))?;
        let idx = self
            .mount_idx_by_point(&mp)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "mount removed"))?;
        let list = self.mounts[idx].vfs.readdir_inode(inner_ino)?;
        let extra = self.direct_child_mount_names(&full_path)?;
        if extra.is_empty() {
            return Ok(list);
        }
        let mut merged: BTreeMap<String, VfsDirent> = BTreeMap::new();
        for e in list {
            merged.insert(e.name.clone(), e);
        }
        for name in extra {
            merged.entry(name.clone()).or_insert(VfsDirent {
                name,
                file_type: FileType::Dir,
                ino: 0,
            });
        }
        Ok(merged.into_values().collect())
    }
}

/// Shared `Arc<Mutex<MountVfs>>` adapter implementing [`Vfs`] so an outer [`PolicyVfs`] can
/// wrap the mount table while virtual directories (such as `<home>/nanocell/tools`) are
/// dynamically refreshed through the shared `MountVfs` handle.
pub type SharedMountVfs = SharedVfsHandle<MountVfs>;
