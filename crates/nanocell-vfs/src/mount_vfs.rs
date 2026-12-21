use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use uuid::Uuid;

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::memory_vfs::MemoryVfs;
use crate::path::{
    is_host_namespace_path, is_subpath_or_equal, join_path, normalize_path,
    resolve_symlink_target, split_path,
};
use crate::policy_vfs::{FsAccessLevel, PolicyVfs, PolicyVfsOptions};
use crate::types::{
    DiffEntry, FileType, GcResult, MkdirOptions, RmOptions, SnapshotInfo, Vfs, VfsChange,
    VfsDirent, VfsStat, WriteFileOptions, now_ms,
};

const MAX_SYMLINK_DEPTH: usize = 40;

struct MountEntry {
    mount_point: String,
    vfs: Box<dyn Vfs>,
    virtual_mount: bool,
    exclude_from_diff: bool,
}

struct CompositeSnapshot {
    info: SnapshotInfo,
    child_snapshots: HashMap<String, String>,
}

/// Composes multiple VFS instances under a unified POSIX mount table
/// (e.g. `/` -> `SqliteVfs`, `/repo` -> `OverlayVfs`, `/tmp` -> `MemoryVfs`).
pub struct MountVfs {
    mounts: Vec<MountEntry>,
    snapshots: HashMap<String, CompositeSnapshot>,
    rev_checkpoints: BTreeMap<i64, HashMap<String, i64>>,
    next_virtual_ino: i64,
    virtual_inodes: HashMap<i64, (String, String, i64)>,
}

impl MountVfs {
    pub fn new(root: Box<dyn Vfs>) -> Self {
        Self {
            mounts: vec![MountEntry {
                mount_point: "/".to_string(),
                vfs: root,
                virtual_mount: false,
                exclude_from_diff: false,
            }],
            snapshots: HashMap::new(),
            rev_checkpoints: BTreeMap::new(),
            next_virtual_ino: 1,
            virtual_inodes: HashMap::new(),
        }
    }

    pub fn mount(&mut self, mount_point: &str, vfs: Box<dyn Vfs>) -> VfsResult<()> {
        self.mount_inner(mount_point, vfs, false, false)
    }

    /// Mount an ephemeral writable `tmpfs` (such as default `/tmp` backed by `MemoryVfs`).
    ///
    /// Participates in `snapshot`/`rollback` (so atomic executions clean up scratch files on
    /// error/timeout), is excluded from `diff()` (so temporary files never pollute workspace
    /// diffs), and is NOT returned by `virtual_mount_points()` (preserving strict `PolicyVfs`
    /// default-deny isolation).
    pub fn mount_tmpfs(&mut self, mount_point: &str, vfs: Box<dyn Vfs>) -> VfsResult<()> {
        self.mount_inner(mount_point, vfs, false, true)
    }

    /// Mount an ephemeral virtual filesystem (such as `/usr/bin`) that is visible to
    /// reads/stats/readdir across the VFS but excluded from snapshots, diffs, revisions,
    /// transactions, and GC so it never perturbs user/workspace VFS state.
    pub fn mount_virtual(&mut self, mount_point: &str, vfs: Box<dyn Vfs>) -> VfsResult<()> {
        self.mount_inner(mount_point, vfs, true, true)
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
    ) -> VfsResult<()> {
        let norm = normalize_path(mount_point)?;
        self.mounts.retain(|m| m.mount_point != norm);
        self.mounts.push(MountEntry {
            mount_point: norm,
            vfs,
            virtual_mount,
            exclude_from_diff,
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
        let before = self.mounts.len();
        self.mounts.retain(|m| m.mount_point != norm);
        if self.mounts.len() == before {
            return Err(
                VfsError::new(VfsErrorCode::Enoent, format!("no mount at {norm}"))
                    .with_path(&norm),
            );
        }
        Ok(())
    }

    pub fn mount_points(&self) -> Vec<&str> {
        self.mounts.iter().map(|m| m.mount_point.as_str()).collect()
    }

    fn route_direct_idx(&self, norm_path: &str) -> VfsResult<(usize, String)> {
        for (idx, entry) in self.mounts.iter().enumerate() {
            if is_subpath_or_equal(norm_path, &entry.mount_point)? {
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
                && is_subpath_or_equal(&m.mount_point, norm_path)?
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
            if !is_subpath_or_equal(&entry.mount_point, norm_dir)? {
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
            if m.virtual_mount {
                continue;
            }
            m.vfs.begin_tx()?;
        }
        Ok(())
    }

    fn commit_tx(&mut self) -> VfsResult<()> {
        for m in &mut self.mounts {
            if m.virtual_mount {
                continue;
            }
            m.vfs.commit_tx()?;
        }
        Ok(())
    }

    fn rollback_tx(&mut self) -> VfsResult<()> {
        for m in &mut self.mounts {
            if m.virtual_mount {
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
            if m.virtual_mount {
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
            if m.virtual_mount {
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
            // (e.g. `/usr/bin`), ephemeral tmpfs mounts (`/tmp`), and `/host` mounts so host
            // trees and scratch temp files are never duplicated in diff output.
            if m.virtual_mount || m.exclude_from_diff || is_host_namespace_path(&m.mount_point) {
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
            if m.virtual_mount {
                continue;
            }
            let r = m.vfs.get_rev()?;
            per_mount.insert(m.mount_point.clone(), r);
            total += r;
        }
        self.rev_checkpoints.insert(total, per_mount);
        while self.rev_checkpoints.len() > 256 {
            if let Some(first_key) = self.rev_checkpoints.keys().next().copied() {
                self.rev_checkpoints.remove(&first_key);
            } else {
                break;
            }
        }
        Ok(total)
    }

    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        let checkpoint = self.rev_checkpoints.get(&rev).cloned();
        let mut out = Vec::new();
        for m in &mut self.mounts {
            if m.virtual_mount {
                continue;
            }
            let mount_since = match &checkpoint {
                Some(map) => map.get(&m.mount_point).copied().unwrap_or(0),
                None => rev,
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
            if m.virtual_mount {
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
#[derive(Clone)]
pub struct SharedMountVfs(pub Arc<Mutex<MountVfs>>);

impl SharedMountVfs {
    fn lock_mount(&self) -> VfsResult<std::sync::MutexGuard<'_, MountVfs>> {
        self.0
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "MountVfs lock poisoned"))
    }
}

impl Vfs for SharedMountVfs {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        self.lock_mount()?.read_file(path)
    }
    fn read_text_file(&mut self, path: &str) -> VfsResult<String> {
        self.lock_mount()?.read_text_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        self.lock_mount()?.write_file(path, data, opts)
    }
    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.lock_mount()?.append_file(path, data)
    }
    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        self.lock_mount()?.truncate(path, length)
    }
    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.lock_mount()?.read_at(path, offset, length)
    }
    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.lock_mount()?.read_at_into(path, offset, dst)
    }
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.lock_mount()?.write_at(path, offset, data)
    }
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        self.lock_mount()?.mkdir(path, opts)
    }
    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        self.lock_mount()?.readdir(path)
    }
    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        self.lock_mount()?.rmdir(path, recursive)
    }
    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.lock_mount()?.stat(path)
    }
    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.lock_mount()?.lstat(path)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.0.lock().map(|mut g| g.exists(path)).unwrap_or(false)
    }
    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        self.lock_mount()?.unlink(path)
    }
    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        self.lock_mount()?.rm(path, opts)
    }
    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        self.lock_mount()?.rename(old_path, new_path)
    }
    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.lock_mount()?.copy_file(src, dst)
    }
    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        self.lock_mount()?.chmod(path, mode)
    }
    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        self.lock_mount()?.utimes(path, atime_ms, mtime_ms)
    }
    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        self.lock_mount()?.symlink(target, link_path)
    }
    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        self.lock_mount()?.readlink(path)
    }
    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        self.lock_mount()?.realpath(path)
    }
    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        self.lock_mount()?.link(existing_path, new_path)
    }
    fn begin_tx(&mut self) -> VfsResult<()> {
        self.lock_mount()?.begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        self.lock_mount()?.commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.lock_mount()?.rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        self.lock_mount()?.snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        self.lock_mount()?.list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.lock_mount()?.rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        self.lock_mount()?.diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.lock_mount()?.delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> VfsResult<i64> {
        self.lock_mount()?.get_rev()
    }
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        self.lock_mount()?.get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<GcResult> {
        self.lock_mount()?.gc()
    }
    fn supports_inode(&self) -> bool {
        self.0
            .lock()
            .map(|g| g.supports_inode())
            .unwrap_or(false)
    }
    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        self.lock_mount()?.open_inode(path, follow_last)
    }
    fn close_inode(&mut self, ino: i64) {
        if let Ok(mut g) = self.0.lock() {
            g.close_inode(ino);
        }
    }
    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        self.lock_mount()?.stat_inode(ino)
    }
    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.lock_mount()?.read_inode_at(ino, offset, length)
    }
    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.lock_mount()?.read_inode_at_into(ino, offset, dst)
    }
    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.lock_mount()?.write_inode_at(ino, offset, data)
    }
    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        self.lock_mount()?.append_inode(ino, data)
    }
    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        self.lock_mount()?.truncate_inode(ino, length)
    }
    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        self.lock_mount()?.readdir_inode(ino)
    }
}
