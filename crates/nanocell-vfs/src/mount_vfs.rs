use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use uuid::Uuid;

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::memory_vfs::MemoryVfs;
use crate::path::{
    is_host_namespace_path, join_normalized_child, join_path, normalize_path, normalize_path_cow,
    resolve_symlink_with_remaining, split_normalized_parent,
};
use crate::policy_vfs::{FsAccessLevel, PolicyVfs, PolicyVfsOptions};
use crate::types::{
    DiffEntry, FileType, GcResult, MkdirOptions, PathResolveOutcome, RmOptions, SharedVfsHandle,
    SnapshotInfo, Vfs, VfsChange, VfsDirent, VfsStat, WriteFileOptions, now_ms,
};

const MAX_SYMLINK_DEPTH: usize = 40;
const MAX_REV_CHECKPOINTS: usize = 256;

struct VirtualInode {
    mount_id: u64,
    /// Only needed for directories (used in `readdir_inode` to merge direct child mount points).
    full_path: Option<String>,
    inner_ino: i64,
}

struct MountEntry {
    id: u64,
    mount_point: String,
    vfs: Box<dyn Vfs>,
    virtual_mount: bool,
    exclude_from_diff: bool,
    alias: bool,
    /// `true` when every intermediate ancestor segment between this mount's parent mount
    /// and this mount point has been verified to be either missing (purely virtual) or a
    /// real directory in the parent mount.
    parent_ancestors_clean: bool,
}

struct ProbeRouteHint {
    norm_path: String,
    follow_last: bool,
    mount_idx: usize,
    inner_path: String,
    stat: Option<VfsStat>,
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

struct LazySnapshot {
    name: Option<String>,
    /// Populated lazily per tracked mount point right before that mount is first mutated.
    child_snapshots: HashMap<String, String>,
}

#[derive(Default)]
struct MountTrieNode {
    mount_idx: Option<usize>,
    children: HashMap<String, MountTrieNode>,
}

/// Merge a sorted `Vec<VfsDirent>` with sorted virtual child mount names in O(E + K).
fn merge_dirents_with_extra(mut list: Vec<VfsDirent>, extra: &[String]) -> Vec<VfsDirent> {
    if extra.is_empty() {
        return list;
    }
    if list.is_empty() {
        return extra
            .iter()
            .map(|name| VfsDirent {
                name: name.clone(),
                file_type: FileType::Dir,
                ino: 0,
            })
            .collect();
    }
    if !list.is_sorted_by(|a, b| a.name <= b.name) {
        list.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    }
    let mut out = Vec::with_capacity(list.len() + extra.len());
    let mut it_list = list.into_iter().peekable();
    let mut it_extra = extra.iter().peekable();
    while let (Some(l), Some(r)) = (it_list.peek(), it_extra.peek()) {
        match l.name.as_str().cmp(r.as_str()) {
            std::cmp::Ordering::Less => {
                if let Some(item) = it_list.next() {
                    out.push(item);
                }
            }
            std::cmp::Ordering::Equal => {
                if let Some(item) = it_list.next() {
                    out.push(item);
                }
                it_extra.next();
            }
            std::cmp::Ordering::Greater => {
                if let Some(name) = it_extra.next() {
                    out.push(VfsDirent {
                        name: name.clone(),
                        file_type: FileType::Dir,
                        ino: 0,
                    });
                }
            }
        }
    }
    out.extend(it_list);
    for name in it_extra {
        out.push(VfsDirent {
            name: name.clone(),
            file_type: FileType::Dir,
            ino: 0,
        });
    }
    out
}

/// Composes multiple VFS instances under a unified POSIX mount table
/// (e.g. `/` -> `SqliteVfs`, `/repo` -> `OverlayVfs`, `/tmp` -> `MemoryVfs`).
pub struct MountVfs {
    mounts: Vec<MountEntry>,
    /// O(1)/O(D) lookup indices rebuilt only on `mount` / `unmount`.
    mount_id_to_idx: HashMap<u64, usize>,
    mount_trie: MountTrieNode,
    mount_point_set: HashSet<String>,
    virtual_ancestors: HashSet<String>,
    direct_child_mounts: HashMap<String, Vec<String>>,
    next_mount_id: u64,
    mount_table_version: u64,
    snapshots: HashMap<String, CompositeSnapshot>,
    lazy_snapshots: HashMap<u64, LazySnapshot>,
    next_lazy_snapshot_id: u64,
    composite_rev: i64,
    last_tracked_revs: HashMap<u64, i64>,
    rev_checkpoints: BTreeMap<i64, HashMap<u64, i64>>,
    evicted_through_rev: Option<i64>,
    has_multi_mount_history: bool,
    virtual_inodes: Vec<Option<VirtualInode>>,
    free_virtual_slots: Vec<usize>,
    last_probed_mount: Option<usize>,
    last_probe_route: Option<ProbeRouteHint>,
    dir_cache_depth: usize,
}

impl MountVfs {
    pub fn new(root: Box<dyn Vfs>) -> Self {
        let mut mount_id_to_idx = HashMap::new();
        mount_id_to_idx.insert(1, 0);
        let mount_trie = MountTrieNode {
            mount_idx: Some(0),
            children: HashMap::new(),
        };
        Self {
            mounts: vec![MountEntry {
                id: 1,
                mount_point: "/".to_string(),
                vfs: root,
                virtual_mount: false,
                exclude_from_diff: false,
                alias: false,
                parent_ancestors_clean: true,
            }],
            mount_id_to_idx,
            mount_trie,
            mount_point_set: HashSet::new(),
            virtual_ancestors: HashSet::new(),
            direct_child_mounts: HashMap::new(),
            next_mount_id: 2,
            mount_table_version: 0,
            snapshots: HashMap::new(),
            lazy_snapshots: HashMap::new(),
            next_lazy_snapshot_id: 1,
            composite_rev: 0,
            last_tracked_revs: HashMap::new(),
            rev_checkpoints: BTreeMap::new(),
            evicted_through_rev: None,
            has_multi_mount_history: false,
            virtual_inodes: Vec::new(),
            free_virtual_slots: Vec::new(),
            last_probed_mount: None,
            last_probe_route: None,
            dir_cache_depth: 0,
        }
    }

    fn rebuild_mount_indices(&mut self) {
        self.mount_table_version = self.mount_table_version.wrapping_add(1);
        self.last_probed_mount = None;
        self.last_probe_route = None;
        self.mount_id_to_idx.clear();
        self.mount_trie = MountTrieNode::default();
        self.mount_point_set.clear();
        self.virtual_ancestors.clear();
        self.direct_child_mounts.clear();

        let mut children_map: HashMap<String, BTreeMap<String, ()>> = HashMap::new();
        for (idx, entry) in self.mounts.iter().enumerate() {
            self.mount_id_to_idx.insert(entry.id, idx);
            if entry.mount_point == "/" {
                self.mount_trie.mount_idx = Some(idx);
                continue;
            }
            let mut node = &mut self.mount_trie;
            for seg in entry.mount_point[1..].split('/') {
                node = node.children.entry(seg.to_string()).or_default();
            }
            node.mount_idx = Some(idx);

            self.mount_point_set.insert(entry.mount_point.clone());
            // Register every strict ancestor of `entry.mount_point` and direct child segment.
            let mut cur = entry.mount_point.as_str();
            while cur != "/" {
                let (parent, name) = split_normalized_parent(cur);
                self.virtual_ancestors.insert(parent.to_string());
                children_map
                    .entry(parent.to_string())
                    .or_default()
                    .insert(name.to_string(), ());
                cur = parent;
            }
        }
        for (dir, set) in children_map {
            self.direct_child_mounts
                .insert(dir, set.into_keys().collect());
        }

        // Pre-verify whether each child mount's intermediate ancestor span in its parent
        // mount contains only missing (purely virtual) or real directory components.
        let checks: Vec<(usize, Option<(usize, String)>)> = (0..self.mounts.len())
            .map(|idx| {
                let mp = &self.mounts[idx].mount_point;
                if mp == "/" {
                    return (idx, None);
                }
                let probe_global = split_normalized_parent(mp).0;
                if let Ok((p_idx, inner_sub)) = self.route_direct_idx(probe_global) {
                    if probe_global == self.mounts[p_idx].mount_point {
                        (idx, None)
                    } else {
                        (idx, Some((p_idx, inner_sub)))
                    }
                } else {
                    (idx, None)
                }
            })
            .collect();
        for (idx, check) in checks {
            let clean = match check {
                None => true,
                Some((p_idx, inner_sub)) => {
                    let ok = match self.mounts[p_idx].vfs.probe_path(&inner_sub, true) {
                        Ok(PathResolveOutcome::Direct { stat: None }) => true,
                        Ok(PathResolveOutcome::Direct { stat: Some(st) }) => {
                            st.file_type == FileType::Dir
                        }
                        _ => false,
                    };
                    self.mounts[p_idx].vfs.reset_probe_hint();
                    ok
                }
            };
            self.mounts[idx].parent_ancestors_clean = clean;
        }
    }

    #[inline]
    fn invalidate_ancestor_clean_if_needed(&mut self, norm_path: &str) {
        if self.virtual_ancestors.contains(norm_path) {
            for m in &mut self.mounts {
                if m.mount_point != "/" {
                    m.parent_ancestors_clean = false;
                }
            }
        }
    }

    #[inline]
    fn invalidate_all_ancestors_clean(&mut self) {
        for m in &mut self.mounts {
            if m.mount_point != "/" {
                m.parent_ancestors_clean = false;
            }
        }
    }

    #[inline]
    fn take_probe_route(
        &mut self,
        norm_path: &str,
        follow_last: bool,
    ) -> Option<(usize, String, String, Option<VfsStat>)> {
        let hint = self.last_probe_route.take()?;
        if hint.follow_last == follow_last && hint.norm_path == norm_path {
            return Some((hint.mount_idx, hint.inner_path, hint.norm_path, hint.stat));
        }
        if let Some(entry) = self.mounts.get_mut(hint.mount_idx) {
            entry.vfs.reset_probe_hint();
        }
        self.last_probed_mount = None;
        None
    }

    #[inline]
    fn strip_mount_prefix_str<'a>(norm_path: &'a str, mount_point: &str) -> &'a str {
        if mount_point == "/" {
            norm_path
        } else if norm_path == mount_point {
            "/"
        } else {
            &norm_path[mount_point.len()..]
        }
    }

    #[inline]
    fn strip_mount_prefix(norm_path: &str, mount_point: &str) -> String {
        Self::strip_mount_prefix_str(norm_path, mount_point).to_string()
    }

    /// Zero-allocation direct mount dispatch when no intermediate mount segments need probing
    /// and the deepest matching mount cannot contain cross-mount symlinks.
    fn try_route_direct<'a>(&self, norm_path: &'a str) -> Option<(usize, &'a str)> {
        if norm_path == "/" {
            let idx = self.mount_trie.mount_idx?;
            if self.mounts[idx].vfs.may_have_cross_mount_symlinks() {
                return None;
            }
            return Some((idx, "/"));
        }
        let mut node = &self.mount_trie;
        let mut prev_idx = node.mount_idx;
        let mut last_idx = prev_idx;
        for seg in norm_path[1..].split('/') {
            match node.children.get(seg) {
                Some(child) => {
                    node = child;
                    if let Some(idx) = child.mount_idx {
                        if let Some(p_idx) = prev_idx {
                            let probe_global =
                                split_normalized_parent(&self.mounts[idx].mount_point).0;
                            if probe_global != self.mounts[p_idx].mount_point
                                && (self.mounts[p_idx].vfs.may_have_any_symlinks()
                                    || !self.mounts[idx].parent_ancestors_clean)
                            {
                                return None;
                            }
                        }
                        prev_idx = Some(idx);
                        last_idx = Some(idx);
                    }
                }
                None => break,
            }
        }
        let idx = last_idx?;
        if self.mounts[idx].vfs.may_have_cross_mount_symlinks() {
            return None;
        }
        let inner = Self::strip_mount_prefix_str(norm_path, &self.mounts[idx].mount_point);
        Some((idx, inner))
    }

    #[inline]
    fn prefix_mount_path(mount_point: &str, inner_path: &str) -> String {
        if mount_point == "/" {
            inner_path.to_string()
        } else if inner_path == "/" {
            mount_point.to_string()
        } else {
            join_normalized_child(mount_point, &inner_path[1..])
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
        if !virtual_mount && !alias {
            self.materialize_all_lazy_snapshots()?;
        }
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
        let mut vfs = vfs;
        for _ in 0..self.dir_cache_depth {
            vfs.enter_dir_cache_scope();
        }
        self.mounts.push(MountEntry {
            id,
            mount_point: norm,
            vfs,
            virtual_mount,
            exclude_from_diff,
            alias,
            parent_ancestors_clean: false,
        });
        self.mounts
            .sort_by_key(|a| std::cmp::Reverse(a.mount_point.len()));
        self.rebuild_mount_indices();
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
        if was_tracked == Some(true) {
            self.materialize_all_lazy_snapshots()?;
        }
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
        self.rebuild_mount_indices();
        Ok(())
    }

    /// Monotonically incremented whenever mounts are added, replaced, or removed.
    #[inline]
    pub fn mount_table_version(&self) -> u64 {
        self.mount_table_version
    }

    /// Arm a zero-cost lazy composite snapshot. Individual child mounts are only snapshotted
    /// immediately before their first mutation; read-only operations incur zero snapshot work.
    pub fn arm_lazy_snapshot(&mut self, name: Option<&str>) -> u64 {
        let id = self.next_lazy_snapshot_id;
        self.next_lazy_snapshot_id = self.next_lazy_snapshot_id.wrapping_add(1).max(1);
        self.lazy_snapshots.insert(
            id,
            LazySnapshot {
                name: name.map(|s| s.to_string()),
                child_snapshots: HashMap::new(),
            },
        );
        id
    }

    /// Roll back any mounts mutated since `id` was armed. When `delete` is `true`, the lazy
    /// guard and its child snapshots are released; when `false`, the guard stays armed so a
    /// subsequent rollback restores the same original pre-mutation state.
    pub fn rollback_lazy_snapshot(&mut self, id: u64, delete: bool) -> VfsResult<()> {
        let child_snaps = if delete {
            let Some(lazy) = self.lazy_snapshots.remove(&id) else {
                return Ok(());
            };
            lazy.child_snapshots
        } else {
            let Some(lazy) = self.lazy_snapshots.get(&id) else {
                return Ok(());
            };
            lazy.child_snapshots.clone()
        };
        if child_snaps.is_empty() {
            return Ok(());
        }
        self.last_probe_route = None;
        self.invalidate_all_ancestors_clean();
        for m in &mut self.mounts {
            if !m.is_tracked() {
                continue;
            }
            if let Some(cid) = child_snaps.get(&m.mount_point) {
                m.vfs.rollback(cid)?;
                if delete {
                    let _ = m.vfs.delete_snapshot(cid);
                }
            }
        }
        Ok(())
    }

    /// Disarm a lazy snapshot without rolling back, deleting only child snapshots that were
    /// actually materialized by a mutation.
    pub fn disarm_lazy_snapshot(&mut self, id: u64) {
        let Some(lazy) = self.lazy_snapshots.remove(&id) else {
            return;
        };
        if lazy.child_snapshots.is_empty() {
            return;
        }
        for m in &mut self.mounts {
            if !m.is_tracked() {
                continue;
            }
            if let Some(cid) = lazy.child_snapshots.get(&m.mount_point) {
                let _ = m.vfs.delete_snapshot(cid);
            }
        }
    }

    #[inline]
    fn materialize_lazy_for_mount(&mut self, idx: usize) -> VfsResult<()> {
        if self.lazy_snapshots.is_empty() {
            return Ok(());
        }
        if self.mounts[idx].alias {
            return self.materialize_all_lazy_snapshots();
        }
        if !self.mounts[idx].is_tracked() {
            return Ok(());
        }
        let mp = self.mounts[idx].mount_point.clone();
        let needs_ids: Vec<(u64, Option<String>)> = self
            .lazy_snapshots
            .iter()
            .filter(|(_, lazy)| !lazy.child_snapshots.contains_key(&mp))
            .map(|(&id, lazy)| (id, lazy.name.clone()))
            .collect();
        for (id, name) in needs_ids {
            let info = self.mounts[idx].vfs.snapshot(name.as_deref())?;
            if let Some(lazy) = self.lazy_snapshots.get_mut(&id) {
                lazy.child_snapshots.insert(mp.clone(), info.id);
            }
        }
        Ok(())
    }

    fn materialize_all_lazy_snapshots(&mut self) -> VfsResult<()> {
        if self.lazy_snapshots.is_empty() {
            return Ok(());
        }
        for idx in 0..self.mounts.len() {
            if self.mounts[idx].is_tracked() {
                self.materialize_lazy_for_mount(idx)?;
            }
        }
        Ok(())
    }

    pub fn mount_points(&self) -> Vec<&str> {
        self.mounts.iter().map(|m| m.mount_point.as_str()).collect()
    }

    /// Stream-copy a file across two distinct mounts in 64 KiB chunks (O(1) peak RAM).
    fn stream_copy_across_mounts(
        &mut self,
        src_idx: usize,
        src_inner: &str,
        dst_idx: usize,
        dst_inner: &str,
        mode: u32,
        size: u64,
    ) -> VfsResult<()> {
        const CHUNK: usize = 64 * 1024;
        if size <= CHUNK as u64 {
            let bytes = self.mounts[src_idx].vfs.read_file(src_inner)?;
            return self.mounts[dst_idx].vfs.write_file(
                dst_inner,
                &bytes,
                WriteFileOptions {
                    mode: Some(mode),
                    recursive: false,
                },
            );
        }
        self.mounts[dst_idx].vfs.write_file(
            dst_inner,
            &[],
            WriteFileOptions {
                mode: Some(mode),
                recursive: false,
            },
        )?;
        let mut buf = vec![0u8; CHUNK];
        let mut offset = 0u64;
        loop {
            let n = self.mounts[src_idx]
                .vfs
                .read_at_into(src_inner, offset, &mut buf)?;
            if n == 0 {
                break;
            }
            self.mounts[dst_idx]
                .vfs
                .write_at(dst_inner, offset, &buf[..n])?;
            offset += n as u64;
        }
        Ok(())
    }

    fn route_direct_idx_str<'a>(&self, norm_path: &'a str) -> VfsResult<(usize, &'a str)> {
        let mut node = &self.mount_trie;
        let mut best = node.mount_idx;
        if norm_path != "/" {
            for seg in norm_path[1..].split('/') {
                match node.children.get(seg) {
                    Some(child) => {
                        node = child;
                        if child.mount_idx.is_some() {
                            best = child.mount_idx;
                        }
                    }
                    None => break,
                }
            }
        }
        if let Some(idx) = best {
            let entry = &self.mounts[idx];
            let inner_path = Self::strip_mount_prefix_str(norm_path, &entry.mount_point);
            return Ok((idx, inner_path));
        }
        Err(
            VfsError::new(VfsErrorCode::Enoent, "no matching mount").with_path(norm_path),
        )
    }

    fn route_direct_idx(&self, norm_path: &str) -> VfsResult<(usize, String)> {
        let (idx, inner) = self.route_direct_idx_str(norm_path)?;
        Ok((idx, inner.to_string()))
    }

    fn is_virtual_mount_ancestor(&self, norm_path: &str) -> bool {
        norm_path == "/" || self.virtual_ancestors.contains(norm_path)
    }

    fn is_active_mount_point(&self, norm_path: &str) -> bool {
        self.mount_point_set.contains(norm_path)
    }

    fn has_active_mount_under(&self, norm_path: &str) -> bool {
        self.mount_point_set.contains(norm_path) || self.virtual_ancestors.contains(norm_path)
    }

    fn resolve_across_mounts(
        &mut self,
        input_path: &str,
        follow_last: bool,
        _depth: usize,
    ) -> VfsResult<(usize, String, String, Option<VfsStat>)> {
        let mut cur = normalize_path_cow(input_path)?.into_owned();
        if let Some(hit) = self.take_probe_route(&cur, follow_last) {
            return Ok(hit);
        }
        if cur == "/" {
            let (idx, inner) = self.route_direct_idx("/")?;
            return Ok((idx, inner, "/".to_string(), None));
        }

        for _ in 0..=MAX_SYMLINK_DEPTH {
            match self.probe_path(&cur, follow_last)? {
                PathResolveOutcome::Direct { stat } => {
                    // `resolve_across_mounts` is the terminal consumer of this internal probe;
                    // clear `last_probe_route` so callers (especially mutators like `unlink`,
                    // `rmdir`, `rename`, `link`) never leave a stale cached stat behind.
                    self.last_probe_route = None;
                    let (idx, inner) = self.route_direct_idx(&cur)?;
                    return Ok((idx, inner, cur, stat));
                }
                PathResolveOutcome::Symlink {
                    link_path,
                    target,
                    remaining,
                    ..
                } => {
                    cur = resolve_symlink_with_remaining(&link_path, &target, &remaining)?;
                }
                PathResolveOutcome::NotDir { at_path } => {
                    return Err(
                        VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(&at_path),
                    );
                }
            }
        }
        Err(
            VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                .with_path(input_path),
        )
    }

    #[inline]
    fn mount_idx_by_id(&self, id: u64) -> Option<usize> {
        self.mount_id_to_idx.get(&id).copied()
    }

    #[inline]
    fn alloc_virtual_inode(&mut self, entry: VirtualInode) -> i64 {
        if let Some(slot) = self.free_virtual_slots.pop() {
            self.virtual_inodes[slot] = Some(entry);
            (slot as i64) + 1
        } else {
            let slot = self.virtual_inodes.len();
            self.virtual_inodes.push(Some(entry));
            (slot as i64) + 1
        }
    }

    #[inline]
    fn get_virtual_inode(&self, ino: i64) -> Option<&VirtualInode> {
        let idx = usize::try_from(ino.checked_sub(1)?).ok()?;
        self.virtual_inodes.get(idx)?.as_ref()
    }

    fn resolve_virtual_inode(&self, ino: i64) -> VfsResult<(usize, i64)> {
        let entry = self
            .get_virtual_inode(ino)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}")))?;
        let idx = self
            .mount_idx_by_id(entry.mount_id)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "mount removed"))?;
        Ok((idx, entry.inner_ino))
    }

    fn virtual_dir_stat() -> VfsStat {
        VfsStat {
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
        }
    }

    #[inline]
    fn namespace_mount_ino(mount_point: &str, mount_id: u64, ino: i64) -> i64 {
        if mount_point == "/" || ino <= 0 {
            return ino;
        }
        // Root mount has id=1 (unchanged). Child mounts get id >= 2; map into 1..=0xfff
        // in bits 32..44 so values fit within 9P2000.L's 44-bit inode window, remain > 0,
        // preserve intra-mount hardlink equality, and never collide across mounts.
        let tag = (((mount_id.saturating_sub(1)) & 0xfff).max(1)) as i64;
        (tag << 32) | (ino & 0xffff_ffff)
    }

    #[inline]
    fn namespace_stat(&self, idx: usize, mut st: VfsStat) -> VfsStat {
        let entry = &self.mounts[idx];
        st.ino = Self::namespace_mount_ino(&entry.mount_point, entry.id, st.ino);
        st
    }

    #[inline]
    fn namespace_dirents(&self, idx: usize, list: &mut [VfsDirent]) {
        let entry = &self.mounts[idx];
        if entry.mount_point == "/" {
            return;
        }
        let mount_id = entry.id;
        let mp = entry.mount_point.as_str();
        for d in list.iter_mut() {
            d.ino = Self::namespace_mount_ino(mp, mount_id, d.ino);
        }
    }

    fn stat_inner(&mut self, path: &str, follow_last: bool) -> VfsResult<VfsStat> {
        if self.mounts.len() == 1 {
            return if follow_last {
                self.mounts[0].vfs.stat(path)
            } else {
                self.mounts[0].vfs.lstat(path)
            };
        }
        if let Ok(norm) = normalize_path_cow(path) {
            if let Some((_, _, _, cached_stat)) = self.take_probe_route(&norm, follow_last) {
                self.reset_probe_hint();
                return cached_stat.ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                        .with_path(path)
                        .with_syscall(if follow_last { "stat" } else { "lstat" })
                });
            }
            if let Some((idx, inner)) = self.try_route_direct(&norm) {
                let res = if follow_last {
                    self.mounts[idx].vfs.stat(inner)
                } else {
                    self.mounts[idx].vfs.lstat(inner)
                };
                return match res {
                    Ok(st) => Ok(self.namespace_stat(idx, st)),
                    Err(e)
                        if e.is_code(VfsErrorCode::Enoent)
                            && self.is_virtual_mount_ancestor(&norm) =>
                    {
                        Ok(Self::virtual_dir_stat())
                    }
                    Err(e) => Err(e),
                };
            }
        }
        let (idx, inner, resolved, cached_stat) =
            self.resolve_across_mounts(path, follow_last, 0)?;
        if let Some(st) = cached_stat {
            self.reset_probe_hint();
            return Ok(st);
        }
        let res = if follow_last {
            self.mounts[idx].vfs.stat(&inner)
        } else {
            self.mounts[idx].vfs.lstat(&inner)
        };
        match res {
            Ok(st) => Ok(self.namespace_stat(idx, st)),
            Err(e)
                if e.is_code(VfsErrorCode::Enoent)
                    && self.is_virtual_mount_ancestor(&resolved) =>
            {
                Ok(Self::virtual_dir_stat())
            }
            Err(e) => Err(e),
        }
    }

    fn route_target<'a>(
        &mut self,
        path: &'a str,
        follow_last: bool,
    ) -> VfsResult<(usize, Cow<'a, str>)> {
        if self.mounts.len() == 1 {
            return Ok((0, Cow::Borrowed(path)));
        }
        let norm = normalize_path_cow(path)?;
        if let Some((idx, inner, _, _)) = self.take_probe_route(&norm, follow_last) {
            return Ok((idx, Cow::Owned(inner)));
        }
        if let Some((idx, inner)) = self.try_route_direct(&norm) {
            return Ok((
                idx,
                match norm {
                    Cow::Borrowed(b) => {
                        Cow::Borrowed(Self::strip_mount_prefix_str(b, &self.mounts[idx].mount_point))
                    }
                    Cow::Owned(_) => Cow::Owned(inner.to_string()),
                },
            ));
        }
        let (idx, inner, _, _) = self.resolve_across_mounts(&norm, follow_last, 0)?;
        Ok((idx, Cow::Owned(inner)))
    }

    fn ensure_not_mount_protected(
        &self,
        norm: &str,
        include_descendants: bool,
        path: &str,
        syscall: &str,
        msg: &str,
    ) -> VfsResult<()> {
        let blocked = if include_descendants {
            self.has_active_mount_under(norm)
        } else {
            self.is_active_mount_point(norm)
        };
        if blocked {
            return Err(VfsError::new(VfsErrorCode::Eacces, msg)
                .with_path(path)
                .with_syscall(syscall));
        }
        Ok(())
    }

    fn direct_child_mount_names(&self, norm_dir: &str) -> &[String] {
        self.direct_child_mounts
            .get(norm_dir)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Single-pass `&self` cross-mount path resolution via `probe_path_shared`,
    /// handling both symlink-free deep trees and cross-mount symlinks without acquiring `&mut self`.
    fn resolve_across_mounts_shared(
        &self,
        norm: &str,
        follow_last: bool,
    ) -> VfsResult<Option<(usize, String, String, Option<VfsStat>)>> {
        if norm == "/" {
            let (idx, inner) = self.route_direct_idx("/")?;
            return Ok(Some((idx, inner, "/".to_string(), None)));
        }
        let mut cur = norm.to_string();
        for _ in 0..=MAX_SYMLINK_DEPTH {
            let Some(outcome) = self.probe_path_shared(&cur, follow_last)? else {
                return Ok(None);
            };
            match outcome {
                PathResolveOutcome::Direct { stat } => {
                    let (idx, inner) = self.route_direct_idx(&cur)?;
                    return Ok(Some((idx, inner, cur, stat)));
                }
                PathResolveOutcome::Symlink {
                    link_path,
                    target,
                    remaining,
                    ..
                } => {
                    cur = resolve_symlink_with_remaining(&link_path, &target, &remaining)?;
                }
                PathResolveOutcome::NotDir { at_path } => {
                    return Err(
                        VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(&at_path),
                    );
                }
            }
        }
        Err(
            VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                .with_path(norm),
        )
    }

    fn stat_shared_inner(&self, path: &str, follow_last: bool) -> VfsResult<Option<VfsStat>> {
        if self.mounts.len() == 1 {
            return if follow_last {
                self.mounts[0].vfs.stat_shared(path)
            } else {
                self.mounts[0].vfs.lstat_shared(path)
            };
        }
        let norm = normalize_path_cow(path)?;
        if let Some((idx, inner)) = self.try_route_direct(&norm) {
            let res = if follow_last {
                self.mounts[idx].vfs.stat_shared(inner)
            } else {
                self.mounts[idx].vfs.lstat_shared(inner)
            };
            return match res {
                Ok(Some(st)) => Ok(Some(self.namespace_stat(idx, st))),
                Ok(None) => Ok(None),
                Err(e)
                    if e.is_code(VfsErrorCode::Enoent)
                        && self.is_virtual_mount_ancestor(&norm) =>
                {
                    Ok(Some(Self::virtual_dir_stat()))
                }
                Err(e) => Err(e),
            };
        }
        let Some((idx, inner, resolved, cached_stat)) =
            self.resolve_across_mounts_shared(&norm, follow_last)?
        else {
            return Ok(None);
        };
        if let Some(st) = cached_stat {
            return Ok(Some(st));
        }
        if resolved != "/" {
            return if self.is_virtual_mount_ancestor(&resolved) {
                Ok(Some(Self::virtual_dir_stat()))
            } else {
                Err(
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                        .with_path(path)
                        .with_syscall(if follow_last { "stat" } else { "lstat" }),
                )
            };
        }
        let res = if follow_last {
            self.mounts[idx].vfs.stat_shared(&inner)
        } else {
            self.mounts[idx].vfs.lstat_shared(&inner)
        };
        match res {
            Ok(Some(st)) => Ok(Some(self.namespace_stat(idx, st))),
            Ok(None) => Ok(None),
            Err(e)
                if e.is_code(VfsErrorCode::Enoent) && self.is_virtual_mount_ancestor(&resolved) =>
            {
                Ok(Some(Self::virtual_dir_stat()))
            }
            Err(e) => Err(e),
        }
    }
}

impl Vfs for MountVfs {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        let (idx, inner) = self.route_target(path, true)?;
        self.mounts[idx].vfs.read_file(&inner)
    }

    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        if let Ok(norm) = normalize_path_cow(path) {
            self.invalidate_ancestor_clean_if_needed(&norm);
        }
        let (idx, inner) = self.route_target(path, true)?;
        self.materialize_lazy_for_mount(idx)?;
        self.last_probe_route = None;
        self.mounts[idx].vfs.write_file(&inner, data, opts)
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        let (idx, inner) = self.route_target(path, true)?;
        self.materialize_lazy_for_mount(idx)?;
        self.last_probe_route = None;
        self.mounts[idx].vfs.append_file(&inner, data)
    }

    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        let (idx, inner) = self.route_target(path, true)?;
        self.materialize_lazy_for_mount(idx)?;
        self.last_probe_route = None;
        self.mounts[idx].vfs.truncate(&inner, length)
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let (idx, inner) = self.route_target(path, true)?;
        self.mounts[idx].vfs.read_at(&inner, offset, length)
    }

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let (idx, inner) = self.route_target(path, true)?;
        self.mounts[idx].vfs.read_at_into(&inner, offset, dst)
    }

    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let (idx, inner) = self.route_target(path, true)?;
        self.materialize_lazy_for_mount(idx)?;
        self.last_probe_route = None;
        self.mounts[idx].vfs.write_at(&inner, offset, data)
    }

    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        let (idx, inner) = self.route_target(path, false)?;
        self.materialize_lazy_for_mount(idx)?;
        self.last_probe_route = None;
        self.mounts[idx].vfs.mkdir(&inner, opts)
    }

    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        if self.mounts.len() == 1 {
            return self.mounts[0].vfs.readdir(path);
        }
        if let Ok(norm) = normalize_path_cow(path) {
            if let Some((idx, inner, resolved, _)) = self.take_probe_route(&norm, true) {
                let mut list = match self.mounts[idx].vfs.readdir(&inner) {
                    Ok(list) => list,
                    Err(e)
                        if e.is_code(VfsErrorCode::Enoent)
                            && self.is_virtual_mount_ancestor(&resolved) =>
                    {
                        Vec::new()
                    }
                    Err(e) => return Err(e),
                };
                self.namespace_dirents(idx, &mut list);
                let extra = self.direct_child_mount_names(&resolved);
                if extra.is_empty() {
                    return Ok(list);
                }
                return Ok(merge_dirents_with_extra(list, extra));
            }
            if let Some((idx, inner)) = self.try_route_direct(&norm) {
                let mut list = match self.mounts[idx].vfs.readdir(inner) {
                    Ok(list) => list,
                    Err(e)
                        if e.is_code(VfsErrorCode::Enoent)
                            && self.is_virtual_mount_ancestor(&norm) =>
                    {
                        Vec::new()
                    }
                    Err(e) => return Err(e),
                };
                self.namespace_dirents(idx, &mut list);
                let extra = self.direct_child_mount_names(&norm);
                if extra.is_empty() {
                    return Ok(list);
                }
                return Ok(merge_dirents_with_extra(list, extra));
            }
        }
        let (idx, inner, resolved, _) = self.resolve_across_mounts(path, true, 0)?;
        let mut list = match self.mounts[idx].vfs.readdir(&inner) {
            Ok(list) => list,
            Err(e)
                if e.is_code(VfsErrorCode::Enoent)
                    && self.is_virtual_mount_ancestor(&resolved) =>
            {
                Vec::new()
            }
            Err(e) => return Err(e),
        };
        self.namespace_dirents(idx, &mut list);
        let extra = self.direct_child_mount_names(&resolved);
        if extra.is_empty() {
            return Ok(list);
        }
        Ok(merge_dirents_with_extra(list, extra))
    }

    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        if self.mounts.len() == 1 {
            self.materialize_lazy_for_mount(0)?;
            return self.mounts[0].vfs.rmdir(path, recursive);
        }
        let norm = normalize_path_cow(path)?.into_owned();
        self.ensure_not_mount_protected(&norm, recursive, path, "rmdir", "cannot remove active mount point")?;
        let (idx, inner, resolved, _) = self.resolve_across_mounts(&norm, false, 0)?;
        self.ensure_not_mount_protected(&resolved, recursive, path, "rmdir", "cannot remove active mount point")?;
        self.materialize_lazy_for_mount(idx)?;
        self.mounts[idx].vfs.rmdir(&inner, recursive)
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.stat_inner(path, true)
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.stat_inner(path, false)
    }

    fn exists(&mut self, path: &str) -> bool {
        if self.mounts.len() == 1 {
            return self.mounts[0].vfs.exists(path);
        }
        self.stat(path).is_ok()
    }

    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        if self.mounts.len() == 1 {
            self.materialize_lazy_for_mount(0)?;
            return self.mounts[0].vfs.unlink(path);
        }
        let norm = normalize_path_cow(path)?.into_owned();
        self.ensure_not_mount_protected(&norm, false, path, "unlink", "cannot unlink active mount point")?;
        let (idx, inner, resolved, _) = self.resolve_across_mounts(&norm, false, 0)?;
        self.ensure_not_mount_protected(&resolved, false, path, "unlink", "cannot unlink active mount point")?;
        self.materialize_lazy_for_mount(idx)?;
        self.mounts[idx].vfs.unlink(&inner)
    }

    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        if self.mounts.len() == 1 {
            self.materialize_lazy_for_mount(0)?;
            return self.mounts[0].vfs.rm(path, opts);
        }
        let norm = normalize_path_cow(path)?.into_owned();
        self.ensure_not_mount_protected(&norm, opts.recursive, path, "rm", "cannot remove active mount point")?;
        let (idx, inner, resolved, _) = self.resolve_across_mounts(&norm, false, 0)?;
        self.ensure_not_mount_protected(&resolved, opts.recursive, path, "rm", "cannot remove active mount point")?;
        self.materialize_lazy_for_mount(idx)?;
        self.mounts[idx].vfs.rm(&inner, opts)
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        if self.mounts.len() == 1 {
            self.materialize_lazy_for_mount(0)?;
            return self.mounts[0].vfs.rename(old_path, new_path);
        }
        let old_norm = normalize_path_cow(old_path)?.into_owned();
        let new_norm = normalize_path_cow(new_path)?.into_owned();
        self.ensure_not_mount_protected(&old_norm, true, old_path, "rename", "cannot rename active mount point")?;
        self.ensure_not_mount_protected(&new_norm, false, old_path, "rename", "cannot rename active mount point")?;
        let (src_idx, src_inner, src_resolved, _) =
            self.resolve_across_mounts(&old_norm, false, 0)?;
        let (dst_idx, dst_inner, dst_resolved, _) =
            self.resolve_across_mounts(&new_norm, false, 0)?;
        self.ensure_not_mount_protected(&src_resolved, true, old_path, "rename", "cannot rename active mount point")?;
        self.ensure_not_mount_protected(&dst_resolved, false, old_path, "rename", "cannot rename active mount point")?;
        self.invalidate_ancestor_clean_if_needed(&new_norm);
        self.invalidate_ancestor_clean_if_needed(&dst_resolved);
        self.materialize_lazy_for_mount(src_idx)?;
        if dst_idx != src_idx {
            self.materialize_lazy_for_mount(dst_idx)?;
        }
        if src_idx == dst_idx {
            return self.mounts[src_idx].vfs.rename(&src_inner, &dst_inner);
        }
        let st = self.mounts[src_idx].vfs.lstat(&src_inner)?;
        match st.file_type {
            FileType::File => {
                self.stream_copy_across_mounts(
                    src_idx,
                    &src_inner,
                    dst_idx,
                    &dst_inner,
                    st.mode,
                    st.size,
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
        self.copy_file_reflink(src, dst).map(|_| ())
    }

    fn copy_file_reflink(&mut self, src: &str, dst: &str) -> VfsResult<u64> {
        if self.mounts.len() == 1 {
            self.materialize_lazy_for_mount(0)?;
            return self.mounts[0].vfs.copy_file_reflink(src, dst);
        }
        let (src_idx, src_inner, _, _) = self.resolve_across_mounts(src, true, 0)?;
        let (dst_idx, dst_inner, dst_resolved, _) = self.resolve_across_mounts(dst, true, 0)?;
        self.invalidate_ancestor_clean_if_needed(&dst_resolved);
        self.materialize_lazy_for_mount(dst_idx)?;
        if src_idx == dst_idx {
            return self.mounts[src_idx]
                .vfs
                .copy_file_reflink(&src_inner, &dst_inner);
        }
        let st = self.mounts[src_idx].vfs.stat(&src_inner)?;
        if st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(src)
                    .with_syscall("copyFileReflink"),
            );
        }
        self.stream_copy_across_mounts(src_idx, &src_inner, dst_idx, &dst_inner, st.mode, st.size)?;
        Ok(st.size)
    }

    fn copy_file_range(
        &mut self,
        src: &str,
        src_off: u64,
        dst: &str,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        if self.mounts.len() == 1 {
            self.materialize_lazy_for_mount(0)?;
            return self.mounts[0]
                .vfs
                .copy_file_range(src, src_off, dst, dst_off, len);
        }
        let (src_idx, src_inner, _, _) = self.resolve_across_mounts(src, true, 0)?;
        let (dst_idx, dst_inner, dst_resolved, _) = self.resolve_across_mounts(dst, true, 0)?;
        self.invalidate_ancestor_clean_if_needed(&dst_resolved);
        self.materialize_lazy_for_mount(dst_idx)?;
        if src_idx == dst_idx {
            return self.mounts[src_idx]
                .vfs
                .copy_file_range(&src_inner, src_off, &dst_inner, dst_off, len);
        }
        let src_st = self.mounts[src_idx].vfs.stat(&src_inner)?;
        if src_st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(src)
                    .with_syscall("copyFileRange"),
            );
        }
        let dst_st = self.mounts[dst_idx].vfs.stat(&dst_inner)?;
        if dst_st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(dst)
                    .with_syscall("copyFileRange"),
            );
        }
        if len == 0 || src_off >= src_st.size {
            let _ = self.mounts[dst_idx].vfs.write_at(&dst_inner, dst_off, &[])?;
            return Ok(0);
        }
        let to_copy = len.min(src_st.size - src_off);
        let dst_end = dst_off.checked_add(to_copy).ok_or_else(|| {
            VfsError::new(
                VfsErrorCode::Efbig,
                "copy_file_range offset + length overflow",
            )
            .with_path(dst)
            .with_syscall("copyFileRange")
        })?;
        if dst_end > i64::MAX as u64 {
            return Err(VfsError::new(
                VfsErrorCode::Efbig,
                "copy_file_range offset + length exceeds safe integer range",
            )
            .with_path(dst)
            .with_syscall("copyFileRange"));
        }
        let mut buf = vec![0u8; (to_copy as usize).min(64 * 1024)];
        let mut copied = 0u64;
        while copied < to_copy {
            let step = ((to_copy - copied) as usize).min(buf.len());
            let n = self.mounts[src_idx]
                .vfs
                .read_at_into(&src_inner, src_off + copied, &mut buf[..step])?;
            if n == 0 {
                break;
            }
            let mut written = 0usize;
            while written < n {
                let w = self.mounts[dst_idx].vfs.write_at(
                    &dst_inner,
                    dst_off + copied + written as u64,
                    &buf[written..n],
                )?;
                if w == 0 {
                    break;
                }
                written += w;
            }
            copied += written as u64;
            if written < n {
                break;
            }
        }
        Ok(copied)
    }

    fn copy_inode_range(
        &mut self,
        src_ino: i64,
        src_off: u64,
        dst_ino: i64,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        let (src_idx, src_inner_ino) = self.resolve_virtual_inode(src_ino)?;
        let (dst_idx, dst_inner_ino) = self.resolve_virtual_inode(dst_ino)?;
        self.last_probe_route = None;
        self.materialize_lazy_for_mount(dst_idx)?;
        if src_idx == dst_idx {
            return self.mounts[src_idx].vfs.copy_inode_range(
                src_inner_ino,
                src_off,
                dst_inner_ino,
                dst_off,
                len,
            );
        }
        let src_st = self.mounts[src_idx].vfs.stat_inode(src_inner_ino)?;
        if src_st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_syscall("copyInodeRange"),
            );
        }
        let dst_st = self.mounts[dst_idx].vfs.stat_inode(dst_inner_ino)?;
        if dst_st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_syscall("copyInodeRange"),
            );
        }
        if len == 0 || src_off >= src_st.size {
            let _ = self.mounts[dst_idx]
                .vfs
                .write_inode_at(dst_inner_ino, dst_off, &[])?;
            return Ok(0);
        }
        let to_copy = len.min(src_st.size - src_off);
        let dst_end = dst_off.checked_add(to_copy).ok_or_else(|| {
            VfsError::new(
                VfsErrorCode::Efbig,
                "copy_inode_range offset + length overflow",
            )
            .with_syscall("copyInodeRange")
        })?;
        if dst_end > i64::MAX as u64 {
            return Err(VfsError::new(
                VfsErrorCode::Efbig,
                "copy_inode_range offset + length exceeds safe integer range",
            )
            .with_syscall("copyInodeRange"));
        }
        let mut buf = vec![0u8; (to_copy as usize).min(64 * 1024)];
        let mut copied = 0u64;
        while copied < to_copy {
            let step = ((to_copy - copied) as usize).min(buf.len());
            let n = self.mounts[src_idx].vfs.read_inode_at_into(
                src_inner_ino,
                src_off + copied,
                &mut buf[..step],
            )?;
            if n == 0 {
                break;
            }
            let mut written = 0usize;
            while written < n {
                let w = self.mounts[dst_idx].vfs.write_inode_at(
                    dst_inner_ino,
                    dst_off + copied + written as u64,
                    &buf[written..n],
                )?;
                if w == 0 {
                    break;
                }
                written += w;
            }
            copied += written as u64;
            if written < n {
                break;
            }
        }
        Ok(copied)
    }

    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        let (idx, inner) = self.route_target(path, true)?;
        self.materialize_lazy_for_mount(idx)?;
        self.last_probe_route = None;
        self.mounts[idx].vfs.chmod(&inner, mode)
    }

    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        let (idx, inner) = self.route_target(path, true)?;
        self.materialize_lazy_for_mount(idx)?;
        self.last_probe_route = None;
        self.mounts[idx].vfs.utimes(&inner, atime_ms, mtime_ms)
    }

    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        if let Ok(norm) = normalize_path_cow(link_path) {
            self.invalidate_ancestor_clean_if_needed(&norm);
        }
        let (idx, inner) = self.route_target(link_path, false)?;
        self.materialize_lazy_for_mount(idx)?;
        self.last_probe_route = None;
        self.mounts[idx].vfs.symlink(target, &inner)
    }

    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        let (idx, inner) = self.route_target(path, false)?;
        self.mounts[idx].vfs.readlink(&inner)
    }

    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        if self.mounts.len() == 1 {
            return self.mounts[0].vfs.realpath(path);
        }
        let (idx, inner, resolved, cached_stat) = self.resolve_across_mounts(path, true, 0)?;
        if cached_stat.is_some() {
            return Ok(resolved);
        }
        match self.mounts[idx].vfs.lstat(&inner) {
            Ok(_) => Ok(resolved),
            Err(e)
                if e.is_code(VfsErrorCode::Enoent)
                    && self.is_virtual_mount_ancestor(&resolved) =>
            {
                Ok(resolved)
            }
            Err(e) => Err(e),
        }
    }

    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        if self.mounts.len() == 1 {
            self.materialize_lazy_for_mount(0)?;
            return self.mounts[0].vfs.link(existing_path, new_path);
        }
        let (src_idx, src_inner, _, _) = self.resolve_across_mounts(existing_path, false, 0)?;
        let (dst_idx, dst_inner, dst_resolved, _) = self.resolve_across_mounts(new_path, false, 0)?;
        self.invalidate_ancestor_clean_if_needed(&dst_resolved);
        if src_idx != dst_idx {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "cannot create hardlink across mount boundaries",
            )
            .with_path(new_path)
            .with_syscall("link"));
        }
        self.materialize_lazy_for_mount(src_idx)?;
        self.mounts[src_idx].vfs.link(&src_inner, &dst_inner)
    }

    fn begin_tx(&mut self) -> VfsResult<()> {
        let mut started: Vec<usize> = Vec::with_capacity(self.mounts.len());
        for (i, m) in self.mounts.iter_mut().enumerate() {
            if !m.is_tracked() {
                continue;
            }
            if let Err(err) = m.vfs.begin_tx() {
                for prev in started.into_iter().rev() {
                    let _ = self.mounts[prev].vfs.rollback_tx();
                }
                return Err(err);
            }
            started.push(i);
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
        self.last_probe_route = None;
        self.invalidate_all_ancestors_clean();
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
        list.sort_by_key(|a| a.created_at);
        Ok(list)
    }

    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.materialize_all_lazy_snapshots()?;
        self.last_probe_route = None;
        self.invalidate_all_ancestors_clean();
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
        out.sort_by_key(|a| a.rev);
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

    fn may_have_cross_mount_symlinks(&self) -> bool {
        self.mounts
            .iter()
            .any(|m| m.vfs.may_have_cross_mount_symlinks())
    }

    fn may_have_any_symlinks(&self) -> bool {
        self.mounts.iter().any(|m| m.vfs.may_have_any_symlinks())
    }

    fn is_symlink_confined_to_prefix(&self, norm_prefix: &str) -> bool {
        if norm_prefix == "/" {
            return !self.may_have_cross_mount_symlinks();
        }
        // Walk the mount trie along `norm_prefix` to verify every strict ancestor mount
        // has zero symlinks and find the deepest mount covering `norm_prefix`.
        let mut node = &self.mount_trie;
        let mut target_idx = match node.mount_idx {
            Some(idx) => idx,
            None => return false,
        };
        let mut matched_exact = false;
        let mut rest = &norm_prefix[1..];
        while !rest.is_empty() {
            let (seg, next_rest) = match rest.find('/') {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, ""),
            };
            let Some(child) = node.children.get(seg) else {
                break;
            };
            node = child;
            if let Some(idx) = child.mount_idx {
                // Previous mount is a strict ancestor of `idx`: must have zero symlinks.
                if self.mounts[target_idx].vfs.may_have_any_symlinks() {
                    return false;
                }
                target_idx = idx;
                if next_rest.is_empty() {
                    matched_exact = true;
                }
            }
            rest = next_rest;
        }

        let target = &self.mounts[target_idx];
        if !target.parent_ancestors_clean {
            return false;
        }
        if matched_exact {
            if target.vfs.may_have_cross_mount_symlinks() {
                return false;
            }
        } else {
            let rel = if target.mount_point == "/" {
                norm_prefix
            } else {
                let suffix = &norm_prefix[target.mount_point.len()..];
                if suffix.is_empty() { "/" } else { suffix }
            };
            if !target.vfs.is_symlink_confined_to_prefix(rel) {
                return false;
            }
        }

        // Every nested sub-mount strictly under `norm_prefix` must also be free of cross-mount symlinks.
        for m in &self.mounts {
            if m.mount_point.len() > norm_prefix.len()
                && m.mount_point.starts_with(norm_prefix)
                && m.mount_point.as_bytes()[norm_prefix.len()] == b'/'
                && (!m.parent_ancestors_clean || m.vfs.may_have_cross_mount_symlinks())
            {
                return false;
            }
        }
        true
    }

    fn path_has_no_symlinks(&self, norm_path: &str) -> bool {
        if self.mounts.len() == 1 {
            return !self.mounts[0].vfs.may_have_any_symlinks();
        }
        let mut node = &self.mount_trie;
        if let Some(idx) = node.mount_idx
            && self.mounts[idx].vfs.may_have_any_symlinks()
        {
            return false;
        }
        if norm_path != "/" {
            for seg in norm_path[1..].split('/') {
                match node.children.get(seg) {
                    Some(child) => {
                        node = child;
                        if let Some(idx) = child.mount_idx {
                            let m = &self.mounts[idx];
                            if !m.parent_ancestors_clean || m.vfs.may_have_any_symlinks() {
                                return false;
                            }
                        }
                    }
                    None => break,
                }
            }
        }
        true
    }

    fn supports_inode(&self) -> bool {
        true
    }

    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        self.open_inode_with_mode(path, follow_last, false, false)
    }

    fn open_inode_with_mode(
        &mut self,
        path: &str,
        follow_last: bool,
        read: bool,
        write: bool,
    ) -> VfsResult<i64> {
        let (idx, inner, resolved) = if self.mounts.len() == 1 {
            let norm = normalize_path(path)?;
            (0usize, norm.clone(), norm)
        } else if let Ok(norm) = normalize_path_cow(path) {
            if let Some((idx, inner, resolved, _)) = self.take_probe_route(&norm, follow_last) {
                (idx, inner, resolved)
            } else if let Some((idx, inner)) = self.try_route_direct(&norm) {
                (idx, inner.to_string(), norm.into_owned())
            } else {
                let (idx, inner, resolved, _) = self.resolve_across_mounts(&norm, follow_last, 0)?;
                (idx, inner, resolved)
            }
        } else {
            let (idx, inner, resolved, _) = self.resolve_across_mounts(path, follow_last, 0)?;
            (idx, inner, resolved)
        };
        if !self.mounts[idx].vfs.supports_inode() {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "mounted backend does not support inode handles",
            )
            .with_path(path));
        }
        let inner_ino = if read || write {
            self.mounts[idx]
                .vfs
                .open_inode_with_mode(&inner, follow_last, read, write)?
        } else {
            self.mounts[idx].vfs.open_inode(&inner, follow_last)?
        };
        let mount_id = self.mounts[idx].id;
        let v_ino = self.alloc_virtual_inode(VirtualInode {
            mount_id,
            full_path: Some(resolved),
            inner_ino,
        });
        Ok(v_ino)
    }

    fn open_inode_with_stat(
        &mut self,
        path: &str,
        follow_last: bool,
        read: bool,
        write: bool,
    ) -> VfsResult<(i64, VfsStat)> {
        let (idx, resolved_cow, owned_inner): (usize, Cow<'_, str>, Option<String>) =
            if self.mounts.len() == 1 {
                (0usize, normalize_path_cow(path)?, None)
            } else if let Ok(norm) = normalize_path_cow(path) {
                if let Some((idx, inner, resolved, _)) = self.take_probe_route(&norm, follow_last) {
                    (idx, Cow::Owned(resolved), Some(inner))
                } else if let Some((idx, _)) = self.try_route_direct(&norm) {
                    (idx, norm, None)
                } else {
                    let (idx, inner, resolved, _) =
                        self.resolve_across_mounts(&norm, follow_last, 0)?;
                    (idx, Cow::Owned(resolved), Some(inner))
                }
            } else {
                let (idx, inner, resolved, _) =
                    self.resolve_across_mounts(path, follow_last, 0)?;
                (idx, Cow::Owned(resolved), Some(inner))
            };
        if !self.mounts[idx].vfs.supports_inode() {
            self.reset_probe_hint();
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "mounted backend does not support inode handles",
            )
            .with_path(path));
        }
        let entry = &mut self.mounts[idx];
        let inner: &str = match owned_inner.as_deref() {
            Some(s) => s,
            None => Self::strip_mount_prefix_str(&resolved_cow, &entry.mount_point),
        };
        let (inner_ino, mut st) = entry
            .vfs
            .open_inode_with_stat(inner, follow_last, read, write)?;
        st.ino = Self::namespace_mount_ino(&entry.mount_point, entry.id, st.ino);
        let mount_id = entry.id;
        let full_path = if st.file_type == FileType::Dir {
            Some(resolved_cow.into_owned())
        } else {
            None
        };
        let v_ino = self.alloc_virtual_inode(VirtualInode {
            mount_id,
            full_path,
            inner_ino,
        });
        Ok((v_ino, st))
    }

    fn close_inode(&mut self, ino: i64) {
        if let Some(idx) = ino.checked_sub(1).and_then(|v| usize::try_from(v).ok())
            && let Some(slot) = self.virtual_inodes.get_mut(idx)
            && let Some(entry) = slot.take()
        {
            self.free_virtual_slots.push(idx);
            if let Some(m_idx) = self.mount_idx_by_id(entry.mount_id) {
                self.mounts[m_idx].vfs.close_inode(entry.inner_ino);
            }
        }
    }

    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        let (idx, inner_ino) = self.resolve_virtual_inode(ino)?;
        let st = self.mounts[idx].vfs.stat_inode(inner_ino)?;
        Ok(self.namespace_stat(idx, st))
    }

    fn stat_inode_shared(&self, ino: i64) -> VfsResult<Option<VfsStat>> {
        let (idx, inner_ino) = self.resolve_virtual_inode(ino)?;
        match self.mounts[idx].vfs.stat_inode_shared(inner_ino)? {
            Some(st) => Ok(Some(self.namespace_stat(idx, st))),
            None => Ok(None),
        }
    }

    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let (idx, inner_ino) = self.resolve_virtual_inode(ino)?;
        self.mounts[idx]
            .vfs
            .read_inode_at(inner_ino, offset, length)
    }

    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let (idx, inner_ino) = self.resolve_virtual_inode(ino)?;
        self.mounts[idx]
            .vfs
            .read_inode_at_into(inner_ino, offset, dst)
    }

    fn read_inode_at_into_shared(
        &self,
        ino: i64,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        let (idx, inner_ino) = self.resolve_virtual_inode(ino)?;
        self.mounts[idx]
            .vfs
            .read_inode_at_into_shared(inner_ino, offset, dst)
    }

    fn stat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        self.stat_shared_inner(path, true)
    }

    fn lstat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        self.stat_shared_inner(path, false)
    }

    fn exists_shared(&self, path: &str) -> Option<bool> {
        if self.mounts.len() == 1 {
            return self.mounts[0].vfs.exists_shared(path);
        }
        match self.stat_shared(path) {
            Ok(Some(_)) => Some(true),
            Ok(None) => None,
            Err(_) => Some(false),
        }
    }

    fn readdir_shared(&self, path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        if self.mounts.len() == 1 {
            return self.mounts[0].vfs.readdir_shared(path);
        }
        let norm = normalize_path_cow(path)?;
        if let Some((idx, inner)) = self.try_route_direct(&norm) {
            let mut list = match self.mounts[idx].vfs.readdir_shared(inner) {
                Ok(Some(list)) => list,
                Ok(None) => return Ok(None),
                Err(e)
                    if e.is_code(VfsErrorCode::Enoent)
                        && self.is_virtual_mount_ancestor(&norm) =>
                {
                    Vec::new()
                }
                Err(e) => return Err(e),
            };
            self.namespace_dirents(idx, &mut list);
            let extra = self.direct_child_mount_names(&norm);
            if extra.is_empty() {
                return Ok(Some(list));
            }
            return Ok(Some(merge_dirents_with_extra(list, extra)));
        }
        let Some((idx, inner, resolved, cached_stat)) =
            self.resolve_across_mounts_shared(&norm, true)?
        else {
            return Ok(None);
        };
        let res = if cached_stat.is_some() {
            self.mounts[idx].vfs.readdir_probed_shared(&inner)
        } else {
            self.mounts[idx].vfs.readdir_shared(&inner)
        };
        let mut list = match res {
            Ok(Some(list)) => list,
            Ok(None) => return Ok(None),
            Err(e)
                if e.is_code(VfsErrorCode::Enoent) && self.is_virtual_mount_ancestor(&resolved) =>
            {
                Vec::new()
            }
            Err(e) => return Err(e),
        };
        self.namespace_dirents(idx, &mut list);
        let extra = self.direct_child_mount_names(&resolved);
        if extra.is_empty() {
            return Ok(Some(list));
        }
        Ok(Some(merge_dirents_with_extra(list, extra)))
    }

    fn readlink_shared(&self, path: &str) -> VfsResult<Option<String>> {
        if self.mounts.len() == 1 {
            return self.mounts[0].vfs.readlink_shared(path);
        }
        let norm = normalize_path_cow(path)?;
        if let Some((idx, inner)) = self.try_route_direct(&norm) {
            return self.mounts[idx].vfs.readlink_shared(inner);
        }
        let Some((idx, inner, _, _)) = self.resolve_across_mounts_shared(&norm, false)? else {
            return Ok(None);
        };
        self.mounts[idx].vfs.readlink_shared(&inner)
    }

    fn read_at_into_shared(
        &self,
        path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        if self.mounts.len() == 1 {
            return self.mounts[0].vfs.read_at_into_shared(path, offset, dst);
        }
        let norm = normalize_path_cow(path)?;
        if let Some((idx, inner)) = self.try_route_direct(&norm) {
            return self.mounts[idx].vfs.read_at_into_shared(inner, offset, dst);
        }
        let Some((idx, inner, _, cached_stat)) =
            self.resolve_across_mounts_shared(&norm, true)?
        else {
            return Ok(None);
        };
        if cached_stat.is_some() {
            self.mounts[idx]
                .vfs
                .read_at_into_probed_shared(&inner, offset, dst)
        } else {
            self.mounts[idx]
                .vfs
                .read_at_into_shared(&inner, offset, dst)
        }
    }

    fn read_file_shared(&self, path: &str) -> VfsResult<Option<Vec<u8>>> {
        if self.mounts.len() == 1 {
            return self.mounts[0].vfs.read_file_shared(path);
        }
        let norm = normalize_path_cow(path)?;
        if let Some((idx, inner)) = self.try_route_direct(&norm) {
            return self.mounts[idx].vfs.read_file_shared(inner);
        }
        let Some((idx, inner, _, cached_stat)) =
            self.resolve_across_mounts_shared(&norm, true)?
        else {
            return Ok(None);
        };
        if cached_stat.is_some() {
            self.mounts[idx].vfs.read_file_probed_shared(&inner)
        } else {
            self.mounts[idx].vfs.read_file_shared(&inner)
        }
    }

    fn probe_path_shared(
        &self,
        norm_path: &str,
        follow_last: bool,
    ) -> VfsResult<Option<PathResolveOutcome>> {
        if self.mounts.len() == 1 {
            return self.mounts[0].vfs.probe_path_shared(norm_path, follow_last);
        }
        if norm_path == "/" {
            let (idx, _) = self.route_direct_idx_str("/")?;
            let Some(outcome) = self.mounts[idx].vfs.probe_path_shared("/", follow_last)? else {
                return Ok(None);
            };
            if let PathResolveOutcome::Direct { stat } = outcome {
                let st = stat.or_else(|| Some(Self::virtual_dir_stat()));
                return Ok(Some(PathResolveOutcome::Direct { stat: st }));
            }
            return Ok(Some(outcome));
        }

        let mut stack_chain = [0usize; 8];
        let mut chain_len = 0usize;
        let mut overflow_chain: Vec<usize> = Vec::new();
        let mut push_idx = |idx: usize| {
            if overflow_chain.is_empty() && chain_len < stack_chain.len() {
                stack_chain[chain_len] = idx;
                chain_len += 1;
            } else {
                if overflow_chain.is_empty() {
                    overflow_chain.extend_from_slice(&stack_chain[..chain_len]);
                }
                overflow_chain.push(idx);
            }
        };
        let mut node = &self.mount_trie;
        if let Some(idx) = node.mount_idx {
            push_idx(idx);
        }
        for seg in norm_path[1..].split('/') {
            match node.children.get(seg) {
                Some(child) => {
                    node = child;
                    if let Some(idx) = child.mount_idx {
                        push_idx(idx);
                    }
                }
                None => break,
            }
        }
        let chain: &[usize] = if overflow_chain.is_empty() {
            &stack_chain[..chain_len]
        } else {
            &overflow_chain
        };
        if chain.is_empty() {
            return Err(
                VfsError::new(VfsErrorCode::Enoent, "no matching mount").with_path(norm_path),
            );
        }

        for win in chain.windows(2) {
            let m_idx = win[0];
            let next_idx = win[1];
            let probe_global = split_normalized_parent(&self.mounts[next_idx].mount_point).0;
            if probe_global == self.mounts[m_idx].mount_point
                || (!self.mounts[m_idx].vfs.may_have_any_symlinks()
                    && self.mounts[next_idx].parent_ancestors_clean)
            {
                continue;
            }
            let mp = self.mounts[m_idx].mount_point.as_str();
            let inner_sub = Self::strip_mount_prefix_str(probe_global, mp);
            let Some(outcome) = self.mounts[m_idx].vfs.probe_path_shared(inner_sub, true)? else {
                return Ok(None);
            };
            match outcome {
                PathResolveOutcome::Symlink {
                    link_path,
                    target,
                    remaining,
                    mount_local,
                } => {
                    let suffix = &norm_path[probe_global.len() + 1..];
                    let full_remaining = if remaining.is_empty() {
                        suffix.to_string()
                    } else {
                        format!("{remaining}/{suffix}")
                    };
                    let full_link = Self::prefix_mount_path(mp, &link_path);
                    let full_target = if mount_local && target.starts_with('/') {
                        Self::prefix_mount_path(mp, &target)
                    } else {
                        target
                    };
                    return Ok(Some(PathResolveOutcome::Symlink {
                        link_path: full_link,
                        target: full_target,
                        remaining: full_remaining,
                        mount_local: false,
                    }));
                }
                PathResolveOutcome::NotDir { at_path } => {
                    return Ok(Some(PathResolveOutcome::NotDir {
                        at_path: Self::prefix_mount_path(mp, &at_path),
                    }));
                }
                PathResolveOutcome::Direct { .. } => {}
            }
        }

        let last_idx = *chain
            .last()
            .expect("mount chain always contains at least the root mount");
        let is_virtual_ancestor = self.is_virtual_mount_ancestor(norm_path);
        let entry = &self.mounts[last_idx];
        let inner = Self::strip_mount_prefix_str(norm_path, &entry.mount_point);
        let Some(outcome) = entry.vfs.probe_path_shared(inner, follow_last)? else {
            return Ok(None);
        };
        match outcome {
            PathResolveOutcome::Direct { stat } => {
                let ns_stat = match stat {
                    Some(mut st) => {
                        st.ino = Self::namespace_mount_ino(&entry.mount_point, entry.id, st.ino);
                        Some(st)
                    }
                    None if is_virtual_ancestor => Some(Self::virtual_dir_stat()),
                    None => None,
                };
                Ok(Some(PathResolveOutcome::Direct { stat: ns_stat }))
            }
            PathResolveOutcome::Symlink {
                link_path,
                target,
                remaining,
                mount_local,
            } => {
                let mp = &entry.mount_point;
                let full_link = Self::prefix_mount_path(mp, &link_path);
                let full_target = if mount_local && target.starts_with('/') {
                    Self::prefix_mount_path(mp, &target)
                } else {
                    target
                };
                Ok(Some(PathResolveOutcome::Symlink {
                    link_path: full_link,
                    target: full_target,
                    remaining,
                    mount_local: false,
                }))
            }
            PathResolveOutcome::NotDir { at_path } => Ok(Some(PathResolveOutcome::NotDir {
                at_path: Self::prefix_mount_path(&entry.mount_point, &at_path),
            })),
        }
    }

    fn read_at_into_probed_shared(
        &self,
        norm_path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        if self.mounts.len() == 1 {
            return self.mounts[0]
                .vfs
                .read_at_into_probed_shared(norm_path, offset, dst);
        }
        let (idx, inner) = self.route_direct_idx_str(norm_path)?;
        self.mounts[idx]
            .vfs
            .read_at_into_probed_shared(inner, offset, dst)
    }

    fn read_file_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<u8>>> {
        if self.mounts.len() == 1 {
            return self.mounts[0].vfs.read_file_probed_shared(norm_path);
        }
        let (idx, inner) = self.route_direct_idx_str(norm_path)?;
        self.mounts[idx].vfs.read_file_probed_shared(inner)
    }

    fn readdir_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        if self.mounts.len() == 1 {
            return self.mounts[0].vfs.readdir_probed_shared(norm_path);
        }
        let (idx, inner) = self.route_direct_idx_str(norm_path)?;
        let mut list = match self.mounts[idx].vfs.readdir_probed_shared(inner) {
            Ok(Some(list)) => list,
            Ok(None) => return Ok(None),
            Err(e)
                if e.is_code(VfsErrorCode::Enoent) && self.is_virtual_mount_ancestor(norm_path) =>
            {
                Vec::new()
            }
            Err(e) => return Err(e),
        };
        self.namespace_dirents(idx, &mut list);
        let extra = self.direct_child_mount_names(norm_path);
        if extra.is_empty() {
            return Ok(Some(list));
        }
        Ok(Some(merge_dirents_with_extra(list, extra)))
    }

    fn get_rev_shared(&self) -> VfsResult<Option<i64>> {
        if self.mounts.len() == 1 && !self.has_multi_mount_history {
            return self.mounts[0].vfs.get_rev_shared();
        }
        if self.rev_checkpoints.is_empty() {
            return Ok(None);
        }
        for m in &self.mounts {
            if !m.is_tracked() {
                continue;
            }
            let Some(r) = m.vfs.get_rev_shared()? else {
                return Ok(None);
            };
            if self.last_tracked_revs.get(&m.id).copied() != Some(r) {
                return Ok(None);
            }
        }
        Ok(Some(self.composite_rev))
    }

    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.last_probe_route = None;
        let (idx, inner_ino) = self.resolve_virtual_inode(ino)?;
        self.materialize_lazy_for_mount(idx)?;
        self.mounts[idx].vfs.write_inode_at(inner_ino, offset, data)
    }

    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        self.last_probe_route = None;
        let (idx, inner_ino) = self.resolve_virtual_inode(ino)?;
        self.materialize_lazy_for_mount(idx)?;
        self.mounts[idx].vfs.append_inode(inner_ino, data)
    }

    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        self.last_probe_route = None;
        let (idx, inner_ino) = self.resolve_virtual_inode(ino)?;
        self.materialize_lazy_for_mount(idx)?;
        self.mounts[idx].vfs.truncate_inode(inner_ino, length)
    }

    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        let (idx, inner_ino, full_path) = {
            let entry = self.get_virtual_inode(ino).ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
            })?;
            let idx = self
                .mount_idx_by_id(entry.mount_id)
                .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "mount removed"))?;
            (idx, entry.inner_ino, entry.full_path.clone())
        };
        let mut list = self.mounts[idx].vfs.readdir_inode(inner_ino)?;
        if self.mounts.len() == 1 {
            return Ok(list);
        }
        self.namespace_dirents(idx, &mut list);
        let Some(full_path) = full_path else {
            return Ok(list);
        };
        let extra = self.direct_child_mount_names(&full_path);
        if extra.is_empty() {
            return Ok(list);
        }
        Ok(merge_dirents_with_extra(list, extra))
    }

    fn probe_path(&mut self, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> {
        self.last_probe_route = None;
        if self.mounts.len() == 1 {
            self.last_probed_mount = Some(0);
            return self.mounts[0].vfs.probe_path(norm_path, follow_last);
        }
        if norm_path == "/" {
            let (idx, _) = self.route_direct_idx("/")?;
            self.last_probed_mount = Some(idx);
            let outcome = self.mounts[idx].vfs.probe_path("/", follow_last)?;
            if let PathResolveOutcome::Direct { stat } = outcome {
                let st = stat.or_else(|| Some(Self::virtual_dir_stat()));
                self.last_probe_route = Some(ProbeRouteHint {
                    norm_path: "/".to_string(),
                    follow_last,
                    mount_idx: idx,
                    inner_path: "/".to_string(),
                    stat: st.clone(),
                });
                return Ok(PathResolveOutcome::Direct { stat: st });
            }
            return Ok(outcome);
        }

        // Collect all mounts along `norm_path` ordered shortest -> longest (e.g. `/` then `/a/b`)
        // in O(min(D, D_mount)) via the mount prefix trie without heap allocation in the common case.
        let mut stack_chain = [0usize; 8];
        let mut chain_len = 0usize;
        let mut overflow_chain: Vec<usize> = Vec::new();
        let mut push_idx = |idx: usize| {
            if overflow_chain.is_empty() && chain_len < stack_chain.len() {
                stack_chain[chain_len] = idx;
                chain_len += 1;
            } else {
                if overflow_chain.is_empty() {
                    overflow_chain.extend_from_slice(&stack_chain[..chain_len]);
                }
                overflow_chain.push(idx);
            }
        };
        let mut node = &self.mount_trie;
        if let Some(idx) = node.mount_idx {
            push_idx(idx);
        }
        for seg in norm_path[1..].split('/') {
            match node.children.get(seg) {
                Some(child) => {
                    node = child;
                    if let Some(idx) = child.mount_idx {
                        push_idx(idx);
                    }
                }
                None => break,
            }
        }
        let chain: &[usize] = if overflow_chain.is_empty() {
            &stack_chain[..chain_len]
        } else {
            &overflow_chain
        };
        if chain.is_empty() {
            return Err(
                VfsError::new(VfsErrorCode::Enoent, "no matching mount").with_path(norm_path),
            );
        }

        // Probe intermediate mount spans before each mount transition (at most O(D) total segments).
        for win in chain.windows(2) {
            let m_idx = win[0];
            let next_idx = win[1];
            let (probe_global_len, mp, inner_sub) = {
                let probe_global = split_normalized_parent(&self.mounts[next_idx].mount_point).0;
                if probe_global == self.mounts[m_idx].mount_point
                    || (!self.mounts[m_idx].vfs.may_have_any_symlinks()
                        && self.mounts[next_idx].parent_ancestors_clean)
                {
                    continue;
                }
                let mp = self.mounts[m_idx].mount_point.clone();
                let inner_sub = Self::strip_mount_prefix(probe_global, &mp);
                (probe_global.len(), mp, inner_sub)
            };
            match self.mounts[m_idx].vfs.probe_path(&inner_sub, true)? {
                PathResolveOutcome::Symlink {
                    link_path,
                    target,
                    remaining,
                    mount_local,
                } => {
                    let suffix = &norm_path[probe_global_len + 1..];
                    let full_remaining = if remaining.is_empty() {
                        suffix.to_string()
                    } else {
                        format!("{remaining}/{suffix}")
                    };
                    let full_link = Self::prefix_mount_path(&mp, &link_path);
                    let full_target = if mount_local && target.starts_with('/') {
                        Self::prefix_mount_path(&mp, &target)
                    } else {
                        target
                    };
                    return Ok(PathResolveOutcome::Symlink {
                        link_path: full_link,
                        target: full_target,
                        remaining: full_remaining,
                        mount_local: false,
                    });
                }
                PathResolveOutcome::NotDir { at_path } => {
                    return Ok(PathResolveOutcome::NotDir {
                        at_path: Self::prefix_mount_path(&mp, &at_path),
                    });
                }
                PathResolveOutcome::Direct { .. } => {
                    self.mounts[m_idx].vfs.reset_probe_hint();
                }
            }
        }

        // Probe the remaining path inside the deepest matching mount in one single pass.
        let last_idx = *chain
            .last()
            .expect("mount chain always contains at least the root mount");
        let is_virtual_ancestor = self.is_virtual_mount_ancestor(norm_path);
        self.last_probed_mount = Some(last_idx);
        let entry = &mut self.mounts[last_idx];
        let inner = Self::strip_mount_prefix_str(norm_path, &entry.mount_point);
        match entry.vfs.probe_path(inner, follow_last)? {
            PathResolveOutcome::Direct { stat } => {
                let ns_stat = match stat {
                    Some(mut st) => {
                        st.ino = Self::namespace_mount_ino(&entry.mount_point, entry.id, st.ino);
                        Some(st)
                    }
                    None if is_virtual_ancestor => Some(Self::virtual_dir_stat()),
                    None => None,
                };
                let inner_owned = inner.to_string();
                self.last_probe_route = Some(ProbeRouteHint {
                    norm_path: norm_path.to_string(),
                    follow_last,
                    mount_idx: last_idx,
                    inner_path: inner_owned,
                    stat: ns_stat.clone(),
                });
                Ok(PathResolveOutcome::Direct { stat: ns_stat })
            }
            PathResolveOutcome::Symlink {
                link_path,
                target,
                remaining,
                mount_local,
            } => {
                let mp = &entry.mount_point;
                let full_link = Self::prefix_mount_path(mp, &link_path);
                let full_target = if mount_local && target.starts_with('/') {
                    Self::prefix_mount_path(mp, &target)
                } else {
                    target
                };
                Ok(PathResolveOutcome::Symlink {
                    link_path: full_link,
                    target: full_target,
                    remaining,
                    mount_local: false,
                })
            }
            PathResolveOutcome::NotDir { at_path } => Ok(PathResolveOutcome::NotDir {
                at_path: Self::prefix_mount_path(&entry.mount_point, &at_path),
            }),
        }
    }

    #[inline]
    fn reset_probe_hint(&mut self) {
        self.last_probe_route = None;
        if let Some(idx) = self.last_probed_mount.take()
            && let Some(entry) = self.mounts.get_mut(idx)
        {
            entry.vfs.reset_probe_hint();
        }
    }

    fn enter_dir_cache_scope(&mut self) {
        self.dir_cache_depth += 1;
        for m in &mut self.mounts {
            m.vfs.enter_dir_cache_scope();
        }
    }

    fn exit_dir_cache_scope(&mut self) {
        self.dir_cache_depth = self.dir_cache_depth.saturating_sub(1);
        for m in &mut self.mounts {
            m.vfs.exit_dir_cache_scope();
        }
    }
}

/// Shared `Arc<Mutex<MountVfs>>` adapter implementing [`Vfs`] so an outer [`PolicyVfs`] can
/// wrap the mount table while virtual directories (such as `<home>/nanocell/tools`) are
/// dynamically refreshed through the shared `MountVfs` handle.
pub type SharedMountVfs = SharedVfsHandle<MountVfs>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_mount_inodes_are_namespaced_consistently_without_collisions() {
        let mut root = MemoryVfs::new();
        root.write_file("/a.txt", b"root-a", WriteFileOptions::default())
            .unwrap();
        let root_a_raw = root.stat("/a.txt").unwrap().ino;

        let mut sub1 = MemoryVfs::new();
        sub1.write_file("/a.txt", b"sub1-a", WriteFileOptions::default())
            .unwrap();
        sub1.link("/a.txt", "/a-link.txt").unwrap();

        let mut sub2 = MemoryVfs::new();
        sub2.write_file("/a.txt", b"sub2-a", WriteFileOptions::default())
            .unwrap();

        let mut m = MountVfs::new(Box::new(root));
        m.mount("/work/sub1", Box::new(sub1)).unwrap();
        m.mount("/work/sub2", Box::new(sub2)).unwrap();

        // Root mount retains its raw inodes.
        let st_root = m.stat("/a.txt").unwrap();
        assert_eq!(st_root.ino, root_a_raw);

        // Child mounts get distinct namespaced inodes that fit within 44 bits and never collide.
        let st_sub1 = m.stat("/work/sub1/a.txt").unwrap();
        let st_sub1_lstat = m.lstat("/work/sub1/a.txt").unwrap();
        let st_sub1_link = m.stat("/work/sub1/a-link.txt").unwrap();
        let st_sub2 = m.stat("/work/sub2/a.txt").unwrap();

        assert!(st_sub1.ino > 0);
        assert!(st_sub2.ino > 0);
        assert!((st_sub1.ino as u64) <= 0x0000_0fff_ffff_ffff);
        assert!((st_sub2.ino as u64) <= 0x0000_0fff_ffff_ffff);
        assert_ne!(st_root.ino, st_sub1.ino);
        assert_ne!(st_root.ino, st_sub2.ino);
        assert_ne!(st_sub1.ino, st_sub2.ino);
        assert_eq!(st_sub1.ino, st_sub1_lstat.ino);
        // Hardlinks inside the same child mount share the same namespaced inode.
        assert_eq!(st_sub1.ino, st_sub1_link.ino);

        // open_inode_with_stat and stat_inode return the exact same namespaced inode.
        let (v_ino, st_open) = m
            .open_inode_with_stat("/work/sub1/a.txt", false, true, false)
            .unwrap();
        assert_eq!(st_open.ino, st_sub1.ino);
        assert_eq!(m.stat_inode(v_ino).unwrap().ino, st_sub1.ino);
        m.close_inode(v_ino);

        // readdir and readdir_inode return the exact same namespaced inodes.
        let dents = m.readdir("/work/sub1").unwrap();
        let a_dent = dents.iter().find(|d| d.name == "a.txt").unwrap();
        assert_eq!(a_dent.ino, st_sub1.ino);

        let (dir_ino, _) = m
            .open_inode_with_stat("/work/sub1", false, true, false)
            .unwrap();
        let dents_ino = m.readdir_inode(dir_ino).unwrap();
        let a_dent_ino = dents_ino.iter().find(|d| d.name == "a.txt").unwrap();
        assert_eq!(a_dent_ino.ino, st_sub1.ino);
        m.close_inode(dir_ino);

        // probe_path returns the same namespaced inode if it supplies a cached stat.
        if let PathResolveOutcome::Direct { stat: Some(st_p) } =
            m.probe_path("/work/sub1/a.txt", false).unwrap()
        {
            assert_eq!(st_p.ino, st_sub1.ino);
        }
    }

    #[test]
    fn lazy_snapshot_skips_readonly_and_snapshots_only_mutated_mounts() {
        let mut root = MemoryVfs::new();
        root.write_file(
            "/work/base.txt",
            b"v1",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        let mut tmp = MemoryVfs::new();
        tmp.write_file("/keep.txt", b"t1", WriteFileOptions::default())
            .unwrap();

        let mut m = MountVfs::new(Box::new(root));
        m.mount_tmpfs("/tmp", Box::new(tmp)).unwrap();

        // 1. Read-only operations materialize zero child snapshots.
        let id1 = m.arm_lazy_snapshot(Some("__nanocell_os_escalation"));
        assert_eq!(m.read_file("/work/base.txt").unwrap(), b"v1");
        assert_eq!(m.read_file("/tmp/keep.txt").unwrap(), b"t1");
        assert!(
            m.lazy_snapshots
                .get(&id1)
                .unwrap()
                .child_snapshots
                .is_empty(),
            "read-only ops must not materialize any snapshot"
        );
        m.disarm_lazy_snapshot(id1);

        // 2. Mutating only `/tmp` materializes ONLY `/tmp`, not `/`.
        let id2 = m.arm_lazy_snapshot(Some("__nanocell_os_escalation"));
        m.write_file("/tmp/scratch.txt", b"temp", WriteFileOptions::default())
            .unwrap();
        {
            let snaps = &m.lazy_snapshots.get(&id2).unwrap().child_snapshots;
            assert!(snaps.contains_key("/tmp"));
            assert!(!snaps.contains_key("/"));
        }
        // `rollback_keep` restores `/tmp` and keeps `id2` armed for subsequent mutations on `/`.
        m.rollback_lazy_snapshot(id2, false).unwrap();
        assert!(!m.exists("/tmp/scratch.txt"));
        assert_eq!(m.read_file("/tmp/keep.txt").unwrap(), b"t1");

        // Now mutate `/` while `id2` is still armed, then `rollback_and_delete`.
        m.write_file("/work/base.txt", b"v2", WriteFileOptions::default())
            .unwrap();
        m.rollback_lazy_snapshot(id2, true).unwrap();
        assert_eq!(m.read_file("/work/base.txt").unwrap(), b"v1");
        assert!(!m.lazy_snapshots.contains_key(&id2));
    }
}
