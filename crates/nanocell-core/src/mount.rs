//! Session mount table and Copy-on-Write overlay lifecycle management.
//!
//! Coordinates all five mount variants (`host`, `memory`, `alias`, `virtualFiles`,
//! `virtualHostDir`) over a session's [`MountVfs`] while retaining direct handles to
//! Copy-on-Write [`OverlayVfs`] instances for explicit diff, commit, and discard operations.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use nanocell_vfs::{
    CommitResult, DiffEntry, FsAccessLevel, GcResult, MemoryVfs, MkdirOptions, MountVfs,
    OverlayVfs, OverlayVfsOptions, PolicyVfs, PolicyVfsOptions, RmOptions, SnapshotInfo, SqliteVfs,
    SqliteVfsOptions, Vfs, VfsChange, VfsDirent, VfsError, VfsErrorCode, VfsQuota, VfsResult,
    VfsStat, WriteFileOptions, normalize_path,
};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::stdlib::mount_external_stdlib_dir;

/// Mount access mode for a **Host Mount**.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostMountMode {
    #[default]
    Cow,
    Ro,
}

impl HostMountMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cow => "cow",
            Self::Ro => "ro",
        }
    }
}

/// Polymorphic mount specification accepted by `SessionConfig.mounts` and `NanocellSession::mount`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum MountSpec {
    /// Attach a host directory in Copy-on-Write (`cow`) or read-only (`ro`) mode.
    #[serde(rename_all = "camelCase")]
    Host {
        host_dir: PathBuf,
        guest_path: String,
        #[serde(default)]
        mode: HostMountMode,
        #[serde(default)]
        upper_db_filename: Option<String>,
        #[serde(default)]
        quota: Option<VfsQuota>,
        #[serde(default)]
        validate_windows_filenames: Option<bool>,
    },
    /// Attach an ephemeral in-memory filesystem branch (e.g. `/tmp`).
    #[serde(rename_all = "camelCase")]
    Memory {
        guest_path: String,
        #[serde(default)]
        quota: Option<VfsQuota>,
    },
    /// Attach an alias path sharing the exact underlying **Host Mount** instance.
    #[serde(rename_all = "camelCase")]
    Alias {
        guest_path: String,
        target_guest_path: String,
    },
    /// Attach a read-only synthesized directory excluded from snapshots, diffs, and GC.
    #[serde(rename_all = "camelCase")]
    VirtualFiles {
        guest_path: String,
        files: BTreeMap<String, String>,
        #[serde(default)]
        mode: Option<u32>,
    },
    /// Attach a read-only host directory as a **Virtual Mount** (e.g. external stdlib extensions).
    #[serde(rename_all = "camelCase")]
    VirtualHostDir {
        guest_path: String,
        host_dir: PathBuf,
    },
}

/// Metadata describing an active non-root mount returned by `NanocellSession::list_mounts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountInfo {
    pub kind: String,
    pub guest_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_guest_path: Option<String>,
}

/// Options controlling Copy-on-Write overlay commit behavior.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OverlayCommitOptions {
    #[serde(default)]
    pub check_case_conflicts: Option<bool>,
}

#[derive(Clone)]
struct OverlayMountRecord {
    mode: HostMountMode,
    overlay: Arc<Mutex<OverlayVfs>>,
}

/// Panic-free shared wrapper around [`OverlayVfs`] so a mount table and [`SessionMounts`]
/// can share the exact same live overlay instance.
struct SharedOverlayVfs(Arc<Mutex<OverlayVfs>>);

impl SharedOverlayVfs {
    fn lock(&self) -> VfsResult<std::sync::MutexGuard<'_, OverlayVfs>> {
        self.0
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "overlay mutex poisoned"))
    }
}

impl Vfs for SharedOverlayVfs {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        self.lock()?.read_file(path)
    }
    fn read_text_file(&mut self, path: &str) -> VfsResult<String> {
        self.lock()?.read_text_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        self.lock()?.write_file(path, data, opts)
    }
    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.lock()?.append_file(path, data)
    }
    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        self.lock()?.truncate(path, length)
    }
    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.lock()?.read_at(path, offset, length)
    }
    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.lock()?.read_at_into(path, offset, dst)
    }
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.lock()?.write_at(path, offset, data)
    }
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        self.lock()?.mkdir(path, opts)
    }
    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        self.lock()?.readdir(path)
    }
    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        self.lock()?.rmdir(path, recursive)
    }
    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.lock()?.stat(path)
    }
    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.lock()?.lstat(path)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.lock().map(|mut g| g.exists(path)).unwrap_or(false)
    }
    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        self.lock()?.unlink(path)
    }
    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        self.lock()?.rm(path, opts)
    }
    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        self.lock()?.rename(old_path, new_path)
    }
    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.lock()?.copy_file(src, dst)
    }
    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        self.lock()?.chmod(path, mode)
    }
    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        self.lock()?.utimes(path, atime_ms, mtime_ms)
    }
    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        self.lock()?.symlink(target, link_path)
    }
    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        self.lock()?.readlink(path)
    }
    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        self.lock()?.realpath(path)
    }
    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        self.lock()?.link(existing_path, new_path)
    }
    fn begin_tx(&mut self) -> VfsResult<()> {
        self.lock()?.begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        self.lock()?.commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.lock()?.rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        self.lock()?.snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        self.lock()?.list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.lock()?.rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        self.lock()?.diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.lock()?.delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> VfsResult<i64> {
        self.lock()?.get_rev()
    }
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        self.lock()?.get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<GcResult> {
        self.lock()?.gc()
    }
    fn supports_inode(&self) -> bool {
        self.lock().map(|g| g.supports_inode()).unwrap_or(false)
    }
    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        self.lock()?.open_inode(path, follow_last)
    }
    fn close_inode(&mut self, ino: i64) {
        if let Ok(mut g) = self.lock() {
            g.close_inode(ino);
        }
    }
    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        self.lock()?.stat_inode(ino)
    }
    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.lock()?.read_inode_at(ino, offset, length)
    }
    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.lock()?.read_inode_at_into(ino, offset, dst)
    }
    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.lock()?.write_inode_at(ino, offset, data)
    }
    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        self.lock()?.append_inode(ino, data)
    }
    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        self.lock()?.truncate_inode(ino, length)
    }
    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        self.lock()?.readdir_inode(ino)
    }
}

fn validate_mount_target(guest_path: &str) -> CoreResult<String> {
    let trimmed = guest_path.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return Err(CoreError::invalid_arg(format!(
            "mount guestPath must be an absolute path: '{guest_path}'"
        )));
    }
    let norm = normalize_path(trimmed)?;
    if norm == "/" || norm == "/dev" || norm.starts_with("/dev/") {
        return Err(CoreError::invalid_arg(format!(
            "cannot mount at reserved path '{norm}'"
        )));
    }
    Ok(norm)
}

fn wrap_overlay_for_mode(
    overlay: Arc<Mutex<OverlayVfs>>,
    mode: HostMountMode,
) -> CoreResult<Box<dyn Vfs>> {
    match mode {
        HostMountMode::Cow => Ok(Box::new(SharedOverlayVfs(overlay))),
        HostMountMode::Ro => {
            let ro = PolicyVfs::new(
                SharedOverlayVfs(overlay),
                PolicyVfsOptions {
                    rules: Vec::new(),
                    default_access: FsAccessLevel::Ro,
                    on_audit: None,
                },
            )?;
            Ok(Box::new(ro))
        }
    }
}

/// Manages active non-root mounts and direct Copy-on-Write overlay handles for a session.
#[derive(Default)]
pub struct SessionMounts {
    overlays: Mutex<BTreeMap<String, OverlayMountRecord>>,
    mounts: Mutex<BTreeMap<String, MountInfo>>,
}

impl SessionMounts {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mount a branch onto `mount_root` and record its metadata.
    pub fn mount(
        &self,
        mount_root: &Arc<Mutex<MountVfs>>,
        spec: MountSpec,
        default_quota: Option<VfsQuota>,
    ) -> CoreResult<MountInfo> {
        match spec {
            MountSpec::Host {
                host_dir,
                guest_path,
                mode,
                upper_db_filename,
                quota,
                validate_windows_filenames,
            } => {
                let norm_guest = validate_mount_target(&guest_path)?;
                let upper_path = upper_db_filename
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != ":memory:")
                    .map(PathBuf::from);
                let effective_quota = quota.or(default_quota).unwrap_or_default();
                let overlay = OverlayVfs::new(OverlayVfsOptions {
                    lower_dir: host_dir.clone(),
                    upper: None,
                    upper_options: SqliteVfsOptions {
                        filename: upper_path,
                        quota: effective_quota,
                        ..SqliteVfsOptions::default()
                    },
                    validate_windows_filenames: validate_windows_filenames.unwrap_or(cfg!(windows)),
                })?;
                let canonical_host = overlay.lower_dir().to_string_lossy().into_owned();
                let shared_overlay = Arc::new(Mutex::new(overlay));
                let mounted = wrap_overlay_for_mode(Arc::clone(&shared_overlay), mode)?;

                {
                    let mut root = mount_root
                        .lock()
                        .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
                    root.mount(&norm_guest, mounted)?;
                }

                let info = MountInfo {
                    kind: "host".to_string(),
                    guest_path: norm_guest.clone(),
                    host_dir: Some(canonical_host),
                    mode: Some(mode.as_str().to_string()),
                    target_guest_path: None,
                };
                if let Ok(mut ovs) = self.overlays.lock() {
                    ovs.insert(
                        norm_guest.clone(),
                        OverlayMountRecord {
                            mode,
                            overlay: shared_overlay,
                        },
                    );
                }
                if let Ok(mut table) = self.mounts.lock() {
                    table.insert(norm_guest, info.clone());
                }
                Ok(info)
            }
            MountSpec::Memory { guest_path, quota } => {
                let norm_guest = validate_mount_target(&guest_path)?;
                let has_quota = quota.is_some_and(|q| {
                    q.max_file_size.is_some()
                        || q.max_total_size.is_some()
                        || q.max_nodes.is_some()
                });
                let mounted: Box<dyn Vfs> = if has_quota {
                    let sqlite = SqliteVfs::new(SqliteVfsOptions {
                        filename: None,
                        quota: quota.unwrap_or_default(),
                        ..SqliteVfsOptions::default()
                    })?;
                    Box::new(sqlite)
                } else {
                    Box::new(MemoryVfs::new())
                };
                {
                    let mut root = mount_root
                        .lock()
                        .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
                    root.mount(&norm_guest, mounted)?;
                }
                if let Ok(mut ovs) = self.overlays.lock() {
                    ovs.remove(&norm_guest);
                }
                let info = MountInfo {
                    kind: "memory".to_string(),
                    guest_path: norm_guest.clone(),
                    host_dir: None,
                    mode: None,
                    target_guest_path: None,
                };
                if let Ok(mut table) = self.mounts.lock() {
                    table.insert(norm_guest, info.clone());
                }
                Ok(info)
            }
            MountSpec::Alias {
                guest_path,
                target_guest_path,
            } => {
                let norm_alias = validate_mount_target(&guest_path)?;
                let norm_target = normalize_path(&target_guest_path)?;
                let rec = {
                    let ovs = self
                        .overlays
                        .lock()
                        .map_err(|_| CoreError::runtime("overlay registry mutex poisoned"))?;
                    ovs.get(&norm_target).cloned().ok_or_else(|| {
                        CoreError::Vfs(
                            VfsError::new(
                                VfsErrorCode::Enoent,
                                format!("no host mount found at '{norm_target}'"),
                            )
                            .with_path(&norm_target),
                        )
                    })?
                };
                let mounted = wrap_overlay_for_mode(Arc::clone(&rec.overlay), rec.mode)?;
                {
                    let mut root = mount_root
                        .lock()
                        .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
                    root.mount(&norm_alias, mounted)?;
                }
                if let Ok(mut ovs) = self.overlays.lock() {
                    ovs.remove(&norm_alias);
                }
                let info = MountInfo {
                    kind: "alias".to_string(),
                    guest_path: norm_alias.clone(),
                    host_dir: None,
                    mode: Some(rec.mode.as_str().to_string()),
                    target_guest_path: Some(norm_target),
                };
                if let Ok(mut table) = self.mounts.lock() {
                    table.insert(norm_alias, info.clone());
                }
                Ok(info)
            }
            MountSpec::VirtualFiles {
                guest_path,
                files,
                mode,
            } => {
                let norm_guest = validate_mount_target(&guest_path)?;
                let file_mode = mode.filter(|&m| m != 0).unwrap_or(0o644);
                {
                    let mut root = mount_root
                        .lock()
                        .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
                    root.mount_virtual_files(&norm_guest, files, file_mode)?;
                }
                if let Ok(mut ovs) = self.overlays.lock() {
                    ovs.remove(&norm_guest);
                }
                let info = MountInfo {
                    kind: "virtualFiles".to_string(),
                    guest_path: norm_guest.clone(),
                    host_dir: None,
                    mode: Some("ro".to_string()),
                    target_guest_path: None,
                };
                if let Ok(mut table) = self.mounts.lock() {
                    table.insert(norm_guest, info.clone());
                }
                Ok(info)
            }
            MountSpec::VirtualHostDir {
                guest_path,
                host_dir,
            } => {
                let norm_guest = validate_mount_target(&guest_path)?;
                let canonical = std::fs::canonicalize(&host_dir)
                    .unwrap_or_else(|_| host_dir.clone())
                    .to_string_lossy()
                    .into_owned();
                {
                    let mut root = mount_root
                        .lock()
                        .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
                    mount_external_stdlib_dir(&mut root, &norm_guest, &host_dir)?;
                }
                if let Ok(mut ovs) = self.overlays.lock() {
                    ovs.remove(&norm_guest);
                }
                let info = MountInfo {
                    kind: "virtualHostDir".to_string(),
                    guest_path: norm_guest.clone(),
                    host_dir: Some(canonical),
                    mode: Some("ro".to_string()),
                    target_guest_path: None,
                };
                if let Ok(mut table) = self.mounts.lock() {
                    table.insert(norm_guest, info.clone());
                }
                Ok(info)
            }
        }
    }

    /// Unmount a previously mounted guest path. Rejects `"/"`.
    pub fn unmount(
        &self,
        mount_root: &Arc<Mutex<MountVfs>>,
        guest_path: &str,
    ) -> CoreResult<String> {
        let trimmed = guest_path.trim();
        if trimmed.is_empty() {
            return Err(CoreError::invalid_arg("guestPath cannot be empty"));
        }
        let norm = normalize_path(trimmed)?;
        if norm == "/" {
            return Err(CoreError::invalid_arg("cannot unmount root \"/\""));
        }
        {
            let mut root = mount_root
                .lock()
                .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
            root.unmount(&norm)?;
        }
        if let Ok(mut ovs) = self.overlays.lock() {
            ovs.remove(&norm);
        }
        if let Ok(mut table) = self.mounts.lock() {
            table.remove(&norm);
        }
        Ok(norm)
    }

    /// List all tracked non-root mounts sorted by `guestPath`.
    pub fn list(&self) -> Vec<MountInfo> {
        self.mounts
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    fn resolve_cow_overlay(&self, guest_path: &str, op: &str) -> CoreResult<Arc<Mutex<OverlayVfs>>> {
        let trimmed = guest_path.trim();
        if trimmed.is_empty() {
            return Err(CoreError::invalid_arg(format!(
                "{op} requires an explicit non-empty guestPath"
            )));
        }
        let norm = normalize_path(trimmed)?;
        let ovs = self
            .overlays
            .lock()
            .map_err(|_| CoreError::runtime("overlay registry mutex poisoned"))?;
        if let Some(rec) = ovs.get(&norm) {
            if rec.mode != HostMountMode::Cow {
                return Err(CoreError::not_supported(format!(
                    "{op} is not supported on read-only host mount '{norm}'"
                )));
            }
            return Ok(Arc::clone(&rec.overlay));
        }
        let mount_exists = self
            .mounts
            .lock()
            .map(|m| m.contains_key(&norm))
            .unwrap_or(false);
        if mount_exists {
            return Err(CoreError::not_supported(format!(
                "{op} is only supported on Copy-on-Write host mounts (not '{norm}')"
            )));
        }
        Err(CoreError::Vfs(
            VfsError::new(
                VfsErrorCode::Enoent,
                format!("no host mount found at '{norm}'"),
            )
            .with_path(&norm),
        ))
    }

    pub fn overlay_diff(&self, guest_path: &str) -> CoreResult<Vec<DiffEntry>> {
        let ov = self.resolve_cow_overlay(guest_path, "overlay_diff")?;
        let mut guard = ov
            .lock()
            .map_err(|_| CoreError::runtime("overlay mutex poisoned"))?;
        Ok(guard.diff_from_lower()?)
    }

    pub fn overlay_commit(
        &self,
        guest_path: &str,
        opts: OverlayCommitOptions,
    ) -> CoreResult<CommitResult> {
        let ov = self.resolve_cow_overlay(guest_path, "overlay_commit")?;
        let mut guard = ov
            .lock()
            .map_err(|_| CoreError::runtime("overlay mutex poisoned"))?;
        Ok(guard.commit_to_host(opts.check_case_conflicts)?)
    }

    pub fn overlay_discard(&self, guest_path: &str) -> CoreResult<()> {
        let ov = self.resolve_cow_overlay(guest_path, "overlay_discard")?;
        let mut guard = ov
            .lock()
            .map_err(|_| CoreError::runtime("overlay mutex poisoned"))?;
        Ok(guard.discard_overlay()?)
    }
}
