//! Session mount table and Copy-on-Write overlay lifecycle management.
//!
//! Coordinates all five mount variants (`host`, `memory`, `alias`, `virtualFiles`,
//! `virtualHostDir`) over a session's [`MountVfs`] while retaining direct handles to
//! Copy-on-Write [`OverlayVfs`] instances for explicit diff, commit, and discard operations.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use nanocell_vfs::{
    CommitResult, DiffEntry, HostRoVfs, MemoryVfs, MountVfs, OverlayVfs, OverlayVfsOptions,
    SharedRwVfsHandle, SqliteVfs, SqliteVfsOptions, Vfs, VfsError, VfsErrorCode, VfsQuota,
    VfsResult, VfsRwLock, normalize_path,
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
    /// Attach an ephemeral in-memory filesystem branch (e.g. `/tmp` or `/var/tmp`).
    /// When `exclude_from_diff` is `true`, uses `MountVfs::mount_tmpfs` so writes participate
    /// in `snapshot`/`rollback` but are excluded from `diff()`.
    #[serde(rename_all = "camelCase")]
    Memory {
        guest_path: String,
        #[serde(default)]
        quota: Option<VfsQuota>,
        #[serde(default)]
        exclude_from_diff: bool,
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
enum HostMountBacking {
    Cow(Arc<VfsRwLock<OverlayVfs>>),
    Ro(Arc<VfsRwLock<HostRoVfs>>),
}

#[derive(Clone)]
struct OverlayMountRecord {
    mode: HostMountMode,
    backing: HostMountBacking,
}

/// Create an in-memory VFS backend, switching to in-memory [`SqliteVfs`] whenever a storage
/// quota is configured because [`MemoryVfs`] does not enforce quotas.
pub(crate) fn create_memory_backed_vfs(quota: Option<VfsQuota>) -> VfsResult<Box<dyn Vfs>> {
    let has_quota = quota.is_some_and(|q| {
        q.max_file_size.is_some() || q.max_total_size.is_some() || q.max_nodes.is_some()
    });
    if has_quota {
        let sqlite = SqliteVfs::new(SqliteVfsOptions {
            filename: None,
            quota: quota.unwrap_or_default(),
            ..SqliteVfsOptions::default()
        })?;
        Ok(Box::new(sqlite))
    } else {
        Ok(Box::new(MemoryVfs::new()))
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

fn wrap_host_backing(backing: &HostMountBacking) -> Box<dyn Vfs> {
    match backing {
        HostMountBacking::Cow(overlay) => Box::new(SharedRwVfsHandle(Arc::clone(overlay))),
        HostMountBacking::Ro(ro) => Box::new(SharedRwVfsHandle(Arc::clone(ro))),
    }
}

#[derive(Default)]
struct MountRegistryState {
    overlays: BTreeMap<String, OverlayMountRecord>,
    mounts: BTreeMap<String, MountInfo>,
}

/// Manages active non-root mounts and direct Copy-on-Write overlay handles for a session.
///
/// Consistent lock ordering: always acquire `self.state` before `mount_root` so concurrent
/// `mount`/`unmount` calls cannot race across dependent-alias checks and table mutations.
#[derive(Default)]
pub struct SessionMounts {
    state: RwLock<MountRegistryState>,
}

impl SessionMounts {
    pub fn new() -> Self {
        Self::default()
    }

    fn ensure_no_dependent_aliases_locked(
        mounts: &BTreeMap<String, MountInfo>,
        target_guest_path: &str,
        action: &str,
    ) -> CoreResult<()> {
        let mut dependents: Vec<&str> = Vec::new();
        for m in mounts.values() {
            if m.target_guest_path.as_deref() == Some(target_guest_path) {
                dependents.push(m.guest_path.as_str());
            }
        }
        if !dependents.is_empty() {
            return Err(CoreError::invalid_arg(format!(
                "cannot {action} '{target_guest_path}' while alias mount(s) [{}] still reference it; unmount aliases first",
                dependents.join(", ")
            )));
        }
        Ok(())
    }

    fn record_mount_locked(
        state: &mut MountRegistryState,
        norm_guest: String,
        overlay: Option<OverlayMountRecord>,
        info: MountInfo,
    ) -> MountInfo {
        match overlay {
            Some(rec) => {
                state.overlays.insert(norm_guest.clone(), rec);
            }
            None => {
                state.overlays.remove(&norm_guest);
            }
        }
        state.mounts.insert(norm_guest, info.clone());
        info
    }

    /// Mount a branch onto `mount_root` and record its metadata atomically.
    pub fn mount(
        &self,
        mount_root: &Arc<VfsRwLock<MountVfs>>,
        spec: MountSpec,
        default_quota: Option<VfsQuota>,
    ) -> CoreResult<MountInfo> {
        let mut state = self
            .state
            .write()
            .map_err(|_| CoreError::runtime("mount registry lock poisoned"))?;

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
                Self::ensure_no_dependent_aliases_locked(&state.mounts, &norm_guest, "replace mount")?;
                let (canonical_host, backing) = match mode {
                    HostMountMode::Ro => {
                        let ro = HostRoVfs::new(&host_dir)?;
                        let canonical = ro.lower_dir().to_string_lossy().into_owned();
                        (canonical, HostMountBacking::Ro(Arc::new(VfsRwLock::new(ro))))
                    }
                    HostMountMode::Cow => {
                        let upper_path = upper_db_filename
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty() && *s != ":memory:")
                            .map(PathBuf::from);
                        let effective_quota = quota.or(default_quota).unwrap_or_default();
                        let overlay = OverlayVfs::new(OverlayVfsOptions {
                            lower_dir: host_dir,
                            upper: None,
                            upper_options: SqliteVfsOptions {
                                filename: upper_path,
                                quota: effective_quota,
                                ..SqliteVfsOptions::default()
                            },
                            validate_windows_filenames: validate_windows_filenames
                                .unwrap_or(cfg!(windows)),
                        })?;
                        let canonical = overlay.lower_dir().to_string_lossy().into_owned();
                        (
                            canonical,
                            HostMountBacking::Cow(Arc::new(VfsRwLock::new(overlay))),
                        )
                    }
                };
                let mounted = wrap_host_backing(&backing);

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
                Ok(Self::record_mount_locked(
                    &mut state,
                    norm_guest,
                    Some(OverlayMountRecord { mode, backing }),
                    info,
                ))
            }
            MountSpec::Memory {
                guest_path,
                quota,
                exclude_from_diff,
            } => {
                let norm_guest = validate_mount_target(&guest_path)?;
                Self::ensure_no_dependent_aliases_locked(&state.mounts, &norm_guest, "replace mount")?;
                let mounted = create_memory_backed_vfs(quota.or(default_quota))?;
                {
                    let mut root = mount_root
                        .lock()
                        .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
                    if exclude_from_diff {
                        root.mount_tmpfs(&norm_guest, mounted)?;
                    } else {
                        root.mount(&norm_guest, mounted)?;
                    }
                }
                let info = MountInfo {
                    kind: "memory".to_string(),
                    guest_path: norm_guest.clone(),
                    host_dir: None,
                    mode: None,
                    target_guest_path: None,
                };
                Ok(Self::record_mount_locked(&mut state, norm_guest, None, info))
            }
            MountSpec::Alias {
                guest_path,
                target_guest_path,
            } => {
                let norm_alias = validate_mount_target(&guest_path)?;
                let norm_target = normalize_path(&target_guest_path)?;
                if norm_alias == norm_target {
                    return Err(CoreError::invalid_arg(format!(
                        "alias guestPath '{norm_alias}' cannot equal targetGuestPath"
                    )));
                }
                Self::ensure_no_dependent_aliases_locked(&state.mounts, &norm_alias, "replace mount")?;
                let rec = state.overlays.get(&norm_target).cloned().ok_or_else(|| {
                    CoreError::Vfs(
                        VfsError::new(
                            VfsErrorCode::Enoent,
                            format!("no host mount found at '{norm_target}'"),
                        )
                        .with_path(&norm_target),
                    )
                })?;
                let mounted = wrap_host_backing(&rec.backing);
                {
                    let mut root = mount_root
                        .lock()
                        .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
                    root.mount_alias(&norm_alias, mounted)?;
                }
                let info = MountInfo {
                    kind: "alias".to_string(),
                    guest_path: norm_alias.clone(),
                    host_dir: None,
                    mode: Some(rec.mode.as_str().to_string()),
                    target_guest_path: Some(norm_target),
                };
                Ok(Self::record_mount_locked(&mut state, norm_alias, None, info))
            }
            MountSpec::VirtualFiles {
                guest_path,
                files,
                mode,
            } => {
                let norm_guest = validate_mount_target(&guest_path)?;
                Self::ensure_no_dependent_aliases_locked(&state.mounts, &norm_guest, "replace mount")?;
                let file_mode = mode.filter(|&m| m != 0).unwrap_or(0o644);
                {
                    let mut root = mount_root
                        .lock()
                        .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
                    root.mount_virtual_files(&norm_guest, files, file_mode)?;
                }
                let info = MountInfo {
                    kind: "virtualFiles".to_string(),
                    guest_path: norm_guest.clone(),
                    host_dir: None,
                    mode: Some("ro".to_string()),
                    target_guest_path: None,
                };
                Ok(Self::record_mount_locked(&mut state, norm_guest, None, info))
            }
            MountSpec::VirtualHostDir {
                guest_path,
                host_dir,
            } => {
                let norm_guest = validate_mount_target(&guest_path)?;
                Self::ensure_no_dependent_aliases_locked(&state.mounts, &norm_guest, "replace mount")?;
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
                let info = MountInfo {
                    kind: "virtualHostDir".to_string(),
                    guest_path: norm_guest.clone(),
                    host_dir: Some(canonical),
                    mode: Some("ro".to_string()),
                    target_guest_path: None,
                };
                Ok(Self::record_mount_locked(&mut state, norm_guest, None, info))
            }
        }
    }

    /// Unmount a previously mounted guest path. Rejects `"/"` and targets still referenced by aliases.
    pub fn unmount(
        &self,
        mount_root: &Arc<VfsRwLock<MountVfs>>,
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
        let mut state = self
            .state
            .write()
            .map_err(|_| CoreError::runtime("mount registry lock poisoned"))?;
        Self::ensure_no_dependent_aliases_locked(&state.mounts, &norm, "unmount")?;
        {
            let mut root = mount_root
                .lock()
                .map_err(|_| CoreError::runtime("mount table mutex poisoned"))?;
            root.unmount(&norm)?;
        }
        state.overlays.remove(&norm);
        state.mounts.remove(&norm);
        Ok(norm)
    }

    /// List all tracked non-root mounts sorted by `guestPath`.
    pub fn list(&self) -> Vec<MountInfo> {
        self.state
            .read()
            .map(|g| g.mounts.values().cloned().collect())
            .unwrap_or_default()
    }

    fn resolve_cow_overlay(&self, guest_path: &str, op: &str) -> CoreResult<Arc<VfsRwLock<OverlayVfs>>> {
        let trimmed = guest_path.trim();
        if trimmed.is_empty() {
            return Err(CoreError::invalid_arg(format!(
                "{op} requires an explicit non-empty guestPath"
            )));
        }
        let norm = normalize_path(trimmed)?;
        let state = self
            .state
            .read()
            .map_err(|_| CoreError::runtime("mount registry lock poisoned"))?;
        if let Some(rec) = state.overlays.get(&norm) {
            return match &rec.backing {
                HostMountBacking::Cow(overlay) => Ok(Arc::clone(overlay)),
                HostMountBacking::Ro(_) => Err(CoreError::not_supported(format!(
                    "{op} is not supported on read-only host mount '{norm}'"
                ))),
            };
        }
        if state.mounts.contains_key(&norm) {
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
