use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use nanocell_engine::{
    DevicePolicyChecker, SharedVfs, build_device_policy_checker, new_shared_vfs,
};
use nanocell_vfs::{
    CommitResult, DiffEntry, FsAccessLevel, FsAuditEvent, FsPolicyRule, GcResult, HostRoVfs,
    MemoryVfs, MkdirOptions, MountVfs, OverlayVfs, OverlayVfsOptions, PolicyVfs, PolicyVfsOptions,
    RmOptions, SharedRwVfsHandle, SnapshotInfo, SqliteVfs, SqliteVfsOptions, Vfs, VfsChange,
    VfsDirent, VfsError, VfsQuota, VfsRwLock, VfsStat, WriteFileOptions,
};

use crate::engine::NativeEngine;
use crate::in_process::{JsPtcToolSpec, js_specs_to_core};
use crate::ptc::NativePtcRegistry;

#[napi(object)]
#[derive(Clone, Default)]
pub struct JsVirtualBinOptions {
    pub host_commands: Option<Vec<String>>,
    pub user_registered_tools: Option<Vec<String>>,
    pub register_shell_interpreters: Option<bool>,
    pub os_available: Option<bool>,
    pub os_distro: Option<String>,
}

/// Encode a `VfsError` into a N-API error whose message preserves `code`, `syscall`, and `path`
/// so the TS wrapper can reconstruct a typed `VfsError` instance with zero fidelity loss.
pub fn vfs_err_to_napi(err: VfsError) -> Error {
    let code = err.code.as_str();
    let syscall = err.syscall.as_deref().unwrap_or("");
    let path = err.path.as_deref().unwrap_or("");
    Error::new(
        Status::GenericFailure,
        format!("[VFS_ERR:{code}:{syscall}:{path}] {}", err.message),
    )
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct JsVfsQuota {
    pub max_file_size: Option<i64>,
    pub max_total_size: Option<i64>,
    pub max_nodes: Option<u32>,
}

impl From<JsVfsQuota> for VfsQuota {
    fn from(q: JsVfsQuota) -> Self {
        Self {
            max_file_size: q.max_file_size.filter(|&v| v >= 0).map(|v| v as u64),
            max_total_size: q.max_total_size.filter(|&v| v >= 0).map(|v| v as u64),
            max_nodes: q.max_nodes.map(|v| v as usize),
        }
    }
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct JsWriteFileOptions {
    pub mode: Option<u32>,
    pub recursive: Option<bool>,
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct JsMkdirOptions {
    pub recursive: Option<bool>,
    pub mode: Option<u32>,
}

#[napi(object)]
#[derive(Clone, Default)]
pub struct JsRmOptions {
    pub recursive: Option<bool>,
    pub force: Option<bool>,
}

#[napi(object)]
#[derive(Clone)]
pub struct JsVfsStat {
    pub ino: i64,
    #[napi(js_name = "type")]
    pub file_type: String,
    pub mode: u32,
    pub size: i64,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub atime_ms: i64,
    pub mtime_ms: i64,
    pub ctime_ms: i64,
    pub rev: i64,
}

impl From<VfsStat> for JsVfsStat {
    fn from(s: VfsStat) -> Self {
        Self {
            ino: s.ino,
            file_type: s.file_type.as_str().to_string(),
            mode: s.mode,
            size: s.size as i64,
            uid: s.uid,
            gid: s.gid,
            nlink: s.nlink,
            atime_ms: s.atime_ms,
            mtime_ms: s.mtime_ms,
            ctime_ms: s.ctime_ms,
            rev: s.rev,
        }
    }
}

#[napi(object)]
#[derive(Clone)]
pub struct JsVfsDirent {
    pub name: String,
    #[napi(js_name = "type")]
    pub file_type: String,
    pub ino: i64,
}

impl From<VfsDirent> for JsVfsDirent {
    fn from(d: VfsDirent) -> Self {
        Self {
            name: d.name,
            file_type: d.file_type.as_str().to_string(),
            ino: d.ino,
        }
    }
}

#[napi(object)]
#[derive(Clone)]
pub struct JsVfsChange {
    pub rev: i64,
    pub path: String,
    pub op: String,
    #[napi(js_name = "type")]
    pub file_type: String,
    pub mtime_ms: i64,
}

impl From<VfsChange> for JsVfsChange {
    fn from(c: VfsChange) -> Self {
        Self {
            rev: c.rev,
            path: c.path,
            op: c.op.as_str().to_string(),
            file_type: c.file_type.as_str().to_string(),
            mtime_ms: c.mtime_ms,
        }
    }
}

#[napi(object)]
#[derive(Clone)]
pub struct JsSnapshotInfo {
    pub id: String,
    pub name: Option<String>,
    pub rev: i64,
    pub created_at: i64,
    pub node_count: u32,
}

impl From<SnapshotInfo> for JsSnapshotInfo {
    fn from(s: SnapshotInfo) -> Self {
        Self {
            id: s.id,
            name: s.name,
            rev: s.rev,
            created_at: s.created_at,
            node_count: s.node_count as u32,
        }
    }
}

#[napi(object)]
#[derive(Clone)]
pub struct JsMountInfo {
    pub guest_path: String,
    pub host_dir: String,
    pub mode: String,
}

#[napi(object)]
#[derive(Clone)]
pub struct JsDiffEntry {
    pub path: String,
    pub kind: String,
    #[napi(js_name = "type")]
    pub file_type: String,
    pub old_size: Option<i64>,
    pub new_size: Option<i64>,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
}

impl From<DiffEntry> for JsDiffEntry {
    fn from(d: DiffEntry) -> Self {
        Self {
            path: d.path,
            kind: d.kind.as_str().to_string(),
            file_type: d.file_type.as_str().to_string(),
            old_size: d.old_size.map(|v| v as i64),
            new_size: d.new_size.map(|v| v as i64),
            old_hash: d.old_hash.flatten(),
            new_hash: d.new_hash.flatten(),
        }
    }
}

#[napi(object)]
#[derive(Clone)]
pub struct JsGcResult {
    pub removed_blobs: u32,
    pub freed_bytes: i64,
}

impl From<GcResult> for JsGcResult {
    fn from(g: GcResult) -> Self {
        Self {
            removed_blobs: g.removed_blobs as u32,
            freed_bytes: g.freed_bytes as i64,
        }
    }
}

#[napi(object)]
#[derive(Clone)]
pub struct JsCommitResult {
    pub added: u32,
    pub modified: u32,
    pub deleted: u32,
}

impl From<CommitResult> for JsCommitResult {
    fn from(c: CommitResult) -> Self {
        Self {
            added: c.added as u32,
            modified: c.modified as u32,
            deleted: c.deleted as u32,
        }
    }
}

#[napi(object)]
#[derive(Clone)]
pub struct JsFsPolicyRule {
    pub prefix: String,
    pub access: String,
}

#[napi(object)]
#[derive(Clone)]
pub struct JsPolicyAuditEvent {
    pub ts: i64,
    pub kind: String,
    pub path: String,
    pub op: String,
    pub reason: String,
}

impl From<FsAuditEvent> for JsPolicyAuditEvent {
    fn from(e: FsAuditEvent) -> Self {
        Self {
            ts: e.ts,
            kind: e.kind,
            path: e.path,
            op: e.op,
            reason: e.reason,
        }
    }
}

fn parse_access_level(s: &str) -> Result<FsAccessLevel> {
    match s {
        "rw" => Ok(FsAccessLevel::Rw),
        "ro" => Ok(FsAccessLevel::Ro),
        "list" => Ok(FsAccessLevel::List),
        "deny" => Ok(FsAccessLevel::Deny),
        other => Err(Error::new(
            Status::InvalidArg,
            format!("invalid FsAccessLevel: '{other}' (expected 'rw' | 'ro' | 'list' | 'deny')"),
        )),
    }
}

fn parse_optional_sqlite_path(filename: Option<&str>) -> Option<PathBuf> {
    filename
        .filter(|s| !s.is_empty() && *s != ":memory:")
        .map(PathBuf::from)
}

fn validate_mount_path(guest_path: &str, kind: &str) -> Result<String> {
    let norm = nanocell_vfs::normalize_path(guest_path).map_err(vfs_err_to_napi)?;
    if norm == "/" || norm == "/dev" || norm.starts_with("/dev/") {
        return Err(Error::new(
            Status::InvalidArg,
            format!("cannot mount {kind} at reserved path '{norm}'"),
        ));
    }
    Ok(norm)
}

#[derive(Clone)]
enum HostMountBacking {
    Cow(Arc<VfsRwLock<OverlayVfs>>),
    Ro(Arc<VfsRwLock<HostRoVfs>>),
}

impl HostMountBacking {
    fn to_mounted_vfs(&self) -> Box<dyn Vfs> {
        match self {
            Self::Cow(overlay) => Box::new(SharedRwVfsHandle(Arc::clone(overlay))),
            Self::Ro(ro) => Box::new(SharedRwVfsHandle(Arc::clone(ro))),
        }
    }
}

#[derive(Clone)]
struct OverlayMountRecord {
    host_dir: String,
    mode: String,
    backing: HostMountBacking,
}

/// Rust-resident VFS handle shared zero-copy between the Core Sandbox (`SharedVfs`) and Node.js/TS.
#[napi]
pub struct NativeVfs {
    pub(crate) inner: SharedVfs,
    mount_root: Arc<VfsRwLock<MountVfs>>,
    overlays: Arc<Mutex<HashMap<String, OverlayMountRecord>>>,
    primary_mount: Arc<Mutex<Option<String>>>,
    has_device_policy: AtomicBool,
    device_policy: RwLock<Option<DevicePolicyChecker>>,
    is_policy_view: bool,
}

impl NativeVfs {
    pub(crate) fn shared(&self) -> SharedVfs {
        Arc::clone(&self.inner)
    }

    /// Lock-free on the common path (`has_device_policy == false`); uses a shared read lock
    /// when a policy view is active so concurrent `execBash`/`execPy` calls never serialize.
    pub(crate) fn device_policy(&self) -> Option<DevicePolicyChecker> {
        if !self.has_device_policy.load(Ordering::Acquire) {
            return None;
        }
        self.device_policy
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    fn lock_vfs(&self) -> Result<RwLockWriteGuard<'_, Box<dyn Vfs>>> {
        self.inner
            .lock()
            .map_err(|_| Error::new(Status::GenericFailure, "NativeVfs lock poisoned"))
    }

    fn read_vfs(&self) -> Result<RwLockReadGuard<'_, Box<dyn Vfs>>> {
        self.inner
            .read()
            .map_err(|_| Error::new(Status::GenericFailure, "NativeVfs lock poisoned"))
    }

    fn lock_mount_root(&self) -> Result<RwLockWriteGuard<'_, MountVfs>> {
        self.mount_root
            .lock()
            .map_err(|_| Error::new(Status::GenericFailure, "NativeVfs mount lock poisoned"))
    }

    fn lock_overlays(&self) -> Result<MutexGuard<'_, HashMap<String, OverlayMountRecord>>> {
        self.overlays
            .lock()
            .map_err(|_| Error::new(Status::GenericFailure, "NativeVfs overlay lock poisoned"))
    }

    fn lock_primary(&self) -> Result<MutexGuard<'_, Option<String>>> {
        self.primary_mount.lock().map_err(|_| {
            Error::new(
                Status::GenericFailure,
                "NativeVfs primary mount lock poisoned",
            )
        })
    }

    fn from_mount_root(
        mount_root: Arc<VfsRwLock<MountVfs>>,
        overlays: HashMap<String, OverlayMountRecord>,
        primary_mount: Option<String>,
    ) -> Self {
        Self {
            inner: new_shared_vfs(Box::new(SharedRwVfsHandle(Arc::clone(
                &mount_root,
            )))),
            mount_root,
            overlays: Arc::new(Mutex::new(overlays)),
            primary_mount: Arc::new(Mutex::new(primary_mount)),
            has_device_policy: AtomicBool::new(false),
            device_policy: RwLock::new(None),
            is_policy_view: false,
        }
    }

    fn mount_ephemeral_memory(
        &self,
        guest_path: String,
        quota: Option<JsVfsQuota>,
        tmpfs: bool,
    ) -> Result<()> {
        let kind = if tmpfs { "tmpfs" } else { "memory VFS" };
        let norm_guest = validate_mount_path(&guest_path, kind)?;

        let has_quota = quota.as_ref().is_some_and(|q| {
            q.max_file_size.is_some() || q.max_total_size.is_some() || q.max_nodes.is_some()
        });
        let mounted_vfs: Box<dyn Vfs> = if has_quota {
            let vfs = SqliteVfs::new(SqliteVfsOptions {
                filename: None,
                quota: quota.map(Into::into).unwrap_or_default(),
                ..Default::default()
            })
            .map_err(vfs_err_to_napi)?;
            Box::new(vfs)
        } else {
            Box::new(MemoryVfs::new())
        };

        let mut mount = self.lock_mount_root()?;
        if tmpfs {
            mount
                .mount_tmpfs(&norm_guest, mounted_vfs)
                .map_err(vfs_err_to_napi)?;
        } else {
            mount
                .mount(&norm_guest, mounted_vfs)
                .map_err(vfs_err_to_napi)?;
        }
        Ok(())
    }
}

#[napi]
impl NativeVfs {
    /// Create a SQLite-backed CAS VFS (`filename` = `undefined` or `':memory:'` for in-memory).
    #[napi(factory)]
    pub fn sqlite(filename: Option<String>, quota: Option<JsVfsQuota>) -> Result<Self> {
        let vfs = SqliteVfs::new(SqliteVfsOptions {
            filename: parse_optional_sqlite_path(filename.as_deref()),
            quota: quota.map(Into::into).unwrap_or_default(),
            ..Default::default()
        })
        .map_err(vfs_err_to_napi)?;
        let mount_root = Arc::new(VfsRwLock::new(MountVfs::new(Box::new(vfs))));
        Ok(Self::from_mount_root(mount_root, HashMap::new(), None))
    }

    /// Create a pure in-memory VFS.
    #[napi(factory)]
    pub fn memory() -> Result<Self> {
        let mount_root = Arc::new(VfsRwLock::new(MountVfs::new(Box::new(MemoryVfs::new()))));
        Ok(Self::from_mount_root(mount_root, HashMap::new(), None))
    }

    /// Create a Copy-on-Write `OverlayVfs` over `lower_dir`, optionally mounted at `mount_point`
    /// (e.g. `"/work"`) on top of an in-memory root `SqliteVfs`.
    #[napi(factory)]
    pub fn overlay(
        lower_dir: String,
        upper_filename: Option<String>,
        quota: Option<JsVfsQuota>,
        mount_point: Option<String>,
        validate_windows_filenames: Option<bool>,
    ) -> Result<Self> {
        let overlay = OverlayVfs::new(OverlayVfsOptions {
            lower_dir: PathBuf::from(&lower_dir),
            upper: None,
            upper_options: SqliteVfsOptions {
                filename: parse_optional_sqlite_path(upper_filename.as_deref()),
                quota: quota.map(Into::into).unwrap_or_default(),
                ..Default::default()
            },
            validate_windows_filenames: validate_windows_filenames.unwrap_or(cfg!(windows)),
        })
        .map_err(vfs_err_to_napi)?;
        let shared_overlay = Arc::new(VfsRwLock::new(overlay));

        let raw_mp = mount_point.unwrap_or_else(|| "/".to_string());
        let mp = nanocell_vfs::normalize_path(&raw_mp).map_err(vfs_err_to_napi)?;
        let mount_root = if mp == "/" {
            Arc::new(VfsRwLock::new(MountVfs::new(Box::new(SharedRwVfsHandle(
                Arc::clone(&shared_overlay),
            )))))
        } else {
            let root_mem = SqliteVfs::in_memory().map_err(vfs_err_to_napi)?;
            let mut mount = MountVfs::new(Box::new(root_mem));
            mount
                .mount(&mp, Box::new(SharedRwVfsHandle(Arc::clone(&shared_overlay))))
                .map_err(vfs_err_to_napi)?;
            Arc::new(VfsRwLock::new(mount))
        };

        let mut overlays = HashMap::new();
        overlays.insert(
            mp.clone(),
            OverlayMountRecord {
                host_dir: lower_dir,
                mode: "cow".to_string(),
                backing: HostMountBacking::Cow(shared_overlay),
            },
        );
        let initial_primary = if nanocell_vfs::is_host_namespace_path(&mp) {
            None
        } else {
            Some(mp)
        };

        Ok(Self::from_mount_root(mount_root, overlays, initial_primary))
    }

    /// Wrap an existing `NativeVfs` with a capability-enforcing `PolicyVfs` sharing the same
    /// underlying storage and live mount table (zero duplication).
    #[napi(factory)]
    pub fn with_policy(
        base: &NativeVfs,
        rules: Vec<JsFsPolicyRule>,
        default_access: Option<String>,
        #[napi(ts_arg_type = "((event: JsPolicyAuditEvent) => void) | undefined")]
        on_audit: Option<ThreadsafeFunction<JsPolicyAuditEvent, (), JsPolicyAuditEvent, Status, false, true>>,
    ) -> Result<Self> {
        let mut parsed_rules = Vec::with_capacity(rules.len());
        for r in rules {
            parsed_rules.push(FsPolicyRule {
                prefix: r.prefix,
                access: parse_access_level(&r.access)?,
            });
        }
        let default_level = match default_access.as_deref() {
            Some(s) => parse_access_level(s)?,
            None => FsAccessLevel::Rw,
        };

        // Automatically allow read-only access to all registered virtual layers
        // (e.g. `/usr/bin`, `/usr/lib/nanocell`, `<homeDir>/nanocell/tools`) unless the caller
        // explicitly configured a rule for that exact prefix.
        let virtual_dirs = base.lock_mount_root()?.virtual_mount_points();
        let existing_prefixes: std::collections::HashSet<String> = parsed_rules
            .iter()
            .filter_map(|r| nanocell_vfs::normalize_path(&r.prefix).ok())
            .collect();
        for vdir in virtual_dirs {
            if !existing_prefixes.contains(&vdir) {
                parsed_rules.push(FsPolicyRule {
                    prefix: vdir,
                    access: FsAccessLevel::Ro,
                });
            }
        }

        let audit_cb = on_audit.map(|tsfn| {
            let cb: nanocell_vfs::AuditCallback = Arc::new(move |ev: FsAuditEvent| {
                let _ = tsfn.call(ev.into(), ThreadsafeFunctionCallMode::NonBlocking);
            });
            cb
        });

        let dev_checker = build_device_policy_checker(parsed_rules.clone(), audit_cb.clone());

        let policy_vfs = PolicyVfs::new(
            SharedRwVfsHandle(Arc::clone(&base.inner)),
            PolicyVfsOptions {
                rules: parsed_rules,
                default_access: default_level,
                on_audit: audit_cb,
            },
        )
        .map_err(vfs_err_to_napi)?;

        Ok(Self {
            inner: new_shared_vfs(Box::new(policy_vfs)),
            mount_root: Arc::clone(&base.mount_root),
            overlays: Arc::clone(&base.overlays),
            primary_mount: Arc::clone(&base.primary_mount),
            has_device_policy: AtomicBool::new(true),
            device_policy: RwLock::new(Some(dev_checker)),
            is_policy_view: true,
        })
    }

    // ==================== Zero-Copy File I/O ====================

    /// Zero-copy read: transfers Rust `Vec<u8>` directly to V8 via `napi_create_external_buffer`.
    #[napi]
    pub fn read_file(&self, path: String) -> Result<Buffer> {
        let shared = {
            let g = self.read_vfs()?;
            g.read_file_shared(&path).map_err(vfs_err_to_napi)?
        };
        let bytes = match shared {
            Some(bytes) => bytes,
            None => self.lock_vfs()?.read_file(&path).map_err(vfs_err_to_napi)?,
        };
        Ok(Buffer::from(bytes))
    }

    /// Zero-copy UTF-8 text read under a shared VFS read lock: reuses the `Vec<u8>` buffer
    /// directly via `String::from_utf8` for valid UTF-8, falling back to lossy decoding only
    /// when invalid byte sequences are present.
    #[napi]
    pub fn read_text_file(&self, path: String) -> Result<String> {
        let shared = {
            let g = self.read_vfs()?;
            g.read_file_shared(&path).map_err(vfs_err_to_napi)?
        };
        let bytes = match shared {
            Some(bytes) => bytes,
            None => self.lock_vfs()?.read_file(&path).map_err(vfs_err_to_napi)?,
        };
        match String::from_utf8(bytes) {
            Ok(s) => Ok(s),
            Err(e) => Ok(String::from_utf8_lossy(e.as_bytes()).into_owned()),
        }
    }

    /// Zero-copy write: borrows V8 `Buffer`/`Uint8Array` backing memory directly as `&[u8]`.
    #[napi]
    pub fn write_file(
        &self,
        path: String,
        data: Either<BufferSlice, String>,
        opts: Option<JsWriteFileOptions>,
    ) -> Result<()> {
        let wopts = WriteFileOptions {
            mode: opts.as_ref().and_then(|o| o.mode),
            recursive: opts.as_ref().and_then(|o| o.recursive).unwrap_or(false),
        };
        let slice: &[u8] = match &data {
            Either::A(buf) => buf.as_ref(),
            Either::B(s) => s.as_bytes(),
        };
        self.lock_vfs()?
            .write_file(&path, slice, wopts)
            .map_err(vfs_err_to_napi)
    }

    /// Zero-copy append: borrows V8 `Buffer`/`Uint8Array` directly as `&[u8]`.
    #[napi]
    pub fn append_file(&self, path: String, data: Either<BufferSlice, String>) -> Result<()> {
        let slice: &[u8] = match &data {
            Either::A(buf) => buf.as_ref(),
            Either::B(s) => s.as_bytes(),
        };
        self.lock_vfs()?
            .append_file(&path, slice)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn truncate(&self, path: String, length: Option<i64>) -> Result<()> {
        let len = length.unwrap_or(0).max(0) as u64;
        self.lock_vfs()?
            .truncate(&path, len)
            .map_err(vfs_err_to_napi)
    }

    /// Zero-copy range read returning external `Buffer` under a shared VFS read lock.
    #[napi]
    pub fn read_at(&self, path: String, offset: i64, length: u32) -> Result<Buffer> {
        const SMALL_DIRECT_READ_BYTES: usize = 8 * 1024;
        let off = offset.max(0) as u64;
        let len = length as usize;
        let shared = {
            let g = self.read_vfs()?;
            if len <= SMALL_DIRECT_READ_BYTES {
                let mut buf = vec![0u8; len];
                match g
                    .read_at_into_shared(&path, off, &mut buf)
                    .map_err(vfs_err_to_napi)?
                {
                    Some(n) => {
                        buf.truncate(n);
                        Some(buf)
                    }
                    None => None,
                }
            } else {
                // Cap pre-allocation to remaining file bytes so large `length` requests
                // against small files never over-allocate V8 external buffer memory.
                match g.stat_shared(&path).map_err(vfs_err_to_napi)? {
                    Some(st) if st.file_type == nanocell_vfs::FileType::File => {
                        let cap = st.size.saturating_sub(off).min(len as u64) as usize;
                        let mut buf = vec![0u8; cap];
                        match g
                            .read_at_into_shared(&path, off, &mut buf)
                            .map_err(vfs_err_to_napi)?
                        {
                            Some(n) => {
                                buf.truncate(n);
                                Some(buf)
                            }
                            None => None,
                        }
                    }
                    _ => None,
                }
            }
        };
        let bytes = match shared {
            Some(bytes) => bytes,
            None => self
                .lock_vfs()?
                .read_at(&path, off, len)
                .map_err(vfs_err_to_napi)?,
        };
        Ok(Buffer::from(bytes))
    }

    /// Zero-allocation direct read from SQLite page cache straight into caller's JS `Uint8Array`.
    #[napi]
    pub fn read_at_into(
        &self,
        path: String,
        offset: i64,
        mut dst: Uint8ArraySlice,
    ) -> Result<u32> {
        // SAFETY: `dst` is a valid JS TypedArray slice borrowed synchronously on the main JS
        // thread for the duration of this call; no JS re-entry occurs while writing into it.
        let slice: &mut [u8] = unsafe { dst.as_mut() };
        let off = offset.max(0) as u64;
        let shared = {
            let g = self.read_vfs()?;
            g.read_at_into_shared(&path, off, slice)
                .map_err(vfs_err_to_napi)?
        };
        let n = match shared {
            Some(n) => n,
            None => self
                .lock_vfs()?
                .read_at_into(&path, off, slice)
                .map_err(vfs_err_to_napi)?,
        };
        Ok(n as u32)
    }

    /// Zero-copy range write borrowing JS `Uint8Array` / `Buffer`.
    #[napi]
    pub fn write_at(&self, path: String, offset: i64, data: BufferSlice) -> Result<u32> {
        let n = self
            .lock_vfs()?
            .write_at(&path, offset.max(0) as u64, data.as_ref())
            .map_err(vfs_err_to_napi)?;
        Ok(n as u32)
    }

    // ==================== Directory & Node Operations ====================

    #[napi]
    pub fn mkdir(&self, path: String, opts: Option<JsMkdirOptions>) -> Result<()> {
        let mopts = MkdirOptions {
            recursive: opts.as_ref().and_then(|o| o.recursive).unwrap_or(false),
            mode: opts.as_ref().and_then(|o| o.mode),
        };
        self.lock_vfs()?
            .mkdir(&path, mopts)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn readdir(&self, path: String) -> Result<Vec<JsVfsDirent>> {
        let shared = {
            let g = self.read_vfs()?;
            g.readdir_shared(&path).map_err(vfs_err_to_napi)?
        };
        let list = match shared {
            Some(list) => list,
            None => self.lock_vfs()?.readdir(&path).map_err(vfs_err_to_napi)?,
        };
        Ok(list.into_iter().map(Into::into).collect())
    }

    #[napi]
    pub fn rmdir(&self, path: String, recursive: Option<bool>) -> Result<()> {
        self.lock_vfs()?
            .rmdir(&path, recursive.unwrap_or(false))
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn stat(&self, path: String) -> Result<JsVfsStat> {
        let shared = {
            let g = self.read_vfs()?;
            g.stat_shared(&path).map_err(vfs_err_to_napi)?
        };
        let st = match shared {
            Some(st) => st,
            None => self.lock_vfs()?.stat(&path).map_err(vfs_err_to_napi)?,
        };
        Ok(st.into())
    }

    #[napi]
    pub fn lstat(&self, path: String) -> Result<JsVfsStat> {
        let shared = {
            let g = self.read_vfs()?;
            g.lstat_shared(&path).map_err(vfs_err_to_napi)?
        };
        let st = match shared {
            Some(st) => st,
            None => self.lock_vfs()?.lstat(&path).map_err(vfs_err_to_napi)?,
        };
        Ok(st.into())
    }

    #[napi]
    pub fn exists(&self, path: String) -> bool {
        if let Some(exists) = self.inner.read().ok().and_then(|g| g.exists_shared(&path)) {
            return exists;
        }
        self.inner.lock().map(|mut g| g.exists(&path)).unwrap_or(false)
    }

    #[napi]
    pub fn unlink(&self, path: String) -> Result<()> {
        self.lock_vfs()?.unlink(&path).map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn rm(&self, path: String, opts: Option<JsRmOptions>) -> Result<()> {
        let ropts = RmOptions {
            recursive: opts.as_ref().and_then(|o| o.recursive).unwrap_or(false),
            force: opts.as_ref().and_then(|o| o.force).unwrap_or(false),
        };
        self.lock_vfs()?.rm(&path, ropts).map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn rename(&self, old_path: String, new_path: String) -> Result<()> {
        self.lock_vfs()?
            .rename(&old_path, &new_path)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn copy_file(&self, src: String, dst: String) -> Result<()> {
        self.lock_vfs()?
            .copy_file(&src, &dst)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn chmod(&self, path: String, mode: u32) -> Result<()> {
        self.lock_vfs()?
            .chmod(&path, mode)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn utimes(&self, path: String, atime_ms: i64, mtime_ms: i64) -> Result<()> {
        self.lock_vfs()?
            .utimes(&path, atime_ms, mtime_ms)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn symlink(&self, target: String, link_path: String) -> Result<()> {
        self.lock_vfs()?
            .symlink(&target, &link_path)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn readlink(&self, path: String) -> Result<String> {
        let shared = {
            let g = self.read_vfs()?;
            g.readlink_shared(&path).map_err(vfs_err_to_napi)?
        };
        match shared {
            Some(target) => Ok(target),
            None => self.lock_vfs()?.readlink(&path).map_err(vfs_err_to_napi),
        }
    }

    #[napi]
    pub fn realpath(&self, path: String) -> Result<String> {
        self.lock_vfs()?.realpath(&path).map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn link(&self, existing_path: String, new_path: String) -> Result<()> {
        self.lock_vfs()?
            .link(&existing_path, &new_path)
            .map_err(vfs_err_to_napi)
    }

    // ==================== Transactions, Snapshots, Diff & GC ====================

    #[napi]
    pub fn begin_tx(&self) -> Result<()> {
        self.lock_vfs()?.begin_tx().map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn commit_tx(&self) -> Result<()> {
        self.lock_vfs()?.commit_tx().map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn rollback_tx(&self) -> Result<()> {
        self.lock_vfs()?.rollback_tx().map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn snapshot(&self, name: Option<String>) -> Result<JsSnapshotInfo> {
        self.lock_vfs()?
            .snapshot(name.as_deref())
            .map(Into::into)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn list_snapshots(&self) -> Result<Vec<JsSnapshotInfo>> {
        let list = self.lock_vfs()?.list_snapshots().map_err(vfs_err_to_napi)?;
        Ok(list.into_iter().map(Into::into).collect())
    }

    #[napi]
    pub fn rollback(&self, snapshot_id: String) -> Result<()> {
        self.lock_vfs()?
            .rollback(&snapshot_id)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn diff(
        &self,
        from_snapshot_id: String,
        to_snapshot_id: Option<String>,
    ) -> Result<Vec<JsDiffEntry>> {
        let list = self
            .lock_vfs()?
            .diff(&from_snapshot_id, to_snapshot_id.as_deref())
            .map_err(vfs_err_to_napi)?;
        Ok(list.into_iter().map(Into::into).collect())
    }

    #[napi]
    pub fn delete_snapshot(&self, snapshot_id: String) -> Result<()> {
        self.lock_vfs()?
            .delete_snapshot(&snapshot_id)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn get_rev(&self) -> Result<i64> {
        self.lock_vfs()?.get_rev().map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn get_changes_since(&self, rev: i64) -> Result<Vec<JsVfsChange>> {
        let list = self
            .lock_vfs()?
            .get_changes_since(rev)
            .map_err(vfs_err_to_napi)?;
        Ok(list.into_iter().map(Into::into).collect())
    }

    #[napi]
    pub fn gc(&self) -> Result<JsGcResult> {
        self.lock_vfs()?
            .gc()
            .map(Into::into)
            .map_err(vfs_err_to_napi)
    }

    // ==================== Inode Operations ====================

    #[napi]
    pub fn open_inode(&self, path: String, follow_last: Option<bool>) -> Result<i64> {
        self.lock_vfs()?
            .open_inode(&path, follow_last.unwrap_or(true))
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn close_inode(&self, ino: i64) {
        if let Ok(mut g) = self.inner.lock() {
            g.close_inode(ino);
        }
    }

    #[napi]
    pub fn stat_inode(&self, ino: i64) -> Result<JsVfsStat> {
        let shared = {
            let g = self.read_vfs()?;
            g.stat_inode_shared(ino).map_err(vfs_err_to_napi)?
        };
        let st = match shared {
            Some(st) => st,
            None => self.lock_vfs()?.stat_inode(ino).map_err(vfs_err_to_napi)?,
        };
        Ok(st.into())
    }

    #[napi]
    pub fn read_inode_at(&self, ino: i64, offset: i64, length: u32) -> Result<Buffer> {
        const SMALL_DIRECT_READ_BYTES: usize = 8 * 1024;
        let off = offset.max(0) as u64;
        let len = length as usize;
        let shared = {
            let g = self.read_vfs()?;
            if len <= SMALL_DIRECT_READ_BYTES {
                let mut buf = vec![0u8; len];
                match g
                    .read_inode_at_into_shared(ino, off, &mut buf)
                    .map_err(vfs_err_to_napi)?
                {
                    Some(n) => {
                        buf.truncate(n);
                        Some(buf)
                    }
                    None => None,
                }
            } else {
                match g.stat_inode_shared(ino).map_err(vfs_err_to_napi)? {
                    Some(st) if st.file_type == nanocell_vfs::FileType::File => {
                        let cap = st.size.saturating_sub(off).min(len as u64) as usize;
                        let mut buf = vec![0u8; cap];
                        match g
                            .read_inode_at_into_shared(ino, off, &mut buf)
                            .map_err(vfs_err_to_napi)?
                        {
                            Some(n) => {
                                buf.truncate(n);
                                Some(buf)
                            }
                            None => None,
                        }
                    }
                    _ => None,
                }
            }
        };
        let bytes = match shared {
            Some(bytes) => bytes,
            None => self
                .lock_vfs()?
                .read_inode_at(ino, off, len)
                .map_err(vfs_err_to_napi)?,
        };
        Ok(Buffer::from(bytes))
    }

    #[napi]
    pub fn write_inode_at(&self, ino: i64, offset: i64, data: BufferSlice) -> Result<u32> {
        let n = self
            .lock_vfs()?
            .write_inode_at(ino, offset.max(0) as u64, data.as_ref())
            .map_err(vfs_err_to_napi)?;
        Ok(n as u32)
    }

    #[napi]
    pub fn append_inode(&self, ino: i64, data: BufferSlice) -> Result<u32> {
        let n = self
            .lock_vfs()?
            .append_inode(ino, data.as_ref())
            .map_err(vfs_err_to_napi)?;
        Ok(n as u32)
    }

    #[napi]
    pub fn truncate_inode(&self, ino: i64, length: Option<i64>) -> Result<()> {
        self.lock_vfs()?
            .truncate_inode(ino, length.unwrap_or(0).max(0) as u64)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn readdir_inode(&self, ino: i64) -> Result<Vec<JsVfsDirent>> {
        let list = self.lock_vfs()?.readdir_inode(ino).map_err(vfs_err_to_napi)?;
        Ok(list.into_iter().map(Into::into).collect())
    }

    // ==================== Dynamic Host Mounts & Overlay CoW Operations ====================

    /// Dynamically mount a host directory at `guest_path` with `mode` (`"cow"` or `"ro"`).
    /// Immediately visible across Core Sandbox and OS Sandbox runtimes without restarting.
    #[napi]
    pub fn mount_host_dir(
        &self,
        guest_path: String,
        host_dir: String,
        mode: Option<String>,
        upper_filename: Option<String>,
        quota: Option<JsVfsQuota>,
        validate_windows_filenames: Option<bool>,
    ) -> Result<()> {
        let norm_guest = validate_mount_path(&guest_path, "host directory")?;

        let effective_mode = match mode.as_deref().unwrap_or("cow") {
            "cow" => "cow",
            "ro" => "ro",
            other => {
                return Err(Error::new(
                    Status::InvalidArg,
                    format!("invalid mount mode '{other}' (expected 'cow' or 'ro')"),
                ));
            }
        };

        let backing = if effective_mode == "ro" {
            let ro = HostRoVfs::new(&host_dir).map_err(vfs_err_to_napi)?;
            HostMountBacking::Ro(Arc::new(VfsRwLock::new(ro)))
        } else {
            let overlay = OverlayVfs::new(OverlayVfsOptions {
                lower_dir: PathBuf::from(&host_dir),
                upper: None,
                upper_options: SqliteVfsOptions {
                    filename: parse_optional_sqlite_path(upper_filename.as_deref()),
                    quota: quota.map(Into::into).unwrap_or_default(),
                    ..Default::default()
                },
                validate_windows_filenames: validate_windows_filenames.unwrap_or(cfg!(windows)),
            })
            .map_err(vfs_err_to_napi)?;
            HostMountBacking::Cow(Arc::new(VfsRwLock::new(overlay)))
        };
        let mounted_vfs = backing.to_mounted_vfs();

        self.lock_mount_root()?
            .mount(&norm_guest, mounted_vfs)
            .map_err(vfs_err_to_napi)?;

        {
            let mut ovs = self.lock_overlays()?;
            ovs.insert(
                norm_guest.clone(),
                OverlayMountRecord {
                    host_dir,
                    mode: effective_mode.to_string(),
                    backing,
                },
            );
        }
        {
            let mut pm = self.lock_primary()?;
            if pm.is_none()
                && effective_mode == "cow"
                && !nanocell_vfs::is_host_namespace_path(&norm_guest)
            {
                *pm = Some(norm_guest);
            }
        }
        Ok(())
    }

    /// Dynamically mount an in-memory ephemeral VFS (e.g. for `/tmp`) at `guest_path`.
    /// When `quota` is provided, uses an in-memory `SqliteVfs` that enforces the quota;
    /// otherwise uses a pure-Rust `MemoryVfs`. Immediately visible across all runtimes.
    #[napi]
    pub fn mount_memory(&self, guest_path: String, quota: Option<JsVfsQuota>) -> Result<()> {
        self.mount_ephemeral_memory(guest_path, quota, false)
    }

    /// Mount an ephemeral in-memory `tmpfs` (default `/tmp`) backed by `MemoryVfs` (or
    /// quota-enforced in-memory `SqliteVfs`). Excluded from `diff()` and SQLite persistence,
    /// participates in `snapshot`/`rollback`, and reclaimed automatically on close/unmount.
    #[napi]
    pub fn mount_tmpfs(&self, guest_path: String, quota: Option<JsVfsQuota>) -> Result<()> {
        self.mount_ephemeral_memory(guest_path, quota, true)
    }

    /// Mount (or atomically replace) a read-only in-memory virtual directory (e.g. `/usr/bin`)
    /// populated with text files. Excluded from snapshots, diffs, revisions, and GC so it never
    /// perturbs workspace or sandbox state.
    #[napi]
    pub fn mount_virtual_files(
        &self,
        guest_path: String,
        files: HashMap<String, String>,
        mode: Option<u32>,
    ) -> Result<()> {
        self.lock_mount_root()?
            .mount_virtual_files(&guest_path, files, mode.unwrap_or(0o755))
            .map_err(vfs_err_to_napi)
    }

    /// Mount the built-in read-only virtual `/usr/lib/nanocell` stdlib directly inside Rust
    /// (zero JS string marshaling across N-API).
    #[napi]
    pub fn mount_builtin_stdlib(&self) -> Result<()> {
        let mut mount = self.lock_mount_root()?;
        nanocell_core::mount_builtin_stdlib(&mut mount).map_err(vfs_err_to_napi)
    }

    /// Generate and mount (or atomically refresh) the read-only virtual `<homeDir>/nanocell/tools`
    /// directory (`index.d.ts`, `__init__.pyi`, `<namespace>.d.ts`, `<namespace>.pyi`) directly
    /// inside Rust without copying file contents back and forth across N-API.
    #[napi]
    pub fn sync_ptc_tools(
        &self,
        ptc_tools_dir: String,
        specs: Vec<JsPtcToolSpec>,
    ) -> Result<()> {
        let core_specs = js_specs_to_core(specs)?;
        let files = nanocell_core::generate_ptc_tool_files(&core_specs);
        self.lock_mount_root()?
            .mount_virtual_files(&ptc_tools_dir, files, 0o644)
            .map_err(vfs_err_to_napi)
    }

    /// Generate and mount (or atomically refresh) the read-only virtual `<homeDir>/nanocell/tools`
    /// directory directly from a `NativePtcRegistry` inside Rust (zero N-API spec marshaling).
    #[napi]
    pub fn sync_ptc_registry(
        &self,
        ptc_tools_dir: String,
        registry: &NativePtcRegistry,
    ) -> Result<()> {
        let files = registry
            .inner()
            .with_specs(nanocell_core::generate_ptc_tool_files);
        self.lock_mount_root()?
            .mount_virtual_files(&ptc_tools_dir, files, 0o644)
            .map_err(vfs_err_to_napi)
    }

    /// Build and mount (or atomically refresh) the read-only virtual `/usr/bin` CLI catalog
    /// directly in Rust using `engine.registry().list_commands()`, returning the sorted command list.
    #[napi]
    pub fn sync_virtual_bin_from_engine(
        &self,
        engine: Option<&NativeEngine>,
        opts: Option<JsVirtualBinOptions>,
    ) -> Result<Vec<String>> {
        let o = opts.unwrap_or_default();
        let (engine_commands, enable_python, enable_js) = match engine {
            Some(eng) => (
                eng.inner().registry().list_commands(),
                eng.executor().enable_python(),
                eng.executor().enable_js(),
            ),
            None => (nanocell_engine::default_toolbox_commands(), true, true),
        };
        let cfg = nanocell_core::VirtualBinConfig {
            engine_commands,
            host_commands: o.host_commands.unwrap_or_default(),
            user_registered_tools: o.user_registered_tools.unwrap_or_default(),
            register_shell_interpreters: o.register_shell_interpreters.unwrap_or(true),
            enable_python,
            enable_js,
            os_available: o.os_available.unwrap_or(false),
            os_distro: o.os_distro,
        };
        let mut mount = self.lock_mount_root()?;
        nanocell_core::mount_virtual_bin(&mut mount, &cfg).map_err(vfs_err_to_napi)
    }

    /// Mount an external host directory as a read-only virtual overlay (e.g. `/usr/lib/nanocell/ext/js`
    /// or `/usr/lib/nanocell/ext/py`), excluded from workspace snapshots, diffs, and SQLite persistence.
    #[napi]
    pub fn mount_virtual_host_dir(&self, guest_path: String, host_dir: String) -> Result<()> {
        let mut mount = self.lock_mount_root()?;
        nanocell_core::mount_external_stdlib_dir(&mut mount, &guest_path, std::path::Path::new(&host_dir))
            .map_err(vfs_err_to_napi)
    }

    /// Mount an alias path pointing to the exact same underlying overlay instance as an existing
    /// host mount (zero duplication). Useful when host `/` is mounted at `/host` and `/host/<cwd>`
    /// must share the exact same live CoW upper as `/home/agent/workspace`.
    #[napi]
    pub fn mount_alias(&self, alias_guest_path: String, existing_guest_path: String) -> Result<()> {
        let norm_alias = validate_mount_path(&alias_guest_path, "alias")?;
        let norm_existing =
            nanocell_vfs::normalize_path(&existing_guest_path).map_err(vfs_err_to_napi)?;

        let rec = {
            let ovs = self.lock_overlays()?;
            ovs.get(&norm_existing).cloned().ok_or_else(|| {
                Error::new(
                    Status::GenericFailure,
                    format!("no host mount found at '{norm_existing}'"),
                )
            })?
        };

        let mounted_vfs = rec.backing.to_mounted_vfs();

        self.lock_mount_root()?
            .mount(&norm_alias, mounted_vfs)
            .map_err(vfs_err_to_napi)?;
        Ok(())
    }

    /// Dynamically unmount a previously mounted guest path.
    #[napi]
    pub fn unmount(&self, guest_path: String) -> Result<()> {
        let norm_guest = nanocell_vfs::normalize_path(&guest_path).map_err(vfs_err_to_napi)?;
        self.lock_mount_root()?
            .unmount(&norm_guest)
            .map_err(vfs_err_to_napi)?;
        let fallback = {
            let mut ovs = self.lock_overlays()?;
            ovs.remove(&norm_guest);
            ovs.iter()
                .find(|(k, r)| r.mode == "cow" && !nanocell_vfs::is_host_namespace_path(k))
                .map(|(k, _)| k.clone())
        };
        let mut pm = self.lock_primary()?;
        if pm.as_deref() == Some(norm_guest.as_str()) {
            *pm = fallback;
        }
        Ok(())
    }

    /// List all currently mounted host directories.
    #[napi]
    pub fn list_mounts(&self) -> Vec<JsMountInfo> {
        let Ok(ovs) = self.overlays.lock() else {
            return Vec::new();
        };
        let mut out: Vec<JsMountInfo> = ovs
            .iter()
            .map(|(guest_path, rec)| JsMountInfo {
                guest_path: guest_path.clone(),
                host_dir: rec.host_dir.clone(),
                mode: rec.mode.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.guest_path.cmp(&b.guest_path));
        out
    }

    fn resolve_overlay_for(
        &self,
        guest_path: Option<String>,
        require_cow: bool,
    ) -> Result<HostMountBacking> {
        let ovs = self.lock_overlays()?;
        let target_key = match guest_path {
            Some(gp) => nanocell_vfs::normalize_path(&gp).map_err(vfs_err_to_napi)?,
            None => self.lock_primary()?.clone().ok_or_else(|| {
                Error::new(
                    Status::GenericFailure,
                    "no CoW host mount active (initialize with hostDir/mounts or call mountHostDir)",
                )
            })?,
        };
        let rec = ovs.get(&target_key).ok_or_else(|| {
            Error::new(
                Status::GenericFailure,
                format!("no host overlay mounted at '{target_key}'"),
            )
        })?;
        if require_cow && rec.mode != "cow" {
            return Err(Error::new(
                Status::InvalidArg,
                format!(
                    "host mount at '{target_key}' is read-only ('{}'); operation requires a 'cow' mount",
                    rec.mode
                ),
            ));
        }
        Ok(rec.backing.clone())
    }

    #[napi]
    pub fn has_overlay(&self) -> bool {
        self.overlays
            .lock()
            .map(|ovs| {
                ovs.iter()
                    .any(|(k, r)| r.mode == "cow" && !nanocell_vfs::is_host_namespace_path(k))
            })
            .unwrap_or(false)
    }

    #[napi]
    pub fn diff_from_host(&self, guest_path: Option<String>) -> Result<Vec<JsDiffEntry>> {
        match self.resolve_overlay_for(guest_path, false)? {
            HostMountBacking::Ro(_) => Ok(Vec::new()),
            HostMountBacking::Cow(ov) => {
                let list = ov
                    .lock()
                    .map_err(|_| {
                        Error::new(Status::GenericFailure, "NativeVfs overlay lock poisoned")
                    })?
                    .diff_from_lower()
                    .map_err(vfs_err_to_napi)?;
                Ok(list.into_iter().map(Into::into).collect())
            }
        }
    }

    #[napi]
    pub fn commit_to_host(
        &self,
        check_case_conflicts: Option<bool>,
        guest_path: Option<String>,
    ) -> Result<JsCommitResult> {
        match self.resolve_overlay_for(guest_path, true)? {
            HostMountBacking::Ro(_) => Err(Error::new(
                Status::InvalidArg,
                "host mount is read-only ('ro'); operation requires a 'cow' mount",
            )),
            HostMountBacking::Cow(ov) => ov
                .lock()
                .map_err(|_| Error::new(Status::GenericFailure, "NativeVfs overlay lock poisoned"))?
                .commit_to_host(check_case_conflicts)
                .map(Into::into)
                .map_err(vfs_err_to_napi),
        }
    }

    /// Discard all staged CoW changes on a mounted host overlay without touching the host directory.
    #[napi]
    pub fn discard_overlay(&self, guest_path: Option<String>) -> Result<()> {
        match self.resolve_overlay_for(guest_path, true)? {
            HostMountBacking::Ro(_) => Err(Error::new(
                Status::InvalidArg,
                "host mount is read-only ('ro'); operation requires a 'cow' mount",
            )),
            HostMountBacking::Cow(ov) => ov
                .lock()
                .map_err(|_| Error::new(Status::GenericFailure, "NativeVfs overlay lock poisoned"))?
                .discard_overlay()
                .map_err(vfs_err_to_napi),
        }
    }

    /// Deterministically release Rust-side VFS resources (SQLite connections, mount tables,
    /// overlays, and policy audit `ThreadsafeFunction` callbacks) without waiting for V8 GC.
    ///
    /// Policy views created via `withPolicy` only drop their own `PolicyVfs` wrapper and audit
    /// callback without disturbing the underlying root storage.
    #[napi]
    pub fn close(&self) {
        self.has_device_policy.store(false, Ordering::Release);
        if let Ok(mut dp) = self.device_policy.write() {
            *dp = None;
        }
        if let Ok(mut inner) = self.inner.lock() {
            *inner = Box::new(MemoryVfs::new());
        }
        if !self.is_policy_view {
            if let Ok(mut ovs) = self.overlays.lock() {
                ovs.clear();
            }
            if let Ok(mut pm) = self.primary_mount.lock() {
                *pm = None;
            }
            if let Ok(mut mount) = self.mount_root.lock() {
                *mount = MountVfs::new(Box::new(MemoryVfs::new()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_host_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nanocell-napi-vfs-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ro_host_mount_rejects_commit_and_discard_while_allowing_diff() {
        let host_dir = make_temp_host_dir("ro");
        std::fs::write(host_dir.join("seed.txt"), "hello").unwrap();

        let vfs = NativeVfs::memory().unwrap();
        vfs.mount_host_dir(
            "/ro-data".into(),
            host_dir.to_string_lossy().into_owned(),
            Some("ro".into()),
            None,
            None,
            None,
        )
        .unwrap();

        assert_eq!(vfs.read_text_file("/ro-data/seed.txt".into()).unwrap(), "hello");
        assert!(vfs.diff_from_host(Some("/ro-data".into())).unwrap().is_empty());

        let commit_err = vfs
            .commit_to_host(None, Some("/ro-data".into()))
            .err()
            .expect("commit_to_host must reject ro mount");
        assert_eq!(commit_err.status, Status::InvalidArg);
        assert!(commit_err.reason.contains("read-only"));

        let discard_err = vfs
            .discard_overlay(Some("/ro-data".into()))
            .expect_err("discard_overlay must reject ro mount");
        assert_eq!(discard_err.status, Status::InvalidArg);
        assert!(discard_err.reason.contains("read-only"));

        // Read-only alias also blocks writes
        vfs.mount_alias("/ro-alias".into(), "/ro-data".into()).unwrap();
        assert_eq!(
            vfs.read_text_file("/ro-alias/seed.txt".into()).unwrap(),
            "hello"
        );
        assert!(
            vfs.write_file(
                "/ro-alias/new.txt".into(),
                Either::B("nope".into()),
                None,
            )
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&host_dir);
    }

    #[test]
    fn cow_host_mount_allows_discard_and_commit_and_alias_shares_upper() {
        let host_dir = make_temp_host_dir("cow");
        std::fs::write(host_dir.join("base.txt"), "v1").unwrap();

        let vfs = NativeVfs::memory().unwrap();
        vfs.mount_host_dir(
            "/work".into(),
            host_dir.to_string_lossy().into_owned(),
            Some("cow".into()),
            None,
            None,
            None,
        )
        .unwrap();
        vfs.mount_alias("/alias-work".into(), "/work".into()).unwrap();

        vfs.write_file(
            "/alias-work/staged.txt".into(),
            Either::B("draft".into()),
            None,
        )
        .unwrap();
        assert_eq!(
            vfs.read_text_file("/work/staged.txt".into()).unwrap(),
            "draft"
        );
        assert_eq!(vfs.diff_from_host(Some("/work".into())).unwrap().len(), 1);

        vfs.discard_overlay(Some("/work".into())).unwrap();
        assert!(!vfs.exists("/work/staged.txt".into()));

        vfs.write_file(
            "/work/final.txt".into(),
            Either::B("committed".into()),
            None,
        )
        .unwrap();
        let res = vfs.commit_to_host(None, Some("/work".into())).unwrap();
        assert_eq!(res.added, 1);
        assert_eq!(
            std::fs::read_to_string(host_dir.join("final.txt")).unwrap(),
            "committed"
        );

        let _ = std::fs::remove_dir_all(&host_dir);
    }

    #[test]
    fn reserved_mount_paths_are_rejected_consistently() {
        let host_dir = make_temp_host_dir("reserved");
        let vfs = NativeVfs::memory().unwrap();

        for bad in ["/", "/dev", "/dev/null", "/dev/custom"] {
            assert_eq!(
                vfs.mount_memory(bad.into(), None).unwrap_err().status,
                Status::InvalidArg
            );
            assert_eq!(
                vfs.mount_tmpfs(bad.into(), None).unwrap_err().status,
                Status::InvalidArg
            );
            assert_eq!(
                vfs.mount_host_dir(
                    bad.into(),
                    host_dir.to_string_lossy().into_owned(),
                    Some("cow".into()),
                    None,
                    None,
                    None,
                )
                .unwrap_err()
                .status,
                Status::InvalidArg
            );
            assert_eq!(
                vfs.mount_alias(bad.into(), "/work".into())
                    .unwrap_err()
                    .status,
                Status::InvalidArg
            );
        }

        let _ = std::fs::remove_dir_all(&host_dir);
    }

    #[test]
    fn shared_read_fast_paths_handle_utf8_lossy_ranges_and_inodes() {
        let vfs = NativeVfs::memory().unwrap();
        // Valid UTF-8 zero-copy read_text_file
        vfs.write_file(
            "/utf8.txt".into(),
            Either::B("hello world 🌍".into()),
            None,
        )
        .unwrap();
        assert_eq!(
            vfs.read_text_file("/utf8.txt".into()).unwrap(),
            "hello world 🌍"
        );

        // Invalid UTF-8 bytes fall back to lossy decoding identically to Vfs::read_text_file
        vfs.lock_vfs()
            .unwrap()
            .write_file("/raw.bin", &[b'A', 0xFF, b'B'], WriteFileOptions::default())
            .unwrap();
        assert_eq!(
            vfs.read_text_file("/raw.bin".into()).unwrap(),
            "A\u{FFFD}B"
        );

        // read_at small & large (capped against file size) & past EOF & EISDIR
        let small = vfs.read_at("/utf8.txt".into(), 6, 5).unwrap();
        assert_eq!(small.as_ref(), b"world");
        let capped = vfs.read_at("/utf8.txt".into(), 0, 1024 * 1024).unwrap();
        assert_eq!(capped.as_ref(), "hello world 🌍".as_bytes());
        let past_eof = vfs.read_at("/utf8.txt".into(), 9999, 64).unwrap();
        assert!(past_eof.is_empty());
        vfs.mkdir("/dir".into(), None).unwrap();
        assert!(vfs.read_at("/dir".into(), 0, 16).is_err());

        // Inode shared stat & read_inode_at fast paths
        let ino = vfs.open_inode("/utf8.txt".into(), Some(true)).unwrap();
        let st = vfs.stat_inode(ino).unwrap();
        assert_eq!(st.size as usize, "hello world 🌍".len());
        let ino_small = vfs.read_inode_at(ino, 0, 5).unwrap();
        assert_eq!(ino_small.as_ref(), b"hello");
        let ino_capped = vfs.read_inode_at(ino, 6, 65536).unwrap();
        assert_eq!(ino_capped.as_ref(), "world 🌍".as_bytes());
        vfs.close_inode(ino);

        // Lock-free device_policy fast path returns None when no policy view is attached
        assert!(vfs.device_policy().is_none());
    }
}
