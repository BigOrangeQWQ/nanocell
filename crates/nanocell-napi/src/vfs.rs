use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use nanocell_engine::{DevicePolicyChecker, SharedVfs, build_device_policy_checker};
use nanocell_vfs::{
    CommitResult, DiffEntry, FileType, FsAccessLevel, FsAuditEvent, FsPolicyRule, GcResult,
    MemoryVfs, MkdirOptions, MountVfs, OverlayVfs, OverlayVfsOptions, PolicyVfs, PolicyVfsOptions,
    RmOptions, SnapshotInfo, SqliteVfs, SqliteVfsOptions, Vfs, VfsChange, VfsDirent, VfsError,
    VfsQuota, VfsResult, VfsStat, WriteFileOptions,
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

/// Shared wrapper around `Arc<Mutex<Box<dyn Vfs>>>` implementing `Vfs` so `PolicyVfs` can wrap an
/// existing `NativeVfs` without duplicating or moving ownership out of `cell.vfs`.
struct SharedVfsAdapter(SharedVfs);

impl Vfs for SharedVfsAdapter {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        self.0.lock().unwrap().read_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        self.0.lock().unwrap().write_file(path, data, opts)
    }
    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.0.lock().unwrap().append_file(path, data)
    }
    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        self.0.lock().unwrap().truncate(path, length)
    }
    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.0.lock().unwrap().read_at(path, offset, length)
    }
    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().read_at_into(path, offset, dst)
    }
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().write_at(path, offset, data)
    }
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        self.0.lock().unwrap().mkdir(path, opts)
    }
    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        self.0.lock().unwrap().readdir(path)
    }
    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        self.0.lock().unwrap().rmdir(path, recursive)
    }
    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.0.lock().unwrap().stat(path)
    }
    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.0.lock().unwrap().lstat(path)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.0.lock().unwrap().exists(path)
    }
    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().unlink(path)
    }
    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        self.0.lock().unwrap().rm(path, opts)
    }
    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().rename(old_path, new_path)
    }
    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.0.lock().unwrap().copy_file(src, dst)
    }
    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        self.0.lock().unwrap().chmod(path, mode)
    }
    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        self.0.lock().unwrap().utimes(path, atime_ms, mtime_ms)
    }
    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().symlink(target, link_path)
    }
    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        self.0.lock().unwrap().readlink(path)
    }
    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        self.0.lock().unwrap().realpath(path)
    }
    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().link(existing_path, new_path)
    }
    fn begin_tx(&mut self) -> VfsResult<()> {
        self.0.lock().unwrap().begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        self.0.lock().unwrap().commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.0.lock().unwrap().rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        self.0.lock().unwrap().snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        self.0.lock().unwrap().list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.0.lock().unwrap().rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        self.0.lock().unwrap().diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.0.lock().unwrap().delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> VfsResult<i64> {
        self.0.lock().unwrap().get_rev()
    }
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        self.0.lock().unwrap().get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<GcResult> {
        self.0.lock().unwrap().gc()
    }
    fn supports_inode(&self) -> bool {
        self.0.lock().unwrap().supports_inode()
    }
    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        self.0.lock().unwrap().open_inode(path, follow_last)
    }
    fn close_inode(&mut self, ino: i64) {
        self.0.lock().unwrap().close_inode(ino)
    }
    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        self.0.lock().unwrap().stat_inode(ino)
    }
    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.0.lock().unwrap().read_inode_at(ino, offset, length)
    }
    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().read_inode_at_into(ino, offset, dst)
    }
    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().write_inode_at(ino, offset, data)
    }
    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().append_inode(ino, data)
    }
    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        self.0.lock().unwrap().truncate_inode(ino, length)
    }
    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        self.0.lock().unwrap().readdir_inode(ino)
    }
}

/// Shared wrapper around `OverlayVfs` so `MountVfs` can mount it at `/work` while `NativeVfs`
/// still retains direct access to `diff_from_lower()` and `commit_to_host()`.
struct SharedOverlayAdapter(Arc<Mutex<OverlayVfs>>);

impl Vfs for SharedOverlayAdapter {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        self.0.lock().unwrap().read_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        self.0.lock().unwrap().write_file(path, data, opts)
    }
    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.0.lock().unwrap().append_file(path, data)
    }
    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        self.0.lock().unwrap().truncate(path, length)
    }
    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.0.lock().unwrap().read_at(path, offset, length)
    }
    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().read_at_into(path, offset, dst)
    }
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().write_at(path, offset, data)
    }
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        self.0.lock().unwrap().mkdir(path, opts)
    }
    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        self.0.lock().unwrap().readdir(path)
    }
    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        self.0.lock().unwrap().rmdir(path, recursive)
    }
    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.0.lock().unwrap().stat(path)
    }
    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.0.lock().unwrap().lstat(path)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.0.lock().unwrap().exists(path)
    }
    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().unlink(path)
    }
    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        self.0.lock().unwrap().rm(path, opts)
    }
    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().rename(old_path, new_path)
    }
    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.0.lock().unwrap().copy_file(src, dst)
    }
    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        self.0.lock().unwrap().chmod(path, mode)
    }
    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        self.0.lock().unwrap().utimes(path, atime_ms, mtime_ms)
    }
    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().symlink(target, link_path)
    }
    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        self.0.lock().unwrap().readlink(path)
    }
    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        self.0.lock().unwrap().realpath(path)
    }
    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().link(existing_path, new_path)
    }
    fn begin_tx(&mut self) -> VfsResult<()> {
        self.0.lock().unwrap().begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        self.0.lock().unwrap().commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.0.lock().unwrap().rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        self.0.lock().unwrap().snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        self.0.lock().unwrap().list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.0.lock().unwrap().rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        self.0.lock().unwrap().diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.0.lock().unwrap().delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> VfsResult<i64> {
        self.0.lock().unwrap().get_rev()
    }
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        self.0.lock().unwrap().get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<GcResult> {
        self.0.lock().unwrap().gc()
    }
    fn supports_inode(&self) -> bool {
        self.0.lock().unwrap().supports_inode()
    }
    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        self.0.lock().unwrap().open_inode(path, follow_last)
    }
    fn close_inode(&mut self, ino: i64) {
        self.0.lock().unwrap().close_inode(ino)
    }
    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        self.0.lock().unwrap().stat_inode(ino)
    }
    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.0.lock().unwrap().read_inode_at(ino, offset, length)
    }
    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().read_inode_at_into(ino, offset, dst)
    }
    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().write_inode_at(ino, offset, data)
    }
    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().append_inode(ino, data)
    }
    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        self.0.lock().unwrap().truncate_inode(ino, length)
    }
    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        self.0.lock().unwrap().readdir_inode(ino)
    }
}

struct SharedMountAdapter(Arc<Mutex<MountVfs>>);

impl Vfs for SharedMountAdapter {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        self.0.lock().unwrap().read_file(path)
    }
    fn read_text_file(&mut self, path: &str) -> VfsResult<String> {
        self.0.lock().unwrap().read_text_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        self.0.lock().unwrap().write_file(path, data, opts)
    }
    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.0.lock().unwrap().append_file(path, data)
    }
    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        self.0.lock().unwrap().truncate(path, length)
    }
    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.0.lock().unwrap().read_at(path, offset, length)
    }
    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().read_at_into(path, offset, dst)
    }
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().write_at(path, offset, data)
    }
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        self.0.lock().unwrap().mkdir(path, opts)
    }
    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        self.0.lock().unwrap().readdir(path)
    }
    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        self.0.lock().unwrap().rmdir(path, recursive)
    }
    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.0.lock().unwrap().stat(path)
    }
    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.0.lock().unwrap().lstat(path)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.0.lock().unwrap().exists(path)
    }
    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().unlink(path)
    }
    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        self.0.lock().unwrap().rm(path, opts)
    }
    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().rename(old_path, new_path)
    }
    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.0.lock().unwrap().copy_file(src, dst)
    }
    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        self.0.lock().unwrap().chmod(path, mode)
    }
    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        self.0.lock().unwrap().utimes(path, atime_ms, mtime_ms)
    }
    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().symlink(target, link_path)
    }
    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        self.0.lock().unwrap().readlink(path)
    }
    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        self.0.lock().unwrap().realpath(path)
    }
    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        self.0.lock().unwrap().link(existing_path, new_path)
    }
    fn begin_tx(&mut self) -> VfsResult<()> {
        self.0.lock().unwrap().begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        self.0.lock().unwrap().commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.0.lock().unwrap().rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        self.0.lock().unwrap().snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        self.0.lock().unwrap().list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.0.lock().unwrap().rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        self.0.lock().unwrap().diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.0.lock().unwrap().delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> VfsResult<i64> {
        self.0.lock().unwrap().get_rev()
    }
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        self.0.lock().unwrap().get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<GcResult> {
        self.0.lock().unwrap().gc()
    }
    fn supports_inode(&self) -> bool {
        self.0.lock().unwrap().supports_inode()
    }
    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        self.0.lock().unwrap().open_inode(path, follow_last)
    }
    fn close_inode(&mut self, ino: i64) {
        self.0.lock().unwrap().close_inode(ino)
    }
    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        self.0.lock().unwrap().stat_inode(ino)
    }
    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.0.lock().unwrap().read_inode_at(ino, offset, length)
    }
    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().read_inode_at_into(ino, offset, dst)
    }
    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().write_inode_at(ino, offset, data)
    }
    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        self.0.lock().unwrap().append_inode(ino, data)
    }
    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        self.0.lock().unwrap().truncate_inode(ino, length)
    }
    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        self.0.lock().unwrap().readdir_inode(ino)
    }
}

#[derive(Clone)]
struct OverlayMountRecord {
    host_dir: String,
    mode: String,
    overlay: Arc<Mutex<OverlayVfs>>,
}

/// Rust-resident VFS handle shared zero-copy between the Core Sandbox (`SharedVfs`) and Node.js/TS.
#[napi]
pub struct NativeVfs {
    pub(crate) inner: SharedVfs,
    mount_root: Arc<Mutex<MountVfs>>,
    overlays: Arc<Mutex<HashMap<String, OverlayMountRecord>>>,
    primary_mount: Arc<Mutex<Option<String>>>,
    device_policy: Option<DevicePolicyChecker>,
}

impl NativeVfs {
    pub(crate) fn shared(&self) -> SharedVfs {
        Arc::clone(&self.inner)
    }

    pub(crate) fn device_policy(&self) -> Option<DevicePolicyChecker> {
        self.device_policy.clone()
    }
}

#[napi]
impl NativeVfs {
    /// Create a SQLite-backed CAS VFS (`filename` = `undefined` or `':memory:'` for in-memory).
    #[napi(factory)]
    pub fn sqlite(filename: Option<String>, quota: Option<JsVfsQuota>) -> Result<Self> {
        let path_opt = filename
            .as_deref()
            .filter(|s| !s.is_empty() && *s != ":memory:")
            .map(PathBuf::from);
        let vfs = SqliteVfs::new(SqliteVfsOptions {
            filename: path_opt,
            quota: quota.map(Into::into).unwrap_or_default(),
            ..Default::default()
        })
        .map_err(vfs_err_to_napi)?;
        let mount_root = Arc::new(Mutex::new(MountVfs::new(Box::new(vfs))));
        Ok(Self {
            inner: Arc::new(Mutex::new(Box::new(SharedMountAdapter(Arc::clone(
                &mount_root,
            ))))),
            mount_root,
            overlays: Arc::new(Mutex::new(HashMap::new())),
            primary_mount: Arc::new(Mutex::new(None)),
            device_policy: None,
        })
    }

    /// Create a pure in-memory VFS.
    #[napi(factory)]
    pub fn memory() -> Result<Self> {
        let vfs = MemoryVfs::new();
        let mount_root = Arc::new(Mutex::new(MountVfs::new(Box::new(vfs))));
        Ok(Self {
            inner: Arc::new(Mutex::new(Box::new(SharedMountAdapter(Arc::clone(
                &mount_root,
            ))))),
            mount_root,
            overlays: Arc::new(Mutex::new(HashMap::new())),
            primary_mount: Arc::new(Mutex::new(None)),
            device_policy: None,
        })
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
        let upper_path = upper_filename
            .as_deref()
            .filter(|s| !s.is_empty() && *s != ":memory:")
            .map(PathBuf::from);
        let overlay = OverlayVfs::new(OverlayVfsOptions {
            lower_dir: PathBuf::from(&lower_dir),
            upper: None,
            upper_options: SqliteVfsOptions {
                filename: upper_path,
                quota: quota.map(Into::into).unwrap_or_default(),
                ..Default::default()
            },
            validate_windows_filenames: validate_windows_filenames.unwrap_or(cfg!(windows)),
        })
        .map_err(vfs_err_to_napi)?;
        let shared_overlay = Arc::new(Mutex::new(overlay));

        let raw_mp = mount_point.unwrap_or_else(|| "/".to_string());
        let mp = nanocell_vfs::normalize_path(&raw_mp).map_err(vfs_err_to_napi)?;
        let mount_root = if mp == "/" {
            Arc::new(Mutex::new(MountVfs::new(Box::new(SharedOverlayAdapter(
                Arc::clone(&shared_overlay),
            )))))
        } else {
            let root_mem = SqliteVfs::in_memory().map_err(vfs_err_to_napi)?;
            let mut mount = MountVfs::new(Box::new(root_mem));
            mount
                .mount(&mp, Box::new(SharedOverlayAdapter(Arc::clone(&shared_overlay))))
                .map_err(vfs_err_to_napi)?;
            Arc::new(Mutex::new(mount))
        };

        let mut overlays = HashMap::new();
        overlays.insert(
            mp.clone(),
            OverlayMountRecord {
                host_dir: lower_dir,
                mode: "cow".to_string(),
                overlay: shared_overlay,
            },
        );
        let initial_primary = if nanocell_vfs::is_host_namespace_path(&mp) {
            None
        } else {
            Some(mp)
        };

        Ok(Self {
            inner: Arc::new(Mutex::new(Box::new(SharedMountAdapter(Arc::clone(
                &mount_root,
            ))))),
            mount_root,
            overlays: Arc::new(Mutex::new(overlays)),
            primary_mount: Arc::new(Mutex::new(initial_primary)),
            device_policy: None,
        })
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
        let virtual_dirs = base.mount_root.lock().unwrap().virtual_mount_points();
        for vdir in virtual_dirs {
            let has_explicit = parsed_rules.iter().any(|r| {
                nanocell_vfs::normalize_path(&r.prefix)
                    .ok()
                    .is_some_and(|p| p == vdir)
            });
            if !has_explicit {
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
            SharedVfsAdapter(Arc::clone(&base.inner)),
            PolicyVfsOptions {
                rules: parsed_rules,
                default_access: default_level,
                on_audit: audit_cb,
            },
        )
        .map_err(vfs_err_to_napi)?;

        Ok(Self {
            inner: Arc::new(Mutex::new(Box::new(policy_vfs))),
            mount_root: Arc::clone(&base.mount_root),
            overlays: Arc::clone(&base.overlays),
            primary_mount: Arc::clone(&base.primary_mount),
            device_policy: Some(dev_checker),
        })
    }

    // ==================== Zero-Copy File I/O ====================

    /// Zero-copy read: transfers Rust `Vec<u8>` directly to V8 via `napi_create_external_buffer`.
    #[napi]
    pub fn read_file(&self, path: String) -> Result<Buffer> {
        let bytes = self
            .inner
            .lock()
            .unwrap()
            .read_file(&path)
            .map_err(vfs_err_to_napi)?;
        Ok(Buffer::from(bytes))
    }

    #[napi]
    pub fn read_text_file(&self, path: String) -> Result<String> {
        self.inner
            .lock()
            .unwrap()
            .read_text_file(&path)
            .map_err(vfs_err_to_napi)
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
        self.inner
            .lock()
            .unwrap()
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
        self.inner
            .lock()
            .unwrap()
            .append_file(&path, slice)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn truncate(&self, path: String, length: Option<i64>) -> Result<()> {
        let len = length.unwrap_or(0).max(0) as u64;
        self.inner
            .lock()
            .unwrap()
            .truncate(&path, len)
            .map_err(vfs_err_to_napi)
    }

    /// Zero-copy range read returning external `Buffer`.
    #[napi]
    pub fn read_at(&self, path: String, offset: i64, length: u32) -> Result<Buffer> {
        let bytes = self
            .inner
            .lock()
            .unwrap()
            .read_at(&path, offset.max(0) as u64, length as usize)
            .map_err(vfs_err_to_napi)?;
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
        let slice: &mut [u8] = unsafe { dst.as_mut() };
        let n = self
            .inner
            .lock()
            .unwrap()
            .read_at_into(&path, offset.max(0) as u64, slice)
            .map_err(vfs_err_to_napi)?;
        Ok(n as u32)
    }

    /// Zero-copy range write borrowing JS `Uint8Array` / `Buffer`.
    #[napi]
    pub fn write_at(&self, path: String, offset: i64, data: BufferSlice) -> Result<u32> {
        let n = self
            .inner
            .lock()
            .unwrap()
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
        self.inner
            .lock()
            .unwrap()
            .mkdir(&path, mopts)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn readdir(&self, path: String) -> Result<Vec<JsVfsDirent>> {
        let list = self
            .inner
            .lock()
            .unwrap()
            .readdir(&path)
            .map_err(vfs_err_to_napi)?;
        Ok(list.into_iter().map(Into::into).collect())
    }

    #[napi]
    pub fn rmdir(&self, path: String, recursive: Option<bool>) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .rmdir(&path, recursive.unwrap_or(false))
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn stat(&self, path: String) -> Result<JsVfsStat> {
        self.inner
            .lock()
            .unwrap()
            .stat(&path)
            .map(Into::into)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn lstat(&self, path: String) -> Result<JsVfsStat> {
        self.inner
            .lock()
            .unwrap()
            .lstat(&path)
            .map(Into::into)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn exists(&self, path: String) -> bool {
        self.inner.lock().unwrap().exists(&path)
    }

    #[napi]
    pub fn unlink(&self, path: String) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .unlink(&path)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn rm(&self, path: String, opts: Option<JsRmOptions>) -> Result<()> {
        let ropts = RmOptions {
            recursive: opts.as_ref().and_then(|o| o.recursive).unwrap_or(false),
            force: opts.as_ref().and_then(|o| o.force).unwrap_or(false),
        };
        self.inner
            .lock()
            .unwrap()
            .rm(&path, ropts)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn rename(&self, old_path: String, new_path: String) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .rename(&old_path, &new_path)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn copy_file(&self, src: String, dst: String) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .copy_file(&src, &dst)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn chmod(&self, path: String, mode: u32) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .chmod(&path, mode)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn utimes(&self, path: String, atime_ms: i64, mtime_ms: i64) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .utimes(&path, atime_ms, mtime_ms)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn symlink(&self, target: String, link_path: String) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .symlink(&target, &link_path)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn readlink(&self, path: String) -> Result<String> {
        self.inner
            .lock()
            .unwrap()
            .readlink(&path)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn realpath(&self, path: String) -> Result<String> {
        self.inner
            .lock()
            .unwrap()
            .realpath(&path)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn link(&self, existing_path: String, new_path: String) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .link(&existing_path, &new_path)
            .map_err(vfs_err_to_napi)
    }

    // ==================== Transactions, Snapshots, Diff & GC ====================

    #[napi]
    pub fn begin_tx(&self) -> Result<()> {
        self.inner.lock().unwrap().begin_tx().map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn commit_tx(&self) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .commit_tx()
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn rollback_tx(&self) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .rollback_tx()
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn snapshot(&self, name: Option<String>) -> Result<JsSnapshotInfo> {
        self.inner
            .lock()
            .unwrap()
            .snapshot(name.as_deref())
            .map(Into::into)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn list_snapshots(&self) -> Result<Vec<JsSnapshotInfo>> {
        let list = self
            .inner
            .lock()
            .unwrap()
            .list_snapshots()
            .map_err(vfs_err_to_napi)?;
        Ok(list.into_iter().map(Into::into).collect())
    }

    #[napi]
    pub fn rollback(&self, snapshot_id: String) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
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
            .inner
            .lock()
            .unwrap()
            .diff(&from_snapshot_id, to_snapshot_id.as_deref())
            .map_err(vfs_err_to_napi)?;
        Ok(list.into_iter().map(Into::into).collect())
    }

    #[napi]
    pub fn delete_snapshot(&self, snapshot_id: String) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .delete_snapshot(&snapshot_id)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn get_rev(&self) -> Result<i64> {
        self.inner.lock().unwrap().get_rev().map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn get_changes_since(&self, rev: i64) -> Result<Vec<JsVfsChange>> {
        let list = self
            .inner
            .lock()
            .unwrap()
            .get_changes_since(rev)
            .map_err(vfs_err_to_napi)?;
        Ok(list.into_iter().map(Into::into).collect())
    }

    #[napi]
    pub fn gc(&self) -> Result<JsGcResult> {
        self.inner
            .lock()
            .unwrap()
            .gc()
            .map(Into::into)
            .map_err(vfs_err_to_napi)
    }

    // ==================== Inode Operations ====================

    #[napi]
    pub fn open_inode(&self, path: String, follow_last: Option<bool>) -> Result<i64> {
        self.inner
            .lock()
            .unwrap()
            .open_inode(&path, follow_last.unwrap_or(true))
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn close_inode(&self, ino: i64) {
        self.inner.lock().unwrap().close_inode(ino);
    }

    #[napi]
    pub fn stat_inode(&self, ino: i64) -> Result<JsVfsStat> {
        self.inner
            .lock()
            .unwrap()
            .stat_inode(ino)
            .map(Into::into)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn read_inode_at(&self, ino: i64, offset: i64, length: u32) -> Result<Buffer> {
        let bytes = self
            .inner
            .lock()
            .unwrap()
            .read_inode_at(ino, offset.max(0) as u64, length as usize)
            .map_err(vfs_err_to_napi)?;
        Ok(Buffer::from(bytes))
    }

    #[napi]
    pub fn write_inode_at(&self, ino: i64, offset: i64, data: BufferSlice) -> Result<u32> {
        let n = self
            .inner
            .lock()
            .unwrap()
            .write_inode_at(ino, offset.max(0) as u64, data.as_ref())
            .map_err(vfs_err_to_napi)?;
        Ok(n as u32)
    }

    #[napi]
    pub fn append_inode(&self, ino: i64, data: BufferSlice) -> Result<u32> {
        let n = self
            .inner
            .lock()
            .unwrap()
            .append_inode(ino, data.as_ref())
            .map_err(vfs_err_to_napi)?;
        Ok(n as u32)
    }

    #[napi]
    pub fn truncate_inode(&self, ino: i64, length: Option<i64>) -> Result<()> {
        self.inner
            .lock()
            .unwrap()
            .truncate_inode(ino, length.unwrap_or(0).max(0) as u64)
            .map_err(vfs_err_to_napi)
    }

    #[napi]
    pub fn readdir_inode(&self, ino: i64) -> Result<Vec<JsVfsDirent>> {
        let list = self
            .inner
            .lock()
            .unwrap()
            .readdir_inode(ino)
            .map_err(vfs_err_to_napi)?;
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
        let norm_guest = nanocell_vfs::normalize_path(&guest_path).map_err(vfs_err_to_napi)?;
        if norm_guest == "/" || norm_guest == "/dev" || norm_guest.starts_with("/dev/") {
            return Err(Error::new(
                Status::InvalidArg,
                format!("cannot mount host directory at reserved path '{norm_guest}'"),
            ));
        }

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

        let upper_path = upper_filename
            .as_deref()
            .filter(|s| !s.is_empty() && *s != ":memory:")
            .map(PathBuf::from);
        let overlay = OverlayVfs::new(OverlayVfsOptions {
            lower_dir: PathBuf::from(&host_dir),
            upper: None,
            upper_options: SqliteVfsOptions {
                filename: upper_path,
                quota: quota.map(Into::into).unwrap_or_default(),
                ..Default::default()
            },
            validate_windows_filenames: validate_windows_filenames.unwrap_or(cfg!(windows)),
        })
        .map_err(vfs_err_to_napi)?;
        let shared_overlay = Arc::new(Mutex::new(overlay));

        let mounted_vfs: Box<dyn Vfs> = if effective_mode == "ro" {
            let ro_policy = PolicyVfs::new(
                SharedOverlayAdapter(Arc::clone(&shared_overlay)),
                PolicyVfsOptions {
                    rules: Vec::new(),
                    default_access: FsAccessLevel::Ro,
                    on_audit: None,
                },
            )
            .map_err(vfs_err_to_napi)?;
            Box::new(ro_policy)
        } else {
            Box::new(SharedOverlayAdapter(Arc::clone(&shared_overlay)))
        };

        self.mount_root
            .lock()
            .unwrap()
            .mount(&norm_guest, mounted_vfs)
            .map_err(vfs_err_to_napi)?;

        {
            let mut ovs = self.overlays.lock().unwrap();
            ovs.insert(
                norm_guest.clone(),
                OverlayMountRecord {
                    host_dir,
                    mode: effective_mode.to_string(),
                    overlay: shared_overlay,
                },
            );
        }
        {
            let mut pm = self.primary_mount.lock().unwrap();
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
        let norm_guest = nanocell_vfs::normalize_path(&guest_path).map_err(vfs_err_to_napi)?;
        if norm_guest == "/" || norm_guest == "/dev" || norm_guest.starts_with("/dev/") {
            return Err(Error::new(
                Status::InvalidArg,
                format!("cannot mount memory VFS at reserved path '{norm_guest}'"),
            ));
        }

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

        self.mount_root
            .lock()
            .unwrap()
            .mount(&norm_guest, mounted_vfs)
            .map_err(vfs_err_to_napi)?;
        Ok(())
    }

    /// Mount an ephemeral in-memory `tmpfs` (default `/tmp`) backed by `MemoryVfs` (or
    /// quota-enforced in-memory `SqliteVfs`). Excluded from `diff()` and SQLite persistence,
    /// participates in `snapshot`/`rollback`, and reclaimed automatically on close/unmount.
    #[napi]
    pub fn mount_tmpfs(&self, guest_path: String, quota: Option<JsVfsQuota>) -> Result<()> {
        let norm_guest = nanocell_vfs::normalize_path(&guest_path).map_err(vfs_err_to_napi)?;
        if norm_guest == "/" || norm_guest == "/dev" || norm_guest.starts_with("/dev/") {
            return Err(Error::new(
                Status::InvalidArg,
                format!("cannot mount tmpfs at reserved path '{norm_guest}'"),
            ));
        }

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

        self.mount_root
            .lock()
            .unwrap()
            .mount_tmpfs(&norm_guest, mounted_vfs)
            .map_err(vfs_err_to_napi)?;
        Ok(())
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
        self.mount_root
            .lock()
            .unwrap()
            .mount_virtual_files(&guest_path, files, mode.unwrap_or(0o755))
            .map_err(vfs_err_to_napi)
    }

    /// Mount the built-in read-only virtual `/usr/lib/nanocell` stdlib directly inside Rust
    /// (zero JS string marshaling across N-API).
    #[napi]
    pub fn mount_builtin_stdlib(&self) -> Result<()> {
        let mut mount = self.mount_root.lock().unwrap();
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
        self.mount_root
            .lock()
            .unwrap()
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
        let specs = registry.inner().list_specs();
        let files = nanocell_core::generate_ptc_tool_files(&specs);
        self.mount_root
            .lock()
            .unwrap()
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
        let engine_commands = match engine {
            Some(eng) => eng.inner().registry().list_commands(),
            None => nanocell_engine::default_toolbox_commands(),
        };
        let cfg = nanocell_core::VirtualBinConfig {
            engine_commands,
            host_commands: o.host_commands.unwrap_or_default(),
            user_registered_tools: o.user_registered_tools.unwrap_or_default(),
            register_shell_interpreters: o.register_shell_interpreters.unwrap_or(true),
            os_available: o.os_available.unwrap_or(false),
            os_distro: o.os_distro,
        };
        let mut mount = self.mount_root.lock().unwrap();
        nanocell_core::mount_virtual_bin(&mut mount, &cfg).map_err(vfs_err_to_napi)
    }

    /// Mount (or atomically refresh) the read-only virtual `/usr/bin` CLI catalog directly in Rust.
    #[napi]
    pub fn sync_virtual_bin(&self, catalog: HashMap<String, Vec<String>>) -> Result<()> {
        let files = catalog.into_iter().map(|(name, mut runtimes)| {
            runtimes.sort();
            runtimes.dedup();
            let content = format!(
                "#!/usr/bin/env nanocell\n# command: {name}\n# runtime: {}\n",
                runtimes.join(", ")
            );
            (name, content)
        });
        self.mount_root
            .lock()
            .unwrap()
            .mount_virtual_files("/usr/bin", files, 0o755)
            .map_err(vfs_err_to_napi)
    }

    /// Mount an external host directory as a read-only virtual overlay (e.g. `/usr/lib/nanocell/ext/js`
    /// or `/usr/lib/nanocell/ext/py`), excluded from workspace snapshots, diffs, and SQLite persistence.
    #[napi]
    pub fn mount_virtual_host_dir(&self, guest_path: String, host_dir: String) -> Result<()> {
        let mut mount = self.mount_root.lock().unwrap();
        nanocell_core::mount_external_stdlib_dir(&mut mount, &guest_path, std::path::Path::new(&host_dir))
            .map_err(vfs_err_to_napi)
    }

    /// Mount an alias path pointing to the exact same underlying overlay instance as an existing
    /// host mount (zero duplication). Useful when host `/` is mounted at `/host` and `/host/<cwd>`
    /// must share the exact same live CoW upper as `/home/agent/workspace`.
    #[napi]
    pub fn mount_alias(&self, alias_guest_path: String, existing_guest_path: String) -> Result<()> {
        let norm_alias = nanocell_vfs::normalize_path(&alias_guest_path).map_err(vfs_err_to_napi)?;
        let norm_existing =
            nanocell_vfs::normalize_path(&existing_guest_path).map_err(vfs_err_to_napi)?;
        if norm_alias == "/" || norm_alias == "/dev" || norm_alias.starts_with("/dev/") {
            return Err(Error::new(
                Status::InvalidArg,
                format!("cannot mount alias at reserved path '{norm_alias}'"),
            ));
        }

        let rec = {
            let ovs = self.overlays.lock().unwrap();
            ovs.get(&norm_existing).cloned().ok_or_else(|| {
                Error::new(
                    Status::GenericFailure,
                    format!("no host mount found at '{norm_existing}'"),
                )
            })?
        };

        let mounted_vfs: Box<dyn Vfs> = if rec.mode == "ro" {
            let ro_policy = PolicyVfs::new(
                SharedOverlayAdapter(Arc::clone(&rec.overlay)),
                PolicyVfsOptions {
                    rules: Vec::new(),
                    default_access: FsAccessLevel::Ro,
                    on_audit: None,
                },
            )
            .map_err(vfs_err_to_napi)?;
            Box::new(ro_policy)
        } else {
            Box::new(SharedOverlayAdapter(Arc::clone(&rec.overlay)))
        };

        self.mount_root
            .lock()
            .unwrap()
            .mount(&norm_alias, mounted_vfs)
            .map_err(vfs_err_to_napi)?;
        Ok(())
    }

    /// Dynamically unmount a previously mounted guest path.
    #[napi]
    pub fn unmount(&self, guest_path: String) -> Result<()> {
        let norm_guest = nanocell_vfs::normalize_path(&guest_path).map_err(vfs_err_to_napi)?;
        self.mount_root
            .lock()
            .unwrap()
            .unmount(&norm_guest)
            .map_err(vfs_err_to_napi)?;
        let fallback = {
            let mut ovs = self.overlays.lock().unwrap();
            ovs.remove(&norm_guest);
            ovs.iter()
                .find(|(k, r)| r.mode == "cow" && !nanocell_vfs::is_host_namespace_path(k))
                .map(|(k, _)| k.clone())
        };
        let mut pm = self.primary_mount.lock().unwrap();
        if pm.as_deref() == Some(norm_guest.as_str()) {
            *pm = fallback;
        }
        Ok(())
    }

    /// List all currently mounted host directories.
    #[napi]
    pub fn list_mounts(&self) -> Vec<JsMountInfo> {
        let mut out: Vec<JsMountInfo> = self
            .overlays
            .lock()
            .unwrap()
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

    fn resolve_overlay_for(&self, guest_path: Option<String>) -> Result<Arc<Mutex<OverlayVfs>>> {
        let ovs = self.overlays.lock().unwrap();
        let target_key = match guest_path {
            Some(gp) => nanocell_vfs::normalize_path(&gp).map_err(vfs_err_to_napi)?,
            None => self
                .primary_mount
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| {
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
        Ok(Arc::clone(&rec.overlay))
    }

    #[napi]
    pub fn has_overlay(&self) -> bool {
        self.overlays
            .lock()
            .unwrap()
            .iter()
            .any(|(k, r)| r.mode == "cow" && !nanocell_vfs::is_host_namespace_path(k))
    }

    #[napi]
    pub fn diff_from_host(&self, guest_path: Option<String>) -> Result<Vec<JsDiffEntry>> {
        let ov = self.resolve_overlay_for(guest_path)?;
        let list = ov
            .lock()
            .unwrap()
            .diff_from_lower()
            .map_err(vfs_err_to_napi)?;
        Ok(list.into_iter().map(Into::into).collect())
    }

    #[napi]
    pub fn commit_to_host(
        &self,
        check_case_conflicts: Option<bool>,
        guest_path: Option<String>,
    ) -> Result<JsCommitResult> {
        let ov = self.resolve_overlay_for(guest_path)?;
        ov.lock()
            .unwrap()
            .commit_to_host(check_case_conflicts)
            .map(Into::into)
            .map_err(vfs_err_to_napi)
    }

    /// Discard all staged CoW changes on a mounted host overlay without touching the host directory.
    #[napi]
    pub fn discard_overlay(&self, guest_path: Option<String>) -> Result<()> {
        let ov = self.resolve_overlay_for(guest_path)?;
        ov.lock()
            .unwrap()
            .discard_overlay()
            .map_err(vfs_err_to_napi)
    }
}

#[allow(dead_code)]
fn _file_type_check(_: FileType) {}
