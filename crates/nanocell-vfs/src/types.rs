use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::error::{VfsError, VfsErrorCode, VfsResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileType {
    File,
    Dir,
    Symlink,
}

impl FileType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Symlink => "symlink",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "file" => Some(Self::File),
            "dir" => Some(Self::Dir),
            "symlink" => Some(Self::Symlink),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VfsStat {
    pub ino: i64,
    #[serde(rename = "type")]
    pub file_type: FileType,
    pub mode: u32,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub atime_ms: i64,
    pub mtime_ms: i64,
    pub ctime_ms: i64,
    pub rev: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsDirent {
    pub name: String,
    #[serde(rename = "type")]
    pub file_type: FileType,
    pub ino: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VfsChangeOp {
    Create,
    Modify,
    Delete,
    Chmod,
    Rename,
}

impl VfsChangeOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Modify => "modify",
            Self::Delete => "delete",
            Self::Chmod => "chmod",
            Self::Rename => "rename",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "create" => Some(Self::Create),
            "modify" => Some(Self::Modify),
            "delete" => Some(Self::Delete),
            "chmod" => Some(Self::Chmod),
            "rename" => Some(Self::Rename),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VfsChange {
    pub rev: i64,
    pub path: String,
    pub op: VfsChangeOp,
    #[serde(rename = "type")]
    pub file_type: FileType,
    pub mtime_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotInfo {
    pub id: String,
    pub name: Option<String>,
    pub rev: i64,
    pub created_at: i64,
    pub node_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiffKind {
    Added,
    Modified,
    Deleted,
}

impl DiffKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffEntry {
    pub path: String,
    pub kind: DiffKind,
    #[serde(rename = "type")]
    pub file_type: FileType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_hash: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_hash: Option<Option<String>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VfsQuota {
    pub max_file_size: Option<u64>,
    pub max_total_size: Option<u64>,
    pub max_nodes: Option<usize>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WriteFileOptions {
    pub mode: Option<u32>,
    pub recursive: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MkdirOptions {
    pub recursive: bool,
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RmOptions {
    pub recursive: bool,
    pub force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcResult {
    pub removed_blobs: usize,
    pub freed_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WhiteoutKind {
    Whiteout,
    Opaque,
}

impl WhiteoutKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Whiteout => "whiteout",
            Self::Opaque => "opaque",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "whiteout" => Some(Self::Whiteout),
            "opaque" => Some(Self::Opaque),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhiteoutEntry {
    pub path: String,
    pub kind: WhiteoutKind,
    pub rev: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CommitResult {
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Synchronous POSIX-oriented VFS contract.
pub trait Vfs: Send {
    // File I/O
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>>;
    fn read_text_file(&mut self, path: &str) -> VfsResult<String> {
        let bytes = self.read_file(path)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()>;
    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()>;
    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()>;

    // Random-offset primitives
    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>>;
    /// Zero-allocation read directly into caller-provided buffer (e.g. Wasm guest linear memory).
    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let data = self.read_at(path, offset, dst.len())?;
        let n = data.len().min(dst.len());
        dst[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize>;

    // Directory operations
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()>;
    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>>;
    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()>;

    // Node operations
    fn stat(&mut self, path: &str) -> VfsResult<VfsStat>;
    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat>;
    fn exists(&mut self, path: &str) -> bool;
    fn unlink(&mut self, path: &str) -> VfsResult<()>;
    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()>;
    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()>;
    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()>;
    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()>;
    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()>;

    // Links
    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()>;
    fn readlink(&mut self, path: &str) -> VfsResult<String>;
    fn realpath(&mut self, path: &str) -> VfsResult<String>;
    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()>;

    // Transactions (building blocks for object-safe transaction execution)
    fn begin_tx(&mut self) -> VfsResult<()>;
    fn commit_tx(&mut self) -> VfsResult<()>;
    fn rollback_tx(&mut self) -> VfsResult<()>;

    // Snapshots, Diff & Rollback
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo>;
    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>>;
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()>;
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>>;
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()>;

    // Revision tracking & Garbage collection
    fn get_rev(&mut self) -> VfsResult<i64>;
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>>;
    fn gc(&mut self) -> VfsResult<GcResult>;

    // Inode-level POSIX operations (open-unlink / rename-while-open)
    fn supports_inode(&self) -> bool {
        false
    }
    fn open_inode(&mut self, _path: &str, _follow_last: bool) -> VfsResult<i64> {
        Err(crate::error::VfsError::new(
            crate::error::VfsErrorCode::Einval,
            "VFS does not support inode handles",
        ))
    }
    fn close_inode(&mut self, _ino: i64) {}
    fn stat_inode(&mut self, _ino: i64) -> VfsResult<VfsStat> {
        Err(crate::error::VfsError::new(
            crate::error::VfsErrorCode::Einval,
            "VFS does not support inode handles",
        ))
    }
    fn read_inode_at(&mut self, _ino: i64, _offset: u64, _length: usize) -> VfsResult<Vec<u8>> {
        Err(crate::error::VfsError::new(
            crate::error::VfsErrorCode::Einval,
            "VFS does not support inode handles",
        ))
    }
    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let data = self.read_inode_at(ino, offset, dst.len())?;
        let n = data.len().min(dst.len());
        dst[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }
    fn write_inode_at(&mut self, _ino: i64, _offset: u64, _data: &[u8]) -> VfsResult<usize> {
        Err(crate::error::VfsError::new(
            crate::error::VfsErrorCode::Einval,
            "VFS does not support inode handles",
        ))
    }
    fn append_inode(&mut self, _ino: i64, _data: &[u8]) -> VfsResult<usize> {
        Err(crate::error::VfsError::new(
            crate::error::VfsErrorCode::Einval,
            "VFS does not support inode handles",
        ))
    }
    fn truncate_inode(&mut self, _ino: i64, _length: u64) -> VfsResult<()> {
        Err(crate::error::VfsError::new(
            crate::error::VfsErrorCode::Einval,
            "VFS does not support inode handles",
        ))
    }
    fn readdir_inode(&mut self, _ino: i64) -> VfsResult<Vec<VfsDirent>> {
        Err(crate::error::VfsError::new(
            crate::error::VfsErrorCode::Einval,
            "VFS does not support inode handles",
        ))
    }
}

/// Helper to execute a closure inside a VFS transaction (with automatic rollback on error).
pub fn run_transaction<V: Vfs + ?Sized, T>(
    vfs: &mut V,
    f: impl FnOnce(&mut V) -> VfsResult<T>,
) -> VfsResult<T> {
    vfs.begin_tx()?;
    match f(vfs) {
        Ok(val) => {
            vfs.commit_tx()?;
            Ok(val)
        }
        Err(err) => {
            let _ = vfs.rollback_tx();
            Err(err)
        }
    }
}

impl Vfs for Box<dyn Vfs> {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        (**self).read_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        (**self).write_file(path, data, opts)
    }
    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        (**self).append_file(path, data)
    }
    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        (**self).truncate(path, length)
    }
    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        (**self).read_at(path, offset, length)
    }
    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        (**self).read_at_into(path, offset, dst)
    }
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        (**self).write_at(path, offset, data)
    }
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        (**self).mkdir(path, opts)
    }
    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        (**self).readdir(path)
    }
    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        (**self).rmdir(path, recursive)
    }
    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        (**self).stat(path)
    }
    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        (**self).lstat(path)
    }
    fn exists(&mut self, path: &str) -> bool {
        (**self).exists(path)
    }
    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        (**self).unlink(path)
    }
    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        (**self).rm(path, opts)
    }
    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        (**self).rename(old_path, new_path)
    }
    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        (**self).copy_file(src, dst)
    }
    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        (**self).chmod(path, mode)
    }
    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        (**self).utimes(path, atime_ms, mtime_ms)
    }
    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        (**self).symlink(target, link_path)
    }
    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        (**self).readlink(path)
    }
    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        (**self).realpath(path)
    }
    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        (**self).link(existing_path, new_path)
    }
    fn begin_tx(&mut self) -> VfsResult<()> {
        (**self).begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        (**self).commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        (**self).rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        (**self).snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        (**self).list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        (**self).rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        (**self).diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        (**self).delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> VfsResult<i64> {
        (**self).get_rev()
    }
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        (**self).get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<GcResult> {
        (**self).gc()
    }
    fn supports_inode(&self) -> bool {
        (**self).supports_inode()
    }
    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        (**self).open_inode(path, follow_last)
    }
    fn close_inode(&mut self, ino: i64) {
        (**self).close_inode(ino)
    }
    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        (**self).stat_inode(ino)
    }
    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        (**self).read_inode_at(ino, offset, length)
    }
    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        (**self).read_inode_at_into(ino, offset, dst)
    }
    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        (**self).write_inode_at(ino, offset, data)
    }
    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        (**self).append_inode(ino, data)
    }
    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        (**self).truncate_inode(ino, length)
    }
    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        (**self).readdir_inode(ino)
    }
}

/// Panic-free shared `Arc<Mutex<V>>` adapter implementing [`Vfs`] so a mount table,
/// policy wrapper, and session coordinator can share the exact same live VFS instance.
pub struct SharedVfsHandle<V: Vfs>(pub Arc<Mutex<V>>);

impl<V: Vfs> Clone for SharedVfsHandle<V> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<V: Vfs> SharedVfsHandle<V> {
    fn lock_inner(&self) -> VfsResult<MutexGuard<'_, V>> {
        self.0
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "shared VFS lock poisoned"))
    }
}

impl<V: Vfs> Vfs for SharedVfsHandle<V> {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        self.lock_inner()?.read_file(path)
    }
    fn read_text_file(&mut self, path: &str) -> VfsResult<String> {
        self.lock_inner()?.read_text_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        self.lock_inner()?.write_file(path, data, opts)
    }
    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.lock_inner()?.append_file(path, data)
    }
    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        self.lock_inner()?.truncate(path, length)
    }
    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.lock_inner()?.read_at(path, offset, length)
    }
    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.lock_inner()?.read_at_into(path, offset, dst)
    }
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.lock_inner()?.write_at(path, offset, data)
    }
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        self.lock_inner()?.mkdir(path, opts)
    }
    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        self.lock_inner()?.readdir(path)
    }
    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        self.lock_inner()?.rmdir(path, recursive)
    }
    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.lock_inner()?.stat(path)
    }
    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.lock_inner()?.lstat(path)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.0.lock().map(|mut g| g.exists(path)).unwrap_or(false)
    }
    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        self.lock_inner()?.unlink(path)
    }
    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        self.lock_inner()?.rm(path, opts)
    }
    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        self.lock_inner()?.rename(old_path, new_path)
    }
    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.lock_inner()?.copy_file(src, dst)
    }
    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        self.lock_inner()?.chmod(path, mode)
    }
    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        self.lock_inner()?.utimes(path, atime_ms, mtime_ms)
    }
    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        self.lock_inner()?.symlink(target, link_path)
    }
    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        self.lock_inner()?.readlink(path)
    }
    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        self.lock_inner()?.realpath(path)
    }
    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        self.lock_inner()?.link(existing_path, new_path)
    }
    fn begin_tx(&mut self) -> VfsResult<()> {
        self.lock_inner()?.begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        self.lock_inner()?.commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.lock_inner()?.rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        self.lock_inner()?.snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        self.lock_inner()?.list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.lock_inner()?.rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        self.lock_inner()?.diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.lock_inner()?.delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> VfsResult<i64> {
        self.lock_inner()?.get_rev()
    }
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        self.lock_inner()?.get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<GcResult> {
        self.lock_inner()?.gc()
    }
    fn supports_inode(&self) -> bool {
        self.0.lock().map(|g| g.supports_inode()).unwrap_or(false)
    }
    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        self.lock_inner()?.open_inode(path, follow_last)
    }
    fn close_inode(&mut self, ino: i64) {
        if let Ok(mut g) = self.0.lock() {
            g.close_inode(ino);
        }
    }
    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        self.lock_inner()?.stat_inode(ino)
    }
    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.lock_inner()?.read_inode_at(ino, offset, length)
    }
    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.lock_inner()?.read_inode_at_into(ino, offset, dst)
    }
    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.lock_inner()?.write_inode_at(ino, offset, data)
    }
    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        self.lock_inner()?.append_inode(ino, data)
    }
    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        self.lock_inner()?.truncate_inode(ino, length)
    }
    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        self.lock_inner()?.readdir_inode(ino)
    }
}
