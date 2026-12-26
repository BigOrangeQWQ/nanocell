use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::{
    Arc, LockResult, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard,
};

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

/// Result of a single-pass, non-recursive path probe (`Vfs::probe_path`).
///
/// Enables layered VFS wrappers (`PolicyVfs`, `MountVfs`, `OverlayVfs`) to resolve
/// paths in $O(D)$ total steps instead of re-walking prefixes $O(D^2)\sim O(D^5)$ times.
#[derive(Debug, Clone)]
pub enum PathResolveOutcome {
    /// No symlink needing expansion was encountered along the probed path.
    /// `stat` is `Some` if the target exists, or `None` if the target or an intermediate
    /// directory does not exist (`ENOENT`).
    Direct { stat: Option<VfsStat> },
    /// A symlink requiring expansion was encountered along the path (either an intermediate
    /// component, or the leaf component when `follow_last == true`).
    Symlink {
        /// Normalized path of the symlink itself (relative to this VFS).
        link_path: String,
        /// Target string stored in the symlink (or resolved overlay-relative target when
        /// `mount_local == true`).
        target: String,
        /// Remaining unconsumed normalized path tail after the symlink (no leading `/`; empty if leaf).
        remaining: String,
        /// When `true`, an absolute `target` is relative to this VFS's mount root (e.g. a host
        /// lower-layer absolute symlink inside `OverlayVfs`) rather than the global `MountVfs` root.
        mount_local: bool,
    },
    /// A non-directory component was encountered before the end of the path (`ENOTDIR`).
    NotDir {
        /// Normalized path of the non-directory component (relative to this VFS).
        at_path: String,
    },
}

/// Synchronous POSIX-oriented VFS contract.
pub trait Vfs: Send + Sync {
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
    /// Zero-copy server-side file clone (reflink / CAS metadata clone when supported by the
    /// backend), creating or replacing `dst` with `src`'s content and mode and returning the
    /// number of logical bytes cloned.
    ///
    /// Default fallback uses `stat(src)` + `copy_file(src, dst)` so external `Vfs`
    /// implementations continue compiling and working with zero changes.
    fn copy_file_reflink(&mut self, src: &str, dst: &str) -> VfsResult<u64> {
        let st = self.stat(src)?;
        if st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "cannot copyFile a directory")
                    .with_path(src)
                    .with_syscall("copyFileReflink"),
            );
        }
        self.copy_file(src, dst)?;
        Ok(st.size)
    }
    /// Server-side byte-range copy between two existing regular files (matching POSIX/Linux
    /// `copy_file_range(2)` semantics), returning the number of bytes copied (`0` at/past EOF).
    ///
    /// Backends with content-addressed or chunked CoW storage (`SqliteVfs`, `MemoryVfs`)
    /// clone whole files and chunk-aligned ranges in O(1) metadata / `Arc` operations without
    /// copying payload bytes. Default fallback streams 64 KiB chunks via `read_at_into`/`write_at`.
    fn copy_file_range(
        &mut self,
        src: &str,
        src_off: u64,
        dst: &str,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        let src_st = self.stat(src)?;
        if src_st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(src)
                    .with_syscall("copyFileRange"),
            );
        }
        let dst_st = self.stat(dst)?;
        if dst_st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(dst)
                    .with_syscall("copyFileRange"),
            );
        }
        if len == 0 || src_off >= src_st.size {
            let _ = self.write_at(dst, dst_off, &[])?;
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
        if src_st.ino == dst_st.ino && src_st.ino > 0 {
            let src_end = src_off + to_copy;
            if src_end > dst_off && src_off < dst_end {
                return Err(VfsError::new(
                    VfsErrorCode::Einval,
                    "overlapping copy_file_range on same file",
                )
                .with_path(dst)
                .with_syscall("copyFileRange"));
            }
        }
        let mut buf = vec![0u8; (to_copy as usize).min(64 * 1024)];
        let mut copied = 0u64;
        while copied < to_copy {
            let step = ((to_copy - copied) as usize).min(buf.len());
            let n = self.read_at_into(src, src_off + copied, &mut buf[..step])?;
            if n == 0 {
                break;
            }
            let mut written = 0usize;
            while written < n {
                let w = self.write_at(
                    dst,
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
    /// Inode-level server-side byte-range copy between two open regular-file inode handles
    /// (preserving open-unlink semantics and enabling O(1) CAS/CoW chunk cloning without path
    /// re-resolution).
    fn copy_inode_range(
        &mut self,
        src_ino: i64,
        src_off: u64,
        dst_ino: i64,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        if !self.supports_inode() {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "VFS does not support inode handles",
            )
            .with_syscall("copyInodeRange"));
        }
        let src_st = self.stat_inode(src_ino)?;
        if src_st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_syscall("copyInodeRange"),
            );
        }
        let dst_st = self.stat_inode(dst_ino)?;
        if dst_st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_syscall("copyInodeRange"),
            );
        }
        if len == 0 || src_off >= src_st.size {
            let _ = self.write_inode_at(dst_ino, dst_off, &[])?;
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
        if src_ino == dst_ino || (src_st.ino == dst_st.ino && src_st.ino > 0) {
            let src_end = src_off + to_copy;
            if src_end > dst_off && src_off < dst_end {
                return Err(VfsError::new(
                    VfsErrorCode::Einval,
                    "overlapping copy_inode_range on same file",
                )
                .with_syscall("copyInodeRange"));
            }
        }
        let mut buf = vec![0u8; (to_copy as usize).min(64 * 1024)];
        let mut copied = 0u64;
        while copied < to_copy {
            let step = ((to_copy - copied) as usize).min(buf.len());
            let n = self.read_inode_at_into(src_ino, src_off + copied, &mut buf[..step])?;
            if n == 0 {
                break;
            }
            let mut written = 0usize;
            while written < n {
                let w = self.write_inode_at(
                    dst_ino,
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

    /// Returns `true` if this VFS backend may contain symlinks that resolve outside its own
    /// mount root (requiring `MountVfs` to run a cross-mount `probe_path` pass before dispatching).
    /// Backends whose symlinks are strictly mount-local (`HostRoVfs`, untouched `OverlayVfs`) or
    /// that currently contain zero symlinks (`MemoryVfs`, `SqliteVfs`) return `false` to skip
    /// redundant double path traversal in `MountVfs`.
    #[inline]
    fn may_have_cross_mount_symlinks(&self) -> bool {
        true
    }

    /// Returns `true` if this VFS backend may contain ANY symlinks (including mount-local
    /// host symlinks in `HostRoVfs` / `OverlayVfs`). Backends that accurately track zero
    /// symlinks (`MemoryVfs`, `SqliteVfs`) return `false` when no symlinks exist so
    /// `MountVfs` can safely skip probing clean virtual ancestor spans.
    #[inline]
    fn may_have_any_symlinks(&self) -> bool {
        true
    }

    /// Returns `true` when this VFS guarantees that neither any ancestor of `norm_prefix`
    /// nor any symlink reachable under `norm_prefix` can resolve outside `norm_prefix`
    /// (and no ancestor segment above `norm_prefix` can produce a `NotDir` error).
    /// Allows `PolicyVfs` to skip redundant `probe_path` walks on uniform policy subtrees.
    #[inline]
    fn is_symlink_confined_to_prefix(&self, _norm_prefix: &str) -> bool {
        false
    }

    /// Returns `true` when this VFS guarantees that zero symlinks exist along `norm_path`
    /// (across all mounts traversed by `norm_path` and their ancestor spans).
    /// Allows `PolicyVfs` to skip redundant `probe_path` / `probe_path_shared` walks when
    /// no non-root ancestor of `norm_path` has effective access `Deny`.
    #[inline]
    fn path_has_no_symlinks(&self, _norm_path: &str) -> bool {
        false
    }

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
    /// Open an inode with declared intent (`read`, `write`), allowing policy wrappers
    /// to check access and open the underlying handle in a single pass.
    fn open_inode_with_mode(
        &mut self,
        path: &str,
        follow_last: bool,
        _read: bool,
        _write: bool,
    ) -> VfsResult<i64> {
        self.open_inode(path, follow_last)
    }
    /// Open an inode and return `(ino, VfsStat)` in a single path resolution pass.
    fn open_inode_with_stat(
        &mut self,
        path: &str,
        follow_last: bool,
        read: bool,
        write: bool,
    ) -> VfsResult<(i64, VfsStat)> {
        let ino = self.open_inode_with_mode(path, follow_last, read, write)?;
        match self.stat_inode(ino) {
            Ok(st) => Ok((ino, st)),
            Err(e) => {
                self.close_inode(ino);
                Err(e)
            }
        }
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
    /// Concurrent read-only inode read callable under a shared `&self` (`RwLock` read lock).
    /// Returns `Ok(Some(n))` when served concurrently without requiring `&mut self`,
    /// or `Ok(None)` if the backend requires an exclusive `&mut self` fallback.
    fn read_inode_at_into_shared(
        &self,
        _ino: i64,
        _offset: u64,
        _dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        Ok(None)
    }
    /// Concurrent read-only inode stat callable under a shared `&self` (`RwLock` read lock).
    fn stat_inode_shared(&self, _ino: i64) -> VfsResult<Option<VfsStat>> {
        Ok(None)
    }
    /// Concurrent read-only path `stat` callable under a shared `&self` (`RwLock` read lock).
    /// Returns `Ok(Some(stat))` when served concurrently, or `Ok(None)` to fall back to `&mut self`.
    fn stat_shared(&self, _path: &str) -> VfsResult<Option<VfsStat>> {
        Ok(None)
    }
    /// Concurrent read-only path `lstat` callable under a shared `&self` (`RwLock` read lock).
    fn lstat_shared(&self, _path: &str) -> VfsResult<Option<VfsStat>> {
        Ok(None)
    }
    /// Concurrent read-only path `exists` callable under a shared `&self` (`RwLock` read lock).
    fn exists_shared(&self, _path: &str) -> Option<bool> {
        None
    }
    /// Concurrent read-only `readdir` callable under a shared `&self` (`RwLock` read lock).
    fn readdir_shared(&self, _path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        Ok(None)
    }
    /// Concurrent read-only `readlink` callable under a shared `&self` (`RwLock` read lock).
    fn readlink_shared(&self, _path: &str) -> VfsResult<Option<String>> {
        Ok(None)
    }
    /// Concurrent read-only `read_at_into` callable under a shared `&self` (`RwLock` read lock).
    fn read_at_into_shared(
        &self,
        _path: &str,
        _offset: u64,
        _dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        Ok(None)
    }
    /// Concurrent read-only `read_file` callable under a shared `&self` (`RwLock` read lock).
    fn read_file_shared(&self, _path: &str) -> VfsResult<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Single-pass `&self` counterpart to [`Vfs::probe_path`], enabling `PolicyVfs` and
    /// `MountVfs` to resolve deep paths under `RwLock::read()` in $O(D)$ instead of $O(D^2)$.
    /// Returns `Ok(None)` if the backend requires an exclusive `&mut self` fallback.
    fn probe_path_shared(
        &self,
        _norm_path: &str,
        _follow_last: bool,
    ) -> VfsResult<Option<PathResolveOutcome>> {
        Ok(None)
    }
    /// Concurrent `read_at_into` on an already-normalized path just verified symlink-free
    /// (`PathResolveOutcome::Direct`) by [`Vfs::probe_path_shared`], allowing host-backed
    /// layers (`HostRoVfs`, clean `OverlayVfs`) to skip a redundant second ancestor `lstat` walk
    /// while still enforcing leaf `O_NOFOLLOW` safety.
    fn read_at_into_probed_shared(
        &self,
        norm_path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        self.read_at_into_shared(norm_path, offset, dst)
    }
    /// Concurrent `read_file` on an already-normalized path just verified symlink-free by
    /// [`Vfs::probe_path_shared`].
    fn read_file_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<u8>>> {
        self.read_file_shared(norm_path)
    }
    /// Concurrent `readdir` on an already-normalized directory path just verified symlink-free
    /// by [`Vfs::probe_path_shared`].
    fn readdir_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        self.readdir_shared(norm_path)
    }
    /// Concurrent read-only revision query callable under a shared `&self` (`RwLock` read lock).
    fn get_rev_shared(&self) -> VfsResult<Option<i64>> {
        Ok(None)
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

    /// Single-pass path probe that walks an already-normalized absolute path (`norm_path`)
    /// from `/` without expanding symlinks internally, stopping at the first symlink that
    /// requires expansion (any intermediate symlink, or the leaf symlink when `follow_last == true`).
    ///
    /// Default implementation falls back to prefix-by-prefix `lstat`/`readlink` so custom
    /// `Vfs` implementations keep working without changes; built-in VFS backends override
    /// this for strict $O(D)$ path resolution.
    fn probe_path(&mut self, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> {
        if norm_path == "/" {
            return match self.lstat("/") {
                Ok(st) => Ok(PathResolveOutcome::Direct { stat: Some(st) }),
                Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                    Ok(PathResolveOutcome::Direct { stat: None })
                }
                Err(e) => Err(e),
            };
        }
        let mut acc = String::with_capacity(norm_path.len());
        let mut rest = &norm_path[1..];
        let mut last_stat = None;
        while !rest.is_empty() {
            let (part, remaining) = crate::path::next_segment(rest);
            let is_last = remaining.is_empty();
            acc.push('/');
            acc.push_str(part);
            match self.lstat(&acc) {
                Ok(lst) => {
                    if lst.file_type == FileType::Symlink && (!is_last || follow_last) {
                        let target = self.readlink(&acc)?;
                        return Ok(PathResolveOutcome::Symlink {
                            link_path: acc,
                            target,
                            remaining: remaining.to_string(),
                            mount_local: false,
                        });
                    }
                    if lst.file_type != FileType::Dir && !is_last {
                        return Ok(PathResolveOutcome::NotDir { at_path: acc });
                    }
                    if is_last {
                        last_stat = Some(lst);
                    }
                }
                Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                    return Ok(PathResolveOutcome::Direct { stat: None });
                }
                Err(e) if e.is_code(VfsErrorCode::Enotdir) => {
                    return Ok(PathResolveOutcome::NotDir {
                        at_path: crate::path::split_normalized_parent(&acc).0.to_string(),
                    });
                }
                Err(e) => return Err(e),
            }
            rest = remaining;
        }
        Ok(PathResolveOutcome::Direct { stat: last_stat })
    }

    /// Clear any single-use path-resolution hint cached by the most recent `probe_path` call.
    /// Wrappers (`PolicyVfs`, `MountVfs`) call this whenever a `probe_path` result is consumed
    /// early (e.g. `stat`/`lstat`/`exists` returning the probed `VfsStat`, or a denied check)
    /// so no hint ever persists across independent VFS operations.
    #[inline]
    fn reset_probe_hint(&mut self) {}

    /// Enter a transient scoped OS directory-fd cache (reference-counted, e.g. for the duration
    /// of one WASI command invocation). Allows host-backed VFS layers to use `openat` / `fstatat`
    /// on recently verified parent directories without repeating O(D) ancestor `lstat` syscalls.
    #[inline]
    fn enter_dir_cache_scope(&mut self) {}

    /// Exit a transient scoped OS directory-fd cache. When the outermost scope exits, all cached
    /// directory file descriptors are immediately closed so zero OS fds leak across idle periods.
    #[inline]
    fn exit_dir_cache_scope(&mut self) {}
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

/// Summary fields needed to diff two sorted VFS trees.
pub(crate) struct DiffNodeSummary {
    pub file_type: FileType,
    pub mode: u32,
    pub size: u64,
    pub hash: Option<String>,
}

/// O(N + M) two-pointer merge diff over two sorted `BTreeMap` trees (zero key `HashSet`/sort).
pub(crate) fn diff_sorted_trees<T>(
    from: &BTreeMap<String, T>,
    to: &BTreeMap<String, T>,
    summarize: impl Fn(&T) -> DiffNodeSummary,
) -> Vec<DiffEntry> {
    let mut from_it = from.iter().peekable();
    let mut to_it = to.iter().peekable();
    let mut out = Vec::new();
    let push_deleted = |out: &mut Vec<DiffEntry>, p: &String, o: DiffNodeSummary| {
        out.push(DiffEntry {
            path: p.clone(),
            kind: DiffKind::Deleted,
            file_type: o.file_type,
            old_size: Some(o.size),
            new_size: None,
            old_hash: Some(o.hash),
            new_hash: None,
        });
    };
    let push_added = |out: &mut Vec<DiffEntry>, p: &String, n: DiffNodeSummary| {
        out.push(DiffEntry {
            path: p.clone(),
            kind: DiffKind::Added,
            file_type: n.file_type,
            old_size: None,
            new_size: Some(n.size),
            old_hash: None,
            new_hash: Some(n.hash),
        });
    };

    while let Some(ord) = match (from_it.peek(), to_it.peek()) {
        (Some(&(fk, _)), Some(&(tk, _))) => Some(fk.cmp(tk)),
        (Some(_), None) => Some(Ordering::Less),
        (None, Some(_)) => Some(Ordering::Greater),
        (None, None) => None,
    } {
        match ord {
            Ordering::Less => {
                if let Some((p, o)) = from_it.next() {
                    push_deleted(&mut out, p, summarize(o));
                }
            }
            Ordering::Greater => {
                if let Some((p, n)) = to_it.next() {
                    push_added(&mut out, p, summarize(n));
                }
            }
            Ordering::Equal => {
                if let (Some((p, o)), Some((_, n))) = (from_it.next(), to_it.next()) {
                    let (o, n) = (summarize(o), summarize(n));
                    if o.file_type != n.file_type
                        || o.hash != n.hash
                        || o.mode != n.mode
                        || o.size != n.size
                    {
                        out.push(DiffEntry {
                            path: p.clone(),
                            kind: DiffKind::Modified,
                            file_type: n.file_type,
                            old_size: Some(o.size),
                            new_size: Some(n.size),
                            old_hash: Some(o.hash),
                            new_hash: Some(n.hash),
                        });
                    }
                }
            }
        }
    }
    out
}

/// Delegate transaction, snapshot, revision, and GC methods of [`Vfs`] to an inner target.
#[macro_export]
#[doc(hidden)]
macro_rules! delegate_vfs_tx_and_snapshot {
    ($self_ident:ident => $target:expr) => {
        fn begin_tx(&mut $self_ident) -> $crate::error::VfsResult<()> {
            ($target).begin_tx()
        }
        fn commit_tx(&mut $self_ident) -> $crate::error::VfsResult<()> {
            ($target).commit_tx()
        }
        fn rollback_tx(&mut $self_ident) -> $crate::error::VfsResult<()> {
            ($target).rollback_tx()
        }
        fn snapshot(&mut $self_ident, name: Option<&str>) -> $crate::error::VfsResult<$crate::types::SnapshotInfo> {
            ($target).snapshot(name)
        }
        fn list_snapshots(&mut $self_ident) -> $crate::error::VfsResult<Vec<$crate::types::SnapshotInfo>> {
            ($target).list_snapshots()
        }
        fn rollback(&mut $self_ident, snapshot_id: &str) -> $crate::error::VfsResult<()> {
            ($target).rollback(snapshot_id)
        }
        fn diff(
            &mut $self_ident,
            from_snapshot_id: &str,
            to_snapshot_id: Option<&str>,
        ) -> $crate::error::VfsResult<Vec<$crate::types::DiffEntry>> {
            ($target).diff(from_snapshot_id, to_snapshot_id)
        }
        fn delete_snapshot(&mut $self_ident, snapshot_id: &str) -> $crate::error::VfsResult<()> {
            ($target).delete_snapshot(snapshot_id)
        }
        fn get_rev(&mut $self_ident) -> $crate::error::VfsResult<i64> {
            ($target).get_rev()
        }
        fn get_changes_since(&mut $self_ident, rev: i64) -> $crate::error::VfsResult<Vec<$crate::types::VfsChange>> {
            ($target).get_changes_since(rev)
        }
        fn gc(&mut $self_ident) -> $crate::error::VfsResult<$crate::types::GcResult> {
            ($target).gc()
        }
    };
}

/// Delegate all `VfsResult`-returning methods of [`Vfs`] to an inner target expression.
macro_rules! delegate_vfs_methods {
    ($self_ident:ident => $target:expr) => {
        fn read_file(&mut $self_ident, path: &str) -> VfsResult<Vec<u8>> {
            ($target).read_file(path)
        }
        fn read_text_file(&mut $self_ident, path: &str) -> VfsResult<String> {
            ($target).read_text_file(path)
        }
        fn write_file(&mut $self_ident, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
            ($target).write_file(path, data, opts)
        }
        fn append_file(&mut $self_ident, path: &str, data: &[u8]) -> VfsResult<()> {
            ($target).append_file(path, data)
        }
        fn truncate(&mut $self_ident, path: &str, length: u64) -> VfsResult<()> {
            ($target).truncate(path, length)
        }
        fn read_at(&mut $self_ident, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
            ($target).read_at(path, offset, length)
        }
        fn read_at_into(&mut $self_ident, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
            ($target).read_at_into(path, offset, dst)
        }
        fn write_at(&mut $self_ident, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
            ($target).write_at(path, offset, data)
        }
        fn mkdir(&mut $self_ident, path: &str, opts: MkdirOptions) -> VfsResult<()> {
            ($target).mkdir(path, opts)
        }
        fn readdir(&mut $self_ident, path: &str) -> VfsResult<Vec<VfsDirent>> {
            ($target).readdir(path)
        }
        fn rmdir(&mut $self_ident, path: &str, recursive: bool) -> VfsResult<()> {
            ($target).rmdir(path, recursive)
        }
        fn stat(&mut $self_ident, path: &str) -> VfsResult<VfsStat> {
            ($target).stat(path)
        }
        fn lstat(&mut $self_ident, path: &str) -> VfsResult<VfsStat> {
            ($target).lstat(path)
        }
        fn unlink(&mut $self_ident, path: &str) -> VfsResult<()> {
            ($target).unlink(path)
        }
        fn rm(&mut $self_ident, path: &str, opts: RmOptions) -> VfsResult<()> {
            ($target).rm(path, opts)
        }
        fn rename(&mut $self_ident, old_path: &str, new_path: &str) -> VfsResult<()> {
            ($target).rename(old_path, new_path)
        }
        fn copy_file(&mut $self_ident, src: &str, dst: &str) -> VfsResult<()> {
            ($target).copy_file(src, dst)
        }
        fn copy_file_reflink(&mut $self_ident, src: &str, dst: &str) -> VfsResult<u64> {
            ($target).copy_file_reflink(src, dst)
        }
        fn copy_file_range(
            &mut $self_ident,
            src: &str,
            src_off: u64,
            dst: &str,
            dst_off: u64,
            len: u64,
        ) -> VfsResult<u64> {
            ($target).copy_file_range(src, src_off, dst, dst_off, len)
        }
        fn copy_inode_range(
            &mut $self_ident,
            src_ino: i64,
            src_off: u64,
            dst_ino: i64,
            dst_off: u64,
            len: u64,
        ) -> VfsResult<u64> {
            ($target).copy_inode_range(src_ino, src_off, dst_ino, dst_off, len)
        }
        fn chmod(&mut $self_ident, path: &str, mode: u32) -> VfsResult<()> {
            ($target).chmod(path, mode)
        }
        fn utimes(&mut $self_ident, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
            ($target).utimes(path, atime_ms, mtime_ms)
        }
        fn symlink(&mut $self_ident, target: &str, link_path: &str) -> VfsResult<()> {
            ($target).symlink(target, link_path)
        }
        fn readlink(&mut $self_ident, path: &str) -> VfsResult<String> {
            ($target).readlink(path)
        }
        fn realpath(&mut $self_ident, path: &str) -> VfsResult<String> {
            ($target).realpath(path)
        }
        fn link(&mut $self_ident, existing_path: &str, new_path: &str) -> VfsResult<()> {
            ($target).link(existing_path, new_path)
        }
        $crate::delegate_vfs_tx_and_snapshot!($self_ident => $target);
        fn open_inode(&mut $self_ident, path: &str, follow_last: bool) -> VfsResult<i64> {
            ($target).open_inode(path, follow_last)
        }
        fn open_inode_with_mode(
            &mut $self_ident,
            path: &str,
            follow_last: bool,
            read: bool,
            write: bool,
        ) -> VfsResult<i64> {
            ($target).open_inode_with_mode(path, follow_last, read, write)
        }
        fn open_inode_with_stat(
            &mut $self_ident,
            path: &str,
            follow_last: bool,
            read: bool,
            write: bool,
        ) -> VfsResult<(i64, VfsStat)> {
            ($target).open_inode_with_stat(path, follow_last, read, write)
        }
        fn stat_inode(&mut $self_ident, ino: i64) -> VfsResult<VfsStat> {
            ($target).stat_inode(ino)
        }
        fn read_inode_at(&mut $self_ident, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
            ($target).read_inode_at(ino, offset, length)
        }
        fn read_inode_at_into(&mut $self_ident, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
            ($target).read_inode_at_into(ino, offset, dst)
        }
        fn write_inode_at(&mut $self_ident, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
            ($target).write_inode_at(ino, offset, data)
        }
        fn append_inode(&mut $self_ident, ino: i64, data: &[u8]) -> VfsResult<usize> {
            ($target).append_inode(ino, data)
        }
        fn truncate_inode(&mut $self_ident, ino: i64, length: u64) -> VfsResult<()> {
            ($target).truncate_inode(ino, length)
        }
        fn readdir_inode(&mut $self_ident, ino: i64) -> VfsResult<Vec<VfsDirent>> {
            ($target).readdir_inode(ino)
        }
        fn probe_path(&mut $self_ident, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> {
            ($target).probe_path(norm_path, follow_last)
        }
    };
}

impl Vfs for Box<dyn Vfs> {
    delegate_vfs_methods!(self => **self);

    fn may_have_cross_mount_symlinks(&self) -> bool {
        (**self).may_have_cross_mount_symlinks()
    }
    fn may_have_any_symlinks(&self) -> bool {
        (**self).may_have_any_symlinks()
    }
    fn is_symlink_confined_to_prefix(&self, norm_prefix: &str) -> bool {
        (**self).is_symlink_confined_to_prefix(norm_prefix)
    }
    fn path_has_no_symlinks(&self, norm_path: &str) -> bool {
        (**self).path_has_no_symlinks(norm_path)
    }
    fn exists(&mut self, path: &str) -> bool {
        (**self).exists(path)
    }
    fn supports_inode(&self) -> bool {
        (**self).supports_inode()
    }
    fn read_inode_at_into_shared(
        &self,
        ino: i64,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        (**self).read_inode_at_into_shared(ino, offset, dst)
    }
    fn stat_inode_shared(&self, ino: i64) -> VfsResult<Option<VfsStat>> {
        (**self).stat_inode_shared(ino)
    }
    fn stat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        (**self).stat_shared(path)
    }
    fn lstat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        (**self).lstat_shared(path)
    }
    fn exists_shared(&self, path: &str) -> Option<bool> {
        (**self).exists_shared(path)
    }
    fn readdir_shared(&self, path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        (**self).readdir_shared(path)
    }
    fn readlink_shared(&self, path: &str) -> VfsResult<Option<String>> {
        (**self).readlink_shared(path)
    }
    fn read_at_into_shared(
        &self,
        path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        (**self).read_at_into_shared(path, offset, dst)
    }
    fn read_file_shared(&self, path: &str) -> VfsResult<Option<Vec<u8>>> {
        (**self).read_file_shared(path)
    }
    fn probe_path_shared(
        &self,
        norm_path: &str,
        follow_last: bool,
    ) -> VfsResult<Option<PathResolveOutcome>> {
        (**self).probe_path_shared(norm_path, follow_last)
    }
    fn read_at_into_probed_shared(
        &self,
        norm_path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        (**self).read_at_into_probed_shared(norm_path, offset, dst)
    }
    fn read_file_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<u8>>> {
        (**self).read_file_probed_shared(norm_path)
    }
    fn readdir_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        (**self).readdir_probed_shared(norm_path)
    }
    fn get_rev_shared(&self) -> VfsResult<Option<i64>> {
        (**self).get_rev_shared()
    }
    fn close_inode(&mut self, ino: i64) {
        (**self).close_inode(ino)
    }
    fn reset_probe_hint(&mut self) {
        (**self).reset_probe_hint()
    }
    fn enter_dir_cache_scope(&mut self) {
        (**self).enter_dir_cache_scope()
    }
    fn exit_dir_cache_scope(&mut self) {
        (**self).exit_dir_cache_scope()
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
    delegate_vfs_methods!(self => self.lock_inner()?);

    fn may_have_cross_mount_symlinks(&self) -> bool {
        self.0
            .lock()
            .map(|g| g.may_have_cross_mount_symlinks())
            .unwrap_or(true)
    }
    fn may_have_any_symlinks(&self) -> bool {
        self.0
            .lock()
            .map(|g| g.may_have_any_symlinks())
            .unwrap_or(true)
    }
    fn is_symlink_confined_to_prefix(&self, norm_prefix: &str) -> bool {
        self.0
            .lock()
            .map(|g| g.is_symlink_confined_to_prefix(norm_prefix))
            .unwrap_or(false)
    }
    fn path_has_no_symlinks(&self, norm_path: &str) -> bool {
        self.0
            .lock()
            .map(|g| g.path_has_no_symlinks(norm_path))
            .unwrap_or(false)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.0.lock().map(|mut g| g.exists(path)).unwrap_or(false)
    }
    fn supports_inode(&self) -> bool {
        self.0.lock().map(|g| g.supports_inode()).unwrap_or(false)
    }
    fn read_inode_at_into_shared(
        &self,
        ino: i64,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        self.lock_inner()?
            .read_inode_at_into_shared(ino, offset, dst)
    }
    fn stat_inode_shared(&self, ino: i64) -> VfsResult<Option<VfsStat>> {
        self.lock_inner()?.stat_inode_shared(ino)
    }
    fn stat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        self.lock_inner()?.stat_shared(path)
    }
    fn lstat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        self.lock_inner()?.lstat_shared(path)
    }
    fn exists_shared(&self, path: &str) -> Option<bool> {
        self.0.lock().ok().and_then(|g| g.exists_shared(path))
    }
    fn readdir_shared(&self, path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        self.lock_inner()?.readdir_shared(path)
    }
    fn readlink_shared(&self, path: &str) -> VfsResult<Option<String>> {
        self.lock_inner()?.readlink_shared(path)
    }
    fn read_at_into_shared(
        &self,
        path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        self.lock_inner()?.read_at_into_shared(path, offset, dst)
    }
    fn read_file_shared(&self, path: &str) -> VfsResult<Option<Vec<u8>>> {
        self.lock_inner()?.read_file_shared(path)
    }
    fn probe_path_shared(
        &self,
        norm_path: &str,
        follow_last: bool,
    ) -> VfsResult<Option<PathResolveOutcome>> {
        self.lock_inner()?.probe_path_shared(norm_path, follow_last)
    }
    fn read_at_into_probed_shared(
        &self,
        norm_path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        self.lock_inner()?
            .read_at_into_probed_shared(norm_path, offset, dst)
    }
    fn read_file_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<u8>>> {
        self.lock_inner()?.read_file_probed_shared(norm_path)
    }
    fn readdir_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        self.lock_inner()?.readdir_probed_shared(norm_path)
    }
    fn get_rev_shared(&self) -> VfsResult<Option<i64>> {
        self.lock_inner()?.get_rev_shared()
    }
    fn close_inode(&mut self, ino: i64) {
        if let Ok(mut g) = self.0.lock() {
            g.close_inode(ino);
        }
    }
    fn reset_probe_hint(&mut self) {
        if let Ok(mut g) = self.0.lock() {
            g.reset_probe_hint();
        }
    }
    fn enter_dir_cache_scope(&mut self) {
        if let Ok(mut g) = self.0.lock() {
            g.enter_dir_cache_scope();
        }
    }
    fn exit_dir_cache_scope(&mut self) {
        if let Ok(mut g) = self.0.lock() {
            g.exit_dir_cache_scope();
        }
    }
}

/// `RwLock`-backed synchronization wrapper for VFS handles exposing `.lock()` (delegating to
/// `.write()` for 100% source compatibility with `Mutex::lock()`), plus `.read()` and `.write()`
/// for concurrent multi-core shared reads.
pub struct VfsRwLock<T: ?Sized>(RwLock<T>);

impl<T> VfsRwLock<T> {
    #[inline]
    pub fn new(inner: T) -> Self {
        Self(RwLock::new(inner))
    }
}

impl<T: ?Sized> VfsRwLock<T> {
    /// Acquire an exclusive write lock (source-compatible with `Mutex::lock()`).
    #[inline]
    pub fn lock(&self) -> LockResult<RwLockWriteGuard<'_, T>> {
        self.0.write()
    }

    /// Acquire an exclusive write lock.
    #[inline]
    pub fn write(&self) -> LockResult<RwLockWriteGuard<'_, T>> {
        self.0.write()
    }

    /// Acquire a shared read lock allowing concurrent multi-core reads.
    #[inline]
    pub fn read(&self) -> LockResult<RwLockReadGuard<'_, T>> {
        self.0.read()
    }
}

/// Panic-free shared `Arc<VfsRwLock<V>>` adapter implementing [`Vfs`] with concurrent
/// read-locked fast paths for [`Vfs::read_inode_at_into_shared`] and [`Vfs::stat_inode_shared`].
pub struct SharedRwVfsHandle<V: Vfs>(pub Arc<VfsRwLock<V>>);

impl<V: Vfs> Clone for SharedRwVfsHandle<V> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<V: Vfs> SharedRwVfsHandle<V> {
    fn read_inner(&self) -> VfsResult<RwLockReadGuard<'_, V>> {
        self.0
            .read()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "shared VFS rwlock poisoned"))
    }

    fn write_inner(&self) -> VfsResult<RwLockWriteGuard<'_, V>> {
        self.0
            .write()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "shared VFS rwlock poisoned"))
    }
}

impl<V: Vfs> Vfs for SharedRwVfsHandle<V> {
    delegate_vfs_methods!(self => self.write_inner()?);

    fn may_have_cross_mount_symlinks(&self) -> bool {
        self.0
            .read()
            .map(|g| g.may_have_cross_mount_symlinks())
            .unwrap_or(true)
    }
    fn may_have_any_symlinks(&self) -> bool {
        self.0
            .read()
            .map(|g| g.may_have_any_symlinks())
            .unwrap_or(true)
    }
    fn is_symlink_confined_to_prefix(&self, norm_prefix: &str) -> bool {
        self.0
            .read()
            .map(|g| g.is_symlink_confined_to_prefix(norm_prefix))
            .unwrap_or(false)
    }
    fn path_has_no_symlinks(&self, norm_path: &str) -> bool {
        self.0
            .read()
            .map(|g| g.path_has_no_symlinks(norm_path))
            .unwrap_or(false)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.0.write().map(|mut g| g.exists(path)).unwrap_or(false)
    }
    fn supports_inode(&self) -> bool {
        self.0.read().map(|g| g.supports_inode()).unwrap_or(false)
    }
    fn read_inode_at_into_shared(
        &self,
        ino: i64,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        self.read_inner()?
            .read_inode_at_into_shared(ino, offset, dst)
    }
    fn stat_inode_shared(&self, ino: i64) -> VfsResult<Option<VfsStat>> {
        self.read_inner()?.stat_inode_shared(ino)
    }
    fn stat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        self.read_inner()?.stat_shared(path)
    }
    fn lstat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        self.read_inner()?.lstat_shared(path)
    }
    fn exists_shared(&self, path: &str) -> Option<bool> {
        self.0.read().ok().and_then(|g| g.exists_shared(path))
    }
    fn readdir_shared(&self, path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        self.read_inner()?.readdir_shared(path)
    }
    fn readlink_shared(&self, path: &str) -> VfsResult<Option<String>> {
        self.read_inner()?.readlink_shared(path)
    }
    fn read_at_into_shared(
        &self,
        path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        self.read_inner()?.read_at_into_shared(path, offset, dst)
    }
    fn read_file_shared(&self, path: &str) -> VfsResult<Option<Vec<u8>>> {
        self.read_inner()?.read_file_shared(path)
    }
    fn probe_path_shared(
        &self,
        norm_path: &str,
        follow_last: bool,
    ) -> VfsResult<Option<PathResolveOutcome>> {
        self.read_inner()?.probe_path_shared(norm_path, follow_last)
    }
    fn read_at_into_probed_shared(
        &self,
        norm_path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        self.read_inner()?
            .read_at_into_probed_shared(norm_path, offset, dst)
    }
    fn read_file_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<u8>>> {
        self.read_inner()?.read_file_probed_shared(norm_path)
    }
    fn readdir_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        self.read_inner()?.readdir_probed_shared(norm_path)
    }
    fn get_rev_shared(&self) -> VfsResult<Option<i64>> {
        self.read_inner()?.get_rev_shared()
    }
    fn close_inode(&mut self, ino: i64) {
        if let Ok(mut g) = self.0.write() {
            g.close_inode(ino);
        }
    }
    fn reset_probe_hint(&mut self) {
        if let Ok(mut g) = self.0.write() {
            g.reset_probe_hint();
        }
    }
    fn enter_dir_cache_scope(&mut self) {
        if let Ok(mut g) = self.0.write() {
            g.enter_dir_cache_scope();
        }
    }
    fn exit_dir_cache_scope(&mut self) {
        if let Ok(mut g) = self.0.write() {
            g.exit_dir_cache_scope();
        }
    }
}
