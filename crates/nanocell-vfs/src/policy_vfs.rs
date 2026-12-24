use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::path::{
    is_normalized_subpath_or_equal, join_path, normalize_path, resolve_symlink_target, split_path,
};
use crate::types::{
    DiffEntry, FileType, GcResult, MkdirOptions, RmOptions, SnapshotInfo, Vfs, VfsChange,
    VfsDirent, VfsStat, WriteFileOptions, now_ms,
};

const MAX_SYMLINK_DEPTH: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FsAccessLevel {
    Rw,
    Ro,
    List,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsPolicyRule {
    pub prefix: String,
    pub access: FsAccessLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsAuditEvent {
    pub ts: i64,
    pub kind: String,
    pub path: String,
    pub op: String,
    pub reason: String,
}

pub type AuditCallback = Arc<dyn Fn(FsAuditEvent) + Send + Sync>;

pub struct PolicyVfsOptions {
    pub rules: Vec<FsPolicyRule>,
    pub default_access: FsAccessLevel,
    pub on_audit: Option<AuditCallback>,
}

impl Default for PolicyVfsOptions {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            default_access: FsAccessLevel::Rw,
            on_audit: None,
        }
    }
}

struct InodeMeta {
    lexical: String,
    path: String,
    readable: bool,
    writable: bool,
}

/// Pre-normalized, longest-prefix-sorted filesystem capability policy snapshot.
#[derive(Debug, Clone)]
pub struct CompiledFsPolicy {
    rules: Vec<FsPolicyRule>,
    default_access: FsAccessLevel,
}

impl CompiledFsPolicy {
    pub fn new(rules: Vec<FsPolicyRule>, default_access: FsAccessLevel) -> VfsResult<Self> {
        let mut normalized: Vec<FsPolicyRule> = Vec::with_capacity(rules.len());
        for r in rules {
            normalized.push(FsPolicyRule {
                prefix: normalize_path(&r.prefix)?,
                access: r.access,
            });
        }
        normalized.sort_by(|a, b| b.prefix.len().cmp(&a.prefix.len()));
        Ok(Self {
            rules: normalized,
            default_access,
        })
    }

    pub fn unrestricted() -> Self {
        Self {
            rules: Vec::new(),
            default_access: FsAccessLevel::Rw,
        }
    }

    pub fn is_unrestricted(&self) -> bool {
        self.rules.is_empty() && self.default_access == FsAccessLevel::Rw
    }

    pub fn resolve_access(&self, norm_path: &str) -> VfsResult<FsAccessLevel> {
        for rule in &self.rules {
            if is_normalized_subpath_or_equal(norm_path, &rule.prefix) {
                return Ok(rule.access);
            }
        }
        Ok(self.default_access)
    }

    pub fn resolve_explicit_access(&self, norm_path: &str) -> VfsResult<Option<FsAccessLevel>> {
        for rule in &self.rules {
            if is_normalized_subpath_or_equal(norm_path, &rule.prefix) {
                return Ok(Some(rule.access));
            }
        }
        Ok(None)
    }
}

/// Shared live capability policy cell observed immediately by all [`PolicyVfs`] views bound to it.
pub type SharedFsPolicy = Arc<RwLock<Arc<CompiledFsPolicy>>>;

/// Hardened capability-enforcing VFS wrapper implementing longest-prefix `rw` / `ro` / `deny` rules.
pub struct PolicyVfs<V: Vfs = Box<dyn Vfs>> {
    inner: V,
    policy: SharedFsPolicy,
    on_audit: Option<AuditCallback>,
    inode_access: HashMap<i64, InodeMeta>,
}

impl<V: Vfs> PolicyVfs<V> {
    pub fn new(inner: V, opts: PolicyVfsOptions) -> VfsResult<Self> {
        let compiled = CompiledFsPolicy::new(opts.rules, opts.default_access)?;
        Ok(Self {
            inner,
            policy: Arc::new(RwLock::new(Arc::new(compiled))),
            on_audit: opts.on_audit,
            inode_access: HashMap::new(),
        })
    }

    /// Construct a [`PolicyVfs`] backed by a shared live [`SharedFsPolicy`] so policy
    /// hot-updates and virtual mount changes take effect immediately for in-flight executions.
    pub fn with_shared_policy(
        inner: V,
        policy: SharedFsPolicy,
        on_audit: Option<AuditCallback>,
    ) -> Self {
        Self {
            inner,
            policy,
            on_audit,
            inode_access: HashMap::new(),
        }
    }

    fn current_policy(&self) -> Arc<CompiledFsPolicy> {
        self.policy
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|e| Arc::clone(&e.into_inner()))
    }

    pub fn inner(&self) -> &V {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut V {
        &mut self.inner
    }

    pub fn resolve_access(&self, input_path: &str) -> VfsResult<FsAccessLevel> {
        let norm = normalize_path(input_path)?;
        self.current_policy().resolve_access(&norm)
    }

    /// Returns the access level ONLY if an explicit rule matches `input_path`
    /// (ignoring `default_access`), used for virtual devices under `/dev/*`.
    pub fn resolve_explicit_access(&self, input_path: &str) -> VfsResult<Option<FsAccessLevel>> {
        let norm = normalize_path(input_path)?;
        self.current_policy().resolve_explicit_access(&norm)
    }

    fn emit_denied(&self, path: &str, op: &str, reason: &str) {
        if let Some(cb) = &self.on_audit {
            cb(FsAuditEvent {
                ts: now_ms(),
                kind: "fs.denied".to_string(),
                path: path.to_string(),
                op: op.to_string(),
                reason: reason.to_string(),
            });
        }
    }

    /// Resolve symlinks step-by-step even when the final target does not yet exist
    /// (preventing dangling-symlink write escapes into `ro` or `deny` directories).
    fn resolve_effective_path(
        &mut self,
        input_path: &str,
        follow_last: bool,
        depth: usize,
    ) -> VfsResult<String> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(
                VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                    .with_path(input_path),
            );
        }
        let norm = normalize_path(input_path)?;
        if norm == "/" {
            return Ok("/".to_string());
        }
        let parts = split_path(&norm)?;
        let mut acc = String::new();
        for (i, part) in parts.iter().enumerate() {
            let is_last = i == parts.len() - 1;
            acc.push('/');
            acc.push_str(part);
            match self.inner.lstat(&acc) {
                Ok(lst) => {
                    if lst.file_type == FileType::Symlink && (!is_last || follow_last) {
                        let target = self.inner.readlink(&acc)?;
                        let resolved_target = resolve_symlink_target(&acc, &target)?;
                        let remaining = &parts[i + 1..];
                        let next = if remaining.is_empty() {
                            resolved_target
                        } else {
                            let mut segs: Vec<&str> = Vec::with_capacity(remaining.len() + 1);
                            segs.push(&resolved_target);
                            for r in remaining {
                                segs.push(r.as_str());
                            }
                            join_path(&segs)?
                        };
                        return self.resolve_effective_path(&next, follow_last, depth + 1);
                    }
                }
                Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                    let remaining = &parts[i + 1..];
                    if remaining.is_empty() {
                        return Ok(acc);
                    }
                    let mut segs: Vec<&str> = Vec::with_capacity(remaining.len() + 1);
                    segs.push(&acc);
                    for r in remaining {
                        segs.push(r.as_str());
                    }
                    return join_path(&segs);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(acc)
    }

    fn check_path_meta(&self, norm_path: &str, op: &str) -> VfsResult<()> {
        if self.resolve_access(norm_path)? == FsAccessLevel::Deny {
            self.emit_denied(norm_path, op, "deny rule");
            return Err(VfsError::new(
                VfsErrorCode::Eacces,
                "access denied by capability policy",
            )
            .with_path(norm_path)
            .with_syscall(op));
        }
        Ok(())
    }

    fn check_path_read(&self, norm_path: &str, op: &str) -> VfsResult<()> {
        match self.resolve_access(norm_path)? {
            FsAccessLevel::Deny => {
                self.emit_denied(norm_path, op, "deny rule");
                Err(VfsError::new(
                    VfsErrorCode::Eacces,
                    "access denied by capability policy",
                )
                .with_path(norm_path)
                .with_syscall(op))
            }
            FsAccessLevel::List => {
                self.emit_denied(norm_path, op, "list-only rule");
                Err(VfsError::new(
                    VfsErrorCode::Eacces,
                    "read access denied under list-only capability policy",
                )
                .with_path(norm_path)
                .with_syscall(op))
            }
            FsAccessLevel::Ro | FsAccessLevel::Rw => Ok(()),
        }
    }

    fn check_path_write(&self, norm_path: &str, op: &str) -> VfsResult<()> {
        match self.resolve_access(norm_path)? {
            FsAccessLevel::Deny => {
                self.emit_denied(norm_path, op, "deny rule");
                Err(VfsError::new(
                    VfsErrorCode::Eacces,
                    "access denied by capability policy",
                )
                .with_path(norm_path)
                .with_syscall(op))
            }
            FsAccessLevel::List => {
                self.emit_denied(norm_path, op, "list-only rule");
                Err(VfsError::new(
                    VfsErrorCode::Erofs,
                    "write access denied under list-only capability policy",
                )
                .with_path(norm_path)
                .with_syscall(op))
            }
            FsAccessLevel::Ro => {
                self.emit_denied(norm_path, op, "read-only rule");
                Err(VfsError::new(
                    VfsErrorCode::Erofs,
                    "read-only path under capability policy",
                )
                .with_path(norm_path)
                .with_syscall(op))
            }
            FsAccessLevel::Rw => Ok(()),
        }
    }

    fn assert_meta(&mut self, path: &str, op: &str, follow_last: bool) -> VfsResult<String> {
        let lexical = normalize_path(path)?;
        if self.current_policy().is_unrestricted() {
            return Ok(lexical);
        }
        self.check_path_meta(&lexical, op)?;
        let effective = self.resolve_effective_path(&lexical, follow_last, 0)?;
        if effective != lexical {
            self.check_path_meta(&effective, op)?;
        }
        Ok(effective)
    }

    fn assert_read(&mut self, path: &str, op: &str, follow_last: bool) -> VfsResult<String> {
        let lexical = normalize_path(path)?;
        if self.current_policy().is_unrestricted() {
            return Ok(lexical);
        }
        self.check_path_read(&lexical, op)?;
        let effective = self.resolve_effective_path(&lexical, follow_last, 0)?;
        if effective != lexical {
            self.check_path_read(&effective, op)?;
        }
        Ok(effective)
    }

    fn assert_write(&mut self, path: &str, op: &str, follow_last: bool) -> VfsResult<String> {
        let lexical = normalize_path(path)?;
        if self.current_policy().is_unrestricted() {
            return Ok(lexical);
        }
        self.check_path_write(&lexical, op)?;
        let effective = self.resolve_effective_path(&lexical, follow_last, 0)?;
        if effective != lexical {
            self.check_path_write(&effective, op)?;
        }
        Ok(effective)
    }
}

impl<V: Vfs> Vfs for PolicyVfs<V> {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        self.assert_read(path, "readFile", true)?;
        self.inner.read_file(path)
    }

    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        self.assert_write(path, "writeFile", true)?;
        self.inner.write_file(path, data, opts)
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.assert_write(path, "appendFile", true)?;
        self.inner.append_file(path, data)
    }

    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        self.assert_write(path, "truncate", true)?;
        self.inner.truncate(path, length)
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.assert_read(path, "readAt", true)?;
        self.inner.read_at(path, offset, length)
    }

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.assert_read(path, "readAt", true)?;
        self.inner.read_at_into(path, offset, dst)
    }

    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.assert_write(path, "writeAt", true)?;
        self.inner.write_at(path, offset, data)
    }

    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        self.assert_write(path, "mkdir", false)?;
        self.inner.mkdir(path, opts)
    }

    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        if self.current_policy().is_unrestricted() {
            return self.inner.readdir(path);
        }
        let effective = self.assert_meta(path, "readdir", true)?;
        let entries = self.inner.readdir(path)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let child = join_path(&[&effective, &entry.name])?;
            if self.resolve_access(&child)? != FsAccessLevel::Deny {
                out.push(entry);
            }
        }
        Ok(out)
    }

    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        self.assert_write(path, "rmdir", false)?;
        self.inner.rmdir(path, recursive)
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.assert_meta(path, "stat", true)?;
        self.inner.stat(path)
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.assert_meta(path, "lstat", false)?;
        self.inner.lstat(path)
    }

    fn exists(&mut self, path: &str) -> bool {
        if self.current_policy().is_unrestricted() {
            return self.inner.exists(path);
        }
        let Ok(lexical) = normalize_path(path) else {
            return false;
        };
        if self.resolve_access(&lexical).ok() == Some(FsAccessLevel::Deny) {
            return false;
        }
        let Ok(effective) = self.resolve_effective_path(&lexical, true, 0) else {
            return false;
        };
        if self.resolve_access(&effective).ok() == Some(FsAccessLevel::Deny) {
            return false;
        }
        self.inner.exists(path)
    }

    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        self.assert_write(path, "unlink", false)?;
        self.inner.unlink(path)
    }

    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        self.assert_write(path, "rm", false)?;
        self.inner.rm(path, opts)
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        self.assert_write(old_path, "rename", false)?;
        self.assert_write(new_path, "rename", false)?;
        self.inner.rename(old_path, new_path)
    }

    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.assert_read(src, "copyFile", true)?;
        self.assert_write(dst, "copyFile", true)?;
        self.inner.copy_file(src, dst)
    }

    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        self.assert_write(path, "chmod", true)?;
        self.inner.chmod(path, mode)
    }

    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        self.assert_write(path, "utimes", true)?;
        self.inner.utimes(path, atime_ms, mtime_ms)
    }

    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        self.assert_write(link_path, "symlink", false)?;
        self.inner.symlink(target, link_path)
    }

    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        self.assert_meta(path, "readlink", false)?;
        self.inner.readlink(path)
    }

    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        if self.current_policy().is_unrestricted() {
            return self.inner.realpath(path);
        }
        self.assert_meta(path, "realpath", true)?;
        let resolved = self.inner.realpath(path)?;
        self.check_path_meta(&resolved, "realpath")?;
        Ok(resolved)
    }

    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        self.assert_read(existing_path, "link", true)?;
        self.assert_write(new_path, "link", false)?;
        self.inner.link(existing_path, new_path)
    }

    fn begin_tx(&mut self) -> VfsResult<()> {
        self.inner.begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        self.inner.commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.inner.rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        self.inner.snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        self.inner.list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.inner.rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        self.inner.diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.inner.delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> VfsResult<i64> {
        self.inner.get_rev()
    }
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        self.inner.get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<GcResult> {
        self.inner.gc()
    }

    // ==================== InodeVfs ====================

    fn supports_inode(&self) -> bool {
        self.inner.supports_inode()
    }

    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        let effective = self.assert_meta(path, "openInode", follow_last)?;
        if !self.inner.supports_inode() {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "inner VFS does not support inode handles",
            )
            .with_path(path));
        }
        let ino = self.inner.open_inode(path, follow_last)?;
        let lexical = normalize_path(path)?;
        let lex_access = self.resolve_access(&lexical)?;
        let eff_access = self.resolve_access(&effective)?;
        let readable = matches!(lex_access, FsAccessLevel::Rw | FsAccessLevel::Ro)
            && matches!(eff_access, FsAccessLevel::Rw | FsAccessLevel::Ro);
        let writable = lex_access == FsAccessLevel::Rw && eff_access == FsAccessLevel::Rw;
        self.inode_access.insert(
            ino,
            InodeMeta {
                lexical,
                path: effective,
                readable,
                writable,
            },
        );
        Ok(ino)
    }

    fn close_inode(&mut self, ino: i64) {
        self.inode_access.remove(&ino);
        if self.inner.supports_inode() {
            self.inner.close_inode(ino);
        }
    }

    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        if let Some(meta) = self.inode_access.get(&ino) {
            let lexical = meta.lexical.clone();
            let path = meta.path.clone();
            self.check_path_meta(&lexical, "statInode")?;
            if path != lexical {
                self.check_path_meta(&path, "statInode")?;
            }
        }
        self.inner.stat_inode(ino)
    }

    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        if let Some(meta) = self.inode_access.get(&ino) {
            let lexical = meta.lexical.clone();
            let path = meta.path.clone();
            let readable = meta.readable;
            if !readable {
                self.emit_denied(&path, "readInodeAt", "list-only rule");
                return Err(VfsError::new(
                    VfsErrorCode::Eacces,
                    "read access denied under list-only capability policy",
                )
                .with_path(path)
                .with_syscall("readInodeAt"));
            }
            self.check_path_read(&lexical, "readInodeAt")?;
            if path != lexical {
                self.check_path_read(&path, "readInodeAt")?;
            }
        }
        self.inner.read_inode_at(ino, offset, length)
    }

    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        if let Some(meta) = self.inode_access.get(&ino) {
            let lexical = meta.lexical.clone();
            let path = meta.path.clone();
            let readable = meta.readable;
            if !readable {
                self.emit_denied(&path, "readInodeAt", "list-only rule");
                return Err(VfsError::new(
                    VfsErrorCode::Eacces,
                    "read access denied under list-only capability policy",
                )
                .with_path(path)
                .with_syscall("readInodeAt"));
            }
            self.check_path_read(&lexical, "readInodeAt")?;
            if path != lexical {
                self.check_path_read(&path, "readInodeAt")?;
            }
        }
        self.inner.read_inode_at_into(ino, offset, dst)
    }

    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        if let Some(meta) = self.inode_access.get(&ino) {
            let lexical = meta.lexical.clone();
            let path = meta.path.clone();
            let writable = meta.writable;
            if !writable {
                self.emit_denied(&path, "writeInodeAt", "read-only inode");
                return Err(VfsError::new(
                    VfsErrorCode::Erofs,
                    "read-only path under capability policy",
                )
                .with_path(path)
                .with_syscall("writeInodeAt"));
            }
            self.check_path_write(&lexical, "writeInodeAt")?;
            if path != lexical {
                self.check_path_write(&path, "writeInodeAt")?;
            }
        }
        self.inner.write_inode_at(ino, offset, data)
    }

    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        if let Some(meta) = self.inode_access.get(&ino) {
            let lexical = meta.lexical.clone();
            let path = meta.path.clone();
            let writable = meta.writable;
            if !writable {
                self.emit_denied(&path, "appendInode", "read-only inode");
                return Err(VfsError::new(
                    VfsErrorCode::Erofs,
                    "read-only path under capability policy",
                )
                .with_path(path)
                .with_syscall("appendInode"));
            }
            self.check_path_write(&lexical, "appendInode")?;
            if path != lexical {
                self.check_path_write(&path, "appendInode")?;
            }
        }
        self.inner.append_inode(ino, data)
    }

    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        if let Some(meta) = self.inode_access.get(&ino) {
            let lexical = meta.lexical.clone();
            let path = meta.path.clone();
            let writable = meta.writable;
            if !writable {
                self.emit_denied(&path, "truncateInode", "read-only inode");
                return Err(VfsError::new(
                    VfsErrorCode::Erofs,
                    "read-only path under capability policy",
                )
                .with_path(path)
                .with_syscall("truncateInode"));
            }
            self.check_path_write(&lexical, "truncateInode")?;
            if path != lexical {
                self.check_path_write(&path, "truncateInode")?;
            }
        }
        self.inner.truncate_inode(ino, length)
    }

    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        if let Some(meta) = self.inode_access.get(&ino) {
            let lexical = meta.lexical.clone();
            let path = meta.path.clone();
            self.check_path_meta(&lexical, "readdirInode")?;
            if path != lexical {
                self.check_path_meta(&path, "readdirInode")?;
            }
        }
        let entries = self.inner.readdir_inode(ino)?;
        let Some(meta) = self.inode_access.get(&ino) else {
            return Ok(entries);
        };
        let base_path = meta.path.clone();
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let child = join_path(&[&base_path, &entry.name])?;
            if self.resolve_access(&child)? != FsAccessLevel::Deny {
                out.push(entry);
            }
        }
        Ok(out)
    }
}
