use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::path::{
    is_normalized_subpath_or_equal, join_normalized_child, normalize_path, normalize_path_cow,
    resolve_symlink_with_remaining, split_normalized_parent,
};
use crate::types::{
    MkdirOptions, PathResolveOutcome, RmOptions, Vfs, VfsDirent, VfsStat, WriteFileOptions, now_ms,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum AccessMode {
    Meta,
    Read,
    Write,
}

struct InodeMeta {
    path: String,
    readable: bool,
    writable: bool,
    ref_count: usize,
}

/// Pre-normalized, longest-prefix-sorted filesystem capability policy snapshot.
#[derive(Debug, Clone)]
pub struct CompiledFsPolicy {
    rules: Vec<FsPolicyRule>,
    deny_prefixes: Vec<String>,
    non_rw_rules: Vec<FsPolicyRule>,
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
        let deny_prefixes = normalized
            .iter()
            .filter(|r| r.access == FsAccessLevel::Deny)
            .map(|r| r.prefix.clone())
            .collect();
        let non_rw_rules = normalized
            .iter()
            .filter(|r| r.access != FsAccessLevel::Rw)
            .cloned()
            .collect();
        Ok(Self {
            rules: normalized,
            deny_prefixes,
            non_rw_rules,
            default_access,
        })
    }

    pub fn unrestricted() -> Self {
        Self {
            rules: Vec::new(),
            deny_prefixes: Vec::new(),
            non_rw_rules: Vec::new(),
            default_access: FsAccessLevel::Rw,
        }
    }

    pub fn is_unrestricted(&self) -> bool {
        self.rules.is_empty() && self.default_access == FsAccessLevel::Rw
    }

    /// True when every path has the exact same `default_access` (zero rules).
    /// Symlink hops cannot change the access level under a uniform policy, so path-prefix
    /// probing can be skipped completely (eliminating overhead on RO mounts & virtual layers).
    #[inline]
    pub fn is_uniform(&self) -> bool {
        self.rules.is_empty()
    }

    #[inline]
    pub(crate) fn resolve_explicit_access_infallible(
        &self,
        norm_path: &str,
    ) -> Option<FsAccessLevel> {
        self.rules
            .iter()
            .find(|r| is_normalized_subpath_or_equal(norm_path, &r.prefix))
            .map(|r| r.access)
    }

    #[inline]
    pub(crate) fn resolve_access_infallible(&self, norm_path: &str) -> FsAccessLevel {
        self.resolve_explicit_access_infallible(norm_path)
            .unwrap_or(self.default_access)
    }

    pub fn resolve_access(&self, norm_path: &str) -> VfsResult<FsAccessLevel> {
        Ok(self.resolve_access_infallible(norm_path))
    }

    pub fn resolve_explicit_access(&self, norm_path: &str) -> VfsResult<Option<FsAccessLevel>> {
        Ok(self.resolve_explicit_access_infallible(norm_path))
    }

    /// True if any explicit `Deny` rule lies strictly inside `norm_dir`.
    /// When false and `norm_dir` itself is already allowed, no direct child can be `Deny`.
    #[inline]
    fn has_deny_rule_under(&self, norm_dir: &str) -> bool {
        self.deny_prefixes
            .iter()
            .any(|p| p != norm_dir && is_normalized_subpath_or_equal(p, norm_dir))
    }

    /// Returns any explicit rule strictly inside `norm_prefix` whose access is stricter than `Rw`.
    fn find_restricted_subrule(&self, norm_prefix: &str) -> Option<&FsPolicyRule> {
        self.non_rw_rules.iter().find(|r| {
            r.prefix != norm_prefix && is_normalized_subpath_or_equal(&r.prefix, norm_prefix)
        })
    }
}

/// Shared live capability policy cell observed immediately by all [`PolicyVfs`] views bound to it.
pub type SharedFsPolicy = Arc<RwLock<Arc<CompiledFsPolicy>>>;

/// Hardened capability-enforcing VFS wrapper implementing longest-prefix `rw` / `ro` / `list` / `deny` rules.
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
        let norm = normalize_path_cow(input_path)?;
        Ok(self.current_policy().resolve_access_infallible(&norm))
    }

    /// Returns the access level ONLY if an explicit rule matches `input_path`
    /// (ignoring `default_access`), used for virtual devices under `/dev/*`.
    pub fn resolve_explicit_access(&self, input_path: &str) -> VfsResult<Option<FsAccessLevel>> {
        let norm = normalize_path_cow(input_path)?;
        Ok(self
            .current_policy()
            .resolve_explicit_access_infallible(&norm))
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

    fn deny_err(&self, path: &str, op: &str, code: VfsErrorCode, reason: &str, msg: &str) -> VfsError {
        self.emit_denied(path, op, reason);
        VfsError::new(code, msg).with_path(path).with_syscall(op)
    }

    fn check_path_access(
        &self,
        policy: &CompiledFsPolicy,
        norm_path: &str,
        op: &str,
        mode: AccessMode,
    ) -> VfsResult<FsAccessLevel> {
        let level = policy.resolve_access_infallible(norm_path);
        match (mode, level) {
            (_, FsAccessLevel::Deny) => Err(self.deny_err(
                norm_path,
                op,
                VfsErrorCode::Eacces,
                "deny rule",
                "access denied by capability policy",
            )),
            (AccessMode::Read, FsAccessLevel::List) => Err(self.deny_err(
                norm_path,
                op,
                VfsErrorCode::Eacces,
                "list-only rule",
                "read access denied under list-only capability policy",
            )),
            (AccessMode::Write, FsAccessLevel::List) => Err(self.deny_err(
                norm_path,
                op,
                VfsErrorCode::Erofs,
                "list-only rule",
                "write access denied under list-only capability policy",
            )),
            (AccessMode::Write, FsAccessLevel::Ro) => Err(self.deny_err(
                norm_path,
                op,
                VfsErrorCode::Erofs,
                "read-only rule",
                "read-only path under capability policy",
            )),
            _ => Ok(level),
        }
    }

    /// Resolve symlinks in $O(D)$ per hop via `self.inner.probe_path`, rejecting intermediate
    /// `Deny` symlink hops, dangling-symlink write escapes, and `ENOTDIR` existence oracles.
    fn resolve_effective_path_with_stat(
        &mut self,
        policy: &CompiledFsPolicy,
        input_path: &str,
        follow_last: bool,
        op: &str,
    ) -> VfsResult<(String, Option<VfsStat>)> {
        let mut cur = normalize_path_cow(input_path)?.into_owned();
        for depth in 0..=MAX_SYMLINK_DEPTH {
            // On every symlink hop, reject `Deny` targets BEFORE probing `self.inner`
            // so neither intermediate symlink chains (`/rw/l1 -> /deny/l2 -> /rw/t`) nor
            // `ENOTDIR` oracles (`/rw/l -> /deny/file`, `stat("/rw/l/sub")`) can bypass `Deny`.
            if depth > 0 && policy.resolve_access_infallible(&cur) == FsAccessLevel::Deny {
                return Err(self.deny_err(
                    &cur,
                    op,
                    VfsErrorCode::Eacces,
                    "deny rule",
                    "access denied by capability policy",
                ));
            }
            if cur == "/" {
                return Ok((cur, None));
            }
            match self.inner.probe_path(&cur, follow_last)? {
                PathResolveOutcome::Direct { stat } => {
                    return Ok((cur, stat));
                }
                PathResolveOutcome::Symlink {
                    link_path,
                    target,
                    remaining,
                    ..
                } => {
                    if policy.resolve_access_infallible(&link_path) == FsAccessLevel::Deny {
                        return Err(self.deny_err(
                            &link_path,
                            op,
                            VfsErrorCode::Eacces,
                            "deny rule",
                            "access denied by capability policy",
                        ));
                    }
                    cur = resolve_symlink_with_remaining(&link_path, &target, &remaining)?;
                }
                PathResolveOutcome::NotDir { at_path } => {
                    if policy.resolve_access_infallible(&at_path) == FsAccessLevel::Deny
                        || policy.resolve_access_infallible(&cur) == FsAccessLevel::Deny
                    {
                        return Err(self.deny_err(
                            &at_path,
                            op,
                            VfsErrorCode::Eacces,
                            "deny rule",
                            "access denied by capability policy",
                        ));
                    }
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

    fn assert_access_with_stat(
        &mut self,
        path: &str,
        op: &str,
        mode: AccessMode,
        follow_last: bool,
    ) -> VfsResult<(Arc<CompiledFsPolicy>, String, Option<VfsStat>)> {
        let policy = self.current_policy();
        if policy.is_unrestricted() {
            return Ok((policy, path.to_string(), None));
        }
        if policy.is_uniform() {
            self.check_path_access(&policy, path, op, mode)?;
            return Ok((policy, path.to_string(), None));
        }
        let lexical = normalize_path_cow(path)?;
        self.check_path_access(&policy, &lexical, op, mode)?;
        let (effective, stat) =
            self.resolve_effective_path_with_stat(&policy, &lexical, follow_last, op)?;
        if effective != lexical.as_ref() {
            self.check_path_access(&policy, &effective, op, mode)?;
        }
        Ok((policy, effective, stat))
    }

    fn assert_access(
        &mut self,
        path: &str,
        op: &str,
        mode: AccessMode,
        follow_last: bool,
    ) -> VfsResult<(Arc<CompiledFsPolicy>, String)> {
        let (policy, eff, _) = self.assert_access_with_stat(path, op, mode, follow_last)?;
        Ok((policy, eff))
    }

    fn check_subtree_writable(
        &self,
        policy: &CompiledFsPolicy,
        effective: &str,
        op: &str,
    ) -> VfsResult<()> {
        if policy.is_unrestricted() {
            return Ok(());
        }
        if let Some(rule) = policy.find_restricted_subrule(effective) {
            return Err(self.deny_err(
                &rule.prefix,
                op,
                VfsErrorCode::Eacces,
                "restricted subtree rule",
                "operation crosses restricted path under capability policy",
            ));
        }
        Ok(())
    }

    /// Ensure every non-existent ancestor directory that a recursive `mkdir` or `write_file`
    /// would create is writable (`Rw`) under `policy`.
    /// Skips `lstat` on ancestors already allowed as `Rw`, performing at most 1 `lstat` call.
    fn check_missing_ancestors_writable(
        &mut self,
        policy: &CompiledFsPolicy,
        effective: &str,
        op: &str,
    ) -> VfsResult<()> {
        if policy.is_uniform() || effective == "/" {
            return Ok(());
        }
        let mut cur = split_normalized_parent(effective).0;
        while cur != "/" {
            if policy.resolve_access_infallible(cur) == FsAccessLevel::Rw {
                cur = split_normalized_parent(cur).0;
                continue;
            }
            match self.inner.lstat(cur) {
                Ok(_) => break,
                Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                    self.check_path_access(policy, cur, op, AccessMode::Write)?;
                    cur = split_normalized_parent(cur).0;
                }
                Err(_) => break,
            }
        }
        Ok(())
    }

    fn check_inode_access(
        &self,
        ino: i64,
        op: &str,
        mode: AccessMode,
    ) -> VfsResult<&InodeMeta> {
        let meta = self.inode_access.get(&ino).ok_or_else(|| {
            VfsError::new(
                VfsErrorCode::Ebadf,
                format!("untracked or closed inode handle: {ino}"),
            )
            .with_syscall(op)
        })?;
        match mode {
            AccessMode::Meta => Ok(meta),
            AccessMode::Read => {
                if !meta.readable {
                    return Err(self.deny_err(
                        &meta.path,
                        op,
                        VfsErrorCode::Eacces,
                        "list-only rule",
                        "read access denied under list-only capability policy",
                    ));
                }
                Ok(meta)
            }
            AccessMode::Write => {
                if !meta.writable {
                    return Err(self.deny_err(
                        &meta.path,
                        op,
                        VfsErrorCode::Erofs,
                        "read-only inode",
                        "read-only path under capability policy",
                    ));
                }
                Ok(meta)
            }
        }
    }

    fn open_inode_inner(
        &mut self,
        path: &str,
        follow_last: bool,
        required_mode: AccessMode,
    ) -> VfsResult<i64> {
        let audit_op = match required_mode {
            AccessMode::Read => "readAt",
            AccessMode::Write => "writeAt",
            AccessMode::Meta => "openInode",
        };
        let policy = self.current_policy();
        let (effective, readable, writable) = if policy.is_unrestricted() {
            (normalize_path(path)?, true, true)
        } else if policy.is_uniform() {
            let norm = normalize_path(path)?;
            let level = self.check_path_access(&policy, &norm, audit_op, required_mode)?;
            let readable = matches!(level, FsAccessLevel::Rw | FsAccessLevel::Ro);
            let writable = level == FsAccessLevel::Rw;
            (norm, readable, writable)
        } else {
            let lexical = normalize_path(path)?;
            let lex_access = self.check_path_access(&policy, &lexical, audit_op, required_mode)?;
            let (effective, _) =
                self.resolve_effective_path_with_stat(&policy, &lexical, follow_last, audit_op)?;
            let eff_access = if effective != lexical {
                self.check_path_access(&policy, &effective, audit_op, required_mode)?
            } else {
                lex_access
            };
            let readable = matches!(lex_access, FsAccessLevel::Rw | FsAccessLevel::Ro)
                && matches!(eff_access, FsAccessLevel::Rw | FsAccessLevel::Ro);
            let writable = lex_access == FsAccessLevel::Rw && eff_access == FsAccessLevel::Rw;
            (effective, readable, writable)
        };
        if !self.inner.supports_inode() {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "inner VFS does not support inode handles",
            )
            .with_path(path));
        }
        let ino = self.inner.open_inode(&effective, follow_last)?;
        match self.inode_access.entry(ino) {
            Entry::Occupied(mut e) => {
                let meta = e.get_mut();
                meta.ref_count += 1;
                meta.readable &= readable;
                meta.writable &= writable;
            }
            Entry::Vacant(e) => {
                e.insert(InodeMeta {
                    path: effective,
                    readable,
                    writable,
                    ref_count: 1,
                });
            }
        }
        Ok(ino)
    }
}

impl<V: Vfs> Vfs for PolicyVfs<V> {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        let (_, eff) = self.assert_access(path, "readFile", AccessMode::Read, true)?;
        self.inner.read_file(&eff)
    }

    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        let (policy, eff) = self.assert_access(path, "writeFile", AccessMode::Write, true)?;
        if opts.recursive {
            self.check_missing_ancestors_writable(&policy, &eff, "writeFile")?;
        }
        self.inner.write_file(&eff, data, opts)
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        let (_, eff) = self.assert_access(path, "appendFile", AccessMode::Write, true)?;
        self.inner.append_file(&eff, data)
    }

    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        let (_, eff) = self.assert_access(path, "truncate", AccessMode::Write, true)?;
        self.inner.truncate(&eff, length)
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let (_, eff) = self.assert_access(path, "readAt", AccessMode::Read, true)?;
        self.inner.read_at(&eff, offset, length)
    }

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let (_, eff) = self.assert_access(path, "readAt", AccessMode::Read, true)?;
        self.inner.read_at_into(&eff, offset, dst)
    }

    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let (_, eff) = self.assert_access(path, "writeAt", AccessMode::Write, true)?;
        self.inner.write_at(&eff, offset, data)
    }

    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        let (policy, eff) = self.assert_access(path, "mkdir", AccessMode::Write, false)?;
        if opts.recursive {
            self.check_missing_ancestors_writable(&policy, &eff, "mkdir")?;
        }
        self.inner.mkdir(&eff, opts)
    }

    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        let (policy, eff) = self.assert_access(path, "readdir", AccessMode::Meta, true)?;
        let entries = self.inner.readdir(&eff)?;
        if !policy.has_deny_rule_under(&eff) {
            return Ok(entries);
        }
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let child = join_normalized_child(&eff, &entry.name);
            if policy.resolve_access_infallible(&child) != FsAccessLevel::Deny {
                out.push(entry);
            }
        }
        Ok(out)
    }

    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        let (policy, eff) = self.assert_access(path, "rmdir", AccessMode::Write, false)?;
        if recursive {
            self.check_subtree_writable(&policy, &eff, "rmdir")?;
        }
        self.inner.rmdir(&eff, recursive)
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let (_, eff, stat) = self.assert_access_with_stat(path, "stat", AccessMode::Meta, true)?;
        if let Some(st) = stat {
            return Ok(st);
        }
        self.inner.stat(&eff)
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let (_, eff, stat) =
            self.assert_access_with_stat(path, "lstat", AccessMode::Meta, false)?;
        if let Some(st) = stat {
            return Ok(st);
        }
        self.inner.lstat(&eff)
    }

    fn exists(&mut self, path: &str) -> bool {
        let policy = self.current_policy();
        if policy.is_uniform() {
            return policy.default_access != FsAccessLevel::Deny && self.inner.exists(path);
        }
        let Ok(lexical) = normalize_path_cow(path) else {
            return false;
        };
        if policy.resolve_access_infallible(&lexical) == FsAccessLevel::Deny {
            return false;
        }
        let Ok((effective, stat)) =
            self.resolve_effective_path_with_stat(&policy, &lexical, true, "exists")
        else {
            return false;
        };
        if policy.resolve_access_infallible(&effective) == FsAccessLevel::Deny {
            return false;
        }
        if stat.is_some() {
            return true;
        }
        self.inner.exists(&effective)
    }

    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        let (_, eff) = self.assert_access(path, "unlink", AccessMode::Write, false)?;
        self.inner.unlink(&eff)
    }

    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        let (policy, eff) = self.assert_access(path, "rm", AccessMode::Write, false)?;
        if opts.recursive {
            self.check_subtree_writable(&policy, &eff, "rm")?;
        }
        self.inner.rm(&eff, opts)
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        let (policy, old_eff) = self.assert_access(old_path, "rename", AccessMode::Write, false)?;
        let (_, new_eff) = self.assert_access(new_path, "rename", AccessMode::Write, false)?;
        self.check_subtree_writable(&policy, &old_eff, "rename")?;
        self.check_subtree_writable(&policy, &new_eff, "rename")?;
        self.inner.rename(&old_eff, &new_eff)
    }

    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        let (_, src_eff) = self.assert_access(src, "copyFile", AccessMode::Read, true)?;
        let (_, dst_eff) = self.assert_access(dst, "copyFile", AccessMode::Write, true)?;
        self.inner.copy_file(&src_eff, &dst_eff)
    }

    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        let (_, eff) = self.assert_access(path, "chmod", AccessMode::Write, true)?;
        self.inner.chmod(&eff, mode)
    }

    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        let (_, eff) = self.assert_access(path, "utimes", AccessMode::Write, true)?;
        self.inner.utimes(&eff, atime_ms, mtime_ms)
    }

    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        let (_, eff) = self.assert_access(link_path, "symlink", AccessMode::Write, false)?;
        self.inner.symlink(target, &eff)
    }

    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        let (_, eff) = self.assert_access(path, "readlink", AccessMode::Meta, false)?;
        self.inner.readlink(&eff)
    }

    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        let (policy, eff) = self.assert_access(path, "realpath", AccessMode::Meta, true)?;
        let resolved = self.inner.realpath(&eff)?;
        if !policy.is_unrestricted() {
            self.check_path_access(&policy, &resolved, "realpath", AccessMode::Meta)?;
        }
        Ok(resolved)
    }

    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        let (_, existing_eff) =
            self.assert_access(existing_path, "link", AccessMode::Write, false)?;
        let (_, new_eff) = self.assert_access(new_path, "link", AccessMode::Write, false)?;
        self.inner.link(&existing_eff, &new_eff)
    }

    crate::delegate_vfs_tx_and_snapshot!(self => self.inner);

    // ==================== InodeVfs ====================

    fn supports_inode(&self) -> bool {
        self.inner.supports_inode()
    }

    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        self.open_inode_inner(path, follow_last, AccessMode::Meta)
    }

    fn open_inode_with_mode(
        &mut self,
        path: &str,
        follow_last: bool,
        read: bool,
        write: bool,
    ) -> VfsResult<i64> {
        let mode = if write {
            AccessMode::Write
        } else if read {
            AccessMode::Read
        } else {
            AccessMode::Meta
        };
        self.open_inode_inner(path, follow_last, mode)
    }

    fn close_inode(&mut self, ino: i64) {
        if let Some(meta) = self.inode_access.get_mut(&ino) {
            if meta.ref_count <= 1 {
                self.inode_access.remove(&ino);
            } else {
                meta.ref_count -= 1;
            }
        }
        if self.inner.supports_inode() {
            self.inner.close_inode(ino);
        }
    }

    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        self.check_inode_access(ino, "statInode", AccessMode::Meta)?;
        self.inner.stat_inode(ino)
    }

    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.check_inode_access(ino, "readInodeAt", AccessMode::Read)?;
        self.inner.read_inode_at(ino, offset, length)
    }

    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.check_inode_access(ino, "readInodeAt", AccessMode::Read)?;
        self.inner.read_inode_at_into(ino, offset, dst)
    }

    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.check_inode_access(ino, "writeInodeAt", AccessMode::Write)?;
        self.inner.write_inode_at(ino, offset, data)
    }

    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        self.check_inode_access(ino, "appendInode", AccessMode::Write)?;
        self.inner.append_inode(ino, data)
    }

    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        self.check_inode_access(ino, "truncateInode", AccessMode::Write)?;
        self.inner.truncate_inode(ino, length)
    }

    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        let base_path = self
            .check_inode_access(ino, "readdirInode", AccessMode::Meta)?
            .path
            .clone();
        let entries = self.inner.readdir_inode(ino)?;
        let policy = self.current_policy();
        if !policy.has_deny_rule_under(&base_path) {
            return Ok(entries);
        }
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let child = join_normalized_child(&base_path, &entry.name);
            if policy.resolve_access_infallible(&child) != FsAccessLevel::Deny {
                out.push(entry);
            }
        }
        Ok(out)
    }

    fn probe_path(&mut self, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> {
        let policy = self.current_policy();
        if policy.is_uniform() {
            if policy.default_access == FsAccessLevel::Deny {
                return Err(self.deny_err(
                    norm_path,
                    "lstat",
                    VfsErrorCode::Eacces,
                    "deny rule",
                    "access denied by capability policy",
                ));
            }
            return self.inner.probe_path(norm_path, follow_last);
        }
        if policy.resolve_access_infallible(norm_path) == FsAccessLevel::Deny {
            return Err(self.deny_err(
                norm_path,
                "lstat",
                VfsErrorCode::Eacces,
                "deny rule",
                "access denied by capability policy",
            ));
        }
        let outcome = self.inner.probe_path(norm_path, follow_last)?;
        match &outcome {
            PathResolveOutcome::Symlink { link_path, .. }
                if policy.resolve_access_infallible(link_path) == FsAccessLevel::Deny =>
            {
                return Err(self.deny_err(
                    link_path,
                    "lstat",
                    VfsErrorCode::Eacces,
                    "deny rule",
                    "access denied by capability policy",
                ));
            }
            PathResolveOutcome::NotDir { at_path }
                if policy.resolve_access_infallible(at_path) == FsAccessLevel::Deny =>
            {
                return Err(self.deny_err(
                    at_path,
                    "lstat",
                    VfsErrorCode::Eacces,
                    "deny rule",
                    "access denied by capability policy",
                ));
            }
            _ => {}
        }
        Ok(outcome)
    }
}
