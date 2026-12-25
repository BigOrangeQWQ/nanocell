use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::path::{
    normalize_path, normalize_path_cow, resolve_symlink_with_remaining, split_normalized_parent,
};
use crate::types::{
    FileType, MkdirOptions, PathResolveOutcome, RmOptions, Vfs, VfsDirent, VfsStat,
    WriteFileOptions, now_ms,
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

enum ProbedStat {
    /// `inner.probe_path` was not invoked (uniform/unrestricted policy or `"/"`).
    Unprobed,
    /// `inner.probe_path` proved the entry exists with this `VfsStat`.
    Found(VfsStat),
    /// `inner.probe_path` proved the entry does not exist (`ENOENT`).
    Missing,
}

type SharedAccessCheck<'a> = (Arc<CompiledFsPolicy>, Cow<'a, str>, ProbedStat);

enum PolicySource {
    Static(Arc<CompiledFsPolicy>),
    Shared(SharedFsPolicy),
}

struct InodeMeta {
    /// Stored when needed for directory `direct_denied_children` filtering, audit-denial paths,
    /// or live `SharedFsPolicy` hot-update re-evaluation.
    path: Option<String>,
    /// Distinct lexical path when opened through a symlink so directory filtering and live
    /// `SharedFsPolicy` hot-updates re-evaluate both lexical and target paths.
    lexical: Option<String>,
    /// Generation of the [`CompiledFsPolicy`] snapshot active when this handle was opened.
    opened_policy_gen: u64,
    readable: bool,
    writable: bool,
    ref_count: usize,
}

static NEXT_POLICY_GEN: AtomicU64 = AtomicU64::new(1);

const SMALL_INODE_SLOTS: usize = 256;

#[derive(Debug, Clone, Default)]
struct PolicyTrieNode {
    access: Option<FsAccessLevel>,
    children: HashMap<String, PolicyTrieNode>,
    /// Direct child segment names whose effective access is explicitly `Deny`.
    direct_denied_children: HashSet<String>,
    /// Index into `CompiledFsPolicy::rules` of the longest-prefix non-`Rw` rule
    /// strictly beneath this node, if any.
    first_non_rw_descendant: Option<usize>,
}

impl PolicyTrieNode {
    fn populate_direct_denied(&mut self) {
        self.direct_denied_children.clear();
        for (seg, child) in &mut self.children {
            if child.access == Some(FsAccessLevel::Deny) {
                self.direct_denied_children.insert(seg.clone());
            }
            child.populate_direct_denied();
        }
    }
}

/// Pre-normalized, longest-prefix-sorted filesystem capability policy snapshot.
#[derive(Debug, Clone)]
pub struct CompiledFsPolicy {
    generation: u64,
    rules: Vec<FsPolicyRule>,
    trie: PolicyTrieNode,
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
        normalized.sort_by_key(|a| std::cmp::Reverse(a.prefix.len()));
        let mut trie = PolicyTrieNode::default();
        for (idx, rule) in normalized.iter().enumerate() {
            let is_non_rw = rule.access != FsAccessLevel::Rw;
            if rule.prefix == "/" {
                trie.access.get_or_insert(rule.access);
                continue;
            }
            let mut node = &mut trie;
            for seg in rule.prefix[1..].split('/') {
                if is_non_rw {
                    node.first_non_rw_descendant.get_or_insert(idx);
                }
                node = node.children.entry(seg.to_string()).or_default();
            }
            node.access.get_or_insert(rule.access);
        }
        trie.populate_direct_denied();
        Ok(Self {
            generation: NEXT_POLICY_GEN.fetch_add(1, Ordering::Relaxed),
            rules: normalized,
            trie,
            default_access,
        })
    }

    pub fn unrestricted() -> Self {
        Self {
            generation: NEXT_POLICY_GEN.fetch_add(1, Ordering::Relaxed),
            rules: Vec::new(),
            trie: PolicyTrieNode::default(),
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
    fn find_trie_node(&self, norm_path: &str) -> Option<&PolicyTrieNode> {
        let mut node = &self.trie;
        if norm_path != "/" {
            for seg in norm_path[1..].split('/') {
                node = node.children.get(seg)?;
            }
        }
        Some(node)
    }

    /// Returns `Some((rule_prefix, access))` when `norm_path` falls under an explicit non-`Deny`
    /// policy rule at `rule_prefix` that has ZERO descendant rules beneath it and no explicit
    /// `Deny` ancestor rule above it. Combined with `inner.is_symlink_confined_to_prefix(rule_prefix)`,
    /// no symlink inside `rule_prefix` can change the effective access level or hit a `Deny` hop.
    #[inline]
    fn uniform_subtree_rule<'a>(&self, norm_path: &'a str) -> Option<(&'a str, FsAccessLevel)> {
        if norm_path == "/" || self.rules.is_empty() {
            return None;
        }
        let mut node = &self.trie;
        let mut best: Option<(usize, FsAccessLevel, &PolicyTrieNode)> = None;
        let mut pos = 0usize;
        for seg in norm_path[1..].split('/') {
            let next_pos = pos + 1 + seg.len();
            match node.children.get(seg) {
                Some(child) => {
                    node = child;
                    if let Some(acc) = child.access {
                        if acc == FsAccessLevel::Deny {
                            return None;
                        }
                        best = Some((next_pos, acc, child));
                    }
                    pos = next_pos;
                }
                None => break,
            }
        }
        let (rule_end, acc, rule_node) = best?;
        if rule_node.children.is_empty() {
            Some((&norm_path[..rule_end], acc))
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn resolve_explicit_access_infallible(
        &self,
        norm_path: &str,
    ) -> Option<FsAccessLevel> {
        if self.rules.is_empty() {
            return None;
        }
        let mut node = &self.trie;
        let mut best = node.access;
        if norm_path != "/" {
            for seg in norm_path[1..].split('/') {
                match node.children.get(seg) {
                    Some(child) => {
                        node = child;
                        if child.access.is_some() {
                            best = child.access;
                        }
                    }
                    None => break,
                }
            }
        }
        best
    }

    #[inline]
    pub(crate) fn resolve_access_infallible(&self, norm_path: &str) -> FsAccessLevel {
        if self.rules.is_empty() {
            return self.default_access;
        }
        self.resolve_explicit_access_infallible(norm_path)
            .unwrap_or(self.default_access)
    }

    pub fn resolve_access(&self, norm_path: &str) -> VfsResult<FsAccessLevel> {
        Ok(self.resolve_access_infallible(norm_path))
    }

    pub fn resolve_explicit_access(&self, norm_path: &str) -> VfsResult<Option<FsAccessLevel>> {
        Ok(self.resolve_explicit_access_infallible(norm_path))
    }

    /// Returns the set of direct child names explicitly denied under `norm_dir`, if any.
    /// Because `norm_dir` itself is already verified to be non-`Deny`, a direct child can
    /// only resolve to `Deny` when it has an explicit `Deny` rule at `norm_dir/<name>`.
    #[inline]
    fn direct_denied_children(&self, norm_dir: &str) -> Option<&HashSet<String>> {
        let node = self.find_trie_node(norm_dir)?;
        if node.direct_denied_children.is_empty() {
            None
        } else {
            Some(&node.direct_denied_children)
        }
    }

    /// Returns any explicit rule strictly inside `norm_prefix` whose access is stricter than `Rw`.
    #[inline]
    fn find_restricted_subrule(&self, norm_prefix: &str) -> Option<&FsPolicyRule> {
        let node = self.find_trie_node(norm_prefix)?;
        node.first_non_rw_descendant.map(|idx| &self.rules[idx])
    }

    /// Returns the deepest strict non-root ancestor slice of `effective` whose access is not `Rw`,
    /// computed in a single O(min(D, D_rule)) top-down trie walk.
    fn deepest_non_rw_ancestor<'a>(&self, effective: &'a str) -> Option<&'a str> {
        let parent = split_normalized_parent(effective).0;
        if parent == "/" {
            return None;
        }
        let mut node = &self.trie;
        let mut cur_access = node.access.unwrap_or(self.default_access);
        let mut last_non_rw_end: Option<usize> = None;
        let mut pos = 0usize;
        for seg in parent[1..].split('/') {
            let next_pos = pos + 1 + seg.len();
            match node.children.get(seg) {
                Some(child) => {
                    node = child;
                    if let Some(acc) = child.access {
                        cur_access = acc;
                    }
                    if cur_access != FsAccessLevel::Rw {
                        last_non_rw_end = Some(next_pos);
                    }
                    pos = next_pos;
                }
                None => {
                    if cur_access != FsAccessLevel::Rw {
                        return Some(parent);
                    }
                    break;
                }
            }
        }
        last_non_rw_end.map(|end| &effective[..end])
    }
}

/// Shared live capability policy cell observed immediately by all [`PolicyVfs`] views bound to it.
pub type SharedFsPolicy = Arc<RwLock<Arc<CompiledFsPolicy>>>;

/// Hardened capability-enforcing VFS wrapper implementing longest-prefix `rw` / `ro` / `list` / `deny` rules.
pub struct PolicyVfs<V: Vfs = Box<dyn Vfs>> {
    inner: V,
    policy: PolicySource,
    on_audit: Option<AuditCallback>,
    /// O(1) array-indexed fast-path table for compact inner inode handles `1..=SMALL_INODE_SLOTS`
    /// (zero SipHash on `MountVfs` / `HostRoVfs` / `OverlayVfs` slab handles).
    small_inodes: Vec<Option<InodeMeta>>,
    inode_access: HashMap<i64, InodeMeta>,
}

impl<V: Vfs> PolicyVfs<V> {
    pub fn new(inner: V, opts: PolicyVfsOptions) -> VfsResult<Self> {
        let compiled = CompiledFsPolicy::new(opts.rules, opts.default_access)?;
        Ok(Self {
            inner,
            policy: PolicySource::Static(Arc::new(compiled)),
            on_audit: opts.on_audit,
            small_inodes: Vec::new(),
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
            policy: PolicySource::Shared(policy),
            on_audit,
            small_inodes: Vec::new(),
            inode_access: HashMap::new(),
        }
    }

    #[inline]
    fn is_shared_policy(&self) -> bool {
        matches!(self.policy, PolicySource::Shared(_))
    }

    #[inline]
    fn get_inode_meta(&self, ino: i64) -> Option<&InodeMeta> {
        if ino >= 1 && (ino as usize) <= SMALL_INODE_SLOTS {
            self.small_inodes.get((ino as usize) - 1)?.as_ref()
        } else {
            self.inode_access.get(&ino)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_open_inode(
        &mut self,
        ino: i64,
        path: Option<String>,
        lexical: Option<String>,
        opened_policy_gen: u64,
        readable: bool,
        writable: bool,
    ) {
        if ino >= 1 && (ino as usize) <= SMALL_INODE_SLOTS {
            let idx = (ino as usize) - 1;
            if self.small_inodes.len() <= idx {
                self.small_inodes.resize_with(idx + 1, || None);
            }
            if let Some(meta) = self.small_inodes[idx].as_mut() {
                meta.ref_count += 1;
                meta.readable &= readable;
                meta.writable &= writable;
                meta.opened_policy_gen = opened_policy_gen;
                if meta.path.is_none() {
                    meta.path = path;
                }
                if meta.lexical.is_none() {
                    meta.lexical = lexical;
                }
            } else {
                self.small_inodes[idx] = Some(InodeMeta {
                    path,
                    lexical,
                    opened_policy_gen,
                    readable,
                    writable,
                    ref_count: 1,
                });
            }
            return;
        }
        match self.inode_access.entry(ino) {
            Entry::Occupied(mut e) => {
                let meta = e.get_mut();
                meta.ref_count += 1;
                meta.readable &= readable;
                meta.writable &= writable;
                meta.opened_policy_gen = opened_policy_gen;
                if meta.path.is_none() {
                    meta.path = path;
                }
                if meta.lexical.is_none() {
                    meta.lexical = lexical;
                }
            }
            Entry::Vacant(e) => {
                e.insert(InodeMeta {
                    path,
                    lexical,
                    opened_policy_gen,
                    readable,
                    writable,
                    ref_count: 1,
                });
            }
        }
    }

    #[inline]
    fn current_policy(&self) -> Arc<CompiledFsPolicy> {
        match &self.policy {
            PolicySource::Static(p) => Arc::clone(p),
            PolicySource::Shared(lock) => lock
                .read()
                .map(|g| Arc::clone(&g))
                .unwrap_or_else(|e| Arc::clone(&e.into_inner())),
        }
    }

    pub fn inner(&self) -> &V {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut V {
        &mut self.inner
    }

    pub fn resolve_access(&self, input_path: &str) -> VfsResult<FsAccessLevel> {
        let norm = normalize_path_cow(input_path)?;
        match &self.policy {
            PolicySource::Static(p) => Ok(p.resolve_access_infallible(&norm)),
            PolicySource::Shared(_) => Ok(self.current_policy().resolve_access_infallible(&norm)),
        }
    }

    /// Returns the access level ONLY if an explicit rule matches `input_path`
    /// (ignoring `default_access`), used for virtual devices under `/dev/*`.
    pub fn resolve_explicit_access(&self, input_path: &str) -> VfsResult<Option<FsAccessLevel>> {
        let norm = normalize_path_cow(input_path)?;
        match &self.policy {
            PolicySource::Static(p) => Ok(p.resolve_explicit_access_infallible(&norm)),
            PolicySource::Shared(_) => Ok(self
                .current_policy()
                .resolve_explicit_access_infallible(&norm)),
        }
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

    #[inline]
    fn check_access_level(
        &self,
        level: FsAccessLevel,
        path: &str,
        op: &str,
        mode: AccessMode,
    ) -> VfsResult<FsAccessLevel> {
        match (mode, level) {
            (_, FsAccessLevel::Deny) => Err(self.deny_err(
                path,
                op,
                VfsErrorCode::Eacces,
                "deny rule",
                "access denied by capability policy",
            )),
            (AccessMode::Read, FsAccessLevel::List) => Err(self.deny_err(
                path,
                op,
                VfsErrorCode::Eacces,
                "list-only rule",
                "read access denied under list-only capability policy",
            )),
            (AccessMode::Write, FsAccessLevel::List) => Err(self.deny_err(
                path,
                op,
                VfsErrorCode::Erofs,
                "list-only rule",
                "write access denied under list-only capability policy",
            )),
            (AccessMode::Write, FsAccessLevel::Ro) => Err(self.deny_err(
                path,
                op,
                VfsErrorCode::Erofs,
                "read-only rule",
                "read-only path under capability policy",
            )),
            _ => Ok(level),
        }
    }

    fn check_path_access(
        &self,
        policy: &CompiledFsPolicy,
        norm_path: &str,
        op: &str,
        mode: AccessMode,
    ) -> VfsResult<FsAccessLevel> {
        let level = policy.resolve_access_infallible(norm_path);
        self.check_access_level(level, norm_path, op, mode)
    }

    /// Resolve symlinks in $O(D)$ per hop via `self.inner.probe_path`, rejecting intermediate
    /// `Deny` symlink hops, dangling-symlink write escapes, and `ENOTDIR` existence oracles.
    /// Returns `(effective_path, probed_stat, followed_symlink)` with zero allocations when
    /// `lexical` is borrowed and no symlinks are traversed.
    fn resolve_effective_path_with_stat<'a>(
        &mut self,
        policy: &CompiledFsPolicy,
        lexical: Cow<'a, str>,
        follow_last: bool,
        op: &str,
    ) -> VfsResult<(Cow<'a, str>, ProbedStat, bool)> {
        let mut cur = lexical;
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
                return Ok((cur, ProbedStat::Unprobed, depth > 0));
            }
            match self.inner.probe_path(&cur, follow_last)? {
                PathResolveOutcome::Direct { stat } => {
                    let probed = match stat {
                        Some(st) => ProbedStat::Found(st),
                        None => ProbedStat::Missing,
                    };
                    return Ok((cur, probed, depth > 0));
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
                    cur = Cow::Owned(resolve_symlink_with_remaining(
                        &link_path,
                        &target,
                        &remaining,
                    )?);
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
                .with_path(cur.as_ref()),
        )
    }

    fn assert_access_with_stat<'a>(
        &mut self,
        path: &'a str,
        op: &str,
        mode: AccessMode,
        follow_last: bool,
    ) -> VfsResult<(Arc<CompiledFsPolicy>, Cow<'a, str>, ProbedStat)> {
        let policy = self.current_policy();
        if policy.is_unrestricted() {
            return Ok((policy, Cow::Borrowed(path), ProbedStat::Unprobed));
        }
        if policy.is_uniform() {
            self.check_access_level(policy.default_access, path, op, mode)?;
            return Ok((policy, Cow::Borrowed(path), ProbedStat::Unprobed));
        }
        let lexical = normalize_path_cow(path)?;
        if let Some((rule_prefix, level)) = policy.uniform_subtree_rule(&lexical)
            && self.inner.is_symlink_confined_to_prefix(rule_prefix)
        {
            self.check_access_level(level, &lexical, op, mode)?;
            return Ok((policy, lexical, ProbedStat::Unprobed));
        }
        self.check_path_access(&policy, &lexical, op, mode)?;
        let (effective, probed, followed_symlink) =
            self.resolve_effective_path_with_stat(&policy, lexical, follow_last, op)?;
        if followed_symlink
            && let Err(e) = self.check_path_access(&policy, &effective, op, mode)
        {
            self.inner.reset_probe_hint();
            return Err(e);
        }
        Ok((policy, effective, probed))
    }

    /// Fast variant of `assert_access_with_stat` that skips `Arc::clone` for static uniform
    /// policies when the caller does not need the `CompiledFsPolicy` snapshot afterwards.
    fn assert_access_stat_only<'a>(
        &mut self,
        path: &'a str,
        op: &str,
        mode: AccessMode,
        follow_last: bool,
    ) -> VfsResult<(Cow<'a, str>, ProbedStat)> {
        if let PolicySource::Static(ref p) = self.policy {
            if p.is_unrestricted() {
                return Ok((Cow::Borrowed(path), ProbedStat::Unprobed));
            }
            if p.is_uniform() {
                let level = p.default_access;
                self.check_access_level(level, path, op, mode)?;
                return Ok((Cow::Borrowed(path), ProbedStat::Unprobed));
            }
            let lexical = normalize_path_cow(path)?;
            if let Some((rule_prefix, level)) = p.uniform_subtree_rule(&lexical)
                && self.inner.is_symlink_confined_to_prefix(rule_prefix)
            {
                self.check_access_level(level, &lexical, op, mode)?;
                return Ok((lexical, ProbedStat::Unprobed));
            }
        }
        let (_, eff, probed) = self.assert_access_with_stat(path, op, mode, follow_last)?;
        Ok((eff, probed))
    }

    fn assert_access_only<'a>(
        &mut self,
        path: &'a str,
        op: &str,
        mode: AccessMode,
        follow_last: bool,
    ) -> VfsResult<Cow<'a, str>> {
        let (eff, _) = self.assert_access_stat_only(path, op, mode, follow_last)?;
        Ok(eff)
    }

    fn assert_access<'a>(
        &mut self,
        path: &'a str,
        op: &str,
        mode: AccessMode,
        follow_last: bool,
    ) -> VfsResult<(Arc<CompiledFsPolicy>, Cow<'a, str>)> {
        let (policy, eff, _) = self.assert_access_with_stat(path, op, mode, follow_last)?;
        Ok((policy, eff))
    }

    /// `&self` counterpart to `resolve_effective_path_with_stat`, enforcing identical
    /// intermediate `Deny`-hop rejection and `ENOTDIR` oracle blocking using `lstat_shared` +
    /// `readlink_shared`. Returns `Ok(None)` if the inner VFS requires `&mut self` fallback.
    fn resolve_effective_path_shared<'a>(
        &self,
        policy: &CompiledFsPolicy,
        lexical: Cow<'a, str>,
        follow_last: bool,
        op: &str,
    ) -> VfsResult<Option<(Cow<'a, str>, ProbedStat, bool)>> {
        let mut cur = lexical;
        for depth in 0..=MAX_SYMLINK_DEPTH {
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
                return Ok(Some((cur, ProbedStat::Unprobed, depth > 0)));
            }
            let mut acc = String::with_capacity(cur.len());
            let mut rest = &cur[1..];
            let mut symlink_next: Option<String> = None;
            let mut leaf_stat: Option<VfsStat> = None;
            let mut missing = false;
            while !rest.is_empty() {
                let (part, remaining) = crate::path::next_segment(rest);
                let is_last = remaining.is_empty();
                acc.push('/');
                acc.push_str(part);
                match self.inner.lstat_shared(&acc) {
                    Ok(None) => return Ok(None),
                    Ok(Some(lst)) => {
                        if lst.file_type == FileType::Symlink && (!is_last || follow_last) {
                            if policy.resolve_access_infallible(&acc) == FsAccessLevel::Deny {
                                return Err(self.deny_err(
                                    &acc,
                                    op,
                                    VfsErrorCode::Eacces,
                                    "deny rule",
                                    "access denied by capability policy",
                                ));
                            }
                            let Some(target) = self.inner.readlink_shared(&acc)? else {
                                return Ok(None);
                            };
                            // Host-confined backends (`HostRoVfs` / clean `OverlayVfs`) return
                            // raw host paths for absolute lower symlinks (`mount_local = true`);
                            // defer that rare case to `&mut self` `probe_path`.
                            if target.starts_with('/') && !self.inner.may_have_cross_mount_symlinks()
                            {
                                return Ok(None);
                            }
                            symlink_next = Some(resolve_symlink_with_remaining(
                                &acc, &target, remaining,
                            )?);
                            break;
                        }
                        if lst.file_type != FileType::Dir && !is_last {
                            if policy.resolve_access_infallible(&acc) == FsAccessLevel::Deny
                                || policy.resolve_access_infallible(&cur) == FsAccessLevel::Deny
                            {
                                return Err(self.deny_err(
                                    &acc,
                                    op,
                                    VfsErrorCode::Eacces,
                                    "deny rule",
                                    "access denied by capability policy",
                                ));
                            }
                            return Err(
                                VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                                    .with_path(&acc),
                            );
                        }
                        if is_last {
                            leaf_stat = Some(lst);
                        }
                    }
                    Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                        missing = true;
                        break;
                    }
                    Err(e) if e.is_code(VfsErrorCode::Enotdir) => {
                        let parent = split_normalized_parent(&acc).0;
                        if policy.resolve_access_infallible(parent) == FsAccessLevel::Deny
                            || policy.resolve_access_infallible(&cur) == FsAccessLevel::Deny
                        {
                            return Err(self.deny_err(
                                parent,
                                op,
                                VfsErrorCode::Eacces,
                                "deny rule",
                                "access denied by capability policy",
                            ));
                        }
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                }
                rest = remaining;
            }
            if let Some(next_path) = symlink_next {
                cur = Cow::Owned(next_path);
                continue;
            }
            let probed = if missing {
                ProbedStat::Missing
            } else if let Some(st) = leaf_stat {
                ProbedStat::Found(st)
            } else {
                ProbedStat::Unprobed
            };
            return Ok(Some((cur, probed, depth > 0)));
        }
        Err(
            VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                .with_path(cur.as_ref()),
        )
    }

    fn assert_access_shared_with_stat<'a>(
        &self,
        path: &'a str,
        op: &str,
        mode: AccessMode,
        follow_last: bool,
    ) -> VfsResult<Option<SharedAccessCheck<'a>>> {
        let policy = self.current_policy();
        if policy.is_unrestricted() {
            return Ok(Some((policy, Cow::Borrowed(path), ProbedStat::Unprobed)));
        }
        if policy.is_uniform() {
            self.check_access_level(policy.default_access, path, op, mode)?;
            return Ok(Some((policy, Cow::Borrowed(path), ProbedStat::Unprobed)));
        }
        let lexical = normalize_path_cow(path)?;
        if let Some((rule_prefix, level)) = policy.uniform_subtree_rule(&lexical)
            && self.inner.is_symlink_confined_to_prefix(rule_prefix)
        {
            self.check_access_level(level, &lexical, op, mode)?;
            return Ok(Some((policy, lexical, ProbedStat::Unprobed)));
        }
        self.check_path_access(&policy, &lexical, op, mode)?;
        let Some((effective, probed, followed_symlink)) =
            self.resolve_effective_path_shared(&policy, lexical, follow_last, op)?
        else {
            return Ok(None);
        };
        if followed_symlink {
            self.check_path_access(&policy, &effective, op, mode)?;
        }
        Ok(Some((policy, effective, probed)))
    }

    fn assert_access_shared_stat_only<'a>(
        &self,
        path: &'a str,
        op: &str,
        mode: AccessMode,
        follow_last: bool,
    ) -> VfsResult<Option<(Cow<'a, str>, ProbedStat)>> {
        if let PolicySource::Static(ref p) = self.policy {
            if p.is_unrestricted() {
                return Ok(Some((Cow::Borrowed(path), ProbedStat::Unprobed)));
            }
            if p.is_uniform() {
                self.check_access_level(p.default_access, path, op, mode)?;
                return Ok(Some((Cow::Borrowed(path), ProbedStat::Unprobed)));
            }
            let lexical = normalize_path_cow(path)?;
            if let Some((rule_prefix, level)) = p.uniform_subtree_rule(&lexical)
                && self.inner.is_symlink_confined_to_prefix(rule_prefix)
            {
                self.check_access_level(level, &lexical, op, mode)?;
                return Ok(Some((lexical, ProbedStat::Unprobed)));
            }
        }
        let Some((_, eff, probed)) =
            self.assert_access_shared_with_stat(path, op, mode, follow_last)?
        else {
            return Ok(None);
        };
        Ok(Some((eff, probed)))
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
    /// Uses a single O(min(D, D_rule)) trie walk and performs at most 1 `lstat` call.
    fn check_missing_ancestors_writable(
        &mut self,
        policy: &CompiledFsPolicy,
        effective: &str,
        op: &str,
    ) -> VfsResult<()> {
        if policy.is_uniform() || effective == "/" {
            return Ok(());
        }
        let Some(deepest_non_rw) = policy.deepest_non_rw_ancestor(effective) else {
            return Ok(());
        };
        if let Err(e) = self.inner.lstat(deepest_non_rw)
            && e.is_code(VfsErrorCode::Enoent)
        {
            self.check_path_access(policy, deepest_non_rw, op, AccessMode::Write)?;
        }
        Ok(())
    }

    fn check_inode_access(
        &self,
        ino: i64,
        op: &str,
        mode: AccessMode,
    ) -> VfsResult<&InodeMeta> {
        let meta = self.get_inode_meta(ino).ok_or_else(|| {
            VfsError::new(
                VfsErrorCode::Ebadf,
                format!("untracked or closed inode handle: {ino}"),
            )
            .with_syscall(op)
        })?;
        match mode {
            AccessMode::Meta => {}
            AccessMode::Read => {
                if !meta.readable {
                    return Err(self.deny_err(
                        meta.path.as_deref().unwrap_or("<inode>"),
                        op,
                        VfsErrorCode::Eacces,
                        "list-only rule",
                        "read access denied under list-only capability policy",
                    ));
                }
            }
            AccessMode::Write => {
                if !meta.writable {
                    return Err(self.deny_err(
                        meta.path.as_deref().unwrap_or("<inode>"),
                        op,
                        VfsErrorCode::Erofs,
                        "read-only inode",
                        "read-only path under capability policy",
                    ));
                }
            }
        }
        // Re-evaluate live SharedFsPolicy when its generation changed after this handle opened,
        // so policy hot-updates take effect immediately even on already-open inode handles.
        if self.is_shared_policy() {
            let policy = self.current_policy();
            if policy.generation != meta.opened_policy_gen && !policy.is_unrestricted() {
                if let Some(ref lex) = meta.lexical {
                    self.check_path_access(&policy, lex, op, mode)?;
                }
                if let Some(ref eff) = meta.path {
                    self.check_path_access(&policy, eff, op, mode)?;
                }
            }
        }
        Ok(meta)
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
        let policy_gen = policy.generation;
        let (distinct_lexical, effective, readable, writable) = if policy.is_unrestricted() {
            (None, normalize_path(path)?, true, true)
        } else if policy.is_uniform() {
            let norm = normalize_path(path)?;
            let level =
                self.check_access_level(policy.default_access, &norm, audit_op, required_mode)?;
            let readable = matches!(level, FsAccessLevel::Rw | FsAccessLevel::Ro);
            let writable = level == FsAccessLevel::Rw;
            (None, norm, readable, writable)
        } else {
            let lexical = normalize_path_cow(path)?;
            let lex_saved = lexical.clone();
            let lex_access = self.check_path_access(&policy, &lexical, audit_op, required_mode)?;
            let (effective, _, followed_symlink) =
                self.resolve_effective_path_with_stat(&policy, lexical, follow_last, audit_op)?;
            let eff_access = if followed_symlink {
                match self.check_path_access(&policy, &effective, audit_op, required_mode) {
                    Ok(a) => a,
                    Err(e) => {
                        self.inner.reset_probe_hint();
                        return Err(e);
                    }
                }
            } else {
                lex_access
            };
            let readable = matches!(lex_access, FsAccessLevel::Rw | FsAccessLevel::Ro)
                && matches!(eff_access, FsAccessLevel::Rw | FsAccessLevel::Ro);
            let writable = lex_access == FsAccessLevel::Rw && eff_access == FsAccessLevel::Rw;
            let distinct_lex = if followed_symlink && effective.as_ref() != lex_saved.as_ref() {
                Some(lex_saved.into_owned())
            } else {
                None
            };
            (distinct_lex, effective.into_owned(), readable, writable)
        };
        if !self.inner.supports_inode() {
            self.inner.reset_probe_hint();
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "inner VFS does not support inode handles",
            )
            .with_path(path));
        }
        let ino = self.inner.open_inode(&effective, follow_last)?;
        self.record_open_inode(
            ino,
            Some(effective),
            distinct_lexical,
            policy_gen,
            readable,
            writable,
        );
        Ok(ino)
    }
}

impl<V: Vfs> Vfs for PolicyVfs<V> {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        let eff = self.assert_access_only(path, "readFile", AccessMode::Read, true)?;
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
        let eff = self.assert_access_only(path, "appendFile", AccessMode::Write, true)?;
        self.inner.append_file(&eff, data)
    }

    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        let eff = self.assert_access_only(path, "truncate", AccessMode::Write, true)?;
        self.inner.truncate(&eff, length)
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let eff = self.assert_access_only(path, "readAt", AccessMode::Read, true)?;
        self.inner.read_at(&eff, offset, length)
    }

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let eff = self.assert_access_only(path, "readAt", AccessMode::Read, true)?;
        self.inner.read_at_into(&eff, offset, dst)
    }

    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let eff = self.assert_access_only(path, "writeAt", AccessMode::Write, true)?;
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
        let mut entries = self.inner.readdir(&eff)?;
        if let Some(denied) = policy.direct_denied_children(&eff) {
            entries.retain(|entry| !denied.contains(&entry.name));
        }
        Ok(entries)
    }

    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        let (policy, eff) = self.assert_access(path, "rmdir", AccessMode::Write, false)?;
        if recursive {
            self.check_subtree_writable(&policy, &eff, "rmdir")?;
        }
        self.inner.rmdir(&eff, recursive)
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let (eff, probed) = self.assert_access_stat_only(path, "stat", AccessMode::Meta, true)?;
        match probed {
            ProbedStat::Found(st) => {
                self.inner.reset_probe_hint();
                Ok(st)
            }
            ProbedStat::Missing => {
                self.inner.reset_probe_hint();
                Err(VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(path)
                    .with_syscall("stat"))
            }
            ProbedStat::Unprobed => self.inner.stat(&eff),
        }
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let (eff, probed) =
            self.assert_access_stat_only(path, "lstat", AccessMode::Meta, false)?;
        match probed {
            ProbedStat::Found(st) => {
                self.inner.reset_probe_hint();
                Ok(st)
            }
            ProbedStat::Missing => {
                self.inner.reset_probe_hint();
                Err(VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(path)
                    .with_syscall("lstat"))
            }
            ProbedStat::Unprobed => self.inner.lstat(&eff),
        }
    }

    fn exists(&mut self, path: &str) -> bool {
        if let PolicySource::Static(ref p) = self.policy
            && p.is_uniform()
        {
            return p.default_access != FsAccessLevel::Deny && self.inner.exists(path);
        }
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
        let Ok((effective, probed, followed_symlink)) =
            self.resolve_effective_path_with_stat(&policy, lexical, true, "exists")
        else {
            return false;
        };
        if followed_symlink && policy.resolve_access_infallible(&effective) == FsAccessLevel::Deny {
            self.inner.reset_probe_hint();
            return false;
        }
        match probed {
            ProbedStat::Found(_) => {
                self.inner.reset_probe_hint();
                true
            }
            ProbedStat::Missing => {
                self.inner.reset_probe_hint();
                false
            }
            ProbedStat::Unprobed => self.inner.exists(&effective),
        }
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

    fn may_have_cross_mount_symlinks(&self) -> bool {
        self.inner.may_have_cross_mount_symlinks()
    }

    fn may_have_any_symlinks(&self) -> bool {
        self.inner.may_have_any_symlinks()
    }

    fn is_symlink_confined_to_prefix(&self, norm_prefix: &str) -> bool {
        self.inner.is_symlink_confined_to_prefix(norm_prefix)
    }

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

    fn open_inode_with_stat(
        &mut self,
        path: &str,
        follow_last: bool,
        read: bool,
        write: bool,
    ) -> VfsResult<(i64, VfsStat)> {
        let policy = self.current_policy();
        let policy_gen = policy.generation;
        let audit_op = if write {
            "writeAt"
        } else if read {
            "readAt"
        } else {
            "openInode"
        };
        let initial_mode = if write {
            AccessMode::Write
        } else {
            AccessMode::Meta
        };
        let (distinct_lexical, effective, readable, writable, needs_file_read_check) =
            if policy.is_unrestricted() {
                (None, normalize_path_cow(path)?, true, true, false)
            } else if policy.is_uniform() {
                let norm = normalize_path_cow(path)?;
                let level = self.check_access_level(
                    policy.default_access,
                    &norm,
                    audit_op,
                    initial_mode,
                )?;
                let readable = matches!(level, FsAccessLevel::Rw | FsAccessLevel::Ro);
                let writable = level == FsAccessLevel::Rw;
                (None, norm, readable, writable, read && !readable)
            } else {
                let lexical = normalize_path_cow(path)?;
                if let Some((rule_prefix, level)) = policy.uniform_subtree_rule(&lexical)
                    && self.inner.is_symlink_confined_to_prefix(rule_prefix)
                {
                    let level = self.check_access_level(level, &lexical, audit_op, initial_mode)?;
                    let readable = matches!(level, FsAccessLevel::Rw | FsAccessLevel::Ro);
                    let writable = level == FsAccessLevel::Rw;
                    (None, lexical, readable, writable, read && !readable)
                } else {
                    let lex_saved = lexical.clone();
                    let lex_access =
                        self.check_path_access(&policy, &lexical, audit_op, initial_mode)?;
                    let (eff, _, followed_symlink) = self.resolve_effective_path_with_stat(
                        &policy,
                        lexical,
                        follow_last,
                        audit_op,
                    )?;
                    let eff_access = if followed_symlink {
                        match self.check_path_access(&policy, &eff, audit_op, initial_mode) {
                            Ok(a) => a,
                            Err(e) => {
                                self.inner.reset_probe_hint();
                                return Err(e);
                            }
                        }
                    } else {
                        lex_access
                    };
                    let readable = matches!(lex_access, FsAccessLevel::Rw | FsAccessLevel::Ro)
                        && matches!(eff_access, FsAccessLevel::Rw | FsAccessLevel::Ro);
                    let writable =
                        lex_access == FsAccessLevel::Rw && eff_access == FsAccessLevel::Rw;
                    let distinct_lex = if followed_symlink && eff.as_ref() != lex_saved.as_ref() {
                        Some(lex_saved.into_owned())
                    } else {
                        None
                    };
                    (distinct_lex, eff, readable, writable, read && !readable)
                }
            };
        if !self.inner.supports_inode() {
            self.inner.reset_probe_hint();
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "inner VFS does not support inode handles",
            )
            .with_path(path));
        }
        let (ino, st) = self
            .inner
            .open_inode_with_stat(&effective, follow_last, read && readable, write)?;
        if needs_file_read_check && st.file_type != FileType::Dir {
            self.inner.close_inode(ino);
            return Err(self.deny_err(
                &effective,
                "readAt",
                VfsErrorCode::Eacces,
                "list-only rule",
                "read access denied under list-only capability policy",
            ));
        }
        let store_path = if self.is_shared_policy()
            || st.file_type == FileType::Dir
            || !readable
            || !writable
        {
            Some(effective.into_owned())
        } else {
            None
        };
        self.record_open_inode(
            ino,
            store_path,
            distinct_lexical,
            policy_gen,
            readable,
            writable,
        );
        Ok((ino, st))
    }

    fn close_inode(&mut self, ino: i64) {
        if ino >= 1 && (ino as usize) <= SMALL_INODE_SLOTS {
            let idx = (ino as usize) - 1;
            if let Some(slot) = self.small_inodes.get_mut(idx)
                && let Some(meta) = slot.as_mut()
            {
                if meta.ref_count <= 1 {
                    *slot = None;
                } else {
                    meta.ref_count -= 1;
                }
            }
        } else if let Some(meta) = self.inode_access.get_mut(&ino) {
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

    fn stat_inode_shared(&self, ino: i64) -> VfsResult<Option<VfsStat>> {
        self.check_inode_access(ino, "statInode", AccessMode::Meta)?;
        self.inner.stat_inode_shared(ino)
    }

    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.check_inode_access(ino, "readInodeAt", AccessMode::Read)?;
        self.inner.read_inode_at(ino, offset, length)
    }

    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.check_inode_access(ino, "readInodeAt", AccessMode::Read)?;
        self.inner.read_inode_at_into(ino, offset, dst)
    }

    fn read_inode_at_into_shared(
        &self,
        ino: i64,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        self.check_inode_access(ino, "readInodeAt", AccessMode::Read)?;
        self.inner.read_inode_at_into_shared(ino, offset, dst)
    }

    fn stat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        let Some((eff, probed)) =
            self.assert_access_shared_stat_only(path, "stat", AccessMode::Meta, true)?
        else {
            return Ok(None);
        };
        match probed {
            ProbedStat::Found(st) => Ok(Some(st)),
            ProbedStat::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("stat")),
            ProbedStat::Unprobed => self.inner.stat_shared(&eff),
        }
    }

    fn lstat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        let Some((eff, probed)) =
            self.assert_access_shared_stat_only(path, "lstat", AccessMode::Meta, false)?
        else {
            return Ok(None);
        };
        match probed {
            ProbedStat::Found(st) => Ok(Some(st)),
            ProbedStat::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("lstat")),
            ProbedStat::Unprobed => self.inner.lstat_shared(&eff),
        }
    }

    fn exists_shared(&self, path: &str) -> Option<bool> {
        if let PolicySource::Static(ref p) = self.policy
            && p.is_uniform()
        {
            return if p.default_access == FsAccessLevel::Deny {
                Some(false)
            } else {
                self.inner.exists_shared(path)
            };
        }
        let policy = self.current_policy();
        if policy.is_uniform() {
            return if policy.default_access == FsAccessLevel::Deny {
                Some(false)
            } else {
                self.inner.exists_shared(path)
            };
        }
        let Ok(lexical) = normalize_path_cow(path) else {
            return Some(false);
        };
        if policy.resolve_access_infallible(&lexical) == FsAccessLevel::Deny {
            return Some(false);
        }
        if let Some((rule_prefix, _)) = policy.uniform_subtree_rule(&lexical)
            && self.inner.is_symlink_confined_to_prefix(rule_prefix)
        {
            return self.inner.exists_shared(&lexical);
        }
        let Ok(resolved) =
            self.resolve_effective_path_shared(&policy, lexical, true, "exists")
        else {
            return Some(false);
        };
        let (effective, probed, followed_symlink) = resolved?;
        if followed_symlink && policy.resolve_access_infallible(&effective) == FsAccessLevel::Deny {
            return Some(false);
        }
        match probed {
            ProbedStat::Found(_) => Some(true),
            ProbedStat::Missing => Some(false),
            ProbedStat::Unprobed => self.inner.exists_shared(&effective),
        }
    }

    fn readdir_shared(&self, path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        let Some((policy, eff, _)) =
            self.assert_access_shared_with_stat(path, "readdir", AccessMode::Meta, true)?
        else {
            return Ok(None);
        };
        let Some(mut entries) = self.inner.readdir_shared(&eff)? else {
            return Ok(None);
        };
        if let Some(denied) = policy.direct_denied_children(&eff) {
            entries.retain(|entry| !denied.contains(&entry.name));
        }
        Ok(Some(entries))
    }

    fn readlink_shared(&self, path: &str) -> VfsResult<Option<String>> {
        let Some((eff, _)) =
            self.assert_access_shared_stat_only(path, "readlink", AccessMode::Meta, false)?
        else {
            return Ok(None);
        };
        self.inner.readlink_shared(&eff)
    }

    fn read_at_into_shared(
        &self,
        path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        let Some((eff, _)) =
            self.assert_access_shared_stat_only(path, "readAt", AccessMode::Read, true)?
        else {
            return Ok(None);
        };
        self.inner.read_at_into_shared(&eff, offset, dst)
    }

    fn read_file_shared(&self, path: &str) -> VfsResult<Option<Vec<u8>>> {
        let Some((eff, _)) =
            self.assert_access_shared_stat_only(path, "readFile", AccessMode::Read, true)?
        else {
            return Ok(None);
        };
        self.inner.read_file_shared(&eff)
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
        let (lexical, base_path) = {
            let meta = self.check_inode_access(ino, "readdirInode", AccessMode::Meta)?;
            (meta.lexical.clone(), meta.path.clone())
        };
        let mut entries = self.inner.readdir_inode(ino)?;
        if base_path.is_some() || lexical.is_some() {
            let policy = self.current_policy();
            if let Some(ref base_path) = base_path
                && let Some(denied) = policy.direct_denied_children(base_path)
            {
                entries.retain(|entry| !denied.contains(&entry.name));
            }
            if let Some(ref lexical) = lexical
                && Some(lexical) != base_path.as_ref()
                && let Some(denied) = policy.direct_denied_children(lexical)
            {
                entries.retain(|entry| !denied.contains(&entry.name));
            }
        }
        Ok(entries)
    }

    fn probe_path(&mut self, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> {
        if let PolicySource::Static(ref p) = self.policy
            && p.is_uniform()
        {
            if p.default_access == FsAccessLevel::Deny {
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

    #[inline]
    fn reset_probe_hint(&mut self) {
        self.inner.reset_probe_hint();
    }

    #[inline]
    fn enter_dir_cache_scope(&mut self) {
        self.inner.enter_dir_cache_scope();
    }

    #[inline]
    fn exit_dir_cache_scope(&mut self) {
        self.inner.exit_dir_cache_scope();
    }
}
