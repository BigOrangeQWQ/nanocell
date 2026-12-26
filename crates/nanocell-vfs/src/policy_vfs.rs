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

#[derive(Clone, Copy)]
struct PolicyLookup<'a> {
    access: FsAccessLevel,
    has_non_root_deny_ancestor: bool,
    uniform_subtree_prefix: Option<&'a str>,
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

    /// Single-pass top-down trie lookup computing:
    /// - `access`: effective longest-prefix access level for `norm_path`
    /// - `has_non_root_deny_ancestor`: whether any strict non-root ancestor has effective access `Deny`
    /// - `uniform_subtree_prefix`: explicit non-`Deny` rule prefix with zero descendant rules
    ///   and no explicit `Deny` rule ancestor (when applicable).
    #[inline]
    fn evaluate_path<'a>(&self, norm_path: &'a str) -> PolicyLookup<'a> {
        let mut cur_access = self.trie.access.unwrap_or(self.default_access);
        if norm_path == "/" || self.rules.is_empty() {
            return PolicyLookup {
                access: cur_access,
                has_non_root_deny_ancestor: false,
                uniform_subtree_prefix: None,
            };
        }
        let mut node = &self.trie;
        let mut best_rule: Option<(usize, &PolicyTrieNode)> = None;
        let mut has_explicit_deny_rule = false;
        let mut has_non_root_deny_ancestor = false;
        let mut pos = 0usize;
        let mut rest = &norm_path[1..];
        while !rest.is_empty() {
            let (seg, remaining) = crate::path::next_segment(rest);
            let is_last = remaining.is_empty();
            let next_pos = pos + 1 + seg.len();
            match node.children.get(seg) {
                Some(child) => {
                    node = child;
                    if let Some(acc) = child.access {
                        cur_access = acc;
                        if acc == FsAccessLevel::Deny {
                            has_explicit_deny_rule = true;
                        } else {
                            best_rule = Some((next_pos, child));
                        }
                    }
                    if !is_last && cur_access == FsAccessLevel::Deny {
                        has_non_root_deny_ancestor = true;
                    }
                    pos = next_pos;
                }
                None => {
                    if !is_last && cur_access == FsAccessLevel::Deny {
                        has_non_root_deny_ancestor = true;
                    }
                    break;
                }
            }
            rest = remaining;
        }
        let uniform_subtree_prefix = if !has_explicit_deny_rule {
            best_rule.and_then(|(rule_end, rule_node)| {
                rule_node
                    .children
                    .is_empty()
                    .then_some(&norm_path[..rule_end])
            })
        } else {
            None
        };
        PolicyLookup {
            access: cur_access,
            has_non_root_deny_ancestor,
            uniform_subtree_prefix,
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
        let lookup = policy.evaluate_path(&lexical);
        self.check_access_level(lookup.access, &lexical, op, mode)?;
        if let Some(rule_prefix) = lookup.uniform_subtree_prefix
            && self.inner.is_symlink_confined_to_prefix(rule_prefix)
        {
            return Ok((policy, lexical, ProbedStat::Unprobed));
        }
        if !lookup.has_non_root_deny_ancestor && self.inner.path_has_no_symlinks(&lexical) {
            return Ok((policy, lexical, ProbedStat::Unprobed));
        }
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

    /// Fast variant of `assert_access_with_stat` that skips `Arc::clone` for static policies
    /// when the caller does not need the `CompiledFsPolicy` snapshot afterwards.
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
            let lookup = p.evaluate_path(&lexical);
            self.check_access_level(lookup.access, &lexical, op, mode)?;
            if let Some(rule_prefix) = lookup.uniform_subtree_prefix
                && self.inner.is_symlink_confined_to_prefix(rule_prefix)
            {
                return Ok((lexical, ProbedStat::Unprobed));
            }
            if !lookup.has_non_root_deny_ancestor && self.inner.path_has_no_symlinks(&lexical) {
                return Ok((lexical, ProbedStat::Unprobed));
            }
            let p_arc = Arc::clone(p);
            let (effective, probed, followed_symlink) =
                self.resolve_effective_path_with_stat(&p_arc, lexical, follow_last, op)?;
            if followed_symlink
                && let Err(e) = self.check_path_access(&p_arc, &effective, op, mode)
            {
                self.inner.reset_probe_hint();
                return Err(e);
            }
            return Ok((effective, probed));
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

    /// Single-pass $O(D)$ `&self` counterpart to `resolve_effective_path_with_stat`, enforcing
    /// identical intermediate `Deny`-hop rejection and `ENOTDIR` oracle blocking via
    /// `self.inner.probe_path_shared`. Returns `Ok(None)` if the inner VFS requires `&mut self`.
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
            let Some(outcome) = self.inner.probe_path_shared(&cur, follow_last)? else {
                return Ok(None);
            };
            match outcome {
                PathResolveOutcome::Direct { stat } => {
                    let probed = match stat {
                        Some(st) => ProbedStat::Found(st),
                        None => ProbedStat::Missing,
                    };
                    return Ok(Some((cur, probed, depth > 0)));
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
        let lookup = policy.evaluate_path(&lexical);
        self.check_access_level(lookup.access, &lexical, op, mode)?;
        if let Some(rule_prefix) = lookup.uniform_subtree_prefix
            && self.inner.is_symlink_confined_to_prefix(rule_prefix)
        {
            return Ok(Some((policy, lexical, ProbedStat::Unprobed)));
        }
        if !lookup.has_non_root_deny_ancestor && self.inner.path_has_no_symlinks(&lexical) {
            return Ok(Some((policy, lexical, ProbedStat::Unprobed)));
        }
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
            let lookup = p.evaluate_path(&lexical);
            self.check_access_level(lookup.access, &lexical, op, mode)?;
            if let Some(rule_prefix) = lookup.uniform_subtree_prefix
                && self.inner.is_symlink_confined_to_prefix(rule_prefix)
            {
                return Ok(Some((lexical, ProbedStat::Unprobed)));
            }
            if !lookup.has_non_root_deny_ancestor && self.inner.path_has_no_symlinks(&lexical) {
                return Ok(Some((lexical, ProbedStat::Unprobed)));
            }
            let Some((effective, probed, followed_symlink)) =
                self.resolve_effective_path_shared(p, lexical, follow_last, op)?
            else {
                return Ok(None);
            };
            if followed_symlink {
                self.check_path_access(p, &effective, op, mode)?;
            }
            return Ok(Some((effective, probed)));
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
        let lookup = policy.evaluate_path(&lexical);
        if lookup.access == FsAccessLevel::Deny {
            return false;
        }
        if let Some(rule_prefix) = lookup.uniform_subtree_prefix
            && self.inner.is_symlink_confined_to_prefix(rule_prefix)
        {
            return self.inner.exists(&lexical);
        }
        if !lookup.has_non_root_deny_ancestor && self.inner.path_has_no_symlinks(&lexical) {
            return self.inner.exists(&lexical);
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

    fn copy_file_reflink(&mut self, src: &str, dst: &str) -> VfsResult<u64> {
        let (_, src_eff) = self.assert_access(src, "copyFileReflink", AccessMode::Read, true)?;
        let (_, dst_eff) = self.assert_access(dst, "copyFileReflink", AccessMode::Write, true)?;
        self.inner.copy_file_reflink(&src_eff, &dst_eff)
    }

    fn copy_file_range(
        &mut self,
        src: &str,
        src_off: u64,
        dst: &str,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        let (_, src_eff) = self.assert_access(src, "copyFileRange", AccessMode::Read, true)?;
        let (_, dst_eff) = self.assert_access(dst, "copyFileRange", AccessMode::Write, true)?;
        self.inner
            .copy_file_range(&src_eff, src_off, &dst_eff, dst_off, len)
    }

    fn copy_inode_range(
        &mut self,
        src_ino: i64,
        src_off: u64,
        dst_ino: i64,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        self.check_inode_access(src_ino, "copyInodeRange", AccessMode::Read)?;
        self.check_inode_access(dst_ino, "copyInodeRange", AccessMode::Write)?;
        self.inner
            .copy_inode_range(src_ino, src_off, dst_ino, dst_off, len)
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

    fn path_has_no_symlinks(&self, norm_path: &str) -> bool {
        self.inner.path_has_no_symlinks(norm_path)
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
                let lookup = policy.evaluate_path(&lexical);
                let lex_access =
                    self.check_access_level(lookup.access, &lexical, audit_op, initial_mode)?;
                let skip_probe = (lookup
                    .uniform_subtree_prefix
                    .is_some_and(|rp| self.inner.is_symlink_confined_to_prefix(rp)))
                    || (!lookup.has_non_root_deny_ancestor
                        && self.inner.path_has_no_symlinks(&lexical));
                if skip_probe {
                    let readable = matches!(lex_access, FsAccessLevel::Rw | FsAccessLevel::Ro);
                    let writable = lex_access == FsAccessLevel::Rw;
                    (None, lexical, readable, writable, read && !readable)
                } else {
                    let lex_saved = lexical.clone();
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
        let lookup = policy.evaluate_path(&lexical);
        if lookup.access == FsAccessLevel::Deny {
            return Some(false);
        }
        if let Some(rule_prefix) = lookup.uniform_subtree_prefix
            && self.inner.is_symlink_confined_to_prefix(rule_prefix)
        {
            return self.inner.exists_shared(&lexical);
        }
        if !lookup.has_non_root_deny_ancestor && self.inner.path_has_no_symlinks(&lexical) {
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
        let Some((policy, eff, probed)) =
            self.assert_access_shared_with_stat(path, "readdir", AccessMode::Meta, true)?
        else {
            return Ok(None);
        };
        let entries_opt = match probed {
            ProbedStat::Missing => {
                return Err(VfsError::new(
                    VfsErrorCode::Enoent,
                    "no such file or directory",
                )
                .with_path(path)
                .with_syscall("readdir"));
            }
            ProbedStat::Found(st) => {
                if st.file_type != FileType::Dir {
                    return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                        .with_path(path)
                        .with_syscall("readdir"));
                }
                self.inner.readdir_probed_shared(&eff)?
            }
            ProbedStat::Unprobed => self.inner.readdir_shared(&eff)?,
        };
        let Some(mut entries) = entries_opt else {
            return Ok(None);
        };
        if let Some(denied) = policy.direct_denied_children(&eff) {
            entries.retain(|entry| !denied.contains(&entry.name));
        }
        Ok(Some(entries))
    }

    fn readlink_shared(&self, path: &str) -> VfsResult<Option<String>> {
        let Some((eff, probed)) =
            self.assert_access_shared_stat_only(path, "readlink", AccessMode::Meta, false)?
        else {
            return Ok(None);
        };
        match probed {
            ProbedStat::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("readlink")),
            ProbedStat::Found(st) if st.file_type != FileType::Symlink => Err(VfsError::new(
                VfsErrorCode::Einval,
                "invalid argument (not a symlink)",
            )
            .with_path(path)
            .with_syscall("readlink")),
            _ => self.inner.readlink_shared(&eff),
        }
    }

    fn read_at_into_shared(
        &self,
        path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        let Some((eff, probed)) =
            self.assert_access_shared_stat_only(path, "readAt", AccessMode::Read, true)?
        else {
            return Ok(None);
        };
        match probed {
            ProbedStat::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("readAt")),
            ProbedStat::Found(st) => {
                if st.file_type == FileType::Dir {
                    return Err(VfsError::new(
                        VfsErrorCode::Eisdir,
                        "illegal operation on a directory",
                    )
                    .with_path(path)
                    .with_syscall("readAt"));
                }
                if dst.is_empty() || offset >= st.size {
                    return Ok(Some(0));
                }
                self.inner.read_at_into_probed_shared(&eff, offset, dst)
            }
            ProbedStat::Unprobed => self.inner.read_at_into_shared(&eff, offset, dst),
        }
    }

    fn read_file_shared(&self, path: &str) -> VfsResult<Option<Vec<u8>>> {
        let Some((eff, probed)) =
            self.assert_access_shared_stat_only(path, "readFile", AccessMode::Read, true)?
        else {
            return Ok(None);
        };
        match probed {
            ProbedStat::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("readFile")),
            ProbedStat::Found(st) => {
                if st.file_type == FileType::Dir {
                    return Err(VfsError::new(
                        VfsErrorCode::Eisdir,
                        "illegal operation on a directory",
                    )
                    .with_path(path)
                    .with_syscall("readFile"));
                }
                self.inner.read_file_probed_shared(&eff)
            }
            ProbedStat::Unprobed => self.inner.read_file_shared(&eff),
        }
    }

    fn probe_path_shared(
        &self,
        norm_path: &str,
        follow_last: bool,
    ) -> VfsResult<Option<PathResolveOutcome>> {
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
            return self.inner.probe_path_shared(norm_path, follow_last);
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
            return self.inner.probe_path_shared(norm_path, follow_last);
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
        let Some(outcome) = self.inner.probe_path_shared(norm_path, follow_last)? else {
            return Ok(None);
        };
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
        Ok(Some(outcome))
    }

    fn read_at_into_probed_shared(
        &self,
        norm_path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        if let PolicySource::Static(ref p) = self.policy
            && p.is_uniform()
        {
            self.check_access_level(p.default_access, norm_path, "readAt", AccessMode::Read)?;
            return self.inner.read_at_into_probed_shared(norm_path, offset, dst);
        }
        let policy = self.current_policy();
        if policy.is_uniform() {
            self.check_access_level(policy.default_access, norm_path, "readAt", AccessMode::Read)?;
            return self.inner.read_at_into_probed_shared(norm_path, offset, dst);
        }
        self.read_at_into_shared(norm_path, offset, dst)
    }

    fn read_file_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<u8>>> {
        if let PolicySource::Static(ref p) = self.policy
            && p.is_uniform()
        {
            self.check_access_level(p.default_access, norm_path, "readFile", AccessMode::Read)?;
            return self.inner.read_file_probed_shared(norm_path);
        }
        let policy = self.current_policy();
        if policy.is_uniform() {
            self.check_access_level(policy.default_access, norm_path, "readFile", AccessMode::Read)?;
            return self.inner.read_file_probed_shared(norm_path);
        }
        self.read_file_shared(norm_path)
    }

    fn readdir_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        if let PolicySource::Static(ref p) = self.policy
            && p.is_uniform()
        {
            self.check_access_level(p.default_access, norm_path, "readdir", AccessMode::Meta)?;
            return self.inner.readdir_probed_shared(norm_path);
        }
        let policy = self.current_policy();
        if policy.is_uniform() {
            self.check_access_level(policy.default_access, norm_path, "readdir", AccessMode::Meta)?;
            return self.inner.readdir_probed_shared(norm_path);
        }
        self.readdir_shared(norm_path)
    }

    fn get_rev_shared(&self) -> VfsResult<Option<i64>> {
        self.inner.get_rev_shared()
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

#[cfg(test)]
mod reflink_policy_tests {
    use super::*;
    use crate::{MemoryVfs, MountVfs, SqliteVfs, SqliteVfsOptions};

    #[test]
    fn policy_vfs_and_mount_vfs_enforce_acl_and_forward_cas_reflink() {
        let mut root = SqliteVfs::new(SqliteVfsOptions::default()).unwrap();
        root.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        root.mkdir("/secret", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        root.mkdir("/ro", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        root.write_file("/work/a.bin", &vec![0x5a; 128 * 1024], WriteFileOptions::default())
            .unwrap();
        root.write_file("/secret/key", b"top-secret", WriteFileOptions::default())
            .unwrap();
        root.write_file("/ro/readme", b"readonly", WriteFileOptions::default())
            .unwrap();
        root.symlink("/secret/key", "/work/escape_link").unwrap();

        let mut mount = MountVfs::new(Box::new(root));
        mount
            .mount("/tmp", Box::new(MemoryVfs::new()))
            .unwrap();

        let mut policy = PolicyVfs::new(
            mount,
            PolicyVfsOptions {
                rules: vec![
                    FsPolicyRule {
                        prefix: "/work".to_string(),
                        access: FsAccessLevel::Rw,
                    },
                    FsPolicyRule {
                        prefix: "/tmp".to_string(),
                        access: FsAccessLevel::Rw,
                    },
                    FsPolicyRule {
                        prefix: "/ro".to_string(),
                        access: FsAccessLevel::Ro,
                    },
                    FsPolicyRule {
                        prefix: "/secret".to_string(),
                        access: FsAccessLevel::Deny,
                    },
                ],
                default_access: FsAccessLevel::Deny,
                on_audit: None,
            },
        )
        .unwrap();

        // Allowed same-mount RW reflink forwards cleanly.
        assert_eq!(
            policy.copy_file_reflink("/work/a.bin", "/work/b.bin").unwrap(),
            128 * 1024
        );
        assert_eq!(policy.read_file("/work/b.bin").unwrap().len(), 128 * 1024);

        // Allowed cross-mount copy (/work SqliteVfs -> /tmp MemoryVfs) streams cleanly.
        assert_eq!(
            policy.copy_file_reflink("/work/a.bin", "/tmp/c.bin").unwrap(),
            128 * 1024
        );
        assert_eq!(policy.read_file("/tmp/c.bin").unwrap().len(), 128 * 1024);

        // Policy deny on src blocks copy_file_reflink & copy_file_range.
        let err = policy
            .copy_file_reflink("/secret/key", "/work/leaked")
            .unwrap_err();
        assert!(err.is_code(VfsErrorCode::Eacces));
        let err_range = policy
            .copy_file_range("/secret/key", 0, "/work/b.bin", 0, 10)
            .unwrap_err();
        assert!(err_range.is_code(VfsErrorCode::Eacces));

        // Symlink escape pointing into /secret is blocked!
        let err_sym = policy
            .copy_file_reflink("/work/escape_link", "/work/leaked2")
            .unwrap_err();
        assert!(err_sym.is_code(VfsErrorCode::Eacces));

        // Policy RO on dst blocks copy_file_reflink, copy_file_range, and copy_inode_range.
        let err_ro = policy
            .copy_file_reflink("/work/a.bin", "/ro/overwrite")
            .unwrap_err();
        assert!(err_ro.is_code(VfsErrorCode::Erofs));
        let err_ro_range = policy
            .copy_file_range("/work/a.bin", 0, "/ro/readme", 0, 8)
            .unwrap_err();
        assert!(err_ro_range.is_code(VfsErrorCode::Erofs));

        // Inode-level copy_inode_range respects RO / RW policy.
        let src_ino = policy.open_inode_with_mode("/ro/readme", true, true, false).unwrap();
        let dst_ro_ino = policy.open_inode_with_mode("/ro/readme", true, true, false).unwrap();
        let dst_rw_ino = policy.open_inode_with_mode("/work/b.bin", true, true, true).unwrap();
        let err_ino_ro = policy
            .copy_inode_range(src_ino, 0, dst_ro_ino, 0, 4)
            .unwrap_err();
        assert!(err_ino_ro.is_code(VfsErrorCode::Erofs));
        assert_eq!(
            policy.copy_inode_range(src_ino, 0, dst_rw_ino, 0, 8).unwrap(),
            8
        );
        assert_eq!(policy.read_at("/work/b.bin", 0, 8).unwrap(), b"readonly");
        policy.close_inode(src_ino);
        policy.close_inode(dst_ro_ino);
        policy.close_inode(dst_rw_ino);
    }

    #[test]
    fn deep_12_level_and_4thread_concurrent_shared_read_bench_and_security() {
        use std::fs;
        use std::sync::{Arc, Barrier, Mutex};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread;
        use std::time::Instant;

        use crate::{HostRoVfs, OverlayVfs, OverlayVfsOptions, VfsRwLock};

        // Counting wrapper to measure exact inner VFS dispatch calls on deep trees.
        struct CountingVfs<Inner: Vfs> {
            inner: Inner,
            lstat_shared_calls: Arc<AtomicUsize>,
            probe_shared_calls: Arc<AtomicUsize>,
            read_at_shared_calls: Arc<AtomicUsize>,
            read_at_probed_calls: Arc<AtomicUsize>,
        }
        impl<Inner: Vfs> Vfs for CountingVfs<Inner> {
            fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> { self.inner.read_file(path) }
            fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> { self.inner.write_file(path, data, opts) }
            fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> { self.inner.append_file(path, data) }
            fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> { self.inner.truncate(path, length) }
            fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> { self.inner.read_at(path, offset, length) }
            fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> { self.inner.read_at_into(path, offset, dst) }
            fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> { self.inner.write_at(path, offset, data) }
            fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> { self.inner.mkdir(path, opts) }
            fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> { self.inner.readdir(path) }
            fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> { self.inner.rmdir(path, recursive) }
            fn stat(&mut self, path: &str) -> VfsResult<VfsStat> { self.inner.stat(path) }
            fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> { self.inner.lstat(path) }
            fn exists(&mut self, path: &str) -> bool { self.inner.exists(path) }
            fn unlink(&mut self, path: &str) -> VfsResult<()> { self.inner.unlink(path) }
            fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> { self.inner.rm(path, opts) }
            fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> { self.inner.rename(old_path, new_path) }
            fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> { self.inner.copy_file(src, dst) }
            fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> { self.inner.chmod(path, mode) }
            fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> { self.inner.utimes(path, atime_ms, mtime_ms) }
            fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> { self.inner.symlink(target, link_path) }
            fn readlink(&mut self, path: &str) -> VfsResult<String> { self.inner.readlink(path) }
            fn realpath(&mut self, path: &str) -> VfsResult<String> { self.inner.realpath(path) }
            fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> { self.inner.link(existing_path, new_path) }
            crate::delegate_vfs_tx_and_snapshot!(self => self.inner);
            fn may_have_cross_mount_symlinks(&self) -> bool { self.inner.may_have_cross_mount_symlinks() }
            fn may_have_any_symlinks(&self) -> bool { self.inner.may_have_any_symlinks() }
            fn is_symlink_confined_to_prefix(&self, norm_prefix: &str) -> bool { self.inner.is_symlink_confined_to_prefix(norm_prefix) }
            fn path_has_no_symlinks(&self, norm_path: &str) -> bool { self.inner.path_has_no_symlinks(norm_path) }
            fn supports_inode(&self) -> bool { self.inner.supports_inode() }
            fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> { self.inner.open_inode(path, follow_last) }
            fn open_inode_with_mode(&mut self, path: &str, follow_last: bool, read: bool, write: bool) -> VfsResult<i64> { self.inner.open_inode_with_mode(path, follow_last, read, write) }
            fn open_inode_with_stat(&mut self, path: &str, follow_last: bool, read: bool, write: bool) -> VfsResult<(i64, VfsStat)> { self.inner.open_inode_with_stat(path, follow_last, read, write) }
            fn close_inode(&mut self, ino: i64) { self.inner.close_inode(ino) }
            fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> { self.inner.stat_inode(ino) }
            fn stat_inode_shared(&self, ino: i64) -> VfsResult<Option<VfsStat>> { self.inner.stat_inode_shared(ino) }
            fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> { self.inner.read_inode_at(ino, offset, length) }
            fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> { self.inner.read_inode_at_into(ino, offset, dst) }
            fn read_inode_at_into_shared(&self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<Option<usize>> { self.inner.read_inode_at_into_shared(ino, offset, dst) }
            fn stat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> { self.inner.stat_shared(path) }
            fn lstat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
                self.lstat_shared_calls.fetch_add(1, Ordering::Relaxed);
                self.inner.lstat_shared(path)
            }
            fn exists_shared(&self, path: &str) -> Option<bool> { self.inner.exists_shared(path) }
            fn readdir_shared(&self, path: &str) -> VfsResult<Option<Vec<VfsDirent>>> { self.inner.readdir_shared(path) }
            fn readlink_shared(&self, path: &str) -> VfsResult<Option<String>> { self.inner.readlink_shared(path) }
            fn read_at_into_shared(&self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<Option<usize>> {
                self.read_at_shared_calls.fetch_add(1, Ordering::Relaxed);
                self.inner.read_at_into_shared(path, offset, dst)
            }
            fn read_file_shared(&self, path: &str) -> VfsResult<Option<Vec<u8>>> { self.inner.read_file_shared(path) }
            fn probe_path_shared(&self, norm_path: &str, follow_last: bool) -> VfsResult<Option<PathResolveOutcome>> {
                self.probe_shared_calls.fetch_add(1, Ordering::Relaxed);
                self.inner.probe_path_shared(norm_path, follow_last)
            }
            fn read_at_into_probed_shared(&self, norm_path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<Option<usize>> {
                self.read_at_probed_calls.fetch_add(1, Ordering::Relaxed);
                self.inner.read_at_into_probed_shared(norm_path, offset, dst)
            }
            fn read_file_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<u8>>> { self.inner.read_file_probed_shared(norm_path) }
            fn readdir_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<VfsDirent>>> { self.inner.readdir_probed_shared(norm_path) }
            fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> { self.inner.write_inode_at(ino, offset, data) }
            fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> { self.inner.append_inode(ino, data) }
            fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> { self.inner.truncate_inode(ino, length) }
            fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> { self.inner.readdir_inode(ino) }
            fn probe_path(&mut self, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> { self.inner.probe_path(norm_path, follow_last) }
        }

        let tmp = tempfile::tempdir().unwrap();
        let deep_rel = "d01/d02/d03/d04/d05/d06/d07/d08/d09/d10/d11/d12";
        let host_deep = tmp.path().join(deep_rel);
        fs::create_dir_all(&host_deep).unwrap();
        let payload = vec![0x42u8; 64 * 1024];
        fs::write(host_deep.join("leaf.bin"), &payload).unwrap();
        for i in 0..16 {
            fs::write(host_deep.join(format!("item_{i:02}.txt")), b"entry").unwrap();
        }
        fs::create_dir_all(tmp.path().join("secret")).unwrap();
        fs::write(tmp.path().join("secret/key.txt"), b"top-secret").unwrap();
        fs::create_dir_all(tmp.path().join("list_only")).unwrap();
        fs::write(tmp.path().join("list_only/meta.txt"), b"no-read").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                "../../../../../../../../../../../../secret/key.txt",
                host_deep.join("escape_secret"),
            )
            .unwrap();
            std::os::unix::fs::symlink("leaf.bin", host_deep.join("good_link")).unwrap();
        }

        let lstat_cnt = Arc::new(AtomicUsize::new(0));
        let probe_cnt = Arc::new(AtomicUsize::new(0));
        let read_at_cnt = Arc::new(AtomicUsize::new(0));
        let read_probed_cnt = Arc::new(AtomicUsize::new(0));
        let counted_ro = CountingVfs {
            inner: HostRoVfs::new(tmp.path()).unwrap(),
            lstat_shared_calls: Arc::clone(&lstat_cnt),
            probe_shared_calls: Arc::clone(&probe_cnt),
            read_at_shared_calls: Arc::clone(&read_at_cnt),
            read_at_probed_calls: Arc::clone(&read_probed_cnt),
        };

        let mut mem = MemoryVfs::new();
        mem.write_file(
            &format!("/{deep_rel}/leaf.bin"),
            &payload,
            WriteFileOptions { recursive: true, mode: None },
        )
        .unwrap();
        mem.write_file(
            "/secret/key.txt",
            b"mem-secret",
            WriteFileOptions { recursive: true, mode: None },
        )
        .unwrap();
        mem.write_file(
            "/deny_file",
            b"not-a-dir",
            WriteFileOptions { recursive: true, mode: None },
        )
        .unwrap();

        let mut mount = MountVfs::new(Box::new(SqliteVfs::in_memory().unwrap()));
        mount
            .mount("/work", Box::new(OverlayVfs::new(OverlayVfsOptions::new(tmp.path())).unwrap()))
            .unwrap();
        mount.mount("/ro", Box::new(counted_ro)).unwrap();
        mount.mount("/mem", Box::new(mem)).unwrap();

        let policy = PolicyVfs::new(
            mount,
            PolicyVfsOptions {
                rules: vec![
                    FsPolicyRule { prefix: "/work".to_string(), access: FsAccessLevel::Rw },
                    FsPolicyRule { prefix: "/work/secret".to_string(), access: FsAccessLevel::Deny },
                    FsPolicyRule { prefix: "/work/list_only".to_string(), access: FsAccessLevel::List },
                    FsPolicyRule { prefix: "/ro".to_string(), access: FsAccessLevel::Ro },
                    FsPolicyRule { prefix: "/ro/secret".to_string(), access: FsAccessLevel::Deny },
                    FsPolicyRule { prefix: "/mem".to_string(), access: FsAccessLevel::Rw },
                    FsPolicyRule { prefix: "/mem/secret".to_string(), access: FsAccessLevel::Deny },
                    FsPolicyRule { prefix: "/mem/deny_file".to_string(), access: FsAccessLevel::Deny },
                    FsPolicyRule { prefix: "/mem/deny_file/reallowed".to_string(), access: FsAccessLevel::Rw },
                ],
                default_access: FsAccessLevel::Deny,
                on_audit: None,
            },
        )
        .unwrap();

        let rw_vfs = Arc::new(VfsRwLock::new(Box::new(policy) as Box<dyn Vfs>));
        let ro_leaf = format!("/ro/{deep_rel}/leaf.bin");
        let work_leaf = format!("/work/{deep_rel}/leaf.bin");
        let work_dir = format!("/work/{deep_rel}");
        let mem_leaf = format!("/mem/{deep_rel}/leaf.bin");

        // 1. Verify exact O(1) single-pass inner dispatch count on 12-level `lstat_shared` & `read_at_into_shared`.
        {
            let g = rw_vfs.read().unwrap();
            lstat_cnt.store(0, Ordering::Relaxed);
            probe_cnt.store(0, Ordering::Relaxed);
            let st = g.lstat_shared(&ro_leaf).unwrap().unwrap();
            assert_eq!(st.size, payload.len() as u64);
            let lstat_calls_1 = lstat_cnt.load(Ordering::Relaxed);
            let probe_calls_1 = probe_cnt.load(Ordering::Relaxed);
            assert_eq!(lstat_calls_1, 0, "lstat_shared must not do O(D) prefix lstat loop");
            assert_eq!(probe_calls_1, 1, "lstat_shared must do exactly 1 single-pass probe_path_shared");

            lstat_cnt.store(0, Ordering::Relaxed);
            probe_cnt.store(0, Ordering::Relaxed);
            read_at_cnt.store(0, Ordering::Relaxed);
            read_probed_cnt.store(0, Ordering::Relaxed);
            let mut buf = [0u8; 4096];
            let n = g.read_at_into_shared(&ro_leaf, 0, &mut buf).unwrap().unwrap();
            assert_eq!(n, 4096);
            let lstat_calls_read = lstat_cnt.load(Ordering::Relaxed);
            let probe_calls_read = probe_cnt.load(Ordering::Relaxed);
            let read_calls = read_at_cnt.load(Ordering::Relaxed);
            let read_probed_calls = read_probed_cnt.load(Ordering::Relaxed);
            assert_eq!(lstat_calls_read, 0);
            assert_eq!(probe_calls_read, 1);
            assert_eq!(read_calls, 0);
            assert_eq!(read_probed_calls, 1);
            println!(
                "[deep-12 calls] lstat_shared->(inner_lstat={lstat_calls_1}, probe_shared={probe_calls_1}) read_at_shared->(inner_lstat={lstat_calls_read}, probe_shared={probe_calls_read}, read_probed={read_probed_calls})"
            );
        }

        // 2. Deep 12-level throughput benchmark (OverlayVfs, HostRoVfs, MemoryVfs).
        let iters = 1000usize;
        {
            let g = rw_vfs.read().unwrap();
            let mut buf = vec![0u8; 4096];

            let t0 = Instant::now();
            for _ in 0..iters {
                let st = g.lstat_shared(&work_leaf).unwrap().unwrap();
                assert_eq!(st.size, payload.len() as u64);
            }
            let ov_lstat_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;

            let t1 = Instant::now();
            for _ in 0..iters {
                let n = g.read_at_into_shared(&work_leaf, 4096, &mut buf).unwrap().unwrap();
                assert_eq!(n, 4096);
            }
            let ov_read_us = t1.elapsed().as_secs_f64() * 1e6 / iters as f64;

            let t2 = Instant::now();
            for _ in 0..iters {
                let st = g.lstat_shared(&mem_leaf).unwrap().unwrap();
                assert_eq!(st.size, payload.len() as u64);
            }
            let mem_lstat_us = t2.elapsed().as_secs_f64() * 1e6 / iters as f64;

            let t3 = Instant::now();
            for _ in 0..iters {
                let n = g.read_at_into_shared(&mem_leaf, 4096, &mut buf).unwrap().unwrap();
                assert_eq!(n, 4096);
            }
            let mem_read_us = t3.elapsed().as_secs_f64() * 1e6 / iters as f64;

            println!(
                "[deep-12 latency] overlay_lstat={ov_lstat_us:.2}us overlay_read_at={ov_read_us:.2}us mem_lstat={mem_lstat_us:.2}us mem_read_at={mem_read_us:.2}us"
            );
        }

        // 3. 4-thread concurrent `pread` + `readdir` scaling + strict security enforcement under concurrency.
        let work_iters_per_thread = 400usize;
        let run_rw = |threads: usize| -> f64 {
            let barrier = Arc::new(Barrier::new(threads));
            let t_start = Instant::now();
            let mut handles = Vec::with_capacity(threads);
            for tid in 0..threads {
                let vfs = Arc::clone(&rw_vfs);
                let b = Arc::clone(&barrier);
                let leaf = work_leaf.clone();
                let dir = work_dir.clone();
                handles.push(thread::spawn(move || {
                    let mut buf = vec![0u8; 4096];
                    b.wait();
                    for i in 0..work_iters_per_thread {
                        let g = vfs.read().unwrap();
                        let off = (((tid + i) * 4096) % (60 * 1024)) as u64;
                        let n = g.read_at_into_shared(&leaf, off, &mut buf).unwrap().unwrap();
                        assert_eq!(n, 4096);
                        if i % 4 == 0 {
                            let ents = g.readdir_shared(&dir).unwrap().unwrap();
                            assert!(ents.len() >= 17);
                        }
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
            let secs = t_start.elapsed().as_secs_f64();
            (threads * work_iters_per_thread) as f64 / secs
        };
        let t1_ops = run_rw(1);
        let t4_ops = run_rw(4);

        // Concurrent 4-thread PolicyVfs security invariant checks (symlink escape, traversal, List-only, ENOTDIR oracle).
        {
            let sec_barrier = Arc::new(Barrier::new(4));
            let mut sec_handles = Vec::with_capacity(4);
            let escape_link = format!("/work/{deep_rel}/escape_secret");
            let good_link = format!("/work/{deep_rel}/good_link");
            let traversal = format!("/work/{deep_rel}/../../../../../../../../../../../../secret/key.txt");
            for _ in 0..4usize {
                let vfs = Arc::clone(&rw_vfs);
                let b = Arc::clone(&sec_barrier);
                let escape_link = escape_link.clone();
                let good_link = good_link.clone();
                let traversal = traversal.clone();
                sec_handles.push(thread::spawn(move || {
                    let mut buf = [0u8; 64];
                    b.wait();
                    let g = vfs.read().unwrap();
                    // Direct deny & traversal blocked
                    assert_eq!(
                        g.read_at_into_shared("/work/secret/key.txt", 0, &mut buf).unwrap_err().code,
                        VfsErrorCode::Eacces
                    );
                    assert_eq!(
                        g.read_at_into_shared(&traversal, 0, &mut buf).unwrap_err().code,
                        VfsErrorCode::Eacces
                    );
                    // List-only allows stat/readdir but denies read
                    assert!(g.stat_shared("/work/list_only/meta.txt").unwrap().is_some());
                    assert_eq!(
                        g.read_at_into_shared("/work/list_only/meta.txt", 0, &mut buf).unwrap_err().code,
                        VfsErrorCode::Eacces
                    );
                    // Denied child omitted from parent readdir_shared
                    let root_work = g.readdir_shared("/work").unwrap().unwrap();
                    assert!(!root_work.iter().any(|e| e.name == "secret"));
                    // ENOTDIR oracle through Deny ancestor returns EACCES (not ENOTDIR!)
                    assert_eq!(
                        g.stat_shared("/mem/deny_file/reallowed/child").unwrap_err().code,
                        VfsErrorCode::Eacces
                    );
                    // Symlink pointing to denied target blocked, valid internal symlink allowed
                    #[cfg(unix)]
                    {
                        assert_eq!(
                            g.read_at_into_shared(&escape_link, 0, &mut buf).unwrap_err().code,
                            VfsErrorCode::Eacces
                        );
                        assert_eq!(
                            g.stat_shared(&escape_link).unwrap_err().code,
                            VfsErrorCode::Eacces
                        );
                        assert_eq!(
                            g.read_at_into_shared(&good_link, 0, &mut buf).unwrap(),
                            Some(64)
                        );
                    }
                    #[cfg(not(unix))]
                    let _ = (&escape_link, &good_link);
                }));
            }
            for h in sec_handles {
                h.join().unwrap();
            }
        }

        // Compare against serialized Mutex on identical PolicyVfs(MountVfs(OverlayVfs)).
        let mut mount_m = MountVfs::new(Box::new(SqliteVfs::in_memory().unwrap()));
        mount_m
            .mount("/work", Box::new(OverlayVfs::new(OverlayVfsOptions::new(tmp.path())).unwrap()))
            .unwrap();
        let policy_m = PolicyVfs::new(
            mount_m,
            PolicyVfsOptions {
                rules: vec![
                    FsPolicyRule { prefix: "/work".to_string(), access: FsAccessLevel::Rw },
                    FsPolicyRule { prefix: "/work/secret".to_string(), access: FsAccessLevel::Deny },
                ],
                default_access: FsAccessLevel::Deny,
                on_audit: None,
            },
        )
        .unwrap();
        let mtx_vfs: Arc<Mutex<Box<dyn Vfs>>> = Arc::new(Mutex::new(Box::new(policy_m)));
        let barrier_m = Arc::new(Barrier::new(4));
        let tm_start = Instant::now();
        let mut m_handles = Vec::with_capacity(4);
        for tid in 0..4usize {
            let vfs = Arc::clone(&mtx_vfs);
            let b = Arc::clone(&barrier_m);
            let leaf = work_leaf.clone();
            let dir = work_dir.clone();
            m_handles.push(thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                b.wait();
                for i in 0..work_iters_per_thread {
                    let mut g = vfs.lock().unwrap();
                    let off = (((tid + i) * 4096) % (60 * 1024)) as u64;
                    let n = g.read_at_into(&leaf, off, &mut buf).unwrap();
                    assert_eq!(n, 4096);
                    if i % 4 == 0 {
                        let ents = g.readdir(&dir).unwrap();
                        assert!(ents.len() >= 17);
                    }
                }
            }));
        }
        for h in m_handles {
            h.join().unwrap();
        }
        let mtx4_ops = (4 * work_iters_per_thread) as f64 / tm_start.elapsed().as_secs_f64();
        println!(
            "[4-thread overlay read+readdir] rwlock_1t={t1_ops:.0} ops/s rwlock_4t={t4_ops:.0} ops/s ({:.2}x scaling) mutex_4t={mtx4_ops:.0} ops/s ({:.2}x vs mutex)",
            t4_ops / t1_ops.max(1.0),
            t4_ops / mtx4_ops.max(1.0),
        );

        // 4. 4-thread concurrent unlocked OS `pread()` scaling on open inode handles (VfsRwLock vs Mutex).
        let open_ino = {
            let mut g = rw_vfs.write().unwrap();
            let (ino, _) = g.open_inode_with_stat(&work_leaf, true, true, false).unwrap();
            ino
        };
        let pread_iters = 4000usize;
        let run_pread = |threads: usize| -> f64 {
            let barrier = Arc::new(Barrier::new(threads));
            let t0 = Instant::now();
            let mut hs = Vec::with_capacity(threads);
            for tid in 0..threads {
                let vfs = Arc::clone(&rw_vfs);
                let b = Arc::clone(&barrier);
                hs.push(thread::spawn(move || {
                    let mut buf = vec![0u8; 4096];
                    b.wait();
                    let g = vfs.read().unwrap();
                    for i in 0..pread_iters {
                        let off = (((tid + i) * 4096) % (60 * 1024)) as u64;
                        let n = g.read_inode_at_into_shared(open_ino, off, &mut buf).unwrap().unwrap();
                        assert_eq!(n, 4096);
                    }
                }));
            }
            for h in hs {
                h.join().unwrap();
            }
            (threads * pread_iters) as f64 / t0.elapsed().as_secs_f64()
        };
        let pread_1t = run_pread(1);
        let pread_4t = run_pread(4);
        let mtx_ino = {
            let mut g = mtx_vfs.lock().unwrap();
            let (ino, _) = g.open_inode_with_stat(&work_leaf, true, true, false).unwrap();
            ino
        };
        let b_pm = Arc::new(Barrier::new(4));
        let t_pm = Instant::now();
        let mut pm_hs = Vec::with_capacity(4);
        for tid in 0..4usize {
            let vfs = Arc::clone(&mtx_vfs);
            let b = Arc::clone(&b_pm);
            pm_hs.push(thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                b.wait();
                for i in 0..pread_iters {
                    let mut g = vfs.lock().unwrap();
                    let off = (((tid + i) * 4096) % (60 * 1024)) as u64;
                    let n = g.read_inode_at_into(mtx_ino, off, &mut buf).unwrap();
                    assert_eq!(n, 4096);
                }
            }));
        }
        for h in pm_hs {
            h.join().unwrap();
        }
        let pread_mtx4 = (4 * pread_iters) as f64 / t_pm.elapsed().as_secs_f64();
        println!(
            "[4-thread overlay pread inode] rwlock_1t={pread_1t:.0} ops/s rwlock_4t={pread_4t:.0} ops/s ({:.2}x scaling) mutex_4t={pread_mtx4:.0} ops/s ({:.2}x vs mutex)",
            pread_4t / pread_1t.max(1.0),
            pread_4t / pread_mtx4.max(1.0),
        );
        rw_vfs.write().unwrap().close_inode(open_ino);
        mtx_vfs.lock().unwrap().close_inode(mtx_ino);
    }
}
