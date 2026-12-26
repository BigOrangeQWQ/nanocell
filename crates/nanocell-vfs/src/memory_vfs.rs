use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, OnceLock};

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::path::{
    iter_segments, join_normalized_child, next_segment, normalize_path_cow, resolve_symlink_target,
    resolve_symlink_with_remaining, split_normalized_parent,
};
use crate::types::{
    DiffEntry, DiffNodeSummary, FileType, GcResult, MkdirOptions, PathResolveOutcome, RmOptions,
    SnapshotInfo, Vfs, VfsChange, VfsChangeOp, VfsDirent, VfsStat, WriteFileOptions,
    diff_sorted_trees, now_ms,
};

const MAX_SYMLINK_DEPTH: usize = 40;
const ROOT_INO: i64 = 1;
const MEM_CHUNK_SIZE: usize = 64 * 1024;
const MAX_MEMORY_FILE_BYTES: usize = 512 * 1024 * 1024;

fn err_mem_file_too_large(target_len: usize, path: Option<&str>, syscall: &str) -> VfsError {
    let mut err = VfsError::new(
        VfsErrorCode::Efbig,
        format!("file size {target_len} exceeds in-memory VFS limit {MAX_MEMORY_FILE_BYTES}"),
    )
    .with_syscall(syscall);
    if let Some(p) = path {
        err = err.with_path(p);
    }
    err
}

fn err_mem_oom(path: Option<&str>, syscall: &str) -> VfsError {
    let mut err = VfsError::new(
        VfsErrorCode::Enospc,
        "failed to allocate memory for in-memory VFS file",
    )
    .with_syscall(syscall);
    if let Some(p) = path {
        err = err.with_path(p);
    }
    err
}

fn make_chunk_mut_fallible<'a>(
    slot: &'a mut Arc<Vec<u8>>,
    target_len: usize,
    path: Option<&str>,
    syscall: &str,
) -> VfsResult<&'a mut Vec<u8>> {
    if Arc::strong_count(slot) > 1 {
        let mut cloned = Vec::new();
        let cap = slot.len().max(target_len);
        cloned
            .try_reserve_exact(cap)
            .map_err(|_| err_mem_oom(path, syscall))?;
        cloned.extend_from_slice(slot);
        *slot = Arc::new(cloned);
    }
    let buf = Arc::make_mut(slot);
    if target_len > buf.len() {
        buf.try_reserve(target_len - buf.len())
            .map_err(|_| err_mem_oom(path, syscall))?;
    }
    Ok(buf)
}

fn zero_chunk() -> Arc<Vec<u8>> {
    static ZERO: OnceLock<Arc<Vec<u8>>> = OnceLock::new();
    Arc::clone(ZERO.get_or_init(|| Arc::new(vec![0u8; MEM_CHUNK_SIZE])))
}

/// 64 KiB chunked Copy-on-Write byte storage for `MemoryVfs`:
/// cloning for snapshots / transactions / `copy_file` shares all untouched chunks via `Arc`,
/// and transactional/post-snapshot appends or random writes copy only the touched 64 KiB chunk(s)
/// instead of deep-copying the entire file (`O(C + B)` instead of `O(S)`).
#[derive(Debug, Clone, Default)]
struct ChunkedBytes {
    chunks: Vec<Arc<Vec<u8>>>,
    len: usize,
}

impl ChunkedBytes {
    fn try_from_slice(data: &[u8], path: Option<&str>, syscall: &str) -> VfsResult<Self> {
        if data.len() > MAX_MEMORY_FILE_BYTES {
            return Err(err_mem_file_too_large(data.len(), path, syscall));
        }
        if data.is_empty() {
            return Ok(Self::default());
        }
        let needed = data.len().div_ceil(MEM_CHUNK_SIZE);
        let mut chunks = Vec::new();
        chunks
            .try_reserve_exact(needed)
            .map_err(|_| err_mem_oom(path, syscall))?;
        for c in data.chunks(MEM_CHUNK_SIZE) {
            let mut buf = Vec::new();
            buf.try_reserve_exact(c.len())
                .map_err(|_| err_mem_oom(path, syscall))?;
            buf.extend_from_slice(c);
            chunks.push(Arc::new(buf));
        }
        Ok(Self {
            chunks,
            len: data.len(),
        })
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len);
        for ch in &self.chunks {
            out.extend_from_slice(ch);
        }
        out
    }

    fn sha256_hex(&self) -> String {
        let mut hasher = Sha256::new();
        for ch in &self.chunks {
            hasher.update(ch.as_slice());
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(digest.len() * 2);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        hex
    }

    fn read_at_into(&self, off: usize, dst: &mut [u8]) -> usize {
        if off >= self.len || dst.is_empty() {
            return 0;
        }
        let to_read = dst.len().min(self.len - off);
        let mut written = 0usize;
        let mut cur_off = off;
        while written < to_read {
            let cidx = cur_off / MEM_CHUNK_SIZE;
            let in_chunk = cur_off % MEM_CHUNK_SIZE;
            let chunk = &self.chunks[cidx];
            let avail = chunk.len() - in_chunk;
            let take = avail.min(to_read - written);
            dst[written..written + take].copy_from_slice(&chunk[in_chunk..in_chunk + take]);
            written += take;
            cur_off += take;
        }
        written
    }

    fn read_at(&self, off: usize, length: usize) -> Vec<u8> {
        if off >= self.len || length == 0 {
            return Vec::new();
        }
        let to_read = length.min(self.len - off);
        let mut out = vec![0u8; to_read];
        let n = self.read_at_into(off, &mut out);
        out.truncate(n);
        out
    }

    fn try_resize(&mut self, new_len: usize, path: Option<&str>, syscall: &str) -> VfsResult<()> {
        if new_len > MAX_MEMORY_FILE_BYTES {
            return Err(err_mem_file_too_large(new_len, path, syscall));
        }
        if new_len == self.len {
            return Ok(());
        }
        if new_len == 0 {
            self.chunks.clear();
            self.len = 0;
            return Ok(());
        }
        if new_len < self.len {
            let needed_chunks = new_len.div_ceil(MEM_CHUNK_SIZE);
            self.chunks.truncate(needed_chunks);
            let tail_len = new_len - (needed_chunks - 1) * MEM_CHUNK_SIZE;
            if let Some(last) = self.chunks.last_mut()
                && last.len() != tail_len
            {
                let buf = make_chunk_mut_fallible(last, tail_len, path, syscall)?;
                buf.truncate(tail_len);
            }
            self.len = new_len;
            return Ok(());
        }
        // Grow with zero bytes: reserve chunk vector capacity up front, pad existing partial
        // tail chunk, share static zero chunks for full middle chunks, and append a zero tail.
        let needed_chunks = new_len.div_ceil(MEM_CHUNK_SIZE);
        self.chunks
            .try_reserve(needed_chunks.saturating_sub(self.chunks.len()))
            .map_err(|_| err_mem_oom(path, syscall))?;
        let num_chunks = self.chunks.len();
        if let Some(last) = self.chunks.last_mut()
            && last.len() < MEM_CHUNK_SIZE
        {
            let target = (new_len - (num_chunks - 1) * MEM_CHUNK_SIZE).min(MEM_CHUNK_SIZE);
            let buf = make_chunk_mut_fallible(last, target, path, syscall)?;
            buf.resize(target, 0);
        }
        while self.chunks.len() < needed_chunks {
            let chunk_base = self.chunks.len() * MEM_CHUNK_SIZE;
            let rem = new_len - chunk_base;
            if rem >= MEM_CHUNK_SIZE {
                self.chunks.push(zero_chunk());
            } else {
                let mut tail = Vec::new();
                tail.try_reserve_exact(rem)
                    .map_err(|_| err_mem_oom(path, syscall))?;
                tail.resize(rem, 0);
                self.chunks.push(Arc::new(tail));
            }
        }
        self.len = new_len;
        Ok(())
    }

    fn try_write_at(
        &mut self,
        off: usize,
        data: &[u8],
        path: Option<&str>,
        syscall: &str,
    ) -> VfsResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        let end = off.checked_add(data.len()).ok_or_else(|| {
            let mut err = VfsError::new(VfsErrorCode::Efbig, "write offset + length overflow")
                .with_syscall(syscall);
            if let Some(p) = path {
                err = err.with_path(p);
            }
            err
        })?;
        if end > MAX_MEMORY_FILE_BYTES {
            return Err(err_mem_file_too_large(end, path, syscall));
        }
        let new_len = self.len.max(end);
        let needed_chunks = new_len.div_ceil(MEM_CHUNK_SIZE);
        self.chunks
            .try_reserve(needed_chunks.saturating_sub(self.chunks.len()))
            .map_err(|_| err_mem_oom(path, syscall))?;
        if off > self.len {
            self.try_resize(off, path, syscall)?;
        }
        let start_chunk = off / MEM_CHUNK_SIZE;
        let end_chunk = (end - 1) / MEM_CHUNK_SIZE;
        // Ensure chunk slots exist up to `end_chunk` (will be filled right below).
        while self.chunks.len() <= end_chunk {
            self.chunks.push(Arc::new(Vec::new()));
        }

        for (cidx, slot) in self
            .chunks
            .iter_mut()
            .enumerate()
            .take(end_chunk + 1)
            .skip(start_chunk)
        {
            let chunk_base = cidx * MEM_CHUNK_SIZE;
            let target_len = (new_len - chunk_base).min(MEM_CHUNK_SIZE);
            let w_start = off.saturating_sub(chunk_base);
            let w_end = (end - chunk_base).min(target_len);
            let src_start = chunk_base + w_start - off;
            let copy_len = w_end - w_start;

            if w_start == 0 && w_end == target_len {
                // Full-chunk overwrite: reuse existing Vec allocation when uniquely owned,
                // otherwise allocate a fresh chunk without copying previous chunk bytes.
                let src = &data[src_start..src_start + copy_len];
                if let Some(buf) = Arc::get_mut(slot) {
                    if copy_len > buf.capacity() {
                        buf.try_reserve(copy_len - buf.len())
                            .map_err(|_| err_mem_oom(path, syscall))?;
                    }
                    buf.clear();
                    buf.extend_from_slice(src);
                } else {
                    let mut fresh = Vec::new();
                    fresh
                        .try_reserve_exact(copy_len)
                        .map_err(|_| err_mem_oom(path, syscall))?;
                    fresh.extend_from_slice(src);
                    *slot = Arc::new(fresh);
                }
            } else {
                let buf = make_chunk_mut_fallible(slot, target_len, path, syscall)?;
                if buf.len() < target_len {
                    buf.resize(target_len, 0);
                }
                buf[w_start..w_end].copy_from_slice(&data[src_start..src_start + copy_len]);
            }
        }
        self.len = new_len;
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct MemNodeMeta {
    ino: i64,
    file_type: FileType,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    atime_ms: i64,
    mtime_ms: i64,
    ctime_ms: i64,
    rev: i64,
    data: ChunkedBytes,
    target: Option<String>,
    cached_hash: Option<String>,
}

#[derive(Debug, Clone)]
struct MemNode {
    ino: i64,
    file_type: FileType,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    atime_ms: i64,
    mtime_ms: i64,
    ctime_ms: i64,
    rev: i64,
    data: ChunkedBytes,
    target: Option<String>,
    cached_hash: Option<String>,
    children: BTreeMap<String, i64>,
}

impl MemNode {
    fn meta(&self) -> MemNodeMeta {
        MemNodeMeta {
            ino: self.ino,
            file_type: self.file_type,
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            nlink: self.nlink,
            atime_ms: self.atime_ms,
            mtime_ms: self.mtime_ms,
            ctime_ms: self.ctime_ms,
            rev: self.rev,
            data: self.data.clone(),
            target: self.target.clone(),
            cached_hash: self.cached_hash.clone(),
        }
    }

    fn apply_meta(&mut self, m: MemNodeMeta) {
        self.ino = m.ino;
        self.file_type = m.file_type;
        self.mode = m.mode;
        self.uid = m.uid;
        self.gid = m.gid;
        self.nlink = m.nlink;
        self.atime_ms = m.atime_ms;
        self.mtime_ms = m.mtime_ms;
        self.ctime_ms = m.ctime_ms;
        self.rev = m.rev;
        self.data = m.data;
        self.target = m.target;
        self.cached_hash = m.cached_hash;
    }

    fn from_meta(m: MemNodeMeta) -> Self {
        Self {
            ino: m.ino,
            file_type: m.file_type,
            mode: m.mode,
            uid: m.uid,
            gid: m.gid,
            nlink: m.nlink,
            atime_ms: m.atime_ms,
            mtime_ms: m.mtime_ms,
            ctime_ms: m.ctime_ms,
            rev: m.rev,
            data: m.data,
            target: m.target,
            cached_hash: m.cached_hash,
            children: BTreeMap::new(),
        }
    }

    fn size(&self) -> u64 {
        match self.file_type {
            FileType::File => self.data.len() as u64,
            FileType::Symlink => self.target.as_ref().map_or(0, |t| t.len() as u64),
            FileType::Dir => 0,
        }
    }

    fn to_stat(&self) -> VfsStat {
        VfsStat {
            ino: self.ino,
            file_type: self.file_type,
            mode: self.mode,
            size: self.size(),
            uid: self.uid,
            gid: self.gid,
            nlink: self.nlink,
            atime_ms: self.atime_ms,
            mtime_ms: self.mtime_ms,
            ctime_ms: self.ctime_ms,
            rev: self.rev,
        }
    }
}

#[derive(Debug, Clone)]
struct MemSnapEntry {
    file_type: FileType,
    mode: u32,
    size: u64,
    hash: Option<String>,
    data: ChunkedBytes,
    target: Option<String>,
    mtime_ms: i64,
}

#[derive(Debug, Clone)]
struct MemSnapshot {
    info: SnapshotInfo,
    tree: BTreeMap<String, MemSnapEntry>,
}

struct MemState {
    nodes: HashMap<i64, MemNode>,
    next_ino: i64,
    rev: i64,
    changes: Vec<VfsChange>,
}

/// O(1) incremental undo frame for `MemoryVfs::begin_tx` / `commit_tx` / `rollback_tx`.
/// Only records individual node metadata and dirent entries touched inside the transaction,
/// avoiding O(N + H) full-state clones on every `begin_tx`.
struct TxUndoFrame {
    saved_next_ino: i64,
    saved_rev: i64,
    saved_changes_len: usize,
    saved_node_meta: HashMap<i64, Option<MemNodeMeta>>,
    saved_children: HashMap<(i64, String), Option<i64>>,
    full_nodes_backup: Option<HashMap<i64, MemNode>>,
}

pub struct MemoryVfs {
    state: MemState,
    snapshots: HashMap<String, MemSnapshot>,
    open_inode_refs: HashMap<i64, usize>,
    tx_stack: Vec<TxUndoFrame>,
    /// Fast-path hint: `false` while no symlink has been created in this in-memory tree.
    has_symlinks: bool,
}

impl Default for MemoryVfs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryVfs {
    pub fn new() -> Self {
        let now = now_ms();
        let mut nodes = HashMap::new();
        nodes.insert(
            ROOT_INO,
            MemNode {
                ino: ROOT_INO,
                file_type: FileType::Dir,
                mode: 0o755,
                uid: 0,
                gid: 0,
                nlink: 2,
                atime_ms: now,
                mtime_ms: now,
                ctime_ms: now,
                rev: 0,
                data: ChunkedBytes::default(),
                target: None,
                cached_hash: None,
                children: BTreeMap::new(),
            },
        );
        Self {
            state: MemState {
                nodes,
                next_ino: 2,
                rev: 0,
                changes: Vec::new(),
            },
            snapshots: HashMap::new(),
            open_inode_refs: HashMap::new(),
            tx_stack: Vec::new(),
            has_symlinks: false,
        }
    }

    #[inline]
    fn record_node_meta(&mut self, ino: i64) {
        if let Some(frame) = self.tx_stack.last_mut()
            && frame.full_nodes_backup.is_none()
        {
            frame
                .saved_node_meta
                .entry(ino)
                .or_insert_with(|| self.state.nodes.get(&ino).map(MemNode::meta));
        }
    }

    #[inline]
    fn record_child_mutation(&mut self, parent_ino: i64, name: &str) {
        if let Some(frame) = self.tx_stack.last_mut()
            && frame.full_nodes_backup.is_none()
        {
            let key = (parent_ino, name.to_string());
            frame.saved_children.entry(key).or_insert_with(|| {
                self.state
                    .nodes
                    .get(&parent_ino)
                    .and_then(|p| p.children.get(name).copied())
            });
        }
    }

    fn record_full_nodes_backup(&mut self) {
        if let Some(frame) = self.tx_stack.last_mut()
            && frame.full_nodes_backup.is_none()
        {
            frame.full_nodes_backup = Some(self.state.nodes.clone());
        }
    }

    fn insert_node(&mut self, node: MemNode) {
        let ino = node.ino;
        self.record_node_meta(ino);
        self.state.nodes.insert(ino, node);
    }

    fn set_child(&mut self, parent_ino: i64, name: String, child_ino: i64) -> VfsResult<()> {
        self.record_child_mutation(parent_ino, &name);
        self.state
            .nodes
            .get_mut(&parent_ino)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Eio, format!("missing inode {parent_ino}")))?
            .children
            .insert(name, child_ino);
        Ok(())
    }

    fn remove_child(&mut self, parent_ino: i64, name: &str) -> VfsResult<Option<i64>> {
        self.record_child_mutation(parent_ino, name);
        let removed = self
            .state
            .nodes
            .get_mut(&parent_ino)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Eio, format!("missing inode {parent_ino}")))?
            .children
            .remove(name);
        Ok(removed)
    }

    fn next_rev(&mut self, path: &str, op: VfsChangeOp, file_type: FileType, now: i64) -> i64 {
        self.state.rev += 1;
        let rev = self.state.rev;
        self.state.changes.push(VfsChange {
            rev,
            path: path.to_string(),
            op,
            file_type,
            mtime_ms: now,
        });
        rev
    }

    fn resolve_ino(
        &self,
        input_path: &str,
        follow_last: bool,
        depth: usize,
    ) -> VfsResult<(i64, String)> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(
                VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                    .with_path(input_path),
            );
        }
        let norm = normalize_path_cow(input_path)?;
        if norm == "/" {
            return Ok((ROOT_INO, "/".to_string()));
        }
        let mut cur_ino = ROOT_INO;
        let mut cur_path = String::with_capacity(norm.len());
        let mut rest = &norm[1..];

        while !rest.is_empty() {
            let (part, remaining) = next_segment(rest);
            let is_last = remaining.is_empty();
            let parent = self.state.nodes.get(&cur_ino).ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(input_path)
            })?;
            if parent.file_type != FileType::Dir {
                let err_path = if cur_path.is_empty() { "/" } else { &cur_path };
                return Err(
                    VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(err_path),
                );
            }
            let &child_ino = parent.children.get(part).ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(input_path)
            })?;
            let child = self.state.nodes.get(&child_ino).ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(input_path)
            })?;
            cur_path.push('/');
            cur_path.push_str(part);

            if child.file_type == FileType::Symlink && (!is_last || follow_last) {
                let target = child.target.as_deref().unwrap_or("");
                let next_input = resolve_symlink_with_remaining(&cur_path, target, remaining)?;
                return self.resolve_ino(&next_input, follow_last, depth + 1);
            }

            cur_ino = child_ino;
            rest = remaining;
        }
        Ok((cur_ino, cur_path))
    }

    /// Zero-allocation fast path for read-only metadata/content lookups that only need
    /// the resolved inode number and not the canonical path string.
    fn resolve_ino_only(
        &self,
        input_path: &str,
        follow_last: bool,
        depth: usize,
    ) -> VfsResult<i64> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(
                VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                    .with_path(input_path),
            );
        }
        let norm = normalize_path_cow(input_path)?;
        if norm == "/" {
            return Ok(ROOT_INO);
        }
        let mut cur_node = self.state.nodes.get(&ROOT_INO).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory").with_path(input_path)
        })?;
        let mut cur_ino = ROOT_INO;
        let mut acc_end = 0usize;
        let mut rest = &norm[1..];

        while !rest.is_empty() {
            let (part, remaining) = next_segment(rest);
            let is_last = remaining.is_empty();
            if cur_node.file_type != FileType::Dir {
                let err_path = if acc_end == 0 { "/" } else { &norm[..acc_end] };
                return Err(
                    VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(err_path),
                );
            }
            let &child_ino = cur_node.children.get(part).ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(input_path)
            })?;
            let child = self.state.nodes.get(&child_ino).ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(input_path)
            })?;
            acc_end += 1 + part.len();

            if child.file_type == FileType::Symlink && (!is_last || follow_last) {
                let target = child.target.as_deref().unwrap_or("");
                let next_input =
                    resolve_symlink_with_remaining(&norm[..acc_end], target, remaining)?;
                return self.resolve_ino_only(&next_input, follow_last, depth + 1);
            }

            cur_ino = child_ino;
            cur_node = child;
            rest = remaining;
        }
        Ok(cur_ino)
    }

    fn node(&self, ino: i64) -> VfsResult<&MemNode> {
        self.state
            .nodes
            .get(&ino)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Eio, format!("missing inode {ino}")))
    }

    fn node_mut(&mut self, ino: i64) -> VfsResult<&mut MemNode> {
        self.record_node_meta(ino);
        self.state
            .nodes
            .get_mut(&ino)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Eio, format!("missing inode {ino}")))
    }

    fn resolve_parent(&self, input_path: &str) -> VfsResult<(i64, String, String)> {
        let norm = normalize_path_cow(input_path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot resolve parent of root")
                    .with_path("/"),
            );
        }
        let (parent_path, name) = split_normalized_parent(&norm);
        let (parent_ino, canonical_parent) = self.resolve_ino(parent_path, true, 0)?;
        let parent = self.node(parent_ino)?;
        if parent.file_type != FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(parent_path),
            );
        }
        let canonical = join_normalized_child(&canonical_parent, name);
        Ok((parent_ino, name.to_string(), canonical))
    }

    fn decrement_and_maybe_delete(&mut self, ino: i64) {
        self.record_node_meta(ino);
        let open_refs = self.open_inode_refs.get(&ino).copied().unwrap_or(0);
        let should_delete = if let Some(node) = self.state.nodes.get_mut(&ino) {
            if node.file_type == FileType::Dir {
                node.nlink = 0;
                open_refs == 0
            } else {
                node.nlink = node.nlink.saturating_sub(1);
                node.nlink == 0 && open_refs == 0
            }
        } else {
            false
        };
        if should_delete {
            self.state.nodes.remove(&ino);
        }
    }

    fn capture_tree(&mut self) -> BTreeMap<String, MemSnapEntry> {
        let mut tree = BTreeMap::new();
        let mut queue = VecDeque::new();
        queue.push_back((ROOT_INO, "/".to_string()));
        while let Some((dir_ino, dir_path)) = queue.pop_front() {
            let children: Vec<(String, i64)> = match self.state.nodes.get(&dir_ino) {
                Some(dir) => dir
                    .children
                    .iter()
                    .map(|(name, &cino)| (name.clone(), cino))
                    .collect(),
                None => continue,
            };
            for (name, child_ino) in children {
                let Some(child) = self.state.nodes.get_mut(&child_ino) else {
                    continue;
                };
                let full = join_normalized_child(&dir_path, &name);
                let hash = match child.file_type {
                    FileType::Dir => None,
                    FileType::Symlink => {
                        Some(format!("symlink:{}", child.target.as_deref().unwrap_or("")))
                    }
                    FileType::File => {
                        if child.data.is_empty() {
                            Some("empty".to_string())
                        } else {
                            if child.cached_hash.is_none() {
                                child.cached_hash = Some(child.data.sha256_hex());
                            }
                            child.cached_hash.clone()
                        }
                    }
                };
                tree.insert(
                    full.clone(),
                    MemSnapEntry {
                        file_type: child.file_type,
                        mode: child.mode,
                        size: child.size(),
                        hash,
                        data: child.data.clone(),
                        target: child.target.clone(),
                        mtime_ms: child.mtime_ms,
                    },
                );
                if child.file_type == FileType::Dir {
                    queue.push_back((child_ino, full));
                }
            }
        }
        tree
    }

    fn mkdir_under_ino(
        &mut self,
        parent_ino: i64,
        name: String,
        canonical: &str,
        mode: u32,
    ) -> VfsResult<i64> {
        let now = now_ms();
        let rev = self.next_rev(canonical, VfsChangeOp::Create, FileType::Dir, now);
        let ino = self.state.next_ino;
        self.state.next_ino += 1;
        self.insert_node(MemNode {
            ino,
            file_type: FileType::Dir,
            mode,
            uid: 0,
            gid: 0,
            nlink: 2,
            atime_ms: now,
            mtime_ms: now,
            ctime_ms: now,
            rev,
            data: ChunkedBytes::default(),
            target: None,
            cached_hash: None,
            children: BTreeMap::new(),
        });
        self.set_child(parent_ino, name, ino)?;
        let p = self.node_mut(parent_ino)?;
        p.nlink += 1;
        p.mtime_ms = now;
        p.ctime_ms = now;
        p.rev = rev;
        Ok(ino)
    }

    fn mkdir_single(&mut self, norm_path: &str, mode: u32) -> VfsResult<()> {
        let (parent_ino, name, canonical) = self.resolve_parent(norm_path)?;
        if self.state.nodes[&parent_ino].children.contains_key(&name) {
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path(norm_path)
                .with_syscall("mkdir"));
        }
        self.mkdir_under_ino(parent_ino, name, &canonical, mode)?;
        Ok(())
    }

    fn write_file_inner(
        &mut self,
        path: &str,
        data: &[u8],
        opts: WriteFileOptions,
        depth: usize,
    ) -> VfsResult<()> {
        let chunked = ChunkedBytes::try_from_slice(data, Some(path), "writeFile")?;
        self.write_file_chunked_inner(path, chunked, None, opts, depth)
    }

    fn write_file_chunked_inner(
        &mut self,
        path: &str,
        data: ChunkedBytes,
        cached_hash: Option<String>,
        opts: WriteFileOptions,
        depth: usize,
    ) -> VfsResult<()> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(
                VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                    .with_path(path)
                    .with_syscall("writeFile"),
            );
        }
        let norm = normalize_path_cow(path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "cannot write to root directory")
                    .with_path(path)
                    .with_syscall("writeFile"),
            );
        }
        let norm_owned = norm.into_owned();
        if opts.recursive {
            let parent = split_normalized_parent(&norm_owned).0;
            if parent != "/" {
                self.mkdir(
                    parent,
                    MkdirOptions {
                        recursive: true,
                        mode: None,
                    },
                )?;
            }
        }
        let (parent_ino, name, canonical) = self.resolve_parent(&norm_owned)?;
        let now = now_ms();
        if let Some(&existing_ino) = self.state.nodes[&parent_ino].children.get(&name) {
            let ft = self.state.nodes[&existing_ino].file_type;
            if ft == FileType::Symlink {
                let target = self.state.nodes[&existing_ino]
                    .target
                    .clone()
                    .unwrap_or_default();
                let target_path = resolve_symlink_target(&canonical, &target)?;
                return self.write_file_chunked_inner(
                    &target_path,
                    data,
                    cached_hash,
                    opts,
                    depth + 1,
                );
            }
            if ft == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_path(path)
                        .with_syscall("writeFile"),
                );
            }
            let rev = self.next_rev(&canonical, VfsChangeOp::Modify, FileType::File, now);
            let node = self.node_mut(existing_ino)?;
            node.data = data;
            node.cached_hash = cached_hash;
            if let Some(m) = opts.mode {
                node.mode = m;
            }
            node.mtime_ms = now;
            node.ctime_ms = now;
            node.rev = rev;
            return Ok(());
        }
        let rev = self.next_rev(&canonical, VfsChangeOp::Create, FileType::File, now);
        let ino = self.state.next_ino;
        self.state.next_ino += 1;
        self.insert_node(MemNode {
            ino,
            file_type: FileType::File,
            mode: opts.mode.unwrap_or(0o644),
            uid: 0,
            gid: 0,
            nlink: 1,
            atime_ms: now,
            mtime_ms: now,
            ctime_ms: now,
            rev,
            data,
            target: None,
            cached_hash,
            children: BTreeMap::new(),
        });
        self.set_child(parent_ino, name, ino)?;
        let p = self.node_mut(parent_ino)?;
        p.mtime_ms = now;
        p.ctime_ms = now;
        p.rev = rev;
        Ok(())
    }

    fn write_inode_at_named(
        &mut self,
        ino: i64,
        offset: u64,
        data: &[u8],
        change_path: &str,
        err_path: Option<&str>,
        syscall: &str,
    ) -> VfsResult<usize> {
        let node = self.state.nodes.get(&ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                .with_syscall(syscall)
        })?;
        if node.file_type == FileType::Dir {
            let mut err = VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                .with_syscall(syscall);
            if let Some(p) = err_path {
                err = err.with_path(p);
            }
            return Err(err);
        }
        let off = usize::try_from(offset).map_err(|_| {
            let mut err = VfsError::new(VfsErrorCode::Efbig, "write offset + length overflow")
                .with_syscall(syscall);
            if let Some(p) = err_path {
                err = err.with_path(p);
            }
            err
        })?;
        let end = off.checked_add(data.len()).ok_or_else(|| {
            let mut err = VfsError::new(VfsErrorCode::Efbig, "write offset + length overflow")
                .with_syscall(syscall);
            if let Some(p) = err_path {
                err = err.with_path(p);
            }
            err
        })?;
        if data.is_empty() {
            return Ok(0);
        }
        if end > MAX_MEMORY_FILE_BYTES {
            return Err(err_mem_file_too_large(end, err_path, syscall));
        }
        {
            let node = self.node_mut(ino)?;
            node.data.try_write_at(off, data, err_path, syscall)?;
        }
        let now = now_ms();
        let rev = self.next_rev(change_path, VfsChangeOp::Modify, FileType::File, now);
        let node = self.node_mut(ino)?;
        node.cached_hash = None;
        node.mtime_ms = now;
        node.ctime_ms = now;
        node.rev = rev;
        Ok(data.len())
    }

    fn copy_inode_range_named(
        &mut self,
        src_ino: i64,
        src_off: u64,
        dst_ino: i64,
        dst_off: u64,
        len: u64,
        change_path: &str,
        err_path: Option<&str>,
        syscall: &str,
    ) -> VfsResult<u64> {
        let src_node = self.state.nodes.get(&src_ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {src_ino}"))
                .with_syscall(syscall)
        })?;
        if src_node.file_type == FileType::Dir {
            let mut err = VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                .with_syscall(syscall);
            if let Some(p) = err_path {
                err = err.with_path(p);
            }
            return Err(err);
        }
        let dst_node = self.state.nodes.get(&dst_ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {dst_ino}"))
                .with_syscall(syscall)
        })?;
        if dst_node.file_type == FileType::Dir {
            let mut err = VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                .with_syscall(syscall);
            if let Some(p) = err_path {
                err = err.with_path(p);
            }
            return Err(err);
        }
        let src_size = src_node.size();
        let old_dst_size = dst_node.size();
        if len == 0 || src_off >= src_size {
            return Ok(0);
        }
        let to_copy_u64 = len.min(src_size - src_off);
        let src_off_usize = usize::try_from(src_off).map_err(|_| {
            let mut err = VfsError::new(VfsErrorCode::Efbig, "copy offset overflow")
                .with_syscall(syscall);
            if let Some(p) = err_path {
                err = err.with_path(p);
            }
            err
        })?;
        let dst_off_usize = usize::try_from(dst_off).map_err(|_| {
            let mut err = VfsError::new(VfsErrorCode::Efbig, "copy offset overflow")
                .with_syscall(syscall);
            if let Some(p) = err_path {
                err = err.with_path(p);
            }
            err
        })?;
        let to_copy = usize::try_from(to_copy_u64).map_err(|_| {
            let mut err = VfsError::new(VfsErrorCode::Efbig, "copy length overflow")
                .with_syscall(syscall);
            if let Some(p) = err_path {
                err = err.with_path(p);
            }
            err
        })?;
        let dst_end = dst_off_usize.checked_add(to_copy).ok_or_else(|| {
            let mut err = VfsError::new(VfsErrorCode::Efbig, "copy offset + length overflow")
                .with_syscall(syscall);
            if let Some(p) = err_path {
                err = err.with_path(p);
            }
            err
        })?;
        if dst_end > MAX_MEMORY_FILE_BYTES {
            return Err(err_mem_file_too_large(dst_end, err_path, syscall));
        }
        if src_ino == dst_ino {
            let src_end = src_off + to_copy_u64;
            if src_end > dst_off && src_off < dst_off + to_copy_u64 {
                let mut err = VfsError::new(
                    VfsErrorCode::Einval,
                    "overlapping copy_file_range on same file",
                )
                .with_syscall(syscall);
                if let Some(p) = err_path {
                    err = err.with_path(p);
                }
                return Err(err);
            }
        }

        let new_cached_hash: Option<String>;
        if src_off == 0 && dst_off == 0 && to_copy_u64 == src_size && old_dst_size <= to_copy_u64 {
            // O(chunks) whole-file Arc clone (zero byte copies).
            let (cloned_data, cloned_hash) = {
                let s = &self.state.nodes[&src_ino];
                (s.data.clone(), s.cached_hash.clone())
            };
            let d = self.node_mut(dst_ino)?;
            d.data = cloned_data;
            new_cached_hash = cloned_hash;
        } else if src_off_usize.is_multiple_of(MEM_CHUNK_SIZE)
            && dst_off_usize.is_multiple_of(MEM_CHUNK_SIZE)
        {
            // O(chunks) chunk-aligned Arc clone (zero byte copies for all full chunks + EOF tail).
            let src_start_idx = src_off_usize / MEM_CHUNK_SIZE;
            let dst_start_idx = dst_off_usize / MEM_CHUNK_SIZE;
            let full_chunks = to_copy / MEM_CHUNK_SIZE;
            let tail_bytes = to_copy % MEM_CHUNK_SIZE;
            let tail_is_arc = tail_bytes > 0
                && src_off + to_copy_u64 == src_size
                && (dst_end as u64) >= old_dst_size;
            let arc_chunks = full_chunks + usize::from(tail_is_arc);

            let cloned_arcs: Vec<Arc<Vec<u8>>> = {
                let s = &self.state.nodes[&src_ino];
                s.data.chunks[src_start_idx..src_start_idx + arc_chunks]
                    .iter()
                    .map(Arc::clone)
                    .collect()
            };
            let tail_chunk_opt: Option<Arc<Vec<u8>>> = if tail_bytes > 0 && !tail_is_arc {
                let s = &self.state.nodes[&src_ino];
                Some(Arc::clone(&s.data.chunks[src_start_idx + full_chunks]))
            } else {
                None
            };

            let d = self.node_mut(dst_ino)?;
            if dst_off_usize > d.data.len {
                d.data.try_resize(dst_off_usize, err_path, syscall)?;
            }
            let target_slots = dst_start_idx + arc_chunks;
            if target_slots > d.data.chunks.len() {
                d.data
                    .chunks
                    .try_reserve(target_slots - d.data.chunks.len())
                    .map_err(|_| err_mem_oom(err_path, syscall))?;
                while d.data.chunks.len() < target_slots {
                    d.data.chunks.push(Arc::new(Vec::new()));
                }
            }
            for (i, ch) in cloned_arcs.into_iter().enumerate() {
                d.data.chunks[dst_start_idx + i] = ch;
            }
            let arc_covered_end =
                dst_off_usize + if tail_is_arc { to_copy } else { full_chunks * MEM_CHUNK_SIZE };
            if arc_covered_end > d.data.len {
                d.data.len = arc_covered_end;
            }
            if let Some(tail_arc) = tail_chunk_opt {
                d.data.try_write_at(
                    dst_off_usize + full_chunks * MEM_CHUNK_SIZE,
                    &tail_arc[..tail_bytes],
                    err_path,
                    syscall,
                )?;
            }
            new_cached_hash = None;
        } else {
            // Unaligned copy: clone source ChunkedBytes handle (O(chunks) Arc) so same-inode
            // non-overlapping reads never conflict with `&mut` dst borrow.
            let src_snapshot = self.state.nodes[&src_ino].data.clone();
            let mut buf = vec![0u8; to_copy.min(MEM_CHUNK_SIZE)];
            let d = self.node_mut(dst_ino)?;
            let mut copied = 0usize;
            while copied < to_copy {
                let step = (to_copy - copied).min(buf.len());
                let n = src_snapshot.read_at_into(src_off_usize + copied, &mut buf[..step]);
                if n == 0 {
                    break;
                }
                d.data
                    .try_write_at(dst_off_usize + copied, &buf[..n], err_path, syscall)?;
                copied += n;
            }
            new_cached_hash = None;
        }

        let now = now_ms();
        let rev = self.next_rev(change_path, VfsChangeOp::Modify, FileType::File, now);
        let d = self.node_mut(dst_ino)?;
        d.cached_hash = new_cached_hash;
        d.mtime_ms = now;
        d.ctime_ms = now;
        d.rev = rev;
        Ok(to_copy_u64)
    }

    fn truncate_inode_named(
        &mut self,
        ino: i64,
        length: u64,
        change_path: &str,
        err_path: Option<&str>,
        syscall: &str,
    ) -> VfsResult<()> {
        let new_len = usize::try_from(length).map_err(|_| {
            let mut err =
                VfsError::new(VfsErrorCode::Efbig, "truncate length overflow").with_syscall(syscall);
            if let Some(p) = err_path {
                err = err.with_path(p);
            }
            err
        })?;
        let old_len = {
            let node = self.state.nodes.get(&ino).ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                    .with_syscall(syscall)
            })?;
            if node.file_type == FileType::Dir {
                let mut err =
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_syscall(syscall);
                if let Some(p) = err_path {
                    err = err.with_path(p);
                }
                return Err(err);
            }
            node.data.len()
        };
        if new_len > MAX_MEMORY_FILE_BYTES {
            return Err(err_mem_file_too_large(new_len, err_path, syscall));
        }
        if new_len == old_len {
            return Ok(());
        }
        {
            let node = self.node_mut(ino)?;
            node.data.try_resize(new_len, err_path, syscall)?;
        }
        let now = now_ms();
        let rev = self.next_rev(change_path, VfsChangeOp::Modify, FileType::File, now);
        let node = self.node_mut(ino)?;
        node.cached_hash = None;
        node.mtime_ms = now;
        node.ctime_ms = now;
        node.rev = rev;
        Ok(())
    }
}

impl Vfs for MemoryVfs {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        let ino = self.resolve_ino_only(path, true, 0)?;
        let node = &self.state.nodes[&ino];
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readFile"),
            );
        }
        Ok(node.data.to_vec())
    }

    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        self.write_file_inner(path, data, opts, 0)
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        match self.resolve_ino(path, true, 0) {
            Ok((ino, canonical)) => {
                let node = &self.state.nodes[&ino];
                if node.file_type == FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("appendFile"),
                    );
                }
                let size = node.size();
                self.write_inode_at_named(ino, size, data, &canonical, Some(path), "appendFile")?;
                Ok(())
            }
            Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                self.write_file_inner(path, data, WriteFileOptions::default(), 0)
            }
            Err(e) => Err(e),
        }
    }

    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        let (ino, canonical) = self.resolve_ino(path, true, 0)?;
        self.truncate_inode_named(ino, length, &canonical, Some(path), "truncate")
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let ino = self.resolve_ino_only(path, true, 0)?;
        self.read_inode_at(ino, offset, length)
    }

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let ino = self.resolve_ino_only(path, true, 0)?;
        self.read_inode_at_into(ino, offset, dst)
    }

    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let (ino, canonical) = self.resolve_ino(path, true, 0)?;
        self.write_inode_at_named(ino, offset, data, &canonical, Some(path), "writeAt")
    }

    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        let norm = normalize_path_cow(path)?.into_owned();
        if norm == "/" {
            if opts.recursive {
                return Ok(());
            }
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path("/")
                .with_syscall("mkdir"));
        }
        let mode = opts.mode.unwrap_or(0o755);
        if opts.recursive {
            let mut cur_ino = ROOT_INO;
            let mut cur_path = String::with_capacity(norm.len());
            for part in iter_segments(&norm) {
                let next_path = if cur_path.is_empty() {
                    format!("/{part}")
                } else {
                    format!("{cur_path}/{part}")
                };
                if let Some(&child_ino) = self.state.nodes[&cur_ino].children.get(part) {
                    let ft = self.state.nodes[&child_ino].file_type;
                    let (resolved_ino, resolved_path) = if ft == FileType::Symlink {
                        let target = self.state.nodes[&child_ino]
                            .target
                            .clone()
                            .unwrap_or_default();
                        let target_path = resolve_symlink_target(&next_path, &target)?;
                        self.resolve_ino(&target_path, true, 1)?
                    } else {
                        (child_ino, next_path)
                    };
                    if self.state.nodes[&resolved_ino].file_type != FileType::Dir {
                        return Err(VfsError::new(
                            VfsErrorCode::Eexist,
                            "non-directory exists at path",
                        )
                        .with_path(&resolved_path)
                        .with_syscall("mkdir"));
                    }
                    cur_ino = resolved_ino;
                    cur_path = resolved_path;
                } else {
                    cur_ino = self.mkdir_under_ino(cur_ino, part.to_string(), &next_path, mode)?;
                    cur_path = next_path;
                }
            }
            return Ok(());
        }
        self.mkdir_single(&norm, mode)
    }

    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        let ino = self.resolve_ino_only(path, true, 0)?;
        self.readdir_inode(ino)
    }

    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        let norm = normalize_path_cow(path)?.into_owned();
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot remove root directory")
                    .with_path("/")
                    .with_syscall("rmdir"),
            );
        }
        let (ino, _) = self.resolve_ino(&norm, false, 0)?;
        if self.state.nodes[&ino].file_type != FileType::Dir {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                .with_path(path)
                .with_syscall("rmdir"));
        }
        if recursive {
            return self.rm(
                &norm,
                RmOptions {
                    recursive: true,
                    force: false,
                },
            );
        }
        if !self.state.nodes[&ino].children.is_empty() {
            return Err(
                VfsError::new(VfsErrorCode::Enotempty, "directory not empty")
                    .with_path(path)
                    .with_syscall("rmdir"),
            );
        }
        let (parent_ino, name, canonical) = self.resolve_parent(&norm)?;
        let now = now_ms();
        let rev = self.next_rev(&canonical, VfsChangeOp::Delete, FileType::Dir, now);
        self.remove_child(parent_ino, &name)?;
        {
            let p = self.node_mut(parent_ino)?;
            p.nlink = p.nlink.saturating_sub(1).max(2);
            p.mtime_ms = now;
            p.ctime_ms = now;
            p.rev = rev;
        }
        self.decrement_and_maybe_delete(ino);
        Ok(())
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let ino = self.resolve_ino_only(path, true, 0)?;
        Ok(self.state.nodes[&ino].to_stat())
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let ino = self.resolve_ino_only(path, false, 0)?;
        Ok(self.state.nodes[&ino].to_stat())
    }

    fn exists(&mut self, path: &str) -> bool {
        self.resolve_ino_only(path, true, 0).is_ok()
    }

    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        let norm = normalize_path_cow(path)?.into_owned();
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "cannot unlink root directory")
                    .with_path("/")
                    .with_syscall("unlink"),
            );
        }
        let (parent_ino, name, canonical) = self.resolve_parent(&norm)?;
        let child_ino = self.state.nodes[&parent_ino]
            .children
            .get(&name)
            .copied()
            .ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(path)
                    .with_syscall("unlink")
            })?;
        let ft = self.state.nodes[&child_ino].file_type;
        if ft == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "cannot unlink a directory")
                    .with_path(path)
                    .with_syscall("unlink"),
            );
        }
        let now = now_ms();
        let rev = self.next_rev(&canonical, VfsChangeOp::Delete, ft, now);
        self.remove_child(parent_ino, &name)?;
        {
            let p = self.node_mut(parent_ino)?;
            p.mtime_ms = now;
            p.ctime_ms = now;
            p.rev = rev;
        }
        self.decrement_and_maybe_delete(child_ino);
        Ok(())
    }

    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        let norm = normalize_path_cow(path)?.into_owned();
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot remove root directory")
                    .with_path("/")
                    .with_syscall("rm"),
            );
        }
        let (parent_ino, name, canonical) = match self.resolve_parent(&norm) {
            Ok(v) => v,
            Err(e) if opts.force && e.is_code(VfsErrorCode::Enoent) => return Ok(()),
            Err(e) => return Err(e),
        };
        let ino = match self.state.nodes[&parent_ino].children.get(&name).copied() {
            Some(i) => i,
            None if opts.force => return Ok(()),
            None => {
                return Err(
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                        .with_path(path)
                        .with_syscall("rm"),
                );
            }
        };
        if self.state.nodes[&ino].file_type != FileType::Dir {
            return self.unlink(&norm);
        }
        if !opts.recursive {
            return Err(VfsError::new(
                VfsErrorCode::Eisdir,
                "is a directory (use recursive: true)",
            )
            .with_path(path)
            .with_syscall("rm"));
        }
        let mut stack: Vec<(i64, i64, String, String, bool)> =
            vec![(ino, parent_ino, name, canonical, false)];
        while let Some((dir_ino, p_ino, d_name, dir_path, visited)) = stack.pop() {
            if visited {
                let now = now_ms();
                let rev = self.next_rev(&dir_path, VfsChangeOp::Delete, FileType::Dir, now);
                self.remove_child(p_ino, &d_name)?;
                {
                    let p = self.node_mut(p_ino)?;
                    p.nlink = p.nlink.saturating_sub(1).max(2);
                    p.mtime_ms = now;
                    p.ctime_ms = now;
                    p.rev = rev;
                }
                self.decrement_and_maybe_delete(dir_ino);
                continue;
            }
            let entries: Vec<(String, i64, FileType)> = self
                .state
                .nodes
                .get(&dir_ino)
                .map(|n| {
                    n.children
                        .iter()
                        .filter_map(|(cname, &cino)| {
                            self.state
                                .nodes
                                .get(&cino)
                                .map(|cn| (cname.clone(), cino, cn.file_type))
                        })
                        .collect()
                })
                .unwrap_or_default();
            stack.push((dir_ino, p_ino, d_name, dir_path.clone(), true));
            for (cname, cino, cft) in entries {
                let child_path = join_normalized_child(&dir_path, &cname);
                if cft == FileType::Dir {
                    stack.push((cino, dir_ino, cname, child_path, false));
                } else {
                    let now = now_ms();
                    let rev = self.next_rev(&child_path, VfsChangeOp::Delete, cft, now);
                    self.remove_child(dir_ino, &cname)?;
                    {
                        let p = self.node_mut(dir_ino)?;
                        p.mtime_ms = now;
                        p.ctime_ms = now;
                        p.rev = rev;
                    }
                    self.decrement_and_maybe_delete(cino);
                }
            }
        }
        Ok(())
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        let src_norm = normalize_path_cow(old_path)?.into_owned();
        let dst_norm = normalize_path_cow(new_path)?.into_owned();
        if src_norm == "/" || dst_norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot rename root directory")
                    .with_path(old_path)
                    .with_syscall("rename"),
            );
        }
        if src_norm == dst_norm {
            self.resolve_ino(&src_norm, false, 0)?;
            return Ok(());
        }
        let (src_parent, src_name, src_canonical) = self.resolve_parent(&src_norm)?;
        let src_ino = self.state.nodes[&src_parent]
            .children
            .get(&src_name)
            .copied()
            .ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(old_path)
                    .with_syscall("rename")
            })?;
        let src_ft = self.state.nodes[&src_ino].file_type;
        let (dst_parent, dst_name, dst_canonical) = self.resolve_parent(&dst_norm)?;

        if src_ft == FileType::Dir
            && (dst_canonical == src_canonical
                || dst_canonical.starts_with(&format!("{src_canonical}/")))
        {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot move a directory into itself")
                    .with_path(new_path)
                    .with_syscall("rename"),
            );
        }

        if let Some(&existing_dst_ino) = self.state.nodes[&dst_parent].children.get(&dst_name) {
            if existing_dst_ino == src_ino {
                return Ok(());
            }
            let dst_node = &self.state.nodes[&existing_dst_ino];
            if dst_node.file_type == FileType::Dir {
                if src_ft != FileType::Dir {
                    return Err(VfsError::new(
                        VfsErrorCode::Eisdir,
                        "cannot overwrite directory with non-directory",
                    )
                    .with_path(new_path)
                    .with_syscall("rename"));
                }
                if !dst_node.children.is_empty() {
                    return Err(VfsError::new(
                        VfsErrorCode::Enotempty,
                        "target directory not empty",
                    )
                    .with_path(new_path)
                    .with_syscall("rename"));
                }
            } else if src_ft == FileType::Dir {
                return Err(VfsError::new(
                    VfsErrorCode::Enotdir,
                    "cannot overwrite non-directory with directory",
                )
                .with_path(new_path)
                .with_syscall("rename"));
            }
            self.remove_child(dst_parent, &dst_name)?;
            self.decrement_and_maybe_delete(existing_dst_ino);
        }

        let now = now_ms();
        let rev = self.next_rev(&dst_canonical, VfsChangeOp::Rename, src_ft, now);
        self.remove_child(src_parent, &src_name)?;
        self.set_child(dst_parent, dst_name, src_ino)?;
        if let Ok(n) = self.node_mut(src_ino) {
            n.ctime_ms = now;
            n.rev = rev;
        }
        Ok(())
    }

    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.copy_file_reflink(src, dst).map(|_| ())
    }

    fn copy_file_reflink(&mut self, src: &str, dst: &str) -> VfsResult<u64> {
        let (src_ino, _) = self.resolve_ino(src, true, 0)?;
        let (data, size, mode, cached_hash) = {
            let node = &self.state.nodes[&src_ino];
            if node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_path(src)
                        .with_syscall("copyFileReflink"),
                );
            }
            (
                node.data.clone(),
                node.size(),
                node.mode,
                node.cached_hash.clone(),
            )
        };
        self.write_file_chunked_inner(
            dst,
            data,
            cached_hash,
            WriteFileOptions {
                mode: Some(mode),
                recursive: false,
            },
            0,
        )?;
        Ok(size)
    }

    fn copy_file_range(
        &mut self,
        src: &str,
        src_off: u64,
        dst: &str,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        let (src_ino, _) = self.resolve_ino(src, true, 0)?;
        if self.state.nodes[&src_ino].file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(src)
                    .with_syscall("copyFileRange"),
            );
        }
        let (dst_ino, dst_canonical) = self.resolve_ino(dst, true, 0)?;
        self.copy_inode_range_named(
            src_ino,
            src_off,
            dst_ino,
            dst_off,
            len,
            &dst_canonical,
            Some(dst),
            "copyFileRange",
        )
    }

    fn copy_inode_range(
        &mut self,
        src_ino: i64,
        src_off: u64,
        dst_ino: i64,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        let change_path = format!("inode:{dst_ino}");
        self.copy_inode_range_named(
            src_ino,
            src_off,
            dst_ino,
            dst_off,
            len,
            &change_path,
            None,
            "copyInodeRange",
        )
    }

    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        let (ino, canonical) = self.resolve_ino(path, true, 0)?;
        let ft = self.state.nodes[&ino].file_type;
        let now = now_ms();
        let rev = self.next_rev(&canonical, VfsChangeOp::Chmod, ft, now);
        let n = self.node_mut(ino)?;
        n.mode = mode & 0o7777;
        n.ctime_ms = now;
        n.rev = rev;
        Ok(())
    }

    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        let (ino, _) = self.resolve_ino(path, true, 0)?;
        let n = self.node_mut(ino)?;
        n.atime_ms = atime_ms;
        n.mtime_ms = mtime_ms;
        Ok(())
    }

    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        let norm = normalize_path_cow(link_path)?.into_owned();
        if norm == "/" {
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path("/")
                .with_syscall("symlink"));
        }
        let (parent_ino, name, canonical) = self.resolve_parent(&norm)?;
        if self.state.nodes[&parent_ino].children.contains_key(&name) {
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path(link_path)
                .with_syscall("symlink"));
        }
        let now = now_ms();
        let rev = self.next_rev(&canonical, VfsChangeOp::Create, FileType::Symlink, now);
        let ino = self.state.next_ino;
        self.state.next_ino += 1;
        self.insert_node(MemNode {
            ino,
            file_type: FileType::Symlink,
            mode: 0o777,
            uid: 0,
            gid: 0,
            nlink: 1,
            atime_ms: now,
            mtime_ms: now,
            ctime_ms: now,
            rev,
            data: ChunkedBytes::default(),
            target: Some(target.to_string()),
            cached_hash: None,
            children: BTreeMap::new(),
        });
        self.set_child(parent_ino, name, ino)?;
        self.has_symlinks = true;
        Ok(())
    }

    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        let (ino, _) = self.resolve_ino(path, false, 0)?;
        let node = &self.state.nodes[&ino];
        if node.file_type != FileType::Symlink {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "invalid argument (not a symlink)")
                    .with_path(path)
                    .with_syscall("readlink"),
            );
        }
        Ok(node.target.clone().unwrap_or_default())
    }

    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        let (_, canonical) = self.resolve_ino(path, true, 0)?;
        Ok(canonical)
    }

    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        let (ino, _) = self.resolve_ino(existing_path, false, 0)?;
        let ft = self.state.nodes[&ino].file_type;
        if ft == FileType::Dir {
            return Err(VfsError::new(
                VfsErrorCode::Eacces,
                "hard links to directories are not permitted",
            )
            .with_path(existing_path)
            .with_syscall("link"));
        }
        let (parent_ino, name, canonical) = self.resolve_parent(new_path)?;
        if self.state.nodes[&parent_ino].children.contains_key(&name) {
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path(new_path)
                .with_syscall("link"));
        }
        let now = now_ms();
        let rev = self.next_rev(&canonical, VfsChangeOp::Create, ft, now);
        self.set_child(parent_ino, name, ino)?;
        let n = self.node_mut(ino)?;
        n.nlink += 1;
        n.ctime_ms = now;
        n.rev = rev;
        Ok(())
    }

    fn begin_tx(&mut self) -> VfsResult<()> {
        self.tx_stack.push(TxUndoFrame {
            saved_next_ino: self.state.next_ino,
            saved_rev: self.state.rev,
            saved_changes_len: self.state.changes.len(),
            saved_node_meta: HashMap::new(),
            saved_children: HashMap::new(),
            full_nodes_backup: None,
        });
        Ok(())
    }

    fn commit_tx(&mut self) -> VfsResult<()> {
        if let Some(child) = self.tx_stack.pop()
            && let Some(parent) = self.tx_stack.last_mut()
            && parent.full_nodes_backup.is_none()
        {
            if let Some(mut backup) = child.full_nodes_backup {
                // Child called snapshot rollback(); reconstruct pre-parent state by applying
                // parent's undo log onto the state right before child's rollback.
                for (ino, opt_meta) in parent.saved_node_meta.drain() {
                    match opt_meta {
                        None => {
                            backup.remove(&ino);
                        }
                        Some(meta) => {
                            if let Some(node) = backup.get_mut(&ino) {
                                node.apply_meta(meta);
                            } else {
                                backup.insert(ino, MemNode::from_meta(meta));
                            }
                        }
                    }
                }
                for ((parent_ino, name), opt_child) in parent.saved_children.drain() {
                    if let Some(p) = backup.get_mut(&parent_ino) {
                        match opt_child {
                            Some(cino) => {
                                p.children.insert(name, cino);
                            }
                            None => {
                                p.children.remove(&name);
                            }
                        }
                    }
                }
                parent.full_nodes_backup = Some(backup);
            } else {
                for (ino, opt_meta) in child.saved_node_meta {
                    parent.saved_node_meta.entry(ino).or_insert(opt_meta);
                }
                for (key, opt_child) in child.saved_children {
                    parent.saved_children.entry(key).or_insert(opt_child);
                }
            }
        }
        Ok(())
    }

    fn rollback_tx(&mut self) -> VfsResult<()> {
        if let Some(frame) = self.tx_stack.pop() {
            self.state.next_ino = frame.saved_next_ino;
            self.state.rev = frame.saved_rev;
            self.state.changes.truncate(frame.saved_changes_len);
            if let Some(nodes) = frame.full_nodes_backup {
                self.state.nodes = nodes;
            } else {
                for (ino, opt_meta) in frame.saved_node_meta {
                    match opt_meta {
                        None => {
                            self.state.nodes.remove(&ino);
                        }
                        Some(meta) => {
                            if let Some(node) = self.state.nodes.get_mut(&ino) {
                                node.apply_meta(meta);
                            } else {
                                self.state.nodes.insert(ino, MemNode::from_meta(meta));
                            }
                        }
                    }
                }
                for ((parent_ino, name), opt_child) in frame.saved_children {
                    if let Some(parent) = self.state.nodes.get_mut(&parent_ino) {
                        match opt_child {
                            Some(cino) => {
                                parent.children.insert(name, cino);
                            }
                            None => {
                                parent.children.remove(&name);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        let id = Uuid::new_v4().to_string();
        let tree = self.capture_tree();
        let info = SnapshotInfo {
            id: id.clone(),
            name: name.map(|s| s.to_string()),
            rev: self.state.rev,
            created_at: now_ms(),
            node_count: tree.len(),
        };
        self.snapshots
            .insert(id, MemSnapshot { info: info.clone(), tree });
        Ok(info)
    }

    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        let mut list: Vec<SnapshotInfo> = self.snapshots.values().map(|s| s.info.clone()).collect();
        list.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.rev.cmp(&b.rev)));
        Ok(list)
    }

    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        if !self.snapshots.contains_key(snapshot_id) {
            return Err(VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {snapshot_id}"),
            ));
        }
        self.record_full_nodes_backup();
        let now = now_ms();
        let rev = self.next_rev("/", VfsChangeOp::Modify, FileType::Dir, now);
        let snap = &self.snapshots[snapshot_id];
        self.state.nodes.clear();
        self.state.nodes.insert(
            ROOT_INO,
            MemNode {
                ino: ROOT_INO,
                file_type: FileType::Dir,
                mode: 0o755,
                uid: 0,
                gid: 0,
                nlink: 2,
                atime_ms: now,
                mtime_ms: now,
                ctime_ms: now,
                rev,
                data: ChunkedBytes::default(),
                target: None,
                cached_hash: None,
                children: BTreeMap::new(),
            },
        );
        self.state.next_ino = 2;

        let mut path_to_ino: HashMap<&str, i64> = HashMap::with_capacity(snap.tree.len() + 1);
        path_to_ino.insert("/", ROOT_INO);

        // Normalized POSIX paths in `BTreeMap` are already in parent-before-child order.
        for (p, e) in &snap.tree {
            let (parent_dir, name) = split_normalized_parent(p);
            let parent_ino = path_to_ino.get(parent_dir).copied().ok_or_else(|| {
                VfsError::new(
                    VfsErrorCode::Eio,
                    format!("snapshot missing parent directory '{parent_dir}'"),
                )
            })?;
            let ino = self.state.next_ino;
            self.state.next_ino += 1;
            self.state.nodes.insert(
                ino,
                MemNode {
                    ino,
                    file_type: e.file_type,
                    mode: e.mode,
                    uid: 0,
                    gid: 0,
                    nlink: if e.file_type == FileType::Dir { 2 } else { 1 },
                    atime_ms: e.mtime_ms,
                    mtime_ms: e.mtime_ms,
                    ctime_ms: now,
                    rev,
                    data: e.data.clone(),
                    target: e.target.clone(),
                    cached_hash: if e.file_type == FileType::File && !e.data.is_empty() {
                        e.hash.clone()
                    } else {
                        None
                    },
                    children: BTreeMap::new(),
                },
            );
            path_to_ino.insert(p.as_str(), ino);
            if let Some(parent) = self.state.nodes.get_mut(&parent_ino) {
                parent.children.insert(name.to_string(), ino);
            }
        }
        self.has_symlinks = self
            .state
            .nodes
            .values()
            .any(|n| n.file_type == FileType::Symlink);
        Ok(())
    }

    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        if !self.snapshots.contains_key(from_snapshot_id) {
            return Err(VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {from_snapshot_id}"),
            ));
        }
        let current_tree = if to_snapshot_id.is_none() {
            Some(self.capture_tree())
        } else {
            None
        };
        let from_tree = &self.snapshots[from_snapshot_id].tree;
        let to_tree = match to_snapshot_id {
            Some(id) => &self
                .snapshots
                .get(id)
                .ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, format!("snapshot not found: {id}"))
                })?
                .tree,
            None => current_tree
                .as_ref()
                .expect("current_tree is populated when to_snapshot_id is None"),
        };

        Ok(diff_sorted_trees(from_tree, to_tree, |e| DiffNodeSummary {
            file_type: e.file_type,
            mode: e.mode,
            size: e.size,
            hash: e.hash.clone(),
        }))
    }

    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        if self.snapshots.remove(snapshot_id).is_none() {
            return Err(VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {snapshot_id}"),
            ));
        }
        Ok(())
    }

    fn get_rev(&mut self) -> VfsResult<i64> {
        Ok(self.state.rev)
    }

    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        let idx = self.state.changes.partition_point(|c| c.rev <= rev);
        Ok(self.state.changes[idx..].to_vec())
    }

    fn gc(&mut self) -> VfsResult<GcResult> {
        Ok(GcResult::default())
    }

    fn may_have_cross_mount_symlinks(&self) -> bool {
        self.has_symlinks
    }

    fn may_have_any_symlinks(&self) -> bool {
        self.has_symlinks
    }

    fn is_symlink_confined_to_prefix(&self, _norm_prefix: &str) -> bool {
        !self.has_symlinks
    }

    fn path_has_no_symlinks(&self, _norm_path: &str) -> bool {
        !self.has_symlinks
    }

    fn supports_inode(&self) -> bool {
        true
    }

    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        let ino = self.resolve_ino_only(path, follow_last, 0)?;
        *self.open_inode_refs.entry(ino).or_insert(0) += 1;
        Ok(ino)
    }

    fn open_inode_with_stat(
        &mut self,
        path: &str,
        follow_last: bool,
        _read: bool,
        _write: bool,
    ) -> VfsResult<(i64, VfsStat)> {
        let ino = self.resolve_ino_only(path, follow_last, 0)?;
        let st = self.state.nodes[&ino].to_stat();
        *self.open_inode_refs.entry(ino).or_insert(0) += 1;
        Ok((ino, st))
    }

    fn close_inode(&mut self, ino: i64) {
        let cur = self.open_inode_refs.get(&ino).copied().unwrap_or(0);
        if cur <= 1 {
            self.open_inode_refs.remove(&ino);
            if self.state.nodes.get(&ino).is_some_and(|n| n.nlink == 0) {
                self.record_node_meta(ino);
                self.state.nodes.remove(&ino);
            }
        } else {
            self.open_inode_refs.insert(ino, cur - 1);
        }
    }

    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        let node = self.state.nodes.get(&ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
        })?;
        Ok(node.to_stat())
    }

    fn stat_inode_shared(&self, ino: i64) -> VfsResult<Option<VfsStat>> {
        let node = self.state.nodes.get(&ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
        })?;
        Ok(Some(node.to_stat()))
    }

    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let node = self.state.nodes.get(&ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
        })?;
        if node.file_type == FileType::Dir {
            return Err(VfsError::new(
                VfsErrorCode::Eisdir,
                "illegal operation on a directory",
            ));
        }
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        Ok(node.data.read_at_into(off, dst))
    }

    fn read_inode_at_into_shared(
        &self,
        ino: i64,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        let node = self.state.nodes.get(&ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
        })?;
        if node.file_type == FileType::Dir {
            return Err(VfsError::new(
                VfsErrorCode::Eisdir,
                "illegal operation on a directory",
            ));
        }
        let Ok(off) = usize::try_from(offset) else {
            return Ok(Some(0));
        };
        Ok(Some(node.data.read_at_into(off, dst)))
    }

    fn stat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        let ino = self.resolve_ino_only(path, true, 0)?;
        Ok(Some(self.state.nodes[&ino].to_stat()))
    }

    fn lstat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        let ino = self.resolve_ino_only(path, false, 0)?;
        Ok(Some(self.state.nodes[&ino].to_stat()))
    }

    fn exists_shared(&self, path: &str) -> Option<bool> {
        Some(self.resolve_ino_only(path, true, 0).is_ok())
    }

    fn readdir_shared(&self, path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        let ino = self.resolve_ino_only(path, true, 0)?;
        let node = self.state.nodes.get(&ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
        })?;
        if node.file_type != FileType::Dir {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(path));
        }
        let mut out = Vec::with_capacity(node.children.len());
        for (name, &child_ino) in &node.children {
            if let Some(child) = self.state.nodes.get(&child_ino) {
                out.push(VfsDirent {
                    name: name.clone(),
                    file_type: child.file_type,
                    ino: child_ino,
                });
            }
        }
        Ok(Some(out))
    }

    fn readlink_shared(&self, path: &str) -> VfsResult<Option<String>> {
        let ino = self.resolve_ino_only(path, false, 0)?;
        let node = &self.state.nodes[&ino];
        if node.file_type != FileType::Symlink {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "invalid argument (not a symlink)")
                    .with_path(path)
                    .with_syscall("readlink"),
            );
        }
        Ok(Some(node.target.clone().unwrap_or_default()))
    }

    fn read_at_into_shared(
        &self,
        path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        let ino = self.resolve_ino_only(path, true, 0)?;
        self.read_inode_at_into_shared(ino, offset, dst)
    }

    fn read_file_shared(&self, path: &str) -> VfsResult<Option<Vec<u8>>> {
        let ino = self.resolve_ino_only(path, true, 0)?;
        let node = &self.state.nodes[&ino];
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readFile"),
            );
        }
        Ok(Some(node.data.to_vec()))
    }

    fn probe_path_shared(
        &self,
        norm_path: &str,
        follow_last: bool,
    ) -> VfsResult<Option<PathResolveOutcome>> {
        if norm_path == "/" {
            let root = self.node(ROOT_INO)?;
            return Ok(Some(PathResolveOutcome::Direct {
                stat: Some(root.to_stat()),
            }));
        }
        let Some(mut cur_node) = self.state.nodes.get(&ROOT_INO) else {
            return Ok(Some(PathResolveOutcome::Direct { stat: None }));
        };
        let mut acc_end = 0usize;
        let mut rest = &norm_path[1..];
        while !rest.is_empty() {
            let (part, remaining) = next_segment(rest);
            let is_last = remaining.is_empty();
            if cur_node.file_type != FileType::Dir {
                return Ok(Some(PathResolveOutcome::NotDir {
                    at_path: if acc_end == 0 {
                        "/".to_string()
                    } else {
                        norm_path[..acc_end].to_string()
                    },
                }));
            }
            let Some(&child_ino) = cur_node.children.get(part) else {
                return Ok(Some(PathResolveOutcome::Direct { stat: None }));
            };
            let Some(child) = self.state.nodes.get(&child_ino) else {
                return Ok(Some(PathResolveOutcome::Direct { stat: None }));
            };
            acc_end += 1 + part.len();
            if child.file_type == FileType::Symlink && (!is_last || follow_last) {
                return Ok(Some(PathResolveOutcome::Symlink {
                    link_path: norm_path[..acc_end].to_string(),
                    target: child.target.clone().unwrap_or_default(),
                    remaining: remaining.to_string(),
                    mount_local: false,
                }));
            }
            cur_node = child;
            rest = remaining;
        }
        Ok(Some(PathResolveOutcome::Direct {
            stat: Some(cur_node.to_stat()),
        }))
    }

    fn get_rev_shared(&self) -> VfsResult<Option<i64>> {
        Ok(Some(self.state.rev))
    }

    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let node = self.state.nodes.get(&ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
        })?;
        if node.file_type == FileType::Dir {
            return Err(VfsError::new(
                VfsErrorCode::Eisdir,
                "illegal operation on a directory",
            ));
        }
        let Ok(off) = usize::try_from(offset) else {
            return Ok(Vec::new());
        };
        Ok(node.data.read_at(off, length))
    }

    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let path = format!("<ino:{ino}>");
        self.write_inode_at_named(ino, offset, data, &path, None, "writeInodeAt")
    }

    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        let size = self.stat_inode(ino)?.size;
        self.write_inode_at(ino, size, data)
    }

    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        let path = format!("<ino:{ino}>");
        self.truncate_inode_named(ino, length, &path, None, "truncateInode")
    }

    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        let node = self.state.nodes.get(&ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
        })?;
        if node.file_type != FileType::Dir {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory"));
        }
        let mut out = Vec::with_capacity(node.children.len());
        for (name, &child_ino) in &node.children {
            if let Some(child) = self.state.nodes.get(&child_ino) {
                out.push(VfsDirent {
                    name: name.clone(),
                    file_type: child.file_type,
                    ino: child_ino,
                });
            }
        }
        Ok(out)
    }

    fn probe_path(&mut self, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> {
        Ok(self
            .probe_path_shared(norm_path, follow_last)?
            .expect("MemoryVfs::probe_path_shared always returns Some"))
    }
}

#[cfg(test)]
mod reflink_tests {
    use super::*;

    #[test]
    fn memory_vfs_reflink_and_aligned_range_share_arcs_with_cow_isolation() {
        let mut vfs = MemoryVfs::new();
        let size = 16 * 1024 * 1024;
        let mut payload = vec![0u8; size];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) ^ (i >> 8)) as u8;
        }
        vfs.write_file(
            "/src.bin",
            &payload,
            WriteFileOptions {
                mode: Some(0o755),
                recursive: false,
            },
        )
        .unwrap();

        let rev_before = vfs.get_rev().unwrap();
        let copied = vfs.copy_file_reflink("/src.bin", "/dst.bin").unwrap();
        assert_eq!(copied, size as u64);
        assert!(vfs.get_rev().unwrap() > rev_before);
        assert_eq!(vfs.stat("/dst.bin").unwrap().mode, 0o755);

        // Verify zero-copy Arc sharing across all 256 chunks.
        let src_ino = vfs.resolve_ino_only("/src.bin", true, 0).unwrap();
        let dst_ino = vfs.resolve_ino_only("/dst.bin", true, 0).unwrap();
        assert!(Arc::ptr_eq(
            &vfs.state.nodes[&src_ino].data.chunks[0],
            &vfs.state.nodes[&dst_ino].data.chunks[0]
        ));
        assert!(Arc::ptr_eq(
            &vfs.state.nodes[&src_ino].data.chunks[255],
            &vfs.state.nodes[&dst_ino].data.chunks[255]
        ));

        // Aligned copy_file_range shares chunks via Arc too.
        vfs.write_file("/partial.bin", &[], WriteFileOptions::default())
            .unwrap();
        let n = vfs
            .copy_file_range(
                "/src.bin",
                MEM_CHUNK_SIZE as u64,
                "/partial.bin",
                MEM_CHUNK_SIZE as u64,
                (MEM_CHUNK_SIZE * 4) as u64,
            )
            .unwrap();
        assert_eq!(n, (MEM_CHUNK_SIZE * 4) as u64);
        let p_ino = vfs.resolve_ino_only("/partial.bin", true, 0).unwrap();
        assert!(Arc::ptr_eq(
            &vfs.state.nodes[&src_ino].data.chunks[1],
            &vfs.state.nodes[&p_ino].data.chunks[1]
        ));

        // CoW mutation on dst isolates chunk 0 while keeping chunk 1 shared; deleting src keeps dst.
        vfs.write_at("/dst.bin", 0, &[payload[0] ^ 0xaa]).unwrap();
        assert!(!Arc::ptr_eq(
            &vfs.state.nodes[&src_ino].data.chunks[0],
            &vfs.state.nodes[&dst_ino].data.chunks[0]
        ));
        assert!(Arc::ptr_eq(
            &vfs.state.nodes[&src_ino].data.chunks[1],
            &vfs.state.nodes[&dst_ino].data.chunks[1]
        ));
        vfs.unlink("/src.bin").unwrap();
        assert_eq!(
            vfs.read_at("/dst.bin", 0, 1).unwrap(),
            vec![payload[0] ^ 0xaa]
        );
        assert_eq!(
            vfs.read_at("/dst.bin", MEM_CHUNK_SIZE as u64, 16).unwrap(),
            payload[MEM_CHUNK_SIZE..MEM_CHUNK_SIZE + 16]
        );

        // Unaligned copy & overlapping same-file EINVAL.
        let overlap = vfs
            .copy_file_range("/dst.bin", 0, "/dst.bin", 10, 100)
            .unwrap_err();
        assert!(overlap.is_code(VfsErrorCode::Einval));
        let unaligned = vfs
            .copy_file_range("/dst.bin", 13, "/partial.bin", 7, 1024)
            .unwrap();
        assert_eq!(unaligned, 1024);
        assert_eq!(
            vfs.read_at("/partial.bin", 7, 1024).unwrap(),
            vfs.read_at("/dst.bin", 13, 1024).unwrap()
        );
    }
}
