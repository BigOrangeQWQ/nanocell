use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use uuid::Uuid;

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::path::{
    basename, dirname, join_path, normalize_path, resolve_symlink_target, split_path,
};
use crate::sqlite_vfs::sha256_hex;
use crate::types::{
    DiffEntry, DiffKind, FileType, GcResult, MkdirOptions, RmOptions, SnapshotInfo, Vfs,
    VfsChange, VfsChangeOp, VfsDirent, VfsStat, WriteFileOptions, now_ms,
};

const MAX_SYMLINK_DEPTH: usize = 40;
const ROOT_INO: i64 = 1;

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
    data: Vec<u8>,
    target: Option<String>,
    children: BTreeMap<String, i64>,
}

impl MemNode {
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
    data: Vec<u8>,
    target: Option<String>,
    mtime_ms: i64,
}

#[derive(Debug, Clone)]
struct MemSnapshot {
    info: SnapshotInfo,
    tree: BTreeMap<String, MemSnapEntry>,
}

#[derive(Clone)]
struct MemState {
    nodes: HashMap<i64, MemNode>,
    next_ino: i64,
    rev: i64,
    changes: Vec<VfsChange>,
}

pub struct MemoryVfs {
    state: MemState,
    snapshots: HashMap<String, MemSnapshot>,
    open_inode_refs: HashMap<i64, usize>,
    tx_stack: Vec<MemState>,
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
                data: Vec::new(),
                target: None,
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
        }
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
        let norm = normalize_path(input_path)?;
        if norm == "/" {
            return Ok((ROOT_INO, "/".to_string()));
        }
        let parts = split_path(&norm)?;
        let mut cur_ino = ROOT_INO;
        let mut cur_path = "/".to_string();

        for (i, part) in parts.iter().enumerate() {
            let is_last = i == parts.len() - 1;
            let parent = self.state.nodes.get(&cur_ino).ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(input_path)
            })?;
            if parent.file_type != FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(&cur_path),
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
            let next_path = if cur_path == "/" {
                format!("/{part}")
            } else {
                format!("{cur_path}/{part}")
            };

            if child.file_type == FileType::Symlink && (!is_last || follow_last) {
                let target = child.target.as_deref().unwrap_or("");
                let resolved_target = resolve_symlink_target(&next_path, target)?;
                let remaining = &parts[i + 1..];
                let next_input = if remaining.is_empty() {
                    resolved_target
                } else {
                    let mut segs: Vec<&str> = Vec::with_capacity(remaining.len() + 1);
                    segs.push(&resolved_target);
                    for r in remaining {
                        segs.push(r.as_str());
                    }
                    join_path(&segs)?
                };
                return self.resolve_ino(&next_input, follow_last, depth + 1);
            }

            cur_ino = child_ino;
            cur_path = next_path;
        }
        Ok((cur_ino, cur_path))
    }

    fn node(&self, ino: i64) -> VfsResult<&MemNode> {
        self.state
            .nodes
            .get(&ino)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Eio, format!("missing inode {ino}")))
    }

    fn node_mut(&mut self, ino: i64) -> VfsResult<&mut MemNode> {
        self.state
            .nodes
            .get_mut(&ino)
            .ok_or_else(|| VfsError::new(VfsErrorCode::Eio, format!("missing inode {ino}")))
    }

    fn resolve_parent(&self, input_path: &str) -> VfsResult<(i64, String, String)> {
        let norm = normalize_path(input_path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot resolve parent of root")
                    .with_path("/"),
            );
        }
        let parent_path = dirname(&norm)?;
        let name = basename(&norm)?;
        let (parent_ino, canonical_parent) = self.resolve_ino(&parent_path, true, 0)?;
        let parent = self.node(parent_ino)?;
        if parent.file_type != FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(&parent_path),
            );
        }
        let canonical = if canonical_parent == "/" {
            format!("/{name}")
        } else {
            format!("{canonical_parent}/{name}")
        };
        Ok((parent_ino, name, canonical))
    }

    fn decrement_and_maybe_delete(&mut self, ino: i64) {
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

    fn capture_tree(&self) -> BTreeMap<String, MemSnapEntry> {
        let mut tree = BTreeMap::new();
        let mut queue = VecDeque::new();
        queue.push_back((ROOT_INO, "/".to_string()));
        while let Some((dir_ino, dir_path)) = queue.pop_front() {
            if let Some(dir) = self.state.nodes.get(&dir_ino) {
                for (name, &child_ino) in &dir.children {
                    if let Some(child) = self.state.nodes.get(&child_ino) {
                        let full = if dir_path == "/" {
                            format!("/{name}")
                        } else {
                            format!("{dir_path}/{name}")
                        };
                        let hash = match child.file_type {
                            FileType::Dir => None,
                            FileType::Symlink => {
                                Some(format!("symlink:{}", child.target.as_deref().unwrap_or("")))
                            }
                            FileType::File => {
                                if child.data.is_empty() {
                                    Some("empty".to_string())
                                } else {
                                    Some(sha256_hex(&child.data))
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
            }
        }
        tree
    }

    fn mkdir_single(&mut self, norm_path: &str, mode: u32) -> VfsResult<()> {
        let (parent_ino, name, canonical) = self.resolve_parent(norm_path)?;
        if self.state.nodes[&parent_ino].children.contains_key(&name) {
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path(norm_path)
                .with_syscall("mkdir"));
        }
        let now = now_ms();
        let rev = self.next_rev(&canonical, VfsChangeOp::Create, FileType::Dir, now);
        let ino = self.state.next_ino;
        self.state.next_ino += 1;
        self.state.nodes.insert(
            ino,
            MemNode {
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
                data: Vec::new(),
                target: None,
                children: BTreeMap::new(),
            },
        );
        let p = self.node_mut(parent_ino)?;
        p.children.insert(name, ino);
        p.nlink += 1;
        p.mtime_ms = now;
        p.ctime_ms = now;
        p.rev = rev;
        Ok(())
    }
}

const MAX_MEMORY_FILE_BYTES: usize = 512 * 1024 * 1024;

fn checked_resize_file_data(
    data: &mut Vec<u8>,
    target_len: usize,
    path: Option<&str>,
    syscall: &str,
) -> VfsResult<()> {
    if target_len > MAX_MEMORY_FILE_BYTES {
        let mut err = VfsError::new(
            VfsErrorCode::Efbig,
            format!("file size {target_len} exceeds in-memory VFS limit {MAX_MEMORY_FILE_BYTES}"),
        )
        .with_syscall(syscall);
        if let Some(p) = path {
            err = err.with_path(p);
        }
        return Err(err);
    }
    if target_len > data.len() {
        let additional = target_len - data.len();
        if data.try_reserve(additional).is_err() {
            let mut err = VfsError::new(
                VfsErrorCode::Enospc,
                "failed to allocate memory for in-memory VFS file",
            )
            .with_syscall(syscall);
            if let Some(p) = path {
                err = err.with_path(p);
            }
            return Err(err);
        }
    }
    data.resize(target_len, 0);
    Ok(())
}

impl Vfs for MemoryVfs {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        let (ino, _) = self.resolve_ino(path, true, 0)?;
        let node = &self.state.nodes[&ino];
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readFile"),
            );
        }
        Ok(node.data.clone())
    }

    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "cannot write to root directory")
                    .with_path(path)
                    .with_syscall("writeFile"),
            );
        }
        if opts.recursive {
            let parent = dirname(&norm)?;
            if parent != "/" {
                self.mkdir(
                    &parent,
                    MkdirOptions {
                        recursive: true,
                        mode: None,
                    },
                )?;
            }
        }
        let (parent_ino, name, canonical) = self.resolve_parent(&norm)?;
        let now = now_ms();
        if let Some(&existing_ino) = self.state.nodes[&parent_ino].children.get(&name) {
            let ft = self.state.nodes[&existing_ino].file_type;
            if ft == FileType::Symlink {
                let target = self.state.nodes[&existing_ino]
                    .target
                    .clone()
                    .unwrap_or_default();
                let target_path = resolve_symlink_target(&canonical, &target)?;
                return self.write_file(&target_path, data, opts);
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
            node.data = data.to_vec();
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
        self.state.nodes.insert(
            ino,
            MemNode {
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
                data: data.to_vec(),
                target: None,
                children: BTreeMap::new(),
            },
        );
        let p = self.node_mut(parent_ino)?;
        p.children.insert(name, ino);
        p.mtime_ms = now;
        p.ctime_ms = now;
        p.rev = rev;
        Ok(())
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        if !self.exists(path) {
            return self.write_file(path, data, WriteFileOptions::default());
        }
        let st = self.stat(path)?;
        if st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("appendFile"),
            );
        }
        self.write_at(path, st.size, data)?;
        Ok(())
    }

    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        let (ino, canonical) = self.resolve_ino(path, true, 0)?;
        if self.state.nodes[&ino].file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("truncate"),
            );
        }
        let target_len = usize::try_from(length).map_err(|_| {
            VfsError::new(VfsErrorCode::Efbig, "truncate length exceeds address space")
                .with_path(path)
                .with_syscall("truncate")
        })?;
        let now = now_ms();
        let node = self.node_mut(ino)?;
        checked_resize_file_data(&mut node.data, target_len, Some(path), "truncate")?;
        let rev = self.next_rev(&canonical, VfsChangeOp::Modify, FileType::File, now);
        let node = self.node_mut(ino)?;
        node.mtime_ms = now;
        node.ctime_ms = now;
        node.rev = rev;
        Ok(())
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let (ino, _) = self.resolve_ino(path, true, 0)?;
        self.read_inode_at(ino, offset, length)
    }

    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let (ino, canonical) = self.resolve_ino(path, true, 0)?;
        if self.state.nodes[&ino].file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("writeAt"),
            );
        }
        if data.is_empty() {
            return Ok(0);
        }
        let off = usize::try_from(offset).map_err(|_| {
            VfsError::new(VfsErrorCode::Efbig, "write offset exceeds address space")
                .with_path(path)
                .with_syscall("writeAt")
        })?;
        let end = off.checked_add(data.len()).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Efbig, "write offset + length overflow")
                .with_path(path)
                .with_syscall("writeAt")
        })?;
        let now = now_ms();
        let node = self.node_mut(ino)?;
        if end > node.data.len() {
            checked_resize_file_data(&mut node.data, end, Some(path), "writeAt")?;
        }
        node.data[off..end].copy_from_slice(data);
        let rev = self.next_rev(&canonical, VfsChangeOp::Modify, FileType::File, now);
        let node = self.node_mut(ino)?;
        node.mtime_ms = now;
        node.ctime_ms = now;
        node.rev = rev;
        Ok(data.len())
    }

    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        let norm = normalize_path(path)?;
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
            let parts = split_path(&norm)?;
            let mut acc = String::new();
            for part in parts {
                acc.push('/');
                acc.push_str(&part);
                if self.exists(&acc) {
                    if self.stat(&acc)?.file_type != FileType::Dir {
                        return Err(VfsError::new(
                            VfsErrorCode::Eexist,
                            "non-directory exists at path",
                        )
                        .with_path(&acc)
                        .with_syscall("mkdir"));
                    }
                    continue;
                }
                self.mkdir_single(&acc, mode)?;
            }
            return Ok(());
        }
        self.mkdir_single(&norm, mode)
    }

    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        let (ino, _) = self.resolve_ino(path, true, 0)?;
        self.readdir_inode(ino)
    }

    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        let norm = normalize_path(path)?;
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
        {
            let p = self.node_mut(parent_ino)?;
            p.children.remove(&name);
            p.nlink = p.nlink.saturating_sub(1).max(2);
            p.mtime_ms = now;
            p.ctime_ms = now;
            p.rev = rev;
        }
        self.decrement_and_maybe_delete(ino);
        Ok(())
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let (ino, _) = self.resolve_ino(path, true, 0)?;
        Ok(self.state.nodes[&ino].to_stat())
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let (ino, _) = self.resolve_ino(path, false, 0)?;
        Ok(self.state.nodes[&ino].to_stat())
    }

    fn exists(&mut self, path: &str) -> bool {
        self.resolve_ino(path, true, 0).is_ok()
    }

    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        let norm = normalize_path(path)?;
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
        {
            let p = self.node_mut(parent_ino)?;
            p.children.remove(&name);
            p.mtime_ms = now;
            p.ctime_ms = now;
            p.rev = rev;
        }
        self.decrement_and_maybe_delete(child_ino);
        Ok(())
    }

    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot remove root directory")
                    .with_path("/")
                    .with_syscall("rm"),
            );
        }
        let ino = match self.resolve_ino(&norm, false, 0) {
            Ok((i, _)) => i,
            Err(e) if opts.force && e.is_code(VfsErrorCode::Enoent) => return Ok(()),
            Err(e) => return Err(e),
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
        let mut stack = vec![(norm, false)];
        while let Some((cur, visited)) = stack.pop() {
            if visited {
                self.rmdir(&cur, false)?;
                continue;
            }
            stack.push((cur.clone(), true));
            for e in self.readdir(&cur)? {
                let child = join_path(&[&cur, &e.name])?;
                if e.file_type == FileType::Dir {
                    stack.push((child, false));
                } else {
                    self.unlink(&child)?;
                }
            }
        }
        Ok(())
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        let src_norm = normalize_path(old_path)?;
        let dst_norm = normalize_path(new_path)?;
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
            self.node_mut(dst_parent)?.children.remove(&dst_name);
            self.decrement_and_maybe_delete(existing_dst_ino);
        }

        let now = now_ms();
        let rev = self.next_rev(&dst_canonical, VfsChangeOp::Rename, src_ft, now);
        self.node_mut(src_parent)?.children.remove(&src_name);
        self.node_mut(dst_parent)?.children.insert(dst_name, src_ino);
        if let Some(n) = self.state.nodes.get_mut(&src_ino) {
            n.ctime_ms = now;
            n.rev = rev;
        }
        Ok(())
    }

    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        let bytes = self.read_file(src)?;
        let st = self.stat(src)?;
        self.write_file(
            dst,
            &bytes,
            WriteFileOptions {
                mode: Some(st.mode),
                recursive: false,
            },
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
        let norm = normalize_path(link_path)?;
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
        self.state.nodes.insert(
            ino,
            MemNode {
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
                data: Vec::new(),
                target: Some(target.to_string()),
                children: BTreeMap::new(),
            },
        );
        self.node_mut(parent_ino)?.children.insert(name, ino);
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
        self.node_mut(parent_ino)?.children.insert(name, ino);
        let n = self.node_mut(ino)?;
        n.nlink += 1;
        n.ctime_ms = now;
        n.rev = rev;
        Ok(())
    }

    fn begin_tx(&mut self) -> VfsResult<()> {
        self.tx_stack.push(self.state.clone());
        Ok(())
    }

    fn commit_tx(&mut self) -> VfsResult<()> {
        self.tx_stack.pop();
        Ok(())
    }

    fn rollback_tx(&mut self) -> VfsResult<()> {
        if let Some(prev) = self.tx_stack.pop() {
            self.state = prev;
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
        let snap = self.snapshots.get(snapshot_id).cloned().ok_or_else(|| {
            VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {snapshot_id}"),
            )
        })?;
        let now = now_ms();
        let rev = self.next_rev("/", VfsChangeOp::Modify, FileType::Dir, now);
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
                data: Vec::new(),
                target: None,
                children: BTreeMap::new(),
            },
        );
        self.state.next_ino = 2;

        let mut path_to_ino: HashMap<String, i64> = HashMap::new();
        path_to_ino.insert("/".to_string(), ROOT_INO);

        let mut paths: Vec<&String> = snap.tree.keys().collect();
        paths.sort_by(|a, b| {
            let da = a.split('/').count();
            let db = b.split('/').count();
            da.cmp(&db).then_with(|| a.cmp(b))
        });

        for p in paths {
            let e = &snap.tree[p];
            let parent_dir = dirname(p)?;
            let parent_ino = path_to_ino.get(&parent_dir).copied().ok_or_else(|| {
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
                    children: BTreeMap::new(),
                },
            );
            path_to_ino.insert(p.clone(), ino);
            self.node_mut(parent_ino)?.children.insert(basename(p)?, ino);
        }
        Ok(())
    }

    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        let from_tree = &self
            .snapshots
            .get(from_snapshot_id)
            .ok_or_else(|| {
                VfsError::new(
                    VfsErrorCode::Enoent,
                    format!("snapshot not found: {from_snapshot_id}"),
                )
            })?
            .tree;
        let current_tree;
        let to_tree = match to_snapshot_id {
            Some(id) => &self
                .snapshots
                .get(id)
                .ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, format!("snapshot not found: {id}"))
                })?
                .tree,
            None => {
                current_tree = self.capture_tree();
                &current_tree
            }
        };

        let mut all: Vec<String> = from_tree
            .keys()
            .chain(to_tree.keys())
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        all.sort();

        let mut out = Vec::new();
        for p in all {
            match (from_tree.get(&p), to_tree.get(&p)) {
                (None, Some(n)) => out.push(DiffEntry {
                    path: p,
                    kind: DiffKind::Added,
                    file_type: n.file_type,
                    old_size: None,
                    new_size: Some(n.size),
                    old_hash: None,
                    new_hash: Some(n.hash.clone()),
                }),
                (Some(o), None) => out.push(DiffEntry {
                    path: p,
                    kind: DiffKind::Deleted,
                    file_type: o.file_type,
                    old_size: Some(o.size),
                    new_size: None,
                    old_hash: Some(o.hash.clone()),
                    new_hash: None,
                }),
                (Some(o), Some(n)) => {
                    if o.file_type != n.file_type || o.hash != n.hash || o.mode != n.mode {
                        out.push(DiffEntry {
                            path: p,
                            kind: DiffKind::Modified,
                            file_type: n.file_type,
                            old_size: Some(o.size),
                            new_size: Some(n.size),
                            old_hash: Some(o.hash.clone()),
                            new_hash: Some(n.hash.clone()),
                        });
                    }
                }
                (None, None) => {}
            }
        }
        Ok(out)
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
        Ok(self
            .state
            .changes
            .iter()
            .filter(|c| c.rev > rev)
            .cloned()
            .collect())
    }

    fn gc(&mut self) -> VfsResult<GcResult> {
        Ok(GcResult::default())
    }

    fn supports_inode(&self) -> bool {
        true
    }

    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        let (ino, _) = self.resolve_ino(path, follow_last, 0)?;
        *self.open_inode_refs.entry(ino).or_insert(0) += 1;
        Ok(ino)
    }

    fn close_inode(&mut self, ino: i64) {
        let cur = self.open_inode_refs.get(&ino).copied().unwrap_or(0);
        if cur <= 1 {
            self.open_inode_refs.remove(&ino);
            if let Some(n) = self.state.nodes.get(&ino) {
                if n.nlink == 0 {
                    self.state.nodes.remove(&ino);
                }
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
        if off >= node.data.len() || dst.is_empty() {
            return Ok(0);
        }
        let end = off.saturating_add(dst.len()).min(node.data.len());
        let n = end - off;
        dst[..n].copy_from_slice(&node.data[off..end]);
        Ok(n)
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
        if off >= node.data.len() || length == 0 {
            return Ok(Vec::new());
        }
        let end = off.saturating_add(length).min(node.data.len());
        Ok(node.data[off..end].to_vec())
    }

    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let node = self.state.nodes.get_mut(&ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
        })?;
        if node.file_type == FileType::Dir {
            return Err(VfsError::new(
                VfsErrorCode::Eisdir,
                "illegal operation on a directory",
            ));
        }
        if data.is_empty() {
            return Ok(0);
        }
        let off = usize::try_from(offset).map_err(|_| {
            VfsError::new(VfsErrorCode::Efbig, "write offset exceeds address space")
                .with_syscall("writeInodeAt")
        })?;
        let end = off.checked_add(data.len()).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Efbig, "write offset + length overflow")
                .with_syscall("writeInodeAt")
        })?;
        if end > node.data.len() {
            checked_resize_file_data(&mut node.data, end, None, "writeInodeAt")?;
        }
        node.data[off..end].copy_from_slice(data);
        Ok(data.len())
    }

    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        let size = self.stat_inode(ino)?.size;
        self.write_inode_at(ino, size, data)
    }

    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        let node = self.state.nodes.get_mut(&ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
        })?;
        if node.file_type == FileType::Dir {
            return Err(VfsError::new(
                VfsErrorCode::Eisdir,
                "illegal operation on a directory",
            ));
        }
        let target_len = usize::try_from(length).map_err(|_| {
            VfsError::new(VfsErrorCode::Efbig, "truncate length exceeds address space")
                .with_syscall("truncateInode")
        })?;
        checked_resize_file_data(&mut node.data, target_len, None, "truncateInode")?;
        Ok(())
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
}
