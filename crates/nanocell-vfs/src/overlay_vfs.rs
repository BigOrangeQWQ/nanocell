use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, Metadata};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirEntryExt, FileExt, MetadataExt, PermissionsExt, symlink as unix_symlink};
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom};

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::path::{dirname, join_path, normalize_path, split_path, validate_windows_path};
use crate::sqlite_vfs::{SqliteVfs, SqliteVfsOptions, sha256_hex};
use crate::types::{
    CommitResult, DiffEntry, DiffKind, FileType, GcResult, MkdirOptions, RmOptions, SnapshotInfo,
    Vfs, VfsChange, VfsDirent, VfsStat, WhiteoutKind, WriteFileOptions,
};

pub struct OverlayVfsOptions {
    /// Host directory mounted as a read-only lower layer.
    pub lower_dir: PathBuf,
    /// Existing SqliteVfs instance used as the Copy-on-Write upper layer.
    pub upper: Option<SqliteVfs>,
    /// Options to construct an internal SqliteVfs if `upper` is `None`.
    pub upper_options: SqliteVfsOptions,
    /// Reject Windows/NTFS-illegal filename segments on write/mkdir/rename/link/symlink.
    /// Defaults to `cfg!(windows)`.
    pub validate_windows_filenames: bool,
}

impl OverlayVfsOptions {
    pub fn new(lower_dir: impl Into<PathBuf>) -> Self {
        Self {
            lower_dir: lower_dir.into(),
            upper: None,
            upper_options: SqliteVfsOptions::default(),
            validate_windows_filenames: cfg!(windows),
        }
    }
}

fn is_supported_host_meta(meta: &Metadata) -> bool {
    let ft = meta.file_type();
    ft.is_file() || ft.is_dir() || ft.is_symlink()
}

fn host_meta_to_file_type(meta: &Metadata) -> FileType {
    let ft = meta.file_type();
    if ft.is_symlink() {
        FileType::Symlink
    } else if ft.is_dir() {
        FileType::Dir
    } else {
        FileType::File
    }
}

fn host_meta_to_vfs_stat(meta: &Metadata) -> VfsStat {
    #[cfg(unix)]
    let (ino, mode, uid, gid, nlink, atime_ms, mtime_ms, ctime_ms) = (
        meta.ino() as i64,
        meta.mode() & 0o7777,
        meta.uid(),
        meta.gid(),
        meta.nlink() as u32,
        meta.atime() * 1000 + meta.atime_nsec() / 1_000_000,
        meta.mtime() * 1000 + meta.mtime_nsec() / 1_000_000,
        meta.ctime() * 1000 + meta.ctime_nsec() / 1_000_000,
    );
    #[cfg(not(unix))]
    let (ino, mode, uid, gid, nlink, atime_ms, mtime_ms, ctime_ms) = {
        let mode = if meta.is_dir() { 0o755 } else { 0o644 };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        (0, mode, 0, 0, 1, mtime, mtime, mtime)
    };

    VfsStat {
        ino,
        file_type: host_meta_to_file_type(meta),
        mode,
        size: meta.len(),
        uid,
        gid,
        nlink,
        atime_ms,
        mtime_ms,
        ctime_ms,
        rev: 0,
    }
}

fn host_mode(meta: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        meta.mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        if meta.is_dir() { 0o755 } else { 0o644 }
    }
}

fn path_starts_with_root(candidate: &Path, root: &Path) -> bool {
    candidate == root || candidate.starts_with(root)
}

fn lexical_resolve(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    out
}

fn lexical_resolve_abs(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

struct TreeSummaryEntry {
    file_type: FileType,
    size: u64,
    hash: Option<String>,
}

enum OpenOverlayInode {
    /// Open inode backed by the SQLite CoW upper layer.
    Upper { path: String, upper_ino: i64 },
    /// Open inode backed by the read-only host lower layer.
    /// Holds the real OS `File` handle for regular files so streaming WASI reads execute
    /// direct `pread` syscalls without per-chunk `open`/`stat`/`canonicalize`/`close`.
    Lower {
        path: String,
        follow_last: bool,
        file: Option<fs::File>,
    },
}

fn read_os_file_at_into(file: &mut fs::File, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
    if dst.is_empty() {
        return Ok(0);
    }
    let mut total = 0usize;
    #[cfg(unix)]
    {
        while total < dst.len() {
            match file.read_at(&mut dst[total..], offset + total as u64) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
    #[cfg(not(unix))]
    {
        file.seek(SeekFrom::Start(offset))?;
        while total < dst.len() {
            match file.read(&mut dst[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(total)
}

/// Copy-on-Write Overlay VFS:
/// - Lower layer: real host directory (strictly read-only until explicit `commit_to_host`)
/// - Upper layer: `SqliteVfs` storing all mutations + POSIX whiteout/opaque tombstones
pub struct OverlayVfs {
    lower_dir_real: PathBuf,
    upper: SqliteVfs,
    validate_windows_filenames: bool,
    next_open_ino: i64,
    open_inodes: HashMap<i64, OpenOverlayInode>,
}

impl OverlayVfs {
    pub fn new(opts: OverlayVfsOptions) -> VfsResult<Self> {
        if !opts.lower_dir.exists() {
            return Err(
                VfsError::new(VfsErrorCode::Enoent, "lowerDir does not exist")
                    .with_path(opts.lower_dir.to_string_lossy()),
            );
        }
        let meta = fs::metadata(&opts.lower_dir)?;
        if !meta.is_dir() {
            return Err(
                VfsError::new(VfsErrorCode::Enotdir, "lowerDir must be a directory")
                    .with_path(opts.lower_dir.to_string_lossy()),
            );
        }
        let lower_dir_real = fs::canonicalize(&opts.lower_dir)?;
        let upper = match opts.upper {
            Some(u) => u,
            None => SqliteVfs::new(opts.upper_options)?,
        };
        Ok(Self {
            lower_dir_real,
            upper,
            validate_windows_filenames: opts.validate_windows_filenames,
            next_open_ino: 1,
            open_inodes: HashMap::new(),
        })
    }

    /// O(1) check for whether this overlay has any staged upper-layer nodes or whiteouts.
    pub fn has_staged_changes(&self) -> VfsResult<bool> {
        Ok(self.upper.has_non_root_nodes()? || self.upper.has_whiteouts()?)
    }

    fn check_target_path(&self, norm_path: &str, syscall: &str) -> VfsResult<()> {
        if self.validate_windows_filenames {
            validate_windows_path(norm_path).map_err(|e| e.with_syscall(syscall))?;
        }
        Ok(())
    }

    pub fn lower_dir(&self) -> &Path {
        &self.lower_dir_real
    }

    pub fn upper(&self) -> &SqliteVfs {
        &self.upper
    }

    pub fn upper_mut(&mut self) -> &mut SqliteVfs {
        &mut self.upper
    }

    fn to_lower_path(&self, vfs_path: &str) -> VfsResult<PathBuf> {
        let norm = normalize_path(vfs_path)?;
        let rel = if norm == "/" { "" } else { &norm[1..] };
        let joined = lexical_resolve(&self.lower_dir_real, rel);
        if !path_starts_with_root(&joined, &self.lower_dir_real) {
            return Err(
                VfsError::new(VfsErrorCode::Eacces, "path escapes lowerDir boundary")
                    .with_path(vfs_path),
            );
        }
        Ok(joined)
    }

    fn assert_lower_target_inside_root(&self, host_path: &Path, vfs_path: &str) -> VfsResult<()> {
        match fs::canonicalize(host_path) {
            Ok(real) => {
                if !path_starts_with_root(&real, &self.lower_dir_real) {
                    return Err(VfsError::new(
                        VfsErrorCode::Eacces,
                        "host symlink escapes lowerDir boundary",
                    )
                    .with_path(vfs_path));
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Verify that the deepest existing ancestor directory of `host_path` stays inside
    /// `self.lower_dir_real` so an intermediate host symlink cannot escape `lower_dir`.
    fn assert_lower_ancestors_inside_root(
        &self,
        host_path: &Path,
        vfs_path: &str,
    ) -> VfsResult<()> {
        let mut cur = host_path.parent();
        while let Some(dir) = cur {
            if dir == self.lower_dir_real {
                return Ok(());
            }
            match fs::canonicalize(dir) {
                Ok(real) => {
                    if !path_starts_with_root(&real, &self.lower_dir_real) {
                        return Err(VfsError::new(
                            VfsErrorCode::Eacces,
                            "host symlink escapes lowerDir boundary",
                        )
                        .with_path(vfs_path));
                    }
                    return Ok(());
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    cur = dir.parent();
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Validate that a symlink target created in the upper layer stays strictly inside
    /// `self.lower_dir_real` before materializing it onto the real host filesystem.
    fn validate_commit_symlink_target(&self, vfs_path: &str, target: &str) -> VfsResult<()> {
        let raw_target = Path::new(target);
        if raw_target.is_absolute() {
            let resolved = lexical_resolve_abs(raw_target);
            if !path_starts_with_root(&resolved, &self.lower_dir_real) {
                return Err(VfsError::new(
                    VfsErrorCode::Eacces,
                    format!("symlink target '{target}' escapes lowerDir boundary"),
                )
                .with_path(vfs_path)
                .with_syscall("commitToHost"));
            }
            return Ok(());
        }

        let parent_vfs = dirname(vfs_path)?;
        let mut depth: isize = if parent_vfs == "/" {
            0
        } else {
            split_path(&parent_vfs)?.len() as isize
        };
        for comp in raw_target.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(VfsError::new(
                            VfsErrorCode::Eacces,
                            format!("symlink target '{target}' escapes lowerDir boundary"),
                        )
                        .with_path(vfs_path)
                        .with_syscall("commitToHost"));
                    }
                }
                Component::Normal(_) => depth += 1,
                Component::RootDir | Component::Prefix(_) => {
                    return Err(VfsError::new(
                        VfsErrorCode::Eacces,
                        format!("symlink target '{target}' escapes lowerDir boundary"),
                    )
                    .with_path(vfs_path)
                    .with_syscall("commitToHost"));
                }
            }
        }
        Ok(())
    }

    fn is_hidden_in_lower(&self, norm_path: &str) -> VfsResult<bool> {
        if norm_path == "/" {
            return Ok(false);
        }
        if !self.upper.has_whiteouts()? {
            return Ok(false);
        }
        if let Some(exact) = self.upper.get_whiteout(norm_path)? {
            if exact.kind == WhiteoutKind::Whiteout {
                return Ok(true);
            }
        }
        let parts = split_path(norm_path)?;
        let mut acc = String::new();
        for part in parts.iter().take(parts.len().saturating_sub(1)) {
            acc.push('/');
            acc.push_str(part);
            if let Some(anc) = self.upper.get_whiteout(&acc)? {
                if anc.kind == WhiteoutKind::Whiteout || anc.kind == WhiteoutKind::Opaque {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn lower_exists_raw(&self, norm_path: &str) -> VfsResult<bool> {
        let host_path = self.to_lower_path(norm_path)?;
        Ok(fs::symlink_metadata(&host_path).is_ok())
    }

    fn has_lower_entry(&self, norm_path: &str) -> VfsResult<bool> {
        if self.is_hidden_in_lower(norm_path)? {
            return Ok(false);
        }
        self.lower_exists_raw(norm_path)
    }

    fn lstat_lower(&self, norm_path: &str) -> VfsResult<Option<Metadata>> {
        if self.is_hidden_in_lower(norm_path)? {
            return Ok(None);
        }
        let host_path = self.to_lower_path(norm_path)?;
        self.assert_lower_ancestors_inside_root(&host_path, norm_path)?;
        match fs::symlink_metadata(&host_path) {
            Ok(lst) => {
                if !is_supported_host_meta(&lst) {
                    return Err(VfsError::new(
                        VfsErrorCode::Eacces,
                        "unsupported host special file (FIFO/socket/device)",
                    )
                    .with_path(norm_path));
                }
                Ok(Some(lst))
            }
            Err(_) => Ok(None),
        }
    }

    fn stat_lower(&self, norm_path: &str) -> VfsResult<Option<Metadata>> {
        if self.is_hidden_in_lower(norm_path)? {
            return Ok(None);
        }
        let host_path = self.to_lower_path(norm_path)?;
        let lst = match fs::symlink_metadata(&host_path) {
            Ok(m) => m,
            Err(_) => return Ok(None),
        };
        if !is_supported_host_meta(&lst) {
            return Err(VfsError::new(
                VfsErrorCode::Eacces,
                "unsupported host special file (FIFO/socket/device)",
            )
            .with_path(norm_path));
        }
        self.assert_lower_target_inside_root(&host_path, norm_path)?;
        if !lst.file_type().is_symlink() {
            return Ok(Some(lst));
        }
        match fs::metadata(&host_path) {
            Ok(st) => {
                if !is_supported_host_meta(&st) {
                    return Err(VfsError::new(
                        VfsErrorCode::Eacces,
                        "unsupported host special file (FIFO/socket/device)",
                    )
                    .with_path(norm_path));
                }
                Ok(Some(st))
            }
            Err(_) => Ok(None),
        }
    }

    fn exists_in_upper(&mut self, norm_path: &str) -> bool {
        if norm_path != "/" && !self.upper.has_non_root_nodes().unwrap_or(true) {
            return false;
        }
        self.upper.lstat(norm_path).is_ok()
    }

    fn ensure_parent_dirs_in_upper(&mut self, norm_path: &str) -> VfsResult<()> {
        let parent = dirname(norm_path)?;
        if parent == "/" {
            return Ok(());
        }
        let parts = split_path(&parent)?;
        let mut acc = String::new();
        for part in parts {
            acc.push('/');
            acc.push_str(&part);
            if self.exists_in_upper(&acc) {
                let st = self.upper.stat(&acc)?;
                if st.file_type != FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(&acc),
                    );
                }
                continue;
            }
            let lower_st = self.stat_lower(&acc)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "parent directory does not exist")
                    .with_path(&acc)
            })?;
            if !lower_st.is_dir() {
                return Err(
                    VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(&acc),
                );
            }
            self.upper.mkdir(
                &acc,
                MkdirOptions {
                    recursive: false,
                    mode: Some(host_mode(&lower_st)),
                },
            )?;
        }
        Ok(())
    }

    fn copy_up(&mut self, norm_path: &str) -> VfsResult<()> {
        if norm_path == "/" || self.exists_in_upper(norm_path) {
            return Ok(());
        }
        let lower_lst = self.lstat_lower(norm_path)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory").with_path(norm_path)
        })?;
        self.ensure_parent_dirs_in_upper(norm_path)?;
        let host_path = self.to_lower_path(norm_path)?;
        match host_meta_to_file_type(&lower_lst) {
            FileType::Dir => {
                self.upper.mkdir(
                    norm_path,
                    MkdirOptions {
                        recursive: false,
                        mode: Some(host_mode(&lower_lst)),
                    },
                )?;
            }
            FileType::Symlink => {
                let target = fs::read_link(&host_path)?;
                self.upper.symlink(&target.to_string_lossy(), norm_path)?;
            }
            FileType::File => {
                self.assert_lower_target_inside_root(&host_path, norm_path)?;
                let bytes = fs::read(&host_path)?;
                self.upper.write_file(
                    norm_path,
                    &bytes,
                    WriteFileOptions {
                        mode: Some(host_mode(&lower_lst)),
                        recursive: false,
                    },
                )?;
            }
        }
        Ok(())
    }

    fn mkdir_single(&mut self, norm_path: &str, mode: Option<u32>) -> VfsResult<()> {
        self.ensure_parent_dirs_in_upper(norm_path)?;
        let had_whiteout = self
            .upper
            .get_whiteout(norm_path)?
            .is_some_and(|w| w.kind == WhiteoutKind::Whiteout);
        let lower_exists = self.lower_exists_raw(norm_path)?;

        self.upper.mkdir(
            norm_path,
            MkdirOptions {
                recursive: false,
                mode,
            },
        )?;
        if had_whiteout && lower_exists {
            self.upper.set_whiteout(norm_path, WhiteoutKind::Opaque)?;
        } else if had_whiteout {
            self.upper.clear_whiteout(norm_path)?;
        }
        Ok(())
    }

    fn copy_tree_to_upper(&mut self, root_dir_path: &str) -> VfsResult<()> {
        let mut queue = VecDeque::new();
        queue.push_back(root_dir_path.to_string());
        while let Some(dir_path) = queue.pop_front() {
            if !self.exists_in_upper(&dir_path) {
                self.copy_up(&dir_path)?;
            }
            let entries = self.readdir(&dir_path)?;
            for entry in entries {
                let child = join_path(&[&dir_path, &entry.name])?;
                if entry.file_type == FileType::Dir {
                    queue.push_back(child);
                } else if !self.exists_in_upper(&child) {
                    self.copy_up(&child)?;
                }
            }
        }
        Ok(())
    }

    /// Walk ONLY the SQLite upper layer (never touches the host filesystem).
    fn walk_upper_tree(&mut self) -> VfsResult<BTreeMap<String, TreeSummaryEntry>> {
        let mut map = BTreeMap::new();
        let mut queue = VecDeque::new();
        queue.push_back("/".to_string());
        while let Some(vfs_dir) = queue.pop_front() {
            let entries = self.upper.readdir(&vfs_dir)?;
            for entry in entries {
                let vfs_child = join_path(&[&vfs_dir, &entry.name])?;
                match entry.file_type {
                    FileType::Dir => {
                        map.insert(
                            vfs_child.clone(),
                            TreeSummaryEntry {
                                file_type: FileType::Dir,
                                size: 0,
                                hash: None,
                            },
                        );
                        queue.push_back(vfs_child);
                    }
                    FileType::Symlink => {
                        let target = self.upper.readlink(&vfs_child)?;
                        map.insert(
                            vfs_child,
                            TreeSummaryEntry {
                                file_type: FileType::Symlink,
                                size: target.len() as u64,
                                hash: Some(format!("symlink:{target}")),
                            },
                        );
                    }
                    FileType::File => {
                        let bytes = self.upper.read_file(&vfs_child)?;
                        map.insert(
                            vfs_child,
                            TreeSummaryEntry {
                                file_type: FileType::File,
                                size: bytes.len() as u64,
                                hash: Some(sha256_hex(&bytes)),
                            },
                        );
                    }
                }
            }
        }
        Ok(map)
    }

    /// Collect paths and file types present in the SQLite upper layer without reading file bytes.
    fn list_upper_entries(&mut self) -> VfsResult<Vec<(String, FileType)>> {
        if !self.upper.has_non_root_nodes()? {
            return Ok(Vec::new());
        }
        let mut entries_out = Vec::new();
        let mut queue = VecDeque::new();
        queue.push_back("/".to_string());
        while let Some(vfs_dir) = queue.pop_front() {
            let entries = self.upper.readdir(&vfs_dir)?;
            for entry in entries {
                let vfs_child = join_path(&[&vfs_dir, &entry.name])?;
                if entry.file_type == FileType::Dir {
                    queue.push_back(vfs_child.clone());
                }
                entries_out.push((vfs_child, entry.file_type));
            }
        }
        Ok(entries_out)
    }

    /// Collect paths present in the SQLite upper layer without reading file bytes.
    fn list_upper_paths(&mut self) -> VfsResult<Vec<String>> {
        Ok(self
            .list_upper_entries()?
            .into_iter()
            .map(|(p, _)| p)
            .collect())
    }

    /// Summarize a single host lower path (no recursive tree walk).
    fn summarize_lower_entry(&self, host_path: &Path) -> VfsResult<Option<TreeSummaryEntry>> {
        let lst = match fs::symlink_metadata(host_path) {
            Ok(m) => m,
            Err(_) => return Ok(None),
        };
        if !is_supported_host_meta(&lst) {
            return Ok(None);
        }
        match host_meta_to_file_type(&lst) {
            FileType::Dir => Ok(Some(TreeSummaryEntry {
                file_type: FileType::Dir,
                size: 0,
                hash: None,
            })),
            FileType::Symlink => {
                let target = fs::read_link(host_path)?.to_string_lossy().into_owned();
                Ok(Some(TreeSummaryEntry {
                    file_type: FileType::Symlink,
                    size: lst.len(),
                    hash: Some(format!("symlink:{target}")),
                }))
            }
            FileType::File => {
                let bytes = fs::read(host_path)?;
                Ok(Some(TreeSummaryEntry {
                    file_type: FileType::File,
                    size: bytes.len() as u64,
                    hash: Some(sha256_hex(&bytes)),
                }))
            }
        }
    }

    /// Collect deleted lower entries ONLY under a path explicitly marked whiteout/opaque in upper.
    fn collect_deleted_lower_subtree(
        &self,
        vfs_root: &str,
        include_root: bool,
        upper_map: &BTreeMap<String, TreeSummaryEntry>,
        diffs: &mut BTreeMap<String, DiffEntry>,
    ) -> VfsResult<()> {
        let host_root = self.to_lower_path(vfs_root)?;
        let root_lst = match fs::symlink_metadata(&host_root) {
            Ok(m) if is_supported_host_meta(&m) => m,
            _ => return Ok(()),
        };

        let mut queue: VecDeque<(PathBuf, String)> = VecDeque::new();
        let root_type = host_meta_to_file_type(&root_lst);

        if include_root {
            if !upper_map.contains_key(vfs_root) && !diffs.contains_key(vfs_root) {
                if let Some(old_entry) = self.summarize_lower_entry(&host_root)? {
                    diffs.insert(
                        vfs_root.to_string(),
                        DiffEntry {
                            path: vfs_root.to_string(),
                            kind: DiffKind::Deleted,
                            file_type: old_entry.file_type,
                            old_size: Some(old_entry.size),
                            new_size: None,
                            old_hash: Some(old_entry.hash),
                            new_hash: None,
                        },
                    );
                }
            }
        }
        if root_type == FileType::Dir {
            queue.push_back((host_root, vfs_root.to_string()));
        }

        while let Some((host_dir, vfs_dir)) = queue.pop_front() {
            let entries = match fs::read_dir(&host_dir) {
                Ok(e) => e,
                Err(_) => continue,
            };
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let host_child = entry.path();
                let vfs_child = join_path(&[&vfs_dir, &name])?;
                let lst = match fs::symlink_metadata(&host_child) {
                    Ok(m) if is_supported_host_meta(&m) => m,
                    _ => continue,
                };
                let ft = host_meta_to_file_type(&lst);
                if !upper_map.contains_key(&vfs_child) && !diffs.contains_key(&vfs_child) {
                    if let Some(old_entry) = self.summarize_lower_entry(&host_child)? {
                        diffs.insert(
                            vfs_child.clone(),
                            DiffEntry {
                                path: vfs_child.clone(),
                                kind: DiffKind::Deleted,
                                file_type: old_entry.file_type,
                                old_size: Some(old_entry.size),
                                new_size: None,
                                old_hash: Some(old_entry.hash),
                                new_hash: None,
                            },
                        );
                    }
                }
                if ft == FileType::Dir {
                    queue.push_back((host_child, vfs_child));
                }
            }
        }
        Ok(())
    }

    /// Compute exact diff of staged upper-layer mutations relative to `lower_dir`
    /// without scanning untouched host directories or files.
    pub fn diff_from_lower(&mut self) -> VfsResult<Vec<DiffEntry>> {
        if !self.has_staged_changes()? {
            return Ok(Vec::new());
        }
        let upper_map = self.walk_upper_tree()?;
        let whiteouts = self.upper.list_whiteouts()?;
        let mut diffs: BTreeMap<String, DiffEntry> = BTreeMap::new();

        // 1. Compare every upper-layer node against its single corresponding lower path
        for (p, new_entry) in &upper_map {
            let host_path = self.to_lower_path(p)?;
            let old_entry = self.summarize_lower_entry(&host_path)?;
            match old_entry {
                None => {
                    diffs.insert(
                        p.clone(),
                        DiffEntry {
                            path: p.clone(),
                            kind: DiffKind::Added,
                            file_type: new_entry.file_type,
                            old_size: None,
                            new_size: Some(new_entry.size),
                            old_hash: None,
                            new_hash: Some(new_entry.hash.clone()),
                        },
                    );
                }
                Some(old_entry) => {
                    if old_entry.file_type == FileType::Dir
                        && new_entry.file_type == FileType::Dir
                    {
                        continue;
                    }
                    if old_entry.file_type != new_entry.file_type
                        || old_entry.hash != new_entry.hash
                    {
                        diffs.insert(
                            p.clone(),
                            DiffEntry {
                                path: p.clone(),
                                kind: DiffKind::Modified,
                                file_type: new_entry.file_type,
                                old_size: Some(old_entry.size),
                                new_size: Some(new_entry.size),
                                old_hash: Some(old_entry.hash),
                                new_hash: Some(new_entry.hash.clone()),
                            },
                        );
                    }
                }
            }
        }

        // 2. Process explicit whiteout & opaque tombstones (never walks untouched host trees)
        for w in whiteouts {
            match w.kind {
                WhiteoutKind::Whiteout => {
                    self.collect_deleted_lower_subtree(&w.path, true, &upper_map, &mut diffs)?;
                }
                WhiteoutKind::Opaque => {
                    self.collect_deleted_lower_subtree(&w.path, false, &upper_map, &mut diffs)?;
                }
            }
        }

        Ok(diffs.into_values().collect())
    }

    /// Detect case-insensitive path collisions (e.g. `/README.md` vs `/readme.md`)
    /// using only upper-layer paths and immediate parent directories (zero file reads).
    pub fn detect_case_conflicts(&mut self) -> VfsResult<Vec<(String, String)>> {
        let upper_paths = self.list_upper_paths()?;
        if upper_paths.is_empty() {
            return Ok(Vec::new());
        }

        let mut conflicts = Vec::new();
        let mut seen_conflicts: HashSet<(String, String)> = HashSet::new();
        let mut by_parent: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for p in &upper_paths {
            let parent = dirname(p)?;
            by_parent.entry(parent).or_default().push(p.clone());
        }

        for (parent, mut upper_children) in by_parent {
            upper_children.sort();
            let mut by_lower: HashMap<String, String> = HashMap::new();

            for child in &upper_children {
                let key = child.to_lowercase();
                if let Some(prev) = by_lower.get(&key) {
                    if prev != child {
                        let pair = (prev.clone(), child.clone());
                        if seen_conflicts.insert(pair.clone()) {
                            conflicts.push(pair);
                        }
                    }
                } else {
                    by_lower.insert(key, child.clone());
                }
            }

            let parent_is_opaque = self
                .upper
                .get_whiteout(&parent)?
                .is_some_and(|w| w.kind == WhiteoutKind::Opaque);
            if !parent_is_opaque && !self.is_hidden_in_lower(&parent)? {
                let host_parent = self.to_lower_path(&parent)?;
                if let Ok(entries) = fs::read_dir(&host_parent) {
                    let mut lower_children: Vec<String> = Vec::new();
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if let Ok(child_vfs) = join_path(&[&parent, &name]) {
                            if !self.is_hidden_in_lower(&child_vfs)? {
                                lower_children.push(child_vfs);
                            }
                        }
                    }
                    lower_children.sort();
                    for child in lower_children {
                        let key = child.to_lowercase();
                        if let Some(prev) = by_lower.get(&key) {
                            if prev != &child {
                                let pair = if prev < &child {
                                    (prev.clone(), child.clone())
                                } else {
                                    (child.clone(), prev.clone())
                                };
                                if seen_conflicts.insert(pair.clone()) {
                                    conflicts.push(pair);
                                }
                            }
                        }
                    }
                }
            }
        }

        conflicts.sort();
        Ok(conflicts)
    }

    /// Apply all staged overlay changes to the real host `lower_dir` and reset upper layer.
    ///
    /// Fast path: exits in O(1) when no upper-layer mutations or whiteouts exist, and commits
    /// staged entries directly without reading lower-layer file contents or computing SHA-256 hashes.
    pub fn commit_to_host(&mut self, check_case_conflicts: Option<bool>) -> VfsResult<CommitResult> {
        if !self.has_staged_changes()? {
            return Ok(CommitResult::default());
        }

        let default_check = cfg!(any(target_os = "macos", target_os = "windows"));
        if check_case_conflicts.unwrap_or(default_check) {
            let conflicts = self.detect_case_conflicts()?;
            if let Some((a, b)) = conflicts.first() {
                return Err(VfsError::new(
                    VfsErrorCode::Eexist,
                    format!("case-insensitive host filesystem conflict between '{a}' and '{b}'"),
                )
                .with_path(b)
                .with_syscall("commitToHost"));
            }
        }

        let mut upper_entries = self.list_upper_entries()?;
        let upper_set: HashSet<String> = upper_entries.iter().map(|(p, _)| p.clone()).collect();
        let mut whiteouts = self.upper.list_whiteouts()?;
        let mut added = 0usize;
        let mut modified = 0usize;
        let mut deleted = 0usize;

        // 1. Apply whiteout and opaque tombstones (deepest first, no file reading/hashing)
        whiteouts.sort_by(|a, b| {
            b.path
                .split('/')
                .count()
                .cmp(&a.path.split('/').count())
                .then_with(|| a.path.cmp(&b.path))
        });
        for w in &whiteouts {
            let host_path = self.to_lower_path(&w.path)?;
            self.assert_lower_ancestors_inside_root(&host_path, &w.path)?;
            match w.kind {
                WhiteoutKind::Whiteout => {
                    if upper_set.contains(&w.path) {
                        continue;
                    }
                    if let Ok(meta) = fs::symlink_metadata(&host_path) {
                        if meta.is_dir() {
                            fs::remove_dir_all(&host_path)?;
                        } else {
                            fs::remove_file(&host_path)?;
                        }
                        deleted += 1;
                    }
                }
                WhiteoutKind::Opaque => {
                    if let Ok(meta) = fs::symlink_metadata(&host_path)
                        && meta.is_dir()
                    {
                        for entry in fs::read_dir(&host_path)? {
                            let entry = entry?;
                            let name = entry.file_name().to_string_lossy().into_owned();
                            let child_vfs = join_path(&[&w.path, &name])?;
                            if upper_set.contains(&child_vfs) {
                                continue;
                            }
                            let child_host = entry.path();
                            let child_is_dir = entry
                                .file_type()
                                .map(|ft| ft.is_dir())
                                .unwrap_or_else(|_| {
                                    fs::symlink_metadata(&child_host)
                                        .map(|m| m.is_dir())
                                        .unwrap_or(false)
                                });
                            if child_is_dir {
                                fs::remove_dir_all(&child_host)?;
                            } else {
                                fs::remove_file(&child_host)?;
                            }
                            deleted += 1;
                        }
                    }
                }
            }
        }

        // 2. Apply upper additions and modifications (shallowest first)
        upper_entries.sort_by(|a, b| {
            a.0.split('/')
                .count()
                .cmp(&b.0.split('/').count())
                .then_with(|| a.0.cmp(&b.0))
        });
        for (vfs_path, file_type) in &upper_entries {
            let host_path = self.to_lower_path(vfs_path)?;
            self.assert_lower_ancestors_inside_root(&host_path, vfs_path)?;
            let existing_meta = fs::symlink_metadata(&host_path).ok();
            match file_type {
                FileType::Dir => match existing_meta {
                    Some(meta) if meta.is_dir() => {
                        // Directory already existed on host (e.g. ancestor created by ensure_parent_dirs_in_upper)
                    }
                    Some(_) => {
                        fs::remove_file(&host_path)?;
                        fs::create_dir_all(&host_path)?;
                        modified += 1;
                    }
                    None => {
                        fs::create_dir_all(&host_path)?;
                        added += 1;
                    }
                },
                FileType::Symlink => {
                    let target = self.upper.readlink(vfs_path)?;
                    self.validate_commit_symlink_target(vfs_path, &target)?;
                    if let Some(meta) = &existing_meta {
                        if meta.file_type().is_symlink()
                            && fs::read_link(&host_path)
                                .map(|t| t.to_string_lossy() == target)
                                .unwrap_or(false)
                        {
                            continue;
                        }
                        if meta.is_dir() {
                            fs::remove_dir_all(&host_path)?;
                        } else {
                            fs::remove_file(&host_path)?;
                        }
                    } else if let Some(parent) = host_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    #[cfg(unix)]
                    unix_symlink(&target, &host_path)?;
                    #[cfg(not(unix))]
                    {
                        let _ = target;
                    }
                    if existing_meta.is_some() {
                        modified += 1;
                    } else {
                        added += 1;
                    }
                }
                FileType::File => {
                    if let Some(meta) = &existing_meta {
                        if meta.is_dir() {
                            fs::remove_dir_all(&host_path)?;
                        } else if meta.file_type().is_symlink() {
                            fs::remove_file(&host_path)?;
                        }
                    } else if let Some(parent) = host_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let bytes = self.upper.read_file(vfs_path)?;
                    fs::write(&host_path, &bytes)?;
                    #[cfg(unix)]
                    {
                        let st = self.upper.stat(vfs_path)?;
                        let safe_mode = st.mode & 0o0777;
                        let _ = fs::set_permissions(&host_path, fs::Permissions::from_mode(safe_mode));
                    }
                    if existing_meta.is_some() {
                        modified += 1;
                    } else {
                        added += 1;
                    }
                }
            }
        }

        self.discard_overlay()?;
        Ok(CommitResult {
            added,
            modified,
            deleted,
        })
    }

    /// Read a byte range directly from a host lower file without loading the entire file into RAM.
    fn read_lower_range_into(
        &self,
        norm: &str,
        file_len: u64,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<usize> {
        if dst.is_empty() || offset >= file_len {
            return Ok(0);
        }
        let host_path = self.to_lower_path(norm)?;
        let max_len = dst
            .len()
            .min(usize::try_from(file_len - offset).unwrap_or(usize::MAX));
        let mut file = fs::File::open(&host_path)?;
        read_os_file_at_into(&mut file, offset, &mut dst[..max_len])
    }

    fn read_lower_at_into(
        &self,
        norm: &str,
        orig_path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<usize> {
        let lower_st = self.stat_lower(norm)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(orig_path)
                .with_syscall("readAt")
        })?;
        if lower_st.is_dir() {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(orig_path)
                    .with_syscall("readAt"),
            );
        }
        self.read_lower_range_into(norm, lower_st.len(), offset, dst)
    }

    pub fn discard_overlay(&mut self) -> VfsResult<()> {
        if !self.has_staged_changes()? {
            return Ok(());
        }
        // Release any open upper-layer handles before clearing upper nodes.
        let upper_inos: Vec<i64> = self
            .open_inodes
            .iter()
            .filter_map(|(&id, entry)| match entry {
                OpenOverlayInode::Upper { .. } => Some(id),
                OpenOverlayInode::Lower { .. } => None,
            })
            .collect();
        for id in upper_inos {
            if let Some(OpenOverlayInode::Upper { upper_ino, .. }) = self.open_inodes.remove(&id) {
                self.upper.close_inode(upper_ino);
            }
        }
        self.upper.begin_tx()?;
        let res = (|| -> VfsResult<()> {
            let entries = self.upper.readdir("/")?;
            for entry in entries {
                let p = join_path(&["/", &entry.name])?;
                self.upper.rm(
                    &p,
                    RmOptions {
                        recursive: true,
                        force: true,
                    },
                )?;
            }
            self.upper.clear_whiteouts_under("/")?;
            Ok(())
        })();
        match res {
            Ok(()) => self.upper.commit_tx(),
            Err(e) => {
                let _ = self.upper.rollback_tx();
                Err(e)
            }
        }
    }

    fn promote_open_inode_to_upper(&mut self, ino: i64) -> VfsResult<i64> {
        let path = match self.open_inodes.get(&ino) {
            Some(OpenOverlayInode::Upper { upper_ino, .. }) => return Ok(*upper_ino),
            Some(OpenOverlayInode::Lower { path, .. }) => path.clone(),
            None => {
                return Err(
                    VfsError::new(VfsErrorCode::Enoent, format!("invalid overlay inode: {ino}"))
                        .with_syscall("openInode"),
                );
            }
        };
        if !self.exists_in_upper(&path) {
            self.copy_up(&path)?;
        }
        let upper_ino = self.upper.open_inode(&path, true)?;
        self.open_inodes
            .insert(ino, OpenOverlayInode::Upper { path, upper_ino });
        Ok(upper_ino)
    }
}

impl Vfs for OverlayVfs {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        let norm = normalize_path(path)?;
        if self.exists_in_upper(&norm) {
            return self.upper.read_file(&norm);
        }
        let lower_st = self.stat_lower(&norm)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readFile")
        })?;
        if lower_st.is_dir() {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readFile"),
            );
        }
        Ok(fs::read(self.to_lower_path(&norm)?)?)
    }

    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        self.check_target_path(&norm, "writeFile")?;
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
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
            self.ensure_parent_dirs_in_upper(&norm)?;

            if !self.exists_in_upper(&norm) {
                if let Some(lower_st) = self.stat_lower(&norm)? {
                    if lower_st.is_dir() {
                        return Err(VfsError::new(
                            VfsErrorCode::Eisdir,
                            "illegal operation on a directory",
                        )
                        .with_path(path)
                        .with_syscall("writeFile"));
                    }
                }
            }

            if self
                .upper
                .get_whiteout(&norm)?
                .is_some_and(|w| w.kind == WhiteoutKind::Whiteout)
            {
                self.upper.clear_whiteout(&norm)?;
            }
            self.upper.write_file(
                &norm,
                data,
                WriteFileOptions {
                    mode: opts.mode,
                    recursive: false,
                },
            )
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        self.check_target_path(&norm, "appendFile")?;
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
            if !self.exists_in_upper(&norm) && self.has_lower_entry(&norm)? {
                self.copy_up(&norm)?;
            } else if !self.exists_in_upper(&norm) {
                self.ensure_parent_dirs_in_upper(&norm)?;
                if self
                    .upper
                    .get_whiteout(&norm)?
                    .is_some_and(|w| w.kind == WhiteoutKind::Whiteout)
                {
                    self.upper.clear_whiteout(&norm)?;
                }
            }
            self.upper.append_file(&norm, data)
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
    }

    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
            if !self.exists_in_upper(&norm) {
                self.copy_up(&norm)?;
            }
            self.upper.truncate(&norm, length)
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let norm = normalize_path(path)?;
        if self.exists_in_upper(&norm) {
            return self.upper.read_at(&norm, offset, length);
        }
        let lower_st = self.stat_lower(&norm)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readAt")
        })?;
        if lower_st.is_dir() {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readAt"),
            );
        }
        if length == 0 || offset >= lower_st.len() {
            return Ok(Vec::new());
        }
        let cap = length.min(usize::try_from(lower_st.len() - offset).unwrap_or(usize::MAX));
        let mut buf = vec![0u8; cap];
        let n = self.read_lower_range_into(&norm, lower_st.len(), offset, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let norm = normalize_path(path)?;
        if self.exists_in_upper(&norm) {
            return self.upper.read_at_into(&norm, offset, dst);
        }
        self.read_lower_at_into(&norm, path, offset, dst)
    }

    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let norm = normalize_path(path)?;
        if data.is_empty() && !self.exists_in_upper(&norm) {
            self.check_target_path(&norm, "writeAt")?;
            let lower_st = self.stat_lower(&norm)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(path)
                    .with_syscall("writeAt")
            })?;
            if lower_st.is_dir() {
                return Err(VfsError::new(
                    VfsErrorCode::Eisdir,
                    "illegal operation on a directory",
                )
                .with_path(path)
                .with_syscall("writeAt"));
            }
            return Ok(0);
        }
        self.begin_tx()?;
        let res = (|| -> VfsResult<usize> {
            if !self.exists_in_upper(&norm) {
                self.copy_up(&norm)?;
            }
            self.upper.write_at(&norm, offset, data)
        })();
        match res {
            Ok(n) => {
                self.commit_tx()?;
                Ok(n)
            }
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
    }

    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if norm != "/" {
            self.check_target_path(&norm, "mkdir")?;
        }
        if norm == "/" {
            if opts.recursive {
                return Ok(());
            }
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path("/")
                .with_syscall("mkdir"));
        }
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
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
                    self.mkdir_single(&acc, opts.mode)?;
                }
                return Ok(());
            }
            if self.exists(&norm) {
                return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                    .with_path(path)
                    .with_syscall("mkdir"));
            }
            self.mkdir_single(&norm, opts.mode)
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
    }

    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        let norm = normalize_path(path)?;
        let st = self.stat(&norm)?;
        if st.file_type != FileType::Dir {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                .with_path(path)
                .with_syscall("readdir"));
        }
        let mut merged: BTreeMap<String, VfsDirent> = BTreeMap::new();
        let has_whiteouts = self.upper.has_whiteouts()?;
        let is_opaque = has_whiteouts
            && self
                .upper
                .get_whiteout(&norm)?
                .is_some_and(|w| w.kind == WhiteoutKind::Opaque);
        if !is_opaque && !self.is_hidden_in_lower(&norm)? {
            let host_dir = self.to_lower_path(&norm)?;
            if host_dir.is_dir() {
                let child_whiteouts = if has_whiteouts {
                    self.upper.list_child_whiteout_names(&norm)?
                } else {
                    HashSet::new()
                };
                for entry in fs::read_dir(&host_dir)? {
                    let entry = entry?;
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !child_whiteouts.is_empty() && child_whiteouts.contains(&name) {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    let vfs_ft = if ft.is_file() {
                        FileType::File
                    } else if ft.is_dir() {
                        FileType::Dir
                    } else if ft.is_symlink() {
                        FileType::Symlink
                    } else {
                        // Skip unsupported host special files (FIFO/socket/device)
                        continue;
                    };
                    #[cfg(unix)]
                    let ino = entry.ino() as i64;
                    #[cfg(not(unix))]
                    let ino = 0i64;
                    merged.insert(
                        name.clone(),
                        VfsDirent {
                            name,
                            file_type: vfs_ft,
                            ino,
                        },
                    );
                }
            }
        }

        if self.upper.has_non_root_nodes()? && self.exists_in_upper(&norm) {
            for entry in self.upper.readdir(&norm)? {
                merged.insert(entry.name.clone(), entry);
            }
        }

        Ok(merged.into_values().collect())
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
        let st = self.lstat(&norm)?;
        if st.file_type != FileType::Dir {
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
        if !self.readdir(&norm)?.is_empty() {
            return Err(
                VfsError::new(VfsErrorCode::Enotempty, "directory not empty")
                    .with_path(path)
                    .with_syscall("rmdir"),
            );
        }
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
            if self.exists_in_upper(&norm) {
                self.upper.rm(
                    &norm,
                    RmOptions {
                        recursive: true,
                        force: false,
                    },
                )?;
            }
            if self.lower_exists_raw(&norm)? {
                self.upper.set_whiteout(&norm, WhiteoutKind::Whiteout)?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let norm = normalize_path(path)?;
        if self.exists_in_upper(&norm) {
            return self.upper.stat(&norm);
        }
        let lower_st = self.stat_lower(&norm)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("stat")
        })?;
        Ok(host_meta_to_vfs_stat(&lower_st))
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let norm = normalize_path(path)?;
        if self.exists_in_upper(&norm) {
            return self.upper.lstat(&norm);
        }
        let lower_lst = self.lstat_lower(&norm)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("lstat")
        })?;
        Ok(host_meta_to_vfs_stat(&lower_lst))
    }

    fn exists(&mut self, path: &str) -> bool {
        self.stat(path).is_ok()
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
        let st = self.lstat(&norm)?;
        if st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "cannot unlink a directory")
                    .with_path(path)
                    .with_syscall("unlink"),
            );
        }
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
            if self.exists_in_upper(&norm) {
                self.upper.unlink(&norm)?;
            }
            if self.lower_exists_raw(&norm)? {
                self.upper.set_whiteout(&norm, WhiteoutKind::Whiteout)?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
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
        let st = match self.lstat(&norm) {
            Ok(s) => s,
            Err(e) if opts.force && e.is_code(VfsErrorCode::Enoent) => return Ok(()),
            Err(e) => return Err(e),
        };
        if st.file_type != FileType::Dir {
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
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
            if self.exists_in_upper(&norm) {
                self.upper.rm(
                    &norm,
                    RmOptions {
                        recursive: true,
                        force: false,
                    },
                )?;
            }
            self.upper.clear_whiteouts_under(&norm)?;
            if self.lower_exists_raw(&norm)? {
                self.upper.set_whiteout(&norm, WhiteoutKind::Whiteout)?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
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
        self.check_target_path(&dst_norm, "rename")?;
        if src_norm == dst_norm {
            self.lstat(&src_norm)?;
            return Ok(());
        }
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
            let src_stat = self.lstat(&src_norm)?;
            if src_stat.file_type == FileType::Dir {
                self.copy_tree_to_upper(&src_norm)?;
            } else if !self.exists_in_upper(&src_norm) {
                self.copy_up(&src_norm)?;
            }
            self.ensure_parent_dirs_in_upper(&dst_norm)?;
            if self
                .upper
                .get_whiteout(&dst_norm)?
                .is_some_and(|w| w.kind == WhiteoutKind::Whiteout)
            {
                self.upper.clear_whiteout(&dst_norm)?;
            }
            self.upper.rename(&src_norm, &dst_norm)?;

            if self.lower_exists_raw(&src_norm)? {
                self.upper.set_whiteout(&src_norm, WhiteoutKind::Whiteout)?;
            }
            if src_stat.file_type == FileType::Dir && self.lower_exists_raw(&dst_norm)? {
                self.upper.set_whiteout(&dst_norm, WhiteoutKind::Opaque)?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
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
        let norm = normalize_path(path)?;
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
            if !self.exists_in_upper(&norm) {
                self.copy_up(&norm)?;
            }
            self.upper.chmod(&norm, mode)
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
    }

    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
            if !self.exists_in_upper(&norm) {
                self.copy_up(&norm)?;
            }
            self.upper.utimes(&norm, atime_ms, mtime_ms)
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
    }

    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        let norm = normalize_path(link_path)?;
        self.check_target_path(&norm, "symlink")?;
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
            self.ensure_parent_dirs_in_upper(&norm)?;
            if self
                .upper
                .get_whiteout(&norm)?
                .is_some_and(|w| w.kind == WhiteoutKind::Whiteout)
            {
                self.upper.clear_whiteout(&norm)?;
            }
            self.upper.symlink(target, &norm)
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
    }

    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        let norm = normalize_path(path)?;
        if self.exists_in_upper(&norm) {
            return self.upper.readlink(&norm);
        }
        let lower_lst = self.lstat_lower(&norm)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readlink")
        })?;
        if !lower_lst.file_type().is_symlink() {
            return Err(VfsError::new(VfsErrorCode::Einval, "not a symlink")
                .with_path(path)
                .with_syscall("readlink"));
        }
        Ok(fs::read_link(self.to_lower_path(&norm)?)?
            .to_string_lossy()
            .into_owned())
    }

    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        let norm = normalize_path(path)?;
        if self.exists_in_upper(&norm) {
            return self.upper.realpath(&norm);
        }
        let _ = self.stat_lower(&norm)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("realpath")
        })?;
        let real = fs::canonicalize(self.to_lower_path(&norm)?)?;
        let rel = real
            .strip_prefix(&self.lower_dir_real)
            .map_err(|_| VfsError::new(VfsErrorCode::Eacces, "escapes lowerDir").with_path(path))?;
        let joined = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
        normalize_path(&joined)
    }

    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        let src_norm = normalize_path(existing_path)?;
        let dst_norm = normalize_path(new_path)?;
        self.check_target_path(&dst_norm, "link")?;
        self.begin_tx()?;
        let res = (|| -> VfsResult<()> {
            if !self.exists_in_upper(&src_norm) {
                self.copy_up(&src_norm)?;
            }
            self.ensure_parent_dirs_in_upper(&dst_norm)?;
            if self
                .upper
                .get_whiteout(&dst_norm)?
                .is_some_and(|w| w.kind == WhiteoutKind::Whiteout)
            {
                self.upper.clear_whiteout(&dst_norm)?;
            }
            self.upper.link(&src_norm, &dst_norm)
        })();
        match res {
            Ok(()) => self.commit_tx(),
            Err(e) => {
                let _ = self.rollback_tx();
                Err(e)
            }
        }
    }

    fn begin_tx(&mut self) -> VfsResult<()> {
        self.upper.begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        self.upper.commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.upper.rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        self.upper.snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        self.upper.list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.upper.rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        self.upper.diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.upper.delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> VfsResult<i64> {
        self.upper.get_rev()
    }
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        self.upper.get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<GcResult> {
        self.upper.gc()
    }

    fn supports_inode(&self) -> bool {
        true
    }

    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        let norm = normalize_path(path)?;
        if norm != "/" && self.exists_in_upper(&norm) {
            let upper_ino = self.upper.open_inode(&norm, follow_last)?;
            let id = self.next_open_ino;
            self.next_open_ino += 1;
            self.open_inodes.insert(
                id,
                OpenOverlayInode::Upper {
                    path: norm,
                    upper_ino,
                },
            );
            return Ok(id);
        }

        if norm == "/" {
            let id = self.next_open_ino;
            self.next_open_ino += 1;
            self.open_inodes.insert(
                id,
                OpenOverlayInode::Lower {
                    path: norm,
                    follow_last,
                    file: None,
                },
            );
            return Ok(id);
        }

        let lower_meta = if follow_last {
            self.stat_lower(&norm)?
        } else {
            self.lstat_lower(&norm)?
        }
        .ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("openInode")
        })?;

        let file = if lower_meta.is_file() {
            Some(fs::File::open(self.to_lower_path(&norm)?)?)
        } else {
            None
        };
        let id = self.next_open_ino;
        self.next_open_ino += 1;
        self.open_inodes.insert(
            id,
            OpenOverlayInode::Lower {
                path: norm,
                follow_last,
                file,
            },
        );
        Ok(id)
    }

    fn close_inode(&mut self, ino: i64) {
        if let Some(OpenOverlayInode::Upper { upper_ino, .. }) = self.open_inodes.remove(&ino) {
            self.upper.close_inode(upper_ino);
        }
    }

    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        let entry = self.open_inodes.get(&ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid overlay inode: {ino}"))
                .with_syscall("statInode")
        })?;
        match entry {
            OpenOverlayInode::Upper { upper_ino, .. } => {
                let uino = *upper_ino;
                self.upper.stat_inode(uino)
            }
            OpenOverlayInode::Lower {
                path,
                follow_last,
                file,
            } => {
                if path != "/" && self.upper.has_non_root_nodes()? {
                    let p = path.clone();
                    let fl = *follow_last;
                    if self.upper.lstat(&p).is_ok() {
                        return if fl {
                            self.upper.stat(&p)
                        } else {
                            self.upper.lstat(&p)
                        };
                    }
                }
                if let Some(f) = file {
                    let meta = f.metadata()?;
                    Ok(host_meta_to_vfs_stat(&meta))
                } else {
                    let p = path.clone();
                    let fl = *follow_last;
                    if fl {
                        self.stat(&p)
                    } else {
                        self.lstat(&p)
                    }
                }
            }
        }
    }

    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let st = self.stat_inode(ino)?;
        if st.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_syscall("readInodeAt"),
            );
        }
        if offset >= st.size {
            return Ok(Vec::new());
        }
        let alloc_len = length.min(usize::try_from(st.size - offset).unwrap_or(usize::MAX));
        let mut buf = vec![0u8; alloc_len];
        let n = self.read_inode_at_into(ino, offset, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        enum ReadTarget {
            UpperIno(i64),
            UpperPath(String),
            LowerFallback(String),
        }

        let target = {
            let entry = self.open_inodes.get_mut(&ino).ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, format!("invalid overlay inode: {ino}"))
                    .with_syscall("readInodeAt")
            })?;
            match entry {
                OpenOverlayInode::Upper { upper_ino, .. } => Some(ReadTarget::UpperIno(*upper_ino)),
                OpenOverlayInode::Lower { path, file, .. } => {
                    if path != "/" && self.upper.has_non_root_nodes()? && self.upper.lstat(path).is_ok() {
                        Some(ReadTarget::UpperPath(path.clone()))
                    } else if let Some(f) = file.as_mut() {
                        return read_os_file_at_into(f, offset, dst);
                    } else {
                        Some(ReadTarget::LowerFallback(path.clone()))
                    }
                }
            }
        };

        match target {
            Some(ReadTarget::UpperIno(uino)) => self.upper.read_inode_at_into(uino, offset, dst),
            Some(ReadTarget::UpperPath(p)) => self.upper.read_at_into(&p, offset, dst),
            Some(ReadTarget::LowerFallback(p)) => self.read_at_into(&p, offset, dst),
            None => Ok(0),
        }
    }

    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        if data.is_empty() {
            let _ = self.stat_inode(ino)?;
            return Ok(0);
        }
        let upper_ino = self.promote_open_inode_to_upper(ino)?;
        self.upper.write_inode_at(upper_ino, offset, data)
    }

    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        if data.is_empty() {
            let _ = self.stat_inode(ino)?;
            return Ok(0);
        }
        let upper_ino = self.promote_open_inode_to_upper(ino)?;
        self.upper.append_inode(upper_ino, data)
    }

    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        let upper_ino = self.promote_open_inode_to_upper(ino)?;
        self.upper.truncate_inode(upper_ino, length)
    }

    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        let (path, upper_ino) = match self.open_inodes.get(&ino) {
            Some(OpenOverlayInode::Upper { path, upper_ino }) => (path.clone(), Some(*upper_ino)),
            Some(OpenOverlayInode::Lower { path, .. }) => (path.clone(), None),
            None => {
                return Err(
                    VfsError::new(VfsErrorCode::Enoent, format!("invalid overlay inode: {ino}"))
                        .with_syscall("readdirInode"),
                );
            }
        };
        match self.readdir(&path) {
            Ok(entries) => Ok(entries),
            Err(e) if e.is_code(VfsErrorCode::Enoent) => match upper_ino {
                Some(uino) => self.upper.readdir_inode(uino),
                None => Err(e),
            },
            Err(e) => Err(e),
        }
    }
}
