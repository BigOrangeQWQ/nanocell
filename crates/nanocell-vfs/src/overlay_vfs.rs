use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, Metadata};
use std::io::{BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

#[cfg(unix)]
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::{
    DirEntryExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink as unix_symlink,
};
#[cfg(not(any(unix, windows)))]
use std::io::{Seek, SeekFrom};

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::path::{
    dirname, is_normalized_subpath_or_equal, iter_segments, join_normalized_child, join_path,
    next_segment, normalize_path, normalize_path_cow, resolve_symlink_target,
    resolve_symlink_with_remaining, split_normalized_parent, validate_windows_path,
};
use crate::schema::ROOT_INO;
use crate::sqlite_vfs::{NodeRow, SqliteVfs, SqliteVfsOptions};
use crate::types::{
    CommitResult, DiffEntry, DiffKind, FileType, MkdirOptions, PathResolveOutcome, RmOptions, Vfs,
    VfsDirent, VfsStat, WhiteoutKind, WriteFileOptions, run_transaction,
};

const MAX_SYMLINK_DEPTH: usize = 40;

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

pub(crate) fn is_supported_host_meta(meta: &Metadata) -> bool {
    let ft = meta.file_type();
    ft.is_file() || ft.is_dir() || ft.is_symlink()
}

pub(crate) fn host_meta_to_file_type(meta: &Metadata) -> FileType {
    let ft = meta.file_type();
    if ft.is_symlink() {
        FileType::Symlink
    } else if ft.is_dir() {
        FileType::Dir
    } else {
        FileType::File
    }
}

pub(crate) fn host_meta_to_vfs_stat(meta: &Metadata) -> VfsStat {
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

pub(crate) fn path_starts_with_root(candidate: &Path, root: &Path) -> bool {
    candidate == root || candidate.starts_with(root)
}

pub(crate) fn lexical_resolve(base: &Path, rel: &str) -> PathBuf {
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

pub(crate) fn lexical_resolve_abs(path: &Path) -> PathBuf {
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

enum OverlayProbeResult {
    Upper(NodeRow),
    Lower {
        host_path: PathBuf,
        meta: Metadata,
    },
    Missing,
    Symlink {
        link_path: String,
        target: String,
        remaining: String,
        mount_local: bool,
    },
    NotDir {
        at_path: String,
    },
}

enum ResolvedOverlayEntry {
    Upper(NodeRow),
    Lower { host_path: PathBuf, meta: Metadata },
    Missing,
}

enum OpenOverlayInode {
    /// Open inode backed by the SQLite CoW upper layer.
    Upper { path: String, upper_ino: i64 },
    /// Open inode backed by the read-only host lower layer.
    /// Holds either an eagerly initialized OS `File` handle inside `OnceLock` or (for read-only
    /// regular files) a deferred `lazy_host_path` opened lock-free on first `read_inode_at_into` /
    /// `read_inode_at_into_shared` or before any path mutation.
    /// Avoiding eager `openat` + `close` eliminates host fd syscalls when guest page cache hits.
    Lower {
        path: String,
        follow_last: bool,
        file: OnceLock<fs::File>,
        lazy_host_path: Option<PathBuf>,
    },
}

#[inline]
fn once_lock_with_file(file: Option<fs::File>) -> OnceLock<fs::File> {
    let cell = OnceLock::new();
    if let Some(f) = file {
        let _ = cell.set(f);
    }
    cell
}

#[inline]
fn is_host_file_conservatively_readable(meta: &Metadata) -> bool {
    #[cfg(unix)]
    {
        (meta.mode() & 0o400) != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

pub(crate) fn read_os_file_at_into_shared(
    file: &fs::File,
    offset: u64,
    dst: &mut [u8],
) -> VfsResult<usize> {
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
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt as WinFileExt;
        while total < dst.len() {
            match file.seek_read(&mut dst[total..], offset + total as u64) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut cloned = file.try_clone()?;
        cloned.seek(SeekFrom::Start(offset))?;
        while total < dst.len() {
            match cloned.read(&mut dst[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(total)
}

pub(crate) fn read_os_file_at_into(file: &mut fs::File, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
    read_os_file_at_into_shared(file, offset, dst)
}

/// Open a regular host file with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on Unix so a
/// concurrent host symlink swap cannot escape `lower_dir` (leaf TOCTOU defense) and a
/// swapped FIFO cannot block the thread. Verifies `fstat` metadata on the opened handle.
pub(crate) fn open_host_file_safe(host_path: &Path, vfs_path: &str) -> VfsResult<(fs::File, Metadata)> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(host_path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    VfsError::new(
                        VfsErrorCode::Eacces,
                        "host symlink swapped during open (O_NOFOLLOW)",
                    )
                    .with_path(vfs_path)
                } else {
                    e.into()
                }
            })?
    };
    #[cfg(not(unix))]
    let file = fs::File::open(host_path)?;
    let meta = file.metadata()?;
    if !is_supported_host_meta(&meta) {
        return Err(VfsError::new(
            VfsErrorCode::Eacces,
            "unsupported host special file (FIFO/socket/device)",
        )
        .with_path(vfs_path));
    }
    if meta.is_dir() {
        return Err(
            VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                .with_path(vfs_path),
        );
    }
    Ok((file, meta))
}

pub(crate) fn read_host_file_safe(host_path: &Path, vfs_path: &str) -> VfsResult<Vec<u8>> {
    let (mut file, meta) = open_host_file_safe(host_path, vfs_path)?;
    read_opened_host_file(&mut file, &meta)
}

pub(crate) fn read_opened_host_file(file: &mut fs::File, meta: &Metadata) -> VfsResult<Vec<u8>> {
    let len = meta.len();
    if len == 0 {
        return Ok(Vec::new());
    }
    let cap = (len as usize).min(256 * 1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Bounded, reference-counted transient OS directory-fd cache active only inside an explicit
/// `enter_dir_cache_scope` / `exit_dir_cache_scope` window (e.g. a single WASI `exec`).
/// Every cached `OwnedFd` is opened with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
/// after verifying all ancestor components stay inside `lower_dir_real`, and all descriptors
/// are dropped immediately when the outermost scope exits.
pub(crate) struct ScopedDirFdCache {
    scope_depth: usize,
    #[cfg(unix)]
    entries: Vec<(String, OwnedFd)>,
}

impl ScopedDirFdCache {
    #[cfg(unix)]
    const MAX_ENTRIES: usize = 64;

    pub(crate) fn new() -> Self {
        Self {
            scope_depth: 0,
            #[cfg(unix)]
            entries: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn enter(&mut self) {
        self.scope_depth += 1;
    }

    #[inline]
    pub(crate) fn exit(&mut self) {
        self.scope_depth = self.scope_depth.saturating_sub(1);
        if self.scope_depth == 0 {
            self.clear();
        }
    }

    #[inline]
    pub(crate) fn is_active(&self) -> bool {
        self.scope_depth > 0
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        #[cfg(unix)]
        self.entries.clear();
    }

    #[cfg(unix)]
    #[inline]
    pub(crate) fn get(&self, vfs_dir: &str) -> Option<BorrowedFd<'_>> {
        if self.scope_depth == 0 {
            return None;
        }
        // Reverse scan hits the most-recently-visited directory on iteration 0 during `rg`/`find`.
        self.entries
            .iter()
            .rev()
            .find_map(|(k, fd)| (k == vfs_dir).then(|| fd.as_fd()))
    }

    #[cfg(unix)]
    pub(crate) fn insert(&mut self, vfs_dir: String, fd: OwnedFd) {
        if self.scope_depth == 0 {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == &vfs_dir) {
            self.entries.remove(pos);
        } else if self.entries.len() >= Self::MAX_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push((vfs_dir, fd));
    }
}

#[cfg(unix)]
use std::os::fd::AsFd;

#[cfg(unix)]
pub(crate) enum HostOpenAttempt {
    Opened(fs::File, Metadata),
    NotFound,
    /// Symlink (`ELOOP`), Unix domain socket (`EOPNOTSUPP`/`ENXIO`), or other edge case
    /// requiring fallback to full `probe_single_pass` symlink/confinement handling.
    Fallback,
}

#[cfg(unix)]
pub(crate) enum HostStatAttempt {
    Stat(VfsStat),
    NotFound,
    Fallback,
}

#[cfg(unix)]
#[inline]
fn with_stack_cstr<R>(name: &str, vfs_path: &str, f: impl FnOnce(*const libc::c_char) -> R) -> VfsResult<R> {
    if name.is_empty() || name == "." || name == ".." || name.as_bytes().contains(&b'/') {
        return Err(VfsError::new(VfsErrorCode::Einval, "invalid single-segment name").with_path(vfs_path));
    }
    let mut stack_buf = [0u8; 256];
    if name.len() < stack_buf.len() && !name.as_bytes().contains(&0) {
        stack_buf[..name.len()].copy_from_slice(name.as_bytes());
        stack_buf[name.len()] = 0;
        Ok(f(stack_buf.as_ptr().cast()))
    } else {
        let cs = std::ffi::CString::new(name)
            .map_err(|_| VfsError::new(VfsErrorCode::Einval, "NUL byte in filename").with_path(vfs_path))?;
        Ok(f(cs.as_ptr()))
    }
}

#[cfg(unix)]
pub(crate) fn open_host_dir_fd_safe(host_dir: &Path) -> std::io::Result<OwnedFd> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(host_dir)?;
    Ok(f.into())
}

#[cfg(unix)]
pub(crate) fn open_host_entry_direct(host_path: &Path, vfs_path: &str) -> VfsResult<HostOpenAttempt> {
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(host_path)
    {
        Ok(file) => {
            let meta = file.metadata()?;
            if !is_supported_host_meta(&meta) {
                return Err(VfsError::new(
                    VfsErrorCode::Eacces,
                    "unsupported host special file (FIFO/socket/device)",
                )
                .with_path(vfs_path));
            }
            Ok(HostOpenAttempt::Opened(file, meta))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HostOpenAttempt::NotFound),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ELOOP | libc::EOPNOTSUPP | libc::ENXIO)
            ) =>
        {
            Ok(HostOpenAttempt::Fallback)
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(unix)]
pub(crate) fn openat_host_entry_direct(
    dir_fd: BorrowedFd<'_>,
    name: &str,
    vfs_path: &str,
) -> VfsResult<HostOpenAttempt> {
    let raw_fd = with_stack_cstr(name, vfs_path, |c_name| unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    })?;
    if raw_fd >= 0 {
        // SAFETY: `openat` returned a newly owned valid file descriptor.
        let file = unsafe { fs::File::from_raw_fd(raw_fd) };
        let meta = file.metadata()?;
        if !is_supported_host_meta(&meta) {
            return Err(VfsError::new(
                VfsErrorCode::Eacces,
                "unsupported host special file (FIFO/socket/device)",
            )
            .with_path(vfs_path));
        }
        return Ok(HostOpenAttempt::Opened(file, meta));
    }
    let e = std::io::Error::last_os_error();
    if e.kind() == std::io::ErrorKind::NotFound {
        Ok(HostOpenAttempt::NotFound)
    } else if matches!(
        e.raw_os_error(),
        Some(libc::ELOOP | libc::EOPNOTSUPP | libc::ENXIO)
    ) {
        Ok(HostOpenAttempt::Fallback)
    } else {
        Err(e.into())
    }
}

#[cfg(unix)]
pub(crate) fn fstatat_host_direct(
    dir_fd: BorrowedFd<'_>,
    name: &str,
    follow_last: bool,
    vfs_path: &str,
) -> VfsResult<HostStatAttempt> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = with_stack_cstr(name, vfs_path, |c_name| unsafe {
        libc::fstatat(dir_fd.as_raw_fd(), c_name, &mut st, libc::AT_SYMLINK_NOFOLLOW)
    })?;
    if rc == 0 {
        let fmt = st.st_mode & libc::S_IFMT;
        let file_type = if fmt == libc::S_IFREG {
            FileType::File
        } else if fmt == libc::S_IFDIR {
            FileType::Dir
        } else if fmt == libc::S_IFLNK {
            if follow_last {
                return Ok(HostStatAttempt::Fallback);
            }
            FileType::Symlink
        } else {
            return Err(VfsError::new(
                VfsErrorCode::Eacces,
                "unsupported host special file (FIFO/socket/device)",
            )
            .with_path(vfs_path));
        };
        return Ok(HostStatAttempt::Stat(VfsStat {
            ino: st.st_ino as i64,
            file_type,
            mode: (st.st_mode as u32) & 0o7777,
            size: st.st_size as u64,
            uid: st.st_uid,
            gid: st.st_gid,
            nlink: st.st_nlink as u32,
            atime_ms: (st.st_atime as i64) * 1000 + (st.st_atime_nsec as i64) / 1_000_000,
            mtime_ms: (st.st_mtime as i64) * 1000 + (st.st_mtime_nsec as i64) / 1_000_000,
            ctime_ms: (st.st_ctime as i64) * 1000 + (st.st_ctime_nsec as i64) / 1_000_000,
            rev: 0,
        }));
    }
    let e = std::io::Error::last_os_error();
    if e.kind() == std::io::ErrorKind::NotFound {
        Ok(HostStatAttempt::NotFound)
    } else {
        Err(e.into())
    }
}

/// Verify that every segment of normalized `parent_vfs` is a real non-symlink directory inside
/// `lower_dir_real`. Returns `Some(host_dir)` on the common symlink-free fast path, or `None`
/// if any segment is a symlink, missing, or non-directory (caller falls back to full resolution).
#[cfg(unix)]
pub(crate) fn verify_plain_host_parent_dir(
    lower_dir_real: &Path,
    parent_vfs: &str,
) -> Option<PathBuf> {
    if parent_vfs == "/" {
        return Some(lower_dir_real.to_path_buf());
    }
    let mut host_cur =
        PathBuf::with_capacity(lower_dir_real.as_os_str().len() + parent_vfs.len() + 1);
    host_cur.push(lower_dir_real);
    let mut rest = &parent_vfs[1..];
    while !rest.is_empty() {
        let (part, remaining) = next_segment(rest);
        host_cur.push(part);
        let meta = fs::symlink_metadata(&host_cur).ok()?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return None;
        }
        rest = remaining;
    }
    Some(host_cur)
}

/// Copy-on-Write Overlay VFS:
/// - Lower layer: real host directory (strictly read-only until explicit `commit_to_host`)
/// - Upper layer: `SqliteVfs` storing all mutations + POSIX whiteout/opaque tombstones
pub struct OverlayVfs {
    lower_dir_real: PathBuf,
    upper: SqliteVfs,
    validate_windows_filenames: bool,
    open_inodes: Vec<Option<OpenOverlayInode>>,
    free_inode_slots: Vec<usize>,
    /// Number of currently open `OpenOverlayInode::Lower` handles whose host `File` open was
    /// deferred (`lazy_host_path.is_some()`). Enables O(1) skip on mutators when 0.
    lazy_lower_files: usize,
    /// Single-use path-resolution hint populated by `probe_path` and immediately consumed by the
    /// following operation (or cleared on any mutation / `reset_probe_hint`) to eliminate double
    /// `lstat` + SQLite walks under rule-based `PolicyVfs`.
    last_probe: Option<(String, bool, ResolvedOverlayEntry)>,
    /// Single-use stat hint populated when `probe_path` succeeds via `fstatat_host_direct`
    /// so an immediate `open_inode_with_stat` / `stat` / `lstat` reuses the `VfsStat` without
    /// issuing a second `fstatat` syscall.
    last_clean_stat: Option<(String, bool, VfsStat)>,
    /// Scoped transient `dir_fd` cache active only during WASI command execution (`enter_dir_cache_scope`).
    dir_cache: ScopedDirFdCache,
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
            open_inodes: Vec::new(),
            free_inode_slots: Vec::new(),
            lazy_lower_files: 0,
            last_probe: None,
            last_clean_stat: None,
            dir_cache: ScopedDirFdCache::new(),
        })
    }

    #[inline]
    fn alloc_open_inode(&mut self, entry: OpenOverlayInode) -> i64 {
        if let Some(slot) = self.free_inode_slots.pop() {
            self.open_inodes[slot] = Some(entry);
            (slot as i64) + 1
        } else {
            let slot = self.open_inodes.len();
            self.open_inodes.push(Some(entry));
            (slot as i64) + 1
        }
    }

    #[inline]
    fn get_open_inode(&self, ino: i64) -> Option<&OpenOverlayInode> {
        let idx = usize::try_from(ino.checked_sub(1)?).ok()?;
        self.open_inodes.get(idx)?.as_ref()
    }

    #[inline]
    fn get_open_inode_mut(&mut self, ino: i64) -> Option<&mut OpenOverlayInode> {
        let idx = usize::try_from(ino.checked_sub(1)?).ok()?;
        self.open_inodes.get_mut(idx)?.as_mut()
    }

    /// Materialize any deferred read-only lower `File` handles whose VFS path equals or lies
    /// under `norm_prefix` before mutating/unlinking/renaming that path so POSIX unlink-while-open
    /// and CoW isolation semantics remain identical to eager open.
    #[inline]
    fn materialize_lazy_lower_for_prefix(&mut self, norm_prefix: &str) {
        if self.lazy_lower_files == 0 {
            return;
        }
        for slot in &mut self.open_inodes {
            if let Some(OpenOverlayInode::Lower {
                path,
                file,
                lazy_host_path,
                ..
            }) = slot
                && lazy_host_path.is_some()
                && is_normalized_subpath_or_equal(path, norm_prefix)
                && let Some(hp) = lazy_host_path.take()
            {
                self.lazy_lower_files = self.lazy_lower_files.saturating_sub(1);
                if file.get().is_none()
                    && let Ok((f, _)) = open_host_file_safe(&hp, path)
                {
                    let _ = file.set(f);
                }
            }
        }
    }

    /// O(1) check for whether this overlay has any staged upper-layer nodes or whiteouts.
    pub fn has_staged_changes(&self) -> VfsResult<bool> {
        let (has_upper, has_whiteouts) = self.upper.staged_state_synced()?;
        Ok(has_upper || has_whiteouts)
    }

    /// Returns `true` if `norm` (`!= "/"`) has no upper-layer entry, no upper-layer
    /// symlink/non-directory ancestor, and no whiteout or opaque tombstone hiding it.
    /// Allows untouched lower subtrees (and untouched lower files in directories with
    /// unrelated upper writes) to stay on the `dir_cache` / 1-syscall fast path.
    fn is_path_clean_in_upper(&self, norm: &str) -> VfsResult<bool> {
        let (has_upper, has_whiteouts) = self.upper.staged_state_synced()?;
        if !has_upper && !has_whiteouts {
            return Ok(true);
        }
        let mut upper_cur_ino: Option<i64> = if has_upper { Some(ROOT_INO) } else { None };
        let mut acc_end = 0usize;
        let mut rest = &norm[1..];
        while !rest.is_empty() {
            let (part, remaining) = next_segment(rest);
            let is_last = remaining.is_empty();
            acc_end += 1 + part.len();
            let acc = &norm[..acc_end];

            if let Some(u_ino) = upper_cur_ino {
                match self.upper.lookup_child_node_synced(u_ino, part)? {
                    Some(u_node) => {
                        if is_last || u_node.file_type != FileType::Dir {
                            return Ok(false);
                        }
                        upper_cur_ino = Some(u_node.ino);
                    }
                    None => {
                        upper_cur_ino = None;
                    }
                }
            }

            if has_whiteouts && self.upper.get_whiteout_kind_synced(acc)?.is_some() {
                return Ok(false);
            }

            if !has_whiteouts && upper_cur_ino.is_none() {
                return Ok(true);
            }
            rest = remaining;
        }
        Ok(true)
    }

    #[cfg(unix)]
    fn try_open_clean_lower_fast(
        &mut self,
        norm: &str,
        orig_path: &str,
    ) -> VfsResult<Option<HostOpenAttempt>> {
        if norm == "/" || !self.is_path_clean_in_upper(norm)? {
            return Ok(None);
        }
        let (parent_vfs, leaf_name) = split_normalized_parent(norm);
        if let Some(dir_fd) = self.dir_cache.get(parent_vfs) {
            return Ok(Some(openat_host_entry_direct(dir_fd, leaf_name, orig_path)?));
        }
        let Some(mut parent_host) = verify_plain_host_parent_dir(&self.lower_dir_real, parent_vfs)
        else {
            return Ok(None);
        };
        if self.dir_cache.is_active()
            && let Ok(dir_fd) = open_host_dir_fd_safe(&parent_host)
        {
            let attempt = openat_host_entry_direct(dir_fd.as_fd(), leaf_name, orig_path)?;
            self.dir_cache.insert(parent_vfs.to_string(), dir_fd);
            return Ok(Some(attempt));
        }
        parent_host.push(leaf_name);
        Ok(Some(open_host_entry_direct(&parent_host, orig_path)?))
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
        let norm = normalize_path_cow(vfs_path)?;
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
            Err(_) => Ok(()), // Ignore ENOENT for dangling symlinks
        }
    }

    /// Verify top-down in O(D) that every existing ancestor directory of `host_path`
    /// stays inside `self.lower_dir_real` (checking `canonicalize` only when an ancestor
    /// component is actually a symlink and returning immediately on the first missing segment).
    fn assert_lower_ancestors_inside_root(
        &self,
        host_path: &Path,
        vfs_path: &str,
    ) -> VfsResult<()> {
        let Some(parent) = host_path.parent() else {
            return Ok(());
        };
        if parent == self.lower_dir_real {
            return Ok(());
        }
        let Ok(rel) = parent.strip_prefix(&self.lower_dir_real) else {
            // Fallback for unexpected paths outside `lower_dir_real` lexical prefix.
            let mut cur = Some(parent);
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
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => cur = dir.parent(),
                    Err(e) => return Err(e.into()),
                }
            }
            return Ok(());
        };

        let mut cur = self.lower_dir_real.clone();
        for comp in rel.components() {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        match fs::canonicalize(&cur) {
                            Ok(real) => {
                                if !path_starts_with_root(&real, &self.lower_dir_real) {
                                    return Err(VfsError::new(
                                        VfsErrorCode::Eacces,
                                        "host symlink escapes lowerDir boundary",
                                    )
                                    .with_path(vfs_path));
                                }
                                cur = real;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                            Err(e) => return Err(e.into()),
                        }
                    } else if !meta.is_dir() {
                        return Ok(());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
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

        let parent_vfs = split_normalized_parent(vfs_path).0;
        let mut depth: isize = if parent_vfs == "/" {
            0
        } else {
            iter_segments(parent_vfs).count() as isize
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

    /// Read a host lower-layer symlink target and convert it to a VFS path while ensuring
    /// neither absolute targets nor relative `..` segments escape `self.lower_dir_real`.
    fn resolve_lower_symlink_to_vfs(&self, host_path: &Path, acc: &str) -> VfsResult<String> {
        self.assert_lower_ancestors_inside_root(host_path, acc)?;
        let raw_target = fs::read_link(host_path)?;
        if raw_target.is_absolute() {
            let resolved = lexical_resolve_abs(&raw_target);
            if !path_starts_with_root(&resolved, &self.lower_dir_real) {
                return Err(VfsError::new(
                    VfsErrorCode::Eacces,
                    "host symlink escapes lowerDir boundary",
                )
                .with_path(acc));
            }
            let rel = resolved.strip_prefix(&self.lower_dir_real).map_err(|_| {
                VfsError::new(
                    VfsErrorCode::Eacces,
                    "host symlink escapes lowerDir boundary",
                )
                .with_path(acc)
            })?;
            let joined = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
            return normalize_path(&joined);
        }

        let parent_vfs = split_normalized_parent(acc).0;
        let mut depth: isize = if parent_vfs == "/" {
            0
        } else {
            iter_segments(parent_vfs).count() as isize
        };
        for comp in raw_target.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(VfsError::new(
                            VfsErrorCode::Eacces,
                            "host symlink escapes lowerDir boundary",
                        )
                        .with_path(acc));
                    }
                }
                Component::Normal(_) => depth += 1,
                Component::RootDir | Component::Prefix(_) => {
                    return Err(VfsError::new(
                        VfsErrorCode::Eacces,
                        "host symlink escapes lowerDir boundary",
                    )
                    .with_path(acc));
                }
            }
        }
        let target_str = raw_target.to_string_lossy();
        resolve_symlink_target(acc, &target_str)
    }

    fn clear_exact_whiteout(&mut self, norm_path: &str) -> VfsResult<()> {
        if self.upper.get_whiteout_kind(norm_path)? == Some(WhiteoutKind::Whiteout) {
            self.upper.clear_whiteout(norm_path)?;
        }
        Ok(())
    }

    fn is_hidden_in_lower(&self, norm_path: &str) -> VfsResult<bool> {
        if norm_path == "/" {
            return Ok(false);
        }
        self.upper.sync_external_cache()?;
        if !self.upper.has_whiteouts_synced()? {
            return Ok(false);
        }
        if self.upper.get_whiteout_kind_synced(norm_path)? == Some(WhiteoutKind::Whiteout) {
            return Ok(true);
        }
        let mut acc = String::with_capacity(norm_path.len());
        let mut rest = &norm_path[1..];
        while !rest.is_empty() {
            let (part, remaining) = next_segment(rest);
            if remaining.is_empty() {
                break;
            }
            acc.push('/');
            acc.push_str(part);
            if matches!(
                self.upper.get_whiteout_kind_synced(&acc)?,
                Some(WhiteoutKind::Whiteout | WhiteoutKind::Opaque)
            ) {
                return Ok(true);
            }
            rest = remaining;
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
        let Some(lst) = self.lstat_lower(norm_path)? else {
            return Ok(None);
        };
        let host_path = self.to_lower_path(norm_path)?;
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

    fn stat_lower_file(&self, norm: &str, orig_path: &str, syscall: &str) -> VfsResult<Metadata> {
        let lower_st = self.stat_lower(norm)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(orig_path)
                .with_syscall(syscall)
        })?;
        if lower_st.is_dir() {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(orig_path)
                    .with_syscall(syscall),
            );
        }
        Ok(lower_st)
    }

    fn exists_in_upper(&mut self, norm_path: &str) -> bool {
        if norm_path != "/" && !self.upper.has_non_root_nodes().unwrap_or(true) {
            return false;
        }
        self.upper.lstat(norm_path).is_ok()
    }

    /// Single-pass $O(D)$ probe across upper (SQLite) and lower (host) overlay layers.
    /// Walks each segment once from `ROOT_INO` and `self.lower_dir_real`, avoiding per-prefix
    /// root re-resolution and redundant `fs::canonicalize` calls while enforcing host-symlink
    /// confinement at every step.
    fn probe_overlay_single_pass(
        &self,
        norm_path: &str,
        follow_last: bool,
    ) -> VfsResult<OverlayProbeResult> {
        if norm_path == "/" {
            let root = self
                .upper
                .get_node(ROOT_INO)?
                .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "root inode missing").with_path("/"))?;
            return Ok(OverlayProbeResult::Upper(root));
        }

        let (has_upper, has_whiteouts) = self.upper.staged_state_synced()?;
        let mut upper_cur_ino: Option<i64> = if has_upper { Some(ROOT_INO) } else { None };
        let mut lower_hidden = false;
        let mut lower_alive = true;
        let mut host_cur =
            PathBuf::with_capacity(self.lower_dir_real.as_os_str().len() + norm_path.len() + 1);
        host_cur.push(&self.lower_dir_real);
        let mut acc_end = 0usize;
        let mut rest = &norm_path[1..];

        while !rest.is_empty() {
            let (part, remaining) = next_segment(rest);
            let is_last = remaining.is_empty();
            acc_end += 1 + part.len();
            let acc = &norm_path[..acc_end];

            if let Some(u_ino) = upper_cur_ino {
                if let Some(u_node) = self.upper.lookup_child_node_synced(u_ino, part)? {
                    if u_node.file_type == FileType::Symlink && (!is_last || follow_last) {
                        return Ok(OverlayProbeResult::Symlink {
                            link_path: acc.to_string(),
                            target: u_node.target.unwrap_or_default(),
                            remaining: remaining.to_string(),
                            mount_local: false,
                        });
                    }
                    if u_node.file_type != FileType::Dir && !is_last {
                        return Ok(OverlayProbeResult::NotDir {
                            at_path: acc.to_string(),
                        });
                    }
                    if is_last {
                        return Ok(OverlayProbeResult::Upper(u_node));
                    }
                    upper_cur_ino = Some(u_node.ino);
                    if !lower_hidden
                        && has_whiteouts
                        && matches!(
                            self.upper.get_whiteout_kind_synced(acc)?,
                            Some(WhiteoutKind::Whiteout | WhiteoutKind::Opaque)
                        )
                    {
                        lower_hidden = true;
                    }
                    if !lower_hidden && lower_alive {
                        host_cur.push(part);
                        match fs::symlink_metadata(&host_cur) {
                            Ok(meta) if meta.is_dir() => {}
                            Ok(meta) if meta.file_type().is_symlink() => {
                                self.assert_lower_target_inside_root(&host_cur, acc)?;
                                if !fs::metadata(&host_cur).is_ok_and(|m| m.is_dir()) {
                                    lower_alive = false;
                                }
                            }
                            _ => {
                                lower_alive = false;
                            }
                        }
                    }
                    rest = remaining;
                    continue;
                }
                upper_cur_ino = None;
            }

            // Not present in upper: check whiteout at `acc`, then lower layer.
            if !lower_hidden
                && has_whiteouts
                && let Some(wk) = self.upper.get_whiteout_kind_synced(acc)?
                && wk == WhiteoutKind::Whiteout
            {
                return Ok(OverlayProbeResult::Missing);
            }
            if lower_hidden || !lower_alive {
                return Ok(OverlayProbeResult::Missing);
            }

            host_cur.push(part);
            match fs::symlink_metadata(&host_cur) {
                Ok(meta) => {
                    if !is_supported_host_meta(&meta) {
                        return Err(VfsError::new(
                            VfsErrorCode::Eacces,
                            "unsupported host special file (FIFO/socket/device)",
                        )
                        .with_path(acc));
                    }
                    if meta.file_type().is_symlink() && (!is_last || follow_last) {
                        let resolved_target = self.resolve_lower_symlink_to_vfs(&host_cur, acc)?;
                        return Ok(OverlayProbeResult::Symlink {
                            link_path: acc.to_string(),
                            target: resolved_target,
                            remaining: remaining.to_string(),
                            mount_local: true,
                        });
                    }
                    if !meta.is_dir() && !meta.file_type().is_symlink() && !is_last {
                        return Ok(OverlayProbeResult::NotDir {
                            at_path: acc.to_string(),
                        });
                    }
                    if is_last {
                        return Ok(OverlayProbeResult::Lower {
                            host_path: host_cur,
                            meta,
                        });
                    }
                    if has_whiteouts
                        && self.upper.get_whiteout_kind_synced(acc)? == Some(WhiteoutKind::Opaque)
                    {
                        return Ok(OverlayProbeResult::Missing);
                    }
                }
                Err(_) => return Ok(OverlayProbeResult::Missing),
            }
            rest = remaining;
        }
        Ok(OverlayProbeResult::Missing)
    }

    /// Resolve POSIX symlinks seamlessly across both upper and lower overlay layers in $O(D)$
    /// per hop up to `MAX_SYMLINK_DEPTH`, returning both canonical path and resolved entry.
    fn resolve_overlay_entry(
        &self,
        input_path: &str,
        follow_last: bool,
    ) -> VfsResult<(String, ResolvedOverlayEntry)> {
        let mut cur = normalize_path_cow(input_path)?.into_owned();
        for _ in 0..=MAX_SYMLINK_DEPTH {
            match self.probe_overlay_single_pass(&cur, follow_last)? {
                OverlayProbeResult::Upper(node) => {
                    return Ok((cur, ResolvedOverlayEntry::Upper(node)));
                }
                OverlayProbeResult::Lower { host_path, meta } => {
                    return Ok((cur, ResolvedOverlayEntry::Lower { host_path, meta }));
                }
                OverlayProbeResult::Missing => {
                    return Ok((cur, ResolvedOverlayEntry::Missing));
                }
                OverlayProbeResult::NotDir { at_path } => {
                    return Err(
                        VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(&at_path),
                    );
                }
                OverlayProbeResult::Symlink {
                    link_path,
                    target,
                    remaining,
                    mount_local,
                } => {
                    cur = if mount_local {
                        if remaining.is_empty() {
                            target
                        } else {
                            join_path(&[&target, &remaining])?
                        }
                    } else {
                        resolve_symlink_with_remaining(&link_path, &target, &remaining)?
                    };
                }
            }
        }
        Err(
            VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                .with_path(input_path),
        )
    }

    fn resolve_overlay_entry_fast(
        &mut self,
        input_path: &str,
        follow_last: bool,
    ) -> VfsResult<(String, ResolvedOverlayEntry)> {
        self.last_clean_stat = None;
        if let Some((cached_path, cached_follow, cached_entry)) = self.last_probe.take()
            && cached_follow == follow_last
            && cached_path == input_path
        {
            return Ok((cached_path, cached_entry));
        }
        self.resolve_overlay_entry(input_path, follow_last)
    }

    fn resolve_overlay_path(
        &mut self,
        input_path: &str,
        follow_last: bool,
        _depth: usize,
    ) -> VfsResult<String> {
        let (resolved, _) = self.resolve_overlay_entry_fast(input_path, follow_last)?;
        Ok(resolved)
    }

    /// Ensure every ancestor directory of `norm_path` exists in the SQLite upper layer in $O(D)$,
    /// returning the upper inode of `parent(norm_path)`.
    fn ensure_parent_dirs_in_upper(&mut self, norm_path: &str) -> VfsResult<i64> {
        let parent = split_normalized_parent(norm_path).0;
        if parent == "/" {
            return Ok(ROOT_INO);
        }
        let (_, has_whiteouts) = self.upper.staged_state_synced()?;
        let mut cur_upper_ino = ROOT_INO;
        let mut lower_hidden = false;
        let mut host_cur = self.lower_dir_real.clone();
        let mut acc = String::with_capacity(parent.len());

        for part in iter_segments(parent) {
            acc.push('/');
            acc.push_str(part);
            host_cur.push(part);

            if let Some(u_node) = self.upper.lookup_child_node_synced(cur_upper_ino, part)? {
                if u_node.file_type != FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(&acc),
                    );
                }
                cur_upper_ino = u_node.ino;
                if !lower_hidden
                    && has_whiteouts
                    && matches!(
                        self.upper.get_whiteout_kind_synced(&acc)?,
                        Some(WhiteoutKind::Whiteout | WhiteoutKind::Opaque)
                    )
                {
                    lower_hidden = true;
                }
                continue;
            }

            if !lower_hidden
                && has_whiteouts
                && self.upper.get_whiteout_kind_synced(&acc)? == Some(WhiteoutKind::Whiteout)
            {
                lower_hidden = true;
            }
            if lower_hidden {
                return Err(
                    VfsError::new(VfsErrorCode::Enoent, "parent directory does not exist")
                        .with_path(&acc),
                );
            }

            let meta = match fs::symlink_metadata(&host_cur) {
                Ok(m) => {
                    if !is_supported_host_meta(&m) {
                        return Err(VfsError::new(
                            VfsErrorCode::Eacces,
                            "unsupported host special file (FIFO/socket/device)",
                        )
                        .with_path(&acc));
                    }
                    if m.file_type().is_symlink() {
                        self.assert_lower_target_inside_root(&host_cur, &acc)?;
                        fs::metadata(&host_cur).map_err(|_| {
                            VfsError::new(VfsErrorCode::Enoent, "parent directory does not exist")
                                .with_path(&acc)
                        })?
                    } else {
                        m
                    }
                }
                Err(_) => {
                    return Err(VfsError::new(
                        VfsErrorCode::Enoent,
                        "parent directory does not exist",
                    )
                    .with_path(&acc));
                }
            };
            if !meta.is_dir() {
                return Err(
                    VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(&acc),
                );
            }
            cur_upper_ino = self
                .upper
                .mkdir_under_ino(cur_upper_ino, part, &acc, host_mode(&meta))?;
            if has_whiteouts
                && self.upper.get_whiteout_kind_synced(&acc)? == Some(WhiteoutKind::Opaque)
            {
                lower_hidden = true;
            }
        }
        Ok(cur_upper_ino)
    }

    fn copy_up(&mut self, norm_path: &str) -> VfsResult<()> {
        if norm_path == "/" || self.exists_in_upper(norm_path) {
            return Ok(());
        }
        let lower_lst = self.lstat_lower(norm_path)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory").with_path(norm_path)
        })?;
        let parent_ino = self.ensure_parent_dirs_in_upper(norm_path)?;
        let (_, name) = split_normalized_parent(norm_path);
        let host_path = self.to_lower_path(norm_path)?;
        match host_meta_to_file_type(&lower_lst) {
            FileType::Dir => {
                self.upper
                    .mkdir_under_ino(parent_ino, name, norm_path, host_mode(&lower_lst))?;
            }
            FileType::Symlink => {
                let target = fs::read_link(&host_path)?;
                self.upper
                    .symlink_under_ino(parent_ino, name, norm_path, &target.to_string_lossy())?;
            }
            FileType::File => {
                self.assert_lower_target_inside_root(&host_path, norm_path)?;
                let file = fs::File::open(&host_path)?;
                self.upper.write_file_from_reader_under_ino(
                    parent_ino,
                    name,
                    norm_path,
                    host_mode(&lower_lst),
                    file,
                )?;
            }
        }
        Ok(())
    }

    /// Copy-up a lower file while reading at most `length` bytes (0 bytes when `length == 0`),
    /// avoiding O(S) full-file reads and dead SQLite blobs when truncating large lower files.
    fn copy_up_truncated(&mut self, norm_path: &str, length: u64) -> VfsResult<()> {
        if norm_path == "/" || self.exists_in_upper(norm_path) {
            return Ok(());
        }
        let lower_lst = self.lstat_lower(norm_path)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory").with_path(norm_path)
        })?;
        match host_meta_to_file_type(&lower_lst) {
            FileType::File => {
                let parent_ino = self.ensure_parent_dirs_in_upper(norm_path)?;
                let (_, name) = split_normalized_parent(norm_path);
                let host_path = self.to_lower_path(norm_path)?;
                self.assert_lower_target_inside_root(&host_path, norm_path)?;
                let mode = host_mode(&lower_lst);
                let prefix_len = length.min(lower_lst.len());
                if prefix_len == 0 {
                    self.upper
                        .write_file_under_ino(parent_ino, name, norm_path, &[], mode)?;
                } else {
                    let file = fs::File::open(&host_path)?;
                    self.upper.write_file_from_reader_under_ino(
                        parent_ino,
                        name,
                        norm_path,
                        mode,
                        file.take(prefix_len),
                    )?;
                }
                Ok(())
            }
            _ => self.copy_up(norm_path),
        }
    }

    /// O(1) early-exit emptiness check for `rmdir` and `rename` without materializing `readdir`.
    fn is_dir_empty(&mut self, norm: &str) -> VfsResult<bool> {
        if let Ok(u_node) = self.upper.lstat(norm)
            && u_node.file_type == FileType::Dir
            && self.upper.has_children_inode(u_node.ino)?
        {
            return Ok(false);
        }
        let has_whiteouts = self.upper.has_whiteouts()?;
        let is_opaque = has_whiteouts
            && self.upper.get_whiteout_kind(norm)? == Some(WhiteoutKind::Opaque);
        if is_opaque || self.is_hidden_in_lower(norm)? {
            return Ok(true);
        }
        let host_dir = self.to_lower_path(norm)?;
        self.assert_lower_target_inside_root(&host_dir, norm)?;
        if !host_dir.is_dir() {
            return Ok(true);
        }
        let read_dir = fs::read_dir(&host_dir)?;
        let mut empty = true;
        self.upper
            .with_child_whiteout_names(norm, |child_whiteouts| -> VfsResult<()> {
                for entry in read_dir {
                    let entry = entry?;
                    let file_name = entry.file_name();
                    let name = file_name.to_string_lossy();
                    if child_whiteouts.is_some_and(|set| set.contains(name.as_ref())) {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_file() || ft.is_dir() || ft.is_symlink() {
                        empty = false;
                        break;
                    }
                }
                Ok(())
            })??;
        Ok(empty)
    }

    fn mkdir_single(&mut self, norm_path: &str, mode: Option<u32>) -> VfsResult<()> {
        let parent_ino = self.ensure_parent_dirs_in_upper(norm_path)?;
        let (_, name) = split_normalized_parent(norm_path);
        let had_whiteout =
            self.upper.get_whiteout_kind(norm_path)? == Some(WhiteoutKind::Whiteout);
        let lower_exists = self.lower_exists_raw(norm_path)?;

        self.upper
            .mkdir_under_ino(parent_ino, name, norm_path, mode.unwrap_or(0o755))?;
        if had_whiteout && lower_exists {
            self.upper.set_whiteout(norm_path, WhiteoutKind::Opaque)?;
        } else if had_whiteout {
            self.upper.clear_whiteout(norm_path)?;
        }
        Ok(())
    }

    /// O(N + D) copy-up of an entire directory subtree into the SQLite upper layer,
    /// passing `(vfs_dir, upper_dir_ino, host_dir_opt)` down the BFS queue to avoid
    /// per-file ancestor re-creation and per-dir path re-resolution.
    fn copy_tree_to_upper(&mut self, root_dir_path: &str) -> VfsResult<()> {
        if !self.exists_in_upper(root_dir_path) {
            self.copy_up(root_dir_path)?;
        }
        let root_uino = self.upper.lstat(root_dir_path)?.ino;
        let root_host = if self.is_hidden_in_lower(root_dir_path)? {
            None
        } else {
            let hp = self.to_lower_path(root_dir_path)?;
            if hp.is_dir() {
                self.assert_lower_target_inside_root(&hp, root_dir_path)?;
                Some(hp)
            } else {
                None
            }
        };

        let mut queue: VecDeque<(String, i64, Option<PathBuf>)> = VecDeque::new();
        queue.push_back((root_dir_path.to_string(), root_uino, root_host));

        while let Some((dir_path, dir_uino, host_dir_opt)) = queue.pop_front() {
            let upper_entries = self.upper.readdir_inode(dir_uino)?;
            let mut upper_children: HashMap<String, (i64, FileType)> =
                HashMap::with_capacity(upper_entries.len());
            for e in upper_entries {
                upper_children.insert(e.name, (e.ino, e.file_type));
            }

            let is_opaque =
                self.upper.get_whiteout_kind(&dir_path)? == Some(WhiteoutKind::Opaque);

            // Push existing upper subdirectories onto the queue.
            for (name, &(child_uino, ft)) in &upper_children {
                if ft == FileType::Dir {
                    let child_vfs = join_normalized_child(&dir_path, name);
                    let child_host = if !is_opaque
                        && self.upper.get_whiteout_kind(&child_vfs)? != Some(WhiteoutKind::Whiteout)
                    {
                        host_dir_opt
                            .as_ref()
                            .map(|hd| hd.join(name))
                            .filter(|hp| hp.is_dir())
                    } else {
                        None
                    };
                    queue.push_back((child_vfs, child_uino, child_host));
                }
            }

            // Copy up any lower-only entries directly under `dir_uino`.
            if !is_opaque
                && let Some(host_dir) = host_dir_opt
            {
                let child_whiteouts = self.upper.list_child_whiteout_names(&dir_path)?;
                for entry in fs::read_dir(&host_dir)? {
                    let entry = entry?;
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if upper_children.contains_key(&name)
                        || (!child_whiteouts.is_empty() && child_whiteouts.contains(&name))
                    {
                        continue;
                    }
                    let host_child = entry.path();
                    let lst = match fs::symlink_metadata(&host_child) {
                        Ok(m) if is_supported_host_meta(&m) => m,
                        _ => continue,
                    };
                    let child_vfs = join_normalized_child(&dir_path, &name);
                    match host_meta_to_file_type(&lst) {
                        FileType::Dir => {
                            let child_uino = self.upper.mkdir_under_ino(
                                dir_uino,
                                &name,
                                &child_vfs,
                                host_mode(&lst),
                            )?;
                            queue.push_back((child_vfs, child_uino, Some(host_child)));
                        }
                        FileType::Symlink => {
                            let target = fs::read_link(&host_child)?;
                            self.upper.symlink_under_ino(
                                dir_uino,
                                &name,
                                &child_vfs,
                                &target.to_string_lossy(),
                            )?;
                        }
                        FileType::File => {
                            // `host_dir` is already inside `lower_dir_real` and `lst` from
                            // `symlink_metadata` proved `host_child` is a regular file (not a symlink).
                            let file = fs::File::open(&host_child)?;
                            self.upper.write_file_from_reader_under_ino(
                                dir_uino,
                                &name,
                                &child_vfs,
                                host_mode(&lst),
                                file,
                            )?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Walk ONLY the SQLite upper layer in 3 bulk queries (zero host I/O, zero per-file path
    /// resolution, and reuses CAS SHA-256 directly for single-chunk files).
    fn walk_upper_tree(&mut self) -> VfsResult<BTreeMap<String, TreeSummaryEntry>> {
        let raw = self.upper.walk_tree_with_full_hashes()?;
        Ok(raw
            .into_iter()
            .map(|(path, (file_type, size, hash))| {
                (
                    path,
                    TreeSummaryEntry {
                        file_type,
                        size,
                        hash,
                    },
                )
            })
            .collect())
    }

    /// Collect paths and file types present in the SQLite upper layer in 1 SQL query.
    fn list_upper_entries(&mut self) -> VfsResult<Vec<(String, FileType)>> {
        self.upper.list_all_tree_entries()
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
                let mut file = fs::File::open(host_path)?;
                let mut hasher = Sha256::new();
                let mut buf = [0u8; 64 * 1024];
                let mut total = 0u64;
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    total += n as u64;
                }
                let digest = hasher.finalize();
                let mut hex = String::with_capacity(digest.len() * 2);
                for b in digest {
                    use std::fmt::Write as _;
                    let _ = write!(hex, "{b:02x}");
                }
                Ok(Some(TreeSummaryEntry {
                    file_type: FileType::File,
                    size: total,
                    hash: Some(hex),
                }))
            }
        }
    }

    /// Collect deleted lower entries ONLY under a path explicitly marked whiteout/opaque in upper.
    /// Deduplicates overlapping whiteout subtrees via `visited_dirs`.
    fn collect_deleted_lower_subtree(
        &self,
        vfs_root: &str,
        include_root: bool,
        upper_map: &BTreeMap<String, TreeSummaryEntry>,
        diffs: &mut BTreeMap<String, DiffEntry>,
        visited_dirs: &mut HashSet<String>,
    ) -> VfsResult<()> {
        let host_root = self.to_lower_path(vfs_root)?;
        let root_lst = match fs::symlink_metadata(&host_root) {
            Ok(m) if is_supported_host_meta(&m) => m,
            _ => return Ok(()),
        };

        let mut queue: VecDeque<(PathBuf, String)> = VecDeque::new();
        let root_type = host_meta_to_file_type(&root_lst);

        if include_root
            && !upper_map.contains_key(vfs_root)
            && !diffs.contains_key(vfs_root)
            && let Some(old_entry) = self.summarize_lower_entry(&host_root)?
        {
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
        if root_type == FileType::Dir && visited_dirs.insert(vfs_root.to_string()) {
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
                let vfs_child = join_normalized_child(&vfs_dir, &name);
                let lst = match fs::symlink_metadata(&host_child) {
                    Ok(m) if is_supported_host_meta(&m) => m,
                    _ => continue,
                };
                let ft = host_meta_to_file_type(&lst);
                if !upper_map.contains_key(&vfs_child)
                    && !diffs.contains_key(&vfs_child)
                    && let Some(old_entry) = self.summarize_lower_entry(&host_child)?
                {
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
                if ft == FileType::Dir && visited_dirs.insert(vfs_child.clone()) {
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
        let mut visited_dirs = HashSet::new();
        for w in whiteouts {
            match w.kind {
                WhiteoutKind::Whiteout => {
                    self.collect_deleted_lower_subtree(
                        &w.path,
                        true,
                        &upper_map,
                        &mut diffs,
                        &mut visited_dirs,
                    )?;
                }
                WhiteoutKind::Opaque => {
                    self.collect_deleted_lower_subtree(
                        &w.path,
                        false,
                        &upper_map,
                        &mut diffs,
                        &mut visited_dirs,
                    )?;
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
            // Key by lowercased basename so checking lower `read_dir` entries requires O(E_lower)
            // time with zero full-path allocations or sorting unless a collision is actually found.
            let mut by_lower_name: HashMap<String, String> =
                HashMap::with_capacity(upper_children.len());

            for child in &upper_children {
                let (_, name) = split_normalized_parent(child);
                let key = name.to_lowercase();
                if let Some(prev) = by_lower_name.get(&key) {
                    if prev != child {
                        let pair = (prev.clone(), child.clone());
                        if seen_conflicts.insert(pair.clone()) {
                            conflicts.push(pair);
                        }
                    }
                } else {
                    by_lower_name.insert(key, child.clone());
                }
            }

            let parent_is_opaque =
                self.upper.get_whiteout_kind(&parent)? == Some(WhiteoutKind::Opaque);
            if !parent_is_opaque && !self.is_hidden_in_lower(&parent)? {
                let host_parent = self.to_lower_path(&parent)?;
                if let Ok(entries) = fs::read_dir(&host_parent) {
                    self.upper
                        .with_child_whiteout_names(&parent, |child_whiteouts| {
                            for entry in entries.flatten() {
                                let name = entry.file_name().to_string_lossy().into_owned();
                                if child_whiteouts.is_some_and(|set| set.contains(&name)) {
                                    continue;
                                }
                                let key = name.to_lowercase();
                                if let Some(prev) = by_lower_name.get(&key) {
                                    let child = join_normalized_child(&parent, &name);
                                    if prev != &child {
                                        let pair = if prev < &child {
                                            (prev.clone(), child)
                                        } else {
                                            (child, prev.clone())
                                        };
                                        if seen_conflicts.insert(pair.clone()) {
                                            conflicts.push(pair);
                                        }
                                    }
                                }
                            }
                        })?;
                }
            }
        }

        conflicts.sort();
        Ok(conflicts)
    }

    fn prune_opaque_host_dir(
        &self,
        host_dir: &Path,
        vfs_dir: &str,
        upper_types: &HashMap<String, FileType>,
        deleted: &mut usize,
    ) -> VfsResult<()> {
        self.assert_lower_target_inside_root(host_dir, vfs_dir)?;
        for entry in fs::read_dir(host_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_vfs = join_normalized_child(vfs_dir, &name);
            let child_host = entry.path();
            let child_meta = fs::symlink_metadata(&child_host)?;
            if let Some(&upper_ft) = upper_types.get(&child_vfs) {
                if child_meta.is_dir() && upper_ft == FileType::Dir {
                    self.prune_opaque_host_dir(&child_host, &child_vfs, upper_types, deleted)?;
                }
                continue;
            }
            if child_meta.is_dir() {
                fs::remove_dir_all(&child_host)?;
            } else {
                fs::remove_file(&child_host)?;
            }
            *deleted += 1;
        }
        Ok(())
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

        let upper_entries = self.upper.list_all_tree_commit_entries()?;
        let upper_types: HashMap<String, FileType> = upper_entries
            .iter()
            .map(|e| (e.path.clone(), e.file_type))
            .collect();
        let mut whiteouts = self.upper.list_whiteouts()?;
        let mut added = 0usize;
        let mut modified = 0usize;
        let mut deleted = 0usize;
        let mut verified_parents: HashSet<PathBuf> = HashSet::new();
        verified_parents.insert(self.lower_dir_real.clone());

        // 1. Apply whiteout and opaque tombstones (deepest first, no file reading/hashing)
        whiteouts.sort_by_cached_key(|w| {
            (
                std::cmp::Reverse(w.path.bytes().filter(|&b| b == b'/').count()),
                w.path.clone(),
            )
        });
        for w in &whiteouts {
            let host_path = self.to_lower_path(&w.path)?;
            if let Some(parent) = host_path.parent()
                && !verified_parents.contains(parent)
            {
                self.assert_lower_ancestors_inside_root(&host_path, &w.path)?;
            }
            match w.kind {
                WhiteoutKind::Whiteout => {
                    if upper_types.contains_key(&w.path) {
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
                        self.prune_opaque_host_dir(&host_path, &w.path, &upper_types, &mut deleted)?;
                    }
                }
            }
        }

        // 2. Apply upper additions and modifications (already BFS shallowest-first from SQLite,
        //    zero sorting, zero per-file path re-resolution, and O(chunk_size) streaming writes).
        for entry in &upper_entries {
            let vfs_path = entry.path.as_str();
            let host_path = self.to_lower_path(vfs_path)?;
            if let Some(parent) = host_path.parent()
                && !verified_parents.contains(parent)
            {
                self.assert_lower_ancestors_inside_root(&host_path, vfs_path)?;
                verified_parents.insert(parent.to_path_buf());
            }
            let existing_meta = fs::symlink_metadata(&host_path).ok();
            match entry.file_type {
                FileType::Dir => match existing_meta {
                    Some(meta) if meta.is_dir() => {
                        verified_parents.insert(host_path);
                    }
                    Some(_) => {
                        fs::remove_file(&host_path)?;
                        fs::create_dir_all(&host_path)?;
                        verified_parents.insert(host_path);
                        modified += 1;
                    }
                    None => {
                        fs::create_dir_all(&host_path)?;
                        verified_parents.insert(host_path);
                        added += 1;
                    }
                },
                FileType::Symlink => {
                    let target = entry.target.as_deref().unwrap_or("");
                    self.validate_commit_symlink_target(vfs_path, target)?;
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
                    unix_symlink(target, &host_path)?;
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
                    let file = fs::File::create(&host_path)?;
                    let mut writer = BufWriter::with_capacity(64 * 1024, file);
                    self.upper
                        .stream_inode_to_writer(entry.ino, entry.size, &mut writer)?;
                    writer.flush()?;
                    #[cfg(unix)]
                    {
                        let safe_mode = entry.mode & 0o0777;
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

    pub fn discard_overlay(&mut self) -> VfsResult<()> {
        self.last_probe = None;
        self.last_clean_stat = None;
        self.dir_cache.clear();
        if !self.has_staged_changes()? {
            return Ok(());
        }
        // Release any open upper-layer handles before clearing upper nodes.
        for idx in 0..self.open_inodes.len() {
            if matches!(self.open_inodes[idx], Some(OpenOverlayInode::Upper { .. }))
                && let Some(OpenOverlayInode::Upper { upper_ino, .. }) =
                    self.open_inodes[idx].take()
            {
                self.free_inode_slots.push(idx);
                self.upper.close_inode(upper_ino);
            }
        }
        self.upper.clear_all_data()
    }

    fn promote_open_inode_to_upper(&mut self, ino: i64) -> VfsResult<i64> {
        let path = match self.get_open_inode(ino) {
            Some(OpenOverlayInode::Upper { upper_ino, .. }) => return Ok(*upper_ino),
            Some(OpenOverlayInode::Lower { path, .. }) => path.clone(),
            None => {
                return Err(
                    VfsError::new(VfsErrorCode::Enoent, format!("invalid overlay inode: {ino}"))
                        .with_syscall("openInode"),
                );
            }
        };
        self.materialize_lazy_lower_for_prefix(&path);
        if !self.exists_in_upper(&path) {
            self.copy_up(&path)?;
        }
        let upper_ino = self.upper.open_inode(&path, true)?;
        if let Some(slot) = ino
            .checked_sub(1)
            .and_then(|v| usize::try_from(v).ok())
            .and_then(|i| self.open_inodes.get_mut(i))
        {
            if matches!(
                slot,
                Some(OpenOverlayInode::Lower {
                    lazy_host_path: Some(_),
                    ..
                })
            ) {
                self.lazy_lower_files = self.lazy_lower_files.saturating_sub(1);
            }
            *slot = Some(OpenOverlayInode::Upper { path, upper_ino });
        }
        Ok(upper_ino)
    }
}

impl Vfs for OverlayVfs {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        #[cfg(unix)]
        if self.last_probe.is_none() {
            let norm = normalize_path_cow(path)?;
            if let Some(attempt) = self.try_open_clean_lower_fast(&norm, path)? {
                match attempt {
                    HostOpenAttempt::Opened(mut file, meta) => {
                        if meta.is_dir() {
                            return Err(VfsError::new(
                                VfsErrorCode::Eisdir,
                                "illegal operation on a directory",
                            )
                            .with_path(path)
                            .with_syscall("readFile"));
                        }
                        return read_opened_host_file(&mut file, &meta);
                    }
                    HostOpenAttempt::NotFound => {
                        return Err(VfsError::new(
                            VfsErrorCode::Enoent,
                            "no such file or directory",
                        )
                        .with_path(path)
                        .with_syscall("readFile"));
                    }
                    HostOpenAttempt::Fallback => {}
                }
            }
        }
        let (_, entry) = self.resolve_overlay_entry_fast(path, true)?;
        match entry {
            ResolvedOverlayEntry::Upper(node) => {
                if node.file_type == FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("readFile"),
                    );
                }
                if node.size == 0 {
                    return Ok(Vec::new());
                }
                self.upper.read_node_at(&node, 0, node.size as usize)
            }
            ResolvedOverlayEntry::Lower { host_path, meta } => {
                if meta.is_dir() {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("readFile"),
                    );
                }
                read_host_file_safe(&host_path, path)
            }
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("readFile")),
        }
    }

    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        let (norm, entry) = self.resolve_overlay_entry_fast(path, true)?;
        self.check_target_path(&norm, "writeFile")?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "cannot write to root directory")
                    .with_path(path)
                    .with_syscall("writeFile"),
            );
        }
        self.materialize_lazy_lower_for_prefix(&norm);
        match entry {
            ResolvedOverlayEntry::Upper(node) => {
                if node.file_type == FileType::Dir {
                    return Err(VfsError::new(
                        VfsErrorCode::Eisdir,
                        "illegal operation on a directory",
                    )
                    .with_path(path)
                    .with_syscall("writeFile"));
                }
                run_transaction(self, |this| {
                    this.clear_exact_whiteout(&norm)?;
                    this.upper
                        .overwrite_file_node(&node, &norm, data, opts.mode)
                })
            }
            ResolvedOverlayEntry::Lower { meta, .. } => {
                if meta.is_dir() {
                    return Err(VfsError::new(
                        VfsErrorCode::Eisdir,
                        "illegal operation on a directory",
                    )
                    .with_path(path)
                    .with_syscall("writeFile"));
                }
                let mode = opts.mode.unwrap_or_else(|| host_mode(&meta));
                let (_, name) = split_normalized_parent(&norm);
                run_transaction(self, |this| {
                    let parent_ino = this.ensure_parent_dirs_in_upper(&norm)?;
                    this.clear_exact_whiteout(&norm)?;
                    this.upper
                        .write_file_under_ino(parent_ino, name, &norm, data, mode)?;
                    Ok(())
                })
            }
            ResolvedOverlayEntry::Missing => {
                let mode = opts.mode.unwrap_or(0o644);
                let (parent, name) = split_normalized_parent(&norm);
                run_transaction(self, |this| {
                    if opts.recursive && parent != "/" {
                        this.mkdir(
                            parent,
                            MkdirOptions {
                                recursive: true,
                                mode: None,
                            },
                        )?;
                    }
                    let parent_ino = this.ensure_parent_dirs_in_upper(&norm)?;
                    this.clear_exact_whiteout(&norm)?;
                    this.upper
                        .write_file_under_ino(parent_ino, name, &norm, data, mode)?;
                    Ok(())
                })
            }
        }
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        let norm = self.resolve_overlay_path(path, true, 0)?;
        self.check_target_path(&norm, "appendFile")?;
        self.materialize_lazy_lower_for_prefix(&norm);
        run_transaction(self, |this| {
            if !this.exists_in_upper(&norm) && this.has_lower_entry(&norm)? {
                this.copy_up(&norm)?;
            } else if !this.exists_in_upper(&norm) {
                this.ensure_parent_dirs_in_upper(&norm)?;
                this.clear_exact_whiteout(&norm)?;
            }
            this.upper.append_file(&norm, data)
        })
    }

    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        let norm = self.resolve_overlay_path(path, true, 0)?;
        self.materialize_lazy_lower_for_prefix(&norm);
        run_transaction(self, |this| {
            if !this.exists_in_upper(&norm) {
                this.copy_up_truncated(&norm, length)?;
            }
            this.upper.truncate(&norm, length)
        })
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let (_, entry) = self.resolve_overlay_entry_fast(path, true)?;
        match entry {
            ResolvedOverlayEntry::Upper(node) => {
                if node.file_type == FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("readAt"),
                    );
                }
                self.upper.read_node_at(&node, offset, length)
            }
            ResolvedOverlayEntry::Lower { host_path, meta } => {
                if meta.is_dir() {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("readAt"),
                    );
                }
                let file_len = meta.len();
                if length == 0 || offset >= file_len {
                    return Ok(Vec::new());
                }
                let cap = length.min(usize::try_from(file_len - offset).unwrap_or(usize::MAX));
                let mut buf = vec![0u8; cap];
                let (mut file, _) = open_host_file_safe(&host_path, path)?;
                let n = read_os_file_at_into(&mut file, offset, &mut buf)?;
                buf.truncate(n);
                Ok(buf)
            }
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("readAt")),
        }
    }

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let (_, entry) = self.resolve_overlay_entry_fast(path, true)?;
        match entry {
            ResolvedOverlayEntry::Upper(node) => {
                if node.file_type == FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("readAt"),
                    );
                }
                self.upper.read_node_at_into(&node, offset, dst)
            }
            ResolvedOverlayEntry::Lower { host_path, meta } => {
                if meta.is_dir() {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("readAt"),
                    );
                }
                let file_len = meta.len();
                if dst.is_empty() || offset >= file_len {
                    return Ok(0);
                }
                let max_len = dst
                    .len()
                    .min(usize::try_from(file_len - offset).unwrap_or(usize::MAX));
                let (mut file, _) = open_host_file_safe(&host_path, path)?;
                read_os_file_at_into(&mut file, offset, &mut dst[..max_len])
            }
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("readAt")),
        }
    }

    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let norm = self.resolve_overlay_path(path, true, 0)?;
        if data.is_empty() && !self.exists_in_upper(&norm) {
            self.check_target_path(&norm, "writeAt")?;
            let _ = self.stat_lower_file(&norm, path, "writeAt")?;
            return Ok(0);
        }
        self.materialize_lazy_lower_for_prefix(&norm);
        run_transaction(self, |this| {
            if !this.exists_in_upper(&norm) {
                this.copy_up(&norm)?;
            }
            this.upper.write_at(&norm, offset, data)
        })
    }

    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        let norm = self.resolve_overlay_path(path, false, 0)?;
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
        run_transaction(self, |this| {
            if opts.recursive {
                let mut cur_upper_ino: Option<i64> = Some(ROOT_INO);
                let mut lower_hidden = false;
                let mut lower_alive = true;
                let mut host_cur = this.lower_dir_real.clone();
                let mut acc = String::with_capacity(norm.len());
                let dir_mode = opts.mode.unwrap_or(0o755);

                for part in iter_segments(&norm) {
                    acc.push('/');
                    acc.push_str(part);
                    host_cur.push(part);

                    if let Some(u_ino) = cur_upper_ino {
                        if let Some(u_node) = this.upper.lookup_child_node(u_ino, part)? {
                            if u_node.file_type != FileType::Dir {
                                return Err(VfsError::new(
                                    VfsErrorCode::Eexist,
                                    "non-directory exists at path",
                                )
                                .with_path(&acc)
                                .with_syscall("mkdir"));
                            }
                            cur_upper_ino = Some(u_node.ino);
                            if !lower_hidden
                                && matches!(
                                    this.upper.get_whiteout_kind(&acc)?,
                                    Some(WhiteoutKind::Whiteout | WhiteoutKind::Opaque)
                                )
                            {
                                lower_hidden = true;
                            }
                            continue;
                        }
                        cur_upper_ino = None;
                    }

                    let had_whiteout =
                        this.upper.get_whiteout_kind(&acc)? == Some(WhiteoutKind::Whiteout);
                    if had_whiteout {
                        lower_hidden = true;
                    }

                    if !lower_hidden && lower_alive {
                        match fs::symlink_metadata(&host_cur) {
                            Ok(meta) => {
                                if !is_supported_host_meta(&meta) {
                                    return Err(VfsError::new(
                                        VfsErrorCode::Eacces,
                                        "unsupported host special file (FIFO/socket/device)",
                                    )
                                    .with_path(&acc));
                                }
                                let eff_meta = if meta.file_type().is_symlink() {
                                    this.assert_lower_target_inside_root(&host_cur, &acc)?;
                                    fs::metadata(&host_cur).ok()
                                } else {
                                    Some(meta)
                                };
                                if let Some(m) = eff_meta {
                                    if !m.is_dir() {
                                        return Err(VfsError::new(
                                            VfsErrorCode::Eexist,
                                            "non-directory exists at path",
                                        )
                                        .with_path(&acc)
                                        .with_syscall("mkdir"));
                                    }
                                    if this.upper.get_whiteout_kind(&acc)?
                                        == Some(WhiteoutKind::Opaque)
                                    {
                                        lower_hidden = true;
                                    }
                                    continue;
                                }
                            }
                            Err(_) => {
                                lower_alive = false;
                            }
                        }
                    }

                    // Missing in both upper and lower: ensure parent in upper ONCE, then create directly.
                    let parent_ino = match cur_upper_ino {
                        Some(p) => p,
                        None => this.ensure_parent_dirs_in_upper(&acc)?,
                    };
                    let new_ino = this.upper.mkdir_under_ino(parent_ino, part, &acc, dir_mode)?;
                    if had_whiteout && fs::symlink_metadata(&host_cur).is_ok() {
                        this.upper.set_whiteout(&acc, WhiteoutKind::Opaque)?;
                    } else if had_whiteout {
                        this.upper.clear_whiteout(&acc)?;
                    }
                    cur_upper_ino = Some(new_ino);
                    lower_hidden = true;
                }
                return Ok(());
            }
            if this.exists(&norm) {
                return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                    .with_path(path)
                    .with_syscall("mkdir"));
            }
            this.mkdir_single(&norm, opts.mode)
        })
    }

    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        let (norm, entry) = self.resolve_overlay_entry_fast(path, true)?;
        let (upper_ino_opt, lower_host_opt) = match entry {
            ResolvedOverlayEntry::Upper(node) => {
                if node.file_type != FileType::Dir {
                    return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                        .with_path(path)
                        .with_syscall("readdir"));
                }
                (Some(node.ino), None)
            }
            ResolvedOverlayEntry::Lower { host_path, meta } => {
                if !meta.is_dir() {
                    return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                        .with_path(path)
                        .with_syscall("readdir"));
                }
                (None, Some(host_path))
            }
            ResolvedOverlayEntry::Missing => {
                return Err(
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                        .with_path(path)
                        .with_syscall("readdir"),
                );
            }
        };

        let mut lower_entries: Vec<VfsDirent> = Vec::new();
        let has_whiteouts = self.upper.has_whiteouts()?;
        let is_opaque = has_whiteouts
            && self.upper.get_whiteout_kind(&norm)? == Some(WhiteoutKind::Opaque);
        if !is_opaque && !self.is_hidden_in_lower(&norm)? {
            let came_from_lower = lower_host_opt.is_some();
            let host_dir = match lower_host_opt {
                Some(hp) => hp,
                None => {
                    let hp = self.to_lower_path(&norm)?;
                    self.assert_lower_target_inside_root(&hp, &norm)?;
                    hp
                }
            };
            if host_dir.is_dir() {
                #[cfg(unix)]
                if self.dir_cache.is_active()
                    && self.dir_cache.get(&norm).is_none()
                    && ((came_from_lower
                        && !self.upper.has_non_root_nodes_synced().unwrap_or(true))
                        || verify_plain_host_parent_dir(&self.lower_dir_real, &norm).is_some())
                    && let Ok(dir_fd) = open_host_dir_fd_safe(&host_dir)
                {
                    self.dir_cache.insert(norm.clone(), dir_fd);
                }
                let read_dir = fs::read_dir(&host_dir)?;
                self.upper
                    .with_child_whiteout_names(&norm, |child_whiteouts| -> VfsResult<()> {
                        for entry in read_dir {
                            let entry = entry?;
                            let name = match entry.file_name().into_string() {
                                Ok(s) => s,
                                Err(os) => os.to_string_lossy().into_owned(),
                            };
                            if child_whiteouts.is_some_and(|set| set.contains(&name)) {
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
                            lower_entries.push(VfsDirent {
                                name,
                                file_type: vfs_ft,
                                ino,
                            });
                        }
                        Ok(())
                    })??;
            }
        }

        if lower_entries.is_empty() {
            return match upper_ino_opt {
                Some(u_ino) => self.upper.readdir_inode(u_ino),
                None => Ok(Vec::new()),
            };
        }

        lower_entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let Some(u_ino) = upper_ino_opt else {
            return Ok(lower_entries);
        };
        let upper_entries = self.upper.readdir_inode(u_ino)?;
        if upper_entries.is_empty() {
            return Ok(lower_entries);
        }

        // O(E_lower + E_upper) sorted merge where upper entries override lower entries.
        let mut merged = Vec::with_capacity(lower_entries.len() + upper_entries.len());
        let mut l_it = lower_entries.into_iter().peekable();
        let mut u_it = upper_entries.into_iter().peekable();
        while let (Some(l), Some(u)) = (l_it.peek(), u_it.peek()) {
            match l.name.cmp(&u.name) {
                std::cmp::Ordering::Less => {
                    if let Some(item) = l_it.next() {
                        merged.push(item);
                    }
                }
                std::cmp::Ordering::Greater => {
                    if let Some(item) = u_it.next() {
                        merged.push(item);
                    }
                }
                std::cmp::Ordering::Equal => {
                    l_it.next();
                    if let Some(item) = u_it.next() {
                        merged.push(item);
                    }
                }
            }
        }
        merged.extend(l_it);
        merged.extend(u_it);
        Ok(merged)
    }

    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        let norm = self.resolve_overlay_path(path, false, 0)?;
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
        if !self.is_dir_empty(&norm)? {
            return Err(
                VfsError::new(VfsErrorCode::Enotempty, "directory not empty")
                    .with_path(path)
                    .with_syscall("rmdir"),
            );
        }
        self.materialize_lazy_lower_for_prefix(&norm);
        run_transaction(self, |this| {
            if this.exists_in_upper(&norm) {
                this.upper.rm(
                    &norm,
                    RmOptions {
                        recursive: true,
                        force: false,
                    },
                )?;
            }
            if this.lower_exists_raw(&norm)? {
                this.upper.set_whiteout(&norm, WhiteoutKind::Whiteout)?;
            }
            Ok(())
        })
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        if let Some((cp, cf, st)) = self.last_clean_stat.take()
            && cf
            && cp == path
        {
            return Ok(st);
        }
        #[cfg(unix)]
        if self.last_probe.is_none() && self.dir_cache.is_active() {
            let norm = normalize_path_cow(path)?;
            if norm != "/" {
                let (parent_vfs, leaf_name) = split_normalized_parent(&norm);
                if let Some(dir_fd) = self.dir_cache.get(parent_vfs)
                    && self.is_path_clean_in_upper(&norm)?
                {
                    match fstatat_host_direct(dir_fd, leaf_name, true, path)? {
                        HostStatAttempt::Stat(st) => return Ok(st),
                        HostStatAttempt::NotFound => {
                            return Err(VfsError::new(
                                VfsErrorCode::Enoent,
                                "no such file or directory",
                            )
                            .with_path(path)
                            .with_syscall("stat"));
                        }
                        HostStatAttempt::Fallback => {}
                    }
                }
            }
        }
        let (_, entry) = self.resolve_overlay_entry_fast(path, true)?;
        match entry {
            ResolvedOverlayEntry::Upper(node) => Ok(node.to_stat()),
            ResolvedOverlayEntry::Lower { meta, .. } => Ok(host_meta_to_vfs_stat(&meta)),
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("stat")),
        }
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        if let Some((cp, cf, st)) = self.last_clean_stat.take()
            && !cf
            && cp == path
        {
            return Ok(st);
        }
        #[cfg(unix)]
        if self.last_probe.is_none() && self.dir_cache.is_active() {
            let norm = normalize_path_cow(path)?;
            if norm != "/" {
                let (parent_vfs, leaf_name) = split_normalized_parent(&norm);
                if let Some(dir_fd) = self.dir_cache.get(parent_vfs)
                    && self.is_path_clean_in_upper(&norm)?
                {
                    match fstatat_host_direct(dir_fd, leaf_name, false, path)? {
                        HostStatAttempt::Stat(st) => return Ok(st),
                        HostStatAttempt::NotFound => {
                            return Err(VfsError::new(
                                VfsErrorCode::Enoent,
                                "no such file or directory",
                            )
                            .with_path(path)
                            .with_syscall("lstat"));
                        }
                        HostStatAttempt::Fallback => {}
                    }
                }
            }
        }
        let (_, entry) = self.resolve_overlay_entry_fast(path, false)?;
        match entry {
            ResolvedOverlayEntry::Upper(node) => Ok(node.to_stat()),
            ResolvedOverlayEntry::Lower { meta, .. } => Ok(host_meta_to_vfs_stat(&meta)),
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("lstat")),
        }
    }

    fn exists(&mut self, path: &str) -> bool {
        self.stat(path).is_ok()
    }

    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        let norm = self.resolve_overlay_path(path, false, 0)?;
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
        self.materialize_lazy_lower_for_prefix(&norm);
        run_transaction(self, |this| {
            if this.exists_in_upper(&norm) {
                this.upper.unlink(&norm)?;
            }
            if this.lower_exists_raw(&norm)? {
                this.upper.set_whiteout(&norm, WhiteoutKind::Whiteout)?;
            }
            Ok(())
        })
    }

    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        let norm = self.resolve_overlay_path(path, false, 0)?;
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
        self.materialize_lazy_lower_for_prefix(&norm);
        run_transaction(self, |this| {
            if this.exists_in_upper(&norm) {
                this.upper.rm(
                    &norm,
                    RmOptions {
                        recursive: true,
                        force: false,
                    },
                )?;
            }
            this.upper.clear_whiteouts_under(&norm)?;
            if this.lower_exists_raw(&norm)? {
                this.upper.set_whiteout(&norm, WhiteoutKind::Whiteout)?;
            }
            Ok(())
        })
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        let src_norm = self.resolve_overlay_path(old_path, false, 0)?;
        let dst_norm = self.resolve_overlay_path(new_path, false, 0)?;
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
        self.materialize_lazy_lower_for_prefix(&src_norm);
        self.materialize_lazy_lower_for_prefix(&dst_norm);
        run_transaction(self, |this| {
            let src_stat = this.lstat(&src_norm)?;
            if src_stat.file_type == FileType::Dir
                && is_normalized_subpath_or_equal(&dst_norm, &src_norm)
            {
                return Err(
                    VfsError::new(VfsErrorCode::Einval, "cannot move a directory into itself")
                        .with_path(new_path)
                        .with_syscall("rename"),
                );
            }

            // Enforce POSIX collision checks against both upper and lower destination entries
            match this.lstat(&dst_norm) {
                Ok(dst_stat) => {
                    if dst_stat.file_type == FileType::Dir {
                        if src_stat.file_type != FileType::Dir {
                            return Err(VfsError::new(
                                VfsErrorCode::Eisdir,
                                "cannot overwrite directory with non-directory",
                            )
                            .with_path(new_path)
                            .with_syscall("rename"));
                        }
                        if !this.is_dir_empty(&dst_norm)? {
                            return Err(VfsError::new(
                                VfsErrorCode::Enotempty,
                                "target directory not empty",
                            )
                            .with_path(new_path)
                            .with_syscall("rename"));
                        }
                    } else if src_stat.file_type == FileType::Dir {
                        return Err(VfsError::new(
                            VfsErrorCode::Enotdir,
                            "cannot overwrite non-directory with directory",
                        )
                        .with_path(new_path)
                        .with_syscall("rename"));
                    }
                }
                Err(e) if e.is_code(VfsErrorCode::Enoent) => {}
                Err(e) => return Err(e),
            }

            if src_stat.file_type == FileType::Dir {
                this.copy_tree_to_upper(&src_norm)?;
            } else if !this.exists_in_upper(&src_norm) {
                this.copy_up(&src_norm)?;
            }
            this.ensure_parent_dirs_in_upper(&dst_norm)?;
            this.clear_exact_whiteout(&dst_norm)?;
            this.upper.rename(&src_norm, &dst_norm)?;

            if src_stat.file_type == FileType::Dir {
                this.upper.clear_whiteouts_under(&src_norm)?;
            }
            if this.lower_exists_raw(&src_norm)? {
                this.upper.set_whiteout(&src_norm, WhiteoutKind::Whiteout)?;
            }
            if src_stat.file_type == FileType::Dir && this.lower_exists_raw(&dst_norm)? {
                this.upper.clear_whiteouts_under(&dst_norm)?;
                this.upper.set_whiteout(&dst_norm, WhiteoutKind::Opaque)?;
            }
            Ok(())
        })
    }

    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.copy_file_reflink(src, dst).map(|_| ())
    }

    fn copy_file_reflink(&mut self, src: &str, dst: &str) -> VfsResult<u64> {
        let (src_norm, src_entry) = self.resolve_overlay_entry_fast(src, true)?;
        match src_entry {
            ResolvedOverlayEntry::Upper(node) => {
                if node.file_type == FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(src)
                            .with_syscall("copyFileReflink"),
                    );
                }
                let dst_norm = self.resolve_overlay_path(dst, true, 0)?;
                self.check_target_path(&dst_norm, "copyFileReflink")?;
                self.materialize_lazy_lower_for_prefix(&dst_norm);
                run_transaction(self, |this| {
                    this.ensure_parent_dirs_in_upper(&dst_norm)?;
                    if !this.exists_in_upper(&dst_norm)
                        && let Some(lower_st) = this.stat_lower(&dst_norm)?
                        && lower_st.is_dir()
                    {
                        return Err(VfsError::new(
                            VfsErrorCode::Eisdir,
                            "cannot overwrite directory with copyFile",
                        )
                        .with_path(dst)
                        .with_syscall("copyFileReflink"));
                    }
                    this.clear_exact_whiteout(&dst_norm)?;
                    this.upper.copy_file_reflink(&src_norm, &dst_norm)
                })
            }
            ResolvedOverlayEntry::Lower { host_path, meta } => {
                if meta.is_dir() {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(src)
                            .with_syscall("copyFileReflink"),
                    );
                }
                let bytes = read_host_file_safe(&host_path, src)?;
                let len = bytes.len() as u64;
                self.write_file(
                    dst,
                    &bytes,
                    WriteFileOptions {
                        mode: Some(host_mode(&meta)),
                        recursive: false,
                    },
                )?;
                Ok(len)
            }
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(src)
            .with_syscall("copyFileReflink")),
        }
    }

    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        let norm = self.resolve_overlay_path(path, true, 0)?;
        run_transaction(self, |this| {
            if !this.exists_in_upper(&norm) {
                this.copy_up(&norm)?;
            }
            this.upper.chmod(&norm, mode)
        })
    }

    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        let norm = self.resolve_overlay_path(path, true, 0)?;
        run_transaction(self, |this| {
            if !this.exists_in_upper(&norm) {
                this.copy_up(&norm)?;
            }
            this.upper.utimes(&norm, atime_ms, mtime_ms)
        })
    }

    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        let norm = self.resolve_overlay_path(link_path, false, 0)?;
        self.check_target_path(&norm, "symlink")?;
        run_transaction(self, |this| {
            if this.exists_in_upper(&norm) || this.has_lower_entry(&norm)? {
                return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                    .with_path(link_path)
                    .with_syscall("symlink"));
            }
            this.ensure_parent_dirs_in_upper(&norm)?;
            this.clear_exact_whiteout(&norm)?;
            this.upper.symlink(target, &norm)
        })
    }

    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        let (_, entry) = self.resolve_overlay_entry_fast(path, false)?;
        match entry {
            ResolvedOverlayEntry::Upper(node) => {
                if node.file_type != FileType::Symlink {
                    return Err(VfsError::new(VfsErrorCode::Einval, "not a symlink")
                        .with_path(path)
                        .with_syscall("readlink"));
                }
                Ok(node.target.unwrap_or_default())
            }
            ResolvedOverlayEntry::Lower { host_path, meta } => {
                if !meta.file_type().is_symlink() {
                    return Err(VfsError::new(VfsErrorCode::Einval, "not a symlink")
                        .with_path(path)
                        .with_syscall("readlink"));
                }
                Ok(fs::read_link(&host_path)?.to_string_lossy().into_owned())
            }
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("readlink")),
        }
    }

    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        let (resolved, entry) = self.resolve_overlay_entry_fast(path, true)?;
        match entry {
            ResolvedOverlayEntry::Upper(_) | ResolvedOverlayEntry::Lower { .. } => Ok(resolved),
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("realpath")),
        }
    }

    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        let src_norm = self.resolve_overlay_path(existing_path, false, 0)?;
        let dst_norm = self.resolve_overlay_path(new_path, false, 0)?;
        self.check_target_path(&dst_norm, "link")?;
        run_transaction(self, |this| {
            if this.exists_in_upper(&dst_norm) || this.has_lower_entry(&dst_norm)? {
                return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                    .with_path(new_path)
                    .with_syscall("link"));
            }
            if !this.exists_in_upper(&src_norm) {
                this.copy_up(&src_norm)?;
            }
            this.ensure_parent_dirs_in_upper(&dst_norm)?;
            this.clear_exact_whiteout(&dst_norm)?;
            this.upper.link(&src_norm, &dst_norm)
        })
    }

    fn begin_tx(&mut self) -> VfsResult<()> {
        self.upper.begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        self.upper.commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.last_probe = None;
        self.last_clean_stat = None;
        self.dir_cache.clear();
        self.upper.rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<crate::types::SnapshotInfo> {
        self.upper.snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<crate::types::SnapshotInfo>> {
        self.upper.list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.last_probe = None;
        self.last_clean_stat = None;
        self.dir_cache.clear();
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
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<crate::types::VfsChange>> {
        self.upper.get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<crate::types::GcResult> {
        self.upper.gc()
    }

    fn may_have_cross_mount_symlinks(&self) -> bool {
        // Lower-layer host symlinks are strictly mount-local (confined to `lower_dir_real`);
        // only upper-layer symlinks can resolve outside this mount.
        self.upper.has_symlinks().unwrap_or(true)
    }

    fn is_symlink_confined_to_prefix(&self, norm_prefix: &str) -> bool {
        norm_prefix == "/" && !self.may_have_cross_mount_symlinks()
    }

    fn supports_inode(&self) -> bool {
        true
    }

    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        let (ino, _) = self.open_inode_with_stat(path, follow_last, false, false)?;
        Ok(ino)
    }

    fn open_inode_with_stat(
        &mut self,
        path: &str,
        follow_last: bool,
        _read: bool,
        write: bool,
    ) -> VfsResult<(i64, VfsStat)> {
        if let Some((cp, cf, st)) = self.last_clean_stat.take()
            && !write
            && cf == follow_last
            && cp == path
            && st.file_type == FileType::File
            && {
                #[cfg(unix)]
                {
                    (st.mode & 0o400) != 0
                }
                #[cfg(not(unix))]
                {
                    true
                }
            }
        {
            let host_path = self.to_lower_path(&cp)?;
            self.lazy_lower_files += 1;
            let id = self.alloc_open_inode(OpenOverlayInode::Lower {
                path: cp,
                follow_last,
                file: OnceLock::new(),
                lazy_host_path: Some(host_path),
            });
            return Ok((id, st));
        }
        #[cfg(unix)]
        if self.last_probe.is_none() {
            let norm = normalize_path_cow(path)?;
            if !write && norm != "/" && self.dir_cache.is_active() {
                let (parent_vfs, leaf_name) = split_normalized_parent(&norm);
                if let Some(dir_fd) = self.dir_cache.get(parent_vfs)
                    && self.is_path_clean_in_upper(&norm)?
                {
                    match fstatat_host_direct(dir_fd, leaf_name, follow_last, path)? {
                        HostStatAttempt::Stat(st)
                            if st.file_type == FileType::File && (st.mode & 0o400) != 0 =>
                        {
                            let host_path = self.to_lower_path(&norm)?;
                            self.lazy_lower_files += 1;
                            let id = self.alloc_open_inode(OpenOverlayInode::Lower {
                                path: norm.into_owned(),
                                follow_last,
                                file: OnceLock::new(),
                                lazy_host_path: Some(host_path),
                            });
                            return Ok((id, st));
                        }
                        HostStatAttempt::NotFound => {
                            return Err(VfsError::new(
                                VfsErrorCode::Enoent,
                                "no such file or directory",
                            )
                            .with_path(path)
                            .with_syscall("openInode"));
                        }
                        _ => {}
                    }
                }
            }
            if write
                && let Some(attempt) = self.try_open_clean_lower_fast(&norm, path)?
            {
                match attempt {
                    HostOpenAttempt::Opened(file, meta) => {
                        let st = host_meta_to_vfs_stat(&meta);
                        let norm_owned = norm.into_owned();
                        let file_opt = if meta.is_dir() {
                            if self.dir_cache.is_active() {
                                self.dir_cache.insert(norm_owned.clone(), file.into());
                            }
                            None
                        } else {
                            Some(file)
                        };
                        let id = self.alloc_open_inode(OpenOverlayInode::Lower {
                            path: norm_owned,
                            follow_last,
                            file: once_lock_with_file(file_opt),
                            lazy_host_path: None,
                        });
                        return Ok((id, st));
                    }
                    HostOpenAttempt::NotFound => {
                        return Err(VfsError::new(
                            VfsErrorCode::Enoent,
                            "no such file or directory",
                        )
                        .with_path(path)
                        .with_syscall("openInode"));
                    }
                    HostOpenAttempt::Fallback => {}
                }
            }
        }
        let (norm, entry) = self.resolve_overlay_entry_fast(path, follow_last)?;
        if norm == "/" {
            let st = match entry {
                ResolvedOverlayEntry::Upper(node) => node.to_stat(),
                ResolvedOverlayEntry::Lower { meta, .. } => host_meta_to_vfs_stat(&meta),
                ResolvedOverlayEntry::Missing => self.stat("/")?,
            };
            let id = self.alloc_open_inode(OpenOverlayInode::Lower {
                path: norm,
                follow_last,
                file: OnceLock::new(),
                lazy_host_path: None,
            });
            return Ok((id, st));
        }
        match entry {
            ResolvedOverlayEntry::Upper(node) => {
                let st = node.to_stat();
                let upper_ino = self.upper.open_existing_inode(node.ino);
                let id = self.alloc_open_inode(OpenOverlayInode::Upper {
                    path: norm,
                    upper_ino,
                });
                Ok((id, st))
            }
            ResolvedOverlayEntry::Lower { host_path, meta } => {
                let (file, lazy_host_path, final_meta) = if meta.is_file() {
                    if !write && is_host_file_conservatively_readable(&meta) {
                        self.lazy_lower_files += 1;
                        (None, Some(host_path), meta)
                    } else {
                        let (f, m) = open_host_file_safe(&host_path, path)?;
                        (Some(f), None, m)
                    }
                } else {
                    #[cfg(unix)]
                    if meta.is_dir()
                        && self.dir_cache.is_active()
                        && self.dir_cache.get(&norm).is_none()
                        && self.is_path_clean_in_upper(&norm)?
                        && (!self.upper.has_non_root_nodes_synced()?
                            || verify_plain_host_parent_dir(&self.lower_dir_real, &norm).is_some())
                        && let Ok(dir_fd) = open_host_dir_fd_safe(&host_path)
                    {
                        self.dir_cache.insert(norm.clone(), dir_fd);
                    }
                    (None, None, meta)
                };
                let st = host_meta_to_vfs_stat(&final_meta);
                let id = self.alloc_open_inode(OpenOverlayInode::Lower {
                    path: norm,
                    follow_last,
                    file: once_lock_with_file(file),
                    lazy_host_path,
                });
                Ok((id, st))
            }
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("openInode")),
        }
    }

    fn close_inode(&mut self, ino: i64) {
        if let Some(idx) = ino.checked_sub(1).and_then(|v| usize::try_from(v).ok())
            && let Some(slot) = self.open_inodes.get_mut(idx)
            && let Some(entry) = slot.take()
        {
            self.free_inode_slots.push(idx);
            match entry {
                OpenOverlayInode::Upper { upper_ino, .. } => {
                    self.upper.close_inode(upper_ino);
                }
                OpenOverlayInode::Lower {
                    lazy_host_path: Some(_),
                    ..
                } => {
                    self.lazy_lower_files = self.lazy_lower_files.saturating_sub(1);
                }
                OpenOverlayInode::Lower { .. } => {}
            }
        }
    }

    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        let entry = self.get_open_inode(ino).ok_or_else(|| {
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
                lazy_host_path,
            } => {
                // Preserve POSIX open-unlink semantics: once a lower OS `File` handle is open,
                // keep reading metadata from that handle rather than switching to a new upper file.
                if let Some(f) = file.get() {
                    let meta = f.metadata()?;
                    Ok(host_meta_to_vfs_stat(&meta))
                } else if let Some(hp) = lazy_host_path {
                    let meta = fs::symlink_metadata(hp)?;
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

    fn stat_inode_shared(&self, ino: i64) -> VfsResult<Option<VfsStat>> {
        let entry = self.get_open_inode(ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid overlay inode: {ino}"))
                .with_syscall("statInode")
        })?;
        match entry {
            OpenOverlayInode::Upper { upper_ino, .. } => self.upper.stat_inode_shared(*upper_ino),
            OpenOverlayInode::Lower {
                file,
                lazy_host_path,
                ..
            } => {
                if let Some(f) = file.get() {
                    let meta = f.metadata()?;
                    Ok(Some(host_meta_to_vfs_stat(&meta)))
                } else if let Some(hp) = lazy_host_path {
                    let meta = fs::symlink_metadata(hp)?;
                    Ok(Some(host_meta_to_vfs_stat(&meta)))
                } else {
                    Ok(None)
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
            LowerFallback(String),
            MaterializedRead(usize),
        }

        let target = {
            let entry = self.get_open_inode_mut(ino).ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, format!("invalid overlay inode: {ino}"))
                    .with_syscall("readInodeAt")
            })?;
            match entry {
                OpenOverlayInode::Upper { upper_ino, .. } => ReadTarget::UpperIno(*upper_ino),
                OpenOverlayInode::Lower {
                    path,
                    file,
                    lazy_host_path,
                    ..
                } => {
                    // Preserve POSIX open-unlink semantics & avoid per-chunk SQLite `upper.lstat`:
                    // read directly from the cached OS `File` handle via `pread`.
                    if let Some(f) = file.get() {
                        let n = read_os_file_at_into_shared(f, offset, dst)?;
                        if lazy_host_path.take().is_some() {
                            ReadTarget::MaterializedRead(n)
                        } else {
                            return Ok(n);
                        }
                    } else if let Some(hp) = lazy_host_path.as_ref() {
                        let (f, _) = open_host_file_safe(hp, path)?;
                        let n = read_os_file_at_into_shared(&f, offset, dst)?;
                        let _ = file.set(f);
                        *lazy_host_path = None;
                        ReadTarget::MaterializedRead(n)
                    } else {
                        ReadTarget::LowerFallback(path.clone())
                    }
                }
            }
        };

        match target {
            ReadTarget::UpperIno(uino) => self.upper.read_inode_at_into(uino, offset, dst),
            ReadTarget::LowerFallback(p) => self.read_at_into(&p, offset, dst),
            ReadTarget::MaterializedRead(n) => {
                self.lazy_lower_files = self.lazy_lower_files.saturating_sub(1);
                Ok(n)
            }
        }
    }

    fn read_inode_at_into_shared(
        &self,
        ino: i64,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        let entry = self.get_open_inode(ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid overlay inode: {ino}"))
                .with_syscall("readInodeAt")
        })?;
        match entry {
            OpenOverlayInode::Upper { upper_ino, .. } => {
                self.upper.read_inode_at_into_shared(*upper_ino, offset, dst)
            }
            OpenOverlayInode::Lower {
                path,
                file,
                lazy_host_path,
                ..
            } => {
                if let Some(f) = file.get() {
                    return Ok(Some(read_os_file_at_into_shared(f, offset, dst)?));
                }
                if let Some(hp) = lazy_host_path.as_ref() {
                    let (opened, _) = open_host_file_safe(hp, path)?;
                    let _ = file.set(opened);
                    let f = file
                        .get()
                        .expect("OnceLock initialized immediately above");
                    return Ok(Some(read_os_file_at_into_shared(f, offset, dst)?));
                }
                Ok(None)
            }
        }
    }

    fn stat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        #[cfg(unix)]
        if self.dir_cache.is_active() {
            let norm = normalize_path_cow(path)?;
            if norm != "/" {
                let (parent_vfs, leaf_name) = split_normalized_parent(&norm);
                if let Some(dir_fd) = self.dir_cache.get(parent_vfs)
                    && self.is_path_clean_in_upper(&norm)?
                {
                    match fstatat_host_direct(dir_fd, leaf_name, true, path)? {
                        HostStatAttempt::Stat(st) => return Ok(Some(st)),
                        HostStatAttempt::NotFound => {
                            return Err(VfsError::new(
                                VfsErrorCode::Enoent,
                                "no such file or directory",
                            )
                            .with_path(path)
                            .with_syscall("stat"));
                        }
                        HostStatAttempt::Fallback => {}
                    }
                }
            }
        }
        let (_, entry) = self.resolve_overlay_entry(path, true)?;
        match entry {
            ResolvedOverlayEntry::Upper(node) => Ok(Some(node.to_stat())),
            ResolvedOverlayEntry::Lower { meta, .. } => Ok(Some(host_meta_to_vfs_stat(&meta))),
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("stat")),
        }
    }

    fn lstat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        #[cfg(unix)]
        if self.dir_cache.is_active() {
            let norm = normalize_path_cow(path)?;
            if norm != "/" {
                let (parent_vfs, leaf_name) = split_normalized_parent(&norm);
                if let Some(dir_fd) = self.dir_cache.get(parent_vfs)
                    && self.is_path_clean_in_upper(&norm)?
                {
                    match fstatat_host_direct(dir_fd, leaf_name, false, path)? {
                        HostStatAttempt::Stat(st) => return Ok(Some(st)),
                        HostStatAttempt::NotFound => {
                            return Err(VfsError::new(
                                VfsErrorCode::Enoent,
                                "no such file or directory",
                            )
                            .with_path(path)
                            .with_syscall("lstat"));
                        }
                        HostStatAttempt::Fallback => {}
                    }
                }
            }
        }
        let (_, entry) = self.resolve_overlay_entry(path, false)?;
        match entry {
            ResolvedOverlayEntry::Upper(node) => Ok(Some(node.to_stat())),
            ResolvedOverlayEntry::Lower { meta, .. } => Ok(Some(host_meta_to_vfs_stat(&meta))),
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("lstat")),
        }
    }

    fn exists_shared(&self, path: &str) -> Option<bool> {
        Some(self.stat_shared(path).is_ok())
    }

    fn readdir_shared(&self, path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        let (norm, entry) = self.resolve_overlay_entry(path, true)?;
        let (upper_ino_opt, lower_host_opt) = match entry {
            ResolvedOverlayEntry::Upper(node) => {
                if node.file_type != FileType::Dir {
                    return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                        .with_path(path)
                        .with_syscall("readdir"));
                }
                (Some(node.ino), None)
            }
            ResolvedOverlayEntry::Lower { host_path, meta } => {
                if !meta.is_dir() {
                    return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                        .with_path(path)
                        .with_syscall("readdir"));
                }
                (None, Some(host_path))
            }
            ResolvedOverlayEntry::Missing => {
                return Err(
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                        .with_path(path)
                        .with_syscall("readdir"),
                );
            }
        };

        let mut lower_entries: Vec<VfsDirent> = Vec::new();
        let has_whiteouts = self.upper.has_whiteouts()?;
        let is_opaque = has_whiteouts
            && self.upper.get_whiteout_kind(&norm)? == Some(WhiteoutKind::Opaque);
        if !is_opaque && !self.is_hidden_in_lower(&norm)? {
            let host_dir = match lower_host_opt {
                Some(hp) => hp,
                None => {
                    let hp = self.to_lower_path(&norm)?;
                    self.assert_lower_target_inside_root(&hp, &norm)?;
                    hp
                }
            };
            if host_dir.is_dir() {
                let child_whiteouts = if has_whiteouts {
                    let set = self.upper.list_child_whiteout_names(&norm)?;
                    if set.is_empty() { None } else { Some(set) }
                } else {
                    None
                };
                for entry in fs::read_dir(&host_dir)? {
                    let entry = entry?;
                    let name = match entry.file_name().into_string() {
                        Ok(s) => s,
                        Err(os) => os.to_string_lossy().into_owned(),
                    };
                    if child_whiteouts.as_ref().is_some_and(|set| set.contains(&name)) {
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
                        continue;
                    };
                    #[cfg(unix)]
                    let ino = entry.ino() as i64;
                    #[cfg(not(unix))]
                    let ino = 0i64;
                    lower_entries.push(VfsDirent {
                        name,
                        file_type: vfs_ft,
                        ino,
                    });
                }
            }
        }

        if lower_entries.is_empty() {
            return match upper_ino_opt {
                Some(u_ino) => Ok(Some(self.upper.readdir_inode_shared(u_ino)?)),
                None => Ok(Some(Vec::new())),
            };
        }

        lower_entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let Some(u_ino) = upper_ino_opt else {
            return Ok(Some(lower_entries));
        };
        let upper_entries = self.upper.readdir_inode_shared(u_ino)?;
        if upper_entries.is_empty() {
            return Ok(Some(lower_entries));
        }

        let mut merged = Vec::with_capacity(lower_entries.len() + upper_entries.len());
        let mut l_it = lower_entries.into_iter().peekable();
        let mut u_it = upper_entries.into_iter().peekable();
        while let (Some(l), Some(u)) = (l_it.peek(), u_it.peek()) {
            match l.name.cmp(&u.name) {
                std::cmp::Ordering::Less => {
                    if let Some(item) = l_it.next() {
                        merged.push(item);
                    }
                }
                std::cmp::Ordering::Greater => {
                    if let Some(item) = u_it.next() {
                        merged.push(item);
                    }
                }
                std::cmp::Ordering::Equal => {
                    l_it.next();
                    if let Some(item) = u_it.next() {
                        merged.push(item);
                    }
                }
            }
        }
        merged.extend(l_it);
        merged.extend(u_it);
        Ok(Some(merged))
    }

    fn readlink_shared(&self, path: &str) -> VfsResult<Option<String>> {
        let (_, entry) = self.resolve_overlay_entry(path, false)?;
        match entry {
            ResolvedOverlayEntry::Upper(node) => {
                if node.file_type != FileType::Symlink {
                    return Err(VfsError::new(VfsErrorCode::Einval, "not a symlink")
                        .with_path(path)
                        .with_syscall("readlink"));
                }
                Ok(Some(node.target.unwrap_or_default()))
            }
            ResolvedOverlayEntry::Lower { host_path, meta } => {
                if !meta.file_type().is_symlink() {
                    return Err(VfsError::new(VfsErrorCode::Einval, "not a symlink")
                        .with_path(path)
                        .with_syscall("readlink"));
                }
                Ok(Some(
                    fs::read_link(&host_path)?.to_string_lossy().into_owned(),
                ))
            }
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("readlink")),
        }
    }

    fn read_at_into_shared(
        &self,
        path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        let (_, entry) = self.resolve_overlay_entry(path, true)?;
        match entry {
            ResolvedOverlayEntry::Upper(node) => {
                if node.file_type == FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("readAt"),
                    );
                }
                Ok(Some(self.upper.read_node_at_into(&node, offset, dst)?))
            }
            ResolvedOverlayEntry::Lower { host_path, meta } => {
                if meta.is_dir() {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("readAt"),
                    );
                }
                if dst.is_empty() || offset >= meta.len() {
                    return Ok(Some(0));
                }
                let (file, _) = open_host_file_safe(&host_path, path)?;
                Ok(Some(read_os_file_at_into_shared(&file, offset, dst)?))
            }
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("readAt")),
        }
    }

    fn read_file_shared(&self, path: &str) -> VfsResult<Option<Vec<u8>>> {
        let (_, entry) = self.resolve_overlay_entry(path, true)?;
        match entry {
            ResolvedOverlayEntry::Upper(node) => {
                if node.file_type == FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("readFile"),
                    );
                }
                if node.size == 0 {
                    return Ok(Some(Vec::new()));
                }
                Ok(Some(self.upper.read_node_at(&node, 0, node.size as usize)?))
            }
            ResolvedOverlayEntry::Lower { host_path, meta } => {
                if meta.is_dir() {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("readFile"),
                    );
                }
                Ok(Some(read_host_file_safe(&host_path, path)?))
            }
            ResolvedOverlayEntry::Missing => Err(VfsError::new(
                VfsErrorCode::Enoent,
                "no such file or directory",
            )
            .with_path(path)
            .with_syscall("readFile")),
        }
    }

    fn probe_path_shared(
        &self,
        norm_path: &str,
        follow_last: bool,
    ) -> VfsResult<Option<PathResolveOutcome>> {
        #[cfg(unix)]
        if norm_path != "/" && self.dir_cache.is_active() {
            let (parent_vfs, leaf_name) = split_normalized_parent(norm_path);
            if let Some(dir_fd) = self.dir_cache.get(parent_vfs)
                && self.is_path_clean_in_upper(norm_path)?
            {
                match fstatat_host_direct(dir_fd, leaf_name, follow_last, norm_path)? {
                    HostStatAttempt::Stat(st) => {
                        return Ok(Some(PathResolveOutcome::Direct { stat: Some(st) }));
                    }
                    HostStatAttempt::NotFound => {
                        return Ok(Some(PathResolveOutcome::Direct { stat: None }));
                    }
                    HostStatAttempt::Fallback => {}
                }
            }
        }
        match self.probe_overlay_single_pass(norm_path, follow_last)? {
            OverlayProbeResult::Upper(node) => Ok(Some(PathResolveOutcome::Direct {
                stat: Some(node.to_stat()),
            })),
            OverlayProbeResult::Lower { meta, .. } => Ok(Some(PathResolveOutcome::Direct {
                stat: Some(host_meta_to_vfs_stat(&meta)),
            })),
            OverlayProbeResult::Missing => Ok(Some(PathResolveOutcome::Direct { stat: None })),
            OverlayProbeResult::Symlink {
                link_path,
                target,
                remaining,
                mount_local,
            } => Ok(Some(PathResolveOutcome::Symlink {
                link_path,
                target,
                remaining,
                mount_local,
            })),
            OverlayProbeResult::NotDir { at_path } => {
                Ok(Some(PathResolveOutcome::NotDir { at_path }))
            }
        }
    }

    fn read_at_into_probed_shared(
        &self,
        norm_path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        if self.upper.staged_state_synced()? == (false, false) {
            let host_path = self.to_lower_path(norm_path)?;
            let (file, meta) = open_host_file_safe(&host_path, norm_path)?;
            if dst.is_empty() || offset >= meta.len() {
                return Ok(Some(0));
            }
            return Ok(Some(read_os_file_at_into_shared(&file, offset, dst)?));
        }
        self.read_at_into_shared(norm_path, offset, dst)
    }

    fn read_file_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<u8>>> {
        if self.upper.staged_state_synced()? == (false, false) {
            let host_path = self.to_lower_path(norm_path)?;
            return Ok(Some(read_host_file_safe(&host_path, norm_path)?));
        }
        self.read_file_shared(norm_path)
    }

    fn readdir_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        if self.upper.staged_state_synced()? == (false, false) {
            let host_path = self.to_lower_path(norm_path)?;
            let meta = fs::symlink_metadata(&host_path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                        .with_path(norm_path)
                        .with_syscall("readdir")
                } else {
                    e.into()
                }
            })?;
            if meta.file_type().is_symlink() {
                return self.readdir_shared(norm_path);
            }
            if !meta.is_dir() {
                return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                    .with_path(norm_path)
                    .with_syscall("readdir"));
            }
            let mut out = Vec::new();
            for entry in fs::read_dir(&host_path)? {
                let entry = entry?;
                let name = match entry.file_name().into_string() {
                    Ok(s) => s,
                    Err(os) => os.to_string_lossy().into_owned(),
                };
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
                    continue;
                };
                #[cfg(unix)]
                let ino = entry.ino() as i64;
                #[cfg(not(unix))]
                let ino = 0i64;
                out.push(VfsDirent {
                    name,
                    file_type: vfs_ft,
                    ino,
                });
            }
            out.sort_unstable_by(|a, b| a.name.cmp(&b.name));
            return Ok(Some(out));
        }
        self.readdir_shared(norm_path)
    }

    fn get_rev_shared(&self) -> VfsResult<Option<i64>> {
        self.upper.get_rev_shared()
    }

    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.last_probe = None;
        self.last_clean_stat = None;
        if data.is_empty() {
            let _ = self.stat_inode(ino)?;
            return Ok(0);
        }
        let upper_ino = self.promote_open_inode_to_upper(ino)?;
        self.upper.write_inode_at(upper_ino, offset, data)
    }

    fn copy_inode_range(
        &mut self,
        src_ino: i64,
        src_off: u64,
        dst_ino: i64,
        dst_off: u64,
        len: u64,
    ) -> VfsResult<u64> {
        self.last_probe = None;
        self.last_clean_stat = None;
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
        let src_upper = match self.get_open_inode(src_ino) {
            Some(OpenOverlayInode::Upper { upper_ino, .. }) => Some(*upper_ino),
            _ => None,
        };
        if let Some(src_uino) = src_upper {
            let dst_uino = self.promote_open_inode_to_upper(dst_ino)?;
            return self
                .upper
                .copy_inode_range(src_uino, src_off, dst_uino, dst_off, len);
        }
        let dst_uino = self.promote_open_inode_to_upper(dst_ino)?;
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
                let w = self.upper.write_inode_at(
                    dst_uino,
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

    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        self.last_probe = None;
        self.last_clean_stat = None;
        if data.is_empty() {
            let _ = self.stat_inode(ino)?;
            return Ok(0);
        }
        let upper_ino = self.promote_open_inode_to_upper(ino)?;
        self.upper.append_inode(upper_ino, data)
    }

    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        self.last_probe = None;
        self.last_clean_stat = None;
        let upper_ino = self.promote_open_inode_to_upper(ino)?;
        self.upper.truncate_inode(upper_ino, length)
    }

    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        let (path, upper_ino) = match self.get_open_inode(ino) {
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

    fn probe_path(&mut self, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> {
        #[cfg(unix)]
        if norm_path != "/" && self.dir_cache.is_active() {
            let (parent_vfs, leaf_name) = split_normalized_parent(norm_path);
            if let Some(dir_fd) = self.dir_cache.get(parent_vfs)
                && self.is_path_clean_in_upper(norm_path)?
            {
                match fstatat_host_direct(dir_fd, leaf_name, follow_last, norm_path)? {
                    HostStatAttempt::Stat(st) => {
                        self.last_probe = None;
                        self.last_clean_stat =
                            Some((norm_path.to_string(), follow_last, st.clone()));
                        return Ok(PathResolveOutcome::Direct { stat: Some(st) });
                    }
                    HostStatAttempt::NotFound => {
                        self.last_probe = None;
                        self.last_clean_stat = None;
                        return Ok(PathResolveOutcome::Direct { stat: None });
                    }
                    HostStatAttempt::Fallback => {}
                }
            }
        }
        self.last_clean_stat = None;
        match self.probe_overlay_single_pass(norm_path, follow_last)? {
            OverlayProbeResult::Upper(node) => {
                let st = node.to_stat();
                self.last_probe = Some((
                    norm_path.to_string(),
                    follow_last,
                    ResolvedOverlayEntry::Upper(node),
                ));
                Ok(PathResolveOutcome::Direct { stat: Some(st) })
            }
            OverlayProbeResult::Lower { host_path, meta } => {
                let st = host_meta_to_vfs_stat(&meta);
                self.last_probe = Some((
                    norm_path.to_string(),
                    follow_last,
                    ResolvedOverlayEntry::Lower { host_path, meta },
                ));
                Ok(PathResolveOutcome::Direct { stat: Some(st) })
            }
            OverlayProbeResult::Missing => {
                self.last_probe = Some((
                    norm_path.to_string(),
                    follow_last,
                    ResolvedOverlayEntry::Missing,
                ));
                Ok(PathResolveOutcome::Direct { stat: None })
            }
            OverlayProbeResult::Symlink {
                link_path,
                target,
                remaining,
                mount_local,
            } => {
                self.last_probe = None;
                Ok(PathResolveOutcome::Symlink {
                    link_path,
                    target,
                    remaining,
                    mount_local,
                })
            }
            OverlayProbeResult::NotDir { at_path } => {
                self.last_probe = None;
                Ok(PathResolveOutcome::NotDir { at_path })
            }
        }
    }

    #[inline]
    fn reset_probe_hint(&mut self) {
        self.last_probe = None;
        self.last_clean_stat = None;
    }

    #[inline]
    fn enter_dir_cache_scope(&mut self) {
        self.dir_cache.enter();
    }

    #[inline]
    fn exit_dir_cache_scope(&mut self) {
        self.dir_cache.exit();
    }
}
