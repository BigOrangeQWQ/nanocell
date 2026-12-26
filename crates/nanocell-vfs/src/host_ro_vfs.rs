use std::collections::HashMap;
use std::fs::{self, Metadata};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::unix::fs::DirEntryExt;

use uuid::Uuid;

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::overlay_vfs::{
    ScopedDirFdCache, host_meta_to_file_type, host_meta_to_vfs_stat, is_supported_host_meta,
    lexical_resolve, lexical_resolve_abs, open_host_file_safe, path_starts_with_root,
    read_host_file_safe, read_os_file_at_into, read_os_file_at_into_shared,
};
#[cfg(unix)]
use crate::overlay_vfs::{
    HostOpenAttempt, HostStatAttempt, fstatat_host_direct, open_host_dir_fd_safe,
    open_host_entry_direct, openat_host_entry_direct, read_opened_host_file,
    verify_plain_host_parent_dir,
};
use crate::path::{
    join_path, next_segment, normalize_path, normalize_path_cow, resolve_symlink_target,
    split_normalized_parent,
};
use crate::types::{
    DiffEntry, FileType, GcResult, MkdirOptions, PathResolveOutcome, RmOptions, SnapshotInfo, Vfs,
    VfsChange, VfsDirent, VfsStat, WriteFileOptions, now_ms,
};

const MAX_SYMLINK_DEPTH: usize = 40;

enum RoProbeResult {
    Entry {
        host_path: PathBuf,
        meta: Metadata,
    },
    Missing,
    Symlink {
        link_path: String,
        target: String,
        remaining: String,
    },
    NotDir {
        at_path: String,
    },
}

struct OpenRoInode {
    /// Only populated for directories/symlinks or non-file handles where `file.is_none()`.
    path: Option<String>,
    follow_last: bool,
    file: Option<fs::File>,
}

type LastRoProbe = (String, bool, Option<(PathBuf, Metadata)>);

/// Zero-SQLite, zero-PolicyVfs lightweight read-only host directory VFS.
///
/// Enforces identical host-symlink confinement and special-file rejection as `OverlayVfs`,
/// while avoiding SQLite upper-layer instantiation, schema creation, and extra `PolicyVfs`
/// wrapper overhead for `mode: 'ro'` host mounts and virtual host directories.
pub struct HostRoVfs {
    lower_dir_real: PathBuf,
    open_inodes: Vec<Option<OpenRoInode>>,
    free_inode_slots: Vec<usize>,
    snapshots: HashMap<String, SnapshotInfo>,
    /// Single-use path-resolution hint populated by `probe_path` and immediately consumed by the
    /// following operation (or cleared via `reset_probe_hint`) to eliminate redundant `lstat`
    /// walks under rule-based `PolicyVfs`.
    last_probe: Option<LastRoProbe>,
    /// Scoped transient `dir_fd` cache active only during WASI command execution (`enter_dir_cache_scope`).
    dir_cache: ScopedDirFdCache,
}

impl HostRoVfs {
    pub fn new(lower_dir: impl AsRef<Path>) -> VfsResult<Self> {
        let lower_dir = lower_dir.as_ref();
        if !lower_dir.exists() {
            return Err(
                VfsError::new(VfsErrorCode::Enoent, "lowerDir does not exist")
                    .with_path(lower_dir.to_string_lossy()),
            );
        }
        let meta = fs::metadata(lower_dir)?;
        if !meta.is_dir() {
            return Err(
                VfsError::new(VfsErrorCode::Enotdir, "lowerDir must be a directory")
                    .with_path(lower_dir.to_string_lossy()),
            );
        }
        let lower_dir_real = fs::canonicalize(lower_dir)?;
        Ok(Self {
            lower_dir_real,
            open_inodes: Vec::new(),
            free_inode_slots: Vec::new(),
            snapshots: HashMap::new(),
            last_probe: None,
            dir_cache: ScopedDirFdCache::new(),
        })
    }

    #[inline]
    fn alloc_open_inode(&mut self, entry: OpenRoInode) -> i64 {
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
    fn get_open_inode(&self, ino: i64) -> Option<&OpenRoInode> {
        let idx = usize::try_from(ino.checked_sub(1)?).ok()?;
        self.open_inodes.get(idx)?.as_ref()
    }

    #[inline]
    fn get_open_inode_mut(&mut self, ino: i64) -> Option<&mut OpenRoInode> {
        let idx = usize::try_from(ino.checked_sub(1)?).ok()?;
        self.open_inodes.get_mut(idx)?.as_mut()
    }

    pub fn lower_dir(&self) -> &Path {
        &self.lower_dir_real
    }

    fn to_lower_path_checked(&self, norm_path: &str) -> VfsResult<PathBuf> {
        let rel = if norm_path == "/" { "" } else { &norm_path[1..] };
        let joined = lexical_resolve(&self.lower_dir_real, rel);
        if !path_starts_with_root(&joined, &self.lower_dir_real) {
            return Err(
                VfsError::new(VfsErrorCode::Eacces, "path escapes lowerDir boundary")
                    .with_path(norm_path),
            );
        }
        Ok(joined)
    }

    fn read_host_dir_entries(host_path: &Path) -> VfsResult<Vec<VfsDirent>> {
        let mut out = Vec::new();
        for dent in fs::read_dir(host_path)? {
            let Ok(dent) = dent else { continue };
            let name = match dent.file_name().into_string() {
                Ok(s) => s,
                Err(os) => os.to_string_lossy().into_owned(),
            };
            let ft = match dent.file_type() {
                Ok(t) if t.is_symlink() => FileType::Symlink,
                Ok(t) if t.is_dir() => FileType::Dir,
                Ok(t) if t.is_file() => FileType::File,
                Ok(_) => continue,
                Err(_) => match fs::symlink_metadata(dent.path()) {
                    Ok(m) if is_supported_host_meta(&m) => host_meta_to_file_type(&m),
                    _ => continue,
                },
            };
            #[cfg(unix)]
            let ino = dent.ino() as i64;
            #[cfg(not(unix))]
            let ino = 0i64;
            out.push(VfsDirent {
                name,
                file_type: ft,
                ino,
            });
        }
        out.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn ro_err(path: &str, syscall: &str) -> VfsError {
        VfsError::new(VfsErrorCode::Erofs, "read-only file system")
            .with_path(path)
            .with_syscall(syscall)
    }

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
            parent_vfs[1..].split('/').count() as isize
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

    /// Single-pass $O(D)$ host path probe enforcing symlink confinement and special-file filtering.
    fn probe_single_pass(&self, norm_path: &str, follow_last: bool) -> VfsResult<RoProbeResult> {
        if norm_path == "/" {
            let meta = fs::metadata(&self.lower_dir_real)?;
            return Ok(RoProbeResult::Entry {
                host_path: self.lower_dir_real.clone(),
                meta,
            });
        }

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
                        let resolved_target =
                            self.resolve_lower_symlink_to_vfs(&host_cur, acc)?;
                        return Ok(RoProbeResult::Symlink {
                            link_path: acc.to_string(),
                            target: resolved_target,
                            remaining: remaining.to_string(),
                        });
                    }
                    if !meta.is_dir() && !meta.file_type().is_symlink() && !is_last {
                        return Ok(RoProbeResult::NotDir {
                            at_path: acc.to_string(),
                        });
                    }
                    if is_last {
                        return Ok(RoProbeResult::Entry {
                            host_path: host_cur,
                            meta,
                        });
                    }
                }
                Err(_) => return Ok(RoProbeResult::Missing),
            }
            rest = remaining;
        }

        Ok(RoProbeResult::Missing)
    }

    fn resolve_entry(
        &self,
        input_path: &str,
        follow_last: bool,
    ) -> VfsResult<(String, Option<(PathBuf, Metadata)>)> {
        let mut cur = normalize_path_cow(input_path)?.into_owned();
        for _ in 0..=MAX_SYMLINK_DEPTH {
            match self.probe_single_pass(&cur, follow_last)? {
                RoProbeResult::Entry { host_path, meta } => {
                    return Ok((cur, Some((host_path, meta))));
                }
                RoProbeResult::Missing => return Ok((cur, None)),
                RoProbeResult::NotDir { at_path } => {
                    return Err(
                        VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(&at_path),
                    );
                }
                RoProbeResult::Symlink {
                    target, remaining, ..
                } => {
                    cur = if remaining.is_empty() {
                        target
                    } else {
                        join_path(&[&target, &remaining])?
                    };
                }
            }
        }
        Err(
            VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                .with_path(input_path),
        )
    }

    fn resolve_entry_fast(
        &mut self,
        input_path: &str,
        follow_last: bool,
    ) -> VfsResult<(String, Option<(PathBuf, Metadata)>)> {
        if let Some((cached_path, cached_follow, cached_entry)) = self.last_probe.take()
            && cached_follow == follow_last
            && cached_path == input_path
        {
            return Ok((cached_path, cached_entry));
        }
        self.resolve_entry(input_path, follow_last)
    }

    #[cfg(unix)]
    fn try_open_direct_fast(
        &mut self,
        norm: &str,
        orig_path: &str,
    ) -> VfsResult<Option<HostOpenAttempt>> {
        if norm == "/" {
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
}

impl Vfs for HostRoVfs {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        #[cfg(unix)]
        if self.last_probe.is_none() {
            let norm = normalize_path_cow(path)?;
            if let Some(attempt) = self.try_open_direct_fast(&norm, path)? {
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
        let (_, entry) = self.resolve_entry_fast(path, true)?;
        let (host_path, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readFile")
        })?;
        if meta.is_dir() {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readFile"),
            );
        }
        read_host_file_safe(&host_path, path)
    }

    fn write_file(&mut self, path: &str, _data: &[u8], _opts: WriteFileOptions) -> VfsResult<()> {
        Err(Self::ro_err(path, "writeFile"))
    }

    fn append_file(&mut self, path: &str, _data: &[u8]) -> VfsResult<()> {
        Err(Self::ro_err(path, "appendFile"))
    }

    fn truncate(&mut self, path: &str, _length: u64) -> VfsResult<()> {
        Err(Self::ro_err(path, "truncate"))
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        if length == 0 {
            let _ = self.stat(path)?;
            return Ok(Vec::new());
        }
        let (_, entry) = self.resolve_entry_fast(path, true)?;
        let (host_path, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readAt")
        })?;
        if meta.is_dir() {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readAt"),
            );
        }
        let file_size = meta.len();
        if offset >= file_size {
            return Ok(Vec::new());
        }
        let to_read = length.min(usize::try_from(file_size - offset).unwrap_or(usize::MAX));
        let mut buf = vec![0u8; to_read];
        let (mut f, _) = open_host_file_safe(&host_path, path)?;
        let n = read_os_file_at_into(&mut f, offset, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let (_, entry) = self.resolve_entry_fast(path, true)?;
        let (host_path, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readAt")
        })?;
        if meta.is_dir() {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readAt"),
            );
        }
        if dst.is_empty() || offset >= meta.len() {
            return Ok(0);
        }
        let (mut f, _) = open_host_file_safe(&host_path, path)?;
        read_os_file_at_into(&mut f, offset, dst)
    }

    fn write_at(&mut self, path: &str, _offset: u64, _data: &[u8]) -> VfsResult<usize> {
        Err(Self::ro_err(path, "writeAt"))
    }

    fn mkdir(&mut self, path: &str, _opts: MkdirOptions) -> VfsResult<()> {
        Err(Self::ro_err(path, "mkdir"))
    }

    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        let (norm, entry) = self.resolve_entry_fast(path, true)?;
        let (host_path, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readdir")
        })?;
        if !meta.is_dir() {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                .with_path(path)
                .with_syscall("readdir"));
        }
        #[cfg(unix)]
        if self.dir_cache.is_active()
            && self.dir_cache.get(&norm).is_none()
            && let Ok(dir_fd) = open_host_dir_fd_safe(&host_path)
        {
            self.dir_cache.insert(norm, dir_fd);
        }
        let mut out = Vec::new();
        for dent in fs::read_dir(&host_path)? {
            let Ok(dent) = dent else { continue };
            let name = match dent.file_name().into_string() {
                Ok(s) => s,
                Err(os) => os.to_string_lossy().into_owned(),
            };
            let ft = match dent.file_type() {
                Ok(t) if t.is_symlink() => FileType::Symlink,
                Ok(t) if t.is_dir() => FileType::Dir,
                Ok(t) if t.is_file() => FileType::File,
                Ok(_) => continue, // Skip host FIFOs / sockets / device nodes
                Err(_) => match fs::symlink_metadata(dent.path()) {
                    Ok(m) if is_supported_host_meta(&m) => host_meta_to_file_type(&m),
                    _ => continue,
                },
            };
            #[cfg(unix)]
            let ino = dent.ino() as i64;
            #[cfg(not(unix))]
            let ino = 0i64;
            out.push(VfsDirent {
                name,
                file_type: ft,
                ino,
            });
        }
        out.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn rmdir(&mut self, path: &str, _recursive: bool) -> VfsResult<()> {
        Err(Self::ro_err(path, "rmdir"))
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        #[cfg(unix)]
        if self.last_probe.is_none() && self.dir_cache.is_active() {
            let norm = normalize_path_cow(path)?;
            if norm != "/" {
                let (parent_vfs, leaf_name) = split_normalized_parent(&norm);
                if let Some(dir_fd) = self.dir_cache.get(parent_vfs) {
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
        let (_, entry) = self.resolve_entry_fast(path, true)?;
        let (_, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("stat")
        })?;
        Ok(host_meta_to_vfs_stat(&meta))
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        #[cfg(unix)]
        if self.last_probe.is_none() && self.dir_cache.is_active() {
            let norm = normalize_path_cow(path)?;
            if norm != "/" {
                let (parent_vfs, leaf_name) = split_normalized_parent(&norm);
                if let Some(dir_fd) = self.dir_cache.get(parent_vfs) {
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
        let (_, entry) = self.resolve_entry_fast(path, false)?;
        let (_, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("lstat")
        })?;
        Ok(host_meta_to_vfs_stat(&meta))
    }

    fn exists(&mut self, path: &str) -> bool {
        self.resolve_entry_fast(path, true)
            .map(|(_, e)| e.is_some())
            .unwrap_or(false)
    }

    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        Err(Self::ro_err(path, "unlink"))
    }

    fn rm(&mut self, path: &str, _opts: RmOptions) -> VfsResult<()> {
        Err(Self::ro_err(path, "rm"))
    }

    fn rename(&mut self, old_path: &str, _new_path: &str) -> VfsResult<()> {
        Err(Self::ro_err(old_path, "rename"))
    }

    fn copy_file(&mut self, _src: &str, dst: &str) -> VfsResult<()> {
        Err(Self::ro_err(dst, "copyFile"))
    }

    fn copy_file_reflink(&mut self, _src: &str, dst: &str) -> VfsResult<u64> {
        Err(Self::ro_err(dst, "copyFileReflink"))
    }

    fn copy_file_range(
        &mut self,
        _src: &str,
        _src_off: u64,
        dst: &str,
        _dst_off: u64,
        _len: u64,
    ) -> VfsResult<u64> {
        Err(Self::ro_err(dst, "copyFileRange"))
    }

    fn chmod(&mut self, path: &str, _mode: u32) -> VfsResult<()> {
        Err(Self::ro_err(path, "chmod"))
    }

    fn utimes(&mut self, path: &str, _atime_ms: i64, _mtime_ms: i64) -> VfsResult<()> {
        Err(Self::ro_err(path, "utimes"))
    }

    fn symlink(&mut self, _target: &str, link_path: &str) -> VfsResult<()> {
        Err(Self::ro_err(link_path, "symlink"))
    }

    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        let (norm, entry) = self.resolve_entry_fast(path, false)?;
        let (host_path, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readlink")
        })?;
        if !meta.file_type().is_symlink() {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "invalid argument (not a symlink)")
                    .with_path(path)
                    .with_syscall("readlink"),
            );
        }
        let target = fs::read_link(&host_path)?;
        // Enforce confinement on readlink just like OverlayVfs
        let _ = self.resolve_lower_symlink_to_vfs(&host_path, &norm)?;
        Ok(target.to_string_lossy().into_owned())
    }

    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        let (resolved, entry) = self.resolve_entry_fast(path, true)?;
        if entry.is_none() {
            return Err(
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(path)
                    .with_syscall("realpath"),
            );
        }
        Ok(resolved)
    }

    fn link(&mut self, _existing_path: &str, new_path: &str) -> VfsResult<()> {
        Err(Self::ro_err(new_path, "link"))
    }

    fn begin_tx(&mut self) -> VfsResult<()> {
        Ok(())
    }

    fn commit_tx(&mut self) -> VfsResult<()> {
        Ok(())
    }

    fn rollback_tx(&mut self) -> VfsResult<()> {
        Ok(())
    }

    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        let id = Uuid::new_v4().to_string();
        let info = SnapshotInfo {
            id: id.clone(),
            name: name.map(str::to_string),
            rev: 0,
            created_at: now_ms(),
            node_count: 0,
        };
        self.snapshots.insert(id, info.clone());
        Ok(info)
    }

    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        let mut out: Vec<SnapshotInfo> = self.snapshots.values().cloned().collect();
        out.sort_by_key(|s| s.created_at);
        Ok(out)
    }

    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        if !self.snapshots.contains_key(snapshot_id) {
            return Err(VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {snapshot_id}"),
            )
            .with_syscall("rollback"));
        }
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
            )
            .with_syscall("diff"));
        }
        if let Some(to_id) = to_snapshot_id
            && !self.snapshots.contains_key(to_id)
        {
            return Err(VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {to_id}"),
            )
            .with_syscall("diff"));
        }
        Ok(Vec::new())
    }

    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        if self.snapshots.remove(snapshot_id).is_none() {
            return Err(VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {snapshot_id}"),
            )
            .with_syscall("deleteSnapshot"));
        }
        Ok(())
    }

    fn get_rev(&mut self) -> VfsResult<i64> {
        Ok(0)
    }

    fn get_changes_since(&mut self, _rev: i64) -> VfsResult<Vec<VfsChange>> {
        Ok(Vec::new())
    }

    fn gc(&mut self) -> VfsResult<GcResult> {
        Ok(GcResult {
            removed_blobs: 0,
            freed_bytes: 0,
        })
    }

    fn may_have_cross_mount_symlinks(&self) -> bool {
        // Every host symlink inside `HostRoVfs` is strictly confined to `lower_dir_real`.
        false
    }

    fn is_symlink_confined_to_prefix(&self, norm_prefix: &str) -> bool {
        norm_prefix == "/"
    }

    fn supports_inode(&self) -> bool {
        true
    }

    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        let (ino, _) = self.open_inode_with_stat(path, follow_last, false, false)?;
        Ok(ino)
    }

    fn open_inode_with_mode(
        &mut self,
        path: &str,
        follow_last: bool,
        read: bool,
        write: bool,
    ) -> VfsResult<i64> {
        let (ino, _) = self.open_inode_with_stat(path, follow_last, read, write)?;
        Ok(ino)
    }

    fn open_inode_with_stat(
        &mut self,
        path: &str,
        follow_last: bool,
        _read: bool,
        write: bool,
    ) -> VfsResult<(i64, VfsStat)> {
        if write {
            self.last_probe = None;
            return Err(Self::ro_err(path, "openInode"));
        }
        #[cfg(unix)]
        if self.last_probe.is_none() {
            let norm = normalize_path_cow(path)?;
            if let Some(attempt) = self.try_open_direct_fast(&norm, path)? {
                match attempt {
                    HostOpenAttempt::Opened(file, meta) => {
                        let st = host_meta_to_vfs_stat(&meta);
                        let entry = if meta.is_dir() {
                            let norm_owned = norm.into_owned();
                            if self.dir_cache.is_active() {
                                self.dir_cache.insert(norm_owned.clone(), file.into());
                            }
                            OpenRoInode {
                                path: Some(norm_owned),
                                follow_last,
                                file: None,
                            }
                        } else {
                            OpenRoInode {
                                path: None,
                                follow_last,
                                file: Some(file),
                            }
                        };
                        let id = self.alloc_open_inode(entry);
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
        let (norm, entry) = self.resolve_entry_fast(path, follow_last)?;
        let (host_path, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("openInode")
        })?;
        let (file, final_meta) = if meta.is_file() {
            let (f, m) = open_host_file_safe(&host_path, path)?;
            (Some(f), m)
        } else {
            #[cfg(unix)]
            if meta.is_dir()
                && self.dir_cache.is_active()
                && self.dir_cache.get(&norm).is_none()
                && let Ok(dir_fd) = open_host_dir_fd_safe(&host_path)
            {
                self.dir_cache.insert(norm.clone(), dir_fd);
            }
            (None, meta)
        };
        let st = host_meta_to_vfs_stat(&final_meta);
        let id = self.alloc_open_inode(OpenRoInode {
            path: if file.is_some() { None } else { Some(norm) },
            follow_last,
            file,
        });
        Ok((id, st))
    }

    fn close_inode(&mut self, ino: i64) {
        if let Some(idx) = ino.checked_sub(1).and_then(|v| usize::try_from(v).ok())
            && let Some(slot) = self.open_inodes.get_mut(idx)
            && slot.take().is_some()
        {
            self.free_inode_slots.push(idx);
        }
    }

    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        let entry = self.get_open_inode(ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid ro inode: {ino}"))
                .with_syscall("statInode")
        })?;
        if let Some(f) = &entry.file {
            let meta = f.metadata()?;
            Ok(host_meta_to_vfs_stat(&meta))
        } else {
            let p = entry.path.clone().unwrap_or_default();
            let fl = entry.follow_last;
            if fl { self.stat(&p) } else { self.lstat(&p) }
        }
    }

    fn stat_inode_shared(&self, ino: i64) -> VfsResult<Option<VfsStat>> {
        let entry = self.get_open_inode(ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid ro inode: {ino}"))
                .with_syscall("statInode")
        })?;
        if let Some(f) = entry.file.as_ref() {
            let meta = f.metadata()?;
            Ok(Some(host_meta_to_vfs_stat(&meta)))
        } else {
            Ok(None)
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
        let entry = self.get_open_inode_mut(ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid ro inode: {ino}"))
                .with_syscall("readInodeAt")
        })?;
        if let Some(f) = entry.file.as_mut() {
            return read_os_file_at_into(f, offset, dst);
        }
        let p = entry.path.clone().unwrap_or_default();
        self.read_at_into(&p, offset, dst)
    }

    fn read_inode_at_into_shared(
        &self,
        ino: i64,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        let entry = self.get_open_inode(ino).ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid ro inode: {ino}"))
                .with_syscall("readInodeAt")
        })?;
        if let Some(f) = entry.file.as_ref() {
            return Ok(Some(read_os_file_at_into_shared(f, offset, dst)?));
        }
        Ok(None)
    }

    fn stat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        #[cfg(unix)]
        if self.dir_cache.is_active() {
            let norm = normalize_path_cow(path)?;
            if norm != "/" {
                let (parent_vfs, leaf_name) = split_normalized_parent(&norm);
                if let Some(dir_fd) = self.dir_cache.get(parent_vfs) {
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
        let (_, entry) = self.resolve_entry(path, true)?;
        let (_, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("stat")
        })?;
        Ok(Some(host_meta_to_vfs_stat(&meta)))
    }

    fn lstat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        #[cfg(unix)]
        if self.dir_cache.is_active() {
            let norm = normalize_path_cow(path)?;
            if norm != "/" {
                let (parent_vfs, leaf_name) = split_normalized_parent(&norm);
                if let Some(dir_fd) = self.dir_cache.get(parent_vfs) {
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
        let (_, entry) = self.resolve_entry(path, false)?;
        let (_, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("lstat")
        })?;
        Ok(Some(host_meta_to_vfs_stat(&meta)))
    }

    fn exists_shared(&self, path: &str) -> Option<bool> {
        Some(
            self.resolve_entry(path, true)
                .map(|(_, e)| e.is_some())
                .unwrap_or(false),
        )
    }

    fn readdir_shared(&self, path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        let (_, entry) = self.resolve_entry(path, true)?;
        let (host_path, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readdir")
        })?;
        if !meta.is_dir() {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                .with_path(path)
                .with_syscall("readdir"));
        }
        let mut out = Vec::new();
        for dent in fs::read_dir(&host_path)? {
            let Ok(dent) = dent else { continue };
            let name = match dent.file_name().into_string() {
                Ok(s) => s,
                Err(os) => os.to_string_lossy().into_owned(),
            };
            let ft = match dent.file_type() {
                Ok(t) if t.is_symlink() => FileType::Symlink,
                Ok(t) if t.is_dir() => FileType::Dir,
                Ok(t) if t.is_file() => FileType::File,
                Ok(_) => continue,
                Err(_) => match fs::symlink_metadata(dent.path()) {
                    Ok(m) if is_supported_host_meta(&m) => host_meta_to_file_type(&m),
                    _ => continue,
                },
            };
            #[cfg(unix)]
            let ino = dent.ino() as i64;
            #[cfg(not(unix))]
            let ino = 0i64;
            out.push(VfsDirent {
                name,
                file_type: ft,
                ino,
            });
        }
        out.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(Some(out))
    }

    fn readlink_shared(&self, path: &str) -> VfsResult<Option<String>> {
        let (norm, entry) = self.resolve_entry(path, false)?;
        let (host_path, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readlink")
        })?;
        if !meta.file_type().is_symlink() {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "invalid argument (not a symlink)")
                    .with_path(path)
                    .with_syscall("readlink"),
            );
        }
        let target = fs::read_link(&host_path)?;
        let _ = self.resolve_lower_symlink_to_vfs(&host_path, &norm)?;
        Ok(Some(target.to_string_lossy().into_owned()))
    }

    fn read_at_into_shared(
        &self,
        path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        let (_, entry) = self.resolve_entry(path, true)?;
        let (host_path, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readAt")
        })?;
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
        let (f, _) = open_host_file_safe(&host_path, path)?;
        Ok(Some(read_os_file_at_into_shared(&f, offset, dst)?))
    }

    fn read_file_shared(&self, path: &str) -> VfsResult<Option<Vec<u8>>> {
        let (_, entry) = self.resolve_entry(path, true)?;
        let (host_path, meta) = entry.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                .with_path(path)
                .with_syscall("readFile")
        })?;
        if meta.is_dir() {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readFile"),
            );
        }
        Ok(Some(read_host_file_safe(&host_path, path)?))
    }

    fn probe_path_shared(
        &self,
        norm_path: &str,
        follow_last: bool,
    ) -> VfsResult<Option<PathResolveOutcome>> {
        #[cfg(unix)]
        if norm_path != "/" && self.dir_cache.is_active() {
            let (parent_vfs, leaf_name) = split_normalized_parent(norm_path);
            if let Some(dir_fd) = self.dir_cache.get(parent_vfs) {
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
        match self.probe_single_pass(norm_path, follow_last)? {
            RoProbeResult::Entry { meta, .. } => Ok(Some(PathResolveOutcome::Direct {
                stat: Some(host_meta_to_vfs_stat(&meta)),
            })),
            RoProbeResult::Missing => Ok(Some(PathResolveOutcome::Direct { stat: None })),
            RoProbeResult::Symlink {
                link_path,
                target,
                remaining,
            } => Ok(Some(PathResolveOutcome::Symlink {
                link_path,
                target,
                remaining,
                mount_local: true,
            })),
            RoProbeResult::NotDir { at_path } => Ok(Some(PathResolveOutcome::NotDir { at_path })),
        }
    }

    fn read_at_into_probed_shared(
        &self,
        norm_path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        let host_path = self.to_lower_path_checked(norm_path)?;
        let (f, meta) = open_host_file_safe(&host_path, norm_path)?;
        if dst.is_empty() || offset >= meta.len() {
            return Ok(Some(0));
        }
        Ok(Some(read_os_file_at_into_shared(&f, offset, dst)?))
    }

    fn read_file_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<u8>>> {
        let host_path = self.to_lower_path_checked(norm_path)?;
        Ok(Some(read_host_file_safe(&host_path, norm_path)?))
    }

    fn readdir_probed_shared(&self, norm_path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        let host_path = self.to_lower_path_checked(norm_path)?;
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
        Ok(Some(Self::read_host_dir_entries(&host_path)?))
    }

    fn get_rev_shared(&self) -> VfsResult<Option<i64>> {
        Ok(Some(0))
    }

    fn write_inode_at(&mut self, ino: i64, _offset: u64, _data: &[u8]) -> VfsResult<usize> {
        Err(Self::ro_err(&format!("<ino:{ino}>"), "writeInodeAt"))
    }

    fn append_inode(&mut self, ino: i64, _data: &[u8]) -> VfsResult<usize> {
        Err(Self::ro_err(&format!("<ino:{ino}>"), "appendInode"))
    }

    fn truncate_inode(&mut self, ino: i64, _length: u64) -> VfsResult<()> {
        Err(Self::ro_err(&format!("<ino:{ino}>"), "truncateInode"))
    }

    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        let path = self
            .get_open_inode(ino)
            .and_then(|e| e.path.clone())
            .ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                    .with_syscall("readdirInode")
            })?;
        self.readdir(&path)
    }

    fn probe_path(&mut self, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> {
        #[cfg(unix)]
        if norm_path != "/" && self.dir_cache.is_active() {
            let (parent_vfs, leaf_name) = split_normalized_parent(norm_path);
            if let Some(dir_fd) = self.dir_cache.get(parent_vfs) {
                match fstatat_host_direct(dir_fd, leaf_name, follow_last, norm_path)? {
                    HostStatAttempt::Stat(st) => {
                        self.last_probe = None;
                        return Ok(PathResolveOutcome::Direct { stat: Some(st) });
                    }
                    HostStatAttempt::NotFound => {
                        self.last_probe = None;
                        return Ok(PathResolveOutcome::Direct { stat: None });
                    }
                    HostStatAttempt::Fallback => {}
                }
            }
        }
        match self.probe_single_pass(norm_path, follow_last)? {
            RoProbeResult::Entry { host_path, meta } => {
                let st = host_meta_to_vfs_stat(&meta);
                self.last_probe = Some((norm_path.to_string(), follow_last, Some((host_path, meta))));
                Ok(PathResolveOutcome::Direct { stat: Some(st) })
            }
            RoProbeResult::Missing => {
                self.last_probe = Some((norm_path.to_string(), follow_last, None));
                Ok(PathResolveOutcome::Direct { stat: None })
            }
            RoProbeResult::Symlink {
                link_path,
                target,
                remaining,
            } => {
                self.last_probe = None;
                Ok(PathResolveOutcome::Symlink {
                    link_path,
                    target,
                    remaining,
                    mount_local: true,
                })
            }
            RoProbeResult::NotDir { at_path } => {
                self.last_probe = None;
                Ok(PathResolveOutcome::NotDir { at_path })
            }
        }
    }

    #[inline]
    fn reset_probe_hint(&mut self) {
        self.last_probe = None;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_inode_rejects_write_mode_with_erofs() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("note.txt"), b"readonly").unwrap();
        let mut vfs = HostRoVfs::new(dir.path()).unwrap();

        let err_stat = vfs
            .open_inode_with_stat("/note.txt", false, false, true)
            .unwrap_err();
        assert_eq!(err_stat.code, VfsErrorCode::Erofs);

        let err_mode = vfs
            .open_inode_with_mode("/note.txt", false, true, true)
            .unwrap_err();
        assert_eq!(err_mode.code, VfsErrorCode::Erofs);

        let (ino, st) = vfs
            .open_inode_with_stat("/note.txt", false, true, false)
            .unwrap();
        assert_eq!(st.size, 8);
        assert_eq!(vfs.read_inode_at(ino, 0, 16).unwrap(), b"readonly");
        vfs.close_inode(ino);
    }
}
