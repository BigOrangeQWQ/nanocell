use std::collections::{BTreeMap, BTreeSet};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use nanocell_vfs::{
    AuditCallback, FileType, FsAccessLevel, FsAuditEvent, FsPolicyRule, MkdirOptions, Vfs,
    VfsError, VfsErrorCode, VfsStat, VirtualDeviceInstance, VirtualDeviceOpenFlags,
    VirtualDeviceRegistry, VirtualDeviceSpec, VirtualDeviceType, VirtualDirEntryType,
    WriteFileOptions, join_path, normalize_path,
};
use tokio::sync::oneshot;
use wasmtime::component::{
    Access, Accessor, Destination, FutureReader, HasData, Linker, Resource, ResourceTable, Source,
    StreamConsumer, StreamProducer, StreamReader, StreamResult, VecBuffer,
};
use wasmtime::{AsContextMut, StoreContextMut};
use wasmtime_wasi::p3::bindings::clocks::system_clock::Instant as WasiInstant;

use crate::pipes::{BoundedCapture, BytePipe};

pub const DEFAULT_MAX_OPEN_HANDLES: usize = 256;
const STREAM_CHUNK_SIZE: usize = 64 * 1024;
/// Maximum initial file size for single-shot inline `read_via_stream` reads (avoids trailing
/// EOF WASI ABI round-trips, `oneshot` allocation, and extra `vfs` mutex locks on small files).
const SMALL_FILE_INLINE_MAX: u64 = 64 * 1024;

pub mod bindings {
    wasmtime::component::bindgen!({
        path: "wit/fs",
        world: "nanocell:fs/custom-fs@0.1.0",
        imports: {
            "wasi:filesystem/types.[method]descriptor.read-via-stream": store | trappable,
            "wasi:filesystem/types.[method]descriptor.write-via-stream": store | trappable,
            "wasi:filesystem/types.[method]descriptor.append-via-stream": store | trappable,
            "wasi:filesystem/types.[method]descriptor.read-directory": store | trappable,
            default: trappable,
        },
        with: {
            "wasi:clocks/types": wasmtime_wasi::p3::bindings::clocks::types,
            "wasi:clocks/system-clock": wasmtime_wasi::p3::bindings::clocks::system_clock,
            "wasi:filesystem/types.descriptor": super::NanocellDescriptor,
        },
        require_store_data_send: true,
    });
}

use bindings::wasi::filesystem::preopens;
use bindings::wasi::filesystem::types::{
    self, Advice, DescriptorFlags, DescriptorStat, DescriptorType, DirectoryEntry, ErrorCode,
    Filesize, MetadataHashValue, NewTimestamp, OpenFlags, PathFlags,
};

/// Shared synchronous VFS handle backed by [`nanocell_vfs::VfsRwLock`], supporting both
/// backwards-compatible exclusive `.lock()` (write lock) and concurrent `.read()` (shared read lock).
pub type SharedVfs = Arc<nanocell_vfs::VfsRwLock<Box<dyn Vfs>>>;

/// Wrap a boxed [`Vfs`] in a [`SharedVfs`] (`Arc<VfsRwLock<Box<dyn Vfs>>>`).
pub fn new_shared_vfs(vfs: Box<dyn Vfs>) -> SharedVfs {
    Arc::new(nanocell_vfs::VfsRwLock::new(vfs))
}

/// Explicit policy checker for `/dev/*` virtual devices (ignoring `defaultAccess`),
/// returning `Err(VfsErrorCode::Eacces | VfsErrorCode::Erofs)` when explicitly blocked.
pub type DevicePolicyChecker =
    Arc<dyn Fn(&str, bool) -> Result<(), VfsErrorCode> + Send + Sync>;

/// Build a shared [`DevicePolicyChecker`] from explicit `FsPolicyRule`s (longest-prefix match
/// on `/dev/*`, ignoring `defaultAccess` so virtual devices stay usable unless explicitly blocked).
pub fn build_device_policy_checker(
    rules: Vec<FsPolicyRule>,
    on_audit: Option<AuditCallback>,
) -> DevicePolicyChecker {
    // Keep only rules that can match `/dev/*` so typical policies with no `/dev` rules
    // hit the O(1) empty fast path instead of scanning all VFS rules per device access.
    let mut normalized_rules: Vec<(String, FsAccessLevel)> = rules
        .into_iter()
        .filter_map(|rule| normalize_path(&rule.prefix).ok().map(|rp| (rp, rule.access)))
        .filter(|(rp, _)| rp == "/" || rp == "/dev" || rp.starts_with("/dev/"))
        .collect();
    // Stable sort descending by normalized prefix length so the first match is longest-prefix.
    normalized_rules.sort_by(|a, b| b.0.len().cmp(&a.0.len()));

    Arc::new(move |device_path: &str, write: bool| {
        if normalized_rules.is_empty() {
            return Ok(());
        }
        let norm = normalize_path(device_path).map_err(|e| e.code)?;
        let matched = normalized_rules.iter().find_map(|(rp, access)| {
            let is_match = norm == *rp
                || rp == "/"
                || (norm.len() > rp.len()
                    && norm.starts_with(rp.as_str())
                    && norm.as_bytes()[rp.len()] == b'/');
            is_match.then_some(*access)
        });
        if let Some(access) = matched {
            match access {
                FsAccessLevel::Deny => {
                    if let Some(cb) = &on_audit {
                        cb(FsAuditEvent {
                            ts: nanocell_vfs::types::now_ms(),
                            kind: "fs.deny".to_string(),
                            path: norm.clone(),
                            op: if write { "deviceWrite" } else { "deviceRead" }.to_string(),
                            reason: "denied by explicit device policy".to_string(),
                        });
                    }
                    return Err(VfsErrorCode::Eacces);
                }
                FsAccessLevel::Ro if write => {
                    if let Some(cb) = &on_audit {
                        cb(FsAuditEvent {
                            ts: nanocell_vfs::types::now_ms(),
                            kind: "fs.deny".to_string(),
                            path: norm.clone(),
                            op: "deviceWrite".to_string(),
                            reason: "read-only device policy".to_string(),
                        });
                    }
                    return Err(VfsErrorCode::Erofs);
                }
                _ => {}
            }
        }
        Ok(())
    })
}

/// Per-process stdio + extra `/dev/fd/<n>` pipe endpoints wired into WASI `devfs`.
#[derive(Clone, Default)]
pub struct ProcessDevIo {
    pub stdin_pipe: Option<BytePipe>,
    pub stdout_pipe: Option<BytePipe>,
    pub stderr_pipe: Option<BytePipe>,
    pub stdout_capture: Option<BoundedCapture>,
    pub stderr_capture: Option<BoundedCapture>,
    /// Inherited `/dev/fd/<n>` pipes: `(fd -> (pipe, is_write_mode))`.
    pub extra_fds: BTreeMap<u32, (BytePipe, bool)>,
}

pub enum DescriptorBacking {
    Vfs {
        ino: Option<i64>,
        /// Cached POSIX file type (invariant for an open inode handle).
        file_type: Option<FileType>,
        /// Initial file size when opened read-only without `WRITE`/`TRUNCATE` flags.
        read_only_size: Option<u64>,
    },
    VirtualDir,
    Device {
        instance: Arc<Mutex<Box<dyn VirtualDeviceInstance>>>,
        dev_type: VirtualDeviceType,
        size: u64,
    },
    Pipe {
        pipe: BytePipe,
        writable: bool,
        dev_type: VirtualDeviceType,
        /// `false` for descriptors borrowing process stdio or spliced `/dev/fd/<n>` pipes,
        /// whose lifecycle is owned by the process rather than individual `open("/dev/...")` handles.
        owned: bool,
    },
    StdioCapture {
        capture: BoundedCapture,
    },
}

pub struct NanocellDescriptor {
    pub path: String,
    pub flags: DescriptorFlags,
    pub backing: DescriptorBacking,
    vfs: SharedVfs,
    open_counter: Arc<AtomicUsize>,
}

impl Drop for NanocellDescriptor {
    fn drop(&mut self) {
        self.open_counter.fetch_sub(1, Ordering::Relaxed);
        match &self.backing {
            DescriptorBacking::Vfs { ino: Some(ino), .. } => {
                if let Ok(mut g) = self.vfs.lock() {
                    g.close_inode(*ino);
                }
            }
            DescriptorBacking::Device { instance, .. } => {
                if let Ok(mut inst) = instance.lock() {
                    inst.close();
                }
            }
            DescriptorBacking::Pipe {
                pipe,
                writable,
                owned,
                ..
            } => {
                if *owned {
                    if *writable {
                        pipe.close_write();
                    } else {
                        pipe.close_read();
                    }
                }
            }
            DescriptorBacking::VirtualDir
            | DescriptorBacking::Vfs { ino: None, .. }
            | DescriptorBacking::StdioCapture { .. } => {}
        }
    }
}

pub struct NanocellFsState {
    pub vfs: SharedVfs,
    pub devices: Arc<VirtualDeviceRegistry>,
    pub dev_io: ProcessDevIo,
    pub device_policy: Option<DevicePolicyChecker>,
    pub cwd: String,
    pub env: Vec<(String, String)>,
    /// When `true`, the guest component honors `wasi:cli/environment.get-initial-cwd` and
    /// calls `chdir(initial_cwd)` at startup, so `get_directories()` exposes only `/`
    /// with zero preopen prefix collisions.
    pub single_root_preopen: bool,
    pub max_open_handles: usize,
    pub open_counter: Arc<AtomicUsize>,
    pub peak_open_handles: Arc<AtomicUsize>,
}

impl NanocellFsState {
    pub fn new(
        vfs: SharedVfs,
        devices: Arc<VirtualDeviceRegistry>,
        dev_io: ProcessDevIo,
        device_policy: Option<DevicePolicyChecker>,
        cwd: String,
        env: Vec<(String, String)>,
        max_open_handles: usize,
    ) -> Self {
        if let Ok(mut g) = crate::lock_vfs(&vfs) {
            g.enter_dir_cache_scope();
        }
        Self {
            vfs,
            devices,
            dev_io,
            device_policy,
            cwd,
            env,
            single_root_preopen: false,
            max_open_handles,
            open_counter: Arc::new(AtomicUsize::new(0)),
            peak_open_handles: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn with_single_root_preopen(mut self, enabled: bool) -> Self {
        self.single_root_preopen = enabled;
        self
    }

    fn alloc_descriptor(
        &self,
        path: String,
        flags: DescriptorFlags,
        backing: DescriptorBacking,
    ) -> Result<NanocellDescriptor, ErrorCode> {
        let prev = self.open_counter.fetch_add(1, Ordering::Relaxed);
        if prev >= self.max_open_handles {
            self.open_counter.fetch_sub(1, Ordering::Relaxed);
            return Err(ErrorCode::Quota);
        }
        let cur = prev + 1;
        let _ = self.peak_open_handles.fetch_max(cur, Ordering::Relaxed);
        Ok(NanocellDescriptor {
            path,
            flags,
            backing,
            vfs: Arc::clone(&self.vfs),
            open_counter: Arc::clone(&self.open_counter),
        })
    }

    fn check_device_policy(&self, device_path: &str, write: bool) -> Result<(), ErrorCode> {
        if let Some(checker) = &self.device_policy {
            checker(device_path, write).map_err(vfs_code_to_wasi)?;
        }
        Ok(())
    }

    fn is_device_denied(&self, device_path: &str) -> bool {
        self.device_policy
            .as_ref()
            .is_some_and(|c| c(device_path, false).is_err())
    }
}

impl Drop for NanocellFsState {
    fn drop(&mut self) {
        if let Ok(mut g) = crate::lock_vfs(&self.vfs) {
            g.exit_dir_cache_scope();
        }
    }
}

pub struct NanocellFsView<'a> {
    pub state: &'a mut NanocellFsState,
    pub table: &'a mut ResourceTable,
}

pub struct NanocellFsData;

impl HasData for NanocellFsData {
    type Data<'a> = NanocellFsView<'a>;
}

pub trait HasNanocellFs: Send {
    fn nanocell_fs(&mut self) -> NanocellFsView<'_>;
}

pub fn add_to_linker<T: HasNanocellFs + 'static>(linker: &mut Linker<T>) -> wasmtime::Result<()> {
    types::add_to_linker::<_, NanocellFsData>(linker, T::nanocell_fs)?;
    preopens::add_to_linker::<_, NanocellFsData>(linker, T::nanocell_fs)?;
    Ok(())
}

// ==================== Helpers ====================

fn vfs_code_to_wasi(code: VfsErrorCode) -> ErrorCode {
    match code {
        VfsErrorCode::Enoent => ErrorCode::NoEntry,
        VfsErrorCode::Eexist => ErrorCode::Exist,
        VfsErrorCode::Eisdir => ErrorCode::IsDirectory,
        VfsErrorCode::Enotdir => ErrorCode::NotDirectory,
        VfsErrorCode::Enotempty => ErrorCode::NotEmpty,
        VfsErrorCode::Einval => ErrorCode::Invalid,
        VfsErrorCode::Eacces => ErrorCode::Access,
        VfsErrorCode::Enospc => ErrorCode::InsufficientSpace,
        VfsErrorCode::Eloop => ErrorCode::Loop,
        VfsErrorCode::Erofs => ErrorCode::ReadOnly,
        VfsErrorCode::Enametoolong => ErrorCode::NameTooLong,
        VfsErrorCode::Efbig => ErrorCode::FileTooLarge,
        VfsErrorCode::Enxio => ErrorCode::NoSuchDevice,
        VfsErrorCode::Ebadf => ErrorCode::BadDescriptor,
        VfsErrorCode::Epipe => ErrorCode::Pipe,
        VfsErrorCode::Eintr => ErrorCode::Interrupted,
        VfsErrorCode::Eio => ErrorCode::Io,
    }
}

fn vfs_err_to_wasi(err: VfsError) -> ErrorCode {
    vfs_code_to_wasi(err.code)
}

fn ms_to_instant(ms: i64) -> WasiInstant {
    if ms <= 0 {
        return WasiInstant {
            seconds: 0,
            nanoseconds: 0,
        };
    }
    WasiInstant {
        seconds: ms / 1000,
        nanoseconds: ((ms % 1000) * 1_000_000) as u32,
    }
}

fn resolve_new_timestamp(ts: NewTimestamp, current_ms: i64) -> i64 {
    match ts {
        NewTimestamp::NoChange => current_ms,
        NewTimestamp::Now => nanocell_vfs::types::now_ms(),
        NewTimestamp::Timestamp(inst) => inst
            .seconds
            .saturating_mul(1000)
            .saturating_add((inst.nanoseconds / 1_000_000) as i64),
    }
}

fn file_type_to_wasi(ft: FileType) -> DescriptorType {
    match ft {
        FileType::File => DescriptorType::RegularFile,
        FileType::Dir => DescriptorType::Directory,
        FileType::Symlink => DescriptorType::SymbolicLink,
    }
}

fn dev_type_to_wasi(_dt: VirtualDeviceType) -> DescriptorType {
    // On wasm32-wasip3 (`target_os = "wasi"`), Rust's std `FileType` lacks Unix `is_char_device()`
    // / `is_fifo()`, so tools like `uutils/cat` reject non-regular files with `UnknownFiletype`.
    // Presenting byte devices and virtual `/dev/fd` pipes as `RegularFile` keeps all WASI tools compatible.
    DescriptorType::RegularFile
}

fn dir_entry_type_to_wasi(dt: VirtualDirEntryType) -> DescriptorType {
    match dt {
        VirtualDirEntryType::Directory => DescriptorType::Directory,
        VirtualDirEntryType::CharacterDevice
        | VirtualDirEntryType::Fifo
        | VirtualDirEntryType::RegularFile => DescriptorType::RegularFile,
    }
}

fn vfs_stat_to_wasi(st: &VfsStat) -> DescriptorStat {
    DescriptorStat {
        type_: file_type_to_wasi(st.file_type),
        link_count: st.nlink as u64,
        size: st.size,
        data_access_timestamp: Some(ms_to_instant(st.atime_ms)),
        data_modification_timestamp: Some(ms_to_instant(st.mtime_ms)),
        status_change_timestamp: Some(ms_to_instant(st.ctime_ms)),
    }
}

fn virtual_stat(type_: DescriptorType, link_count: u64, size: u64) -> DescriptorStat {
    let zero = Some(ms_to_instant(0));
    DescriptorStat {
        type_,
        link_count,
        size,
        data_access_timestamp: zero,
        data_modification_timestamp: zero,
        status_change_timestamp: zero,
    }
}

fn vfs_stat_flags(
    vfs: &mut Box<dyn Vfs>,
    path: &str,
    flags: PathFlags,
) -> Result<VfsStat, VfsError> {
    if flags.contains(PathFlags::SYMLINK_FOLLOW) {
        vfs.stat(path)
    } else {
        vfs.lstat(path)
    }
}

/// Returns `true` when `rel` is a clean normalized relative path (`seg1/seg2/...`) with no
/// empty segments, `.` / `..`, NULs, or overlong components (so `base == "/"` simply needs `'/' + rel`).
#[inline]
fn is_clean_relative_path(rel: &str) -> bool {
    let bytes = rel.as_bytes();
    if bytes.is_empty() || bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    let mut depth = 0usize;
    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i <= bytes.len() {
        let b = if i < bytes.len() { bytes[i] } else { b'/' };
        if b == 0 {
            return false;
        }
        if b == b'/' {
            let seg_len = i - seg_start;
            if seg_len == 0 || seg_len > 255 {
                return false;
            }
            if seg_len == 1 && bytes[seg_start] == b'.' {
                return false;
            }
            if seg_len == 2 && bytes[seg_start] == b'.' && bytes[seg_start + 1] == b'.' {
                return false;
            }
            depth += 1;
            if depth > 128 {
                return false;
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    true
}

fn resolve_at(
    view: &NanocellFsView<'_>,
    fd: &Resource<NanocellDescriptor>,
    path: &str,
) -> wasmtime::Result<Result<String, ErrorCode>> {
    let base = &view.table.get(fd)?.path;
    Ok(resolve_rel_path(base, path))
}

#[inline]
fn resolve_clean_into_stack(base: &str, path: &str, stack_buf: &mut [u8; 512]) -> Option<usize> {
    if !is_clean_relative_path(path) {
        return None;
    }
    let base_len = if base == "/" { 0 } else { base.len() };
    let total = base_len + 1 + path.len();
    if total > stack_buf.len() {
        return None;
    }
    if base_len > 0 {
        stack_buf[..base_len].copy_from_slice(base.as_bytes());
    }
    stack_buf[base_len] = b'/';
    stack_buf[base_len + 1..total].copy_from_slice(path.as_bytes());
    Some(total)
}

/// Zero-allocation stack-buffer variant of `with_resolved_at` for operations (`stat_at`,
/// `open_at`, `metadata_hash_at`, `unlink_file_at`, etc.) that only borrow `&str` on the hot path.
fn with_resolved_at_ref<U, R>(
    store: &Accessor<U, NanocellFsData>,
    fd: &Resource<NanocellDescriptor>,
    path: &str,
    f: impl FnOnce(&mut NanocellFsView<'_>, &str) -> wasmtime::Result<Result<R, ErrorCode>>,
) -> wasmtime::Result<Result<R, ErrorCode>> {
    store.with(|mut s| {
        let mut view = s.get();
        let mut stack_buf = [0u8; 512];
        let stack_len = resolve_clean_into_stack(view.table.get(fd)?.path.as_str(), path, &mut stack_buf);
        if let Some(len) = stack_len {
            // SAFETY: `base` and `path` are valid UTF-8 and `'/'` is ASCII.
            let target = unsafe { std::str::from_utf8_unchecked(&stack_buf[..len]) };
            return f(&mut view, target);
        }
        let target = match resolve_at(&view, fd, path)? {
            Ok(t) => t,
            Err(ec) => return Ok(Err(ec)),
        };
        f(&mut view, &target)
    })
}

fn with_resolved_pair_ref<U, R>(
    store: &Accessor<U, NanocellFsData>,
    fd1: &Resource<NanocellDescriptor>,
    path1: &str,
    fd2: &Resource<NanocellDescriptor>,
    path2: &str,
    f: impl FnOnce(&mut NanocellFsView<'_>, &str, &str) -> wasmtime::Result<Result<R, ErrorCode>>,
) -> wasmtime::Result<Result<R, ErrorCode>> {
    store.with(|mut s| {
        let mut view = s.get();
        let mut buf1 = [0u8; 512];
        let mut buf2 = [0u8; 512];
        let len1 = resolve_clean_into_stack(view.table.get(fd1)?.path.as_str(), path1, &mut buf1);
        let len2 = resolve_clean_into_stack(view.table.get(fd2)?.path.as_str(), path2, &mut buf2);
        let owned1 = if len1.is_none() {
            match resolve_at(&view, fd1, path1)? {
                Ok(t) => Some(t),
                Err(ec) => return Ok(Err(ec)),
            }
        } else {
            None
        };
        let owned2 = if len2.is_none() {
            match resolve_at(&view, fd2, path2)? {
                Ok(t) => Some(t),
                Err(ec) => return Ok(Err(ec)),
            }
        } else {
            None
        };
        let t1 = match (len1, owned1.as_deref()) {
            // SAFETY: `base` and `path1` are valid UTF-8 and `'/'` is ASCII.
            (Some(n), _) => unsafe { std::str::from_utf8_unchecked(&buf1[..n]) },
            (None, Some(s)) => s,
            (None, None) => unreachable!("owned1 is populated whenever len1 is None"),
        };
        let t2 = match (len2, owned2.as_deref()) {
            // SAFETY: `base` and `path2` are valid UTF-8 and `'/'` is ASCII.
            (Some(n), _) => unsafe { std::str::from_utf8_unchecked(&buf2[..n]) },
            (None, Some(s)) => s,
            (None, None) => unreachable!("owned2 is populated whenever len2 is None"),
        };
        f(&mut view, t1, t2)
    })
}

fn vfs_by_ino<R>(
    vfs: &SharedVfs,
    ino: Option<i64>,
    path: &str,
    by_ino: impl FnOnce(&mut Box<dyn Vfs>, i64) -> Result<R, VfsError>,
    by_path: impl FnOnce(&mut Box<dyn Vfs>, &str) -> Result<R, VfsError>,
) -> Result<R, VfsError> {
    let mut g = crate::lock_vfs(vfs)?;
    match ino {
        Some(i) => by_ino(&mut g, i),
        None => by_path(&mut g, path),
    }
}

fn vfs_readdir_inode_or_path(
    vfs: &SharedVfs,
    ino: Option<i64>,
    path: &str,
) -> Result<Vec<nanocell_vfs::VfsDirent>, VfsError> {
    let shared = {
        let g = crate::read_vfs(vfs)?;
        g.readdir_shared(path)
    };
    match shared {
        Ok(Some(entries)) => return Ok(entries),
        Ok(None) => {}
        Err(e) if ino.is_some() && e.is_code(VfsErrorCode::Enoent) => {
            // Directory may have been unlinked/renamed after open; fall back to the open inode.
        }
        Err(e) => return Err(e),
    }
    vfs_by_ino(
        vfs,
        ino,
        path,
        |g, i| g.readdir_inode(i),
        |g, p| g.readdir(p),
    )
}

macro_rules! vfs_path_op {
    ($store:expr, $fd:expr, $path:expr, |$g:ident, $target:ident| $body:expr) => {
        with_resolved_at_ref($store, $fd, $path, |view, $target| {
            let mut $g = match crate::lock_vfs(&view.state.vfs) {
                Ok(g) => g,
                Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
            };
            Ok(($body).map_err(vfs_err_to_wasi))
        })
    };
    ($store:expr, $fd1:expr, $p1:expr, $fd2:expr, $p2:expr, |$g:ident, $t1:ident, $t2:ident| $body:expr) => {
        with_resolved_pair_ref($store, $fd1, $p1, $fd2, $p2, |view, $t1, $t2| {
            let mut $g = match crate::lock_vfs(&view.state.vfs) {
                Ok(g) => g,
                Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
            };
            Ok(($body).map_err(vfs_err_to_wasi))
        })
    };
}

fn fnv1a_hash(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn resolve_rel_path(base: &str, rel: &str) -> Result<String, ErrorCode> {
    if rel.is_empty() {
        return Err(ErrorCode::NoEntry);
    }
    if is_clean_relative_path(rel) {
        if base == "/" {
            let mut out = String::with_capacity(1 + rel.len());
            out.push('/');
            out.push_str(rel);
            return Ok(out);
        }
        let mut out = String::with_capacity(base.len() + 1 + rel.len());
        out.push_str(base);
        out.push('/');
        out.push_str(rel);
        return Ok(out);
    }
    if rel.starts_with('/') {
        normalize_path(rel).map_err(vfs_err_to_wasi)
    } else {
        join_path(&[base, rel]).map_err(vfs_err_to_wasi)
    }
}

// ==================== Stream Producers & Consumers ====================

struct ResultSenderGuard(Option<oneshot::Sender<Result<(), ErrorCode>>>);

impl ResultSenderGuard {
    fn new(tx: oneshot::Sender<Result<(), ErrorCode>>) -> Self {
        Self(Some(tx))
    }

    fn send(&mut self, res: Result<(), ErrorCode>) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(res);
        }
    }

    fn finish(&mut self, res: Result<(), ErrorCode>) -> Poll<wasmtime::Result<StreamResult>> {
        self.send(res);
        Poll::Ready(Ok(StreamResult::Dropped))
    }
}

impl Drop for ResultSenderGuard {
    fn drop(&mut self) {
        self.send(Ok(()));
    }
}

fn result_future<U>(
    ctx: &mut StoreContextMut<'_, U>,
    rx: oneshot::Receiver<Result<(), ErrorCode>>,
) -> wasmtime::Result<FutureReader<Result<(), ErrorCode>>> {
    FutureReader::new(ctx, async move { wasmtime::error::Ok(rx.await.unwrap_or(Ok(()))) })
}

fn ready_result_future<U>(
    ctx: &mut StoreContextMut<'_, U>,
    res: Result<(), ErrorCode>,
) -> wasmtime::Result<FutureReader<Result<(), ErrorCode>>> {
    FutureReader::new(ctx, std::future::ready(wasmtime::error::Ok(res)))
}

enum ReadSource {
    Vfs {
        vfs: SharedVfs,
        ino: Option<i64>,
        path: Option<String>,
        offset: u64,
        prefetched: Option<(Vec<u8>, usize)>,
        done: bool,
    },
    Device {
        instance: Arc<Mutex<Box<dyn VirtualDeviceInstance>>>,
        offset: u64,
    },
    Pipe(BytePipe),
}

struct ByteReadProducer {
    src: ReadSource,
    result: ResultSenderGuard,
}

impl<D> StreamProducer<D> for ByteReadProducer {
    type Item = u8;
    type Buffer = VecBuffer<u8>;

    fn poll_produce<'a>(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: StoreContextMut<'a, D>,
        dst: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let me = self.get_mut();
        if matches!(me.src, ReadSource::Vfs { done: true, .. }) {
            return me.result.finish(Ok(()));
        }
        if dst.remaining(&mut store)? == Some(0) {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let mut direct = dst.as_direct(store, STREAM_CHUNK_SIZE);
        let target_slice = direct.remaining()?;
        match &mut me.src {
            ReadSource::Vfs {
                vfs,
                ino,
                path,
                offset,
                prefetched,
                done,
            } => {
                if let Some((buf, pos)) = prefetched {
                    let avail = buf.len() - *pos;
                    let n = avail.min(target_slice.len());
                    target_slice[..n].copy_from_slice(&buf[*pos..*pos + n]);
                    direct.mark_written(n);
                    *pos += n;
                    if *pos >= buf.len() {
                        *prefetched = None;
                    }
                    return Poll::Ready(Ok(StreamResult::Completed));
                }
                let read_len = target_slice.len().min(STREAM_CHUNK_SIZE);
                let buf = &mut target_slice[..read_len];
                let res = crate::vfs_read_inode_or_path(
                    vfs,
                    *ino,
                    path.as_deref().unwrap_or(""),
                    *offset,
                    buf,
                );
                match res {
                    Ok(0) => {
                        *done = true;
                        me.result.finish(Ok(()))
                    }
                    Ok(n) => {
                        direct.mark_written(n);
                        *offset += n as u64;
                        if n < read_len {
                            *done = true;
                            return me.result.finish(Ok(()));
                        }
                        Poll::Ready(Ok(StreamResult::Completed))
                    }
                    Err(e) => {
                        *done = true;
                        me.result.finish(Err(vfs_err_to_wasi(e)))
                    }
                }
            }
            ReadSource::Device { instance, offset } => {
                let res = instance
                    .lock()
                    .map_err(|_| VfsError::new(VfsErrorCode::Eio, "device instance lock poisoned"))
                    .and_then(|mut inst| {
                        inst.read_chunk(*offset, target_slice.len().min(STREAM_CHUNK_SIZE))
                    });
                match res {
                    Ok(bytes) if bytes.is_empty() => me.result.finish(Ok(())),
                    Ok(bytes) => {
                        let n = bytes.len().min(target_slice.len());
                        target_slice[..n].copy_from_slice(&bytes[..n]);
                        direct.mark_written(n);
                        *offset += n as u64;
                        Poll::Ready(Ok(StreamResult::Completed))
                    }
                    Err(e) => me.result.finish(Err(vfs_err_to_wasi(e))),
                }
            }
            ReadSource::Pipe(pipe) => match pipe.poll_read_slice(cx, target_slice) {
                Poll::Ready(Ok(0)) => me.result.finish(Ok(())),
                Poll::Ready(Ok(n)) => {
                    direct.mark_written(n);
                    Poll::Ready(Ok(StreamResult::Completed))
                }
                Poll::Ready(Err(_)) => me.result.finish(Err(ErrorCode::Pipe)),
                Poll::Pending if finish => Poll::Ready(Ok(StreamResult::Cancelled)),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

enum WriteSink {
    Vfs {
        vfs: SharedVfs,
        ino: Option<i64>,
        path: Option<String>,
        offset: Option<u64>, // None = append
    },
    Device(Arc<Mutex<Box<dyn VirtualDeviceInstance>>>),
    Pipe(BytePipe),
    Capture(BoundedCapture),
}

struct ByteWriteConsumer {
    sink: WriteSink,
    result: ResultSenderGuard,
}

impl<D> StreamConsumer<D> for ByteWriteConsumer {
    type Item = u8;

    fn poll_consume(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        store: StoreContextMut<D>,
        src: Source<Self::Item>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let mut src = src.as_direct(store);
        let bytes = src.remaining()?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let n = bytes.len();
        let me = self.get_mut();
        match &mut me.sink {
            WriteSink::Vfs {
                vfs,
                ino,
                path,
                offset,
            } => {
                let res = crate::lock_vfs(vfs).and_then(|mut g| match (*ino, *offset) {
                    (Some(i), Some(off)) => {
                        let r = g.write_inode_at(i, off, bytes);
                        if r.is_ok() {
                            *offset = Some(off + n as u64);
                        }
                        r.map(|_| ())
                    }
                    (Some(i), None) => g.append_inode(i, bytes).map(|_| ()),
                    (None, Some(off)) => {
                        let r = g.write_at(path.as_deref().unwrap_or(""), off, bytes);
                        if r.is_ok() {
                            *offset = Some(off + n as u64);
                        }
                        r.map(|_| ())
                    }
                    (None, None) => g.append_file(path.as_deref().unwrap_or(""), bytes),
                });
                match res {
                    Ok(()) => {
                        src.mark_read(n);
                        Poll::Ready(Ok(StreamResult::Completed))
                    }
                    Err(e) => me.result.finish(Err(vfs_err_to_wasi(e))),
                }
            }
            WriteSink::Device(instance) => {
                let res = instance
                    .lock()
                    .map_err(|_| VfsError::new(VfsErrorCode::Eio, "device instance lock poisoned"))
                    .and_then(|mut inst| inst.write_chunk(bytes));
                match res {
                    Ok(()) => {
                        src.mark_read(n);
                        Poll::Ready(Ok(StreamResult::Completed))
                    }
                    Err(e) => me.result.finish(Err(vfs_err_to_wasi(e))),
                }
            }
            WriteSink::Pipe(pipe) => match pipe.poll_write_slice(cx, bytes) {
                Poll::Ready(Ok(w)) => {
                    src.mark_read(w);
                    Poll::Ready(Ok(StreamResult::Completed))
                }
                Poll::Ready(Err(_)) => me.result.finish(Err(ErrorCode::Pipe)),
                Poll::Pending if finish => Poll::Ready(Ok(StreamResult::Cancelled)),
                Poll::Pending => Poll::Pending,
            },
            WriteSink::Capture(capture) => {
                capture.push(bytes);
                src.mark_read(n);
                Poll::Ready(Ok(StreamResult::Completed))
            }
        }
    }
}

// ==================== WASI 0.3 Preopens & HostDescriptor ====================

impl NanocellFsView<'_> {
    fn push_preopen(
        &mut self,
        out: &mut Vec<(Resource<NanocellDescriptor>, String)>,
        vfs_path: String,
        guest_path: String,
        flags: DescriptorFlags,
        backing: DescriptorBacking,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        match self.state.alloc_descriptor(vfs_path, flags, backing) {
            Ok(desc) => {
                out.push((self.table.push(desc)?, guest_path));
                Ok(Ok(()))
            }
            Err(ec) => Ok(Err(ec)),
        }
    }

    fn push_vfs_preopen(
        &mut self,
        out: &mut Vec<(Resource<NanocellDescriptor>, String)>,
        vfs_path: String,
        guest_path: String,
        flags: DescriptorFlags,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        let ino = crate::lock_vfs(&self.state.vfs)
            .ok()
            .and_then(|mut g| g.open_inode(&vfs_path, true).ok());
        self.push_preopen(
            out,
            vfs_path,
            guest_path,
            flags,
            DescriptorBacking::Vfs {
                ino,
                file_type: None,
                read_only_size: None,
            },
        )
    }
}

impl preopens::Host for NanocellFsView<'_> {
    fn get_directories(
        &mut self,
    ) -> wasmtime::Result<Vec<(Resource<NanocellDescriptor>, String)>> {
        let dir_flags =
            DescriptorFlags::READ | DescriptorFlags::WRITE | DescriptorFlags::MUTATE_DIRECTORY;
        let mut out = Vec::with_capacity(1);
        if self.state.single_root_preopen || self.state.cwd == "/" {
            self.push_vfs_preopen(&mut out, "/".to_string(), "/".to_string(), dir_flags)?
                .map_err(|e| wasmtime::format_err!("preopen /: {e:?}"))?;
            return Ok(out);
        }
        let cwd = normalize_path(&self.state.cwd).unwrap_or_else(|_| "/".to_string());
        if cwd == "/" {
            self.push_vfs_preopen(&mut out, "/".to_string(), "/".to_string(), dir_flags)?
                .map_err(|e| wasmtime::format_err!("preopen /: {e:?}"))?;
            return Ok(out);
        }

        // Legacy fallback for WASI components that do not import `wasi:cli/environment.get-initial-cwd`:
        // expose `.` -> cwd, plus top-level VFS entries (dirs, files, symlinks), fallback roots
        // (`cwd`, `/usr/bin`, `$HOME`, `$TMPDIR`), and devfs roots (`/dev`).
        self.push_vfs_preopen(&mut out, cwd.clone(), ".".to_string(), dir_flags)?
            .map_err(|e| wasmtime::format_err!("preopen cwd: {e:?}"))?;

        let mut added = BTreeSet::new();
        let top_entries: Vec<String> = crate::vfs_readdir(&self.state.vfs, "/")
            .unwrap_or_default()
            .into_iter()
            .map(|e| format!("/{}", e.name))
            .collect();
        for abs in top_entries {
            if added.insert(abs.clone()) {
                let _ = self.push_vfs_preopen(&mut out, abs.clone(), abs, dir_flags)?;
            }
        }

        let env_dir = |key: &str| {
            self.state
                .env
                .iter()
                .find_map(|(k, v)| (k == key).then_some(v.clone()))
        };
        let home_env = env_dir("HOME");
        let tmpdir_env = env_dir("TMPDIR");
        let fallback_roots = [cwd.as_str(), "/usr/bin", "/tmp"]
            .into_iter()
            .chain(home_env.as_deref())
            .chain(tmpdir_env.as_deref());
        for root_path in fallback_roots {
            if let Some(top_seg) = root_path.trim_start_matches('/').split('/').next()
                && !top_seg.is_empty()
            {
                let top_abs = format!("/{top_seg}");
                if added.insert(top_abs.clone()) {
                    let _ = self.push_vfs_preopen(&mut out, top_abs.clone(), top_abs, dir_flags)?;
                }
            }
        }

        for top_dev in self.state.devices.top_level_dirs() {
            if !self.state.is_device_denied(&top_dev) && added.insert(top_dev.clone()) {
                let _ = self.push_preopen(
                    &mut out,
                    top_dev.clone(),
                    top_dev,
                    DescriptorFlags::READ | DescriptorFlags::WRITE,
                    DescriptorBacking::VirtualDir,
                )?;
            }
        }

        Ok(out)
    }
}

impl types::Host for NanocellFsView<'_> {}

impl types::HostDescriptor for NanocellFsView<'_> {
    fn drop(&mut self, rep: Resource<NanocellDescriptor>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

enum TargetKind {
    ProcessDevFd,
    Device(Arc<dyn VirtualDeviceSpec>),
    VirtualDir,
    Vfs,
}

fn classify_target(state: &NanocellFsState, target: &str) -> TargetKind {
    if !state.devices.has_non_dev_paths() && target != "/dev" && !target.starts_with("/dev/") {
        return TargetKind::Vfs;
    }
    if target
        .strip_prefix("/dev/fd/")
        .and_then(|rest| rest.parse::<u32>().ok())
        .is_some_and(|fd_num| state.dev_io.extra_fds.contains_key(&fd_num))
    {
        TargetKind::ProcessDevFd
    } else if let Some(spec) = state.devices.get(target) {
        TargetKind::Device(spec)
    } else if state.devices.is_directory(target) {
        TargetKind::VirtualDir
    } else {
        TargetKind::Vfs
    }
}

fn stdio_out_backing(
    pipe: &Option<BytePipe>,
    capture: &Option<BoundedCapture>,
) -> Option<DescriptorBacking> {
    if let Some(p) = pipe {
        Some(DescriptorBacking::Pipe {
            pipe: p.clone(),
            writable: true,
            dev_type: VirtualDeviceType::CharacterDevice,
            owned: false,
        })
    } else {
        capture.as_ref().map(|c| DescriptorBacking::StdioCapture {
            capture: c.clone(),
        })
    }
}

/// Try opening a live per-process stdio or `/dev/fd/<n>` pipe backing.
fn try_open_process_dev_io(state: &NanocellFsState, target: &str) -> Option<DescriptorBacking> {
    if !target.starts_with("/dev/") {
        return None;
    }
    match target {
        "/dev/stdin" | "/dev/fd/0" => state.dev_io.stdin_pipe.as_ref().map(|pipe| {
            DescriptorBacking::Pipe {
                pipe: pipe.clone(),
                writable: false,
                dev_type: VirtualDeviceType::CharacterDevice,
                owned: false,
            }
        }),
        "/dev/stdout" | "/dev/fd/1" => {
            stdio_out_backing(&state.dev_io.stdout_pipe, &state.dev_io.stdout_capture)
        }
        "/dev/stderr" | "/dev/fd/2" => {
            stdio_out_backing(&state.dev_io.stderr_pipe, &state.dev_io.stderr_capture)
        }
        _ => target
            .strip_prefix("/dev/fd/")
            .and_then(|rest| rest.parse::<u32>().ok())
            .and_then(|fd_num| state.dev_io.extra_fds.get(&fd_num))
            .map(|(pipe, writable)| DescriptorBacking::Pipe {
                pipe: pipe.clone(),
                writable: *writable,
                dev_type: VirtualDeviceType::Fifo,
                owned: false,
            }),
    }
}

impl<U> types::HostDescriptorWithStore<U> for NanocellFsData {
    fn read_via_stream(
        mut store: Access<U, Self>,
        fd: Resource<NanocellDescriptor>,
        offset: Filesize,
    ) -> wasmtime::Result<(StreamReader<u8>, FutureReader<Result<(), ErrorCode>>)> {
        enum ReadStart {
            Inline(Vec<u8>),
            Stream(ReadSource),
            Empty,
        }

        let start_res: Result<ReadStart, ErrorCode> = {
            let view = store.get();
            let desc = view.table.get(&fd)?;
            match &desc.backing {
                DescriptorBacking::Vfs {
                    ino,
                    file_type,
                    read_only_size,
                } => {
                    if *file_type == Some(FileType::Dir) {
                        Err(ErrorCode::IsDirectory)
                    } else if let Some(sz) = *read_only_size
                        && sz <= SMALL_FILE_INLINE_MAX
                    {
                        // Single-shot fast path for small read-only files (<= 64 KiB):
                        // probe `remaining + 1` bytes in one VFS lock so `n < probe_len` proves
                        // true EOF even under concurrent writes, delivering data + EOF in one
                        // WASI ABI round-trip without `oneshot::channel` or `Future` polling.
                        if offset >= sz {
                            // Zero-allocation stack probe for empty files and trailing EOF reads.
                            let mut probe = [0u8; 1];
                            match crate::vfs_read_inode_or_path(
                                &view.state.vfs,
                                *ino,
                                &desc.path,
                                offset,
                                &mut probe,
                            ) {
                                Ok(0) => Ok(ReadStart::Empty),
                                Ok(_) => Ok(ReadStart::Stream(ReadSource::Vfs {
                                    vfs: Arc::clone(&view.state.vfs),
                                    ino: *ino,
                                    path: if ino.is_some() {
                                        None
                                    } else {
                                        Some(desc.path.clone())
                                    },
                                    offset: offset + 1,
                                    prefetched: Some((probe.to_vec(), 0)),
                                    done: false,
                                })),
                                Err(e) => Err(vfs_err_to_wasi(e)),
                            }
                        } else {
                            let probe_len = ((sz - offset) as usize)
                                .saturating_add(1)
                                .min(SMALL_FILE_INLINE_MAX as usize + 1);
                            let mut buf = vec![0u8; probe_len];
                            let read_res = crate::vfs_read_inode_or_path(
                                &view.state.vfs,
                                *ino,
                                &desc.path,
                                offset,
                                &mut buf,
                            );
                            match read_res {
                                Ok(0) => Ok(ReadStart::Empty),
                                Ok(n) if n < probe_len => {
                                    buf.truncate(n);
                                    Ok(ReadStart::Inline(buf))
                                }
                                Ok(n) => Ok(ReadStart::Stream(ReadSource::Vfs {
                                    vfs: Arc::clone(&view.state.vfs),
                                    ino: *ino,
                                    path: if ino.is_some() {
                                        None
                                    } else {
                                        Some(desc.path.clone())
                                    },
                                    offset: offset + n as u64,
                                    prefetched: Some((buf, 0)),
                                    done: false,
                                })),
                                Err(e) => Err(vfs_err_to_wasi(e)),
                            }
                        }
                    } else {
                        Ok(ReadStart::Stream(ReadSource::Vfs {
                            vfs: Arc::clone(&view.state.vfs),
                            ino: *ino,
                            path: if ino.is_some() {
                                None
                            } else {
                                Some(desc.path.clone())
                            },
                            offset,
                            prefetched: None,
                            done: false,
                        }))
                    }
                }
                DescriptorBacking::VirtualDir => Err(ErrorCode::IsDirectory),
                DescriptorBacking::Device { instance, .. } => {
                    Ok(ReadStart::Stream(ReadSource::Device {
                        instance: Arc::clone(instance),
                        offset,
                    }))
                }
                DescriptorBacking::Pipe { pipe, writable, .. } => {
                    if *writable {
                        Err(ErrorCode::BadDescriptor)
                    } else {
                        Ok(ReadStart::Stream(ReadSource::Pipe(pipe.clone())))
                    }
                }
                DescriptorBacking::StdioCapture { .. } => Ok(ReadStart::Empty),
            }
        };

        let mut ctx = store.as_context_mut();
        match start_res {
            Ok(ReadStart::Inline(buf)) => Ok((
                StreamReader::new(&mut ctx, buf)?,
                ready_result_future(&mut ctx, Ok(()))?,
            )),
            Ok(ReadStart::Stream(src)) => {
                let (tx, rx) = oneshot::channel();
                let sr = StreamReader::new(
                    &mut ctx,
                    ByteReadProducer {
                        src,
                        result: ResultSenderGuard::new(tx),
                    },
                )?;
                Ok((sr, result_future(&mut ctx, rx)?))
            }
            Ok(ReadStart::Empty) => Ok((
                StreamReader::new(&mut ctx, std::iter::empty::<u8>())?,
                ready_result_future(&mut ctx, Ok(()))?,
            )),
            Err(ec) => Ok((
                StreamReader::new(&mut ctx, std::iter::empty::<u8>())?,
                ready_result_future(&mut ctx, Err(ec))?,
            )),
        }
    }

    fn write_via_stream(
        mut store: Access<U, Self>,
        fd: Resource<NanocellDescriptor>,
        data: StreamReader<u8>,
        offset: Filesize,
    ) -> wasmtime::Result<FutureReader<Result<(), ErrorCode>>> {
        write_stream_impl(&mut store, &fd, data, Some(offset))
    }

    fn append_via_stream(
        mut store: Access<U, Self>,
        fd: Resource<NanocellDescriptor>,
        data: StreamReader<u8>,
    ) -> wasmtime::Result<FutureReader<Result<(), ErrorCode>>> {
        write_stream_impl(&mut store, &fd, data, None)
    }

    fn read_directory(
        mut store: Access<U, Self>,
        fd: Resource<NanocellDescriptor>,
    ) -> wasmtime::Result<(
        StreamReader<DirectoryEntry>,
        FutureReader<Result<(), ErrorCode>>,
    )> {
        let entries_res: Result<Vec<DirectoryEntry>, ErrorCode> = {
            let view = store.get();
            let desc = view.table.get(&fd)?;
            let dir_path = desc.path.as_str();

            let may_have_dev = view.state.devices.has_non_dev_paths()
                || dir_path == "/"
                || dir_path == "/dev"
                || dir_path.starts_with("/dev/");
            let dev_entries = if may_have_dev {
                view.state.devices.list_directory(dir_path)
            } else {
                Vec::new()
            };
            let has_extra_fds = dir_path == "/dev/fd" && !view.state.dev_io.extra_fds.is_empty();

            if dev_entries.is_empty() && !has_extra_fds {
                // Fast path (99%+ of all directories): no devfs entries under `dir_path`,
                // so convert VFS dirents directly into `Vec<DirectoryEntry>` in O(E) with no BTreeMap.
                match &desc.backing {
                    DescriptorBacking::Vfs { ino, .. } => {
                        match vfs_readdir_inode_or_path(&view.state.vfs, *ino, dir_path) {
                            Ok(list) => Ok(list
                                .into_iter()
                                .map(|e| DirectoryEntry {
                                    type_: file_type_to_wasi(e.file_type),
                                    name: e.name,
                                })
                                .collect()),
                            Err(e) => return return_dir_err(&mut store, vfs_err_to_wasi(e)),
                        }
                    }
                    DescriptorBacking::VirtualDir => Ok(Vec::new()),
                    DescriptorBacking::Device { .. }
                    | DescriptorBacking::Pipe { .. }
                    | DescriptorBacking::StdioCapture { .. } => {
                        return return_dir_err(&mut store, ErrorCode::NotDirectory);
                    }
                }
            } else {
                let mut merged: BTreeMap<String, DescriptorType> = BTreeMap::new();
                let mut vfs_ok = false;
                match &desc.backing {
                    DescriptorBacking::Vfs { ino, .. } => {
                        let list_res = vfs_readdir_inode_or_path(&view.state.vfs, *ino, dir_path);
                        match list_res {
                            Ok(list) => {
                                vfs_ok = true;
                                for e in list {
                                    merged.insert(e.name, file_type_to_wasi(e.file_type));
                                }
                            }
                            Err(e) if !view.state.devices.is_directory(&dir_path) => {
                                return return_dir_err(&mut store, vfs_err_to_wasi(e));
                            }
                            Err(_) => {}
                        }
                    }
                    DescriptorBacking::VirtualDir => {
                        vfs_ok = true;
                    }
                    DescriptorBacking::Device { .. }
                    | DescriptorBacking::Pipe { .. }
                    | DescriptorBacking::StdioCapture { .. } => {
                        return return_dir_err(&mut store, ErrorCode::NotDirectory);
                    }
                }

                // Merge virtual devfs entries under dir_path (e.g. `/dev` in `/`, or devices under `/dev`, `/dev/fd`)
                for ve in dev_entries {
                    let child_path = join_path(&[&dir_path, &ve.name]).unwrap_or_default();
                    if !view.state.is_device_denied(&child_path) {
                        merged
                            .entry(ve.name)
                            .or_insert_with(|| dir_entry_type_to_wasi(ve.entry_type));
                    }
                }
                // Also include any per-process extra_fds under `/dev/fd`
                if has_extra_fds {
                    for &fd_num in view.state.dev_io.extra_fds.keys() {
                        merged
                            .entry(fd_num.to_string())
                            .or_insert(DescriptorType::RegularFile);
                    }
                }

                if !vfs_ok && merged.is_empty() {
                    Err(ErrorCode::NoEntry)
                } else {
                    Ok(merged
                        .into_iter()
                        .map(|(name, type_)| DirectoryEntry { type_, name })
                        .collect())
                }
            }
        };

        let mut ctx = store.as_context_mut();
        match entries_res {
            Ok(list) => Ok((
                StreamReader::new(&mut ctx, list)?,
                ready_result_future(&mut ctx, Ok(()))?,
            )),
            Err(ec) => Ok((
                StreamReader::new(&mut ctx, std::iter::empty::<DirectoryEntry>())?,
                ready_result_future(&mut ctx, Err(ec))?,
            )),
        }
    }

    async fn advise(
        _store: &Accessor<U, Self>,
        _fd: Resource<NanocellDescriptor>,
        _offset: Filesize,
        _length: Filesize,
        _advice: Advice,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        Ok(Ok(()))
    }

    async fn sync_data(
        _store: &Accessor<U, Self>,
        _fd: Resource<NanocellDescriptor>,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        Ok(Ok(()))
    }

    async fn get_flags(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
    ) -> wasmtime::Result<Result<DescriptorFlags, ErrorCode>> {
        store.with(|mut s| Ok(Ok(s.get().table.get(&fd)?.flags)))
    }

    async fn get_type(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
    ) -> wasmtime::Result<Result<DescriptorType, ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let desc = view.table.get(&fd)?;
            let res = match &desc.backing {
                DescriptorBacking::VirtualDir => Ok(DescriptorType::Directory),
                DescriptorBacking::Device { dev_type, .. } => Ok(dev_type_to_wasi(*dev_type)),
                DescriptorBacking::Pipe { dev_type, .. } => Ok(dev_type_to_wasi(*dev_type)),
                DescriptorBacking::StdioCapture { .. } => Ok(DescriptorType::RegularFile),
                DescriptorBacking::Vfs {
                    file_type: Some(ft),
                    ..
                } => Ok(file_type_to_wasi(*ft)),
                DescriptorBacking::Vfs {
                    ino,
                    file_type: None,
                    ..
                } => crate::vfs_stat_inode_or_path(&view.state.vfs, *ino, &desc.path)
                    .map(|s| file_type_to_wasi(s.file_type))
                    .map_err(vfs_err_to_wasi),
            };
            Ok(res)
        })
    }

    async fn set_size(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        size: Filesize,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let desc = view.table.get(&fd)?;
            match &desc.backing {
                DescriptorBacking::Vfs { ino, .. } => Ok(vfs_by_ino(
                    &view.state.vfs,
                    *ino,
                    &desc.path,
                    |g, i| g.truncate_inode(i, size),
                    |g, p| g.truncate(p, size),
                )
                .map_err(vfs_err_to_wasi)),
                DescriptorBacking::VirtualDir => Ok(Err(ErrorCode::IsDirectory)),
                DescriptorBacking::Device { .. }
                | DescriptorBacking::Pipe { .. }
                | DescriptorBacking::StdioCapture { .. } => Ok(Ok(())),
            }
        })
    }

    async fn set_times(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        atime: NewTimestamp,
        mtime: NewTimestamp,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let desc = view.table.get(&fd)?;
            match &desc.backing {
                DescriptorBacking::Vfs { .. } => {
                    let mut g = match crate::lock_vfs(&view.state.vfs) {
                        Ok(g) => g,
                        Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
                    };
                    let st = match g.stat(&desc.path) {
                        Ok(st) => st,
                        Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
                    };
                    let new_atime = resolve_new_timestamp(atime, st.atime_ms);
                    let new_mtime = resolve_new_timestamp(mtime, st.mtime_ms);
                    Ok(g.utimes(&desc.path, new_atime, new_mtime)
                        .map_err(vfs_err_to_wasi))
                }
                _ => Ok(Ok(())),
            }
        })
    }

    async fn sync(
        _store: &Accessor<U, Self>,
        _fd: Resource<NanocellDescriptor>,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        Ok(Ok(()))
    }

    async fn create_directory_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        vfs_path_op!(store, &fd, &path, |g, target| g.mkdir(&target, MkdirOptions::default()))
    }

    async fn stat(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
    ) -> wasmtime::Result<Result<DescriptorStat, ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let desc = view.table.get(&fd)?;
            let res = match &desc.backing {
                DescriptorBacking::VirtualDir => Ok(virtual_stat(DescriptorType::Directory, 2, 0)),
                DescriptorBacking::Device { dev_type, size, .. } => {
                    Ok(virtual_stat(dev_type_to_wasi(*dev_type), 1, *size))
                }
                DescriptorBacking::Pipe { dev_type, .. } => {
                    Ok(virtual_stat(dev_type_to_wasi(*dev_type), 1, 0))
                }
                DescriptorBacking::StdioCapture { .. } => {
                    Ok(virtual_stat(DescriptorType::RegularFile, 1, 0))
                }
                DescriptorBacking::Vfs { ino, .. } => {
                    crate::vfs_stat_inode_or_path(&view.state.vfs, *ino, &desc.path)
                        .map(|st| vfs_stat_to_wasi(&st))
                        .map_err(vfs_err_to_wasi)
                }
            };
            Ok(res)
        })
    }

    async fn stat_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path_flags: PathFlags,
        path: String,
    ) -> wasmtime::Result<Result<DescriptorStat, ErrorCode>> {
        with_resolved_at_ref(store, &fd, &path, |view, target| {
            match classify_target(view.state, target) {
                TargetKind::Vfs => {
                    let st_res = if path_flags.contains(PathFlags::SYMLINK_FOLLOW) {
                        crate::vfs_stat(&view.state.vfs, target)
                    } else {
                        crate::vfs_lstat(&view.state.vfs, target)
                    };
                    Ok(st_res
                        .map(|s| vfs_stat_to_wasi(&s))
                        .map_err(vfs_err_to_wasi))
                }
                kind => {
                    if let Err(ec) = view.state.check_device_policy(target, false) {
                        return Ok(Err(ec));
                    }
                    Ok(Ok(match kind {
                        TargetKind::ProcessDevFd => {
                            virtual_stat(DescriptorType::RegularFile, 1, 0)
                        }
                        TargetKind::Device(spec) => virtual_stat(
                            dev_type_to_wasi(spec.device_type()),
                            1,
                            spec.stat_size(),
                        ),
                        TargetKind::VirtualDir => virtual_stat(DescriptorType::Directory, 2, 0),
                        TargetKind::Vfs => unreachable!(),
                    }))
                }
            }
        })
    }

    async fn set_times_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path_flags: PathFlags,
        path: String,
        atime: NewTimestamp,
        mtime: NewTimestamp,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        with_resolved_at_ref(store, &fd, &path, |view, target| {
            if !matches!(classify_target(view.state, target), TargetKind::Vfs) {
                return Ok(Ok(()));
            }
            let mut g = match crate::lock_vfs(&view.state.vfs) {
                Ok(g) => g,
                Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
            };
            let st = match vfs_stat_flags(&mut g, target, path_flags) {
                Ok(st) => st,
                Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
            };
            let new_atime = resolve_new_timestamp(atime, st.atime_ms);
            let new_mtime = resolve_new_timestamp(mtime, st.mtime_ms);
            Ok(g.utimes(target, new_atime, new_mtime)
                .map_err(vfs_err_to_wasi))
        })
    }

    async fn link_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        _old_path_flags: PathFlags,
        old_path: String,
        new_descriptor: Resource<NanocellDescriptor>,
        new_path: String,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        vfs_path_op!(store, &fd, &old_path, &new_descriptor, &new_path, |g, old_t, new_t| g
            .link(&old_t, &new_t))
    }

    async fn open_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path_flags: PathFlags,
        path: String,
        open_flags: OpenFlags,
        flags: DescriptorFlags,
    ) -> wasmtime::Result<Result<Resource<NanocellDescriptor>, ErrorCode>> {
        with_resolved_at_ref(store, &fd, &path, |view, target| {
            let wants_write =
                flags.contains(DescriptorFlags::WRITE) || open_flags.contains(OpenFlags::TRUNCATE);
            let alloc_push =
                |view: &mut NanocellFsView<'_>,
                 target: &str,
                 backing: DescriptorBacking|
                 -> wasmtime::Result<Result<Resource<NanocellDescriptor>, ErrorCode>> {
                    match view
                        .state
                        .alloc_descriptor(target.to_owned(), flags, backing)
                    {
                        Ok(d) => Ok(Ok(view.table.push(d)?)),
                        Err(ec) => Ok(Err(ec)),
                    }
                };

            // 1. Live per-process stdio / `/dev/fd/<n>` pipes (takes precedence over static registry)
            if let Some(backing) = try_open_process_dev_io(view.state, target) {
                if let Err(ec) = view.state.check_device_policy(target, wants_write) {
                    return Ok(Err(ec));
                }
                if open_flags.contains(OpenFlags::DIRECTORY) {
                    return Ok(Err(ErrorCode::NotDirectory));
                }
                return alloc_push(view, target, backing);
            }

            // 2. Registered virtual devices & virtual directories
            match classify_target(view.state, target) {
                TargetKind::Device(spec) => {
                    if let Err(ec) = view.state.check_device_policy(target, wants_write) {
                        return Ok(Err(ec));
                    }
                    if open_flags.contains(OpenFlags::DIRECTORY) {
                        return Ok(Err(ErrorCode::NotDirectory));
                    }
                    if open_flags.contains(OpenFlags::EXCLUSIVE)
                        && open_flags.contains(OpenFlags::CREATE)
                    {
                        return Ok(Err(ErrorCode::Exist));
                    }
                    let inst = match spec.open(VirtualDeviceOpenFlags {
                        read: flags.contains(DescriptorFlags::READ),
                        write: flags.contains(DescriptorFlags::WRITE),
                        truncate: open_flags.contains(OpenFlags::TRUNCATE),
                    }) {
                        Ok(i) => i,
                        Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
                    };
                    let dev_type = inst.device_type();
                    let size = inst.size();
                    return alloc_push(
                        view,
                        target,
                        DescriptorBacking::Device {
                            instance: Arc::new(Mutex::new(inst)),
                            dev_type,
                            size,
                        },
                    );
                }
                TargetKind::VirtualDir => {
                    if let Err(ec) = view.state.check_device_policy(target, wants_write) {
                        return Ok(Err(ec));
                    }
                    if wants_write {
                        return Ok(Err(ErrorCode::IsDirectory));
                    }
                    if !crate::vfs_exists(&view.state.vfs, target) {
                        return alloc_push(view, target, DescriptorBacking::VirtualDir);
                    }
                }
                TargetKind::ProcessDevFd | TargetKind::Vfs => {}
            }

            // 3. Real VFS entry
            let follow = path_flags.contains(PathFlags::SYMLINK_FOLLOW);
            let wants_read = flags.contains(DescriptorFlags::READ);
            let wants_write_flag = flags.contains(DescriptorFlags::WRITE);
            let (ino, cached_file_type, read_only_size) = {
                let mut g = match crate::lock_vfs(&view.state.vfs) {
                    Ok(g) => g,
                    Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
                };
                // Fast single-pass open+stat for non-CREATE, non-TRUNCATE opens (99%+ of rg/find/cat/jq opens).
                if !open_flags.contains(OpenFlags::CREATE)
                    && !open_flags.contains(OpenFlags::TRUNCATE)
                    && g.supports_inode()
                {
                    match g.open_inode_with_stat(target, follow, wants_read, wants_write_flag) {
                        Ok((ino, st)) => {
                            if open_flags.contains(OpenFlags::DIRECTORY)
                                && st.file_type != FileType::Dir
                            {
                                g.close_inode(ino);
                                return Ok(Err(ErrorCode::NotDirectory));
                            }
                            if st.file_type == FileType::Dir && wants_write {
                                g.close_inode(ino);
                                return Ok(Err(ErrorCode::IsDirectory));
                            }
                            let ro_size =
                                (!wants_write && st.file_type == FileType::File).then_some(st.size);
                            (Some(ino), Some(st.file_type), ro_size)
                        }
                        Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
                    }
                } else {
                    match vfs_stat_flags(&mut g, target, path_flags) {
                        Ok(st) => {
                            if open_flags.contains(OpenFlags::CREATE)
                                && open_flags.contains(OpenFlags::EXCLUSIVE)
                            {
                                return Ok(Err(ErrorCode::Exist));
                            }
                            if open_flags.contains(OpenFlags::DIRECTORY)
                                && st.file_type != FileType::Dir
                            {
                                return Ok(Err(ErrorCode::NotDirectory));
                            }
                            if st.file_type == FileType::Dir && wants_write {
                                return Ok(Err(ErrorCode::IsDirectory));
                            }
                            let ro_size =
                                (!wants_write && st.file_type == FileType::File).then_some(st.size);
                            if open_flags.contains(OpenFlags::TRUNCATE) {
                                if let Err(e) = g.truncate(target, 0) {
                                    return Ok(Err(vfs_err_to_wasi(e)));
                                }
                                let ino = if g.supports_inode() {
                                    match g.open_inode_with_mode(
                                        target,
                                        follow,
                                        wants_read,
                                        wants_write_flag,
                                    ) {
                                        Ok(i) => Some(i),
                                        Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
                                    }
                                } else {
                                    None
                                };
                                (ino, Some(st.file_type), None)
                            } else if g.supports_inode() {
                                let check_read = st.file_type != FileType::Dir && wants_read;
                                let ino = match g.open_inode_with_mode(
                                    target,
                                    follow,
                                    check_read,
                                    wants_write_flag,
                                ) {
                                    Ok(i) => Some(i),
                                    Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
                                };
                                (ino, Some(st.file_type), ro_size)
                            } else {
                                if wants_write_flag {
                                    if let Err(e) = g.write_at(target, 0, &[]) {
                                        return Ok(Err(vfs_err_to_wasi(e)));
                                    }
                                } else if st.file_type != FileType::Dir && wants_read {
                                    if let Err(e) = g.read_at(target, 0, 0) {
                                        return Ok(Err(vfs_err_to_wasi(e)));
                                    }
                                }
                                (None, Some(st.file_type), ro_size)
                            }
                        }
                        Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                            if !open_flags.contains(OpenFlags::CREATE)
                                || open_flags.contains(OpenFlags::DIRECTORY)
                            {
                                return Ok(Err(ErrorCode::NoEntry));
                            }
                            if let Err(we) = g.write_file(target, &[], WriteFileOptions::default())
                            {
                                return Ok(Err(vfs_err_to_wasi(we)));
                            }
                            let ino = if g.supports_inode() {
                                g.open_inode_with_mode(target, true, wants_read, wants_write_flag)
                                    .ok()
                            } else {
                                None
                            };
                            (ino, Some(FileType::File), None)
                        }
                        Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
                    }
                }
            };

            let res = alloc_push(
                view,
                target,
                DescriptorBacking::Vfs {
                    ino,
                    file_type: cached_file_type,
                    read_only_size,
                },
            )?;
            if res.is_err()
                && let Some(i) = ino
            {
                if let Ok(mut g) = crate::lock_vfs(&view.state.vfs) {
                    g.close_inode(i);
                }
            }
            Ok(res)
        })
    }

    async fn readlink_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<String, ErrorCode>> {
        with_resolved_at_ref(store, &fd, &path, |view, target| {
            Ok(crate::vfs_readlink(&view.state.vfs, target).map_err(vfs_err_to_wasi))
        })
    }

    async fn remove_directory_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        vfs_path_op!(store, &fd, &path, |g, target| g.rmdir(&target, false))
    }

    async fn rename_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        old_path: String,
        new_descriptor: Resource<NanocellDescriptor>,
        new_path: String,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        vfs_path_op!(store, &fd, &old_path, &new_descriptor, &new_path, |g, old_t, new_t| g
            .rename(&old_t, &new_t))
    }

    async fn symlink_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        old_path: String,
        new_path: String,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        vfs_path_op!(store, &fd, &new_path, |g, link_t| g.symlink(&old_path, &link_t))
    }

    async fn unlink_file_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        vfs_path_op!(store, &fd, &path, |g, target| g.unlink(&target))
    }

    async fn is_same_object(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        other: Resource<NanocellDescriptor>,
    ) -> wasmtime::Result<bool> {
        store.with(|mut s| {
            let view = s.get();
            let a = view.table.get(&fd)?;
            let b = view.table.get(&other)?;
            match (&a.backing, &b.backing) {
                (
                    DescriptorBacking::Vfs { ino: Some(ia), .. },
                    DescriptorBacking::Vfs { ino: Some(ib), .. },
                ) => Ok(ia == ib),
                _ => Ok(a.path == b.path),
            }
        })
    }

    async fn metadata_hash(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
    ) -> wasmtime::Result<Result<MetadataHashValue, ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let desc = view.table.get(&fd)?;
            match &desc.backing {
                DescriptorBacking::Vfs { ino: Some(i), .. } => Ok(Ok(MetadataHashValue {
                    lower: *i as u64,
                    upper: 1,
                })),
                DescriptorBacking::Vfs { ino: None, .. } => {
                    match crate::vfs_stat(&view.state.vfs, &desc.path) {
                        Ok(st) => Ok(Ok(MetadataHashValue {
                            lower: st.ino as u64,
                            upper: 1,
                        })),
                        Err(e) => Ok(Err(vfs_err_to_wasi(e))),
                    }
                }
                _ => Ok(Ok(MetadataHashValue {
                    lower: fnv1a_hash(&desc.path),
                    upper: 2,
                })),
            }
        })
    }

    async fn metadata_hash_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path_flags: PathFlags,
        path: String,
    ) -> wasmtime::Result<Result<MetadataHashValue, ErrorCode>> {
        with_resolved_at_ref(store, &fd, &path, |view, target| {
            if !matches!(classify_target(view.state, target), TargetKind::Vfs) {
                return Ok(Ok(MetadataHashValue {
                    lower: fnv1a_hash(target),
                    upper: 2,
                }));
            }
            let st_res = if path_flags.contains(PathFlags::SYMLINK_FOLLOW) {
                crate::vfs_stat(&view.state.vfs, target)
            } else {
                crate::vfs_lstat(&view.state.vfs, target)
            };
            match st_res {
                Ok(st) => Ok(Ok(MetadataHashValue {
                    lower: st.ino as u64,
                    upper: 1,
                })),
                Err(e) => Ok(Err(vfs_err_to_wasi(e))),
            }
        })
    }
}

fn return_dir_err<U>(
    store: &mut Access<U, NanocellFsData>,
    ec: ErrorCode,
) -> wasmtime::Result<(
    StreamReader<DirectoryEntry>,
    FutureReader<Result<(), ErrorCode>>,
)> {
    let mut ctx = store.as_context_mut();
    Ok((
        StreamReader::new(&mut ctx, std::iter::empty::<DirectoryEntry>())?,
        ready_result_future(&mut ctx, Err(ec))?,
    ))
}

fn write_stream_impl<U>(
    store: &mut Access<U, NanocellFsData>,
    fd: &Resource<NanocellDescriptor>,
    mut data: StreamReader<u8>,
    offset: Option<u64>,
) -> wasmtime::Result<FutureReader<Result<(), ErrorCode>>> {
    let sink_res: Result<WriteSink, ErrorCode> = {
        let view = store.get();
        let desc = view.table.get(fd)?;
        match &desc.backing {
            DescriptorBacking::Vfs { ino, .. } => Ok(WriteSink::Vfs {
                vfs: Arc::clone(&view.state.vfs),
                ino: *ino,
                path: if ino.is_some() {
                    None
                } else {
                    Some(desc.path.clone())
                },
                offset,
            }),
            DescriptorBacking::VirtualDir => Err(ErrorCode::IsDirectory),
            DescriptorBacking::Device { instance, .. } => {
                // Run `on_write_start` immediately BEFORE pulling any bytes (critical for `/dev/full`)
                let start_res = instance
                    .lock()
                    .map_err(|_| VfsError::new(VfsErrorCode::Eio, "device instance lock poisoned"))
                    .and_then(|mut inst| inst.on_write_start());
                if let Err(e) = start_res {
                    Err(vfs_err_to_wasi(e))
                } else {
                    Ok(WriteSink::Device(Arc::clone(instance)))
                }
            }
            DescriptorBacking::Pipe { pipe, writable, .. } => {
                if !*writable {
                    Err(ErrorCode::BadDescriptor)
                } else {
                    Ok(WriteSink::Pipe(pipe.clone()))
                }
            }
            DescriptorBacking::StdioCapture { capture } => Ok(WriteSink::Capture(capture.clone())),
        }
    };

    let mut ctx = store.as_context_mut();
    match sink_res {
        Ok(sink) => {
            let (tx, rx) = oneshot::channel();
            data.pipe(
                &mut ctx,
                ByteWriteConsumer {
                    sink,
                    result: ResultSenderGuard::new(tx),
                },
            )?;
            result_future(&mut ctx, rx)
        }
        Err(ec) => {
            // Immediately drop stream reader so guest sees write error before buffering
            data.close(&mut ctx)?;
            ready_result_future(&mut ctx, Err(ec))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanocell_vfs::{MemoryVfs, create_default_device_registry, DefaultDevicesOptions};

    #[test]
    fn dropping_borrowed_dev_stdio_and_fd_descriptors_does_not_close_live_pipes() {
        let vfs: SharedVfs = new_shared_vfs(Box::new(MemoryVfs::new()));
        let devices = Arc::new(create_default_device_registry(
            DefaultDevicesOptions::default(),
        ));
        let stdin_pipe = BytePipe::new(None);
        let stdout_pipe = BytePipe::new(None);
        let extra_pipe = BytePipe::new(None);
        let mut extra_fds = BTreeMap::new();
        extra_fds.insert(3, (extra_pipe.clone(), true));

        let dev_io = ProcessDevIo {
            stdin_pipe: Some(stdin_pipe.clone()),
            stdout_pipe: Some(stdout_pipe.clone()),
            stderr_pipe: None,
            stdout_capture: None,
            stderr_capture: None,
            extra_fds,
        };
        let state = NanocellFsState::new(
            vfs,
            devices,
            dev_io,
            None,
            "/".to_string(),
            Vec::new(),
            DEFAULT_MAX_OPEN_HANDLES,
        );

        // Open and drop borrowed `/dev/stdin`, `/dev/stdout`, and `/dev/fd/3` descriptors.
        for path in ["/dev/stdin", "/dev/stdout", "/dev/fd/3"] {
            let backing = try_open_process_dev_io(&state, path).expect("dev io backing");
            let desc = state
                .alloc_descriptor(
                    path.to_string(),
                    DescriptorFlags::READ | DescriptorFlags::WRITE,
                    backing,
                )
                .unwrap();
            drop(desc);
        }

        // Underlying process pipes must still be open and usable!
        assert!(!stdin_pipe.is_read_closed());
        assert!(stdin_pipe.try_write_chunk(b"still-open").unwrap());
        assert!(stdout_pipe.try_write_chunk(b"live-out").unwrap());
        assert!(extra_pipe.try_write_chunk(b"live-fd3").unwrap());
        assert!(matches!(
            stdout_pipe.try_read_chunk(16),
            crate::pipes::PipeReadState::Data(d) if d == b"live-out"
        ));
        assert!(matches!(
            extra_pipe.try_read_chunk(16),
            crate::pipes::PipeReadState::Data(d) if d == b"live-fd3"
        ));
    }

    #[test]
    fn resolve_new_timestamp_saturates_without_overflow_panic() {
        let max_ts = NewTimestamp::Timestamp(WasiInstant {
            seconds: i64::MAX,
            nanoseconds: 999_999_999,
        });
        assert_eq!(resolve_new_timestamp(max_ts, 0), i64::MAX);
    }

    #[test]
    fn device_policy_checker_pre_normalizes_and_uses_longest_prefix() {
        let checker = build_device_policy_checker(
            vec![
                FsPolicyRule {
                    prefix: "/dev".to_string(),
                    access: FsAccessLevel::Ro,
                },
                FsPolicyRule {
                    prefix: "/dev/null/".to_string(),
                    access: FsAccessLevel::Rw,
                },
                FsPolicyRule {
                    prefix: "/dev/urandom".to_string(),
                    access: FsAccessLevel::Deny,
                },
            ],
            None,
        );
        assert!(checker("/dev/zero", false).is_ok());
        assert_eq!(checker("/dev/zero", true), Err(VfsErrorCode::Erofs));
        assert!(checker("/dev/null", true).is_ok());
        assert_eq!(checker("/dev/urandom", false), Err(VfsErrorCode::Eacces));
    }
}
