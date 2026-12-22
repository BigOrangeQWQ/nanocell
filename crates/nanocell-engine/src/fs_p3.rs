use std::collections::{BTreeMap, BTreeSet};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use nanocell_vfs::{
    AuditCallback, FileType, FsAccessLevel, FsAuditEvent, FsPolicyRule, MkdirOptions, Vfs,
    VfsError, VfsErrorCode, VfsStat, VirtualDeviceInstance, VirtualDeviceOpenFlags,
    VirtualDeviceRegistry, VirtualDeviceType, VirtualDirEntryType, WriteFileOptions,
    is_subpath_or_equal, join_path, normalize_path,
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

/// Shared synchronous VFS handle.
pub type SharedVfs = Arc<Mutex<Box<dyn Vfs>>>;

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
    Arc::new(move |device_path: &str, write: bool| {
        let norm = normalize_path(device_path).map_err(|e| e.code)?;
        let mut matched: Option<(usize, FsAccessLevel)> = None;
        for rule in &rules {
            let rp = normalize_path(&rule.prefix).map_err(|e| e.code)?;
            if is_subpath_or_equal(&norm, &rp).map_err(|e| e.code)?
                && matched.is_none_or(|(best_len, _)| rp.len() > best_len)
            {
                matched = Some((rp.len(), rule.access));
            }
        }
        if let Some((_, access)) = matched {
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
            DescriptorBacking::Vfs { ino: Some(ino) } => {
                if let Ok(mut g) = self.vfs.lock() {
                    g.close_inode(*ino);
                }
            }
            DescriptorBacking::Device { instance, .. } => {
                if let Ok(mut inst) = instance.lock() {
                    inst.close();
                }
            }
            DescriptorBacking::Pipe { pipe, writable, .. } => {
                if *writable {
                    pipe.close_write();
                } else {
                    pipe.close_read();
                }
            }
            DescriptorBacking::VirtualDir
            | DescriptorBacking::Vfs { ino: None }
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
        NewTimestamp::Timestamp(inst) => inst.seconds * 1000 + (inst.nanoseconds / 1_000_000) as i64,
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
    if rel.starts_with('/') {
        normalize_path(rel).map_err(vfs_err_to_wasi)
    } else {
        join_path(&[base, rel]).map_err(vfs_err_to_wasi)
    }
}

// ==================== Stream Producers & Consumers ====================

struct VfsReadProducer {
    vfs: SharedVfs,
    ino: Option<i64>,
    path: String,
    offset: u64,
    done: bool,
    result: Option<oneshot::Sender<Result<(), ErrorCode>>>,
}

impl<D> StreamProducer<D> for VfsReadProducer {
    type Item = u8;
    type Buffer = VecBuffer<u8>;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut store: StoreContextMut<'a, D>,
        dst: Destination<'a, Self::Item, Self::Buffer>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if self.done {
            if let Some(tx) = self.result.take() {
                let _ = tx.send(Ok(()));
            }
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        if dst.remaining(&mut store)? == Some(0) {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let mut direct = dst.as_direct(store, STREAM_CHUNK_SIZE);
        let target_slice = direct.remaining()?;
        let read_len = target_slice.len().min(STREAM_CHUNK_SIZE);
        let res = crate::lock_vfs(&self.vfs).and_then(|mut g| match self.ino {
            Some(ino) => g.read_inode_at_into(ino, self.offset, &mut target_slice[..read_len]),
            None => g.read_at_into(&self.path, self.offset, &mut target_slice[..read_len]),
        });
        match res {
            Ok(0) => {
                self.done = true;
                if let Some(tx) = self.result.take() {
                    let _ = tx.send(Ok(()));
                }
                Poll::Ready(Ok(StreamResult::Dropped))
            }
            Ok(n) => {
                direct.mark_written(n);
                self.offset += n as u64;
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Err(e) => {
                self.done = true;
                if let Some(tx) = self.result.take() {
                    let _ = tx.send(Err(vfs_err_to_wasi(e)));
                }
                Poll::Ready(Ok(StreamResult::Dropped))
            }
        }
    }
}

impl Drop for VfsReadProducer {
    fn drop(&mut self) {
        if let Some(tx) = self.result.take() {
            let _ = tx.send(Ok(()));
        }
    }
}

struct VfsWriteConsumer {
    vfs: SharedVfs,
    ino: Option<i64>,
    path: String,
    offset: Option<u64>, // None = append
    result: Option<oneshot::Sender<Result<(), ErrorCode>>>,
}

impl<D> StreamConsumer<D> for VfsWriteConsumer {
    type Item = u8;

    fn poll_consume(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        store: StoreContextMut<D>,
        src: Source<Self::Item>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let mut src = src.as_direct(store);
        let bytes = src.remaining()?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let n = bytes.len();
        let me = self.get_mut();
        let res = crate::lock_vfs(&me.vfs).and_then(|mut g| match (me.ino, me.offset) {
            (Some(ino), Some(off)) => {
                let r = g.write_inode_at(ino, off, bytes);
                if r.is_ok() {
                    me.offset = Some(off + n as u64);
                }
                r.map(|_| ())
            }
            (Some(ino), None) => g.append_inode(ino, bytes).map(|_| ()),
            (None, Some(off)) => {
                let r = g.write_at(&me.path, off, bytes);
                if r.is_ok() {
                    me.offset = Some(off + n as u64);
                }
                r.map(|_| ())
            }
            (None, None) => g.append_file(&me.path, bytes),
        });
        match res {
            Ok(()) => {
                src.mark_read(n);
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Err(e) => {
                if let Some(tx) = me.result.take() {
                    let _ = tx.send(Err(vfs_err_to_wasi(e)));
                }
                Poll::Ready(Ok(StreamResult::Dropped))
            }
        }
    }
}

impl Drop for VfsWriteConsumer {
    fn drop(&mut self) {
        if let Some(tx) = self.result.take() {
            let _ = tx.send(Ok(()));
        }
    }
}

struct DeviceReadProducer {
    instance: Arc<Mutex<Box<dyn VirtualDeviceInstance>>>,
    offset: u64,
    result: Option<oneshot::Sender<Result<(), ErrorCode>>>,
}

impl<D> StreamProducer<D> for DeviceReadProducer {
    type Item = u8;
    type Buffer = VecBuffer<u8>;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut store: StoreContextMut<'a, D>,
        dst: Destination<'a, Self::Item, Self::Buffer>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if dst.remaining(&mut store)? == Some(0) {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let mut direct = dst.as_direct(store, STREAM_CHUNK_SIZE);
        let target_slice = direct.remaining()?;
        let res = self
            .instance
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "device instance lock poisoned"))
            .and_then(|mut inst| {
                inst.read_chunk(self.offset, target_slice.len().min(STREAM_CHUNK_SIZE))
            });
        match res {
            Ok(bytes) if bytes.is_empty() => {
                if let Some(tx) = self.result.take() {
                    let _ = tx.send(Ok(()));
                }
                Poll::Ready(Ok(StreamResult::Dropped))
            }
            Ok(bytes) => {
                let n = bytes.len().min(target_slice.len());
                target_slice[..n].copy_from_slice(&bytes[..n]);
                direct.mark_written(n);
                self.offset += n as u64;
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Err(e) => {
                if let Some(tx) = self.result.take() {
                    let _ = tx.send(Err(vfs_err_to_wasi(e)));
                }
                Poll::Ready(Ok(StreamResult::Dropped))
            }
        }
    }
}

impl Drop for DeviceReadProducer {
    fn drop(&mut self) {
        if let Some(tx) = self.result.take() {
            let _ = tx.send(Ok(()));
        }
    }
}

struct DeviceWriteConsumer {
    instance: Arc<Mutex<Box<dyn VirtualDeviceInstance>>>,
    result: Option<oneshot::Sender<Result<(), ErrorCode>>>,
}

impl<D> StreamConsumer<D> for DeviceWriteConsumer {
    type Item = u8;

    fn poll_consume(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        store: StoreContextMut<D>,
        src: Source<Self::Item>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let mut src = src.as_direct(store);
        let bytes = src.remaining()?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let n = bytes.len();
        let me = self.get_mut();
        let res = me
            .instance
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "device instance lock poisoned"))
            .and_then(|mut inst| inst.write_chunk(bytes));
        match res {
            Ok(()) => {
                src.mark_read(n);
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Err(e) => {
                if let Some(tx) = me.result.take() {
                    let _ = tx.send(Err(vfs_err_to_wasi(e)));
                }
                Poll::Ready(Ok(StreamResult::Dropped))
            }
        }
    }
}

impl Drop for DeviceWriteConsumer {
    fn drop(&mut self) {
        if let Some(tx) = self.result.take() {
            let _ = tx.send(Ok(()));
        }
    }
}

struct PipeReadProducer {
    pipe: BytePipe,
    result: Option<oneshot::Sender<Result<(), ErrorCode>>>,
}

impl<D> StreamProducer<D> for PipeReadProducer {
    type Item = u8;
    type Buffer = VecBuffer<u8>;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: StoreContextMut<'a, D>,
        dst: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if dst.remaining(&mut store)? == Some(0) {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let mut direct = dst.as_direct(store, STREAM_CHUNK_SIZE);
        let slice = direct.remaining()?;
        match self.pipe.poll_read_slice(cx, slice) {
            Poll::Ready(Ok(0)) => {
                if let Some(tx) = self.result.take() {
                    let _ = tx.send(Ok(()));
                }
                Poll::Ready(Ok(StreamResult::Dropped))
            }
            Poll::Ready(Ok(n)) => {
                direct.mark_written(n);
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Poll::Ready(Err(_)) => {
                if let Some(tx) = self.result.take() {
                    let _ = tx.send(Err(ErrorCode::Pipe));
                }
                Poll::Ready(Ok(StreamResult::Dropped))
            }
            Poll::Pending if finish => Poll::Ready(Ok(StreamResult::Cancelled)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for PipeReadProducer {
    fn drop(&mut self) {
        if let Some(tx) = self.result.take() {
            let _ = tx.send(Ok(()));
        }
    }
}

struct PipeWriteConsumer {
    pipe: BytePipe,
    result: Option<oneshot::Sender<Result<(), ErrorCode>>>,
}

impl<D> StreamConsumer<D> for PipeWriteConsumer {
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
        let me = self.get_mut();
        match me.pipe.poll_write_slice(cx, bytes) {
            Poll::Ready(Ok(n)) => {
                src.mark_read(n);
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Poll::Ready(Err(_)) => {
                if let Some(tx) = me.result.take() {
                    let _ = tx.send(Err(ErrorCode::Pipe));
                }
                Poll::Ready(Ok(StreamResult::Dropped))
            }
            Poll::Pending if finish => Poll::Ready(Ok(StreamResult::Cancelled)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for PipeWriteConsumer {
    fn drop(&mut self) {
        if let Some(tx) = self.result.take() {
            let _ = tx.send(Ok(()));
        }
    }
}

struct CaptureWriteConsumer {
    capture: BoundedCapture,
    result: Option<oneshot::Sender<Result<(), ErrorCode>>>,
}

impl<D> StreamConsumer<D> for CaptureWriteConsumer {
    type Item = u8;

    fn poll_consume(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        store: StoreContextMut<D>,
        src: Source<Self::Item>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let mut src = src.as_direct(store);
        let bytes = src.remaining()?;
        let n = bytes.len();
        if n > 0 {
            self.get_mut().capture.push(bytes);
            src.mark_read(n);
        }
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

impl Drop for CaptureWriteConsumer {
    fn drop(&mut self) {
        if let Some(tx) = self.result.take() {
            let _ = tx.send(Ok(()));
        }
    }
}

struct DirReadProducer {
    entries: std::vec::IntoIter<DirectoryEntry>,
    result: Option<oneshot::Sender<Result<(), ErrorCode>>>,
}

impl<D> StreamProducer<D> for DirReadProducer {
    type Item = DirectoryEntry;
    type Buffer = VecBuffer<DirectoryEntry>;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut store: StoreContextMut<'a, D>,
        mut dst: Destination<'a, Self::Item, Self::Buffer>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let cap = dst.remaining(&mut store)?.unwrap_or(64);
        if cap == 0 {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let mut batch = Vec::new();
        while batch.len() < cap {
            match self.entries.next() {
                Some(e) => batch.push(e),
                None => {
                    if !batch.is_empty() {
                        dst.set_buffer(batch.into());
                    }
                    if let Some(tx) = self.result.take() {
                        let _ = tx.send(Ok(()));
                    }
                    return Poll::Ready(Ok(StreamResult::Dropped));
                }
            }
        }
        dst.set_buffer(batch.into());
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

impl Drop for DirReadProducer {
    fn drop(&mut self) {
        if let Some(tx) = self.result.take() {
            let _ = tx.send(Ok(()));
        }
    }
}

// ==================== WASI 0.3 Preopens & HostDescriptor ====================

impl preopens::Host for NanocellFsView<'_> {
    fn get_directories(
        &mut self,
    ) -> wasmtime::Result<Vec<(Resource<NanocellDescriptor>, String)>> {
        let dir_flags =
            DescriptorFlags::READ | DescriptorFlags::WRITE | DescriptorFlags::MUTATE_DIRECTORY;
        let cwd = normalize_path(&self.state.cwd).unwrap_or_else(|_| "/".to_string());

        let mut out = Vec::new();
        if self.state.single_root_preopen || cwd == "/" {
            let ino = crate::lock_vfs(&self.state.vfs)
                .ok()
                .and_then(|mut g| g.open_inode("/", true).ok());
            let desc = self
                .state
                .alloc_descriptor("/".to_string(), dir_flags, DescriptorBacking::Vfs { ino })
                .map_err(|e| wasmtime::format_err!("preopen /: {e:?}"))?;
            out.push((self.table.push(desc)?, "/".to_string()));
            return Ok(out);
        }

        // Legacy fallback for WASI components that do not import `wasi:cli/environment.get-initial-cwd`:
        // expose `.` -> cwd, plus top-level VFS entries (dirs, files, symlinks), fallback roots
        // (`cwd`, `/usr/bin`, `$HOME`, `$TMPDIR`), and devfs roots (`/dev`).
        let cwd_ino = crate::lock_vfs(&self.state.vfs)
            .ok()
            .and_then(|mut g| g.open_inode(&cwd, true).ok());
        let cwd_desc = self
            .state
            .alloc_descriptor(cwd.clone(), dir_flags, DescriptorBacking::Vfs { ino: cwd_ino })
            .map_err(|e| wasmtime::format_err!("preopen cwd: {e:?}"))?;
        out.push((self.table.push(cwd_desc)?, ".".to_string()));

        let mut added = BTreeSet::new();
        let top_entries: Vec<String> = crate::lock_vfs(&self.state.vfs)
            .and_then(|mut g| g.readdir("/"))
            .unwrap_or_default()
            .into_iter()
            .map(|e| format!("/{}", e.name))
            .collect();
        for abs in top_entries {
            if added.insert(abs.clone()) {
                let ino = crate::lock_vfs(&self.state.vfs)
                    .ok()
                    .and_then(|mut g| g.open_inode(&abs, true).ok());
                if let Ok(desc) = self.state.alloc_descriptor(
                    abs.clone(),
                    dir_flags,
                    DescriptorBacking::Vfs { ino },
                ) {
                    out.push((self.table.push(desc)?, abs));
                }
            }
        }

        let home_env = self
            .state
            .env
            .iter()
            .find_map(|(k, v)| (k == "HOME").then_some(v.clone()));
        let tmpdir_env = self
            .state
            .env
            .iter()
            .find_map(|(k, v)| (k == "TMPDIR").then_some(v.clone()));
        let mut fallback_roots: Vec<&str> = vec![cwd.as_str(), "/usr/bin", "/tmp"];
        if let Some(ref h) = home_env {
            fallback_roots.push(h.as_str());
        }
        if let Some(ref t) = tmpdir_env {
            fallback_roots.push(t.as_str());
        }
        for root_path in fallback_roots {
            if let Some(top_seg) = root_path.trim_start_matches('/').split('/').next()
                && !top_seg.is_empty()
            {
                let top_abs = format!("/{top_seg}");
                if added.insert(top_abs.clone()) {
                    let ino = crate::lock_vfs(&self.state.vfs)
                        .ok()
                        .and_then(|mut g| g.open_inode(&top_abs, true).ok());
                    if let Ok(desc) = self.state.alloc_descriptor(
                        top_abs.clone(),
                        dir_flags,
                        DescriptorBacking::Vfs { ino },
                    ) {
                        out.push((self.table.push(desc)?, top_abs));
                    }
                }
            }
        }

        for top_dev in self.state.devices.top_level_dirs() {
            if !self.state.is_device_denied(&top_dev) && added.insert(top_dev.clone()) {
                if let Ok(desc) = self.state.alloc_descriptor(
                    top_dev.clone(),
                    DescriptorFlags::READ | DescriptorFlags::WRITE,
                    DescriptorBacking::VirtualDir,
                ) {
                    out.push((self.table.push(desc)?, top_dev));
                }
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

fn has_process_dev_fd(state: &NanocellFsState, target: &str) -> bool {
    if let Some(rest) = target.strip_prefix("/dev/fd/") {
        if let Ok(fd_num) = rest.parse::<u32>() {
            return state.dev_io.extra_fds.contains_key(&fd_num);
        }
    }
    false
}

/// Try opening a live per-process stdio or `/dev/fd/<n>` pipe backing.
fn try_open_process_dev_io(
    state: &NanocellFsState,
    target: &str,
) -> Option<Result<DescriptorBacking, ErrorCode>> {
    if target == "/dev/stdin" || target == "/dev/fd/0" {
        if let Some(pipe) = &state.dev_io.stdin_pipe {
            return Some(Ok(DescriptorBacking::Pipe {
                pipe: pipe.clone(),
                writable: false,
                dev_type: VirtualDeviceType::CharacterDevice,
            }));
        }
        return None;
    }
    if target == "/dev/stdout" || target == "/dev/fd/1" {
        if let Some(pipe) = &state.dev_io.stdout_pipe {
            return Some(Ok(DescriptorBacking::Pipe {
                pipe: pipe.clone(),
                writable: true,
                dev_type: VirtualDeviceType::CharacterDevice,
            }));
        }
        if let Some(cap) = &state.dev_io.stdout_capture {
            return Some(Ok(DescriptorBacking::StdioCapture {
                capture: cap.clone(),
            }));
        }
        return None;
    }
    if target == "/dev/stderr" || target == "/dev/fd/2" {
        if let Some(pipe) = &state.dev_io.stderr_pipe {
            return Some(Ok(DescriptorBacking::Pipe {
                pipe: pipe.clone(),
                writable: true,
                dev_type: VirtualDeviceType::CharacterDevice,
            }));
        }
        if let Some(cap) = &state.dev_io.stderr_capture {
            return Some(Ok(DescriptorBacking::StdioCapture {
                capture: cap.clone(),
            }));
        }
        return None;
    }
    if let Some(rest) = target.strip_prefix("/dev/fd/") {
        if let Ok(fd_num) = rest.parse::<u32>() {
            if let Some((pipe, writable)) = state.dev_io.extra_fds.get(&fd_num) {
                return Some(Ok(DescriptorBacking::Pipe {
                    pipe: pipe.clone(),
                    writable: *writable,
                    dev_type: VirtualDeviceType::Fifo,
                }));
            }
        }
    }
    None
}

impl<U> types::HostDescriptorWithStore<U> for NanocellFsData {
    fn read_via_stream(
        mut store: Access<U, Self>,
        fd: Resource<NanocellDescriptor>,
        offset: Filesize,
    ) -> wasmtime::Result<(StreamReader<u8>, FutureReader<Result<(), ErrorCode>>)> {
        enum ReadKind {
            Vfs(SharedVfs, Option<i64>, String),
            Device(Arc<Mutex<Box<dyn VirtualDeviceInstance>>>),
            Pipe(BytePipe),
            Empty,
            Err(ErrorCode),
        }

        let kind = {
            let view = store.get();
            let desc = view.table.get(&fd)?;
            match &desc.backing {
                DescriptorBacking::Vfs { ino } => {
                    ReadKind::Vfs(Arc::clone(&view.state.vfs), *ino, desc.path.clone())
                }
                DescriptorBacking::VirtualDir => ReadKind::Err(ErrorCode::IsDirectory),
                DescriptorBacking::Device { instance, .. } => {
                    ReadKind::Device(Arc::clone(instance))
                }
                DescriptorBacking::Pipe { pipe, writable, .. } => {
                    if *writable {
                        ReadKind::Err(ErrorCode::BadDescriptor)
                    } else {
                        ReadKind::Pipe(pipe.clone())
                    }
                }
                DescriptorBacking::StdioCapture { .. } => ReadKind::Empty,
            }
        };

        let mut ctx = store.as_context_mut();
        match kind {
            ReadKind::Vfs(vfs, ino, path) => {
                let (tx, rx) = oneshot::channel();
                let sr = StreamReader::new(
                    &mut ctx,
                    VfsReadProducer {
                        vfs,
                        ino,
                        path,
                        offset,
                        done: false,
                        result: Some(tx),
                    },
                )?;
                let fr = FutureReader::new(&mut ctx, async move {
                    wasmtime::error::Ok(rx.await.unwrap_or(Ok(())))
                })?;
                Ok((sr, fr))
            }
            ReadKind::Device(instance) => {
                let (tx, rx) = oneshot::channel();
                let sr = StreamReader::new(
                    &mut ctx,
                    DeviceReadProducer {
                        instance,
                        offset,
                        result: Some(tx),
                    },
                )?;
                let fr = FutureReader::new(&mut ctx, async move {
                    wasmtime::error::Ok(rx.await.unwrap_or(Ok(())))
                })?;
                Ok((sr, fr))
            }
            ReadKind::Pipe(pipe) => {
                let (tx, rx) = oneshot::channel();
                let sr = StreamReader::new(
                    &mut ctx,
                    PipeReadProducer {
                        pipe,
                        result: Some(tx),
                    },
                )?;
                let fr = FutureReader::new(&mut ctx, async move {
                    wasmtime::error::Ok(rx.await.unwrap_or(Ok(())))
                })?;
                Ok((sr, fr))
            }
            ReadKind::Empty => {
                let sr = StreamReader::new(&mut ctx, std::iter::empty::<u8>())?;
                let fr = FutureReader::new(&mut ctx, async move { wasmtime::error::Ok(Ok(())) })?;
                Ok((sr, fr))
            }
            ReadKind::Err(ec) => {
                let sr = StreamReader::new(&mut ctx, std::iter::empty::<u8>())?;
                let fr = FutureReader::new(&mut ctx, async move { wasmtime::error::Ok(Err(ec)) })?;
                Ok((sr, fr))
            }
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
            let dir_path = desc.path.clone();
            let mut merged: BTreeMap<String, DescriptorType> = BTreeMap::new();

            let mut vfs_ok = false;
            match &desc.backing {
                DescriptorBacking::Vfs { ino } => {
                    let list_res = crate::lock_vfs(&view.state.vfs).and_then(|mut g| match *ino {
                        Some(i) => g.readdir_inode(i),
                        None => g.readdir(&dir_path),
                    });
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
            for ve in view.state.devices.list_directory(&dir_path) {
                let child_path = join_path(&[&dir_path, &ve.name]).unwrap_or_default();
                if !view.state.is_device_denied(&child_path) {
                    merged
                        .entry(ve.name)
                        .or_insert_with(|| dir_entry_type_to_wasi(ve.entry_type));
                }
            }
            // Also include any per-process extra_fds under `/dev/fd`
            if dir_path == "/dev/fd" {
                for &fd_num in view.state.dev_io.extra_fds.keys() {
                    merged
                        .entry(fd_num.to_string())
                        .or_insert(DescriptorType::Fifo);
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
        };

        let mut ctx = store.as_context_mut();
        match entries_res {
            Ok(list) => {
                let (tx, rx) = oneshot::channel();
                let sr = StreamReader::new(
                    &mut ctx,
                    DirReadProducer {
                        entries: list.into_iter(),
                        result: Some(tx),
                    },
                )?;
                let fr = FutureReader::new(&mut ctx, async move {
                    wasmtime::error::Ok(rx.await.unwrap_or(Ok(())))
                })?;
                Ok((sr, fr))
            }
            Err(ec) => {
                let sr = StreamReader::new(&mut ctx, std::iter::empty::<DirectoryEntry>())?;
                let fr = FutureReader::new(&mut ctx, async move { wasmtime::error::Ok(Err(ec)) })?;
                Ok((sr, fr))
            }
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
                DescriptorBacking::Vfs { ino } => crate::lock_vfs(&view.state.vfs)
                    .and_then(|mut g| match *ino {
                        Some(i) => g.stat_inode(i),
                        None => g.stat(&desc.path),
                    })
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
                DescriptorBacking::Vfs { ino } => {
                    let r = crate::lock_vfs(&view.state.vfs).and_then(|mut g| match *ino {
                        Some(i) => g.truncate_inode(i, size),
                        None => g.truncate(&desc.path, size),
                    });
                    Ok(r.map_err(vfs_err_to_wasi))
                }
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
        store.with(|mut s| {
            let view = s.get();
            let base = view.table.get(&fd)?.path.clone();
            let target = match resolve_rel_path(&base, &path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };
            let r = crate::lock_vfs(&view.state.vfs)
                .and_then(|mut g| g.mkdir(&target, MkdirOptions::default()));
            Ok(r.map_err(vfs_err_to_wasi))
        })
    }

    async fn stat(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
    ) -> wasmtime::Result<Result<DescriptorStat, ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let desc = view.table.get(&fd)?;
            let res = match &desc.backing {
                DescriptorBacking::VirtualDir => Ok(DescriptorStat {
                    type_: DescriptorType::Directory,
                    link_count: 2,
                    size: 0,
                    data_access_timestamp: Some(ms_to_instant(0)),
                    data_modification_timestamp: Some(ms_to_instant(0)),
                    status_change_timestamp: Some(ms_to_instant(0)),
                }),
                DescriptorBacking::Device { dev_type, size, .. } => Ok(DescriptorStat {
                    type_: dev_type_to_wasi(*dev_type),
                    link_count: 1,
                    size: *size,
                    data_access_timestamp: Some(ms_to_instant(0)),
                    data_modification_timestamp: Some(ms_to_instant(0)),
                    status_change_timestamp: Some(ms_to_instant(0)),
                }),
                DescriptorBacking::Pipe { dev_type, .. } => Ok(DescriptorStat {
                    type_: dev_type_to_wasi(*dev_type),
                    link_count: 1,
                    size: 0,
                    data_access_timestamp: Some(ms_to_instant(0)),
                    data_modification_timestamp: Some(ms_to_instant(0)),
                    status_change_timestamp: Some(ms_to_instant(0)),
                }),
                DescriptorBacking::StdioCapture { .. } => Ok(DescriptorStat {
                    type_: DescriptorType::RegularFile,
                    link_count: 1,
                    size: 0,
                    data_access_timestamp: Some(ms_to_instant(0)),
                    data_modification_timestamp: Some(ms_to_instant(0)),
                    status_change_timestamp: Some(ms_to_instant(0)),
                }),
                DescriptorBacking::Vfs { ino } => crate::lock_vfs(&view.state.vfs)
                    .and_then(|mut g| match *ino {
                        Some(i) => g.stat_inode(i),
                        None => g.stat(&desc.path),
                    })
                    .map(|st| vfs_stat_to_wasi(&st))
                    .map_err(vfs_err_to_wasi),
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
        store.with(|mut s| {
            let view = s.get();
            let base = view.table.get(&fd)?.path.clone();
            let target = match resolve_rel_path(&base, &path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };

            if let Some(rest) = target.strip_prefix("/dev/fd/") {
                if let Ok(fd_num) = rest.parse::<u32>() {
                    if view.state.dev_io.extra_fds.contains_key(&fd_num) {
                        if let Err(ec) = view.state.check_device_policy(&target, false) {
                            return Ok(Err(ec));
                        }
                        return Ok(Ok(DescriptorStat {
                            type_: DescriptorType::RegularFile,
                            link_count: 1,
                            size: 0,
                            data_access_timestamp: Some(ms_to_instant(0)),
                            data_modification_timestamp: Some(ms_to_instant(0)),
                            status_change_timestamp: Some(ms_to_instant(0)),
                        }));
                    }
                }
            }
            if let Some(spec) = view.state.devices.get(&target) {
                if let Err(ec) = view.state.check_device_policy(&target, false) {
                    return Ok(Err(ec));
                }
                return Ok(Ok(DescriptorStat {
                    type_: dev_type_to_wasi(spec.device_type()),
                    link_count: 1,
                    size: spec.stat_size(),
                    data_access_timestamp: Some(ms_to_instant(0)),
                    data_modification_timestamp: Some(ms_to_instant(0)),
                    status_change_timestamp: Some(ms_to_instant(0)),
                }));
            }
            if view.state.devices.is_directory(&target) {
                if let Err(ec) = view.state.check_device_policy(&target, false) {
                    return Ok(Err(ec));
                }
                return Ok(Ok(DescriptorStat {
                    type_: DescriptorType::Directory,
                    link_count: 2,
                    size: 0,
                    data_access_timestamp: Some(ms_to_instant(0)),
                    data_modification_timestamp: Some(ms_to_instant(0)),
                    status_change_timestamp: Some(ms_to_instant(0)),
                }));
            }

            let st = crate::lock_vfs(&view.state.vfs).and_then(|mut g| {
                if path_flags.contains(PathFlags::SYMLINK_FOLLOW) {
                    g.stat(&target)
                } else {
                    g.lstat(&target)
                }
            });
            Ok(st.map(|s| vfs_stat_to_wasi(&s)).map_err(vfs_err_to_wasi))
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
        store.with(|mut s| {
            let view = s.get();
            let base = view.table.get(&fd)?.path.clone();
            let target = match resolve_rel_path(&base, &path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };
            if view.state.devices.has(&target)
                || view.state.devices.is_directory(&target)
                || has_process_dev_fd(view.state, &target)
            {
                return Ok(Ok(()));
            }
            let mut g = match crate::lock_vfs(&view.state.vfs) {
                Ok(g) => g,
                Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
            };
            let st = if path_flags.contains(PathFlags::SYMLINK_FOLLOW) {
                g.stat(&target)
            } else {
                g.lstat(&target)
            };
            let st = match st {
                Ok(st) => st,
                Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
            };
            let new_atime = resolve_new_timestamp(atime, st.atime_ms);
            let new_mtime = resolve_new_timestamp(mtime, st.mtime_ms);
            Ok(g.utimes(&target, new_atime, new_mtime)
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
        store.with(|mut s| {
            let view = s.get();
            let old_base = view.table.get(&fd)?.path.clone();
            let new_base = view.table.get(&new_descriptor)?.path.clone();
            let old_t = match resolve_rel_path(&old_base, &old_path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };
            let new_t = match resolve_rel_path(&new_base, &new_path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };
            let r = crate::lock_vfs(&view.state.vfs).and_then(|mut g| g.link(&old_t, &new_t));
            Ok(r.map_err(vfs_err_to_wasi))
        })
    }

    async fn open_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path_flags: PathFlags,
        path: String,
        open_flags: OpenFlags,
        flags: DescriptorFlags,
    ) -> wasmtime::Result<Result<Resource<NanocellDescriptor>, ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let base = view.table.get(&fd)?.path.clone();
            let target = match resolve_rel_path(&base, &path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };

            let wants_write =
                flags.contains(DescriptorFlags::WRITE) || open_flags.contains(OpenFlags::TRUNCATE);

            // 1. Live per-process stdio / `/dev/fd/<n>` pipes
            if let Some(pipe_res) = try_open_process_dev_io(view.state, &target) {
                if let Err(ec) = view.state.check_device_policy(&target, wants_write) {
                    return Ok(Err(ec));
                }
                if open_flags.contains(OpenFlags::DIRECTORY) {
                    return Ok(Err(ErrorCode::NotDirectory));
                }
                let backing = match pipe_res {
                    Ok(b) => b,
                    Err(ec) => return Ok(Err(ec)),
                };
                let desc = match view.state.alloc_descriptor(target, flags, backing) {
                    Ok(d) => d,
                    Err(ec) => return Ok(Err(ec)),
                };
                return Ok(Ok(view.table.push(desc)?));
            }

            // 2. Registered virtual device in `VirtualDeviceRegistry`
            if let Some(spec) = view.state.devices.get(&target) {
                if let Err(ec) = view.state.check_device_policy(&target, wants_write) {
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
                let desc = match view.state.alloc_descriptor(
                    target,
                    flags,
                    DescriptorBacking::Device {
                        instance: Arc::new(Mutex::new(inst)),
                        dev_type,
                        size,
                    },
                ) {
                    Ok(d) => d,
                    Err(ec) => return Ok(Err(ec)),
                };
                return Ok(Ok(view.table.push(desc)?));
            }

            // 3. Virtual directory (e.g. `/dev`, `/dev/fd`)
            if view.state.devices.is_directory(&target) {
                if let Err(ec) = view.state.check_device_policy(&target, false) {
                    return Ok(Err(ec));
                }
                let has_vfs_dir =
                    crate::lock_vfs(&view.state.vfs).is_ok_and(|mut g| g.exists(&target));
                if !has_vfs_dir {
                    let desc = match view.state.alloc_descriptor(
                        target,
                        flags,
                        DescriptorBacking::VirtualDir,
                    ) {
                        Ok(d) => d,
                        Err(ec) => return Ok(Err(ec)),
                    };
                    return Ok(Ok(view.table.push(desc)?));
                }
            }

            // 4. Real VFS entry
            let follow = path_flags.contains(PathFlags::SYMLINK_FOLLOW);
            let ino = {
                let mut g = match crate::lock_vfs(&view.state.vfs) {
                    Ok(g) => g,
                    Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
                };
                let existing = if follow {
                    g.stat(&target)
                } else {
                    g.lstat(&target)
                };

                match existing {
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
                        if st.file_type == FileType::Dir
                            && (flags.contains(DescriptorFlags::WRITE)
                                || open_flags.contains(OpenFlags::TRUNCATE))
                        {
                            return Ok(Err(ErrorCode::IsDirectory));
                        }
                        if open_flags.contains(OpenFlags::TRUNCATE) {
                            if let Err(e) = g.truncate(&target, 0) {
                                return Ok(Err(vfs_err_to_wasi(e)));
                            }
                        } else if flags.contains(DescriptorFlags::WRITE) {
                            // Ensure PolicyVfs write check fires at open time (e.g. ro or list-only file)
                            if let Err(e) = g.write_at(&target, 0, &[]) {
                                return Ok(Err(vfs_err_to_wasi(e)));
                            }
                        } else if st.file_type != FileType::Dir
                            && flags.contains(DescriptorFlags::READ)
                        {
                            // Ensure PolicyVfs content-read check fires at open time (e.g. list-only file)
                            if let Err(e) = g.read_at(&target, 0, 0) {
                                return Ok(Err(vfs_err_to_wasi(e)));
                            }
                        }
                        if g.supports_inode() {
                            g.open_inode(&target, follow).ok()
                        } else {
                            None
                        }
                    }
                    Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                        if !open_flags.contains(OpenFlags::CREATE) {
                            return Ok(Err(ErrorCode::NoEntry));
                        }
                        if open_flags.contains(OpenFlags::DIRECTORY) {
                            return Ok(Err(ErrorCode::NoEntry));
                        }
                        if let Err(we) =
                            g.write_file(&target, &[], WriteFileOptions::default())
                        {
                            return Ok(Err(vfs_err_to_wasi(we)));
                        }
                        if g.supports_inode() {
                            g.open_inode(&target, true).ok()
                        } else {
                            None
                        }
                    }
                    Err(e) => return Ok(Err(vfs_err_to_wasi(e))),
                }
            };

            let desc = match view.state.alloc_descriptor(
                target,
                flags,
                DescriptorBacking::Vfs { ino },
            ) {
                Ok(d) => d,
                Err(ec) => {
                    if let Some(i) = ino
                        && let Ok(mut g) = crate::lock_vfs(&view.state.vfs)
                    {
                        g.close_inode(i);
                    }
                    return Ok(Err(ec));
                }
            };
            Ok(Ok(view.table.push(desc)?))
        })
    }

    async fn readlink_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<String, ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let base = view.table.get(&fd)?.path.clone();
            let target = match resolve_rel_path(&base, &path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };
            let r = crate::lock_vfs(&view.state.vfs).and_then(|mut g| g.readlink(&target));
            Ok(r.map_err(vfs_err_to_wasi))
        })
    }

    async fn remove_directory_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let base = view.table.get(&fd)?.path.clone();
            let target = match resolve_rel_path(&base, &path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };
            let r = crate::lock_vfs(&view.state.vfs).and_then(|mut g| g.rmdir(&target, false));
            Ok(r.map_err(vfs_err_to_wasi))
        })
    }

    async fn rename_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        old_path: String,
        new_descriptor: Resource<NanocellDescriptor>,
        new_path: String,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let old_base = view.table.get(&fd)?.path.clone();
            let new_base = view.table.get(&new_descriptor)?.path.clone();
            let old_t = match resolve_rel_path(&old_base, &old_path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };
            let new_t = match resolve_rel_path(&new_base, &new_path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };
            let r = crate::lock_vfs(&view.state.vfs).and_then(|mut g| g.rename(&old_t, &new_t));
            Ok(r.map_err(vfs_err_to_wasi))
        })
    }

    async fn symlink_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        old_path: String,
        new_path: String,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let base = view.table.get(&fd)?.path.clone();
            let link_t = match resolve_rel_path(&base, &new_path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };
            let r =
                crate::lock_vfs(&view.state.vfs).and_then(|mut g| g.symlink(&old_path, &link_t));
            Ok(r.map_err(vfs_err_to_wasi))
        })
    }

    async fn unlink_file_at(
        store: &Accessor<U, Self>,
        fd: Resource<NanocellDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), ErrorCode>> {
        store.with(|mut s| {
            let view = s.get();
            let base = view.table.get(&fd)?.path.clone();
            let target = match resolve_rel_path(&base, &path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };
            let r = crate::lock_vfs(&view.state.vfs).and_then(|mut g| g.unlink(&target));
            Ok(r.map_err(vfs_err_to_wasi))
        })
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
                (DescriptorBacking::Vfs { ino: Some(ia) }, DescriptorBacking::Vfs { ino: Some(ib) }) => {
                    Ok(ia == ib)
                }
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
                DescriptorBacking::Vfs { ino: Some(i) } => Ok(Ok(MetadataHashValue {
                    lower: *i as u64,
                    upper: 1,
                })),
                DescriptorBacking::Vfs { ino: None } => {
                    match crate::lock_vfs(&view.state.vfs).and_then(|mut g| g.stat(&desc.path)) {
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
        store.with(|mut s| {
            let view = s.get();
            let base = view.table.get(&fd)?.path.clone();
            let target = match resolve_rel_path(&base, &path) {
                Ok(t) => t,
                Err(ec) => return Ok(Err(ec)),
            };
            if view.state.devices.has(&target)
                || view.state.devices.is_directory(&target)
                || has_process_dev_fd(view.state, &target)
            {
                return Ok(Ok(MetadataHashValue {
                    lower: fnv1a_hash(&target),
                    upper: 2,
                }));
            }
            let st = crate::lock_vfs(&view.state.vfs).and_then(|mut g| {
                if path_flags.contains(PathFlags::SYMLINK_FOLLOW) {
                    g.stat(&target)
                } else {
                    g.lstat(&target)
                }
            });
            match st {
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
    let sr = StreamReader::new(&mut ctx, std::iter::empty::<DirectoryEntry>())?;
    let fr = FutureReader::new(&mut ctx, async move { wasmtime::error::Ok(Err(ec)) })?;
    Ok((sr, fr))
}

fn write_stream_impl<U>(
    store: &mut Access<U, NanocellFsData>,
    fd: &Resource<NanocellDescriptor>,
    mut data: StreamReader<u8>,
    offset: Option<u64>,
) -> wasmtime::Result<FutureReader<Result<(), ErrorCode>>> {
    enum WriteKind {
        Vfs(SharedVfs, Option<i64>, String),
        Device(Arc<Mutex<Box<dyn VirtualDeviceInstance>>>),
        Pipe(BytePipe),
        Capture(BoundedCapture),
        Err(ErrorCode),
    }

    let kind = {
        let view = store.get();
        let desc = view.table.get(fd)?;
        match &desc.backing {
            DescriptorBacking::Vfs { ino } => {
                WriteKind::Vfs(Arc::clone(&view.state.vfs), *ino, desc.path.clone())
            }
            DescriptorBacking::VirtualDir => WriteKind::Err(ErrorCode::IsDirectory),
            DescriptorBacking::Device { instance, .. } => {
                // Run `on_write_start` immediately BEFORE pulling any bytes (critical for `/dev/full`)
                let start_res = instance
                    .lock()
                    .map_err(|_| VfsError::new(VfsErrorCode::Eio, "device instance lock poisoned"))
                    .and_then(|mut inst| inst.on_write_start());
                if let Err(e) = start_res {
                    WriteKind::Err(vfs_err_to_wasi(e))
                } else {
                    WriteKind::Device(Arc::clone(instance))
                }
            }
            DescriptorBacking::Pipe { pipe, writable, .. } => {
                if !*writable {
                    WriteKind::Err(ErrorCode::BadDescriptor)
                } else {
                    WriteKind::Pipe(pipe.clone())
                }
            }
            DescriptorBacking::StdioCapture { capture } => WriteKind::Capture(capture.clone()),
        }
    };

    let mut ctx = store.as_context_mut();
    match kind {
        WriteKind::Vfs(vfs, ino, path) => {
            let (tx, rx) = oneshot::channel();
            data.pipe(
                &mut ctx,
                VfsWriteConsumer {
                    vfs,
                    ino,
                    path,
                    offset,
                    result: Some(tx),
                },
            )?;
            FutureReader::new(&mut ctx, async move {
                wasmtime::error::Ok(rx.await.unwrap_or(Ok(())))
            })
        }
        WriteKind::Device(instance) => {
            let (tx, rx) = oneshot::channel();
            data.pipe(
                &mut ctx,
                DeviceWriteConsumer {
                    instance,
                    result: Some(tx),
                },
            )?;
            FutureReader::new(&mut ctx, async move {
                wasmtime::error::Ok(rx.await.unwrap_or(Ok(())))
            })
        }
        WriteKind::Pipe(pipe) => {
            let (tx, rx) = oneshot::channel();
            data.pipe(
                &mut ctx,
                PipeWriteConsumer {
                    pipe,
                    result: Some(tx),
                },
            )?;
            FutureReader::new(&mut ctx, async move {
                wasmtime::error::Ok(rx.await.unwrap_or(Ok(())))
            })
        }
        WriteKind::Capture(capture) => {
            let (tx, rx) = oneshot::channel();
            data.pipe(
                &mut ctx,
                CaptureWriteConsumer {
                    capture,
                    result: Some(tx),
                },
            )?;
            FutureReader::new(&mut ctx, async move {
                wasmtime::error::Ok(rx.await.unwrap_or(Ok(())))
            })
        }
        WriteKind::Err(ec) => {
            // Immediately drop stream reader so guest sees write error before buffering
            data.close(&mut ctx)?;
            FutureReader::new(&mut ctx, async move { wasmtime::error::Ok(Err(ec)) })
        }
    }
}
