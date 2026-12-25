//! Pure-Rust **9P2000.L** server over virtio-vsock port `564` backed directly by Nanocell's
//! [`SharedVfs`] (including [`nanocell_vfs::PolicyVfs`]).
//!
//! Mounts VFS prefixes into the Linux guest via `/usr/bin/kwbox 9p <export> <guest_path>`
//! with zero host-side file copying and live per-exec `PolicyVfs` swapping.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use nanocell_engine::SharedVfs;
use nanocell_vfs::{
    FileType, MkdirOptions, VfsDirent, VfsError, VfsErrorCode, VfsResult, VfsStat,
    WriteFileOptions, normalize_path,
};
use wasmtime::{Result, bail};

use crate::wasm_os::kwtty::{KwttyExecOptions, exec_subprocess};
use crate::wasm_os::sync_util::{
    WorkerPermit, Workers, fill_random_strict, lock_or_recover, read_or_recover, write_or_recover,
};
use crate::wasm_os::vsock::{InlineAction, InlineVsockHandler, VsockHost};

pub(crate) const P9_VSOCK_PORT: u32 = 564;
const P9_VERSION: &str = "9P2000.L";
const DEFAULT_MSIZE: u32 = 524_288;
const HDR_LEN: usize = 7;
const MAX_P9_CONNS: usize = 16;
const MAX_UNATTACHED_CONNS: usize = 4;
const PREATTACH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PREATTACH_FRAMES: usize = 8;
const MAX_FIDS_PER_CONN: usize = 65_536;
const MAX_CACHED_DIR_FIDS: usize = 64;
const MAX_SESSION_DIR_CACHE: usize = 64;
const MAX_READDIR_ENTRIES: usize = 65_536;

// 9P2000.L message types
const RLERROR: u8 = 7;
const TSTATFS: u8 = 8;
const TLOPEN: u8 = 12;
const TLCREATE: u8 = 14;
const TSYMLINK: u8 = 16;
const TMKNOD: u8 = 18;
const TRENAME: u8 = 20;
const TREADLINK: u8 = 22;
const TGETATTR: u8 = 24;
const TSETATTR: u8 = 26;
const TXATTRWALK: u8 = 30;
const TXATTRCREATE: u8 = 32;
const TREADDIR: u8 = 40;
const TFSYNC: u8 = 50;
const TLOCK: u8 = 52;
const TGETLOCK: u8 = 54;
const TLINK: u8 = 70;
const TMKDIR: u8 = 72;
const TRENAMEAT: u8 = 74;
const TUNLINKAT: u8 = 76;
const TVERSION: u8 = 100;
const TAUTH: u8 = 102;
const TATTACH: u8 = 104;
const TFLUSH: u8 = 108;
const TWALK: u8 = 110;
const TREAD: u8 = 116;
const TWRITE: u8 = 118;
const TCLUNK: u8 = 120;
const TREMOVE: u8 = 122;

const QTDIR: u8 = 0x80;
const QTSYMLINK: u8 = 0x02;
const QTFILE: u8 = 0x00;

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;

const AT_REMOVEDIR: u32 = 0x200;
const O_ACCMODE: u32 = 0x3;
const O_EXCL: u32 = 0x80;
const O_TRUNC: u32 = 0x200;
const O_APPEND: u32 = 0x400;
const O_DIRECTORY: u32 = 0x10000;

const P9_SETATTR_MODE: u32 = 0x0001;
const P9_SETATTR_UID: u32 = 0x0002;
const P9_SETATTR_GID: u32 = 0x0004;
const P9_SETATTR_SIZE: u32 = 0x0008;
const P9_SETATTR_ATIME: u32 = 0x0010;
const P9_SETATTR_MTIME: u32 = 0x0020;
const P9_SETATTR_ATIME_SET: u32 = 0x0080;
const P9_SETATTR_MTIME_SET: u32 = 0x0100;
const P9_SETATTR_CTIME: u32 = 0x0400;

const P9_LOCK_TYPE_RDLCK: u8 = 0;
const P9_LOCK_TYPE_WRLCK: u8 = 1;
const P9_LOCK_TYPE_UNLCK: u8 = 2;
const P9_LOCK_SUCCESS: u8 = 0;
const P9_LOCK_BLOCKED: u8 = 1;

const P9_STATS_BASIC: u64 = 0x07ff;
const V9FS_MAGIC: u32 = 0x0102_1997;
const P9_OPTIMAL_BLKSIZE: u32 = 65_536;
const P9_STATFS_BLOCKS: u64 = 262_144; // 16 GiB at 64 KiB blocks
const P9_STATFS_BFREE: u64 = 196_608; // 12 GiB at 64 KiB blocks
const P9_STATFS_BAVAIL: u64 = 196_608; // 12 GiB at 64 KiB blocks

// Linux errno numbers returned in RLERROR
const EPERM: u32 = 1;
const ENOENT: u32 = 2;
const EIO: u32 = 5;
const EBADF: u32 = 9;
const EACCES: u32 = 13;
const EBUSY: u32 = 16;
const EEXIST: u32 = 17;
const ENOTDIR: u32 = 20;
const EISDIR: u32 = 21;
const EINVAL: u32 = 22;
const ENFILE: u32 = 23;
const EFBIG: u32 = 27;
const ENOSPC: u32 = 28;
const EROFS: u32 = 30;
const EPIPE: u32 = 32;
const ENAMETOOLONG: u32 = 36;
const ENOTEMPTY: u32 = 39;
const ELOOP: u32 = 40;
const EILSEQ: u32 = 84;
const EOPNOTSUPP: u32 = 95;
const ESTALE: u32 = 116;

struct VfsExportSpec {
    name: String,
    vfs_prefix: String,
    export_hash: u64,
    attach_claimed: AtomicBool,
    revoked: AtomicBool,
}

#[derive(Clone, Debug)]
struct ByteRangeLock {
    conn_id: u64,
    fid: u32,
    proc_id: u32,
    client_id: String,
    is_write: bool,
    start: u64,
    end_inclusive: u64,
}

/// Optional nanosecond-level 9P2000.L RPC hotspot telemetry (zero overhead when disabled).
#[derive(Debug, Clone, Default)]
pub struct P9ProfileSnapshot {
    pub negotiated_msize: u32,
    pub total_rpcs: u64,
    pub walk_count: u64,
    pub walk_ns: u64,
    pub getattr_count: u64,
    pub getattr_ns: u64,
    pub lopen_count: u64,
    pub lopen_ns: u64,
    pub lcreate_count: u64,
    pub lcreate_ns: u64,
    pub read_count: u64,
    pub read_ns: u64,
    pub read_bytes: u64,
    pub write_count: u64,
    pub write_ns: u64,
    pub write_bytes: u64,
    pub readdir_count: u64,
    pub readdir_ns: u64,
    pub clunk_count: u64,
    pub clunk_ns: u64,
    pub other_count: u64,
    pub other_ns: u64,
    pub vsock_write_ns: u64,
}

#[derive(Default)]
struct P9ProfileCounters {
    enabled: AtomicBool,
    negotiated_msize: std::sync::atomic::AtomicU32,
    walk_count: AtomicU64,
    walk_ns: AtomicU64,
    getattr_count: AtomicU64,
    getattr_ns: AtomicU64,
    lopen_count: AtomicU64,
    lopen_ns: AtomicU64,
    lcreate_count: AtomicU64,
    lcreate_ns: AtomicU64,
    read_count: AtomicU64,
    read_ns: AtomicU64,
    read_bytes: AtomicU64,
    write_count: AtomicU64,
    write_ns: AtomicU64,
    write_bytes: AtomicU64,
    readdir_count: AtomicU64,
    readdir_ns: AtomicU64,
    clunk_count: AtomicU64,
    clunk_ns: AtomicU64,
    other_count: AtomicU64,
    other_ns: AtomicU64,
    vsock_write_ns: AtomicU64,
}

impl P9ProfileCounters {
    fn reset(&self) {
        self.walk_count.store(0, Ordering::Relaxed);
        self.walk_ns.store(0, Ordering::Relaxed);
        self.getattr_count.store(0, Ordering::Relaxed);
        self.getattr_ns.store(0, Ordering::Relaxed);
        self.lopen_count.store(0, Ordering::Relaxed);
        self.lopen_ns.store(0, Ordering::Relaxed);
        self.lcreate_count.store(0, Ordering::Relaxed);
        self.lcreate_ns.store(0, Ordering::Relaxed);
        self.read_count.store(0, Ordering::Relaxed);
        self.read_ns.store(0, Ordering::Relaxed);
        self.read_bytes.store(0, Ordering::Relaxed);
        self.write_count.store(0, Ordering::Relaxed);
        self.write_ns.store(0, Ordering::Relaxed);
        self.write_bytes.store(0, Ordering::Relaxed);
        self.readdir_count.store(0, Ordering::Relaxed);
        self.readdir_ns.store(0, Ordering::Relaxed);
        self.clunk_count.store(0, Ordering::Relaxed);
        self.clunk_ns.store(0, Ordering::Relaxed);
        self.other_count.store(0, Ordering::Relaxed);
        self.other_ns.store(0, Ordering::Relaxed);
        self.vsock_write_ns.store(0, Ordering::Relaxed);
    }

    fn record(&self, mtype: u8, handle_ns: u64, write_ns: u64, io_bytes: u64) {
        self.vsock_write_ns.fetch_add(write_ns, Ordering::Relaxed);
        match mtype {
            TWALK => {
                self.walk_count.fetch_add(1, Ordering::Relaxed);
                self.walk_ns.fetch_add(handle_ns, Ordering::Relaxed);
            }
            TGETATTR => {
                self.getattr_count.fetch_add(1, Ordering::Relaxed);
                self.getattr_ns.fetch_add(handle_ns, Ordering::Relaxed);
            }
            TLOPEN => {
                self.lopen_count.fetch_add(1, Ordering::Relaxed);
                self.lopen_ns.fetch_add(handle_ns, Ordering::Relaxed);
            }
            TLCREATE => {
                self.lcreate_count.fetch_add(1, Ordering::Relaxed);
                self.lcreate_ns.fetch_add(handle_ns, Ordering::Relaxed);
            }
            TREAD => {
                self.read_count.fetch_add(1, Ordering::Relaxed);
                self.read_ns.fetch_add(handle_ns, Ordering::Relaxed);
                self.read_bytes.fetch_add(io_bytes, Ordering::Relaxed);
            }
            TWRITE => {
                self.write_count.fetch_add(1, Ordering::Relaxed);
                self.write_ns.fetch_add(handle_ns, Ordering::Relaxed);
                self.write_bytes.fetch_add(io_bytes, Ordering::Relaxed);
            }
            TREADDIR => {
                self.readdir_count.fetch_add(1, Ordering::Relaxed);
                self.readdir_ns.fetch_add(handle_ns, Ordering::Relaxed);
            }
            TCLUNK => {
                self.clunk_count.fetch_add(1, Ordering::Relaxed);
                self.clunk_ns.fetch_add(handle_ns, Ordering::Relaxed);
            }
            _ => {
                self.other_count.fetch_add(1, Ordering::Relaxed);
                self.other_ns.fetch_add(handle_ns, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> P9ProfileSnapshot {
        let walk_count = self.walk_count.load(Ordering::Relaxed);
        let getattr_count = self.getattr_count.load(Ordering::Relaxed);
        let lopen_count = self.lopen_count.load(Ordering::Relaxed);
        let lcreate_count = self.lcreate_count.load(Ordering::Relaxed);
        let read_count = self.read_count.load(Ordering::Relaxed);
        let write_count = self.write_count.load(Ordering::Relaxed);
        let readdir_count = self.readdir_count.load(Ordering::Relaxed);
        let clunk_count = self.clunk_count.load(Ordering::Relaxed);
        let other_count = self.other_count.load(Ordering::Relaxed);
        P9ProfileSnapshot {
            negotiated_msize: self.negotiated_msize.load(Ordering::Relaxed),
            total_rpcs: walk_count
                + getattr_count
                + lopen_count
                + lcreate_count
                + read_count
                + write_count
                + readdir_count
                + clunk_count
                + other_count,
            walk_count,
            walk_ns: self.walk_ns.load(Ordering::Relaxed),
            getattr_count,
            getattr_ns: self.getattr_ns.load(Ordering::Relaxed),
            lopen_count,
            lopen_ns: self.lopen_ns.load(Ordering::Relaxed),
            lcreate_count,
            lcreate_ns: self.lcreate_ns.load(Ordering::Relaxed),
            read_count,
            read_ns: self.read_ns.load(Ordering::Relaxed),
            read_bytes: self.read_bytes.load(Ordering::Relaxed),
            write_count,
            write_ns: self.write_ns.load(Ordering::Relaxed),
            write_bytes: self.write_bytes.load(Ordering::Relaxed),
            readdir_count,
            readdir_ns: self.readdir_ns.load(Ordering::Relaxed),
            clunk_count,
            clunk_ns: self.clunk_ns.load(Ordering::Relaxed),
            other_count,
            other_ns: self.other_ns.load(Ordering::Relaxed),
            vsock_write_ns: self.vsock_write_ns.load(Ordering::Relaxed),
        }
    }
}

/// 9P2000.L server exposing Nanocell [`SharedVfs`] subtrees to a Linux guest over vsock.
pub(crate) struct VfsP9Server {
    active_vfs: Arc<RwLock<SharedVfs>>,
    vfs_epoch: Arc<AtomicU64>,
    exports: Mutex<HashMap<String, Arc<VfsExportSpec>>>,
    guest_mounts: Mutex<HashMap<String, String>>,
    next_id: Mutex<u64>,
    next_conn_id: AtomicU64,
    locks: Arc<Mutex<HashMap<u64, Vec<ByteRangeLock>>>>,
    unattached_conns: Arc<Workers>,
    profile: P9ProfileCounters,
}

impl VfsP9Server {
    pub(crate) fn attach(vsock: &Arc<VsockHost>, vfs: SharedVfs) -> Arc<Self> {
        let server = Arc::new(Self {
            active_vfs: Arc::new(RwLock::new(vfs)),
            vfs_epoch: Arc::new(AtomicU64::new(0)),
            exports: Mutex::new(HashMap::new()),
            guest_mounts: Mutex::new(HashMap::new()),
            next_id: Mutex::new(1),
            next_conn_id: AtomicU64::new(1),
            locks: Arc::new(Mutex::new(HashMap::new())),
            unattached_conns: Arc::default(),
            profile: P9ProfileCounters::default(),
        });
        let srv = Arc::clone(&server);
        vsock.listen_inline_with_limit(P9_VSOCK_PORT, MAX_P9_CONNS, move || {
            srv.create_inline_handler()
        });
        server
    }

    pub(crate) fn set_profiling(&self, enabled: bool) {
        self.profile.enabled.store(enabled, Ordering::Relaxed);
    }

    pub(crate) fn reset_profile(&self) {
        self.profile.reset();
    }

    pub(crate) fn profile_snapshot(&self) -> P9ProfileSnapshot {
        self.profile.snapshot()
    }

    /// Hot-swap the active VFS view (e.g. a per-exec `PolicyVfs` override) without restarting
    /// the Linux VM or unmounting 9P.
    pub(crate) fn set_active_vfs(&self, vfs: SharedVfs) {
        let mut guard = write_or_recover(&self.active_vfs);
        if Arc::ptr_eq(&*guard, &vfs) {
            return;
        }
        *guard = vfs;
        self.vfs_epoch.fetch_add(1, Ordering::AcqRel);
    }

    fn add_export(&self, vfs_prefix: &str) -> Result<Arc<VfsExportSpec>> {
        let normalized = normalize_path(vfs_prefix)
            .map_err(|e| wasmtime::format_err!("invalid VFS export prefix {vfs_prefix:?}: {e}"))?;
        let mut token = [0u8; 16];
        fill_random_strict(&mut token)
            .map_err(|e| wasmtime::format_err!("9P export token CSPRNG failed: {e}"))?;
        let hex: String = token.iter().map(|b| format!("{b:02x}")).collect();
        let id = {
            let mut next = lock_or_recover(&self.next_id);
            let cur = *next;
            *next += 1;
            cur
        };
        let name = format!("v{id}-{hex}");
        let spec = Arc::new(VfsExportSpec {
            name: name.clone(),
            vfs_prefix: normalized.clone(),
            export_hash: fnv1a_20(&normalized),
            attach_claimed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        });
        lock_or_recover(&self.exports).insert(name, Arc::clone(&spec));
        Ok(spec)
    }

    pub(crate) fn prepare_export(&self, vfs_prefix: &str) -> Result<String> {
        Ok(self.add_export(vfs_prefix)?.name.clone())
    }

    pub(crate) fn record_guest_mount(&self, guest_path: &str, export_name: &str) {
        lock_or_recover(&self.guest_mounts)
            .insert(guest_path.to_string(), export_name.to_string());
    }

    pub(crate) fn discard_export(&self, export_name: &str) {
        if let Some(spec) = lock_or_recover(&self.exports).remove(export_name) {
            spec.revoked.store(true, Ordering::Release);
        }
    }

    /// Register a VFS subtree export and mount it inside the Linux guest at `guest_path`
    /// using `/usr/bin/kwbox 9p <export> <guest_path>`.
    pub(crate) fn mount_in_guest(
        &self,
        vsock: &Arc<VsockHost>,
        guest_path: &str,
        vfs_prefix: &str,
        timeout_ms: u64,
    ) -> Result<()> {
        validate_guest_mount_path(guest_path)?;
        let exp = self.add_export(vfs_prefix)?;
        let mut opts = KwttyExecOptions::simple(
            "/usr/bin/kwbox",
            ["9p", exp.name.as_str(), guest_path],
        );
        opts.user = Some("root".to_string());
        opts.timeout_ms = Some(timeout_ms);

        let res = match exec_subprocess(vsock, &opts) {
            Ok(res) => res,
            Err(err) => {
                self.discard_export(&exp.name);
                return Err(err);
            }
        };
        if res.exit_code != Some(0) {
            self.discard_export(&exp.name);
            let msg = format!(
                "{} {}",
                res.stderr_lossy().trim(),
                res.stdout_lossy().trim()
            );
            bail!(
                "9P mount {guest_path} (vfs {vfs_prefix}) failed (exit {:?}): {}",
                res.exit_code,
                msg.trim()
            );
        }
        lock_or_recover(&self.guest_mounts).insert(guest_path.to_string(), exp.name.clone());
        Ok(())
    }

    /// Unmount a previously mounted 9P subtree inside the Linux guest and remove its export.
    pub(crate) fn unmount_in_guest(
        &self,
        vsock: &Arc<VsockHost>,
        guest_path: &str,
        timeout_ms: u64,
    ) -> Result<()> {
        validate_guest_mount_path(guest_path)?;
        let mut opts = KwttyExecOptions::simple(
            "/bin/sh",
            [
                "-c",
                "umount \"$1\" 2>/dev/null || umount -l \"$1\" 2>/dev/null || true",
                "--",
                guest_path,
            ],
        );
        opts.user = Some("root".to_string());
        opts.timeout_ms = Some(timeout_ms);
        let _ = exec_subprocess(vsock, &opts);
        if let Some(export_name) = lock_or_recover(&self.guest_mounts).remove(guest_path) {
            self.discard_export(&export_name);
        }
        Ok(())
    }

    fn create_inline_handler(self: &Arc<Self>) -> Option<Box<dyn InlineVsockHandler>> {
        let unattached_permit = self.unattached_conns.acquire(MAX_UNATTACHED_CONNS)?;
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let session = P9ConnSession::new(
            conn_id,
            Arc::clone(&self.active_vfs),
            Arc::clone(&self.vfs_epoch),
            Arc::clone(&self.locks),
        );
        Some(Box::new(P9InlineHandler {
            server: Arc::clone(self),
            unattached_permit: Some(unattached_permit),
            attach_deadline: Instant::now() + PREATTACH_TIMEOUT,
            preattach_frames: 0,
            session,
            rx_buf: Vec::new(),
            rx_consumed: 0,
            writer: Writer::new(4096),
        }))
    }
}

struct P9InlineHandler {
    server: Arc<VfsP9Server>,
    unattached_permit: Option<WorkerPermit>,
    attach_deadline: Instant,
    preattach_frames: usize,
    session: P9ConnSession,
    rx_buf: Vec<u8>,
    rx_consumed: usize,
    writer: Writer,
}

impl P9InlineHandler {
    fn dispatch_frame(&mut self, frame: &[u8], out_reply: &mut Vec<u8>) -> InlineAction {
        let attached = self.session.export.is_some();
        if !attached {
            if self.preattach_frames >= MAX_PREATTACH_FRAMES
                || Instant::now() >= self.attach_deadline
            {
                return InlineAction::Close;
            }
            self.preattach_frames += 1;
        }
        let mtype = frame[4];
        let tag = u16::from_le_bytes([frame[5], frame[6]]);

        let prof = self.server.profile.enabled.load(Ordering::Relaxed);
        let t_handle = prof.then(Instant::now);

        if mtype == TREAD {
            let read_res = self.session.handle_read(&frame[HDR_LEN..], tag);
            let handle_ns = t_handle.map_or(0, |t| t.elapsed().as_nanos() as u64);
            let io_bytes = read_res
                .as_ref()
                .map_or(0, |r| r.len().saturating_sub(HDR_LEN + 4) as u64);
            let t_write = prof.then(Instant::now);
            match read_res {
                Ok(reply) => out_reply.extend_from_slice(reply),
                Err(errno) => {
                    self.writer.reset();
                    self.writer.u32(errno);
                    let reply = self.writer.finish_in_place(RLERROR, tag);
                    out_reply.extend_from_slice(reply);
                }
            }
            if prof {
                let write_ns = t_write.map_or(0, |t| t.elapsed().as_nanos() as u64);
                self.server
                    .profile
                    .record(TREAD, handle_ns, write_ns, io_bytes);
            }
        } else {
            let res = self.session.handle(
                &self.server.exports,
                mtype,
                &frame[HDR_LEN..],
                &mut self.writer,
            );
            if mtype == TVERSION && res.is_ok() {
                self.server
                    .profile
                    .negotiated_msize
                    .store(self.session.msize, Ordering::Relaxed);
            }
            let handle_ns = t_handle.map_or(0, |t| t.elapsed().as_nanos() as u64);
            let io_bytes = if mtype == TWRITE && res.is_ok() && self.writer.buf.len() >= HDR_LEN + 4
            {
                u32::from_le_bytes([
                    self.writer.buf[HDR_LEN],
                    self.writer.buf[HDR_LEN + 1],
                    self.writer.buf[HDR_LEN + 2],
                    self.writer.buf[HDR_LEN + 3],
                ]) as u64
            } else {
                0
            };
            let reply = match res {
                Ok(()) => self.writer.finish_in_place(mtype + 1, tag),
                Err(errno) => {
                    self.writer.reset();
                    self.writer.u32(errno);
                    self.writer.finish_in_place(RLERROR, tag)
                }
            };
            if self.session.export.is_some() {
                drop(self.unattached_permit.take());
            }
            let t_write = prof.then(Instant::now);
            out_reply.extend_from_slice(reply);
            if prof {
                let write_ns = t_write.map_or(0, |t| t.elapsed().as_nanos() as u64);
                self.server
                    .profile
                    .record(mtype, handle_ns, write_ns, io_bytes);
            }
        }

        if self
            .session
            .export
            .as_ref()
            .is_some_and(|e| e.revoked.load(Ordering::Acquire))
        {
            return InlineAction::Close;
        }
        InlineAction::Continue
    }
}

impl InlineVsockHandler for P9InlineHandler {
    fn on_data(&mut self, payload: &[u8], out_reply: &mut Vec<u8>) -> InlineAction {
        // Zero-copy fast path: single complete 9P frame in one vsock packet (99%+ of RPCs).
        if self.rx_buf.is_empty() && payload.len() >= HDR_LEN {
            let size =
                u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
            let max_size = self.session.msize as usize;
            if size < HDR_LEN || size > max_size {
                return InlineAction::Close;
            }
            if payload.len() == size {
                return self.dispatch_frame(payload, out_reply);
            }
        }

        // General path: fragmented multi-packet 9P frame (e.g. 128 KiB TWRITE) or coalesced frames.
        if self.rx_consumed > 0 && self.rx_consumed >= self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_consumed = 0;
        } else if self.rx_consumed >= 4096 && self.rx_consumed * 2 >= self.rx_buf.len() {
            self.rx_buf.drain(..self.rx_consumed);
            self.rx_consumed = 0;
        }
        self.rx_buf.extend_from_slice(payload);
        let mut rx = std::mem::take(&mut self.rx_buf);
        let mut consumed = self.rx_consumed;

        let mut action = InlineAction::Continue;
        loop {
            let avail = rx.len() - consumed;
            if avail < 4 {
                break;
            }
            let size = u32::from_le_bytes([
                rx[consumed],
                rx[consumed + 1],
                rx[consumed + 2],
                rx[consumed + 3],
            ]) as usize;
            let max_size = self.session.msize as usize;
            if size < HDR_LEN || size > max_size {
                action = InlineAction::Close;
                break;
            }
            if avail < size {
                break;
            }
            let frame_end = consumed + size;
            action = self.dispatch_frame(&rx[consumed..frame_end], out_reply);
            consumed = frame_end;
            if !matches!(action, InlineAction::Continue) {
                break;
            }
        }

        if consumed >= rx.len() {
            rx.clear();
            consumed = 0;
            let shrink_limit = (self.session.msize as usize).saturating_mul(2).max(512 * 1024);
            if rx.capacity() > shrink_limit {
                rx.shrink_to(self.session.msize as usize);
            }
        }
        self.rx_buf = rx;
        self.rx_consumed = consumed;
        action
    }

    fn on_close(&mut self) {
        self.session.close_all_fids();
        self.unattached_permit.take();
    }
}

struct DirCacheEntry {
    name: String,
    qtype: u8,
    dtype: u8,
    qid_path: u64,
}

struct SessionDirCacheEntry {
    vfs_epoch: u64,
    rev: i64,
    mtime_ms: i64,
    ctime_ms: i64,
    size: u64,
    lru: u64,
    entries: Arc<Vec<DirCacheEntry>>,
}

struct FidState {
    rel_path: String, // "" for root, else "a/b/c" without leading slash
    is_dir: bool,
    open_ino: Option<i64>,
    open_vfs: Option<SharedVfs>,
    can_read: bool,
    can_write: bool,
    append: bool,
    invalidated: bool,
    unlinked: bool,
    dir_entries: Option<Arc<Vec<DirCacheEntry>>>,
    dir_cache_lru: u64,
}

const FLAT_FID_SLOTS: usize = 4096;

/// Hybrid O(1) fid table: direct `Vec<Option<FidState>>` array indexing for sequential Linux
/// v9fs fids `0..4096` (zero SipHash on every 9P RPC) with `HashMap` fallback for larger fids.
struct FidTable {
    flat: Vec<Option<FidState>>,
    overflow: HashMap<u32, FidState>,
    count: usize,
}

impl FidTable {
    fn new() -> Self {
        Self {
            flat: Vec::with_capacity(64),
            overflow: HashMap::new(),
            count: 0,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.count
    }

    #[inline]
    fn contains_key(&self, fid: &u32) -> bool {
        let idx = *fid as usize;
        if idx < FLAT_FID_SLOTS {
            self.flat.get(idx).is_some_and(Option::is_some)
        } else {
            self.overflow.contains_key(fid)
        }
    }

    #[inline]
    fn get(&self, fid: &u32) -> Option<&FidState> {
        let idx = *fid as usize;
        if idx < FLAT_FID_SLOTS {
            self.flat.get(idx)?.as_ref()
        } else {
            self.overflow.get(fid)
        }
    }

    #[inline]
    fn get_mut(&mut self, fid: &u32) -> Option<&mut FidState> {
        let idx = *fid as usize;
        if idx < FLAT_FID_SLOTS {
            self.flat.get_mut(idx)?.as_mut()
        } else {
            self.overflow.get_mut(fid)
        }
    }

    #[inline]
    fn insert(&mut self, fid: u32, state: FidState) -> Option<FidState> {
        let idx = fid as usize;
        if idx < FLAT_FID_SLOTS {
            if self.flat.len() <= idx {
                self.flat.resize_with(idx + 1, || None);
            }
            let prev = self.flat[idx].replace(state);
            if prev.is_none() {
                self.count += 1;
            }
            prev
        } else {
            let prev = self.overflow.insert(fid, state);
            if prev.is_none() {
                self.count += 1;
            }
            prev
        }
    }

    #[inline]
    fn remove(&mut self, fid: &u32) -> Option<FidState> {
        let idx = *fid as usize;
        if idx < FLAT_FID_SLOTS {
            let prev = self.flat.get_mut(idx)?.take();
            if prev.is_some() {
                self.count -= 1;
            }
            prev
        } else {
            let prev = self.overflow.remove(fid);
            if prev.is_some() {
                self.count -= 1;
            }
            prev
        }
    }

    fn clear(&mut self) {
        self.flat.clear();
        self.overflow.clear();
        self.count = 0;
    }

    fn iter(&self) -> impl Iterator<Item = (u32, &FidState)> {
        self.flat
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|f| (i as u32, f)))
            .chain(self.overflow.iter().map(|(&k, v)| (k, v)))
    }

    #[cfg(test)]
    fn values(&self) -> impl Iterator<Item = &FidState> {
        self.flat.iter().flatten().chain(self.overflow.values())
    }

    fn values_mut(&mut self) -> impl Iterator<Item = &mut FidState> {
        self.flat
            .iter_mut()
            .flatten()
            .chain(self.overflow.values_mut())
    }
}

struct P9ConnSession {
    conn_id: u64,
    active_vfs: Arc<RwLock<SharedVfs>>,
    cached_vfs: SharedVfs,
    vfs_epoch: Arc<AtomicU64>,
    seen_vfs_epoch: u64,
    locks: Arc<Mutex<HashMap<u64, Vec<ByteRangeLock>>>>,
    locked_fids: HashSet<u32>,
    msize: u32,
    export: Option<Arc<VfsExportSpec>>,
    fids: FidTable,
    cached_dir_count: usize,
    dir_cache_tick: u64,
    session_dir_cache: HashMap<String, SessionDirCacheEntry>,
    read_buf: Vec<u8>,
    path_scratch: String,
}

fn vfs_lstat_shared_or_lock(vfs: &SharedVfs, path: &str) -> VfsResult<VfsStat> {
    let shared = {
        let g = vfs
            .read()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.lstat_shared(path)
    };
    match shared {
        Ok(Some(st)) => Ok(st),
        Ok(None) => {
            let mut g = vfs
                .lock()
                .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
            g.lstat(path)
        }
        Err(e) => Err(e),
    }
}

fn vfs_readdir_shared_or_lock(vfs: &SharedVfs, path: &str) -> VfsResult<Vec<VfsDirent>> {
    let shared = {
        let g = vfs
            .read()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.readdir_shared(path)
    };
    match shared {
        Ok(Some(entries)) => Ok(entries),
        Ok(None) => {
            let mut g = vfs
                .lock()
                .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
            g.readdir(path)
        }
        Err(e) => Err(e),
    }
}

fn vfs_readlink_shared_or_lock(vfs: &SharedVfs, path: &str) -> VfsResult<String> {
    let shared = {
        let g = vfs
            .read()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.readlink_shared(path)
    };
    match shared {
        Ok(Some(target)) => Ok(target),
        Ok(None) => {
            let mut g = vfs
                .lock()
                .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
            g.readlink(path)
        }
        Err(e) => Err(e),
    }
}

fn vfs_read_at_into_shared_or_lock(
    vfs: &SharedVfs,
    path: &str,
    offset: u64,
    dst: &mut [u8],
) -> VfsResult<usize> {
    let shared = {
        let g = vfs
            .read()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.read_at_into_shared(path, offset, dst)
    };
    match shared {
        Ok(Some(n)) => Ok(n),
        Ok(None) => {
            let mut g = vfs
                .lock()
                .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
            g.read_at_into(path, offset, dst)
        }
        Err(e) => Err(e),
    }
}

fn vfs_stat_inode_shared_or_lock(vfs: &SharedVfs, ino: i64) -> VfsResult<VfsStat> {
    let shared = {
        let g = vfs
            .read()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        g.stat_inode_shared(ino)
    };
    match shared {
        Ok(Some(st)) => Ok(st),
        Ok(None) => {
            let mut g = vfs
                .lock()
                .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
            g.stat_inode(ino)
        }
        Err(e) => Err(e),
    }
}

/// Holds a single shared `RwLockReadGuard` across multi-step read-only operations (`TWALK`),
/// dropping it and lazily falling back to an exclusive write lock only if a backend returns
/// `Ok(None)` from a shared method.
struct SharedWalkGuard<'a> {
    vfs: &'a SharedVfs,
    read_guard: Option<std::sync::RwLockReadGuard<'a, Box<dyn nanocell_vfs::Vfs>>>,
    write_guard: Option<std::sync::RwLockWriteGuard<'a, Box<dyn nanocell_vfs::Vfs>>>,
}

impl<'a> SharedWalkGuard<'a> {
    fn new(vfs: &'a SharedVfs) -> std::result::Result<Self, u32> {
        let read_guard = vfs.read().map_err(|_| EIO)?;
        Ok(Self {
            vfs,
            read_guard: Some(read_guard),
            write_guard: None,
        })
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        if let Some(ref g) = self.read_guard {
            match g.lstat_shared(path) {
                Ok(Some(st)) => return Ok(st),
                Ok(None) => {
                    // Drop the shared read guard BEFORE acquiring the exclusive lock.
                    self.read_guard = None;
                }
                Err(e) => return Err(e),
            }
        }
        if self.write_guard.is_none() {
            self.write_guard = Some(
                self.vfs
                    .lock()
                    .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?,
            );
        }
        self.write_guard
            .as_mut()
            .expect("write guard initialized")
            .lstat(path)
    }
}

fn check_vfs_policy(
    cached_vfs: &SharedVfs,
    open_vfs: &SharedVfs,
    mapped: &str,
    need_write: bool,
    need_read: bool,
) -> std::result::Result<(), u32> {
    if Arc::ptr_eq(open_vfs, cached_vfs) {
        return Ok(());
    }
    let res = if need_write {
        let mut g = cached_vfs.lock().map_err(|_| EIO)?;
        g.write_at(mapped, 0, &[]).map(|_| ())
    } else if need_read {
        vfs_read_at_into_shared_or_lock(cached_vfs, mapped, 0, &mut []).map(|_| ())
    } else {
        vfs_lstat_shared_or_lock(cached_vfs, mapped).map(|_| ())
    };
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.is_code(VfsErrorCode::Eacces) || e.is_code(VfsErrorCode::Erofs) => {
            Err(vfs_err_to_errno(e))
        }
        // Non-policy errors (e.g. ENOENT on an unlinked open fd) are allowed to fall
        // through to the retained open inode.
        Err(_) => Ok(()),
    }
}

impl P9ConnSession {
    fn new(
        conn_id: u64,
        active_vfs: Arc<RwLock<SharedVfs>>,
        vfs_epoch: Arc<AtomicU64>,
        locks: Arc<Mutex<HashMap<u64, Vec<ByteRangeLock>>>>,
    ) -> Self {
        // Load `vfs_epoch` before cloning `active_vfs` so any concurrent `set_active_vfs`
        // causes the next `sync_vfs_epoch()` to refresh rather than observe a stale view.
        let seen_vfs_epoch = vfs_epoch.load(Ordering::Acquire);
        let cached_vfs = Arc::clone(&*read_or_recover(&active_vfs));
        Self {
            conn_id,
            active_vfs,
            cached_vfs,
            vfs_epoch,
            seen_vfs_epoch,
            locks,
            locked_fids: HashSet::new(),
            msize: DEFAULT_MSIZE,
            export: None,
            fids: FidTable::new(),
            cached_dir_count: 0,
            dir_cache_tick: 0,
            session_dir_cache: HashMap::new(),
            read_buf: Vec::new(),
            path_scratch: String::with_capacity(256),
        }
    }

    #[inline]
    fn current_vfs(&self) -> &SharedVfs {
        &self.cached_vfs
    }

    fn sync_vfs_epoch(&mut self) {
        let epoch = self.vfs_epoch.load(Ordering::Acquire);
        if epoch != self.seen_vfs_epoch {
            self.cached_vfs = Arc::clone(&*read_or_recover(&self.active_vfs));
            for state in self.fids.values_mut() {
                state.dir_entries = None;
                state.dir_cache_lru = 0;
            }
            self.cached_dir_count = 0;
            self.session_dir_cache.clear();
            self.seen_vfs_epoch = epoch;
        }
    }

    #[inline]
    fn invalidate_session_dir(&mut self, exp: &VfsExportSpec, rel_dir: &str) {
        if self.session_dir_cache.is_empty() {
            return;
        }
        Self::map_path_into(exp, rel_dir, &mut self.path_scratch);
        self.session_dir_cache.remove(&self.path_scratch);
    }

    fn invalidate_session_dir_and_subtree(&mut self, exp: &VfsExportSpec, rel_path: &str) {
        if self.session_dir_cache.is_empty() {
            return;
        }
        Self::map_path_into(exp, parent_rel(rel_path), &mut self.path_scratch);
        self.session_dir_cache.remove(&self.path_scratch);
        Self::map_path_into(exp, rel_path, &mut self.path_scratch);
        let target = self.path_scratch.as_str();
        self.session_dir_cache.retain(|k, _| {
            if k == target || target == "/" {
                return false;
            }
            !k.strip_prefix(target)
                .is_some_and(|rest| rest.starts_with('/'))
        });
    }

    fn close_fid_handle(state: &mut FidState) -> bool {
        if let (Some(ino), Some(vfs)) = (state.open_ino.take(), state.open_vfs.take())
            && let Ok(mut guard) = vfs.lock()
        {
            guard.close_inode(ino);
        }
        state.can_read = false;
        state.can_write = false;
        state.append = false;
        state.unlinked = false;
        let had_dir = state.dir_entries.take().is_some();
        state.dir_cache_lru = 0;
        had_dir
    }

    fn release_fid_locks(&mut self, fid: u32) {
        if !self.locked_fids.remove(&fid) {
            return;
        }
        let mut table = lock_or_recover(&self.locks);
        table.retain(|_, list| {
            list.retain(|l| !(l.conn_id == self.conn_id && l.fid == fid));
            !list.is_empty()
        });
    }

    fn release_conn_locks(&mut self) {
        if self.locked_fids.is_empty() {
            return;
        }
        self.locked_fids.clear();
        let mut table = lock_or_recover(&self.locks);
        table.retain(|_, list| {
            list.retain(|l| l.conn_id != self.conn_id);
            !list.is_empty()
        });
    }

    fn close_all_fids(&mut self) {
        for state in self.fids.values_mut() {
            let _ = Self::close_fid_handle(state);
        }
        self.fids.clear();
        self.cached_dir_count = 0;
        self.session_dir_cache.clear();
        self.release_conn_locks();
    }

    fn get_valid_fid(&self, fid: u32) -> std::result::Result<&FidState, u32> {
        let f = self.fids.get(&fid).ok_or(EBADF)?;
        if f.invalidated {
            return Err(ESTALE);
        }
        Ok(f)
    }

    fn fid_qid_path(&mut self, exp: &VfsExportSpec, fid: u32) -> std::result::Result<u64, u32> {
        let f = self.fids.get(&fid).ok_or(EBADF)?;
        if f.invalidated {
            return Err(ESTALE);
        }
        let st = if let (Some(ino), Some(ovfs)) = (f.open_ino, f.open_vfs.as_ref()) {
            if !Arc::ptr_eq(ovfs, &self.cached_vfs) {
                Self::map_path_into(exp, &f.rel_path, &mut self.path_scratch);
                check_vfs_policy(&self.cached_vfs, ovfs, &self.path_scratch, false, false)?;
            }
            vfs_stat_inode_shared_or_lock(ovfs, ino).map_err(vfs_err_to_errno)?
        } else {
            Self::map_path_into(exp, &f.rel_path, &mut self.path_scratch);
            vfs_lstat_shared_or_lock(&self.cached_vfs, &self.path_scratch)
                .map_err(vfs_err_to_errno)?
        };
        Ok(compute_qid_path_parts(
            st.file_type,
            st.ino,
            &exp.vfs_prefix,
            &f.rel_path,
            None,
            exp.export_hash,
        ))
    }

    fn invalidate_fids_under(&mut self, rel_path: &str) {
        if rel_path.is_empty() {
            return;
        }
        let prefix = format!("{rel_path}/");
        for state in self.fids.values_mut() {
            if state.rel_path == rel_path || state.rel_path.starts_with(&prefix) {
                if state.open_ino.is_some() {
                    // Preserve POSIX unlink-while-open semantics on active file handles.
                    state.unlinked = true;
                    if state.dir_entries.take().is_some() {
                        self.cached_dir_count = self.cached_dir_count.saturating_sub(1);
                    }
                    state.dir_cache_lru = 0;
                } else {
                    state.invalidated = true;
                    state.is_dir = false;
                    if Self::close_fid_handle(state) {
                        self.cached_dir_count = self.cached_dir_count.saturating_sub(1);
                    }
                }
            }
        }
    }

    fn read_into_session_buf(&mut self, body: &[u8]) -> std::result::Result<usize, u32> {
        let exp = self.export.as_ref().ok_or(EBADF)?;
        if exp.revoked.load(Ordering::Acquire) {
            return Err(ESTALE);
        }
        let mut r = Reader::new(body);
        let fid = r.u32()?;
        let offset = r.u64()?;
        let req_count = r.u32()? as usize;
        let count = req_count.min((self.msize as usize).saturating_sub(HDR_LEN + 4));
        let f = self.fids.get(&fid).ok_or(EBADF)?;
        if f.invalidated {
            return Err(ESTALE);
        }
        if f.is_dir {
            return Err(EISDIR);
        }
        if !f.can_read {
            return Err(EBADF);
        }
        let needed = HDR_LEN + 4 + count;
        if self.read_buf.len() < needed {
            self.read_buf.resize(needed, 0);
        }
        let dst = &mut self.read_buf[HDR_LEN + 4..needed];
        if let (Some(ino), Some(ovfs)) = (f.open_ino, f.open_vfs.as_ref()) {
            if !Arc::ptr_eq(ovfs, &self.cached_vfs) {
                Self::map_path_into(exp, &f.rel_path, &mut self.path_scratch);
                check_vfs_policy(&self.cached_vfs, ovfs, &self.path_scratch, false, true)?;
            }
            let shared_res = {
                let g = ovfs.read().map_err(|_| EIO)?;
                g.read_inode_at_into_shared(ino, offset, dst)
            };
            match shared_res {
                Ok(Some(n)) => Ok(n),
                Ok(None) => {
                    let mut g = ovfs.lock().map_err(|_| EIO)?;
                    g.read_inode_at_into(ino, offset, dst)
                        .map_err(vfs_err_to_errno)
                }
                Err(e) => Err(vfs_err_to_errno(e)),
            }
        } else {
            Self::map_path_into(exp, &f.rel_path, &mut self.path_scratch);
            vfs_read_at_into_shared_or_lock(&self.cached_vfs, &self.path_scratch, offset, dst)
                .map_err(vfs_err_to_errno)
        }
    }

    /// Zero-zeroing `TREAD` fast path: writes the 9P header + byte count directly into
    /// `self.read_buf` (grown lazily once up to `msize`, never shrunk/cleared per RPC)
    /// and returns the framed `RREAD` slice ready to write to the vsock stream.
    fn handle_read(&mut self, body: &[u8], tag: u16) -> std::result::Result<&[u8], u32> {
        self.sync_vfs_epoch();
        let n = self.read_into_session_buf(body)?;
        let total = HDR_LEN + 4 + n;
        self.read_buf[0..4].copy_from_slice(&(total as u32).to_le_bytes());
        self.read_buf[4] = TREAD + 1;
        self.read_buf[5..7].copy_from_slice(&tag.to_le_bytes());
        self.read_buf[HDR_LEN..HDR_LEN + 4].copy_from_slice(&(n as u32).to_le_bytes());
        Ok(&self.read_buf[..total])
    }

    fn map_path(exp: &VfsExportSpec, rel: &str) -> String {
        let mut out = String::with_capacity(exp.vfs_prefix.len() + 1 + rel.len());
        Self::map_path_into(exp, rel, &mut out);
        out
    }

    #[inline]
    fn map_path_into(exp: &VfsExportSpec, rel: &str, out: &mut String) {
        out.clear();
        if rel.is_empty() {
            out.push_str(&exp.vfs_prefix);
        } else if exp.vfs_prefix == "/" {
            out.push('/');
            out.push_str(rel);
        } else {
            out.push_str(&exp.vfs_prefix);
            out.push('/');
            out.push_str(rel);
        }
    }

    fn handle(
        &mut self,
        exports: &Mutex<HashMap<String, Arc<VfsExportSpec>>>,
        mtype: u8,
        body: &[u8],
        w: &mut Writer,
    ) -> std::result::Result<(), u32> {
        w.reset();
        self.sync_vfs_epoch();
        let mut r = Reader::new(body);

        if mtype == TFLUSH {
            return Ok(());
        }
        if mtype == TVERSION {
            let req_msize = r.u32()?;
            let ver = r.str()?;
            if req_msize < 4096 {
                return Err(EINVAL);
            }
            self.msize = req_msize.min(DEFAULT_MSIZE);
            self.close_all_fids();
            w.u32(self.msize);
            w.str(if ver.starts_with(P9_VERSION) {
                P9_VERSION
            } else {
                "unknown"
            });
            return Ok(());
        }
        if mtype == TAUTH {
            return Err(EOPNOTSUPP);
        }
        if mtype == TATTACH {
            let fid = r.u32()?;
            if self.fids.len() >= MAX_FIDS_PER_CONN || self.fids.contains_key(&fid) {
                return Err(ENOSPC);
            }
            let _afid = r.u32()?;
            let _uname = r.str()?;
            let aname = r.str()?;
            let exp = {
                let map = lock_or_recover(exports);
                let mut matched = None;
                for (key, spec) in map.iter() {
                    if ct_eq(key.as_bytes(), aname.as_bytes()) {
                        matched = Some(Arc::clone(spec));
                    }
                }
                matched
            }
            .ok_or(ENOENT)?;

            if exp.revoked.load(Ordering::Acquire) {
                return Err(ENOENT);
            }

            let same_export = self
                .export
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, &exp));
            if self.export.is_some() && !same_export {
                return Err(ENOENT);
            }

            let root_path = Self::map_path(&exp, "");
            let st = vfs_lstat_shared_or_lock(self.current_vfs(), &root_path)
                .map_err(vfs_err_to_errno)?;
            if st.file_type != FileType::Dir {
                return Err(ENOTDIR);
            }
            if !same_export
                && exp
                    .attach_claimed
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
            {
                return Err(EBUSY);
            }
            self.export = Some(Arc::clone(&exp));
            self.fids.insert(
                fid,
                FidState {
                    rel_path: String::new(),
                    is_dir: true,
                    open_ino: None,
                    open_vfs: None,
                    can_read: false,
                    can_write: false,
                    append: false,
                    invalidated: false,
                    unlinked: false,
                    dir_entries: None,
                    dir_cache_lru: 0,
                },
            );
            w.qid(&st, &root_path, exp.export_hash, self.seen_vfs_epoch);
            return Ok(());
        }

        let exp = self.export.clone().ok_or(EBADF)?;
        if exp.revoked.load(Ordering::Acquire) {
            return Err(ESTALE);
        }

        match mtype {
            TWALK => {
                let fid = r.u32()?;
                let newfid = r.u32()?;
                let nwname = r.u16()? as usize;
                if nwname > 16 || (fid != newfid && self.fids.contains_key(&newfid)) {
                    return Err(EINVAL);
                }
                if fid != newfid && self.fids.len() >= MAX_FIDS_PER_CONN {
                    return Err(ENFILE);
                }
                let mut names = [""; 16];
                for slot in &mut names[..nwname] {
                    *slot = r.str()?;
                }
                let (mut cur_rel, mut cur_is_dir) = {
                    let base = self.get_valid_fid(fid)?;
                    if base.unlinked {
                        return Err(ENOENT);
                    }
                    if base.open_ino.is_some() || base.can_read || base.can_write {
                        return Err(EINVAL);
                    }
                    let rel = if nwname == 0 {
                        base.rel_path.clone()
                    } else {
                        let extra: usize = names[..nwname].iter().map(|s| s.len() + 1).sum();
                        let mut s = String::with_capacity(base.rel_path.len() + extra);
                        s.push_str(&base.rel_path);
                        s
                    };
                    (rel, base.is_dir)
                };
                let mut qids = [(0u8, 0u32, 0u64); 16];
                let mut nqids = 0usize;

                if nwname > 0 {
                    let vfs_epoch = self.seen_vfs_epoch;
                    let mut g = SharedWalkGuard::new(&self.cached_vfs)?;
                    for (i, &name) in names[..nwname].iter().enumerate() {
                        if !cur_is_dir {
                            if i == 0 {
                                return Err(ENOTDIR);
                            }
                            break;
                        }
                        if name == "." {
                            Self::map_path_into(&exp, &cur_rel, &mut self.path_scratch);
                            match g.lstat(&self.path_scratch) {
                                Ok(st) => {
                                    qids[nqids] = stat_to_qid(
                                        &st,
                                        &self.path_scratch,
                                        exp.export_hash,
                                        vfs_epoch,
                                    );
                                    nqids += 1;
                                    cur_is_dir = st.file_type == FileType::Dir;
                                }
                                Err(e) => {
                                    if i == 0 {
                                        return Err(vfs_err_to_errno(e));
                                    }
                                    break;
                                }
                            }
                        } else if name == ".." {
                            let parent_len = parent_rel(&cur_rel).len();
                            Self::map_path_into(
                                &exp,
                                &cur_rel[..parent_len],
                                &mut self.path_scratch,
                            );
                            match g.lstat(&self.path_scratch) {
                                Ok(st) => {
                                    qids[nqids] = stat_to_qid(
                                        &st,
                                        &self.path_scratch,
                                        exp.export_hash,
                                        vfs_epoch,
                                    );
                                    nqids += 1;
                                    cur_is_dir = st.file_type == FileType::Dir;
                                    cur_rel.truncate(parent_len);
                                }
                                Err(e) => {
                                    if i == 0 {
                                        return Err(vfs_err_to_errno(e));
                                    }
                                    break;
                                }
                            }
                        } else {
                            if let Err(e) = validate_component(name) {
                                if i == 0 {
                                    return Err(e);
                                }
                                break;
                            }
                            let new_len = if cur_rel.is_empty() {
                                name.len()
                            } else {
                                cur_rel.len() + 1 + name.len()
                            };
                            if new_len > 4096 {
                                if i == 0 {
                                    return Err(ENAMETOOLONG);
                                }
                                break;
                            }
                            let prev_len = cur_rel.len();
                            if !cur_rel.is_empty() {
                                cur_rel.push('/');
                            }
                            cur_rel.push_str(name);
                            Self::map_path_into(&exp, &cur_rel, &mut self.path_scratch);
                            match g.lstat(&self.path_scratch) {
                                Ok(st) => {
                                    qids[nqids] = stat_to_qid(
                                        &st,
                                        &self.path_scratch,
                                        exp.export_hash,
                                        vfs_epoch,
                                    );
                                    nqids += 1;
                                    cur_is_dir = st.file_type == FileType::Dir;
                                }
                                Err(e) => {
                                    cur_rel.truncate(prev_len);
                                    if i == 0 {
                                        return Err(vfs_err_to_errno(e));
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }

                if nqids == nwname {
                    if fid == newfid
                        && let Some(old) = self.fids.get_mut(&fid)
                        && Self::close_fid_handle(old)
                    {
                        self.cached_dir_count = self.cached_dir_count.saturating_sub(1);
                    }
                    self.fids.insert(
                        newfid,
                        FidState {
                            rel_path: cur_rel,
                            is_dir: cur_is_dir,
                            open_ino: None,
                            open_vfs: None,
                            can_read: false,
                            can_write: false,
                            append: false,
                            invalidated: false,
                            unlinked: false,
                            dir_entries: None,
                            dir_cache_lru: 0,
                        },
                    );
                }
                w.u16(nqids as u16);
                for &(qt, ver, path) in &qids[..nqids] {
                    w.u8(qt);
                    w.u32(ver);
                    w.u64(path);
                }
                Ok(())
            }
            TCLUNK => {
                let fid = r.u32()?;
                let mut f = self.fids.remove(&fid).ok_or(EBADF)?;
                if Self::close_fid_handle(&mut f) {
                    self.cached_dir_count = self.cached_dir_count.saturating_sub(1);
                }
                self.release_fid_locks(fid);
                Ok(())
            }
            TREMOVE => {
                let fid = r.u32()?;
                let mut f = self.fids.remove(&fid).ok_or(EBADF)?;
                let invalidated = f.invalidated;
                let unlinked = f.unlinked;
                if Self::close_fid_handle(&mut f) {
                    self.cached_dir_count = self.cached_dir_count.saturating_sub(1);
                }
                self.release_fid_locks(fid);
                if invalidated {
                    return Err(ESTALE);
                }
                if unlinked {
                    return Err(ENOENT);
                }
                if f.rel_path.is_empty() {
                    return Err(EBUSY);
                }
                Self::map_path_into(&exp, &f.rel_path, &mut self.path_scratch);
                {
                    let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
                    if f.is_dir {
                        g.rmdir(&self.path_scratch, false)
                            .map_err(vfs_err_to_errno)?;
                    } else {
                        g.unlink(&self.path_scratch).map_err(vfs_err_to_errno)?;
                    }
                }
                self.invalidate_fids_under(&f.rel_path);
                self.invalidate_session_dir_and_subtree(&exp, &f.rel_path);
                Ok(())
            }
            TSTATFS => {
                let fid = r.u32()?;
                self.get_valid_fid(fid)?;
                // Generous virtual capacity (16 GiB total, 12 GiB free) so package managers
                // and compilers on /work do not spuriously fail disk-space preflight checks.
                w.u32(V9FS_MAGIC);
                w.u32(P9_OPTIMAL_BLKSIZE);
                w.u64(P9_STATFS_BLOCKS); // blocks
                w.u64(P9_STATFS_BFREE); // bfree
                w.u64(P9_STATFS_BAVAIL); // bavail
                w.u64(1_048_576); // files
                w.u64(900_000); // ffree
                w.u64(exp.export_hash); // fsid
                w.u32(255); // namelen
                Ok(())
            }
            TLOPEN => {
                let fid = r.u32()?;
                let flags = r.u32()?;
                let fid_is_dir = {
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    if f.invalidated {
                        return Err(ESTALE);
                    }
                    if f.unlinked {
                        return Err(ENOENT);
                    }
                    Self::map_path_into(&exp, &f.rel_path, &mut self.path_scratch);
                    f.is_dir
                };
                let acc = flags & O_ACCMODE;
                let read = acc == 0 || acc == 2;
                let write = acc == 1 || acc == 2;
                let truncate = (flags & O_TRUNC) != 0;
                let append = (flags & O_APPEND) != 0;
                let want_dir = (flags & O_DIRECTORY) != 0;

                let (st, open_ino) = {
                    let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
                    // Never follow symlinks on the server side: Linux v9fs resolves symlinks
                    // client-side via TREADLINK, and server-side following could cross out of
                    // the exported subtree.
                    let single_pass = if g.supports_inode() {
                        match g.open_inode_with_stat(
                            &self.path_scratch,
                            false,
                            read,
                            write || truncate,
                        ) {
                            Ok((ino, mut st)) => {
                                if st.file_type == FileType::Symlink {
                                    g.close_inode(ino);
                                    return Err(ELOOP);
                                }
                                if want_dir && st.file_type != FileType::Dir {
                                    g.close_inode(ino);
                                    return Err(ENOTDIR);
                                }
                                if fid_is_dir != (st.file_type == FileType::Dir) {
                                    g.close_inode(ino);
                                    return Err(ESTALE);
                                }
                                match st.file_type {
                                    FileType::Symlink => unreachable!(),
                                    FileType::Dir => {
                                        g.close_inode(ino);
                                        if write || truncate {
                                            return Err(EISDIR);
                                        }
                                        Some((st, None))
                                    }
                                    FileType::File => {
                                        if truncate {
                                            g.truncate_inode(ino, 0).map_err(|e| {
                                                g.close_inode(ino);
                                                vfs_err_to_errno(e)
                                            })?;
                                            st.size = 0;
                                        }
                                        Some((st, Some(ino)))
                                    }
                                }
                            }
                            Err(e) if e.is_code(VfsErrorCode::Einval) => None,
                            Err(e) => return Err(vfs_err_to_errno(e)),
                        }
                    } else {
                        None
                    };

                    if let Some(res) = single_pass {
                        res
                    } else {
                        let st = g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?;
                        if st.file_type == FileType::Symlink {
                            return Err(ELOOP);
                        }
                        if want_dir && st.file_type != FileType::Dir {
                            return Err(ENOTDIR);
                        }
                        if fid_is_dir != (st.file_type == FileType::Dir) {
                            return Err(ESTALE);
                        }
                        if st.file_type == FileType::Dir {
                            if write || truncate {
                                return Err(EISDIR);
                            }
                            (st, None)
                        } else {
                            // Enforce PolicyVfs read/write checks upfront on open().
                            if read {
                                let _ = g
                                    .read_at(&self.path_scratch, 0, 0)
                                    .map_err(vfs_err_to_errno)?;
                            }
                            if write || truncate {
                                if truncate {
                                    g.truncate(&self.path_scratch, 0)
                                        .map_err(vfs_err_to_errno)?;
                                } else {
                                    let _ = g
                                        .write_at(&self.path_scratch, 0, &[])
                                        .map_err(vfs_err_to_errno)?;
                                }
                            }
                            let st2 = g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?;
                            (st2, None)
                        }
                    }
                };

                let open_vfs_clone = open_ino.map(|_| Arc::clone(&self.cached_vfs));
                let had_dir = {
                    let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                    let had = Self::close_fid_handle(f);
                    if !f.is_dir {
                        f.open_ino = open_ino;
                        f.open_vfs = open_vfs_clone;
                        f.can_read = read;
                        f.can_write = write;
                        f.append = append;
                        f.unlinked = false;
                    }
                    had
                };
                if had_dir {
                    self.cached_dir_count = self.cached_dir_count.saturating_sub(1);
                }
                w.qid(&st, &self.path_scratch, exp.export_hash, self.seen_vfs_epoch);
                w.u32(0); // iounit = 0 (use msize - header)
                Ok(())
            }
            TLCREATE => {
                let fid = r.u32()?;
                let name = r.str()?;
                let flags = r.u32()?;
                let mode = r.u32()?;
                validate_component(name)?;
                let new_rel = {
                    let f = self.get_valid_fid(fid)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    join_rel(&f.rel_path, name)
                };
                Self::map_path_into(&exp, &new_rel, &mut self.path_scratch);
                let acc = flags & O_ACCMODE;
                let read = acc == 0 || acc == 2;
                let write = acc == 1 || acc == 2;
                let excl = (flags & O_EXCL) != 0;
                let truncate = (flags & O_TRUNC) != 0;
                let append = (flags & O_APPEND) != 0;

                let (st, open_ino) = {
                    let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
                    let supports_inode = g.supports_inode();
                    let mut existed = false;
                    match g.lstat(&self.path_scratch) {
                        Ok(existing) => {
                            if excl {
                                return Err(EEXIST);
                            }
                            if existing.file_type == FileType::Dir {
                                return Err(EISDIR);
                            }
                            if existing.file_type == FileType::Symlink {
                                return Err(ELOOP);
                            }
                            existed = true;
                            if !supports_inode {
                                if read {
                                    let _ = g
                                        .read_at(&self.path_scratch, 0, 0)
                                        .map_err(vfs_err_to_errno)?;
                                }
                                if truncate {
                                    g.truncate(&self.path_scratch, 0)
                                        .map_err(vfs_err_to_errno)?;
                                } else {
                                    let _ = g
                                        .write_at(&self.path_scratch, 0, &[])
                                        .map_err(vfs_err_to_errno)?;
                                }
                            }
                        }
                        Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                            g.write_file(
                                &self.path_scratch,
                                &[],
                                WriteFileOptions {
                                    mode: Some(mode & 0o7777),
                                    recursive: false,
                                },
                            )
                            .map_err(vfs_err_to_errno)?;
                        }
                        Err(e) => return Err(vfs_err_to_errno(e)),
                    }
                    if supports_inode {
                        // Single-pass inode open enforces read + write (EROFS/EACCES) upfront.
                        match g.open_inode_with_stat(&self.path_scratch, false, read, true) {
                            Ok((ino, mut st)) => {
                                if existed && truncate {
                                    g.truncate_inode(ino, 0).map_err(|e| {
                                        g.close_inode(ino);
                                        vfs_err_to_errno(e)
                                    })?;
                                    st.size = 0;
                                }
                                (st, Some(ino))
                            }
                            Err(e) if e.is_code(VfsErrorCode::Einval) => {
                                if existed {
                                    if read {
                                        let _ = g
                                            .read_at(&self.path_scratch, 0, 0)
                                            .map_err(vfs_err_to_errno)?;
                                    }
                                    if truncate {
                                        g.truncate(&self.path_scratch, 0)
                                            .map_err(vfs_err_to_errno)?;
                                    } else {
                                        let _ = g
                                            .write_at(&self.path_scratch, 0, &[])
                                            .map_err(vfs_err_to_errno)?;
                                    }
                                } else {
                                    let _ = g
                                        .write_at(&self.path_scratch, 0, &[])
                                        .map_err(vfs_err_to_errno)?;
                                }
                                (g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?, None)
                            }
                            Err(e) => return Err(vfs_err_to_errno(e)),
                        }
                    } else {
                        (g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?, None)
                    }
                };

                w.qid(&st, &self.path_scratch, exp.export_hash, self.seen_vfs_epoch);
                w.u32(0);
                self.invalidate_session_dir(&exp, parent_rel(&new_rel));

                let open_vfs_clone = open_ino.map(|_| Arc::clone(&self.cached_vfs));
                let had_dir = {
                    let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                    let had = Self::close_fid_handle(f);
                    f.rel_path = new_rel;
                    f.is_dir = false;
                    f.open_ino = open_ino;
                    f.open_vfs = open_vfs_clone;
                    f.can_read = read;
                    f.can_write = write;
                    f.append = append;
                    f.invalidated = false;
                    f.unlinked = false;
                    had
                };
                if had_dir {
                    self.cached_dir_count = self.cached_dir_count.saturating_sub(1);
                }
                Ok(())
            }
            TMKDIR => {
                let fid = r.u32()?;
                let name = r.str()?;
                let mode = r.u32()?;
                validate_component(name)?;
                let new_rel = {
                    let f = self.get_valid_fid(fid)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    join_rel(&f.rel_path, name)
                };
                Self::map_path_into(&exp, &new_rel, &mut self.path_scratch);
                let st = {
                    let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
                    g.mkdir(
                        &self.path_scratch,
                        MkdirOptions {
                            recursive: false,
                            mode: Some(mode & 0o7777),
                        },
                    )
                    .map_err(vfs_err_to_errno)?;
                    g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?
                };
                w.qid(&st, &self.path_scratch, exp.export_hash, self.seen_vfs_epoch);
                self.invalidate_session_dir(&exp, parent_rel(&new_rel));
                Ok(())
            }
            TSYMLINK => {
                let fid = r.u32()?;
                let name = r.str()?;
                let target = r.str()?;
                validate_component(name)?;
                let new_rel = {
                    let f = self.get_valid_fid(fid)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    join_rel(&f.rel_path, name)
                };
                Self::map_path_into(&exp, &new_rel, &mut self.path_scratch);
                let st = {
                    let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
                    g.symlink(target, &self.path_scratch)
                        .map_err(vfs_err_to_errno)?;
                    g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?
                };
                w.qid(&st, &self.path_scratch, exp.export_hash, self.seen_vfs_epoch);
                self.invalidate_session_dir(&exp, parent_rel(&new_rel));
                Ok(())
            }
            TLINK => {
                let dfid = r.u32()?;
                let fid = r.u32()?;
                let name = r.str()?;
                validate_component(name)?;
                let parent_rel = {
                    let d = self.get_valid_fid(dfid)?;
                    if d.unlinked {
                        return Err(ENOENT);
                    }
                    if !d.is_dir {
                        return Err(ENOTDIR);
                    }
                    d.rel_path.clone()
                };
                let target_rel = {
                    let target = self.get_valid_fid(fid)?;
                    if target.unlinked {
                        return Err(ENOENT);
                    }
                    target.rel_path.clone()
                };
                let parent_mapped = Self::map_path(&exp, &parent_rel);
                let target_mapped = Self::map_path(&exp, &target_rel);
                let new_mapped = Self::map_path(&exp, &join_rel(&parent_rel, name));
                {
                    let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
                    let parent_st = g.lstat(&parent_mapped).map_err(vfs_err_to_errno)?;
                    if parent_st.file_type == FileType::Symlink {
                        return Err(ESTALE);
                    }
                    if parent_st.file_type != FileType::Dir {
                        return Err(ENOTDIR);
                    }
                    let target_st = g.lstat(&target_mapped).map_err(vfs_err_to_errno)?;
                    if matches!(target_st.file_type, FileType::Dir | FileType::Symlink) {
                        return Err(EPERM);
                    }
                    g.link(&target_mapped, &new_mapped)
                        .map_err(vfs_err_to_errno)?;
                }
                self.invalidate_session_dir(&exp, &parent_rel);
                Ok(())
            }
            TMKNOD | TXATTRWALK | TXATTRCREATE => Err(EOPNOTSUPP),
            TUNLINKAT => {
                let dfid = r.u32()?;
                let name = r.str()?;
                let flags = r.u32()?;
                validate_component(name)?;
                let target_rel = {
                    let f = self.get_valid_fid(dfid)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    join_rel(&f.rel_path, name)
                };
                Self::map_path_into(&exp, &target_rel, &mut self.path_scratch);
                {
                    let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
                    if (flags & AT_REMOVEDIR) != 0 {
                        g.rmdir(&self.path_scratch, false)
                            .map_err(vfs_err_to_errno)?;
                    } else {
                        g.unlink(&self.path_scratch).map_err(vfs_err_to_errno)?;
                    }
                }
                self.invalidate_fids_under(&target_rel);
                self.invalidate_session_dir_and_subtree(&exp, &target_rel);
                Ok(())
            }
            TRENAMEAT | TRENAME => {
                let (from_rel, to_rel) = if mtype == TRENAMEAT {
                    let odfid = r.u32()?;
                    let oname = r.str()?;
                    let ndfid = r.u32()?;
                    let nname = r.str()?;
                    validate_component(oname)?;
                    validate_component(nname)?;
                    let od = self.get_valid_fid(odfid)?;
                    let nd = self.get_valid_fid(ndfid)?;
                    if od.unlinked || nd.unlinked {
                        return Err(ENOENT);
                    }
                    if !od.is_dir || !nd.is_dir {
                        return Err(ENOTDIR);
                    }
                    (join_rel(&od.rel_path, oname), join_rel(&nd.rel_path, nname))
                } else {
                    let fid = r.u32()?;
                    let dfid = r.u32()?;
                    let name = r.str()?;
                    validate_component(name)?;
                    let f = self.get_valid_fid(fid)?;
                    let d = self.get_valid_fid(dfid)?;
                    if f.unlinked || d.unlinked {
                        return Err(ENOENT);
                    }
                    if !d.is_dir {
                        return Err(ENOTDIR);
                    }
                    (f.rel_path.clone(), join_rel(&d.rel_path, name))
                };
                if from_rel.is_empty() {
                    return Err(EBUSY);
                }
                let from_mapped = Self::map_path(&exp, &from_rel);
                let to_mapped = Self::map_path(&exp, &to_rel);
                {
                    let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
                    g.rename(&from_mapped, &to_mapped)
                        .map_err(vfs_err_to_errno)?;
                }
                self.invalidate_session_dir_and_subtree(&exp, &from_rel);
                self.invalidate_session_dir_and_subtree(&exp, &to_rel);
                if from_rel != to_rel {
                    self.invalidate_fids_under(&to_rel);
                    let from_prefix = format!("{from_rel}/");
                    for f in self.fids.values_mut() {
                        if !f.invalidated && !f.unlinked {
                            if f.rel_path == from_rel {
                                f.rel_path = to_rel.clone();
                                if f.dir_entries.take().is_some() {
                                    self.cached_dir_count =
                                        self.cached_dir_count.saturating_sub(1);
                                }
                                f.dir_cache_lru = 0;
                            } else if let Some(rest) = f.rel_path.strip_prefix(&from_prefix) {
                                f.rel_path = format!("{to_rel}/{rest}");
                                if f.dir_entries.take().is_some() {
                                    self.cached_dir_count =
                                        self.cached_dir_count.saturating_sub(1);
                                }
                                f.dir_cache_lru = 0;
                            }
                        }
                    }
                }
                Ok(())
            }
            TREADLINK => {
                let fid = r.u32()?;
                {
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    if f.invalidated {
                        return Err(ESTALE);
                    }
                    if f.unlinked {
                        return Err(ENOENT);
                    }
                    Self::map_path_into(&exp, &f.rel_path, &mut self.path_scratch);
                }
                let target = vfs_readlink_shared_or_lock(&self.cached_vfs, &self.path_scratch)
                    .map_err(vfs_err_to_errno)?;
                if target.len() > u16::MAX as usize
                    || HDR_LEN + 2 + target.len() > self.msize as usize
                {
                    return Err(ENAMETOOLONG);
                }
                w.str(&target);
                Ok(())
            }
            TGETATTR => {
                let fid = r.u32()?;
                let _mask = r.u64()?;
                let f = self.fids.get(&fid).ok_or(EBADF)?;
                if f.invalidated {
                    return Err(ESTALE);
                }
                let st = if let (Some(ino), Some(ovfs)) = (f.open_ino, f.open_vfs.as_ref()) {
                    if !Arc::ptr_eq(ovfs, &self.cached_vfs) {
                        Self::map_path_into(&exp, &f.rel_path, &mut self.path_scratch);
                        check_vfs_policy(
                            &self.cached_vfs,
                            ovfs,
                            &self.path_scratch,
                            false,
                            false,
                        )?;
                    }
                    vfs_stat_inode_shared_or_lock(ovfs, ino).map_err(vfs_err_to_errno)?
                } else {
                    Self::map_path_into(&exp, &f.rel_path, &mut self.path_scratch);
                    vfs_lstat_shared_or_lock(&self.cached_vfs, &self.path_scratch)
                        .map_err(vfs_err_to_errno)?
                };
                let fmt = match st.file_type {
                    FileType::Dir => S_IFDIR,
                    FileType::Symlink => S_IFLNK,
                    FileType::File => S_IFREG,
                };
                let (as_, an) = ms_to_sec_nsec(st.atime_ms);
                let (ms, mn) = ms_to_sec_nsec(st.mtime_ms);
                let (cs, cn) = ms_to_sec_nsec(st.ctime_ms);
                w.u64(P9_STATS_BASIC);
                w.qid_parts(
                    &st,
                    &exp.vfs_prefix,
                    &f.rel_path,
                    exp.export_hash,
                    self.seen_vfs_epoch,
                );
                w.u32(fmt | (st.mode & 0o7777));
                w.u32(st.uid);
                w.u32(st.gid);
                w.u64(u64::from(st.nlink));
                w.u64(0); // rdev
                w.u64(st.size);
                w.u64(u64::from(P9_OPTIMAL_BLKSIZE));
                w.u64(st.size.div_ceil(512));
                w.u64(as_);
                w.u64(an);
                w.u64(ms);
                w.u64(mn);
                w.u64(cs);
                w.u64(cn);
                w.u64(0);
                w.u64(0);
                w.u64(0); // gen
                w.u64(0); // data_version
                Ok(())
            }
            TSETATTR => {
                let fid = r.u32()?;
                let valid = r.u32()?;
                let mode = r.u32()?;
                let _uid = r.u32()?;
                let _gid = r.u32()?;
                let size = r.u64()?;
                let atime_s = r.u64()?;
                let atime_ns = r.u64()?;
                let mtime_s = r.u64()?;
                let mtime_ns = r.u64()?;

                if (valid & P9_SETATTR_SIZE) != 0 && size > i64::MAX as u64 {
                    return Err(EFBIG);
                }

                let handled_size = (valid & P9_SETATTR_SIZE) != 0;
                let handled_mode = (valid & P9_SETATTR_MODE) != 0;
                let handled_times = (valid & (P9_SETATTR_ATIME | P9_SETATTR_MTIME)) != 0;

                let (rel_path, open_ino, open_vfs, unlinked) = {
                    let f = self.get_valid_fid(fid)?;
                    // Fast path: truncate-only on an open inode belonging to the active VFS.
                    if handled_size
                        && !handled_mode
                        && !handled_times
                        && let (Some(ino), Some(ovfs)) = (f.open_ino, f.open_vfs.as_ref())
                        && Arc::ptr_eq(ovfs, &self.cached_vfs)
                    {
                        let mut og = ovfs.lock().map_err(|_| EIO)?;
                        og.truncate_inode(ino, size).map_err(vfs_err_to_errno)?;
                        return Ok(());
                    }
                    (f.rel_path.clone(), f.open_ino, f.open_vfs.clone(), f.unlinked)
                };

                let mapped = Self::map_path(&exp, &rel_path);
                if let Some(ref ovfs) = open_vfs {
                    check_vfs_policy(&self.cached_vfs, ovfs, &mapped, true, false)?;
                }

                // Truncate directly on the open inode handle (even across a set_active_vfs swap)
                // before locking current_vfs so we never hold two VFS locks simultaneously.
                let mut size_done_on_open_ino = false;
                if handled_size
                    && let (Some(ino), Some(ovfs)) = (open_ino, &open_vfs)
                {
                    let mut og = ovfs.lock().map_err(|_| EIO)?;
                    og.truncate_inode(ino, size).map_err(vfs_err_to_errno)?;
                    size_done_on_open_ino = true;
                }
                if size_done_on_open_ino && !handled_mode && !handled_times {
                    return Ok(());
                }

                let vfs = if unlinked {
                    open_vfs
                        .as_ref()
                        .unwrap_or(&self.cached_vfs)
                } else {
                    &self.cached_vfs
                };
                let mut g = vfs.lock().map_err(|_| EIO)?;

                let mut cached_lstat = None;
                if open_ino.is_none() {
                    let lst = g.lstat(&mapped).map_err(vfs_err_to_errno)?;
                    if lst.file_type == FileType::Symlink {
                        return Err(EOPNOTSUPP);
                    }
                    cached_lstat = Some(lst);
                }

                if handled_size && !size_done_on_open_ino {
                    if !unlinked {
                        g.truncate(&mapped, size).map_err(vfs_err_to_errno)?;
                    } else {
                        return Err(ENOENT);
                    }
                }
                if !unlinked && handled_mode {
                    match g.chmod(&mapped, mode & 0o7777) {
                        Ok(()) => {}
                        Err(e) if open_ino.is_some() && e.is_code(VfsErrorCode::Enoent) => {}
                        Err(e) => return Err(vfs_err_to_errno(e)),
                    }
                }
                if !unlinked && handled_times {
                    let now_ms = nanocell_vfs::types::now_ms();
                    let cur = match open_ino {
                        Some(ino)
                            if open_vfs.as_ref().is_some_and(|ov| Arc::ptr_eq(vfs, ov)) =>
                        {
                            g.stat_inode(ino).ok()
                        }
                        _ => cached_lstat.clone().or_else(|| g.lstat(&mapped).ok()),
                    };
                    let new_atime = if (valid & P9_SETATTR_ATIME_SET) != 0 {
                        sec_nsec_to_ms(atime_s, atime_ns)
                    } else if (valid & P9_SETATTR_ATIME) != 0 {
                        now_ms
                    } else {
                        cur.as_ref().map(|s| s.atime_ms).unwrap_or(now_ms)
                    };
                    let new_mtime = if (valid & P9_SETATTR_MTIME_SET) != 0 {
                        sec_nsec_to_ms(mtime_s, mtime_ns)
                    } else if (valid & P9_SETATTR_MTIME) != 0 {
                        now_ms
                    } else {
                        cur.as_ref().map(|s| s.mtime_ms).unwrap_or(now_ms)
                    };
                    match g.utimes(&mapped, new_atime, new_mtime) {
                        Ok(()) => {}
                        Err(e) if open_ino.is_some() && e.is_code(VfsErrorCode::Enoent) => {}
                        Err(e) => return Err(vfs_err_to_errno(e)),
                    }
                }
                let has_meta_only_bits =
                    (valid & (P9_SETATTR_UID | P9_SETATTR_GID | P9_SETATTR_CTIME)) != 0
                        || valid != 0;
                if !unlinked && !handled_size && !handled_mode && !handled_times && has_meta_only_bits
                {
                    if g.supports_inode() {
                        match g.open_inode_with_stat(&mapped, false, false, true) {
                            Ok((ino, _)) => g.close_inode(ino),
                            Err(e) if e.is_code(VfsErrorCode::Einval) => {
                                let cur_mode = cached_lstat
                                    .as_ref()
                                    .map(|s| s.mode & 0o7777)
                                    .or_else(|| g.lstat(&mapped).ok().map(|s| s.mode & 0o7777))
                                    .unwrap_or(0o644);
                                g.chmod(&mapped, cur_mode).map_err(vfs_err_to_errno)?;
                            }
                            Err(e) if open_ino.is_some() && e.is_code(VfsErrorCode::Enoent) => {}
                            Err(e) => return Err(vfs_err_to_errno(e)),
                        }
                    } else {
                        let cur_mode = cached_lstat
                            .as_ref()
                            .map(|s| s.mode & 0o7777)
                            .or_else(|| g.lstat(&mapped).ok().map(|s| s.mode & 0o7777))
                            .unwrap_or(0o644);
                        g.chmod(&mapped, cur_mode).map_err(vfs_err_to_errno)?;
                    }
                }
                Ok(())
            }
            TREADDIR => {
                let fid = r.u32()?;
                let offset = r.u64()? as usize;
                let count = r.u32()? as usize;

                let (need_load, self_already_cached) = {
                    let f = self.get_valid_fid(fid)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    let has_cache = f.dir_entries.is_some();
                    (offset == 0 || !has_cache, has_cache)
                };

                if need_load {
                    let cached_other_dirs =
                        self.cached_dir_count.saturating_sub(usize::from(self_already_cached));
                    if cached_other_dirs >= MAX_CACHED_DIR_FIDS {
                        let evict_fid = self
                            .fids
                            .iter()
                            .filter(|&(other, st)| other != fid && st.dir_entries.is_some())
                            .min_by_key(|(_, st)| st.dir_cache_lru)
                            .map(|(other, _)| other);
                        if let Some(evict_fid) = evict_fid
                            && let Some(st) = self.fids.get_mut(&evict_fid)
                            && st.dir_entries.take().is_some()
                        {
                            st.dir_cache_lru = 0;
                            self.cached_dir_count = self.cached_dir_count.saturating_sub(1);
                        }
                    }

                    let vfs_epoch = self.seen_vfs_epoch;
                    self.dir_cache_tick = self.dir_cache_tick.saturating_add(1);
                    let tick = self.dir_cache_tick;

                    let entries: Arc<Vec<DirCacheEntry>> = {
                        let f = self.fids.get(&fid).ok_or(EBADF)?;
                        Self::map_path_into(&exp, &f.rel_path, &mut self.path_scratch);
                        // Fast path: keep a single shared `RwLock::read()` guard across
                        // dir `lstat` cache validation, optional parent `lstat`, and `readdir`.
                        // Drop the read guard and fall back to `.lock()` ONLY on `Ok(None)`.
                        let mut read_guard = Some(self.cached_vfs.read().map_err(|_| EIO)?);
                        let self_st = match read_guard
                            .as_ref()
                            .expect("read guard present")
                            .lstat_shared(&self.path_scratch)
                        {
                            Ok(Some(st)) => st,
                            Ok(None) => {
                                read_guard = None;
                                vfs_lstat_shared_or_lock(&self.cached_vfs, &self.path_scratch)
                                    .map_err(vfs_err_to_errno)?
                            }
                            Err(e) => return Err(vfs_err_to_errno(e)),
                        };
                        if self_st.file_type != FileType::Dir {
                            return Err(ENOTDIR);
                        }
                        if let Some(cached) = self.session_dir_cache.get_mut(&self.path_scratch)
                            && cached.vfs_epoch == vfs_epoch
                            && cached.rev == self_st.rev
                            && cached.mtime_ms == self_st.mtime_ms
                            && cached.ctime_ms == self_st.ctime_ms
                            && cached.size == self_st.size
                        {
                            cached.lru = tick;
                            Arc::clone(&cached.entries)
                        } else {
                            let self_qid = compute_qid_path(
                                self_st.file_type,
                                self_st.ino,
                                &self.path_scratch,
                                exp.export_hash,
                            );
                            let parent_qid = if f.rel_path.is_empty() {
                                self_qid
                            } else {
                                let p_rel = parent_rel(&f.rel_path);
                                let parent_mapped = Self::map_path(&exp, p_rel);
                                let parent_st = match read_guard
                                    .as_ref()
                                    .map(|g| g.lstat_shared(&parent_mapped))
                                {
                                    Some(Ok(Some(st))) => st,
                                    Some(Err(_)) => self_st.clone(),
                                    Some(Ok(None)) | None => {
                                        read_guard = None;
                                        vfs_lstat_shared_or_lock(&self.cached_vfs, &parent_mapped)
                                            .unwrap_or_else(|_| self_st.clone())
                                    }
                                };
                                compute_qid_path(
                                    parent_st.file_type,
                                    parent_st.ino,
                                    &parent_mapped,
                                    exp.export_hash,
                                )
                            };
                            let dirents = match read_guard
                                .as_ref()
                                .map(|g| g.readdir_shared(&self.path_scratch))
                            {
                                Some(Ok(Some(entries))) => entries,
                                Some(Err(e)) => return Err(vfs_err_to_errno(e)),
                                Some(Ok(None)) | None => {
                                    read_guard = None;
                                    vfs_readdir_shared_or_lock(
                                        &self.cached_vfs,
                                        &self.path_scratch,
                                    )
                                    .map_err(vfs_err_to_errno)?
                                }
                            };
                            drop(read_guard);
                            let mut built = Vec::with_capacity(dirents.len().saturating_add(2));
                            built.push(DirCacheEntry {
                                name: ".".to_string(),
                                qtype: QTDIR,
                                dtype: DT_DIR,
                                qid_path: self_qid,
                            });
                            built.push(DirCacheEntry {
                                name: "..".to_string(),
                                qtype: QTDIR,
                                dtype: DT_DIR,
                                qid_path: parent_qid,
                            });
                            for dent in dirents.into_iter().take(MAX_READDIR_ENTRIES) {
                                let (qtype, dtype) = match dent.file_type {
                                    FileType::Dir => (QTDIR, DT_DIR),
                                    FileType::Symlink => (QTSYMLINK, DT_LNK),
                                    FileType::File => (QTFILE, DT_REG),
                                };
                                let qid_path = compute_qid_path_parts(
                                    dent.file_type,
                                    dent.ino,
                                    &exp.vfs_prefix,
                                    &f.rel_path,
                                    Some(&dent.name),
                                    exp.export_hash,
                                );
                                built.push(DirCacheEntry {
                                    name: dent.name,
                                    qtype,
                                    dtype,
                                    qid_path,
                                });
                            }
                            let entries = Arc::new(built);
                            if let Some(existing) =
                                self.session_dir_cache.get_mut(&self.path_scratch)
                            {
                                existing.vfs_epoch = vfs_epoch;
                                existing.rev = self_st.rev;
                                existing.mtime_ms = self_st.mtime_ms;
                                existing.ctime_ms = self_st.ctime_ms;
                                existing.size = self_st.size;
                                existing.lru = tick;
                                existing.entries = Arc::clone(&entries);
                            } else {
                                if self.session_dir_cache.len() >= MAX_SESSION_DIR_CACHE
                                    && let Some(evict_key) = self
                                        .session_dir_cache
                                        .iter()
                                        .min_by_key(|(_, entry)| entry.lru)
                                        .map(|(k, _)| k.clone())
                                {
                                    self.session_dir_cache.remove(&evict_key);
                                }
                                self.session_dir_cache.insert(
                                    self.path_scratch.clone(),
                                    SessionDirCacheEntry {
                                        vfs_epoch,
                                        rev: self_st.rev,
                                        mtime_ms: self_st.mtime_ms,
                                        ctime_ms: self_st.ctime_ms,
                                        size: self_st.size,
                                        lru: tick,
                                        entries: Arc::clone(&entries),
                                    },
                                );
                            }
                            entries
                        }
                    };
                    if let Some(f) = self.fids.get_mut(&fid) {
                        if f.dir_entries.replace(entries).is_none() {
                            self.cached_dir_count += 1;
                        }
                        f.dir_cache_lru = tick;
                    }
                } else {
                    self.dir_cache_tick = self.dir_cache_tick.saturating_add(1);
                    let tick = self.dir_cache_tick;
                    if let Some(f) = self.fids.get_mut(&fid) {
                        f.dir_cache_lru = tick;
                    }
                }

                let max = count.min((self.msize as usize).saturating_sub(HDR_LEN + 4));
                let count_pos = w.buf.len();
                w.u32(0);
                let data_start = w.buf.len();

                if let Some(entries) = self.fids.get(&fid).and_then(|f| f.dir_entries.as_ref()) {
                    for (i, e) in entries.iter().enumerate().skip(offset) {
                        let nb = e.name.as_bytes();
                        if (w.buf.len() - data_start) + 24 + nb.len() > max {
                            break;
                        }
                        w.u8(e.qtype);
                        w.u32(0); // version: 0 for freshness
                        w.u64(e.qid_path);
                        w.u64((i + 1) as u64);
                        w.u8(e.dtype);
                        w.u16(nb.len() as u16);
                        w.bytes(nb);
                    }
                }
                let written = (w.buf.len() - data_start) as u32;
                w.buf[count_pos..count_pos + 4].copy_from_slice(&written.to_le_bytes());
                Ok(())
            }
            TREAD => {
                let n = self.read_into_session_buf(body)?;
                w.u32(n as u32);
                w.bytes(&self.read_buf[HDR_LEN + 4..HDR_LEN + 4 + n]);
                Ok(())
            }
            TWRITE => {
                let fid = r.u32()?;
                let offset = r.u64()?;
                let count = r.u32()? as usize;
                let data = r.bytes(count)?;
                if offset
                    .checked_add(count as u64)
                    .is_none_or(|end| end > i64::MAX as u64)
                {
                    return Err(EFBIG);
                }
                let f = self.fids.get(&fid).ok_or(EBADF)?;
                if f.invalidated {
                    return Err(ESTALE);
                }
                if f.is_dir {
                    return Err(EISDIR);
                }
                if !f.can_write {
                    return Err(EBADF);
                }
                let append = f.append;
                let n = if let (Some(ino), Some(ovfs)) = (f.open_ino, f.open_vfs.as_ref()) {
                    if !Arc::ptr_eq(ovfs, &self.cached_vfs) {
                        Self::map_path_into(&exp, &f.rel_path, &mut self.path_scratch);
                        check_vfs_policy(
                            &self.cached_vfs,
                            ovfs,
                            &self.path_scratch,
                            true,
                            false,
                        )?;
                    }
                    let mut g = ovfs.lock().map_err(|_| EIO)?;
                    if append {
                        g.append_inode(ino, data).map_err(vfs_err_to_errno)?
                    } else {
                        g.write_inode_at(ino, offset, data)
                            .map_err(vfs_err_to_errno)?
                    }
                } else {
                    Self::map_path_into(&exp, &f.rel_path, &mut self.path_scratch);
                    let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
                    if append {
                        g.append_file(&self.path_scratch, data)
                            .map_err(vfs_err_to_errno)?;
                        data.len()
                    } else {
                        g.write_at(&self.path_scratch, offset, data)
                            .map_err(vfs_err_to_errno)?
                    }
                };
                w.u32(n as u32);
                Ok(())
            }
            TFSYNC => {
                let fid = r.u32()?;
                self.get_valid_fid(fid)?;
                Ok(())
            }
            TLOCK => {
                let fid = r.u32()?;
                let lock_type = r.u8()?;
                let _flags = r.u32()?;
                let start = r.u64()?;
                let length = r.u64()?;
                let proc_id = r.u32()?;
                let client_id = r.str()?.to_string();
                if lock_type > P9_LOCK_TYPE_UNLCK {
                    return Err(EINVAL);
                }
                let qid_path = self.fid_qid_path(&exp, fid)?;
                let (range_start, range_end) = lock_range(start, length);

                let mut table = lock_or_recover(&self.locks);
                if lock_type == P9_LOCK_TYPE_UNLCK {
                    if let Some(list) = table.get_mut(&qid_path) {
                        subtract_owner_locks(
                            list,
                            self.conn_id,
                            proc_id,
                            &client_id,
                            range_start,
                            range_end,
                        );
                        if list.is_empty() {
                            table.remove(&qid_path);
                        }
                    }
                    w.u8(P9_LOCK_SUCCESS);
                    return Ok(());
                }

                let is_write = lock_type == P9_LOCK_TYPE_WRLCK;
                let conflicts = table.get(&qid_path).is_some_and(|list| {
                    list.iter().any(|l| {
                        (l.proc_id != proc_id || l.client_id != client_id)
                            && ranges_overlap(l.start, l.end_inclusive, range_start, range_end)
                            && (is_write || l.is_write)
                    })
                });
                if conflicts {
                    w.u8(P9_LOCK_BLOCKED);
                    return Ok(());
                }

                let list = table.entry(qid_path).or_default();
                subtract_owner_locks(
                    list,
                    self.conn_id,
                    proc_id,
                    &client_id,
                    range_start,
                    range_end,
                );
                list.push(ByteRangeLock {
                    conn_id: self.conn_id,
                    fid,
                    proc_id,
                    client_id,
                    is_write,
                    start: range_start,
                    end_inclusive: range_end,
                });
                coalesce_locks(list);
                drop(table);
                self.locked_fids.insert(fid);
                w.u8(P9_LOCK_SUCCESS);
                Ok(())
            }
            TGETLOCK => {
                let fid = r.u32()?;
                let lock_type = r.u8()?;
                let start = r.u64()?;
                let len = r.u64()?;
                let proc_id = r.u32()?;
                let client = r.str()?;
                if lock_type > P9_LOCK_TYPE_UNLCK {
                    return Err(EINVAL);
                }
                let qid_path = self.fid_qid_path(&exp, fid)?;
                if lock_type == P9_LOCK_TYPE_UNLCK {
                    w.u8(P9_LOCK_TYPE_UNLCK);
                    w.u64(start);
                    w.u64(len);
                    w.u32(proc_id);
                    w.str(client);
                    return Ok(());
                }
                let is_write = lock_type == P9_LOCK_TYPE_WRLCK;
                let (range_start, range_end) = lock_range(start, len);
                let conflict = {
                    let table = lock_or_recover(&self.locks);
                    table.get(&qid_path).and_then(|list| {
                        list.iter()
                            .find(|l| {
                                (l.proc_id != proc_id || l.client_id != client)
                                    && ranges_overlap(
                                        l.start,
                                        l.end_inclusive,
                                        range_start,
                                        range_end,
                                    )
                                    && (is_write || l.is_write)
                            })
                            .cloned()
                    })
                };
                if let Some(c) = conflict {
                    w.u8(if c.is_write {
                        P9_LOCK_TYPE_WRLCK
                    } else {
                        P9_LOCK_TYPE_RDLCK
                    });
                    w.u64(c.start);
                    w.u64(range_to_length(c.start, c.end_inclusive));
                    w.u32(c.proc_id);
                    w.str(&c.client_id);
                } else {
                    w.u8(P9_LOCK_TYPE_UNLCK);
                    w.u64(start);
                    w.u64(len);
                    w.u32(proc_id);
                    w.str(client);
                }
                Ok(())
            }
            _ => Err(EOPNOTSUPP),
        }
    }
}

fn validate_guest_mount_path(guest_path: &str) -> Result<()> {
    if !guest_path.starts_with('/')
        || guest_path == "/"
        || guest_path.contains('\0')
        || guest_path.contains(',')
        || guest_path.split('/').any(|seg| seg == "..")
    {
        bail!("invalid guest mount path {guest_path:?}");
    }
    Ok(())
}

fn lock_range(start: u64, length: u64) -> (u64, u64) {
    if length == 0 {
        (start, u64::MAX)
    } else {
        (start, start.saturating_add(length - 1))
    }
}

fn range_to_length(start: u64, end_inclusive: u64) -> u64 {
    if end_inclusive == u64::MAX {
        0
    } else {
        (end_inclusive - start).saturating_add(1)
    }
}

fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start <= b_end && b_start <= a_end
}

fn subtract_owner_locks(
    list: &mut Vec<ByteRangeLock>,
    conn_id: u64,
    proc_id: u32,
    client_id: &str,
    cut_start: u64,
    cut_end: u64,
) {
    let mut updated = Vec::with_capacity(list.len());
    for lock in list.drain(..) {
        if lock.conn_id != conn_id
            || lock.proc_id != proc_id
            || lock.client_id != client_id
            || !ranges_overlap(lock.start, lock.end_inclusive, cut_start, cut_end)
        {
            updated.push(lock);
            continue;
        }
        if lock.start < cut_start {
            let mut left = lock.clone();
            left.end_inclusive = cut_start - 1;
            updated.push(left);
        }
        if lock.end_inclusive > cut_end {
            let mut right = lock;
            right.start = cut_end + 1;
            updated.push(right);
        }
    }
    *list = updated;
}

fn coalesce_locks(list: &mut Vec<ByteRangeLock>) {
    list.sort_by(|a, b| {
        (a.conn_id, a.fid, a.proc_id, &a.client_id, a.is_write, a.start).cmp(&(
            b.conn_id,
            b.fid,
            b.proc_id,
            &b.client_id,
            b.is_write,
            b.start,
        ))
    });
    let mut merged: Vec<ByteRangeLock> = Vec::with_capacity(list.len());
    for lock in list.drain(..) {
        if let Some(prev) = merged.last_mut()
            && prev.conn_id == lock.conn_id
            && prev.fid == lock.fid
            && prev.proc_id == lock.proc_id
            && prev.client_id == lock.client_id
            && prev.is_write == lock.is_write
            && (prev.end_inclusive == u64::MAX
                || prev.end_inclusive.saturating_add(1) >= lock.start)
        {
            prev.end_inclusive = prev.end_inclusive.max(lock.end_inclusive);
        } else {
            merged.push(lock);
        }
    }
    *list = merged;
}

#[inline]
fn fnv1a_64_update(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn fnv1a_64(s: &str) -> u64 {
    fnv1a_64_update(0xcbf2_9ce4_8422_2325, s.as_bytes())
}

fn fnv1a_64_mapped(vfs_prefix: &str, rel_path: &str, child_name: Option<&str>) -> u64 {
    let mut h = fnv1a_64_update(0xcbf2_9ce4_8422_2325, vfs_prefix.as_bytes());
    if !rel_path.is_empty() {
        if vfs_prefix != "/" {
            h = fnv1a_64_update(h, b"/");
        }
        h = fnv1a_64_update(h, rel_path.as_bytes());
    }
    if let Some(name) = child_name {
        if !rel_path.is_empty() || vfs_prefix != "/" {
            h = fnv1a_64_update(h, b"/");
        }
        h = fnv1a_64_update(h, name.as_bytes());
    }
    h
}

fn fnv1a_20(s: &str) -> u64 {
    (fnv1a_64(s) & 0x000f_ffff).max(1)
}

fn compute_qid_path(file_type: FileType, ino: i64, mapped_path: &str, export_hash: u64) -> u64 {
    // Hash the full path whenever the backend has no stable inode number (e.g. Windows
    // OverlayVfs lower entries with ino=0, or MountVfs virtual ancestors with ino=1) so
    // Linux v9fs never aliases distinct files or directories onto the same inode.
    if ino <= 0 || (file_type == FileType::Dir && mapped_path != "/" && ino <= 1) {
        return (fnv1a_64(mapped_path) & 0x7fff_ffff_ffff_ffff) | (1u64 << 63) | 2;
    }
    let lo = (ino as u64) & 0x0000_0fff_ffff_ffff;
    (export_hash << 44) | lo
}

/// Zero-allocation equivalent of [`compute_qid_path`] that skips path string formatting
/// completely on the common `ino > 1` (or non-dir `ino > 0`) path and streams FNV-1a
/// over `(vfs_prefix, rel_path, child_name)` only when the hash fallback triggers.
fn compute_qid_path_parts(
    file_type: FileType,
    ino: i64,
    vfs_prefix: &str,
    rel_path: &str,
    child_name: Option<&str>,
    export_hash: u64,
) -> u64 {
    let is_root = vfs_prefix == "/" && rel_path.is_empty() && child_name.is_none();
    if ino <= 0 || (file_type == FileType::Dir && !is_root && ino <= 1) {
        let h = fnv1a_64_mapped(vfs_prefix, rel_path, child_name);
        return (h & 0x7fff_ffff_ffff_ffff) | (1u64 << 63) | 2;
    }
    let lo = (ino as u64) & 0x0000_0fff_ffff_ffff;
    (export_hash << 44) | lo
}

#[inline]
fn qid_version(st: &VfsStat, _vfs_epoch: u64) -> u32 {
    // Derive QID version strictly from the entry's own metadata (matching upstream `unkernel`
    // `qidOf`) so unchanged directories/mountpoints keep a stable QID version across execs.
    // Per-exec VFS swaps flush Linux's 9P dcache/page cache explicitly via `drop_guest_caches()`.
    let mixed = (st.rev as u32)
        ^ (st.mtime_ms as u32)
        ^ (st.ctime_ms as u32)
        ^ (st.size as u32)
        ^ ((st.size >> 32) as u32);
    let v = mixed.wrapping_add(1);
    if v == 0 { 1 } else { v }
}

fn stat_to_qid(
    st: &VfsStat,
    mapped_path: &str,
    export_hash: u64,
    vfs_epoch: u64,
) -> (u8, u32, u64) {
    let qt = match st.file_type {
        FileType::Dir => QTDIR,
        FileType::Symlink => QTSYMLINK,
        FileType::File => QTFILE,
    };
    (
        qt,
        qid_version(st, vfs_epoch),
        compute_qid_path(st.file_type, st.ino, mapped_path, export_hash),
    )
}

fn stat_to_qid_parts(
    st: &VfsStat,
    vfs_prefix: &str,
    rel_path: &str,
    export_hash: u64,
    vfs_epoch: u64,
) -> (u8, u32, u64) {
    let qt = match st.file_type {
        FileType::Dir => QTDIR,
        FileType::Symlink => QTSYMLINK,
        FileType::File => QTFILE,
    };
    (
        qt,
        qid_version(st, vfs_epoch),
        compute_qid_path_parts(st.file_type, st.ino, vfs_prefix, rel_path, None, export_hash),
    )
}

fn vfs_err_to_errno(err: VfsError) -> u32 {
    match err.code {
        VfsErrorCode::Enoent => ENOENT,
        VfsErrorCode::Eexist => EEXIST,
        VfsErrorCode::Eisdir => EISDIR,
        VfsErrorCode::Enotdir => ENOTDIR,
        VfsErrorCode::Enotempty => ENOTEMPTY,
        VfsErrorCode::Einval => EINVAL,
        VfsErrorCode::Eacces => EACCES,
        VfsErrorCode::Enospc => ENOSPC,
        VfsErrorCode::Eloop => ELOOP,
        VfsErrorCode::Erofs => EROFS,
        VfsErrorCode::Enametoolong => ENAMETOOLONG,
        VfsErrorCode::Efbig => EFBIG,
        VfsErrorCode::Enxio => 6,
        VfsErrorCode::Ebadf => EBADF,
        VfsErrorCode::Epipe => EPIPE,
        VfsErrorCode::Eintr => 4,
        VfsErrorCode::Eio => EIO,
    }
}

fn ms_to_sec_nsec(ms: i64) -> (u64, u64) {
    if ms <= 0 {
        return (0, 0);
    }
    let ms_u = ms as u64;
    (ms_u / 1000, (ms_u % 1000) * 1_000_000)
}

fn sec_nsec_to_ms(sec: u64, nsec: u64) -> i64 {
    sec.saturating_mul(1000)
        .saturating_add(nsec / 1_000_000)
        .min(i64::MAX as u64) as i64
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_component(name: &str) -> std::result::Result<(), u32> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
    {
        return Err(EINVAL);
    }
    Ok(())
}

fn join_rel(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{base}/{name}")
    }
}

fn parent_rel(rel: &str) -> &str {
    match rel.rfind('/') {
        Some(idx) => &rel[..idx],
        None => "",
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, p: 0 }
    }

    fn take(&mut self, n: usize) -> std::result::Result<&'a [u8], u32> {
        let end = self.p.checked_add(n).ok_or(EINVAL)?;
        if end > self.buf.len() {
            return Err(EINVAL);
        }
        let s = &self.buf[self.p..end];
        self.p = end;
        Ok(s)
    }

    fn u8(&mut self) -> std::result::Result<u8, u32> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> std::result::Result<u16, u32> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> std::result::Result<u32, u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> std::result::Result<u64, u32> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn str(&mut self) -> std::result::Result<&'a str, u32> {
        let len = self.u16()? as usize;
        let b = self.take(len)?;
        std::str::from_utf8(b).map_err(|_| EILSEQ)
    }

    fn bytes(&mut self, n: usize) -> std::result::Result<&'a [u8], u32> {
        self.take(n)
    }
}

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn new(cap: usize) -> Self {
        let mut buf = Vec::with_capacity(cap.max(HDR_LEN));
        buf.resize(HDR_LEN, 0);
        Self { buf }
    }

    fn reset(&mut self) {
        const MAX_RETAINED_CAP: usize = DEFAULT_MSIZE as usize + 64;
        self.buf.clear();
        if self.buf.capacity() > MAX_RETAINED_CAP {
            self.buf.shrink_to(MAX_RETAINED_CAP);
        }
        self.buf.resize(HDR_LEN, 0);
    }

    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    fn str(&mut self, s: &str) {
        let b = s.as_bytes();
        let len = b.len().min(u16::MAX as usize);
        self.u16(len as u16);
        self.bytes(&b[..len]);
    }

    fn qid(&mut self, st: &VfsStat, mapped_path: &str, export_hash: u64, vfs_epoch: u64) {
        let (qt, ver, path) = stat_to_qid(st, mapped_path, export_hash, vfs_epoch);
        self.u8(qt);
        self.u32(ver);
        self.u64(path);
    }

    fn qid_parts(
        &mut self,
        st: &VfsStat,
        vfs_prefix: &str,
        rel_path: &str,
        export_hash: u64,
        vfs_epoch: u64,
    ) {
        let (qt, ver, path) = stat_to_qid_parts(st, vfs_prefix, rel_path, export_hash, vfs_epoch);
        self.u8(qt);
        self.u32(ver);
        self.u64(path);
    }

    fn finish_in_place(&mut self, mtype: u8, tag: u16) -> &[u8] {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_le_bytes());
        self.buf[4] = mtype;
        self.buf[5..7].copy_from_slice(&tag.to_le_bytes());
        &self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanocell_engine::new_shared_vfs;
    use nanocell_vfs::{FsAccessLevel, FsPolicyRule, MemoryVfs, PolicyVfs, PolicyVfsOptions, Vfs};

    #[test]
    fn p9_session_reads_writes_and_enforces_policy_vfs() {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.mkdir(
            "/work/ro",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        mem.write_file("/work/ro/secret.txt", b"readonly", WriteFileOptions::default())
            .unwrap();
        mem.mkdir(
            "/work/secret",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        mem.write_file("/work/secret/key.txt", b"hidden", WriteFileOptions::default())
            .unwrap();

        let policy = PolicyVfs::new(
            Box::new(mem) as Box<dyn Vfs>,
            PolicyVfsOptions {
                default_access: FsAccessLevel::Rw,
                rules: vec![
                    FsPolicyRule {
                        prefix: "/work/ro".to_string(),
                        access: FsAccessLevel::Ro,
                    },
                    FsPolicyRule {
                        prefix: "/work/secret".to_string(),
                        access: FsAccessLevel::Deny,
                    },
                ],
                on_audit: None,
            },
        )
        .unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(policy));
        let active = Arc::new(RwLock::new(Arc::clone(&vfs)));
        let exports = Mutex::new(HashMap::new());
        let exp = Arc::new(VfsExportSpec {
            name: "work".to_string(),
            vfs_prefix: "/work".to_string(),
            export_hash: fnv1a_20("/work"),
            attach_claimed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        });
        exports.lock().unwrap().insert("work".to_string(), exp);

        let mut sess = P9ConnSession::new(
            1,
            active,
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(HashMap::new())),
        );

        let mut reply = Writer::new(4096);
        let initial_cap = reply.buf.capacity();

        // TVERSION
        let mut body = Writer::new(32);
        body.u32(65_536);
        body.str(P9_VERSION);
        sess.handle(&exports, TVERSION, &body.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert!(reply.buf.len() > HDR_LEN);
        let framed = reply.finish_in_place(TVERSION + 1, 7);
        assert_eq!(u32::from_le_bytes(framed[0..4].try_into().unwrap()) as usize, framed.len());
        assert_eq!(framed[4], TVERSION + 1);
        assert_eq!(u16::from_le_bytes([framed[5], framed[6]]), 7);

        // TATTACH fid=1 aname="work"
        let mut attach = Writer::new(32);
        attach.u32(1);
        attach.u32(u32::MAX);
        attach.str("root");
        attach.str("work");
        sess.handle(&exports, TATTACH, &attach.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // TWALK fid=1 -> fid=2 ["secret"] must fail with EACCES
        let mut walk_deny = Writer::new(32);
        walk_deny.u32(1);
        walk_deny.u32(2);
        walk_deny.u16(1);
        walk_deny.str("secret");
        assert_eq!(
            sess.handle(&exports, TWALK, &walk_deny.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EACCES)
        );

        // TWALK fid=1 -> fid=3 ["ro", "secret.txt"]
        let mut walk_ro = Writer::new(32);
        walk_ro.u32(1);
        walk_ro.u32(3);
        walk_ro.u16(2);
        walk_ro.str("ro");
        walk_ro.str("secret.txt");
        sess.handle(&exports, TWALK, &walk_ro.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // TLOPEN write on ro file -> EROFS
        let mut open_w = Writer::new(16);
        open_w.u32(3);
        open_w.u32(1); // O_WRONLY
        assert_eq!(
            sess.handle(&exports, TLOPEN, &open_w.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EROFS)
        );

        // TLOPEN read on ro file -> succeeds, TREAD returns "readonly"
        let mut open_r = Writer::new(16);
        open_r.u32(3);
        open_r.u32(0); // O_RDONLY
        sess.handle(&exports, TLOPEN, &open_r.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let mut read_req = Writer::new(32);
        read_req.u32(3);
        read_req.u64(0);
        read_req.u32(64);
        sess.handle(&exports, TREAD, &read_req.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let n = u32::from_le_bytes(reply.buf[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
        assert_eq!(n, b"readonly".len());
        assert_eq!(reply.buf.len(), HDR_LEN + 4 + n);
        assert_eq!(&reply.buf[HDR_LEN + 4..HDR_LEN + 4 + n], b"readonly");

        // Partial offset TREAD reuses the same reply buffer without shrinking below initial cap.
        let mut read_off = Writer::new(32);
        read_off.u32(3);
        read_off.u64(4);
        read_off.u32(64);
        sess.handle(&exports, TREAD, &read_off.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let n2 = u32::from_le_bytes(reply.buf[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
        assert_eq!(n2, b"only".len());
        assert_eq!(reply.buf.len(), HDR_LEN + 4 + n2);
        assert_eq!(&reply.buf[HDR_LEN + 4..HDR_LEN + 4 + n2], b"only");
        assert_eq!(reply.buf.capacity(), initial_cap);

        // TLCREATE under /work (fid=1) -> succeeds and writes into SharedVfs
        let mut create_req = Writer::new(32);
        create_req.u32(1);
        create_req.str("out.txt");
        create_req.u32(2); // O_RDWR
        create_req.u32(0o644);
        sess.handle(&exports, TLCREATE, &create_req.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let mut write_req = Writer::new(32);
        write_req.u32(1);
        write_req.u64(0);
        write_req.u32(5);
        write_req.bytes(b"hello");
        sess.handle(&exports, TWRITE, &write_req.buf[HDR_LEN..], &mut reply)
            .unwrap();

        assert_eq!(
            vfs.lock().unwrap().read_file("/work/out.txt").unwrap(),
            b"hello"
        );
    }

    #[test]
    fn p9_enforces_symlink_eloop_qid_uniqueness_and_overflow_guards() {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.write_file("/work/target.txt", b"ok", WriteFileOptions::default())
            .unwrap();
        mem.symlink("/etc/passwd", "/work/escape").unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let active = Arc::new(RwLock::new(Arc::clone(&vfs)));
        let epoch = Arc::new(AtomicU64::new(0));
        let exports = Mutex::new(HashMap::new());
        let exp = Arc::new(VfsExportSpec {
            name: "work".to_string(),
            vfs_prefix: "/work".to_string(),
            export_hash: fnv1a_20("/work"),
            attach_claimed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        });
        exports.lock().unwrap().insert("work".to_string(), exp);

        let mut sess = P9ConnSession::new(
            1,
            active,
            epoch,
            Arc::new(Mutex::new(HashMap::new())),
        );
        let mut reply = Writer::new(4096);

        // Tiny msize rejected with EINVAL.
        let mut bad_ver = Writer::new(32);
        bad_ver.u32(128);
        bad_ver.str(P9_VERSION);
        assert_eq!(
            sess.handle(&exports, TVERSION, &bad_ver.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EINVAL)
        );

        let mut attach = Writer::new(32);
        attach.u32(1);
        attach.u32(u32::MAX);
        attach.str("root");
        attach.str("work");
        sess.handle(&exports, TATTACH, &attach.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // Walk symlink -> TLOPEN must return ELOOP instead of following target.
        let mut walk_link = Writer::new(32);
        walk_link.u32(1);
        walk_link.u32(2);
        walk_link.u16(1);
        walk_link.str("escape");
        sess.handle(&exports, TWALK, &walk_link.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut open_link = Writer::new(16);
        open_link.u32(2);
        open_link.u32(0);
        assert_eq!(
            sess.handle(&exports, TLOPEN, &open_link.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ELOOP)
        );

        // Distinct zero-inode files (Windows OverlayVfs lower files) must not alias qid_path.
        let q1 = compute_qid_path(FileType::File, 0, "/work/a.txt", 7);
        let q2 = compute_qid_path(FileType::File, 0, "/work/b.txt", 7);
        assert_ne!(q1, q2);
    }

    fn make_test_session(
        vfs: SharedVfs,
        prefix: &str,
    ) -> (P9ConnSession, Mutex<HashMap<String, Arc<VfsExportSpec>>>) {
        let active = Arc::new(RwLock::new(vfs));
        let exports = Mutex::new(HashMap::new());
        let exp = Arc::new(VfsExportSpec {
            name: "work".to_string(),
            vfs_prefix: prefix.to_string(),
            export_hash: fnv1a_20(prefix),
            attach_claimed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        });
        exports.lock().unwrap().insert("work".to_string(), exp);
        let mut sess = P9ConnSession::new(
            1,
            active,
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(HashMap::new())),
        );
        let mut reply = Writer::new(256);
        let mut attach = Writer::new(32);
        attach.u32(1);
        attach.u32(u32::MAX);
        attach.str("root");
        attach.str("work");
        sess.handle(&exports, TATTACH, &attach.buf[HDR_LEN..], &mut reply)
            .unwrap();
        (sess, exports)
    }

    #[test]
    fn p9_unlinked_open_fid_never_mutates_new_file_at_same_path() {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.write_file(
            "/work/item.txt",
            b"original-content",
            WriteFileOptions {
                recursive: false,
                mode: Some(0o644),
            },
        )
        .unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
        let mut reply = Writer::new(4096);

        // Walk & open /work/item.txt on fid=2 (O_RDWR).
        let mut walk = Writer::new(32);
        walk.u32(1);
        walk.u32(2);
        walk.u16(1);
        walk.str("item.txt");
        sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut open = Writer::new(16);
        open.u32(2);
        open.u32(2); // O_RDWR
        sess.handle(&exports, TLOPEN, &open.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // Unlink /work/item.txt while fid=2 stays open.
        let mut unlink = Writer::new(32);
        unlink.u32(1);
        unlink.str("item.txt");
        unlink.u32(0);
        sess.handle(&exports, TUNLINKAT, &unlink.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert!(sess.fids.get(&2).unwrap().unlinked);

        // Create a brand new unrelated file at the same path /work/item.txt with mode 0o600.
        vfs.lock()
            .unwrap()
            .write_file(
                "/work/item.txt",
                b"replacement",
                WriteFileOptions {
                    recursive: false,
                    mode: Some(0o600),
                },
            )
            .unwrap();
        let orig_new_stat = vfs.lock().unwrap().lstat("/work/item.txt").unwrap();

        // TSETATTR (size + mode + mtime) on unlinked fid=2: truncates the unlinked inode to 4
        // bytes, and MUST NOT chmod or utimes the replacement file at /work/item.txt.
        let mut setattr = Writer::new(64);
        setattr.u32(2);
        setattr.u32(P9_SETATTR_SIZE | P9_SETATTR_MODE | P9_SETATTR_MTIME | P9_SETATTR_MTIME_SET);
        setattr.u32(0o777);
        setattr.u32(0); // uid
        setattr.u32(0); // gid
        setattr.u64(4); // size
        setattr.u64(0); // atime_s
        setattr.u64(0); // atime_ns
        setattr.u64(123_456); // mtime_s
        setattr.u64(0); // mtime_ns
        sess.handle(&exports, TSETATTR, &setattr.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let new_stat_after = vfs.lock().unwrap().lstat("/work/item.txt").unwrap();
        assert_eq!(new_stat_after.mode & 0o777, 0o600);
        assert_eq!(new_stat_after.mtime_ms, orig_new_stat.mtime_ms);
        assert_eq!(
            vfs.lock().unwrap().read_file("/work/item.txt").unwrap(),
            b"replacement"
        );

        // Unlinked open fid=2 still reads its truncated unlinked inode ("orig").
        let mut read_req = Writer::new(32);
        read_req.u32(2);
        read_req.u64(0);
        read_req.u32(32);
        sess.handle(&exports, TREAD, &read_req.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let n = u32::from_le_bytes(reply.buf[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
        assert_eq!(&reply.buf[HDR_LEN + 4..HDR_LEN + 4 + n], b"orig");

        // TLINK, TRENAME, and TWALK on unlinked fid=2 must all fail with ENOENT.
        let mut link_req = Writer::new(32);
        link_req.u32(1);
        link_req.u32(2);
        link_req.str("hardlink.txt");
        assert_eq!(
            sess.handle(&exports, TLINK, &link_req.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ENOENT)
        );

        let mut ren_req = Writer::new(32);
        ren_req.u32(2);
        ren_req.u32(1);
        ren_req.str("moved.txt");
        assert_eq!(
            sess.handle(&exports, TRENAME, &ren_req.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ENOENT)
        );

        let mut clone_req = Writer::new(32);
        clone_req.u32(2);
        clone_req.u32(3);
        clone_req.u16(0);
        assert_eq!(
            sess.handle(&exports, TWALK, &clone_req.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ENOENT)
        );

        // TREMOVE on unlinked fid=2 must return ENOENT and NOT delete the new file.
        let mut rem_req = Writer::new(16);
        rem_req.u32(2);
        assert_eq!(
            sess.handle(&exports, TREMOVE, &rem_req.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ENOENT)
        );
        assert_eq!(
            vfs.lock().unwrap().read_file("/work/item.txt").unwrap(),
            b"replacement"
        );
    }

    #[test]
    fn p9_readdir_evicts_only_single_lru_directory_fid() {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        let total_dirs = MAX_CACHED_DIR_FIDS + 2;
        for i in 0..total_dirs {
            mem.mkdir(
                &format!("/work/d{i}"),
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        }
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let (mut sess, exports) = make_test_session(vfs, "/work");
        let mut reply = Writer::new(4096);

        // Walk and populate readdir cache for MAX_CACHED_DIR_FIDS directories (fids 10..10+64).
        for i in 0..MAX_CACHED_DIR_FIDS {
            let fid = 10 + i as u32;
            let mut walk = Writer::new(32);
            walk.u32(1);
            walk.u32(fid);
            walk.u16(1);
            walk.str(&format!("d{i}"));
            sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
                .unwrap();

            let mut rd = Writer::new(32);
            rd.u32(fid);
            rd.u64(0);
            rd.u32(4096);
            sess.handle(&exports, TREADDIR, &rd.buf[HDR_LEN..], &mut reply)
                .unwrap();
        }

        // Touch fid=10 (originally oldest) at offset=1 so fid=11 becomes the LRU victim.
        let mut touch = Writer::new(32);
        touch.u32(10);
        touch.u64(1);
        touch.u32(4096);
        sess.handle(&exports, TREADDIR, &touch.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // Cache one additional directory (fid = 10 + MAX_CACHED_DIR_FIDS).
        let extra_fid = 10 + MAX_CACHED_DIR_FIDS as u32;
        let mut walk_extra = Writer::new(32);
        walk_extra.u32(1);
        walk_extra.u32(extra_fid);
        walk_extra.u16(1);
        walk_extra.str(&format!("d{MAX_CACHED_DIR_FIDS}"));
        sess.handle(&exports, TWALK, &walk_extra.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut rd_extra = Writer::new(32);
        rd_extra.u32(extra_fid);
        rd_extra.u64(0);
        rd_extra.u32(4096);
        sess.handle(&exports, TREADDIR, &rd_extra.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // Only fid=11 (single LRU entry) was evicted; fid=10 and all other cached dirs remain!
        assert!(sess.fids.get(&11).unwrap().dir_entries.is_none());
        assert!(sess.fids.get(&10).unwrap().dir_entries.is_some());
        assert!(sess.fids.get(&extra_fid).unwrap().dir_entries.is_some());
        let cached_count = sess
            .fids
            .values()
            .filter(|st| st.dir_entries.is_some())
            .count();
        assert_eq!(cached_count, MAX_CACHED_DIR_FIDS);
    }

    #[test]
    fn p9_same_path_rename_enforces_enoent_and_policy_vfs() {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work/ro", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.write_file("/work/ro/f.txt", b"ro", WriteFileOptions::default())
            .unwrap();
        let policy = PolicyVfs::new(
            Box::new(mem) as Box<dyn Vfs>,
            PolicyVfsOptions {
                default_access: FsAccessLevel::Rw,
                rules: vec![FsPolicyRule {
                    prefix: "/work/ro".to_string(),
                    access: FsAccessLevel::Ro,
                }],
                on_audit: None,
            },
        )
        .unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(policy));
        let (mut sess, exports) = make_test_session(vfs, "/work");
        let mut reply = Writer::new(4096);

        // TRENAMEAT on a nonexistent file onto itself must return ENOENT.
        let mut ren_missing = Writer::new(64);
        ren_missing.u32(1);
        ren_missing.str("does-not-exist.txt");
        ren_missing.u32(1);
        ren_missing.str("does-not-exist.txt");
        assert_eq!(
            sess.handle(&exports, TRENAMEAT, &ren_missing.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ENOENT)
        );

        // Walk into /work/ro (fid=2) and rename f.txt onto itself -> PolicyVfs returns EROFS.
        let mut walk_ro = Writer::new(32);
        walk_ro.u32(1);
        walk_ro.u32(2);
        walk_ro.u16(1);
        walk_ro.str("ro");
        sess.handle(&exports, TWALK, &walk_ro.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut ren_ro = Writer::new(64);
        ren_ro.u32(2);
        ren_ro.str("f.txt");
        ren_ro.u32(2);
        ren_ro.str("f.txt");
        assert_eq!(
            sess.handle(&exports, TRENAMEAT, &ren_ro.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EROFS)
        );
    }

    #[test]
    fn p9_tlopen_write_without_trunc_fails_with_erofs_on_host_ro_vfs() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("readme.txt"), b"immutable").unwrap();
        let ro = nanocell_vfs::HostRoVfs::new(dir.path()).unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(ro));
        let (mut sess, exports) = make_test_session(vfs, "/");
        let mut reply = Writer::new(4096);

        let mut walk = Writer::new(32);
        walk.u32(1);
        walk.u32(2);
        walk.u16(1);
        walk.str("readme.txt");
        sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // O_WRONLY (1) without O_TRUNC must fail with EROFS.
        let mut open_wronly = Writer::new(16);
        open_wronly.u32(2);
        open_wronly.u32(1);
        assert_eq!(
            sess.handle(&exports, TLOPEN, &open_wronly.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EROFS)
        );

        // O_RDWR (2) without O_TRUNC must also fail with EROFS.
        let mut open_rdwr = Writer::new(16);
        open_rdwr.u32(2);
        open_rdwr.u32(2);
        assert_eq!(
            sess.handle(&exports, TLOPEN, &open_rdwr.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EROFS)
        );

        // O_RDONLY (0) succeeds.
        let mut open_ro = Writer::new(16);
        open_ro.u32(2);
        open_ro.u32(0);
        sess.handle(&exports, TLOPEN, &open_ro.buf[HDR_LEN..], &mut reply)
            .unwrap();
    }

    #[test]
    fn p9_setattr_after_vfs_swap_uses_lstat_instead_of_wrong_vfs_stat_inode() {
        let mut mem1 = MemoryVfs::new();
        mem1.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem1.write_file("/work/a.txt", b"v1", WriteFileOptions::default())
            .unwrap();
        let vfs1: SharedVfs = new_shared_vfs(Box::new(mem1));

        let mut mem2 = MemoryVfs::new();
        mem2.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        // Create decoy files first so `/work/a.txt` has a different inode number in mem2.
        mem2.write_file("/work/decoy1.txt", b"d1", WriteFileOptions::default())
            .unwrap();
        mem2.write_file("/work/decoy2.txt", b"d2", WriteFileOptions::default())
            .unwrap();
        mem2.write_file("/work/a.txt", b"v2", WriteFileOptions::default())
            .unwrap();
        mem2.utimes("/work/a.txt", 50_000, 60_000).unwrap();
        let vfs2: SharedVfs = new_shared_vfs(Box::new(mem2));

        let (mut sess, exports) = make_test_session(Arc::clone(&vfs1), "/work");
        let mut reply = Writer::new(4096);

        // Open /work/a.txt while active_vfs is vfs1.
        let mut walk = Writer::new(32);
        walk.u32(1);
        walk.u32(2);
        walk.u16(1);
        walk.str("a.txt");
        sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut open = Writer::new(16);
        open.u32(2);
        open.u32(2); // O_RDWR
        sess.handle(&exports, TLOPEN, &open.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // Hot-swap active_vfs to vfs2.
        *sess.active_vfs.write().unwrap() = Arc::clone(&vfs2);
        sess.vfs_epoch.fetch_add(1, Ordering::AcqRel);

        // Update only mtime (not atime): must preserve vfs2's atime via lstat(&mapped)
        // rather than calling stat_inode(vfs1_ino) on vfs2.
        let mut setattr = Writer::new(64);
        setattr.u32(2);
        setattr.u32(P9_SETATTR_MTIME | P9_SETATTR_MTIME_SET);
        setattr.u32(0); // mode
        setattr.u32(0); // uid
        setattr.u32(0); // gid
        setattr.u64(0); // size
        setattr.u64(0); // atime_s
        setattr.u64(0); // atime_ns
        setattr.u64(90); // mtime_s = 90_000 ms
        setattr.u64(0); // mtime_ns
        sess.handle(&exports, TSETATTR, &setattr.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let st2 = vfs2.lock().unwrap().lstat("/work/a.txt").unwrap();
        assert_eq!(st2.atime_ms, 50_000);
        assert_eq!(st2.mtime_ms, 90_000);
    }

    #[test]
    fn p9_tlink_rejects_dir_and_symlink_with_eperm_and_stale_parent_symlink() {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work/sub", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.write_file("/work/file.txt", b"ok", WriteFileOptions::default())
            .unwrap();
        mem.symlink("file.txt", "/work/sym").unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
        let mut reply = Writer::new(4096);

        // Walk dir (fid=2) and symlink (fid=3) and regular file (fid=4).
        for (fid, name) in [(2u32, "sub"), (3, "sym"), (4, "file.txt")] {
            let mut walk = Writer::new(32);
            walk.u32(1);
            walk.u32(fid);
            walk.u16(1);
            walk.str(name);
            sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
                .unwrap();
        }

        // TLINK on dir -> EPERM.
        let mut link_dir = Writer::new(32);
        link_dir.u32(1);
        link_dir.u32(2);
        link_dir.str("sub-hard");
        assert_eq!(
            sess.handle(&exports, TLINK, &link_dir.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EPERM)
        );

        // TLINK on symlink -> EPERM.
        let mut link_sym = Writer::new(32);
        link_sym.u32(1);
        link_sym.u32(3);
        link_sym.str("sym-hard");
        assert_eq!(
            sess.handle(&exports, TLINK, &link_sym.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EPERM)
        );

        // Replace parent dir /work/sub externally with a symlink -> TLINK into fid=2 returns ESTALE.
        {
            let mut g = vfs.lock().unwrap();
            g.rmdir("/work/sub", false).unwrap();
            g.symlink("/work", "/work/sub").unwrap();
        }
        let mut link_into_sym_parent = Writer::new(32);
        link_into_sym_parent.u32(2);
        link_into_sym_parent.u32(4);
        link_into_sym_parent.str("escaped-link");
        assert_eq!(
            sess.handle(
                &exports,
                TLINK,
                &link_into_sym_parent.buf[HDR_LEN..],
                &mut reply
            )
            .err(),
            Some(ESTALE)
        );
    }

    #[test]
    fn p9_tlopen_o_directory_enotdir_and_no_type_confusion_and_no_walk_on_open_fid() {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.write_file("/work/f.txt", b"keep-me", WriteFileOptions::default())
            .unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
        let mut reply = Writer::new(4096);

        let mut walk = Writer::new(32);
        walk.u32(1);
        walk.u32(2);
        walk.u16(1);
        walk.str("f.txt");
        sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // TLOPEN with O_DIRECTORY | O_WRONLY | O_TRUNC on file -> ENOTDIR, and file is NOT truncated.
        let mut open_dir = Writer::new(16);
        open_dir.u32(2);
        open_dir.u32(O_DIRECTORY | 1 | O_TRUNC);
        assert_eq!(
            sess.handle(&exports, TLOPEN, &open_dir.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ENOTDIR)
        );
        assert_eq!(
            vfs.lock().unwrap().read_file("/work/f.txt").unwrap(),
            b"keep-me"
        );

        // Open file normally, then TWALK on open fid -> EINVAL.
        let mut open_ok = Writer::new(16);
        open_ok.u32(2);
        open_ok.u32(0); // O_RDONLY
        sess.handle(&exports, TLOPEN, &open_ok.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let mut walk_open = Writer::new(32);
        walk_open.u32(2);
        walk_open.u32(3);
        walk_open.u16(0);
        assert_eq!(
            sess.handle(&exports, TWALK, &walk_open.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EINVAL)
        );

        // Externally swap /work/f.txt to a directory -> TLOPEN on file fid returns ESTALE.
        let mut walk2 = Writer::new(32);
        walk2.u32(1);
        walk2.u32(4);
        walk2.u16(1);
        walk2.str("f.txt");
        sess.handle(&exports, TWALK, &walk2.buf[HDR_LEN..], &mut reply)
            .unwrap();
        {
            let mut g = vfs.lock().unwrap();
            g.unlink("/work/f.txt").unwrap();
            g.mkdir("/work/f.txt", MkdirOptions::default()).unwrap();
        }
        let mut open_swapped = Writer::new(16);
        open_swapped.u32(4);
        open_swapped.u32(0);
        assert_eq!(
            sess.handle(&exports, TLOPEN, &open_swapped.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ESTALE)
        );

        // Unlinking an unopened fid marks it invalidated -> subsequent TGETATTR returns ESTALE.
        let mut unlink_dir = Writer::new(32);
        unlink_dir.u32(1);
        unlink_dir.str("f.txt");
        unlink_dir.u32(AT_REMOVEDIR);
        sess.handle(&exports, TUNLINKAT, &unlink_dir.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut getattr_stale = Writer::new(24);
        getattr_stale.u32(4);
        getattr_stale.u64(P9_STATS_BASIC);
        assert_eq!(
            sess.handle(&exports, TGETATTR, &getattr_stale.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ESTALE)
        );
    }

    #[test]
    fn p9_tattach_retry_ebusy_enoent_revocation_and_eilseq() {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.mkdir("/other", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let active = Arc::new(RwLock::new(vfs));
        let epoch = Arc::new(AtomicU64::new(0));
        let locks = Arc::new(Mutex::new(HashMap::new()));
        let exports = Mutex::new(HashMap::new());
        let exp_work = Arc::new(VfsExportSpec {
            name: "work".to_string(),
            vfs_prefix: "/work".to_string(),
            export_hash: fnv1a_20("/work"),
            attach_claimed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        });
        let exp_other = Arc::new(VfsExportSpec {
            name: "other".to_string(),
            vfs_prefix: "/other".to_string(),
            export_hash: fnv1a_20("/other"),
            attach_claimed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        });
        exports
            .lock()
            .unwrap()
            .insert("work".to_string(), Arc::clone(&exp_work));
        exports
            .lock()
            .unwrap()
            .insert("other".to_string(), Arc::clone(&exp_other));

        let mut s1 = P9ConnSession::new(
            1,
            Arc::clone(&active),
            Arc::clone(&epoch),
            Arc::clone(&locks),
        );
        let mut s2 = P9ConnSession::new(2, active, epoch, locks);
        let mut reply = Writer::new(4096);

        // Invalid UTF-8 string returns EILSEQ.
        let mut bad_utf8 = Writer::new(32);
        bad_utf8.u32(1);
        bad_utf8.u32(u32::MAX);
        bad_utf8.u16(2);
        bad_utf8.bytes(&[0xff, 0xfe]);
        bad_utf8.str("work");
        assert_eq!(
            s1.handle(&exports, TATTACH, &bad_utf8.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EILSEQ)
        );

        // Failed TATTACH with unknown export returns ENOENT, and retry on same session succeeds.
        let mut bad_att = Writer::new(32);
        bad_att.u32(1);
        bad_att.u32(u32::MAX);
        bad_att.str("root");
        bad_att.str("missing");
        assert_eq!(
            s1.handle(&exports, TATTACH, &bad_att.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ENOENT)
        );

        let mut ok_att = Writer::new(32);
        ok_att.u32(1);
        ok_att.u32(u32::MAX);
        ok_att.str("root");
        ok_att.str("work");
        s1.handle(&exports, TATTACH, &ok_att.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // Attaching a DIFFERENT export on an already-bound connection returns ENOENT.
        let mut diff_att = Writer::new(32);
        diff_att.u32(2);
        diff_att.u32(u32::MAX);
        diff_att.str("root");
        diff_att.str("other");
        assert_eq!(
            s1.handle(&exports, TATTACH, &diff_att.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ENOENT)
        );

        // Attaching an already-claimed export from another connection returns EBUSY.
        assert_eq!(
            s2.handle(&exports, TATTACH, &ok_att.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EBUSY)
        );

        // Revoking export causes subsequent requests on bound session to fail with ESTALE.
        exp_work.revoked.store(true, Ordering::Release);
        let mut statfs = Writer::new(16);
        statfs.u32(1);
        assert_eq!(
            s1.handle(&exports, TSTATFS, &statfs.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(ESTALE)
        );

        // Guest mount path validation rejects `..` segments and commas.
        assert!(validate_guest_mount_path("/work/sub").is_ok());
        assert!(validate_guest_mount_path("/work/a..b").is_ok());
        assert!(validate_guest_mount_path("/work/../etc").is_err());
        assert!(validate_guest_mount_path("/work/a,ro").is_err());
    }

    #[test]
    fn p9_lock_getlock_conflict_unlock_and_clunk_cleanup() {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.write_file("/work/lock.bin", b"0123456789", WriteFileOptions::default())
            .unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let (mut sess, exports) = make_test_session(vfs, "/work");
        let mut reply = Writer::new(4096);

        // Walk two fids (2 and 3) to /work/lock.bin.
        for fid in [2u32, 3] {
            let mut walk = Writer::new(32);
            walk.u32(1);
            walk.u32(fid);
            walk.u16(1);
            walk.str("lock.bin");
            sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
                .unwrap();
        }

        // Invalid lock_type -> EINVAL.
        let mut bad_lock = Writer::new(64);
        bad_lock.u32(2);
        bad_lock.u8(9);
        bad_lock.u32(0);
        bad_lock.u64(0);
        bad_lock.u64(10);
        bad_lock.u32(100);
        bad_lock.str("c1");
        assert_eq!(
            sess.handle(&exports, TLOCK, &bad_lock.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EINVAL)
        );

        // proc 100 acquires WRLCK [0, 10) on fid=2 -> P9_LOCK_SUCCESS.
        let mut wrlock = Writer::new(64);
        wrlock.u32(2);
        wrlock.u8(P9_LOCK_TYPE_WRLCK);
        wrlock.u32(0);
        wrlock.u64(0);
        wrlock.u64(10);
        wrlock.u32(100);
        wrlock.str("c1");
        sess.handle(&exports, TLOCK, &wrlock.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert_eq!(reply.buf[HDR_LEN], P9_LOCK_SUCCESS);

        // proc 200 tries RDLCK [5, 10) on fid=3 -> P9_LOCK_BLOCKED.
        let mut rdlock = Writer::new(64);
        rdlock.u32(3);
        rdlock.u8(P9_LOCK_TYPE_RDLCK);
        rdlock.u32(0);
        rdlock.u64(5);
        rdlock.u64(5);
        rdlock.u32(200);
        rdlock.str("c1");
        sess.handle(&exports, TLOCK, &rdlock.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert_eq!(reply.buf[HDR_LEN], P9_LOCK_BLOCKED);

        // proc 200 TGETLOCK on [5, 10) sees proc 100's WRLCK [0, 10).
        let mut getlock = Writer::new(64);
        getlock.u32(3);
        getlock.u8(P9_LOCK_TYPE_RDLCK);
        getlock.u64(5);
        getlock.u64(5);
        getlock.u32(200);
        getlock.str("c1");
        sess.handle(&exports, TGETLOCK, &getlock.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut rr = Reader::new(&reply.buf[HDR_LEN..]);
        assert_eq!(rr.u8().unwrap(), P9_LOCK_TYPE_WRLCK);
        assert_eq!(rr.u64().unwrap(), 0);
        assert_eq!(rr.u64().unwrap(), 10);
        assert_eq!(rr.u32().unwrap(), 100);
        assert_eq!(rr.str().unwrap(), "c1");

        // proc 100 splits its lock by unlocking [4, 7).
        let mut unlck = Writer::new(64);
        unlck.u32(2);
        unlck.u8(P9_LOCK_TYPE_UNLCK);
        unlck.u32(0);
        unlck.u64(4);
        unlck.u64(3);
        unlck.u32(100);
        unlck.str("c1");
        sess.handle(&exports, TLOCK, &unlck.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert_eq!(reply.buf[HDR_LEN], P9_LOCK_SUCCESS);

        // proc 200 can now RDLCK [4, 7), while [7, 10) is still blocked.
        let mut rd_mid = Writer::new(64);
        rd_mid.u32(3);
        rd_mid.u8(P9_LOCK_TYPE_RDLCK);
        rd_mid.u32(0);
        rd_mid.u64(4);
        rd_mid.u64(3);
        rd_mid.u32(200);
        rd_mid.str("c1");
        sess.handle(&exports, TLOCK, &rd_mid.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert_eq!(reply.buf[HDR_LEN], P9_LOCK_SUCCESS);

        // TCLUNK on fid=2 releases proc 100's remaining locks so proc 200 can lock [7, 10).
        let mut clunk = Writer::new(16);
        clunk.u32(2);
        sess.handle(&exports, TCLUNK, &clunk.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let mut wr_tail = Writer::new(64);
        wr_tail.u32(3);
        wr_tail.u8(P9_LOCK_TYPE_WRLCK);
        wr_tail.u32(0);
        wr_tail.u64(7);
        wr_tail.u64(3);
        wr_tail.u32(200);
        wr_tail.str("c1");
        sess.handle(&exports, TLOCK, &wr_tail.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert_eq!(reply.buf[HDR_LEN], P9_LOCK_SUCCESS);
    }

    #[test]
    fn p9_setattr_uid_gid_on_ro_returns_erofs_and_size_truncates_open_fid_after_vfs_swap() {
        // 1. TSETATTR with only UID/GID on read-only mount returns EROFS, and TLCREATE O_RDONLY -> EROFS.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ro.txt"), b"immutable").unwrap();
        let ro = nanocell_vfs::HostRoVfs::new(dir.path()).unwrap();
        let ro_vfs: SharedVfs = new_shared_vfs(Box::new(ro));
        let (mut ro_sess, ro_exports) = make_test_session(ro_vfs, "/");
        let mut reply = Writer::new(4096);

        let mut walk = Writer::new(32);
        walk.u32(1);
        walk.u32(2);
        walk.u16(1);
        walk.str("ro.txt");
        ro_sess
            .handle(&ro_exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let mut chown_req = Writer::new(64);
        chown_req.u32(2);
        chown_req.u32(P9_SETATTR_UID | P9_SETATTR_GID);
        chown_req.u32(0);
        chown_req.u32(1000);
        chown_req.u32(1000);
        chown_req.u64(0);
        chown_req.u64(0);
        chown_req.u64(0);
        chown_req.u64(0);
        chown_req.u64(0);
        assert_eq!(
            ro_sess
                .handle(&ro_exports, TSETATTR, &chown_req.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EROFS)
        );

        let mut lcreate_ro = Writer::new(32);
        lcreate_ro.u32(1);
        lcreate_ro.str("ro.txt");
        lcreate_ro.u32(0); // O_RDONLY
        lcreate_ro.u32(0o644);
        assert_eq!(
            ro_sess
                .handle(&ro_exports, TLCREATE, &lcreate_ro.buf[HDR_LEN..], &mut reply)
                .err(),
            Some(EROFS)
        );

        // 2. P9_SETATTR_SIZE on open fid after VFS swap truncates the open VFS inode directly.
        let mut mem1 = MemoryVfs::new();
        mem1.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem1.write_file("/work/f.txt", b"abcdef", WriteFileOptions::default())
            .unwrap();
        let vfs1: SharedVfs = new_shared_vfs(Box::new(mem1));

        let mut mem2 = MemoryVfs::new();
        mem2.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem2.write_file("/work/f.txt", b"123456789", WriteFileOptions::default())
            .unwrap();
        let vfs2: SharedVfs = new_shared_vfs(Box::new(mem2));

        let (mut sess, exports) = make_test_session(Arc::clone(&vfs1), "/work");
        let mut walk_f = Writer::new(32);
        walk_f.u32(1);
        walk_f.u32(2);
        walk_f.u16(1);
        walk_f.str("f.txt");
        sess.handle(&exports, TWALK, &walk_f.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut open_f = Writer::new(16);
        open_f.u32(2);
        open_f.u32(2); // O_RDWR
        sess.handle(&exports, TLOPEN, &open_f.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // Hot-swap active VFS to vfs2.
        *sess.active_vfs.write().unwrap() = Arc::clone(&vfs2);
        sess.vfs_epoch.fetch_add(1, Ordering::AcqRel);

        let mut trunc = Writer::new(64);
        trunc.u32(2);
        trunc.u32(P9_SETATTR_SIZE);
        trunc.u32(0);
        trunc.u32(0);
        trunc.u32(0);
        trunc.u64(3);
        trunc.u64(0);
        trunc.u64(0);
        trunc.u64(0);
        trunc.u64(0);
        sess.handle(&exports, TSETATTR, &trunc.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // vfs1's open inode was truncated to 3 bytes ("abc"); vfs2's file was untouched.
        assert_eq!(vfs1.lock().unwrap().read_file("/work/f.txt").unwrap(), b"abc");
        assert_eq!(
            vfs2.lock().unwrap().read_file("/work/f.txt").unwrap(),
            b"123456789"
        );
    }

    #[test]
    fn p9_zero_alloc_qid_hash_persistent_read_buf_and_lock_dir_tracking() {
        assert_eq!(DEFAULT_MSIZE, 524_288);

        // Verify streaming FNV-1a qid_path matches string-formatted compute_qid_path on all paths.
        for prefix in ["/", "/work"] {
            let exp_hash = fnv1a_20(prefix);
            let spec = VfsExportSpec {
                name: "t".to_string(),
                vfs_prefix: prefix.to_string(),
                export_hash: exp_hash,
                attach_claimed: AtomicBool::new(false),
                revoked: AtomicBool::new(false),
            };
            for rel in ["", "a", "a/b"] {
                for child in [None, Some("file.txt")] {
                    let full_rel = match child {
                        Some(c) => join_rel(rel, c),
                        None => rel.to_string(),
                    };
                    let mapped = P9ConnSession::map_path(&spec, &full_rel);
                    for (ft, ino) in [
                        (FileType::File, 0),
                        (FileType::File, 42),
                        (FileType::Dir, 0),
                        (FileType::Dir, 1),
                        (FileType::Dir, 99),
                    ] {
                        assert_eq!(
                            compute_qid_path_parts(ft, ino, prefix, rel, child, exp_hash),
                            compute_qid_path(ft, ino, &mapped, exp_hash),
                            "mismatch for prefix={prefix:?} rel={rel:?} child={child:?} ft={ft:?} ino={ino}"
                        );
                    }
                }
            }
        }

        // Verify qid_version is non-zero and sensitive to mutations + vfs_epoch.
        let mut st = VfsStat {
            ino: 10,
            file_type: FileType::File,
            mode: 0o644,
            size: 5,
            uid: 0,
            gid: 0,
            nlink: 1,
            atime_ms: 1000,
            mtime_ms: 1000,
            ctime_ms: 1000,
            rev: 1,
        };
        let v1 = qid_version(&st, 0);
        assert_ne!(v1, 0);
        assert_eq!(qid_version(&st, 1), v1);
        st.rev += 1;
        let v2 = qid_version(&st, 0);
        assert_ne!(v2, v1);
        st.size += 10;
        assert_ne!(qid_version(&st, 0), v2);

        // Verify handle_read reuses persistent read_buf without shrinking and tracks cached_dir_count / locked_fids.
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.write_file("/work/small.txt", b"hello-9p", WriteFileOptions::default())
            .unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let (mut sess, exports) = make_test_session(vfs, "/work");
        let mut reply = Writer::new(4096);

        // TREADDIR on root updates cached_dir_count to 1.
        let mut rd = Writer::new(32);
        rd.u32(1);
        rd.u64(0);
        rd.u32(4096);
        sess.handle(&exports, TREADDIR, &rd.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert_eq!(sess.cached_dir_count, 1);

        // Walk & open small.txt on fid=2.
        let mut walk = Writer::new(32);
        walk.u32(1);
        walk.u32(2);
        walk.u16(1);
        walk.str("small.txt");
        sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut open = Writer::new(16);
        open.u32(2);
        open.u32(0); // O_RDONLY
        sess.handle(&exports, TLOPEN, &open.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // Large requested count grows read_buf lazily once; subsequent small read keeps read_buf len.
        let mut big_req = Writer::new(32);
        big_req.u32(2);
        big_req.u64(0);
        big_req.u32(65_536);
        let framed = sess.handle_read(&big_req.buf[HDR_LEN..], 77).unwrap();
        assert_eq!(framed[4], TREAD + 1);
        assert_eq!(u16::from_le_bytes([framed[5], framed[6]]), 77);
        let n = u32::from_le_bytes(framed[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
        assert_eq!(&framed[HDR_LEN + 4..HDR_LEN + 4 + n], b"hello-9p");
        let grown_len = sess.read_buf.len();
        assert!(grown_len >= HDR_LEN + 4 + 65_536);

        let mut small_req = Writer::new(32);
        small_req.u32(2);
        small_req.u64(6);
        small_req.u32(16);
        let framed2 = sess.handle_read(&small_req.buf[HDR_LEN..], 78).unwrap();
        let n2 = u32::from_le_bytes(framed2[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
        assert_eq!(&framed2[HDR_LEN + 4..HDR_LEN + 4 + n2], b"9p");
        assert_eq!(sess.read_buf.len(), grown_len);

        // No locks were taken -> locked_fids stays empty across TCLUNK.
        assert!(sess.locked_fids.is_empty());
        let mut clunk2 = Writer::new(16);
        clunk2.u32(2);
        sess.handle(&exports, TCLUNK, &clunk2.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // Clunking root fid decrements cached_dir_count back to 0.
        let mut clunk1 = Writer::new(16);
        clunk1.u32(1);
        sess.handle(&exports, TCLUNK, &clunk1.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert_eq!(sess.cached_dir_count, 0);
    }

    struct CountingReaddirVfs {
        inner: MemoryVfs,
        readdir_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Vfs for CountingReaddirVfs {
        fn read_file(&mut self, path: &str) -> nanocell_vfs::VfsResult<Vec<u8>> {
            self.inner.read_file(path)
        }
        fn write_file(
            &mut self,
            path: &str,
            data: &[u8],
            opts: WriteFileOptions,
        ) -> nanocell_vfs::VfsResult<()> {
            self.inner.write_file(path, data, opts)
        }
        fn append_file(&mut self, path: &str, data: &[u8]) -> nanocell_vfs::VfsResult<()> {
            self.inner.append_file(path, data)
        }
        fn truncate(&mut self, path: &str, length: u64) -> nanocell_vfs::VfsResult<()> {
            self.inner.truncate(path, length)
        }
        fn read_at(
            &mut self,
            path: &str,
            offset: u64,
            length: usize,
        ) -> nanocell_vfs::VfsResult<Vec<u8>> {
            self.inner.read_at(path, offset, length)
        }
        fn write_at(
            &mut self,
            path: &str,
            offset: u64,
            data: &[u8],
        ) -> nanocell_vfs::VfsResult<usize> {
            self.inner.write_at(path, offset, data)
        }
        fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> nanocell_vfs::VfsResult<()> {
            self.inner.mkdir(path, opts)
        }
        fn readdir(&mut self, path: &str) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::VfsDirent>> {
            self.readdir_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.readdir(path)
        }
        fn rmdir(&mut self, path: &str, recursive: bool) -> nanocell_vfs::VfsResult<()> {
            self.inner.rmdir(path, recursive)
        }
        fn stat(&mut self, path: &str) -> nanocell_vfs::VfsResult<VfsStat> {
            self.inner.stat(path)
        }
        fn lstat(&mut self, path: &str) -> nanocell_vfs::VfsResult<VfsStat> {
            self.inner.lstat(path)
        }
        fn exists(&mut self, path: &str) -> bool {
            self.inner.exists(path)
        }
        fn unlink(&mut self, path: &str) -> nanocell_vfs::VfsResult<()> {
            self.inner.unlink(path)
        }
        fn rm(
            &mut self,
            path: &str,
            opts: nanocell_vfs::RmOptions,
        ) -> nanocell_vfs::VfsResult<()> {
            self.inner.rm(path, opts)
        }
        fn rename(&mut self, old_path: &str, new_path: &str) -> nanocell_vfs::VfsResult<()> {
            self.inner.rename(old_path, new_path)
        }
        fn copy_file(&mut self, src: &str, dst: &str) -> nanocell_vfs::VfsResult<()> {
            self.inner.copy_file(src, dst)
        }
        fn chmod(&mut self, path: &str, mode: u32) -> nanocell_vfs::VfsResult<()> {
            self.inner.chmod(path, mode)
        }
        fn utimes(
            &mut self,
            path: &str,
            atime_ms: i64,
            mtime_ms: i64,
        ) -> nanocell_vfs::VfsResult<()> {
            self.inner.utimes(path, atime_ms, mtime_ms)
        }
        fn symlink(&mut self, target: &str, link_path: &str) -> nanocell_vfs::VfsResult<()> {
            self.inner.symlink(target, link_path)
        }
        fn readlink(&mut self, path: &str) -> nanocell_vfs::VfsResult<String> {
            self.inner.readlink(path)
        }
        fn realpath(&mut self, path: &str) -> nanocell_vfs::VfsResult<String> {
            self.inner.realpath(path)
        }
        fn link(&mut self, existing_path: &str, new_path: &str) -> nanocell_vfs::VfsResult<()> {
            self.inner.link(existing_path, new_path)
        }
        fn begin_tx(&mut self) -> nanocell_vfs::VfsResult<()> {
            self.inner.begin_tx()
        }
        fn commit_tx(&mut self) -> nanocell_vfs::VfsResult<()> {
            self.inner.commit_tx()
        }
        fn rollback_tx(&mut self) -> nanocell_vfs::VfsResult<()> {
            self.inner.rollback_tx()
        }
        fn snapshot(
            &mut self,
            name: Option<&str>,
        ) -> nanocell_vfs::VfsResult<nanocell_vfs::SnapshotInfo> {
            self.inner.snapshot(name)
        }
        fn list_snapshots(&mut self) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::SnapshotInfo>> {
            self.inner.list_snapshots()
        }
        fn rollback(&mut self, snapshot_id: &str) -> nanocell_vfs::VfsResult<()> {
            self.inner.rollback(snapshot_id)
        }
        fn diff(
            &mut self,
            from_snapshot_id: &str,
            to_snapshot_id: Option<&str>,
        ) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::DiffEntry>> {
            self.inner.diff(from_snapshot_id, to_snapshot_id)
        }
        fn delete_snapshot(&mut self, snapshot_id: &str) -> nanocell_vfs::VfsResult<()> {
            self.inner.delete_snapshot(snapshot_id)
        }
        fn get_rev(&mut self) -> nanocell_vfs::VfsResult<i64> {
            self.inner.get_rev()
        }
        fn get_changes_since(
            &mut self,
            rev: i64,
        ) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::VfsChange>> {
            self.inner.get_changes_since(rev)
        }
        fn gc(&mut self) -> nanocell_vfs::VfsResult<nanocell_vfs::GcResult> {
            self.inner.gc()
        }
    }

    fn parse_readdir_names(reply_body: &[u8]) -> Vec<String> {
        let mut r = Reader::new(reply_body);
        let count = r.u32().unwrap() as usize;
        let data = r.bytes(count).unwrap();
        let mut dr = Reader::new(data);
        let mut names = Vec::new();
        while dr.p < dr.buf.len() {
            let _qtype = dr.u8().unwrap();
            let _ver = dr.u32().unwrap();
            let _qpath = dr.u64().unwrap();
            let _off = dr.u64().unwrap();
            let _dtype = dr.u8().unwrap();
            let name = dr.str().unwrap().to_string();
            names.push(name);
        }
        names
    }

    #[test]
    fn p9_session_dir_cache_reuses_unchanged_and_invalidates_on_mutations_and_epoch() {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.write_file("/work/alpha.txt", b"a", WriteFileOptions::default())
            .unwrap();
        mem.write_file("/work/beta.txt", b"b", WriteFileOptions::default())
            .unwrap();

        let readdir_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counting = CountingReaddirVfs {
            inner: mem,
            readdir_calls: Arc::clone(&readdir_calls),
        };
        let vfs: SharedVfs = new_shared_vfs(Box::new(counting));
        let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
        let mut reply = Writer::new(4096);

        let do_readdir = |sess: &mut P9ConnSession, fid: u32, reply: &mut Writer| -> Vec<String> {
            let mut rd = Writer::new(32);
            rd.u32(fid);
            rd.u64(0);
            rd.u32(4096);
            sess.handle(&exports, TREADDIR, &rd.buf[HDR_LEN..], reply)
                .unwrap();
            parse_readdir_names(&reply.buf[HDR_LEN..])
        };

        // 1. First TREADDIR on root (fid=1) populates session_dir_cache (1 VFS readdir call).
        let mut names1 = do_readdir(&mut sess, 1, &mut reply);
        names1.sort();
        assert_eq!(names1, vec![".", "..", "alpha.txt", "beta.txt"]);
        assert_eq!(readdir_calls.load(Ordering::Relaxed), 1);

        // 2. Repeated TREADDIR on a brand-new walked fid (fid=2, dir_entries=None) hits
        //    session_dir_cache with ZERO duplicate VFS readdir calls and identical entries!
        let mut walk_clone = Writer::new(32);
        walk_clone.u32(1);
        walk_clone.u32(2);
        walk_clone.u16(0);
        sess.handle(&exports, TWALK, &walk_clone.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut names2 = do_readdir(&mut sess, 2, &mut reply);
        names2.sort();
        assert_eq!(names2, names1);
        assert_eq!(readdir_calls.load(Ordering::Relaxed), 1);
        assert!(Arc::ptr_eq(
            sess.fids.get(&1).unwrap().dir_entries.as_ref().unwrap(),
            sess.fids.get(&2).unwrap().dir_entries.as_ref().unwrap(),
        ));

        // Clunk fid=2 and repeat on a fresh fid=3 -> still hits session_dir_cache!
        let mut clunk2 = Writer::new(16);
        clunk2.u32(2);
        sess.handle(&exports, TCLUNK, &clunk2.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut walk3 = Writer::new(32);
        walk3.u32(1);
        walk3.u32(3);
        walk3.u16(0);
        sess.handle(&exports, TWALK, &walk3.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut names3 = do_readdir(&mut sess, 3, &mut reply);
        names3.sort();
        assert_eq!(names3, names1);
        assert_eq!(readdir_calls.load(Ordering::Relaxed), 1);

        // 3. TLCREATE immediately invalidates session_dir_cache -> gamma.txt is immediately visible.
        let mut create_req = Writer::new(32);
        create_req.u32(3);
        create_req.str("gamma.txt");
        create_req.u32(2); // O_RDWR
        create_req.u32(0o644);
        sess.handle(&exports, TLCREATE, &create_req.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert!(!sess.session_dir_cache.contains_key("/work"));
        let mut names_after_create = do_readdir(&mut sess, 1, &mut reply);
        names_after_create.sort();
        assert_eq!(
            names_after_create,
            vec![".", "..", "alpha.txt", "beta.txt", "gamma.txt"]
        );
        assert_eq!(readdir_calls.load(Ordering::Relaxed), 2);

        // 4. TMKDIR immediately invalidates session_dir_cache -> sub is immediately visible.
        let mut mkdir_req = Writer::new(32);
        mkdir_req.u32(1);
        mkdir_req.str("sub");
        mkdir_req.u32(0o755);
        sess.handle(&exports, TMKDIR, &mkdir_req.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert!(!sess.session_dir_cache.contains_key("/work"));
        let mut names_after_mkdir = do_readdir(&mut sess, 1, &mut reply);
        names_after_mkdir.sort();
        assert_eq!(
            names_after_mkdir,
            vec![".", "..", "alpha.txt", "beta.txt", "gamma.txt", "sub"]
        );
        assert_eq!(readdir_calls.load(Ordering::Relaxed), 3);

        // 5. TRENAMEAT immediately invalidates session_dir_cache -> beta.txt -> delta.txt visible.
        let mut ren_req = Writer::new(64);
        ren_req.u32(1);
        ren_req.str("beta.txt");
        ren_req.u32(1);
        ren_req.str("delta.txt");
        sess.handle(&exports, TRENAMEAT, &ren_req.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert!(!sess.session_dir_cache.contains_key("/work"));
        let mut names_after_ren = do_readdir(&mut sess, 1, &mut reply);
        names_after_ren.sort();
        assert_eq!(
            names_after_ren,
            vec![".", "..", "alpha.txt", "delta.txt", "gamma.txt", "sub"]
        );
        assert_eq!(readdir_calls.load(Ordering::Relaxed), 4);

        // 6. TUNLINKAT immediately invalidates session_dir_cache -> alpha.txt removed.
        let mut unlink_req = Writer::new(32);
        unlink_req.u32(1);
        unlink_req.str("alpha.txt");
        unlink_req.u32(0);
        sess.handle(&exports, TUNLINKAT, &unlink_req.buf[HDR_LEN..], &mut reply)
            .unwrap();
        assert!(!sess.session_dir_cache.contains_key("/work"));
        let mut names_after_unlink = do_readdir(&mut sess, 1, &mut reply);
        names_after_unlink.sort();
        assert_eq!(
            names_after_unlink,
            vec![".", "..", "delta.txt", "gamma.txt", "sub"]
        );
        assert_eq!(readdir_calls.load(Ordering::Relaxed), 5);

        // 7. vfs_epoch bump clears session_dir_cache and forces fresh VFS readdir on next call.
        assert!(sess.session_dir_cache.contains_key("/work"));
        sess.vfs_epoch.fetch_add(1, Ordering::AcqRel);
        let mut names_after_epoch = do_readdir(&mut sess, 1, &mut reply);
        names_after_epoch.sort();
        assert_eq!(names_after_epoch, names_after_unlink);
        assert_eq!(readdir_calls.load(Ordering::Relaxed), 6);

        // 8. Bounded eviction: listing > MAX_SESSION_DIR_CACHE directories keeps cache <= 64.
        for i in 0..(MAX_SESSION_DIR_CACHE + 4) {
            let mut mk = Writer::new(32);
            mk.u32(1);
            mk.str(&format!("cdir{i}"));
            mk.u32(0o755);
            sess.handle(&exports, TMKDIR, &mk.buf[HDR_LEN..], &mut reply)
                .unwrap();

            let fid = 100 + i as u32;
            let mut wk = Writer::new(32);
            wk.u32(1);
            wk.u32(fid);
            wk.u16(1);
            wk.str(&format!("cdir{i}"));
            sess.handle(&exports, TWALK, &wk.buf[HDR_LEN..], &mut reply)
                .unwrap();
            let _ = do_readdir(&mut sess, fid, &mut reply);
        }
        assert_eq!(sess.session_dir_cache.len(), MAX_SESSION_DIR_CACHE);
    }

    #[test]
    fn p9_getattr_and_statfs_report_64k_optimal_block_size() {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.write_file("/work/data.bin", b"hello world", WriteFileOptions::default())
            .unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let (mut sess, exports) = make_test_session(vfs, "/work");
        let mut reply = Writer::new(4096);

        // Walk fid 2 to /work/data.bin.
        let mut walk = Writer::new(32);
        walk.u32(1);
        walk.u32(2);
        walk.u16(1);
        walk.str("data.bin");
        sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // TGETATTR must report st_blksize == 65_536.
        let mut getattr = Writer::new(32);
        getattr.u32(2);
        getattr.u64(P9_STATS_BASIC);
        sess.handle(&exports, TGETATTR, &getattr.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut rd = Reader::new(&reply.buf[HDR_LEN..]);
        let valid = rd.u64().unwrap();
        assert_eq!(valid, P9_STATS_BASIC);
        let _qid_type = rd.u8().unwrap();
        let _qid_ver = rd.u32().unwrap();
        let _qid_path = rd.u64().unwrap();
        let _mode = rd.u32().unwrap();
        let _uid = rd.u32().unwrap();
        let _gid = rd.u32().unwrap();
        let _nlink = rd.u64().unwrap();
        let _rdev = rd.u64().unwrap();
        let size = rd.u64().unwrap();
        let blksize = rd.u64().unwrap();
        let blocks = rd.u64().unwrap();
        assert_eq!(size, 11);
        assert_eq!(blksize, 65_536);
        assert_eq!(blocks, 1);

        // TSTATFS must report bsize == 65_536 with total/free/avail bytes at 16 GiB / 12 GiB.
        let mut statfs = Writer::new(16);
        statfs.u32(1);
        sess.handle(&exports, TSTATFS, &statfs.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut srd = Reader::new(&reply.buf[HDR_LEN..]);
        let fs_type = srd.u32().unwrap();
        let bsize = srd.u32().unwrap();
        let total_blocks = srd.u64().unwrap();
        let bfree = srd.u64().unwrap();
        let bavail = srd.u64().unwrap();
        assert_eq!(fs_type, V9FS_MAGIC);
        assert_eq!(bsize, 65_536);
        assert_eq!(total_blocks, 262_144);
        assert_eq!(bfree, 196_608);
        assert_eq!(bavail, 196_608);
        assert_eq!(u64::from(bsize) * total_blocks, 16 * 1024 * 1024 * 1024);
        assert_eq!(u64::from(bsize) * bfree, 12 * 1024 * 1024 * 1024);
        assert_eq!(u64::from(bsize) * bavail, 12 * 1024 * 1024 * 1024);
    }

    #[test]
    fn p9_tread_and_tgetattr_use_shared_read_lock_concurrently_with_host_reader() {
        let payload = b"concurrent-9p-shared-read-payload";
        let mut mem = MemoryVfs::new();
        mem.mkdir(
            "/work/sub",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        mem.write_file("/work/sub/shared.txt", payload, WriteFileOptions::default())
            .unwrap();
        mem.symlink("shared.txt", "/work/sub/link.txt").unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
        let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
        let mut reply = Writer::new(4096);

        // Pre-open fid 2 (`sub/shared.txt`) via TLOPEN so open-inode `TREAD`/`TGETATTR`
        // and `fid_qid_path` are also covered while the host thread holds `vfs.read()`.
        let mut walk_open = Writer::new(32);
        walk_open.u32(1);
        walk_open.u32(2);
        walk_open.u16(2);
        walk_open.str("sub");
        walk_open.str("shared.txt");
        sess.handle(&exports, TWALK, &walk_open.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let mut lopen = Writer::new(16);
        lopen.u32(2);
        lopen.u32(0); // O_RDONLY
        sess.handle(&exports, TLOPEN, &lopen.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // Hold an active shared `vfs.read()` guard on another thread while issuing EVERY
        // read-only 9P RPC (`TATTACH`, `TWALK`, path-based & open-inode `TGETATTR`,
        // `TREADDIR` cold+warm, `TREADLINK`, path-based & open-inode `TREAD`, and `TGETLOCK`).
        // If ANY path fell back to an exclusive `.lock()`, it would block until release.
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder_vfs = Arc::clone(&vfs);
        let holder = std::thread::spawn(move || {
            let _read_guard = holder_vfs.read().unwrap();
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        held_rx.recv().unwrap();

        // 1. TATTACH on a second session while `vfs.read()` is held.
        let active2 = Arc::new(RwLock::new(Arc::clone(&vfs)));
        let exports2 = Mutex::new(HashMap::new());
        exports2.lock().unwrap().insert(
            "work".to_string(),
            Arc::new(VfsExportSpec {
                name: "work".to_string(),
                vfs_prefix: "/work".to_string(),
                export_hash: fnv1a_20("/work"),
                attach_claimed: AtomicBool::new(false),
                revoked: AtomicBool::new(false),
            }),
        );
        let mut sess2 = P9ConnSession::new(
            2,
            active2,
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(HashMap::new())),
        );
        let mut tattach = Writer::new(32);
        tattach.u32(1);
        tattach.u32(u32::MAX);
        tattach.str("root");
        tattach.str("work");
        sess2
            .handle(&exports2, TATTACH, &tattach.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // 2. TWALK (multi-component to file, directory, and symlink) while `vfs.read()` is held.
        let mut walk_file = Writer::new(32);
        walk_file.u32(1);
        walk_file.u32(3);
        walk_file.u16(2);
        walk_file.str("sub");
        walk_file.str("shared.txt");
        sess.handle(&exports, TWALK, &walk_file.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let mut walk_dir = Writer::new(32);
        walk_dir.u32(1);
        walk_dir.u32(4);
        walk_dir.u16(1);
        walk_dir.str("sub");
        sess.handle(&exports, TWALK, &walk_dir.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let mut walk_link = Writer::new(32);
        walk_link.u32(4);
        walk_link.u32(5);
        walk_link.u16(1);
        walk_link.str("link.txt");
        sess.handle(&exports, TWALK, &walk_link.buf[HDR_LEN..], &mut reply)
            .unwrap();

        // 3. TGETATTR: open-inode (fid 2) AND path-based (fid 3).
        for fid in [2u32, 3u32] {
            let mut getattr = Writer::new(32);
            getattr.u32(fid);
            getattr.u64(P9_STATS_BASIC);
            sess.handle(&exports, TGETATTR, &getattr.buf[HDR_LEN..], &mut reply)
                .unwrap();
            let mut grd = Reader::new(&reply.buf[HDR_LEN..]);
            let _valid = grd.u64().unwrap();
            let _qid_type = grd.u8().unwrap();
            let _qid_ver = grd.u32().unwrap();
            let _qid_path = grd.u64().unwrap();
            let _mode = grd.u32().unwrap();
            let _uid = grd.u32().unwrap();
            let _gid = grd.u32().unwrap();
            let _nlink = grd.u64().unwrap();
            let _rdev = grd.u64().unwrap();
            let size = grd.u64().unwrap();
            assert_eq!(size, payload.len() as u64);
        }

        // 4. TREADDIR (cold rebuild + warm `session_dir_cache` hit) on fid 4 (`sub`).
        for _ in 0..2 {
            let mut readdir = Writer::new(32);
            readdir.u32(4);
            readdir.u64(0);
            readdir.u32(4096);
            sess.handle(&exports, TREADDIR, &readdir.buf[HDR_LEN..], &mut reply)
                .unwrap();
            let mut drd = Reader::new(&reply.buf[HDR_LEN..]);
            let byte_len = drd.u32().unwrap() as usize;
            let mut names = Vec::new();
            let end = HDR_LEN + 4 + byte_len;
            let mut cur = Reader::new(&reply.buf[HDR_LEN + 4..end]);
            while cur.p < cur.buf.len() {
                let _qt = cur.u8().unwrap();
                let _ver = cur.u32().unwrap();
                let _qp = cur.u64().unwrap();
                let _off = cur.u64().unwrap();
                let _dt = cur.u8().unwrap();
                names.push(cur.str().unwrap().to_string());
            }
            assert!(names.iter().any(|n| n == "shared.txt"));
            assert!(names.iter().any(|n| n == "link.txt"));
        }

        // 5. TREADLINK on fid 5 (`sub/link.txt`).
        let mut readlink = Writer::new(16);
        readlink.u32(5);
        sess.handle(&exports, TREADLINK, &readlink.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut lrd = Reader::new(&reply.buf[HDR_LEN..]);
        assert_eq!(lrd.str().unwrap(), "shared.txt");

        // 6. TREAD: open-inode (fid 2, both `handle_read` and `handle`) AND path-based (fid 3).
        let mut tread_open = Writer::new(32);
        tread_open.u32(2);
        tread_open.u64(0);
        tread_open.u32(4096);
        let frame = sess.handle_read(&tread_open.buf[HDR_LEN..], 7).unwrap();
        assert_eq!(frame[4], TREAD + 1);
        let mut rrd = Reader::new(&frame[HDR_LEN..]);
        let count = rrd.u32().unwrap() as usize;
        assert_eq!(&frame[HDR_LEN + 4..HDR_LEN + 4 + count], payload);

        sess.handle(&exports, TREAD, &tread_open.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut rrd2 = Reader::new(&reply.buf[HDR_LEN..]);
        let count2 = rrd2.u32().unwrap() as usize;
        assert_eq!(&reply.buf[HDR_LEN + 4..HDR_LEN + 4 + count2], payload);

        // Enable `can_read` on unopened fid 3 (`open_ino == None`) to exercise path-based `TREAD`.
        sess.fids.get_mut(&3).unwrap().can_read = true;
        let mut tread_path = Writer::new(32);
        tread_path.u32(3);
        tread_path.u64(0);
        tread_path.u32(4096);
        let frame_path = sess.handle_read(&tread_path.buf[HDR_LEN..], 8).unwrap();
        assert_eq!(frame_path[4], TREAD + 1);
        let mut rrd3 = Reader::new(&frame_path[HDR_LEN..]);
        let count3 = rrd3.u32().unwrap() as usize;
        assert_eq!(&frame_path[HDR_LEN + 4..HDR_LEN + 4 + count3], payload);

        // 7. TGETLOCK exercises `fid_qid_path` on both open-inode (fid 2) and path-based (fid 3).
        for fid in [2u32, 3u32] {
            let mut gl = Writer::new(32);
            gl.u32(fid);
            gl.u8(P9_LOCK_TYPE_RDLCK);
            gl.u64(0);
            gl.u64(0);
            gl.u32(100);
            gl.str("cli");
            sess.handle(&exports, TGETLOCK, &gl.buf[HDR_LEN..], &mut reply)
                .unwrap();
        }

        release_tx.send(()).unwrap();
        holder.join().unwrap();
    }
}
