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
const MAX_READDIR_PREFETCH_ENTRIES: usize = 512;
const READDIR_ATTR_CACHE_TTL: Duration = Duration::from_millis(50);
const MAX_READ_SMALL_NWNAME: usize = 64;
const MAX_WRITE_SMALL_NWNAME: usize = 64;
const MAX_CLUNK_BATCH_NFIDS: usize = 256;
/// Fixed body size of `RREAD_SMALL` before `data[count]`:
/// `total_size[8] + mode[4] + mtime_sec[8] + mtime_nsec[8] + qid[13] + count[4] = 45` bytes.
const RREAD_SMALL_FIXED_BODY: usize = 8 + 4 + 8 + 8 + 13 + 4;
/// Overhead reserve for `TREAD_SMALL` `max_bytes` clamping (`HDR_LEN + RREAD_SMALL_FIXED_BODY = 52 <= 64`).
const RREAD_SMALL_MSIZE_RESERVE: usize = 64;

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
/// Nanocell 9P2000.L vendor extension: server-side zero-copy `copy_file_range(2)` offload.
/// Request:  `src_fid[4] src_off[8] dst_fid[4] dst_off[8] len[8] flags[4]`
/// Response: `copied[8] dst_qid[13]` (message type `TCOPY_FILE_RANGE + 1 = 81`).
const TCOPY_FILE_RANGE: u8 = 80;
/// Nanocell 9P2000.L vendor extension: 1-RTT stateless compound small-file read.
/// Request:  `dfid[4] nwname[2] nwname*(wname[s]) max_bytes[4]`
/// Response: `total_size[8] mode[4] mtime_sec[8] mtime_nsec[8] qid[13] count[4] data[count]`
/// (message type `TREAD_SMALL + 1 = 83`).
const TREAD_SMALL: u8 = 82;
/// Nanocell 9P2000.L vendor extension: 1-RTT stateless compound small-file write.
/// Request:  `dfid[4] nwname[2] nwname*(wname[s]) flags[4] mode[4] count[4] data[count]`
/// Response: `written[4] total_size[8] mode[4] mtime_sec[8] mtime_nsec[8] qid[13]`
/// (message type `TWRITE_SMALL + 1 = 85`).
const TWRITE_SMALL: u8 = 84;
/// Nanocell 9P2000.L vendor extension: `readdir` with inline child metadata (`dcache` + `icache`).
/// Request:  `fid[4] offset[8] count[4]`
/// Response: `count[4] data[count]`, each entry:
/// `qid[13] offset[8] type[1] mode[4] size[8] mtime_sec[8] mtime_nsec[8] nlink[4] name[s]`
/// (message type `TREADDIRPLUS + 1 = 87`).
const TREADDIRPLUS: u8 = 86;
/// Nanocell 9P2000.L vendor extension: drop up to 256 fids in 1 single RPC.
/// Request:  `nfids[2] nfids*(fid[4])`
/// Response: `clunked[2]` (message type `TCLUNK_BATCH + 1 = 89`).
const TCLUNK_BATCH: u8 = 88;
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
const O_CREAT: u32 = 0x40;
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
    pub copy_range_count: u64,
    pub copy_range_bytes: u64,
    pub read_small_count: u64,
    pub read_small_ns: u64,
    pub read_small_bytes: u64,
    pub write_small_count: u64,
    pub write_small_ns: u64,
    pub write_small_bytes: u64,
    pub readdirplus_count: u64,
    pub readdirplus_ns: u64,
    pub clunk_batch_count: u64,
    pub clunk_batch_ns: u64,
    pub clunk_batch_fids: u64,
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
    copy_range_count: AtomicU64,
    copy_range_bytes: AtomicU64,
    read_small_count: AtomicU64,
    read_small_ns: AtomicU64,
    read_small_bytes: AtomicU64,
    write_small_count: AtomicU64,
    write_small_ns: AtomicU64,
    write_small_bytes: AtomicU64,
    readdirplus_count: AtomicU64,
    readdirplus_ns: AtomicU64,
    clunk_batch_count: AtomicU64,
    clunk_batch_ns: AtomicU64,
    clunk_batch_fids: AtomicU64,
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
        self.copy_range_count.store(0, Ordering::Relaxed);
        self.copy_range_bytes.store(0, Ordering::Relaxed);
        self.read_small_count.store(0, Ordering::Relaxed);
        self.read_small_ns.store(0, Ordering::Relaxed);
        self.read_small_bytes.store(0, Ordering::Relaxed);
        self.write_small_count.store(0, Ordering::Relaxed);
        self.write_small_ns.store(0, Ordering::Relaxed);
        self.write_small_bytes.store(0, Ordering::Relaxed);
        self.readdirplus_count.store(0, Ordering::Relaxed);
        self.readdirplus_ns.store(0, Ordering::Relaxed);
        self.clunk_batch_count.store(0, Ordering::Relaxed);
        self.clunk_batch_ns.store(0, Ordering::Relaxed);
        self.clunk_batch_fids.store(0, Ordering::Relaxed);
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
            TCOPY_FILE_RANGE => {
                self.copy_range_count.fetch_add(1, Ordering::Relaxed);
                self.copy_range_bytes.fetch_add(io_bytes, Ordering::Relaxed);
                self.other_count.fetch_add(1, Ordering::Relaxed);
                self.other_ns.fetch_add(handle_ns, Ordering::Relaxed);
            }
            TREAD_SMALL => {
                self.read_small_count.fetch_add(1, Ordering::Relaxed);
                self.read_small_ns.fetch_add(handle_ns, Ordering::Relaxed);
                self.read_small_bytes.fetch_add(io_bytes, Ordering::Relaxed);
                self.other_count.fetch_add(1, Ordering::Relaxed);
                self.other_ns.fetch_add(handle_ns, Ordering::Relaxed);
            }
            TWRITE_SMALL => {
                self.write_small_count.fetch_add(1, Ordering::Relaxed);
                self.write_small_ns.fetch_add(handle_ns, Ordering::Relaxed);
                self.write_small_bytes.fetch_add(io_bytes, Ordering::Relaxed);
                self.other_count.fetch_add(1, Ordering::Relaxed);
                self.other_ns.fetch_add(handle_ns, Ordering::Relaxed);
            }
            TREADDIRPLUS => {
                self.readdirplus_count.fetch_add(1, Ordering::Relaxed);
                self.readdirplus_ns.fetch_add(handle_ns, Ordering::Relaxed);
                self.other_count.fetch_add(1, Ordering::Relaxed);
                self.other_ns.fetch_add(handle_ns, Ordering::Relaxed);
            }
            TCLUNK_BATCH => {
                self.clunk_batch_count.fetch_add(1, Ordering::Relaxed);
                self.clunk_batch_ns.fetch_add(handle_ns, Ordering::Relaxed);
                self.clunk_batch_fids.fetch_add(io_bytes, Ordering::Relaxed);
                self.other_count.fetch_add(1, Ordering::Relaxed);
                self.other_ns.fetch_add(handle_ns, Ordering::Relaxed);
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
        let copy_range_count = self.copy_range_count.load(Ordering::Relaxed);
        let read_small_count = self.read_small_count.load(Ordering::Relaxed);
        let write_small_count = self.write_small_count.load(Ordering::Relaxed);
        let readdirplus_count = self.readdirplus_count.load(Ordering::Relaxed);
        let clunk_batch_count = self.clunk_batch_count.load(Ordering::Relaxed);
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
            copy_range_count,
            copy_range_bytes: self.copy_range_bytes.load(Ordering::Relaxed),
            read_small_count,
            read_small_ns: self.read_small_ns.load(Ordering::Relaxed),
            read_small_bytes: self.read_small_bytes.load(Ordering::Relaxed),
            write_small_count,
            write_small_ns: self.write_small_ns.load(Ordering::Relaxed),
            write_small_bytes: self.write_small_bytes.load(Ordering::Relaxed),
            readdirplus_count,
            readdirplus_ns: self.readdirplus_ns.load(Ordering::Relaxed),
            clunk_batch_count,
            clunk_batch_ns: self.clunk_batch_ns.load(Ordering::Relaxed),
            clunk_batch_fids: self.clunk_batch_fids.load(Ordering::Relaxed),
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

    /// Server-side O(1) CAS / CoW whole-file reflink copy on the active VFS, advancing
    /// `vfs_epoch` so live 9P sessions invalidate stale directory caches cleanly.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn copy_file_reflink(&self, src: &str, dst: &str) -> VfsResult<u64> {
        let vfs = Arc::clone(&*read_or_recover(&self.active_vfs));
        let mut guard = vfs
            .lock()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "VFS lock poisoned"))?;
        let copied = guard.copy_file_reflink(src, dst)?;
        drop(guard);
        self.vfs_epoch.fetch_add(1, Ordering::AcqRel);
        Ok(copied)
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
            // Zero-copy TREAD fast path: read VFS payload directly into `out_reply`
            // (eliminating the `self.read_buf -> out_reply` 512 KiB memcpy).
            let read_res = self
                .session
                .handle_read_into(&frame[HDR_LEN..], tag, out_reply);
            let handle_ns = t_handle.map_or(0, |t| t.elapsed().as_nanos() as u64);
            let io_bytes = read_res.as_ref().copied().unwrap_or(0) as u64;
            let t_write = prof.then(Instant::now);
            if let Err(errno) = read_res {
                self.writer.reset();
                self.writer.u32(errno);
                let reply = self.writer.finish_in_place(RLERROR, tag);
                out_reply.extend_from_slice(reply);
            }
            if prof {
                let write_ns = t_write.map_or(0, |t| t.elapsed().as_nanos() as u64);
                self.server
                    .profile
                    .record(TREAD, handle_ns, write_ns, io_bytes);
            }
        } else if mtype == TREAD_SMALL {
            // Zero-copy TREAD_SMALL fast path: single shared VFS read guard across path
            // validation + lstat + read directly into `out_reply` (0 fid mutations, 0 extra copy).
            let read_res = self
                .session
                .handle_read_small_into(&frame[HDR_LEN..], tag, out_reply);
            let handle_ns = t_handle.map_or(0, |t| t.elapsed().as_nanos() as u64);
            let io_bytes = read_res.as_ref().copied().unwrap_or(0) as u64;
            let t_write = prof.then(Instant::now);
            if let Err(errno) = read_res {
                self.writer.reset();
                self.writer.u32(errno);
                let reply = self.writer.finish_in_place(RLERROR, tag);
                out_reply.extend_from_slice(reply);
            }
            if prof {
                let write_ns = t_write.map_or(0, |t| t.elapsed().as_nanos() as u64);
                self.server
                    .profile
                    .record(TREAD_SMALL, handle_ns, write_ns, io_bytes);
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
            let io_bytes = if matches!(mtype, TWRITE | TWRITE_SMALL)
                && res.is_ok()
                && self.writer.buf.len() >= HDR_LEN + 4
            {
                u32::from_le_bytes([
                    self.writer.buf[HDR_LEN],
                    self.writer.buf[HDR_LEN + 1],
                    self.writer.buf[HDR_LEN + 2],
                    self.writer.buf[HDR_LEN + 3],
                ]) as u64
            } else if mtype == TCLUNK_BATCH
                && res.is_ok()
                && self.writer.buf.len() >= HDR_LEN + 2
            {
                u16::from_le_bytes([self.writer.buf[HDR_LEN], self.writer.buf[HDR_LEN + 1]]) as u64
            } else if mtype == TCOPY_FILE_RANGE
                && res.is_ok()
                && self.writer.buf.len() >= HDR_LEN + 8
            {
                u64::from_le_bytes([
                    self.writer.buf[HDR_LEN],
                    self.writer.buf[HDR_LEN + 1],
                    self.writer.buf[HDR_LEN + 2],
                    self.writer.buf[HDR_LEN + 3],
                    self.writer.buf[HDR_LEN + 4],
                    self.writer.buf[HDR_LEN + 5],
                    self.writer.buf[HDR_LEN + 6],
                    self.writer.buf[HDR_LEN + 7],
                ])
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

/// Pre-serialized 9P2000.L `RREADDIR` / `RREADDIRPLUS` wire snapshot plus optional `ReaddirPlus`
/// batch-stat child metadata prefetched under the same shared VFS read guard.
struct DirCacheSnapshot {
    /// Contiguous 9P2000.L `RREADDIR` entry records (`qid[13] + offset[8] + type[1] + name[s]`).
    wire: Vec<u8>,
    /// Byte offset of entry `i` in `wire` (`offsets.len() == n_entries + 1`, last == `wire.len()`).
    offsets: Vec<u32>,
    /// Contiguous 9P2000.L `RREADDIRPLUS` entry records:
    /// `qid[13] + offset[8] + type[1] + mode[4] + size[8] + mtime_sec[8] + mtime_nsec[8] + nlink[4] + name[s]`.
    plus_wire: Vec<u8>,
    /// Byte offset of entry `i` in `plus_wire` (`plus_offsets.len() == n_plus_entries + 1`).
    plus_offsets: Vec<u32>,
    /// True when `wire`/`offsets` are populated (`TREADDIR`).
    has_plain: bool,
    /// True when `plus_wire`/`plus_offsets` are populated (`TREADDIRPLUS`).
    has_plus: bool,
    /// Prefetched child `VfsStat` entries (`child_name -> VfsStat`) populated during `TREADDIR`
    /// or `TREADDIRPLUS` under a single shared `RwLock::read()` guard with zero per-child path
    /// string allocations.
    child_attrs: HashMap<Box<str>, VfsStat>,
    /// Epoch / mutation generation / timestamp gating `child_attrs` and `plus_wire` freshness.
    attr_vfs_epoch: u64,
    attr_mutation_gen: u64,
    attr_cached_at: Instant,
}

#[derive(Clone)]
struct CachedFidStat {
    stat: VfsStat,
    vfs_epoch: u64,
    mutation_gen: u64,
    cached_at: Instant,
}

struct SessionDirCacheEntry {
    vfs_epoch: u64,
    rev: i64,
    mtime_ms: i64,
    ctime_ms: i64,
    size: u64,
    lru: u64,
    entries: Arc<DirCacheSnapshot>,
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
    dir_entries: Option<Arc<DirCacheSnapshot>>,
    dir_cache_lru: u64,
    /// Single-shot prefetched stat populated by `TWALK` (from `ReaddirPlus` or `TWALK`'s own
    /// `lstat`) so the immediately-following `TGETATTR` skips a redundant VFS `lstat`.
    prefetched_stat: Option<CachedFidStat>,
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
    local_mutation_gen: u64,
    session_dir_cache: HashMap<String, SessionDirCacheEntry>,
    read_buf: Vec<u8>,
    path_scratch: String,
    parent_path_scratch: String,
    readdir_wire_scratch: Vec<u8>,
    readdir_off_scratch: Vec<u32>,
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

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        if let Some(ref g) = self.read_guard {
            match g.read_at_into_shared(path, offset, dst) {
                Ok(Some(n)) => return Ok(n),
                Ok(None) => {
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
            .read_at_into(path, offset, dst)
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
            local_mutation_gen: 0,
            session_dir_cache: HashMap::new(),
            read_buf: Vec::new(),
            path_scratch: String::with_capacity(256),
            parent_path_scratch: String::with_capacity(256),
            readdir_wire_scratch: Vec::with_capacity(4096),
            readdir_off_scratch: Vec::with_capacity(128),
        }
    }

    #[inline]
    fn bump_local_mutation(&mut self) {
        self.local_mutation_gen = self.local_mutation_gen.wrapping_add(1);
    }

    #[inline]
    fn lookup_warm_child_attr_in(
        session_dir_cache: &HashMap<String, SessionDirCacheEntry>,
        dir_mapped: &str,
        dir_fid_snapshot: Option<&Arc<DirCacheSnapshot>>,
        child_name: &str,
        seen_vfs_epoch: u64,
        local_mutation_gen: u64,
    ) -> Option<VfsStat> {
        let snap = session_dir_cache
            .get(dir_mapped)
            .map(|e| &e.entries)
            .or(dir_fid_snapshot)?;
        if snap.child_attrs.is_empty()
            || snap.attr_vfs_epoch != seen_vfs_epoch
            || snap.attr_mutation_gen != local_mutation_gen
            || snap.attr_cached_at.elapsed() >= READDIR_ATTR_CACHE_TTL
        {
            return None;
        }
        snap.child_attrs.get(child_name).cloned()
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
                state.prefetched_stat = None;
            }
            self.cached_dir_count = 0;
            self.session_dir_cache.clear();
            self.bump_local_mutation();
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
        state.prefetched_stat = None;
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

    fn read_into_dst(&mut self, body: &[u8], dst_buf: &mut Vec<u8>, base: usize) -> std::result::Result<usize, u32> {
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
        let needed = base + HDR_LEN + 4 + count;
        if dst_buf.len() < needed {
            dst_buf.resize(needed, 0);
        }
        let dst = &mut dst_buf[base + HDR_LEN + 4..needed];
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

    fn read_into_session_buf(&mut self, body: &[u8]) -> std::result::Result<usize, u32> {
        let mut buf = std::mem::take(&mut self.read_buf);
        let res = self.read_into_dst(body, &mut buf, 0);
        self.read_buf = buf;
        res
    }

    /// Zero-copy `TREAD` fast path: writes the 9P `RREAD` header + payload directly into
    /// `out` starting at `out.len()`, avoiding intermediate copies through `self.read_buf`.
    fn handle_read_into(
        &mut self,
        body: &[u8],
        tag: u16,
        out: &mut Vec<u8>,
    ) -> std::result::Result<usize, u32> {
        self.sync_vfs_epoch();
        let base = out.len();
        let n = match self.read_into_dst(body, out, base) {
            Ok(n) => n,
            Err(e) => {
                out.truncate(base);
                return Err(e);
            }
        };
        let total = HDR_LEN + 4 + n;
        out.truncate(base + total);
        out[base..base + 4].copy_from_slice(&(total as u32).to_le_bytes());
        out[base + 4] = TREAD + 1;
        out[base + 5..base + 7].copy_from_slice(&tag.to_le_bytes());
        out[base + HDR_LEN..base + HDR_LEN + 4].copy_from_slice(&(n as u32).to_le_bytes());
        Ok(n)
    }

    /// 1-RTT stateless compound small-file read (`P9_TREAD_SMALL = 82` -> `P9_RREAD_SMALL = 83`).
    ///
    /// Resolves `nwname` path components relative to `dfid`, validates every intermediate
    /// component against symlink escapes / non-dirs / `PolicyVfs`, stats the regular file, and
    /// reads up to `min(max_bytes, msize - 64)` bytes directly into `dst_buf[base + HDR_LEN..]`
    /// under a single shared VFS read guard with **0 fid table mutations** and **0 heap allocations**.
    fn read_small_into_dst(
        &mut self,
        exp: &VfsExportSpec,
        body: &[u8],
        dst_buf: &mut Vec<u8>,
        base: usize,
    ) -> std::result::Result<usize, u32> {
        let mut r = Reader::new(body);
        let dfid = r.u32()?;
        let nwname = r.u16()? as usize;
        if nwname > MAX_READ_SMALL_NWNAME {
            return Err(EINVAL);
        }
        let mut names = [""; MAX_READ_SMALL_NWNAME];
        for slot in &mut names[..nwname] {
            let name = r.str()?;
            validate_component(name)?;
            *slot = name;
        }
        let req_max_bytes = r.u32()? as usize;
        let max_bytes =
            req_max_bytes.min((self.msize as usize).saturating_sub(RREAD_SMALL_MSIZE_RESERVE));

        let (base_is_dir, base_rel_len, open_ino, open_vfs, can_read) = {
            let f = self.fids.get(&dfid).ok_or(EBADF)?;
            if f.invalidated {
                return Err(ESTALE);
            }
            if f.unlinked {
                return Err(ENOENT);
            }
            if nwname > 0 && !f.is_dir {
                return Err(ENOTDIR);
            }
            Self::map_path_into(exp, &f.rel_path, &mut self.path_scratch);
            (
                f.is_dir,
                f.rel_path.len(),
                f.open_ino,
                f.open_vfs.clone(),
                f.can_read,
            )
        };

        let data_start = base + HDR_LEN + RREAD_SMALL_FIXED_BODY;
        let (st, n) = if nwname == 0
            && let (Some(ino), Some(ovfs)) = (open_ino, open_vfs.as_ref())
        {
            if !can_read {
                return Err(EBADF);
            }
            if !Arc::ptr_eq(ovfs, &self.cached_vfs) {
                check_vfs_policy(&self.cached_vfs, ovfs, &self.path_scratch, false, true)?;
            }
            let st = vfs_stat_inode_shared_or_lock(ovfs, ino).map_err(vfs_err_to_errno)?;
            match st.file_type {
                FileType::Dir => return Err(EISDIR),
                FileType::Symlink => return Err(ELOOP),
                FileType::File => {}
            }
            let to_read = st.size.min(max_bytes as u64) as usize;
            let needed = data_start + to_read;
            if dst_buf.len() < needed {
                dst_buf.resize(needed, 0);
            }
            let dst = &mut dst_buf[data_start..needed];
            let shared_res = {
                let g = ovfs.read().map_err(|_| EIO)?;
                g.read_inode_at_into_shared(ino, 0, dst)
            };
            let n = match shared_res {
                Ok(Some(n)) => n,
                Ok(None) => {
                    let mut g = ovfs.lock().map_err(|_| EIO)?;
                    g.read_inode_at_into(ino, 0, dst)
                        .map_err(vfs_err_to_errno)?
                }
                Err(e) => return Err(vfs_err_to_errno(e)),
            };
            (st, n)
        } else {
            let mut g = SharedWalkGuard::new(&self.cached_vfs)?;
            let st = if nwname == 0 {
                let st = g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?;
                match st.file_type {
                    FileType::Dir => return Err(EISDIR),
                    FileType::Symlink => return Err(ELOOP),
                    FileType::File => {
                        if base_is_dir {
                            return Err(ESTALE);
                        }
                        st
                    }
                }
            } else {
                let mut rel_len = base_rel_len;
                let mut leaf_st = None;
                for (i, &name) in names[..nwname].iter().enumerate() {
                    let new_rel_len = if rel_len == 0 {
                        name.len()
                    } else {
                        rel_len + 1 + name.len()
                    };
                    if new_rel_len > 4096 {
                        return Err(ENAMETOOLONG);
                    }
                    rel_len = new_rel_len;
                    if self.path_scratch != "/" {
                        self.path_scratch.push('/');
                    }
                    self.path_scratch.push_str(name);
                    let st = g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?;
                    if i + 1 < nwname {
                        match st.file_type {
                            FileType::Dir => {}
                            FileType::Symlink => return Err(ELOOP),
                            FileType::File => return Err(ENOTDIR),
                        }
                    } else {
                        match st.file_type {
                            FileType::File => leaf_st = Some(st),
                            FileType::Dir => return Err(EISDIR),
                            FileType::Symlink => return Err(ELOOP),
                        }
                    }
                }
                leaf_st.expect("nwname > 0 always produces leaf_st")
            };
            let to_read = st.size.min(max_bytes as u64) as usize;
            let needed = data_start + to_read;
            if dst_buf.len() < needed {
                dst_buf.resize(needed, 0);
            }
            // Always invoke `read_at_into` (even for 0-byte reads) so `PolicyVfs` enforces
            // `AccessMode::Read` (rejecting `List`-only and `Deny` rules with `EACCES`).
            let n = g
                .read_at_into(&self.path_scratch, 0, &mut dst_buf[data_start..needed])
                .map_err(vfs_err_to_errno)?;
            (st, n)
        };

        let (mtime_sec, mtime_nsec) = ms_to_sec_nsec(st.mtime_ms);
        let (qt, qver, qpath) = stat_to_qid(&st, &self.path_scratch, exp.export_hash, self.seen_vfs_epoch);
        let mode = S_IFREG | (st.mode & 0o7777);

        let hdr_start = base + HDR_LEN;
        dst_buf[hdr_start..hdr_start + 8].copy_from_slice(&st.size.to_le_bytes());
        dst_buf[hdr_start + 8..hdr_start + 12].copy_from_slice(&mode.to_le_bytes());
        dst_buf[hdr_start + 12..hdr_start + 20].copy_from_slice(&mtime_sec.to_le_bytes());
        dst_buf[hdr_start + 20..hdr_start + 28].copy_from_slice(&mtime_nsec.to_le_bytes());
        dst_buf[hdr_start + 28] = qt;
        dst_buf[hdr_start + 29..hdr_start + 33].copy_from_slice(&qver.to_le_bytes());
        dst_buf[hdr_start + 33..hdr_start + 41].copy_from_slice(&qpath.to_le_bytes());
        dst_buf[hdr_start + 41..hdr_start + 45].copy_from_slice(&(n as u32).to_le_bytes());
        dst_buf.truncate(data_start + n);
        Ok(n)
    }

    /// Zero-copy `TREAD_SMALL` fast path: writes the 9P `RREAD_SMALL` header + metadata + payload
    /// directly into `out` starting at `out.len()`.
    fn handle_read_small_into(
        &mut self,
        body: &[u8],
        tag: u16,
        out: &mut Vec<u8>,
    ) -> std::result::Result<usize, u32> {
        self.sync_vfs_epoch();
        let exp = self.export.clone().ok_or(EBADF)?;
        if exp.revoked.load(Ordering::Acquire) {
            return Err(ESTALE);
        }
        let base = out.len();
        let n = match self.read_small_into_dst(&exp, body, out, base) {
            Ok(n) => n,
            Err(e) => {
                out.truncate(base);
                return Err(e);
            }
        };
        let total = HDR_LEN + RREAD_SMALL_FIXED_BODY + n;
        out[base..base + 4].copy_from_slice(&(total as u32).to_le_bytes());
        out[base + 4] = TREAD_SMALL + 1;
        out[base + 5..base + 7].copy_from_slice(&tag.to_le_bytes());
        Ok(n)
    }

    /// 1-RTT stateless compound small-file write (`P9_TWRITE_SMALL = 84` -> `P9_RWRITE_SMALL = 85`).
    ///
    /// Request:  `dfid[4] nwname[2] nwname*(wname[s]) flags[4] mode[4] count[4] data[count]`
    /// Response: `written[4] total_size[8] mode[4] mtime_sec[8] mtime_nsec[8] qid[13]`
    ///
    /// Resolves `nwname` components relative to `dfid`, validates intermediates with `lstat`
    /// (never following symlinks -> `ELOOP`), enforces `PolicyVfs` write permission strictly
    /// (even for 0-byte writes), creates/truncates/writes/appends + stats under a single VFS
    /// lock with **0 fid table mutations** and **0 clunks**, and atomically invalidates parent
    /// directory and attribute caches.
    fn handle_write_small(
        &mut self,
        exp: &VfsExportSpec,
        body: &[u8],
        w: &mut Writer,
    ) -> std::result::Result<(), u32> {
        let mut r = Reader::new(body);
        let dfid = r.u32()?;
        let nwname = r.u16()? as usize;
        if nwname > MAX_WRITE_SMALL_NWNAME {
            return Err(EINVAL);
        }
        let mut names = [""; MAX_WRITE_SMALL_NWNAME];
        for slot in &mut names[..nwname] {
            let name = r.str()?;
            validate_component(name)?;
            *slot = name;
        }
        let flags = r.u32()?;
        let mode = r.u32()?;
        let count = r.u32()? as usize;
        let data = r.bytes(count)?;

        let creat = (flags & O_CREAT) != 0;
        let excl = (flags & O_EXCL) != 0;
        let truncate = (flags & O_TRUNC) != 0;
        let append = (flags & O_APPEND) != 0;

        let (base_is_dir, base_rel_len, open_ino, open_vfs, can_write, fid_append) = {
            let f = self.fids.get(&dfid).ok_or(EBADF)?;
            if f.invalidated {
                return Err(ESTALE);
            }
            if f.unlinked {
                return Err(ENOENT);
            }
            if nwname > 0 && !f.is_dir {
                return Err(ENOTDIR);
            }
            Self::map_path_into(exp, &f.rel_path, &mut self.path_scratch);
            if nwname == 0 {
                Self::map_path_into(exp, parent_rel(&f.rel_path), &mut self.parent_path_scratch);
            }
            (
                f.is_dir,
                f.rel_path.len(),
                f.open_ino,
                f.open_vfs.clone(),
                f.can_write,
                f.append,
            )
        };

        let mut parent_mapped_len: Option<usize> = None;

        let (written, st) = if nwname == 0
            && let (Some(ino), Some(ovfs)) = (open_ino, open_vfs.as_ref())
        {
            if !can_write {
                return Err(EBADF);
            }
            if excl {
                return Err(EEXIST);
            }
            if !Arc::ptr_eq(ovfs, &self.cached_vfs) {
                check_vfs_policy(&self.cached_vfs, ovfs, &self.path_scratch, true, false)?;
            }
            let mut g = ovfs.lock().map_err(|_| EIO)?;
            let cur_st = g.stat_inode(ino).map_err(vfs_err_to_errno)?;
            match cur_st.file_type {
                FileType::Dir => return Err(EISDIR),
                FileType::Symlink => return Err(ELOOP),
                FileType::File => {}
            }
            let written = if append || fid_append {
                g.append_inode(ino, data).map_err(vfs_err_to_errno)?
            } else {
                if truncate && cur_st.size > 0 {
                    g.truncate_inode(ino, 0).map_err(vfs_err_to_errno)?;
                }
                g.write_inode_at(ino, 0, data).map_err(vfs_err_to_errno)?
            };
            let st = g.stat_inode(ino).map_err(vfs_err_to_errno)?;
            (written, st)
        } else if nwname == 0 {
            if base_is_dir {
                return Err(EISDIR);
            }
            let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
            let cur_st = g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?;
            if excl {
                return Err(EEXIST);
            }
            match cur_st.file_type {
                FileType::Dir => return Err(EISDIR),
                FileType::Symlink => return Err(ELOOP),
                FileType::File => {}
            }
            let written = if append {
                g.append_file(&self.path_scratch, data)
                    .map_err(vfs_err_to_errno)?;
                data.len()
            } else if truncate {
                if cur_st.size > 0 {
                    g.truncate(&self.path_scratch, 0)
                        .map_err(vfs_err_to_errno)?;
                    if data.is_empty() {
                        0
                    } else {
                        g.write_at(&self.path_scratch, 0, data)
                            .map_err(vfs_err_to_errno)?
                    }
                } else {
                    // Enforce `PolicyVfs` `AccessMode::Write` even for 0-byte writes.
                    g.write_at(&self.path_scratch, 0, data)
                        .map_err(vfs_err_to_errno)?
                }
            } else {
                g.write_at(&self.path_scratch, 0, data)
                    .map_err(vfs_err_to_errno)?
            };
            let st = g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?;
            (written, st)
        } else {
            let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
            let mut rel_len = base_rel_len;
            for &name in &names[..nwname - 1] {
                let new_rel_len = if rel_len == 0 {
                    name.len()
                } else {
                    rel_len + 1 + name.len()
                };
                if new_rel_len > 4096 {
                    return Err(ENAMETOOLONG);
                }
                rel_len = new_rel_len;
                if self.path_scratch != "/" {
                    self.path_scratch.push('/');
                }
                self.path_scratch.push_str(name);
                let st = g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?;
                match st.file_type {
                    FileType::Dir => {}
                    FileType::Symlink => return Err(ELOOP),
                    FileType::File => return Err(ENOTDIR),
                }
            }

            parent_mapped_len = Some(self.path_scratch.len());
            let leaf = names[nwname - 1];
            let final_rel_len = if rel_len == 0 {
                leaf.len()
            } else {
                rel_len + 1 + leaf.len()
            };
            if final_rel_len > 4096 {
                return Err(ENAMETOOLONG);
            }
            if self.path_scratch != "/" {
                self.path_scratch.push('/');
            }
            self.path_scratch.push_str(leaf);

            let written = match g.lstat(&self.path_scratch) {
                Ok(existing) => {
                    if excl {
                        return Err(EEXIST);
                    }
                    match existing.file_type {
                        FileType::Dir => return Err(EISDIR),
                        FileType::Symlink => return Err(ELOOP),
                        FileType::File => {}
                    }
                    if append {
                        g.append_file(&self.path_scratch, data)
                            .map_err(vfs_err_to_errno)?;
                        data.len()
                    } else if truncate {
                        if existing.size > 0 {
                            g.truncate(&self.path_scratch, 0)
                                .map_err(vfs_err_to_errno)?;
                            if data.is_empty() {
                                0
                            } else {
                                g.write_at(&self.path_scratch, 0, data)
                                    .map_err(vfs_err_to_errno)?
                            }
                        } else {
                            // Always enforce `PolicyVfs` write check even for 0-byte writes.
                            g.write_at(&self.path_scratch, 0, data)
                                .map_err(vfs_err_to_errno)?
                        }
                    } else {
                        g.write_at(&self.path_scratch, 0, data)
                            .map_err(vfs_err_to_errno)?
                    }
                }
                Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                    if !creat {
                        return Err(ENOENT);
                    }
                    g.write_file(
                        &self.path_scratch,
                        data,
                        WriteFileOptions {
                            mode: Some(mode & 0o7777),
                            recursive: false,
                        },
                    )
                    .map_err(vfs_err_to_errno)?;
                    data.len()
                }
                Err(e) => return Err(vfs_err_to_errno(e)),
            };
            let st = g.lstat(&self.path_scratch).map_err(vfs_err_to_errno)?;
            (written, st)
        };

        // Atomically invalidate parent directory cache and bump `local_mutation_gen`.
        if !self.session_dir_cache.is_empty() {
            if let Some(plen) = parent_mapped_len {
                self.session_dir_cache.remove(&self.path_scratch[..plen]);
            } else {
                self.session_dir_cache.remove(&self.parent_path_scratch);
            }
        }
        self.bump_local_mutation();

        let (mtime_sec, mtime_nsec) = ms_to_sec_nsec(st.mtime_ms);
        let mode_out = S_IFREG | (st.mode & 0o7777);
        w.u32(written as u32);
        w.u64(st.size);
        w.u32(mode_out);
        w.u64(mtime_sec);
        w.u64(mtime_nsec);
        w.qid(&st, &self.path_scratch, exp.export_hash, self.seen_vfs_epoch);
        Ok(())
    }

    /// Unified handler for `TREADDIR` (`want_plus = false`) and `TREADDIRPLUS` (`want_plus = true`).
    ///
    /// Both share the per-fid LRU eviction, single shared `RwLock::read()` snapshot construction,
    /// `session_dir_cache`, and zero-allocation binary-searched `memcpy` pagination.
    /// `TREADDIRPLUS` packs full child metadata inline (`qid[13] offset[8] type[1] mode[4] size[8]
    /// mtime_sec[8] mtime_nsec[8] nlink[4] name[s]`), strictly omitting any child denied by
    /// `PolicyVfs` (`EACCES`) or concurrently unlinked (`ENOENT`).
    fn handle_readdir_impl(
        &mut self,
        exp: &VfsExportSpec,
        body: &[u8],
        w: &mut Writer,
        want_plus: bool,
    ) -> std::result::Result<(), u32> {
        let mut r = Reader::new(body);
        let fid = r.u32()?;
        let offset = r.u64()? as usize;
        let count = r.u32()? as usize;

        let (need_load, self_already_cached) = {
            let f = self.get_valid_fid(fid)?;
            if !f.is_dir {
                return Err(ENOTDIR);
            }
            let has_cache = f.dir_entries.is_some();
            let has_variant = f
                .dir_entries
                .as_ref()
                .is_some_and(|s| if want_plus { s.has_plus } else { s.has_plain });
            (offset == 0 || !has_variant, has_cache)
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
            let mutation_gen = self.local_mutation_gen;
            self.dir_cache_tick = self.dir_cache_tick.saturating_add(1);
            let tick = self.dir_cache_tick;

            let entries: Arc<DirCacheSnapshot> = {
                let f = self.fids.get(&fid).ok_or(EBADF)?;
                Self::map_path_into(exp, &f.rel_path, &mut self.path_scratch);
                // Fast path: keep a single shared `RwLock::read()` guard across
                // dir `lstat` cache validation, optional parent `lstat`, `readdir`,
                // and child `lstat_shared` batch prefetch / `TREADDIRPLUS` packing.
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
                let cache_hit = self.session_dir_cache.get_mut(&self.path_scratch).and_then(
                    |cached| {
                        let variant_ok = if want_plus {
                            cached.entries.has_plus
                                && cached.entries.attr_mutation_gen == mutation_gen
                        } else {
                            cached.entries.has_plain
                        };
                        if cached.vfs_epoch == vfs_epoch
                            && cached.rev == self_st.rev
                            && cached.mtime_ms == self_st.mtime_ms
                            && cached.ctime_ms == self_st.ctime_ms
                            && cached.size == self_st.size
                            && variant_ok
                        {
                            cached.lru = tick;
                            Some(Arc::clone(&cached.entries))
                        } else {
                            None
                        }
                    },
                );
                if let Some(hit) = cache_hit {
                    hit
                } else {
                    let self_qid = compute_qid_path(
                        self_st.file_type,
                        self_st.ino,
                        &self.path_scratch,
                        exp.export_hash,
                    );
                    let (parent_st, parent_qid) = if f.rel_path.is_empty() {
                        (self_st.clone(), self_qid)
                    } else {
                        let p_rel = parent_rel(&f.rel_path);
                        Self::map_path_into(exp, p_rel, &mut self.parent_path_scratch);
                        let pst = match read_guard
                            .as_ref()
                            .map(|g| g.lstat_shared(&self.parent_path_scratch))
                        {
                            Some(Ok(Some(st))) => st,
                            Some(Err(_)) => self_st.clone(),
                            Some(Ok(None)) | None => {
                                read_guard = None;
                                vfs_lstat_shared_or_lock(
                                    &self.cached_vfs,
                                    &self.parent_path_scratch,
                                )
                                .unwrap_or_else(|_| self_st.clone())
                            }
                        };
                        let pqid = compute_qid_path(
                            pst.file_type,
                            pst.ino,
                            &self.parent_path_scratch,
                            exp.export_hash,
                        );
                        (pst, pqid)
                    };
                    let dirents = match read_guard
                        .as_ref()
                        .map(|g| g.readdir_shared(&self.path_scratch))
                    {
                        Some(Ok(Some(entries))) => entries,
                        Some(Err(e)) => return Err(vfs_err_to_errno(e)),
                        Some(Ok(None)) | None => {
                            read_guard = None;
                            vfs_readdir_shared_or_lock(&self.cached_vfs, &self.path_scratch)
                                .map_err(vfs_err_to_errno)?
                        }
                    };

                    let entries = if want_plus {
                        let prefetch_attrs = dirents.len() <= MAX_READDIR_PREFETCH_ENTRIES;
                        let mut child_attrs = if prefetch_attrs {
                            HashMap::with_capacity(dirents.len())
                        } else {
                            HashMap::new()
                        };
                        self.readdir_wire_scratch.clear();
                        self.readdir_off_scratch.clear();
                        self.readdir_off_scratch.push(0);
                        push_readdirplus_entry(
                            &mut self.readdir_wire_scratch,
                            &self_st,
                            self_qid,
                            1,
                            ".",
                            vfs_epoch,
                        );
                        self.readdir_off_scratch
                            .push(self.readdir_wire_scratch.len() as u32);
                        push_readdirplus_entry(
                            &mut self.readdir_wire_scratch,
                            &parent_st,
                            parent_qid,
                            2,
                            "..",
                            vfs_epoch,
                        );
                        self.readdir_off_scratch
                            .push(self.readdir_wire_scratch.len() as u32);

                        let dir_base_len = self.path_scratch.len();
                        let dir_is_root = self.path_scratch == "/";
                        let mut write_guard: Option<
                            std::sync::RwLockWriteGuard<'_, Box<dyn nanocell_vfs::Vfs>>,
                        > = None;
                        let mut emitted_idx: u64 = 2;

                        for dent in dirents.into_iter().take(MAX_READDIR_ENTRIES) {
                            if !dir_is_root {
                                self.path_scratch.push('/');
                            }
                            self.path_scratch.push_str(&dent.name);
                            let stat_res = if let Some(ref rg) = read_guard {
                                match rg.lstat_shared(&self.path_scratch) {
                                    Ok(Some(st)) => Ok(st),
                                    Ok(None) => {
                                        read_guard = None;
                                        let wg = match write_guard {
                                            Some(ref mut g) => g,
                                            None => {
                                                write_guard =
                                                    Some(self.cached_vfs.lock().map_err(|_| EIO)?);
                                                write_guard.as_mut().expect("write guard set")
                                            }
                                        };
                                        wg.lstat(&self.path_scratch)
                                    }
                                    Err(e) => Err(e),
                                }
                            } else {
                                let wg = match write_guard {
                                    Some(ref mut g) => g,
                                    None => {
                                        write_guard =
                                            Some(self.cached_vfs.lock().map_err(|_| EIO)?);
                                        write_guard.as_mut().expect("write guard set")
                                    }
                                };
                                wg.lstat(&self.path_scratch)
                            };
                            self.path_scratch.truncate(dir_base_len);

                            // Strict PolicyVfs boundary: omit children whose `lstat` fails
                            // (e.g. `Deny` -> `EACCES` or raced `ENOENT`) so denied metadata
                            // is never leaked.
                            if let Ok(child_st) = stat_res {
                                emitted_idx += 1;
                                let qid_path = compute_qid_path_parts(
                                    child_st.file_type,
                                    child_st.ino,
                                    &exp.vfs_prefix,
                                    &f.rel_path,
                                    Some(&dent.name),
                                    exp.export_hash,
                                );
                                push_readdirplus_entry(
                                    &mut self.readdir_wire_scratch,
                                    &child_st,
                                    qid_path,
                                    emitted_idx,
                                    &dent.name,
                                    vfs_epoch,
                                );
                                self.readdir_off_scratch
                                    .push(self.readdir_wire_scratch.len() as u32);
                                // In `TREADDIRPLUS`, regular files/symlinks already returned full
                                // metadata inline; only cache subdirectory stats in `child_attrs`
                                // so subsequent subdir `TWALK`s skip redundant `lstat`s without
                                // paying per-file `HashMap` / `Box<str>` overhead.
                                if prefetch_attrs && child_st.file_type == FileType::Dir {
                                    child_attrs.insert(dent.name.into_boxed_str(), child_st);
                                }
                            }
                        }
                        drop(write_guard);
                        drop(read_guard);

                        Arc::new(DirCacheSnapshot {
                            wire: Vec::new(),
                            offsets: Vec::new(),
                            plus_wire: self.readdir_wire_scratch.clone(),
                            plus_offsets: self.readdir_off_scratch.clone(),
                            has_plain: false,
                            has_plus: true,
                            child_attrs,
                            attr_vfs_epoch: vfs_epoch,
                            attr_mutation_gen: mutation_gen,
                            attr_cached_at: Instant::now(),
                        })
                    } else {
                        // ReaddirPlus batch stat prefetch under the SAME shared read guard,
                        // reusing `self.path_scratch` in-place (zero per-child path `String`
                        // allocations, zero extra lock acquisitions; `PolicyVfs`-denied
                        // children are strictly omitted so `TWALK`/`TGETATTR` hit `PolicyVfs`).
                        let mut child_attrs = if read_guard.is_some()
                            && dirents.len() <= MAX_READDIR_PREFETCH_ENTRIES
                        {
                            HashMap::with_capacity(dirents.len())
                        } else {
                            HashMap::new()
                        };
                        if let Some(ref rg) = read_guard
                            && dirents.len() <= MAX_READDIR_PREFETCH_ENTRIES
                        {
                            let dir_base_len = self.path_scratch.len();
                            let dir_is_root = self.path_scratch == "/";
                            for dent in &dirents {
                                if !dir_is_root {
                                    self.path_scratch.push('/');
                                }
                                self.path_scratch.push_str(&dent.name);
                                match rg.lstat_shared(&self.path_scratch) {
                                    Ok(Some(st)) => {
                                        child_attrs.insert(dent.name.as_str().into(), st);
                                    }
                                    Ok(None) => {
                                        self.path_scratch.truncate(dir_base_len);
                                        break;
                                    }
                                    Err(_) => {}
                                }
                                self.path_scratch.truncate(dir_base_len);
                            }
                        }
                        drop(read_guard);

                        // Pre-serialize all directory entries into the reusable inline scratch
                        // buffers so `TREADDIR` replies become a single contiguous `memcpy`.
                        self.readdir_wire_scratch.clear();
                        self.readdir_off_scratch.clear();
                        self.readdir_off_scratch.push(0);
                        push_readdir_entry(
                            &mut self.readdir_wire_scratch,
                            QTDIR,
                            self_qid,
                            1,
                            DT_DIR,
                            ".",
                        );
                        self.readdir_off_scratch
                            .push(self.readdir_wire_scratch.len() as u32);
                        push_readdir_entry(
                            &mut self.readdir_wire_scratch,
                            QTDIR,
                            parent_qid,
                            2,
                            DT_DIR,
                            "..",
                        );
                        self.readdir_off_scratch
                            .push(self.readdir_wire_scratch.len() as u32);
                        for (idx, dent) in
                            dirents.into_iter().take(MAX_READDIR_ENTRIES).enumerate()
                        {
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
                            push_readdir_entry(
                                &mut self.readdir_wire_scratch,
                                qtype,
                                qid_path,
                                (idx + 3) as u64,
                                dtype,
                                &dent.name,
                            );
                            self.readdir_off_scratch
                                .push(self.readdir_wire_scratch.len() as u32);
                        }

                        Arc::new(DirCacheSnapshot {
                            wire: self.readdir_wire_scratch.clone(),
                            offsets: self.readdir_off_scratch.clone(),
                            plus_wire: Vec::new(),
                            plus_offsets: Vec::new(),
                            has_plain: true,
                            has_plus: false,
                            child_attrs,
                            attr_vfs_epoch: vfs_epoch,
                            attr_mutation_gen: mutation_gen,
                            attr_cached_at: Instant::now(),
                        })
                    };

                    if let Some(existing) = self.session_dir_cache.get_mut(&self.path_scratch) {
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
        if let Some(snapshot) = self.fids.get(&fid).and_then(|f| f.dir_entries.as_ref()) {
            let (wire, offsets) = if want_plus {
                (&snapshot.plus_wire, &snapshot.plus_offsets)
            } else {
                (&snapshot.wire, &snapshot.offsets)
            };
            let n_entries = offsets.len().saturating_sub(1);
            if offset < n_entries {
                let start = offsets[offset] as usize;
                let total_rem = wire.len() - start;
                let end = if total_rem <= max {
                    wire.len()
                } else {
                    let limit = start + max;
                    let rel_end = offsets[offset + 1..]
                        .partition_point(|&off| (off as usize) <= limit);
                    offsets[offset + rel_end] as usize
                };
                let slice = &wire[start..end];
                w.u32(slice.len() as u32);
                w.bytes(slice);
            } else {
                w.u32(0);
            }
        } else {
            w.u32(0);
        }
        Ok(())
    }

    #[cfg(test)]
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

    /// Server-side `copy_file_range(2)` / CAS reflink offload handler for open 9P fids.
    ///
    /// Dispatches to `Vfs::copy_inode_range` (or `Vfs::copy_file_range` on non-inode backends)
    /// for O(1) CAS / `Arc` chunk cloning on whole-file and chunk-aligned copies, enforces
    /// `PolicyVfs` across live `set_active_vfs` swaps, invalidates parent dir caches, and
    /// advances `vfs_epoch` so fresh `dst` `qid.version` values propagate cleanly.
    #[allow(clippy::too_many_arguments)]
    fn try_copy_file_range(
        &mut self,
        exp: &VfsExportSpec,
        src_fid: u32,
        src_off: u64,
        dst_fid: u32,
        dst_off: u64,
        len: u64,
        flags: u32,
    ) -> std::result::Result<(u64, VfsStat, String), u32> {
        if flags != 0 {
            return Err(EINVAL);
        }
        if src_off > i64::MAX as u64 || dst_off > i64::MAX as u64 {
            return Err(EINVAL);
        }

        let (src_rel, src_ino, src_vfs, src_unlinked) = {
            let f = self.fids.get(&src_fid).ok_or(EBADF)?;
            if f.invalidated {
                return Err(ESTALE);
            }
            if f.is_dir {
                return Err(EISDIR);
            }
            if !f.can_read {
                return Err(EBADF);
            }
            (
                f.rel_path.clone(),
                f.open_ino,
                f.open_vfs.clone(),
                f.unlinked,
            )
        };
        let (dst_rel, dst_ino, dst_vfs, dst_unlinked) = {
            let f = self.fids.get(&dst_fid).ok_or(EBADF)?;
            if f.invalidated {
                return Err(ESTALE);
            }
            if f.is_dir {
                return Err(EISDIR);
            }
            if !f.can_write || f.append {
                return Err(EBADF);
            }
            (
                f.rel_path.clone(),
                f.open_ino,
                f.open_vfs.clone(),
                f.unlinked,
            )
        };

        let src_mapped = Self::map_path(exp, &src_rel);
        let dst_mapped = Self::map_path(exp, &dst_rel);

        if let Some(ref ovfs) = src_vfs {
            check_vfs_policy(&self.cached_vfs, ovfs, &src_mapped, false, true)?;
        }
        if let Some(ref ovfs) = dst_vfs {
            check_vfs_policy(&self.cached_vfs, ovfs, &dst_mapped, true, false)?;
        }

        let (copied, dst_st) = match (src_ino, src_vfs.as_ref(), dst_ino, dst_vfs.as_ref()) {
            (Some(s_ino), Some(s_vfs), Some(d_ino), Some(d_vfs)) if Arc::ptr_eq(s_vfs, d_vfs) => {
                // Fast path 1: both fids open on the same VFS -> O(1) CAS / Arc range clone!
                let mut g = s_vfs.lock().map_err(|_| EIO)?;
                let copied = g
                    .copy_inode_range(s_ino, src_off, d_ino, dst_off, len)
                    .map_err(vfs_err_to_errno)?;
                let st = g.stat_inode(d_ino).map_err(vfs_err_to_errno)?;
                (copied, st)
            }
            (None, _, None, _) => {
                // Fast path 2: path-based backend -> O(1) CAS / Arc range clone!
                if src_unlinked || dst_unlinked {
                    return Err(ENOENT);
                }
                let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
                let copied = g
                    .copy_file_range(&src_mapped, src_off, &dst_mapped, dst_off, len)
                    .map_err(vfs_err_to_errno)?;
                let st = g.lstat(&dst_mapped).map_err(vfs_err_to_errno)?;
                (copied, st)
            }
            _ => {
                // Fallback path: handles opened across different SharedVfs epochs (never lock two
                // VFS instances simultaneously).
                let src_st = match (src_ino, src_vfs.as_ref()) {
                    (Some(s_ino), Some(s_vfs)) => {
                        vfs_stat_inode_shared_or_lock(s_vfs, s_ino).map_err(vfs_err_to_errno)?
                    }
                    _ => {
                        if src_unlinked {
                            return Err(ENOENT);
                        }
                        vfs_lstat_shared_or_lock(&self.cached_vfs, &src_mapped)
                            .map_err(vfs_err_to_errno)?
                    }
                };
                let dst_st_before = match (dst_ino, dst_vfs.as_ref()) {
                    (Some(d_ino), Some(d_vfs)) => {
                        vfs_stat_inode_shared_or_lock(d_vfs, d_ino).map_err(vfs_err_to_errno)?
                    }
                    _ => {
                        if dst_unlinked {
                            return Err(ENOENT);
                        }
                        vfs_lstat_shared_or_lock(&self.cached_vfs, &dst_mapped)
                            .map_err(vfs_err_to_errno)?
                    }
                };
                if src_st.file_type == FileType::Dir || dst_st_before.file_type == FileType::Dir {
                    return Err(EISDIR);
                }
                if len == 0 || src_off >= src_st.size {
                    (0, dst_st_before)
                } else {
                    let to_copy = len.min(src_st.size - src_off);
                    let dst_end = dst_off.checked_add(to_copy).ok_or(EFBIG)?;
                    if dst_end > i64::MAX as u64 {
                        return Err(EFBIG);
                    }
                    let same_file = src_fid == dst_fid
                        || (src_rel == dst_rel && !src_unlinked && !dst_unlinked);
                    if same_file && src_off + to_copy > dst_off && src_off < dst_end {
                        return Err(EINVAL);
                    }
                    let mut buf = vec![0u8; (to_copy as usize).min(64 * 1024)];
                    let mut copied = 0u64;
                    while copied < to_copy {
                        let step = ((to_copy - copied) as usize).min(buf.len());
                        let n = match (src_ino, src_vfs.as_ref()) {
                            (Some(s_ino), Some(s_vfs)) => {
                                let shared = {
                                    let g = s_vfs.read().map_err(|_| EIO)?;
                                    g.read_inode_at_into_shared(
                                        s_ino,
                                        src_off + copied,
                                        &mut buf[..step],
                                    )
                                };
                                match shared {
                                    Ok(Some(n)) => n,
                                    Ok(None) => {
                                        let mut g = s_vfs.lock().map_err(|_| EIO)?;
                                        g.read_inode_at_into(
                                            s_ino,
                                            src_off + copied,
                                            &mut buf[..step],
                                        )
                                        .map_err(vfs_err_to_errno)?
                                    }
                                    Err(e) => return Err(vfs_err_to_errno(e)),
                                }
                            }
                            _ => vfs_read_at_into_shared_or_lock(
                                &self.cached_vfs,
                                &src_mapped,
                                src_off + copied,
                                &mut buf[..step],
                            )
                            .map_err(vfs_err_to_errno)?,
                        };
                        if n == 0 {
                            break;
                        }
                        let mut written = 0usize;
                        while written < n {
                            let w = match (dst_ino, dst_vfs.as_ref()) {
                                (Some(d_ino), Some(d_vfs)) => {
                                    let mut g = d_vfs.lock().map_err(|_| EIO)?;
                                    g.write_inode_at(
                                        d_ino,
                                        dst_off + copied + written as u64,
                                        &buf[written..n],
                                    )
                                    .map_err(vfs_err_to_errno)?
                                }
                                _ => {
                                    let mut g = self.cached_vfs.lock().map_err(|_| EIO)?;
                                    g.write_at(
                                        &dst_mapped,
                                        dst_off + copied + written as u64,
                                        &buf[written..n],
                                    )
                                    .map_err(vfs_err_to_errno)?
                                }
                            };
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
                    let dst_st_after = match (dst_ino, dst_vfs.as_ref()) {
                        (Some(d_ino), Some(d_vfs)) => {
                            vfs_stat_inode_shared_or_lock(d_vfs, d_ino).map_err(vfs_err_to_errno)?
                        }
                        _ => vfs_lstat_shared_or_lock(&self.cached_vfs, &dst_mapped)
                            .map_err(vfs_err_to_errno)?,
                    };
                    (copied, dst_st_after)
                }
            }
        };

        if copied > 0 {
            self.invalidate_session_dir(exp, parent_rel(&dst_rel));
            self.vfs_epoch.fetch_add(1, Ordering::AcqRel);
            self.sync_vfs_epoch();
        }
        Ok((copied, dst_st, dst_rel))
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
                    prefetched_stat: None,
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

                // Fast path for single-component child walk (`nwname == 1`, the 99% case during
                // `find` / `ls -laR` / `ENOENT` storms):
                // 1. Check `ReaddirPlus` warm `child_attrs` with ZERO VFS lock & ZERO `lstat`.
                // 2. On miss, `lstat` in-place via `self.path_scratch` BEFORE allocating `rel_path`
                //    so `ENOENT` / `EACCES` lookups perform ZERO heap allocations.
                // 3. Store the resolved `VfsStat` in `prefetched_stat` for the immediate `TGETATTR`.
                if nwname == 1 && names[0] != "." && names[0] != ".." {
                    let name = names[0];
                    validate_component(name)?;
                    let (base_rel_len, warm_st) = {
                        let base = self.fids.get(&fid).ok_or(EBADF)?;
                        if base.invalidated {
                            return Err(ESTALE);
                        }
                        if base.unlinked {
                            return Err(ENOENT);
                        }
                        if base.open_ino.is_some() || base.can_read || base.can_write {
                            return Err(EINVAL);
                        }
                        if !base.is_dir {
                            return Err(ENOTDIR);
                        }
                        let new_len = if base.rel_path.is_empty() {
                            name.len()
                        } else {
                            base.rel_path.len() + 1 + name.len()
                        };
                        if new_len > 4096 {
                            return Err(ENAMETOOLONG);
                        }
                        Self::map_path_into(&exp, &base.rel_path, &mut self.path_scratch);
                        let warm_st = Self::lookup_warm_child_attr_in(
                            &self.session_dir_cache,
                            &self.path_scratch,
                            base.dir_entries.as_ref(),
                            name,
                            self.seen_vfs_epoch,
                            self.local_mutation_gen,
                        );
                        (base.rel_path.len(), warm_st)
                    };
                    if self.path_scratch != "/" {
                        self.path_scratch.push('/');
                    }
                    self.path_scratch.push_str(name);
                    let st = match warm_st {
                        Some(st) => st,
                        None => vfs_lstat_shared_or_lock(&self.cached_vfs, &self.path_scratch)
                            .map_err(vfs_err_to_errno)?,
                    };
                    let vfs_epoch = self.seen_vfs_epoch;
                    let (qt, qver, qpath) =
                        stat_to_qid(&st, &self.path_scratch, exp.export_hash, vfs_epoch);
                    let cur_is_dir = st.file_type == FileType::Dir;
                    let prefetched = Some(CachedFidStat {
                        stat: st,
                        vfs_epoch,
                        mutation_gen: self.local_mutation_gen,
                        cached_at: Instant::now(),
                    });
                    if fid == newfid {
                        if let Some(old) = self.fids.get_mut(&fid) {
                            if Self::close_fid_handle(old) {
                                self.cached_dir_count = self.cached_dir_count.saturating_sub(1);
                            }
                            if base_rel_len > 0 {
                                old.rel_path.push('/');
                            }
                            old.rel_path.push_str(name);
                            old.is_dir = cur_is_dir;
                            old.invalidated = false;
                            old.unlinked = false;
                            old.prefetched_stat = prefetched;
                        }
                    } else {
                        let new_rel = {
                            let base = self.fids.get(&fid).ok_or(EBADF)?;
                            join_rel(&base.rel_path, name)
                        };
                        self.fids.insert(
                            newfid,
                            FidState {
                                rel_path: new_rel,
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
                                prefetched_stat: prefetched,
                            },
                        );
                    }
                    w.u16(1);
                    w.u8(qt);
                    w.u32(qver);
                    w.u64(qpath);
                    return Ok(());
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
                let mut last_stat: Option<VfsStat> = None;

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
                                    last_stat = Some(st);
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
                                    last_stat = Some(st);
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
                                    last_stat = Some(st);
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
                    let prefetched_stat = last_stat.map(|stat| CachedFidStat {
                        stat,
                        vfs_epoch: self.seen_vfs_epoch,
                        mutation_gen: self.local_mutation_gen,
                        cached_at: Instant::now(),
                    });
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
                            prefetched_stat,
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
            TCLUNK_BATCH => {
                let nfids = r.u16()? as usize;
                if nfids > MAX_CLUNK_BATCH_NFIDS {
                    return Err(EINVAL);
                }
                let raw_fids = r.bytes(nfids * 4)?;
                let mut clunked = 0u16;
                for chunk in raw_fids.as_chunks::<4>().0 {
                    let fid = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    if let Some(mut f) = self.fids.remove(&fid) {
                        if Self::close_fid_handle(&mut f) {
                            self.cached_dir_count = self.cached_dir_count.saturating_sub(1);
                        }
                        self.release_fid_locks(fid);
                        clunked = clunked.saturating_add(1);
                    }
                }
                w.u16(clunked);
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
                self.bump_local_mutation();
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
                if truncate {
                    self.bump_local_mutation();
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
                self.bump_local_mutation();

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
                self.bump_local_mutation();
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
                self.bump_local_mutation();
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
                self.bump_local_mutation();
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
                self.bump_local_mutation();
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
                self.bump_local_mutation();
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
                let vfs_epoch = self.seen_vfs_epoch;
                let mutation_gen = self.local_mutation_gen;
                let cached_st = {
                    let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                    if f.invalidated {
                        return Err(ESTALE);
                    }
                    if f.open_ino.is_none() {
                        f.prefetched_stat.take().and_then(|c| {
                            if c.vfs_epoch == vfs_epoch
                                && c.mutation_gen == mutation_gen
                                && c.cached_at.elapsed() < READDIR_ATTR_CACHE_TTL
                            {
                                Some(c.stat)
                            } else {
                                None
                            }
                        })
                    } else {
                        None
                    }
                };
                let f = self.fids.get(&fid).ok_or(EBADF)?;
                let st = if let Some(st) = cached_st {
                    st
                } else if let (Some(ino), Some(ovfs)) = (f.open_ino, f.open_vfs.as_ref()) {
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
                write_getattr_body(w, &st, &exp.vfs_prefix, &f.rel_path, exp.export_hash, vfs_epoch);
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
                        drop(og);
                        self.bump_local_mutation();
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
                    self.bump_local_mutation();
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
                drop(g);
                self.bump_local_mutation();
                Ok(())
            }
            TREADDIR => self.handle_readdir_impl(&exp, body, w, false),
            TREADDIRPLUS => self.handle_readdir_impl(&exp, body, w, true),
            TREAD => {
                let n = self.read_into_session_buf(body)?;
                w.u32(n as u32);
                w.bytes(&self.read_buf[HDR_LEN + 4..HDR_LEN + 4 + n]);
                Ok(())
            }
            TREAD_SMALL => {
                self.read_small_into_dst(&exp, body, &mut w.buf, 0)?;
                Ok(())
            }
            TWRITE_SMALL => self.handle_write_small(&exp, body, w),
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
                self.bump_local_mutation();
                Ok(())
            }
            TCOPY_FILE_RANGE => {
                let src_fid = r.u32()?;
                let src_off = r.u64()?;
                let dst_fid = r.u32()?;
                let dst_off = r.u64()?;
                let len = r.u64()?;
                let flags = r.u32()?;
                let (copied, dst_st, dst_rel) =
                    self.try_copy_file_range(&exp, src_fid, src_off, dst_fid, dst_off, len, flags)?;
                if copied > 0 {
                    self.bump_local_mutation();
                }
                w.u64(copied);
                w.qid_parts(
                    &dst_st,
                    &exp.vfs_prefix,
                    &dst_rel,
                    exp.export_hash,
                    self.seen_vfs_epoch,
                );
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


mod wire;
#[allow(unused_imports)]
use wire::*;

#[cfg(test)]
mod tests;
