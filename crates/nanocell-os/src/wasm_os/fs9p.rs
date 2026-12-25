//! Pure-Rust **9P2000.L** server over virtio-vsock port `564` backed directly by Nanocell's
//! [`SharedVfs`] (including [`nanocell_vfs::PolicyVfs`]).
//!
//! Mounts VFS prefixes into the Linux guest via `/usr/bin/kwbox 9p <export> <guest_path>`
//! with zero host-side file copying and live per-exec `PolicyVfs` swapping.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use nanocell_engine::SharedVfs;
use nanocell_vfs::{
    FileType, MkdirOptions, VfsError, VfsErrorCode, VfsStat, WriteFileOptions, normalize_path,
};
use wasmtime::{Result, bail};

use crate::wasm_os::kwtty::{KwttyExecOptions, exec_subprocess};
use crate::wasm_os::sync_util::{
    Workers, fill_random, lock_or_recover, read_or_recover, write_or_recover,
};
use crate::wasm_os::vsock::{VsockHost, VsockStream};

pub(crate) const P9_VSOCK_PORT: u32 = 564;
const P9_VERSION: &str = "9P2000.L";
const DEFAULT_MSIZE: u32 = 131_072;
const HDR_LEN: usize = 7;
const MAX_P9_CONNS: usize = 16;
const MAX_UNATTACHED_CONNS: usize = 4;
const PREATTACH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PREATTACH_FRAMES: usize = 8;
const MAX_FIDS_PER_CONN: usize = 512;
const MAX_CACHED_DIR_FIDS: usize = 8;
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

const P9_SETATTR_MODE: u32 = 0x0001;
const P9_SETATTR_SIZE: u32 = 0x0008;
const P9_SETATTR_ATIME: u32 = 0x0010;
const P9_SETATTR_MTIME: u32 = 0x0020;
const P9_SETATTR_ATIME_SET: u32 = 0x0080;
const P9_SETATTR_MTIME_SET: u32 = 0x0100;

const P9_STATS_BASIC: u64 = 0x07ff;
const V9FS_MAGIC: u32 = 0x0102_1997;

// Linux errno numbers returned in RLERROR
const ENOENT: u32 = 2;
const EIO: u32 = 5;
const EBADF: u32 = 9;
const EACCES: u32 = 13;
const EBUSY: u32 = 16;
const EEXIST: u32 = 17;
const ENOTDIR: u32 = 20;
const EISDIR: u32 = 21;
const EINVAL: u32 = 22;
const EFBIG: u32 = 27;
const ENOSPC: u32 = 28;
const EROFS: u32 = 30;
const EPIPE: u32 = 32;
const ENAMETOOLONG: u32 = 36;
const ENOTEMPTY: u32 = 39;
const ELOOP: u32 = 40;
const EOPNOTSUPP: u32 = 95;

struct VfsExportSpec {
    name: String,
    vfs_prefix: String,
    export_hash: u64,
    attach_claimed: AtomicBool,
}

/// 9P2000.L server exposing Nanocell [`SharedVfs`] subtrees to a Linux guest over vsock.
pub(crate) struct VfsP9Server {
    active_vfs: Arc<RwLock<SharedVfs>>,
    vfs_epoch: Arc<AtomicU64>,
    exports: Mutex<HashMap<String, Arc<VfsExportSpec>>>,
    guest_mounts: Mutex<HashMap<String, String>>,
    next_id: Mutex<u64>,
    unattached_conns: Arc<Workers>,
}

impl VfsP9Server {
    pub(crate) fn attach(vsock: &Arc<VsockHost>, vfs: SharedVfs) -> Arc<Self> {
        let server = Arc::new(Self {
            active_vfs: Arc::new(RwLock::new(vfs)),
            vfs_epoch: Arc::new(AtomicU64::new(0)),
            exports: Mutex::new(HashMap::new()),
            guest_mounts: Mutex::new(HashMap::new()),
            next_id: Mutex::new(1),
            unattached_conns: Arc::default(),
        });
        let srv = Arc::clone(&server);
        vsock.listen_with_limit(P9_VSOCK_PORT, MAX_P9_CONNS, move |stream| {
            srv.serve_connection(stream);
        });
        server
    }

    /// Hot-swap the active VFS view (e.g. a per-exec `PolicyVfs` override) without restarting
    /// the Linux VM or unmounting 9P.
    pub(crate) fn set_active_vfs(&self, vfs: SharedVfs) {
        *write_or_recover(&self.active_vfs) = vfs;
        self.vfs_epoch.fetch_add(1, Ordering::AcqRel);
    }

    fn add_export(&self, vfs_prefix: &str) -> Result<Arc<VfsExportSpec>> {
        let normalized = normalize_path(vfs_prefix)
            .map_err(|e| wasmtime::format_err!("invalid VFS export prefix {vfs_prefix:?}: {e}"))?;
        let mut token = [0u8; 16];
        fill_random(&mut token);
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
        });
        lock_or_recover(&self.exports).insert(name, Arc::clone(&spec));
        Ok(spec)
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
        if !guest_path.starts_with('/') || guest_path == "/" || guest_path.contains('\0') {
            bail!("invalid guest mount path {guest_path:?}");
        }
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
                lock_or_recover(&self.exports).remove(&exp.name);
                return Err(err);
            }
        };
        if res.exit_code != Some(0) {
            lock_or_recover(&self.exports).remove(&exp.name);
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
        if !guest_path.starts_with('/') || guest_path == "/" || guest_path.contains('\0') {
            bail!("invalid guest mount path {guest_path:?}");
        }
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
            lock_or_recover(&self.exports).remove(&export_name);
        }
        Ok(())
    }

    fn serve_connection(&self, stream: VsockStream) {
        let Some(unattached_permit) = self.unattached_conns.acquire(MAX_UNATTACHED_CONNS) else {
            stream.reset();
            return;
        };
        let mut unattached_permit = Some(unattached_permit);
        let attach_deadline = Instant::now() + PREATTACH_TIMEOUT;
        let mut preattach_frames = 0usize;
        let mut session = P9ConnSession {
            active_vfs: Arc::clone(&self.active_vfs),
            vfs_epoch: Arc::clone(&self.vfs_epoch),
            seen_vfs_epoch: self.vfs_epoch.load(Ordering::Acquire),
            msize: DEFAULT_MSIZE,
            export: None,
            fids: HashMap::new(),
        };

        loop {
            let attached = session.export.is_some();
            if !attached && preattach_frames >= MAX_PREATTACH_FRAMES {
                break;
            }
            let mut len_buf = [0u8; 4];
            let deadline = (!attached).then_some(attach_deadline);
            if stream.read_exact_deadline(&mut len_buf, deadline).is_err() {
                break;
            }
            let size = u32::from_le_bytes(len_buf) as usize;
            if size < HDR_LEN || size > session.msize as usize {
                break;
            }
            let mut frame = vec![0u8; size];
            frame[0..4].copy_from_slice(&len_buf);
            let body_deadline = Some(if attached {
                Instant::now() + Duration::from_secs(30)
            } else {
                attach_deadline
            });
            if stream
                .read_exact_deadline(&mut frame[4..], body_deadline)
                .is_err()
            {
                break;
            }
            if !attached {
                preattach_frames += 1;
            }
            let mtype = frame[4];
            let tag = u16::from_le_bytes([frame[5], frame[6]]);

            let res = session.handle(&self.exports, mtype, &frame[HDR_LEN..]);
            let attach_failed = mtype == TATTACH && res.is_err();
            let reply = match res {
                Ok(w) => w.finish(mtype + 1, tag),
                Err(errno) => {
                    let mut w = Writer::new(16);
                    w.u32(errno);
                    w.finish(RLERROR, tag)
                }
            };
            if session.export.is_some() {
                drop(unattached_permit.take());
            }
            let write_deadline = Some(if session.export.is_some() {
                Instant::now() + Duration::from_secs(30)
            } else {
                attach_deadline
            });
            if stream.write_all_deadline(&reply, write_deadline).is_err() {
                break;
            }
            if attach_failed && session.export.is_none() {
                break;
            }
        }
        session.close_all_fids();
        stream.close();
    }
}

struct DirCacheEntry {
    name: String,
    qtype: u8,
    dtype: u8,
    qid_path: u64,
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
    dir_entries: Option<Vec<DirCacheEntry>>,
}

struct P9ConnSession {
    active_vfs: Arc<RwLock<SharedVfs>>,
    vfs_epoch: Arc<AtomicU64>,
    seen_vfs_epoch: u64,
    msize: u32,
    export: Option<Arc<VfsExportSpec>>,
    fids: HashMap<u32, FidState>,
}

impl P9ConnSession {
    fn current_vfs(&self) -> SharedVfs {
        Arc::clone(&*read_or_recover(&self.active_vfs))
    }

    fn sync_vfs_epoch(&mut self) {
        let epoch = self.vfs_epoch.load(Ordering::Acquire);
        if epoch != self.seen_vfs_epoch {
            for state in self.fids.values_mut() {
                state.dir_entries = None;
            }
            self.seen_vfs_epoch = epoch;
        }
    }

    fn check_current_vfs_policy(
        &self,
        open_vfs: &SharedVfs,
        mapped: &str,
        need_write: bool,
        need_read: bool,
    ) -> std::result::Result<(), u32> {
        let cur = self.current_vfs();
        if Arc::ptr_eq(open_vfs, &cur) {
            return Ok(());
        }
        let mut g = cur.lock().map_err(|_| EIO)?;
        let res = if need_write {
            g.write_at(mapped, 0, &[]).map(|_| ())
        } else if need_read {
            g.read_at(mapped, 0, 0).map(|_| ())
        } else {
            g.lstat(mapped).map(|_| ())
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

    fn close_fid_handle(state: &mut FidState) {
        if let (Some(ino), Some(vfs)) = (state.open_ino.take(), state.open_vfs.take())
            && let Ok(mut guard) = vfs.lock()
        {
            guard.close_inode(ino);
        }
        state.can_read = false;
        state.can_write = false;
        state.append = false;
        state.unlinked = false;
        state.dir_entries = None;
    }

    fn close_all_fids(&mut self) {
        for state in self.fids.values_mut() {
            Self::close_fid_handle(state);
        }
        self.fids.clear();
    }

    fn get_valid_fid(&self, fid: u32) -> std::result::Result<&FidState, u32> {
        let f = self.fids.get(&fid).ok_or(EBADF)?;
        if f.invalidated {
            return Err(ENOENT);
        }
        Ok(f)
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
                    state.dir_entries = None;
                } else {
                    state.invalidated = true;
                    state.is_dir = false;
                    Self::close_fid_handle(state);
                }
            }
        }
    }

    fn map_path(exp: &VfsExportSpec, rel: &str) -> String {
        if rel.is_empty() {
            exp.vfs_prefix.clone()
        } else if exp.vfs_prefix == "/" {
            format!("/{rel}")
        } else {
            format!("{}/{rel}", exp.vfs_prefix)
        }
    }

    fn handle(
        &mut self,
        exports: &Mutex<HashMap<String, Arc<VfsExportSpec>>>,
        mtype: u8,
        body: &[u8],
    ) -> std::result::Result<Writer, u32> {
        self.sync_vfs_epoch();
        let mut r = Reader::new(body);

        if mtype == TFLUSH {
            return Ok(Writer::new(HDR_LEN));
        }
        if mtype == TVERSION {
            let req_msize = r.u32()?;
            let ver = r.str()?;
            if req_msize < 4096 {
                return Err(EINVAL);
            }
            self.msize = req_msize.min(DEFAULT_MSIZE);
            self.close_all_fids();
            let mut w = Writer::new(32);
            w.u32(self.msize);
            w.str(if ver.starts_with(P9_VERSION) {
                P9_VERSION
            } else {
                "unknown"
            });
            return Ok(w);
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

            let same_export = self
                .export
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, &exp));
            if self.export.is_some() && !same_export {
                return Err(EACCES);
            }

            let vfs = self.current_vfs();
            let root_path = Self::map_path(&exp, "");
            let st = {
                let mut g = vfs.lock().map_err(|_| EIO)?;
                g.lstat(&root_path).map_err(vfs_err_to_errno)?
            };
            if st.file_type != FileType::Dir {
                return Err(ENOTDIR);
            }
            if !same_export
                && exp
                    .attach_claimed
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
            {
                return Err(EACCES);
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
                },
            );
            let mut w = Writer::new(24);
            w.qid(&st, &root_path, exp.export_hash);
            return Ok(w);
        }

        let exp = self.export.clone().ok_or(EBADF)?;

        match mtype {
            TWALK => {
                let fid = r.u32()?;
                let newfid = r.u32()?;
                let nwname = r.u16()? as usize;
                if nwname > 16
                    || (fid != newfid
                        && (self.fids.len() >= MAX_FIDS_PER_CONN
                            || self.fids.contains_key(&newfid)))
                {
                    return Err(EINVAL);
                }
                let base = self.get_valid_fid(fid)?;
                let mut cur_rel = base.rel_path.clone();
                let mut cur_is_dir = base.is_dir;
                let mut qids: Vec<(u8, u32, u64)> = Vec::with_capacity(nwname);
                let vfs = self.current_vfs();

                for i in 0..nwname {
                    let name = r.str()?;
                    if !cur_is_dir {
                        if i == 0 {
                            return Err(ENOTDIR);
                        }
                        break;
                    }
                    let next_rel = match step_rel(&cur_rel, name) {
                        Ok(p) => p,
                        Err(e) => {
                            if i == 0 {
                                return Err(e);
                            }
                            break;
                        }
                    };
                    let mapped = Self::map_path(&exp, &next_rel);
                    let stat_res = {
                        let mut g = vfs.lock().map_err(|_| EIO)?;
                        g.lstat(&mapped)
                    };
                    match stat_res {
                        Ok(st) => {
                            qids.push(stat_to_qid(&st, &mapped, exp.export_hash));
                            cur_is_dir = st.file_type == FileType::Dir;
                            cur_rel = next_rel;
                        }
                        Err(e) => {
                            if i == 0 {
                                return Err(vfs_err_to_errno(e));
                            }
                            break;
                        }
                    }
                }

                if qids.len() == nwname {
                    if fid == newfid
                        && let Some(old) = self.fids.get_mut(&fid)
                    {
                        Self::close_fid_handle(old);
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
                        },
                    );
                }
                let mut w = Writer::new(HDR_LEN + 2 + 13 * qids.len());
                w.u16(qids.len() as u16);
                for (qt, ver, path) in qids {
                    w.u8(qt);
                    w.u32(ver);
                    w.u64(path);
                }
                Ok(w)
            }
            TCLUNK => {
                let fid = r.u32()?;
                let mut f = self.fids.remove(&fid).ok_or(EBADF)?;
                Self::close_fid_handle(&mut f);
                Ok(Writer::new(HDR_LEN))
            }
            TREMOVE => {
                let fid = r.u32()?;
                let mut f = self.fids.remove(&fid).ok_or(EBADF)?;
                Self::close_fid_handle(&mut f);
                if f.invalidated {
                    return Err(ENOENT);
                }
                if f.rel_path.is_empty() {
                    return Err(EBUSY);
                }
                let mapped = Self::map_path(&exp, &f.rel_path);
                let vfs = self.current_vfs();
                {
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    if f.is_dir {
                        g.rmdir(&mapped, false).map_err(vfs_err_to_errno)?;
                    } else {
                        g.unlink(&mapped).map_err(vfs_err_to_errno)?;
                    }
                }
                self.invalidate_fids_under(&f.rel_path);
                Ok(Writer::new(HDR_LEN))
            }
            TSTATFS => {
                let fid = r.u32()?;
                self.get_valid_fid(fid)?;
                // Generous virtual capacity (16 GiB total, 12 GiB free) so package managers
                // and compilers on /work do not spuriously fail disk-space preflight checks.
                let mut w = Writer::new(72);
                w.u32(V9FS_MAGIC);
                w.u32(4096);
                w.u64(4_194_304); // blocks
                w.u64(3_145_728); // bfree
                w.u64(3_145_728); // bavail
                w.u64(1_048_576); // files
                w.u64(900_000); // ffree
                w.u64(exp.export_hash); // fsid
                w.u32(255); // namelen
                Ok(w)
            }
            TLOPEN => {
                let fid = r.u32()?;
                let flags = r.u32()?;
                let rel_path = self.get_valid_fid(fid)?.rel_path.clone();
                let mapped = Self::map_path(&exp, &rel_path);
                let vfs = self.current_vfs();

                let acc = flags & O_ACCMODE;
                let read = acc == 0 || acc == 2;
                let write = acc == 1 || acc == 2;
                let truncate = (flags & O_TRUNC) != 0;
                let append = (flags & O_APPEND) != 0;

                let (st, open_ino) = {
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    // Never follow symlinks on the server side: Linux v9fs resolves symlinks
                    // client-side via TREADLINK, and server-side following could cross out of
                    // the exported subtree.
                    let st = g.lstat(&mapped).map_err(vfs_err_to_errno)?;
                    if st.file_type == FileType::Symlink {
                        return Err(ELOOP);
                    }
                    if st.file_type == FileType::Dir {
                        if write || truncate {
                            return Err(EISDIR);
                        }
                        (st, None)
                    } else {
                        // Enforce PolicyVfs read/write checks upfront on open().
                        if read {
                            let _ = g.read_at(&mapped, 0, 0).map_err(vfs_err_to_errno)?;
                        }
                        if write {
                            if truncate {
                                g.truncate(&mapped, 0).map_err(vfs_err_to_errno)?;
                            } else {
                                let _ = g.write_at(&mapped, 0, &[]).map_err(vfs_err_to_errno)?;
                            }
                        }
                        let ino = if g.supports_inode() {
                            match g.open_inode(&mapped, false) {
                                Ok(ino) => Some(ino),
                                Err(e) if e.is_code(VfsErrorCode::Einval) => None,
                                Err(e) => return Err(vfs_err_to_errno(e)),
                            }
                        } else {
                            None
                        };
                        let st2 = match ino {
                            Some(i) => g.stat_inode(i).map_err(vfs_err_to_errno)?,
                            None => g.lstat(&mapped).map_err(vfs_err_to_errno)?,
                        };
                        (st2, ino)
                    }
                };

                let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                Self::close_fid_handle(f);
                f.is_dir = st.file_type == FileType::Dir;
                if !f.is_dir {
                    f.open_ino = open_ino;
                    f.open_vfs = open_ino.map(|_| Arc::clone(&vfs));
                    f.can_read = read;
                    f.can_write = write;
                    f.append = append;
                    f.unlinked = false;
                }
                let mut w = Writer::new(32);
                w.qid(&st, &mapped, exp.export_hash);
                w.u32(0); // iounit = 0 (use msize - header)
                Ok(w)
            }
            TLCREATE => {
                let fid = r.u32()?;
                let name = r.str()?;
                let flags = r.u32()?;
                let mode = r.u32()?;
                validate_component(name)?;
                let parent_rel = {
                    let f = self.get_valid_fid(fid)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    f.rel_path.clone()
                };
                let new_rel = join_rel(&parent_rel, name);
                let mapped = Self::map_path(&exp, &new_rel);
                let acc = flags & O_ACCMODE;
                let read = acc == 0 || acc == 2;
                let write = acc == 1 || acc == 2;
                let excl = (flags & O_EXCL) != 0;
                let truncate = (flags & O_TRUNC) != 0;
                let append = (flags & O_APPEND) != 0;
                let vfs = self.current_vfs();

                let (st, open_ino) = {
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    match g.lstat(&mapped) {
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
                            if read {
                                let _ = g.read_at(&mapped, 0, 0).map_err(vfs_err_to_errno)?;
                            }
                            if write {
                                if truncate {
                                    g.truncate(&mapped, 0).map_err(vfs_err_to_errno)?;
                                } else {
                                    let _ =
                                        g.write_at(&mapped, 0, &[]).map_err(vfs_err_to_errno)?;
                                }
                            } else if truncate {
                                g.truncate(&mapped, 0).map_err(vfs_err_to_errno)?;
                            }
                        }
                        Err(e) if e.is_code(VfsErrorCode::Enoent) => {
                            g.write_file(
                                &mapped,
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
                    let ino = if g.supports_inode() {
                        match g.open_inode(&mapped, false) {
                            Ok(ino) => Some(ino),
                            Err(e) if e.is_code(VfsErrorCode::Einval) => None,
                            Err(e) => return Err(vfs_err_to_errno(e)),
                        }
                    } else {
                        None
                    };
                    let st = match ino {
                        Some(i) => g.stat_inode(i).map_err(vfs_err_to_errno)?,
                        None => g.lstat(&mapped).map_err(vfs_err_to_errno)?,
                    };
                    (st, ino)
                };

                let f = self.fids.get_mut(&fid).ok_or(EBADF)?;
                Self::close_fid_handle(f);
                f.rel_path = new_rel;
                f.is_dir = false;
                f.open_ino = open_ino;
                f.open_vfs = open_ino.map(|_| Arc::clone(&vfs));
                f.can_read = read;
                f.can_write = write;
                f.append = append;
                f.invalidated = false;
                f.unlinked = false;

                let mut w = Writer::new(32);
                w.qid(&st, &mapped, exp.export_hash);
                w.u32(0);
                Ok(w)
            }
            TMKDIR => {
                let fid = r.u32()?;
                let name = r.str()?;
                let mode = r.u32()?;
                validate_component(name)?;
                let parent_rel = {
                    let f = self.get_valid_fid(fid)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    f.rel_path.clone()
                };
                let new_rel = join_rel(&parent_rel, name);
                let mapped = Self::map_path(&exp, &new_rel);
                let vfs = self.current_vfs();
                let st = {
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    g.mkdir(
                        &mapped,
                        MkdirOptions {
                            recursive: false,
                            mode: Some(mode & 0o7777),
                        },
                    )
                    .map_err(vfs_err_to_errno)?;
                    g.lstat(&mapped).map_err(vfs_err_to_errno)?
                };
                let mut w = Writer::new(24);
                w.qid(&st, &mapped, exp.export_hash);
                Ok(w)
            }
            TSYMLINK => {
                let fid = r.u32()?;
                let name = r.str()?;
                let target = r.str()?;
                validate_component(name)?;
                let parent_rel = {
                    let f = self.get_valid_fid(fid)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    f.rel_path.clone()
                };
                let new_rel = join_rel(&parent_rel, name);
                let mapped = Self::map_path(&exp, &new_rel);
                let vfs = self.current_vfs();
                let st = {
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    g.symlink(target, &mapped).map_err(vfs_err_to_errno)?;
                    g.lstat(&mapped).map_err(vfs_err_to_errno)?
                };
                let mut w = Writer::new(24);
                w.qid(&st, &mapped, exp.export_hash);
                Ok(w)
            }
            TLINK => {
                let dfid = r.u32()?;
                let fid = r.u32()?;
                let name = r.str()?;
                validate_component(name)?;
                let parent_rel = {
                    let d = self.get_valid_fid(dfid)?;
                    if !d.is_dir {
                        return Err(ENOTDIR);
                    }
                    d.rel_path.clone()
                };
                let target_rel = self.get_valid_fid(fid)?.rel_path.clone();
                let target_mapped = Self::map_path(&exp, &target_rel);
                let new_mapped = Self::map_path(&exp, &join_rel(&parent_rel, name));
                let vfs = self.current_vfs();
                let mut g = vfs.lock().map_err(|_| EIO)?;
                g.link(&target_mapped, &new_mapped)
                    .map_err(vfs_err_to_errno)?;
                Ok(Writer::new(HDR_LEN))
            }
            TMKNOD | TXATTRWALK | TXATTRCREATE => Err(EOPNOTSUPP),
            TUNLINKAT => {
                let dfid = r.u32()?;
                let name = r.str()?;
                let flags = r.u32()?;
                validate_component(name)?;
                let parent_rel = {
                    let f = self.get_valid_fid(dfid)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    f.rel_path.clone()
                };
                let target_rel = join_rel(&parent_rel, name);
                let mapped = Self::map_path(&exp, &target_rel);
                let vfs = self.current_vfs();
                {
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    if (flags & AT_REMOVEDIR) != 0 {
                        g.rmdir(&mapped, false).map_err(vfs_err_to_errno)?;
                    } else {
                        g.unlink(&mapped).map_err(vfs_err_to_errno)?;
                    }
                }
                self.invalidate_fids_under(&target_rel);
                Ok(Writer::new(HDR_LEN))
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
                let vfs = self.current_vfs();
                if from_rel != to_rel {
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    g.rename(&from_mapped, &to_mapped)
                        .map_err(vfs_err_to_errno)?;
                }
                if from_rel != to_rel {
                    self.invalidate_fids_under(&to_rel);
                    let from_prefix = format!("{from_rel}/");
                    for f in self.fids.values_mut() {
                        if !f.invalidated && !f.unlinked {
                            if f.rel_path == from_rel {
                                f.rel_path = to_rel.clone();
                                f.dir_entries = None;
                            } else if let Some(rest) = f.rel_path.strip_prefix(&from_prefix) {
                                f.rel_path = format!("{to_rel}/{rest}");
                                f.dir_entries = None;
                            }
                        }
                    }
                }
                Ok(Writer::new(HDR_LEN))
            }
            TREADLINK => {
                let fid = r.u32()?;
                let rel_path = self.get_valid_fid(fid)?.rel_path.clone();
                let mapped = Self::map_path(&exp, &rel_path);
                let vfs = self.current_vfs();
                let target = {
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    g.readlink(&mapped).map_err(vfs_err_to_errno)?
                };
                if target.len() > u16::MAX as usize
                    || HDR_LEN + 2 + target.len() > self.msize as usize
                {
                    return Err(ENAMETOOLONG);
                }
                let mut w = Writer::new(HDR_LEN + 2 + target.len());
                w.str(&target);
                Ok(w)
            }
            TGETATTR => {
                let fid = r.u32()?;
                let _mask = r.u64()?;
                let (rel_path, open_ino, open_vfs) = {
                    let f = self.get_valid_fid(fid)?;
                    (f.rel_path.clone(), f.open_ino, f.open_vfs.clone())
                };
                let mapped = Self::map_path(&exp, &rel_path);
                let st = if let (Some(ino), Some(vfs)) = (open_ino, open_vfs) {
                    self.check_current_vfs_policy(&vfs, &mapped, false, false)?;
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    g.stat_inode(ino).map_err(vfs_err_to_errno)?
                } else {
                    let vfs = self.current_vfs();
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    g.lstat(&mapped).map_err(vfs_err_to_errno)?
                };
                let fmt = match st.file_type {
                    FileType::Dir => S_IFDIR,
                    FileType::Symlink => S_IFLNK,
                    FileType::File => S_IFREG,
                };
                let (as_, an) = ms_to_sec_nsec(st.atime_ms);
                let (ms, mn) = ms_to_sec_nsec(st.mtime_ms);
                let (cs, cn) = ms_to_sec_nsec(st.ctime_ms);
                let mut w = Writer::new(160);
                w.u64(P9_STATS_BASIC);
                w.qid(&st, &mapped, exp.export_hash);
                w.u32(fmt | (st.mode & 0o7777));
                w.u32(st.uid);
                w.u32(st.gid);
                w.u64(u64::from(st.nlink));
                w.u64(0); // rdev
                w.u64(st.size);
                w.u64(4096);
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
                Ok(w)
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

                let (rel_path, open_ino, open_vfs, unlinked) = {
                    let f = self.get_valid_fid(fid)?;
                    (f.rel_path.clone(), f.open_ino, f.open_vfs.clone(), f.unlinked)
                };
                if (valid & P9_SETATTR_SIZE) != 0 && size > i64::MAX as u64 {
                    return Err(EFBIG);
                }
                let mapped = Self::map_path(&exp, &rel_path);
                if let Some(ref ovfs) = open_vfs {
                    self.check_current_vfs_policy(ovfs, &mapped, true, false)?;
                }
                let vfs = if unlinked {
                    open_vfs.clone().unwrap_or_else(|| self.current_vfs())
                } else {
                    self.current_vfs()
                };
                let mut g = vfs.lock().map_err(|_| EIO)?;

                if open_ino.is_none() {
                    let lst = g.lstat(&mapped).map_err(vfs_err_to_errno)?;
                    if lst.file_type == FileType::Symlink {
                        return Err(EOPNOTSUPP);
                    }
                }

                if (valid & P9_SETATTR_SIZE) != 0 {
                    if let Some(ino) = open_ino
                        && open_vfs.as_ref().is_some_and(|ov| Arc::ptr_eq(&vfs, ov))
                    {
                        g.truncate_inode(ino, size).map_err(vfs_err_to_errno)?;
                    } else {
                        g.truncate(&mapped, size).map_err(vfs_err_to_errno)?;
                    }
                }
                if (valid & P9_SETATTR_MODE) != 0 {
                    match g.chmod(&mapped, mode & 0o7777) {
                        Ok(()) => {}
                        Err(e) if open_ino.is_some() && e.is_code(VfsErrorCode::Enoent) => {}
                        Err(e) => return Err(vfs_err_to_errno(e)),
                    }
                }
                if (valid & (P9_SETATTR_ATIME | P9_SETATTR_MTIME)) != 0 {
                    let now_ms = nanocell_vfs::types::now_ms();
                    let cur = match open_ino {
                        Some(ino) => g.stat_inode(ino).ok(),
                        None => g.lstat(&mapped).ok(),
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
                Ok(Writer::new(HDR_LEN))
            }
            TREADDIR => {
                let fid = r.u32()?;
                let offset = r.u64()? as usize;
                let count = r.u32()? as usize;

                let cached_other_dirs = self
                    .fids
                    .iter()
                    .filter(|(other, st)| **other != fid && st.dir_entries.is_some())
                    .count();
                if cached_other_dirs >= MAX_CACHED_DIR_FIDS {
                    for (other, st) in &mut self.fids {
                        if *other != fid {
                            st.dir_entries = None;
                        }
                    }
                }

                let (rel_path, need_load) = {
                    let f = self.get_valid_fid(fid)?;
                    if !f.is_dir {
                        return Err(ENOTDIR);
                    }
                    (f.rel_path.clone(), offset == 0 || f.dir_entries.is_none())
                };

                if need_load {
                    let mapped = Self::map_path(&exp, &rel_path);
                    let parent_rel = parent_rel(&rel_path);
                    let parent_mapped = Self::map_path(&exp, parent_rel);
                    let vfs = self.current_vfs();
                    let entries = {
                        let mut g = vfs.lock().map_err(|_| EIO)?;
                        let self_st = g.lstat(&mapped).map_err(vfs_err_to_errno)?;
                        let parent_st = g.lstat(&parent_mapped).unwrap_or_else(|_| self_st.clone());
                        let (_, _, self_qid) = stat_to_qid(&self_st, &mapped, exp.export_hash);
                        let (_, _, parent_qid) =
                            stat_to_qid(&parent_st, &parent_mapped, exp.export_hash);
                        let dirents = g.readdir(&mapped).map_err(vfs_err_to_errno)?;
                        let mut out = Vec::with_capacity(dirents.len().saturating_add(2));
                        out.push(DirCacheEntry {
                            name: ".".to_string(),
                            qtype: QTDIR,
                            dtype: DT_DIR,
                            qid_path: self_qid,
                        });
                        out.push(DirCacheEntry {
                            name: "..".to_string(),
                            qtype: QTDIR,
                            dtype: DT_DIR,
                            qid_path: parent_qid,
                        });
                        for dent in dirents.into_iter().take(MAX_READDIR_ENTRIES) {
                            let child_rel = join_rel(&rel_path, &dent.name);
                            let child_mapped = Self::map_path(&exp, &child_rel);
                            let (qtype, dtype) = match dent.file_type {
                                FileType::Dir => (QTDIR, DT_DIR),
                                FileType::Symlink => (QTSYMLINK, DT_LNK),
                                FileType::File => (QTFILE, DT_REG),
                            };
                            let qid_path = compute_qid_path(
                                dent.file_type,
                                dent.ino,
                                &child_mapped,
                                exp.export_hash,
                            );
                            out.push(DirCacheEntry {
                                name: dent.name,
                                qtype,
                                dtype,
                                qid_path,
                            });
                        }
                        out
                    };
                    if let Some(f) = self.fids.get_mut(&fid) {
                        f.dir_entries = Some(entries);
                    }
                }

                let max = count.min((self.msize as usize).saturating_sub(HDR_LEN + 4));
                let mut w = Writer::new(max.min(65_536) + HDR_LEN + 4);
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
                Ok(w)
            }
            TREAD => {
                let fid = r.u32()?;
                let offset = r.u64()?;
                let req_count = r.u32()? as usize;
                let count = req_count.min((self.msize as usize).saturating_sub(HDR_LEN + 4));
                let (rel_path, open_ino, open_vfs) = {
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    if f.is_dir {
                        return Err(EISDIR);
                    }
                    if f.invalidated || !f.can_read {
                        return Err(EBADF);
                    }
                    (f.rel_path.clone(), f.open_ino, f.open_vfs.clone())
                };
                let mut buf = vec![0u8; count];
                let mapped = Self::map_path(&exp, &rel_path);
                let n = if let (Some(ino), Some(vfs)) = (open_ino, open_vfs) {
                    self.check_current_vfs_policy(&vfs, &mapped, false, true)?;
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    g.read_inode_at_into(ino, offset, &mut buf)
                        .map_err(vfs_err_to_errno)?
                } else {
                    let vfs = self.current_vfs();
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    g.read_at_into(&mapped, offset, &mut buf)
                        .map_err(vfs_err_to_errno)?
                };
                let mut w = Writer::new(HDR_LEN + 4 + n);
                w.u32(n as u32);
                w.bytes(&buf[..n]);
                Ok(w)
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
                let (rel_path, open_ino, open_vfs, append) = {
                    let f = self.fids.get(&fid).ok_or(EBADF)?;
                    if f.is_dir {
                        return Err(EISDIR);
                    }
                    if f.invalidated || !f.can_write {
                        return Err(EBADF);
                    }
                    (f.rel_path.clone(), f.open_ino, f.open_vfs.clone(), f.append)
                };
                let mapped = Self::map_path(&exp, &rel_path);
                let n = if let (Some(ino), Some(vfs)) = (open_ino, open_vfs) {
                    self.check_current_vfs_policy(&vfs, &mapped, true, false)?;
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    if append {
                        g.append_inode(ino, data).map_err(vfs_err_to_errno)?
                    } else {
                        g.write_inode_at(ino, offset, data)
                            .map_err(vfs_err_to_errno)?
                    }
                } else {
                    let vfs = self.current_vfs();
                    let mut g = vfs.lock().map_err(|_| EIO)?;
                    if append {
                        g.append_file(&mapped, data).map_err(vfs_err_to_errno)?;
                        data.len()
                    } else {
                        g.write_at(&mapped, offset, data)
                            .map_err(vfs_err_to_errno)?
                    }
                };
                let mut w = Writer::new(16);
                w.u32(n as u32);
                Ok(w)
            }
            TFSYNC => {
                let fid = r.u32()?;
                self.get_valid_fid(fid)?;
                Ok(Writer::new(HDR_LEN))
            }
            TLOCK => {
                let fid = r.u32()?;
                self.get_valid_fid(fid)?;
                let mut w = Writer::new(12);
                w.u8(0); // P9_LOCK_SUCCESS
                Ok(w)
            }
            TGETLOCK => {
                let fid = r.u32()?;
                self.get_valid_fid(fid)?;
                let _ty = r.u8()?;
                let start = r.u64()?;
                let len = r.u64()?;
                let proc_id = r.u32()?;
                let client = r.str()?;
                let mut w = Writer::new(48);
                w.u8(2); // F_UNLCK
                w.u64(start);
                w.u64(len);
                w.u32(proc_id);
                w.str(client);
                Ok(w)
            }
            _ => Err(EOPNOTSUPP),
        }
    }
}

fn fnv1a_64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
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

fn stat_to_qid(st: &VfsStat, mapped_path: &str, export_hash: u64) -> (u8, u32, u64) {
    let qt = match st.file_type {
        FileType::Dir => QTDIR,
        FileType::Symlink => QTSYMLINK,
        FileType::File => QTFILE,
    };
    // version: 0 guarantees Linux v9fs revalidates fresh contents after Core Sandbox/host mutations.
    (
        qt,
        0,
        compute_qid_path(st.file_type, st.ino, mapped_path, export_hash),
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

fn step_rel(base: &str, name: &str) -> std::result::Result<String, u32> {
    if name == ".." {
        Ok(parent_rel(base).to_string())
    } else if name == "." {
        Ok(base.to_string())
    } else {
        validate_component(name)?;
        let next = join_rel(base, name);
        if next.len() > 4096 {
            return Err(ENAMETOOLONG);
        }
        Ok(next)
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
        std::str::from_utf8(b).map_err(|_| EINVAL)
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

    fn qid(&mut self, st: &VfsStat, mapped_path: &str, export_hash: u64) {
        let (qt, ver, path) = stat_to_qid(st, mapped_path, export_hash);
        self.u8(qt);
        self.u32(ver);
        self.u64(path);
    }

    fn finish(mut self, mtype: u8, tag: u16) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_le_bytes());
        self.buf[4] = mtype;
        self.buf[5..7].copy_from_slice(&tag.to_le_bytes());
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(policy)));
        let active = Arc::new(RwLock::new(Arc::clone(&vfs)));
        let exports = Mutex::new(HashMap::new());
        let exp = Arc::new(VfsExportSpec {
            name: "work".to_string(),
            vfs_prefix: "/work".to_string(),
            export_hash: fnv1a_20("/work"),
            attach_claimed: AtomicBool::new(false),
        });
        exports.lock().unwrap().insert("work".to_string(), exp);

        let mut sess = P9ConnSession {
            active_vfs: active,
            vfs_epoch: Arc::new(AtomicU64::new(0)),
            seen_vfs_epoch: 0,
            msize: DEFAULT_MSIZE,
            export: None,
            fids: HashMap::new(),
        };

        // TVERSION
        let mut body = Writer::new(32);
        body.u32(65_536);
        body.str(P9_VERSION);
        let ver_reply = sess.handle(&exports, TVERSION, &body.buf[HDR_LEN..]).unwrap();
        assert!(ver_reply.buf.len() > HDR_LEN);

        // TATTACH fid=1 aname="work"
        let mut attach = Writer::new(32);
        attach.u32(1);
        attach.u32(u32::MAX);
        attach.str("root");
        attach.str("work");
        sess.handle(&exports, TATTACH, &attach.buf[HDR_LEN..])
            .unwrap();

        // TWALK fid=1 -> fid=2 ["secret"] must fail with EACCES
        let mut walk_deny = Writer::new(32);
        walk_deny.u32(1);
        walk_deny.u32(2);
        walk_deny.u16(1);
        walk_deny.str("secret");
        assert_eq!(
            sess.handle(&exports, TWALK, &walk_deny.buf[HDR_LEN..])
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
        sess.handle(&exports, TWALK, &walk_ro.buf[HDR_LEN..])
            .unwrap();

        // TLOPEN write on ro file -> EROFS
        let mut open_w = Writer::new(16);
        open_w.u32(3);
        open_w.u32(1); // O_WRONLY
        assert_eq!(
            sess.handle(&exports, TLOPEN, &open_w.buf[HDR_LEN..]).err(),
            Some(EROFS)
        );

        // TLOPEN read on ro file -> succeeds, TREAD returns "readonly"
        let mut open_r = Writer::new(16);
        open_r.u32(3);
        open_r.u32(0); // O_RDONLY
        sess.handle(&exports, TLOPEN, &open_r.buf[HDR_LEN..])
            .unwrap();

        let mut read_req = Writer::new(32);
        read_req.u32(3);
        read_req.u64(0);
        read_req.u32(64);
        let rd = sess
            .handle(&exports, TREAD, &read_req.buf[HDR_LEN..])
            .unwrap();
        let n = u32::from_le_bytes(rd.buf[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
        assert_eq!(&rd.buf[HDR_LEN + 4..HDR_LEN + 4 + n], b"readonly");

        // TLCREATE under /work (fid=1) -> succeeds and writes into SharedVfs
        let mut create_req = Writer::new(32);
        create_req.u32(1);
        create_req.str("out.txt");
        create_req.u32(2); // O_RDWR
        create_req.u32(0o644);
        sess.handle(&exports, TLCREATE, &create_req.buf[HDR_LEN..])
            .unwrap();

        let mut write_req = Writer::new(32);
        write_req.u32(1);
        write_req.u64(0);
        write_req.u32(5);
        write_req.bytes(b"hello");
        sess.handle(&exports, TWRITE, &write_req.buf[HDR_LEN..])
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
        let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(mem)));
        let active = Arc::new(RwLock::new(Arc::clone(&vfs)));
        let epoch = Arc::new(AtomicU64::new(0));
        let exports = Mutex::new(HashMap::new());
        let exp = Arc::new(VfsExportSpec {
            name: "work".to_string(),
            vfs_prefix: "/work".to_string(),
            export_hash: fnv1a_20("/work"),
            attach_claimed: AtomicBool::new(false),
        });
        exports.lock().unwrap().insert("work".to_string(), exp);

        let mut sess = P9ConnSession {
            active_vfs: active,
            vfs_epoch: epoch,
            seen_vfs_epoch: 0,
            msize: DEFAULT_MSIZE,
            export: None,
            fids: HashMap::new(),
        };

        // Tiny msize rejected with EINVAL.
        let mut bad_ver = Writer::new(32);
        bad_ver.u32(128);
        bad_ver.str(P9_VERSION);
        assert_eq!(
            sess.handle(&exports, TVERSION, &bad_ver.buf[HDR_LEN..]).err(),
            Some(EINVAL)
        );

        let mut attach = Writer::new(32);
        attach.u32(1);
        attach.u32(u32::MAX);
        attach.str("root");
        attach.str("work");
        sess.handle(&exports, TATTACH, &attach.buf[HDR_LEN..])
            .unwrap();

        // Walk symlink -> TLOPEN must return ELOOP instead of following target.
        let mut walk_link = Writer::new(32);
        walk_link.u32(1);
        walk_link.u32(2);
        walk_link.u16(1);
        walk_link.str("escape");
        sess.handle(&exports, TWALK, &walk_link.buf[HDR_LEN..])
            .unwrap();
        let mut open_link = Writer::new(16);
        open_link.u32(2);
        open_link.u32(0);
        assert_eq!(
            sess.handle(&exports, TLOPEN, &open_link.buf[HDR_LEN..]).err(),
            Some(ELOOP)
        );

        // Distinct zero-inode files (Windows OverlayVfs lower files) must not alias qid_path.
        let q1 = compute_qid_path(FileType::File, 0, "/work/a.txt", 7);
        let q2 = compute_qid_path(FileType::File, 0, "/work/b.txt", 7);
        assert_ne!(q1, q2);
    }
}
