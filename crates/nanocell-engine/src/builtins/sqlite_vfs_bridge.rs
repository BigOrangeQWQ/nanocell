//! Custom SQLite VFS (`"nanocell_vfs"`) backed directly by Nanocell's `SharedVfs`.
//!
//! Eliminates host `/tmp` staging files completely:
//! - Main database pages are read/written directly via `SharedVfs` (`open_inode` + `read_inode_at_into` /
//!   `write_inode_at` / `truncate_inode`), enforcing `PolicyVfs` and `VfsQuota` natively.
//! - Rollback journals and anonymous temp files live in per-session bounded memory buffers so
//!   queries/transactions never leak `-journal` artifacts into the workspace VFS or touch host disk.
//! - Dynamic extension loading (`xDlOpen`/`xDlSym`) is disabled at the VFS level (`None`).

use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::panic::catch_unwind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nanocell_vfs::{MkdirOptions, VfsErrorCode, WriteFileOptions, dirname, normalize_path};
use rusqlite::ffi;

use crate::fs_p3::SharedVfs;

pub(crate) const NANOCELL_SQLITE_VFS_NAME: &str = "nanocell_vfs";
const TOKEN_PREFIX: &str = "/__nc_tok/";
const DEFAULT_SECTOR_SIZE: c_int = 4096;
const MAX_PATHNAME: c_int = 1024;
/// Julian day offset for Unix epoch (1970-01-01T00:00:00Z) in milliseconds.
const UNIX_EPOCH_JULIAN_MS: i64 = 210_866_760_000_000;

static VFS_REGISTER_ONCE: Once = Once::new();
static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);
static SESSIONS: OnceLock<Mutex<HashMap<u64, Arc<VfsSessionEntry>>>> = OnceLock::new();

struct VfsSessionEntry {
    vfs: SharedVfs,
    main_vfs_path: String,
    max_bytes: u64,
    /// Per-session in-memory storage for rollback journals and named temp sidecar files.
    mem_files: Mutex<HashMap<String, Vec<u8>>>,
}

fn sessions_map() -> &'static Mutex<HashMap<u64, Arc<VfsSessionEntry>>> {
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// RAII handle registering a `SharedVfs` session for a single `sqlite3` invocation.
pub(crate) struct SqliteVfsSession {
    token: u64,
    encoded_path: String,
}

impl SqliteVfsSession {
    pub(crate) fn register(vfs: SharedVfs, vfs_path: &str, max_bytes: u64) -> Self {
        ensure_vfs_registered();
        let norm = normalize_path(vfs_path).unwrap_or_else(|_| vfs_path.to_string());
        let token = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let entry = Arc::new(VfsSessionEntry {
            vfs,
            main_vfs_path: norm.clone(),
            max_bytes,
            mem_files: Mutex::new(HashMap::new()),
        });
        if let Ok(mut map) = sessions_map().lock() {
            map.insert(token, entry);
        }
        let encoded_path = format!("{TOKEN_PREFIX}{token}{norm}");
        Self {
            token,
            encoded_path,
        }
    }

    pub(crate) fn encoded_path(&self) -> &str {
        &self.encoded_path
    }
}

impl Drop for SqliteVfsSession {
    fn drop(&mut self) {
        if let Ok(mut map) = sessions_map().lock() {
            map.remove(&self.token);
        }
    }
}

fn parse_encoded_path(raw: &str) -> Option<(u64, &str)> {
    let rest = raw.strip_prefix(TOKEN_PREFIX)?;
    let slash_idx = rest.find('/')?;
    let tok: u64 = rest[..slash_idx].parse().ok()?;
    let vfs_path = &rest[slash_idx..];
    Some((tok, vfs_path))
}

fn lookup_session(token: u64) -> Option<Arc<VfsSessionEntry>> {
    sessions_map().lock().ok()?.get(&token).cloned()
}

fn map_vfs_err_to_sqlite(code: VfsErrorCode, is_write: bool) -> c_int {
    match code {
        VfsErrorCode::Erofs | VfsErrorCode::Eacces => {
            if is_write {
                ffi::SQLITE_READONLY
            } else {
                ffi::SQLITE_PERM
            }
        }
        VfsErrorCode::Enospc | VfsErrorCode::Efbig => ffi::SQLITE_FULL,
        VfsErrorCode::Enoent => ffi::SQLITE_CANTOPEN,
        _ => {
            if is_write {
                ffi::SQLITE_IOERR_WRITE
            } else {
                ffi::SQLITE_IOERR_READ
            }
        }
    }
}

enum FileBackend {
    MainDb {
        session: Arc<VfsSessionEntry>,
        vfs_path: String,
        inode: Option<i64>,
        readonly: bool,
    },
    NamedMem {
        session: Arc<VfsSessionEntry>,
        key: String,
        delete_on_close: bool,
    },
    AnonMem {
        data: Vec<u8>,
        max_bytes: u64,
    },
}

struct SqliteFileState {
    backend: FileBackend,
    lock_level: c_int,
}

impl SqliteFileState {
    fn close(&mut self) {
        match &mut self.backend {
            FileBackend::MainDb { session, inode, .. } => {
                if let Some(ino) = inode.take()
                    && let Ok(mut g) = session.vfs.lock()
                {
                    g.close_inode(ino);
                }
            }
            FileBackend::NamedMem {
                session,
                key,
                delete_on_close,
            } => {
                if *delete_on_close
                    && let Ok(mut m) = session.mem_files.lock()
                {
                    m.remove(key);
                }
            }
            FileBackend::AnonMem { data, .. } => {
                data.clear();
            }
        }
    }
}

#[repr(C)]
struct NanocellSqliteFile {
    base: ffi::sqlite3_file,
    state: *mut SqliteFileState,
}

static IO_METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 1,
    xClose: Some(io_close),
    xRead: Some(io_read),
    xWrite: Some(io_write),
    xTruncate: Some(io_truncate),
    xSync: Some(io_sync),
    xFileSize: Some(io_file_size),
    xLock: Some(io_lock),
    xUnlock: Some(io_unlock),
    xCheckReservedLock: Some(io_check_reserved_lock),
    xFileControl: Some(io_file_control),
    xSectorSize: Some(io_sector_size),
    xDeviceCharacteristics: Some(io_device_characteristics),
    xShmMap: None,
    xShmLock: None,
    xShmBarrier: None,
    xShmUnmap: None,
    xFetch: None,
    xUnfetch: None,
};

unsafe fn file_state_mut<'a>(p_file: *mut ffi::sqlite3_file) -> Option<&'a mut SqliteFileState> {
    if p_file.is_null() {
        return None;
    }
    let nf = p_file as *mut NanocellSqliteFile;
    let st = unsafe { (*nf).state };
    if st.is_null() {
        None
    } else {
        Some(unsafe { &mut *st })
    }
}

fn read_from_slice(src: &[u8], offset: u64, dst: &mut [u8]) -> c_int {
    let Ok(off) = usize::try_from(offset) else {
        dst.fill(0);
        return ffi::SQLITE_IOERR_SHORT_READ;
    };
    if off >= src.len() {
        dst.fill(0);
        return ffi::SQLITE_IOERR_SHORT_READ;
    }
    let avail = (src.len() - off).min(dst.len());
    dst[..avail].copy_from_slice(&src[off..off + avail]);
    if avail < dst.len() {
        dst[avail..].fill(0);
        ffi::SQLITE_IOERR_SHORT_READ
    } else {
        ffi::SQLITE_OK
    }
}

fn write_to_vec(buf: &mut Vec<u8>, offset: u64, src: &[u8], max_bytes: u64) -> c_int {
    let Some(end_u64) = offset.checked_add(src.len() as u64) else {
        return ffi::SQLITE_FULL;
    };
    if end_u64 > max_bytes {
        return ffi::SQLITE_FULL;
    }
    let Ok(off) = usize::try_from(offset) else {
        return ffi::SQLITE_FULL;
    };
    let Ok(end) = usize::try_from(end_u64) else {
        return ffi::SQLITE_FULL;
    };
    if end > buf.len() {
        if buf.try_reserve(end - buf.len()).is_err() {
            return ffi::SQLITE_NOMEM;
        }
        buf.resize(end, 0);
    }
    buf[off..end].copy_from_slice(src);
    ffi::SQLITE_OK
}

unsafe extern "C" fn io_close(p_file: *mut ffi::sqlite3_file) -> c_int {
    catch_unwind(|| {
        if p_file.is_null() {
            return ffi::SQLITE_OK;
        }
        let nf = p_file as *mut NanocellSqliteFile;
        let ptr = unsafe { (*nf).state };
        unsafe { (*nf).state = std::ptr::null_mut() };
        if !ptr.is_null() {
            let mut boxed = unsafe { Box::from_raw(ptr) };
            boxed.close();
        }
        ffi::SQLITE_OK
    })
    .unwrap_or(ffi::SQLITE_IOERR_CLOSE)
}

unsafe extern "C" fn io_read(
    p_file: *mut ffi::sqlite3_file,
    z_buf: *mut c_void,
    i_amt: c_int,
    i_ofst: ffi::sqlite3_int64,
) -> c_int {
    catch_unwind(|| {
        if i_amt < 0 || i_ofst < 0 || z_buf.is_null() {
            return ffi::SQLITE_IOERR_READ;
        }
        let len = i_amt as usize;
        if len == 0 {
            return ffi::SQLITE_OK;
        }
        let dst = unsafe { std::slice::from_raw_parts_mut(z_buf as *mut u8, len) };
        let Some(state) = (unsafe { file_state_mut(p_file) }) else {
            dst.fill(0);
            return ffi::SQLITE_IOERR_READ;
        };
        let offset = i_ofst as u64;

        match &mut state.backend {
            FileBackend::MainDb {
                session,
                vfs_path,
                inode,
                ..
            } => {
                let Ok(mut vfs) = session.vfs.lock() else {
                    dst.fill(0);
                    return ffi::SQLITE_IOERR_READ;
                };
                let res = if let Some(ino) = *inode {
                    vfs.read_inode_at_into(ino, offset, dst)
                } else {
                    vfs.read_at_into(vfs_path, offset, dst)
                };
                match res {
                    Ok(n) => {
                        if n < len {
                            dst[n..].fill(0);
                            ffi::SQLITE_IOERR_SHORT_READ
                        } else {
                            ffi::SQLITE_OK
                        }
                    }
                    Err(e) => {
                        dst.fill(0);
                        map_vfs_err_to_sqlite(e.code, false)
                    }
                }
            }
            FileBackend::NamedMem { session, key, .. } => {
                let Ok(map) = session.mem_files.lock() else {
                    dst.fill(0);
                    return ffi::SQLITE_IOERR_READ;
                };
                match map.get(key) {
                    Some(buf) => read_from_slice(buf, offset, dst),
                    None => {
                        dst.fill(0);
                        ffi::SQLITE_IOERR_SHORT_READ
                    }
                }
            }
            FileBackend::AnonMem { data, .. } => read_from_slice(data, offset, dst),
        }
    })
    .unwrap_or(ffi::SQLITE_IOERR_READ)
}

unsafe extern "C" fn io_write(
    p_file: *mut ffi::sqlite3_file,
    z_buf: *const c_void,
    i_amt: c_int,
    i_ofst: ffi::sqlite3_int64,
) -> c_int {
    catch_unwind(|| {
        if i_amt < 0 || i_ofst < 0 || (i_amt > 0 && z_buf.is_null()) {
            return ffi::SQLITE_IOERR_WRITE;
        }
        let len = i_amt as usize;
        if len == 0 {
            return ffi::SQLITE_OK;
        }
        let src = unsafe { std::slice::from_raw_parts(z_buf as *const u8, len) };
        let Some(state) = (unsafe { file_state_mut(p_file) }) else {
            return ffi::SQLITE_IOERR_WRITE;
        };
        let offset = i_ofst as u64;

        match &mut state.backend {
            FileBackend::MainDb {
                session,
                vfs_path,
                inode,
                readonly,
            } => {
                if *readonly {
                    return ffi::SQLITE_READONLY;
                }
                let Some(end) = offset.checked_add(len as u64) else {
                    return ffi::SQLITE_FULL;
                };
                if end > session.max_bytes {
                    return ffi::SQLITE_FULL;
                }
                let Ok(mut vfs) = session.vfs.lock() else {
                    return ffi::SQLITE_IOERR_WRITE;
                };
                let res = if let Some(ino) = *inode {
                    vfs.write_inode_at(ino, offset, src)
                } else {
                    vfs.write_at(vfs_path, offset, src)
                };
                match res {
                    Ok(_) => ffi::SQLITE_OK,
                    Err(e) => map_vfs_err_to_sqlite(e.code, true),
                }
            }
            FileBackend::NamedMem { session, key, .. } => {
                let Ok(mut map) = session.mem_files.lock() else {
                    return ffi::SQLITE_IOERR_WRITE;
                };
                let buf = map.entry(key.clone()).or_default();
                write_to_vec(buf, offset, src, session.max_bytes)
            }
            FileBackend::AnonMem { data, max_bytes } => {
                write_to_vec(data, offset, src, *max_bytes)
            }
        }
    })
    .unwrap_or(ffi::SQLITE_IOERR_WRITE)
}

unsafe extern "C" fn io_truncate(
    p_file: *mut ffi::sqlite3_file,
    size: ffi::sqlite3_int64,
) -> c_int {
    catch_unwind(|| {
        if size < 0 {
            return ffi::SQLITE_IOERR_TRUNCATE;
        }
        let target = size as u64;
        let Some(state) = (unsafe { file_state_mut(p_file) }) else {
            return ffi::SQLITE_IOERR_TRUNCATE;
        };
        match &mut state.backend {
            FileBackend::MainDb {
                session,
                vfs_path,
                inode,
                readonly,
            } => {
                if *readonly {
                    return ffi::SQLITE_READONLY;
                }
                if target > session.max_bytes {
                    return ffi::SQLITE_FULL;
                }
                let Ok(mut vfs) = session.vfs.lock() else {
                    return ffi::SQLITE_IOERR_TRUNCATE;
                };
                let res = if let Some(ino) = *inode {
                    vfs.truncate_inode(ino, target)
                } else {
                    vfs.truncate(vfs_path, target)
                };
                match res {
                    Ok(()) => ffi::SQLITE_OK,
                    Err(e) => map_vfs_err_to_sqlite(e.code, true),
                }
            }
            FileBackend::NamedMem { session, key, .. } => {
                let Ok(mut map) = session.mem_files.lock() else {
                    return ffi::SQLITE_IOERR_TRUNCATE;
                };
                if let Some(buf) = map.get_mut(key) {
                    buf.truncate(target as usize);
                }
                ffi::SQLITE_OK
            }
            FileBackend::AnonMem { data, .. } => {
                data.truncate(target as usize);
                ffi::SQLITE_OK
            }
        }
    })
    .unwrap_or(ffi::SQLITE_IOERR_TRUNCATE)
}

unsafe extern "C" fn io_sync(_p_file: *mut ffi::sqlite3_file, _flags: c_int) -> c_int {
    ffi::SQLITE_OK
}

unsafe extern "C" fn io_file_size(
    p_file: *mut ffi::sqlite3_file,
    p_size: *mut ffi::sqlite3_int64,
) -> c_int {
    catch_unwind(|| {
        if p_size.is_null() {
            return ffi::SQLITE_IOERR_FSTAT;
        }
        let Some(state) = (unsafe { file_state_mut(p_file) }) else {
            return ffi::SQLITE_IOERR_FSTAT;
        };
        let sz: Result<u64, c_int> = match &mut state.backend {
            FileBackend::MainDb {
                session,
                vfs_path,
                inode,
                ..
            } => {
                let Ok(mut vfs) = session.vfs.lock() else {
                    return ffi::SQLITE_IOERR_FSTAT;
                };
                let res = if let Some(ino) = *inode {
                    vfs.stat_inode(ino)
                } else {
                    vfs.stat(vfs_path)
                };
                res.map(|st| st.size)
                    .map_err(|e| map_vfs_err_to_sqlite(e.code, false))
            }
            FileBackend::NamedMem { session, key, .. } => {
                let Ok(map) = session.mem_files.lock() else {
                    return ffi::SQLITE_IOERR_FSTAT;
                };
                Ok(map.get(key).map(|b| b.len() as u64).unwrap_or(0))
            }
            FileBackend::AnonMem { data, .. } => Ok(data.len() as u64),
        };
        match sz {
            Ok(s) => {
                unsafe { *p_size = s as ffi::sqlite3_int64 };
                ffi::SQLITE_OK
            }
            Err(rc) => rc,
        }
    })
    .unwrap_or(ffi::SQLITE_IOERR_FSTAT)
}

unsafe extern "C" fn io_lock(p_file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    catch_unwind(|| {
        if let Some(state) = unsafe { file_state_mut(p_file) } {
            state.lock_level = level;
        }
        ffi::SQLITE_OK
    })
    .unwrap_or(ffi::SQLITE_IOERR_LOCK)
}

unsafe extern "C" fn io_unlock(p_file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    catch_unwind(|| {
        if let Some(state) = unsafe { file_state_mut(p_file) } {
            state.lock_level = level;
        }
        ffi::SQLITE_OK
    })
    .unwrap_or(ffi::SQLITE_IOERR_UNLOCK)
}

unsafe extern "C" fn io_check_reserved_lock(
    _p_file: *mut ffi::sqlite3_file,
    p_res_out: *mut c_int,
) -> c_int {
    if !p_res_out.is_null() {
        unsafe { *p_res_out = 0 };
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn io_file_control(
    _p_file: *mut ffi::sqlite3_file,
    op: c_int,
    _p_arg: *mut c_void,
) -> c_int {
    match op {
        ffi::SQLITE_FCNTL_SIZE_HINT | ffi::SQLITE_FCNTL_CHUNK_SIZE | ffi::SQLITE_FCNTL_SYNC => {
            ffi::SQLITE_OK
        }
        _ => ffi::SQLITE_NOTFOUND,
    }
}

unsafe extern "C" fn io_sector_size(_p_file: *mut ffi::sqlite3_file) -> c_int {
    DEFAULT_SECTOR_SIZE
}

unsafe extern "C" fn io_device_characteristics(_p_file: *mut ffi::sqlite3_file) -> c_int {
    ffi::SQLITE_IOCAP_UNDELETABLE_WHEN_OPEN
        | ffi::SQLITE_IOCAP_SAFE_APPEND
        | ffi::SQLITE_IOCAP_SEQUENTIAL
}

unsafe extern "C" fn vfs_open(
    _p_vfs: *mut ffi::sqlite3_vfs,
    z_name: ffi::sqlite3_filename,
    p_file: *mut ffi::sqlite3_file,
    flags: c_int,
    p_out_flags: *mut c_int,
) -> c_int {
    catch_unwind(|| {
        if p_file.is_null() {
            return ffi::SQLITE_CANTOPEN;
        }
        let nf = p_file as *mut NanocellSqliteFile;
        unsafe {
            (*nf).base.pMethods = std::ptr::null();
            (*nf).state = std::ptr::null_mut();
        }

        // Anonymous temporary file (`z_name == NULL`): keep strictly in bounded RAM.
        if z_name.is_null() {
            let state = SqliteFileState {
                backend: FileBackend::AnonMem {
                    data: Vec::new(),
                    max_bytes: 32 * 1024 * 1024,
                },
                lock_level: ffi::SQLITE_LOCK_NONE,
            };
            unsafe {
                (*nf).base.pMethods = &IO_METHODS;
                (*nf).state = Box::into_raw(Box::new(state));
                if !p_out_flags.is_null() {
                    *p_out_flags = flags;
                }
            }
            return ffi::SQLITE_OK;
        }

        let Ok(raw_name) = (unsafe { CStr::from_ptr(z_name) }).to_str() else {
            return ffi::SQLITE_CANTOPEN;
        };
        let Some((token, vfs_path_raw)) = parse_encoded_path(raw_name) else {
            return ffi::SQLITE_CANTOPEN;
        };
        let Some(session) = lookup_session(token) else {
            return ffi::SQLITE_CANTOPEN;
        };
        let vfs_path = normalize_path(vfs_path_raw).unwrap_or_else(|_| vfs_path_raw.to_string());

        let is_main_db = (flags & ffi::SQLITE_OPEN_MAIN_DB) != 0
            && vfs_path == session.main_vfs_path;

        if !is_main_db {
            // Journals, subjournals, transient temp DBs: store in per-session bounded memory.
            let delete_on_close = (flags & ffi::SQLITE_OPEN_DELETEONCLOSE) != 0;
            if let Ok(mut map) = session.mem_files.lock() {
                if (flags & ffi::SQLITE_OPEN_CREATE) != 0 {
                    map.entry(vfs_path.clone()).or_default();
                } else if !map.contains_key(&vfs_path) {
                    return ffi::SQLITE_CANTOPEN;
                }
            } else {
                return ffi::SQLITE_CANTOPEN;
            }
            let state = SqliteFileState {
                backend: FileBackend::NamedMem {
                    session,
                    key: vfs_path,
                    delete_on_close,
                },
                lock_level: ffi::SQLITE_LOCK_NONE,
            };
            unsafe {
                (*nf).base.pMethods = &IO_METHODS;
                (*nf).state = Box::into_raw(Box::new(state));
                if !p_out_flags.is_null() {
                    *p_out_flags = flags;
                }
            }
            return ffi::SQLITE_OK;
        }

        // Main DB backed directly by `SharedVfs`.
        let want_ro = (flags & ffi::SQLITE_OPEN_READONLY) != 0;
        let want_create = (flags & ffi::SQLITE_OPEN_CREATE) != 0;
        let mut effective_ro = want_ro;

        let inode = {
            let Ok(mut vfs) = session.vfs.lock() else {
                return ffi::SQLITE_CANTOPEN;
            };
            if !vfs.exists(&vfs_path) {
                if want_ro || !want_create {
                    return ffi::SQLITE_CANTOPEN;
                }
                if let Ok(parent) = dirname(&vfs_path)
                    && parent != "/"
                {
                    let _ = vfs.mkdir(
                        &parent,
                        MkdirOptions {
                            recursive: true,
                            mode: None,
                        },
                    );
                }
                if let Err(e) = vfs.write_file(
                    &vfs_path,
                    &[],
                    WriteFileOptions {
                        recursive: true,
                        mode: None,
                    },
                ) {
                    return map_vfs_err_to_sqlite(e.code, true);
                }
            }
            if vfs.supports_inode() {
                match vfs.open_inode(&vfs_path, true) {
                    Ok(ino) => Some(ino),
                    Err(e) => return map_vfs_err_to_sqlite(e.code, false),
                }
            } else {
                if let Err(e) = vfs.stat(&vfs_path) {
                    return map_vfs_err_to_sqlite(e.code, false);
                }
                None
            }
        };

        // If caller opened RW, verify whether this is a read-only mount/policy path lazily on write;
        // if caller explicitly passed READONLY, mark readonly up front.
        if want_ro {
            effective_ro = true;
        }
        let state = SqliteFileState {
            backend: FileBackend::MainDb {
                session,
                vfs_path,
                inode,
                readonly: effective_ro,
            },
            lock_level: ffi::SQLITE_LOCK_NONE,
        };
        unsafe {
            (*nf).base.pMethods = &IO_METHODS;
            (*nf).state = Box::into_raw(Box::new(state));
            if !p_out_flags.is_null() {
                *p_out_flags = if effective_ro {
                    (flags & !ffi::SQLITE_OPEN_READWRITE) | ffi::SQLITE_OPEN_READONLY
                } else {
                    flags
                };
            }
        }
        ffi::SQLITE_OK
    })
    .unwrap_or(ffi::SQLITE_CANTOPEN)
}

unsafe extern "C" fn vfs_delete(
    _p_vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    _sync_dir: c_int,
) -> c_int {
    catch_unwind(|| {
        if z_name.is_null() {
            return ffi::SQLITE_IOERR_DELETE_NOENT;
        }
        let Ok(raw_name) = (unsafe { CStr::from_ptr(z_name) }).to_str() else {
            return ffi::SQLITE_IOERR_DELETE;
        };
        let Some((token, vfs_path_raw)) = parse_encoded_path(raw_name) else {
            return ffi::SQLITE_IOERR_DELETE_NOENT;
        };
        let Some(session) = lookup_session(token) else {
            return ffi::SQLITE_IOERR_DELETE_NOENT;
        };
        let vfs_path = normalize_path(vfs_path_raw).unwrap_or_else(|_| vfs_path_raw.to_string());
        if vfs_path != session.main_vfs_path {
            let Ok(mut map) = session.mem_files.lock() else {
                return ffi::SQLITE_IOERR_DELETE;
            };
            return if map.remove(&vfs_path).is_some() {
                ffi::SQLITE_OK
            } else {
                ffi::SQLITE_IOERR_DELETE_NOENT
            };
        }
        let Ok(mut vfs) = session.vfs.lock() else {
            return ffi::SQLITE_IOERR_DELETE;
        };
        match vfs.unlink(&vfs_path) {
            Ok(()) => ffi::SQLITE_OK,
            Err(e) if e.is_code(VfsErrorCode::Enoent) => ffi::SQLITE_IOERR_DELETE_NOENT,
            Err(_) => ffi::SQLITE_IOERR_DELETE,
        }
    })
    .unwrap_or(ffi::SQLITE_IOERR_DELETE)
}

unsafe extern "C" fn vfs_access(
    _p_vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    _flags: c_int,
    p_res_out: *mut c_int,
) -> c_int {
    catch_unwind(|| {
        if p_res_out.is_null() {
            return ffi::SQLITE_IOERR_ACCESS;
        }
        unsafe { *p_res_out = 0 };
        if z_name.is_null() {
            return ffi::SQLITE_OK;
        }
        let Ok(raw_name) = (unsafe { CStr::from_ptr(z_name) }).to_str() else {
            return ffi::SQLITE_OK;
        };
        let Some((token, vfs_path_raw)) = parse_encoded_path(raw_name) else {
            return ffi::SQLITE_OK;
        };
        let Some(session) = lookup_session(token) else {
            return ffi::SQLITE_OK;
        };
        let vfs_path = normalize_path(vfs_path_raw).unwrap_or_else(|_| vfs_path_raw.to_string());
        let exists = if vfs_path != session.main_vfs_path {
            session
                .mem_files
                .lock()
                .map(|m| m.contains_key(&vfs_path))
                .unwrap_or(false)
        } else {
            session
                .vfs
                .lock()
                .map(|mut v| v.exists(&vfs_path))
                .unwrap_or(false)
        };
        unsafe { *p_res_out = if exists { 1 } else { 0 } };
        ffi::SQLITE_OK
    })
    .unwrap_or(ffi::SQLITE_IOERR_ACCESS)
}

unsafe extern "C" fn vfs_full_pathname(
    _p_vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    n_out: c_int,
    z_out: *mut c_char,
) -> c_int {
    catch_unwind(|| {
        if z_name.is_null() || z_out.is_null() || n_out <= 0 {
            return ffi::SQLITE_CANTOPEN;
        }
        let Ok(raw_name) = (unsafe { CStr::from_ptr(z_name) }).to_str() else {
            return ffi::SQLITE_CANTOPEN;
        };
        let out_str = if let Some((tok, vfs_path)) = parse_encoded_path(raw_name) {
            let norm = normalize_path(vfs_path).unwrap_or_else(|_| vfs_path.to_string());
            format!("{TOKEN_PREFIX}{tok}{norm}")
        } else {
            raw_name.to_string()
        };
        let bytes = out_str.as_bytes();
        if bytes.len() + 1 > n_out as usize {
            return ffi::SQLITE_CANTOPEN;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), z_out as *mut u8, bytes.len());
            *(z_out.add(bytes.len())) = 0;
        }
        ffi::SQLITE_OK
    })
    .unwrap_or(ffi::SQLITE_CANTOPEN)
}

unsafe extern "C" fn vfs_randomness(
    _p_vfs: *mut ffi::sqlite3_vfs,
    n_byte: c_int,
    z_out: *mut c_char,
) -> c_int {
    catch_unwind(|| {
        if n_byte <= 0 || z_out.is_null() {
            return 0;
        }
        let slice = unsafe { std::slice::from_raw_parts_mut(z_out as *mut u8, n_byte as usize) };
        let _ = getrandom::fill(slice);
        n_byte
    })
    .unwrap_or(0)
}

unsafe extern "C" fn vfs_sleep(_p_vfs: *mut ffi::sqlite3_vfs, microseconds: c_int) -> c_int {
    if microseconds > 0 {
        std::thread::sleep(Duration::from_micros(microseconds as u64));
    }
    microseconds.max(0)
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

unsafe extern "C" fn vfs_current_time(_p_vfs: *mut ffi::sqlite3_vfs, pr_now: *mut f64) -> c_int {
    if !pr_now.is_null() {
        let ms = current_unix_ms();
        unsafe { *pr_now = (ms as f64) / 86_400_000.0 + 2_440_587.5 };
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn vfs_current_time_int64(
    _p_vfs: *mut ffi::sqlite3_vfs,
    pi_now: *mut ffi::sqlite3_int64,
) -> c_int {
    if !pi_now.is_null() {
        let ms = current_unix_ms();
        unsafe { *pi_now = UNIX_EPOCH_JULIAN_MS.saturating_add(ms) };
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn vfs_get_last_error(
    _p_vfs: *mut ffi::sqlite3_vfs,
    n_buf: c_int,
    z_buf: *mut c_char,
) -> c_int {
    if n_buf > 0 && !z_buf.is_null() {
        unsafe { *z_buf = 0 };
    }
    0
}

pub(crate) fn ensure_vfs_registered() {
    VFS_REGISTER_ONCE.call_once(|| {
        let vfs = Box::new(ffi::sqlite3_vfs {
            iVersion: 2,
            szOsFile: std::mem::size_of::<NanocellSqliteFile>() as c_int,
            mxPathname: MAX_PATHNAME,
            pNext: std::ptr::null_mut(),
            zName: c"nanocell_vfs".as_ptr(),
            pAppData: std::ptr::null_mut(),
            xOpen: Some(vfs_open),
            xDelete: Some(vfs_delete),
            xAccess: Some(vfs_access),
            xFullPathname: Some(vfs_full_pathname),
            xDlOpen: None,
            xDlError: None,
            xDlSym: None,
            xDlClose: None,
            xRandomness: Some(vfs_randomness),
            xSleep: Some(vfs_sleep),
            xCurrentTime: Some(vfs_current_time),
            xGetLastError: Some(vfs_get_last_error),
            xCurrentTimeInt64: Some(vfs_current_time_int64),
            xSetSystemCall: None,
            xGetSystemCall: None,
            xNextSystemCall: None,
        });
        let raw = Box::into_raw(vfs);
        // SAFETY: `raw` is leaked for process lifetime and never unregistered; `makeDflt = 0`
        // ensures only connections explicitly passing `"nanocell_vfs"` use it.
        unsafe {
            let _ = ffi::sqlite3_vfs_register(raw, 0);
        }
    });
}
