use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use nanocell_engine::{OutputChunkCallback, SharedVfs, align_utf8_boundary};
use nanocell_vfs::{
    FileType, MkdirOptions, RmOptions, VfsDirent, VfsError, VfsErrorCode, VfsResult,
    VfsStat, WriteFileOptions, join_path, normalize_path,
};

// ==================== Thread-Scoped Monty Memory Accounting ====================

thread_local! {
    static TRACK_MONTY_ALLOC: Cell<bool> = const { Cell::new(false) };
    static THREAD_MONTY_BYTES: Cell<usize> = const { Cell::new(0) };
}

/// Global allocator wrapper that delegates directly to `System` and tracks live bytes
/// ONLY on threads actively executing a Monty Python sandbox (single TLS boolean check
/// on all other threads, zero cross-thread lock contention).
pub struct MontyTrackingAllocator;

fn saturating_sub_live(sz: usize) {
    let mut cur = monty_types::LIVE_MEMORY.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(sz);
        match monty_types::LIVE_MEMORY.compare_exchange_weak(
            cur,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

unsafe impl GlobalAlloc for MontyTrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && TRACK_MONTY_ALLOC.with(Cell::get) {
            let sz = layout.size();
            monty_types::LIVE_MEMORY.fetch_add(sz, Ordering::Relaxed);
            THREAD_MONTY_BYTES.with(|c| c.set(c.get().saturating_add(sz)));
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if TRACK_MONTY_ALLOC.with(Cell::get) {
            let sz = layout.size();
            saturating_sub_live(sz);
            THREAD_MONTY_BYTES.with(|c| c.set(c.get().saturating_sub(sz)));
        }
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() && TRACK_MONTY_ALLOC.with(Cell::get) {
            let sz = layout.size();
            monty_types::LIVE_MEMORY.fetch_add(sz, Ordering::Relaxed);
            THREAD_MONTY_BYTES.with(|c| c.set(c.get().saturating_add(sz)));
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && TRACK_MONTY_ALLOC.with(Cell::get) {
            let old_sz = layout.size();
            if new_size >= old_sz {
                let diff = new_size - old_sz;
                monty_types::LIVE_MEMORY.fetch_add(diff, Ordering::Relaxed);
                THREAD_MONTY_BYTES.with(|c| c.set(c.get().saturating_add(diff)));
            } else {
                let diff = old_sz - new_size;
                saturating_sub_live(diff);
                THREAD_MONTY_BYTES.with(|c| c.set(c.get().saturating_sub(diff)));
            }
        }
        new_ptr
    }
}

/// RAII guard enabling thread-scoped Monty memory accounting for one execution.
pub struct MontyAllocGuard;

impl MontyAllocGuard {
    pub fn enter() -> Self {
        monty_types::BASELINE_MEMORY.store(0, Ordering::Relaxed);
        THREAD_MONTY_BYTES.with(|c| c.set(0));
        TRACK_MONTY_ALLOC.with(|c| c.set(true));
        Self
    }
}

impl Drop for MontyAllocGuard {
    fn drop(&mut self) {
        TRACK_MONTY_ALLOC.with(|c| c.set(false));
        let residual = THREAD_MONTY_BYTES.with(|c| c.replace(0));
        if residual > 0 {
            saturating_sub_live(residual);
        }
    }
}

// ==================== Lightweight L1 Abort Handle ====================

/// Lightweight atomic abort handle for L1 QuickJS & Monty executions (no Wasmtime Engine needed).
#[napi]
pub struct NativeL1AbortHandle {
    aborted: Arc<AtomicBool>,
}

#[napi]
impl NativeL1AbortHandle {
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            aborted: Arc::new(AtomicBool::new(false)),
        }
    }

    #[napi]
    pub fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
    }

    #[napi]
    pub fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }

    pub(crate) fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.aborted)
    }
}

// ==================== UTF-8 Safe Output Capture ====================

pub struct L1OutputCapture {
    max_bytes: usize,
    buf: Vec<u8>,
    truncated: bool,
    on_chunk: Option<OutputChunkCallback>,
}

impl L1OutputCapture {
    pub fn new(max_bytes: usize, on_chunk: Option<OutputChunkCallback>) -> Self {
        Self {
            max_bytes,
            buf: Vec::new(),
            truncated: false,
            on_chunk,
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Some(cb) = &self.on_chunk {
            cb(data);
        }
        if self.truncated || self.max_bytes == 0 {
            if self.max_bytes == 0 {
                self.truncated = true;
            }
            return;
        }
        let rem = self.max_bytes.saturating_sub(self.buf.len());
        if data.len() <= rem {
            self.buf.extend_from_slice(data);
        } else {
            if rem > 0 {
                let cut = align_utf8_boundary(data, rem);
                self.buf.extend_from_slice(&data[..cut]);
            }
            self.truncated = true;
        }
    }

    pub fn into_parts(self) -> (String, bool) {
        let len = align_utf8_boundary(&self.buf, self.buf.len());
        let text = String::from_utf8_lossy(&self.buf[..len]).into_owned();
        (text, self.truncated)
    }
}

// ==================== Unified L1 VFS Backend ====================

#[napi(object)]
pub struct JsL1VfsRequest {
    /// Operation name: `"readFile"`, `"readTextFile"`, `"writeFile"`, `"appendFile"`,
    /// `"writeAt"`, `"exists"`, `"stat"`, `"lstat"`, `"readdir"`, `"mkdir"`, `"rm"`,
    /// `"unlink"`, `"rmdir"`, `"rename"`, `"symlink"`, `"readlink"`.
    pub op: String,
    pub path: String,
    pub path2: Option<String>,
    pub data: Option<Buffer>,
    pub offset: Option<i64>,
    pub recursive: Option<bool>,
    pub force: Option<bool>,
}

#[napi(object)]
pub struct JsL1VfsResponse {
    pub ok: Option<bool>,
    pub text: Option<String>,
    pub data: Option<Buffer>,
    pub json: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

pub(crate) type JsL1VfsTsfn =
    ThreadsafeFunction<JsL1VfsRequest, JsL1VfsResponse, JsL1VfsRequest, Status, false, true>;

fn parse_vfs_code(code: &str) -> VfsErrorCode {
    match code {
        "ENOENT" => VfsErrorCode::Enoent,
        "EEXIST" => VfsErrorCode::Eexist,
        "EISDIR" => VfsErrorCode::Eisdir,
        "ENOTDIR" => VfsErrorCode::Enotdir,
        "ENOTEMPTY" => VfsErrorCode::Enotempty,
        "EINVAL" => VfsErrorCode::Einval,
        "EACCES" => VfsErrorCode::Eacces,
        "ENOSPC" => VfsErrorCode::Enospc,
        "ELOOP" => VfsErrorCode::Eloop,
        "EROFS" => VfsErrorCode::Erofs,
        "ENAMETOOLONG" => VfsErrorCode::Enametoolong,
        "EFBIG" => VfsErrorCode::Efbig,
        "ENXIO" => VfsErrorCode::Enxio,
        "EBADF" => VfsErrorCode::Ebadf,
        "EPIPE" => VfsErrorCode::Epipe,
        "EINTR" => VfsErrorCode::Eintr,
        _ => VfsErrorCode::Eio,
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct BridgeStat {
    ino: i64,
    #[serde(rename = "type")]
    node_type: String,
    mode: u32,
    size: u64,
    uid: u32,
    gid: u32,
    nlink: u32,
    atime_ms: i64,
    mtime_ms: i64,
    ctime_ms: i64,
    rev: i64,
}

impl From<BridgeStat> for VfsStat {
    fn from(s: BridgeStat) -> Self {
        let file_type = match s.node_type.as_str() {
            "dir" => FileType::Dir,
            "symlink" => FileType::Symlink,
            _ => FileType::File,
        };
        VfsStat {
            ino: s.ino,
            file_type,
            mode: s.mode,
            size: s.size,
            uid: s.uid,
            gid: s.gid,
            nlink: s.nlink,
            atime_ms: s.atime_ms,
            mtime_ms: s.mtime_ms,
            ctime_ms: s.ctime_ms,
            rev: s.rev,
        }
    }
}

#[derive(serde::Deserialize)]
struct BridgeDirent {
    name: String,
    #[serde(rename = "type")]
    node_type: String,
    ino: i64,
}

impl From<BridgeDirent> for VfsDirent {
    fn from(d: BridgeDirent) -> Self {
        let file_type = match d.node_type.as_str() {
            "dir" => FileType::Dir,
            "symlink" => FileType::Symlink,
            _ => FileType::File,
        };
        VfsDirent {
            name: d.name,
            file_type,
            ino: d.ino,
        }
    }
}

#[derive(Clone)]
pub enum L1VfsBackend {
    Native(SharedVfs),
    JsBridge(Arc<JsL1VfsTsfn>),
}

impl L1VfsBackend {
    fn call_js(&self, req: JsL1VfsRequest) -> VfsResult<JsL1VfsResponse> {
        let Self::JsBridge(tsfn) = self else {
            unreachable!()
        };
        let (tx, rx) = mpsc::sync_channel::<Result<JsL1VfsResponse>>(1);
        let status = tsfn.call_with_return_value(
            req,
            ThreadsafeFunctionCallMode::Blocking,
            move |res: Result<JsL1VfsResponse>, _env| {
                let _ = tx.send(res);
                Ok(())
            },
        );
        if status != Status::Ok {
            return Err(VfsError::new(
                VfsErrorCode::Eio,
                format!("JS VFS bridge dispatch failed: {status:?}"),
            ));
        }
        let resp = rx
            .recv()
            .map_err(|_| VfsError::new(VfsErrorCode::Eio, "JS VFS bridge dropped"))?
            .map_err(|e| VfsError::new(VfsErrorCode::Eio, e.to_string()))?;
        if let Some(code) = &resp.error_code {
            return Err(VfsError::new(
                parse_vfs_code(code),
                resp.error_message
                    .clone()
                    .unwrap_or_else(|| code.clone()),
            ));
        }
        Ok(resp)
    }

    pub fn resolve_path(cwd: &str, raw: &str) -> String {
        if raw.starts_with('/') {
            normalize_path(raw).unwrap_or_else(|_| "/".to_string())
        } else {
            join_path(&[cwd, raw]).unwrap_or_else(|_| cwd.to_string())
        }
    }

    pub fn read_file(&self, path: &str) -> VfsResult<Vec<u8>> {
        match self {
            Self::Native(v) => v.lock().unwrap().read_file(path),
            Self::JsBridge(_) => {
                let r = self.call_js(JsL1VfsRequest {
                    op: "readFile".into(),
                    path: path.into(),
                    path2: None,
                    data: None,
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                Ok(r.data.map(|b| b.as_ref().to_vec()).unwrap_or_default())
            }
        }
    }

    pub fn read_text_file(&self, path: &str) -> VfsResult<String> {
        match self {
            Self::Native(v) => v.lock().unwrap().read_text_file(path),
            Self::JsBridge(_) => {
                let r = self.call_js(JsL1VfsRequest {
                    op: "readTextFile".into(),
                    path: path.into(),
                    path2: None,
                    data: None,
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                Ok(r.text.unwrap_or_default())
            }
        }
    }

    pub fn write_file(&self, path: &str, data: &[u8]) -> VfsResult<()> {
        match self {
            Self::Native(v) => {
                v.lock()
                    .unwrap()
                    .write_file(path, data, WriteFileOptions::default())
            }
            Self::JsBridge(_) => {
                self.call_js(JsL1VfsRequest {
                    op: "writeFile".into(),
                    path: path.into(),
                    path2: None,
                    data: Some(Buffer::from(data.to_vec())),
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                Ok(())
            }
        }
    }

    pub fn append_file(&self, path: &str, data: &[u8]) -> VfsResult<()> {
        match self {
            Self::Native(v) => v.lock().unwrap().append_file(path, data),
            Self::JsBridge(_) => {
                self.call_js(JsL1VfsRequest {
                    op: "appendFile".into(),
                    path: path.into(),
                    path2: None,
                    data: Some(Buffer::from(data.to_vec())),
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                Ok(())
            }
        }
    }

    pub fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        match self {
            Self::Native(v) => v.lock().unwrap().write_at(path, offset, data),
            Self::JsBridge(_) => {
                self.call_js(JsL1VfsRequest {
                    op: "writeAt".into(),
                    path: path.into(),
                    path2: None,
                    data: Some(Buffer::from(data.to_vec())),
                    offset: Some(offset as i64),
                    recursive: None,
                    force: None,
                })?;
                Ok(data.len())
            }
        }
    }

    pub fn exists(&self, path: &str) -> VfsResult<bool> {
        match self {
            Self::Native(v) => Ok(v.lock().unwrap().exists(path)),
            Self::JsBridge(_) => {
                let r = self.call_js(JsL1VfsRequest {
                    op: "exists".into(),
                    path: path.into(),
                    path2: None,
                    data: None,
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                Ok(r.ok.unwrap_or(false))
            }
        }
    }

    pub fn stat(&self, path: &str) -> VfsResult<VfsStat> {
        match self {
            Self::Native(v) => v.lock().unwrap().stat(path),
            Self::JsBridge(_) => {
                let r = self.call_js(JsL1VfsRequest {
                    op: "stat".into(),
                    path: path.into(),
                    path2: None,
                    data: None,
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                let raw = r.json.unwrap_or_default();
                let st: BridgeStat = serde_json::from_str(&raw)
                    .map_err(|e| VfsError::new(VfsErrorCode::Eio, e.to_string()))?;
                Ok(st.into())
            }
        }
    }

    pub fn lstat(&self, path: &str) -> VfsResult<VfsStat> {
        match self {
            Self::Native(v) => v.lock().unwrap().lstat(path),
            Self::JsBridge(_) => {
                let r = self.call_js(JsL1VfsRequest {
                    op: "lstat".into(),
                    path: path.into(),
                    path2: None,
                    data: None,
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                let raw = r.json.unwrap_or_default();
                let st: BridgeStat = serde_json::from_str(&raw)
                    .map_err(|e| VfsError::new(VfsErrorCode::Eio, e.to_string()))?;
                Ok(st.into())
            }
        }
    }

    pub fn readdir(&self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        match self {
            Self::Native(v) => v.lock().unwrap().readdir(path),
            Self::JsBridge(_) => {
                let r = self.call_js(JsL1VfsRequest {
                    op: "readdir".into(),
                    path: path.into(),
                    path2: None,
                    data: None,
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                let raw = r.json.unwrap_or_else(|| "[]".into());
                let list: Vec<BridgeDirent> = serde_json::from_str(&raw)
                    .map_err(|e| VfsError::new(VfsErrorCode::Eio, e.to_string()))?;
                Ok(list.into_iter().map(Into::into).collect())
            }
        }
    }

    pub fn mkdir(&self, path: &str, recursive: bool) -> VfsResult<()> {
        match self {
            Self::Native(v) => v.lock().unwrap().mkdir(
                path,
                MkdirOptions {
                    recursive,
                    mode: None,
                },
            ),
            Self::JsBridge(_) => {
                self.call_js(JsL1VfsRequest {
                    op: "mkdir".into(),
                    path: path.into(),
                    path2: None,
                    data: None,
                    offset: None,
                    recursive: Some(recursive),
                    force: None,
                })?;
                Ok(())
            }
        }
    }

    pub fn rm(&self, path: &str, recursive: bool, force: bool) -> VfsResult<()> {
        match self {
            Self::Native(v) => v.lock().unwrap().rm(path, RmOptions { recursive, force }),
            Self::JsBridge(_) => {
                self.call_js(JsL1VfsRequest {
                    op: "rm".into(),
                    path: path.into(),
                    path2: None,
                    data: None,
                    offset: None,
                    recursive: Some(recursive),
                    force: Some(force),
                })?;
                Ok(())
            }
        }
    }

    pub fn unlink(&self, path: &str) -> VfsResult<()> {
        match self {
            Self::Native(v) => v.lock().unwrap().unlink(path),
            Self::JsBridge(_) => {
                self.call_js(JsL1VfsRequest {
                    op: "unlink".into(),
                    path: path.into(),
                    path2: None,
                    data: None,
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                Ok(())
            }
        }
    }

    pub fn rmdir(&self, path: &str) -> VfsResult<()> {
        match self {
            Self::Native(v) => v.lock().unwrap().rmdir(path, false),
            Self::JsBridge(_) => {
                self.call_js(JsL1VfsRequest {
                    op: "rmdir".into(),
                    path: path.into(),
                    path2: None,
                    data: None,
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                Ok(())
            }
        }
    }

    pub fn rename(&self, from: &str, to: &str) -> VfsResult<()> {
        match self {
            Self::Native(v) => v.lock().unwrap().rename(from, to),
            Self::JsBridge(_) => {
                self.call_js(JsL1VfsRequest {
                    op: "rename".into(),
                    path: from.into(),
                    path2: Some(to.into()),
                    data: None,
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                Ok(())
            }
        }
    }

    pub fn symlink(&self, target: &str, link_path: &str) -> VfsResult<()> {
        match self {
            Self::Native(v) => v.lock().unwrap().symlink(target, link_path),
            Self::JsBridge(_) => {
                self.call_js(JsL1VfsRequest {
                    op: "symlink".into(),
                    path: target.into(),
                    path2: Some(link_path.into()),
                    data: None,
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                Ok(())
            }
        }
    }

    pub fn readlink(&self, path: &str) -> VfsResult<String> {
        match self {
            Self::Native(v) => v.lock().unwrap().readlink(path),
            Self::JsBridge(_) => {
                let r = self.call_js(JsL1VfsRequest {
                    op: "readlink".into(),
                    path: path.into(),
                    path2: None,
                    data: None,
                    offset: None,
                    recursive: None,
                    force: None,
                })?;
                Ok(r.text.unwrap_or_default())
            }
        }
    }
}
