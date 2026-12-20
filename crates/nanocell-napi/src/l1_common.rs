use std::sync::{Arc, mpsc};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use nanocell_core::{L1AbortHandle, L1VfsOps, SharedVfsL1Adapter};
use nanocell_vfs::{FileType, VfsDirent, VfsError, VfsErrorCode, VfsResult, VfsStat};

use crate::vfs::NativeVfs;

/// Lightweight atomic abort handle for L1 QuickJS & Monty executions (no Wasmtime Engine needed).
#[napi]
pub struct NativeL1AbortHandle {
    inner: L1AbortHandle,
}

#[napi]
impl NativeL1AbortHandle {
    #[napi(constructor)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            inner: L1AbortHandle::new(),
        }
    }

    #[napi]
    pub fn abort(&self) {
        self.inner.abort();
    }

    #[napi]
    pub fn is_aborted(&self) -> bool {
        self.inner.is_aborted()
    }

    pub(crate) fn inner(&self) -> L1AbortHandle {
        self.inner.clone()
    }
}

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

/// Bridges synchronous JS VFS callbacks (`JsL1VfsTsfn`) into `nanocell_core::L1VfsOps`.
struct JsBridgeL1Vfs(Arc<JsL1VfsTsfn>);

impl JsBridgeL1Vfs {
    fn call_js(&self, req: JsL1VfsRequest) -> VfsResult<JsL1VfsResponse> {
        let (tx, rx) = mpsc::sync_channel::<Result<JsL1VfsResponse>>(1);
        let status = self.0.call_with_return_value(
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
                resp.error_message.clone().unwrap_or_else(|| code.clone()),
            ));
        }
        Ok(resp)
    }

    fn simple_req(op: &str, path: &str) -> JsL1VfsRequest {
        JsL1VfsRequest {
            op: op.into(),
            path: path.into(),
            path2: None,
            data: None,
            offset: None,
            recursive: None,
            force: None,
        }
    }
}

impl L1VfsOps for JsBridgeL1Vfs {
    fn read_file(&self, path: &str) -> VfsResult<Vec<u8>> {
        let r = self.call_js(Self::simple_req("readFile", path))?;
        Ok(r.data.map(|b| b.as_ref().to_vec()).unwrap_or_default())
    }

    fn read_text_file(&self, path: &str) -> VfsResult<String> {
        let r = self.call_js(Self::simple_req("readTextFile", path))?;
        Ok(r.text.unwrap_or_default())
    }

    fn write_file(&self, path: &str, data: &[u8]) -> VfsResult<()> {
        let mut req = Self::simple_req("writeFile", path);
        req.data = Some(Buffer::from(data.to_vec()));
        self.call_js(req)?;
        Ok(())
    }

    fn append_file(&self, path: &str, data: &[u8]) -> VfsResult<()> {
        let mut req = Self::simple_req("appendFile", path);
        req.data = Some(Buffer::from(data.to_vec()));
        self.call_js(req)?;
        Ok(())
    }

    fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let mut req = Self::simple_req("writeAt", path);
        req.data = Some(Buffer::from(data.to_vec()));
        req.offset = Some(offset as i64);
        self.call_js(req)?;
        Ok(data.len())
    }

    fn exists(&self, path: &str) -> VfsResult<bool> {
        let r = self.call_js(Self::simple_req("exists", path))?;
        Ok(r.ok.unwrap_or(false))
    }

    fn stat(&self, path: &str) -> VfsResult<VfsStat> {
        let r = self.call_js(Self::simple_req("stat", path))?;
        let raw = r.json.unwrap_or_default();
        let st: BridgeStat = serde_json::from_str(&raw)
            .map_err(|e| VfsError::new(VfsErrorCode::Eio, e.to_string()))?;
        Ok(st.into())
    }

    fn lstat(&self, path: &str) -> VfsResult<VfsStat> {
        let r = self.call_js(Self::simple_req("lstat", path))?;
        let raw = r.json.unwrap_or_default();
        let st: BridgeStat = serde_json::from_str(&raw)
            .map_err(|e| VfsError::new(VfsErrorCode::Eio, e.to_string()))?;
        Ok(st.into())
    }

    fn readdir(&self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        let r = self.call_js(Self::simple_req("readdir", path))?;
        let raw = r.json.unwrap_or_else(|| "[]".into());
        let list: Vec<BridgeDirent> = serde_json::from_str(&raw)
            .map_err(|e| VfsError::new(VfsErrorCode::Eio, e.to_string()))?;
        Ok(list.into_iter().map(Into::into).collect())
    }

    fn mkdir(&self, path: &str, recursive: bool) -> VfsResult<()> {
        let mut req = Self::simple_req("mkdir", path);
        req.recursive = Some(recursive);
        self.call_js(req)?;
        Ok(())
    }

    fn rm(&self, path: &str, recursive: bool, force: bool) -> VfsResult<()> {
        let mut req = Self::simple_req("rm", path);
        req.recursive = Some(recursive);
        req.force = Some(force);
        self.call_js(req)?;
        Ok(())
    }

    fn unlink(&self, path: &str) -> VfsResult<()> {
        self.call_js(Self::simple_req("unlink", path))?;
        Ok(())
    }

    fn rmdir(&self, path: &str) -> VfsResult<()> {
        self.call_js(Self::simple_req("rmdir", path))?;
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> VfsResult<()> {
        let mut req = Self::simple_req("rename", from);
        req.path2 = Some(to.into());
        self.call_js(req)?;
        Ok(())
    }

    fn symlink(&self, target: &str, link_path: &str) -> VfsResult<()> {
        let mut req = Self::simple_req("symlink", target);
        req.path2 = Some(link_path.into());
        self.call_js(req)?;
        Ok(())
    }

    fn readlink(&self, path: &str) -> VfsResult<String> {
        let r = self.call_js(Self::simple_req("readlink", path))?;
        Ok(r.text.unwrap_or_default())
    }
}

pub(crate) fn build_l1_vfs(
    native_vfs: Option<&NativeVfs>,
    vfs_bridge: Option<JsL1VfsTsfn>,
    fn_name: &str,
) -> Result<Arc<dyn L1VfsOps>> {
    if let Some(nv) = native_vfs {
        Ok(Arc::new(SharedVfsL1Adapter(nv.shared())))
    } else if let Some(bridge) = vfs_bridge {
        Ok(Arc::new(JsBridgeL1Vfs(Arc::new(bridge))))
    } else {
        Err(Error::new(
            Status::InvalidArg,
            format!("{fn_name} requires either a NativeVfs handle or a vfsBridge callback"),
        ))
    }
}
