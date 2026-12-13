use std::sync::{Arc, Mutex, mpsc};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use nanocell_vfs::{
    DefaultDevicesOptions, VfsError, VfsErrorCode, VfsResult, VirtualDeviceInstance,
    VirtualDeviceOpenFlags, VirtualDeviceRegistry, VirtualDeviceSpec, VirtualDeviceType,
    create_default_device_registry,
};

#[napi(object)]
pub struct JsDeviceCallRequest {
    /// `"open"` | `"read"` | `"write"` | `"close"`
    pub op: String,
    pub path: String,
    pub handle_id: u32,
    pub read: Option<bool>,
    pub write: Option<bool>,
    pub truncate: Option<bool>,
    pub offset: Option<i64>,
    pub max_bytes: Option<u32>,
    pub data: Option<Buffer>,
}

#[napi(object)]
pub struct JsDeviceCallResponse {
    pub handle_id: Option<u32>,
    pub data: Option<Buffer>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

type JsDeviceTsfn =
    ThreadsafeFunction<JsDeviceCallRequest, JsDeviceCallResponse, JsDeviceCallRequest, Status, false, true>;

fn parse_vfs_error_code(code: &str) -> VfsErrorCode {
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

fn call_js_device_sync(tsfn: &JsDeviceTsfn, req: JsDeviceCallRequest) -> VfsResult<JsDeviceCallResponse> {
    let (tx, rx) = mpsc::sync_channel::<Result<JsDeviceCallResponse>>(1);
    let status = tsfn.call_with_return_value(
        req,
        ThreadsafeFunctionCallMode::Blocking,
        move |res: Result<JsDeviceCallResponse>, _env| {
            let _ = tx.send(res);
            Ok(())
        },
    );
    if status != Status::Ok {
        return Err(VfsError::new(
            VfsErrorCode::Eio,
            format!("JS device callback dispatch failed: {status:?}"),
        ));
    }
    let resp = rx
        .recv()
        .map_err(|_| VfsError::new(VfsErrorCode::Eio, "JS device callback dropped"))?
        .map_err(|e| VfsError::new(VfsErrorCode::Eio, e.to_string()))?;
    if let Some(code) = &resp.error_code {
        return Err(VfsError::new(
            parse_vfs_error_code(code),
            resp.error_message
                .clone()
                .unwrap_or_else(|| code.clone()),
        ));
    }
    Ok(resp)
}

struct JsVirtualDeviceInstance {
    path: String,
    handle_id: u32,
    dev_type: VirtualDeviceType,
    tsfn: Arc<JsDeviceTsfn>,
    closed: bool,
}

impl VirtualDeviceInstance for JsVirtualDeviceInstance {
    fn device_type(&self) -> VirtualDeviceType {
        self.dev_type
    }

    fn read_chunk(&mut self, offset: u64, max_bytes: usize) -> VfsResult<Vec<u8>> {
        let resp = call_js_device_sync(
            &self.tsfn,
            JsDeviceCallRequest {
                op: "read".to_string(),
                path: self.path.clone(),
                handle_id: self.handle_id,
                read: None,
                write: None,
                truncate: None,
                offset: Some(offset as i64),
                max_bytes: Some(max_bytes as u32),
                data: None,
            },
        )?;
        Ok(resp.data.map(|b| b.as_ref().to_vec()).unwrap_or_default())
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> VfsResult<()> {
        let _ = call_js_device_sync(
            &self.tsfn,
            JsDeviceCallRequest {
                op: "write".to_string(),
                path: self.path.clone(),
                handle_id: self.handle_id,
                read: None,
                write: None,
                truncate: None,
                offset: None,
                max_bytes: None,
                data: Some(Buffer::from(chunk.to_vec())),
            },
        )?;
        Ok(())
    }

    fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let _ = call_js_device_sync(
            &self.tsfn,
            JsDeviceCallRequest {
                op: "close".to_string(),
                path: self.path.clone(),
                handle_id: self.handle_id,
                read: None,
                write: None,
                truncate: None,
                offset: None,
                max_bytes: None,
                data: None,
            },
        );
    }
}

impl Drop for JsVirtualDeviceInstance {
    fn drop(&mut self) {
        self.close();
    }
}

struct JsVirtualDeviceSpec {
    path: String,
    dev_type: VirtualDeviceType,
    tsfn: Arc<JsDeviceTsfn>,
}

impl VirtualDeviceSpec for JsVirtualDeviceSpec {
    fn device_type(&self) -> VirtualDeviceType {
        self.dev_type
    }

    fn open(&self, flags: VirtualDeviceOpenFlags) -> VfsResult<Box<dyn VirtualDeviceInstance>> {
        let resp = call_js_device_sync(
            &self.tsfn,
            JsDeviceCallRequest {
                op: "open".to_string(),
                path: self.path.clone(),
                handle_id: 0,
                read: Some(flags.read),
                write: Some(flags.write),
                truncate: Some(flags.truncate),
                offset: None,
                max_bytes: None,
                data: None,
            },
        )?;
        let handle_id = resp.handle_id.unwrap_or(0);
        Ok(Box::new(JsVirtualDeviceInstance {
            path: self.path.clone(),
            handle_id,
            dev_type: self.dev_type,
            tsfn: Arc::clone(&self.tsfn),
            closed: false,
        }))
    }
}

/// Rust-resident virtual device registry (`/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`,
/// `/dev/random`, `/dev/tty`) plus optional custom JS devices bridged via `ThreadsafeFunction`.
#[napi]
pub struct NativeDeviceRegistry {
    inner: Mutex<VirtualDeviceRegistry>,
}

impl NativeDeviceRegistry {
    pub(crate) fn snapshot_arc(&self) -> Arc<VirtualDeviceRegistry> {
        Arc::new(self.inner.lock().unwrap().clone())
    }
}

#[napi]
impl NativeDeviceRegistry {
    #[napi(constructor)]
    pub fn new(random_seed: Option<i64>) -> Self {
        let reg = create_default_device_registry(DefaultDevicesOptions {
            random_seed: random_seed.map(|s| s as u64),
        });
        Self {
            inner: Mutex::new(reg),
        }
    }

    #[napi]
    pub fn register_js_device(
        &self,
        device_path: String,
        device_type: String,
        #[napi(ts_arg_type = "(req: JsDeviceCallRequest) => JsDeviceCallResponse")]
        handler: JsDeviceTsfn,
    ) -> Result<()> {
        let dev_type = match device_type.as_str() {
            "fifo" => VirtualDeviceType::Fifo,
            "regular-file" => VirtualDeviceType::RegularFile,
            _ => VirtualDeviceType::CharacterDevice,
        };
        let spec = Arc::new(JsVirtualDeviceSpec {
            path: device_path.clone(),
            dev_type,
            tsfn: Arc::new(handler),
        });
        self.inner
            .lock()
            .unwrap()
            .register(&device_path, spec)
            .map(|_| ())
            .map_err(crate::vfs::vfs_err_to_napi)
    }

    #[napi]
    pub fn unregister(&self, device_path: String) -> Result<bool> {
        self.inner
            .lock()
            .unwrap()
            .unregister(&device_path)
            .map_err(crate::vfs::vfs_err_to_napi)
    }
}
