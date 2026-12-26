use std::sync::{Arc, RwLock};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use nanocell_vfs::{
    DefaultDevicesOptions, VfsResult, VirtualDeviceInstance, VirtualDeviceOpenFlags,
    VirtualDeviceRegistry, VirtualDeviceSpec, VirtualDeviceType, create_default_device_registry,
};

use crate::in_process::call_js_vfs_tsfn_sync;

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

impl JsDeviceCallRequest {
    fn new(op: &str, path: &str, handle_id: u32) -> Self {
        Self {
            op: op.to_string(),
            path: path.to_string(),
            handle_id,
            read: None,
            write: None,
            truncate: None,
            offset: None,
            max_bytes: None,
            data: None,
        }
    }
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

fn call_js_device_sync(tsfn: &JsDeviceTsfn, req: JsDeviceCallRequest) -> VfsResult<JsDeviceCallResponse> {
    call_js_vfs_tsfn_sync(tsfn, req, "JS device callback", |r| {
        (r.error_code.as_deref(), r.error_message.as_deref())
    })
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
        let mut req = JsDeviceCallRequest::new("read", &self.path, self.handle_id);
        req.offset = Some(offset as i64);
        req.max_bytes = Some(max_bytes as u32);
        let resp = call_js_device_sync(&self.tsfn, req)?;
        Ok(resp.data.map(|b| b.as_ref().to_vec()).unwrap_or_default())
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> VfsResult<()> {
        let mut req = JsDeviceCallRequest::new("write", &self.path, self.handle_id);
        req.data = Some(Buffer::from(chunk.to_vec()));
        call_js_device_sync(&self.tsfn, req)?;
        Ok(())
    }

    fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        // Fire-and-forget via NonBlocking so dropping/closing on any thread (including the V8
        // main event-loop thread) can never deadlock waiting on a synchronous TSFN reply.
        let _ = self.tsfn.call(
            JsDeviceCallRequest::new("close", &self.path, self.handle_id),
            ThreadsafeFunctionCallMode::NonBlocking,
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
        let mut req = JsDeviceCallRequest::new("open", &self.path, 0);
        req.read = Some(flags.read);
        req.write = Some(flags.write);
        req.truncate = Some(flags.truncate);
        let resp = call_js_device_sync(&self.tsfn, req)?;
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
    inner: RwLock<Arc<VirtualDeviceRegistry>>,
}

impl NativeDeviceRegistry {
    pub(crate) fn snapshot_arc(&self) -> Arc<VirtualDeviceRegistry> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&guard)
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
            inner: RwLock::new(Arc::new(reg)),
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
        let mut guard = self
            .inner
            .write()
            .map_err(|_| Error::new(Status::GenericFailure, "device registry lock poisoned"))?;
        Arc::make_mut(&mut *guard)
            .register(&device_path, spec)
            .map(|_| ())
            .map_err(crate::vfs::vfs_err_to_napi)
    }

    #[napi]
    pub fn unregister(&self, device_path: String) -> Result<bool> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| Error::new(Status::GenericFailure, "device registry lock poisoned"))?;
        Arc::make_mut(&mut *guard)
            .unregister(&device_path)
            .map_err(crate::vfs::vfs_err_to_napi)
    }

    /// Deterministically drop all registered devices (including JS `ThreadsafeFunction` handlers).
    #[napi]
    pub fn close(&self) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = Arc::new(VirtualDeviceRegistry::new());
        }
    }
}
