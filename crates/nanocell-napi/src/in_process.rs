use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock, mpsc};

use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;
use nanocell_core::{
    InProcessVfsOps, NetworkPolicy, PtcJsonParseOptions, PtcRenderedCatalog, PtcToolHandler,
    PtcToolRequest, PtcToolResponse, PtcToolSpec, PtcUsageSnapshot, PtcUsageTracker,
    ScriptAbortHandle, SharedVfsInProcessAdapter,
    generate_ptc_tool_files as core_generate_ptc_tool_files, generate_python_stubs,
    generate_typescript_stubs, parse_ptc_tools_json as core_parse_ptc_tools_json,
};
use nanocell_vfs::{FileType, VfsDirent, VfsError, VfsErrorCode, VfsResult, VfsStat};

use crate::ptc::NativePtcRegistry;
use crate::vfs::NativeVfs;

pub(crate) const DEFAULT_PTC_TOOLS_DISPLAY_DIR: &str = "~/nanocell/tools";

pub(crate) fn normalize_display_tools_dir(dir: Option<&str>) -> &str {
    dir.filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_PTC_TOOLS_DISPLAY_DIR)
}

pub(crate) fn is_python_language(language: &str) -> bool {
    language.eq_ignore_ascii_case("py") || language.eq_ignore_ascii_case("python")
}

pub(crate) fn render_catalog_all(
    catalog: &PtcRenderedCatalog,
    language: &str,
    usage: &PtcUsageSnapshot,
    full: bool,
) -> String {
    if is_python_language(language) {
        catalog.render_py_all_with_mode(usage, full)
    } else {
        catalog.render_ts_all_with_mode(usage, full)
    }
}

pub(crate) fn render_catalog_namespace(
    catalog: &PtcRenderedCatalog,
    namespace: &str,
    language: &str,
) -> String {
    let usage = PtcUsageSnapshot::default();
    if is_python_language(language) {
        catalog.lookup_py_list(Some(namespace), &usage)
    } else {
        catalog.lookup_ts_list(Some(namespace), &usage)
    }
}

/// Define a N-API script execution result object (`JsQuickJsExecResult` / `JsMontyExecResult`)
/// and its lossless `From<CoreResult>` mapping without duplicating struct fields or conversions.
macro_rules! define_js_script_exec_result {
    ($js_name:ident, $core_type:ty) => {
        #[napi(object)]
        pub struct $js_name {
            pub exit_code: i32,
            pub value_json: Option<String>,
            pub error: Option<String>,
            pub stdout: String,
            pub stderr: String,
            pub stdout_truncated: bool,
            pub stderr_truncated: bool,
            pub timed_out: bool,
            pub aborted: bool,
            pub duration_ms: f64,
            pub network_blocked_count: u32,
            pub network_blocked_targets: Vec<String>,
            pub escalation_hint: Option<String>,
        }

        impl From<$core_type> for $js_name {
            fn from(res: $core_type) -> Self {
                Self {
                    exit_code: res.exit_code,
                    value_json: res.value_json,
                    error: res.error,
                    stdout: res.stdout,
                    stderr: res.stderr,
                    stdout_truncated: res.stdout_truncated,
                    stderr_truncated: res.stderr_truncated,
                    timed_out: res.timed_out,
                    aborted: res.aborted,
                    duration_ms: res.duration_ms,
                    network_blocked_count: res.network_blocked_count as u32,
                    network_blocked_targets: res.network_blocked_targets,
                    escalation_hint: res.escalation_hint.map(|h| h.as_str().to_string()),
                }
            }
        }
    };
}

pub(crate) use define_js_script_exec_result;

/// Lightweight atomic abort handle for in-process QuickJS & Monty script executions.
#[napi]
pub struct NativeScriptAbortHandle {
    inner: ScriptAbortHandle,
}

#[napi]
impl NativeScriptAbortHandle {
    #[napi(constructor)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            inner: ScriptAbortHandle::new(),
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

    pub(crate) fn inner(&self) -> ScriptAbortHandle {
        self.inner.clone()
    }
}

#[napi(object)]
pub struct JsInProcessVfsRequest {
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
pub struct JsInProcessVfsResponse {
    pub ok: Option<bool>,
    pub text: Option<String>,
    pub data: Option<Buffer>,
    pub json: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

pub(crate) type JsInProcessVfsTsfn = ThreadsafeFunction<
    JsInProcessVfsRequest,
    JsInProcessVfsResponse,
    JsInProcessVfsRequest,
    Status,
    false,
    true,
>;

pub(crate) fn parse_vfs_code(code: &str) -> VfsErrorCode {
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

pub(crate) fn call_js_vfs_tsfn_sync<Req, Resp>(
    tsfn: &ThreadsafeFunction<Req, Resp, Req, Status, false, true>,
    req: Req,
    label: &str,
    extract_error: impl FnOnce(&Resp) -> (Option<&str>, Option<&str>),
) -> VfsResult<Resp>
where
    Req: 'static + Send + ToNapiValue,
    Resp: 'static + Send + FromNapiValue,
{
    let (tx, rx) = mpsc::sync_channel::<Result<Resp>>(1);
    let status = tsfn.call_with_return_value(
        req,
        ThreadsafeFunctionCallMode::Blocking,
        move |res: Result<Resp>, _env| {
            let _ = tx.send(res);
            Ok(())
        },
    );
    if status != Status::Ok {
        return Err(VfsError::new(
            VfsErrorCode::Eio,
            format!("{label} dispatch failed: {status:?}"),
        ));
    }
    let resp = rx
        .recv()
        .map_err(|_| VfsError::new(VfsErrorCode::Eio, format!("{label} dropped")))?
        .map_err(|e| VfsError::new(VfsErrorCode::Eio, e.to_string()))?;
    let (error_code, error_message) = extract_error(&resp);
    if let Some(code) = error_code {
        return Err(VfsError::new(
            parse_vfs_code(code),
            error_message.unwrap_or(code).to_string(),
        ));
    }
    Ok(resp)
}

/// Bridges synchronous JS VFS callbacks (`JsInProcessVfsTsfn`) into `nanocell_core::InProcessVfsOps`.
struct JsBridgeInProcessVfs(Arc<JsInProcessVfsTsfn>);

impl JsBridgeInProcessVfs {
    fn call_js(&self, req: JsInProcessVfsRequest) -> VfsResult<JsInProcessVfsResponse> {
        call_js_vfs_tsfn_sync(&self.0, req, "JS VFS bridge", |r| {
            (r.error_code.as_deref(), r.error_message.as_deref())
        })
    }

    fn simple_req(op: &str, path: &str) -> JsInProcessVfsRequest {
        JsInProcessVfsRequest {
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

impl InProcessVfsOps for JsBridgeInProcessVfs {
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

pub(crate) fn build_in_process_vfs(
    native_vfs: Option<&NativeVfs>,
    vfs_bridge: Option<JsInProcessVfsTsfn>,
    fn_name: &str,
) -> Result<Arc<dyn InProcessVfsOps>> {
    if let Some(nv) = native_vfs {
        Ok(Arc::new(SharedVfsInProcessAdapter(nv.shared())))
    } else if let Some(bridge) = vfs_bridge {
        Ok(Arc::new(JsBridgeInProcessVfs(Arc::new(bridge))))
    } else {
        Err(Error::new(
            Status::InvalidArg,
            format!("{fn_name} requires either a NativeVfs handle or a vfsBridge callback"),
        ))
    }
}

#[napi(object)]
#[derive(Clone)]
pub struct JsPtcToolSpec {
    pub name: String,
    pub namespace: Option<String>,
    pub namespace_description: Option<String>,
    pub description: Option<String>,
    pub parameters_schema_json: Option<String>,
    pub output_schema_json: Option<String>,
    pub returns_binary: Option<bool>,
    pub max_binary_input_bytes: Option<u32>,
    pub preset: Option<bool>,
}

#[napi(object)]
pub struct JsPtcToolRequest {
    pub tool: String,
    pub namespace: String,
    pub name: String,
    pub args_json: String,
    pub binary_input: Option<Buffer>,
    pub cwd: String,
}

#[napi(object)]
pub struct JsPtcToolResponse {
    pub ok: bool,
    pub kind: Option<String>,
    pub data_json: Option<String>,
    pub text: Option<String>,
    pub binary: Option<Buffer>,
    pub media_type: Option<String>,
    pub error: Option<String>,
}

pub(crate) type JsPtcTsfn = ThreadsafeFunction<
    JsPtcToolRequest,
    Promise<Option<JsPtcToolResponse>>,
    JsPtcToolRequest,
    Status,
    false,
>;

pub(crate) fn js_specs_to_core(specs: Vec<JsPtcToolSpec>) -> Result<Vec<PtcToolSpec>> {
    let mut out = Vec::with_capacity(specs.len());
    for s in specs {
        let parameters_schema = match s.parameters_schema_json.as_deref() {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str::<serde_json::Value>(raw)
                .map_err(|e| {
                    Error::new(
                        Status::InvalidArg,
                        format!("Invalid parametersSchemaJson for PTC tool '{}': {e}", s.name),
                    )
                })?,
            _ => serde_json::json!({ "type": "object", "properties": {} }),
        };
        let output_schema = match s.output_schema_json.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                Some(serde_json::from_str::<serde_json::Value>(raw).map_err(|e| {
                    Error::new(
                        Status::InvalidArg,
                        format!("Invalid outputSchemaJson for PTC tool '{}': {e}", s.name),
                    )
                })?)
            }
            _ => None,
        };
        out.push(PtcToolSpec {
            name: s.name,
            namespace: s.namespace,
            namespace_description: s.namespace_description,
            description: s.description.unwrap_or_default(),
            parameters_schema,
            output_schema,
            returns_binary: s.returns_binary.unwrap_or(false),
            max_binary_input_bytes: s.max_binary_input_bytes.map(|n| n as usize),
            preset: s.preset.unwrap_or(false),
        });
    }
    Ok(out)
}

pub(crate) fn parse_usage_tracker(usage_json: Option<&str>) -> Result<Option<Arc<PtcUsageTracker>>> {
    match usage_json {
        Some(raw) if !raw.trim().is_empty() => {
            let snap: PtcUsageSnapshot = serde_json::from_str(raw).map_err(|e| {
                Error::new(
                    Status::InvalidArg,
                    format!("Invalid ptcUsageJson snapshot: {e}"),
                )
            })?;
            Ok(Some(Arc::new(PtcUsageTracker::from_snapshot(snap))))
        }
        _ => Ok(None),
    }
}

pub(crate) struct ResolvedPtcExecInputs {
    pub catalog: Option<Arc<PtcRenderedCatalog>>,
    pub usage: Option<Arc<PtcUsageTracker>>,
    pub record_usage_on_dispatch: bool,
}

pub(crate) fn resolve_ptc_exec_inputs(
    native_ptc: Option<&NativePtcRegistry>,
    ptc_tool_names: Option<Vec<String>>,
    ptc_specs: Option<Vec<JsPtcToolSpec>>,
    ptc_usage_json: Option<&str>,
    display_tools_dir: &str,
) -> Result<ResolvedPtcExecInputs> {
    if let Some(reg) = native_ptc {
        let inner = reg.inner();
        Ok(ResolvedPtcExecInputs {
            catalog: Some(inner.rendered_catalog(display_tools_dir)),
            usage: Some(inner.usage_tracker()),
            record_usage_on_dispatch: false,
        })
    } else {
        let specs: Vec<PtcToolSpec> = match ptc_specs {
            Some(raw) if !raw.is_empty() => js_specs_to_core(raw)?,
            _ => ptc_tool_names
                .unwrap_or_default()
                .into_iter()
                .map(|name| PtcToolSpec {
                    name,
                    ..PtcToolSpec::default()
                })
                .collect(),
        };
        let catalog = if specs.is_empty() {
            None
        } else {
            Some(Arc::new(PtcRenderedCatalog::build(&specs, display_tools_dir)))
        };
        let usage = parse_usage_tracker(ptc_usage_json)?;
        Ok(ResolvedPtcExecInputs {
            catalog,
            usage,
            record_usage_on_dispatch: true,
        })
    }
}

const NETWORK_POLICY_CACHE_CAP: usize = 16;
const NETWORK_POLICY_CACHE_MAX_JSON_BYTES: usize = 16 * 1024;

fn network_policy_cache() -> &'static RwLock<Vec<(String, Arc<NetworkPolicy>)>> {
    static CACHE: OnceLock<RwLock<Vec<(String, Arc<NetworkPolicy>)>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(Vec::with_capacity(NETWORK_POLICY_CACHE_CAP)))
}

pub(crate) fn parse_network_policy_json(
    raw: Option<&str>,
) -> Result<Option<Arc<NetworkPolicy>>> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    // Fast path: reuse parsed `Arc<NetworkPolicy>` when consecutive exec calls pass the
    // exact same `networkPolicyJson` string (zero JSON re-parse, zero heap allocation).
    if trimmed.len() <= NETWORK_POLICY_CACHE_MAX_JSON_BYTES
        && let Ok(guard) = network_policy_cache().read()
        && let Some((_, policy)) = guard.iter().rev().find(|(k, _)| k.as_str() == trimmed)
    {
        return Ok(Some(Arc::clone(policy)));
    }

    let parsed = serde_json::from_str::<NetworkPolicy>(trimmed).map_err(|e| {
        Error::new(
            Status::InvalidArg,
            format!("Invalid networkPolicyJson: {e}"),
        )
    })?;
    let arc = Arc::new(parsed);

    if trimmed.len() <= NETWORK_POLICY_CACHE_MAX_JSON_BYTES
        && let Ok(mut guard) = network_policy_cache().write()
    {
        if !guard.iter().any(|(k, _)| k.as_str() == trimmed) {
            if guard.len() >= NETWORK_POLICY_CACHE_CAP {
                guard.remove(0);
            }
            guard.push((trimmed.to_string(), Arc::clone(&arc)));
        }
    }

    Ok(Some(arc))
}

pub(crate) fn make_ptc_handler(tsfn: Option<JsPtcTsfn>) -> Option<PtcToolHandler> {
    tsfn.map(|f| {
        let f = Arc::new(f);
        let handler: PtcToolHandler = Arc::new(move |req: PtcToolRequest| {
            let f = Arc::clone(&f);
            Box::pin(async move {
                let args_json =
                    serde_json::to_string(&req.args).unwrap_or_else(|_| "{}".to_string());
                let js_req = JsPtcToolRequest {
                    tool: req.tool,
                    namespace: req.namespace,
                    name: req.name,
                    args_json,
                    binary_input: req.binary_input.map(Buffer::from),
                    cwd: req.cwd,
                };
                let promise = match f.call_async(js_req).await {
                    Ok(p) => p,
                    Err(e) => {
                        return Some(PtcToolResponse::err(format!(
                            "PTC host callback dispatch failed: {e}"
                        )));
                    }
                };
                let resp_opt = match promise.await {
                    Ok(r) => r,
                    Err(e) => {
                        return Some(PtcToolResponse::err(e.reason));
                    }
                };
                resp_opt.map(|resp| {
                    if !resp.ok {
                        return PtcToolResponse::err(
                            resp.error
                                .or(resp.text)
                                .unwrap_or_else(|| "PTC tool error".to_string()),
                        );
                    }
                    let kind = resp.kind.as_deref().unwrap_or("");
                    if kind == "binary" || (kind.is_empty() && resp.binary.is_some()) {
                        let data = resp
                            .binary
                            .map(|b| b.as_ref().to_vec())
                            .unwrap_or_default();
                        let media_type = resp
                            .media_type
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| "application/octet-stream".to_string());
                        return PtcToolResponse::ok_binary(media_type, data);
                    }
                    if kind == "text"
                        || (kind.is_empty() && resp.data_json.is_none() && resp.text.is_some())
                    {
                        return PtcToolResponse::ok_text(resp.text.unwrap_or_default());
                    }
                    let raw = resp.data_json.as_deref().unwrap_or("null");
                    match serde_json::from_str::<serde_json::Value>(raw) {
                        Ok(v) => PtcToolResponse::ok_json(v),
                        Err(e) => PtcToolResponse::err(format!(
                            "PTC host tool returned invalid JSON: {e}"
                        )),
                    }
                })
            })
        });
        handler
    })
}

/// Generate TypeScript (`"ts"`) or Python (`"py"`) ambient stubs from PTC tool declarations.
#[napi]
pub fn generate_ptc_stubs(specs: Vec<JsPtcToolSpec>, language: String) -> Result<String> {
    let core_specs = js_specs_to_core(specs)?;
    if is_python_language(&language) {
        Ok(generate_python_stubs(&core_specs))
    } else {
        Ok(generate_typescript_stubs(&core_specs))
    }
}

/// Generate the virtual `<homeDir>/nanocell/tools` file map (`index.d.ts`, `__init__.pyi`,
/// and per-namespace `<namespace>.d.ts` + `<namespace>.pyi` declarations).
#[napi]
pub fn generate_ptc_tool_files(specs: Vec<JsPtcToolSpec>) -> Result<HashMap<String, String>> {
    let core_specs = js_specs_to_core(specs)?;
    Ok(core_generate_ptc_tool_files(&core_specs)
        .into_iter()
        .collect())
}

pub(crate) fn core_spec_to_js(s: PtcToolSpec) -> JsPtcToolSpec {
    JsPtcToolSpec {
        name: s.name,
        namespace: s.namespace,
        namespace_description: s.namespace_description,
        description: if s.description.is_empty() {
            None
        } else {
            Some(s.description)
        },
        parameters_schema_json: Some(s.parameters_schema.to_string()),
        output_schema_json: s.output_schema.map(|v| v.to_string()),
        returns_binary: Some(s.returns_binary),
        max_binary_input_bytes: s.max_binary_input_bytes.and_then(|v| u32::try_from(v).ok()),
        preset: Some(s.preset),
    }
}

/// Parse multi-format JSON tool & MCP definitions (OpenAI, Anthropic, MCP server/tool, Nanocell)
/// into normalized `JsPtcToolSpec` descriptors.
#[napi]
pub fn parse_ptc_tools_json(
    raw_json: String,
    default_namespace: Option<String>,
    default_namespace_description: Option<String>,
    preset: Option<bool>,
) -> Result<Vec<JsPtcToolSpec>> {
    let parsed = core_parse_ptc_tools_json(
        &raw_json,
        &PtcJsonParseOptions {
            default_namespace,
            default_namespace_description,
            preset: preset.unwrap_or(false),
        },
    )
    .map_err(|e| Error::new(Status::InvalidArg, e))?;
    Ok(parsed.into_iter().map(core_spec_to_js).collect())
}

/// Render `ptc.all()` output (`"ts"` or `"py"`) given specs and optional usage snapshot JSON.
/// Pass `full = true` to expand every namespace and every tool without progressive-disclosure truncation.
#[napi]
pub fn render_ptc_all(
    specs: Vec<JsPtcToolSpec>,
    language: String,
    usage_json: Option<String>,
    display_tools_dir: Option<String>,
    full: Option<bool>,
) -> Result<String> {
    let core_specs = js_specs_to_core(specs)?;
    let dir = normalize_display_tools_dir(display_tools_dir.as_deref());
    let catalog = PtcRenderedCatalog::build(&core_specs, dir);
    let usage = match usage_json.as_deref() {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str::<PtcUsageSnapshot>(raw)
            .map_err(|e| Error::new(Status::InvalidArg, format!("Invalid usageJson: {e}")))?,
        _ => PtcUsageSnapshot::default(),
    };
    Ok(render_catalog_all(
        &catalog,
        &language,
        &usage,
        full.unwrap_or(false),
    ))
}

/// Render `ptc.list(namespace)` output (`"ts"` or `"py"`) for a single namespace.
#[napi]
pub fn render_ptc_namespace(
    specs: Vec<JsPtcToolSpec>,
    namespace: String,
    language: String,
    display_tools_dir: Option<String>,
) -> Result<String> {
    let core_specs = js_specs_to_core(specs)?;
    let dir = normalize_display_tools_dir(display_tools_dir.as_deref());
    let catalog = PtcRenderedCatalog::build(&core_specs, dir);
    Ok(render_catalog_namespace(&catalog, &namespace, &language))
}

/// Return the built-in read-only stdlib files (relative to `/usr/lib/nanocell`) for
/// mounting into the sandbox VFS (`py/*` for Monty, `js/*` for QuickJS).
#[napi]
pub fn get_builtin_stdlib_files() -> HashMap<String, String> {
    nanocell_core::builtin_stdlib_file_map()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monty::JsMontyExecResult;
    use crate::quickjs::JsQuickJsExecResult;
    use nanocell_core::{MontyExecResult, QuickJsExecResult};
    use nanocell_engine::EscalationHint;

    fn sample_js_spec(name: &str, ns: Option<&str>) -> JsPtcToolSpec {
        JsPtcToolSpec {
            name: name.to_string(),
            namespace: ns.map(str::to_string),
            namespace_description: None,
            description: Some(format!("Tool {name}")),
            parameters_schema_json: Some(r#"{"type":"object","properties":{}}"#.to_string()),
            output_schema_json: None,
            returns_binary: Some(false),
            max_binary_input_bytes: None,
            preset: Some(false),
        }
    }

    #[test]
    fn normalize_display_dir_defaults_on_empty_or_whitespace() {
        assert_eq!(normalize_display_tools_dir(None), DEFAULT_PTC_TOOLS_DISPLAY_DIR);
        assert_eq!(normalize_display_tools_dir(Some("")), DEFAULT_PTC_TOOLS_DISPLAY_DIR);
        assert_eq!(
            normalize_display_tools_dir(Some("   ")),
            DEFAULT_PTC_TOOLS_DISPLAY_DIR
        );
        assert_eq!(
            normalize_display_tools_dir(Some("/custom/tools")),
            "/custom/tools"
        );
    }

    #[test]
    fn resolve_ptc_exec_inputs_reuses_cached_catalog_arc() {
        let reg = NativePtcRegistry::new(None, None);
        reg.upsert_specs(vec![
            sample_js_spec("search", Some("github")),
            sample_js_spec("echo", None),
        ])
        .unwrap();

        let first =
            resolve_ptc_exec_inputs(Some(&reg), None, None, None, "~/nanocell/tools").unwrap();
        let second =
            resolve_ptc_exec_inputs(Some(&reg), None, None, None, "~/nanocell/tools").unwrap();

        let c1 = first.catalog.expect("catalog should be cached");
        let c2 = second.catalog.expect("catalog should be cached");
        assert!(Arc::ptr_eq(&c1, &c2), "expected O(1) Arc reuse across execs");
        assert!(!first.record_usage_on_dispatch);

        // Mutating specs invalidates cache and produces a fresh catalog Arc
        reg.upsert_specs(vec![sample_js_spec("ping", Some("net"))])
            .unwrap();
        let third =
            resolve_ptc_exec_inputs(Some(&reg), None, None, None, "~/nanocell/tools").unwrap();
        let c3 = third.catalog.expect("rebuilt catalog");
        assert!(!Arc::ptr_eq(&c1, &c3));
    }

    #[test]
    fn resolve_ptc_exec_inputs_legacy_fallback_handles_names_specs_and_empty() {
        let empty =
            resolve_ptc_exec_inputs(None, None, None, None, "~/nanocell/tools").unwrap();
        assert!(empty.catalog.is_none());
        assert!(empty.record_usage_on_dispatch);

        let from_names = resolve_ptc_exec_inputs(
            None,
            Some(vec!["echo".to_string()]),
            Some(Vec::new()),
            None,
            "~/nanocell/tools",
        )
        .unwrap();
        let cat = from_names.catalog.expect("catalog from tool names");
        assert_eq!(cat.specs.len(), 1);
        assert_eq!(cat.specs[0].name, "echo");
    }

    #[test]
    fn registry_render_matches_standalone_render_for_ts_and_py() {
        let specs = vec![
            sample_js_spec("search", Some("github")),
            sample_js_spec("echo", None),
        ];
        let reg = NativePtcRegistry::new(None, None);
        reg.upsert_specs(specs.clone()).unwrap();

        for lang in ["ts", "py"] {
            assert_eq!(
                reg.render_all(lang.into(), None, Some(true)),
                render_ptc_all(specs.clone(), lang.into(), None, None, Some(true)).unwrap()
            );
            assert_eq!(
                reg.render_namespace("github".into(), lang.into(), None),
                render_ptc_namespace(specs.clone(), "github".into(), lang.into(), None).unwrap()
            );
        }
    }

    #[test]
    fn script_exec_result_macro_maps_all_fields_losslessly() {
        let qjs = QuickJsExecResult {
            exit_code: 2,
            value_json: Some("42".into()),
            error: Some("boom".into()),
            stdout: "out".into(),
            stderr: "err".into(),
            stdout_truncated: true,
            stderr_truncated: false,
            timed_out: false,
            aborted: true,
            duration_ms: 12.5,
            network_blocked_count: 3,
            network_blocked_targets: vec!["example.com".into()],
            escalation_hint: Some(EscalationHint::QuickjsUnsupported),
        };
        let js_qjs: JsQuickJsExecResult = qjs.into();
        assert_eq!(js_qjs.exit_code, 2);
        assert_eq!(js_qjs.value_json.as_deref(), Some("42"));
        assert_eq!(js_qjs.error.as_deref(), Some("boom"));
        assert!(js_qjs.stdout_truncated);
        assert!(js_qjs.aborted);
        assert_eq!(js_qjs.network_blocked_count, 3);
        assert_eq!(
            js_qjs.escalation_hint.as_deref(),
            Some(EscalationHint::QuickjsUnsupported.as_str())
        );

        let py = MontyExecResult {
            exit_code: 0,
            value_json: Some("\"ok\"".into()),
            error: None,
            stdout: "hello".into(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            aborted: false,
            duration_ms: 3.25,
            network_blocked_count: 0,
            network_blocked_targets: Vec::new(),
            escalation_hint: None,
        };
        let js_py: JsMontyExecResult = py.into();
        assert_eq!(js_py.exit_code, 0);
        assert_eq!(js_py.value_json.as_deref(), Some("\"ok\""));
        assert_eq!(js_py.stdout, "hello");
        assert!(js_py.escalation_hint.is_none());
    }

    #[test]
    fn parse_network_policy_json_caches_identical_policies_and_rejects_invalid() {
        assert!(parse_network_policy_json(None).unwrap().is_none());
        assert!(parse_network_policy_json(Some("   ")).unwrap().is_none());

        let raw = r#"{"allowNetwork":true,"blockPrivateNetworks":true,"allowDomains":["example.com"]}"#;
        let first = parse_network_policy_json(Some(raw))
            .unwrap()
            .expect("first parse");
        let second = parse_network_policy_json(Some(raw))
            .unwrap()
            .expect("cached parse");
        assert!(
            Arc::ptr_eq(&first, &second),
            "repeated identical networkPolicyJson must reuse cached Arc<NetworkPolicy>"
        );

        let err = parse_network_policy_json(Some("{not valid json")).unwrap_err();
        assert_eq!(err.status, Status::InvalidArg);
    }
}
