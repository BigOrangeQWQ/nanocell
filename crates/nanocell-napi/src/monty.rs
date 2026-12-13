use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use monty::{MontyRun, RunProgress};
use monty_types::{
    CompileOptions, ExcType, ExtFunctionResult, FileMode, ModuleRead, MontyException,
    MontyFileHandle, MontyObject, NameLookupResult, ObjectRef, OsFunctionCall, PrintWriter,
    PrintWriterCallback, ResourceLimits, ResourceTracker, dir_stat, file_stat, find_module_file,
    scan::{EntryInfo, Listing, ScanReply, ScanSource, collect_scan},
    symlink_stat,
    unstable::{self as monty_unstable, MontyNode},
};
use napi::bindgen_prelude::*;
use napi::threadsafe_function::ThreadsafeFunctionCallMode;
use napi_derive::napi;
use nanocell_engine::{HostCommandHandler, HostCommandRequest, HostCommandResponse};
use nanocell_vfs::{FileType, VfsError, VfsErrorCode};

use crate::engine::{
    JsChunkTsfn, JsHostCmdTsfn, make_batched_chunk_callback, make_host_handler,
};
use crate::l1_common::{
    JsL1VfsTsfn, L1OutputCapture, L1VfsBackend, MontyAllocGuard, NativeL1AbortHandle,
};
use crate::vfs::NativeVfs;

const DEFAULT_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;
const DEFAULT_MAX_RECURSION_DEPTH: usize = 500;

#[napi(object, object_to_js = false)]
pub struct JsMontyExecOptions {
    pub cwd: Option<String>,
    pub script_name: Option<String>,
    pub env: Option<HashMap<String, String>>,
    pub stdin: Option<String>,
    pub argv: Option<Vec<String>>,
    pub inputs_json: Option<String>,
    pub tool_names: Option<Vec<String>>,
    pub timeout_ms: Option<u32>,
    pub memory_limit_bytes: Option<u32>,
    pub max_recursion_depth: Option<u32>,
    pub max_output_bytes: Option<u32>,
    #[napi(ts_type = "(chunk: Buffer) => void")]
    pub on_stdout_chunk: Option<JsChunkTsfn>,
    #[napi(ts_type = "(chunk: Buffer) => void")]
    pub on_stderr_chunk: Option<JsChunkTsfn>,
    #[napi(
        ts_type = "(req: JsHostCommandRequest) => Promise<JsHostCommandResponse | null | undefined>"
    )]
    pub host_handler: Option<JsHostCmdTsfn>,
    #[napi(ts_type = "(req: JsL1VfsRequest) => JsL1VfsResponse")]
    pub vfs_bridge: Option<JsL1VfsTsfn>,
}

#[napi(object)]
pub struct JsMontyExecResult {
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
}

struct CapturePrintWriter {
    stdout: Arc<Mutex<L1OutputCapture>>,
    stderr: Arc<Mutex<L1OutputCapture>>,
    abort_flag: Arc<AtomicBool>,
}

impl PrintWriterCallback for CapturePrintWriter {
    fn stdout_write(&mut self, output: Cow<'_, str>) -> std::result::Result<(), MontyException> {
        if self.abort_flag.load(Ordering::Relaxed) {
            return Err(MontyException::new(
                ExcType::KeyboardInterrupt,
                Some("execution aborted".to_string()),
            ));
        }
        self.stdout.lock().unwrap().push(output.as_bytes());
        Ok(())
    }

    fn stdout_push(&mut self, end: char) -> std::result::Result<(), MontyException> {
        let mut buf = [0u8; 4];
        let s = end.encode_utf8(&mut buf);
        self.stdout.lock().unwrap().push(s.as_bytes());
        Ok(())
    }

    fn stderr_write(&mut self, output: Cow<'_, str>) -> std::result::Result<(), MontyException> {
        if self.abort_flag.load(Ordering::Relaxed) {
            return Err(MontyException::new(
                ExcType::KeyboardInterrupt,
                Some("execution aborted".to_string()),
            ));
        }
        self.stderr.lock().unwrap().push(output.as_bytes());
        Ok(())
    }

    fn stderr_push(&mut self, end: char) -> std::result::Result<(), MontyException> {
        let mut buf = [0u8; 4];
        let s = end.encode_utf8(&mut buf);
        self.stderr.lock().unwrap().push(s.as_bytes());
        Ok(())
    }

    fn poll_flush(&mut self) -> std::result::Result<(), MontyException> {
        Ok(())
    }
}

fn vfs_err_to_monty_exc(err: &VfsError, path: &str) -> MontyException {
    let exc_type = match err.code {
        VfsErrorCode::Enoent => ExcType::FileNotFoundError,
        VfsErrorCode::Eacces | VfsErrorCode::Erofs => ExcType::PermissionError,
        VfsErrorCode::Eexist => ExcType::FileExistsError,
        VfsErrorCode::Eisdir => ExcType::IsADirectoryError,
        VfsErrorCode::Enotdir => ExcType::NotADirectoryError,
        _ => ExcType::OSError,
    };
    MontyException::new(exc_type, Some(format!("[Errno {}] {}: '{path}'", err.code.as_str(), err.message)))
}

struct VfsScanSource<'a> {
    vfs: &'a L1VfsBackend,
    root: String,
    visits: usize,
    budget_bytes: usize,
}

impl<'a> VfsScanSource<'a> {
    fn full_path(&self, rel: &str) -> String {
        if rel.is_empty() {
            self.root.clone()
        } else if self.root == "/" {
            format!("/{rel}")
        } else {
            format!("{}/{rel}", self.root)
        }
    }

    fn entry_info_for(&self, full: &str) -> std::result::Result<Option<EntryInfo>, MontyException> {
        let lmeta = match self.vfs.lstat(full) {
            Ok(m) => m,
            Err(e) if e.code == VfsErrorCode::Enoent => return Ok(None),
            Err(e) if e.code == VfsErrorCode::Eacces => return Err(vfs_err_to_monty_exc(&e, full)),
            Err(_) => return Ok(None),
        };
        let is_symlink = lmeta.file_type == FileType::Symlink;
        let target_meta = if is_symlink {
            self.vfs.stat(full).ok()
        } else {
            Some(lmeta)
        };
        let (is_dir, is_file) = match target_meta {
            Some(m) => (m.file_type == FileType::Dir, m.file_type == FileType::File),
            None => (false, false),
        };
        Ok(Some(EntryInfo {
            is_dir,
            is_file,
            is_symlink,
        }))
    }
}

impl<'a> ScanSource for VfsScanSource<'a> {
    type Error = MontyException;

    fn list(&mut self, dir: &str) -> std::result::Result<Option<Listing>, Self::Error> {
        let full = self.full_path(dir);
        let entries = match self.vfs.readdir(&full) {
            Ok(list) => list,
            Err(e) if e.code == VfsErrorCode::Eacces => return Err(vfs_err_to_monty_exc(&e, &full)),
            Err(_) => return Ok(None),
        };
        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            let child_full = if full == "/" {
                format!("/{}", entry.name)
            } else {
                format!("{full}/{}", entry.name)
            };
            if let Some(info) = self.entry_info_for(&child_full)? {
                items.push((entry.name, info));
            }
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Some(Arc::from(items)))
    }

    fn lookup(&mut self, path: &str) -> std::result::Result<Option<EntryInfo>, Self::Error> {
        let full = self.full_path(path);
        self.entry_info_for(&full)
    }

    fn visit(&mut self) -> std::result::Result<(), Self::Error> {
        self.visits += 1;
        if self.visits > 200_000 {
            return Err(MontyException::new(
                ExcType::RuntimeError,
                Some("directory scan exceeded visit limit".to_string()),
            ));
        }
        Ok(())
    }

    fn charge(&mut self, bytes: usize) -> std::result::Result<(), Self::Error> {
        self.budget_bytes = self.budget_bytes.saturating_add(bytes);
        if self.budget_bytes > 32 * 1024 * 1024 {
            return Err(MontyException::new(
                ExcType::MemoryError,
                Some("directory scan exceeded memory budget".to_string()),
            ));
        }
        Ok(())
    }
}

fn json_to_monty_object(val: &serde_json::Value) -> MontyObject {
    match val {
        serde_json::Value::Null => MontyObject::none(),
        serde_json::Value::Bool(b) => MontyObject::bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                MontyObject::int(i)
            } else if let Some(f) = n.as_f64() {
                MontyObject::float(f)
            } else {
                MontyObject::none()
            }
        }
        serde_json::Value::String(s) => MontyObject::string(s.clone()),
        serde_json::Value::Array(arr) => MontyObject::list(arr.iter().map(json_to_monty_object)),
        serde_json::Value::Object(map) => MontyObject::dict(
            map.iter()
                .map(|(k, v)| (MontyObject::string(k.clone()), json_to_monty_object(v))),
        ),
    }
}

fn monty_ref_to_json(obj: ObjectRef<'_>) -> Option<serde_json::Value> {
    match obj.type_name() {
        "NoneType" => None,
        "bool" => obj.as_bool().map(serde_json::Value::Bool),
        "int" => {
            if let Some(i) = obj.as_int() {
                Some(serde_json::Value::Number(i.into()))
            } else {
                Some(serde_json::Value::String(obj.py_repr()))
            }
        }
        "float" => obj
            .as_float()
            .and_then(serde_json::Number::from_f64)
            .map(serde_json::Value::Number),
        "str" => obj.as_str().map(|s| serde_json::Value::String(s.to_string())),
        "bytes" => {
            if let MontyNode::Bytes(b) = monty_unstable::node(obj) {
                Some(serde_json::Value::Array(
                    b.iter().map(|&x| serde_json::Value::Number(x.into())).collect(),
                ))
            } else {
                Some(serde_json::Value::String(obj.py_repr()))
            }
        }
        "list" | "tuple" | "set" | "frozenset" => {
            let items = obj.items().unwrap_or_default();
            Some(serde_json::Value::Array(
                items
                    .into_iter()
                    .map(|x| monty_ref_to_json(x).unwrap_or(serde_json::Value::Null))
                    .collect(),
            ))
        }
        "dict" => {
            let pairs = obj.pairs().unwrap_or_default();
            let mut map = serde_json::Map::new();
            for (k, v) in pairs {
                let key = k
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| k.py_repr());
                map.insert(
                    key,
                    monty_ref_to_json(v).unwrap_or(serde_json::Value::Null),
                );
            }
            Some(serde_json::Value::Object(map))
        }
        _ => {
            if let Some(s) = obj.as_str() {
                Some(serde_json::Value::String(s.to_string()))
            } else {
                Some(serde_json::Value::String(obj.py_repr()))
            }
        }
    }
}

fn handle_os_call(
    call: OsFunctionCall,
    vfs: &L1VfsBackend,
    cwd: &str,
    env: &BTreeMap<String, String>,
    deadline: Option<Instant>,
    abort_flag: &AtomicBool,
) -> ExtFunctionResult {
    match call {
        OsFunctionCall::Exists(p) => {
            let full = L1VfsBackend::resolve_path(cwd, p.as_str());
            match vfs.exists(&full) {
                Ok(b) => MontyObject::bool(b).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsFile(p) => {
            let full = L1VfsBackend::resolve_path(cwd, p.as_str());
            match vfs.stat(&full) {
                Ok(m) => MontyObject::bool(m.file_type == FileType::File).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsDir(p) => {
            let full = L1VfsBackend::resolve_path(cwd, p.as_str());
            match vfs.stat(&full) {
                Ok(m) => MontyObject::bool(m.file_type == FileType::Dir).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsSymlink(p) => {
            let full = L1VfsBackend::resolve_path(cwd, p.as_str());
            match vfs.lstat(&full) {
                Ok(m) => MontyObject::bool(m.file_type == FileType::Symlink).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::ReadText(p) => {
            let full = L1VfsBackend::resolve_path(cwd, p.as_str());
            match vfs.read_text_file(&full) {
                Ok(s) => MontyObject::string(s).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::ReadBytes(p) => {
            let full = L1VfsBackend::resolve_path(cwd, p.as_str());
            match vfs.read_file(&full) {
                Ok(b) => MontyObject::bytes(b).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Stat(p) => {
            let full = L1VfsBackend::resolve_path(cwd, p.as_str());
            match vfs.stat(&full) {
                Ok(st) => {
                    let mtime = (st.mtime_ms as f64) / 1000.0;
                    let mode = (st.mode & 0o7777) as i64;
                    match st.file_type {
                        FileType::Dir => dir_stat(mode, mtime).into(),
                        FileType::Symlink => symlink_stat(mode, mtime).into(),
                        FileType::File => file_stat(mode, st.size as i64, mtime).into(),
                    }
                }
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Iterdir(p) => {
            let full = L1VfsBackend::resolve_path(cwd, p.as_str());
            match vfs.readdir(&full) {
                Ok(entries) => {
                    let out = entries.into_iter().map(|e| {
                        let child = if full == "/" {
                            format!("/{}", e.name)
                        } else {
                            format!("{full}/{}", e.name)
                        };
                        MontyObject::path(child)
                    });
                    MontyObject::list(out).into()
                }
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Scan(args) => {
            let root = L1VfsBackend::resolve_path(cwd, args.path.as_str());
            let mut src = VfsScanSource {
                vfs,
                root,
                visits: 0,
                budget_bytes: 0,
            };
            match collect_scan(&args, &mut src) {
                Ok(Some(reply)) => reply.into_object().into(),
                Ok(None) => ScanReply::Tree(Vec::new()).into_object().into(),
                Err(exc) => exc.into(),
            }
        }
        OsFunctionCall::Resolve(p) | OsFunctionCall::Absolute(p) => {
            let full = L1VfsBackend::resolve_path(cwd, p.as_str());
            MontyObject::path(full).into()
        }
        OsFunctionCall::WriteText(args) => {
            let full = L1VfsBackend::resolve_path(cwd, args.path.as_str());
            let char_len = args.data.chars().count() as i64;
            match vfs.write_file(&full, args.data.as_bytes()) {
                Ok(()) => MontyObject::int(char_len).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::AppendText(args) => {
            let full = L1VfsBackend::resolve_path(cwd, args.path.as_str());
            let char_len = args.data.chars().count() as i64;
            match vfs.append_file(&full, args.data.as_bytes()) {
                Ok(()) => MontyObject::int(char_len).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::WriteBytes(args) => {
            let full = L1VfsBackend::resolve_path(cwd, args.path.as_str());
            let n = args.data.len() as i64;
            match vfs.write_file(&full, &args.data) {
                Ok(()) => MontyObject::int(n).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::AppendBytes(args) => {
            let full = L1VfsBackend::resolve_path(cwd, args.path.as_str());
            let n = args.data.len() as i64;
            match vfs.append_file(&full, &args.data) {
                Ok(()) => MontyObject::int(n).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::WriteBytesAt(args) => {
            if let Err(msg) = args.validate() {
                return MontyException::new(ExcType::ValueError, Some(msg.to_string())).into();
            }
            let full = L1VfsBackend::resolve_path(cwd, args.path.as_str());
            let n = args.data.len() as i64;
            match vfs.write_at(&full, args.offset, &args.data) {
                Ok(_) => MontyObject::int(n).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Open(args) => {
            let full = L1VfsBackend::resolve_path(cwd, args.path.as_str());
            let res: std::result::Result<(), VfsError> = match args.mode {
                FileMode::Read(_) => match vfs.stat(&full) {
                    Ok(st) if st.file_type == FileType::Dir => {
                        Err(VfsError::new(VfsErrorCode::Eisdir, format!("Is a directory: {full}")))
                    }
                    Ok(_) => Ok(()),
                    Err(e) => Err(e),
                },
                FileMode::ReadUpdate(_) => match vfs.stat(&full) {
                    Ok(st) if st.file_type == FileType::Dir => {
                        Err(VfsError::new(VfsErrorCode::Eisdir, format!("Is a directory: {full}")))
                    }
                    Ok(_) => vfs.append_file(&full, &[]),
                    Err(e) => Err(e),
                },
                FileMode::Write(_) | FileMode::WriteUpdate(_) => vfs.write_file(&full, &[]),
                FileMode::Append(_) | FileMode::AppendUpdate(_) => {
                    if vfs.exists(&full).unwrap_or(false) {
                        vfs.append_file(&full, &[])
                    } else {
                        vfs.write_file(&full, &[])
                    }
                }
            };
            match res {
                Ok(()) => MontyObject::file_handle(MontyFileHandle {
                    path: full,
                    mode: args.mode,
                    position: 0,
                })
                .into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::CreateExclusive(args) => {
            if let Err(msg) = args.validate() {
                return MontyException::new(ExcType::ValueError, Some(msg.to_string())).into();
            }
            let full = L1VfsBackend::resolve_path(cwd, args.path.as_str());
            if vfs.exists(&full).unwrap_or(false) {
                return vfs_err_to_monty_exc(
                    &VfsError::new(VfsErrorCode::Eexist, format!("File exists: {full}")),
                    &full,
                )
                .into();
            }
            match vfs.write_file(&full, &[]) {
                Ok(()) => MontyObject::file_handle(MontyFileHandle {
                    path: full,
                    mode: args.mode,
                    position: 0,
                })
                .into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Mkdir(args) => {
            let full = L1VfsBackend::resolve_path(cwd, args.path.as_str());
            if args.exist_ok {
                if let Ok(st) = vfs.stat(&full) {
                    if st.file_type == FileType::Dir {
                        return MontyObject::none().into();
                    }
                }
            }
            match vfs.mkdir(&full, args.parents) {
                Ok(()) => MontyObject::none().into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Unlink(p) => {
            let full = L1VfsBackend::resolve_path(cwd, p.as_str());
            match vfs.unlink(&full) {
                Ok(()) => MontyObject::none().into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Rmdir(p) => {
            let full = L1VfsBackend::resolve_path(cwd, p.as_str());
            match vfs.rmdir(&full) {
                Ok(()) => MontyObject::none().into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Rename(args) => {
            let src = L1VfsBackend::resolve_path(cwd, args.src.as_str());
            let dst = L1VfsBackend::resolve_path(cwd, args.dst.as_str());
            match vfs.rename(&src, &dst) {
                Ok(()) => MontyObject::path(dst).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &src).into(),
            }
        }
        OsFunctionCall::Getenv(args) => match env.get(&args.key) {
            Some(v) => MontyObject::string(v.clone()).into(),
            None => args.default.into(),
        },
        OsFunctionCall::GetEnviron => {
            let pairs = env
                .iter()
                .map(|(k, v)| (MontyObject::string(k.clone()), MontyObject::string(v.clone())));
            MontyObject::dict(pairs).into()
        }
        OsFunctionCall::Urandom(args) => {
            let size = args.size.min(4 * 1024 * 1024) as usize;
            let mut buf = vec![0u8; size];
            if size > 0 {
                let _ = getrandom::fill(&mut buf);
            }
            MontyObject::bytes(buf).into()
        }
        OsFunctionCall::Time(_) => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            MontyObject::float(secs).into()
        }
        OsFunctionCall::Sleep(dur)
        | OsFunctionCall::SystemSleep(dur)
        | OsFunctionCall::AsyncSleep(dur)
        | OsFunctionCall::AsyncSystemSleep(dur) => {
            let target = Instant::now() + dur.min(Duration::from_secs(60));
            while Instant::now() < target {
                if abort_flag.load(Ordering::Relaxed) {
                    return MontyException::new(
                        ExcType::KeyboardInterrupt,
                        Some("execution aborted".to_string()),
                    )
                    .into();
                }
                if let Some(dl) = deadline {
                    if Instant::now() >= dl {
                        return MontyException::new(
                            ExcType::TimeoutError,
                            Some("time limit exceeded".to_string()),
                        )
                        .into();
                    }
                }
                let step = target
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(10));
                if !step.is_zero() {
                    std::thread::sleep(step);
                }
            }
            MontyObject::none().into()
        }
        OsFunctionCall::Import(args) => {
            if let Some(found) = find_module_file(&args, |candidate| {
                let full = L1VfsBackend::resolve_path(cwd, candidate);
                match vfs.read_text_file(&full) {
                    Ok(src) => ModuleRead::Text(src),
                    Err(e) if e.code == VfsErrorCode::Enoent => ModuleRead::Missing,
                    Err(e) if e.code == VfsErrorCode::Eacces => {
                        ModuleRead::Error(vfs_err_to_monty_exc(&e, &full))
                    }
                    Err(_) => ModuleRead::Missing,
                }
            }) {
                return found;
            }
            ExtFunctionResult::NotFound(args.module)
        }
        OsFunctionCall::ImportStubs(_) | OsFunctionCall::GetTypeHints(_) => {
            MontyObject::dict(std::iter::empty::<(MontyObject, MontyObject)>()).into()
        }
        OsFunctionCall::DateToday | OsFunctionCall::DateTimeNow(_) => MontyException::new(
            ExcType::NotImplementedError,
            Some("host datetime callback not configured".to_string()),
        )
        .into(),
    }
}

fn monty_arg_to_string(obj: ObjectRef<'_>) -> String {
    obj.as_str()
        .map(str::to_string)
        .unwrap_or_else(|| obj.py_repr())
}

fn monty_arg_to_bytes(obj: ObjectRef<'_>) -> Vec<u8> {
    if let MontyNode::Bytes(b) = monty_unstable::node(obj) {
        return b.clone();
    }
    if let Some(s) = obj.as_str() {
        return s.as_bytes().to_vec();
    }
    obj.py_repr().into_bytes()
}

struct MontyToolReply {
    call_id: u32,
    command: String,
    response: Option<HostCommandResponse>,
}

/// Execute Python 3 code in-process inside native Rust `monty` on a Tokio blocking worker.
/// Zero child OS processes, zero IPC, direct `NativeVfs` access, hard memory/time/recursion limits.
#[napi]
pub async fn exec_monty(
    code: String,
    opts: Option<JsMontyExecOptions>,
    native_vfs: Option<&NativeVfs>,
    abort_handle: Option<&NativeL1AbortHandle>,
) -> Result<JsMontyExecResult> {
    let start = Instant::now();
    let opts = opts.unwrap_or(JsMontyExecOptions {
        cwd: None,
        script_name: None,
        env: None,
        stdin: None,
        argv: None,
        inputs_json: None,
        tool_names: None,
        timeout_ms: None,
        memory_limit_bytes: None,
        max_recursion_depth: None,
        max_output_bytes: None,
        on_stdout_chunk: None,
        on_stderr_chunk: None,
        host_handler: None,
        vfs_bridge: None,
    });

    let vfs_backend = if let Some(nv) = native_vfs {
        L1VfsBackend::Native(nv.shared())
    } else if let Some(bridge) = opts.vfs_bridge {
        L1VfsBackend::JsBridge(Arc::new(bridge))
    } else {
        return Err(Error::new(
            Status::InvalidArg,
            "execMonty requires either a NativeVfs handle or a vfsBridge callback",
        ));
    };

    let cwd = opts.cwd.unwrap_or_else(|| "/".to_string());
    let script_name = opts.script_name.unwrap_or_else(|| "main.py".to_string());
    let mut env_map = BTreeMap::new();
    env_map.insert("HOME".to_string(), "/".to_string());
    env_map.insert("PWD".to_string(), cwd.clone());
    if let Some(extra) = opts.env {
        for (k, v) in extra {
            env_map.insert(k, v);
        }
    }
    let stdin_text = opts.stdin.unwrap_or_default();
    let argv = opts.argv.unwrap_or_else(|| vec![script_name.clone()]);
    let tool_names = opts.tool_names.unwrap_or_default();
    let timeout_ms = opts.timeout_ms.map(u64::from);
    let memory_limit_bytes = opts
        .memory_limit_bytes
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_MEMORY_LIMIT_BYTES);
    let max_recursion_depth = opts
        .max_recursion_depth
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_MAX_RECURSION_DEPTH);
    let max_output_bytes = opts
        .max_output_bytes
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);

    let (input_names, input_values): (Vec<String>, Vec<MontyObject>) = match opts.inputs_json {
        Some(raw) if !raw.is_empty() => {
            let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
                Error::new(Status::InvalidArg, format!("Invalid inputsJson: {e}"))
            })?;
            if let Some(obj) = parsed.as_object() {
                let mut names = Vec::with_capacity(obj.len());
                let mut vals = Vec::with_capacity(obj.len());
                for (k, v) in obj {
                    names.push(k.clone());
                    vals.push(json_to_monty_object(v));
                }
                (names, vals)
            } else {
                (Vec::new(), Vec::new())
            }
        }
        _ => (Vec::new(), Vec::new()),
    };

    let (stdout_cb, stdout_batcher) = make_batched_chunk_callback(opts.on_stdout_chunk);
    let (stderr_cb, stderr_batcher) = make_batched_chunk_callback(opts.on_stderr_chunk);
    let host_handler: Option<HostCommandHandler> = make_host_handler(opts.host_handler);
    let abort_flag = abort_handle
        .map(|h| h.flag())
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let tokio_handle = tokio::runtime::Handle::current();

    let res = tokio::task::spawn_blocking(move || -> JsMontyExecResult {
        let deadline = timeout_ms
            .filter(|&ms| ms > 0)
            .map(|ms| Instant::now() + Duration::from_millis(ms));
        let stdout_cap = Arc::new(Mutex::new(L1OutputCapture::new(max_output_bytes, stdout_cb)));
        let stderr_cap = Arc::new(Mutex::new(L1OutputCapture::new(max_output_bytes, stderr_cb)));

        let import_dir = if script_name != "<string>"
            && script_name != "<stdin>"
            && script_name != "main.py"
        {
            let full = L1VfsBackend::resolve_path(&cwd, &script_name);
            Path::new(&full)
                .parent()
                .and_then(|p| p.to_str())
                .map(str::to_string)
                .unwrap_or_else(|| cwd.clone())
        } else {
            cwd.clone()
        };

        let (exit_code, value_json, error_msg, timed_out, aborted) = {
            // Track allocations strictly while Monty VM is alive on this thread.
            let _alloc_guard = MontyAllocGuard::enter();

            let mut runner = match MontyRun::new(
                code,
                &script_name,
                input_names,
                CompileOptions::default(),
            ) {
                Ok(r) => r,
                Err(exc) => {
                    let msg = exc.to_string();
                    stderr_cap.lock().unwrap().push(format!("{msg}\n").as_bytes());
                    return JsMontyExecResult {
                        exit_code: 1,
                        value_json: None,
                        error: Some(msg),
                        stdout: String::new(),
                        stderr: Arc::try_unwrap(stderr_cap)
                            .ok()
                            .map(|m| m.into_inner().unwrap().into_parts().0)
                            .unwrap_or_default(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        timed_out: false,
                        aborted: abort_flag.load(Ordering::Relaxed),
                        duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                    };
                }
            };
            runner.set_cwd(&cwd);

            let mut limits = ResourceLimits::default()
                .max_recursion_depth(max_recursion_depth)
                .max_memory(memory_limit_bytes);
            if let Some(ms) = timeout_ms.filter(|&m| m > 0) {
                limits = limits.max_feed_duration(Duration::from_millis(ms));
            }
            let tracker = ResourceTracker::new(limits);

            let mut writer = CapturePrintWriter {
                stdout: Arc::clone(&stdout_cap),
                stderr: Arc::clone(&stderr_cap),
                abort_flag: Arc::clone(&abort_flag),
            };

            let (tool_tx, tool_rx) = mpsc::channel::<MontyToolReply>();
            let mut pending_calls: usize = 0;

            let classify_exc = |exc: MontyException,
                                stderr_cap: &Arc<Mutex<L1OutputCapture>>,
                                abort_flag: &AtomicBool|
             -> (i32, Option<String>, Option<String>, bool, bool) {
                if abort_flag.load(Ordering::Relaxed)
                    || exc.exc_type() == ExcType::KeyboardInterrupt
                {
                    return (1, None, None, false, true);
                }
                if exc.exc_type() == ExcType::TimeoutError {
                    return (1, None, None, true, false);
                }
                let msg = exc.to_string();
                stderr_cap.lock().unwrap().push(format!("{msg}\n").as_bytes());
                (1, None, Some(msg), false, false)
            };

            let mut progress = match runner.start(
                input_values,
                tracker,
                PrintWriter::Callback(&mut writer),
            ) {
                Ok(p) => p,
                Err(exc) => {
                    let out = classify_exc(exc, &stderr_cap, &abort_flag);
                    return build_monty_result(out, stdout_cap, stderr_cap, start);
                }
            };

            let outcome = loop {
                if abort_flag.load(Ordering::Relaxed) {
                    break (1, None, None, false, true);
                }
                if let Some(dl) = deadline {
                    if Instant::now() >= dl {
                        break (1, None, None, true, false);
                    }
                }

                match progress {
                    RunProgress::Complete(obj) => {
                        let json_str = monty_ref_to_json(obj.as_ref())
                            .and_then(|v| serde_json::to_string(&v).ok());
                        break (0, json_str, None, false, false);
                    }
                    RunProgress::OsCall(os_call) => {
                        let eff_cwd = if matches!(os_call.function_call, OsFunctionCall::Import(_))
                        {
                            import_dir.as_str()
                        } else {
                            cwd.as_str()
                        };
                        let result = handle_os_call(
                            os_call.function_call.clone(),
                            &vfs_backend,
                            eff_cwd,
                            &env_map,
                            deadline,
                            &abort_flag,
                        );
                        progress = match os_call.resume(result, PrintWriter::Callback(&mut writer))
                        {
                            Ok(p) => p,
                            Err(exc) => break classify_exc(exc, &stderr_cap, &abort_flag),
                        };
                    }
                    RunProgress::NameLookup(lookup) => {
                        let res = if lookup.object_id().is_none() {
                            match lookup.name.as_str() {
                                "stdin_text" => {
                                    NameLookupResult::Value(MontyObject::string(stdin_text.clone()))
                                }
                                "argv" => NameLookupResult::Value(MontyObject::list(
                                    argv.iter().cloned().map(MontyObject::string),
                                )),
                                "list_tools" => NameLookupResult::Value(MontyObject::function(
                                    "list_tools",
                                    None,
                                )),
                                "call_tool" => NameLookupResult::Value(MontyObject::function(
                                    "call_tool",
                                    None,
                                )),
                                _ => NameLookupResult::Undefined,
                            }
                        } else {
                            NameLookupResult::Undefined
                        };
                        progress = match lookup.resume(res, PrintWriter::Callback(&mut writer)) {
                            Ok(p) => p,
                            Err(exc) => break classify_exc(exc, &stderr_cap, &abort_flag),
                        };
                    }
                    RunProgress::FunctionCall(fn_call) => match fn_call.function_name.as_str() {
                        "list_tools" => {
                            let list = MontyObject::list(
                                tool_names.iter().cloned().map(MontyObject::string),
                            );
                            progress =
                                match fn_call.resume(list, PrintWriter::Callback(&mut writer)) {
                                    Ok(p) => p,
                                    Err(exc) => break classify_exc(exc, &stderr_cap, &abort_flag),
                                };
                        }
                        "call_tool" => {
                            let command = fn_call
                                .args
                                .arg(0)
                                .map(monty_arg_to_string)
                                .unwrap_or_default();
                            let args: Vec<String> = fn_call
                                .args
                                .arg(1)
                                .and_then(|a| a.items())
                                .map(|items| items.into_iter().map(monty_arg_to_string).collect())
                                .unwrap_or_default();
                            let stdin_bytes = fn_call
                                .args
                                .arg(2)
                                .map(monty_arg_to_bytes)
                                .unwrap_or_default();
                            let call_id = fn_call.call_id;

                            let tx = tool_tx.clone();
                            let cmd_name = command.clone();
                            let req = HostCommandRequest {
                                command,
                                args,
                                env: env_map
                                    .iter()
                                    .map(|(k, v)| (k.clone(), v.clone()))
                                    .collect(),
                                cwd: cwd.clone(),
                                stdin: stdin_bytes,
                            };
                            let h_opt = host_handler.clone();
                            tokio_handle.spawn(async move {
                                let response = match h_opt {
                                    Some(h) => h(req).await,
                                    None => None,
                                };
                                let _ = tx.send(MontyToolReply {
                                    call_id,
                                    command: cmd_name,
                                    response,
                                });
                            });
                            pending_calls += 1;
                            progress =
                                match fn_call.resume_pending(PrintWriter::Callback(&mut writer)) {
                                    Ok(p) => p,
                                    Err(exc) => break classify_exc(exc, &stderr_cap, &abort_flag),
                                };
                        }
                        _ => {
                            let exc = ExtFunctionResult::not_found_exception(&fn_call.function_name);
                            progress =
                                match fn_call.resume(exc, PrintWriter::Callback(&mut writer)) {
                                    Ok(p) => p,
                                    Err(exc) => break classify_exc(exc, &stderr_cap, &abort_flag),
                                };
                        }
                    },
                    RunProgress::ResolveFutures(fut) => {
                        if pending_calls == 0 {
                            let exc = MontyException::new(
                                ExcType::RuntimeError,
                                Some("unresolved async future".to_string()),
                            );
                            let _ = fut.abort(exc, PrintWriter::Callback(&mut writer));
                            break (
                                1,
                                None,
                                Some("RuntimeError: unresolved async future".to_string()),
                                false,
                                false,
                            );
                        }

                        // Wait for at least one pending host tool reply
                        let reply = loop {
                            if abort_flag.load(Ordering::Relaxed) {
                                break None;
                            }
                            let wait_dur = match deadline {
                                Some(dl) => {
                                    let now = Instant::now();
                                    if now >= dl {
                                        break None;
                                    }
                                    (dl - now).min(Duration::from_millis(20))
                                }
                                None => Duration::from_millis(20),
                            };
                            match tool_rx.recv_timeout(wait_dur) {
                                Ok(r) => break Some(r),
                                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(mpsc::RecvTimeoutError::Disconnected) => break None,
                            }
                        };

                        let Some(first_reply) = reply else {
                            let is_abort = abort_flag.load(Ordering::Relaxed);
                            let is_timeout = !is_abort
                                && deadline.is_some_and(|dl| Instant::now() >= dl);
                            break (1, None, None, is_timeout, is_abort);
                        };

                        let mut resolved = Vec::new();
                        let mut push_reply = |r: MontyToolReply| {
                            pending_calls = pending_calls.saturating_sub(1);
                            let ext = match r.response {
                                None => ExtFunctionResult::Error(MontyException::new(
                                    ExcType::RuntimeError,
                                    Some(format!("Tool not found: {}", r.command)),
                                )),
                                Some(resp) => ExtFunctionResult::Return(MontyObject::dict([
                                    (
                                        MontyObject::string("exitCode"),
                                        MontyObject::int(resp.exit_code as i64),
                                    ),
                                    (
                                        MontyObject::string("stdout"),
                                        MontyObject::string(
                                            String::from_utf8_lossy(&resp.stdout).into_owned(),
                                        ),
                                    ),
                                    (
                                        MontyObject::string("stderr"),
                                        MontyObject::string(
                                            String::from_utf8_lossy(&resp.stderr).into_owned(),
                                        ),
                                    ),
                                ])),
                            };
                            resolved.push((r.call_id, ext));
                        };
                        push_reply(first_reply);
                        while let Ok(more) = tool_rx.try_recv() {
                            push_reply(more);
                        }

                        progress = match fut.resume(resolved, PrintWriter::Callback(&mut writer)) {
                            Ok(p) => p,
                            Err(exc) => break classify_exc(exc, &stderr_cap, &abort_flag),
                        };
                    }
                }
            };

            outcome
        };

        build_monty_result(
            (exit_code, value_json, error_msg, timed_out, aborted),
            stdout_cap,
            stderr_cap,
            start,
        )
    })
    .await
    .map_err(|e| Error::new(Status::GenericFailure, format!("Monty worker panicked: {e}")))?;

    for batcher_opt in [stdout_batcher, stderr_batcher] {
        if let Some(b) = batcher_opt {
            if let Some((tsfn, data)) = b.lock().unwrap().take_flush() {
                let _ = tsfn.call(Buffer::from(data), ThreadsafeFunctionCallMode::Blocking);
            }
        }
    }

    Ok(res)
}

fn build_monty_result(
    (exit_code, value_json, error, timed_out, aborted): (
        i32,
        Option<String>,
        Option<String>,
        bool,
        bool,
    ),
    stdout_cap: Arc<Mutex<L1OutputCapture>>,
    stderr_cap: Arc<Mutex<L1OutputCapture>>,
    start: Instant,
) -> JsMontyExecResult {
    let (stdout, stdout_truncated) = Arc::try_unwrap(stdout_cap)
        .ok()
        .map(|m| m.into_inner().unwrap().into_parts())
        .unwrap_or_default();
    let (stderr, stderr_truncated) = Arc::try_unwrap(stderr_cap)
        .ok()
        .map(|m| m.into_inner().unwrap().into_parts())
        .unwrap_or_default();
    JsMontyExecResult {
        exit_code,
        value_json,
        error,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        timed_out,
        aborted,
        duration_ms: start.elapsed().as_secs_f64() * 1000.0,
    }
}
