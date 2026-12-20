//! Pure-Rust L1 Monty Python 3 runtime with native binary-safe async PTC.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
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
use nanocell_engine::{HostCommandHandler, HostCommandRequest, HostCommandResponse, OutputChunkCallback};
use nanocell_vfs::{FileType, VfsError, VfsErrorCode};

use crate::l1_common::{
    CancelToken, L1AbortHandle, L1OutputCapture, L1VfsOps, MontyAllocGuard, resolve_vfs_path,
    without_monty_tracking,
};
use crate::ptc::{PtcPayload, PtcToolHandler, PtcToolRequest, PtcToolResponse, is_valid_identifier};

pub const DEFAULT_MONTY_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_MONTY_MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub const DEFAULT_MONTY_MAX_RECURSION_DEPTH: usize = 500;
const MAX_JSON_CONVERT_NODES: usize = 100_000;
const MAX_JSON_CONVERT_DEPTH: usize = 128;
const MAX_INFLIGHT_TOOL_CALLS: usize = 64;
const MAX_URANDOM_BYTES: usize = 4 * 1024 * 1024;

/// Configuration for a pure-Rust L1 Monty Python execution.
pub struct MontyExecOptions {
    pub cwd: String,
    pub script_name: String,
    pub env: BTreeMap<String, String>,
    pub stdin: String,
    pub argv: Vec<String>,
    pub inputs_json: Option<String>,
    pub cli_tool_names: Vec<String>,
    pub ptc_tool_names: Vec<String>,
    pub timeout_ms: Option<u64>,
    pub memory_limit_bytes: usize,
    pub max_recursion_depth: usize,
    pub max_output_bytes: usize,
    pub on_stdout_chunk: Option<OutputChunkCallback>,
    pub on_stderr_chunk: Option<OutputChunkCallback>,
    pub cli_handler: Option<HostCommandHandler>,
    pub ptc_handler: Option<PtcToolHandler>,
    pub abort_handle: Option<L1AbortHandle>,
}

impl Default for MontyExecOptions {
    fn default() -> Self {
        Self {
            cwd: "/work".to_string(),
            script_name: "main.py".to_string(),
            env: BTreeMap::new(),
            stdin: String::new(),
            argv: Vec::new(),
            inputs_json: None,
            cli_tool_names: Vec::new(),
            ptc_tool_names: Vec::new(),
            timeout_ms: Some(60_000),
            memory_limit_bytes: DEFAULT_MONTY_MEMORY_LIMIT_BYTES,
            max_recursion_depth: DEFAULT_MONTY_MAX_RECURSION_DEPTH,
            max_output_bytes: DEFAULT_MONTY_MAX_OUTPUT_BYTES,
            on_stdout_chunk: None,
            on_stderr_chunk: None,
            cli_handler: None,
            ptc_handler: None,
            abort_handle: None,
        }
    }
}

/// Output of a pure-Rust L1 Monty Python execution.
#[derive(Debug, Clone)]
pub struct MontyExecResult {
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

fn push_capture(cap: &Arc<Mutex<L1OutputCapture>>, bytes: &[u8]) {
    if let Ok(mut guard) = cap.lock() {
        guard.push(bytes);
    }
}

struct CapturePrintWriter {
    stdout: Arc<Mutex<L1OutputCapture>>,
    stderr: Arc<Mutex<L1OutputCapture>>,
    abort_flag: Arc<AtomicBool>,
    aborted_hit: Arc<AtomicBool>,
    timed_out_hit: Arc<AtomicBool>,
    deadline: Option<Instant>,
}

impl CapturePrintWriter {
    fn check_interrupt(&self) -> Result<(), MontyException> {
        if self.abort_flag.load(Ordering::Relaxed) {
            self.aborted_hit.store(true, Ordering::Relaxed);
            return Err(MontyException::new(
                ExcType::KeyboardInterrupt,
                Some("execution aborted".to_string()),
            ));
        }
        if let Some(dl) = self.deadline
            && Instant::now() >= dl
        {
            self.timed_out_hit.store(true, Ordering::Relaxed);
            return Err(MontyException::new(
                ExcType::TimeoutError,
                Some("time limit exceeded".to_string()),
            ));
        }
        Ok(())
    }
}

impl PrintWriterCallback for CapturePrintWriter {
    fn stdout_write(&mut self, output: Cow<'_, str>) -> Result<(), MontyException> {
        self.check_interrupt()?;
        push_capture(&self.stdout, output.as_bytes());
        Ok(())
    }

    fn stdout_push(&mut self, end: char) -> Result<(), MontyException> {
        self.check_interrupt()?;
        let mut buf = [0u8; 4];
        let s = end.encode_utf8(&mut buf);
        push_capture(&self.stdout, s.as_bytes());
        Ok(())
    }

    fn stderr_write(&mut self, output: Cow<'_, str>) -> Result<(), MontyException> {
        self.check_interrupt()?;
        push_capture(&self.stderr, output.as_bytes());
        Ok(())
    }

    fn stderr_push(&mut self, end: char) -> Result<(), MontyException> {
        self.check_interrupt()?;
        let mut buf = [0u8; 4];
        let s = end.encode_utf8(&mut buf);
        push_capture(&self.stderr, s.as_bytes());
        Ok(())
    }

    fn poll_flush(&mut self) -> Result<(), MontyException> {
        self.check_interrupt()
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
    MontyException::new(
        exc_type,
        Some(format!("[Errno {}] {}: '{path}'", err.code.as_str(), err.message)),
    )
}

struct VfsScanSource<'a> {
    vfs: &'a dyn L1VfsOps,
    root: String,
    visits: usize,
    budget_bytes: usize,
    deadline: Option<Instant>,
    abort_flag: &'a AtomicBool,
    aborted_hit: &'a AtomicBool,
    timed_out_hit: &'a AtomicBool,
}

impl<'a> VfsScanSource<'a> {
    /// Resolve `rel` strictly beneath `self.root`, returning `None` if `..` would escape `self.root`.
    fn full_path(&self, rel: &str) -> Option<String> {
        if rel.is_empty() {
            return Some(self.root.clone());
        }
        let mut parts: Vec<&str> = Vec::new();
        for seg in rel.split('/') {
            match seg {
                "" | "." => continue,
                ".." => {
                    parts.pop()?;
                }
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            return Some(self.root.clone());
        }
        let joined = parts.join("/");
        if self.root == "/" {
            Some(format!("/{joined}"))
        } else {
            Some(format!("{}/{joined}", self.root))
        }
    }

    fn entry_info_for(&self, full: &str) -> Result<Option<EntryInfo>, MontyException> {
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

    fn list(&mut self, dir: &str) -> Result<Option<Listing>, Self::Error> {
        let Some(full) = self.full_path(dir) else {
            return Ok(None);
        };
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

    fn lookup(&mut self, path: &str) -> Result<Option<EntryInfo>, Self::Error> {
        let Some(full) = self.full_path(path) else {
            return Ok(None);
        };
        self.entry_info_for(&full)
    }

    fn visit(&mut self) -> Result<(), Self::Error> {
        if self.abort_flag.load(Ordering::Relaxed) {
            self.aborted_hit.store(true, Ordering::Relaxed);
            return Err(MontyException::new(
                ExcType::KeyboardInterrupt,
                Some("execution aborted".to_string()),
            ));
        }
        if let Some(dl) = self.deadline
            && Instant::now() >= dl
        {
            self.timed_out_hit.store(true, Ordering::Relaxed);
            return Err(MontyException::new(
                ExcType::TimeoutError,
                Some("time limit exceeded".to_string()),
            ));
        }
        self.visits += 1;
        if self.visits > 200_000 {
            return Err(MontyException::new(
                ExcType::RuntimeError,
                Some("directory scan exceeded visit limit".to_string()),
            ));
        }
        Ok(())
    }

    fn charge(&mut self, bytes: usize) -> Result<(), Self::Error> {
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

fn monty_ref_to_json(obj: ObjectRef<'_>) -> Result<Option<serde_json::Value>, String> {
    let mut remaining = MAX_JSON_CONVERT_NODES;
    monty_ref_to_json_inner(obj, 0, &mut remaining)
}

fn monty_ref_to_json_inner(
    obj: ObjectRef<'_>,
    depth: usize,
    remaining: &mut usize,
) -> Result<Option<serde_json::Value>, String> {
    if depth > MAX_JSON_CONVERT_DEPTH {
        return Err(format!(
            "Python value exceeded max JSON nesting depth ({MAX_JSON_CONVERT_DEPTH})"
        ));
    }
    if *remaining == 0 {
        return Err(format!(
            "Python value exceeded max JSON conversion node limit ({MAX_JSON_CONVERT_NODES})"
        ));
    }
    *remaining -= 1;

    match obj.type_name() {
        "NoneType" => Ok(None),
        "bool" => Ok(obj.as_bool().map(serde_json::Value::Bool)),
        "int" => {
            if let Some(i) = obj.as_int() {
                Ok(Some(serde_json::Value::Number(i.into())))
            } else {
                Ok(Some(serde_json::Value::String(obj.py_repr())))
            }
        }
        "float" => Ok(obj
            .as_float()
            .and_then(serde_json::Number::from_f64)
            .map(serde_json::Value::Number)),
        "str" => Ok(obj.as_str().map(|s| serde_json::Value::String(s.to_string()))),
        "bytes" => {
            if let MontyNode::Bytes(b) = monty_unstable::node(obj) {
                if b.len() > *remaining {
                    return Err(format!(
                        "Python bytes value ({} bytes) exceeded JSON conversion node limit",
                        b.len()
                    ));
                }
                *remaining -= b.len();
                Ok(Some(serde_json::Value::Array(
                    b.iter().map(|&x| serde_json::Value::Number(x.into())).collect(),
                )))
            } else {
                Ok(Some(serde_json::Value::String(obj.py_repr())))
            }
        }
        "list" | "tuple" | "set" | "frozenset" => {
            let items = obj.items().unwrap_or_default();
            let mut out = Vec::with_capacity(items.len().min(*remaining));
            for x in items {
                out.push(
                    monty_ref_to_json_inner(x, depth + 1, remaining)?
                        .unwrap_or(serde_json::Value::Null),
                );
            }
            Ok(Some(serde_json::Value::Array(out)))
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
                    monty_ref_to_json_inner(v, depth + 1, remaining)?
                        .unwrap_or(serde_json::Value::Null),
                );
            }
            Ok(Some(serde_json::Value::Object(map)))
        }
        _ => {
            if let Some(s) = obj.as_str() {
                Ok(Some(serde_json::Value::String(s.to_string())))
            } else {
                Ok(Some(serde_json::Value::String(obj.py_repr())))
            }
        }
    }
}

fn resolve_os_path(cwd: &str, raw: &str) -> Result<String, MontyException> {
    resolve_vfs_path(cwd, raw).map_err(|e| vfs_err_to_monty_exc(&e, raw))
}

#[allow(clippy::too_many_arguments)]
fn handle_os_call(
    call: OsFunctionCall,
    vfs: &dyn L1VfsOps,
    cwd: &str,
    env: &BTreeMap<String, String>,
    deadline: Option<Instant>,
    abort_flag: &AtomicBool,
    aborted_hit: &AtomicBool,
    timed_out_hit: &AtomicBool,
) -> ExtFunctionResult {
    match call {
        OsFunctionCall::Exists(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match vfs.exists(&full) {
                Ok(b) => MontyObject::bool(b).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsFile(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match vfs.stat(&full) {
                Ok(m) => MontyObject::bool(m.file_type == FileType::File).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsDir(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match vfs.stat(&full) {
                Ok(m) => MontyObject::bool(m.file_type == FileType::Dir).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsSymlink(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match vfs.lstat(&full) {
                Ok(m) => MontyObject::bool(m.file_type == FileType::Symlink).into(),
                Err(e) if e.code == VfsErrorCode::Eacces => vfs_err_to_monty_exc(&e, &full).into(),
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::ReadText(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match vfs.read_text_file(&full) {
                Ok(s) => MontyObject::string(s).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::ReadBytes(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match vfs.read_file(&full) {
                Ok(b) => MontyObject::bytes(b).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Stat(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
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
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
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
            let root = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let mut src = VfsScanSource {
                vfs,
                root,
                visits: 0,
                budget_bytes: 0,
                deadline,
                abort_flag,
                aborted_hit,
                timed_out_hit,
            };
            match collect_scan(&args, &mut src) {
                Ok(Some(reply)) => reply.into_object().into(),
                Ok(None) => ScanReply::Tree(Vec::new()).into_object().into(),
                Err(exc) => exc.into(),
            }
        }
        OsFunctionCall::Resolve(p) | OsFunctionCall::Absolute(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            MontyObject::path(full).into()
        }
        OsFunctionCall::WriteText(args) => {
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let char_len = args.data.chars().count() as i64;
            match vfs.write_file(&full, args.data.as_bytes()) {
                Ok(()) => MontyObject::int(char_len).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::AppendText(args) => {
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let char_len = args.data.chars().count() as i64;
            match vfs.append_file(&full, args.data.as_bytes()) {
                Ok(()) => MontyObject::int(char_len).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::WriteBytes(args) => {
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let n = args.data.len() as i64;
            match vfs.write_file(&full, &args.data) {
                Ok(()) => MontyObject::int(n).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::AppendBytes(args) => {
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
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
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let n = args.data.len() as i64;
            match vfs.write_at(&full, args.offset, &args.data) {
                Ok(_) => MontyObject::int(n).into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Open(args) => {
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let res: Result<(), VfsError> = match args.mode {
                FileMode::Read(_) => match vfs.stat(&full) {
                    Ok(st) if st.file_type == FileType::Dir => Err(VfsError::new(
                        VfsErrorCode::Eisdir,
                        format!("Is a directory: {full}"),
                    )),
                    Ok(_) => Ok(()),
                    Err(e) => Err(e),
                },
                FileMode::ReadUpdate(_) => match vfs.stat(&full) {
                    Ok(st) if st.file_type == FileType::Dir => Err(VfsError::new(
                        VfsErrorCode::Eisdir,
                        format!("Is a directory: {full}"),
                    )),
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
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            // Use `lstat` so dangling symlinks are rejected under O_CREAT|O_EXCL semantics.
            match vfs.lstat(&full) {
                Ok(_) => {
                    return vfs_err_to_monty_exc(
                        &VfsError::new(VfsErrorCode::Eexist, format!("File exists: {full}")),
                        &full,
                    )
                    .into();
                }
                Err(e) if e.code != VfsErrorCode::Enoent => {
                    return vfs_err_to_monty_exc(&e, &full).into();
                }
                Err(_) => {}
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
            let full = match resolve_os_path(cwd, args.path.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            if args.exist_ok
                && let Ok(st) = vfs.stat(&full)
                && st.file_type == FileType::Dir
            {
                return MontyObject::none().into();
            }
            match vfs.mkdir(&full, args.parents) {
                Ok(()) => MontyObject::none().into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Unlink(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match vfs.unlink(&full) {
                Ok(()) => MontyObject::none().into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Rmdir(p) => {
            let full = match resolve_os_path(cwd, p.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            match vfs.rmdir(&full) {
                Ok(()) => MontyObject::none().into(),
                Err(e) => vfs_err_to_monty_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Rename(args) => {
            let src = match resolve_os_path(cwd, args.src.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
            let dst = match resolve_os_path(cwd, args.dst.as_str()) {
                Ok(v) => v,
                Err(exc) => return exc.into(),
            };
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
            let size = args.size as usize;
            if size > MAX_URANDOM_BYTES {
                return MontyException::new(
                    ExcType::ValueError,
                    Some(format!("urandom size ({size}) exceeds limit ({MAX_URANDOM_BYTES})")),
                )
                .into();
            }
            let mut buf = vec![0u8; size];
            if size > 0
                && let Err(e) = getrandom::fill(&mut buf)
            {
                return MontyException::new(
                    ExcType::OSError,
                    Some(format!("CSPRNG failed: {e}")),
                )
                .into();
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
                    aborted_hit.store(true, Ordering::Relaxed);
                    return MontyException::new(
                        ExcType::KeyboardInterrupt,
                        Some("execution aborted".to_string()),
                    )
                    .into();
                }
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    timed_out_hit.store(true, Ordering::Relaxed);
                    return MontyException::new(
                        ExcType::TimeoutError,
                        Some("time limit exceeded".to_string()),
                    )
                    .into();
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
                let Ok(full) = resolve_vfs_path(cwd, candidate) else {
                    return ModuleRead::Missing;
                };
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

fn monty_arg_to_opt_bytes(obj: ObjectRef<'_>) -> Option<Vec<u8>> {
    if obj.type_name() == "NoneType" {
        return None;
    }
    if let MontyNode::Bytes(b) = monty_unstable::node(obj) {
        return Some(b.clone());
    }
    if let Some(s) = obj.as_str() {
        return Some(s.as_bytes().to_vec());
    }
    Some(obj.py_repr().into_bytes())
}

fn find_kwarg<'a>(
    kwargs: impl IntoIterator<Item = (ObjectRef<'a>, ObjectRef<'a>)>,
    names: &[&str],
) -> Option<ObjectRef<'a>> {
    for (k, v) in kwargs {
        if let Some(ks) = k.as_str()
            && names.contains(&ks)
        {
            return Some(v);
        }
    }
    None
}

enum MontyHostReply {
    Cli {
        call_id: u32,
        command: String,
        response: Option<HostCommandResponse>,
    },
    Ptc {
        call_id: u32,
        tool: String,
        response: Option<PtcToolResponse>,
    },
}

fn ptc_response_to_monty(resp: &PtcToolResponse) -> MontyObject {
    let mut pairs: Vec<(MontyObject, MontyObject)> = vec![(
        MontyObject::string("ok".to_string()),
        MontyObject::bool(resp.ok),
    )];
    if let Some(err) = &resp.error {
        pairs.push((
            MontyObject::string("error".to_string()),
            MontyObject::string(err.clone()),
        ));
    }
    match &resp.payload {
        PtcPayload::Json(v) => {
            pairs.push((
                MontyObject::string("data".to_string()),
                json_to_monty_object(v),
            ));
        }
        PtcPayload::Text(s) => {
            pairs.push((
                MontyObject::string("data".to_string()),
                MontyObject::string(s.clone()),
            ));
        }
        PtcPayload::Binary { media_type, data } => {
            pairs.push((
                MontyObject::string("media_type".to_string()),
                MontyObject::string(media_type.clone()),
            ));
            pairs.push((
                MontyObject::string("binary".to_string()),
                MontyObject::bytes(data.clone()),
            ));
        }
    }
    MontyObject::dict(pairs)
}

/// Execute Python 3 code in-process inside Monty on a Tokio blocking worker.
pub async fn exec_monty(
    code: String,
    vfs: Arc<dyn L1VfsOps>,
    opts: MontyExecOptions,
) -> Result<MontyExecResult, String> {
    let start = Instant::now();
    let mut env_map = BTreeMap::new();
    env_map.insert("HOME".to_string(), "/".to_string());
    env_map.insert("PWD".to_string(), opts.cwd.clone());
    for (k, v) in opts.env {
        env_map.insert(k, v);
    }

    let (input_names, input_values): (Vec<String>, Vec<MontyObject>) = match opts.inputs_json {
        Some(raw) if !raw.is_empty() => {
            let parsed: serde_json::Value =
                serde_json::from_str(&raw).map_err(|e| format!("Invalid inputsJson: {e}"))?;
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

    let abort_flag = opts
        .abort_handle
        .as_ref()
        .map(L1AbortHandle::flag)
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let tokio_handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || -> MontyExecResult {
        let deadline = opts
            .timeout_ms
            .filter(|&ms| ms > 0)
            .map(|ms| Instant::now() + Duration::from_millis(ms));
        let stdout_cap = Arc::new(Mutex::new(L1OutputCapture::new(
            opts.max_output_bytes,
            opts.on_stdout_chunk,
        )));
        let stderr_cap = Arc::new(Mutex::new(L1OutputCapture::new(
            opts.max_output_bytes,
            opts.on_stderr_chunk,
        )));

        let import_dir = if opts.script_name != "<string>"
            && opts.script_name != "<stdin>"
            && opts.script_name != "main.py"
        {
            resolve_vfs_path(&opts.cwd, &opts.script_name)
                .ok()
                .and_then(|full| {
                    Path::new(&full)
                        .parent()
                        .and_then(|p| p.to_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| opts.cwd.clone())
        } else {
            opts.cwd.clone()
        };

        const BUILTIN_NAMES: &[&str] = &[
            "stdin_text",
            "argv",
            "list_tools",
            "call_tool",
            "ptc_list",
            "ptc_call",
        ];
        let ptc_name_set: HashSet<String> = opts
            .ptc_tool_names
            .iter()
            .filter(|n| is_valid_identifier(n) && !BUILTIN_NAMES.contains(&n.as_str()))
            .cloned()
            .collect();

        let (exit_code, value_json, error_msg, timed_out, aborted) = {
            let _alloc_guard = MontyAllocGuard::enter();

            struct AbortHandlesGuard(Vec<tokio::task::JoinHandle<()>>);
            impl Drop for AbortHandlesGuard {
                fn drop(&mut self) {
                    without_monty_tracking(|| {
                        for h in self.0.drain(..) {
                            h.abort();
                        }
                    });
                }
            }
            let mut spawned_handles = AbortHandlesGuard(Vec::new());

            let mut runner = match MontyRun::new(
                code,
                &opts.script_name,
                input_names,
                CompileOptions::default(),
            ) {
                Ok(r) => r,
                Err(exc) => {
                    let msg = exc.to_string();
                    push_capture(&stderr_cap, format!("{msg}\n").as_bytes());
                    return build_monty_result(
                        (1, None, Some(msg), false, abort_flag.load(Ordering::Relaxed)),
                        stdout_cap,
                        stderr_cap,
                        start,
                    );
                }
            };
            runner.set_cwd(&opts.cwd);

            let mut limits = ResourceLimits::default()
                .max_recursion_depth(opts.max_recursion_depth)
                .max_memory(opts.memory_limit_bytes);
            if let Some(ms) = opts.timeout_ms.filter(|&m| m > 0) {
                limits = limits.max_feed_duration(Duration::from_millis(ms));
            }
            let tracker = ResourceTracker::new(limits);

            let aborted_hit = Arc::new(AtomicBool::new(false));
            let timed_out_hit = Arc::new(AtomicBool::new(false));
            let mut writer = CapturePrintWriter {
                stdout: Arc::clone(&stdout_cap),
                stderr: Arc::clone(&stderr_cap),
                abort_flag: Arc::clone(&abort_flag),
                aborted_hit: Arc::clone(&aborted_hit),
                timed_out_hit: Arc::clone(&timed_out_hit),
                deadline,
            };

            let (reply_tx, reply_rx) = mpsc::channel::<MontyHostReply>();
            let mut pending_calls: usize = 0;

            let classify_exc = |exc: MontyException,
                                stderr_cap: &Arc<Mutex<L1OutputCapture>>,
                                abort_flag: &AtomicBool,
                                aborted_hit: &AtomicBool,
                                timed_out_hit: &AtomicBool,
                                deadline: Option<Instant>|
             -> (i32, Option<String>, Option<String>, bool, bool) {
                if abort_flag.load(Ordering::Relaxed) || aborted_hit.load(Ordering::Relaxed) {
                    return (1, None, None, false, true);
                }
                if timed_out_hit.load(Ordering::Relaxed)
                    || (exc.exc_type() == ExcType::TimeoutError
                        && deadline.is_some_and(|dl| Instant::now() >= dl))
                {
                    return (1, None, None, true, false);
                }
                let msg = exc.to_string();
                push_capture(stderr_cap, format!("{msg}\n").as_bytes());
                (1, None, Some(msg), false, false)
            };

            let mut progress = match runner.start(
                input_values,
                tracker,
                PrintWriter::Callback(&mut writer),
            ) {
                Ok(p) => p,
                Err(exc) => {
                    let out = classify_exc(
                        exc,
                        &stderr_cap,
                        &abort_flag,
                        &aborted_hit,
                        &timed_out_hit,
                        deadline,
                    );
                    return build_monty_result(out, stdout_cap, stderr_cap, start);
                }
            };

            loop {
                if abort_flag.load(Ordering::Relaxed) || aborted_hit.load(Ordering::Relaxed) {
                    break (1, None, None, false, true);
                }
                if timed_out_hit.load(Ordering::Relaxed)
                    || deadline.is_some_and(|dl| Instant::now() >= dl)
                {
                    break (1, None, None, true, false);
                }

                match progress {
                    RunProgress::Complete(obj) => {
                        match without_monty_tracking(|| monty_ref_to_json(obj.as_ref())) {
                            Ok(val_opt) => {
                                let json_str = val_opt.and_then(|v| serde_json::to_string(&v).ok());
                                break (0, json_str, None, false, false);
                            }
                            Err(msg) => {
                                push_capture(&stderr_cap, format!("{msg}\n").as_bytes());
                                break (1, None, Some(msg), false, false);
                            }
                        }
                    }
                    RunProgress::OsCall(os_call) => {
                        let eff_cwd = if matches!(os_call.function_call, OsFunctionCall::Import(_))
                        {
                            import_dir.as_str()
                        } else {
                            opts.cwd.as_str()
                        };
                        let result = handle_os_call(
                            os_call.function_call.clone(),
                            vfs.as_ref(),
                            eff_cwd,
                            &env_map,
                            deadline,
                            &abort_flag,
                            &aborted_hit,
                            &timed_out_hit,
                        );
                        progress = match os_call.resume(result, PrintWriter::Callback(&mut writer))
                        {
                            Ok(p) => p,
                            Err(exc) => {
                                break classify_exc(
                                    exc,
                                    &stderr_cap,
                                    &abort_flag,
                                    &aborted_hit,
                                    &timed_out_hit,
                                    deadline,
                                );
                            }
                        };
                    }
                    RunProgress::NameLookup(lookup) => {
                        let res = if lookup.object_id().is_none() {
                            match lookup.name.as_str() {
                                "stdin_text" => {
                                    NameLookupResult::Value(MontyObject::string(opts.stdin.clone()))
                                }
                                "argv" => NameLookupResult::Value(MontyObject::list(
                                    opts.argv.iter().cloned().map(MontyObject::string),
                                )),
                                "list_tools" => NameLookupResult::Value(MontyObject::function(
                                    "list_tools",
                                    None,
                                )),
                                "call_tool" => NameLookupResult::Value(MontyObject::function(
                                    "call_tool",
                                    None,
                                )),
                                "ptc_list" => NameLookupResult::Value(MontyObject::function(
                                    "ptc_list",
                                    None,
                                )),
                                "ptc_call" => NameLookupResult::Value(MontyObject::function(
                                    "ptc_call",
                                    None,
                                )),
                                other if ptc_name_set.contains(other) => NameLookupResult::Value(
                                    MontyObject::function(other.to_string(), None),
                                ),
                                _ => NameLookupResult::Undefined,
                            }
                        } else {
                            NameLookupResult::Undefined
                        };
                        progress = match lookup.resume(res, PrintWriter::Callback(&mut writer)) {
                            Ok(p) => p,
                            Err(exc) => {
                                break classify_exc(
                                    exc,
                                    &stderr_cap,
                                    &abort_flag,
                                    &aborted_hit,
                                    &timed_out_hit,
                                    deadline,
                                );
                            }
                        };
                    }
                    RunProgress::FunctionCall(fn_call) => {
                        let fn_name = fn_call.function_name.clone();
                        match fn_name.as_str() {
                            "list_tools" => {
                                let list = MontyObject::list(
                                    opts.cli_tool_names.iter().cloned().map(MontyObject::string),
                                );
                                progress = match fn_call
                                    .resume(list, PrintWriter::Callback(&mut writer))
                                {
                                    Ok(p) => p,
                                    Err(exc) => {
                                        break classify_exc(
                                            exc,
                                            &stderr_cap,
                                            &abort_flag,
                                            &aborted_hit,
                                            &timed_out_hit,
                                            deadline,
                                        );
                                    }
                                };
                            }
                            "ptc_list" => {
                                let list = MontyObject::list(
                                    opts.ptc_tool_names.iter().cloned().map(MontyObject::string),
                                );
                                progress = match fn_call
                                    .resume(list, PrintWriter::Callback(&mut writer))
                                {
                                    Ok(p) => p,
                                    Err(exc) => {
                                        break classify_exc(
                                            exc,
                                            &stderr_cap,
                                            &abort_flag,
                                            &aborted_hit,
                                            &timed_out_hit,
                                            deadline,
                                        );
                                    }
                                };
                            }
                            "call_tool" => {
                                if pending_calls >= MAX_INFLIGHT_TOOL_CALLS {
                                    let exc = MontyException::new(
                                        ExcType::RuntimeError,
                                        Some("too many concurrent in-flight tool calls".to_string()),
                                    );
                                    progress = match fn_call
                                        .resume(exc, PrintWriter::Callback(&mut writer))
                                    {
                                        Ok(p) => p,
                                        Err(e) => {
                                            break classify_exc(
                                                e,
                                                &stderr_cap,
                                                &abort_flag,
                                                &aborted_hit,
                                                &timed_out_hit,
                                                deadline,
                                            );
                                        }
                                    };
                                    continue;
                                }
                                let call_id = fn_call.call_id;
                                let jh = without_monty_tracking(|| {
                                    let command = fn_call
                                        .args
                                        .arg(0)
                                        .or_else(|| {
                                            find_kwarg(fn_call.args.kwargs(), &["command", "name"])
                                        })
                                        .map(monty_arg_to_string)
                                        .unwrap_or_default();
                                    let args: Vec<String> = fn_call
                                        .args
                                        .arg(1)
                                        .or_else(|| find_kwarg(fn_call.args.kwargs(), &["args"]))
                                        .and_then(|a| a.items())
                                        .map(|items| {
                                            items.into_iter().map(monty_arg_to_string).collect()
                                        })
                                        .unwrap_or_default();
                                    let stdin_bytes = fn_call
                                        .args
                                        .arg(2)
                                        .or_else(|| find_kwarg(fn_call.args.kwargs(), &["stdin"]))
                                        .and_then(monty_arg_to_opt_bytes)
                                        .unwrap_or_default();

                                    let tx = reply_tx.clone();
                                    let cmd_name = command.clone();
                                    let req = HostCommandRequest {
                                        command,
                                        args,
                                        env: env_map
                                            .iter()
                                            .map(|(k, v)| (k.clone(), v.clone()))
                                            .collect(),
                                        cwd: opts.cwd.clone(),
                                        stdin: stdin_bytes,
                                    };
                                    let h_opt = opts.cli_handler.clone();
                                    tokio_handle.spawn(async move {
                                        let response = match h_opt {
                                            Some(h) => h(req).await,
                                            None => None,
                                        };
                                        let _ = tx.send(MontyHostReply::Cli {
                                            call_id,
                                            command: cmd_name,
                                            response,
                                        });
                                    })
                                });
                                spawned_handles.0.push(jh);
                                pending_calls += 1;
                                progress = match fn_call
                                    .resume_pending(PrintWriter::Callback(&mut writer))
                                {
                                    Ok(p) => p,
                                    Err(exc) => {
                                        break classify_exc(
                                            exc,
                                            &stderr_cap,
                                            &abort_flag,
                                            &aborted_hit,
                                            &timed_out_hit,
                                            deadline,
                                        );
                                    }
                                };
                            }
                            "ptc_call" => {
                                if pending_calls >= MAX_INFLIGHT_TOOL_CALLS {
                                    let exc = MontyException::new(
                                        ExcType::RuntimeError,
                                        Some("too many concurrent in-flight tool calls".to_string()),
                                    );
                                    progress = match fn_call
                                        .resume(exc, PrintWriter::Callback(&mut writer))
                                    {
                                        Ok(p) => p,
                                        Err(e) => {
                                            break classify_exc(
                                                e,
                                                &stderr_cap,
                                                &abort_flag,
                                                &aborted_hit,
                                                &timed_out_hit,
                                                deadline,
                                            );
                                        }
                                    };
                                    continue;
                                }
                                let parsed_req: Result<(String, serde_json::Value, Option<Vec<u8>>), String> =
                                    without_monty_tracking(|| {
                                        let tool = fn_call
                                            .args
                                            .arg(0)
                                            .or_else(|| {
                                                find_kwarg(fn_call.args.kwargs(), &["name", "tool"])
                                            })
                                            .map(monty_arg_to_string)
                                            .unwrap_or_default();
                                        let args_json = match fn_call
                                            .args
                                            .arg(1)
                                            .or_else(|| find_kwarg(fn_call.args.kwargs(), &["args"]))
                                        {
                                            Some(v) => monty_ref_to_json(v)?
                                                .unwrap_or_else(|| serde_json::json!({})),
                                            None => serde_json::json!({}),
                                        };
                                        let binary_input = fn_call
                                            .args
                                            .arg(2)
                                            .or_else(|| {
                                                find_kwarg(fn_call.args.kwargs(), &["binary_input"])
                                            })
                                            .and_then(monty_arg_to_opt_bytes);
                                        Ok((tool, args_json, binary_input))
                                    });
                                let (tool, args_json, binary_input) = match parsed_req {
                                    Ok(v) => v,
                                    Err(msg) => {
                                        let exc = MontyException::new(ExcType::ValueError, Some(msg));
                                        progress = match fn_call
                                            .resume(exc, PrintWriter::Callback(&mut writer))
                                        {
                                            Ok(p) => p,
                                            Err(e) => {
                                                break classify_exc(
                                                    e,
                                                    &stderr_cap,
                                                    &abort_flag,
                                                    &aborted_hit,
                                                    &timed_out_hit,
                                                    deadline,
                                                );
                                            }
                                        };
                                        continue;
                                    }
                                };
                                let call_id = fn_call.call_id;
                                let jh = without_monty_tracking(|| {
                                    let tx = reply_tx.clone();
                                    let tool_name = tool.clone();
                                    let req = PtcToolRequest {
                                        tool,
                                        args: args_json,
                                        binary_input,
                                        cwd: opts.cwd.clone(),
                                        cancel_token: CancelToken::new(),
                                    };
                                    let h_opt = opts.ptc_handler.clone();
                                    tokio_handle.spawn(async move {
                                        let response = match h_opt {
                                            Some(h) => h(req).await,
                                            None => None,
                                        };
                                        let _ = tx.send(MontyHostReply::Ptc {
                                            call_id,
                                            tool: tool_name,
                                            response,
                                        });
                                    })
                                });
                                spawned_handles.0.push(jh);
                                pending_calls += 1;
                                progress = match fn_call
                                    .resume_pending(PrintWriter::Callback(&mut writer))
                                {
                                    Ok(p) => p,
                                    Err(exc) => {
                                        break classify_exc(
                                            exc,
                                            &stderr_cap,
                                            &abort_flag,
                                            &aborted_hit,
                                            &timed_out_hit,
                                            deadline,
                                        );
                                    }
                                };
                            }
                            other if ptc_name_set.contains(other) => {
                                if pending_calls >= MAX_INFLIGHT_TOOL_CALLS {
                                    let exc = MontyException::new(
                                        ExcType::RuntimeError,
                                        Some("too many concurrent in-flight tool calls".to_string()),
                                    );
                                    progress = match fn_call
                                        .resume(exc, PrintWriter::Callback(&mut writer))
                                    {
                                        Ok(p) => p,
                                        Err(e) => {
                                            break classify_exc(
                                                e,
                                                &stderr_cap,
                                                &abort_flag,
                                                &aborted_hit,
                                                &timed_out_hit,
                                                deadline,
                                            );
                                        }
                                    };
                                    continue;
                                }
                                // Support `await tool(k="v")` and `await tool({"k": "v"})`; reject
                                // unexpected positional args with TypeError instead of silently dropping them.
                                let parsed_args: Result<serde_json::Map<String, serde_json::Value>, MontyException> =
                                    without_monty_tracking(|| {
                                        if fn_call.args.arg(1).is_some() {
                                            return Err(MontyException::new(
                                                ExcType::TypeError,
                                                Some(format!(
                                                    "PTC tool '{other}' expects keyword arguments or a single dict"
                                                )),
                                            ));
                                        }
                                        let mut map = serde_json::Map::new();
                                        if let Some(first) = fn_call.args.arg(0)
                                            && first.type_name() != "NoneType"
                                        {
                                            match monty_ref_to_json(first) {
                                                Ok(Some(serde_json::Value::Object(obj))) => {
                                                    map.extend(obj);
                                                }
                                                Ok(_) => {
                                                    return Err(MontyException::new(
                                                        ExcType::TypeError,
                                                        Some(format!(
                                                            "PTC tool '{other}' expects keyword arguments or a single dict"
                                                        )),
                                                    ));
                                                }
                                                Err(msg) => {
                                                    return Err(MontyException::new(
                                                        ExcType::ValueError,
                                                        Some(msg),
                                                    ));
                                                }
                                            }
                                        }
                                        for (k, v) in fn_call.args.kwargs() {
                                            if let Some(key) = k.as_str() {
                                                let json_val = monty_ref_to_json(v)
                                                    .map_err(|msg| {
                                                        MontyException::new(
                                                            ExcType::ValueError,
                                                            Some(msg),
                                                        )
                                                    })?
                                                    .unwrap_or(serde_json::Value::Null);
                                                map.insert(key.to_string(), json_val);
                                            }
                                        }
                                        Ok(map)
                                    });
                                let map = match parsed_args {
                                    Ok(m) => m,
                                    Err(exc) => {
                                        progress = match fn_call
                                            .resume(exc, PrintWriter::Callback(&mut writer))
                                        {
                                            Ok(p) => p,
                                            Err(e) => {
                                                break classify_exc(
                                                    e,
                                                    &stderr_cap,
                                                    &abort_flag,
                                                    &aborted_hit,
                                                    &timed_out_hit,
                                                    deadline,
                                                );
                                            }
                                        };
                                        continue;
                                    }
                                };
                                let call_id = fn_call.call_id;
                                let jh = without_monty_tracking(|| {
                                    let tx = reply_tx.clone();
                                    let tool_name = other.to_string();
                                    let req = PtcToolRequest {
                                        tool: tool_name.clone(),
                                        args: serde_json::Value::Object(map),
                                        binary_input: None,
                                        cwd: opts.cwd.clone(),
                                        cancel_token: CancelToken::new(),
                                    };
                                    let h_opt = opts.ptc_handler.clone();
                                    tokio_handle.spawn(async move {
                                        let response = match h_opt {
                                            Some(h) => h(req).await,
                                            None => None,
                                        };
                                        let _ = tx.send(MontyHostReply::Ptc {
                                            call_id,
                                            tool: tool_name,
                                            response,
                                        });
                                    })
                                });
                                spawned_handles.0.push(jh);
                                pending_calls += 1;
                                progress = match fn_call
                                    .resume_pending(PrintWriter::Callback(&mut writer))
                                {
                                    Ok(p) => p,
                                    Err(exc) => {
                                        break classify_exc(
                                            exc,
                                            &stderr_cap,
                                            &abort_flag,
                                            &aborted_hit,
                                            &timed_out_hit,
                                            deadline,
                                        );
                                    }
                                };
                            }
                            _ => {
                                let exc =
                                    ExtFunctionResult::not_found_exception(&fn_call.function_name);
                                progress = match fn_call
                                    .resume(exc, PrintWriter::Callback(&mut writer))
                                {
                                    Ok(p) => p,
                                    Err(exc) => {
                                        break classify_exc(
                                            exc,
                                            &stderr_cap,
                                            &abort_flag,
                                            &aborted_hit,
                                            &timed_out_hit,
                                            deadline,
                                        );
                                    }
                                };
                            }
                        }
                    }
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
                            match reply_rx.recv_timeout(wait_dur) {
                                Ok(r) => break Some(r),
                                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                                Err(mpsc::RecvTimeoutError::Disconnected) => break None,
                            }
                        };

                        let Some(first_reply) = reply else {
                            let is_abort = abort_flag.load(Ordering::Relaxed);
                            let is_timeout =
                                !is_abort && deadline.is_some_and(|dl| Instant::now() >= dl);
                            break (1, None, None, is_timeout, is_abort);
                        };

                        let mut resolved = Vec::new();
                        let mut push_reply = |r: MontyHostReply| {
                            pending_calls = pending_calls.saturating_sub(1);
                            // Convert into Monty-tracked objects, then drop host-allocated reply
                            // buffers outside Monty tracking so `LIVE_MEMORY` stays balanced.
                            match r {
                                MontyHostReply::Cli {
                                    call_id,
                                    command,
                                    response,
                                } => {
                                    let converted = match response {
                                        None => ExtFunctionResult::Error(MontyException::new(
                                            ExcType::RuntimeError,
                                            Some(format!("Tool not found: {command}")),
                                        )),
                                        Some(resp) => {
                                            let obj = MontyObject::dict([
                                                (
                                                    MontyObject::string("exitCode"),
                                                    MontyObject::int(resp.exit_code as i64),
                                                ),
                                                (
                                                    MontyObject::string("stdout"),
                                                    MontyObject::string(
                                                        String::from_utf8_lossy(&resp.stdout)
                                                            .into_owned(),
                                                    ),
                                                ),
                                                (
                                                    MontyObject::string("stderr"),
                                                    MontyObject::string(
                                                        String::from_utf8_lossy(&resp.stderr)
                                                            .into_owned(),
                                                    ),
                                                ),
                                            ]);
                                            without_monty_tracking(|| drop(resp));
                                            ExtFunctionResult::Return(obj)
                                        }
                                    };
                                    resolved.push((call_id, converted));
                                }
                                MontyHostReply::Ptc {
                                    call_id,
                                    tool,
                                    response,
                                } => {
                                    let converted = match response {
                                        None => ExtFunctionResult::Error(MontyException::new(
                                            ExcType::RuntimeError,
                                            Some(format!("PTC tool not found: {tool}")),
                                        )),
                                        Some(resp) => {
                                            let obj = ptc_response_to_monty(&resp);
                                            without_monty_tracking(|| drop(resp));
                                            ExtFunctionResult::Return(obj)
                                        }
                                    };
                                    resolved.push((call_id, converted));
                                }
                            }
                        };
                        push_reply(first_reply);
                        while let Ok(more) = reply_rx.try_recv() {
                            push_reply(more);
                        }

                        progress = match fut.resume(resolved, PrintWriter::Callback(&mut writer)) {
                            Ok(p) => p,
                            Err(exc) => {
                                break classify_exc(
                                    exc,
                                    &stderr_cap,
                                    &abort_flag,
                                    &aborted_hit,
                                    &timed_out_hit,
                                    deadline,
                                );
                            }
                        };
                    }
                }
            }
        };

        build_monty_result(
            (exit_code, value_json, error_msg, timed_out, aborted),
            stdout_cap,
            stderr_cap,
            start,
        )
    })
    .await
    .map_err(|e| format!("Monty worker panicked: {e}"))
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
) -> MontyExecResult {
    let (stdout, stdout_truncated) = Arc::try_unwrap(stdout_cap)
        .ok()
        .and_then(|m| m.into_inner().ok())
        .map(L1OutputCapture::into_parts)
        .unwrap_or_default();
    let (stderr, stderr_truncated) = Arc::try_unwrap(stderr_cap)
        .ok()
        .and_then(|m| m.into_inner().ok())
        .map(L1OutputCapture::into_parts)
        .unwrap_or_default();
    MontyExecResult {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l1_common::SharedVfsL1Adapter;
    use nanocell_vfs::{MkdirOptions, SqliteVfs, Vfs, WriteFileOptions};

    type TestVfs = Arc<Mutex<Box<dyn Vfs>>>;

    fn make_l1_vfs() -> (TestVfs, Arc<dyn L1VfsOps>) {
        let mut sqlite = SqliteVfs::in_memory().unwrap();
        sqlite
            .mkdir(
                "/work/sub",
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        sqlite
            .write_file("/work/outside.txt", b"outer", WriteFileOptions::default())
            .unwrap();
        sqlite
            .symlink("/work/missing_target", "/work/dangling_link")
            .unwrap();
        let shared: Arc<Mutex<Box<dyn Vfs>>> = Arc::new(Mutex::new(Box::new(sqlite)));
        let ops: Arc<dyn L1VfsOps> = Arc::new(SharedVfsL1Adapter(Arc::clone(&shared)));
        (shared, ops)
    }

    #[tokio::test]
    async fn monty_abort_interrupts_cpu_loop_and_preserves_user_timeout_error() {
        let (_, vfs) = make_l1_vfs();

        // 1. `abort_handle.abort()` stops pure CPU loop cleanly
        let abort = L1AbortHandle::new();
        let abort_trigger = abort.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            abort_trigger.abort();
        });
        let res = exec_monty(
            "while True:\n    pass".to_string(),
            Arc::clone(&vfs),
            MontyExecOptions {
                timeout_ms: Some(5_000),
                abort_handle: Some(abort),
                ..MontyExecOptions::default()
            },
        )
        .await
        .unwrap();
        assert!(res.aborted, "pure CPU loop must stop on abort()");
        assert!(res.duration_ms < 2_000.0);

        // 2. User-raised `TimeoutError` is reported as normal error, not sandbox timeout
        let user_err = exec_monty(
            "raise TimeoutError('upstream api timeout')".to_string(),
            Arc::clone(&vfs),
            MontyExecOptions {
                timeout_ms: Some(5_000),
                ..MontyExecOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(user_err.exit_code, 1);
        assert!(!user_err.timed_out);
        assert!(
            user_err
                .error
                .unwrap_or_default()
                .contains("upstream api timeout")
        );
    }

    #[tokio::test]
    async fn monty_bounds_dag_json_and_validates_ptc_args_and_fs_edges() {
        let (_, vfs) = make_l1_vfs();

        // 1. Exponential DAG return value hits JSON node budget cleanly instead of OOM
        let dag = exec_monty(
            "x = [1]\nfor _ in range(25):\n    x = [x, x]\nx".to_string(),
            Arc::clone(&vfs),
            MontyExecOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(dag.exit_code, 1);
        assert!(
            dag.error
                .unwrap_or_default()
                .contains("max JSON conversion node limit")
        );

        // 2. `ptc_call` treats explicit `None` as None (not `b"None"`), supports kwargs,
        // and direct tool call rejects unexpected positional args with TypeError.
        let observed = Arc::new(Mutex::new(Vec::<(String, Option<usize>)>::new()));
        let obs_clone = Arc::clone(&observed);
        let handler: PtcToolHandler = Arc::new(move |req: PtcToolRequest| {
            let obs = Arc::clone(&obs_clone);
            Box::pin(async move {
                obs.lock()
                    .unwrap()
                    .push((req.tool.clone(), req.binary_input.as_ref().map(Vec::len)));
                Some(PtcToolResponse::ok_json(req.args))
            })
        });
        let ptc_res = exec_monty(
            r#"
r1 = await ptc_call("echo", {"a": 1}, None)
r2 = await ptc_call(name="echo", args={"b": 2})
bad_pos = False
try:
    await echo(42)
except TypeError:
    bad_pos = True
{"r1": r1["data"], "r2": r2["data"], "bad_pos": bad_pos}
"#
            .to_string(),
            Arc::clone(&vfs),
            MontyExecOptions {
                ptc_tool_names: vec!["echo".to_string()],
                ptc_handler: Some(handler),
                ..MontyExecOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(ptc_res.exit_code, 0, "stderr: {}", ptc_res.stderr);
        let parsed: serde_json::Value =
            serde_json::from_str(ptc_res.value_json.as_deref().unwrap()).unwrap();
        assert_eq!(parsed["r1"]["a"], 1);
        assert_eq!(parsed["r2"]["b"], 2);
        assert_eq!(parsed["bad_pos"], true);
        {
            let calls = observed.lock().unwrap();
            assert_eq!(
                calls.as_slice(),
                &[("echo".to_string(), None), ("echo".to_string(), None)]
            );
        }

        // 3. `CreateExclusive` rejects dangling symlink under O_CREAT|O_EXCL semantics
        let abort_flag = Arc::new(AtomicBool::new(false));
        let aborted_hit = Arc::new(AtomicBool::new(false));
        let timed_out_hit = Arc::new(AtomicBool::new(false));
        let empty_env = BTreeMap::new();
        let excl_call = OsFunctionCall::CreateExclusive(monty_types::CreateExclusiveCallArgs {
            path: monty_types::MontyPath::from("/work/dangling_link"),
            mode: FileMode::Write(false),
            permissions: 0o644,
        });
        match handle_os_call(
            excl_call,
            vfs.as_ref(),
            "/work",
            &empty_env,
            None,
            &abort_flag,
            &aborted_hit,
            &timed_out_hit,
        ) {
            ExtFunctionResult::Error(exc) => assert_eq!(exc.exc_type(), ExcType::FileExistsError),
            other => panic!("expected FileExistsError on dangling symlink, got {other:?}"),
        }

        // 4. `VfsScanSource::full_path` cannot escape `root` via `..`
        let scan_src = VfsScanSource {
            vfs: vfs.as_ref(),
            root: "/work/sub".to_string(),
            visits: 0,
            budget_bytes: 0,
            deadline: None,
            abort_flag: &abort_flag,
            aborted_hit: &aborted_hit,
            timed_out_hit: &timed_out_hit,
        };
        assert_eq!(scan_src.full_path("../outside.txt"), None);
        assert_eq!(scan_src.full_path("a/../../outside.txt"), None);
        assert_eq!(
            scan_src.full_path("a/../inner.txt").as_deref(),
            Some("/work/sub/inner.txt")
        );

        // 5. `os.urandom(>4MiB)` rejects with ValueError
        let fs_res = exec_monty(
            r#"
import os
urandom_rejected = False
try:
    os.urandom(5 * 1024 * 1024)
except ValueError:
    urandom_rejected = True
{"urandom_rejected": urandom_rejected}
"#
            .to_string(),
            Arc::clone(&vfs),
            MontyExecOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            fs_res.exit_code, 0,
            "stderr: {} error: {:?}",
            fs_res.stderr, fs_res.error
        );
        let fs_val: serde_json::Value =
            serde_json::from_str(fs_res.value_json.as_deref().unwrap()).unwrap();
        assert_eq!(fs_val["urandom_rejected"], true);
    }
}
