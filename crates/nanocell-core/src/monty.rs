//! Pure-Rust L1 Monty Python 3 runtime with native binary-safe async PTC.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use monty::{MontyRun, RunProgress};
use monty_types::{
    CompileOptions, ExcType, ExtFunctionResult, FileMode, ModuleFile, MontyException,
    MontyFileHandle, MontyObject, MontyUuid, NameLookupResult, ObjectRef, OsFunctionCall,
    PrintWriter, PrintWriterCallback, ResourceLimits, ResourceTracker, dir_stat, file_stat,
    scan::{EntryInfo, Listing, ScanReply, ScanSource, collect_scan},
    symlink_stat,
    unstable::{self as monty_unstable, MontyNode},
};
use nanocell_engine::{
    DEFAULT_HTTP_MAX_REDIRECTS, DEFAULT_HTTP_MAX_RESPONSE_BYTES, HttpErrorKind, HttpRequest,
    NetworkBlockTracker, NetworkPolicy, OutputChunkCallback, execute_http_request,
};
use nanocell_vfs::{FileType, VfsError, VfsErrorCode};

use crate::l1_common::{
    CancelToken, L1AbortHandle, L1OutputCapture, L1VfsOps, MontyAllocGuard, resolve_vfs_path,
    without_monty_tracking,
};
use crate::ptc::{
    PtcPayload, PtcRenderedCatalog, PtcToolHandler, PtcToolRequest, PtcToolResponse, PtcToolSpec,
    PtcUsageTracker, is_valid_python_identifier, resolve_ptc_spec, sanitize_identifier_alias,
};
use crate::py_http::build_native_py_http_bridge_module;
use crate::py_yaml::{
    build_native_py_yaml_bridge_module, execute_py_yaml_dump, execute_py_yaml_parse_all,
};
use crate::stdlib::{PY_EXT_STDLIB_DIR, PY_STDLIB_DIR, lookup_builtin_stdlib_file};

pub const DEFAULT_MONTY_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_MONTY_MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub const DEFAULT_MONTY_MAX_RECURSION_DEPTH: usize = 500;
const MAX_JSON_CONVERT_NODES: usize = 100_000;
const MAX_JSON_CONVERT_DEPTH: usize = 128;
const MAX_INFLIGHT_TOOL_CALLS: usize = 64;
const MAX_URANDOM_BYTES: usize = 4 * 1024 * 1024;
const PTC_MODULE_UUID: MontyUuid = MontyUuid::from_u128(0x4e414e4f_43454c4c_5054435f_4d4f4401);
const PTC_INVOKE_PREFIX: &str = "__ptc_invoke__:";

fn ptc_namespace_uuid(ns: &str) -> MontyUuid {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in ns.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    MontyUuid::from_u128((0x4e414e4f_43454c4c_u128 << 64) | u128::from(hash))
}

/// Configuration for a pure-Rust L1 Monty Python execution.
pub struct MontyExecOptions {
    pub cwd: String,
    pub script_name: String,
    pub env: BTreeMap<String, String>,
    pub stdin: String,
    pub argv: Vec<String>,
    pub inputs_json: Option<String>,
    pub ptc_tool_names: Vec<String>,
    /// Full PTC tool specifications (namespaces, JSON schemas, docstrings, preset flags).
    pub ptc_specs: Vec<PtcToolSpec>,
    /// Shared or per-run usage tracker powering `ptc.all()` progressive disclosure.
    pub ptc_usage: Option<Arc<PtcUsageTracker>>,
    /// When `true`, Monty records non-preset tool invocations into `ptc_usage` before
    /// invoking `ptc_handler`.
    pub record_usage_on_dispatch: bool,
    /// Display path shown in `.pyi` headers / docstrings (default `"~/nanocell/tools"`).
    pub ptc_tools_display_dir: String,
    pub timeout_ms: Option<u64>,
    pub memory_limit_bytes: usize,
    pub max_recursion_depth: usize,
    pub max_output_bytes: usize,
    pub on_stdout_chunk: Option<OutputChunkCallback>,
    pub on_stderr_chunk: Option<OutputChunkCallback>,
    pub ptc_handler: Option<PtcToolHandler>,
    pub abort_handle: Option<L1AbortHandle>,
    /// Allow outbound HTTP/HTTPS requests (`requests` / `urllib3` / `urllib.request`).
    /// Ignored when `network_policy` is `Some`.
    pub allow_network: bool,
    /// Optional granular network access control policy (CIDR/domain allow & deny + SSRF + proxy).
    pub network_policy: Option<Arc<NetworkPolicy>>,
    /// Optional shared network block tracker (used by L2→L1 bridges to report blocked requests
    /// directly into the parent L2 execution's telemetry).
    pub network_blocks: Option<Arc<NetworkBlockTracker>>,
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
            ptc_tool_names: Vec::new(),
            ptc_specs: Vec::new(),
            ptc_usage: None,
            record_usage_on_dispatch: true,
            ptc_tools_display_dir: "~/nanocell/tools".to_string(),
            timeout_ms: Some(60_000),
            memory_limit_bytes: DEFAULT_MONTY_MEMORY_LIMIT_BYTES,
            max_recursion_depth: DEFAULT_MONTY_MAX_RECURSION_DEPTH,
            max_output_bytes: DEFAULT_MONTY_MAX_OUTPUT_BYTES,
            on_stdout_chunk: None,
            on_stderr_chunk: None,
            ptc_handler: None,
            abort_handle: None,
            allow_network: true,
            network_policy: None,
            network_blocks: None,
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
    pub network_blocked_count: usize,
    pub network_blocked_targets: Vec<String>,
    pub escalation_hint: Option<nanocell_engine::EscalationHint>,
}

#[derive(serde::Deserialize)]
struct PyHttpRequestMeta {
    method: Option<String>,
    url: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    timeout_ms: Option<u64>,
    follow_redirects: Option<bool>,
    max_redirects: Option<u32>,
    decompress: Option<bool>,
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

/// Find the byte offset right after leading comments/blank lines, an optional module docstring,
/// and any `from __future__ import ...` statements so an injected import is always syntactically valid.
fn find_python_prelude_insert_offset(source: &str) -> usize {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut pos = if source.starts_with('\u{feff}') { 3 } else { 0 };
    let mut saw_docstring = false;

    loop {
        // Skip blank lines and `# ...` comments.
        let line_start = pos;
        while pos < len && (bytes[pos] == b' ' || bytes[pos] == b'\t' || bytes[pos] == b'\r') {
            pos += 1;
        }
        if pos >= len {
            return line_start;
        }
        if bytes[pos] == b'\n' {
            pos += 1;
            continue;
        }
        if bytes[pos] == b'#' {
            while pos < len && bytes[pos] != b'\n' {
                pos += 1;
            }
            if pos < len {
                pos += 1;
            }
            continue;
        }

        // Only consider top-level (column 0) docstrings and `from __future__` statements.
        if pos != line_start {
            return line_start;
        }

        let rest = &source[pos..];

        // Optional leading module docstring (`"""..."""`, `'''...'''`, or single-line string literal).
        if !saw_docstring {
            let prefix_len = rest
                .bytes()
                .take_while(|b| matches!(b, b'r' | b'R' | b'u' | b'U'))
                .count();
            let after_prefix = &rest[prefix_len..];
            let quote = if after_prefix.starts_with("\"\"\"") {
                Some("\"\"\"")
            } else if after_prefix.starts_with("'''") {
                Some("'''")
            } else if after_prefix.starts_with('"') {
                Some("\"")
            } else if after_prefix.starts_with('\'') {
                Some("'")
            } else {
                None
            };
            if let Some(q) = quote {
                let mut scan = pos + prefix_len + q.len();
                let mut closed = None;
                while scan < len {
                    if bytes[scan] == b'\\' {
                        scan = (scan + 2).min(len);
                        continue;
                    }
                    if source[scan..].starts_with(q) {
                        closed = Some(scan + q.len());
                        break;
                    }
                    scan += 1;
                }
                if let Some(end_q) = closed {
                    let mut after = end_q;
                    while after < len
                        && (bytes[after] == b' ' || bytes[after] == b'\t' || bytes[after] == b'\r')
                    {
                        after += 1;
                    }
                    if after < len && bytes[after] == b';' {
                        // Compound single-line statement (`"doc"; ...`) — do not split.
                        return line_start;
                    }
                    if after < len && bytes[after] == b'#' {
                        while after < len && bytes[after] != b'\n' {
                            after += 1;
                        }
                    }
                    if after == len || bytes[after] == b'\n' {
                        pos = if after < len { after + 1 } else { len };
                        saw_docstring = true;
                        continue;
                    }
                }
                return line_start;
            }
        }

        // `from __future__ import ...` (including parenthesized multi-line form).
        if rest.starts_with("from __future__ import") {
            let mut paren_depth: i32 = 0;
            let mut scan = pos;
            while scan < len {
                match bytes[scan] {
                    b'(' => paren_depth += 1,
                    b')' => paren_depth = (paren_depth - 1).max(0),
                    b'\\' if scan + 1 < len && bytes[scan + 1] == b'\n' => {
                        scan += 2;
                        continue;
                    }
                    b'\n' if paren_depth == 0 => {
                        scan += 1;
                        break;
                    }
                    _ => {}
                }
                scan += 1;
            }
            pos = scan;
            saw_docstring = true;
            continue;
        }

        return line_start;
    }
}

/// Inject Nanocell's built-in Python polyfills (currently `bytearray`, absent from upstream Monty)
/// lazily into scripts and imported `.py` modules that reference them.
fn inject_monty_builtin_polyfills<'a>(
    source: &'a str,
    module_name: Option<&str>,
) -> Cow<'a, str> {
    if module_name == Some("bytearray")
        || !source.contains("bytearray")
        || source.contains("from bytearray import")
        || source
            .lines()
            .any(|l| l.starts_with("class bytearray") || l.starts_with("def bytearray"))
    {
        return Cow::Borrowed(source);
    }
    let insert_at = find_python_prelude_insert_offset(source);
    let mut out = String::with_capacity(source.len() + 32);
    out.push_str(&source[..insert_at]);
    if insert_at > 0 && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("from bytearray import bytearray\n");
    out.push_str(&source[insert_at..]);
    Cow::Owned(out)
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
            if args.module == "bytearray" {
                let builtin_path = format!("{PY_STDLIB_DIR}/bytearray.py");
                if let Some(src) = lookup_builtin_stdlib_file(&builtin_path) {
                    return ExtFunctionResult::ModuleFile(ModuleFile {
                        path: builtin_path,
                        source: src.to_string(),
                    });
                }
            }
            let stdlib_prefix = format!("{PY_STDLIB_DIR}/");
            // 1. First honour Monty's own `args.candidates()` (script dir, sys.path, package `__path__`).
            for candidate in args.candidates() {
                let Ok(full) = resolve_vfs_path(cwd, &candidate) else {
                    continue;
                };
                match vfs.read_text_file(&full) {
                    Ok(source) => {
                        let source =
                            inject_monty_builtin_polyfills(&source, Some(&args.module)).into_owned();
                        return ExtFunctionResult::ModuleFile(ModuleFile { path: full, source });
                    }
                    Err(e) if e.code == VfsErrorCode::Eacces => {
                        return ExtFunctionResult::Error(vfs_err_to_monty_exc(&e, &full));
                    }
                    Err(e) if e.code == VfsErrorCode::Enoent => {
                        if full.starts_with(&stdlib_prefix)
                            && let Some(src) = lookup_builtin_stdlib_file(&full)
                        {
                            let source =
                                inject_monty_builtin_polyfills(src, Some(&args.module)).into_owned();
                            return ExtFunctionResult::ModuleFile(ModuleFile { path: full, source });
                        }
                    }
                    Err(_) => {}
                }
            }

            // 2. Fall back to `PYTHONPATH`, external stdlib (`/usr/lib/nanocell/ext/py`),
            //    and built-in stdlib (`/usr/lib/nanocell/py`).
            let valid_mod = !args.module.is_empty()
                && args.module.split('.').all(|seg| {
                    !seg.is_empty()
                        && seg != "."
                        && seg != ".."
                        && !seg.contains('/')
                        && !seg.contains('\0')
                });
            if valid_mod {
                let rel_mod = args.module.replace('.', "/");
                let mut extra_roots: Vec<(String, bool)> = Vec::new();
                if let Some(py_path) = env.get("PYTHONPATH") {
                    for entry in py_path.split(':') {
                        let trimmed = entry.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(resolved) = resolve_vfs_path(cwd, trimmed)
                            && !extra_roots.iter().any(|(r, _)| r == &resolved)
                        {
                            extra_roots.push((resolved, false));
                        }
                    }
                }
                if !extra_roots.iter().any(|(r, _)| r == PY_EXT_STDLIB_DIR) {
                    extra_roots.push((PY_EXT_STDLIB_DIR.to_string(), false));
                }
                if !extra_roots.iter().any(|(r, _)| r == PY_STDLIB_DIR) {
                    extra_roots.push((PY_STDLIB_DIR.to_string(), true));
                }

                for (root, allow_static_fallback) in &extra_roots {
                    let root_trimmed = root.trim_end_matches('/');
                    let candidates = [
                        format!("{root_trimmed}/{rel_mod}/__init__.py"),
                        format!("{root_trimmed}/{rel_mod}.py"),
                    ];
                    for full in candidates {
                        match vfs.read_text_file(&full) {
                            Ok(source) => {
                                let source =
                                    inject_monty_builtin_polyfills(&source, Some(&args.module))
                                        .into_owned();
                                return ExtFunctionResult::ModuleFile(ModuleFile {
                                    path: full,
                                    source,
                                });
                            }
                            Err(e) if e.code == VfsErrorCode::Eacces => {
                                return ExtFunctionResult::Error(vfs_err_to_monty_exc(&e, &full));
                            }
                            Err(e) if e.code == VfsErrorCode::Enoent => {
                                if *allow_static_fallback
                                    && let Some(src) = lookup_builtin_stdlib_file(&full)
                                {
                                    let source =
                                        inject_monty_builtin_polyfills(src, Some(&args.module))
                                            .into_owned();
                                    return ExtFunctionResult::ModuleFile(ModuleFile {
                                        path: full,
                                        source,
                                    });
                                }
                            }
                            Err(_) => {}
                        }
                    }
                }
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
    Ptc {
        call_id: u32,
        tool: String,
        response: Option<PtcToolResponse>,
    },
}

fn build_ptc_namespace_submodule(
    ns: &str,
    specs: &[PtcToolSpec],
    catalog: &PtcRenderedCatalog,
) -> MontyObject {
    let mut ns_attrs: Vec<(MontyObject, MontyObject)> = Vec::new();
    if let Some(ns_doc) = catalog.py_by_namespace.get(ns) {
        ns_attrs.push((
            MontyObject::string("__doc__"),
            MontyObject::string(ns_doc.clone()),
        ));
    }
    for spec in specs.iter().filter(|s| s.effective_namespace() == ns) {
        if !is_valid_python_identifier(&spec.name) {
            continue;
        }
        let cat_key = spec.catalog_key();
        let cb_name = format!("{PTC_INVOKE_PREFIX}{cat_key}");
        let doc = catalog.py_tool_doc.get(&cat_key).cloned();
        ns_attrs.push((
            MontyObject::string(spec.name.clone()),
            MontyObject::function(cb_name, doc),
        ));
    }
    let mod_name = format!("ptc.{}", sanitize_identifier_alias(ns));
    MontyObject::module(mod_name, ptc_namespace_uuid(ns), ns_attrs)
}

fn build_ptc_module(
    specs: &[PtcToolSpec],
    catalog: &PtcRenderedCatalog,
    flat_aliases: &BTreeMap<String, String>,
) -> MontyObject {
    let mut attrs: Vec<(MontyObject, MontyObject)> = vec![
        (
            MontyObject::string("__doc__"),
            MontyObject::string(
                "Nanocell Programmatic Tool Calling (PTC) module.\n\nUse `ptc.all()` to view namespaces & hot/preset tools, and `ptc.list(ns)` to view full `.pyi` signatures for a namespace.",
            ),
        ),
        (
            MontyObject::string("all"),
            MontyObject::function(
                "ptc_all",
                Some("Return progressive-disclosure .pyi overview of all namespaces and hot/preset tools.".to_string()),
            ),
        ),
        (
            MontyObject::string("list"),
            MontyObject::function(
                "ptc_list",
                Some("Return concrete .pyi declarations & docstrings for all tools in `ns`.".to_string()),
            ),
        ),
        (
            MontyObject::string("call"),
            MontyObject::function(
                "ptc_call",
                Some("Invoke any PTC tool by qualified name `(tool, args=None, binary_input=None)`.".to_string()),
            ),
        ),
    ];

    const RESERVED_MOD_ATTRS: &[&str] = &["__doc__", "all", "list", "call"];

    for ns in &catalog.namespaces {
        let submod = build_ptc_namespace_submodule(ns, specs, catalog);
        if !RESERVED_MOD_ATTRS.contains(&ns.as_str()) {
            attrs.push((MontyObject::string(ns.clone()), submod.clone()));
        }
        let alias = sanitize_identifier_alias(ns);
        if alias != *ns
            && !RESERVED_MOD_ATTRS.contains(&alias.as_str())
            && !catalog.namespaces.contains(&alias)
        {
            attrs.push((MontyObject::string(alias), submod));
        }
    }

    for (flat_name, cat_key) in flat_aliases {
        if RESERVED_MOD_ATTRS.contains(&flat_name.as_str())
            || catalog.namespaces.contains(flat_name)
        {
            continue;
        }
        let cb_name = format!("{PTC_INVOKE_PREFIX}{cat_key}");
        let doc = catalog.py_tool_doc.get(cat_key).cloned();
        attrs.push((
            MontyObject::string(flat_name.clone()),
            MontyObject::function(cb_name, doc),
        ));
    }

    MontyObject::module("ptc", PTC_MODULE_UUID, attrs)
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
    env_map.insert("HOME".to_string(), "/root".to_string());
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

        let effective_specs: Vec<PtcToolSpec> = if !opts.ptc_specs.is_empty() {
            opts.ptc_specs.clone()
        } else {
            opts.ptc_tool_names
                .iter()
                .cloned()
                .map(|name| PtcToolSpec {
                    name,
                    ..PtcToolSpec::default()
                })
                .collect()
        };
        let ptc_catalog = PtcRenderedCatalog::build(&effective_specs, &opts.ptc_tools_display_dir);
        let ptc_usage = opts
            .ptc_usage
            .clone()
            .unwrap_or_else(|| Arc::new(PtcUsageTracker::new()));
        let record_usage_on_dispatch = opts.record_usage_on_dispatch;

        let effective_net_policy = opts
            .network_policy
            .clone()
            .unwrap_or_else(|| Arc::new(NetworkPolicy::from_legacy_allow(opts.allow_network)));
        let network_blocks = opts
            .network_blocks
            .unwrap_or_else(|| Arc::new(NetworkBlockTracker::default()));
        let max_http_resp_bytes = opts
            .memory_limit_bytes
            .min(DEFAULT_HTTP_MAX_RESPONSE_BYTES);

        const BUILTIN_NAMES: &[&str] = &[
            "stdin_text",
            "argv",
            "ptc",
            "ptc_all",
            "ptc_list",
            "ptc_call",
            "_nanocell_http_request",
        ];
        // Map flat tool identifier -> `catalog_key` for `preset` and `default` tools (`preset` takes precedence).
        let mut flat_ptc_aliases: BTreeMap<String, String> = BTreeMap::new();
        for spec in &effective_specs {
            if !spec.allow_flat_alias()
                || !is_valid_python_identifier(&spec.name)
                || BUILTIN_NAMES.contains(&spec.name.as_str())
            {
                continue;
            }
            if spec.preset || !flat_ptc_aliases.contains_key(&spec.name) {
                flat_ptc_aliases.insert(spec.name.clone(), spec.catalog_key());
            }
        }
        let specs_by_catalog_key: BTreeMap<String, PtcToolSpec> = effective_specs
            .iter()
            .map(|s| (s.catalog_key(), s.clone()))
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

            let code = inject_monty_builtin_polyfills(&code, None).into_owned();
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
                        &network_blocks,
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
                    return build_monty_result(out, stdout_cap, stderr_cap, &network_blocks, start);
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
                        let result = if let OsFunctionCall::Import(ref imp_args) =
                            os_call.function_call
                            && imp_args.module == "ptc"
                        {
                            build_ptc_module(&effective_specs, &ptc_catalog, &flat_ptc_aliases)
                                .into()
                        } else if let OsFunctionCall::Import(ref imp_args) = os_call.function_call
                            && let Some(sub_ns) = imp_args.module.strip_prefix("ptc.")
                        {
                            let canonical_ns = ptc_catalog
                                .namespaces
                                .iter()
                                .find(|n| n.as_str() == sub_ns)
                                .or_else(|| ptc_catalog.namespace_aliases.get(sub_ns));
                            if let Some(ns) = canonical_ns {
                                build_ptc_namespace_submodule(ns, &effective_specs, &ptc_catalog)
                                    .into()
                            } else {
                                ExtFunctionResult::NotFound(imp_args.module.clone())
                            }
                        } else if let OsFunctionCall::Import(ref imp_args) = os_call.function_call
                            && imp_args.module == "_nanocell_http"
                        {
                            build_native_py_http_bridge_module()
                        } else if let OsFunctionCall::Import(ref imp_args) = os_call.function_call
                            && imp_args.module == "_nanocell_yaml"
                        {
                            build_native_py_yaml_bridge_module()
                        } else {
                            let eff_cwd =
                                if matches!(os_call.function_call, OsFunctionCall::Import(_)) {
                                    import_dir.as_str()
                                } else {
                                    opts.cwd.as_str()
                                };
                            handle_os_call(
                                os_call.function_call.clone(),
                                vfs.as_ref(),
                                eff_cwd,
                                &env_map,
                                deadline,
                                &abort_flag,
                                &aborted_hit,
                                &timed_out_hit,
                            )
                        };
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
                                "ptc" => NameLookupResult::Value(build_ptc_module(
                                    &effective_specs,
                                    &ptc_catalog,
                                    &flat_ptc_aliases,
                                )),
                                "ptc_all" => NameLookupResult::Value(MontyObject::function(
                                    "ptc_all",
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
                                "_nanocell_http_request" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_http_request", None),
                                ),
                                "_nanocell_yaml_parse_all" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_yaml_parse_all", None),
                                ),
                                "_nanocell_yaml_dump" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_yaml_dump", None),
                                ),
                                other if flat_ptc_aliases.contains_key(other) => {
                                    let cat_key = &flat_ptc_aliases[other];
                                    let doc = ptc_catalog.py_tool_doc.get(cat_key).cloned();
                                    NameLookupResult::Value(MontyObject::function(
                                        format!("{PTC_INVOKE_PREFIX}{cat_key}"),
                                        doc,
                                    ))
                                }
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
                            "_nanocell_yaml_parse_all" => {
                                let res = without_monty_tracking(|| {
                                    let text = fn_call
                                        .args
                                        .arg(0)
                                        .map(monty_arg_to_string)
                                        .unwrap_or_default();
                                    execute_py_yaml_parse_all(&text)
                                });
                                progress = match fn_call
                                    .resume(res, PrintWriter::Callback(&mut writer))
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
                            "_nanocell_yaml_dump" => {
                                let res = without_monty_tracking(|| match fn_call.args.arg(0) {
                                    Some(val) => execute_py_yaml_dump(val),
                                    None => MontyObject::string("null\n").into(),
                                });
                                progress = match fn_call
                                    .resume(res, PrintWriter::Callback(&mut writer))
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
                            "_nanocell_http_request" => {
                                let parsed_http = without_monty_tracking(|| {
                                    let meta_str = fn_call
                                        .args
                                        .arg(0)
                                        .map(monty_arg_to_string)
                                        .unwrap_or_default();
                                    let body = fn_call
                                        .args
                                        .arg(1)
                                        .and_then(monty_arg_to_opt_bytes)
                                        .unwrap_or_default();
                                    let meta: PyHttpRequestMeta = serde_json::from_str(&meta_str)
                                        .map_err(|e| format!("Invalid HTTP request metadata: {e}"))?;
                                    Ok::<_, String>(HttpRequest {
                                        method: meta.method.unwrap_or_else(|| "GET".to_string()),
                                        url: meta.url,
                                        headers: meta.headers,
                                        body,
                                        timeout_ms: meta.timeout_ms,
                                        follow_redirects: meta.follow_redirects.unwrap_or(true),
                                        max_redirects: meta
                                            .max_redirects
                                            .unwrap_or(DEFAULT_HTTP_MAX_REDIRECTS),
                                        max_response_bytes: max_http_resp_bytes,
                                        decompress: meta.decompress.unwrap_or(true),
                                    })
                                });
                                let http_req = match parsed_http {
                                    Ok(r) => r,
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

                                let http_res = without_monty_tracking(|| {
                                    tokio_handle.block_on(execute_http_request(
                                        Arc::clone(&effective_net_policy),
                                        Some(Arc::clone(&network_blocks)),
                                        http_req,
                                        Some(Arc::clone(&abort_flag)),
                                        deadline,
                                    ))
                                });

                                if abort_flag.load(Ordering::Relaxed) {
                                    aborted_hit.store(true, Ordering::Relaxed);
                                    break (1, None, None, false, true);
                                }
                                if let Some(dl) = deadline
                                    && Instant::now() >= dl
                                {
                                    timed_out_hit.store(true, Ordering::Relaxed);
                                    break (1, None, None, true, false);
                                }

                                let reply_obj = match http_res {
                                    Ok(resp) => {
                                        let hdrs = MontyObject::list(resp.headers.into_iter().map(
                                            |(k, v)| {
                                                MontyObject::list([
                                                    MontyObject::string(k),
                                                    MontyObject::string(v),
                                                ])
                                            },
                                        ));
                                        MontyObject::dict([
                                            (MontyObject::string("ok"), MontyObject::bool(true)),
                                            (
                                                MontyObject::string("status"),
                                                MontyObject::int(i64::from(resp.status)),
                                            ),
                                            (
                                                MontyObject::string("status_text"),
                                                MontyObject::string(resp.status_text),
                                            ),
                                            (
                                                MontyObject::string("url"),
                                                MontyObject::string(resp.url),
                                            ),
                                            (
                                                MontyObject::string("redirected"),
                                                MontyObject::bool(resp.redirected),
                                            ),
                                            (MontyObject::string("headers"), hdrs),
                                            (
                                                MontyObject::string("body"),
                                                MontyObject::bytes(resp.body),
                                            ),
                                        ])
                                    }
                                    Err(err) => {
                                        if err.kind == HttpErrorKind::Aborted {
                                            aborted_hit.store(true, Ordering::Relaxed);
                                            break (1, None, None, false, true);
                                        }
                                        let kind_str = serde_json::to_value(err.kind)
                                            .ok()
                                            .and_then(|v| v.as_str().map(str::to_string))
                                            .unwrap_or_else(|| "connection".to_string());
                                        MontyObject::dict([
                                            (MontyObject::string("ok"), MontyObject::bool(false)),
                                            (
                                                MontyObject::string("kind"),
                                                MontyObject::string(kind_str),
                                            ),
                                            (
                                                MontyObject::string("message"),
                                                MontyObject::string(err.message),
                                            ),
                                        ])
                                    }
                                };
                                progress = match fn_call
                                    .resume(reply_obj, PrintWriter::Callback(&mut writer))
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
                            "ptc_all" => {
                                let usage_snap = without_monty_tracking(|| ptc_usage.snapshot());
                                let rendered = ptc_catalog.render_py_all(&usage_snap);
                                let out_str = MontyObject::string(rendered);
                                progress = match fn_call
                                    .resume(out_str, PrintWriter::Callback(&mut writer))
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
                                let ns_opt: Option<String> = without_monty_tracking(|| {
                                    fn_call
                                        .args
                                        .arg(0)
                                        .or_else(|| {
                                            find_kwarg(fn_call.args.kwargs(), &["ns", "namespace"])
                                        })
                                        .and_then(|v| {
                                            if v.type_name() == "NoneType" {
                                                None
                                            } else {
                                                Some(monty_arg_to_string(v))
                                            }
                                        })
                                });
                                let usage_snap = without_monty_tracking(|| ptc_usage.snapshot());
                                let rendered =
                                    ptc_catalog.lookup_py_list(ns_opt.as_deref(), &usage_snap);
                                let out_str = MontyObject::string(rendered);
                                progress = match fn_call
                                    .resume(out_str, PrintWriter::Callback(&mut writer))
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
                                let (requested_tool, args_json, binary_input) = match parsed_req {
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
                                    let mut req = PtcToolRequest::new(
                                        requested_tool.clone(),
                                        args_json,
                                        binary_input,
                                        opts.cwd.clone(),
                                    );
                                    if let Some(spec) =
                                        resolve_ptc_spec(&effective_specs, &requested_tool)
                                    {
                                        req.tool = spec.dispatch_name();
                                        req.namespace = spec.effective_namespace().to_string();
                                        req.name = spec.name.clone();
                                        if record_usage_on_dispatch && !spec.preset {
                                            ptc_usage.record_call(&spec.catalog_key());
                                        }
                                    }
                                    let tx = reply_tx.clone();
                                    let tool_name = req.tool.clone();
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
                            other
                                if other.starts_with(PTC_INVOKE_PREFIX)
                                    || flat_ptc_aliases.contains_key(other) =>
                            {
                                let cat_key = other
                                    .strip_prefix(PTC_INVOKE_PREFIX)
                                    .unwrap_or_else(|| flat_ptc_aliases[other].as_str());
                                let Some(spec) = specs_by_catalog_key.get(cat_key) else {
                                    let exc = ExtFunctionResult::not_found_exception(cat_key);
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
                                    continue;
                                };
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

                                // Support positional arguments matching the `.pyi` signature order,
                                // keyword arguments, and single-dict argument (`await tool({"k": "v"})`).
                                let (ordered_params, first_is_object) = spec.ordered_py_params();
                                let display_name = spec.catalog_key();
                                let parsed_args: Result<
                                    serde_json::Map<String, serde_json::Value>,
                                    MontyException,
                                > = without_monty_tracking(|| {
                                    let mut pos_vals = Vec::new();
                                    let mut pos_idx = 0usize;
                                    while let Some(v) = fn_call.args.arg(pos_idx) {
                                        pos_vals.push(v);
                                        pos_idx += 1;
                                    }
                                    let kw_pairs: Vec<_> = fn_call.args.kwargs().collect();
                                    let mut map = serde_json::Map::new();

                                    let mut handled_single_dict = false;
                                    if pos_vals.len() == 1 && kw_pairs.is_empty() {
                                        let first = pos_vals[0];
                                        if first.type_name() == "NoneType" && ordered_params.is_empty() {
                                            handled_single_dict = true;
                                        } else if first.type_name() == "dict" {
                                            let converted = monty_ref_to_json(first).map_err(|msg| {
                                                MontyException::new(ExcType::ValueError, Some(msg))
                                            })?;
                                            if let Some(serde_json::Value::Object(obj)) = converted {
                                                let unpack_as_kwargs = if ordered_params.is_empty()
                                                    || !first_is_object
                                                {
                                                    true
                                                } else {
                                                    let first_param = &ordered_params[0];
                                                    obj.contains_key(first_param)
                                                        && obj
                                                            .keys()
                                                            .all(|k| ordered_params.contains(k))
                                                };
                                                if unpack_as_kwargs {
                                                    map.extend(obj);
                                                    handled_single_dict = true;
                                                } else {
                                                    map.insert(
                                                        ordered_params[0].clone(),
                                                        serde_json::Value::Object(obj),
                                                    );
                                                    handled_single_dict = true;
                                                }
                                            }
                                        }
                                    }

                                    if !handled_single_dict {
                                        if pos_vals.len() > ordered_params.len() {
                                            return Err(MontyException::new(
                                                ExcType::TypeError,
                                                Some(format!(
                                                    "PTC tool '{display_name}' takes at most {} positional argument(s) ({} given); pass keyword arguments or a single dict",
                                                    ordered_params.len(),
                                                    pos_vals.len()
                                                )),
                                            ));
                                        }
                                        for (idx, val_ref) in pos_vals.into_iter().enumerate() {
                                            let json_val = monty_ref_to_json(val_ref)
                                                .map_err(|msg| {
                                                    MontyException::new(
                                                        ExcType::ValueError,
                                                        Some(msg),
                                                    )
                                                })?
                                                .unwrap_or(serde_json::Value::Null);
                                            map.insert(ordered_params[idx].clone(), json_val);
                                        }
                                    }

                                    for (k, v) in kw_pairs {
                                        if let Some(key) = k.as_str() {
                                            if map.contains_key(key) {
                                                return Err(MontyException::new(
                                                    ExcType::TypeError,
                                                    Some(format!(
                                                        "PTC tool '{display_name}' got multiple values for argument '{key}'"
                                                    )),
                                                ));
                                            }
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
                                let spec_clone = spec.clone();
                                let jh = without_monty_tracking(|| {
                                    if record_usage_on_dispatch && !spec_clone.preset {
                                        ptc_usage.record_call(&spec_clone.catalog_key());
                                    }
                                    let tx = reply_tx.clone();
                                    let dispatch_tool = spec_clone.dispatch_name();
                                    let req = PtcToolRequest {
                                        tool: dispatch_tool.clone(),
                                        namespace: spec_clone.effective_namespace().to_string(),
                                        name: spec_clone.name.clone(),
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
                                            tool: dispatch_tool,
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
            &network_blocks,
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
    network_blocks: &NetworkBlockTracker,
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
    let (network_blocked_count, network_blocked_targets) = network_blocks.snapshot();
    let escalation_hint = if exit_code != 0 && !timed_out && !aborted {
        crate::escalation::detect_monty_escalation_hint(exit_code, error.as_deref(), &stderr)
    } else {
        None
    };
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
        network_blocked_count,
        network_blocked_targets,
        escalation_hint,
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

    async fn spawn_test_http_server() -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let target = parts.next().unwrap_or("/");
                    let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
                    let mut auth_hdr = "";
                    let mut cookie_hdr = "";
                    let mut custom_hdr = "";
                    for line in req.lines().skip(1) {
                        if line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("authorization") {
                                auth_hdr = v.trim();
                            } else if k.eq_ignore_ascii_case("cookie") {
                                cookie_hdr = v.trim();
                            } else if k.eq_ignore_ascii_case("x-agent") {
                                custom_hdr = v.trim();
                            }
                        }
                    }

                    let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                        if target.starts_with("/redirect") {
                            ("302 Found", vec![("Location", "/after-redir")], b"".to_vec())
                        } else if target.starts_with("/set-cookie") {
                            (
                                "200 OK",
                                vec![
                                    ("Content-Type", "application/json"),
                                    ("Set-Cookie", "sid=abc123; Path=/"),
                                ],
                                br#"{"cookie_set":true}"#.to_vec(),
                            )
                        } else if target.starts_with("/fail") {
                            (
                                "500 Internal Server Error",
                                vec![("Content-Type", "text/plain")],
                                b"boom".to_vec(),
                            )
                        } else {
                            let payload = serde_json::json!({
                                "method": method,
                                "target": target,
                                "body": body_str,
                                "auth": auth_hdr,
                                "cookie": cookie_hdr,
                                "agent": custom_hdr,
                            })
                            .to_string();
                            (
                                "200 OK",
                                vec![("Content-Type", "application/json")],
                                payload.into_bytes(),
                            )
                        };

                    let mut resp = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
                    for (k, v) in headers {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str("\r\n");
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });
        (format!("http://127.0.0.1:{}", addr.port()), handle)
    }

    #[tokio::test]
    async fn monty_supports_urllib_urllib3_requests_and_enforces_network_policy() {
        let (_, vfs) = make_l1_vfs();
        let (base_url, server_handle) = spawn_test_http_server().await;

        let code = format!(
            r#"
import json
import urllib.parse
import urllib.request
import urllib.error
import urllib3
import requests

# 1. urllib.parse + urllib.request
qs = urllib.parse.urlencode({{"a": "hello world", "b": 2}})
parsed = urllib.parse.urlparse("{base_url}/u?" + qs)
req = urllib.request.Request(parsed.geturl(), headers={{"X-Agent": "urllib-std"}})
with urllib.request.urlopen(req) as resp:
    u_data = json.loads(resp.read().decode("utf-8"))

u_http_err = False
try:
    urllib.request.urlopen("{base_url}/fail")
except urllib.error.HTTPError as e:
    u_http_err = "HTTP Error 500" in str(e)

# 2. urllib3 PoolManager + JSON POST + redirect
http = urllib3.PoolManager(headers={{"X-Agent": "urllib3-pool"}})
r3 = http.request("POST", "{base_url}/u3", json={{"k": "v"}})
u3_data = r3.json()
r3_redir = http.request("GET", "{base_url}/redirect")
u3_redir_target = r3_redir.json()["target"]

# 3. requests Session + cookies + auth + params + raise_for_status
with requests.Session() as sess:
    sess.headers["X-Agent"] = "requests-sess"
    c1 = sess.get("{base_url}/set-cookie")
    c2 = sess.get("{base_url}/check", params={{"q": "rust"}}, auth=("alice", "secret"))
    c2_json = c2.json()
    p = sess.post("{base_url}/post", json={{"n": 42}})
    p_json = p.json()

req_http_err = False
try:
    bad = requests.get("{base_url}/fail")
    bad.raise_for_status()
except requests.HTTPError as e:
    req_http_err = "500 Server Error" in str(e)

{{
    "u_target": u_data["target"],
    "u_agent": u_data["agent"],
    "u_http_err": u_http_err,
    "u3_status": r3.status,
    "u3_agent": u3_data["agent"],
    "u3_body": json.loads(u3_data["body"]),
    "u3_redir_target": u3_redir_target,
    "cookie_set": c1.json()["cookie_set"],
    "sess_cookie": c2_json["cookie"],
    "sess_auth": c2_json["auth"],
    "sess_target": c2_json["target"],
    "post_body": json.loads(p_json["body"]),
    "req_http_err": req_http_err,
}}
"#
        );

        let res = exec_monty(
            code,
            Arc::clone(&vfs),
            MontyExecOptions {
                allow_network: true,
                ..MontyExecOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            res.exit_code, 0,
            "stderr: {} error: {:?}",
            res.stderr, res.error
        );
        let val: serde_json::Value =
            serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
        assert_eq!(val["u_target"], "/u?a=hello+world&b=2");
        assert_eq!(val["u_agent"], "urllib-std");
        assert_eq!(val["u_http_err"], true);
        assert_eq!(val["u3_status"], 200);
        assert_eq!(val["u3_agent"], "urllib3-pool");
        assert_eq!(val["u3_body"]["k"], "v");
        assert_eq!(val["u3_redir_target"], "/after-redir");
        assert_eq!(val["cookie_set"], true);
        assert_eq!(val["sess_cookie"], "sid=abc123");
        assert_eq!(val["sess_auth"], "Basic YWxpY2U6c2VjcmV0");
        assert_eq!(val["sess_target"], "/check?q=rust");
        assert_eq!(val["post_body"]["n"], 42);
        assert_eq!(val["req_http_err"], true);

        // 4. Default NetworkPolicy blocks loopback across requests / urllib3 / urllib.request
        let blocked = exec_monty(
            format!(
                r#"
import urllib.request
import urllib.error
import urllib3
import requests

b_req = False
b_u3 = False
b_std = False
try:
    requests.get("{base_url}/x")
except requests.ConnectionError:
    b_req = True
try:
    urllib3.request("GET", "{base_url}/x")
except urllib3.exceptions.MaxRetryError:
    b_u3 = True
try:
    urllib.request.urlopen("{base_url}/x")
except urllib.error.URLError:
    b_std = True
{{"b_req": b_req, "b_u3": b_u3, "b_std": b_std}}
"#
            ),
            Arc::clone(&vfs),
            MontyExecOptions {
                network_policy: Some(Arc::new(NetworkPolicy::default())),
                ..MontyExecOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(blocked.exit_code, 0, "stderr: {} err: {:?}", blocked.stderr, blocked.error);
        let bval: serde_json::Value =
            serde_json::from_str(blocked.value_json.as_deref().unwrap()).unwrap();
        assert_eq!(bval["b_req"], true);
        assert_eq!(bval["b_u3"], true);
        assert_eq!(bval["b_std"], true);
        assert_eq!(blocked.network_blocked_count, 3);
        assert!(!blocked.network_blocked_targets.is_empty());

        server_handle.abort();
    }

    #[tokio::test]
    async fn monty_supports_all_p0_stdlib_modules_and_native_yaml() {
        let (shared, vfs) = make_l1_vfs();
        {
            let mut v = shared.lock().unwrap();
            v.write_file(
                "/work/.env",
                b"APP_ENV=\"prod\"\nexport PORT=9090 # comment\n",
                WriteFileOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        }

        let res = exec_monty(
            r#"
import yaml
import toml
import dotenv
import uuid
import dateutil.parser
import difflib
import textwrap
import shlex
import pprint
import configparser
import heapq
import io
import operator
import string

# 1. yaml (Rust serde_yaml_ng bridge)
y_doc = yaml.safe_load("name: nanocell\ncount: 3\ntags:\n  - ai\n  - sandbox\n")
y_docs = list(yaml.safe_load_all("a: 1\n---\nb: 2\n"))
y_out = yaml.safe_dump({"ok": True, "n": 2})

# 2. toml
t_doc = toml.loads('[pkg]\nname = "nanocell"\nports = [80, 443]\n')
t_out = toml.dumps({"pkg": {"name": "nanocell", "active": True}})

# 3. dotenv (reading from VFS /work/.env)
env_vals = dotenv.dotenv_values("/work/.env")

# 4. uuid (Rust getrandom urandom-backed uuid4 + deterministic uuid5)
u4 = uuid.uuid4()
u5 = uuid.uuid5(uuid.NAMESPACE_DNS, "nanocell.dev")

# 5. dateutil.parser
dt = dateutil.parser.parse("2026-06-15T10:30:00Z")

# 6. difflib, textwrap, shlex, pprint
diff_lines = list(difflib.unified_diff(["a\n", "b\n"], ["a\n", "c\n"], fromfile="old", tofile="new"))
dedented = textwrap.dedent("    hello\n    world\n")
tokens = shlex.split('cmd --msg "hello world" \'a b\'')
pretty = pprint.pformat({"k": [1, 2]})

# 7. configparser, heapq, io, operator, string
cp = configparser.ConfigParser()
cp.read_string("[srv]\nhost = 127.0.0.1\nport = 8080\n")
heap = [5, 1, 3, 2]
heapq.heapify(heap)
smallest = heapq.heappop(heap)
buf = io.StringIO()
buf.write("abc")
buf.seek(0)
buf_read = buf.read()
tmpl = string.Template("hi $name").substitute(name="monty")

{
    "y_doc": y_doc,
    "y_docs_len": len(y_docs),
    "y_out_has_ok": "ok: true" in y_out,
    "t_pkg": t_doc["pkg"],
    "t_out_has_name": 'name = "nanocell"' in t_out,
    "env_vals": env_vals,
    "u4_ver": u4.version,
    "u4_len": len(str(u4)),
    "u5_ver": u5.version,
    "dt_year": dt.year,
    "dt_month": dt.month,
    "diff_has_change": any(line.startswith("+c") for line in diff_lines),
    "dedented": dedented,
    "tokens": tokens,
    "pretty_has_k": "'k'" in pretty,
    "cp_port": cp.getint("srv", "port"),
    "smallest": smallest,
    "buf_read": buf_read,
    "add_op": operator.add(20, 22),
    "tmpl": tmpl,
}
"#
            .to_string(),
            Arc::clone(&vfs),
            MontyExecOptions {
                cwd: "/work".to_string(),
                ..MontyExecOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(
            res.exit_code, 0,
            "stderr: {} error: {:?}",
            res.stderr, res.error
        );
        let val: serde_json::Value =
            serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
        assert_eq!(val["y_doc"]["name"], "nanocell");
        assert_eq!(val["y_doc"]["count"], 3);
        assert_eq!(val["y_doc"]["tags"], serde_json::json!(["ai", "sandbox"]));
        assert_eq!(val["y_docs_len"], 2);
        assert_eq!(val["y_out_has_ok"], true);
        assert_eq!(
            val["t_pkg"],
            serde_json::json!({"name": "nanocell", "ports": [80, 443]})
        );
        assert_eq!(val["t_out_has_name"], true);
        assert_eq!(val["env_vals"]["APP_ENV"], "prod");
        assert_eq!(val["env_vals"]["PORT"], "9090");
        assert_eq!(val["u4_ver"], 4);
        assert_eq!(val["u4_len"], 36);
        assert_eq!(val["u5_ver"], 5);
        assert_eq!(val["dt_year"], 2026);
        assert_eq!(val["dt_month"], 6);
        assert_eq!(val["diff_has_change"], true);
        assert_eq!(val["dedented"], "hello\nworld\n");
        assert_eq!(
            val["tokens"],
            serde_json::json!(["cmd", "--msg", "hello world", "a b"])
        );
        assert_eq!(val["pretty_has_k"], true);
        assert_eq!(val["cp_port"], 8080);
        assert_eq!(val["smallest"], 1);
        assert_eq!(val["buf_read"], "abc");
        assert_eq!(val["add_op"], 42);
        assert_eq!(val["tmpl"], "hi monty");
    }
}
