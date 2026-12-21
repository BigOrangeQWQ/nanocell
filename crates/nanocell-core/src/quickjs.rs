//! Pure-Rust L1 QuickJS-NG (+ Oxc TypeScript stripping) runtime with native binary-safe PTC.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use nanocell_engine::{
    DEFAULT_HTTP_MAX_REDIRECTS, DEFAULT_HTTP_MAX_RESPONSE_BYTES, HttpClientError, HttpRequest,
    HttpResponse, NetworkBlockTracker, NetworkPolicy, OutputChunkCallback, execute_http_request,
};
use nanocell_vfs::{FileType, VfsError, VfsStat};
use rquickjs::context::EvalOptions;
use rquickjs::function::{Opt, Rest};
use rquickjs::promise::PromiseState;
use rquickjs::{
    ArrayBuffer, Context, Ctx, Error as QjsError, Function, Object, Promise, Runtime, Type,
    TypedArray, Value,
};

use crate::l1_common::{L1AbortHandle, L1OutputCapture, L1VfsOps, resolve_vfs_path};
use crate::ptc::{
    PtcPayload, PtcRenderedCatalog, PtcToolHandler, PtcToolRequest, PtcToolResponse, PtcToolSpec,
    PtcUsageTracker, is_valid_js_property_name, resolve_ptc_spec, sanitize_identifier_alias,
};

pub const DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_QUICKJS_MAX_STACK_BYTES: usize = 1024 * 1024;
pub const DEFAULT_QUICKJS_MAX_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_JS_BYTES_ARRAY_LEN: usize = 16 * 1024 * 1024;
const MAX_INFLIGHT_TOOL_CALLS: usize = 64;
const JS_HTTP_BOOTSTRAP: &str = include_str!("js_http.js");

/// Configuration for a pure-Rust L1 QuickJS / TypeScript execution.
pub struct QuickJsExecOptions {
    /// `"ts"` (strips types via Oxc) or `"js"`. Default: `"ts"`.
    pub language: String,
    pub cwd: String,
    pub filename: String,
    pub env: BTreeMap<String, String>,
    pub stdin: String,
    pub argv: Vec<String>,
    pub ptc_tool_names: Vec<String>,
    /// Full PTC tool specifications (namespaces, JSON schemas, docstrings, preset flags).
    pub ptc_specs: Vec<PtcToolSpec>,
    /// Shared or per-run usage tracker powering `ptc.all()` progressive disclosure.
    pub ptc_usage: Option<Arc<PtcUsageTracker>>,
    /// When `true`, QuickJS records non-preset tool invocations into `ptc_usage` before
    /// invoking `ptc_handler` (used by N-API / standalone callers where `PtcRegistry` isn't wrapping `ptc_handler`).
    pub record_usage_on_dispatch: bool,
    /// Display path shown in `.d.ts` headers / JSDoc (default `"~/nanocell/tools"`).
    pub ptc_tools_display_dir: String,
    pub timeout_ms: Option<u64>,
    pub memory_limit_bytes: usize,
    pub max_stack_size_bytes: usize,
    pub max_output_bytes: usize,
    pub on_stdout_chunk: Option<OutputChunkCallback>,
    pub on_stderr_chunk: Option<OutputChunkCallback>,
    pub ptc_handler: Option<PtcToolHandler>,
    pub abort_handle: Option<L1AbortHandle>,
    /// Allow outbound HTTP/HTTPS requests (`fetch` / `axios`). Ignored when `network_policy` is `Some`.
    pub allow_network: bool,
    /// Optional granular network access control policy (CIDR/domain allow & deny + SSRF + proxy).
    pub network_policy: Option<Arc<NetworkPolicy>>,
    /// Wrap user code in an async IIFE `(async () => { ... })()` so top-level `await` & `return` work.
    pub wrap_async_iife: bool,
}

impl Default for QuickJsExecOptions {
    fn default() -> Self {
        Self {
            language: "ts".to_string(),
            cwd: "/work".to_string(),
            filename: "main.ts".to_string(),
            env: BTreeMap::new(),
            stdin: String::new(),
            argv: Vec::new(),
            ptc_tool_names: Vec::new(),
            ptc_specs: Vec::new(),
            ptc_usage: None,
            record_usage_on_dispatch: true,
            ptc_tools_display_dir: "~/nanocell/tools".to_string(),
            timeout_ms: Some(60_000),
            memory_limit_bytes: DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES,
            max_stack_size_bytes: DEFAULT_QUICKJS_MAX_STACK_BYTES,
            max_output_bytes: DEFAULT_QUICKJS_MAX_OUTPUT_BYTES,
            on_stdout_chunk: None,
            on_stderr_chunk: None,
            ptc_handler: None,
            abort_handle: None,
            allow_network: true,
            network_policy: None,
            wrap_async_iife: true,
        }
    }
}

/// Output of a pure-Rust L1 QuickJS execution.
#[derive(Debug, Clone)]
pub struct QuickJsExecResult {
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
}

fn format_console_arg<'js>(ctx: &Ctx<'js>, val: &Value<'js>) -> String {
    match val.type_of() {
        Type::String => val
            .as_string()
            .and_then(|s| s.to_string().ok())
            .unwrap_or_default(),
        Type::Undefined => "undefined".to_string(),
        Type::Null => "null".to_string(),
        Type::Bool => val.as_bool().unwrap_or(false).to_string(),
        Type::Int => val.as_int().unwrap_or(0).to_string(),
        Type::Float => {
            let f = val.as_float().unwrap_or(0.0);
            if f.is_nan() {
                "NaN".to_string()
            } else if f.is_infinite() {
                if f.is_sign_positive() {
                    "Infinity".to_string()
                } else {
                    "-Infinity".to_string()
                }
            } else {
                f.to_string()
            }
        }
        _ => match ctx.json_stringify(val.clone()) {
            Ok(Some(s)) => s.to_string().unwrap_or_else(|_| "[object Object]".to_string()),
            Ok(None) => "[object Object]".to_string(),
            Err(_) => {
                let _ = ctx.catch();
                "[object Object]".to_string()
            }
        },
    }
}

fn extract_bytes_arg<'js>(val: &Value<'js>, max_bytes: usize) -> Result<Vec<u8>, String> {
    if let Some(s) = val.as_string() {
        return s
            .to_string()
            .map(String::into_bytes)
            .map_err(|e| e.to_string());
    }
    if let Some(obj) = val.as_object() {
        if let Ok(ta) = TypedArray::<u8>::from_object(obj.clone()) {
            // SAFETY: QuickJS runs single-threaded on this blocking worker and no JS runs
            // while copying the slice into an owned `Vec<u8>`.
            if let Some(bytes) = unsafe { ta.as_bytes() } {
                return Ok(bytes.to_vec());
            }
        }
        if let Some(ab) = ArrayBuffer::from_object(obj.clone()) {
            // SAFETY: Same single-threaded guarantee as above.
            if let Some(bytes) = unsafe { ab.as_bytes() } {
                return Ok(bytes.to_vec());
            }
        }
        if let Some(arr) = val.as_array() {
            let len = arr.len();
            if len > max_bytes {
                return Err(format!(
                    "Byte array length ({len}) exceeds limit ({max_bytes} bytes)"
                ));
            }
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                let n: i32 = arr.get(i).unwrap_or(0);
                out.push((n & 0xff) as u8);
            }
            return Ok(out);
        }
    }
    Err("Expected string, ArrayBuffer, Uint8Array, or byte array".to_string())
}

fn throw_vfs_error<'js>(ctx: &Ctx<'js>, err: VfsError) -> QjsError {
    let msg = err.message.clone();
    let code = err.code.as_str();
    if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("Error")
        && let Ok(err_obj) = ctor.call::<_, Object<'js>>((msg.clone(),))
    {
        let _ = err_obj.set("code", code);
        return ctx.throw(err_obj.into_value());
    }
    if let Ok(s) = rquickjs::String::from_str(ctx.clone(), &msg) {
        return ctx.throw(Value::from_string(s));
    }
    QjsError::Unknown
}

fn throw_type_error<'js>(ctx: &Ctx<'js>, msg: &str) -> QjsError {
    if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("TypeError")
        && let Ok(err_obj) = ctor.call::<_, Object<'js>>((msg,))
    {
        return ctx.throw(err_obj.into_value());
    }
    if let Ok(s) = rquickjs::String::from_str(ctx.clone(), msg) {
        return ctx.throw(Value::from_string(s));
    }
    QjsError::Unknown
}

fn vfs_stat_to_json(st: &VfsStat) -> serde_json::Value {
    let node_type = match st.file_type {
        FileType::File => "file",
        FileType::Dir => "dir",
        FileType::Symlink => "symlink",
    };
    serde_json::json!({
        "ino": st.ino,
        "type": node_type,
        "mode": st.mode,
        "size": st.size,
        "uid": st.uid,
        "gid": st.gid,
        "nlink": st.nlink,
        "atimeMs": st.atime_ms,
        "mtimeMs": st.mtime_ms,
        "ctimeMs": st.ctime_ms,
        "rev": st.rev,
    })
}

fn format_caught_error<'js>(ctx: &Ctx<'js>) -> String {
    let caught = ctx.catch();
    if let Some(s) = caught.as_string()
        && let Ok(text) = s.to_string()
    {
        return text;
    }
    if let Some(exc) = caught.as_exception() {
        let name = exc
            .as_object()
            .get::<_, Option<String>>("name")
            .ok()
            .flatten()
            .unwrap_or_default();
        let message = exc.message().unwrap_or_default();
        if !name.is_empty() && !message.is_empty() {
            return format!("{name}: {message}");
        }
        if !message.is_empty() {
            return message;
        }
        if !name.is_empty() {
            return name;
        }
    }
    if let Some(obj) = caught.as_object() {
        let name = obj
            .get::<_, Option<String>>("name")
            .ok()
            .flatten()
            .unwrap_or_default();
        let message = obj
            .get::<_, Option<String>>("message")
            .ok()
            .flatten()
            .unwrap_or_default();
        if !name.is_empty() && !message.is_empty() {
            return format!("{name}: {message}");
        }
        if !message.is_empty() {
            return message;
        }
        if !name.is_empty() {
            return name;
        }
    }
    match ctx.json_stringify(caught) {
        Ok(Some(s)) => s
            .to_string()
            .unwrap_or_else(|_| "JavaScript execution error".to_string()),
        Ok(None) => "JavaScript execution error".to_string(),
        Err(_) => {
            let _ = ctx.catch();
            "JavaScript execution error".to_string()
        }
    }
}

fn value_to_json_opt<'js>(ctx: &Ctx<'js>, val: Value<'js>) -> Result<Option<String>, String> {
    if val.is_undefined() {
        return Ok(None);
    }
    match ctx.json_stringify(val) {
        Ok(Some(s)) => s.to_string().map(Some).map_err(|e| e.to_string()),
        Ok(None) => Ok(None),
        Err(_) => Err(format_caught_error(ctx)),
    }
}

fn make_uint8_array<'js>(ctx: &Ctx<'js>, bytes: Vec<u8>) -> rquickjs::Result<Value<'js>> {
    let ta = TypedArray::<u8>::new(ctx.clone(), bytes)?;
    Ok(ta.into_value())
}

enum AsyncHostReply {
    Ptc {
        call_id: u32,
        tool: String,
        response: Option<PtcToolResponse>,
    },
    Http {
        call_id: u32,
        result: Result<HttpResponse, HttpClientError>,
    },
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsHttpRequestMeta {
    method: Option<String>,
    url: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    timeout_ms: Option<u64>,
    follow_redirects: Option<bool>,
    max_redirects: Option<u32>,
    decompress: Option<bool>,
}

fn strip_typescript_types_oxc(
    wrapped_source: &str,
    filename: &str,
) -> Result<String, String> {
    let allocator = oxc_allocator::Allocator::default();
    let source_type = oxc_span::SourceType::ts().with_script(true);
    let parsed = oxc_parser::Parser::new(&allocator, wrapped_source, source_type).parse();
    if !parsed.diagnostics.is_empty() {
        let msg = parsed
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(msg);
    }
    let mut program = parsed.program;
    let semantic_ret = oxc_semantic::SemanticBuilder::new().build(&program);
    let scoping = semantic_ret.semantic.into_scoping();
    let transform_opts = oxc_transformer::TransformOptions::default();
    let tx_ret = oxc_transformer::Transformer::new(
        &allocator,
        std::path::Path::new(filename),
        &transform_opts,
    )
    .build_with_scoping(scoping, &mut program);
    if !tx_ret.diagnostics.is_empty() {
        let msg = tx_ret
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(msg);
    }
    Ok(oxc_codegen::Codegen::new().build(&program).code)
}

fn rewrite_single_builtin_import_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if !trimmed.starts_with("import ") && !trimmed.starts_with("import\t") && !trimmed.starts_with("import{") {
        return None;
    }
    let without_semi = trimmed.trim_end_matches(';').trim_end();
    let (before_from, raw_spec) = without_semi.rsplit_once("from")?;
    let spec = raw_spec.trim();
    let unquoted = spec
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| spec.strip_prefix('"').and_then(|s| s.strip_suffix('"')))?;
    let global_ref = match unquoted {
        "ptc" | "nanocell:ptc" => "globalThis.ptc",
        "axios" | "nanocell:axios" => "globalThis.axios",
        _ => return None,
    };
    let clause = before_from.trim().strip_prefix("import")?.trim();
    if clause.is_empty() || clause.starts_with("type ") || clause.starts_with("type{") {
        return Some(";".to_string());
    }
    if let Some(ns_alias) = clause.strip_prefix('*') {
        let alias = ns_alias.trim().strip_prefix("as")?.trim();
        if alias.is_empty() {
            return None;
        }
        return Some(format!("const {alias} = {global_ref};"));
    }
    let convert_braces = |brace_part: &str| -> Option<String> {
        let inner = brace_part.trim().strip_prefix('{')?.strip_suffix('}')?;
        let mut fields = Vec::new();
        for item in inner.split(',') {
            let t = item.trim();
            if t.is_empty() || t.starts_with("type ") {
                continue;
            }
            if let Some((orig, alias)) = t.split_once(" as ") {
                fields.push(format!("{}: {}", orig.trim(), alias.trim()));
            } else {
                fields.push(t.to_string());
            }
        }
        if fields.is_empty() {
            Some(";".to_string())
        } else {
            Some(format!("const {{ {} }} = {global_ref};", fields.join(", ")))
        }
    };
    if clause.starts_with('{') {
        return convert_braces(clause);
    }
    if let Some((def_name, rest)) = clause.split_once(',') {
        let def_ident = def_name.trim();
        let destructured = convert_braces(rest)?;
        return Some(format!("const {def_ident} = {global_ref}; {destructured}"));
    }
    Some(format!("const {clause} = {global_ref};"))
}

fn rewrite_builtin_import_line(line: &str) -> Option<String> {
    if let Some(replaced) = rewrite_single_builtin_import_line(line) {
        return Some(replaced);
    }
    let mut rest = line;
    let mut out = String::new();
    let mut changed = false;
    while let Some(semi_idx) = rest.find(';') {
        let stmt = &rest[..semi_idx];
        if let Some(replaced) = rewrite_single_builtin_import_line(stmt) {
            out.push_str(&replaced);
            out.push(' ');
            rest = rest[semi_idx + 1..].trim_start();
            changed = true;
        } else {
            break;
        }
    }
    if changed {
        if let Some(replaced_tail) = rewrite_single_builtin_import_line(rest) {
            out.push_str(&replaced_tail);
        } else {
            out.push_str(rest);
        }
        Some(out)
    } else {
        None
    }
}

fn rewrite_builtin_imports(source: &str) -> String {
    if !source.contains("import") || (!source.contains("ptc") && !source.contains("axios")) {
        return source.to_string();
    }
    let mut out = String::with_capacity(source.len() + 32);
    for (idx, line) in source.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some(replaced) = rewrite_builtin_import_line(line) {
            out.push_str(&replaced);
        } else {
            out.push_str(line);
        }
    }
    out
}

struct QuickJsRunParams {
    code: String,
    cwd: String,
    filename: String,
    env_map: BTreeMap<String, String>,
    stdin_text: String,
    argv: Vec<String>,
    ptc_specs: Arc<Vec<PtcToolSpec>>,
    ptc_catalog: Arc<PtcRenderedCatalog>,
    ptc_usage: Arc<PtcUsageTracker>,
    record_usage_on_dispatch: bool,
    vfs: Arc<dyn L1VfsOps>,
    ptc_handler: Option<PtcToolHandler>,
    network_policy: Arc<NetworkPolicy>,
    network_blocks: Arc<NetworkBlockTracker>,
    tokio_handle: tokio::runtime::Handle,
    stdout_cap: Arc<Mutex<L1OutputCapture>>,
    stderr_cap: Arc<Mutex<L1OutputCapture>>,
    memory_limit_bytes: usize,
    abort_flag: Arc<AtomicBool>,
    aborted_flag_hit: Arc<AtomicBool>,
    timed_out_flag: Arc<AtomicBool>,
    deadline: Option<Instant>,
}

struct QuickJsRunCleanupGuard<'js> {
    handles: Rc<RefCell<Vec<tokio::task::JoinHandle<()>>>>,
    pending: Rc<RefCell<HashMap<u32, (Function<'js>, Function<'js>)>>>,
}

impl Drop for QuickJsRunCleanupGuard<'_> {
    fn drop(&mut self) {
        for h in self.handles.borrow_mut().drain(..) {
            h.abort();
        }
        // Release pending JS resolve/reject handles before Context/Runtime drop so
        // closures bound on `globals` do not form a GC cycle across Rust's Rc.
        self.pending.borrow_mut().clear();
    }
}

fn push_capture(cap: &Arc<Mutex<L1OutputCapture>>, bytes: &[u8]) {
    if let Ok(mut guard) = cap.lock() {
        guard.push(bytes);
    }
}

fn run_quickjs_in_ctx<'js>(
    ctx: Ctx<'js>,
    params: QuickJsRunParams,
) -> (i32, Option<String>, Option<String>) {
    let QuickJsRunParams {
        code,
        cwd,
        filename,
        env_map,
        stdin_text,
        argv,
        ptc_specs,
        ptc_catalog,
        ptc_usage,
        record_usage_on_dispatch,
        vfs,
        ptc_handler,
        network_policy,
        network_blocks,
        tokio_handle,
        stdout_cap,
        stderr_cap,
        memory_limit_bytes,
        abort_flag,
        aborted_flag_hit,
        timed_out_flag,
        deadline,
    } = params;

    let max_bytes_arg = memory_limit_bytes.min(MAX_JS_BYTES_ARRAY_LEN);
    let globals = ctx.globals();

    // 1. Bind `console`
    let console_obj = match Object::new(ctx.clone()) {
        Ok(o) => o,
        Err(_) => return (1, None, Some("Failed to initialize console".into())),
    };
    for (method, cap_arc) in [
        ("log", Arc::clone(&stdout_cap)),
        ("info", Arc::clone(&stdout_cap)),
        ("debug", Arc::clone(&stdout_cap)),
        ("warn", Arc::clone(&stderr_cap)),
        ("error", Arc::clone(&stderr_cap)),
    ] {
        if let Ok(f) = Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<Value<'js>>| {
            let mut line = String::new();
            for (i, arg) in args.0.iter().enumerate() {
                if i > 0 {
                    line.push(' ');
                }
                line.push_str(&format_console_arg(&ctx, arg));
            }
            line.push('\n');
            push_capture(&cap_arc, line.as_bytes());
        }) {
            let _ = console_obj.set(method, f);
        }
    }
    let _ = globals.set("console", console_obj);

    // 2. Bind `fs`
    let fs_obj = match Object::new(ctx.clone()) {
        Ok(o) => o,
        Err(_) => return (1, None, Some("Failed to initialize fs".into())),
    };
    bind_fs_methods(&ctx, &fs_obj, &vfs, &cwd, max_bytes_arg);
    let _ = globals.set("fs", fs_obj);

    // 3. Async host reply channel for native binary-safe PTC (aborts orphan tasks on drop)
    let (reply_tx, reply_rx) = mpsc::channel::<AsyncHostReply>();
    let pending_promises: Rc<RefCell<HashMap<u32, (Function<'js>, Function<'js>)>>> =
        Rc::new(RefCell::new(HashMap::new()));
    let spawned_handles: Rc<RefCell<Vec<tokio::task::JoinHandle<()>>>> =
        Rc::new(RefCell::new(Vec::new()));
    let _cleanup_guard = QuickJsRunCleanupGuard {
        handles: Rc::clone(&spawned_handles),
        pending: Rc::clone(&pending_promises),
    };
    let next_call_id = Rc::new(RefCell::new(1u32));

    // Native binary-safe 2-tier PTC module:
    // - `ptc.all()` -> progressive-disclosure `.d.ts` across all namespaces
    // - `ptc.list(ns?)` -> concrete `.d.ts` + JSDoc for `ns`
    // - `ptc.<ns>.<tool>(args?, binary?)` (+ flat `ptc.<tool>` for `preset` / `default`)
    // - `ptc.call(tool, args?, binary?)`
    let ptc_obj = match Object::new(ctx.clone()) {
        Ok(o) => o,
        Err(_) => return (1, None, Some("Failed to initialize ptc".into())),
    };
    {
        let cat = Arc::clone(&ptc_catalog);
        let usage = Arc::clone(&ptc_usage);
        if let Ok(f) = Function::new(ctx.clone(), move || -> String {
            cat.render_ts_all(&usage.snapshot())
        }) {
            let _ = ptc_obj.set("all", f);
        }
    }
    {
        let cat = Arc::clone(&ptc_catalog);
        let usage = Arc::clone(&ptc_usage);
        if let Ok(f) = Function::new(ctx.clone(), move |ns: Opt<String>| -> String {
            cat.lookup_ts_list(ns.0.as_deref(), &usage.snapshot())
        }) {
            let _ = ptc_obj.set("list", f);
        }
    }
    {
        let cat = Arc::clone(&ptc_catalog);
        let usage = Arc::clone(&ptc_usage);
        if let Ok(f) = Function::new(ctx.clone(), move || -> String {
            cat.render_ts_all(&usage.snapshot())
        }) {
            let _ = ptc_obj.set("toString", f);
        }
    }

    #[allow(clippy::too_many_arguments)]
    let dispatch_ptc_js = move |ctx: &Ctx<'js>,
                           requested_tool: String,
                           args_val: Opt<Value<'js>>,
                           bin_val: Opt<Value<'js>>,
                           specs_ref: &Arc<Vec<PtcToolSpec>>,
                           usage_ref: &Arc<PtcUsageTracker>,
                           record_usage: bool,
                           pending_map: &Rc<RefCell<HashMap<u32, (Function<'js>, Function<'js>)>>>,
                           handles_vec: &Rc<RefCell<Vec<tokio::task::JoinHandle<()>>>>,
                           id_gen: &Rc<RefCell<u32>>,
                           tx: &mpsc::Sender<AsyncHostReply>,
                           handler: &Option<PtcToolHandler>,
                           cwd_c: &str,
                           handle: &tokio::runtime::Handle|
     -> rquickjs::Result<Promise<'js>> {
        if pending_map.borrow().len() >= MAX_INFLIGHT_TOOL_CALLS {
            return Err(throw_type_error(
                ctx,
                "Too many concurrent in-flight tool calls",
            ));
        }
        let args_json = match args_val.0 {
            Some(v) if !v.is_undefined() && !v.is_null() => {
                let serialized = match ctx.json_stringify(v) {
                    Ok(Some(s)) => s.to_string().map_err(|e| throw_type_error(ctx, &e.to_string()))?,
                    Ok(None) => "{}".to_string(),
                    Err(_) => {
                        let msg = format_caught_error(ctx);
                        return Err(throw_type_error(ctx, &format!("PTC args must be JSON-serializable: {msg}")));
                    }
                };
                serde_json::from_str(&serialized)
                    .map_err(|e| throw_type_error(ctx, &format!("Invalid PTC args JSON: {e}")))?
            }
            _ => serde_json::json!({}),
        };
        let binary_input = match bin_val.0 {
            Some(v) if !v.is_undefined() && !v.is_null() => {
                Some(extract_bytes_arg(&v, max_bytes_arg).map_err(|m| throw_type_error(ctx, &m))?)
            }
            _ => None,
        };

        let mut req = PtcToolRequest::new(requested_tool.clone(), args_json, binary_input, cwd_c);
        if let Some(spec) = resolve_ptc_spec(specs_ref, &requested_tool) {
            req.tool = spec.dispatch_name();
            req.namespace = spec.effective_namespace().to_string();
            req.name = spec.name.clone();
            if record_usage && !spec.preset {
                usage_ref.record_call(&spec.catalog_key());
            }
        }

        let (promise, resolve, reject) = ctx.promise()?;
        let call_id = {
            let mut g = id_gen.borrow_mut();
            let id = *g;
            *g = g.wrapping_add(1);
            id
        };
        pending_map.borrow_mut().insert(call_id, (resolve, reject));

        let tx_c = tx.clone();
        let tool_name = req.tool.clone();
        let h_opt = handler.clone();
        let jh = handle.spawn(async move {
            let response = match h_opt {
                Some(h) => h(req).await,
                None => None,
            };
            let _ = tx_c.send(AsyncHostReply::Ptc {
                call_id,
                tool: tool_name,
                response,
            });
        });
        handles_vec.borrow_mut().push(jh);

        Ok(promise)
    };

    {
        let pending_map = Rc::clone(&pending_promises);
        let handles_vec = Rc::clone(&spawned_handles);
        let id_gen = Rc::clone(&next_call_id);
        let tx = reply_tx.clone();
        let handler = ptc_handler.clone();
        let cwd_c = cwd.clone();
        let handle = tokio_handle.clone();
        let specs_c = Arc::clone(&ptc_specs);
        let usage_c = Arc::clone(&ptc_usage);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>,
                  tool: String,
                  args_val: Opt<Value<'js>>,
                  bin_val: Opt<Value<'js>>|
                  -> rquickjs::Result<Promise<'js>> {
                dispatch_ptc_js(
                    &ctx,
                    tool,
                    args_val,
                    bin_val,
                    &specs_c,
                    &usage_c,
                    record_usage_on_dispatch,
                    &pending_map,
                    &handles_vec,
                    &id_gen,
                    &tx,
                    &handler,
                    &cwd_c,
                    &handle,
                )
            },
        ) {
            let _ = ptc_obj.set("call", f);
        }
    }

    const RESERVED_PTC_ROOT: &[&str] = &[
        "all",
        "list",
        "call",
        "toString",
        "valueOf",
        "__proto__",
        "prototype",
        "constructor",
    ];
    const RESERVED_NS_PROPS: &[&str] = &[
        "toString",
        "valueOf",
        "__proto__",
        "prototype",
        "constructor",
    ];

    let mut ns_objects: BTreeMap<String, Object<'js>> = BTreeMap::new();
    for ns in &ptc_catalog.namespaces {
        let Ok(ns_obj) = Object::new(ctx.clone()) else {
            continue;
        };
        if let Some(ns_code) = ptc_catalog.ts_by_namespace.get(ns).cloned()
            && let Ok(to_str) = Function::new(ctx.clone(), move || -> String { ns_code.clone() })
        {
            let _ = ns_obj.set("toString", to_str);
        }
        if !RESERVED_PTC_ROOT.contains(&ns.as_str()) {
            let _ = ptc_obj.set(ns.as_str(), ns_obj.clone());
        }
        let alias = sanitize_identifier_alias(ns);
        if alias != *ns
            && !RESERVED_PTC_ROOT.contains(&alias.as_str())
            && !ptc_catalog.namespaces.contains(&alias)
        {
            let _ = ptc_obj.set(alias.as_str(), ns_obj.clone());
        }
        ns_objects.insert(ns.clone(), ns_obj);
    }

    for spec in ptc_specs.iter() {
        let ns = spec.effective_namespace();
        let cat_key = spec.catalog_key();
        let pending_map = Rc::clone(&pending_promises);
        let handles_vec = Rc::clone(&spawned_handles);
        let id_gen = Rc::clone(&next_call_id);
        let tx = reply_tx.clone();
        let handler = ptc_handler.clone();
        let cwd_c = cwd.clone();
        let handle = tokio_handle.clone();
        let specs_c = Arc::clone(&ptc_specs);
        let usage_c = Arc::clone(&ptc_usage);
        let bound_key = cat_key.clone();
        let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>,
                  args_val: Opt<Value<'js>>,
                  bin_val: Opt<Value<'js>>|
                  -> rquickjs::Result<Promise<'js>> {
                dispatch_ptc_js(
                    &ctx,
                    bound_key.clone(),
                    args_val,
                    bin_val,
                    &specs_c,
                    &usage_c,
                    record_usage_on_dispatch,
                    &pending_map,
                    &handles_vec,
                    &id_gen,
                    &tx,
                    &handler,
                    &cwd_c,
                    &handle,
                )
            },
        ) else {
            continue;
        };
        if let Some(tool_ts) = ptc_catalog.ts_tool_code.get(&cat_key).cloned()
            && let Ok(to_str) = Function::new(ctx.clone(), move || -> String { tool_ts.clone() })
        {
            let _ = f.set("toString", to_str);
        }
        if !RESERVED_NS_PROPS.contains(&spec.name.as_str())
            && let Some(ns_obj) = ns_objects.get(ns)
        {
            let _ = ns_obj.set(spec.name.as_str(), f.clone());
        }
        if spec.allow_flat_alias()
            && is_valid_js_property_name(&spec.name)
            && !RESERVED_PTC_ROOT.contains(&spec.name.as_str())
            && !ns_objects.contains_key(&spec.name)
        {
            let _ = ptc_obj.set(spec.name.as_str(), f);
        }
    }
    let _ = globals.set("ptc", ptc_obj);

    // 3b. Bind native async HTTP primitive (`__nanocell_http_request`) and Web/axios bootstrap
    {
        let pending_map = Rc::clone(&pending_promises);
        let handles_vec = Rc::clone(&spawned_handles);
        let id_gen = Rc::clone(&next_call_id);
        let tx = reply_tx.clone();
        let policy = Arc::clone(&network_policy);
        let tracker = Arc::clone(&network_blocks);
        let handle = tokio_handle.clone();
        let abort_c = Arc::clone(&abort_flag);
        let max_resp_bytes = memory_limit_bytes.min(DEFAULT_HTTP_MAX_RESPONSE_BYTES);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, meta_json: String, body_val: Opt<Value<'js>>| -> rquickjs::Result<Promise<'js>> {
                if pending_map.borrow().len() >= MAX_INFLIGHT_TOOL_CALLS {
                    return Err(throw_type_error(
                        &ctx,
                        "Too many concurrent in-flight host calls",
                    ));
                }
                let meta: JsHttpRequestMeta = serde_json::from_str(&meta_json)
                    .map_err(|e| throw_type_error(&ctx, &format!("Invalid HTTP request metadata: {e}")))?;
                let body = match body_val.0 {
                    Some(v) if !v.is_undefined() && !v.is_null() => {
                        extract_bytes_arg(&v, max_bytes_arg).map_err(|m| throw_type_error(&ctx, &m))?
                    }
                    _ => Vec::new(),
                };
                let http_req = HttpRequest {
                    method: meta.method.unwrap_or_else(|| "GET".to_string()),
                    url: meta.url,
                    headers: meta.headers,
                    body,
                    timeout_ms: meta.timeout_ms,
                    follow_redirects: meta.follow_redirects.unwrap_or(true),
                    max_redirects: meta.max_redirects.unwrap_or(DEFAULT_HTTP_MAX_REDIRECTS),
                    max_response_bytes: max_resp_bytes,
                    decompress: meta.decompress.unwrap_or(true),
                };

                let (promise, resolve, reject) = Promise::new(&ctx)?;
                let call_id = {
                    let mut id = id_gen.borrow_mut();
                    let cur = *id;
                    *id = id.wrapping_add(1);
                    cur
                };
                pending_map.borrow_mut().insert(call_id, (resolve, reject));

                let tx_c = tx.clone();
                let policy_c = Arc::clone(&policy);
                let tracker_c = Arc::clone(&tracker);
                let abort_task = Arc::clone(&abort_c);
                let jh = handle.spawn(async move {
                    let result = execute_http_request(
                        policy_c,
                        Some(tracker_c),
                        http_req,
                        Some(abort_task),
                        deadline,
                    )
                    .await;
                    let _ = tx_c.send(AsyncHostReply::Http { call_id, result });
                });
                handles_vec.borrow_mut().push(jh);
                Ok(promise)
            },
        ) {
            let _ = globals.set("__nanocell_http_request", f);
        }
    }
    let mut boot_opts = EvalOptions::default();
    boot_opts.global = true;
    boot_opts.filename = Some("<nanocell:http>".to_string());
    if ctx
        .eval_with_options::<Value<'js>, _>(JS_HTTP_BOOTSTRAP.as_bytes().to_vec(), boot_opts)
        .is_err()
    {
        let msg = format_caught_error(&ctx);
        push_capture(&stderr_cap, format!("HTTP runtime init failed: {msg}\n").as_bytes());
        return (1, None, Some(format!("HTTP runtime init failed: {msg}")));
    }

    // 4. Bind `env`, `cwd`, `argv`, `stdin`
    let mut full_env = BTreeMap::new();
    full_env.insert("HOME".to_string(), "/root".to_string());
    full_env.insert("PWD".to_string(), cwd.clone());
    for (k, v) in &env_map {
        full_env.insert(k.clone(), v.clone());
    }
    if let Ok(env_val) =
        ctx.json_parse(serde_json::to_string(&full_env).unwrap_or_else(|_| "{}".into()))
    {
        let _ = globals.set("env", env_val);
    }
    let _ = globals.set("cwd", cwd.as_str());
    if let Ok(argv_val) =
        ctx.json_parse(serde_json::to_string(&argv).unwrap_or_else(|_| "[]".into()))
    {
        let _ = globals.set("argv", argv_val);
    }
    let _ = globals.set("stdin", stdin_text.as_str());

    // 5. Evaluate script
    let mut eval_opts = EvalOptions::default();
    eval_opts.global = true;
    eval_opts.filename = Some(filename);

    let top_val: Value<'js> = match ctx.eval_with_options(code.as_bytes().to_vec(), eval_opts) {
        Ok(v) => v,
        Err(_) => {
            if abort_flag.load(Ordering::Relaxed) {
                aborted_flag_hit.store(true, Ordering::Relaxed);
                return (1, None, None);
            }
            if timed_out_flag.load(Ordering::Relaxed) {
                return (1, None, None);
            }
            let msg = format_caught_error(&ctx);
            push_capture(&stderr_cap, format!("{msg}\n").as_bytes());
            return (1, None, Some(msg));
        }
    };

    let serialize_result = |ctx: &Ctx<'js>, val: Value<'js>| -> (i32, Option<String>, Option<String>) {
        match value_to_json_opt(ctx, val) {
            Ok(json) => (0, json, None),
            Err(msg) => {
                if abort_flag.load(Ordering::Relaxed) {
                    aborted_flag_hit.store(true, Ordering::Relaxed);
                    return (1, None, None);
                }
                if timed_out_flag.load(Ordering::Relaxed) {
                    return (1, None, None);
                }
                push_capture(&stderr_cap, format!("{msg}\n").as_bytes());
                (1, None, Some(msg))
            }
        }
    };

    let Some(top_promise) = top_val.clone().into_promise() else {
        if let Err(job_err) = ctx.drain_jobs() {
            let _ = job_err.into_value(&ctx);
        }
        return serialize_result(&ctx, top_val);
    };

    // 6. Drive QuickJS microtasks interleaved with async host replies
    let settle_reply = |ctx: &Ctx<'js>, reply: AsyncHostReply| match reply {
        AsyncHostReply::Ptc {
            call_id,
            tool,
            response,
        } => {
            let Some((resolve, reject)) = pending_promises.borrow_mut().remove(&call_id) else {
                return;
            };
            match response {
                None => reject_with_error(ctx, &reject, &format!("PTC tool not found: {tool}")),
                Some(resp) => {
                    let Ok(obj) = Object::new(ctx.clone()) else {
                        let _ = ctx.catch();
                        let _ = reject.call::<_, ()>(("Failed to allocate PTC response object",));
                        return;
                    };
                    let _ = obj.set("ok", resp.ok);
                    if let Some(err) = resp.error {
                        let _ = obj.set("error", err);
                    }
                    match resp.payload {
                        PtcPayload::Json(v) => match serde_json::to_string(&v) {
                            Ok(raw) => match ctx.json_parse(raw) {
                                Ok(parsed) => {
                                    let _ = obj.set("data", parsed);
                                }
                                Err(_) => {
                                    let _ = ctx.catch();
                                    reject_with_error(
                                        ctx,
                                        &reject,
                                        "Failed to materialize PTC JSON payload (memory limit exceeded)",
                                    );
                                    return;
                                }
                            },
                            Err(e) => {
                                reject_with_error(
                                    ctx,
                                    &reject,
                                    &format!("Failed to serialize PTC JSON payload: {e}"),
                                );
                                return;
                            }
                        },
                        PtcPayload::Text(s) => {
                            let _ = obj.set("data", s);
                        }
                        PtcPayload::Binary { media_type, data } => {
                            let _ = obj.set("mediaType", media_type);
                            match make_uint8_array(ctx, data) {
                                Ok(arr) => {
                                    let _ = obj.set("binary", arr);
                                }
                                Err(_) => {
                                    let _ = ctx.catch();
                                    reject_with_error(
                                        ctx,
                                        &reject,
                                        "Failed to materialize PTC binary payload (memory limit exceeded)",
                                    );
                                    return;
                                }
                            }
                        }
                    }
                    let _ = resolve.call::<_, ()>((obj,));
                }
            }
        }
        AsyncHostReply::Http { call_id, result } => {
            let Some((resolve, reject)) = pending_promises.borrow_mut().remove(&call_id) else {
                return;
            };
            match result {
                Ok(resp) => {
                    let Ok(obj) = Object::new(ctx.clone()) else {
                        let _ = ctx.catch();
                        let _ = reject.call::<_, ()>(("Failed to allocate HTTP response object",));
                        return;
                    };
                    let _ = obj.set("status", resp.status as i32);
                    let _ = obj.set("statusText", resp.status_text);
                    let _ = obj.set("url", resp.url);
                    let _ = obj.set("redirected", resp.redirected);
                    if let Ok(headers_json) = serde_json::to_string(&resp.headers)
                        && let Ok(headers_val) = ctx.json_parse(headers_json)
                    {
                        let _ = obj.set("headers", headers_val);
                    }
                    match make_uint8_array(ctx, resp.body) {
                        Ok(arr) => {
                            let _ = obj.set("body", arr);
                        }
                        Err(_) => {
                            let _ = ctx.catch();
                            reject_with_error(
                                ctx,
                                &reject,
                                "Failed to materialize HTTP response body (memory limit exceeded)",
                            );
                            return;
                        }
                    }
                    let _ = resolve.call::<_, ()>((obj,));
                }
                Err(err) => {
                    let kind_str = serde_json::to_value(err.kind)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_string))
                        .unwrap_or_else(|| "connection".to_string());
                    if let Ok(err_obj) = Object::new(ctx.clone()) {
                        let _ = err_obj.set("kind", kind_str);
                        let _ = err_obj.set("message", err.message);
                        let _ = reject.call::<_, ()>((err_obj,));
                    } else {
                        let _ = ctx.catch();
                        reject_with_error(ctx, &reject, &err.message);
                    }
                }
            }
        }
    };

    loop {
        if let Err(job_err) = ctx.drain_jobs() {
            let _ = job_err.into_value(&ctx);
        }

        if abort_flag.load(Ordering::Relaxed) {
            aborted_flag_hit.store(true, Ordering::Relaxed);
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            timed_out_flag.store(true, Ordering::Relaxed);
        }
        if aborted_flag_hit.load(Ordering::Relaxed) || timed_out_flag.load(Ordering::Relaxed) {
            return (1, None, None);
        }
        if top_promise.state() != PromiseState::Pending {
            break;
        }

        let mut got_any = false;
        while let Ok(reply) = reply_rx.try_recv() {
            settle_reply(&ctx, reply);
            got_any = true;
        }
        if got_any {
            continue;
        }
        if pending_promises.borrow().is_empty() {
            break;
        }

        let wait_dur = match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    timed_out_flag.store(true, Ordering::Relaxed);
                    return (1, None, None);
                }
                (dl - now).min(Duration::from_millis(20))
            }
            None => Duration::from_millis(20),
        };

        match reply_rx.recv_timeout(wait_dur) {
            Ok(reply) => settle_reply(&ctx, reply),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if abort_flag.load(Ordering::Relaxed) {
                    aborted_flag_hit.store(true, Ordering::Relaxed);
                    return (1, None, None);
                }
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    timed_out_flag.store(true, Ordering::Relaxed);
                    return (1, None, None);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    // Inspect local `top_promise` directly while memory limit and interrupt handler remain active.
    match top_promise.result::<Value<'js>>() {
        Some(Ok(val)) => serialize_result(&ctx, val),
        Some(Err(_)) => {
            if abort_flag.load(Ordering::Relaxed) {
                aborted_flag_hit.store(true, Ordering::Relaxed);
                return (1, None, None);
            }
            if timed_out_flag.load(Ordering::Relaxed) {
                return (1, None, None);
            }
            let msg = format_caught_error(&ctx);
            push_capture(&stderr_cap, format!("{msg}\n").as_bytes());
            (1, None, Some(msg))
        }
        None => (0, None, None),
    }
}

fn reject_with_error<'js>(ctx: &Ctx<'js>, reject: &Function<'js>, msg: &str) {
    if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("Error")
        && let Ok(err_obj) = ctor.call::<_, Value<'js>>((msg,))
    {
        let _ = reject.call::<_, ()>((err_obj,));
        return;
    }
    let _ = reject.call::<_, ()>((msg,));
}

fn bind_fs_methods<'js>(
    ctx: &Ctx<'js>,
    fs_obj: &Object<'js>,
    vfs: &Arc<dyn L1VfsOps>,
    cwd: &str,
    max_bytes_arg: usize,
) {
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<String> {
                let full = resolve_vfs_path(&cwd, &p).map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.read_text_file(&full).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("readFile", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cwd, &p).map_err(|e| throw_vfs_error(&ctx, e))?;
                let bytes = vfs.read_file(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                make_uint8_array(&ctx, bytes)
            },
        ) {
            let _ = fs_obj.set("readBytes", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, data: Value<'js>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cwd, &p).map_err(|e| throw_vfs_error(&ctx, e))?;
                let bytes = extract_bytes_arg(&data, max_bytes_arg)
                    .map_err(|m| throw_type_error(&ctx, &m))?;
                vfs.write_file(&full, &bytes)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("writeFile", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, data: Value<'js>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cwd, &p).map_err(|e| throw_vfs_error(&ctx, e))?;
                let bytes = extract_bytes_arg(&data, max_bytes_arg)
                    .map_err(|m| throw_type_error(&ctx, &m))?;
                vfs.append_file(&full, &bytes)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("appendFile", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<bool> {
                let full = resolve_vfs_path(&cwd, &p).map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.exists(&full).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("exists", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cwd, &p).map_err(|e| throw_vfs_error(&ctx, e))?;
                let st = vfs.stat(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                ctx.json_parse(vfs_stat_to_json(&st).to_string())
            },
        ) {
            let _ = fs_obj.set("stat", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cwd, &p).map_err(|e| throw_vfs_error(&ctx, e))?;
                let st = vfs.lstat(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                ctx.json_parse(vfs_stat_to_json(&st).to_string())
            },
        ) {
            let _ = fs_obj.set("lstat", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: Opt<String>| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cwd, p.0.as_deref().unwrap_or("."))
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let entries = vfs.readdir(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                let names: Vec<String> = entries.into_iter().map(|e| e.name).collect();
                ctx.json_parse(serde_json::to_string(&names).unwrap_or_else(|_| "[]".into()))
            },
        ) {
            let _ = fs_obj.set("readdir", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: Opt<String>| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cwd, p.0.as_deref().unwrap_or("."))
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let entries = vfs.readdir(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                let arr: Vec<serde_json::Value> = entries
                    .into_iter()
                    .map(|e| {
                        let t = match e.file_type {
                            FileType::File => "file",
                            FileType::Dir => "dir",
                            FileType::Symlink => "symlink",
                        };
                        serde_json::json!({ "name": e.name, "type": t, "ino": e.ino })
                    })
                    .collect();
                ctx.json_parse(serde_json::to_string(&arr).unwrap_or_else(|_| "[]".into()))
            },
        ) {
            let _ = fs_obj.set("readdirEntries", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, opts: Opt<Object<'js>>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cwd, &p).map_err(|e| throw_vfs_error(&ctx, e))?;
                let recursive = opts
                    .0
                    .and_then(|o| o.get::<_, Option<bool>>("recursive").ok().flatten())
                    .unwrap_or(false);
                vfs.mkdir(&full, recursive)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("mkdir", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, opts: Opt<Object<'js>>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cwd, &p).map_err(|e| throw_vfs_error(&ctx, e))?;
                let (recursive, force) = match opts.0 {
                    Some(o) => (
                        o.get::<_, Option<bool>>("recursive").ok().flatten().unwrap_or(false),
                        o.get::<_, Option<bool>>("force").ok().flatten().unwrap_or(false),
                    ),
                    None => (false, false),
                };
                vfs.rm(&full, recursive, force)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("rm", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, from: String, to: String| -> rquickjs::Result<()> {
                let f1 = resolve_vfs_path(&cwd, &from).map_err(|e| throw_vfs_error(&ctx, e))?;
                let f2 = resolve_vfs_path(&cwd, &to).map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.rename(&f1, &f2).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("rename", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, target: String, link_path: String| -> rquickjs::Result<()> {
                let lp = resolve_vfs_path(&cwd, &link_path).map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.symlink(&target, &lp)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("symlink", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = cwd.to_string();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<String> {
                let full = resolve_vfs_path(&cwd, &p).map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.readlink(&full).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("readlink", f);
        }
    }
}

/// Execute JavaScript or TypeScript code inside QuickJS-NG on a Tokio blocking worker.
pub async fn exec_quickjs(
    code: String,
    vfs: Arc<dyn L1VfsOps>,
    opts: QuickJsExecOptions,
) -> Result<QuickJsExecResult, String> {
    let start = Instant::now();
    let abort_flag = opts
        .abort_handle
        .as_ref()
        .map(L1AbortHandle::flag)
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let tokio_handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || -> Result<QuickJsExecResult, String> {
        let rewritten = rewrite_builtin_imports(&code);
        let wrapped = if opts.wrap_async_iife {
            format!("(async () => {{\n{rewritten}\n}})()")
        } else {
            rewritten
        };

        let eval_code = if opts.language.eq_ignore_ascii_case("ts") {
            match strip_typescript_types_oxc(&wrapped, &opts.filename) {
                Ok(stripped) => stripped,
                Err(err_msg) => {
                    // If user code contains ESM `import`/`export` inside an async IIFE, let QuickJS
                    // emit its standard module error (used by TS L3 fallback).
                    let lower = err_msg.to_ascii_lowercase();
                    if lower.contains("import") || lower.contains("export") {
                        wrapped
                    } else {
                        let stderr_text = format!("{err_msg}\n");
                        if let Some(cb) = &opts.on_stderr_chunk {
                            cb(stderr_text.as_bytes());
                        }
                        return Ok(QuickJsExecResult {
                            exit_code: 1,
                            value_json: None,
                            error: Some(err_msg),
                            stdout: String::new(),
                            stderr: stderr_text,
                            stdout_truncated: false,
                            stderr_truncated: false,
                            timed_out: false,
                            aborted: abort_flag.load(Ordering::Relaxed),
                            duration_ms: start.elapsed().as_secs_f64() * 1000.0,
                            network_blocked_count: 0,
                            network_blocked_targets: Vec::new(),
                        });
                    }
                }
            }
        } else {
            wrapped
        };

        let deadline = opts
            .timeout_ms
            .filter(|&ms| ms > 0)
            .map(|ms| Instant::now() + Duration::from_millis(ms));
        let timed_out_flag = Arc::new(AtomicBool::new(false));
        let aborted_flag_hit = Arc::new(AtomicBool::new(false));

        let rt = Runtime::new().map_err(|e| format!("QuickJS init failed: {e}"))?;
        rt.set_memory_limit(opts.memory_limit_bytes);
        rt.set_max_stack_size(opts.max_stack_size_bytes);

        {
            let abort_int = Arc::clone(&abort_flag);
            let aborted_hit = Arc::clone(&aborted_flag_hit);
            let timed_hit = Arc::clone(&timed_out_flag);
            rt.set_interrupt_handler(Some(Box::new(move || {
                if abort_int.load(Ordering::Relaxed) {
                    aborted_hit.store(true, Ordering::Relaxed);
                    return true;
                }
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    timed_hit.store(true, Ordering::Relaxed);
                    return true;
                }
                false
            })));
        }

        let ctx = Context::full(&rt).map_err(|e| format!("QuickJS ctx failed: {e}"))?;
        let stdout_cap = Arc::new(Mutex::new(L1OutputCapture::new(
            opts.max_output_bytes,
            opts.on_stdout_chunk,
        )));
        let stderr_cap = Arc::new(Mutex::new(L1OutputCapture::new(
            opts.max_output_bytes,
            opts.on_stderr_chunk,
        )));

        let effective_specs: Vec<PtcToolSpec> = if !opts.ptc_specs.is_empty() {
            opts.ptc_specs
        } else {
            opts.ptc_tool_names
                .into_iter()
                .map(|name| PtcToolSpec {
                    name,
                    ..PtcToolSpec::default()
                })
                .collect()
        };
        let ptc_catalog = Arc::new(PtcRenderedCatalog::build(
            &effective_specs,
            &opts.ptc_tools_display_dir,
        ));
        let ptc_specs = Arc::new(effective_specs);
        let ptc_usage = opts
            .ptc_usage
            .unwrap_or_else(|| Arc::new(PtcUsageTracker::new()));
        let record_usage_on_dispatch = opts.record_usage_on_dispatch;

        let effective_net_policy = opts
            .network_policy
            .clone()
            .unwrap_or_else(|| Arc::new(NetworkPolicy::from_legacy_allow(opts.allow_network)));
        let network_blocks = Arc::new(NetworkBlockTracker::default());

        let (exit_code, value_json, error_msg) = ctx.with(|ctx| {
            run_quickjs_in_ctx(
                ctx,
                QuickJsRunParams {
                    code: eval_code,
                    cwd: opts.cwd,
                    filename: opts.filename,
                    env_map: opts.env,
                    stdin_text: opts.stdin,
                    argv: opts.argv,
                    ptc_specs,
                    ptc_catalog,
                    ptc_usage,
                    record_usage_on_dispatch,
                    vfs,
                    ptc_handler: opts.ptc_handler,
                    network_policy: effective_net_policy,
                    network_blocks: Arc::clone(&network_blocks),
                    tokio_handle,
                    stdout_cap: Arc::clone(&stdout_cap),
                    stderr_cap: Arc::clone(&stderr_cap),
                    memory_limit_bytes: opts.memory_limit_bytes,
                    abort_flag: Arc::clone(&abort_flag),
                    aborted_flag_hit: Arc::clone(&aborted_flag_hit),
                    timed_out_flag: Arc::clone(&timed_out_flag),
                    deadline,
                },
            )
        });

        drop(ctx);
        drop(rt);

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
        Ok(QuickJsExecResult {
            exit_code,
            value_json,
            error: error_msg,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            timed_out: timed_out_flag.load(Ordering::Relaxed),
            aborted: aborted_flag_hit.load(Ordering::Relaxed) || abort_flag.load(Ordering::Relaxed),
            duration_ms: start.elapsed().as_secs_f64() * 1000.0,
            network_blocked_count,
            network_blocked_targets,
        })
    })
    .await
    .map_err(|e| format!("QuickJS worker panicked: {e}"))?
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
                "/work",
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        sqlite
            .write_file("/work/keep.txt", b"safe", WriteFileOptions::default())
            .unwrap();
        let shared: Arc<Mutex<Box<dyn Vfs>>> = Arc::new(Mutex::new(Box::new(sqlite)));
        let ops: Arc<dyn L1VfsOps> = Arc::new(SharedVfsL1Adapter(Arc::clone(&shared)));
        (shared, ops)
    }

    #[tokio::test]
    async fn quickjs_blocks_tojson_oom_and_top_promise_hijack() {
        let (_, vfs) = make_l1_vfs();

        // 1. `toJSON()` cannot escape `memory_limit_bytes`
        let oom = exec_quickjs(
            r#"
                return {
                    toJSON() {
                        const a = [];
                        for (let i = 0; i < 64; i++) a.push(new Uint8Array(256 * 1024));
                        return "bypassed";
                    }
                };
            "#
            .to_string(),
            Arc::clone(&vfs),
            QuickJsExecOptions {
                memory_limit_bytes: 2 * 1024 * 1024,
                ..QuickJsExecOptions::default()
            },
        )
        .await
        .unwrap();
        assert_ne!(oom.exit_code, 0, "toJSON OOM bypass must fail");

        // 2. Overwriting `globalThis.__nanocell_top__` cannot forge exit_code 0
        let hijack = exec_quickjs(
            r#"
                await Promise.resolve();
                (globalThis as any).__nanocell_top__ = null;
                throw new Error("fatal");
            "#
            .to_string(),
            Arc::clone(&vfs),
            QuickJsExecOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(hijack.exit_code, 1);
        assert!(hijack.error.unwrap_or_default().contains("fatal"));
    }

    #[tokio::test]
    async fn quickjs_rejects_sparse_arrays_invalid_paths_and_supports_sync_eval() {
        let (shared, vfs) = make_l1_vfs();

        // 1. Sparse array cannot trigger 4 GiB host allocation, and legacy CLI `tools` is absent
        let sparse = exec_quickjs(
            r#"
                let writeBlocked = false;
                try { fs.writeFile('/work/x', new Array(2 ** 32 - 1)); } catch { writeBlocked = true; }
                let binBlocked = false;
                try { await ptc.call('echo', {}, new Array(2 ** 32 - 1) as unknown as Uint8Array); } catch { binBlocked = true; }
                const legacyToolsAbsent = typeof (globalThis as any).tools === 'undefined';
                return { writeBlocked, binBlocked, legacyToolsAbsent };
            "#
            .to_string(),
            Arc::clone(&vfs),
            QuickJsExecOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(sparse.exit_code, 0, "stderr: {}", sparse.stderr);
        assert_eq!(
            sparse.value_json.as_deref(),
            Some(r#"{"writeBlocked":true,"binBlocked":true,"legacyToolsAbsent":true}"#)
        );

        // 2. Invalid path in `fs.rm` does not fall back to deleting `/work`
        let bad_rm = exec_quickjs(
            r#"
                let emptyErr = false;
                try { fs.rm('', { recursive: true, force: true }); } catch { emptyErr = true; }
                let longErr = false;
                try { fs.rm('a'.repeat(300), { recursive: true, force: true }); } catch { longErr = true; }
                return { emptyErr, longErr };
            "#
            .to_string(),
            Arc::clone(&vfs),
            QuickJsExecOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(bad_rm.exit_code, 0, "stderr: {}", bad_rm.stderr);
        assert_eq!(
            bad_rm.value_json.as_deref(),
            Some(r#"{"emptyErr":true,"longErr":true}"#)
        );
        assert!(shared.lock().unwrap().exists("/work/keep.txt"));

        // 3. `wrap_async_iife: false` preserves sync return values
        let sync_res = exec_quickjs(
            "6 * 7".to_string(),
            Arc::clone(&vfs),
            QuickJsExecOptions {
                language: "js".to_string(),
                wrap_async_iife: false,
                ..QuickJsExecOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(sync_res.exit_code, 0);
        assert_eq!(sync_res.value_json.as_deref(), Some("42"));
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
                    let mut custom_hdr = "";
                    for line in req.lines().skip(1) {
                        if line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("authorization") {
                                auth_hdr = v.trim();
                            } else if k.eq_ignore_ascii_case("x-client") {
                                custom_hdr = v.trim();
                            }
                        }
                    }

                    let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                        if target.starts_with("/redirect") {
                            ("302 Found", vec![("Location", "/final")], b"".to_vec())
                        } else if target.starts_with("/error") {
                            (
                                "404 Not Found",
                                vec![("Content-Type", "application/json")],
                                br#"{"error":"not_found"}"#.to_vec(),
                            )
                        } else if target.starts_with("/binary") {
                            (
                                "200 OK",
                                vec![("Content-Type", "application/octet-stream")],
                                vec![0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a],
                            )
                        } else {
                            let payload = serde_json::json!({
                                "method": method,
                                "target": target,
                                "body": body_str,
                                "auth": auth_hdr,
                                "client": custom_hdr,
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
    async fn quickjs_supports_fetch_url_axios_and_enforces_network_policy() {
        let (_, vfs) = make_l1_vfs();
        let (base_url, server_handle) = spawn_test_http_server().await;

        // 1. `fetch` + `URL` + `URLSearchParams` + `Headers` + `axios` (both global & `import axios from 'axios'`)
        let code = format!(
            r#"
import axios, {{ AxiosError, isAxiosError }} from 'axios';

const u = new URL('/echo', '{base_url}');
u.searchParams.set('lang', 'ts');

const fRes = await fetch(u, {{
  method: 'POST',
  headers: {{ 'X-Client': 'fetch-test', 'Content-Type': 'application/json' }},
  body: JSON.stringify({{ hello: 'world' }}),
}});
const fJson = await fRes.json();

const binRes = await fetch('{base_url}/binary');
const binBytes = Array.from(await binRes.bytes());

const redirRes = await fetch('{base_url}/redirect');
const redirJson = await redirRes.json();

const manualRes = await fetch('{base_url}/redirect', {{ redirect: 'manual' }});

const api = axios.create({{
  baseURL: '{base_url}',
  headers: {{ 'X-Client': 'axios-inst' }},
}});
api.interceptors.request.use((cfg) => {{
  cfg.headers = {{ ...(cfg.headers || {{}}), 'X-Client': 'axios-intercepted' }};
  return cfg;
}});

const axGet = await api.get('/items', {{ params: {{ page: 2, tag: 'ai' }}, auth: {{ username: 'u', password: 'p' }} }});
const axPost = await axios.post('{base_url}/submit', {{ count: 3 }});

let caughtAxiosErr = false;
let errStatus = 0;
try {{
  await api.get('/error');
}} catch (e) {{
  caughtAxiosErr = isAxiosError(e) && e instanceof AxiosError;
  errStatus = (e as any).response?.status ?? 0;
}}

return {{
  fStatus: fRes.status,
  fTarget: fJson.target,
  fClient: fJson.client,
  fBody: JSON.parse(fJson.body),
  binBytes,
  redirOk: redirRes.redirected && redirJson.target === '/final',
  manualStatus: manualRes.status,
  axTarget: axGet.data.target,
  axClient: axGet.data.client,
  axAuth: axGet.data.auth,
  axPostBody: JSON.parse(axPost.data.body),
  caughtAxiosErr,
  errStatus,
}};
"#
        );

        let res = exec_quickjs(
            code,
            Arc::clone(&vfs),
            QuickJsExecOptions {
                allow_network: true,
                ..QuickJsExecOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(res.exit_code, 0, "stderr: {} error: {:?}", res.stderr, res.error);
        let val: serde_json::Value =
            serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
        assert_eq!(val["fStatus"], 200);
        assert_eq!(val["fTarget"], "/echo?lang=ts");
        assert_eq!(val["fClient"], "fetch-test");
        assert_eq!(val["fBody"]["hello"], "world");
        assert_eq!(val["binBytes"], serde_json::json!([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a]));
        assert_eq!(val["redirOk"], true);
        assert_eq!(val["manualStatus"], 302);
        assert_eq!(val["axTarget"], "/items?page=2&tag=ai");
        assert_eq!(val["axClient"], "axios-intercepted");
        assert_eq!(val["axAuth"], "Basic dTpw");
        assert_eq!(val["axPostBody"]["count"], 3);
        assert_eq!(val["caughtAxiosErr"], true);
        assert_eq!(val["errStatus"], 404);

        // 2. NetworkPolicy default (blocks private/loopback IPs) denies both `fetch` and `axios`
        let blocked = exec_quickjs(
            format!(
                r#"
let fetchBlocked = false;
let axiosBlocked = false;
try {{ await fetch('{base_url}/echo'); }} catch (e) {{ fetchBlocked = true; }}
try {{ await axios.get('{base_url}/echo'); }} catch (e) {{ axiosBlocked = axios.isAxiosError(e); }}
return {{ fetchBlocked, axiosBlocked }};
"#
            ),
            Arc::clone(&vfs),
            QuickJsExecOptions {
                network_policy: Some(Arc::new(NetworkPolicy::default())),
                ..QuickJsExecOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(blocked.exit_code, 0, "stderr: {}", blocked.stderr);
        let bval: serde_json::Value =
            serde_json::from_str(blocked.value_json.as_deref().unwrap()).unwrap();
        assert_eq!(bval["fetchBlocked"], true);
        assert_eq!(bval["axiosBlocked"], true);
        assert_eq!(blocked.network_blocked_count, 2);
        assert!(!blocked.network_blocked_targets.is_empty());

        server_handle.abort();
    }
}
