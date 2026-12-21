//! Pure-Rust L1 QuickJS-NG (+ Oxc TypeScript stripping) runtime with VFS module loading,
//! Node/Web globals (`require`, ESM `import`, `process`, `Buffer`, `URL`, `TextEncoder`/`TextDecoder`,
//! timers, `fetch`, `axios`), and native binary-safe PTC.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, mpsc};
use std::time::{Duration, Instant};

use nanocell_engine::{
    DEFAULT_HTTP_MAX_REDIRECTS, DEFAULT_HTTP_MAX_RESPONSE_BYTES, HttpClientError, HttpRequest,
    HttpResponse, NetworkBlockTracker, NetworkPolicy, OutputChunkCallback, execute_http_request,
};
use nanocell_vfs::{FileType, VfsError, VfsStat, dirname};
use rquickjs::context::EvalOptions;
use rquickjs::function::{Opt, Rest, This};
use rquickjs::loader::{ImportAttributes, Loader, Resolver};
use rquickjs::module::Declared;
use rquickjs::promise::PromiseState;
use rquickjs::{
    ArrayBuffer, Context, Ctx, Error as QjsError, Function, Module, Object, Promise, Runtime, Type,
    TypedArray, Value, WriteOptions,
};

use crate::js_module::{
    ModuleResolveError, PreparedEntry, ResolvedJsModule, VIRTUAL_PTC_MODULE,
    extract_cjs_named_exports, is_typescript_path, prepare_entry_source,
    read_resolved_module_source, resolve_js_module, source_uses_esm_syntax, strip_typescript_oxc,
};
use crate::l1_common::{L1AbortHandle, L1OutputCapture, L1VfsOps, resolve_vfs_path};
use crate::ptc::{
    PtcPayload, PtcRenderedCatalog, PtcToolHandler, PtcToolRequest, PtcToolResponse, PtcToolSpec,
    PtcUsageTracker, is_valid_js_property_name, resolve_ptc_spec, sanitize_identifier_alias,
};
use crate::stdlib::{JS_STDLIB_DIR, lookup_builtin_stdlib_file};

pub const DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_QUICKJS_MAX_STACK_BYTES: usize = 1024 * 1024;
pub const DEFAULT_QUICKJS_MAX_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_JS_BYTES_ARRAY_LEN: usize = 16 * 1024 * 1024;
const MAX_INFLIGHT_TOOL_CALLS: usize = 64;
const MAX_ACTIVE_TIMERS: usize = 1024;
const PROCESS_EXIT_SENTINEL: &str = "__NANOCELL_PROCESS_EXIT__";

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
    /// Optional shared network block tracker (used by L2→L1 bridges to report blocked requests
    /// directly into the parent L2 execution's telemetry).
    pub network_blocks: Option<Arc<NetworkBlockTracker>>,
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
            network_blocks: None,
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
    pub escalation_hint: Option<nanocell_engine::EscalationHint>,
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

fn throw_module_not_found<'js>(ctx: &Ctx<'js>, spec: &str) -> QjsError {
    let msg = format!("Cannot find module '{spec}'");
    if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("Error")
        && let Ok(err_obj) = ctor.call::<_, Object<'js>>((msg.clone(),))
    {
        let _ = err_obj.set("code", "MODULE_NOT_FOUND");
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

// ==================== Native QuickJS ESM VFS Resolver & Loader ====================

struct VfsModuleResolver {
    vfs: Arc<dyn L1VfsOps>,
    cwd: Arc<Mutex<String>>,
    env: Arc<BTreeMap<String, String>>,
}

impl Resolver for VfsModuleResolver {
    fn resolve<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        base: &str,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<String> {
        let cur_cwd = self
            .cwd
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "/".to_string());
        match resolve_js_module(self.vfs.as_ref(), &cur_cwd, base, name, &self.env, true) {
            Ok(ResolvedJsModule::VirtualPtc) => Ok(VIRTUAL_PTC_MODULE.to_string()),
            Ok(ResolvedJsModule::File { path, .. }) => Ok(path),
            Err(ModuleResolveError::PermissionDenied(err)) => Err(throw_vfs_error(ctx, err)),
            Err(ModuleResolveError::NotFound(spec)) => Err(QjsError::new_resolving_message(
                base,
                name,
                format!("Cannot find module '{spec}'"),
            )),
        }
    }
}

/// Process-global QuickJS ROM bytecode cache strictly for immutable built-in `/usr/lib/nanocell/js/*`
/// ESM modules. Entries are leaked once as `&'static [u8]` because `rquickjs::Module::load` passes
/// `JS_READ_OBJ_ROM_DATA` (zero-copy direct references into the bytecode slice across every `Runtime`).
/// Keys are strictly bounded to the compiled-in files returned by `lookup_builtin_stdlib_file`.
fn stdlib_bytecode_cache() -> &'static RwLock<HashMap<String, &'static [u8]>> {
    static CACHE: OnceLock<RwLock<HashMap<String, &'static [u8]>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn is_immutable_builtin_js_stdlib(abs_path: &str, source: &str) -> bool {
    abs_path.starts_with(JS_STDLIB_DIR)
        && lookup_builtin_stdlib_file(abs_path).is_some_and(|builtin| builtin == source)
}

fn declare_esm_module_cached<'js>(
    ctx: &Ctx<'js>,
    abs_path: &str,
    js: String,
    is_builtin_stdlib: bool,
) -> rquickjs::Result<Module<'js, Declared>> {
    if is_builtin_stdlib {
        // Release the read lock BEFORE calling `Module::load`: QuickJS may invoke
        // `VfsModuleLoader::load` synchronously for static imports during deserialization,
        // which would self-deadlock if a nested uncached import tried to acquire `write()`.
        let cached = stdlib_bytecode_cache()
            .read()
            .ok()
            .and_then(|guard| guard.get(abs_path).copied());
        if let Some(bc) = cached {
            // SAFETY: `bc` was emitted by `Module::write(WriteOptions::default())` inside this
            // exact QuickJS-NG binary and lives for `'static` as required by `JS_READ_OBJ_ROM_DATA`.
            return unsafe { Module::load(ctx.clone(), bc) };
        }
        let module = Module::declare(ctx.clone(), abs_path, js)?;
        if let Ok(bytes) = module.write(WriteOptions::default())
            && let Ok(mut guard) = stdlib_bytecode_cache().write()
        {
            guard
                .entry(abs_path.to_string())
                .or_insert_with(|| Box::leak(bytes.into_boxed_slice()));
        }
        return Ok(module);
    }

    Module::declare(ctx.clone(), abs_path, js)
}

struct VfsModuleLoader {
    vfs: Arc<dyn L1VfsOps>,
    ptc_export_names: Arc<Vec<String>>,
}

impl Loader for VfsModuleLoader {
    fn load<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<Module<'js, Declared>> {
        if name == VIRTUAL_PTC_MODULE {
            let mut src = String::from(
                "const _p = globalThis.ptc;\nexport default _p;\nexport const all = _p.all;\nexport const list = _p.list;\nexport const call = _p.call;\n",
            );
            for ident in self.ptc_export_names.iter() {
                if !matches!(ident.as_str(), "default" | "all" | "list" | "call")
                    && is_valid_js_property_name(ident)
                {
                    src.push_str(&format!("export const {ident} = _p.{ident};\n"));
                }
            }
            return Module::declare(ctx.clone(), name, src);
        }

        let source = match read_resolved_module_source(self.vfs.as_ref(), name) {
            Ok(s) => s,
            Err(ModuleResolveError::PermissionDenied(err)) => return Err(throw_vfs_error(ctx, err)),
            Err(ModuleResolveError::NotFound(spec)) => {
                return Err(QjsError::new_loading_message(
                    name,
                    format!("Cannot find module '{spec}'"),
                ));
            }
        };

        // JSON module (`import data from './config.json'`)
        if name.to_ascii_lowercase().ends_with(".json") {
            let wrapped = format!("export default ({source});\n");
            return Module::declare(ctx.clone(), name, wrapped);
        }

        let lower = name.to_ascii_lowercase();
        let is_builtin_stdlib = is_immutable_builtin_js_stdlib(name, &source);
        let is_esm_file = is_builtin_stdlib
            || lower.ends_with(".mjs")
            || lower.ends_with(".mts")
            || source_uses_esm_syntax(&source, name);

        if is_esm_file {
            let js = if is_typescript_path(name) {
                strip_typescript_oxc(&source, name, true)
                    .map_err(|e| QjsError::new_loading_message(name, e))?
            } else {
                source
            };
            let module = declare_esm_module_cached(ctx, name, js, is_builtin_stdlib)?;
            if let Ok(meta) = module.meta() {
                let _ = meta.set("url", format!("file://{name}"));
                let _ = meta.set("filename", name);
                if let Ok(dir) = dirname(name) {
                    let _ = meta.set("dirname", dir);
                }
            }
            Ok(module)
        } else {
            // CommonJS file imported from ESM (`import lib from './helper.cjs'` or named imports)
            let js_for_scan = if is_typescript_path(name) {
                strip_typescript_oxc(&source, name, false)
                    .map_err(|e| QjsError::new_loading_message(name, e))?
            } else {
                source
            };
            let named = extract_cjs_named_exports(&js_for_scan, name);
            let path_json = serde_json::to_string(name).unwrap_or_else(|_| "\"\"".to_string());
            let mut bridge = format!(
                "const __cjs = globalThis.__nanocell_load_cjs_abs({path_json});\nexport default __cjs;\n"
            );
            for ident in named {
                bridge.push_str(&format!("export const {ident} = __cjs.{ident};\n"));
            }
            Module::declare(ctx.clone(), name, bridge)
        }
    }
}

// ==================== CommonJS `require()` Engine ====================

#[derive(Clone)]
struct CjsRequireState {
    vfs: Arc<dyn L1VfsOps>,
    cwd: Arc<Mutex<String>>,
    env: Arc<BTreeMap<String, String>>,
}

fn get_require_cache<'js>(ctx: &Ctx<'js>) -> rquickjs::Result<Object<'js>> {
    ctx.globals().get::<_, Object<'js>>("__nanocell_require_cache")
}

fn esm_namespace_to_cjs_exports<'js>(ctx: &Ctx<'js>, ns: &Object<'js>) -> rquickjs::Result<Value<'js>> {
    let mut named_keys: Vec<String> = Vec::new();
    for key in ns.keys::<String>().flatten() {
        if key != "default" {
            named_keys.push(key);
        }
    }
    let default_val: Option<Value<'js>> = if ns.contains_key("default").unwrap_or(false) {
        ns.get("default").ok()
    } else {
        None
    };

    if let Some(def) = default_val {
        if named_keys.is_empty() || def.is_function() {
            return Ok(def);
        }
        if let Some(def_obj) = def.as_object() {
            // If the default export object already carries all named exports (like stdlib `path`, `fs`, `buffer`, `process`, etc.), return it directly.
            let all_present = named_keys
                .iter()
                .all(|k| def_obj.contains_key(k.as_str()).unwrap_or(false));
            if all_present {
                return Ok(def);
            }
        }
        let out = Object::new(ctx.clone())?;
        let _ = out.set("default", def);
        for k in named_keys {
            if let Ok(v) = ns.get::<_, Value<'js>>(k.as_str()) {
                let _ = out.set(k.as_str(), v);
            }
        }
        return Ok(out.into_value());
    }

    let out = Object::new(ctx.clone())?;
    for k in named_keys {
        if let Ok(v) = ns.get::<_, Value<'js>>(k.as_str()) {
            let _ = out.set(k.as_str(), v);
        }
    }
    Ok(out.into_value())
}

fn load_abs_module_for_require<'js>(
    ctx: &Ctx<'js>,
    abs_path: &str,
    source_override: Option<String>,
    state: &CjsRequireState,
) -> rquickjs::Result<Value<'js>> {
    let cache = get_require_cache(ctx)?;
    // 1. Check `require.cache`
    if let Ok(cached) = cache.get::<_, Object<'js>>(abs_path) {
        return cached.get::<_, Value<'js>>("exports");
    }

    let source = match source_override {
        Some(s) => s,
        None => match read_resolved_module_source(state.vfs.as_ref(), abs_path) {
            Ok(s) => s,
            Err(ModuleResolveError::PermissionDenied(err)) => return Err(throw_vfs_error(ctx, err)),
            Err(ModuleResolveError::NotFound(spec)) => {
                return Err(throw_module_not_found(ctx, &spec));
            }
        },
    };

    let mod_obj = Object::new(ctx.clone())?;
    let _ = mod_obj.set("id", abs_path);
    let _ = mod_obj.set("filename", abs_path);
    let _ = mod_obj.set("loaded", false);

    // 2. JSON module
    if abs_path.to_ascii_lowercase().ends_with(".json") {
        let parsed = ctx.json_parse(source)?;
        let _ = mod_obj.set("exports", parsed.clone());
        let _ = mod_obj.set("loaded", true);
        let _ = cache.set(abs_path, mod_obj);
        return Ok(parsed);
    }

    let lower = abs_path.to_ascii_lowercase();
    let is_builtin_stdlib = is_immutable_builtin_js_stdlib(abs_path, &source);
    let is_esm = is_builtin_stdlib
        || lower.ends_with(".mjs")
        || lower.ends_with(".mts")
        || source_uses_esm_syntax(&source, abs_path);

    // 3. Synchronous `require(esm)` (supports all `/usr/lib/nanocell/js/*.js` stdlib modules & user ESM files!)
    if is_esm {
        let js = if is_typescript_path(abs_path) {
            strip_typescript_oxc(&source, abs_path, true)
                .map_err(|e| throw_type_error(ctx, &format!("SyntaxError in {abs_path}: {e}")))?
        } else {
            source
        };
        let declared = declare_esm_module_cached(ctx, abs_path, js, is_builtin_stdlib)?;
        if let Ok(meta) = declared.meta() {
            let _ = meta.set("url", format!("file://{abs_path}"));
            let _ = meta.set("filename", abs_path);
            if let Ok(dir) = dirname(abs_path) {
                let _ = meta.set("dirname", dir);
            }
        }
        let (evaluated, promise) = declared.eval()?;
        if let Err(job_err) = ctx.drain_jobs() {
            let _ = job_err.into_value(ctx);
        }
        match promise.result::<Value<'js>>() {
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(e),
            None => {
                return Err(throw_type_error(
                    ctx,
                    &format!(
                        "Cannot require() ES module '{abs_path}' that uses top-level await; use dynamic import() instead"
                    ),
                ));
            }
        }
        let ns = evaluated.namespace()?;
        let exports_val = esm_namespace_to_cjs_exports(ctx, &ns)?;
        let _ = mod_obj.set("exports", exports_val.clone());
        let _ = mod_obj.set("loaded", true);
        let _ = cache.set(abs_path, mod_obj);
        return Ok(exports_val);
    }

    // 4. CommonJS execution with circular dependency support
    let js = if is_typescript_path(abs_path) {
        strip_typescript_oxc(&source, abs_path, false)
            .map_err(|e| throw_type_error(ctx, &format!("SyntaxError in {abs_path}: {e}")))?
    } else {
        source
    };

    let initial_exports = Object::new(ctx.clone())?;
    let _ = mod_obj.set("exports", initial_exports.clone());
    // Insert into cache BEFORE execution so circular CJS `require()` sees partial `module.exports`
    let _ = cache.set(abs_path, mod_obj.clone());

    let child_require = make_require_function(ctx, abs_path.to_string(), state.clone())?;
    let dir = dirname(abs_path).unwrap_or_else(|_| "/".to_string());

    let wrapper_src = format!(
        "(function(exports, require, module, __filename, __dirname) {{\n{js}\n}})"
    );
    let mut eval_opts = EvalOptions::default();
    eval_opts.global = true;
    eval_opts.promise = false;
    eval_opts.filename = Some(abs_path.to_string());

    let res: rquickjs::Result<()> = (|| {
        let wrapper: Function<'js> =
            ctx.eval_with_options(wrapper_src.into_bytes(), eval_opts)?;
        wrapper.call::<_, ()>((
            initial_exports,
            child_require,
            mod_obj.clone(),
            abs_path.to_string(),
            dir,
        ))?;
        Ok(())
    })();

    if let Err(err) = res {
        let _ = cache.remove(abs_path);
        return Err(err);
    }

    let _ = mod_obj.set("loaded", true);
    mod_obj.get::<_, Value<'js>>("exports")
}

fn make_require_function<'js>(
    ctx: &Ctx<'js>,
    parent_path: String,
    state: CjsRequireState,
) -> rquickjs::Result<Function<'js>> {
    let req_state = state.clone();
    let req_parent = parent_path.clone();
    let req_fn = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, spec: String| -> rquickjs::Result<Value<'js>> {
            let cur_cwd = req_state
                .cwd
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "/".to_string());
            match resolve_js_module(
                req_state.vfs.as_ref(),
                &cur_cwd,
                &req_parent,
                &spec,
                &req_state.env,
                false,
            ) {
                Ok(ResolvedJsModule::VirtualPtc) => ctx.globals().get::<_, Value<'js>>("ptc"),
                Ok(ResolvedJsModule::File { path, source }) => {
                    load_abs_module_for_require(&ctx, &path, Some(source), &req_state)
                }
                Err(ModuleResolveError::PermissionDenied(err)) => Err(throw_vfs_error(&ctx, err)),
                Err(ModuleResolveError::NotFound(s)) => Err(throw_module_not_found(&ctx, &s)),
            }
        },
    )?;

    let res_state = state;
    let res_parent = parent_path;
    let resolve_fn = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, spec: String| -> rquickjs::Result<String> {
            let cur_cwd = res_state
                .cwd
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "/".to_string());
            match resolve_js_module(
                res_state.vfs.as_ref(),
                &cur_cwd,
                &res_parent,
                &spec,
                &res_state.env,
                false,
            ) {
                Ok(ResolvedJsModule::VirtualPtc) => Ok(VIRTUAL_PTC_MODULE.to_string()),
                Ok(ResolvedJsModule::File { path, .. }) => Ok(path),
                Err(ModuleResolveError::PermissionDenied(err)) => Err(throw_vfs_error(&ctx, err)),
                Err(ModuleResolveError::NotFound(s)) => Err(throw_module_not_found(&ctx, &s)),
            }
        },
    )?;

    let _ = req_fn.set("resolve", resolve_fn);
    if let Ok(cache) = get_require_cache(ctx) {
        let _ = req_fn.set("cache", cache);
    }
    Ok(req_fn)
}

// ==================== Async Host Replies & Timers ====================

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

struct ActiveTimer<'js> {
    fire_at: Instant,
    interval: Option<Duration>,
    callback: Function<'js>,
    args: Vec<Value<'js>>,
    refed: bool,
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

struct QuickJsRunParams {
    entry: PreparedEntry,
    cwd: Arc<Mutex<String>>,
    entry_path: String,
    env_map: Arc<BTreeMap<String, String>>,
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
    start_instant: Instant,
}

struct QuickJsRunCleanupGuard<'js> {
    handles: Rc<RefCell<Vec<tokio::task::JoinHandle<()>>>>,
    pending: Rc<RefCell<HashMap<u32, (Function<'js>, Function<'js>)>>>,
    timers: Rc<RefCell<BTreeMap<u32, ActiveTimer<'js>>>>,
}

impl Drop for QuickJsRunCleanupGuard<'_> {
    fn drop(&mut self) {
        for h in self.handles.borrow_mut().drain(..) {
            h.abort();
        }
        // Release pending JS handles before Context/Runtime drop so closures bound on
        // `globals` do not form a GC cycle across Rust's Rc.
        self.pending.borrow_mut().clear();
        self.timers.borrow_mut().clear();
    }
}

fn push_capture(cap: &Arc<Mutex<L1OutputCapture>>, bytes: &[u8]) {
    if let Ok(mut guard) = cap.lock() {
        guard.push(bytes);
    }
}

fn extract_timer_id<'js>(val: &Value<'js>) -> Option<u32> {
    if let Some(i) = val.as_int() {
        return u32::try_from(i).ok();
    }
    if let Some(f) = val.as_float()
        && f.is_finite()
        && f >= 0.0
    {
        return Some(f as u32);
    }
    if let Some(obj) = val.as_object()
        && let Ok(id) = obj.get::<_, u32>("_id")
    {
        return Some(id);
    }
    None
}

fn make_timer_handle<'js>(
    ctx: &Ctx<'js>,
    id: u32,
    timers: &Rc<RefCell<BTreeMap<u32, ActiveTimer<'js>>>>,
) -> rquickjs::Result<Object<'js>> {
    let handle = Object::new(ctx.clone())?;
    let _ = handle.set("_id", id);

    {
        let timers_c = Rc::clone(timers);
        if let Ok(f) = Function::new(ctx.clone(), move |this: This<Object<'js>>| -> Object<'js> {
            if let Some(t) = timers_c.borrow_mut().get_mut(&id) {
                t.refed = true;
            }
            this.0
        }) {
            let _ = handle.set("ref", f);
        }
    }
    {
        let timers_c = Rc::clone(timers);
        if let Ok(f) = Function::new(ctx.clone(), move |this: This<Object<'js>>| -> Object<'js> {
            if let Some(t) = timers_c.borrow_mut().get_mut(&id) {
                t.refed = false;
            }
            this.0
        }) {
            let _ = handle.set("unref", f);
        }
    }
    {
        let timers_c = Rc::clone(timers);
        if let Ok(f) = Function::new(ctx.clone(), move || -> bool {
            timers_c
                .borrow()
                .get(&id)
                .map(|t| t.refed)
                .unwrap_or(false)
        }) {
            let _ = handle.set("hasRef", f);
        }
    }
    if let Ok(f) = Function::new(ctx.clone(), move || -> u32 { id }) {
        let _ = handle.set("valueOf", f.clone());
        if let Ok(sym) = ctx
            .globals()
            .get::<_, Object<'js>>("Symbol")
            .and_then(|s| s.get::<_, Value<'js>>("toPrimitive"))
        {
            let _ = handle.set(sym, f);
        }
    }
    Ok(handle)
}

fn bind_timers<'js>(
    ctx: &Ctx<'js>,
    globals: &Object<'js>,
    timers: &Rc<RefCell<BTreeMap<u32, ActiveTimer<'js>>>>,
    next_timer_id: &Rc<RefCell<u32>>,
) {
    // `setTimeout(cb, delay?, ...args)`
    {
        let timers_c = Rc::clone(timers);
        let id_gen = Rc::clone(next_timer_id);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>,
                  cb: Value<'js>,
                  delay_opt: Opt<Value<'js>>,
                  rest: Rest<Value<'js>>|
                  -> rquickjs::Result<Object<'js>> {
                let func = cb
                    .into_function()
                    .ok_or_else(|| throw_type_error(&ctx, "setTimeout callback must be a function"))?;
                if timers_c.borrow().len() >= MAX_ACTIVE_TIMERS {
                    return Err(throw_type_error(&ctx, "Too many active timers"));
                }
                let delay_ms = delay_opt
                    .0
                    .and_then(|v| v.as_number())
                    .filter(|n| n.is_finite() && *n > 0.0)
                    .map(|n| n.min(2_147_483_647.0) as u64)
                    .unwrap_or(0);
                let id = {
                    let mut g = id_gen.borrow_mut();
                    let cur = *g;
                    *g = g.wrapping_add(1).max(1);
                    cur
                };
                timers_c.borrow_mut().insert(
                    id,
                    ActiveTimer {
                        fire_at: Instant::now() + Duration::from_millis(delay_ms),
                        interval: None,
                        callback: func,
                        args: rest.0,
                        refed: true,
                    },
                );
                make_timer_handle(&ctx, id, &timers_c)
            },
        ) {
            let _ = globals.set("setTimeout", f);
        }
    }

    // `setInterval(cb, delay?, ...args)`
    {
        let timers_c = Rc::clone(timers);
        let id_gen = Rc::clone(next_timer_id);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>,
                  cb: Value<'js>,
                  delay_opt: Opt<Value<'js>>,
                  rest: Rest<Value<'js>>|
                  -> rquickjs::Result<Object<'js>> {
                let func = cb
                    .into_function()
                    .ok_or_else(|| throw_type_error(&ctx, "setInterval callback must be a function"))?;
                if timers_c.borrow().len() >= MAX_ACTIVE_TIMERS {
                    return Err(throw_type_error(&ctx, "Too many active timers"));
                }
                let delay_ms = delay_opt
                    .0
                    .and_then(|v| v.as_number())
                    .filter(|n| n.is_finite() && *n >= 1.0)
                    .map(|n| n.min(2_147_483_647.0) as u64)
                    .unwrap_or(1);
                let interval = Duration::from_millis(delay_ms);
                let id = {
                    let mut g = id_gen.borrow_mut();
                    let cur = *g;
                    *g = g.wrapping_add(1).max(1);
                    cur
                };
                timers_c.borrow_mut().insert(
                    id,
                    ActiveTimer {
                        fire_at: Instant::now() + interval,
                        interval: Some(interval),
                        callback: func,
                        args: rest.0,
                        refed: true,
                    },
                );
                make_timer_handle(&ctx, id, &timers_c)
            },
        ) {
            let _ = globals.set("setInterval", f);
        }
    }

    // `setImmediate(cb, ...args)`
    {
        let timers_c = Rc::clone(timers);
        let id_gen = Rc::clone(next_timer_id);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>,
                  cb: Value<'js>,
                  rest: Rest<Value<'js>>|
                  -> rquickjs::Result<Object<'js>> {
                let func = cb
                    .into_function()
                    .ok_or_else(|| throw_type_error(&ctx, "setImmediate callback must be a function"))?;
                if timers_c.borrow().len() >= MAX_ACTIVE_TIMERS {
                    return Err(throw_type_error(&ctx, "Too many active timers"));
                }
                let id = {
                    let mut g = id_gen.borrow_mut();
                    let cur = *g;
                    *g = g.wrapping_add(1).max(1);
                    cur
                };
                timers_c.borrow_mut().insert(
                    id,
                    ActiveTimer {
                        fire_at: Instant::now(),
                        interval: None,
                        callback: func,
                        args: rest.0,
                        refed: true,
                    },
                );
                make_timer_handle(&ctx, id, &timers_c)
            },
        ) {
            let _ = globals.set("setImmediate", f);
        }
    }

    // `clearTimeout` / `clearInterval` / `clearImmediate`
    for clear_name in ["clearTimeout", "clearInterval", "clearImmediate"] {
        let timers_c = Rc::clone(timers);
        if let Ok(f) = Function::new(ctx.clone(), move |id_val: Opt<Value<'js>>| {
            if let Some(v) = id_val.0
                && let Some(id) = extract_timer_id(&v)
            {
                timers_c.borrow_mut().remove(&id);
            }
        }) {
            let _ = globals.set(clear_name, f);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn bind_process<'js>(
    ctx: &Ctx<'js>,
    globals: &Object<'js>,
    vfs: &Arc<dyn L1VfsOps>,
    cwd: &Arc<Mutex<String>>,
    env_val: Value<'js>,
    argv: &[String],
    stdin_text: &str,
    stdout_cap: &Arc<Mutex<L1OutputCapture>>,
    stderr_cap: &Arc<Mutex<L1OutputCapture>>,
    max_bytes_arg: usize,
    process_exit_code: &Rc<RefCell<Option<i32>>>,
    start_instant: Instant,
) -> rquickjs::Result<Object<'js>> {
    let proc_obj = Object::new(ctx.clone())?;
    let _ = proc_obj.set("env", env_val);

    let mut node_argv = Vec::with_capacity(argv.len() + 1);
    node_argv.push("/usr/bin/node".to_string());
    node_argv.extend(argv.iter().cloned());
    if let Ok(argv_val) =
        ctx.json_parse(serde_json::to_string(&node_argv).unwrap_or_else(|_| "[]".into()))
    {
        let _ = proc_obj.set("argv", argv_val);
    }
    let _ = proc_obj.set("argv0", "node");
    if let Ok(empty_arr) = ctx.json_parse("[]") {
        let _ = proc_obj.set("execArgv", empty_arr);
    }
    let _ = proc_obj.set("execPath", "/usr/bin/node");
    let _ = proc_obj.set("platform", "linux");
    let _ = proc_obj.set("arch", "x64");
    let _ = proc_obj.set("version", "v22.0.0");
    if let Ok(versions) =
        ctx.json_parse(r#"{"node":"22.0.0","quickjs":"ng","nanocell":"1.0.0"}"#)
    {
        let _ = proc_obj.set("versions", versions);
    }
    let _ = proc_obj.set("pid", 1);
    let _ = proc_obj.set("ppid", 0);
    let _ = proc_obj.set("exitCode", 0);

    // `process.cwd()`
    {
        let cwd_c = Arc::clone(cwd);
        if let Ok(f) = Function::new(ctx.clone(), move || -> String {
            cwd_c
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "/".to_string())
        }) {
            let _ = proc_obj.set("cwd", f);
        }
    }

    // `process.chdir(dir)`
    {
        let vfs_c = Arc::clone(vfs);
        let cwd_c = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, target: String| -> rquickjs::Result<()> {
                let cur = cwd_c
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| "/".to_string());
                let full = resolve_vfs_path(&cur, &target).map_err(|e| throw_vfs_error(&ctx, e))?;
                let st = vfs_c.stat(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                if st.file_type != FileType::Dir {
                    return Err(throw_vfs_error(
                        &ctx,
                        VfsError::new(nanocell_vfs::VfsErrorCode::Enotdir, "not a directory")
                            .with_path(&full),
                    ));
                }
                if let Ok(mut g) = cwd_c.lock() {
                    *g = full.clone();
                }
                let _ = ctx.globals().set("cwd", full.as_str());
                Ok(())
            },
        ) {
            let _ = proc_obj.set("chdir", f);
        }
    }

    // `process.exit(code?)`
    {
        let exit_ref = Rc::clone(process_exit_code);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, code_opt: Opt<i32>| -> rquickjs::Result<()> {
                let code = code_opt.0.unwrap_or(0);
                *exit_ref.borrow_mut() = Some(code);
                if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("Error")
                    && let Ok(err_obj) = ctor.call::<_, Value<'js>>((PROCESS_EXIT_SENTINEL,))
                {
                    return Err(ctx.throw(err_obj));
                }
                Err(QjsError::Unknown)
            },
        ) {
            let _ = proc_obj.set("exit", f);
        }
    }

    // `process.stdout` / `process.stderr`
    for (stream_name, cap_arc) in [
        ("stdout", Arc::clone(stdout_cap)),
        ("stderr", Arc::clone(stderr_cap)),
    ] {
        let stream_obj = Object::new(ctx.clone())?;
        let _ = stream_obj.set("isTTY", false);
        if let Ok(w) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, chunk: Value<'js>| -> rquickjs::Result<bool> {
                let bytes = extract_bytes_arg(&chunk, max_bytes_arg)
                    .map_err(|m| throw_type_error(&ctx, &m))?;
                push_capture(&cap_arc, &bytes);
                Ok(true)
            },
        ) {
            let _ = stream_obj.set("write", w);
        }
        let _ = proc_obj.set(stream_name, stream_obj);
    }

    // `process.stdin`
    {
        let stdin_obj = Object::new(ctx.clone())?;
        let _ = stdin_obj.set("isTTY", false);
        let remaining = Rc::new(RefCell::new(Some(stdin_text.to_string())));
        if let Ok(read_fn) = Function::new(ctx.clone(), move || -> Option<String> {
            remaining.borrow_mut().take()
        }) {
            let _ = stdin_obj.set("read", read_fn);
        }
        let _ = proc_obj.set("stdin", stdin_obj);
    }

    // `process.uptime()`
    {
        if let Ok(f) = Function::new(ctx.clone(), move || -> f64 {
            start_instant.elapsed().as_secs_f64()
        }) {
            let _ = proc_obj.set("uptime", f);
        }
    }

    // `process.hrtime` + `process.hrtime.bigint`
    {
        if let Ok(hr) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, prev: Opt<Value<'js>>| -> rquickjs::Result<Value<'js>> {
                let elapsed = start_instant.elapsed();
                let mut secs = elapsed.as_secs() as i64;
                let mut nanos = elapsed.subsec_nanos() as i64;
                if let Some(p) = prev.0
                    && let Some(arr) = p.as_array()
                    && arr.len() >= 2
                {
                    let ps: i64 = arr.get(0).unwrap_or(0);
                    let pn: i64 = arr.get(1).unwrap_or(0);
                    secs -= ps;
                    nanos -= pn;
                    if nanos < 0 {
                        secs -= 1;
                        nanos += 1_000_000_000;
                    }
                }
                ctx.json_parse(format!("[{secs},{nanos}]"))
            },
        ) {
            if let Ok(bi) = Function::new(ctx.clone(), move |ctx: Ctx<'js>| -> rquickjs::Result<Value<'js>> {
                let ns = start_instant.elapsed().as_nanos();
                ctx.eval::<Value<'js>, _>(format!("{ns}n"))
            }) {
                let _ = hr.set("bigint", bi);
            }
            let _ = proc_obj.set("hrtime", hr);
        }
    }

    // `process.nextTick(fn, ...args)`
    if let Ok(next_tick) = ctx.eval::<Value<'js>, _>(
        "(function nextTick(fn, ...args) { if (typeof fn !== 'function') throw new TypeError('Callback must be a function'); Promise.resolve().then(() => fn(...args)); })",
    ) {
        let _ = proc_obj.set("nextTick", next_tick);
    }

    let _ = globals.set("process", proc_obj.clone());
    Ok(proc_obj)
}

fn run_quickjs_in_ctx<'js>(
    ctx: Ctx<'js>,
    params: QuickJsRunParams,
) -> (i32, Option<String>, Option<String>) {
    let QuickJsRunParams {
        entry,
        cwd,
        entry_path,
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
        start_instant,
    } = params;

    let max_bytes_arg = memory_limit_bytes.min(MAX_JS_BYTES_ARRAY_LEN);
    let globals = ctx.globals();
    let process_exit_code: Rc<RefCell<Option<i32>>> = Rc::new(RefCell::new(None));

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

    // 3. Async host reply channel + active timers (all cleaned up on drop)
    let (reply_tx, reply_rx) = mpsc::channel::<AsyncHostReply>();
    let pending_promises: Rc<RefCell<HashMap<u32, (Function<'js>, Function<'js>)>>> =
        Rc::new(RefCell::new(HashMap::new()));
    let spawned_handles: Rc<RefCell<Vec<tokio::task::JoinHandle<()>>>> =
        Rc::new(RefCell::new(Vec::new()));
    let timers: Rc<RefCell<BTreeMap<u32, ActiveTimer<'js>>>> =
        Rc::new(RefCell::new(BTreeMap::new()));
    let _cleanup_guard = QuickJsRunCleanupGuard {
        handles: Rc::clone(&spawned_handles),
        pending: Rc::clone(&pending_promises),
        timers: Rc::clone(&timers),
    };
    let next_call_id = Rc::new(RefCell::new(1u32));
    let next_timer_id = Rc::new(RefCell::new(1u32));

    // Bind timers (`setTimeout`, `clearTimeout`, `setInterval`, `clearInterval`, `setImmediate`, `clearImmediate`)
    bind_timers(&ctx, &globals, &timers, &next_timer_id);

    // 4. Bind native binary-safe 2-tier PTC module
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
                           cwd_arc: &Arc<Mutex<String>>,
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
                    Ok(Some(s)) => {
                        s.to_string().map_err(|e| throw_type_error(ctx, &e.to_string()))?
                    }
                    Ok(None) => "{}".to_string(),
                    Err(_) => {
                        let msg = format_caught_error(ctx);
                        return Err(throw_type_error(
                            ctx,
                            &format!("PTC args must be JSON-serializable: {msg}"),
                        ));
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

        let cur_cwd = cwd_arc
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "/".to_string());
        let mut req = PtcToolRequest::new(requested_tool.clone(), args_json, binary_input, &cur_cwd);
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
        let cwd_c = Arc::clone(&cwd);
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
        let cwd_c = Arc::clone(&cwd);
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

    // 5. Bind native async HTTP primitive (`__nanocell_http_request`)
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
            move |ctx: Ctx<'js>,
                  meta_json: String,
                  body_val: Opt<Value<'js>>|
                  -> rquickjs::Result<Promise<'js>> {
                if pending_map.borrow().len() >= MAX_INFLIGHT_TOOL_CALLS {
                    return Err(throw_type_error(
                        &ctx,
                        "Too many concurrent in-flight host calls",
                    ));
                }
                let meta: JsHttpRequestMeta = serde_json::from_str(&meta_json).map_err(|e| {
                    throw_type_error(&ctx, &format!("Invalid HTTP request metadata: {e}"))
                })?;
                let body = match body_val.0 {
                    Some(v) if !v.is_undefined() && !v.is_null() => {
                        extract_bytes_arg(&v, max_bytes_arg)
                            .map_err(|m| throw_type_error(&ctx, &m))?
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

    // 5b. Bind native CSPRNG primitive (`__nanocell_random_bytes`) for Web Crypto / uuid / nanoid
    {
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, len: usize| -> rquickjs::Result<Value<'js>> {
                if len > 65536 {
                    return Err(throw_type_error(
                        &ctx,
                        "QuotaExceededError: random byte length exceeds 65536 bytes",
                    ));
                }
                let mut buf = vec![0u8; len];
                getrandom::fill(&mut buf)
                    .map_err(|e| throw_type_error(&ctx, &format!("CSPRNG failed: {e}")))?;
                make_uint8_array(&ctx, buf)
            },
        ) {
            let _ = globals.set("__nanocell_random_bytes", f);
        }
    }

    // 6. Bind `env`, `cwd`, `argv`, `stdin`, `__filename`, `__dirname`, and sandbox `process`
    let cur_cwd_str = cwd
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "/".to_string());
    let env_val = ctx
        .json_parse(serde_json::to_string(env_map.as_ref()).unwrap_or_else(|_| "{}".into()))
        .unwrap_or_else(|_| Value::new_undefined(ctx.clone()));
    let _ = globals.set("env", env_val.clone());
    let _ = globals.set("cwd", cur_cwd_str.as_str());
    if let Ok(argv_val) =
        ctx.json_parse(serde_json::to_string(&argv).unwrap_or_else(|_| "[]".into()))
    {
        let _ = globals.set("argv", argv_val);
    }
    let _ = globals.set("stdin", stdin_text.as_str());
    let _ = globals.set("__filename", entry_path.as_str());
    let entry_dir = dirname(&entry_path).unwrap_or_else(|_| cur_cwd_str.clone());
    let _ = globals.set("__dirname", entry_dir.as_str());

    let proc_obj = match bind_process(
        &ctx,
        &globals,
        &vfs,
        &cwd,
        env_val,
        &argv,
        &stdin_text,
        &stdout_cap,
        &stderr_cap,
        max_bytes_arg,
        &process_exit_code,
        start_instant,
    ) {
        Ok(o) => o,
        Err(_) => return (1, None, Some("Failed to initialize process".into())),
    };

    // 7. Bind CommonJS `require()` + internal `__nanocell_load_cjs_abs` bridge for ESM -> CJS interop
    let require_cache = match Object::new(ctx.clone()) {
        Ok(o) => o,
        Err(_) => return (1, None, Some("Failed to initialize require.cache".into())),
    };
    let _ = globals.set("__nanocell_require_cache", require_cache);
    let cjs_state = CjsRequireState {
        vfs: Arc::clone(&vfs),
        cwd: Arc::clone(&cwd),
        env: Arc::clone(&env_map),
    };
    {
        let cjs_bridge_state = cjs_state.clone();
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, abs_path: String| -> rquickjs::Result<Value<'js>> {
                load_abs_module_for_require(&ctx, &abs_path, None, &cjs_bridge_state)
            },
        ) {
            let _ = globals.set("__nanocell_load_cjs_abs", f);
        }
    }
    match make_require_function(&ctx, entry_path.clone(), cjs_state) {
        Ok(req_fn) => {
            let _ = globals.set("require", req_fn);
        }
        Err(_) => return (1, None, Some("Failed to initialize require".into())),
    }

    // 8. Bootstrap Web/Node globals (`TextEncoder`, `TextDecoder`, `URL`, `Headers`, `Request`,
    //    `Response`, `fetch`, `Buffer`, `queueMicrotask`, lazy `axios`) directly from VFS stdlib
    let bootstrap_path = format!("{JS_STDLIB_DIR}/bootstrap.js");
    let bootstrap_src = match read_resolved_module_source(vfs.as_ref(), &bootstrap_path) {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("JS stdlib bootstrap missing ({bootstrap_path}): {}", e.message());
            push_capture(&stderr_cap, format!("{msg}\n").as_bytes());
            return (1, None, Some(msg));
        }
    };
    let boot_res: rquickjs::Result<()> = (|| {
        let is_builtin_boot = is_immutable_builtin_js_stdlib(&bootstrap_path, &bootstrap_src);
        let (_, boot_prom) = declare_esm_module_cached(
            &ctx,
            bootstrap_path.as_str(),
            bootstrap_src,
            is_builtin_boot,
        )?
        .eval()?;
        if let Err(job_err) = ctx.drain_jobs() {
            let _ = job_err.into_value(&ctx);
        }
        if let Some(Err(e)) = boot_prom.result::<Value<'js>>() {
            return Err(e);
        }
        Ok(())
    })();
    if boot_res.is_err() {
        let msg = format_caught_error(&ctx);
        push_capture(&stderr_cap, format!("JS stdlib init failed: {msg}\n").as_bytes());
        return (1, None, Some(format!("JS stdlib init failed: {msg}")));
    }
    // Hide internal bridges as non-enumerable & non-writable
    let _ = ctx.eval::<Value<'js>, _>(
        "for (const k of ['__nanocell_http_request', '__nanocell_load_cjs_abs', '__nanocell_require_cache', '__nanocell_random_bytes']) { if (k in globalThis) { try { Object.defineProperty(globalThis, k, { value: globalThis[k], writable: false, enumerable: false, configurable: false }); } catch (_) {} } }",
    );

    // 9. Evaluate user entry (either Script mode or ESM Module mode)
    let mut evaluated_entry_mod: Option<(Module<'js, rquickjs::module::Evaluated>, bool)> = None;
    let top_val: Value<'js> = match entry {
        PreparedEntry::Script(code) => {
            let mut eval_opts = EvalOptions::default();
            eval_opts.global = true;
            eval_opts.filename = Some(entry_path.clone());
            match ctx.eval_with_options(code.into_bytes(), eval_opts) {
                Ok(v) => v,
                Err(_) => {
                    if let Some(code) = *process_exit_code.borrow() {
                        return (code, None, None);
                    }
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
            }
        }
        PreparedEntry::Module {
            source,
            has_return_export,
        } => {
            let declared = match Module::declare(ctx.clone(), entry_path.as_str(), source) {
                Ok(m) => m,
                Err(_) => {
                    if let Some(code) = *process_exit_code.borrow() {
                        return (code, None, None);
                    }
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
            if let Ok(meta) = declared.meta() {
                let _ = meta.set("url", format!("file://{entry_path}"));
                let _ = meta.set("filename", entry_path.as_str());
                let _ = meta.set("dirname", entry_dir.as_str());
            }
            match declared.eval() {
                Ok((eval_mod, prom)) => {
                    evaluated_entry_mod = Some((eval_mod, has_return_export));
                    prom.into_value()
                }
                Err(_) => {
                    if let Some(code) = *process_exit_code.borrow() {
                        return (code, None, None);
                    }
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
            }
        }
    };

    let read_process_exit_code = || -> i32 {
        proc_obj
            .get::<_, Option<i32>>("exitCode")
            .ok()
            .flatten()
            .unwrap_or(0)
    };

    let serialize_result =
        |ctx: &Ctx<'js>, val: Value<'js>| -> (i32, Option<String>, Option<String>) {
            match value_to_json_opt(ctx, val) {
                Ok(json) => (read_process_exit_code(), json, None),
                Err(msg) => {
                    if let Some(code) = *process_exit_code.borrow() {
                        return (code, None, None);
                    }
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

    // 10. Drive QuickJS microtasks interleaved with timers & async host replies (PTC / HTTP)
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

    let top_promise = top_val.clone().into_promise();
    let mut uncaught_timer_error: Option<String> = None;

    loop {
        if let Err(job_err) = ctx.drain_jobs() {
            let _ = job_err.into_value(&ctx);
        }

        if let Some(code) = *process_exit_code.borrow() {
            return (code, None, None);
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

        // Fire all ready timers
        let now = Instant::now();
        let due_ids: Vec<u32> = timers
            .borrow()
            .iter()
            .filter(|(_, t)| t.fire_at <= now)
            .map(|(id, _)| *id)
            .collect();
        let mut fired_any = false;
        for id in due_ids {
            let maybe_cb = {
                let mut map = timers.borrow_mut();
                if let Some(entry) = map.get_mut(&id) {
                    if let Some(interval) = entry.interval {
                        entry.fire_at = Instant::now() + interval;
                        Some((entry.callback.clone(), entry.args.clone()))
                    } else {
                        map.remove(&id).map(|e| (e.callback, e.args))
                    }
                } else {
                    None
                }
            };
            if let Some((cb, args)) = maybe_cb {
                fired_any = true;
                let mut call_args = rquickjs::function::Args::new(ctx.clone(), args.len());
                let _ = call_args.push_args(args);
                if cb.call_arg::<()>(call_args).is_err() {
                    if let Some(code) = *process_exit_code.borrow() {
                        return (code, None, None);
                    }
                    if abort_flag.load(Ordering::Relaxed) {
                        aborted_flag_hit.store(true, Ordering::Relaxed);
                        return (1, None, None);
                    }
                    if timed_out_flag.load(Ordering::Relaxed) {
                        return (1, None, None);
                    }
                    let msg = format_caught_error(&ctx);
                    push_capture(&stderr_cap, format!("{msg}\n").as_bytes());
                    uncaught_timer_error = Some(msg);
                    break;
                }
                if let Err(job_err) = ctx.drain_jobs() {
                    let _ = job_err.into_value(&ctx);
                }
                if let Some(code) = *process_exit_code.borrow() {
                    return (code, None, None);
                }
            }
        }
        if uncaught_timer_error.is_some() {
            break;
        }

        // Drain any ready async host replies (PTC / HTTP)
        let mut got_any = false;
        while let Ok(reply) = reply_rx.try_recv() {
            settle_reply(&ctx, reply);
            got_any = true;
        }
        if fired_any || got_any {
            continue;
        }

        let top_pending = top_promise
            .as_ref()
            .is_some_and(|p| p.state() == PromiseState::Pending);
        let top_rejected = top_promise
            .as_ref()
            .is_some_and(|p| p.state() == PromiseState::Rejected);
        if top_rejected {
            break;
        }

        let has_pending_host = !pending_promises.borrow().is_empty();
        let has_any_timers = !timers.borrow().is_empty();
        let has_refed_timers = timers.borrow().values().any(|t| t.refed);

        if top_pending {
            if !has_pending_host && !has_any_timers {
                break;
            }
        } else if !has_pending_host && !has_refed_timers {
            break;
        }

        let next_timer_wait = timers
            .borrow()
            .values()
            .map(|t| t.fire_at.saturating_duration_since(Instant::now()))
            .min();

        let mut wait_dur = match deadline {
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
        if let Some(tw) = next_timer_wait {
            wait_dur = wait_dur.min(tw);
        }

        if wait_dur.is_zero() {
            continue;
        }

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

    if let Some(err_msg) = uncaught_timer_error {
        return (1, None, Some(err_msg));
    }

    if let Some(top_promise) = top_promise {
        match top_promise.result::<Value<'js>>() {
            Some(Ok(val)) => {
                if let Some((eval_mod, has_return_export)) = evaluated_entry_mod {
                    if has_return_export {
                        match eval_mod.get::<_, Value<'js>>("__nanocell_ret__") {
                            Ok(ret_val) => serialize_result(&ctx, ret_val),
                            Err(_) => (read_process_exit_code(), None, None),
                        }
                    } else {
                        (read_process_exit_code(), None, None)
                    }
                } else {
                    serialize_result(&ctx, val)
                }
            }
            Some(Err(_)) => {
                if let Some(code) = *process_exit_code.borrow() {
                    return (code, None, None);
                }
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
            None => (read_process_exit_code(), None, None),
        }
    } else {
        serialize_result(&ctx, top_val)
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
    cwd: &Arc<Mutex<String>>,
    max_bytes_arg: usize,
) {
    let cur_cwd = |cwd: &Arc<Mutex<String>>| -> String {
        cwd.lock().map(|g| g.clone()).unwrap_or_else(|_| "/".to_string())
    };
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<String> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.read_text_file(&full).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("readFile", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let bytes = vfs.read_file(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                make_uint8_array(&ctx, bytes)
            },
        ) {
            let _ = fs_obj.set("readBytes", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, data: Value<'js>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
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
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, data: Value<'js>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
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
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<bool> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.exists(&full).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("exists", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let st = vfs.stat(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                ctx.json_parse(vfs_stat_to_json(&st).to_string())
            },
        ) {
            let _ = fs_obj.set("stat", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let st = vfs.lstat(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                ctx.json_parse(vfs_stat_to_json(&st).to_string())
            },
        ) {
            let _ = fs_obj.set("lstat", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: Opt<String>| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), p.0.as_deref().unwrap_or("."))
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
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: Opt<String>| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), p.0.as_deref().unwrap_or("."))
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
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, opts: Opt<Object<'js>>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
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
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, opts: Opt<Object<'js>>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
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
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, from: String, to: String| -> rquickjs::Result<()> {
                let cur = cur_cwd(&cwd);
                let f1 = resolve_vfs_path(&cur, &from).map_err(|e| throw_vfs_error(&ctx, e))?;
                let f2 = resolve_vfs_path(&cur, &to).map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.rename(&f1, &f2).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("rename", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, target: String, link_path: String| -> rquickjs::Result<()> {
                let lp = resolve_vfs_path(&cur_cwd(&cwd), &link_path)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.symlink(&target, &lp)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("symlink", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<String> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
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
        let entry = match prepare_entry_source(&code, &opts.language, &opts.filename, opts.wrap_async_iife) {
            Ok(e) => e,
            Err(err_msg) => {
                let stderr_text = format!("{err_msg}\n");
                if let Some(cb) = &opts.on_stderr_chunk {
                    cb(stderr_text.as_bytes());
                }
                let escalation_hint = crate::escalation::detect_quickjs_escalation_hint(
                    &code,
                    1,
                    Some(&err_msg),
                    &stderr_text,
                );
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
                    escalation_hint,
                });
            }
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
        let mut ptc_export_names: Vec<String> = Vec::new();
        for ns in &ptc_catalog.namespaces {
            if is_valid_js_property_name(ns) {
                ptc_export_names.push(ns.clone());
            }
            let alias = sanitize_identifier_alias(ns);
            if alias != *ns && is_valid_js_property_name(&alias) {
                ptc_export_names.push(alias);
            }
        }
        for spec in &effective_specs {
            if spec.allow_flat_alias() && is_valid_js_property_name(&spec.name) {
                ptc_export_names.push(spec.name.clone());
            }
        }
        ptc_export_names.sort();
        ptc_export_names.dedup();

        let mut full_env = BTreeMap::new();
        full_env.insert("HOME".to_string(), "/root".to_string());
        full_env.insert("PWD".to_string(), opts.cwd.clone());
        for (k, v) in opts.env {
            full_env.insert(k, v);
        }
        let env_arc = Arc::new(full_env);
        let cwd_arc = Arc::new(Mutex::new(opts.cwd.clone()));
        let entry_path = resolve_vfs_path(&opts.cwd, &opts.filename)
            .unwrap_or_else(|_| format!("{}/main.ts", opts.cwd.trim_end_matches('/')));

        rt.set_loader(
            VfsModuleResolver {
                vfs: Arc::clone(&vfs),
                cwd: Arc::clone(&cwd_arc),
                env: Arc::clone(&env_arc),
            },
            VfsModuleLoader {
                vfs: Arc::clone(&vfs),
                ptc_export_names: Arc::new(ptc_export_names),
            },
        );

        let ctx = Context::full(&rt).map_err(|e| format!("QuickJS ctx failed: {e}"))?;
        let stdout_cap = Arc::new(Mutex::new(L1OutputCapture::new(
            opts.max_output_bytes,
            opts.on_stdout_chunk,
        )));
        let stderr_cap = Arc::new(Mutex::new(L1OutputCapture::new(
            opts.max_output_bytes,
            opts.on_stderr_chunk,
        )));

        let ptc_specs = Arc::new(effective_specs);
        let ptc_usage = opts
            .ptc_usage
            .unwrap_or_else(|| Arc::new(PtcUsageTracker::new()));
        let record_usage_on_dispatch = opts.record_usage_on_dispatch;

        let effective_net_policy = opts
            .network_policy
            .clone()
            .unwrap_or_else(|| Arc::new(NetworkPolicy::from_legacy_allow(opts.allow_network)));
        let network_blocks = opts
            .network_blocks
            .unwrap_or_else(|| Arc::new(NetworkBlockTracker::default()));

        let (exit_code, value_json, error_msg) = ctx.with(|ctx| {
            run_quickjs_in_ctx(
                ctx,
                QuickJsRunParams {
                    entry,
                    cwd: cwd_arc,
                    entry_path,
                    env_map: env_arc,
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
                    start_instant: start,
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
        let timed_out = timed_out_flag.load(Ordering::Relaxed);
        let aborted = aborted_flag_hit.load(Ordering::Relaxed) || abort_flag.load(Ordering::Relaxed);
        let escalation_hint = if exit_code != 0 && !timed_out && !aborted {
            crate::escalation::detect_quickjs_escalation_hint(
                &code,
                exit_code,
                error_msg.as_deref(),
                &stderr,
            )
        } else {
            None
        };
        Ok(QuickJsExecResult {
            exit_code,
            value_json,
            error: error_msg,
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
        })
    })
    .await
    .map_err(|e| format!("QuickJS worker panicked: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l1_common::SharedVfsL1Adapter;
    use nanocell_vfs::{MkdirOptions, MountVfs, SqliteVfs, Vfs, WriteFileOptions};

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
        let mut mount = MountVfs::new(Box::new(sqlite));
        crate::stdlib::mount_builtin_stdlib(&mut mount).unwrap();
        let shared: Arc<Mutex<Box<dyn Vfs>>> = Arc::new(Mutex::new(Box::new(mount)));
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

    #[tokio::test]
    async fn quickjs_supports_vfs_esm_cjs_node_globals_timers_and_stdlib() {
        let (shared, vfs) = make_l1_vfs();
        {
            let mut v = shared.lock().unwrap();
            v.write_file(
                "/work/math.ts",
                b"export function add(a: number, b: number): number { return a + b; }\nexport const PI = 3.14;\n",
                WriteFileOptions { recursive: true, mode: None },
            )
            .unwrap();
            v.write_file(
                "/work/legacy.cjs",
                b"exports.mul = (a, b) => a * b;\nexports.tag = 'cjs';\n",
                WriteFileOptions { recursive: true, mode: None },
            )
            .unwrap();
            v.write_file(
                "/work/data.json",
                br#"{"version": 2, "ok": true}"#,
                WriteFileOptions { recursive: true, mode: None },
            )
            .unwrap();
            v.write_file(
                "/work/node_modules/tiny-pkg/package.json",
                br#"{"name":"tiny-pkg","exports":{".":"./dist/entry.js","./sub":"./dist/sub.js"}}"#,
                WriteFileOptions { recursive: true, mode: None },
            )
            .unwrap();
            v.write_file(
                "/work/node_modules/tiny-pkg/dist/entry.js",
                b"export const pkgName = 'tiny-pkg';\n",
                WriteFileOptions { recursive: true, mode: None },
            )
            .unwrap();
            v.write_file(
                "/work/node_modules/tiny-pkg/dist/sub.js",
                b"export default function shout(s) { return s.toUpperCase(); }\n",
                WriteFileOptions { recursive: true, mode: None },
            )
            .unwrap();
        }

        let res = exec_quickjs(
            r#"
import { add, PI } from './math.ts';
import legacy, { mul } from './legacy.cjs';
import cfg from './data.json';
import { pkgName } from 'tiny-pkg';
import shout from 'tiny-pkg/sub';
import path from 'node:path';
import nodeFs from 'node:fs';
import { EventEmitter } from 'node:events';

const cjsMath = require('./math.ts');
const cjsLegacy = require('./legacy.cjs');
const cjsJson = require('./data.json');
const nodePath = require('path');

// Buffer & TextEncoder/TextDecoder
const b = Buffer.from('hello 世界', 'utf8');
const bHex = b.toString('hex');
const bRoundtrip = Buffer.from(bHex, 'hex').toString('utf8');
const b64 = Buffer.from('abc123').toString('base64');
const b64Back = Buffer.from(b64, 'base64').toString('utf8');

// process (sandboxed)
process.stdout.write('raw-out:');
const origCwd = process.cwd();
const envAgent = process.env.AGENT;

// timers (`setTimeout`, `setInterval`, `clearInterval`)
const ticks: number[] = [];
await new Promise<void>((resolve) => {
  const iv = setInterval(() => {
    ticks.push(ticks.length + 1);
    if (ticks.length === 2) {
      clearInterval(iv);
      setTimeout(() => resolve(), 5);
    }
  }, 3);
});

// EventEmitter + node:fs reading VFS + stdlib file visibility in VFS
const ee = new EventEmitter();
let heard = '';
ee.once('ping', (msg: string) => { heard = msg; });
ee.emit('ping', 'pong');

const stdlibPathSource = nodeFs.readFileSync('/usr/lib/nanocell/js/path.js', 'utf8');
const keepBuf = nodeFs.readFileSync('/work/keep.txt');

return {
  esmAdd: add(2, 3),
  pi: PI,
  cjsMul: mul(4, 5),
  legacyTag: legacy.tag,
  cjsRequireAdd: cjsMath.add(10, 20),
  cjsRequireMul: cjsLegacy.mul(3, 7),
  cfgVersion: cfg.version,
  cjsJsonOk: cjsJson.ok,
  pkgName,
  shouted: shout('nanocell'),
  joined: path.join('/work', 'a', '..', 'b.ts'),
  nodePathEq: nodePath.basename('/work/a/b.ts'),
  bRoundtrip,
  b64Back,
  isBuf: Buffer.isBuffer(b) && Buffer.isBuffer(keepBuf),
  keepText: keepBuf.toString('utf8'),
  origCwd,
  envAgent,
  ticks,
  heard,
  stdlibVisible: stdlibPathSource.includes('normalizeStringPosix'),
};
"#
            .to_string(),
            Arc::clone(&vfs),
            QuickJsExecOptions {
                cwd: "/work".to_string(),
                env: BTreeMap::from([("AGENT".to_string(), "nanocell-test".to_string())]),
                ..QuickJsExecOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(res.exit_code, 0, "stderr: {} error: {:?}", res.stderr, res.error);
        assert_eq!(res.stdout, "raw-out:");
        let val: serde_json::Value =
            serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
        assert_eq!(val["esmAdd"], 5);
        #[allow(clippy::approx_constant)]
        {
            assert_eq!(val["pi"], 3.14);
        }
        assert_eq!(val["cjsMul"], 20);
        assert_eq!(val["legacyTag"], "cjs");
        assert_eq!(val["cjsRequireAdd"], 30);
        assert_eq!(val["cjsRequireMul"], 21);
        assert_eq!(val["cfgVersion"], 2);
        assert_eq!(val["cjsJsonOk"], true);
        assert_eq!(val["pkgName"], "tiny-pkg");
        assert_eq!(val["shouted"], "NANOCELL");
        assert_eq!(val["joined"], "/work/b.ts");
        assert_eq!(val["nodePathEq"], "b.ts");
        assert_eq!(val["bRoundtrip"], "hello 世界");
        assert_eq!(val["b64Back"], "abc123");
        assert_eq!(val["isBuf"], true);
        assert_eq!(val["keepText"], "safe");
        assert_eq!(val["origCwd"], "/work");
        assert_eq!(val["envAgent"], "nanocell-test");
        assert_eq!(val["ticks"], serde_json::json!([1, 2]));
        assert_eq!(val["heard"], "pong");
        assert_eq!(val["stdlibVisible"], true);

        // `process.exit(42)` stops immediately with exit code 42 and no error message
        let exited = exec_quickjs(
            "console.log('before'); process.exit(42); console.log('after');".to_string(),
            Arc::clone(&vfs),
            QuickJsExecOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(exited.exit_code, 42);
        assert_eq!(exited.stdout, "before\n");
        assert!(exited.error.is_none());
    }

    #[tokio::test]
    async fn quickjs_supports_all_p0_vendored_and_builtin_stdlib_modules() {
        let (shared, vfs) = make_l1_vfs();
        {
            let mut v = shared.lock().unwrap();
            v.write_file(
                "/work/.env",
                b"API_KEY=\"secret-123\"\nexport PORT=8080 # comment\n",
                WriteFileOptions { recursive: true, mode: None },
            )
            .unwrap();
        }

        let res = exec_quickjs(
            r#"
import { z } from 'zod';
import dayjs from 'dayjs';
import yaml from 'yaml';
import jsYaml from 'js-yaml';
import * as toml from 'toml';
import { parse as csvParse } from 'csv-parse/sync';
import { stringify as csvStringify } from 'csv-stringify/sync';
import Papa from 'papaparse';
import dotenv from 'dotenv';
import querystring from 'node:querystring';
import assert from 'node:assert/strict';
import { v4 as uuidv4, validate as uuidValidate, version as uuidVersion } from 'uuid';
import { nanoid, customAlphabet } from 'nanoid';

// 1. zod (official 3.24.2)
const UserSchema = z.object({
  name: z.string().min(2),
  age: z.coerce.number().int().positive(),
  role: z.enum(['admin', 'user']).default('user'),
});
const validUser = UserSchema.parse({ name: 'Ada', age: '36' });
const invalidRes = UserSchema.safeParse({ name: 'A', age: -1 });
assert.equal(invalidRes.success, false);

// 2. dayjs (official 1.11.13)
const d = dayjs('2026-06-15T10:30:00Z');
const nextWeek = d.add(7, 'day').format('YYYY-MM-DD');

// 3. yaml & js-yaml (official yaml@2.7.1)
const ymlText = "defaults: &def\n  retries: 3\nservice:\n  <<: *def\n  name: nanocell\n  tags: [ai, sandbox]\n";
const ymlParsed = yaml.parse(ymlText);
const jsYmlParsed = jsYaml.load("a: 1\nb: true\n");
const ymlDumped = yaml.stringify({ ok: true, count: 2 });

// 4. toml / smol-toml (official 1.3.3)
const tomlDoc = toml.parse('[pkg]\nname = "nanocell"\nports = [80, 443]\n');
const tomlOut = toml.stringify({ pkg: { name: 'nanocell', active: true } });

// 5. csv / csv-parse/sync / csv-stringify/sync / papaparse (official 5.5.2)
const csvRows = csvParse('name,score\nAlice,95\n"Bob, Jr.",88\n', { columns: true, cast: true });
const csvOut = csvStringify(csvRows, { header: true });
const papa = Papa.parse('k,v\nx,1\ny,2', { header: true, dynamicTyping: true });

// 6. dotenv reading VFS /work/.env into sandbox process.env
const envRes = dotenv.config({ path: '/work/.env' });
assert.equal(envRes.error, undefined);
assert.equal(process.env.API_KEY, 'secret-123');
assert.equal(process.env.PORT, '8080');

// 7. querystring & assert
const qsParsed = querystring.parse('a=1&b=hello+world&a=2');
const qsStr = querystring.stringify({ foo: 'bar baz', n: 7 });
assert.deepEqual(qsParsed.a, ['1', '2']);

// 8. uuid & nanoid backed by Rust getrandom via Web crypto
const u4 = uuidv4();
assert.ok(uuidValidate(u4));
assert.equal(uuidVersion(u4), 4);
const nid = nanoid(12);
const hexId = customAlphabet('0123456789abcdef', 8)();
assert.equal(nid.length, 12);
assert.match(hexId, /^[0-9a-f]{8}$/);

return {
  validUser,
  nextWeek,
  ymlService: ymlParsed.service,
  jsYmlParsed,
  ymlDumpedHasOk: ymlDumped.includes('ok: true'),
  tomlPkg: tomlDoc.pkg,
  tomlOutHasName: tomlOut.includes('name = "nanocell"'),
  csvRows,
  csvOutHasBob: csvOut.includes('"Bob, Jr.",88'),
  papaData: papa.data,
  qsB: qsParsed.b,
  qsStr,
  u4Valid: uuidValidate(u4),
  nidLen: nid.length,
};
"#
            .to_string(),
            Arc::clone(&vfs),
            QuickJsExecOptions {
                cwd: "/work".to_string(),
                ..QuickJsExecOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(res.exit_code, 0, "stderr: {} error: {:?}", res.stderr, res.error);
        let val: serde_json::Value =
            serde_json::from_str(res.value_json.as_deref().unwrap()).unwrap();
        assert_eq!(val["validUser"], serde_json::json!({"name": "Ada", "age": 36, "role": "user"}));
        assert_eq!(val["nextWeek"], "2026-06-22");
        assert_eq!(val["ymlService"]["name"], "nanocell");
        assert_eq!(val["ymlService"]["tags"], serde_json::json!(["ai", "sandbox"]));
        assert_eq!(val["jsYmlParsed"], serde_json::json!({"a": 1, "b": true}));
        assert_eq!(val["ymlDumpedHasOk"], true);
        assert_eq!(val["tomlPkg"], serde_json::json!({"name": "nanocell", "ports": [80, 443]}));
        assert_eq!(val["tomlOutHasName"], true);
        assert_eq!(
            val["csvRows"],
            serde_json::json!([{"name": "Alice", "score": 95}, {"name": "Bob, Jr.", "score": 88}])
        );
        assert_eq!(val["csvOutHasBob"], true);
        assert_eq!(val["papaData"], serde_json::json!([{"k": "x", "v": 1}, {"k": "y", "v": 2}]));
        assert_eq!(val["qsB"], "hello world");
        assert_eq!(val["qsStr"], "foo=bar%20baz&n=7");
        assert_eq!(val["u4Valid"], true);
        assert_eq!(val["nidLen"], 12);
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

                    let mut resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        body.len()
                    );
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
