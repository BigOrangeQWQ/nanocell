//! Pure-Rust QuickJS-NG (+ Oxc TypeScript stripping) runtime with VFS module loading,
//! Node/Web globals (`require`, ESM `import`, `process`, `Buffer`, `URL`, `TextEncoder`/`TextDecoder`,
//! timers, `fetch`, `axios`), and native binary-safe PTC.

mod bindings;
mod helpers;
mod loader;
pub mod module;
#[cfg(test)]
mod tests;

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
use nanocell_vfs::dirname;
use rquickjs::context::EvalOptions;
use rquickjs::function::{Opt, Rest};
use rquickjs::promise::PromiseState;
use rquickjs::{Context, Ctx, Function, Module, Object, Promise, Runtime, Value};

use module::{PreparedEntry, prepare_entry_source, read_resolved_module_source};
use crate::in_process::{
    InProcessVfsOps, ScriptAbortHandle, ScriptOutputCapture, finalize_output_capture,
    http_error_kind_str, resolve_vfs_path,
};
use crate::ptc::{
    PtcPayload, PtcRenderedCatalog, PtcToolHandler, PtcToolRequest, PtcToolResponse, PtcToolSpec,
    PtcUsageTracker, is_valid_js_property_name, sanitize_identifier_alias,
};
use crate::stdlib::JS_STDLIB_DIR;

use bindings::{TimerTable, bind_fs_methods, bind_process, bind_timers};
use helpers::{
    extract_bytes_arg, format_caught_error, format_console_arg, make_uint8_array, push_capture,
    reject_with_error, throw_type_error, value_to_json_opt,
};
use loader::{
    CjsRequireState, VfsModuleLoader, VfsModuleResolver, declare_esm_module_cached,
    is_immutable_builtin_js_stdlib, load_abs_module_for_require, make_require_function,
};

pub const DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_QUICKJS_MAX_STACK_BYTES: usize = 1024 * 1024;
pub const DEFAULT_QUICKJS_MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub(super) const MAX_JS_BYTES_ARRAY_LEN: usize = 16 * 1024 * 1024;
const MAX_INFLIGHT_TOOL_CALLS: usize = 64;
pub(super) const MAX_ACTIVE_TIMERS: usize = 1024;
pub(super) const PROCESS_EXIT_SENTINEL: &str = "__NANOCELL_PROCESS_EXIT__";

/// Configuration for a pure-Rust QuickJS / TypeScript execution.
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
    pub abort_handle: Option<ScriptAbortHandle>,
    /// Allow outbound HTTP/HTTPS requests (`fetch` / `axios`). Ignored when `network_policy` is `Some`.
    pub allow_network: bool,
    /// Optional granular network access control policy (CIDR/domain allow & deny + SSRF + proxy).
    pub network_policy: Option<Arc<NetworkPolicy>>,
    /// Optional shared network block tracker (used by embedded shell bridges to report blocked
    /// requests directly into the parent shell execution's telemetry).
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

/// Output of a pure-Rust QuickJS execution.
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
    ptc_catalog: Arc<PtcRenderedCatalog>,
    ptc_usage: Arc<PtcUsageTracker>,
    record_usage_on_dispatch: bool,
    vfs: Arc<dyn InProcessVfsOps>,
    ptc_handler: Option<PtcToolHandler>,
    network_policy: Arc<NetworkPolicy>,
    network_blocks: Arc<NetworkBlockTracker>,
    tokio_handle: tokio::runtime::Handle,
    stdout_cap: Arc<Mutex<ScriptOutputCapture>>,
    stderr_cap: Arc<Mutex<ScriptOutputCapture>>,
    memory_limit_bytes: usize,
    abort_flag: Arc<AtomicBool>,
    aborted_flag_hit: Arc<AtomicBool>,
    timed_out_flag: Arc<AtomicBool>,
    deadline: Option<Instant>,
    start_instant: Instant,
}

struct QuickJsRunCleanupGuard<'js> {
    handles: Rc<RefCell<HashMap<u32, tokio::task::JoinHandle<()>>>>,
    pending: Rc<RefCell<HashMap<u32, (Function<'js>, Function<'js>)>>>,
    timers: Rc<RefCell<TimerTable<'js>>>,
}

impl Drop for QuickJsRunCleanupGuard<'_> {
    fn drop(&mut self) {
        for (_, h) in self.handles.borrow_mut().drain() {
            h.abort();
        }
        // Release pending JS handles before Context/Runtime drop so closures bound on
        // `globals` do not form a GC cycle across Rust's Rc.
        self.pending.borrow_mut().clear();
        self.timers.borrow_mut().clear();
    }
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
    let spawned_handles: Rc<RefCell<HashMap<u32, tokio::task::JoinHandle<()>>>> =
        Rc::new(RefCell::new(HashMap::new()));
    let timers: Rc<RefCell<TimerTable<'js>>> = Rc::new(RefCell::new(TimerTable::default()));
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
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |query: String, limit: Opt<u32>, ns: Opt<String>| -> String {
                let opts = crate::ptc::PtcSearchOptions {
                    limit: limit
                        .0
                        .map(|n| n as usize)
                        .unwrap_or(crate::ptc::DEFAULT_PTC_SEARCH_LIMIT),
                    namespace: ns.0,
                    ..Default::default()
                };
                crate::ptc::render_ptc_search_results(&cat.specs, Some(&cat), &query, &opts, "ts")
            },
        ) {
            let _ = ptc_obj.set("search", f);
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
                           cat_ref: &Arc<PtcRenderedCatalog>,
                           usage_ref: &Arc<PtcUsageTracker>,
                           record_usage: bool,
                           pending_map: &Rc<RefCell<HashMap<u32, (Function<'js>, Function<'js>)>>>,
                           handles_map: &Rc<RefCell<HashMap<u32, tokio::task::JoinHandle<()>>>>,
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
        if let Some(spec) = cat_ref.resolve_spec(&requested_tool) {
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
        handles_map.borrow_mut().insert(call_id, jh);

        Ok(promise)
    };

    {
        let pending_map = Rc::clone(&pending_promises);
        let handles_map = Rc::clone(&spawned_handles);
        let id_gen = Rc::clone(&next_call_id);
        let tx = reply_tx.clone();
        let handler = ptc_handler.clone();
        let cwd_c = Arc::clone(&cwd);
        let handle = tokio_handle.clone();
        let cat_c = Arc::clone(&ptc_catalog);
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
                    &cat_c,
                    &usage_c,
                    record_usage_on_dispatch,
                    &pending_map,
                    &handles_map,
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
        "search",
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

    // Lazily bind `globalThis.ptc` via a JS Proxy backed by O(1) catalog lookups so startup
    // allocates O(1) closures and zero `.d.ts` strings regardless of registered tool count N.
    let resolve_ns_fn = {
        let cat = Arc::clone(&ptc_catalog);
        Function::new(ctx.clone(), move |prop: String| -> Option<String> {
            if RESERVED_PTC_ROOT.contains(&prop.as_str()) {
                return None;
            }
            if cat.has_namespace(&prop) {
                return Some(prop);
            }
            cat.namespace_aliases.get(&prop).cloned()
        })
    };
    let get_ns_doc_fn = {
        let cat = Arc::clone(&ptc_catalog);
        Function::new(ctx.clone(), move |ns: String| -> Option<String> {
            cat.ts_by_namespace.get(&ns).cloned()
        })
    };
    let resolve_tool_fn = {
        let cat = Arc::clone(&ptc_catalog);
        Function::new(
            ctx.clone(),
            move |ns: String, prop: String| -> Option<Vec<String>> {
                if ns.is_empty() {
                    if RESERVED_PTC_ROOT.contains(&prop.as_str())
                        || !is_valid_js_property_name(&prop)
                        || cat.has_namespace(&prop)
                        || cat.namespace_aliases.contains_key(&prop)
                    {
                        return None;
                    }
                    let spec = cat.resolve_spec(&prop)?;
                    if !spec.allow_flat_alias() || spec.name != prop {
                        return None;
                    }
                    let cat_key = spec.catalog_key();
                    let doc = cat.ts_tool_code.get(&cat_key).cloned().unwrap_or_default();
                    return Some(vec![cat_key, doc]);
                }
                if RESERVED_NS_PROPS.contains(&prop.as_str()) {
                    return None;
                }
                let key = format!("{ns}.{prop}");
                let spec = cat.resolve_spec(&key)?;
                if spec.effective_namespace() != ns || spec.name != prop {
                    return None;
                }
                let cat_key = spec.catalog_key();
                let doc = cat.ts_tool_code.get(&cat_key).cloned().unwrap_or_default();
                Some(vec![cat_key, doc])
            },
        )
    };
    let list_root_keys_fn = {
        let cat = Arc::clone(&ptc_catalog);
        Function::new(ctx.clone(), move || -> Vec<String> {
            let mut keys = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for ns in &cat.namespaces {
                if !RESERVED_PTC_ROOT.contains(&ns.as_str()) && seen.insert(ns.clone()) {
                    keys.push(ns.clone());
                }
                let alias = sanitize_identifier_alias(ns);
                if alias != *ns
                    && !RESERVED_PTC_ROOT.contains(&alias.as_str())
                    && !cat.has_namespace(&alias)
                    && seen.insert(alias.clone())
                {
                    keys.push(alias);
                }
            }
            for spec in &cat.specs {
                if spec.allow_flat_alias()
                    && is_valid_js_property_name(&spec.name)
                    && !RESERVED_PTC_ROOT.contains(&spec.name.as_str())
                    && !cat.has_namespace(&spec.name)
                    && seen.insert(spec.name.clone())
                {
                    keys.push(spec.name.clone());
                }
            }
            keys
        })
    };
    let list_ns_keys_fn = {
        let cat = Arc::clone(&ptc_catalog);
        Function::new(ctx.clone(), move |ns: String| -> Vec<String> {
            let mut keys = Vec::new();
            for &idx in cat.ns_tool_indices(&ns) {
                let name = &cat.specs[idx].name;
                if !RESERVED_NS_PROPS.contains(&name.as_str()) {
                    keys.push(name.clone());
                }
            }
            keys
        })
    };

    const PTC_PROXY_BOOTSTRAP: &str = r#"(function(base, resolveNs, getNsDoc, resolveTool, listRootKeys, listNsKeys) {
  const nsCache = Object.create(null);
  const flatCache = Object.create(null);
  function makeToolFn(catKey, doc) {
    const fn = function(args, bin) { return base.call(catKey, args, bin); };
    if (doc) {
      fn.toString = function() { return doc; };
    }
    return fn;
  }
  function getNsProxy(ns) {
    if (nsCache[ns]) return nsCache[ns];
    const target = {};
    const toolCache = Object.create(null);
    let docCached;
    target.toString = function() {
      if (docCached === undefined) docCached = getNsDoc(ns) || "";
      return docCached;
    };
    const proxy = new Proxy(target, {
      get(t, prop, recv) {
        if (prop in t || typeof prop !== "string") return Reflect.get(t, prop, recv);
        if (prop in toolCache) return toolCache[prop];
        const info = resolveTool(ns, prop);
        if (!info) return undefined;
        const fn = makeToolFn(info[0], info[1]);
        toolCache[prop] = fn;
        return fn;
      },
      has(t, prop) {
        if (prop in t) return true;
        return typeof prop === "string" && (prop in toolCache || resolveTool(ns, prop) !== undefined);
      },
      ownKeys(t) {
        const out = Reflect.ownKeys(t);
        const extra = listNsKeys(ns);
        for (let i = 0; i < extra.length; i++) {
          if (out.indexOf(extra[i]) === -1) out.push(extra[i]);
        }
        return out;
      },
      set(t, prop, value) {
        t[prop] = value;
        return true;
      },
      getOwnPropertyDescriptor(t, prop) {
        const d = Reflect.getOwnPropertyDescriptor(t, prop);
        if (d) return d;
        if (typeof prop === "string") {
          const val = proxy[prop];
          if (val !== undefined) {
            return { configurable: true, enumerable: true, writable: true, value: val };
          }
        }
        return undefined;
      },
    });
    nsCache[ns] = proxy;
    return proxy;
  }
  const rootProxy = new Proxy(base, {
    get(t, prop, recv) {
      if (prop in t || typeof prop !== "string") return Reflect.get(t, prop, recv);
      const ns = resolveNs(prop);
      if (ns !== undefined) return getNsProxy(ns);
      if (prop in flatCache) return flatCache[prop];
      const info = resolveTool("", prop);
      if (!info) return undefined;
      const fn = makeToolFn(info[0], info[1]);
      flatCache[prop] = fn;
      return fn;
    },
    has(t, prop) {
      if (prop in t) return true;
      if (typeof prop !== "string") return false;
      return resolveNs(prop) !== undefined || prop in flatCache || resolveTool("", prop) !== undefined;
    },
    ownKeys(t) {
      const out = Reflect.ownKeys(t);
      const extra = listRootKeys();
      for (let i = 0; i < extra.length; i++) {
        if (out.indexOf(extra[i]) === -1) out.push(extra[i]);
      }
      return out;
    },
    set(t, prop, value) {
      t[prop] = value;
      return true;
    },
    getOwnPropertyDescriptor(t, prop) {
      const d = Reflect.getOwnPropertyDescriptor(t, prop);
      if (d) return d;
      if (typeof prop === "string") {
        const val = rootProxy[prop];
        if (val !== undefined) {
          return { configurable: true, enumerable: true, writable: true, value: val };
        }
      }
      return undefined;
    },
  });
  return rootProxy;
})"#;

    let ptc_value: Value<'js> = if let (Ok(r_ns), Ok(g_doc), Ok(r_tool), Ok(l_root), Ok(l_ns)) = (
        resolve_ns_fn,
        get_ns_doc_fn,
        resolve_tool_fn,
        list_root_keys_fn,
        list_ns_keys_fn,
    ) && let Ok(builder) = ctx.eval::<Function<'js>, _>(PTC_PROXY_BOOTSTRAP)
        && let Ok(proxy) = builder.call::<_, Value<'js>>((
            ptc_obj.clone(),
            r_ns,
            g_doc,
            r_tool,
            l_root,
            l_ns,
        ))
    {
        proxy
    } else {
        ptc_obj.into_value()
    };
    let _ = globals.set("ptc", ptc_value);

    // 5. Bind native async HTTP primitive (`__nanocell_http_request`)
    {
        let pending_map = Rc::clone(&pending_promises);
        let handles_map = Rc::clone(&spawned_handles);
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
                handles_map.borrow_mut().insert(call_id, jh);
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
            spawned_handles.borrow_mut().remove(&call_id);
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
            spawned_handles.borrow_mut().remove(&call_id);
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
                    let kind_str = http_error_kind_str(err.kind);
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

        // Fire all ready timers in O(k log T) using the schedule-ordered `TimerTable`.
        let now = Instant::now();
        let due_ids = timers.borrow().collect_due_ids(now);
        let mut fired_any = false;
        for id in due_ids {
            let maybe_cb = timers.borrow_mut().trigger_timer(id);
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
        let (has_any_timers, has_refed_timers, next_fire_at) = {
            let t = timers.borrow();
            (!t.is_empty(), t.has_refed(), t.next_fire_at())
        };

        if top_pending {
            if !has_pending_host && !has_any_timers {
                break;
            }
        } else if !has_pending_host && !has_refed_timers {
            break;
        }

        let now = Instant::now();
        let next_timer_wait = next_fire_at.map(|fire_at| fire_at.saturating_duration_since(now));

        let mut wait_dur = match deadline {
            Some(dl) => {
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

/// Execute JavaScript or TypeScript code inside QuickJS-NG on a Tokio blocking worker.
pub async fn exec_quickjs(
    code: String,
    vfs: Arc<dyn InProcessVfsOps>,
    opts: QuickJsExecOptions,
) -> Result<QuickJsExecResult, String> {
    exec_quickjs_with_catalog(code, vfs, opts, None).await
}

/// Execute JavaScript or TypeScript inside QuickJS-NG reusing an optional prebuilt
/// [`PtcRenderedCatalog`] to avoid per-execution catalog rebuilds and schema deep-clones.
pub async fn exec_quickjs_with_catalog(
    code: String,
    vfs: Arc<dyn InProcessVfsOps>,
    opts: QuickJsExecOptions,
    prebuilt_catalog: Option<Arc<PtcRenderedCatalog>>,
) -> Result<QuickJsExecResult, String> {
    let start = Instant::now();
    let abort_flag = opts
        .abort_handle
        .as_ref()
        .map(ScriptAbortHandle::flag)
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

        let ptc_catalog = match prebuilt_catalog {
            Some(cat) => cat,
            None => {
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
                Arc::new(PtcRenderedCatalog::build(
                    &effective_specs,
                    &opts.ptc_tools_display_dir,
                ))
            }
        };
        let ptc_export_names = ptc_catalog.js_ptc_export_names();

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

        let resolved_source_handoff = Arc::new(Mutex::new(HashMap::new()));
        rt.set_loader(
            VfsModuleResolver {
                vfs: Arc::clone(&vfs),
                cwd: Arc::clone(&cwd_arc),
                env: Arc::clone(&env_arc),
                resolved_source_handoff: Arc::clone(&resolved_source_handoff),
            },
            VfsModuleLoader {
                vfs: Arc::clone(&vfs),
                ptc_export_names,
                resolved_source_handoff,
            },
        );

        let ctx = Context::full(&rt).map_err(|e| format!("QuickJS ctx failed: {e}"))?;
        let stdout_cap = Arc::new(Mutex::new(ScriptOutputCapture::new(
            opts.max_output_bytes,
            opts.on_stdout_chunk,
        )));
        let stderr_cap = Arc::new(Mutex::new(ScriptOutputCapture::new(
            opts.max_output_bytes,
            opts.on_stderr_chunk,
        )));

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

        let (stdout, stdout_truncated) = finalize_output_capture(stdout_cap);
        let (stderr, stderr_truncated) = finalize_output_capture(stderr_cap);

        let (network_blocked_count, network_blocked_targets) = network_blocks.snapshot();
        let timed_out = timed_out_flag.load(Ordering::Relaxed);
        let aborted = aborted_flag_hit.load(Ordering::Relaxed) || abort_flag.load(Ordering::Relaxed);
        let escalation_hint = if exit_code != 0 && !timed_out && !aborted {
            crate::escalation::detect_quickjs_escalation_hint(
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
