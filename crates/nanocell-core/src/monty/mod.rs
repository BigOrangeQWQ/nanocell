//! Pure-Rust Monty Python 3 runtime with native binary-safe async PTC.

mod convert;
mod http;
mod os_calls;
mod polyfill;
#[cfg(test)]
mod tests;
mod yaml;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use monty::{MontyRun, RunProgress};
use monty_types::{
    CompileOptions, ExcType, ExtFunctionResult, MontyException, MontyObject, MontyUuid,
    NameLookupResult, OsFunctionCall, OsPolicy, PrintWriter, ResourceLimits, ResourceTracker,
};
use nanocell_engine::{
    DEFAULT_HTTP_MAX_REDIRECTS, DEFAULT_HTTP_MAX_RESPONSE_BYTES, HttpErrorKind, HttpRequest,
    NetworkBlockTracker, NetworkPolicy, OutputChunkCallback, execute_http_request,
};

use crate::in_process::{
    CancelToken, InProcessVfsOps, MontyAllocGuard, ScriptAbortHandle, ScriptOutputCapture,
    resolve_vfs_path, without_monty_tracking,
};
use crate::ptc::{
    PtcRenderedCatalog, PtcToolHandler, PtcToolRequest, PtcToolResponse, PtcToolSpec,
    PtcUsageTracker, is_valid_python_identifier, resolve_ptc_spec,
};
use http::build_native_py_http_bridge_module;
use crate::py_subprocess::{
    SubprocessHandler, SubprocessRequest, build_native_py_subprocess_bridge_module,
};
use yaml::{
    build_native_py_yaml_bridge_module, execute_py_yaml_dump, execute_py_yaml_parse_all,
};
use crate::py_zoneinfo::{
    build_native_py_zoneinfo_bridge_module, execute_py_zi_available, execute_py_zi_info_local,
    execute_py_zi_info_now, execute_py_zi_info_ts, execute_py_zi_info_utc,
    execute_py_zi_validate, execute_py_zi_validate_tzif, resolve_monty_sandbox_timezone,
};

use convert::{
    CapturePrintWriter, build_ptc_module, build_ptc_namespace_submodule, find_kwarg,
    json_to_monty_object, monty_arg_to_opt_bytes, monty_arg_to_string, monty_ref_to_json,
    ptc_response_to_monty, push_capture,
};
use os_calls::handle_os_call;
use polyfill::inject_monty_builtin_polyfills;

pub const DEFAULT_MONTY_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_MONTY_MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub const DEFAULT_MONTY_MAX_RECURSION_DEPTH: usize = 500;
pub(super) const MAX_JSON_CONVERT_NODES: usize = 100_000;
pub(super) const MAX_JSON_CONVERT_DEPTH: usize = 128;
const MAX_INFLIGHT_TOOL_CALLS: usize = 64;
pub(super) const MAX_URANDOM_BYTES: usize = 4 * 1024 * 1024;
pub(super) const PTC_MODULE_UUID: MontyUuid = MontyUuid::from_u128(0x4e414e4f_43454c4c_5054435f_4d4f4401);
const RUNTIME_BRIDGE_UUID: MontyUuid = MontyUuid::from_u128(0x4e414e4f_43454c4c_52554e54_4d4f4401);
pub(super) const PTC_INVOKE_PREFIX: &str = "__ptc_invoke__:";

fn build_native_py_runtime_bridge_module() -> ExtFunctionResult {
    MontyObject::module(
        "_nanocell_runtime",
        RUNTIME_BRIDGE_UUID,
        [
            (
                MontyObject::string("argv"),
                MontyObject::function("_nanocell_get_argv", None),
            ),
            (
                MontyObject::string("stdin_text"),
                MontyObject::function("_nanocell_get_stdin", None),
            ),
        ],
    )
    .into()
}

pub(super) fn ptc_namespace_uuid(ns: &str) -> MontyUuid {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in ns.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    MontyUuid::from_u128((0x4e414e4f_43454c4c_u128 << 64) | u128::from(hash))
}

/// Configuration for a pure-Rust Monty Python execution.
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
    /// Optional sandboxed subprocess runner (backed by `NanocellEngine`) powering Python `subprocess`.
    pub subprocess_handler: Option<SubprocessHandler>,
    pub abort_handle: Option<ScriptAbortHandle>,
    /// Allow outbound HTTP/HTTPS requests (`requests` / `urllib3` / `urllib.request`).
    /// Ignored when `network_policy` is `Some`.
    pub allow_network: bool,
    /// Optional granular network access control policy (CIDR/domain allow & deny + SSRF + proxy).
    pub network_policy: Option<Arc<NetworkPolicy>>,
    /// Optional shared network block tracker (used by embedded shell bridges to report blocked
    /// requests directly into the parent shell execution's telemetry).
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
            subprocess_handler: None,
            abort_handle: None,
            allow_network: true,
            network_policy: None,
            network_blocks: None,
        }
    }
}

/// Output of a pure-Rust Monty Python execution.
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

#[derive(serde::Deserialize)]
struct PySubprocessRequestMeta {
    args: Vec<String>,
    #[serde(default)]
    shell: bool,
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    timeout_ms: Option<u64>,
    #[serde(default)]
    merge_stderr: bool,
}


enum MontyHostReply {
    Ptc {
        call_id: u32,
        tool: String,
        response: Option<PtcToolResponse>,
    },
}


/// Execute Python 3 code in-process inside Monty on a Tokio blocking worker.
pub async fn exec_monty(
    code: String,
    vfs: Arc<dyn InProcessVfsOps>,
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
        .map(ScriptAbortHandle::flag)
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let tokio_handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || -> MontyExecResult {
        let deadline = opts
            .timeout_ms
            .filter(|&ms| ms > 0)
            .map(|ms| Instant::now() + Duration::from_millis(ms));
        let stdout_cap = Arc::new(Mutex::new(ScriptOutputCapture::new(
            opts.max_output_bytes,
            opts.on_stdout_chunk,
        )));
        let stderr_cap = Arc::new(Mutex::new(ScriptOutputCapture::new(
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
            "ptc_search",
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
            let os_policy = OsPolicy {
                timezone: resolve_monty_sandbox_timezone(env_map.get("TZ").map(String::as_str)),
                ..OsPolicy::default()
            };
            runner = runner.with_os_policy(os_policy);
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
                                stderr_cap: &Arc<Mutex<ScriptOutputCapture>>,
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
                if exc.exc_type() == ExcType::SystemExit {
                    let raw = exc.message().unwrap_or("").trim();
                    if raw.is_empty() || raw == "None" {
                        return (0, None, None, false, false);
                    }
                    if let Ok(code) = raw.parse::<i32>() {
                        return (code, None, None, false, false);
                    }
                    push_capture(stderr_cap, format!("{raw}\n").as_bytes());
                    return (1, None, Some(raw.to_string()), false, false);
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
                        } else if let OsFunctionCall::Import(ref imp_args) = os_call.function_call
                            && imp_args.module == "_nanocell_zoneinfo"
                        {
                            build_native_py_zoneinfo_bridge_module()
                        } else if let OsFunctionCall::Import(ref imp_args) = os_call.function_call
                            && imp_args.module == "_nanocell_runtime"
                        {
                            build_native_py_runtime_bridge_module()
                        } else if let OsFunctionCall::Import(ref imp_args) = os_call.function_call
                            && imp_args.module == "_nanocell_subprocess"
                        {
                            build_native_py_subprocess_bridge_module()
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
                                "ptc_search" => NameLookupResult::Value(MontyObject::function(
                                    "ptc_search",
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
                                "_nanocell_get_argv" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_get_argv", None),
                                ),
                                "_nanocell_get_stdin" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_get_stdin", None),
                                ),
                                "_nanocell_zi_validate" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_zi_validate", None),
                                ),
                                "_nanocell_zi_validate_tzif" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_zi_validate_tzif", None),
                                ),
                                "_nanocell_zi_available" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_zi_available", None),
                                ),
                                "_nanocell_zi_info_local" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_zi_info_local", None),
                                ),
                                "_nanocell_zi_info_utc" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_zi_info_utc", None),
                                ),
                                "_nanocell_zi_info_now" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_zi_info_now", None),
                                ),
                                "_nanocell_zi_info_ts" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_zi_info_ts", None),
                                ),
                                "_nanocell_subprocess_run" => NameLookupResult::Value(
                                    MontyObject::function("_nanocell_subprocess_run", None),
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
                            "_nanocell_get_argv" => {
                                let res: ExtFunctionResult = MontyObject::list(
                                    opts.argv.iter().cloned().map(MontyObject::string),
                                )
                                .into();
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
                            "_nanocell_get_stdin" => {
                                let res: ExtFunctionResult =
                                    MontyObject::string(opts.stdin.clone()).into();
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
                            "_nanocell_zi_validate" => {
                                let res = without_monty_tracking(|| {
                                    let key = fn_call
                                        .args
                                        .arg(0)
                                        .map(monty_arg_to_string)
                                        .unwrap_or_default();
                                    execute_py_zi_validate(&key)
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
                            "_nanocell_zi_validate_tzif" => {
                                let res = without_monty_tracking(|| match fn_call.args.arg(0) {
                                    Some(val) => execute_py_zi_validate_tzif(val),
                                    None => MontyException::new(
                                        ExcType::TypeError,
                                        Some("missing TZif bytes argument".to_string()),
                                    )
                                    .into(),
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
                            "_nanocell_zi_available" => {
                                let res = without_monty_tracking(execute_py_zi_available);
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
                            "_nanocell_zi_info_local" => {
                                let res = without_monty_tracking(|| {
                                    let Some(key_arg) = fn_call.args.arg(0) else {
                                        return MontyException::new(
                                            ExcType::TypeError,
                                            Some("missing timezone key".to_string()),
                                        )
                                        .into();
                                    };
                                    let iarg = |idx: usize| -> i64 {
                                        fn_call.args.arg(idx).and_then(|v| v.as_int()).unwrap_or(0)
                                    };
                                    execute_py_zi_info_local(
                                        key_arg,
                                        iarg(1),
                                        iarg(2),
                                        iarg(3),
                                        iarg(4),
                                        iarg(5),
                                        iarg(6),
                                        iarg(7),
                                        iarg(8),
                                    )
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
                            "_nanocell_zi_info_utc" => {
                                let res = without_monty_tracking(|| {
                                    let Some(key_arg) = fn_call.args.arg(0) else {
                                        return MontyException::new(
                                            ExcType::TypeError,
                                            Some("missing timezone key".to_string()),
                                        )
                                        .into();
                                    };
                                    let iarg = |idx: usize| -> i64 {
                                        fn_call.args.arg(idx).and_then(|v| v.as_int()).unwrap_or(0)
                                    };
                                    execute_py_zi_info_utc(
                                        key_arg,
                                        iarg(1),
                                        iarg(2),
                                        iarg(3),
                                        iarg(4),
                                        iarg(5),
                                        iarg(6),
                                        iarg(7),
                                    )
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
                            "_nanocell_zi_info_now" => {
                                let res = without_monty_tracking(|| match fn_call.args.arg(0) {
                                    Some(key_arg) => execute_py_zi_info_now(key_arg),
                                    None => MontyException::new(
                                        ExcType::TypeError,
                                        Some("missing timezone key".to_string()),
                                    )
                                    .into(),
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
                            "_nanocell_zi_info_ts" => {
                                let res = without_monty_tracking(|| {
                                    let Some(key_arg) = fn_call.args.arg(0) else {
                                        return MontyException::new(
                                            ExcType::TypeError,
                                            Some("missing timezone key".to_string()),
                                        )
                                        .into();
                                    };
                                    let ts_secs = fn_call
                                        .args
                                        .arg(1)
                                        .and_then(|v| {
                                            v.as_float().or_else(|| v.as_int().map(|i| i as f64))
                                        })
                                        .unwrap_or(0.0);
                                    execute_py_zi_info_ts(key_arg, ts_secs)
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
                            "_nanocell_subprocess_run" => {
                                let parsed_sub = without_monty_tracking(|| {
                                    let meta_str = fn_call
                                        .args
                                        .arg(0)
                                        .map(monty_arg_to_string)
                                        .unwrap_or_default();
                                    let stdin_bytes = fn_call
                                        .args
                                        .arg(1)
                                        .and_then(monty_arg_to_opt_bytes)
                                        .unwrap_or_default();
                                    let meta: PySubprocessRequestMeta =
                                        serde_json::from_str(&meta_str).map_err(|e| {
                                            format!("Invalid subprocess request metadata: {e}")
                                        })?;
                                    Ok::<_, String>(SubprocessRequest {
                                        args: meta.args,
                                        shell: meta.shell,
                                        cwd: meta.cwd.unwrap_or_else(|| opts.cwd.clone()),
                                        env: meta.env,
                                        stdin: stdin_bytes,
                                        timeout_ms: meta.timeout_ms,
                                        merge_stderr: meta.merge_stderr,
                                    })
                                });
                                let sub_req = match parsed_sub {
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
                                let reply_obj = if let Some(ref handler) = opts.subprocess_handler {
                                    let sub_res = without_monty_tracking(|| {
                                        tokio_handle.block_on(handler(sub_req))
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
                                    match sub_res {
                                        Ok(resp) => {
                                            let mut pairs = vec![
                                                (MontyObject::string("ok"), MontyObject::bool(true)),
                                                (
                                                    MontyObject::string("returncode"),
                                                    MontyObject::int(i64::from(resp.returncode)),
                                                ),
                                                (
                                                    MontyObject::string("stdout"),
                                                    MontyObject::bytes(resp.stdout),
                                                ),
                                                (
                                                    MontyObject::string("stderr"),
                                                    MontyObject::bytes(resp.stderr),
                                                ),
                                                (
                                                    MontyObject::string("timed_out"),
                                                    MontyObject::bool(resp.timed_out),
                                                ),
                                            ];
                                            if let Some(nf) = resp.not_found {
                                                pairs.push((
                                                    MontyObject::string("not_found"),
                                                    MontyObject::string(nf),
                                                ));
                                            }
                                            if let Some(nad) = resp.not_a_dir {
                                                pairs.push((
                                                    MontyObject::string("not_a_dir"),
                                                    MontyObject::string(nad),
                                                ));
                                            }
                                            if let Some(pd) = resp.permission_denied {
                                                pairs.push((
                                                    MontyObject::string("permission_denied"),
                                                    MontyObject::string(pd),
                                                ));
                                            }
                                            MontyObject::dict(pairs)
                                        }
                                        Err(msg) => MontyObject::dict([
                                            (MontyObject::string("ok"), MontyObject::bool(false)),
                                            (MontyObject::string("error"), MontyObject::string(msg)),
                                        ]),
                                    }
                                } else {
                                    MontyObject::dict([
                                        (MontyObject::string("ok"), MontyObject::bool(false)),
                                        (
                                            MontyObject::string("error"),
                                            MontyObject::string(
                                                "subprocess runner is not configured for this Python execution",
                                            ),
                                        ),
                                    ])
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
                            "ptc_search" => {
                                let (query, limit_opt, ns_opt): (String, Option<usize>, Option<String>) =
                                    without_monty_tracking(|| {
                                        let q = fn_call
                                            .args
                                            .arg(0)
                                            .or_else(|| {
                                                find_kwarg(fn_call.args.kwargs(), &["query", "q"])
                                            })
                                            .map(monty_arg_to_string)
                                            .unwrap_or_default();
                                        let lim = fn_call
                                            .args
                                            .arg(1)
                                            .or_else(|| {
                                                find_kwarg(fn_call.args.kwargs(), &["limit", "top_k"])
                                            })
                                            .and_then(|v| {
                                                if v.type_name() == "NoneType" {
                                                    None
                                                } else {
                                                    monty_arg_to_string(v)
                                                        .parse::<usize>()
                                                        .ok()
                                                        .filter(|&n| n > 0)
                                                }
                                            });
                                        let ns = fn_call
                                            .args
                                            .arg(2)
                                            .or_else(|| {
                                                find_kwarg(fn_call.args.kwargs(), &["namespace", "ns"])
                                            })
                                            .and_then(|v| {
                                                if v.type_name() == "NoneType" {
                                                    None
                                                } else {
                                                    Some(monty_arg_to_string(v))
                                                }
                                            });
                                        (q, lim, ns)
                                    });
                                let search_opts = crate::ptc::PtcSearchOptions {
                                    limit: limit_opt
                                        .unwrap_or(crate::ptc::DEFAULT_PTC_SEARCH_LIMIT),
                                    namespace: ns_opt,
                                    ..Default::default()
                                };
                                let rendered = crate::ptc::render_ptc_search_results(
                                    &effective_specs,
                                    Some(&ptc_catalog),
                                    &query,
                                    &search_opts,
                                    "py",
                                );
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
    stdout_cap: Arc<Mutex<ScriptOutputCapture>>,
    stderr_cap: Arc<Mutex<ScriptOutputCapture>>,
    network_blocks: &NetworkBlockTracker,
    start: Instant,
) -> MontyExecResult {
    let (stdout, stdout_truncated) = Arc::try_unwrap(stdout_cap)
        .ok()
        .and_then(|m| m.into_inner().ok())
        .map(ScriptOutputCapture::into_parts)
        .unwrap_or_default();
    let (stderr, stderr_truncated) = Arc::try_unwrap(stderr_cap)
        .ok()
        .and_then(|m| m.into_inner().ok())
        .map(ScriptOutputCapture::into_parts)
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
