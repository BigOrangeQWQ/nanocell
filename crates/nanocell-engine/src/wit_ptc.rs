//! Generic WASI 0.3 WIT Component reflection and dynamic invocation engine for Nanocell PTC.
//!
//! Any WASI 0.3 (`wasm32-wasip3`) Component exporting non-`wasi:*` WIT interfaces — including
//! dual-export components that simultaneously export `wasi:cli/run` for Core Sandbox Bash and typed WIT
//! interfaces for Core Sandbox PTC — can be loaded, introspected via Wasmtime 51's [`ComponentType`],
//! and invoked dynamically via [`Val`] / [`StreamReader`] with full Nanocell VFS, `PolicyVfs`,
//! `NetworkPolicy`, memory limits, and epoch preemption.
//!
//! Key capabilities:
//! - **Zero-boilerplate reflection**: extracts exported interfaces, functions, parameter names,
//!   recursive WIT [`Type`] trees, JSON Schemas, and optional `///` docstrings from either an
//!   embedded `nanocell:wit-source` custom section or caller-supplied `.wit` text.
//! - **Zero-JSON guest boundary**: converts arguments directly to Wasmtime [`Val`] (or exposes
//!   a raw [`Val`]-in / [`Val`]-out fast path for direct Core Sandbox QuickJS/Monty integration).
//! - **Zero-boxing WASI 0.3 streams**: natively supports `stream<u8>` (1:1 bulk byte chunks
//!   via `StreamReader<u8>`) and `stream<string>` (chunked string items) on both inputs and
//!   outputs inside `store.run_concurrent(...)`.

use std::collections::HashMap;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use nanocell_vfs::VirtualDeviceRegistry;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::oneshot;
use wasmtime::component::types::{ComponentItem, Type};
use wasmtime::component::{
    Component, InstancePre, Linker, Source, StreamAny, StreamConsumer, StreamReader, StreamResult,
    Val,
};
use wasmtime::{Engine, Result, Store, StoreContextMut};
use wasmtime_wasi::WasiCtx;

use crate::aot::{AotCache, AotLoadStats};
use crate::engine::{ExecAbortHandle, TimedOutcome, run_with_timeout_and_abort};
use crate::fs_p3::{DEFAULT_MAX_OPEN_HANDLES, DevicePolicyChecker, ProcessDevIo, SharedVfs};
use crate::net::{NetworkBlockTracker, NetworkPolicy};
use crate::registry::{
    ChildState, ChildStoreParams, SharedMemoryBudget, build_child_store,
    component_uses_initial_cwd, link_base_wasi,
};

/// Custom WebAssembly Component section name that may carry raw `.wit` source text
/// so `///` docstrings are preserved inside self-contained `.wasm` files.
pub const WIT_SOURCE_CUSTOM_SECTION: &str = "nanocell:wit-source";

/// Maximum bytes drained from a single returned `stream<u8>` before capping (default 32 MiB).
pub const DEFAULT_MAX_STREAM_BYTES: usize = 32 * 1024 * 1024;

/// Maximum string items drained from a single returned `stream<string>`.
pub const DEFAULT_MAX_STREAM_ITEMS: usize = 100_000;

/// Options controlling how a WIT-exporting WASI 0.3 component is loaded and reflected.
#[derive(Debug, Clone, Default)]
pub struct WitPtcLoadOptions {
    /// Logical component name used as the AOT cache key (defaults to filename stem).
    pub component_name: Option<String>,
    /// Override PTC namespace for all discovered functions (when `None`, derived from the
    /// WIT interface short name, e.g. `"nanocell:office/pdf@0.1.0"` -> `"pdf"`).
    pub namespace: Option<String>,
    /// Optional allowlist of WIT export interface names (exact match or short interface name).
    /// When empty, every non-`wasi:*` exported interface is reflected.
    pub interface_filter: Vec<String>,
    /// Optional raw `.wit` source text to attach `///` doc comments to discovered interfaces
    /// and functions (supplements/overrides an embedded `nanocell:wit-source` custom section).
    pub wit_source: Option<String>,
}

/// Reflected metadata for a single WIT function parameter.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitPtcParamSpec {
    /// Original WIT `kebab-case` parameter name (e.g. `"page-range"`).
    pub wit_name: String,
    /// Normalized JS/Python-safe identifier (`snake_case`, e.g. `"page_range"`).
    pub name: String,
    /// Whether the WIT parameter type is `option<T>`.
    pub optional: bool,
    /// Whether this parameter expects binary bytes (`list<u8>`, `stream<u8>`, or `option<...>`).
    pub is_binary: bool,
    /// Whether this parameter is a WASI 0.3 `stream<T>`.
    pub is_stream: bool,
    /// JSON Schema describing this parameter's value.
    pub schema: Value,
}

/// Reflected metadata for a single exported WIT function, directly consumable by `PtcRegistry`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitPtcFuncSpec {
    /// Full WIT export interface name (e.g. `"nanocell:office/pdf@0.1.0"`).
    pub interface_name: String,
    /// Short WIT interface name (e.g. `"pdf"`).
    pub interface_short_name: String,
    /// Effective PTC namespace (override from options, or sanitized `interface_short_name`).
    pub namespace: String,
    /// Optional namespace description parsed from WIT `///` comments on `interface ...`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace_description: Option<String>,
    /// Original WIT `kebab-case` function name (e.g. `"extract-text"`).
    pub wit_name: String,
    /// Normalized JS/Python-safe tool name (`snake_case`, e.g. `"extract_text"`).
    pub name: String,
    /// Human/LLM-readable description parsed from WIT `///` comments (or auto-generated fallback).
    pub description: String,
    /// Whether the WIT export is declared `async func`.
    pub is_async: bool,
    /// Ordered reflected parameters.
    pub params: Vec<WitPtcParamSpec>,
    /// Standard JSON Schema (`type: "object"`) for all parameters.
    pub parameters_schema: Value,
    /// Optional JSON Schema describing the unwrapped success return value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    /// True when the function returns binary bytes (`list<u8>`, `stream<u8>`, or `result<..., E>`).
    pub returns_binary: bool,
    /// True when the function returns a WASI 0.3 `stream<T>` (or `result<stream<T>, E>`).
    pub returns_stream: bool,
}

/// Execution options for invoking a reflected WIT function on a [`WitPtcComponent`].
#[derive(Clone)]
pub struct WitPtcInvokeOptions {
    pub cwd: String,
    pub env: Vec<(String, String)>,
    /// Optional raw binary payload bound into the first `stream<u8>` / `list<u8>` parameter
    /// when not explicitly supplied in JSON `args`.
    pub binary_input: Option<Vec<u8>>,
    pub timeout_ms: Option<u64>,
    pub abort_handle: Option<ExecAbortHandle>,
    pub memory_limit_bytes: Option<usize>,
    pub max_open_handles: usize,
    pub max_stream_bytes: usize,
    pub devices: Option<Arc<VirtualDeviceRegistry>>,
    pub device_policy: Option<DevicePolicyChecker>,
    pub allow_network: bool,
    pub network_policy: Option<Arc<NetworkPolicy>>,
}

impl Default for WitPtcInvokeOptions {
    fn default() -> Self {
        Self {
            cwd: "/".to_string(),
            env: Vec::new(),
            binary_input: None,
            timeout_ms: None,
            abort_handle: None,
            memory_limit_bytes: None,
            max_open_handles: DEFAULT_MAX_OPEN_HANDLES,
            max_stream_bytes: DEFAULT_MAX_STREAM_BYTES,
            devices: None,
            device_policy: None,
            allow_network: true,
            network_policy: None,
        }
    }
}

/// Typed return payload from [`WitPtcComponent::invoke`].
#[derive(Debug, Clone, PartialEq)]
pub enum WitPtcValue {
    Json(Value),
    Text(String),
    Binary(Vec<u8>),
}

/// Result of dynamically invoking a WIT PTC function with JSON/binary inputs.
#[derive(Debug, Clone)]
pub struct WitPtcInvokeOutput {
    pub ok: bool,
    pub value: Option<WitPtcValue>,
    pub error: Option<String>,
    pub duration_ms: f64,
    pub timed_out: bool,
    pub aborted: bool,
    pub network_blocked_count: usize,
    pub network_blocked_targets: Vec<String>,
}

impl WitPtcInvokeOutput {
    fn err(
        error: impl Into<String>,
        duration_ms: f64,
        timed_out: bool,
        aborted: bool,
        network_blocked_count: usize,
        network_blocked_targets: Vec<String>,
    ) -> Self {
        Self {
            ok: false,
            value: None,
            error: Some(error.into()),
            duration_ms,
            timed_out,
            aborted,
            network_blocked_count,
            network_blocked_targets,
        }
    }
}

/// Result of dynamically invoking a WIT PTC function via the zero-JSON raw [`Val`] fast path.
#[derive(Debug, Clone)]
pub struct WitPtcRawValOutput {
    pub results: Vec<Val>,
    pub duration_ms: f64,
    pub timed_out: bool,
    pub aborted: bool,
    pub network_blocked_count: usize,
    pub network_blocked_targets: Vec<String>,
}

#[derive(Clone)]
struct ReflectedFuncEntry {
    spec: WitPtcFuncSpec,
    param_types: Vec<(String, String, Type)>, // (wit_name, snake_name, Type)
    result_types: Vec<Type>,
}

/// A loaded, pre-linked, and reflected WASI 0.3 component ready for concurrent WIT PTC calls.
pub struct WitPtcComponent {
    component_name: String,
    engine: Engine,
    pre: InstancePre<ChildState>,
    uses_initial_cwd: bool,
    funcs: Vec<Arc<ReflectedFuncEntry>>,
    /// Lookup by `interface_or_namespace -> wit_or_snake_func_name -> func index` (zero alloc on lookup).
    by_key: HashMap<String, HashMap<String, usize>>,
}

impl WitPtcComponent {
    /// Load, link, and reflect a WASI 0.3 `.wasm` component file using `cache`.
    pub fn load_file(
        engine: &Engine,
        cache: &AotCache,
        wasm_path: &Path,
        opts: WitPtcLoadOptions,
    ) -> Result<(Self, AotLoadStats)> {
        let raw_bytes = std::fs::read(wasm_path)
            .map_err(|e| wasmtime::format_err!("failed to read '{}': {e}", wasm_path.display()))?;
        let comp_name = opts.component_name.clone().unwrap_or_else(|| {
            wasm_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("wit-component")
                .to_string()
        });
        let (comp, stats) = cache.load_from_bytes(engine, &comp_name, &raw_bytes)?;
        let embedded_wit = extract_custom_section(&raw_bytes, WIT_SOURCE_CUSTOM_SECTION)
            .and_then(|b| String::from_utf8(b).ok());
        let instance = Self::from_component(engine, comp_name, comp, embedded_wit, opts)?;
        Ok((instance, stats))
    }

    /// Load, link, and reflect a WASI 0.3 `.wasm` component from in-memory bytes using `cache`.
    pub fn load_bytes(
        engine: &Engine,
        cache: &AotCache,
        wasm_bytes: &[u8],
        opts: WitPtcLoadOptions,
    ) -> Result<(Self, AotLoadStats)> {
        let comp_name = opts
            .component_name
            .clone()
            .unwrap_or_else(|| "wit-component".to_string());
        let (comp, stats) = cache.load_from_bytes(engine, &comp_name, wasm_bytes)?;
        let embedded_wit = extract_custom_section(wasm_bytes, WIT_SOURCE_CUSTOM_SECTION)
            .and_then(|b| String::from_utf8(b).ok());
        let instance = Self::from_component(engine, comp_name, comp, embedded_wit, opts)?;
        Ok((instance, stats))
    }

    fn from_component(
        engine: &Engine,
        component_name: String,
        comp: Component,
        embedded_wit: Option<String>,
        opts: WitPtcLoadOptions,
    ) -> Result<Self> {
        let uses_initial_cwd = component_uses_initial_cwd(engine, &comp);

        let mut linker = Linker::<ChildState>::new(engine);
        link_base_wasi(&mut linker)?;
        wasmtime_wasi_http::p3::add_to_linker(&mut linker)?;
        let pre = linker.instantiate_pre(&comp)?;

        // Parse optional `///` docstrings from embedded custom section and/or explicit `wit_source`
        let mut docs = WitDocIndex::default();
        if let Some(src) = embedded_wit.as_deref() {
            docs.parse_wit_source(src);
        }
        if let Some(src) = opts.wit_source.as_deref() {
            docs.parse_wit_source(src);
        }

        let comp_ty = comp.component_type();
        let mut funcs = Vec::new();
        let mut by_key = HashMap::new();

        for (export_name, ext) in comp_ty.exports(engine) {
            if export_name.starts_with("wasi:") {
                continue;
            }
            let short_name = extract_interface_short_name(export_name);
            if !opts.interface_filter.is_empty()
                && !opts
                    .interface_filter
                    .iter()
                    .any(|f| f == export_name || f == short_name)
            {
                continue;
            }

            let ComponentItem::ComponentInstance(inst_ty) = ext.ty else {
                continue;
            };

            let namespace = opts
                .namespace
                .as_deref()
                .map(kebab_to_snake)
                .unwrap_or_else(|| kebab_to_snake(short_name));
            let ns_desc = docs.interface_doc(short_name).map(str::to_string);

            for (fn_wit_name, fn_ext) in inst_ty.exports(engine) {
                let ComponentItem::ComponentFunc(func_ty) = fn_ext.ty else {
                    continue;
                };

                // Skip functions that use unsupported WIT types (resources, futures, error-context,
                // or streams of non-primitive custom records not supported by Wasmtime 51 StreamAny).
                let raw_params: Vec<(String, Type)> = func_ty
                    .params()
                    .map(|(n, t)| (n.to_string(), t))
                    .collect();
                let raw_results: Vec<Type> = func_ty.results().collect();

                if raw_params.iter().any(|(_, t)| !is_supported_param_type(t))
                    || raw_results.iter().any(|t| !is_supported_result_type(t))
                {
                    continue;
                }

                let fn_snake_name = kebab_to_snake(fn_wit_name);
                let mut param_specs = Vec::with_capacity(raw_params.len());
                let mut param_types = Vec::with_capacity(raw_params.len());
                let mut props = Map::new();
                let mut required = Vec::new();

                for (p_wit, p_ty) in raw_params {
                    let p_snake = kebab_to_snake(&p_wit);
                    let optional = matches!(p_ty, Type::Option(_));
                    let is_binary = is_binary_type(&p_ty);
                    let is_stream = is_stream_type(&p_ty);
                    let schema = wit_type_to_json_schema(&p_ty);
                    if !optional {
                        required.push(Value::String(p_snake.clone()));
                    }
                    props.insert(p_snake.clone(), schema.clone());
                    param_specs.push(WitPtcParamSpec {
                        wit_name: p_wit.clone(),
                        name: p_snake.clone(),
                        optional,
                        is_binary,
                        is_stream,
                        schema,
                    });
                    param_types.push((p_wit, p_snake, p_ty));
                }

                let mut parameters_schema = Map::new();
                parameters_schema.insert("type".to_string(), Value::String("object".to_string()));
                parameters_schema.insert("properties".to_string(), Value::Object(props));
                if !required.is_empty() {
                    parameters_schema.insert("required".to_string(), Value::Array(required));
                }

                let (output_schema, returns_binary, returns_stream) =
                    reflect_return_metadata(&raw_results);

                let description = docs
                    .func_doc(short_name, fn_wit_name)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("WIT function {export_name}.{fn_wit_name}"));

                let spec = WitPtcFuncSpec {
                    interface_name: export_name.to_string(),
                    interface_short_name: short_name.to_string(),
                    namespace: namespace.clone(),
                    namespace_description: ns_desc.clone(),
                    wit_name: fn_wit_name.to_string(),
                    name: fn_snake_name.clone(),
                    description,
                    is_async: func_ty.async_(),
                    params: param_specs,
                    parameters_schema: Value::Object(parameters_schema),
                    output_schema,
                    returns_binary,
                    returns_stream,
                };

                let idx = funcs.len();
                let mut insert_key = |ns: &str, name: &str| {
                    by_key
                        .entry(ns.to_string())
                        .or_insert_with(HashMap::new)
                        .insert(name.to_string(), idx);
                };
                insert_key(export_name, fn_wit_name);
                insert_key(export_name, &fn_snake_name);
                insert_key(short_name, fn_wit_name);
                insert_key(short_name, &fn_snake_name);
                insert_key(&namespace, fn_wit_name);
                insert_key(&namespace, &fn_snake_name);

                funcs.push(Arc::new(ReflectedFuncEntry {
                    spec,
                    param_types,
                    result_types: raw_results,
                }));
            }
        }

        Ok(Self {
            component_name,
            engine: engine.clone(),
            pre,
            uses_initial_cwd,
            funcs,
            by_key,
        })
    }

    /// Logical component name.
    pub fn component_name(&self) -> &str {
        &self.component_name
    }

    /// Return all reflected WIT function specifications exported by this component.
    pub fn functions(&self) -> Vec<&WitPtcFuncSpec> {
        self.funcs.iter().map(|e| &e.spec).collect()
    }

    /// Lookup a reflected function by `(interface_or_namespace, wit_or_snake_name)`.
    pub fn get_function(&self, interface_or_ns: &str, func_name: &str) -> Option<&WitPtcFuncSpec> {
        self.lookup_entry(interface_or_ns, func_name)
            .map(|e| &e.spec)
    }

    fn lookup_entry(
        &self,
        interface_or_ns: &str,
        func_name: &str,
    ) -> Option<&Arc<ReflectedFuncEntry>> {
        self.by_key
            .get(interface_or_ns)
            .and_then(|m| m.get(func_name))
            .and_then(|&idx| self.funcs.get(idx))
    }

    fn build_store(
        &self,
        vfs: SharedVfs,
        default_devices: Arc<VirtualDeviceRegistry>,
        default_memory_limit_bytes: usize,
        memory_budget: Option<Arc<SharedMemoryBudget>>,
        opts: &WitPtcInvokeOptions,
    ) -> (Store<ChildState>, Arc<NetworkBlockTracker>) {
        let network_blocks = Arc::new(NetworkBlockTracker::default());
        let mut wasi_builder = WasiCtx::builder();
        wasi_builder.initial_cwd(&opts.cwd);
        if !opts.env.is_empty() {
            wasi_builder.envs(&opts.env);
        }
        let store = build_child_store(
            &self.engine,
            ChildStoreParams {
                wasi: wasi_builder.build(),
                vfs,
                devices: opts.devices.clone().unwrap_or(default_devices),
                dev_io: ProcessDevIo::default(),
                device_policy: opts.device_policy.clone(),
                cwd: opts.cwd.clone(),
                env: opts.env.clone(),
                max_open_handles: opts.max_open_handles,
                single_root_preopen: self.uses_initial_cwd,
                network_policy: opts
                    .network_policy
                    .clone()
                    .unwrap_or_else(|| crate::net::policy::legacy_network_policy(opts.allow_network)),
                network_blocks: Arc::clone(&network_blocks),
                memory_limit_bytes: opts
                    .memory_limit_bytes
                    .unwrap_or(default_memory_limit_bytes),
                memory_budget,
            },
        );
        (store, network_blocks)
    }

    fn require_entry(
        &self,
        interface_or_ns: &str,
        func_name: &str,
    ) -> Result<Arc<ReflectedFuncEntry>> {
        self.lookup_entry(interface_or_ns, func_name)
            .map(Arc::clone)
            .ok_or_else(|| {
                wasmtime::format_err!(
                    "WIT function '{interface_or_ns}.{func_name}' not found in component '{}'",
                    self.component_name
                )
            })
    }

    async fn resolve_export_func(
        &self,
        store: &mut Store<ChildState>,
        entry: &ReflectedFuncEntry,
    ) -> Result<wasmtime::component::Func> {
        let instance = self.pre.instantiate_async(&mut *store).await?;
        let iface_idx = instance
            .get_export_index(&mut *store, None, &entry.spec.interface_name)
            .ok_or_else(|| {
                wasmtime::format_err!("export interface '{}' missing", entry.spec.interface_name)
            })?;
        let func_idx = instance
            .get_export_index(&mut *store, Some(&iface_idx), &entry.spec.wit_name)
            .ok_or_else(|| {
                wasmtime::format_err!(
                    "export function '{}.{}' missing",
                    entry.spec.interface_name,
                    entry.spec.wit_name
                )
            })?;
        instance
            .get_func(&mut *store, func_idx)
            .ok_or_else(|| wasmtime::format_err!("failed to resolve component func handle"))
    }

    async fn run_entry<R, F, Fut>(
        &self,
        vfs: SharedVfs,
        default_devices: Arc<VirtualDeviceRegistry>,
        default_memory_limit_bytes: usize,
        memory_budget: Option<Arc<SharedMemoryBudget>>,
        interface_or_ns: &str,
        func_name: &str,
        opts: &WitPtcInvokeOptions,
        call: F,
    ) -> Result<(TimedOutcome<R>, f64, usize, Vec<String>)>
    where
        F: FnOnce(Store<ChildState>, wasmtime::component::Func, Arc<ReflectedFuncEntry>) -> Fut,
        Fut: std::future::Future<Output = Result<R>>,
    {
        let entry = self.require_entry(interface_or_ns, func_name)?;
        let started = Instant::now();
        let (mut store, network_blocks) = self.build_store(
            vfs,
            default_devices,
            default_memory_limit_bytes,
            memory_budget,
            opts,
        );
        let timeout_dur = opts.timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
        let exec_fut = async move {
            let func = self.resolve_export_func(&mut store, &entry).await?;
            call(store, func, entry).await
        };
        let outcome =
            run_with_timeout_and_abort(exec_fut, timeout_dur, opts.abort_handle.as_ref()).await;
        let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
        let (network_blocked_count, network_blocked_targets) = network_blocks.snapshot();
        Ok((outcome, duration_ms, network_blocked_count, network_blocked_targets))
    }

    /// Invoke a reflected WIT function using JSON arguments + optional binary input.
    ///
    /// Automatically converts JSON/binary inputs to Wasmtime [`Val`] (using zero-boxing
    /// `StreamReader<u8>` / `StreamReader<String>` for `stream<T>` parameters), runs inside
    /// `store.run_concurrent(...)`, drains any returned `stream<u8>` / `stream<string>`,
    /// and unwraps `result<T, E>` into `WitPtcInvokeOutput { ok, value, error, ... }`.
    pub async fn invoke(
        &self,
        vfs: SharedVfs,
        default_devices: Arc<VirtualDeviceRegistry>,
        default_memory_limit_bytes: usize,
        memory_budget: Option<Arc<SharedMemoryBudget>>,
        interface_or_ns: &str,
        func_name: &str,
        args: &Value,
        mut opts: WitPtcInvokeOptions,
    ) -> Result<WitPtcInvokeOutput> {
        let max_stream_bytes = opts.max_stream_bytes;
        let binary_input = opts.binary_input.take();
        let timeout_ms = opts.timeout_ms.unwrap_or(0);

        let (outcome, duration_ms, network_blocked_count, network_blocked_targets) = self
            .run_entry(
                vfs,
                default_devices,
                default_memory_limit_bytes,
                memory_budget,
                interface_or_ns,
                func_name,
                &opts,
                |mut store, func, entry| async move {
                    let mut unused_binary = binary_input;
                    let mut params = Vec::with_capacity(entry.param_types.len());
                    for (wit_name, snake_name, ty) in &entry.param_types {
                        let raw_arg = lookup_json_arg(args, wit_name, snake_name);
                        let val = json_to_wit_val(&mut store, raw_arg, ty, &mut unused_binary)
                            .map_err(|e| wasmtime::format_err!("parameter '{snake_name}': {e}"))?;
                        params.push(val);
                    }

                    let mut results = vec![Val::Bool(false); entry.result_types.len()];
                    let entry_for_res = Arc::clone(&entry);

                    store
                        .run_concurrent(async move |accessor| -> Result<(bool, Option<WitPtcValue>, Option<String>)> {
                            func.call_concurrent(accessor, &params, &mut results).await?;
                            let Some(primary_val) = results.into_iter().next() else {
                                return Ok((true, Some(WitPtcValue::Json(Value::Null)), None));
                            };
                            convert_wit_result(
                                accessor,
                                primary_val,
                                &entry_for_res.result_types[0],
                                max_stream_bytes,
                            )
                            .await
                        })
                        .await?
                },
            )
            .await?;

        Ok(match outcome {
            TimedOutcome::Aborted => WitPtcInvokeOutput::err(
                "WIT PTC invocation aborted",
                duration_ms,
                false,
                true,
                network_blocked_count,
                network_blocked_targets,
            ),
            TimedOutcome::TimedOut => WitPtcInvokeOutput::err(
                format!("WIT PTC invocation timed out after {timeout_ms}ms"),
                duration_ms,
                true,
                false,
                network_blocked_count,
                network_blocked_targets,
            ),
            TimedOutcome::Completed(Ok((ok, value, error))) => WitPtcInvokeOutput {
                ok,
                value,
                error,
                duration_ms,
                timed_out: false,
                aborted: false,
                network_blocked_count,
                network_blocked_targets,
            },
            TimedOutcome::Completed(Err(e)) => WitPtcInvokeOutput::err(
                e.to_string(),
                duration_ms,
                false,
                false,
                network_blocked_count,
                network_blocked_targets,
            ),
        })
    }

    /// Zero-JSON raw [`Val`]-in / [`Val`]-out invocation fast path for direct Core Sandbox QuickJS/Monty
    /// integration (bypasses `serde_json::Value` completely).
    pub async fn invoke_raw_vals(
        &self,
        vfs: SharedVfs,
        default_devices: Arc<VirtualDeviceRegistry>,
        default_memory_limit_bytes: usize,
        memory_budget: Option<Arc<SharedMemoryBudget>>,
        interface_or_ns: &str,
        func_name: &str,
        params: Vec<Val>,
        opts: WitPtcInvokeOptions,
    ) -> Result<WitPtcRawValOutput> {
        let (outcome, duration_ms, network_blocked_count, network_blocked_targets) = self
            .run_entry(
                vfs,
                default_devices,
                default_memory_limit_bytes,
                memory_budget,
                interface_or_ns,
                func_name,
                &opts,
                |mut store, func, entry| async move {
                    let mut results = vec![Val::Bool(false); entry.result_types.len()];
                    func.call_async(&mut store, &params, &mut results).await?;
                    Ok(results)
                },
            )
            .await?;

        let (results, timed_out, aborted) = match outcome {
            TimedOutcome::Completed(res) => (res?, false, false),
            TimedOutcome::TimedOut => (Vec::new(), true, false),
            TimedOutcome::Aborted => (Vec::new(), false, true),
        };

        Ok(WitPtcRawValOutput {
            results,
            duration_ms,
            timed_out,
            aborted,
            network_blocked_count,
            network_blocked_targets,
        })
    }
}

// --- Zero-boxing WASI 0.3 Stream Consumers ---

struct CollectConsumer<T> {
    items: Arc<Mutex<Vec<T>>>,
    limit: usize,
    done: Option<oneshot::Sender<()>>,
}

impl<T> Drop for CollectConsumer<T> {
    fn drop(&mut self) {
        if let Some(tx) = self.done.take() {
            let _ = tx.send(());
        }
    }
}

impl<D> StreamConsumer<D> for CollectConsumer<u8> {
    type Item = u8;

    fn poll_consume(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        store: StoreContextMut<D>,
        src: Source<Self::Item>,
        _finish: bool,
    ) -> Poll<Result<StreamResult>> {
        let mut direct = src.as_direct(store);
        let chunk = direct.remaining()?;
        let n = chunk.len();
        let mut exceeded = false;
        if n > 0 {
            if let Ok(mut guard) = self.items.lock() {
                let avail = self.limit.saturating_sub(guard.len());
                let take = n.min(avail);
                if take > 0 {
                    guard.extend_from_slice(&chunk[..take]);
                }
                if n > avail {
                    exceeded = true;
                }
            }
            direct.mark_read(n);
        }
        Poll::Ready(Ok(if exceeded {
            StreamResult::Dropped
        } else {
            StreamResult::Completed
        }))
    }
}

macro_rules! impl_collect_consumer {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl<D> StreamConsumer<D> for CollectConsumer<$ty> {
                type Item = $ty;

                fn poll_consume(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                    store: StoreContextMut<D>,
                    mut src: Source<Self::Item>,
                    _finish: bool,
                ) -> Poll<Result<StreamResult>> {
                    let mut batch: Vec<$ty> = Vec::with_capacity(64);
                    src.read(store, &mut batch)?;
                    let mut exceeded = false;
                    if !batch.is_empty()
                        && let Ok(mut guard) = self.items.lock()
                    {
                        let avail = self.limit.saturating_sub(guard.len());
                        if batch.len() > avail {
                            exceeded = true;
                        }
                        guard.extend(batch.into_iter().take(avail));
                    }
                    Poll::Ready(Ok(if exceeded {
                        StreamResult::Dropped
                    } else {
                        StreamResult::Completed
                    }))
                }
            }
        )+
    };
}

impl_collect_consumer!(
    String,
    Vec<String>,
    Vec<u8>,
    bool,
    i8,
    i16,
    i32,
    i64,
    u16,
    u32,
    u64,
    f32,
    f64,
);

async fn collect_stream<T>(
    accessor: &wasmtime::component::Accessor<ChildState>,
    stream_any: StreamAny,
    limit: usize,
) -> Result<Vec<T>>
where
    T: wasmtime::component::Lift + Send + 'static,
    CollectConsumer<T>: StreamConsumer<ChildState, Item = T>,
{
    let reader = stream_any.try_into_stream_reader::<T>()?;
    let items = Arc::new(Mutex::new(Vec::new()));
    let (tx, rx) = oneshot::channel();
    let consumer = CollectConsumer {
        items: Arc::clone(&items),
        limit,
        done: Some(tx),
    };
    accessor.with(|mut s| reader.pipe(&mut s, consumer))?;
    let _ = rx.await;
    Ok(std::mem::take(&mut *crate::lock_or_recover(&items)))
}

async fn drain_stream_any(
    accessor: &wasmtime::component::Accessor<ChildState>,
    stream_any: StreamAny,
    elem_ty: Option<&Type>,
    max_bytes: usize,
) -> Result<WitPtcValue> {
    match elem_ty {
        Some(Type::U8) => Ok(WitPtcValue::Binary(
            collect_stream::<u8>(accessor, stream_any, max_bytes).await?,
        )),
        Some(Type::String) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<String>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(Value::String)
                .collect(),
        ))),
        Some(Type::List(l)) if matches!(l.ty(), Type::String) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<Vec<String>>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(|row| Value::Array(row.into_iter().map(Value::String).collect()))
                .collect(),
        ))),
        Some(Type::List(l)) if matches!(l.ty(), Type::U8) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<Vec<u8>>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(|chunk| Value::String(base64::engine::general_purpose::STANDARD.encode(chunk)))
                .collect(),
        ))),
        Some(Type::Bool) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<bool>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(Value::Bool)
                .collect(),
        ))),
        Some(Type::S8) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<i8>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(Value::from)
                .collect(),
        ))),
        Some(Type::S16) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<i16>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(Value::from)
                .collect(),
        ))),
        Some(Type::S32) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<i32>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(Value::from)
                .collect(),
        ))),
        Some(Type::S64) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<i64>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(Value::from)
                .collect(),
        ))),
        Some(Type::U16) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<u16>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(Value::from)
                .collect(),
        ))),
        Some(Type::U32) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<u32>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(Value::from)
                .collect(),
        ))),
        Some(Type::U64) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<u64>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(Value::from)
                .collect(),
        ))),
        Some(Type::Float32) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<f32>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(|f| f64_to_json(f as f64))
                .collect(),
        ))),
        Some(Type::Float64) => Ok(WitPtcValue::Json(Value::Array(
            collect_stream::<f64>(accessor, stream_any, DEFAULT_MAX_STREAM_ITEMS)
                .await?
                .into_iter()
                .map(f64_to_json)
                .collect(),
        ))),
        other => Err(wasmtime::format_err!(
            "unsupported dynamic stream element type: {other:?}"
        )),
    }
}

async fn convert_wit_result(
    accessor: &wasmtime::component::Accessor<ChildState>,
    val: Val,
    ty: &Type,
    max_stream_bytes: usize,
) -> Result<(bool, Option<WitPtcValue>, Option<String>)> {
    match (val, ty) {
        (Val::Result(Ok(Some(ok_val))), Type::Result(res_ty)) => {
            let ok_ty = res_ty.ok();
            let v = convert_wit_value(accessor, *ok_val, ok_ty.as_ref(), max_stream_bytes).await?;
            Ok((true, Some(v), None))
        }
        (Val::Result(Ok(None)), Type::Result(_)) => {
            Ok((true, Some(WitPtcValue::Json(Value::Null)), None))
        }
        (Val::Result(Err(Some(err_val))), Type::Result(_)) => {
            Ok((false, None, Some(format_wit_error_val(*err_val))))
        }
        (Val::Result(Err(None)), Type::Result(_)) => {
            Ok((false, None, Some("WIT function returned Err(())".to_string())))
        }
        (other_val, other_ty) => {
            let v =
                convert_wit_value(accessor, other_val, Some(other_ty), max_stream_bytes).await?;
            Ok((true, Some(v), None))
        }
    }
}

async fn convert_wit_value(
    accessor: &wasmtime::component::Accessor<ChildState>,
    val: Val,
    ty: Option<&Type>,
    max_stream_bytes: usize,
) -> Result<WitPtcValue> {
    match val {
        Val::String(s) => Ok(WitPtcValue::Text(s)),
        Val::Stream(stream_any) => {
            let elem_ty = match ty {
                Some(Type::Stream(st)) => st.ty(),
                _ => None,
            };
            drain_stream_any(accessor, stream_any, elem_ty.as_ref(), max_stream_bytes).await
        }
        Val::List(items) if matches!(ty, Some(Type::List(l)) if matches!(l.ty(), Type::U8)) => {
            let bytes: Vec<u8> = items
                .into_iter()
                .map(|v| match v {
                    Val::U8(b) => b,
                    _ => 0,
                })
                .collect();
            Ok(WitPtcValue::Binary(bytes))
        }
        other => Ok(WitPtcValue::Json(wit_val_to_json(other))),
    }
}

fn format_wit_error_val(val: Val) -> String {
    match val {
        Val::String(s) => s,
        other => wit_val_to_json(other).to_string(),
    }
}

fn f64_to_json(f: f64) -> Value {
    serde_json::Number::from_f64(f)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

/// Convert a Wasmtime [`Val`] into a structured [`serde_json::Value`] (`kebab-case` record keys
/// normalized to `snake_case` for ergonomic JS/Python access).
pub fn wit_val_to_json(val: Val) -> Value {
    match val {
        Val::Bool(b) => Value::Bool(b),
        Val::S8(n) => n.into(),
        Val::U8(n) => n.into(),
        Val::S16(n) => n.into(),
        Val::U16(n) => n.into(),
        Val::S32(n) => n.into(),
        Val::U32(n) => n.into(),
        Val::S64(n) => n.into(),
        Val::U64(n) => n.into(),
        Val::Float32(f) => f64_to_json(f as f64),
        Val::Float64(f) => f64_to_json(f),
        Val::Char(c) => Value::String(c.to_string()),
        Val::String(s) | Val::Enum(s) => Value::String(s),
        Val::List(items) | Val::Tuple(items) | Val::FixedLengthList(items) => {
            Value::Array(items.into_iter().map(wit_val_to_json).collect())
        }
        Val::Record(fields) => Value::Object(
            fields
                .into_iter()
                .map(|(k, v)| (kebab_to_snake(&k), wit_val_to_json(v)))
                .collect(),
        ),
        Val::Map(entries) => Value::Object(
            entries
                .into_iter()
                .map(|(k, v)| {
                    let key = match k {
                        Val::String(s) => s,
                        other => wit_val_to_json(other).to_string(),
                    };
                    (key, wit_val_to_json(v))
                })
                .collect(),
        ),
        Val::Flags(flags) => Value::Array(flags.into_iter().map(Value::String).collect()),
        Val::Option(Some(inner)) | Val::Result(Ok(Some(inner))) => wit_val_to_json(*inner),
        Val::Option(None) | Val::Result(Ok(None)) => Value::Null,
        Val::Variant(tag, payload) => {
            let mut map = Map::new();
            map.insert("tag".to_string(), Value::String(tag));
            if let Some(p) = payload {
                map.insert("value".to_string(), wit_val_to_json(*p));
            }
            Value::Object(map)
        }
        Val::Result(Err(Some(e))) => {
            let mut map = Map::new();
            map.insert("error".to_string(), wit_val_to_json(*e));
            Value::Object(map)
        }
        Val::Result(Err(None)) => Value::Bool(false),
        Val::Resource(_) | Val::Future(_) | Val::Stream(_) | Val::ErrorContext(_) => Value::Null,
    }
}

fn lookup_json_arg<'a>(args: &'a Value, wit_name: &str, snake_name: &str) -> Option<&'a Value> {
    let obj = args.as_object()?;
    if let Some(v) = obj.get(snake_name) {
        return Some(v);
    }
    if let Some(v) = obj.get(wit_name) {
        return Some(v);
    }
    let camel = kebab_to_camel(wit_name);
    obj.get(&camel)
}

fn extract_binary_from_json_or_slot(
    raw: Option<&Value>,
    binary_slot: &mut Option<Vec<u8>>,
) -> Result<Vec<u8>, String> {
    if let Some(bytes) = binary_slot.take() {
        if raw.is_none() || matches!(raw, Some(Value::Null)) {
            return Ok(bytes);
        }
        // Put back if explicit JSON value was provided
        *binary_slot = Some(bytes);
    }
    match raw {
        Some(Value::String(b64)) => base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| format!("expected base64 string or binary_input: {e}")),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let n = item
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or_else(|| "byte array items must be integers 0..=255".to_string())?;
                out.push(n);
            }
            Ok(out)
        }
        _ => Err("missing binary bytes (provide binary_input, base64 string, or byte array)".into()),
    }
}

fn wrap_stream<T>(
    store: &mut Store<ChildState>,
    items: Vec<T>,
    label: &str,
) -> Result<Val, String>
where
    T: wasmtime::component::Lower + wasmtime::component::Lift + Send + Sync + 'static,
    Vec<T>: wasmtime::component::StreamProducer<ChildState, Item = T>,
{
    let reader = StreamReader::new(&mut *store, items)
        .map_err(|e| format!("create {label}: {e}"))?;
    StreamAny::try_from_stream_reader(&mut *store, reader)
        .map(Val::Stream)
        .map_err(|e| format!("wrap {label}: {e}"))
}

fn json_to_wit_val(
    store: &mut Store<ChildState>,
    raw: Option<&Value>,
    ty: &Type,
    binary_slot: &mut Option<Vec<u8>>,
) -> Result<Val, String> {
    if let Type::Option(inner) = ty {
        if raw.is_none() || matches!(raw, Some(Value::Null)) {
            if is_binary_type(&inner.ty()) && binary_slot.is_some() {
                let val = json_to_wit_val(store, None, &inner.ty(), binary_slot)?;
                return Ok(Val::Option(Some(Box::new(val))));
            }
            return Ok(Val::Option(None));
        }
        let val = json_to_wit_val(store, raw, &inner.ty(), binary_slot)?;
        return Ok(Val::Option(Some(Box::new(val))));
    }

    if let Type::Stream(st) = ty {
        return match st.ty() {
            Some(Type::U8) => {
                let bytes = extract_binary_from_json_or_slot(raw, binary_slot)?;
                wrap_stream(store, bytes, "stream<u8>")
            }
            Some(Type::String) => {
                let arr = raw
                    .and_then(Value::as_array)
                    .ok_or_else(|| "expected string array for stream<string>".to_string())?;
                let items: Vec<String> = arr
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .ok_or_else(|| "expected string item in stream<string>".to_string())
                    })
                    .collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<string>")
            }
            Some(Type::List(l)) if matches!(l.ty(), Type::String) => {
                let arr = raw
                    .and_then(Value::as_array)
                    .ok_or_else(|| "expected array of string arrays for stream<list<string>>".to_string())?;
                let items: Vec<Vec<String>> = arr
                    .iter()
                    .map(|row| {
                        let row_arr = row.as_array().ok_or_else(|| {
                            "expected string array item in stream<list<string>>".to_string()
                        })?;
                        row_arr
                            .iter()
                            .map(|cell| {
                                cell.as_str().map(str::to_string).ok_or_else(|| {
                                    "expected string cell in stream<list<string>>".to_string()
                                })
                            })
                            .collect::<Result<Vec<String>, _>>()
                    })
                    .collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<list<string>>")
            }
            Some(Type::List(l)) if matches!(l.ty(), Type::U8) => {
                let arr = raw
                    .and_then(Value::as_array)
                    .ok_or_else(|| "expected array of binary items for stream<list<u8>>".to_string())?;
                let mut empty_slot = None;
                let items: Vec<Vec<u8>> = arr
                    .iter()
                    .map(|v| extract_binary_from_json_or_slot(Some(v), &mut empty_slot))
                    .collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<list<u8>>")
            }
            Some(Type::Bool) => {
                let arr = raw
                    .and_then(Value::as_array)
                    .ok_or_else(|| "expected boolean array for stream<bool>".to_string())?;
                let items: Vec<bool> = arr
                    .iter()
                    .map(|v| v.as_bool().ok_or_else(|| "expected bool item".to_string()))
                    .collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<bool>")
            }
            Some(Type::S8) => {
                let arr = raw.and_then(Value::as_array).ok_or_else(|| "expected integer array".to_string())?;
                let items: Vec<i8> = arr.iter().map(parse_int).collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<s8>")
            }
            Some(Type::S16) => {
                let arr = raw.and_then(Value::as_array).ok_or_else(|| "expected integer array".to_string())?;
                let items: Vec<i16> = arr.iter().map(parse_int).collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<s16>")
            }
            Some(Type::S32) => {
                let arr = raw.and_then(Value::as_array).ok_or_else(|| "expected integer array".to_string())?;
                let items: Vec<i32> = arr.iter().map(parse_int).collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<s32>")
            }
            Some(Type::S64) => {
                let arr = raw.and_then(Value::as_array).ok_or_else(|| "expected integer array".to_string())?;
                let items: Vec<i64> = arr.iter().map(parse_int).collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<s64>")
            }
            Some(Type::U16) => {
                let arr = raw.and_then(Value::as_array).ok_or_else(|| "expected unsigned integer array".to_string())?;
                let items: Vec<u16> = arr.iter().map(parse_uint).collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<u16>")
            }
            Some(Type::U32) => {
                let arr = raw.and_then(Value::as_array).ok_or_else(|| "expected unsigned integer array".to_string())?;
                let items: Vec<u32> = arr.iter().map(parse_uint).collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<u32>")
            }
            Some(Type::U64) => {
                let arr = raw.and_then(Value::as_array).ok_or_else(|| "expected unsigned integer array".to_string())?;
                let items: Vec<u64> = arr.iter().map(parse_uint).collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<u64>")
            }
            Some(Type::Float32) => {
                let arr = raw.and_then(Value::as_array).ok_or_else(|| "expected number array".to_string())?;
                let items: Vec<f32> = arr
                    .iter()
                    .map(|v| v.as_f64().map(|f| f as f32).ok_or_else(|| "expected number".to_string()))
                    .collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<f32>")
            }
            Some(Type::Float64) => {
                let arr = raw.and_then(Value::as_array).ok_or_else(|| "expected number array".to_string())?;
                let items: Vec<f64> = arr
                    .iter()
                    .map(|v| v.as_f64().ok_or_else(|| "expected number".to_string()))
                    .collect::<Result<_, _>>()?;
                wrap_stream(store, items, "stream<f64>")
            }
            other => Err(format!("unsupported stream parameter element type {other:?}")),
        };
    }

    if let Type::List(l) = ty
        && matches!(l.ty(), Type::U8)
    {
        let bytes = extract_binary_from_json_or_slot(raw, binary_slot)?;
        return Ok(Val::List(bytes.into_iter().map(Val::U8).collect()));
    }

    let val = raw.ok_or_else(|| "missing required argument".to_string())?;

    match ty {
        Type::Bool => val
            .as_bool()
            .map(Val::Bool)
            .ok_or_else(|| "expected boolean".to_string()),
        Type::S8 => parse_int(val).map(Val::S8),
        Type::S16 => parse_int(val).map(Val::S16),
        Type::S32 => parse_int(val).map(Val::S32),
        Type::S64 => parse_int(val).map(Val::S64),
        Type::U8 => parse_uint(val).map(Val::U8),
        Type::U16 => parse_uint(val).map(Val::U16),
        Type::U32 => parse_uint(val).map(Val::U32),
        Type::U64 => parse_uint(val).map(Val::U64),
        Type::Float32 => val
            .as_f64()
            .map(|f| Val::Float32(f as f32))
            .ok_or_else(|| "expected number".to_string()),
        Type::Float64 => val
            .as_f64()
            .map(Val::Float64)
            .ok_or_else(|| "expected number".to_string()),
        Type::Char => {
            let s = val.as_str().ok_or_else(|| "expected char string".to_string())?;
            let mut chars = s.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) => Ok(Val::Char(c)),
                _ => Err("expected single Unicode character".to_string()),
            }
        }
        Type::String => val
            .as_str()
            .map(|s| Val::String(s.to_string()))
            .ok_or_else(|| "expected string".to_string()),
        Type::List(l) => {
            let arr = val.as_array().ok_or_else(|| "expected array".to_string())?;
            let elem_ty = l.ty();
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(json_to_wit_val(store, Some(item), &elem_ty, binary_slot)?);
            }
            Ok(Val::List(out))
        }
        Type::FixedLengthList(fl) => {
            let expected_len = fl.len() as usize;
            let elem_ty = fl.ty();
            if matches!(elem_ty, Type::U8) && val.is_string() {
                let bytes = extract_binary_from_json_or_slot(Some(val), binary_slot)?;
                if bytes.len() != expected_len {
                    return Err(format!(
                        "expected fixed-length byte list of length {expected_len}, got {}",
                        bytes.len()
                    ));
                }
                return Ok(Val::FixedLengthList(bytes.into_iter().map(Val::U8).collect()));
            }
            let arr = val
                .as_array()
                .ok_or_else(|| "expected array for fixed-length list".to_string())?;
            if arr.len() != expected_len {
                return Err(format!(
                    "expected fixed-length list of length {expected_len}, got {}",
                    arr.len()
                ));
            }
            let mut out = Vec::with_capacity(expected_len);
            for item in arr {
                out.push(json_to_wit_val(store, Some(item), &elem_ty, binary_slot)?);
            }
            Ok(Val::FixedLengthList(out))
        }
        Type::Tuple(t) => {
            let arr = val.as_array().ok_or_else(|| "expected tuple array".to_string())?;
            let types: Vec<Type> = t.types().collect();
            if arr.len() != types.len() {
                return Err(format!(
                    "expected tuple of length {}, got {}",
                    types.len(),
                    arr.len()
                ));
            }
            let mut out = Vec::with_capacity(types.len());
            for (item, item_ty) in arr.iter().zip(types.iter()) {
                out.push(json_to_wit_val(store, Some(item), item_ty, binary_slot)?);
            }
            Ok(Val::Tuple(out))
        }
        Type::Record(r) => {
            if !val.is_object() {
                return Err("expected object for WIT record".to_string());
            }
            let mut fields = Vec::new();
            for f in r.fields() {
                let snake = kebab_to_snake(f.name);
                let f_val = lookup_json_arg(val, f.name, &snake);
                let converted = json_to_wit_val(store, f_val, &f.ty, binary_slot)
                    .map_err(|e| format!("field '{}': {e}", f.name))?;
                fields.push((f.name.to_string(), converted));
            }
            Ok(Val::Record(fields))
        }
        Type::Enum(e) => {
            let s = val.as_str().ok_or_else(|| "expected enum string".to_string())?;
            if e.names().any(|n| n == s) {
                Ok(Val::Enum(s.to_string()))
            } else {
                let valid: Vec<&str> = e.names().collect();
                Err(format!("invalid enum value '{s}' (expected one of: {})", valid.join(", ")))
            }
        }
        Type::Flags(fl) => {
            let arr = val.as_array().ok_or_else(|| "expected array of flag names".to_string())?;
            let mut names = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| "flag entries must be strings".to_string())?;
                if !fl.names().any(|n| n == s) {
                    return Err(format!("unknown flag '{s}'"));
                }
                names.push(s.to_string());
            }
            Ok(Val::Flags(names))
        }
        Type::Variant(var) => {
            let (tag, payload_json) = match val {
                Value::String(s) => (s.as_str(), None),
                Value::Object(map) => {
                    let t = map
                        .get("tag")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "variant object requires string field 'tag'".to_string())?;
                    (t, map.get("value"))
                }
                _ => return Err("expected variant string or { tag, value } object".to_string()),
            };
            let case = var
                .cases()
                .find(|c| c.name == tag)
                .ok_or_else(|| format!("unknown variant case '{tag}'"))?;
            let payload_val = match case.ty {
                Some(ref pty) => {
                    Some(Box::new(json_to_wit_val(store, payload_json, pty, binary_slot)?))
                }
                None => None,
            };
            Ok(Val::Variant(tag.to_string(), payload_val))
        }
        Type::Map(m) => {
            let obj = val.as_object().ok_or_else(|| "expected object for WIT map".to_string())?;
            let key_ty = m.key();
            let val_ty = m.value();
            let mut out = Vec::with_capacity(obj.len());
            for (k, v) in obj {
                let key_json = parse_map_key_json(k, &key_ty)?;
                let kv = json_to_wit_val(store, Some(&key_json), &key_ty, binary_slot)?;
                let vv = json_to_wit_val(store, Some(v), &val_ty, binary_slot)?;
                out.push((kv, vv));
            }
            Ok(Val::Map(out))
        }
        other => Err(format!("unsupported WIT parameter type {other:?}")),
    }
}

fn parse_map_key_json(key: &str, key_ty: &Type) -> Result<Value, String> {
    match key_ty {
        Type::String | Type::Char | Type::Enum(_) => Ok(Value::String(key.to_string())),
        Type::Bool => match key {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err(format!("invalid boolean map key '{key}'")),
        },
        Type::S8 | Type::S16 | Type::S32 | Type::S64 => key
            .parse::<i64>()
            .map(Value::from)
            .map_err(|_| format!("invalid signed integer map key '{key}'")),
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => key
            .parse::<u64>()
            .map(Value::from)
            .map_err(|_| format!("invalid unsigned integer map key '{key}'")),
        Type::Float32 | Type::Float64 => {
            let f = key
                .parse::<f64>()
                .map_err(|_| format!("invalid float map key '{key}'"))?;
            serde_json::Number::from_f64(f)
                .map(Value::Number)
                .ok_or_else(|| format!("non-finite float map key '{key}'"))
        }
        _ => serde_json::from_str::<Value>(key).or_else(|_| Ok(Value::String(key.to_string()))),
    }
}

fn parse_int<T: TryFrom<i64>>(val: &Value) -> Result<T, String> {
    let n = val
        .as_i64()
        .or_else(|| {
            val.as_f64()
                .filter(|f| f.fract() == 0.0 && *f >= i64::MIN as f64 && *f <= i64::MAX as f64)
                .map(|f| f as i64)
        })
        .ok_or_else(|| "expected integer".to_string())?;
    T::try_from(n).map_err(|_| format!("integer {n} out of range"))
}

fn parse_uint<T: TryFrom<u64>>(val: &Value) -> Result<T, String> {
    let n = val
        .as_u64()
        .or_else(|| {
            val.as_f64()
                .filter(|f| f.fract() == 0.0 && *f >= 0.0 && *f <= u64::MAX as f64)
                .map(|f| f as u64)
        })
        .ok_or_else(|| "expected non-negative integer".to_string())?;
    T::try_from(n).map_err(|_| format!("integer {n} out of range"))
}

// --- WIT Type -> JSON Schema Reflection ---

fn is_supported_param_type(ty: &Type) -> bool {
    match ty {
        Type::Bool
        | Type::S8
        | Type::U8
        | Type::S16
        | Type::U16
        | Type::S32
        | Type::U32
        | Type::S64
        | Type::U64
        | Type::Float32
        | Type::Float64
        | Type::Char
        | Type::String
        | Type::Enum(_)
        | Type::Flags(_) => true,
        Type::List(l) => is_supported_param_type(&l.ty()),
        Type::FixedLengthList(l) => is_supported_param_type(&l.ty()),
        Type::Option(o) => is_supported_param_type(&o.ty()),
        Type::Tuple(t) => t.types().all(|inner| is_supported_param_type(&inner)),
        Type::Record(r) => r.fields().all(|f| is_supported_param_type(&f.ty)),
        Type::Variant(v) => v
            .cases()
            .all(|c| c.ty.as_ref().is_none_or(is_supported_param_type)),
        Type::Map(m) => is_supported_param_type(&m.key()) && is_supported_param_type(&m.value()),
        Type::Stream(st) => st.ty().as_ref().is_some_and(is_supported_stream_elem_type),
        Type::Result(_) | Type::Own(_) | Type::Borrow(_) | Type::Future(_) | Type::ErrorContext => {
            false
        }
    }
}

fn is_supported_stream_elem_type(ty: &Type) -> bool {
    match ty {
        Type::Bool
        | Type::S8
        | Type::U8
        | Type::S16
        | Type::U16
        | Type::S32
        | Type::U32
        | Type::S64
        | Type::U64
        | Type::Float32
        | Type::Float64
        | Type::String => true,
        Type::List(l) => matches!(l.ty(), Type::U8 | Type::String),
        _ => false,
    }
}

fn is_supported_result_type(ty: &Type) -> bool {
    match ty {
        Type::Result(r) => {
            r.ok().as_ref().is_none_or(is_supported_result_type)
                && r.err().as_ref().is_none_or(is_supported_param_type)
        }
        other => is_supported_param_type(other),
    }
}

fn is_binary_type(ty: &Type) -> bool {
    match ty {
        Type::List(l) => matches!(l.ty(), Type::U8),
        Type::Stream(st) => matches!(st.ty(), Some(Type::U8)),
        Type::Option(o) => is_binary_type(&o.ty()),
        Type::Result(r) => r.ok().as_ref().is_some_and(is_binary_type),
        _ => false,
    }
}

fn is_stream_type(ty: &Type) -> bool {
    match ty {
        Type::Stream(_) => true,
        Type::Option(o) => is_stream_type(&o.ty()),
        Type::Result(r) => r.ok().as_ref().is_some_and(is_stream_type),
        _ => false,
    }
}

fn reflect_return_metadata(results: &[Type]) -> (Option<Value>, bool, bool) {
    let Some(first) = results.first() else {
        return (None, false, false);
    };
    let returns_binary = is_binary_type(first);
    let returns_stream = is_stream_type(first);
    let unwrapped = match first {
        Type::Result(r) => r.ok(),
        other => Some(other.clone()),
    };
    let output_schema = unwrapped.as_ref().map(wit_type_to_json_schema);
    (output_schema, returns_binary, returns_stream)
}

/// Convert a Wasmtime WIT [`Type`] recursively into a standard JSON Schema [`Value`].
pub fn wit_type_to_json_schema(ty: &Type) -> Value {
    match ty {
        Type::Bool => serde_json::json!({ "type": "boolean" }),
        Type::S8 | Type::S16 | Type::S32 | Type::S64 => serde_json::json!({ "type": "integer" }),
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
            serde_json::json!({ "type": "integer", "minimum": 0 })
        }
        Type::Float32 | Type::Float64 => serde_json::json!({ "type": "number" }),
        Type::Char | Type::String => serde_json::json!({ "type": "string" }),
        Type::List(l) if matches!(l.ty(), Type::U8) => {
            serde_json::json!({ "type": "string", "contentEncoding": "base64", "description": "Binary bytes (pass via binaryInput or base64)" })
        }
        Type::Stream(st) if matches!(st.ty(), Some(Type::U8)) => {
            serde_json::json!({ "type": "string", "contentEncoding": "base64", "description": "Binary stream bytes (pass via binaryInput or base64)" })
        }
        Type::Stream(st) => match st.ty() {
            Some(elem) => serde_json::json!({
                "type": "array",
                "items": wit_type_to_json_schema(&elem)
            }),
            None => serde_json::json!({ "type": "array" }),
        },
        Type::List(l) => serde_json::json!({
            "type": "array",
            "items": wit_type_to_json_schema(&l.ty())
        }),
        Type::FixedLengthList(l) => serde_json::json!({
            "type": "array",
            "items": wit_type_to_json_schema(&l.ty())
        }),
        Type::Tuple(t) => serde_json::json!({
            "type": "array",
            "prefixItems": t.types().map(|x| wit_type_to_json_schema(&x)).collect::<Vec<_>>()
        }),
        Type::Option(o) => wit_type_to_json_schema(&o.ty()),
        Type::Enum(e) => serde_json::json!({
            "type": "string",
            "enum": e.names().map(|n| Value::String(n.to_string())).collect::<Vec<_>>()
        }),
        Type::Flags(fl) => serde_json::json!({
            "type": "array",
            "items": {
                "type": "string",
                "enum": fl.names().map(|n| Value::String(n.to_string())).collect::<Vec<_>>()
            }
        }),
        Type::Record(r) => {
            let mut props = Map::new();
            let mut req = Vec::new();
            for f in r.fields() {
                let snake = kebab_to_snake(f.name);
                if !matches!(f.ty, Type::Option(_)) {
                    req.push(Value::String(snake.clone()));
                }
                props.insert(snake, wit_type_to_json_schema(&f.ty));
            }
            let mut obj = Map::new();
            obj.insert("type".to_string(), Value::String("object".to_string()));
            obj.insert("properties".to_string(), Value::Object(props));
            if !req.is_empty() {
                obj.insert("required".to_string(), Value::Array(req));
            }
            Value::Object(obj)
        }
        Type::Variant(v) => {
            let cases: Vec<Value> = v
                .cases()
                .map(|c| match c.ty {
                    Some(ref pty) => serde_json::json!({
                        "type": "object",
                        "properties": {
                            "tag": { "const": c.name },
                            "value": wit_type_to_json_schema(pty)
                        },
                        "required": ["tag", "value"]
                    }),
                    None => serde_json::json!({ "const": c.name }),
                })
                .collect();
            serde_json::json!({ "oneOf": cases })
        }
        Type::Map(m) => serde_json::json!({
            "type": "object",
            "additionalProperties": wit_type_to_json_schema(&m.value())
        }),
        Type::Result(r) => r
            .ok()
            .as_ref()
            .map(wit_type_to_json_schema)
            .unwrap_or_else(|| serde_json::json!({ "type": "null" })),
        _ => serde_json::json!({}),
    }
}

// --- Identifier & WIT Source Helpers ---

fn extract_interface_short_name(export_name: &str) -> &str {
    // e.g. "nanocell:office/pdf@0.1.0" -> "pdf"
    let after_slash = export_name
        .rsplit_once('/')
        .map(|(_, r)| r)
        .unwrap_or(export_name);
    after_slash
        .split_once('@')
        .map(|(l, _)| l)
        .unwrap_or(after_slash)
}

pub fn kebab_to_snake(s: &str) -> String {
    s.replace('-', "_")
}

fn kebab_to_camel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut upper_next = false;
    for ch in s.chars() {
        if ch == '-' || ch == '_' {
            upper_next = true;
        } else if upper_next {
            for uc in ch.to_uppercase() {
                out.push(uc);
            }
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Lightweight parser extracting `///` doc comments for `interface <name>` and `<fn>: [async] func(...)`
/// from raw `.wit` source text with zero extra crate dependencies.
#[derive(Default)]
struct WitDocIndex {
    interfaces: HashMap<String, String>,
    funcs: HashMap<(String, String), String>,
}

impl WitDocIndex {
    fn parse_wit_source(&mut self, src: &str) {
        let mut pending_doc: Vec<String> = Vec::new();
        let mut current_iface: Option<String> = None;
        let mut brace_depth: usize = 0;

        for raw_line in src.lines() {
            let line = raw_line.trim();
            if let Some(doc) = line.strip_prefix("///") {
                pending_doc.push(doc.trim().to_string());
                continue;
            }
            if line.is_empty() || line.starts_with("//") {
                if line.is_empty() {
                    pending_doc.clear();
                }
                continue;
            }

            if brace_depth == 0
                && let Some(rest) = line.strip_prefix("interface ")
            {
                let name = rest
                    .split(|c: char| c.is_whitespace() || c == '{')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !name.is_empty() {
                    if !pending_doc.is_empty() {
                        self.interfaces
                            .insert(name.to_string(), pending_doc.join(" "));
                    }
                    current_iface = Some(name.to_string());
                }
                pending_doc.clear();
            } else if brace_depth == 1
                && let Some(iface) = current_iface.as_deref()
                && let Some((lhs, rhs)) = line.split_once(':')
            {
                let rhs_t = rhs.trim();
                if rhs_t.starts_with("func(") || rhs_t.starts_with("async func(") {
                    let fname = lhs.trim();
                    if !fname.is_empty() && !pending_doc.is_empty() {
                        self.funcs.insert(
                            (iface.to_string(), fname.to_string()),
                            pending_doc.join(" "),
                        );
                    }
                    pending_doc.clear();
                } else {
                    pending_doc.clear();
                }
            } else {
                pending_doc.clear();
            }

            for ch in line.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth = brace_depth.saturating_sub(1);
                    if brace_depth == 0 {
                        current_iface = None;
                    }
                }
            }
        }
    }

    fn interface_doc(&self, iface: &str) -> Option<&str> {
        self.interfaces.get(iface).map(String::as_str)
    }

    fn func_doc(&self, iface: &str, func: &str) -> Option<&str> {
        self.funcs
            .get(&(iface.to_string(), func.to_string()))
            .map(String::as_str)
    }
}

/// Extract a named Custom Section (Section ID 0) from either a WebAssembly Component binary
/// or an embedded Core WebAssembly Module.
pub fn extract_custom_section(wasm_bytes: &[u8], section_name: &str) -> Option<Vec<u8>> {
    for payload in wasmparser::Parser::new(0).parse_all(wasm_bytes) {
        let Ok(payload) = payload else { break };
        if let wasmparser::Payload::CustomSection(reader) = payload
            && reader.name() == section_name
        {
            return Some(reader.data().to_vec());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanocell_vfs::{DefaultDevicesOptions, MemoryVfs, create_default_device_registry};

    #[test]
    fn parse_map_key_json_handles_non_string_primitive_keys() {
        assert_eq!(parse_map_key_json("true", &Type::Bool).unwrap(), Value::Bool(true));
        assert_eq!(parse_map_key_json("false", &Type::Bool).unwrap(), Value::Bool(false));
        assert!(parse_map_key_json("yes", &Type::Bool).is_err());

        assert_eq!(parse_map_key_json("-42", &Type::S32).unwrap(), Value::from(-42));
        assert_eq!(parse_map_key_json("99", &Type::U32).unwrap(), Value::from(99u64));
        assert!(parse_map_key_json("-1", &Type::U32).is_err());
        assert_eq!(
            parse_map_key_json("a", &Type::Char).unwrap(),
            Value::String("a".to_string())
        );
        assert!(parse_map_key_json("NaN", &Type::Float64).is_err());
    }

    #[test]
    fn json_to_wit_val_supports_fixed_length_list_and_non_string_map_keys() {
        let mut config = wasmtime::Config::new();
        config.wasm_component_model(true);
        config.wasm_component_model_async(true);
        config.wasm_component_model_map(true);
        config.wasm_component_model_fixed_length_lists(true);
        let engine = Engine::new(&config).unwrap();

        // Minimal valid WebAssembly Component binary importing `test-fn(nums: list<u32, 3>, labels: map<u32, string>)`.
        let mut type_sec = Vec::new();
        type_sec.push(3); // 3 types
        type_sec.extend_from_slice(&[0x67, 0x79, 0x03]); // type 0: fixed-length-list<u32, 3>
        type_sec.extend_from_slice(&[0x63, 0x79, 0x73]); // type 1: map<u32, string>
        // type 2: func(nums: type 0, labels: type 1)
        type_sec.push(0x40); // ComponentFunc
        type_sec.push(2); // 2 params
        type_sec.push(4);
        type_sec.extend_from_slice(b"nums");
        type_sec.push(0x00); // type index 0
        type_sec.push(6);
        type_sec.extend_from_slice(b"labels");
        type_sec.push(0x01); // type index 1
        type_sec.extend_from_slice(&[0x01, 0x00]); // empty result list

        let mut import_sec = Vec::new();
        import_sec.push(1); // 1 import
        import_sec.push(0x00); // kebab-name discriminant
        import_sec.push(7);
        import_sec.extend_from_slice(b"test-fn");
        import_sec.extend_from_slice(&[0x01, 0x02]); // extern func, type index 2

        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
        wasm.push(7); // component type section
        wasm.push(type_sec.len() as u8);
        wasm.extend_from_slice(&type_sec);
        wasm.push(10); // component import section
        wasm.push(import_sec.len() as u8);
        wasm.extend_from_slice(&import_sec);

        let comp = Component::new(&engine, &wasm).unwrap();
        let comp_ty = comp.component_type();
        let (_, fn_item) = comp_ty
            .imports(&engine)
            .find(|(name, _)| *name == "test-fn")
            .expect("import test-fn");
        let ComponentItem::ComponentFunc(func_ty) = fn_item.ty else {
            panic!("expected component func");
        };
        let params: Vec<(String, Type)> = func_ty
            .params()
            .map(|(n, t)| (n.to_string(), t))
            .collect();
        assert_eq!(params.len(), 2);

        let vfs: SharedVfs = crate::fs_p3::new_shared_vfs(Box::new(MemoryVfs::new()));
        let mut store = build_child_store(
            &engine,
            ChildStoreParams {
                wasi: WasiCtx::builder().build(),
                vfs,
                devices: Arc::new(create_default_device_registry(
                    DefaultDevicesOptions::default(),
                )),
                dev_io: ProcessDevIo::default(),
                device_policy: None,
                cwd: "/".to_string(),
                env: Vec::new(),
                max_open_handles: crate::fs_p3::DEFAULT_MAX_OPEN_HANDLES,
                single_root_preopen: true,
                network_policy: crate::net::policy::legacy_network_policy(false),
                network_blocks: Arc::new(NetworkBlockTracker::default()),
                memory_limit_bytes: crate::registry::DEFAULT_MEMORY_LIMIT_BYTES,
                memory_budget: None,
            },
        );

        let mut bin_slot = None;
        let fl_json = serde_json::json!([10, 20, 30]);
        let fl_val = json_to_wit_val(&mut store, Some(&fl_json), &params[0].1, &mut bin_slot).unwrap();
        assert_eq!(
            fl_val,
            Val::FixedLengthList(vec![Val::U32(10), Val::U32(20), Val::U32(30)])
        );

        // Wrong length is rejected cleanly.
        let bad_fl = serde_json::json!([10, 20]);
        assert!(json_to_wit_val(&mut store, Some(&bad_fl), &params[0].1, &mut bin_slot).is_err());

        // Non-string map key (`u32`) parsed from JSON object string key.
        let mp_json = serde_json::json!({"1": "one", "2": "two"});
        let mp_val = json_to_wit_val(&mut store, Some(&mp_json), &params[1].1, &mut bin_slot).unwrap();
        let Val::Map(entries) = mp_val else {
            panic!("expected Val::Map");
        };
        assert_eq!(entries.len(), 2);
        assert!(entries.contains(&(Val::U32(1), Val::String("one".to_string()))));
        assert!(entries.contains(&(Val::U32(2), Val::String("two".to_string()))));
    }
}
