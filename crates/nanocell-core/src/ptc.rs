//! Binary-safe Programmatic Tool Calling (PTC) protocol, multi-format JSON/MCP tool parser,
//! recency + frequency usage tracker, and progressive-disclosure `.d.ts` / `.pyi` catalog.
//!
//! PTC is dedicated to L1 code runtimes (QuickJS TS/JS and Monty Python), strictly
//! separated from `HostCommandBus` (which serves L2/L3 Shell CLI commands).
//!
//! Tools are organized in two tiers: `namespace` -> `tools`:
//! - **Pre-registered initial tools (`preset: true`)**: default to namespace `"preset"`,
//!   excluded from call-count tracking, and always expanded first in `ptc.all()`.
//! - **MCP servers**: each MCP server maps to its own `namespace` (with server description).
//! - **Dynamically registered tools**: placed in their declared `namespace`, or `"default"`
//!   when uncategorized.
//!
//! Inside QuickJS and Monty, sandbox code imports or accesses `ptc`:
//! - `ptc.all()` — progressive-disclosure overview across all namespaces:
//!   - When total tools `<= 50`: expands every namespace in full (same detail as `list(ns)`).
//!   - When total tools `> 50`: shows every namespace (description + file path), expands at
//!     most `50` tools total (all `preset` tools first, then dynamic/MCP tools ranked by a
//!     balanced recency-EMA + historical-frequency score, capped at `0..=5` tools per
//!     dynamic/MCP namespace; cold namespaces show 0 tools with description & path only).
//! - `ptc.list(ns)` — full concrete `.pyi` (Monty) or `.d.ts` (QuickJS) declarations and
//!   docstrings for all tools in `ns`.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::l1_common::CancelToken;

/// Default maximum concurrent in-flight PTC host tool calls per session.
pub const DEFAULT_MAX_CONCURRENT_PTC: usize = 8;
/// Default maximum `binary_input` payload size (16 MiB) when a tool spec does not override it.
pub const DEFAULT_MAX_PTC_BINARY_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Namespace assigned to initial pre-registered tools when `namespace` is omitted.
pub const PRESET_PTC_NAMESPACE: &str = "preset";
/// Namespace assigned to dynamically registered tools when `namespace` is omitted.
pub const DEFAULT_PTC_NAMESPACE: &str = "default";
/// Backwards-compatible alias for [`DEFAULT_PTC_NAMESPACE`].
pub const DEFAULT_PTC_GROUP: &str = DEFAULT_PTC_NAMESPACE;
/// Tool-count threshold above which `ptc.all()` switches to progressive disclosure.
pub const PTC_PROGRESSIVE_THRESHOLD: usize = 50;
/// Maximum total tools expanded in `ptc.all()` when total registered tools exceed [`PTC_PROGRESSIVE_THRESHOLD`].
pub const PTC_ALL_MAX_TOOLS: usize = 50;
/// Maximum tools expanded per non-preset namespace in `ptc.all()` under progressive disclosure.
pub const PTC_ALL_MAX_TOOLS_PER_NAMESPACE: usize = 5;
/// Per-call exponential decay factor for recent call density (`half-life ≈ 6.6` calls).
pub const PTC_RECENCY_DECAY: f64 = 0.90;

/// Declarative metadata describing a host or MCP tool exposed to L1 PTC sandboxes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtcToolSpec {
    /// Tool name within its namespace (e.g. `search_docs`, `create_issue`).
    pub name: String,
    /// Explicit namespace / MCP server name (e.g. `"github"`, `"docs"`).
    /// When `None`, pre-registered tools (`preset: true`) fall under `"preset"`,
    /// and dynamically registered tools (`preset: false`) fall under `"default"`.
    #[serde(
        default,
        alias = "tag",
        alias = "server",
        alias = "serverName",
        alias = "server_name",
        alias = "mcpServer",
        alias = "mcp_server",
        skip_serializing_if = "Option::is_none"
    )]
    pub namespace: Option<String>,
    /// Optional human/model-readable description for this tool's namespace / MCP server.
    #[serde(
        default,
        alias = "namespace_description",
        alias = "serverDescription",
        alias = "server_description",
        skip_serializing_if = "Option::is_none"
    )]
    pub namespace_description: Option<String>,
    /// Human / model readable tool description.
    #[serde(default)]
    pub description: String,
    /// JSON Schema (`type: "object"`) describing tool parameters.
    #[serde(
        default = "default_object_schema",
        alias = "parameters",
        alias = "parameters_schema",
        alias = "inputSchema",
        alias = "input_schema"
    )]
    pub parameters_schema: Value,
    /// Optional JSON Schema describing the tool's structured return payload (e.g. MCP `outputSchema`).
    #[serde(
        default,
        alias = "output_schema",
        alias = "returns",
        skip_serializing_if = "Option::is_none"
    )]
    pub output_schema: Option<Value>,
    /// Hint indicating whether the tool returns binary bytes instead of JSON/text.
    #[serde(default, alias = "returns_binary")]
    pub returns_binary: bool,
    /// Optional per-tool cap on `binary_input` bytes. `None` inherits the session default;
    /// `Some(0)` rejects any non-empty binary input before dispatching to the host callback.
    #[serde(
        default,
        alias = "max_binary_input_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_binary_input_bytes: Option<usize>,
    /// Marks initial pre-registered tools. Pre-registered tools default to namespace `"preset"`,
    /// do not participate in call-count tracking, and are always expanded first in `ptc.all()`.
    #[serde(default, alias = "isPreset", alias = "is_preset")]
    pub preset: bool,
}

impl Default for PtcToolSpec {
    fn default() -> Self {
        Self {
            name: String::new(),
            namespace: None,
            namespace_description: None,
            description: String::new(),
            parameters_schema: default_object_schema(),
            output_schema: None,
            returns_binary: false,
            max_binary_input_bytes: None,
            preset: false,
        }
    }
}

impl PtcToolSpec {
    /// Trimmed non-empty explicit namespace, if one was declared.
    pub fn normalized_namespace(&self) -> Option<&str> {
        self.namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Effective 2-tier namespace (`"preset"` for unnamespaced preset tools, `"default"` for
    /// unnamespaced dynamic tools, or the explicit namespace / MCP server name).
    pub fn effective_namespace(&self) -> &str {
        self.normalized_namespace().unwrap_or(if self.preset {
            PRESET_PTC_NAMESPACE
        } else {
            DEFAULT_PTC_NAMESPACE
        })
    }

    /// Backwards-compatible alias for [`Self::effective_namespace`].
    pub fn effective_group(&self) -> &str {
        self.effective_namespace()
    }

    /// Unique `(namespace, tool)` identifier across all namespaces (`"<effective_namespace>.<name>"`).
    pub fn catalog_key(&self) -> String {
        format!("{}.{}", self.effective_namespace(), self.name)
    }

    /// Host callback dispatch name: `"<namespace>.<name>"` when an explicit namespace was declared,
    /// or flat `"<name>"` when unnamespaced (preserving backwards compatibility with flat handlers).
    pub fn dispatch_name(&self) -> String {
        match self.normalized_namespace() {
            Some(ns) => format!("{ns}.{}", self.name),
            None => self.name.clone(),
        }
    }

    /// Backwards-compatible alias for [`Self::dispatch_name`].
    pub fn qualified_name(&self) -> String {
        self.dispatch_name()
    }

    /// Whether this tool should also be bound as a flat top-level alias `ptc.<name>(...)`
    /// (enabled for unnamespaced tools and tools in `"preset"` or `"default"`).
    pub fn allow_flat_alias(&self) -> bool {
        matches!(
            self.effective_namespace(),
            PRESET_PTC_NAMESPACE | DEFAULT_PTC_NAMESPACE
        )
    }

    /// Ordered parameter names matching the generated Python `async def` signature
    /// (`[required_params..., optional_params...]`), plus whether the first parameter has JSON Schema `type: "object"`.
    pub fn ordered_py_params(&self) -> (Vec<String>, bool) {
        let Some(obj) = self.parameters_schema.as_object() else {
            return (Vec::new(), false);
        };
        let Some(props) = obj.get("properties").and_then(Value::as_object) else {
            return (Vec::new(), false);
        };
        let required: Vec<&str> = obj
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        let mut req_names = Vec::new();
        let mut opt_names = Vec::new();
        let mut req_schemas = Vec::new();
        let mut opt_schemas = Vec::new();
        for (k, v) in props {
            if !is_valid_identifier(k) {
                continue;
            }
            if required.iter().any(|r| r == k) {
                req_names.push(k.clone());
                req_schemas.push(v);
            } else {
                opt_names.push(k.clone());
                opt_schemas.push(v);
            }
        }
        let first_schema = req_schemas.first().or_else(|| opt_schemas.first()).copied();
        let first_is_object = first_schema.is_some_and(schema_accepts_object);
        req_names.extend(opt_names);
        (req_names, first_is_object)
    }
}

fn schema_accepts_object(schema: &Value) -> bool {
    let Some(obj) = schema.as_object() else {
        return false;
    };
    match obj.get("type") {
        Some(Value::String(s)) => s == "object",
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some("object")),
        _ => {
            obj.contains_key("properties")
                || obj
                    .get("anyOf")
                    .or_else(|| obj.get("oneOf"))
                    .and_then(Value::as_array)
                    .is_some_and(|variants| variants.iter().any(schema_accepts_object))
        }
    }
}

pub fn default_object_schema() -> Value {
    serde_json::json!({ "type": "object", "properties": {} })
}

// ==================== Multi-Format JSON Tool & MCP Definition Parser ====================

/// Options controlling default namespace assignment and preset status when parsing JSON tool definitions.
#[derive(Debug, Clone, Default)]
pub struct PtcJsonParseOptions {
    /// Default explicit namespace applied to tools that do not specify one.
    pub default_namespace: Option<String>,
    /// Optional description for `default_namespace` (or for the fallback namespace).
    pub default_namespace_description: Option<String>,
    /// Mark parsed tools as initial pre-registered tools (`preset: true`) unless explicitly overridden.
    pub preset: bool,
}

/// Parse JSON tool and MCP server definitions into [`PtcToolSpec`]s.
///
/// Automatically recognizes:
/// - **MCP Server bundles**: `{ "serverName" | "namespace" | "server" | "name": "github", "description"?: "...", "tools": [...] }`
/// - **MCP Server maps**: `{ "mcpServers": { "github": { "description"?: "...", "tools": [...] } } }`
/// - **MCP `tools/list` items**: `{ "name": "...", "description"?: "...", "inputSchema": {...}, "outputSchema"?: {...} }`
/// - **OpenAI function tools**: `{ "type": "function", "function": { "name": "...", "description"?: "...", "parameters"?: {...} } }`
/// - **Anthropic tools**: `{ "name": "...", "description"?: "...", "input_schema": {...} }`
/// - **Nanocell `PtcToolSpec`** objects or arrays mixing any of the above formats.
pub fn parse_ptc_tools_json(
    raw_json: &str,
    opts: &PtcJsonParseOptions,
) -> Result<Vec<PtcToolSpec>, String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid PTC tools JSON: {e}"))?;
    parse_ptc_tools_value(&val, opts)
}

/// Parse an already-deserialized [`serde_json::Value`] containing tool / MCP definitions.
pub fn parse_ptc_tools_value(
    value: &Value,
    opts: &PtcJsonParseOptions,
) -> Result<Vec<PtcToolSpec>, String> {
    let mut out = Vec::new();
    collect_ptc_specs_from_value(value, opts, &mut out)?;
    Ok(out)
}

fn non_empty_str<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = obj
            .get(*k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s);
        }
    }
    None
}

fn collect_ptc_specs_from_value(
    value: &Value,
    ctx: &PtcJsonParseOptions,
    out: &mut Vec<PtcToolSpec>,
) -> Result<(), String> {
    match value {
        Value::Null => Ok(()),
        Value::Array(items) => {
            for item in items {
                collect_ptc_specs_from_value(item, ctx, out)?;
            }
            Ok(())
        }
        Value::Object(obj) => {
            // Case 1: `{ "mcpServers": { "<server>": ... } }` or `{ "servers": { "<server>": ... } }`
            if let Some(servers_map) = obj
                .get("mcpServers")
                .or_else(|| obj.get("mcp_servers"))
                .or_else(|| obj.get("servers"))
                .and_then(Value::as_object)
            {
                for (server_name, server_val) in servers_map {
                    let mut child_ctx = ctx.clone();
                    let clean_ns = server_name.trim();
                    if !clean_ns.is_empty() {
                        child_ctx.default_namespace = Some(clean_ns.to_string());
                    }
                    if let Some(s_obj) = server_val.as_object()
                        && let Some(desc) =
                            non_empty_str(s_obj, &["description", "serverDescription"])
                    {
                        child_ctx.default_namespace_description = Some(desc.to_string());
                    }
                    collect_ptc_specs_from_value(server_val, &child_ctx, out)?;
                }
                if let Some(extra_tools) = obj.get("tools") {
                    collect_ptc_specs_from_value(extra_tools, ctx, out)?;
                }
                return Ok(());
            }

            // Case 2: MCP server / namespace bundle `{ "tools": [...], "serverName" | "namespace" | "name"?: "...", "description"?: "..." }`
            if let Some(tools_val) = obj.get("tools")
                && tools_val.is_array()
            {
                let mut child_ctx = ctx.clone();
                if let Some(ns) = non_empty_str(
                    obj,
                    &[
                        "namespace",
                        "serverName",
                        "server_name",
                        "mcpServer",
                        "mcp_server",
                        "server",
                        "tag",
                        "name",
                    ],
                ) {
                    child_ctx.default_namespace = Some(ns.to_string());
                }
                if let Some(desc) = non_empty_str(
                    obj,
                    &[
                        "namespaceDescription",
                        "namespace_description",
                        "serverDescription",
                        "server_description",
                        "description",
                    ],
                ) {
                    child_ctx.default_namespace_description = Some(desc.to_string());
                }
                if let Some(preset) = obj
                    .get("preset")
                    .or_else(|| obj.get("isPreset"))
                    .or_else(|| obj.get("is_preset"))
                    .and_then(Value::as_bool)
                {
                    child_ctx.preset = preset;
                }
                return collect_ptc_specs_from_value(tools_val, &child_ctx, out);
            }

            // Case 3: OpenAI Chat Completions wrapper `{ "type": "function", "function": { "name": "...", ... } }`
            if let Some(fn_obj) = obj.get("function").and_then(Value::as_object) {
                let spec = parse_single_tool_object(fn_obj, Some(obj), ctx)?;
                out.push(spec);
                return Ok(());
            }

            // Case 4: Single tool object (MCP tool, Anthropic tool, OpenAI flat function tool, or PtcToolSpec)
            if obj.contains_key("name") {
                let spec = parse_single_tool_object(obj, None, ctx)?;
                out.push(spec);
                return Ok(());
            }

            // Case 5: Map of namespace -> tool array or server bundle `{ "github": { "tools": [...] }, "docs": [...] }`
            if !obj.is_empty()
                && obj
                    .values()
                    .all(|v| v.is_array() || v.as_object().is_some_and(|m| m.contains_key("tools")))
            {
                for (ns_key, ns_val) in obj {
                    let mut child_ctx = ctx.clone();
                    let clean_ns = ns_key.trim();
                    if !clean_ns.is_empty() {
                        child_ctx.default_namespace = Some(clean_ns.to_string());
                    }
                    collect_ptc_specs_from_value(ns_val, &child_ctx, out)?;
                }
                return Ok(());
            }

            Err("unrecognized PTC tool JSON object (expected tool `name` or MCP `tools` array)"
                .to_string())
        }
        _ => Err("expected JSON object or array for PTC tool definitions".to_string()),
    }
}

fn normalize_parameters_schema(raw: Option<&Value>) -> Value {
    match raw {
        Some(Value::Object(map)) => {
            let mut cloned = map.clone();
            if !cloned.contains_key("type") && cloned.contains_key("properties") {
                cloned.insert("type".to_string(), Value::String("object".to_string()));
            }
            Value::Object(cloned)
        }
        _ => default_object_schema(),
    }
}

fn parse_single_tool_object(
    tool_obj: &serde_json::Map<String, Value>,
    outer_obj: Option<&serde_json::Map<String, Value>>,
    ctx: &PtcJsonParseOptions,
) -> Result<PtcToolSpec, String> {
    let name = non_empty_str(tool_obj, &["name"])
        .or_else(|| outer_obj.and_then(|o| non_empty_str(o, &["name"])))
        .ok_or_else(|| "PTC tool definition missing non-empty `name`".to_string())?
        .to_string();

    let ns_keys = &[
        "namespace",
        "serverName",
        "server_name",
        "mcpServer",
        "mcp_server",
        "server",
        "tag",
    ];
    let namespace = non_empty_str(tool_obj, ns_keys)
        .or_else(|| outer_obj.and_then(|o| non_empty_str(o, ns_keys)))
        .map(str::to_string)
        .or_else(|| ctx.default_namespace.clone());

    let ns_desc_keys = &[
        "namespaceDescription",
        "namespace_description",
        "serverDescription",
        "server_description",
    ];
    let namespace_description = non_empty_str(tool_obj, ns_desc_keys)
        .or_else(|| outer_obj.and_then(|o| non_empty_str(o, ns_desc_keys)))
        .map(str::to_string)
        .or_else(|| ctx.default_namespace_description.clone());

    let description = non_empty_str(tool_obj, &["description", "title"])
        .or_else(|| outer_obj.and_then(|o| non_empty_str(o, &["description", "title"])))
        .unwrap_or("")
        .to_string();

    let raw_params = tool_obj
        .get("parametersSchema")
        .or_else(|| tool_obj.get("parameters_schema"))
        .or_else(|| tool_obj.get("parameters"))
        .or_else(|| tool_obj.get("inputSchema"))
        .or_else(|| tool_obj.get("input_schema"))
        .or_else(|| {
            outer_obj.and_then(|o| {
                o.get("parametersSchema")
                    .or_else(|| o.get("parameters"))
                    .or_else(|| o.get("inputSchema"))
                    .or_else(|| o.get("input_schema"))
            })
        });
    let parameters_schema = normalize_parameters_schema(raw_params);

    let output_schema = tool_obj
        .get("outputSchema")
        .or_else(|| tool_obj.get("output_schema"))
        .or_else(|| tool_obj.get("returns"))
        .or_else(|| {
            outer_obj.and_then(|o| o.get("outputSchema").or_else(|| o.get("output_schema")))
        })
        .filter(|v| v.is_object())
        .cloned();

    let returns_binary = tool_obj
        .get("returnsBinary")
        .or_else(|| tool_obj.get("returns_binary"))
        .or_else(|| {
            outer_obj.and_then(|o| o.get("returnsBinary").or_else(|| o.get("returns_binary")))
        })
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let max_binary_input_bytes = tool_obj
        .get("maxBinaryInputBytes")
        .or_else(|| tool_obj.get("max_binary_input_bytes"))
        .or_else(|| {
            outer_obj.and_then(|o| {
                o.get("maxBinaryInputBytes")
                    .or_else(|| o.get("max_binary_input_bytes"))
            })
        })
        .and_then(Value::as_u64)
        .map(|v| v as usize);

    let preset = tool_obj
        .get("preset")
        .or_else(|| tool_obj.get("isPreset"))
        .or_else(|| tool_obj.get("is_preset"))
        .or_else(|| {
            outer_obj.and_then(|o| {
                o.get("preset")
                    .or_else(|| o.get("isPreset"))
                    .or_else(|| o.get("is_preset"))
            })
        })
        .and_then(Value::as_bool)
        .unwrap_or(ctx.preset);

    Ok(PtcToolSpec {
        name,
        namespace,
        namespace_description,
        description,
        parameters_schema,
        output_schema,
        returns_binary,
        max_binary_input_bytes,
        preset,
    })
}

// ==================== Usage Tracking & Progressive Disclosure Ranking ====================

/// Per-tool historical and recency-decayed invocation statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtcToolUsageEntry {
    /// Lifetime historical invocation count in this session.
    pub total_calls: u64,
    /// Exponentially decayed recent call weight as of `last_seq`.
    pub recent_ema: f64,
    /// Monotonic session call sequence number at the most recent call to this tool.
    pub last_seq: u64,
}

/// Serializable snapshot of session-wide PTC tool invocation counts and recency weights.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtcUsageSnapshot {
    /// Monotonic counter incremented on every non-preset tool call.
    pub seq: u64,
    /// Keyed by [`PtcToolSpec::catalog_key`] (`"<effective_namespace>.<name>"`).
    pub entries: BTreeMap<String, PtcToolUsageEntry>,
}

impl PtcUsageSnapshot {
    /// Record an invocation of a non-preset tool identified by `catalog_key`.
    pub fn record_call(&mut self, catalog_key: &str) {
        self.seq = self.seq.saturating_add(1);
        let now = self.seq;
        let entry = self.entries.entry(catalog_key.to_string()).or_default();
        let decayed = if entry.last_seq == 0 {
            0.0
        } else {
            let delta = now.saturating_sub(entry.last_seq).min(10_000) as i32;
            entry.recent_ema * PTC_RECENCY_DECAY.powi(delta)
        };
        entry.total_calls = entry.total_calls.saturating_add(1);
        entry.recent_ema = decayed + 1.0;
        entry.last_seq = now;
    }

    /// Evaluate the live decayed recent call weight for `catalog_key` at the current `self.seq`.
    pub fn decayed_recent(&self, catalog_key: &str) -> f64 {
        let Some(entry) = self.entries.get(catalog_key) else {
            return 0.0;
        };
        if entry.total_calls == 0 || entry.last_seq == 0 {
            return 0.0;
        }
        let delta = self.seq.saturating_sub(entry.last_seq).min(10_000) as i32;
        entry.recent_ema * PTC_RECENCY_DECAY.powi(delta)
    }
}

/// Thread-safe live PTC usage tracker shared between runtime executions and `ptc.all()`.
#[derive(Debug, Default)]
pub struct PtcUsageTracker {
    inner: Mutex<PtcUsageSnapshot>,
}

impl PtcUsageTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_snapshot(snapshot: PtcUsageSnapshot) -> Self {
        Self {
            inner: Mutex::new(snapshot),
        }
    }

    pub fn record_call(&self, catalog_key: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.record_call(catalog_key);
        }
    }

    pub fn snapshot(&self) -> PtcUsageSnapshot {
        self.inner
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn replace_snapshot(&self, snapshot: PtcUsageSnapshot) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = snapshot;
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = PtcUsageSnapshot::default();
        }
    }
}

/// Select which tool indices per namespace should be expanded in `ptc.all()`.
///
/// Rules:
/// - Total tools `<= 50` ([`PTC_PROGRESSIVE_THRESHOLD`]): every namespace expands all its tools.
/// - Total tools `> 50`:
///   1. Pre-registered tools (`spec.preset == true`) do not participate in frequency counting and
///      are expanded first (consuming from the `50`-tool global cap).
///   2. Remaining budget (`50 - preset_shown`) is allocated to dynamic & MCP tools with
///      `total_calls > 0`, ranked by `0.5 * (recent / max_recent) + 0.5 * (ln(1 + total) / max_ln_total)`.
///   3. Each non-preset namespace expands at most `5` tools (`MAX = 5`) and at least `0` tools
///      (`MIN = 0`, showing only namespace docstring and definition file path when uncalled).
pub fn select_tools_for_all(
    specs: &[PtcToolSpec],
    usage: &PtcUsageSnapshot,
) -> BTreeMap<String, Vec<usize>> {
    let mut by_ns: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for spec in specs {
        by_ns
            .entry(spec.effective_namespace().to_string())
            .or_default();
    }

    if specs.len() <= PTC_PROGRESSIVE_THRESHOLD {
        for (idx, spec) in specs.iter().enumerate() {
            by_ns
                .entry(spec.effective_namespace().to_string())
                .or_default()
                .push(idx);
        }
        return by_ns;
    }

    let mut remaining = PTC_ALL_MAX_TOOLS;

    // 1. Expand pre-registered (`preset`) tools first without call-count gating.
    for (idx, spec) in specs.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        if spec.preset {
            by_ns
                .entry(spec.effective_namespace().to_string())
                .or_default()
                .push(idx);
            remaining -= 1;
        }
    }

    if remaining == 0 {
        return by_ns;
    }

    // 2. Score dynamic & MCP tools that have been called (`total_calls > 0`) by recency + history.
    struct Candidate {
        idx: usize,
        recent: f64,
        hist_ln: f64,
        score: f64,
        last_seq: u64,
        total_calls: u64,
    }

    let mut candidates = Vec::new();
    let mut max_recent = 0.0_f64;
    let mut max_hist_ln = 0.0_f64;

    for (idx, spec) in specs.iter().enumerate() {
        if spec.preset {
            continue;
        }
        let key = spec.catalog_key();
        let Some(entry) = usage.entries.get(&key) else {
            continue;
        };
        if entry.total_calls == 0 {
            continue;
        }
        let recent = usage.decayed_recent(&key);
        let hist_ln = (1.0 + entry.total_calls as f64).ln();
        max_recent = max_recent.max(recent);
        max_hist_ln = max_hist_ln.max(hist_ln);
        candidates.push(Candidate {
            idx,
            recent,
            hist_ln,
            score: 0.0,
            last_seq: entry.last_seq,
            total_calls: entry.total_calls,
        });
    }

    for c in &mut candidates {
        let r_norm = if max_recent > 1e-12 {
            c.recent / max_recent
        } else {
            0.0
        };
        let h_norm = if max_hist_ln > 1e-12 {
            c.hist_ln / max_hist_ln
        } else {
            0.0
        };
        c.score = 0.5 * r_norm + 0.5 * h_norm;
    }

    candidates.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.last_seq.cmp(&a.last_seq))
            .then_with(|| b.total_calls.cmp(&a.total_calls))
            .then_with(|| a.idx.cmp(&b.idx))
    });

    let mut dynamic_counts_per_ns: BTreeMap<String, usize> = BTreeMap::new();
    for c in candidates {
        if remaining == 0 {
            break;
        }
        let ns = specs[c.idx].effective_namespace().to_string();
        let count = dynamic_counts_per_ns.entry(ns.clone()).or_insert(0);
        if *count >= PTC_ALL_MAX_TOOLS_PER_NAMESPACE {
            continue;
        }
        *count += 1;
        remaining -= 1;
        by_ns.entry(ns).or_default().push(c.idx);
    }

    by_ns
}

// ==================== Runtime Payloads, Requests & Registry ====================

/// Binary-safe return payload from a PTC tool invocation.
#[derive(Debug, Clone)]
pub enum PtcPayload {
    Json(Value),
    Text(String),
    Binary { media_type: String, data: Vec<u8> },
}

/// Request delivered from sandbox code to a registered PTC tool handler.
#[derive(Debug, Clone)]
pub struct PtcToolRequest {
    /// Dispatch tool key (`"<namespace>.<name>"` when explicitly namespaced, else `"<name>"`).
    pub tool: String,
    /// Effective 2-tier namespace (`"preset"`, `"default"`, or MCP/custom namespace).
    pub namespace: String,
    /// Unqualified tool name within `namespace`.
    pub name: String,
    pub args: Value,
    pub binary_input: Option<Vec<u8>>,
    pub cwd: String,
    pub cancel_token: CancelToken,
}

impl PtcToolRequest {
    pub fn new(tool: impl Into<String>, args: Value, binary_input: Option<Vec<u8>>, cwd: impl Into<String>) -> Self {
        let tool_str = tool.into();
        let (ns, name) = match tool_str.split_once('.') {
            Some((n, t)) => (n.to_string(), t.to_string()),
            None => (DEFAULT_PTC_NAMESPACE.to_string(), tool_str.clone()),
        };
        Self {
            tool: tool_str,
            namespace: ns,
            name,
            args,
            binary_input,
            cwd: cwd.into(),
            cancel_token: CancelToken::new(),
        }
    }
}

/// Structured response returned from a host PTC tool back into the sandbox.
#[derive(Debug, Clone)]
pub struct PtcToolResponse {
    pub ok: bool,
    pub payload: PtcPayload,
    pub error: Option<String>,
}

impl PtcToolResponse {
    pub fn ok_json(value: Value) -> Self {
        Self {
            ok: true,
            payload: PtcPayload::Json(value),
            error: None,
        }
    }

    pub fn ok_text(text: impl Into<String>) -> Self {
        Self {
            ok: true,
            payload: PtcPayload::Text(text.into()),
            error: None,
        }
    }

    pub fn ok_binary(media_type: impl Into<String>, data: Vec<u8>) -> Self {
        Self {
            ok: true,
            payload: PtcPayload::Binary {
                media_type: media_type.into(),
                data,
            },
            error: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        let msg = message.into();
        Self {
            ok: false,
            payload: PtcPayload::Text(msg.clone()),
            error: Some(msg),
        }
    }
}

pub type PtcToolFuture = Pin<Box<dyn Future<Output = Option<PtcToolResponse>> + Send>>;
pub type PtcToolHandler = Arc<dyn Fn(PtcToolRequest) -> PtcToolFuture + Send + Sync>;

/// Resolve a requested tool key (e.g. `"github.search"`, `"preset.search_docs"`, `"default.echo"`,
/// or flat `"echo"`) against a slice of [`PtcToolSpec`]s.
pub fn resolve_ptc_spec<'a>(specs: &'a [PtcToolSpec], requested: &str) -> Option<&'a PtcToolSpec> {
    if let Some(exact) = specs
        .iter()
        .find(|s| s.catalog_key() == requested || s.dispatch_name() == requested)
    {
        return Some(exact);
    }
    if !requested.contains('.') {
        // Prefer `preset.<name>`, then `default.<name>`.
        if let Some(preset) = specs
            .iter()
            .find(|s| s.effective_namespace() == PRESET_PTC_NAMESPACE && s.name == requested)
        {
            return Some(preset);
        }
        if let Some(def) = specs
            .iter()
            .find(|s| s.effective_namespace() == DEFAULT_PTC_NAMESPACE && s.name == requested)
        {
            return Some(def);
        }
    } else if let Some((ns_alias, tool_name)) = requested.split_once('.') {
        // Support sanitized snake_case alias lookup for hyphenated MCP server names (e.g. `brave_search.search` -> `brave-search.search`).
        if let Some(found) = specs.iter().find(|s| {
            s.name == tool_name && sanitize_identifier_alias(s.effective_namespace()) == ns_alias
        }) {
            return Some(found);
        }
    }
    None
}

/// Registry storing PTC tool specifications, live usage tracker, dispatch handler, and concurrency limiter.
pub struct PtcRegistry {
    specs: RwLock<Vec<PtcToolSpec>>,
    usage: Arc<PtcUsageTracker>,
    handler: RwLock<Option<PtcToolHandler>>,
    semaphore: Arc<Semaphore>,
    default_max_binary_input_bytes: usize,
}

impl Default for PtcRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PtcRegistry {
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_MAX_CONCURRENT_PTC,
            DEFAULT_MAX_PTC_BINARY_INPUT_BYTES,
        )
    }

    pub fn with_max_concurrent(max_concurrent: usize) -> Self {
        Self::with_limits(max_concurrent, DEFAULT_MAX_PTC_BINARY_INPUT_BYTES)
    }

    pub fn with_limits(max_concurrent: usize, default_max_binary_input_bytes: usize) -> Self {
        Self {
            specs: RwLock::new(Vec::new()),
            usage: Arc::new(PtcUsageTracker::new()),
            handler: RwLock::new(None),
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            default_max_binary_input_bytes,
        }
    }

    pub fn usage_tracker(&self) -> Arc<PtcUsageTracker> {
        Arc::clone(&self.usage)
    }

    pub fn usage_snapshot(&self) -> PtcUsageSnapshot {
        self.usage.snapshot()
    }

    pub fn record_tool_call(&self, requested_tool: &str) {
        let key_opt = self.specs.read().ok().and_then(|g| {
            resolve_ptc_spec(&g, requested_tool)
                .filter(|s| !s.preset)
                .map(PtcToolSpec::catalog_key)
        });
        if let Some(key) = key_opt {
            self.usage.record_call(&key);
        }
    }

    /// Replace or append tool specifications (deduplicating by `(effective_namespace, name)`).
    pub fn upsert_specs(&self, new_specs: Vec<PtcToolSpec>) {
        if let Ok(mut guard) = self.specs.write() {
            for spec in new_specs {
                let key = spec.catalog_key();
                if let Some(existing) = guard.iter_mut().find(|s| s.catalog_key() == key) {
                    *existing = spec;
                } else {
                    guard.push(spec);
                }
            }
        }
    }

    /// Atomically replace the entire registered PTC tool table (pass an empty `Vec` to clear).
    pub fn replace_specs(&self, new_specs: Vec<PtcToolSpec>) {
        let mut deduped: Vec<PtcToolSpec> = Vec::with_capacity(new_specs.len());
        for spec in new_specs {
            let key = spec.catalog_key();
            if let Some(existing) = deduped.iter_mut().find(|s| s.catalog_key() == key) {
                *existing = spec;
            } else {
                deduped.push(spec);
            }
        }
        if let Ok(mut guard) = self.specs.write() {
            *guard = deduped;
        }
    }

    pub fn has_tool(&self, name: &str) -> bool {
        self.specs
            .read()
            .map(|g| resolve_ptc_spec(&g, name).is_some())
            .unwrap_or(false)
    }

    pub fn resolve_spec(&self, name: &str) -> Option<PtcToolSpec> {
        self.specs
            .read()
            .ok()
            .and_then(|g| resolve_ptc_spec(&g, name).cloned())
    }

    /// Remove a single PTC tool by name or qualified identifier, returning its `catalog_key`.
    pub fn remove_tool(&self, name_or_qualified: &str) -> Option<String> {
        let mut guard = self.specs.write().ok()?;
        let key = resolve_ptc_spec(&guard, name_or_qualified)?.catalog_key();
        let before = guard.len();
        guard.retain(|s| s.catalog_key() != key);
        if guard.len() < before {
            Some(key)
        } else {
            None
        }
    }

    /// Remove all registered PTC tools belonging to `namespace` (or its sanitized alias).
    /// Returns the removed tools' `catalog_key`s.
    pub fn remove_namespace(&self, namespace: &str) -> Vec<String> {
        let target = namespace.trim();
        if target.is_empty() {
            return Vec::new();
        }
        let Ok(mut guard) = self.specs.write() else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        guard.retain(|s| {
            let eff = s.effective_namespace();
            let matches = eff == target || sanitize_identifier_alias(eff) == target;
            if matches {
                removed.push(s.catalog_key());
                false
            } else {
                true
            }
        });
        removed
    }

    /// Clear all registered PTC tool specifications. Returns `true` if any were removed.
    pub fn clear_specs(&self) -> bool {
        let Ok(mut guard) = self.specs.write() else {
            return false;
        };
        if guard.is_empty() {
            return false;
        }
        guard.clear();
        true
    }

    /// List registered tool dispatch identifiers (`"<namespace>.<name>"` or flat `"<name>"`).
    pub fn list_dispatch_names(&self) -> Vec<String> {
        self.specs
            .read()
            .map(|g| g.iter().map(PtcToolSpec::dispatch_name).collect())
            .unwrap_or_default()
    }

    /// List active effective 2-tier namespaces in registration order.
    pub fn list_namespaces(&self) -> Vec<String> {
        let Ok(guard) = self.specs.read() else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for s in guard.iter() {
            let eff = s.effective_namespace();
            if seen.insert(eff.to_string()) {
                out.push(eff.to_string());
            }
        }
        out
    }

    /// List tool specifications, optionally filtered by `namespace` (or its sanitized alias).
    pub fn list_specs_in_namespace(&self, namespace: Option<&str>) -> Vec<PtcToolSpec> {
        let filter = namespace.map(str::trim).filter(|s| !s.is_empty());
        let Ok(guard) = self.specs.read() else {
            return Vec::new();
        };
        match filter {
            None => guard.clone(),
            Some(ns) => guard
                .iter()
                .filter(|s| {
                    let eff = s.effective_namespace();
                    eff == ns || sanitize_identifier_alias(eff) == ns
                })
                .cloned()
                .collect(),
        }
    }

    pub fn reset_usage(&self) {
        self.usage.clear();
    }

    pub fn restore_usage(&self, snapshot: PtcUsageSnapshot) {
        self.usage.replace_snapshot(snapshot);
    }

    pub fn list_specs(&self) -> Vec<PtcToolSpec> {
        self.specs
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn set_handler(&self, handler: Option<PtcToolHandler>) {
        if let Ok(mut guard) = self.handler.write() {
            *guard = handler;
        }
    }

    pub fn handler(&self) -> Option<PtcToolHandler> {
        self.handler.read().ok().and_then(|g| g.clone())
    }

    /// Invoke a registered PTC tool under the registry's binary input limit and concurrency gate.
    /// Automatically records usage for non-preset tools. Returns `None` if `req.tool` is not registered.
    pub async fn invoke(&self, mut req: PtcToolRequest) -> Option<PtcToolResponse> {
        let spec = self
            .specs
            .read()
            .ok()
            .and_then(|g| resolve_ptc_spec(&g, &req.tool).cloned())?;

        // Normalize request fields for the host callback and record call stats for non-preset tools.
        req.tool = spec.dispatch_name();
        req.namespace = spec.effective_namespace().to_string();
        req.name = spec.name.clone();
        if !spec.preset {
            self.usage.record_call(&spec.catalog_key());
        }

        if let Some(bin) = req.binary_input.as_ref()
            && !bin.is_empty()
        {
            let max_bytes = spec
                .max_binary_input_bytes
                .unwrap_or(self.default_max_binary_input_bytes);
            if max_bytes == 0 {
                return Some(PtcToolResponse::err(format!(
                    "PTC tool '{}' does not accept binary input",
                    req.tool
                )));
            }
            if bin.len() > max_bytes {
                return Some(PtcToolResponse::err(format!(
                    "PTC tool '{}' binary input ({} bytes) exceeds limit ({max_bytes} bytes)",
                    req.tool,
                    bin.len()
                )));
            }
        }
        if req.cancel_token.is_cancelled() {
            return Some(PtcToolResponse::err(format!(
                "PTC tool '{}' cancelled before dispatch",
                req.tool
            )));
        }
        let handler = match self.handler() {
            Some(h) => h,
            None => {
                return Some(PtcToolResponse::err(format!(
                    "PTC tool '{}' has no registered host handler",
                    req.tool
                )));
            }
        };
        let permit = match Arc::clone(&self.semaphore).acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                return Some(PtcToolResponse::err(format!(
                    "PTC tool '{}' concurrency gate closed",
                    req.tool
                )));
            }
        };
        if req.cancel_token.is_cancelled() {
            return Some(PtcToolResponse::err(format!(
                "PTC tool '{}' cancelled while queued",
                req.tool
            )));
        }
        let tool_name = req.tool.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _permit = permit;
            let resp = handler(req).await;
            let _ = done_tx.send(resp);
        });
        done_rx.await.unwrap_or_else(|_| {
            Some(PtcToolResponse::err(format!(
                "PTC tool '{tool_name}' handler terminated unexpectedly"
            )))
        })
    }
}

/// Check whether `name` is a valid JavaScript/Python identifier safe for direct binding.
pub fn is_valid_identifier(name: &str) -> bool {
    const RESERVED: &[&str] = &[
        "__proto__",
        "prototype",
        "constructor",
        "arguments",
        "eval",
        "and",
        "as",
        "assert",
        "async",
        "await",
        "break",
        "case",
        "catch",
        "class",
        "const",
        "continue",
        "debugger",
        "def",
        "default",
        "del",
        "delete",
        "do",
        "elif",
        "else",
        "enum",
        "except",
        "export",
        "extends",
        "false",
        "False",
        "finally",
        "for",
        "from",
        "function",
        "global",
        "if",
        "import",
        "in",
        "instanceof",
        "is",
        "lambda",
        "let",
        "new",
        "None",
        "nonlocal",
        "not",
        "null",
        "or",
        "pass",
        "raise",
        "return",
        "super",
        "switch",
        "this",
        "throw",
        "true",
        "True",
        "try",
        "typeof",
        "var",
        "void",
        "while",
        "with",
        "yield",
    ];
    is_valid_python_identifier(name) && !RESERVED.contains(&name)
}

/// Check whether `name` is a valid Python identifier (Note: `"default"` is valid in Python!).
pub fn is_valid_python_identifier(name: &str) -> bool {
    const PY_KEYWORDS: &[&str] = &[
        "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
        "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global",
        "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return",
        "try", "while", "with", "yield",
    ];
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_') && !PY_KEYWORDS.contains(&name)
}

/// Check whether `name` is a valid JS property identifier (`obj.<name>` works even for `"default"`!).
pub fn is_valid_js_property_name(name: &str) -> bool {
    const FORBIDDEN_PROPS: &[&str] = &["__proto__", "prototype", "constructor"];
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        && !FORBIDDEN_PROPS.contains(&name)
}

/// Convert a hyphenated MCP server / namespace name (e.g. `"brave-search"`) into a safe
/// snake_case Python/JS identifier (`"brave_search"`).
pub fn sanitize_identifier_alias(raw: &str) -> String {
    if is_valid_python_identifier(raw) && is_valid_js_property_name(raw) {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert_str(0, "ns_");
    }
    if !is_valid_python_identifier(&out) || !is_valid_js_property_name(&out) {
        out.push_str("_ns");
    }
    out
}

// ==================== `.pyi` and `.d.ts` Rendering & Catalog ====================

/// Progressive-disclosure code artifacts and runtime introspection metadata built from [`PtcToolSpec`]s.
#[derive(Debug, Clone)]
pub struct PtcRenderedCatalog {
    /// Original tool specifications backing this catalog.
    pub specs: Vec<PtcToolSpec>,
    /// Human/agent-facing path shown in headers & docstrings (e.g. `"~/nanocell/tools"`).
    pub display_tools_dir: String,
    /// Virtual files for `<homeDir>/nanocell/tools` (`index.d.ts`, `__init__.pyi`, `<ns>.d.ts`, `<ns>.pyi`).
    pub files: BTreeMap<String, String>,
    /// Ordered list of active namespace names.
    pub namespaces: Vec<String>,
    /// Resolved description per namespace.
    pub namespace_descriptions: BTreeMap<String, String>,
    /// Sanitized file stem per namespace (`~/nanocell/tools/<stem>.{pyi,d.ts}`).
    pub namespace_stems: BTreeMap<String, String>,
    /// Map from sanitized snake_case alias -> canonical namespace name (for hyphenated MCP servers).
    pub namespace_aliases: BTreeMap<String, String>,
    /// Returned by `ptc.list(namespace)` in QuickJS (concrete `.d.ts` with docstring, path & all tools in `ns`).
    pub ts_by_namespace: BTreeMap<String, String>,
    /// Single-tool TS declaration returned by `String(ptc.<ns>.<tool>)` in QuickJS (keyed by `catalog_key`).
    pub ts_tool_code: BTreeMap<String, String>,
    /// Returned by `ptc.list(namespace)` in Monty (concrete `.pyi` with docstring, path & all tools in `ns`).
    pub py_by_namespace: BTreeMap<String, String>,
    /// Single-tool Python `.pyi` declaration attached as `__doc__` in Monty (keyed by `catalog_key`).
    pub py_tool_doc: BTreeMap<String, String>,
    /// Runtime builtin type hints for `typing.get_type_hints(...)` in Monty (keyed by `catalog_key`).
    pub py_tool_type_hints: BTreeMap<String, Vec<(String, &'static str)>>,
}

impl Default for PtcRenderedCatalog {
    fn default() -> Self {
        Self::build(&[], "~/nanocell/tools")
    }
}

impl PtcRenderedCatalog {
    fn resolve_ns_key<'a>(&'a self, raw_ns: &'a str) -> Option<&'a str> {
        let trimmed = raw_ns.trim();
        if trimmed.is_empty() {
            return None;
        }
        if self.ts_by_namespace.contains_key(trimmed) {
            return Some(trimmed);
        }
        self.namespace_aliases.get(trimmed).map(String::as_str)
    }

    /// Format the response for `ptc.list(ns)` in QuickJS (`.d.ts`).
    /// When `namespace` is `None` or empty, falls back to `render_ts_all(usage)`.
    pub fn lookup_ts_list(&self, namespace: Option<&str>, usage: &PtcUsageSnapshot) -> String {
        let Some(raw) = namespace.map(str::trim).filter(|s| !s.is_empty()) else {
            return self.render_ts_all(usage);
        };
        if let Some(canonical) = self.resolve_ns_key(raw)
            && let Some(code) = self.ts_by_namespace.get(canonical)
        {
            return code.clone();
        }
        let avail = if self.namespaces.is_empty() {
            "(none)".to_string()
        } else {
            self.namespaces
                .iter()
                .map(|n| format!("\"{n}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!("// Unknown namespace \"{raw}\". Available namespaces: {avail}\n")
    }

    /// Format the response for `ptc.list(ns)` in Monty (`.pyi`).
    /// When `namespace` is `None` or empty, falls back to `render_py_all(usage)`.
    pub fn lookup_py_list(&self, namespace: Option<&str>, usage: &PtcUsageSnapshot) -> String {
        let Some(raw) = namespace.map(str::trim).filter(|s| !s.is_empty()) else {
            return self.render_py_all(usage);
        };
        if let Some(canonical) = self.resolve_ns_key(raw)
            && let Some(code) = self.py_by_namespace.get(canonical)
        {
            return code.clone();
        }
        let avail = if self.namespaces.is_empty() {
            "(none)".to_string()
        } else {
            self.namespaces
                .iter()
                .map(|n| format!("\"{n}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!("# Unknown namespace \"{raw}\". Available namespaces: {avail}\n")
    }

    /// Render `ptc.all()` in Python `.pyi` syntax according to live usage counts:
    /// - `<= 50` total tools: expands all tools in every namespace.
    /// - `> 50` total tools: expands all `preset` tools + top recency/frequency dynamic & MCP tools
    ///   (`<= 50` total, `0..=5` per dynamic namespace), leaving cold namespaces as docstring + path only.
    pub fn render_py_all(&self, usage: &PtcUsageSnapshot) -> String {
        if self.namespaces.is_empty() {
            return "# No PTC tools registered.\n".to_string();
        }
        let selected = select_tools_for_all(&self.specs, usage);
        let dir_display = self.display_tools_dir.trim_end_matches('/');

        let mut all_td_defs = Vec::<String>::new();
        let mut used_td_names = HashSet::<String>::new();
        let mut classes_out = Vec::<String>::new();

        for ns in &self.namespaces {
            let stem = &self.namespace_stems[ns];
            let py_path = format!("{dir_display}/{stem}.pyi");
            let desc = &self.namespace_descriptions[ns];
            let shown_indices = selected.get(ns).cloned().unwrap_or_default();
            let total_in_ns = self
                .specs
                .iter()
                .filter(|s| s.effective_namespace() == ns)
                .count();

            let mut cls = String::new();
            let py_cls_ident = sanitize_identifier_alias(ns);
            if py_cls_ident != *ns {
                cls.push_str(&format!("# namespace: \"{ns}\"\n"));
            }
            cls.push_str(&format!("class {py_cls_ident}:\n"));
            write_py_namespace_docstring(&mut cls, desc, &py_path, "    ");

            for idx in &shown_indices {
                let spec = &self.specs[*idx];
                let prefix = pascal_case(&format!("{ns}_{}", spec.name));
                let (sig, _) = schema_to_py_params(
                    &spec.parameters_schema,
                    &prefix,
                    &mut Some(&mut all_td_defs),
                    &mut used_td_names,
                );
                let (ret_py, _) =
                    tool_return_py_type(spec, &prefix, &mut Some(&mut all_td_defs), &mut used_td_names);
                write_py_tool_method(&mut cls, spec, &sig, &ret_py, "    ", false);
            }

            if shown_indices.len() < total_in_ns {
                let hidden = total_in_ns - shown_indices.len();
                let noun = if hidden == 1 { "tool" } else { "tools" };
                cls.push_str(&format!(
                    "    # ... {hidden} more {noun} — call ptc.list({}) to inspect all {total_in_ns}\n",
                    py_string_literal(ns)
                ));
            }
            classes_out.push(cls.trim_end().to_string());
        }

        let mut out = String::new();
        for td in &all_td_defs {
            out.push_str(td.trim_end());
            out.push_str("\n\n");
        }
        out.push_str(&classes_out.join("\n\n"));
        out.push('\n');
        out
    }

    /// Render `ptc.all()` in TypeScript `.d.ts` syntax according to live usage counts.
    pub fn render_ts_all(&self, usage: &PtcUsageSnapshot) -> String {
        if self.namespaces.is_empty() {
            return "// No PTC tools registered.\n".to_string();
        }
        let selected = select_tools_for_all(&self.specs, usage);
        let dir_display = self.display_tools_dir.trim_end_matches('/');

        let mut blocks = Vec::<String>::new();
        for ns in &self.namespaces {
            let stem = &self.namespace_stems[ns];
            let ts_path = format!("{dir_display}/{stem}.d.ts");
            let desc = &self.namespace_descriptions[ns];
            let shown_indices = selected.get(ns).cloned().unwrap_or_default();
            let total_in_ns = self
                .specs
                .iter()
                .filter(|s| s.effective_namespace() == ns)
                .count();

            let mut blk = String::new();
            write_ts_namespace_jsdoc(&mut blk, desc, &ts_path, "");
            let ts_ns_ident = sanitize_identifier_alias(ns);
            if ts_ns_ident != *ns {
                blk.push_str(&format!("// Access via ptc[{}] or ptc.{ts_ns_ident}\n", serde_json::to_string(ns).unwrap_or_else(|_| format!("\"{ns}\""))));
            }
            blk.push_str(&format!("declare namespace ptc.{ts_ns_ident} {{\n"));
            for idx in &shown_indices {
                let spec = &self.specs[*idx];
                write_ts_tool_member(&mut blk, spec, "  ", false);
            }
            if shown_indices.len() < total_in_ns {
                let hidden = total_in_ns - shown_indices.len();
                let noun = if hidden == 1 { "tool" } else { "tools" };
                blk.push_str(&format!(
                    "  // ... {hidden} more {noun} — call ptc.list({}) to inspect all {total_in_ns}\n",
                    serde_json::to_string(ns).unwrap_or_else(|_| format!("\"{ns}\""))
                ));
            }
            blk.push('}');
            blocks.push(blk);
        }

        let mut out = blocks.join("\n\n");
        out.push('\n');
        out
    }

    /// Build the complete virtual file map (`~/nanocell/tools/<ns>.{pyi,d.ts}`, `index.d.ts`,
    /// `__init__.pyi`) and per-namespace `ptc.list(ns)` catalogs.
    pub fn build(specs: &[PtcToolSpec], display_tools_dir: &str) -> Self {
        let dir_display = display_tools_dir.trim_end_matches('/');
        let mut namespaces: Vec<String> = Vec::new();
        let mut grouped: BTreeMap<String, Vec<&PtcToolSpec>> = BTreeMap::new();
        let mut explicit_ns_desc: BTreeMap<String, String> = BTreeMap::new();

        for spec in specs {
            let ns = spec.effective_namespace().to_string();
            if !grouped.contains_key(&ns) {
                namespaces.push(ns.clone());
            }
            if !explicit_ns_desc.contains_key(&ns)
                && let Some(d) = spec
                    .namespace_description
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                explicit_ns_desc.insert(ns.clone(), d.to_string());
            }
            grouped.entry(ns).or_default().push(spec);
        }

        let mut namespace_descriptions = BTreeMap::new();
        for ns in &namespaces {
            let desc = explicit_ns_desc.get(ns).cloned().unwrap_or_else(|| {
                let count = grouped[ns].len();
                let noun = if count == 1 { "tool" } else { "tools" };
                match ns.as_str() {
                    PRESET_PTC_NAMESPACE => {
                        format!("Pre-registered initial tools ({count} {noun})")
                    }
                    DEFAULT_PTC_NAMESPACE => {
                        format!("Dynamically registered default tools ({count} {noun})")
                    }
                    other => format!("MCP / namespace \"{other}\" ({count} {noun})"),
                }
            });
            namespace_descriptions.insert(ns.clone(), desc);
        }

        let mut used_stems = HashSet::new();
        let mut namespace_stems: BTreeMap<String, String> = BTreeMap::new();
        let mut namespace_aliases: BTreeMap<String, String> = BTreeMap::new();
        for ns in &namespaces {
            let stem = sanitize_group_file_stem(ns, &mut used_stems);
            namespace_stems.insert(ns.clone(), stem);
            let alias = sanitize_identifier_alias(ns);
            if alias != *ns && !namespaces.contains(&alias) {
                namespace_aliases.entry(alias).or_insert_with(|| ns.clone());
            }
        }

        let mut files = BTreeMap::new();
        let mut ts_by_namespace = BTreeMap::new();
        let mut ts_tool_code = BTreeMap::new();
        let mut py_by_namespace = BTreeMap::new();
        let mut py_tool_doc = BTreeMap::new();
        let mut py_tool_type_hints = BTreeMap::new();

        for ns in &namespaces {
            let ns_specs = &grouped[ns];
            let stem = &namespace_stems[ns];
            let ns_desc = &namespace_descriptions[ns];
            let ts_file_name = format!("{stem}.d.ts");
            let py_file_name = format!("{stem}.pyi");
            let ts_header_path = format!("{dir_display}/{ts_file_name}");
            let py_header_path = format!("{dir_display}/{py_file_name}");
            let ts_ns_ident = sanitize_identifier_alias(ns);
            let py_cls_ident = sanitize_identifier_alias(ns);

            // 1. Build concrete `ptc.list(ns)` and `~/nanocell/tools/<ns>.d.ts` TypeScript code
            let mut ts_list = String::new();
            write_ts_namespace_jsdoc(&mut ts_list, ns_desc, &ts_header_path, "");
            if ts_ns_ident != *ns {
                ts_list.push_str(&format!(
                    "// Access via ptc[{}] or ptc.{ts_ns_ident}\n",
                    serde_json::to_string(ns).unwrap_or_else(|_| format!("\"{ns}\""))
                ));
            }
            ts_list.push_str(&format!("declare namespace ptc.{ts_ns_ident} {{\n"));
            for spec in ns_specs {
                write_ts_tool_member(&mut ts_list, spec, "  ", true);

                let mut single_ts = String::new();
                single_ts.push_str(&format!("// path: {ts_header_path}\n"));
                write_ts_tool_member(&mut single_ts, spec, "", true);
                ts_tool_code.insert(spec.catalog_key(), single_ts.trim_end().to_string());
            }
            ts_list.push_str("}\n");

            let mut ts_file = String::new();
            ts_file.push_str(&format!("// {ts_header_path}\n"));
            push_ts_ptc_result_interface(&mut ts_file);
            ts_file.push('\n');
            ts_file.push_str(&ts_list);
            if matches!(ns.as_str(), PRESET_PTC_NAMESPACE | DEFAULT_PTC_NAMESPACE) {
                // Also declare top-level `ptc.<tool>` aliases in `preset.d.ts` / `default.d.ts`.
                ts_file.push_str("\ndeclare namespace ptc {\n");
                for spec in ns_specs {
                    write_ts_flat_alias_member(&mut ts_file, spec, "  ");
                }
                ts_file.push_str("}\n");
            }

            files.insert(ts_file_name, ts_file);
            ts_by_namespace.insert(ns.clone(), ts_list);

            // 2. Build concrete `ptc.list(ns)` and `~/nanocell/tools/<ns>.pyi` Python code
            let mut py_defs = Vec::<String>::new();
            let mut py_methods = String::new();
            let mut used_td_names = HashSet::<String>::new();
            let mut needs_literal = false;

            for spec in ns_specs {
                let mut single_defs = Vec::<String>::new();
                let prefix = pascal_case(&format!("{ns}_{}", spec.name));
                let (full_sig, sig_lit) = schema_to_py_params(
                    &spec.parameters_schema,
                    &prefix,
                    &mut Some(&mut single_defs),
                    &mut used_td_names,
                );
                let (ret_py, ret_lit) = tool_return_py_type(
                    spec,
                    &prefix,
                    &mut Some(&mut single_defs),
                    &mut used_td_names,
                );
                needs_literal |= sig_lit | ret_lit;

                write_py_tool_method(&mut py_methods, spec, &full_sig, &ret_py, "    ", true);

                let mut single_py = String::new();
                single_py.push_str(&format!("# path: {py_header_path}\n"));
                for td in &single_defs {
                    single_py.push_str(td.trim_end());
                    single_py.push_str("\n\n");
                }
                single_py.push_str(&format!(
                    "# Call: await ptc.{py_cls_ident}.{}(...)\n",
                    spec.name
                ));
                write_py_tool_method(&mut single_py, spec, &full_sig, &ret_py, "", true);
                py_tool_doc.insert(spec.catalog_key(), single_py.trim_end().to_string());
                py_tool_type_hints.insert(
                    spec.catalog_key(),
                    schema_to_monty_type_hints(&spec.parameters_schema),
                );

                py_defs.extend(single_defs);
            }

            let mut py_list = String::new();
            for td in &py_defs {
                py_list.push_str(td.trim_end());
                py_list.push_str("\n\n");
            }
            if py_cls_ident != *ns {
                py_list.push_str(&format!("# namespace: \"{ns}\"\n"));
            }
            py_list.push_str(&format!("class {py_cls_ident}:\n"));
            write_py_namespace_docstring(&mut py_list, ns_desc, &py_header_path, "    ");
            if !py_methods.is_empty() {
                py_list.push_str(&py_methods);
            }

            let mut py_file = String::new();
            py_file.push_str(&format!("# {py_header_path}\n"));
            if needs_literal {
                py_file.push_str("from typing import Any, Generic, Literal, TypedDict, TypeVar\n\n");
            } else {
                py_file.push_str("from typing import Any, Generic, TypedDict, TypeVar\n\n");
            }
            push_py_ptc_result_typed_dict(&mut py_file);
            py_file.push('\n');
            py_file.push_str(&py_list);

            files.insert(py_file_name, py_file);
            py_by_namespace.insert(ns.clone(), py_list.trim_end().to_string() + "\n");
        }

        // 3. Build root `index.d.ts` and `__init__.pyi` under `~/nanocell/tools/`
        let mut ts_index = String::new();
        ts_index.push_str(&format!("// {dir_display}/index.d.ts\n"));
        for ns in &namespaces {
            let stem = &namespace_stems[ns];
            ts_index.push_str(&format!("/// <reference path=\"./{stem}.d.ts\" />\n"));
        }
        if !namespaces.is_empty() {
            ts_index.push('\n');
        }
        push_ts_ptc_result_interface(&mut ts_index);
        ts_index.push_str("\ndeclare namespace ptc {\n");
        let ts_ns_union = if namespaces.is_empty() {
            "string".to_string()
        } else {
            let mut lits: Vec<String> = namespaces
                .iter()
                .map(|g| serde_json::to_string(g).unwrap_or_else(|_| format!("\"{g}\"")))
                .collect();
            lits.push("string".to_string());
            lits.join(" | ")
        };
        ts_index.push_str("  /** Progressive-disclosure overview of all namespaces and hot/preset tools. */\n");
        ts_index.push_str("  function all(): string;\n");
        ts_index.push_str("  /** Concrete TypeScript declarations & docstrings for all tools in `ns`. */\n");
        ts_index.push_str(&format!("  function list(ns?: {ts_ns_union}): string;\n"));
        ts_index.push_str(
            "  function call<T = unknown>(tool: string, args?: Record<string, unknown>, binaryInput?: Uint8Array): Promise<PtcResult<T>>;\n",
        );
        for ns in &namespaces {
            let stem = &namespace_stems[ns];
            let desc = &namespace_descriptions[ns];
            let ts_ns_ident = sanitize_identifier_alias(ns);
            ts_index.push_str(&format!(
                "  /** {} — path: {dir_display}/{stem}.d.ts */\n",
                desc.replace("*/", "* /").replace('\n', " ")
            ));
            ts_index.push_str(&format!("  namespace {ts_ns_ident} {{}}\n"));
        }
        ts_index.push_str("}\n");

        let mut py_index = String::new();
        py_index.push_str(&format!("# {dir_display}/__init__.pyi\n"));
        if namespaces.is_empty() {
            py_index.push_str("from typing import Any, Generic, TypedDict, TypeVar\n\n");
        } else {
            py_index.push_str("from typing import Any, Generic, Literal, TypedDict, TypeVar\n\n");
        }
        push_py_ptc_result_typed_dict(&mut py_index);
        for ns in &namespaces {
            let stem = &namespace_stems[ns];
            let py_cls_ident = sanitize_identifier_alias(ns);
            py_index.push_str(&format!("\nfrom .{stem} import {py_cls_ident} as _{py_cls_ident}_cls\n"));
        }
        py_index.push_str("\nclass _PtcModule:\n");
        py_index.push_str(
            "    def all(self) -> str:\n        \"\"\"Progressive-disclosure overview of all namespaces and hot/preset tools.\"\"\"\n        ...\n",
        );
        let py_ns_param = if namespaces.is_empty() {
            "str | None = None".to_string()
        } else {
            let lits = namespaces
                .iter()
                .map(|g| py_string_literal(g))
                .collect::<Vec<_>>()
                .join(", ");
            format!("Literal[{lits}] | str | None = None")
        };
        py_index.push_str(&format!(
            "    def list(self, ns: {py_ns_param}) -> str:\n        \"\"\"Concrete .pyi declarations & docstrings for all tools in `ns`.\"\"\"\n        ...\n"
        ));
        py_index.push_str(
            "    async def call(self, tool: str, args: dict[str, Any] | None = None, binary_input: bytes | None = None) -> PtcResult[Any]: ...\n",
        );
        for ns in &namespaces {
            let stem = &namespace_stems[ns];
            let desc = &namespace_descriptions[ns];
            let py_cls_ident = sanitize_identifier_alias(ns);
            py_index.push_str(&format!(
                "    # {} — path: {dir_display}/{stem}.pyi\n",
                desc.replace('\n', " ")
            ));
            py_index.push_str(&format!("    {py_cls_ident}: type[_{py_cls_ident}_cls]\n"));
            if matches!(ns.as_str(), PRESET_PTC_NAMESPACE | DEFAULT_PTC_NAMESPACE) {
                for spec in &grouped[ns] {
                    if is_valid_identifier(&spec.name)
                        && !matches!(spec.name.as_str(), "all" | "list" | "call")
                    {
                        let mut dummy_defs = None;
                        let mut dummy_used = HashSet::new();
                        let (sig, _) = schema_to_py_params(
                            &spec.parameters_schema,
                            "",
                            &mut dummy_defs,
                            &mut dummy_used,
                        );
                        let (ret_py, _) =
                            tool_return_py_type(spec, "", &mut dummy_defs, &mut dummy_used);
                        let params = if sig.is_empty() {
                            "self".to_string()
                        } else {
                            format!("self, {sig}")
                        };
                        py_index.push_str(&format!(
                            "    async def {}({params}) -> {ret_py}: ...\n",
                            spec.name
                        ));
                    }
                }
            }
        }
        py_index.push_str("\nptc: _PtcModule\n");
        py_index.push_str("def all() -> str: ...\n");
        py_index.push_str(&format!("def list(ns: {py_ns_param}) -> str: ...\n"));
        py_index.push_str(
            "async def call(tool: str, args: dict[str, Any] | None = None, binary_input: bytes | None = None) -> PtcResult[Any]: ...\n",
        );

        files.insert("index.d.ts".to_string(), ts_index);
        files.insert("__init__.pyi".to_string(), py_index);

        Self {
            specs: specs.to_vec(),
            display_tools_dir: dir_display.to_string(),
            files,
            namespaces,
            namespace_descriptions,
            namespace_stems,
            namespace_aliases,
            ts_by_namespace,
            ts_tool_code,
            py_by_namespace,
            py_tool_doc,
            py_tool_type_hints,
        }
    }
}

fn write_py_namespace_docstring(out: &mut String, desc: &str, py_path: &str, indent: &str) {
    let clean_desc = desc.trim().replace("\"\"\"", "'''");
    out.push_str(&format!("{indent}\"\"\"\n"));
    if !clean_desc.is_empty() {
        for line in clean_desc.lines() {
            let trimmed = line.trim_end();
            if trimmed.is_empty() {
                out.push('\n');
            } else {
                out.push_str(&format!("{indent}{trimmed}\n"));
            }
        }
        out.push('\n');
    }
    out.push_str(&format!("{indent}path: {py_path}\n"));
    out.push_str(&format!("{indent}\"\"\"\n"));
}

fn write_ts_namespace_jsdoc(out: &mut String, desc: &str, ts_path: &str, indent: &str) {
    let clean_desc = desc.trim().replace("*/", "* /");
    out.push_str(&format!("{indent}/**\n"));
    if !clean_desc.is_empty() {
        for line in clean_desc.lines() {
            let trimmed = line.trim_end();
            if trimmed.is_empty() {
                out.push_str(&format!("{indent} *\n"));
            } else {
                out.push_str(&format!("{indent} * {trimmed}\n"));
            }
        }
        out.push_str(&format!("{indent} *\n"));
    }
    out.push_str(&format!("{indent} * path: {ts_path}\n"));
    out.push_str(&format!("{indent} */\n"));
}

fn push_ts_ptc_result_interface(out: &mut String) {
    out.push_str("interface PtcResult<T = unknown> {\n");
    out.push_str("  ok: boolean;\n");
    out.push_str("  data?: T;\n");
    out.push_str("  binary?: Uint8Array;\n");
    out.push_str("  mediaType?: string;\n");
    out.push_str("  error?: string;\n");
    out.push_str("}\n");
}

fn push_py_ptc_result_typed_dict(out: &mut String) {
    out.push_str("_T = TypeVar(\"_T\")\n\n");
    out.push_str("class PtcResult(TypedDict, Generic[_T], total=False):\n");
    out.push_str("    ok: bool\n");
    out.push_str("    data: _T\n");
    out.push_str("    binary: bytes\n");
    out.push_str("    media_type: str\n");
    out.push_str("    error: str\n");
}

fn format_ts_prop_key(key: &str) -> String {
    if is_valid_js_property_name(key) {
        key.to_string()
    } else {
        serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\""))
    }
}

fn collect_schema_param_docs(schema: &Value) -> Vec<(String, String)> {
    let Some(props) = schema
        .as_object()
        .and_then(|o| o.get("properties"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, v) in props {
        if let Some(desc) = v
            .as_object()
            .and_then(|o| o.get("description"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push((k.clone(), desc.replace('\n', " ")));
        }
    }
    out
}

fn schema_has_required_props(schema: &Value) -> bool {
    let Some(obj) = schema.as_object() else {
        return false;
    };
    let Some(props) = obj.get("properties").and_then(Value::as_object) else {
        return false;
    };
    obj.get("required")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|r| props.contains_key(r))
        })
}

fn tool_return_ts_type(spec: &PtcToolSpec) -> String {
    if spec.returns_binary {
        "Promise<PtcResult<Uint8Array>>".to_string()
    } else if let Some(out_schema) = &spec.output_schema {
        let inner = json_schema_field_to_ts(out_schema);
        format!("Promise<PtcResult<{inner}>>")
    } else {
        "Promise<PtcResult<unknown>>".to_string()
    }
}

fn tool_return_py_type(
    spec: &PtcToolSpec,
    type_prefix: &str,
    td_out: &mut Option<&mut Vec<String>>,
    used_td_names: &mut HashSet<String>,
) -> (String, bool) {
    if spec.returns_binary {
        ("PtcResult[bytes]".to_string(), false)
    } else if let Some(out_schema) = &spec.output_schema {
        let out_td = format!("{type_prefix}Output");
        let (inner, lit) = json_schema_field_to_py(out_schema, &out_td, td_out, used_td_names);
        (format!("PtcResult[{inner}]"), lit)
    } else {
        ("PtcResult[Any]".to_string(), false)
    }
}

fn write_ts_tool_member(
    out: &mut String,
    spec: &PtcToolSpec,
    indent: &str,
    include_param_docs: bool,
) {
    let param_docs = if include_param_docs {
        collect_schema_param_docs(&spec.parameters_schema)
    } else {
        Vec::new()
    };
    if !spec.description.is_empty() || !param_docs.is_empty() {
        if param_docs.is_empty() {
            let desc = spec.description.replace("*/", "* /").replace('\n', " ");
            out.push_str(&format!("{indent}/** {desc} */\n"));
        } else {
            out.push_str(&format!("{indent}/**\n"));
            if !spec.description.is_empty() {
                let desc = spec.description.replace("*/", "* /").replace('\n', " ");
                out.push_str(&format!("{indent} * {desc}\n"));
            }
            for (k, d) in &param_docs {
                let clean = d.replace("*/", "* /");
                out.push_str(&format!("{indent} * @param args.{k} {clean}\n"));
            }
            out.push_str(&format!("{indent} */\n"));
        }
    }
    let param_ts = schema_to_ts_type(&spec.parameters_schema);
    let args_opt = if schema_has_required_props(&spec.parameters_schema) {
        ""
    } else {
        "?"
    };
    let ret_ts = tool_return_ts_type(spec);
    let kw = if indent.is_empty() {
        "declare function"
    } else {
        "function"
    };
    if is_valid_identifier(&spec.name) {
        out.push_str(&format!(
            "{indent}{kw} {}(args{args_opt}: {param_ts}, binaryInput?: Uint8Array): {ret_ts};\n",
            spec.name
        ));
    } else {
        let qname = spec.catalog_key();
        out.push_str(&format!(
            "{indent}// Callable via ptc.call({}, args): {param_ts} => {ret_ts}\n",
            serde_json::to_string(&qname).unwrap_or_else(|_| format!("\"{qname}\""))
        ));
    }
}

fn write_ts_flat_alias_member(out: &mut String, spec: &PtcToolSpec, indent: &str) {
    if !is_valid_identifier(&spec.name)
        || matches!(spec.name.as_str(), "all" | "list" | "call")
    {
        return;
    }
    write_ts_tool_member(out, spec, indent, false);
}

/// Generate combined TypeScript ambient declarations from [`PtcToolSpec`]s.
pub fn generate_typescript_stubs(specs: &[PtcToolSpec]) -> String {
    let catalog = PtcRenderedCatalog::build(specs, "~/nanocell/tools");
    let mut out = String::new();
    out.push_str("// Auto-generated Nanocell PTC TypeScript declarations\n");
    push_ts_ptc_result_interface(&mut out);
    out.push_str("\ndeclare namespace ptc {\n");
    out.push_str("  function all(): string;\n");
    out.push_str("  function list(ns?: string): string;\n");
    out.push_str("  function call<T = unknown>(tool: string, args?: Record<string, unknown>, binaryInput?: Uint8Array): Promise<PtcResult<T>>;\n");
    for spec in specs {
        if spec.allow_flat_alias() {
            write_ts_flat_alias_member(&mut out, spec, "  ");
        }
    }
    out.push_str("}\n\n");
    for ns in &catalog.namespaces {
        if let Some(code) = catalog.ts_by_namespace.get(ns) {
            out.push_str(code);
            out.push('\n');
        }
    }
    out
}

fn write_py_tool_method(
    out: &mut String,
    spec: &PtcToolSpec,
    raw_params: &str,
    ret_py: &str,
    indent: &str,
    include_param_docs: bool,
) {
    let doc = spec.description.trim().replace("\"\"\"", "'''");
    let param_docs = if include_param_docs {
        collect_schema_param_docs(&spec.parameters_schema)
    } else {
        Vec::new()
    };
    if is_valid_python_identifier(&spec.name) {
        out.push_str(&format!(
            "{indent}async def {}({raw_params}) -> {ret_py}:\n",
            spec.name
        ));
        if !doc.is_empty() || !param_docs.is_empty() {
            if param_docs.is_empty() && !doc.contains('\n') {
                out.push_str(&format!("{indent}    \"\"\"{doc}\"\"\"\n"));
            } else {
                out.push_str(&format!("{indent}    \"\"\"\n"));
                if !doc.is_empty() {
                    for line in doc.lines() {
                        let t = line.trim_end();
                        if t.is_empty() {
                            out.push('\n');
                        } else {
                            out.push_str(&format!("{indent}    {t}\n"));
                        }
                    }
                    if !param_docs.is_empty() {
                        out.push('\n');
                    }
                }
                for (k, d) in &param_docs {
                    let clean = d.replace("\"\"\"", "'''");
                    out.push_str(&format!("{indent}    :param {k}: {clean}\n"));
                }
                out.push_str(&format!("{indent}    \"\"\"\n"));
            }
        } else {
            out.push_str(&format!("{indent}    ...\n"));
        }
        out.push('\n');
    } else {
        let qname = spec.catalog_key();
        let one_line_doc = doc.replace('\n', " ");
        out.push_str(&format!(
            "{indent}# Callable via await ptc.call({}, {{...}}) -> {ret_py}: {one_line_doc}\n",
            py_string_literal(&qname)
        ));
    }
}

/// Generate combined Python `.pyi` declarations from [`PtcToolSpec`]s.
pub fn generate_python_stubs(specs: &[PtcToolSpec]) -> String {
    let catalog = PtcRenderedCatalog::build(specs, "~/nanocell/tools");
    let mut out = String::new();
    out.push_str("# Auto-generated Nanocell PTC Python stubs\n");
    out.push_str("from typing import Any, Generic, Literal, TypedDict, TypeVar\n\n");
    push_py_ptc_result_typed_dict(&mut out);
    out.push('\n');
    for ns in &catalog.namespaces {
        if let Some(code) = catalog.py_by_namespace.get(ns) {
            out.push_str(code);
            out.push('\n');
        }
    }
    out.push_str("def all() -> str: ...\n");
    out.push_str("def list(ns: str | None = None) -> str: ...\n");
    out.push_str(
        "async def call(tool: str, args: dict[str, Any] | None = None, binary_input: bytes | None = None) -> PtcResult[Any]: ...\n",
    );
    for spec in specs {
        if spec.allow_flat_alias()
            && is_valid_python_identifier(&spec.name)
            && !matches!(spec.name.as_str(), "all" | "list" | "call")
        {
            let mut no_td = None;
            let mut used = HashSet::new();
            let (sig, _) = schema_to_py_params(&spec.parameters_schema, "", &mut no_td, &mut used);
            let (ret_py, _) = tool_return_py_type(spec, "", &mut no_td, &mut used);
            out.push_str(&format!(
                "async def {}({sig}) -> {ret_py}: ...\n",
                spec.name
            ));
        }
    }
    out
}

/// Generate the virtual `<homeDir>/nanocell/tools` directory contents (`index.d.ts`,
/// `__init__.pyi`, and per-namespace `<namespace>.d.ts` + `<namespace>.pyi` files).
pub fn generate_ptc_tool_files(specs: &[PtcToolSpec]) -> BTreeMap<String, String> {
    PtcRenderedCatalog::build(specs, "~/nanocell/tools").files
}

fn sanitize_group_file_stem(name: &str, used: &mut HashSet<String>) -> String {
    let mut stem: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    while stem.starts_with('-') {
        stem.remove(0);
    }
    if stem.is_empty() || stem == "index" || stem == "__init__" {
        stem = format!("ns_{stem}");
    }
    if used.insert(stem.clone()) {
        return stem;
    }
    let mut idx = 2usize;
    loop {
        let candidate = format!("{stem}_{idx}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        idx += 1;
    }
}

fn pascal_case(raw: &str) -> String {
    let mut out = String::new();
    for part in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    if out.is_empty() || out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert_str(0, "Ptc");
    }
    out
}

fn py_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn py_enum_literal_item(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(py_string_literal(s)),
        Value::Bool(b) => Some(if *b { "True" } else { "False" }.to_string()),
        Value::Number(n) => n.as_i64().map(|i| i.to_string()),
        Value::Null => Some("None".to_string()),
        _ => None,
    }
}

fn schema_to_ts_type(schema: &Value) -> String {
    let Some(obj) = schema.as_object() else {
        return "Record<string, unknown>".to_string();
    };
    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        if props.is_empty() {
            if let Some(add) = obj.get("additionalProperties") {
                if add == &Value::Bool(false) {
                    return "Record<string, never>".to_string();
                }
                if add.is_object() {
                    return format!("Record<string, {}>", json_schema_field_to_ts(add));
                }
            }
            return "Record<string, never>".to_string();
        }
        let required: Vec<&str> = obj
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        let mut fields = Vec::with_capacity(props.len());
        for (k, v) in props {
            let opt = if required.iter().any(|r| r == k) {
                ""
            } else {
                "?"
            };
            let key_fmt = format_ts_prop_key(k);
            let ts_ty = json_schema_field_to_ts(v);
            fields.push(format!("{key_fmt}{opt}: {ts_ty}"));
        }
        return format!("{{ {} }}", fields.join("; "));
    }
    if let Some(add) = obj.get("additionalProperties") {
        if add.is_object() {
            return format!("Record<string, {}>", json_schema_field_to_ts(add));
        }
        if add == &Value::Bool(false) {
            return "Record<string, never>".to_string();
        }
    }
    "Record<string, unknown>".to_string()
}

fn json_schema_field_to_ts(schema: &Value) -> String {
    let Some(obj) = schema.as_object() else {
        return "unknown".to_string();
    };
    if let Some(const_val) = obj.get("const") {
        return const_val.to_string();
    }
    if let Some(enum_vals) = obj.get("enum").and_then(Value::as_array) {
        let parts: Vec<String> = enum_vals.iter().map(|v| v.to_string()).collect();
        if !parts.is_empty() {
            return parts.join(" | ");
        }
    }
    if let Some(variants) = obj
        .get("anyOf")
        .or_else(|| obj.get("oneOf"))
        .and_then(Value::as_array)
    {
        let mut parts = Vec::new();
        for v in variants {
            let rendered = json_schema_field_to_ts(v);
            if !parts.contains(&rendered) {
                parts.push(rendered);
            }
        }
        if !parts.is_empty() {
            return parts.join(" | ");
        }
    }
    if let Some(type_arr) = obj.get("type").and_then(Value::as_array) {
        let mut parts = Vec::new();
        for t in type_arr.iter().filter_map(Value::as_str) {
            let mut single = obj.clone();
            single.insert("type".to_string(), Value::String(t.to_string()));
            let rendered = json_schema_field_to_ts(&Value::Object(single));
            if !parts.contains(&rendered) {
                parts.push(rendered);
            }
        }
        if !parts.is_empty() {
            return parts.join(" | ");
        }
    }
    match obj.get("type").and_then(Value::as_str) {
        Some("string") => "string".to_string(),
        Some("integer" | "number") => "number".to_string(),
        Some("boolean") => "boolean".to_string(),
        Some("null") => "null".to_string(),
        Some("array") => {
            if let Some(prefix) = obj.get("prefixItems").and_then(Value::as_array)
                && !prefix.is_empty()
            {
                let items: Vec<String> = prefix.iter().map(json_schema_field_to_ts).collect();
                return format!("[{}]", items.join(", "));
            }
            let item = obj
                .get("items")
                .map(json_schema_field_to_ts)
                .unwrap_or_else(|| "unknown".to_string());
            format!("Array<{item}>")
        }
        Some("object") => schema_to_ts_type(schema),
        None if obj.contains_key("properties") || obj.contains_key("additionalProperties") => {
            schema_to_ts_type(schema)
        }
        _ => "unknown".to_string(),
    }
}

fn schema_to_py_params(
    schema: &Value,
    type_prefix: &str,
    td_out: &mut Option<&mut Vec<String>>,
    used_td_names: &mut HashSet<String>,
) -> (String, bool) {
    let Some(obj) = schema.as_object() else {
        return ("**kwargs: Any".to_string(), false);
    };
    let Some(props) = obj.get("properties").and_then(Value::as_object) else {
        if obj.get("additionalProperties").is_some_and(|v| v != &Value::Bool(false)) {
            return ("**kwargs: Any".to_string(), false);
        }
        return (String::new(), false);
    };
    if props.is_empty() {
        return (String::new(), false);
    }
    let required: Vec<&str> = obj
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let mut req_parts = Vec::new();
    let mut opt_parts = Vec::new();
    let mut uses_literal = false;
    for (k, v) in props {
        if !is_valid_python_identifier(k) {
            continue;
        }
        let nested_name = format!("{type_prefix}{}", pascal_case(k));
        let (py_ty, field_lit) = json_schema_field_to_py(v, &nested_name, td_out, used_td_names);
        uses_literal |= field_lit;
        if required.iter().any(|r| r == k) {
            req_parts.push(format!("{k}: {py_ty}"));
        } else if py_ty.contains("None") {
            opt_parts.push(format!("{k}: {py_ty} = None"));
        } else {
            opt_parts.push(format!("{k}: {py_ty} | None = None"));
        }
    }
    req_parts.extend(opt_parts);
    (req_parts.join(", "), uses_literal)
}

fn json_schema_field_to_py(
    schema: &Value,
    suggested_td_name: &str,
    td_out: &mut Option<&mut Vec<String>>,
    used_td_names: &mut HashSet<String>,
) -> (String, bool) {
    let Some(obj) = schema.as_object() else {
        return ("Any".to_string(), false);
    };
    if let Some(const_val) = obj.get("const")
        && let Some(lit) = py_enum_literal_item(const_val)
    {
        if lit == "None" {
            return ("None".to_string(), false);
        }
        return (format!("Literal[{lit}]"), true);
    }
    if let Some(enum_vals) = obj.get("enum").and_then(Value::as_array) {
        let lits: Vec<String> = enum_vals
            .iter()
            .filter_map(py_enum_literal_item)
            .collect();
        if !lits.is_empty() {
            return (format!("Literal[{}]", lits.join(", ")), true);
        }
    }
    if let Some(variants) = obj
        .get("anyOf")
        .or_else(|| obj.get("oneOf"))
        .and_then(Value::as_array)
    {
        let mut parts = Vec::new();
        let mut uses_lit = false;
        for (i, v) in variants.iter().enumerate() {
            let var_td = format!("{suggested_td_name}Opt{}", i + 1);
            let (ty, lit) = json_schema_field_to_py(v, &var_td, td_out, used_td_names);
            uses_lit |= lit;
            if !parts.contains(&ty) {
                parts.push(ty);
            }
        }
        if !parts.is_empty() {
            return (parts.join(" | "), uses_lit);
        }
    }
    if let Some(type_arr) = obj.get("type").and_then(Value::as_array) {
        let mut parts = Vec::new();
        let mut uses_lit = false;
        for t in type_arr.iter().filter_map(Value::as_str) {
            let mut single = obj.clone();
            single.insert("type".to_string(), Value::String(t.to_string()));
            let (ty, lit) =
                json_schema_field_to_py(&Value::Object(single), suggested_td_name, td_out, used_td_names);
            uses_lit |= lit;
            if !parts.contains(&ty) {
                parts.push(ty);
            }
        }
        if !parts.is_empty() {
            return (parts.join(" | "), uses_lit);
        }
    }
    match obj.get("type").and_then(Value::as_str) {
        Some("string") => ("str".to_string(), false),
        Some("integer") => ("int".to_string(), false),
        Some("number") => ("float".to_string(), false),
        Some("boolean") => ("bool".to_string(), false),
        Some("null") => ("None".to_string(), false),
        Some("array") => {
            if let Some(prefix) = obj.get("prefixItems").and_then(Value::as_array)
                && !prefix.is_empty()
            {
                let mut items = Vec::with_capacity(prefix.len());
                let mut uses_lit = false;
                for (i, p) in prefix.iter().enumerate() {
                    let item_td = format!("{suggested_td_name}Item{}", i + 1);
                    let (ty, lit) = json_schema_field_to_py(p, &item_td, td_out, used_td_names);
                    uses_lit |= lit;
                    items.push(ty);
                }
                return (format!("tuple[{}]", items.join(", ")), uses_lit);
            }
            match obj.get("items") {
                Some(item_schema) => {
                    let item_td = format!("{suggested_td_name}Item");
                    let (inner, lit) =
                        json_schema_field_to_py(item_schema, &item_td, td_out, used_td_names);
                    (format!("list[{inner}]"), lit)
                }
                None => ("list[Any]".to_string(), false),
            }
        }
        Some("object") => render_py_object_schema(obj, suggested_td_name, td_out, used_td_names),
        None if obj.contains_key("properties") || obj.contains_key("additionalProperties") => {
            render_py_object_schema(obj, suggested_td_name, td_out, used_td_names)
        }
        _ => ("Any".to_string(), false),
    }
}

fn render_py_object_schema(
    obj: &serde_json::Map<String, Value>,
    suggested_td_name: &str,
    td_out: &mut Option<&mut Vec<String>>,
    used_td_names: &mut HashSet<String>,
) -> (String, bool) {
    if let Some(out_vec) = td_out.as_deref_mut()
        && let Some(props) = obj.get("properties").and_then(Value::as_object)
        && !props.is_empty()
    {
        let mut td_name = suggested_td_name.to_string();
        if !used_td_names.insert(td_name.clone()) {
            let mut idx = 2usize;
            loop {
                let cand = format!("{td_name}{idx}");
                if used_td_names.insert(cand.clone()) {
                    td_name = cand;
                    break;
                }
                idx += 1;
            }
        }
        let required: Vec<&str> = obj
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let all_required = props
            .keys()
            .filter(|k| is_valid_python_identifier(k))
            .all(|k| required.iter().any(|r| r == k));

        let mut nested_defs = Vec::<String>::new();
        let mut uses_lit = false;
        let mut fields = String::new();
        for (k, v) in props {
            if !is_valid_python_identifier(k) {
                continue;
            }
            let child_td = format!("{td_name}{}", pascal_case(k));
            let (fty, flit) = json_schema_field_to_py(
                v,
                &child_td,
                &mut Some(&mut nested_defs),
                used_td_names,
            );
            uses_lit |= flit;
            let desc_comment = v
                .as_object()
                .and_then(|o| o.get("description"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|d| format!("  # {}", d.replace('\n', " ")))
                .unwrap_or_default();
            let is_req = required.iter().any(|r| r == k);
            if !all_required && !is_req && !fty.contains("None") {
                fields.push_str(&format!("    {k}: {fty} | None{desc_comment}\n"));
            } else {
                fields.push_str(&format!("    {k}: {fty}{desc_comment}\n"));
            }
        }
        out_vec.extend(nested_defs);
        if !fields.is_empty() {
            let header = if all_required {
                format!("class {td_name}(TypedDict):\n")
            } else {
                format!("class {td_name}(TypedDict, total=False):\n")
            };
            out_vec.push(format!("{header}{fields}"));
            return (td_name, uses_lit);
        }
    }
    if let Some(add) = obj.get("additionalProperties")
        && add.is_object()
    {
        let val_td = format!("{suggested_td_name}Value");
        let (val_ty, lit) = json_schema_field_to_py(add, &val_td, td_out, used_td_names);
        return (format!("dict[str, {val_ty}]"), lit);
    }
    ("dict[str, Any]".to_string(), false)
}

fn schema_to_monty_type_hints(schema: &Value) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    if let Some(props) = schema
        .as_object()
        .and_then(|o| o.get("properties"))
        .and_then(Value::as_object)
    {
        for (k, v) in props {
            if !is_valid_python_identifier(k) {
                continue;
            }
            let ty = match v.as_object().and_then(|o| o.get("type")).and_then(Value::as_str) {
                Some("string") => "str",
                Some("integer") => "int",
                Some("number") => "float",
                Some("boolean") => "bool",
                Some("array") => "list",
                Some("object") => "dict",
                _ => "object",
            };
            out.push((k.clone(), ty));
        }
    }
    out.push(("return".to_string(), "dict"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mcp_openai_anthropic_and_nanocell_json_definitions() {
        let raw = r#"[
            {
                "type": "function",
                "function": {
                    "name": "openai_weather",
                    "description": "Get current weather",
                    "parameters": {
                        "type": "object",
                        "properties": { "city": { "type": "string" } },
                        "required": ["city"]
                    }
                }
            },
            {
                "name": "claude_search",
                "description": "Anthropic search tool",
                "input_schema": {
                    "type": "object",
                    "properties": { "query": { "type": "string" } },
                    "required": ["query"]
                }
            },
            {
                "serverName": "github",
                "description": "GitHub MCP server for issues and pull requests",
                "tools": [
                    {
                        "name": "create_issue",
                        "description": "Create a GitHub issue",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "title": { "type": "string" },
                                "labels": { "type": "array", "items": { "type": "string" } }
                            },
                            "required": ["title"]
                        },
                        "outputSchema": {
                            "type": "object",
                            "additionalProperties": { "type": "string" }
                        }
                    }
                ]
            }
        ]"#;

        let specs = parse_ptc_tools_json(raw, &PtcJsonParseOptions::default()).unwrap();
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].effective_namespace(), "default");
        assert_eq!(specs[1].effective_namespace(), "default");
        assert_eq!(specs[2].effective_namespace(), "github");
        assert_eq!(
            specs[2].namespace_description.as_deref(),
            Some("GitHub MCP server for issues and pull requests")
        );

        let catalog = PtcRenderedCatalog::build(&specs, "~/nanocell/tools");
        // No single-tool `.pyi` files — only `__init__.pyi`, `index.d.ts`, `default.{pyi,d.ts}`, `github.{pyi,d.ts}`
        let file_names: Vec<&str> = catalog.files.keys().map(String::as_str).collect();
        assert_eq!(
            file_names,
            vec![
                "__init__.pyi",
                "default.d.ts",
                "default.pyi",
                "github.d.ts",
                "github.pyi",
                "index.d.ts"
            ]
        );

        let usage = PtcUsageSnapshot::default();
        let py_gh = catalog.lookup_py_list(Some("github"), &usage);
        assert!(py_gh.contains("class github:"));
        assert!(py_gh.contains("GitHub MCP server for issues and pull requests"));
        assert!(py_gh.contains("path: ~/nanocell/tools/github.pyi"));
        assert!(py_gh.contains(
            "async def create_issue(title: str, labels: list[str] | None = None) -> PtcResult[dict[str, str]]:"
        ));

        let ts_gh = catalog.lookup_ts_list(Some("github"), &usage);
        assert!(ts_gh.contains("path: ~/nanocell/tools/github.d.ts"));
        assert!(ts_gh.contains("declare namespace ptc.github {"));
        assert!(ts_gh.contains("Promise<PtcResult<Record<string, string>>>"));

        // Under 50 tools: `all()` expands all namespaces completely
        let py_all = catalog.render_py_all(&usage);
        assert!(py_all.contains("async def openai_weather(city: str)"));
        assert!(py_all.contains("async def claude_search(query: str)"));
        assert!(py_all.contains("async def create_issue(title: str"));
    }

    #[test]
    fn progressive_disclosure_caps_at_50_total_and_0_to_5_per_dynamic_namespace() {
        let mut specs = Vec::new();
        // 3 pre-registered tools (`preset: true`, not counted, always shown)
        for i in 0..3 {
            specs.push(PtcToolSpec {
                name: format!("preset_fn_{i}"),
                namespace: None,
                namespace_description: Some("Core preset tools".to_string()),
                description: format!("Preset tool {i}"),
                parameters_schema: serde_json::json!({
                    "type": "object",
                    "properties": { "x": { "type": "integer" } },
                    "required": ["x"]
                }),
                preset: true,
                ..PtcToolSpec::default()
            });
        }
        // 60 dynamic MCP tools across 6 servers (10 tools each -> 63 total > 50!)
        for ns_idx in 0..6 {
            for t_idx in 0..10 {
                specs.push(PtcToolSpec {
                    name: format!("tool_{ns_idx}_{t_idx}"),
                    namespace: Some(format!("mcp_{ns_idx}")),
                    namespace_description: Some(format!("MCP server {ns_idx}")),
                    description: format!("Tool {t_idx} in server {ns_idx}"),
                    parameters_schema: serde_json::json!({
                        "type": "object",
                        "properties": { "arg": { "type": "string" } },
                        "required": ["arg"]
                    }),
                    preset: false,
                    ..PtcToolSpec::default()
                });
            }
        }

        let catalog = PtcRenderedCatalog::build(&specs, "~/nanocell/tools");
        let mut usage = PtcUsageSnapshot::default();

        // Cold start (0 dynamic calls): preset shows all 3 tools; all 6 MCP namespaces show 0 tools (docstring + path only)!
        let cold_py = catalog.render_py_all(&usage);
        assert!(cold_py.contains("async def preset_fn_0"));
        assert!(cold_py.contains("async def preset_fn_2"));
        assert!(cold_py.contains("class mcp_0:"));
        assert!(cold_py.contains("path: ~/nanocell/tools/mcp_0.pyi"));
        assert!(!cold_py.contains("async def tool_0_0"));

        // Historical heavy calls in mcp_0 (5 hot tools called 50..10 times + 2 one-off tools -> capped at MAX 5!)
        let hist_counts = [50, 40, 30, 20, 10, 1, 1];
        for (t_idx, &cnt) in hist_counts.iter().enumerate() {
            for _ in 0..cnt {
                usage.record_call(&format!("mcp_0.tool_0_{t_idx}"));
            }
        }
        // Push 60 intermediate calls in mcp_1..mcp_4 to age mcp_0's recency
        for _ in 0..15 {
            for ns_idx in 1..5 {
                usage.record_call(&format!("mcp_{ns_idx}.tool_{ns_idx}_0"));
            }
        }
        // Recent burst in mcp_5 (`tool_5_9` called 3 times right now!)
        for _ in 0..3 {
            usage.record_call("mcp_5.tool_5_9");
        }

        let selected = select_tools_for_all(&specs, &usage);
        // Preset shows all 3
        assert_eq!(selected["preset"].len(), 3);
        // mcp_0 had 7 called tools, capped at MAX = 5!
        assert_eq!(selected["mcp_0"].len(), 5);
        // mcp_5's recent hot tool_5_9 is surfaced!
        assert_eq!(selected["mcp_5"].len(), 1);
        assert_eq!(specs[selected["mcp_5"][0]].name, "tool_5_9");

        let warm_py = catalog.render_py_all(&usage);
        assert!(warm_py.contains("async def tool_0_0"));
        assert!(!warm_py.contains("async def tool_0_6"));
        assert!(warm_py.contains("async def tool_5_9"));
    }
}
