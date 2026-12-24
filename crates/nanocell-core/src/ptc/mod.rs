//! Binary-safe Programmatic Tool Calling (PTC) protocol, multi-format JSON/MCP tool parser,
//! recency + frequency usage tracker, and progressive-disclosure `.d.ts` / `.pyi` catalog.
//!
//! PTC is dedicated to in-process code runtimes (QuickJS TS/JS and Monty Python), strictly
//! separated from `HostCommandBus` (which serves shell CLI commands).
//!
//! Tools are organized in two tiers: `namespace` -> `tools`:
//! - **Pre-registered initial tools (`preset: true`)**: default to namespace `"preset"`,
//!   excluded from call-count tracking, and always expanded first in `ptc.all()`.
//! - **MCP servers**: each MCP server maps to its own `namespace` (with server description).
//! - **Dynamically registered tools**: placed in their declared `namespace`, or `"default"`
//!   when uncategorized.
//!
//! Inside QuickJS and Monty, sandbox code imports or accesses `ptc`:
//! - `ptc.all()` — lightweight progressive-disclosure overview across all namespaces:
//!   - When total tools `<= 16`: expands every namespace with concise signatures.
//!   - When total tools `> 16`: always expands all `preset` tools plus a small hot working set
//!     of recently/frequently used dynamic & MCP tools (up to `12` hot tools total, at most `4`
//!     per namespace, fairly distributed across active namespaces and rendered in stable
//!     registration order for prompt-cache stability). Unexpanded tools and cold namespaces are
//!     rendered as a compact 1-line-per-namespace directory with tool-name previews, stub paths,
//!     and pointers to `ptc.search(query)` / `ptc.list(ns)`.
//! - `ptc.list(ns)` — full concrete `.pyi` (Monty) or `.d.ts` (QuickJS) declarations and
//!   parameter docstrings for all tools in `ns`.
//! - `ptc.search(query, limit?, ns?)` — BM25 keyword search returning up to 8 matching tools.

use serde::{Deserialize, Serialize};
use serde_json::Value;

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
/// Tool-count threshold above which `ptc.all()` switches to lightweight directory + small hot set.
pub const PTC_PROGRESSIVE_THRESHOLD: usize = 16;
/// Maximum hot (non-preset) tools expanded in `ptc.all()` when total tools exceed
/// [`PTC_PROGRESSIVE_THRESHOLD`]. `preset: true` tools are always expanded independently.
pub const PTC_ALL_MAX_TOOLS: usize = 12;
/// Maximum hot (non-preset) tools expanded per namespace in `ptc.all()` under progressive disclosure.
pub const PTC_ALL_MAX_TOOLS_PER_NAMESPACE: usize = 4;
/// Maximum tool names listed inline per cold or truncated namespace in `ptc.all()`'s compact directory.
pub const PTC_ALL_DIRECTORY_PREVIEW_TOOLS: usize = 6;
/// Per-switch exponential decay factor for recency scoring (`half-life ≈ 6.6` distinct tool switches).
pub const PTC_RECENCY_DECAY: f64 = 0.90;

/// Declarative metadata describing a host or MCP tool exposed to PTC code runtimes.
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

    /// Canonical Claude Code / BM25 tool identifier prefixed with its effective namespace
    /// (`"<effective_namespace>__<name>"`, sanitized to `^[a-zA-Z0-9_-]{1,64}$`).
    pub fn schema_name(&self) -> String {
        search::build_prefixed_tool_name(self.effective_namespace(), &self.name)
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
        let required: std::collections::HashSet<&str> = obj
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
            if required.contains(k.as_str()) {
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

mod parser;
mod registry;
mod render;
mod search;
mod usage;
mod wit_bridge;

pub use parser::{PtcJsonParseOptions, parse_ptc_tools_json, parse_ptc_tools_value};
pub use registry::{
    PtcPayload, PtcRegistry, PtcToolFuture, PtcToolHandler, PtcToolRequest, PtcToolResponse,
    is_valid_identifier, is_valid_js_property_name, is_valid_python_identifier,
    resolve_ptc_spec, sanitize_identifier_alias,
};
pub use render::{
    PtcRenderedCatalog, generate_ptc_tool_files, generate_python_stubs, generate_typescript_stubs,
};
pub use search::{
    DEFAULT_PTC_SEARCH_LIMIT, MAX_PTC_SEARCH_LIMIT, PtcSchemaExportOptions, PtcSearchMatch,
    PtcSearchOptions, PtcToolSchemaEntry, build_prefixed_tool_name, build_search_tool_schema,
    export_ptc_tool_schemas, ptc_call_expr, render_ptc_search_results, search_ptc_tools,
    search_ptc_tools_with_total, tokenize_for_bm25,
};
pub use usage::{PtcToolUsageEntry, PtcUsageSnapshot, PtcUsageTracker, select_tools_for_all};
pub use wit_bridge::{WitPtcRegisterOptions, WitPtcRegistry, wit_func_spec_to_ptc_spec};

#[cfg(test)]
mod tests;
