use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use serde_json::Value;
use tokio::sync::Semaphore;

use crate::in_process::CancelToken;

use super::{
    DEFAULT_MAX_CONCURRENT_PTC, DEFAULT_MAX_PTC_BINARY_INPUT_BYTES, DEFAULT_PTC_NAMESPACE,
    PRESET_PTC_NAMESPACE, PtcToolSpec, PtcUsageSnapshot, PtcUsageTracker,
};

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

/// Resolve a requested tool key (e.g. `"github.search"`, `"github__search"`,
/// `"preset.search_docs"`, `"default.echo"`, or flat `"echo"`) against a slice of [`PtcToolSpec`]s.
pub fn resolve_ptc_spec<'a>(specs: &'a [PtcToolSpec], requested: &str) -> Option<&'a PtcToolSpec> {
    if let Some(exact) = specs.iter().find(|s| {
        s.catalog_key() == requested
            || s.dispatch_name() == requested
            || s.schema_name() == requested
    }) {
        return Some(exact);
    }
    if let Some((ns_part, tool_part)) = requested.split_once("__")
        && let Some(found) = specs.iter().find(|s| {
            s.name == tool_part
                && (s.effective_namespace() == ns_part
                    || sanitize_identifier_alias(s.effective_namespace()) == ns_part)
        })
    {
        return Some(found);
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

    /// Search registered PTC tools using BM25 over `<namespace>__<name>`, descriptions, and params.
    pub fn search_tools(
        &self,
        query: &str,
        opts: &super::PtcSearchOptions,
    ) -> Vec<super::PtcSearchMatch> {
        let specs = self.list_specs();
        super::search_ptc_tools(&specs, query, opts)
    }

    /// Render BM25 search hits in Agent-Native (`"agent"`), QuickJS (`"ts"`), or Monty (`"py"`) format.
    pub fn render_search(
        &self,
        query: &str,
        opts: &super::PtcSearchOptions,
        format: &str,
    ) -> String {
        let specs = self.list_specs();
        super::render_ptc_search_results(&specs, None, query, opts, format)
    }

    /// Export all (or namespace-filtered) registered PTC tool schemas for Claude Code `defer_loading`.
    pub fn export_tool_schemas(
        &self,
        opts: &super::PtcSchemaExportOptions,
    ) -> Vec<super::PtcToolSchemaEntry> {
        let specs = self.list_specs();
        super::export_ptc_tool_schemas(&specs, opts)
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
