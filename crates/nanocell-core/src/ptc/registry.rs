use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use serde_json::Value;
use tokio::sync::Semaphore;

use crate::in_process::CancelToken;

use super::{
    DEFAULT_MAX_CONCURRENT_PTC, DEFAULT_MAX_PTC_BINARY_INPUT_BYTES, DEFAULT_PTC_NAMESPACE,
    PRESET_PTC_NAMESPACE, PtcRenderedCatalog, PtcToolSpec, PtcUsageSnapshot, PtcUsageTracker,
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

#[inline]
fn matches_qualified(ns: &str, name: &str, sep: &str, target: &str) -> bool {
    target.len() == ns.len() + sep.len() + name.len()
        && target.starts_with(ns)
        && target[ns.len()..].starts_with(sep)
        && target.ends_with(name)
}

#[inline]
fn matches_dispatch_name(spec: &PtcToolSpec, target: &str) -> bool {
    match spec
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None | Some(PRESET_PTC_NAMESPACE) | Some(DEFAULT_PTC_NAMESPACE) => spec.name == target,
        Some(ns) => matches_qualified(ns, &spec.name, ".", target),
    }
}

/// Resolve a requested tool key (e.g. `"github.search"`, `"github__search"`,
/// `"preset.search_docs"`, `"default.echo"`, or flat `"echo"`) against a slice of [`PtcToolSpec`]s.
pub fn resolve_ptc_spec<'a>(specs: &'a [PtcToolSpec], requested: &str) -> Option<&'a PtcToolSpec> {
    let has_dunder = requested.contains("__");
    if let Some(exact) = specs.iter().find(|s| {
        matches_qualified(s.effective_namespace(), &s.name, ".", requested)
            || matches_dispatch_name(s, requested)
            || (has_dunder && s.schema_name() == requested)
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

/// Build an O(1) lookup index matching the exact precedence rules of [`resolve_ptc_spec`].
pub(crate) fn build_ptc_lookup_index(specs: &[PtcToolSpec]) -> HashMap<String, usize> {
    let mut index = HashMap::with_capacity(specs.len() * 4);
    // 1. Exact qualified (`ns.tool`), dispatch name, and schema name (`ns__tool`) — spec order wins.
    for (idx, s) in specs.iter().enumerate() {
        index.entry(s.catalog_key()).or_insert(idx);
        index.entry(s.dispatch_name()).or_insert(idx);
        index.entry(s.schema_name()).or_insert(idx);
    }
    // 2. Dunder fallback (`ns__tool` or `sanitized_ns__tool`).
    for (idx, s) in specs.iter().enumerate() {
        let eff = s.effective_namespace();
        let alias = sanitize_identifier_alias(eff);
        if alias != eff {
            index
                .entry(format!("{alias}__{}", s.name))
                .or_insert(idx);
        }
    }
    // 3. Flat lookup for `preset` first, then `default`.
    for (idx, s) in specs.iter().enumerate() {
        if s.effective_namespace() == PRESET_PTC_NAMESPACE {
            index.entry(s.name.clone()).or_insert(idx);
        }
    }
    for (idx, s) in specs.iter().enumerate() {
        if s.effective_namespace() == DEFAULT_PTC_NAMESPACE {
            index.entry(s.name.clone()).or_insert(idx);
        }
    }
    // 4. Sanitized dotted alias (`brave_search.search` -> `brave-search.search`).
    for (idx, s) in specs.iter().enumerate() {
        let eff = s.effective_namespace();
        let alias = sanitize_identifier_alias(eff);
        if alias != eff {
            index.entry(format!("{alias}.{}", s.name)).or_insert(idx);
        }
    }
    index
}

#[derive(Default)]
struct PtcSpecTable {
    specs: Vec<PtcToolSpec>,
    by_catalog_key: HashMap<String, usize>,
    lookup_index: HashMap<String, usize>,
}

impl PtcSpecTable {
    fn rebuild_indices(&mut self) {
        self.by_catalog_key.clear();
        self.by_catalog_key.reserve(self.specs.len());
        for (idx, s) in self.specs.iter().enumerate() {
            self.by_catalog_key.insert(s.catalog_key(), idx);
        }
        self.lookup_index = build_ptc_lookup_index(&self.specs);
    }

    #[inline]
    fn resolve(&self, requested: &str) -> Option<&PtcToolSpec> {
        self.lookup_index
            .get(requested)
            .and_then(|&idx| self.specs.get(idx))
    }

    #[inline]
    fn resolve_index(&self, requested: &str) -> Option<usize> {
        self.lookup_index.get(requested).copied()
    }
}

/// Registry storing PTC tool specifications, live usage tracker, dispatch handler, and concurrency limiter.
pub struct PtcRegistry {
    specs: RwLock<PtcSpecTable>,
    catalog_cache: RwLock<Option<(String, Arc<PtcRenderedCatalog>)>>,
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
            specs: RwLock::new(PtcSpecTable::default()),
            catalog_cache: RwLock::new(None),
            usage: Arc::new(PtcUsageTracker::new()),
            handler: RwLock::new(None),
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            default_max_binary_input_bytes,
        }
    }

    fn invalidate_catalog_cache(&self) {
        if let Ok(mut guard) = self.catalog_cache.write() {
            *guard = None;
        }
    }

    /// Borrow registered specs without cloning all tool schemas.
    pub fn with_specs<R>(&self, f: impl FnOnce(&[PtcToolSpec]) -> R) -> R {
        match self.specs.read() {
            Ok(guard) => f(&guard.specs),
            Err(poisoned) => f(&poisoned.into_inner().specs),
        }
    }

    /// Return a cached [`PtcRenderedCatalog`] for `display_tools_dir`, rebuilding only when
    /// registered specs change or a different `display_tools_dir` is requested.
    pub fn rendered_catalog(&self, display_tools_dir: &str) -> Arc<PtcRenderedCatalog> {
        let dir_key = display_tools_dir.trim_end_matches('/');
        if let Ok(guard) = self.catalog_cache.read()
            && let Some((cached_dir, cat)) = guard.as_ref()
            && cached_dir == dir_key
        {
            return Arc::clone(cat);
        }
        let built = self.with_specs(|specs| Arc::new(PtcRenderedCatalog::build(specs, display_tools_dir)));
        if let Ok(mut guard) = self.catalog_cache.write() {
            *guard = Some((dir_key.to_string(), Arc::clone(&built)));
        }
        built
    }

    pub fn usage_tracker(&self) -> Arc<PtcUsageTracker> {
        Arc::clone(&self.usage)
    }

    pub fn usage_snapshot(&self) -> PtcUsageSnapshot {
        self.usage.snapshot()
    }

    pub fn record_tool_call(&self, requested_tool: &str) {
        let key_opt = self.specs.read().ok().and_then(|g| {
            g.resolve(requested_tool)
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
                if let Some(&idx) = guard.by_catalog_key.get(&key) {
                    guard.specs[idx] = spec;
                } else {
                    let idx = guard.specs.len();
                    guard.specs.push(spec);
                    guard.by_catalog_key.insert(key, idx);
                }
            }
            guard.lookup_index = build_ptc_lookup_index(&guard.specs);
        }
        self.invalidate_catalog_cache();
    }

    /// Atomically replace the entire registered PTC tool table (pass an empty `Vec` to clear).
    pub fn replace_specs(&self, new_specs: Vec<PtcToolSpec>) {
        let mut table = PtcSpecTable {
            specs: Vec::with_capacity(new_specs.len()),
            by_catalog_key: HashMap::with_capacity(new_specs.len()),
            lookup_index: HashMap::new(),
        };
        for spec in new_specs {
            let key = spec.catalog_key();
            if let Some(&idx) = table.by_catalog_key.get(&key) {
                table.specs[idx] = spec;
            } else {
                let idx = table.specs.len();
                table.specs.push(spec);
                table.by_catalog_key.insert(key, idx);
            }
        }
        table.lookup_index = build_ptc_lookup_index(&table.specs);
        if let Ok(mut guard) = self.specs.write() {
            *guard = table;
        }
        self.invalidate_catalog_cache();
    }

    pub fn has_tool(&self, name: &str) -> bool {
        self.specs
            .read()
            .map(|g| g.resolve(name).is_some())
            .unwrap_or(false)
    }

    pub fn resolve_spec(&self, name: &str) -> Option<PtcToolSpec> {
        self.specs
            .read()
            .ok()
            .and_then(|g| g.resolve(name).cloned())
    }

    /// Remove a single PTC tool by name or qualified identifier, returning its `catalog_key`.
    pub fn remove_tool(&self, name_or_qualified: &str) -> Option<String> {
        let removed = {
            let mut guard = self.specs.write().ok()?;
            let idx = guard.resolve_index(name_or_qualified)?;
            let key = guard.specs.remove(idx).catalog_key();
            guard.rebuild_indices();
            Some(key)
        };
        if removed.is_some() {
            self.invalidate_catalog_cache();
        }
        removed
    }

    /// Remove a batch of PTC tools by name or qualified identifier in O(K + N) time.
    pub fn remove_tools(&self, names: &[String]) -> Vec<String> {
        if names.is_empty() {
            return Vec::new();
        }
        let removed = {
            let Ok(mut guard) = self.specs.write() else {
                return Vec::new();
            };
            let mut to_remove: HashSet<usize> = HashSet::with_capacity(names.len());
            for name in names {
                if let Some(idx) = guard.resolve_index(name) {
                    to_remove.insert(idx);
                }
            }
            if to_remove.is_empty() {
                return Vec::new();
            }
            let mut removed = Vec::with_capacity(to_remove.len());
            let mut idx = 0usize;
            guard.specs.retain(|s| {
                let keep = !to_remove.contains(&idx);
                if !keep {
                    removed.push(s.catalog_key());
                }
                idx += 1;
                keep
            });
            guard.rebuild_indices();
            removed
        };
        if !removed.is_empty() {
            self.invalidate_catalog_cache();
        }
        removed
    }

    /// Remove all registered PTC tools belonging to `namespace` (or its sanitized alias).
    /// Returns the removed tools' `catalog_key`s.
    pub fn remove_namespace(&self, namespace: &str) -> Vec<String> {
        let target = namespace.trim();
        if target.is_empty() {
            return Vec::new();
        }
        let removed = {
            let Ok(mut guard) = self.specs.write() else {
                return Vec::new();
            };
            let mut removed = Vec::new();
            guard.specs.retain(|s| {
                let eff = s.effective_namespace();
                let matches = eff == target || sanitize_identifier_alias(eff) == target;
                if matches {
                    removed.push(s.catalog_key());
                    false
                } else {
                    true
                }
            });
            if !removed.is_empty() {
                guard.rebuild_indices();
            }
            removed
        };
        if !removed.is_empty() {
            self.invalidate_catalog_cache();
        }
        removed
    }

    /// Clear all registered PTC tool specifications. Returns `true` if any were removed.
    pub fn clear_specs(&self) -> bool {
        let cleared = {
            let Ok(mut guard) = self.specs.write() else {
                return false;
            };
            if guard.specs.is_empty() {
                return false;
            }
            guard.specs.clear();
            guard.by_catalog_key.clear();
            guard.lookup_index.clear();
            true
        };
        if cleared {
            self.invalidate_catalog_cache();
        }
        cleared
    }

    /// List registered tool dispatch identifiers (`"<namespace>.<name>"` or flat `"<name>"`).
    pub fn list_dispatch_names(&self) -> Vec<String> {
        self.specs
            .read()
            .map(|g| g.specs.iter().map(PtcToolSpec::dispatch_name).collect())
            .unwrap_or_default()
    }

    /// List active effective 2-tier namespaces in registration order.
    pub fn list_namespaces(&self) -> Vec<String> {
        let Ok(guard) = self.specs.read() else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for s in guard.specs.iter() {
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
            None => guard.specs.clone(),
            Some(ns) => guard
                .specs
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
            .map(|g| g.specs.clone())
            .unwrap_or_default()
    }

    /// Search registered PTC tools using cached BM25 over `<namespace>__<name>`, descriptions, and params.
    pub fn search_tools(
        &self,
        query: &str,
        opts: &super::PtcSearchOptions,
    ) -> Vec<super::PtcSearchMatch> {
        let catalog = self.rendered_catalog("~/nanocell/tools");
        catalog.search_with_total(query, opts).0
    }

    /// Render BM25 search hits in Agent-Native (`"agent"`), QuickJS (`"ts"`), or Monty (`"py"`) format.
    pub fn render_search(
        &self,
        query: &str,
        opts: &super::PtcSearchOptions,
        format: &str,
    ) -> String {
        let catalog = self.rendered_catalog("~/nanocell/tools");
        super::render_ptc_search_results(&catalog.specs, Some(&catalog), query, opts, format)
    }

    /// Export all (or namespace-filtered) registered PTC tool schemas for Claude Code `defer_loading`.
    pub fn export_tool_schemas(
        &self,
        opts: &super::PtcSchemaExportOptions,
    ) -> Vec<super::PtcToolSchemaEntry> {
        self.with_specs(|specs| super::export_ptc_tool_schemas(specs, opts))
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
            .and_then(|g| g.resolve(&req.tool).cloned())?;

        // Normalize request fields for the host callback.
        req.tool = spec.dispatch_name();
        req.namespace = spec.effective_namespace().to_string();
        req.name = spec.name.clone();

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
        if !spec.preset {
            self.usage.record_call(&spec.catalog_key());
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
