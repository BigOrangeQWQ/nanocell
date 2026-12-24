use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::PtcToolSpec;

/// Default maximum number of tools returned by BM25 `search_tool`.
pub const DEFAULT_PTC_SEARCH_LIMIT: usize = 8;
/// Hard upper bound on tools returned by a single `search_tool` call to keep agent context lean.
pub const MAX_PTC_SEARCH_LIMIT: usize = 8;

/// Okapi BM25 tuning constants.
const BM25_K1: f64 = 1.5;
const BM25_B: f64 = 0.75;

/// Field boost multipliers (BM25F-style weighted term frequency).
const WEIGHT_NAME: f64 = 3.0;
const WEIGHT_DESCRIPTION: f64 = 1.5;
const WEIGHT_PARAMS: f64 = 1.0;

/// Options controlling BM25 PTC tool search.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtcSearchOptions {
    #[serde(default = "default_search_limit")]
    pub limit: usize,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default = "default_true")]
    pub include_preset: bool,
}

fn default_search_limit() -> usize {
    DEFAULT_PTC_SEARCH_LIMIT
}

fn default_true() -> bool {
    true
}

impl Default for PtcSearchOptions {
    fn default() -> Self {
        Self {
            limit: DEFAULT_PTC_SEARCH_LIMIT,
            namespace: None,
            include_preset: true,
        }
    }
}

/// Options controlling PTC tool schema export.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtcSchemaExportOptions {
    #[serde(default)]
    pub namespace: Option<String>,
    /// When `true`, emit strict tool schema objects containing only
    /// `{ name, description, input_schema }`.
    #[serde(default)]
    pub strict: bool,
    /// When `true`, prepend the built-in `search_tool` definition.
    #[serde(default)]
    pub include_search_tool: bool,
}

/// Standard PTC tool schema entry compatible with Anthropic / Claude Code / MCP tool definitions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PtcToolSchemaEntry {
    /// Prefixed identifier (`<namespace>__<name>`, matching `^[a-zA-Z0-9_-]{1,64}$`).
    pub name: String,
    /// Tool description prefixed with `[PTC: ptc.<ns>.<tool>]` for unambiguous PTC invocation.
    pub description: String,
    /// JSON Schema (`type: "object"`) describing tool arguments (`input_schema`).
    pub input_schema: Value,
    /// Optional structured return schema (omitted in `strict` wire mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    /// Effective 2-tier namespace (`preset`, `default`, MCP server, or custom; omitted in `strict` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Unqualified tool name within `namespace` (omitted in `strict` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// Nanocell catalog key (`<namespace>.<name>`; omitted in `strict` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_key: Option<String>,
    /// Nanocell host dispatch name (omitted in `strict` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatch_name: Option<String>,
    /// Whether this tool was registered as `preset: true` (omitted in `strict` mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<bool>,
}

/// Ranked BM25 search hit returned by `search_ptc_tools`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PtcSearchMatch {
    /// Prefixed identifier (`<namespace>__<name>`, used by BM25 & flat tool schemas).
    pub name: String,
    /// Agent-facing PTC invocation expression (`ptc.<namespace>.<tool>`).
    pub ptc_call: String,
    pub description: String,
    pub input_schema: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    pub namespace: String,
    pub tool_name: String,
    pub catalog_key: String,
    pub dispatch_name: String,
    pub preset: bool,
    pub score: f64,
}

/// Sanitize a single segment into `[A-Za-z0-9_-]` for Claude / Anthropic tool names.
pub(crate) fn sanitize_schema_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "tool".to_string()
    } else {
        out
    }
}

/// Build the canonical `<namespace>__<name>` schema identifier (clamped to <= 64 ASCII chars).
pub fn build_prefixed_tool_name(namespace: &str, name: &str) -> String {
    let ns = sanitize_schema_segment(namespace);
    let tool = sanitize_schema_segment(name);
    let combined = format!("{ns}__{tool}");
    if combined.len() <= 64 {
        return combined;
    }
    // Keep prefix + deterministic 8-hex FNV-1a hash suffix so collisions remain astronomically unlikely.
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in combined.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let suffix = format!("_{:08x}", (hash & 0xffff_ffff) as u32);
    let max_prefix = 64 - suffix.len();
    format!("{}{}", &combined[..max_prefix], suffix)
}

/// Return the canonical agent-facing PTC call expression (e.g. `ptc.pdf.watermark` or
/// `ptc.brave_search.web_search`) for a [`PtcToolSpec`].
pub fn ptc_call_expr(spec: &PtcToolSpec) -> String {
    let ns_alias = super::sanitize_identifier_alias(spec.effective_namespace());
    format!("ptc.{ns_alias}.{}", spec.name)
}

fn format_schema_description(spec: &PtcToolSpec) -> String {
    let call = ptc_call_expr(spec);
    let desc = spec.description.trim();
    let ns_desc = spec
        .namespace_description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let prefix = format!("[PTC: {call}]");
    if desc.is_empty() {
        match ns_desc {
            Some(nd) => format!("{prefix} {nd}"),
            None => format!("{prefix} {}", spec.name),
        }
    } else if desc.starts_with(&prefix) {
        desc.to_string()
    } else {
        format!("{prefix} {desc}")
    }
}

fn format_agent_description(spec: &PtcToolSpec) -> String {
    let desc = spec.description.trim();
    if !desc.is_empty() {
        return desc.to_string();
    }
    spec.namespace_description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_default()
}

/// Built-in `search_tool` definition.
pub fn build_search_tool_schema(strict: bool) -> PtcToolSchemaEntry {
    PtcToolSchemaEntry {
        name: "search_tool".to_string(),
        description: "Search available PTC tools using BM25 keyword ranking across namespaced tool names, descriptions, and parameter schemas.".to_string(),
        input_schema: serde_json::json!({
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search keywords describing the desired tool or capability (e.g. 'pdf watermark', 'excel merge', 'github issue')."
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of matching tools to return (default: 8, max: 8).",
                    "minimum": 1,
                    "maximum": 8
                },
                "namespace": {
                    "type": "string",
                    "description": "Optional namespace filter to narrow results (e.g. 'pdf', 'github')."
                }
            },
            "required": ["query"]
        }),
        output_schema: None,
        namespace: if strict { None } else { Some("preset".to_string()) },
        tool_name: if strict { None } else { Some("search_tool".to_string()) },
        catalog_key: if strict { None } else { Some("preset.search_tool".to_string()) },
        dispatch_name: if strict { None } else { Some("search_tool".to_string()) },
        preset: if strict { None } else { Some(true) },
    }
}

/// Export all (or namespace-filtered) PTC tool specs as standard tool schemas.
pub fn export_ptc_tool_schemas(
    specs: &[PtcToolSpec],
    opts: &PtcSchemaExportOptions,
) -> Vec<PtcToolSchemaEntry> {
    let ns_filter = opts
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut out = Vec::with_capacity(specs.len() + usize::from(opts.include_search_tool));
    if opts.include_search_tool {
        out.push(build_search_tool_schema(opts.strict));
    }

    for spec in specs {
        let eff_ns = spec.effective_namespace();
        if let Some(filter) = ns_filter
            && eff_ns != filter
        {
            continue;
        }
        let schema = if spec.parameters_schema.is_object() {
            spec.parameters_schema.clone()
        } else {
            super::default_object_schema()
        };
        out.push(PtcToolSchemaEntry {
            name: spec.schema_name(),
            description: format_schema_description(spec),
            input_schema: schema,
            output_schema: if opts.strict {
                None
            } else {
                spec.output_schema.clone()
            },
            namespace: if opts.strict {
                None
            } else {
                Some(eff_ns.to_string())
            },
            tool_name: if opts.strict {
                None
            } else {
                Some(spec.name.clone())
            },
            catalog_key: if opts.strict {
                None
            } else {
                Some(spec.catalog_key())
            },
            dispatch_name: if opts.strict {
                None
            } else {
                Some(spec.dispatch_name())
            },
            preset: if opts.strict { None } else { Some(spec.preset) },
        });
    }
    out
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFAFF
            | 0x3040..=0x309F
            | 0x30A0..=0x30FF
            | 0xAC00..=0xD7AF
    )
}

/// Identifier- and CJK-aware tokenizer for BM25 tool search.
///
/// Splits snake_case (`pdf__extract_text`), kebab-case (`brave-search`), dot paths,
/// camelCase/PascalCase (`requestMount`, `extractHTMLText`), and emits unigrams + bigrams
/// for contiguous CJK sequences.
pub fn tokenize_for_bm25(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut ascii_buf = String::new();
    let mut cjk_buf: Vec<char> = Vec::new();

    let flush_ascii = |buf: &mut String, out: &mut Vec<String>| {
        if buf.is_empty() {
            return;
        }
        // Split camelCase / acronym boundaries (e.g. `extractHTMLText` -> `extract`, `html`, `text`).
        let chars: Vec<char> = buf.chars().collect();
        let mut start = 0usize;
        for i in 1..chars.len() {
            let prev = chars[i - 1];
            let curr = chars[i];
            let next = chars.get(i + 1).copied();
            let boundary = (prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
                || (prev.is_ascii_alphabetic() && curr.is_ascii_digit())
                || (prev.is_ascii_digit() && curr.is_ascii_alphabetic())
                || (prev.is_ascii_uppercase()
                    && curr.is_ascii_uppercase()
                    && next.is_some_and(|n| n.is_ascii_lowercase()));
            if boundary {
                let part: String = chars[start..i]
                    .iter()
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                if !part.is_empty() {
                    out.push(part);
                }
                start = i;
            }
        }
        let tail: String = chars[start..]
            .iter()
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if !tail.is_empty() {
            out.push(tail);
        }
        buf.clear();
    };

    let flush_cjk = |buf: &mut Vec<char>, out: &mut Vec<String>| {
        if buf.is_empty() {
            return;
        }
        for &c in buf.iter() {
            out.push(c.to_string());
        }
        for pair in buf.windows(2) {
            let mut bi = String::with_capacity(8);
            bi.push(pair[0]);
            bi.push(pair[1]);
            out.push(bi);
        }
        buf.clear();
    };

    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            flush_cjk(&mut cjk_buf, &mut tokens);
            ascii_buf.push(ch);
        } else if is_cjk(ch) {
            flush_ascii(&mut ascii_buf, &mut tokens);
            cjk_buf.push(ch);
        } else if ch.is_alphanumeric() {
            flush_cjk(&mut cjk_buf, &mut tokens);
            ascii_buf.push(ch);
        } else {
            flush_ascii(&mut ascii_buf, &mut tokens);
            flush_cjk(&mut cjk_buf, &mut tokens);
        }
    }
    flush_ascii(&mut ascii_buf, &mut tokens);
    flush_cjk(&mut cjk_buf, &mut tokens);
    tokens
}

fn collect_schema_text(schema: &Value, out: &mut String, depth: usize) {
    if depth > 6 {
        return;
    }
    let Some(obj) = schema.as_object() else {
        return;
    };
    if let Some(desc) = obj.get("description").and_then(Value::as_str) {
        out.push(' ');
        out.push_str(desc);
    }
    if let Some(en) = obj.get("enum").and_then(Value::as_array) {
        for item in en {
            if let Some(s) = item.as_str() {
                out.push(' ');
                out.push_str(s);
            }
        }
    }
    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        for (k, v) in props {
            out.push(' ');
            out.push_str(k);
            collect_schema_text(v, out, depth + 1);
        }
    }
    if let Some(items) = obj.get("items") {
        collect_schema_text(items, out, depth + 1);
    }
}

struct IndexedDoc<'a> {
    spec: &'a PtcToolSpec,
    tf: HashMap<String, f64>,
    len: f64,
}

#[derive(Debug, Clone)]
struct PreIndexedDoc {
    doc_idx: usize,
    tf: HashMap<String, f64>,
    len: f64,
    catalog_key: String,
    catalog_key_lower: String,
    schema_lower: String,
    call_lower: String,
}

/// Immutable pre-tokenized Okapi BM25 inverted index built once per [`PtcRenderedCatalog`],
/// avoiding O(N * L) schema traversal & tokenization on every `ptc.search()` call.
#[derive(Debug, Clone, Default)]
pub(crate) struct PtcBm25Index {
    docs: Vec<PreIndexedDoc>,
    /// Global inverted index: term -> `[(doc_idx, weighted_tf)]`.
    postings: HashMap<String, Vec<(usize, f64)>>,
    total_len: f64,
}

impl PtcBm25Index {
    pub(crate) fn build(specs: &[PtcToolSpec]) -> Self {
        let mut docs = Vec::with_capacity(specs.len());
        let mut postings: HashMap<String, Vec<(usize, f64)>> = HashMap::new();
        let mut total_len = 0.0f64;

        for (doc_idx, spec) in specs.iter().enumerate() {
            let mut tf: HashMap<String, f64> = HashMap::new();
            let mut doc_len = 0.0f64;

            let mut add_tokens = |tokens: Vec<String>, weight: f64| {
                for tok in tokens {
                    *tf.entry(tok).or_insert(0.0) += weight;
                    doc_len += weight;
                }
            };

            let prefixed = spec.schema_name();
            let prefixed_tokens = tokenize_for_bm25(&prefixed);
            add_tokens(prefixed_tokens.clone(), WEIGHT_NAME);
            let raw_prefixed = format!("{} {}", spec.effective_namespace(), spec.name);
            let raw_tokens = tokenize_for_bm25(&raw_prefixed);
            if raw_tokens != prefixed_tokens {
                add_tokens(raw_tokens, WEIGHT_NAME * 0.5);
            }

            if !spec.description.is_empty() {
                add_tokens(tokenize_for_bm25(&spec.description), WEIGHT_DESCRIPTION);
            }
            if let Some(ns_desc) = spec.namespace_description.as_deref()
                && !ns_desc.is_empty()
            {
                add_tokens(tokenize_for_bm25(ns_desc), WEIGHT_DESCRIPTION * 0.75);
            }

            let mut param_text = String::new();
            collect_schema_text(&spec.parameters_schema, &mut param_text, 0);
            if !param_text.is_empty() {
                add_tokens(tokenize_for_bm25(&param_text), WEIGHT_PARAMS);
            }

            for (term, &weight) in &tf {
                postings
                    .entry(term.clone())
                    .or_default()
                    .push((doc_idx, weight));
            }
            total_len += doc_len;

            let catalog_key = spec.catalog_key();
            let catalog_key_lower = catalog_key.to_ascii_lowercase();
            let schema_lower = prefixed.to_ascii_lowercase();
            let call_lower = ptc_call_expr(spec).to_ascii_lowercase();
            docs.push(PreIndexedDoc {
                doc_idx,
                tf,
                len: doc_len.max(1.0),
                catalog_key,
                catalog_key_lower,
                schema_lower,
                call_lower,
            });
        }

        Self {
            docs,
            postings,
            total_len,
        }
    }

    pub(crate) fn search_with_total(
        &self,
        specs: &[PtcToolSpec],
        ns_tool_indices: &std::collections::BTreeMap<String, Vec<usize>>,
        namespace_aliases: &std::collections::BTreeMap<String, String>,
        query: &str,
        opts: &PtcSearchOptions,
    ) -> (Vec<PtcSearchMatch>, usize) {
        let limit = opts.limit.clamp(1, MAX_PTC_SEARCH_LIMIT);
        let ns_filter = opts
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let unfiltered_all = ns_filter.is_none() && opts.include_preset;
        let candidate_indices: Option<Vec<usize>> = if unfiltered_all {
            None
        } else if let Some(filter) = ns_filter {
            let resolved_ns = if ns_tool_indices.contains_key(filter) {
                Some(filter)
            } else {
                namespace_aliases.get(filter).map(String::as_str)
            };
            let Some(ns_key) = resolved_ns else {
                return (Vec::new(), 0);
            };
            let list = ns_tool_indices
                .get(ns_key)
                .map(|v| {
                    v.iter()
                        .copied()
                        .filter(|&i| opts.include_preset || !specs[i].preset)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if list.is_empty() {
                return (Vec::new(), 0);
            }
            Some(list)
        } else {
            let list: Vec<usize> = specs
                .iter()
                .enumerate()
                .filter(|(_, s)| opts.include_preset || !s.preset)
                .map(|(i, _)| i)
                .collect();
            if list.is_empty() {
                return (Vec::new(), 0);
            }
            Some(list)
        };

        let n_docs = match &candidate_indices {
            None => self.docs.len(),
            Some(list) => list.len(),
        };
        if n_docs == 0 {
            return (Vec::new(), 0);
        }

        let query_tokens = tokenize_for_bm25(query);
        if query_tokens.is_empty() {
            let hits = match &candidate_indices {
                None => specs
                    .iter()
                    .take(limit)
                    .map(|spec| to_search_match(spec, 0.0))
                    .collect(),
                Some(list) => list
                    .iter()
                    .take(limit)
                    .map(|&i| to_search_match(&specs[i], 0.0))
                    .collect(),
            };
            return (hits, n_docs);
        }

        let mut query_tf: HashMap<String, f64> = HashMap::new();
        for qt in query_tokens {
            *query_tf.entry(qt).or_insert(0.0) += 1.0;
        }
        let query_terms: Vec<(String, f64)> = query_tf.into_iter().collect();
        let query_lower = query.trim().to_ascii_lowercase();

        let n = n_docs as f64;
        let avg_dl = match &candidate_indices {
            None => (self.total_len / n).max(1.0),
            Some(list) => {
                let sum: f64 = list.iter().map(|&i| self.docs[i].len).sum();
                (sum / n).max(1.0)
            }
        };

        let mut scored: Vec<(f64, usize)> = Vec::new();
        let mut exact_hit_docs: HashSet<usize> = HashSet::new();

        if unfiltered_all {
            // Fast inverted-index path: O(Q + sum |postings(t)|) instead of scanning all N docs.
            let mut acc_scores: HashMap<usize, f64> = HashMap::new();
            for (term, q_weight) in &query_terms {
                let Some(list) = self.postings.get(term) else {
                    continue;
                };
                let doc_freq = list.len() as f64;
                let idf = (1.0 + (n - doc_freq + 0.5) / (doc_freq + 0.5)).ln();
                for &(doc_idx, tf_val) in list {
                    let doc_len = self.docs[doc_idx].len;
                    let norm = 1.0 - BM25_B + BM25_B * (doc_len / avg_dl);
                    let numer = tf_val * (BM25_K1 + 1.0);
                    let denom = tf_val + BM25_K1 * norm;
                    *acc_scores.entry(doc_idx).or_insert(0.0) += q_weight * idf * (numer / denom);
                }
            }
            for (doc_idx, mut score) in acc_scores {
                if score > 0.0 {
                    exact_hit_docs.insert(doc_idx);
                    let doc = &self.docs[doc_idx];
                    if doc.schema_lower == query_lower
                        || doc.call_lower == query_lower
                        || doc.catalog_key_lower == query_lower
                    {
                        score += 5.0;
                    }
                    scored.push((score, doc_idx));
                }
            }
            // Substring fallback only for docs with zero exact-token matches when query is short.
            if query_terms.len() <= 8 {
                let long_terms: Vec<&str> = query_terms
                    .iter()
                    .map(|(t, _)| t.as_str())
                    .filter(|t| t.len() >= 3)
                    .collect();
                if !long_terms.is_empty() {
                    for doc in &self.docs {
                        if exact_hit_docs.contains(&doc.doc_idx) {
                            continue;
                        }
                        let mut matched = 0usize;
                        for &term in &long_terms {
                            if doc.tf.keys().any(|k| k.contains(term)) {
                                matched += 1;
                            }
                        }
                        if matched > 0 {
                            let mut score = 0.25 * (matched as f64);
                            if doc.schema_lower == query_lower
                                || doc.call_lower == query_lower
                                || doc.catalog_key_lower == query_lower
                            {
                                score += 5.0;
                            }
                            scored.push((score, doc.doc_idx));
                        }
                    }
                }
            }
        } else {
            let list = candidate_indices.as_ref().expect("filtered candidate list");
            let mut df: HashMap<&str, usize> = HashMap::with_capacity(query_terms.len());
            for (term, _) in &query_terms {
                let count = list
                    .iter()
                    .filter(|&&i| self.docs[i].tf.contains_key(term.as_str()))
                    .count();
                if count > 0 {
                    df.insert(term.as_str(), count);
                }
            }
            let long_terms: Vec<&str> = if query_terms.len() <= 8 {
                query_terms
                    .iter()
                    .map(|(t, _)| t.as_str())
                    .filter(|t| t.len() >= 3)
                    .collect()
            } else {
                Vec::new()
            };
            for &doc_idx in list {
                let doc = &self.docs[doc_idx];
                let mut score = 0.0f64;
                let norm = 1.0 - BM25_B + BM25_B * (doc.len / avg_dl);
                for (term, q_weight) in &query_terms {
                    let Some(&tf_val) = doc.tf.get(term.as_str()) else {
                        continue;
                    };
                    let doc_freq = *df.get(term.as_str()).unwrap_or(&0) as f64;
                    let idf = (1.0 + (n - doc_freq + 0.5) / (doc_freq + 0.5)).ln();
                    let numer = tf_val * (BM25_K1 + 1.0);
                    let denom = tf_val + BM25_K1 * norm;
                    score += q_weight * idf * (numer / denom);
                }
                if score == 0.0 && !long_terms.is_empty() {
                    let mut matched = 0usize;
                    for &term in &long_terms {
                        if doc.tf.keys().any(|k| k.contains(term)) {
                            matched += 1;
                        }
                    }
                    if matched > 0 {
                        score = 0.25 * (matched as f64);
                    }
                }
                if score > 0.0 {
                    if doc.schema_lower == query_lower
                        || doc.call_lower == query_lower
                        || doc.catalog_key_lower == query_lower
                    {
                        score += 5.0;
                    }
                    scored.push((score, doc_idx));
                }
            }
        }

        let total_matches = scored.len();
        let cmp = |(sa, ia): &(f64, usize), (sb, ib): &(f64, usize)| {
            sb.partial_cmp(sa)
                .unwrap_or(Ordering::Equal)
                .then_with(|| self.docs[*ia].catalog_key.cmp(&self.docs[*ib].catalog_key))
        };
        if scored.len() > limit {
            scored.select_nth_unstable_by(limit, cmp);
            scored.truncate(limit);
        }
        scored.sort_by(cmp);

        let hits = scored
            .into_iter()
            .map(|(score, doc_idx)| to_search_match(&specs[doc_idx], score))
            .collect();
        (hits, total_matches)
    }
}

/// Search registered PTC tools using field-weighted Okapi BM25 over `<namespace>__<name>`,
/// descriptions, namespace descriptions, and parameter schemas. Returns `(top_hits, total_matches)`.
pub fn search_ptc_tools_with_total(
    specs: &[PtcToolSpec],
    query: &str,
    opts: &PtcSearchOptions,
) -> (Vec<PtcSearchMatch>, usize) {
    let limit = opts.limit.clamp(1, MAX_PTC_SEARCH_LIMIT);
    let ns_filter = opts
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let candidates: Vec<&PtcToolSpec> = specs
        .iter()
        .filter(|s| {
            if !opts.include_preset && s.preset {
                return false;
            }
            if let Some(filter) = ns_filter
                && s.effective_namespace() != filter
                && super::sanitize_identifier_alias(s.effective_namespace()) != filter
            {
                return false;
            }
            true
        })
        .collect();

    if candidates.is_empty() {
        return (Vec::new(), 0);
    }

    let query_tokens = tokenize_for_bm25(query);
    if query_tokens.is_empty() {
        let total = candidates.len();
        let hits = candidates
            .into_iter()
            .take(limit)
            .map(|spec| to_search_match(spec, 0.0))
            .collect();
        return (hits, total);
    }

    // Build weighted per-document term frequencies & document frequencies.
    let mut docs: Vec<IndexedDoc<'_>> = Vec::with_capacity(candidates.len());
    let mut df: HashMap<String, usize> = HashMap::new();
    let mut total_len = 0.0f64;

    for spec in candidates {
        let mut tf: HashMap<String, f64> = HashMap::new();
        let mut doc_len = 0.0f64;

        let mut add_tokens = |tokens: Vec<String>, weight: f64| {
            for tok in tokens {
                *tf.entry(tok).or_insert(0.0) += weight;
                doc_len += weight;
            }
        };

        // Always feed the namespace-prefixed tool name (`<namespace>__<name>`) into BM25.
        let prefixed = spec.schema_name();
        let prefixed_tokens = tokenize_for_bm25(&prefixed);
        add_tokens(prefixed_tokens.clone(), WEIGHT_NAME);
        let raw_prefixed = format!("{} {}", spec.effective_namespace(), spec.name);
        let raw_tokens = tokenize_for_bm25(&raw_prefixed);
        if raw_tokens != prefixed_tokens {
            add_tokens(raw_tokens, WEIGHT_NAME * 0.5);
        }

        if !spec.description.is_empty() {
            add_tokens(tokenize_for_bm25(&spec.description), WEIGHT_DESCRIPTION);
        }
        if let Some(ns_desc) = spec.namespace_description.as_deref()
            && !ns_desc.is_empty()
        {
            add_tokens(tokenize_for_bm25(ns_desc), WEIGHT_DESCRIPTION * 0.75);
        }

        let mut param_text = String::new();
        collect_schema_text(&spec.parameters_schema, &mut param_text, 0);
        if !param_text.is_empty() {
            add_tokens(tokenize_for_bm25(&param_text), WEIGHT_PARAMS);
        }

        for term in tf.keys() {
            *df.entry(term.clone()).or_insert(0) += 1;
        }
        total_len += doc_len;
        docs.push(IndexedDoc {
            spec,
            tf,
            len: doc_len.max(1.0),
        });
    }

    let n = docs.len() as f64;
    let avg_dl = (total_len / n).max(1.0);

    let mut query_tf: HashMap<String, f64> = HashMap::new();
    for qt in query_tokens {
        *query_tf.entry(qt).or_insert(0.0) += 1.0;
    }
    let query_terms: Vec<(String, f64)> = query_tf.into_iter().collect();

    let query_lower = query.trim().to_ascii_lowercase();
    let mut scored: Vec<(f64, String, &PtcToolSpec)> = Vec::new();

    for doc in &docs {
        let mut score = 0.0f64;
        let norm = 1.0 - BM25_B + BM25_B * (doc.len / avg_dl);

        for (term, q_weight) in &query_terms {
            let Some(&tf_val) = doc.tf.get(term) else {
                continue;
            };
            let doc_freq = *df.get(term).unwrap_or(&0) as f64;
            let idf = (1.0 + (n - doc_freq + 0.5) / (doc_freq + 0.5)).ln();
            let numer = tf_val * (BM25_K1 + 1.0);
            let denom = tf_val + BM25_K1 * norm;
            score += q_weight * idf * (numer / denom);
        }

        if score == 0.0 && query_terms.len() <= 8 {
            let mut matched_terms = HashSet::new();
            for (term, _) in &query_terms {
                if term.len() >= 3 && doc.tf.keys().any(|k| k.contains(term.as_str())) {
                    matched_terms.insert(term.as_str());
                }
            }
            if !matched_terms.is_empty() {
                score = 0.25 * (matched_terms.len() as f64);
            }
        }

        if score > 0.0 {
            let cat_key = doc.spec.catalog_key();
            let schema_lower = doc.spec.schema_name().to_ascii_lowercase();
            let call_lower = ptc_call_expr(doc.spec).to_ascii_lowercase();
            if schema_lower == query_lower
                || call_lower == query_lower
                || cat_key.to_ascii_lowercase() == query_lower
            {
                score += 5.0;
            }
            scored.push((score, cat_key, doc.spec));
        }
    }

    let total_matches = scored.len();
    let cmp = |(sa, ka, _): &(f64, String, &PtcToolSpec),
               (sb, kb, _): &(f64, String, &PtcToolSpec)| {
        sb.partial_cmp(sa)
            .unwrap_or(Ordering::Equal)
            .then_with(|| ka.cmp(kb))
    };
    if scored.len() > limit {
        scored.select_nth_unstable_by(limit, cmp);
        scored.truncate(limit);
    }
    scored.sort_by(cmp);

    let hits = scored
        .into_iter()
        .map(|(score, _, spec)| to_search_match(spec, score))
        .collect();
    (hits, total_matches)
}

/// Search registered PTC tools using field-weighted Okapi BM25 (returns at most 8 matches).
pub fn search_ptc_tools(
    specs: &[PtcToolSpec],
    query: &str,
    opts: &PtcSearchOptions,
) -> Vec<PtcSearchMatch> {
    search_ptc_tools_with_total(specs, query, opts).0
}

fn to_search_match(spec: &PtcToolSpec, score: f64) -> PtcSearchMatch {
    let schema = if spec.parameters_schema.is_object() {
        spec.parameters_schema.clone()
    } else {
        super::default_object_schema()
    };
    PtcSearchMatch {
        name: spec.schema_name(),
        ptc_call: ptc_call_expr(spec),
        description: format_agent_description(spec),
        input_schema: schema,
        output_schema: spec.output_schema.clone(),
        namespace: spec.effective_namespace().to_string(),
        tool_name: spec.name.clone(),
        catalog_key: spec.catalog_key(),
        dispatch_name: spec.dispatch_name(),
        preset: spec.preset,
        score: (score * 10_000.0).round() / 10_000.0,
    }
}

fn format_compact_type(schema: &Value, depth: usize) -> String {
    let Some(obj) = schema.as_object() else {
        return "any".to_string();
    };
    if let Some(en) = obj.get("enum").and_then(Value::as_array)
        && !en.is_empty()
    {
        let vals: Vec<String> = en
            .iter()
            .take(8)
            .map(|v| match v {
                Value::String(s) => format!("{s:?}"),
                other => other.to_string(),
            })
            .collect();
        let mut joined = vals.join(" | ");
        if en.len() > 8 {
            joined.push_str(" | ...");
        }
        return joined;
    }
    let ty = obj.get("type").and_then(|t| match t {
        Value::String(s) => Some(s.as_str()),
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .find(|s| *s != "null")
            .or_else(|| a.first().and_then(Value::as_str)),
        _ => None,
    });
    match ty {
        Some("array") => {
            if depth < 2
                && let Some(items) = obj.get("items")
            {
                let inner = format_compact_type(items, depth + 1);
                if inner.contains(" | ") {
                    return format!("Array<{inner}>");
                }
                return format!("{inner}[]");
            }
            "any[]".to_string()
        }
        Some("object") => {
            if depth < 1
                && let Some(props) = obj.get("properties").and_then(Value::as_object)
                && !props.is_empty()
                && props.len() <= 4
            {
                let fields: Vec<String> = props
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", format_compact_type(v, depth + 1)))
                    .collect();
                return format!("{{ {} }}", fields.join(", "));
            }
            "object".to_string()
        }
        Some(other) => other.to_string(),
        None => {
            if obj.contains_key("properties") {
                "object".to_string()
            } else {
                "any".to_string()
            }
        }
    }
}

fn format_compact_param_sig(schema: &Value) -> String {
    let Some(obj) = schema.as_object() else {
        return String::new();
    };
    let Some(props) = obj.get("properties").and_then(Value::as_object) else {
        return String::new();
    };
    if props.is_empty() {
        return String::new();
    }
    let required: HashSet<&str> = obj
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let mut req_parts = Vec::new();
    let mut opt_parts = Vec::new();
    for (k, v) in props {
        let ty = format_compact_type(v, 0);
        if required.contains(k.as_str()) {
            req_parts.push(format!("{k}*: {ty}"));
        } else {
            opt_parts.push(format!("{k}?: {ty}"));
        }
    }
    req_parts.extend(opt_parts);
    req_parts.join(", ")
}

/// Format BM25 search results in a clean, Agent-Native format (never leaking internal `__` names):
/// - `"agent"` / `"text"`: concise signatures `ptc.<ns>.<tool>(param*: type, mode?: "ro" | "cow")`
///   + 1-line description + key param hints, capped at 8 results.
/// - `"ts"`: TypeScript `.d.ts` declarations directly callable inside QuickJS (`ptc.search()`).
/// - `"py"`: Python `.pyi` declarations directly callable inside Monty (`ptc.search()`).
pub fn render_ptc_search_results(
    specs: &[PtcToolSpec],
    catalog: Option<&super::PtcRenderedCatalog>,
    query: &str,
    opts: &PtcSearchOptions,
    format: &str,
) -> String {
    let (hits, total_matches) = match catalog {
        Some(cat) => cat.search_with_total(query, opts),
        None => search_ptc_tools_with_total(specs, query, opts),
    };
    let fmt = format.trim().to_ascii_lowercase();
    let is_ts = matches!(fmt.as_str(), "ts" | "js" | "typescript" | "javascript");
    let is_py = matches!(fmt.as_str(), "py" | "python");

    if hits.is_empty() {
        let avail = if let Some(cat) = catalog {
            if cat.namespaces.is_empty() {
                "(none)".to_string()
            } else {
                let mut sorted = cat.namespaces.clone();
                sorted.sort();
                sorted.join(", ")
            }
        } else {
            let mut namespaces: Vec<String> = specs
                .iter()
                .map(|s| s.effective_namespace().to_string())
                .collect();
            namespaces.sort();
            namespaces.dedup();
            if namespaces.is_empty() {
                "(none)".to_string()
            } else {
                namespaces.join(", ")
            }
        };
        return if is_ts {
            format!("// No PTC tools matched \"{query}\". Available namespaces: {avail}\n")
        } else if is_py {
            format!("# No PTC tools matched \"{query}\". Available namespaces: {avail}\n")
        } else {
            format!("No tools matched \"{query}\". Available namespaces: {avail}\n")
        };
    }

    let owned_catalog;
    let cat_ref = if is_ts || is_py {
        match catalog {
            Some(c) => Some(c),
            None => {
                owned_catalog = super::PtcRenderedCatalog::build(specs, "~/nanocell/tools");
                Some(&owned_catalog)
            }
        }
    } else {
        None
    };

    let trunc_note = if total_matches > hits.len() {
        format!(
            " (showing top {} of {}; narrow query or filter by namespace)",
            hits.len(),
            total_matches
        )
    } else {
        String::new()
    };

    let mut out = String::new();
    if is_ts {
        out.push_str(&format!(
            "// search(\"{query}\") -> {} match(es){trunc_note}\n",
            hits.len()
        ));
        for hit in &hits {
            if let Some(code) = cat_ref.and_then(|c| c.ts_tool_code.get(&hit.catalog_key)) {
                out.push_str(code.trim_end());
                out.push('\n');
            } else {
                let sig = format_compact_param_sig(&hit.input_schema);
                out.push_str(&format!("// {}\n{}({{ {} }});\n", hit.description, hit.ptc_call, sig));
            }
        }
        return out;
    }

    if is_py {
        out.push_str(&format!(
            "# search(\"{query}\") -> {} match(es){trunc_note}\n",
            hits.len()
        ));
        for hit in &hits {
            if let Some(doc) = cat_ref.and_then(|c| c.py_tool_doc.get(&hit.catalog_key)) {
                out.push_str(doc.trim_end());
                out.push('\n');
            } else {
                let sig = format_compact_param_sig(&hit.input_schema);
                out.push_str(&format!("# {}\n# await {}({})\n", hit.description, hit.ptc_call, sig));
            }
        }
        return out;
    }

    // Default Agent-Native compact format (uses `ptc.<ns>.<tool>`, never exposes internal `__`).
    out.push_str(&format!(
        "Found {} matching tool(s) for \"{query}\"{trunc_note}:\n",
        total_matches
    ));
    let spec_by_key: Option<HashMap<String, &PtcToolSpec>> = if catalog.is_some() {
        None
    } else {
        Some(specs.iter().map(|s| (s.catalog_key(), s)).collect())
    };
    for (idx, hit) in hits.iter().enumerate() {
        let sig = format_compact_param_sig(&hit.input_schema);
        out.push_str(&format!("\n{}. {}({})\n", idx + 1, hit.ptc_call, sig));
        if !hit.description.is_empty() {
            out.push_str(&format!("   {}\n", hit.description));
        }
        if let Some(props) = hit
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
        {
            let mut param_notes = Vec::new();
            for (k, v) in props {
                if let Some(d) = v.get("description").and_then(Value::as_str) {
                    let trimmed = d.trim();
                    if !trimmed.is_empty() {
                        param_notes.push(format!("{k}: {trimmed}"));
                    }
                }
            }
            if !param_notes.is_empty() {
                out.push_str("   params: ");
                out.push_str(&param_notes.join("; "));
                out.push('\n');
            }
        }
        let returns_binary = if let Some(cat) = catalog {
            cat.resolve_spec(&hit.catalog_key)
                .is_some_and(|s| s.returns_binary)
        } else {
            spec_by_key
                .as_ref()
                .and_then(|m| m.get(&hit.catalog_key))
                .is_some_and(|s| s.returns_binary)
        };
        if returns_binary {
            out.push_str("   -> binary bytes\n");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_spec(ns: Option<&str>, name: &str, desc: &str, preset: bool, props: Value) -> PtcToolSpec {
        PtcToolSpec {
            name: name.to_string(),
            namespace: ns.map(str::to_string),
            namespace_description: None,
            description: desc.to_string(),
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": props,
            }),
            output_schema: None,
            returns_binary: false,
            max_binary_input_bytes: None,
            preset,
        }
    }

    #[test]
    fn tokenizes_snake_camel_and_cjk() {
        assert_eq!(
            tokenize_for_bm25("pdf__extract_text"),
            vec!["pdf", "extract", "text"]
        );
        assert_eq!(
            tokenize_for_bm25("preset__requestMount"),
            vec!["preset", "request", "mount"]
        );
        assert_eq!(
            tokenize_for_bm25("extractHTMLText"),
            vec!["extract", "html", "text"]
        );
        let cjk = tokenize_for_bm25("PDF添加水印");
        assert!(cjk.iter().any(|i| i == "pdf"));
        assert!(cjk.iter().any(|i| i == "水印"));
    }

    #[test]
    fn bm25_ranks_by_prefixed_namespace_name_and_params() {
        let specs = vec![
            mk_spec(
                Some("pdf"),
                "info",
                "Inspect PDF metadata and page count",
                false,
                serde_json::json!({ "path": { "type": "string", "description": "PDF file path" } }),
            ),
            mk_spec(
                Some("image"),
                "info",
                "Inspect image dimensions and format",
                false,
                serde_json::json!({ "path": { "type": "string", "description": "Image path" } }),
            ),
            mk_spec(
                Some("pdf"),
                "watermark",
                "Overlay rotated text watermark on PDF pages",
                false,
                serde_json::json!({
                    "opacity": { "type": "number", "description": "Watermark transparency" }
                }),
            ),
            mk_spec(
                None,
                "requestMount",
                "Request host approval to mount directory",
                true,
                serde_json::json!({ "hostDir": { "type": "string" } }),
            ),
        ];

        // Namespace prefix disambiguates `pdf__info` vs `image__info`
        let pdf_hits = search_ptc_tools(&specs, "pdf info", &PtcSearchOptions::default());
        assert_eq!(pdf_hits[0].name, "pdf__info");
        assert!(!pdf_hits[0].preset);

        let img_hits = search_ptc_tools(&specs, "image info", &PtcSearchOptions::default());
        assert_eq!(img_hits[0].name, "image__info");

        // Parameter schema keywords match too
        let op_hits = search_ptc_tools(&specs, "transparency opacity", &PtcSearchOptions::default());
        assert_eq!(op_hits[0].name, "pdf__watermark");

        // Preset tool has `preset__` prefix and `preset: true`
        let mount_hits = search_ptc_tools(&specs, "mount hostDir", &PtcSearchOptions::default());
        assert_eq!(mount_hits[0].name, "preset__requestMount");
        assert!(mount_hits[0].preset);
    }

    #[test]
    fn exports_ptc_tool_schemas() {
        let specs = vec![
            mk_spec(None, "ping", "Health check", true, serde_json::json!({})),
            mk_spec(
                Some("github"),
                "create_issue",
                "Create a GitHub issue",
                false,
                serde_json::json!({ "title": { "type": "string" } }),
            ),
        ];

        let strict_schemas = export_ptc_tool_schemas(
            &specs,
            &PtcSchemaExportOptions {
                strict: true,
                include_search_tool: true,
                ..Default::default()
            },
        );
        assert_eq!(strict_schemas.len(), 3);
        assert_eq!(strict_schemas[0].name, "search_tool");
        assert_eq!(strict_schemas[1].name, "preset__ping");
        assert_eq!(strict_schemas[2].name, "github__create_issue");

        // Strict JSON contains only `{ name, description, input_schema }`
        let v = serde_json::to_value(&strict_schemas[2]).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys.len(), 3);
        assert!(keys.contains(&"name"));
        assert!(keys.contains(&"description"));
        assert!(keys.contains(&"input_schema"));
    }

    #[test]
    fn cached_bm25_index_matches_uncached_search_exact_parity() {
        let specs = vec![
            mk_spec(
                None,
                "requestMount",
                "Request host directory mount into sandbox",
                true,
                serde_json::json!({ "hostDir": { "type": "string" } }),
            ),
            mk_spec(
                Some("pdf"),
                "merge",
                "Merge multiple PDF documents into one file",
                false,
                serde_json::json!({ "inputs": { "type": "array" }, "output": { "type": "string" } }),
            ),
            mk_spec(
                Some("pdf"),
                "watermark",
                "Add watermark text with transparency to PDF pages",
                false,
                serde_json::json!({ "opacity": { "type": "number" } }),
            ),
            mk_spec(
                Some("brave-search"),
                "web_query",
                "Run web search query and return snippets",
                false,
                serde_json::json!({ "q": { "type": "string" } }),
            ),
        ];
        let catalog = super::super::PtcRenderedCatalog::build(&specs, "~/nanocell/tools");

        let cases = [
            ("merge pdf", PtcSearchOptions::default()),
            ("transparency opacity", PtcSearchOptions::default()),
            ("mount hostDir", PtcSearchOptions::default()),
            (
                "mount hostDir",
                PtcSearchOptions {
                    include_preset: false,
                    ..Default::default()
                },
            ),
            (
                "watermark",
                PtcSearchOptions {
                    namespace: Some("pdf".to_string()),
                    ..Default::default()
                },
            ),
            (
                "search",
                PtcSearchOptions {
                    namespace: Some("brave_search".to_string()),
                    ..Default::default()
                },
            ),
            ("wate", PtcSearchOptions::default()), // substring fallback
            ("pdf.merge", PtcSearchOptions::default()), // exact call boost
            ("", PtcSearchOptions { limit: 2, ..Default::default() }),
        ];

        for (query, opts) in cases {
            let (uncached_hits, uncached_total) = search_ptc_tools_with_total(&specs, query, &opts);
            let (cached_hits, cached_total) = catalog.search_with_total(query, &opts);
            assert_eq!(cached_total, uncached_total, "total mismatch for query={query:?}");
            assert_eq!(cached_hits.len(), uncached_hits.len(), "len mismatch for query={query:?}");
            for (c, u) in cached_hits.iter().zip(uncached_hits.iter()) {
                assert_eq!(c.catalog_key, u.catalog_key, "order mismatch for query={query:?}");
                assert!(
                    (c.score - u.score).abs() < 1e-9,
                    "score mismatch for query={query:?}: {} vs {}",
                    c.score,
                    u.score
                );
            }
        }
    }
}
