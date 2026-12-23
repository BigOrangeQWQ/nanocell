use std::collections::{BTreeMap, HashSet};

use serde_json::Value;

use super::{
    DEFAULT_PTC_NAMESPACE, PRESET_PTC_NAMESPACE, PTC_ALL_DIRECTORY_PREVIEW_TOOLS,
    PTC_PROGRESSIVE_THRESHOLD, PtcToolSpec, PtcUsageSnapshot, is_valid_identifier,
    is_valid_js_property_name, is_valid_python_identifier, sanitize_identifier_alias,
    select_tools_for_all,
};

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

    fn all_tools_by_namespace(&self) -> BTreeMap<String, Vec<usize>> {
        let mut by_ns: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, spec) in self.specs.iter().enumerate() {
            by_ns
                .entry(spec.effective_namespace().to_string())
                .or_default()
                .push(idx);
        }
        by_ns
    }

    /// Render `ptc.all()` in Python `.pyi` syntax according to live usage counts:
    /// - `<= 16` total tools: expands all tools in every namespace.
    /// - `> 16` total tools: lightweight directory + small hot working set (all `preset` tools +
    ///   up to `12` hot dynamic/MCP tools, `<= 4` per namespace; cold namespaces appear as a
    ///   compact 1-line directory with tool-name previews and `ptc.search()`/`ptc.list()` hints).
    pub fn render_py_all(&self, usage: &PtcUsageSnapshot) -> String {
        self.render_py_all_with_mode(usage, false)
    }

    /// Render `ptc.all(full=True)` in Python `.pyi` syntax, expanding every namespace and every tool
    /// without progressive-disclosure truncation.
    pub fn render_py_all_full(&self) -> String {
        self.render_py_all_with_mode(&PtcUsageSnapshot::default(), true)
    }

    /// Render `ptc.all(full=...)` in Python `.pyi` syntax.
    /// When `full` is `true`, expands all namespaces and all tools unconditionally.
    pub fn render_py_all_with_mode(&self, usage: &PtcUsageSnapshot, full: bool) -> String {
        if self.namespaces.is_empty() {
            return "# No PTC tools registered.\n".to_string();
        }
        let progressive = !full && self.specs.len() > PTC_PROGRESSIVE_THRESHOLD;
        let selected = if full {
            self.all_tools_by_namespace()
        } else {
            select_tools_for_all(&self.specs, usage)
        };
        let dir_display = self.display_tools_dir.trim_end_matches('/');

        let mut all_td_defs = Vec::<String>::new();
        let mut used_td_names = HashSet::<String>::new();
        let mut classes_out = Vec::<String>::new();
        let mut cold_lines = Vec::<String>::new();
        let mut preset_shown = 0usize;
        let mut hot_shown = 0usize;

        for ns in &self.namespaces {
            let stem = &self.namespace_stems[ns];
            let py_path = format!("{dir_display}/{stem}.pyi");
            let desc = &self.namespace_descriptions[ns];
            let shown_indices = selected.get(ns).cloned().unwrap_or_default();
            let py_cls_ident = sanitize_identifier_alias(ns);
            let ns_indices: Vec<usize> = self
                .specs
                .iter()
                .enumerate()
                .filter_map(|(i, s)| (s.effective_namespace() == ns).then_some(i))
                .collect();

            if progressive && shown_indices.is_empty() {
                let ns_names: Vec<&str> = ns_indices
                    .iter()
                    .map(|&i| self.specs[i].name.as_str())
                    .collect();
                cold_lines.push(format_cold_directory_line(
                    "#",
                    ns,
                    &py_cls_ident,
                    desc,
                    &ns_names,
                    &py_path,
                ));
                continue;
            }

            let mut cls = String::new();
            if py_cls_ident != *ns {
                cls.push_str(&format!("# namespace: \"{ns}\"\n"));
            }
            cls.push_str(&format!("class {py_cls_ident}:\n"));
            write_py_namespace_docstring(&mut cls, desc, &py_path, "    ");

            let shown_set: HashSet<usize> = shown_indices.iter().copied().collect();
            for &idx in &shown_indices {
                let spec = &self.specs[idx];
                if spec.preset {
                    preset_shown += 1;
                } else {
                    hot_shown += 1;
                }
                let prefix = pascal_case(&format!("{ns}_{}", spec.name));
                let (sig, _) = schema_to_py_params(
                    &spec.parameters_schema,
                    &prefix,
                    &mut Some(&mut all_td_defs),
                    &mut used_td_names,
                );
                let (ret_py, _) = tool_return_py_type(
                    spec,
                    &prefix,
                    &mut Some(&mut all_td_defs),
                    &mut used_td_names,
                );
                write_py_tool_method(&mut cls, spec, &sig, &ret_py, "    ", false);
            }

            if shown_indices.len() < ns_indices.len() {
                let hidden_names: Vec<&str> = ns_indices
                    .iter()
                    .filter(|i| !shown_set.contains(i))
                    .map(|&i| self.specs[i].name.as_str())
                    .collect();
                let preview =
                    format_tool_name_preview(&hidden_names, PTC_ALL_DIRECTORY_PREVIEW_TOOLS);
                cls.push_str(&format!(
                    "    # +{} more: {preview} — call ptc.list({}) or ptc.search(query)\n",
                    hidden_names.len(),
                    py_string_literal(ns)
                ));
            }
            classes_out.push(cls.trim_end().to_string());
        }

        let mut out = String::new();
        let total_shown = preset_shown + hot_shown;
        if progressive && total_shown < self.specs.len() {
            out.push_str(&format_progressive_header(
                "#",
                self.specs.len(),
                preset_shown,
                hot_shown,
            ));
            if !all_td_defs.is_empty() || !classes_out.is_empty() {
                out.push('\n');
            }
        }
        for td in &all_td_defs {
            out.push_str(td.trim_end());
            out.push_str("\n\n");
        }
        if !classes_out.is_empty() {
            out.push_str(&classes_out.join("\n\n"));
            out.push('\n');
        }
        if !cold_lines.is_empty() {
            if !classes_out.is_empty() {
                out.push('\n');
            }
            let dir_heading = if classes_out.is_empty() {
                "# Namespaces (use ptc.search(\"<query>\") or ptc.list(\"<namespace>\")):\n"
            } else {
                "# Other namespaces (use ptc.search(\"<query>\") or ptc.list(\"<namespace>\")):\n"
            };
            out.push_str(dir_heading);
            for line in &cold_lines {
                out.push_str(line);
                out.push('\n');
            }
        }
        out
    }

    /// Render `ptc.all()` in TypeScript `.d.ts` syntax according to live usage counts.
    pub fn render_ts_all(&self, usage: &PtcUsageSnapshot) -> String {
        self.render_ts_all_with_mode(usage, false)
    }

    /// Render `ptc.all({ full: true })` in TypeScript `.d.ts` syntax, expanding every namespace and
    /// every tool without progressive-disclosure truncation.
    pub fn render_ts_all_full(&self) -> String {
        self.render_ts_all_with_mode(&PtcUsageSnapshot::default(), true)
    }

    /// Render `ptc.all(full)` in TypeScript `.d.ts` syntax.
    /// When `full` is `true`, expands all namespaces and all tools unconditionally.
    pub fn render_ts_all_with_mode(&self, usage: &PtcUsageSnapshot, full: bool) -> String {
        if self.namespaces.is_empty() {
            return "// No PTC tools registered.\n".to_string();
        }
        let progressive = !full && self.specs.len() > PTC_PROGRESSIVE_THRESHOLD;
        let selected = if full {
            self.all_tools_by_namespace()
        } else {
            select_tools_for_all(&self.specs, usage)
        };
        let dir_display = self.display_tools_dir.trim_end_matches('/');

        let mut blocks = Vec::<String>::new();
        let mut cold_lines = Vec::<String>::new();
        let mut preset_shown = 0usize;
        let mut hot_shown = 0usize;

        for ns in &self.namespaces {
            let stem = &self.namespace_stems[ns];
            let ts_path = format!("{dir_display}/{stem}.d.ts");
            let desc = &self.namespace_descriptions[ns];
            let shown_indices = selected.get(ns).cloned().unwrap_or_default();
            let ts_ns_ident = sanitize_identifier_alias(ns);
            let ns_indices: Vec<usize> = self
                .specs
                .iter()
                .enumerate()
                .filter_map(|(i, s)| (s.effective_namespace() == ns).then_some(i))
                .collect();

            if progressive && shown_indices.is_empty() {
                let ns_names: Vec<&str> = ns_indices
                    .iter()
                    .map(|&i| self.specs[i].name.as_str())
                    .collect();
                cold_lines.push(format_cold_directory_line(
                    "//",
                    ns,
                    &ts_ns_ident,
                    desc,
                    &ns_names,
                    &ts_path,
                ));
                continue;
            }

            let mut blk = String::new();
            write_ts_namespace_jsdoc(&mut blk, desc, &ts_path, "");
            if ts_ns_ident != *ns {
                blk.push_str(&format!(
                    "// Access via ptc[{}] or ptc.{ts_ns_ident}\n",
                    serde_json::to_string(ns).unwrap_or_else(|_| format!("\"{ns}\""))
                ));
            }
            blk.push_str(&format!("declare namespace ptc.{ts_ns_ident} {{\n"));
            let shown_set: HashSet<usize> = shown_indices.iter().copied().collect();
            for &idx in &shown_indices {
                let spec = &self.specs[idx];
                if spec.preset {
                    preset_shown += 1;
                } else {
                    hot_shown += 1;
                }
                write_ts_tool_member(&mut blk, spec, "  ", false);
            }
            if shown_indices.len() < ns_indices.len() {
                let hidden_names: Vec<&str> = ns_indices
                    .iter()
                    .filter(|i| !shown_set.contains(i))
                    .map(|&i| self.specs[i].name.as_str())
                    .collect();
                let preview =
                    format_tool_name_preview(&hidden_names, PTC_ALL_DIRECTORY_PREVIEW_TOOLS);
                blk.push_str(&format!(
                    "  // +{} more: {preview} — call ptc.list({}) or ptc.search(query)\n",
                    hidden_names.len(),
                    serde_json::to_string(ns).unwrap_or_else(|_| format!("\"{ns}\""))
                ));
            }
            blk.push('}');
            blocks.push(blk);
        }

        let mut out = String::new();
        let total_shown = preset_shown + hot_shown;
        if progressive && total_shown < self.specs.len() {
            out.push_str(&format_progressive_header(
                "//",
                self.specs.len(),
                preset_shown,
                hot_shown,
            ));
            if !blocks.is_empty() {
                out.push('\n');
            }
        }
        if !blocks.is_empty() {
            out.push_str(&blocks.join("\n\n"));
            out.push('\n');
        }
        if !cold_lines.is_empty() {
            if !blocks.is_empty() {
                out.push('\n');
            }
            let dir_heading = if blocks.is_empty() {
                "// Namespaces (use ptc.search(\"<query>\") or ptc.list(\"<namespace>\")):\n"
            } else {
                "// Other namespaces (use ptc.search(\"<query>\") or ptc.list(\"<namespace>\")):\n"
            };
            out.push_str(dir_heading);
            for line in &cold_lines {
                out.push_str(line);
                out.push('\n');
            }
        }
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
        ts_index.push_str("  /** Lightweight directory + preset/hot tool signatures across all namespaces. */\n");
        ts_index.push_str("  function all(): string;\n");
        ts_index.push_str("  /** Concrete TypeScript declarations & docstrings for all tools in `ns`. */\n");
        ts_index.push_str(&format!("  function list(ns?: {ts_ns_union}): string;\n"));
        ts_index.push_str("  /** BM25 keyword search over all PTC tools (returns up to 8 matches). */\n");
        ts_index.push_str(&format!("  function search(query: string, limit?: number, ns?: {ts_ns_union}): string;\n"));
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
            "    def all(self) -> str:\n        \"\"\"Lightweight directory + preset/hot tool signatures across all namespaces.\"\"\"\n        ...\n",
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
        py_index.push_str(&format!(
            "    def search(self, query: str, limit: int | None = None, ns: {py_ns_param}) -> str:\n        \"\"\"BM25 keyword search over all PTC tools (returns up to 8 matches).\"\"\"\n        ...\n"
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
                        && !matches!(spec.name.as_str(), "all" | "list" | "search" | "call")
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
        py_index.push_str(&format!(
            "def search(query: str, limit: int | None = None, ns: {py_ns_param}) -> str: ...\n"
        ));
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

fn format_tool_name_preview(names: &[&str], max_names: usize) -> String {
    if names.len() <= max_names {
        return names.join(", ");
    }
    let head = names[..max_names].join(", ");
    format!("{head}, +{} more", names.len() - max_names)
}

fn compact_single_line(text: &str, max_chars: usize) -> String {
    let collapsed = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut chars = collapsed.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}...", head.trim_end())
    } else {
        head
    }
}

fn format_progressive_header(
    comment: &str,
    total: usize,
    preset_shown: usize,
    hot_shown: usize,
) -> String {
    let total_shown = preset_shown + hot_shown;
    if total_shown == 0 {
        format!(
            "{comment} Compact directory of {total} tools. Use ptc.search(\"<query>\") or ptc.list(\"<namespace>\") for full signatures.\n"
        )
    } else {
        let breakdown = match (preset_shown > 0, hot_shown > 0) {
            (true, true) => format!("{preset_shown} preset, {hot_shown} hot"),
            (true, false) => format!("{preset_shown} preset"),
            (false, true) => format!("{hot_shown} hot"),
            (false, false) => unreachable!(),
        };
        format!(
            "{comment} Showing {total_shown} of {total} tools ({breakdown}). Use ptc.search(\"<query>\") or ptc.list(\"<namespace>\") for full signatures.\n"
        )
    }
}

fn format_cold_directory_line(
    comment: &str,
    ns: &str,
    alias: &str,
    desc: &str,
    tool_names: &[&str],
    stub_path: &str,
) -> String {
    let ns_label = if alias != ns {
        format!("{ns} [ptc.{alias}]")
    } else {
        ns.to_string()
    };
    let noun = if tool_names.len() == 1 { "tool" } else { "tools" };
    let desc_short = compact_single_line(desc, 100);
    let preview = format_tool_name_preview(tool_names, PTC_ALL_DIRECTORY_PREVIEW_TOOLS);
    if desc_short.is_empty() {
        format!(
            "{comment} - {ns_label} ({} {noun}): {preview} ({stub_path})",
            tool_names.len()
        )
    } else {
        format!(
            "{comment} - {ns_label} ({} {noun}): {desc_short} — {preview} ({stub_path})",
            tool_names.len()
        )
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
        || matches!(spec.name.as_str(), "all" | "list" | "search" | "call")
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
    out.push_str("  function search(query: string, limit?: number, ns?: string): string;\n");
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
    out.push_str("def search(query: str, limit: int | None = None, ns: str | None = None) -> str: ...\n");
    out.push_str(
        "async def call(tool: str, args: dict[str, Any] | None = None, binary_input: bytes | None = None) -> PtcResult[Any]: ...\n",
    );
    for spec in specs {
        if spec.allow_flat_alias()
            && is_valid_python_identifier(&spec.name)
            && !matches!(spec.name.as_str(), "all" | "list" | "search" | "call")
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
