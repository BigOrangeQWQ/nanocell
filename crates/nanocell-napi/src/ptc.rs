use std::collections::HashMap;
use std::sync::Arc;

use napi::bindgen_prelude::*;
use napi_derive::napi;
use nanocell_core::{
    DEFAULT_MAX_CONCURRENT_PTC, DEFAULT_MAX_PTC_BINARY_INPUT_BYTES, DEFAULT_PTC_SEARCH_LIMIT,
    PtcRegistry, PtcRenderedCatalog, PtcSchemaExportOptions, PtcSearchOptions, PtcUsageSnapshot,
    build_search_tool_schema, generate_ptc_tool_files, generate_python_stubs,
    generate_typescript_stubs,
};

use crate::in_process::{JsPtcToolSpec, core_spec_to_js, js_specs_to_core};

#[napi(object)]
#[derive(Clone)]
pub struct JsResolvedPtcSpec {
    pub catalog_key: String,
    pub dispatch_name: String,
    pub effective_namespace: String,
    pub name: String,
    pub preset: bool,
    pub max_binary_input_bytes: Option<u32>,
}

/// Rust-backed PTC specification registry & progressive-disclosure usage tracker shared directly
/// across QuickJS, Monty, and `<homeDir>/nanocell/tools` with zero per-exec JSON serialization.
#[napi]
pub struct NativePtcRegistry {
    inner: Arc<PtcRegistry>,
}

#[napi]
impl NativePtcRegistry {
    #[napi(constructor)]
    pub fn new(
        max_concurrent: Option<u32>,
        default_max_binary_input_bytes: Option<u32>,
    ) -> Self {
        let max_c = max_concurrent
            .map(|v| (v as usize).max(1))
            .unwrap_or(DEFAULT_MAX_CONCURRENT_PTC);
        let max_bin = default_max_binary_input_bytes
            .map(|v| v as usize)
            .unwrap_or(DEFAULT_MAX_PTC_BINARY_INPUT_BYTES);
        Self {
            inner: Arc::new(PtcRegistry::with_limits(max_c, max_bin)),
        }
    }

    pub(crate) fn inner(&self) -> &Arc<PtcRegistry> {
        &self.inner
    }

    #[napi]
    pub fn upsert_specs(&self, specs: Vec<JsPtcToolSpec>) -> Result<()> {
        let core_specs = js_specs_to_core(specs)?;
        self.inner.upsert_specs(core_specs);
        Ok(())
    }

    #[napi]
    pub fn replace_specs(&self, specs: Vec<JsPtcToolSpec>) -> Result<()> {
        let core_specs = js_specs_to_core(specs)?;
        self.inner.replace_specs(core_specs);
        Ok(())
    }

    #[napi]
    pub fn remove_tool(&self, name_or_qualified: String) -> Option<String> {
        self.inner.remove_tool(&name_or_qualified)
    }

    #[napi]
    pub fn remove_namespace(&self, namespace: String) -> Vec<String> {
        self.inner.remove_namespace(&namespace)
    }

    #[napi]
    pub fn clear(&self) -> bool {
        self.inner.clear_specs()
    }

    #[napi]
    pub fn has_tool(&self, name_or_qualified: String) -> bool {
        self.inner.has_tool(&name_or_qualified)
    }

    #[napi]
    pub fn resolve_spec(&self, name_or_qualified: String) -> Option<JsResolvedPtcSpec> {
        let spec = self.inner.resolve_spec(&name_or_qualified)?;
        Some(JsResolvedPtcSpec {
            catalog_key: spec.catalog_key(),
            dispatch_name: spec.dispatch_name(),
            effective_namespace: spec.effective_namespace().to_string(),
            name: spec.name,
            preset: spec.preset,
            max_binary_input_bytes: spec
                .max_binary_input_bytes
                .and_then(|v| u32::try_from(v).ok()),
        })
    }

    #[napi]
    pub fn list_dispatch_names(&self) -> Vec<String> {
        self.inner.list_dispatch_names()
    }

    #[napi]
    pub fn list_namespaces(&self) -> Vec<String> {
        self.inner.list_namespaces()
    }

    #[napi]
    pub fn list_specs(&self, namespace: Option<String>) -> Vec<JsPtcToolSpec> {
        self.inner
            .list_specs_in_namespace(namespace.as_deref())
            .into_iter()
            .map(core_spec_to_js)
            .collect()
    }

    #[napi]
    pub fn record_call(&self, name_or_catalog_key: String) {
        self.inner.record_tool_call(&name_or_catalog_key);
    }

    #[napi]
    pub fn get_usage_snapshot_json(&self) -> String {
        serde_json::to_string(&self.inner.usage_snapshot()).unwrap_or_else(|_| {
            "{\"seq\":0,\"entries\":{}}".to_string()
        })
    }

    #[napi]
    pub fn reset_usage(&self) {
        self.inner.reset_usage();
    }

    #[napi]
    pub fn restore_usage_json(&self, raw_json: String) -> Result<()> {
        let snapshot: PtcUsageSnapshot = serde_json::from_str(&raw_json)
            .map_err(|e| Error::new(Status::InvalidArg, format!("Invalid usage snapshot JSON: {e}")))?;
        self.inner.restore_usage(snapshot);
        Ok(())
    }

    #[napi]
    pub fn render_all(
        &self,
        language: String,
        display_tools_dir: Option<String>,
        full: Option<bool>,
    ) -> String {
        let specs = self.inner.list_specs();
        let dir = display_tools_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("~/nanocell/tools");
        let catalog = PtcRenderedCatalog::build(&specs, dir);
        let usage = self.inner.usage_snapshot();
        let expand_all = full.unwrap_or(false);
        if language.eq_ignore_ascii_case("py") || language.eq_ignore_ascii_case("python") {
            catalog.render_py_all_with_mode(&usage, expand_all)
        } else {
            catalog.render_ts_all_with_mode(&usage, expand_all)
        }
    }

    #[napi]
    pub fn render_namespace(
        &self,
        namespace: String,
        language: String,
        display_tools_dir: Option<String>,
    ) -> String {
        let specs = self.inner.list_specs();
        let dir = display_tools_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("~/nanocell/tools");
        let catalog = PtcRenderedCatalog::build(&specs, dir);
        let usage = PtcUsageSnapshot::default();
        if language.eq_ignore_ascii_case("py") || language.eq_ignore_ascii_case("python") {
            catalog.lookup_py_list(Some(&namespace), &usage)
        } else {
            catalog.lookup_ts_list(Some(&namespace), &usage)
        }
    }

    #[napi]
    pub fn generate_stubs(&self, language: String) -> String {
        let specs = self.inner.list_specs();
        if language.eq_ignore_ascii_case("py") || language.eq_ignore_ascii_case("python") {
            generate_python_stubs(&specs)
        } else {
            generate_typescript_stubs(&specs)
        }
    }

    #[napi]
    pub fn generate_files(&self) -> HashMap<String, String> {
        let specs = self.inner.list_specs();
        generate_ptc_tool_files(&specs).into_iter().collect()
    }

    #[napi]
    pub fn search_tools_json(
        &self,
        query: String,
        limit: Option<u32>,
        namespace: Option<String>,
        include_preset: Option<bool>,
    ) -> String {
        let opts = PtcSearchOptions {
            limit: limit.map(|v| v as usize).unwrap_or(DEFAULT_PTC_SEARCH_LIMIT),
            namespace,
            include_preset: include_preset.unwrap_or(true),
        };
        let hits = self.inner.search_tools(&query, &opts);
        serde_json::to_string(&hits).unwrap_or_else(|_| "[]".to_string())
    }

    #[napi]
    pub fn render_search(
        &self,
        query: String,
        format: Option<String>,
        limit: Option<u32>,
        namespace: Option<String>,
        include_preset: Option<bool>,
    ) -> String {
        let opts = PtcSearchOptions {
            limit: limit.map(|v| v as usize).unwrap_or(DEFAULT_PTC_SEARCH_LIMIT),
            namespace,
            include_preset: include_preset.unwrap_or(true),
        };
        self.inner
            .render_search(&query, &opts, format.as_deref().unwrap_or("agent"))
    }

    #[napi]
    pub fn export_schemas_json(
        &self,
        strict: Option<bool>,
        include_search_tool: Option<bool>,
        namespace: Option<String>,
    ) -> String {
        let opts = PtcSchemaExportOptions {
            namespace,
            strict: strict.unwrap_or(false),
            include_search_tool: include_search_tool.unwrap_or(false),
        };
        let schemas = self.inner.export_tool_schemas(&opts);
        serde_json::to_string(&schemas).unwrap_or_else(|_| "[]".to_string())
    }

    #[napi]
    pub fn search_tool_schema_json(&self, strict: Option<bool>) -> String {
        let entry = build_search_tool_schema(strict.unwrap_or(false));
        serde_json::to_string(&entry).unwrap_or_else(|_| "{}".to_string())
    }
}
