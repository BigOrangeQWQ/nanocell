//! Bridge connecting `nanocell_engine::WitPtcComponent` into `nanocell_core`'s PTC registry,
//! virtual `~/nanocell/tools/*.{d.ts,pyi}` catalog, and Core Sandbox QuickJS / Monty execution loop.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use nanocell_engine::{
    DevicePolicyChecker, ExecAbortHandle, NanocellEngine, NetworkPolicy, SharedVfs,
    WitPtcComponent, WitPtcFuncSpec, WitPtcInvokeOptions, WitPtcLoadOptions, WitPtcValue,
};
use tokio::sync::Semaphore;

use super::{
    DEFAULT_MAX_CONCURRENT_PTC, DEFAULT_MAX_PTC_BINARY_INPUT_BYTES, PtcToolRequest,
    PtcToolResponse, PtcToolSpec, sanitize_identifier_alias,
};

/// Options for registering a WIT-exporting WASI 0.3 component as PTC tools on a session.
#[derive(Debug, Clone, Default)]
pub struct WitPtcRegisterOptions {
    /// Underlying engine load/reflection options (`component_name`, `namespace`, `interface_filter`, `wit_source`).
    pub load: WitPtcLoadOptions,
    /// Mark all discovered tools as `preset: true` (always expanded first in `ptc.all()`, excluded from call-count decay).
    pub preset: bool,
    /// Optional per-tool override for maximum `binary_input` bytes.
    pub max_binary_input_bytes: Option<usize>,
}

/// Convert a reflected [`WitPtcFuncSpec`] into a [`PtcToolSpec`] for `PtcRegistry` & stub rendering.
pub fn wit_func_spec_to_ptc_spec(
    func: &WitPtcFuncSpec,
    preset: bool,
    max_binary_input_bytes: Option<usize>,
) -> PtcToolSpec {
    PtcToolSpec {
        name: func.name.clone(),
        namespace: Some(func.namespace.clone()),
        namespace_description: func.namespace_description.clone(),
        description: func.description.clone(),
        parameters_schema: func.parameters_schema.clone(),
        output_schema: func.output_schema.clone(),
        returns_binary: func.returns_binary,
        max_binary_input_bytes,
        preset,
    }
}

struct WitPtcBinding {
    component: Arc<WitPtcComponent>,
    component_name: String,
    interface_name: String,
    wit_func_name: String,
    spec: PtcToolSpec,
}

#[derive(Default)]
struct WitPtcTable {
    bindings: Vec<Arc<WitPtcBinding>>,
    by_key: HashMap<String, usize>,
}

/// Session-scoped registry of WIT-backed WASI 0.3 PTC components.
pub struct WitPtcRegistry {
    table: RwLock<WitPtcTable>,
    semaphore: Arc<Semaphore>,
    default_max_binary_input_bytes: usize,
}

impl Default for WitPtcRegistry {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_CONCURRENT_PTC,
            DEFAULT_MAX_PTC_BINARY_INPUT_BYTES,
        )
    }
}

impl WitPtcRegistry {
    pub fn new(max_concurrent: usize, default_max_binary_input_bytes: usize) -> Self {
        Self {
            table: RwLock::new(WitPtcTable::default()),
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            default_max_binary_input_bytes,
        }
    }

    /// Register all reflected WIT functions from `component`, returning their generated [`PtcToolSpec`]s.
    pub fn register_component(
        &self,
        component: Arc<WitPtcComponent>,
        preset: bool,
        max_binary_input_bytes: Option<usize>,
    ) -> Vec<PtcToolSpec> {
        let comp_name = component.component_name().to_string();
        let mut added_specs = Vec::new();
        let mut new_entries = Vec::new();
        for f in component.functions() {
            let spec = wit_func_spec_to_ptc_spec(f, preset, max_binary_input_bytes);
            added_specs.push(spec.clone());
            new_entries.push(Arc::new(WitPtcBinding {
                component: Arc::clone(&component),
                component_name: comp_name.clone(),
                interface_name: f.interface_name.clone(),
                wit_func_name: f.wit_name.clone(),
                spec,
            }));
        }

        if let Ok(mut tbl) = self.table.write() {
            // Replace any prior registrations for the same catalog key
            let replacing: std::collections::HashSet<String> = new_entries
                .iter()
                .map(|b| b.spec.catalog_key())
                .collect();
            tbl.bindings
                .retain(|existing| !replacing.contains(&existing.spec.catalog_key()));
            tbl.bindings.extend(new_entries);
            let WitPtcTable { bindings, by_key } = &mut *tbl;
            rebuild_index(bindings, by_key);
        }

        added_specs
    }

    /// Remove all bindings registered by `component_name`. Returns the count of removed tools.
    pub fn unregister_component(&self, component_name: &str) -> usize {
        if let Ok(mut tbl) = self.table.write() {
            let before = tbl.bindings.len();
            tbl.bindings.retain(|b| b.component_name != component_name);
            let removed = before - tbl.bindings.len();
            if removed > 0 {
                let WitPtcTable { bindings, by_key } = &mut *tbl;
                rebuild_index(bindings, by_key);
            }
            return removed;
        }
        0
    }

    /// Remove all bindings belonging to `namespace` (or its sanitized identifier alias).
    /// Returns the count of removed tools.
    pub fn unregister_namespace(&self, namespace: &str) -> usize {
        let target = namespace.trim();
        if target.is_empty() {
            return 0;
        }
        if let Ok(mut tbl) = self.table.write() {
            let before = tbl.bindings.len();
            tbl.bindings.retain(|b| {
                let eff = b.spec.effective_namespace();
                eff != target && sanitize_identifier_alias(eff) != target
            });
            let removed = before - tbl.bindings.len();
            if removed > 0 {
                let WitPtcTable { bindings, by_key } = &mut *tbl;
                rebuild_index(bindings, by_key);
            }
            return removed;
        }
        0
    }

    /// Remove all registered WIT-backed bindings. Returns the count of removed tools.
    pub fn clear(&self) -> usize {
        if let Ok(mut tbl) = self.table.write() {
            let removed = tbl.bindings.len();
            if removed > 0 {
                tbl.bindings.clear();
                tbl.by_key.clear();
            }
            return removed;
        }
        0
    }

    /// Return all registered WIT-backed [`PtcToolSpec`]s.
    pub fn list_ptc_specs(&self) -> Vec<PtcToolSpec> {
        self.table
            .read()
            .map(|tbl| tbl.bindings.iter().map(|b| b.spec.clone()).collect())
            .unwrap_or_default()
    }

    fn resolve_binding(&self, tool: &str, namespace: &str, name: &str) -> Option<Arc<WitPtcBinding>> {
        let tbl = self.table.read().ok()?;
        if let Some(&idx) = tbl.by_key.get(tool) {
            return tbl.bindings.get(idx).cloned();
        }
        let qualified = format!("{namespace}.{name}");
        if let Some(&idx) = tbl.by_key.get(&qualified) {
            return tbl.bindings.get(idx).cloned();
        }
        let sanitized = format!("{}.{name}", sanitize_identifier_alias(namespace));
        if let Some(&idx) = tbl.by_key.get(&sanitized) {
            return tbl.bindings.get(idx).cloned();
        }
        None
    }

    /// Check whether a requested PTC tool key resolves to a registered WIT component binding.
    pub fn has_tool(&self, tool: &str, namespace: &str, name: &str) -> bool {
        self.resolve_binding(tool, namespace, name).is_some()
    }

    /// Resolve a matching WIT tool's `(catalog_key, preset)` metadata without cloning JSON schemas.
    pub fn resolve_spec_meta(
        &self,
        tool: &str,
        namespace: &str,
        name: &str,
    ) -> Option<(String, bool)> {
        self.resolve_binding(tool, namespace, name)
            .map(|b| (b.spec.catalog_key(), b.spec.preset))
    }

    /// Execute a matching WIT PTC binding directly inside `engine` over `vfs`.
    /// Returns `None` if the requested tool is not registered in this registry.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_execute(
        &self,
        engine: &NanocellEngine,
        vfs: SharedVfs,
        device_policy: Option<DevicePolicyChecker>,
        network_policy: Arc<NetworkPolicy>,
        memory_limit_bytes: Option<usize>,
        req: PtcToolRequest,
        abort_handle: ExecAbortHandle,
    ) -> Option<PtcToolResponse> {
        let binding = self.resolve_binding(&req.tool, &req.namespace, &req.name)?;

        let max_bin = binding
            .spec
            .max_binary_input_bytes
            .unwrap_or(self.default_max_binary_input_bytes);
        if let Some(ref bin) = req.binary_input
            && bin.len() > max_bin
        {
            return Some(PtcToolResponse::err(format!(
                "PTC binaryInput ({} bytes) exceeds limit ({max_bin} bytes) for tool '{}'",
                bin.len(),
                binding.spec.dispatch_name()
            )));
        }

        let _permit = match self.semaphore.acquire().await {
            Ok(p) => p,
            Err(_) => {
                return Some(PtcToolResponse::err(
                    "WIT PTC concurrency limiter closed".to_string(),
                ));
            }
        };

        if req.cancel_token.is_cancelled() {
            return Some(PtcToolResponse::err(format!(
                "PTC tool '{}' cancelled",
                binding.spec.dispatch_name()
            )));
        }

        // Bridge `req.cancel_token` -> Wasmtime `ExecAbortHandle` (zero polling via Notify)
        let cancel_watcher = {
            let token = req.cancel_token.clone();
            let ah = abort_handle.clone();
            tokio::spawn(async move {
                token.cancelled().await;
                ah.abort();
            })
        };

        let invoke_opts = WitPtcInvokeOptions {
            cwd: req.cwd,
            binary_input: req.binary_input,
            abort_handle: Some(abort_handle),
            memory_limit_bytes,
            device_policy,
            network_policy: Some(network_policy),
            ..WitPtcInvokeOptions::default()
        };

        let result = engine
            .invoke_wit_ptc(
                &binding.component,
                vfs,
                &binding.interface_name,
                &binding.wit_func_name,
                &req.args,
                invoke_opts,
            )
            .await;

        cancel_watcher.abort();

        match result {
            Ok(out) if out.ok => match out.value {
                Some(WitPtcValue::Json(v)) => Some(PtcToolResponse::ok_json(v)),
                Some(WitPtcValue::Text(s)) => Some(PtcToolResponse::ok_text(s)),
                Some(WitPtcValue::Binary(b)) => {
                    Some(PtcToolResponse::ok_binary("application/octet-stream", b))
                }
                None => Some(PtcToolResponse::ok_json(serde_json::Value::Null)),
            },
            Ok(out) => Some(PtcToolResponse::err(
                out.error
                    .unwrap_or_else(|| format!("WIT tool '{}' failed", binding.spec.dispatch_name())),
            )),
            Err(e) => Some(PtcToolResponse::err(format!(
                "WIT tool '{}' invocation error: {e:#}",
                binding.spec.dispatch_name()
            ))),
        }
    }
}

fn index_keys_for_spec(spec: &PtcToolSpec) -> [String; 4] {
    [
        spec.catalog_key(),
        spec.dispatch_name(),
        spec.schema_name(),
        format!(
            "{}.{}",
            sanitize_identifier_alias(spec.effective_namespace()),
            spec.name
        ),
    ]
}

fn rebuild_index(list: &[Arc<WitPtcBinding>], index: &mut HashMap<String, usize>) {
    index.clear();
    for (idx, b) in list.iter().enumerate() {
        for key in index_keys_for_spec(&b.spec) {
            index.insert(key, idx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wit_index_includes_schema_name_dunder_key_and_sanitized_alias() {
        let spec = PtcToolSpec {
            name: "extract_text".to_string(),
            namespace: Some("my-pdf".to_string()),
            preset: true,
            ..PtcToolSpec::default()
        };
        let keys = index_keys_for_spec(&spec);
        assert!(keys.iter().any(|k| k == "my-pdf.extract_text"));
        assert!(keys.iter().any(|k| k == "my-pdf__extract_text"));
        assert!(keys.iter().any(|k| k == "my_pdf.extract_text"));
    }
}
