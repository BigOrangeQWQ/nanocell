//! Unified feature-layer execution facade (`CoreExecutor`).
//!
//! Architectural boundary:
//! - `nanocell-engine` owns WASI 0.3 / Wasmtime 51 capability registration and host interception
//!   (VFS/DevFS P3 host, WASI HTTP + `NetworkPolicy`, WASI CLI registry, pipes, epoch).
//! - `nanocell-core` (`CoreExecutor`) owns functional execution across all embedded languages:
//!   - Bash + WASI toolbox (delegating WASI execution to `NanocellEngine`, with per-exec
//!     embedded Python/JS interpreter bridge overrides and interpreter escalation detection)
//!   - JavaScript / TypeScript (QuickJS-NG + Oxc, routing outbound HTTP through `nanocell-engine`)
//!   - Python 3 (Monty, routing outbound HTTP through `nanocell-engine`)

use std::sync::Arc;

use nanocell_engine::{
    EngineOptions, ExecOptions, ExecResult, NanocellEngine, RawExecResult, SharedVfs,
};

use crate::escalation::detect_interpreter_escalation_hint;
use crate::in_process::InProcessVfsOps;
use crate::monty::{MontyExecOptions, MontyExecResult, exec_monty_with_catalog};
use crate::ptc::PtcRenderedCatalog;
use crate::quickjs::{QuickJsExecOptions, QuickJsExecResult, exec_quickjs_with_catalog};
use crate::shell_bridge::{
    ShellBridgeConfig, ShellBridgeExtra, insert_shell_interpreter_overrides_with_extra,
    register_shell_interpreters,
};

fn is_component_disabled(disabled_wasm: &[String], target: &str) -> bool {
    disabled_wasm.iter().any(|raw| {
        let trimmed = raw.trim();
        let stem = if trimmed.len() >= 5
            && trimmed.as_bytes()[trimmed.len() - 5..].eq_ignore_ascii_case(b".wasm")
        {
            &trimmed[..trimmed.len() - 5]
        } else {
            trimmed
        };
        stem.eq_ignore_ascii_case(target)
    })
}

/// Process-shareable unified functional execution facade backed by `nanocell-engine`.
///
/// Shared by `NanocellRuntime` / `NanocellSession` (Rust + C-ABI FFI) and `nanocell-napi`
/// (Node.js N-API v3) so Bash, QuickJS, and Monty share one consistent execution entry point.
pub struct CoreExecutor {
    engine: Arc<NanocellEngine>,
    enable_python: bool,
    enable_js: bool,
}

impl CoreExecutor {
    /// Initialize the underlying Wasmtime/WASI `NanocellEngine` and register the default
    /// in-process Python (Monty) and JS/TS (QuickJS) shell interpreter bridges.
    pub fn new(opts: EngineOptions) -> Result<Self, String> {
        let enable_python = !is_component_disabled(&opts.disabled_wasm, "monty");
        let enable_js = !is_component_disabled(&opts.disabled_wasm, "quickjs");
        let engine = Arc::new(
            NanocellEngine::new(opts)
                .map_err(|e| format!("failed to initialize NanocellEngine: {e:#}"))?,
        );
        register_shell_interpreters(
            engine.registry(),
            ShellBridgeConfig {
                engine: Some(Arc::downgrade(&engine)),
                ..ShellBridgeConfig::default()
            },
            enable_python,
            enable_js,
        );
        Ok(Self {
            engine,
            enable_python,
            enable_js,
        })
    }

    /// Wrap an existing `NanocellEngine` instance.
    pub fn from_engine(
        engine: Arc<NanocellEngine>,
        enable_python: bool,
        enable_js: bool,
    ) -> Self {
        Self {
            engine,
            enable_python,
            enable_js,
        }
    }

    /// Access the underlying WASI/Wasmtime capability & interception engine.
    pub fn engine(&self) -> &Arc<NanocellEngine> {
        &self.engine
    }

    /// Whether embedded Python (`python3`/`python`) shell bridging is enabled.
    pub fn enable_python(&self) -> bool {
        self.enable_python
    }

    /// Whether embedded JS/TS (`node`/`qjs`/`js`/`ts`/`tsx`) shell bridging is enabled.
    pub fn enable_js(&self) -> bool {
        self.enable_js
    }

    /// Execute a Bash script through `NanocellEngine`, injecting per-call embedded interpreter
    /// overrides (PTC registry/handler, memory limits) when `bridge_cfg` is provided and
    /// enriching `escalation_hint` for embedded Python/JS interpreter errors.
    ///
    /// Explicit caller entries already present in `opts.native_commands` (such as `None`
    /// disables for user-registered host tools or `registerShellInterpreters: false`) always
    /// take precedence over the default interpreter bridge overrides.
    pub async fn exec_bash_raw(
        &self,
        vfs: SharedVfs,
        script: &str,
        opts: ExecOptions,
        bridge_cfg: Option<ShellBridgeConfig>,
    ) -> Result<RawExecResult, String> {
        let extra = ShellBridgeExtra {
            enable_python: self.enable_python,
            enable_js: self.enable_js,
            host_handler: opts.host_handler.clone(),
            ..ShellBridgeExtra::default()
        };
        self.exec_bash_raw_with_extra(vfs, script, opts, bridge_cfg, extra)
            .await
    }

    /// Execute a Bash script through `NanocellEngine` with explicit [`ShellBridgeExtra`]
    /// propagation (interpreter masks, host CLI handlers, and prebuilt PTC catalog).
    pub async fn exec_bash_raw_with_extra(
        &self,
        vfs: SharedVfs,
        script: &str,
        mut opts: ExecOptions,
        bridge_cfg: Option<ShellBridgeConfig>,
        mut extra: ShellBridgeExtra,
    ) -> Result<RawExecResult, String> {
        extra.enable_python &= self.enable_python;
        extra.enable_js &= self.enable_js;
        if let Some(mut cfg) = bridge_cfg
            && extra.register_shell_interpreters
            && (extra.enable_python || extra.enable_js)
        {
            if extra.enable_python && cfg.engine.is_none() {
                cfg.engine = Some(Arc::downgrade(&self.engine));
            }
            insert_shell_interpreter_overrides_with_extra(&mut opts.native_commands, cfg, extra);
        }

        let mut raw = self
            .engine
            .exec_bash_raw(vfs, script, opts)
            .await
            .map_err(|e| format!("{e:#}"))?;

        if raw.escalation_hint.is_none()
            && raw.exit_code != 0
            && !raw.timed_out
            && !raw.aborted
            && !raw.stderr_bytes.is_empty()
        {
            let stderr_lossy = String::from_utf8_lossy(&raw.stderr_bytes);
            raw.escalation_hint =
                detect_interpreter_escalation_hint(raw.exit_code, &stderr_lossy);
        }

        Ok(raw)
    }

    /// Convenience UTF-8 wrapper around [`Self::exec_bash_raw`].
    pub async fn exec_bash(
        &self,
        vfs: SharedVfs,
        script: &str,
        opts: ExecOptions,
        bridge_cfg: Option<ShellBridgeConfig>,
    ) -> Result<ExecResult, String> {
        let raw = self.exec_bash_raw(vfs, script, opts, bridge_cfg).await?;
        let stdout = String::from_utf8_lossy(&raw.stdout_bytes).into_owned();
        let stderr = String::from_utf8_lossy(&raw.stderr_bytes).into_owned();
        Ok(ExecResult {
            exit_code: raw.exit_code,
            stdout,
            stderr,
            stdout_bytes: raw.stdout_bytes,
            stderr_bytes: raw.stderr_bytes,
            stdout_truncated: raw.stdout_truncated,
            stderr_truncated: raw.stderr_truncated,
            timed_out: raw.timed_out,
            aborted: raw.aborted,
            stats: raw.stats,
            network_blocked_count: raw.network_blocked_count,
            network_blocked_targets: raw.network_blocked_targets,
            escalation_hint: raw.escalation_hint,
        })
    }

    /// Execute JavaScript or TypeScript in-process via QuickJS-NG + Oxc, routing outbound
    /// network requests through `nanocell-engine`'s `NetworkPolicy` + HTTP client.
    pub async fn exec_js(
        &self,
        code: String,
        vfs: Arc<dyn InProcessVfsOps>,
        opts: QuickJsExecOptions,
    ) -> Result<QuickJsExecResult, String> {
        exec_quickjs_with_catalog(code, vfs, opts, None).await
    }

    /// Execute JavaScript or TypeScript in-process reusing a prebuilt [`PtcRenderedCatalog`].
    pub async fn exec_js_with_catalog(
        &self,
        code: String,
        vfs: Arc<dyn InProcessVfsOps>,
        opts: QuickJsExecOptions,
        ptc_catalog: Option<Arc<PtcRenderedCatalog>>,
    ) -> Result<QuickJsExecResult, String> {
        exec_quickjs_with_catalog(code, vfs, opts, ptc_catalog).await
    }

    /// Execute Python 3 in-process via Monty, routing outbound network requests through
    /// `nanocell-engine`'s `NetworkPolicy` + HTTP client.
    pub async fn exec_py(
        &self,
        code: String,
        vfs: Arc<dyn InProcessVfsOps>,
        opts: MontyExecOptions,
    ) -> Result<MontyExecResult, String> {
        exec_monty_with_catalog(code, vfs, opts, None).await
    }

    /// Execute Python 3 in-process reusing a prebuilt [`PtcRenderedCatalog`].
    pub async fn exec_py_with_catalog(
        &self,
        code: String,
        vfs: Arc<dyn InProcessVfsOps>,
        opts: MontyExecOptions,
        ptc_catalog: Option<Arc<PtcRenderedCatalog>>,
    ) -> Result<MontyExecResult, String> {
        exec_monty_with_catalog(code, vfs, opts, ptc_catalog).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::in_process::SharedVfsInProcessAdapter;
    use nanocell_engine::new_shared_vfs;
    use nanocell_vfs::MemoryVfs;

    #[tokio::test]
    async fn core_executor_runs_js_and_py_with_shared_vfs() {
        let executor = CoreExecutor::new(EngineOptions {
            aot_cache: false,
            ..EngineOptions::default()
        })
        .expect("CoreExecutor::new");
        let shared_vfs: SharedVfs = new_shared_vfs(Box::new(MemoryVfs::new()));
        let script_vfs: Arc<dyn InProcessVfsOps> =
            Arc::new(SharedVfsInProcessAdapter(Arc::clone(&shared_vfs)));

        let js_res = executor
            .exec_js(
                "fs.writeFile('/hello.txt', 'from-js'); return 21 * 2;".to_string(),
                Arc::clone(&script_vfs),
                QuickJsExecOptions::default(),
            )
            .await
            .expect("exec_js");
        assert_eq!(js_res.exit_code, 0);
        assert_eq!(js_res.value_json.as_deref(), Some("42"));

        let py_res = executor
            .exec_py(
                "from pathlib import Path\nPath('/hello.txt').read_text() + '-to-py'".to_string(),
                script_vfs,
                MontyExecOptions::default(),
            )
            .await
            .expect("exec_py");
        assert_eq!(py_res.exit_code, 0);
        assert_eq!(py_res.value_json.as_deref(), Some("\"from-js-to-py\""));
    }

    #[test]
    fn is_component_disabled_matches_case_and_wasm_suffix_without_alloc() {
        let disabled = vec![" Monty.WASM ".to_string(), "QuickJS".to_string()];
        assert!(is_component_disabled(&disabled, "monty"));
        assert!(is_component_disabled(&disabled, "quickjs"));
        assert!(!is_component_disabled(&disabled, "curl"));
    }
}
