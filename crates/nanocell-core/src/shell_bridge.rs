//! Direct Rust-layer shell-to-in-process interpreter bridge (`python3`/`python` -> Monty,
//! `node`/`qjs`/`js`/`ts`/`tsx` -> QuickJS-NG).
//!
//! Eliminates Wasm instantiation overhead and N-API roundtrips while guaranteeing
//! 100% behavioral parity between direct script execution and shell invocations (shared
//! virtual `/usr/lib/nanocell` stdlib, Rust `serde_yaml_ng`, `NetworkPolicy` +
//! `NetworkBlockTracker`, `PolicyVfs`, live `BytePipe` streaming, PTC tools, and instant
//! cancellation on timeout/abort).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Weak};
use std::time::Instant;

use nanocell_engine::{
    BytePipe, EngineRegistry, HostCommandHandler, NanocellEngine, NativeCommandHandler,
    NativeCommandInvocation, OutputChunkCallback,
};
use tokio::sync::mpsc;

use crate::in_process::{
    InProcessVfsOps, ScriptAbortHandle, SharedVfsInProcessAdapter, resolve_vfs_path,
};
use crate::monty::{
    DEFAULT_MONTY_MAX_RECURSION_DEPTH, DEFAULT_MONTY_MEMORY_LIMIT_BYTES, MontyExecOptions,
    exec_monty_with_catalog,
};
use crate::ptc::{PtcRenderedCatalog, PtcToolHandler, PtcToolSpec, PtcUsageTracker};
use crate::py_subprocess::{EngineSubprocessContext, make_engine_subprocess_handler_with_context};
use crate::quickjs::{
    DEFAULT_QUICKJS_MAX_STACK_BYTES, DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES, QuickJsExecOptions,
    exec_quickjs_with_catalog,
};

/// Shell commands routed directly to in-process Monty Python 3.
pub const PYTHON_BRIDGE_COMMANDS: &[&str] = &["python3", "python"];

/// Shell commands routed directly to in-process QuickJS-NG (+ Oxc TypeScript stripping).
pub const QUICKJS_BRIDGE_COMMANDS: &[&str] = &["node", "qjs", "js", "ts", "tsx"];

/// Configuration shared by embedded shell interpreter bridge handlers.
#[derive(Clone)]
pub struct ShellBridgeConfig {
    pub ptc_tool_names: Vec<String>,
    pub ptc_specs: Vec<PtcToolSpec>,
    pub ptc_usage: Option<Arc<PtcUsageTracker>>,
    pub record_usage_on_dispatch: bool,
    pub ptc_tools_display_dir: String,
    pub ptc_handler: Option<PtcToolHandler>,
    pub monty_memory_limit_bytes: Option<usize>,
    pub quickjs_memory_limit_bytes: Option<usize>,
    /// Weak reference to the owning `NanocellEngine` so embedded `python3` scripts can execute
    /// sandboxed `subprocess` calls inside the same WASI engine.
    pub engine: Option<Weak<NanocellEngine>>,
    /// Nesting depth counter for recursive `python3 -> subprocess -> python3` calls.
    pub subprocess_depth: usize,
}

impl Default for ShellBridgeConfig {
    fn default() -> Self {
        Self {
            ptc_tool_names: Vec::new(),
            ptc_specs: Vec::new(),
            ptc_usage: None,
            record_usage_on_dispatch: true,
            ptc_tools_display_dir: "~/nanocell/tools".to_string(),
            ptc_handler: None,
            monty_memory_limit_bytes: None,
            quickjs_memory_limit_bytes: None,
            engine: None,
            subprocess_depth: 0,
        }
    }
}

/// Immediately interrupts the in-process VM if the parent shell child task is aborted or dropped
/// (e.g. on bash timeout, `AbortSignal`, or shell teardown).
struct AbortOnDrop {
    script_abort: ScriptAbortHandle,
    pump_handles: Vec<tokio::task::AbortHandle>,
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.script_abort.abort();
        for h in &self.pump_handles {
            h.abort();
        }
    }
}

fn strip_leading_shebang(source: &str) -> &str {
    if !source.starts_with("#!") {
        return source;
    }
    match source.find('\n') {
        Some(nl) => &source[nl..],
        None => "",
    }
}

fn remaining_timeout_ms(deadline: Option<Instant>) -> Result<Option<u64>, i32> {
    let Some(dl) = deadline else {
        return Ok(None);
    };
    let now = Instant::now();
    if now >= dl {
        return Err(124);
    }
    // Let the parent bash `tokio::time::timeout` expire first (triggering `timed_out = true`,
    // atomic VFS rollback, and `AbortOnDrop` -> `script_abort.abort()`). Keep a +5s cushion as
    // a secondary orphan guardrail so the child never races ahead of the parent timer.
    let rem_ms = dl.saturating_duration_since(now).as_millis() as u64;
    Ok(Some(rem_ms.saturating_add(5_000)))
}

fn spawn_pipe_streamer(pipe: BytePipe) -> (OutputChunkCallback, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let cb: OutputChunkCallback = Arc::new(move |chunk: &[u8]| {
        if !chunk.is_empty() {
            let _ = tx.send(chunk.to_vec());
        }
    });
    let pump = tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if !pipe.write_all_async(&chunk).await {
                break;
            }
        }
    });
    (cb, pump)
}

/// Extended policy, handler, and catalog propagation options alongside [`ShellBridgeConfig`].
#[derive(Clone)]
pub struct ShellBridgeExtra {
    pub enable_python: bool,
    pub enable_js: bool,
    pub register_shell_interpreters: bool,
    pub host_handler: Option<HostCommandHandler>,
    pub cli_commands: Vec<String>,
    pub ptc_catalog: Option<Arc<PtcRenderedCatalog>>,
}

impl Default for ShellBridgeExtra {
    fn default() -> Self {
        Self {
            enable_python: true,
            enable_js: true,
            register_shell_interpreters: true,
            host_handler: None,
            cli_commands: Vec::new(),
            ptc_catalog: None,
        }
    }
}

/// Create a `NativeCommandHandler` executing `python3` / `python` directly on in-process Monty.
pub fn create_monty_native_command(cfg: ShellBridgeConfig) -> NativeCommandHandler {
    create_monty_native_command_with_extra(cfg, ShellBridgeExtra::default())
}

/// Create a `NativeCommandHandler` executing `python3` / `python` with extended policy propagation.
pub fn create_monty_native_command_with_extra(
    cfg: ShellBridgeConfig,
    extra: ShellBridgeExtra,
) -> NativeCommandHandler {
    let cfg = Arc::new(cfg);
    let extra = Arc::new(extra);
    Arc::new(move |inv: NativeCommandInvocation| {
        let cfg = Arc::clone(&cfg);
        let extra = Arc::clone(&extra);
        Box::pin(async move { run_monty_command(inv, &cfg, &extra).await })
    })
}

/// Create a `NativeCommandHandler` executing `node` / `qjs` / `js` / `ts` / `tsx` directly on QuickJS.
pub fn create_quickjs_native_command(cfg: ShellBridgeConfig) -> NativeCommandHandler {
    create_quickjs_native_command_with_extra(cfg, ShellBridgeExtra::default())
}

/// Create a `NativeCommandHandler` executing `node` / `qjs` / `js` / `ts` / `tsx` with extended propagation.
pub fn create_quickjs_native_command_with_extra(
    cfg: ShellBridgeConfig,
    extra: ShellBridgeExtra,
) -> NativeCommandHandler {
    let cfg = Arc::new(cfg);
    let extra = Arc::new(extra);
    Arc::new(move |inv: NativeCommandInvocation| {
        let cfg = Arc::clone(&cfg);
        let extra = Arc::clone(&extra);
        Box::pin(async move { run_quickjs_command(inv, &cfg, &extra).await })
    })
}

/// Register Monty (`python3`, `python`) and QuickJS (`node`, `qjs`, `js`, `ts`, `tsx`)
/// as in-process native commands on `registry`, replacing any `.wasm` fallback entries.
pub fn register_shell_interpreters(
    registry: &EngineRegistry,
    cfg: ShellBridgeConfig,
    enable_python: bool,
    enable_js: bool,
) {
    let extra = ShellBridgeExtra {
        enable_python,
        enable_js,
        ..ShellBridgeExtra::default()
    };
    if enable_python {
        let py_handler = create_monty_native_command_with_extra(cfg.clone(), extra.clone());
        for &cmd in PYTHON_BRIDGE_COMMANDS {
            registry.register_native_command(cmd, "nanocell-monty", Arc::clone(&py_handler));
        }
    }
    if enable_js {
        let js_handler = create_quickjs_native_command_with_extra(cfg, extra);
        for &cmd in QUICKJS_BRIDGE_COMMANDS {
            registry.register_native_command(cmd, "nanocell-quickjs", Arc::clone(&js_handler));
        }
    }
}

/// Build per-execution `ExecOptions::native_commands` overrides for embedded Python & JS interpreters.
pub fn build_shell_interpreter_overrides(
    cfg: ShellBridgeConfig,
    enable_python: bool,
    enable_js: bool,
) -> HashMap<String, Option<NativeCommandHandler>> {
    build_shell_interpreter_overrides_with_extra(
        cfg,
        ShellBridgeExtra {
            enable_python,
            enable_js,
            ..ShellBridgeExtra::default()
        },
    )
}

/// Build per-execution `ExecOptions::native_commands` overrides propagating extended session policy,
/// interpreter disable masks, host CLI handlers, and prebuilt PTC catalog.
pub fn build_shell_interpreter_overrides_with_extra(
    cfg: ShellBridgeConfig,
    extra: ShellBridgeExtra,
) -> HashMap<String, Option<NativeCommandHandler>> {
    let mut map = HashMap::new();
    if extra.register_shell_interpreters && extra.enable_python {
        let py_handler = create_monty_native_command_with_extra(cfg.clone(), extra.clone());
        for &cmd in PYTHON_BRIDGE_COMMANDS {
            map.insert(cmd.to_string(), Some(Arc::clone(&py_handler)));
        }
    }
    if extra.register_shell_interpreters && extra.enable_js {
        let js_handler = create_quickjs_native_command_with_extra(cfg, extra);
        for &cmd in QUICKJS_BRIDGE_COMMANDS {
            map.insert(cmd.to_string(), Some(Arc::clone(&js_handler)));
        }
    }
    map
}

async fn run_monty_command(
    inv: NativeCommandInvocation,
    cfg: &ShellBridgeConfig,
    extra: &ShellBridgeExtra,
) -> i32 {
    let args = &inv.args;
    let prog = &inv.command;
    let cwd = if inv.ctx.cwd.is_empty() {
        "/".to_string()
    } else {
        inv.ctx.cwd.clone()
    };

    let mut inline_code: Option<String> = None;
    let mut script_path: Option<String> = None;
    let mut script_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-V" || a == "--version" {
            let _ = inv
                .stdout
                .write_all_async(b"Python 3.12.0 (nanocell-monty)\n")
                .await;
            return 0;
        }
        if a == "-c" {
            let Some(code_arg) = args.get(i + 1) else {
                let _ = inv
                    .stderr
                    .write_all_async(format!("{prog}: option '-c' requires an argument\n").as_bytes())
                    .await;
                return 2;
            };
            inline_code = Some(code_arg.clone());
            if i + 2 <= args.len() {
                script_args = args[i + 2..].to_vec();
            }
            break;
        }
        if a == "-" {
            script_args = args[i + 1..].to_vec();
            break;
        }
        if a == "--" {
            if let Some(sp) = args.get(i + 1) {
                script_path = Some(sp.clone());
                script_args = args[i + 2..].to_vec();
            }
            break;
        }
        if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 {
            // Support single and combined short flags (e.g. `-u`, `-OO`, `-uB`, `-uBc 'print(1)'`, `-cprint(1)`).
            let mut matched_c = false;
            let bytes = a.as_bytes();
            let mut pos = 1usize;
            while pos < bytes.len() {
                match bytes[pos] {
                    b'V' => {
                        let _ = inv
                            .stdout
                            .write_all_async(b"Python 3.12.0 (nanocell-monty)\n")
                            .await;
                        return 0;
                    }
                    b'u' | b'B' | b's' | b'E' | b'I' | b'O' => {
                        pos += 1;
                    }
                    b'c' => {
                        let rest = &a[pos + 1..];
                        if !rest.is_empty() {
                            inline_code = Some(rest.to_string());
                            if i < args.len() {
                                script_args = args[i + 1..].to_vec();
                            }
                        } else if let Some(code_arg) = args.get(i + 1) {
                            inline_code = Some(code_arg.clone());
                            if i + 2 <= args.len() {
                                script_args = args[i + 2..].to_vec();
                            }
                        } else {
                            let _ = inv
                                .stderr
                                .write_all_async(
                                    format!("{prog}: option '-c' requires an argument\n").as_bytes(),
                                )
                                .await;
                            return 2;
                        }
                        matched_c = true;
                        break;
                    }
                    other => {
                        let _ = inv
                            .stderr
                            .write_all_async(
                                format!("{prog}: unsupported option '-{}'\n", other as char)
                                    .as_bytes(),
                            )
                            .await;
                        return 2;
                    }
                }
            }
            if matched_c {
                break;
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            let _ = inv
                .stderr
                .write_all_async(format!("{prog}: unsupported option '{a}'\n").as_bytes())
                .await;
            return 2;
        }
        script_path = Some(a.clone());
        script_args = args[i + 1..].to_vec();
        break;
    }

    let stdin_bytes = inv.stdin.drain_all_async().await;
    let stdin_text = String::from_utf8_lossy(&stdin_bytes).into_owned();

    let (source, script_name, argv, guest_stdin) = if let Some(code) = inline_code {
        let mut av = Vec::with_capacity(1 + script_args.len());
        av.push("-c".to_string());
        av.extend(script_args);
        (code, "<string>".to_string(), av, stdin_text)
    } else if let Some(sp) = script_path {
        let full = match resolve_vfs_path(&cwd, &sp) {
            Ok(p) => p,
            Err(e) => {
                let _ = inv
                    .stderr
                    .write_all_async(
                        format!("{prog}: can't open file '{sp}': {}\n", e.message).as_bytes(),
                    )
                    .await;
                return 1;
            }
        };
        let read_res = match inv.ctx.vfs.lock() {
            Ok(mut guard) => guard.read_text_file(&full),
            Err(_) => Err(nanocell_vfs::VfsError::new(
                nanocell_vfs::VfsErrorCode::Eio,
                "VFS lock poisoned",
            )),
        };
        match read_res {
            Ok(code) => {
                let mut av = Vec::with_capacity(1 + script_args.len());
                av.push(sp.clone());
                av.extend(script_args);
                (code, sp, av, stdin_text)
            }
            Err(e) => {
                let _ = inv
                    .stderr
                    .write_all_async(
                        format!("{prog}: can't open file '{sp}': {}\n", e.message).as_bytes(),
                    )
                    .await;
                return 1;
            }
        }
    } else if !stdin_text.is_empty() {
        let mut av = Vec::with_capacity(1 + script_args.len());
        av.push("-".to_string());
        av.extend(script_args);
        (stdin_text, "<stdin>".to_string(), av, String::new())
    } else {
        return 0;
    };

    let timeout_ms = match remaining_timeout_ms(inv.ctx.deadline) {
        Ok(ms) => ms,
        Err(code) => return code,
    };

    let (stdout_cb, stdout_pump) = spawn_pipe_streamer(inv.stdout.clone());
    let (stderr_cb, stderr_pump) = spawn_pipe_streamer(inv.stderr.clone());
    let script_abort = ScriptAbortHandle::new();
    let mut guard = AbortOnDrop {
        script_abort: script_abort.clone(),
        pump_handles: vec![stdout_pump.abort_handle(), stderr_pump.abort_handle()],
    };

    let env_map: BTreeMap<String, String> = inv.ctx.env.into_iter().collect();
    let script_vfs: Arc<dyn InProcessVfsOps> =
        Arc::new(SharedVfsInProcessAdapter(Arc::clone(&inv.ctx.vfs)));
    let mem_limit = cfg
        .monty_memory_limit_bytes
        .unwrap_or(DEFAULT_MONTY_MEMORY_LIMIT_BYTES);
    let subprocess_handler = cfg.engine.as_ref().map(|eng| {
        make_engine_subprocess_handler_with_context(EngineSubprocessContext {
            engine: eng.clone(),
            vfs: Arc::clone(&inv.ctx.vfs),
            network_policy: Arc::clone(&inv.ctx.network_policy),
            network_blocks: Some(Arc::clone(&inv.ctx.network_blocks)),
            parent_abort: script_abort.flag(),
            parent_abort_handle: Some(script_abort.clone()),
            parent_deadline: inv.ctx.deadline,
            max_output_bytes: inv.ctx.max_output_bytes,
            max_open_handles: Some(inv.ctx.max_open_handles),
            memory_limit_bytes: Some(inv.ctx.memory_limit_bytes),
            device_policy: inv.ctx.device_policy.clone(),
            devices: Some(Arc::clone(&inv.ctx.devices)),
            host_handler: extra.host_handler.clone(),
            cli_commands: extra.cli_commands.clone(),
            bridge_cfg: Some(cfg.clone()),
            ptc_catalog: extra.ptc_catalog.clone(),
            enable_python: extra.enable_python,
            enable_js: extra.enable_js,
            register_shell_interpreters: extra.register_shell_interpreters,
            depth: cfg.subprocess_depth,
        })
    });

    let res = exec_monty_with_catalog(
        source,
        script_vfs,
        MontyExecOptions {
            cwd,
            script_name,
            env: env_map,
            stdin: guest_stdin,
            argv,
            inputs_json: None,
            ptc_tool_names: if extra.ptc_catalog.is_some() {
                Vec::new()
            } else {
                cfg.ptc_tool_names.clone()
            },
            ptc_specs: if extra.ptc_catalog.is_some() {
                Vec::new()
            } else {
                cfg.ptc_specs.clone()
            },
            ptc_usage: cfg.ptc_usage.clone(),
            record_usage_on_dispatch: cfg.record_usage_on_dispatch,
            ptc_tools_display_dir: cfg.ptc_tools_display_dir.clone(),
            timeout_ms,
            memory_limit_bytes: mem_limit,
            max_recursion_depth: DEFAULT_MONTY_MAX_RECURSION_DEPTH,
            // Stream directly to BytePipes without double-buffering inside ScriptOutputCapture.
            max_output_bytes: 0,
            on_stdout_chunk: Some(stdout_cb),
            on_stderr_chunk: Some(stderr_cb),
            ptc_handler: cfg.ptc_handler.clone(),
            subprocess_handler,
            abort_handle: Some(script_abort),
            allow_network: inv.ctx.network_policy.allow_network,
            network_policy: Some(Arc::clone(&inv.ctx.network_policy)),
            network_blocks: Some(Arc::clone(&inv.ctx.network_blocks)),
        },
        extra.ptc_catalog.clone(),
    )
    .await;

    // Wait for all streamed chunks to flush into the pipes before returning exit code.
    let _ = stdout_pump.await;
    let _ = stderr_pump.await;
    guard.pump_handles.clear();

    match res {
        Ok(r) => {
            if r.timed_out {
                124
            } else if r.aborted {
                130
            } else {
                r.exit_code
            }
        }
        Err(msg) => {
            let _ = inv
                .stderr
                .write_all_async(format!("{prog}: {msg}\n").as_bytes())
                .await;
            1
        }
    }
}

async fn run_quickjs_command(
    inv: NativeCommandInvocation,
    cfg: &ShellBridgeConfig,
    extra: &ShellBridgeExtra,
) -> i32 {
    let args = &inv.args;
    let prog = &inv.command;
    let cwd = if inv.ctx.cwd.is_empty() {
        "/".to_string()
    } else {
        inv.ctx.cwd.clone()
    };

    let mut eval_code: Option<String> = None;
    let mut print_expr = false;
    let mut script_path: Option<String> = None;
    let mut script_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-v" || a == "--version" {
            let _ = inv
                .stdout
                .write_all_async(b"v24.0.0-nanocell-quickjs\n")
                .await;
            return 0;
        }
        if a == "-e" || a == "--eval" {
            let Some(code_arg) = args.get(i + 1) else {
                let _ = inv
                    .stderr
                    .write_all_async(format!("{prog}: option '{a}' requires an argument\n").as_bytes())
                    .await;
                return 2;
            };
            eval_code = Some(code_arg.clone());
            if i + 2 <= args.len() {
                script_args = args[i + 2..].to_vec();
            }
            break;
        }
        if a == "-p" || a == "--print" {
            let Some(code_arg) = args.get(i + 1) else {
                let _ = inv
                    .stderr
                    .write_all_async(format!("{prog}: option '{a}' requires an argument\n").as_bytes())
                    .await;
                return 2;
            };
            eval_code = Some(code_arg.clone());
            print_expr = true;
            if i + 2 <= args.len() {
                script_args = args[i + 2..].to_vec();
            }
            break;
        }
        if matches!(
            a.as_str(),
            "--experimental-strip-types"
                | "--no-warnings"
                | "--enable-source-maps"
                | "--input-type=module"
                | "--input-type=commonjs"
        ) {
            i += 1;
            continue;
        }
        if a == "--input-type" {
            if args.get(i + 1).is_none() {
                let _ = inv
                    .stderr
                    .write_all_async(
                        format!("{prog}: option '--input-type' requires an argument\n").as_bytes(),
                    )
                    .await;
                return 2;
            }
            i += 2;
            continue;
        }
        if a == "-" {
            script_args = args[i + 1..].to_vec();
            break;
        }
        if a == "--" {
            if let Some(sp) = args.get(i + 1) {
                script_path = Some(sp.clone());
                script_args = args[i + 2..].to_vec();
            }
            break;
        }
        if a.starts_with('-') {
            let _ = inv
                .stderr
                .write_all_async(format!("{prog}: unsupported option '{a}'\n").as_bytes())
                .await;
            return 2;
        }
        script_path = Some(a.clone());
        script_args = args[i + 1..].to_vec();
        break;
    }

    let stdin_bytes = inv.stdin.drain_all_async().await;
    let stdin_text = String::from_utf8_lossy(&stdin_bytes).into_owned();

    let (source, filename, argv, guest_stdin) = if let Some(code) = eval_code {
        let src = if print_expr {
            format!("console.log(\n{code}\n);")
        } else {
            code
        };
        let mut av = Vec::with_capacity(1 + script_args.len());
        av.push(prog.clone());
        av.extend(script_args);
        (src, "eval.ts".to_string(), av, stdin_text)
    } else if let Some(sp) = script_path {
        let full = match resolve_vfs_path(&cwd, &sp) {
            Ok(p) => p,
            Err(e) => {
                let _ = inv
                    .stderr
                    .write_all_async(
                        format!("{prog}: cannot read '{sp}': {}\n", e.message).as_bytes(),
                    )
                    .await;
                return 1;
            }
        };
        let read_res = match inv.ctx.vfs.lock() {
            Ok(mut guard) => guard.read_text_file(&full),
            Err(_) => Err(nanocell_vfs::VfsError::new(
                nanocell_vfs::VfsErrorCode::Eio,
                "VFS lock poisoned",
            )),
        };
        match read_res {
            Ok(raw) => {
                let src = strip_leading_shebang(&raw).to_string();
                let mut av = Vec::with_capacity(2 + script_args.len());
                av.push(prog.clone());
                av.push(sp.clone());
                av.extend(script_args);
                (src, sp, av, stdin_text)
            }
            Err(e) => {
                let _ = inv
                    .stderr
                    .write_all_async(
                        format!("{prog}: cannot read '{sp}': {}\n", e.message).as_bytes(),
                    )
                    .await;
                return 1;
            }
        }
    } else if !stdin_text.is_empty() {
        let src = strip_leading_shebang(&stdin_text).to_string();
        let mut av = Vec::with_capacity(1 + script_args.len());
        av.push(prog.clone());
        av.extend(script_args);
        (src, "<stdin>.ts".to_string(), av, String::new())
    } else {
        return 0;
    };

    let timeout_ms = match remaining_timeout_ms(inv.ctx.deadline) {
        Ok(ms) => ms,
        Err(code) => return code,
    };

    let force_ts = prog == "ts" || prog == "tsx";
    let is_js_file =
        filename.ends_with(".js") || filename.ends_with(".mjs") || filename.ends_with(".cjs");
    let language = if force_ts {
        "ts"
    } else if is_js_file {
        "js"
    } else {
        "ts"
    };

    let (stdout_cb, stdout_pump) = spawn_pipe_streamer(inv.stdout.clone());
    let (stderr_cb, stderr_pump) = spawn_pipe_streamer(inv.stderr.clone());
    let script_abort = ScriptAbortHandle::new();
    let mut guard = AbortOnDrop {
        script_abort: script_abort.clone(),
        pump_handles: vec![stdout_pump.abort_handle(), stderr_pump.abort_handle()],
    };

    let env_map: BTreeMap<String, String> = inv.ctx.env.into_iter().collect();
    let script_vfs: Arc<dyn InProcessVfsOps> =
        Arc::new(SharedVfsInProcessAdapter(Arc::clone(&inv.ctx.vfs)));
    let mem_limit = cfg
        .quickjs_memory_limit_bytes
        .unwrap_or(DEFAULT_QUICKJS_MEMORY_LIMIT_BYTES);

    let res = exec_quickjs_with_catalog(
        source,
        script_vfs,
        QuickJsExecOptions {
            language: language.to_string(),
            cwd,
            filename,
            env: env_map,
            stdin: guest_stdin,
            argv,
            ptc_tool_names: if extra.ptc_catalog.is_some() {
                Vec::new()
            } else {
                cfg.ptc_tool_names.clone()
            },
            ptc_specs: if extra.ptc_catalog.is_some() {
                Vec::new()
            } else {
                cfg.ptc_specs.clone()
            },
            ptc_usage: cfg.ptc_usage.clone(),
            record_usage_on_dispatch: cfg.record_usage_on_dispatch,
            ptc_tools_display_dir: cfg.ptc_tools_display_dir.clone(),
            timeout_ms,
            memory_limit_bytes: mem_limit,
            max_stack_size_bytes: DEFAULT_QUICKJS_MAX_STACK_BYTES,
            // Stream directly to BytePipes without double-buffering inside ScriptOutputCapture.
            max_output_bytes: 0,
            on_stdout_chunk: Some(stdout_cb),
            on_stderr_chunk: Some(stderr_cb),
            ptc_handler: cfg.ptc_handler.clone(),
            abort_handle: Some(script_abort),
            allow_network: inv.ctx.network_policy.allow_network,
            network_policy: Some(Arc::clone(&inv.ctx.network_policy)),
            network_blocks: Some(Arc::clone(&inv.ctx.network_blocks)),
            wrap_async_iife: true,
        },
        extra.ptc_catalog.clone(),
    )
    .await;

    let _ = stdout_pump.await;
    let _ = stderr_pump.await;
    guard.pump_handles.clear();

    match res {
        Ok(r) => {
            if r.timed_out {
                124
            } else if r.aborted {
                130
            } else {
                r.exit_code
            }
        }
        Err(msg) => {
            let _ = inv
                .stderr
                .write_all_async(format!("{prog}: {msg}\n").as_bytes())
                .await;
            1
        }
    }
}
