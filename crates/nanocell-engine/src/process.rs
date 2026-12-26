use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use lexopt::prelude::*;
use nanocell_vfs::{FileType, VirtualDeviceRegistry, join_path, normalize_path};
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinHandle};
use wasmtime::component::{Accessor, HasData, Linker, Resource, ResourceTable};
use wasmtime::{Engine, Store};
use wasmtime_wasi::p3::bindings::CommandPre;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use crate::builtins::{
    ArgAction, BuiltinErr, BuiltinResult, finish_builtin_result, lexopt_next_str, lexopt_os,
    lexopt_str, lexopt_val_str, normalize_cli_args, run_native_builtin,
};
use crate::builtins::grep::run_grep_builtin;
use crate::fs_p3::{HasNanocellFs, NanocellFsState, NanocellFsView, ProcessDevIo, SharedVfs};
use crate::net::{NetworkBlockTracker, NetworkPolicy};
use crate::pipes::{BytePipe, PipeReadState, ProgressNotifier};
use crate::registry::{
    BinarySpec, BudgetedStoreLimits, ChildRunContext, EngineRegistry, HostCommandHandler,
    HostCommandRequest, NativeCommandHandler, NativeCommandInvocation, ResolvedCommand,
    SharedMemoryBudget, extract_exit_code, run_child_component,
};

pub mod bindings {
    wasmtime::component::bindgen!({
        path: "wit/nanocell-process",
        world: "nanocell-brush",
        imports: {
            default: trappable,
        },
        with: {
            "nanocell:host/process.child": super::HostChild,
        },
        require_store_data_send: true,
    });
}

use bindings::nanocell::host::process::{self, FdMode, ReadResult, SpawnRequest};

impl From<PipeReadState> for ReadResult {
    fn from(state: PipeReadState) -> Self {
        match state {
            PipeReadState::Data(d) => Self::Data(d),
            PipeReadState::Pending => Self::Pending,
            PipeReadState::Eof => Self::Eof,
        }
    }
}

pub struct HostPipeEntry {
    pub pipe: BytePipe,
    pub guest_read_open: bool,
    pub guest_write_open: bool,
    pub child_readers: usize,
    pub child_writers: usize,
}

impl HostPipeEntry {
    fn sync_close_state(&self) {
        if !self.guest_read_open && self.child_readers == 0 {
            self.pipe.close_read();
        }
        if !self.guest_write_open && self.child_writers == 0 {
            self.pipe.close_write();
        }
    }

    fn is_dead(&self) -> bool {
        !self.guest_read_open
            && !self.guest_write_open
            && self.child_readers == 0
            && self.child_writers == 0
    }
}

#[derive(Default)]
pub struct HostPipeTable {
    next_id: u32,
    pipes: BTreeMap<u32, HostPipeEntry>,
}

impl HostPipeTable {
    pub fn create(&mut self, notifier: ProgressNotifier) -> u32 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        self.pipes.insert(
            id,
            HostPipeEntry {
                pipe: BytePipe::new(Some(notifier)),
                guest_read_open: true,
                guest_write_open: true,
                child_readers: 0,
                child_writers: 0,
            },
        );
        id
    }

    pub(crate) fn attach_child_end(
        table: &Arc<Mutex<Self>>,
        id: u32,
        is_write: bool,
    ) -> Option<(BytePipe, PipeEndGuard)> {
        let mut t = crate::lock_or_recover(table);
        let entry = t.pipes.get_mut(&id)?;
        if is_write {
            entry.child_writers += 1;
        } else {
            entry.child_readers += 1;
        }
        let pipe = entry.pipe.clone();
        Some((
            pipe,
            PipeEndGuard {
                table: Arc::clone(table),
                pipe_id: id,
                is_write,
            },
        ))
    }

    pub fn abort_all(&mut self) {
        for entry in self.pipes.values() {
            entry.pipe.abort();
        }
        self.pipes.clear();
    }
}

pub(crate) struct PipeEndGuard {
    table: Arc<Mutex<HostPipeTable>>,
    pipe_id: u32,
    is_write: bool,
}

impl Drop for PipeEndGuard {
    fn drop(&mut self) {
        if let Ok(mut t) = self.table.lock() {
            if let Some(entry) = t.pipes.get_mut(&self.pipe_id) {
                if self.is_write {
                    entry.child_writers = entry.child_writers.saturating_sub(1);
                } else {
                    entry.child_readers = entry.child_readers.saturating_sub(1);
                }
                entry.sync_close_state();
                if entry.is_dead() {
                    t.pipes.remove(&self.pipe_id);
                }
            }
        }
    }
}

enum ChildPipeClose {
    Direct { pipe: BytePipe, is_write: bool },
    Spliced(#[allow(dead_code)] PipeEndGuard),
}

impl Drop for ChildPipeClose {
    fn drop(&mut self) {
        if let Self::Direct { pipe, is_write } = self {
            if *is_write {
                pipe.close_write();
            } else {
                pipe.close_read();
            }
        }
    }
}

const EXIT_CODE_RUNNING: i64 = i64::MIN;

pub struct HostChild {
    stdin: Option<BytePipe>,
    stdout: Option<BytePipe>,
    stderr: Option<BytePipe>,
    extra_fds: BTreeMap<u32, (BytePipe, FdMode)>,
    exit_code: Arc<AtomicI64>,
    task: JoinHandle<()>,
}

impl Drop for HostChild {
    fn drop(&mut self) {
        if let Some(p) = &self.stdin {
            p.close_write();
        }
        if let Some(p) = &self.stdout {
            p.close_read();
        }
        if let Some(p) = &self.stderr {
            p.close_read();
        }
        for (pipe, mode) in self.extra_fds.values() {
            match mode {
                FdMode::Read => pipe.close_write(),
                FdMode::Write => pipe.close_read(),
            }
        }
        self.task.abort();
    }
}

pub struct BrushState {
    pub wasi: WasiCtx,
    pub table: ResourceTable,
    pub fs: NanocellFsState,
    pub limits: BudgetedStoreLimits,
    pub registry: Arc<EngineRegistry>,
    pub brush_pre: Arc<CommandPre<BrushState>>,
    pub shell_depth: usize,
    pub host_handler: Option<HostCommandHandler>,
    pub native_commands: Arc<HashMap<String, Option<NativeCommandHandler>>>,
    pub network_policy: Arc<NetworkPolicy>,
    pub network_blocks: Arc<NetworkBlockTracker>,
    pub max_output_bytes: usize,
    pub memory_limit_bytes: usize,
    pub memory_budget: Option<Arc<SharedMemoryBudget>>,
    pub deadline: Option<Instant>,
    pub abort_flag: Arc<AtomicBool>,
    pub notifier: ProgressNotifier,
    pub progress_rx: watch::Receiver<u64>,
    pub child_abort_handles: Vec<AbortHandle>,
    pub next_child_prune_at: usize,
    pub host_pipes: Arc<Mutex<HostPipeTable>>,
}

impl Drop for BrushState {
    fn drop(&mut self) {
        // Only the top-level shell owns the execution-wide abort flag; nested `sh`/`bash`
        // invocations share the parent's `Arc<AtomicBool>` and must NOT poison it on normal exit.
        if self.shell_depth == 0 {
            self.abort_flag.store(true, Ordering::SeqCst);
        }
        for h in &self.child_abort_handles {
            h.abort();
        }
        if let Ok(mut t) = self.host_pipes.lock() {
            t.abort_all();
        }
    }
}

impl WasiView for BrushState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl HasNanocellFs for BrushState {
    fn nanocell_fs(&mut self) -> NanocellFsView<'_> {
        NanocellFsView {
            state: &mut self.fs,
            table: &mut self.table,
        }
    }
}

pub struct ProcessData;

impl HasData for ProcessData {
    type Data<'a> = &'a mut BrushState;
}

pub fn add_to_linker(linker: &mut Linker<BrushState>) -> wasmtime::Result<()> {
    process::add_to_linker::<_, ProcessData>(linker, |s| s)
}

fn resolve_command_name(req: &SpawnRequest) -> &str {
    let raw = if !req.argv0.is_empty() {
        &req.argv0
    } else {
        &req.program
    };
    raw.rsplit('/').next().unwrap_or(raw)
}

/// Parse the interpreter line of a `#!` script. Returns the interpreter command name
/// (basename, resolving `/usr/bin/env [opts] <command>`) and any leading interpreter args.
pub(crate) fn parse_shebang_line(line: &str) -> Option<(String, Vec<String>)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let (raw_interpreter, rest) = tokens.split_first()?;
    let base = raw_interpreter.rsplit('/').next().unwrap_or(raw_interpreter);

    if base == "env" {
        let mut i = 0;
        while i < rest.len() {
            let token = rest[i];
            if token.starts_with('-') || token.contains('=') {
                i += 1;
                continue;
            }
            let command = token.rsplit('/').next().unwrap_or(token);
            let args = rest[i + 1..].iter().map(|value| (*value).to_string()).collect();
            return Some((command.to_string(), args));
        }
        return None;
    }

    Some((
        base.to_string(),
        rest.iter().map(|value| (*value).to_string()).collect(),
    ))
}

fn resolve_physical_cwd(vfs: &SharedVfs, raw_cwd: &str) -> String {
    if raw_cwd.is_empty() || raw_cwd == "/" {
        return "/".to_string();
    }
    let norm = normalize_path(raw_cwd).unwrap_or_else(|_| "/".to_string());
    if norm == "/" {
        return norm;
    }
    vfs.lock()
        .ok()
        .and_then(|mut g| g.realpath(&norm).ok())
        .unwrap_or(norm)
}

fn resolve_shebang_path(
    vfs: &SharedVfs,
    cwd: &str,
    raw: &str,
    orig_args: &[String],
) -> Option<(String, Vec<String>)> {
    if raw.is_empty() || !raw.contains('/') {
        return None;
    }
    let full = if raw.starts_with('/') {
        normalize_path(raw).unwrap_or_else(|_| raw.to_string())
    } else {
        join_path(&[cwd, raw]).unwrap_or_else(|_| raw.to_string())
    };
    // `/usr/bin` holds Nanocell's virtual command shims, not user scripts:
    // every entry there starts with `#!/usr/bin/env nanocell`. Treating those as
    // shebang scripts would rewrite `cat` into a `nanocell` lookup and break every
    // PATH-resolved toolbox command. Keep the shim basename as the command name.
    if full == "/usr/bin" || full.starts_with("/usr/bin/") {
        return None;
    }
    let stat = crate::vfs_stat(vfs, &full).ok()?;
    if stat.file_type != FileType::File || stat.mode & 0o111 == 0 {
        return None;
    }
    let mut head_buf = [0u8; 256];
    let n = crate::vfs_read_at_into(vfs, &full, 0, &mut head_buf).ok()?;
    let bytes = &head_buf[..n];
    if bytes.len() < 2 || &bytes[..2] != b"#!" {
        return None;
    }
    let line_end = bytes[2..]
        .iter()
        .position(|byte| *byte == b'\n')
        .map(|index| index + 2)
        .unwrap_or(bytes.len());
    let line = String::from_utf8_lossy(&bytes[2..line_end]);
    let (interpreter, interpreter_args) = parse_shebang_line(line.trim())?;
    let mut args = interpreter_args;
    args.push(raw.to_string());
    args.extend(orig_args.iter().cloned());
    Some((interpreter, args))
}

/// Detect an executable VFS script invoked by path and rewrite it into an invocation of
/// its `#!` interpreter (e.g. `./run.sh` -> `sh ./run.sh`).
fn resolve_shebang_program(
    vfs: &SharedVfs,
    cwd: &str,
    req: &SpawnRequest,
) -> Option<(String, Vec<String>)> {
    let mut candidates: Vec<&str> = Vec::new();
    for raw in [req.argv0.as_str(), req.program.as_str()] {
        if !raw.is_empty() && raw.contains('/') && !candidates.contains(&raw) {
            candidates.push(raw);
        }
    }

    for raw in candidates {
        if let Some(resolved) = resolve_shebang_path(vfs, cwd, raw, &req.args) {
            return Some(resolved);
        }
    }

    None
}

/// Abort-on-drop guard for background `BytePipe::drain_all_async` tasks so cancellation/timeout
/// never leaves an orphaned Tokio task pinned waiting on a pipe write end.
struct PipeDrainGuard {
    pipe: BytePipe,
    handle: Option<tokio::task::JoinHandle<Vec<u8>>>,
}

impl PipeDrainGuard {
    fn spawn(pipe: BytePipe) -> Self {
        let pipe_r = pipe.clone();
        let handle = tokio::spawn(async move { pipe_r.drain_all_async().await });
        Self {
            pipe,
            handle: Some(handle),
        }
    }

    async fn finish(mut self) -> Vec<u8> {
        self.pipe.close_write();
        match self.handle.take() {
            Some(h) => h.await.unwrap_or_default(),
            None => Vec::new(),
        }
    }
}

impl Drop for PipeDrainGuard {
    fn drop(&mut self) {
        self.pipe.close_write();
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

const MAX_SHELL_DEPTH: usize = 16;

pub(crate) fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Assemble the `brush -c` wrapper script with optional `cd`, prelude `set` lines, and `set --` args.
pub(crate) fn build_effective_bash_script(
    cwd: &str,
    prelude_lines: &[String],
    pos_args: &[String],
    body: &str,
) -> String {
    if cwd == "/" && prelude_lines.is_empty() && pos_args.is_empty() {
        return body.to_string();
    }
    let mut script = String::with_capacity(body.len() + cwd.len() + 32);
    if cwd != "/" {
        script.push_str("cd ");
        script.push_str(&shell_single_quote(cwd));
        script.push_str(" || exit $?\n");
    }
    for line in prelude_lines {
        script.push_str(line);
        script.push('\n');
    }
    if !pos_args.is_empty() {
        script.push_str("set --");
        for arg in pos_args {
            script.push(' ');
            script.push_str(&shell_single_quote(arg));
        }
        script.push('\n');
    }
    script.push_str(body);
    script
}

pub(crate) struct BrushStoreParams {
    pub wasi: WasiCtx,
    pub vfs: SharedVfs,
    pub devices: Arc<VirtualDeviceRegistry>,
    pub dev_io: ProcessDevIo,
    pub device_policy: Option<crate::fs_p3::DevicePolicyChecker>,
    pub env: Vec<(String, String)>,
    pub max_open_handles: usize,
    pub registry: Arc<EngineRegistry>,
    pub brush_pre: Arc<CommandPre<BrushState>>,
    pub shell_depth: usize,
    pub host_handler: Option<HostCommandHandler>,
    pub native_commands: Arc<HashMap<String, Option<NativeCommandHandler>>>,
    pub network_policy: Arc<NetworkPolicy>,
    pub network_blocks: Arc<NetworkBlockTracker>,
    pub max_output_bytes: usize,
    pub memory_limit_bytes: usize,
    pub memory_budget: Option<Arc<SharedMemoryBudget>>,
    pub deadline: Option<Instant>,
    pub abort_flag: Arc<AtomicBool>,
}

pub(crate) fn build_brush_store(
    engine: &Engine,
    params: BrushStoreParams,
) -> (Store<BrushState>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    // `brush.wasm` always uses `single_root_preopen(true)`, so `NanocellFsState.env` is unused.
    let _ = params.env;
    let fs_state = NanocellFsState::new(
        params.vfs,
        params.devices,
        params.dev_io,
        params.device_policy,
        "/".to_string(),
        Vec::new(),
        params.max_open_handles,
    )
    .with_single_root_preopen(true);
    let open_counter = Arc::clone(&fs_state.open_counter);
    let peak_counter = Arc::clone(&fs_state.peak_open_handles);
    let (notifier, progress_rx) = ProgressNotifier::new();

    let state = BrushState {
        wasi: params.wasi,
        table: ResourceTable::new(),
        fs: fs_state,
        limits: BudgetedStoreLimits::new(params.memory_limit_bytes, params.memory_budget.clone()),
        registry: params.registry,
        brush_pre: params.brush_pre,
        shell_depth: params.shell_depth,
        host_handler: params.host_handler,
        native_commands: params.native_commands,
        network_policy: params.network_policy,
        network_blocks: params.network_blocks,
        max_output_bytes: params.max_output_bytes,
        memory_limit_bytes: params.memory_limit_bytes,
        memory_budget: params.memory_budget,
        deadline: params.deadline,
        abort_flag: params.abort_flag,
        notifier,
        progress_rx,
        child_abort_handles: Vec::new(),
        next_child_prune_at: 64,
        host_pipes: Arc::new(Mutex::new(HostPipeTable::default())),
    };

    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limits);
    store.epoch_deadline_async_yield_and_update(1);
    (store, open_counter, peak_counter)
}

fn drain_raw_args(parser: &mut lexopt::Parser) -> Vec<String> {
    parser
        .raw_args()
        .map(|raw| raw.filter_map(|v| lexopt_val_str(v).ok()).collect())
        .unwrap_or_default()
}

struct SpawnIo {
    stdin: BytePipe,
    stdout: BytePipe,
    stderr: BytePipe,
    extra_fds: BTreeMap<u32, (BytePipe, bool)>,
    has_stdin: bool,
    stdin_was_spliced: bool,
}

#[derive(Clone)]
struct ProcessDispatcher {
    registry: Arc<EngineRegistry>,
    brush_pre: Arc<CommandPre<BrushState>>,
    host_handler: Option<HostCommandHandler>,
    native_commands: Arc<HashMap<String, Option<NativeCommandHandler>>>,
    shell_depth: usize,
}

impl ProcessDispatcher {
    fn from_brush_state(state: &BrushState) -> Self {
        Self {
            registry: Arc::clone(&state.registry),
            brush_pre: Arc::clone(&state.brush_pre),
            host_handler: state.host_handler.clone(),
            native_commands: Arc::clone(&state.native_commands),
            shell_depth: state.shell_depth,
        }
    }

    fn resolve(&self, cmd_name: &str) -> Option<Arc<BinarySpec>> {
        if let Some(override_spec) = self.native_commands.get(cmd_name) {
            return override_spec.as_ref().map(|handler| {
                Arc::new(BinarySpec::NativeCommand {
                    handler: Arc::clone(handler),
                    name: cmd_name.to_string(),
                })
            });
        }
        self.registry.get_arc(cmd_name)
    }

    async fn run_host_fallback(
        &self,
        req: HostCommandRequest,
        stdout_pipe: &BytePipe,
        stderr_pipe: &BytePipe,
        not_found_msg: &str,
    ) -> i32 {
        if let Some(handler) = &self.host_handler
            && let Some(resp) = handler(req).await
        {
            if !resp.stdout.is_empty() {
                let _ = stdout_pipe.write_all_async(&resp.stdout).await;
            }
            if !resp.stderr.is_empty() {
                let _ = stderr_pipe.write_all_async(&resp.stderr).await;
            }
            return resp.exit_code;
        }
        let _ = stderr_pipe.write_all_async(not_found_msg.as_bytes()).await;
        127
    }

    async fn run_which_builtin(
        &self,
        ctx: &ChildRunContext,
        args: &[String],
        stdout_pipe: &BytePipe,
    ) -> BuiltinResult {
        let mut show_all = false;
        let mut silent = false;
        let mut targets: Vec<String> = Vec::new();
        let mut parser = lexopt::Parser::from_args(args);

        while let Some(arg) = parser.next().map_err(|e| BuiltinErr::code(2, e.to_string()))? {
            match arg {
                Short('a') => show_all = true,
                Short('s') => silent = true,
                Value(val) => targets.push(lexopt_os(val).map_err(|e| e.with_code(2))?),
                Short(other) => {
                    return Err(BuiltinErr::code(2, format!("illegal option -- {other}")));
                }
                Long(other) => {
                    return Err(BuiltinErr::code(2, format!("illegal option -- {other}")));
                }
            }
        }

        if targets.is_empty() {
            return Ok(1);
        }

        let path_env = ctx
            .env
            .iter()
            .rev()
            .find(|(k, _)| k == "PATH")
            .map(|(_, v)| v.as_str())
            .unwrap_or("/bin:/usr/bin");

        let mut out = String::new();
        let mut all_found = true;

        for cmd in &targets {
            if cmd.is_empty() {
                all_found = false;
                continue;
            }
            let mut matches: Vec<String> = Vec::new();
            if cmd.contains('/') {
                let full = if cmd.starts_with('/') {
                    normalize_path(cmd).unwrap_or_else(|_| cmd.clone())
                } else {
                    join_path(&[&ctx.cwd, cmd]).unwrap_or_else(|_| cmd.clone())
                };
                let ok = crate::vfs_stat(&ctx.vfs, &full).is_ok_and(|st| {
                    st.file_type == FileType::File
                        && (st.mode & 0o111 != 0
                            || full.starts_with("/usr/bin/")
                            || full.starts_with("/bin/"))
                });
                if ok {
                    matches.push(cmd.clone());
                }
            } else {
                for dir in path_env.split(':') {
                    let (dir_vfs, display_prefix) = if dir.is_empty() || dir == "." {
                        (ctx.cwd.clone(), ".".to_string())
                    } else if dir.starts_with('/') {
                        let norm = normalize_path(dir).unwrap_or_else(|_| dir.to_string());
                        (norm, dir.trim_end_matches('/').to_string())
                    } else {
                        let joined =
                            join_path(&[&ctx.cwd, dir]).unwrap_or_else(|_| dir.to_string());
                        (joined, dir.trim_end_matches('/').to_string())
                    };
                    let cand_vfs =
                        join_path(&[&dir_vfs, cmd]).unwrap_or_else(|_| format!("{dir_vfs}/{cmd}"));
                    let ok = crate::vfs_stat(&ctx.vfs, &cand_vfs).is_ok_and(|st| {
                        st.file_type == FileType::File
                            && (st.mode & 0o111 != 0
                                || cand_vfs.starts_with("/usr/bin/")
                                || cand_vfs.starts_with("/bin/"))
                    });
                    if ok {
                        let disp = if display_prefix.is_empty() {
                            format!("/{cmd}")
                        } else {
                            format!("{display_prefix}/{cmd}")
                        };
                        if !matches.contains(&disp) {
                            matches.push(disp);
                        }
                        if !show_all {
                            break;
                        }
                    }
                }
                if matches.is_empty() && self.resolve(cmd).is_some() {
                    matches.push(format!("/usr/bin/{cmd}"));
                }
            }

            if matches.is_empty() {
                all_found = false;
            } else if !silent {
                for m in matches {
                    out.push_str(&m);
                    out.push('\n');
                }
            }
        }

        if !out.is_empty() {
            let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        }
        Ok(if all_found { 0 } else { 1 })
    }

    async fn run_shell_builtin(
        &self,
        ctx: &ChildRunContext,
        cmd_name: &str,
        args: &[String],
        io: SpawnIo,
    ) -> i32 {
        let SpawnIo {
            stdin: stdin_pipe,
            stdout: stdout_pipe,
            stderr: stderr_pipe,
            extra_fds,
            ..
        } = io;

        if self.shell_depth >= MAX_SHELL_DEPTH {
            let _ = stderr_pipe
                .write_all_async(
                    format!("{cmd_name}: maximum shell nesting depth exceeded\n").as_bytes(),
                )
                .await;
            return 126;
        }

        let mut dash_c = false;
        let mut dash_s = false;
        let mut set_lines: Vec<String> = Vec::new();

        // Normalize POSIX/Bash shell options (`+e`, `+o opt`, `-` end-of-options, and stopping
        // option parsing at the first positional argument) so `lexopt` handles all flag parsing.
        let mut norm_args: Vec<String> = Vec::with_capacity(args.len() + 2);
        let mut past_opts = false;
        let mut expect_val = false;
        for a in args {
            if past_opts || expect_val {
                expect_val = false;
                norm_args.push(a.clone());
                continue;
            }
            if a == "--" || a == "-" {
                past_opts = true;
                norm_args.push("--".to_string());
                continue;
            }
            if a == "--rcfile" || a == "--init-file" {
                expect_val = true;
                norm_args.push(a.clone());
                continue;
            }
            if a.starts_with("--") {
                norm_args.push(a.clone());
                continue;
            }
            if let Some(rest) = a.strip_prefix('+')
                && !rest.is_empty()
            {
                let mut chars = rest.chars();
                while let Some(ch) = chars.next() {
                    if ch == 'o' {
                        let tail = chars.as_str();
                        if tail.is_empty() {
                            norm_args.push("--plus-o".to_string());
                            expect_val = true;
                        } else {
                            norm_args.push(format!("--plus-o={tail}"));
                        }
                        break;
                    }
                    norm_args.push(format!("--plus-short={ch}"));
                }
                continue;
            }
            if let Some(rest) = a.strip_prefix('-')
                && !rest.is_empty()
            {
                norm_args.push(a.clone());
                // Short flag cluster ending in `o` (e.g. `-o` or `-eo`) consumes the next arg.
                let mut chars = rest.chars();
                while let Some(ch) = chars.next() {
                    if ch == 'o' {
                        if chars.as_str().is_empty() {
                            expect_val = true;
                        }
                        break;
                    }
                }
                continue;
            }
            // First positional operand: stop shell option parsing so script args pass through.
            past_opts = true;
            norm_args.push("--".to_string());
            norm_args.push(a.clone());
        }

        let mut remaining: Vec<String> = Vec::new();
        let mut parser = lexopt::Parser::from_args(&norm_args);
        while let Some(arg) = match parser.next() {
            Ok(a) => a,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("{cmd_name}: {e}\n").as_bytes())
                    .await;
                return 2;
            }
        } {
            match arg {
                Long("version") => {
                    let _ = stdout_pipe
                        .write_all_async(b"GNU bash, version 5.2.0(1)-release (nanocell-brush)\n")
                        .await;
                    return 0;
                }
                Long("norc" | "noprofile" | "login" | "posix") => {}
                Long("verbose") => set_lines.push("set -v".to_string()),
                Long("rcfile" | "init-file") => {
                    let _ = parser.value();
                }
                Short('c') => dash_c = true,
                Short('s') => dash_s = true,
                Short(ch @ ('e' | 'u' | 'x' | 'f' | 'a' | 'v' | 'n')) => {
                    set_lines.push(format!("set -{ch}"));
                }
                Short('l' | 'p' | 'i') => {}
                Short('o') => {
                    let Ok(opt_name) = lexopt_next_str(&mut parser) else {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("{cmd_name}: -o: option requires an argument\n").as_bytes(),
                            )
                            .await;
                        return 2;
                    };
                    if opt_name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    {
                        set_lines.push(format!("set -o {opt_name}"));
                    }
                }
                Long("plus-short") => {
                    let ch = lexopt_next_str(&mut parser).unwrap_or_default();
                    match ch.as_str() {
                        "e" | "u" | "x" | "f" | "a" | "v" | "n" => {
                            set_lines.push(format!("set +{ch}"));
                        }
                        "l" | "p" | "i" => {}
                        other => {
                            let _ = stderr_pipe
                                .write_all_async(
                                    format!("{cmd_name}: +{other}: invalid option\n").as_bytes(),
                                )
                                .await;
                            return 2;
                        }
                    }
                }
                Long("plus-o") => {
                    let Ok(opt_name) = lexopt_next_str(&mut parser) else {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("{cmd_name}: +o: option requires an argument\n").as_bytes(),
                            )
                            .await;
                        return 2;
                    };
                    if opt_name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    {
                        set_lines.push(format!("set +o {opt_name}"));
                    }
                }
                Value(val) => {
                    remaining.push(lexopt_val_str(val).unwrap_or_default());
                    remaining.extend(drain_raw_args(&mut parser));
                    break;
                }
                Short(other) => {
                    let _ = stderr_pipe
                        .write_all_async(
                            format!("{cmd_name}: -{other}: invalid option\n").as_bytes(),
                        )
                        .await;
                    return 2;
                }
                Long(other) => {
                    let _ = stderr_pipe
                        .write_all_async(
                            format!("{cmd_name}: --{other}: invalid option\n").as_bytes(),
                        )
                        .await;
                    return 2;
                }
            }
        }

        let remaining = remaining.as_slice();
        let (raw_script, pos_args, child_stdin): (String, Vec<String>, BytePipe) = if dash_c {
            let Some(cmd_str) = remaining.first() else {
                let _ = stderr_pipe
                    .write_all_async(
                        format!("{cmd_name}: -c: option requires an argument\n").as_bytes(),
                    )
                    .await;
                return 2;
            };
            // Per POSIX/Bash: `sh -c cmd [arg0 [arg1 ...]]`
            let pos = if remaining.len() > 2 {
                remaining[2..].to_vec()
            } else {
                Vec::new()
            };
            (cmd_str.clone(), pos, stdin_pipe)
        } else if !dash_s && !remaining.is_empty() {
            let script_path = &remaining[0];
            let full = if script_path.starts_with('/') {
                normalize_path(script_path).unwrap_or_else(|_| script_path.clone())
            } else {
                join_path(&[&ctx.cwd, script_path]).unwrap_or_else(|_| script_path.clone())
            };
            let read_res = crate::vfs_read_file(&ctx.vfs, &full);
            let bytes = match read_res {
                Ok(b) => b,
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(
                            format!("{cmd_name}: cannot open '{script_path}': {}\n", e.message)
                                .as_bytes(),
                        )
                        .await;
                    return 127;
                }
            };
            let script_str = String::from_utf8_lossy(&bytes).into_owned();
            (script_str, remaining[1..].to_vec(), stdin_pipe)
        } else {
            let bytes = stdin_pipe.drain_all_async().await;
            let script_str = String::from_utf8_lossy(&bytes).into_owned();
            (script_str, remaining.to_vec(), BytePipe::from_bytes(&[]))
        };

        let clean_script = raw_script.strip_prefix('\u{FEFF}').unwrap_or(&raw_script);
        let cwd = normalize_path(&ctx.cwd).unwrap_or_else(|_| "/".to_string());
        let effective_script =
            build_effective_bash_script(&cwd, &set_lines, &pos_args, clean_script);

        let mut builder = WasiCtx::builder();
        builder
            .args(&["brush", "-c", &effective_script])
            .envs(&ctx.env)
            .initial_cwd("/")
            .stdin(child_stdin.clone())
            .stdout(stdout_pipe.clone())
            .stderr(stderr_pipe.clone());

        let dev_io = ProcessDevIo {
            stdin_pipe: Some(child_stdin),
            stdout_pipe: Some(stdout_pipe.clone()),
            stderr_pipe: Some(stderr_pipe.clone()),
            stdout_capture: None,
            stderr_capture: None,
            extra_fds,
        };

        let (mut store, _, _) = build_brush_store(
            &ctx.engine,
            BrushStoreParams {
                wasi: builder.build(),
                vfs: Arc::clone(&ctx.vfs),
                devices: Arc::clone(&ctx.devices),
                dev_io,
                device_policy: ctx.device_policy.clone(),
                env: Vec::new(),
                max_open_handles: ctx.max_open_handles,
                registry: Arc::clone(&self.registry),
                brush_pre: Arc::clone(&self.brush_pre),
                shell_depth: self.shell_depth + 1,
                host_handler: self.host_handler.clone(),
                native_commands: Arc::clone(&self.native_commands),
                network_policy: Arc::clone(&ctx.network_policy),
                network_blocks: Arc::clone(&ctx.network_blocks),
                max_output_bytes: ctx.max_output_bytes,
                memory_limit_bytes: ctx.memory_limit_bytes,
                memory_budget: ctx.memory_budget.clone(),
                deadline: ctx.deadline,
                abort_flag: Arc::clone(&ctx.abort_flag),
            },
        );

        match self.brush_pre.instantiate_async(&mut store).await {
            Ok(cmd) => {
                let res = store
                    .run_concurrent(async move |s| cmd.wasi_cli_run().call_run(s).await)
                    .await;
                extract_exit_code(res)
            }
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("{cmd_name}: instantiate error: {e}\n").as_bytes())
                    .await;
                126
            }
        }
    }

    /// Unified `BinarySpec` dispatcher shared by direct child `spawn`, `env`, and `xargs`,
    /// guaranteeing identical WASI/native/builtin command semantics across all entry points.
    fn dispatch<'a>(
        &'a self,
        spec: Arc<BinarySpec>,
        ctx: ChildRunContext,
        cmd_name: &'a str,
        args: &'a [String],
        io: SpawnIo,
        err_prefix: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = i32> + Send + 'a>> {
        Box::pin(async move {
            match spec.as_ref() {
                BinarySpec::Direct {
                    pre,
                    argv_prefix,
                    ..
                } => match pre.resolve().await {
                    Ok(resolved) => {
                        let mut full_args = Vec::with_capacity(argv_prefix.len() + args.len());
                        full_args.extend(argv_prefix.iter().cloned());
                        full_args.extend(args.iter().cloned());
                        run_child_component(
                            &resolved,
                            &ctx,
                            &full_args,
                            io.stdin,
                            io.stdout,
                            io.stderr,
                            io.extra_fds,
                        )
                        .await
                    }
                    Err(e) => {
                        let _ = io
                            .stderr
                            .write_all_async(
                                format!("{err_prefix}: load component error: {e}\n").as_bytes(),
                            )
                            .await;
                        126
                    }
                },
                BinarySpec::GrepBuiltin => {
                    run_grep_builtin(
                        &ctx,
                        args,
                        io.has_stdin,
                        io.stdin_was_spliced,
                        io.stdin,
                        io.stdout,
                        io.stderr,
                        io.extra_fds,
                    )
                    .await
                }
                BinarySpec::RgWrapper { rg_pre } => match rg_pre.resolve().await {
                    Ok(resolved) => {
                        run_rg_wrapper(
                            &resolved,
                            &ctx,
                            args,
                            io.has_stdin,
                            io.stdin_was_spliced,
                            io.stdin,
                            io.stdout,
                            io.stderr,
                            io.extra_fds,
                        )
                        .await
                    }
                    Err(e) => {
                        let _ = io
                            .stderr
                            .write_all_async(
                                format!("{err_prefix}: load component error: {e}\n").as_bytes(),
                            )
                            .await;
                        126
                    }
                },
                BinarySpec::EnvBuiltin => {
                    let stderr = io.stderr.clone();
                    finish_builtin_result("env", self.run_env_builtin(ctx, args, io).await, &stderr)
                        .await
                }
                BinarySpec::TimeoutBuiltin => {
                    let stderr = io.stderr.clone();
                    finish_builtin_result(
                        "timeout",
                        self.run_timeout_builtin(ctx, args, io).await,
                        &stderr,
                    )
                    .await
                }
                BinarySpec::XargsBuiltin => {
                    let stderr = io.stderr.clone();
                    let res = self
                        .run_xargs_builtin(&ctx, args, io.stdin, io.stdout, io.stderr)
                        .await;
                    finish_builtin_result("xargs", res, &stderr).await
                }
                BinarySpec::WhichBuiltin => {
                    let res = self.run_which_builtin(&ctx, args, &io.stdout).await;
                    finish_builtin_result("which", res, &io.stderr).await
                }
                BinarySpec::ShellBuiltin => self.run_shell_builtin(&ctx, cmd_name, args, io).await,
                BinarySpec::NativeBuiltin(kind) => {
                    run_native_builtin(
                        *kind,
                        &ctx,
                        args,
                        io.stdin,
                        io.stdout,
                        io.stderr,
                        io.extra_fds,
                    )
                    .await
                }
                BinarySpec::NativeCommand { handler, .. } => {
                    handler(NativeCommandInvocation {
                        command: cmd_name.to_string(),
                        args: args.to_vec(),
                        ctx,
                        stdin: io.stdin,
                        stdout: io.stdout,
                        stderr: io.stderr,
                        extra_fds: io.extra_fds,
                    })
                    .await
                }
            }
        })
    }

    async fn run_env_builtin(
        &self,
        mut ctx: ChildRunContext,
        args: &[String],
        io: SpawnIo,
    ) -> BuiltinResult {
        let mut env_map: BTreeMap<String, String> = ctx.env.iter().cloned().collect();

        // Normalize bare `-` (legacy POSIX synonym for `-i`) before `--` or the command operand.
        let norm_args = normalize_cli_args(args, |a| {
            if a == "-" {
                ArgAction::Replace("-i".to_string(), false)
            } else if a == "-u" || a == "--unset" {
                ArgAction::TakeValue
            } else if !a.starts_with('-') && !a.split_once('=').is_some_and(|(k, _)| !k.is_empty())
            {
                ArgAction::Stop
            } else {
                ArgAction::Pass
            }
        });

        let mut parser = lexopt::Parser::from_args(&norm_args);
        let mut sub_cmd_and_args: Option<(String, Vec<String>)> = None;

        while let Some(arg) = parser.next().map_err(|e| BuiltinErr::code(125, e.to_string()))? {
            match arg {
                Short('i') | Long("ignore-environment") => env_map.clear(),
                Short('u') | Long("unset") => {
                    let name = lexopt_next_str(&mut parser)
                        .map_err(|e| BuiltinErr::code(125, e))?;
                    env_map.remove(&name);
                }
                Value(val) => {
                    let s = lexopt_val_str(val).unwrap_or_default();
                    if let Some((k, v)) = s.split_once('=')
                        && !k.is_empty()
                    {
                        env_map.insert(k.to_string(), v.to_string());
                        continue;
                    }
                    let cmd = s.rsplit('/').next().unwrap_or(&s).to_string();
                    sub_cmd_and_args = Some((cmd, drain_raw_args(&mut parser)));
                    break;
                }
                Short(c) => {
                    return Err(BuiltinErr::code(125, format!("invalid option -- '{c}'")));
                }
                Long(l) => {
                    return Err(BuiltinErr::code(125, format!("unrecognized option '--{l}'")));
                }
            }
        }

        let Some((sub_cmd, sub_args)) = sub_cmd_and_args else {
            let mut out = String::new();
            for (k, v) in &env_map {
                out.push_str(k);
                out.push('=');
                out.push_str(v);
                out.push('\n');
            }
            if !out.is_empty() {
                let _ = io.stdout.write_all_async(out.as_bytes()).await;
            }
            return Ok(0);
        };

        ctx.env = env_map.into_iter().collect();

        if let Some(spec) = self.resolve(&sub_cmd) {
            return Ok(self
                .dispatch(spec, ctx, &sub_cmd, &sub_args, io, "nanocell")
                .await);
        }

        let stdin_bytes = io.stdin.drain_all_async().await;
        let host_req = HostCommandRequest {
            command: sub_cmd.clone(),
            args: sub_args,
            env: ctx.env,
            cwd: ctx.cwd,
            stdin: stdin_bytes,
        };
        Ok(self
            .run_host_fallback(
                host_req,
                &io.stdout,
                &io.stderr,
                &format!("env: '{sub_cmd}': No such file or directory\n"),
            )
            .await)
    }

    async fn run_timeout_builtin(
        &self,
        mut ctx: ChildRunContext,
        args: &[String],
        io: SpawnIo,
    ) -> BuiltinResult {
        let mut preserve_status = false;
        let mut verbose = false;
        let mut sig_num: i32 = 15;
        let mut sig_name = "TERM".to_string();

        // Stop option parsing at the first positional argument (`DURATION`) so flags belonging
        // to the wrapped `COMMAND` (e.g. `timeout 2s ls -la`) are never interpreted by `timeout`.
        let norm_args = normalize_cli_args(args, |a| {
            if takes_timeout_flag_value(a) {
                ArgAction::TakeValue
            } else if a.starts_with('-') {
                ArgAction::Pass
            } else {
                ArgAction::EndOptionsAndPass
            }
        });

        let mut parser = lexopt::Parser::from_args(&norm_args);
        let mut duration_str: Option<String> = None;
        let mut raw_cmd_and_args: Option<(String, Vec<String>)> = None;

        while let Some(arg) = parser.next().map_err(|e| BuiltinErr::code(125, e.to_string()))? {
            match arg {
                Long("help") => {
                    let _ = io
                        .stdout
                        .write_all_async(
                            b"Usage: timeout [OPTION] DURATION COMMAND [ARG]...\nStart COMMAND, and terminate it if still running after DURATION.\n",
                        )
                        .await;
                    return Ok(0);
                }
                Long("version") => {
                    let _ = io.stdout.write_all_async(b"timeout (nanocell) 1.0\n").await;
                    return Ok(0);
                }
                Long("preserve-status") => preserve_status = true,
                Long("foreground") => {}
                Short('v') | Long("verbose") => verbose = true,
                Short('s') | Long("signal") => {
                    let raw_sig = lexopt_next_str(&mut parser)
                        .map_err(|e| BuiltinErr::code(125, e))?;
                    let (num, name) = parse_timeout_signal(&raw_sig)
                        .map_err(|e| BuiltinErr::code(125, e))?;
                    sig_num = num;
                    sig_name = name;
                }
                Short('k') | Long("kill-after") => {
                    let raw_k = lexopt_next_str(&mut parser)
                        .map_err(|e| BuiltinErr::code(125, e))?;
                    crate::builtins::time::parse_gnu_duration(&raw_k)
                        .map_err(|e| BuiltinErr::code(125, e))?;
                }
                Value(val) => {
                    let s = lexopt_val_str(val).map_err(|e| BuiltinErr::code(125, e))?;
                    if duration_str.is_none() {
                        duration_str = Some(s);
                    } else {
                        raw_cmd_and_args = Some((s, drain_raw_args(&mut parser)));
                        break;
                    }
                }
                Short(c) => {
                    return Err(BuiltinErr::code(125, format!("invalid option -- '{c}'")));
                }
                Long(l) => {
                    return Err(BuiltinErr::code(125, format!("unrecognized option '--{l}'")));
                }
            }
        }

        let Some(dur_raw) = duration_str else {
            return Err(BuiltinErr::code(125, "missing operand"));
        };
        let duration = crate::builtins::time::parse_gnu_duration(&dur_raw)
            .map_err(|e| BuiltinErr::code(125, e))?;
        let Some((raw_cmd, sub_args)) = raw_cmd_and_args else {
            return Err(BuiltinErr::code(125, "missing operand"));
        };

        let (cmd_name, cmd_args) =
            if let Some(resolved) = resolve_shebang_path(&ctx.vfs, &ctx.cwd, &raw_cmd, &sub_args) {
                resolved
            } else {
                let base = raw_cmd.rsplit('/').next().unwrap_or(&raw_cmd).to_string();
                (base, sub_args)
            };

        let effective_dur = match duration {
            crate::builtins::time::GnuDuration::Infinite => None,
            crate::builtins::time::GnuDuration::Finite(d) if d.is_zero() => None,
            crate::builtins::time::GnuDuration::Finite(d) => Some(d),
        };

        if let Some(dur) = effective_dur
            && let Some(new_dl) = Instant::now().checked_add(dur)
        {
            ctx.deadline = Some(match ctx.deadline {
                Some(prev) => prev.min(new_dl),
                None => new_dl,
            });
        }

        let stderr_for_timeout = io.stderr.clone();
        let raw_cmd_for_log = raw_cmd.clone();
        let run_fut = async move {
            if let Some(spec) = self.resolve(&cmd_name) {
                self.dispatch(spec, ctx, &cmd_name, &cmd_args, io, "timeout")
                    .await
            } else {
                let not_found_msg = format!(
                    "timeout: failed to run command '{raw_cmd}': No such file or directory\n"
                );
                if self.host_handler.is_none() {
                    let _ = io.stderr.write_all_async(not_found_msg.as_bytes()).await;
                    return 127;
                }
                let stdin_bytes = io.stdin.drain_all_async().await;
                let host_req = HostCommandRequest {
                    command: cmd_name,
                    args: cmd_args,
                    env: ctx.env,
                    cwd: ctx.cwd,
                    stdin: stdin_bytes,
                };
                self.run_host_fallback(host_req, &io.stdout, &io.stderr, &not_found_msg)
                    .await
            }
        };

        let Some(dur) = effective_dur else {
            return Ok(run_fut.await);
        };

        match tokio::time::timeout(dur, run_fut).await {
            Ok(code) => Ok(code),
            Err(_) => {
                if verbose {
                    let _ = stderr_for_timeout
                        .write_all_async(
                            format!(
                                "timeout: sending signal {sig_name} to command '{raw_cmd_for_log}'\n"
                            )
                            .as_bytes(),
                        )
                        .await;
                }
                Ok(if preserve_status { 128 + sig_num } else { 124 })
            }
        }
    }

    async fn run_xargs_invocation(
        &self,
        ctx: &ChildRunContext,
        cmd_name: &str,
        sub_args: &[String],
        stdout_pipe: BytePipe,
        stderr_pipe: BytePipe,
    ) -> i32 {
        if let Some(spec) = self.resolve(cmd_name) {
            let io = SpawnIo {
                stdin: BytePipe::from_bytes(&[]),
                stdout: stdout_pipe,
                stderr: stderr_pipe,
                extra_fds: BTreeMap::new(),
                has_stdin: false,
                stdin_was_spliced: false,
            };
            return self
                .dispatch(spec, ctx.clone(), cmd_name, sub_args, io, "xargs")
                .await;
        }

        let host_req = HostCommandRequest {
            command: cmd_name.to_string(),
            args: sub_args.to_vec(),
            env: ctx.env.clone(),
            cwd: ctx.cwd.clone(),
            stdin: Vec::new(),
        };
        self.run_host_fallback(
            host_req,
            &stdout_pipe,
            &stderr_pipe,
            &format!("xargs: {cmd_name}: No such file or directory\n"),
        )
        .await
    }

    async fn run_xargs_builtin(
        &self,
        ctx: &ChildRunContext,
        args: &[String],
        stdin_pipe: BytePipe,
        stdout_pipe: BytePipe,
        stderr_pipe: BytePipe,
    ) -> BuiltinResult {
        let mut null_delim = false;
        let mut custom_delim: Option<u8> = None;
        let mut replace_str: Option<String> = None;
        let mut max_args: Option<usize> = None;
        let mut max_lines: Option<usize> = None;
        let mut max_procs: usize = 1;
        let mut no_run_if_empty = false;
        let mut verbose = false;
        let mut eof_str: Option<String> = None;

        let mut parser = lexopt::Parser::from_args(args);
        let mut cmd_and_args: Option<(String, Vec<String>)> = None;

        let next_pos_usize = |p: &mut lexopt::Parser, flag: char| -> Result<usize, BuiltinErr> {
            let val = lexopt_str(p)
                .map_err(|_| BuiltinErr::msg(format!("option requires an argument -- '{flag}'")))?;
            val.parse::<usize>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| BuiltinErr::msg(format!("invalid number for -{flag}: '{val}'")))
        };

        while let Some(arg) = parser.next()? {
            match arg {
                Short('0') | Long("null") => null_delim = true,
                Short('r') | Long("no-run-if-empty") => no_run_if_empty = true,
                Short('t') | Long("verbose") => verbose = true,
                Short('d') | Long("delimiter") => {
                    let val = lexopt_str(&mut parser)
                        .map_err(|_| BuiltinErr::msg("option requires an argument -- 'd'"))?;
                    custom_delim = unescape_xargs_delim(&val);
                }
                Short('I') => {
                    replace_str = Some(
                        lexopt_str(&mut parser)
                            .map_err(|_| BuiltinErr::msg("option requires an argument -- 'I'"))?,
                    );
                }
                Long("replace") => {
                    let val = parser
                        .optional_value()
                        .and_then(|v| lexopt_val_str(v).ok())
                        .unwrap_or_default();
                    replace_str = Some(if val.is_empty() { "{}".to_string() } else { val });
                }
                Short('n') | Long("max-args") => max_args = Some(next_pos_usize(&mut parser, 'n')?),
                Short('L') | Long("max-lines") => {
                    max_lines = Some(next_pos_usize(&mut parser, 'L')?);
                }
                Short('P') | Long("max-procs") => {
                    let val = lexopt_str(&mut parser)
                        .map_err(|_| BuiltinErr::msg("option requires an argument -- 'P'"))?;
                    max_procs = match val.parse::<usize>() {
                        Ok(0) => 16,
                        Ok(n) => n.min(64),
                        Err(_) => {
                            return Err(BuiltinErr::msg(format!(
                                "invalid number for -P: '{val}'"
                            )));
                        }
                    };
                }
                Short('E') => {
                    let val = lexopt_str(&mut parser)
                        .map_err(|_| BuiltinErr::msg("option requires an argument -- 'E'"))?;
                    eof_str = (!val.is_empty()).then_some(val);
                }
                Long("eof") => {
                    let val = parser
                        .optional_value()
                        .and_then(|v| lexopt_val_str(v).ok())
                        .unwrap_or_default();
                    eof_str = (!val.is_empty()).then_some(val);
                }
                Value(val) => {
                    let first = lexopt_val_str(val).unwrap_or_default();
                    let name = first.rsplit('/').next().unwrap_or(&first).to_string();
                    cmd_and_args = Some((name, drain_raw_args(&mut parser)));
                    break;
                }
                Short(c) => return Err(BuiltinErr::msg(format!("invalid option '-{c}'"))),
                Long(l) => return Err(BuiltinErr::msg(format!("invalid option '--{l}'"))),
            }
        }

        let (cmd_name, base_args) = cmd_and_args.unwrap_or_else(|| ("echo".to_string(), Vec::new()));

        // Stream stdin in 64 KiB chunks and dispatch invocations incrementally (O(batch_size) RAM
        // instead of buffering 3x entire stdin before launching the first command).
        enum XargsInputMode {
            Delim(u8),
            Lines,
            DefaultWhitespace,
        }
        let input_mode = if replace_str.is_some() {
            if null_delim {
                XargsInputMode::Delim(0)
            } else if let Some(d) = custom_delim {
                XargsInputMode::Delim(d)
            } else {
                XargsInputMode::Lines
            }
        } else if max_lines.is_some() {
            XargsInputMode::Lines
        } else if null_delim {
            XargsInputMode::Delim(0)
        } else if let Some(d) = custom_delim {
            XargsInputMode::Delim(d)
        } else {
            XargsInputMode::DefaultWhitespace
        };

        let chunk_size = max_args.unwrap_or(4096);
        let mut read_buf = vec![0u8; 64 * 1024];
        let mut pending: Vec<u8> = Vec::new();
        let mut scan_from = 0usize;
        let mut stdin_eof = false;
        let mut hit_eof_marker = false;
        let mut saw_any_item = false;
        let mut ready_invocations: VecDeque<Vec<String>> = VecDeque::new();
        let mut batch_args: Vec<String> = Vec::new();
        let mut line_count = 0usize;

        let sem = (max_procs > 1).then(|| Arc::new(tokio::sync::Semaphore::new(max_procs)));
        let out_lock = (max_procs > 1).then(|| Arc::new(tokio::sync::Mutex::new(())));
        let err_lock = (max_procs > 1).then(|| Arc::new(tokio::sync::Mutex::new(())));
        let mut join_set: tokio::task::JoinSet<i32> = tokio::task::JoinSet::new();
        let mut final_code = 0i32;

        let merge_parallel_code = |final_code: &mut i32, res: Result<i32, tokio::task::JoinError>| {
            match res {
                Ok(127) => *final_code = 127,
                Ok(126) if *final_code != 127 => *final_code = 126,
                Ok(255) if *final_code < 124 => *final_code = 124,
                Ok(c) if c != 0 && *final_code == 0 => *final_code = 123,
                Ok(_) => {}
                Err(_) if *final_code == 0 => *final_code = 123,
                Err(_) => {}
            }
        };

        loop {
            // 1. Drain any ready invocations immediately before reading more stdin.
            while let Some(inv_args) = ready_invocations.pop_front() {
                if ctx.is_cancelled() {
                    stdin_pipe.close_read();
                    join_set.abort_all();
                    return Ok(if ctx.abort_flag.load(Ordering::Relaxed) {
                        130
                    } else {
                        124
                    });
                }
                if stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
                    stdin_pipe.close_read();
                    join_set.abort_all();
                    return Ok(141);
                }

                if max_procs <= 1 {
                    if verbose {
                        let line = if inv_args.is_empty() {
                            format!("{cmd_name}\n")
                        } else {
                            format!("{cmd_name} {}\n", inv_args.join(" "))
                        };
                        let _ = stderr_pipe.write_all_async(line.as_bytes()).await;
                    }
                    let code = self
                        .run_xargs_invocation(
                            ctx,
                            &cmd_name,
                            &inv_args,
                            stdout_pipe.clone(),
                            stderr_pipe.clone(),
                        )
                        .await;
                    if code == 127 || code == 126 {
                        stdin_pipe.close_read();
                        return Ok(code);
                    }
                    if code == 255 {
                        stdin_pipe.close_read();
                        return Ok(124);
                    }
                    if stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
                        stdin_pipe.close_read();
                        return Ok(141);
                    }
                    if code != 0 {
                        final_code = 123;
                    }
                } else {
                    while let Some(res) = join_set.try_join_next() {
                        merge_parallel_code(&mut final_code, res);
                    }
                    let (Some(sem_arc), Some(out_lock_arc), Some(err_lock_arc)) =
                        (sem.as_ref(), out_lock.as_ref(), err_lock.as_ref())
                    else {
                        break;
                    };
                    let Ok(permit) = Arc::clone(sem_arc).acquire_owned().await else {
                        break;
                    };
                    let disp = self.clone();
                    let c = ctx.clone();
                    let cmd = cmd_name.clone();
                    let out_pipe = stdout_pipe.clone();
                    let err_pipe = stderr_pipe.clone();
                    let out_lock_c = Arc::clone(out_lock_arc);
                    let err_lock_c = Arc::clone(err_lock_arc);
                    join_set.spawn(async move {
                        let _permit = permit;
                        if c.is_cancelled() || out_pipe.is_read_closed() || out_pipe.had_broken_pipe() {
                            return 0;
                        }
                        if verbose {
                            let line = if inv_args.is_empty() {
                                format!("{cmd}\n")
                            } else {
                                format!("{cmd} {}\n", inv_args.join(" "))
                            };
                            let _g = err_lock_c.lock().await;
                            let _ = err_pipe.write_all_async(line.as_bytes()).await;
                        }
                        let cap_out = BytePipe::new(None);
                        let cap_err = BytePipe::new(None);
                        let out_drain = PipeDrainGuard::spawn(cap_out.clone());
                        let err_drain = PipeDrainGuard::spawn(cap_err.clone());
                        let code = disp
                            .run_xargs_invocation(&c, &cmd, &inv_args, cap_out, cap_err)
                            .await;
                        let ob = out_drain.finish().await;
                        let eb = err_drain.finish().await;
                        if !ob.is_empty() {
                            let _g = out_lock_c.lock().await;
                            let _ = out_pipe.write_all_async(&ob).await;
                        }
                        if !eb.is_empty() {
                            let _g = err_lock_c.lock().await;
                            let _ = err_pipe.write_all_async(&eb).await;
                        }
                        code
                    });
                }
            }

            if stdin_eof || hit_eof_marker {
                break;
            }
            if ctx.is_cancelled() {
                stdin_pipe.close_read();
                join_set.abort_all();
                return Ok(if ctx.abort_flag.load(Ordering::Relaxed) {
                    130
                } else {
                    124
                });
            }
            if stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
                stdin_pipe.close_read();
                join_set.abort_all();
                return Ok(141);
            }

            // 2. Read next 64 KiB chunk from stdin.
            let n = std::future::poll_fn(|cx| stdin_pipe.poll_read_slice(cx, &mut read_buf))
                .await
                .unwrap_or(0);
            if n == 0 {
                stdin_eof = true;
            } else {
                pending.extend_from_slice(&read_buf[..n]);
            }

            // 3. Extract complete items/lines from `pending` into `ready_invocations`.
            let push_item = |item: String,
                             hit_eof_marker: &mut bool,
                             saw_any_item: &mut bool,
                             batch_args: &mut Vec<String>,
                             ready_invocations: &mut VecDeque<Vec<String>>| {
                if let Some(eof) = &eof_str
                    && &item == eof
                {
                    *hit_eof_marker = true;
                    return;
                }
                *saw_any_item = true;
                if let Some(repl) = &replace_str {
                    let replaced: Vec<String> = base_args
                        .iter()
                        .map(|arg| arg.replace(repl, &item))
                        .collect();
                    ready_invocations.push_back(replaced);
                } else {
                    batch_args.push(item);
                    if batch_args.len() >= chunk_size {
                        let mut full = Vec::with_capacity(base_args.len() + batch_args.len());
                        full.extend(base_args.iter().cloned());
                        full.append(batch_args);
                        ready_invocations.push_back(full);
                    }
                }
            };

            match input_mode {
                XargsInputMode::Delim(delim) => {
                    let mut consumed = 0usize;
                    while let Some(rel) = memchr::memchr(delim, &pending[scan_from..]) {
                        let pos = scan_from + rel;
                        let item = String::from_utf8_lossy(&pending[consumed..pos]).into_owned();
                        consumed = pos + 1;
                        scan_from = consumed;
                        push_item(
                            item,
                            &mut hit_eof_marker,
                            &mut saw_any_item,
                            &mut batch_args,
                            &mut ready_invocations,
                        );
                        if hit_eof_marker {
                            stdin_pipe.close_read();
                            break;
                        }
                    }
                    if consumed > 0 {
                        pending.drain(..consumed);
                    }
                    scan_from = pending.len();
                    if stdin_eof && !hit_eof_marker && !pending.is_empty() {
                        let item = String::from_utf8_lossy(&pending).into_owned();
                        pending.clear();
                        push_item(
                            item,
                            &mut hit_eof_marker,
                            &mut saw_any_item,
                            &mut batch_args,
                            &mut ready_invocations,
                        );
                    }
                }
                XargsInputMode::Lines => {
                    let mut consumed = 0usize;
                    while let Some(rel) = memchr::memchr(b'\n', &pending[scan_from..]) {
                        let pos = scan_from + rel;
                        let raw_line = &pending[consumed..pos];
                        let trimmed_cr = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                        let line_str = String::from_utf8_lossy(trimmed_cr);
                        let line = line_str.trim_start_matches([' ', '\t']);
                        consumed = pos + 1;
                        scan_from = consumed;
                        if line.is_empty() {
                            continue;
                        }
                        if let Some(eof) = &eof_str
                            && line == eof
                        {
                            hit_eof_marker = true;
                            stdin_pipe.close_read();
                            break;
                        }
                        if let Some(lines_per) = max_lines {
                            saw_any_item = true;
                            let mut toks = parse_xargs_default_items(line.as_bytes())
                                .map_err(|m| BuiltinErr::raw(1, m))?;
                            batch_args.append(&mut toks);
                            line_count += 1;
                            if line_count >= lines_per {
                                let mut full = base_args.clone();
                                full.append(&mut batch_args);
                                ready_invocations.push_back(full);
                                line_count = 0;
                            }
                        } else {
                            push_item(
                                line.to_string(),
                                &mut hit_eof_marker,
                                &mut saw_any_item,
                                &mut batch_args,
                                &mut ready_invocations,
                            );
                            if hit_eof_marker {
                                stdin_pipe.close_read();
                                break;
                            }
                        }
                    }
                    if consumed > 0 {
                        pending.drain(..consumed);
                    }
                    scan_from = pending.len();
                    if stdin_eof && !hit_eof_marker && !pending.is_empty() {
                        let trimmed_cr = pending.strip_suffix(b"\r").unwrap_or(&pending);
                        let line_str = String::from_utf8_lossy(trimmed_cr);
                        let line = line_str.trim_start_matches([' ', '\t']);
                        if !line.is_empty() {
                            if let Some(eof) = &eof_str
                                && line == eof
                            {
                                hit_eof_marker = true;
                            } else if let Some(_lines_per) = max_lines {
                                saw_any_item = true;
                                let mut toks = parse_xargs_default_items(line.as_bytes())
                                    .map_err(|m| BuiltinErr::raw(1, m))?;
                                batch_args.append(&mut toks);
                            } else {
                                push_item(
                                    line.to_string(),
                                    &mut hit_eof_marker,
                                    &mut saw_any_item,
                                    &mut batch_args,
                                    &mut ready_invocations,
                                );
                            }
                        }
                        pending.clear();
                    }
                }
                XargsInputMode::DefaultWhitespace => {
                    // Quotes cannot span newlines in xargs default mode; only a trailing
                    // unescaped `\` before `\n` joins two lines, so we process line-by-line
                    // whenever a `\n` is NOT escaped by an odd run of backslashes.
                    let mut consumed = 0usize;
                    while let Some(rel) = memchr::memchr(b'\n', &pending[scan_from..]) {
                        let pos = scan_from + rel;
                        let mut bs_count = 0usize;
                        let mut k = pos;
                        while k > consumed && pending[k - 1] == b'\\' {
                            bs_count += 1;
                            k -= 1;
                        }
                        if bs_count % 2 == 1 {
                            // Escaped newline: keep buffering until an unescaped newline or EOF.
                            scan_from = pos + 1;
                            continue;
                        }
                        let toks = parse_xargs_default_items(&pending[consumed..=pos])
                            .map_err(|m| BuiltinErr::raw(1, m))?;
                        consumed = pos + 1;
                        scan_from = consumed;
                        for tok in toks {
                            push_item(
                                tok,
                                &mut hit_eof_marker,
                                &mut saw_any_item,
                                &mut batch_args,
                                &mut ready_invocations,
                            );
                            if hit_eof_marker {
                                stdin_pipe.close_read();
                                break;
                            }
                        }
                        if hit_eof_marker {
                            break;
                        }
                    }
                    if consumed > 0 {
                        pending.drain(..consumed);
                    }
                    scan_from = pending.len();
                    if stdin_eof && !hit_eof_marker && !pending.is_empty() {
                        let toks = parse_xargs_default_items(&pending)
                            .map_err(|m| BuiltinErr::raw(1, m))?;
                        pending.clear();
                        for tok in toks {
                            push_item(
                                tok,
                                &mut hit_eof_marker,
                                &mut saw_any_item,
                                &mut batch_args,
                                &mut ready_invocations,
                            );
                            if hit_eof_marker {
                                break;
                            }
                        }
                    }
                }
            }

            // On EOF / EOF-marker, flush any partial trailing batch or empty-input invocation.
            if stdin_eof || hit_eof_marker {
                if !batch_args.is_empty() {
                    let mut full = Vec::with_capacity(base_args.len() + batch_args.len());
                    full.extend(base_args.iter().cloned());
                    full.append(&mut batch_args);
                    ready_invocations.push_back(full);
                } else if !saw_any_item
                    && replace_str.is_none()
                    && max_lines.is_none()
                    && !no_run_if_empty
                {
                    ready_invocations.push_back(base_args.clone());
                }
            }
        }

        // Wait for any in-flight `-P N` tasks.
        while let Some(res) = join_set.join_next().await {
            if ctx.is_cancelled() {
                join_set.abort_all();
                return Ok(if ctx.abort_flag.load(Ordering::Relaxed) {
                    130
                } else {
                    124
                });
            }
            if stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
                join_set.abort_all();
                return Ok(141);
            }
            merge_parallel_code(&mut final_code, res);
        }
        Ok(final_code)
    }
}

fn unescape_xargs_delim(s: &str) -> Option<u8> {
    if let Some(rest) = s.strip_prefix('\\') {
        match rest {
            "n" => Some(b'\n'),
            "t" => Some(b'\t'),
            "r" => Some(b'\r'),
            "0" => Some(0),
            "\\" => Some(b'\\'),
            _ => rest.as_bytes().first().copied(),
        }
    } else {
        s.as_bytes().first().copied()
    }
}

fn parse_xargs_default_items(input: &[u8]) -> Result<Vec<String>, String> {
    let text = String::from_utf8_lossy(input);
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = text.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\'' {
            in_token = true;
            let mut closed = false;
            for q in chars.by_ref() {
                if q == '\'' {
                    closed = true;
                    break;
                }
                if q == '\n' {
                    return Err("xargs: unmatched single quote".to_string());
                }
                cur.push(q);
            }
            if !closed {
                return Err("xargs: unmatched single quote".to_string());
            }
        } else if c == '"' {
            in_token = true;
            let mut closed = false;
            for q in chars.by_ref() {
                if q == '"' {
                    closed = true;
                    break;
                }
                if q == '\n' {
                    return Err("xargs: unmatched double quote".to_string());
                }
                cur.push(q);
            }
            if !closed {
                return Err("xargs: unmatched double quote".to_string());
            }
        } else if c == '\\' {
            in_token = true;
            if let Some(next) = chars.next() {
                cur.push(next);
            }
        } else if c.is_ascii_whitespace() {
            if in_token {
                items.push(std::mem::take(&mut cur));
                in_token = false;
            }
        } else {
            in_token = true;
            cur.push(c);
        }
    }
    if in_token {
        items.push(cur);
    }
    Ok(items)
}

fn attach_or_create_stdio_pipe(
    host_pipes: &Arc<Mutex<HostPipeTable>>,
    notifier: &ProgressNotifier,
    close_guards: &mut Vec<ChildPipeClose>,
    pipe_id: Option<u32>,
    is_write: bool,
    close_direct_write: bool,
    label: &str,
) -> Result<(BytePipe, Option<BytePipe>), String> {
    if let Some(pid) = pipe_id {
        let Some((pipe, guard)) = HostPipeTable::attach_child_end(host_pipes, pid, is_write) else {
            return Err(format!("EBADF: invalid host {label} pipe {pid}"));
        };
        close_guards.push(ChildPipeClose::Spliced(guard));
        Ok((pipe, None))
    } else {
        let pipe = BytePipe::new(Some(notifier.clone()));
        if close_direct_write {
            pipe.close_write();
        }
        close_guards.push(ChildPipeClose::Direct {
            pipe: pipe.clone(),
            is_write,
        });
        Ok((pipe.clone(), Some(pipe)))
    }
}

impl process::Host for BrushState {
    fn spawn(&mut self, mut req: SpawnRequest) -> wasmtime::Result<Result<Resource<HostChild>, String>> {
        let dispatcher = ProcessDispatcher::from_brush_state(self);
        let mut cmd_name = resolve_command_name(&req).to_string();
        let mut resolved_cwd: Option<String> = None;
        let needs_shebang_check = |raw: &str| {
            !raw.is_empty() && raw.contains('/') && !raw.starts_with("/usr/bin/")
        };
        if needs_shebang_check(&req.argv0) || needs_shebang_check(&req.program) {
            let cwd = resolve_physical_cwd(&self.fs.vfs, &req.cwd);
            if let Some((interpreter, args)) = resolve_shebang_program(&self.fs.vfs, &cwd, &req) {
                cmd_name = interpreter;
                req.args = args;
            }
            resolved_cwd = Some(cwd);
        }
        let binary_spec = dispatcher.resolve(&cmd_name);

        if binary_spec.is_none() && self.host_handler.is_none() {
            return Ok(Err(format!("ENOENT: command not found: {cmd_name}")));
        }

        let mut close_guards: Vec<ChildPipeClose> =
            Vec::with_capacity(4 + req.extra_fds.len() + req.extra_fd_pipes.len());

        let stdin_was_spliced = req.stdin_pipe.is_some();
        let (stdin_for_task, stdin_parent) = match attach_or_create_stdio_pipe(
            &self.host_pipes,
            &self.notifier,
            &mut close_guards,
            req.stdin_pipe,
            false,
            !req.has_stdin,
            "stdin",
        ) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };

        let stdout_was_spliced = req.stdout_pipe.is_some();
        let (stdout_for_task, stdout_parent) = match attach_or_create_stdio_pipe(
            &self.host_pipes,
            &self.notifier,
            &mut close_guards,
            req.stdout_pipe,
            true,
            false,
            "stdout",
        ) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };

        let (stderr_for_task, stderr_parent) = match attach_or_create_stdio_pipe(
            &self.host_pipes,
            &self.notifier,
            &mut close_guards,
            req.stderr_pipe,
            true,
            false,
            "stderr",
        ) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };

        let mut extra_fds_parent = BTreeMap::new();
        let mut extra_fds_child = BTreeMap::new();
        for &(fd, mode) in &req.extra_fds {
            let pipe = BytePipe::new(Some(self.notifier.clone()));
            extra_fds_parent.insert(fd, (pipe.clone(), mode));
            // For the child: FdMode::Read means brush writes to fd and child reads from `/dev/fd/<n>` (writable=false).
            // FdMode::Write means child writes to `/dev/fd/<n>` (writable=true) and brush reads from fd.
            let child_writable = matches!(mode, FdMode::Write);
            close_guards.push(ChildPipeClose::Direct {
                pipe: pipe.clone(),
                is_write: child_writable,
            });
            extra_fds_child.insert(fd, (pipe, child_writable));
        }
        for &(fd, pid, mode) in &req.extra_fd_pipes {
            let child_writable = matches!(mode, FdMode::Write);
            let Some((pipe, guard)) =
                HostPipeTable::attach_child_end(&self.host_pipes, pid, child_writable)
            else {
                return Ok(Err(format!("EBADF: invalid host extra fd pipe {pid}")));
            };
            close_guards.push(ChildPipeClose::Spliced(guard));
            extra_fds_child.insert(fd, (pipe, child_writable));
        }

        let exit_code = Arc::new(AtomicI64::new(EXIT_CODE_RUNNING));
        let exit_code_task = Arc::clone(&exit_code);
        let notifier = self.notifier.clone();
        let cwd = resolved_cwd.unwrap_or_else(|| resolve_physical_cwd(&self.fs.vfs, &req.cwd));
        let req_args = req.args;
        let req_env = req.env;

        let task = if let Some(spec) = binary_spec {
            let child_devices: Arc<VirtualDeviceRegistry> = if extra_fds_child.is_empty() {
                Arc::clone(&self.fs.devices)
            } else {
                Arc::new(self.fs.devices.create_child_overlay())
            };

            let child_ctx = ChildRunContext {
                engine: self.registry.engine().clone(),
                vfs: Arc::clone(&self.fs.vfs),
                devices: child_devices,
                device_policy: self.fs.device_policy.clone(),
                cwd,
                env: req_env,
                max_open_handles: self.fs.max_open_handles,
                max_output_bytes: self.max_output_bytes,
                memory_limit_bytes: self.memory_limit_bytes,
                memory_budget: self.memory_budget.clone(),
                deadline: self.deadline,
                abort_flag: Arc::clone(&self.abort_flag),
                network_policy: Arc::clone(&self.network_policy),
                network_blocks: Arc::clone(&self.network_blocks),
            };
            let io = SpawnIo {
                stdin: stdin_for_task,
                stdout: stdout_for_task.clone(),
                stderr: stderr_for_task,
                extra_fds: extra_fds_child,
                has_stdin: req.has_stdin,
                stdin_was_spliced,
            };

            tokio::spawn(async move {
                let code = dispatcher
                    .dispatch(spec, child_ctx, &cmd_name, &req_args, io, "nanocell")
                    .await;
                let code = if stdout_was_spliced && code != 0 && stdout_for_task.had_broken_pipe() {
                    141
                } else {
                    code
                };
                drop(close_guards);
                exit_code_task.store(code as i64, Ordering::Release);
                notifier.bump();
            })
        } else {
            // Fallback to host command bus callback (e.g. JS `node`, `qjs`, custom tools)
            tokio::spawn(async move {
                let stdin_bytes = stdin_for_task.drain_all_async().await;
                let host_req = HostCommandRequest {
                    command: cmd_name.clone(),
                    args: req_args,
                    env: req_env,
                    cwd,
                    stdin: stdin_bytes,
                };
                let code = dispatcher
                    .run_host_fallback(
                        host_req,
                        &stdout_for_task,
                        &stderr_for_task,
                        &format!("{cmd_name}: command not found\n"),
                    )
                    .await;
                drop(close_guards);
                exit_code_task.store(code as i64, Ordering::Release);
                notifier.bump();
            })
        };

        if self.child_abort_handles.len() >= self.next_child_prune_at {
            self.child_abort_handles.retain(|h| !h.is_finished());
            self.next_child_prune_at = (self.child_abort_handles.len() * 2).max(64);
        }
        self.child_abort_handles.push(task.abort_handle());
        let res = self.table.push(HostChild {
            stdin: stdin_parent,
            stdout: stdout_parent,
            stderr: stderr_parent,
            extra_fds: extra_fds_parent,
            exit_code,
            task,
        })?;
        Ok(Ok(res))
    }

    fn get_progress_seq(&mut self) -> wasmtime::Result<u64> {
        Ok(self.notifier.seq())
    }

    fn create_pipe(&mut self) -> wasmtime::Result<u32> {
        let id = crate::lock_or_recover(&self.host_pipes).create(self.notifier.clone());
        Ok(id)
    }

    fn pipe_write(&mut self, id: u32, chunk: Vec<u8>) -> wasmtime::Result<Result<(), String>> {
        let pipe = {
            let t = crate::lock_or_recover(&self.host_pipes);
            t.pipes.get(&id).map(|e| e.pipe.clone())
        };
        let Some(pipe) = pipe else {
            return Ok(Err("EPIPE: broken pipe".to_string()));
        };
        Ok(pipe.try_write_guest_pipe(&chunk))
    }

    fn pipe_try_read(&mut self, id: u32, max_bytes: u32) -> wasmtime::Result<ReadResult> {
        let pipe = {
            let t = crate::lock_or_recover(&self.host_pipes);
            t.pipes.get(&id).map(|e| e.pipe.clone())
        };
        Ok(pipe.map_or(ReadResult::Eof, |p| {
            p.try_read_chunk(max_bytes as usize).into()
        }))
    }

    fn pipe_close_read(&mut self, id: u32) -> wasmtime::Result<()> {
        let mut t = crate::lock_or_recover(&self.host_pipes);
        if let Some(entry) = t.pipes.get_mut(&id) {
            entry.guest_read_open = false;
            entry.sync_close_state();
            if entry.is_dead() {
                t.pipes.remove(&id);
            }
        }
        Ok(())
    }

    fn pipe_close_write(&mut self, id: u32) -> wasmtime::Result<()> {
        let mut t = crate::lock_or_recover(&self.host_pipes);
        if let Some(entry) = t.pipes.get_mut(&id) {
            entry.guest_write_open = false;
            entry.sync_close_state();
            if entry.is_dead() {
                t.pipes.remove(&id);
            }
        }
        Ok(())
    }
}

impl<U> process::HostWithStore<U> for ProcessData {
    async fn wait_progress(store: &Accessor<U, Self>, since_seq: u64) -> wasmtime::Result<u64> {
        let fast = store.with(|mut view| {
            let state = view.get();
            let cur = state.notifier.seq();
            if cur > since_seq {
                Ok(cur)
            } else {
                Err(state.progress_rx.clone())
            }
        });
        let mut rx = match fast {
            Ok(cur) => return Ok(cur),
            Err(rx) => rx,
        };
        // Bound the suspension so single-threaded guest local tasks inside `brush.wasm`
        // (e.g. `echo`/`printf`/subshells waiting to close a pipe FD) can never deadlock
        // permanently if host child pollers enter `wait_progress` before the local task runs.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(10);
        loop {
            let cur = *rx.borrow_and_update();
            if cur > since_seq {
                return Ok(cur);
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) | Err(_) => return Ok(*rx.borrow_and_update()),
            }
        }
    }
}

impl process::HostChild for BrushState {
    fn write_stdin(
        &mut self,
        self_: Resource<HostChild>,
        chunk: Vec<u8>,
    ) -> wasmtime::Result<Result<bool, String>> {
        let child = self.table.get(&self_)?;
        Ok(match &child.stdin {
            Some(p) => p.try_write_chunk(&chunk),
            None => Err("EPIPE: stdin is spliced to host pipe".to_string()),
        })
    }

    fn close_stdin(&mut self, self_: Resource<HostChild>) -> wasmtime::Result<()> {
        let child = self.table.get(&self_)?;
        if let Some(p) = &child.stdin {
            p.close_write();
        }
        Ok(())
    }

    fn write_fd(
        &mut self,
        self_: Resource<HostChild>,
        fd: u32,
        chunk: Vec<u8>,
    ) -> wasmtime::Result<Result<bool, String>> {
        let child = self.table.get(&self_)?;
        match child.extra_fds.get(&fd) {
            Some((pipe, FdMode::Read)) => Ok(pipe.try_write_chunk(&chunk)),
            _ => Ok(Err(format!("EBADF: fd {fd} not writable"))),
        }
    }

    fn close_fd(&mut self, self_: Resource<HostChild>, fd: u32) -> wasmtime::Result<()> {
        let child = self.table.get(&self_)?;
        if let Some((pipe, mode)) = child.extra_fds.get(&fd) {
            match mode {
                FdMode::Read => pipe.close_write(),
                FdMode::Write => pipe.close_read(),
            }
        }
        Ok(())
    }

    fn try_read_stdout(
        &mut self,
        self_: Resource<HostChild>,
        max_bytes: u32,
    ) -> wasmtime::Result<ReadResult> {
        let child = self.table.get(&self_)?;
        Ok(child.stdout.as_ref().map_or(ReadResult::Eof, |p| {
            p.try_read_chunk(max_bytes as usize).into()
        }))
    }

    fn try_read_stderr(
        &mut self,
        self_: Resource<HostChild>,
        max_bytes: u32,
    ) -> wasmtime::Result<ReadResult> {
        let child = self.table.get(&self_)?;
        Ok(child.stderr.as_ref().map_or(ReadResult::Eof, |p| {
            p.try_read_chunk(max_bytes as usize).into()
        }))
    }

    fn try_read_fd(
        &mut self,
        self_: Resource<HostChild>,
        fd: u32,
        max_bytes: u32,
    ) -> wasmtime::Result<ReadResult> {
        let child = self.table.get(&self_)?;
        Ok(match child.extra_fds.get(&fd) {
            Some((pipe, FdMode::Write)) => pipe.try_read_chunk(max_bytes as usize).into(),
            _ => ReadResult::Eof,
        })
    }

    fn try_wait(&mut self, self_: Resource<HostChild>) -> wasmtime::Result<Option<i32>> {
        let child = self.table.get(&self_)?;
        let raw = child.exit_code.load(Ordering::Acquire);
        Ok((raw != EXIT_CODE_RUNNING).then_some(raw as i32))
    }

    fn drop(&mut self, rep: Resource<HostChild>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}

fn takes_timeout_flag_value(token: &str) -> bool {
    if token == "--signal" || token == "--kill-after" {
        return true;
    }
    if let Some(rest) = token.strip_prefix('-')
        && !rest.starts_with('-')
        && !rest.is_empty()
    {
        let bytes = rest.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if b == b's' || b == b'k' {
                return i + 1 == bytes.len();
            }
        }
    }
    false
}

fn parse_timeout_signal(raw: &str) -> Result<(i32, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("'{raw}': invalid signal"));
    }
    if let Ok(num) = trimmed.parse::<i32>() {
        if (0..=64).contains(&num) {
            let name = match num {
                1 => "HUP",
                2 => "INT",
                3 => "QUIT",
                4 => "ILL",
                5 => "TRAP",
                6 => "ABRT",
                7 => "BUS",
                8 => "FPE",
                9 => "KILL",
                10 => "USR1",
                11 => "SEGV",
                12 => "USR2",
                13 => "PIPE",
                14 => "ALRM",
                15 => "TERM",
                _ => return Ok((num, num.to_string())),
            };
            return Ok((num, name.to_string()));
        }
        return Err(format!("'{raw}': invalid signal"));
    }
    let upper = trimmed.to_ascii_uppercase();
    let stripped = upper.strip_prefix("SIG").unwrap_or(&upper);
    let mapped = match stripped {
        "HUP" => (1, "HUP"),
        "INT" => (2, "INT"),
        "QUIT" => (3, "QUIT"),
        "ILL" => (4, "ILL"),
        "TRAP" => (5, "TRAP"),
        "ABRT" | "IOT" => (6, "ABRT"),
        "BUS" => (7, "BUS"),
        "FPE" => (8, "FPE"),
        "KILL" => (9, "KILL"),
        "USR1" => (10, "USR1"),
        "SEGV" => (11, "SEGV"),
        "USR2" => (12, "USR2"),
        "PIPE" => (13, "PIPE"),
        "ALRM" => (14, "ALRM"),
        "TERM" => (15, "TERM"),
        _ => return Err(format!("'{raw}': invalid signal")),
    };
    Ok((mapped.0, mapped.1.to_string()))
}

#[cfg(test)]
mod timeout_tests {
    use super::*;

    #[test]
    fn parses_timeout_signals() {
        assert_eq!(parse_timeout_signal("TERM").unwrap(), (15, "TERM".to_string()));
        assert_eq!(parse_timeout_signal("sigkill").unwrap(), (9, "KILL".to_string()));
        assert_eq!(parse_timeout_signal("2").unwrap(), (2, "INT".to_string()));
        assert_eq!(parse_timeout_signal("9").unwrap(), (9, "KILL".to_string()));
        assert_eq!(parse_timeout_signal("0").unwrap(), (0, "0".to_string()));
        assert!(parse_timeout_signal("NOPE").is_err());
        assert!(parse_timeout_signal("999").is_err());
        assert!(parse_timeout_signal("-1").is_err());
    }

    #[test]
    fn recognizes_timeout_value_taking_flags() {
        assert!(takes_timeout_flag_value("-s"));
        assert!(takes_timeout_flag_value("--signal"));
        assert!(takes_timeout_flag_value("-k"));
        assert!(takes_timeout_flag_value("--kill-after"));
        assert!(takes_timeout_flag_value("-vs"));
        assert!(!takes_timeout_flag_value("-sKILL"));
        assert!(!takes_timeout_flag_value("-k5s"));
        assert!(!takes_timeout_flag_value("--signal=KILL"));
        assert!(!takes_timeout_flag_value("-v"));
        assert!(!takes_timeout_flag_value("2s"));
    }
}

/// Run `rg.wasm` with WASI-aware stdin detection (`NANOCELL_STDIN_READABLE`) and ripgrep
/// error-exit normalization.
///
/// Upstream `ripgrep`'s `grep-cli::is_readable_stdin()` is patched in `build-upstream-toolbox-wasm.mjs`
/// to inspect `NANOCELL_STDIN_READABLE=1` on `wasm32-wasip3`, so ripgrep's own CLI parser decides
/// whether to search stdin or `./` without duplicating any ripgrep flag tables on the host.
#[allow(clippy::too_many_arguments)]
async fn run_rg_wrapper(
    rg_pre: &ResolvedCommand,
    ctx: &ChildRunContext,
    args: &[String],
    has_stdin: bool,
    stdin_was_spliced: bool,
    stdin_pipe: BytePipe,
    stdout_pipe: BytePipe,
    stderr_pipe: BytePipe,
    extra_fds: BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let mut full_args = Vec::with_capacity(2 + args.len());
    full_args.push("rg".to_string());
    full_args.push("--no-config".to_string());
    full_args.extend(args.iter().cloned());

    let stdin_readable = stdin_was_spliced || (has_stdin && stdin_pipe.peek_has_data().await);
    let mut rg_ctx = ctx.clone();
    rg_ctx.env.retain(|(k, _)| k != "NANOCELL_STDIN_READABLE");
    if stdin_readable {
        rg_ctx
            .env
            .push(("NANOCELL_STDIN_READABLE".to_string(), "1".to_string()));
    }

    let cap_stderr = BytePipe::new(None);
    let stderr_drain = PipeDrainGuard::spawn(cap_stderr.clone());
    let raw_code = run_child_component(
        rg_pre,
        &rg_ctx,
        &full_args,
        stdin_pipe,
        stdout_pipe,
        cap_stderr,
        extra_fds,
    )
    .await;
    let err_bytes = stderr_drain.finish().await;
    if !err_bytes.is_empty() {
        let _ = stderr_pipe.write_all_async(&err_bytes).await;
    }
    if raw_code == 1 && !err_bytes.is_empty() {
        2
    } else {
        raw_code
    }
}
