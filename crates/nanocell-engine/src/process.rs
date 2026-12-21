use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nanocell_vfs::{FileType, VirtualDeviceRegistry, join_path, normalize_path};
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinHandle};
use wasmtime::component::{Accessor, HasData, Linker, Resource, ResourceTable};
use wasmtime::{Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::p3::bindings::CommandPre;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use crate::builtins::{format_sort_disorder, run_native_builtin};
use crate::fs_p3::{HasNanocellFs, NanocellFsState, NanocellFsView, ProcessDevIo, SharedVfs};
use crate::grep_adapter::run_grep_adapter;
use crate::net_policy::{NetworkBlockTracker, NetworkPolicy};
use crate::pipes::{BytePipe, PipeReadState, ProgressNotifier};
use crate::registry::{
    BinarySpec, ChildRunContext, EngineRegistry, HostCommandHandler, HostCommandRequest,
    NativeCommandHandler, NativeCommandInvocation, extract_exit_code, run_child_component,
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
        let mut t = table.lock().unwrap();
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

pub struct HostChild {
    stdin: Option<BytePipe>,
    stdout: Option<BytePipe>,
    stderr: Option<BytePipe>,
    extra_fds: BTreeMap<u32, (BytePipe, FdMode)>,
    exit_code: Arc<Mutex<Option<i32>>>,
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
    pub limits: StoreLimits,
    pub registry: Arc<EngineRegistry>,
    pub brush_pre: Arc<CommandPre<BrushState>>,
    pub shell_depth: usize,
    pub host_handler: Option<HostCommandHandler>,
    pub native_commands: Arc<HashMap<String, Option<NativeCommandHandler>>>,
    pub network_policy: Arc<NetworkPolicy>,
    pub network_blocks: Arc<NetworkBlockTracker>,
    pub max_output_bytes: usize,
    pub memory_limit_bytes: usize,
    pub deadline: Option<Instant>,
    pub notifier: ProgressNotifier,
    pub progress_rx: watch::Receiver<u64>,
    pub child_abort_handles: Vec<AbortHandle>,
    pub host_pipes: Arc<Mutex<HostPipeTable>>,
}

impl Drop for BrushState {
    fn drop(&mut self) {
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

/// Detect an executable VFS script invoked by path and rewrite it into an invocation of
/// its `#!` interpreter (e.g. `./run.sh` -> `sh ./run.sh`).
fn resolve_shebang_program(
    vfs: &SharedVfs,
    req: &SpawnRequest,
) -> Option<(String, Vec<String>)> {
    let cwd = if req.cwd.is_empty() { "/" } else { req.cwd.as_str() };
    let mut candidates: Vec<&str> = Vec::new();
    for raw in [req.argv0.as_str(), req.program.as_str()] {
        if !raw.is_empty() && raw.contains('/') && !candidates.contains(&raw) {
            candidates.push(raw);
        }
    }

    for raw in candidates {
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
            continue;
        }
        let mut guard = vfs.lock().ok()?;
        let Ok(stat) = guard.stat(&full) else {
            continue;
        };
        if stat.file_type != FileType::File || stat.mode & 0o111 == 0 {
            continue;
        }
        let Ok(bytes) = guard.read_file(&full) else {
            continue;
        };
        if bytes.len() < 2 || &bytes[..2] != b"#!" {
            continue;
        }
        let line_end = bytes[2..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|index| index + 2)
            .unwrap_or(bytes.len());
        let line = String::from_utf8_lossy(&bytes[2..line_end]);
        let Some((interpreter, interpreter_args)) = parse_shebang_line(line.trim()) else {
            continue;
        };
        let mut args = interpreter_args;
        args.push(raw.to_string());
        args.extend(req.args.iter().cloned());
        return Some((interpreter, args));
    }

    None
}

const MAX_SHELL_DEPTH: usize = 16;

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn resolve_binary_spec(
    registry: &EngineRegistry,
    native_commands: &HashMap<String, Option<NativeCommandHandler>>,
    cmd_name: &str,
) -> Option<BinarySpec> {
    if let Some(override_spec) = native_commands.get(cmd_name) {
        return override_spec.as_ref().map(|handler| BinarySpec::NativeCommand {
            handler: Arc::clone(handler),
            name: cmd_name.to_string(),
        });
    }
    registry.get(cmd_name)
}

async fn run_which_builtin(
    registry: &EngineRegistry,
    native_commands: &HashMap<String, Option<NativeCommandHandler>>,
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut show_all = false;
    let mut silent = false;
    let mut targets: Vec<String> = Vec::new();
    let mut end_opts = false;

    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'a' => show_all = true,
                    's' => silent = true,
                    other => {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("which: illegal option -- {other}\n").as_bytes(),
                            )
                            .await;
                        return 2;
                    }
                }
            }
            continue;
        }
        targets.push(a.clone());
    }

    if targets.is_empty() {
        return 1;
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
            let ok = ctx
                .vfs
                .lock()
                .unwrap()
                .stat(&full)
                .is_ok_and(|st| {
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
                    (norm.clone(), dir.trim_end_matches('/').to_string())
                } else {
                    let joined = join_path(&[&ctx.cwd, dir]).unwrap_or_else(|_| dir.to_string());
                    (joined, dir.trim_end_matches('/').to_string())
                };
                let cand_vfs = join_path(&[&dir_vfs, cmd]).unwrap_or_else(|_| format!("{dir_vfs}/{cmd}"));
                let ok = ctx
                    .vfs
                    .lock()
                    .unwrap()
                    .stat(&cand_vfs)
                    .is_ok_and(|st| {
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
            if matches.is_empty() && resolve_binary_spec(registry, native_commands, cmd).is_some() {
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
    if all_found { 0 } else { 1 }
}

#[allow(clippy::too_many_arguments)]
async fn run_shell_builtin(
    registry: &Arc<EngineRegistry>,
    brush_pre: &Arc<CommandPre<BrushState>>,
    host_handler: &Option<HostCommandHandler>,
    native_commands: &Arc<HashMap<String, Option<NativeCommandHandler>>>,
    depth: usize,
    ctx: &ChildRunContext,
    cmd_name: &str,
    args: &[String],
    stdin_pipe: BytePipe,
    stdout_pipe: BytePipe,
    stderr_pipe: BytePipe,
    extra_fds: BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    if depth >= MAX_SHELL_DEPTH {
        let _ = stderr_pipe
            .write_all_async(format!("{cmd_name}: maximum shell nesting depth exceeded\n").as_bytes())
            .await;
        return 126;
    }

    let mut dash_c = false;
    let mut dash_s = false;
    let mut set_lines: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            i += 1;
            break;
        }
        if a == "--version" {
            let _ = stdout_pipe
                .write_all_async(b"GNU bash, version 5.2.0(1)-release (nanocell-brush)\n")
                .await;
            return 0;
        }
        if a == "--norc" || a == "--noprofile" || a == "--login" || a == "--posix" {
            i += 1;
            continue;
        }
        if a == "--verbose" {
            set_lines.push("set -v".to_string());
            i += 1;
            continue;
        }
        if a == "--rcfile" || a == "--init-file" {
            i += 2;
            continue;
        }
        if a == "-" {
            i += 1;
            break;
        }
        if (a.starts_with('-') || a.starts_with('+')) && a.len() > 1 {
            let sign = a.as_bytes()[0] as char;
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                let ch = chars[j];
                match ch {
                    'c' if sign == '-' => dash_c = true,
                    's' if sign == '-' => dash_s = true,
                    'e' | 'u' | 'x' | 'f' | 'a' | 'v' | 'n' => {
                        set_lines.push(format!("set {sign}{ch}"));
                    }
                    'l' | 'p' | 'i' => {}
                    'o' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let opt_name = if !rest.is_empty() {
                            rest
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i].clone()
                        } else {
                            let _ = stderr_pipe
                                .write_all_async(
                                    format!("{cmd_name}: {sign}o: option requires an argument\n")
                                        .as_bytes(),
                                )
                                .await;
                            return 2;
                        };
                        if opt_name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                        {
                            set_lines.push(format!("set {sign}o {opt_name}"));
                        }
                        break;
                    }
                    other => {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("{cmd_name}: {sign}{other}: invalid option\n").as_bytes(),
                            )
                            .await;
                        return 2;
                    }
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        break;
    }

    let remaining = &args[i..];
    let (raw_script, pos_args, child_stdin): (String, Vec<String>, BytePipe) = if dash_c {
        let Some(cmd_str) = remaining.first() else {
            let _ = stderr_pipe
                .write_all_async(format!("{cmd_name}: -c: option requires an argument\n").as_bytes())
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
        let read_res = ctx.vfs.lock().unwrap().read_file(&full);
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
    let mut effective_script = String::new();
    if cwd != "/" {
        effective_script.push_str(&format!("cd {} || exit $?\n", shell_single_quote(&cwd)));
    }
    for sl in &set_lines {
        effective_script.push_str(sl);
        effective_script.push('\n');
    }
    if !pos_args.is_empty() {
        effective_script.push_str("set --");
        for p in &pos_args {
            effective_script.push(' ');
            effective_script.push_str(&shell_single_quote(p));
        }
        effective_script.push('\n');
    }
    effective_script.push_str(clean_script);

    let mut builder = WasiCtx::builder();
    builder
        .args(&["brush", "-c", &effective_script])
        .envs(&ctx.env)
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

    let fs_state = NanocellFsState::new(
        Arc::clone(&ctx.vfs),
        Arc::clone(&ctx.devices),
        dev_io,
        ctx.device_policy.clone(),
        "/".to_string(),
        ctx.env.clone(),
        ctx.max_open_handles,
    );

    let (notifier, progress_rx) = ProgressNotifier::new();
    let state = BrushState {
        wasi: builder.build(),
        table: ResourceTable::new(),
        fs: fs_state,
        limits: StoreLimitsBuilder::new()
            .memory_size(ctx.memory_limit_bytes)
            .instances(64)
            .tables(64)
            .build(),
        registry: Arc::clone(registry),
        brush_pre: Arc::clone(brush_pre),
        shell_depth: depth + 1,
        host_handler: host_handler.clone(),
        native_commands: Arc::clone(native_commands),
        network_policy: Arc::clone(&ctx.network_policy),
        network_blocks: Arc::clone(&ctx.network_blocks),
        max_output_bytes: ctx.max_output_bytes,
        memory_limit_bytes: ctx.memory_limit_bytes,
        deadline: ctx.deadline,
        notifier,
        progress_rx,
        child_abort_handles: Vec::new(),
        host_pipes: Arc::new(Mutex::new(HostPipeTable::default())),
    };

    let mut store = Store::new(&ctx.engine, state);
    store.limiter(|s| &mut s.limits);
    store.epoch_deadline_async_yield_and_update(1);

    match brush_pre.instantiate_async(&mut store).await {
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

#[allow(clippy::too_many_arguments)]
async fn run_env_builtin(
    registry: &Arc<EngineRegistry>,
    brush_pre: &Arc<CommandPre<BrushState>>,
    host_handler: &Option<HostCommandHandler>,
    native_commands: &Arc<HashMap<String, Option<NativeCommandHandler>>>,
    shell_depth: usize,
    mut ctx: ChildRunContext,
    args: &[String],
    has_stdin: bool,
    stdin_pipe: BytePipe,
    stdout_pipe: BytePipe,
    stderr_pipe: BytePipe,
    extra_fds: BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let mut env_map: BTreeMap<String, String> = ctx.env.iter().cloned().collect();
    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && (a == "-" || a == "-i" || a == "--ignore-environment") {
            env_map.clear();
            i += 1;
            continue;
        }
        if !end_opts && (a == "-u" || a == "--unset") && i + 1 < args.len() {
            i += 1;
            env_map.remove(&args[i]);
            i += 1;
            continue;
        }
        if !end_opts && let Some(name) = a.strip_prefix("--unset=") {
            env_map.remove(name);
            i += 1;
            continue;
        }
        if !end_opts && let Some(name) = a.strip_prefix("-u") && !name.is_empty() {
            env_map.remove(name);
            i += 1;
            continue;
        }
        if let Some((k, v)) = a.split_once('=') {
            if !k.is_empty() {
                env_map.insert(k.to_string(), v.to_string());
                i += 1;
                continue;
            }
        }
        break;
    }

    if i >= args.len() {
        let mut out = String::new();
        for (k, v) in &env_map {
            out.push_str(k);
            out.push('=');
            out.push_str(v);
            out.push('\n');
        }
        if !out.is_empty() {
            let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
        }
        return 0;
    }

    let sub_cmd = args[i].rsplit('/').next().unwrap_or(&args[i]);
    let sub_args = &args[i + 1..];
    ctx.env = env_map.into_iter().collect();

    match resolve_binary_spec(registry, native_commands, sub_cmd) {
        Some(BinarySpec::Direct {
            pre, argv_prefix, ..
        }) => {
            let resolved = match pre.resolve().await {
                Ok(p) => p,
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("nanocell: load component error: {e}\n").as_bytes())
                        .await;
                    return 126;
                }
            };
            let mut full_args = Vec::with_capacity(argv_prefix.len() + sub_args.len());
            full_args.extend(argv_prefix);
            full_args.extend(sub_args.iter().cloned());
            run_child_component(
                &resolved,
                &ctx,
                &full_args,
                stdin_pipe,
                stdout_pipe,
                stderr_pipe,
                extra_fds,
            )
            .await
        }
        Some(BinarySpec::GrepAdapter { rg_pre }) => {
            let resolved = match rg_pre.resolve().await {
                Ok(p) => p,
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("nanocell: load component error: {e}\n").as_bytes())
                        .await;
                    return 126;
                }
            };
            run_grep_adapter(
                &resolved,
                &ctx,
                sub_args,
                has_stdin,
                stdin_pipe,
                stdout_pipe,
                stderr_pipe,
                extra_fds,
            )
            .await
        }
        Some(BinarySpec::NativeBuiltin(kind)) => {
            run_native_builtin(
                kind,
                &ctx,
                sub_args,
                stdin_pipe,
                stdout_pipe,
                stderr_pipe,
                extra_fds,
            )
            .await
        }
        Some(BinarySpec::NativeCommand { handler, .. }) => {
            handler(NativeCommandInvocation {
                command: sub_cmd.to_string(),
                args: sub_args.to_vec(),
                ctx,
                stdin: stdin_pipe,
                stdout: stdout_pipe,
                stderr: stderr_pipe,
                extra_fds,
            })
            .await
        }
        Some(BinarySpec::WhichBuiltin) => {
            run_which_builtin(registry, native_commands, &ctx, sub_args, &stdout_pipe, &stderr_pipe)
                .await
        }
        Some(BinarySpec::ShellBuiltin) => {
            run_shell_builtin(
                registry,
                brush_pre,
                host_handler,
                native_commands,
                shell_depth,
                &ctx,
                sub_cmd,
                sub_args,
                stdin_pipe,
                stdout_pipe,
                stderr_pipe,
                extra_fds,
            )
            .await
        }
        _ => {
            if let Some(handler) = host_handler {
                let stdin_bytes = stdin_pipe.drain_all_async().await;
                let host_req = HostCommandRequest {
                    command: sub_cmd.to_string(),
                    args: sub_args.to_vec(),
                    env: ctx.env.clone(),
                    cwd: ctx.cwd.clone(),
                    stdin: stdin_bytes,
                };
                match handler(host_req).await {
                    Some(resp) => {
                        if !resp.stdout.is_empty() {
                            let _ = stdout_pipe.write_all_async(&resp.stdout).await;
                        }
                        if !resp.stderr.is_empty() {
                            let _ = stderr_pipe.write_all_async(&resp.stderr).await;
                        }
                        resp.exit_code
                    }
                    None => {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("env: '{sub_cmd}': No such file or directory\n").as_bytes(),
                            )
                            .await;
                        127
                    }
                }
            } else {
                let _ = stderr_pipe
                    .write_all_async(
                        format!("env: '{sub_cmd}': No such file or directory\n").as_bytes(),
                    )
                    .await;
                127
            }
        }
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

fn parse_xargs_delim_items(input: &[u8], delim: u8) -> Vec<String> {
    if input.is_empty() {
        return Vec::new();
    }
    let trimmed = if input.last() == Some(&delim) {
        &input[..input.len() - 1]
    } else {
        input
    };
    trimmed
        .split(|&b| b == delim)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn parse_xargs_line_items(input: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(input);
    text.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .map(|line| line.trim_start_matches([' ', '\t']))
        .filter(|line| !line.is_empty())
        .map(ToString::to_string)
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn run_xargs_invocation(
    registry: &Arc<EngineRegistry>,
    brush_pre: &Arc<CommandPre<BrushState>>,
    host_handler: &Option<HostCommandHandler>,
    native_commands: &Arc<HashMap<String, Option<NativeCommandHandler>>>,
    shell_depth: usize,
    ctx: &ChildRunContext,
    cmd_name: &str,
    sub_args: &[String],
    stdout_pipe: BytePipe,
    stderr_pipe: BytePipe,
) -> i32 {
    let empty_stdin = BytePipe::from_bytes(&[]);
    let extra_fds = BTreeMap::new();

    match resolve_binary_spec(registry, native_commands, cmd_name) {
        Some(BinarySpec::Direct {
            pre, argv_prefix, ..
        }) => match pre.resolve().await {
            Ok(resolved) => {
                let mut full_args = Vec::with_capacity(argv_prefix.len() + sub_args.len());
                full_args.extend(argv_prefix);
                full_args.extend(sub_args.iter().cloned());
                run_child_component(
                    &resolved,
                    ctx,
                    &full_args,
                    empty_stdin,
                    stdout_pipe,
                    stderr_pipe,
                    extra_fds,
                )
                .await
            }
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("xargs: load component error: {e}\n").as_bytes())
                    .await;
                126
            }
        },
        Some(BinarySpec::GrepAdapter { rg_pre }) => match rg_pre.resolve().await {
            Ok(resolved) => {
                run_grep_adapter(
                    &resolved,
                    ctx,
                    sub_args,
                    false,
                    empty_stdin,
                    stdout_pipe,
                    stderr_pipe,
                    extra_fds,
                )
                .await
            }
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("xargs: load component error: {e}\n").as_bytes())
                    .await;
                126
            }
        },
        Some(BinarySpec::RgWrapper { rg_pre }) => match rg_pre.resolve().await {
            Ok(resolved) => {
                let mut full_args = Vec::with_capacity(2 + sub_args.len());
                full_args.push("rg".to_string());
                full_args.push("--no-config".to_string());
                full_args.extend(sub_args.iter().cloned());
                run_child_component(
                    &resolved,
                    ctx,
                    &full_args,
                    empty_stdin,
                    stdout_pipe,
                    stderr_pipe,
                    extra_fds,
                )
                .await
            }
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("xargs: load component error: {e}\n").as_bytes())
                    .await;
                126
            }
        },
        Some(BinarySpec::SortWrapper { coreutils_pre }) => match coreutils_pre.resolve().await {
            Ok(resolved) => {
                let mut full_args = Vec::with_capacity(2 + sub_args.len());
                full_args.push("coreutils".to_string());
                full_args.push("sort".to_string());
                full_args.extend(sub_args.iter().cloned());
                run_child_component(
                    &resolved,
                    ctx,
                    &full_args,
                    empty_stdin,
                    stdout_pipe,
                    stderr_pipe,
                    extra_fds,
                )
                .await
            }
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("xargs: load component error: {e}\n").as_bytes())
                    .await;
                126
            }
        },
        Some(BinarySpec::EnvBuiltin) => {
            run_env_builtin(
                registry,
                brush_pre,
                host_handler,
                native_commands,
                shell_depth,
                ctx.clone(),
                sub_args,
                false,
                empty_stdin,
                stdout_pipe,
                stderr_pipe,
                extra_fds,
            )
            .await
        }
        Some(BinarySpec::WhichBuiltin) => {
            run_which_builtin(registry, native_commands, ctx, sub_args, &stdout_pipe, &stderr_pipe)
                .await
        }
        Some(BinarySpec::ShellBuiltin) => {
            run_shell_builtin(
                registry,
                brush_pre,
                host_handler,
                native_commands,
                shell_depth,
                ctx,
                cmd_name,
                sub_args,
                empty_stdin,
                stdout_pipe,
                stderr_pipe,
                extra_fds,
            )
            .await
        }
        Some(BinarySpec::NativeBuiltin(kind)) => {
            run_native_builtin(
                kind,
                ctx,
                sub_args,
                empty_stdin,
                stdout_pipe,
                stderr_pipe,
                extra_fds,
            )
            .await
        }
        Some(BinarySpec::NativeCommand { handler, .. }) => {
            handler(NativeCommandInvocation {
                command: cmd_name.to_string(),
                args: sub_args.to_vec(),
                ctx: ctx.clone(),
                stdin: empty_stdin,
                stdout: stdout_pipe,
                stderr: stderr_pipe,
                extra_fds,
            })
            .await
        }
        _ => {
            if let Some(handler) = host_handler {
                let host_req = HostCommandRequest {
                    command: cmd_name.to_string(),
                    args: sub_args.to_vec(),
                    env: ctx.env.clone(),
                    cwd: ctx.cwd.clone(),
                    stdin: Vec::new(),
                };
                match handler(host_req).await {
                    Some(resp) => {
                        if !resp.stdout.is_empty() {
                            let _ = stdout_pipe.write_all_async(&resp.stdout).await;
                        }
                        if !resp.stderr.is_empty() {
                            let _ = stderr_pipe.write_all_async(&resp.stderr).await;
                        }
                        resp.exit_code
                    }
                    None => {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("xargs: {cmd_name}: No such file or directory\n").as_bytes(),
                            )
                            .await;
                        127
                    }
                }
            } else {
                let _ = stderr_pipe
                    .write_all_async(
                        format!("xargs: {cmd_name}: No such file or directory\n").as_bytes(),
                    )
                    .await;
                127
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_xargs_builtin(
    registry: &Arc<EngineRegistry>,
    brush_pre: &Arc<CommandPre<BrushState>>,
    host_handler: &Option<HostCommandHandler>,
    native_commands: &Arc<HashMap<String, Option<NativeCommandHandler>>>,
    shell_depth: usize,
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: BytePipe,
    stdout_pipe: BytePipe,
    stderr_pipe: BytePipe,
) -> i32 {
    let mut null_delim = false;
    let mut custom_delim: Option<u8> = None;
    let mut replace_str: Option<String> = None;
    let mut max_args: Option<usize> = None;
    let mut max_lines: Option<usize> = None;
    let mut max_procs: usize = 1;
    let mut no_run_if_empty = false;
    let mut verbose = false;
    let mut eof_str: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') || a == "-" {
            break;
        }
        if a == "-0" || a == "--null" {
            null_delim = true;
            i += 1;
        } else if a == "-r" || a == "--no-run-if-empty" {
            no_run_if_empty = true;
            i += 1;
        } else if a == "-t" || a == "--verbose" {
            verbose = true;
            i += 1;
        } else if a == "-d" || a == "--delimiter" {
            if i + 1 >= args.len() {
                let _ = stderr_pipe
                    .write_all_async(b"xargs: option requires an argument -- 'd'\n")
                    .await;
                return 1;
            }
            i += 1;
            custom_delim = unescape_xargs_delim(&args[i]);
            i += 1;
        } else if let Some(val) = a.strip_prefix("--delimiter=").or_else(|| a.strip_prefix("-d")) {
            custom_delim = unescape_xargs_delim(val);
            i += 1;
        } else if a == "-I" {
            if i + 1 >= args.len() {
                let _ = stderr_pipe
                    .write_all_async(b"xargs: option requires an argument -- 'I'\n")
                    .await;
                return 1;
            }
            i += 1;
            replace_str = Some(args[i].clone());
            i += 1;
        } else if let Some(val) = a.strip_prefix("-I") {
            replace_str = Some(val.to_string());
            i += 1;
        } else if a == "--replace" {
            replace_str = Some("{}".to_string());
            i += 1;
        } else if let Some(val) = a.strip_prefix("--replace=") {
            replace_str = Some(if val.is_empty() { "{}".to_string() } else { val.to_string() });
            i += 1;
        } else if a == "-n" || a == "--max-args" {
            if i + 1 >= args.len() {
                let _ = stderr_pipe
                    .write_all_async(b"xargs: option requires an argument -- 'n'\n")
                    .await;
                return 1;
            }
            i += 1;
            match args[i].parse::<usize>() {
                Ok(n) if n > 0 => max_args = Some(n),
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(format!("xargs: invalid number for -n: '{}'\n", args[i]).as_bytes())
                        .await;
                    return 1;
                }
            }
            i += 1;
        } else if let Some(val) = a.strip_prefix("--max-args=").or_else(|| a.strip_prefix("-n")) {
            match val.parse::<usize>() {
                Ok(n) if n > 0 => max_args = Some(n),
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(format!("xargs: invalid number for -n: '{val}'\n").as_bytes())
                        .await;
                    return 1;
                }
            }
            i += 1;
        } else if a == "-L" || a == "--max-lines" {
            if i + 1 >= args.len() {
                let _ = stderr_pipe
                    .write_all_async(b"xargs: option requires an argument -- 'L'\n")
                    .await;
                return 1;
            }
            i += 1;
            match args[i].parse::<usize>() {
                Ok(n) if n > 0 => max_lines = Some(n),
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(format!("xargs: invalid number for -L: '{}'\n", args[i]).as_bytes())
                        .await;
                    return 1;
                }
            }
            i += 1;
        } else if let Some(val) = a.strip_prefix("--max-lines=").or_else(|| a.strip_prefix("-L")) {
            match val.parse::<usize>() {
                Ok(n) if n > 0 => max_lines = Some(n),
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(format!("xargs: invalid number for -L: '{val}'\n").as_bytes())
                        .await;
                    return 1;
                }
            }
            i += 1;
        } else if a == "-P" || a == "--max-procs" {
            if i + 1 >= args.len() {
                let _ = stderr_pipe
                    .write_all_async(b"xargs: option requires an argument -- 'P'\n")
                    .await;
                return 1;
            }
            i += 1;
            match args[i].parse::<usize>() {
                Ok(0) => max_procs = 16,
                Ok(n) => max_procs = n.min(64),
                Err(_) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("xargs: invalid number for -P: '{}'\n", args[i]).as_bytes())
                        .await;
                    return 1;
                }
            }
            i += 1;
        } else if let Some(val) = a.strip_prefix("--max-procs=").or_else(|| a.strip_prefix("-P")) {
            match val.parse::<usize>() {
                Ok(0) => max_procs = 16,
                Ok(n) => max_procs = n.min(64),
                Err(_) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("xargs: invalid number for -P: '{val}'\n").as_bytes())
                        .await;
                    return 1;
                }
            }
            i += 1;
        } else if a == "-E" || a == "--eof" {
            if i + 1 < args.len() {
                i += 1;
                eof_str = Some(args[i].clone());
            }
            i += 1;
        } else if let Some(val) = a.strip_prefix("-E").or_else(|| a.strip_prefix("--eof=")) {
            eof_str = Some(val.to_string());
            i += 1;
        } else {
            let _ = stderr_pipe
                .write_all_async(format!("xargs: invalid option '{a}'\n").as_bytes())
                .await;
            return 1;
        }
    }

    let (cmd_name, base_args): (String, Vec<String>) = if i < args.len() {
        let name = args[i].rsplit('/').next().unwrap_or(&args[i]).to_string();
        (name, args[i + 1..].to_vec())
    } else {
        ("echo".to_string(), Vec::new())
    };

    let stdin_bytes = stdin_pipe.drain_all_async().await;

    let mut invocations: Vec<Vec<String>> = Vec::new();
    if let Some(repl) = replace_str {
        let items = if null_delim {
            parse_xargs_delim_items(&stdin_bytes, 0)
        } else if let Some(d) = custom_delim {
            parse_xargs_delim_items(&stdin_bytes, d)
        } else {
            parse_xargs_line_items(&stdin_bytes)
        };
        for item in items {
            if let Some(eof) = &eof_str && &item == eof {
                break;
            }
            let replaced: Vec<String> = base_args
                .iter()
                .map(|arg| arg.replace(&repl, &item))
                .collect();
            invocations.push(replaced);
        }
    } else if let Some(lines_per) = max_lines {
        let lines = parse_xargs_line_items(&stdin_bytes);
        let mut batch_args: Vec<String> = Vec::new();
        let mut line_count = 0;
        for line in lines {
            if let Some(eof) = &eof_str && &line == eof {
                break;
            }
            match parse_xargs_default_items(line.as_bytes()) {
                Ok(mut toks) => batch_args.append(&mut toks),
                Err(msg) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("{msg}\n").as_bytes())
                        .await;
                    return 1;
                }
            }
            line_count += 1;
            if line_count >= lines_per {
                let mut full = base_args.clone();
                full.append(&mut batch_args);
                invocations.push(full);
                line_count = 0;
            }
        }
        if !batch_args.is_empty() {
            let mut full = base_args.clone();
            full.append(&mut batch_args);
            invocations.push(full);
        }
    } else {
        let raw_items = if null_delim {
            parse_xargs_delim_items(&stdin_bytes, 0)
        } else if let Some(d) = custom_delim {
            parse_xargs_delim_items(&stdin_bytes, d)
        } else {
            match parse_xargs_default_items(&stdin_bytes) {
                Ok(v) => v,
                Err(msg) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("{msg}\n").as_bytes())
                        .await;
                    return 1;
                }
            }
        };

        let mut items = Vec::with_capacity(raw_items.len());
        for item in raw_items {
            if let Some(eof) = &eof_str && &item == eof {
                break;
            }
            items.push(item);
        }

        if items.is_empty() {
            if !no_run_if_empty {
                invocations.push(base_args.clone());
            }
        } else {
            let chunk_size = max_args.unwrap_or(4096);
            for chunk in items.chunks(chunk_size) {
                let mut full = Vec::with_capacity(base_args.len() + chunk.len());
                full.extend(base_args.iter().cloned());
                full.extend(chunk.iter().cloned());
                invocations.push(full);
            }
        }
    }

    if invocations.is_empty() {
        return 0;
    }

    if max_procs <= 1 || invocations.len() == 1 {
        let mut final_code = 0;
        for inv_args in invocations {
            if verbose {
                let line = if inv_args.is_empty() {
                    format!("{cmd_name}\n")
                } else {
                    format!("{cmd_name} {}\n", inv_args.join(" "))
                };
                let _ = stderr_pipe.write_all_async(line.as_bytes()).await;
            }
            let code = run_xargs_invocation(
                registry,
                brush_pre,
                host_handler,
                native_commands,
                shell_depth,
                ctx,
                &cmd_name,
                &inv_args,
                stdout_pipe.clone(),
                stderr_pipe.clone(),
            )
            .await;
            if code == 127 || code == 126 {
                return code;
            }
            if code == 255 {
                return 124;
            }
            if code != 0 {
                final_code = 123;
            }
        }
        return final_code;
    }

    // Parallel execution (`-P N`): bound concurrency with Semaphore and flush outputs atomically
    let sem = Arc::new(tokio::sync::Semaphore::new(max_procs));
    let mut join_set = tokio::task::JoinSet::new();
    for inv_args in invocations {
        let permit = sem.clone().acquire_owned().await.unwrap();
        let reg = Arc::clone(registry);
        let bp = Arc::clone(brush_pre);
        let hh = host_handler.clone();
        let nc = Arc::clone(native_commands);
        let c = ctx.clone();
        let cmd = cmd_name.clone();
        let out_pipe = stdout_pipe.clone();
        let err_pipe = stderr_pipe.clone();
        join_set.spawn(async move {
            let _permit = permit;
            if verbose {
                let line = if inv_args.is_empty() {
                    format!("{cmd}\n")
                } else {
                    format!("{cmd} {}\n", inv_args.join(" "))
                };
                let _ = err_pipe.write_all_async(line.as_bytes()).await;
            }
            let cap_out = BytePipe::new(None);
            let cap_err = BytePipe::new(None);
            let cap_out_r = cap_out.clone();
            let cap_err_r = cap_err.clone();
            let out_drain = tokio::spawn(async move { cap_out_r.drain_all_async().await });
            let err_drain = tokio::spawn(async move { cap_err_r.drain_all_async().await });
            let code = run_xargs_invocation(
                &reg,
                &bp,
                &hh,
                &nc,
                shell_depth,
                &c,
                &cmd,
                &inv_args,
                cap_out.clone(),
                cap_err.clone(),
            )
            .await;
            cap_out.close_write();
            cap_err.close_write();
            let ob = out_drain.await.unwrap_or_default();
            let eb = err_drain.await.unwrap_or_default();
            if !ob.is_empty() {
                let _ = out_pipe.write_all_async(&ob).await;
            }
            if !eb.is_empty() {
                let _ = err_pipe.write_all_async(&eb).await;
            }
            code
        });
    }

    let mut final_code = 0;
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(127) => final_code = 127,
            Ok(126) if final_code != 127 => final_code = 126,
            Ok(255) if final_code < 124 => final_code = 124,
            Ok(c) if c != 0 && final_code == 0 => final_code = 123,
            Ok(_) => {}
            Err(_) if final_code == 0 => final_code = 123,
            Err(_) => {}
        }
    }
    final_code
}

impl process::Host for BrushState {
    fn spawn(&mut self, mut req: SpawnRequest) -> wasmtime::Result<Result<Resource<HostChild>, String>> {
        let mut cmd_name = resolve_command_name(&req).to_string();
        let binary_spec;
        if let Some((interpreter, args)) = resolve_shebang_program(&self.fs.vfs, &req) {
            cmd_name = interpreter;
            req.args = args;
            binary_spec = resolve_binary_spec(&self.registry, &self.native_commands, &cmd_name);
        } else {
            binary_spec = resolve_binary_spec(&self.registry, &self.native_commands, &cmd_name);
        }

        if binary_spec.is_none() && self.host_handler.is_none() {
            return Ok(Err(format!("ENOENT: command not found: {cmd_name}")));
        }

        let mut close_guards: Vec<ChildPipeClose> = Vec::with_capacity(4 + req.extra_fds.len() + req.extra_fd_pipes.len());

        let (stdin_for_task, stdin_parent) = if let Some(pid) = req.stdin_pipe {
            let Some((pipe, guard)) = HostPipeTable::attach_child_end(&self.host_pipes, pid, false) else {
                return Ok(Err(format!("EBADF: invalid host stdin pipe {pid}")));
            };
            close_guards.push(ChildPipeClose::Spliced(guard));
            (pipe, None)
        } else {
            let pipe = BytePipe::new(Some(self.notifier.clone()));
            if !req.has_stdin {
                pipe.close_write();
            }
            close_guards.push(ChildPipeClose::Direct {
                pipe: pipe.clone(),
                is_write: false,
            });
            (pipe.clone(), Some(pipe))
        };

        let stdout_was_spliced = req.stdout_pipe.is_some();
        let (stdout_for_task, stdout_parent) = if let Some(pid) = req.stdout_pipe {
            let Some((pipe, guard)) = HostPipeTable::attach_child_end(&self.host_pipes, pid, true) else {
                return Ok(Err(format!("EBADF: invalid host stdout pipe {pid}")));
            };
            close_guards.push(ChildPipeClose::Spliced(guard));
            (pipe, None)
        } else {
            let pipe = BytePipe::new(Some(self.notifier.clone()));
            close_guards.push(ChildPipeClose::Direct {
                pipe: pipe.clone(),
                is_write: true,
            });
            (pipe.clone(), Some(pipe))
        };

        let (stderr_for_task, stderr_parent) = if let Some(pid) = req.stderr_pipe {
            let Some((pipe, guard)) = HostPipeTable::attach_child_end(&self.host_pipes, pid, true) else {
                return Ok(Err(format!("EBADF: invalid host stderr pipe {pid}")));
            };
            close_guards.push(ChildPipeClose::Spliced(guard));
            (pipe, None)
        } else {
            let pipe = BytePipe::new(Some(self.notifier.clone()));
            close_guards.push(ChildPipeClose::Direct {
                pipe: pipe.clone(),
                is_write: true,
            });
            (pipe.clone(), Some(pipe))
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

        let exit_code = Arc::new(Mutex::new(None));
        let exit_code_task = Arc::clone(&exit_code);
        let notifier = self.notifier.clone();

        let cwd = if req.cwd.is_empty() {
            "/".to_string()
        } else {
            req.cwd.clone()
        };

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
                env: req.env.clone(),
                max_open_handles: self.fs.max_open_handles,
                max_output_bytes: self.max_output_bytes,
                memory_limit_bytes: self.memory_limit_bytes,
                deadline: self.deadline,
                network_policy: Arc::clone(&self.network_policy),
                network_blocks: Arc::clone(&self.network_blocks),
            };
            let req_args = req.args.clone();
            let has_stdin = req.has_stdin;
            let registry_for_task = Arc::clone(&self.registry);
            let brush_pre_for_task = Arc::clone(&self.brush_pre);
            let shell_depth = self.shell_depth;
            let host_handler_for_task = self.host_handler.clone();
            let native_commands_for_task = Arc::clone(&self.native_commands);
            let cmd_name_for_task = cmd_name.clone();

            tokio::spawn(async move {
                let code = match spec {
                    BinarySpec::Direct {
                        pre, argv_prefix, ..
                    } => {
                        match pre.resolve().await {
                            Ok(resolved) => {
                                let mut full_args = Vec::with_capacity(argv_prefix.len() + req_args.len());
                                full_args.extend(argv_prefix);
                                full_args.extend(req_args);
                                run_child_component(
                                    &resolved,
                                    &child_ctx,
                                    &full_args,
                                    stdin_for_task.clone(),
                                    stdout_for_task.clone(),
                                    stderr_for_task.clone(),
                                    extra_fds_child,
                                )
                                .await
                            }
                            Err(e) => {
                                let _ = stderr_for_task
                                    .write_all_async(
                                        format!("nanocell: load component error: {e}\n").as_bytes(),
                                    )
                                    .await;
                                126
                            }
                        }
                    }
                    BinarySpec::GrepAdapter { rg_pre } => match rg_pre.resolve().await {
                        Ok(resolved) => {
                            run_grep_adapter(
                                &resolved,
                                &child_ctx,
                                &req_args,
                                has_stdin,
                                stdin_for_task.clone(),
                                stdout_for_task.clone(),
                                stderr_for_task.clone(),
                                extra_fds_child,
                            )
                            .await
                        }
                        Err(e) => {
                            let _ = stderr_for_task
                                .write_all_async(
                                    format!("nanocell: load component error: {e}\n").as_bytes(),
                                )
                                .await;
                            126
                        }
                    },
                    BinarySpec::RgWrapper { rg_pre } => match rg_pre.resolve().await {
                        Ok(resolved) => {
                            let mut full_args = Vec::with_capacity(2 + req_args.len());
                            full_args.push("rg".to_string());
                            full_args.push("--no-config".to_string());
                            full_args.extend(req_args);
                            let cap_stderr = BytePipe::new(None);
                            let cap_stderr_drain = cap_stderr.clone();
                            let drain_handle = tokio::spawn(async move {
                                cap_stderr_drain.drain_all_async().await
                            });
                            let raw_code = run_child_component(
                                &resolved,
                                &child_ctx,
                                &full_args,
                                stdin_for_task.clone(),
                                stdout_for_task.clone(),
                                cap_stderr.clone(),
                                extra_fds_child,
                            )
                            .await;
                            cap_stderr.close_write();
                            let err_bytes = drain_handle.await.unwrap_or_default();
                            if !err_bytes.is_empty() {
                                let _ = stderr_for_task.write_all_async(&err_bytes).await;
                            }
                            if raw_code == 1 && !err_bytes.is_empty() {
                                2
                            } else {
                                raw_code
                            }
                        }
                        Err(e) => {
                            let _ = stderr_for_task
                                .write_all_async(
                                    format!("nanocell: load component error: {e}\n").as_bytes(),
                                )
                                .await;
                            126
                        }
                    },
                    BinarySpec::SortWrapper { coreutils_pre } => {
                        match coreutils_pre.resolve().await {
                            Ok(resolved) => {
                                let mut full_args = Vec::with_capacity(2 + req_args.len());
                                full_args.push("coreutils".to_string());
                                full_args.push("sort".to_string());
                                full_args.extend(req_args.iter().cloned());
                                let is_check = req_args.iter().any(|a| {
                                    a == "-c"
                                        || a == "-C"
                                        || a == "--check"
                                        || a.starts_with("--check=")
                                        || (a.starts_with('-')
                                            && !a.starts_with("--")
                                            && (a.contains('c') || a.contains('C')))
                                });
                                if !is_check {
                                    run_child_component(
                                        &resolved,
                                        &child_ctx,
                                        &full_args,
                                        stdin_for_task.clone(),
                                        stdout_for_task.clone(),
                                        stderr_for_task.clone(),
                                        extra_fds_child,
                                    )
                                    .await
                                } else {
                                    let cap_stderr = BytePipe::new(None);
                                    let cap_stderr_drain = cap_stderr.clone();
                                    let drain_handle = tokio::spawn(async move {
                                        cap_stderr_drain.drain_all_async().await
                                    });
                                    let code = run_child_component(
                                        &resolved,
                                        &child_ctx,
                                        &full_args,
                                        stdin_for_task.clone(),
                                        stdout_for_task.clone(),
                                        cap_stderr.clone(),
                                        extra_fds_child,
                                    )
                                    .await;
                                    cap_stderr.close_write();
                                    let err_bytes = drain_handle.await.unwrap_or_default();
                                    if code != 0
                                        && String::from_utf8_lossy(&err_bytes)
                                            .contains("sort-error-disorder")
                                    {
                                        if let Some(msg) = format_sort_disorder(&child_ctx, &req_args)
                                        {
                                            let _ = stderr_for_task
                                                .write_all_async(msg.as_bytes())
                                                .await;
                                        } else if !err_bytes.is_empty() {
                                            let _ = stderr_for_task
                                                .write_all_async(&err_bytes)
                                                .await;
                                        }
                                    } else if !err_bytes.is_empty() {
                                        let _ = stderr_for_task.write_all_async(&err_bytes).await;
                                    }
                                    code
                                }
                            }
                            Err(e) => {
                                let _ = stderr_for_task
                                    .write_all_async(
                                        format!("nanocell: load component error: {e}\n").as_bytes(),
                                    )
                                    .await;
                                126
                            }
                        }
                    }
                    BinarySpec::EnvBuiltin => {
                        run_env_builtin(
                            &registry_for_task,
                            &brush_pre_for_task,
                            &host_handler_for_task,
                            &native_commands_for_task,
                            shell_depth,
                            child_ctx,
                            &req_args,
                            has_stdin,
                            stdin_for_task.clone(),
                            stdout_for_task.clone(),
                            stderr_for_task.clone(),
                            extra_fds_child,
                        )
                        .await
                    }
                    BinarySpec::XargsBuiltin => {
                        run_xargs_builtin(
                            &registry_for_task,
                            &brush_pre_for_task,
                            &host_handler_for_task,
                            &native_commands_for_task,
                            shell_depth,
                            &child_ctx,
                            &req_args,
                            stdin_for_task.clone(),
                            stdout_for_task.clone(),
                            stderr_for_task.clone(),
                        )
                        .await
                    }
                    BinarySpec::WhichBuiltin => {
                        run_which_builtin(
                            &registry_for_task,
                            &native_commands_for_task,
                            &child_ctx,
                            &req_args,
                            &stdout_for_task,
                            &stderr_for_task,
                        )
                        .await
                    }
                    BinarySpec::ShellBuiltin => {
                        run_shell_builtin(
                            &registry_for_task,
                            &brush_pre_for_task,
                            &host_handler_for_task,
                            &native_commands_for_task,
                            shell_depth,
                            &child_ctx,
                            &cmd_name_for_task,
                            &req_args,
                            stdin_for_task.clone(),
                            stdout_for_task.clone(),
                            stderr_for_task.clone(),
                            extra_fds_child,
                        )
                        .await
                    }
                    BinarySpec::NativeBuiltin(kind) => {
                        run_native_builtin(
                            kind,
                            &child_ctx,
                            &req_args,
                            stdin_for_task.clone(),
                            stdout_for_task.clone(),
                            stderr_for_task.clone(),
                            extra_fds_child,
                        )
                        .await
                    }
                    BinarySpec::NativeCommand { handler, .. } => {
                        handler(NativeCommandInvocation {
                            command: cmd_name_for_task,
                            args: req_args,
                            ctx: child_ctx,
                            stdin: stdin_for_task.clone(),
                            stdout: stdout_for_task.clone(),
                            stderr: stderr_for_task.clone(),
                            extra_fds: extra_fds_child,
                        })
                        .await
                    }
                };

                let code = if stdout_was_spliced && code != 0 && stdout_for_task.had_broken_pipe() {
                    141
                } else {
                    code
                };
                drop(close_guards);
                *exit_code_task.lock().unwrap() = Some(code);
                notifier.bump();
            })
        } else {
            // Fallback to host command bus callback (e.g. JS `node`, `qjs`, custom tools)
            let handler = self.host_handler.clone().unwrap();
            let req_args = req.args.clone();
            let req_env = req.env.clone();
            let cmd = cmd_name.clone();

            tokio::spawn(async move {
                let stdin_bytes = stdin_for_task.drain_all_async().await;
                let host_req = HostCommandRequest {
                    command: cmd.clone(),
                    args: req_args,
                    env: req_env,
                    cwd,
                    stdin: stdin_bytes,
                };
                let code = match handler(host_req).await {
                    Some(resp) => {
                        if !resp.stdout.is_empty() {
                            let _ = stdout_for_task.write_all_async(&resp.stdout).await;
                        }
                        if !resp.stderr.is_empty() {
                            let _ = stderr_for_task.write_all_async(&resp.stderr).await;
                        }
                        resp.exit_code
                    }
                    None => {
                        let _ = stderr_for_task
                            .write_all_async(format!("{cmd}: command not found\n").as_bytes())
                            .await;
                        127
                    }
                };

                drop(close_guards);
                *exit_code_task.lock().unwrap() = Some(code);
                notifier.bump();
            })
        };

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
        let id = self
            .host_pipes
            .lock()
            .unwrap()
            .create(self.notifier.clone());
        Ok(id)
    }

    fn pipe_write(&mut self, id: u32, chunk: Vec<u8>) -> wasmtime::Result<Result<(), String>> {
        let pipe = {
            let t = self.host_pipes.lock().unwrap();
            t.pipes.get(&id).map(|e| e.pipe.clone())
        };
        let Some(pipe) = pipe else {
            return Ok(Err("EPIPE: broken pipe".to_string()));
        };
        Ok(pipe.try_write_guest_pipe(&chunk))
    }

    fn pipe_try_read(&mut self, id: u32, max_bytes: u32) -> wasmtime::Result<ReadResult> {
        let pipe = {
            let t = self.host_pipes.lock().unwrap();
            t.pipes.get(&id).map(|e| e.pipe.clone())
        };
        let Some(pipe) = pipe else {
            return Ok(ReadResult::Eof);
        };
        Ok(match pipe.try_read_chunk(max_bytes as usize) {
            PipeReadState::Data(d) => ReadResult::Data(d),
            PipeReadState::Pending => ReadResult::Pending,
            PipeReadState::Eof => ReadResult::Eof,
        })
    }

    fn pipe_close_read(&mut self, id: u32) -> wasmtime::Result<()> {
        let mut t = self.host_pipes.lock().unwrap();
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
        let mut t = self.host_pipes.lock().unwrap();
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
        let mut rx = store.with(|mut view| view.get().progress_rx.clone());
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
        let Some(p) = &child.stdout else {
            return Ok(ReadResult::Eof);
        };
        Ok(match p.try_read_chunk(max_bytes as usize) {
            PipeReadState::Data(d) => ReadResult::Data(d),
            PipeReadState::Pending => ReadResult::Pending,
            PipeReadState::Eof => ReadResult::Eof,
        })
    }

    fn try_read_stderr(
        &mut self,
        self_: Resource<HostChild>,
        max_bytes: u32,
    ) -> wasmtime::Result<ReadResult> {
        let child = self.table.get(&self_)?;
        let Some(p) = &child.stderr else {
            return Ok(ReadResult::Eof);
        };
        Ok(match p.try_read_chunk(max_bytes as usize) {
            PipeReadState::Data(d) => ReadResult::Data(d),
            PipeReadState::Pending => ReadResult::Pending,
            PipeReadState::Eof => ReadResult::Eof,
        })
    }

    fn try_read_fd(
        &mut self,
        self_: Resource<HostChild>,
        fd: u32,
        max_bytes: u32,
    ) -> wasmtime::Result<ReadResult> {
        let child = self.table.get(&self_)?;
        match child.extra_fds.get(&fd) {
            Some((pipe, FdMode::Write)) => {
                Ok(match pipe.try_read_chunk(max_bytes as usize) {
                    PipeReadState::Data(d) => ReadResult::Data(d),
                    PipeReadState::Pending => ReadResult::Pending,
                    PipeReadState::Eof => ReadResult::Eof,
                })
            }
            _ => Ok(ReadResult::Eof),
        }
    }

    fn try_wait(&mut self, self_: Resource<HostChild>) -> wasmtime::Result<Option<i32>> {
        let child = self.table.get(&self_)?;
        let code = *child.exit_code.lock().unwrap();
        Ok(code)
    }

    fn drop(&mut self, rep: Resource<HostChild>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep)?;
        Ok(())
    }
}
