use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use nanocell_vfs::VirtualDeviceRegistry;
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinHandle};
use wasmtime::component::{Accessor, HasData, Linker, Resource, ResourceTable};
use wasmtime::StoreLimits;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use crate::builtins::{format_sort_disorder, run_native_builtin};
use crate::fs_p3::{HasNanocellFs, NanocellFsState, NanocellFsView};
use crate::grep_adapter::run_grep_adapter;
use crate::pipes::{BytePipe, PipeReadState, ProgressNotifier};
use crate::registry::{
    BinarySpec, ChildRunContext, EngineRegistry, HostCommandHandler, HostCommandRequest,
    run_child_component,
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
    pub host_handler: Option<HostCommandHandler>,
    pub memory_limit_bytes: usize,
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

async fn run_env_builtin(
    registry: &EngineRegistry,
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

    match registry.get(sub_cmd) {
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
        _ => {
            let _ = stderr_pipe
                .write_all_async(format!("env: '{sub_cmd}': No such file or directory\n").as_bytes())
                .await;
            127
        }
    }
}

impl process::Host for BrushState {
    fn spawn(&mut self, req: SpawnRequest) -> wasmtime::Result<Result<Resource<HostChild>, String>> {
        let cmd_name = resolve_command_name(&req).to_string();
        let binary_spec = self.registry.get(&cmd_name);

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
                memory_limit_bytes: self.memory_limit_bytes,
            };
            let req_args = req.args.clone();
            let has_stdin = req.has_stdin;
            let registry_for_task = Arc::clone(&self.registry);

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
        loop {
            let cur = *rx.borrow_and_update();
            if cur > since_seq {
                return Ok(cur);
            }
            if rx.changed().await.is_err() {
                return Ok(cur);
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
