wit_bindgen::generate!({
    path: "wit",
    world: "nanocell-brush",
});

use std::collections::HashSet;
use std::io::{ErrorKind, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use brush_builtins::{BuiltinSet, ShellBuilderExt};
use brush_core::{
    ExecutionResult, Shell,
    extensions::{DefaultErrorFormatter, ProcessLauncher, ShellExtensionsImpl, TaskSpawner},
    openfiles::OpenFile,
    processes::{ChildProcess, LaunchRequest},
    sys::pipes::{HostPipeOps, set_host_pipe_ops},
    tasks::TaskHandle,
};

use nanocell::host::process::{self, Child, FdMode, ReadResult, SpawnRequest};

struct WitHostPipeOps;

impl HostPipeOps for WitHostPipeOps {
    fn create_pipe(&self) -> u32 {
        process::create_pipe()
    }

    fn write(&self, id: u32, chunk: &[u8]) -> std::io::Result<()> {
        match process::pipe_write(id, chunk) {
            Ok(()) => {
                mark_progress();
                Ok(())
            }
            Err(msg) if msg.starts_with("EPIPE") => Err(ErrorKind::BrokenPipe.into()),
            Err(msg) if msg.starts_with("ENOMEM") => {
                Err(std::io::Error::new(ErrorKind::OutOfMemory, msg))
            }
            Err(msg) => Err(std::io::Error::other(msg)),
        }
    }

    fn try_read(&self, id: u32, max_bytes: usize) -> std::io::Result<Option<Vec<u8>>> {
        let cap = max_bytes.min(u32::MAX as usize) as u32;
        match process::pipe_try_read(id, cap) {
            ReadResult::Data(d) => {
                mark_progress();
                Ok(Some(d))
            }
            ReadResult::Eof => {
                mark_progress();
                Ok(None)
            }
            ReadResult::Pending => Err(std::io::Error::new(
                ErrorKind::WouldBlock,
                "host pipe pending",
            )),
        }
    }

    fn close_read(&self, id: u32) {
        process::pipe_close_read(id);
        mark_progress();
    }

    fn close_write(&self, id: u32) {
        process::pipe_close_write(id);
        mark_progress();
    }
}

static WIT_HOST_PIPE_OPS: WitHostPipeOps = WitHostPipeOps;

fn host_pipe_id_for(file: Option<&OpenFile>, expect_writer: bool) -> Option<u32> {
    match file {
        Some(OpenFile::Stream(s)) => match s.host_pipe_info() {
            Some((id, is_writer)) if is_writer == expect_writer => Some(id),
            _ => None,
        },
        _ => None,
    }
}

const IO_CHUNK_BYTES: usize = 64 * 1024;

/// Coordinates cooperative N-stage pipelines on single-threaded tokio with host-side
/// WASI 0.3 `wait-progress`: tracks the set of *distinct* idle task IDs so one task
/// polling twice can never suspend the runtime while a sibling task still has work.
static NEXT_TASK_ID: AtomicU64 = AtomicU64::new(1);
static LIVE_CHILDREN: AtomicUsize = AtomicUsize::new(0);
static LIVE_LOCAL_TASKS: AtomicUsize = AtomicUsize::new(0);
static IDLE_STATE: Mutex<Option<(u64, HashSet<u64>)>> = Mutex::new(None);

struct LocalTaskGuard;

impl LocalTaskGuard {
    fn enter() -> Self {
        LIVE_LOCAL_TASKS.fetch_add(1, Ordering::Relaxed);
        mark_progress();
        Self
    }
}

impl Drop for LocalTaskGuard {
    fn drop(&mut self) {
        LIVE_LOCAL_TASKS.fetch_sub(1, Ordering::Relaxed);
        mark_progress();
    }
}

#[inline]
fn mark_progress() {
    if let Ok(mut guard) = IDLE_STATE.lock() {
        *guard = None;
    }
}

struct LiveChildGuard {
    id: u64,
}

impl LiveChildGuard {
    fn enter() -> Self {
        let id = NEXT_TASK_ID.fetch_add(1, Ordering::Relaxed);
        LIVE_CHILDREN.fetch_add(1, Ordering::Relaxed);
        mark_progress();
        Self { id }
    }
}

impl Drop for LiveChildGuard {
    fn drop(&mut self) {
        LIVE_CHILDREN.fetch_sub(1, Ordering::Relaxed);
        mark_progress();
    }
}

struct ReadPump {
    fd: Option<u32>,
    file: Option<OpenFile>,
    pending: Option<Vec<u8>>,
    closed: bool,
}

impl ReadPump {
    fn new(fd: Option<u32>, file: Option<OpenFile>) -> Self {
        Self {
            fd,
            closed: file.is_none(),
            file,
            pending: None,
        }
    }
}

#[derive(Clone, Copy)]
enum DrainKind {
    Stdout,
    Stderr,
    Extra(u32),
}

struct WriteDrain {
    kind: DrainKind,
    file: Option<OpenFile>,
    eof: bool,
}

fn classify_extra_fd(file: &OpenFile) -> Option<FdMode> {
    let mut probe = file.clone();
    if probe.read(&mut []).is_ok() {
        Some(FdMode::Read)
    } else if probe.write(&[]).is_ok() {
        Some(FdMode::Write)
    } else {
        None
    }
}

/// Custom ProcessLauncher routing all external commands & pipelines through
/// `@nanocell/wasi-host`'s `nanocell:host/process` WIT interface (RIIR WASI
/// components + JS `HostCommandBus` handlers), including inherited extra FDs
/// (`/dev/fd/<n>`) for `<(...)` and `>(...)` process substitution.
#[derive(Clone, Default)]
struct NanocellProcessLauncher;

impl ProcessLauncher for NanocellProcessLauncher {
    fn accepts_unresolved_commands(&self) -> bool {
        true
    }

    fn spawn(&self, request: LaunchRequest) -> Result<ChildProcess, std::io::Error> {
        let has_stdin = request.open_files.try_stdin().is_some();
        let stdin_pipe = host_pipe_id_for(request.open_files.try_stdin(), false);
        let stdout_pipe = host_pipe_id_for(request.open_files.try_stdout(), true);
        let stderr_pipe = host_pipe_id_for(request.open_files.try_stderr(), true);

        // Collect inherited non-stdio FDs referenced by `/dev/fd/<n>` in the child's args
        // (avoids stealing another sibling process substitution's pipe that happened to be
        // inherited in `open_files` by a subshell).
        let mut extra_fds_meta: Vec<(u32, FdMode)> = Vec::new();
        let mut extra_fd_pipes: Vec<(u32, u32, FdMode)> = Vec::new();
        for (fd, file) in request.open_files.iter_fds() {
            if fd >= 3 {
                let needle = format!("/dev/fd/{fd}");
                let referenced = request.args.iter().any(|a| a.contains(&needle));
                if referenced {
                    if let Some(mode) = classify_extra_fd(file) {
                        let expect_writer = matches!(mode, FdMode::Write);
                        if let Some(pid) = host_pipe_id_for(Some(file), expect_writer) {
                            extra_fd_pipes.push((fd as u32, pid, mode));
                        } else {
                            extra_fds_meta.push((fd as u32, mode));
                        }
                    }
                }
            }
        }
        extra_fds_meta.sort_by_key(|(fd, _)| *fd);
        extra_fd_pipes.sort_by_key(|(fd, _, _)| *fd);

        let req = SpawnRequest {
            program: request.program.to_string_lossy().into_owned(),
            argv0: request.argv0.clone(),
            args: request.args,
            env: request.env,
            cwd: request.working_dir.to_string_lossy().into_owned(),
            has_stdin,
            extra_fds: extra_fds_meta.clone(),
            stdin_pipe,
            stdout_pipe,
            stderr_pipe,
            extra_fd_pipes,
        };

        let child = match process::spawn(&req) {
            Ok(c) => c,
            Err(msg) => {
                if let Some(rest) = msg.strip_prefix("ENOENT:") {
                    return Err(std::io::Error::new(ErrorKind::NotFound, rest));
                }
                return Err(std::io::Error::other(msg));
            }
        };

        let open_files = request.open_files;
        let spliced_stdin = stdin_pipe.is_some();
        let spliced_stdout = stdout_pipe.is_some();
        let spliced_stderr = stderr_pipe.is_some();

        // Extract only non-spliced OpenFile handles and drop `open_files` SYNCHRONOUSLY
        // before spawning the async driver task so spliced guest pipe ends close immediately
        // (host `HostPipeTable` already holds the child's refcount from `process::spawn`).
        let mut read_pumps: Vec<ReadPump> = Vec::new();
        if !spliced_stdin {
            if let Some(f) = open_files.try_stdin().cloned() {
                read_pumps.push(ReadPump::new(None, Some(f)));
            }
        }
        let mut write_drains: Vec<WriteDrain> = vec![
            WriteDrain {
                kind: DrainKind::Stdout,
                file: (!spliced_stdout).then(|| open_files.try_stdout().cloned()).flatten(),
                eof: spliced_stdout,
            },
            WriteDrain {
                kind: DrainKind::Stderr,
                file: (!spliced_stderr).then(|| open_files.try_stderr().cloned()).flatten(),
                eof: spliced_stderr,
            },
        ];
        for (fd, mode) in extra_fds_meta {
            if let Some(f) = open_files.try_fd(fd as brush_core::ShellFd).cloned() {
                match mode {
                    FdMode::Read => read_pumps.push(ReadPump::new(Some(fd), Some(f))),
                    FdMode::Write => write_drains.push(WriteDrain {
                        kind: DrainKind::Extra(fd),
                        file: Some(f),
                        eof: false,
                    }),
                }
            }
        }
        drop(open_files);

        // Spawn eagerly on the tokio runtime so multi-stage pipelines and process
        // substitutions make concurrent progress.
        let handle = tokio::spawn(async move { drive_child(child, read_pumps, write_drains).await });

        Ok(ChildProcess::from_future(async move {
            handle
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))
        }))
    }
}

fn pump_read(
    child: &Child,
    pump: &mut ReadPump,
    read_buf: &mut [u8],
    made_progress: &mut bool,
    had_local_wouldblock: &mut bool,
) {
    let write_child = |data: &[u8]| match pump.fd {
        None => child.write_stdin(data),
        Some(fd) => child.write_fd(fd, data),
    };
    let close_child = || match pump.fd {
        None => child.close_stdin(),
        Some(fd) => child.close_fd(fd),
    };
    while !pump.closed {
        if let Some(chunk) = pump.pending.take() {
            match write_child(&chunk) {
                Ok(true) => *made_progress = true,
                Ok(false) => {
                    pump.pending = Some(chunk);
                    break;
                }
                Err(_) => {
                    pump.closed = true;
                    pump.file = None;
                    *made_progress = true;
                    break;
                }
            }
        } else if let Some(ref mut f) = pump.file {
            match f.read(read_buf) {
                Ok(n) if n > 0 => {
                    let slice = &read_buf[..n];
                    match write_child(slice) {
                        Ok(true) => *made_progress = true,
                        Ok(false) => {
                            pump.pending = Some(slice.to_vec());
                            break;
                        }
                        Err(_) => {
                            pump.closed = true;
                            pump.file = None;
                            *made_progress = true;
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    *had_local_wouldblock = true;
                    break;
                }
                Ok(_) | Err(_) => {
                    close_child();
                    pump.closed = true;
                    pump.file = None;
                    *made_progress = true;
                    break;
                }
            }
        } else {
            break;
        }
    }
}

/// Drain child output stream; returns `true` if stdout hit `BrokenPipe`.
fn drain_write(child: &Child, drain: &mut WriteDrain, made_progress: &mut bool) -> bool {
    if drain.eof {
        return false;
    }
    loop {
        let res = match drain.kind {
            DrainKind::Stdout => child.try_read_stdout(IO_CHUNK_BYTES as u32),
            DrainKind::Stderr => child.try_read_stderr(IO_CHUNK_BYTES as u32),
            DrainKind::Extra(fd) => child.try_read_fd(fd, IO_CHUNK_BYTES as u32),
        };
        match res {
            ReadResult::Data(bytes) => {
                *made_progress = true;
                if let Some(ref mut f) = drain.file {
                    if let Err(e) = f.write_all(&bytes) {
                        match drain.kind {
                            DrainKind::Stdout if e.kind() == ErrorKind::BrokenPipe => return true,
                            DrainKind::Extra(_) => {
                                drain.eof = true;
                                drain.file = None;
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            ReadResult::Eof => {
                drain.eof = true;
                if matches!(drain.kind, DrainKind::Extra(_)) {
                    if let Some(mut f) = drain.file.take() {
                        let _ = f.flush();
                    }
                }
                *made_progress = true;
                break;
            }
            ReadResult::Pending => break,
        }
    }
    false
}

async fn drive_child(
    child: Child,
    mut read_pumps: Vec<ReadPump>,
    mut write_drains: Vec<WriteDrain>,
) -> ExecutionResult {
    let live_guard = LiveChildGuard::enter();
    let task_id = live_guard.id;

    let mut exit_code: Option<i32> = None;
    let mut read_buf: Vec<u8> = Vec::new();
    let mut local_yields: u32 = 0;

    let status = loop {
        // Capture host seq before polling so if this starts an all-idle sweep we cannot miss events.
        let iter_seq = process::get_progress_seq();
        let mut made_progress = false;
        let mut had_local_wouldblock = false;

        // 1. Pump stdin and readable extra FDs (`/dev/fd/<n>` for `<(...)`) -> child
        if !read_pumps.is_empty() {
            if read_pumps.iter().any(|p| !p.closed) {
                if read_buf.is_empty() {
                    read_buf.resize(IO_CHUNK_BYTES, 0);
                }
                for pump in &mut read_pumps {
                    pump_read(&child, pump, &mut read_buf, &mut made_progress, &mut had_local_wouldblock);
                }
            }
            if !read_buf.is_empty() && read_pumps.iter().all(|p| p.closed) {
                read_buf = Vec::new();
            }
        }

        // 2. Drain child stdout, stderr, and writable extra FDs (`/dev/fd/<n>` for `>(...)`)
        let mut broken_pipe = false;
        for drain in &mut write_drains {
            if drain_write(&child, drain, &mut made_progress) {
                broken_pipe = true;
                break;
            }
        }
        if broken_pipe {
            break 141u8;
        }

        // 3. Check exit code
        if exit_code.is_none() {
            if let Some(code) = child.try_wait() {
                exit_code = Some(code);
                made_progress = true;
            }
        }

        if let Some(code) = exit_code {
            if write_drains.iter().all(|d| d.eof) {
                for d in &mut write_drains {
                    if let Some(ref mut f) = d.file {
                        let _ = f.flush();
                    }
                }
                break (code & 0xff) as u8;
            }
        }

        if made_progress {
            local_yields = 0;
            mark_progress();
            tokio::task::yield_now().await;
            continue;
        }

        // Always give sibling local tokio tasks (e.g. builtin/compound/function pipeline stages
        // or `<(cmd)` / `>(cmd)` subshells) cooperative turns before blocking the single-threaded
        // tokio executor in host `wait_progress`.
        let yield_budget = if LIVE_LOCAL_TASKS.load(Ordering::Relaxed) > 0 {
            64
        } else if had_local_wouldblock {
            4
        } else {
            2
        };
        if local_yields < yield_budget {
            local_yields += 1;
            tokio::task::yield_now().await;
            continue;
        }
        local_yields = 0;

        // No progress on this task: record this distinct task_id in IDLE_STATE.
        // Only suspend via WASI 0.3 `wait_progress` once *every* live pipeline task
        // has reported idle without any local progress.
        let maybe_wait_seq = {
            let mut guard = IDLE_STATE.lock().unwrap_or_else(|e| e.into_inner());
            let (sweep_seq, set) = guard.get_or_insert_with(|| (iter_seq, HashSet::new()));
            set.insert(task_id);
            let live = LIVE_CHILDREN.load(Ordering::Relaxed).max(1);
            if set.len() >= live {
                let seq = *sweep_seq;
                *guard = None;
                Some(seq)
            } else {
                None
            }
        };
        if let Some(sweep_seq) = maybe_wait_seq {
            let _ = wit_bindgen::block_on(process::wait_progress(sweep_seq));
        }
        tokio::task::yield_now().await;
    };

    drop(child);
    drop(write_drains);
    drop(read_pumps);
    mark_progress();
    ExecutionResult::new(status)
}

/// Concurrent cooperative task spawner for `brush.wasm`: unlike bare-wasm
/// `DefaultTaskSpawner::spawn_blocking` (which awaits the entire stage inline before
/// spawning downstream pipeline stages), this spawns compound/function/builtin pipeline
/// stages concurrently on tokio so `while true; do echo x; done | head -n 3` and
/// concurrent multi-stage compound pipelines receive live backpressure & `SIGPIPE`.
#[derive(Clone, Default)]
struct NanocellTaskSpawner;

impl TaskSpawner for NanocellTaskSpawner {
    fn spawn<F>(&self, future: F) -> TaskHandle<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let guard = LocalTaskGuard::enter();
        let jh = tokio::spawn(async move {
            let _guard = guard;
            future.await
        });
        TaskHandle::from_future(async move {
            jh.await
                .map_err(|err| brush_core::Error::from(brush_core::ErrorKind::TaskError(Box::new(err))))
        })
    }

    fn spawn_blocking<F>(&self, future: F) -> impl std::future::Future<Output = TaskHandle<F::Output>> + Send + use<F>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + Sync + 'static,
    {
        std::future::ready(self.spawn(future))
    }
}

type NanocellExtensions =
    ShellExtensionsImpl<DefaultErrorFormatter, NanocellProcessLauncher, NanocellTaskSpawner>;

async fn run_script(script: &str) -> Result<i32, Box<dyn std::error::Error>> {
    let mut shell = Shell::builder_with_extensions::<NanocellExtensions>()
        .shell_name("bash".to_string())
        .default_builtins(BuiltinSet::BashMode)
        .process_launcher(NanocellProcessLauncher)
        .build()
        .await?;

    let result = shell.run_dash_c_command(script).await?;
    // Drop the top-level shell BEFORE draining background children so any remaining parent
    // open FDs (e.g. unclosed `COPROC[1]` or `exec 3> >(cmd)`) close and deliver EOF cleanly.
    drop(shell);

    // Yield once so any detached `>(cmd)` subshell task spawned by a builtin (e.g. `echo hi > >(tr ...)`)
    // gets a turn to launch its child process before we check `LIVE_CHILDREN`.
    tokio::task::yield_now().await;

    // Drain any detached background children (such as `>(cmd)` process substitutions)
    // before exiting the shell runtime so their stdout/file writes finish cleanly.
    let mut drain_spins: u32 = 0;
    while LIVE_CHILDREN.load(Ordering::Relaxed) > 0 && drain_spins < 10_000 {
        let seq = process::get_progress_seq();
        tokio::task::yield_now().await;
        if LIVE_CHILDREN.load(Ordering::Relaxed) == 0 {
            break;
        }
        if process::get_progress_seq() == seq {
            let _ = wit_bindgen::block_on(process::wait_progress(seq));
        }
        drain_spins += 1;
    }

    Ok(i32::from(u8::from(result.exit_code)))
}

fn main() {
    set_host_pipe_ops(&WIT_HOST_PIPE_OPS);

    let args: Vec<String> = std::env::args().collect();
    let script = if args.len() >= 3 && args[1] == "-c" {
        args[2].clone()
    } else {
        r#"echo "Hello from nanocell brush (WASIp3)""#.to_string()
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to create single-threaded tokio runtime");

    match rt.block_on(run_script(&script)) {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("brush error: {err}");
            std::process::exit(1);
        }
    }
}
