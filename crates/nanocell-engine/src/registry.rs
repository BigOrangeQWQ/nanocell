use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;

use nanocell_vfs::VirtualDeviceRegistry;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Engine, Result, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::p3::bindings::CommandPre;
use wasmtime_wasi::{I32Exit, WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpHooks, WasiHttpView};

use crate::aot::{AotCache, AotLoadStats};
use crate::builtins::NativeBuiltinKind;
use crate::fs_p3::{
    DEFAULT_MAX_OPEN_HANDLES, DevicePolicyChecker, HasNanocellFs, NanocellFsState, NanocellFsView,
    ProcessDevIo, SharedVfs, add_to_linker as add_fs_to_linker,
};
use crate::net_policy::{
    NetworkBlockTracker, NetworkPolicy, send_request_with_policy_tracked,
};
use crate::pipes::BytePipe;

pub const DEFAULT_MEMORY_LIMIT_BYTES: usize = 128 * 1024 * 1024;

/// Default WASI 0.3 `.wasm` component filenames bundled in the L2 toolbox.
pub const DEFAULT_TOOLBOX_WASM_FILES: &[&str] = &[
    "brush.wasm",
    "coreutils.wasm",
    "rg.wasm",
    "sed.wasm",
    "diffutils.wasm",
    "awk-rs.wasm",
    "jaq.wasm",
    "find.wasm",
    "archive.wasm",
    "strings.wasm",
    "curl.wasm",
    "git.wasm",
    "wget.wasm",
    "xh.wasm",
];

/// All 78 GNU coreutils bundled in `uutils/coreutils` (`feat_wasm`).
pub const UUTILS_COREUTILS_COMMANDS: &[&str] = &[
    "arch", "base32", "base64", "basename", "basenc", "cat", "cksum", "b2sum", "md5sum", "sha1sum",
    "sha224sum", "sha256sum", "sha384sum", "sha512sum", "comm", "cp", "csplit", "cut", "date",
    "dd", "dir", "dircolors", "dirname", "echo", "expand", "expr", "factor", "false", "fmt",
    "fold", "head", "hostid", "join", "link", "ln", "ls", "mkdir", "mktemp", "mv", "nl", "nproc",
    "numfmt", "od", "paste", "pathchk", "pr", "printenv", "printf", "ptx", "pwd", "readlink",
    "realpath", "rm", "rmdir", "seq", "shred", "shuf", "sleep", "sort", "split", "sum", "tac",
    "tail", "tee", "test", "touch", "tr", "true", "truncate", "tsort", "tty", "uname", "unexpand",
    "uniq", "unlink", "vdir", "wc", "yes",
];

/// Engine-native Rust builtins (0 Wasm instantiation overhead, exact GNU/POSIX parity).
pub const L2_NATIVE_BUILTIN_COMMANDS: &[&str] = &[
    "bash", "bc", "brush", "cal", "chmod", "column", "dadd", "date", "ddiff", "df", "dos2unix",
    "du", "env", "file", "grep", "gron", "gunzip", "gzip", "iconv", "jo", "mktemp", "nl", "patch",
    "pwd", "readlink", "realpath", "rev", "sh", "sqlite3", "stat", "tree", "unix2dos", "unzip",
    "wc", "which", "xargs", "xxd", "zcat", "zip",
];

/// Standalone WASI 0.3 RIIR CLI tools bundled in `wasm/`.
pub const L2_WASM_TOOLBOX_COMMANDS: &[&str] = &[
    "7z", "7za", "awk", "bunzip2", "bzcat", "bzip2", "cmp", "curl", "diff", "find", "git", "http",
    "https", "jaq", "jq", "lsar", "ouch", "rg", "sed", "strings", "tar", "tomlq", "unar", "unxz",
    "unzstd", "wget", "xh", "xq", "xz", "xzcat", "yq", "zstd", "zstdcat",
];

/// Sorted deduplicated union of all default L2 toolbox commands.
pub fn default_toolbox_commands() -> Vec<String> {
    let mut all: Vec<String> = UUTILS_COREUTILS_COMMANDS
        .iter()
        .chain(L2_NATIVE_BUILTIN_COMMANDS.iter())
        .chain(L2_WASM_TOOLBOX_COMMANDS.iter())
        .map(|s| (*s).to_string())
        .collect();
    all.sort();
    all.dedup();
    all
}

pub struct NanocellHttpHooks {
    pub network_policy: Arc<NetworkPolicy>,
    pub network_blocks: Arc<NetworkBlockTracker>,
}

impl WasiHttpHooks for NanocellHttpHooks {
    fn is_supported_scheme(&mut self, scheme: &http::uri::Scheme) -> bool {
        // Accept HTTP/HTTPS here so `send_request_with_policy_tracked` records exact blocked
        // authorities into `network_blocks` even when `allow_network == false`.
        *scheme == http::uri::Scheme::HTTP || *scheme == http::uri::Scheme::HTTPS
    }

    fn send_request(
        &mut self,
        request: http::Request<wasmtime_wasi_http::WasiBody>,
        options: Option<wasmtime_wasi_http::RequestOptions>,
        fut: Box<dyn Future<Output = std::result::Result<(), wasmtime_wasi_http::Error>> + Send>,
    ) -> Box<
        dyn Future<
                Output = std::result::Result<
                    (
                        http::Response<wasmtime_wasi_http::WasiBody>,
                        Box<dyn Future<Output = std::result::Result<(), wasmtime_wasi_http::Error>> + Send>,
                    ),
                    wasmtime_wasi_http::Error,
                >,
            > + Send,
    > {
        let _ = fut;
        let policy = Arc::clone(&self.network_policy);
        let tracker = Arc::clone(&self.network_blocks);
        Box::new(async move {
            send_request_with_policy_tracked(policy, Some(tracker), request, options).await
        })
    }
}

pub struct ChildState {
    pub wasi: WasiCtx,
    pub table: ResourceTable,
    pub fs: NanocellFsState,
    pub http: WasiHttpCtx,
    pub http_hooks: NanocellHttpHooks,
    pub limits: StoreLimits,
}

impl WasiView for ChildState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl HasNanocellFs for ChildState {
    fn nanocell_fs(&mut self) -> NanocellFsView<'_> {
        NanocellFsView {
            state: &mut self.fs,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for ChildState {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.http_hooks,
        }
    }
}

pub fn link_base_wasi<T: WasiView + HasNanocellFs + 'static>(linker: &mut Linker<T>) -> Result<()> {
    // WASI 0.2 proxy interfaces (io/error, io/streams, clocks, random, cli/stdio) for hybrid components like coreutils.
    // Exposes ZERO OS filesystem interfaces.
    wasmtime_wasi::p2::add_to_linker_proxy_interfaces_async(linker)?;
    wasmtime_wasi::p3::cli::add_to_linker(linker)?;
    wasmtime_wasi::p3::clocks::add_to_linker(linker)?;
    wasmtime_wasi::p3::random::add_to_linker(linker)?;
    add_fs_to_linker(linker)?;
    Ok(())
}

pub fn extract_exit_code(res: wasmtime::Result<wasmtime::Result<Result<(), ()>>>) -> i32 {
    match res {
        Ok(Ok(Ok(()))) => 0,
        Ok(Ok(Err(()))) => 1,
        Ok(Err(e)) | Err(e) => {
            if let Some(exit) = e.downcast_ref::<I32Exit>() {
                exit.0
            } else {
                1
            }
        }
    }
}

/// Inspect a WASI 0.3 component's WIT imports to detect whether it imports
/// `wasi:cli/environment.get-initial-cwd` (or preview2 `initial-cwd`).
///
/// Components that import `get-initial-cwd` initialize their own POSIX `cwd` via `chdir`
/// at startup and therefore receive a single clean `/` root preopen with zero prefix collisions.
pub(crate) fn component_uses_initial_cwd(engine: &Engine, comp: &Component) -> bool {
    use wasmtime::component::types::ComponentItem;
    for (name, item) in comp.component_type().imports(engine) {
        if name.starts_with("wasi:cli/environment")
            && let ComponentItem::ComponentInstance(inst) = item.ty
        {
            for (export_name, _) in inst.exports(engine) {
                if export_name == "get-initial-cwd" || export_name == "initial-cwd" {
                    return true;
                }
            }
        }
    }
    false
}

/// Pre-instantiated WASI 0.3 child command plus its detected WASI CLI capabilities.
#[derive(Clone)]
pub struct ResolvedCommand {
    pub pre: Arc<CommandPre<ChildState>>,
    pub uses_initial_cwd: bool,
}

/// Lazily deserializes and pre-instantiates a WASI 0.3 component on first use.
///
/// Hot path is a single lock-free `OnceLock::get()`. Concurrent first-time callers
/// synchronize via `init_lock` so each `.cwasm` file is mapped and linked at most once.
pub struct LazyCommandPre {
    name: String,
    wasm_path: Option<PathBuf>,
    engine: Engine,
    cache: AotCache,
    linker: Arc<Linker<ChildState>>,
    loaded: OnceLock<ResolvedCommand>,
    init_lock: Mutex<()>,
}

impl LazyCommandPre {
    pub fn from_loaded(
        name: impl Into<String>,
        engine: Engine,
        cache: AotCache,
        linker: Arc<Linker<ChildState>>,
        resolved: ResolvedCommand,
    ) -> Self {
        let loaded = OnceLock::new();
        let _ = loaded.set(resolved);
        Self {
            name: name.into(),
            wasm_path: None,
            engine,
            cache,
            linker,
            loaded,
            init_lock: Mutex::new(()),
        }
    }

    pub fn lazy_file(
        name: impl Into<String>,
        wasm_path: PathBuf,
        engine: Engine,
        cache: AotCache,
        linker: Arc<Linker<ChildState>>,
    ) -> Self {
        Self {
            name: name.into(),
            wasm_path: Some(wasm_path),
            engine,
            cache,
            linker,
            loaded: OnceLock::new(),
            init_lock: Mutex::new(()),
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.loaded.get().is_some()
    }

    pub fn get_or_load(&self) -> Result<ResolvedCommand> {
        if let Some(resolved) = self.loaded.get() {
            return Ok(resolved.clone());
        }
        let _guard = self.init_lock.lock().unwrap();
        if let Some(resolved) = self.loaded.get() {
            return Ok(resolved.clone());
        }
        let path = self
            .wasm_path
            .as_deref()
            .ok_or_else(|| wasmtime::format_err!("component '{}' has no wasm path", self.name))?;
        let (comp, _stats) = self.cache.load_from_file(&self.engine, &self.name, path)?;
        let uses_initial_cwd = component_uses_initial_cwd(&self.engine, &comp);
        let pre = Arc::new(CommandPre::new(self.linker.instantiate_pre(&comp)?)?);
        let resolved = ResolvedCommand {
            pre,
            uses_initial_cwd,
        };
        let _ = self.loaded.set(resolved.clone());
        Ok(resolved)
    }

    pub async fn resolve(self: &Arc<Self>) -> Result<ResolvedCommand> {
        if let Some(resolved) = self.loaded.get() {
            return Ok(resolved.clone());
        }
        let this = Arc::clone(self);
        tokio::task::spawn_blocking(move || this.get_or_load())
            .await
            .map_err(|e| wasmtime::format_err!("component load task failed: {e}"))?
    }
}

#[derive(Clone)]
pub enum BinarySpec {
    Direct {
        pre: Arc<LazyCommandPre>,
        /// Prefix prepended before user args. If empty, defaults to `[cmd_name]`.
        argv_prefix: Vec<String>,
        component_name: String,
    },
    RgWrapper {
        rg_pre: Arc<LazyCommandPre>,
    },
    GrepBuiltin,
    EnvBuiltin,
    XargsBuiltin,
    WhichBuiltin,
    ShellBuiltin,
    NativeBuiltin(NativeBuiltinKind),
    NativeCommand {
        handler: NativeCommandHandler,
        name: String,
    },
}

/// Invocation context for an in-process Rust async native command (`BinarySpec::NativeCommand`).
pub struct NativeCommandInvocation {
    pub command: String,
    pub args: Vec<String>,
    pub ctx: ChildRunContext,
    pub stdin: BytePipe,
    pub stdout: BytePipe,
    pub stderr: BytePipe,
    pub extra_fds: BTreeMap<u32, (BytePipe, bool)>,
}

pub type NativeCommandFuture = Pin<Box<dyn Future<Output = i32> + Send>>;
pub type NativeCommandHandler =
    Arc<dyn Fn(NativeCommandInvocation) -> NativeCommandFuture + Send + Sync>;

#[derive(Debug, Clone)]
pub struct HostCommandRequest {
    pub command: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: String,
    pub stdin: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HostCommandResponse {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub type HostCommandFuture = Pin<Box<dyn Future<Output = Option<HostCommandResponse>> + Send>>;
pub type HostCommandHandler = Arc<dyn Fn(HostCommandRequest) -> HostCommandFuture + Send + Sync>;

#[derive(Clone)]
pub struct ChildRunContext {
    pub engine: Engine,
    pub vfs: SharedVfs,
    pub devices: Arc<VirtualDeviceRegistry>,
    pub device_policy: Option<DevicePolicyChecker>,
    pub cwd: String,
    pub env: Vec<(String, String)>,
    pub max_open_handles: usize,
    pub max_output_bytes: usize,
    pub memory_limit_bytes: usize,
    pub deadline: Option<Instant>,
    pub network_policy: Arc<NetworkPolicy>,
    pub network_blocks: Arc<NetworkBlockTracker>,
}

pub async fn run_child_component(
    resolved: &ResolvedCommand,
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: BytePipe,
    stdout_pipe: BytePipe,
    stderr_pipe: BytePipe,
    extra_fds: std::collections::BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let mut builder = WasiCtx::builder();
    builder
        .args(args)
        .envs(&ctx.env)
        .initial_cwd(&ctx.cwd)
        .stdin(stdin_pipe.clone())
        .stdout(stdout_pipe.clone())
        .stderr(stderr_pipe.clone());

    let dev_io = ProcessDevIo {
        stdin_pipe: Some(stdin_pipe.clone()),
        stdout_pipe: Some(stdout_pipe.clone()),
        stderr_pipe: Some(stderr_pipe.clone()),
        stdout_capture: None,
        stderr_capture: None,
        extra_fds,
    };

    let state = ChildState {
        wasi: builder.build(),
        table: ResourceTable::new(),
        fs: NanocellFsState::new(
            Arc::clone(&ctx.vfs),
            Arc::clone(&ctx.devices),
            dev_io,
            ctx.device_policy.clone(),
            ctx.cwd.clone(),
            ctx.env.clone(),
            ctx.max_open_handles,
        )
        .with_single_root_preopen(resolved.uses_initial_cwd),
        http: WasiHttpCtx::new(),
        http_hooks: NanocellHttpHooks {
            network_policy: Arc::clone(&ctx.network_policy),
            network_blocks: Arc::clone(&ctx.network_blocks),
        },
        limits: StoreLimitsBuilder::new()
            .memory_size(ctx.memory_limit_bytes)
            .instances(64)
            .tables(64)
            .build(),
    };

    let mut store = Store::new(&ctx.engine, state);
    store.limiter(|s| &mut s.limits);
    store.epoch_deadline_async_yield_and_update(1);

    match resolved.pre.instantiate_async(&mut store).await {
        Ok(cmd) => {
            let res = store
                .run_concurrent(async move |s| cmd.wasi_cli_run().call_run(s).await)
                .await;
            extract_exit_code(res)
        }
        Err(e) => {
            let _ = stderr_pipe.try_write_chunk(format!("nanocell: instantiate error: {e}\n").as_bytes());
            126
        }
    }
}

#[derive(Clone, Default)]
pub struct RegisterWasmOptions {
    pub argv_prefix: Option<Vec<String>>,
    pub component_name: Option<String>,
    /// Additional command aliases that dispatch to the same WASI 0.3 component.
    pub aliases: Vec<String>,
}

/// Dynamic registry of WASI 0.3 CLI components (both built-in RIIR toolbox and user-supplied `.wasm`).
pub struct EngineRegistry {
    engine: Engine,
    cache: AotCache,
    child_linker: Arc<Linker<ChildState>>,
    http_child_linker: Arc<Linker<ChildState>>,
    entries: RwLock<HashMap<String, BinarySpec>>,
}

impl EngineRegistry {
    pub fn new(engine: Engine, cache: AotCache) -> Result<Self> {
        let mut child_linker = Linker::<ChildState>::new(&engine);
        link_base_wasi(&mut child_linker)?;
        let mut http_child_linker = Linker::<ChildState>::new(&engine);
        link_base_wasi(&mut http_child_linker)?;
        wasmtime_wasi_http::p3::add_to_linker(&mut http_child_linker)?;
        Ok(Self {
            engine,
            cache,
            child_linker: Arc::new(child_linker),
            http_child_linker: Arc::new(http_child_linker),
            entries: RwLock::new(HashMap::new()),
        })
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn cache(&self) -> &AotCache {
        &self.cache
    }

    pub fn load_child_pre(&self, name: &str, wasm_path: &Path) -> Result<(ResolvedCommand, AotLoadStats)> {
        let header = std::fs::read(wasm_path)
            .map(|b| b.get(..8).unwrap_or(&[]).to_vec())
            .unwrap_or_default();
        if header.len() == 8 && &header[..4] == b"\0asm" && header[6] == 0 && header[7] == 0 {
            return Err(wasmtime::format_err!(
                "component '{name}' is a core WebAssembly module (layer 0); expected a WASI 0.3 (wasm32-wasip3) Component exporting wasi:cli/run"
            ));
        }
        let (comp, stats) = self.cache.load_from_file(&self.engine, name, wasm_path)?;
        let uses_initial_cwd = component_uses_initial_cwd(&self.engine, &comp);
        let pre = Arc::new(CommandPre::new(self.http_child_linker.instantiate_pre(&comp)?)?);
        Ok((
            ResolvedCommand {
                pre,
                uses_initial_cwd,
            },
            stats,
        ))
    }

    pub fn load_child_pre_bytes(
        &self,
        name: &str,
        wasm_bytes: &[u8],
    ) -> Result<(ResolvedCommand, AotLoadStats)> {
        if wasm_bytes.len() >= 8
            && &wasm_bytes[..4] == b"\0asm"
            && wasm_bytes[6] == 0
            && wasm_bytes[7] == 0
        {
            return Err(wasmtime::format_err!(
                "component '{name}' is a core WebAssembly module (layer 0); expected a WASI 0.3 (wasm32-wasip3) Component exporting wasi:cli/run"
            ));
        }
        let (comp, stats) = self.cache.load_from_bytes(&self.engine, name, wasm_bytes)?;
        let uses_initial_cwd = component_uses_initial_cwd(&self.engine, &comp);
        let pre = Arc::new(CommandPre::new(self.http_child_linker.instantiate_pre(&comp)?)?);
        Ok((
            ResolvedCommand {
                pre,
                uses_initial_cwd,
            },
            stats,
        ))
    }

    fn make_lazy_child_pre(&self, name: &str, wasm_path: PathBuf) -> Arc<LazyCommandPre> {
        Arc::new(LazyCommandPre::lazy_file(
            name,
            wasm_path,
            self.engine.clone(),
            self.cache.clone(),
            Arc::clone(&self.child_linker),
        ))
    }

    fn make_lazy_http_child_pre(&self, name: &str, wasm_path: PathBuf) -> Arc<LazyCommandPre> {
        Arc::new(LazyCommandPre::lazy_file(
            name,
            wasm_path,
            self.engine.clone(),
            self.cache.clone(),
            Arc::clone(&self.http_child_linker),
        ))
    }

    fn wrap_loaded_pre(&self, name: &str, resolved: ResolvedCommand) -> Arc<LazyCommandPre> {
        Arc::new(LazyCommandPre::from_loaded(
            name,
            self.engine.clone(),
            self.cache.clone(),
            Arc::clone(&self.http_child_linker),
            resolved,
        ))
    }

    /// Register an in-process Rust async native command under `cmd_name`, overriding any
    /// previously registered Wasm component (e.g. routing `python3`/`node` directly to L1).
    pub fn register_native_command(
        &self,
        cmd_name: &str,
        name: impl Into<String>,
        handler: NativeCommandHandler,
    ) {
        self.entries.write().unwrap().insert(
            cmd_name.to_string(),
            BinarySpec::NativeCommand {
                handler,
                name: name.into(),
            },
        );
    }

    /// Remove a command from the registry. Returns `true` if an entry existed.
    pub fn unregister(&self, cmd_name: &str) -> bool {
        self.entries.write().unwrap().remove(cmd_name).is_some()
    }

    /// Dynamically register any third-party WASI 0.3 (`wasm32-wasip3`) Component file exporting
    /// `wasi:cli/run` under `cmd_name` (and optional `opts.aliases`), with full Nanocell VFS,
    /// `PolicyVfs`, and `NetworkPolicy`-enforced `wasi:http/client` support.
    pub fn register_wasip3_file(
        &self,
        cmd_name: &str,
        wasm_path: &Path,
        opts: RegisterWasmOptions,
    ) -> Result<AotLoadStats> {
        let comp_name = opts
            .component_name
            .unwrap_or_else(|| cmd_name.to_string());
        let (pre, stats) = self.load_child_pre(&comp_name, wasm_path)?;
        let lazy = self.wrap_loaded_pre(&comp_name, pre);
        let custom_prefix = opts.argv_prefix;
        let mut g = self.entries.write().unwrap();
        g.insert(
            cmd_name.to_string(),
            BinarySpec::Direct {
                pre: Arc::clone(&lazy),
                argv_prefix: custom_prefix
                    .clone()
                    .unwrap_or_else(|| vec![cmd_name.to_string()]),
                component_name: comp_name.clone(),
            },
        );
        for alias in opts.aliases {
            if !alias.is_empty() && alias != cmd_name {
                g.insert(
                    alias.clone(),
                    BinarySpec::Direct {
                        pre: Arc::clone(&lazy),
                        argv_prefix: custom_prefix.clone().unwrap_or_else(|| vec![alias]),
                        component_name: comp_name.clone(),
                    },
                );
            }
        }
        Ok(stats)
    }

    /// Dynamically register any third-party WASI 0.3 (`wasm32-wasip3`) Component bytes exporting
    /// `wasi:cli/run` under `cmd_name` (and optional `opts.aliases`), with full Nanocell VFS,
    /// `PolicyVfs`, and `NetworkPolicy`-enforced `wasi:http/client` support.
    pub fn register_wasip3_bytes(
        &self,
        cmd_name: &str,
        wasm_bytes: &[u8],
        opts: RegisterWasmOptions,
    ) -> Result<AotLoadStats> {
        let comp_name = opts
            .component_name
            .unwrap_or_else(|| cmd_name.to_string());
        let (pre, stats) = self.load_child_pre_bytes(&comp_name, wasm_bytes)?;
        let lazy = self.wrap_loaded_pre(&comp_name, pre);
        let custom_prefix = opts.argv_prefix;
        let mut g = self.entries.write().unwrap();
        g.insert(
            cmd_name.to_string(),
            BinarySpec::Direct {
                pre: Arc::clone(&lazy),
                argv_prefix: custom_prefix
                    .clone()
                    .unwrap_or_else(|| vec![cmd_name.to_string()]),
                component_name: comp_name.clone(),
            },
        );
        for alias in opts.aliases {
            if !alias.is_empty() && alias != cmd_name {
                g.insert(
                    alias.clone(),
                    BinarySpec::Direct {
                        pre: Arc::clone(&lazy),
                        argv_prefix: custom_prefix.clone().unwrap_or_else(|| vec![alias]),
                        component_name: comp_name.clone(),
                    },
                );
            }
        }
        Ok(stats)
    }

    /// Backwards-compatible alias for [`Self::register_wasip3_file`].
    pub fn register_wasm_file(
        &self,
        cmd_name: &str,
        wasm_path: &Path,
        opts: RegisterWasmOptions,
    ) -> Result<AotLoadStats> {
        self.register_wasip3_file(cmd_name, wasm_path, opts)
    }

    /// Backwards-compatible alias for [`Self::register_wasip3_bytes`].
    pub fn register_wasm_bytes(
        &self,
        cmd_name: &str,
        wasm_bytes: &[u8],
        opts: RegisterWasmOptions,
    ) -> Result<AotLoadStats> {
        self.register_wasip3_bytes(cmd_name, wasm_bytes, opts)
    }

    /// Lazily register all 10 pure-Rust WASI 0.3 toolbox components (`coreutils`, `rg` + GNU `grep`,
    /// `sed`, `diffutils`, `awk-rs`, `jaq`, `find`, `tar`, `strings`, `monty`) from `wasm_dir`.
    /// Components are only mapped and linked on first command invocation.
    pub fn register_default_toolbox(&self, wasm_dir: &Path) -> Result<Vec<AotLoadStats>> {
        self.register_default_toolbox_filtered(wasm_dir, &[])
    }

    /// Like [`Self::register_default_toolbox`] but skips every `.wasm` component whose name
    /// (`"rg"`, `"rg.wasm"`; `awk`/`awk-rs` are aliases) appears in `disabled`. Commands
    /// backed only by a skipped component are not registered at all.
    pub fn register_default_toolbox_filtered(
        &self,
        wasm_dir: &Path,
        disabled: &[String],
    ) -> Result<Vec<AotLoadStats>> {
        let off = |file: &str| is_wasm_disabled(disabled, file);
        let all_stats = Vec::new();
        let mut g = self.entries.write().unwrap();

        // 0. Fast native Rust builtins (0 Wasm instantiation overhead, exact GNU/POSIX parity)
        for (name, kind) in [
            ("column", NativeBuiltinKind::Column),
            ("rev", NativeBuiltinKind::Rev),
            ("stat", NativeBuiltinKind::Stat),
            ("mktemp", NativeBuiltinKind::Mktemp),
            ("nl", NativeBuiltinKind::Nl),
            ("wc", NativeBuiltinKind::Wc),
            ("gzip", NativeBuiltinKind::Gzip),
            ("gunzip", NativeBuiltinKind::Gunzip),
            ("zcat", NativeBuiltinKind::Zcat),
            ("du", NativeBuiltinKind::Du),
            ("df", NativeBuiltinKind::Df),
            ("chmod", NativeBuiltinKind::Chmod),
            ("tree", NativeBuiltinKind::Tree),
            ("file", NativeBuiltinKind::File),
            ("xxd", NativeBuiltinKind::Xxd),
            ("zip", NativeBuiltinKind::Zip),
            ("unzip", NativeBuiltinKind::Unzip),
            ("date", NativeBuiltinKind::Date),
            ("cal", NativeBuiltinKind::Cal),
            ("dadd", NativeBuiltinKind::Dadd),
            ("ddiff", NativeBuiltinKind::Ddiff),
            ("iconv", NativeBuiltinKind::Iconv),
            ("dos2unix", NativeBuiltinKind::Dos2Unix),
            ("unix2dos", NativeBuiltinKind::Unix2Dos),
            ("jo", NativeBuiltinKind::Jo),
            ("gron", NativeBuiltinKind::Gron),
            ("patch", NativeBuiltinKind::Patch),
            ("bc", NativeBuiltinKind::Bc),
            ("sqlite3", NativeBuiltinKind::Sqlite3),
            ("pwd", NativeBuiltinKind::Pwd),
            ("readlink", NativeBuiltinKind::Readlink),
            ("realpath", NativeBuiltinKind::Realpath),
        ] {
            g.entry(name.to_string())
                .or_insert(BinarySpec::NativeBuiltin(kind));
        }
        g.entry("grep".to_string())
            .or_insert(BinarySpec::GrepBuiltin);
        g.entry("env".to_string()).or_insert(BinarySpec::EnvBuiltin);
        g.entry("xargs".to_string()).or_insert(BinarySpec::XargsBuiltin);
        g.entry("which".to_string()).or_insert(BinarySpec::WhichBuiltin);
        for shell_name in ["sh", "bash", "brush"] {
            g.entry(shell_name.to_string())
                .or_insert(BinarySpec::ShellBuiltin);
        }

        // 1. uutils/coreutils (78-in-1 multicall)
        let cu_path = wasm_dir.join("coreutils.wasm");
        if !off("coreutils.wasm") && cu_path.exists() {
            let pre = self.make_lazy_child_pre("uutils-coreutils", cu_path);
            for &cmd in UUTILS_COREUTILS_COMMANDS {
                g.entry(cmd.to_string()).or_insert_with(|| BinarySpec::Direct {
                    pre: Arc::clone(&pre),
                    argv_prefix: vec!["coreutils".to_string(), cmd.to_string()],
                    component_name: "uutils-coreutils".to_string(),
                });
            }
        }

        // 2. ripgrep (`rg`)
        let rg_path = wasm_dir.join("rg.wasm");
        if !off("rg.wasm") && rg_path.exists() {
            let pre = self.make_lazy_child_pre("ripgrep", rg_path);
            g.entry("rg".to_string())
                .or_insert_with(|| BinarySpec::RgWrapper { rg_pre: pre });
        }

        // 3. uutils/sed
        let sed_path = wasm_dir.join("sed.wasm");
        if !off("sed.wasm") && sed_path.exists() {
            let pre = self.make_lazy_child_pre("uutils-sed", sed_path);
            g.entry("sed".to_string()).or_insert(BinarySpec::Direct {
                pre,
                argv_prefix: vec!["sed".to_string()],
                component_name: "uutils-sed".to_string(),
            });
        }

        // 4. uutils/diffutils (`diff` + `cmp`)
        let diff_path = wasm_dir.join("diffutils.wasm");
        if !off("diffutils.wasm") && diff_path.exists() {
            let pre = self.make_lazy_child_pre("uutils-diffutils", diff_path);
            for cmd in ["diff", "cmp"] {
                g.entry(cmd.to_string()).or_insert_with(|| BinarySpec::Direct {
                    pre: Arc::clone(&pre),
                    argv_prefix: vec!["diffutils".to_string(), cmd.to_string()],
                    component_name: "uutils-diffutils".to_string(),
                });
            }
        }

        // 5. awk-rs
        let awk_path = wasm_dir.join("awk-rs.wasm");
        if !off("awk-rs.wasm") && awk_path.exists() {
            let pre = self.make_lazy_child_pre("awk-rs", awk_path);
            g.entry("awk".to_string()).or_insert(BinarySpec::Direct {
                pre,
                argv_prefix: vec!["awk".to_string()],
                component_name: "awk-rs".to_string(),
            });
        }

        // 6. jaq (`jq` + `jaq` + `yq` + `tomlq` + `xq`)
        let jaq_path = wasm_dir.join("jaq.wasm");
        if !off("jaq.wasm") && jaq_path.exists() {
            let pre = self.make_lazy_child_pre("jaq", jaq_path);
            for cmd in ["jq", "jaq", "yq", "tomlq", "xq"] {
                g.entry(cmd.to_string()).or_insert_with(|| BinarySpec::Direct {
                    pre: Arc::clone(&pre),
                    argv_prefix: vec![cmd.to_string()],
                    component_name: "jaq".to_string(),
                });
            }
        }

        // 7. nanocell-find
        let find_path = wasm_dir.join("find.wasm");
        if !off("find.wasm") && find_path.exists() {
            let pre = self.make_lazy_child_pre("nanocell-find", find_path);
            g.entry("find".to_string()).or_insert(BinarySpec::Direct {
                pre,
                argv_prefix: vec!["find".to_string()],
                component_name: "nanocell-find".to_string(),
            });
        }

        // 8. nanocell-archive (multicall: tar, 7z/7za, zstd/unzstd/zstdcat, xz/unxz/xzcat, bzip2/bunzip2/bzcat, ouch, unar, lsar)
        let archive_path = wasm_dir.join("archive.wasm");
        if !off("archive.wasm") && archive_path.exists() {
            let pre = self.make_lazy_child_pre("nanocell-archive", archive_path);
            for cmd in [
                "tar", "7z", "7za", "zstd", "unzstd", "zstdcat", "xz", "unxz", "xzcat", "bzip2",
                "bunzip2", "bzcat", "ouch", "unar", "lsar",
            ] {
                g.entry(cmd.to_string()).or_insert_with(|| BinarySpec::Direct {
                    pre: Arc::clone(&pre),
                    argv_prefix: vec![cmd.to_string()],
                    component_name: "nanocell-archive".to_string(),
                });
            }
        }

        // 9. nanocell-strings
        let strings_path = wasm_dir.join("strings.wasm");
        if !off("strings.wasm") && strings_path.exists() {
            let pre = self.make_lazy_child_pre("nanocell-strings", strings_path);
            g.entry("strings".to_string()).or_insert(BinarySpec::Direct {
                pre,
                argv_prefix: vec!["strings".to_string()],
                component_name: "nanocell-strings".to_string(),
            });
        }

        // 10. nanocell-curl (WASI 0.3 `wasi:http/client` HTTP/HTTPS client -> `curl`)
        let curl_path = wasm_dir.join("curl.wasm");
        if !off("curl.wasm") && curl_path.exists() {
            let pre = self.make_lazy_http_child_pre("nanocell-curl", curl_path);
            g.entry("curl".to_string()).or_insert(BinarySpec::Direct {
                pre,
                argv_prefix: vec!["curl".to_string()],
                component_name: "nanocell-curl".to_string(),
            });
        }

        // 13. nanocell-wget (WASI 0.3 `wasi:http/client` wget-compatible downloader -> `wget`)
        let wget_path = wasm_dir.join("wget.wasm");
        if !off("wget.wasm") && wget_path.exists() {
            let pre = self.make_lazy_http_child_pre("nanocell-wget", wget_path);
            g.entry("wget".to_string()).or_insert(BinarySpec::Direct {
                pre,
                argv_prefix: vec!["wget".to_string()],
                component_name: "nanocell-wget".to_string(),
            });
        }

        // 14. nanocell-xh (WASI 0.3 `wasi:http/client` HTTPie-style client -> `xh`, `http`, `https`)
        let xh_path = wasm_dir.join("xh.wasm");
        if !off("xh.wasm") && xh_path.exists() {
            let pre = self.make_lazy_http_child_pre("nanocell-xh", xh_path);
            for cmd in ["xh", "http", "https"] {
                g.entry(cmd.to_string()).or_insert_with(|| BinarySpec::Direct {
                    pre: Arc::clone(&pre),
                    argv_prefix: vec![cmd.to_string()],
                    component_name: "nanocell-xh".to_string(),
                });
            }
        }

        // 12. nanocell-git (WASI 0.3 gitoxide read-only `git` CLI -> `git`)
        let git_path = wasm_dir.join("git.wasm");
        if !off("git.wasm") && git_path.exists() {
            let pre = self.make_lazy_http_child_pre("nanocell-git", git_path);
            g.entry("git".to_string()).or_insert(BinarySpec::Direct {
                pre,
                argv_prefix: vec!["git".to_string()],
                component_name: "nanocell-git".to_string(),
            });
        }

        Ok(all_stats)
    }

    pub fn get(&self, cmd_name: &str) -> Option<BinarySpec> {
        self.entries.read().unwrap().get(cmd_name).cloned()
    }

    pub fn has(&self, cmd_name: &str) -> bool {
        self.entries.read().unwrap().contains_key(cmd_name)
    }

    pub fn list_commands(&self) -> Vec<String> {
        let mut names: Vec<String> = self.entries.read().unwrap().keys().cloned().collect();
        names.sort();
        names
    }
}

/// Whether `file` (e.g. `"rg.wasm"`) is listed in `disabled` (with/without `.wasm`, case-insensitive).
fn is_wasm_disabled(disabled: &[String], file: &str) -> bool {
    let stem = file.trim_end_matches(".wasm");
    let alias = if stem == "awk-rs" { Some("awk") } else { None };
    disabled.iter().any(|d| {
        let d = d.trim().to_ascii_lowercase();
        let d = d.trim_end_matches(".wasm");
        d == stem || Some(d) == alias
    })
}

pub fn default_max_open_handles() -> usize {
    DEFAULT_MAX_OPEN_HANDLES
}
