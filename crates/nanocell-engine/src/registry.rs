use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;

use nanocell_vfs::VirtualDeviceRegistry;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Engine, ResourceLimiter, Result, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::p3::bindings::CommandPre;
use wasmtime_wasi::{I32Exit, WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpHooks, WasiHttpView};

use crate::aot::{AotCache, AotLoadStats};
use crate::builtins::{ALL_NATIVE_BUILTIN_SPECS, NativeBuiltinKind};
use crate::fs_p3::{
    DevicePolicyChecker, HasNanocellFs, NanocellFsState, NanocellFsView, ProcessDevIo, SharedVfs,
    add_to_linker as add_fs_to_linker,
};
use crate::net::{
    NetworkBlockTracker, NetworkPolicy, send_request_with_policy_tracked,
};
use crate::pipes::BytePipe;

/// Default per-store WASI linear memory limit (256 MiB).
pub const DEFAULT_MEMORY_LIMIT_BYTES: usize = 256 * 1024 * 1024;

/// Default shared elastic memory pool ceiling across concurrent WASI stores (512 MiB).
pub const DEFAULT_TOTAL_MEMORY_LIMIT_BYTES: usize = 512 * 1024 * 1024;

/// Derive the default per-store WASI memory limit from a configured shared pool ceiling:
/// - `pool <= 256 MiB`: `pool` (single tool can use up to the entire small pool)
/// - `pool > 256 MiB`: `max(256 MiB, pool / 2)` (e.g. `512 MiB` pool -> `256 MiB` per tool;
///   `1024 MiB` pool -> `512 MiB` per tool)
#[inline]
pub fn derive_per_store_memory_limit(pool_bytes: usize) -> usize {
    if pool_bytes <= DEFAULT_MEMORY_LIMIT_BYTES {
        pool_bytes
    } else {
        (pool_bytes / 2).max(DEFAULT_MEMORY_LIMIT_BYTES)
    }
}

/// Lock-free shared elastic memory pool ledger across concurrent WASI stores.
///
/// Each store starts at 0 bytes reserved, lazily claims bytes on `memory_growing`,
/// and immediately returns all reserved bytes to the pool when the store drops.
#[derive(Debug)]
pub struct SharedMemoryBudget {
    limit_bytes: AtomicUsize,
    used_bytes: AtomicUsize,
}

impl SharedMemoryBudget {
    pub fn new(limit_bytes: usize) -> Self {
        Self {
            limit_bytes: AtomicUsize::new(limit_bytes),
            used_bytes: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub fn limit_bytes(&self) -> usize {
        self.limit_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn set_limit_bytes(&self, limit_bytes: usize) {
        self.limit_bytes.store(limit_bytes, Ordering::Relaxed);
    }

    #[inline]
    pub fn used_bytes(&self) -> usize {
        self.used_bytes.load(Ordering::Relaxed)
    }

    /// Atomically reserve `delta` bytes if `used + delta <= limit_bytes`.
    pub fn try_reserve(&self, delta: usize) -> bool {
        if delta == 0 {
            return true;
        }
        let cap = self.limit_bytes.load(Ordering::Relaxed);
        let mut cur = self.used_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(delta) else {
                return false;
            };
            if next > cap {
                return false;
            }
            match self.used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Return `bytes` back to the shared pool (saturating to prevent underflow).
    pub fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut cur = self.used_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(bytes);
            match self.used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Wasmtime [`ResourceLimiter`] enforcing both a per-store linear memory cap and
/// an engine-wide [`SharedMemoryBudget`] elastic pool, automatically releasing all
/// claimed bytes back to the pool when the store is dropped.
pub struct BudgetedStoreLimits {
    inner: StoreLimits,
    budget: Option<Arc<SharedMemoryBudget>>,
    reserved_bytes: usize,
    last_grow_delta: usize,
}

impl BudgetedStoreLimits {
    pub fn new(store_limit_bytes: usize, budget: Option<Arc<SharedMemoryBudget>>) -> Self {
        let effective_store_limit = match &budget {
            Some(b) => store_limit_bytes.min(b.limit_bytes()),
            None => store_limit_bytes,
        };
        let inner = StoreLimitsBuilder::new()
            .memory_size(effective_store_limit)
            .instances(64)
            .tables(64)
            .build();
        Self {
            inner,
            budget,
            reserved_bytes: 0,
            last_grow_delta: 0,
        }
    }

    #[inline]
    pub fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }
}

impl ResourceLimiter for BudgetedStoreLimits {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool> {
        self.last_grow_delta = 0;
        if let Some(max) = maximum
            && desired > max
        {
            return Ok(false);
        }
        if !self.inner.memory_growing(current, desired, maximum)? {
            return Ok(false);
        }
        if desired > current
            && let Some(budget) = &self.budget
        {
            let delta = desired - current;
            if !budget.try_reserve(delta) {
                return Ok(false);
            }
            self.reserved_bytes = self.reserved_bytes.saturating_add(delta);
            self.last_grow_delta = delta;
        }
        Ok(true)
    }

    fn memory_grow_failed(&mut self, _error: wasmtime::Error) -> Result<()> {
        let delta = std::mem::take(&mut self.last_grow_delta);
        if delta > 0 {
            self.reserved_bytes = self.reserved_bytes.saturating_sub(delta);
            if let Some(budget) = &self.budget {
                budget.release(delta);
            }
        }
        Ok(())
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool> {
        self.inner.table_growing(current, desired, maximum)
    }

    fn instances(&self) -> usize {
        self.inner.instances()
    }

    fn tables(&self) -> usize {
        self.inner.tables()
    }

    fn memories(&self) -> usize {
        self.inner.memories()
    }
}

impl Drop for BudgetedStoreLimits {
    fn drop(&mut self) {
        if let Some(budget) = &self.budget {
            budget.release(self.reserved_bytes);
        }
    }
}

/// Default WASI 0.3 `.wasm` component filenames bundled in the toolbox.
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
    "bc.wasm",
    "strings.wasm",
    "utils.wasm",
    "xml.wasm",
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
pub const NATIVE_BUILTIN_COMMANDS: &[&str] = &[
    "bash", "brush", "cal", "chmod", "dadd", "date", "ddiff", "df", "du", "env", "grep", "mktemp",
    "nl", "pwd", "readlink", "realpath", "sh", "sleep", "sqlite3", "stat", "timeout", "tree", "wc",
    "which", "xargs",
];

/// Standalone WASI 0.3 RIIR CLI tools bundled in `wasm/` (static fallback when no
/// `nanocell-toolbox.toml` / `toolbox-manifest.json` manifest is present).
pub const WASM_TOOLBOX_COMMANDS: &[&str] = &[
    "7z", "7za", "awk", "bc", "bunzip2", "bzcat", "bzip2", "cmp", "column", "curl", "diff",
    "dos2unix", "envsubst", "file", "find", "git", "gron", "gunzip", "gzip", "html2md", "htmlq",
    "http", "https", "iconv", "jaq", "jo", "jq", "lsar", "ouch", "patch", "rev", "rg", "sed",
    "semver", "strings", "tar", "tomlq", "tree", "ulid", "unar", "unix2dos", "unxz", "unzip",
    "unzstd", "urldecode", "urlencode", "uuid", "uuidgen", "wget", "xh", "xmllint", "xmlstarlet",
    "xq", "xxd", "xz", "xzcat", "yq", "zcat", "zip", "zstd", "zstdcat",
];

/// Sorted deduplicated union of all default toolbox commands.
pub fn default_toolbox_commands() -> Vec<String> {
    let mut all: Vec<String> = UUTILS_COREUTILS_COMMANDS
        .iter()
        .chain(NATIVE_BUILTIN_COMMANDS.iter())
        .chain(WASM_TOOLBOX_COMMANDS.iter())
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
    pub limits: BudgetedStoreLimits,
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
        let _guard = crate::lock_or_recover(&self.init_lock);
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
    TimeoutBuiltin,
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
    pub memory_budget: Option<Arc<SharedMemoryBudget>>,
    pub deadline: Option<Instant>,
    pub abort_flag: Arc<AtomicBool>,
    pub network_policy: Arc<NetworkPolicy>,
    pub network_blocks: Arc<NetworkBlockTracker>,
}

impl ChildRunContext {
    /// Returns `true` when the parent execution has been aborted or exceeded its deadline.
    #[inline]
    pub fn is_cancelled(&self) -> bool {
        self.abort_flag.load(Ordering::Relaxed)
            || self.deadline.is_some_and(|dl| Instant::now() >= dl)
    }
}

pub(crate) struct ChildStoreParams {
    pub wasi: WasiCtx,
    pub vfs: SharedVfs,
    pub devices: Arc<VirtualDeviceRegistry>,
    pub dev_io: ProcessDevIo,
    pub device_policy: Option<DevicePolicyChecker>,
    pub cwd: String,
    pub env: Vec<(String, String)>,
    pub max_open_handles: usize,
    pub single_root_preopen: bool,
    pub network_policy: Arc<NetworkPolicy>,
    pub network_blocks: Arc<NetworkBlockTracker>,
    pub memory_limit_bytes: usize,
    pub memory_budget: Option<Arc<SharedMemoryBudget>>,
}

pub(crate) fn build_child_store(engine: &Engine, params: ChildStoreParams) -> Store<ChildState> {
    let state = ChildState {
        wasi: params.wasi,
        table: ResourceTable::new(),
        fs: NanocellFsState::new(
            params.vfs,
            params.devices,
            params.dev_io,
            params.device_policy,
            params.cwd,
            params.env,
            params.max_open_handles,
        )
        .with_single_root_preopen(params.single_root_preopen),
        http: WasiHttpCtx::new(),
        http_hooks: NanocellHttpHooks {
            network_policy: params.network_policy,
            network_blocks: params.network_blocks,
        },
        limits: BudgetedStoreLimits::new(params.memory_limit_bytes, params.memory_budget),
    };
    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limits);
    store.epoch_deadline_async_yield_and_update(1);
    store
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

    let mut store = build_child_store(
        &ctx.engine,
        ChildStoreParams {
            wasi: builder.build(),
            vfs: Arc::clone(&ctx.vfs),
            devices: Arc::clone(&ctx.devices),
            dev_io,
            device_policy: ctx.device_policy.clone(),
            cwd: ctx.cwd.clone(),
            env: if resolved.uses_initial_cwd {
                Vec::new()
            } else {
                ctx.env.clone()
            },
            max_open_handles: ctx.max_open_handles,
            single_root_preopen: resolved.uses_initial_cwd,
            network_policy: Arc::clone(&ctx.network_policy),
            network_blocks: Arc::clone(&ctx.network_blocks),
            memory_limit_bytes: ctx.memory_limit_bytes,
            memory_budget: ctx.memory_budget.clone(),
        },
    );

    match resolved.pre.instantiate_async(&mut store).await {
        Ok(cmd) => {
            let res = store
                .run_concurrent(async move |s| cmd.wasi_cli_run().call_run(s).await)
                .await;
            extract_exit_code(res)
        }
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("nanocell: instantiate error: {e}\n").as_bytes())
                .await;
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
    entries: RwLock<HashMap<String, Arc<BinarySpec>>>,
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

    fn reject_core_wasm_header(name: &str, header: &[u8]) -> Result<()> {
        if header.len() >= 8 && &header[..4] == b"\0asm" && header[6] == 0 && header[7] == 0 {
            return Err(wasmtime::format_err!(
                "component '{name}' is a core WebAssembly module (layer 0); expected a WASI 0.3 (wasm32-wasip3) Component exporting wasi:cli/run"
            ));
        }
        Ok(())
    }

    fn instantiate_http_child_pre(&self, comp: &Component) -> Result<ResolvedCommand> {
        let uses_initial_cwd = component_uses_initial_cwd(&self.engine, comp);
        let pre = Arc::new(CommandPre::new(self.http_child_linker.instantiate_pre(comp)?)?);
        Ok(ResolvedCommand {
            pre,
            uses_initial_cwd,
        })
    }

    pub fn load_child_pre(&self, name: &str, wasm_path: &Path) -> Result<(ResolvedCommand, AotLoadStats)> {
        if let Ok(mut f) = std::fs::File::open(wasm_path) {
            let mut header = [0u8; 8];
            if f.read_exact(&mut header).is_ok() {
                Self::reject_core_wasm_header(name, &header)?;
            }
        }
        let (comp, stats) = self.cache.load_from_file(&self.engine, name, wasm_path)?;
        Ok((self.instantiate_http_child_pre(&comp)?, stats))
    }

    pub fn load_child_pre_bytes(
        &self,
        name: &str,
        wasm_bytes: &[u8],
    ) -> Result<(ResolvedCommand, AotLoadStats)> {
        Self::reject_core_wasm_header(name, wasm_bytes)?;
        let (comp, stats) = self.cache.load_from_bytes(&self.engine, name, wasm_bytes)?;
        Ok((self.instantiate_http_child_pre(&comp)?, stats))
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
    /// previously registered Wasm component (e.g. routing `python3`/`node` directly in-process).
    pub fn register_native_command(
        &self,
        cmd_name: &str,
        name: impl Into<String>,
        handler: NativeCommandHandler,
    ) {
        crate::write_or_recover(&self.entries).insert(
            cmd_name.to_string(),
            Arc::new(BinarySpec::NativeCommand {
                handler,
                name: name.into(),
            }),
        );
    }

    /// Remove a command from the registry. Returns `true` if an entry existed.
    pub fn unregister(&self, cmd_name: &str) -> bool {
        crate::write_or_recover(&self.entries)
            .remove(cmd_name)
            .is_some()
    }

    fn insert_wasip3_entries(
        &self,
        cmd_name: &str,
        comp_name: String,
        pre: ResolvedCommand,
        custom_prefix: Option<Vec<String>>,
        aliases: Vec<String>,
    ) {
        let lazy = self.wrap_loaded_pre(&comp_name, pre);
        let mut g = crate::write_or_recover(&self.entries);
        let names = std::iter::once(cmd_name.to_string())
            .chain(aliases.into_iter().filter(|a| !a.is_empty() && a != cmd_name));
        for name in names {
            let argv_prefix = custom_prefix.clone().unwrap_or_else(|| vec![name.clone()]);
            g.insert(
                name,
                Arc::new(BinarySpec::Direct {
                    pre: Arc::clone(&lazy),
                    argv_prefix,
                    component_name: comp_name.clone(),
                }),
            );
        }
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
        self.insert_wasip3_entries(cmd_name, comp_name, pre, opts.argv_prefix, opts.aliases);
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
        self.insert_wasip3_entries(cmd_name, comp_name, pre, opts.argv_prefix, opts.aliases);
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

    /// Lazily register the pure-Rust WASI 0.3 toolbox components (`coreutils`, `rg`, `sed`,
    /// `diffutils`, `awk-rs`, `jaq`, `find`, `tar`, `strings`, `curl`, `wget`, `xh`, `git`) plus
    /// native Rust builtins from `wasm_dir`. Components are only mapped and linked on first use.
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
        let mut g = crate::write_or_recover(&self.entries);

        // 0. Fast native Rust builtins (0 Wasm instantiation overhead, exact GNU/POSIX parity)
        for &(name, kind) in ALL_NATIVE_BUILTIN_SPECS {
            g.entry(name.to_string())
                .or_insert_with(|| Arc::new(BinarySpec::NativeBuiltin(kind)));
        }
        g.entry("grep".to_string())
            .or_insert_with(|| Arc::new(BinarySpec::GrepBuiltin));
        g.entry("env".to_string())
            .or_insert_with(|| Arc::new(BinarySpec::EnvBuiltin));
        g.entry("timeout".to_string())
            .or_insert_with(|| Arc::new(BinarySpec::TimeoutBuiltin));
        g.entry("xargs".to_string())
            .or_insert_with(|| Arc::new(BinarySpec::XargsBuiltin));
        g.entry("which".to_string())
            .or_insert_with(|| Arc::new(BinarySpec::WhichBuiltin));
        for shell_name in ["sh", "bash", "brush"] {
            g.entry(shell_name.to_string())
                .or_insert_with(|| Arc::new(BinarySpec::ShellBuiltin));
        }

        // 1. Prefer declarative manifest self-discovery (`nanocell-toolbox.toml` or
        //    `toolbox-manifest.json` in `wasm_dir` or its parent package root) so new or
        //    consolidated components in `@nanocell/toolbox` take effect without host edits.
        if let Some(discovered) = crate::manifest::discover_toolbox_manifest(wasm_dir) {
            for comp in discovered {
                if off(&comp.file) || off(&comp.id) || !comp.wasm_path.exists() {
                    continue;
                }
                let pre = if comp.needs_http {
                    self.make_lazy_http_child_pre(&comp.component_name, comp.wasm_path)
                } else {
                    self.make_lazy_child_pre(&comp.component_name, comp.wasm_path)
                };
                if comp.file == "rg.wasm" {
                    g.entry("rg".to_string())
                        .or_insert_with(|| Arc::new(BinarySpec::RgWrapper { rg_pre: pre }));
                    continue;
                }
                for cmd in comp.commands.iter().chain(comp.aliases.iter()) {
                    let argv_prefix = match &comp.multicall_argv0 {
                        Some(argv0) => vec![argv0.clone(), cmd.clone()],
                        None => vec![cmd.clone()],
                    };
                    g.entry(cmd.clone()).or_insert_with(|| {
                        Arc::new(BinarySpec::Direct {
                            pre: Arc::clone(&pre),
                            argv_prefix,
                            component_name: comp.component_name.clone(),
                        })
                    });
                }
            }
            return Ok(Vec::new());
        }

        // 2. Backwards-compatible static fallback for legacy toolbox directories without a manifest.
        for spec in TOOLBOX_SPECS {
            let path = wasm_dir.join(spec.file);
            if off(spec.file) || !path.exists() {
                continue;
            }
            let pre = if spec.needs_http {
                self.make_lazy_http_child_pre(spec.component_name, path)
            } else {
                self.make_lazy_child_pre(spec.component_name, path)
            };
            if spec.file == "rg.wasm" {
                g.entry("rg".to_string())
                    .or_insert_with(|| Arc::new(BinarySpec::RgWrapper { rg_pre: pre }));
                continue;
            }
            for &cmd in spec.commands {
                let argv_prefix = match spec.multicall_argv0 {
                    Some(argv0) => vec![argv0.to_string(), cmd.to_string()],
                    None => vec![cmd.to_string()],
                };
                g.entry(cmd.to_string()).or_insert_with(|| {
                    Arc::new(BinarySpec::Direct {
                        pre: Arc::clone(&pre),
                        argv_prefix,
                        component_name: spec.component_name.to_string(),
                    })
                });
            }
        }

        Ok(Vec::new())
    }

    pub(crate) fn get_arc(&self, cmd_name: &str) -> Option<Arc<BinarySpec>> {
        crate::read_or_recover(&self.entries)
            .get(cmd_name)
            .map(Arc::clone)
    }

    pub fn get(&self, cmd_name: &str) -> Option<BinarySpec> {
        self.get_arc(cmd_name).map(|arc| (*arc).clone())
    }

    pub fn has(&self, cmd_name: &str) -> bool {
        crate::read_or_recover(&self.entries).contains_key(cmd_name)
    }

    pub fn list_commands(&self) -> Vec<String> {
        let mut names: Vec<String> = crate::read_or_recover(&self.entries)
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }
}

struct ToolboxSpec {
    file: &'static str,
    component_name: &'static str,
    multicall_argv0: Option<&'static str>,
    commands: &'static [&'static str],
    needs_http: bool,
}

const TOOLBOX_SPECS: &[ToolboxSpec] = &[
    ToolboxSpec {
        file: "coreutils.wasm",
        component_name: "uutils-coreutils",
        multicall_argv0: Some("coreutils"),
        commands: UUTILS_COREUTILS_COMMANDS,
        needs_http: false,
    },
    ToolboxSpec {
        file: "rg.wasm",
        component_name: "ripgrep",
        multicall_argv0: None,
        commands: &["rg"],
        needs_http: false,
    },
    ToolboxSpec {
        file: "sed.wasm",
        component_name: "uutils-sed",
        multicall_argv0: None,
        commands: &["sed"],
        needs_http: false,
    },
    ToolboxSpec {
        file: "diffutils.wasm",
        component_name: "uutils-diffutils",
        multicall_argv0: Some("diffutils"),
        commands: &["diff", "cmp"],
        needs_http: false,
    },
    ToolboxSpec {
        file: "awk-rs.wasm",
        component_name: "awk-rs",
        multicall_argv0: None,
        commands: &["awk"],
        needs_http: false,
    },
    ToolboxSpec {
        file: "jaq.wasm",
        component_name: "jaq",
        multicall_argv0: None,
        commands: &["jq", "jaq", "yq", "tomlq", "xq"],
        needs_http: false,
    },
    ToolboxSpec {
        file: "find.wasm",
        component_name: "nanocell-find",
        multicall_argv0: None,
        commands: &["find"],
        needs_http: false,
    },
    ToolboxSpec {
        file: "archive.wasm",
        component_name: "nanocell-archive",
        multicall_argv0: None,
        commands: &[
            "tar", "zip", "unzip", "gzip", "gunzip", "zcat", "7z", "7za", "zstd", "unzstd",
            "zstdcat", "xz", "unxz", "xzcat", "bzip2", "bunzip2", "bzcat", "ouch", "unar", "lsar",
        ],
        needs_http: false,
    },
    ToolboxSpec {
        file: "bc.wasm",
        component_name: "nanocell-bc",
        multicall_argv0: None,
        commands: &["bc"],
        needs_http: false,
    },
    ToolboxSpec {
        file: "strings.wasm",
        component_name: "nanocell-strings",
        multicall_argv0: None,
        commands: &["strings"],
        needs_http: false,
    },
    ToolboxSpec {
        file: "utils.wasm",
        component_name: "nanocell-utils",
        multicall_argv0: None,
        commands: &[
            "iconv", "dos2unix", "unix2dos", "jo", "gron", "patch", "file", "xxd", "column", "rev",
            "strings", "tree", "envsubst", "uuidgen", "uuid", "ulid", "urlencode", "urldecode",
            "semver",
        ],
        needs_http: false,
    },
    ToolboxSpec {
        file: "xml.wasm",
        component_name: "nanocell-xml",
        multicall_argv0: None,
        commands: &["xmllint", "xmlstarlet", "htmlq", "html2md"],
        needs_http: false,
    },
    ToolboxSpec {
        file: "curl.wasm",
        component_name: "nanocell-curl",
        multicall_argv0: None,
        commands: &["curl", "wget", "xh", "http", "https"],
        needs_http: true,
    },
    ToolboxSpec {
        file: "wget.wasm",
        component_name: "nanocell-wget",
        multicall_argv0: None,
        commands: &["wget"],
        needs_http: true,
    },
    ToolboxSpec {
        file: "xh.wasm",
        component_name: "nanocell-xh",
        multicall_argv0: None,
        commands: &["xh", "http", "https"],
        needs_http: true,
    },
    ToolboxSpec {
        file: "git.wasm",
        component_name: "nanocell-git",
        multicall_argv0: None,
        commands: &["git"],
        needs_http: true,
    },
];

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_and_toolbox_command_lists_stay_in_sync() {
        let mut expected_native: Vec<&str> = ALL_NATIVE_BUILTIN_SPECS
            .iter()
            .map(|(name, _)| *name)
            .chain([
                "bash", "brush", "env", "grep", "sh", "timeout", "which", "xargs",
            ])
            .collect();
        expected_native.sort_unstable();
        assert_eq!(NATIVE_BUILTIN_COMMANDS, expected_native.as_slice());

        let mut expected_wasm: Vec<&str> = TOOLBOX_SPECS
            .iter()
            .filter(|s| s.file != "coreutils.wasm")
            .flat_map(|s| s.commands.iter().copied())
            .collect();
        expected_wasm.sort_unstable();
        expected_wasm.dedup();
        assert_eq!(WASM_TOOLBOX_COMMANDS, expected_wasm.as_slice());
    }

    #[test]
    fn registry_autodiscovers_commands_and_aliases_from_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let wasm_dir = tmp.path().join("wasm");
        std::fs::create_dir_all(&wasm_dir).unwrap();
        std::fs::write(wasm_dir.join("custom-pack.wasm"), b"\0asm\x0d\0\x01\0").unwrap();
        std::fs::write(wasm_dir.join("disabled-pack.wasm"), b"\0asm\x0d\0\x01\0").unwrap();
        std::fs::write(
            tmp.path().join("nanocell-toolbox.toml"),
            r#"
schema_version = 1
id = "base"
name = "@nanocell/toolbox"
version = "0.3.2"
abi = "wasip3"

[[components]]
id = "custom"
wasm = "wasm/custom-pack.wasm"
component_name = "nanocell-custom-pack"
commands = ["brand-new-cmd", "second-cmd"]
aliases = ["brand-alias"]
capabilities = { network = false }

[[components]]
id = "disabled-one"
wasm = "wasm/disabled-pack.wasm"
component_name = "nanocell-disabled"
commands = ["should-not-register"]
"#,
        )
        .unwrap();

        let engine = Engine::default();
        let cache = AotCache::new(None).unwrap();
        let registry = EngineRegistry::new(engine, cache).unwrap();
        registry
            .register_default_toolbox_filtered(&wasm_dir, &["disabled-one".to_string()])
            .unwrap();

        assert!(registry.has("brand-new-cmd"));
        assert!(registry.has("second-cmd"));
        assert!(registry.has("brand-alias"));
        assert!(!registry.has("should-not-register"));
    }

    #[test]
    fn shared_memory_budget_claims_lazily_caps_concurrent_stores_and_releases_on_drop() {
        let mib = 1024 * 1024;
        assert_eq!(DEFAULT_MEMORY_LIMIT_BYTES, 256 * mib);
        assert_eq!(DEFAULT_TOTAL_MEMORY_LIMIT_BYTES, 512 * mib);
        assert_eq!(derive_per_store_memory_limit(512 * mib), 256 * mib);
        assert_eq!(derive_per_store_memory_limit(1024 * mib), 512 * mib);
        assert_eq!(derive_per_store_memory_limit(128 * mib), 128 * mib);
        assert_eq!(derive_per_store_memory_limit(4 * mib), 4 * mib);

        let budget = Arc::new(SharedMemoryBudget::new(512 * mib));
        assert_eq!(budget.used_bytes(), 0);

        {
            let mut s1 = BudgetedStoreLimits::new(256 * mib, Some(Arc::clone(&budget)));
            let mut s2 = BudgetedStoreLimits::new(256 * mib, Some(Arc::clone(&budget)));
            let mut s3 = BudgetedStoreLimits::new(256 * mib, Some(Arc::clone(&budget)));

            // Store 1 grows to 200 MiB (under 256 MiB per-store and 512 MiB pool)
            assert!(s1.memory_growing(0, 200 * mib, None).unwrap());
            assert_eq!(budget.used_bytes(), 200 * mib);
            // Store 1 cannot exceed its 256 MiB per-store cap
            assert!(!s1.memory_growing(200 * mib, 300 * mib, None).unwrap());
            assert_eq!(budget.used_bytes(), 200 * mib);

            // Store 2 grows to 256 MiB -> pool now at 456 MiB
            assert!(s2.memory_growing(0, 256 * mib, None).unwrap());
            assert_eq!(budget.used_bytes(), 456 * mib);

            // Store 3 tries to grow to 100 MiB -> rejected because 456 + 100 > 512 MiB pool!
            assert!(!s3.memory_growing(0, 100 * mib, None).unwrap());
            // Store 3 can still take the remaining 56 MiB
            assert!(s3.memory_growing(0, 56 * mib, None).unwrap());
            assert_eq!(budget.used_bytes(), 512 * mib);

            // Drop store 1 -> 200 MiB immediately returned to the pool
            drop(s1);
            assert_eq!(budget.used_bytes(), 312 * mib);

            // Store 3 can now elastically claim another 100 MiB from the freed pool
            assert!(s3.memory_growing(56 * mib, 156 * mib, None).unwrap());
            assert_eq!(budget.used_bytes(), 412 * mib);
        }

        // All stores dropped -> pool drops straight back to 0!
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn budgeted_store_limits_releases_delta_on_memory_grow_failed() {
        let mib = 1024 * 1024;
        let budget = Arc::new(SharedMemoryBudget::new(64 * mib));
        let mut limits = BudgetedStoreLimits::new(32 * mib, Some(Arc::clone(&budget)));

        assert!(limits.memory_growing(0, 10 * mib, None).unwrap());
        assert_eq!(budget.used_bytes(), 10 * mib);
        assert_eq!(limits.reserved_bytes(), 10 * mib);

        // Second grow succeeds in limiter, then OS allocation fails -> must roll back only the 8 MiB delta.
        assert!(limits.memory_growing(10 * mib, 18 * mib, None).unwrap());
        assert_eq!(budget.used_bytes(), 18 * mib);
        limits
            .memory_grow_failed(wasmtime::format_err!("simulated OS mmap failure"))
            .unwrap();
        assert_eq!(budget.used_bytes(), 10 * mib);
        assert_eq!(limits.reserved_bytes(), 10 * mib);

        drop(limits);
        assert_eq!(budget.used_bytes(), 0);
    }
}
