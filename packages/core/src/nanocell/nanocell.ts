import {
  NativeDeviceRegistryAdapter,
  NativeVfsAdapter,
  NativeWasmEngine,
  execNativeMonty,
  execNativeQuickJs,
  getSharedNativeEngine,
  type HostMountInfo,
  type JsAotLoadStats,
  type JsRegisterWasmOptions,
} from '@nanocell/native';
import {
  BrushRuntime,
  MontyRuntime,
  QuickJsRuntime,
  type MontyExecOptions,
  type QuickJsExecOptions,
} from '../runtimes/index.js';
import {
  joinPath,
  normalizePath,
  type CommitResult,
  type DiffEntry,
  type SnapshotInfo,
  type Vfs,
  type VfsQuota,
} from '@nanocell/vfs';
import {
  HostCommandBus,
  MemoryAuditLog,
  PtcToolBus,
  WasiHost,
  type AuditSink,
  type HostCommandHandler,
  type PolicyVfsOptions,
  type VirtualDeviceRegistry,
  type VirtualDeviceSpec,
} from '@nanocell/wasi-host';
import {
  configToNanocellOptions,
  loadNanocellConfig,
  type NanocellConfigFile,
} from '../config.js';
import {
  loadToolbox as loadToolboxManifestIntoTarget,
  type LoadToolboxOptions,
  type LoadedToolboxResult,
  type ToolPackManifest,
} from '../toolbox-loader.js';
import {
  DEFAULT_OS_SANDBOX_BACKEND,
  DEFAULT_OS_SANDBOX_MODULE,
  OsSandboxUnavailableError,
  isOsSandboxRuntimeInstance,
  loadOsSandboxRuntime,
  resolveOsSandboxBackend,
  type OsSandboxExecOptions,
  type OsSandboxRuntimeFactory,
  type OsSandboxRuntimeLike,
  type OsSandboxRuntimeOptions,
} from '../os-sandbox-loader.js';
import {
  createPolicyView,
  execRouted,
  type ExecOrchestratorContext,
} from './exec-orchestrator.js';
import { createNanocellFs, seedVfsFiles } from './fs-facade.js';
import { createMountCommandHandler, executeMountRequest } from './mount-approval.js';
import { createPtcFacade, registerMountPtcTool } from './ptc-facade.js';
import type {
  MountRequestHandler,
  MountRequestOptions,
  MountRequestOutcome,
  NanocellAtomicOptions,
  NanocellExecOptions,
  NanocellExecResult,
  NanocellFs,
  NanocellJsExecResult,
  NanocellOsConfig,
  NanocellOsRuntimeOpts,
  NanocellMountConfig,
  NanocellOptions,
  NanocellPlugin,
  NanocellPluginInput,
  NanocellPolicyView,
  NanocellPtc,
  NanocellPyExecResult,
  NanocellSeedFilesOptions,
  SeedFilesMap,
} from './types.js';
import { NanocellVfsStorage } from './vfs-storage.js';
import {
  mountStdlibLayer,
  syncVirtualBin,
  syncVirtualPtcTools,
  syncVirtualStdlib,
} from './virtual-layers.js';

interface ParsedOsState {
  disabled: boolean;
  available: boolean;
  moduleSpecifier: string;
  factory?: OsSandboxRuntimeFactory;
  runtimeOpts: NanocellOsRuntimeOpts;
  ownsInstance: boolean;
  initialInstance: OsSandboxRuntimeLike | null;
}

function parseOsConfig(osCfg: NanocellOsConfig | undefined): ParsedOsState {
  if (osCfg === false) {
    return {
      disabled: true,
      available: false,
      moduleSpecifier: DEFAULT_OS_SANDBOX_MODULE,
      runtimeOpts: {},
      ownsInstance: false,
      initialInstance: null,
    };
  }
  if (isOsSandboxRuntimeInstance(osCfg)) {
    return {
      disabled: false,
      available: true,
      moduleSpecifier: DEFAULT_OS_SANDBOX_MODULE,
      runtimeOpts: {},
      ownsInstance: false,
      initialInstance: osCfg,
    };
  }
  const disabled = osCfg?.enabled === false;
  const moduleSpecifier = osCfg?.moduleSpecifier ?? DEFAULT_OS_SANDBOX_MODULE;
  const factory = osCfg?.factory;
  const runtimeOpts: NanocellOsRuntimeOpts = {
    backend: osCfg?.backend ?? DEFAULT_OS_SANDBOX_BACKEND,
    native: osCfg?.native,
    memoryMiB: osCfg?.memoryMiB,
    distro: osCfg?.distro,
    network: osCfg?.network,
    persist: osCfg?.persist,
    jit: osCfg?.jit,
    kernelOptions: osCfg?.kernelOptions,
  };
  const available =
    !disabled &&
    (Boolean(factory) ||
      resolveOsSandboxBackend(runtimeOpts.backend, {
        moduleSpecifier,
        native: runtimeOpts.native,
      }) !== null);

  return {
    disabled,
    available,
    moduleSpecifier,
    factory,
    runtimeOpts,
    ownsInstance: true,
    initialInstance: null,
  };
}

/**
 * Unified Nanocell Sandbox Orchestrator bridging:
 * - Authority state: Rust `NativeVfsAdapter` (SQLite / CoW Overlay / MountVfs / virtual layers)
 * - Capability & microkernel layer: `@nanocell/wasi-host` (`PolicyVfs`, `HostCommandBus`, `PtcToolBus`, `AuditLog`)
 * - Core Sandbox: Rust QuickJS-NG + Oxc (`QuickJsRuntime`), Monty Python 3 (`MontyRuntime`), and
 *   Wasmtime 51 Brush Bash 5 + `@nanocell/toolbox` WASI 0.3 base tools (`BrushRuntime`) with direct Rust shell-to-interpreter bridges
 * - OS Sandbox (optional fallback): `@nanocell/runtime-wasm-os` / `NativeOsSandboxRuntime` / `DockerRuntime`
 */
export class Nanocell {
  /** Raw host-privileged VFS backing this sandbox (bypasses `PolicyVfs`). Prefer `cell.fs` for normal operations. */
  readonly vfs: Vfs;
  /** Ergonomic sandbox filesystem facade (`privileged: false` by default; pass `{ privileged: true }` to bypass `PolicyVfs`). */
  readonly fs: NanocellFs;
  readonly host: WasiHost;
  /** Bash / OS Sandbox Shell CLI command bus (`nanocell-mount`, custom shell commands). */
  readonly commandBus: HostCommandBus;
  /** Core Sandbox QuickJS & Monty structured binary-safe PTC tool bus. */
  readonly ptcBus: PtcToolBus;
  /** Style-1 ergonomic Core Sandbox PTC tool registration & `.d.ts`/`.pyi` stub namespace. */
  readonly ptc: NanocellPtc;
  readonly devices: VirtualDeviceRegistry;
  readonly audit: MemoryAuditLog;
  readonly workDir: string;
  readonly homeDir: string;
  readonly timezone?: string;
  readonly ptcToolsDir: string;
  /**
   * True when OS Sandbox fallback is enabled AND either an explicit OS Sandbox runtime/factory was provided
   * or the selected OS Sandbox backend is available.
   */
  readonly osAvailable: boolean;

  private readonly storage: NanocellVfsStorage;
  private readonly nativeExecVfs: NativeVfsAdapter | null;
  private readonly nativeDevices: NativeDeviceRegistryAdapter | null;
  private readonly customNativeEngine?: NativeWasmEngine;
  private isolatedNativeEngine?: NativeWasmEngine;
  private readonly defaultEnv?: Readonly<Record<string, string>>;
  private readonly onMountRequest?: MountRequestHandler;
  private readonly maxOpenHandles?: number;
  private readonly maxOutputBytes?: number;
  private readonly registerShellInterpreters: boolean;
  private readonly userRegisteredTools = new Set<string>();
  private readonly auditSink: AuditSink;
  private readonly osState: ParsedOsState;
  private cachedCommands: string[] = [];

  private _js: QuickJsRuntime | null = null;
  private _py: MontyRuntime | null = null;
  private _bash: BrushRuntime | null = null;
  private _os: OsSandboxRuntimeLike | null = null;
  private _osLoading: Promise<OsSandboxRuntimeLike> | null = null;
  private closed = false;

  constructor(opts: NanocellOptions = {}) {
    this.workDir = normalizePath(opts.workDir ?? '/work');
    this.homeDir = normalizePath(opts.homeDir ?? '/root');
    this.timezone = opts.timezone;
    this.defaultEnv = opts.env ? { ...opts.env } : undefined;
    this.ptcToolsDir = joinPath(this.homeDir, 'nanocell/tools');
    this.audit = new MemoryAuditLog();
    this.auditSink = (event) => {
      this.audit.sink(event);
      opts.onAudit?.(event);
    };

    this.osState = parseOsConfig(opts.os);
    this.osAvailable = this.osState.available;
    this._os = this.osState.initialInstance;

    this.customNativeEngine = opts.nativeEngine;
    this.onMountRequest = opts.onMountRequest;
    this.maxOpenHandles = opts.maxOpenHandles;
    this.maxOutputBytes = opts.maxOutputBytes;
    this.registerShellInterpreters = opts.registerShellInterpreters !== false;

    this.storage = new NanocellVfsStorage(opts, this.workDir, this.homeDir, this.auditSink);
    this.vfs = this.storage.vfs;

    this.commandBus = new HostCommandBus({ onAudit: this.auditSink });
    this.ptcBus = new PtcToolBus({
      onAudit: this.auditSink,
      maxConcurrent: opts.maxConcurrentPtc,
      defaultMaxBinaryInputBytes: opts.maxPtcBinaryInputBytes,
    });

    if (opts.registerMountCommand !== false) {
      this.commandBus.register(
        'nanocell-mount',
        createMountCommandHandler(
          (req) => this.requestMount(req),
          () => this.listMounts()
        )
      );
    }

    if (opts.registerMountPtc ?? Boolean(opts.onMountRequest)) {
      registerMountPtcTool(this.ptcBus, (req) => this.requestMount(req));
    }

    if (opts.ptcTools && opts.ptcTools.length > 0) {
      this.ptcBus.registerPreset(opts.ptcTools);
    }

    if (opts.mcpServers && opts.mcpServers.length > 0) {
      for (const server of opts.mcpServers) {
        this.ptcBus.registerMcp(server);
      }
    }

    // Mount all read-only virtual layers directly in Rust BEFORE wrapping with PolicyVfs
    // so Rust `NativeVfs::with_policy` automatically allows every virtual mount point read-only.
    this.refreshVirtualBin();
    syncVirtualPtcTools(this.storage, this.ptcBus, this.ptcToolsDir);
    syncVirtualStdlib(this.storage, opts.stdlib);

    this.nativeExecVfs =
      this.storage.nativeVfs && opts.policy
        ? this.storage.nativeVfs.withPolicy(opts.policy, this.auditSink)
        : this.storage.nativeVfs;
    this.nativeDevices = this.storage.nativeVfs
      ? new NativeDeviceRegistryAdapter({ randomSeed: opts.deviceOptions?.randomSeed })
      : null;
    if (this.nativeDevices && opts.devices) {
      for (const [devPath, spec] of opts.devices.entries()) {
        this.nativeDevices.register(devPath, spec);
      }
    }

    this.host = new WasiHost({
      vfs: this.vfs,
      policy: opts.policy,
      policyVfs: this.nativeExecVfs ?? undefined,
      commandBus: this.commandBus,
      ptcBus: this.ptcBus,
      devices: opts.devices,
      deviceOptions: opts.deviceOptions,
      onAudit: this.auditSink,
      maxOpenHandles: opts.maxOpenHandles,
      maxOutputBytes: opts.maxOutputBytes,
    });
    this.devices = this.host.devices;

    this.ptc = createPtcFacade(this.ptcBus, this.ptcToolsDir);
    this.fs = createNanocellFs(this.workDir, this.vfs, this.host.vfs, (files, seedOpts) => {
      this.seedFiles(files, seedOpts);
    });

    if (opts.files) {
      this.seedFiles(opts.files);
    }

    if (opts.use && opts.use.length > 0) {
      this.use(...opts.use);
    }

    this.ptcBus.onChange(() => {
      syncVirtualPtcTools(this.storage, this.ptcBus, this.ptcToolsDir);
    });
  }

  private getNativeEngine(): NativeWasmEngine {
    return this.customNativeEngine ?? this.isolatedNativeEngine ?? getSharedNativeEngine();
  }

  private ensureMutableNativeEngine(): NativeWasmEngine {
    if (this.customNativeEngine) return this.customNativeEngine;
    if (!this.isolatedNativeEngine) {
      this.isolatedNativeEngine = new NativeWasmEngine();
    }
    return this.isolatedNativeEngine;
  }

  private getCliCatalogContext() {
    return {
      commandBus: this.commandBus,
      registerShellInterpreters: this.registerShellInterpreters,
      userRegisteredTools: this.userRegisteredTools,
      osAvailable: this.osAvailable,
      osDistro: this.osState.runtimeOpts.distro,
      hasNativeEngine: Boolean(
        this.storage.nativeVfs || this.customNativeEngine || this.isolatedNativeEngine
      ),
      getNativeEngine: () => this.getNativeEngine(),
    };
  }

  private refreshVirtualBin(): void {
    this.cachedCommands = syncVirtualBin(this.storage, this.getCliCatalogContext());
  }

  private getExecContext(): ExecOrchestratorContext {
    return {
      vfs: this.vfs,
      host: this.host,
      commandBus: this.commandBus,
      ptcBus: this.ptcBus,
      devices: this.devices,
      auditSink: this.auditSink,
      workDir: this.workDir,
      homeDir: this.homeDir,
      timezone: this.timezone,
      defaultEnv: this.defaultEnv,
      ptcToolsDir: this.ptcToolsDir,
      osAvailable: this.osAvailable,
      defaultNetwork: this.osState.runtimeOpts.network,
      maxOpenHandles: this.maxOpenHandles,
      maxOutputBytes: this.maxOutputBytes,
      registerShellInterpreters: this.registerShellInterpreters,
      userRegisteredTools: this.userRegisteredTools,
      nativeVfs: this.storage.nativeVfs,
      nativeExecVfs: this.nativeExecVfs,
      nativeDevices: this.nativeDevices,
      getNativeEngine: () => this.getNativeEngine(),
      getBash: () => this.bash,
      execJs: (code, opts) => this.execJs(code, opts),
      execPy: (code, opts) => this.execPy(code, opts),
      execLinux: (cmd, opts) => this.execLinux(cmd, opts),
      seedFiles: (files, opts) => {
        this.seedFiles(files, opts);
      },
    };
  }

  // --- Lazy Runtime Accessors ---

  /** Lazily instantiated Core Sandbox QuickJS runtime (JS/TS). */
  get js(): QuickJsRuntime {
    if (!this._js) {
      this._js = new QuickJsRuntime(this.host, {
        onAudit: this.auditSink,
        nativeVfs: this.nativeExecVfs ?? undefined,
      });
    }
    return this._js;
  }

  /** Lazily instantiated Core Sandbox Monty runtime (minimal Python sandbox). */
  get py(): MontyRuntime {
    if (!this._py) {
      this._py = new MontyRuntime(this.host, {
        onAudit: this.auditSink,
        nativeVfs: this.nativeExecVfs ?? undefined,
      });
    }
    return this._py;
  }

  /** Lazily instantiated Core Sandbox Brush + WASI toolbox runtime. */
  get bash(): BrushRuntime {
    if (!this._bash) {
      this._bash = new BrushRuntime(this.host);
    }
    return this._bash;
  }

  /** True if the OS Sandbox runtime has been booted. */
  get osBooted(): boolean {
    return this._os?.booted ?? false;
  }

  /**
   * Lazily resolve and instantiate the selected OS Sandbox backend (Wasm-Linux by default,
   * native OS sandbox when configured). Throws `OsSandboxUnavailableError` if OS Sandbox is
   * disabled (`os: false`) or the selected backend is unavailable.
   */
  async getOsSandbox(): Promise<OsSandboxRuntimeLike> {
    if (this.osState.disabled) {
      throw new OsSandboxUnavailableError('disabled', this.osState.moduleSpecifier);
    }
    if (this._os) {
      return this._os;
    }
    if (!this._osLoading) {
      const runtimeOpts: OsSandboxRuntimeOptions = {
        mountPath: this.workDir,
        vfsBasePrefix: this.workDir,
        onAudit: this.auditSink,
        ...this.osState.runtimeOpts,
      };
      this._osLoading = (async () => {
        const instance = this.osState.factory
          ? await this.osState.factory(this.host, runtimeOpts)
          : await loadOsSandboxRuntime(this.host, runtimeOpts, this.osState.moduleSpecifier);
        this._os = instance;
        return instance;
      })().finally(() => {
        this._osLoading = null;
      });
    }
    return this._osLoading;
  }

  // --- Execution APIs ---

  /** Execute TypeScript/JavaScript code directly via unified Rust `nanocell-core` (QuickJS-NG + Oxc). */
  async execJs(code: string, opts: QuickJsExecOptions = {}): Promise<NanocellJsExecResult> {
    const runOpts = {
      ...opts,
      cwd: opts.cwd ?? this.workDir,
      allowNetwork: opts.allowNetwork ?? this.osState.runtimeOpts.network,
      env: {
        ...(this.defaultEnv ?? {}),
        HOME: this.homeDir,
        TMPDIR: '/tmp',
        ...(this.timezone ? { TZ: this.timezone } : {}),
        ...(opts.env ?? {}),
      },
      nativeVfs: this.nativeExecVfs ?? undefined,
      onAudit: this.auditSink,
    };
    const res =
      this.nativeExecVfs || this.customNativeEngine || this.isolatedNativeEngine
        ? await this.getNativeEngine().execJs(this.host, code, runOpts)
        : await execNativeQuickJs(this.host, code, runOpts);
    return { runtime: opts.language === 'js' ? 'js' : 'ts', ...res };
  }

  /** Execute Python code directly via unified Rust `nanocell-core` (Monty). */
  async execPy(code: string, opts: MontyExecOptions = {}): Promise<NanocellPyExecResult> {
    const runOpts = {
      ...opts,
      cwd: opts.cwd ?? this.workDir,
      allowNetwork: opts.allowNetwork ?? this.osState.runtimeOpts.network,
      env: {
        ...(this.defaultEnv ?? {}),
        HOME: this.homeDir,
        TMPDIR: '/tmp',
        ...(this.timezone ? { TZ: this.timezone } : {}),
        ...(opts.env ?? {}),
      },
      nativeVfs: this.nativeExecVfs ?? undefined,
      onAudit: this.auditSink,
    };
    const res =
      this.nativeExecVfs || this.customNativeEngine || this.isolatedNativeEngine
        ? await this.getNativeEngine().execPy(this.host, code, runOpts)
        : await execNativeMonty(this.host, code, runOpts);
    return { runtime: 'py', ...res };
  }

  /**
   * Run a shell command or argv directly in the OS Sandbox (optional `@nanocell/runtime-wasm-os` / native OS sandbox).
   * Throws `OsSandboxUnavailableError` in Core Sandbox only deployments.
   */
  async execLinux(
    commandOrArgv: string | readonly [string, ...string[]],
    opts: OsSandboxExecOptions = {}
  ): Promise<NanocellExecResult> {
    const osSandbox = await this.getOsSandbox();
    const mergedEnv =
      this.defaultEnv || this.timezone || opts.env
        ? {
            ...(this.defaultEnv ?? {}),
            ...(this.timezone ? { TZ: this.timezone } : {}),
            ...(opts.env ?? {}),
          }
        : undefined;
    const res = await osSandbox.exec(commandOrArgv, {
      ...opts,
      cwd: opts.cwd ?? this.workDir,
      ...(mergedEnv ? { env: mergedEnv } : {}),
    });
    return {
      runtime: 'os',
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
      durationMs: res.durationMs,
    };
  }

  /** Unified execution entry point (`auto`, `ts`, `js`, `py`, `bash`, `os`). */
  async exec(scriptOrCode: string, opts: NanocellExecOptions = {}): Promise<NanocellExecResult> {
    return execRouted(this.getExecContext(), scriptOrCode, opts);
  }

  /**
   * Create a zero-copy policy-scoped view over this sandbox sharing its live mount table,
   * VFS storage, devices, and command bus under an independent `PolicyVfs`.
   */
  withPolicy(policy: PolicyVfsOptions): NanocellPolicyView {
    return createPolicyView(this.getExecContext(), policy);
  }

  // --- Extensibility & Tool Registration ---

  /**
   * Compose one or more functional plugins onto this sandbox (`(cell) => void`).
   * Falsy values (`false | null | undefined`) are safely ignored for ergonomic conditional composition:
   * `cell.use(office({ preset: 'data' }), needTypst && typst())`.
   */
  use(...plugins: readonly NanocellPluginInput[]): this {
    for (const plugin of plugins) {
      if (typeof plugin === 'function') {
        plugin(this);
      }
    }
    return this;
  }

  /** Register a Shell CLI command on `HostCommandBus` callable from Core Sandbox (`brush`) and OS Sandbox (`unkernel` / native OS sandbox). */
  registerTool(name: string, handler: HostCommandHandler): this {
    this.userRegisteredTools.add(name);
    this.commandBus.register(name, handler);
    this.refreshVirtualBin();
    return this;
  }

  /** Register a custom virtual device under `/dev/...` (Plan 9 "everything is a file" style). */
  registerDevice(devicePath: string, spec: VirtualDeviceSpec): this {
    this.devices.register(devicePath, spec);
    this.nativeDevices?.register(devicePath, spec);
    return this;
  }

  /**
   * Dynamically register any WASI 0.3 (`wasm32-wasip3`) CLI Component file exporting `wasi:cli/run`
   * into the Core Sandbox Wasmtime 51 engine (with VFS, `PolicyVfs`, and `NetworkPolicy`-enforced `wasi:http/client`).
   */
  registerWasip3File(
    cmdName: string,
    wasmPath: string,
    opts?: JsRegisterWasmOptions
  ): JsAotLoadStats {
    const stats = this.ensureMutableNativeEngine().registerWasip3File(cmdName, wasmPath, opts);
    this.refreshVirtualBin();
    return stats;
  }

  /**
   * Dynamically compile & register any WASI 0.3 (`wasm32-wasip3`) CLI Component from bytes exporting
   * `wasi:cli/run` (zero-copy pinned Buffer, with VFS and `NetworkPolicy`-enforced `wasi:http/client`).
   */
  async registerWasip3Bytes(
    cmdName: string,
    wasmBytes: Uint8Array,
    opts?: JsRegisterWasmOptions
  ): Promise<JsAotLoadStats> {
    const stats = await this.ensureMutableNativeEngine().registerWasip3Bytes(
      cmdName,
      wasmBytes,
      opts
    );
    this.refreshVirtualBin();
    return stats;
  }

  /**
   * Dynamically load and register an official or third-party WASI 0.3 ToolPack
   * (`nanocell-toolbox.toml` / `.json`) into an isolated per-cell Wasmtime engine
   * without executing any third-party host JavaScript.
   */
  loadToolbox(
    source: string | ToolPackManifest,
    opts: LoadToolboxOptions = {}
  ): LoadedToolboxResult {
    return loadToolboxManifestIntoTarget(this, source, opts);
  }

  /**
   * Dynamically mount an external read-only host directory as a virtual stdlib layer
   * (excluded from snapshots, diffs, and SQLite persistence).
   */
  mountStdlib(target: 'js' | 'py' | string, hostDir: string): void {
    mountStdlibLayer(this.storage, target, hostDir);
  }

  /**
   * Return the sorted list of all CLI command names currently available across the Core Sandbox
   * and (when enabled) the OS Sandbox — matching the entries mounted in the read-only virtual `/usr/bin` directory.
   */
  listCommands(): string[] {
    return [...this.cachedCommands];
  }

  // --- VFS Seeding / Snapshots / Atomic Transactions / Overlays ---

  seedFiles(files: SeedFilesMap, opts?: NanocellSeedFilesOptions): this {
    seedVfsFiles(this.vfs, this.host.vfs, this.workDir, files, opts);
    return this;
  }

  async atomic<T>(
    fn: (cell: this) => Promise<T> | T,
    opts?: NanocellAtomicOptions
  ): Promise<T> {
    const snap = this.vfs.snapshot(opts?.label ?? '__nanocell_atomic');
    try {
      return await fn(this);
    } catch (err) {
      try {
        this.vfs.rollback(snap.id);
      } catch {
        // Preserve original error if rollback fails
      }
      throw err;
    } finally {
      try {
        this.vfs.deleteSnapshot(snap.id);
      } catch {
        // ignore snapshot cleanup error
      }
    }
  }

  snapshot(label?: string): SnapshotInfo {
    return this.vfs.snapshot(label);
  }

  listSnapshots(): SnapshotInfo[] {
    return this.vfs.listSnapshots();
  }

  rollback(snapshotId: string): void {
    this.vfs.rollback(snapshotId);
  }

  diff(fromSnapshotId: string, toSnapshotId?: string): DiffEntry[] {
    return this.vfs.diff(fromSnapshotId, toSnapshotId);
  }

  deleteSnapshot(snapshotId: string): void {
    this.vfs.deleteSnapshot(snapshotId);
  }

  diffFromHost(guestPath?: string): DiffEntry[] {
    return this.storage.diffFromHost(guestPath);
  }

  commitToHost(opts?: { checkCaseConflicts?: boolean; guestPath?: string }): CommitResult {
    return this.storage.commitToHost(opts);
  }

  discardOverlay(guestPath?: string): void {
    this.storage.discardOverlay(guestPath);
  }

  // --- Dynamic Mounts & Approval Flow ---

  mountMemory(guestPath: string, opts?: { quota?: VfsQuota }): void {
    this.storage.mountMemory(guestPath, opts);
  }

  mountAlias(aliasGuestPath: string, existingGuestPath: string): void {
    this.storage.mountAlias(aliasGuestPath, existingGuestPath);
  }

  mount(cfg: NanocellMountConfig): HostMountInfo {
    return this.storage.mount(cfg);
  }

  unmount(guestPath: string): void {
    this.storage.unmount(guestPath);
  }

  listMounts(): HostMountInfo[] {
    return this.storage.listMounts();
  }

  async requestMount(req: MountRequestOptions): Promise<MountRequestOutcome> {
    return executeMountRequest(req, {
      auditSink: this.auditSink,
      onMountRequest: this.onMountRequest,
      mount: (cfg) => this.mount(cfg),
      listMounts: () => this.listMounts(),
    });
  }

  // --- Lifecycle ---

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this._py) {
      await this._py.close();
    }
    if (this._os && this.osState.ownsInstance) {
      await this._os.stop();
    }
    this.storage.close();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export function createNanocell(opts: NanocellOptions = {}): Nanocell {
  return new Nanocell(opts);
}

/**
 * Create a {@link Nanocell} instance from a `nanocell.toml` / `config.toml` file path
 * or an already-parsed {@link NanocellConfigFile}, with optional programmatic overrides.
 */
export function createNanocellFromConfig(
  configPathOrObj: string | NanocellConfigFile,
  overrides: Partial<NanocellOptions> = {}
): Nanocell {
  const cfg =
    typeof configPathOrObj === 'string' ? loadNanocellConfig(configPathOrObj) : configPathOrObj;
  return new Nanocell(configToNanocellOptions(cfg, overrides));
}
