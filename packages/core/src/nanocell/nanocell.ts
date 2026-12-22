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
  DEFAULT_L3_BACKEND,
  DEFAULT_L3_MODULE,
  L3UnavailableError,
  isL3RuntimeInstance,
  loadL3Runtime,
  resolveL3Backend,
  type L3ExecOptions,
  type L3RuntimeFactory,
  type L3RuntimeLike,
  type L3RuntimeOptions,
} from '../l3-loader.js';
import {
  createPolicyView,
  execTiered,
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
  NanocellL3Config,
  NanocellL3RuntimeOpts,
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

interface ParsedL3State {
  disabled: boolean;
  available: boolean;
  moduleSpecifier: string;
  factory?: L3RuntimeFactory;
  runtimeOpts: NanocellL3RuntimeOpts;
  ownsInstance: boolean;
  initialInstance: L3RuntimeLike | null;
}

function parseL3Config(l3Cfg: NanocellL3Config | undefined): ParsedL3State {
  if (l3Cfg === false) {
    return {
      disabled: true,
      available: false,
      moduleSpecifier: DEFAULT_L3_MODULE,
      runtimeOpts: {},
      ownsInstance: false,
      initialInstance: null,
    };
  }
  if (isL3RuntimeInstance(l3Cfg)) {
    return {
      disabled: false,
      available: true,
      moduleSpecifier: DEFAULT_L3_MODULE,
      runtimeOpts: {},
      ownsInstance: false,
      initialInstance: l3Cfg,
    };
  }
  const disabled = l3Cfg?.enabled === false;
  const moduleSpecifier = l3Cfg?.moduleSpecifier ?? DEFAULT_L3_MODULE;
  const factory = l3Cfg?.factory;
  const runtimeOpts: NanocellL3RuntimeOpts = {
    backend: l3Cfg?.backend ?? DEFAULT_L3_BACKEND,
    native: l3Cfg?.native,
    memoryMiB: l3Cfg?.memoryMiB,
    distro: l3Cfg?.distro,
    network: l3Cfg?.network,
    persist: l3Cfg?.persist,
    jit: l3Cfg?.jit,
    kernelOptions: l3Cfg?.kernelOptions,
  };
  const available =
    !disabled &&
    (Boolean(factory) ||
      resolveL3Backend(runtimeOpts.backend, {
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
 * - L1: Rust QuickJS-NG + Oxc (`QuickJsRuntime`) & Monty Python 3 (`MontyRuntime`)
 * - L2: Wasmtime 51 Brush Bash 5 + `@nanocell/toolbox` WASI 0.3 base tools (`BrushRuntime`) + direct Rust L2->L1 bridges
 * - L3 (optional fallback): `@nanocell/runtime-wasm-os` / `OsSandboxRuntime` / `DockerRuntime`
 */
export class Nanocell {
  /** Raw host-privileged VFS backing this sandbox (bypasses `PolicyVfs`). Prefer `cell.fs` for normal operations. */
  readonly vfs: Vfs;
  /** Ergonomic sandbox filesystem facade (`privileged: false` by default; pass `{ privileged: true }` to bypass `PolicyVfs`). */
  readonly fs: NanocellFs;
  readonly host: WasiHost;
  /** L2/L3 Shell CLI command bus (`nanocell-mount`, custom shell commands). */
  readonly commandBus: HostCommandBus;
  /** L1 QuickJS & Monty structured binary-safe PTC tool bus. */
  readonly ptcBus: PtcToolBus;
  /** Style-1 ergonomic L1 PTC tool registration & `.d.ts`/`.pyi` stub namespace. */
  readonly ptc: NanocellPtc;
  readonly devices: VirtualDeviceRegistry;
  readonly audit: MemoryAuditLog;
  readonly workDir: string;
  readonly homeDir: string;
  readonly timezone?: string;
  readonly ptcToolsDir: string;
  /**
   * True when L3 fallback is enabled AND either an explicit L3 runtime/factory was provided
   * or the selected L3 backend is available.
   */
  readonly l3Available: boolean;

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
  private readonly l3State: ParsedL3State;
  private cachedCommands: string[] = [];

  private _l1: QuickJsRuntime | null = null;
  private _py: MontyRuntime | null = null;
  private _l2: BrushRuntime | null = null;
  private _l3: L3RuntimeLike | null = null;
  private _l3Loading: Promise<L3RuntimeLike> | null = null;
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

    this.l3State = parseL3Config(opts.l3);
    this.l3Available = this.l3State.available;
    this._l3 = this.l3State.initialInstance;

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
      l3Available: this.l3Available,
      l3Distro: this.l3State.runtimeOpts.distro,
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
      l3Available: this.l3Available,
      defaultNetwork: this.l3State.runtimeOpts.network,
      maxOpenHandles: this.maxOpenHandles,
      maxOutputBytes: this.maxOutputBytes,
      registerShellInterpreters: this.registerShellInterpreters,
      userRegisteredTools: this.userRegisteredTools,
      nativeVfs: this.storage.nativeVfs,
      nativeExecVfs: this.nativeExecVfs,
      nativeDevices: this.nativeDevices,
      getNativeEngine: () => this.getNativeEngine(),
      getL2: () => this.l2,
      execJs: (code, opts) => this.execJs(code, opts),
      execPy: (code, opts) => this.execPy(code, opts),
      execLinux: (cmd, opts) => this.execLinux(cmd, opts),
      seedFiles: (files, opts) => {
        this.seedFiles(files, opts);
      },
    };
  }

  // --- Lazy Tier Runtime Accessors ---

  /** Lazily instantiated L1 QuickJS runtime (JS/TS). */
  get l1(): QuickJsRuntime {
    if (!this._l1) {
      this._l1 = new QuickJsRuntime(this.host, {
        onAudit: this.auditSink,
        nativeVfs: this.nativeExecVfs ?? undefined,
      });
    }
    return this._l1;
  }

  /** Lazily instantiated L1 Monty runtime (minimal Python sandbox). */
  get py(): MontyRuntime {
    if (!this._py) {
      this._py = new MontyRuntime(this.host, {
        onAudit: this.auditSink,
        nativeVfs: this.nativeExecVfs ?? undefined,
      });
    }
    return this._py;
  }

  /** Lazily instantiated L2 Brush + RIIR toolbox runtime. */
  get l2(): BrushRuntime {
    if (!this._l2) {
      this._l2 = new BrushRuntime(this.host);
    }
    return this._l2;
  }

  /** True if the L3 Wasm-Linux VM has been booted. */
  get l3Booted(): boolean {
    return this._l3?.booted ?? false;
  }

  /**
   * Lazily resolve and instantiate the selected L3 backend (Wasm-Linux by default,
   * native OS sandbox when configured). Throws `L3UnavailableError` if L3 is
   * disabled (`l3: false`) or the selected backend is unavailable.
   */
  async getL3(): Promise<L3RuntimeLike> {
    if (this.l3State.disabled) {
      throw new L3UnavailableError('disabled', this.l3State.moduleSpecifier);
    }
    if (this._l3) {
      return this._l3;
    }
    if (!this._l3Loading) {
      const runtimeOpts: L3RuntimeOptions = {
        mountPath: this.workDir,
        vfsBasePrefix: this.workDir,
        onAudit: this.auditSink,
        ...this.l3State.runtimeOpts,
      };
      this._l3Loading = (async () => {
        const instance = this.l3State.factory
          ? await this.l3State.factory(this.host, runtimeOpts)
          : await loadL3Runtime(this.host, runtimeOpts, this.l3State.moduleSpecifier);
        this._l3 = instance;
        return instance;
      })().finally(() => {
        this._l3Loading = null;
      });
    }
    return this._l3Loading;
  }

  // --- Execution APIs ---

  /** Execute TypeScript/JavaScript code directly via unified Rust `nanocell-core` (QuickJS-NG + Oxc). */
  async execJs(code: string, opts: QuickJsExecOptions = {}): Promise<NanocellJsExecResult> {
    const runOpts = {
      cwd: this.workDir,
      allowNetwork: this.l3State.runtimeOpts.network,
      ...opts,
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
    return { tier: 'l1', ...res };
  }

  /** Execute Python code directly via unified Rust `nanocell-core` (Monty). */
  async execPy(code: string, opts: MontyExecOptions = {}): Promise<NanocellPyExecResult> {
    const runOpts = {
      cwd: this.workDir,
      allowNetwork: this.l3State.runtimeOpts.network,
      ...opts,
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
    return { tier: 'py', ...res };
  }

  /**
   * Run a shell command or argv directly on L3 (optional `@nanocell/runtime-wasm-os` / OS sandbox).
   * Throws `L3UnavailableError` in minimal deployments without L3.
   */
  async execLinux(
    commandOrArgv: string | readonly [string, ...string[]],
    opts: L3ExecOptions = {}
  ): Promise<NanocellExecResult> {
    const l3 = await this.getL3();
    const mergedEnv =
      this.defaultEnv || this.timezone || opts.env
        ? {
            ...(this.defaultEnv ?? {}),
            ...(this.timezone ? { TZ: this.timezone } : {}),
            ...(opts.env ?? {}),
          }
        : undefined;
    const res = await l3.exec(commandOrArgv, {
      cwd: this.workDir,
      ...opts,
      ...(mergedEnv ? { env: mergedEnv } : {}),
    });
    return {
      tier: 'l3',
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
      durationMs: res.durationMs,
    };
  }

  /** Unified tiered execution entry point (`auto`, `l1`, `py`, `l2`, `l3`). */
  async exec(scriptOrCode: string, opts: NanocellExecOptions = {}): Promise<NanocellExecResult> {
    return execTiered(this.getExecContext(), scriptOrCode, opts);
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

  /** Register a Shell CLI command on `HostCommandBus` callable from L2 (`brush`) and L3 (`unkernel` / OS sandbox). */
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
   * into the L2 Wasmtime 51 engine (with VFS, `PolicyVfs`, and `NetworkPolicy`-enforced `wasi:http/client`).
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
   * Return the sorted list of all CLI command names currently available across L1, L2,
   * and (when enabled) L3 — matching the entries mounted in the read-only virtual `/usr/bin` directory.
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
    if (this._l3 && this.l3State.ownsInstance) {
      await this._l3.stop();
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
