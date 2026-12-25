import * as path from 'node:path';
import {
  NativeDeviceRegistryAdapter,
  NativeVfsAdapter,
  NativeWasmEngine,
  execNativeMonty,
  execNativeQuickJs,
  getSharedNativeEngine,
  getSharedNativeEngineOptions,
  type HostMountInfo,
  type JsAotLoadStats,
  type JsEngineOptions,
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
  NanocellPluginRegistry,
  createPluginsFacade,
  type NanocellPlugins,
} from '../plugin.js';
import {
  getNanocellAotCacheDir,
  getNanocellOsDataDir,
  getNanocellOsImageCacheDir,
  resolveNanocellStorage,
  type NanocellStoragePaths,
} from '../sandbox-store.js';
import {
  skills as createSkillsPlugin,
  type SkillsMountOptions,
  type SkillsSourceInput,
} from '../skills.js';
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
import {
  derivePerExecMemoryLimitBytes,
  type MountRequestHandler,
  MountRequestOptions,
  MountRequestOutcome,
  NanocellAtomicOptions,
  NanocellExecOptions,
  NanocellExecResult,
  NanocellFs,
  NanocellJsExecResult,
  NanocellOs,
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

function parseOsConfig(
  osCfg: NanocellOsConfig | undefined,
  explicitStoragePaths?: NanocellStoragePaths
): ParsedOsState {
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
  const effectiveDistro =
    osCfg?.distro ?? process.env.NANOCELL_OS_DISTRO?.trim() ?? 'debian';
  const defaultPersist =
    explicitStoragePaths &&
    osCfg?.persist !== false &&
    typeof osCfg?.persist !== 'string' &&
    (effectiveDistro === 'debian' || effectiveDistro === 'alpine')
      ? path.join(getNanocellOsDataDir(explicitStoragePaths), `${effectiveDistro}-data.img`)
      : osCfg?.persist;
  const envCacheDir = process.env.NANOCELL_CACHE_DIR?.trim();
  const defaultDistroCacheDir =
    osCfg?.distroCacheDir ??
    (explicitStoragePaths
      ? getNanocellOsImageCacheDir(explicitStoragePaths)
      : envCacheDir
        ? getNanocellOsImageCacheDir()
        : undefined);
  const runtimeOpts: NanocellOsRuntimeOpts = {
    backend: osCfg?.backend ?? DEFAULT_OS_SANDBOX_BACKEND,
    native: osCfg?.native,
    memoryMiB: osCfg?.memoryMiB,
    distro: osCfg?.distro,
    distroCacheDir: defaultDistroCacheDir,
    network: osCfg?.network,
    persist: defaultPersist,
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
  /** Style-1 ergonomic plugin inspection & loading namespace (`list()`, `get()`, `has()`, `load()`). */
  readonly plugins: NanocellPlugins<Nanocell>;
  /** Style-1 ergonomic OS Sandbox namespace (`available`, `booted`, `runtime()`, `exec()`). */
  readonly os: NanocellOs;
  readonly devices: VirtualDeviceRegistry;
  readonly audit: MemoryAuditLog;
  readonly workDir: string;
  readonly homeDir: string;
  readonly timezone?: string;
  readonly ptcToolsDir: string;
  /** Resolved host filesystem storage directories (`configDir`, `dataDir`, `stateDir`, `cacheDir`). */
  readonly storagePaths: NanocellStoragePaths;

  private readonly explicitStoragePaths?: NanocellStoragePaths;
  private readonly storage: NanocellVfsStorage;
  private readonly nativeExecVfs: NativeVfsAdapter | null;
  private readonly nativeDevices: NativeDeviceRegistryAdapter | null;
  private readonly customNativeEngine?: NativeWasmEngine;
  private isolatedNativeEngine?: NativeWasmEngine;
  private readonly registeredWasip3Files: Array<{
    cmdName: string;
    wasmPath: string;
    opts?: JsRegisterWasmOptions;
  }> = [];
  private readonly defaultEnv?: Readonly<Record<string, string>>;
  private readonly onMountRequest?: MountRequestHandler;
  private readonly maxOpenHandles?: number;
  private readonly maxOutputBytes?: number;
  private readonly memoryPoolBytes?: number;
  private readonly memoryLimitBytes?: number;
  private readonly registerShellInterpreters: boolean;
  private readonly userRegisteredTools = new Set<string>();
  private readonly pluginRegistry = new NanocellPluginRegistry<Nanocell>();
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
    this.storagePaths = resolveNanocellStorage(opts.storage);
    this.explicitStoragePaths = opts.storage !== undefined ? this.storagePaths : undefined;
    this.audit = new MemoryAuditLog();
    this.auditSink = (event) => {
      this.audit.sink(event);
      opts.runtime?.onAudit?.(event);
    };

    this.osState = parseOsConfig(opts.os, this.explicitStoragePaths);
    this._os = this.osState.initialInstance;
    const getBooted = (): boolean => this._os?.booted ?? false;
    this.os = {
      available: this.osState.available,
      get booted(): boolean {
        return getBooted();
      },
      runtime: () => this.resolveOsRuntime(),
      exec: (commandOrArgv, execOpts) => this.execInOs(commandOrArgv, execOpts),
    };

    const approvalHandler =
      typeof opts.mountApproval === 'function'
        ? opts.mountApproval
        : opts.mountApproval?.handler;
    const registerMountCmd =
      (typeof opts.mountApproval === 'object' ? opts.mountApproval.cli : undefined) ??
      opts.runtime?.mountCommand ??
      true;
    const registerMountPtc =
      (typeof opts.mountApproval === 'object' ? opts.mountApproval.ptc : undefined) ??
      Boolean(approvalHandler);

    this.customNativeEngine = opts.runtime?.nativeEngine;
    this.onMountRequest = approvalHandler;
    this.maxOpenHandles = opts.limits?.maxOpenHandles;
    this.maxOutputBytes = opts.limits?.maxOutputBytes;
    this.memoryPoolBytes = opts.limits?.memoryBytes;
    this.memoryLimitBytes =
      this.memoryPoolBytes !== undefined
        ? derivePerExecMemoryLimitBytes(this.memoryPoolBytes)
        : undefined;
    this.registerShellInterpreters = opts.runtime?.shellInterpreters !== false;

    this.storage = new NanocellVfsStorage(opts, this.workDir, this.homeDir, this.auditSink);
    this.vfs = this.storage.vfs;

    this.commandBus = new HostCommandBus({ onAudit: this.auditSink });
    this.ptcBus = new PtcToolBus({
      onAudit: this.auditSink,
      maxConcurrent: opts.limits?.maxConcurrentPtc,
      defaultMaxBinaryInputBytes: opts.limits?.maxPtcBinaryInputBytes,
    });

    if (registerMountCmd) {
      this.commandBus.register(
        'nanocell-mount',
        createMountCommandHandler(
          (req) => this.requestMount(req),
          () => this.listMounts()
        )
      );
    }

    if (registerMountPtc) {
      registerMountPtcTool(this.ptcBus, (req) => this.requestMount(req));
    }

    // Mount all read-only virtual layers directly in Rust BEFORE wrapping with PolicyVfs
    // so Rust `NativeVfs::with_policy` automatically allows every virtual mount point read-only.
    this.refreshVirtualBin();
    syncVirtualPtcTools(this.storage, this.ptcBus, this.ptcToolsDir);
    syncVirtualStdlib(this.storage);

    this.nativeExecVfs =
      this.storage.nativeVfs && opts.policy
        ? this.storage.nativeVfs.withPolicy(opts.policy, this.auditSink)
        : this.storage.nativeVfs;
    this.nativeDevices = this.storage.nativeVfs
      ? new NativeDeviceRegistryAdapter({ randomSeed: opts.runtime?.deviceOptions?.randomSeed })
      : null;
    if (this.nativeDevices && opts.runtime?.devices) {
      for (const [devPath, spec] of opts.runtime.devices.entries()) {
        this.nativeDevices.register(devPath, spec);
      }
    }

    this.host = new WasiHost({
      vfs: this.vfs,
      policy: opts.policy,
      policyVfs: this.nativeExecVfs ?? undefined,
      commandBus: this.commandBus,
      ptcBus: this.ptcBus,
      devices: opts.runtime?.devices,
      deviceOptions: opts.runtime?.deviceOptions,
      onAudit: this.auditSink,
      maxOpenHandles: opts.limits?.maxOpenHandles,
      maxOutputBytes: opts.limits?.maxOutputBytes,
    });
    this.devices = this.host.devices;

    this.ptc = createPtcFacade(this.ptcBus, this.ptcToolsDir);
    this.plugins = createPluginsFacade(this, this.pluginRegistry);
    this.fs = createNanocellFs(this.workDir, this.vfs, this.host.vfs, (files, seedOpts) => {
      this.seedFiles(files, seedOpts);
    });

    if (opts.plugins && opts.plugins.length > 0) {
      this.load(...opts.plugins);
    }

    this.ptcBus.onChange(() => {
      syncVirtualPtcTools(this.storage, this.ptcBus, this.ptcToolsDir);
    });
  }

  private resolveEngineOptions(): JsEngineOptions | undefined {
    const shared = getSharedNativeEngineOptions();
    const poolBytes =
      this.memoryPoolBytes !== undefined &&
      Number.isFinite(this.memoryPoolBytes) &&
      this.memoryPoolBytes > 0
        ? Math.min(Math.floor(this.memoryPoolBytes), 0xffff_ffff)
        : undefined;
    const perExecBytes =
      this.memoryLimitBytes !== undefined &&
      Number.isFinite(this.memoryLimitBytes) &&
      this.memoryLimitBytes > 0
        ? Math.min(Math.floor(this.memoryLimitBytes), 0xffff_ffff)
        : undefined;
    const aotCacheDir = this.explicitStoragePaths
      ? getNanocellAotCacheDir(this.explicitStoragePaths)
      : shared?.aotCacheDir;
    if (!shared && aotCacheDir === undefined && poolBytes === undefined) {
      return undefined;
    }
    return {
      ...(shared ?? {}),
      ...(aotCacheDir !== undefined ? { aotCacheDir } : {}),
      ...(poolBytes !== undefined ? { totalMemoryLimitBytes: poolBytes } : {}),
      ...(perExecBytes !== undefined ? { defaultMemoryLimitBytes: perExecBytes } : {}),
    };
  }

  private getNativeEngine(): NativeWasmEngine {
    if (this.customNativeEngine) return this.customNativeEngine;
    if (this.isolatedNativeEngine) return this.isolatedNativeEngine;
    if (this.explicitStoragePaths) {
      const targetAotDir = getNanocellAotCacheDir(this.explicitStoragePaths);
      const sharedAotDir = getSharedNativeEngineOptions()?.aotCacheDir;
      if (sharedAotDir !== targetAotDir) {
        this.isolatedNativeEngine = new NativeWasmEngine(this.resolveEngineOptions());
        return this.isolatedNativeEngine;
      }
    }
    return getSharedNativeEngine();
  }

  private ensureMutableNativeEngine(): NativeWasmEngine {
    if (this.customNativeEngine) return this.customNativeEngine;
    if (!this.isolatedNativeEngine) {
      this.isolatedNativeEngine = new NativeWasmEngine(this.resolveEngineOptions());
    }
    return this.isolatedNativeEngine;
  }

  /**
   * Drop and recreate this cell's isolated Wasmtime engine (if any) and re-register all
   * dynamically loaded WASI 0.3 `.wasm` component files from disk.
   * Used by dev HMR loops (e.g. `@nanocell/dsh-nanocell`) when toolbox `.wasm` files rebuild.
   */
  reloadWasmEngine(): boolean {
    if (this.customNativeEngine || !this.isolatedNativeEngine) {
      return false;
    }
    const fresh = new NativeWasmEngine(this.resolveEngineOptions());
    for (const entry of this.registeredWasip3Files) {
      fresh.registerWasip3File(entry.cmdName, entry.wasmPath, entry.opts);
    }
    this.isolatedNativeEngine = fresh;
    this.refreshVirtualBin();
    return true;
  }

  /**
   * Clear all dynamically registered WASI 0.3 `.wasm` components on this cell, dropping
   * its isolated Wasmtime engine and reverting to the shared base engine.
   */
  resetWasip3(): void {
    if (this.customNativeEngine) return;
    this.registeredWasip3Files.length = 0;
    if (this.isolatedNativeEngine) {
      this.isolatedNativeEngine = undefined;
    }
    this.refreshVirtualBin();
  }

  private getCliCatalogContext() {
    return {
      commandBus: this.commandBus,
      registerShellInterpreters: this.registerShellInterpreters,
      userRegisteredTools: this.userRegisteredTools,
      osAvailable: this.os.available,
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
      osAvailable: this.os.available,
      defaultNetwork: this.osState.runtimeOpts.network,
      maxOpenHandles: this.maxOpenHandles,
      maxOutputBytes: this.maxOutputBytes,
      memoryLimitBytes: this.memoryLimitBytes,
      registerShellInterpreters: this.registerShellInterpreters,
      userRegisteredTools: this.userRegisteredTools,
      nativeVfs: this.storage.nativeVfs,
      nativeExecVfs: this.nativeExecVfs,
      nativeDevices: this.nativeDevices,
      getNativeEngine: () => this.getNativeEngine(),
      getBash: () => this.bash,
      execJs: (code, opts) => this.execJs(code, opts),
      execPy: (code, opts) => this.execPy(code, opts),
      execLinux: (cmd, opts) => this.execInOs(cmd, opts),
      seedFiles: (files, opts) => {
        this.seedFiles(files, opts);
      },
      bumpVfsEpoch: () => {
        this.storage.bumpVfsEpoch();
      },
      getCustomDevicePaths: () => Array.from(this.devices.entries(), ([p]) => p),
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

  private async resolveOsRuntime(): Promise<OsSandboxRuntimeLike> {
    if (this.osState.disabled) {
      throw new OsSandboxUnavailableError('disabled', this.osState.moduleSpecifier);
    }
    if (this._os) {
      return this._os;
    }
    if (!this._osLoading) {
      const extraMounts: Record<string, string> = {};
      for (const m of this.listMounts()) {
        if (
          m.guestPath !== '/' &&
          m.guestPath !== this.workDir &&
          !m.guestPath.startsWith(`${this.workDir}/`)
        ) {
          extraMounts[m.guestPath] = m.guestPath;
        }
      }
      const runtimeOpts: OsSandboxRuntimeOptions = {
        mountPath: this.workDir,
        vfsBasePrefix: this.workDir,
        homeDir: this.homeDir,
        ...(Object.keys(extraMounts).length > 0 ? { extraMounts } : {}),
        resolveVfsMounts: () => this.storage.listAllVfsMounts(),
        resolveVfsEpoch: () => this.storage.vfsEpoch,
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
    const effectiveMem = opts.memoryLimitBytes ?? this.memoryLimitBytes;
    const runOpts = {
      ...opts,
      ...(effectiveMem !== undefined ? { memoryLimitBytes: effectiveMem } : {}),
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
    try {
      const res =
        this.nativeExecVfs || this.customNativeEngine || this.isolatedNativeEngine
          ? await this.getNativeEngine().execJs(this.host, code, runOpts)
          : await execNativeQuickJs(this.host, code, runOpts);
      return { runtime: opts.language === 'js' ? 'js' : 'ts', ...res };
    } finally {
      this.storage.bumpVfsEpoch();
    }
  }

  /** Execute Python code directly via unified Rust `nanocell-core` (Monty). */
  async execPy(code: string, opts: MontyExecOptions = {}): Promise<NanocellPyExecResult> {
    const effectiveMem = opts.memoryLimitBytes ?? this.memoryLimitBytes;
    const runOpts = {
      ...opts,
      ...(effectiveMem !== undefined ? { memoryLimitBytes: effectiveMem } : {}),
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
    try {
      const res =
        this.nativeExecVfs || this.customNativeEngine || this.isolatedNativeEngine
          ? await this.getNativeEngine().execPy(this.host, code, runOpts)
          : await execNativeMonty(this.host, code, runOpts);
      return { runtime: 'py', ...res };
    } finally {
      this.storage.bumpVfsEpoch();
    }
  }

  private async execInOs(
    commandOrArgv: string | readonly [string, ...string[]],
    opts: OsSandboxExecOptions = {}
  ): Promise<NanocellExecResult> {
    const osSandbox = await this.resolveOsRuntime();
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
   * Load one or more optional packages, plugin descriptors, `plugin(...)` FP builders, or bare functions.
   * Falsy values (`false | null | undefined`) are safely ignored for ergonomic conditional chaining:
   * `cell.load(office({ preset: 'data' }), needTypst && typst())`.
   */
  load(...plugins: readonly NanocellPluginInput[]): this {
    this.plugins.load(...plugins);
    return this;
  }

  /**
   * Mount one or more host skills directories onto this sandbox (defaults to `~/.agents/skills`
   * read-only at `<homeDir>/.agents/skills`). `~/`-prefixed host paths automatically mirror to the
   * matching `~/` path inside the sandbox (e.g. `cell.skills('~/.agents/skills', '~/.claude/skills')`).
   */
  skills(): this;
  skills(sources: readonly SkillsSourceInput[], sharedOpts?: SkillsMountOptions): this;
  skills(...sources: readonly SkillsSourceInput[]): this;
  skills(...args: readonly (SkillsSourceInput | readonly SkillsSourceInput[])[]): this {
    const plugin =
      args.length === 0
        ? createSkillsPlugin()
        : Array.isArray(args[0])
          ? createSkillsPlugin(
              args[0] as readonly SkillsSourceInput[],
              args[1] as SkillsMountOptions | undefined
            )
          : createSkillsPlugin(...(args as readonly SkillsSourceInput[]));
    this.load(plugin);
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
    this.registeredWasip3Files.push({ cmdName, wasmPath, opts });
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
  mountStdlib(target: 'js' | 'py' | string, hostDir: string): this {
    mountStdlibLayer(this.storage, target, hostDir);
    return this;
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
    this.storage.bumpVfsEpoch();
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
    this.storage.bumpVfsEpoch();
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

  mountMemory(guestPath: string, opts?: { quota?: VfsQuota }): this {
    this.storage.mountMemory(guestPath, opts);
    return this;
  }

  mountAlias(aliasGuestPath: string, existingGuestPath: string): this {
    this.storage.mountAlias(aliasGuestPath, existingGuestPath);
    return this;
  }

  /**
   * Mount a host directory into the sandbox (`'cow'` by default, or `'ro'`).
   * Accepts either a {@link NanocellMountConfig} object or positional `(hostDir, guestPath, opts?)`.
   */
  mount(cfg: NanocellMountConfig): this;
  mount(
    hostDir: string,
    guestPath: string,
    opts?: Omit<NanocellMountConfig, 'hostDir' | 'guestPath'>
  ): this;
  mount(
    cfgOrHostDir: NanocellMountConfig | string,
    guestPath?: string,
    opts?: Omit<NanocellMountConfig, 'hostDir' | 'guestPath'>
  ): this {
    const cfg: NanocellMountConfig =
      typeof cfgOrHostDir === 'string'
        ? { ...opts, hostDir: cfgOrHostDir, guestPath: guestPath! }
        : cfgOrHostDir;
    this.storage.mount(cfg);
    return this;
  }

  unmount(guestPath: string): this {
    this.storage.unmount(guestPath);
    return this;
  }

  listMounts(): HostMountInfo[] {
    return this.storage.listMounts();
  }

  async requestMount(req: MountRequestOptions): Promise<MountRequestOutcome> {
    return executeMountRequest(req, {
      auditSink: this.auditSink,
      onMountRequest: this.onMountRequest,
      mount: (cfg) => this.storage.mount(cfg),
      listMounts: () => this.listMounts(),
    });
  }

  // --- Lifecycle ---

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.pluginRegistry.disposeAll();
    if (this._py) {
      await this._py.close();
    }
    if (this._os && this.osState.ownsInstance) {
      await this._os.stop();
    }
    if (this.nativeExecVfs && this.nativeExecVfs !== this.storage.nativeVfs) {
      this.nativeExecVfs.close();
    }
    this.nativeDevices?.close();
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
