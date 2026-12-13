import {
  NativeDeviceRegistryAdapter,
  NativeVfsAdapter,
  NativeWasmEngine,
  getSharedNativeEngine,
  isNativeVfsAdapter,
  type JsAotLoadStats,
  type JsRegisterWasmOptions,
} from '@nanocell/native';
import {
  MountVfs,
  OverlayVfs,
  SqliteVfs,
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
  WasiHost,
  type AuditSink,
  type DefaultDevicesOptions,
  type HostCommandHandler,
  type PolicyVfsOptions,
  type VirtualDeviceRegistry,
  type VirtualDeviceSpec,
} from '@nanocell/wasi-host';
import {
  QuickJsRuntime,
  type QuickJsExecOptions,
  type QuickJsExecResult,
} from '@nanocell/runtime-quickjs';
import {
  MontyRuntime,
  type MontyExecOptions,
  type MontyExecResult,
} from '@nanocell/runtime-monty';
import { BrushRuntime, type BrushExecOptions } from '@nanocell/runtime-brush';
import {
  DEFAULT_L3_MODULE,
  L3UnavailableError,
  isL3PackageAvailable,
  isL3RuntimeInstance,
  loadDefaultL3Runtime,
  type L3ExecOptions,
  type L3RuntimeFactory,
  type L3RuntimeLike,
  type L3RuntimeOptions,
} from './l3-loader.js';
import { selectShellTier, type ExecutionTier, type RequestedTier } from './router.js';
import { createMontyShellHandler, createQuickJsShellHandler } from './shell-shims.js';

export type NanocellL3Config =
  | false
  | L3RuntimeLike
  | (Pick<L3RuntimeOptions, 'memoryMiB' | 'distro' | 'jit' | 'kernelOptions'> & {
      /** Set `false` to explicitly disable L3 even when `@nanocell/runtime-wasm-os` is installed. */
      enabled?: boolean;
      /** Custom L3 runtime factory (overrides dynamic import of `@nanocell/runtime-wasm-os`). */
      factory?: L3RuntimeFactory;
      /** Override the optional peer package specifier (mostly for testing / custom wrappers). */
      moduleSpecifier?: string;
    });

export interface NanocellOptions {
  /** Provide a custom VFS instance (caller retains ownership unless `ownVfs: true`). */
  vfs?: Vfs;
  /** SQLite backing file path (WAL mode) or `':memory:'` (default). Ignored if `vfs` or `hostDir` is provided. */
  sqliteFilename?: string;
  /** Optional host directory to mount read-only under `workDir` via `OverlayVfs` (Copy-on-Write isolation). */
  hostDir?: string;
  /** Optional SQLite file for OverlayVfs upper layer when `hostDir` is used. Default: `':memory:'`. */
  overlayDbFilename?: string;
  /** VFS storage quota applied when Nanocell constructs the VFS. */
  quota?: VfsQuota;
  /** Shared working directory exposed identically across L1, L2, and L3. Default: `'/work'`. */
  workDir?: string;
  /** Capability policy enforced uniformly across L1, L2, and L3. */
  policy?: PolicyVfsOptions;
  /** Optional custom `VirtualDeviceRegistry` (`devfs`) or default device options (e.g. `{ randomSeed }`). */
  devices?: VirtualDeviceRegistry;
  deviceOptions?: DefaultDevicesOptions;
  /** Optional custom AuditSink (otherwise a built-in `MemoryAuditLog` is attached and exposed at `cell.audit`). */
  onAudit?: AuditSink;
  /** Max open handles per WASI execution. */
  maxOpenHandles?: number;
  /** Default max stdout/stderr capture bytes before UTF-8 safe truncation. */
  maxOutputBytes?: number;
  /**
   * Optional L3 (`@nanocell/runtime-wasm-os` / `unkernel`) configuration:
   * - Omit or pass options object: auto-enabled if `@nanocell/runtime-wasm-os` is installed (lazy-loaded on first L3 use).
   * - Pass `false` (or `{ enabled: false }`): strict minimal L1+L2 deployment; L3 is never loaded or booted.
   * - Pass an `L3RuntimeLike` instance or `{ factory }`: inject a custom L3 runtime.
   */
  l3?: NanocellL3Config;
  /** Automatically register `node`, `qjs`, `python`, and `python3` shell commands on `HostCommandBus` (default `true`). */
  registerShellInterpreters?: boolean;
  /** Use the Rust Wasmtime 51 N-API v3 engine + Rust NativeVfs (default `true`). */
  useNative?: boolean;
  /** Optional custom shared `NativeWasmEngine` instance. */
  nativeEngine?: NativeWasmEngine;
}

export interface NanocellExecOptions {
  /** Execution tier: `'auto'` (default), `'l1'` (QuickJS TS/JS), `'l2'` (brush + RIIR), `'l3'` (unkernel Linux). */
  tier?: RequestedTier;
  /** When `tier: 'auto'` and L2 returns exit 127 (command not found), escalate automatically to L3. Default: `true`. */
  fallbackToL3?: boolean;
  /** Working directory (default `cell.workDir`, i.e. `'/work'`). */
  cwd?: string;
  env?: Record<string, string>;
  stdin?: Uint8Array | string;
  timeoutMs?: number;
  signal?: AbortSignal;
  maxOutputBytes?: number;
  onStdoutChunk?: (chunk: Uint8Array) => void;
  onStderrChunk?: (chunk: Uint8Array) => void;
  /** Snapshot VFS before execution and rollback on timeout/abort/error. */
  atomic?: boolean;
  /** Also rollback VFS on non-zero exit when `atomic: true`. */
  rollbackOnNonZeroExit?: boolean;
  /** L1 QuickJS-specific options when `tier: 'l1'`. */
  quickjs?: Pick<QuickJsExecOptions, 'language' | 'memoryLimitBytes' | 'maxStackSizeBytes' | 'filename'>;
  /** L1 Monty-specific options when `tier: 'py'`. */
  monty?: Pick<MontyExecOptions, 'memoryLimitBytes' | 'maxRecursionDepth' | 'scriptName' | 'inputs'>;
}

export interface NanocellExecResult {
  tier: ExecutionTier | 'py';
  escalatedFrom?: ExecutionTier;
  exitCode: number;
  stdout: string;
  stderr: string;
  /** Zero-copy V8 external Buffer transferred from Rust Wasmtime L2 (`0 memcpy`). */
  readonly stdoutBytes?: Uint8Array;
  /** Zero-copy V8 external Buffer transferred from Rust Wasmtime L2 (`0 memcpy`). */
  readonly stderrBytes?: Uint8Array;
  /** Populated for L1 QuickJS executions that return a value. */
  value?: unknown;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
  durationMs: number;
}

  /**
   * Unified Nanocell Sandbox Orchestrator bridging:
   * - Authority state: `@nanocell/vfs` (`SqliteVfs` / `OverlayVfs` / `MountVfs`)
   * - Capability & microkernel layer: `@nanocell/wasi-host` (`PolicyVfs`, `HostCommandBus`, `AuditLog`)
   * - L1: `@nanocell/runtime-quickjs` (TS/JS QuickJS-WASM) + `@nanocell/runtime-monty` (Python)
   * - L2: `@nanocell/runtime-brush` (Bash + 84+ pure-Rust RIIR WASI 0.3 tools)
   * - L3 (optional fallback): `@nanocell/runtime-wasm-os` (lazy 128 MiB minimal `unkernel` Wasm-Linux)
   */
export class Nanocell {
  readonly vfs: Vfs;
  readonly host: WasiHost;
  readonly commandBus: HostCommandBus;
  readonly devices: VirtualDeviceRegistry;
  readonly audit: MemoryAuditLog;
  readonly workDir: string;
  /**
   * True when L3 fallback is enabled AND either an explicit L3 runtime/factory was provided
   * or the optional `@nanocell/runtime-wasm-os` package is installed.
   */
  readonly l3Available: boolean;

  private readonly overlayVfs: OverlayVfs | null;
  private readonly nativeVfs: NativeVfsAdapter | null;
  private readonly nativeExecVfs: NativeVfsAdapter | null;
  private readonly nativeDevices: NativeDeviceRegistryAdapter | null;
  private readonly customNativeEngine?: NativeWasmEngine;
  private readonly maxOpenHandles?: number;
  private readonly maxOutputBytes?: number;
  private readonly ownsVfs: boolean;
  private readonly auditSink: AuditSink;
  private readonly l3Disabled: boolean;
  private readonly l3ModuleSpecifier: string;
  private readonly l3Factory?: L3RuntimeFactory;
  private readonly l3RuntimeOpts: Pick<
    L3RuntimeOptions,
    'memoryMiB' | 'distro' | 'jit' | 'kernelOptions'
  >;
  private readonly ownsL3: boolean;

  private _l1: QuickJsRuntime | null = null;
  private _py: MontyRuntime | null = null;
  private _l2: BrushRuntime | null = null;
  private _l3: L3RuntimeLike | null = null;
  private _l3Loading: Promise<L3RuntimeLike> | null = null;
  private closed = false;

  constructor(opts: NanocellOptions = {}) {
    this.workDir = normalizePath(opts.workDir ?? '/work');
    this.audit = new MemoryAuditLog();
    this.auditSink = (event) => {
      this.audit.sink(event);
      opts.onAudit?.(event);
    };

    const l3Cfg = opts.l3;
    if (l3Cfg === false) {
      this.l3Disabled = true;
      this.l3ModuleSpecifier = DEFAULT_L3_MODULE;
      this.l3RuntimeOpts = {};
      this.ownsL3 = false;
      this.l3Available = false;
    } else if (isL3RuntimeInstance(l3Cfg)) {
      this.l3Disabled = false;
      this.l3ModuleSpecifier = DEFAULT_L3_MODULE;
      this.l3RuntimeOpts = {};
      this._l3 = l3Cfg;
      this.ownsL3 = false;
      this.l3Available = true;
    } else {
      this.l3Disabled = l3Cfg?.enabled === false;
      this.l3ModuleSpecifier = l3Cfg?.moduleSpecifier ?? DEFAULT_L3_MODULE;
      this.l3Factory = l3Cfg?.factory;
      this.l3RuntimeOpts = {
        memoryMiB: l3Cfg?.memoryMiB,
        distro: l3Cfg?.distro,
        jit: l3Cfg?.jit,
        kernelOptions: l3Cfg?.kernelOptions,
      };
      this.ownsL3 = true;
      this.l3Available =
        !this.l3Disabled &&
        (Boolean(this.l3Factory) || isL3PackageAvailable(this.l3ModuleSpecifier));
    }

    this.customNativeEngine = opts.nativeEngine;
    this.maxOpenHandles = opts.maxOpenHandles;
    this.maxOutputBytes = opts.maxOutputBytes;
    const useNative = opts.useNative !== false;

    if (opts.vfs) {
      this.vfs = opts.vfs;
      this.overlayVfs = opts.vfs instanceof OverlayVfs ? opts.vfs : null;
      this.nativeVfs = useNative && isNativeVfsAdapter(opts.vfs) ? opts.vfs : null;
      this.ownsVfs = false;
    } else if (opts.hostDir) {
      if (useNative) {
        const nativeOverlay = NativeVfsAdapter.overlay({
          lowerDir: opts.hostDir,
          upperFilename: opts.overlayDbFilename ?? ':memory:',
          quota: opts.quota,
          mountPoint: this.workDir,
        });
        this.vfs = nativeOverlay;
        this.overlayVfs = null;
        this.nativeVfs = nativeOverlay;
      } else {
        const overlay = new OverlayVfs({
          lowerDir: opts.hostDir,
          upperOptions: {
            filename: opts.overlayDbFilename ?? ':memory:',
            quota: opts.quota,
          },
        });
        this.overlayVfs = overlay;
        this.nativeVfs = null;
        if (this.workDir === '/') {
          this.vfs = overlay;
        } else {
          const rootMem = new SqliteVfs({ filename: ':memory:' });
          this.vfs = new MountVfs({ '/': rootMem, [this.workDir]: overlay });
        }
      }
      this.ownsVfs = true;
    } else {
      if (useNative) {
        const nativeSqlite = NativeVfsAdapter.sqlite({
          filename: opts.sqliteFilename ?? ':memory:',
          quota: opts.quota,
        });
        this.vfs = nativeSqlite;
        this.nativeVfs = nativeSqlite;
      } else {
        const sqlite = new SqliteVfs({
          filename: opts.sqliteFilename ?? ':memory:',
          quota: opts.quota,
        });
        this.vfs = sqlite;
        this.nativeVfs = null;
      }
      this.overlayVfs = null;
      this.ownsVfs = true;
    }

    // Ensure shared workDir exists so L1, L2, and L3 observe identical absolute paths
    if (this.workDir !== '/' && !this.vfs.exists(this.workDir)) {
      this.vfs.mkdir(this.workDir, { recursive: true });
    }

    this.nativeExecVfs =
      this.nativeVfs && opts.policy
        ? this.nativeVfs.withPolicy(opts.policy, this.auditSink)
        : this.nativeVfs;
    this.nativeDevices = this.nativeVfs
      ? new NativeDeviceRegistryAdapter({ randomSeed: opts.deviceOptions?.randomSeed })
      : null;

    this.commandBus = new HostCommandBus({ onAudit: this.auditSink });
    this.host = new WasiHost({
      vfs: this.vfs,
      policy: opts.policy,
      commandBus: this.commandBus,
      devices: opts.devices,
      deviceOptions: opts.deviceOptions,
      onAudit: this.auditSink,
      maxOpenHandles: opts.maxOpenHandles,
      maxOutputBytes: opts.maxOutputBytes,
    });
    this.devices = this.host.devices;

    if (opts.registerShellInterpreters !== false) {
      const qjsHandler = createQuickJsShellHandler(
        () => this.l1,
        () => this.host.vfs
      );
      this.commandBus.register('node', qjsHandler);
      this.commandBus.register('qjs', qjsHandler);
      // When native Wasmtime L2 is active, `python3` / `python` run directly inside L2 `monty.wasm`
      // (WASI 0.3) with zero N-API crossing and zero subprocess workers. Only register the legacy JS
      // Monty handler on HostCommandBus when falling back to non-native VFS mode.
      if (!this.nativeExecVfs) {
        const montyHandler = createMontyShellHandler(
          () => this.py,
          () => this.host.vfs
        );
        this.commandBus.register('python3', montyHandler);
        this.commandBus.register('python', montyHandler);
      }
    }
  }

  /** Register a host JS/TS tool callable uniformly from L1 (`tools.call`), L2 (`brush`), and L3 (`unkernel`). */
  registerTool(name: string, handler: HostCommandHandler): this {
    this.commandBus.register(name, handler);
    return this;
  }

  /** Register a custom virtual device under `/dev/...` (Plan 9 "everything is a file" style). */
  registerDevice(devicePath: string, spec: VirtualDeviceSpec): this {
    this.devices.register(devicePath, spec);
    this.nativeDevices?.register(devicePath, spec);
    return this;
  }

  /** Dynamically register any third-party WASI 0.3 `.wasm` file into the L2 Wasmtime 51 engine. */
  registerWasmFile(
    cmdName: string,
    wasmPath: string,
    opts?: JsRegisterWasmOptions
  ): JsAotLoadStats {
    return this.getNativeEngine().registerWasmFile(cmdName, wasmPath, opts);
  }

  /** Dynamically compile & register any third-party WASI 0.3 `.wasm` bytes (zero-copy pinned Buffer). */
  registerWasmBytes(
    cmdName: string,
    wasmBytes: Uint8Array,
    opts?: JsRegisterWasmOptions
  ): Promise<JsAotLoadStats> {
    return this.getNativeEngine().registerWasmBytes(cmdName, wasmBytes, opts);
  }

  private getNativeEngine(): NativeWasmEngine {
    return this.customNativeEngine ?? getSharedNativeEngine();
  }

  /** Lazily instantiated L1 QuickJS runtime (JS/TS). */
  get l1(): QuickJsRuntime {
    if (!this._l1) {
      this._l1 = new QuickJsRuntime(this.host, { onAudit: this.auditSink });
    }
    return this._l1;
  }

  /** Lazily instantiated L1 Monty runtime (minimal Python sandbox). */
  get py(): MontyRuntime {
    if (!this._py) {
      this._py = new MontyRuntime(this.host, { onAudit: this.auditSink });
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

  /**
   * Lazily resolve and instantiate the optional L3 Wasm-Linux runtime.
   * Throws `L3UnavailableError` if L3 is disabled (`l3: false`) or `@nanocell/runtime-wasm-os` is not installed.
   */
  async getL3(): Promise<L3RuntimeLike> {
    if (this.l3Disabled) {
      throw new L3UnavailableError('disabled', this.l3ModuleSpecifier);
    }
    if (this._l3) {
      return this._l3;
    }
    if (!this._l3Loading) {
      const runtimeOpts: L3RuntimeOptions = {
        mountPath: this.workDir,
        vfsBasePrefix: this.workDir,
        onAudit: this.auditSink,
        ...this.l3RuntimeOpts,
      };
      this._l3Loading = (async () => {
        const instance = this.l3Factory
          ? await this.l3Factory(this.host, runtimeOpts)
          : await loadDefaultL3Runtime(this.host, runtimeOpts, this.l3ModuleSpecifier);
        this._l3 = instance;
        return instance;
      })().finally(() => {
        this._l3Loading = null;
      });
    }
    return this._l3Loading;
  }

  /** True if the L3 Wasm-Linux VM has been booted. */
  get l3Booted(): boolean {
    return this._l3?.booted ?? false;
  }

  /** Run TypeScript/JavaScript code directly on L1 (`@nanocell/runtime-quickjs`). */
  async runJs(code: string, opts: QuickJsExecOptions = {}): Promise<QuickJsExecResult> {
    return this.l1.exec(code, {
      cwd: this.workDir,
      ...opts,
    });
  }

  /** Run Python code directly on L1 (`@nanocell/runtime-monty`). */
  async runPy(code: string, opts: MontyExecOptions = {}): Promise<MontyExecResult> {
    return this.py.exec(code, {
      cwd: this.workDir,
      ...opts,
    });
  }

  /** Run a bash script directly on L2 (Rust Wasmtime 51 zero-copy engine by default, with JS fallback for custom VFS). */
  async execBash(script: string, opts: BrushExecOptions = {}): Promise<NanocellExecResult> {
    if (this.nativeExecVfs) {
      const res = await this.getNativeEngine().execBash(this.nativeExecVfs, script, {
        cwd: opts.cwd ?? this.workDir,
        env: opts.env,
        stdin: opts.stdin,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
        maxOutputBytes: opts.maxOutputBytes ?? this.maxOutputBytes,
        maxOpenHandles: opts.maxOpenHandles ?? this.maxOpenHandles,
        atomic: opts.atomic,
        rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
        onStdoutChunk: opts.onStdoutChunk,
        onStderrChunk: opts.onStderrChunk,
        onAudit: this.auditSink,
        commandBus: this.commandBus,
        devices: this.nativeDevices ?? undefined,
      });

      const out: NanocellExecResult = {
        tier: 'l2',
        exitCode: res.exitCode,
        get stdout() {
          return res.stdout;
        },
        get stderr() {
          return res.stderr;
        },
        stdoutBytes: res.stdoutBytes,
        stderrBytes: res.stderrBytes,
        stdoutTruncated: res.stdoutTruncated,
        stderrTruncated: res.stderrTruncated,
        durationMs: res.stats.durationMs,
      };
      return out;
    }

    const res = await this.l2.exec(script, {
      cwd: this.workDir,
      ...opts,
    });
    return {
      tier: 'l2',
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
      stdoutTruncated: res.stdoutTruncated,
      stderrTruncated: res.stderrTruncated,
      durationMs: res.stats.durationMs,
    };
  }

  /**
   * Run a shell command or argv directly on L3 (optional `@nanocell/runtime-wasm-os` minimal Wasm-Linux).
   * Throws `L3UnavailableError` in minimal deployments without L3.
   */
  async execLinux(
    commandOrArgv: string | readonly [string, ...string[]],
    opts: L3ExecOptions = {}
  ): Promise<NanocellExecResult> {
    const l3 = await this.getL3();
    const res = await l3.exec(commandOrArgv, {
      cwd: this.workDir,
      ...opts,
    });
    return {
      tier: 'l3',
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
      durationMs: res.durationMs,
    };
  }

  /**
   * Unified tiered execution entry point:
   * - `tier: 'l1'` -> QuickJS-WASM TS/JS sandbox
   * - `tier: 'l2'` -> Brush + RIIR WASI 0.3 toolbox
   * - `tier: 'l3'` -> Minimal `unkernel` Wasm-Linux
   * - `tier: 'auto'` (default) -> Routes Linux/archive/missing-in-L2 workloads to L3,
   *   runs fast Bash + RIIR on L2, and optionally escalates exit-127 commands to L3.
   */
  async exec(scriptOrCode: string, opts: NanocellExecOptions = {}): Promise<NanocellExecResult> {
    const requested = opts.tier ?? 'auto';
    if (requested === 'l1') {
      const res = await this.runJs(scriptOrCode, {
        cwd: opts.cwd ?? this.workDir,
        env: opts.env,
        stdin: opts.stdin,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
        maxOutputBytes: opts.maxOutputBytes,
        onStdoutChunk: opts.onStdoutChunk,
        onStderrChunk: opts.onStderrChunk,
        atomic: opts.atomic,
        rollbackOnError: opts.rollbackOnNonZeroExit ?? true,
        ...(opts.quickjs ?? {}),
      });
      return {
        tier: 'l1',
        exitCode: res.exitCode,
        value: res.value,
        stdout: res.stdout,
        stderr: res.stderr,
        stdoutTruncated: res.stdoutTruncated,
        stderrTruncated: res.stderrTruncated,
        durationMs: res.durationMs,
      };
    }

    if (requested === 'py') {
      const res = await this.runPy(scriptOrCode, {
        cwd: opts.cwd ?? this.workDir,
        env: opts.env,
        stdin: opts.stdin,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
        maxOutputBytes: opts.maxOutputBytes,
        onStdoutChunk: opts.onStdoutChunk,
        onStderrChunk: opts.onStderrChunk,
        atomic: opts.atomic,
        rollbackOnError: opts.rollbackOnNonZeroExit ?? true,
        ...(opts.monty ?? {}),
      });
      return {
        tier: 'py',
        exitCode: res.exitCode,
        value: res.value,
        stdout: res.stdout,
        stderr: res.stderr,
        stdoutTruncated: res.stdoutTruncated,
        stderrTruncated: res.stderrTruncated,
        durationMs: res.durationMs,
      };
    }

    const chosen = selectShellTier(scriptOrCode, requested, {
      l3Available: this.l3Available,
    });
    if (chosen === 'l3') {
      return this.execLinux(scriptOrCode, {
        cwd: opts.cwd ?? this.workDir,
        env: opts.env,
        stdin: opts.stdin,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
        maxOutputBytes: opts.maxOutputBytes,
        atomic: opts.atomic,
        rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
      });
    }

    // Run on L2 first; if `tier === 'auto'`, L3 is available, and `fallbackToL3 !== false`, escalate on exit 127
    const allowFallback = requested === 'auto' && opts.fallbackToL3 !== false && this.l3Available;
    const preSnap = allowFallback ? this.vfs.snapshot('__nanocell_l2_escalate') : null;

    try {
      const l2Res = await this.execBash(scriptOrCode, {
        cwd: opts.cwd ?? this.workDir,
        env: opts.env,
        stdin: opts.stdin,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
        maxOutputBytes: opts.maxOutputBytes,
        onStdoutChunk: opts.onStdoutChunk,
        onStderrChunk: opts.onStderrChunk,
        atomic: opts.atomic,
        rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
      });

      if (allowFallback && l2Res.exitCode === 127 && /command not found/i.test(l2Res.stderr)) {
        if (preSnap) {
          this.vfs.rollback(preSnap.id);
        }
        const l3Res = await this.execLinux(scriptOrCode, {
          cwd: opts.cwd ?? this.workDir,
          env: opts.env,
          stdin: opts.stdin,
          timeoutMs: opts.timeoutMs,
          signal: opts.signal,
          maxOutputBytes: opts.maxOutputBytes,
          atomic: opts.atomic,
          rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
        });
        return {
          ...l3Res,
          escalatedFrom: 'l2',
        };
      }

      return l2Res;
    } finally {
      if (preSnap) {
        try {
          this.vfs.deleteSnapshot(preSnap.id);
        } catch {
          // ignore
        }
      }
    }
  }

  // --- VFS Snapshot / Rollback / Overlay helpers ---

  snapshot(label?: string): SnapshotInfo {
    return this.vfs.snapshot(label);
  }

  rollback(snapshotId: string): void {
    this.vfs.rollback(snapshotId);
  }

  diff(fromSnapshotId: string, toSnapshotId?: string): DiffEntry[] {
    return this.vfs.diff(fromSnapshotId, toSnapshotId);
  }

  /** Diff staged CoW changes against `hostDir` (only available when created with `hostDir`). */
  diffFromHost(): DiffEntry[] {
    if (this.nativeVfs?.hasOverlay()) {
      return this.nativeVfs.diffFromLower();
    }
    if (!this.overlayVfs) {
      throw new Error('diffFromHost() requires Nanocell to be initialized with `hostDir`');
    }
    return this.overlayVfs.diffFromLower();
  }

  /** Commit staged CoW changes back to `hostDir` (only available when created with `hostDir`). */
  commitToHost(): CommitResult {
    if (this.nativeVfs?.hasOverlay()) {
      return this.nativeVfs.commitToHost();
    }
    if (!this.overlayVfs) {
      throw new Error('commitToHost() requires Nanocell to be initialized with `hostDir`');
    }
    return this.overlayVfs.commitToHost();
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this._py) {
      await this._py.close();
    }
    if (this._l3 && this.ownsL3) {
      await this._l3.stop();
    }
    if (this.ownsVfs) {
      this.vfs.close();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export function createNanocell(opts: NanocellOptions = {}): Nanocell {
  return new Nanocell(opts);
}
