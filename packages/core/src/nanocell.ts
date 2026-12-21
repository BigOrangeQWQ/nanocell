import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  NativeDeviceRegistryAdapter,
  NativeVfsAdapter,
  NativeWasmEngine,
  getSharedNativeEngine,
  isNativeVfsAdapter,
  type HostMountInfo,
  type HostMountMode,
  type JsAotLoadStats,
  type JsRegisterWasmOptions,
} from '@nanocell/native';
import {
  MemoryVfs,
  MountVfs,
  OverlayVfs,
  SqliteVfs,
  isHostNamespacePath,
  joinPath,
  normalizePath,
  type CommitResult,
  type DiffEntry,
  type MkdirOptions,
  type RmOptions,
  type SnapshotInfo,
  type Vfs,
  type VfsDirent,
  type VfsQuota,
  type VfsStat,
  type WriteFileOptions,
} from '@nanocell/vfs';
import {
  HostCommandBus,
  MemoryAuditLog,
  PolicyVfs,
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
import {
  BrushRuntime,
  L2_DEFAULT_TOOLBOX_COMMANDS,
  type BrushExecOptions,
} from '@nanocell/runtime-brush';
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
} from './l3-loader.js';
import {
  L3_DISTRO_COMMANDS,
  isCurlUnsupportedError,
  isGitUnsupportedError,
  isMontyUnsupportedError,
  isQuickJsUnsupportedError,
  selectShellTier,
  type ExecutionTier,
  type RequestedTier,
} from './router.js';
import { createMontyShellHandler, createQuickJsShellHandler } from './shell-shims.js';

export type NanocellL3Config =
  | false
  | L3RuntimeLike
  | (Pick<
      L3RuntimeOptions,
      'backend' | 'native' | 'memoryMiB' | 'distro' | 'network' | 'persist' | 'jit' | 'kernelOptions'
    > & {
      /** Set `false` to explicitly disable L3 even when `@nanocell/runtime-wasm-os` is installed. */
      enabled?: boolean;
      /** Custom L3 runtime factory (overrides dynamic import of `@nanocell/runtime-wasm-os`). */
      factory?: L3RuntimeFactory;
      /** Override the optional peer package specifier (mostly for testing / custom wrappers). */
      moduleSpecifier?: string;
    });

export interface NanocellMountConfig {
  /** Host directory path to mount into the sandbox. */
  hostDir: string;
  /** Guest mount path inside the sandbox (e.g. `'/work'`, `'/mnt/data'`). */
  guestPath: string;
  /** Mount mode: `'cow'` (Copy-on-Write overlay, default) or `'ro'` (read-only). */
  mode?: HostMountMode;
  /**
   * Shorthand for read-only mount (`true` => `'ro'`, `false` => `'cow'`).
   * Coexists with `mode`; throws if both are specified with conflicting values.
   */
  ro?: boolean;
  /** Optional SQLite backing file for the CoW upper layer. Default: `':memory:'`. */
  upperDbFilename?: string;
  /**
   * Reject Windows/NTFS-illegal filename segments on write/mkdir/rename/link/symlink.
   * Defaults to `process.platform === 'win32'`.
   */
  validateWindowsFilenames?: boolean;
}

export interface MountRequestOptions {
  hostDir: string;
  guestPath?: string;
  /** Requested mount mode: `'ro'` (default) or `'cow'`. */
  mode?: HostMountMode;
  /**
   * Shorthand for read-only mount request (`true` => `'ro'`, `false` => `'cow'`).
   * Coexists with `mode`; throws if both are specified with conflicting values.
   */
  ro?: boolean;
  reason?: string;
}

function resolveMountMode(
  opts: { mode?: HostMountMode; ro?: boolean },
  defaultMode: HostMountMode
): HostMountMode {
  if (opts.mode !== undefined && opts.mode !== 'cow' && opts.mode !== 'ro') {
    throw new Error(`Invalid mount mode '${String(opts.mode)}' (expected 'cow' or 'ro')`);
  }
  if (opts.ro !== undefined) {
    const roMode: HostMountMode = opts.ro ? 'ro' : 'cow';
    if (opts.mode !== undefined && opts.mode !== roMode) {
      throw new Error(
        `Conflicting mount options: mode='${opts.mode}' disagrees with ro=${String(opts.ro)}`
      );
    }
    return roMode;
  }
  return opts.mode ?? defaultMode;
}

export interface MountRequest {
  hostDir: string;
  guestPath: string;
  mode: HostMountMode;
  reason?: string;
}

export type MountDecision = HostMountMode | 'deny';

export type MountDecisionResult =
  | MountDecision
  | {
      decision: MountDecision;
      /** Optional override for the guest mount point. */
      guestPath?: string;
      /** Optional human-readable reason (used when denying). */
      reason?: string;
    };

export type MountRequestHandler = (
  req: MountRequest
) => MountDecisionResult | Promise<MountDecisionResult>;

export interface MountRequestOutcome {
  granted: boolean;
  mode: MountDecision;
  hostDir: string;
  guestPath: string;
  reason?: string;
}

export interface NanocellFsOptions {
  /**
   * Whether to execute against the raw host-privileged VFS, bypassing `PolicyVfs`
   * and policy audit logging.
   * Default: `false` (enforces sandbox policy, identical to what sandbox code sees).
   */
  privileged?: boolean;
}

export type SeedFileValue =
  | string
  | Uint8Array
  | {
      content: string | Uint8Array;
      /** Optional POSIX file mode (e.g. `0o755` for executable scripts). */
      mode?: number;
    };

export type SeedFilesMap = Record<string, SeedFileValue>;

export interface NanocellSeedFilesOptions extends NanocellFsOptions {
  /**
   * Base directory used to resolve relative keys in `files` (absolute paths starting with `'/'`
   * are used as-is). Default: `cell.workDir` (`'/work'`).
   */
  baseDir?: string;
  /**
   * Whether to execute against the raw host-privileged VFS while seeding files.
   * Default: `true` (host bootstrap seeding can write into read-only or policy-restricted paths).
   * Pass `false` to enforce `PolicyVfs`.
   */
  privileged?: boolean;
}

export interface NanocellAtomicOptions {
  /** Optional snapshot label used for the temporary atomic checkpoint. */
  label?: string;
}

/**
 * Ergonomic sandbox filesystem operations.
 * Relative paths resolve against `cell.workDir`; absolute paths start at sandbox root `'/'`.
 */
export interface NanocellFsOps {
  readFile(filePath: string, opts?: NanocellFsOptions): Uint8Array;
  readTextFile(filePath: string, opts?: NanocellFsOptions): string;
  writeFile(
    filePath: string,
    data: Uint8Array | string,
    opts?: WriteFileOptions & NanocellFsOptions
  ): void;
  appendFile(filePath: string, data: Uint8Array | string, opts?: NanocellFsOptions): void;
  listDir(dirPath?: string, opts?: NanocellFsOptions): VfsDirent[];
  stat(filePath: string, opts?: NanocellFsOptions): VfsStat;
  lstat(filePath: string, opts?: NanocellFsOptions): VfsStat;
  exists(filePath: string, opts?: NanocellFsOptions): boolean;
  mkdir(dirPath: string, opts?: MkdirOptions & NanocellFsOptions): void;
  rm(filePath: string, opts?: RmOptions & NanocellFsOptions): void;
  rename(oldPath: string, newPath: string, opts?: NanocellFsOptions): void;
  copyFile(src: string, dst: string, opts?: NanocellFsOptions): void;
  chmod(filePath: string, mode: number, opts?: NanocellFsOptions): void;
  symlink(target: string, linkPath: string, opts?: NanocellFsOptions): void;
  readlink(filePath: string, opts?: NanocellFsOptions): string;
  realpath(filePath: string, opts?: NanocellFsOptions): string;
  seedFiles(files: SeedFilesMap, opts?: NanocellSeedFilesOptions): void;
}

/**
 * Policy-aware sandbox filesystem facade exposed at `cell.fs`.
 * Relative paths resolve against `cell.workDir`; absolute paths start at sandbox root `'/'`.
 * Pass `{ privileged: true }` per call, or use `cell.fs.privileged.*` to operate on the raw
 * host-privileged VFS (bypassing `PolicyVfs`).
 */
export interface NanocellFs extends NanocellFsOps {
  /**
   * Host-privileged filesystem view with `privileged: true` by default
   * (bypasses `PolicyVfs` and policy audit logging).
   */
  readonly privileged: NanocellFsOps;
}

/**
 * Lightweight zero-copy policy-scoped view over an existing {@link Nanocell} instance.
 * Shares the parent cell's live mount table, VFS storage, command bus, and devices,
 * while enforcing an independent per-call or per-session `PolicyVfs`.
 */
export interface NanocellPolicyView {
  /** Policy-enforced VFS handle sharing the parent cell's storage. */
  readonly vfs: Vfs;
  /** Policy-enforced ergonomic filesystem facade. */
  readonly fs: NanocellFsOps;
  /** Execute a Bash script on L2 under this scoped policy. */
  execBash(script: string, opts?: BrushExecOptions): Promise<NanocellExecResult>;
}

export interface NanocellOptions {
  /** Provide a custom VFS instance (caller retains ownership unless `ownVfs: true`). */
  vfs?: Vfs;
  /** SQLite backing file path (WAL mode) or `':memory:'` (default). Ignored if `vfs` or `hostDir` is provided. */
  sqliteFilename?: string;
  /** Optional host directory to mount under `workDir` via `OverlayVfs` (Copy-on-Write by default). */
  hostDir?: string;
  /** Mount mode for `hostDir`: `'cow'` (default) or `'ro'` (read-only). */
  hostDirMode?: HostMountMode;
  /**
   * Shorthand for mounting `hostDir` read-only (`true` => `'ro'`, `false` => `'cow'`).
   * Coexists with `hostDirMode`; throws if both are specified with conflicting values.
   */
  hostDirRo?: boolean;
  /** Optional SQLite file for OverlayVfs upper layer when `hostDir` is used. Default: `':memory:'`. */
  overlayDbFilename?: string;
  /** Optional additional host directories to mount at startup (`ro` or `cow`). */
  mounts?: NanocellMountConfig[];
  /**
   * Optional initial files to pre-populate into the sandbox VFS on startup
   * (equivalent to calling `cell.seedFiles(opts.files)` after initialization).
   * Relative keys resolve against `workDir`; runs with host-privileged VFS access.
   */
  files?: SeedFilesMap;
  /** VFS storage quota applied when Nanocell constructs the VFS. */
  quota?: VfsQuota;
  /** Shared working directory exposed identically across L1, L2, and L3. Default: `'/work'`. */
  workDir?: string;
  /** Capability policy enforced uniformly across L1, L2, and L3. */
  policy?: PolicyVfsOptions;
  /**
   * Host-side approval callback invoked when sandbox code calls `nanocell-mount` / `host.requestMount`
   * (or `cell.requestMount`). When omitted, dynamic mount requests fail closed (`'deny'`).
   */
  onMountRequest?: MountRequestHandler;
  /** Register `nanocell-mount` and `host.requestMount` commands on `HostCommandBus` (default `true`). */
  registerMountCommand?: boolean;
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
  /** Execution tier: `'auto'` (default), `'l1'` (QuickJS TS/JS), `'py'` (Monty Python), `'l2'` (brush + RIIR), `'l3'` (unkernel Linux). */
  tier?: RequestedTier;
  /**
   * Automatically escalate to L3 when:
   * - `tier: 'auto'` and L2 hits exit 127 (command not found) or Monty/QuickJS unsupported errors
   * - `tier: 'py'` and Monty hits `ModuleNotFoundError` / `NotImplementedError`
   * - `tier: 'l1'` and QuickJS hits ESM module syntax or missing Node.js globals (`require`, `process`, `Buffer`, `fetch`, etc.)
   * Default: `true`.
   */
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
  /** Allow outbound HTTP/HTTPS requests from L2 WASI HTTP tools (`curl`). Defaults to `l3.network` or `true`. */
  allowNetwork?: boolean;
  /** L1 QuickJS-specific options when `tier: 'l1'`. */
  quickjs?: Pick<QuickJsExecOptions, 'language' | 'memoryLimitBytes' | 'maxStackSizeBytes' | 'filename'>;
  /** L1 Monty-specific options when `tier: 'py'`. */
  monty?: Pick<MontyExecOptions, 'memoryLimitBytes' | 'maxRecursionDepth' | 'scriptName' | 'inputs'>;
}

export interface NanocellExecResult {
  tier: ExecutionTier | 'py';
  escalatedFrom?: ExecutionTier | 'py';
  exitCode: number;
  stdout: string;
  stderr: string;
  /** Zero-copy V8 external Buffer transferred from Rust Wasmtime L2 (`0 memcpy`). */
  readonly stdoutBytes?: Uint8Array;
  /** Zero-copy V8 external Buffer transferred from Rust Wasmtime L2 (`0 memcpy`). */
  readonly stderrBytes?: Uint8Array;
  /** Populated for L1 QuickJS / Monty executions that return a value. */
  value?: unknown;
  /** Guest error message if an L1 QuickJS / Monty execution threw (undefined on success). */
  error?: string;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
  durationMs: number;
}

export interface NanocellJsExecResult extends QuickJsExecResult {
  tier: 'l1';
}

export interface NanocellPyExecResult extends MontyExecResult {
  tier: 'py';
}

  /**
   * Unified Nanocell Sandbox Orchestrator bridging:
   * - Authority state: `@nanocell/vfs` (`SqliteVfs` / `OverlayVfs` / `MountVfs`)
   * - Capability & microkernel layer: `@nanocell/wasi-host` (`PolicyVfs`, `HostCommandBus`, `AuditLog`)
   * - L1: `@nanocell/runtime-quickjs` (TS/JS QuickJS-WASM) + `@nanocell/runtime-monty` (Python)
   * - L2: `@nanocell/runtime-brush` (Bash + 84+ pure-Rust RIIR WASI 0.3 tools)
   * - L3 (optional fallback): `@nanocell/runtime-wasm-os` (lazy `unkernel` Wasm-Linux, Debian userland by default)
   */
export class Nanocell {
  /** Raw host-privileged VFS backing this sandbox (bypasses `PolicyVfs`). Prefer `cell.fs` for normal operations. */
  readonly vfs: Vfs;
  /** Ergonomic sandbox filesystem facade (`privileged: false` by default; pass `{ privileged: true }` to bypass `PolicyVfs`). */
  readonly fs: NanocellFs;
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
  private readonly jsMountVfs: MountVfs | null;
  private readonly jsOverlays = new Map<
    string,
    { hostDir: string; mode: HostMountMode; overlay: OverlayVfs }
  >();
  private readonly nativeVfs: NativeVfsAdapter | null;
  private readonly nativeExecVfs: NativeVfsAdapter | null;
  private readonly nativeDevices: NativeDeviceRegistryAdapter | null;
  private readonly customNativeEngine?: NativeWasmEngine;
  private readonly quota?: VfsQuota;
  private readonly onMountRequest?: MountRequestHandler;
  private readonly maxOpenHandles?: number;
  private readonly maxOutputBytes?: number;
  private readonly ownsVfs: boolean;
  private readonly auditSink: AuditSink;
  private readonly l3Disabled: boolean;
  private readonly l3ModuleSpecifier: string;
  private readonly l3Factory?: L3RuntimeFactory;
  private readonly l3RuntimeOpts: Pick<
    L3RuntimeOptions,
    | 'backend'
    | 'native'
    | 'memoryMiB'
    | 'distro'
    | 'network'
    | 'persist'
    | 'jit'
    | 'kernelOptions'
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
        backend: l3Cfg?.backend ?? DEFAULT_L3_BACKEND,
        native: l3Cfg?.native,
        memoryMiB: l3Cfg?.memoryMiB,
        distro: l3Cfg?.distro,
        network: l3Cfg?.network,
        persist: l3Cfg?.persist,
        jit: l3Cfg?.jit,
        kernelOptions: l3Cfg?.kernelOptions,
      };
      this.ownsL3 = true;
      this.l3Available =
        !this.l3Disabled &&
        (Boolean(this.l3Factory) ||
          resolveL3Backend(this.l3RuntimeOpts.backend, {
            moduleSpecifier: this.l3ModuleSpecifier,
            native: this.l3RuntimeOpts.native,
          }) !== null);
    }

    this.customNativeEngine = opts.nativeEngine;
    this.quota = opts.quota;
    this.onMountRequest = opts.onMountRequest;
    this.maxOpenHandles = opts.maxOpenHandles;
    this.maxOutputBytes = opts.maxOutputBytes;
    const useNative = opts.useNative !== false;

    const hostDirMode = resolveMountMode(
      { mode: opts.hostDirMode, ro: opts.hostDirRo },
      'cow'
    );

    if (opts.vfs) {
      this.vfs = opts.vfs;
      this.overlayVfs = opts.vfs instanceof OverlayVfs ? opts.vfs : null;
      this.jsMountVfs = opts.vfs instanceof MountVfs ? opts.vfs : null;
      this.nativeVfs = useNative && isNativeVfsAdapter(opts.vfs) ? opts.vfs : null;
      this.ownsVfs = false;
    } else if (opts.hostDir) {
      if (useNative) {
        if (hostDirMode === 'ro' && this.workDir !== '/') {
          const nativeSqlite = NativeVfsAdapter.sqlite({
            filename: ':memory:',
            quota: opts.quota,
          });
          this.vfs = nativeSqlite;
          this.overlayVfs = null;
          this.jsMountVfs = null;
          this.nativeVfs = nativeSqlite;
          this.mount({
            hostDir: opts.hostDir,
            guestPath: this.workDir,
            mode: 'ro',
            upperDbFilename: opts.overlayDbFilename,
          });
        } else {
          const nativeOverlay = NativeVfsAdapter.overlay({
            lowerDir: opts.hostDir,
            upperFilename: opts.overlayDbFilename ?? ':memory:',
            quota: opts.quota,
            mountPoint: this.workDir,
          });
          const effectiveNative =
            hostDirMode === 'ro'
              ? nativeOverlay.withPolicy({ rules: [], defaultAccess: 'ro' })
              : nativeOverlay;
          this.vfs = effectiveNative;
          this.overlayVfs = null;
          this.jsMountVfs = null;
          this.nativeVfs = effectiveNative;
        }
      } else if (hostDirMode === 'ro' && this.workDir !== '/') {
        const rootMem = new SqliteVfs({ filename: ':memory:' });
        const mount = new MountVfs({ '/': rootMem });
        this.vfs = mount;
        this.overlayVfs = null;
        this.jsMountVfs = mount;
        this.nativeVfs = null;
        this.mount({
          hostDir: opts.hostDir,
          guestPath: this.workDir,
          mode: 'ro',
          upperDbFilename: opts.overlayDbFilename,
        });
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
          this.vfs =
            hostDirMode === 'ro'
              ? new PolicyVfs(overlay, { rules: [], defaultAccess: 'ro' })
              : overlay;
          this.jsMountVfs = null;
        } else {
          const rootMem = new SqliteVfs({ filename: ':memory:' });
          const mount = new MountVfs({ '/': rootMem, [this.workDir]: overlay });
          this.vfs = mount;
          this.jsMountVfs = mount;
          this.jsOverlays.set(this.workDir, {
            hostDir: path.resolve(opts.hostDir),
            mode: 'cow',
            overlay,
          });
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
        this.jsMountVfs = null;
      } else {
        const sqlite = new SqliteVfs({
          filename: opts.sqliteFilename ?? ':memory:',
          quota: opts.quota,
        });
        const mount = new MountVfs({ '/': sqlite });
        this.vfs = mount;
        this.jsMountVfs = mount;
        this.nativeVfs = null;
      }
      this.overlayVfs = null;
      this.ownsVfs = true;
    }

    // Apply initial declarative host mounts before ensuring workDir exists
    if (opts.mounts && opts.mounts.length > 0) {
      for (const m of opts.mounts) {
        this.mount(m);
      }
    }

    // Ensure shared workDir exists so L1, L2, and L3 observe identical absolute paths
    if (this.workDir !== '/' && !this.vfs.exists(this.workDir)) {
      this.vfs.mkdir(this.workDir, { recursive: true });
    }

    const effectivePolicy: PolicyVfsOptions | undefined = opts.policy
      ? {
          rules: opts.policy.rules,
          defaultAccess: opts.policy.defaultAccess ?? 'rw',
          onAudit: opts.policy.onAudit,
        }
      : undefined;

    this.nativeExecVfs =
      this.nativeVfs && effectivePolicy
        ? this.nativeVfs.withPolicy(effectivePolicy, this.auditSink)
        : this.nativeVfs;
    this.nativeDevices = this.nativeVfs
      ? new NativeDeviceRegistryAdapter({ randomSeed: opts.deviceOptions?.randomSeed })
      : null;

    this.commandBus = new HostCommandBus({ onAudit: this.auditSink });
    this.host = new WasiHost({
      vfs: this.vfs,
      policy: effectivePolicy,
      commandBus: this.commandBus,
      devices: opts.devices,
      deviceOptions: opts.deviceOptions,
      onAudit: this.auditSink,
      maxOpenHandles: opts.maxOpenHandles,
      maxOutputBytes: opts.maxOutputBytes,
    });
    this.devices = this.host.devices;

    const resolveGuestPath = (p: string): string =>
      p.startsWith('/') ? normalizePath(p) : joinPath(this.workDir, p);
    const createFsView = (defaultPrivileged: boolean): NanocellFsOps =>
      this.buildFsOps((privileged?: boolean): Vfs =>
        (privileged ?? defaultPrivileged) ? this.vfs : this.host.vfs
      );
    void resolveGuestPath;

    this.fs = {
      ...createFsView(false),
      privileged: createFsView(true),
    };

    if (opts.files) {
      this.seedFiles(opts.files);
    }

    if (opts.registerMountCommand !== false) {
      this.registerMountCommands();
    }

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

    this.syncVirtualBin();
  }

  private buildFsOps(pickVfs: (privileged?: boolean) => Vfs): NanocellFsOps {
    const resolveGuestPath = (p: string): string =>
      p.startsWith('/') ? normalizePath(p) : joinPath(this.workDir, p);
    return {
      readFile: (filePath, fsOpts) =>
        pickVfs(fsOpts?.privileged).readFile(resolveGuestPath(filePath)),
      readTextFile: (filePath, fsOpts) =>
        pickVfs(fsOpts?.privileged).readTextFile(resolveGuestPath(filePath)),
      writeFile: (filePath, data, fsOpts) =>
        pickVfs(fsOpts?.privileged).writeFile(resolveGuestPath(filePath), data, {
          recursive: fsOpts?.recursive,
          mode: fsOpts?.mode,
        }),
      appendFile: (filePath, data, fsOpts) =>
        pickVfs(fsOpts?.privileged).appendFile(resolveGuestPath(filePath), data),
      listDir: (dirPath, fsOpts) =>
        pickVfs(fsOpts?.privileged).readdir(resolveGuestPath(dirPath ?? this.workDir)),
      stat: (filePath, fsOpts) =>
        pickVfs(fsOpts?.privileged).stat(resolveGuestPath(filePath)),
      lstat: (filePath, fsOpts) =>
        pickVfs(fsOpts?.privileged).lstat(resolveGuestPath(filePath)),
      exists: (filePath, fsOpts) =>
        pickVfs(fsOpts?.privileged).exists(resolveGuestPath(filePath)),
      mkdir: (dirPath, fsOpts) =>
        pickVfs(fsOpts?.privileged).mkdir(resolveGuestPath(dirPath), {
          recursive: fsOpts?.recursive,
          mode: fsOpts?.mode,
        }),
      rm: (filePath, fsOpts) =>
        pickVfs(fsOpts?.privileged).rm(resolveGuestPath(filePath), {
          recursive: fsOpts?.recursive,
          force: fsOpts?.force,
        }),
      rename: (oldPath, newPath, fsOpts) =>
        pickVfs(fsOpts?.privileged).rename(resolveGuestPath(oldPath), resolveGuestPath(newPath)),
      copyFile: (src, dst, fsOpts) =>
        pickVfs(fsOpts?.privileged).copyFile(resolveGuestPath(src), resolveGuestPath(dst)),
      chmod: (filePath, mode, fsOpts) =>
        pickVfs(fsOpts?.privileged).chmod(resolveGuestPath(filePath), mode),
      symlink: (target, linkPath, fsOpts) =>
        pickVfs(fsOpts?.privileged).symlink(target, resolveGuestPath(linkPath)),
      readlink: (filePath, fsOpts) =>
        pickVfs(fsOpts?.privileged).readlink(resolveGuestPath(filePath)),
      realpath: (filePath, fsOpts) =>
        pickVfs(fsOpts?.privileged).realpath(resolveGuestPath(filePath)),
      seedFiles: (files, seedOpts) => {
        this.seedFiles(files, seedOpts);
      },
    };
  }

  /**
   * Create a zero-copy policy-scoped view over this sandbox sharing its live mount table,
   * VFS storage, devices, and command bus under an independent `PolicyVfs`.
   */
  withPolicy(policy: PolicyVfsOptions): NanocellPolicyView {
    const combinedAudit: AuditSink = (ev) => {
      this.auditSink(ev);
      policy.onAudit?.(ev);
    };
    const effectivePolicy: PolicyVfsOptions = {
      rules: policy.rules,
      defaultAccess: policy.defaultAccess ?? 'rw',
      onAudit: combinedAudit,
    };

    const scopedNativeVfs = this.nativeVfs
      ? this.nativeVfs.withPolicy(effectivePolicy, combinedAudit)
      : null;
    const scopedVfs: Vfs = scopedNativeVfs ?? new PolicyVfs(this.vfs, effectivePolicy);
    const scopedFs = this.buildFsOps((privileged) => (privileged ? this.vfs : scopedVfs));

    return {
      vfs: scopedVfs,
      fs: scopedFs,
      execBash: async (script: string, opts: BrushExecOptions = {}): Promise<NanocellExecResult> => {
        if (scopedNativeVfs) {
          const res = await this.getNativeEngine().execBash(scopedNativeVfs, script, {
            cwd: opts.cwd ?? this.workDir,
            env: opts.env,
            stdin: opts.stdin,
            timeoutMs: opts.timeoutMs,
            signal: opts.signal,
            maxOutputBytes: opts.maxOutputBytes ?? this.maxOutputBytes,
            maxOpenHandles: opts.maxOpenHandles ?? this.maxOpenHandles,
            atomic: opts.atomic,
            rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
            allowNetwork: opts.allowNetwork ?? this.l3RuntimeOpts.network,
            onStdoutChunk: opts.onStdoutChunk,
            onStderrChunk: opts.onStderrChunk,
            onAudit: combinedAudit,
            commandBus: this.commandBus,
            devices: this.nativeDevices ?? undefined,
          });
          return {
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
        }

        const scopedHost = new WasiHost({
          vfs: this.vfs,
          policy: effectivePolicy,
          commandBus: this.commandBus,
          devices: this.devices,
          onAudit: combinedAudit,
          maxOpenHandles: this.maxOpenHandles,
          maxOutputBytes: this.maxOutputBytes,
        });
        const brush = new BrushRuntime(scopedHost);
        const res = await brush.exec(script, {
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
      },
    };
  }

  /** Register a host JS/TS tool callable uniformly from L1 (`tools.call`), L2 (`brush`), and L3 (`unkernel`). */
  registerTool(name: string, handler: HostCommandHandler): this {
    this.commandBus.register(name, handler);
    this.syncVirtualBin();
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
    const stats = this.getNativeEngine().registerWasmFile(cmdName, wasmPath, opts);
    this.syncVirtualBin();
    return stats;
  }

  /** Dynamically compile & register any third-party WASI 0.3 `.wasm` bytes (zero-copy pinned Buffer). */
  async registerWasmBytes(
    cmdName: string,
    wasmBytes: Uint8Array,
    opts?: JsRegisterWasmOptions
  ): Promise<JsAotLoadStats> {
    const stats = await this.getNativeEngine().registerWasmBytes(cmdName, wasmBytes, opts);
    this.syncVirtualBin();
    return stats;
  }

  /**
   * Return the sorted list of all CLI command names currently available across L1, L2,
   * and (when enabled) L3 — matching the entries mounted in the read-only virtual `/usr/bin` directory.
   */
  listCommands(): string[] {
    return Array.from(this.collectCliCatalog().keys()).sort();
  }

  private collectCliCatalog(): Map<string, Set<'l1' | 'l2' | 'l3'>> {
    const catalog = new Map<string, Set<'l1' | 'l2' | 'l3'>>();
    const add = (name: string, tier: 'l1' | 'l2' | 'l3') => {
      if (!name || name.includes('/') || name.startsWith('host.')) return;
      let tiers = catalog.get(name);
      if (!tiers) {
        tiers = new Set();
        catalog.set(name, tiers);
      }
      tiers.add(tier);
    };

    // L1: HostCommandBus commands (`node`, `qjs`, `nanocell-mount`, custom tools, JS `python`/`python3`)
    for (const cmd of this.commandBus.list()) {
      add(cmd, 'l1');
    }
    // Monty Python (`python` / `python3`) is always available as L1 Python as well as L2 WASI
    add('python', 'l1');
    add('python3', 'l1');

    // L2: Native Wasmtime 51 RIIR + coreutils + builtins + shell aliases + custom Wasm components
    const l2Commands =
      this.nativeVfs || this.customNativeEngine
        ? this.getNativeEngine().listCommands()
        : L2_DEFAULT_TOOLBOX_COMMANDS;
    for (const cmd of l2Commands) {
      add(cmd, 'l2');
    }

    // L3: Optional Wasm-Linux userland CLIs (advertised lazily without booting L3)
    if (this.l3Available) {
      const rawDistro =
        typeof this.l3RuntimeOpts.distro === 'string'
          ? this.l3RuntimeOpts.distro
          : process.env.NANOCELL_L3_DISTRO?.trim() || 'debian';
      const distroKey: 'debian' | 'alpine' | 'busybox' =
        rawDistro === 'alpine' || rawDistro === 'busybox' ? rawDistro : 'debian';
      for (const cmd of L3_DISTRO_COMMANDS[distroKey]) {
        add(cmd, 'l3');
      }
    }

    return catalog;
  }

  /**
   * Mount (or refresh) the read-only virtual `/usr/bin` directory containing executable stub
   * entries for every available L1, L2, and L3 CLI so LLMs and shell tools (`ls /usr/bin`,
   * `which`, `command -v`, `cat /usr/bin/<cmd>`) can discover tools accurately.
   */
  private syncVirtualBin(): void {
    const catalog = this.collectCliCatalog();
    const files: Record<string, string> = {};
    for (const name of Array.from(catalog.keys()).sort()) {
      const tiers = Array.from(catalog.get(name)!).sort();
      files[name] = `#!/usr/bin/env nanocell\n# command: ${name}\n# tier: ${tiers.join(', ')}\n`;
    }

    if (this.nativeVfs) {
      this.nativeVfs.mountVirtualFiles('/usr/bin', files);
      return;
    }

    if (this.jsMountVfs) {
      const mem = new MemoryVfs();
      for (const [name, content] of Object.entries(files)) {
        mem.writeFile(`/${name}`, content, { recursive: true, mode: 0o755 });
      }
      const ro = new PolicyVfs(mem, { rules: [], defaultAccess: 'ro' });
      this.jsMountVfs.mountVirtual('/usr/bin', ro);
    }
  }

  private getNativeEngine(): NativeWasmEngine {
    return this.customNativeEngine ?? getSharedNativeEngine();
  }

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
          : await loadL3Runtime(this.host, runtimeOpts, this.l3ModuleSpecifier);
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

  /** Execute TypeScript/JavaScript code directly on L1 (`@nanocell/runtime-quickjs`). */
  async execJs(code: string, opts: QuickJsExecOptions = {}): Promise<NanocellJsExecResult> {
    const res = await this.l1.exec(code, {
      cwd: this.workDir,
      ...opts,
    });
    return {
      tier: 'l1',
      ...res,
    };
  }

  /** Execute Python code directly on L1 (`@nanocell/runtime-monty`). */
  async execPy(code: string, opts: MontyExecOptions = {}): Promise<NanocellPyExecResult> {
    const res = await this.py.exec(code, {
      cwd: this.workDir,
      ...opts,
    });
    return {
      tier: 'py',
      ...res,
    };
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
        allowNetwork: opts.allowNetwork ?? this.l3RuntimeOpts.network,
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
      allowNetwork: this.l3RuntimeOpts.network,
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
   * - `tier: 'l1'` -> QuickJS-WASM TS/JS sandbox (auto-escalates unsupported Node/ESM APIs to L3 when available)
   * - `tier: 'py'` -> Monty Python sandbox (auto-escalates `ModuleNotFoundError` / `NotImplementedError` to L3 when available)
   * - `tier: 'l2'` -> Brush + RIIR WASI 0.3 toolbox
   * - `tier: 'l3'` -> Minimal `unkernel` Wasm-Linux
   * - `tier: 'auto'` (default) -> Routes Linux/archive/missing-in-L2 workloads to L3,
   *   runs fast Bash + RIIR on L2, and optionally escalates exit-127 or Monty/QuickJS unsupported errors to L3.
   */
  async exec(scriptOrCode: string, opts: NanocellExecOptions = {}): Promise<NanocellExecResult> {
    const requested = opts.tier ?? 'auto';
    // Native Linux PATH excluding `/run/kw/bin` so L3 escalations from L1/L2 interpreters
    // run a real Linux `python3`/`node` instead of looping back into Nanocell's HostCommandBus shims.
    const l3NativeEnv = (extra?: Record<string, string>): Record<string, string> => ({
      PATH: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
      ...(extra ?? {}),
    });
    const isMissingInL3 = (res: NanocellExecResult): boolean =>
      res.exitCode === 127 ||
      (res.exitCode !== 0 &&
        /(?:not found|No such file or directory)/i.test(res.stderr) &&
        !res.stdout);

    if (requested === 'l1') {
      const allowFallback = opts.fallbackToL3 !== false && this.l3Available;
      const preSnap = allowFallback ? this.vfs.snapshot('__nanocell_l1_escalate') : null;
      try {
        const res = await this.execJs(scriptOrCode, {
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

        const errText = res.error ?? res.stderr;
        const usesEsm = /^\s*(?:import|export)\s/m.test(scriptOrCode);
        if (
          allowFallback &&
          res.exitCode !== 0 &&
          (isQuickJsUnsupportedError(errText) || (usesEsm && /SyntaxError/i.test(errText)))
        ) {
          if (preSnap) {
            this.vfs.rollback(preSnap.id);
          }
          const nodeArgv: readonly [string, ...string[]] = usesEsm
            ? ['node', '--input-type=module', '-e', scriptOrCode]
            : ['node', '-e', scriptOrCode];
          try {
            const l3Res = await this.execLinux(nodeArgv, {
              cwd: opts.cwd ?? this.workDir,
              env: l3NativeEnv(opts.env),
              stdin: opts.stdin,
              timeoutMs: opts.timeoutMs,
              signal: opts.signal,
              maxOutputBytes: opts.maxOutputBytes,
              atomic: opts.atomic,
              rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
            });
            if (!isMissingInL3(l3Res)) {
              return {
                ...l3Res,
                escalatedFrom: 'l1',
              };
            }
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (!/ENOENT|not found|No such file/i.test(msg)) {
              throw err;
            }
          }
        }
        return res;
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

    if (requested === 'py') {
      const allowFallback = opts.fallbackToL3 !== false && this.l3Available;
      const preSnap = allowFallback ? this.vfs.snapshot('__nanocell_py_escalate') : null;
      try {
        const res = await this.execPy(scriptOrCode, {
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

        if (
          allowFallback &&
          res.exitCode !== 0 &&
          isMontyUnsupportedError(res.error ?? res.stderr)
        ) {
          if (preSnap) {
            this.vfs.rollback(preSnap.id);
          }
          try {
            const l3Res = await this.execLinux(['python3', '-c', scriptOrCode], {
              cwd: opts.cwd ?? this.workDir,
              env: l3NativeEnv(opts.env),
              stdin: opts.stdin,
              timeoutMs: opts.timeoutMs,
              signal: opts.signal,
              maxOutputBytes: opts.maxOutputBytes,
              atomic: opts.atomic,
              rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
            });
            if (!isMissingInL3(l3Res)) {
              return {
                ...l3Res,
                escalatedFrom: 'py',
              };
            }
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (!/ENOENT|not found|No such file/i.test(msg)) {
              throw err;
            }
          }
        }
        return res;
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

    // Run on L2 first; if `tier === 'auto'`, L3 is available, and `fallbackToL3 !== false`,
    // escalate on exit 127 (command not found) or Monty/QuickJS unsupported errors.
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
        allowNetwork: opts.allowNetwork,
      });

      const isCmdNotFound = l2Res.exitCode === 127 && /command not found/i.test(l2Res.stderr);
      const isInterpreterUnsupported =
        l2Res.exitCode !== 0 &&
        (isMontyUnsupportedError(l2Res.stderr) || isQuickJsUnsupportedError(l2Res.stderr));
      const isL2ToolUnsupported =
        l2Res.exitCode !== 0 &&
        (isCurlUnsupportedError(l2Res.stderr) || isGitUnsupportedError(l2Res.stderr));

      if (allowFallback && (isCmdNotFound || isInterpreterUnsupported || isL2ToolUnsupported)) {
        if (preSnap) {
          this.vfs.rollback(preSnap.id);
        }
        const l3Res = await this.execLinux(scriptOrCode, {
          cwd: opts.cwd ?? this.workDir,
          env: isInterpreterUnsupported ? l3NativeEnv(opts.env) : opts.env,
          stdin: opts.stdin,
          timeoutMs: opts.timeoutMs,
          signal: opts.signal,
          maxOutputBytes: opts.maxOutputBytes,
          atomic: opts.atomic,
          rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
        });
        if ((isInterpreterUnsupported || isL2ToolUnsupported) && isMissingInL3(l3Res)) {
          return l2Res;
        }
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

  // --- VFS Seeding / Snapshot / Rollback / Overlay helpers ---

  /**
   * Bulk-write initial files into the sandbox filesystem (creating parent directories automatically).
   * Relative keys resolve against `opts.baseDir ?? cell.workDir`; absolute keys start at `'/'`.
   * Values may be `string`, `Uint8Array`, or `{ content, mode }` (e.g. `{ content, mode: 0o755 }`).
   * Runs against the raw host-privileged VFS by default (`privileged: true`) so host code can seed
   * read-only or policy-restricted paths; pass `{ privileged: false }` to enforce `PolicyVfs`.
   */
  seedFiles(files: SeedFilesMap, opts?: NanocellSeedFilesOptions): this {
    const baseDir = normalizePath(opts?.baseDir ?? this.workDir);
    const targetVfs = opts?.privileged === false ? this.host.vfs : this.vfs;
    for (const [rawPath, entry] of Object.entries(files)) {
      const targetPath = rawPath.startsWith('/')
        ? normalizePath(rawPath)
        : joinPath(baseDir, rawPath);
      if (typeof entry === 'string' || entry instanceof Uint8Array) {
        targetVfs.writeFile(targetPath, entry, { recursive: true });
      } else {
        targetVfs.writeFile(targetPath, entry.content, {
          recursive: true,
          mode: entry.mode,
        });
      }
    }
    return this;
  }

  /**
   * Run a multi-step sync or async workflow inside a VFS snapshot transaction.
   * Automatically rolls back all VFS mutations if `fn` throws or rejects, and removes
   * the temporary snapshot once finished.
   */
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

  /** Diff staged CoW changes against a mounted host directory (defaults to primary CoW mount). */
  diffFromHost(guestPath?: string): DiffEntry[] {
    if (this.nativeVfs) {
      if (!this.nativeVfs.hasOverlay() && !guestPath) {
        throw new Error('diffFromHost() requires at least one CoW host mount');
      }
      return this.nativeVfs.diffFromLower(guestPath);
    }
    if (guestPath) {
      const rec = this.jsOverlays.get(normalizePath(guestPath));
      if (!rec) {
        throw new Error(`No host overlay mounted at '${guestPath}'`);
      }
      return rec.overlay.diffFromLower();
    }
    if (this.overlayVfs) {
      return this.overlayVfs.diffFromLower();
    }
    for (const [gp, rec] of this.jsOverlays.entries()) {
      if (rec.mode === 'cow' && !isHostNamespacePath(gp)) return rec.overlay.diffFromLower();
    }
    throw new Error('diffFromHost() requires Nanocell to be initialized with `hostDir` or a CoW mount');
  }

  /** Commit staged CoW changes back to the mounted host directory (defaults to primary CoW mount). */
  commitToHost(opts?: { checkCaseConflicts?: boolean; guestPath?: string }): CommitResult {
    if (this.nativeVfs) {
      if (!this.nativeVfs.hasOverlay() && !opts?.guestPath) {
        throw new Error('commitToHost() requires at least one CoW host mount');
      }
      return this.nativeVfs.commitToHost(opts);
    }
    if (opts?.guestPath) {
      const rec = this.jsOverlays.get(normalizePath(opts.guestPath));
      if (!rec) {
        throw new Error(`No host overlay mounted at '${opts.guestPath}'`);
      }
      return rec.overlay.commitToHost({ checkCaseConflicts: opts.checkCaseConflicts });
    }
    if (this.overlayVfs) {
      return this.overlayVfs.commitToHost({ checkCaseConflicts: opts?.checkCaseConflicts });
    }
    for (const [gp, rec] of this.jsOverlays.entries()) {
      if (rec.mode === 'cow' && !isHostNamespacePath(gp)) {
        return rec.overlay.commitToHost({ checkCaseConflicts: opts?.checkCaseConflicts });
      }
    }
    throw new Error('commitToHost() requires Nanocell to be initialized with `hostDir` or a CoW mount');
  }

  /** Discard staged CoW changes on a mounted host overlay without modifying the host directory. */
  discardOverlay(guestPath?: string): void {
    if (this.nativeVfs) {
      if (!this.nativeVfs.hasOverlay() && !guestPath) {
        throw new Error('discardOverlay() requires at least one CoW host mount');
      }
      this.nativeVfs.discardOverlay(guestPath);
      return;
    }
    if (guestPath) {
      const rec = this.jsOverlays.get(normalizePath(guestPath));
      if (!rec) {
        throw new Error(`No host overlay mounted at '${guestPath}'`);
      }
      rec.overlay.discardOverlay();
      return;
    }
    if (this.overlayVfs) {
      this.overlayVfs.discardOverlay();
      return;
    }
    for (const [gp, rec] of this.jsOverlays.entries()) {
      if (rec.mode === 'cow' && !isHostNamespacePath(gp)) {
        rec.overlay.discardOverlay();
        return;
      }
    }
    throw new Error('discardOverlay() requires Nanocell to be initialized with `hostDir` or a CoW mount');
  }

  // --- Dynamic Host Directory Mounts ---

  /**
   * Dynamically mount an ephemeral in-memory VFS (e.g. for `/tmp`) at `guestPath`.
   * Changes inside this mount never enter CoW overlays or root SQLite persistence.
   */
  mountMemory(guestPath: string, opts?: { quota?: VfsQuota }): void {
    const normGuest = normalizePath(guestPath);
    if (normGuest === '/' || normGuest === '/dev' || normGuest.startsWith('/dev/')) {
      throw new Error(`Cannot mount memory VFS at reserved path '${normGuest}'`);
    }
    if (this.nativeVfs) {
      this.nativeVfs.mountMemory(normGuest, opts?.quota);
      return;
    }
    if (!this.jsMountVfs) {
      throw new Error(
        'Dynamic mountMemory() requires native VFS (default) or a MountVfs root in non-native mode'
      );
    }
    const memVfs: Vfs =
      opts?.quota &&
      (opts.quota.maxFileSize !== undefined ||
        opts.quota.maxTotalSize !== undefined ||
        opts.quota.maxNodes !== undefined)
        ? new SqliteVfs({ filename: ':memory:', quota: opts.quota })
        : new MemoryVfs();
    this.jsMountVfs.mount(normGuest, memVfs);
  }

  /**
   * Mount an additional guest path pointing to the exact same underlying overlay instance
   * as an existing host mount (zero duplication).
   */
  mountAlias(aliasGuestPath: string, existingGuestPath: string): void {
    const normAlias = normalizePath(aliasGuestPath);
    const normExisting = normalizePath(existingGuestPath);
    if (normAlias === '/' || normAlias === '/dev' || normAlias.startsWith('/dev/')) {
      throw new Error(`Cannot mount alias at reserved path '${normAlias}'`);
    }
    if (this.nativeVfs) {
      this.nativeVfs.mountAlias(normAlias, normExisting);
      return;
    }
    if (!this.jsMountVfs) {
      throw new Error('Dynamic mountAlias() requires native VFS or a MountVfs root');
    }
    const rec = this.jsOverlays.get(normExisting);
    if (!rec) {
      throw new Error(`No host overlay mounted at '${normExisting}'`);
    }
    const childVfs: Vfs =
      rec.mode === 'ro'
        ? new PolicyVfs(rec.overlay, { rules: [], defaultAccess: 'ro' })
        : rec.overlay;
    this.jsMountVfs.mount(normAlias, childVfs);
  }

  /**
   * Dynamically mount a host directory at `guestPath` (`'cow'` or `'ro'`).
   * Immediately visible across L1, L2, and L3 without restarting the sandbox.
   */
  mount(cfg: NanocellMountConfig): HostMountInfo {
    const absHost = path.resolve(cfg.hostDir);
    const normGuest = normalizePath(cfg.guestPath);
    const mode: HostMountMode = resolveMountMode(cfg, 'cow');

    if (this.nativeVfs) {
      this.nativeVfs.mountHostDir({
        guestPath: normGuest,
        hostDir: absHost,
        mode,
        upperFilename: cfg.upperDbFilename,
        quota: this.quota,
        validateWindowsFilenames: cfg.validateWindowsFilenames,
      });
      return { guestPath: normGuest, hostDir: absHost, mode };
    }

    if (!this.jsMountVfs) {
      throw new Error(
        'Dynamic mount() requires native VFS (default) or a MountVfs root in non-native mode'
      );
    }
    if (normGuest === '/' || normGuest === '/dev' || normGuest.startsWith('/dev/')) {
      throw new Error(`Cannot mount host directory at reserved path '${normGuest}'`);
    }
    const overlay = new OverlayVfs({
      lowerDir: absHost,
      upperOptions: {
        filename: cfg.upperDbFilename ?? ':memory:',
        quota: this.quota,
      },
      validateWindowsFilenames: cfg.validateWindowsFilenames,
    });
    const childVfs: Vfs =
      mode === 'ro'
        ? new PolicyVfs(overlay, { rules: [], defaultAccess: 'ro' })
        : overlay;
    this.jsMountVfs.mount(normGuest, childVfs);
    this.jsOverlays.set(normGuest, { hostDir: absHost, mode, overlay });
    return { guestPath: normGuest, hostDir: absHost, mode };
  }

  /** Dynamically unmount a previously mounted host directory at `guestPath`. */
  unmount(guestPath: string): void {
    const normGuest = normalizePath(guestPath);
    if (this.nativeVfs) {
      this.nativeVfs.unmount(normGuest);
    } else if (this.jsMountVfs) {
      this.jsMountVfs.unmount(normGuest);
      this.jsOverlays.delete(normGuest);
    } else {
      throw new Error('Dynamic unmount() requires native VFS or a MountVfs root');
    }
    this.auditSink({
      ts: Date.now(),
      kind: 'mount.unmounted',
      guestPath: normGuest,
    });
  }

  /** List all currently active host directory mounts. */
  listMounts(): HostMountInfo[] {
    if (this.nativeVfs) {
      return this.nativeVfs.listMounts();
    }
    return Array.from(this.jsOverlays.entries())
      .map(([guestPath, rec]) => ({
        guestPath,
        hostDir: rec.hostDir,
        mode: rec.mode,
      }))
      .sort((a, b) => a.guestPath.localeCompare(b.guestPath));
  }

  /**
   * Request mounting a host directory through the host's `onMountRequest` approval handler.
   * Always fails closed (`'deny'`) when no `onMountRequest` handler is configured.
   */
  async requestMount(req: MountRequestOptions): Promise<MountRequestOutcome> {
    const absHost = path.resolve(req.hostDir);
    const baseName =
      path.basename(absHost).replace(/[^a-zA-Z0-9._-]/g, '_') || 'host';
    const guestPath = normalizePath(req.guestPath ?? `/mnt/${baseName}`);
    const requestedMode: HostMountMode = resolveMountMode(req, 'ro');

    if (guestPath === '/' || guestPath === '/dev' || guestPath.startsWith('/dev/')) {
      const reason = `cannot mount at reserved guest path '${guestPath}'`;
      this.auditSink({ ts: Date.now(), kind: 'mount.denied', hostDir: absHost, guestPath, reason });
      return { granted: false, mode: 'deny', hostDir: absHost, guestPath, reason };
    }

    if (!fs.existsSync(absHost) || !fs.statSync(absHost).isDirectory()) {
      const reason = `host directory does not exist: ${absHost}`;
      this.auditSink({ ts: Date.now(), kind: 'mount.denied', hostDir: absHost, guestPath, reason });
      return { granted: false, mode: 'deny', hostDir: absHost, guestPath, reason };
    }

    this.auditSink({
      ts: Date.now(),
      kind: 'mount.requested',
      hostDir: absHost,
      guestPath,
      mode: requestedMode,
      reason: req.reason,
    });

    if (!this.onMountRequest) {
      const reason = 'mount request denied (no host approval handler configured)';
      this.auditSink({ ts: Date.now(), kind: 'mount.denied', hostDir: absHost, guestPath, reason });
      return { granted: false, mode: 'deny', hostDir: absHost, guestPath, reason };
    }

    const rawDecision = await this.onMountRequest({
      hostDir: absHost,
      guestPath,
      mode: requestedMode,
      reason: req.reason,
    });

    const normalized =
      typeof rawDecision === 'string'
        ? { decision: rawDecision }
        : rawDecision;
    const finalGuest = normalized.guestPath ? normalizePath(normalized.guestPath) : guestPath;

    if (normalized.decision === 'deny') {
      const reason = normalized.reason ?? 'denied by host policy';
      this.auditSink({
        ts: Date.now(),
        kind: 'mount.denied',
        hostDir: absHost,
        guestPath: finalGuest,
        reason,
      });
      return { granted: false, mode: 'deny', hostDir: absHost, guestPath: finalGuest, reason };
    }

    const finalMode: HostMountMode = normalized.decision;
    this.mount({ hostDir: absHost, guestPath: finalGuest, mode: finalMode });
    this.auditSink({
      ts: Date.now(),
      kind: 'mount.granted',
      hostDir: absHost,
      guestPath: finalGuest,
      mode: finalMode,
    });
    return {
      granted: true,
      mode: finalMode,
      hostDir: absHost,
      guestPath: finalGuest,
    };
  }

  private registerMountCommands(): void {
    const parseMountArgs = (
      args: string[]
    ):
      | { action: 'list'; json: boolean }
      | { action: 'mount'; hostDir: string; guestPath?: string; mode: HostMountMode; reason?: string; json: boolean }
      | { action: 'error'; message: string } => {
      if (args.length === 0) {
        return {
          action: 'error',
          message: 'usage: nanocell-mount list | nanocell-mount <hostDir> [guestPath] [--ro|--cow] [--reason <text>]',
        };
      }
      if (args[0] === 'list' || args[0] === '--list') {
        return { action: 'list', json: args.includes('--json') };
      }
      // Allow a single JSON payload argument for programmatic L1 `tools.call('host.requestMount', [JSON.stringify(...)])`
      if (args.length === 1 && args[0]!.trim().startsWith('{')) {
        try {
          const parsed = JSON.parse(args[0]!) as {
            hostDir?: string;
            guestPath?: string;
            mode?: HostMountMode;
            ro?: boolean;
            reason?: string;
          };
          if (!parsed.hostDir) {
            return { action: 'error', message: 'JSON payload missing required field "hostDir"' };
          }
          const mode: HostMountMode = resolveMountMode(parsed, 'ro');
          return {
            action: 'mount',
            hostDir: parsed.hostDir,
            guestPath: parsed.guestPath,
            mode,
            reason: parsed.reason,
            json: true,
          };
        } catch (err) {
          return {
            action: 'error',
            message: `invalid JSON mount request: ${err instanceof Error ? err.message : String(err)}`,
          };
        }
      }

      let mode: HostMountMode = 'ro';
      let reason: string | undefined;
      let json = false;
      const positional: string[] = [];
      for (let i = 0; i < args.length; i++) {
        const a = args[i]!;
        if (a === '--ro') {
          mode = 'ro';
        } else if (a === '--cow') {
          mode = 'cow';
        } else if (a === '--json') {
          json = true;
        } else if (a === '--reason') {
          reason = args[++i];
        } else {
          positional.push(a);
        }
      }
      if (!positional[0]) {
        return { action: 'error', message: 'missing <hostDir> argument' };
      }
      return {
        action: 'mount',
        hostDir: positional[0],
        guestPath: positional[1],
        mode,
        reason,
        json,
      };
    };

    const makeHandler = (forceJson: boolean): HostCommandHandler => async (req) => {
      const parsed = parseMountArgs(req.args);
      if (parsed.action === 'error') {
        return {
          exitCode: 2,
          stderr: `${parsed.message}\n`,
        };
      }
      if (parsed.action === 'list') {
        const mounts = this.listMounts();
        if (forceJson || parsed.json) {
          return { exitCode: 0, stdout: `${JSON.stringify(mounts)}\n` };
        }
        const lines = mounts.map((m) => `${m.guestPath}\t${m.mode}\t${m.hostDir}`);
        return { exitCode: 0, stdout: lines.length ? `${lines.join('\n')}\n` : '' };
      }

      const outcome = await this.requestMount({
        hostDir: parsed.hostDir,
        guestPath: parsed.guestPath,
        mode: parsed.mode,
        reason: parsed.reason,
      });

      if (forceJson || parsed.json) {
        return {
          exitCode: outcome.granted ? 0 : 1,
          stdout: `${JSON.stringify(outcome)}\n`,
          stderr: outcome.granted ? '' : `mount denied: ${outcome.reason ?? 'denied'}\n`,
        };
      }
      if (!outcome.granted) {
        return {
          exitCode: 1,
          stderr: `mount denied: ${outcome.reason ?? 'denied'}\n`,
        };
      }
      return {
        exitCode: 0,
        stdout: `mounted ${outcome.hostDir} at ${outcome.guestPath} (${outcome.mode})\n`,
      };
    };

    this.commandBus.register('nanocell-mount', makeHandler(false));
    this.commandBus.register('host.requestMount', makeHandler(true));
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
