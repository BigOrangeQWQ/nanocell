import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  NativeDeviceRegistryAdapter,
  NativeVfsAdapter,
  NativeWasmEngine,
  getSharedNativeEngine,
  isNativeVfsAdapter,
  loadNativeBinding,
  type HostMountInfo,
  type HostMountMode,
  type JsAotLoadStats,
  type JsPtcToolSpec,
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
  PtcReply,
  PtcToolBus,
  WasiHost,
  type AuditSink,
  type DefaultDevicesOptions,
  type HostCommandHandler,
  type PolicyVfsOptions,
  type PtcJsonParseOptions,
  type PtcMcpServerDefinition,
  type PtcToolDefinition,
  type PtcToolHandler,
  type PtcToolSpec,
  type PtcUsageSnapshot,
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
  wrapShebangScript,
  type ExecutionTier,
  type RequestedTier,
} from './router.js';
import { createMontyShellHandler, createQuickJsShellHandler } from './shell-shims.js';

export type NanocellL3Config =
  | false
  | L3RuntimeLike
  | (Pick<
      L3RuntimeOptions,
      | 'backend'
      | 'native'
      | 'memoryMiB'
      | 'distro'
      | 'network'
      | 'persist'
      | 'jit'
      | 'kernelOptions'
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
export interface NanocellPtc {
  /** Read-only virtual VFS directory where `.d.ts` and `.pyi` tool declarations are mounted (`<homeDir>/nanocell/tools`). */
  readonly toolsDir: string;
  /** Declare or update a structured L1 PTC tool (automatically refreshes `<homeDir>/nanocell/tools`). */
  register<TArgs = Record<string, unknown>, TResult = unknown>(
    def: PtcToolDefinition<TArgs, TResult>
  ): NanocellPtc;
  register<TArgs = Record<string, unknown>, TResult = unknown>(
    specOrName: PtcToolSpec | string,
    handler: PtcToolHandler<TArgs, TResult>
  ): NanocellPtc;
  /** Declare one or more initial pre-registered (`preset: true`) PTC tools (excluded from call counting, always expanded in `ptc.all()`). */
  registerPreset<TArgs = Record<string, unknown>, TResult = unknown>(
    defs: PtcToolDefinition<TArgs, TResult> | ReadonlyArray<PtcToolDefinition<any, any>>
  ): NanocellPtc;
  /** Register an MCP server namespace (`serverName` / `namespace`, `description`, `tools`) or raw MCP JSON. */
  registerMcp(
    serverOrJson: PtcMcpServerDefinition | string,
    handler?: PtcToolHandler<Record<string, unknown>, unknown>
  ): NanocellPtc;
  /** Parse and register JSON tool / MCP definitions (OpenAI, Anthropic, MCP, or Nanocell format). */
  registerJson(
    jsonOrValue: string | unknown,
    handler: PtcToolHandler<Record<string, unknown>, unknown>,
    opts?: PtcJsonParseOptions
  ): NanocellPtc;
  /** Unregister a PTC tool by name or `<namespace>.<name>` (automatically refreshes `<homeDir>/nanocell/tools`). */
  unregister(nameOrQualified: string): boolean;
  /** Unregister all PTC tools in `namespace`. Returns the number of removed tools. */
  unregisterNamespace(namespace: string): number;
  /** Atomically replace all registered PTC tools (automatically refreshes `<homeDir>/nanocell/tools`). */
  replace(defs: ReadonlyArray<PtcToolDefinition<any, any>>): NanocellPtc;
  /** Remove all registered PTC tools. */
  clear(): NanocellPtc;
  /** List registered PTC tool dispatch names. */
  list(): string[];
  /** List active 2-tier PTC namespaces (`preset`, `default`, MCP server names, custom namespaces). */
  listNamespaces(): string[];
  /** List registered PTC tool specifications (optionally filtered by `namespace`). */
  listSpecs(namespace?: string): PtcToolSpec[];
  /** Render the progressive-disclosure `ptc.all()` catalog (`"ts"` `.d.ts` or `"py"` `.pyi`). */
  all(language?: 'ts' | 'py'): string;
  /** Render the concrete `ptc.list(namespace)` declarations & docstrings (`"ts"` `.d.ts` or `"py"` `.pyi`). */
  listNamespace(namespace: string, language?: 'ts' | 'py'): string;
  /** Inspect current non-preset tool call counts and recency weights. */
  getUsageSnapshot(): PtcUsageSnapshot;
  /** Reset progressive-disclosure call counts and recency weights. */
  resetUsage(): NanocellPtc;
  /** Generate combined TypeScript (`index.d.ts`) or Python (`__init__.pyi`) declarations. */
  generateStubs(language: 'ts' | 'py'): string;
  /** Generate the full `<homeDir>/nanocell/tools` file map (`index.d.ts`, `__init__.pyi`, `<namespace>.d.ts`, `<namespace>.pyi`). */
  generateFiles(): Record<string, string>;
}

export interface NanocellPolicyView {
  /** Policy-enforced VFS handle sharing the parent cell's storage. */
  readonly vfs: Vfs;
  /** Policy-enforced ergonomic filesystem facade. */
  readonly fs: NanocellFsOps;
  /** Execute a (single- or multi-line) Bash script on L2 under this scoped policy. */
  exec(script: string, opts?: BrushExecOptions): Promise<NanocellExecResult>;
}

export interface NanocellStdlibOptions {
  /** Optional host directory mounted read-only at `/usr/lib/nanocell/ext/js` for QuickJS extensions/overrides. */
  jsDir?: string;
  /** Optional host directory mounted read-only at `/usr/lib/nanocell/ext/py` for Monty extensions/overrides. */
  pyDir?: string;
  /** Additional host directories mounted read-only as virtual stdlib directories (`guestPath -> hostDir`). */
  extraDirs?: Record<string, string>;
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
  /**
   * Shared `$HOME` directory (`~`) across L1 (QuickJS/Monty) and L2 (Brush Bash).
   * Generated `.d.ts` and `.pyi` declarations for PTC tools are mounted read-only at
   * `<homeDir>/nanocell/tools`. Default: `'/root'`.
   */
  homeDir?: string;
  /** Initial pre-registered L1 PTC tools (`preset` namespace by default; excluded from call counting and always expanded in `ptc.all()`). */
  ptcTools?: ReadonlyArray<PtcToolDefinition<any, any>>;
  /** Optional MCP server definitions to register as PTC namespaces at startup. */
  mcpServers?: ReadonlyArray<PtcMcpServerDefinition>;
  /** Max concurrent in-flight L1 PTC tool calls. Default: `8`. */
  maxConcurrentPtc?: number;
  /** Default max `binaryInput` size in bytes per L1 PTC tool call. Default: `16 MiB`. */
  maxPtcBinaryInputBytes?: number;
  /** Capability policy enforced uniformly across L1, L2, and L3. */
  policy?: PolicyVfsOptions;
  /**
   * Host-side approval callback invoked when sandbox code calls `nanocell-mount` (L2/L3 CLI),
   * `ptc.requestMount` (L1 PTC), or `cell.requestMount`. When omitted, dynamic mount requests fail closed (`'deny'`).
   */
  onMountRequest?: MountRequestHandler;
  /** Register `nanocell-mount` CLI command on `HostCommandBus` for L2/L3 shells (default `true`). */
  registerMountCommand?: boolean;
  /**
   * Register `requestMount` on L1 `cell.ptc` (defaults to `true` when `onMountRequest` is provided,
   * otherwise `false` so `ptc.list()` stays empty until tools are declared).
   */
  registerMountPtc?: boolean;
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
   * Optional L3 configuration. Backends:
   * - `'wasm-os'` (default): `@nanocell/runtime-wasm-os` / `unkernel` Debian or Alpine Linux.
   * - `'native'`: host OS sandbox (macOS Seatbelt or Linux bubblewrap) via `OsSandboxRuntime`.
   * - `'auto'`: prefer the native driver when available, otherwise fall back to `'wasm-os'`.
   *
   * - Omit or pass an options object: lazy-loaded on first L3 use when the selected backend is available.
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
  /**
   * Optional external stdlib host directories mounted read-only as virtual layers
   * alongside the built-in `/usr/lib/nanocell/{js,py}` stdlib (Option B extension).
   */
  stdlib?: NanocellStdlibOptions;
}

export interface NanocellExecOptions {
  /** Positional parameters (`$1`, `$2`, `$@`, `$#`) for Bash scripts on L2 (ignored by L1/py/L3). */
  args?: readonly string[];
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
  /** Allow outbound HTTP/HTTPS requests from L1 (`fetch`/`axios`/`requests`/`urllib3`/`urllib`) and L2 (`curl`/`wget`/`xh`). Defaults to `l3.network` or `true`. */
  allowNetwork?: boolean;
  /** L1 QuickJS-specific options when `tier: 'l1'`. */
  quickjs?: Pick<QuickJsExecOptions, 'language' | 'memoryLimitBytes' | 'maxStackSizeBytes' | 'filename' | 'networkPolicy'>;
  /** L1 Monty-specific options when `tier: 'py'`. */
  monty?: Pick<MontyExecOptions, 'memoryLimitBytes' | 'maxRecursionDepth' | 'scriptName' | 'inputs' | 'networkPolicy'>;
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
const QUICKJS_SHELL_COMMANDS = ['node', 'qjs', 'js', 'ts', 'tsx'] as const;

class ScopedCommandBus extends HostCommandBus {
  private readonly parent: HostCommandBus;

  constructor(parent: HostCommandBus, opts?: { onAudit?: AuditSink }) {
    super(opts);
    this.parent = parent;
  }

  override has(name: string): boolean {
    return super.has(name) || this.parent.has(name);
  }

  override hasHandlerFor(name: string): boolean {
    return super.hasHandlerFor(name) || this.parent.hasHandlerFor(name);
  }

  override list(): string[] {
    return Array.from(new Set([...this.parent.list(), ...super.list()])).sort();
  }

  override async dispatch(req: Parameters<HostCommandBus['dispatch']>[0]) {
    if (super.has(req.command)) {
      return super.dispatch(req);
    }
    return this.parent.dispatch(req);
  }
}

export class Nanocell {
  /** Raw host-privileged VFS backing this sandbox (bypasses `PolicyVfs`). Prefer `cell.fs` for normal operations. */
  readonly vfs: Vfs;
  /** Ergonomic sandbox filesystem facade (`privileged: false` by default; pass `{ privileged: true }` to bypass `PolicyVfs`). */
  readonly fs: NanocellFs;
  readonly host: WasiHost;
  /** L2/L3 Shell CLI command bus (`nanocell-mount`, `node`/`qjs` shims, custom shell commands). */
  readonly commandBus: HostCommandBus;
  /** L1 QuickJS & Monty structured binary-safe PTC tool bus. */
  readonly ptcBus: PtcToolBus;
  /** Style-1 ergonomic L1 PTC tool registration & `.d.ts`/`.pyi` stub namespace. */
  readonly ptc: NanocellPtc;
  readonly devices: VirtualDeviceRegistry;
  readonly audit: MemoryAuditLog;
  readonly workDir: string;
  readonly homeDir: string;
  readonly ptcToolsDir: string;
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
  private readonly registerShellInterpreters: boolean;
  private readonly userRegisteredTools = new Set<string>();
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
    this.homeDir = normalizePath(opts.homeDir ?? '/root');
    this.ptcToolsDir = joinPath(this.homeDir, 'nanocell/tools');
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
    if (
      this.homeDir !== '/' &&
      !(opts.hostDir && hostDirMode === 'ro' && this.workDir === '/') &&
      !this.vfs.exists(this.homeDir)
    ) {
      try {
        this.vfs.mkdir(this.homeDir, { recursive: true });
      } catch {
        // Ignore if custom caller-supplied VFS is read-only
      }
    }

    const effectivePolicy: PolicyVfsOptions | undefined = opts.policy
      ? this.augmentPolicyWithVirtualDirs(opts.policy)
      : undefined;

    this.nativeExecVfs =
      this.nativeVfs && effectivePolicy
        ? this.nativeVfs.withPolicy(effectivePolicy, this.auditSink)
        : this.nativeVfs;
    this.nativeDevices = this.nativeVfs
      ? new NativeDeviceRegistryAdapter({ randomSeed: opts.deviceOptions?.randomSeed })
      : null;

    this.commandBus = new HostCommandBus({ onAudit: this.auditSink });
    this.ptcBus = new PtcToolBus({
      onAudit: this.auditSink,
      maxConcurrent: opts.maxConcurrentPtc,
      defaultMaxBinaryInputBytes: opts.maxPtcBinaryInputBytes,
    });
    this.host = new WasiHost({
      vfs: this.vfs,
      policy: effectivePolicy,
      commandBus: this.commandBus,
      ptcBus: this.ptcBus,
      devices: opts.devices,
      deviceOptions: opts.deviceOptions,
      onAudit: this.auditSink,
      maxOpenHandles: opts.maxOpenHandles,
      maxOutputBytes: opts.maxOutputBytes,
    });
    this.devices = this.host.devices;

    const ptcFacade: NanocellPtc = {
      toolsDir: this.ptcToolsDir,
      register: (defOrSpecOrName: any, maybeHandler?: any) => {
        if (maybeHandler !== undefined) {
          this.ptcBus.register(defOrSpecOrName, maybeHandler);
        } else {
          this.ptcBus.register(defOrSpecOrName);
        }
        return ptcFacade;
      },
      registerPreset: (defs) => {
        this.ptcBus.registerPreset(defs);
        return ptcFacade;
      },
      registerMcp: (serverOrJson, handler) => {
        this.ptcBus.registerMcp(serverOrJson, handler);
        return ptcFacade;
      },
      registerJson: (jsonOrValue, handler, parseOpts) => {
        this.ptcBus.registerJson(jsonOrValue, handler, parseOpts);
        return ptcFacade;
      },
      unregister: (name) => this.ptcBus.unregister(name),
      unregisterNamespace: (namespace) => this.ptcBus.unregisterNamespace(namespace),
      replace: (defs) => {
        this.ptcBus.replaceAll(defs);
        return ptcFacade;
      },
      clear: () => {
        this.ptcBus.clear();
        return ptcFacade;
      },
      list: () => this.ptcBus.list(),
      listNamespaces: () => this.ptcBus.listNamespaces(),
      listSpecs: (namespace) => this.ptcBus.listSpecs(namespace),
      all: (language = 'ts') =>
        loadNativeBinding().renderPtcAll(
          this.toNativePtcSpecs(),
          language,
          this.ptcBus.getUsageJson(),
          '~/nanocell/tools'
        ),
      listNamespace: (namespace, language = 'ts') =>
        loadNativeBinding().renderPtcNamespace(
          this.toNativePtcSpecs(),
          namespace,
          language,
          '~/nanocell/tools'
        ),
      getUsageSnapshot: () => this.ptcBus.getUsageSnapshot(),
      resetUsage: () => {
        this.ptcBus.resetUsage();
        return ptcFacade;
      },
      generateStubs: (language) =>
        loadNativeBinding().generatePtcStubs(this.toNativePtcSpecs(), language),
      generateFiles: () =>
        loadNativeBinding().generatePtcToolFiles(this.toNativePtcSpecs()),
    };
    this.ptc = ptcFacade;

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

    if (opts.registerMountPtc ?? Boolean(opts.onMountRequest)) {
      this.registerMountPtcTool();
    }

    if (opts.ptcTools && opts.ptcTools.length > 0) {
      this.ptcBus.registerPreset(opts.ptcTools);
    }

    if (opts.mcpServers && opts.mcpServers.length > 0) {
      for (const server of opts.mcpServers) {
        this.ptcBus.registerMcp(server);
      }
    }

    this.registerShellInterpreters = opts.registerShellInterpreters !== false;
    if (this.registerShellInterpreters && !this.nativeExecVfs) {
      // When native Wasmtime L2 is active, `python3`/`python` and `node`/`qjs`/`js`/`ts`/`tsx`
      // route directly to in-process Rust L1 (`exec_monty` / `exec_quickjs`) with zero N-API
      // crossing and zero Wasm instantiation. Only register JS HostCommandBus shims when running
      // on the non-native custom-VFS fallback.
      const qjsHandler = createQuickJsShellHandler(
        () => this.l1,
        () => this.host.vfs,
        () => this.l3RuntimeOpts.network
      );
      for (const cmd of QUICKJS_SHELL_COMMANDS) {
        this.commandBus.register(cmd, qjsHandler);
      }
      const montyHandler = createMontyShellHandler(
        () => this.py,
        () => this.host.vfs,
        () => this.l3RuntimeOpts.network
      );
      this.commandBus.register('python3', montyHandler);
      this.commandBus.register('python', montyHandler);
    }

    this.ptcBus.onChange(() => {
      this.syncVirtualPtcTools();
    });

    this.syncVirtualBin();
    this.syncVirtualPtcTools();
    this.syncVirtualStdlib(opts.stdlib);
  }

  private augmentPolicyWithVirtualDirs(
    policy: PolicyVfsOptions,
    overrideAudit?: AuditSink
  ): PolicyVfsOptions {
    const rules = [...policy.rules];
    for (const vdir of ['/usr/bin', '/usr/lib/nanocell', this.ptcToolsDir]) {
      const hasExplicit = rules.some((r) => {
        try {
          return normalizePath(r.prefix) === vdir;
        } catch {
          return false;
        }
      });
      if (!hasExplicit) {
        rules.push({ prefix: vdir, access: 'ro' });
      }
    }
    return {
      rules,
      defaultAccess: policy.defaultAccess ?? 'rw',
      onAudit: overrideAudit ?? policy.onAudit,
    };
  }

  private toNativePtcSpecs(): JsPtcToolSpec[] {
    return this.ptcBus.listSpecs().map((spec) => ({
      name: spec.name,
      namespace: spec.namespace,
      namespaceDescription: spec.namespaceDescription,
      description: spec.description,
      parametersSchemaJson: spec.parameters ? JSON.stringify(spec.parameters) : undefined,
      outputSchemaJson: spec.outputSchema ? JSON.stringify(spec.outputSchema) : undefined,
      returnsBinary: spec.returnsBinary,
      maxBinaryInputBytes: spec.maxBinaryInputBytes,
      preset: spec.preset,
    }));
  }

  /**
   * Mount the built-in read-only virtual `/usr/lib/nanocell` stdlib (`py/*` for Monty, `js/*`
   * for QuickJS) plus any configured external stdlib host directories (Option B).
   */
  private syncVirtualStdlib(stdlib?: NanocellStdlibOptions): void {
    const files = loadNativeBinding().getBuiltinStdlibFiles();
    if (this.nativeVfs) {
      this.nativeVfs.mountVirtualFiles('/usr/lib/nanocell', files);
    } else if (this.jsMountVfs) {
      const mem = new MemoryVfs();
      for (const [name, content] of Object.entries(files)) {
        mem.writeFile(`/${name}`, content, { recursive: true, mode: 0o644 });
      }
      const ro = new PolicyVfs(mem, { rules: [], defaultAccess: 'ro' });
      this.jsMountVfs.mountVirtual('/usr/lib/nanocell', ro);
    }

    if (stdlib?.jsDir) {
      this.mountStdlib('js', stdlib.jsDir);
    }
    if (stdlib?.pyDir) {
      this.mountStdlib('py', stdlib.pyDir);
    }
    if (stdlib?.extraDirs) {
      for (const [guestPath, hostDir] of Object.entries(stdlib.extraDirs)) {
        this.mountStdlib(guestPath, hostDir);
      }
    }
  }

  /**
   * Dynamically mount an external read-only host directory as a virtual stdlib layer
   * (excluded from snapshots, diffs, and SQLite persistence).
   *
   * - `target = 'js'` mounts at `/usr/lib/nanocell/ext/js` (searched before built-in JS stdlib)
   * - `target = 'py'` mounts at `/usr/lib/nanocell/ext/py` (searched before built-in Python stdlib)
   * - Any absolute VFS path mounts directly at that path.
   */
  mountStdlib(target: 'js' | 'py' | string, hostDir: string): void {
    const guestPath =
      target === 'js'
        ? '/usr/lib/nanocell/ext/js'
        : target === 'py'
          ? '/usr/lib/nanocell/ext/py'
          : normalizePath(target);
    const absHost = path.resolve(hostDir);
    if (this.nativeVfs) {
      this.nativeVfs.mountVirtualHostDir(guestPath, absHost);
      return;
    }
    if (this.jsMountVfs) {
      const overlay = new OverlayVfs({ lowerDir: absHost });
      const ro = new PolicyVfs(overlay, { rules: [], defaultAccess: 'ro' });
      this.jsMountVfs.mountVirtual(guestPath, ro);
    }
  }

  /**
   * Mount (or atomically refresh) the read-only virtual `<homeDir>/nanocell/tools` directory
   * containing `index.d.ts`, `__init__.pyi`, and per-tool `<tool>.d.ts` / `<tool>.pyi` files.
   */
  private syncVirtualPtcTools(): void {
    const files = loadNativeBinding().generatePtcToolFiles(this.toNativePtcSpecs());
    if (this.nativeVfs) {
      this.nativeVfs.mountVirtualFiles(this.ptcToolsDir, files);
      return;
    }
    if (this.jsMountVfs) {
      const mem = new MemoryVfs();
      for (const [name, content] of Object.entries(files)) {
        mem.writeFile(`/${name}`, content, { recursive: true, mode: 0o644 });
      }
      const ro = new PolicyVfs(mem, { rules: [], defaultAccess: 'ro' });
      this.jsMountVfs.mountVirtual(this.ptcToolsDir, ro);
    }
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

  private createExecCommandBus(opts: {
    allowNetwork?: boolean;
    scopedVfs?: Vfs;
    scopedNativeVfs?: NativeVfsAdapter | null;
    onAudit?: AuditSink;
  }): HostCommandBus {
    const effectiveAllowNetwork = opts.allowNetwork ?? this.l3RuntimeOpts.network;
    const needsNetworkOverride =
      opts.allowNetwork !== undefined && opts.allowNetwork !== this.l3RuntimeOpts.network;
    const needsVfsOverride = opts.scopedVfs !== undefined;
    if (!this.registerShellInterpreters || this.nativeExecVfs || (!needsNetworkOverride && !needsVfsOverride)) {
      return this.commandBus;
    }

    const bus = new ScopedCommandBus(this.commandBus, {
      onAudit: opts.onAudit ?? this.auditSink,
    });

    let scopedQjs: QuickJsRuntime | null = null;
    const getQjs = (): QuickJsRuntime => {
      if (!opts.scopedVfs) return this.l1;
      if (!scopedQjs) {
        scopedQjs = new QuickJsRuntime(opts.scopedVfs, {
          onAudit: opts.onAudit ?? this.auditSink,
          nativeVfs: opts.scopedNativeVfs ?? undefined,
          ptcBus: this.ptcBus,
        });
      }
      return scopedQjs;
    };
    const getVfs = (): Vfs => opts.scopedVfs ?? this.host.vfs;
    const getAllowNet = (): boolean | undefined => effectiveAllowNetwork;

    const qjsHandler = createQuickJsShellHandler(getQjs, getVfs, getAllowNet);
    for (const cmd of QUICKJS_SHELL_COMMANDS) {
      if (!this.userRegisteredTools.has(cmd)) {
        bus.register(cmd, qjsHandler);
      }
    }

    if (!this.nativeExecVfs) {
      let scopedPy: MontyRuntime | null = null;
      const getPy = (): MontyRuntime => {
        if (!opts.scopedVfs) return this.py;
        if (!scopedPy) {
          scopedPy = new MontyRuntime(opts.scopedVfs, {
            onAudit: opts.onAudit ?? this.auditSink,
            nativeVfs: opts.scopedNativeVfs ?? undefined,
            ptcBus: this.ptcBus,
          });
        }
        return scopedPy;
      };
      const montyHandler = createMontyShellHandler(getPy, getVfs, getAllowNet);
      for (const cmd of ['python3', 'python'] as const) {
        if (!this.userRegisteredTools.has(cmd)) {
          bus.register(cmd, montyHandler);
        }
      }
    }

    return bus;
  }

  private getDisabledNativeCommands(): string[] | undefined {
    const disabled = new Set<string>(this.userRegisteredTools);
    if (!this.registerShellInterpreters) {
      disabled.add('python3');
      disabled.add('python');
      for (const cmd of QUICKJS_SHELL_COMMANDS) {
        disabled.add(cmd);
      }
    }
    return disabled.size > 0 ? Array.from(disabled) : undefined;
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
    const effectivePolicy: PolicyVfsOptions = this.augmentPolicyWithVirtualDirs(
      policy,
      combinedAudit
    );

    const scopedNativeVfs = this.nativeVfs
      ? this.nativeVfs.withPolicy(effectivePolicy, combinedAudit)
      : null;
    const scopedVfs: Vfs = scopedNativeVfs ?? new PolicyVfs(this.vfs, effectivePolicy);
    const scopedFs = this.buildFsOps((privileged) => (privileged ? this.vfs : scopedVfs));

    return {
      vfs: scopedVfs,
      fs: scopedFs,
      exec: async (inputScript: string, opts: BrushExecOptions = {}): Promise<NanocellExecResult> => {
        const script = wrapShebangScript(inputScript) ?? inputScript;
        const effectiveAllowNetwork = opts.allowNetwork ?? this.l3RuntimeOpts.network;
        const execBus = this.createExecCommandBus({
          allowNetwork: effectiveAllowNetwork,
          scopedVfs,
          scopedNativeVfs,
          onAudit: combinedAudit,
        });
        if (scopedNativeVfs) {
          const res = await this.getNativeEngine().execBash(scopedNativeVfs, script, {
            args: opts.args,
            cwd: opts.cwd ?? this.workDir,
            env: opts.env,
            stdin: opts.stdin,
            timeoutMs: opts.timeoutMs,
            signal: opts.signal,
            maxOutputBytes: opts.maxOutputBytes ?? this.maxOutputBytes,
            maxOpenHandles: opts.maxOpenHandles ?? this.maxOpenHandles,
            atomic: opts.atomic,
            rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
            allowNetwork: effectiveAllowNetwork,
            disabledNativeCommands: this.getDisabledNativeCommands(),
            onStdoutChunk: opts.onStdoutChunk,
            onStderrChunk: opts.onStderrChunk,
            onAudit: combinedAudit,
            commandBus: execBus,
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
          commandBus: execBus,
          devices: this.devices,
          onAudit: combinedAudit,
          maxOpenHandles: this.maxOpenHandles,
          maxOutputBytes: this.maxOutputBytes,
        });
        const brush = new BrushRuntime(scopedHost);
        const res = await brush.exec(script, {
          cwd: this.workDir,
          allowNetwork: effectiveAllowNetwork,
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

  /** Register a Shell CLI command on `HostCommandBus` callable from L2 (`brush`) and L3 (`unkernel` / OS sandbox). */
  registerTool(name: string, handler: HostCommandHandler): this {
    this.userRegisteredTools.add(name);
    this.commandBus.register(name, handler);
    this.syncVirtualBin();
    return this;
  }

  /**
   * Declare a structured, binary-safe L1 PTC tool callable from QuickJS (`ptc.<name>`) and
   * Monty (`ptc.<name>` / `<name>`), automatically mounting `<homeDir>/nanocell/tools/<name>.{d.ts,pyi}`.
   */
  definePtcTool<TArgs = Record<string, unknown>, TResult = unknown>(
    def: PtcToolDefinition<TArgs, TResult>
  ): this {
    this.ptcBus.register(def);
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
    const stats = this.getNativeEngine().registerWasip3File(cmdName, wasmPath, opts);
    this.syncVirtualBin();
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
    const stats = await this.getNativeEngine().registerWasip3Bytes(cmdName, wasmBytes, opts);
    this.syncVirtualBin();
    return stats;
  }

  /** Backwards-compatible alias for `registerWasip3File`. */
  registerWasmFile(
    cmdName: string,
    wasmPath: string,
    opts?: JsRegisterWasmOptions
  ): JsAotLoadStats {
    return this.registerWasip3File(cmdName, wasmPath, opts);
  }

  /** Backwards-compatible alias for `registerWasip3Bytes`. */
  async registerWasmBytes(
    cmdName: string,
    wasmBytes: Uint8Array,
    opts?: JsRegisterWasmOptions
  ): Promise<JsAotLoadStats> {
    return this.registerWasip3Bytes(cmdName, wasmBytes, opts);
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

    // HostCommandBus commands: L1 interpreter shims (`node`, `qjs`, `js`, `ts`, `tsx`, JS `python`/`python3`) and L2/L3 CLI tools
    for (const cmd of this.commandBus.list()) {
      if (
        cmd === 'node' ||
        cmd === 'qjs' ||
        cmd === 'js' ||
        cmd === 'ts' ||
        cmd === 'tsx' ||
        cmd === 'python' ||
        cmd === 'python3'
      ) {
        add(cmd, 'l1');
      } else {
        add(cmd, 'l2');
        if (this.l3Available) {
          add(cmd, 'l3');
        }
      }
    }
    // L1 interpreters (`node`/`qjs`/`js`/`ts`/`tsx` and `python`/`python3`) are always available
    // when shell interpreters are enabled (routed directly to in-process Rust L1 from L2 Bash).
    if (this.registerShellInterpreters) {
      for (const cmd of QUICKJS_SHELL_COMMANDS) {
        add(cmd, 'l1');
      }
      add('python', 'l1');
      add('python3', 'l1');
    }

    // L2: Native Wasmtime 51 RIIR + coreutils + builtins + shell aliases + custom Wasm components
    const l2Commands =
      this.nativeVfs || this.customNativeEngine
        ? this.getNativeEngine().listCommands()
        : L2_DEFAULT_TOOLBOX_COMMANDS;
    const maskedShellInterpreters = this.registerShellInterpreters
      ? null
      : new Set<string>(['python', 'python3', ...QUICKJS_SHELL_COMMANDS]);
    for (const cmd of l2Commands) {
      if (maskedShellInterpreters?.has(cmd) && !this.userRegisteredTools.has(cmd)) {
        continue;
      }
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
   * Lazily resolve and instantiate the selected L3 backend (Wasm-Linux by default,
   * native OS sandbox when configured). Throws `L3UnavailableError` if L3 is
   * disabled (`l3: false`) or the selected backend is unavailable.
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
      allowNetwork: this.l3RuntimeOpts.network,
      ...opts,
      env: {
        HOME: this.homeDir,
        ...(opts.env ?? {}),
      },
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
      allowNetwork: this.l3RuntimeOpts.network,
      ...opts,
      env: {
        HOME: this.homeDir,
        ...(opts.env ?? {}),
      },
    });
    return {
      tier: 'py',
      ...res,
    };
  }

  /** Run a bash script directly on L2 (Rust Wasmtime 51 zero-copy engine by default, with JS fallback for custom VFS). */
  private async execL2(inputScript: string, opts: BrushExecOptions = {}): Promise<NanocellExecResult> {
    const script = wrapShebangScript(inputScript) ?? inputScript;
    const mergedEnv = {
      HOME: this.homeDir,
      ...(opts.env ?? {}),
    };
    const effectiveAllowNetwork = opts.allowNetwork ?? this.l3RuntimeOpts.network;
    const execBus = this.createExecCommandBus({ allowNetwork: effectiveAllowNetwork });
    if (this.nativeExecVfs) {
      const res = await this.getNativeEngine().execBash(this.nativeExecVfs, script, {
        args: opts.args,
        cwd: opts.cwd ?? this.workDir,
        env: mergedEnv,
        stdin: opts.stdin,
        timeoutMs: opts.timeoutMs,
        signal: opts.signal,
        maxOutputBytes: opts.maxOutputBytes ?? this.maxOutputBytes,
        maxOpenHandles: opts.maxOpenHandles ?? this.maxOpenHandles,
        atomic: opts.atomic,
        rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
        allowNetwork: effectiveAllowNetwork,
        disabledNativeCommands: this.getDisabledNativeCommands(),
        onStdoutChunk: opts.onStdoutChunk,
        onStderrChunk: opts.onStderrChunk,
        onAudit: this.auditSink,
        commandBus: execBus,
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

    const runtime =
      execBus === this.commandBus
        ? this.l2
        : new BrushRuntime(
            new WasiHost({
              vfs: this.host.vfs,
              commandBus: execBus,
              ptcBus: this.ptcBus,
              devices: this.devices,
              onAudit: this.auditSink,
              maxOpenHandles: this.maxOpenHandles,
              maxOutputBytes: this.maxOutputBytes,
            })
          );
    const res = await runtime.exec(script, {
      cwd: this.workDir,
      allowNetwork: effectiveAllowNetwork,
      ...opts,
      env: mergedEnv,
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
   * Unified tiered execution entry point. `scriptOrCode` may be a single command or a full
   * multi-line script (pipes, heredocs, loops, functions, `&&`/`;` chains) -- with the default
   * tier it runs as a Bash script on L2. A leading shebang for a non-shell interpreter
   * (e.g. `#!/usr/bin/env python3`) runs the script with that interpreter. Use `tier: 'l2'` to force Bash with no escalation.
   *
   * Tiers:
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
          allowNetwork: opts.allowNetwork ?? this.l3RuntimeOpts.network,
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
          allowNetwork: opts.allowNetwork ?? this.l3RuntimeOpts.network,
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
      const l2Res = await this.execL2(scriptOrCode, {
        args: opts.args,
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
  }

  private registerMountPtcTool(): void {
    this.ptcBus.registerPreset({
      name: 'requestMount',
      description: 'Request host approval to dynamically mount a host directory into the sandbox VFS.',
      parameters: {
        type: 'object',
        properties: {
          hostDir: { type: 'string', description: 'Absolute host directory path to mount' },
          guestPath: { type: 'string', description: 'Optional target VFS mount path' },
          mode: { type: 'string', enum: ['ro', 'cow'], description: 'Mount mode (ro or cow)' },
          ro: { type: 'boolean', description: 'Shorthand for read-only mode' },
          reason: { type: 'string', description: 'Human-readable justification for approval' },
        },
        required: ['hostDir'],
      },
      execute: async (args: {
        hostDir?: string;
        guestPath?: string;
        mode?: HostMountMode;
        ro?: boolean;
        reason?: string;
      }) => {
        if (!args || typeof args.hostDir !== 'string' || !args.hostDir.trim()) {
          return PtcReply.error('Missing required field "hostDir"');
        }
        const outcome = await this.requestMount({
          hostDir: args.hostDir,
          guestPath: args.guestPath,
          mode: args.mode,
          ro: args.ro,
          reason: args.reason,
        });
        return PtcReply.json(outcome);
      },
    });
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
