import type { HostMountMode, NativeWasmEngine } from '@nanocell/native';
import type {
  MkdirOptions,
  RmOptions,
  Vfs,
  VfsDirent,
  VfsQuota,
  VfsStat,
  WriteFileOptions,
} from '@nanocell/vfs';
import type {
  AuditSink,
  DefaultDevicesOptions,
  PolicyVfsOptions,
  PtcJsonParseOptions,
  PtcMcpServerDefinition,
  PtcToolDefinition,
  PtcToolHandler,
  PtcToolSpec,
  PtcUsageSnapshot,
  VirtualDeviceRegistry,
} from '@nanocell/wasi-host';
import type {
  BrushExecOptions,
  MontyExecOptions,
  MontyExecResult,
  QuickJsExecOptions,
  QuickJsExecResult,
} from '../runtimes/index.js';
import type { L3RuntimeFactory, L3RuntimeLike, L3RuntimeOptions } from '../l3-loader.js';
import type { ExecutionTier, RequestedTier } from '../router.js';
import type { Nanocell } from './nanocell.js';

/** Functional plugin composed via `createNanocell({ use: [...] })` or `cell.use(...)`. */
export type NanocellPlugin = (cell: Nanocell) => void;

/** Accepted plugin entry; falsy values are skipped so `cond && typst()` works cleanly. */
export type NanocellPluginInput = NanocellPlugin | false | null | undefined;

export type NanocellL3RuntimeOpts = Pick<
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

export type NanocellL3Config =
  | false
  | L3RuntimeLike
  | (NanocellL3RuntimeOpts & {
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

export function resolveMountMode(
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

export interface PtcRenderAllOptions {
  /** Target declaration language (`'ts'` `.d.ts` or `'py'` `.pyi`). Default: `'ts'`. */
  language?: 'ts' | 'py';
  /**
   * When `true`, expands ALL namespaces and ALL tools without progressive-disclosure truncation.
   * Default: `false` (progressive disclosure when total tools `> 50`).
   */
  full?: boolean;
  /** Display tools directory shown in header comments. Default: `'~/nanocell/tools'`. */
  displayToolsDir?: string;
}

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
  /** List registered PTC tool dispatch names (when called with no arguments). */
  list(): string[];
  /** Render the concrete `ptc.list(namespace)` declarations & docstrings (`"ts"` `.d.ts` or `"py"` `.pyi`). */
  list(namespace: string, language?: 'ts' | 'py'): string;
  /** List active 2-tier PTC namespaces (`preset`, `default`, MCP server names, custom namespaces). */
  listNamespaces(): string[];
  /** List registered PTC tool specifications (optionally filtered by `namespace`). */
  listSpecs(namespace?: string): PtcToolSpec[];
  /**
   * Render the `ptc.all()` catalog (`"ts"` `.d.ts` or `"py"` `.pyi`).
   * Pass `full = true` (or `{ full: true }`) to expand every namespace and every tool without
   * progressive-disclosure truncation.
   */
  all(language?: 'ts' | 'py', full?: boolean): string;
  all(options: PtcRenderAllOptions): string;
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
  /** Provide a custom VFS instance (caller retains ownership). */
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
  /**
   * Optional default IANA timezone (e.g. `'Asia/Shanghai'`, `'UTC'`, `'+08:00'`) injected as
   * `TZ` for executions unless overridden per-call via `opts.env.TZ`.
   * Defaults to the host's local timezone for native `date`/`cal`/`dadd`/`ddiff` builtins.
   */
  timezone?: string;
  /** Optional default environment variables merged into L1/L2/L3 executions (per-call `opts.env` overrides). */
  env?: Record<string, string>;
  /**
   * Functional plugins composed into this sandbox at startup, e.g. `office({ preset: 'data' })`,
   * `typst()`, `toolbox('./packs/acme')`, or custom `(cell) => void` extensions.
   * Falsy entries (`false | null | undefined`) are ignored for ergonomic conditional composition.
   */
  use?: readonly NanocellPluginInput[];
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
  /** Automatically register `node`, `qjs`, `python`, and `python3` shell commands (default `true`). */
  registerShellInterpreters?: boolean;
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
  quickjs?: Pick<
    QuickJsExecOptions,
    'language' | 'memoryLimitBytes' | 'maxStackSizeBytes' | 'filename' | 'networkPolicy'
  >;
  /** L1 Monty-specific options when `tier: 'py'`. */
  monty?: Pick<
    MontyExecOptions,
    'memoryLimitBytes' | 'maxRecursionDepth' | 'scriptName' | 'inputs' | 'networkPolicy'
  >;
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
  /** Optional structured L1/L2 -> L3 escalation hint emitted by Rust engines. */
  escalationHint?: string;
}

export interface NanocellJsExecResult extends QuickJsExecResult {
  tier: 'l1';
}

export interface NanocellPyExecResult extends MontyExecResult {
  tier: 'py';
}
