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
  PtcRenderSearchOptions,
  PtcSchemaExportOptions,
  PtcSearchMatch,
  PtcSearchOptions,
  PtcToolDefinition,
  PtcToolHandler,
  PtcToolSchemaEntry,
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
import type {
  OsSandboxExecOptions,
  OsSandboxRuntimeFactory,
  OsSandboxRuntimeLike,
  OsSandboxRuntimeOptions,
} from '../os-sandbox-loader.js';
import type { ExecutionRuntime, RequestedRuntime } from '../router.js';
import type { NanocellPlugin, NanocellPluginInput } from '../plugin.js';
import type { NanocellStorageInput } from '../sandbox-store.js';
import type { Nanocell } from './nanocell.js';

export type { NanocellPlugin, NanocellPluginInput };

export type NanocellOsRuntimeOpts = Pick<
  OsSandboxRuntimeOptions,
  | 'backend'
  | 'native'
  | 'memoryMiB'
  | 'distro'
  | 'distroCacheDir'
  | 'network'
  | 'persist'
  | 'jit'
  | 'kernelOptions'
>;

export type NanocellOsConfig =
  | false
  | OsSandboxRuntimeLike
  | (NanocellOsRuntimeOpts & {
      /** Set `false` to explicitly disable OS Sandbox even when `@nanocell/runtime-wasm-os` is installed. */
      enabled?: boolean;
      /** Custom OS Sandbox runtime factory (overrides dynamic import of `@nanocell/runtime-wasm-os`). */
      factory?: OsSandboxRuntimeFactory;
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

/**
 * Style-1 ergonomic OS Sandbox namespace exposed at `cell.os` (parallel to `cell.fs`, `cell.ptc`, `cell.plugins`).
 */
export interface NanocellOs {
  /** True when OS Sandbox fallback is enabled AND the selected backend (or custom factory/instance) is available. */
  readonly available: boolean;
  /** True when the OS Sandbox runtime has been booted. */
  readonly booted: boolean;
  /**
   * Lazily resolve and instantiate the selected OS Sandbox backend (Wasm-Linux by default,
   * native OS sandbox when configured). Throws `OsSandboxUnavailableError` if disabled or unavailable.
   */
  runtime(): Promise<OsSandboxRuntimeLike>;
  /**
   * Run a shell command or argv directly in the OS Sandbox.
   * Throws `OsSandboxUnavailableError` in Core Sandbox only deployments.
   */
  exec(
    commandOrArgv: string | readonly [string, ...string[]],
    opts?: OsSandboxExecOptions
  ): Promise<NanocellExecResult>;
}

export interface PtcRenderAllOptions {
  /** Target declaration language (`'ts'` `.d.ts` or `'py'` `.pyi`). Default: `'ts'`. */
  language?: 'ts' | 'py';
  /**
   * When `true`, expands ALL namespaces and ALL tools without progressive-disclosure truncation.
   * Default: `false` (lightweight directory + small hot working set when total tools `> 16`).
   */
  full?: boolean;
  /** Display tools directory shown in header comments. Default: `'~/nanocell/tools'`. */
  displayToolsDir?: string;
}

export interface NanocellPtc {
  /** Read-only virtual VFS directory where `.d.ts` and `.pyi` tool declarations are mounted (`<homeDir>/nanocell/tools`). */
  readonly toolsDir: string;
  /** Declare or update a structured Core Sandbox PTC tool (automatically refreshes `<homeDir>/nanocell/tools`). */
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
  /** Search registered PTC tools via BM25 over `<namespace>__<name>`, descriptions, and params (returns at most 8 hits). */
  search(query: string, opts?: PtcSearchOptions): PtcSearchMatch[];
  /** Render BM25 search hits in Agent-Native (`'agent'`), QuickJS (`'ts'`), or Monty (`'py'`) format (max 8 hits). */
  renderSearch(query: string, opts?: PtcRenderSearchOptions): string;
  /** Export registered PTC tools as standard tool schemas (`{ name, description, input_schema, ... }`). */
  schemas(opts?: PtcSchemaExportOptions): PtcToolSchemaEntry[];
  /** Return the built-in `search_tool` definition (max 8 results). */
  searchToolSchema(strict?: boolean): PtcToolSchemaEntry;
}

export interface NanocellPolicyExecOptions extends BrushExecOptions {
  /**
   * Allow automatic escalation from Core Sandbox to OS Sandbox (`cell.os`) when `cell.os.available`
   * is `true` and a command is unsupported in Core Sandbox (or explicitly selects `#!os`).
   * Per-call `PolicyVfs` rules are forwarded to the OS Sandbox via `policyOverride`.
   * Default: `false`.
   */
  fallbackToOs?: boolean;
  /** Optional callback invoked right before rolling back and escalating a Core Sandbox execution to OS Sandbox. */
  onEscalate?: () => void;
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
  /** Execute a (single- or multi-line) Bash script in the Core Sandbox (with optional OS Sandbox fallback) under this scoped policy. */
  exec(script: string, opts?: NanocellPolicyExecOptions): Promise<NanocellExecResult>;
}

export interface NanocellHostDirConfig {
  /** Host directory path to mount at `workDir`. */
  dir: string;
  /** Mount mode: `'cow'` (default) or `'ro'` (read-only). */
  mode?: HostMountMode;
  /**
   * Shorthand for read-only mount (`true` => `'ro'`, `false` => `'cow'`).
   * Coexists with `mode`; throws if both are specified with conflicting values.
   */
  ro?: boolean;
  /** Optional SQLite file for the CoW overlay upper layer. Default: `':memory:'`. */
  upperDb?: string;
}

/** Default per-store Core Sandbox memory cap (256 MiB across WASI/Bash, QuickJS, and Monty). */
export const DEFAULT_MEMORY_LIMIT_BYTES = 256 * 1024 * 1024;

/** Default shared elastic memory pool ceiling across concurrent Core Sandbox WASI tools (512 MiB). */
export const DEFAULT_MEMORY_POOL_BYTES = 512 * 1024 * 1024;

/**
 * Derive the default per-tool memory cap from a configured shared elastic memory pool ceiling:
 * - `pool <= 256 MiB`: `pool` (single tool may use up to the entire small pool)
 * - `pool > 256 MiB`: `max(256 MiB, floor(pool / 2))` (e.g. `512 MiB` pool -> `256 MiB` per tool;
 *   `1024 MiB` pool -> `512 MiB` per tool)
 */
export function derivePerExecMemoryLimitBytes(poolBytes: number): number {
  if (!Number.isFinite(poolBytes) || poolBytes <= 0) {
    return DEFAULT_MEMORY_LIMIT_BYTES;
  }
  const rounded = Math.floor(poolBytes);
  if (rounded <= DEFAULT_MEMORY_LIMIT_BYTES) {
    return rounded;
  }
  return Math.max(DEFAULT_MEMORY_LIMIT_BYTES, Math.floor(rounded / 2));
}

export interface NanocellLimitsOptions {
  /** VFS storage quota applied when Nanocell constructs the VFS. */
  quota?: VfsQuota;
  /**
   * Shared elastic memory pool ceiling in bytes for Core Sandbox runtimes.
   * Default: `512 MiB` (each single tool/store is capped at `256 MiB` by default, claims memory
   * lazily on demand, and immediately returns it to the pool on exit).
   */
  memoryBytes?: number;
  /** Max open handles per WASI execution. */
  maxOpenHandles?: number;
  /** Default max stdout/stderr capture bytes before UTF-8 safe truncation. */
  maxOutputBytes?: number;
  /** Max concurrent in-flight PTC tool calls. Default: `8`. */
  maxConcurrentPtc?: number;
  /** Default max `binaryInput` size in bytes per PTC tool call. Default: `16 MiB`. */
  maxPtcBinaryInputBytes?: number;
}

export type NanocellMountApprovalConfig =
  | MountRequestHandler
  | {
      handler: MountRequestHandler;
      /** Register `nanocell-mount` CLI command on `HostCommandBus`. Default: `true`. */
      cli?: boolean;
      /** Register `requestMount` on `cell.ptc`. Default: `true`. */
      ptc?: boolean;
    };

export interface NanocellRuntimeConfig {
  /** Provide a custom VFS instance (caller retains ownership). */
  vfs?: Vfs;
  /** Optional custom shared `NativeWasmEngine` instance. */
  nativeEngine?: NativeWasmEngine;
  /** Automatically register `node`, `qjs`, `python`, and `python3` shell commands. Default: `true`. */
  shellInterpreters?: boolean;
  /** Register `nanocell-mount` CLI command on `HostCommandBus` even without `mountApproval`. Default: `true`. */
  mountCommand?: boolean;
  /** Optional custom `VirtualDeviceRegistry` (`devfs`). */
  devices?: VirtualDeviceRegistry;
  /** Optional default device options (e.g. `{ randomSeed }`). */
  deviceOptions?: DefaultDevicesOptions;
  /** Optional custom `AuditSink` (in addition to the built-in `MemoryAuditLog` at `cell.audit`). */
  onAudit?: AuditSink;
}

export interface NanocellOptions {
  /** SQLite backing file path (WAL mode) or `':memory:'` (default). Ignored if `hostDir` or `runtime.vfs` is set. */
  sqlite?: string;
  /**
   * Optional host directory mounted at `workDir` via `OverlayVfs`:
   * - `string`: mounts Copy-on-Write (`'cow'`) by default.
   * - {@link NanocellHostDirConfig}: customize `dir`, `mode`/`ro`, and `upperDb`.
   */
  hostDir?: string | NanocellHostDirConfig;
  /** Shared working directory exposed identically across Core Sandbox and OS Sandbox. Default: `'/work'`. */
  workDir?: string;
  /**
   * Shared `$HOME` directory (`~`) across Core Sandbox interpreters (QuickJS/Monty) and Bash.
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
  /** Optional default environment variables merged into Core Sandbox and OS Sandbox executions (per-call `opts.env` overrides). */
  env?: Record<string, string>;
  /**
   * Host filesystem storage directories (`configDir`, `dataDir`, `stateDir`, `cacheDir`, or
   * `{ rootDir }`). When omitted, Nanocell falls back to XDG / platform defaults.
   */
  storage?: NanocellStorageInput;
  /** Capability policy enforced uniformly across Core Sandbox and OS Sandbox. */
  policy?: PolicyVfsOptions;
  /**
   * Optional OS Sandbox configuration. Backends:
   * - `'wasm-os'` (default): `@nanocell/runtime-wasm-os` / `unkernel` Debian or Alpine Linux.
   * - `'native'`: host OS sandbox (macOS Seatbelt or Linux bubblewrap) via `NativeOsSandboxRuntime`.
   * - `'auto'`: prefer the native driver when available, otherwise fall back to `'wasm-os'`.
   *
   * - Omit or pass an options object: lazy-loaded on first OS Sandbox use when the selected backend is available.
   * - Pass `false` (or `{ enabled: false }`): Core Sandbox only mode; OS Sandbox is never loaded or booted.
   * - Pass an `OsSandboxRuntimeLike` instance or `{ factory }`: inject a custom OS Sandbox runtime.
   */
  os?: NanocellOsConfig;
  /**
   * Host-side approval handler invoked when sandbox code calls `nanocell-mount` (Bash/OS CLI),
   * `ptc.requestMount` (PTC), or `cell.requestMount`. When omitted, dynamic mount requests fail closed (`'deny'`).
   */
  mountApproval?: NanocellMountApprovalConfig;
  /** Resource & output capture limits (`quota`, `maxOutputBytes`, `maxOpenHandles`, `maxConcurrentPtc`, `maxPtcBinaryInputBytes`). */
  limits?: NanocellLimitsOptions;
  /**
   * Optional packages & functional plugins loaded into this sandbox at startup, e.g. `office({ preset: 'data' })`,
   * `typst()`, `toolbox('./packs/acme')`, `skills(...)`, or custom `(cell) => void` extensions.
   * Falsy entries (`false | null | undefined`) are ignored for ergonomic conditional composition.
   */
  plugins?: readonly NanocellPluginInput[];
  /** Low-level runtime overrides (`vfs`, `nativeEngine`, `shellInterpreters`, `mountCommand`, `devices`, `deviceOptions`, `onAudit`). */
  runtime?: NanocellRuntimeConfig;
}

export interface NanocellExecOptions {
  /** Positional parameters (`$1`, `$2`, `$@`, `$#`) for Bash scripts in the Core Sandbox (ignored by ts/js/py/os). */
  args?: readonly string[];
  /** Execution runtime: `'auto'` (default), `'ts'` / `'js'` (QuickJS), `'py'` (Monty Python), `'bash'` (Brush + WASI toolbox), `'os'` (OS Sandbox). */
  runtime?: RequestedRuntime;
  /**
   * Automatically escalate to OS Sandbox when:
   * - `runtime: 'auto'` and Bash hits exit 127 (command not found) or unsupported interpreter/tool errors
   * - `runtime: 'py'` and Monty hits `ModuleNotFoundError` / `NotImplementedError`
   * - `runtime: 'ts' | 'js'` and QuickJS hits ESM module syntax or missing Node.js globals (`require`, `process`, `Buffer`, `fetch`, etc.)
   * Default: `true`.
   */
  fallbackToOs?: boolean;
  /** Working directory (default `cell.workDir`, i.e. `'/work'`). */
  cwd?: string;
  env?: Record<string, string>;
  stdin?: Uint8Array | string;
  timeoutMs?: number;
  signal?: AbortSignal;
  maxOutputBytes?: number;
  /** Per-execution memory limit in bytes for Core Sandbox runtimes (overrides `limits.memoryBytes`). */
  memoryLimitBytes?: number;
  onStdoutChunk?: (chunk: Uint8Array) => void;
  onStderrChunk?: (chunk: Uint8Array) => void;
  /** Snapshot VFS before execution and rollback on timeout/abort/error. */
  atomic?: boolean;
  /** Also rollback VFS on non-zero exit when `atomic: true`. */
  rollbackOnNonZeroExit?: boolean;
  /** Allow outbound HTTP/HTTPS requests from Core Sandbox scripts (`fetch`/`axios`/`requests`/`urllib3`/`urllib`) and toolbox (`curl`/`wget`/`xh`). Defaults to `os.network` or `true`. */
  allowNetwork?: boolean;
  /** Optional granular `NetworkPolicy` (domain/CIDR allow & deny, private IP blocking, HTTP proxy). */
  networkPolicy?: Record<string, unknown>;
  /** Core Sandbox QuickJS-specific options when `runtime: 'ts' | 'js'`. */
  quickjs?: Pick<
    QuickJsExecOptions,
    'language' | 'memoryLimitBytes' | 'maxStackSizeBytes' | 'filename' | 'networkPolicy'
  >;
  /** Core Sandbox Monty-specific options when `runtime: 'py'`. */
  monty?: Pick<
    MontyExecOptions,
    'memoryLimitBytes' | 'maxRecursionDepth' | 'scriptName' | 'inputs' | 'networkPolicy'
  >;
}

export interface NanocellExecResult {
  runtime: ExecutionRuntime;
  escalatedFrom?: ExecutionRuntime;
  exitCode: number;
  stdout: string;
  stderr: string;
  /** Zero-copy V8 external Buffer transferred from Rust Wasmtime (`0 memcpy`). */
  readonly stdoutBytes?: Uint8Array;
  /** Zero-copy V8 external Buffer transferred from Rust Wasmtime (`0 memcpy`). */
  readonly stderrBytes?: Uint8Array;
  /** Populated for QuickJS / Monty executions that return a value. */
  value?: unknown;
  /** Guest error message if a QuickJS / Monty execution threw (undefined on success). */
  error?: string;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
  durationMs: number;
  /** Optional structured Core Sandbox -> OS Sandbox escalation hint emitted by Rust engines. */
  escalationHint?: string;
}

export interface NanocellJsExecResult extends QuickJsExecResult {
  runtime: 'ts' | 'js';
}

export interface NanocellPyExecResult extends MontyExecResult {
  runtime: 'py';
}
