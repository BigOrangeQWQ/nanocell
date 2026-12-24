import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AuditSink, PolicyVfsOptions, WasiHost } from '@nanocell/wasi-host';
import {
  NativeOsSandboxRuntime,
  detectOsSandboxDriver,
  type NativeOsSandboxRuntimeOptions,
} from './os-sandbox/native-os-sandbox-runtime.js';

export const DEFAULT_OS_SANDBOX_MODULE = '@nanocell/runtime-wasm-os';
/** Default OS Sandbox backend preserves the Debian/Alpine Wasm-Linux behavior. */
export const DEFAULT_OS_SANDBOX_BACKEND: OsSandboxBackend = 'wasm-os';

/**
 * OS Sandbox backend selector.
 *
 * - `'wasm-os'`: the Wasm-Linux (unkernel) runtime from `@nanocell/runtime-wasm-os`.
 * - `'native'`: the host OS sandbox — Seatbelt on macOS, bubblewrap on Linux.
 * - `'auto'`: prefer the native sandbox when its driver is installed, otherwise
 *   fall back to `wasm-os`.
 */
export type OsSandboxBackend = 'wasm-os' | 'native' | 'auto';

/** Native host OS sandbox options used when the selected OS Sandbox backend is `'native'`. */
export type OsSandboxNativeOptions = Pick<
  NativeOsSandboxRuntimeOptions,
  | 'driver'
  | 'hostWorkDir'
  | 'extraReadOnlyPaths'
  | 'extraWritablePaths'
  | 'denyPaths'
  | 'bwrapBinary'
  | 'seatbeltBinary'
>;

export interface OsSandboxExecOptions {
  /** Positional arguments (`$1`, `$2`, ...) forwarded when executing a shell script string. */
  args?: readonly string[];
  /** Working directory inside the Linux/OS guest. Default: `mountPath` (`'/work'`). */
  cwd?: string;
  /** Extra environment variables for the guest process. */
  env?: Record<string, string>;
  /** Optional stdin bytes or UTF-8 string. */
  stdin?: Uint8Array | string;
  /** Wall-clock timeout in milliseconds (sends SIGKILL via AbortSignal on expiry). */
  timeoutMs?: number;
  /** External AbortSignal for cancellation. */
  signal?: AbortSignal;
  /** Maximum stdout/stderr bytes captured. Default: 256 KiB. */
  maxOutputBytes?: number;
  /** Snapshot VFS before exec and rollback on timeout, abort, exception, or non-zero exit. */
  atomic?: boolean;
  /** Rollback VFS on non-zero exit when `atomic: true`. */
  rollbackOnNonZeroExit?: boolean;
  /** Optional per-call `PolicyVfsOptions` override (used by `NanocellPolicyView` for dynamic session policies). */
  policyOverride?: PolicyVfsOptions;
  /** Optional per-call network access override (used by native OS sandbox drivers). */
  allowNetwork?: boolean;
  /** Optional live streaming stdout callback. */
  onStdoutChunk?: (chunk: Uint8Array) => void;
  /** Optional live streaming stderr callback. */
  onStderrChunk?: (chunk: Uint8Array) => void;
}

export interface OsSandboxExecResult {
  exitCode: number;
  signal: number | null;
  stdout: string;
  stderr: string;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
  durationMs: number;
}

/** Live VFS mount descriptor exposed to `WasmOsRuntime` for dynamic 9p mount synchronization. */
export interface OsSandboxVfsMount {
  readonly guestPath: string;
  readonly readOnly?: boolean;
}

export interface OsSandboxRuntimeOptions {
  /** Which OS Sandbox backend to use. Default: `'wasm-os'`. */
  backend?: OsSandboxBackend;
  /** Options for the native OS sandbox backend (`'native'`, or `'auto'` when it selects native). */
  native?: OsSandboxNativeOptions;
  /** Guest mount point inside Linux where `@nanocell/vfs` is mounted via 9p. Default: `'/work'`. */
  mountPath?: string;
  /** VFS subtree prefix exposed at `mountPath`. Default: `'/'`. */
  vfsBasePrefix?: string;
  /** Guest home directory (e.g. `'/root'` or `'/home/agent'`) mirrored into the OS Sandbox. */
  homeDir?: string;
  /** Additional VFS subtrees to mount inside Wasm-Linux (`guestPath -> vfsPrefix`, e.g. skills dirs). */
  extraMounts?: Record<string, string>;
  /**
   * Optional live VFS-mount resolver supplied by `Nanocell` so `WasmOsRuntime` dynamically mirrors
   * host mounts, memory mounts, alias mounts, skills, and virtual layers over 9p.
   */
  resolveVfsMounts?: () => readonly OsSandboxVfsMount[];
  /**
   * Optional monotonic counter incremented whenever Core Sandbox executes or non-tracked VFS
   * mounts mutate, signaling `WasmOsRuntime` to flush Linux 9p caches.
   */
  resolveVfsEpoch?: () => number;
  /** Guest Linux RAM in MiB. Default: `256` for Debian/Alpine images, `128` for `'busybox'`. */
  memoryMiB?: number;
  /**
   * Linux userland for Wasm-Linux: `'debian'` (default, carries `curl`/`apt`), `'alpine'`, `'busybox'`
   * (unkernel's bundled base shell, no download), or a custom erofs/ext4 image path or URL.
   * `NANOCELL_OS_DISTRO` overrides the default when this option is omitted.
   */
  distro?: string;
  /** Cache directory for downloaded Wasm-Linux distro images (defaults to `<storage.cacheDir>/os-images` when `storage` is configured, `$NANOCELL_CACHE_DIR/os-images` when `NANOCELL_CACHE_DIR` is set, or unkernel's cache dir). */
  distroCacheDir?: string;
  /** Give the OS Sandbox guest network access over host sockets (default `true`; `false` keeps it offline). */
  network?: boolean;
  /** Keep OS Sandbox userland changes across boots via unkernel's persistent data disk (default `true` for Debian/Alpine; a path or `false`). */
  persist?: boolean | string;
  /** Enable kwemu runtime JIT (default `false`; set `true` or `NANOCELL_OS_JIT=1` to enable). */
  jit?: boolean;
  /** Optional extra `unkernel` createKernel options. */
  kernelOptions?: Record<string, unknown>;
  /** Optional audit sink forwarded from `Nanocell`. */
  onAudit?: AuditSink;
}

/**
 * Structural interface satisfied by `@nanocell/runtime-wasm-os`'s `WasmOsRuntime`,
 * `NativeOsSandboxRuntime`, `DockerRuntime`, or any custom OS Sandbox backend injected
 * by the caller without requiring a hard dependency.
 */
export interface OsSandboxRuntimeLike {
  readonly booted: boolean;
  exec(
    commandOrArgv: string | readonly [string, ...string[]],
    opts?: OsSandboxExecOptions
  ): Promise<OsSandboxExecResult>;
  stop(): Promise<void>;
}

export type OsSandboxRuntimeFactory = (
  host: WasiHost,
  opts: OsSandboxRuntimeOptions
) => OsSandboxRuntimeLike | Promise<OsSandboxRuntimeLike>;

export function isOsSandboxRuntimeInstance(value: unknown): value is OsSandboxRuntimeLike {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as OsSandboxRuntimeLike).exec === 'function' &&
    typeof (value as OsSandboxRuntimeLike).stop === 'function' &&
    typeof (value as OsSandboxRuntimeLike).booted === 'boolean'
  );
}

export type OsSandboxUnavailableReason = 'disabled' | 'not-installed' | 'backend-unavailable';

export class OsSandboxUnavailableError extends Error {
  readonly reason: OsSandboxUnavailableReason;
  readonly moduleSpecifier: string;

  constructor(
    reason: OsSandboxUnavailableReason,
    moduleSpecifier = DEFAULT_OS_SANDBOX_MODULE,
    cause?: unknown,
    requestedBackend?: OsSandboxBackend
  ) {
    const message =
      reason === 'disabled'
        ? 'OS Sandbox runtime is disabled (Core Sandbox only mode). Remove `os: false` / `--no-os` to enable OS Sandbox fallback.'
        : reason === 'backend-unavailable'
          ? `OS Sandbox backend '${requestedBackend ?? DEFAULT_OS_SANDBOX_BACKEND}' is unavailable on this platform. ` +
            'Native OS Sandbox needs `/usr/bin/sandbox-exec` on macOS or `bwrap` on Linux; ' +
            `the Wasm-Linux backend needs \`${moduleSpecifier}\` plus Node.js 24+ JSPI.`
          : `Optional OS Sandbox Wasm-Linux runtime (\`${moduleSpecifier}\`) is not installed. ` +
            `Install \`${moduleSpecifier}\` to enable OS Sandbox fallback, or stay in Core Sandbox mode.`;
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = 'OsSandboxUnavailableError';
    this.reason = reason;
    this.moduleSpecifier = moduleSpecifier;
  }
}

function walkNodeModulesForPackage(startDir: string, moduleSpecifier: string): boolean {
  const parts = moduleSpecifier.split('/');
  let dir = startDir;
  while (true) {
    const candidate = path.join(dir, 'node_modules', ...parts, 'package.json');
    if (fs.existsSync(candidate)) {
      return true;
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      return false;
    }
    dir = parent;
  }
}

/**
 * Check synchronously (without importing or executing `unkernel`) whether the optional
 * OS Sandbox ESM package (`@nanocell/runtime-wasm-os`) is resolvable in the current deployment.
 */
export function isOsSandboxPackageAvailable(
  moduleSpecifier = DEFAULT_OS_SANDBOX_MODULE
): boolean {
  if (typeof import.meta.resolve === 'function') {
    try {
      import.meta.resolve(moduleSpecifier);
      return true;
    } catch {
      return false;
    }
  }
  const here = path.dirname(fileURLToPath(import.meta.url));
  return (
    walkNodeModulesForPackage(here, moduleSpecifier) ||
    walkNodeModulesForPackage(process.cwd(), moduleSpecifier)
  );
}

/**
 * Check whether the current Node.js process supports the Wasm-Linux (`unkernel`) backend
 * (requires Node.js 24+ with WebAssembly JSPI: `WebAssembly.Suspending` & `WebAssembly.promising`).
 */
export function isWasmOsRuntimeSupported(
  nodeVersion = process.versions.node,
  wasm: Record<string, unknown> = WebAssembly as unknown as Record<string, unknown>
): boolean {
  const major = Number.parseInt(nodeVersion.split('.')[0] ?? '0', 10);
  return (
    Number.isFinite(major) &&
    major >= 24 &&
    typeof wasm.Suspending === 'function' &&
    typeof wasm.promising === 'function'
  );
}

/**
 * Resolve an OS Sandbox backend selection to an actually usable backend.
 *
 * `'auto'` prefers the native host OS sandbox when its driver is installed and falls
 * back to the Wasm-Linux runtime. The default is `'wasm-os'`.
 */
export function resolveOsSandboxBackend(
  backend: OsSandboxBackend = DEFAULT_OS_SANDBOX_BACKEND,
  opts: { moduleSpecifier?: string; native?: OsSandboxNativeOptions } = {}
): 'wasm-os' | 'native' | null {
  if (backend !== 'wasm-os' && backend !== 'native' && backend !== 'auto') {
    throw new Error(
      `Invalid OS Sandbox backend: ${JSON.stringify(backend)} (expected 'wasm-os' | 'native' | 'auto')`
    );
  }
  const nativeAvailable = (): boolean =>
    detectOsSandboxDriver(opts.native?.driver ?? 'auto', opts.native) !== null;
  const wasmAvailable = (): boolean =>
    isWasmOsRuntimeSupported() && isOsSandboxPackageAvailable(opts.moduleSpecifier);

  if (backend === 'native') return nativeAvailable() ? 'native' : null;
  if (backend === 'auto') {
    if (nativeAvailable()) return 'native';
    return wasmAvailable() ? 'wasm-os' : null;
  }
  return wasmAvailable() ? 'wasm-os' : null;
}

interface DynamicWasmOsModule {
  WasmOsRuntime?: new (host: WasiHost, opts?: OsSandboxRuntimeOptions) => OsSandboxRuntimeLike;
}

function isModuleNotFoundError(err: unknown, moduleSpecifier: string): boolean {
  if (!(err instanceof Error)) return false;
  const code = (err as NodeJS.ErrnoException).code;
  if (code === 'ERR_MODULE_NOT_FOUND' || code === 'MODULE_NOT_FOUND') {
    return err.message.includes(moduleSpecifier);
  }
  return false;
}

/**
 * Lazily dynamically import `@nanocell/runtime-wasm-os` and construct `WasmOsRuntime`.
 * Never executes until an OS Sandbox workload is actually requested.
 */
export async function loadDefaultOsSandboxRuntime(
  host: WasiHost,
  opts: OsSandboxRuntimeOptions,
  moduleSpecifier = DEFAULT_OS_SANDBOX_MODULE
): Promise<OsSandboxRuntimeLike> {
  let mod: DynamicWasmOsModule;
  try {
    mod = (await import(moduleSpecifier)) as DynamicWasmOsModule;
  } catch (err) {
    if (isModuleNotFoundError(err, moduleSpecifier)) {
      throw new OsSandboxUnavailableError('not-installed', moduleSpecifier, err);
    }
    throw err;
  }
  if (typeof mod.WasmOsRuntime !== 'function') {
    throw new Error(
      `Optional OS Sandbox module \`${moduleSpecifier}\` does not export a \`WasmOsRuntime\` constructor.`
    );
  }
  const { backend: _backend, native: _native, ...wasmOptions } = opts;
  return new mod.WasmOsRuntime(host, wasmOptions);
}

/**
 * Load the OS Sandbox runtime selected by `opts.backend` (default `'wasm-os'`).
 *
 * `'native'` constructs {@link NativeOsSandboxRuntime} without importing `unkernel`;
 * `'auto'` prefers it when Seatbelt/bwrap is available; otherwise the lazy
 * Wasm-Linux loader is used. Throws the typed {@link OsSandboxUnavailableError} when
 * the chosen backend cannot run in this deployment.
 */
export async function loadOsSandboxRuntime(
  host: WasiHost,
  opts: OsSandboxRuntimeOptions,
  moduleSpecifier = DEFAULT_OS_SANDBOX_MODULE
): Promise<OsSandboxRuntimeLike> {
  const backend = opts.backend ?? DEFAULT_OS_SANDBOX_BACKEND;
  const selected = resolveOsSandboxBackend(backend, {
    moduleSpecifier,
    native: opts.native,
  });
  if (selected === null) {
    if (backend === 'wasm-os' && !isOsSandboxPackageAvailable(moduleSpecifier)) {
      throw new OsSandboxUnavailableError('not-installed', moduleSpecifier);
    }
    throw new OsSandboxUnavailableError(
      'backend-unavailable',
      moduleSpecifier,
      undefined,
      backend
    );
  }
  if (selected === 'native') {
    return new NativeOsSandboxRuntime(host, {
      ...(opts.native ?? {}),
      mountPath: opts.mountPath,
      vfsBasePrefix: opts.vfsBasePrefix,
      network: opts.network,
      onAudit: opts.onAudit,
    });
  }
  return loadDefaultOsSandboxRuntime(host, opts, moduleSpecifier);
}
