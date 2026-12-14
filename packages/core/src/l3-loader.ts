import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AuditSink, WasiHost } from '@nanocell/wasi-host';

export const DEFAULT_L3_MODULE = '@nanocell/runtime-wasm-os';

export interface L3ExecOptions {
  /** Working directory inside the Linux guest. Default: `mountPath` (`'/work'`). */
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
}

export interface L3ExecResult {
  exitCode: number;
  signal: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
}

export interface L3RuntimeOptions {
  /** Guest mount point inside Linux where `@nanocell/vfs` is mounted via 9p. Default: `'/work'`. */
  mountPath?: string;
  /** VFS subtree prefix exposed at `mountPath`. Default: `'/'`. */
  vfsBasePrefix?: string;
  /** Guest Linux RAM in MiB. Default: `256` for Debian/Alpine images, `128` for `'busybox'`. */
  memoryMiB?: number;
  /**
   * Linux userland for L3: `'debian'` (default, carries `curl`/`apt`), `'alpine'`, `'busybox'`
   * (unkernel's bundled base shell, no download), or a custom erofs/ext4 image path or URL.
   * `NANOCELL_L3_DISTRO` overrides the default when this option is omitted.
   */
  distro?: string;
  /** Give the L3 guest network access over host sockets (default `true`; `false` keeps it offline). */
  network?: boolean;
  /** Keep L3 userland changes across boots via unkernel's persistent data disk (default `true` for Debian/Alpine; a path or `false`). */
  persist?: boolean | string;
  /** Enable kwemu runtime JIT (default `true`). */
  jit?: boolean;
  /** Optional extra `unkernel` createKernel options. */
  kernelOptions?: Record<string, unknown>;
  /** Optional audit sink forwarded from `Nanocell`. */
  onAudit?: AuditSink;
}

/**
 * Structural interface satisfied by `@nanocell/runtime-wasm-os`'s `WasmOsRuntime`
 * (or any custom L3 backend injected by the caller) without requiring a hard dependency.
 */
export interface L3RuntimeLike {
  readonly booted: boolean;
  exec(
    commandOrArgv: string | readonly [string, ...string[]],
    opts?: L3ExecOptions
  ): Promise<L3ExecResult>;
  stop(): Promise<void>;
}

export type L3RuntimeFactory = (
  host: WasiHost,
  opts: L3RuntimeOptions
) => L3RuntimeLike | Promise<L3RuntimeLike>;

export function isL3RuntimeInstance(value: unknown): value is L3RuntimeLike {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as L3RuntimeLike).exec === 'function' &&
    typeof (value as L3RuntimeLike).stop === 'function' &&
    typeof (value as L3RuntimeLike).booted === 'boolean'
  );
}

export type L3UnavailableReason = 'disabled' | 'not-installed';

export class L3UnavailableError extends Error {
  readonly reason: L3UnavailableReason;
  readonly moduleSpecifier: string;

  constructor(reason: L3UnavailableReason, moduleSpecifier = DEFAULT_L3_MODULE, cause?: unknown) {
    const message =
      reason === 'disabled'
        ? 'L3 Wasm-Linux runtime is disabled (minimal mode). Remove `l3: false` / `--no-l3` to enable L3 fallback.'
        : `Optional L3 Wasm-Linux runtime (\`${moduleSpecifier}\`) is not installed. ` +
          `Install \`${moduleSpecifier}\` to enable L3 fallback, or stay in minimal L1+L2 mode.`;
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = 'L3UnavailableError';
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
 * L3 ESM package (`@nanocell/runtime-wasm-os`) is resolvable in the current deployment.
 */
export function isL3PackageAvailable(moduleSpecifier = DEFAULT_L3_MODULE): boolean {
  if (typeof import.meta.resolve === 'function') {
    try {
      import.meta.resolve(moduleSpecifier);
      return true;
    } catch {
      return false;
    }
  }
  // Fallback for test runners / bundlers (e.g. Vitest) that omit `import.meta.resolve`
  const here = path.dirname(fileURLToPath(import.meta.url));
  return (
    walkNodeModulesForPackage(here, moduleSpecifier) ||
    walkNodeModulesForPackage(process.cwd(), moduleSpecifier)
  );
}

interface DynamicWasmOsModule {
  WasmOsRuntime?: new (host: WasiHost, opts?: L3RuntimeOptions) => L3RuntimeLike;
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
 * Never executes until an L3 workload is actually requested.
 */
export async function loadDefaultL3Runtime(
  host: WasiHost,
  opts: L3RuntimeOptions,
  moduleSpecifier = DEFAULT_L3_MODULE
): Promise<L3RuntimeLike> {
  let mod: DynamicWasmOsModule;
  try {
    mod = (await import(moduleSpecifier)) as DynamicWasmOsModule;
  } catch (err) {
    if (isModuleNotFoundError(err, moduleSpecifier)) {
      throw new L3UnavailableError('not-installed', moduleSpecifier, err);
    }
    throw err;
  }
  if (typeof mod.WasmOsRuntime !== 'function') {
    throw new Error(
      `Optional L3 module \`${moduleSpecifier}\` does not export a \`WasmOsRuntime\` constructor.`
    );
  }
  return new mod.WasmOsRuntime(host, opts);
}
