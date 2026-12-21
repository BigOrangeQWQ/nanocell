import * as fs from 'node:fs';
import * as path from 'node:path';
import { performance } from 'node:perf_hooks';
import { normalizePath, type Vfs } from '@nanocell/vfs';
import type { AuditSink } from './audit.js';
import { createManagedMonotonicClock } from './clocks.js';
import { HostCommandBus } from './command-bus.js';
import { PtcToolBus } from './ptc-bus.js';
import {
  createDefaultDeviceRegistry,
  type DefaultDevicesOptions,
  type VirtualDeviceRegistry,
} from './devices.js';
import { HostAbortedError, HostExitSignal, HostTimeoutError } from './errors.js';
import { HandleTable, ManagedDescriptor } from './handle-table.js';
import { PolicyVfs, type PolicyVfsOptions } from './policy.js';
import {
  HostProcessTable,
  WasiBinaryRegistry,
  type ChildRunDelegate,
} from './process.js';
import {
  AsyncByteQueue,
  HostByteSink,
  QueuedByteSink,
  createHostInputStream,
} from './streams.js';

const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
const DEFAULT_MAX_OPEN_HANDLES = 256;

let preview3ShimsPromise: Promise<{
  clocks: typeof import('@bytecodealliance/preview3-shim/clocks');
  random: typeof import('@bytecodealliance/preview3-shim/random');
}> | null = null;

function loadPreview3Shims() {
  if (!preview3ShimsPromise) {
    preview3ShimsPromise = Promise.all([
      import('@bytecodealliance/preview3-shim/clocks'),
      import('@bytecodealliance/preview3-shim/random'),
    ]).then(([clocks, random]) => ({ clocks, random }));
  }
  return preview3ShimsPromise;
}

class DummyTerminalInput {}
class DummyTerminalOutput {}

/** Minimal WASI 0.2 fallback classes for components that include a P1->P2 stderr adapter (e.g. uutils/coreutils). */
class P2IoError {
  private readonly message: string;
  constructor(message = 'io error') {
    this.message = message;
  }
  toDebugString(): string {
    return this.message;
  }
  [Symbol.dispose](): void {}
}

class P2OutputStream {
  private readonly push: (bytes: Uint8Array) => void;
  constructor(push: (bytes: Uint8Array) => void) {
    this.push = push;
  }
  checkWrite(): bigint {
    return 65536n;
  }
  write(contents: Uint8Array): void {
    this.push(contents);
  }
  blockingWriteAndFlush(contents: Uint8Array): void {
    this.push(contents);
  }
  flush(): void {}
  blockingFlush(): void {}
  [Symbol.dispose](): void {}
}

/**
 * Recognizes `jco`'s `ComponentError { payload: undefined }` thrown when a WASI 0.3
 * `wasi:cli/run` export returns `Err(())` (e.g. `ExitCode::FAILURE` / `diff` exit 1).
 */
function isWasiRunErrUnit(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) return false;
  const e = err as { name?: unknown; constructor?: { name?: unknown }; payload?: unknown };
  const isComponentErr = e.name === 'ComponentError' || e.constructor?.name === 'ComponentError';
  return isComponentErr && 'payload' in e && e.payload === undefined;
}

export interface JcoCliComponentInstance {
  run: { run(): Promise<void> };
  _util?: {
    stop(): void;
    whenIdle?(): Promise<void>;
  };
}

export type JcoInstantiateFn<TInstance = JcoCliComponentInstance> = (
  getCoreModule: (modulePath: string) => WebAssembly.Module,
  imports: Record<string, unknown>
) => Promise<TInstance>;

export interface WasiHostOptions {
  /** Root VFS (e.g. SqliteVfs, OverlayVfs, or MountVfs). */
  vfs: Vfs;
  /** Optional capability rules enforced over `vfs`. */
  policy?: PolicyVfsOptions;
  /** Optional shared L2/L3 CLI command bus. */
  commandBus?: HostCommandBus;
  /** Optional shared L1 structured PTC tool bus. */
  ptcBus?: PtcToolBus;
  /** Optional registry of WASI CLI binaries spawnable as child processes via `nanocell:host/process`. */
  binaries?: WasiBinaryRegistry;
  /** Optional custom virtual device registry (`devfs`). Defaults to standard POSIX `/dev/*` devices. */
  devices?: VirtualDeviceRegistry;
  /** Optional default device options (e.g. `{ randomSeed }` for deterministic `/dev/urandom`). */
  deviceOptions?: DefaultDevicesOptions;
  /** Optional structured audit event sink. */
  onAudit?: AuditSink;
  /** Default max open WASI descriptors per execution. Default: 256. */
  maxOpenHandles?: number;
  /** Default max captured bytes per stdout/stderr stream. Default: 256 KiB. */
  maxOutputBytes?: number;
}

export interface WasiRunOptions {
  /** Component name for audit logging. */
  componentName?: string;
  /** CLI argv passed to `wasi:cli/environment#get-arguments`. */
  args: string[];
  /** Environment variables exposed to the component. */
  env?: Record<string, string>;
  /** Initial working directory reported to WASI. Default: `'/'`. */
  cwd?: string;
  /** Stdin payload fed to `wasi:cli/stdin`. */
  stdin?: Uint8Array | string;
  /** Hard execution timeout in milliseconds. Triggers instance stop & clean teardown. */
  timeoutMs?: number;
  /** External AbortSignal for cancellation. */
  signal?: AbortSignal;
  /** Override max stdout/stderr bytes before truncation. */
  maxOutputBytes?: number;
  /** Override max open descriptors. */
  maxOpenHandles?: number;
  /** Optional live streaming stdout callback. */
  onStdoutChunk?: (chunk: Uint8Array) => void;
  /** Optional live streaming stderr callback. */
  onStderrChunk?: (chunk: Uint8Array) => void;
  /**
   * Wrap execution in an automatic VFS snapshot; automatically rolls back partial writes
   * on timeout, abort, exception, or (when `rollbackOnNonZeroExit` is true) non-zero exit code.
   */
  atomic?: boolean;
  /** Used with `atomic: true`: also rollback VFS when component exits with non-zero code. */
  rollbackOnNonZeroExit?: boolean;
  /** Extra component-specific import namespaces to merge into the WASI import object. */
  extraImports?: Record<string, unknown>;
}

export interface WasiRunStats {
  durationMs: number;
  peakOpenHandles: number;
  leakedHandlesAfterTeardown: number;
  leakedTimersAfterTeardown: number;
}

export interface WasiRunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  stdoutBytes: Uint8Array;
  stderrBytes: Uint8Array;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  stats: WasiRunStats;
}

function buildPreopenDirectories(
  vfs: Vfs,
  cwd: string,
  handleTable: HandleTable,
  devices?: VirtualDeviceRegistry,
  env?: Record<string, string>
): Array<[ManagedDescriptor, string]> {
  const flags = { read: true, write: true, mutateDirectory: true };
  if (cwd === '/') {
    return [[new ManagedDescriptor(vfs, '/', handleTable, flags), '/']];
  }

  // On wasm32-wasip3, wasi-libc strips both '/' and '.' to empty prefix "", so passing both
  // causes '.' to shadow '/'. Providing '.' for CWD relative paths plus each top-level
  // directory under '/' (plus virtual devfs roots like `/dev`) allows both relative (`a.txt`)
  // and absolute (`/work/a.txt`, `/dev/null`, `/dev/fd/63`) paths to resolve simultaneously.
  const dirs: Array<[ManagedDescriptor, string]> = [
    [new ManagedDescriptor(vfs, cwd, handleTable, flags), '.'],
  ];
  const added = new Set<string>();
  try {
    for (const entry of vfs.readdir('/')) {
      if (entry.type === 'dir') {
        const abs = `/${entry.name}`;
        if (!added.has(abs)) {
          added.add(abs);
          dirs.push([new ManagedDescriptor(vfs, abs, handleTable, flags), abs]);
        }
      }
    }
  } catch {
    // ignore if root listing is restricted by policy
  }
  const fallbackRoots = [cwd, '/usr/bin'];
  if (env?.HOME) {
    fallbackRoots.push(env.HOME);
  }
  for (const rootPath of fallbackRoots) {
    const topSegment = rootPath.split('/').filter(Boolean)[0];
    if (topSegment) {
      const topAbs = `/${topSegment}`;
      if (!added.has(topAbs)) {
        added.add(topAbs);
        dirs.push([new ManagedDescriptor(vfs, topAbs, handleTable, flags), topAbs]);
      }
    }
  }
  if (devices) {
    for (const topAbs of devices.topLevelDirs()) {
      if (!added.has(topAbs) && !handleTable.isDeviceDenied(vfs, topAbs)) {
        added.add(topAbs);
        dirs.push([
          new ManagedDescriptor(vfs, topAbs, handleTable, { read: true, write: true }, true, {
            isDir: true,
          }),
          topAbs,
        ]);
      }
    }
  }
  return dirs;
}

/**
 * Reusable core `WebAssembly.Module` loader with in-memory compilation caching.
 */
export class WasmModuleLoader {
  private readonly baseDir: string;
  private readonly cache = new Map<string, WebAssembly.Module>();

  constructor(baseDir: string) {
    this.baseDir = baseDir;
  }

  readonly getCoreModule = (filename: string): WebAssembly.Module => {
    let mod = this.cache.get(filename);
    if (!mod) {
      const bytes = fs.readFileSync(path.join(this.baseDir, filename));
      mod = new WebAssembly.Module(bytes);
      this.cache.set(filename, mod);
    }
    return mod;
  };
}

/**
 * WASI 0.3 Meta Framework Host ("Userspace Microkernel").
 * Runs any `jco`-transpiled WASI 0.3 CLI component under uniform policy,
 * HandleTable lifecycle, stream guardrails, timeout cancellation, and audit logging.
 */
export class WasiHost implements ChildRunDelegate {
  readonly rawVfs: Vfs;
  readonly vfs: Vfs;
  readonly commandBus: HostCommandBus;
  readonly ptcBus: PtcToolBus;
  readonly binaries: WasiBinaryRegistry;
  readonly devices: VirtualDeviceRegistry;
  readonly policyOptions?: PolicyVfsOptions;
  readonly deviceOptions?: DefaultDevicesOptions;
  readonly auditSink?: AuditSink;
  readonly maxOpenHandles: number;
  readonly maxOutputBytes: number;
  private readonly onAudit?: AuditSink;
  private readonly defaultMaxOpenHandles: number;
  private readonly defaultMaxOutputBytes: number;

  constructor(opts: WasiHostOptions) {
    this.rawVfs = opts.vfs;
    this.onAudit = opts.onAudit;
    this.auditSink = opts.onAudit;
    this.policyOptions = opts.policy;
    this.deviceOptions = opts.deviceOptions;
    this.defaultMaxOpenHandles = opts.maxOpenHandles ?? DEFAULT_MAX_OPEN_HANDLES;
    this.defaultMaxOutputBytes = opts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
    this.maxOpenHandles = this.defaultMaxOpenHandles;
    this.maxOutputBytes = this.defaultMaxOutputBytes;
    this.commandBus = opts.commandBus ?? new HostCommandBus({ onAudit: opts.onAudit });
    this.ptcBus = opts.ptcBus ?? new PtcToolBus({ onAudit: opts.onAudit });
    this.binaries = opts.binaries ?? new WasiBinaryRegistry();
    this.devices = opts.devices ?? createDefaultDeviceRegistry(opts.deviceOptions);

    if (opts.policy) {
      this.vfs = new PolicyVfs(opts.vfs, {
        ...opts.policy,
        onAudit: opts.policy.onAudit ?? opts.onAudit,
      });
    } else {
      this.vfs = opts.vfs;
    }
  }

  async runCliComponent(
    instantiate: JcoInstantiateFn<JcoCliComponentInstance>,
    getCoreModule: (filename: string) => WebAssembly.Module,
    opts: WasiRunOptions
  ): Promise<WasiRunResult> {
    const componentName = opts.componentName ?? opts.args[0] ?? 'wasi-component';
    const maxOutputBytes = opts.maxOutputBytes ?? this.defaultMaxOutputBytes;
    const maxOpenHandles = opts.maxOpenHandles ?? this.defaultMaxOpenHandles;
    const cwd = normalizePath(opts.cwd ?? '/');
    const startMs = performance.now();

    const abortController = new AbortController();
    const signal = abortController.signal;

    let timedOut = false;
    let externallyAborted = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const onExternalAbort = () => {
      externallyAborted = true;
      abortController.abort(opts.signal?.reason);
    };
    if (opts.signal) {
      if (opts.signal.aborted) {
        throw new HostAbortedError(opts.signal.reason);
      }
      opts.signal.addEventListener('abort', onExternalAbort, { once: true });
    }

    const stdoutSink = new HostByteSink({
      name: 'stdout',
      maxBytes: maxOutputBytes,
      onChunk: opts.onStdoutChunk,
      onAudit: this.onAudit,
      signal,
    });
    const stderrSink = new HostByteSink({
      name: 'stderr',
      maxBytes: maxOutputBytes,
      onChunk: opts.onStderrChunk,
      onAudit: this.onAudit,
      signal,
    });
    const stdinBytes =
      typeof opts.stdin === 'string'
        ? new TextEncoder().encode(opts.stdin)
        : opts.stdin instanceof Uint8Array
          ? opts.stdin
          : undefined;
    const stdinStream = createHostInputStream(stdinBytes);
    let stdinDevConsumed = false;

    const handleTable = new HandleTable({
      maxOpenHandles,
      onAudit: this.onAudit,
      signal,
      devices: this.devices,
      stdio: {
        readStdin: () =>
          (async function* () {
            if (!stdinDevConsumed && stdinBytes && stdinBytes.byteLength > 0) {
              stdinDevConsumed = true;
              yield stdinBytes;
            }
          })(),
        writeStdout: (chunk) => stdoutSink.pushBytes(chunk),
        writeStderr: (chunk) => stderrSink.pushBytes(chunk),
      },
    });
    const managedClock = createManagedMonotonicClock(signal);

    let capturedExitCode: number | null = null;
    const getCapturedExitCode = (): number | null => capturedExitCode;

    const preopenDirs = buildPreopenDirectories(this.vfs, cwd, handleTable, this.devices, opts.env);

    const atomicSnapshot = opts.atomic ? this.rawVfs.snapshot('__wasi_host_atomic') : null;
    const deadlineAtMs =
      opts.timeoutMs !== undefined && opts.timeoutMs > 0 ? Date.now() + opts.timeoutMs : undefined;
    const deadlineEnv: Record<string, string> =
      deadlineAtMs !== undefined ? { NANOCELL_DEADLINE_MS: String(deadlineAtMs) } : {};

    const processTable = new HostProcessTable({
      binaries: this.binaries,
      commandBus: this.commandBus,
      vfs: this.vfs,
      devices: this.devices,
      delegate: this,
      parentSignal: signal,
      getRemainingTimeoutMs: () =>
        deadlineAtMs !== undefined ? Math.max(1, deadlineAtMs - Date.now()) : undefined,
      beforeSpawn: () => handleTable.flushAllWrites(),
    });

    const p2Stderr = new P2OutputStream((bytes) => stderrSink.pushBytes(bytes));

    const envPairs: [string, string][] = Object.entries({
      HOME: '/',
      PWD: cwd,
      PATH: '/usr/bin:/bin',
      ...deadlineEnv,
      ...(opts.env ?? {}),
    });

    const { clocks, random } = await loadPreview3Shims();
    const imports: Record<string, unknown> = {
      'wasi:cli/environment': {
        getEnvironment: () => envPairs,
        getArguments: () => opts.args,
        getInitialCwd: () => cwd,
      },
      'wasi:cli/exit': {
        exit(status: { tag: 'ok' | 'err' }) {
          const code = status.tag === 'ok' ? 0 : 1;
          capturedExitCode = code;
          throw new HostExitSignal(code);
        },
        exitWithCode(statusCode: number) {
          capturedExitCode = statusCode;
          throw new HostExitSignal(statusCode);
        },
      },
      'wasi:cli/stdin': stdinStream,
      'wasi:cli/stdout': { writeViaStream: stdoutSink.writeViaStream },
      'wasi:cli/stderr': {
        writeViaStream: stderrSink.writeViaStream,
        getStderr: () => p2Stderr,
      },
      'wasi:cli/terminal-input': { TerminalInput: DummyTerminalInput },
      'wasi:cli/terminal-output': { TerminalOutput: DummyTerminalOutput },
      'wasi:cli/terminal-stdin': { getTerminalStdin: () => undefined },
      'wasi:cli/terminal-stdout': { getTerminalStdout: () => undefined },
      'wasi:cli/terminal-stderr': { getTerminalStderr: () => undefined },
      'wasi:clocks/monotonic-clock': managedClock,
      'wasi:clocks/system-clock': clocks.systemClock,
      'wasi:filesystem/preopens': {
        getDirectories: () => preopenDirs,
      },
      'wasi:filesystem/types': {
        Descriptor: ManagedDescriptor,
      },
      'wasi:io/error': { Error: P2IoError },
      'wasi:io/streams': { OutputStream: P2OutputStream },
      'wasi:random/insecure-seed': random.insecureSeed,
      'wasi:random/random': random.random,
      'nanocell:host/process': processTable.toWasiImport(),
      ...(opts.extraImports ?? {}),
    };

    this.onAudit?.({ ts: Date.now(), kind: 'exec.start', component: componentName, args: opts.args });

    let instance: JcoCliComponentInstance | null = null;
    let runError: unknown = null;
    try {
      instance = await instantiate(getCoreModule, imports);

      const stopInstance = () => {
        try {
          instance?._util?.stop();
        } catch {
          // ignore trap/disposal errors
        }
      };

      const abortPromise = new Promise<never>((_, reject) => {
        if (opts.timeoutMs !== undefined && opts.timeoutMs > 0) {
          timer = setTimeout(() => {
            timedOut = true;
            abortController.abort(new HostTimeoutError(opts.timeoutMs!));
            stopInstance();
            this.onAudit?.({
              ts: Date.now(),
              kind: 'exec.timeout',
              component: componentName,
              timeoutMs: opts.timeoutMs!,
            });
            reject(new HostTimeoutError(opts.timeoutMs!));
          }, opts.timeoutMs);
        }
        signal.addEventListener(
          'abort',
          () => {
            if (externallyAborted) {
              stopInstance();
              this.onAudit?.({ ts: Date.now(), kind: 'exec.abort', component: componentName });
              reject(new HostAbortedError(opts.signal?.reason));
            }
          },
          { once: true }
        );
      });

      const runPromise = instance.run.run().catch((err) => {
        if (err instanceof HostExitSignal) {
          capturedExitCode = err.exitCode;
          return;
        }
        if (isWasiRunErrUnit(err)) {
          capturedExitCode = capturedExitCode ?? 1;
          return;
        }
        if (capturedExitCode !== null || timedOut || externallyAborted) {
          return;
        }
        throw err;
      });

      await Promise.race([runPromise, abortPromise]);
    } catch (err) {
      runError = err;
      throw err;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      opts.signal?.removeEventListener('abort', onExternalAbort);

      const forceAbort = timedOut || externallyAborted;
      await processTable.disposeAll();
      managedClock.dispose();
      try {
        instance?._util?.stop();
      } catch {
        // ignore disposal errors on exited instance
      }
      if (forceAbort) {
        stdoutSink.abort();
        stderrSink.abort();
      }
      await Promise.allSettled([
        handleTable.disposeAll(forceAbort),
        stdoutSink.drain(),
        stderrSink.drain(),
      ]);

      if (atomicSnapshot) {
        const exitCodeSoFar = getCapturedExitCode() ?? 0;
        const cooperativeTimeout =
          exitCodeSoFar === 124 && opts.timeoutMs !== undefined && opts.timeoutMs > 0;
        const shouldRollback =
          runError !== null ||
          timedOut ||
          cooperativeTimeout ||
          externallyAborted ||
          (Boolean(opts.rollbackOnNonZeroExit) && exitCodeSoFar !== 0);
        if (shouldRollback) {
          this.rawVfs.rollback(atomicSnapshot.id);
        }
        try {
          this.rawVfs.deleteSnapshot(atomicSnapshot.id);
        } catch {
          // ignore if snapshot was already removed
        }
      }
    }

    const exitCode = getCapturedExitCode() ?? 0;
    if (exitCode === 124 && opts.timeoutMs !== undefined && opts.timeoutMs > 0) {
      // Cooperative guest deadline guard (e.g. brush `NANOCELL_DEADLINE_MS`)
      this.onAudit?.({
        ts: Date.now(),
        kind: 'exec.timeout',
        component: componentName,
        timeoutMs: opts.timeoutMs,
      });
      throw new HostTimeoutError(opts.timeoutMs);
    }
    const durationMs = performance.now() - startMs;
    this.onAudit?.({
      ts: Date.now(),
      kind: 'exec.end',
      component: componentName,
      exitCode,
      durationMs,
    });

    return {
      exitCode,
      stdout: stdoutSink.getText(),
      stderr: stderrSink.getText(),
      stdoutBytes: stdoutSink.getBytes(),
      stderrBytes: stderrSink.getBytes(),
      stdoutTruncated: stdoutSink.truncated,
      stderrTruncated: stderrSink.truncated,
      stats: {
        durationMs,
        peakOpenHandles: handleTable.peakHandleCount,
        leakedHandlesAfterTeardown: handleTable.activeHandleCount,
        leakedTimersAfterTeardown: managedClock.activeTimerCount,
      },
    };
  }

  /**
   * Execute a spawned child WASI 0.3 CLI component sharing this host's VFS & PolicyVfs,
   * wired directly to streaming `AsyncByteQueue` stdio pipes and parent cancellation.
   */
  async runChildComponent(
    instantiate: JcoInstantiateFn<JcoCliComponentInstance>,
    getCoreModule: (filename: string) => WebAssembly.Module,
    opts: {
      componentName: string;
      args: string[];
      env: Record<string, string>;
      cwd: string;
      devices?: VirtualDeviceRegistry;
      stdinQueue: AsyncByteQueue;
      stdoutSink: QueuedByteSink;
      stderrSink: QueuedByteSink;
      signal: AbortSignal;
      timeoutMs?: number;
    }
  ): Promise<number> {
    if (opts.signal.aborted) return 130;
    const cwd = normalizePath(opts.cwd || '/');
    const activeDevices = opts.devices ?? this.devices;
    const handleTable = new HandleTable({
      maxOpenHandles: this.defaultMaxOpenHandles,
      onAudit: this.onAudit,
      signal: opts.signal,
      devices: activeDevices,
      stdio: {
        readStdin: () =>
          (async function* () {
            while (!opts.signal.aborted) {
              const chunk = await opts.stdinQueue.pull();
              if (chunk === null) break;
              if (chunk.byteLength > 0) yield chunk;
            }
          })(),
        writeStdout: (chunk) => opts.stdoutSink.pushBytes(chunk),
        writeStderr: (chunk) => opts.stderrSink.pushBytes(chunk),
      },
    });
    const managedClock = createManagedMonotonicClock(opts.signal);
    const stdinStream = createHostInputStream(opts.stdinQueue);
    const p2Stderr = new P2OutputStream((bytes) => opts.stderrSink.pushBytes(bytes));

    const preopenDirs = buildPreopenDirectories(this.vfs, cwd, handleTable, activeDevices, opts.env);

    let capturedExitCode: number | null = null;
    const envPairs: [string, string][] = Object.entries({
      HOME: '/',
      PWD: cwd,
      PATH: '/usr/bin:/bin',
      ...opts.env,
    });

    const { clocks, random } = await loadPreview3Shims();
    const imports: Record<string, unknown> = {
      'wasi:cli/environment': {
        getEnvironment: () => envPairs,
        getArguments: () => opts.args,
        getInitialCwd: () => cwd,
      },
      'wasi:cli/exit': {
        exit(status: { tag: 'ok' | 'err' }) {
          const code = status.tag === 'ok' ? 0 : 1;
          capturedExitCode = code;
          throw new HostExitSignal(code);
        },
        exitWithCode(statusCode: number) {
          capturedExitCode = statusCode;
          throw new HostExitSignal(statusCode);
        },
      },
      'wasi:cli/stdin': stdinStream,
      'wasi:cli/stdout': { writeViaStream: opts.stdoutSink.writeViaStream },
      'wasi:cli/stderr': {
        writeViaStream: opts.stderrSink.writeViaStream,
        getStderr: () => p2Stderr,
      },
      'wasi:cli/terminal-input': { TerminalInput: DummyTerminalInput },
      'wasi:cli/terminal-output': { TerminalOutput: DummyTerminalOutput },
      'wasi:cli/terminal-stdin': { getTerminalStdin: () => undefined },
      'wasi:cli/terminal-stdout': { getTerminalStdout: () => undefined },
      'wasi:cli/terminal-stderr': { getTerminalStderr: () => undefined },
      'wasi:clocks/monotonic-clock': managedClock,
      'wasi:clocks/system-clock': clocks.systemClock,
      'wasi:filesystem/preopens': {
        getDirectories: () => preopenDirs,
      },
      'wasi:filesystem/types': {
        Descriptor: ManagedDescriptor,
      },
      'wasi:io/error': { Error: P2IoError },
      'wasi:io/streams': { OutputStream: P2OutputStream },
      'wasi:random/insecure-seed': random.insecureSeed,
      'wasi:random/random': random.random,
    };

    let instance: JcoCliComponentInstance | null = null;
    const stopInstance = () => {
      try {
        instance?._util?.stop();
      } catch {
        // ignore disposal errors
      }
    };

    const onAbort = () => {
      stopInstance();
      managedClock.dispose();
      opts.stdoutSink.abort();
      opts.stderrSink.abort();
    };
    opts.signal.addEventListener('abort', onAbort, { once: true });

    try {
      instance = await instantiate(getCoreModule, imports);
      if (opts.signal.aborted) {
        stopInstance();
        return 130;
      }

      const abortPromise = new Promise<void>((resolve) => {
        if (opts.signal.aborted) {
          resolve();
        } else {
          opts.signal.addEventListener('abort', () => resolve(), { once: true });
        }
      });

      const runPromise = instance.run.run().catch((err) => {
        if (err instanceof HostExitSignal) {
          capturedExitCode = err.exitCode;
          return;
        }
        if (isWasiRunErrUnit(err)) {
          capturedExitCode = capturedExitCode ?? 1;
          return;
        }
        if (capturedExitCode !== null || opts.signal.aborted) {
          return;
        }
        throw err;
      });

      await Promise.race([runPromise, abortPromise]);
      return opts.signal.aborted ? (capturedExitCode ?? 130) : (capturedExitCode ?? 0);
    } finally {
      opts.signal.removeEventListener('abort', onAbort);
      managedClock.dispose();
      stopInstance();
      const forceAbort = opts.signal.aborted;
      if (forceAbort) {
        opts.stdoutSink.abort();
        opts.stderrSink.abort();
      }
      await Promise.allSettled([
        handleTable.disposeAll(forceAbort),
        opts.stdoutSink.drain(),
        opts.stderrSink.drain(),
      ]);
    }
  }
}

export function createWasiHost(opts: WasiHostOptions): WasiHost {
  return new WasiHost(opts);
}
