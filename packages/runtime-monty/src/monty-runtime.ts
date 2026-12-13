import { performance } from 'node:perf_hooks';
import {
  NativeVfsAdapter,
  createJsVfsBridge,
  loadNativeBinding,
  type JsHostCommandResponse,
  type NativeVfsHandle,
} from '@nanocell/native';
import { normalizePath, type Vfs } from '@nanocell/vfs';
import {
  HostAbortedError,
  HostTimeoutError,
  WasiHost,
  type AuditSink,
  type WasiHostOptions,
} from '@nanocell/wasi-host';

const DEFAULT_MEMORY_LIMIT_BYTES = 32 * 1024 * 1024;
const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
const DEFAULT_MAX_RECURSION_DEPTH = 500;
const textDecoder = new TextDecoder();

export interface MontyRuntimeOptions extends Omit<WasiHostOptions, 'vfs'> {
  /**
   * Optional Rust-resident `NativeVfsAdapter` (including `PolicyVfs`-wrapped native VFS)
   * for zero-copy in-Rust filesystem access from native Monty.
   */
  nativeVfs?: NativeVfsAdapter;
}

export interface MontyExecOptions {
  /** Working directory for relative `Path` / `open()` operations. Default: `'/'`. */
  cwd?: string;
  /** Environment variables exposed via `os.getenv` / `os.environ`. */
  env?: Record<string, string>;
  /** Extra Python global variables bound before snippet execution. */
  inputs?: Record<string, unknown>;
  /** Optional stdin payload exposed as `stdin_text` global when invoked via shell `python3`. */
  stdin?: Uint8Array | string;
  /** Optional CLI argv exposed as `argv` global when invoked via shell `python3`. */
  argv?: string[];
  /** Wall-clock execution timeout in milliseconds (enforced natively by Monty ResourceLimits). */
  timeoutMs?: number;
  /** External AbortSignal for cancellation. */
  signal?: AbortSignal;
  /** Memory limit in bytes inside the Monty sandbox. Default: 32 MiB. */
  memoryLimitBytes?: number;
  /** Max Python recursion depth. Default: 500. */
  maxRecursionDepth?: number;
  /** Max stdout/stderr bytes captured before UTF-8 safe truncation. Default: 256 KiB. */
  maxOutputBytes?: number;
  /** Live streaming stdout callback. */
  onStdoutChunk?: (chunk: Uint8Array) => void;
  /** Live streaming stderr callback. */
  onStderrChunk?: (chunk: Uint8Array) => void;
  /** Snapshot VFS before execution and rollback on timeout, abort, OOM, or guest error. */
  atomic?: boolean;
  /** Also rollback VFS on Python exception when `atomic: true`. Default: `true`. */
  rollbackOnError?: boolean;
  /** Script filename shown in Python tracebacks. Default: `'main.py'`. */
  scriptName?: string;
}

export interface MontyExecResult {
  /** 0 on success, 1 on Python syntax/runtime/OOM error. */
  exitCode: number;
  /** Value of the trailing Python expression (if any). */
  value: unknown;
  /** Python error message if execution raised (undefined on success). */
  error?: string;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  durationMs: number;
}

/**
 * L1 Python Sandbox Runtime powered by in-process native Rust `monty` inside `@nanocell/native`.
 *
 * - Zero OS subprocesses, zero IPC, direct `NativeVfs` access, sub-millisecond execution.
 * - Zero direct host filesystem/network/env access: all `Path`/`open()`/`os.getenv`
 *   calls are mediated through `@nanocell/vfs` + `PolicyVfs`.
 * - Bridges `HostCommandBus` via `await call_tool(name, args?, stdin?)` and `list_tools()`.
 */
export class MontyRuntime {
  readonly host: WasiHost;
  private readonly onAudit?: AuditSink;
  private readonly nativeVfs?: NativeVfsAdapter;

  constructor(vfsOrHost: Vfs | WasiHost, hostOpts?: MontyRuntimeOptions) {
    this.host =
      vfsOrHost instanceof WasiHost
        ? vfsOrHost
        : new WasiHost({ vfs: vfsOrHost, ...(hostOpts ?? {}) });
    this.onAudit = hostOpts?.onAudit;
    this.nativeVfs = hostOpts?.nativeVfs;
  }

  private resolveNativeVfsHandle(): NativeVfsHandle | undefined {
    if (this.nativeVfs) {
      return this.nativeVfs.native;
    }
    if (this.host.vfs instanceof NativeVfsAdapter) {
      return this.host.vfs.native;
    }
    return undefined;
  }

  async exec(code: string, opts: MontyExecOptions = {}): Promise<MontyExecResult> {
    const startMs = performance.now();
    const cwd = normalizePath(opts.cwd ?? '/');
    const scriptName = opts.scriptName ?? 'main.py';
    const maxOutputBytes = opts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
    const memoryLimitBytes = opts.memoryLimitBytes ?? DEFAULT_MEMORY_LIMIT_BYTES;
    const maxRecursionDepth = opts.maxRecursionDepth ?? DEFAULT_MAX_RECURSION_DEPTH;

    if (opts.signal?.aborted) {
      throw new HostAbortedError(opts.signal.reason);
    }

    const atomicSnapshot = opts.atomic ? this.host.rawVfs.snapshot('__monty_atomic') : null;
    this.onAudit?.({ ts: Date.now(), kind: 'exec.start', component: 'monty', args: [scriptName] });

    const binding = loadNativeBinding();
    const abortHandle = opts.signal ? new binding.NativeL1AbortHandle() : undefined;
    const onAbort = () => {
      abortHandle?.abort();
    };
    opts.signal?.addEventListener('abort', onAbort, { once: true });

    const nativeHandle = this.resolveNativeVfsHandle();
    const vfsBridge = nativeHandle ? undefined : createJsVfsBridge(this.host.vfs);

    const stdinText =
      opts.stdin === undefined
        ? ''
        : typeof opts.stdin === 'string'
          ? opts.stdin
          : textDecoder.decode(opts.stdin);

    const hostHandler = async (req: {
      command: string;
      args: string[];
      env: Record<string, string>;
      cwd: string;
      stdin: Buffer;
    }): Promise<JsHostCommandResponse | null> => {
      const res = await this.host.commandBus.dispatch({
        command: req.command,
        args: req.args,
        env: req.env,
        cwd: req.cwd,
        stdin: req.stdin,
      });
      if (!res) return null;
      return {
        exitCode: res.exitCode,
        stdout:
          res.stdout === undefined
            ? undefined
            : typeof res.stdout === 'string'
              ? res.stdout
              : Buffer.from(res.stdout),
        stderr:
          res.stderr === undefined
            ? undefined
            : typeof res.stderr === 'string'
              ? res.stderr
              : Buffer.from(res.stderr),
      };
    };

    let shouldRollback = false;

    try {
      const raw = await binding.execMonty(
        code,
        {
          cwd,
          scriptName,
          env: opts.env,
          stdin: stdinText,
          argv: opts.argv ?? [scriptName],
          inputsJson: opts.inputs ? JSON.stringify(opts.inputs) : undefined,
          toolNames: this.host.commandBus.list(),
          timeoutMs: opts.timeoutMs,
          memoryLimitBytes,
          maxRecursionDepth,
          maxOutputBytes,
          onStdoutChunk: opts.onStdoutChunk ? (chunk) => opts.onStdoutChunk!(chunk) : undefined,
          onStderrChunk: opts.onStderrChunk ? (chunk) => opts.onStderrChunk!(chunk) : undefined,
          hostHandler,
          vfsBridge,
        },
        nativeHandle,
        abortHandle
      );

      if (raw.aborted || opts.signal?.aborted) {
        shouldRollback = true;
        this.onAudit?.({ ts: Date.now(), kind: 'exec.abort', component: 'monty' });
        throw new HostAbortedError(opts.signal?.reason);
      }

      if (raw.timedOut) {
        shouldRollback = true;
        const ms = opts.timeoutMs ?? 0;
        this.onAudit?.({
          ts: Date.now(),
          kind: 'exec.timeout',
          component: 'monty',
          timeoutMs: ms,
        });
        throw new HostTimeoutError(ms);
      }

      if (raw.exitCode !== 0 && opts.rollbackOnError !== false) {
        shouldRollback = true;
      }

      const value = raw.valueJson !== undefined ? JSON.parse(raw.valueJson) : undefined;
      const durationMs = performance.now() - startMs;
      this.onAudit?.({
        ts: Date.now(),
        kind: 'exec.end',
        component: 'monty',
        exitCode: raw.exitCode,
        durationMs,
      });

      return {
        exitCode: raw.exitCode,
        value,
        error: raw.error,
        stdout: raw.stdout,
        stderr: raw.stderr,
        stdoutTruncated: raw.stdoutTruncated,
        stderrTruncated: raw.stderrTruncated,
        durationMs,
      };
    } catch (err) {
      shouldRollback = true;
      throw err;
    } finally {
      opts.signal?.removeEventListener('abort', onAbort);
      if (atomicSnapshot) {
        if (shouldRollback) {
          this.host.rawVfs.rollback(atomicSnapshot.id);
        }
        try {
          this.host.rawVfs.deleteSnapshot(atomicSnapshot.id);
        } catch {
          // ignore
        }
      }
    }
  }

  async close(): Promise<void> {
    // In-process native Monty holds no background worker subprocesses.
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
