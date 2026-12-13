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

const DEFAULT_MEMORY_LIMIT_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_STACK_BYTES = 512 * 1024;
const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
const textDecoder = new TextDecoder();

export interface QuickJsRuntimeOptions extends Omit<WasiHostOptions, 'vfs'> {
  /**
   * Optional Rust-resident `NativeVfsAdapter` (including `PolicyVfs`-wrapped native VFS)
   * for zero-copy in-Rust filesystem access from native QuickJS-NG.
   */
  nativeVfs?: NativeVfsAdapter;
}

export interface QuickJsExecOptions {
  /** Treat input as TypeScript (strips types via Node.js native `stripTypeScriptTypes`) or JS. Default: `'ts'`. */
  language?: 'ts' | 'js';
  /** Environment variables exposed as `env` global. */
  env?: Record<string, string>;
  /** Working directory for relative `fs.*` calls. Default: `'/'`. */
  cwd?: string;
  /** Optional stdin payload exposed as `stdin` string global (used by shell `node`/`qjs` trigger). */
  stdin?: Uint8Array | string;
  /** Optional CLI argv exposed as `argv` string[] global (used by shell `node`/`qjs` trigger). */
  argv?: string[];
  /** Wall-clock execution timeout in ms (enforced natively via QuickJS `set_interrupt_handler`). */
  timeoutMs?: number;
  /** External AbortSignal for cancellation. */
  signal?: AbortSignal;
  /** QuickJS runtime memory limit in bytes. Default: 16 MiB. */
  memoryLimitBytes?: number;
  /** QuickJS stack limit in bytes. Default: 512 KiB. */
  maxStackSizeBytes?: number;
  /** Max stdout/stderr bytes captured before UTF-8 safe truncation. Default: 256 KiB. */
  maxOutputBytes?: number;
  /** Optional live streaming stdout callback. */
  onStdoutChunk?: (chunk: Uint8Array) => void;
  /** Optional live streaming stderr callback. */
  onStderrChunk?: (chunk: Uint8Array) => void;
  /** Snapshot VFS before execution and rollback on timeout, abort, OOM, or guest error. */
  atomic?: boolean;
  /** Also rollback VFS on non-zero guest error when `atomic: true`. Default: `true`. */
  rollbackOnError?: boolean;
  /** Optional filename shown in stack traces. Default: `'agent-tool.ts'`. */
  filename?: string;
}

export interface QuickJsExecResult {
  /** 0 on success, 1 on guest runtime/syntax/OOM error. */
  exitCode: number;
  /** Return value of the script (JSON-compatible JS value returned from QuickJS). */
  value: unknown;
  /** Guest error message if execution threw (undefined on success). */
  error?: string;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  durationMs: number;
}

function wrapSourceCode(code: string): string {
  // Wrap in an async IIFE before Oxc TS type stripping so top-level `return` and `await`
  // are valid TypeScript/JavaScript syntax.
  return `(async () => {\n${code}\n})()`;
}

/**
 * L1 Sandbox Runtime powered by native QuickJS-NG (`rquickjs`) inside `@nanocell/native`.
 * Shares the exact same `@nanocell/vfs`, `PolicyVfs`, `HostCommandBus`, and `AuditSink`
 * as L2 (`@nanocell/runtime-brush`) and L3 (`@nanocell/runtime-wasm-os`), with native
 * instruction-level CPU preemption, hard memory caps, and minimal Physical Footprint.
 */
export class QuickJsRuntime {
  readonly host: WasiHost;
  private readonly onAudit?: AuditSink;
  private readonly nativeVfs?: NativeVfsAdapter;

  constructor(vfsOrHost: Vfs | WasiHost, hostOpts?: QuickJsRuntimeOptions) {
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

  async exec(code: string, opts: QuickJsExecOptions = {}): Promise<QuickJsExecResult> {
    const startMs = performance.now();
    const cwd = normalizePath(opts.cwd ?? '/');
    const language = opts.language ?? 'ts';
    const filename = opts.filename ?? (language === 'ts' ? 'agent-tool.ts' : 'agent-tool.js');
    const maxOutputBytes = opts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
    const memoryLimitBytes = opts.memoryLimitBytes ?? DEFAULT_MEMORY_LIMIT_BYTES;
    const maxStackSizeBytes = opts.maxStackSizeBytes ?? DEFAULT_MAX_STACK_BYTES;

    if (opts.signal?.aborted) {
      throw new HostAbortedError(opts.signal.reason);
    }

    const atomicSnapshot = opts.atomic ? this.host.rawVfs.snapshot('__quickjs_atomic') : null;
    this.onAudit?.({ ts: Date.now(), kind: 'exec.start', component: 'quickjs', args: [filename] });

    let shouldRollback = false;
    const wrapped = wrapSourceCode(code);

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

    try {
      const raw = await binding.execQuickjs(
        wrapped,
        {
          language,
          cwd,
          filename,
          env: opts.env,
          stdin: stdinText,
          argv: opts.argv ?? [filename],
          toolNames: this.host.commandBus.list(),
          timeoutMs: opts.timeoutMs,
          memoryLimitBytes,
          maxStackSizeBytes,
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
        this.onAudit?.({ ts: Date.now(), kind: 'exec.abort', component: 'quickjs' });
        throw new HostAbortedError(opts.signal?.reason);
      }

      if (raw.timedOut) {
        shouldRollback = true;
        const ms = opts.timeoutMs ?? 0;
        this.onAudit?.({
          ts: Date.now(),
          kind: 'exec.timeout',
          component: 'quickjs',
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
        component: 'quickjs',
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
}
