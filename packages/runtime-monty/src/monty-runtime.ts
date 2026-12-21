import { performance } from 'node:perf_hooks';
import {
  NativeVfsAdapter,
  createJsVfsBridge,
  loadNativeBinding,
  type JsPtcToolRequest,
  type JsPtcToolResponse,
  type JsPtcToolSpec,
  type NativeVfsHandle,
} from '@nanocell/native';
import { normalizePath, type Vfs } from '@nanocell/vfs';
import {
  HostAbortedError,
  HostTimeoutError,
  PtcToolBus,
  WasiHost,
  type AuditSink,
  type PtcToolSpec,
  type WasiHostOptions,
} from '@nanocell/wasi-host';

function toJsPtcSpecs(specs: readonly PtcToolSpec[]): JsPtcToolSpec[] {
  return specs.map((s) => ({
    name: s.name,
    namespace: s.namespace,
    namespaceDescription: s.namespaceDescription,
    description: s.description,
    parametersSchemaJson: s.parameters ? JSON.stringify(s.parameters) : undefined,
    outputSchemaJson: s.outputSchema ? JSON.stringify(s.outputSchema) : undefined,
    returnsBinary: s.returnsBinary,
    maxBinaryInputBytes: s.maxBinaryInputBytes,
    preset: s.preset,
  }));
}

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
  /** Allow outbound HTTP/HTTPS requests (`requests` / `urllib3` / `urllib.request`). Ignored when `networkPolicy` is set. Default: `true`. */
  allowNetwork?: boolean;
  /** Optional granular `NetworkPolicy` (CIDR/domain allow & deny, private IP blocking, HTTP proxy). */
  networkPolicy?: Record<string, unknown>;
  /** Optional per-execution `PtcToolBus` overriding `this.host.ptcBus` for isolated runs. */
  ptcBus?: PtcToolBus;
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
 * - Bridges `PtcToolBus` via `await ptc.<tool>(**kwargs)`, `ptc.list()`, `await ptc.call(...)`,
 *   `await <tool>(**kwargs)`, `ptc_list()`, and `await ptc_call(...)`.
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

    const activePtcBus = opts.ptcBus ?? this.host.ptcBus;
    const ptcHandler = async (req: JsPtcToolRequest): Promise<JsPtcToolResponse | null> => {
      let args: Record<string, unknown> = {};
      if (req.argsJson) {
        try {
          const parsed = JSON.parse(req.argsJson) as unknown;
          if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
            args = parsed as Record<string, unknown>;
          }
        } catch (err) {
          return {
            ok: false,
            error: `Invalid PTC args JSON: ${err instanceof Error ? err.message : String(err)}`,
          };
        }
      }
      const res = await activePtcBus.dispatch({
        tool: req.tool,
        namespace: req.namespace,
        name: req.name,
        args,
        binaryInput: req.binaryInput,
        cwd: req.cwd,
        signal: opts.signal,
      });
      if (!res) return null;
      if (!res.ok) {
        return { ok: false, error: res.error };
      }
      if (res.kind === 'binary') {
        return {
          ok: true,
          kind: 'binary',
          binary: Buffer.from(res.binary),
          mediaType: res.mediaType,
        };
      }
      if (res.kind === 'text') {
        return {
          ok: true,
          kind: 'text',
          text: res.text,
        };
      }
      return {
        ok: true,
        kind: 'json',
        dataJson: JSON.stringify(res.data ?? null),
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
          ptcToolNames: activePtcBus.list(),
          ptcSpecs: toJsPtcSpecs(activePtcBus.listSpecs()),
          ptcUsageJson: activePtcBus.getUsageJson(),
          timeoutMs: opts.timeoutMs,
          memoryLimitBytes,
          maxRecursionDepth,
          maxOutputBytes,
          allowNetwork: opts.allowNetwork,
          networkPolicyJson: opts.networkPolicy ? JSON.stringify(opts.networkPolicy) : undefined,
          onStdoutChunk: opts.onStdoutChunk ? (chunk) => opts.onStdoutChunk!(chunk) : undefined,
          onStderrChunk: opts.onStderrChunk ? (chunk) => opts.onStderrChunk!(chunk) : undefined,
          ptcHandler,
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
