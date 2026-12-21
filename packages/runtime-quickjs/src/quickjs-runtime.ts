import { executeNativeL1, type NativeVfsAdapter } from '@nanocell/native';
import { normalizePath, type Vfs } from '@nanocell/vfs';
import {
  PtcToolBus,
  WasiHost,
  type AuditSink,
  type WasiHostOptions,
} from '@nanocell/wasi-host';

const DEFAULT_MEMORY_LIMIT_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_STACK_BYTES = 512 * 1024;
const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;

export interface QuickJsRuntimeOptions extends Omit<WasiHostOptions, 'vfs'> {
  /**
   * Optional Rust-resident `NativeVfsAdapter` (including `PolicyVfs`-wrapped native VFS)
   * for zero-copy in-Rust filesystem access from native QuickJS-NG.
   */
  nativeVfs?: NativeVfsAdapter;
}

export interface QuickJsExecOptions {
  /** Treat input as TypeScript (strips types via Oxc) or JS. Default: `'ts'`. */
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
  /** Allow outbound HTTP/HTTPS requests (`fetch` / `axios`). Ignored when `networkPolicy` is set. Default: `true`. */
  allowNetwork?: boolean;
  /** Optional granular `NetworkPolicy` (CIDR/domain allow & deny, private IP blocking, HTTP proxy). */
  networkPolicy?: Record<string, unknown>;
  /** Optional per-execution `PtcToolBus` overriding `this.host.ptcBus` for isolated runs. */
  ptcBus?: PtcToolBus;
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
  /** Optional structured L1 -> L3 escalation hint emitted by Rust QuickJS. */
  escalationHint?: string;
}

/**
 * L1 Sandbox Runtime powered by native QuickJS-NG (`rquickjs`) inside `@nanocell/native`.
 * Shares `@nanocell/vfs`, `PolicyVfs`, `PtcToolBus`, and `AuditSink` with `@nanocell/core`,
 * with native instruction-level CPU preemption, hard memory caps, and minimal Physical Footprint.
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

  async exec(code: string, opts: QuickJsExecOptions = {}): Promise<QuickJsExecResult> {
    const cwd = normalizePath(opts.cwd ?? '/');
    const language = opts.language ?? 'ts';
    const filename = opts.filename ?? (language === 'ts' ? 'agent-tool.ts' : 'agent-tool.js');
    const maxOutputBytes = opts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
    const memoryLimitBytes = opts.memoryLimitBytes ?? DEFAULT_MEMORY_LIMIT_BYTES;
    const maxStackSizeBytes = opts.maxStackSizeBytes ?? DEFAULT_MAX_STACK_BYTES;

    return executeNativeL1({
      component: 'quickjs',
      auditArg: filename,
      snapshotLabel: '__quickjs_atomic',
      host: this.host,
      nativeVfs: this.nativeVfs,
      onAudit: this.onAudit,
      ptcBus: opts.ptcBus,
      stdin: opts.stdin,
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
      atomic: opts.atomic,
      rollbackOnError: opts.rollbackOnError,
      invoke: (ctx) =>
        ctx.binding.execQuickjs(
          code,
          {
            language,
            cwd,
            filename,
            env: opts.env,
            stdin: ctx.stdinText,
            argv: opts.argv ?? [filename],
            ptcToolNames: ctx.ptcToolNames,
            ptcSpecs: ctx.ptcSpecs,
            ptcUsageJson: ctx.ptcUsageJson,
            timeoutMs: opts.timeoutMs,
            memoryLimitBytes,
            maxStackSizeBytes,
            maxOutputBytes,
            allowNetwork: opts.allowNetwork,
            networkPolicyJson: opts.networkPolicy ? JSON.stringify(opts.networkPolicy) : undefined,
            wrapAsyncIife: true,
            onStdoutChunk: opts.onStdoutChunk ? (chunk) => opts.onStdoutChunk!(chunk) : undefined,
            onStderrChunk: opts.onStderrChunk ? (chunk) => opts.onStderrChunk!(chunk) : undefined,
            ptcHandler: ctx.ptcHandler,
            vfsBridge: ctx.vfsBridge,
          },
          ctx.nativeHandle,
          ctx.abortHandle,
          ctx.nativePtc
        ),
    });
  }
}
