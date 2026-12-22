import { execNativeQuickJs, type NativeVfsAdapter } from '@nanocell/native';
import type { Vfs } from '@nanocell/vfs';
import {
  PtcToolBus,
  WasiHost,
  type AuditSink,
  type WasiHostOptions,
} from '@nanocell/wasi-host';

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
  /** Optional structured Core Sandbox -> OS Sandbox escalation hint emitted by Rust QuickJS. */
  escalationHint?: string;
}

/**
 * Compatibility facade over Rust `nanocell-core` QuickJS-NG execution (`@nanocell/native`).
 * Shares `@nanocell/vfs`, `PolicyVfs`, `PtcToolBus`, and `AuditSink` with `@nanocell/core`.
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
    return execNativeQuickJs(this.host, code, {
      ...opts,
      nativeVfs: this.nativeVfs,
      onAudit: this.onAudit,
    });
  }
}
