import { execNativeMonty, type NativeVfsAdapter } from '@nanocell/native';
import type { Vfs } from '@nanocell/vfs';
import {
  PtcToolBus,
  WasiHost,
  type AuditSink,
  type WasiHostOptions,
} from '@nanocell/wasi-host';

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
  /** Optional structured Core Sandbox -> OS Sandbox escalation hint emitted by Rust Monty. */
  escalationHint?: string;
}

/**
 * Compatibility facade over Rust `nanocell-core` Monty Python execution (`@nanocell/native`).
 * Shares `@nanocell/vfs`, `PolicyVfs`, `PtcToolBus`, and `AuditSink` with `@nanocell/core`.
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

  async exec(code: string, opts: MontyExecOptions = {}): Promise<MontyExecResult> {
    return execNativeMonty(this.host, code, {
      ...opts,
      nativeVfs: this.nativeVfs,
      onAudit: this.onAudit,
    });
  }

  async close(): Promise<void> {
    // In-process native Monty holds no background worker subprocesses.
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
