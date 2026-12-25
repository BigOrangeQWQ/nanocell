import { WASM_DIR } from '@nanocell/toolbox';
import { VfsError } from '@nanocell/vfs';
import {
  HostAbortedError,
  HostTimeoutError,
  type AuditSink,
  type HostCommandBus,
  type PtcToolBus,
  type VirtualDeviceInstance,
  type VirtualDeviceIoContext,
  type VirtualDeviceSpec,
  type WasiHost,
} from '@nanocell/wasi-host';
import {
  loadNativeBinding,
  type JsAotLoadStats,
  type JsDeviceCallRequest,
  type JsDeviceCallResponse,
  type JsEngineOptions,
  type JsExecOptions,
  type JsExecStats,
  type JsHostCommandRequest,
  type JsHostCommandResponse,
  type JsRegisterWasmOptions,
  type JsToolboxMetadata,
  type NativeDeviceRegistryHandle,
  type NativeEngineHandle,
  type NativePtcRegistryHandle,
} from './binding.js';
import {
  createNativePtcHandler,
  execNativeMonty,
  execNativeQuickJs,
  type NativeMontyRunOptions,
  type NativeQuickJsRunOptions,
  type NativeScriptExecResult,
} from './in-process-bridge.js';
import type { NativeVfsAdapter } from './native-vfs.js';

const textDecoder = new TextDecoder();

export interface NativeBashExecOptions {
  /** Positional parameters (`$1`, `$2`, `$@`, `$#`) for the script. */
  args?: readonly string[];
  cwd?: string;
  env?: Record<string, string>;
  stdin?: Uint8Array | string;
  timeoutMs?: number;
  signal?: AbortSignal;
  maxOutputBytes?: number;
  maxOpenHandles?: number;
  memoryLimitBytes?: number;
  atomic?: boolean;
  rollbackOnNonZeroExit?: boolean;
  allowNetwork?: boolean;
  networkPolicyJson?: string;
  disabledNativeCommands?: string[];
  onStdoutChunk?: (chunk: Uint8Array) => void;
  onStderrChunk?: (chunk: Uint8Array) => void;
  onAudit?: AuditSink;
  commandBus?: HostCommandBus;
  ptcBus?: PtcToolBus;
  ptcToolsDisplayDir?: string;
  devices?: NativeDeviceRegistryAdapter;
}

export interface NativeBashExecResult {
  exitCode: number;
  /** Lazily decoded UTF-8 string view over `stdoutBytes` (0 extra decode if untouched). */
  readonly stdout: string;
  /** Lazily decoded UTF-8 string view over `stderrBytes` (0 extra decode if untouched). */
  readonly stderr: string;
  /** Zero-copy V8 external Buffer transferred directly from Rust (`0 memcpy`). */
  readonly stdoutBytes: Buffer;
  /** Zero-copy V8 external Buffer transferred directly from Rust (`0 memcpy`). */
  readonly stderrBytes: Buffer;
  readonly stdoutTruncated: boolean;
  readonly stderrTruncated: boolean;
  readonly stats: JsExecStats;
  readonly escalationHint?: string;
}

/**
 * Create a `NativeBashExecResult` whose `.stdout` and `.stderr` are enumerable lazy getters
 * backed by the zero-copy external `Buffer`s (`stdoutBytes` / `stderrBytes`).
 */
function createLazyExecResult(
  exitCode: number,
  stdoutBytes: Buffer,
  stderrBytes: Buffer,
  stdoutTruncated: boolean,
  stderrTruncated: boolean,
  stats: JsExecStats,
  escalationHint?: string
): NativeBashExecResult {
  let cachedStdout: string | undefined;
  let cachedStderr: string | undefined;

  const res = {
    exitCode,
    stdoutBytes,
    stderrBytes,
    stdoutTruncated,
    stderrTruncated,
    stats,
    ...(escalationHint !== undefined ? { escalationHint } : {}),
  } as NativeBashExecResult;

  Object.defineProperty(res, 'stdout', {
    enumerable: true,
    configurable: true,
    get() {
      if (cachedStdout === undefined) {
        cachedStdout = stdoutBytes.byteLength === 0 ? '' : textDecoder.decode(stdoutBytes);
      }
      return cachedStdout;
    },
  });

  Object.defineProperty(res, 'stderr', {
    enumerable: true,
    configurable: true,
    get() {
      if (cachedStderr === undefined) {
        cachedStderr = stderrBytes.byteLength === 0 ? '' : textDecoder.decode(stderrBytes);
      }
      return cachedStderr;
    },
  });

  return res;
}

/**
 * Wrapper around Rust's `NativeDeviceRegistry` that runs standard `/dev/*` devices natively in
 * Rust (0 JS crossings) while cleanly bridging custom JS `VirtualDeviceSpec` registrations.
 */
export class NativeDeviceRegistryAdapter {
  readonly native: NativeDeviceRegistryHandle;
  private nextHandleId = 1;
  private readonly openInstances = new Map<
    number,
    { inst: VirtualDeviceInstance; ctx: VirtualDeviceIoContext; consumedOnce: boolean }
  >();

  constructor(opts: { randomSeed?: number } = {}) {
    const binding = loadNativeBinding();
    this.native = new binding.NativeDeviceRegistry(opts.randomSeed);
  }

  register(devicePath: string, spec: VirtualDeviceSpec): void {
    const devType = spec.type ?? 'character-device';
    this.native.registerJsDevice(
      devicePath,
      devType,
      (req: JsDeviceCallRequest): JsDeviceCallResponse => {
        try {
          if (req.op === 'open') {
            const ctx: VirtualDeviceIoContext = {
              path: req.path,
              chunkSize: 64 * 1024,
            };
            const inst = spec.open(
              {
                read: Boolean(req.read),
                write: Boolean(req.write),
                truncate: Boolean(req.truncate),
              },
              ctx
            );
            const id = this.nextHandleId++;
            this.openInstances.set(id, { inst, ctx, consumedOnce: false });
            return { handleId: id };
          }
          const entry = this.openInstances.get(req.handleId);
          if (!entry) {
            return { errorCode: 'EBADF', errorMessage: 'device handle closed' };
          }
          if (req.op === 'read') {
            if (!entry.inst.read || entry.consumedOnce) {
              return { data: Buffer.alloc(0) };
            }
            const chunk = entry.inst.read(BigInt(req.offset ?? 0), entry.ctx);
            if (!chunk) {
              entry.consumedOnce = true;
              return { data: Buffer.alloc(0) };
            }
            if (chunk instanceof Uint8Array) {
              entry.consumedOnce = true;
              if (chunk.byteLength === 0) {
                return { data: Buffer.alloc(0) };
              }
              const buf = Buffer.isBuffer(chunk)
                ? chunk
                : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
              return { data: buf };
            }
            // AsyncIterable fallback is not synchronous; signal EOF cleanly
            entry.consumedOnce = true;
            return { data: Buffer.alloc(0) };
          }
          if (req.op === 'write') {
            if (entry.inst.write && req.data) {
              entry.inst.write(req.data, entry.ctx);
            }
            return {};
          }
          if (req.op === 'close') {
            this.openInstances.delete(req.handleId);
            entry.inst.close?.();
            return {};
          }
          return {};
        } catch (err) {
          if (err instanceof VfsError) {
            return { errorCode: err.code, errorMessage: err.message };
          }
          const msg = err instanceof Error ? err.message : String(err);
          return { errorCode: 'EIO', errorMessage: msg };
        }
      }
    );
  }

  unregister(devicePath: string): boolean {
    return this.native.unregister(devicePath);
  }

  close(): void {
    for (const entry of this.openInstances.values()) {
      try {
        entry.inst.close?.();
      } catch {
        // ignore device close errors during teardown
      }
    }
    this.openInstances.clear();
    this.native.close();
  }
}

export type ToolboxMetadata = Readonly<{
  wasmFiles: readonly string[];
  coreutilsCommands: readonly string[];
  nativeBuiltinCommands: readonly string[];
  wasmToolboxCommands: readonly string[];
  defaultCommands: readonly string[];
}>;

const cachedToolboxMetadataByDir = new Map<string, ToolboxMetadata>();

/**
 * Return the authoritative WASI 0.3 toolbox component filenames and command lists
 * directly from Rust `nanocell-engine` (auto-discovered from `nanocell-toolbox.toml`
 * or `toolbox-manifest.json` in `wasmDir` / its parent package root when present,
 * cached per resolved directory).
 */
export function getToolboxMetadata(wasmDir?: string): ToolboxMetadata {
  const resolvedWasmDir = wasmDir?.trim() || process.env.NANOCELL_WASM_DIR?.trim() || WASM_DIR;
  let cached = cachedToolboxMetadataByDir.get(resolvedWasmDir);
  if (!cached) {
    const raw: JsToolboxMetadata = loadNativeBinding().getToolboxMetadata(resolvedWasmDir);
    cached = Object.freeze({
      wasmFiles: Object.freeze([...raw.wasmFiles]),
      coreutilsCommands: Object.freeze([...raw.coreutilsCommands]),
      nativeBuiltinCommands: Object.freeze([...raw.nativeBuiltinCommands]),
      wasmToolboxCommands: Object.freeze([...raw.wasmToolboxCommands]),
      defaultCommands: Object.freeze([...raw.defaultCommands]),
    });
    cachedToolboxMetadataByDir.set(resolvedWasmDir, cached);
  }
  return cached;
}

function toZeroCopyBuffer(data: Uint8Array | string): Buffer | string {
  if (typeof data === 'string') return data;
  if (Buffer.isBuffer(data)) return data;
  return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
}

/**
 * High-performance Wasmtime 51 Core Sandbox engine exposed to Node.js via N-API v3.
 * Share one instance across `Nanocell` sessions to reuse `mmap`'d `.cwasm` AOT code and pooling slots.
 */
export class NativeWasmEngine {
  readonly native: NativeEngineHandle;

  constructor(opts: JsEngineOptions = {}) {
    const binding = loadNativeBinding();
    const cleanAotCacheDir = opts.aotCacheDir?.trim() || undefined;
    this.native = new binding.NativeEngine({
      wasmDir: opts.wasmDir ?? (process.env.NANOCELL_WASM_DIR?.trim() || WASM_DIR),
      aotCache: opts.aotCache ?? true,
      aotCacheDir: cleanAotCacheDir,
      epochTickMs: opts.epochTickMs ?? 10,
      defaultMemoryLimitBytes: opts.defaultMemoryLimitBytes,
      poolingAllocator: opts.poolingAllocator ?? true,
      disabledWasm: opts.disabledWasm,
    });
  }

  listCommands(): string[] {
    return this.native.listCommands();
  }

  hasCommand(cmdName: string): boolean {
    return this.native.hasCommand(cmdName);
  }

  /** Register a WASI 0.3 (`wasm32-wasip3`) Component file exporting `wasi:cli/run` (with VFS & HTTP). */
  registerWasip3File(
    cmdName: string,
    wasmPath: string,
    opts?: JsRegisterWasmOptions
  ): JsAotLoadStats {
    return this.native.registerWasip3File(cmdName, wasmPath, opts);
  }

  /** Compile & register a WASI 0.3 (`wasm32-wasip3`) Component from bytes exporting `wasi:cli/run`. */
  async registerWasip3Bytes(
    cmdName: string,
    wasmBytes: Uint8Array,
    opts?: JsRegisterWasmOptions
  ): Promise<JsAotLoadStats> {
    const buf = Buffer.isBuffer(wasmBytes)
      ? wasmBytes
      : Buffer.from(wasmBytes.buffer, wasmBytes.byteOffset, wasmBytes.byteLength);
    return this.native.registerWasip3Bytes(cmdName, buf, opts);
  }

  async execBash(
    vfs: NativeVfsAdapter,
    script: string,
    opts: NativeBashExecOptions = {}
  ): Promise<NativeBashExecResult> {
    const abortHandle = opts.signal ? this.native.createAbortHandle() : undefined;
    let onAbort: (() => void) | undefined;
    if (opts.signal && abortHandle) {
      if (opts.signal.aborted) {
        throw new HostAbortedError('Execution aborted before start');
      }
      onAbort = () => abortHandle.abort();
      opts.signal.addEventListener('abort', onAbort, { once: true });
    }

    const commandBus = opts.commandBus;
    const hostHandler = commandBus
      ? async (req: JsHostCommandRequest): Promise<JsHostCommandResponse | null> => {
          if (!commandBus.has(req.command)) {
            return null;
          }
          const resp = await commandBus.dispatch({
            command: req.command,
            args: req.args,
            env: req.env,
            cwd: req.cwd,
            stdin: req.stdin,
          });
          if (!resp) return null;
          return {
            exitCode: resp.exitCode,
            stdout:
              resp.stdout === undefined ? undefined : toZeroCopyBuffer(resp.stdout),
            stderr:
              resp.stderr === undefined ? undefined : toZeroCopyBuffer(resp.stderr),
          };
        }
      : undefined;

    const onAudit = opts.onAudit
      ? (ev: {
          ts: number;
          kind: string;
          component: string;
          exitCode?: number;
          timedOut: boolean;
          durationMs: number;
          detail?: string;
        }) => {
          if (ev.timedOut) {
            opts.onAudit!({
              ts: ev.ts,
              kind: 'exec.timeout',
              component: ev.component,
              timeoutMs: opts.timeoutMs ?? 0,
            });
          } else if (ev.kind === 'exec.abort') {
            opts.onAudit!({
              ts: ev.ts,
              kind: 'exec.abort',
              component: ev.component,
            });
          } else {
            opts.onAudit!({
              ts: ev.ts,
              kind: 'exec.end',
              component: ev.component,
              exitCode: ev.exitCode ?? 0,
              durationMs: ev.durationMs,
            });
          }
        }
      : undefined;

    opts.onAudit?.({
      ts: Date.now(),
      kind: 'exec.start',
      component: 'brush-wasip3',
      args: ['brush', '-c', script],
    });

    const hasPtcTools = Boolean(opts.ptcBus && opts.ptcBus.list().length > 0);
    const nativePtc = hasPtcTools
      ? (opts.ptcBus!.nativeRegistry?.nativeHandle as NativePtcRegistryHandle | undefined)
      : undefined;
    const ptcHandler = hasPtcTools
      ? createNativePtcHandler(opts.ptcBus!, opts.signal)
      : undefined;

    const jsOpts: JsExecOptions = {
      args: opts.args && opts.args.length > 0 ? [...opts.args] : undefined,
      cwd: opts.cwd,
      env: opts.env,
      stdin: opts.stdin !== undefined ? toZeroCopyBuffer(opts.stdin) : undefined,
      timeoutMs: opts.timeoutMs,
      maxOutputBytes: opts.maxOutputBytes,
      maxOpenHandles: opts.maxOpenHandles,
      memoryLimitBytes: opts.memoryLimitBytes,
      atomic: opts.atomic,
      rollbackOnNonZeroExit: opts.rollbackOnNonZeroExit,
      allowNetwork: opts.allowNetwork,
      networkPolicyJson: opts.networkPolicyJson,
      disabledNativeCommands: opts.disabledNativeCommands,
      ptcToolsDisplayDir: opts.ptcToolsDisplayDir,
      onStdoutChunk: opts.onStdoutChunk
        ? (chunk: Buffer) => opts.onStdoutChunk!(chunk)
        : undefined,
      onStderrChunk: opts.onStderrChunk
        ? (chunk: Buffer) => opts.onStderrChunk!(chunk)
        : undefined,
      onAudit,
      hostHandler,
      ptcHandler,
    };

    try {
      const raw = await this.native.execBash(
        vfs.native,
        script,
        jsOpts,
        opts.devices?.native,
        abortHandle,
        nativePtc
      );

      if (raw.timedOut) {
        throw new HostTimeoutError(opts.timeoutMs ?? 0);
      }
      if (raw.aborted) {
        throw new HostAbortedError('Execution aborted by AbortSignal');
      }

      return createLazyExecResult(
        raw.exitCode,
        raw.stdoutBytes,
        raw.stderrBytes,
        raw.stdoutTruncated,
        raw.stderrTruncated,
        raw.stats,
        raw.escalationHint
      );
    } finally {
      if (opts.signal && onAbort) {
        opts.signal.removeEventListener('abort', onAbort);
      }
    }
  }

  /** Execute JS/TS through the unified Rust `nanocell-core::CoreExecutor` (QuickJS-NG + Oxc). */
  async execJs(
    host: WasiHost,
    code: string,
    opts: Omit<NativeQuickJsRunOptions, 'engine'> = {}
  ): Promise<NativeScriptExecResult> {
    return execNativeQuickJs(host, code, { ...opts, engine: this.native });
  }

  /** Execute Python 3 through the unified Rust `nanocell-core::CoreExecutor` (Monty). */
  async execPy(
    host: WasiHost,
    code: string,
    opts: Omit<NativeMontyRunOptions, 'engine'> = {}
  ): Promise<NativeScriptExecResult> {
    return execNativeMonty(host, code, { ...opts, engine: this.native });
  }
}

let sharedDefaultEngine: NativeWasmEngine | null = null;
let sharedEngineOpts: JsEngineOptions | undefined;
let sharedDefaultEngineEnvCacheDir: string | undefined;

/** Return a shallow copy of the current process-wide shared engine options (e.g. `disabledWasm`). */
export function getSharedNativeEngineOptions(): JsEngineOptions | undefined {
  if (!sharedEngineOpts) return undefined;
  return {
    ...sharedEngineOpts,
    ...(sharedEngineOpts.disabledWasm ? { disabledWasm: [...sharedEngineOpts.disabledWasm] } : {}),
  };
}

/**
 * Process-wide shared Wasmtime 51 engine (shares mmap'd `.cwasm` AOT code + pooling slots).
 *
 * When no explicit `aotCacheDir` is configured on the shared engine, changes to
 * `process.env.NANOCELL_CACHE_DIR` automatically refresh the shared engine on the next call.
 */
export function getSharedNativeEngine(opts?: JsEngineOptions): NativeWasmEngine {
  const effectiveOpts = opts ?? sharedEngineOpts;
  const hasExplicitAotDir = Boolean(effectiveOpts?.aotCacheDir?.trim());
  const currentEnvCacheDir = process.env.NANOCELL_CACHE_DIR?.trim() || undefined;
  if (
    sharedDefaultEngine &&
    !hasExplicitAotDir &&
    currentEnvCacheDir !== sharedDefaultEngineEnvCacheDir
  ) {
    sharedDefaultEngine = null;
  }
  if (!sharedDefaultEngine) {
    sharedDefaultEngine = new NativeWasmEngine(effectiveOpts);
    sharedDefaultEngineEnvCacheDir = currentEnvCacheDir;
  }
  return sharedDefaultEngine;
}

/**
 * Set the options (e.g. `disabledWasm`) used for the process-wide shared engine and drop the
 * current instance so the next {@link getSharedNativeEngine} call applies them. The options
 * persist across {@link resetSharedNativeEngine}. No-op when `opts` equals the current ones.
 */
export function configureSharedNativeEngine(opts: JsEngineOptions): void {
  if (JSON.stringify(opts) === JSON.stringify(sharedEngineOpts)) return;
  sharedEngineOpts = opts;
  sharedDefaultEngine = null;
  sharedDefaultEngineEnvCacheDir = undefined;
}

/**
 * Drop the process-wide shared engine so the next {@link getSharedNativeEngine} call
 * re-reads the WASI toolbox components from disk.
 *
 * Intended for development hot-reload loops (e.g. a rebuilt `*.wasm` component arriving
 * through DSH HMR). Existing `Nanocell` cells resolve the shared engine on each execution
 * and remain usable; executions already in flight keep the old engine until they finish.
 */
export function resetSharedNativeEngine(): void {
  sharedDefaultEngine = null;
  sharedDefaultEngineEnvCacheDir = undefined;
}
