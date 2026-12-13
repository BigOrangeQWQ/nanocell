import { stripTypeScriptTypes } from 'node:module';
import { performance } from 'node:perf_hooks';
import type {
  QuickJSContext,
  QuickJSHandle,
  QuickJSWASMModule,
} from 'quickjs-emscripten-core';
import { joinPath, normalizePath, type Vfs } from '@nanocell/vfs';
import {
  HostAbortedError,
  HostByteSink,
  HostTimeoutError,
  WasiHost,
  type AuditSink,
  type WasiHostOptions,
} from '@nanocell/wasi-host';

const DEFAULT_MEMORY_LIMIT_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_STACK_BYTES = 512 * 1024;
const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
const textEncoder = new TextEncoder();

let sharedQuickJsPromise: Promise<QuickJSWASMModule> | null = null;

function loadQuickJsModule(): Promise<QuickJSWASMModule> {
  if (!sharedQuickJsPromise) {
    sharedQuickJsPromise = import('quickjs-emscripten-core').then(
      ({ newQuickJSWASMModuleFromVariant }) =>
        newQuickJSWASMModuleFromVariant(import('@jitl/quickjs-wasmfile-release-sync'))
    );
  }
  return sharedQuickJsPromise;
}

export interface QuickJsExecOptions {
  /** Treat input as TypeScript (strips types via Node.js native `stripTypeScriptTypes`) or JS. Default: `'ts'`. */
  language?: 'ts' | 'js';
  /** Environment variables exposed as frozen `env` global. */
  env?: Record<string, string>;
  /** Working directory for relative `fs.*` calls. Default: `'/'`. */
  cwd?: string;
  /** Optional stdin payload exposed as `stdin` string global (used by shell `node`/`qjs` trigger). */
  stdin?: Uint8Array | string;
  /** Optional CLI argv exposed as `argv` string[] global (used by shell `node`/`qjs` trigger). */
  argv?: string[];
  /** Wall-clock execution timeout in ms (enforced natively via QuickJS `setInterruptHandler`). */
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
  /** Return value of the script (JSON-compatible JS value dumped from QuickJS). */
  value: unknown;
  /** Guest error message if execution threw (undefined on success). */
  error?: string;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  durationMs: number;
}

function formatConsoleArg(val: unknown): string {
  if (typeof val === 'string') return val;
  if (val === undefined) return 'undefined';
  if (val === null) return 'null';
  if (typeof val === 'number' || typeof val === 'boolean' || typeof val === 'bigint') {
    return String(val);
  }
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

function jsValueToQuickJs(vm: QuickJSContext, value: unknown): QuickJSHandle {
  if (value === undefined) return vm.undefined;
  if (value === null) return vm.null;
  if (typeof value === 'boolean') return value ? vm.true : vm.false;
  if (typeof value === 'number') return vm.newNumber(value);
  if (typeof value === 'string') return vm.newString(value);
  if (value instanceof Uint8Array) {
    return vm.newArrayBuffer(value.slice().buffer);
  }
  if (Array.isArray(value)) {
    const arr = vm.newArray();
    for (let i = 0; i < value.length; i++) {
      const elem = jsValueToQuickJs(vm, value[i]);
      vm.setProp(arr, i, elem);
      elem.dispose();
    }
    return arr;
  }
  if (typeof value === 'object') {
    const obj = vm.newObject();
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const prop = jsValueToQuickJs(vm, v);
      vm.setProp(obj, k, prop);
      prop.dispose();
    }
    return obj;
  }
  return vm.newString(String(value));
}

function extractBytesArg(vm: QuickJSContext, handle: QuickJSHandle): Uint8Array {
  const dumped = vm.dump(handle);
  if (typeof dumped === 'string') {
    return textEncoder.encode(dumped);
  }
  if (dumped instanceof Uint8Array) {
    return dumped;
  }
  if (dumped instanceof ArrayBuffer) {
    return new Uint8Array(dumped);
  }
  if (Array.isArray(dumped)) {
    return Uint8Array.from(dumped as number[]);
  }
  // Check QuickJS typed array / ArrayBuffer via getArrayBuffer if available
  const maybeAb = vm.getArrayBuffer(handle);
  if (maybeAb?.value) {
    return new Uint8Array(maybeAb.value);
  }
  throw new TypeError('Expected string, ArrayBuffer, or byte array');
}

function prepareSourceCode(code: string, language: 'ts' | 'js'): string {
  // Wrap in an async IIFE *before* stripping TS types so top-level `return` and `await`
  // are valid TypeScript syntax for Node.js native `stripTypeScriptTypes`.
  const wrapped = `(async () => {\n${code}\n})()`;
  if (language === 'ts') {
    return stripTypeScriptTypes(wrapped, { mode: 'strip', sourceUrl: undefined });
  }
  return wrapped;
}

/**
 * L1 Sandbox Runtime powered by QuickJS-WASM (`quickjs-emscripten-core` release-sync).
 * Shares the exact same `@nanocell/vfs`, `PolicyVfs`, `HostCommandBus`, and `AuditSink`
 * as L2 (`@nanocell/runtime-brush`) and L3 (`@nanocell/runtime-wasm-os`), with native
 * instruction-level CPU preemption and hard memory caps.
 */
export class QuickJsRuntime {
  readonly host: WasiHost;
  private readonly onAudit?: AuditSink;

  constructor(vfsOrHost: Vfs | WasiHost, hostOpts?: Omit<WasiHostOptions, 'vfs'>) {
    this.host =
      vfsOrHost instanceof WasiHost
        ? vfsOrHost
        : new WasiHost({ vfs: vfsOrHost, ...(hostOpts ?? {}) });
    this.onAudit = hostOpts?.onAudit;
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

    const stdoutSink = new HostByteSink({
      name: 'stdout',
      maxBytes: maxOutputBytes,
      onChunk: opts.onStdoutChunk,
      onAudit: this.onAudit,
      signal: opts.signal,
    });
    const stderrSink = new HostByteSink({
      name: 'stderr',
      maxBytes: maxOutputBytes,
      onChunk: opts.onStderrChunk,
      onAudit: this.onAudit,
      signal: opts.signal,
    });

    const atomicSnapshot = opts.atomic ? this.host.rawVfs.snapshot('__quickjs_atomic') : null;
    this.onAudit?.({ ts: Date.now(), kind: 'exec.start', component: 'quickjs', args: [filename] });

    let timedOut = false;
    let externallyAborted = false;
    let shouldRollback = false;

    const deadlineMs =
      opts.timeoutMs !== undefined && opts.timeoutMs > 0 ? Date.now() + opts.timeoutMs : null;

    const QuickJS = await loadQuickJsModule();
    const runtime = QuickJS.newRuntime();
    runtime.setMemoryLimit(memoryLimitBytes);
    runtime.setMaxStackSize(maxStackSizeBytes);
    runtime.setInterruptHandler(() => {
      if (opts.signal?.aborted) {
        externallyAborted = true;
        return true;
      }
      if (deadlineMs !== null && Date.now() > deadlineMs) {
        timedOut = true;
        return true;
      }
      return false;
    });

    const vm = runtime.newContext();
    const pendingHostOps = new Set<Promise<void>>();
    let disposed = false;

    const resolveVfsPath = (p: string): string => {
      if (p.startsWith('/')) return normalizePath(p);
      return joinPath(cwd, p);
    };

    const defineHostFn = (
      target: QuickJSHandle,
      name: string,
      fn: (...args: QuickJSHandle[]) => QuickJSHandle | void
    ) => {
      const handle = vm.newFunction(name, (...args) => {
        try {
          return fn(...args) ?? vm.undefined;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const errHandle = vm.newError(msg);
          // Propagate POSIX error code if present (e.g. EACCES, ENOENT, EROFS)
          if (typeof err === 'object' && err !== null && 'code' in err) {
            const codeHandle = vm.newString(String((err as { code: unknown }).code));
            vm.setProp(errHandle, 'code', codeHandle);
            codeHandle.dispose();
          }
          return { error: errHandle } as unknown as QuickJSHandle;
        }
      });
      vm.setProp(target, name, handle);
      handle.dispose();
    };

    try {
      // 1. Bind `console` -> HostByteSink
      const consoleObj = vm.newObject();
      const bindConsole = (method: string, sink: HostByteSink) => {
        defineHostFn(consoleObj, method, (...args) => {
          const line = args.map((a) => formatConsoleArg(vm.dump(a))).join(' ') + '\n';
          sink.pushBytes(textEncoder.encode(line));
        });
      };
      bindConsole('log', stdoutSink);
      bindConsole('info', stdoutSink);
      bindConsole('debug', stdoutSink);
      bindConsole('warn', stderrSink);
      bindConsole('error', stderrSink);
      vm.setProp(vm.global, 'console', consoleObj);
      consoleObj.dispose();

      // 2. Bind `fs` -> PolicyVfs / Vfs
      const vfs = this.host.vfs;
      const fsObj = vm.newObject();

      defineHostFn(fsObj, 'readFile', (pathH) => {
        const p = resolveVfsPath(vm.getString(pathH));
        return vm.newString(vfs.readTextFile(p));
      });
      defineHostFn(fsObj, 'readBytes', (pathH) => {
        const p = resolveVfsPath(vm.getString(pathH));
        const bytes = vfs.readFile(p);
        return jsValueToQuickJs(vm, bytes);
      });
      defineHostFn(fsObj, 'writeFile', (pathH, dataH) => {
        const p = resolveVfsPath(vm.getString(pathH));
        const bytes = extractBytesArg(vm, dataH);
        vfs.writeFile(p, bytes);
      });
      defineHostFn(fsObj, 'appendFile', (pathH, dataH) => {
        const p = resolveVfsPath(vm.getString(pathH));
        const bytes = extractBytesArg(vm, dataH);
        vfs.appendFile(p, bytes);
      });
      defineHostFn(fsObj, 'exists', (pathH) => {
        const p = resolveVfsPath(vm.getString(pathH));
        return vfs.exists(p) ? vm.true : vm.false;
      });
      defineHostFn(fsObj, 'stat', (pathH) => {
        const p = resolveVfsPath(vm.getString(pathH));
        return jsValueToQuickJs(vm, vfs.stat(p));
      });
      defineHostFn(fsObj, 'lstat', (pathH) => {
        const p = resolveVfsPath(vm.getString(pathH));
        return jsValueToQuickJs(vm, vfs.lstat(p));
      });
      defineHostFn(fsObj, 'readdir', (pathH) => {
        const p = resolveVfsPath(pathH ? vm.getString(pathH) : '.');
        return jsValueToQuickJs(
          vm,
          vfs.readdir(p).map((e) => e.name)
        );
      });
      defineHostFn(fsObj, 'readdirEntries', (pathH) => {
        const p = resolveVfsPath(pathH ? vm.getString(pathH) : '.');
        return jsValueToQuickJs(vm, vfs.readdir(p));
      });
      defineHostFn(fsObj, 'mkdir', (pathH, optsH) => {
        const p = resolveVfsPath(vm.getString(pathH));
        const o = optsH ? (vm.dump(optsH) as { recursive?: boolean } | undefined) : undefined;
        vfs.mkdir(p, o);
      });
      defineHostFn(fsObj, 'rm', (pathH, optsH) => {
        const p = resolveVfsPath(vm.getString(pathH));
        const o = optsH
          ? (vm.dump(optsH) as { recursive?: boolean; force?: boolean } | undefined)
          : undefined;
        vfs.rm(p, o);
      });
      defineHostFn(fsObj, 'rename', (fromH, toH) => {
        vfs.rename(resolveVfsPath(vm.getString(fromH)), resolveVfsPath(vm.getString(toH)));
      });
      defineHostFn(fsObj, 'symlink', (targetH, pathH) => {
        vfs.symlink(vm.getString(targetH), resolveVfsPath(vm.getString(pathH)));
      });
      defineHostFn(fsObj, 'readlink', (pathH) => {
        return vm.newString(vfs.readlink(resolveVfsPath(vm.getString(pathH))));
      });

      vm.setProp(vm.global, 'fs', fsObj);
      fsObj.dispose();

      // 3. Bind `tools` -> HostCommandBus (async Promise bridged cleanly into QuickJS!)
      const toolsObj = vm.newObject();
      defineHostFn(toolsObj, 'list', () => jsValueToQuickJs(vm, this.host.commandBus.list()));
      defineHostFn(toolsObj, 'call', (cmdH, argsH, stdinH) => {
        const command = vm.getString(cmdH);
        const args = argsH ? ((vm.dump(argsH) as string[]) ?? []) : [];
        const stdinBytes = stdinH ? extractBytesArg(vm, stdinH) : new Uint8Array(0);

        const deferred = vm.newPromise();
        const op = this.host.commandBus
          .dispatch({
            command,
            args: args.map(String),
            cwd,
            env: { ...(opts.env ?? {}) },
            stdin: stdinBytes,
          })
          .then((res) => {
            if (disposed) return;
            if (!res) {
              const errH = vm.newError(`Tool not found: ${command}`);
              deferred.reject(errH);
              errH.dispose();
              return;
            }
            const stdoutText =
              res.stdout === undefined
                ? ''
                : typeof res.stdout === 'string'
                  ? res.stdout
                  : new TextDecoder().decode(res.stdout);
            const stderrText =
              res.stderr === undefined
                ? ''
                : typeof res.stderr === 'string'
                  ? res.stderr
                  : new TextDecoder().decode(res.stderr);
            const outH = jsValueToQuickJs(vm, {
              exitCode: res.exitCode,
              stdout: stdoutText,
              stderr: stderrText,
            });
            deferred.resolve(outH);
            outH.dispose();
          })
          .catch((err) => {
            if (disposed) return;
            const errH = vm.newError(err instanceof Error ? err.message : String(err));
            deferred.reject(errH);
            errH.dispose();
          });

        pendingHostOps.add(op);
        void op.finally(() => pendingHostOps.delete(op));
        return deferred.handle;
      });
      vm.setProp(vm.global, 'tools', toolsObj);
      toolsObj.dispose();

      // 4. Bind `env`, `cwd`, `argv`, and `stdin`
      const envH = jsValueToQuickJs(vm, { HOME: '/', PWD: cwd, ...(opts.env ?? {}) });
      vm.setProp(vm.global, 'env', envH);
      envH.dispose();
      const cwdH = vm.newString(cwd);
      vm.setProp(vm.global, 'cwd', cwdH);
      cwdH.dispose();
      const argvH = jsValueToQuickJs(vm, opts.argv ?? [filename]);
      vm.setProp(vm.global, 'argv', argvH);
      argvH.dispose();
      const stdinText =
        opts.stdin === undefined
          ? ''
          : typeof opts.stdin === 'string'
            ? opts.stdin
            : new TextDecoder().decode(opts.stdin);
      const stdinH = vm.newString(stdinText);
      vm.setProp(vm.global, 'stdin', stdinH);
      stdinH.dispose();

      // 5. Strip TS types & evaluate inside async wrapper
      let wrapped: string;
      try {
        wrapped = prepareSourceCode(code, language);
      } catch (err) {
        shouldRollback = opts.rollbackOnError !== false;
        const msg = err instanceof Error ? err.message : String(err);
        stderrSink.pushBytes(textEncoder.encode(`${msg}\n`));
        return this.finishResult({
          exitCode: 1,
          value: undefined,
          error: msg,
          stdoutSink,
          stderrSink,
          startMs,
        });
      }

      const evalRes = vm.evalCode(wrapped, filename);
      if (evalRes.error) {
        const dumpedErr = vm.dump(evalRes.error);
        evalRes.error.dispose();
        this.throwIfInterrupted(timedOut, externallyAborted, opts);
        shouldRollback = opts.rollbackOnError !== false;
        const msg = formatGuestError(dumpedErr);
        stderrSink.pushBytes(textEncoder.encode(`${msg}\n`));
        return this.finishResult({
          exitCode: 1,
          value: undefined,
          error: msg,
          stdoutSink,
          stderrSink,
          startMs,
        });
      }

      const topPromiseHandle = evalRes.value;
      const disposePromiseState = (state: ReturnType<QuickJSContext['getPromiseState']>) => {
        if (state.type === 'fulfilled') state.value.dispose();
        else if (state.type === 'rejected') state.error.dispose();
      };
      try {
        // Drive QuickJS microtask queue interleaved with async host operations (e.g. `tools.call`)
        const isStillPending = () => {
          const st = vm.getPromiseState(topPromiseHandle);
          const pending = st.type === 'pending';
          disposePromiseState(st);
          return pending;
        };

        let uncaughtJobError: unknown = null;
        while (isStillPending()) {
          const jobRes = runtime.executePendingJobs();
          if (jobRes.error) {
            uncaughtJobError = vm.dump(jobRes.error);
            jobRes.error.dispose();
            break;
          }
          this.throwIfInterrupted(timedOut, externallyAborted, opts);

          if (!isStillPending()) break;

          if (pendingHostOps.size === 0) {
            // No host async work left and promise is still pending -> unresolved guest promise
            break;
          }

          // Wait for any host async op (bounded by remaining timeout / abort signal)
          const races: Promise<unknown>[] = [...pendingHostOps];
          let timer: ReturnType<typeof setTimeout> | undefined;
          let abortListener: (() => void) | undefined;
          if (deadlineMs !== null) {
            const rem = Math.max(0, deadlineMs - Date.now());
            races.push(
              new Promise<void>((resolve) => {
                timer = setTimeout(() => {
                  timedOut = true;
                  resolve();
                }, rem);
              })
            );
          }
          if (opts.signal) {
            races.push(
              new Promise<void>((resolve) => {
                abortListener = () => {
                  externallyAborted = true;
                  resolve();
                };
                opts.signal!.addEventListener('abort', abortListener, { once: true });
              })
            );
          }
          try {
            await Promise.race(races);
          } finally {
            if (timer !== undefined) clearTimeout(timer);
            if (abortListener) opts.signal?.removeEventListener('abort', abortListener);
          }
          this.throwIfInterrupted(timedOut, externallyAborted, opts);
        }

        // One final drain of any settled microtasks
        if (uncaughtJobError === null) {
          const finalJobs = runtime.executePendingJobs();
          if (finalJobs.error) {
            uncaughtJobError = vm.dump(finalJobs.error);
            finalJobs.error.dispose();
          }
        }
        this.throwIfInterrupted(timedOut, externallyAborted, opts);

        if (uncaughtJobError !== null) {
          shouldRollback = opts.rollbackOnError !== false;
          const msg = formatGuestError(uncaughtJobError);
          stderrSink.pushBytes(textEncoder.encode(`${msg}\n`));
          return this.finishResult({
            exitCode: 1,
            value: undefined,
            error: msg,
            stdoutSink,
            stderrSink,
            startMs,
          });
        }

        // Relax memory limit after guest execution finishes so dumping result/OOM errors cannot OOM.
        runtime.setMemoryLimit(-1);

        const finalState = vm.getPromiseState(topPromiseHandle);
        if (finalState.type === 'fulfilled') {
          const value = vm.dump(finalState.value);
          finalState.value.dispose();
          return this.finishResult({
            exitCode: 0,
            value,
            stdoutSink,
            stderrSink,
            startMs,
          });
        }
        if (finalState.type === 'rejected') {
          const errVal = vm.dump(finalState.error);
          finalState.error.dispose();
          this.throwIfInterrupted(timedOut, externallyAborted, opts);
          shouldRollback = opts.rollbackOnError !== false;
          const msg = formatGuestError(errVal);
          stderrSink.pushBytes(textEncoder.encode(`${msg}\n`));
          return this.finishResult({
            exitCode: 1,
            value: undefined,
            error: msg,
            stdoutSink,
            stderrSink,
            startMs,
          });
        }

        return this.finishResult({
          exitCode: 0,
          value: undefined,
          stdoutSink,
          stderrSink,
          startMs,
        });
      } finally {
        topPromiseHandle.dispose();
      }
    } catch (err) {
      shouldRollback = true;
      throw err;
    } finally {
      disposed = true;
      stdoutSink[Symbol.dispose]();
      stderrSink[Symbol.dispose]();
      vm.dispose();
      runtime.dispose();

      if (atomicSnapshot) {
        if (shouldRollback || timedOut || externallyAborted) {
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

  private throwIfInterrupted(
    timedOut: boolean,
    externallyAborted: boolean,
    opts: QuickJsExecOptions
  ): void {
    if (externallyAborted || opts.signal?.aborted) {
      this.onAudit?.({ ts: Date.now(), kind: 'exec.abort', component: 'quickjs' });
      throw new HostAbortedError(opts.signal?.reason);
    }
    if (timedOut) {
      const ms = opts.timeoutMs ?? 0;
      this.onAudit?.({ ts: Date.now(), kind: 'exec.timeout', component: 'quickjs', timeoutMs: ms });
      throw new HostTimeoutError(ms);
    }
  }

  private finishResult(params: {
    exitCode: number;
    value: unknown;
    error?: string;
    stdoutSink: HostByteSink;
    stderrSink: HostByteSink;
    startMs: number;
  }): QuickJsExecResult {
    const durationMs = performance.now() - params.startMs;
    this.onAudit?.({
      ts: Date.now(),
      kind: 'exec.end',
      component: 'quickjs',
      exitCode: params.exitCode,
      durationMs,
    });
    return {
      exitCode: params.exitCode,
      value: params.value,
      error: params.error,
      stdout: params.stdoutSink.getText(),
      stderr: params.stderrSink.getText(),
      stdoutTruncated: params.stdoutSink.truncated,
      stderrTruncated: params.stderrSink.truncated,
      durationMs,
    };
  }
}

function formatGuestError(val: unknown): string {
  if (typeof val === 'string') return val;
  if (val && typeof val === 'object') {
    const o = val as { name?: string; message?: string; stack?: string };
    if (o.name && o.message) return `${o.name}: ${o.message}`;
    if (o.message) return o.message;
  }
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}
