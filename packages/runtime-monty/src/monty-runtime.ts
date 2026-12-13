import { performance } from 'node:perf_hooks';
import type { Monty, OsCallback } from '@pydantic/monty';
import { VfsError, joinPath, normalizePath, type Vfs } from '@nanocell/vfs';
import {
  HostAbortedError,
  HostByteSink,
  HostTimeoutError,
  WasiHost,
  type AuditSink,
  type WasiHostOptions,
} from '@nanocell/wasi-host';

const DEFAULT_MEMORY_LIMIT_BYTES = 32 * 1024 * 1024;
const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
const DEFAULT_MAX_RECURSION_DEPTH = 500;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

type MontyModule = typeof import('@pydantic/monty');
let sharedMontyModPromise: Promise<MontyModule> | null = null;

function loadMontyModule(): Promise<MontyModule> {
  if (!sharedMontyModPromise) {
    sharedMontyModPromise = import('@pydantic/monty');
  }
  return sharedMontyModPromise;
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
  /** Wall-clock execution timeout in milliseconds (enforced natively by Monty worker limits). */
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

function normalizeMontyValue(val: unknown): unknown {
  if (val instanceof Map) {
    let allStringKeys = true;
    for (const k of val.keys()) {
      if (typeof k !== 'string') {
        allStringKeys = false;
        break;
      }
    }
    if (allStringKeys) {
      const obj: Record<string, unknown> = {};
      for (const [k, v] of val.entries()) {
        obj[k as string] = normalizeMontyValue(v);
      }
      return obj;
    }
    return new Map(Array.from(val.entries(), ([k, v]) => [normalizeMontyValue(k), normalizeMontyValue(v)]));
  }
  if (Array.isArray(val)) {
    return val.map(normalizeMontyValue);
  }
  if (val instanceof Set) {
    return Array.from(val, normalizeMontyValue);
  }
  return val;
}

function toBytes(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (typeof value === 'string') return textEncoder.encode(value);
  if (Array.isArray(value)) return Uint8Array.from(value as number[]);
  throw new TypeError('Expected bytes or string');
}

const VFS_CODE_TO_PYTHON_EXC: Record<string, string> = {
  ENOENT: 'FileNotFoundError',
  EACCES: 'PermissionError',
  EROFS: 'PermissionError',
  EEXIST: 'FileExistsError',
  EISDIR: 'IsADirectoryError',
  ENOTDIR: 'NotADirectoryError',
};

function rethrowAsPythonFriendlyError(err: unknown): never {
  if (err instanceof VfsError) {
    const e = new Error(`[Errno ${err.code}] ${err.message}`);
    e.name = VFS_CODE_TO_PYTHON_EXC[err.code] ?? 'OSError';
    (e as { code?: string }).code = err.code;
    throw e;
  }
  throw err;
}

function createVfsOsCallback(
  vfs: Vfs,
  cwd: string,
  env: Record<string, string>,
  montyMod: MontyModule
): OsCallback {
  const resolve = (raw: unknown): string => {
    const p = String(raw ?? '');
    if (p.startsWith('/')) return normalizePath(p);
    return joinPath(cwd, p);
  };

  return (name, args, kwargs) => {
    try {
      switch (name) {
        case 'os.getenv': {
          const key = String(args[0] ?? '');
          const fallback = args[1] ?? null;
          return Object.prototype.hasOwnProperty.call(env, key) ? env[key] : fallback;
        }
        case 'os.environ': {
          return { ...env };
        }
        case 'Path.exists': {
          const p = resolve(args[0]);
          try {
            return vfs.exists(p);
          } catch (err) {
            // Policy deny -> raise permission error rather than silently returning false
            if (err instanceof VfsError && err.code === 'EACCES') throw err;
            return false;
          }
        }
        case 'Path.is_file': {
          const p = resolve(args[0]);
          try {
            return vfs.stat(p).type === 'file';
          } catch (err) {
            if (err instanceof VfsError && err.code === 'EACCES') throw err;
            return false;
          }
        }
        case 'Path.is_dir': {
          const p = resolve(args[0]);
          try {
            return vfs.stat(p).type === 'dir';
          } catch (err) {
            if (err instanceof VfsError && err.code === 'EACCES') throw err;
            return false;
          }
        }
        case 'Path.is_symlink': {
          const p = resolve(args[0]);
          try {
            return vfs.lstat(p).type === 'symlink';
          } catch (err) {
            if (err instanceof VfsError && err.code === 'EACCES') throw err;
            return false;
          }
        }
        case 'Path.resolve': {
          return resolve(args[0]);
        }
        case 'Path.read_text': {
          const p = resolve(args[0]);
          return vfs.readTextFile(p);
        }
        case 'Path.read_bytes': {
          const p = resolve(args[0]);
          return vfs.readFile(p);
        }
        case 'Path.write_text': {
          const p = resolve(args[0]);
          const text = String(args[1] ?? '');
          vfs.writeFile(p, text);
          return text.length;
        }
        case 'Path.write_bytes': {
          const p = resolve(args[0]);
          const bytes = toBytes(args[1]);
          vfs.writeFile(p, bytes);
          return bytes.byteLength;
        }
        case 'Path.append_text': {
          const p = resolve(args[0]);
          const text = String(args[1] ?? '');
          vfs.appendFile(p, text);
          return text.length;
        }
        case 'Path.append_bytes': {
          const p = resolve(args[0]);
          const bytes = toBytes(args[1]);
          vfs.appendFile(p, bytes);
          return bytes.byteLength;
        }
        case 'Path.iterdir': {
          const p = resolve(args[0]);
          const entries = vfs.readdir(p);
          return entries.map((e) => joinPath(p, e.name));
        }
        case 'Path.mkdir': {
          const p = resolve(args[0]);
          const parents = Boolean(kwargs.parents);
          const existOk = Boolean(kwargs.exist_ok);
          if (existOk && vfs.exists(p) && vfs.stat(p).type === 'dir') {
            return null;
          }
          vfs.mkdir(p, { recursive: parents });
          return null;
        }
        case 'Path.unlink': {
          const p = resolve(args[0]);
          const missingOk = Boolean(kwargs.missing_ok);
          if (missingOk && !vfs.exists(p)) return null;
          vfs.unlink(p);
          return null;
        }
        case 'Path.rmdir': {
          const p = resolve(args[0]);
          vfs.rmdir(p);
          return null;
        }
        case 'Path.rename': {
          const from = resolve(args[0]);
          const to = resolve(args[1]);
          vfs.rename(from, to);
          return to;
        }
        case 'Path.stat': {
          const p = resolve(args[0]);
          const st = vfs.stat(p);
          const typeBits =
            st.type === 'dir' ? 0o040000 : st.type === 'symlink' ? 0o120000 : 0o100000;
          return {
            st_mode: typeBits | (st.mode & 0o7777),
            st_ino: st.ino,
            st_dev: 0,
            st_nlink: st.nlink,
            st_uid: 1000,
            st_gid: 1000,
            st_size: st.size,
            st_atime: st.atimeMs / 1000,
            st_mtime: st.mtimeMs / 1000,
            st_ctime: st.ctimeMs / 1000,
          };
        }
        case 'open': {
          const p = resolve(args[0]);
          const mode = String(args[1] ?? kwargs.mode ?? 'r');
          const isWrite = mode.includes('w');
          const isAppend = mode.includes('a');
          const isExcl = mode.includes('x');
          const isReadOnly = !isWrite && !isAppend && !isExcl && !mode.includes('+');

          if (isExcl) {
            if (vfs.exists(p)) {
              throw new VfsError('EEXIST', `File exists: ${p}`, { path: p });
            }
            vfs.writeFile(p, new Uint8Array(0));
          } else if (isWrite) {
            vfs.writeFile(p, new Uint8Array(0));
          } else if (isAppend) {
            if (!vfs.exists(p)) {
              vfs.writeFile(p, new Uint8Array(0));
            } else {
              // Enforce PolicyVfs write check before returning handle
              vfs.appendFile(p, new Uint8Array(0));
            }
          } else if (isReadOnly) {
            // Validate existence + PolicyVfs read permission on open
            const st = vfs.stat(p);
            if (st.type === 'dir') {
              throw new VfsError('EISDIR', `Is a directory: ${p}`, { path: p });
            }
          }
          return new montyMod.MontyFileHandle(p, mode);
        }
        default:
          return montyMod.NOT_HANDLED;
      }
    } catch (err) {
      rethrowAsPythonFriendlyError(err);
    }
  };
}

/**
 * L1 Python Sandbox Runtime powered by `@pydantic/monty` (minimal Rust Python interpreter).
 *
 * - Crash-isolated worker pool with sub-millisecond execution after pool warm-up.
 * - Zero direct host filesystem/network/env access: all `Path`/`open()`/`os.getenv`
 *   calls are mediated through `@nanocell/vfs` + `PolicyVfs`.
 * - Bridges `HostCommandBus` via `call_tool(name, args?, stdin?)` and `list_tools()`.
 */
export class MontyRuntime {
  readonly host: WasiHost;
  private readonly onAudit?: AuditSink;
  private pool: Monty | null = null;
  private poolPromise: Promise<Monty> | null = null;
  private closed = false;

  constructor(vfsOrHost: Vfs | WasiHost, hostOpts?: Omit<WasiHostOptions, 'vfs'>) {
    this.host =
      vfsOrHost instanceof WasiHost
        ? vfsOrHost
        : new WasiHost({ vfs: vfsOrHost, ...(hostOpts ?? {}) });
    this.onAudit = hostOpts?.onAudit;
  }

  private async getPool(): Promise<Monty> {
    if (this.pool) return this.pool;
    if (this.poolPromise) return this.poolPromise;
    this.closed = false;
    this.poolPromise = loadMontyModule()
      .then(({ Monty }) =>
        Monty.create({
          minProcesses: 1,
          maxProcesses: 2,
          feedDurationLimitGrace: 0.25,
          turnDurationLimitGrace: 0.25,
        })
      )
      .then((p) => {
        this.pool = p;
        return p;
      });
    try {
      return await this.poolPromise;
    } catch (err) {
      this.poolPromise = null;
      throw err;
    }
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

    const atomicSnapshot = opts.atomic ? this.host.rawVfs.snapshot('__monty_atomic') : null;
    this.onAudit?.({ ts: Date.now(), kind: 'exec.start', component: 'monty', args: [scriptName] });

    const env: Record<string, string> = {
      HOME: '/',
      PWD: cwd,
      ...(opts.env ?? {}),
    };
    const stdinText =
      opts.stdin === undefined
        ? ''
        : typeof opts.stdin === 'string'
          ? opts.stdin
          : textDecoder.decode(opts.stdin);

    const [montyMod, pool] = await Promise.all([loadMontyModule(), this.getPool()]);
    const timeoutSecs =
      opts.timeoutMs !== undefined && opts.timeoutMs > 0 ? opts.timeoutMs / 1000 : undefined;

    const session = await pool.checkout({
      scriptName,
      limits: {
        maxMemory: memoryLimitBytes,
        maxRecursionDepth,
        ...(timeoutSecs !== undefined ? { maxFeedDurationSecs: timeoutSecs } : {}),
      },
    });

    let timedOut = false;
    let externallyAborted = false;
    let shouldRollback = false;

    const onAbort = () => {
      externallyAborted = true;
      void session.close();
    };
    opts.signal?.addEventListener('abort', onAbort, { once: true });

    try {
      const osCallback = createVfsOsCallback(this.host.vfs, cwd, env, montyMod);
      const externalLookup: Record<string, unknown> = {
        stdin_text: stdinText,
        argv: opts.argv ?? [scriptName],
        list_tools: () => this.host.commandBus.list(),
        call_tool: async (command: string, args: string[] = [], stdin = '') => {
          const res = await this.host.commandBus.dispatch({
            command: String(command),
            args: Array.isArray(args) ? args.map(String) : [],
            cwd,
            env,
            stdin: typeof stdin === 'string' ? textEncoder.encode(stdin) : toBytes(stdin),
          });
          if (!res) {
            throw new Error(`Tool not found: ${command}`);
          }
          return {
            exitCode: res.exitCode,
            stdout:
              res.stdout === undefined
                ? ''
                : typeof res.stdout === 'string'
                  ? res.stdout
                  : textDecoder.decode(res.stdout),
            stderr:
              res.stderr === undefined
                ? ''
                : typeof res.stderr === 'string'
                  ? res.stderr
                  : textDecoder.decode(res.stderr),
          };
        },
      };

      const value = await session.feedRun(code, {
        cwd,
        inputs: opts.inputs,
        externalLookup,
        os: osCallback,
        printCallback: (stream, text) => {
          const bytes = textEncoder.encode(text);
          if (stream === 'stderr') {
            stderrSink.pushBytes(bytes);
          } else {
            stdoutSink.pushBytes(bytes);
          }
        },
      });

      const durationMs = performance.now() - startMs;
      this.onAudit?.({
        ts: Date.now(),
        kind: 'exec.end',
        component: 'monty',
        exitCode: 0,
        durationMs,
      });
      return {
        exitCode: 0,
        value: normalizeMontyValue(value),
        stdout: stdoutSink.getText(),
        stderr: stderrSink.getText(),
        stdoutTruncated: stdoutSink.truncated,
        stderrTruncated: stderrSink.truncated,
        durationMs,
      };
    } catch (err) {
      if (externallyAborted || opts.signal?.aborted) {
        shouldRollback = true;
        this.onAudit?.({ ts: Date.now(), kind: 'exec.abort', component: 'monty' });
        throw new HostAbortedError(opts.signal?.reason);
      }

      const isMontyTimeout =
        (err instanceof montyMod.MontyCrashedError &&
          Boolean((err as { timedOut?: boolean }).timedOut)) ||
        (err instanceof montyMod.MontyRuntimeError &&
          timeoutSecs !== undefined &&
          /TimeoutError|time limit|duration/i.test(err.message));

      if (isMontyTimeout) {
        timedOut = true;
        shouldRollback = true;
        const ms = opts.timeoutMs ?? 0;
        this.onAudit?.({ ts: Date.now(), kind: 'exec.timeout', component: 'monty', timeoutMs: ms });
        throw new HostTimeoutError(ms);
      }

      shouldRollback = opts.rollbackOnError !== false;
      const msg = err instanceof Error ? err.message : String(err);
      stderrSink.pushBytes(textEncoder.encode(`${msg}\n`));
      const durationMs = performance.now() - startMs;
      this.onAudit?.({
        ts: Date.now(),
        kind: 'exec.end',
        component: 'monty',
        exitCode: 1,
        durationMs,
      });
      return {
        exitCode: 1,
        value: undefined,
        error: msg,
        stdout: stdoutSink.getText(),
        stderr: stderrSink.getText(),
        stdoutTruncated: stdoutSink.truncated,
        stderrTruncated: stderrSink.truncated,
        durationMs,
      };
    } finally {
      opts.signal?.removeEventListener('abort', onAbort);
      stdoutSink[Symbol.dispose]();
      stderrSink[Symbol.dispose]();
      try {
        await session.close();
      } catch {
        // ignore already closed/crashed worker session
      }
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

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    const p = this.pool;
    this.pool = null;
    this.poolPromise = null;
    if (p) {
      await p.close();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
