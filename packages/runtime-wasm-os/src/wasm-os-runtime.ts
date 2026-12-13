import { performance } from 'node:perf_hooks';
import {
  createKernel,
  type CommandsOption,
  type CreateKernelOptions,
  type HostCommand,
  type HostCommandContext,
  type KernelHandle,
} from 'unkernel';
import { normalizePath, type Vfs } from '@nanocell/vfs';
import {
  HostAbortedError,
  HostTimeoutError,
  WasiHost,
  type AuditSink,
  type WasiHostOptions,
} from '@nanocell/wasi-host';
import { NanocellUnkernelFs } from './vfs-adapter.js';

const DEFAULT_MOUNT_PATH = '/work';
const DEFAULT_MEMORY_MIB = 128;
const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
const textEncoder = new TextEncoder();

export interface WasmOsRuntimeOptions extends Omit<WasiHostOptions, 'vfs'> {
  /** Guest mount point inside Linux where `@nanocell/vfs` is mounted via 9p. Default: `'/work'`. */
  mountPath?: string;
  /** VFS subtree prefix exposed at `mountPath`. Default: `'/'` (entire VFS). */
  vfsBasePrefix?: string;
  /** Guest Linux RAM in MiB. Default: `128` (overridable; unkernel floor is 46 MiB). */
  memoryMiB?: number;
  /** Optional Linux distro image (e.g. Alpine/Debian erofs/ext4). Omit to use unkernel's bundled busybox base initramfs. */
  distro?: CreateKernelOptions['distro'];
  /** Enable kwemu runtime JIT (default `true`). */
  jit?: boolean;
  /** Optional extra `unkernel` createKernel options. */
  kernelOptions?: Partial<CreateKernelOptions>;
}

export interface WasmOsExecOptions {
  /** Working directory inside the Linux guest. Default: `mountPath` (`'/work'`). */
  cwd?: string;
  /** Extra environment variables for the guest process. */
  env?: Record<string, string>;
  /** Optional stdin bytes or UTF-8 string. */
  stdin?: Uint8Array | string;
  /** Wall-clock timeout in milliseconds (sends SIGKILL via AbortSignal on expiry). */
  timeoutMs?: number;
  /** External AbortSignal for cancellation. */
  signal?: AbortSignal;
  /** Maximum stdout/stderr bytes captured. Default: 256 KiB. */
  maxOutputBytes?: number;
  /** Snapshot VFS before exec and rollback on timeout, abort, exception, or non-zero exit. */
  atomic?: boolean;
  /** Rollback VFS on non-zero exit when `atomic: true`. */
  rollbackOnNonZeroExit?: boolean;
}

export interface WasmOsExecResult {
  exitCode: number;
  signal: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
}

async function readReadableStreamToBytes(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
  }
  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0]!;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

/**
 * L3 Fallback Runtime powered by `unkernel` (real Linux kernel compiled to WebAssembly).
 *
 * - **Lazy boot**: constructing `WasmOsRuntime` consumes 0 ms and 0 MB RAM; the Linux
 *   kernel boots on the first `exec()` or explicit `boot()`.
 * - **Direct VFS mount**: mounts `@nanocell/vfs` (including `PolicyVfs`) directly into
 *   Linux at `mountPath` (default `/work`) via 9p — zero file copying, full SQLite
 *   snapshot & rollback compatibility.
 * - **Unified `HostCommandBus`**: bridges TS host commands directly into Linux guest `$PATH`.
 */
export class WasmOsRuntime {
  readonly host: WasiHost;
  readonly mountPath: string;
  private readonly vfsBasePrefix: string;
  private readonly memoryMiB: number;
  private readonly distro?: CreateKernelOptions['distro'];
  private readonly jit: boolean;
  private readonly extraKernelOptions?: Partial<CreateKernelOptions>;
  private readonly onAudit?: AuditSink;

  private kernel: KernelHandle | null = null;
  private bootPromise: Promise<KernelHandle> | null = null;
  private syncedCommands = new Set<string>();
  private lastObservedVfsRev: number | null = null;
  private stopped = false;

  constructor(vfsOrHost: Vfs | WasiHost, opts: WasmOsRuntimeOptions = {}) {
    const {
      mountPath = DEFAULT_MOUNT_PATH,
      vfsBasePrefix = '/',
      memoryMiB = DEFAULT_MEMORY_MIB,
      distro,
      jit = true,
      kernelOptions,
      ...hostOpts
    } = opts;

    this.host =
      vfsOrHost instanceof WasiHost
        ? vfsOrHost
        : new WasiHost({ vfs: vfsOrHost, ...hostOpts });
    this.mountPath = normalizePath(mountPath);
    this.vfsBasePrefix = normalizePath(vfsBasePrefix);
    this.memoryMiB = memoryMiB;
    this.distro = distro;
    this.jit = jit;
    this.extraKernelOptions = kernelOptions;
    this.onAudit = hostOpts.onAudit;
  }

  get booted(): boolean {
    return this.kernel !== null;
  }

  private buildHostCommandBridge(name: string): HostCommand {
    return async (ctx: HostCommandContext) => {
      const stdin = await readReadableStreamToBytes(ctx.stdin);
      const res = await this.host.commandBus.dispatch({
        command: name,
        args: [...ctx.args],
        cwd: ctx.cwd,
        env: { ...ctx.env },
        stdin,
      });
      if (!res) {
        const w = ctx.stderr.getWriter();
        await w.write(textEncoder.encode(`${name}: command not found\n`));
        await w.close();
        return 127;
      }
      if (res.stdout) {
        const w = ctx.stdout.getWriter();
        await w.write(typeof res.stdout === 'string' ? textEncoder.encode(res.stdout) : res.stdout);
        await w.close();
      }
      if (res.stderr) {
        const w = ctx.stderr.getWriter();
        await w.write(typeof res.stderr === 'string' ? textEncoder.encode(res.stderr) : res.stderr);
        await w.close();
      }
      return res.exitCode;
    };
  }

  /** Lazily boot the Wasm-Linux kernel, mount `@nanocell/vfs` over 9p, and register HostCommandBus tools. */
  async boot(): Promise<KernelHandle> {
    if (this.kernel) return this.kernel;
    if (this.bootPromise) return this.bootPromise;

    this.stopped = false;
    this.bootPromise = (async () => {
      const vfsAdapter = new NanocellUnkernelFs(this.host.vfs, this.vfsBasePrefix);
      const initialCommands: CommandsOption = {};
      for (const name of this.host.commandBus.list()) {
        initialCommands[name] = this.buildHostCommandBridge(name);
        this.syncedCommands.add(name);
      }

      const vm = await createKernel({
        memoryMiB: this.memoryMiB,
        cpus: 1,
        distro: this.distro,
        jit: this.jit,
        display: false,
        sound: false,
        soundIn: false,
        camera: false,
        mounts: {
          [this.mountPath]: vfsAdapter,
        },
        commands: initialCommands,
        ...(this.extraKernelOptions ?? {}),
      });

      this.kernel = vm;
      this.lastObservedVfsRev = this.host.rawVfs.getRev();
      return vm;
    })();

    try {
      return await this.bootPromise;
    } catch (err) {
      this.bootPromise = null;
      throw err;
    }
  }

  private async syncNewCommands(vm: KernelHandle): Promise<void> {
    for (const name of this.host.commandBus.list()) {
      if (!this.syncedCommands.has(name)) {
        await vm.addCommand(name, this.buildHostCommandBridge(name));
        this.syncedCommands.add(name);
      }
    }
  }

  /**
   * Execute either a shell command string (via `/bin/sh -c`) or an explicit `[file, ...args]`
   * argv inside the Wasm-Linux VM.
   */
  async exec(
    commandOrArgv: string | readonly [string, ...string[]],
    opts: WasmOsExecOptions = {}
  ): Promise<WasmOsExecResult> {
    if (opts.signal?.aborted) {
      throw new HostAbortedError(opts.signal.reason);
    }

    const startMs = performance.now();
    const file = typeof commandOrArgv === 'string' ? '/bin/sh' : commandOrArgv[0];
    const args =
      typeof commandOrArgv === 'string' ? ['-c', commandOrArgv] : commandOrArgv.slice(1);

    const vm = await this.boot();
    await this.syncNewCommands(vm);

    if (
      this.lastObservedVfsRev !== null &&
      this.host.rawVfs.getRev() !== this.lastObservedVfsRev
    ) {
      // L1/L2/host or VFS rollback mutated the shared VFS outside L3; flush Linux's 9p
      // dentry/inode/page caches so L3 never hits stale `metatimeout=1000` entries.
      await vm.exec('/bin/sh', ['-c', 'echo 3 > /proc/sys/vm/drop_caches'], { cwd: '/' });
    }

    const atomicSnapshot = opts.atomic ? this.host.rawVfs.snapshot('__wasm_os_atomic') : null;
    this.onAudit?.({ ts: Date.now(), kind: 'exec.start', component: 'unkernel', args: [file, ...args] });

    const abortController = new AbortController();
    let timedOut = false;
    let externallyAborted = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const onExternalAbort = () => {
      externallyAborted = true;
      abortController.abort(opts.signal?.reason);
    };
    if (opts.signal) {
      opts.signal.addEventListener('abort', onExternalAbort, { once: true });
    }
    if (opts.timeoutMs !== undefined && opts.timeoutMs > 0) {
      timer = setTimeout(() => {
        timedOut = true;
        abortController.abort(new HostTimeoutError(opts.timeoutMs!));
      }, opts.timeoutMs);
    }

    let runError: unknown = null;
    let exitCode = 0;
    try {
      const res = await vm.exec(file, args, {
        cwd: opts.cwd ?? this.mountPath,
        env: opts.env,
        input: opts.stdin,
        maxBuffer: opts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES,
        signal: abortController.signal,
      });

      exitCode = res.exitCode ?? (res.signal !== null ? 128 + res.signal : 1);
      const durationMs = performance.now() - startMs;
      this.onAudit?.({
        ts: Date.now(),
        kind: 'exec.end',
        component: 'unkernel',
        exitCode,
        durationMs,
      });

      return {
        exitCode,
        signal: res.signal,
        stdout: res.stdout,
        stderr: res.stderr,
        durationMs,
      };
    } catch (err) {
      runError = err;
      if (timedOut) {
        this.onAudit?.({
          ts: Date.now(),
          kind: 'exec.timeout',
          component: 'unkernel',
          timeoutMs: opts.timeoutMs!,
        });
        throw new HostTimeoutError(opts.timeoutMs!);
      }
      if (externallyAborted || opts.signal?.aborted) {
        this.onAudit?.({ ts: Date.now(), kind: 'exec.abort', component: 'unkernel' });
        throw new HostAbortedError(opts.signal?.reason);
      }
      throw err;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      opts.signal?.removeEventListener('abort', onExternalAbort);

      if (atomicSnapshot) {
        const shouldRollback =
          runError !== null ||
          timedOut ||
          externallyAborted ||
          (Boolean(opts.rollbackOnNonZeroExit) && exitCode !== 0);
        if (shouldRollback) {
          this.host.rawVfs.rollback(atomicSnapshot.id);
          this.lastObservedVfsRev = -1;
        } else {
          this.lastObservedVfsRev = this.host.rawVfs.getRev();
        }
        try {
          this.host.rawVfs.deleteSnapshot(atomicSnapshot.id);
        } catch {
          // ignore
        }
      } else {
        this.lastObservedVfsRev = this.host.rawVfs.getRev();
      }
    }
  }

  async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    const vm = this.kernel;
    this.kernel = null;
    this.bootPromise = null;
    this.syncedCommands.clear();
    this.lastObservedVfsRev = null;
    if (vm) {
      await vm.stop({ code: 0, reason: 'nanocell shutdown' });
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.stop();
  }

  [Symbol.dispose](): void {
    void this.stop();
  }
}
