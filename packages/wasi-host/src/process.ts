import type { Vfs } from '@nanocell/vfs';
import { makeDisposablePromise, type DisposablePromise } from './clocks.js';
import type { HostCommandBus } from './command-bus.js';
import { createPipeDeviceSpec, type VirtualDeviceRegistry } from './devices.js';
import type { JcoCliComponentInstance, JcoInstantiateFn } from './host.js';
import { AsyncByteQueue, QueuedByteSink } from './streams.js';

export type ExtraFdMode = 'read' | 'write';

export interface HostSpawnRequest {
  program: string;
  argv0: string;
  args: string[];
  env: Array<[string, string]>;
  cwd: string;
  hasStdin: boolean;
  /** Extra inherited FDs (`fd >= 3`) exposed to the child as virtual `/dev/fd/<n>` pipes. */
  extraFds?: Array<[number, ExtraFdMode]>;
}

export interface WasiBinaryCustomRunContext {
  cmdName: string;
  req: HostSpawnRequest;
  env: Record<string, string>;
  cwd: string;
  vfs: Vfs;
  devices?: VirtualDeviceRegistry;
  stdinQueue: AsyncByteQueue;
  stdoutQueue: AsyncByteQueue;
  stderrQueue: AsyncByteQueue;
  signal: AbortSignal;
  timeoutMs?: number;
  delegate: ChildRunDelegate;
}

export interface WasiBinaryEntry {
  /** Component loader (supports lazy dynamic import + module caching). */
  load: () => Promise<{
    instantiate: JcoInstantiateFn<JcoCliComponentInstance>;
    getCoreModule: (filename: string) => WebAssembly.Module;
  }>;
  /**
   * Optional argv builder receiving the requested command name + args.
   * Defaults to `[cmdName, ...req.args]`. For multicall binaries like `coreutils`,
   * return `['coreutils', cmdName, ...req.args]` or `[cmdName, ...req.args]`.
   */
  buildArgs?: (cmdName: string, req: HostSpawnRequest) => string[];
  /**
   * Optional custom runner invoked instead of a single direct `runChildComponent` call.
   * Used by thin CLI compatibility adapters (e.g. GNU `grep` over `ripgrep`).
   */
  run?: (ctx: WasiBinaryCustomRunContext) => Promise<number>;
  /** Optional display name for audit logs. */
  componentName?: string;
}

/**
 * Registry mapping command names (e.g. `sort`, `rg`, `sed`, `diff`, `awk`, `jq`)
 * to WASI 0.3 CLI component binaries.
 */
export class WasiBinaryRegistry {
  private readonly entries = new Map<string, WasiBinaryEntry>();

  register(name: string, entry: WasiBinaryEntry): this {
    this.entries.set(name, entry);
    return this;
  }

  registerMany(names: readonly string[], entry: WasiBinaryEntry): this {
    for (const name of names) {
      this.entries.set(name, entry);
    }
    return this;
  }

  get(name: string): WasiBinaryEntry | undefined {
    return this.entries.get(name);
  }

  has(name: string): boolean {
    return this.entries.has(name);
  }

  list(): string[] {
    return [...this.entries.keys()];
  }
}

export interface ChildRunDelegate {
  runChildComponent(
    instantiate: JcoInstantiateFn<JcoCliComponentInstance>,
    getCoreModule: (filename: string) => WebAssembly.Module,
    opts: {
      componentName: string;
      args: string[];
      env: Record<string, string>;
      cwd: string;
      devices?: VirtualDeviceRegistry;
      stdinQueue: AsyncByteQueue;
      stdoutSink: QueuedByteSink;
      stderrSink: QueuedByteSink;
      signal: AbortSignal;
      timeoutMs?: number;
    }
  ): Promise<number>;
}

const textEncoder = new TextEncoder();

function resolveCommandName(req: HostSpawnRequest): string {
  const raw = req.argv0 || req.program;
  const slashIdx = raw.lastIndexOf('/');
  return slashIdx >= 0 ? raw.slice(slashIdx + 1) : raw;
}

export class ManagedChildProcess {
  readonly stdinQueue: AsyncByteQueue;
  readonly stdoutQueue: AsyncByteQueue;
  readonly stderrQueue: AsyncByteQueue;
  readonly extraFdQueues: ReadonlyMap<number, { mode: ExtraFdMode; queue: AsyncByteQueue }>;
  private readonly abortController: AbortController;
  private readonly onDisposeCallback: () => void;
  private readonly notifyProgress: () => void;
  private exitCode: number | undefined = undefined;
  private disposed = false;
  readonly done: Promise<void>;

  constructor(opts: {
    parentSignal: AbortSignal;
    notifyProgress: () => void;
    onDispose: () => void;
    extraFds?: Array<[number, ExtraFdMode]>;
    start: (
      stdinQueue: AsyncByteQueue,
      stdoutQueue: AsyncByteQueue,
      stderrQueue: AsyncByteQueue,
      extraFdQueues: ReadonlyMap<number, { mode: ExtraFdMode; queue: AsyncByteQueue }>,
      signal: AbortSignal
    ) => Promise<number>;
  }) {
    this.notifyProgress = opts.notifyProgress;
    this.onDisposeCallback = opts.onDispose;
    const abortController = new AbortController();
    this.abortController = abortController;

    const stdinQueue = new AsyncByteQueue({
      highWaterMark: 64 * 1024,
      onChange: opts.notifyProgress,
    });
    const stdoutQueue = new AsyncByteQueue({
      highWaterMark: 64 * 1024,
      onChange: opts.notifyProgress,
    });
    const stderrQueue = new AsyncByteQueue({
      highWaterMark: 64 * 1024,
      onChange: opts.notifyProgress,
    });
    const extraFdQueues = new Map<number, { mode: ExtraFdMode; queue: AsyncByteQueue }>();
    for (const [fd, mode] of opts.extraFds ?? []) {
      extraFdQueues.set(fd, {
        mode,
        queue: new AsyncByteQueue({
          highWaterMark: 64 * 1024,
          onChange: opts.notifyProgress,
        }),
      });
    }
    this.stdinQueue = stdinQueue;
    this.stdoutQueue = stdoutQueue;
    this.stderrQueue = stderrQueue;
    this.extraFdQueues = extraFdQueues;

    const onParentAbort = () => {
      abortController.abort(opts.parentSignal.reason);
      stdinQueue.abort();
      stdoutQueue.abort();
      stderrQueue.abort();
      for (const entry of extraFdQueues.values()) {
        entry.queue.abort();
      }
    };
    if (opts.parentSignal.aborted) {
      onParentAbort();
    } else {
      opts.parentSignal.addEventListener('abort', onParentAbort, { once: true });
    }

    this.done = (async () => {
      try {
        const code = await opts.start(
          stdinQueue,
          stdoutQueue,
          stderrQueue,
          extraFdQueues,
          abortController.signal
        );
        this.exitCode = code;
      } catch (err) {
        if (!abortController.signal.aborted) {
          const msg = err instanceof Error ? err.message : String(err);
          stderrQueue.tryPush(textEncoder.encode(`${msg}\n`), false);
        }
        this.exitCode = abortController.signal.aborted ? 130 : 1;
      } finally {
        opts.parentSignal.removeEventListener('abort', onParentAbort);
        stdoutQueue.close();
        stderrQueue.close();
        for (const entry of extraFdQueues.values()) {
          if (entry.mode === 'write') {
            entry.queue.close();
          } else {
            entry.queue.abort();
          }
        }
        opts.notifyProgress();
      }
    })();
  }

  /** Push a chunk of stdin bytes into the child's stdin queue. Returns false if backpressured. */
  writeStdin(chunk: Uint8Array): boolean {
    if (this.disposed || this.stdinQueue.closed || this.stdinQueue.aborted) {
      throw 'broken pipe';
    }
    if (this.stdinQueue.isFull) {
      return false;
    }
    return this.stdinQueue.tryPush(chunk, false);
  }

  closeStdin(): void {
    this.stdinQueue.close();
  }

  /** Push bytes into a readable extra FD (`/dev/fd/<fd>`) for `<(...)` process substitution. */
  writeFd(fd: number, chunk: Uint8Array): boolean {
    const entry = this.extraFdQueues.get(fd);
    if (!entry || entry.mode !== 'read' || this.disposed || entry.queue.closed || entry.queue.aborted) {
      throw 'broken pipe';
    }
    if (entry.queue.isFull) {
      return false;
    }
    return entry.queue.tryPush(chunk, false);
  }

  /** Close a readable extra FD (`/dev/fd/<fd>`) signaling EOF to the child reader. */
  closeFd(fd: number): void {
    const entry = this.extraFdQueues.get(fd);
    if (entry) {
      entry.queue.close();
    }
  }

  /** Pull bytes written by the child to a writable extra FD (`/dev/fd/<fd>`) for `>(...)`. */
  tryReadFd(fd: number, maxBytes: number) {
    const entry = this.extraFdQueues.get(fd);
    if (!entry || entry.mode !== 'write') {
      return { tag: 'eof' as const };
    }
    return entry.queue.tryPull(maxBytes);
  }

  tryReadStdout(maxBytes: number) {
    return this.stdoutQueue.tryPull(maxBytes);
  }

  tryReadStderr(maxBytes: number) {
    return this.stderrQueue.tryPull(maxBytes);
  }

  tryWait(): number | undefined {
    return this.exitCode;
  }

  kill(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.abortController.abort(new Error('child process disposed'));
    this.stdinQueue.abort();
    this.stdoutQueue.abort();
    this.stderrQueue.abort();
    for (const entry of this.extraFdQueues.values()) {
      entry.queue.abort();
    }
    this.onDisposeCallback();
    this.notifyProgress();
  }

  [Symbol.dispose](): void {
    this.kill();
  }
}

export class HostProcessTable {
  private readonly binaries?: WasiBinaryRegistry;
  private readonly commandBus: HostCommandBus;
  private readonly vfs: Vfs;
  private readonly devices?: VirtualDeviceRegistry;
  private readonly delegate: ChildRunDelegate;
  private readonly parentSignal: AbortSignal;
  private readonly getRemainingTimeoutMs: () => number | undefined;
  private readonly beforeSpawn?: () => Promise<void> | void;

  private readonly activeChildren = new Set<ManagedChildProcess>();
  private progressSeq = 0n;
  private waiters: Array<(seq: bigint) => void> = [];

  constructor(opts: {
    binaries?: WasiBinaryRegistry;
    commandBus: HostCommandBus;
    vfs: Vfs;
    devices?: VirtualDeviceRegistry;
    delegate: ChildRunDelegate;
    parentSignal: AbortSignal;
    getRemainingTimeoutMs: () => number | undefined;
    beforeSpawn?: () => Promise<void> | void;
  }) {
    this.binaries = opts.binaries;
    this.commandBus = opts.commandBus;
    this.vfs = opts.vfs;
    this.devices = opts.devices;
    this.delegate = opts.delegate;
    this.parentSignal = opts.parentSignal;
    this.getRemainingTimeoutMs = opts.getRemainingTimeoutMs;
    this.beforeSpawn = opts.beforeSpawn;

    this.parentSignal.addEventListener(
      'abort',
      () => {
        this.disposeAllSync();
      },
      { once: true }
    );
  }

  get activeChildCount(): number {
    return this.activeChildren.size;
  }

  private readonly notifyProgress = (): void => {
    this.progressSeq += 1n;
    if (this.waiters.length === 0) return;
    const seq = this.progressSeq;
    const list = this.waiters;
    this.waiters = [];
    for (const resolve of list) resolve(seq);
  };

  readonly getProgressSeq = (): bigint => this.progressSeq;

  readonly waitProgress = (sinceSeq: bigint): DisposablePromise<bigint> => {
    if (this.progressSeq !== sinceSeq || this.parentSignal.aborted) {
      return makeDisposablePromise(Promise.resolve(this.progressSeq), () => {});
    }
    let settled = false;
    let resolver: ((seq: bigint) => void) | null = null;
    const finish = (seq: bigint) => {
      if (settled) return;
      settled = true;
      if (resolver) {
        const idx = this.waiters.indexOf(resolver);
        if (idx >= 0) this.waiters.splice(idx, 1);
      }
      resolveOuter(seq);
    };
    let resolveOuter!: (seq: bigint) => void;
    const p = new Promise<bigint>((resolve) => {
      resolveOuter = resolve;
      resolver = (seq) => finish(seq);
      this.waiters.push(resolver);
    });
    return makeDisposablePromise(p, () => finish(this.progressSeq));
  };

  readonly spawn = (req: HostSpawnRequest): ManagedChildProcess => {
    if (this.parentSignal.aborted) {
      throw 'process aborted';
    }

    const cmdName = resolveCommandName(req);
    const binEntry = this.binaries?.get(cmdName) ?? this.binaries?.get(req.program);

    if (binEntry) {
      const envObj: Record<string, string> = {};
      for (const [k, v] of req.env) {
        envObj[k] = v;
      }
      const args = binEntry.buildArgs ? binEntry.buildArgs(cmdName, req) : [cmdName, ...req.args];
      const child = new ManagedChildProcess({
        parentSignal: this.parentSignal,
        notifyProgress: this.notifyProgress,
        onDispose: () => this.activeChildren.delete(child),
        extraFds: req.extraFds,
        start: async (stdinQueue, stdoutQueue, stderrQueue, extraFdQueues, signal) => {
          if (!req.hasStdin) {
            stdinQueue.close();
          }
          await this.beforeSpawn?.();

          // Build per-child devfs overlay exposing `/dev/fd/<n>` virtual pipes for inherited FDs
          let childDevices = this.devices;
          if (extraFdQueues.size > 0 && this.devices) {
            const overlay = this.devices.createChildOverlay();
            for (const [fd, { mode, queue }] of extraFdQueues) {
              overlay.register(`/dev/fd/${fd}`, createPipeDeviceSpec(queue, mode));
            }
            childDevices = overlay;
          }

          if (binEntry.run) {
            return binEntry.run({
              cmdName,
              req,
              env: envObj,
              cwd: req.cwd || '/',
              vfs: this.vfs,
              devices: childDevices,
              stdinQueue,
              stdoutQueue,
              stderrQueue,
              signal,
              timeoutMs: this.getRemainingTimeoutMs(),
              delegate: this.delegate,
            });
          }
          const loaded = await binEntry.load();
          const stdoutSink = new QueuedByteSink(stdoutQueue, signal);
          const stderrSink = new QueuedByteSink(stderrQueue, signal);
          return this.delegate.runChildComponent(loaded.instantiate, loaded.getCoreModule, {
            componentName: binEntry.componentName ?? cmdName,
            args,
            env: envObj,
            cwd: req.cwd || '/',
            devices: childDevices,
            stdinQueue,
            stdoutSink,
            stderrSink,
            signal,
            timeoutMs: this.getRemainingTimeoutMs(),
          });
        },
      });
      this.activeChildren.add(child);
      void child.done.finally(() => this.activeChildren.delete(child));
      return child;
    }

    if (this.commandBus.hasHandlerFor(cmdName)) {
      const envObj: Record<string, string> = {};
      for (const [k, v] of req.env) {
        envObj[k] = v;
      }
      const child = new ManagedChildProcess({
        parentSignal: this.parentSignal,
        notifyProgress: this.notifyProgress,
        onDispose: () => this.activeChildren.delete(child),
        extraFds: req.extraFds,
        start: async (stdinQueue, stdoutQueue, stderrQueue, _extraFdQueues, signal) => {
          await this.beforeSpawn?.();
          const chunks: Uint8Array[] = [];
          let total = 0;
          if (req.hasStdin) {
            while (!signal.aborted) {
              const chunk = await stdinQueue.pull();
              if (chunk === null) break;
              chunks.push(chunk);
              total += chunk.byteLength;
            }
          } else {
            stdinQueue.close();
          }
          const stdinBuf = new Uint8Array(total);
          let off = 0;
          for (const c of chunks) {
            stdinBuf.set(c, off);
            off += c.byteLength;
          }
          const res = await this.commandBus.dispatch({
            command: cmdName,
            args: req.args,
            env: envObj,
            cwd: req.cwd || '/',
            stdin: stdinBuf,
          });
          if (!res) {
            stderrQueue.tryPush(textEncoder.encode(`${cmdName}: command not found\n`), false);
            return 127;
          }
          if (res.stdout) {
            const bytes =
              typeof res.stdout === 'string' ? textEncoder.encode(res.stdout) : res.stdout;
            await stdoutQueue.push(bytes);
          }
          if (res.stderr) {
            const bytes =
              typeof res.stderr === 'string' ? textEncoder.encode(res.stderr) : res.stderr;
            await stderrQueue.push(bytes);
          }
          return res.exitCode;
        },
      });
      this.activeChildren.add(child);
      void child.done.finally(() => this.activeChildren.delete(child));
      return child;
    }

    throw `ENOENT:${cmdName}: command not found`;
  };

  /** Exported as `imports['nanocell:host/process']` for jco components. */
  toWasiImport() {
    return {
      Child: ManagedChildProcess,
      spawn: this.spawn,
      getProgressSeq: this.getProgressSeq,
      waitProgress: this.waitProgress,
    };
  }

  private disposeAllSync(): void {
    for (const child of [...this.activeChildren]) {
      child.kill();
    }
    this.activeChildren.clear();
    this.notifyProgress();
  }

  async disposeAll(): Promise<void> {
    const pending = [...this.activeChildren].map((c) => c.done);
    this.disposeAllSync();
    if (pending.length > 0) {
      await Promise.race([
        Promise.allSettled(pending),
        new Promise<void>((r) => setImmediate(r)),
      ]);
    }
  }

  [Symbol.dispose](): void {
    this.disposeAllSync();
  }
}
