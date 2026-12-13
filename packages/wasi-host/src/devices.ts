import * as crypto from 'node:crypto';
import { FSError } from '@bytecodealliance/preview3-shim/filesystem';
import { normalizePath } from '@nanocell/vfs';
import type { AsyncByteQueue } from './streams.js';

export type VirtualDeviceType = 'character-device' | 'fifo' | 'regular-file';

export interface VirtualDeviceOpenFlags {
  read?: boolean;
  write?: boolean;
  truncate?: boolean;
}

export interface VirtualDeviceIoContext {
  readonly path: string;
  readonly signal?: AbortSignal;
  readonly chunkSize: number;
  /** Pulls chunks from the current WASI component's stdin (`/dev/stdin`, `/dev/fd/0`). */
  readonly readStdin?: () => AsyncIterable<Uint8Array>;
  /** Writes bytes to the current WASI component's stdout (`/dev/stdout`, `/dev/fd/1`). */
  readonly writeStdout?: (chunk: Uint8Array) => Promise<void> | void;
  /** Writes bytes to the current WASI component's stderr (`/dev/stderr`, `/dev/fd/2`). */
  readonly writeStderr?: (chunk: Uint8Array) => Promise<void> | void;
}

export interface VirtualDeviceInstance {
  readonly type: VirtualDeviceType;
  readonly size?: number;
  /** Optional hook run before pulling bytes in `writeViaStream` (e.g. `/dev/full` rejects before accepting bytes). */
  onWriteStart?(ctx: VirtualDeviceIoContext): void;
  /** Return an async iterable of chunks (or a single Uint8Array) for `readViaStream`. */
  read?(offset: bigint, ctx: VirtualDeviceIoContext): AsyncIterable<Uint8Array> | Uint8Array;
  /** Consume a chunk written via `writeViaStream` / `appendViaStream`. */
  write?(chunk: Uint8Array, ctx: VirtualDeviceIoContext): Promise<void> | void;
  /** Called when the guest closes/drops this descriptor. */
  close?(): void;
}

export interface VirtualDeviceSpec {
  readonly type?: VirtualDeviceType;
  /** Called on `openAt`; may throw `FSError` (e.g. `no-such-device` for `/dev/tty`). */
  open(flags: VirtualDeviceOpenFlags, ctx: VirtualDeviceIoContext): VirtualDeviceInstance;
  /** Optional stat metadata override. */
  stat?: () => { type: VirtualDeviceType; size: number };
}

export interface VirtualDirEntry {
  name: string;
  type: VirtualDeviceType | 'directory';
}

export interface DefaultDevicesOptions {
  /**
   * Optional deterministic PRNG seed for `/dev/urandom` & `/dev/random`.
   * When omitted, uses `node:crypto` `randomFillSync` (cryptographically secure).
   */
  randomSeed?: number;
}

function createSplitMix64Filler(seed: number): (buf: Uint8Array) => void {
  let state = BigInt(seed) & 0xffff_ffff_ffff_ffffn;
  return (buf: Uint8Array) => {
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    let i = 0;
    while (i + 8 <= buf.byteLength) {
      state = (state + 0x9e3779b97f4a7c15n) & 0xffff_ffff_ffff_ffffn;
      let z = state;
      z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & 0xffff_ffff_ffff_ffffn;
      z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & 0xffff_ffff_ffff_ffffn;
      z = z ^ (z >> 31n);
      view.setBigUint64(i, z, true);
      i += 8;
    }
    if (i < buf.byteLength) {
      state = (state + 0x9e3779b97f4a7c15n) & 0xffff_ffff_ffff_ffffn;
      let z = state;
      z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & 0xffff_ffff_ffff_ffffn;
      z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & 0xffff_ffff_ffff_ffffn;
      z = z ^ (z >> 31n);
      for (let shift = 0n; i < buf.byteLength; i++, shift += 8n) {
        buf[i] = Number((z >> shift) & 0xffn);
      }
    }
  };
}

/**
 * Pluggable userspace `devfs` registry for `@nanocell/wasi-host`.
 *
 * Supports parent chaining (`new VirtualDeviceRegistry(parent)`) so per-child
 * `/dev/fd/<n>` virtual pipes can overlay the shared host device table with zero
 * cross-process leakage.
 */
export class VirtualDeviceRegistry {
  private readonly parent?: VirtualDeviceRegistry;
  private readonly specs = new Map<string, VirtualDeviceSpec>();

  constructor(parent?: VirtualDeviceRegistry) {
    this.parent = parent;
  }

  register(devicePath: string, spec: VirtualDeviceSpec): this {
    const norm = normalizePath(devicePath);
    if (norm === '/') {
      throw new Error('Cannot register a virtual device at root "/"');
    }
    this.specs.set(norm, spec);
    return this;
  }

  unregister(devicePath: string): boolean {
    return this.specs.delete(normalizePath(devicePath));
  }

  get(devicePath: string): VirtualDeviceSpec | undefined {
    const norm = normalizePath(devicePath);
    return this.specs.get(norm) ?? this.parent?.get(norm);
  }

  has(devicePath: string): boolean {
    return this.get(devicePath) !== undefined;
  }

  private collectAllPaths(out: Map<string, VirtualDeviceSpec>): void {
    if (this.parent) {
      this.parent.collectAllPaths(out);
    }
    for (const [p, spec] of this.specs) {
      out.set(p, spec);
    }
  }

  /** Return all registered `(path, spec)` entries including inherited parent entries. */
  entries(): Array<[string, VirtualDeviceSpec]> {
    const out = new Map<string, VirtualDeviceSpec>();
    this.collectAllPaths(out);
    return [...out.entries()];
  }

  /** True if `dirPath` is a virtual ancestor directory of at least one registered device (e.g. `/dev`, `/dev/fd`). */
  isDirectory(dirPath: string): boolean {
    const norm = normalizePath(dirPath);
    if (norm === '/') return false;
    const prefix = `${norm}/`;
    for (const p of this.specs.keys()) {
      if (p.startsWith(prefix)) return true;
    }
    return this.parent?.isDirectory(norm) ?? false;
  }

  /** List direct children (virtual subdirectories + devices) under `dirPath`. */
  listDirectory(dirPath: string): VirtualDirEntry[] {
    const norm = normalizePath(dirPath);
    const prefix = norm === '/' ? '/' : `${norm}/`;
    const all = new Map<string, VirtualDeviceSpec>();
    this.collectAllPaths(all);

    const children = new Map<string, VirtualDeviceType | 'directory'>();
    for (const [p, spec] of all) {
      if (!p.startsWith(prefix)) continue;
      const rest = p.slice(prefix.length);
      if (!rest) continue;
      const slashIdx = rest.indexOf('/');
      if (slashIdx >= 0) {
        const subDir = rest.slice(0, slashIdx);
        children.set(subDir, 'directory');
      } else {
        const type = spec.stat?.().type ?? spec.type ?? 'character-device';
        children.set(rest, type);
      }
    }

    return [...children.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, type]) => ({ name, type }));
  }

  /** Top-level virtual directories (e.g. `['/dev']`) for preopen exposure when `cwd !== '/'`. */
  topLevelDirs(): string[] {
    const all = new Map<string, VirtualDeviceSpec>();
    this.collectAllPaths(all);
    const tops = new Set<string>();
    for (const p of all.keys()) {
      const seg = p.split('/').filter(Boolean)[0];
      if (seg) tops.add(`/${seg}`);
    }
    return [...tops].sort();
  }

  /** Create a lightweight child overlay inheriting all devices from this registry. */
  createChildOverlay(): VirtualDeviceRegistry {
    return new VirtualDeviceRegistry(this);
  }
}

/**
 * Create a virtual FIFO device backed by an `AsyncByteQueue` (used for `/dev/fd/<n>`
 * cross-component process substitution `<(...)` and `>(...)`).
 */
export function createPipeDeviceSpec(
  queue: AsyncByteQueue,
  direction: 'read' | 'write'
): VirtualDeviceSpec {
  return {
    type: 'fifo',
    stat: () => ({ type: 'fifo', size: 0 }),
    open() {
      if (direction === 'read') {
        let closed = false;
        return {
          type: 'fifo',
          read(_offset, ctx) {
            return (async function* () {
              try {
                while (!ctx.signal?.aborted) {
                  const chunk = await queue.pull();
                  if (chunk === null) break;
                  if (chunk.byteLength > 0) {
                    yield chunk;
                  }
                }
              } finally {
                if (!closed) {
                  closed = true;
                  // If reader stopped early before EOF, abort queue so producer sees broken pipe
                  if (!queue.closed) {
                    queue.abort();
                  }
                }
              }
            })();
          },
          write() {
            throw new FSError('bad-descriptor', 'cannot write to read-only pipe fd');
          },
          close() {
            if (!closed) {
              closed = true;
              if (!queue.closed) {
                queue.abort();
              }
            }
          },
        };
      }

      let closed = false;
      return {
        type: 'fifo',
        read() {
          throw new FSError('bad-descriptor', 'cannot read from write-only pipe fd');
        },
        async write(chunk, ctx) {
          if (ctx.signal?.aborted) {
            throw new FSError('interrupted', 'pipe write aborted');
          }
          const ok = await queue.push(chunk);
          if (!ok) {
            throw new FSError('pipe', 'broken pipe');
          }
        },
        close() {
          if (!closed) {
            closed = true;
            queue.close();
          }
        },
      };
    },
  };
}

/**
 * Register the standard POSIX/Linux virtual devices on a `VirtualDeviceRegistry`:
 * - Byte devices: `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`, `/dev/random`, `/dev/tty`
 * - Process stdio aliases: `/dev/stdin` (`/dev/fd/0`), `/dev/stdout` (`/dev/fd/1`), `/dev/stderr` (`/dev/fd/2`)
 */
export function registerDefaultDevices(
  registry: VirtualDeviceRegistry,
  opts: DefaultDevicesOptions = {}
): VirtualDeviceRegistry {
  const fillRandom =
    opts.randomSeed !== undefined
      ? createSplitMix64Filler(opts.randomSeed)
      : (buf: Uint8Array) => crypto.randomFillSync(buf);

  // /dev/null — read EOF, write discard
  registry.register('/dev/null', {
    type: 'character-device',
    open() {
      return {
        type: 'character-device',
        read: () => new Uint8Array(0),
        write: () => {},
      };
    },
  });

  // /dev/zero — infinite lazy zero stream, write discard
  registry.register('/dev/zero', {
    type: 'character-device',
    open() {
      return {
        type: 'character-device',
        read(_offset, ctx) {
          const chunkLen = Math.min(ctx.chunkSize, 64 * 1024);
          return (async function* () {
            while (!ctx.signal?.aborted) {
              yield new Uint8Array(chunkLen);
            }
          })();
        },
        write: () => {},
      };
    },
  });

  // /dev/full — infinite zero stream on read, always ENOSPC on write
  registry.register('/dev/full', {
    type: 'character-device',
    open() {
      return {
        type: 'character-device',
        onWriteStart() {
          throw new FSError('insufficient-space', 'no space left on device');
        },
        read(_offset, ctx) {
          const chunkLen = Math.min(ctx.chunkSize, 64 * 1024);
          return (async function* () {
            while (!ctx.signal?.aborted) {
              yield new Uint8Array(chunkLen);
            }
          })();
        },
        write() {
          throw new FSError('insufficient-space', 'no space left on device');
        },
      };
    },
  });

  // /dev/urandom & /dev/random — lazy cryptographic (or seeded) random byte stream
  const randomSpec: VirtualDeviceSpec = {
    type: 'character-device',
    open() {
      return {
        type: 'character-device',
        read(_offset, ctx) {
          const chunkLen = Math.min(ctx.chunkSize, 64 * 1024);
          return (async function* () {
            while (!ctx.signal?.aborted) {
              const buf = new Uint8Array(chunkLen);
              fillRandom(buf);
              yield buf;
            }
          })();
        },
        write: () => {},
      };
    },
  };
  registry.register('/dev/urandom', randomSpec);
  registry.register('/dev/random', randomSpec);

  // /dev/tty — non-interactive sandbox has no controlling terminal (ENXIO)
  registry.register('/dev/tty', {
    type: 'character-device',
    open() {
      throw new FSError('no-such-device', 'no controlling terminal');
    },
  });

  // /dev/stdin & /dev/fd/0 — current process stdin
  const stdinSpec: VirtualDeviceSpec = {
    type: 'character-device',
    open() {
      return {
        type: 'character-device',
        read(_offset, ctx) {
          if (!ctx.readStdin) return new Uint8Array(0);
          return ctx.readStdin();
        },
        write() {
          throw new FSError('bad-descriptor', '/dev/stdin is not writable');
        },
      };
    },
  };
  registry.register('/dev/stdin', stdinSpec);
  registry.register('/dev/fd/0', stdinSpec);

  // /dev/stdout & /dev/fd/1 — current process stdout
  const stdoutSpec: VirtualDeviceSpec = {
    type: 'character-device',
    open() {
      return {
        type: 'character-device',
        read: () => new Uint8Array(0),
        async write(chunk, ctx) {
          await ctx.writeStdout?.(chunk);
        },
      };
    },
  };
  registry.register('/dev/stdout', stdoutSpec);
  registry.register('/dev/fd/1', stdoutSpec);

  // /dev/stderr & /dev/fd/2 — current process stderr
  const stderrSpec: VirtualDeviceSpec = {
    type: 'character-device',
    open() {
      return {
        type: 'character-device',
        read: () => new Uint8Array(0),
        async write(chunk, ctx) {
          await ctx.writeStderr?.(chunk);
        },
      };
    },
  };
  registry.register('/dev/stderr', stderrSpec);
  registry.register('/dev/fd/2', stderrSpec);

  return registry;
}

export function createDefaultDeviceRegistry(opts?: DefaultDevicesOptions): VirtualDeviceRegistry {
  return registerDefaultDevices(new VirtualDeviceRegistry(), opts);
}
