import { normalizePath } from '@nanocell/vfs';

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
}

export interface VirtualDeviceInstance {
  readonly type: VirtualDeviceType;
  readonly size?: number;
  /** Optional hook run before accepting writes (e.g. throw `VfsError('ENOSPC', ...)`). */
  onWriteStart?(ctx: VirtualDeviceIoContext): void;
  /** Return bytes (or an async iterable of chunks) on read. */
  read?(offset: bigint, ctx: VirtualDeviceIoContext): AsyncIterable<Uint8Array> | Uint8Array;
  /** Consume a chunk written to this device. */
  write?(chunk: Uint8Array, ctx: VirtualDeviceIoContext): Promise<void> | void;
  /** Called when the guest closes/drops this descriptor. */
  close?(): void;
}

export interface VirtualDeviceSpec {
  readonly type?: VirtualDeviceType;
  /** Called on open; may throw `VfsError` to surface POSIX errnos into the guest. */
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
   * Optional deterministic PRNG seed forwarded to Rust's native `/dev/urandom` & `/dev/random`.
   * When omitted, Rust uses OS cryptographic randomness.
   */
  randomSeed?: number;
}

/**
 * Custom userspace `devfs` registry for registering host-backed virtual devices under `/dev/...`
 * (Plan 9 "everything is a file" style).
 *
 * Standard POSIX devices (`/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`, `/dev/random`,
 * `/dev/tty`, `/dev/stdin`, `/dev/stdout`, `/dev/stderr`, `/dev/fd/{0,1,2}`) are provided natively
 * in Rust by `NativeDeviceRegistry` with zero JS crossings.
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

  /** Return all registered custom `(path, spec)` entries including inherited parent entries. */
  entries(): Array<[string, VirtualDeviceSpec]> {
    const out = new Map<string, VirtualDeviceSpec>();
    this.collectAllPaths(out);
    return [...out.entries()];
  }

  /** True if `dirPath` is a virtual ancestor directory of at least one custom device. */
  isDirectory(dirPath: string): boolean {
    const norm = normalizePath(dirPath);
    if (norm === '/') return false;
    const prefix = `${norm}/`;
    for (const p of this.specs.keys()) {
      if (p.startsWith(prefix)) return true;
    }
    return this.parent?.isDirectory(norm) ?? false;
  }

  /** List direct children (virtual subdirectories + custom devices) under `dirPath`. */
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
        children.set(rest.slice(0, slashIdx), 'directory');
      } else {
        const type = spec.stat?.().type ?? spec.type ?? 'character-device';
        children.set(rest, type);
      }
    }

    return [...children.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, type]) => ({ name, type }));
  }

  /** Create a lightweight child overlay inheriting all custom devices from this registry. */
  createChildOverlay(): VirtualDeviceRegistry {
    return new VirtualDeviceRegistry(this);
  }
}
