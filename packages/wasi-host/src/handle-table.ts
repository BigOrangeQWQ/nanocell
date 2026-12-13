import { FSError } from '@bytecodealliance/preview3-shim/filesystem';
import { future } from '@bytecodealliance/preview3-shim/future';
import { StreamReader } from '@bytecodealliance/preview3-shim/stream';
import {
  VfsError,
  dirname,
  isInodeVfs,
  joinPath,
  normalizePath,
  type FileType,
  type InodeVfs,
  type Vfs,
  type VfsStat,
} from '@nanocell/vfs';
import type { AuditSink } from './audit.js';
import { makeDisposablePromise } from './clocks.js';
import type {
  VirtualDeviceInstance,
  VirtualDeviceIoContext,
  VirtualDeviceRegistry,
  VirtualDeviceType,
} from './devices.js';
import { throwWasiFsError, toWasiErrorTag } from './errors.js';
import { PolicyVfs } from './policy.js';
import {
  DEFAULT_STREAM_CHUNK_SIZE,
  consumeByteStream,
  disposeStreamReader,
  type JcoStreamReader,
} from './streams.js';

export type HandleState = 'open' | 'closing' | 'closed';

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

export function toSafeOffset(value: bigint): number {
  if (value < 0n) {
    throw new FSError('invalid', 'negative offset');
  }
  if (value > MAX_SAFE_BIGINT) {
    throw new FSError('file-too-large', 'offset exceeds safe integer range');
  }
  return Number(value);
}

export interface WasiDescriptorFlags {
  read?: boolean;
  write?: boolean;
  fileIntegritySync?: boolean;
  dataIntegritySync?: boolean;
  requestedWriteSync?: boolean;
  mutateDirectory?: boolean;
}

export interface WasiOpenFlags {
  create?: boolean;
  directory?: boolean;
  exclusive?: boolean;
  truncate?: boolean;
}

export interface WasiPathFlags {
  symlinkFollow?: boolean;
}

interface ActiveWriteEntry {
  handle: ManagedDescriptor;
  promise: Promise<unknown>;
  reader: JcoStreamReader;
}

export interface HandleTableStdio {
  readStdin?: () => AsyncIterable<Uint8Array>;
  writeStdout?: (chunk: Uint8Array) => Promise<void> | void;
  writeStderr?: (chunk: Uint8Array) => Promise<void> | void;
}

export interface HandleTableOptions {
  /** Max simultaneously open WASI descriptors. Default: 256. */
  maxOpenHandles?: number;
  /** Chunk size for file streaming reads/writes. Default: 64 KiB. */
  chunkSize?: number;
  onAudit?: AuditSink;
  signal?: AbortSignal;
  /** Optional userspace `devfs` registry for virtual devices (`/dev/*`, `/dev/fd/*`). */
  devices?: VirtualDeviceRegistry;
  /** Process stdio hooks used by `/dev/stdin`, `/dev/stdout`, `/dev/stderr`. */
  stdio?: HandleTableStdio;
}

function toWasiDescriptorType(
  type: FileType | VirtualDeviceType | 'directory'
): { tag: 'directory' | 'symbolic-link' | 'regular-file' } {
  if (type === 'dir' || type === 'directory') return { tag: 'directory' };
  if (type === 'symlink') return { tag: 'symbolic-link' };
  // On wasm32-wasip3 (`target_os = "wasi"`), Rust's std `FileType` lacks Unix `is_char_device()`
  // / `is_fifo()`, so tools like `uutils/cat` reject non-regular files with `UnknownFiletype`.
  // Presenting byte devices and virtual `/dev/fd` pipes as `regular-file` keeps all WASI tools compatible.
  return { tag: 'regular-file' };
}

function syntheticVirtualIno(virtualPath: string): bigint {
  // Deterministic FNV-1a 64-bit hash in high range so it never collides with SQLite inodes
  let h = 0xcbf29ce484222325n;
  for (let i = 0; i < virtualPath.length; i++) {
    h ^= BigInt(virtualPath.charCodeAt(i));
    h = (h * 0x100000001b3n) & 0xffff_ffff_ffff_ffffn;
  }
  return h | 0x8000_0000_0000_0000n;
}

function toVirtualWasiStat(type: VirtualDeviceType | 'directory', size: number) {
  const now = msToInstant(Date.now());
  return {
    type: toWasiDescriptorType(type),
    linkCount: type === 'directory' ? 2n : 1n,
    size: BigInt(size),
    dataAccessTimestamp: now,
    dataModificationTimestamp: now,
    statusChangeTimestamp: now,
  };
}

function msToInstant(ms: number): { seconds: bigint; nanoseconds: number } {
  const safe = Math.max(0, Math.floor(ms));
  return {
    seconds: BigInt(Math.floor(safe / 1000)),
    nanoseconds: (safe % 1000) * 1_000_000,
  };
}

function toWasiStat(st: VfsStat) {
  return {
    type: toWasiDescriptorType(st.type),
    linkCount: BigInt(st.nlink),
    size: BigInt(st.size),
    dataAccessTimestamp: msToInstant(st.atimeMs),
    dataModificationTimestamp: msToInstant(st.mtimeMs),
    statusChangeTimestamp: msToInstant(st.ctimeMs),
  };
}

/**
 * Managed WASI 0.3 HandleTable enforcing:
 * - Strict `open -> closing -> closed` descriptor lifecycle
 * - Inode-backed handles for true POSIX open-unlink & rename-while-open semantics
 * - `maxOpenHandles` quota guardrail
 * - Deadlock-free Read-Your-Own-Writes barrier
 * - Deterministic teardown on exit/timeout with zero leaked handles
 */
export class HandleTable {
  readonly maxOpenHandles: number;
  readonly chunkSize: number;
  readonly onAudit?: AuditSink;
  readonly signal?: AbortSignal;
  readonly devices?: VirtualDeviceRegistry;
  readonly stdio?: HandleTableStdio;

  private readonly handles = new Set<ManagedDescriptor>();
  private readonly writesByPath = new Map<string, Set<ActiveWriteEntry>>();
  private readonly writesByIno = new Map<number, Set<ActiveWriteEntry>>();
  private readonly allWrites = new Set<ActiveWriteEntry>();
  private peakHandles = 0;

  constructor(opts: HandleTableOptions = {}) {
    this.maxOpenHandles = opts.maxOpenHandles ?? 256;
    this.chunkSize = opts.chunkSize ?? DEFAULT_STREAM_CHUNK_SIZE;
    this.onAudit = opts.onAudit;
    this.signal = opts.signal;
    this.devices = opts.devices;
    this.stdio = opts.stdio;
  }

  /** Enforce explicit PolicyVfs rules on virtual devices (ignoring `defaultAccess`). */
  assertDevicePolicy(vfs: Vfs, devicePath: string, write: boolean): void {
    if (!(vfs instanceof PolicyVfs)) return;
    const explicit = vfs.resolveExplicitAccess(devicePath);
    if (explicit === 'deny') {
      this.onAudit?.({
        ts: Date.now(),
        kind: 'fs.denied',
        path: devicePath,
        op: 'device.open',
        reason: 'policy deny',
      });
      throw new FSError('access', `access denied to virtual device '${devicePath}'`);
    }
    if (write && explicit === 'ro') {
      this.onAudit?.({
        ts: Date.now(),
        kind: 'fs.denied',
        path: devicePath,
        op: 'device.write',
        reason: 'policy read-only',
      });
      throw new FSError('read-only', `virtual device '${devicePath}' is read-only`);
    }
  }

  isDeviceDenied(vfs: Vfs, devicePath: string): boolean {
    if (!(vfs instanceof PolicyVfs)) return false;
    return vfs.resolveExplicitAccess(devicePath) === 'deny';
  }

  makeDeviceIoContext(devicePath: string): VirtualDeviceIoContext {
    return {
      path: devicePath,
      signal: this.signal,
      chunkSize: this.chunkSize,
      readStdin: this.stdio?.readStdin,
      writeStdout: this.stdio?.writeStdout,
      writeStderr: this.stdio?.writeStderr,
    };
  }

  get activeHandleCount(): number {
    return this.handles.size;
  }

  get activeWriteCount(): number {
    return this.allWrites.size;
  }

  get peakHandleCount(): number {
    return this.peakHandles;
  }

  register(handle: ManagedDescriptor): void {
    if (this.handles.size >= this.maxOpenHandles) {
      this.onAudit?.({
        ts: Date.now(),
        kind: 'fs.quota',
        path: handle.path,
        limit: `maxOpenHandles=${this.maxOpenHandles}`,
      });
      throw new FSError('quota', `maxOpenHandles limit exceeded (${this.maxOpenHandles})`);
    }
    this.handles.add(handle);
    if (this.handles.size > this.peakHandles) {
      this.peakHandles = this.handles.size;
    }
  }

  unregister(handle: ManagedDescriptor): void {
    this.handles.delete(handle);
  }

  trackWrite<T>(
    handle: ManagedDescriptor,
    filePath: string,
    ino: number | null,
    reader: JcoStreamReader,
    promise: Promise<T>
  ): Promise<T> {
    const norm = normalizePath(filePath);
    const entry: ActiveWriteEntry = { handle, promise, reader };

    let pathSet = this.writesByPath.get(norm);
    if (!pathSet) {
      pathSet = new Set();
      this.writesByPath.set(norm, pathSet);
    }
    pathSet.add(entry);

    let inoSet: Set<ActiveWriteEntry> | undefined;
    if (ino !== null) {
      inoSet = this.writesByIno.get(ino);
      if (!inoSet) {
        inoSet = new Set();
        this.writesByIno.set(ino, inoSet);
      }
      inoSet.add(entry);
    }

    this.allWrites.add(entry);

    const cleanup = () => {
      pathSet?.delete(entry);
      if (pathSet && pathSet.size === 0) this.writesByPath.delete(norm);
      if (ino !== null && inoSet) {
        inoSet.delete(entry);
        if (inoSet.size === 0) this.writesByIno.delete(ino);
      }
      this.allWrites.delete(entry);
      handle._onWriteSettled(promise);
    };
    promise.then(cleanup, cleanup);
    return promise;
  }

  private async drainEntries(entries: Iterable<ActiveWriteEntry>): Promise<void> {
    const closingPromises: Promise<unknown>[] = [];
    const openPromises: Promise<unknown>[] = [];

    for (const entry of entries) {
      if (entry.handle.state === 'closing') {
        closingPromises.push(entry.promise);
      } else if (entry.handle.state === 'open') {
        openPromises.push(entry.promise);
      }
    }

    if (closingPromises.length > 0) {
      await Promise.allSettled(closingPromises);
    }

    if (openPromises.length > 0) {
      await Promise.race([
        Promise.allSettled(openPromises),
        new Promise<void>((resolve) => setImmediate(resolve)),
      ]);
    }
  }

  async flushPathForRead(filePath: string): Promise<void> {
    const norm = normalizePath(filePath);
    const set = this.writesByPath.get(norm);
    if (!set || set.size === 0) return;
    await this.drainEntries([...set]);
  }

  async flushInodeForRead(ino: number, fallbackPath: string): Promise<void> {
    const inoSet = this.writesByIno.get(ino);
    if (inoSet && inoSet.size > 0) {
      await this.drainEntries([...inoSet]);
      return;
    }
    await this.flushPathForRead(fallbackPath);
  }

  /** Flush all pending closing writes (and yield one turn for open writes) before spawning a child process. */
  async flushAllWrites(): Promise<void> {
    if (this.allWrites.size === 0) return;
    await this.drainEntries([...this.allWrites]);
  }

  async disposeAll(forceAbort = false): Promise<{ closedHandles: number }> {
    const closedHandles = this.handles.size;

    if (forceAbort || this.signal?.aborted) {
      for (const entry of [...this.allWrites]) {
        disposeStreamReader(entry.reader);
      }
      for (const h of [...this.handles]) {
        h._forceClose();
      }
      if (this.allWrites.size > 0) {
        await Promise.race([
          Promise.allSettled([...this.allWrites].map((e) => e.promise)),
          new Promise<void>((r) => setImmediate(r)),
        ]);
      }
      this.allWrites.clear();
      this.writesByPath.clear();
      this.writesByIno.clear();
      this.handles.clear();
      return { closedHandles };
    }

    for (const h of [...this.handles]) {
      h.close();
    }
    while (this.allWrites.size > 0) {
      await Promise.allSettled([...this.allWrites].map((e) => e.promise));
    }
    for (const h of [...this.handles]) {
      h._forceClose();
    }
    this.handles.clear();
    return { closedHandles };
  }

  [Symbol.dispose](): void {
    void this.disposeAll(true);
  }
}

/**
 * Managed WASI 0.3 `wasi:filesystem/types#descriptor`.
 * Binds to an inode handle when the underlying VFS implements `InodeVfs`,
 * guaranteeing true POSIX open-unlink and rename-while-open semantics.
 */
export class ManagedDescriptor {
  readonly vfs: Vfs;
  readonly path: string;
  readonly flags: WasiDescriptorFlags;
  readonly table: HandleTable;
  readonly ino: number | null;
  private readonly virtualDevice: VirtualDeviceInstance | null;
  private readonly isVirtualDir: boolean;

  private _state: HandleState = 'open';
  private readonly ownWrites = new Set<Promise<unknown>>();
  private inodeReleased = false;
  private deviceClosed = false;

  constructor(
    vfs: Vfs,
    path: string,
    table: HandleTable,
    flags: WasiDescriptorFlags = { read: true, write: true, mutateDirectory: true },
    followLast = true,
    virtual?: { device?: VirtualDeviceInstance; isDir?: boolean }
  ) {
    this.vfs = vfs;
    this.path = normalizePath(path);
    this.table = table;
    this.flags = flags;
    this.virtualDevice = virtual?.device ?? null;
    this.isVirtualDir = Boolean(virtual?.isDir);

    // Bind to inode when backed by a real VFS entry (skip for virtual devfs descriptors)
    let boundIno: number | null = null;
    if (!this.virtualDevice && !this.isVirtualDir && isInodeVfs(vfs)) {
      try {
        boundIno = vfs.openInode(this.path, followLast);
      } catch {
        boundIno = null;
      }
    }
    this.ino = boundIno;

    try {
      this.table.register(this);
    } catch (err) {
      this.releaseResources();
      throw err;
    }
  }

  get state(): HandleState {
    return this._state;
  }

  private releaseResources(): void {
    if (!this.deviceClosed && this.virtualDevice) {
      this.deviceClosed = true;
      try {
        this.virtualDevice.close?.();
      } catch {
        // ignore virtual device close errors
      }
    }
    if (!this.inodeReleased && this.ino !== null && isInodeVfs(this.vfs)) {
      this.inodeReleased = true;
      this.vfs.closeInode(this.ino);
    }
  }

  private assertOpen(): void {
    if (this._state !== 'open') {
      throw new FSError('bad-descriptor', `descriptor for '${this.path}' is ${this._state}`);
    }
  }

  private resolveChild(relPath: string): string {
    if (relPath === '' || relPath === '.') return this.path;
    if (relPath.startsWith('/')) return normalizePath(relPath);
    return joinPath(this.path, relPath);
  }

  close(): void {
    if (this._state === 'closed') return;
    if (this.ownWrites.size === 0) {
      this._state = 'closed';
      this.table.unregister(this);
      this.releaseResources();
    } else {
      this._state = 'closing';
    }
  }

  [Symbol.dispose](): void {
    this.close();
  }

  /** @internal */
  _onWriteSettled(promise: Promise<unknown>): void {
    this.ownWrites.delete(promise);
    if (this._state === 'closing' && this.ownWrites.size === 0) {
      this._state = 'closed';
      this.table.unregister(this);
      this.releaseResources();
    }
  }

  /** @internal */
  _forceClose(): void {
    this.ownWrites.clear();
    this._state = 'closed';
    this.table.unregister(this);
    this.releaseResources();
  }

  // ==================== WASI 0.3 Filesystem Methods ====================

  readViaStream(offset: bigint) {
    this.assertOpen();
    if (this.virtualDevice) {
      const dev = this.virtualDevice;
      const table = this.table;
      const ioCtx = table.makeDeviceIoContext(this.path);
      const { tx: futureTx, rx: futureRx } = future();

      async function* deviceChunks() {
        try {
          if (dev.read) {
            const res = dev.read(offset, ioCtx);
            if (res instanceof Uint8Array) {
              if (res.byteLength > 0) yield res;
            } else {
              for await (const chunk of res) {
                if (table.signal?.aborted) break;
                if (chunk.byteLength > 0) yield chunk;
              }
            }
          }
          void futureTx.write({ tag: 'ok', val: undefined });
        } catch (err) {
          void futureTx.write({ tag: 'err', val: { tag: toWasiErrorTag(err) } });
        }
      }

      return [new StreamReader(deviceChunks()), futureRx];
    }

    const vfs = this.vfs;
    const filePath = this.path;
    const boundIno = this.ino;
    const table = this.table;
    const { tx: futureTx, rx: futureRx } = future();

    async function* fileChunks() {
      try {
        const startOffset = toSafeOffset(offset);
        if (boundIno !== null && isInodeVfs(vfs)) {
          await table.flushInodeForRead(boundIno, filePath);
        } else {
          await table.flushPathForRead(filePath);
        }
        let cur = startOffset;
        while (!table.signal?.aborted) {
          const chunk =
            boundIno !== null && isInodeVfs(vfs)
              ? vfs.readInodeAt(boundIno, cur, table.chunkSize)
              : vfs.readAt(filePath, cur, table.chunkSize);
          if (chunk.byteLength === 0) break;
          cur += chunk.byteLength;
          yield chunk;
        }
        void futureTx.write({ tag: 'ok', val: undefined });
      } catch (err) {
        void futureTx.write({ tag: 'err', val: { tag: toWasiErrorTag(err) } });
      }
    }

    return [new StreamReader(fileChunks()), futureRx];
  }

  writeViaStream(data: unknown, offset: bigint) {
    this.assertOpen();
    const reader = data as JcoStreamReader;
    if (this.virtualDevice) {
      const dev = this.virtualDevice;
      const ioCtx = this.table.makeDeviceIoContext(this.path);
      const p = (async () => {
        try {
          dev.onWriteStart?.(ioCtx);
          await consumeByteStream(
            reader,
            async (chunk) => {
              if (dev.write) {
                await dev.write(chunk, ioCtx);
              }
            },
            { chunkSize: this.table.chunkSize, signal: this.table.signal }
          );
          return { tag: 'ok' as const, val: undefined };
        } catch (err) {
          disposeStreamReader(reader);
          return { tag: 'err' as const, val: { tag: toWasiErrorTag(err) } };
        }
      })();
      const disposableP = makeDisposablePromise(p, () => disposeStreamReader(reader));
      this.ownWrites.add(disposableP);
      return this.table.trackWrite(this, this.path, null, reader, disposableP);
    }

    const boundIno = this.ino;
    const vfs = this.vfs;
    const p = (async () => {
      try {
        let cur = toSafeOffset(offset);
        await consumeByteStream(
          reader,
          (chunk) => {
            if (boundIno !== null && isInodeVfs(vfs)) {
              (vfs as InodeVfs).writeInodeAt(boundIno, cur, chunk);
            } else {
              vfs.writeAt(this.path, cur, chunk);
            }
            cur += chunk.byteLength;
          },
          { chunkSize: this.table.chunkSize, signal: this.table.signal }
        );
        return { tag: 'ok' as const, val: undefined };
      } catch (err) {
        disposeStreamReader(reader);
        return { tag: 'err' as const, val: { tag: toWasiErrorTag(err) } };
      }
    })();

    const disposableP = makeDisposablePromise(p, () => disposeStreamReader(reader));
    this.ownWrites.add(disposableP);
    return this.table.trackWrite(this, this.path, boundIno, reader, disposableP);
  }

  appendViaStream(data: unknown) {
    this.assertOpen();
    if (this.virtualDevice) {
      return this.writeViaStream(data, 0n);
    }
    const reader = data as JcoStreamReader;
    const boundIno = this.ino;
    const vfs = this.vfs;
    const p = (async () => {
      try {
        await consumeByteStream(
          reader,
          (chunk) => {
            if (boundIno !== null && isInodeVfs(vfs)) {
              (vfs as InodeVfs).appendInode(boundIno, chunk);
            } else {
              vfs.appendFile(this.path, chunk);
            }
          },
          { chunkSize: this.table.chunkSize, signal: this.table.signal }
        );
        return { tag: 'ok' as const, val: undefined };
      } catch (err) {
        disposeStreamReader(reader);
        return { tag: 'err' as const, val: { tag: toWasiErrorTag(err) } };
      }
    })();

    const disposableP = makeDisposablePromise(p, () => disposeStreamReader(reader));
    this.ownWrites.add(disposableP);
    return this.table.trackWrite(this, this.path, boundIno, reader, disposableP);
  }

  async getFlags(): Promise<WasiDescriptorFlags> {
    this.assertOpen();
    return { ...this.flags };
  }

  async getType() {
    this.assertOpen();
    if (this.virtualDevice) {
      return toWasiDescriptorType(this.virtualDevice.type);
    }
    if (this.isVirtualDir) {
      return toWasiDescriptorType('directory');
    }
    try {
      const st =
        this.ino !== null && isInodeVfs(this.vfs)
          ? this.vfs.statInode(this.ino)
          : this.vfs.stat(this.path);
      return toWasiDescriptorType(st.type);
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  readDirectory() {
    this.assertOpen();
    const vfs = this.vfs;
    const dirPath = this.path;
    const table = this.table;
    const isVirtDir = this.isVirtualDir;
    const { tx: futureTx, rx: futureRx } = future();

    async function* dirEntries() {
      try {
        if (isVirtDir && table.devices) {
          for (const entry of table.devices.listDirectory(dirPath)) {
            const childPath = joinPath(dirPath, entry.name);
            if (table.isDeviceDenied(vfs, childPath)) continue;
            yield {
              type: toWasiDescriptorType(entry.type),
              name: entry.name,
            };
          }
          void futureTx.write({ tag: 'ok', val: undefined });
          return;
        }

        // Always use path-based readdir so MountVfs synthetic submount entries are included
        const entries = vfs.readdir(dirPath);
        const seen = new Set<string>();
        for (const entry of entries) {
          seen.add(entry.name);
          yield {
            type: toWasiDescriptorType(entry.type),
            name: entry.name,
          };
        }
        // Merge virtual top-level directories (e.g. `dev`) into `/` listing
        if (dirPath === '/' && table.devices) {
          for (const topAbs of table.devices.topLevelDirs()) {
            const name = topAbs.slice(1);
            if (!seen.has(name) && !table.isDeviceDenied(vfs, topAbs)) {
              yield {
                type: toWasiDescriptorType('directory'),
                name,
              };
            }
          }
        }
        void futureTx.write({ tag: 'ok', val: undefined });
      } catch (err) {
        void futureTx.write({ tag: 'err', val: { tag: toWasiErrorTag(err) } });
      }
    }

    return [new StreamReader(dirEntries()), futureRx];
  }

  async createDirectoryAt(relPath: string): Promise<void> {
    this.assertOpen();
    try {
      this.vfs.mkdir(this.resolveChild(relPath));
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async stat() {
    this.assertOpen();
    if (this.virtualDevice) {
      return toVirtualWasiStat(this.virtualDevice.type, this.virtualDevice.size ?? 0);
    }
    if (this.isVirtualDir) {
      return toVirtualWasiStat('directory', 0);
    }
    try {
      if (this.ino !== null && isInodeVfs(this.vfs)) {
        await this.table.flushInodeForRead(this.ino, this.path);
        return toWasiStat(this.vfs.statInode(this.ino));
      }
      await this.table.flushPathForRead(this.path);
      return toWasiStat(this.vfs.stat(this.path));
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async statAt(pathFlags: WasiPathFlags, relPath: string) {
    this.assertOpen();
    try {
      const target = this.resolveChild(relPath);
      const devSpec = this.table.devices?.get(target);
      if (devSpec) {
        this.table.assertDevicePolicy(this.vfs, target, false);
        const st = devSpec.stat?.() ?? { type: devSpec.type ?? 'character-device', size: 0 };
        return toVirtualWasiStat(st.type, st.size);
      }
      if (this.table.devices?.isDirectory(target)) {
        this.table.assertDevicePolicy(this.vfs, target, false);
        return toVirtualWasiStat('directory', 0);
      }
      await this.table.flushPathForRead(target);
      const st = pathFlags?.symlinkFollow ? this.vfs.stat(target) : this.vfs.lstat(target);
      return toWasiStat(st);
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async openAt(
    pathFlags: WasiPathFlags,
    relPath: string,
    openFlags: WasiOpenFlags,
    descFlags: WasiDescriptorFlags
  ): Promise<ManagedDescriptor> {
    this.assertOpen();
    try {
      const target = this.resolveChild(relPath);

      // Virtual devices (`/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/fd/*`, custom host devices)
      const devSpec = this.table.devices?.get(target);
      if (devSpec) {
        if (openFlags?.directory) {
          throw new VfsError('ENOTDIR', 'not a directory', { path: target });
        }
        if (openFlags?.create && openFlags?.exclusive) {
          throw new VfsError('EEXIST', 'file already exists', { path: target });
        }
        const wantsWrite = Boolean(descFlags?.write || openFlags?.truncate);
        this.table.assertDevicePolicy(this.vfs, target, wantsWrite);
        const ioCtx = this.table.makeDeviceIoContext(target);
        const instance = devSpec.open(
          {
            read: descFlags?.read,
            write: descFlags?.write,
            truncate: openFlags?.truncate,
          },
          ioCtx
        );
        return new ManagedDescriptor(this.vfs, target, this.table, descFlags ?? { read: true }, true, {
          device: instance,
        });
      }

      if (this.table.devices?.isDirectory(target)) {
        this.table.assertDevicePolicy(this.vfs, target, false);
        return new ManagedDescriptor(this.vfs, target, this.table, descFlags ?? { read: true }, true, {
          isDir: true,
        });
      }

      await this.table.flushPathForRead(target);
      const follow = Boolean(pathFlags?.symlinkFollow);

      let existingStat: VfsStat | undefined;
      try {
        existingStat = follow ? this.vfs.stat(target) : this.vfs.lstat(target);
      } catch (err) {
        if (!(err instanceof VfsError && err.code === 'ENOENT')) {
          throw err;
        }
      }

      if (openFlags?.create) {
        if (openFlags.exclusive && existingStat) {
          throw new VfsError('EEXIST', 'file already exists', { path: target });
        }
        if (!existingStat) {
          const parent = dirname(target);
          const parentStat = this.vfs.stat(parent);
          if (parentStat.type !== 'dir') {
            throw new VfsError('ENOTDIR', 'parent is not a directory', { path: parent });
          }
          this.vfs.writeFile(target, new Uint8Array(0));
          existingStat = this.vfs.stat(target);
        }
      }

      if (!existingStat) {
        throw new VfsError('ENOENT', 'no such file or directory', { path: target });
      }

      if (openFlags?.directory && existingStat.type !== 'dir') {
        throw new VfsError('ENOTDIR', 'not a directory', { path: target });
      }

      if (openFlags?.truncate) {
        if (existingStat.type === 'dir') {
          throw new VfsError('EISDIR', 'cannot truncate directory', { path: target });
        }
        this.vfs.truncate(target, 0);
      }

      return new ManagedDescriptor(this.vfs, target, this.table, descFlags ?? { read: true }, follow);
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async readlinkAt(relPath: string): Promise<string> {
    this.assertOpen();
    try {
      return this.vfs.readlink(this.resolveChild(relPath));
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async removeDirectoryAt(relPath: string): Promise<void> {
    this.assertOpen();
    try {
      this.vfs.rmdir(this.resolveChild(relPath));
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async renameAt(oldRelPath: string, newDescriptor: ManagedDescriptor, newRelPath: string): Promise<void> {
    this.assertOpen();
    try {
      const src = this.resolveChild(oldRelPath);
      const dst = newDescriptor.resolveChild(newRelPath);
      await this.table.flushPathForRead(src);
      await this.table.flushPathForRead(dst);
      this.vfs.rename(src, dst);
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async unlinkFileAt(relPath: string): Promise<void> {
    this.assertOpen();
    try {
      const target = this.resolveChild(relPath);
      await this.table.flushPathForRead(target);
      this.vfs.unlink(target);
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async symlinkAt(oldPath: string, newRelPath: string): Promise<void> {
    this.assertOpen();
    try {
      this.vfs.symlink(oldPath, this.resolveChild(newRelPath));
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async linkAt(
    _oldPathFlags: WasiPathFlags,
    oldRelPath: string,
    newDescriptor: ManagedDescriptor,
    newRelPath: string
  ): Promise<void> {
    this.assertOpen();
    try {
      const src = this.resolveChild(oldRelPath);
      const dst = newDescriptor.resolveChild(newRelPath);
      this.vfs.link(src, dst);
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async setSize(size: bigint): Promise<void> {
    this.assertOpen();
    if (this.virtualDevice) {
      // POSIX allows truncating character devices (e.g. `> /dev/null`) as a no-op
      return;
    }
    try {
      const safeLen = toSafeOffset(size);
      if (this.ino !== null && isInodeVfs(this.vfs)) {
        await this.table.flushInodeForRead(this.ino, this.path);
        this.vfs.truncateInode(this.ino, safeLen);
        return;
      }
      await this.table.flushPathForRead(this.path);
      this.vfs.truncate(this.path, safeLen);
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  private resolveNewTimestamp(
    ts: { tag: 'no-change' } | { tag: 'now' } | { tag: 'timestamp'; val: { seconds: bigint; nanoseconds: number } },
    currentMs: number,
    nowMs: number
  ): number {
    if (!ts || ts.tag === 'no-change') return currentMs;
    if (ts.tag === 'now') return nowMs;
    return Number(ts.val.seconds) * 1000 + Math.floor(ts.val.nanoseconds / 1_000_000);
  }

  async setTimes(
    dataAccessTimestamp:
      | { tag: 'no-change' }
      | { tag: 'now' }
      | { tag: 'timestamp'; val: { seconds: bigint; nanoseconds: number } },
    dataModificationTimestamp:
      | { tag: 'no-change' }
      | { tag: 'now' }
      | { tag: 'timestamp'; val: { seconds: bigint; nanoseconds: number } }
  ): Promise<void> {
    this.assertOpen();
    try {
      const st = this.vfs.stat(this.path);
      const now = Date.now();
      const atime = this.resolveNewTimestamp(dataAccessTimestamp, st.atimeMs, now);
      const mtime = this.resolveNewTimestamp(dataModificationTimestamp, st.mtimeMs, now);
      this.vfs.utimes(this.path, atime, mtime);
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async setTimesAt(
    pathFlags: WasiPathFlags,
    relPath: string,
    dataAccessTimestamp:
      | { tag: 'no-change' }
      | { tag: 'now' }
      | { tag: 'timestamp'; val: { seconds: bigint; nanoseconds: number } },
    dataModificationTimestamp:
      | { tag: 'no-change' }
      | { tag: 'now' }
      | { tag: 'timestamp'; val: { seconds: bigint; nanoseconds: number } }
  ): Promise<void> {
    this.assertOpen();
    try {
      const target = this.resolveChild(relPath);
      const st = pathFlags?.symlinkFollow ? this.vfs.stat(target) : this.vfs.lstat(target);
      const now = Date.now();
      const atime = this.resolveNewTimestamp(dataAccessTimestamp, st.atimeMs, now);
      const mtime = this.resolveNewTimestamp(dataModificationTimestamp, st.mtimeMs, now);
      this.vfs.utimes(target, atime, mtime);
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async sync(): Promise<void> {
    this.assertOpen();
    if (this.virtualDevice || this.isVirtualDir) return;
    if (this.ino !== null) {
      await this.table.flushInodeForRead(this.ino, this.path);
    } else {
      await this.table.flushPathForRead(this.path);
    }
  }

  async syncData(): Promise<void> {
    await this.sync();
  }

  async metadataHash(): Promise<{ lower: bigint; upper: bigint }> {
    this.assertOpen();
    if (this.virtualDevice || this.isVirtualDir) {
      return { lower: syntheticVirtualIno(this.path), upper: 0n };
    }
    try {
      const st =
        this.ino !== null && isInodeVfs(this.vfs)
          ? this.vfs.statInode(this.ino)
          : this.vfs.stat(this.path);
      return { lower: BigInt(st.ino), upper: 0n };
    } catch (err) {
      throwWasiFsError(err);
    }
  }

  async metadataHashAt(pathFlags: WasiPathFlags, relPath: string): Promise<{ lower: bigint; upper: bigint }> {
    this.assertOpen();
    try {
      const target = this.resolveChild(relPath);
      if (this.table.devices?.has(target) || this.table.devices?.isDirectory(target)) {
        this.table.assertDevicePolicy(this.vfs, target, false);
        return { lower: syntheticVirtualIno(target), upper: 0n };
      }
      const st = pathFlags?.symlinkFollow ? this.vfs.stat(target) : this.vfs.lstat(target);
      return { lower: BigInt(st.ino), upper: 0n };
    } catch (err) {
      throwWasiFsError(err);
    }
  }
}
