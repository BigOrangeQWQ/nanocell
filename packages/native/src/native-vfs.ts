import {
  VfsError,
  type CommitResult,
  type DiffEntry,
  type GcResult,
  type InodeVfs,
  type MkdirOptions,
  type RmOptions,
  type SnapshotInfo,
  type Vfs,
  type VfsChange,
  type VfsDirent,
  type VfsErrorCode,
  type VfsQuota,
  type VfsStat,
  type WriteFileOptions,
} from '@nanocell/vfs';
import type { AuditSink, PolicyVfsOptions } from '@nanocell/wasi-host';
import {
  loadNativeBinding,
  type JsDiffEntry,
  type JsMountInfo,
  type JsPtcToolSpec,
  type JsVirtualBinOptions,
  type NativeEngineHandle,
  type NativePtcRegistryHandle,
  type NativeVfsHandle,
} from './binding.js';

export type HostMountMode = 'cow' | 'ro';

export interface HostMountInfo {
  guestPath: string;
  hostDir: string;
  mode: HostMountMode;
}

export interface MountHostDirOptions {
  guestPath: string;
  hostDir: string;
  mode?: HostMountMode;
  upperFilename?: string;
  quota?: VfsQuota;
  validateWindowsFilenames?: boolean;
}

const VFS_ERR_RE = /^\[VFS_ERR:([A-Z]+):([^:]*):([^\]]*)\] (.*)$/s;

const VALID_VFS_CODES = new Set<VfsErrorCode>([
  'ENOENT',
  'EEXIST',
  'EISDIR',
  'ENOTDIR',
  'ENOTEMPTY',
  'EINVAL',
  'EACCES',
  'ENOSPC',
  'ELOOP',
  'EROFS',
  'ENAMETOOLONG',
  'EFBIG',
]);

export function rethrowVfsError(err: unknown): never {
  if (err instanceof Error) {
    const m = VFS_ERR_RE.exec(err.message);
    if (m) {
      const rawCode = m[1] as VfsErrorCode;
      const code: VfsErrorCode = VALID_VFS_CODES.has(rawCode) ? rawCode : 'EINVAL';
      const syscall = m[2] || undefined;
      const filePath = m[3] || undefined;
      const msg = m[4] || err.message;
      throw new VfsError(code, msg, { syscall, path: filePath });
    }
  }
  throw err;
}

function wrapVfs<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    rethrowVfsError(err);
  }
}

function mapDiffEntries(entries: JsDiffEntry[]): DiffEntry[] {
  return entries.map((e) => {
    const out: DiffEntry = {
      path: e.path,
      kind: e.kind,
      type: e.type,
    };
    if (e.oldSize !== undefined) out.oldSize = e.oldSize;
    if (e.newSize !== undefined) out.newSize = e.newSize;
    if (e.oldHash !== undefined) out.oldHash = e.oldHash;
    if (e.newHash !== undefined) out.newHash = e.newHash;
    return out;
  });
}

function asBufferArg(data: Uint8Array | string): Buffer | string {
  if (typeof data === 'string') return data;
  if (Buffer.isBuffer(data)) return data;
  // Zero-copy view over the exact same ArrayBuffer backing store!
  return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
}

/**
 * TypeScript `InodeVfs` adapter backed by Rust-resident `NativeVfs`.
 * - Shared zero-copy with Core Sandbox Wasmtime (`NativeWasmEngine`) via `.native` handle (0 N-API calls during Bash exec)
 * - JS reads return V8 external `Buffer` (`0 memcpy`); JS writes borrow V8 `ArrayBuffer` (`0 copy`)
 */
export class NativeVfsAdapter implements InodeVfs {
  readonly native: NativeVfsHandle;
  private closed = false;

  private constructor(native: NativeVfsHandle) {
    this.native = native;
  }

  static sqlite(opts: { filename?: string; quota?: VfsQuota } = {}): NativeVfsAdapter {
    const binding = loadNativeBinding();
    return wrapVfs(() => new NativeVfsAdapter(binding.NativeVfs.sqlite(opts.filename, opts.quota)));
  }

  static memory(): NativeVfsAdapter {
    const binding = loadNativeBinding();
    return wrapVfs(() => new NativeVfsAdapter(binding.NativeVfs.memory()));
  }

  static overlay(opts: {
    lowerDir: string;
    upperFilename?: string;
    quota?: VfsQuota;
    mountPoint?: string;
    validateWindowsFilenames?: boolean;
  }): NativeVfsAdapter {
    const binding = loadNativeBinding();
    return wrapVfs(
      () =>
        new NativeVfsAdapter(
          binding.NativeVfs.overlay(
            opts.lowerDir,
            opts.upperFilename,
            opts.quota,
            opts.mountPoint,
            opts.validateWindowsFilenames
          )
        )
    );
  }

  /**
   * Wrap this VFS with Rust-side `PolicyVfs` sharing the exact same underlying storage.
   */
  withPolicy(opts: PolicyVfsOptions, auditSink?: AuditSink): NativeVfsAdapter {
    const binding = loadNativeBinding();
    const sink = auditSink ?? opts.onAudit;
    const onAudit = sink
      ? (ev: { ts: number; kind: string; path: string; op: string; reason: string }) => {
          sink({
            ts: ev.ts,
            kind: 'fs.denied',
            path: ev.path,
            op: ev.op,
            reason: ev.reason,
          });
        }
      : undefined;
    return wrapVfs(
      () =>
        new NativeVfsAdapter(
          binding.NativeVfs.withPolicy(
            this.native,
            opts.rules,
            opts.defaultAccess ?? 'rw',
            onAudit
          )
        )
    );
  }

  // ==================== Zero-Copy File I/O ====================

  readFile(filePath: string): Uint8Array {
    return wrapVfs(() => this.native.readFile(filePath));
  }

  readTextFile(filePath: string): string {
    return wrapVfs(() => this.native.readTextFile(filePath));
  }

  writeFile(filePath: string, data: Uint8Array | string, opts?: WriteFileOptions): void {
    wrapVfs(() => this.native.writeFile(filePath, asBufferArg(data), opts));
  }

  appendFile(filePath: string, data: Uint8Array | string): void {
    wrapVfs(() => this.native.appendFile(filePath, asBufferArg(data)));
  }

  truncate(filePath: string, length = 0): void {
    wrapVfs(() => this.native.truncate(filePath, length));
  }

  readAt(filePath: string, offset: number, length: number): Uint8Array {
    return wrapVfs(() => this.native.readAt(filePath, offset, length));
  }

  /** Zero-allocation read from SQLite page cache straight into caller's `Uint8Array`. */
  readAtInto(filePath: string, offset: number, dst: Uint8Array): number {
    return wrapVfs(() => this.native.readAtInto(filePath, offset, dst));
  }

  writeAt(filePath: string, offset: number, data: Uint8Array): number {
    const buf = Buffer.isBuffer(data)
      ? data
      : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    return wrapVfs(() => this.native.writeAt(filePath, offset, buf));
  }

  // ==================== Directory & Node Operations ====================

  mkdir(dirPath: string, opts?: MkdirOptions): void {
    wrapVfs(() => this.native.mkdir(dirPath, opts));
  }

  readdir(dirPath: string): VfsDirent[] {
    return wrapVfs(() => this.native.readdir(dirPath));
  }

  rmdir(dirPath: string, opts?: { recursive?: boolean }): void {
    wrapVfs(() => this.native.rmdir(dirPath, opts?.recursive ?? false));
  }

  stat(filePath: string): VfsStat {
    return wrapVfs(() => this.native.stat(filePath));
  }

  lstat(filePath: string): VfsStat {
    return wrapVfs(() => this.native.lstat(filePath));
  }

  exists(filePath: string): boolean {
    return this.native.exists(filePath);
  }

  unlink(filePath: string): void {
    wrapVfs(() => this.native.unlink(filePath));
  }

  rm(filePath: string, opts?: RmOptions): void {
    wrapVfs(() => this.native.rm(filePath, opts));
  }

  rename(oldPath: string, newPath: string): void {
    wrapVfs(() => this.native.rename(oldPath, newPath));
  }

  copyFile(src: string, dst: string): void {
    wrapVfs(() => this.native.copyFile(src, dst));
  }

  chmod(filePath: string, mode: number): void {
    wrapVfs(() => this.native.chmod(filePath, mode));
  }

  utimes(filePath: string, atimeMs: number, mtimeMs: number): void {
    wrapVfs(() => this.native.utimes(filePath, atimeMs, mtimeMs));
  }

  symlink(target: string, linkPath: string): void {
    wrapVfs(() => this.native.symlink(target, linkPath));
  }

  readlink(filePath: string): string {
    return wrapVfs(() => this.native.readlink(filePath));
  }

  realpath(filePath: string): string {
    return wrapVfs(() => this.native.realpath(filePath));
  }

  link(existingPath: string, newPath: string): void {
    wrapVfs(() => this.native.link(existingPath, newPath));
  }

  // ==================== Transactions, Snapshots, Diff & GC ====================

  transaction<T>(fn: () => T): T {
    wrapVfs(() => this.native.beginTx());
    try {
      const result = fn();
      wrapVfs(() => this.native.commitTx());
      return result;
    } catch (err) {
      try {
        this.native.rollbackTx();
      } catch {
        // ignore nested rollback error
      }
      throw err;
    }
  }

  snapshot(name?: string): SnapshotInfo {
    return wrapVfs(() => this.native.snapshot(name));
  }

  listSnapshots(): SnapshotInfo[] {
    return wrapVfs(() => this.native.listSnapshots());
  }

  rollback(snapshotId: string): void {
    wrapVfs(() => this.native.rollback(snapshotId));
  }

  diff(fromSnapshotId: string, toSnapshotId?: string): DiffEntry[] {
    return wrapVfs(() => mapDiffEntries(this.native.diff(fromSnapshotId, toSnapshotId)));
  }

  deleteSnapshot(snapshotId: string): void {
    wrapVfs(() => this.native.deleteSnapshot(snapshotId));
  }

  getRev(): number {
    return wrapVfs(() => this.native.getRev());
  }

  getChangesSince(rev: number): VfsChange[] {
    return wrapVfs(() => this.native.getChangesSince(rev));
  }

  gc(): GcResult {
    return wrapVfs(() => this.native.gc());
  }

  // ==================== Inode Operations ====================

  openInode(filePath: string, followLast = true): number {
    return wrapVfs(() => this.native.openInode(filePath, followLast));
  }

  closeInode(ino: number): void {
    this.native.closeInode(ino);
  }

  statInode(ino: number): VfsStat {
    return wrapVfs(() => this.native.statInode(ino));
  }

  readInodeAt(ino: number, offset: number, length: number): Uint8Array {
    return wrapVfs(() => this.native.readInodeAt(ino, offset, length));
  }

  writeInodeAt(ino: number, offset: number, data: Uint8Array): number {
    const buf = Buffer.isBuffer(data)
      ? data
      : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    return wrapVfs(() => this.native.writeInodeAt(ino, offset, buf));
  }

  appendInode(ino: number, data: Uint8Array): number {
    const buf = Buffer.isBuffer(data)
      ? data
      : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    return wrapVfs(() => this.native.appendInode(ino, buf));
  }

  truncateInode(ino: number, length = 0): void {
    wrapVfs(() => this.native.truncateInode(ino, length));
  }

  readdirInode(ino: number): VfsDirent[] {
    return wrapVfs(() => this.native.readdirInode(ino));
  }

  // ==================== Dynamic Host Mounts & Overlay Helpers ====================

  mountHostDir(opts: MountHostDirOptions): void {
    wrapVfs(() =>
      this.native.mountHostDir(
        opts.guestPath,
        opts.hostDir,
        opts.mode ?? 'cow',
        opts.upperFilename,
        opts.quota,
        opts.validateWindowsFilenames
      )
    );
  }

  mountMemory(guestPath: string, quota?: VfsQuota): void {
    wrapVfs(() => this.native.mountMemory(guestPath, quota));
  }

  mountTmpfs(guestPath: string, quota?: VfsQuota): void {
    wrapVfs(() => this.native.mountTmpfs(guestPath, quota));
  }

  mountVirtualFiles(guestPath: string, files: Record<string, string>, mode?: number): void {
    wrapVfs(() => this.native.mountVirtualFiles(guestPath, files, mode));
  }

  mountBuiltinStdlib(): void {
    wrapVfs(() => this.native.mountBuiltinStdlib());
  }

  syncPtcTools(ptcToolsDir: string, specs: JsPtcToolSpec[]): void {
    wrapVfs(() => this.native.syncPtcTools(ptcToolsDir, specs));
  }

  syncPtcRegistry(ptcToolsDir: string, registry: NativePtcRegistryHandle): void {
    wrapVfs(() => this.native.syncPtcRegistry(ptcToolsDir, registry));
  }

  syncVirtualBin(catalog: Record<string, string[]>): void {
    wrapVfs(() => this.native.syncVirtualBin(catalog));
  }

  syncVirtualBinFromEngine(
    engine?: NativeEngineHandle,
    opts?: JsVirtualBinOptions
  ): string[] {
    return wrapVfs(() => this.native.syncVirtualBinFromEngine(engine, opts));
  }

  mountVirtualHostDir(guestPath: string, hostDir: string): void {
    wrapVfs(() => this.native.mountVirtualHostDir(guestPath, hostDir));
  }

  mountAlias(aliasGuestPath: string, existingGuestPath: string): void {
    wrapVfs(() => this.native.mountAlias(aliasGuestPath, existingGuestPath));
  }

  unmount(guestPath: string): void {
    wrapVfs(() => this.native.unmount(guestPath));
  }

  listMounts(): HostMountInfo[] {
    return wrapVfs(() =>
      this.native.listMounts().map((m: JsMountInfo) => ({
        guestPath: m.guestPath,
        hostDir: m.hostDir,
        mode: m.mode,
      }))
    );
  }

  hasOverlay(): boolean {
    return this.native.hasOverlay();
  }

  diffFromLower(guestPath?: string): DiffEntry[] {
    return wrapVfs(() => mapDiffEntries(this.native.diffFromHost(guestPath)));
  }

  commitToHost(opts?: { checkCaseConflicts?: boolean; guestPath?: string }): CommitResult {
    return wrapVfs(() => this.native.commitToHost(opts?.checkCaseConflicts, opts?.guestPath));
  }

  discardOverlay(guestPath?: string): void {
    wrapVfs(() => this.native.discardOverlay(guestPath));
  }

  close(): void {
    this.closed = true;
  }

  [Symbol.dispose](): void {
    if (!this.closed) {
      this.close();
    }
  }
}

export function isNativeVfsAdapter(vfs: Vfs): vfs is NativeVfsAdapter {
  return vfs instanceof NativeVfsAdapter;
}
