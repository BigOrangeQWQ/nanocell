export type FileType = 'file' | 'dir' | 'symlink';

export interface VfsStat {
  ino: number;
  type: FileType;
  mode: number;
  size: number;
  uid: number;
  gid: number;
  nlink: number;
  atimeMs: number;
  mtimeMs: number;
  ctimeMs: number;
  rev: number;
}

export interface VfsDirent {
  name: string;
  type: FileType;
  ino: number;
}

export type VfsChangeOp = 'create' | 'modify' | 'delete' | 'chmod' | 'rename';

export interface VfsChange {
  rev: number;
  path: string;
  op: VfsChangeOp;
  type: FileType;
  mtimeMs: number;
}

export interface SnapshotInfo {
  id: string;
  name: string | null;
  rev: number;
  createdAt: number;
  nodeCount: number;
}

export type DiffKind = 'added' | 'modified' | 'deleted';

export interface DiffEntry {
  path: string;
  kind: DiffKind;
  type: FileType;
  oldSize?: number;
  newSize?: number;
  oldHash?: string | null;
  newHash?: string | null;
}

export interface VfsQuota {
  /** Max size of a single file in bytes. */
  maxFileSize?: number;
  /** Max aggregate logical size of all files in bytes. */
  maxTotalSize?: number;
  /** Max number of inodes (files + dirs + symlinks). */
  maxNodes?: number;
}

export interface WriteFileOptions {
  mode?: number;
  /** Automatically create missing parent directories. */
  recursive?: boolean;
}

export interface MkdirOptions {
  recursive?: boolean;
  mode?: number;
}

export interface RmOptions {
  recursive?: boolean;
  force?: boolean;
}

export interface GcResult {
  removedBlobs: number;
  freedBytes: number;
}

/**
 * Synchronous POSIX-oriented VFS contract.
 * Designed for direct integration with WASI Brush and in-process QuickJS/Monty runtimes.
 */
export interface Vfs {
  // File I/O
  readFile(path: string): Uint8Array;
  readTextFile(path: string): string;
  writeFile(path: string, data: Uint8Array | string, opts?: WriteFileOptions): void;
  appendFile(path: string, data: Uint8Array | string): void;
  truncate(path: string, length?: number): void;

  // Random-offset primitives (directly back WASI fd_read / fd_write / fd_seek)
  readAt(path: string, offset: number, length: number): Uint8Array;
  writeAt(path: string, offset: number, data: Uint8Array): number;

  // Directory operations
  mkdir(path: string, opts?: MkdirOptions): void;
  readdir(path: string): VfsDirent[];
  rmdir(path: string, opts?: { recursive?: boolean }): void;

  // Node operations
  stat(path: string): VfsStat;
  lstat(path: string): VfsStat;
  exists(path: string): boolean;
  unlink(path: string): void;
  rm(path: string, opts?: RmOptions): void;
  rename(oldPath: string, newPath: string): void;
  copyFile(src: string, dst: string): void;
  chmod(path: string, mode: number): void;
  utimes(path: string, atimeMs: number, mtimeMs: number): void;

  // Links
  symlink(target: string, linkPath: string): void;
  readlink(path: string): string;
  realpath(path: string): string;
  link(existingPath: string, newPath: string): void;

  // Transactions, Snapshots, Diff & Rollback
  transaction<T>(fn: () => T): T;
  snapshot(name?: string): SnapshotInfo;
  listSnapshots(): SnapshotInfo[];
  rollback(snapshotId: string): void;
  diff(fromSnapshotId: string, toSnapshotId?: string): DiffEntry[];
  deleteSnapshot(snapshotId: string): void;

  // Revision tracking & Garbage collection
  getRev(): number;
  getChangesSince(rev: number): VfsChange[];
  gc(): GcResult;

  close(): void;
  [Symbol.dispose](): void;
}

/**
 * Optional Inode-level operations enabling true POSIX open-unlink and rename-while-open
 * semantics for WASI file descriptors.
 */
export interface InodeVfs extends Vfs {
  openInode(path: string, followLast?: boolean): number;
  closeInode(ino: number): void;
  statInode(ino: number): VfsStat;
  readInodeAt(ino: number, offset: number, length: number): Uint8Array;
  writeInodeAt(ino: number, offset: number, data: Uint8Array): number;
  appendInode(ino: number, data: Uint8Array): number;
  truncateInode(ino: number, length?: number): void;
  readdirInode(ino: number): VfsDirent[];
}

export function isInodeVfs(vfs: Vfs): vfs is InodeVfs {
  const candidate = vfs as Partial<InodeVfs>;
  return (
    typeof candidate.openInode === 'function' &&
    typeof candidate.closeInode === 'function' &&
    typeof candidate.readInodeAt === 'function' &&
    typeof candidate.writeInodeAt === 'function'
  );
}
