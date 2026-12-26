import {
  MountVfs,
  VfsError,
  isInodeVfs,
  isSubpathOrEqual,
  normalizePath,
  type InodeVfs,
  type Vfs,
  type VfsStat,
} from '@nanocell/vfs';
import { PolicyVfs } from '@nanocell/wasi-host';
import {
  FS_DEFAULT_OWNER,
  FsError,
  type Fs,
  type FsAttr,
  type FsDirEntry,
  type FsFile,
  type FsOpenFlags,
  type FsSetAttr,
  type FsStatFs,
} from '@nanocell/unkernel';

/** Hash a mount prefix string into a stable non-zero 24-bit device id so QIDs never collide across mounts. */
function hashMountDev(prefix: string): number {
  let h = 2166136261;
  for (let i = 0; i < prefix.length; i++) {
    h = Math.imul(h ^ prefix.charCodeAt(i), 16777619);
  }
  return ((h >>> 0) & 0x00ff_ffff) || 1;
}

/** Find an inner `MountVfs` even when wrapped by `PolicyVfs`. */
function unwrapMountVfs(vfs: Vfs): MountVfs | null {
  if (vfs instanceof MountVfs) return vfs;
  const inner = (vfs as unknown as { inner?: Vfs }).inner;
  if (inner instanceof MountVfs) return inner;
  return null;
}

function resolveMountDev(vfs: Vfs, mappedPath: string): number | undefined {
  const mountVfs = unwrapMountVfs(vfs);
  if (!mountVfs) return undefined;
  let bestPrefix = '/';
  for (const m of mountVfs.listMounts()) {
    if (isSubpathOrEqual(mappedPath, m.mountPoint) && m.mountPoint.length > bestPrefix.length) {
      bestPrefix = m.mountPoint;
    }
  }
  return hashMountDev(bestPrefix);
}

function toFsAttr(st: VfsStat, mappedPath?: string, dev?: number): FsAttr {
  // MountVfs synthesizes virtual ancestor directories with ino=1 from rootMount() (and ino=0 in Rust).
  // Omit `ino` on non-root virtual directories with ino<=1 (or any node with ino<=0) so unkernel
  // hashes the path instead of aliasing unrelated mount ancestors onto QID path 0 or 1.
  const isAliasedVirtualDir =
    st.ino <= 0 ||
    (st.type === 'dir' && mappedPath !== undefined && mappedPath !== '/' && st.ino <= 1);
  return {
    type: st.type,
    mode: st.mode & 0o7777,
    size: st.size,
    uid: FS_DEFAULT_OWNER,
    gid: FS_DEFAULT_OWNER,
    nlink: st.nlink,
    atimeMs: st.atimeMs,
    mtimeMs: st.mtimeMs,
    ctimeMs: st.ctimeMs,
    ...(isAliasedVirtualDir ? {} : { ino: st.ino }),
    ...(!isAliasedVirtualDir && dev !== undefined && dev > 0 ? { dev } : {}),
    // version: 0 ensures the Linux 9p client always reads fresh bytes if the Core Sandbox or host mutated the VFS
    version: 0,
  };
}

export interface NanocellUnkernelFsOptions {
  /** Optional resolver returning a stable non-zero device ID for a full VFS path (covers Rust NativeVfs sub-mounts). */
  resolveDev?: (fullVfsPath: string) => number | undefined;
}

function rethrowFsError(err: unknown): never {
  if (err instanceof FsError) throw err;
  if (err instanceof VfsError) {
    throw new FsError(err.code, err.message);
  }
  if (typeof err === 'object' && err !== null && 'code' in err) {
    const code = String((err as { code: unknown }).code);
    const msg = err instanceof Error ? err.message : code;
    throw new FsError(code, msg);
  }
  throw err;
}

function isEnoent(err: unknown): boolean {
  if (err instanceof VfsError) return err.code === 'ENOENT';
  if (err instanceof FsError) return err.code === 'ENOENT';
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as { code: unknown }).code === 'ENOENT'
  );
}

function assertWritePermissionWithoutMutating(vfs: Vfs, mappedPath: string): void {
  if (vfs instanceof PolicyVfs) {
    vfs.assertAccess(mappedPath, 'write');
    // Still probe underlying non-Policy VFS (e.g. read-only OverlayVfs) via 0-byte writeAt,
    // which OverlayVfs now handles without copyUp or mtime mutation.
    const inner = (vfs as unknown as { inner?: Vfs }).inner;
    if (inner && !(inner instanceof PolicyVfs)) {
      if (inner instanceof MountVfs || inner.constructor?.name === 'OverlayVfs') {
        try {
          inner.writeAt(mappedPath, 0, new Uint8Array(0));
        } catch (err) {
          rethrowFsError(err);
        }
      }
    }
    return;
  }
  // Fallback for non-PolicyVfs (e.g. bare OverlayVfs): OverlayVfs handles 0-byte writeAt cleanly
  // without copyUp; for SqliteVfs/MemoryVfs, stat() already verified existence above.
  if (vfs.constructor?.name === 'OverlayVfs' || vfs instanceof MountVfs) {
    vfs.writeAt(mappedPath, 0, new Uint8Array(0));
  }
}

class NanocellFsFile implements FsFile {
  private readonly owner: NanocellUnkernelFs;
  private readonly vfs: Vfs;
  private readonly inodeVfs: InodeVfs | null;
  private currentPath: string;
  private readonly ino: number | null;
  private readonly writable: boolean;
  private readonly append: boolean;
  private closed = false;

  constructor(
    owner: NanocellUnkernelFs,
    vfs: Vfs,
    filePath: string,
    ino: number | null,
    flags: FsOpenFlags
  ) {
    this.owner = owner;
    this.vfs = vfs;
    this.inodeVfs = ino !== null && isInodeVfs(vfs) ? vfs : null;
    this.currentPath = filePath;
    this.ino = ino;
    this.writable = flags.write;
    this.append = flags.append;
  }

  /** Called by `NanocellUnkernelFs.rename()` so open handles track path changes after rename. */
  notifyRenamed(fromMapped: string, toMapped: string): void {
    if (this.currentPath === fromMapped) {
      this.currentPath = toMapped;
    } else if (this.currentPath.startsWith(`${fromMapped}/`)) {
      this.currentPath = `${toMapped}${this.currentPath.slice(fromMapped.length)}`;
    }
  }

  read(offset: number, length: number): Uint8Array {
    if (this.closed) throw new FsError('EBADF', 'file is closed');
    try {
      if (this.inodeVfs && this.ino !== null) {
        return this.inodeVfs.readInodeAt(this.ino, offset, length);
      }
      return this.vfs.readAt(this.currentPath, offset, length);
    } catch (err) {
      rethrowFsError(err);
    }
  }

  write(offset: number, data: Uint8Array): number {
    if (this.closed) throw new FsError('EBADF', 'file is closed');
    if (!this.writable) throw new FsError('EACCES', 'file not opened for writing');
    try {
      if (this.inodeVfs && this.ino !== null) {
        if (this.append) {
          this.inodeVfs.appendInode(this.ino, data);
          return data.byteLength;
        }
        return this.inodeVfs.writeInodeAt(this.ino, offset, data);
      }
      if (this.append) {
        this.vfs.appendFile(this.currentPath, data);
        return data.byteLength;
      }
      return this.vfs.writeAt(this.currentPath, offset, data);
    } catch (err) {
      rethrowFsError(err);
    }
  }

  getattr(): FsAttr {
    if (this.closed) throw new FsError('EBADF', 'file is closed');
    try {
      const st =
        this.inodeVfs && this.ino !== null
          ? this.inodeVfs.statInode(this.ino)
          : this.vfs.lstat(this.currentPath);
      return toFsAttr(
        st,
        this.currentPath,
        this.owner.resolveDevForPath(this.vfs, this.currentPath)
      );
    } catch (err) {
      rethrowFsError(err);
    }
  }

  setattr(attr: FsSetAttr): void {
    if (this.closed) throw new FsError('EBADF', 'file is closed');
    try {
      if (attr.size !== undefined) {
        if (!this.writable) throw new FsError('EACCES', 'file not opened for writing');
        if (this.inodeVfs && this.ino !== null) {
          this.inodeVfs.truncateInode(this.ino, attr.size);
        } else {
          this.vfs.truncate(this.currentPath, attr.size);
        }
      }
      if (attr.mode !== undefined) {
        try {
          this.vfs.chmod(this.currentPath, attr.mode & 0o7777);
        } catch (err) {
          // Ignore ENOENT if the file was unlinked while open, but never swallow EACCES/EROFS.
          if (!isEnoent(err)) throw err;
        }
      }
      if (attr.atimeMs !== undefined || attr.mtimeMs !== undefined) {
        try {
          const cur =
            attr.atimeMs === undefined || attr.mtimeMs === undefined
              ? this.inodeVfs && this.ino !== null
                ? this.inodeVfs.statInode(this.ino)
                : this.vfs.lstat(this.currentPath)
              : null;
          const atimeMs = attr.atimeMs ?? cur?.atimeMs ?? Date.now();
          const mtimeMs = attr.mtimeMs ?? cur?.mtimeMs ?? Date.now();
          this.vfs.utimes(this.currentPath, atimeMs, mtimeMs);
        } catch (err) {
          if (!isEnoent(err)) throw err;
        }
      }
    } catch (err) {
      rethrowFsError(err);
    }
  }

  fsync(): void {
    // SqliteVfs commits synchronously on every write
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.owner.untrackOpenFile(this);
    if (this.inodeVfs && this.ino !== null) {
      try {
        this.inodeVfs.closeInode(this.ino);
      } catch {
        // ignore close errors
      }
    }
  }
}

/**
 * Adapts any `@nanocell/vfs` implementation (`SqliteVfs`, `OverlayVfs`, `MountVfs`,
 * wrapped in `PolicyVfs`) to `unkernel`'s native 9p `Fs` interface so the Wasm-Linux
 * kernel mounts the shared VFS directly without file copying.
 */
export class NanocellUnkernelFs implements Fs {
  private activeVfs: Vfs;
  private readonly basePrefix: string;
  private readonly resolveDev?: (fullVfsPath: string) => number | undefined;
  private readonly openFiles = new Set<NanocellFsFile>();

  constructor(vfs: Vfs, basePrefix = '/', opts?: NanocellUnkernelFsOptions) {
    this.activeVfs = vfs;
    this.basePrefix = normalizePath(basePrefix);
    this.resolveDev = opts?.resolveDev;
  }

  /** @internal */
  resolveDevForPath(vfs: Vfs, mappedPath: string): number | undefined {
    return resolveMountDev(vfs, mappedPath) ?? this.resolveDev?.(mappedPath);
  }

  /**
   * Swap the active VFS (used by `WasmOsRuntime.exec()` to enforce per-call `policyOverride`
   * without restarting the Linux kernel).
   */
  setActiveVfs(vfs: Vfs): void {
    this.activeVfs = vfs;
  }

  getActiveVfs(): Vfs {
    return this.activeVfs;
  }

  /** @internal */
  untrackOpenFile(file: NanocellFsFile): void {
    this.openFiles.delete(file);
  }

  private mapPath(guestPath: string): string {
    const norm = normalizePath(guestPath);
    if (this.basePrefix === '/') return norm;
    return norm === '/' ? this.basePrefix : normalizePath(`${this.basePrefix}${norm}`);
  }

  getattr(path: string): FsAttr {
    const mapped = this.mapPath(path);
    try {
      return toFsAttr(
        this.activeVfs.lstat(mapped),
        mapped,
        this.resolveDevForPath(this.activeVfs, mapped)
      );
    } catch (err) {
      rethrowFsError(err);
    }
  }

  readdir(path: string): FsDirEntry[] {
    const mapped = this.mapPath(path);
    try {
      const entries = this.activeVfs.readdir(mapped);
      return entries.map((e) => {
        const childPath = mapped === '/' ? `/${e.name}` : `${mapped}/${e.name}`;
        const isAliasedVirtualDir = e.ino <= 0 || (e.type === 'dir' && e.ino <= 1);
        const dev = !isAliasedVirtualDir
          ? this.resolveDevForPath(this.activeVfs, childPath)
          : undefined;
        return {
          name: e.name,
          type: e.type,
          ...(isAliasedVirtualDir ? {} : { ino: e.ino }),
          ...(dev !== undefined && dev > 0 ? { dev } : {}),
        };
      });
    } catch (err) {
      rethrowFsError(err);
    }
  }

  open(path: string, flags: FsOpenFlags): FsFile {
    const vfs = this.activeVfs;
    const p = this.mapPath(path);
    try {
      const st = vfs.stat(p);
      if (st.type === 'dir') {
        throw new FsError('EISDIR', 'cannot open directory as regular file');
      }
      if (flags.read) {
        if (vfs instanceof PolicyVfs) {
          vfs.assertAccess(p, 'read');
        } else {
          // Probe read permission for Rust `NativeVfsAdapter.withPolicy` (`list`-only rules reject at open time).
          vfs.readAt(p, 0, 0);
        }
      }
      if (flags.write) {
        if (flags.truncate) {
          vfs.truncate(p, 0);
        } else {
          assertWritePermissionWithoutMutating(vfs, p);
        }
      }
      let ino: number | null = null;
      if (isInodeVfs(vfs)) {
        try {
          ino = vfs.openInode(p, true);
        } catch (err) {
          // Mounted backends like OverlayVfs do not support inode handles (MountVfs throws EINVAL);
          // gracefully fall back to path-based file operations instead of failing the open().
          if (!(err instanceof VfsError && err.code === 'EINVAL')) {
            throw err;
          }
        }
      }
      const handle = new NanocellFsFile(this, vfs, p, ino, flags);
      this.openFiles.add(handle);
      return handle;
    } catch (err) {
      rethrowFsError(err);
    }
  }

  create(path: string, mode: number): FsFile {
    const vfs = this.activeVfs;
    const p = this.mapPath(path);
    try {
      // Use lstat rather than exists() so dangling symlinks return EEXIST and denied paths return EACCES.
      let alreadyExists = false;
      try {
        vfs.lstat(p);
        alreadyExists = true;
      } catch (err) {
        if (!isEnoent(err)) {
          throw err;
        }
      }
      if (alreadyExists) {
        throw new FsError('EEXIST', `file already exists: ${path}`);
      }
      vfs.writeFile(p, new Uint8Array(0), { mode: mode & 0o7777 });
      return this.open(path, { read: true, write: true, truncate: false, append: false });
    } catch (err) {
      rethrowFsError(err);
    }
  }

  mkdir(path: string, mode: number): void {
    try {
      this.activeVfs.mkdir(this.mapPath(path), { recursive: false, mode: mode & 0o7777 });
    } catch (err) {
      rethrowFsError(err);
    }
  }

  symlink(path: string, target: string): void {
    try {
      // Note: unkernel signature is symlink(path, target); @nanocell/vfs is symlink(target, linkPath)
      this.activeVfs.symlink(target, this.mapPath(path));
    } catch (err) {
      rethrowFsError(err);
    }
  }

  readlink(path: string): string {
    try {
      return this.activeVfs.readlink(this.mapPath(path));
    } catch (err) {
      rethrowFsError(err);
    }
  }

  remove(path: string, dir: boolean): void {
    const p = this.mapPath(path);
    try {
      if (dir) {
        this.activeVfs.rmdir(p);
      } else {
        this.activeVfs.unlink(p);
      }
    } catch (err) {
      rethrowFsError(err);
    }
  }

  rename(from: string, to: string): void {
    const mappedFrom = this.mapPath(from);
    const mappedTo = this.mapPath(to);
    try {
      this.activeVfs.rename(mappedFrom, mappedTo);
      for (const file of this.openFiles) {
        file.notifyRenamed(mappedFrom, mappedTo);
      }
    } catch (err) {
      rethrowFsError(err);
    }
  }

  link(target: string, path: string): void {
    try {
      this.activeVfs.link(this.mapPath(target), this.mapPath(path));
    } catch (err) {
      rethrowFsError(err);
    }
  }

  setattr(path: string, attr: FsSetAttr): void {
    const p = this.mapPath(path);
    try {
      if (attr.size !== undefined) {
        this.activeVfs.truncate(p, attr.size);
      }
      if (attr.mode !== undefined) {
        this.activeVfs.chmod(p, attr.mode & 0o7777);
      }
      if (attr.atimeMs !== undefined || attr.mtimeMs !== undefined) {
        const cur =
          attr.atimeMs === undefined || attr.mtimeMs === undefined
            ? this.activeVfs.lstat(p)
            : null;
        const atimeMs = attr.atimeMs ?? cur?.atimeMs ?? Date.now();
        const mtimeMs = attr.mtimeMs ?? cur?.mtimeMs ?? Date.now();
        this.activeVfs.utimes(p, atimeMs, mtimeMs);
      }
    } catch (err) {
      rethrowFsError(err);
    }
  }

  statfs(): FsStatFs {
    // Report a generous virtual capacity (16 GiB total, 12 GiB free) so package managers and
    // build tools running on /work do not spuriously fail disk-space preflight checks.
    return {
      bsize: 4096,
      blocks: 4_194_304,
      bfree: 3_145_728,
      bavail: 3_145_728,
      files: 1_048_576,
      ffree: 900_000,
      namelen: 255,
    };
  }
}
