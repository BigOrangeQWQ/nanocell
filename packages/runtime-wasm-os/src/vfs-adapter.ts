import {
  VfsError,
  isInodeVfs,
  normalizePath,
  type InodeVfs,
  type Vfs,
  type VfsStat,
} from '@nanocell/vfs';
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
} from 'unkernel';

function toFsAttr(st: VfsStat): FsAttr {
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
    ino: st.ino,
    // version: 0 ensures the Linux 9p client always reads fresh bytes if the Core Sandbox or host mutated the VFS
    version: 0,
  };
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

class NanocellFsFile implements FsFile {
  private readonly vfs: Vfs;
  private readonly inodeVfs: InodeVfs | null;
  private readonly path: string;
  private readonly ino: number | null;
  private readonly writable: boolean;
  private readonly append: boolean;
  private closed = false;

  constructor(vfs: Vfs, filePath: string, ino: number | null, flags: FsOpenFlags) {
    this.vfs = vfs;
    this.inodeVfs = ino !== null && isInodeVfs(vfs) ? vfs : null;
    this.path = filePath;
    this.ino = ino;
    this.writable = flags.write;
    this.append = flags.append;
  }

  read(offset: number, length: number): Uint8Array {
    if (this.closed) throw new FsError('EBADF', 'file is closed');
    try {
      if (this.inodeVfs && this.ino !== null) {
        return this.inodeVfs.readInodeAt(this.ino, offset, length);
      }
      return this.vfs.readAt(this.path, offset, length);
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
        this.vfs.appendFile(this.path, data);
        return data.byteLength;
      }
      return this.vfs.writeAt(this.path, offset, data);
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
          : this.vfs.lstat(this.path);
      return toFsAttr(st);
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
          this.vfs.truncate(this.path, attr.size);
        }
      }
      if (attr.mode !== undefined) {
        try {
          this.vfs.chmod(this.path, attr.mode & 0o7777);
        } catch {
          // ignore if unlinked while open
        }
      }
      if (attr.atimeMs !== undefined || attr.mtimeMs !== undefined) {
        try {
          const now = Date.now();
          this.vfs.utimes(this.path, attr.atimeMs ?? now, attr.mtimeMs ?? now);
        } catch {
          // ignore if unlinked while open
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
  private readonly vfs: Vfs;
  private readonly basePrefix: string;

  constructor(vfs: Vfs, basePrefix = '/') {
    this.vfs = vfs;
    this.basePrefix = normalizePath(basePrefix);
  }

  private mapPath(guestPath: string): string {
    const norm = normalizePath(guestPath);
    if (this.basePrefix === '/') return norm;
    return norm === '/' ? this.basePrefix : normalizePath(`${this.basePrefix}${norm}`);
  }

  getattr(path: string): FsAttr {
    try {
      return toFsAttr(this.vfs.lstat(this.mapPath(path)));
    } catch (err) {
      rethrowFsError(err);
    }
  }

  readdir(path: string): FsDirEntry[] {
    try {
      const entries = this.vfs.readdir(this.mapPath(path));
      return entries.map((e) => ({
        name: e.name,
        type: e.type,
        ino: e.ino,
      }));
    } catch (err) {
      rethrowFsError(err);
    }
  }

  open(path: string, flags: FsOpenFlags): FsFile {
    const p = this.mapPath(path);
    try {
      const st = this.vfs.stat(p);
      if (st.type === 'dir') {
        throw new FsError('EISDIR', 'cannot open directory as regular file');
      }
      if (flags.write) {
        if (flags.truncate) {
          this.vfs.truncate(p, 0);
        } else {
          // Probe write permission through PolicyVfs with a zero-length write
          this.vfs.writeAt(p, 0, new Uint8Array(0));
        }
      }
      if (isInodeVfs(this.vfs)) {
        const ino = this.vfs.openInode(p, true);
        return new NanocellFsFile(this.vfs, p, ino, flags);
      }
      return new NanocellFsFile(this.vfs, p, null, flags);
    } catch (err) {
      rethrowFsError(err);
    }
  }

  create(path: string, mode: number): FsFile {
    const p = this.mapPath(path);
    try {
      if (this.vfs.exists(p)) {
        throw new FsError('EEXIST', `file already exists: ${path}`);
      }
      this.vfs.writeFile(p, new Uint8Array(0), { mode: mode & 0o7777 });
      return this.open(path, { read: true, write: true, truncate: false, append: false });
    } catch (err) {
      rethrowFsError(err);
    }
  }

  mkdir(path: string, mode: number): void {
    try {
      this.vfs.mkdir(this.mapPath(path), { recursive: false, mode: mode & 0o7777 });
    } catch (err) {
      rethrowFsError(err);
    }
  }

  symlink(path: string, target: string): void {
    try {
      // Note: unkernel signature is symlink(path, target); @nanocell/vfs is symlink(target, linkPath)
      this.vfs.symlink(target, this.mapPath(path));
    } catch (err) {
      rethrowFsError(err);
    }
  }

  readlink(path: string): string {
    try {
      return this.vfs.readlink(this.mapPath(path));
    } catch (err) {
      rethrowFsError(err);
    }
  }

  remove(path: string, dir: boolean): void {
    const p = this.mapPath(path);
    try {
      if (dir) {
        this.vfs.rmdir(p);
      } else {
        this.vfs.unlink(p);
      }
    } catch (err) {
      rethrowFsError(err);
    }
  }

  rename(from: string, to: string): void {
    try {
      this.vfs.rename(this.mapPath(from), this.mapPath(to));
    } catch (err) {
      rethrowFsError(err);
    }
  }

  link(target: string, path: string): void {
    try {
      this.vfs.link(this.mapPath(target), this.mapPath(path));
    } catch (err) {
      rethrowFsError(err);
    }
  }

  setattr(path: string, attr: FsSetAttr): void {
    const p = this.mapPath(path);
    try {
      if (attr.size !== undefined) {
        this.vfs.truncate(p, attr.size);
      }
      if (attr.mode !== undefined) {
        this.vfs.chmod(p, attr.mode & 0o7777);
      }
      if (attr.atimeMs !== undefined || attr.mtimeMs !== undefined) {
        const now = Date.now();
        this.vfs.utimes(p, attr.atimeMs ?? now, attr.mtimeMs ?? now);
      }
    } catch (err) {
      rethrowFsError(err);
    }
  }

  statfs(): FsStatFs {
    return {
      bsize: 4096,
      blocks: 262144,
      bfree: 200000,
      bavail: 200000,
      files: 100000,
      ffree: 90000,
      namelen: 255,
    };
  }
}
