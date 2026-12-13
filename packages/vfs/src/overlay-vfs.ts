import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as nodePath from 'node:path';
import { VfsError } from './errors.js';
import { dirname, joinPath, normalizePath, splitPath } from './path.js';
import { SqliteVfs, type SqliteVfsOptions } from './sqlite-vfs.js';
import type {
  DiffEntry,
  FileType,
  GcResult,
  MkdirOptions,
  RmOptions,
  SnapshotInfo,
  Vfs,
  VfsChange,
  VfsDirent,
  VfsStat,
  WriteFileOptions,
} from './types.js';

const textDecoder = new TextDecoder();

export interface OverlayVfsOptions {
  /** Host directory mounted as a read-only lower layer. */
  lowerDir: string;
  /** Existing SqliteVfs instance used as the Copy-on-Write upper layer. */
  upper?: SqliteVfs;
  /** Options to construct an internal SqliteVfs if `upper` is not passed. */
  upperOptions?: SqliteVfsOptions;
}

export interface CommitResult {
  added: number;
  modified: number;
  deleted: number;
}

function sha256(data: Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

function isSupportedHostStat(st: fs.Stats): boolean {
  return st.isFile() || st.isDirectory() || st.isSymbolicLink();
}

function hostStatToFileType(st: fs.Stats): FileType {
  if (st.isSymbolicLink()) return 'symlink';
  if (st.isDirectory()) return 'dir';
  return 'file';
}

function hostStatToVfsStat(st: fs.Stats): VfsStat {
  return {
    ino: Number(st.ino),
    type: hostStatToFileType(st),
    mode: st.mode & 0o7777,
    size: st.size,
    uid: st.uid,
    gid: st.gid,
    nlink: st.nlink,
    atimeMs: Math.floor(st.atimeMs),
    mtimeMs: Math.floor(st.mtimeMs),
    ctimeMs: Math.floor(st.ctimeMs),
    rev: 0,
  };
}

/**
 * Copy-on-Write Overlay VFS:
 * - Lower layer: real host directory (strictly read-only until explicit `commitToHost()`)
 * - Upper layer: SqliteVfs storing all mutations + POSIX whiteout/opaque tombstones
 */
export class OverlayVfs implements Vfs {
  private readonly lowerDirReal: string;
  private readonly upper: SqliteVfs;
  private readonly ownsUpper: boolean;

  constructor(opts: OverlayVfsOptions) {
    if (!fs.existsSync(opts.lowerDir)) {
      throw new VfsError('ENOENT', 'lowerDir does not exist', { path: opts.lowerDir });
    }
    const st = fs.statSync(opts.lowerDir);
    if (!st.isDirectory()) {
      throw new VfsError('ENOTDIR', 'lowerDir must be a directory', { path: opts.lowerDir });
    }
    this.lowerDirReal = fs.realpathSync(opts.lowerDir);
    if (opts.upper) {
      this.upper = opts.upper;
      this.ownsUpper = false;
    } else {
      this.upper = new SqliteVfs(opts.upperOptions);
      this.ownsUpper = true;
    }
  }

  getLowerDir(): string {
    return this.lowerDirReal;
  }

  getUpperVfs(): SqliteVfs {
    return this.upper;
  }

  /** Map a normalized VFS path onto the host lowerDir while preventing path traversal. */
  private toLowerPath(vfsPath: string): string {
    const norm = normalizePath(vfsPath);
    const rel = norm === '/' ? '' : norm.slice(1);
    const joined = nodePath.resolve(this.lowerDirReal, rel);
    if (joined !== this.lowerDirReal && !joined.startsWith(this.lowerDirReal + nodePath.sep)) {
      throw new VfsError('EACCES', 'path escapes lowerDir boundary', { path: vfsPath });
    }
    return joined;
  }

  private assertLowerTargetInsideRoot(hostPath: string, vfsPath: string): void {
    try {
      const real = fs.realpathSync(hostPath);
      if (real !== this.lowerDirReal && !real.startsWith(this.lowerDirReal + nodePath.sep)) {
        throw new VfsError('EACCES', 'host symlink escapes lowerDir boundary', { path: vfsPath });
      }
    } catch (err) {
      if (err instanceof VfsError) throw err;
      // Ignore ENOENT for dangling symlinks
    }
  }

  /** Check whether `normPath` is hidden from the lower layer via whiteout or an opaque ancestor. */
  private isHiddenInLower(normPath: string): boolean {
    if (normPath === '/') return false;
    const exact = this.upper.getWhiteout(normPath);
    if (exact?.kind === 'whiteout') return true;

    const parts = splitPath(normPath);
    let acc = '';
    for (let i = 0; i < parts.length - 1; i++) {
      acc += `/${parts[i]}`;
      const ancestor = this.upper.getWhiteout(acc);
      if (ancestor && (ancestor.kind === 'whiteout' || ancestor.kind === 'opaque')) {
        return true;
      }
    }
    return false;
  }

  private hasLowerEntry(normPath: string): boolean {
    if (this.isHiddenInLower(normPath)) return false;
    const hostPath = this.toLowerPath(normPath);
    return fs.existsSync(hostPath);
  }

  private lstatLower(normPath: string): fs.Stats | undefined {
    if (this.isHiddenInLower(normPath)) return undefined;
    const hostPath = this.toLowerPath(normPath);
    try {
      const lst = fs.lstatSync(hostPath);
      if (!isSupportedHostStat(lst)) {
        throw new VfsError('EACCES', 'unsupported host special file (FIFO/socket/device)', { path: normPath });
      }
      return lst;
    } catch (err) {
      if (err instanceof VfsError) throw err;
      return undefined;
    }
  }

  private statLower(normPath: string): fs.Stats | undefined {
    if (this.isHiddenInLower(normPath)) return undefined;
    const hostPath = this.toLowerPath(normPath);
    try {
      const lst = fs.lstatSync(hostPath);
      if (!isSupportedHostStat(lst)) {
        throw new VfsError('EACCES', 'unsupported host special file (FIFO/socket/device)', { path: normPath });
      }
      this.assertLowerTargetInsideRoot(hostPath, normPath);
      const st = fs.statSync(hostPath);
      if (!isSupportedHostStat(st)) {
        throw new VfsError('EACCES', 'unsupported host special file (FIFO/socket/device)', { path: normPath });
      }
      return st;
    } catch (err) {
      if (err instanceof VfsError) throw err;
      return undefined;
    }
  }

  private existsInUpper(normPath: string): boolean {
    try {
      this.upper.lstat(normPath);
      return true;
    } catch {
      return false;
    }
  }

  private ensureParentDirsInUpper(normPath: string): void {
    const parent = dirname(normPath);
    if (parent === '/') return;
    const parts = splitPath(parent);
    let acc = '';
    for (const part of parts) {
      acc += `/${part}`;
      if (this.existsInUpper(acc)) {
        const st = this.upper.stat(acc);
        if (st.type !== 'dir') {
          throw new VfsError('ENOTDIR', 'not a directory', { path: acc });
        }
        continue;
      }
      const lowerSt = this.statLower(acc);
      if (!lowerSt) {
        throw new VfsError('ENOENT', 'parent directory does not exist', { path: acc });
      }
      if (!lowerSt.isDirectory()) {
        throw new VfsError('ENOTDIR', 'not a directory', { path: acc });
      }
      this.upper.mkdir(acc, { mode: lowerSt.mode & 0o7777 });
    }
  }

  /** Copy an entry from lowerDir up into upper SqliteVfs before mutating it. */
  private copyUp(normPath: string): void {
    if (normPath === '/' || this.existsInUpper(normPath)) return;
    const lowerLst = this.lstatLower(normPath);
    if (!lowerLst) {
      throw new VfsError('ENOENT', 'no such file or directory', { path: normPath });
    }
    this.ensureParentDirsInUpper(normPath);
    const hostPath = this.toLowerPath(normPath);
    const type = hostStatToFileType(lowerLst);

    if (type === 'dir') {
      this.upper.mkdir(normPath, { mode: lowerLst.mode & 0o7777 });
    } else if (type === 'symlink') {
      const target = fs.readlinkSync(hostPath);
      this.upper.symlink(target, normPath);
    } else {
      this.assertLowerTargetInsideRoot(hostPath, normPath);
      const bytes = fs.readFileSync(hostPath);
      this.upper.writeFile(normPath, new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength), {
        mode: lowerLst.mode & 0o7777,
      });
    }
  }

  // ==================== File I/O ====================

  readFile(path: string): Uint8Array {
    const norm = normalizePath(path);
    if (this.existsInUpper(norm)) {
      return this.upper.readFile(norm);
    }
    const lowerSt = this.statLower(norm);
    if (!lowerSt) {
      throw new VfsError('ENOENT', 'no such file or directory', { path, syscall: 'readFile' });
    }
    if (lowerSt.isDirectory()) {
      throw new VfsError('EISDIR', 'illegal operation on a directory', { path, syscall: 'readFile' });
    }
    const buf = fs.readFileSync(this.toLowerPath(norm));
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  readTextFile(path: string): string {
    return textDecoder.decode(this.readFile(path));
  }

  writeFile(path: string, data: Uint8Array | string, opts: WriteFileOptions = {}): void {
    const norm = normalizePath(path);
    this.upper.transaction(() => {
      if (opts.recursive) {
        const parent = dirname(norm);
        if (parent !== '/') this.mkdir(parent, { recursive: true });
      } else {
        this.ensureParentDirsInUpper(norm);
      }

      if (!this.existsInUpper(norm)) {
        const lowerSt = this.statLower(norm);
        if (lowerSt?.isDirectory()) {
          throw new VfsError('EISDIR', 'illegal operation on a directory', { path, syscall: 'writeFile' });
        }
      }

      if (this.upper.getWhiteout(norm)?.kind === 'whiteout') {
        this.upper.clearWhiteout(norm);
      }
      this.upper.writeFile(norm, data, { mode: opts.mode });
    });
  }

  appendFile(path: string, data: Uint8Array | string): void {
    const norm = normalizePath(path);
    this.upper.transaction(() => {
      if (!this.existsInUpper(norm) && this.hasLowerEntry(norm)) {
        this.copyUp(norm);
      } else if (!this.existsInUpper(norm)) {
        this.ensureParentDirsInUpper(norm);
        if (this.upper.getWhiteout(norm)?.kind === 'whiteout') {
          this.upper.clearWhiteout(norm);
        }
      }
      this.upper.appendFile(norm, data);
    });
  }

  readAt(path: string, offset: number, length: number): Uint8Array {
    const norm = normalizePath(path);
    if (this.existsInUpper(norm)) {
      return this.upper.readAt(norm, offset, length);
    }
    const full = this.readFile(norm);
    if (offset >= full.byteLength || length <= 0) return new Uint8Array(0);
    return full.subarray(offset, Math.min(full.byteLength, offset + length));
  }

  writeAt(path: string, offset: number, data: Uint8Array): number {
    const norm = normalizePath(path);
    return this.upper.transaction(() => {
      if (!this.existsInUpper(norm)) {
        this.copyUp(norm);
      }
      return this.upper.writeAt(norm, offset, data);
    });
  }

  truncate(path: string, length = 0): void {
    const norm = normalizePath(path);
    this.upper.transaction(() => {
      if (!this.existsInUpper(norm)) {
        this.copyUp(norm);
      }
      this.upper.truncate(norm, length);
    });
  }

  // ==================== Directories ====================

  mkdir(path: string, opts: MkdirOptions = {}): void {
    const norm = normalizePath(path);
    if (norm === '/') {
      if (opts.recursive) return;
      throw new VfsError('EEXIST', 'file already exists', { path: '/', syscall: 'mkdir' });
    }

    this.upper.transaction(() => {
      if (opts.recursive) {
        const parts = splitPath(norm);
        let acc = '';
        for (const part of parts) {
          acc += `/${part}`;
          if (this.exists(acc)) {
            const st = this.stat(acc);
            if (st.type !== 'dir') {
              throw new VfsError('EEXIST', 'non-directory exists at path', { path: acc, syscall: 'mkdir' });
            }
            continue;
          }
          this.mkdirSingle(acc, opts.mode);
        }
        return;
      }

      if (this.exists(norm)) {
        throw new VfsError('EEXIST', 'file already exists', { path, syscall: 'mkdir' });
      }
      this.mkdirSingle(norm, opts.mode);
    });
  }

  private mkdirSingle(normPath: string, mode?: number): void {
    this.ensureParentDirsInUpper(normPath);
    const hadWhiteout = this.upper.getWhiteout(normPath)?.kind === 'whiteout';
    const lowerHostExists = fs.existsSync(this.toLowerPath(normPath));

    this.upper.mkdir(normPath, { mode });
    if (hadWhiteout && lowerHostExists) {
      // Directory was deleted then recreated: mark opaque so old lower children stay hidden!
      this.upper.setWhiteout(normPath, 'opaque');
    } else if (hadWhiteout) {
      this.upper.clearWhiteout(normPath);
    }
  }

  readdir(path: string): VfsDirent[] {
    const norm = normalizePath(path);
    const st = this.stat(norm);
    if (st.type !== 'dir') {
      throw new VfsError('ENOTDIR', 'not a directory', { path, syscall: 'readdir' });
    }

    const merged = new Map<string, VfsDirent>();

    const isOpaque = this.upper.getWhiteout(norm)?.kind === 'opaque';
    if (!isOpaque && !this.isHiddenInLower(norm)) {
      const hostDir = this.toLowerPath(norm);
      if (fs.existsSync(hostDir) && fs.statSync(hostDir).isDirectory()) {
        for (const entry of fs.readdirSync(hostDir, { withFileTypes: true })) {
          const childVfsPath = joinPath(norm, entry.name);
          if (this.upper.getWhiteout(childVfsPath)?.kind === 'whiteout') continue;
          const lst = fs.lstatSync(nodePath.join(hostDir, entry.name));
          // Safely ignore host FIFOs, Unix sockets, block/char devices
          if (!isSupportedHostStat(lst)) continue;
          merged.set(entry.name, {
            name: entry.name,
            type: hostStatToFileType(lst),
            ino: Number(lst.ino),
          });
        }
      }
    }

    if (this.existsInUpper(norm)) {
      for (const entry of this.upper.readdir(norm)) {
        merged.set(entry.name, entry);
      }
    }

    return Array.from(merged.values()).sort((a, b) => a.name.localeCompare(b.name));
  }

  rmdir(path: string, opts?: { recursive?: boolean }): void {
    const norm = normalizePath(path);
    if (norm === '/') {
      throw new VfsError('EINVAL', 'cannot remove root directory', { path: '/', syscall: 'rmdir' });
    }
    const st = this.lstat(norm);
    if (st.type !== 'dir') {
      throw new VfsError('ENOTDIR', 'not a directory', { path, syscall: 'rmdir' });
    }
    if (opts?.recursive) {
      this.rm(norm, { recursive: true });
      return;
    }
    if (this.readdir(norm).length > 0) {
      throw new VfsError('ENOTEMPTY', 'directory not empty', { path, syscall: 'rmdir' });
    }
    this.upper.transaction(() => {
      if (this.existsInUpper(norm)) {
        this.upper.rm(norm, { recursive: true });
      }
      if (fs.existsSync(this.toLowerPath(norm))) {
        this.upper.setWhiteout(norm, 'whiteout');
      }
    });
  }

  // ==================== Node Operations ====================

  stat(path: string): VfsStat {
    const norm = normalizePath(path);
    if (this.existsInUpper(norm)) {
      return this.upper.stat(norm);
    }
    const lowerSt = this.statLower(norm);
    if (!lowerSt) {
      throw new VfsError('ENOENT', 'no such file or directory', { path, syscall: 'stat' });
    }
    return hostStatToVfsStat(lowerSt);
  }

  lstat(path: string): VfsStat {
    const norm = normalizePath(path);
    if (this.existsInUpper(norm)) {
      return this.upper.lstat(norm);
    }
    const lowerLst = this.lstatLower(norm);
    if (!lowerLst) {
      throw new VfsError('ENOENT', 'no such file or directory', { path, syscall: 'lstat' });
    }
    return hostStatToVfsStat(lowerLst);
  }

  exists(path: string): boolean {
    try {
      this.stat(path);
      return true;
    } catch {
      return false;
    }
  }

  unlink(path: string): void {
    const norm = normalizePath(path);
    if (norm === '/') {
      throw new VfsError('EISDIR', 'cannot unlink root directory', { path: '/', syscall: 'unlink' });
    }
    const st = this.lstat(norm);
    if (st.type === 'dir') {
      throw new VfsError('EISDIR', 'cannot unlink a directory', { path, syscall: 'unlink' });
    }
    this.upper.transaction(() => {
      if (this.existsInUpper(norm)) {
        this.upper.unlink(norm);
      }
      if (fs.existsSync(this.toLowerPath(norm))) {
        this.upper.setWhiteout(norm, 'whiteout');
      }
    });
  }

  rm(path: string, opts: RmOptions = {}): void {
    const norm = normalizePath(path);
    if (norm === '/') {
      throw new VfsError('EINVAL', 'cannot remove root directory', { path: '/', syscall: 'rm' });
    }
    let st: VfsStat;
    try {
      st = this.lstat(norm);
    } catch (err) {
      if (opts.force && err instanceof VfsError && err.code === 'ENOENT') return;
      throw err;
    }

    if (st.type !== 'dir') {
      this.unlink(norm);
      return;
    }
    if (!opts.recursive) {
      throw new VfsError('EISDIR', 'is a directory (use recursive: true)', { path, syscall: 'rm' });
    }

    this.upper.transaction(() => {
      if (this.existsInUpper(norm)) {
        this.upper.rm(norm, { recursive: true });
      }
      this.upper.clearWhiteoutsUnder(norm);
      if (fs.existsSync(this.toLowerPath(norm))) {
        this.upper.setWhiteout(norm, 'whiteout');
      }
    });
  }

  rename(oldPath: string, newPath: string): void {
    const srcNorm = normalizePath(oldPath);
    const dstNorm = normalizePath(newPath);
    if (srcNorm === '/' || dstNorm === '/') {
      throw new VfsError('EINVAL', 'cannot rename root directory', { path: oldPath, syscall: 'rename' });
    }
    if (srcNorm === dstNorm) {
      this.lstat(srcNorm);
      return;
    }

    this.upper.transaction(() => {
      const srcStat = this.lstat(srcNorm);
      if (srcStat.type === 'dir') {
        this.copyTreeToUpper(srcNorm);
      } else if (!this.existsInUpper(srcNorm)) {
        this.copyUp(srcNorm);
      }

      this.ensureParentDirsInUpper(dstNorm);
      if (this.upper.getWhiteout(dstNorm)?.kind === 'whiteout') {
        this.upper.clearWhiteout(dstNorm);
      }
      this.upper.rename(srcNorm, dstNorm);

      if (fs.existsSync(this.toLowerPath(srcNorm))) {
        this.upper.setWhiteout(srcNorm, 'whiteout');
      }
      if (srcStat.type === 'dir' && fs.existsSync(this.toLowerPath(dstNorm))) {
        this.upper.setWhiteout(dstNorm, 'opaque');
      }
    });
  }

  private copyTreeToUpper(rootDirPath: string): void {
    const queue: string[] = [rootDirPath];
    while (queue.length > 0) {
      const dirPath = queue.shift()!;
      if (!this.existsInUpper(dirPath)) {
        this.copyUp(dirPath);
      }
      for (const entry of this.readdir(dirPath)) {
        const child = joinPath(dirPath, entry.name);
        if (entry.type === 'dir') {
          queue.push(child);
        } else if (!this.existsInUpper(child)) {
          this.copyUp(child);
        }
      }
    }
  }

  copyFile(src: string, dst: string): void {
    const bytes = this.readFile(src);
    const st = this.stat(src);
    this.writeFile(dst, bytes, { mode: st.mode });
  }

  chmod(path: string, mode: number): void {
    const norm = normalizePath(path);
    this.upper.transaction(() => {
      if (!this.existsInUpper(norm)) this.copyUp(norm);
      this.upper.chmod(norm, mode);
    });
  }

  utimes(path: string, atimeMs: number, mtimeMs: number): void {
    const norm = normalizePath(path);
    this.upper.transaction(() => {
      if (!this.existsInUpper(norm)) this.copyUp(norm);
      this.upper.utimes(norm, atimeMs, mtimeMs);
    });
  }

  symlink(target: string, linkPath: string): void {
    const norm = normalizePath(linkPath);
    this.upper.transaction(() => {
      this.ensureParentDirsInUpper(norm);
      if (this.upper.getWhiteout(norm)?.kind === 'whiteout') {
        this.upper.clearWhiteout(norm);
      }
      this.upper.symlink(target, norm);
    });
  }

  readlink(path: string): string {
    const norm = normalizePath(path);
    if (this.existsInUpper(norm)) {
      return this.upper.readlink(norm);
    }
    const lowerLst = this.lstatLower(norm);
    if (!lowerLst) {
      throw new VfsError('ENOENT', 'no such file or directory', { path, syscall: 'readlink' });
    }
    if (!lowerLst.isSymbolicLink()) {
      throw new VfsError('EINVAL', 'not a symlink', { path, syscall: 'readlink' });
    }
    return fs.readlinkSync(this.toLowerPath(norm));
  }

  realpath(path: string): string {
    const norm = normalizePath(path);
    if (this.existsInUpper(norm)) {
      return this.upper.realpath(norm);
    }
    const lowerSt = this.statLower(norm);
    if (!lowerSt) {
      throw new VfsError('ENOENT', 'no such file or directory', { path, syscall: 'realpath' });
    }
    const real = fs.realpathSync(this.toLowerPath(norm));
    const rel = nodePath.relative(this.lowerDirReal, real);
    return normalizePath('/' + rel.split(nodePath.sep).join('/'));
  }

  link(existingPath: string, newPath: string): void {
    const srcNorm = normalizePath(existingPath);
    const dstNorm = normalizePath(newPath);
    this.upper.transaction(() => {
      if (!this.existsInUpper(srcNorm)) this.copyUp(srcNorm);
      this.ensureParentDirsInUpper(dstNorm);
      if (this.upper.getWhiteout(dstNorm)?.kind === 'whiteout') {
        this.upper.clearWhiteout(dstNorm);
      }
      this.upper.link(srcNorm, dstNorm);
    });
  }

  // ==================== Overlay Diff, Commit & Discard ====================

  private walkLowerTree(): Map<string, { type: FileType; size: number; hash: string | null }> {
    const map = new Map<string, { type: FileType; size: number; hash: string | null }>();
    const queue: Array<{ hostDir: string; vfsDir: string }> = [{ hostDir: this.lowerDirReal, vfsDir: '/' }];
    while (queue.length > 0) {
      const { hostDir, vfsDir } = queue.shift()!;
      for (const entry of fs.readdirSync(hostDir, { withFileTypes: true })) {
        const hostChild = nodePath.join(hostDir, entry.name);
        const vfsChild = joinPath(vfsDir, entry.name);
        const lst = fs.lstatSync(hostChild);
        if (!isSupportedHostStat(lst)) continue;
        const type = hostStatToFileType(lst);
        if (type === 'dir') {
          map.set(vfsChild, { type: 'dir', size: 0, hash: null });
          queue.push({ hostDir: hostChild, vfsDir: vfsChild });
        } else if (type === 'symlink') {
          map.set(vfsChild, { type: 'symlink', size: lst.size, hash: `symlink:${fs.readlinkSync(hostChild)}` });
        } else {
          const buf = fs.readFileSync(hostChild);
          map.set(vfsChild, {
            type: 'file',
            size: buf.byteLength,
            hash: sha256(new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)),
          });
        }
      }
    }
    return map;
  }

  private walkMergedTree(): Map<string, { type: FileType; size: number; hash: string | null }> {
    const map = new Map<string, { type: FileType; size: number; hash: string | null }>();
    const queue: string[] = ['/'];
    while (queue.length > 0) {
      const vfsDir = queue.shift()!;
      for (const entry of this.readdir(vfsDir)) {
        const vfsChild = joinPath(vfsDir, entry.name);
        if (entry.type === 'dir') {
          map.set(vfsChild, { type: 'dir', size: 0, hash: null });
          queue.push(vfsChild);
        } else if (entry.type === 'symlink') {
          const target = this.readlink(vfsChild);
          map.set(vfsChild, { type: 'symlink', size: target.length, hash: `symlink:${target}` });
        } else {
          const bytes = this.readFile(vfsChild);
          map.set(vfsChild, { type: 'file', size: bytes.byteLength, hash: sha256(bytes) });
        }
      }
    }
    return map;
  }

  /** Compute exact diff of current overlay state relative to the untouched host `lowerDir`. */
  diffFromLower(): DiffEntry[] {
    const lowerMap = this.walkLowerTree();
    const mergedMap = this.walkMergedTree();
    const allPaths = new Set<string>([...lowerMap.keys(), ...mergedMap.keys()]);

    const diffs: DiffEntry[] = [];
    for (const p of Array.from(allPaths).sort()) {
      const oldItem = lowerMap.get(p);
      const newItem = mergedMap.get(p);
      if (!oldItem && newItem) {
        diffs.push({
          path: p,
          kind: 'added',
          type: newItem.type,
          newSize: newItem.size,
          newHash: newItem.hash,
        });
      } else if (oldItem && !newItem) {
        diffs.push({
          path: p,
          kind: 'deleted',
          type: oldItem.type,
          oldSize: oldItem.size,
          oldHash: oldItem.hash,
        });
      } else if (oldItem && newItem && (oldItem.type !== newItem.type || oldItem.hash !== newItem.hash)) {
        diffs.push({
          path: p,
          kind: 'modified',
          type: newItem.type,
          oldSize: oldItem.size,
          newSize: newItem.size,
          oldHash: oldItem.hash,
          newHash: newItem.hash,
        });
      }
    }
    return diffs;
  }

  /**
   * Detect case-insensitive path collisions (e.g. `/README.md` vs `/readme.md`)
   * before writing onto macOS/Windows host filesystems.
   */
  detectCaseConflicts(): Array<[string, string]> {
    const merged = this.walkMergedTree();
    const byLower = new Map<string, string>();
    const conflicts: Array<[string, string]> = [];
    for (const p of Array.from(merged.keys()).sort()) {
      const lowerKey = p.toLowerCase();
      const prev = byLower.get(lowerKey);
      if (prev && prev !== p) {
        conflicts.push([prev, p]);
      } else {
        byLower.set(lowerKey, p);
      }
    }
    return conflicts;
  }

  /**
   * Apply all staged overlay changes to the real host `lowerDir` and reset the upper layer.
   */
  commitToHost(opts?: { checkCaseConflicts?: boolean }): CommitResult {
    const shouldCheckCase =
      opts?.checkCaseConflicts ?? (process.platform === 'darwin' || process.platform === 'win32');
    if (shouldCheckCase) {
      const conflicts = this.detectCaseConflicts();
      if (conflicts.length > 0) {
        const [a, b] = conflicts[0]!;
        throw new VfsError(
          'EEXIST',
          `case-insensitive host filesystem conflict between '${a}' and '${b}'`,
          { path: b, syscall: 'commitToHost' }
        );
      }
    }

    const diffs = this.diffFromLower();
    let added = 0;
    let modified = 0;
    let deleted = 0;

    // 1. Delete removed entries (deepest paths first)
    const deletions = diffs
      .filter((d) => d.kind === 'deleted')
      .sort((a, b) => b.path.split('/').length - a.path.split('/').length);
    for (const d of deletions) {
      const hostPath = this.toLowerPath(d.path);
      if (fs.existsSync(hostPath)) {
        fs.rmSync(hostPath, { recursive: true, force: true });
      }
      deleted++;
    }

    // 2. Apply additions and modifications (shallowest paths first so dirs exist before files)
    const writes = diffs
      .filter((d) => d.kind === 'added' || d.kind === 'modified')
      .sort((a, b) => a.path.split('/').length - b.path.split('/').length);

    for (const d of writes) {
      const hostPath = this.toLowerPath(d.path);
      if (d.type === 'dir') {
        fs.mkdirSync(hostPath, { recursive: true });
      } else if (d.type === 'symlink') {
        if (fs.existsSync(hostPath)) fs.rmSync(hostPath, { recursive: true, force: true });
        fs.symlinkSync(this.readlink(d.path), hostPath);
      } else {
        fs.mkdirSync(nodePath.dirname(hostPath), { recursive: true });
        const bytes = this.readFile(d.path);
        const st = this.stat(d.path);
        fs.writeFileSync(hostPath, bytes, { mode: st.mode });
      }
      if (d.kind === 'added') added++;
      else modified++;
    }

    this.discardOverlay();
    return { added, modified, deleted };
  }

  /** Discard all upper-layer edits and whiteouts without touching `lowerDir`. */
  discardOverlay(): void {
    this.upper.transaction(() => {
      for (const entry of this.upper.readdir('/')) {
        this.upper.rm(joinPath('/', entry.name), { recursive: true, force: true });
      }
      this.upper.clearWhiteoutsUnder('/');
    });
  }

  // ==================== Delegate Transactions / Snapshots / Rev ====================

  transaction<T>(fn: () => T): T {
    return this.upper.transaction(fn);
  }

  snapshot(name?: string): SnapshotInfo {
    return this.upper.snapshot(name);
  }

  listSnapshots(): SnapshotInfo[] {
    return this.upper.listSnapshots();
  }

  rollback(snapshotId: string): void {
    this.upper.rollback(snapshotId);
  }

  diff(fromSnapshotId: string, toSnapshotId?: string): DiffEntry[] {
    return this.upper.diff(fromSnapshotId, toSnapshotId);
  }

  deleteSnapshot(snapshotId: string): void {
    this.upper.deleteSnapshot(snapshotId);
  }

  getRev(): number {
    return this.upper.getRev();
  }

  getChangesSince(rev: number): VfsChange[] {
    return this.upper.getChangesSince(rev);
  }

  gc(): GcResult {
    return this.upper.gc();
  }

  close(): void {
    if (this.ownsUpper) {
      this.upper.close();
    }
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
