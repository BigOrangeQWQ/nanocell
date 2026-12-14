import { randomUUID } from 'node:crypto';
import { VfsError } from './errors.js';
import {
  dirname,
  isHostNamespacePath,
  isSubpathOrEqual,
  joinPath,
  normalizePath,
  resolveSymlinkTarget,
  splitPath,
} from './path.js';
import {
  isInodeVfs,
  type DiffEntry,
  type GcResult,
  type InodeVfs,
  type MkdirOptions,
  type RmOptions,
  type SnapshotInfo,
  type Vfs,
  type VfsChange,
  type VfsDirent,
  type VfsStat,
  type WriteFileOptions,
} from './types.js';

const MAX_SYMLINK_DEPTH = 40;

export interface MountEntry {
  mountPoint: string;
  vfs: Vfs;
  virtualMount?: boolean;
}

interface ResolvedMount {
  mountPoint: string;
  vfs: Vfs;
  innerPath: string;
  resolvedPath: string;
}

interface CompositeSnapshot {
  info: SnapshotInfo;
  /** Map from mountPoint -> child snapshotId */
  childSnapshots: Map<string, string>;
}

/**
 * Composes multiple VFS instances under a single unified POSIX mount table
 * (e.g. `/` -> SqliteVfs, `/repo` -> OverlayVfs, `/tmp` -> MemoryVfs).
 *
 * Features:
 * - Cross-mount symlink resolution with ELOOP detection
 * - Composite multi-mount atomic snapshots, diffs, and rollbacks
 * - Virtual inode mapping for InodeVfs (open-unlink / rename-while-open)
 */
export class MountVfs implements InodeVfs {
  private mounts: MountEntry[] = [];
  private readonly snapshots = new Map<string, CompositeSnapshot>();
  private nextVirtualIno = 1;
  private readonly virtualInodes = new Map<number, { vfs: InodeVfs; innerIno: number }>();

  constructor(initialMounts: Record<string, Vfs>) {
    for (const [mp, vfs] of Object.entries(initialMounts)) {
      this.mount(mp, vfs);
    }
    if (!this.mounts.some((m) => m.mountPoint === '/')) {
      throw new VfsError('EINVAL', 'MountVfs requires a root ("/") mount');
    }
  }

  mount(mountPoint: string, vfs: Vfs, opts?: { virtual?: boolean }): void {
    const norm = normalizePath(mountPoint);
    this.mounts = this.mounts.filter((m) => m.mountPoint !== norm);
    this.mounts.push({ mountPoint: norm, vfs, virtualMount: opts?.virtual === true });
    this.mounts.sort((a, b) => b.mountPoint.length - a.mountPoint.length);
  }

  mountVirtual(mountPoint: string, vfs: Vfs): void {
    this.mount(mountPoint, vfs, { virtual: true });
  }

  unmount(mountPoint: string): void {
    const norm = normalizePath(mountPoint);
    if (norm === '/') {
      throw new VfsError('EINVAL', 'cannot unmount root ("/")');
    }
    const before = this.mounts.length;
    this.mounts = this.mounts.filter((m) => m.mountPoint !== norm);
    if (this.mounts.length === before) {
      throw new VfsError('ENOENT', `no mount at ${norm}`, { path: norm });
    }
  }

  listMounts(): MountEntry[] {
    return this.mounts.map((m) => ({ ...m }));
  }

  private routeDirect(normPath: string): { mountPoint: string; vfs: Vfs; innerPath: string } {
    for (const entry of this.mounts) {
      if (isSubpathOrEqual(normPath, entry.mountPoint)) {
        const innerPath =
          entry.mountPoint === '/'
            ? normPath
            : normPath === entry.mountPoint
              ? '/'
              : normPath.slice(entry.mountPoint.length);
        return { mountPoint: entry.mountPoint, vfs: entry.vfs, innerPath };
      }
    }
    throw new VfsError('ENOENT', 'no matching mount', { path: normPath });
  }

  /**
   * Resolve symlinks step-by-step across mount boundaries so symlinks like
   * `/repo/link -> /tmp/data.txt` resolve seamlessly across mounts.
   */
  private resolveAcrossMounts(inputPath: string, followLast: boolean, depth = 0): ResolvedMount {
    if (depth > MAX_SYMLINK_DEPTH) {
      throw new VfsError('ELOOP', 'too many levels of symbolic links', { path: inputPath });
    }
    const norm = normalizePath(inputPath);
    if (norm === '/') {
      const r = this.routeDirect('/');
      return { ...r, resolvedPath: '/' };
    }

    const parts = splitPath(norm);
    let acc = '';
    for (let i = 0; i < parts.length; i++) {
      const isLast = i === parts.length - 1;
      acc += `/${parts[i]}`;
      const routed = this.routeDirect(acc);
      try {
        const lst = routed.vfs.lstat(routed.innerPath);
        if (lst.type === 'symlink' && (!isLast || followLast)) {
          const target = routed.vfs.readlink(routed.innerPath);
          const resolvedTarget = resolveSymlinkTarget(acc, target);
          const remaining = parts.slice(i + 1);
          const nextInput = remaining.length > 0 ? joinPath(resolvedTarget, ...remaining) : resolvedTarget;
          return this.resolveAcrossMounts(nextInput, followLast, depth + 1);
        }
      } catch (err) {
        if (err instanceof VfsError && err.code === 'ENOENT') {
          if (this.isVirtualMountAncestor(acc)) continue;
          // Target doesn't exist yet (e.g. writeFile creating a new file); return direct route for full path
          const direct = this.routeDirect(norm);
          return { ...direct, resolvedPath: norm };
        }
        throw err;
      }
    }

    const finalRoute = this.routeDirect(acc);
    return { ...finalRoute, resolvedPath: acc };
  }

  private rootMount(): Vfs {
    return this.mounts.find((m) => m.mountPoint === '/')!.vfs;
  }

  private directChildMountNames(normDir: string): Array<{ name: string; mountPoint: string; vfs: Vfs }> {
    const results: Array<{ name: string; mountPoint: string; vfs: Vfs }> = [];
    const seen = new Set<string>();
    for (const entry of this.mounts) {
      if (entry.mountPoint === '/' || entry.mountPoint === normDir) continue;
      if (!isSubpathOrEqual(entry.mountPoint, normDir)) continue;
      const rel = normDir === '/' ? entry.mountPoint.slice(1) : entry.mountPoint.slice(normDir.length + 1);
      const firstSeg = rel.split('/')[0]!;
      if (!seen.has(firstSeg)) {
        seen.add(firstSeg);
        results.push({ name: firstSeg, mountPoint: entry.mountPoint, vfs: entry.vfs });
      }
    }
    return results;
  }

  private isVirtualMountAncestor(normPath: string): boolean {
    if (normPath === '/') return true;
    return this.mounts.some(
      (m) => m.mountPoint !== '/' && m.mountPoint !== normPath && isSubpathOrEqual(m.mountPoint, normPath)
    );
  }

  // ==================== InodeVfs ====================

  openInode(path: string, followLast = true): number {
    const r = this.resolveAcrossMounts(path, followLast);
    if (!isInodeVfs(r.vfs)) {
      throw new VfsError('EINVAL', 'mounted backend does not support inode handles', { path });
    }
    const innerIno = r.vfs.openInode(r.innerPath, followLast);
    const vIno = this.nextVirtualIno++;
    this.virtualInodes.set(vIno, { vfs: r.vfs, innerIno });
    return vIno;
  }

  closeInode(ino: number): void {
    const rec = this.virtualInodes.get(ino);
    if (!rec) return;
    this.virtualInodes.delete(ino);
    rec.vfs.closeInode(rec.innerIno);
  }

  statInode(ino: number): VfsStat {
    const rec = this.virtualInodes.get(ino);
    if (!rec) throw new VfsError('ENOENT', `invalid virtual inode: ${ino}`);
    return rec.vfs.statInode(rec.innerIno);
  }

  readInodeAt(ino: number, offset: number, length: number): Uint8Array {
    const rec = this.virtualInodes.get(ino);
    if (!rec) throw new VfsError('ENOENT', `invalid virtual inode: ${ino}`);
    return rec.vfs.readInodeAt(rec.innerIno, offset, length);
  }

  writeInodeAt(ino: number, offset: number, data: Uint8Array): number {
    const rec = this.virtualInodes.get(ino);
    if (!rec) throw new VfsError('ENOENT', `invalid virtual inode: ${ino}`);
    return rec.vfs.writeInodeAt(rec.innerIno, offset, data);
  }

  appendInode(ino: number, data: Uint8Array): number {
    const rec = this.virtualInodes.get(ino);
    if (!rec) throw new VfsError('ENOENT', `invalid virtual inode: ${ino}`);
    return rec.vfs.appendInode(rec.innerIno, data);
  }

  truncateInode(ino: number, length?: number): void {
    const rec = this.virtualInodes.get(ino);
    if (!rec) throw new VfsError('ENOENT', `invalid virtual inode: ${ino}`);
    rec.vfs.truncateInode(rec.innerIno, length);
  }

  readdirInode(ino: number): VfsDirent[] {
    const rec = this.virtualInodes.get(ino);
    if (!rec) throw new VfsError('ENOENT', `invalid virtual inode: ${ino}`);
    return rec.vfs.readdirInode(rec.innerIno);
  }

  // ==================== File I/O ====================

  readFile(path: string): Uint8Array {
    const r = this.resolveAcrossMounts(path, true);
    return r.vfs.readFile(r.innerPath);
  }

  readTextFile(path: string): string {
    const r = this.resolveAcrossMounts(path, true);
    return r.vfs.readTextFile(r.innerPath);
  }

  writeFile(path: string, data: Uint8Array | string, opts?: WriteFileOptions): void {
    const r = this.resolveAcrossMounts(path, true);
    r.vfs.writeFile(r.innerPath, data, opts);
  }

  appendFile(path: string, data: Uint8Array | string): void {
    const r = this.resolveAcrossMounts(path, true);
    r.vfs.appendFile(r.innerPath, data);
  }

  truncate(path: string, length?: number): void {
    const r = this.resolveAcrossMounts(path, true);
    r.vfs.truncate(r.innerPath, length);
  }

  readAt(path: string, offset: number, length: number): Uint8Array {
    const r = this.resolveAcrossMounts(path, true);
    return r.vfs.readAt(r.innerPath, offset, length);
  }

  writeAt(path: string, offset: number, data: Uint8Array): number {
    const r = this.resolveAcrossMounts(path, true);
    return r.vfs.writeAt(r.innerPath, offset, data);
  }

  // ==================== Directories ====================

  mkdir(path: string, opts?: MkdirOptions): void {
    const norm = normalizePath(path);
    if (this.mounts.some((m) => m.mountPoint === norm)) {
      if (opts?.recursive) return;
      throw new VfsError('EEXIST', 'mount point already exists', { path, syscall: 'mkdir' });
    }
    const r = this.resolveAcrossMounts(norm, false);
    r.vfs.mkdir(r.innerPath, opts);
  }

  readdir(path: string): VfsDirent[] {
    const r = this.resolveAcrossMounts(path, true);
    const norm = r.resolvedPath;
    const merged = new Map<string, VfsDirent>();

    let baseExists = true;
    try {
      for (const entry of r.vfs.readdir(r.innerPath)) {
        merged.set(entry.name, entry);
      }
    } catch (err) {
      if (err instanceof VfsError && err.code === 'ENOENT' && this.isVirtualMountAncestor(norm)) {
        baseExists = false;
      } else {
        throw err;
      }
    }

    const childMounts = this.directChildMountNames(norm);
    if (!baseExists && childMounts.length === 0) {
      throw new VfsError('ENOENT', 'no such directory', { path, syscall: 'readdir' });
    }

    for (const cm of childMounts) {
      if (!merged.has(cm.name)) {
        const st = cm.mountPoint === joinPath(norm, cm.name) ? cm.vfs.stat('/') : { ino: 1 };
        merged.set(cm.name, { name: cm.name, type: 'dir', ino: st.ino });
      }
    }

    return Array.from(merged.values()).sort((a, b) => a.name.localeCompare(b.name));
  }

  rmdir(path: string, opts?: { recursive?: boolean }): void {
    const norm = normalizePath(path);
    if (norm !== '/' && this.mounts.some((m) => m.mountPoint === norm)) {
      throw new VfsError('EACCES', 'cannot remove active mount point', { path, syscall: 'rmdir' });
    }
    const r = this.resolveAcrossMounts(norm, false);
    r.vfs.rmdir(r.innerPath, opts);
  }

  // ==================== Nodes ====================

  stat(path: string): VfsStat {
    const r = this.resolveAcrossMounts(path, true);
    try {
      return r.vfs.stat(r.innerPath);
    } catch (err) {
      if (err instanceof VfsError && err.code === 'ENOENT' && this.isVirtualMountAncestor(r.resolvedPath)) {
        return this.rootMount().stat('/');
      }
      throw err;
    }
  }

  lstat(path: string): VfsStat {
    const r = this.resolveAcrossMounts(path, false);
    try {
      return r.vfs.lstat(r.innerPath);
    } catch (err) {
      if (err instanceof VfsError && err.code === 'ENOENT' && this.isVirtualMountAncestor(r.resolvedPath)) {
        return this.rootMount().stat('/');
      }
      throw err;
    }
  }

  exists(path: string): boolean {
    try {
      const r = this.resolveAcrossMounts(path, true);
      if (this.isVirtualMountAncestor(r.resolvedPath)) return true;
      return r.vfs.exists(r.innerPath);
    } catch {
      return false;
    }
  }

  unlink(path: string): void {
    const r = this.resolveAcrossMounts(path, false);
    r.vfs.unlink(r.innerPath);
  }

  rm(path: string, opts?: RmOptions): void {
    const norm = normalizePath(path);
    if (this.mounts.some((m) => m.mountPoint === norm)) {
      throw new VfsError('EACCES', 'cannot remove active mount point', { path, syscall: 'rm' });
    }
    const r = this.resolveAcrossMounts(norm, false);
    r.vfs.rm(r.innerPath, opts);
  }

  rename(oldPath: string, newPath: string): void {
    const src = this.resolveAcrossMounts(oldPath, false);
    const dst = this.resolveAcrossMounts(newPath, false);
    if (src.vfs === dst.vfs) {
      src.vfs.rename(src.innerPath, dst.innerPath);
      return;
    }
    const st = src.vfs.lstat(src.innerPath);
    if (st.type === 'dir') {
      throw new VfsError('EINVAL', 'cannot rename directory across different mounts', {
        path: oldPath,
        syscall: 'rename',
      });
    }
    if (st.type === 'symlink') {
      dst.vfs.symlink(src.vfs.readlink(src.innerPath), dst.innerPath);
      src.vfs.unlink(src.innerPath);
      return;
    }
    const bytes = src.vfs.readFile(src.innerPath);
    dst.vfs.writeFile(dst.innerPath, bytes, { mode: st.mode });
    src.vfs.unlink(src.innerPath);
  }

  copyFile(srcPath: string, dstPath: string): void {
    const src = this.resolveAcrossMounts(srcPath, true);
    const dst = this.resolveAcrossMounts(dstPath, true);
    if (src.vfs === dst.vfs) {
      src.vfs.copyFile(src.innerPath, dst.innerPath);
      return;
    }
    const st = src.vfs.stat(src.innerPath);
    const bytes = src.vfs.readFile(src.innerPath);
    dst.vfs.writeFile(dst.innerPath, bytes, { mode: st.mode });
  }

  chmod(path: string, mode: number): void {
    const r = this.resolveAcrossMounts(path, true);
    r.vfs.chmod(r.innerPath, mode);
  }

  utimes(path: string, atimeMs: number, mtimeMs: number): void {
    const r = this.resolveAcrossMounts(path, true);
    r.vfs.utimes(r.innerPath, atimeMs, mtimeMs);
  }

  symlink(target: string, linkPath: string): void {
    const r = this.resolveAcrossMounts(linkPath, false);
    r.vfs.symlink(target, r.innerPath);
  }

  readlink(path: string): string {
    const r = this.resolveAcrossMounts(path, false);
    return r.vfs.readlink(r.innerPath);
  }

  realpath(path: string): string {
    const r = this.resolveAcrossMounts(path, true);
    // Ensure target exists
    r.vfs.stat(r.innerPath);
    return r.resolvedPath;
  }

  link(existingPath: string, newPath: string): void {
    const src = this.resolveAcrossMounts(existingPath, false);
    const dst = this.resolveAcrossMounts(newPath, false);
    if (src.vfs !== dst.vfs) {
      throw new VfsError('EINVAL', 'cannot create hard link across different mounts', {
        path: newPath,
        syscall: 'link',
      });
    }
    src.vfs.link(src.innerPath, dst.innerPath);
  }

  // ==================== Composite Multi-Mount Snapshots / Diff / Rollback ====================

  transaction<T>(fn: () => T): T {
    return this.rootMount().transaction(fn);
  }

  snapshot(name?: string): SnapshotInfo {
    const id = randomUUID();
    const childSnapshots = new Map<string, string>();
    let totalNodes = 0;

    for (const entry of this.mounts) {
      if (entry.virtualMount) continue;
      const childSnap = entry.vfs.snapshot(name);
      childSnapshots.set(entry.mountPoint, childSnap.id);
      totalNodes += childSnap.nodeCount;
    }

    const info: SnapshotInfo = {
      id,
      name: name ?? null,
      rev: this.getRev(),
      createdAt: Date.now(),
      nodeCount: totalNodes,
    };
    this.snapshots.set(id, { info, childSnapshots });
    return info;
  }

  listSnapshots(): SnapshotInfo[] {
    return Array.from(this.snapshots.values()).map((s) => s.info);
  }

  rollback(snapshotId: string): void {
    const snap = this.snapshots.get(snapshotId);
    if (!snap) {
      throw new VfsError('ENOENT', `composite snapshot not found: ${snapshotId}`, { syscall: 'rollback' });
    }
    for (const entry of this.mounts) {
      if (entry.virtualMount) continue;
      const childId = snap.childSnapshots.get(entry.mountPoint);
      if (childId) {
        entry.vfs.rollback(childId);
      }
    }
  }

  diff(fromSnapshotId: string, toSnapshotId?: string): DiffEntry[] {
    const fromSnap = this.snapshots.get(fromSnapshotId);
    if (!fromSnap) {
      throw new VfsError('ENOENT', `composite snapshot not found: ${fromSnapshotId}`, { syscall: 'diff' });
    }
    const toSnap = toSnapshotId ? this.snapshots.get(toSnapshotId) : undefined;
    if (toSnapshotId && !toSnap) {
      throw new VfsError('ENOENT', `composite snapshot not found: ${toSnapshotId}`, { syscall: 'diff' });
    }

    const combined: DiffEntry[] = [];
    for (const entry of this.mounts) {
      // Snapshot diffs cover sandbox + workspace mounts only; exclude virtual mounts
      // (e.g. `/usr/bin`) and `/host` mounts so host trees (e.g. `/host/mnt/c`) and
      // `/host/...` workspace aliases are never scanned or duplicated in diff output.
      if (entry.virtualMount || isHostNamespacePath(entry.mountPoint)) continue;
      const fromChild = fromSnap.childSnapshots.get(entry.mountPoint);
      if (!fromChild) continue;
      const toChild = toSnap?.childSnapshots.get(entry.mountPoint);
      const childDiffs = entry.vfs.diff(fromChild, toChild);
      for (const d of childDiffs) {
        const fullPath = entry.mountPoint === '/' ? d.path : joinPath(entry.mountPoint, d.path);
        combined.push({ ...d, path: fullPath });
      }
    }
    return combined.sort((a, b) => a.path.localeCompare(b.path));
  }

  deleteSnapshot(snapshotId: string): void {
    const snap = this.snapshots.get(snapshotId);
    if (!snap) {
      throw new VfsError('ENOENT', `composite snapshot not found: ${snapshotId}`, { syscall: 'deleteSnapshot' });
    }
    for (const entry of this.mounts) {
      const childId = snap.childSnapshots.get(entry.mountPoint);
      if (childId) {
        try {
          entry.vfs.deleteSnapshot(childId);
        } catch {
          // ignore if already deleted
        }
      }
    }
    this.snapshots.delete(snapshotId);
  }

  getRev(): number {
    return this.mounts.reduce((acc, m) => (m.virtualMount ? acc : acc + m.vfs.getRev()), 0);
  }

  getChangesSince(rev: number): VfsChange[] {
    return this.rootMount().getChangesSince(rev);
  }

  gc(): GcResult {
    let removedBlobs = 0;
    let freedBytes = 0;
    const seen = new Set<Vfs>();
    for (const m of this.mounts) {
      if (m.virtualMount) continue;
      if (seen.has(m.vfs)) continue;
      seen.add(m.vfs);
      const res = m.vfs.gc();
      removedBlobs += res.removedBlobs;
      freedBytes += res.freedBytes;
    }
    return { removedBlobs, freedBytes };
  }

  close(): void {
    const seen = new Set<Vfs>();
    for (const m of this.mounts) {
      if (m.virtualMount) continue;
      if (seen.has(m.vfs)) continue;
      seen.add(m.vfs);
      m.vfs.close();
    }
  }

  [Symbol.dispose](): void {
    this.close();
  }
}

export { dirname };
