import { createHash, randomUUID } from 'node:crypto';
import { VfsError } from './errors.js';
import { basename, dirname, joinPath, normalizePath, resolveSymlinkTarget, splitPath } from './path.js';
import type {
  DiffEntry,
  FileType,
  GcResult,
  InodeVfs,
  MkdirOptions,
  RmOptions,
  SnapshotInfo,
  VfsChange,
  VfsChangeOp,
  VfsDirent,
  VfsStat,
  WriteFileOptions,
} from './types.js';

const MAX_SYMLINK_DEPTH = 40;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

interface MemNode {
  ino: number;
  type: FileType;
  mode: number;
  uid: number;
  gid: number;
  nlink: number;
  atimeMs: number;
  mtimeMs: number;
  ctimeMs: number;
  rev: number;
  data: Uint8Array;
  target: string | null;
  children: Map<string, number>;
}

interface MemSnapRecord {
  type: FileType;
  mode: number;
  size: number;
  hash: string | null;
  target: string | null;
  data?: Uint8Array;
  mtimeMs: number;
}

interface MemSnapshot {
  info: SnapshotInfo;
  tree: Record<string, MemSnapRecord>;
}

function sha256(data: Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

function toBytes(data: Uint8Array | string): Uint8Array {
  return typeof data === 'string' ? textEncoder.encode(data) : new Uint8Array(data);
}

/**
 * Pure in-memory reference VFS implementation.
 * Useful as a baseline for unit tests and performance benchmarks against SqliteVfs.
 */
export class MemoryVfs implements InodeVfs {
  private nextIno = 2;
  private rev = 0;
  private nodes = new Map<number, MemNode>();
  private openInodeRefs = new Map<number, number>();
  private changes: VfsChange[] = [];
  private snapshots = new Map<string, MemSnapshot>();

  constructor() {
    const now = Date.now();
    this.nodes.set(1, {
      ino: 1,
      type: 'dir',
      mode: 0o755,
      uid: 0,
      gid: 0,
      nlink: 2,
      atimeMs: now,
      mtimeMs: now,
      ctimeMs: now,
      rev: 0,
      data: new Uint8Array(0),
      target: null,
      children: new Map(),
    });
  }

  private bumpRev(path: string, op: VfsChangeOp, type: FileType, now = Date.now()): number {
    this.rev++;
    this.changes.push({ rev: this.rev, path, op, type, mtimeMs: now });
    return this.rev;
  }

  private resolveNode(input: string, followLast: boolean, depth = 0): { node: MemNode; canonicalPath: string } {
    if (depth > MAX_SYMLINK_DEPTH) {
      throw new VfsError('ELOOP', 'too many levels of symbolic links', { path: input });
    }
    const norm = normalizePath(input);
    if (norm === '/') return { node: this.nodes.get(1)!, canonicalPath: '/' };

    const parts = splitPath(norm);
    let cur = this.nodes.get(1)!;
    let curPath = '/';

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i]!;
      const isLast = i === parts.length - 1;
      if (cur.type !== 'dir') throw new VfsError('ENOTDIR', 'not a directory', { path: curPath });
      const childIno = cur.children.get(part);
      if (childIno === undefined) throw new VfsError('ENOENT', 'no such file or directory', { path: input });
      const child = this.nodes.get(childIno)!;
      const nextPath = curPath === '/' ? `/${part}` : `${curPath}/${part}`;

      if (child.type === 'symlink' && (!isLast || followLast)) {
        const resolved = resolveSymlinkTarget(nextPath, child.target ?? '');
        const remaining = parts.slice(i + 1);
        const nextInput = remaining.length > 0 ? joinPath(resolved, ...remaining) : resolved;
        return this.resolveNode(nextInput, followLast, depth + 1);
      }

      cur = child;
      curPath = nextPath;
    }

    return { node: cur, canonicalPath: curPath };
  }

  private resolveParent(input: string): { parent: MemNode; name: string; canonicalPath: string } {
    const norm = normalizePath(input);
    if (norm === '/') throw new VfsError('EINVAL', 'cannot resolve parent of root', { path: '/' });
    const { node: parent, canonicalPath: pPath } = this.resolveNode(dirname(norm), true);
    if (parent.type !== 'dir') throw new VfsError('ENOTDIR', 'not a directory', { path: dirname(norm) });
    const name = basename(norm);
    return { parent, name, canonicalPath: pPath === '/' ? `/${name}` : `${pPath}/${name}` };
  }

  private toStat(n: MemNode): VfsStat {
    return {
      ino: n.ino,
      type: n.type,
      mode: n.mode,
      size: n.type === 'symlink' ? Buffer.byteLength(n.target ?? '') : n.data.byteLength,
      uid: n.uid,
      gid: n.gid,
      nlink: n.nlink,
      atimeMs: n.atimeMs,
      mtimeMs: n.mtimeMs,
      ctimeMs: n.ctimeMs,
      rev: n.rev,
    };
  }

  openInode(path: string, followLast = true): number {
    const { node } = this.resolveNode(path, followLast);
    this.openInodeRefs.set(node.ino, (this.openInodeRefs.get(node.ino) ?? 0) + 1);
    return node.ino;
  }

  closeInode(ino: number): void {
    const cur = this.openInodeRefs.get(ino) ?? 0;
    if (cur <= 1) {
      this.openInodeRefs.delete(ino);
      const node = this.nodes.get(ino);
      if (node && node.nlink <= 0) {
        this.nodes.delete(ino);
      }
    } else {
      this.openInodeRefs.set(ino, cur - 1);
    }
  }

  statInode(ino: number): VfsStat {
    const node = this.nodes.get(ino);
    if (!node) throw new VfsError('ENOENT', `invalid inode: ${ino}`);
    return this.toStat(node);
  }

  readdirInode(ino: number): VfsDirent[] {
    const node = this.nodes.get(ino);
    if (!node) throw new VfsError('ENOENT', `invalid inode: ${ino}`);
    if (node.type !== 'dir') throw new VfsError('ENOTDIR', 'not a directory');
    return Array.from(node.children.entries())
      .map(([name, childIno]) => ({ name, ino: childIno, type: this.nodes.get(childIno)!.type }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  readInodeAt(ino: number, offset: number, length: number): Uint8Array {
    if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 0) {
      throw new VfsError('EINVAL', 'invalid offset/length');
    }
    const node = this.nodes.get(ino);
    if (!node) throw new VfsError('ENOENT', `invalid inode: ${ino}`);
    if (node.type === 'dir') throw new VfsError('EISDIR', 'illegal operation on a directory');
    if (offset >= node.data.byteLength || length === 0) return new Uint8Array(0);
    return new Uint8Array(node.data.subarray(offset, Math.min(node.data.byteLength, offset + length)));
  }

  writeInodeAt(ino: number, offset: number, data: Uint8Array): number {
    if (!Number.isSafeInteger(offset) || offset < 0) throw new VfsError('EINVAL', 'invalid offset');
    const node = this.nodes.get(ino);
    if (!node) throw new VfsError('ENOENT', `invalid inode: ${ino}`);
    if (node.type === 'dir') throw new VfsError('EISDIR', 'illegal operation on a directory');
    const nextSize = Math.max(node.data.byteLength, offset + data.byteLength);
    const buf = new Uint8Array(nextSize);
    buf.set(node.data, 0);
    buf.set(data, offset);
    node.data = buf;
    const now = Date.now();
    node.mtimeMs = now;
    node.ctimeMs = now;
    node.rev = this.bumpRev(`<ino:${ino}>`, 'modify', 'file', now);
    return data.byteLength;
  }

  appendInode(ino: number, data: Uint8Array): number {
    const st = this.statInode(ino);
    if (st.type === 'dir') throw new VfsError('EISDIR', 'illegal operation on a directory');
    return this.writeInodeAt(ino, st.size, data);
  }

  truncateInode(ino: number, length = 0): void {
    if (!Number.isSafeInteger(length) || length < 0) throw new VfsError('EINVAL', 'invalid length');
    const node = this.nodes.get(ino);
    if (!node) throw new VfsError('ENOENT', `invalid inode: ${ino}`);
    if (node.type === 'dir') throw new VfsError('EISDIR', 'illegal operation on a directory');
    const buf = new Uint8Array(length);
    buf.set(node.data.subarray(0, Math.min(length, node.data.byteLength)), 0);
    node.data = buf;
    const now = Date.now();
    node.mtimeMs = now;
    node.ctimeMs = now;
    node.rev = this.bumpRev(`<ino:${ino}>`, 'modify', 'file', now);
  }

  readFile(path: string): Uint8Array {
    const { node } = this.resolveNode(path, true);
    if (node.type === 'dir') throw new VfsError('EISDIR', 'illegal operation on a directory', { path });
    return new Uint8Array(node.data);
  }

  readTextFile(path: string): string {
    return textDecoder.decode(this.readFile(path));
  }

  writeFile(path: string, data: Uint8Array | string, opts: WriteFileOptions = {}): void {
    const bytes = toBytes(data);
    const norm = normalizePath(path);
    if (norm === '/') throw new VfsError('EISDIR', 'cannot write to root', { path });
    if (opts.recursive) {
      const p = dirname(norm);
      if (p !== '/') this.mkdir(p, { recursive: true });
    }
    const { parent, name, canonicalPath } = this.resolveParent(norm);
    const existingIno = parent.children.get(name);
    const now = Date.now();

    if (existingIno !== undefined) {
      const existing = this.nodes.get(existingIno)!;
      if (existing.type === 'symlink') {
        this.writeFile(resolveSymlinkTarget(canonicalPath, existing.target ?? ''), bytes, opts);
        return;
      }
      if (existing.type === 'dir') throw new VfsError('EISDIR', 'illegal operation on a directory', { path });
      existing.data = bytes;
      if (opts.mode !== undefined) existing.mode = opts.mode;
      existing.mtimeMs = now;
      existing.ctimeMs = now;
      existing.rev = this.bumpRev(canonicalPath, 'modify', 'file', now);
      return;
    }

    const rev = this.bumpRev(canonicalPath, 'create', 'file', now);
    const ino = this.nextIno++;
    this.nodes.set(ino, {
      ino,
      type: 'file',
      mode: opts.mode ?? 0o644,
      uid: 0,
      gid: 0,
      nlink: 1,
      atimeMs: now,
      mtimeMs: now,
      ctimeMs: now,
      rev,
      data: bytes,
      target: null,
      children: new Map(),
    });
    parent.children.set(name, ino);
  }

  appendFile(path: string, data: Uint8Array | string): void {
    const bytes = toBytes(data);
    if (!this.exists(path)) {
      this.writeFile(path, bytes);
      return;
    }
    const st = this.stat(path);
    this.writeAt(path, st.size, bytes);
  }

  readAt(path: string, offset: number, length: number): Uint8Array {
    const full = this.readFile(path);
    if (offset < 0 || length < 0) throw new VfsError('EINVAL', 'invalid offset/length', { path });
    if (offset >= full.byteLength || length === 0) return new Uint8Array(0);
    return new Uint8Array(full.subarray(offset, Math.min(full.byteLength, offset + length)));
  }

  writeAt(path: string, offset: number, data: Uint8Array): number {
    if (offset < 0) throw new VfsError('EINVAL', 'invalid offset', { path });
    const { node, canonicalPath } = this.resolveNode(path, true);
    if (node.type === 'dir') throw new VfsError('EISDIR', 'illegal operation on a directory', { path });
    const nextSize = Math.max(node.data.byteLength, offset + data.byteLength);
    const buf = new Uint8Array(nextSize);
    buf.set(node.data, 0);
    buf.set(data, offset);
    node.data = buf;
    const now = Date.now();
    node.mtimeMs = now;
    node.ctimeMs = now;
    node.rev = this.bumpRev(canonicalPath, 'modify', 'file', now);
    return data.byteLength;
  }

  truncate(path: string, length = 0): void {
    if (length < 0) throw new VfsError('EINVAL', 'invalid length', { path });
    const { node, canonicalPath } = this.resolveNode(path, true);
    if (node.type === 'dir') throw new VfsError('EISDIR', 'illegal operation on a directory', { path });
    const buf = new Uint8Array(length);
    buf.set(node.data.subarray(0, Math.min(length, node.data.byteLength)), 0);
    node.data = buf;
    const now = Date.now();
    node.mtimeMs = now;
    node.ctimeMs = now;
    node.rev = this.bumpRev(canonicalPath, 'modify', 'file', now);
  }

  mkdir(path: string, opts: MkdirOptions = {}): void {
    const norm = normalizePath(path);
    if (norm === '/') {
      if (opts.recursive) return;
      throw new VfsError('EEXIST', 'file already exists', { path: '/' });
    }
    if (opts.recursive) {
      let acc = '';
      for (const part of splitPath(norm)) {
        acc += `/${part}`;
        if (this.exists(acc)) {
          if (this.stat(acc).type !== 'dir') throw new VfsError('EEXIST', 'non-directory exists', { path: acc });
          continue;
        }
        this.mkdirSingle(acc, opts.mode ?? 0o755);
      }
      return;
    }
    this.mkdirSingle(norm, opts.mode ?? 0o755);
  }

  private mkdirSingle(norm: string, mode: number): void {
    const { parent, name, canonicalPath } = this.resolveParent(norm);
    if (parent.children.has(name)) throw new VfsError('EEXIST', 'file already exists', { path: norm });
    const now = Date.now();
    const rev = this.bumpRev(canonicalPath, 'create', 'dir', now);
    const ino = this.nextIno++;
    this.nodes.set(ino, {
      ino,
      type: 'dir',
      mode,
      uid: 0,
      gid: 0,
      nlink: 2,
      atimeMs: now,
      mtimeMs: now,
      ctimeMs: now,
      rev,
      data: new Uint8Array(0),
      target: null,
      children: new Map(),
    });
    parent.children.set(name, ino);
    parent.nlink++;
  }

  readdir(path: string): VfsDirent[] {
    const { node } = this.resolveNode(path, true);
    if (node.type !== 'dir') throw new VfsError('ENOTDIR', 'not a directory', { path });
    return Array.from(node.children.entries())
      .map(([name, ino]) => ({ name, ino, type: this.nodes.get(ino)!.type }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  rmdir(path: string, opts?: { recursive?: boolean }): void {
    const norm = normalizePath(path);
    if (norm === '/') throw new VfsError('EINVAL', 'cannot remove root', { path: '/' });
    const { node } = this.resolveNode(norm, false);
    if (node.type !== 'dir') throw new VfsError('ENOTDIR', 'not a directory', { path });
    if (opts?.recursive) {
      this.rm(norm, { recursive: true });
      return;
    }
    if (node.children.size > 0) throw new VfsError('ENOTEMPTY', 'directory not empty', { path });
    const { parent, name, canonicalPath } = this.resolveParent(norm);
    parent.children.delete(name);
    this.nodes.delete(node.ino);
    this.bumpRev(canonicalPath, 'delete', 'dir');
  }

  stat(path: string): VfsStat {
    return this.toStat(this.resolveNode(path, true).node);
  }

  lstat(path: string): VfsStat {
    return this.toStat(this.resolveNode(path, false).node);
  }

  exists(path: string): boolean {
    try {
      this.resolveNode(path, true);
      return true;
    } catch {
      return false;
    }
  }

  unlink(path: string): void {
    const norm = normalizePath(path);
    if (norm === '/') throw new VfsError('EISDIR', 'cannot unlink root', { path: '/' });
    const { parent, name, canonicalPath } = this.resolveParent(norm);
    const ino = parent.children.get(name);
    if (ino === undefined) throw new VfsError('ENOENT', 'no such file', { path });
    const node = this.nodes.get(ino)!;
    if (node.type === 'dir') throw new VfsError('EISDIR', 'cannot unlink directory', { path });
    parent.children.delete(name);
    node.nlink = Math.max(0, node.nlink - 1);
    if (node.nlink <= 0 && (this.openInodeRefs.get(ino) ?? 0) <= 0) {
      this.nodes.delete(ino);
    }
    this.bumpRev(canonicalPath, 'delete', node.type);
  }

  rm(path: string, opts: RmOptions = {}): void {
    const norm = normalizePath(path);
    if (norm === '/') throw new VfsError('EINVAL', 'cannot remove root', { path: '/' });
    let node: MemNode;
    try {
      node = this.resolveNode(norm, false).node;
    } catch (err) {
      if (opts.force && err instanceof VfsError && err.code === 'ENOENT') return;
      throw err;
    }
    if (node.type !== 'dir') {
      this.unlink(norm);
      return;
    }
    if (!opts.recursive) throw new VfsError('EISDIR', 'is a directory', { path });
    // Iterative post-order removal to prevent stack overflow on deep trees
    const stack: Array<{ p: string; visited: boolean }> = [{ p: norm, visited: false }];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      if (cur.visited) {
        this.rmdir(cur.p);
        continue;
      }
      stack.push({ p: cur.p, visited: true });
      for (const entry of this.readdir(cur.p)) {
        const child = joinPath(cur.p, entry.name);
        if (entry.type === 'dir') stack.push({ p: child, visited: false });
        else this.unlink(child);
      }
    }
  }

  rename(oldPath: string, newPath: string): void {
    const srcNorm = normalizePath(oldPath);
    const dstNorm = normalizePath(newPath);
    if (srcNorm === '/' || dstNorm === '/') throw new VfsError('EINVAL', 'cannot rename root');
    if (srcNorm === dstNorm) {
      this.resolveNode(srcNorm, false);
      return;
    }
    const { parent: srcP, name: srcN, canonicalPath: srcCanonical } = this.resolveParent(srcNorm);
    const ino = srcP.children.get(srcN);
    if (ino === undefined) throw new VfsError('ENOENT', 'no such file', { path: oldPath });
    const srcNode = this.nodes.get(ino)!;
    const { parent: dstP, name: dstN, canonicalPath: dstCanonical } = this.resolveParent(dstNorm);

    if (srcNode.type === 'dir' && (dstCanonical === srcCanonical || dstCanonical.startsWith(`${srcCanonical}/`))) {
      throw new VfsError('EINVAL', 'cannot move directory into itself', { path: newPath });
    }

    const existing = dstP.children.get(dstN);
    if (existing !== undefined && existing !== ino) {
      const existingNode = this.nodes.get(existing)!;
      if (existingNode.type === 'dir') {
        if (srcNode.type !== 'dir') {
          throw new VfsError('EISDIR', 'cannot overwrite directory with non-directory', { path: newPath });
        }
        if (existingNode.children.size > 0) {
          throw new VfsError('ENOTEMPTY', 'target directory not empty', { path: newPath });
        }
      } else if (srcNode.type === 'dir') {
        throw new VfsError('ENOTDIR', 'cannot overwrite non-directory with directory', { path: newPath });
      }
      dstP.children.delete(dstN);
      existingNode.nlink = Math.max(0, existingNode.nlink - 1);
      if (existingNode.nlink <= 0 && (this.openInodeRefs.get(existing) ?? 0) <= 0) {
        this.nodes.delete(existing);
      }
    }
    srcP.children.delete(srcN);
    dstP.children.set(dstN, ino);
    this.bumpRev(dstCanonical, 'rename', srcNode.type);
  }

  copyFile(src: string, dst: string): void {
    const data = this.readFile(src);
    const st = this.stat(src);
    this.writeFile(dst, data, { mode: st.mode });
  }

  chmod(path: string, mode: number): void {
    const { node, canonicalPath } = this.resolveNode(path, true);
    node.mode = mode & 0o7777;
    node.rev = this.bumpRev(canonicalPath, 'chmod', node.type);
  }

  utimes(path: string, atimeMs: number, mtimeMs: number): void {
    const { node } = this.resolveNode(path, true);
    node.atimeMs = Math.floor(atimeMs);
    node.mtimeMs = Math.floor(mtimeMs);
  }

  symlink(target: string, linkPath: string): void {
    const { parent, name, canonicalPath } = this.resolveParent(linkPath);
    if (parent.children.has(name)) throw new VfsError('EEXIST', 'file already exists', { path: linkPath });
    const now = Date.now();
    const rev = this.bumpRev(canonicalPath, 'create', 'symlink', now);
    const ino = this.nextIno++;
    this.nodes.set(ino, {
      ino,
      type: 'symlink',
      mode: 0o777,
      uid: 0,
      gid: 0,
      nlink: 1,
      atimeMs: now,
      mtimeMs: now,
      ctimeMs: now,
      rev,
      data: new Uint8Array(0),
      target,
      children: new Map(),
    });
    parent.children.set(name, ino);
  }

  readlink(path: string): string {
    const { node } = this.resolveNode(path, false);
    if (node.type !== 'symlink') throw new VfsError('EINVAL', 'not a symlink', { path });
    return node.target ?? '';
  }

  realpath(path: string): string {
    return this.resolveNode(path, true).canonicalPath;
  }

  link(existingPath: string, newPath: string): void {
    const { node } = this.resolveNode(existingPath, false);
    if (node.type === 'dir') throw new VfsError('EACCES', 'cannot hardlink directory', { path: existingPath });
    const { parent, name, canonicalPath } = this.resolveParent(newPath);
    if (parent.children.has(name)) throw new VfsError('EEXIST', 'file already exists', { path: newPath });
    parent.children.set(name, node.ino);
    node.nlink++;
    this.bumpRev(canonicalPath, 'create', node.type);
  }

  transaction<T>(fn: () => T): T {
    return fn();
  }

  private captureTree(): Record<string, MemSnapRecord> {
    const tree: Record<string, MemSnapRecord> = {};
    const queue: Array<{ dirIno: number; dirPath: string }> = [{ dirIno: 1, dirPath: '/' }];
    while (queue.length > 0) {
      const { dirIno, dirPath } = queue.shift()!;
      const dir = this.nodes.get(dirIno)!;
      for (const [name, childIno] of dir.children.entries()) {
        const child = this.nodes.get(childIno)!;
        const p = dirPath === '/' ? `/${name}` : `${dirPath}/${name}`;
        tree[p] = {
          type: child.type,
          mode: child.mode,
          size: child.data.byteLength,
          hash:
            child.type === 'file'
              ? sha256(child.data)
              : child.type === 'symlink'
                ? `symlink:${child.target ?? ''}`
                : null,
          target: child.target,
          data: child.type === 'file' ? new Uint8Array(child.data) : undefined,
          mtimeMs: child.mtimeMs,
        };
        if (child.type === 'dir') queue.push({ dirIno: childIno, dirPath: p });
      }
    }
    return tree;
  }

  snapshot(name?: string): SnapshotInfo {
    const id = randomUUID();
    const tree = this.captureTree();
    const info: SnapshotInfo = {
      id,
      name: name ?? null,
      rev: this.rev,
      createdAt: Date.now(),
      nodeCount: Object.keys(tree).length,
    };
    this.snapshots.set(id, { info, tree });
    return info;
  }

  listSnapshots(): SnapshotInfo[] {
    return Array.from(this.snapshots.values()).map((s) => s.info);
  }

  rollback(snapshotId: string): void {
    const snap = this.snapshots.get(snapshotId);
    if (!snap) throw new VfsError('ENOENT', `snapshot not found: ${snapshotId}`);
    const root = this.nodes.get(1)!;
    root.children.clear();
    this.nodes.clear();
    this.nodes.set(1, root);

    const sorted = Object.keys(snap.tree).sort((a, b) => a.split('/').length - b.split('/').length);
    for (const p of sorted) {
      const rec = snap.tree[p]!;
      if (rec.type === 'dir') this.mkdir(p, { mode: rec.mode });
      else if (rec.type === 'symlink') this.symlink(rec.target ?? '', p);
      else this.writeFile(p, rec.data ?? new Uint8Array(0), { mode: rec.mode });
    }
  }

  diff(fromSnapshotId: string, toSnapshotId?: string): DiffEntry[] {
    const fromSnap = this.snapshots.get(fromSnapshotId);
    if (!fromSnap) throw new VfsError('ENOENT', `snapshot not found: ${fromSnapshotId}`);
    const toTree = toSnapshotId ? this.snapshots.get(toSnapshotId)?.tree : this.captureTree();
    if (!toTree) throw new VfsError('ENOENT', `snapshot not found: ${toSnapshotId}`);

    const all = new Set([...Object.keys(fromSnap.tree), ...Object.keys(toTree)]);
    const out: DiffEntry[] = [];
    for (const p of Array.from(all).sort()) {
      const a = fromSnap.tree[p];
      const b = toTree[p];
      if (!a && b) out.push({ path: p, kind: 'added', type: b.type, newSize: b.size, newHash: b.hash });
      else if (a && !b) out.push({ path: p, kind: 'deleted', type: a.type, oldSize: a.size, oldHash: a.hash });
      else if (a && b && (a.type !== b.type || a.hash !== b.hash || a.mode !== b.mode)) {
        out.push({
          path: p,
          kind: 'modified',
          type: b.type,
          oldSize: a.size,
          newSize: b.size,
          oldHash: a.hash,
          newHash: b.hash,
        });
      }
    }
    return out;
  }

  deleteSnapshot(snapshotId: string): void {
    if (!this.snapshots.delete(snapshotId)) {
      throw new VfsError('ENOENT', `snapshot not found: ${snapshotId}`);
    }
  }

  getRev(): number {
    return this.rev;
  }

  getChangesSince(rev: number): VfsChange[] {
    return this.changes.filter((c) => c.rev > rev);
  }

  gc(): GcResult {
    return { removedBlobs: 0, freedBytes: 0 };
  }

  close(): void {
    // no-op
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
