import {
  VfsError,
  dirname,
  isInodeVfs,
  isSubpathOrEqual,
  joinPath,
  normalizePath,
  resolveSymlinkTarget,
  splitPath,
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
} from '@nanocell/vfs';
import type { AuditSink } from './audit.js';

const MAX_SYMLINK_DEPTH = 40;

export type FsAccessLevel = 'rw' | 'ro' | 'list' | 'deny';

export interface FsPolicyRule {
  prefix: string;
  access: FsAccessLevel;
}

export interface PolicyVfsOptions {
  /** Path-prefix rules evaluated by longest-prefix match. */
  rules: FsPolicyRule[];
  /** Default access level when no rule matches. Default: `'rw'`. */
  defaultAccess?: FsAccessLevel;
  /** Optional audit sink notified whenever an operation is denied. */
  onAudit?: AuditSink;
}

/**
 * Hardened capability-enforcing VFS wrapper implementing longest-prefix `rw` / `ro` / `deny` rules.
 *
 * Security invariants:
 * - Resolves intermediate AND final symlinks (including dangling symlink targets for writes!)
 *   and enforces access checks on BOTH the lexical path and the final resolved real path.
 * - Hides `deny` entries from `readdir()` and `exists()`.
 * - Preserves InodeVfs open-unlink semantics while binding write permissions to opened inodes.
 */
export class PolicyVfs implements InodeVfs {
  private readonly inner: Vfs;
  private readonly rules: FsPolicyRule[];
  private readonly defaultAccess: FsAccessLevel;
  private readonly onAudit?: AuditSink;
  private readonly inodeAccess = new Map<
    number,
    { path: string; readable: boolean; writable: boolean; refCount: number }
  >();

  constructor(inner: Vfs, opts: PolicyVfsOptions) {
    this.inner = inner;
    this.defaultAccess = opts.defaultAccess ?? 'rw';
    this.onAudit = opts.onAudit;
    this.rules = opts.rules
      .map((r) => ({ prefix: normalizePath(r.prefix), access: r.access }))
      .sort((a, b) => b.prefix.length - a.prefix.length);
  }

  resolveAccess(inputPath: string): FsAccessLevel {
    const norm = normalizePath(inputPath);
    for (const rule of this.rules) {
      if (isSubpathOrEqual(norm, rule.prefix)) {
        return rule.access;
      }
    }
    return this.defaultAccess;
  }

  /**
   * Returns the access level ONLY if an explicit rule matches `inputPath`
   * (ignoring `defaultAccess`), used for virtual devices under `/dev/*`.
   */
  resolveExplicitAccess(inputPath: string): FsAccessLevel | undefined {
    const norm = normalizePath(inputPath);
    for (const rule of this.rules) {
      if (isSubpathOrEqual(norm, rule.prefix)) {
        return rule.access;
      }
    }
    return undefined;
  }

  /**
   * Resolve symlinks step-by-step even when the final target does not yet exist
   * (preventing dangling-symlink write escapes, intermediate `deny` hop traversal,
   * and `ENOTDIR` existence oracles into `deny` paths).
   */
  private resolveEffectivePath(
    inputPath: string,
    followLast: boolean,
    depth = 0,
    op = 'resolve'
  ): string {
    if (depth > MAX_SYMLINK_DEPTH) {
      throw new VfsError('ELOOP', 'too many levels of symbolic links', { path: inputPath });
    }
    const norm = normalizePath(inputPath);
    if (depth > 0 && this.resolveAccess(norm) === 'deny') {
      this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: norm, op, reason: 'deny rule' });
      throw new VfsError('EACCES', 'access denied by capability policy', { path: norm, syscall: op });
    }
    if (norm === '/') return '/';

    const parts = splitPath(norm);
    let acc = '';
    for (let i = 0; i < parts.length; i++) {
      const isLast = i === parts.length - 1;
      acc += `/${parts[i]}`;
      try {
        const lst = this.inner.lstat(acc);
        if (lst.type === 'symlink' && (!isLast || followLast)) {
          if (this.resolveAccess(acc) === 'deny') {
            this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: acc, op, reason: 'deny rule' });
            throw new VfsError('EACCES', 'access denied by capability policy', {
              path: acc,
              syscall: op,
            });
          }
          const target = this.inner.readlink(acc);
          const resolvedTarget = resolveSymlinkTarget(acc, target);
          const remaining = parts.slice(i + 1);
          const next = remaining.length > 0 ? joinPath(resolvedTarget, ...remaining) : resolvedTarget;
          return this.resolveEffectivePath(next, followLast, depth + 1, op);
        }
      } catch (err) {
        if (err instanceof VfsError && err.code === 'ENOENT') {
          const remaining = parts.slice(i + 1);
          return remaining.length > 0 ? joinPath(acc, ...remaining) : acc;
        }
        if (err instanceof VfsError && err.code === 'ENOTDIR') {
          const parent = dirname(acc);
          if (this.resolveAccess(acc) === 'deny' || this.resolveAccess(parent) === 'deny') {
            this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: acc, op, reason: 'deny rule' });
            throw new VfsError('EACCES', 'access denied by capability policy', {
              path: acc,
              syscall: op,
            });
          }
        }
        throw err;
      }
    }
    return acc;
  }

  private findRestrictedSubrule(normPrefix: string): FsPolicyRule | undefined {
    for (const rule of this.rules) {
      if (
        rule.access !== 'rw' &&
        rule.prefix !== normPrefix &&
        isSubpathOrEqual(rule.prefix, normPrefix)
      ) {
        return rule;
      }
    }
    return undefined;
  }

  private checkSubtreeWritable(effective: string, op: string): void {
    const rule = this.findRestrictedSubrule(effective);
    if (rule) {
      this.onAudit?.({
        ts: Date.now(),
        kind: 'fs.denied',
        path: rule.prefix,
        op,
        reason: 'restricted subtree rule',
      });
      throw new VfsError('EACCES', 'operation crosses restricted path under capability policy', {
        path: rule.prefix,
        syscall: op,
      });
    }
  }

  private checkMissingAncestorsWritable(effective: string, op: string): void {
    if (effective === '/') return;
    let cur = dirname(effective);
    while (cur !== '/') {
      try {
        this.inner.lstat(cur);
        break;
      } catch (err) {
        if (err instanceof VfsError && err.code === 'ENOENT') {
          this.checkPathWrite(cur, op);
          cur = dirname(cur);
          continue;
        }
        break;
      }
    }
  }

  private checkPathMeta(normPath: string, op: string): void {
    const access = this.resolveAccess(normPath);
    if (access === 'deny') {
      this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: normPath, op, reason: 'deny rule' });
      throw new VfsError('EACCES', 'access denied by capability policy', { path: normPath, syscall: op });
    }
  }

  private checkPathRead(normPath: string, op: string): void {
    const access = this.resolveAccess(normPath);
    if (access === 'deny') {
      this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: normPath, op, reason: 'deny rule' });
      throw new VfsError('EACCES', 'access denied by capability policy', { path: normPath, syscall: op });
    }
    if (access === 'list') {
      this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: normPath, op, reason: 'list-only rule' });
      throw new VfsError('EACCES', 'read access denied under list-only capability policy', {
        path: normPath,
        syscall: op,
      });
    }
  }

  private checkPathWrite(normPath: string, op: string): void {
    const access = this.resolveAccess(normPath);
    if (access === 'deny') {
      this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: normPath, op, reason: 'deny rule' });
      throw new VfsError('EACCES', 'access denied by capability policy', { path: normPath, syscall: op });
    }
    if (access === 'list') {
      this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: normPath, op, reason: 'list-only rule' });
      throw new VfsError('EROFS', 'write access denied under list-only capability policy', {
        path: normPath,
        syscall: op,
      });
    }
    if (access === 'ro') {
      this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: normPath, op, reason: 'read-only rule' });
      throw new VfsError('EROFS', 'read-only path under capability policy', { path: normPath, syscall: op });
    }
  }

  private assertMeta(path: string, op: string, followLast = true): string {
    const lexical = normalizePath(path);
    this.checkPathMeta(lexical, op);
    const effective = this.resolveEffectivePath(lexical, followLast, 0, op);
    if (effective !== lexical) {
      this.checkPathMeta(effective, op);
    }
    return effective;
  }

  private assertRead(path: string, op: string, followLast = true): string {
    const lexical = normalizePath(path);
    this.checkPathRead(lexical, op);
    const effective = this.resolveEffectivePath(lexical, followLast, 0, op);
    if (effective !== lexical) {
      this.checkPathRead(effective, op);
    }
    return effective;
  }

  private assertWrite(path: string, op: string, followLast = true): string {
    const lexical = normalizePath(path);
    this.checkPathWrite(lexical, op);
    const effective = this.resolveEffectivePath(lexical, followLast, 0, op);
    if (effective !== lexical) {
      this.checkPathWrite(effective, op);
    }
    return effective;
  }

  /** Validate read or write access against capability rules without mutating file metadata. */
  assertAccess(path: string, mode: 'read' | 'write', followLast = true): void {
    if (mode === 'write') {
      this.assertWrite(path, 'access', followLast);
    } else {
      this.assertRead(path, 'access', followLast);
    }
  }

  // ==================== InodeVfs ====================

  openInode(path: string, followLast = true): number {
    const effective = this.assertMeta(path, 'openInode', followLast);
    if (!isInodeVfs(this.inner)) {
      throw new VfsError('EINVAL', 'inner VFS does not support inode handles', { path });
    }
    const ino = this.inner.openInode(path, followLast);
    const lexAccess = this.resolveAccess(normalizePath(path));
    const effAccess = this.resolveAccess(effective);
    const readable = (lexAccess === 'rw' || lexAccess === 'ro') && (effAccess === 'rw' || effAccess === 'ro');
    const writable = lexAccess === 'rw' && effAccess === 'rw';
    const existing = this.inodeAccess.get(ino);
    if (existing) {
      existing.refCount += 1;
      existing.readable = existing.readable && readable;
      existing.writable = existing.writable && writable;
    } else {
      this.inodeAccess.set(ino, { path: effective, readable, writable, refCount: 1 });
    }
    return ino;
  }

  closeInode(ino: number): void {
    const existing = this.inodeAccess.get(ino);
    if (existing) {
      if (existing.refCount <= 1) {
        this.inodeAccess.delete(ino);
      } else {
        existing.refCount -= 1;
      }
    }
    if (isInodeVfs(this.inner)) {
      this.inner.closeInode(ino);
    }
  }

  private requireTrackedInode(
    ino: number,
    op: string
  ): { path: string; readable: boolean; writable: boolean; refCount: number } {
    const meta = this.inodeAccess.get(ino);
    if (!meta) {
      throw new VfsError('EBADF', `untracked or closed inode handle: ${ino}`, { syscall: op });
    }
    return meta;
  }

  statInode(ino: number): VfsStat {
    if (!isInodeVfs(this.inner)) throw new VfsError('EINVAL', 'inner VFS does not support inode handles');
    this.requireTrackedInode(ino, 'statInode');
    return this.inner.statInode(ino);
  }

  readInodeAt(ino: number, offset: number, length: number): Uint8Array {
    if (!isInodeVfs(this.inner)) throw new VfsError('EINVAL', 'inner VFS does not support inode handles');
    const meta = this.requireTrackedInode(ino, 'readInodeAt');
    if (!meta.readable) {
      this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: meta.path, op: 'readInodeAt', reason: 'list-only rule' });
      throw new VfsError('EACCES', 'read access denied under list-only capability policy', {
        path: meta.path,
        syscall: 'readInodeAt',
      });
    }
    return this.inner.readInodeAt(ino, offset, length);
  }

  writeInodeAt(ino: number, offset: number, data: Uint8Array): number {
    if (!isInodeVfs(this.inner)) throw new VfsError('EINVAL', 'inner VFS does not support inode handles');
    const meta = this.requireTrackedInode(ino, 'writeInodeAt');
    if (!meta.writable) {
      this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: meta.path, op: 'writeInodeAt', reason: 'read-only inode' });
      throw new VfsError('EROFS', 'read-only path under capability policy', { path: meta.path, syscall: 'writeInodeAt' });
    }
    return this.inner.writeInodeAt(ino, offset, data);
  }

  appendInode(ino: number, data: Uint8Array): number {
    if (!isInodeVfs(this.inner)) throw new VfsError('EINVAL', 'inner VFS does not support inode handles');
    const meta = this.requireTrackedInode(ino, 'appendInode');
    if (!meta.writable) {
      this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: meta.path, op: 'appendInode', reason: 'read-only inode' });
      throw new VfsError('EROFS', 'read-only path under capability policy', { path: meta.path, syscall: 'appendInode' });
    }
    return this.inner.appendInode(ino, data);
  }

  truncateInode(ino: number, length?: number): void {
    if (!isInodeVfs(this.inner)) throw new VfsError('EINVAL', 'inner VFS does not support inode handles');
    const meta = this.requireTrackedInode(ino, 'truncateInode');
    if (!meta.writable) {
      this.onAudit?.({ ts: Date.now(), kind: 'fs.denied', path: meta.path, op: 'truncateInode', reason: 'read-only inode' });
      throw new VfsError('EROFS', 'read-only path under capability policy', { path: meta.path, syscall: 'truncateInode' });
    }
    this.inner.truncateInode(ino, length);
  }

  readdirInode(ino: number): VfsDirent[] {
    if (!isInodeVfs(this.inner)) throw new VfsError('EINVAL', 'inner VFS does not support inode handles');
    const meta = this.requireTrackedInode(ino, 'readdirInode');
    const entries = this.inner.readdirInode(ino);
    return entries.filter((entry) => this.resolveAccess(joinPath(meta.path, entry.name)) !== 'deny');
  }

  // ==================== File / Directory Operations ====================

  readFile(path: string): Uint8Array {
    this.assertRead(path, 'readFile', true);
    return this.inner.readFile(path);
  }

  readTextFile(path: string): string {
    this.assertRead(path, 'readTextFile', true);
    return this.inner.readTextFile(path);
  }

  writeFile(path: string, data: Uint8Array | string, opts?: WriteFileOptions): void {
    const eff = this.assertWrite(path, 'writeFile', true);
    if (opts?.recursive) {
      this.checkMissingAncestorsWritable(eff, 'writeFile');
    }
    this.inner.writeFile(eff, data, opts);
  }

  appendFile(path: string, data: Uint8Array | string): void {
    this.assertWrite(path, 'appendFile', true);
    this.inner.appendFile(path, data);
  }

  truncate(path: string, length?: number): void {
    this.assertWrite(path, 'truncate', true);
    this.inner.truncate(path, length);
  }

  readAt(path: string, offset: number, length: number): Uint8Array {
    this.assertRead(path, 'readAt', true);
    return this.inner.readAt(path, offset, length);
  }

  writeAt(path: string, offset: number, data: Uint8Array): number {
    this.assertWrite(path, 'writeAt', true);
    return this.inner.writeAt(path, offset, data);
  }

  mkdir(path: string, opts?: MkdirOptions): void {
    const eff = this.assertWrite(path, 'mkdir', false);
    if (opts?.recursive) {
      this.checkMissingAncestorsWritable(eff, 'mkdir');
    }
    this.inner.mkdir(eff, opts);
  }

  readdir(path: string): VfsDirent[] {
    const effective = this.assertMeta(path, 'readdir', true);
    return this.inner.readdir(effective).filter((entry) => {
      const child = joinPath(effective, entry.name);
      return this.resolveAccess(child) !== 'deny';
    });
  }

  rmdir(path: string, opts?: { recursive?: boolean }): void {
    const eff = this.assertWrite(path, 'rmdir', false);
    if (opts?.recursive) {
      this.checkSubtreeWritable(eff, 'rmdir');
    }
    this.inner.rmdir(eff, opts);
  }

  stat(path: string): VfsStat {
    this.assertMeta(path, 'stat', true);
    return this.inner.stat(path);
  }

  lstat(path: string): VfsStat {
    this.assertMeta(path, 'lstat', false);
    return this.inner.lstat(path);
  }

  exists(path: string): boolean {
    try {
      const lexical = normalizePath(path);
      if (this.resolveAccess(lexical) === 'deny') return false;
      const effective = this.resolveEffectivePath(lexical, true);
      if (this.resolveAccess(effective) === 'deny') return false;
      return this.inner.exists(path);
    } catch {
      return false;
    }
  }

  unlink(path: string): void {
    this.assertWrite(path, 'unlink', false);
    this.inner.unlink(path);
  }

  rm(path: string, opts?: RmOptions): void {
    const eff = this.assertWrite(path, 'rm', false);
    if (opts?.recursive) {
      this.checkSubtreeWritable(eff, 'rm');
    }
    this.inner.rm(eff, opts);
  }

  rename(oldPath: string, newPath: string): void {
    const oldEff = this.assertWrite(oldPath, 'rename', false);
    const newEff = this.assertWrite(newPath, 'rename', false);
    this.checkSubtreeWritable(oldEff, 'rename');
    this.checkSubtreeWritable(newEff, 'rename');
    this.inner.rename(oldEff, newEff);
  }

  copyFile(src: string, dst: string): void {
    this.assertRead(src, 'copyFile', true);
    this.assertWrite(dst, 'copyFile', true);
    this.inner.copyFile(src, dst);
  }

  chmod(path: string, mode: number): void {
    this.assertWrite(path, 'chmod', true);
    this.inner.chmod(path, mode);
  }

  utimes(path: string, atimeMs: number, mtimeMs: number): void {
    this.assertWrite(path, 'utimes', true);
    this.inner.utimes(path, atimeMs, mtimeMs);
  }

  symlink(target: string, linkPath: string): void {
    this.assertWrite(linkPath, 'symlink', false);
    this.inner.symlink(target, linkPath);
  }

  readlink(path: string): string {
    this.assertMeta(path, 'readlink', false);
    return this.inner.readlink(path);
  }

  realpath(path: string): string {
    this.assertMeta(path, 'realpath', true);
    const resolved = this.inner.realpath(path);
    this.checkPathMeta(resolved, 'realpath');
    return resolved;
  }

  link(existingPath: string, newPath: string): void {
    const existingEff = this.assertWrite(existingPath, 'link', false);
    const newEff = this.assertWrite(newPath, 'link', false);
    this.inner.link(existingEff, newEff);
  }

  transaction<T>(fn: () => T): T {
    return this.inner.transaction(fn);
  }

  snapshot(name?: string): SnapshotInfo {
    return this.inner.snapshot(name);
  }

  listSnapshots(): SnapshotInfo[] {
    return this.inner.listSnapshots();
  }

  rollback(snapshotId: string): void {
    this.inner.rollback(snapshotId);
  }

  diff(fromSnapshotId: string, toSnapshotId?: string): DiffEntry[] {
    return this.inner.diff(fromSnapshotId, toSnapshotId);
  }

  deleteSnapshot(snapshotId: string): void {
    this.inner.deleteSnapshot(snapshotId);
  }

  getRev(): number {
    return this.inner.getRev();
  }

  getChangesSince(rev: number): VfsChange[] {
    return this.inner.getChangesSince(rev);
  }

  gc(): GcResult {
    return this.inner.gc();
  }

  close(): void {
    this.inodeAccess.clear();
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
