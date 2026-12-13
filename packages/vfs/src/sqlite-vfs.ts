import { createHash, randomUUID } from 'node:crypto';
import { NodeSqliteDriver, type SqliteDriver } from './driver.js';
import { VfsError } from './errors.js';
import { basename, dirname, joinPath, normalizePath, resolveSymlinkTarget, splitPath } from './path.js';
import { DEFAULT_CHUNK_SIZE, ROOT_INO, SCHEMA_VERSION, VFS_SCHEMA_SQL } from './schema.js';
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
  VfsQuota,
  VfsStat,
  WriteFileOptions,
} from './types.js';

const MAX_SYMLINK_DEPTH = 40;
const DEFAULT_FILE_MODE = 0o644;
const DEFAULT_DIR_MODE = 0o755;
const DEFAULT_SYMLINK_MODE = 0o777;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export type WhiteoutKind = 'whiteout' | 'opaque';

export interface WhiteoutEntry {
  path: string;
  kind: WhiteoutKind;
  rev: number;
  createdAt: number;
}

export interface SqliteVfsOptions {
  /** Custom SQLite driver; if omitted, creates a `NodeSqliteDriver` using `filename`. */
  driver?: SqliteDriver;
  /** Database file path or `':memory:'` (used when `driver` is omitted). */
  filename?: string;
  /** Chunk size in bytes for CAS splitting. Default: 64 KiB. */
  chunkSize?: number;
  /** Optional resource guardrails for AI agents. */
  quota?: VfsQuota;
}

interface NodeRow {
  ino: number;
  type: FileType;
  mode: number;
  uid: number;
  gid: number;
  size: number;
  nlink: number;
  target: string | null;
  atime_ms: number;
  mtime_ms: number;
  ctime_ms: number;
  rev: number;
}

interface ChunkRow {
  chunk_idx: number;
  hash: string;
  length: number;
}

interface SnapshotChunkRef {
  idx: number;
  hash: string;
  length: number;
}

interface SnapshotNodeRecord {
  type: FileType;
  mode: number;
  uid: number;
  gid: number;
  size: number;
  target: string | null;
  mtimeMs: number;
  chunks?: SnapshotChunkRef[];
}

interface SnapshotPayload {
  nodes: Record<string, SnapshotNodeRecord>;
  whiteouts: Array<{ path: string; kind: WhiteoutKind }>;
}

function sha256Hex(data: Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

function toUint8Array(data: Uint8Array | string): Uint8Array {
  return typeof data === 'string' ? textEncoder.encode(data) : data;
}

function rowToStat(row: NodeRow): VfsStat {
  return {
    ino: Number(row.ino),
    type: row.type,
    mode: Number(row.mode),
    size: Number(row.size),
    uid: Number(row.uid),
    gid: Number(row.gid),
    nlink: Number(row.nlink),
    atimeMs: Number(row.atime_ms),
    mtimeMs: Number(row.mtime_ms),
    ctimeMs: Number(row.ctime_ms),
    rev: Number(row.rev),
  };
}

function contentDigest(node: SnapshotNodeRecord): string | null {
  if (node.type === 'dir') return null;
  if (node.type === 'symlink') return `symlink:${node.target ?? ''}`;
  const chunks = node.chunks ?? [];
  if (chunks.length === 0) return 'empty';
  if (chunks.length === 1) return chunks[0]!.hash;
  return createHash('sha256')
    .update(chunks.map((c) => `${c.idx}:${c.hash}:${c.length}`).join('|'))
    .digest('hex');
}

export class SqliteVfs implements InodeVfs {
  private readonly driver: SqliteDriver;
  private readonly ownsDriver: boolean;
  private readonly chunkSize: number;
  private readonly quota: VfsQuota;
  private readonly openInodeRefs = new Map<number, number>();
  private txDepth = 0;

  constructor(opts: SqliteVfsOptions = {}) {
    if (opts.driver) {
      this.driver = opts.driver;
      this.ownsDriver = false;
    } else {
      this.driver = new NodeSqliteDriver({ filename: opts.filename ?? ':memory:' });
      this.ownsDriver = true;
    }
    this.quota = opts.quota ?? {};

    this.driver.exec(VFS_SCHEMA_SQL);

    const existingChunkSize = this.getMeta('chunk_size');
    if (existingChunkSize) {
      this.chunkSize = Number(existingChunkSize);
    } else {
      this.chunkSize = opts.chunkSize ?? DEFAULT_CHUNK_SIZE;
      if (!Number.isInteger(this.chunkSize) || this.chunkSize < 512) {
        throw new VfsError('EINVAL', 'chunkSize must be an integer >= 512');
      }
      this.setMeta('schema_version', String(SCHEMA_VERSION));
      this.setMeta('rev', '0');
      this.setMeta('chunk_size', String(this.chunkSize));
    }

    this.ensureRootNode();
  }

  private getMeta(key: string): string | undefined {
    const row = this.driver.prepare('SELECT v FROM vfs_meta WHERE k = ?').get<{ v: string }>(key);
    return row?.v;
  }

  private setMeta(key: string, value: string): void {
    this.driver
      .prepare('INSERT INTO vfs_meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v')
      .run(key, value);
  }

  private ensureRootNode(): void {
    const root = this.driver.prepare('SELECT ino FROM vfs_nodes WHERE ino = ?').get(ROOT_INO);
    if (!root) {
      const now = Date.now();
      this.driver
        .prepare(
          `INSERT INTO vfs_nodes (ino, type, mode, uid, gid, size, nlink, target, atime_ms, mtime_ms, ctime_ms, rev)
           VALUES (?, 'dir', ?, 0, 0, 0, 2, NULL, ?, ?, ?, 0)`
        )
        .run(ROOT_INO, DEFAULT_DIR_MODE, now, now, now);
    }
  }

  private nextRev(path: string, op: VfsChangeOp, type: FileType, now = Date.now()): number {
    const current = Number(this.getMeta('rev') ?? '0');
    const next = current + 1;
    this.setMeta('rev', String(next));
    this.driver
      .prepare('INSERT INTO vfs_changes (rev, path, op, type, mtime_ms) VALUES (?, ?, ?, ?, ?)')
      .run(next, path, op, type, now);
    return next;
  }

  private getNode(ino: number): NodeRow | undefined {
    return this.driver.prepare('SELECT * FROM vfs_nodes WHERE ino = ?').get<NodeRow>(ino);
  }

  private lookupChild(parentIno: number, name: string): number | undefined {
    const row = this.driver
      .prepare('SELECT ino FROM vfs_dirents WHERE parent_ino = ? AND name = ?')
      .get<{ ino: number }>(parentIno, name);
    return row ? Number(row.ino) : undefined;
  }

  private checkNodeQuota(additionalNodes = 1): void {
    if (this.quota.maxNodes === undefined) return;
    const row = this.driver.prepare('SELECT COUNT(*) AS cnt FROM vfs_nodes').get<{ cnt: number }>();
    const current = Number(row?.cnt ?? 0);
    if (current + additionalNodes > this.quota.maxNodes) {
      throw new VfsError('ENOSPC', `maxNodes quota exceeded (${this.quota.maxNodes})`);
    }
  }

  private checkSizeQuota(newFileSize: number, oldFileSize: number, path: string): void {
    if (this.quota.maxFileSize !== undefined && newFileSize > this.quota.maxFileSize) {
      throw new VfsError('ENOSPC', `maxFileSize quota exceeded (${this.quota.maxFileSize})`, { path });
    }
    if (this.quota.maxTotalSize !== undefined) {
      const row = this.driver
        .prepare(`SELECT COALESCE(SUM(size), 0) AS total FROM vfs_nodes WHERE type = 'file'`)
        .get<{ total: number }>();
      const currentTotal = Number(row?.total ?? 0);
      const nextTotal = currentTotal - oldFileSize + newFileSize;
      if (nextTotal > this.quota.maxTotalSize) {
        throw new VfsError('ENOSPC', `maxTotalSize quota exceeded (${this.quota.maxTotalSize})`, { path });
      }
    }
  }

  /**
   * Resolve a POSIX path to its inode and canonical real path.
   * Follows intermediate symlinks; follows final symlink iff `followLast` is true.
   */
  private resolveNode(
    inputPath: string,
    followLast: boolean,
    depth = 0
  ): { node: NodeRow; canonicalPath: string } {
    if (depth > MAX_SYMLINK_DEPTH) {
      throw new VfsError('ELOOP', 'too many levels of symbolic links', { path: inputPath });
    }
    const norm = normalizePath(inputPath);
    if (norm === '/') {
      const root = this.getNode(ROOT_INO);
      if (!root) throw new VfsError('ENOENT', 'root inode missing', { path: '/' });
      return { node: root, canonicalPath: '/' };
    }

    const parts = splitPath(norm);
    let currentIno = ROOT_INO;
    let currentPath = '/';

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i]!;
      const isLast = i === parts.length - 1;
      const parentNode = this.getNode(currentIno);
      if (!parentNode) {
        throw new VfsError('ENOENT', 'no such file or directory', { path: inputPath });
      }
      if (parentNode.type !== 'dir') {
        throw new VfsError('ENOTDIR', 'not a directory', { path: currentPath });
      }

      const childIno = this.lookupChild(currentIno, part);
      if (childIno === undefined) {
        throw new VfsError('ENOENT', 'no such file or directory', { path: inputPath });
      }

      const childNode = this.getNode(childIno);
      if (!childNode) {
        throw new VfsError('ENOENT', 'no such file or directory', { path: inputPath });
      }

      const nextPath = currentPath === '/' ? `/${part}` : `${currentPath}/${part}`;

      if (childNode.type === 'symlink' && (!isLast || followLast)) {
        const target = childNode.target ?? '';
        const resolvedTarget = resolveSymlinkTarget(nextPath, target);
        const remaining = parts.slice(i + 1);
        const nextInput = remaining.length > 0 ? joinPath(resolvedTarget, ...remaining) : resolvedTarget;
        return this.resolveNode(nextInput, followLast, depth + 1);
      }

      currentIno = Number(childNode.ino);
      currentPath = nextPath;
    }

    const finalNode = this.getNode(currentIno)!;
    return { node: finalNode, canonicalPath: currentPath };
  }

  /**
   * Resolve parent directory of `inputPath` (following symlinks along parent),
   * returning parent inode, leaf name, and canonical parent path.
   */
  private resolveParent(inputPath: string): { parentNode: NodeRow; name: string; canonicalPath: string } {
    const norm = normalizePath(inputPath);
    if (norm === '/') {
      throw new VfsError('EINVAL', 'cannot resolve parent of root', { path: '/' });
    }
    const parentPath = dirname(norm);
    const name = basename(norm);
    const { node: parentNode, canonicalPath: canonicalParent } = this.resolveNode(parentPath, true);
    if (parentNode.type !== 'dir') {
      throw new VfsError('ENOTDIR', 'not a directory', { path: parentPath });
    }
    const canonicalPath = canonicalParent === '/' ? `/${name}` : `${canonicalParent}/${name}`;
    return { parentNode, name, canonicalPath };
  }

  private putBlob(data: Uint8Array): string {
    const hash = sha256Hex(data);
    this.driver
      .prepare('INSERT OR IGNORE INTO vfs_blobs (hash, size, data) VALUES (?, ?, ?)')
      .run(hash, data.byteLength, data);
    return hash;
  }

  private getBlob(hash: string): Uint8Array {
    const row = this.driver.prepare('SELECT data FROM vfs_blobs WHERE hash = ?').get<{ data: Uint8Array }>(hash);
    if (!row) {
      throw new VfsError('ENOENT', `missing CAS blob: ${hash}`);
    }
    return row.data instanceof Uint8Array ? row.data : new Uint8Array(row.data);
  }

  private getChunks(ino: number): ChunkRow[] {
    return this.driver
      .prepare('SELECT chunk_idx, hash, length FROM vfs_chunks WHERE ino = ? ORDER BY chunk_idx ASC')
      .all<ChunkRow>(ino);
  }

  private replaceAllChunks(ino: number, data: Uint8Array): void {
    this.driver.prepare('DELETE FROM vfs_chunks WHERE ino = ?').run(ino);
    if (data.byteLength === 0) return;

    const insertChunk = this.driver.prepare(
      'INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?, ?, ?, ?)'
    );

    let chunkIdx = 0;
    for (let offset = 0; offset < data.byteLength; offset += this.chunkSize) {
      const end = Math.min(offset + this.chunkSize, data.byteLength);
      const slice = data.subarray(offset, end);
      const hash = this.putBlob(slice);
      insertChunk.run(ino, chunkIdx, hash, slice.byteLength);
      chunkIdx++;
    }
  }

  private readChunkBytes(ino: number, chunkIdx: number): Uint8Array | undefined {
    const row = this.driver
      .prepare(
        `SELECT b.data FROM vfs_chunks c JOIN vfs_blobs b ON b.hash = c.hash WHERE c.ino = ? AND c.chunk_idx = ?`
      )
      .get<{ data: Uint8Array }>(ino, chunkIdx);
    if (!row) return undefined;
    return row.data instanceof Uint8Array ? row.data : new Uint8Array(row.data);
  }

  private createNode(
    type: FileType,
    mode: number,
    rev: number,
    now: number,
    target: string | null = null
  ): number {
    this.checkNodeQuota(1);
    const nlink = type === 'dir' ? 2 : 1;
    const res = this.driver
      .prepare(
        `INSERT INTO vfs_nodes (type, mode, uid, gid, size, nlink, target, atime_ms, mtime_ms, ctime_ms, rev)
         VALUES (?, ?, 0, 0, 0, ?, ?, ?, ?, ?, ?)`
      )
      .run(type, mode, nlink, target, now, now, now, rev);
    return Number(res.lastInsertRowid);
  }

  private decrementAndMaybeDeleteNode(ino: number): void {
    const node = this.getNode(ino);
    if (!node) return;
    if (node.type === 'dir') {
      const openRefs = this.openInodeRefs.get(ino) ?? 0;
      if (openRefs > 0) {
        this.driver.prepare('UPDATE vfs_nodes SET nlink = 0 WHERE ino = ?').run(ino);
      } else {
        this.driver.prepare('DELETE FROM vfs_nodes WHERE ino = ?').run(ino);
      }
      return;
    }
    const nextNlink = Math.max(0, Number(node.nlink) - 1);
    const openRefs = this.openInodeRefs.get(ino) ?? 0;
    if (nextNlink <= 0 && openRefs <= 0) {
      this.driver.prepare('DELETE FROM vfs_nodes WHERE ino = ?').run(ino);
    } else {
      this.driver.prepare('UPDATE vfs_nodes SET nlink = ? WHERE ino = ?').run(nextNlink, ino);
    }
  }

  // ==================== Inode-level POSIX Operations (open-unlink / rename-while-open) ====================

  openInode(path: string, followLast = true): number {
    const { node } = this.resolveNode(path, followLast);
    const ino = Number(node.ino);
    this.openInodeRefs.set(ino, (this.openInodeRefs.get(ino) ?? 0) + 1);
    return ino;
  }

  closeInode(ino: number): void {
    const cur = this.openInodeRefs.get(ino) ?? 0;
    if (cur <= 1) {
      this.openInodeRefs.delete(ino);
      const node = this.getNode(ino);
      if (node && Number(node.nlink) <= 0) {
        this.driver.prepare('DELETE FROM vfs_nodes WHERE ino = ?').run(ino);
      }
    } else {
      this.openInodeRefs.set(ino, cur - 1);
    }
  }

  statInode(ino: number): VfsStat {
    const node = this.getNode(ino);
    if (!node) {
      throw new VfsError('ENOENT', `invalid inode: ${ino}`, { syscall: 'statInode' });
    }
    return rowToStat(node);
  }

  readdirInode(ino: number): VfsDirent[] {
    const node = this.getNode(ino);
    if (!node) {
      throw new VfsError('ENOENT', `invalid inode: ${ino}`, { syscall: 'readdirInode' });
    }
    if (node.type !== 'dir') {
      throw new VfsError('ENOTDIR', 'not a directory', { syscall: 'readdirInode' });
    }
    const rows = this.driver
      .prepare(
        `SELECT d.name, d.ino, n.type
         FROM vfs_dirents d
         JOIN vfs_nodes n ON n.ino = d.ino
         WHERE d.parent_ino = ?
         ORDER BY d.name ASC`
      )
      .all<{ name: string; ino: number; type: FileType }>(ino);
    return rows.map((r) => ({ name: r.name, ino: Number(r.ino), type: r.type }));
  }

  readInodeAt(ino: number, offset: number, length: number): Uint8Array {
    if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 0) {
      throw new VfsError('EINVAL', 'offset and length must be safe non-negative integers', { syscall: 'readInodeAt' });
    }
    const node = this.getNode(ino);
    if (!node) {
      throw new VfsError('ENOENT', `invalid inode: ${ino}`, { syscall: 'readInodeAt' });
    }
    if (node.type === 'dir') {
      throw new VfsError('EISDIR', 'illegal operation on a directory', { syscall: 'readInodeAt' });
    }
    const fileSize = Number(node.size);
    if (offset >= fileSize || length === 0) {
      return new Uint8Array(0);
    }

    const actualLength = Math.min(length, fileSize - offset);
    const startChunk = Math.floor(offset / this.chunkSize);
    const endChunk = Math.floor((offset + actualLength - 1) / this.chunkSize);

    const rows = this.driver
      .prepare(
        `SELECT c.chunk_idx, b.data
         FROM vfs_chunks c
         JOIN vfs_blobs b ON b.hash = c.hash
         WHERE c.ino = ? AND c.chunk_idx BETWEEN ? AND ?
         ORDER BY c.chunk_idx ASC`
      )
      .all<{ chunk_idx: number; data: Uint8Array }>(ino, startChunk, endChunk);

    const chunkMap = new Map<number, Uint8Array>();
    for (const r of rows) {
      chunkMap.set(Number(r.chunk_idx), r.data instanceof Uint8Array ? r.data : new Uint8Array(r.data));
    }

    // Sparse holes remain zero-filled automatically via Uint8Array initialization
    const out = new Uint8Array(actualLength);
    let written = 0;
    for (let idx = startChunk; idx <= endChunk; idx++) {
      const chunkStartByte = idx * this.chunkSize;
      const readFrom = Math.max(0, offset - chunkStartByte);
      const readTo = Math.min(this.chunkSize, offset + actualLength - chunkStartByte);
      const sliceLen = readTo - readFrom;
      const chunk = chunkMap.get(idx);
      if (chunk) {
        const available = Math.max(0, Math.min(sliceLen, chunk.byteLength - readFrom));
        if (available > 0) {
          out.set(chunk.subarray(readFrom, readFrom + available), written);
        }
      }
      written += sliceLen;
    }
    return out;
  }

  writeInodeAt(ino: number, offset: number, data: Uint8Array, changePath = `<ino:${ino}>`): number {
    if (!Number.isSafeInteger(offset) || offset < 0) {
      throw new VfsError('EINVAL', 'offset must be a safe non-negative integer', { syscall: 'writeInodeAt' });
    }
    if (!Number.isSafeInteger(offset + data.byteLength)) {
      throw new VfsError('EFBIG', 'write offset + length exceeds safe integer range', { syscall: 'writeInodeAt' });
    }

    return this.transaction(() => {
      const node = this.getNode(ino);
      if (!node) {
        throw new VfsError('ENOENT', `invalid inode: ${ino}`, { syscall: 'writeInodeAt' });
      }
      if (node.type === 'dir') {
        throw new VfsError('EISDIR', 'illegal operation on a directory', { syscall: 'writeInodeAt' });
      }
      if (data.byteLength === 0) return 0;

      const oldSize = Number(node.size);
      const newSize = Math.max(oldSize, offset + data.byteLength);
      this.checkSizeQuota(newSize, oldSize, changePath);

      const startChunk = Math.floor(offset / this.chunkSize);
      const endChunk = Math.floor((offset + data.byteLength - 1) / this.chunkSize);

      const upsertChunk = this.driver.prepare(
        `INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?, ?, ?, ?)
         ON CONFLICT(ino, chunk_idx) DO UPDATE SET hash = excluded.hash, length = excluded.length`
      );

      // True sparse file semantics: only materialize chunks touched by [offset, offset + data.byteLength).
      // Any unmaterialized hole chunks between oldSize and startChunk stay absent in vfs_chunks and read as 0.
      for (let idx = startChunk; idx <= endChunk; idx++) {
        const chunkBase = idx * this.chunkSize;
        const targetChunkLen = Math.min(this.chunkSize, newSize - chunkBase);
        const buf = new Uint8Array(targetChunkLen);

        const existing = this.readChunkBytes(ino, idx);
        if (existing) {
          buf.set(existing.subarray(0, Math.min(existing.byteLength, targetChunkLen)), 0);
        }

        const writeStartInChunk = Math.max(0, offset - chunkBase);
        const writeEndInChunk = Math.min(targetChunkLen, offset + data.byteLength - chunkBase);
        const srcStart = chunkBase + writeStartInChunk - offset;
        const copyLen = writeEndInChunk - writeStartInChunk;
        buf.set(data.subarray(srcStart, srcStart + copyLen), writeStartInChunk);

        const hash = this.putBlob(buf);
        upsertChunk.run(ino, idx, hash, buf.byteLength);
      }

      const now = Date.now();
      const rev = this.nextRev(changePath, 'modify', 'file', now);
      this.driver
        .prepare('UPDATE vfs_nodes SET size = ?, mtime_ms = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
        .run(newSize, now, now, rev, ino);

      return data.byteLength;
    });
  }

  appendInode(ino: number, data: Uint8Array, changePath = `<ino:${ino}>`): number {
    return this.transaction(() => {
      const st = this.statInode(ino);
      if (st.type === 'dir') {
        throw new VfsError('EISDIR', 'illegal operation on a directory', { syscall: 'appendInode' });
      }
      return this.writeInodeAt(ino, st.size, data, changePath);
    });
  }

  truncateInode(ino: number, length = 0, changePath = `<ino:${ino}>`): void {
    if (!Number.isSafeInteger(length) || length < 0) {
      throw new VfsError('EINVAL', 'truncate length must be a safe non-negative integer', {
        syscall: 'truncateInode',
      });
    }

    this.transaction(() => {
      const node = this.getNode(ino);
      if (!node) {
        throw new VfsError('ENOENT', `invalid inode: ${ino}`, { syscall: 'truncateInode' });
      }
      if (node.type === 'dir') {
        throw new VfsError('EISDIR', 'illegal operation on a directory', { syscall: 'truncateInode' });
      }
      const oldSize = Number(node.size);
      if (length === oldSize) return;

      this.checkSizeQuota(length, oldSize, changePath);

      if (length === 0) {
        this.driver.prepare('DELETE FROM vfs_chunks WHERE ino = ?').run(ino);
      } else if (length < oldSize) {
        const lastIdx = Math.floor((length - 1) / this.chunkSize);
        this.driver.prepare('DELETE FROM vfs_chunks WHERE ino = ? AND chunk_idx > ?').run(ino, lastIdx);
        const keepLen = length - lastIdx * this.chunkSize;
        const existing = this.readChunkBytes(ino, lastIdx);
        if (existing && existing.byteLength > keepLen) {
          const sliced = existing.subarray(0, keepLen);
          const hash = this.putBlob(sliced);
          this.driver
            .prepare(
              `INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?, ?, ?, ?)
               ON CONFLICT(ino, chunk_idx) DO UPDATE SET hash = excluded.hash, length = excluded.length`
            )
            .run(ino, lastIdx, hash, sliced.byteLength);
        }
      }
      // Extending length > oldSize is O(1) sparse: simply update vfs_nodes.size!

      const now = Date.now();
      const rev = this.nextRev(changePath, 'modify', 'file', now);
      this.driver
        .prepare('UPDATE vfs_nodes SET size = ?, mtime_ms = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
        .run(length, now, now, rev, ino);
    });
  }

  // ==================== Transactions ====================

  transaction<T>(fn: () => T): T {
    const depth = this.txDepth;
    if (depth === 0) {
      this.driver.exec('BEGIN IMMEDIATE');
    } else {
      this.driver.exec(`SAVEPOINT vfs_sp_${depth}`);
    }
    this.txDepth++;

    try {
      const result = fn();
      this.txDepth--;
      if (depth === 0) {
        this.driver.exec('COMMIT');
      } else {
        this.driver.exec(`RELEASE SAVEPOINT vfs_sp_${depth}`);
      }
      return result;
    } catch (err) {
      this.txDepth--;
      if (depth === 0) {
        this.driver.exec('ROLLBACK');
      } else {
        this.driver.exec(`ROLLBACK TO SAVEPOINT vfs_sp_${depth}`);
        this.driver.exec(`RELEASE SAVEPOINT vfs_sp_${depth}`);
      }
      throw err;
    }
  }

  // ==================== File I/O ====================

  readFile(path: string): Uint8Array {
    const { node } = this.resolveNode(path, true);
    if (node.type === 'dir') {
      throw new VfsError('EISDIR', 'illegal operation on a directory', { path, syscall: 'readFile' });
    }
    const size = Number(node.size);
    if (size === 0) return new Uint8Array(0);
    return this.readInodeAt(Number(node.ino), 0, size);
  }

  readTextFile(path: string): string {
    return textDecoder.decode(this.readFile(path));
  }

  writeFile(path: string, data: Uint8Array | string, opts: WriteFileOptions = {}): void {
    const bytes = toUint8Array(data);
    const norm = normalizePath(path);
    if (norm === '/') {
      throw new VfsError('EISDIR', 'cannot write to root directory', { path, syscall: 'writeFile' });
    }

    this.transaction(() => {
      if (opts.recursive) {
        const parent = dirname(norm);
        if (parent !== '/') {
          this.mkdir(parent, { recursive: true });
        }
      }

      const { parentNode, name, canonicalPath } = this.resolveParent(norm);
      const existingIno = this.lookupChild(Number(parentNode.ino), name);
      const now = Date.now();

      if (existingIno !== undefined) {
        const existingNode = this.getNode(existingIno)!;
        if (existingNode.type === 'symlink') {
          const targetPath = resolveSymlinkTarget(canonicalPath, existingNode.target ?? '');
          this.writeFile(targetPath, bytes, opts);
          return;
        }
        if (existingNode.type === 'dir') {
          throw new VfsError('EISDIR', 'illegal operation on a directory', { path, syscall: 'writeFile' });
        }

        this.checkSizeQuota(bytes.byteLength, Number(existingNode.size), canonicalPath);
        const rev = this.nextRev(canonicalPath, 'modify', 'file', now);
        this.replaceAllChunks(existingIno, bytes);
        const nextMode = opts.mode ?? Number(existingNode.mode);
        this.driver
          .prepare('UPDATE vfs_nodes SET size = ?, mode = ?, mtime_ms = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
          .run(bytes.byteLength, nextMode, now, now, rev, existingIno);
        return;
      }

      this.checkSizeQuota(bytes.byteLength, 0, canonicalPath);
      const rev = this.nextRev(canonicalPath, 'create', 'file', now);
      const ino = this.createNode('file', opts.mode ?? DEFAULT_FILE_MODE, rev, now);
      this.driver
        .prepare('INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?, ?, ?)')
        .run(Number(parentNode.ino), name, ino);
      this.replaceAllChunks(ino, bytes);
      this.driver.prepare('UPDATE vfs_nodes SET size = ? WHERE ino = ?').run(bytes.byteLength, ino);
      this.driver
        .prepare('UPDATE vfs_nodes SET mtime_ms = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
        .run(now, now, rev, Number(parentNode.ino));
    });
  }

  appendFile(path: string, data: Uint8Array | string): void {
    const bytes = toUint8Array(data);
    this.transaction(() => {
      if (!this.exists(path)) {
        this.writeFile(path, bytes);
        return;
      }
      const st = this.stat(path);
      if (st.type === 'dir') {
        throw new VfsError('EISDIR', 'illegal operation on a directory', { path, syscall: 'appendFile' });
      }
      this.writeAt(path, st.size, bytes);
    });
  }

  readAt(path: string, offset: number, length: number): Uint8Array {
    const { node } = this.resolveNode(path, true);
    if (node.type === 'dir') {
      throw new VfsError('EISDIR', 'illegal operation on a directory', { path, syscall: 'readAt' });
    }
    return this.readInodeAt(Number(node.ino), offset, length);
  }

  writeAt(path: string, offset: number, data: Uint8Array): number {
    return this.transaction(() => {
      const { node, canonicalPath } = this.resolveNode(path, true);
      if (node.type === 'dir') {
        throw new VfsError('EISDIR', 'illegal operation on a directory', { path, syscall: 'writeAt' });
      }
      return this.writeInodeAt(Number(node.ino), offset, data, canonicalPath);
    });
  }

  truncate(path: string, length = 0): void {
    this.transaction(() => {
      const { node, canonicalPath } = this.resolveNode(path, true);
      if (node.type === 'dir') {
        throw new VfsError('EISDIR', 'illegal operation on a directory', { path, syscall: 'truncate' });
      }
      this.truncateInode(Number(node.ino), length, canonicalPath);
    });
  }

  // ==================== Directory Operations ====================

  mkdir(path: string, opts: MkdirOptions = {}): void {
    const norm = normalizePath(path);
    if (norm === '/') {
      if (opts.recursive) return;
      throw new VfsError('EEXIST', 'file already exists', { path: '/', syscall: 'mkdir' });
    }

    this.transaction(() => {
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
          this.mkdirSingle(acc, opts.mode ?? DEFAULT_DIR_MODE);
        }
        return;
      }

      this.mkdirSingle(norm, opts.mode ?? DEFAULT_DIR_MODE);
    });
  }

  private mkdirSingle(normPath: string, mode: number): void {
    const { parentNode, name, canonicalPath } = this.resolveParent(normPath);
    if (this.lookupChild(Number(parentNode.ino), name) !== undefined) {
      throw new VfsError('EEXIST', 'file already exists', { path: normPath, syscall: 'mkdir' });
    }
    const now = Date.now();
    const rev = this.nextRev(canonicalPath, 'create', 'dir', now);
    const ino = this.createNode('dir', mode, rev, now);
    this.driver
      .prepare('INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?, ?, ?)')
      .run(Number(parentNode.ino), name, ino);
    this.driver
      .prepare('UPDATE vfs_nodes SET nlink = nlink + 1, mtime_ms = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
      .run(now, now, rev, Number(parentNode.ino));
  }

  readdir(path: string): VfsDirent[] {
    const { node } = this.resolveNode(path, true);
    if (node.type !== 'dir') {
      throw new VfsError('ENOTDIR', 'not a directory', { path, syscall: 'readdir' });
    }
    const rows = this.driver
      .prepare(
        `SELECT d.name, d.ino, n.type
         FROM vfs_dirents d
         JOIN vfs_nodes n ON n.ino = d.ino
         WHERE d.parent_ino = ?
         ORDER BY d.name ASC`
      )
      .all<{ name: string; ino: number; type: FileType }>(node.ino);
    return rows.map((r) => ({ name: r.name, ino: Number(r.ino), type: r.type }));
  }

  rmdir(path: string, opts?: { recursive?: boolean }): void {
    const norm = normalizePath(path);
    if (norm === '/') {
      throw new VfsError('EINVAL', 'cannot remove root directory', { path: '/', syscall: 'rmdir' });
    }
    const { node } = this.resolveNode(norm, false);
    if (node.type !== 'dir') {
      throw new VfsError('ENOTDIR', 'not a directory', { path, syscall: 'rmdir' });
    }
    if (opts?.recursive) {
      this.rm(norm, { recursive: true });
      return;
    }

    this.transaction(() => {
      const childCount = this.driver
        .prepare('SELECT COUNT(*) AS cnt FROM vfs_dirents WHERE parent_ino = ?')
        .get<{ cnt: number }>(node.ino);
      if (Number(childCount?.cnt ?? 0) > 0) {
        throw new VfsError('ENOTEMPTY', 'directory not empty', { path, syscall: 'rmdir' });
      }
      const { parentNode, name, canonicalPath } = this.resolveParent(norm);
      const now = Date.now();
      const rev = this.nextRev(canonicalPath, 'delete', 'dir', now);
      this.driver
        .prepare('DELETE FROM vfs_dirents WHERE parent_ino = ? AND name = ?')
        .run(Number(parentNode.ino), name);
      this.decrementAndMaybeDeleteNode(Number(node.ino));
      this.driver
        .prepare('UPDATE vfs_nodes SET nlink = MAX(2, nlink - 1), mtime_ms = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
        .run(now, now, rev, Number(parentNode.ino));
    });
  }

  // ==================== Node Operations ====================

  stat(path: string): VfsStat {
    const { node } = this.resolveNode(path, true);
    return rowToStat(node);
  }

  lstat(path: string): VfsStat {
    const { node } = this.resolveNode(path, false);
    return rowToStat(node);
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
    if (norm === '/') {
      throw new VfsError('EISDIR', 'cannot unlink root directory', { path: '/', syscall: 'unlink' });
    }
    this.transaction(() => {
      const { parentNode, name, canonicalPath } = this.resolveParent(norm);
      const childIno = this.lookupChild(Number(parentNode.ino), name);
      if (childIno === undefined) {
        throw new VfsError('ENOENT', 'no such file or directory', { path, syscall: 'unlink' });
      }
      const child = this.getNode(childIno)!;
      if (child.type === 'dir') {
        throw new VfsError('EISDIR', 'cannot unlink a directory', { path, syscall: 'unlink' });
      }
      const now = Date.now();
      const rev = this.nextRev(canonicalPath, 'delete', child.type, now);
      this.driver
        .prepare('DELETE FROM vfs_dirents WHERE parent_ino = ? AND name = ?')
        .run(Number(parentNode.ino), name);
      this.decrementAndMaybeDeleteNode(childIno);
      this.driver
        .prepare('UPDATE vfs_nodes SET mtime_ms = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
        .run(now, now, rev, Number(parentNode.ino));
    });
  }

  rm(path: string, opts: RmOptions = {}): void {
    const norm = normalizePath(path);
    if (norm === '/') {
      throw new VfsError('EINVAL', 'cannot remove root directory', { path: '/', syscall: 'rm' });
    }

    this.transaction(() => {
      let node: NodeRow;
      try {
        node = this.resolveNode(norm, false).node;
      } catch (err) {
        if (opts.force && err instanceof VfsError && err.code === 'ENOENT') {
          return;
        }
        throw err;
      }

      if (node.type !== 'dir') {
        this.unlink(norm);
        return;
      }

      if (!opts.recursive) {
        throw new VfsError('EISDIR', 'is a directory (use recursive: true)', { path, syscall: 'rm' });
      }

      this.removeDirRecursive(norm);
    });
  }

  private removeDirRecursive(rootDirPath: string): void {
    // Iterative post-order traversal to avoid JS call stack overflow on deep trees
    const stack: Array<{ path: string; visited: boolean }> = [{ path: rootDirPath, visited: false }];
    while (stack.length > 0) {
      const current = stack.pop()!;
      if (current.visited) {
        this.rmdir(current.path);
        continue;
      }
      stack.push({ path: current.path, visited: true });
      const entries = this.readdir(current.path);
      for (const entry of entries) {
        const childPath = joinPath(current.path, entry.name);
        if (entry.type === 'dir') {
          stack.push({ path: childPath, visited: false });
        } else {
          this.unlink(childPath);
        }
      }
    }
  }

  rename(oldPath: string, newPath: string): void {
    const srcNorm = normalizePath(oldPath);
    const dstNorm = normalizePath(newPath);
    if (srcNorm === '/' || dstNorm === '/') {
      throw new VfsError('EINVAL', 'cannot rename root directory', { path: oldPath, syscall: 'rename' });
    }
    if (srcNorm === dstNorm) {
      // Ensure source exists
      this.resolveNode(srcNorm, false);
      return;
    }

    this.transaction(() => {
      const { parentNode: srcParent, name: srcName, canonicalPath: srcCanonical } = this.resolveParent(srcNorm);
      const srcIno = this.lookupChild(Number(srcParent.ino), srcName);
      if (srcIno === undefined) {
        throw new VfsError('ENOENT', 'no such file or directory', { path: oldPath, syscall: 'rename' });
      }
      const srcNode = this.getNode(srcIno)!;

      const { parentNode: dstParent, name: dstName, canonicalPath: dstCanonical } = this.resolveParent(dstNorm);

      // Prevent moving a directory into its own subtree
      if (srcNode.type === 'dir' && (dstCanonical === srcCanonical || dstCanonical.startsWith(`${srcCanonical}/`))) {
        throw new VfsError('EINVAL', 'cannot move a directory into itself', { path: newPath, syscall: 'rename' });
      }

      const existingDstIno = this.lookupChild(Number(dstParent.ino), dstName);
      if (existingDstIno !== undefined) {
        if (existingDstIno === srcIno) return;
        const existingDst = this.getNode(existingDstIno)!;
        if (existingDst.type === 'dir') {
          if (srcNode.type !== 'dir') {
            throw new VfsError('EISDIR', 'cannot overwrite directory with non-directory', {
              path: newPath,
              syscall: 'rename',
            });
          }
          const cnt = this.driver
            .prepare('SELECT COUNT(*) AS cnt FROM vfs_dirents WHERE parent_ino = ?')
            .get<{ cnt: number }>(existingDstIno);
          if (Number(cnt?.cnt ?? 0) > 0) {
            throw new VfsError('ENOTEMPTY', 'target directory not empty', { path: newPath, syscall: 'rename' });
          }
        } else if (srcNode.type === 'dir') {
          throw new VfsError('ENOTDIR', 'cannot overwrite non-directory with directory', {
            path: newPath,
            syscall: 'rename',
          });
        }
        this.driver
          .prepare('DELETE FROM vfs_dirents WHERE parent_ino = ? AND name = ?')
          .run(Number(dstParent.ino), dstName);
        this.decrementAndMaybeDeleteNode(existingDstIno);
      }

      const now = Date.now();
      const rev = this.nextRev(dstCanonical, 'rename', srcNode.type, now);

      // O(1) directory entry update — no subtree path rewrite needed!
      this.driver
        .prepare('DELETE FROM vfs_dirents WHERE parent_ino = ? AND name = ?')
        .run(Number(srcParent.ino), srcName);
      this.driver
        .prepare('INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?, ?, ?)')
        .run(Number(dstParent.ino), dstName, srcIno);

      this.driver
        .prepare('UPDATE vfs_nodes SET ctime_ms = ?, rev = ? WHERE ino = ?')
        .run(now, rev, srcIno);
      this.driver
        .prepare('UPDATE vfs_nodes SET mtime_ms = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
        .run(now, now, rev, Number(srcParent.ino));
      if (Number(dstParent.ino) !== Number(srcParent.ino)) {
        this.driver
          .prepare('UPDATE vfs_nodes SET mtime_ms = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
          .run(now, now, rev, Number(dstParent.ino));
      }
    });
  }

  copyFile(src: string, dst: string): void {
    this.transaction(() => {
      const { node: srcNode } = this.resolveNode(src, true);
      if (srcNode.type === 'dir') {
        throw new VfsError('EISDIR', 'cannot copyFile a directory', { path: src, syscall: 'copyFile' });
      }
      // CoW zero-copy via CAS chunk references!
      const srcChunks = this.getChunks(Number(srcNode.ino));
      const { parentNode, name, canonicalPath } = this.resolveParent(dst);
      const existingIno = this.lookupChild(Number(parentNode.ino), name);
      const now = Date.now();
      const srcSize = Number(srcNode.size);

      if (existingIno !== undefined) {
        const existingNode = this.getNode(existingIno)!;
        if (existingNode.type === 'dir') {
          throw new VfsError('EISDIR', 'cannot overwrite directory with copyFile', { path: dst, syscall: 'copyFile' });
        }
        this.checkSizeQuota(srcSize, Number(existingNode.size), canonicalPath);
        const rev = this.nextRev(canonicalPath, 'modify', 'file', now);
        this.driver.prepare('DELETE FROM vfs_chunks WHERE ino = ?').run(existingIno);
        const insertChunk = this.driver.prepare(
          'INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?, ?, ?, ?)'
        );
        for (const ch of srcChunks) {
          insertChunk.run(existingIno, ch.chunk_idx, ch.hash, ch.length);
        }
        this.driver
          .prepare('UPDATE vfs_nodes SET size = ?, mode = ?, mtime_ms = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
          .run(srcSize, Number(srcNode.mode), now, now, rev, existingIno);
        return;
      }

      this.checkSizeQuota(srcSize, 0, canonicalPath);
      const rev = this.nextRev(canonicalPath, 'create', 'file', now);
      const dstIno = this.createNode('file', Number(srcNode.mode), rev, now);
      this.driver
        .prepare('INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?, ?, ?)')
        .run(Number(parentNode.ino), name, dstIno);
      const insertChunk = this.driver.prepare(
        'INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?, ?, ?, ?)'
      );
      for (const ch of srcChunks) {
        insertChunk.run(dstIno, ch.chunk_idx, ch.hash, ch.length);
      }
      this.driver.prepare('UPDATE vfs_nodes SET size = ? WHERE ino = ?').run(srcSize, dstIno);
    });
  }

  chmod(path: string, mode: number): void {
    this.transaction(() => {
      const { node, canonicalPath } = this.resolveNode(path, true);
      const now = Date.now();
      const rev = this.nextRev(canonicalPath, 'chmod', node.type, now);
      this.driver
        .prepare('UPDATE vfs_nodes SET mode = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
        .run(mode & 0o7777, now, rev, Number(node.ino));
    });
  }

  utimes(path: string, atimeMs: number, mtimeMs: number): void {
    this.transaction(() => {
      const { node } = this.resolveNode(path, true);
      this.driver
        .prepare('UPDATE vfs_nodes SET atime_ms = ?, mtime_ms = ? WHERE ino = ?')
        .run(Math.floor(atimeMs), Math.floor(mtimeMs), Number(node.ino));
    });
  }

  // ==================== Links ====================

  symlink(target: string, linkPath: string): void {
    const norm = normalizePath(linkPath);
    if (norm === '/') {
      throw new VfsError('EEXIST', 'file already exists', { path: '/', syscall: 'symlink' });
    }
    this.transaction(() => {
      const { parentNode, name, canonicalPath } = this.resolveParent(norm);
      if (this.lookupChild(Number(parentNode.ino), name) !== undefined) {
        throw new VfsError('EEXIST', 'file already exists', { path: linkPath, syscall: 'symlink' });
      }
      const now = Date.now();
      const rev = this.nextRev(canonicalPath, 'create', 'symlink', now);
      const ino = this.createNode('symlink', DEFAULT_SYMLINK_MODE, rev, now, target);
      this.driver
        .prepare('UPDATE vfs_nodes SET size = ? WHERE ino = ?')
        .run(Buffer.byteLength(target), ino);
      this.driver
        .prepare('INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?, ?, ?)')
        .run(Number(parentNode.ino), name, ino);
    });
  }

  readlink(path: string): string {
    const { node } = this.resolveNode(path, false);
    if (node.type !== 'symlink') {
      throw new VfsError('EINVAL', 'invalid argument (not a symlink)', { path, syscall: 'readlink' });
    }
    return node.target ?? '';
  }

  realpath(path: string): string {
    const { canonicalPath } = this.resolveNode(path, true);
    return canonicalPath;
  }

  link(existingPath: string, newPath: string): void {
    this.transaction(() => {
      const { node } = this.resolveNode(existingPath, false);
      if (node.type === 'dir') {
        throw new VfsError('EACCES', 'hard links to directories are not permitted', {
          path: existingPath,
          syscall: 'link',
        });
      }
      const { parentNode, name, canonicalPath } = this.resolveParent(newPath);
      if (this.lookupChild(Number(parentNode.ino), name) !== undefined) {
        throw new VfsError('EEXIST', 'file already exists', { path: newPath, syscall: 'link' });
      }
      const now = Date.now();
      const rev = this.nextRev(canonicalPath, 'create', node.type, now);
      this.driver
        .prepare('INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?, ?, ?)')
        .run(Number(parentNode.ino), name, Number(node.ino));
      this.driver
        .prepare('UPDATE vfs_nodes SET nlink = nlink + 1, ctime_ms = ?, rev = ? WHERE ino = ?')
        .run(now, rev, Number(node.ino));
    });
  }

  // ==================== Snapshots, Diff & Rollback ====================

  private captureTreePayload(): SnapshotPayload {
    const nodes: Record<string, SnapshotNodeRecord> = {};
    const queue: Array<{ dirIno: number; dirPath: string }> = [{ dirIno: ROOT_INO, dirPath: '/' }];

    const listDirStmt = this.driver.prepare(
      `SELECT d.name, n.*
       FROM vfs_dirents d
       JOIN vfs_nodes n ON n.ino = d.ino
       WHERE d.parent_ino = ?
       ORDER BY d.name ASC`
    );

    // Iterative BFS — immune to call stack overflow on arbitrarily deep trees
    while (queue.length > 0) {
      const { dirIno, dirPath } = queue.shift()!;
      const entries = listDirStmt.all<NodeRow & { name: string }>(dirIno);

      for (const entry of entries) {
        const fullPath = dirPath === '/' ? `/${entry.name}` : `${dirPath}/${entry.name}`;
        const record: SnapshotNodeRecord = {
          type: entry.type,
          mode: Number(entry.mode),
          uid: Number(entry.uid),
          gid: Number(entry.gid),
          size: Number(entry.size),
          target: entry.target,
          mtimeMs: Number(entry.mtime_ms),
        };
        if (entry.type === 'file') {
          record.chunks = this.getChunks(Number(entry.ino)).map((c) => ({
            idx: Number(c.chunk_idx),
            hash: c.hash,
            length: Number(c.length),
          }));
        }
        nodes[fullPath] = record;
        if (entry.type === 'dir') {
          queue.push({ dirIno: Number(entry.ino), dirPath: fullPath });
        }
      }
    }

    const whiteouts = this.listWhiteouts().map((w) => ({ path: w.path, kind: w.kind }));
    return { nodes, whiteouts };
  }

  snapshot(name?: string): SnapshotInfo {
    return this.transaction(() => {
      const id = randomUUID();
      const rev = this.getRev();
      const createdAt = Date.now();
      const payload = this.captureTreePayload();
      const nodeCount = Object.keys(payload.nodes).length;

      this.driver
        .prepare(
          `INSERT INTO vfs_snapshots (id, name, rev, created_at, node_count, tree_json)
           VALUES (?, ?, ?, ?, ?, ?)`
        )
        .run(id, name ?? null, rev, createdAt, nodeCount, JSON.stringify(payload));

      return { id, name: name ?? null, rev, createdAt, nodeCount };
    });
  }

  listSnapshots(): SnapshotInfo[] {
    const rows = this.driver
      .prepare('SELECT id, name, rev, created_at, node_count FROM vfs_snapshots ORDER BY created_at ASC, rev ASC')
      .all<{ id: string; name: string | null; rev: number; created_at: number; node_count: number }>();
    return rows.map((r) => ({
      id: r.id,
      name: r.name,
      rev: Number(r.rev),
      createdAt: Number(r.created_at),
      nodeCount: Number(r.node_count),
    }));
  }

  private loadSnapshotPayload(snapshotId: string): SnapshotPayload {
    const row = this.driver
      .prepare('SELECT tree_json FROM vfs_snapshots WHERE id = ?')
      .get<{ tree_json: string }>(snapshotId);
    if (!row) {
      throw new VfsError('ENOENT', `snapshot not found: ${snapshotId}`, { syscall: 'snapshot' });
    }
    return JSON.parse(row.tree_json) as SnapshotPayload;
  }

  rollback(snapshotId: string): void {
    this.transaction(() => {
      const payload = this.loadSnapshotPayload(snapshotId);
      const now = Date.now();
      const rev = this.nextRev('/', 'modify', 'dir', now);

      // Reset live tree while preserving vfs_blobs & vfs_snapshots
      this.driver.prepare('DELETE FROM vfs_dirents').run();
      this.driver.prepare('DELETE FROM vfs_chunks').run();
      this.driver.prepare('DELETE FROM vfs_nodes WHERE ino != ?').run(ROOT_INO);
      this.driver.prepare('DELETE FROM vfs_whiteouts').run();
      this.driver
        .prepare('UPDATE vfs_nodes SET nlink = 2, mtime_ms = ?, ctime_ms = ?, rev = ? WHERE ino = ?')
        .run(now, now, rev, ROOT_INO);

      const pathToIno = new Map<string, number>([['/', ROOT_INO]]);
      const sortedPaths = Object.keys(payload.nodes).sort((a, b) => {
        const depthA = a.split('/').length;
        const depthB = b.split('/').length;
        return depthA !== depthB ? depthA - depthB : a.localeCompare(b);
      });

      const insertNode = this.driver.prepare(
        `INSERT INTO vfs_nodes (type, mode, uid, gid, size, nlink, target, atime_ms, mtime_ms, ctime_ms, rev)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      const insertDirent = this.driver.prepare(
        'INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?, ?, ?)'
      );
      const insertChunk = this.driver.prepare(
        'INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?, ?, ?, ?)'
      );

      for (const fullPath of sortedPaths) {
        const rec = payload.nodes[fullPath]!;
        const parentIno = pathToIno.get(dirname(fullPath));
        if (parentIno === undefined) {
          throw new VfsError('EINVAL', `corrupt snapshot: missing parent for ${fullPath}`);
        }
        const nlink = rec.type === 'dir' ? 2 : 1;
        const res = insertNode.run(
          rec.type,
          rec.mode,
          rec.uid,
          rec.gid,
          rec.size,
          nlink,
          rec.target,
          rec.mtimeMs,
          rec.mtimeMs,
          now,
          rev
        );
        const ino = Number(res.lastInsertRowid);
        pathToIno.set(fullPath, ino);
        insertDirent.run(parentIno, basename(fullPath), ino);

        if (rec.type === 'file' && rec.chunks) {
          for (const ch of rec.chunks) {
            insertChunk.run(ino, ch.idx, ch.hash, ch.length);
          }
        }
      }

      const insertWhiteout = this.driver.prepare(
        'INSERT INTO vfs_whiteouts (path, kind, rev, created_at) VALUES (?, ?, ?, ?)'
      );
      for (const w of payload.whiteouts) {
        insertWhiteout.run(w.path, w.kind, rev, now);
      }
    });
  }

  diff(fromSnapshotId: string, toSnapshotId?: string): DiffEntry[] {
    const fromPayload = this.loadSnapshotPayload(fromSnapshotId);
    const toPayload = toSnapshotId ? this.loadSnapshotPayload(toSnapshotId) : this.captureTreePayload();

    const allPaths = new Set<string>([
      ...Object.keys(fromPayload.nodes),
      ...Object.keys(toPayload.nodes),
    ]);

    const entries: DiffEntry[] = [];
    for (const p of Array.from(allPaths).sort()) {
      const oldNode = fromPayload.nodes[p];
      const newNode = toPayload.nodes[p];

      if (!oldNode && newNode) {
        entries.push({
          path: p,
          kind: 'added',
          type: newNode.type,
          newSize: newNode.size,
          newHash: contentDigest(newNode),
        });
      } else if (oldNode && !newNode) {
        entries.push({
          path: p,
          kind: 'deleted',
          type: oldNode.type,
          oldSize: oldNode.size,
          oldHash: contentDigest(oldNode),
        });
      } else if (oldNode && newNode) {
        const oldHash = contentDigest(oldNode);
        const newHash = contentDigest(newNode);
        if (oldNode.type !== newNode.type || oldHash !== newHash || oldNode.mode !== newNode.mode) {
          entries.push({
            path: p,
            kind: 'modified',
            type: newNode.type,
            oldSize: oldNode.size,
            newSize: newNode.size,
            oldHash,
            newHash,
          });
        }
      }
    }

    return entries;
  }

  deleteSnapshot(snapshotId: string): void {
    const res = this.driver.prepare('DELETE FROM vfs_snapshots WHERE id = ?').run(snapshotId);
    if (Number(res.changes) === 0) {
      throw new VfsError('ENOENT', `snapshot not found: ${snapshotId}`, { syscall: 'deleteSnapshot' });
    }
  }

  // ==================== Whiteouts (for OverlayVfs) ====================

  setWhiteout(path: string, kind: WhiteoutKind = 'whiteout'): void {
    const norm = normalizePath(path);
    const now = Date.now();
    const rev = this.nextRev(norm, 'delete', kind === 'opaque' ? 'dir' : 'file', now);
    this.driver
      .prepare(
        `INSERT INTO vfs_whiteouts (path, kind, rev, created_at) VALUES (?, ?, ?, ?)
         ON CONFLICT(path) DO UPDATE SET kind = excluded.kind, rev = excluded.rev, created_at = excluded.created_at`
      )
      .run(norm, kind, rev, now);
  }

  clearWhiteout(path: string): void {
    const norm = normalizePath(path);
    this.driver.prepare('DELETE FROM vfs_whiteouts WHERE path = ?').run(norm);
  }

  clearWhiteoutsUnder(prefix: string): void {
    const norm = normalizePath(prefix);
    if (norm === '/') {
      this.driver.prepare('DELETE FROM vfs_whiteouts').run();
      return;
    }
    this.driver
      .prepare('DELETE FROM vfs_whiteouts WHERE path = ? OR path LIKE ?')
      .run(norm, `${norm}/%`);
  }

  getWhiteout(path: string): WhiteoutEntry | undefined {
    const norm = normalizePath(path);
    const row = this.driver
      .prepare('SELECT path, kind, rev, created_at FROM vfs_whiteouts WHERE path = ?')
      .get<{ path: string; kind: WhiteoutKind; rev: number; created_at: number }>(norm);
    if (!row) return undefined;
    return {
      path: row.path,
      kind: row.kind,
      rev: Number(row.rev),
      createdAt: Number(row.created_at),
    };
  }

  listWhiteouts(): WhiteoutEntry[] {
    const rows = this.driver
      .prepare('SELECT path, kind, rev, created_at FROM vfs_whiteouts ORDER BY path ASC')
      .all<{ path: string; kind: WhiteoutKind; rev: number; created_at: number }>();
    return rows.map((r) => ({
      path: r.path,
      kind: r.kind,
      rev: Number(r.rev),
      createdAt: Number(r.created_at),
    }));
  }

  // ==================== Revision & GC ====================

  getRev(): number {
    return Number(this.getMeta('rev') ?? '0');
  }

  getChangesSince(rev: number): VfsChange[] {
    const rows = this.driver
      .prepare('SELECT rev, path, op, type, mtime_ms FROM vfs_changes WHERE rev > ? ORDER BY rev ASC')
      .all<{ rev: number; path: string; op: VfsChangeOp; type: FileType; mtime_ms: number }>(rev);
    return rows.map((r) => ({
      rev: Number(r.rev),
      path: r.path,
      op: r.op,
      type: r.type,
      mtimeMs: Number(r.mtime_ms),
    }));
  }

  /**
   * Collect unreferenced CAS blobs that are referenced by neither live chunks nor retained snapshots.
   */
  gc(): GcResult {
    return this.transaction(() => {
      const liveHashes = new Set<string>();
      const chunkRows = this.driver.prepare('SELECT DISTINCT hash FROM vfs_chunks').all<{ hash: string }>();
      for (const r of chunkRows) liveHashes.add(r.hash);

      const snapRows = this.driver.prepare('SELECT tree_json FROM vfs_snapshots').all<{ tree_json: string }>();
      for (const r of snapRows) {
        const payload = JSON.parse(r.tree_json) as SnapshotPayload;
        for (const node of Object.values(payload.nodes)) {
          if (node.chunks) {
            for (const ch of node.chunks) liveHashes.add(ch.hash);
          }
        }
      }

      const allBlobs = this.driver.prepare('SELECT hash, size FROM vfs_blobs').all<{ hash: string; size: number }>();
      const deleteBlob = this.driver.prepare('DELETE FROM vfs_blobs WHERE hash = ?');

      let removedBlobs = 0;
      let freedBytes = 0;
      for (const b of allBlobs) {
        if (!liveHashes.has(b.hash)) {
          deleteBlob.run(b.hash);
          removedBlobs++;
          freedBytes += Number(b.size);
        }
      }
      return { removedBlobs, freedBytes };
    });
  }

  close(): void {
    if (this.ownsDriver) {
      this.driver.close();
    }
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
