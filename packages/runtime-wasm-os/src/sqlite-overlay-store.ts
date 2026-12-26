import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { DatabaseSync, type StatementSync } from 'node:sqlite';
import {
  CowDisk,
  ZeroBase,
  isZeroBlock,
  openDisk,
  readKwsparse,
  type BlockDevice,
  type CowDiskOptions,
  type KwsparseImage,
  type OverlayStore,
  type StoreIndex,
} from '@nanocell/unkernel';
import {
  acquireDiskLock,
  wrapIdempotentDiskClose,
  type DiskLockHandle,
} from './disk-lock.js';

export const COMPACT_DISK_BLOCK_SIZE = 4096;
const SQLITE_HEADER_MAGIC = Buffer.from('SQLite format 3\0', 'ascii');
const DATA_DISK_IDENTITY_PREFIX = 'kwdata-v1';
const SQLITE_IN_CLAUSE_BATCH = 500;
const EMPTY_BLOCK = new Uint8Array(0);

export interface SqliteOverlayMeta {
  identity?: string;
  size?: number;
  initialized: boolean;
  gen: number;
  uid?: string;
}

export interface CompactDataDiskOptions {
  /** Host diagnostics callback passed to `CowDisk`. */
  log?: (msg: string) => void;
  /** Persistence error callback passed to `CowDisk`. */
  onError?: (err: unknown) => void;
  /**
   * Acquire an exclusive cross-process lock (`<diskPath>.lock`) to prevent concurrent VMs
   * from mounting the same ext4 data disk read-write simultaneously. Default: `true`.
   */
  lock?: boolean;
}

/**
 * Returns `true` if `filePath` exists and begins with the 16-byte SQLite 3 file header.
 * Used to distinguish new compact SQLite sparse disks from legacy raw 4 GiB ext4 images.
 */
export async function isSqliteFile(filePath: string): Promise<boolean> {
  let fh: fs.FileHandle | null = null;
  try {
    fh = await fs.open(filePath, 'r');
    const buf = Buffer.alloc(SQLITE_HEADER_MAGIC.byteLength);
    const { bytesRead } = await fh.read(buf, 0, buf.byteLength, 0);
    return bytesRead === SQLITE_HEADER_MAGIC.byteLength && buf.equals(SQLITE_HEADER_MAGIC);
  } catch {
    return false;
  } finally {
    await fh?.close().catch(() => {});
  }
}

function makeIdentity(diskSize: number): string {
  return `${DATA_DISK_IDENTITY_PREFIX} size=${diskSize} bs=${COMPACT_DISK_BLOCK_SIZE}`;
}

function toUint8Array(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) {
    return value;
  }
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  throw new TypeError(`Unexpected SQLite BLOB value type: ${typeof value}`);
}

/**
 * Single-file SQLite-backed `OverlayStore` for `unkernel`'s `CowDisk`.
 *
 * Stores only allocated 4 KiB blocks (and 0-byte markers for explicit zero blocks), keeping
 * a 4 GiB logical ext4 data disk at ~2-4 MiB on disk across Windows, macOS, and Linux —
 * avoiding raw sparse file allocation pitfalls (such as NTFS zero-filling 4 GiB on Windows)
 * while supporting atomic flush transactions and space reclamation on `DISCARD`/`TRIM`.
 */
export class SqliteOverlayStore implements OverlayStore {
  readonly name: string;
  readonly filePath: string;

  private db: DatabaseSync | null = null;
  private stmtGetBlock: StatementSync | null = null;
  private stmtUpsertBlock: StatementSync | null = null;
  private stmtDeleteBlock: StatementSync | null = null;
  private stmtGetMeta: StatementSync | null = null;
  private stmtSetMeta: StatementSync | null = null;

  constructor(filePath: string) {
    this.filePath = path.resolve(filePath);
    this.name = `sqlite:${this.filePath}`;
  }

  private ensureDb(): DatabaseSync {
    if (this.db) return this.db;
    const db = new DatabaseSync(this.filePath);
    db.exec(`
      PRAGMA page_size = 4096;
      PRAGMA auto_vacuum = INCREMENTAL;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA busy_timeout = 5000;
      PRAGMA temp_store = MEMORY;
      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        val TEXT NOT NULL
      ) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS blocks (
        idx INTEGER PRIMARY KEY,
        data BLOB NOT NULL
      );
    `);
    this.db = db;
    this.stmtGetBlock = db.prepare('SELECT data FROM blocks WHERE idx = ?');
    this.stmtUpsertBlock = db.prepare('INSERT OR REPLACE INTO blocks (idx, data) VALUES (?, ?)');
    this.stmtDeleteBlock = db.prepare('DELETE FROM blocks WHERE idx = ?');
    this.stmtGetMeta = db.prepare('SELECT val FROM meta WHERE key = ?');
    this.stmtSetMeta = db.prepare('INSERT OR REPLACE INTO meta (key, val) VALUES (?, ?)');
    return db;
  }

  private getMetaValue(key: string): string | undefined {
    this.ensureDb();
    const row = this.stmtGetMeta!.get(key) as { val?: string } | undefined;
    return row?.val;
  }

  private runInTransaction<T>(fn: () => T): T {
    const db = this.ensureDb();
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // ignore rollback error when already rolled back
      }
      throw err;
    }
  }

  /** Read store metadata without loading block contents. */
  async readMeta(): Promise<SqliteOverlayMeta> {
    this.ensureDb();
    const identity = this.getMetaValue('identity');
    const sizeRaw = this.getMetaValue('size');
    const initRaw = this.getMetaValue('initialized');
    const genRaw = this.getMetaValue('gen');
    const uid = this.getMetaValue('uid');
    const size = sizeRaw !== undefined ? Number(sizeRaw) : undefined;
    const gen = genRaw !== undefined ? Number(genRaw) : 0;
    return {
      identity,
      size: size !== undefined && Number.isSafeInteger(size) && size > 0 ? size : undefined,
      initialized: initRaw === '1',
      gen: Number.isSafeInteger(gen) && gen >= 0 ? gen : 0,
      uid,
    };
  }

  async open(
    identity: string,
    opts?: { onMismatch?: 'clear' | 'refuse'; write?: boolean }
  ): Promise<StoreIndex> {
    const db = this.ensureDb();
    const onMismatch = opts?.onMismatch ?? 'refuse';
    const write = opts?.write ?? true;
    const meta = await this.readMeta();

    if (meta.identity !== undefined && meta.identity !== identity) {
      if (onMismatch === 'clear') {
        if (write) {
          this.runInTransaction(() => {
            db.exec('DELETE FROM blocks; DELETE FROM meta;');
            this.stmtSetMeta!.run('identity', identity);
          });
          db.exec('PRAGMA incremental_vacuum;');
        }
        return {
          keys: new Set<number>(),
          initialized: false,
          cleared: meta.identity,
          gen: 0,
        };
      }
      return {
        keys: new Set<number>(),
        initialized: meta.initialized,
        mismatch: meta.identity,
        gen: meta.gen,
        uid: meta.uid,
      };
    }

    if (meta.identity === undefined && write) {
      this.stmtSetMeta!.run('identity', identity);
    }

    const keys = new Set<number>();
    const stmt = db.prepare('SELECT idx FROM blocks');
    for (const row of stmt.iterate() as Iterable<{ idx: number }>) {
      keys.add(Number(row.idx));
    }

    return {
      keys,
      initialized: meta.initialized,
      gen: meta.gen,
      uid: meta.uid,
    };
  }

  /**
   * Atomically seed the store with initial 4 KiB blocks and mark it initialized.
   */
  async seed(
    entries: Iterable<readonly [number, Uint8Array]>,
    identity: string,
    diskSize: number
  ): Promise<string> {
    const db = this.ensureDb();
    const uid = crypto.randomBytes(16).toString('hex');
    this.runInTransaction(() => {
      db.exec('DELETE FROM blocks; DELETE FROM meta;');
      for (const [idx, data] of entries) {
        if (data.byteLength === 0 || isZeroBlock(data)) continue;
        this.stmtUpsertBlock!.run(idx, data);
      }
      this.stmtSetMeta!.run('identity', identity);
      this.stmtSetMeta!.run('size', String(diskSize));
      this.stmtSetMeta!.run('initialized', '1');
      this.stmtSetMeta!.run('uid', uid);
      this.stmtSetMeta!.run('gen', '0');
    });
    return uid;
  }

  async getBlocks(blocks: number[]): Promise<Map<number, Uint8Array>> {
    const out = new Map<number, Uint8Array>();
    if (blocks.length === 0) return out;
    const db = this.ensureDb();

    if (blocks.length === 1) {
      const idx = blocks[0]!;
      const row = this.stmtGetBlock!.get(idx) as { data?: unknown } | undefined;
      if (row && row.data !== undefined) {
        out.set(idx, toUint8Array(row.data));
      }
      return out;
    }

    for (let i = 0; i < blocks.length; i += SQLITE_IN_CLAUSE_BATCH) {
      const chunk = blocks.slice(i, i + SQLITE_IN_CLAUSE_BATCH);
      const placeholders = chunk.map(() => '?').join(',');
      const stmt = db.prepare(`SELECT idx, data FROM blocks WHERE idx IN (${placeholders})`);
      const rows = stmt.all(...chunk) as Array<{ idx: number; data: unknown }>;
      for (const row of rows) {
        out.set(Number(row.idx), toUint8Array(row.data));
      }
    }
    return out;
  }

  async save(
    puts: Array<[number, Uint8Array]>,
    dels: number[],
    meta?: { gen: number }
  ): Promise<void> {
    const db = this.ensureDb();
    this.runInTransaction(() => {
      for (const [idx, data] of puts) {
        // Compress all-zero blocks to a 0-byte BLOB while preserving the key so CowDisk's
        // `stored` index stays consistent (CowDisk treats 0-byte BLOBs as ZERO_BLOCK).
        const payload = data.byteLength === 0 || isZeroBlock(data) ? EMPTY_BLOCK : data;
        this.stmtUpsertBlock!.run(idx, payload);
      }
      for (const idx of dels) {
        this.stmtDeleteBlock!.run(idx);
      }
      if (meta !== undefined) {
        this.stmtSetMeta!.run('gen', String(meta.gen));
      }
    });

    if (dels.length > 0) {
      try {
        db.exec('PRAGMA incremental_vacuum;');
      } catch {
        // Non-fatal: space will be reclaimed on the next vacuum or close().
      }
    }
  }

  async clear(): Promise<void> {
    const db = this.ensureDb();
    this.runInTransaction(() => {
      db.exec('DELETE FROM blocks; DELETE FROM meta;');
    });
    try {
      db.exec('PRAGMA incremental_vacuum;');
    } catch {
      // ignore
    }
  }

  async close(): Promise<void> {
    const db = this.db;
    this.db = null;
    this.stmtGetBlock = null;
    this.stmtUpsertBlock = null;
    this.stmtDeleteBlock = null;
    this.stmtGetMeta = null;
    this.stmtSetMeta = null;
    if (!db) return;
    try {
      db.exec('PRAGMA incremental_vacuum;');
    } catch {
      // ignore
    }
    try {
      db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    } catch {
      // ignore
    }
    try {
      db.close();
    } catch {
      // ignore
    }
  }
}

/**
 * `CowDisk` subclass with an async `close()` hook that flushes dirty blocks and closes
 * its backing `SqliteOverlayStore` cleanly (truncating WAL and removing sidecars).
 */
export class SqliteCowDisk extends CowDisk {
  private closed = false;
  private lock: DiskLockHandle | null;

  constructor(base: ZeroBase, opts: CowDiskOptions, lock: DiskLockHandle | null = null) {
    super(base, opts);
    this.lock = lock;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    const lock = this.lock;
    this.lock = null;
    try {
      await this.flush();
    } finally {
      try {
        await this.store?.close?.();
      } finally {
        await lock?.release().catch(() => {});
      }
    }
  }
}

function* iterKwsparse4kBlocks(img: KwsparseImage): Generator<readonly [number, Uint8Array]> {
  if (img.blockSize === COMPACT_DISK_BLOCK_SIZE) {
    for (let i = 0; i < img.indices.length; i++) {
      const blk = img.block(i);
      if (!isZeroBlock(blk)) {
        yield [img.indices[i]!, blk] as const;
      }
    }
    return;
  }
  if (img.blockSize > COMPACT_DISK_BLOCK_SIZE && img.blockSize % COMPACT_DISK_BLOCK_SIZE === 0) {
    const subCount = img.blockSize / COMPACT_DISK_BLOCK_SIZE;
    for (let i = 0; i < img.indices.length; i++) {
      const blk = img.block(i);
      const baseIdx = img.indices[i]! * subCount;
      for (let j = 0; j < subCount; j++) {
        const sub = blk.subarray(j * COMPACT_DISK_BLOCK_SIZE, (j + 1) * COMPACT_DISK_BLOCK_SIZE);
        if (!isZeroBlock(sub)) {
          yield [baseIdx + j, sub] as const;
        }
      }
    }
    return;
  }
  throw new Error(
    `Unsupported kwsparse block size ${img.blockSize} (must be a multiple of ${COMPACT_DISK_BLOCK_SIZE})`
  );
}

async function cleanupSqliteTempFiles(tmpPath: string): Promise<void> {
  await Promise.all([
    fs.unlink(tmpPath).catch(() => {}),
    fs.unlink(`${tmpPath}-wal`).catch(() => {}),
    fs.unlink(`${tmpPath}-shm`).catch(() => {}),
  ]);
}

async function publishSeededFile(tmpPath: string, diskPath: string): Promise<boolean> {
  try {
    // Prefer atomic hard link so two concurrent processes racing on first boot never clobber
    // each other's already-initialized database.
    await fs.link(tmpPath, diskPath);
    await fs.unlink(tmpPath).catch(() => {});
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'EEXIST') {
      await cleanupSqliteTempFiles(tmpPath);
      return false;
    }
    if (code === 'EXDEV' || code === 'EPERM' || code === 'ENOTSUP' || code === 'ENOSYS') {
      // Fallback for filesystems without hard links (e.g. FAT32/exFAT).
      await fs.rename(tmpPath, diskPath);
      return true;
    }
    throw err;
  }
}

/**
 * Seed a brand-new compact SQLite sparse data disk at `diskPath` from a kwsparse template.
 * Returns `true` if this call created the file, or `false` if another process created it first.
 */
export async function seedCompactDataDisk(
  diskPath: string,
  templateBytes: Uint8Array
): Promise<boolean> {
  const img = await readKwsparse(templateBytes);
  const identity = makeIdentity(img.size);
  const tmpPath = `${diskPath}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const store = new SqliteOverlayStore(tmpPath);
  try {
    await store.seed(iterKwsparse4kBlocks(img), identity, img.size);
    await store.close();
    return await publishSeededFile(tmpPath, diskPath);
  } catch (err) {
    await store.close().catch(() => {});
    await cleanupSqliteTempFiles(tmpPath);
    throw err;
  }
}

/**
 * Open (or lazily seed and open) the OS Sandbox persistent data disk at `diskPath`:
 * - If `diskPath` already exists as a legacy raw ext4 image (non-SQLite), opens it via
 *   `unkernel`'s `openDisk()` for seamless backwards compatibility.
 * - Otherwise stores the 4 GiB logical disk in a compact SQLite sparse block file (~2-4 MiB
 *   on disk) via `SqliteOverlayStore` + `CowDisk(new ZeroBase(size), { store })`, supporting
 *   atomic flush transactions and `F_DISCARD` / `F_WRITE_ZEROES` space reclamation.
 */
export async function openCompactDataDisk(
  diskPath: string,
  getTemplate: () => Promise<Uint8Array | undefined> | Uint8Array | undefined,
  opts: CompactDataDiskOptions = {}
): Promise<BlockDevice | undefined> {
  const lock = opts.lock === false ? null : await acquireDiskLock(diskPath);
  try {
    let exists = true;
    try {
      await fs.access(diskPath);
    } catch {
      exists = false;
    }

    if (exists && !(await isSqliteFile(diskPath))) {
      // Preserve full backwards compatibility with existing raw ext4 `*-data.img` files,
      // wrapping `FileDisk.close()` so repeated close() calls are idempotent and release the lock.
      const legacy = await openDisk(diskPath);
      return wrapIdempotentDiskClose(legacy, lock);
    }

    let seeded = false;
    if (!exists) {
      const template = await getTemplate();
      if (!template) {
        await lock?.release().catch(() => {});
        return undefined;
      }
      seeded = await seedCompactDataDisk(diskPath, template);
    }

    const store = new SqliteOverlayStore(diskPath);
    try {
      let meta = await store.readMeta();
      if (!meta.initialized || meta.size === undefined) {
        // Handle an empty/uninitialized SQLite file (e.g. interrupted creation).
        const template = await getTemplate();
        if (!template) {
          await store.close();
          await lock?.release().catch(() => {});
          return undefined;
        }
        const img = await readKwsparse(template);
        const identity = makeIdentity(img.size);
        await store.seed(iterKwsparse4kBlocks(img), identity, img.size);
        seeded = true;
        meta = await store.readMeta();
      }

      const diskSize = meta.size!;
      const identity = meta.identity ?? makeIdentity(diskSize);
      const base = new ZeroBase(diskSize);
      base.identity = identity;

      const disk = new SqliteCowDisk(
        base,
        {
          store,
          log: opts.log,
          onError: opts.onError,
        },
        lock
      );
      await disk.open({ onMismatch: 'refuse' });
      disk.seeded = seeded;
      disk.identity = identity;
      return disk;
    } catch (err) {
      await store.close().catch(() => {});
      throw err;
    }
  } catch (err) {
    await lock?.release().catch(() => {});
    throw err;
  }
}
