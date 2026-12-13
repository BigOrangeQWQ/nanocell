import { DatabaseSync, type SQLInputValue, type StatementSync } from 'node:sqlite';

export type SqlValue = string | number | bigint | Uint8Array | null;

export interface SqlRunResult {
  changes: number | bigint;
  lastInsertRowid: number | bigint;
}

export interface SqlStatement {
  run(...params: SqlValue[]): SqlRunResult;
  get<T = Record<string, unknown>>(...params: SqlValue[]): T | undefined;
  all<T = Record<string, unknown>>(...params: SqlValue[]): T[];
}

/**
 * Thin synchronous SQLite driver interface.
 * Keeps @nanocell/vfs decoupled from any specific runtime driver
 * (node:sqlite, bun:sqlite, better-sqlite3, @sqlite.org/sqlite-wasm, or Cloudflare DO SQLite).
 */
export interface SqliteDriver {
  exec(sql: string): void;
  prepare(sql: string): SqlStatement;
  close(): void;
}

export interface NodeSqliteDriverOptions {
  /** Path to `.db` file, or `':memory:'` for in-memory SQLite. Default: `':memory:'`. */
  filename?: string;
  /** Enable WAL journal mode for file-backed databases. Default: `true`. */
  wal?: boolean;
}

export class NodeSqliteDriver implements SqliteDriver {
  private readonly db: DatabaseSync;
  private readonly stmtCache = new Map<string, StatementSync>();

  constructor(opts: NodeSqliteDriverOptions = {}) {
    const filename = opts.filename ?? ':memory:';
    this.db = new DatabaseSync(filename);
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA temp_store = MEMORY;');
    if (filename !== ':memory:' && opts.wal !== false) {
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA synchronous = NORMAL;');
    }
  }

  exec(sql: string): void {
    this.db.exec(sql);
  }

  prepare(sql: string): SqlStatement {
    let stmt = this.stmtCache.get(sql);
    if (!stmt) {
      stmt = this.db.prepare(sql);
      this.stmtCache.set(sql, stmt);
    }
    const cached = stmt;
    return {
      run(...params: SqlValue[]): SqlRunResult {
        return cached.run(...(params as SQLInputValue[]));
      },
      get<T = Record<string, unknown>>(...params: SqlValue[]): T | undefined {
        return cached.get(...(params as SQLInputValue[])) as T | undefined;
      },
      all<T = Record<string, unknown>>(...params: SqlValue[]): T[] {
        return cached.all(...(params as SQLInputValue[])) as T[];
      },
    };
  }

  close(): void {
    this.stmtCache.clear();
    this.db.close();
  }
}
