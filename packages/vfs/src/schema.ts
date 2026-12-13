export const SCHEMA_VERSION = 1;
export const DEFAULT_CHUNK_SIZE = 64 * 1024; // 64 KiB — sweet spot for code & agent artifacts
export const ROOT_INO = 1;

/**
 * SQLite VFS Schema fusing:
 * - @cloudflare/dofs: inode/dirent split, SHA-256 CAS chunking, monotonic `rev` change log
 * - tursodatabase/agentfs: `vfs_whiteouts` (whiteout + opaque) for Copy-on-Write Overlay mode
 */
export const VFS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS vfs_meta (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vfs_nodes (
  ino INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL CHECK(type IN ('file', 'dir', 'symlink')),
  mode INTEGER NOT NULL,
  uid INTEGER NOT NULL DEFAULT 0,
  gid INTEGER NOT NULL DEFAULT 0,
  size INTEGER NOT NULL DEFAULT 0,
  nlink INTEGER NOT NULL DEFAULT 1,
  target TEXT,
  atime_ms INTEGER NOT NULL,
  mtime_ms INTEGER NOT NULL,
  ctime_ms INTEGER NOT NULL,
  rev INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS vfs_dirents (
  parent_ino INTEGER NOT NULL,
  name TEXT NOT NULL,
  ino INTEGER NOT NULL,
  PRIMARY KEY (parent_ino, name),
  FOREIGN KEY (parent_ino) REFERENCES vfs_nodes(ino) ON DELETE CASCADE,
  FOREIGN KEY (ino) REFERENCES vfs_nodes(ino) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_vfs_dirents_ino ON vfs_dirents(ino);

CREATE TABLE IF NOT EXISTS vfs_blobs (
  hash TEXT PRIMARY KEY,
  size INTEGER NOT NULL,
  data BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS vfs_chunks (
  ino INTEGER NOT NULL,
  chunk_idx INTEGER NOT NULL,
  hash TEXT NOT NULL,
  length INTEGER NOT NULL,
  PRIMARY KEY (ino, chunk_idx),
  FOREIGN KEY (ino) REFERENCES vfs_nodes(ino) ON DELETE CASCADE,
  FOREIGN KEY (hash) REFERENCES vfs_blobs(hash)
);

CREATE INDEX IF NOT EXISTS idx_vfs_chunks_hash ON vfs_chunks(hash);

CREATE TABLE IF NOT EXISTS vfs_changes (
  rev INTEGER PRIMARY KEY,
  path TEXT NOT NULL,
  op TEXT NOT NULL CHECK(op IN ('create', 'modify', 'delete', 'chmod', 'rename')),
  type TEXT NOT NULL CHECK(type IN ('file', 'dir', 'symlink')),
  mtime_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vfs_snapshots (
  id TEXT PRIMARY KEY,
  name TEXT,
  rev INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  node_count INTEGER NOT NULL,
  tree_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vfs_whiteouts (
  path TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('whiteout', 'opaque')),
  rev INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
`;
