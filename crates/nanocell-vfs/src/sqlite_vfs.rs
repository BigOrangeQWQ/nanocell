use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::path::{
    basename, dirname, join_path, normalize_path, resolve_symlink_target, split_path,
};
use crate::schema::{DEFAULT_CHUNK_SIZE, ROOT_INO, SCHEMA_VERSION, VFS_SCHEMA_SQL};
use crate::types::{
    DiffEntry, DiffKind, FileType, GcResult, MkdirOptions, RmOptions, SnapshotInfo, Vfs,
    VfsChange, VfsChangeOp, VfsDirent, VfsQuota, VfsStat, WhiteoutEntry, WhiteoutKind,
    WriteFileOptions, now_ms, run_transaction,
};

const MAX_SYMLINK_DEPTH: usize = 40;
const DEFAULT_FILE_MODE: u32 = 0o644;
const DEFAULT_DIR_MODE: u32 = 0o755;
const DEFAULT_SYMLINK_MODE: u32 = 0o777;
const MAX_SAFE_OFFSET: u64 = (1u64 << 53) - 1;
const CACHE_UNKNOWN: u8 = 0;
const CACHE_FALSE: u8 = 1;
const CACHE_TRUE: u8 = 2;

#[derive(Debug, Clone, Default)]
pub struct SqliteVfsOptions {
    /// Path to SQLite database file, or `None` for `:memory:`.
    pub filename: Option<PathBuf>,
    /// Chunk size in bytes for CAS splitting. Default: 64 KiB.
    pub chunk_size: Option<usize>,
    /// Optional resource guardrails.
    pub quota: VfsQuota,
    /// Enable WAL journal mode for file-backed databases. Default: `true`.
    pub wal: Option<bool>,
}

#[derive(Debug, Clone)]
struct NodeRow {
    ino: i64,
    file_type: FileType,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    nlink: u32,
    target: Option<String>,
    atime_ms: i64,
    mtime_ms: i64,
    ctime_ms: i64,
    rev: i64,
}

impl NodeRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let type_str: String = row.get("type")?;
        let file_type = FileType::from_db(&type_str).unwrap_or(FileType::File);
        Ok(Self {
            ino: row.get("ino")?,
            file_type,
            mode: row.get::<_, i64>("mode")? as u32,
            uid: row.get::<_, i64>("uid")? as u32,
            gid: row.get::<_, i64>("gid")? as u32,
            size: row.get::<_, i64>("size")? as u64,
            nlink: row.get::<_, i64>("nlink")? as u32,
            target: row.get("target")?,
            atime_ms: row.get("atime_ms")?,
            mtime_ms: row.get("mtime_ms")?,
            ctime_ms: row.get("ctime_ms")?,
            rev: row.get("rev")?,
        })
    }

    fn to_stat(&self) -> VfsStat {
        VfsStat {
            ino: self.ino,
            file_type: self.file_type,
            mode: self.mode,
            size: self.size,
            uid: self.uid,
            gid: self.gid,
            nlink: self.nlink,
            atime_ms: self.atime_ms,
            mtime_ms: self.mtime_ms,
            ctime_ms: self.ctime_ms,
            rev: self.rev,
        }
    }
}

#[derive(Debug, Clone)]
struct ChunkRow {
    chunk_idx: u64,
    hash: String,
    length: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotChunkRef {
    idx: u64,
    hash: String,
    length: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotNodeRecord {
    #[serde(rename = "type")]
    file_type: FileType,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    target: Option<String>,
    mtime_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunks: Option<Vec<SnapshotChunkRef>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotWhiteoutRecord {
    path: String,
    kind: WhiteoutKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotPayload {
    nodes: BTreeMap<String, SnapshotNodeRecord>,
    whiteouts: Vec<SnapshotWhiteoutRecord>,
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn content_digest(node: &SnapshotNodeRecord) -> Option<String> {
    match node.file_type {
        FileType::Dir => None,
        FileType::Symlink => Some(format!("symlink:{}", node.target.as_deref().unwrap_or(""))),
        FileType::File => {
            let chunks = node.chunks.as_deref().unwrap_or(&[]);
            if chunks.is_empty() {
                Some("empty".to_string())
            } else if chunks.len() == 1 {
                Some(chunks[0].hash.clone())
            } else {
                let joined = chunks
                    .iter()
                    .map(|c| format!("{}:{}:{}", c.idx, c.hash, c.length))
                    .collect::<Vec<_>>()
                    .join("|");
                Some(sha256_hex(joined.as_bytes()))
            }
        }
    }
}

pub struct SqliteVfs {
    conn: Connection,
    is_memory: bool,
    chunk_size: usize,
    quota: VfsQuota,
    open_inode_refs: HashMap<i64, usize>,
    tx_depth: usize,
    /// Fast-path empty-state hints (used only when `is_memory == true`, where no external handle can mutate the DB).
    non_root_nodes_cache: AtomicU8,
    whiteouts_cache: AtomicU8,
    /// Zero-SQL in-memory snapshots taken while an in-memory DB has no non-root nodes and no whiteouts.
    empty_snapshots: HashMap<String, SnapshotInfo>,
}

impl SqliteVfs {
    pub fn new(opts: SqliteVfsOptions) -> VfsResult<Self> {
        let (is_memory, conn) = match opts.filename.as_deref() {
            Some(p) if p.as_os_str() != ":memory:" => (false, Connection::open(p)?),
            _ => (true, Connection::open_in_memory()?),
        };

        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA temp_store = MEMORY;")?;
        if !is_memory && opts.wal.unwrap_or(true) {
            conn.execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;",
            )?;
        }
        conn.execute_batch(VFS_SCHEMA_SQL)?;

        let mut vfs = Self {
            conn,
            is_memory,
            chunk_size: DEFAULT_CHUNK_SIZE,
            quota: opts.quota,
            open_inode_refs: HashMap::new(),
            tx_depth: 0,
            non_root_nodes_cache: AtomicU8::new(if is_memory { CACHE_FALSE } else { CACHE_UNKNOWN }),
            whiteouts_cache: AtomicU8::new(if is_memory { CACHE_FALSE } else { CACHE_UNKNOWN }),
            empty_snapshots: HashMap::new(),
        };

        if let Some(existing) = vfs.get_meta("chunk_size")? {
            vfs.chunk_size = existing.parse::<usize>().map_err(|_| {
                VfsError::new(VfsErrorCode::Einval, "corrupt chunk_size in vfs_meta")
            })?;
        } else {
            let cs = opts.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
            if cs < 512 {
                return Err(VfsError::new(
                    VfsErrorCode::Einval,
                    "chunkSize must be an integer >= 512",
                ));
            }
            vfs.chunk_size = cs;
            vfs.set_meta("schema_version", &SCHEMA_VERSION.to_string())?;
            vfs.set_meta("rev", "0")?;
            vfs.set_meta("chunk_size", &cs.to_string())?;
        }

        vfs.ensure_root_node()?;
        Ok(vfs)
    }

    pub fn in_memory() -> VfsResult<Self> {
        Self::new(SqliteVfsOptions::default())
    }

    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    #[inline]
    fn invalidate_nodes_cache(&self) {
        self.non_root_nodes_cache
            .store(CACHE_UNKNOWN, Ordering::Relaxed);
    }

    #[inline]
    fn invalidate_whiteouts_cache(&self) {
        self.whiteouts_cache.store(CACHE_UNKNOWN, Ordering::Relaxed);
    }

    /// Returns `true` if any node other than the root directory (`/`) exists in this SQLite VFS.
    /// Zero-SQL O(1) fast path for in-memory databases (e.g. `OverlayVfs` upper layers).
    pub fn has_non_root_nodes(&self) -> VfsResult<bool> {
        if self.is_memory {
            match self.non_root_nodes_cache.load(Ordering::Relaxed) {
                CACHE_FALSE => return Ok(false),
                CACHE_TRUE => return Ok(true),
                _ => {}
            }
        }
        let mut stmt = self
            .conn
            .prepare_cached("SELECT 1 FROM vfs_nodes WHERE ino != ?1 LIMIT 1")?;
        let exists = stmt
            .query_row(params![ROOT_INO], |r| r.get::<_, i64>(0))
            .optional()?
            .is_some();
        if self.is_memory {
            self.non_root_nodes_cache.store(
                if exists { CACHE_TRUE } else { CACHE_FALSE },
                Ordering::Relaxed,
            );
        }
        Ok(exists)
    }

    fn get_meta(&self, key: &str) -> VfsResult<Option<String>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT v FROM vfs_meta WHERE k = ?1")?;
        let val = stmt.query_row(params![key], |r| r.get(0)).optional()?;
        Ok(val)
    }

    fn set_meta(&self, key: &str, value: &str) -> VfsResult<()> {
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO vfs_meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        )?;
        stmt.execute(params![key, value])?;
        Ok(())
    }

    fn ensure_root_node(&self) -> VfsResult<()> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT ino FROM vfs_nodes WHERE ino = ?1")?;
        let exists: Option<i64> = stmt.query_row(params![ROOT_INO], |r| r.get(0)).optional()?;
        if exists.is_none() {
            let now = now_ms();
            self.conn.execute(
                "INSERT INTO vfs_nodes (ino, type, mode, uid, gid, size, nlink, target, atime_ms, mtime_ms, ctime_ms, rev)
                 VALUES (?1, 'dir', ?2, 0, 0, 0, 2, NULL, ?3, ?4, ?5, 0)",
                params![ROOT_INO, DEFAULT_DIR_MODE as i64, now, now, now],
            )?;
        }
        Ok(())
    }

    fn next_rev(&self, path: &str, op: VfsChangeOp, file_type: FileType, now: i64) -> VfsResult<i64> {
        let current = self
            .get_meta("rev")?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let next = current + 1;
        self.set_meta("rev", &next.to_string())?;
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO vfs_changes (rev, path, op, type, mtime_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        stmt.execute(params![next, path, op.as_str(), file_type.as_str(), now])?;
        Ok(next)
    }

    fn get_node(&self, ino: i64) -> VfsResult<Option<NodeRow>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT * FROM vfs_nodes WHERE ino = ?1")?;
        let row = stmt
            .query_row(params![ino], NodeRow::from_row)
            .optional()?;
        Ok(row)
    }

    fn lookup_child(&self, parent_ino: i64, name: &str) -> VfsResult<Option<i64>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT ino FROM vfs_dirents WHERE parent_ino = ?1 AND name = ?2")?;
        let ino = stmt
            .query_row(params![parent_ino, name], |r| r.get(0))
            .optional()?;
        Ok(ino)
    }

    fn check_node_quota(&self, additional: usize) -> VfsResult<()> {
        if let Some(max_nodes) = self.quota.max_nodes {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT COUNT(*) FROM vfs_nodes")?;
            let current: i64 = stmt.query_row([], |r| r.get(0))?;
            if (current as usize) + additional > max_nodes {
                return Err(VfsError::new(
                    VfsErrorCode::Enospc,
                    format!("maxNodes quota exceeded ({max_nodes})"),
                ));
            }
        }
        Ok(())
    }

    fn check_size_quota(&self, new_size: u64, old_size: u64, path: &str) -> VfsResult<()> {
        if let Some(max_file) = self.quota.max_file_size {
            if new_size > max_file {
                return Err(VfsError::new(
                    VfsErrorCode::Enospc,
                    format!("maxFileSize quota exceeded ({max_file})"),
                )
                .with_path(path));
            }
        }
        if let Some(max_total) = self.quota.max_total_size {
            let mut stmt = self.conn.prepare_cached(
                "SELECT COALESCE(SUM(size), 0) FROM vfs_nodes WHERE type = 'file'",
            )?;
            let current_total: i64 = stmt.query_row([], |r| r.get(0))?;
            let next_total = (current_total as u64).saturating_sub(old_size).saturating_add(new_size);
            if next_total > max_total {
                return Err(VfsError::new(
                    VfsErrorCode::Enospc,
                    format!("maxTotalSize quota exceeded ({max_total})"),
                )
                .with_path(path));
            }
        }
        Ok(())
    }

    fn resolve_node(
        &self,
        input_path: &str,
        follow_last: bool,
        depth: usize,
    ) -> VfsResult<(NodeRow, String)> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(
                VfsError::new(VfsErrorCode::Eloop, "too many levels of symbolic links")
                    .with_path(input_path),
            );
        }
        let norm = normalize_path(input_path)?;
        if norm == "/" {
            let root = self
                .get_node(ROOT_INO)?
                .ok_or_else(|| VfsError::new(VfsErrorCode::Enoent, "root inode missing").with_path("/"))?;
            return Ok((root, "/".to_string()));
        }

        let parts = split_path(&norm)?;
        let mut current_ino = ROOT_INO;
        let mut current_path = "/".to_string();

        for (i, part) in parts.iter().enumerate() {
            let is_last = i == parts.len() - 1;
            let parent_node = self.get_node(current_ino)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(input_path)
            })?;
            if parent_node.file_type != FileType::Dir {
                return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                    .with_path(&current_path));
            }

            let child_ino = self.lookup_child(current_ino, part)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(input_path)
            })?;
            let child_node = self.get_node(child_ino)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(input_path)
            })?;

            let next_path = if current_path == "/" {
                format!("/{part}")
            } else {
                format!("{current_path}/{part}")
            };

            if child_node.file_type == FileType::Symlink && (!is_last || follow_last) {
                let target = child_node.target.as_deref().unwrap_or("");
                let resolved_target = resolve_symlink_target(&next_path, target)?;
                let remaining = &parts[i + 1..];
                let next_input = if remaining.is_empty() {
                    resolved_target
                } else {
                    let mut segs: Vec<&str> = Vec::with_capacity(remaining.len() + 1);
                    segs.push(&resolved_target);
                    for r in remaining {
                        segs.push(r.as_str());
                    }
                    join_path(&segs)?
                };
                return self.resolve_node(&next_input, follow_last, depth + 1);
            }

            current_ino = child_node.ino;
            current_path = next_path;
        }

        let final_node = self.get_node(current_ino)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, "no such file or directory").with_path(input_path)
        })?;
        Ok((final_node, current_path))
    }

    fn resolve_parent(&self, input_path: &str) -> VfsResult<(NodeRow, String, String)> {
        let norm = normalize_path(input_path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot resolve parent of root")
                    .with_path("/"),
            );
        }
        let parent_path = dirname(&norm)?;
        let name = basename(&norm)?;
        let (parent_node, canonical_parent) = self.resolve_node(&parent_path, true, 0)?;
        if parent_node.file_type != FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Enotdir, "not a directory").with_path(&parent_path),
            );
        }
        let canonical_path = if canonical_parent == "/" {
            format!("/{name}")
        } else {
            format!("{canonical_parent}/{name}")
        };
        Ok((parent_node, name, canonical_path))
    }

    fn put_blob(&self, data: &[u8]) -> VfsResult<String> {
        let hash = sha256_hex(data);
        let mut stmt = self.conn.prepare_cached(
            "INSERT OR IGNORE INTO vfs_blobs (hash, size, data) VALUES (?1, ?2, ?3)",
        )?;
        stmt.execute(params![hash, data.len() as i64, data])?;
        Ok(hash)
    }

    fn get_chunks(&self, ino: i64) -> VfsResult<Vec<ChunkRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT chunk_idx, hash, length FROM vfs_chunks WHERE ino = ?1 ORDER BY chunk_idx ASC",
        )?;
        let rows = stmt
            .query_map(params![ino], |r| {
                Ok(ChunkRow {
                    chunk_idx: r.get::<_, i64>(0)? as u64,
                    hash: r.get(1)?,
                    length: r.get::<_, i64>(2)? as usize,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn replace_all_chunks(&self, ino: i64, data: &[u8]) -> VfsResult<()> {
        {
            let mut del = self
                .conn
                .prepare_cached("DELETE FROM vfs_chunks WHERE ino = ?1")?;
            del.execute(params![ino])?;
        }
        if data.is_empty() {
            return Ok(());
        }
        let mut chunk_idx = 0i64;
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + self.chunk_size).min(data.len());
            let slice = &data[offset..end];
            let hash = self.put_blob(slice)?;
            let mut ins = self.conn.prepare_cached(
                "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)",
            )?;
            ins.execute(params![ino, chunk_idx, hash, slice.len() as i64])?;
            chunk_idx += 1;
            offset = end;
        }
        Ok(())
    }

    fn read_chunk_bytes(&self, ino: i64, chunk_idx: u64) -> VfsResult<Option<Vec<u8>>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT b.data FROM vfs_chunks c JOIN vfs_blobs b ON b.hash = c.hash WHERE c.ino = ?1 AND c.chunk_idx = ?2",
        )?;
        let data: Option<Vec<u8>> = stmt
            .query_row(params![ino, chunk_idx as i64], |r| r.get(0))
            .optional()?;
        Ok(data)
    }

    fn create_node(
        &self,
        file_type: FileType,
        mode: u32,
        rev: i64,
        now: i64,
        target: Option<&str>,
    ) -> VfsResult<i64> {
        self.check_node_quota(1)?;
        let nlink = if file_type == FileType::Dir { 2i64 } else { 1i64 };
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO vfs_nodes (type, mode, uid, gid, size, nlink, target, atime_ms, mtime_ms, ctime_ms, rev)
             VALUES (?1, ?2, 0, 0, 0, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        stmt.execute(params![
            file_type.as_str(),
            mode as i64,
            nlink,
            target,
            now,
            now,
            now,
            rev
        ])?;
        if self.is_memory {
            self.non_root_nodes_cache
                .store(CACHE_TRUE, Ordering::Relaxed);
        }
        Ok(self.conn.last_insert_rowid())
    }

    fn decrement_and_maybe_delete_node(&self, ino: i64) -> VfsResult<()> {
        let Some(node) = self.get_node(ino)? else {
            return Ok(());
        };
        let open_refs = self.open_inode_refs.get(&ino).copied().unwrap_or(0);
        if node.file_type == FileType::Dir {
            if open_refs > 0 {
                let mut stmt = self
                    .conn
                    .prepare_cached("UPDATE vfs_nodes SET nlink = 0 WHERE ino = ?1")?;
                stmt.execute(params![ino])?;
            } else {
                let mut stmt = self
                    .conn
                    .prepare_cached("DELETE FROM vfs_nodes WHERE ino = ?1")?;
                stmt.execute(params![ino])?;
                self.invalidate_nodes_cache();
            }
            return Ok(());
        }
        let next_nlink = node.nlink.saturating_sub(1);
        if next_nlink == 0 && open_refs == 0 {
            let mut stmt = self
                .conn
                .prepare_cached("DELETE FROM vfs_nodes WHERE ino = ?1")?;
            stmt.execute(params![ino])?;
            self.invalidate_nodes_cache();
        } else {
            let mut stmt = self
                .conn
                .prepare_cached("UPDATE vfs_nodes SET nlink = ?1 WHERE ino = ?2")?;
            stmt.execute(params![next_nlink as i64, ino])?;
        }
        Ok(())
    }

    fn write_inode_at_named(
        &mut self,
        ino: i64,
        offset: u64,
        data: &[u8],
        change_path: &str,
    ) -> VfsResult<usize> {
        if offset > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Efbig,
                "offset exceeds safe integer range",
            )
            .with_syscall("writeInodeAt"));
        }
        let end_off = offset.checked_add(data.len() as u64).ok_or_else(|| {
            VfsError::new(
                VfsErrorCode::Efbig,
                "write offset + length exceeds safe integer range",
            )
            .with_syscall("writeInodeAt")
        })?;
        if end_off > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Efbig,
                "write offset + length exceeds safe integer range",
            )
            .with_syscall("writeInodeAt"));
        }

        run_transaction(self, |this| {
            let node = this.get_node(ino)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                    .with_syscall("writeInodeAt")
            })?;
            if node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_syscall("writeInodeAt"),
                );
            }
            if data.is_empty() {
                return Ok(0);
            }

            let old_size = node.size;
            let new_size = old_size.max(end_off);
            this.check_size_quota(new_size, old_size, change_path)?;

            let cs = this.chunk_size as u64;
            let start_chunk = offset / cs;
            let end_chunk = (end_off - 1) / cs;

            for idx in start_chunk..=end_chunk {
                let chunk_base = idx * cs;
                let target_len = cs.min(new_size - chunk_base) as usize;
                let mut buf = vec![0u8; target_len];

                if let Some(existing) = this.read_chunk_bytes(ino, idx)? {
                    let copy_n = existing.len().min(target_len);
                    buf[..copy_n].copy_from_slice(&existing[..copy_n]);
                }

                let write_start = offset.saturating_sub(chunk_base) as usize;
                let write_end = (end_off - chunk_base).min(target_len as u64) as usize;
                let src_start = (chunk_base + write_start as u64 - offset) as usize;
                let copy_len = write_end - write_start;
                buf[write_start..write_end]
                    .copy_from_slice(&data[src_start..src_start + copy_len]);

                let hash = this.put_blob(&buf)?;
                let mut upsert = this.conn.prepare_cached(
                    "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(ino, chunk_idx) DO UPDATE SET hash = excluded.hash, length = excluded.length",
                )?;
                upsert.execute(params![ino, idx as i64, hash, buf.len() as i64])?;
            }

            let now = now_ms();
            let rev = this.next_rev(change_path, VfsChangeOp::Modify, FileType::File, now)?;
            let mut upd = this.conn.prepare_cached(
                "UPDATE vfs_nodes SET size = ?1, mtime_ms = ?2, ctime_ms = ?3, rev = ?4 WHERE ino = ?5",
            )?;
            upd.execute(params![new_size as i64, now, now, rev, ino])?;
            Ok(data.len())
        })
    }

    fn truncate_inode_named(&mut self, ino: i64, length: u64, change_path: &str) -> VfsResult<()> {
        if length > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Efbig,
                "truncate length exceeds safe integer range",
            )
            .with_syscall("truncateInode"));
        }

        run_transaction(self, |this| {
            let node = this.get_node(ino)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                    .with_syscall("truncateInode")
            })?;
            if node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_syscall("truncateInode"),
                );
            }
            let old_size = node.size;
            if length == old_size {
                return Ok(());
            }

            this.check_size_quota(length, old_size, change_path)?;

            if length == 0 {
                let mut del = this
                    .conn
                    .prepare_cached("DELETE FROM vfs_chunks WHERE ino = ?1")?;
                del.execute(params![ino])?;
            } else if length < old_size {
                let cs = this.chunk_size as u64;
                let last_idx = (length - 1) / cs;
                {
                    let mut del = this
                        .conn
                        .prepare_cached("DELETE FROM vfs_chunks WHERE ino = ?1 AND chunk_idx > ?2")?;
                    del.execute(params![ino, last_idx as i64])?;
                }
                let keep_len = (length - last_idx * cs) as usize;
                if let Some(existing) = this.read_chunk_bytes(ino, last_idx)? {
                    if existing.len() > keep_len {
                        let sliced = &existing[..keep_len];
                        let hash = this.put_blob(sliced)?;
                        let mut upsert = this.conn.prepare_cached(
                            "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)
                             ON CONFLICT(ino, chunk_idx) DO UPDATE SET hash = excluded.hash, length = excluded.length",
                        )?;
                        upsert.execute(params![ino, last_idx as i64, hash, sliced.len() as i64])?;
                    }
                }
            }

            let now = now_ms();
            let rev = this.next_rev(change_path, VfsChangeOp::Modify, FileType::File, now)?;
            let mut upd = this.conn.prepare_cached(
                "UPDATE vfs_nodes SET size = ?1, mtime_ms = ?2, ctime_ms = ?3, rev = ?4 WHERE ino = ?5",
            )?;
            upd.execute(params![length as i64, now, now, rev, ino])?;
            Ok(())
        })
    }

    fn mkdir_single(&mut self, norm_path: &str, mode: u32) -> VfsResult<()> {
        let (parent_node, name, canonical_path) = self.resolve_parent(norm_path)?;
        if self.lookup_child(parent_node.ino, &name)?.is_some() {
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path(norm_path)
                .with_syscall("mkdir"));
        }
        let now = now_ms();
        let rev = self.next_rev(&canonical_path, VfsChangeOp::Create, FileType::Dir, now)?;
        let ino = self.create_node(FileType::Dir, mode, rev, now, None)?;
        {
            let mut ins = self.conn.prepare_cached(
                "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
            )?;
            ins.execute(params![parent_node.ino, name, ino])?;
        }
        {
            let mut upd = self.conn.prepare_cached(
                "UPDATE vfs_nodes SET nlink = nlink + 1, mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
            )?;
            upd.execute(params![now, now, rev, parent_node.ino])?;
        }
        Ok(())
    }

    fn remove_dir_recursive(&mut self, root_dir_path: &str) -> VfsResult<()> {
        let mut stack: Vec<(String, bool)> = vec![(root_dir_path.to_string(), false)];
        while let Some((path, visited)) = stack.pop() {
            if visited {
                self.rmdir(&path, false)?;
                continue;
            }
            stack.push((path.clone(), true));
            let entries = self.readdir(&path)?;
            for entry in entries {
                let child_path = join_path(&[&path, &entry.name])?;
                if entry.file_type == FileType::Dir {
                    stack.push((child_path, false));
                } else {
                    self.unlink(&child_path)?;
                }
            }
        }
        Ok(())
    }

    fn capture_tree_payload(&self) -> VfsResult<SnapshotPayload> {
        let mut nodes = BTreeMap::new();
        let mut queue = VecDeque::new();
        queue.push_back((ROOT_INO, "/".to_string()));

        while let Some((dir_ino, dir_path)) = queue.pop_front() {
            let entries: Vec<(String, NodeRow)> = {
                let mut stmt = self.conn.prepare_cached(
                    "SELECT d.name, n.*
                     FROM vfs_dirents d
                     JOIN vfs_nodes n ON n.ino = d.ino
                     WHERE d.parent_ino = ?1
                     ORDER BY d.name ASC",
                )?;
                let rows = stmt
                    .query_map(params![dir_ino], |r| {
                        let name: String = r.get("name")?;
                        let node = NodeRow::from_row(r)?;
                        Ok((name, node))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };

            for (name, entry) in entries {
                let full_path = if dir_path == "/" {
                    format!("/{name}")
                } else {
                    format!("{dir_path}/{name}")
                };
                let chunks = if entry.file_type == FileType::File {
                    Some(
                        self.get_chunks(entry.ino)?
                            .into_iter()
                            .map(|c| SnapshotChunkRef {
                                idx: c.chunk_idx,
                                hash: c.hash,
                                length: c.length,
                            })
                            .collect(),
                    )
                } else {
                    None
                };
                let rec = SnapshotNodeRecord {
                    file_type: entry.file_type,
                    mode: entry.mode,
                    uid: entry.uid,
                    gid: entry.gid,
                    size: entry.size,
                    target: entry.target.clone(),
                    mtime_ms: entry.mtime_ms,
                    chunks,
                };
                nodes.insert(full_path.clone(), rec);
                if entry.file_type == FileType::Dir {
                    queue.push_back((entry.ino, full_path));
                }
            }
        }

        let whiteouts = self
            .list_whiteouts()?
            .into_iter()
            .map(|w| SnapshotWhiteoutRecord {
                path: w.path,
                kind: w.kind,
            })
            .collect();

        Ok(SnapshotPayload { nodes, whiteouts })
    }

    fn load_snapshot_payload(&self, snapshot_id: &str) -> VfsResult<SnapshotPayload> {
        if self.empty_snapshots.contains_key(snapshot_id) {
            return Ok(SnapshotPayload {
                nodes: BTreeMap::new(),
                whiteouts: Vec::new(),
            });
        }
        let mut stmt = self
            .conn
            .prepare_cached("SELECT tree_json FROM vfs_snapshots WHERE id = ?1")?;
        let json: Option<String> = stmt
            .query_row(params![snapshot_id], |r| r.get(0))
            .optional()?;
        let json = json.ok_or_else(|| {
            VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {snapshot_id}"),
            )
            .with_syscall("snapshot")
        })?;
        let payload: SnapshotPayload = serde_json::from_str(&json)?;
        Ok(payload)
    }

    // ==================== Whiteouts (for OverlayVfs) ====================

    pub fn set_whiteout(&mut self, path: &str, kind: WhiteoutKind) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        let now = now_ms();
        let rev = self.next_rev(
            &norm,
            VfsChangeOp::Delete,
            if kind == WhiteoutKind::Opaque {
                FileType::Dir
            } else {
                FileType::File
            },
            now,
        )?;
        let mut stmt = self.conn.prepare_cached(
            "INSERT INTO vfs_whiteouts (path, kind, rev, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(path) DO UPDATE SET kind = excluded.kind, rev = excluded.rev, created_at = excluded.created_at",
        )?;
        stmt.execute(params![norm, kind.as_str(), rev, now])?;
        if self.is_memory {
            self.whiteouts_cache.store(CACHE_TRUE, Ordering::Relaxed);
        }
        Ok(())
    }

    pub fn clear_whiteout(&mut self, path: &str) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        let mut stmt = self
            .conn
            .prepare_cached("DELETE FROM vfs_whiteouts WHERE path = ?1")?;
        stmt.execute(params![norm])?;
        self.invalidate_whiteouts_cache();
        Ok(())
    }

    pub fn clear_whiteouts_under(&mut self, prefix: &str) -> VfsResult<()> {
        let norm = normalize_path(prefix)?;
        if norm == "/" {
            self.conn.execute("DELETE FROM vfs_whiteouts", [])?;
            if self.is_memory {
                self.whiteouts_cache.store(CACHE_FALSE, Ordering::Relaxed);
            }
            return Ok(());
        }
        let like_pattern = format!("{norm}/%");
        let mut stmt = self
            .conn
            .prepare_cached("DELETE FROM vfs_whiteouts WHERE path = ?1 OR path LIKE ?2")?;
        stmt.execute(params![norm, like_pattern])?;
        self.invalidate_whiteouts_cache();
        Ok(())
    }

    pub fn get_whiteout(&self, path: &str) -> VfsResult<Option<WhiteoutEntry>> {
        if !self.has_whiteouts()? {
            return Ok(None);
        }
        let norm = normalize_path(path)?;
        let mut stmt = self.conn.prepare_cached(
            "SELECT path, kind, rev, created_at FROM vfs_whiteouts WHERE path = ?1",
        )?;
        let row = stmt
            .query_row(params![norm], |r| {
                let kind_str: String = r.get(1)?;
                Ok(WhiteoutEntry {
                    path: r.get(0)?,
                    kind: WhiteoutKind::from_db(&kind_str).unwrap_or(WhiteoutKind::Whiteout),
                    rev: r.get(2)?,
                    created_at: r.get(3)?,
                })
            })
            .optional()?;
        Ok(row)
    }

    pub fn has_whiteouts(&self) -> VfsResult<bool> {
        if self.is_memory {
            match self.whiteouts_cache.load(Ordering::Relaxed) {
                CACHE_FALSE => return Ok(false),
                CACHE_TRUE => return Ok(true),
                _ => {}
            }
        }
        let mut stmt = self
            .conn
            .prepare_cached("SELECT 1 FROM vfs_whiteouts LIMIT 1")?;
        let exists = stmt.query_row([], |r| r.get::<_, i64>(0)).optional()?.is_some();
        if self.is_memory {
            self.whiteouts_cache.store(
                if exists { CACHE_TRUE } else { CACHE_FALSE },
                Ordering::Relaxed,
            );
        }
        Ok(exists)
    }

    /// Return the direct child names under `dir_path` that have a `Whiteout` tombstone.
    pub fn list_child_whiteout_names(&self, dir_path: &str) -> VfsResult<HashSet<String>> {
        let norm = normalize_path(dir_path)?;
        let (like_pattern, prefix_len) = if norm == "/" {
            ("/%".to_string(), 1usize)
        } else {
            (format!("{norm}/%"), norm.len() + 1)
        };
        let mut stmt = self.conn.prepare_cached(
            "SELECT path FROM vfs_whiteouts WHERE kind = 'whiteout' AND path LIKE ?1",
        )?;
        let mut names = HashSet::new();
        let rows = stmt.query_map(params![like_pattern], |r| r.get::<_, String>(0))?;
        for row in rows {
            let p = row?;
            if let Some(rest) = p.get(prefix_len..)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                names.insert(rest.to_string());
            }
        }
        Ok(names)
    }

    pub fn list_whiteouts(&self) -> VfsResult<Vec<WhiteoutEntry>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT path, kind, rev, created_at FROM vfs_whiteouts ORDER BY path ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let kind_str: String = r.get(1)?;
                Ok(WhiteoutEntry {
                    path: r.get(0)?,
                    kind: WhiteoutKind::from_db(&kind_str).unwrap_or(WhiteoutKind::Whiteout),
                    rev: r.get(2)?,
                    created_at: r.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Convenience transaction wrapper with `&mut Self`.
    pub fn transaction<T>(&mut self, f: impl FnOnce(&mut Self) -> VfsResult<T>) -> VfsResult<T> {
        run_transaction(self, f)
    }
}

impl Vfs for SqliteVfs {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        let (node, _) = self.resolve_node(path, true, 0)?;
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readFile"),
            );
        }
        if node.size == 0 {
            return Ok(Vec::new());
        }
        self.read_inode_at(node.ino, 0, node.size as usize)
    }

    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "cannot write to root directory")
                    .with_path(path)
                    .with_syscall("writeFile"),
            );
        }

        run_transaction(self, |this| {
            if opts.recursive {
                let parent = dirname(&norm)?;
                if parent != "/" {
                    this.mkdir(
                        &parent,
                        MkdirOptions {
                            recursive: true,
                            mode: None,
                        },
                    )?;
                }
            }

            let (parent_node, name, canonical_path) = this.resolve_parent(&norm)?;
            let existing_ino = this.lookup_child(parent_node.ino, &name)?;
            let now = now_ms();

            if let Some(ino) = existing_ino {
                let existing_node = this.get_node(ino)?.ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory").with_path(path)
                })?;
                if existing_node.file_type == FileType::Symlink {
                    let target = existing_node.target.as_deref().unwrap_or("");
                    let target_path = resolve_symlink_target(&canonical_path, target)?;
                    return this.write_file(&target_path, data, opts);
                }
                if existing_node.file_type == FileType::Dir {
                    return Err(
                        VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                            .with_path(path)
                            .with_syscall("writeFile"),
                    );
                }

                this.check_size_quota(data.len() as u64, existing_node.size, &canonical_path)?;
                let rev =
                    this.next_rev(&canonical_path, VfsChangeOp::Modify, FileType::File, now)?;
                this.replace_all_chunks(ino, data)?;
                let next_mode = opts.mode.unwrap_or(existing_node.mode);
                let mut upd = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET size = ?1, mode = ?2, mtime_ms = ?3, ctime_ms = ?4, rev = ?5 WHERE ino = ?6",
                )?;
                upd.execute(params![data.len() as i64, next_mode as i64, now, now, rev, ino])?;
                return Ok(());
            }

            this.check_size_quota(data.len() as u64, 0, &canonical_path)?;
            let rev = this.next_rev(&canonical_path, VfsChangeOp::Create, FileType::File, now)?;
            let ino = this.create_node(
                FileType::File,
                opts.mode.unwrap_or(DEFAULT_FILE_MODE),
                rev,
                now,
                None,
            )?;
            {
                let mut ins = this.conn.prepare_cached(
                    "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
                )?;
                ins.execute(params![parent_node.ino, name, ino])?;
            }
            this.replace_all_chunks(ino, data)?;
            {
                let mut upd = this
                    .conn
                    .prepare_cached("UPDATE vfs_nodes SET size = ?1 WHERE ino = ?2")?;
                upd.execute(params![data.len() as i64, ino])?;
            }
            {
                let mut upd_p = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
                )?;
                upd_p.execute(params![now, now, rev, parent_node.ino])?;
            }
            Ok(())
        })
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        run_transaction(self, |this| {
            if !this.exists(path) {
                return this.write_file(path, data, WriteFileOptions::default());
            }
            let st = this.stat(path)?;
            if st.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_path(path)
                        .with_syscall("appendFile"),
                );
            }
            this.write_at(path, st.size, data)?;
            Ok(())
        })
    }

    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        run_transaction(self, |this| {
            let (node, canonical_path) = this.resolve_node(path, true, 0)?;
            if node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_path(path)
                        .with_syscall("truncate"),
                );
            }
            this.truncate_inode_named(node.ino, length, &canonical_path)
        })
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        let (node, _) = self.resolve_node(path, true, 0)?;
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readAt"),
            );
        }
        self.read_inode_at(node.ino, offset, length)
    }

    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        let (node, _) = self.resolve_node(path, true, 0)?;
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_path(path)
                    .with_syscall("readAt"),
            );
        }
        self.read_inode_at_into(node.ino, offset, dst)
    }

    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        run_transaction(self, |this| {
            let (node, canonical_path) = this.resolve_node(path, true, 0)?;
            if node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_path(path)
                        .with_syscall("writeAt"),
                );
            }
            this.write_inode_at_named(node.ino, offset, data, &canonical_path)
        })
    }

    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            if opts.recursive {
                return Ok(());
            }
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path("/")
                .with_syscall("mkdir"));
        }

        run_transaction(self, |this| {
            let mode = opts.mode.unwrap_or(DEFAULT_DIR_MODE);
            if opts.recursive {
                let parts = split_path(&norm)?;
                let mut acc = String::new();
                for part in parts {
                    acc.push('/');
                    acc.push_str(&part);
                    if this.exists(&acc) {
                        let st = this.stat(&acc)?;
                        if st.file_type != FileType::Dir {
                            return Err(VfsError::new(
                                VfsErrorCode::Eexist,
                                "non-directory exists at path",
                            )
                            .with_path(&acc)
                            .with_syscall("mkdir"));
                        }
                        continue;
                    }
                    this.mkdir_single(&acc, mode)?;
                }
                return Ok(());
            }
            this.mkdir_single(&norm, mode)
        })
    }

    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        let (node, _) = self.resolve_node(path, true, 0)?;
        if node.file_type != FileType::Dir {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                .with_path(path)
                .with_syscall("readdir"));
        }
        self.readdir_inode(node.ino)
    }

    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot remove root directory")
                    .with_path("/")
                    .with_syscall("rmdir"),
            );
        }
        let (node, _) = self.resolve_node(&norm, false, 0)?;
        if node.file_type != FileType::Dir {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                .with_path(path)
                .with_syscall("rmdir"));
        }
        if recursive {
            return self.rm(
                &norm,
                RmOptions {
                    recursive: true,
                    force: false,
                },
            );
        }

        run_transaction(self, |this| {
            let child_count: i64 = {
                let mut stmt = this
                    .conn
                    .prepare_cached("SELECT COUNT(*) FROM vfs_dirents WHERE parent_ino = ?1")?;
                stmt.query_row(params![node.ino], |r| r.get(0))?
            };
            if child_count > 0 {
                return Err(
                    VfsError::new(VfsErrorCode::Enotempty, "directory not empty")
                        .with_path(path)
                        .with_syscall("rmdir"),
                );
            }
            let (parent_node, name, canonical_path) = this.resolve_parent(&norm)?;
            let now = now_ms();
            let rev = this.next_rev(&canonical_path, VfsChangeOp::Delete, FileType::Dir, now)?;
            {
                let mut del = this
                    .conn
                    .prepare_cached("DELETE FROM vfs_dirents WHERE parent_ino = ?1 AND name = ?2")?;
                del.execute(params![parent_node.ino, name])?;
            }
            this.decrement_and_maybe_delete_node(node.ino)?;
            {
                let mut upd = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET nlink = MAX(2, nlink - 1), mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
                )?;
                upd.execute(params![now, now, rev, parent_node.ino])?;
            }
            Ok(())
        })
    }

    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let (node, _) = self.resolve_node(path, true, 0)?;
        Ok(node.to_stat())
    }

    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        let (node, _) = self.resolve_node(path, false, 0)?;
        Ok(node.to_stat())
    }

    fn exists(&mut self, path: &str) -> bool {
        self.resolve_node(path, true, 0).is_ok()
    }

    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "cannot unlink root directory")
                    .with_path("/")
                    .with_syscall("unlink"),
            );
        }
        run_transaction(self, |this| {
            let (parent_node, name, canonical_path) = this.resolve_parent(&norm)?;
            let child_ino = this.lookup_child(parent_node.ino, &name)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(path)
                    .with_syscall("unlink")
            })?;
            let child = this.get_node(child_ino)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(path)
                    .with_syscall("unlink")
            })?;
            if child.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "cannot unlink a directory")
                        .with_path(path)
                        .with_syscall("unlink"),
                );
            }
            let now = now_ms();
            let rev =
                this.next_rev(&canonical_path, VfsChangeOp::Delete, child.file_type, now)?;
            {
                let mut del = this
                    .conn
                    .prepare_cached("DELETE FROM vfs_dirents WHERE parent_ino = ?1 AND name = ?2")?;
                del.execute(params![parent_node.ino, name])?;
            }
            this.decrement_and_maybe_delete_node(child_ino)?;
            {
                let mut upd = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
                )?;
                upd.execute(params![now, now, rev, parent_node.ino])?;
            }
            Ok(())
        })
    }

    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot remove root directory")
                    .with_path("/")
                    .with_syscall("rm"),
            );
        }

        run_transaction(self, |this| {
            let node = match this.resolve_node(&norm, false, 0) {
                Ok((n, _)) => n,
                Err(e) if opts.force && e.is_code(VfsErrorCode::Enoent) => return Ok(()),
                Err(e) => return Err(e),
            };
            if node.file_type != FileType::Dir {
                return this.unlink(&norm);
            }
            if !opts.recursive {
                return Err(VfsError::new(
                    VfsErrorCode::Eisdir,
                    "is a directory (use recursive: true)",
                )
                .with_path(path)
                .with_syscall("rm"));
            }
            this.remove_dir_recursive(&norm)
        })
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        let src_norm = normalize_path(old_path)?;
        let dst_norm = normalize_path(new_path)?;
        if src_norm == "/" || dst_norm == "/" {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "cannot rename root directory")
                    .with_path(old_path)
                    .with_syscall("rename"),
            );
        }
        if src_norm == dst_norm {
            self.resolve_node(&src_norm, false, 0)?;
            return Ok(());
        }

        run_transaction(self, |this| {
            let (src_parent, src_name, src_canonical) = this.resolve_parent(&src_norm)?;
            let src_ino = this
                .lookup_child(src_parent.ino, &src_name)?
                .ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                        .with_path(old_path)
                        .with_syscall("rename")
                })?;
            let src_node = this.get_node(src_ino)?.ok_or_else(|| {
                VfsError::new(VfsErrorCode::Enoent, "no such file or directory")
                    .with_path(old_path)
                    .with_syscall("rename")
            })?;

            let (dst_parent, dst_name, dst_canonical) = this.resolve_parent(&dst_norm)?;

            if src_node.file_type == FileType::Dir
                && (dst_canonical == src_canonical
                    || dst_canonical.starts_with(&format!("{src_canonical}/")))
            {
                return Err(
                    VfsError::new(VfsErrorCode::Einval, "cannot move a directory into itself")
                        .with_path(new_path)
                        .with_syscall("rename"),
                );
            }

            if let Some(existing_dst_ino) = this.lookup_child(dst_parent.ino, &dst_name)? {
                if existing_dst_ino == src_ino {
                    return Ok(());
                }
                let existing_dst = this.get_node(existing_dst_ino)?.ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, "target inode missing")
                        .with_path(new_path)
                        .with_syscall("rename")
                })?;
                if existing_dst.file_type == FileType::Dir {
                    if src_node.file_type != FileType::Dir {
                        return Err(VfsError::new(
                            VfsErrorCode::Eisdir,
                            "cannot overwrite directory with non-directory",
                        )
                        .with_path(new_path)
                        .with_syscall("rename"));
                    }
                    let cnt: i64 = {
                        let mut stmt = this.conn.prepare_cached(
                            "SELECT COUNT(*) FROM vfs_dirents WHERE parent_ino = ?1",
                        )?;
                        stmt.query_row(params![existing_dst_ino], |r| r.get(0))?
                    };
                    if cnt > 0 {
                        return Err(VfsError::new(
                            VfsErrorCode::Enotempty,
                            "target directory not empty",
                        )
                        .with_path(new_path)
                        .with_syscall("rename"));
                    }
                } else if src_node.file_type == FileType::Dir {
                    return Err(VfsError::new(
                        VfsErrorCode::Enotdir,
                        "cannot overwrite non-directory with directory",
                    )
                    .with_path(new_path)
                    .with_syscall("rename"));
                }

                {
                    let mut del = this.conn.prepare_cached(
                        "DELETE FROM vfs_dirents WHERE parent_ino = ?1 AND name = ?2",
                    )?;
                    del.execute(params![dst_parent.ino, dst_name])?;
                }
                this.decrement_and_maybe_delete_node(existing_dst_ino)?;
            }

            let now = now_ms();
            let rev =
                this.next_rev(&dst_canonical, VfsChangeOp::Rename, src_node.file_type, now)?;

            {
                let mut del = this
                    .conn
                    .prepare_cached("DELETE FROM vfs_dirents WHERE parent_ino = ?1 AND name = ?2")?;
                del.execute(params![src_parent.ino, src_name])?;
            }
            {
                let mut ins = this.conn.prepare_cached(
                    "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
                )?;
                ins.execute(params![dst_parent.ino, dst_name, src_ino])?;
            }
            {
                let mut upd = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET ctime_ms = ?1, rev = ?2 WHERE ino = ?3",
                )?;
                upd.execute(params![now, rev, src_ino])?;
            }
            {
                let mut upd_sp = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
                )?;
                upd_sp.execute(params![now, now, rev, src_parent.ino])?;
                if dst_parent.ino != src_parent.ino {
                    upd_sp.execute(params![now, now, rev, dst_parent.ino])?;
                }
            }
            Ok(())
        })
    }

    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        run_transaction(self, |this| {
            let (src_node, _) = this.resolve_node(src, true, 0)?;
            if src_node.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "cannot copyFile a directory")
                        .with_path(src)
                        .with_syscall("copyFile"),
                );
            }
            let src_chunks = this.get_chunks(src_node.ino)?;
            let (parent_node, name, canonical_path) = this.resolve_parent(dst)?;
            let existing_ino = this.lookup_child(parent_node.ino, &name)?;
            let now = now_ms();
            let src_size = src_node.size;

            if let Some(ino) = existing_ino {
                let existing_node = this.get_node(ino)?.ok_or_else(|| {
                    VfsError::new(VfsErrorCode::Enoent, "target inode missing").with_path(dst)
                })?;
                if existing_node.file_type == FileType::Dir {
                    return Err(VfsError::new(
                        VfsErrorCode::Eisdir,
                        "cannot overwrite directory with copyFile",
                    )
                    .with_path(dst)
                    .with_syscall("copyFile"));
                }
                this.check_size_quota(src_size, existing_node.size, &canonical_path)?;
                let rev =
                    this.next_rev(&canonical_path, VfsChangeOp::Modify, FileType::File, now)?;
                {
                    let mut del = this
                        .conn
                        .prepare_cached("DELETE FROM vfs_chunks WHERE ino = ?1")?;
                    del.execute(params![ino])?;
                }
                {
                    let mut ins = this.conn.prepare_cached(
                        "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)",
                    )?;
                    for ch in &src_chunks {
                        ins.execute(params![ino, ch.chunk_idx as i64, ch.hash, ch.length as i64])?;
                    }
                }
                {
                    let mut upd = this.conn.prepare_cached(
                        "UPDATE vfs_nodes SET size = ?1, mode = ?2, mtime_ms = ?3, ctime_ms = ?4, rev = ?5 WHERE ino = ?6",
                    )?;
                    upd.execute(params![
                        src_size as i64,
                        src_node.mode as i64,
                        now,
                        now,
                        rev,
                        ino
                    ])?;
                }
                return Ok(());
            }

            this.check_size_quota(src_size, 0, &canonical_path)?;
            let rev = this.next_rev(&canonical_path, VfsChangeOp::Create, FileType::File, now)?;
            let dst_ino = this.create_node(FileType::File, src_node.mode, rev, now, None)?;
            {
                let mut ins = this.conn.prepare_cached(
                    "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
                )?;
                ins.execute(params![parent_node.ino, name, dst_ino])?;
            }
            {
                let mut ins = this.conn.prepare_cached(
                    "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)",
                )?;
                for ch in &src_chunks {
                    ins.execute(params![
                        dst_ino,
                        ch.chunk_idx as i64,
                        ch.hash,
                        ch.length as i64
                    ])?;
                }
            }
            {
                let mut upd = this
                    .conn
                    .prepare_cached("UPDATE vfs_nodes SET size = ?1 WHERE ino = ?2")?;
                upd.execute(params![src_size as i64, dst_ino])?;
            }
            Ok(())
        })
    }

    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        run_transaction(self, |this| {
            let (node, canonical_path) = this.resolve_node(path, true, 0)?;
            let now = now_ms();
            let rev = this.next_rev(&canonical_path, VfsChangeOp::Chmod, node.file_type, now)?;
            let mut upd = this.conn.prepare_cached(
                "UPDATE vfs_nodes SET mode = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
            )?;
            upd.execute(params![(mode & 0o7777) as i64, now, rev, node.ino])?;
            Ok(())
        })
    }

    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        run_transaction(self, |this| {
            let (node, _) = this.resolve_node(path, true, 0)?;
            let mut upd = this
                .conn
                .prepare_cached("UPDATE vfs_nodes SET atime_ms = ?1, mtime_ms = ?2 WHERE ino = ?3")?;
            upd.execute(params![atime_ms, mtime_ms, node.ino])?;
            Ok(())
        })
    }

    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        let norm = normalize_path(link_path)?;
        if norm == "/" {
            return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                .with_path("/")
                .with_syscall("symlink"));
        }
        run_transaction(self, |this| {
            let (parent_node, name, canonical_path) = this.resolve_parent(&norm)?;
            if this.lookup_child(parent_node.ino, &name)?.is_some() {
                return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                    .with_path(link_path)
                    .with_syscall("symlink"));
            }
            let now = now_ms();
            let rev =
                this.next_rev(&canonical_path, VfsChangeOp::Create, FileType::Symlink, now)?;
            let ino = this.create_node(
                FileType::Symlink,
                DEFAULT_SYMLINK_MODE,
                rev,
                now,
                Some(target),
            )?;
            {
                let mut upd = this
                    .conn
                    .prepare_cached("UPDATE vfs_nodes SET size = ?1 WHERE ino = ?2")?;
                upd.execute(params![target.len() as i64, ino])?;
            }
            {
                let mut ins = this.conn.prepare_cached(
                    "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
                )?;
                ins.execute(params![parent_node.ino, name, ino])?;
            }
            Ok(())
        })
    }

    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        let (node, _) = self.resolve_node(path, false, 0)?;
        if node.file_type != FileType::Symlink {
            return Err(
                VfsError::new(VfsErrorCode::Einval, "invalid argument (not a symlink)")
                    .with_path(path)
                    .with_syscall("readlink"),
            );
        }
        Ok(node.target.unwrap_or_default())
    }

    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        let (_, canonical_path) = self.resolve_node(path, true, 0)?;
        Ok(canonical_path)
    }

    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        run_transaction(self, |this| {
            let (node, _) = this.resolve_node(existing_path, false, 0)?;
            if node.file_type == FileType::Dir {
                return Err(VfsError::new(
                    VfsErrorCode::Eacces,
                    "hard links to directories are not permitted",
                )
                .with_path(existing_path)
                .with_syscall("link"));
            }
            let (parent_node, name, canonical_path) = this.resolve_parent(new_path)?;
            if this.lookup_child(parent_node.ino, &name)?.is_some() {
                return Err(VfsError::new(VfsErrorCode::Eexist, "file already exists")
                    .with_path(new_path)
                    .with_syscall("link"));
            }
            let now = now_ms();
            let rev =
                this.next_rev(&canonical_path, VfsChangeOp::Create, node.file_type, now)?;
            {
                let mut ins = this.conn.prepare_cached(
                    "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
                )?;
                ins.execute(params![parent_node.ino, name, node.ino])?;
            }
            {
                let mut upd = this.conn.prepare_cached(
                    "UPDATE vfs_nodes SET nlink = nlink + 1, ctime_ms = ?1, rev = ?2 WHERE ino = ?3",
                )?;
                upd.execute(params![now, rev, node.ino])?;
            }
            Ok(())
        })
    }

    fn begin_tx(&mut self) -> VfsResult<()> {
        let depth = self.tx_depth;
        if depth == 0 {
            self.conn.execute_batch("BEGIN IMMEDIATE")?;
        } else {
            self.conn
                .execute_batch(&format!("SAVEPOINT vfs_sp_{depth}"))?;
        }
        self.tx_depth += 1;
        Ok(())
    }

    fn commit_tx(&mut self) -> VfsResult<()> {
        self.tx_depth = self.tx_depth.saturating_sub(1);
        let depth = self.tx_depth;
        if depth == 0 {
            self.conn.execute_batch("COMMIT")?;
        } else {
            self.conn
                .execute_batch(&format!("RELEASE SAVEPOINT vfs_sp_{depth}"))?;
        }
        Ok(())
    }

    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.tx_depth = self.tx_depth.saturating_sub(1);
        let depth = self.tx_depth;
        if depth == 0 {
            self.conn.execute_batch("ROLLBACK")?;
        } else {
            self.conn.execute_batch(&format!(
                "ROLLBACK TO SAVEPOINT vfs_sp_{depth}; RELEASE SAVEPOINT vfs_sp_{depth}"
            ))?;
        }
        self.invalidate_nodes_cache();
        self.invalidate_whiteouts_cache();
        Ok(())
    }

    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<SnapshotInfo> {
        if self.is_memory && !self.has_non_root_nodes()? && !self.has_whiteouts()? {
            let id = Uuid::new_v4().to_string();
            let rev = self.get_rev()?;
            let info = SnapshotInfo {
                id: id.clone(),
                name: name.map(|s| s.to_string()),
                rev,
                created_at: now_ms(),
                node_count: 0,
            };
            self.empty_snapshots.insert(id, info.clone());
            return Ok(info);
        }
        run_transaction(self, |this| {
            let id = Uuid::new_v4().to_string();
            let rev = this.get_rev()?;
            let created_at = now_ms();
            let payload = this.capture_tree_payload()?;
            let node_count = payload.nodes.len();
            let tree_json = serde_json::to_string(&payload)?;
            let mut stmt = this.conn.prepare_cached(
                "INSERT INTO vfs_snapshots (id, name, rev, created_at, node_count, tree_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            stmt.execute(params![
                id,
                name,
                rev,
                created_at,
                node_count as i64,
                tree_json
            ])?;
            Ok(SnapshotInfo {
                id,
                name: name.map(|s| s.to_string()),
                rev,
                created_at,
                node_count,
            })
        })
    }

    fn list_snapshots(&mut self) -> VfsResult<Vec<SnapshotInfo>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, name, rev, created_at, node_count FROM vfs_snapshots ORDER BY created_at ASC, rev ASC",
        )?;
        let mut rows = stmt
            .query_map([], |r| {
                Ok(SnapshotInfo {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    rev: r.get(2)?,
                    created_at: r.get(3)?,
                    node_count: r.get::<_, i64>(4)? as usize,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if !self.empty_snapshots.is_empty() {
            rows.extend(self.empty_snapshots.values().cloned());
            rows.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.rev.cmp(&b.rev)));
        }
        Ok(rows)
    }

    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        if self.is_memory
            && self.empty_snapshots.contains_key(snapshot_id)
            && !self.has_non_root_nodes()?
            && !self.has_whiteouts()?
        {
            return Ok(());
        }
        run_transaction(self, |this| {
            let payload = this.load_snapshot_payload(snapshot_id)?;
            let now = now_ms();
            let rev = this.next_rev("/", VfsChangeOp::Modify, FileType::Dir, now)?;

            this.conn.execute("DELETE FROM vfs_dirents", [])?;
            this.conn.execute("DELETE FROM vfs_chunks", [])?;
            this.conn
                .execute("DELETE FROM vfs_nodes WHERE ino != ?1", params![ROOT_INO])?;
            this.conn.execute("DELETE FROM vfs_whiteouts", [])?;
            this.conn.execute(
                "UPDATE vfs_nodes SET nlink = 2, mtime_ms = ?1, ctime_ms = ?2, rev = ?3 WHERE ino = ?4",
                params![now, now, rev, ROOT_INO],
            )?;

            let mut path_to_ino: HashMap<String, i64> = HashMap::new();
            path_to_ino.insert("/".to_string(), ROOT_INO);

            let mut sorted_paths: Vec<&String> = payload.nodes.keys().collect();
            sorted_paths.sort_by(|a, b| {
                let da = a.split('/').count();
                let db = b.split('/').count();
                da.cmp(&db).then_with(|| a.cmp(b))
            });

            for full_path in sorted_paths {
                let rec = &payload.nodes[full_path];
                let parent_path = dirname(full_path)?;
                let parent_ino = *path_to_ino.get(&parent_path).ok_or_else(|| {
                    VfsError::new(
                        VfsErrorCode::Einval,
                        format!("corrupt snapshot: missing parent for {full_path}"),
                    )
                })?;
                let nlink = if rec.file_type == FileType::Dir {
                    2i64
                } else {
                    1i64
                };
                {
                    let mut ins = this.conn.prepare_cached(
                        "INSERT INTO vfs_nodes (type, mode, uid, gid, size, nlink, target, atime_ms, mtime_ms, ctime_ms, rev)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    )?;
                    ins.execute(params![
                        rec.file_type.as_str(),
                        rec.mode as i64,
                        rec.uid as i64,
                        rec.gid as i64,
                        rec.size as i64,
                        nlink,
                        rec.target,
                        rec.mtime_ms,
                        rec.mtime_ms,
                        now,
                        rev
                    ])?;
                }
                let ino = this.conn.last_insert_rowid();
                path_to_ino.insert(full_path.clone(), ino);
                {
                    let mut ins_d = this.conn.prepare_cached(
                        "INSERT INTO vfs_dirents (parent_ino, name, ino) VALUES (?1, ?2, ?3)",
                    )?;
                    ins_d.execute(params![parent_ino, basename(full_path)?, ino])?;
                }
                if rec.file_type == FileType::File {
                    if let Some(chunks) = &rec.chunks {
                        let mut ins_c = this.conn.prepare_cached(
                            "INSERT INTO vfs_chunks (ino, chunk_idx, hash, length) VALUES (?1, ?2, ?3, ?4)",
                        )?;
                        for ch in chunks {
                            ins_c.execute(params![
                                ino,
                                ch.idx as i64,
                                ch.hash,
                                ch.length as i64
                            ])?;
                        }
                    }
                }
            }

            {
                let mut ins_w = this.conn.prepare_cached(
                    "INSERT INTO vfs_whiteouts (path, kind, rev, created_at) VALUES (?1, ?2, ?3, ?4)",
                )?;
                for w in &payload.whiteouts {
                    ins_w.execute(params![w.path, w.kind.as_str(), rev, now])?;
                }
            }
            this.invalidate_nodes_cache();
            this.invalidate_whiteouts_cache();
            Ok(())
        })
    }

    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<DiffEntry>> {
        let from_payload = self.load_snapshot_payload(from_snapshot_id)?;
        let to_payload = match to_snapshot_id {
            Some(id) => self.load_snapshot_payload(id)?,
            None => self.capture_tree_payload()?,
        };

        let mut all_paths: Vec<String> = from_payload
            .nodes
            .keys()
            .chain(to_payload.nodes.keys())
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        all_paths.sort();

        let mut entries = Vec::new();
        for p in all_paths {
            match (from_payload.nodes.get(&p), to_payload.nodes.get(&p)) {
                (None, Some(new_node)) => entries.push(DiffEntry {
                    path: p,
                    kind: DiffKind::Added,
                    file_type: new_node.file_type,
                    old_size: None,
                    new_size: Some(new_node.size),
                    old_hash: None,
                    new_hash: Some(content_digest(new_node)),
                }),
                (Some(old_node), None) => entries.push(DiffEntry {
                    path: p,
                    kind: DiffKind::Deleted,
                    file_type: old_node.file_type,
                    old_size: Some(old_node.size),
                    new_size: None,
                    old_hash: Some(content_digest(old_node)),
                    new_hash: None,
                }),
                (Some(old_node), Some(new_node)) => {
                    let old_hash = content_digest(old_node);
                    let new_hash = content_digest(new_node);
                    if old_node.file_type != new_node.file_type
                        || old_hash != new_hash
                        || old_node.mode != new_node.mode
                    {
                        entries.push(DiffEntry {
                            path: p,
                            kind: DiffKind::Modified,
                            file_type: new_node.file_type,
                            old_size: Some(old_node.size),
                            new_size: Some(new_node.size),
                            old_hash: Some(old_hash),
                            new_hash: Some(new_hash),
                        });
                    }
                }
                (None, None) => {}
            }
        }
        Ok(entries)
    }

    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        if self.empty_snapshots.remove(snapshot_id).is_some() {
            return Ok(());
        }
        let changes = self
            .conn
            .execute("DELETE FROM vfs_snapshots WHERE id = ?1", params![snapshot_id])?;
        if changes == 0 {
            return Err(VfsError::new(
                VfsErrorCode::Enoent,
                format!("snapshot not found: {snapshot_id}"),
            )
            .with_syscall("deleteSnapshot"));
        }
        Ok(())
    }

    fn get_rev(&mut self) -> VfsResult<i64> {
        Ok(self
            .get_meta("rev")?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0))
    }

    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<VfsChange>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT rev, path, op, type, mtime_ms FROM vfs_changes WHERE rev > ?1 ORDER BY rev ASC",
        )?;
        let rows = stmt
            .query_map(params![rev], |r| {
                let op_str: String = r.get(2)?;
                let type_str: String = r.get(3)?;
                Ok(VfsChange {
                    rev: r.get(0)?,
                    path: r.get(1)?,
                    op: VfsChangeOp::from_db(&op_str).unwrap_or(VfsChangeOp::Modify),
                    file_type: FileType::from_db(&type_str).unwrap_or(FileType::File),
                    mtime_ms: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn gc(&mut self) -> VfsResult<GcResult> {
        run_transaction(self, |this| {
            let mut live_hashes: HashSet<String> = HashSet::new();
            {
                let mut stmt = this
                    .conn
                    .prepare_cached("SELECT DISTINCT hash FROM vfs_chunks")?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                for h in rows {
                    live_hashes.insert(h);
                }
            }
            {
                let mut stmt = this
                    .conn
                    .prepare_cached("SELECT tree_json FROM vfs_snapshots")?;
                let jsons = stmt
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                for json in jsons {
                    let payload: SnapshotPayload = serde_json::from_str(&json)?;
                    for node in payload.nodes.values() {
                        if let Some(chunks) = &node.chunks {
                            for ch in chunks {
                                live_hashes.insert(ch.hash.clone());
                            }
                        }
                    }
                }
            }

            let all_blobs: Vec<(String, u64)> = {
                let mut stmt = this
                    .conn
                    .prepare_cached("SELECT hash, size FROM vfs_blobs")?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };

            let mut removed_blobs = 0usize;
            let mut freed_bytes = 0u64;
            let mut del = this
                .conn
                .prepare_cached("DELETE FROM vfs_blobs WHERE hash = ?1")?;
            for (hash, size) in all_blobs {
                if !live_hashes.contains(&hash) {
                    del.execute(params![hash])?;
                    removed_blobs += 1;
                    freed_bytes += size;
                }
            }
            Ok(GcResult {
                removed_blobs,
                freed_bytes,
            })
        })
    }

    // ==================== InodeVfs ====================

    fn supports_inode(&self) -> bool {
        true
    }

    fn open_inode(&mut self, path: &str, follow_last: bool) -> VfsResult<i64> {
        let (node, _) = self.resolve_node(path, follow_last, 0)?;
        *self.open_inode_refs.entry(node.ino).or_insert(0) += 1;
        Ok(node.ino)
    }

    fn close_inode(&mut self, ino: i64) {
        let cur = self.open_inode_refs.get(&ino).copied().unwrap_or(0);
        if cur <= 1 {
            self.open_inode_refs.remove(&ino);
            if let Ok(Some(node)) = self.get_node(ino) {
                if node.nlink == 0 {
                    let _ = self
                        .conn
                        .execute("DELETE FROM vfs_nodes WHERE ino = ?1", params![ino]);
                    self.invalidate_nodes_cache();
                }
            }
        } else {
            self.open_inode_refs.insert(ino, cur - 1);
        }
    }

    fn stat_inode(&mut self, ino: i64) -> VfsResult<VfsStat> {
        let node = self.get_node(ino)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                .with_syscall("statInode")
        })?;
        Ok(node.to_stat())
    }

    fn read_inode_at_into(&mut self, ino: i64, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        if offset > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "offset exceeds safe integer range",
            )
            .with_syscall("readInodeAt"));
        }
        let node = self.get_node(ino)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                .with_syscall("readInodeAt")
        })?;
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_syscall("readInodeAt"),
            );
        }
        if offset >= node.size || dst.is_empty() {
            return Ok(0);
        }

        let actual_len = (dst.len() as u64).min(node.size - offset) as usize;
        let cs = self.chunk_size as u64;
        let start_chunk = offset / cs;
        let end_chunk = (offset + actual_len as u64 - 1) / cs;

        // Zero-fill target slice once so sparse holes are handled without HashMap/Vec allocations.
        dst[..actual_len].fill(0);

        let mut stmt = self.conn.prepare_cached(
            "SELECT c.chunk_idx, b.data
             FROM vfs_chunks c
             JOIN vfs_blobs b ON b.hash = c.hash
             WHERE c.ino = ?1 AND c.chunk_idx BETWEEN ?2 AND ?3
             ORDER BY c.chunk_idx ASC",
        )?;
        let mut rows = stmt.query(params![ino, start_chunk as i64, end_chunk as i64])?;
        while let Some(row) = rows.next()? {
            let idx = row.get::<_, i64>(0)? as u64;
            let chunk = row.get_ref(1)?.as_blob().map_err(|e| {
                VfsError::new(VfsErrorCode::Eio, format!("blob read error: {e}"))
            })?;
            let chunk_start = idx * cs;
            let read_from = offset.saturating_sub(chunk_start) as usize;
            let read_to = ((offset + actual_len as u64) - chunk_start).min(cs) as usize;
            if read_from < chunk.len() && read_to > read_from {
                let slice_len = read_to - read_from;
                let avail = slice_len.min(chunk.len() - read_from);
                let dst_off = (chunk_start + read_from as u64 - offset) as usize;
                dst[dst_off..dst_off + avail]
                    .copy_from_slice(&chunk[read_from..read_from + avail]);
            }
        }
        Ok(actual_len)
    }

    fn read_inode_at(&mut self, ino: i64, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        if offset > MAX_SAFE_OFFSET {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "offset exceeds safe integer range",
            )
            .with_syscall("readInodeAt"));
        }
        let node = self.get_node(ino)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                .with_syscall("readInodeAt")
        })?;
        if node.file_type == FileType::Dir {
            return Err(
                VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                    .with_syscall("readInodeAt"),
            );
        }
        if offset >= node.size || length == 0 {
            return Ok(Vec::new());
        }
        let actual_len = (length as u64).min(node.size - offset) as usize;
        let mut out = vec![0u8; actual_len];
        let n = self.read_inode_at_into(ino, offset, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    fn write_inode_at(&mut self, ino: i64, offset: u64, data: &[u8]) -> VfsResult<usize> {
        let path = format!("<ino:{ino}>");
        self.write_inode_at_named(ino, offset, data, &path)
    }

    fn append_inode(&mut self, ino: i64, data: &[u8]) -> VfsResult<usize> {
        let path = format!("<ino:{ino}>");
        run_transaction(self, |this| {
            let st = this.stat_inode(ino)?;
            if st.file_type == FileType::Dir {
                return Err(
                    VfsError::new(VfsErrorCode::Eisdir, "illegal operation on a directory")
                        .with_syscall("appendInode"),
                );
            }
            this.write_inode_at_named(ino, st.size, data, &path)
        })
    }

    fn truncate_inode(&mut self, ino: i64, length: u64) -> VfsResult<()> {
        let path = format!("<ino:{ino}>");
        self.truncate_inode_named(ino, length, &path)
    }

    fn readdir_inode(&mut self, ino: i64) -> VfsResult<Vec<VfsDirent>> {
        let node = self.get_node(ino)?.ok_or_else(|| {
            VfsError::new(VfsErrorCode::Enoent, format!("invalid inode: {ino}"))
                .with_syscall("readdirInode")
        })?;
        if node.file_type != FileType::Dir {
            return Err(VfsError::new(VfsErrorCode::Enotdir, "not a directory")
                .with_syscall("readdirInode"));
        }
        let mut stmt = self.conn.prepare_cached(
            "SELECT d.name, d.ino, n.type
             FROM vfs_dirents d
             JOIN vfs_nodes n ON n.ino = d.ino
             WHERE d.parent_ino = ?1
             ORDER BY d.name ASC",
        )?;
        let rows = stmt
            .query_map(params![ino], |r| {
                let type_str: String = r.get(2)?;
                Ok(VfsDirent {
                    name: r.get(0)?,
                    ino: r.get(1)?,
                    file_type: FileType::from_db(&type_str).unwrap_or(FileType::File),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}
