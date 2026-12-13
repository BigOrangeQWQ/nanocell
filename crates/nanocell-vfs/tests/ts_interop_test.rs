use std::path::PathBuf;
use std::process::Command;

use nanocell_vfs::{
    SqliteVfs, SqliteVfsOptions, Vfs, WhiteoutKind, WriteFileOptions,
};
use tempfile::TempDir;

/// Cross-language SQLite `.db` interoperability test:
/// Rust `SqliteVfs` <-> Node.js TypeScript `@nanocell/vfs` `SqliteVfs` sharing the exact same `.db` file!
#[test]
fn rust_and_ts_sqlite_vfs_share_same_db_file_and_snapshots() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("interop.db");

    // 1. Rust creates files (including multi-chunk binary, symlink, whiteout, and snapshot)
    let multi_chunk: Vec<u8> = (0..3000).map(|i| ((i * 37) & 0xff) as u8).collect();
    let rust_snap_id = {
        let mut rust_vfs = SqliteVfs::new(SqliteVfsOptions {
            filename: Some(db_path.clone()),
            chunk_size: Some(1024),
            wal: Some(false),
            ..Default::default()
        })
        .unwrap();
        rust_vfs
            .write_file(
                "/work/from-rust.txt",
                b"hello from rust nanocell-vfs!\n",
                WriteFileOptions {
                    recursive: true,
                    mode: Some(0o644),
                },
            )
            .unwrap();
        rust_vfs
            .write_file("/work/big.bin", &multi_chunk, WriteFileOptions::default())
            .unwrap();
        rust_vfs
            .symlink("/work/from-rust.txt", "/work/link-to-rust")
            .unwrap();
        rust_vfs
            .set_whiteout("/work/deleted-lower.txt", WhiteoutKind::Whiteout)
            .unwrap();
        let snap = rust_vfs.snapshot(Some("rust-checkpoint")).unwrap();
        snap.id
    };

    // 2. Node.js TS `@nanocell/vfs` opens the exact same `.db`, reads Rust's files & snapshot,
    //    mutates files, computes diff against Rust's snapshot, and creates a TS snapshot.
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let ts_vfs_entry = repo_root.join("packages/vfs/dist/index.js");
    assert!(
        ts_vfs_entry.exists(),
        "Expected compiled @nanocell/vfs at {:?} (run pnpm build if missing)",
        ts_vfs_entry
    );

    let script = r#"
import { pathToFileURL } from 'node:url';
const { SqliteVfs } = await import(pathToFileURL(process.env.TS_VFS_ENTRY).href);
const dbPath = process.env.DB_PATH;
const rustSnapId = process.env.RUST_SNAP_ID;

const vfs = new SqliteVfs({ filename: dbPath });
try {
  const txt = vfs.readTextFile('/work/from-rust.txt');
  if (txt !== 'hello from rust nanocell-vfs!\n') {
    throw new Error('unexpected text: ' + JSON.stringify(txt));
  }
  const link = vfs.readTextFile('/work/link-to-rust');
  if (link !== txt) throw new Error('symlink mismatch');

  const bin = vfs.readFile('/work/big.bin');
  if (bin.byteLength !== 3000) throw new Error('bin length mismatch: ' + bin.byteLength);
  for (let i = 0; i < 3000; i++) {
    if (bin[i] !== ((i * 37) & 0xff)) throw new Error('bin byte mismatch at ' + i);
  }

  const wo = vfs.getWhiteout('/work/deleted-lower.txt');
  if (!wo || wo.kind !== 'whiteout') throw new Error('whiteout mismatch');

  const snaps = vfs.listSnapshots();
  if (snaps.length !== 1 || snaps[0].id !== rustSnapId) {
    throw new Error('snapshot list mismatch: ' + JSON.stringify(snaps));
  }

  // Mutate from TS and verify diff against Rust snapshot
  vfs.writeFile('/work/from-ts.txt', 'hello from typescript!\n');
  vfs.writeFile('/work/from-rust.txt', 'edited by ts\n');
  const diff = vfs.diff(rustSnapId);
  const summary = diff.map(d => `${d.kind}:${d.path}`);
  if (!summary.includes('modified:/work/from-rust.txt') || !summary.includes('added:/work/from-ts.txt')) {
    throw new Error('diff mismatch: ' + JSON.stringify(summary));
  }

  const tsSnap = vfs.snapshot('ts-checkpoint');
  process.stdout.write(tsSnap.id);
} finally {
  vfs.close();
}
"#;

    let output = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(script)
        .env("TS_VFS_ENTRY", ts_vfs_entry.to_string_lossy().as_ref())
        .env("DB_PATH", db_path.to_string_lossy().as_ref())
        .env("RUST_SNAP_ID", &rust_snap_id)
        .output()
        .expect("run node to test TS SqliteVfs interop");

    assert!(
        output.status.success(),
        "Node TS SqliteVfs interop failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let ts_snap_id = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert!(!ts_snap_id.is_empty());

    // 3. Rust re-opens `.db`, verifies TS writes, diffs between Rust & TS snapshots,
    //    rolls back to Rust's checkpoint, and rolls forward to TS's checkpoint!
    let mut rust_vfs = SqliteVfs::new(SqliteVfsOptions {
        filename: Some(db_path),
        wal: Some(false),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        rust_vfs.read_text_file("/work/from-ts.txt").unwrap(),
        "hello from typescript!\n"
    );
    assert_eq!(
        rust_vfs.read_text_file("/work/from-rust.txt").unwrap(),
        "edited by ts\n"
    );

    // Roll back to Rust's original snapshot
    rust_vfs.rollback(&rust_snap_id).unwrap();
    assert!(!rust_vfs.exists("/work/from-ts.txt"));
    assert_eq!(
        rust_vfs.read_text_file("/work/from-rust.txt").unwrap(),
        "hello from rust nanocell-vfs!\n"
    );

    // Roll forward to TS's snapshot (proving Rust reads TS-generated tree_json cleanly!)
    rust_vfs.rollback(&ts_snap_id).unwrap();
    assert_eq!(
        rust_vfs.read_text_file("/work/from-ts.txt").unwrap(),
        "hello from typescript!\n"
    );
    assert_eq!(
        rust_vfs.read_text_file("/work/from-rust.txt").unwrap(),
        "edited by ts\n"
    );
    assert_eq!(rust_vfs.read_file("/work/big.bin").unwrap(), multi_chunk);
}
