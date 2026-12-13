use std::fs;

use nanocell_vfs::{
    MemoryVfs, MkdirOptions, MountVfs, OverlayVfs, OverlayVfsOptions, RmOptions, SqliteVfs,
    SqliteVfsOptions, Vfs, VfsErrorCode, VfsQuota, WriteFileOptions, normalize_path,
    run_transaction,
};
use tempfile::TempDir;

#[test]
fn path_normalization_and_root_traversal() {
    assert_eq!(normalize_path("/").unwrap(), "/");
    assert_eq!(normalize_path("foo/bar").unwrap(), "/foo/bar");
    assert_eq!(normalize_path("/a/b/../c/./d//").unwrap(), "/a/c/d");
    assert_eq!(
        normalize_path("/../../../../etc/passwd").unwrap(),
        "/etc/passwd"
    );
    assert_eq!(normalize_path("").unwrap_err().code, VfsErrorCode::Einval);
    assert_eq!(
        normalize_path("/bad\0path").unwrap_err().code,
        VfsErrorCode::Einval
    );
}

fn run_crud_contract(vfs: &mut dyn Vfs) {
    vfs.mkdir(
        "/src/utils",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    vfs.write_file(
        "/src/utils/hello.ts",
        b"export const x = 42;\n",
        WriteFileOptions::default(),
    )
    .unwrap();

    assert!(vfs.exists("/src/utils/hello.ts"));
    assert_eq!(
        vfs.read_text_file("/src/utils/hello.ts").unwrap(),
        "export const x = 42;\n"
    );
    assert_eq!(vfs.stat("/src/utils/hello.ts").unwrap().size, 21);
    let names: Vec<String> = vfs
        .readdir("/src/utils")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(names, vec!["hello.ts"]);

    vfs.append_file("/src/utils/hello.ts", b"export const y = 99;\n")
        .unwrap();
    assert_eq!(
        vfs.read_text_file("/src/utils/hello.ts").unwrap(),
        "export const x = 42;\nexport const y = 99;\n"
    );

    vfs.rename("/src/utils", "/src/lib").unwrap();
    assert!(!vfs.exists("/src/utils"));
    assert!(
        vfs.read_text_file("/src/lib/hello.ts")
            .unwrap()
            .contains("export const y = 99;")
    );

    vfs.copy_file("/src/lib/hello.ts", "/src/lib/hello.bak.ts")
        .unwrap();
    assert_eq!(
        vfs.read_text_file("/src/lib/hello.bak.ts").unwrap(),
        vfs.read_text_file("/src/lib/hello.ts").unwrap()
    );

    vfs.chmod("/src/lib/hello.ts", 0o755).unwrap();
    assert_eq!(vfs.stat("/src/lib/hello.ts").unwrap().mode, 0o755);

    vfs.rm(
        "/src",
        RmOptions {
            recursive: true,
            force: false,
        },
    )
    .unwrap();
    assert!(!vfs.exists("/src"));
}

fn run_random_offset_contract(vfs: &mut dyn Vfs) {
    let initial: Vec<u8> = (0..3500).map(|i| (i % 251) as u8).collect();
    vfs.write_file("/big.bin", &initial, WriteFileOptions::default())
        .unwrap();

    let slice = vfs.read_at("/big.bin", 1000, 100).unwrap();
    assert_eq!(slice, initial[1000..1100]);

    let patch = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    vfs.write_at("/big.bin", 1020, &patch).unwrap();
    assert_eq!(vfs.read_at("/big.bin", 1020, 10).unwrap(), patch);
    assert_eq!(vfs.read_at("/big.bin", 1019, 1).unwrap()[0], initial[1019]);
    assert_eq!(vfs.read_at("/big.bin", 1030, 1).unwrap()[0], initial[1030]);

    // Sparse write past EOF
    vfs.write_at("/big.bin", 4000, &[0xaa, 0xbb]).unwrap();
    assert_eq!(vfs.stat("/big.bin").unwrap().size, 4002);
    assert!(vfs.read_at("/big.bin", 3500, 500).unwrap().iter().all(|&b| b == 0));
    assert_eq!(vfs.read_at("/big.bin", 4000, 2).unwrap(), vec![0xaa, 0xbb]);

    // Truncate shrink and grow
    vfs.truncate("/big.bin", 1025).unwrap();
    assert_eq!(vfs.stat("/big.bin").unwrap().size, 1025);
    assert_eq!(
        vfs.read_at("/big.bin", 1020, 5).unwrap(),
        vec![1, 2, 3, 4, 5]
    );

    vfs.truncate("/big.bin", 2100).unwrap();
    assert_eq!(vfs.stat("/big.bin").unwrap().size, 2100);
    assert!(
        vfs.read_at("/big.bin", 1025, 1075)
            .unwrap()
            .iter()
            .all(|&b| b == 0)
    );
}

fn run_links_contract(vfs: &mut dyn Vfs) {
    vfs.mkdir("/dir", MkdirOptions::default()).unwrap();
    vfs.write_file("/dir/target.txt", b"hello link", WriteFileOptions::default())
        .unwrap();
    vfs.symlink("/dir/target.txt", "/sym").unwrap();
    vfs.symlink("target.txt", "/dir/rel-sym").unwrap();

    assert_eq!(vfs.readlink("/sym").unwrap(), "/dir/target.txt");
    assert_eq!(vfs.realpath("/sym").unwrap(), "/dir/target.txt");
    assert_eq!(vfs.read_text_file("/sym").unwrap(), "hello link");
    assert_eq!(vfs.read_text_file("/dir/rel-sym").unwrap(), "hello link");
    assert_eq!(
        vfs.lstat("/sym").unwrap().file_type,
        nanocell_vfs::FileType::Symlink
    );
    assert_eq!(
        vfs.stat("/sym").unwrap().file_type,
        nanocell_vfs::FileType::File
    );

    vfs.link("/dir/target.txt", "/hard").unwrap();
    assert_eq!(
        vfs.stat("/hard").unwrap().ino,
        vfs.stat("/dir/target.txt").unwrap().ino
    );
    assert_eq!(vfs.stat("/hard").unwrap().nlink, 2);
    vfs.write_file("/hard", b"updated via hardlink", WriteFileOptions::default())
        .unwrap();
    assert_eq!(
        vfs.read_text_file("/dir/target.txt").unwrap(),
        "updated via hardlink"
    );
    vfs.unlink("/dir/target.txt").unwrap();
    assert_eq!(
        vfs.read_text_file("/hard").unwrap(),
        "updated via hardlink"
    );
    assert_eq!(vfs.stat("/hard").unwrap().nlink, 1);

    vfs.symlink("/loop-b", "/loop-a").unwrap();
    vfs.symlink("/loop-a", "/loop-b").unwrap();
    assert_eq!(vfs.stat("/loop-a").unwrap_err().code, VfsErrorCode::Eloop);
}

fn run_snapshots_contract(vfs: &mut dyn Vfs) {
    vfs.mkdir(
        "/app",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    vfs.write_file("/app/a.txt", b"v1", WriteFileOptions::default())
        .unwrap();
    vfs.write_file("/app/b.txt", b"keep", WriteFileOptions::default())
        .unwrap();

    let s1 = vfs.snapshot(Some("initial")).unwrap();
    assert_eq!(s1.name.as_deref(), Some("initial"));

    vfs.write_file("/app/a.txt", b"v2-changed", WriteFileOptions::default())
        .unwrap();
    vfs.write_file("/app/c.txt", b"brand new", WriteFileOptions::default())
        .unwrap();
    vfs.unlink("/app/b.txt").unwrap();

    let diffs: Vec<String> = vfs
        .diff(&s1.id, None)
        .unwrap()
        .into_iter()
        .map(|d| format!("{}:{}", d.kind.as_str(), d.path))
        .collect();
    assert_eq!(
        diffs,
        vec![
            "modified:/app/a.txt",
            "deleted:/app/b.txt",
            "added:/app/c.txt"
        ]
    );

    vfs.rollback(&s1.id).unwrap();
    assert_eq!(vfs.read_text_file("/app/a.txt").unwrap(), "v1");
    assert_eq!(vfs.read_text_file("/app/b.txt").unwrap(), "keep");
    assert!(!vfs.exists("/app/c.txt"));
    assert!(vfs.diff(&s1.id, None).unwrap().is_empty());
}

#[test]
fn sqlite_vfs_posix_contracts() {
    let mut v1 = SqliteVfs::new(SqliteVfsOptions {
        chunk_size: Some(1024),
        ..Default::default()
    })
    .unwrap();
    run_crud_contract(&mut v1);

    let mut v2 = SqliteVfs::new(SqliteVfsOptions {
        chunk_size: Some(1024),
        ..Default::default()
    })
    .unwrap();
    run_random_offset_contract(&mut v2);

    let mut v3 = SqliteVfs::new(SqliteVfsOptions {
        chunk_size: Some(1024),
        ..Default::default()
    })
    .unwrap();
    run_links_contract(&mut v3);

    let mut v4 = SqliteVfs::new(SqliteVfsOptions {
        chunk_size: Some(1024),
        ..Default::default()
    })
    .unwrap();
    run_snapshots_contract(&mut v4);
}

#[test]
fn memory_vfs_posix_contracts() {
    run_crud_contract(&mut MemoryVfs::new());
    run_random_offset_contract(&mut MemoryVfs::new());
    run_links_contract(&mut MemoryVfs::new());
    run_snapshots_contract(&mut MemoryVfs::new());
}

#[test]
fn sqlite_persists_to_single_file_and_reloads_intact() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("workspace.db");

    let (snap_id, rev_before) = {
        let mut v1 = SqliteVfs::new(SqliteVfsOptions {
            filename: Some(db_path.clone()),
            ..Default::default()
        })
        .unwrap();
        v1.write_file(
            "/notes/todo.md",
            b"# Nanocell\n- ship vfs\n",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        let snap = v1.snapshot(Some("checkpoint-1")).unwrap();
        let rev = v1.get_rev().unwrap();
        (snap.id, rev)
    };

    let mut v2 = SqliteVfs::new(SqliteVfsOptions {
        filename: Some(db_path),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        v2.read_text_file("/notes/todo.md").unwrap(),
        "# Nanocell\n- ship vfs\n"
    );
    assert_eq!(v2.get_rev().unwrap(), rev_before);
    let ids: Vec<String> = v2
        .list_snapshots()
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(ids, vec![snap_id]);
    assert!(v2.get_changes_since(0).unwrap().len() >= 2);
}

#[test]
fn sqlite_deduplicates_cas_blobs_and_gc_after_snapshot_deletion() {
    let mut vfs = SqliteVfs::new(SqliteVfsOptions {
        chunk_size: Some(1024),
        ..Default::default()
    })
    .unwrap();

    let payload = "A".repeat(2500);
    vfs.write_file("/a.txt", payload.as_bytes(), WriteFileOptions::default())
        .unwrap();
    vfs.write_file("/b.txt", payload.as_bytes(), WriteFileOptions::default())
        .unwrap();
    let snap = vfs.snapshot(Some("s1")).unwrap();

    let payload2 = "B".repeat(2500);
    vfs.write_file("/a.txt", payload2.as_bytes(), WriteFileOptions::default())
        .unwrap();
    vfs.write_file("/b.txt", payload2.as_bytes(), WriteFileOptions::default())
        .unwrap();
    assert_eq!(vfs.gc().unwrap().removed_blobs, 0);

    vfs.delete_snapshot(&snap.id).unwrap();
    let gc_res = vfs.gc().unwrap();
    assert!(gc_res.removed_blobs > 0);
    assert!(gc_res.freed_bytes > 0);
    assert_eq!(vfs.read_text_file("/a.txt").unwrap(), payload2);
}

#[test]
fn sqlite_enforces_file_size_total_size_and_node_quotas() {
    let mut vfs = SqliteVfs::new(SqliteVfsOptions {
        quota: VfsQuota {
            max_file_size: Some(100),
            max_total_size: Some(150),
            max_nodes: Some(4),
        },
        ..Default::default()
    })
    .unwrap();

    assert_eq!(
        vfs.write_file("/too-big.bin", &[0u8; 101], WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Enospc
    );
    vfs.write_file("/f1.bin", &[0u8; 80], WriteFileOptions::default())
        .unwrap();
    assert_eq!(
        vfs.write_file("/f2.bin", &[0u8; 80], WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Enospc
    );
    vfs.write_file("/f2.bin", &[0u8; 50], WriteFileOptions::default())
        .unwrap();
    vfs.write_file("/f3.bin", &[0u8; 10], WriteFileOptions::default())
        .unwrap();
    assert_eq!(
        vfs.write_file("/f4.bin", &[0u8; 1], WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Enospc
    );
}

#[test]
fn sqlite_supports_atomic_nested_transactions_with_rollback_on_error() {
    let mut vfs = SqliteVfs::in_memory().unwrap();
    vfs.write_file("/keep.txt", b"safe", WriteFileOptions::default())
        .unwrap();

    let res: Result<(), nanocell_vfs::VfsError> = run_transaction(&mut vfs, |v| {
        v.write_file("/keep.txt", b"dirty", WriteFileOptions::default())?;
        v.write_file("/temp.txt", b"should vanish", WriteFileOptions::default())?;
        Err(nanocell_vfs::VfsError::new(
            VfsErrorCode::Eio,
            "agent crashed mid-tool",
        ))
    });
    assert!(res.is_err());
    assert_eq!(vfs.read_text_file("/keep.txt").unwrap(), "safe");
    assert!(!vfs.exists("/temp.txt"));
}

#[test]
fn overlay_isolates_edits_whiteouts_opaque_dirs_diffs_and_commits() {
    let host_dir = TempDir::new().unwrap();
    fs::create_dir_all(host_dir.path().join("src")).unwrap();
    fs::write(host_dir.path().join("README.md"), "original readme").unwrap();
    fs::write(host_dir.path().join("src/a.ts"), "export const a = 1;").unwrap();
    fs::write(host_dir.path().join("src/b.ts"), "export const b = 2;").unwrap();

    let mut overlay = OverlayVfs::new(OverlayVfsOptions::new(host_dir.path())).unwrap();
    assert_eq!(
        overlay.read_text_file("/README.md").unwrap(),
        "original readme"
    );
    let src_names: Vec<String> = overlay
        .readdir("/src")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(src_names, vec!["a.ts", "b.ts"]);

    // CoW edits do not touch host
    overlay
        .write_file("/README.md", b"edited by agent", WriteFileOptions::default())
        .unwrap();
    overlay
        .write_file(
            "/src/c.ts",
            b"export const c = 3;",
            WriteFileOptions::default(),
        )
        .unwrap();
    overlay.unlink("/src/b.ts").unwrap();

    assert_eq!(
        overlay.read_text_file("/README.md").unwrap(),
        "edited by agent"
    );
    assert!(!overlay.exists("/src/b.ts"));
    let src_after: Vec<String> = overlay
        .readdir("/src")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(src_after, vec!["a.ts", "c.ts"]);

    // Host untouched
    assert_eq!(
        fs::read_to_string(host_dir.path().join("README.md")).unwrap(),
        "original readme"
    );
    assert!(host_dir.path().join("src/b.ts").exists());
    assert!(!host_dir.path().join("src/c.ts").exists());

    // Delete & recreate a directory from lower -> opaque semantics hide old lower children
    fs::create_dir_all(host_dir.path().join("legacy")).unwrap();
    fs::write(host_dir.path().join("legacy/old.txt"), "ghost").unwrap();
    overlay
        .rm(
            "/legacy",
            RmOptions {
                recursive: true,
                force: false,
            },
        )
        .unwrap();
    assert!(!overlay.exists("/legacy"));
    overlay.mkdir("/legacy", MkdirOptions::default()).unwrap();
    overlay
        .write_file("/legacy/fresh.txt", b"clean", WriteFileOptions::default())
        .unwrap();
    assert!(!overlay.exists("/legacy/old.txt"));
    let leg_names: Vec<String> = overlay
        .readdir("/legacy")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(leg_names, vec!["fresh.txt"]);

    let summary: Vec<String> = overlay
        .diff_from_lower()
        .unwrap()
        .into_iter()
        .map(|d| format!("{}:{}", d.kind.as_str(), d.path))
        .collect();
    assert!(summary.contains(&"modified:/README.md".to_string()));
    assert!(summary.contains(&"deleted:/src/b.ts".to_string()));
    assert!(summary.contains(&"added:/src/c.ts".to_string()));
    assert!(summary.contains(&"deleted:/legacy/old.txt".to_string()));
    assert!(summary.contains(&"added:/legacy/fresh.txt".to_string()));

    let commit_res = overlay.commit_to_host(None).unwrap();
    assert!(commit_res.added >= 2);
    assert!(commit_res.modified >= 1);
    assert!(commit_res.deleted >= 2);

    assert_eq!(
        fs::read_to_string(host_dir.path().join("README.md")).unwrap(),
        "edited by agent"
    );
    assert!(!host_dir.path().join("src/b.ts").exists());
    assert_eq!(
        fs::read_to_string(host_dir.path().join("src/c.ts")).unwrap(),
        "export const c = 3;"
    );
    assert!(!host_dir.path().join("legacy/old.txt").exists());
    assert_eq!(
        fs::read_to_string(host_dir.path().join("legacy/fresh.txt")).unwrap(),
        "clean"
    );
    assert!(overlay.diff_from_lower().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn overlay_blocks_host_symlinks_pointing_outside_lower_dir() {
    use std::os::unix::fs::symlink;

    let host_dir = TempDir::new().unwrap();
    let outside_dir = TempDir::new().unwrap();
    let outside_file = outside_dir.path().join("secret.txt");
    fs::write(&outside_file, "TOP_SECRET").unwrap();
    symlink(&outside_file, host_dir.path().join("escape.txt")).unwrap();

    let mut overlay = OverlayVfs::new(OverlayVfsOptions::new(host_dir.path())).unwrap();
    let err = overlay.read_file("/escape.txt").unwrap_err();
    assert_eq!(err.code, VfsErrorCode::Eacces);
}

#[test]
fn mount_vfs_routes_cross_mount_copy_rename_and_protects_mount_point() {
    let root = SqliteVfs::in_memory().unwrap();
    let tmp = MemoryVfs::new();
    let mut mount = MountVfs::new(Box::new(root));
    mount.mount("/tmp", Box::new(tmp)).unwrap();

    mount
        .write_file("/root.txt", b"in-sqlite", WriteFileOptions::default())
        .unwrap();
    mount
        .write_file("/tmp/scratch.txt", b"in-memory", WriteFileOptions::default())
        .unwrap();

    assert_eq!(mount.read_text_file("/root.txt").unwrap(), "in-sqlite");
    assert_eq!(
        mount.read_text_file("/tmp/scratch.txt").unwrap(),
        "in-memory"
    );
    let root_entries: Vec<String> = mount
        .readdir("/")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(root_entries, vec!["root.txt", "tmp"]);

    mount.copy_file("/tmp/scratch.txt", "/persisted.txt").unwrap();
    assert_eq!(mount.read_text_file("/persisted.txt").unwrap(), "in-memory");

    mount.rename("/tmp/scratch.txt", "/moved.txt").unwrap();
    assert!(!mount.exists("/tmp/scratch.txt"));
    assert_eq!(mount.read_text_file("/moved.txt").unwrap(), "in-memory");

    let err = mount
        .rm(
            "/tmp",
            RmOptions {
                recursive: true,
                force: false,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, VfsErrorCode::Eacces);
}
