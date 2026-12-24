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

#[test]
fn overlay_validates_windows_filenames_while_allowing_internal_spaces() {
    let host_dir = TempDir::new().unwrap();
    let mut opts = OverlayVfsOptions::new(host_dir.path());
    opts.validate_windows_filenames = true;
    let mut overlay = OverlayVfs::new(opts).unwrap();

    // Internal and leading spaces are valid in both POSIX and Windows NTFS
    overlay
        .mkdir(
            "/Program Files/xx yy",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
    overlay
        .write_file(
            "/Program Files/xx yy/hello world.txt",
            b"ok",
            WriteFileOptions::default(),
        )
        .unwrap();
    overlay
        .write_file("/ leading.txt", b"ok", WriteFileOptions::default())
        .unwrap();
    assert_eq!(
        overlay
            .read_text_file("/Program Files/xx yy/hello world.txt")
            .unwrap(),
        "ok"
    );

    // Forbidden characters, control chars, trailing space/dot, and Win32 reserved names are rejected
    for bad in [
        "/bad:name.txt",
        "/wild*card.txt",
        "/what?.txt",
        "/pipe|file.txt",
        "/angle<file>.txt",
        "/quote\"file.txt",
        "/back\\slash.txt",
        "/ctrl\x01char.txt",
        "/trailing ",
        "/trailing.",
        "/CON",
        "/nul.txt",
        "/dir/COM1.log",
        "/dir/lpt9",
    ] {
        let err = overlay
            .write_file(
                bad,
                b"nope",
                WriteFileOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap_err();
        assert_eq!(err.code, VfsErrorCode::Einval, "expected EINVAL for {bad}");
    }

    assert_eq!(
        overlay
            .mkdir("/bad:dir", MkdirOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Einval
    );
    assert_eq!(
        overlay.rename("/ leading.txt", "/bad?.txt").unwrap_err().code,
        VfsErrorCode::Einval
    );
    assert_eq!(
        overlay.symlink("/ leading.txt", "/CON").unwrap_err().code,
        VfsErrorCode::Einval
    );
}

#[cfg(unix)]
#[test]
fn overlay_diff_and_case_check_do_not_scan_untouched_host_subtrees() {
    use std::os::unix::fs::PermissionsExt;

    let host_dir = TempDir::new().unwrap();
    fs::write(host_dir.path().join("keep.txt"), "base").unwrap();
    let untouched_dir = host_dir.path().join("unreadable_system_dir");
    fs::create_dir(&untouched_dir).unwrap();
    fs::write(untouched_dir.join("secret.bin"), "locked").unwrap();
    // Make sibling directory unreadable so any full lower tree walk would fail with EACCES
    fs::set_permissions(&untouched_dir, fs::Permissions::from_mode(0o000)).unwrap();

    let result = std::panic::catch_unwind(|| {
        let mut overlay = OverlayVfs::new(OverlayVfsOptions::new(host_dir.path())).unwrap();
        assert!(overlay.diff_from_lower().unwrap().is_empty());
        assert!(overlay.detect_case_conflicts().unwrap().is_empty());

        overlay
            .write_file("/added.txt", b"hello", WriteFileOptions::default())
            .unwrap();
        let diffs = overlay.diff_from_lower().unwrap();
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].path, "/added.txt");
        assert!(overlay.detect_case_conflicts().unwrap().is_empty());
    });

    // Restore permissions so TempDir cleanup succeeds
    let _ = fs::set_permissions(&untouched_dir, fs::Permissions::from_mode(0o755));
    result.unwrap();
}

#[test]
fn mount_vfs_diff_excludes_host_namespace_mounts() {
    let root = SqliteVfs::in_memory().unwrap();
    let workspace = SqliteVfs::in_memory().unwrap();
    let host_drive = SqliteVfs::in_memory().unwrap();

    let mut mount = MountVfs::new(Box::new(root));
    mount.mount("/work", Box::new(workspace)).unwrap();
    mount.mount("/host/mnt/c", Box::new(host_drive)).unwrap();

    let snap = mount.snapshot(Some("before")).unwrap();
    mount
        .write_file("/sandbox.txt", b"s", WriteFileOptions::default())
        .unwrap();
    mount
        .write_file("/work/app.ts", b"w", WriteFileOptions::default())
        .unwrap();
    mount
        .write_file("/host/mnt/c/ignored.txt", b"h", WriteFileOptions::default())
        .unwrap();

    let paths: Vec<String> = mount
        .diff(&snap.id, None)
        .unwrap()
        .into_iter()
        .map(|d| d.path)
        .collect();
    assert_eq!(paths, vec!["/sandbox.txt", "/work/app.ts"]);
}

#[test]
fn mount_vfs_tmpfs_excluded_from_diff_and_virtual_points_but_rolls_back() {
    let root = SqliteVfs::in_memory().unwrap();
    let mut mount = MountVfs::new(Box::new(root));
    mount
        .mount_tmpfs("/tmp", Box::new(MemoryVfs::new()))
        .unwrap();

    // Visible in root readdir, NOT listed as a read-only virtual mount point
    assert!(mount.exists("/tmp"));
    assert!(
        mount
            .readdir("/")
            .unwrap()
            .iter()
            .any(|e| e.name == "tmp" && e.file_type == nanocell_vfs::FileType::Dir)
    );
    assert!(!mount.virtual_mount_points().contains(&"/tmp".to_string()));

    let snap = mount.snapshot(Some("before")).unwrap();
    mount
        .write_file("/work.txt", b"persist", WriteFileOptions::default())
        .unwrap();
    mount
        .write_file("/tmp/scratch.txt", b"ephemeral", WriteFileOptions::default())
        .unwrap();

    // `/tmp` writes never pollute `diff()`
    let diff_paths: Vec<String> = mount
        .diff(&snap.id, None)
        .unwrap()
        .into_iter()
        .map(|d| d.path)
        .collect();
    assert_eq!(diff_paths, vec!["/work.txt"]);

    // Atomic rollback still reclaims `/tmp` mutations
    mount.rollback(&snap.id).unwrap();
    assert!(!mount.exists("/tmp/scratch.txt"));
    assert!(!mount.exists("/work.txt"));

    // Unmounting `/tmp` removes it cleanly (never created on root SQLite)
    mount.unmount("/tmp").unwrap();
    assert!(!mount.exists("/tmp"));
}

#[test]
fn mount_vfs_rev_is_monotonic_across_unmount_and_preserves_checkpoints() {
    let root = SqliteVfs::in_memory().unwrap();
    let repo = SqliteVfs::in_memory().unwrap();
    let mut mount = MountVfs::new(Box::new(root));
    mount.mount("/repo", Box::new(repo)).unwrap();

    for i in 0..5 {
        mount
            .write_file(
                &format!("/root_{i}.txt"),
                b"r",
                WriteFileOptions::default(),
            )
            .unwrap();
        mount
            .write_file(
                &format!("/repo/file_{i}.txt"),
                b"m",
                WriteFileOptions::default(),
            )
            .unwrap();
    }

    let rev1 = mount.get_rev().unwrap();
    mount.unmount("/repo").unwrap();

    let rev_after_unmount = mount.get_rev().unwrap();
    assert!(
        rev_after_unmount >= rev1,
        "get_rev must remain monotonic across unmount: rev1={rev1}, after={rev_after_unmount}"
    );

    for i in 0..5 {
        mount
            .write_file(
                &format!("/after_{i}.txt"),
                b"a",
                WriteFileOptions::default(),
            )
            .unwrap();
    }
    let rev2 = mount.get_rev().unwrap();
    assert!(rev2 > rev1, "rev2={rev2} must exceed rev1={rev1}");

    let changes = mount.get_changes_since(rev1).unwrap();
    let paths: Vec<&str> = changes.iter().map(|c| c.path.as_str()).collect();
    assert!(
        paths.contains(&"/after_0.txt") && paths.contains(&"/after_4.txt"),
        "expected /after_*.txt changes since rev1={rev1}, got {paths:?}"
    );
}

#[test]
fn mount_vfs_changes_since_tracks_secondary_mount_and_rejects_evicted_checkpoint() {
    let root = SqliteVfs::in_memory().unwrap();
    let repo = SqliteVfs::in_memory().unwrap();
    let mut mount = MountVfs::new(Box::new(root));
    mount.mount("/repo", Box::new(repo)).unwrap();

    for i in 0..5 {
        mount
            .write_file(&format!("/r_{i}.txt"), b"r", WriteFileOptions::default())
            .unwrap();
    }
    mount
        .write_file("/repo/init.txt", b"0", WriteFileOptions::default())
        .unwrap();
    let base_rev = mount.get_rev().unwrap();

    // Secondary mount write should be visible immediately against the checkpoint.
    mount
        .write_file("/repo/early.txt", b"1", WriteFileOptions::default())
        .unwrap();
    let early_changes = mount.get_changes_since(base_rev).unwrap();
    assert!(
        early_changes.iter().any(|c| c.path == "/repo/early.txt"),
        "expected /repo/early.txt in changes since base_rev={base_rev}"
    );

    // Exceed 256 get_rev checkpoints on root `/` while `/repo` stays at low rev.
    for i in 0..260 {
        mount
            .write_file("/churn.txt", format!("{i}").as_bytes(), WriteFileOptions::default())
            .unwrap();
        let _ = mount.get_rev().unwrap();
    }
    mount
        .write_file("/repo/important.txt", b"must-see", WriteFileOptions::default())
        .unwrap();

    match mount.get_changes_since(base_rev) {
        Ok(changes) => {
            let paths: Vec<&str> = changes.iter().map(|c| c.path.as_str()).collect();
            assert!(
                paths.contains(&"/repo/important.txt"),
                "silently dropped /repo/important.txt after checkpoint eviction (base_rev={base_rev})"
            );
        }
        Err(err) => {
            assert_eq!(err.code, VfsErrorCode::Einval);
        }
    }
}

#[test]
fn overlay_vfs_ranged_reads_zero_probe_and_whiteout_fast_paths() {
    let tmp = TempDir::new().unwrap();
    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    fs::write(tmp.path().join("blob.bin"), &payload).unwrap();
    fs::create_dir_all(tmp.path().join("sub")).unwrap();
    fs::write(tmp.path().join("sub/keep.txt"), b"keep").unwrap();
    fs::write(tmp.path().join("sub/drop.txt"), b"drop").unwrap();

    let mut ov = OverlayVfs::new(OverlayVfsOptions::new(tmp.path())).unwrap();

    // 1. Ranged read_at & read_at_into directly from lower host file
    assert_eq!(ov.read_at("/blob.bin", 0, 0).unwrap(), Vec::<u8>::new());
    assert_eq!(
        ov.read_at("/blob.bin", 100_000, 128).unwrap(),
        payload[100_000..100_128]
    );
    assert_eq!(
        ov.read_at("/blob.bin", payload.len() as u64 + 10, 64).unwrap(),
        Vec::<u8>::new()
    );
    let mut buf = [0u8; 64];
    let n = ov.read_at_into("/blob.bin", 200_000, &mut buf).unwrap();
    assert_eq!(n, 64);
    assert_eq!(&buf[..], &payload[200_000..200_064]);

    // Directory read_at / write_at returns EISDIR
    assert_eq!(ov.read_at("/sub", 0, 16).unwrap_err().code, VfsErrorCode::Eisdir);
    assert_eq!(ov.write_at("/sub", 0, &[]).unwrap_err().code, VfsErrorCode::Eisdir);

    // 2. Zero-length write_at probe does NOT copy_up lower file into upper SQLite
    assert_eq!(ov.write_at("/blob.bin", 0, &[]).unwrap(), 0);
    assert!(ov.diff_from_lower().unwrap().is_empty());
    assert!(ov.upper_mut().readdir("/").unwrap().is_empty());

    // 3. Whiteout fast path & single-query child whiteout filtering in readdir
    let initial_names: Vec<String> = ov
        .readdir("/sub")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(initial_names, vec!["drop.txt", "keep.txt"]);
    assert!(!ov.upper().has_whiteouts().unwrap());

    ov.unlink("/sub/drop.txt").unwrap();
    assert!(ov.upper().has_whiteouts().unwrap());
    let after_unlink: Vec<String> = ov
        .readdir("/sub")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(after_unlink, vec!["keep.txt"]);

    // Parent root readdir still lists `sub` (nested whiteout must not hide parent dir)
    let root_names: Vec<String> = ov
        .readdir("/")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(root_names, vec!["blob.bin", "sub"]);
}

#[test]
fn overlay_vfs_cached_lower_inode_handles_empty_caches_and_fast_commit() {
    let host_dir = TempDir::new().unwrap();
    let payload: Vec<u8> = (0..180_000).map(|i| ((i * 17 + 3) % 251) as u8).collect();
    fs::write(host_dir.path().join("data.bin"), &payload).unwrap();
    fs::write(host_dir.path().join("unlink_me.txt"), "still readable while open").unwrap();

    let mut ov = OverlayVfs::new(OverlayVfsOptions::new(host_dir.path())).unwrap();
    assert!(ov.supports_inode());
    assert!(!ov.has_staged_changes().unwrap());
    assert!(!ov.upper().has_non_root_nodes().unwrap());
    assert!(!ov.upper().has_whiteouts().unwrap());

    // 1. Clean commit_to_host exits O(1) with zeros
    let noop = ov.commit_to_host(None).unwrap();
    assert_eq!(noop.added, 0);
    assert_eq!(noop.modified, 0);
    assert_eq!(noop.deleted, 0);

    // 2. Open lower regular file & directory via inode handles
    let dir_ino = ov.open_inode("/", true).unwrap();
    let dir_names: Vec<String> = ov
        .readdir_inode(dir_ino)
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(dir_names, vec!["data.bin", "unlink_me.txt"]);
    ov.close_inode(dir_ino);

    let ino = ov.open_inode("/data.bin", true).unwrap();
    let st = ov.stat_inode(ino).unwrap();
    assert_eq!(st.size, payload.len() as u64);
    assert!(!ov.has_staged_changes().unwrap());

    let mut chunk = vec![0u8; 4096];
    let n1 = ov.read_inode_at_into(ino, 0, &mut chunk).unwrap();
    assert_eq!(n1, 4096);
    assert_eq!(&chunk[..], &payload[0..4096]);

    let n2 = ov.read_inode_at_into(ino, 120_000, &mut chunk).unwrap();
    assert_eq!(n2, 4096);
    assert_eq!(&chunk[..], &payload[120_000..124_096]);

    // 3. Zero-byte write_inode_at does not copy_up, while non-empty write promotes handle to upper
    assert_eq!(ov.write_inode_at(ino, 0, &[]).unwrap(), 0);
    assert!(!ov.has_staged_changes().unwrap());

    assert_eq!(ov.write_inode_at(ino, 0, b"PATCH").unwrap(), 5);
    assert!(ov.has_staged_changes().unwrap());
    assert!(ov.upper().has_non_root_nodes().unwrap());
    assert_eq!(ov.read_inode_at(ino, 0, 5).unwrap(), b"PATCH");
    ov.close_inode(ino);

    // 4. POSIX open-unlink on lower file continues reading from cached OS fd
    let unlinked_ino = ov.open_inode("/unlink_me.txt", true).unwrap();
    ov.unlink("/unlink_me.txt").unwrap();
    assert!(ov.upper().has_whiteouts().unwrap());
    assert_eq!(
        ov.read_inode_at(unlinked_ino, 0, 64).unwrap(),
        b"still readable while open"
    );
    ov.close_inode(unlinked_ino);

    // 5. Direct commit_to_host applies patch & deletion without SHA-256 diff and resets empty caches
    let committed = ov.commit_to_host(None).unwrap();
    assert_eq!(committed.added, 0);
    assert_eq!(committed.modified, 1);
    assert_eq!(committed.deleted, 1);
    assert!(!ov.has_staged_changes().unwrap());
    assert!(!ov.upper().has_non_root_nodes().unwrap());
    assert!(!ov.upper().has_whiteouts().unwrap());
    assert!(!host_dir.path().join("unlink_me.txt").exists());
    let disk = fs::read(host_dir.path().join("data.bin")).unwrap();
    assert_eq!(&disk[..5], b"PATCH");
    assert_eq!(&disk[5..], &payload[5..]);

    // 6. Snapshot rollback invalidates SqliteVfs empty-state caches accurately
    let snap = ov.snapshot(Some("clean")).unwrap();
    ov.write_file("/temp.txt", b"x", WriteFileOptions::default())
        .unwrap();
    assert!(ov.has_staged_changes().unwrap());
    ov.rollback(&snap.id).unwrap();
    assert!(!ov.has_staged_changes().unwrap());
    assert!(!ov.upper().has_non_root_nodes().unwrap());

    // 7. Empty in-memory snapshot fast path supports list, diff, rollback, and delete
    let empty_s1 = ov.snapshot(Some("empty-1")).unwrap();
    assert_eq!(empty_s1.node_count, 0);
    assert!(ov.list_snapshots().unwrap().iter().any(|s| s.id == empty_s1.id));
    ov.write_file("/added.txt", b"hello", WriteFileOptions::default())
        .unwrap();
    let empty_diff = ov.diff(&empty_s1.id, None).unwrap();
    assert_eq!(empty_diff.len(), 1);
    assert_eq!(empty_diff[0].path, "/added.txt");
    ov.rollback(&empty_s1.id).unwrap();
    assert!(!ov.has_staged_changes().unwrap());
    ov.delete_snapshot(&empty_s1.id).unwrap();
    assert!(!ov.list_snapshots().unwrap().iter().any(|s| s.id == empty_s1.id));
}

#[test]
fn normalized_path_fast_paths_match_general_behavior() {
    use nanocell_vfs::{is_normalized_subpath_or_equal, is_subpath_or_equal, normalize_path};

    assert_eq!(normalize_path("/").unwrap(), "/");
    assert_eq!(normalize_path("/a/b/c").unwrap(), "/a/b/c");
    assert_eq!(normalize_path("/a/b/").unwrap(), "/a/b");
    assert_eq!(normalize_path("/a/./b/../c").unwrap(), "/a/c");
    assert_eq!(normalize_path("/a/.hidden/..dots").unwrap(), "/a/.hidden/..dots");
    assert!(normalize_path("/a\0b").is_err());

    for (cand, pref) in [
        ("/home/agent/workspace/a.ts", "/home/agent/workspace"),
        ("/home/agent/workspace", "/home/agent/workspace"),
        ("/home/agent/workspace2", "/home/agent/workspace"),
        ("/home/agent", "/"),
        ("/", "/"),
        ("/etc/passwd", "/home"),
    ] {
        assert_eq!(
            is_normalized_subpath_or_equal(cand, pref),
            is_subpath_or_equal(cand, pref).unwrap(),
            "mismatch for ({cand}, {pref})"
        );
    }
}
