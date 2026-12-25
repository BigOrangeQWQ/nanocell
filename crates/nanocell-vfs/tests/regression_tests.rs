use std::fs;
use std::sync::Arc;

use nanocell_vfs::{
    DiffKind, FileType, FsAccessLevel, FsPolicyRule, MemoryVfs, MkdirOptions, MountVfs,
    OverlayVfs, OverlayVfsOptions, PolicyVfs, PolicyVfsOptions, RmOptions, SqliteVfs,
    StaticDeviceSpec, Vfs, VfsError, VfsErrorCode, VirtualDeviceOpenFlags, VirtualDeviceSpec,
    VirtualDeviceType, WriteFileOptions,
};
use tempfile::TempDir;

// ==================== 1. OverlayVfs Host Escape & Symlink Write Fixes ====================

#[cfg(unix)]
#[test]
fn overlay_blocks_intermediate_host_symlink_escapes_in_lstat_readlink_and_open_inode() {
    use std::os::unix::fs::symlink;

    let lower = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("secret.txt"), "OUTSIDE_SECRET").unwrap();
    symlink(outside.path().join("secret.txt"), outside.path().join("inner_link")).unwrap();

    // Intermediate host symlink pointing outside lower_dir
    symlink(outside.path(), lower.path().join("escape")).unwrap();
    // Relative host symlink escaping above lower_dir
    fs::create_dir_all(lower.path().join("sub")).unwrap();
    let rel_target = format!(
        "../../{}/secret.txt",
        outside.path().file_name().unwrap().to_string_lossy()
    );
    symlink(&rel_target, lower.path().join("sub/rel_escape")).unwrap();

    let mut ov = OverlayVfs::new(OverlayVfsOptions::new(lower.path())).unwrap();

    assert_eq!(ov.lstat("/escape/secret.txt").unwrap_err().code, VfsErrorCode::Eacces);
    assert_eq!(ov.stat("/escape/secret.txt").unwrap_err().code, VfsErrorCode::Eacces);
    assert_eq!(
        ov.readlink("/escape/inner_link").unwrap_err().code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        ov.open_inode("/escape/secret.txt", false).unwrap_err().code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        ov.open_inode("/escape/secret.txt", true).unwrap_err().code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        ov.read_file("/sub/rel_escape").unwrap_err().code,
        VfsErrorCode::Eacces
    );
}

#[cfg(unix)]
#[test]
fn overlay_commit_to_host_replaces_host_symlink_instead_of_following_it() {
    use std::os::unix::fs::symlink;

    let lower = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let victim = outside.path().join("victim.txt");
    fs::write(&victim, "ORIGINAL_OUTSIDE").unwrap();
    symlink(&victim, lower.path().join("pwn.txt")).unwrap();

    let mut ov = OverlayVfs::new(OverlayVfsOptions::new(lower.path())).unwrap();
    // Unlink symlink in overlay and create a regular file at the same path
    ov.unlink("/pwn.txt").unwrap();
    ov.write_file("/pwn.txt", b"NEW_REGULAR_FILE", WriteFileOptions::default())
        .unwrap();

    let res = ov.commit_to_host(None).unwrap();
    assert!(res.modified + res.added >= 1);

    // Outside victim file MUST be completely untouched
    assert_eq!(fs::read_to_string(&victim).unwrap(), "ORIGINAL_OUTSIDE");
    // Host entry inside lower_dir MUST now be a regular file, not a symlink
    let meta = fs::symlink_metadata(lower.path().join("pwn.txt")).unwrap();
    assert!(meta.file_type().is_file());
    assert!(!meta.file_type().is_symlink());
    assert_eq!(
        fs::read_to_string(lower.path().join("pwn.txt")).unwrap(),
        "NEW_REGULAR_FILE"
    );
}

// ==================== 2. PolicyVfs Security Fixes ====================

#[test]
fn policy_vfs_blocks_ro_to_rw_hardlink_escalation() {
    let mut raw = SqliteVfs::in_memory().unwrap();
    raw.mkdir("/readonly", MkdirOptions::default()).unwrap();
    raw.mkdir("/public", MkdirOptions::default()).unwrap();
    raw.write_file(
        "/readonly/config.json",
        b"immutable",
        WriteFileOptions::default(),
    )
    .unwrap();

    let mut policy = PolicyVfs::new(
        raw,
        PolicyVfsOptions {
            rules: vec![FsPolicyRule {
                prefix: "/readonly".to_string(),
                access: FsAccessLevel::Ro,
            }],
            default_access: FsAccessLevel::Rw,
            on_audit: None,
        },
    )
    .unwrap();

    let err = policy
        .link("/readonly/config.json", "/public/hardlink")
        .unwrap_err();
    assert_eq!(err.code, VfsErrorCode::Erofs);
    assert!(!policy.inner_mut().exists("/public/hardlink"));
}

#[test]
fn policy_vfs_enforces_subtree_policy_on_rm_rmdir_rename_and_recursive_ancestors() {
    let mut raw = SqliteVfs::in_memory().unwrap();
    raw.mkdir(
        "/work/secret",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    raw.write_file("/work/secret/k.txt", b"top", WriteFileOptions::default())
        .unwrap();
    raw.mkdir("/work/locked", MkdirOptions::default()).unwrap();
    raw.write_file("/work/locked/r.txt", b"ro", WriteFileOptions::default())
        .unwrap();
    raw.write_file("/work/ok.txt", b"ok", WriteFileOptions::default())
        .unwrap();
    raw.mkdir("/dst", MkdirOptions::default()).unwrap();
    raw.mkdir("/src", MkdirOptions::default()).unwrap();
    raw.mkdir("/ro_base/existing", MkdirOptions { recursive: true, mode: None })
        .unwrap();

    let mut policy = PolicyVfs::new(
        raw,
        PolicyVfsOptions {
            rules: vec![
                FsPolicyRule {
                    prefix: "/work/secret".to_string(),
                    access: FsAccessLevel::Deny,
                },
                FsPolicyRule {
                    prefix: "/work/locked".to_string(),
                    access: FsAccessLevel::Ro,
                },
                FsPolicyRule {
                    prefix: "/dst/protected".to_string(),
                    access: FsAccessLevel::Deny,
                },
                FsPolicyRule {
                    prefix: "/ro_base".to_string(),
                    access: FsAccessLevel::Ro,
                },
                FsPolicyRule {
                    prefix: "/ro_base/missing/allowed".to_string(),
                    access: FsAccessLevel::Rw,
                },
                FsPolicyRule {
                    prefix: "/ro_base/existing/allowed".to_string(),
                    access: FsAccessLevel::Rw,
                },
            ],
            default_access: FsAccessLevel::Rw,
            on_audit: None,
        },
    )
    .unwrap();

    // Recursive rm/rmdir across nested Deny/Ro rules is rejected
    assert_eq!(
        policy
            .rm(
                "/work",
                RmOptions {
                    recursive: true,
                    force: false,
                },
            )
            .unwrap_err()
            .code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        policy.rmdir("/work", true).unwrap_err().code,
        VfsErrorCode::Eacces
    );
    // Rename across source or destination restricted subtree is rejected
    assert_eq!(
        policy.rename("/work", "/moved").unwrap_err().code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        policy.rename("/src", "/dst").unwrap_err().code,
        VfsErrorCode::Eacces
    );
    assert!(policy.inner_mut().exists("/work/secret/k.txt"));

    // Deleting an unrestricted sibling file still works
    policy
        .rm(
            "/work/ok.txt",
            RmOptions {
                recursive: true,
                force: false,
            },
        )
        .unwrap();
    assert!(!policy.exists("/work/ok.txt"));

    // Recursive mkdir/write_file cannot create missing Ro ancestor `/ro_base/missing`
    assert_eq!(
        policy
            .mkdir(
                "/ro_base/missing/allowed",
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap_err()
            .code,
        VfsErrorCode::Erofs
    );
    assert_eq!(
        policy
            .write_file(
                "/ro_base/missing/allowed/file.txt",
                b"nope",
                WriteFileOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap_err()
            .code,
        VfsErrorCode::Erofs
    );
    assert!(!policy.inner_mut().exists("/ro_base/missing"));

    // Recursive write_file under an ALREADY-EXISTING Ro ancestor into an Rw child succeeds
    policy
        .write_file(
            "/ro_base/existing/allowed/sub/file.txt",
            b"allowed",
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
    assert_eq!(
        policy
            .read_text_file("/ro_base/existing/allowed/sub/file.txt")
            .unwrap(),
        "allowed"
    );
}

#[test]
fn policy_vfs_inode_refcounting_fail_closed_and_open_inode_with_mode() {
    let mut raw = SqliteVfs::in_memory().unwrap();
    raw.mkdir("/ro", MkdirOptions::default()).unwrap();
    raw.mkdir("/list", MkdirOptions::default()).unwrap();
    raw.write_file("/ro/a.txt", b"readonly", WriteFileOptions::default())
        .unwrap();
    raw.write_file("/list/b.txt", b"secret", WriteFileOptions::default())
        .unwrap();

    let mut policy = PolicyVfs::new(
        raw,
        PolicyVfsOptions {
            rules: vec![
                FsPolicyRule {
                    prefix: "/ro".to_string(),
                    access: FsAccessLevel::Ro,
                },
                FsPolicyRule {
                    prefix: "/list".to_string(),
                    access: FsAccessLevel::List,
                },
            ],
            default_access: FsAccessLevel::Rw,
            on_audit: None,
        },
    )
    .unwrap();

    // Opening the same inode twice and closing once MUST preserve Ro restriction
    let ino1 = policy.open_inode("/ro/a.txt", true).unwrap();
    let ino2 = policy.open_inode("/ro/a.txt", true).unwrap();
    assert_eq!(ino1, ino2);
    policy.close_inode(ino1);
    assert_eq!(
        policy.write_inode_at(ino2, 0, b"hack").unwrap_err().code,
        VfsErrorCode::Erofs
    );
    assert_eq!(policy.read_inode_at(ino2, 0, 8).unwrap(), b"readonly");
    policy.close_inode(ino2);

    // After final close (or for any untracked inode), all *_inode methods fail closed with EBADF
    assert_eq!(policy.stat_inode(ino2).unwrap_err().code, VfsErrorCode::Ebadf);
    assert_eq!(
        policy.read_inode_at(ino2, 0, 4).unwrap_err().code,
        VfsErrorCode::Ebadf
    );
    assert_eq!(
        policy.write_inode_at(999_999, 0, b"x").unwrap_err().code,
        VfsErrorCode::Ebadf
    );

    // open_inode_with_mode rejects disallowed intent up front
    assert_eq!(
        policy
            .open_inode_with_mode("/ro/a.txt", true, true, true)
            .unwrap_err()
            .code,
        VfsErrorCode::Erofs
    );
    assert_eq!(
        policy
            .open_inode_with_mode("/list/b.txt", true, true, false)
            .unwrap_err()
            .code,
        VfsErrorCode::Eacces
    );
    let ok_ino = policy
        .open_inode_with_mode("/ro/a.txt", true, true, false)
        .unwrap();
    assert_eq!(policy.read_inode_at(ok_ino, 0, 8).unwrap(), b"readonly");
    policy.close_inode(ok_ino);
}

#[test]
fn policy_vfs_blocks_intermediate_deny_hop_and_enotdir_oracle() {
    let mut raw = SqliteVfs::in_memory().unwrap();
    raw.mkdir("/rw", MkdirOptions::default()).unwrap();
    raw.mkdir("/deny", MkdirOptions::default()).unwrap();
    raw.write_file("/rw/target.txt", b"ok", WriteFileOptions::default())
        .unwrap();
    raw.write_file("/deny/file.txt", b"secret", WriteFileOptions::default())
        .unwrap();
    // /rw/hop1 -> /deny/hop2 -> /rw/target.txt
    raw.symlink("/deny/hop2", "/rw/hop1").unwrap();
    raw.symlink("/rw/target.txt", "/deny/hop2").unwrap();
    // /rw/oracle -> /deny/file.txt
    raw.symlink("/deny/file.txt", "/rw/oracle").unwrap();

    let mut policy = PolicyVfs::new(
        raw,
        PolicyVfsOptions {
            rules: vec![FsPolicyRule {
                prefix: "/deny".to_string(),
                access: FsAccessLevel::Deny,
            }],
            default_access: FsAccessLevel::Rw,
            on_audit: None,
        },
    )
    .unwrap();

    // Intermediate symlink hop through /deny MUST be blocked with EACCES
    assert_eq!(
        policy.read_file("/rw/hop1").unwrap_err().code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        policy.stat("/rw/hop1").unwrap_err().code,
        VfsErrorCode::Eacces
    );

    // ENOTDIR oracle into /deny/file.txt MUST return EACCES (not ENOTDIR)
    assert_eq!(
        policy.stat("/rw/oracle/sub").unwrap_err().code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        policy.stat("/deny/file.txt/sub").unwrap_err().code,
        VfsErrorCode::Eacces
    );
}

// ==================== 3. Symlink Loop Stack Overflow Fixes ====================

#[test]
fn write_file_and_copy_file_return_eloop_on_symlink_cycle() {
    let mut sqlite = SqliteVfs::in_memory().unwrap();
    sqlite.symlink("/b", "/a").unwrap();
    sqlite.symlink("/a", "/b").unwrap();
    sqlite
        .write_file("/src.txt", b"data", WriteFileOptions::default())
        .unwrap();
    assert_eq!(
        sqlite
            .write_file("/a", b"boom", WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Eloop
    );
    assert_eq!(
        sqlite.copy_file("/src.txt", "/a").unwrap_err().code,
        VfsErrorCode::Eloop
    );

    let mut mem = MemoryVfs::new();
    mem.symlink("/b", "/a").unwrap();
    mem.symlink("/a", "/b").unwrap();
    assert_eq!(
        mem.write_file("/a", b"boom", WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Eloop
    );
}

// ==================== 4. SQLite Whiteout LIKE Wildcard Bug ====================

#[test]
fn sqlite_whiteout_queries_do_not_treat_underscore_or_percent_as_wildcards() {
    use nanocell_vfs::WhiteoutKind;

    let mut vfs = SqliteVfs::in_memory().unwrap();
    vfs.set_whiteout("/dir_1/a.txt", WhiteoutKind::Whiteout)
        .unwrap();
    vfs.set_whiteout("/dirX1/b.txt", WhiteoutKind::Whiteout)
        .unwrap();
    vfs.set_whiteout("/100%/c.txt", WhiteoutKind::Whiteout)
        .unwrap();
    vfs.set_whiteout("/1000/d.txt", WhiteoutKind::Whiteout)
        .unwrap();

    let c1 = vfs.list_child_whiteout_names("/dir_1").unwrap();
    assert_eq!(c1.len(), 1);
    assert!(c1.contains("a.txt"));
    assert!(!c1.contains("b.txt"));

    let c2 = vfs.list_child_whiteout_names("/100%").unwrap();
    assert_eq!(c2.len(), 1);
    assert!(c2.contains("c.txt"));
    assert!(!c2.contains("d.txt"));

    vfs.clear_whiteouts_under("/dir_1").unwrap();
    assert!(vfs.get_whiteout("/dir_1/a.txt").unwrap().is_none());
    assert!(vfs.get_whiteout("/dirX1/b.txt").unwrap().is_some());

    vfs.clear_whiteouts_under("/100%").unwrap();
    assert!(vfs.get_whiteout("/100%/c.txt").unwrap().is_none());
    assert!(vfs.get_whiteout("/1000/d.txt").unwrap().is_some());
}

// ==================== 5. OverlayVfs Correctness Fixes ====================

#[cfg(unix)]
#[test]
fn overlay_cross_layer_symlinks_resolve_across_upper_and_lower() {
    use std::os::unix::fs::symlink;

    let lower = TempDir::new().unwrap();
    fs::create_dir_all(lower.path().join("ldir")).unwrap();
    fs::write(lower.path().join("lower_only.txt"), "from-lower").unwrap();
    fs::write(lower.path().join("ldir/item.txt"), "dir-item").unwrap();
    fs::write(lower.path().join("target.txt"), "old-lower").unwrap();
    symlink("target.txt", lower.path().join("lower_link")).unwrap();

    let mut ov = OverlayVfs::new(OverlayVfsOptions::new(lower.path())).unwrap();

    // Upper symlink -> lower file & lower dir
    ov.symlink("/lower_only.txt", "/upper_link").unwrap();
    ov.symlink("/ldir", "/upper_dir_link").unwrap();
    assert_eq!(ov.read_text_file("/upper_link").unwrap(), "from-lower");
    assert_eq!(ov.realpath("/upper_link").unwrap(), "/lower_only.txt");
    assert_eq!(
        ov.read_text_file("/upper_dir_link/item.txt").unwrap(),
        "dir-item"
    );

    // Lower symlink -> upper-modified target
    ov.write_file("/target.txt", b"new-upper", WriteFileOptions::default())
        .unwrap();
    assert_eq!(ov.read_text_file("/lower_link").unwrap(), "new-upper");

    // Lower symlink -> upper-whiteouted target returns ENOENT
    ov.unlink("/target.txt").unwrap();
    assert_eq!(
        ov.read_file("/lower_link").unwrap_err().code,
        VfsErrorCode::Enoent
    );
}

#[test]
fn overlay_commit_to_host_prunes_stale_files_under_opaque_recreated_subdirs() {
    let lower = TempDir::new().unwrap();
    fs::create_dir_all(lower.path().join("legacy/sub/deep")).unwrap();
    fs::write(lower.path().join("legacy/sub/old.txt"), "stale").unwrap();
    fs::write(lower.path().join("legacy/sub/deep/ghost.txt"), "ghost").unwrap();

    let mut ov = OverlayVfs::new(OverlayVfsOptions::new(lower.path())).unwrap();
    ov.rm(
        "/legacy",
        RmOptions {
            recursive: true,
            force: false,
        },
    )
    .unwrap();
    ov.mkdir(
        "/legacy/sub",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    ov.write_file(
        "/legacy/sub/fresh.txt",
        b"clean",
        WriteFileOptions::default(),
    )
    .unwrap();

    ov.commit_to_host(None).unwrap();
    assert!(lower.path().join("legacy/sub/fresh.txt").exists());
    assert!(!lower.path().join("legacy/sub/old.txt").exists());
    assert!(!lower.path().join("legacy/sub/deep").exists());
}

#[test]
fn overlay_rename_symlink_link_check_lower_collisions_and_open_unlink_semantics() {
    let lower = TempDir::new().unwrap();
    fs::create_dir_all(lower.path().join("nonempty_dir")).unwrap();
    fs::write(lower.path().join("nonempty_dir/f.txt"), "x").unwrap();
    fs::create_dir_all(lower.path().join("empty_dir")).unwrap();
    fs::write(lower.path().join("lower_file.txt"), "lower").unwrap();
    fs::write(lower.path().join("open_file.txt"), "original-lower").unwrap();

    let mut ov = OverlayVfs::new(OverlayVfsOptions::new(lower.path())).unwrap();
    ov.write_file("/ufile.txt", b"u", WriteFileOptions::default())
        .unwrap();
    ov.mkdir("/udir", MkdirOptions::default()).unwrap();

    // Rename collisions with lower-only entries
    assert_eq!(
        ov.rename("/ufile.txt", "/nonempty_dir").unwrap_err().code,
        VfsErrorCode::Eisdir
    );
    assert_eq!(
        ov.rename("/udir", "/lower_file.txt").unwrap_err().code,
        VfsErrorCode::Enotdir
    );
    assert_eq!(
        ov.rename("/udir", "/nonempty_dir").unwrap_err().code,
        VfsErrorCode::Enotempty
    );
    // Replacing empty lower-only dir succeeds
    ov.write_file("/udir/new.txt", b"ok", WriteFileOptions::default())
        .unwrap();
    ov.rename("/udir", "/empty_dir").unwrap();
    assert_eq!(ov.read_text_file("/empty_dir/new.txt").unwrap(), "ok");

    // symlink and link reject existing lower-only destinations with EEXIST
    assert_eq!(
        ov.symlink("/ufile.txt", "/lower_file.txt")
            .unwrap_err()
            .code,
        VfsErrorCode::Eexist
    );
    assert_eq!(
        ov.link("/ufile.txt", "/lower_file.txt").unwrap_err().code,
        VfsErrorCode::Eexist
    );

    // Open-unlink-recreate on lower file: open lower inode MUST NOT switch to new upper file
    let ino = ov.open_inode("/open_file.txt", true).unwrap();
    ov.unlink("/open_file.txt").unwrap();
    ov.write_file(
        "/open_file.txt",
        b"brand-new-upper-contents",
        WriteFileOptions::default(),
    )
    .unwrap();
    assert_eq!(ov.stat_inode(ino).unwrap().size, b"original-lower".len() as u64);
    assert_eq!(ov.read_inode_at(ino, 0, 64).unwrap(), b"original-lower");
    assert_eq!(
        ov.read_text_file("/open_file.txt").unwrap(),
        "brand-new-upper-contents"
    );
    ov.close_inode(ino);
}

// ==================== 6. SqliteVfs, MountVfs, MemoryVfs, Devices Fixes ====================

#[test]
fn sqlite_copy_file_follows_dst_symlink_and_diff_detects_sparse_truncate() {
    let mut vfs = SqliteVfs::in_memory().unwrap();
    vfs.write_file("/src.txt", b"copied", WriteFileOptions::default())
        .unwrap();
    vfs.write_file("/target.txt", b"old", WriteFileOptions::default())
        .unwrap();
    vfs.symlink("/target.txt", "/dst_link").unwrap();

    vfs.copy_file("/src.txt", "/dst_link").unwrap();
    assert_eq!(vfs.lstat("/dst_link").unwrap().file_type, FileType::Symlink);
    assert_eq!(vfs.read_text_file("/target.txt").unwrap(), "copied");

    // Sparse truncate extension (0 -> 4096 bytes with zero chunks) shows up in diff
    vfs.write_file("/sparse.bin", b"", WriteFileOptions::default())
        .unwrap();
    let snap = vfs.snapshot(Some("s0")).unwrap();
    vfs.truncate("/sparse.bin", 4096).unwrap();
    let diffs = vfs.diff(&snap.id, None).unwrap();
    assert_eq!(diffs.len(), 1);
    assert_eq!(diffs[0].path, "/sparse.bin");
    assert_eq!(diffs[0].kind, DiffKind::Modified);
    assert_eq!(diffs[0].old_size, Some(0));
    assert_eq!(diffs[0].new_size, Some(4096));
}

#[test]
fn mount_vfs_realpath_inode_remount_isolation_and_ancestor_protection() {
    let mut root = SqliteVfs::in_memory().unwrap();
    root.symlink("/", "/root_alias").unwrap();
    let mut sub = MemoryVfs::new();
    sub.write_file("/a.txt", b"mount-1", WriteFileOptions::default())
        .unwrap();

    let mut mount = MountVfs::new(Box::new(root));
    mount.mount("/mnt/sub", Box::new(sub)).unwrap();

    // realpath returns ENOENT for nonexistent path, Ok for existing & virtual mount ancestor
    assert_eq!(
        mount.realpath("/does/not/exist").unwrap_err().code,
        VfsErrorCode::Enoent
    );
    assert_eq!(mount.realpath("/mnt").unwrap(), "/mnt");
    assert_eq!(mount.realpath("/mnt/sub/a.txt").unwrap(), "/mnt/sub/a.txt");

    // Mount-point protection covers ancestors of mounts and symlinked paths
    assert_eq!(
        mount
            .rm(
                "/mnt",
                RmOptions {
                    recursive: true,
                    force: false,
                },
            )
            .unwrap_err()
            .code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        mount.rmdir("/mnt", true).unwrap_err().code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        mount
            .rm(
                "/root_alias/mnt/sub",
                RmOptions {
                    recursive: false,
                    force: false,
                },
            )
            .unwrap_err()
            .code,
        VfsErrorCode::Eacces
    );

    // Unmount + remount at same path does NOT route old open inode to new VFS
    let old_ino = mount.open_inode("/mnt/sub/a.txt", true).unwrap();
    mount.unmount("/mnt/sub").unwrap();
    let mut sub2 = MemoryVfs::new();
    sub2.write_file("/a.txt", b"mount-2", WriteFileOptions::default())
        .unwrap();
    mount.mount("/mnt/sub", Box::new(sub2)).unwrap();
    assert_eq!(
        mount.read_inode_at(old_ino, 0, 16).unwrap_err().code,
        VfsErrorCode::Enoent
    );
    mount.close_inode(old_ino);
}

#[test]
fn mount_vfs_begin_tx_rolls_back_earlier_mounts_on_failure() {
    struct FailBeginTxVfs(MemoryVfs);
    impl Vfs for FailBeginTxVfs {
        fn read_file(&mut self, p: &str) -> nanocell_vfs::VfsResult<Vec<u8>> { self.0.read_file(p) }
        fn write_file(&mut self, p: &str, d: &[u8], o: WriteFileOptions) -> nanocell_vfs::VfsResult<()> { self.0.write_file(p, d, o) }
        fn append_file(&mut self, p: &str, d: &[u8]) -> nanocell_vfs::VfsResult<()> { self.0.append_file(p, d) }
        fn truncate(&mut self, p: &str, l: u64) -> nanocell_vfs::VfsResult<()> { self.0.truncate(p, l) }
        fn read_at(&mut self, p: &str, o: u64, l: usize) -> nanocell_vfs::VfsResult<Vec<u8>> { self.0.read_at(p, o, l) }
        fn write_at(&mut self, p: &str, o: u64, d: &[u8]) -> nanocell_vfs::VfsResult<usize> { self.0.write_at(p, o, d) }
        fn mkdir(&mut self, p: &str, o: MkdirOptions) -> nanocell_vfs::VfsResult<()> { self.0.mkdir(p, o) }
        fn readdir(&mut self, p: &str) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::VfsDirent>> { self.0.readdir(p) }
        fn rmdir(&mut self, p: &str, r: bool) -> nanocell_vfs::VfsResult<()> { self.0.rmdir(p, r) }
        fn stat(&mut self, p: &str) -> nanocell_vfs::VfsResult<nanocell_vfs::VfsStat> { self.0.stat(p) }
        fn lstat(&mut self, p: &str) -> nanocell_vfs::VfsResult<nanocell_vfs::VfsStat> { self.0.lstat(p) }
        fn exists(&mut self, p: &str) -> bool { self.0.exists(p) }
        fn unlink(&mut self, p: &str) -> nanocell_vfs::VfsResult<()> { self.0.unlink(p) }
        fn rm(&mut self, p: &str, o: RmOptions) -> nanocell_vfs::VfsResult<()> { self.0.rm(p, o) }
        fn rename(&mut self, o: &str, n: &str) -> nanocell_vfs::VfsResult<()> { self.0.rename(o, n) }
        fn copy_file(&mut self, s: &str, d: &str) -> nanocell_vfs::VfsResult<()> { self.0.copy_file(s, d) }
        fn chmod(&mut self, p: &str, m: u32) -> nanocell_vfs::VfsResult<()> { self.0.chmod(p, m) }
        fn utimes(&mut self, p: &str, a: i64, m: i64) -> nanocell_vfs::VfsResult<()> { self.0.utimes(p, a, m) }
        fn symlink(&mut self, t: &str, l: &str) -> nanocell_vfs::VfsResult<()> { self.0.symlink(t, l) }
        fn readlink(&mut self, p: &str) -> nanocell_vfs::VfsResult<String> { self.0.readlink(p) }
        fn realpath(&mut self, p: &str) -> nanocell_vfs::VfsResult<String> { self.0.realpath(p) }
        fn link(&mut self, e: &str, n: &str) -> nanocell_vfs::VfsResult<()> { self.0.link(e, n) }
        fn begin_tx(&mut self) -> nanocell_vfs::VfsResult<()> {
            Err(VfsError::new(VfsErrorCode::Eio, "simulated begin_tx failure"))
        }
        fn commit_tx(&mut self) -> nanocell_vfs::VfsResult<()> { Ok(()) }
        fn rollback_tx(&mut self) -> nanocell_vfs::VfsResult<()> { Ok(()) }
        fn snapshot(&mut self, n: Option<&str>) -> nanocell_vfs::VfsResult<nanocell_vfs::SnapshotInfo> { self.0.snapshot(n) }
        fn list_snapshots(&mut self) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::SnapshotInfo>> { self.0.list_snapshots() }
        fn rollback(&mut self, id: &str) -> nanocell_vfs::VfsResult<()> { self.0.rollback(id) }
        fn diff(&mut self, f: &str, t: Option<&str>) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::DiffEntry>> { self.0.diff(f, t) }
        fn delete_snapshot(&mut self, id: &str) -> nanocell_vfs::VfsResult<()> { self.0.delete_snapshot(id) }
        fn get_rev(&mut self) -> nanocell_vfs::VfsResult<i64> { self.0.get_rev() }
        fn get_changes_since(&mut self, r: i64) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::VfsChange>> { self.0.get_changes_since(r) }
        fn gc(&mut self) -> nanocell_vfs::VfsResult<nanocell_vfs::GcResult> { self.0.gc() }
    }

    let root = SqliteVfs::in_memory().unwrap();
    let mut mount = MountVfs::new(Box::new(root));
    // Mount order puts longer mount_point first: `/zz/good` starts tx, `/a` fails -> `/zz/good` must rollback
    mount
        .mount("/zz/good", Box::new(SqliteVfs::in_memory().unwrap()))
        .unwrap();
    mount
        .mount("/a", Box::new(FailBeginTxVfs(MemoryVfs::new())))
        .unwrap();

    assert_eq!(mount.begin_tx().unwrap_err().code, VfsErrorCode::Eio);

    // If `/zz/good` was left with a dangling BEGIN IMMEDIATE, another write+tx would fail or desync
    mount.unmount("/a").unwrap();
    mount.begin_tx().unwrap();
    mount
        .write_file("/zz/good/ok.txt", b"clean", WriteFileOptions::default())
        .unwrap();
    mount.commit_tx().unwrap();
    assert_eq!(mount.read_text_file("/zz/good/ok.txt").unwrap(), "clean");
}

#[test]
fn memory_vfs_overflow_guards_and_inode_metadata_tracking() {
    let mut mem = MemoryVfs::new();
    mem.write_file("/f.bin", b"hello", WriteFileOptions::default())
        .unwrap();

    // Overflow checks (no panic)
    assert_eq!(
        mem.write_at("/f.bin", u64::MAX, b"x").unwrap_err().code,
        VfsErrorCode::Efbig
    );
    let ino = mem.open_inode("/f.bin", true).unwrap();
    assert_eq!(
        mem.write_inode_at(ino, u64::MAX, b"x").unwrap_err().code,
        VfsErrorCode::Efbig
    );
    assert!(mem.read_inode_at(ino, u64::MAX, 16).unwrap().is_empty());
    let mut buf = [0u8; 8];
    assert_eq!(mem.read_inode_at_into(ino, u64::MAX, &mut buf).unwrap(), 0);

    // write_inode_at & truncate_inode update rev and record changes
    let rev0 = mem.get_rev().unwrap();
    mem.write_inode_at(ino, 5, b"!").unwrap();
    let rev1 = mem.get_rev().unwrap();
    assert!(rev1 > rev0);
    assert_eq!(mem.stat_inode(ino).unwrap().rev, rev1);
    assert_eq!(mem.get_changes_since(rev0).unwrap().len(), 1);

    mem.truncate_inode(ino, 3).unwrap();
    let rev2 = mem.get_rev().unwrap();
    assert!(rev2 > rev1);
    assert_eq!(mem.stat_inode(ino).unwrap().rev, rev2);
    assert_eq!(mem.get_changes_since(rev0).unwrap().len(), 2);
    mem.close_inode(ino);
}

#[test]
fn static_device_supports_seeking_back_to_zero_and_huge_offsets() {
    let spec = Arc::new(StaticDeviceSpec {
        device_type: VirtualDeviceType::RegularFile,
        content: b"abcdef".to_vec(),
    });
    let mut dev = spec.open(VirtualDeviceOpenFlags { read: true, ..Default::default() }).unwrap();

    assert_eq!(dev.read_chunk(0, 4).unwrap(), b"abcd");
    assert_eq!(dev.read_chunk(4, 16).unwrap(), b"ef");
    assert!(dev.read_chunk(6, 16).unwrap().is_empty());

    // Seeking back to 0 must NOT be permanently latched at EOF
    assert_eq!(dev.read_chunk(0, 6).unwrap(), b"abcdef");
    // Overflow-safe bounds
    assert!(dev.read_chunk(u64::MAX, usize::MAX).unwrap().is_empty());
    assert_eq!(dev.read_chunk(2, usize::MAX).unwrap(), b"cdef");
}
