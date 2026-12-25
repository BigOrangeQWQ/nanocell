use std::fs;
use std::sync::Arc;

use nanocell_vfs::{
    DiffKind, FileType, FsAccessLevel, FsPolicyRule, MemoryVfs, MkdirOptions, MountVfs,
    OverlayVfs, OverlayVfsOptions, PolicyVfs, PolicyVfsOptions, RmOptions, SqliteVfs,
    SqliteVfsOptions, StaticDeviceSpec, Vfs, VfsError, VfsErrorCode, VfsQuota,
    VirtualDeviceOpenFlags, VirtualDeviceSpec, VirtualDeviceType, WriteFileOptions,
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

#[test]
fn sqlite_vfs_rejects_corrupt_metadata_and_bounds_orphan_blobs_and_symlinks() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("corrupt.db");

    // 1. Corrupt `chunk_size = 0` in `vfs_meta` must be rejected on open instead of panicking on div-by-zero.
    {
        let mut vfs = SqliteVfs::new(SqliteVfsOptions {
            filename: Some(db_path.clone()),
            ..Default::default()
        })
        .unwrap();
        vfs.write_file("/ok.txt", b"hello", WriteFileOptions::default())
            .unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("UPDATE vfs_meta SET v = '0' WHERE k = 'chunk_size'", [])
            .unwrap();
    }
    let err = SqliteVfs::new(SqliteVfsOptions {
        filename: Some(db_path.clone()),
        ..Default::default()
    })
    .err()
    .expect("chunk_size=0 must fail cleanly");
    assert_eq!(err.code, VfsErrorCode::Einval);

    // 2. Restore valid `chunk_size`, corrupt `size = -5` -> reading node must fail cleanly instead of wrapping to u64::MAX.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE vfs_meta SET v = '65536' WHERE k = 'chunk_size'",
            [],
        )
        .unwrap();
        conn.execute("UPDATE vfs_nodes SET size = -5 WHERE type = 'file'", [])
            .unwrap();
    }
    {
        let mut vfs = SqliteVfs::new(SqliteVfsOptions {
            filename: Some(db_path.clone()),
            ..Default::default()
        })
        .unwrap();
        assert!(vfs.stat("/ok.txt").is_err(), "negative node size must error");
    }

    // 3. Repeatedly overwriting a file under `max_total_size` auto-reclaims orphan CAS blobs
    //    so physical `vfs_blobs` storage stays bounded (closing the CAS quota bypass).
    let quota_db = tmp.path().join("quota-orphan.db");
    {
        let mut vfs = SqliteVfs::new(SqliteVfsOptions {
            filename: Some(quota_db.clone()),
            quota: VfsQuota {
                max_file_size: Some(4096),
                max_total_size: Some(4096),
                max_nodes: None,
            },
            ..Default::default()
        })
        .unwrap();
        for i in 0..80u32 {
            let mut payload = vec![(i & 0xff) as u8; 2048];
            payload[0..4].copy_from_slice(&i.to_le_bytes());
            vfs.write_file("/churn.bin", &payload, WriteFileOptions::default())
                .unwrap();
        }
        // Oversized symlink target (> 64 KiB) is rejected.
        let huge_target = "a".repeat(70_000);
        assert_eq!(
            vfs.symlink(&huge_target, "/bad-link").unwrap_err().code,
            VfsErrorCode::Enametoolong
        );
    }
    {
        let conn = rusqlite::Connection::open(&quota_db).unwrap();
        let total_blob_bytes: i64 = conn
            .query_row("SELECT COALESCE(SUM(size), 0) FROM vfs_blobs", [], |r| {
                r.get(0)
            })
            .unwrap();
        // Without inline orphan GC, 80 * 2048 = 163_840 bytes would remain in `vfs_blobs`.
        assert!(
            total_blob_bytes <= 8192,
            "expected physical vfs_blobs to stay bounded near max_total_size, got {total_blob_bytes}"
        );
    }

    // 4. Sparse file with huge logical size must fail cleanly on single-shot `read_file` instead of OOMing.
    let mut mem = SqliteVfs::in_memory().unwrap();
    mem.write_file("/sparse.bin", b"", WriteFileOptions::default())
        .unwrap();
    mem.truncate("/sparse.bin", 10 * 1024 * 1024 * 1024)
        .unwrap();
    assert_eq!(
        mem.read_file("/sparse.bin").unwrap_err().code,
        VfsErrorCode::Efbig
    );
}

#[test]
fn host_ro_vfs_enforces_read_only_symlink_confinement_and_streaming_reads() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("ro-root");
    let outside = tmp.path().join("secret.txt");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/hello.txt"), b"hello-ro-vfs").unwrap();
    fs::write(&outside, b"top-secret").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, root.join("escape-abs")).unwrap();
        std::os::unix::fs::symlink("../../secret.txt", root.join("sub/escape-rel")).unwrap();
        std::os::unix::fs::symlink("hello.txt", root.join("sub/inside-link")).unwrap();
    }

    let mut ro = nanocell_vfs::HostRoVfs::new(&root).unwrap();
    assert_eq!(ro.read_file("/sub/hello.txt").unwrap(), b"hello-ro-vfs");
    assert_eq!(ro.stat("/sub/hello.txt").unwrap().size, 12);

    // Streaming open_inode read
    let ino = ro.open_inode("/sub/hello.txt", true).unwrap();
    let mut buf = [0u8; 5];
    assert_eq!(ro.read_inode_at_into(ino, 6, &mut buf).unwrap(), 5);
    assert_eq!(&buf, b"ro-vf");
    ro.close_inode(ino);

    // Every mutating operation returns EROFS
    assert_eq!(
        ro.write_file("/new.txt", b"x", WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Erofs
    );
    assert_eq!(
        ro.mkdir("/newdir", MkdirOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Erofs
    );
    assert_eq!(ro.unlink("/sub/hello.txt").unwrap_err().code, VfsErrorCode::Erofs);

    #[cfg(unix)]
    {
        assert_eq!(
            ro.read_file("/sub/inside-link").unwrap(),
            b"hello-ro-vfs"
        );
        assert_eq!(
            ro.read_file("/escape-abs").unwrap_err().code,
            VfsErrorCode::Eacces
        );
        assert_eq!(
            ro.read_file("/sub/escape-rel").unwrap_err().code,
            VfsErrorCode::Eacces
        );
    }
}

#[test]
fn file_backed_overlay_empty_caches_invalidate_on_same_connection_writes() {
    let tmp = TempDir::new().unwrap();
    let lower = tmp.path().join("repo");
    fs::create_dir_all(&lower).unwrap();
    fs::write(lower.join("orig.txt"), b"orig").unwrap();

    let upper_db = tmp.path().join("upper.db");
    let mut ov = OverlayVfs::new(OverlayVfsOptions {
        lower_dir: lower,
        upper: None,
        upper_options: SqliteVfsOptions {
            filename: Some(upper_db),
            ..Default::default()
        },
        validate_windows_filenames: false,
    })
    .unwrap();

    // Prime empty caches on the file-backed upper DB.
    assert_eq!(ov.read_file("/orig.txt").unwrap(), b"orig");
    assert!(!ov.exists("/new.txt"));

    // Create empty file then immediately open & write via inode (same connection as Bash `echo fresh > /work/new.txt`).
    ov.write_file("/new.txt", b"", WriteFileOptions::default())
        .unwrap();
    let ino = ov.open_inode("/new.txt", true).unwrap();
    ov.write_inode_at(ino, 0, b"fresh\n").unwrap();
    ov.close_inode(ino);
    assert_eq!(ov.read_file("/new.txt").unwrap(), b"fresh\n");

    // Delete lower file (sets whiteout) and verify whiteout cache updates immediately on same connection.
    ov.unlink("/orig.txt").unwrap();
    assert!(!ov.exists("/orig.txt"));
}

#[test]
fn policy_rules_probe_hint_is_single_use_and_never_serves_stale_metadata() {
    let tmp = TempDir::new().unwrap();
    let lower = tmp.path().join("repo");
    fs::create_dir_all(lower.join("ro")).unwrap();
    fs::write(lower.join("a.txt"), b"v1").unwrap();
    fs::write(lower.join("ro/secret.txt"), b"ro-data").unwrap();

    let ov = OverlayVfs::new(OverlayVfsOptions::new(&lower)).unwrap();
    let mut mount = MountVfs::new(Box::new(SqliteVfs::in_memory().unwrap()));
    mount.mount("/workspace", Box::new(ov)).unwrap();

    let mut pvfs = PolicyVfs::new(
        mount,
        PolicyVfsOptions {
            rules: vec![
                FsPolicyRule {
                    prefix: "/workspace".to_string(),
                    access: FsAccessLevel::Rw,
                },
                FsPolicyRule {
                    prefix: "/workspace/ro".to_string(),
                    access: FsAccessLevel::Ro,
                },
            ],
            default_access: FsAccessLevel::Deny,
            on_audit: None,
        },
    )
    .unwrap();

    // 1. `stat` returns early from `probe_path` and must reset the hint so external host edits
    //    are observed immediately on the subsequent `read_file` / `stat`.
    assert_eq!(pvfs.stat("/workspace/a.txt").unwrap().size, 2);
    fs::write(lower.join("a.txt"), b"v2-longer").unwrap();
    assert_eq!(pvfs.stat("/workspace/a.txt").unwrap().size, 9);
    assert_eq!(pvfs.read_file("/workspace/a.txt").unwrap(), b"v2-longer");

    // 2. Snapshot -> upper overwrite -> rollback must clear any hint and reflect rolled-back data.
    let snap = pvfs.snapshot(Some("before-edit")).unwrap();
    pvfs.write_file("/workspace/a.txt", b"upper-v3", WriteFileOptions::default())
        .unwrap();
    assert_eq!(pvfs.read_file("/workspace/a.txt").unwrap(), b"upper-v3");
    pvfs.rollback(&snap.id).unwrap();
    assert_eq!(pvfs.read_file("/workspace/a.txt").unwrap(), b"v2-longer");

    // 3. Denied write to read-only rule clears hint; subsequent read still succeeds cleanly.
    assert_eq!(
        pvfs.write_file(
            "/workspace/ro/secret.txt",
            b"bad",
            WriteFileOptions::default()
        )
        .unwrap_err()
        .code,
        VfsErrorCode::Erofs
    );
    assert_eq!(
        pvfs.read_file("/workspace/ro/secret.txt").unwrap(),
        b"ro-data"
    );

    // 4. `open_inode_with_stat` + `read_inode_at_into` works cleanly through single-pass probe hint.
    let (ino, st) = pvfs
        .open_inode_with_stat("/workspace/a.txt", true, true, false)
        .unwrap();
    assert_eq!(st.size, 9);
    let mut buf = [0u8; 16];
    let n = pvfs.read_inode_at_into(ino, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"v2-longer");
    pvfs.close_inode(ino);
}

#[test]
fn scoped_dir_fd_cache_accelerates_reads_enforces_confinement_and_clears_on_exit() {
    let tmp = TempDir::new().unwrap();
    let lower = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(lower.join("sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(lower.join("sub/a.txt"), b"alpha").unwrap();
    fs::write(lower.join("sub/b.txt"), b"beta").unwrap();
    fs::write(outside.join("secret.txt"), b"top-secret").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.join("secret.txt"), lower.join("sub/escape.txt"))
            .unwrap();
        std::os::unix::fs::symlink("a.txt", lower.join("sub/local-link.txt")).unwrap();
    }

    let mut mount = MountVfs::new(Box::new(SqliteVfs::in_memory().unwrap()));
    mount
        .mount("/ro", Box::new(nanocell_vfs::HostRoVfs::new(&lower).unwrap()))
        .unwrap();
    mount
        .mount("/cow", Box::new(OverlayVfs::new(OverlayVfsOptions::new(&lower)).unwrap()))
        .unwrap();

    // Enter nested scopes (simulating brush -> rg)
    mount.enter_dir_cache_scope();
    mount.enter_dir_cache_scope();

    for prefix in ["/ro", "/cow"] {
        // Warm dir cache via readdir + open_inode_with_stat
        let entries = mount.readdir(&format!("{prefix}/sub")).unwrap();
        assert!(entries.iter().any(|e| e.name == "a.txt"));

        assert_eq!(mount.read_file(&format!("{prefix}/sub/a.txt")).unwrap(), b"alpha");
        let (ino, st) = mount
            .open_inode_with_stat(&format!("{prefix}/sub/b.txt"), true, true, false)
            .unwrap();
        assert_eq!(st.size, 4);
        let mut buf = [0u8; 8];
        let n = mount.read_inode_at_into(ino, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"beta");
        mount.close_inode(ino);

        assert_eq!(mount.stat(&format!("{prefix}/sub/a.txt")).unwrap().size, 5);
        assert!(mount.stat(&format!("{prefix}/sub/missing.txt")).is_err());

        #[cfg(unix)]
        {
            assert_eq!(
                mount
                    .read_file(&format!("{prefix}/sub/local-link.txt"))
                    .unwrap(),
                b"alpha"
            );
            assert_eq!(
                mount
                    .read_file(&format!("{prefix}/sub/escape.txt"))
                    .unwrap_err()
                    .code,
                VfsErrorCode::Eacces
            );
            assert_eq!(
                mount
                    .open_inode_with_stat(&format!("{prefix}/sub/escape.txt"), true, true, false)
                    .unwrap_err()
                    .code,
                VfsErrorCode::Eacces
            );
        }
    }

    // Exit nested scopes completely -> all cached dir fds must be closed immediately.
    mount.exit_dir_cache_scope();
    mount.exit_dir_cache_scope();

    // External host replaces `sub/` with a symlink pointing outside `lower`:
    // because the scope exited, subsequent access MUST detect the escape with EACCES.
    #[cfg(unix)]
    {
        fs::remove_dir_all(lower.join("sub")).unwrap();
        std::os::unix::fs::symlink(&outside, lower.join("sub")).unwrap();
        assert_eq!(
            mount.read_file("/ro/sub/secret.txt").unwrap_err().code,
            VfsErrorCode::Eacces
        );
        assert_eq!(
            mount.read_file("/cow/sub/secret.txt").unwrap_err().code,
            VfsErrorCode::Eacces
        );
    }
}

#[test]
fn overlay_lazy_lower_open_preserves_unlink_overwrite_and_rename_semantics() {
    let tmp = TempDir::new().unwrap();
    let lower = tmp.path().join("lower");
    fs::create_dir_all(lower.join("dir")).unwrap();
    fs::write(lower.join("dir/uwo.txt"), b"original-lower-uwo").unwrap();
    fs::write(lower.join("dir/overwrite.txt"), b"original-lower-ow").unwrap();
    fs::write(lower.join("dir/rename.txt"), b"original-lower-ren").unwrap();

    let mut overlay = OverlayVfs::new(OverlayVfsOptions::new(&lower)).unwrap();
    overlay.enter_dir_cache_scope();
    let _ = overlay.readdir("/dir").unwrap();

    // 1. Open lower file read-only (deferred host open), unlink BEFORE first read,
    //    then read & stat from the open inode -> must still see original lower content.
    let (ino_uwo, st_uwo) = overlay
        .open_inode_with_stat("/dir/uwo.txt", true, true, false)
        .unwrap();
    assert_eq!(st_uwo.size, 18);
    overlay.unlink("/dir/uwo.txt").unwrap();
    assert!(!overlay.exists("/dir/uwo.txt"));
    assert_eq!(overlay.stat_inode(ino_uwo).unwrap().size, 18);
    assert_eq!(
        overlay.read_inode_at(ino_uwo, 0, 64).unwrap(),
        b"original-lower-uwo"
    );
    overlay.close_inode(ino_uwo);

    // 2. Open lower file read-only (deferred), overwrite via CoW `write_file` BEFORE first read,
    //    then verify old fd still reads original lower content while path reads new upper content.
    let (ino_ow, _) = overlay
        .open_inode_with_stat("/dir/overwrite.txt", true, true, false)
        .unwrap();
    overlay
        .write_file("/dir/overwrite.txt", b"new-upper", WriteFileOptions::default())
        .unwrap();
    assert_eq!(
        overlay.read_inode_at(ino_ow, 0, 64).unwrap(),
        b"original-lower-ow"
    );
    assert_eq!(overlay.read_file("/dir/overwrite.txt").unwrap(), b"new-upper");
    overlay.close_inode(ino_ow);

    // 3. Open lower file read-only (deferred), rename parent dir BEFORE first read,
    //    then verify open fd still reads original lower content.
    let (ino_ren, _) = overlay
        .open_inode_with_stat("/dir/rename.txt", true, true, false)
        .unwrap();
    overlay.rename("/dir", "/dir_moved").unwrap();
    assert_eq!(
        overlay.read_inode_at(ino_ren, 0, 64).unwrap(),
        b"original-lower-ren"
    );
    overlay.close_inode(ino_ren);

    // 4. Unread lazy open + close works with zero errors and no leaked counter.
    let (ino_noop, st_noop) = overlay
        .open_inode_with_stat("/dir_moved/rename.txt", true, true, false)
        .unwrap();
    assert_eq!(st_noop.size, 18);
    overlay.close_inode(ino_noop);

    overlay.exit_dir_cache_scope();
}
