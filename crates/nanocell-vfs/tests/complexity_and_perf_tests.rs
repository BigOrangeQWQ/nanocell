use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nanocell_vfs::{
    DefaultDevicesOptions, DiffKind, FsAccessLevel, FsPolicyRule, MemoryVfs, MkdirOptions,
    MountVfs, OverlayVfs, OverlayVfsOptions, PathResolveOutcome, PolicyVfs, PolicyVfsOptions,
    RmOptions, SqliteVfs, SqliteVfsOptions, StaticDeviceSpec, Vfs, VfsErrorCode, VfsQuota,
    VfsResult, VirtualDeviceType, WhiteoutKind, WriteFileOptions, create_default_device_registry,
    run_transaction,
};
use tempfile::TempDir;

struct CountingVfs<V: Vfs> {
    inner: V,
    lstat_calls: Arc<AtomicUsize>,
    probe_calls: Arc<AtomicUsize>,
}

impl<V: Vfs> Vfs for CountingVfs<V> {
    fn read_file(&mut self, path: &str) -> VfsResult<Vec<u8>> {
        self.inner.read_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8], opts: WriteFileOptions) -> VfsResult<()> {
        self.inner.write_file(path, data, opts)
    }
    fn append_file(&mut self, path: &str, data: &[u8]) -> VfsResult<()> {
        self.inner.append_file(path, data)
    }
    fn truncate(&mut self, path: &str, length: u64) -> VfsResult<()> {
        self.inner.truncate(path, length)
    }
    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> VfsResult<Vec<u8>> {
        self.inner.read_at(path, offset, length)
    }
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.inner.write_at(path, offset, data)
    }
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        self.inner.mkdir(path, opts)
    }
    fn readdir(&mut self, path: &str) -> VfsResult<Vec<nanocell_vfs::VfsDirent>> {
        self.inner.readdir(path)
    }
    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        self.inner.rmdir(path, recursive)
    }
    fn stat(&mut self, path: &str) -> VfsResult<nanocell_vfs::VfsStat> {
        self.inner.stat(path)
    }
    fn lstat(&mut self, path: &str) -> VfsResult<nanocell_vfs::VfsStat> {
        self.lstat_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.lstat(path)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.inner.exists(path)
    }
    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        self.inner.unlink(path)
    }
    fn rm(&mut self, path: &str, opts: RmOptions) -> VfsResult<()> {
        self.inner.rm(path, opts)
    }
    fn rename(&mut self, old_path: &str, new_path: &str) -> VfsResult<()> {
        self.inner.rename(old_path, new_path)
    }
    fn copy_file(&mut self, src: &str, dst: &str) -> VfsResult<()> {
        self.inner.copy_file(src, dst)
    }
    fn chmod(&mut self, path: &str, mode: u32) -> VfsResult<()> {
        self.inner.chmod(path, mode)
    }
    fn utimes(&mut self, path: &str, atime_ms: i64, mtime_ms: i64) -> VfsResult<()> {
        self.inner.utimes(path, atime_ms, mtime_ms)
    }
    fn symlink(&mut self, target: &str, link_path: &str) -> VfsResult<()> {
        self.inner.symlink(target, link_path)
    }
    fn readlink(&mut self, path: &str) -> VfsResult<String> {
        self.inner.readlink(path)
    }
    fn realpath(&mut self, path: &str) -> VfsResult<String> {
        self.inner.realpath(path)
    }
    fn link(&mut self, existing_path: &str, new_path: &str) -> VfsResult<()> {
        self.inner.link(existing_path, new_path)
    }
    fn begin_tx(&mut self) -> VfsResult<()> {
        self.inner.begin_tx()
    }
    fn commit_tx(&mut self) -> VfsResult<()> {
        self.inner.commit_tx()
    }
    fn rollback_tx(&mut self) -> VfsResult<()> {
        self.inner.rollback_tx()
    }
    fn snapshot(&mut self, name: Option<&str>) -> VfsResult<nanocell_vfs::SnapshotInfo> {
        self.inner.snapshot(name)
    }
    fn list_snapshots(&mut self) -> VfsResult<Vec<nanocell_vfs::SnapshotInfo>> {
        self.inner.list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.inner.rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> VfsResult<Vec<nanocell_vfs::DiffEntry>> {
        self.inner.diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> VfsResult<()> {
        self.inner.delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> VfsResult<i64> {
        self.inner.get_rev()
    }
    fn get_changes_since(&mut self, rev: i64) -> VfsResult<Vec<nanocell_vfs::VfsChange>> {
        self.inner.get_changes_since(rev)
    }
    fn gc(&mut self) -> VfsResult<nanocell_vfs::GcResult> {
        self.inner.gc()
    }
    fn probe_path(&mut self, norm_path: &str, follow_last: bool) -> VfsResult<PathResolveOutcome> {
        self.probe_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.probe_path(norm_path, follow_last)
    }
}

/// Deterministic complexity guard: proves that a 5-layer VFS stack
/// (`PolicyVfs -> MountVfs -> PolicyVfs(Ro) -> OverlayVfs -> SqliteVfs`)
/// performs strictly O(1) `probe_path` calls (and 0 redundant prefix `lstat` calls)
/// even at path depth D = 60, instead of O(D^3..D^5).
#[test]
fn layered_vfs_stack_resolves_deep_paths_in_single_pass() {
    let tmp = TempDir::new().unwrap();
    let mut host_dir = tmp.path().to_path_buf();
    let mut rel_segments = Vec::new();
    for i in 0..60 {
        let seg = format!("d{i}");
        host_dir.push(&seg);
        rel_segments.push(seg);
    }
    fs::create_dir_all(&host_dir).unwrap();
    fs::write(host_dir.join("leaf.txt"), b"deep-ok").unwrap();

    let mut overlay = OverlayVfs::new(OverlayVfsOptions::new(tmp.path())).unwrap();
    // Ensure upper layer has both non-root nodes and whiteouts so no empty-cache shortcut hides work.
    overlay
        .write_file("/marker.txt", b"upper", WriteFileOptions::default())
        .unwrap();
    overlay
        .upper_mut()
        .set_whiteout("/ghost.txt", WhiteoutKind::Whiteout)
        .unwrap();

    let lstat_calls = Arc::new(AtomicUsize::new(0));
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let counting = CountingVfs {
        inner: overlay,
        lstat_calls: Arc::clone(&lstat_calls),
        probe_calls: Arc::clone(&probe_calls),
    };
    let ro_inner = PolicyVfs::new(
        counting,
        PolicyVfsOptions {
            rules: Vec::new(),
            default_access: FsAccessLevel::Ro,
            on_audit: None,
        },
    )
    .unwrap();

    let root = SqliteVfs::in_memory().unwrap();
    let mut mount = MountVfs::new(Box::new(root));
    mount.mount_tmpfs("/tmp", Box::new(MemoryVfs::new())).unwrap();
    mount.mount("/workspace", Box::new(ro_inner)).unwrap();

    let mut policy = PolicyVfs::new(
        mount,
        PolicyVfsOptions {
            rules: vec![
                FsPolicyRule {
                    prefix: "/workspace".to_string(),
                    access: FsAccessLevel::Ro,
                },
                FsPolicyRule {
                    prefix: "/secrets".to_string(),
                    access: FsAccessLevel::Deny,
                },
            ],
            default_access: FsAccessLevel::Deny,
            on_audit: None,
        },
    )
    .unwrap();

    let deep_path = format!("/workspace/{}/leaf.txt", rel_segments.join("/"));

    lstat_calls.store(0, Ordering::Relaxed);
    probe_calls.store(0, Ordering::Relaxed);

    let st = policy.stat(&deep_path).unwrap();
    assert_eq!(st.size, 7);
    assert_eq!(lstat_calls.load(Ordering::Relaxed), 0);
    assert_eq!(probe_calls.load(Ordering::Relaxed), 1);

    let data = policy.read_file(&deep_path).unwrap();
    assert_eq!(data, b"deep-ok");
    assert_eq!(lstat_calls.load(Ordering::Relaxed), 0);
    // 1 probe from PolicyVfs::stat + 1 probe from PolicyVfs::read_file (MountVfs::last_probe_route
    // reuses PolicyVfs's probe without a second route_target probe).
    assert_eq!(probe_calls.load(Ordering::Relaxed), 2);
}

#[test]
fn memory_vfs_undo_log_transactions_nested_and_snapshot_rollback() {
    let mut vfs = MemoryVfs::new();
    // Seed 500 files so O(N + H) cloning would be huge if triggered across many transactions.
    for i in 0..500 {
        vfs.write_file(
            &format!("/seed/f{i}.txt"),
            format!("content-{i}").as_bytes(),
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
    }

    // 1. Nested create + inner commit + outer rollback
    vfs.begin_tx().unwrap();
    vfs.mkdir("/txdir", MkdirOptions::default()).unwrap();
    vfs.begin_tx().unwrap();
    vfs.write_file("/txdir/nested.txt", b"hello", WriteFileOptions::default())
        .unwrap();
    vfs.commit_tx().unwrap();
    assert!(vfs.exists("/txdir/nested.txt"));
    vfs.rollback_tx().unwrap();
    assert!(!vfs.exists("/txdir"));
    assert!(!vfs.exists("/txdir/nested.txt"));

    // 2. Delete file + rmdir inside tx, then rollback restores both dir and file
    vfs.mkdir("/keep", MkdirOptions::default()).unwrap();
    vfs.write_file("/keep/item.txt", b"important", WriteFileOptions::default())
        .unwrap();
    let rev_before = vfs.get_rev().unwrap();
    vfs.begin_tx().unwrap();
    vfs.unlink("/keep/item.txt").unwrap();
    vfs.rmdir("/keep", false).unwrap();
    assert!(!vfs.exists("/keep"));
    vfs.rollback_tx().unwrap();
    assert_eq!(vfs.read_file("/keep/item.txt").unwrap(), b"important");
    assert_eq!(vfs.get_rev().unwrap(), rev_before);

    // 3. Snapshot rollback inside nested tx, then outer rollback_tx restores pre-tx state
    let snap = vfs.snapshot(Some("before")).unwrap();
    vfs.write_file("/after_snap.txt", b"v1", WriteFileOptions::default())
        .unwrap();
    vfs.begin_tx().unwrap();
    vfs.write_file("/after_snap.txt", b"v2", WriteFileOptions::default())
        .unwrap();
    vfs.begin_tx().unwrap();
    vfs.rollback(&snap.id).unwrap();
    assert!(!vfs.exists("/after_snap.txt"));
    vfs.commit_tx().unwrap();
    vfs.rollback_tx().unwrap();
    assert_eq!(vfs.read_file("/after_snap.txt").unwrap(), b"v1");

    // 4. Cached hash invalidation on overwrite / write_at / truncate
    let s1 = vfs.snapshot(Some("s1")).unwrap();
    vfs.write_at("/after_snap.txt", 0, b"v9").unwrap();
    let d1 = vfs.diff(&s1.id, None).unwrap();
    assert_eq!(d1.len(), 1);
    assert_eq!(d1[0].kind, DiffKind::Modified);
    let s2 = vfs.snapshot(Some("s2")).unwrap();
    vfs.truncate("/after_snap.txt", 1).unwrap();
    let d2 = vfs.diff(&s2.id, None).unwrap();
    assert_eq!(d2.len(), 1);
    assert_eq!(d2[0].kind, DiffKind::Modified);

    // 5. Many sequential transactions stay fast
    for i in 0..500 {
        let _ = run_transaction(&mut vfs, |v| {
            v.write_file("/tx_counter.txt", format!("{i}").as_bytes(), WriteFileOptions::default())?;
            if i % 2 == 0 {
                return Err(nanocell_vfs::VfsError::new(VfsErrorCode::Einval, "abort"));
            }
            Ok(())
        });
    }
    assert_eq!(vfs.read_text_file("/tx_counter.txt").unwrap(), "499");
}

#[test]
fn sqlite_cached_quotas_track_all_mutations_and_external_connections() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("quota.db");

    let mut vfs_a = SqliteVfs::new(SqliteVfsOptions {
        filename: Some(db_path.clone()),
        quota: VfsQuota {
            max_file_size: Some(100),
            max_total_size: Some(150),
            max_nodes: Some(6), // root + 5 nodes
        },
        ..Default::default()
    })
    .unwrap();

    vfs_a
        .write_file("/a.txt", &[b'a'; 60], WriteFileOptions::default())
        .unwrap();
    vfs_a
        .write_file("/b.txt", &[b'b'; 60], WriteFileOptions::default())
        .unwrap();
    // 120 + 40 > 150 -> ENOSPC
    assert_eq!(
        vfs_a
            .write_file("/c.txt", &[b'c'; 40], WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Enospc
    );
    // Overwrite /a.txt to 20 bytes -> total = 80
    vfs_a
        .write_file("/a.txt", &[b'a'; 20], WriteFileOptions::default())
        .unwrap();
    // Truncate /b.txt to 30 bytes -> total = 50
    vfs_a.truncate("/b.txt", 30).unwrap();
    // Now 90 bytes fits (total = 140 <= 150)
    vfs_a
        .write_file("/c.txt", &[b'c'; 90], WriteFileOptions::default())
        .unwrap();

    // External connection mutates the same DB file; `vfs_a` must observe it via `PRAGMA data_version`.
    let mut vfs_b = SqliteVfs::new(SqliteVfsOptions {
        filename: Some(db_path),
        ..Default::default()
    })
    .unwrap();
    vfs_b.unlink("/c.txt").unwrap();

    // Now total size is back to 50, so a 90-byte file succeeds on `vfs_a`!
    vfs_a
        .write_file("/d.txt", &[b'd'; 90], WriteFileOptions::default())
        .unwrap();

    // Recursive rm frees nodes cleanly and updates node quota
    vfs_a
        .mkdir(
            "/dir/sub",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
    // Now at 6 nodes (root + a + b + d + dir + sub) -> next node exceeds max_nodes=6
    assert_eq!(
        vfs_a
            .write_file("/over.txt", b"x", WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Enospc
    );
    vfs_a
        .rm(
            "/dir",
            RmOptions {
                recursive: true,
                force: false,
            },
        )
        .unwrap();
    // Freed 2 nodes -> creating /ok.txt succeeds
    vfs_a
        .write_file("/ok.txt", b"ok", WriteFileOptions::default())
        .unwrap();
}

#[test]
fn overlay_copy_tree_diff_case_conflicts_and_whiteout_index() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("src/nested/deep")).unwrap();
    fs::write(tmp.path().join("src/a.txt"), b"hello").unwrap();
    fs::write(tmp.path().join("src/nested/deep/b.txt"), b"world").unwrap();
    fs::write(tmp.path().join("keep.txt"), b"stay").unwrap();

    let mut ov = OverlayVfs::new(OverlayVfsOptions::new(tmp.path())).unwrap();

    // Rename lower directory tree into a new path (exercises O(N+D) copy_tree_to_upper)
    ov.rename("/src", "/moved").unwrap();
    assert!(!ov.exists("/src"));
    assert_eq!(ov.read_file("/moved/a.txt").unwrap(), b"hello");
    assert_eq!(ov.read_file("/moved/nested/deep/b.txt").unwrap(), b"world");

    // Multi-chunk upper file (> 64 KiB) + single-chunk upper file in diff_from_lower
    let big = vec![0x5au8; 150 * 1024];
    ov.write_file("/big.bin", &big, WriteFileOptions::default())
        .unwrap();
    let diffs = ov.diff_from_lower().unwrap();
    assert!(diffs.iter().any(|d| d.path == "/big.bin" && d.kind == DiffKind::Added));
    assert!(diffs.iter().any(|d| d.path == "/src/a.txt" && d.kind == DiffKind::Deleted));
    assert!(diffs.iter().any(|d| d.path == "/moved/a.txt" && d.kind == DiffKind::Added));

    // Whiteout index tracks child whiteouts and opaque transitions accurately
    ov.unlink("/keep.txt").unwrap();
    assert!(!ov.exists("/keep.txt"));
    assert!(ov.readdir("/").unwrap().iter().all(|e| e.name != "keep.txt"));
    // Case conflict check skips whiteouted lower file
    ov.write_file("/KEEP.TXT", b"upper", WriteFileOptions::default())
        .unwrap();
    assert!(ov.detect_case_conflicts().unwrap().is_empty());

    // Fast discard_overlay clears all upper nodes and whiteouts cleanly
    ov.discard_overlay().unwrap();
    assert!(!ov.has_staged_changes().unwrap());
    assert!(ov.exists("/keep.txt"));
    assert!(!ov.exists("/moved"));
}

#[test]
fn devfs_list_directory_fast_path_and_child_overlay() {
    let base = Arc::new(create_default_device_registry(DefaultDevicesOptions::default()));
    assert!(base.list_directory("/workspace/src/deep").is_empty());
    let root_entries = base.list_directory("/");
    assert_eq!(root_entries.len(), 1);
    assert_eq!(root_entries[0].name, "dev");

    let mut child = base.create_child_overlay();
    child
        .register(
            "/dev/fd/3",
            Arc::new(StaticDeviceSpec {
                device_type: VirtualDeviceType::Fifo,
                content: b"hi".to_vec(),
            }),
        )
        .unwrap();
    let fd_entries = child.list_directory("/dev/fd");
    assert!(fd_entries.iter().any(|e| e.name == "3"));
    assert!(fd_entries.iter().any(|e| e.name == "0"));
    assert!(child.list_directory("/tmp").is_empty());
}

#[test]
fn policy_trie_and_mount_trie_semantics_and_sqlite_bulk_rm_gc() {
    // 1. PolicyVfs prefix trie: first-wins duplicate rule, direct vs nested deny filtering,
    //    and single-lstat deepest non-rw ancestor check.
    let mut mem = MemoryVfs::new();
    mem.write_file(
        "/ws/visible/a.txt",
        b"ok",
        WriteFileOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    mem.write_file(
        "/ws/secret.txt",
        b"no",
        WriteFileOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    mem.write_file(
        "/ws/visible/deep/hidden.env",
        b"no",
        WriteFileOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();

    let mut rules = vec![
        FsPolicyRule {
            prefix: "/ws".to_string(),
            access: FsAccessLevel::Rw,
        },
        // Duplicate prefix: first-wins (`Rw`) must beat subsequent `Deny`.
        FsPolicyRule {
            prefix: "/ws".to_string(),
            access: FsAccessLevel::Deny,
        },
        FsPolicyRule {
            prefix: "/ws/secret.txt".to_string(),
            access: FsAccessLevel::Deny,
        },
        FsPolicyRule {
            prefix: "/ws/visible/deep/hidden.env".to_string(),
            access: FsAccessLevel::Deny,
        },
    ];
    for i in 0..100 {
        rules.push(FsPolicyRule {
            prefix: format!("/extra/rule_{i}"),
            access: FsAccessLevel::Ro,
        });
    }
    let mut policy = PolicyVfs::new(
        mem,
        PolicyVfsOptions {
            rules,
            default_access: FsAccessLevel::Deny,
            on_audit: None,
        },
    )
    .unwrap();

    // Direct child `/ws/secret.txt` is filtered; `/ws/visible` stays visible despite nested deny.
    let ws_names: Vec<String> = policy
        .readdir("/ws")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(ws_names, vec!["visible"]);
    let deep_names: Vec<String> = policy
        .readdir("/ws/visible/deep")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(deep_names.is_empty());

    // 2. SqliteVfs bulk CTE recursive rm (with hardlink outside subtree) + zero/multi-snapshot GC
    let mut sq = SqliteVfs::in_memory().unwrap();
    sq.mkdir(
        "/bulk/sub",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    for i in 0..50 {
        sq.write_file(
            &format!("/bulk/sub/f{i}.bin"),
            &vec![i as u8; 1024],
            WriteFileOptions::default(),
        )
        .unwrap();
    }
    sq.link("/bulk/sub/f0.bin", "/keep_hardlink.bin").unwrap();
    let s1 = sq.snapshot(Some("with_bulk")).unwrap();
    sq.rm(
        "/bulk",
        RmOptions {
            recursive: true,
            force: false,
        },
    )
    .unwrap();
    assert!(!sq.exists("/bulk"));
    assert_eq!(sq.read_file("/keep_hardlink.bin").unwrap().len(), 1024);

    // Snapshot keeps blobs alive during GC; deleting snapshot frees them via zero-snapshot SQL path.
    let gc_with_snap = sq.gc().unwrap();
    assert_eq!(gc_with_snap.removed_blobs, 0);
    sq.delete_snapshot(&s1.id).unwrap();
    let gc_after_del = sq.gc().unwrap();
    assert!(gc_after_del.removed_blobs >= 49);
    assert!(gc_after_del.freed_bytes >= 49 * 1024);

    // 3. OverlayVfs truncate(0) on lower file + upper-to-upper copy_file + is_dir_empty
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("huge.bin"), vec![0xABu8; 256 * 1024]).unwrap();
    let mut ov = OverlayVfs::new(OverlayVfsOptions::new(tmp.path())).unwrap();
    ov.truncate("/huge.bin", 0).unwrap();
    assert_eq!(ov.read_file("/huge.bin").unwrap(), b"");
    ov.write_file("/u1.bin", &[0xCDu8; 70 * 1024], WriteFileOptions::default())
        .unwrap();
    ov.copy_file("/u1.bin", "/u2.bin").unwrap();
    assert_eq!(ov.read_file("/u2.bin").unwrap().len(), 70 * 1024);
}

#[test]
fn optimized_fast_paths_preserve_posix_and_security_invariants() {
    use nanocell_vfs::{FileType, HostRoVfs};

    // 1. HostRoVfs & OverlayVfs: open_inode_with_stat(follow_last = false) handles files, dirs, and symlinks.
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("src/sub")).unwrap();
    fs::create_dir_all(tmp.path().join("other")).unwrap();
    fs::write(tmp.path().join("src/sub/a.txt"), b"lower-a").unwrap();
    fs::write(tmp.path().join("src/sub/b.txt"), b"lower-b").unwrap();
    fs::write(tmp.path().join("other/c.txt"), b"lower-c").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        fs::set_permissions(
            tmp.path().join("src/sub/a.txt"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        symlink("a.txt", tmp.path().join("src/sub/link.txt")).unwrap();
    }

    let mut ro = HostRoVfs::new(tmp.path()).unwrap();
    ro.enter_dir_cache_scope();
    let (ino_f, st_f) = ro
        .open_inode_with_stat("/src/sub/a.txt", false, true, false)
        .unwrap();
    assert_eq!(st_f.file_type, FileType::File);
    assert_eq!(ro.read_inode_at(ino_f, 0, 16).unwrap(), b"lower-a");
    ro.close_inode(ino_f);
    let (ino_d, st_d) = ro
        .open_inode_with_stat("/src/sub", false, true, false)
        .unwrap();
    assert_eq!(st_d.file_type, FileType::Dir);
    ro.close_inode(ino_d);
    #[cfg(unix)]
    {
        let (ino_l, st_l) = ro
            .open_inode_with_stat("/src/sub/link.txt", false, true, false)
            .unwrap();
        assert_eq!(st_l.file_type, FileType::Symlink);
        ro.close_inode(ino_l);
    }
    ro.exit_dir_cache_scope();

    // 2. OverlayVfs: dir_cache works across untouched subtrees/siblings after upper writes,
    //    never serves stale lower entries behind whiteout/opaque/upper overrides, and
    //    write_file preserves lower mode & rejects directories.
    let mut ov = OverlayVfs::new(OverlayVfsOptions::new(tmp.path())).unwrap();
    ov.enter_dir_cache_scope();
    // Populate dir_cache for /src/sub and /other
    let _ = ov.readdir("/src/sub").unwrap();
    let _ = ov.readdir("/other").unwrap();
    // Stage an upper write in /src/sub/new.txt and /other/c.txt
    ov.write_file("/src/sub/new.txt", b"upper-new", WriteFileOptions::default())
        .unwrap();
    // Untouched sibling /src/sub/b.txt and untouched lower file /other/c.txt stay readable via fast path
    let (ino_b, st_b) = ov
        .open_inode_with_stat("/src/sub/b.txt", false, true, false)
        .unwrap();
    assert_eq!(st_b.file_type, FileType::File);
    assert_eq!(ov.read_inode_at(ino_b, 0, 16).unwrap(), b"lower-b");
    ov.close_inode(ino_b);
    // Overwrite /src/sub/a.txt without explicit mode -> preserves lower 0o755 mode on Unix
    ov.write_file(
        "/src/sub/a.txt",
        b"upper-a-edited",
        WriteFileOptions::default(),
    )
    .unwrap();
    assert_eq!(ov.read_file("/src/sub/a.txt").unwrap(), b"upper-a-edited");
    #[cfg(unix)]
    assert_eq!(ov.stat("/src/sub/a.txt").unwrap().mode & 0o777, 0o755);
    // Lower host file remains untouched (CoW isolation)
    assert_eq!(
        fs::read(tmp.path().join("src/sub/a.txt")).unwrap(),
        b"lower-a"
    );
    // Writing to a lower or upper directory returns EISDIR
    assert_eq!(
        ov.write_file("/src/sub", b"nope", WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Eisdir
    );
    // Deleting lower file /other/c.txt creates a whiteout; dir_cache MUST NOT serve stale lower c.txt
    ov.unlink("/other/c.txt").unwrap();
    assert!(!ov.exists("/other/c.txt"));
    assert_eq!(
        ov.open_inode_with_stat("/other/c.txt", false, true, false)
            .unwrap_err()
            .code,
        VfsErrorCode::Enoent
    );
    // Recreating /other as opaque dir hides any lower children
    ov.rm(
        "/other",
        RmOptions {
            recursive: true,
            force: false,
        },
    )
    .unwrap();
    ov.mkdir("/other", MkdirOptions::default()).unwrap();
    assert!(!ov.exists("/other/c.txt"));
    ov.exit_dir_cache_scope();

    // 3. MountVfs + PolicyVfs: virtual mount ancestor returns virtual_dir_stat on probe_path,
    //    missing path returns definitive ENOENT without re-calling lstat, and parent mount
    //    symlinks / NotDir are never bypassed by try_route_direct.
    let lstat_calls = Arc::new(AtomicUsize::new(0));
    let probe_calls = Arc::new(AtomicUsize::new(0));
    let root_counting = CountingVfs {
        inner: MemoryVfs::new(),
        lstat_calls: Arc::clone(&lstat_calls),
        probe_calls: Arc::clone(&probe_calls),
    };
    let mut sub = MemoryVfs::new();
    sub.write_file("/hello.txt", b"hi", WriteFileOptions::default())
        .unwrap();
    let mut mount = MountVfs::new(Box::new(root_counting));
    mount.mount("/home/agent/work", Box::new(sub)).unwrap();
    let mut pol = PolicyVfs::new(
        mount,
        PolicyVfsOptions {
            rules: vec![
                FsPolicyRule {
                    prefix: "/home".to_string(),
                    access: FsAccessLevel::Rw,
                },
                FsPolicyRule {
                    prefix: "/secret".to_string(),
                    access: FsAccessLevel::Deny,
                },
            ],
            default_access: FsAccessLevel::Deny,
            on_audit: None,
        },
    )
    .unwrap();

    // Virtual mount ancestor `/home/agent` succeeds via probe_path without extra lstat.
    lstat_calls.store(0, Ordering::Relaxed);
    let st_anc = pol.stat("/home/agent").unwrap();
    assert_eq!(st_anc.file_type, FileType::Dir);
    assert!(pol.exists("/home/agent"));
    assert_eq!(lstat_calls.load(Ordering::Relaxed), 0);

    // Missing path under `/home` returns definitive ENOENT in stat/lstat/exists without lstat fallback.
    lstat_calls.store(0, Ordering::Relaxed);
    assert_eq!(pol.stat("/home/nope").unwrap_err().code, VfsErrorCode::Enoent);
    assert_eq!(pol.lstat("/home/nope").unwrap_err().code, VfsErrorCode::Enoent);
    assert!(!pol.exists("/home/nope"));
    assert_eq!(lstat_calls.load(Ordering::Relaxed), 0);

    // Deny rule still returns EACCES without probing inner VFS (no-oracle).
    probe_calls.store(0, Ordering::Relaxed);
    assert_eq!(pol.stat("/secret/x").unwrap_err().code, VfsErrorCode::Eacces);
    assert_eq!(probe_calls.load(Ordering::Relaxed), 0);

    // Parent mount symlink is NEVER bypassed by try_route_direct.
    let mut root_sym = MemoryVfs::new();
    root_sym
        .mkdir("/real", MkdirOptions::default())
        .unwrap();
    root_sym
        .write_file("/real/work", b"redirected", WriteFileOptions::default())
        .unwrap();
    root_sym.symlink("/real", "/linkdir").unwrap();
    let mut sub_behind_sym = MemoryVfs::new();
    sub_behind_sym
        .write_file("/inside.txt", b"mounted", WriteFileOptions::default())
        .unwrap();
    let mut m_sym = MountVfs::new(Box::new(root_sym));
    m_sym.mount("/linkdir/sub", Box::new(sub_behind_sym)).unwrap();
    assert_eq!(m_sym.read_file("/linkdir/work").unwrap(), b"redirected");
    assert_eq!(
        m_sym.stat("/linkdir/sub/inside.txt").unwrap_err().code,
        VfsErrorCode::Enoent
    );

    // 4. SqliteVfs: dirent_cache consistency on data-only writes + hardlinks + sparse read_at_into.
    let mut sq = SqliteVfs::new(SqliteVfsOptions {
        chunk_size: Some(512),
        ..Default::default()
    })
    .unwrap();
    sq.write_file("/f.bin", b"0123456789", WriteFileOptions::default())
        .unwrap();
    sq.link("/f.bin", "/f_hard.bin").unwrap();
    // Populate dirent_cache for both names
    assert_eq!(sq.stat("/f.bin").unwrap().size, 10);
    assert_eq!(sq.stat("/f_hard.bin").unwrap().size, 10);
    // Data-only write via inode handle updates BOTH cached dirent entries
    let ino = sq.open_inode("/f.bin", true).unwrap();
    sq.write_inode_at(ino, 1024, b"TAIL").unwrap(); // creates leading/middle sparse hole
    sq.close_inode(ino);
    assert_eq!(sq.stat("/f.bin").unwrap().size, 1028);
    assert_eq!(sq.stat("/f_hard.bin").unwrap().size, 1028);
    // Read into a dirty 0xFF buffer to verify every sparse hole byte is zero-filled
    let mut dirty = vec![0xFFu8; 1028];
    let n = sq.read_at_into("/f.bin", 0, &mut dirty).unwrap();
    assert_eq!(n, 1028);
    assert_eq!(&dirty[..10], b"0123456789");
    assert!(dirty[10..1024].iter().all(|&b| b == 0));
    assert_eq!(&dirty[1024..1028], b"TAIL");
    // Truncate extends with trailing hole, read into dirty buffer verifies trailing zero-fill
    sq.truncate("/f.bin", 1600).unwrap();
    assert_eq!(sq.stat("/f_hard.bin").unwrap().size, 1600);
    let mut dirty2 = vec![0xEEu8; 1600];
    let n2 = sq.read_at_into("/f.bin", 0, &mut dirty2).unwrap();
    assert_eq!(n2, 1600);
    assert!(dirty2[1028..1600].iter().all(|&b| b == 0));
    // chmod & utimes update cached dirent metadata
    sq.chmod("/f.bin", 0o700).unwrap();
    assert_eq!(sq.stat("/f_hard.bin").unwrap().mode, 0o700);
    sq.utimes("/f.bin", 1111, 2222).unwrap();
    let st_u = sq.stat("/f_hard.bin").unwrap();
    assert_eq!(st_u.atime_ms, 1111);
    assert_eq!(st_u.mtime_ms, 2222);

    // 5. MemoryVfs: full-chunk overwrite reuses buffer when unique & preserves snapshot CoW when shared.
    let mut mem = MemoryVfs::new();
    let chunk_a = vec![0x11u8; 64 * 1024];
    let chunk_b = vec![0x22u8; 64 * 1024];
    let chunk_c = vec![0x33u8; 64 * 1024];
    mem.write_file("/m.bin", &chunk_a, WriteFileOptions::default())
        .unwrap();
    // Uniquely owned full-chunk overwrite
    mem.write_at("/m.bin", 0, &chunk_b).unwrap();
    assert_eq!(mem.read_file("/m.bin").unwrap(), chunk_b);
    // Snapshot shares Arc<Vec<u8>>; full-chunk overwrite must NOT mutate snapshot
    let snap = mem.snapshot(Some("s")).unwrap();
    mem.write_at("/m.bin", 0, &chunk_c).unwrap();
    assert_eq!(mem.read_file("/m.bin").unwrap(), chunk_c);
    mem.rollback(&snap.id).unwrap();
    assert_eq!(mem.read_file("/m.bin").unwrap(), chunk_b);
}
