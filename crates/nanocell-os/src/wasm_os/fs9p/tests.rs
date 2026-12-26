use super::*;
use nanocell_engine::new_shared_vfs;
use nanocell_vfs::{FsAccessLevel, FsPolicyRule, MemoryVfs, PolicyVfs, PolicyVfsOptions, Vfs};

#[test]
fn p9_session_reads_writes_and_enforces_policy_vfs() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.mkdir(
        "/work/ro",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    mem.write_file("/work/ro/secret.txt", b"readonly", WriteFileOptions::default())
        .unwrap();
    mem.mkdir(
        "/work/secret",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    mem.write_file("/work/secret/key.txt", b"hidden", WriteFileOptions::default())
        .unwrap();

    let policy = PolicyVfs::new(
        Box::new(mem) as Box<dyn Vfs>,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Rw,
            rules: vec![
                FsPolicyRule {
                    prefix: "/work/ro".to_string(),
                    access: FsAccessLevel::Ro,
                },
                FsPolicyRule {
                    prefix: "/work/secret".to_string(),
                    access: FsAccessLevel::Deny,
                },
            ],
            on_audit: None,
        },
    )
    .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(policy));
    let active = Arc::new(RwLock::new(Arc::clone(&vfs)));
    let exports = Mutex::new(HashMap::new());
    let exp = Arc::new(VfsExportSpec {
        name: "work".to_string(),
        vfs_prefix: "/work".to_string(),
        export_hash: fnv1a_20("/work"),
        attach_claimed: AtomicBool::new(false),
        revoked: AtomicBool::new(false),
    });
    exports.lock().unwrap().insert("work".to_string(), exp);

    let mut sess = P9ConnSession::new(
        1,
        active,
        Arc::new(AtomicU64::new(0)),
        Arc::new(Mutex::new(HashMap::new())),
    );

    let mut reply = Writer::new(4096);
    let initial_cap = reply.buf.capacity();

    // TVERSION
    let mut body = Writer::new(32);
    body.u32(65_536);
    body.str(P9_VERSION);
    sess.handle(&exports, TVERSION, &body.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert!(reply.buf.len() > HDR_LEN);
    let framed = reply.finish_in_place(TVERSION + 1, 7);
    assert_eq!(u32::from_le_bytes(framed[0..4].try_into().unwrap()) as usize, framed.len());
    assert_eq!(framed[4], TVERSION + 1);
    assert_eq!(u16::from_le_bytes([framed[5], framed[6]]), 7);

    // TATTACH fid=1 aname="work"
    let mut attach = Writer::new(32);
    attach.u32(1);
    attach.u32(u32::MAX);
    attach.str("root");
    attach.str("work");
    sess.handle(&exports, TATTACH, &attach.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // TWALK fid=1 -> fid=2 ["secret"] must fail with EACCES
    let mut walk_deny = Writer::new(32);
    walk_deny.u32(1);
    walk_deny.u32(2);
    walk_deny.u16(1);
    walk_deny.str("secret");
    assert_eq!(
        sess.handle(&exports, TWALK, &walk_deny.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EACCES)
    );

    // TWALK fid=1 -> fid=3 ["ro", "secret.txt"]
    let mut walk_ro = Writer::new(32);
    walk_ro.u32(1);
    walk_ro.u32(3);
    walk_ro.u16(2);
    walk_ro.str("ro");
    walk_ro.str("secret.txt");
    sess.handle(&exports, TWALK, &walk_ro.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // TLOPEN write on ro file -> EROFS
    let mut open_w = Writer::new(16);
    open_w.u32(3);
    open_w.u32(1); // O_WRONLY
    assert_eq!(
        sess.handle(&exports, TLOPEN, &open_w.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EROFS)
    );

    // TLOPEN read on ro file -> succeeds, TREAD returns "readonly"
    let mut open_r = Writer::new(16);
    open_r.u32(3);
    open_r.u32(0); // O_RDONLY
    sess.handle(&exports, TLOPEN, &open_r.buf[HDR_LEN..], &mut reply)
        .unwrap();

    let mut read_req = Writer::new(32);
    read_req.u32(3);
    read_req.u64(0);
    read_req.u32(64);
    sess.handle(&exports, TREAD, &read_req.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let n = u32::from_le_bytes(reply.buf[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
    assert_eq!(n, b"readonly".len());
    assert_eq!(reply.buf.len(), HDR_LEN + 4 + n);
    assert_eq!(&reply.buf[HDR_LEN + 4..HDR_LEN + 4 + n], b"readonly");

    // Partial offset TREAD reuses the same reply buffer without shrinking below initial cap.
    let mut read_off = Writer::new(32);
    read_off.u32(3);
    read_off.u64(4);
    read_off.u32(64);
    sess.handle(&exports, TREAD, &read_off.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let n2 = u32::from_le_bytes(reply.buf[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
    assert_eq!(n2, b"only".len());
    assert_eq!(reply.buf.len(), HDR_LEN + 4 + n2);
    assert_eq!(&reply.buf[HDR_LEN + 4..HDR_LEN + 4 + n2], b"only");
    assert_eq!(reply.buf.capacity(), initial_cap);

    // TLCREATE under /work (fid=1) -> succeeds and writes into SharedVfs
    let mut create_req = Writer::new(32);
    create_req.u32(1);
    create_req.str("out.txt");
    create_req.u32(2); // O_RDWR
    create_req.u32(0o644);
    sess.handle(&exports, TLCREATE, &create_req.buf[HDR_LEN..], &mut reply)
        .unwrap();

    let mut write_req = Writer::new(32);
    write_req.u32(1);
    write_req.u64(0);
    write_req.u32(5);
    write_req.bytes(b"hello");
    sess.handle(&exports, TWRITE, &write_req.buf[HDR_LEN..], &mut reply)
        .unwrap();

    assert_eq!(
        vfs.lock().unwrap().read_file("/work/out.txt").unwrap(),
        b"hello"
    );
}

#[test]
fn p9_enforces_symlink_eloop_qid_uniqueness_and_overflow_guards() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.write_file("/work/target.txt", b"ok", WriteFileOptions::default())
        .unwrap();
    mem.symlink("/etc/passwd", "/work/escape").unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let active = Arc::new(RwLock::new(Arc::clone(&vfs)));
    let epoch = Arc::new(AtomicU64::new(0));
    let exports = Mutex::new(HashMap::new());
    let exp = Arc::new(VfsExportSpec {
        name: "work".to_string(),
        vfs_prefix: "/work".to_string(),
        export_hash: fnv1a_20("/work"),
        attach_claimed: AtomicBool::new(false),
        revoked: AtomicBool::new(false),
    });
    exports.lock().unwrap().insert("work".to_string(), exp);

    let mut sess = P9ConnSession::new(
        1,
        active,
        epoch,
        Arc::new(Mutex::new(HashMap::new())),
    );
    let mut reply = Writer::new(4096);

    // Tiny msize rejected with EINVAL.
    let mut bad_ver = Writer::new(32);
    bad_ver.u32(128);
    bad_ver.str(P9_VERSION);
    assert_eq!(
        sess.handle(&exports, TVERSION, &bad_ver.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EINVAL)
    );

    let mut attach = Writer::new(32);
    attach.u32(1);
    attach.u32(u32::MAX);
    attach.str("root");
    attach.str("work");
    sess.handle(&exports, TATTACH, &attach.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Walk symlink -> TLOPEN must return ELOOP instead of following target.
    let mut walk_link = Writer::new(32);
    walk_link.u32(1);
    walk_link.u32(2);
    walk_link.u16(1);
    walk_link.str("escape");
    sess.handle(&exports, TWALK, &walk_link.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut open_link = Writer::new(16);
    open_link.u32(2);
    open_link.u32(0);
    assert_eq!(
        sess.handle(&exports, TLOPEN, &open_link.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ELOOP)
    );

    // Distinct zero-inode files (Windows OverlayVfs lower files) must not alias qid_path.
    let q1 = compute_qid_path(FileType::File, 0, "/work/a.txt", 7);
    let q2 = compute_qid_path(FileType::File, 0, "/work/b.txt", 7);
    assert_ne!(q1, q2);
}

fn make_test_session(
    vfs: SharedVfs,
    prefix: &str,
) -> (P9ConnSession, Mutex<HashMap<String, Arc<VfsExportSpec>>>) {
    let active = Arc::new(RwLock::new(vfs));
    let exports = Mutex::new(HashMap::new());
    let exp = Arc::new(VfsExportSpec {
        name: "work".to_string(),
        vfs_prefix: prefix.to_string(),
        export_hash: fnv1a_20(prefix),
        attach_claimed: AtomicBool::new(false),
        revoked: AtomicBool::new(false),
    });
    exports.lock().unwrap().insert("work".to_string(), exp);
    let mut sess = P9ConnSession::new(
        1,
        active,
        Arc::new(AtomicU64::new(0)),
        Arc::new(Mutex::new(HashMap::new())),
    );
    let mut reply = Writer::new(256);
    let mut attach = Writer::new(32);
    attach.u32(1);
    attach.u32(u32::MAX);
    attach.str("root");
    attach.str("work");
    sess.handle(&exports, TATTACH, &attach.buf[HDR_LEN..], &mut reply)
        .unwrap();
    (sess, exports)
}

#[test]
fn p9_unlinked_open_fid_never_mutates_new_file_at_same_path() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.write_file(
        "/work/item.txt",
        b"original-content",
        WriteFileOptions {
            recursive: false,
            mode: Some(0o644),
        },
    )
    .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
    let mut reply = Writer::new(4096);

    // Walk & open /work/item.txt on fid=2 (O_RDWR).
    let mut walk = Writer::new(32);
    walk.u32(1);
    walk.u32(2);
    walk.u16(1);
    walk.str("item.txt");
    sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut open = Writer::new(16);
    open.u32(2);
    open.u32(2); // O_RDWR
    sess.handle(&exports, TLOPEN, &open.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Unlink /work/item.txt while fid=2 stays open.
    let mut unlink = Writer::new(32);
    unlink.u32(1);
    unlink.str("item.txt");
    unlink.u32(0);
    sess.handle(&exports, TUNLINKAT, &unlink.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert!(sess.fids.get(&2).unwrap().unlinked);

    // Create a brand new unrelated file at the same path /work/item.txt with mode 0o600.
    vfs.lock()
        .unwrap()
        .write_file(
            "/work/item.txt",
            b"replacement",
            WriteFileOptions {
                recursive: false,
                mode: Some(0o600),
            },
        )
        .unwrap();
    let orig_new_stat = vfs.lock().unwrap().lstat("/work/item.txt").unwrap();

    // TSETATTR (size + mode + mtime) on unlinked fid=2: truncates the unlinked inode to 4
    // bytes, and MUST NOT chmod or utimes the replacement file at /work/item.txt.
    let mut setattr = Writer::new(64);
    setattr.u32(2);
    setattr.u32(P9_SETATTR_SIZE | P9_SETATTR_MODE | P9_SETATTR_MTIME | P9_SETATTR_MTIME_SET);
    setattr.u32(0o777);
    setattr.u32(0); // uid
    setattr.u32(0); // gid
    setattr.u64(4); // size
    setattr.u64(0); // atime_s
    setattr.u64(0); // atime_ns
    setattr.u64(123_456); // mtime_s
    setattr.u64(0); // mtime_ns
    sess.handle(&exports, TSETATTR, &setattr.buf[HDR_LEN..], &mut reply)
        .unwrap();

    let new_stat_after = vfs.lock().unwrap().lstat("/work/item.txt").unwrap();
    assert_eq!(new_stat_after.mode & 0o777, 0o600);
    assert_eq!(new_stat_after.mtime_ms, orig_new_stat.mtime_ms);
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/item.txt").unwrap(),
        b"replacement"
    );

    // Unlinked open fid=2 still reads its truncated unlinked inode ("orig").
    let mut read_req = Writer::new(32);
    read_req.u32(2);
    read_req.u64(0);
    read_req.u32(32);
    sess.handle(&exports, TREAD, &read_req.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let n = u32::from_le_bytes(reply.buf[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
    assert_eq!(&reply.buf[HDR_LEN + 4..HDR_LEN + 4 + n], b"orig");

    // TLINK, TRENAME, and TWALK on unlinked fid=2 must all fail with ENOENT.
    let mut link_req = Writer::new(32);
    link_req.u32(1);
    link_req.u32(2);
    link_req.str("hardlink.txt");
    assert_eq!(
        sess.handle(&exports, TLINK, &link_req.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ENOENT)
    );

    let mut ren_req = Writer::new(32);
    ren_req.u32(2);
    ren_req.u32(1);
    ren_req.str("moved.txt");
    assert_eq!(
        sess.handle(&exports, TRENAME, &ren_req.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ENOENT)
    );

    let mut clone_req = Writer::new(32);
    clone_req.u32(2);
    clone_req.u32(3);
    clone_req.u16(0);
    assert_eq!(
        sess.handle(&exports, TWALK, &clone_req.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ENOENT)
    );

    // TREMOVE on unlinked fid=2 must return ENOENT and NOT delete the new file.
    let mut rem_req = Writer::new(16);
    rem_req.u32(2);
    assert_eq!(
        sess.handle(&exports, TREMOVE, &rem_req.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ENOENT)
    );
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/item.txt").unwrap(),
        b"replacement"
    );
}

#[test]
fn p9_readdir_evicts_only_single_lru_directory_fid() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let total_dirs = MAX_CACHED_DIR_FIDS + 2;
    for i in 0..total_dirs {
        mem.mkdir(
            &format!("/work/d{i}"),
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
    }
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let (mut sess, exports) = make_test_session(vfs, "/work");
    let mut reply = Writer::new(4096);

    // Walk and populate readdir cache for MAX_CACHED_DIR_FIDS directories (fids 10..10+64).
    for i in 0..MAX_CACHED_DIR_FIDS {
        let fid = 10 + i as u32;
        let mut walk = Writer::new(32);
        walk.u32(1);
        walk.u32(fid);
        walk.u16(1);
        walk.str(&format!("d{i}"));
        sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let mut rd = Writer::new(32);
        rd.u32(fid);
        rd.u64(0);
        rd.u32(4096);
        sess.handle(&exports, TREADDIR, &rd.buf[HDR_LEN..], &mut reply)
            .unwrap();
    }

    // Touch fid=10 (originally oldest) at offset=1 so fid=11 becomes the LRU victim.
    let mut touch = Writer::new(32);
    touch.u32(10);
    touch.u64(1);
    touch.u32(4096);
    sess.handle(&exports, TREADDIR, &touch.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Cache one additional directory (fid = 10 + MAX_CACHED_DIR_FIDS).
    let extra_fid = 10 + MAX_CACHED_DIR_FIDS as u32;
    let mut walk_extra = Writer::new(32);
    walk_extra.u32(1);
    walk_extra.u32(extra_fid);
    walk_extra.u16(1);
    walk_extra.str(&format!("d{MAX_CACHED_DIR_FIDS}"));
    sess.handle(&exports, TWALK, &walk_extra.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut rd_extra = Writer::new(32);
    rd_extra.u32(extra_fid);
    rd_extra.u64(0);
    rd_extra.u32(4096);
    sess.handle(&exports, TREADDIR, &rd_extra.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Only fid=11 (single LRU entry) was evicted; fid=10 and all other cached dirs remain!
    assert!(sess.fids.get(&11).unwrap().dir_entries.is_none());
    assert!(sess.fids.get(&10).unwrap().dir_entries.is_some());
    assert!(sess.fids.get(&extra_fid).unwrap().dir_entries.is_some());
    let cached_count = sess
        .fids
        .values()
        .filter(|st| st.dir_entries.is_some())
        .count();
    assert_eq!(cached_count, MAX_CACHED_DIR_FIDS);
}

#[test]
fn p9_same_path_rename_enforces_enoent_and_policy_vfs() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work/ro", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.write_file("/work/ro/f.txt", b"ro", WriteFileOptions::default())
        .unwrap();
    let policy = PolicyVfs::new(
        Box::new(mem) as Box<dyn Vfs>,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Rw,
            rules: vec![FsPolicyRule {
                prefix: "/work/ro".to_string(),
                access: FsAccessLevel::Ro,
            }],
            on_audit: None,
        },
    )
    .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(policy));
    let (mut sess, exports) = make_test_session(vfs, "/work");
    let mut reply = Writer::new(4096);

    // TRENAMEAT on a nonexistent file onto itself must return ENOENT.
    let mut ren_missing = Writer::new(64);
    ren_missing.u32(1);
    ren_missing.str("does-not-exist.txt");
    ren_missing.u32(1);
    ren_missing.str("does-not-exist.txt");
    assert_eq!(
        sess.handle(&exports, TRENAMEAT, &ren_missing.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ENOENT)
    );

    // Walk into /work/ro (fid=2) and rename f.txt onto itself -> PolicyVfs returns EROFS.
    let mut walk_ro = Writer::new(32);
    walk_ro.u32(1);
    walk_ro.u32(2);
    walk_ro.u16(1);
    walk_ro.str("ro");
    sess.handle(&exports, TWALK, &walk_ro.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut ren_ro = Writer::new(64);
    ren_ro.u32(2);
    ren_ro.str("f.txt");
    ren_ro.u32(2);
    ren_ro.str("f.txt");
    assert_eq!(
        sess.handle(&exports, TRENAMEAT, &ren_ro.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EROFS)
    );
}

#[test]
fn p9_tlopen_write_without_trunc_fails_with_erofs_on_host_ro_vfs() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("readme.txt"), b"immutable").unwrap();
    let ro = nanocell_vfs::HostRoVfs::new(dir.path()).unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(ro));
    let (mut sess, exports) = make_test_session(vfs, "/");
    let mut reply = Writer::new(4096);

    let mut walk = Writer::new(32);
    walk.u32(1);
    walk.u32(2);
    walk.u16(1);
    walk.str("readme.txt");
    sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // O_WRONLY (1) without O_TRUNC must fail with EROFS.
    let mut open_wronly = Writer::new(16);
    open_wronly.u32(2);
    open_wronly.u32(1);
    assert_eq!(
        sess.handle(&exports, TLOPEN, &open_wronly.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EROFS)
    );

    // O_RDWR (2) without O_TRUNC must also fail with EROFS.
    let mut open_rdwr = Writer::new(16);
    open_rdwr.u32(2);
    open_rdwr.u32(2);
    assert_eq!(
        sess.handle(&exports, TLOPEN, &open_rdwr.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EROFS)
    );

    // O_RDONLY (0) succeeds.
    let mut open_ro = Writer::new(16);
    open_ro.u32(2);
    open_ro.u32(0);
    sess.handle(&exports, TLOPEN, &open_ro.buf[HDR_LEN..], &mut reply)
        .unwrap();
}

#[test]
fn p9_setattr_after_vfs_swap_uses_lstat_instead_of_wrong_vfs_stat_inode() {
    let mut mem1 = MemoryVfs::new();
    mem1.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem1.write_file("/work/a.txt", b"v1", WriteFileOptions::default())
        .unwrap();
    let vfs1: SharedVfs = new_shared_vfs(Box::new(mem1));

    let mut mem2 = MemoryVfs::new();
    mem2.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    // Create decoy files first so `/work/a.txt` has a different inode number in mem2.
    mem2.write_file("/work/decoy1.txt", b"d1", WriteFileOptions::default())
        .unwrap();
    mem2.write_file("/work/decoy2.txt", b"d2", WriteFileOptions::default())
        .unwrap();
    mem2.write_file("/work/a.txt", b"v2", WriteFileOptions::default())
        .unwrap();
    mem2.utimes("/work/a.txt", 50_000, 60_000).unwrap();
    let vfs2: SharedVfs = new_shared_vfs(Box::new(mem2));

    let (mut sess, exports) = make_test_session(Arc::clone(&vfs1), "/work");
    let mut reply = Writer::new(4096);

    // Open /work/a.txt while active_vfs is vfs1.
    let mut walk = Writer::new(32);
    walk.u32(1);
    walk.u32(2);
    walk.u16(1);
    walk.str("a.txt");
    sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut open = Writer::new(16);
    open.u32(2);
    open.u32(2); // O_RDWR
    sess.handle(&exports, TLOPEN, &open.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Hot-swap active_vfs to vfs2.
    *sess.active_vfs.write().unwrap() = Arc::clone(&vfs2);
    sess.vfs_epoch.fetch_add(1, Ordering::AcqRel);

    // Update only mtime (not atime): must preserve vfs2's atime via lstat(&mapped)
    // rather than calling stat_inode(vfs1_ino) on vfs2.
    let mut setattr = Writer::new(64);
    setattr.u32(2);
    setattr.u32(P9_SETATTR_MTIME | P9_SETATTR_MTIME_SET);
    setattr.u32(0); // mode
    setattr.u32(0); // uid
    setattr.u32(0); // gid
    setattr.u64(0); // size
    setattr.u64(0); // atime_s
    setattr.u64(0); // atime_ns
    setattr.u64(90); // mtime_s = 90_000 ms
    setattr.u64(0); // mtime_ns
    sess.handle(&exports, TSETATTR, &setattr.buf[HDR_LEN..], &mut reply)
        .unwrap();

    let st2 = vfs2.lock().unwrap().lstat("/work/a.txt").unwrap();
    assert_eq!(st2.atime_ms, 50_000);
    assert_eq!(st2.mtime_ms, 90_000);
}

#[test]
fn p9_tlink_rejects_dir_and_symlink_with_eperm_and_stale_parent_symlink() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work/sub", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.write_file("/work/file.txt", b"ok", WriteFileOptions::default())
        .unwrap();
    mem.symlink("file.txt", "/work/sym").unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
    let mut reply = Writer::new(4096);

    // Walk dir (fid=2) and symlink (fid=3) and regular file (fid=4).
    for (fid, name) in [(2u32, "sub"), (3, "sym"), (4, "file.txt")] {
        let mut walk = Writer::new(32);
        walk.u32(1);
        walk.u32(fid);
        walk.u16(1);
        walk.str(name);
        sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
            .unwrap();
    }

    // TLINK on dir -> EPERM.
    let mut link_dir = Writer::new(32);
    link_dir.u32(1);
    link_dir.u32(2);
    link_dir.str("sub-hard");
    assert_eq!(
        sess.handle(&exports, TLINK, &link_dir.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EPERM)
    );

    // TLINK on symlink -> EPERM.
    let mut link_sym = Writer::new(32);
    link_sym.u32(1);
    link_sym.u32(3);
    link_sym.str("sym-hard");
    assert_eq!(
        sess.handle(&exports, TLINK, &link_sym.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EPERM)
    );

    // Replace parent dir /work/sub externally with a symlink -> TLINK into fid=2 returns ESTALE.
    {
        let mut g = vfs.lock().unwrap();
        g.rmdir("/work/sub", false).unwrap();
        g.symlink("/work", "/work/sub").unwrap();
    }
    let mut link_into_sym_parent = Writer::new(32);
    link_into_sym_parent.u32(2);
    link_into_sym_parent.u32(4);
    link_into_sym_parent.str("escaped-link");
    assert_eq!(
        sess.handle(
            &exports,
            TLINK,
            &link_into_sym_parent.buf[HDR_LEN..],
            &mut reply
        )
        .err(),
        Some(ESTALE)
    );
}

#[test]
fn p9_tlopen_o_directory_enotdir_and_no_type_confusion_and_no_walk_on_open_fid() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.write_file("/work/f.txt", b"keep-me", WriteFileOptions::default())
        .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
    let mut reply = Writer::new(4096);

    let mut walk = Writer::new(32);
    walk.u32(1);
    walk.u32(2);
    walk.u16(1);
    walk.str("f.txt");
    sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // TLOPEN with O_DIRECTORY | O_WRONLY | O_TRUNC on file -> ENOTDIR, and file is NOT truncated.
    let mut open_dir = Writer::new(16);
    open_dir.u32(2);
    open_dir.u32(O_DIRECTORY | 1 | O_TRUNC);
    assert_eq!(
        sess.handle(&exports, TLOPEN, &open_dir.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ENOTDIR)
    );
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/f.txt").unwrap(),
        b"keep-me"
    );

    // Open file normally, then TWALK on open fid -> EINVAL.
    let mut open_ok = Writer::new(16);
    open_ok.u32(2);
    open_ok.u32(0); // O_RDONLY
    sess.handle(&exports, TLOPEN, &open_ok.buf[HDR_LEN..], &mut reply)
        .unwrap();

    let mut walk_open = Writer::new(32);
    walk_open.u32(2);
    walk_open.u32(3);
    walk_open.u16(0);
    assert_eq!(
        sess.handle(&exports, TWALK, &walk_open.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EINVAL)
    );

    // Externally swap /work/f.txt to a directory -> TLOPEN on file fid returns ESTALE.
    let mut walk2 = Writer::new(32);
    walk2.u32(1);
    walk2.u32(4);
    walk2.u16(1);
    walk2.str("f.txt");
    sess.handle(&exports, TWALK, &walk2.buf[HDR_LEN..], &mut reply)
        .unwrap();
    {
        let mut g = vfs.lock().unwrap();
        g.unlink("/work/f.txt").unwrap();
        g.mkdir("/work/f.txt", MkdirOptions::default()).unwrap();
    }
    let mut open_swapped = Writer::new(16);
    open_swapped.u32(4);
    open_swapped.u32(0);
    assert_eq!(
        sess.handle(&exports, TLOPEN, &open_swapped.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ESTALE)
    );

    // Unlinking an unopened fid marks it invalidated -> subsequent TGETATTR returns ESTALE.
    let mut unlink_dir = Writer::new(32);
    unlink_dir.u32(1);
    unlink_dir.str("f.txt");
    unlink_dir.u32(AT_REMOVEDIR);
    sess.handle(&exports, TUNLINKAT, &unlink_dir.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut getattr_stale = Writer::new(24);
    getattr_stale.u32(4);
    getattr_stale.u64(P9_STATS_BASIC);
    assert_eq!(
        sess.handle(&exports, TGETATTR, &getattr_stale.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ESTALE)
    );
}

#[test]
fn p9_tattach_retry_ebusy_enoent_revocation_and_eilseq() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.mkdir("/other", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let active = Arc::new(RwLock::new(vfs));
    let epoch = Arc::new(AtomicU64::new(0));
    let locks = Arc::new(Mutex::new(HashMap::new()));
    let exports = Mutex::new(HashMap::new());
    let exp_work = Arc::new(VfsExportSpec {
        name: "work".to_string(),
        vfs_prefix: "/work".to_string(),
        export_hash: fnv1a_20("/work"),
        attach_claimed: AtomicBool::new(false),
        revoked: AtomicBool::new(false),
    });
    let exp_other = Arc::new(VfsExportSpec {
        name: "other".to_string(),
        vfs_prefix: "/other".to_string(),
        export_hash: fnv1a_20("/other"),
        attach_claimed: AtomicBool::new(false),
        revoked: AtomicBool::new(false),
    });
    exports
        .lock()
        .unwrap()
        .insert("work".to_string(), Arc::clone(&exp_work));
    exports
        .lock()
        .unwrap()
        .insert("other".to_string(), Arc::clone(&exp_other));

    let mut s1 = P9ConnSession::new(
        1,
        Arc::clone(&active),
        Arc::clone(&epoch),
        Arc::clone(&locks),
    );
    let mut s2 = P9ConnSession::new(2, active, epoch, locks);
    let mut reply = Writer::new(4096);

    // Invalid UTF-8 string returns EILSEQ.
    let mut bad_utf8 = Writer::new(32);
    bad_utf8.u32(1);
    bad_utf8.u32(u32::MAX);
    bad_utf8.u16(2);
    bad_utf8.bytes(&[0xff, 0xfe]);
    bad_utf8.str("work");
    assert_eq!(
        s1.handle(&exports, TATTACH, &bad_utf8.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EILSEQ)
    );

    // Failed TATTACH with unknown export returns ENOENT, and retry on same session succeeds.
    let mut bad_att = Writer::new(32);
    bad_att.u32(1);
    bad_att.u32(u32::MAX);
    bad_att.str("root");
    bad_att.str("missing");
    assert_eq!(
        s1.handle(&exports, TATTACH, &bad_att.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ENOENT)
    );

    let mut ok_att = Writer::new(32);
    ok_att.u32(1);
    ok_att.u32(u32::MAX);
    ok_att.str("root");
    ok_att.str("work");
    s1.handle(&exports, TATTACH, &ok_att.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Attaching a DIFFERENT export on an already-bound connection returns ENOENT.
    let mut diff_att = Writer::new(32);
    diff_att.u32(2);
    diff_att.u32(u32::MAX);
    diff_att.str("root");
    diff_att.str("other");
    assert_eq!(
        s1.handle(&exports, TATTACH, &diff_att.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ENOENT)
    );

    // Attaching an already-claimed export from another connection returns EBUSY.
    assert_eq!(
        s2.handle(&exports, TATTACH, &ok_att.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EBUSY)
    );

    // Revoking export causes subsequent requests on bound session to fail with ESTALE.
    exp_work.revoked.store(true, Ordering::Release);
    let mut statfs = Writer::new(16);
    statfs.u32(1);
    assert_eq!(
        s1.handle(&exports, TSTATFS, &statfs.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(ESTALE)
    );

    // Guest mount path validation rejects `..` segments and commas.
    assert!(validate_guest_mount_path("/work/sub").is_ok());
    assert!(validate_guest_mount_path("/work/a..b").is_ok());
    assert!(validate_guest_mount_path("/work/../etc").is_err());
    assert!(validate_guest_mount_path("/work/a,ro").is_err());
}

#[test]
fn p9_lock_getlock_conflict_unlock_and_clunk_cleanup() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.write_file("/work/lock.bin", b"0123456789", WriteFileOptions::default())
        .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let (mut sess, exports) = make_test_session(vfs, "/work");
    let mut reply = Writer::new(4096);

    // Walk two fids (2 and 3) to /work/lock.bin.
    for fid in [2u32, 3] {
        let mut walk = Writer::new(32);
        walk.u32(1);
        walk.u32(fid);
        walk.u16(1);
        walk.str("lock.bin");
        sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
            .unwrap();
    }

    // Invalid lock_type -> EINVAL.
    let mut bad_lock = Writer::new(64);
    bad_lock.u32(2);
    bad_lock.u8(9);
    bad_lock.u32(0);
    bad_lock.u64(0);
    bad_lock.u64(10);
    bad_lock.u32(100);
    bad_lock.str("c1");
    assert_eq!(
        sess.handle(&exports, TLOCK, &bad_lock.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EINVAL)
    );

    // proc 100 acquires WRLCK [0, 10) on fid=2 -> P9_LOCK_SUCCESS.
    let mut wrlock = Writer::new(64);
    wrlock.u32(2);
    wrlock.u8(P9_LOCK_TYPE_WRLCK);
    wrlock.u32(0);
    wrlock.u64(0);
    wrlock.u64(10);
    wrlock.u32(100);
    wrlock.str("c1");
    sess.handle(&exports, TLOCK, &wrlock.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert_eq!(reply.buf[HDR_LEN], P9_LOCK_SUCCESS);

    // proc 200 tries RDLCK [5, 10) on fid=3 -> P9_LOCK_BLOCKED.
    let mut rdlock = Writer::new(64);
    rdlock.u32(3);
    rdlock.u8(P9_LOCK_TYPE_RDLCK);
    rdlock.u32(0);
    rdlock.u64(5);
    rdlock.u64(5);
    rdlock.u32(200);
    rdlock.str("c1");
    sess.handle(&exports, TLOCK, &rdlock.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert_eq!(reply.buf[HDR_LEN], P9_LOCK_BLOCKED);

    // proc 200 TGETLOCK on [5, 10) sees proc 100's WRLCK [0, 10).
    let mut getlock = Writer::new(64);
    getlock.u32(3);
    getlock.u8(P9_LOCK_TYPE_RDLCK);
    getlock.u64(5);
    getlock.u64(5);
    getlock.u32(200);
    getlock.str("c1");
    sess.handle(&exports, TGETLOCK, &getlock.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut rr = Reader::new(&reply.buf[HDR_LEN..]);
    assert_eq!(rr.u8().unwrap(), P9_LOCK_TYPE_WRLCK);
    assert_eq!(rr.u64().unwrap(), 0);
    assert_eq!(rr.u64().unwrap(), 10);
    assert_eq!(rr.u32().unwrap(), 100);
    assert_eq!(rr.str().unwrap(), "c1");

    // proc 100 splits its lock by unlocking [4, 7).
    let mut unlck = Writer::new(64);
    unlck.u32(2);
    unlck.u8(P9_LOCK_TYPE_UNLCK);
    unlck.u32(0);
    unlck.u64(4);
    unlck.u64(3);
    unlck.u32(100);
    unlck.str("c1");
    sess.handle(&exports, TLOCK, &unlck.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert_eq!(reply.buf[HDR_LEN], P9_LOCK_SUCCESS);

    // proc 200 can now RDLCK [4, 7), while [7, 10) is still blocked.
    let mut rd_mid = Writer::new(64);
    rd_mid.u32(3);
    rd_mid.u8(P9_LOCK_TYPE_RDLCK);
    rd_mid.u32(0);
    rd_mid.u64(4);
    rd_mid.u64(3);
    rd_mid.u32(200);
    rd_mid.str("c1");
    sess.handle(&exports, TLOCK, &rd_mid.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert_eq!(reply.buf[HDR_LEN], P9_LOCK_SUCCESS);

    // TCLUNK on fid=2 releases proc 100's remaining locks so proc 200 can lock [7, 10).
    let mut clunk = Writer::new(16);
    clunk.u32(2);
    sess.handle(&exports, TCLUNK, &clunk.buf[HDR_LEN..], &mut reply)
        .unwrap();

    let mut wr_tail = Writer::new(64);
    wr_tail.u32(3);
    wr_tail.u8(P9_LOCK_TYPE_WRLCK);
    wr_tail.u32(0);
    wr_tail.u64(7);
    wr_tail.u64(3);
    wr_tail.u32(200);
    wr_tail.str("c1");
    sess.handle(&exports, TLOCK, &wr_tail.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert_eq!(reply.buf[HDR_LEN], P9_LOCK_SUCCESS);
}

#[test]
fn p9_setattr_uid_gid_on_ro_returns_erofs_and_size_truncates_open_fid_after_vfs_swap() {
    // 1. TSETATTR with only UID/GID on read-only mount returns EROFS, and TLCREATE O_RDONLY -> EROFS.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ro.txt"), b"immutable").unwrap();
    let ro = nanocell_vfs::HostRoVfs::new(dir.path()).unwrap();
    let ro_vfs: SharedVfs = new_shared_vfs(Box::new(ro));
    let (mut ro_sess, ro_exports) = make_test_session(ro_vfs, "/");
    let mut reply = Writer::new(4096);

    let mut walk = Writer::new(32);
    walk.u32(1);
    walk.u32(2);
    walk.u16(1);
    walk.str("ro.txt");
    ro_sess
        .handle(&ro_exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
        .unwrap();

    let mut chown_req = Writer::new(64);
    chown_req.u32(2);
    chown_req.u32(P9_SETATTR_UID | P9_SETATTR_GID);
    chown_req.u32(0);
    chown_req.u32(1000);
    chown_req.u32(1000);
    chown_req.u64(0);
    chown_req.u64(0);
    chown_req.u64(0);
    chown_req.u64(0);
    chown_req.u64(0);
    assert_eq!(
        ro_sess
            .handle(&ro_exports, TSETATTR, &chown_req.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EROFS)
    );

    let mut lcreate_ro = Writer::new(32);
    lcreate_ro.u32(1);
    lcreate_ro.str("ro.txt");
    lcreate_ro.u32(0); // O_RDONLY
    lcreate_ro.u32(0o644);
    assert_eq!(
        ro_sess
            .handle(&ro_exports, TLCREATE, &lcreate_ro.buf[HDR_LEN..], &mut reply)
            .err(),
        Some(EROFS)
    );

    // 2. P9_SETATTR_SIZE on open fid after VFS swap truncates the open VFS inode directly.
    let mut mem1 = MemoryVfs::new();
    mem1.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem1.write_file("/work/f.txt", b"abcdef", WriteFileOptions::default())
        .unwrap();
    let vfs1: SharedVfs = new_shared_vfs(Box::new(mem1));

    let mut mem2 = MemoryVfs::new();
    mem2.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem2.write_file("/work/f.txt", b"123456789", WriteFileOptions::default())
        .unwrap();
    let vfs2: SharedVfs = new_shared_vfs(Box::new(mem2));

    let (mut sess, exports) = make_test_session(Arc::clone(&vfs1), "/work");
    let mut walk_f = Writer::new(32);
    walk_f.u32(1);
    walk_f.u32(2);
    walk_f.u16(1);
    walk_f.str("f.txt");
    sess.handle(&exports, TWALK, &walk_f.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut open_f = Writer::new(16);
    open_f.u32(2);
    open_f.u32(2); // O_RDWR
    sess.handle(&exports, TLOPEN, &open_f.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Hot-swap active VFS to vfs2.
    *sess.active_vfs.write().unwrap() = Arc::clone(&vfs2);
    sess.vfs_epoch.fetch_add(1, Ordering::AcqRel);

    let mut trunc = Writer::new(64);
    trunc.u32(2);
    trunc.u32(P9_SETATTR_SIZE);
    trunc.u32(0);
    trunc.u32(0);
    trunc.u32(0);
    trunc.u64(3);
    trunc.u64(0);
    trunc.u64(0);
    trunc.u64(0);
    trunc.u64(0);
    sess.handle(&exports, TSETATTR, &trunc.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // vfs1's open inode was truncated to 3 bytes ("abc"); vfs2's file was untouched.
    assert_eq!(vfs1.lock().unwrap().read_file("/work/f.txt").unwrap(), b"abc");
    assert_eq!(
        vfs2.lock().unwrap().read_file("/work/f.txt").unwrap(),
        b"123456789"
    );
}

#[test]
fn p9_zero_alloc_qid_hash_persistent_read_buf_and_lock_dir_tracking() {
    assert_eq!(DEFAULT_MSIZE, 524_288);

    // Verify streaming FNV-1a qid_path matches string-formatted compute_qid_path on all paths.
    for prefix in ["/", "/work"] {
        let exp_hash = fnv1a_20(prefix);
        let spec = VfsExportSpec {
            name: "t".to_string(),
            vfs_prefix: prefix.to_string(),
            export_hash: exp_hash,
            attach_claimed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        };
        for rel in ["", "a", "a/b"] {
            for child in [None, Some("file.txt")] {
                let full_rel = match child {
                    Some(c) => join_rel(rel, c),
                    None => rel.to_string(),
                };
                let mapped = P9ConnSession::map_path(&spec, &full_rel);
                for (ft, ino) in [
                    (FileType::File, 0),
                    (FileType::File, 42),
                    (FileType::Dir, 0),
                    (FileType::Dir, 1),
                    (FileType::Dir, 99),
                ] {
                    assert_eq!(
                        compute_qid_path_parts(ft, ino, prefix, rel, child, exp_hash),
                        compute_qid_path(ft, ino, &mapped, exp_hash),
                        "mismatch for prefix={prefix:?} rel={rel:?} child={child:?} ft={ft:?} ino={ino}"
                    );
                }
            }
        }
    }

    // Verify qid_version is non-zero and sensitive to mutations + vfs_epoch.
    let mut st = VfsStat {
        ino: 10,
        file_type: FileType::File,
        mode: 0o644,
        size: 5,
        uid: 0,
        gid: 0,
        nlink: 1,
        atime_ms: 1000,
        mtime_ms: 1000,
        ctime_ms: 1000,
        rev: 1,
    };
    let v1 = qid_version(&st, 0);
    assert_ne!(v1, 0);
    assert_eq!(qid_version(&st, 1), v1);
    st.rev += 1;
    let v2 = qid_version(&st, 0);
    assert_ne!(v2, v1);
    st.size += 10;
    assert_ne!(qid_version(&st, 0), v2);

    // Verify handle_read reuses persistent read_buf without shrinking and tracks cached_dir_count / locked_fids.
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.write_file("/work/small.txt", b"hello-9p", WriteFileOptions::default())
        .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let (mut sess, exports) = make_test_session(vfs, "/work");
    let mut reply = Writer::new(4096);

    // TREADDIR on root updates cached_dir_count to 1.
    let mut rd = Writer::new(32);
    rd.u32(1);
    rd.u64(0);
    rd.u32(4096);
    sess.handle(&exports, TREADDIR, &rd.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert_eq!(sess.cached_dir_count, 1);

    // Walk & open small.txt on fid=2.
    let mut walk = Writer::new(32);
    walk.u32(1);
    walk.u32(2);
    walk.u16(1);
    walk.str("small.txt");
    sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut open = Writer::new(16);
    open.u32(2);
    open.u32(0); // O_RDONLY
    sess.handle(&exports, TLOPEN, &open.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Large requested count grows read_buf lazily once; subsequent small read keeps read_buf len.
    let mut big_req = Writer::new(32);
    big_req.u32(2);
    big_req.u64(0);
    big_req.u32(65_536);
    let framed = sess.handle_read(&big_req.buf[HDR_LEN..], 77).unwrap();
    assert_eq!(framed[4], TREAD + 1);
    assert_eq!(u16::from_le_bytes([framed[5], framed[6]]), 77);
    let n = u32::from_le_bytes(framed[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
    assert_eq!(&framed[HDR_LEN + 4..HDR_LEN + 4 + n], b"hello-9p");
    let grown_len = sess.read_buf.len();
    assert!(grown_len >= HDR_LEN + 4 + 65_536);

    let mut small_req = Writer::new(32);
    small_req.u32(2);
    small_req.u64(6);
    small_req.u32(16);
    let framed2 = sess.handle_read(&small_req.buf[HDR_LEN..], 78).unwrap();
    let n2 = u32::from_le_bytes(framed2[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
    assert_eq!(&framed2[HDR_LEN + 4..HDR_LEN + 4 + n2], b"9p");
    assert_eq!(sess.read_buf.len(), grown_len);

    // No locks were taken -> locked_fids stays empty across TCLUNK.
    assert!(sess.locked_fids.is_empty());
    let mut clunk2 = Writer::new(16);
    clunk2.u32(2);
    sess.handle(&exports, TCLUNK, &clunk2.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Clunking root fid decrements cached_dir_count back to 0.
    let mut clunk1 = Writer::new(16);
    clunk1.u32(1);
    sess.handle(&exports, TCLUNK, &clunk1.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert_eq!(sess.cached_dir_count, 0);
}

struct CountingReaddirVfs {
    inner: MemoryVfs,
    readdir_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl Vfs for CountingReaddirVfs {
    fn read_file(&mut self, path: &str) -> nanocell_vfs::VfsResult<Vec<u8>> {
        self.inner.read_file(path)
    }
    fn write_file(
        &mut self,
        path: &str,
        data: &[u8],
        opts: WriteFileOptions,
    ) -> nanocell_vfs::VfsResult<()> {
        self.inner.write_file(path, data, opts)
    }
    fn append_file(&mut self, path: &str, data: &[u8]) -> nanocell_vfs::VfsResult<()> {
        self.inner.append_file(path, data)
    }
    fn truncate(&mut self, path: &str, length: u64) -> nanocell_vfs::VfsResult<()> {
        self.inner.truncate(path, length)
    }
    fn read_at(
        &mut self,
        path: &str,
        offset: u64,
        length: usize,
    ) -> nanocell_vfs::VfsResult<Vec<u8>> {
        self.inner.read_at(path, offset, length)
    }
    fn write_at(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
    ) -> nanocell_vfs::VfsResult<usize> {
        self.inner.write_at(path, offset, data)
    }
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> nanocell_vfs::VfsResult<()> {
        self.inner.mkdir(path, opts)
    }
    fn readdir(&mut self, path: &str) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::VfsDirent>> {
        self.readdir_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.readdir(path)
    }
    fn rmdir(&mut self, path: &str, recursive: bool) -> nanocell_vfs::VfsResult<()> {
        self.inner.rmdir(path, recursive)
    }
    fn stat(&mut self, path: &str) -> nanocell_vfs::VfsResult<VfsStat> {
        self.inner.stat(path)
    }
    fn lstat(&mut self, path: &str) -> nanocell_vfs::VfsResult<VfsStat> {
        self.inner.lstat(path)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.inner.exists(path)
    }
    fn unlink(&mut self, path: &str) -> nanocell_vfs::VfsResult<()> {
        self.inner.unlink(path)
    }
    fn rm(
        &mut self,
        path: &str,
        opts: nanocell_vfs::RmOptions,
    ) -> nanocell_vfs::VfsResult<()> {
        self.inner.rm(path, opts)
    }
    fn rename(&mut self, old_path: &str, new_path: &str) -> nanocell_vfs::VfsResult<()> {
        self.inner.rename(old_path, new_path)
    }
    fn copy_file(&mut self, src: &str, dst: &str) -> nanocell_vfs::VfsResult<()> {
        self.inner.copy_file(src, dst)
    }
    fn chmod(&mut self, path: &str, mode: u32) -> nanocell_vfs::VfsResult<()> {
        self.inner.chmod(path, mode)
    }
    fn utimes(
        &mut self,
        path: &str,
        atime_ms: i64,
        mtime_ms: i64,
    ) -> nanocell_vfs::VfsResult<()> {
        self.inner.utimes(path, atime_ms, mtime_ms)
    }
    fn symlink(&mut self, target: &str, link_path: &str) -> nanocell_vfs::VfsResult<()> {
        self.inner.symlink(target, link_path)
    }
    fn readlink(&mut self, path: &str) -> nanocell_vfs::VfsResult<String> {
        self.inner.readlink(path)
    }
    fn realpath(&mut self, path: &str) -> nanocell_vfs::VfsResult<String> {
        self.inner.realpath(path)
    }
    fn link(&mut self, existing_path: &str, new_path: &str) -> nanocell_vfs::VfsResult<()> {
        self.inner.link(existing_path, new_path)
    }
    fn begin_tx(&mut self) -> nanocell_vfs::VfsResult<()> {
        self.inner.begin_tx()
    }
    fn commit_tx(&mut self) -> nanocell_vfs::VfsResult<()> {
        self.inner.commit_tx()
    }
    fn rollback_tx(&mut self) -> nanocell_vfs::VfsResult<()> {
        self.inner.rollback_tx()
    }
    fn snapshot(
        &mut self,
        name: Option<&str>,
    ) -> nanocell_vfs::VfsResult<nanocell_vfs::SnapshotInfo> {
        self.inner.snapshot(name)
    }
    fn list_snapshots(&mut self) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::SnapshotInfo>> {
        self.inner.list_snapshots()
    }
    fn rollback(&mut self, snapshot_id: &str) -> nanocell_vfs::VfsResult<()> {
        self.inner.rollback(snapshot_id)
    }
    fn diff(
        &mut self,
        from_snapshot_id: &str,
        to_snapshot_id: Option<&str>,
    ) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::DiffEntry>> {
        self.inner.diff(from_snapshot_id, to_snapshot_id)
    }
    fn delete_snapshot(&mut self, snapshot_id: &str) -> nanocell_vfs::VfsResult<()> {
        self.inner.delete_snapshot(snapshot_id)
    }
    fn get_rev(&mut self) -> nanocell_vfs::VfsResult<i64> {
        self.inner.get_rev()
    }
    fn get_changes_since(
        &mut self,
        rev: i64,
    ) -> nanocell_vfs::VfsResult<Vec<nanocell_vfs::VfsChange>> {
        self.inner.get_changes_since(rev)
    }
    fn gc(&mut self) -> nanocell_vfs::VfsResult<nanocell_vfs::GcResult> {
        self.inner.gc()
    }
}

fn parse_readdir_names(reply_body: &[u8]) -> Vec<String> {
    let mut r = Reader::new(reply_body);
    let count = r.u32().unwrap() as usize;
    let data = r.bytes(count).unwrap();
    let mut dr = Reader::new(data);
    let mut names = Vec::new();
    while dr.p < dr.buf.len() {
        let _qtype = dr.u8().unwrap();
        let _ver = dr.u32().unwrap();
        let _qpath = dr.u64().unwrap();
        let _off = dr.u64().unwrap();
        let _dtype = dr.u8().unwrap();
        let name = dr.str().unwrap().to_string();
        names.push(name);
    }
    names
}

#[test]
fn p9_session_dir_cache_reuses_unchanged_and_invalidates_on_mutations_and_epoch() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.write_file("/work/alpha.txt", b"a", WriteFileOptions::default())
        .unwrap();
    mem.write_file("/work/beta.txt", b"b", WriteFileOptions::default())
        .unwrap();

    let readdir_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = CountingReaddirVfs {
        inner: mem,
        readdir_calls: Arc::clone(&readdir_calls),
    };
    let vfs: SharedVfs = new_shared_vfs(Box::new(counting));
    let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
    let mut reply = Writer::new(4096);

    let do_readdir = |sess: &mut P9ConnSession, fid: u32, reply: &mut Writer| -> Vec<String> {
        let mut rd = Writer::new(32);
        rd.u32(fid);
        rd.u64(0);
        rd.u32(4096);
        sess.handle(&exports, TREADDIR, &rd.buf[HDR_LEN..], reply)
            .unwrap();
        parse_readdir_names(&reply.buf[HDR_LEN..])
    };

    // 1. First TREADDIR on root (fid=1) populates session_dir_cache (1 VFS readdir call).
    let mut names1 = do_readdir(&mut sess, 1, &mut reply);
    names1.sort();
    assert_eq!(names1, vec![".", "..", "alpha.txt", "beta.txt"]);
    assert_eq!(readdir_calls.load(Ordering::Relaxed), 1);

    // 2. Repeated TREADDIR on a brand-new walked fid (fid=2, dir_entries=None) hits
    //    session_dir_cache with ZERO duplicate VFS readdir calls and identical entries!
    let mut walk_clone = Writer::new(32);
    walk_clone.u32(1);
    walk_clone.u32(2);
    walk_clone.u16(0);
    sess.handle(&exports, TWALK, &walk_clone.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut names2 = do_readdir(&mut sess, 2, &mut reply);
    names2.sort();
    assert_eq!(names2, names1);
    assert_eq!(readdir_calls.load(Ordering::Relaxed), 1);
    assert!(Arc::ptr_eq(
        sess.fids.get(&1).unwrap().dir_entries.as_ref().unwrap(),
        sess.fids.get(&2).unwrap().dir_entries.as_ref().unwrap(),
    ));

    // Clunk fid=2 and repeat on a fresh fid=3 -> still hits session_dir_cache!
    let mut clunk2 = Writer::new(16);
    clunk2.u32(2);
    sess.handle(&exports, TCLUNK, &clunk2.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut walk3 = Writer::new(32);
    walk3.u32(1);
    walk3.u32(3);
    walk3.u16(0);
    sess.handle(&exports, TWALK, &walk3.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut names3 = do_readdir(&mut sess, 3, &mut reply);
    names3.sort();
    assert_eq!(names3, names1);
    assert_eq!(readdir_calls.load(Ordering::Relaxed), 1);

    // 3. TLCREATE immediately invalidates session_dir_cache -> gamma.txt is immediately visible.
    let mut create_req = Writer::new(32);
    create_req.u32(3);
    create_req.str("gamma.txt");
    create_req.u32(2); // O_RDWR
    create_req.u32(0o644);
    sess.handle(&exports, TLCREATE, &create_req.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert!(!sess.session_dir_cache.contains_key("/work"));
    let mut names_after_create = do_readdir(&mut sess, 1, &mut reply);
    names_after_create.sort();
    assert_eq!(
        names_after_create,
        vec![".", "..", "alpha.txt", "beta.txt", "gamma.txt"]
    );
    assert_eq!(readdir_calls.load(Ordering::Relaxed), 2);

    // 4. TMKDIR immediately invalidates session_dir_cache -> sub is immediately visible.
    let mut mkdir_req = Writer::new(32);
    mkdir_req.u32(1);
    mkdir_req.str("sub");
    mkdir_req.u32(0o755);
    sess.handle(&exports, TMKDIR, &mkdir_req.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert!(!sess.session_dir_cache.contains_key("/work"));
    let mut names_after_mkdir = do_readdir(&mut sess, 1, &mut reply);
    names_after_mkdir.sort();
    assert_eq!(
        names_after_mkdir,
        vec![".", "..", "alpha.txt", "beta.txt", "gamma.txt", "sub"]
    );
    assert_eq!(readdir_calls.load(Ordering::Relaxed), 3);

    // 5. TRENAMEAT immediately invalidates session_dir_cache -> beta.txt -> delta.txt visible.
    let mut ren_req = Writer::new(64);
    ren_req.u32(1);
    ren_req.str("beta.txt");
    ren_req.u32(1);
    ren_req.str("delta.txt");
    sess.handle(&exports, TRENAMEAT, &ren_req.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert!(!sess.session_dir_cache.contains_key("/work"));
    let mut names_after_ren = do_readdir(&mut sess, 1, &mut reply);
    names_after_ren.sort();
    assert_eq!(
        names_after_ren,
        vec![".", "..", "alpha.txt", "delta.txt", "gamma.txt", "sub"]
    );
    assert_eq!(readdir_calls.load(Ordering::Relaxed), 4);

    // 6. TUNLINKAT immediately invalidates session_dir_cache -> alpha.txt removed.
    let mut unlink_req = Writer::new(32);
    unlink_req.u32(1);
    unlink_req.str("alpha.txt");
    unlink_req.u32(0);
    sess.handle(&exports, TUNLINKAT, &unlink_req.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert!(!sess.session_dir_cache.contains_key("/work"));
    let mut names_after_unlink = do_readdir(&mut sess, 1, &mut reply);
    names_after_unlink.sort();
    assert_eq!(
        names_after_unlink,
        vec![".", "..", "delta.txt", "gamma.txt", "sub"]
    );
    assert_eq!(readdir_calls.load(Ordering::Relaxed), 5);

    // 7. vfs_epoch bump clears session_dir_cache and forces fresh VFS readdir on next call.
    assert!(sess.session_dir_cache.contains_key("/work"));
    sess.vfs_epoch.fetch_add(1, Ordering::AcqRel);
    let mut names_after_epoch = do_readdir(&mut sess, 1, &mut reply);
    names_after_epoch.sort();
    assert_eq!(names_after_epoch, names_after_unlink);
    assert_eq!(readdir_calls.load(Ordering::Relaxed), 6);

    // 8. Bounded eviction: listing > MAX_SESSION_DIR_CACHE directories keeps cache <= 64.
    for i in 0..(MAX_SESSION_DIR_CACHE + 4) {
        let mut mk = Writer::new(32);
        mk.u32(1);
        mk.str(&format!("cdir{i}"));
        mk.u32(0o755);
        sess.handle(&exports, TMKDIR, &mk.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let fid = 100 + i as u32;
        let mut wk = Writer::new(32);
        wk.u32(1);
        wk.u32(fid);
        wk.u16(1);
        wk.str(&format!("cdir{i}"));
        sess.handle(&exports, TWALK, &wk.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let _ = do_readdir(&mut sess, fid, &mut reply);
    }
    assert_eq!(sess.session_dir_cache.len(), MAX_SESSION_DIR_CACHE);
}

#[test]
fn p9_getattr_and_statfs_report_64k_optimal_block_size() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.write_file("/work/data.bin", b"hello world", WriteFileOptions::default())
        .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let (mut sess, exports) = make_test_session(vfs, "/work");
    let mut reply = Writer::new(4096);

    // Walk fid 2 to /work/data.bin.
    let mut walk = Writer::new(32);
    walk.u32(1);
    walk.u32(2);
    walk.u16(1);
    walk.str("data.bin");
    sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // TGETATTR must report st_blksize == 65_536.
    let mut getattr = Writer::new(32);
    getattr.u32(2);
    getattr.u64(P9_STATS_BASIC);
    sess.handle(&exports, TGETATTR, &getattr.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut rd = Reader::new(&reply.buf[HDR_LEN..]);
    let valid = rd.u64().unwrap();
    assert_eq!(valid, P9_STATS_BASIC);
    let _qid_type = rd.u8().unwrap();
    let _qid_ver = rd.u32().unwrap();
    let _qid_path = rd.u64().unwrap();
    let _mode = rd.u32().unwrap();
    let _uid = rd.u32().unwrap();
    let _gid = rd.u32().unwrap();
    let _nlink = rd.u64().unwrap();
    let _rdev = rd.u64().unwrap();
    let size = rd.u64().unwrap();
    let blksize = rd.u64().unwrap();
    let blocks = rd.u64().unwrap();
    assert_eq!(size, 11);
    assert_eq!(blksize, 65_536);
    assert_eq!(blocks, 1);

    // TSTATFS must report bsize == 65_536 with total/free/avail bytes at 16 GiB / 12 GiB.
    let mut statfs = Writer::new(16);
    statfs.u32(1);
    sess.handle(&exports, TSTATFS, &statfs.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut srd = Reader::new(&reply.buf[HDR_LEN..]);
    let fs_type = srd.u32().unwrap();
    let bsize = srd.u32().unwrap();
    let total_blocks = srd.u64().unwrap();
    let bfree = srd.u64().unwrap();
    let bavail = srd.u64().unwrap();
    assert_eq!(fs_type, V9FS_MAGIC);
    assert_eq!(bsize, 65_536);
    assert_eq!(total_blocks, 262_144);
    assert_eq!(bfree, 196_608);
    assert_eq!(bavail, 196_608);
    assert_eq!(u64::from(bsize) * total_blocks, 16 * 1024 * 1024 * 1024);
    assert_eq!(u64::from(bsize) * bfree, 12 * 1024 * 1024 * 1024);
    assert_eq!(u64::from(bsize) * bavail, 12 * 1024 * 1024 * 1024);
}

#[test]
fn p9_tread_and_tgetattr_use_shared_read_lock_concurrently_with_host_reader() {
    let payload = b"concurrent-9p-shared-read-payload";
    let mut mem = MemoryVfs::new();
    mem.mkdir(
        "/work/sub",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    mem.write_file("/work/sub/shared.txt", payload, WriteFileOptions::default())
        .unwrap();
    mem.symlink("shared.txt", "/work/sub/link.txt").unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
    let mut reply = Writer::new(4096);

    // Pre-open fid 2 (`sub/shared.txt`) via TLOPEN so open-inode `TREAD`/`TGETATTR`
    // and `fid_qid_path` are also covered while the host thread holds `vfs.read()`.
    let mut walk_open = Writer::new(32);
    walk_open.u32(1);
    walk_open.u32(2);
    walk_open.u16(2);
    walk_open.str("sub");
    walk_open.str("shared.txt");
    sess.handle(&exports, TWALK, &walk_open.buf[HDR_LEN..], &mut reply)
        .unwrap();

    let mut lopen = Writer::new(16);
    lopen.u32(2);
    lopen.u32(0); // O_RDONLY
    sess.handle(&exports, TLOPEN, &lopen.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Hold an active shared `vfs.read()` guard on another thread while issuing EVERY
    // read-only 9P RPC (`TATTACH`, `TWALK`, path-based & open-inode `TGETATTR`,
    // `TREADDIR` cold+warm, `TREADLINK`, path-based & open-inode `TREAD`, and `TGETLOCK`).
    // If ANY path fell back to an exclusive `.lock()`, it would block until release.
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder_vfs = Arc::clone(&vfs);
    let holder = std::thread::spawn(move || {
        let _read_guard = holder_vfs.read().unwrap();
        held_tx.send(()).unwrap();
        release_rx.recv().unwrap();
    });
    held_rx.recv().unwrap();

    // 1. TATTACH on a second session while `vfs.read()` is held.
    let active2 = Arc::new(RwLock::new(Arc::clone(&vfs)));
    let exports2 = Mutex::new(HashMap::new());
    exports2.lock().unwrap().insert(
        "work".to_string(),
        Arc::new(VfsExportSpec {
            name: "work".to_string(),
            vfs_prefix: "/work".to_string(),
            export_hash: fnv1a_20("/work"),
            attach_claimed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        }),
    );
    let mut sess2 = P9ConnSession::new(
        2,
        active2,
        Arc::new(AtomicU64::new(0)),
        Arc::new(Mutex::new(HashMap::new())),
    );
    let mut tattach = Writer::new(32);
    tattach.u32(1);
    tattach.u32(u32::MAX);
    tattach.str("root");
    tattach.str("work");
    sess2
        .handle(&exports2, TATTACH, &tattach.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // 2. TWALK (multi-component to file, directory, and symlink) while `vfs.read()` is held.
    let mut walk_file = Writer::new(32);
    walk_file.u32(1);
    walk_file.u32(3);
    walk_file.u16(2);
    walk_file.str("sub");
    walk_file.str("shared.txt");
    sess.handle(&exports, TWALK, &walk_file.buf[HDR_LEN..], &mut reply)
        .unwrap();

    let mut walk_dir = Writer::new(32);
    walk_dir.u32(1);
    walk_dir.u32(4);
    walk_dir.u16(1);
    walk_dir.str("sub");
    sess.handle(&exports, TWALK, &walk_dir.buf[HDR_LEN..], &mut reply)
        .unwrap();

    let mut walk_link = Writer::new(32);
    walk_link.u32(4);
    walk_link.u32(5);
    walk_link.u16(1);
    walk_link.str("link.txt");
    sess.handle(&exports, TWALK, &walk_link.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // 3. TGETATTR: open-inode (fid 2) AND path-based (fid 3).
    for fid in [2u32, 3u32] {
        let mut getattr = Writer::new(32);
        getattr.u32(fid);
        getattr.u64(P9_STATS_BASIC);
        sess.handle(&exports, TGETATTR, &getattr.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut grd = Reader::new(&reply.buf[HDR_LEN..]);
        let _valid = grd.u64().unwrap();
        let _qid_type = grd.u8().unwrap();
        let _qid_ver = grd.u32().unwrap();
        let _qid_path = grd.u64().unwrap();
        let _mode = grd.u32().unwrap();
        let _uid = grd.u32().unwrap();
        let _gid = grd.u32().unwrap();
        let _nlink = grd.u64().unwrap();
        let _rdev = grd.u64().unwrap();
        let size = grd.u64().unwrap();
        assert_eq!(size, payload.len() as u64);
    }

    // 4. TREADDIR (cold rebuild + warm `session_dir_cache` hit) on fid 4 (`sub`).
    for _ in 0..2 {
        let mut readdir = Writer::new(32);
        readdir.u32(4);
        readdir.u64(0);
        readdir.u32(4096);
        sess.handle(&exports, TREADDIR, &readdir.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut drd = Reader::new(&reply.buf[HDR_LEN..]);
        let byte_len = drd.u32().unwrap() as usize;
        let mut names = Vec::new();
        let end = HDR_LEN + 4 + byte_len;
        let mut cur = Reader::new(&reply.buf[HDR_LEN + 4..end]);
        while cur.p < cur.buf.len() {
            let _qt = cur.u8().unwrap();
            let _ver = cur.u32().unwrap();
            let _qp = cur.u64().unwrap();
            let _off = cur.u64().unwrap();
            let _dt = cur.u8().unwrap();
            names.push(cur.str().unwrap().to_string());
        }
        assert!(names.iter().any(|n| n == "shared.txt"));
        assert!(names.iter().any(|n| n == "link.txt"));
    }

    // 5. TREADLINK on fid 5 (`sub/link.txt`).
    let mut readlink = Writer::new(16);
    readlink.u32(5);
    sess.handle(&exports, TREADLINK, &readlink.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut lrd = Reader::new(&reply.buf[HDR_LEN..]);
    assert_eq!(lrd.str().unwrap(), "shared.txt");

    // 6. TREAD: open-inode (fid 2, both `handle_read` and `handle`) AND path-based (fid 3).
    let mut tread_open = Writer::new(32);
    tread_open.u32(2);
    tread_open.u64(0);
    tread_open.u32(4096);
    let frame = sess.handle_read(&tread_open.buf[HDR_LEN..], 7).unwrap();
    assert_eq!(frame[4], TREAD + 1);
    let mut rrd = Reader::new(&frame[HDR_LEN..]);
    let count = rrd.u32().unwrap() as usize;
    assert_eq!(&frame[HDR_LEN + 4..HDR_LEN + 4 + count], payload);

    sess.handle(&exports, TREAD, &tread_open.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut rrd2 = Reader::new(&reply.buf[HDR_LEN..]);
    let count2 = rrd2.u32().unwrap() as usize;
    assert_eq!(&reply.buf[HDR_LEN + 4..HDR_LEN + 4 + count2], payload);

    // Enable `can_read` on unopened fid 3 (`open_ino == None`) to exercise path-based `TREAD`.
    sess.fids.get_mut(&3).unwrap().can_read = true;
    let mut tread_path = Writer::new(32);
    tread_path.u32(3);
    tread_path.u64(0);
    tread_path.u32(4096);
    let frame_path = sess.handle_read(&tread_path.buf[HDR_LEN..], 8).unwrap();
    assert_eq!(frame_path[4], TREAD + 1);
    let mut rrd3 = Reader::new(&frame_path[HDR_LEN..]);
    let count3 = rrd3.u32().unwrap() as usize;
    assert_eq!(&frame_path[HDR_LEN + 4..HDR_LEN + 4 + count3], payload);

    // 7. TGETLOCK exercises `fid_qid_path` on both open-inode (fid 2) and path-based (fid 3).
    for fid in [2u32, 3u32] {
        let mut gl = Writer::new(32);
        gl.u32(fid);
        gl.u8(P9_LOCK_TYPE_RDLCK);
        gl.u64(0);
        gl.u64(0);
        gl.u32(100);
        gl.str("cli");
        sess.handle(&exports, TGETLOCK, &gl.buf[HDR_LEN..], &mut reply)
            .unwrap();
    }

    release_tx.send(()).unwrap();
    holder.join().unwrap();
}

#[test]
fn p9_copy_file_range_zero_copy_cas_16mib_updates_epoch_qid_and_enforces_policy() {
    use nanocell_vfs::{SqliteVfs, SqliteVfsOptions};

    let size = 16 * 1024 * 1024;
    let mut payload = vec![0u8; size];
    let mut x: u64 = 0xd1b5_4a32_d192_ed03;
    for chunk in payload.chunks_mut(8) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let v = x.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&v[..n]);
    }

    let mut sqlite = SqliteVfs::new(SqliteVfsOptions::default()).unwrap();
    sqlite
        .mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    sqlite
        .write_file("/work/src.bin", &payload, WriteFileOptions::default())
        .unwrap();
    sqlite
        .write_file("/work/dst.bin", &[], WriteFileOptions::default())
        .unwrap();

    let shared_vfs = new_shared_vfs(Box::new(sqlite));
    let active_vfs = Arc::new(RwLock::new(Arc::clone(&shared_vfs)));
    let vfs_epoch = Arc::new(AtomicU64::new(0));
    let locks = Arc::new(Mutex::new(HashMap::new()));
    let exports = Mutex::new(HashMap::new());
    let exp = Arc::new(VfsExportSpec {
        name: "copy-exp".to_string(),
        vfs_prefix: "/work".to_string(),
        export_hash: fnv1a_20("/work"),
        attach_claimed: AtomicBool::new(false),
        revoked: AtomicBool::new(false),
    });
    exports
        .lock()
        .unwrap()
        .insert(exp.name.clone(), Arc::clone(&exp));

    let mut sess = P9ConnSession::new(
        1,
        Arc::clone(&active_vfs),
        Arc::clone(&vfs_epoch),
        Arc::clone(&locks),
    );
    let mut reply = Writer::new(256);

    // Attach root fid 1.
    let mut attach = Writer::new(32);
    attach.u32(1);
    attach.u32(u32::MAX);
    attach.str("root");
    attach.str("copy-exp");
    sess.handle(&exports, TATTACH, &attach.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Walk & open src.bin as fid 2 (O_RDONLY) and dst.bin as fid 3 (O_RDWR).
    for (fid, name, open_flags) in [(2u32, "src.bin", 0u32), (3u32, "dst.bin", 2u32)] {
        let mut walk = Writer::new(32);
        walk.u32(1);
        walk.u32(fid);
        walk.u16(1);
        walk.str(name);
        sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let mut lopen = Writer::new(16);
        lopen.u32(fid);
        lopen.u32(open_flags);
        sess.handle(&exports, TLOPEN, &lopen.buf[HDR_LEN..], &mut reply)
            .unwrap();
    }

    // Capture dst's qid.version before copy.
    let mut ga = Writer::new(16);
    ga.u32(3);
    ga.u64(P9_STATS_BASIC);
    sess.handle(&exports, TGETATTR, &ga.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut grd = Reader::new(&reply.buf[HDR_LEN..]);
    let _valid = grd.u64().unwrap();
    let _qt = grd.u8().unwrap();
    let ver_before = grd.u32().unwrap();
    let epoch_before = vfs_epoch.load(Ordering::Acquire);

    // Whole-file 16 MiB TCOPY_FILE_RANGE!
    let t0 = Instant::now();
    let mut cfr = Writer::new(48);
    cfr.u32(2); // src_fid
    cfr.u64(0); // src_off
    cfr.u32(3); // dst_fid
    cfr.u64(0); // dst_off
    cfr.u64(size as u64);
    cfr.u32(0); // flags
    sess.handle(&exports, TCOPY_FILE_RANGE, &cfr.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut crd = Reader::new(&reply.buf[HDR_LEN..]);
    let copied = crd.u64().unwrap();
    let qt_after = crd.u8().unwrap();
    let ver_after = crd.u32().unwrap();
    let _qid_path = crd.u64().unwrap();
    assert_eq!(copied, size as u64);
    assert_eq!(qt_after, QTFILE);
    assert_ne!(ver_after, ver_before, "dst qid.version must advance");
    assert!(
        vfs_epoch.load(Ordering::Acquire) > epoch_before,
        "vfs_epoch must advance on mutation"
    );
    println!("[fs9p TCOPY_FILE_RANGE 16 MiB SQLite CAS] elapsed={elapsed_ms:.3}ms");

    // Verify exact byte content of dst.bin.
    let got = shared_vfs.lock().unwrap().read_file("/work/dst.bin").unwrap();
    assert_eq!(got, payload);

    // Partial unaligned range copy into dst.bin at offset 123.
    let mut cfr_part = Writer::new(48);
    cfr_part.u32(2);
    cfr_part.u64(4096 + 7);
    cfr_part.u32(3);
    cfr_part.u64(123);
    cfr_part.u64(8192);
    cfr_part.u32(0);
    sess.handle(
        &exports,
        TCOPY_FILE_RANGE,
        &cfr_part.buf[HDR_LEN..],
        &mut reply,
    )
    .unwrap();
    let mut prd = Reader::new(&reply.buf[HDR_LEN..]);
    assert_eq!(prd.u64().unwrap(), 8192);
    assert_eq!(
        shared_vfs
            .lock()
            .unwrap()
            .read_at("/work/dst.bin", 123, 8192)
            .unwrap(),
        payload[4096 + 7..4096 + 7 + 8192]
    );

    // Error paths: flags != 0 -> EINVAL, overlapping same fid -> EINVAL,
    // write to read-only src fid -> EBADF, dir fid -> EISDIR.
    let mut bad_flags = Writer::new(48);
    bad_flags.u32(2);
    bad_flags.u64(0);
    bad_flags.u32(3);
    bad_flags.u64(0);
    bad_flags.u64(16);
    bad_flags.u32(1);
    assert_eq!(
        sess.handle(
            &exports,
            TCOPY_FILE_RANGE,
            &bad_flags.buf[HDR_LEN..],
            &mut reply
        ),
        Err(EINVAL)
    );

    let mut bad_overlap = Writer::new(48);
    bad_overlap.u32(3);
    bad_overlap.u64(0);
    bad_overlap.u32(3);
    bad_overlap.u64(10);
    bad_overlap.u64(100);
    bad_overlap.u32(0);
    assert_eq!(
        sess.handle(
            &exports,
            TCOPY_FILE_RANGE,
            &bad_overlap.buf[HDR_LEN..],
            &mut reply
        ),
        Err(EINVAL)
    );

    let mut bad_ro_dst = Writer::new(48);
    bad_ro_dst.u32(3);
    bad_ro_dst.u64(0);
    bad_ro_dst.u32(2); // opened O_RDONLY
    bad_ro_dst.u64(0);
    bad_ro_dst.u64(16);
    bad_ro_dst.u32(0);
    assert_eq!(
        sess.handle(
            &exports,
            TCOPY_FILE_RANGE,
            &bad_ro_dst.buf[HDR_LEN..],
            &mut reply
        ),
        Err(EBADF)
    );

    let mut bad_dir = Writer::new(48);
    bad_dir.u32(1); // root dir
    bad_dir.u64(0);
    bad_dir.u32(3);
    bad_dir.u64(0);
    bad_dir.u64(16);
    bad_dir.u32(0);
    assert_eq!(
        sess.handle(
            &exports,
            TCOPY_FILE_RANGE,
            &bad_dir.buf[HDR_LEN..],
            &mut reply
        ),
        Err(EISDIR)
    );

    // Hot-swap active_vfs to a read-only PolicyVfs: TCOPY_FILE_RANGE must be rejected!
    let mut ro_backing = MemoryVfs::new();
    ro_backing
        .mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    ro_backing
        .write_file("/work/src.bin", b"hello", WriteFileOptions::default())
        .unwrap();
    ro_backing
        .write_file("/work/dst.bin", b"world", WriteFileOptions::default())
        .unwrap();
    let ro_policy = PolicyVfs::new(
        ro_backing,
        PolicyVfsOptions {
            rules: vec![FsPolicyRule {
                prefix: "/work".to_string(),
                access: FsAccessLevel::Ro,
            }],
            default_access: FsAccessLevel::Deny,
            on_audit: None,
        },
    )
    .unwrap();
    *active_vfs.write().unwrap() = new_shared_vfs(Box::new(ro_policy));
    vfs_epoch.fetch_add(1, Ordering::AcqRel);

    let mut blocked = Writer::new(48);
    blocked.u32(2);
    blocked.u64(0);
    blocked.u32(3);
    blocked.u64(0);
    blocked.u64(16);
    blocked.u32(0);
    assert_eq!(
        sess.handle(
            &exports,
            TCOPY_FILE_RANGE,
            &blocked.buf[HDR_LEN..],
            &mut reply
        ),
        Err(EROFS)
    );
}

#[test]
fn p9_server_copy_file_reflink_updates_vfs_epoch() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.write_file("/work/a.bin", b"reflink-payload", WriteFileOptions::default())
        .unwrap();
    let shared = new_shared_vfs(Box::new(mem));
    let vsock = VsockHost::new(Arc::new(|| {}));
    let srv = VfsP9Server::attach(&vsock, Arc::clone(&shared));
    let epoch0 = srv.vfs_epoch.load(Ordering::Acquire);
    let copied = srv.copy_file_reflink("/work/a.bin", "/work/b.bin").unwrap();
    assert_eq!(copied, 15);
    assert_eq!(srv.vfs_epoch.load(Ordering::Acquire), epoch0 + 1);
    assert_eq!(
        shared.lock().unwrap().read_file("/work/b.bin").unwrap(),
        b"reflink-payload"
    );
}

fn build_read_small_body(dfid: u32, names: &[&str], max_bytes: u32) -> Writer {
    let mut req = Writer::new(64);
    req.u32(dfid);
    req.u16(names.len() as u16);
    for &n in names {
        req.str(n);
    }
    req.u32(max_bytes);
    req
}

#[derive(Debug)]
struct ParsedReadSmall {
    total_size: u64,
    mode: u32,
    mtime_sec: u64,
    mtime_nsec: u64,
    qid: (u8, u32, u64),
    data: Vec<u8>,
}

fn parse_read_small_body(body: &[u8]) -> ParsedReadSmall {
    let mut r = Reader::new(body);
    let total_size = r.u64().unwrap();
    let mode = r.u32().unwrap();
    let mtime_sec = r.u64().unwrap();
    let mtime_nsec = r.u64().unwrap();
    let qt = r.u8().unwrap();
    let qver = r.u32().unwrap();
    let qpath = r.u64().unwrap();
    let count = r.u32().unwrap() as usize;
    let data = r.bytes(count).unwrap().to_vec();
    assert_eq!(r.p, body.len(), "trailing unparsed bytes in RREAD_SMALL");
    ParsedReadSmall {
        total_size,
        mode,
        mtime_sec,
        mtime_nsec,
        qid: (qt, qver, qpath),
        data,
    }
}

#[test]
fn p9_read_small_wire_roundtrip_truncation_errors_and_policy_vfs() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work/sub", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.mkdir("/work/ro", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.mkdir("/work/listonly", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.mkdir("/work/secret", MkdirOptions { recursive: true, mode: None })
        .unwrap();

    let small_payload = b"hello compound 9p small file!";
    mem.write_file(
        "/work/sub/small.txt",
        small_payload,
        WriteFileOptions {
            mode: Some(0o640),
            recursive: false,
        },
    )
    .unwrap();
    mem.utimes("/work/sub/small.txt", 1_700_000_000_000, 1_700_000_123_456)
        .unwrap();
    mem.write_file("/work/sub/empty.txt", b"", WriteFileOptions::default())
        .unwrap();
    let big_payload: Vec<u8> = (0..5000u32).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
    mem.write_file("/work/sub/big.bin", &big_payload, WriteFileOptions::default())
        .unwrap();
    mem.symlink("small.txt", "/work/sub/link.txt").unwrap();
    mem.symlink("sub", "/work/symdir").unwrap();
    mem.write_file("/work/ro/readme.txt", b"ro-ok", WriteFileOptions::default())
        .unwrap();
    mem.write_file(
        "/work/listonly/meta.txt",
        b"no-read",
        WriteFileOptions::default(),
    )
    .unwrap();
    mem.write_file(
        "/work/listonly/zero.txt",
        b"",
        WriteFileOptions::default(),
    )
    .unwrap();
    mem.write_file("/work/secret/key.txt", b"top-secret", WriteFileOptions::default())
        .unwrap();

    let policy = PolicyVfs::new(
        Box::new(mem) as Box<dyn Vfs>,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Rw,
            rules: vec![
                FsPolicyRule {
                    prefix: "/work/ro".to_string(),
                    access: FsAccessLevel::Ro,
                },
                FsPolicyRule {
                    prefix: "/work/listonly".to_string(),
                    access: FsAccessLevel::List,
                },
                FsPolicyRule {
                    prefix: "/work/secret".to_string(),
                    access: FsAccessLevel::Deny,
                },
            ],
            on_audit: None,
        },
    )
    .unwrap();

    let vfs: SharedVfs = new_shared_vfs(Box::new(policy));
    let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
    let mut reply = Writer::new(4096);
    assert_eq!(sess.fids.len(), 1);

    // 1. Multi-component exact wire roundtrip + zero fid table mutation.
    let req = build_read_small_body(1, &["sub", "small.txt"], 4096);
    sess.handle(&exports, TREAD_SMALL, &req.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let parsed = parse_read_small_body(&reply.buf[HDR_LEN..]);
    assert_eq!(parsed.total_size, small_payload.len() as u64);
    assert_eq!(parsed.mode, S_IFREG | 0o640);
    assert_eq!(parsed.mtime_sec, 1_700_000_123);
    assert_eq!(parsed.mtime_nsec, 456_000_000);
    assert_eq!(parsed.qid.0, QTFILE);
    assert_ne!(parsed.qid.1, 0);
    assert_eq!(parsed.data, small_payload);
    assert_eq!(sess.fids.len(), 1, "TREAD_SMALL must not mutate fid table");

    // Compare QID with standard TWALK + TGETATTR on the same file.
    let mut walk = Writer::new(32);
    walk.u32(1);
    walk.u32(2);
    walk.u16(2);
    walk.str("sub");
    walk.str("small.txt");
    sess.handle(&exports, TWALK, &walk.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut ga = Writer::new(16);
    ga.u32(2);
    ga.u64(P9_STATS_BASIC);
    sess.handle(&exports, TGETATTR, &ga.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut gr = Reader::new(&reply.buf[HDR_LEN..]);
    let _valid = gr.u64().unwrap();
    let ga_qid = (gr.u8().unwrap(), gr.u32().unwrap(), gr.u64().unwrap());
    assert_eq!(parsed.qid, ga_qid, "RREAD_SMALL qid must match RGETATTR qid");

    // 2. nwname == 0 on walked unopened regular file fid=2 succeeds.
    let req0 = build_read_small_body(2, &[], 4096);
    sess.handle(&exports, TREAD_SMALL, &req0.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let parsed0 = parse_read_small_body(&reply.buf[HDR_LEN..]);
    assert_eq!(parsed0.data, small_payload);
    assert_eq!(parsed0.qid, ga_qid);

    // 3. Empty 0-byte file roundtrip.
    let req_empty = build_read_small_body(1, &["sub", "empty.txt"], 4096);
    sess.handle(&exports, TREAD_SMALL, &req_empty.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let parsed_empty = parse_read_small_body(&reply.buf[HDR_LEN..]);
    assert_eq!(parsed_empty.total_size, 0);
    assert!(parsed_empty.data.is_empty());

    // 4. Truncated large file (`total_size > max_bytes`) reports full `total_size` and exact prefix.
    let req_trunc = build_read_small_body(1, &["sub", "big.bin"], 256);
    sess.handle(&exports, TREAD_SMALL, &req_trunc.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let parsed_trunc = parse_read_small_body(&reply.buf[HDR_LEN..]);
    assert_eq!(parsed_trunc.total_size, big_payload.len() as u64);
    assert_eq!(parsed_trunc.data.len(), 256);
    assert_eq!(parsed_trunc.data, &big_payload[..256]);

    // 5. `max_bytes` clamped to `msize - 64` so reply never exceeds negotiated `msize`.
    sess.msize = 4096;
    let req_clamp = build_read_small_body(1, &["sub", "big.bin"], u32::MAX);
    sess.handle(&exports, TREAD_SMALL, &req_clamp.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let parsed_clamp = parse_read_small_body(&reply.buf[HDR_LEN..]);
    assert_eq!(parsed_clamp.total_size, big_payload.len() as u64);
    assert_eq!(parsed_clamp.data.len(), 4096 - RREAD_SMALL_MSIZE_RESERVE);
    assert!(reply.buf.len() <= sess.msize as usize);
    sess.msize = DEFAULT_MSIZE;

    // 6. Error semantics: missing (ENOENT), dir (EISDIR), symlink leaf & intermediate (ELOOP),
    //    non-dir intermediate & dfid (ENOTDIR), traversal & invalid components (EINVAL).
    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(1, &["sub", "nope.txt"], 4096).buf[HDR_LEN..],
            &mut reply
        ),
        Err(ENOENT)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(1, &["sub"], 4096).buf[HDR_LEN..],
            &mut reply
        ),
        Err(EISDIR)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(1, &[], 4096).buf[HDR_LEN..],
            &mut reply
        ),
        Err(EISDIR)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(1, &["sub", "link.txt"], 4096).buf[HDR_LEN..],
            &mut reply
        ),
        Err(ELOOP)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(1, &["symdir", "small.txt"], 4096).buf[HDR_LEN..],
            &mut reply
        ),
        Err(ELOOP)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(1, &["sub", "small.txt", "child"], 4096).buf[HDR_LEN..],
            &mut reply
        ),
        Err(ENOTDIR)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(2, &["child"], 4096).buf[HDR_LEN..],
            &mut reply
        ),
        Err(ENOTDIR)
    );
    for bad_names in [
        vec![".."],
        vec!["sub", "..", "ro", "readme.txt"],
        vec!["."],
        vec![""],
        vec!["sub/small.txt"],
    ] {
        assert_eq!(
            sess.handle(
                &exports,
                TREAD_SMALL,
                &build_read_small_body(1, &bad_names, 4096).buf[HDR_LEN..],
                &mut reply
            ),
            Err(EINVAL),
            "component {bad_names:?} must be rejected with EINVAL"
        );
    }
    let too_many: Vec<&str> = vec!["a"; MAX_READ_SMALL_NWNAME + 1];
    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(1, &too_many, 4096).buf[HDR_LEN..],
            &mut reply
        ),
        Err(EINVAL)
    );

    // 7. PolicyVfs enforcement: RO allowed, Deny -> EACCES, List-only (even 0-byte / max_bytes=0!) -> EACCES.
    sess.handle(
        &exports,
        TREAD_SMALL,
        &build_read_small_body(1, &["ro", "readme.txt"], 4096).buf[HDR_LEN..],
        &mut reply,
    )
    .unwrap();
    assert_eq!(parse_read_small_body(&reply.buf[HDR_LEN..]).data, b"ro-ok");

    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(1, &["secret", "key.txt"], 4096).buf[HDR_LEN..],
            &mut reply
        ),
        Err(EACCES)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(1, &["listonly", "meta.txt"], 4096).buf[HDR_LEN..],
            &mut reply
        ),
        Err(EACCES)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(1, &["listonly", "zero.txt"], 0).buf[HDR_LEN..],
            &mut reply
        ),
        Err(EACCES),
        "0-byte file under List-only policy must still enforce AccessMode::Read -> EACCES"
    );

    // 8. Concurrent shared `vfs.read()` lock: TREAD_SMALL must not block on exclusive lock.
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder_vfs = Arc::clone(&vfs);
    let holder = std::thread::spawn(move || {
        let _rg = holder_vfs.read().unwrap();
        held_tx.send(()).unwrap();
        release_rx.recv().unwrap();
    });
    held_rx.recv().unwrap();
    let mut out_frame = Vec::new();
    let n_conc = sess
        .handle_read_small_into(
            &build_read_small_body(1, &["sub", "small.txt"], 4096).buf[HDR_LEN..],
            42,
            &mut out_frame,
        )
        .unwrap();
    assert_eq!(n_conc, small_payload.len());
    assert_eq!(out_frame[4], TREAD_SMALL + 1);
    assert_eq!(u16::from_le_bytes([out_frame[5], out_frame[6]]), 42);
    assert_eq!(
        u32::from_le_bytes(out_frame[0..4].try_into().unwrap()) as usize,
        out_frame.len()
    );
    assert_eq!(parse_read_small_body(&out_frame[HDR_LEN..]).data, small_payload);
    release_tx.send(()).unwrap();
    holder.join().unwrap();

    // 9. Hot-swap active_vfs to Deny PolicyVfs: TREAD_SMALL immediately returns EACCES.
    let mut mem2 = MemoryVfs::new();
    mem2.mkdir("/work/sub", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem2.write_file("/work/sub/small.txt", b"swapped", WriteFileOptions::default())
        .unwrap();
    let deny_all = PolicyVfs::new(
        Box::new(mem2) as Box<dyn Vfs>,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Deny,
            rules: vec![],
            on_audit: None,
        },
    )
    .unwrap();
    *sess.active_vfs.write().unwrap() = new_shared_vfs(Box::new(deny_all));
    sess.vfs_epoch.fetch_add(1, Ordering::AcqRel);
    assert_eq!(
        sess.handle(
            &exports,
            TREAD_SMALL,
            &build_read_small_body(1, &["sub", "small.txt"], 4096).buf[HDR_LEN..],
            &mut reply
        ),
        Err(EACCES)
    );
}

struct CountingSharedLstatVfs {
    inner: Box<dyn Vfs>,
    lstat_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl Vfs for CountingSharedLstatVfs {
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
    fn read_at_into(&mut self, path: &str, offset: u64, dst: &mut [u8]) -> VfsResult<usize> {
        self.inner.read_at_into(path, offset, dst)
    }
    fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> VfsResult<usize> {
        self.inner.write_at(path, offset, data)
    }
    fn mkdir(&mut self, path: &str, opts: MkdirOptions) -> VfsResult<()> {
        self.inner.mkdir(path, opts)
    }
    fn readdir(&mut self, path: &str) -> VfsResult<Vec<VfsDirent>> {
        self.inner.readdir(path)
    }
    fn rmdir(&mut self, path: &str, recursive: bool) -> VfsResult<()> {
        self.inner.rmdir(path, recursive)
    }
    fn stat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.inner.stat(path)
    }
    fn lstat(&mut self, path: &str) -> VfsResult<VfsStat> {
        self.lstat_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.lstat(path)
    }
    fn lstat_shared(&self, path: &str) -> VfsResult<Option<VfsStat>> {
        self.lstat_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.lstat_shared(path)
    }
    fn readdir_shared(&self, path: &str) -> VfsResult<Option<Vec<VfsDirent>>> {
        self.inner.readdir_shared(path)
    }
    fn read_at_into_shared(
        &self,
        path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> VfsResult<Option<usize>> {
        self.inner.read_at_into_shared(path, offset, dst)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.inner.exists(path)
    }
    fn unlink(&mut self, path: &str) -> VfsResult<()> {
        self.inner.unlink(path)
    }
    fn rm(&mut self, path: &str, opts: nanocell_vfs::RmOptions) -> VfsResult<()> {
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
}

#[test]
fn p9_readdir_plus_warm_attr_cache_eliminates_redundant_stats_and_preserves_policy() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work/tree", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    for i in 0..25 {
        let body = format!("payload-{i:02}-data");
        mem.write_file(
            &format!("/work/tree/f_{i:02}.txt"),
            body.as_bytes(),
            WriteFileOptions::default(),
        )
        .unwrap();
    }
    mem.write_file("/work/tree/secret.txt", b"denied", WriteFileOptions::default())
        .unwrap();

    let policy = PolicyVfs::new(
        Box::new(mem) as Box<dyn Vfs>,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Rw,
            rules: vec![FsPolicyRule {
                prefix: "/work/tree/secret.txt".to_string(),
                access: FsAccessLevel::Deny,
            }],
            on_audit: None,
        },
    )
    .unwrap();

    let lstat_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = CountingSharedLstatVfs {
        inner: Box::new(policy),
        lstat_calls: Arc::clone(&lstat_calls),
    };
    let vfs: SharedVfs = new_shared_vfs(Box::new(counting));
    let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
    let mut reply = Writer::new(4096);

    // Walk to /work/tree on fid=2.
    let mut walk_tree = Writer::new(32);
    walk_tree.u32(1);
    walk_tree.u32(2);
    walk_tree.u16(1);
    walk_tree.str("tree");
    sess.handle(&exports, TWALK, &walk_tree.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // TREADDIR on fid=2 prefetches all allowed children under ONE shared read lock.
    lstat_calls.store(0, Ordering::Relaxed);
    let mut rd = Writer::new(32);
    rd.u32(2);
    rd.u64(0);
    rd.u32(65_536);
    sess.handle(&exports, TREADDIR, &rd.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let full_names = parse_readdir_names(&reply.buf[HDR_LEN..]);
    assert!(full_names.iter().any(|n| n == "."));
    assert!(full_names.iter().any(|n| n == ".."));
    assert!(full_names.iter().any(|n| n == "f_00.txt"));
    assert!(full_names.iter().any(|n| n == "f_24.txt"));

    // Verify small-buffer paginated TREADDIR from pre-encoded wire snapshot yields identical names!
    let mut paged_names = Vec::new();
    let mut next_off = 0u64;
    loop {
        let mut prd = Writer::new(32);
        prd.u32(2);
        prd.u64(next_off);
        prd.u32(96); // force many small pages
        sess.handle(&exports, TREADDIR, &prd.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut r = Reader::new(&reply.buf[HDR_LEN..]);
        let count = r.u32().unwrap() as usize;
        if count == 0 {
            break;
        }
        let data = r.bytes(count).unwrap();
        let mut dr = Reader::new(data);
        while dr.p < dr.buf.len() {
            let _qt = dr.u8().unwrap();
            let _ver = dr.u32().unwrap();
            let _qp = dr.u64().unwrap();
            next_off = dr.u64().unwrap();
            let _dt = dr.u8().unwrap();
            paged_names.push(dr.str().unwrap().to_string());
        }
    }
    assert_eq!(paged_names, full_names);

    // Now reset lstat counter and perform TWALK + TGETATTR + TCLUNK on all 25 allowed files:
    // ReaddirPlus warm cache must serve ALL 25 TWALKs and ALL 25 TGETATTRs with 0 VFS lstats!
    lstat_calls.store(0, Ordering::Relaxed);
    for i in 0..25 {
        let name = format!("f_{i:02}.txt");
        let mut wk = Writer::new(32);
        wk.u32(2);
        wk.u32(10);
        wk.u16(1);
        wk.str(&name);
        sess.handle(&exports, TWALK, &wk.buf[HDR_LEN..], &mut reply)
            .unwrap();

        let mut ga = Writer::new(16);
        ga.u32(10);
        ga.u64(P9_STATS_BASIC);
        sess.handle(&exports, TGETATTR, &ga.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let mut gr = Reader::new(&reply.buf[HDR_LEN..]);
        let _valid = gr.u64().unwrap();
        let _qt = gr.u8().unwrap();
        let _qv = gr.u32().unwrap();
        let _qp = gr.u64().unwrap();
        let _mode = gr.u32().unwrap();
        let _uid = gr.u32().unwrap();
        let _gid = gr.u32().unwrap();
        let _nlink = gr.u64().unwrap();
        let _rdev = gr.u64().unwrap();
        let size = gr.u64().unwrap();
        assert_eq!(size, format!("payload-{i:02}-data").len() as u64);

        let mut cl = Writer::new(16);
        cl.u32(10);
        sess.handle(&exports, TCLUNK, &cl.buf[HDR_LEN..], &mut reply)
            .unwrap();
    }
    assert_eq!(
        lstat_calls.load(Ordering::Relaxed),
        0,
        "TWALK+TGETATTR for all 25 prefetched children must perform 0 redundant VFS lstats"
    );

    // PolicyVfs Deny child (`secret.txt`) was NOT cached and MUST still return EACCES!
    let mut wk_deny = Writer::new(32);
    wk_deny.u32(2);
    wk_deny.u32(11);
    wk_deny.u16(1);
    wk_deny.str("secret.txt");
    assert_eq!(
        sess.handle(&exports, TWALK, &wk_deny.buf[HDR_LEN..], &mut reply),
        Err(EACCES)
    );

    // Second TGETATTR on the same fid must hit live VFS (single-shot consumption), and
    // local mutation (TSETATTR) immediately invalidates cached attrs.
    let mut wk0 = Writer::new(32);
    wk0.u32(2);
    wk0.u32(12);
    wk0.u16(1);
    wk0.str("f_00.txt");
    sess.handle(&exports, TWALK, &wk0.buf[HDR_LEN..], &mut reply)
        .unwrap();

    lstat_calls.store(0, Ordering::Relaxed);
    let mut ga1 = Writer::new(16);
    ga1.u32(12);
    ga1.u64(P9_STATS_BASIC);
    sess.handle(&exports, TGETATTR, &ga1.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert_eq!(lstat_calls.load(Ordering::Relaxed), 0);

    // Second TGETATTR on fid=12 goes to live VFS.
    sess.handle(&exports, TGETATTR, &ga1.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert_eq!(lstat_calls.load(Ordering::Relaxed), 1);

    // TSETATTR truncating f_00.txt to 4 bytes bumps local_mutation_gen so a fresh TWALK+TGETATTR
    // immediately sees size == 4 (never stale size == 15!).
    let mut sa = Writer::new(64);
    sa.u32(12);
    sa.u32(P9_SETATTR_SIZE);
    sa.u32(0);
    sa.u32(0);
    sa.u32(0);
    sa.u64(4);
    sa.u64(0);
    sa.u64(0);
    sa.u64(0);
    sa.u64(0);
    sess.handle(&exports, TSETATTR, &sa.buf[HDR_LEN..], &mut reply)
        .unwrap();

    let mut wk_fresh = Writer::new(32);
    wk_fresh.u32(2);
    wk_fresh.u32(13);
    wk_fresh.u16(1);
    wk_fresh.str("f_00.txt");
    sess.handle(&exports, TWALK, &wk_fresh.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut ga_fresh = Writer::new(16);
    ga_fresh.u32(13);
    ga_fresh.u64(P9_STATS_BASIC);
    sess.handle(&exports, TGETATTR, &ga_fresh.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut gr = Reader::new(&reply.buf[HDR_LEN..]);
    let _valid = gr.u64().unwrap();
    let _qt = gr.u8().unwrap();
    let _qv = gr.u32().unwrap();
    let _qp = gr.u64().unwrap();
    let _mode = gr.u32().unwrap();
    let _uid = gr.u32().unwrap();
    let _gid = gr.u32().unwrap();
    let _nlink = gr.u64().unwrap();
    let _rdev = gr.u64().unwrap();
    assert_eq!(gr.u64().unwrap(), 4);
}

#[test]
fn bench_200_small_files_read_small_1rtt_vs_standard_5rtt_and_500_readdir_plus() {
    const NUM_DIRS: usize = 10;
    const FILES_PER_DIR: usize = 20;
    const TOTAL_FILES: usize = NUM_DIRS * FILES_PER_DIR; // 200 small files

    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let mut expected_paths: Vec<(String, String, Vec<u8>)> = Vec::with_capacity(TOTAL_FILES);
    let mut total_bytes: u64 = 0;
    for d in 0..NUM_DIRS {
        let dname = format!("dir_{d:02}");
        mem.mkdir(
            &format!("/work/{dname}"),
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        for f in 0..FILES_PER_DIR {
            let fname = format!("file_{f:02}.txt");
            let payload = format!(
                "dir={d:02} file={f:02} payload=nanocell_9p_compound_small_read_bench_{:0>96}\n",
                d * 100 + f
            )
            .into_bytes();
            total_bytes += payload.len() as u64;
            mem.write_file(
                &format!("/work/{dname}/{fname}"),
                &payload,
                WriteFileOptions::default(),
            )
            .unwrap();
            expected_paths.push((dname.clone(), fname, payload));
        }
    }

    let policy = PolicyVfs::new(
        Box::new(mem) as Box<dyn Vfs>,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Rw,
            rules: vec![FsPolicyRule {
                prefix: "/work/forbidden".to_string(),
                access: FsAccessLevel::Deny,
            }],
            on_audit: None,
        },
    )
    .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(policy));
    let vsock = VsockHost::new(Arc::new(|| {}));
    let server = VfsP9Server::attach(&vsock, Arc::clone(&vfs));
    server.set_profiling(true);
    let export_name = server.prepare_export("/work").unwrap();
    let mut handler = server.create_inline_handler().unwrap();

    let mut out = Vec::with_capacity(8192);
    let send_frame =
        |handler: &mut Box<dyn InlineVsockHandler>, mtype: u8, tag: u16, body: &[u8], out: &mut Vec<u8>| {
            out.clear();
            let mut frame = Writer::new(HDR_LEN + body.len());
            frame.bytes(body);
            let wire = frame.finish_in_place(mtype, tag);
            assert!(matches!(handler.on_data(wire, out), InlineAction::Continue));
            assert_eq!(out[4], mtype + 1, "expected reply {} got {}", mtype + 1, out[4]);
        };

    // Handshake: TVERSION + TATTACH root fid=1.
    let mut ver = Writer::new(32);
    ver.u32(DEFAULT_MSIZE);
    ver.str(P9_VERSION);
    send_frame(&mut handler, TVERSION, 1, &ver.buf[HDR_LEN..], &mut out);

    let mut att = Writer::new(64);
    att.u32(1);
    att.u32(u32::MAX);
    att.str("root");
    att.str(&export_name);
    send_frame(&mut handler, TATTACH, 2, &att.buf[HDR_LEN..], &mut out);

    // Pre-build framed requests for both benchmarks so timing measures pure 9P RPC dispatch.
    let mut std_frames: Vec<Vec<u8>> = Vec::with_capacity(TOTAL_FILES * 5);
    let mut small_frames: Vec<Vec<u8>> = Vec::with_capacity(TOTAL_FILES);
    let mut tag = 10u16;
    for (dname, fname, _) in &expected_paths {
        let tmp_fid = 2u32;

        let mut wk = Writer::new(48);
        wk.u32(1);
        wk.u32(tmp_fid);
        wk.u16(2);
        wk.str(dname);
        wk.str(fname);
        std_frames.push(wk.finish_in_place(TWALK, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut op = Writer::new(16);
        op.u32(tmp_fid);
        op.u32(0); // O_RDONLY
        std_frames.push(op.finish_in_place(TLOPEN, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut ga = Writer::new(24);
        ga.u32(tmp_fid);
        ga.u64(P9_STATS_BASIC);
        std_frames.push(ga.finish_in_place(TGETATTR, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut rd = Writer::new(32);
        rd.u32(tmp_fid);
        rd.u64(0);
        rd.u32(4096);
        std_frames.push(rd.finish_in_place(TREAD, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut cl = Writer::new(16);
        cl.u32(tmp_fid);
        std_frames.push(cl.finish_in_place(TCLUNK, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut rs = build_read_small_body(1, &[dname.as_str(), fname.as_str()], 4096);
        small_frames.push(rs.finish_in_place(TREAD_SMALL, tag).to_vec());
        tag = tag.wrapping_add(1);
    }

    // Verify byte-exact content of all 200 files on BOTH paths + profile RPC counts.
    server.reset_profile();
    let mut std_bytes = 0usize;
    for (idx, chunk) in std_frames.as_chunks::<5>().0.iter().enumerate() {
        for (step, frame) in chunk.iter().enumerate() {
            out.clear();
            assert!(matches!(handler.on_data(frame, &mut out), InlineAction::Continue));
            assert_eq!(out[4], frame[4] + 1);
            if step == 3 {
                let count =
                    u32::from_le_bytes(out[HDR_LEN..HDR_LEN + 4].try_into().unwrap()) as usize;
                assert_eq!(&out[HDR_LEN + 4..HDR_LEN + 4 + count], expected_paths[idx].2.as_slice());
                std_bytes += count;
            }
        }
    }
    let std_prof = server.profile_snapshot();
    assert_eq!(std_bytes as u64, total_bytes);
    assert_eq!(std_prof.total_rpcs, (TOTAL_FILES * 5) as u64);
    assert_eq!(std_prof.walk_count, TOTAL_FILES as u64);
    assert_eq!(std_prof.lopen_count, TOTAL_FILES as u64);
    assert_eq!(std_prof.getattr_count, TOTAL_FILES as u64);
    assert_eq!(std_prof.read_count, TOTAL_FILES as u64);
    assert_eq!(std_prof.clunk_count, TOTAL_FILES as u64);

    server.reset_profile();
    let mut small_bytes = 0usize;
    for (idx, frame) in small_frames.iter().enumerate() {
        out.clear();
        assert!(matches!(handler.on_data(frame, &mut out), InlineAction::Continue));
        assert_eq!(out[4], TREAD_SMALL + 1);
        let parsed = parse_read_small_body(&out[HDR_LEN..]);
        assert_eq!(parsed.data, expected_paths[idx].2);
        small_bytes += parsed.data.len();
    }
    let small_prof = server.profile_snapshot();
    assert_eq!(small_bytes as u64, total_bytes);
    assert_eq!(small_prof.total_rpcs, TOTAL_FILES as u64);
    assert_eq!(small_prof.read_small_count, TOTAL_FILES as u64);
    assert_eq!(small_prof.read_small_bytes, total_bytes);
    assert_eq!(small_prof.clunk_count, 0);

    // Timed comparison (10 rounds each, profiling disabled to measure pure hot-path speed).
    server.set_profiling(false);
    const ROUNDS: usize = 10;
    let t_std = Instant::now();
    for _ in 0..ROUNDS {
        for frame in &std_frames {
            out.clear();
            let _ = handler.on_data(frame, &mut out);
        }
    }
    let std_us = t_std.elapsed().as_secs_f64() * 1e6 / ROUNDS as f64;

    let t_small = Instant::now();
    for _ in 0..ROUNDS {
        for frame in &small_frames {
            out.clear();
            let _ = handler.on_data(frame, &mut out);
        }
    }
    let small_us = t_small.elapsed().as_secs_f64() * 1e6 / ROUNDS as f64;
    let speedup = std_us / small_us.max(1e-6);
    let rpc_reduction = std_prof.total_rpcs as f64 / small_prof.total_rpcs as f64;
    println!(
        "[fs9p 200-small-files bench] 5-RTT standard={} RPCs ({std_us:.1} us) vs 1-RTT P9_TREAD_SMALL={} RPCs ({small_us:.1} us) => {rpc_reduction:.1}x fewer RPCs, {speedup:.2}x host speedup",
        std_prof.total_rpcs, small_prof.total_rpcs
    );
    assert!(
        small_us < std_us,
        "1-RTT P9_TREAD_SMALL ({small_us:.1} us) should beat 5-RTT standard 9P ({std_us:.1} us)"
    );

    // 500-file tree `find` / `ls -laR` ReaddirPlus verification.
    let mut mem500 = MemoryVfs::new();
    mem500
        .mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    for d in 0..20 {
        mem500
            .mkdir(
                &format!("/work/d{d:02}"),
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        for f in 0..25 {
            mem500
                .write_file(
                    &format!("/work/d{d:02}/f{f:02}.txt"),
                    b"entry-content",
                    WriteFileOptions::default(),
                )
                .unwrap();
        }
    }
    let lstat_500 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let vfs500: SharedVfs = new_shared_vfs(Box::new(CountingSharedLstatVfs {
        inner: Box::new(mem500),
        lstat_calls: Arc::clone(&lstat_500),
    }));
    let (mut sess500, exp500) = make_test_session(vfs500, "/work");
    let mut rep = Writer::new(8192);
    lstat_500.store(0, Ordering::Relaxed);
    let t_find = Instant::now();
    let mut rd_root = Writer::new(32);
    rd_root.u32(1);
    rd_root.u64(0);
    rd_root.u32(65_536);
    sess500
        .handle(&exp500, TREADDIR, &rd_root.buf[HDR_LEN..], &mut rep)
        .unwrap();
    let mut seen_files = 0usize;
    for d in 0..20 {
        let dfid = 2u32;
        let mut wk_d = Writer::new(32);
        wk_d.u32(1);
        wk_d.u32(dfid);
        wk_d.u16(1);
        wk_d.str(&format!("d{d:02}"));
        sess500
            .handle(&exp500, TWALK, &wk_d.buf[HDR_LEN..], &mut rep)
            .unwrap();
        let mut rd_d = Writer::new(32);
        rd_d.u32(dfid);
        rd_d.u64(0);
        rd_d.u32(65_536);
        sess500
            .handle(&exp500, TREADDIR, &rd_d.buf[HDR_LEN..], &mut rep)
            .unwrap();
        let names = parse_readdir_names(&rep.buf[HDR_LEN..]);
        for name in names.into_iter().filter(|n| n != "." && n != "..") {
            let mut wk_f = Writer::new(32);
            wk_f.u32(dfid);
            wk_f.u32(3);
            wk_f.u16(1);
            wk_f.str(&name);
            sess500
                .handle(&exp500, TWALK, &wk_f.buf[HDR_LEN..], &mut rep)
                .unwrap();
            let mut ga_f = Writer::new(16);
            ga_f.u32(3);
            ga_f.u64(P9_STATS_BASIC);
            sess500
                .handle(&exp500, TGETATTR, &ga_f.buf[HDR_LEN..], &mut rep)
                .unwrap();
            let mut cl_f = Writer::new(16);
            cl_f.u32(3);
            sess500
                .handle(&exp500, TCLUNK, &cl_f.buf[HDR_LEN..], &mut rep)
                .unwrap();
            seen_files += 1;
        }
        let mut cl_d = Writer::new(16);
        cl_d.u32(dfid);
        sess500
            .handle(&exp500, TCLUNK, &cl_d.buf[HDR_LEN..], &mut rep)
            .unwrap();
    }
    let find_us = t_find.elapsed().as_secs_f64() * 1e6;
    let total_lstats = lstat_500.load(Ordering::Relaxed);
    assert_eq!(seen_files, 500);
    // Without ReaddirPlus: 20 dir walks + 20*(self+parent) + 500 TWALK + 500 TGETATTR = 1061+ lstats.
    // With ReaddirPlus: 1 root + 20 dirs + 20*(self+parent) + 500 batched child prefetches = 561 lstats!
    assert!(
        total_lstats <= 570,
        "expected <= 570 lstats for 500-file ReaddirPlus traversal (vs >1050 uncached), got {total_lstats}"
    );
    println!(
        "[fs9p 500-file find/ls ReaddirPlus] files={seen_files} total_lstats={total_lstats} (vs ~1061 uncached, -47%) elapsed={find_us:.1} us"
    );
}

struct ParsedWriteSmall {
    written: u32,
    total_size: u64,
    mode: u32,
    mtime_sec: u64,
    mtime_nsec: u64,
    qid_type: u8,
    qid_version: u32,
    qid_path: u64,
}

fn build_write_small_body(
    dfid: u32,
    names: &[&str],
    flags: u32,
    mode: u32,
    data: &[u8],
) -> Writer {
    let mut w = Writer::new(64 + data.len());
    w.u32(dfid);
    w.u16(names.len() as u16);
    for name in names {
        w.str(name);
    }
    w.u32(flags);
    w.u32(mode);
    w.u32(data.len() as u32);
    w.bytes(data);
    w
}

fn parse_write_small_body(body: &[u8]) -> ParsedWriteSmall {
    assert_eq!(body.len(), 45, "RWRITE_SMALL body must be fixed 45 bytes");
    let mut r = Reader::new(body);
    ParsedWriteSmall {
        written: r.u32().unwrap(),
        total_size: r.u64().unwrap(),
        mode: r.u32().unwrap(),
        mtime_sec: r.u64().unwrap(),
        mtime_nsec: r.u64().unwrap(),
        qid_type: r.u8().unwrap(),
        qid_version: r.u32().unwrap(),
        qid_path: r.u64().unwrap(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedReaddirPlusEntry {
    qid_type: u8,
    qid_version: u32,
    qid_path: u64,
    offset: u64,
    dtype: u8,
    mode: u32,
    size: u64,
    mtime_sec: u64,
    mtime_nsec: u64,
    nlink: u32,
    name: String,
}

fn parse_readdirplus_entries(body: &[u8]) -> Vec<ParsedReaddirPlusEntry> {
    let mut r = Reader::new(body);
    let count = r.u32().unwrap() as usize;
    let data = r.bytes(count).unwrap();
    let mut dr = Reader::new(data);
    let mut out = Vec::new();
    while dr.p < dr.buf.len() {
        let start = dr.p;
        let qid_type = dr.u8().unwrap();
        let qid_version = dr.u32().unwrap();
        let qid_path = dr.u64().unwrap();
        let offset = dr.u64().unwrap();
        let dtype = dr.u8().unwrap();
        let mode = dr.u32().unwrap();
        let size = dr.u64().unwrap();
        let mtime_sec = dr.u64().unwrap();
        let mtime_nsec = dr.u64().unwrap();
        let nlink = dr.u32().unwrap();
        let name = dr.str().unwrap().to_string();
        assert_eq!(dr.p - start, 56 + name.len());
        out.push(ParsedReaddirPlusEntry {
            qid_type,
            qid_version,
            qid_path,
            offset,
            dtype,
            mode,
            size,
            mtime_sec,
            mtime_nsec,
            nlink,
            name,
        });
    }
    out
}

fn build_clunk_batch_body(fids: &[u32]) -> Writer {
    let mut w = Writer::new(16 + fids.len() * 4);
    w.u16(fids.len() as u16);
    for &fid in fids {
        w.u32(fid);
    }
    w
}

#[test]
fn p9_write_small_correctness_policy_symlink_flags_and_invalidation() {
    let mut mem = MemoryVfs::new();
    for dir in [
        "/work",
        "/work/sub",
        "/work/ro",
        "/work/secret",
        "/work/listonly",
    ] {
        mem.mkdir(dir, MkdirOptions { recursive: true, mode: None })
            .unwrap();
    }
    mem.write_file(
        "/work/ro/existing.txt",
        b"readonly-data",
        WriteFileOptions::default(),
    )
    .unwrap();
    mem.write_file("/work/ro/empty.txt", b"", WriteFileOptions::default())
        .unwrap();
    mem.write_file("/work/secret/k.txt", b"secret", WriteFileOptions::default())
        .unwrap();
    mem.write_file(
        "/work/listonly/meta.txt",
        b"list",
        WriteFileOptions::default(),
    )
    .unwrap();
    mem.symlink("/work/ro/existing.txt", "/work/sub/link.txt")
        .unwrap();
    mem.symlink("/work/sub", "/work/symdir").unwrap();

    let policy = PolicyVfs::new(
        Box::new(mem) as Box<dyn Vfs>,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Rw,
            rules: vec![
                FsPolicyRule {
                    prefix: "/work/ro".to_string(),
                    access: FsAccessLevel::Ro,
                },
                FsPolicyRule {
                    prefix: "/work/secret".to_string(),
                    access: FsAccessLevel::Deny,
                },
                FsPolicyRule {
                    prefix: "/work/listonly".to_string(),
                    access: FsAccessLevel::List,
                },
            ],
            on_audit: None,
        },
    )
    .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(policy));
    let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
    let mut reply = Writer::new(4096);

    // Warm dir cache for /work/sub before TWRITE_SMALL so we can prove atomic invalidation.
    let mut wk_sub = Writer::new(32);
    wk_sub.u32(1);
    wk_sub.u32(2);
    wk_sub.u16(1);
    wk_sub.str("sub");
    sess.handle(&exports, TWALK, &wk_sub.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let mut rd_sub = Writer::new(32);
    rd_sub.u32(2);
    rd_sub.u64(0);
    rd_sub.u32(4096);
    sess.handle(&exports, TREADDIR, &rd_sub.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let fids_before = sess.fids.len();
    let gen_before = sess.local_mutation_gen;

    // 1. Missing without O_CREAT -> ENOENT.
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(1, &["sub", "new.txt"], O_TRUNC, 0o640, b"hi").buf
                [HDR_LEN..],
            &mut reply,
        ),
        Err(ENOENT)
    );

    // 2. Create + write with O_CREAT | O_TRUNC | O_EXCL, mode 0o640.
    let payload1 = b"hello-compound-write";
    sess.handle(
        &exports,
        TWRITE_SMALL,
        &build_write_small_body(
            1,
            &["sub", "new.txt"],
            O_CREAT | O_TRUNC | O_EXCL,
            0o640,
            payload1,
        )
        .buf[HDR_LEN..],
        &mut reply,
    )
    .unwrap();
    let r1 = parse_write_small_body(&reply.buf[HDR_LEN..]);
    assert_eq!(r1.written, payload1.len() as u32);
    assert_eq!(r1.total_size, payload1.len() as u64);
    assert_eq!(r1.mode, S_IFREG | 0o640);
    assert_eq!(r1.qid_type, QTFILE);
    assert_ne!(r1.qid_version, 0);
    assert_ne!(r1.qid_path, 0);
    assert!(r1.mtime_sec > 0);
    assert!(r1.mtime_nsec < 1_000_000_000);
    assert_eq!(sess.fids.len(), fids_before, "TWRITE_SMALL must not mutate fid table");
    assert!(sess.local_mutation_gen > gen_before);
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/sub/new.txt").unwrap(),
        payload1
    );

    // Directory cache for /work/sub was invalidated so TREADDIR immediately sees new.txt.
    sess.handle(&exports, TREADDIR, &rd_sub.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert!(parse_readdir_names(&reply.buf[HDR_LEN..]).iter().any(|n| n == "new.txt"));

    // 3. O_EXCL on existing file -> EEXIST (data untouched).
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(
                1,
                &["sub", "new.txt"],
                O_CREAT | O_EXCL,
                0o600,
                b"nope",
            )
            .buf[HDR_LEN..],
            &mut reply,
        ),
        Err(EEXIST)
    );
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/sub/new.txt").unwrap(),
        payload1
    );

    // 4. Overwrite without O_TRUNC keeps tail and preserves existing mode 0o640.
    sess.handle(
        &exports,
        TWRITE_SMALL,
        &build_write_small_body(1, &["sub", "new.txt"], O_CREAT, 0o777, b"HELLO").buf
            [HDR_LEN..],
        &mut reply,
    )
    .unwrap();
    let r2 = parse_write_small_body(&reply.buf[HDR_LEN..]);
    assert_eq!(r2.written, 5);
    assert_eq!(r2.total_size, payload1.len() as u64);
    assert_eq!(r2.mode, S_IFREG | 0o640);
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/sub/new.txt").unwrap(),
        b"HELLO-compound-write"
    );

    // 5. O_TRUNC shrinks file and preserves existing mode.
    sess.handle(
        &exports,
        TWRITE_SMALL,
        &build_write_small_body(1, &["sub", "new.txt"], O_CREAT | O_TRUNC, 0o777, b"short")
            .buf[HDR_LEN..],
        &mut reply,
    )
    .unwrap();
    let r3 = parse_write_small_body(&reply.buf[HDR_LEN..]);
    assert_eq!(r3.written, 5);
    assert_eq!(r3.total_size, 5);
    assert_eq!(r3.mode, S_IFREG | 0o640);
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/sub/new.txt").unwrap(),
        b"short"
    );

    // 6. O_APPEND appends to end.
    sess.handle(
        &exports,
        TWRITE_SMALL,
        &build_write_small_body(1, &["sub", "new.txt"], O_APPEND, 0o644, b"+tail").buf
            [HDR_LEN..],
        &mut reply,
    )
    .unwrap();
    let r4 = parse_write_small_body(&reply.buf[HDR_LEN..]);
    assert_eq!(r4.written, 5);
    assert_eq!(r4.total_size, 10);
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/sub/new.txt").unwrap(),
        b"short+tail"
    );

    // 7. nwname == 0 writes directly to a regular file fid (and rejects dir fid with EISDIR).
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(2, &[], O_TRUNC, 0o644, b"x").buf[HDR_LEN..],
            &mut reply,
        ),
        Err(EISDIR)
    );
    let mut wk_file = Writer::new(32);
    wk_file.u32(2);
    wk_file.u32(3);
    wk_file.u16(1);
    wk_file.str("new.txt");
    sess.handle(&exports, TWALK, &wk_file.buf[HDR_LEN..], &mut reply)
        .unwrap();
    sess.handle(
        &exports,
        TWRITE_SMALL,
        &build_write_small_body(3, &[], O_TRUNC, 0o644, b"direct-fid").buf[HDR_LEN..],
        &mut reply,
    )
    .unwrap();
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/sub/new.txt").unwrap(),
        b"direct-fid"
    );

    // 8. Symlink ELOOP (leaf and intermediate), EISDIR, ENOTDIR, invalid names, nwname > 64.
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(1, &["sub", "link.txt"], O_CREAT | O_TRUNC, 0o644, b"x")
                .buf[HDR_LEN..],
            &mut reply,
        ),
        Err(ELOOP)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(1, &["symdir", "escape.txt"], O_CREAT, 0o644, b"x").buf
                [HDR_LEN..],
            &mut reply,
        ),
        Err(ELOOP)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(1, &["sub"], O_CREAT | O_TRUNC, 0o644, b"x").buf[HDR_LEN..],
            &mut reply,
        ),
        Err(EISDIR)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(1, &["sub", "new.txt", "child"], O_CREAT, 0o644, b"x").buf
                [HDR_LEN..],
            &mut reply,
        ),
        Err(ENOTDIR)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(3, &["child"], O_CREAT, 0o644, b"x").buf[HDR_LEN..],
            &mut reply,
        ),
        Err(ENOTDIR)
    );
    let long_name = "a".repeat(256);
    for bad in [
        vec![""],
        vec!["."],
        vec![".."],
        vec!["sub", "..", "x"],
        vec!["a/b"],
        vec!["a\0b"],
        vec![long_name.as_str()],
    ] {
        assert_eq!(
            sess.handle(
                &exports,
                TWRITE_SMALL,
                &build_write_small_body(1, &bad, O_CREAT, 0o644, b"x").buf[HDR_LEN..],
                &mut reply,
            ),
            Err(EINVAL),
            "invalid path {bad:?} must be rejected with EINVAL"
        );
    }
    let too_deep = vec!["a"; MAX_WRITE_SMALL_NWNAME + 1];
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(1, &too_deep, O_CREAT, 0o644, b"x").buf[HDR_LEN..],
            &mut reply,
        ),
        Err(EINVAL)
    );

    // 9. Strict PolicyVfs enforcement: Ro -> EROFS (including 0-byte write!), Deny -> EACCES, List -> EACCES/EROFS.
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(1, &["ro", "brandnew.txt"], O_CREAT, 0o644, b"x").buf
                [HDR_LEN..],
            &mut reply,
        ),
        Err(EROFS)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(1, &["ro", "existing.txt"], O_TRUNC, 0o644, b"x").buf
                [HDR_LEN..],
            &mut reply,
        ),
        Err(EROFS)
    );
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(1, &["ro", "empty.txt"], O_TRUNC, 0o644, b"").buf
                [HDR_LEN..],
            &mut reply,
        ),
        Err(EROFS),
        "0-byte write on Ro file must still enforce PolicyVfs write permission"
    );
    assert_eq!(
        sess.handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(1, &["secret", "k.txt"], O_TRUNC, 0o644, b"x").buf
                [HDR_LEN..],
            &mut reply,
        ),
        Err(EACCES)
    );
    let list_err = sess
        .handle(
            &exports,
            TWRITE_SMALL,
            &build_write_small_body(1, &["listonly", "meta.txt"], O_TRUNC, 0o644, b"x").buf
                [HDR_LEN..],
            &mut reply,
        )
        .unwrap_err();
    assert!(
        list_err == EACCES || list_err == EROFS,
        "List-only write must fail with EACCES or EROFS, got {list_err}"
    );
}

#[test]
fn p9_readdirplus_inline_metadata_pagination_policy_and_cache_invalidation() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work/dir", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.mkdir(
        "/work/dir/child_dir",
        MkdirOptions {
            recursive: true,
            mode: Some(0o750),
        },
    )
    .unwrap();
    for i in 0..12 {
        let body = format!("content-{i:02}-{}", "x".repeat(i * 3));
        mem.write_file(
            &format!("/work/dir/f_{i:02}.txt"),
            body.as_bytes(),
            WriteFileOptions {
                mode: Some(0o644),
                recursive: false,
            },
        )
        .unwrap();
    }
    mem.symlink("f_00.txt", "/work/dir/sym.txt").unwrap();
    mem.write_file("/work/dir/denied.txt", b"top-secret", WriteFileOptions::default())
        .unwrap();

    let policy = PolicyVfs::new(
        Box::new(mem) as Box<dyn Vfs>,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Rw,
            rules: vec![FsPolicyRule {
                prefix: "/work/dir/denied.txt".to_string(),
                access: FsAccessLevel::Deny,
            }],
            on_audit: None,
        },
    )
    .unwrap();

    let lstat_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let vfs: SharedVfs = new_shared_vfs(Box::new(CountingSharedLstatVfs {
        inner: Box::new(policy),
        lstat_calls: Arc::clone(&lstat_calls),
    }));
    let (mut sess, exports) = make_test_session(Arc::clone(&vfs), "/work");
    let mut reply = Writer::new(8192);

    // Walk to /work/dir on fid=2.
    let mut wk = Writer::new(32);
    wk.u32(1);
    wk.u32(2);
    wk.u16(1);
    wk.str("dir");
    sess.handle(&exports, TWALK, &wk.buf[HDR_LEN..], &mut reply)
        .unwrap();

    // Full TREADDIRPLUS.
    let mut rdp = Writer::new(32);
    rdp.u32(2);
    rdp.u64(0);
    rdp.u32(65_536);
    sess.handle(&exports, TREADDIRPLUS, &rdp.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let entries = parse_readdirplus_entries(&reply.buf[HDR_LEN..]);

    // Denied child MUST be strictly omitted.
    assert!(
        entries.iter().all(|e| e.name != "denied.txt"),
        "PolicyVfs Deny child must never appear in RREADDIRPLUS"
    );
    // Expected: "." + ".." + "child_dir" + 12 files + "sym.txt" = 16 entries.
    assert_eq!(entries.len(), 16);
    assert_eq!(entries[0].name, ".");
    assert_eq!(entries[0].dtype, DT_DIR);
    assert_eq!(entries[0].mode & S_IFDIR, S_IFDIR);
    assert_eq!(entries[1].name, "..");
    assert_eq!(entries[1].dtype, DT_DIR);

    let child_dir = entries.iter().find(|e| e.name == "child_dir").unwrap();
    assert_eq!(child_dir.dtype, DT_DIR);
    assert_eq!(child_dir.qid_type, QTDIR);
    assert_eq!(child_dir.mode, S_IFDIR | 0o750);

    let sym = entries.iter().find(|e| e.name == "sym.txt").unwrap();
    assert_eq!(sym.dtype, DT_LNK);
    assert_eq!(sym.qid_type, QTSYMLINK);
    assert_eq!(sym.mode & S_IFLNK, S_IFLNK);

    let f05 = entries.iter().find(|e| e.name == "f_05.txt").unwrap();
    assert_eq!(f05.dtype, DT_REG);
    assert_eq!(f05.qid_type, QTFILE);
    assert_eq!(f05.mode, S_IFREG | 0o644);
    assert_eq!(f05.size, ("content-05-".len() + 15) as u64);
    assert!(f05.nlink >= 1);
    assert_ne!(f05.qid_version, 0);

    // Verify small-buffer pagination reuses cached plus_wire with ZERO extra VFS lstats!
    lstat_calls.store(0, Ordering::Relaxed);
    let mut paged = Vec::new();
    let mut next_off = 0u64;
    let mut pages = 0usize;
    loop {
        let mut pr = Writer::new(32);
        pr.u32(2);
        pr.u64(next_off);
        pr.u32(180); // fits ~2-3 entries per page
        sess.handle(&exports, TREADDIRPLUS, &pr.buf[HDR_LEN..], &mut reply)
            .unwrap();
        let chunk = parse_readdirplus_entries(&reply.buf[HDR_LEN..]);
        if chunk.is_empty() {
            break;
        }
        next_off = chunk.last().unwrap().offset;
        paged.extend(chunk);
        pages += 1;
    }
    assert!(pages >= 5, "expected multi-page TREADDIRPLUS, got {pages}");
    assert_eq!(paged, entries);
    // Only the initial offset=0 dir rev-check hit lstat (1 call); all remaining pages were 0-lstat memcpy!
    assert_eq!(
        lstat_calls.load(Ordering::Relaxed),
        1,
        "paginated TREADDIRPLUS from cached plus_wire must perform 0 per-child/per-page lstats"
    );

    // Mutate f_05.txt via TWRITE_SMALL -> next TREADDIRPLUS must immediately reflect new size!
    sess.handle(
        &exports,
        TWRITE_SMALL,
        &build_write_small_body(2, &["f_05.txt"], O_CREAT | O_TRUNC, 0o644, b"updated-999")
            .buf[HDR_LEN..],
        &mut reply,
    )
    .unwrap();
    sess.handle(&exports, TREADDIRPLUS, &rdp.buf[HDR_LEN..], &mut reply)
        .unwrap();
    let refreshed = parse_readdirplus_entries(&reply.buf[HDR_LEN..]);
    let f05_after = refreshed.iter().find(|e| e.name == "f_05.txt").unwrap();
    assert_eq!(f05_after.size, b"updated-999".len() as u64);
}

#[test]
fn p9_clunk_batch_roundtrip_invalid_fids_locks_and_limits() {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    for i in 0..8 {
        mem.write_file(
            &format!("/work/f{i}.txt"),
            b"abc",
            WriteFileOptions::default(),
        )
        .unwrap();
    }
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let (mut sess, exports) = make_test_session(vfs, "/work");
    let mut reply = Writer::new(4096);

    // Walk 8 files onto fids 10..18 and acquire a byte-range lock on fid=10.
    for i in 0..8u32 {
        let mut wk = Writer::new(32);
        wk.u32(1);
        wk.u32(10 + i);
        wk.u16(1);
        wk.str(&format!("f{i}.txt"));
        sess.handle(&exports, TWALK, &wk.buf[HDR_LEN..], &mut reply)
            .unwrap();
    }
    let mut lk = Writer::new(64);
    lk.u32(10);
    lk.u8(P9_LOCK_TYPE_WRLCK);
    lk.u32(0);
    lk.u64(0);
    lk.u64(0);
    lk.u32(100);
    lk.str("guest");
    sess.handle(&exports, TLOCK, &lk.buf[HDR_LEN..], &mut reply)
        .unwrap();
    assert_eq!(sess.fids.len(), 9);
    assert!(sess.locked_fids.contains(&10));

    // 1. Empty batch -> clunked = 0.
    sess.handle(
        &exports,
        TCLUNK_BATCH,
        &build_clunk_batch_body(&[]).buf[HDR_LEN..],
        &mut reply,
    )
    .unwrap();
    assert_eq!(
        u16::from_le_bytes(reply.buf[HDR_LEN..HDR_LEN + 2].try_into().unwrap()),
        0
    );

    // 2. Mixed valid, duplicate, and unknown fids: clunks all 8 valid fids cleanly in 1 RTT.
    let batch = [10, 9999, 11, 10, 12, 13, 8888, 14, 15, 16, 17, 17];
    sess.handle(
        &exports,
        TCLUNK_BATCH,
        &build_clunk_batch_body(&batch).buf[HDR_LEN..],
        &mut reply,
    )
    .unwrap();
    let clunked = u16::from_le_bytes(reply.buf[HDR_LEN..HDR_LEN + 2].try_into().unwrap());
    assert_eq!(clunked, 8);
    assert_eq!(sess.fids.len(), 1, "only root fid=1 should remain");
    assert!(
        sess.locked_fids.is_empty(),
        "locks held by batch-clunked fids must be released"
    );
    assert!(sess.locks.lock().unwrap().is_empty());

    // 3. nfids > 256 -> EINVAL.
    let too_many: Vec<u32> = (100..100 + (MAX_CLUNK_BATCH_NFIDS as u32) + 1).collect();
    assert_eq!(
        sess.handle(
            &exports,
            TCLUNK_BATCH,
            &build_clunk_batch_body(&too_many).buf[HDR_LEN..],
            &mut reply,
        ),
        Err(EINVAL)
    );

    // 4. Truncated body -> EINVAL without removing fid=1.
    let mut trunc = Writer::new(16);
    trunc.u16(2);
    trunc.u32(1);
    assert_eq!(
        sess.handle(&exports, TCLUNK_BATCH, &trunc.buf[HDR_LEN..], &mut reply),
        Err(EINVAL)
    );
    assert!(sess.fids.contains_key(&1));
}

#[test]
fn bench_small_write_200_and_find_500_cold_ab() {
    // ==================== Part A: small_write_200 (8-RTT standard vs 1-RTT P9_TWRITE_SMALL) ====================
    const NUM_DIRS: usize = 10;
    const FILES_PER_DIR: usize = 20;
    const TOTAL_FILES: usize = NUM_DIRS * FILES_PER_DIR; // 200 files

    let make_write_env = || {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        for d in 0..NUM_DIRS {
            mem.mkdir(
                &format!("/work/dir_{d:02}"),
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        }
        let policy = PolicyVfs::new(
            Box::new(mem) as Box<dyn Vfs>,
            PolicyVfsOptions {
                default_access: FsAccessLevel::Rw,
                rules: vec![FsPolicyRule {
                    prefix: "/work/forbidden".to_string(),
                    access: FsAccessLevel::Deny,
                }],
                on_audit: None,
            },
        )
        .unwrap();
        let vfs: SharedVfs = new_shared_vfs(Box::new(policy));
        let vsock = VsockHost::new(Arc::new(|| {}));
        let server = VfsP9Server::attach(&vsock, Arc::clone(&vfs));
        server.set_profiling(true);
        let export_name = server.prepare_export("/work").unwrap();
        let mut handler = server.create_inline_handler().unwrap();
        let mut out = Vec::with_capacity(4096);
        let mut ver = Writer::new(32);
        ver.u32(DEFAULT_MSIZE);
        ver.str(P9_VERSION);
        assert!(matches!(
            handler.on_data(ver.finish_in_place(TVERSION, 1), &mut out),
            InlineAction::Continue
        ));
        out.clear();
        let mut att = Writer::new(64);
        att.u32(1);
        att.u32(u32::MAX);
        att.str("root");
        att.str(&export_name);
        assert!(matches!(
            handler.on_data(att.finish_in_place(TATTACH, 2), &mut out),
            InlineAction::Continue
        ));
        (vfs, server, handler)
    };

    let items: Vec<(String, String, Vec<u8>)> = (0..NUM_DIRS)
        .flat_map(|d| {
            (0..FILES_PER_DIR).map(move |f| {
                let payload = format!(
                    "dir={d:02} file={f:02} payload=nanocell_9p_compound_small_write_{:0>88}\n",
                    d * 100 + f
                )
                .into_bytes();
                (format!("dir_{d:02}"), format!("file_{f:02}.txt"), payload)
            })
        })
        .collect();
    let total_write_bytes: u64 = items.iter().map(|(_, _, p)| p.len() as u64).sum();

    // Standard Linux v9fs small-file create+write = 8 RTTs/file:
    // (1) TWALK parent dir, (2) TGETATTR parent, (3) TWALK probe leaf (ENOENT or clone),
    // (4) TWALK clone dir for TLCREATE, (5) TLCREATE, (6) TWRITE, (7) TGETATTR file, (8) TCLUNK.
    let mut std_write_frames: Vec<Vec<u8>> = Vec::with_capacity(TOTAL_FILES * 8);
    let mut small_write_frames: Vec<Vec<u8>> = Vec::with_capacity(TOTAL_FILES);
    let mut tag = 10u16;
    for (dname, fname, payload) in &items {
        let mut wk_dir = Writer::new(32);
        wk_dir.u32(1);
        wk_dir.u32(2);
        wk_dir.u16(1);
        wk_dir.str(dname);
        std_write_frames.push(wk_dir.finish_in_place(TWALK, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut ga_dir = Writer::new(24);
        ga_dir.u32(2);
        ga_dir.u64(P9_STATS_BASIC);
        std_write_frames.push(ga_dir.finish_in_place(TGETATTR, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut wk_clone = Writer::new(24);
        wk_clone.u32(2);
        wk_clone.u32(3);
        wk_clone.u16(0);
        std_write_frames.push(wk_clone.finish_in_place(TWALK, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut cr = Writer::new(48);
        cr.u32(3);
        cr.str(fname);
        cr.u32(1 | O_CREAT | O_TRUNC);
        cr.u32(0o644);
        std_write_frames.push(cr.finish_in_place(TLCREATE, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut wr = Writer::new(32 + payload.len());
        wr.u32(3);
        wr.u64(0);
        wr.u32(payload.len() as u32);
        wr.bytes(payload);
        std_write_frames.push(wr.finish_in_place(TWRITE, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut ga_f = Writer::new(24);
        ga_f.u32(3);
        ga_f.u64(P9_STATS_BASIC);
        std_write_frames.push(ga_f.finish_in_place(TGETATTR, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut cl_f = Writer::new(16);
        cl_f.u32(3);
        std_write_frames.push(cl_f.finish_in_place(TCLUNK, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut cl_d = Writer::new(16);
        cl_d.u32(2);
        std_write_frames.push(cl_d.finish_in_place(TCLUNK, tag).to_vec());
        tag = tag.wrapping_add(1);

        let mut ws = build_write_small_body(
            1,
            &[dname.as_str(), fname.as_str()],
            O_CREAT | O_TRUNC,
            0o644,
            payload,
        );
        small_write_frames.push(ws.finish_in_place(TWRITE_SMALL, tag).to_vec());
        tag = tag.wrapping_add(1);
    }

    let (vfs_std, srv_std, mut h_std) = make_write_env();
    let mut out = Vec::with_capacity(4096);
    srv_std.reset_profile();
    let t_std_w = Instant::now();
    for frame in &std_write_frames {
        out.clear();
        assert!(matches!(h_std.on_data(frame, &mut out), InlineAction::Continue));
        assert_eq!(out[4], frame[4] + 1);
    }
    let std_write_us = t_std_w.elapsed().as_secs_f64() * 1e6;
    let prof_std_w = srv_std.profile_snapshot();
    assert_eq!(prof_std_w.total_rpcs, (TOTAL_FILES * 8) as u64);

    let (vfs_sm, srv_sm, mut h_sm) = make_write_env();
    srv_sm.reset_profile();
    let t_sm_w = Instant::now();
    for frame in &small_write_frames {
        out.clear();
        assert!(matches!(h_sm.on_data(frame, &mut out), InlineAction::Continue));
        assert_eq!(out[4], TWRITE_SMALL + 1);
    }
    let sm_write_us = t_sm_w.elapsed().as_secs_f64() * 1e6;
    let prof_sm_w = srv_sm.profile_snapshot();
    assert_eq!(prof_sm_w.total_rpcs, TOTAL_FILES as u64);
    assert_eq!(prof_sm_w.write_small_count, TOTAL_FILES as u64);
    assert_eq!(prof_sm_w.write_small_bytes, total_write_bytes);
    assert!(prof_sm_w.write_small_ns > 0);
    assert_eq!(prof_sm_w.clunk_count, 0);

    for (dname, fname, payload) in &items {
        let p = format!("/work/{dname}/{fname}");
        assert_eq!(vfs_std.lock().unwrap().read_file(&p).unwrap(), *payload);
        assert_eq!(vfs_sm.lock().unwrap().read_file(&p).unwrap(), *payload);
    }
    let write_rpc_ratio = prof_std_w.total_rpcs as f64 / prof_sm_w.total_rpcs as f64;
    assert!((write_rpc_ratio - 8.0).abs() < 1e-6);
    println!(
        "[fs9p small_write_200 A/B] standard 8-RTT={} RPCs ({std_write_us:.1} us) vs 1-RTT P9_TWRITE_SMALL={} RPCs ({sm_write_us:.1} us) => {write_rpc_ratio:.1}x fewer RPCs, {:.2}x host speedup",
        prof_std_w.total_rpcs,
        prof_sm_w.total_rpcs,
        std_write_us / sm_write_us.max(1e-6),
    );

    // ==================== Part B: find_500_cold (TREADDIR+500x(TWALK+TGETATTR) vs P9_TREADDIRPLUS) ====================
    let mut mem500 = MemoryVfs::new();
    mem500
        .mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    for d in 0..20 {
        mem500
            .mkdir(
                &format!("/work/d{d:02}"),
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        for f in 0..25 {
            let body = format!("find-500-d{d:02}-f{f:02}");
            mem500
                .write_file(
                    &format!("/work/d{d:02}/f{f:02}.txt"),
                    body.as_bytes(),
                    WriteFileOptions::default(),
                )
                .unwrap();
        }
    }
    let vfs500: SharedVfs = new_shared_vfs(Box::new(mem500));
    let vsock500 = VsockHost::new(Arc::new(|| {}));
    let srv500 = VfsP9Server::attach(&vsock500, Arc::clone(&vfs500));
    srv500.set_profiling(true);
    let exp500 = srv500.prepare_export("/work").unwrap();
    let mut h500 = srv500.create_inline_handler().unwrap();

    let send_ok = |h: &mut Box<dyn InlineVsockHandler>, mtype: u8, tag: u16, w: &mut Writer, out: &mut Vec<u8>| {
        out.clear();
        assert!(matches!(h.on_data(w.finish_in_place(mtype, tag), out), InlineAction::Continue));
        assert_eq!(out[4], mtype + 1, "expected {} got {}", mtype + 1, out[4]);
    };

    let mut ver = Writer::new(32);
    ver.u32(DEFAULT_MSIZE);
    ver.str(P9_VERSION);
    send_ok(&mut h500, TVERSION, 1, &mut ver, &mut out);
    let mut att = Writer::new(64);
    att.u32(1);
    att.u32(u32::MAX);
    att.str("root");
    att.str(&exp500);
    send_ok(&mut h500, TATTACH, 2, &mut att, &mut out);

    // Baseline: TREADDIR + per-file (TWALK + TGETATTR + TCLUNK) across 20 dirs x 25 files.
    let mut std_find_frames: Vec<Vec<u8>> = Vec::with_capacity(1600);
    let mut plus_find_frames: Vec<Vec<u8>> = Vec::with_capacity(64);

    srv500.reset_profile();
    let mut rd = Writer::new(32);
    rd.u32(1);
    rd.u64(0);
    rd.u32(65_536);
    let rd_root_frame = rd.finish_in_place(TREADDIR, 10).to_vec();
    std_find_frames.push(rd_root_frame.clone());
    out.clear();
    assert!(matches!(h500.on_data(&rd_root_frame, &mut out), InlineAction::Continue));
    assert_eq!(out[4], TREADDIR + 1);
    let top_dirs: Vec<String> = parse_readdir_names(&out[HDR_LEN..])
        .into_iter()
        .filter(|n| n != "." && n != "..")
        .collect();
    let mut std_seen = 0usize;
    for dname in &top_dirs {
        let mut wk_d = Writer::new(32);
        wk_d.u32(1);
        wk_d.u32(2);
        wk_d.u16(1);
        wk_d.str(dname);
        let f_wk = wk_d.finish_in_place(TWALK, 11).to_vec();
        std_find_frames.push(f_wk.clone());
        out.clear();
        assert!(matches!(h500.on_data(&f_wk, &mut out), InlineAction::Continue));
        assert_eq!(out[4], TWALK + 1);

        let mut rd_d = Writer::new(32);
        rd_d.u32(2);
        rd_d.u64(0);
        rd_d.u32(65_536);
        let f_rd = rd_d.finish_in_place(TREADDIR, 12).to_vec();
        std_find_frames.push(f_rd.clone());
        out.clear();
        assert!(matches!(h500.on_data(&f_rd, &mut out), InlineAction::Continue));
        assert_eq!(out[4], TREADDIR + 1);
        let files: Vec<String> = parse_readdir_names(&out[HDR_LEN..])
            .into_iter()
            .filter(|n| n != "." && n != "..")
            .collect();
        for fname in &files {
            let mut wk_f = Writer::new(32);
            wk_f.u32(2);
            wk_f.u32(3);
            wk_f.u16(1);
            wk_f.str(fname);
            let f_wkf = wk_f.finish_in_place(TWALK, 13).to_vec();
            std_find_frames.push(f_wkf.clone());
            out.clear();
            assert!(matches!(h500.on_data(&f_wkf, &mut out), InlineAction::Continue));
            assert_eq!(out[4], TWALK + 1);

            let mut ga_f = Writer::new(16);
            ga_f.u32(3);
            ga_f.u64(P9_STATS_BASIC);
            let f_ga = ga_f.finish_in_place(TGETATTR, 14).to_vec();
            std_find_frames.push(f_ga.clone());
            out.clear();
            assert!(matches!(h500.on_data(&f_ga, &mut out), InlineAction::Continue));
            assert_eq!(out[4], TGETATTR + 1);

            let mut cl_f = Writer::new(16);
            cl_f.u32(3);
            let f_cl = cl_f.finish_in_place(TCLUNK, 15).to_vec();
            std_find_frames.push(f_cl.clone());
            out.clear();
            assert!(matches!(h500.on_data(&f_cl, &mut out), InlineAction::Continue));
            assert_eq!(out[4], TCLUNK + 1);
            std_seen += 1;
        }
        let mut cl_d = Writer::new(16);
        cl_d.u32(2);
        let f_cld = cl_d.finish_in_place(TCLUNK, 16).to_vec();
        std_find_frames.push(f_cld.clone());
        out.clear();
        assert!(matches!(h500.on_data(&f_cld, &mut out), InlineAction::Continue));
        assert_eq!(out[4], TCLUNK + 1);
    }
    let prof_find_std = srv500.profile_snapshot();
    assert_eq!(std_seen, 500);

    // New path: P9_TREADDIRPLUS (inline metadata -> 0 child TWALK/TGETATTR/TCLUNK!) + 1 P9_TCLUNK_BATCH!
    srv500.reset_profile();
    let mut rdp_root = Writer::new(32);
    rdp_root.u32(1);
    rdp_root.u64(0);
    rdp_root.u32(65_536);
    let f_rdp_root = rdp_root.finish_in_place(TREADDIRPLUS, 20).to_vec();
    plus_find_frames.push(f_rdp_root.clone());
    out.clear();
    assert!(matches!(h500.on_data(&f_rdp_root, &mut out), InlineAction::Continue));
    assert_eq!(out[4], TREADDIRPLUS + 1);
    let top_plus: Vec<ParsedReaddirPlusEntry> = parse_readdirplus_entries(&out[HDR_LEN..])
        .into_iter()
        .filter(|e| e.name != "." && e.name != "..")
        .collect();
    let mut plus_seen = 0usize;
    let mut dir_fids = Vec::with_capacity(top_plus.len());
    for (i, d) in top_plus.iter().enumerate() {
        assert_eq!(d.dtype, DT_DIR);
        let dfid = 100 + i as u32;
        dir_fids.push(dfid);
        let mut wk_d = Writer::new(32);
        wk_d.u32(1);
        wk_d.u32(dfid);
        wk_d.u16(1);
        wk_d.str(&d.name);
        let f_wk = wk_d.finish_in_place(TWALK, 21).to_vec();
        plus_find_frames.push(f_wk.clone());
        out.clear();
        assert!(matches!(h500.on_data(&f_wk, &mut out), InlineAction::Continue));
        assert_eq!(out[4], TWALK + 1);

        let mut rdp_d = Writer::new(32);
        rdp_d.u32(dfid);
        rdp_d.u64(0);
        rdp_d.u32(65_536);
        let f_rdp = rdp_d.finish_in_place(TREADDIRPLUS, 22).to_vec();
        plus_find_frames.push(f_rdp.clone());
        out.clear();
        assert!(matches!(h500.on_data(&f_rdp, &mut out), InlineAction::Continue));
        assert_eq!(out[4], TREADDIRPLUS + 1);
        let children = parse_readdirplus_entries(&out[HDR_LEN..]);
        for c in children.into_iter().filter(|e| e.name != "." && e.name != "..") {
            assert_eq!(c.dtype, DT_REG);
            assert_eq!(c.size, "find-500-d00-f00".len() as u64);
            assert_ne!(c.qid_version, 0);
            plus_seen += 1;
        }
    }
    let mut cb = build_clunk_batch_body(&dir_fids);
    let f_cb = cb.finish_in_place(TCLUNK_BATCH, 23).to_vec();
    plus_find_frames.push(f_cb.clone());
    out.clear();
    assert!(matches!(h500.on_data(&f_cb, &mut out), InlineAction::Continue));
    assert_eq!(out[4], TCLUNK_BATCH + 1);
    assert_eq!(
        u16::from_le_bytes(out[HDR_LEN..HDR_LEN + 2].try_into().unwrap()),
        20
    );
    let prof_find_plus = srv500.profile_snapshot();
    assert_eq!(plus_seen, 500);
    assert_eq!(prof_find_plus.getattr_count, 0);
    assert_eq!(prof_find_plus.readdirplus_count, 21);
    assert_eq!(prof_find_plus.clunk_batch_count, 1);
    assert_eq!(prof_find_plus.clunk_batch_fids, 20);

    // Fair host-dispatch timing (profiling off, pre-built framed requests, cold session each).
    srv500.set_profiling(false);
    let make_fresh_find_handler = || {
        let exp_n = srv500.prepare_export("/work").unwrap();
        let mut h = srv500.create_inline_handler().unwrap();
        let mut tmp = Vec::with_capacity(256);
        let mut ver = Writer::new(32);
        ver.u32(DEFAULT_MSIZE);
        ver.str(P9_VERSION);
        let _ = h.on_data(ver.finish_in_place(TVERSION, 1), &mut tmp);
        tmp.clear();
        let mut att = Writer::new(64);
        att.u32(1);
        att.u32(u32::MAX);
        att.str("root");
        att.str(&exp_n);
        let _ = h.on_data(att.finish_in_place(TATTACH, 2), &mut tmp);
        h
    };
    let mut h_find_std = make_fresh_find_handler();
    let t_find_std = Instant::now();
    for frame in &std_find_frames {
        out.clear();
        let _ = h_find_std.on_data(frame, &mut out);
    }
    let find_std_us = t_find_std.elapsed().as_secs_f64() * 1e6;

    let mut h_find_plus = make_fresh_find_handler();
    let t_find_plus = Instant::now();
    for frame in &plus_find_frames {
        out.clear();
        let _ = h_find_plus.on_data(frame, &mut out);
    }
    let find_plus_us = t_find_plus.elapsed().as_secs_f64() * 1e6;

    let find_rpc_ratio = prof_find_std.total_rpcs as f64 / prof_find_plus.total_rpcs as f64;
    assert!(
        find_rpc_ratio > 20.0,
        "expected > 20x RPC reduction on find_500_cold, got {find_rpc_ratio:.2}x ({} vs {})",
        prof_find_std.total_rpcs,
        prof_find_plus.total_rpcs
    );
    println!(
        "[fs9p find_500_cold A/B] standard={} RPCs ({find_std_us:.1} us) vs P9_TREADDIRPLUS+TCLUNK_BATCH={} RPCs ({find_plus_us:.1} us) => {find_rpc_ratio:.1}x fewer RPCs, {:.2}x host speedup",
        prof_find_std.total_rpcs,
        prof_find_plus.total_rpcs,
        find_std_us / find_plus_us.max(1e-6),
    );
}

#[test]
fn p9_io_ring_batched_write_small_and_clunk_batch_zero_drops() {
    use crate::wasm_os::io_ring;
    use crate::wasm_os::vsock::{
        IoRingVsockAdapter, VSOCK_GUEST_CID, VSOCK_HEADER_SIZE, VSOCK_HOST_CID, VsockHeader,
    };
    use std::sync::atomic::AtomicU8;

    #[repr(align(128))]
    struct AlignedPage([AtomicU8; 4096]);
    let pages: Vec<AlignedPage> = (0..128)
        .map(|_| AlignedPage(std::array::from_fn(|_| AtomicU8::new(0))))
        .collect();
    // SAFETY: `AlignedPage` is `#[repr(align(128))]` wrapping `[AtomicU8; 4096]`.
    let mem: &[AtomicU8] =
        unsafe { std::slice::from_raw_parts(pages[0].0.as_ptr(), pages.len() * 4096) };

    let ring_base = 4096usize;
    let tx_arena = 32_768usize;
    let rx_arena = 196_608usize;

    let ring = io_ring::SharedIoRing::init_in_place(
        mem,
        ring_base,
        128,
        128,
        io_ring::IO_RING_F_VSOCK | io_ring::IO_RING_F_IRQ_SUPPRESS,
    )
    .unwrap();
    let mut guest = io_ring::GuestIoRing::attach(mem, ring_base).unwrap();

    let mut mem_vfs = MemoryVfs::new();
    mem_vfs
        .mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem_vfs));

    let legacy_irqs = Arc::new(AtomicU64::new(0));
    let legacy_irqs_c = Arc::clone(&legacy_irqs);
    let vsock = VsockHost::new(Arc::new(move || {
        legacy_irqs_c.fetch_add(1, Ordering::Relaxed);
    }));
    vsock.driver_init(VSOCK_GUEST_CID as u32, 65_536);
    let server = VfsP9Server::attach(&vsock, Arc::clone(&vfs));
    server.set_profiling(true);
    let export_name = server.prepare_export("/work").unwrap();
    let adapter = IoRingVsockAdapter::new(Arc::clone(&vsock));

    let base_hdr = VsockHeader {
        src_cid: VSOCK_GUEST_CID,
        dst_cid: VSOCK_HOST_CID,
        src_port: 44_001,
        dst_port: P9_VSOCK_PORT,
        len: 0,
        pkt_type: 1, // TYPE_STREAM
        op: 1,       // OP_REQUEST
        flags: 0,
        buf_alloc: 1_048_576,
        fwd_cnt: 0,
    };

    let mut cqes = [io_ring::IoCqe::default(); 128];

    // 1. Connect vsock + TVERSION + TATTACH in one kick.
    let req_pkt = base_hdr.encode(&[]);
    ring.memory().write_bytes(tx_arena, &req_pkt);
    assert!(guest.try_stage_sqe(io_ring::IoSqe {
        opcode: io_ring::OP_VSOCK_TX_PKT,
        flags: 0,
        dev_id: 0,
        len: req_pkt.len() as u32,
        user_data: 1,
        guest_addr: tx_arena as u64,
        offset_or_port: 0,
    }));
    assert!(guest.try_stage_sqe(io_ring::IoSqe {
        opcode: io_ring::OP_VSOCK_RX_BUF,
        flags: 0,
        dev_id: 0,
        len: 256,
        user_data: 2,
        guest_addr: rx_arena as u64,
        offset_or_port: 0,
    }));
    guest.disarm_irq();
    let _ = guest.submit_need_kick();
    assert_eq!(adapter.drain_ring(&ring, 64).drained, 2);
    assert_eq!(guest.drain_cqes(&mut cqes), 2);

    let rw_hdr = VsockHeader { op: 5, ..base_hdr };
    let mut ver = Writer::new(32);
    ver.u32(DEFAULT_MSIZE);
    ver.str(P9_VERSION);
    let mut att = Writer::new(64);
    att.u32(1);
    att.u32(u32::MAX);
    att.str("root");
    att.str(&export_name);
    // Coalesce TVERSION + TATTACH into a single vsock packet!
    let mut hs_payload = Vec::new();
    hs_payload.extend_from_slice(ver.finish_in_place(TVERSION, 1));
    hs_payload.extend_from_slice(att.finish_in_place(TATTACH, 2));
    let hs_pkt = rw_hdr.encode(&hs_payload);
    ring.memory().write_bytes(tx_arena, &hs_pkt);
    assert!(guest.try_stage_sqe(io_ring::IoSqe {
        opcode: io_ring::OP_VSOCK_TX_PKT,
        flags: 0,
        dev_id: 0,
        len: hs_pkt.len() as u32,
        user_data: 3,
        guest_addr: tx_arena as u64,
        offset_or_port: 0,
    }));
    assert!(guest.try_stage_sqe(io_ring::IoSqe {
        opcode: io_ring::OP_VSOCK_RX_BUF,
        flags: 0,
        dev_id: 0,
        len: 512,
        user_data: 4,
        guest_addr: rx_arena as u64,
        offset_or_port: 0,
    }));
    let _ = guest.submit_need_kick();
    assert_eq!(adapter.drain_ring(&ring, 64).drained, 2);
    assert_eq!(guest.drain_cqes(&mut cqes), 2);
    assert!(cqes[1].res > VSOCK_HEADER_SIZE as i32);

    // 2. Batch 32 P9_TWRITE_SMALL TX SQEs + 32 RX SQEs in ONE single 64-SQE ring kick!
    const BATCH: usize = 32;
    for i in 0..BATCH {
        let fname = format!("b_{i:02}.txt");
        let data = format!("io_ring_batch_payload_{i:02}");
        let mut ws = build_write_small_body(
            1,
            &[fname.as_str()],
            O_CREAT | O_TRUNC,
            0o644,
            data.as_bytes(),
        );
        let pkt = rw_hdr.encode(ws.finish_in_place(TWRITE_SMALL, 100 + i as u16));
        let tx_addr = tx_arena + i * 512;
        ring.memory().write_bytes(tx_addr, &pkt);
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_VSOCK_TX_PKT,
            flags: 0,
            dev_id: 0,
            len: pkt.len() as u32,
            user_data: 100 + i as u64,
            guest_addr: tx_addr as u64,
            offset_or_port: 0,
        }));
    }
    for i in 0..BATCH {
        let rx_addr = rx_arena + i * 512;
        assert!(guest.try_stage_sqe(io_ring::IoSqe {
            opcode: io_ring::OP_VSOCK_RX_BUF,
            flags: 0,
            dev_id: 0,
            len: 256,
            user_data: 200 + i as u64,
            guest_addr: rx_addr as u64,
            offset_or_port: 0,
        }));
    }
    let _ = guest.submit_need_kick();
    let rep = adapter.drain_ring(&ring, 64);
    assert_eq!(rep.drained, 64);
    assert_eq!(guest.drain_cqes(&mut cqes), 64);
    for i in 0..BATCH {
        let cqe = cqes[BATCH + i];
        assert_eq!(cqe.res, (VSOCK_HEADER_SIZE + HDR_LEN + 45) as i32);
        let mut raw = vec![0u8; cqe.res as usize];
        ring.memory().read_bytes(rx_arena + i * 512, &mut raw);
        let p9 = &raw[VSOCK_HEADER_SIZE..];
        assert_eq!(p9[4], TWRITE_SMALL + 1);
        assert_eq!(u16::from_le_bytes([p9[5], p9[6]]), 100 + i as u16);
        let parsed = parse_write_small_body(&p9[HDR_LEN..]);
        let expected = format!("io_ring_batch_payload_{i:02}");
        assert_eq!(parsed.written, expected.len() as u32);
        assert_eq!(
            vfs.lock()
                .unwrap()
                .read_file(&format!("/work/b_{i:02}.txt"))
                .unwrap(),
            expected.as_bytes()
        );
    }

    // Verify ALL per-packet host vsock IRQs were coalesced with ZERO spurious legacy IRQs!
    let st = adapter.stats();
    assert_eq!(legacy_irqs.load(Ordering::Relaxed), 0);
    assert!(
        st.coalesced_host_irqs >= (BATCH as u64 + 2),
        "expected >= {} coalesced host IRQs, got {}",
        BATCH + 2,
        st.coalesced_host_irqs
    );
    let prof = server.profile_snapshot();
    assert_eq!(prof.write_small_count, BATCH as u64);
    vsock.shutdown();
}
