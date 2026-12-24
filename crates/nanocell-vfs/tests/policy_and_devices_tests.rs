use std::sync::{Arc, Mutex};

use nanocell_vfs::{
    DefaultDevicesOptions, FsAccessLevel, FsAuditEvent, FsPolicyRule, MkdirOptions, PolicyVfs,
    PolicyVfsOptions, SqliteVfs, StaticDeviceSpec, Vfs, VfsErrorCode, VirtualDeviceOpenFlags,
    VirtualDeviceRegistry, VirtualDeviceType, WriteFileOptions, create_default_device_registry,
};

#[test]
fn policy_vfs_blocks_symlink_and_hardlink_escapes() {
    let mut raw = SqliteVfs::in_memory().unwrap();
    raw.mkdir(
        "/secrets",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    raw.write_file("/secrets/api.key", b"SUPER_SECRET", WriteFileOptions::default())
        .unwrap();
    raw.mkdir(
        "/readonly",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    raw.write_file(
        "/readonly/config.json",
        b"{\"ok\":true}",
        WriteFileOptions::default(),
    )
    .unwrap();
    raw.mkdir(
        "/public",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();

    let events: Arc<Mutex<Vec<FsAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);

    let mut policy = PolicyVfs::new(
        raw,
        PolicyVfsOptions {
            rules: vec![
                FsPolicyRule {
                    prefix: "/secrets".to_string(),
                    access: FsAccessLevel::Deny,
                },
                FsPolicyRule {
                    prefix: "/readonly".to_string(),
                    access: FsAccessLevel::Ro,
                },
            ],
            default_access: FsAccessLevel::Rw,
            on_audit: Some(Arc::new(move |ev| {
                events_cb.lock().unwrap().push(ev);
            })),
        },
    )
    .unwrap();

    // Attack 1: Leaf symlink pointing to /secrets/api.key
    policy
        .symlink("/secrets/api.key", "/public/leaf-escape")
        .unwrap();
    assert_eq!(
        policy.read_file("/public/leaf-escape").unwrap_err().code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        policy.stat("/public/leaf-escape").unwrap_err().code,
        VfsErrorCode::Eacces
    );
    assert!(!policy.exists("/public/leaf-escape"));

    // Attack 2: Intermediate directory symlink /public/dir-escape -> /secrets
    policy.symlink("/secrets", "/public/dir-escape").unwrap();
    assert_eq!(
        policy
            .read_file("/public/dir-escape/api.key")
            .unwrap_err()
            .code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        policy.readdir("/public/dir-escape").unwrap_err().code,
        VfsErrorCode::Eacces
    );

    // Attack 3: Dangling symlink write escape into /readonly/pwn.txt
    policy
        .symlink("/readonly/pwn.txt", "/public/dangling-write")
        .unwrap();
    assert_eq!(
        policy
            .write_file("/public/dangling-write", b"pwned", WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Erofs
    );
    assert!(!policy.inner_mut().exists("/readonly/pwn.txt"));

    // Attack 4: Relative symlink traversal
    policy
        .symlink("../secrets/api.key", "/public/rel-escape")
        .unwrap();
    assert_eq!(
        policy
            .read_text_file("/public/rel-escape")
            .unwrap_err()
            .code,
        VfsErrorCode::Eacces
    );

    // Attack 5: Hardlink from /secrets into /public
    assert_eq!(
        policy
            .link("/secrets/api.key", "/public/hard-escape")
            .unwrap_err()
            .code,
        VfsErrorCode::Eacces
    );

    // Deny entries hidden from readdir('/')
    let root_names: Vec<String> = policy
        .readdir("/")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(!root_names.contains(&"secrets".to_string()));
    assert!(root_names.contains(&"public".to_string()));
    assert!(root_names.contains(&"readonly".to_string()));

    // Read-only inode write is rejected with EROFS
    let ro_ino = policy.open_inode("/readonly/config.json", true).unwrap();
    assert_eq!(
        policy.write_inode_at(ro_ino, 0, b"x").unwrap_err().code,
        VfsErrorCode::Erofs
    );
    policy.close_inode(ro_ino);

    assert!(events.lock().unwrap().len() >= 6);
}

#[test]
fn devfs_1_registers_standard_devices_and_virtual_directories() {
    let devfs = create_default_device_registry(DefaultDevicesOptions {
        random_seed: Some(12345),
    });
    assert!(devfs.is_directory("/dev"));
    assert!(devfs.is_directory("/dev/fd"));
    assert_eq!(devfs.top_level_dirs(), vec!["/dev"]);

    let names: Vec<String> = devfs
        .list_directory("/dev")
        .into_iter()
        .map(|e| e.name)
        .collect();
    for expected in [
        "fd", "full", "null", "random", "stderr", "stdin", "stdout", "tty", "urandom", "zero",
    ] {
        assert!(names.contains(&expected.to_string()), "missing /dev/{expected}");
    }

    let fd_names: Vec<String> = devfs
        .list_directory("/dev/fd")
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(fd_names, vec!["0", "1", "2"]);
}

#[test]
fn devfs_2_deterministic_urandom_with_seed_and_device_semantics() {
    let read16 = |seed: u64| -> Vec<u8> {
        let devfs = create_default_device_registry(DefaultDevicesOptions {
            random_seed: Some(seed),
        });
        let spec = devfs.get("/dev/urandom").unwrap();
        let mut inst = spec
            .open(VirtualDeviceOpenFlags {
                read: true,
                ..Default::default()
            })
            .unwrap();
        inst.read_chunk(0, 16).unwrap()
    };

    let a = read16(999);
    let b = read16(999);
    let c = read16(1000);
    assert_eq!(a, b);
    assert_ne!(a, c);

    // /dev/full fails immediately on on_write_start and write_chunk with ENOSPC
    let devfs = create_default_device_registry(DefaultDevicesOptions::default());
    let mut full = devfs
        .get("/dev/full")
        .unwrap()
        .open(VirtualDeviceOpenFlags {
            write: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(full.on_write_start().unwrap_err().code, VfsErrorCode::Enospc);
    assert_eq!(
        full.write_chunk(b"hi").unwrap_err().code,
        VfsErrorCode::Enospc
    );

    // /dev/tty fails on open with ENXIO
    let tty_err = devfs
        .get("/dev/tty")
        .unwrap()
        .open(VirtualDeviceOpenFlags::default())
        .err()
        .unwrap();
    assert_eq!(tty_err.code, VfsErrorCode::Enxio);

    // /dev/null returns EOF on read and discards write
    let mut null_dev = devfs
        .get("/dev/null")
        .unwrap()
        .open(VirtualDeviceOpenFlags {
            read: true,
            write: true,
            truncate: false,
        })
        .unwrap();
    assert!(null_dev.read_chunk(0, 64).unwrap().is_empty());
    null_dev.write_chunk(b"discard me").unwrap();

    // /dev/zero returns zero bytes
    let mut zero_dev = devfs
        .get("/dev/zero")
        .unwrap()
        .open(VirtualDeviceOpenFlags {
            read: true,
            ..Default::default()
        })
        .unwrap();
    let z = zero_dev.read_chunk(0, 32).unwrap();
    assert_eq!(z.len(), 32);
    assert!(z.iter().all(|&b| b == 0));
}

#[test]
fn devfs_3_policy_explicit_access_for_dev_under_default_deny() {
    let raw = SqliteVfs::in_memory().unwrap();
    let policy = PolicyVfs::new(
        raw,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Deny,
            rules: vec![
                FsPolicyRule {
                    prefix: "/work".to_string(),
                    access: FsAccessLevel::Rw,
                },
                FsPolicyRule {
                    prefix: "/dev/urandom".to_string(),
                    access: FsAccessLevel::Deny,
                },
            ],
            on_audit: None,
        },
    )
    .unwrap();

    // /dev/null has NO explicit rule -> stays usable even when default_access == Deny
    assert_eq!(policy.resolve_explicit_access("/dev/null").unwrap(), None);
    // /dev/urandom HAS an explicit Deny rule -> blocked
    assert_eq!(
        policy.resolve_explicit_access("/dev/urandom").unwrap(),
        Some(FsAccessLevel::Deny)
    );
    // /work has explicit Rw rule
    assert_eq!(
        policy.resolve_explicit_access("/work/a.txt").unwrap(),
        Some(FsAccessLevel::Rw)
    );
}

#[test]
fn devfs_4_child_overlay_isolates_per_child_fd_devices() {
    let parent = Arc::new(create_default_device_registry(DefaultDevicesOptions::default()));
    let mut child = parent.create_child_overlay();
    child
        .register(
            "/dev/fd/63",
            Arc::new(StaticDeviceSpec {
                device_type: VirtualDeviceType::Fifo,
                content: b"pipe-data".to_vec(),
            }),
        )
        .unwrap();

    assert!(child.has("/dev/fd/63"));
    assert!(!parent.has("/dev/fd/63"));

    let child_fds: Vec<String> = child
        .list_directory("/dev/fd")
        .into_iter()
        .map(|e| e.name)
        .collect();
    let parent_fds: Vec<String> = parent
        .list_directory("/dev/fd")
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(child_fds.contains(&"63".to_string()));
    assert!(!parent_fds.contains(&"63".to_string()));

    let mut custom = VirtualDeviceRegistry::new();
    custom
        .register(
            "/dev/custom",
            Arc::new(StaticDeviceSpec {
                device_type: VirtualDeviceType::CharacterDevice,
                content: b"ok".to_vec(),
            }),
        )
        .unwrap();
    let custom_names: Vec<String> = custom
        .list_directory("/dev")
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(custom_names, vec!["custom"]);
}

#[test]
fn policy_vfs_list_level_allows_metadata_but_blocks_content_reads_and_writes() {
    let mut raw = SqliteVfs::in_memory().unwrap();
    raw.mkdir(
        "/host/docs",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    raw.mkdir(
        "/host/docs/approved",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    raw.write_file("/host/docs/secret.txt", b"hidden-body", WriteFileOptions::default())
        .unwrap();
    raw.write_file(
        "/host/docs/approved/ok.txt",
        b"readable-body",
        WriteFileOptions::default(),
    )
    .unwrap();

    let events: Arc<Mutex<Vec<FsAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);

    let mut policy = PolicyVfs::new(
        raw,
        PolicyVfsOptions {
            rules: vec![
                FsPolicyRule {
                    prefix: "/host".to_string(),
                    access: FsAccessLevel::List,
                },
                FsPolicyRule {
                    prefix: "/host/docs/approved".to_string(),
                    access: FsAccessLevel::Ro,
                },
            ],
            default_access: FsAccessLevel::Ro,
            on_audit: Some(Arc::new(move |ev| {
                events_cb.lock().unwrap().push(ev);
            })),
        },
    )
    .unwrap();

    // Directory browsing & stat are allowed under `List`
    let names: Vec<String> = policy
        .readdir("/host/docs")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.contains(&"secret.txt".to_string()));
    assert!(names.contains(&"approved".to_string()));
    let st = policy.stat("/host/docs/secret.txt").unwrap();
    assert_eq!(st.size, 11);

    // Content reads and writes are blocked with `"list-only rule"`
    assert_eq!(
        policy.read_file("/host/docs/secret.txt").unwrap_err().code,
        VfsErrorCode::Eacces
    );
    assert_eq!(
        policy.read_at("/host/docs/secret.txt", 0, 4).unwrap_err().code,
        VfsErrorCode::Eacces
    );
    let ino = policy.open_inode("/host/docs/secret.txt", true).unwrap();
    assert_eq!(
        policy.read_inode_at(ino, 0, 4).unwrap_err().code,
        VfsErrorCode::Eacces
    );
    policy.close_inode(ino);

    assert_eq!(
        policy
            .write_file("/host/docs/new.txt", b"x", WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Erofs
    );

    // Longer prefix `Ro` overrides `List`
    assert_eq!(
        policy.read_text_file("/host/docs/approved/ok.txt").unwrap(),
        "readable-body"
    );

    let audit = events.lock().unwrap();
    assert!(audit.iter().any(|e| e.reason == "list-only rule" && e.path == "/host/docs/secret.txt"));
}

#[test]
fn overlay_commit_blocks_escaping_symlinks_and_strips_setuid_bits() {
    use nanocell_vfs::{OverlayVfs, OverlayVfsOptions};
    use std::fs;

    let lower = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("secret.txt");
    fs::write(&outside_file, b"TOP_SECRET").unwrap();

    let mut overlay = OverlayVfs::new(OverlayVfsOptions::new(lower.path())).unwrap();

    overlay
        .symlink(&outside_file.to_string_lossy(), "/abs_escape")
        .unwrap();
    let err = overlay.commit_to_host(None).unwrap_err();
    assert_eq!(err.code, VfsErrorCode::Eacces);
    assert!(!lower.path().join("abs_escape").exists());
    overlay.discard_overlay().unwrap();

    overlay.symlink("../../etc/passwd", "/rel_escape").unwrap();
    let err = overlay.commit_to_host(None).unwrap_err();
    assert_eq!(err.code, VfsErrorCode::Eacces);
    assert!(!lower.path().join("rel_escape").exists());
    overlay.discard_overlay().unwrap();

    overlay
        .write_file(
            "/bin.sh",
            b"#!/bin/sh\necho ok\n",
            WriteFileOptions {
                recursive: false,
                mode: Some(0o4755),
            },
        )
        .unwrap();
    overlay.symlink("bin.sh", "/safe_link").unwrap();
    overlay.commit_to_host(None).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(lower.path().join("bin.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7000, 0, "setuid/setgid/sticky bits must be stripped");
        assert_eq!(mode & 0o777, 0o755);
        assert!(fs::symlink_metadata(lower.path().join("safe_link"))
            .unwrap()
            .file_type()
            .is_symlink());
    }
}
