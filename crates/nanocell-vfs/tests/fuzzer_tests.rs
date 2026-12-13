use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::process::Command;

use nanocell_vfs::{
    FileType, MemoryVfs, MkdirOptions, MountVfs, OverlayVfs, OverlayVfsOptions, RmOptions,
    SqliteVfs, SqliteVfsOptions, Vfs, VfsErrorCode, WriteFileOptions,
};
use tempfile::TempDir;

/// Deterministic PRNG (Mulberry32) matching `packages/vfs/test/fuzzer.test.ts`.
struct Mulberry32(u32);

impl Mulberry32 {
    fn next_f64(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x6d2b_79f5);
        let mut t = (self.0 ^ (self.0 >> 15)).wrapping_mul(1 | self.0);
        t = (t.wrapping_add((t ^ (t >> 7)).wrapping_mul(61 | t))) ^ t;
        ((t ^ (t >> 14)) as f64) / 4294967296.0
    }

    fn next_usize(&mut self, max: usize) -> usize {
        (self.next_f64() * (max as f64)).floor() as usize
    }
}

fn dump_tree(vfs: &mut dyn Vfs) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut queue = VecDeque::new();
    queue.push_back("/".to_string());
    while let Some(dir) = queue.pop_front() {
        for e in vfs.readdir(&dir).unwrap() {
            let p = if dir == "/" {
                format!("/{}", e.name)
            } else {
                format!("{dir}/{}", e.name)
            };
            match e.file_type {
                FileType::Dir => {
                    out.insert(p.clone(), "DIR".to_string());
                    queue.push_back(p);
                }
                FileType::Symlink => {
                    let target = vfs.readlink(&p).unwrap();
                    out.insert(p, format!("SYM:{target}"));
                }
                FileType::File => {
                    let bytes = vfs.read_file(&p).unwrap();
                    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                    out.insert(p, format!("FILE({}):{hex}", bytes.len()));
                }
            }
        }
    }
    out
}

#[test]
fn differential_fuzzing_sqlite_vs_memory_oracle_500_steps() {
    let mut rand = Mulberry32(20261211);
    let mut sqlite = SqliteVfs::new(SqliteVfsOptions {
        chunk_size: Some(512),
        ..Default::default()
    })
    .unwrap();
    let mut mem = MemoryVfs::new();

    let dirs = ["/", "/a", "/a/b", "/c"];
    let names = ["f1.txt", "f2.bin", "f3.dat", "link1", "sub"];
    let random_path = |r: &mut Mulberry32| -> String {
        let d = dirs[r.next_usize(dirs.len())];
        let n = names[r.next_usize(names.len())];
        if d == "/" {
            format!("/{n}")
        } else {
            format!("{d}/{n}")
        }
    };

    let mut snap_pairs: Vec<(String, String)> = Vec::new();

    for step in 0..500usize {
        let op = rand.next_usize(11);
        let p1 = random_path(&mut rand);
        let p2 = random_path(&mut rand);

        match op {
            0 => {
                let len = rand.next_usize(1400);
                let payload: Vec<u8> = (0..len).map(|i| ((step + i) & 0xff) as u8).collect();
                let recursive = rand.next_f64() > 0.5;
                let opts = WriteFileOptions {
                    recursive,
                    mode: None,
                };
                let rs = sqlite.write_file(&p1, &payload, opts);
                let rm = mem.write_file(&p1, &payload, opts);
                assert_eq!(rs.is_ok(), rm.is_ok(), "step {step} writeFile {p1}");
                if let (Err(es), Err(em)) = (rs, rm) {
                    assert_eq!(es.code, em.code, "step {step} writeFile err code");
                }
            }
            1 => {
                let offset = rand.next_usize(2000) as u64;
                let len = rand.next_usize(600);
                let payload = vec![((step * 7) & 0xff) as u8; len];
                let rs = sqlite.write_at(&p1, offset, &payload);
                let rm = mem.write_at(&p1, offset, &payload);
                assert_eq!(rs.is_ok(), rm.is_ok(), "step {step} writeAt {p1}@{offset}");
                if let (Err(es), Err(em)) = (rs, rm) {
                    assert_eq!(es.code, em.code, "step {step} writeAt err code");
                }
            }
            2 => {
                let new_len = rand.next_usize(1800) as u64;
                let rs = sqlite.truncate(&p1, new_len);
                let rm = mem.truncate(&p1, new_len);
                assert_eq!(rs.is_ok(), rm.is_ok(), "step {step} truncate {p1}");
                if let (Err(es), Err(em)) = (rs, rm) {
                    assert_eq!(es.code, em.code, "step {step} truncate err code");
                }
            }
            3 => {
                let recursive = rand.next_f64() > 0.4;
                let opts = MkdirOptions {
                    recursive,
                    mode: None,
                };
                let rs = sqlite.mkdir(&p1, opts);
                let rm = mem.mkdir(&p1, opts);
                assert_eq!(rs.is_ok(), rm.is_ok(), "step {step} mkdir {p1}");
                if let (Err(es), Err(em)) = (rs, rm) {
                    assert_eq!(es.code, em.code, "step {step} mkdir err code");
                }
            }
            4 => {
                let rs = sqlite.unlink(&p1);
                let rm = mem.unlink(&p1);
                assert_eq!(rs.is_ok(), rm.is_ok(), "step {step} unlink {p1}");
                if let (Err(es), Err(em)) = (rs, rm) {
                    assert_eq!(es.code, em.code, "step {step} unlink err code");
                }
            }
            5 => {
                let opts = RmOptions {
                    recursive: true,
                    force: true,
                };
                let rs = sqlite.rm(&p1, opts);
                let rm = mem.rm(&p1, opts);
                assert_eq!(rs.is_ok(), rm.is_ok(), "step {step} rm {p1}");
            }
            6 => {
                let rs = sqlite.rename(&p1, &p2);
                let rm = mem.rename(&p1, &p2);
                assert_eq!(rs.is_ok(), rm.is_ok(), "step {step} rename {p1} -> {p2}");
                if let (Err(es), Err(em)) = (rs, rm) {
                    assert_eq!(es.code, em.code, "step {step} rename err code");
                }
            }
            7 => {
                let rs = sqlite.symlink(&p2, &p1);
                let rm = mem.symlink(&p2, &p1);
                assert_eq!(rs.is_ok(), rm.is_ok(), "step {step} symlink {p1} -> {p2}");
                if let (Err(es), Err(em)) = (rs, rm) {
                    assert_eq!(es.code, em.code, "step {step} symlink err code");
                }
            }
            8 => {
                let label = format!("s-{step}");
                let s_snap = sqlite.snapshot(Some(&label)).unwrap();
                let m_snap = mem.snapshot(Some(&label)).unwrap();
                snap_pairs.push((s_snap.id, m_snap.id));
                if snap_pairs.len() > 5 {
                    let (old_s, old_m) = snap_pairs.remove(0);
                    sqlite.delete_snapshot(&old_s).unwrap();
                    mem.delete_snapshot(&old_m).unwrap();
                }
            }
            9 if !snap_pairs.is_empty() => {
                let idx = rand.next_usize(snap_pairs.len());
                let (sid, mid) = snap_pairs[idx].clone();
                sqlite.rollback(&sid).unwrap();
                mem.rollback(&mid).unwrap();
                sqlite.gc().unwrap();
            }
            _ => {
                let off = rand.next_usize(1500) as u64;
                let len = rand.next_usize(400);
                let rs = sqlite.read_at(&p1, off, len);
                let rm = mem.read_at(&p1, off, len);
                assert_eq!(rs.is_ok(), rm.is_ok(), "step {step} readAt {p1}");
                if let (Ok(vs), Ok(vm)) = (rs, rm) {
                    assert_eq!(vs, vm, "step {step} readAt bytes");
                }
            }
        }

        if step % 25 == 0 {
            sqlite.gc().unwrap();
            assert_eq!(
                dump_tree(&mut sqlite),
                dump_tree(&mut mem),
                "tree parity at step {step}"
            );
        }
    }

    sqlite.gc().unwrap();
    assert_eq!(dump_tree(&mut sqlite), dump_tree(&mut mem));
    for (sid, mid) in &snap_pairs {
        sqlite.rollback(sid).unwrap();
        mem.rollback(mid).unwrap();
        assert_eq!(dump_tree(&mut sqlite), dump_tree(&mut mem));
    }
}

#[test]
fn edge_case_1_posix_open_unlink_and_rename_while_open() {
    let mut vfs = SqliteVfs::in_memory().unwrap();
    vfs.write_file("/ephemeral.txt", b"v1", WriteFileOptions::default())
        .unwrap();
    let ino = vfs.open_inode("/ephemeral.txt", true).unwrap();

    vfs.unlink("/ephemeral.txt").unwrap();
    assert!(!vfs.exists("/ephemeral.txt"));
    assert_eq!(vfs.stat_inode(ino).unwrap().nlink, 0);
    assert_eq!(vfs.read_inode_at(ino, 0, 100).unwrap(), b"v1");

    vfs.write_file("/ephemeral.txt", b"new-file", WriteFileOptions::default())
        .unwrap();
    vfs.write_inode_at(ino, 2, b"-ghost").unwrap();
    assert_eq!(vfs.read_inode_at(ino, 0, 100).unwrap(), b"v1-ghost");
    assert_eq!(vfs.read_text_file("/ephemeral.txt").unwrap(), "new-file");

    vfs.close_inode(ino);
    assert_eq!(vfs.stat_inode(ino).unwrap_err().code, VfsErrorCode::Enoent);
}

#[test]
fn edge_case_2_true_o1_sparse_files_for_huge_offsets() {
    let mut vfs = SqliteVfs::new(SqliteVfsOptions {
        chunk_size: Some(1024),
        ..Default::default()
    })
    .unwrap();
    vfs.write_file("/sparse.bin", b"", WriteFileOptions::default())
        .unwrap();
    let ten_mb = 10 * 1024 * 1024u64;
    vfs.write_at("/sparse.bin", ten_mb, &[0xde, 0xad, 0xbe, 0xef])
        .unwrap();

    assert_eq!(vfs.stat("/sparse.bin").unwrap().size, ten_mb + 4);
    let hole = vfs.read_at("/sparse.bin", 5 * 1024 * 1024, 64).unwrap();
    assert!(hole.iter().all(|&b| b == 0));
    assert_eq!(
        vfs.read_at("/sparse.bin", ten_mb, 4).unwrap(),
        vec![0xde, 0xad, 0xbe, 0xef]
    );

    vfs.truncate("/sparse.bin", ten_mb + 100_000).unwrap();
    assert_eq!(vfs.stat("/sparse.bin").unwrap().size, ten_mb + 100_000);
}

#[cfg(unix)]
#[test]
fn edge_case_3_overlay_skips_host_fifos_and_rejects_direct_access() {
    let host_dir = TempDir::new().unwrap();
    fs::write(host_dir.path().join("normal.txt"), "ok").unwrap();
    let status = Command::new("mkfifo")
        .arg(host_dir.path().join("pipe.fifo"))
        .status()
        .unwrap();
    assert!(status.success());

    let mut overlay = OverlayVfs::new(OverlayVfsOptions::new(host_dir.path())).unwrap();
    let names: Vec<String> = overlay
        .readdir("/")
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(names, vec!["normal.txt"]);
    assert!(overlay.diff_from_lower().unwrap().is_empty());
    assert_eq!(
        overlay.read_file("/pipe.fifo").unwrap_err().code,
        VfsErrorCode::Eacces
    );
}

#[test]
fn edge_case_4_overlay_detects_case_insensitive_conflicts() {
    let host_dir = TempDir::new().unwrap();
    let mut overlay = OverlayVfs::new(OverlayVfsOptions::new(host_dir.path())).unwrap();
    overlay
        .write_file("/README.md", b"UPPER", WriteFileOptions::default())
        .unwrap();
    overlay
        .write_file("/readme.md", b"lower", WriteFileOptions::default())
        .unwrap();

    assert_eq!(
        overlay.detect_case_conflicts().unwrap(),
        vec![("/README.md".to_string(), "/readme.md".to_string())]
    );
    assert_eq!(
        overlay.commit_to_host(Some(true)).unwrap_err().code,
        VfsErrorCode::Eexist
    );
}

#[test]
fn edge_case_5_100_level_deep_trees_and_255_byte_name_limit() {
    let mut vfs = SqliteVfs::in_memory().unwrap();
    let too_long = format!("/{}", "a".repeat(256));
    assert_eq!(
        vfs.write_file(&too_long, b"x", WriteFileOptions::default())
            .unwrap_err()
            .code,
        VfsErrorCode::Enametoolong
    );

    let deep_path = format!(
        "/{}",
        (0..100).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/")
    );
    vfs.mkdir(
        &deep_path,
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    let leaf = format!("{deep_path}/leaf.txt");
    vfs.write_file(&leaf, b"deep-value", WriteFileOptions::default())
        .unwrap();

    let snap = vfs.snapshot(Some("deep")).unwrap();
    vfs.rm(
        "/d0",
        RmOptions {
            recursive: true,
            force: false,
        },
    )
    .unwrap();
    assert!(!vfs.exists(&leaf));

    vfs.rollback(&snap.id).unwrap();
    assert_eq!(vfs.read_text_file(&leaf).unwrap(), "deep-value");
}

#[test]
fn edge_case_7_mount_vfs_cross_mount_symlinks_and_composite_snapshots() {
    let mut root = SqliteVfs::in_memory().unwrap();
    let mut tmp = MemoryVfs::new();
    root.write_file(
        "/secret-in-root.txt",
        b"from-root",
        WriteFileOptions::default(),
    )
    .unwrap();
    tmp.symlink("/secret-in-root.txt", "/cross-link").unwrap();

    let mut mounted = MountVfs::new(Box::new(root));
    mounted.mount("/tmp", Box::new(tmp)).unwrap();

    assert_eq!(
        mounted.read_text_file("/tmp/cross-link").unwrap(),
        "from-root"
    );

    let snap = mounted.snapshot(Some("both")).unwrap();
    mounted
        .write_file("/root-new.txt", b"r2", WriteFileOptions::default())
        .unwrap();
    mounted
        .write_file("/tmp/tmp-new.txt", b"t2", WriteFileOptions::default())
        .unwrap();

    let diffs: Vec<String> = mounted
        .diff(&snap.id, None)
        .unwrap()
        .into_iter()
        .map(|d| format!("{}:{}", d.kind.as_str(), d.path))
        .collect();
    assert_eq!(diffs, vec!["added:/root-new.txt", "added:/tmp/tmp-new.txt"]);

    mounted.rollback(&snap.id).unwrap();
    assert!(!mounted.exists("/root-new.txt"));
    assert!(!mounted.exists("/tmp/tmp-new.txt"));
}
