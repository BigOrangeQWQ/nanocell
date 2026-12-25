use std::fs;
use std::sync::{Arc, Barrier, RwLock};
use std::thread;

use nanocell_vfs::{
    CompiledFsPolicy, DEFAULT_CHUNK_SIZE, FsAccessLevel, FsPolicyRule, HostRoVfs, MemoryVfs,
    MountVfs, OverlayVfs, OverlayVfsOptions, PolicyVfs, PolicyVfsOptions, SharedRwVfsHandle,
    SqliteVfs, SqliteVfsOptions, Vfs, VfsErrorCode, VfsRwLock, WriteFileOptions,
};

fn patterned_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let x = (i.wrapping_mul(31) ^ (i >> 7) ^ (seed as usize).wrapping_mul(131)) & 0xff;
            x as u8
        })
        .collect()
}

#[test]
fn host_ro_vfs_concurrent_shared_read_and_stat() {
    let dir = tempfile::tempdir().unwrap();
    let payload = patterned_bytes(512 * 1024 + 37, 0x2a);
    fs::write(dir.path().join("blob.bin"), &payload).unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();

    let ro = HostRoVfs::new(dir.path()).unwrap();
    let vfs: Arc<VfsRwLock<Box<dyn Vfs>>> = Arc::new(VfsRwLock::new(Box::new(ro)));

    // `.lock()` is source-compatible with `Mutex::lock()` (acquires exclusive write lock).
    let (file_ino, dir_ino) = {
        let mut guard = vfs.lock().unwrap();
        let (f_ino, st) = guard
            .open_inode_with_stat("/blob.bin", true, true, false)
            .unwrap();
        assert_eq!(st.size, payload.len() as u64);
        let (d_ino, _) = guard
            .open_inode_with_stat("/sub", true, true, false)
            .unwrap();
        (f_ino, d_ino)
    };

    // Directory handle has no OS File -> shared path returns Ok(None) for &mut fallback.
    {
        let r = vfs.read().unwrap();
        let mut tmp = [0u8; 16];
        assert_eq!(
            r.read_inode_at_into_shared(dir_ino, 0, &mut tmp).unwrap(),
            None
        );
        assert_eq!(r.stat_inode_shared(dir_ino).unwrap(), None);
        assert_eq!(
            r.read_inode_at_into_shared(9999, 0, &mut tmp)
                .unwrap_err()
                .code,
            VfsErrorCode::Enoent
        );
    }

    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let expected = Arc::new(payload);

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let vfs = Arc::clone(&vfs);
        let barrier = Arc::clone(&barrier);
        let expected = Arc::clone(&expected);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let guard = vfs.read().unwrap();
            let st = guard.stat_inode_shared(file_ino).unwrap().unwrap();
            assert_eq!(st.size, expected.len() as u64);

            let mut buf = vec![0u8; 8192];
            for iter in 0..64usize {
                let off = ((tid * 7919 + iter * 4093) % (expected.len() - 1024)) as u64;
                let req = 257 + ((tid + iter * 17) % (buf.len() - 257));
                let n = guard
                    .read_inode_at_into_shared(file_ino, off, &mut buf[..req])
                    .unwrap()
                    .expect("HostRoVfs file inode must serve shared reads");
                let start = off as usize;
                let end = (start + req).min(expected.len());
                assert_eq!(n, end - start);
                assert_eq!(&buf[..n], &expected[start..end]);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Also verify SharedRwVfsHandle<HostRoVfs> works under concurrent `.read_inode_at_into_shared`.
    let rw_handle = SharedRwVfsHandle(Arc::new(VfsRwLock::new(HostRoVfs::new(dir.path()).unwrap())));
    let rw_ino = {
        let mut h = rw_handle.clone();
        h.open_inode_with_mode("/blob.bin", true, true, false)
            .unwrap()
    };
    let mut h_threads = Vec::new();
    let b2 = Arc::new(Barrier::new(4));
    for tid in 0..4usize {
        let h = rw_handle.clone();
        let b2 = Arc::clone(&b2);
        let expected = Arc::clone(&expected);
        h_threads.push(thread::spawn(move || {
            b2.wait();
            let st = h.stat_inode_shared(rw_ino).unwrap().unwrap();
            assert_eq!(st.size, expected.len() as u64);
            let mut buf = vec![0u8; 4096];
            let off = (tid * 65536) as u64;
            let n = h
                .read_inode_at_into_shared(rw_ino, off, &mut buf)
                .unwrap()
                .unwrap();
            assert_eq!(n, 4096);
            assert_eq!(&buf[..n], &expected[off as usize..off as usize + n]);
        }));
    }
    for h in h_threads {
        h.join().unwrap();
    }
}

#[test]
fn layered_policy_mount_overlay_concurrent_shared_reads_lazy_lower_and_upper() {
    let lower_dir = tempfile::tempdir().unwrap();
    let lazy_lower_bytes = patterned_bytes(384 * 1024 + 19, 0x55);
    let unlink_lower_bytes = patterned_bytes(128 * 1024 + 11, 0x99);
    let upper_bytes = patterned_bytes(256 * 1024 + 29, 0x77);
    let mem_bytes = patterned_bytes(192 * 1024 + 7, 0x33);

    fs::write(lower_dir.path().join("lazy_lower.bin"), &lazy_lower_bytes).unwrap();
    fs::write(lower_dir.path().join("unlink_me.bin"), &unlink_lower_bytes).unwrap();
    fs::create_dir(lower_dir.path().join("list_only")).unwrap();
    fs::write(lower_dir.path().join("list_only/blocked.txt"), b"top-secret").unwrap();

    let overlay = OverlayVfs::new(OverlayVfsOptions::new(lower_dir.path())).unwrap();
    let mut mount = MountVfs::new(Box::new(MemoryVfs::new()));
    mount.mount("/work", Box::new(overlay)).unwrap();
    mount.mount("/mem", Box::new(MemoryVfs::new())).unwrap();

    let shared_policy = Arc::new(RwLock::new(Arc::new(
        CompiledFsPolicy::new(
            vec![
                FsPolicyRule {
                    prefix: "/work".to_string(),
                    access: FsAccessLevel::Rw,
                },
                FsPolicyRule {
                    prefix: "/work/list_only".to_string(),
                    access: FsAccessLevel::List,
                },
                FsPolicyRule {
                    prefix: "/mem".to_string(),
                    access: FsAccessLevel::Rw,
                },
            ],
            FsAccessLevel::Deny,
        )
        .unwrap(),
    )));

    let policy_vfs = PolicyVfs::with_shared_policy(mount, Arc::clone(&shared_policy), None);
    let vfs: Arc<VfsRwLock<Box<dyn Vfs>>> = Arc::new(VfsRwLock::new(Box::new(policy_vfs)));

    let (lazy_ino, unlink_ino, upper_ino, mem_ino, list_only_ino) = {
        let mut g = vfs.write().unwrap();
        g.write_file("/work/upper.bin", &upper_bytes, WriteFileOptions::default())
            .unwrap();
        g.write_file("/mem/fast.bin", &mem_bytes, WriteFileOptions::default())
            .unwrap();

        // Open lower files read-only (`write = false`) so OverlayVfs defers OS File open via `lazy_host_path`.
        let (l_ino, l_st) = g
            .open_inode_with_stat("/work/lazy_lower.bin", true, true, false)
            .unwrap();
        assert_eq!(l_st.size, lazy_lower_bytes.len() as u64);

        let (ul_ino, ul_st) = g
            .open_inode_with_stat("/work/unlink_me.bin", true, true, false)
            .unwrap();
        assert_eq!(ul_st.size, unlink_lower_bytes.len() as u64);

        let (u_ino, u_st) = g
            .open_inode_with_stat("/work/upper.bin", true, true, false)
            .unwrap();
        assert_eq!(u_st.size, upper_bytes.len() as u64);

        let (m_ino, m_st) = g
            .open_inode_with_stat("/mem/fast.bin", true, true, false)
            .unwrap();
        assert_eq!(m_st.size, mem_bytes.len() as u64);

        let (lo_ino, _) = g
            .open_inode_with_stat("/work/list_only/blocked.txt", true, false, false)
            .unwrap();

        (l_ino, ul_ino, u_ino, m_ino, lo_ino)
    };

    // Concurrent multi-threaded `.read()` across all 3 layers (PolicyVfs -> MountVfs -> OverlayVfs / MemoryVfs).
    // The very first read on `lazy_ino` and `unlink_ino` races to initialize `OnceLock<File>` safely!
    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let lazy_exp = Arc::new(lazy_lower_bytes);
    let unlink_exp = Arc::new(unlink_lower_bytes);
    let upper_exp = Arc::new(upper_bytes);
    let mem_exp = Arc::new(mem_bytes);

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let vfs = Arc::clone(&vfs);
        let barrier = Arc::clone(&barrier);
        let lazy_exp = Arc::clone(&lazy_exp);
        let unlink_exp = Arc::clone(&unlink_exp);
        let upper_exp = Arc::clone(&upper_exp);
        let mem_exp = Arc::clone(&mem_exp);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let g = vfs.read().unwrap();

            // Check stats concurrently
            assert_eq!(
                g.stat_inode_shared(lazy_ino).unwrap().unwrap().size,
                lazy_exp.len() as u64
            );
            assert_eq!(
                g.stat_inode_shared(upper_ino).unwrap().unwrap().size,
                upper_exp.len() as u64
            );
            assert_eq!(
                g.stat_inode_shared(mem_ino).unwrap().unwrap().size,
                mem_exp.len() as u64
            );
            assert_eq!(
                g.stat_inode_shared(list_only_ino).unwrap().unwrap().size,
                10
            );

            // List-only file must still deny shared read with Eacces
            let mut denied_buf = [0u8; 16];
            assert_eq!(
                g.read_inode_at_into_shared(list_only_ino, 0, &mut denied_buf)
                    .unwrap_err()
                    .code,
                VfsErrorCode::Eacces
            );

            let mut buf = vec![0u8; 4096];
            for iter in 0..32usize {
                // Lazy lower file
                let off = ((tid * 4099 + iter * 2053) % (lazy_exp.len() - 512)) as u64;
                let n = g
                    .read_inode_at_into_shared(lazy_ino, off, &mut buf)
                    .unwrap()
                    .expect("OverlayVfs lazy lower must serve shared reads");
                let end = (off as usize + buf.len()).min(lazy_exp.len());
                assert_eq!(n, end - off as usize);
                assert_eq!(&buf[..n], &lazy_exp[off as usize..end]);

                // Unlink-target lower file
                let uoff = ((tid * 1009 + iter * 503) % (unlink_exp.len() - 256)) as u64;
                let un = g
                    .read_inode_at_into_shared(unlink_ino, uoff, &mut buf[..1024])
                    .unwrap()
                    .unwrap();
                let uend = (uoff as usize + 1024).min(unlink_exp.len());
                assert_eq!(un, uend - uoff as usize);
                assert_eq!(&buf[..un], &unlink_exp[uoff as usize..uend]);

                // Upper SQLite file
                let up_off = ((tid * 3001 + iter * 1021) % (upper_exp.len() - 512)) as u64;
                let up_n = g
                    .read_inode_at_into_shared(upper_ino, up_off, &mut buf[..2048])
                    .unwrap()
                    .expect("OverlayVfs upper SqliteVfs must serve shared reads");
                let up_end = (up_off as usize + 2048).min(upper_exp.len());
                assert_eq!(up_n, up_end - up_off as usize);
                assert_eq!(&buf[..up_n], &upper_exp[up_off as usize..up_end]);

                // MemoryVfs mount
                let m_off = ((tid * 2003 + iter * 701) % (mem_exp.len() - 512)) as u64;
                let m_n = g
                    .read_inode_at_into_shared(mem_ino, m_off, &mut buf[..1500])
                    .unwrap()
                    .expect("MemoryVfs must serve shared reads");
                let m_end = (m_off as usize + 1500).min(mem_exp.len());
                assert_eq!(m_n, m_end - m_off as usize);
                assert_eq!(&buf[..m_n], &mem_exp[m_off as usize..m_end]);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Unlink `unlink_me.bin` while open -> POSIX unlink-while-open must preserve original lower content!
    {
        let mut g = vfs.write().unwrap();
        g.unlink("/work/unlink_me.bin").unwrap();
        assert!(!g.exists("/work/unlink_me.bin"));
    }
    {
        let g = vfs.read().unwrap();
        let mut full = vec![0u8; unlink_exp.len()];
        let n = g
            .read_inode_at_into_shared(unlink_ino, 0, &mut full)
            .unwrap()
            .unwrap();
        assert_eq!(n, unlink_exp.len());
        assert_eq!(&full[..n], unlink_exp.as_slice());
    }

    // Live SharedFsPolicy hot-update denying `/work/lazy_lower.bin` takes effect immediately on shared reads.
    {
        let updated = CompiledFsPolicy::new(
            vec![
                FsPolicyRule {
                    prefix: "/work".to_string(),
                    access: FsAccessLevel::Rw,
                },
                FsPolicyRule {
                    prefix: "/work/lazy_lower.bin".to_string(),
                    access: FsAccessLevel::Deny,
                },
            ],
            FsAccessLevel::Deny,
        )
        .unwrap();
        *shared_policy.write().unwrap() = Arc::new(updated);
    }
    {
        let g = vfs.read().unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(
            g.read_inode_at_into_shared(lazy_ino, 0, &mut buf)
                .unwrap_err()
                .code,
            VfsErrorCode::Eacces
        );
    }

    // Static PolicyVfs read-only check as well.
    let static_policy = PolicyVfs::new(
        MemoryVfs::new(),
        PolicyVfsOptions {
            rules: vec![FsPolicyRule {
                prefix: "/ro".to_string(),
                access: FsAccessLevel::Ro,
            }],
            default_access: FsAccessLevel::Rw,
            on_audit: None,
        },
    )
    .unwrap();
    let static_lock = VfsRwLock::new(static_policy);
    let ino = {
        let mut g = static_lock.write().unwrap();
        g.inner_mut()
            .write_file(
                "/ro/data.txt",
                b"hello-shared",
                WriteFileOptions {
                    recursive: true,
                    ..Default::default()
                },
            )
            .unwrap();
        g.open_inode_with_mode("/ro/data.txt", true, true, false)
            .unwrap()
    };
    {
        let g = static_lock.read().unwrap();
        let mut buf = [0u8; 32];
        let n = g
            .read_inode_at_into_shared(ino, 0, &mut buf)
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello-shared");
    }
}

#[test]
fn sqlite_vfs_large_file_write_zero_and_patterned_4mib() {
    let total = 4 * 1024 * 1024usize;

    // 1. All-zero 4 MiB written in 64 KiB and 256 KiB sequential `write_inode_at` chunks
    let mut mem_vfs = SqliteVfs::in_memory().unwrap();
    mem_vfs
        .write_file("/zeros.bin", &[], WriteFileOptions::default())
        .unwrap();
    let zero_ino = mem_vfs.open_inode("/zeros.bin", true).unwrap();
    let zero_64k = vec![0u8; DEFAULT_CHUNK_SIZE];
    let zero_256k = vec![0u8; 4 * DEFAULT_CHUNK_SIZE];
    let mut off = 0u64;
    while (off as usize) < total / 2 {
        assert_eq!(
            mem_vfs.write_inode_at(zero_ino, off, &zero_64k).unwrap(),
            zero_64k.len()
        );
        off += zero_64k.len() as u64;
    }
    while (off as usize) < total {
        assert_eq!(
            mem_vfs.write_inode_at(zero_ino, off, &zero_256k).unwrap(),
            zero_256k.len()
        );
        off += zero_256k.len() as u64;
    }
    assert_eq!(mem_vfs.stat_inode(zero_ino).unwrap().size, total as u64);
    assert_eq!(
        mem_vfs.stat_inode_shared(zero_ino).unwrap().unwrap().size,
        total as u64
    );
    let read_zeros = mem_vfs.read_file("/zeros.bin").unwrap();
    assert_eq!(read_zeros.len(), total);
    assert!(read_zeros.iter().all(|&b| b == 0));

    // Shared read slice on the all-zero file
    let mut slice = vec![1u8; 1024];
    assert_eq!(
        mem_vfs
            .read_inode_at_into_shared(zero_ino, (2 * 1024 * 1024) as u64, &mut slice)
            .unwrap(),
        Some(1024)
    );
    assert!(slice.iter().all(|&b| b == 0));
    mem_vfs.close_inode(zero_ino);

    // 2. Non-zero patterned 4 MiB written with mixed 64 KiB, 256 KiB, and unaligned partial chunks
    let expected = patterned_bytes(total, 0xab);
    mem_vfs
        .write_file("/pattern.bin", &[], WriteFileOptions::default())
        .unwrap();
    let pat_ino = mem_vfs.open_inode("/pattern.bin", true).unwrap();
    let step_sizes = [64 * 1024usize, 256 * 1024, 13_337, 64 * 1024, 99_991];
    let mut pos = 0usize;
    let mut step_idx = 0usize;
    while pos < total {
        let len = step_sizes[step_idx % step_sizes.len()].min(total - pos);
        assert_eq!(
            mem_vfs
                .write_inode_at(pat_ino, pos as u64, &expected[pos..pos + len])
                .unwrap(),
            len
        );
        pos += len;
        step_idx += 1;
    }
    assert_eq!(mem_vfs.stat_inode(pat_ino).unwrap().size, total as u64);
    let actual = mem_vfs.read_file("/pattern.bin").unwrap();
    assert_eq!(actual, expected);
    mem_vfs.close_inode(pat_ino);

    // 3. File-backed SqliteVfs (SHA-256 path) sequential large write
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("vfs.db");
    let mut disk_vfs = SqliteVfs::new(SqliteVfsOptions {
        filename: Some(db_path),
        ..Default::default()
    })
    .unwrap();
    let disk_data = patterned_bytes(1024 * 1024 + 513, 0x42);
    disk_vfs
        .write_file("/disk.bin", &[], WriteFileOptions::default())
        .unwrap();
    let d_ino = disk_vfs.open_inode("/disk.bin", true).unwrap();
    for (i, chunk) in disk_data.chunks(DEFAULT_CHUNK_SIZE).enumerate() {
        let write_off = (i * DEFAULT_CHUNK_SIZE) as u64;
        assert_eq!(
            disk_vfs.write_inode_at(d_ino, write_off, chunk).unwrap(),
            chunk.len()
        );
    }
    assert_eq!(disk_vfs.stat_inode(d_ino).unwrap().size, disk_data.len() as u64);
    assert_eq!(disk_vfs.read_file("/disk.bin").unwrap(), disk_data);
    disk_vfs.close_inode(d_ino);
}

#[test]
fn sqlite_vfs_known_memory_blobs_and_write_node_cache_coherence() {
    let mut vfs = SqliteVfs::in_memory().unwrap();
    let chunk_x = patterned_bytes(DEFAULT_CHUNK_SIZE, 0x11);
    let chunk_b = patterned_bytes(DEFAULT_CHUNK_SIZE, 0x22);
    let chunk_g = patterned_bytes(DEFAULT_CHUNK_SIZE, 0x33);
    let chunk_s = patterned_bytes(DEFAULT_CHUNK_SIZE, 0x44);

    // 1. Transaction rollback MUST invalidate `known_memory_blobs` and `last_write_node`.
    vfs.write_file("/a.bin", &[], WriteFileOptions::default())
        .unwrap();
    let ino_a = vfs.open_inode("/a.bin", true).unwrap();
    vfs.begin_tx().unwrap();
    vfs.write_inode_at(ino_a, 0, &chunk_x).unwrap();
    assert_eq!(vfs.stat_inode(ino_a).unwrap().size, chunk_x.len() as u64);
    vfs.rollback_tx().unwrap();
    assert_eq!(vfs.stat_inode(ino_a).unwrap().size, 0);

    // Re-writing the exact same chunk `chunk_x` must re-insert the rolled-back blob (no FK failure!).
    vfs.write_inode_at(ino_a, 0, &chunk_x).unwrap();
    assert_eq!(vfs.read_file("/a.bin").unwrap(), chunk_x);

    // 2. Nested savepoint rollback MUST invalidate `known_memory_blobs`.
    vfs.begin_tx().unwrap();
    vfs.write_inode_at(ino_a, 0, &chunk_x).unwrap();
    vfs.begin_tx().unwrap();
    vfs.write_inode_at(ino_a, DEFAULT_CHUNK_SIZE as u64, &chunk_b)
        .unwrap();
    vfs.rollback_tx().unwrap();
    vfs.commit_tx().unwrap();
    assert_eq!(vfs.stat_inode(ino_a).unwrap().size, DEFAULT_CHUNK_SIZE as u64);

    // Re-writing `chunk_b` after savepoint rollback must succeed!
    vfs.write_inode_at(ino_a, DEFAULT_CHUNK_SIZE as u64, &chunk_b)
        .unwrap();
    let read_ab = vfs.read_file("/a.bin").unwrap();
    assert_eq!(&read_ab[..DEFAULT_CHUNK_SIZE], chunk_x.as_slice());
    assert_eq!(&read_ab[DEFAULT_CHUNK_SIZE..], chunk_b.as_slice());
    vfs.close_inode(ino_a);

    // 3. `gc()` MUST invalidate `known_memory_blobs`.
    vfs.write_file("/g.bin", &[], WriteFileOptions::default())
        .unwrap();
    let ino_g = vfs.open_inode("/g.bin", true).unwrap();
    vfs.write_inode_at(ino_g, 0, &chunk_g).unwrap();
    vfs.close_inode(ino_g);
    vfs.unlink("/g.bin").unwrap();
    let gc = vfs.gc().unwrap();
    assert!(gc.removed_blobs >= 1);
    assert!(gc.freed_bytes >= DEFAULT_CHUNK_SIZE as u64);

    vfs.write_file("/g2.bin", &[], WriteFileOptions::default())
        .unwrap();
    let ino_g2 = vfs.open_inode("/g2.bin", true).unwrap();
    vfs.write_inode_at(ino_g2, 0, &chunk_g).unwrap();
    assert_eq!(vfs.read_file("/g2.bin").unwrap(), chunk_g);
    vfs.close_inode(ino_g2);

    // 4. Snapshot rollback + gc MUST invalidate `known_memory_blobs` and `last_write_node`.
    let snap = vfs.snapshot(Some("before_s")).unwrap();
    vfs.write_file("/s.bin", &[], WriteFileOptions::default())
        .unwrap();
    let ino_s = vfs.open_inode("/s.bin", true).unwrap();
    vfs.write_inode_at(ino_s, 0, &chunk_s).unwrap();
    vfs.rollback(&snap.id).unwrap();
    vfs.gc().unwrap();
    vfs.write_file("/s2.bin", &[], WriteFileOptions::default())
        .unwrap();
    let ino_s2 = vfs.open_inode("/s2.bin", true).unwrap();
    vfs.write_inode_at(ino_s2, 0, &chunk_s).unwrap();
    assert_eq!(vfs.read_file("/s2.bin").unwrap(), chunk_s);
    vfs.close_inode(ino_s2);

    // 5. Overwrite, truncate, chmod, utimes, and append coherence with `last_write_node`.
    vfs.write_file("/coh.bin", &[], WriteFileOptions::default())
        .unwrap();
    let ino_c = vfs.open_inode("/coh.bin", true).unwrap();
    let initial = patterned_bytes(256 * 1024, 0x7a);
    for (i, ch) in initial.chunks(DEFAULT_CHUNK_SIZE).enumerate() {
        vfs.write_inode_at(ino_c, (i * DEFAULT_CHUNK_SIZE) as u64, ch)
            .unwrap();
    }
    assert_eq!(vfs.stat_inode(ino_c).unwrap().size, 256 * 1024);

    // Truncate via inode then append more bytes
    vfs.truncate_inode(ino_c, 100 * 1024).unwrap();
    assert_eq!(vfs.stat_inode(ino_c).unwrap().size, 100 * 1024);
    let tail = patterned_bytes(16 * 1024, 0x5c);
    vfs.write_inode_at(ino_c, 100 * 1024, &tail).unwrap();
    assert_eq!(vfs.stat_inode(ino_c).unwrap().size, 116 * 1024);
    let after_trunc = vfs.read_file("/coh.bin").unwrap();
    assert_eq!(&after_trunc[..100 * 1024], &initial[..100 * 1024]);
    assert_eq!(&after_trunc[100 * 1024..], tail.as_slice());

    // Overwrite via `write_file` then `append_inode`
    vfs.write_file("/coh.bin", b"0123456789", WriteFileOptions::default())
        .unwrap();
    assert_eq!(vfs.stat_inode(ino_c).unwrap().size, 10);
    vfs.append_inode(ino_c, b"abcde").unwrap();
    assert_eq!(vfs.stat_inode(ino_c).unwrap().size, 15);
    assert_eq!(vfs.read_file("/coh.bin").unwrap(), b"0123456789abcde");

    // `chmod` and `utimes` invalidate `last_write_node`
    vfs.chmod("/coh.bin", 0o600).unwrap();
    assert_eq!(vfs.stat_inode(ino_c).unwrap().mode, 0o600);
    vfs.utimes("/coh.bin", 1_700_000_000_000, 1_700_000_123_000)
        .unwrap();
    let st_u = vfs.stat_inode(ino_c).unwrap();
    assert_eq!(st_u.atime_ms, 1_700_000_000_000);
    assert_eq!(st_u.mtime_ms, 1_700_000_123_000);
    vfs.close_inode(ino_c);
}

#[test]
fn all_six_vfs_backends_concurrent_shared_path_reads() {
    use nanocell_vfs::{FileType, MkdirOptions, RmOptions};

    // Helper verifying all 7 shared path methods concurrently across 6 threads on a VfsRwLock.
    fn assert_concurrent_path_reads(
        vfs: Arc<VfsRwLock<Box<dyn Vfs>>>,
        file_path: &'static str,
        expected_bytes: Vec<u8>,
        dir_path: &'static str,
        expected_dir_names: Vec<&'static str>,
        symlink_path: Option<(&'static str, &'static str)>,
        missing_path: &'static str,
    ) {
        let threads = 6usize;
        let barrier = Arc::new(Barrier::new(threads));
        let expected_bytes = Arc::new(expected_bytes);
        let expected_dir_names = Arc::new(expected_dir_names);
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let vfs = Arc::clone(&vfs);
            let barrier = Arc::clone(&barrier);
            let expected_bytes = Arc::clone(&expected_bytes);
            let expected_dir_names = Arc::clone(&expected_dir_names);
            handles.push(thread::spawn(move || {
                barrier.wait();
                let g = vfs.read().unwrap();

                let st = g
                    .stat_shared(file_path)
                    .unwrap()
                    .expect("stat_shared must return Some");
                assert_eq!(st.file_type, FileType::File);
                assert_eq!(st.size, expected_bytes.len() as u64);

                let lst = g
                    .lstat_shared(file_path)
                    .unwrap()
                    .expect("lstat_shared must return Some");
                assert_eq!(lst.size, expected_bytes.len() as u64);

                assert_eq!(g.exists_shared(file_path), Some(true));
                assert_eq!(g.exists_shared(missing_path), Some(false));

                let entries = g
                    .readdir_shared(dir_path)
                    .unwrap()
                    .expect("readdir_shared must return Some");
                let names: Vec<String> = entries.into_iter().map(|e| e.name).collect();
                for req in expected_dir_names.iter() {
                    assert!(
                        names.iter().any(|n| n == req),
                        "expected {req} in readdir_shared({dir_path}), got {names:?}"
                    );
                }

                let full = g
                    .read_file_shared(file_path)
                    .unwrap()
                    .expect("read_file_shared must return Some");
                assert_eq!(full, *expected_bytes);

                let off = ((tid * 13) % expected_bytes.len().max(1)) as u64;
                let mut slice = vec![0u8; 32];
                let n = g
                    .read_at_into_shared(file_path, off, &mut slice)
                    .unwrap()
                    .expect("read_at_into_shared must return Some");
                let end = (off as usize + slice.len()).min(expected_bytes.len());
                assert_eq!(n, end - off as usize);
                assert_eq!(&slice[..n], &expected_bytes[off as usize..end]);

                if let Some((link_p, expected_target)) = symlink_path {
                    let link_st = g
                        .lstat_shared(link_p)
                        .unwrap()
                        .expect("lstat_shared on symlink must return Some");
                    assert_eq!(link_st.file_type, FileType::Symlink);
                    let target = g
                        .readlink_shared(link_p)
                        .unwrap()
                        .expect("readlink_shared must return Some");
                    assert_eq!(target, expected_target);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    // 1. MemoryVfs
    {
        let mut mem = MemoryVfs::new();
        let data = patterned_bytes(8192, 0x12);
        mem.mkdir(
            "/dir",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        mem.write_file("/dir/hello.bin", &data, WriteFileOptions::default())
            .unwrap();
        mem.symlink("hello.bin", "/dir/link.bin").unwrap();
        let vfs: Arc<VfsRwLock<Box<dyn Vfs>>> = Arc::new(VfsRwLock::new(Box::new(mem)));
        assert_concurrent_path_reads(
            Arc::clone(&vfs),
            "/dir/hello.bin",
            data.clone(),
            "/dir",
            vec!["hello.bin", "link.bin"],
            Some(("/dir/link.bin", "hello.bin")),
            "/dir/nope.bin",
        );
        // Following symlink via stat_shared / read_file_shared on MemoryVfs also returns Some!
        let g = vfs.read().unwrap();
        assert_eq!(g.read_file_shared("/dir/link.bin").unwrap(), Some(data));
    }

    // 2. SqliteVfs
    {
        let mut sql = SqliteVfs::in_memory().unwrap();
        let data = patterned_bytes(16384, 0x34);
        sql.mkdir(
            "/dir",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        sql.write_file("/dir/hello.bin", &data, WriteFileOptions::default())
            .unwrap();
        sql.symlink("hello.bin", "/dir/link.bin").unwrap();
        let vfs: Arc<VfsRwLock<Box<dyn Vfs>>> = Arc::new(VfsRwLock::new(Box::new(sql)));
        assert_concurrent_path_reads(
            Arc::clone(&vfs),
            "/dir/hello.bin",
            data.clone(),
            "/dir",
            vec!["hello.bin", "link.bin"],
            Some(("/dir/link.bin", "hello.bin")),
            "/dir/nope.bin",
        );
        let g = vfs.read().unwrap();
        assert_eq!(g.read_file_shared("/dir/link.bin").unwrap(), Some(data));
    }

    // 3. HostRoVfs
    {
        let tmp = tempfile::tempdir().unwrap();
        let data = patterned_bytes(12288, 0x56);
        fs::create_dir(tmp.path().join("dir")).unwrap();
        fs::write(tmp.path().join("dir/hello.bin"), &data).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("hello.bin", tmp.path().join("dir/link.bin")).unwrap();

        let ro = HostRoVfs::new(tmp.path()).unwrap();
        let vfs: Arc<VfsRwLock<Box<dyn Vfs>>> = Arc::new(VfsRwLock::new(Box::new(ro)));
        #[cfg(unix)]
        let sym = Some(("/dir/link.bin", "hello.bin"));
        #[cfg(not(unix))]
        let sym = None;
        assert_concurrent_path_reads(
            Arc::clone(&vfs),
            "/dir/hello.bin",
            data.clone(),
            "/dir",
            vec!["hello.bin"],
            sym,
            "/dir/nope.bin",
        );
        #[cfg(unix)]
        {
            let g = vfs.read().unwrap();
            assert_eq!(g.read_file_shared("/dir/link.bin").unwrap(), Some(data));
        }
    }

    // 4. OverlayVfs (lower + upper + whiteout + opaque dir + symlink)
    {
        let lower = tempfile::tempdir().unwrap();
        let lower_data = patterned_bytes(9000, 0x61);
        let upper_data = patterned_bytes(7000, 0x62);
        fs::create_dir_all(lower.path().join("dir")).unwrap();
        fs::write(lower.path().join("dir/lower.bin"), &lower_data).unwrap();
        fs::write(lower.path().join("dir/deleted.bin"), b"gone").unwrap();
        fs::create_dir_all(lower.path().join("opaque_dir")).unwrap();
        fs::write(lower.path().join("opaque_dir/old_lower.txt"), b"hidden").unwrap();

        let mut ov = OverlayVfs::new(OverlayVfsOptions::new(lower.path())).unwrap();
        ov.write_file("/dir/upper.bin", &upper_data, WriteFileOptions::default())
            .unwrap();
        ov.unlink("/dir/deleted.bin").unwrap();
        // Recreate opaque_dir -> opaque tombstone hides old_lower.txt
        ov.rm(
            "/opaque_dir",
            RmOptions {
                recursive: true,
                force: false,
            },
        )
        .unwrap();
        ov.mkdir("/opaque_dir", MkdirOptions::default()).unwrap();
        ov.write_file("/opaque_dir/new_upper.txt", b"fresh", WriteFileOptions::default())
            .unwrap();
        ov.symlink("lower.bin", "/dir/sym_to_lower").unwrap();

        let vfs: Arc<VfsRwLock<Box<dyn Vfs>>> = Arc::new(VfsRwLock::new(Box::new(ov)));
        // Lower file
        assert_concurrent_path_reads(
            Arc::clone(&vfs),
            "/dir/lower.bin",
            lower_data.clone(),
            "/dir",
            vec!["lower.bin", "upper.bin", "sym_to_lower"],
            Some(("/dir/sym_to_lower", "lower.bin")),
            "/dir/deleted.bin",
        );
        // Upper file
        assert_concurrent_path_reads(
            Arc::clone(&vfs),
            "/dir/upper.bin",
            upper_data,
            "/dir",
            vec!["lower.bin", "upper.bin"],
            None,
            "/opaque_dir/old_lower.txt",
        );

        let g = vfs.read().unwrap();
        // Whiteout hides deleted.bin from readdir_shared and stat_shared
        let dir_names: Vec<String> = g
            .readdir_shared("/dir")
            .unwrap()
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(!dir_names.iter().any(|n| n == "deleted.bin"));
        assert_eq!(g.exists_shared("/dir/deleted.bin"), Some(false));

        // Opaque dir hides old_lower.txt and shows new_upper.txt
        let op_names: Vec<String> = g
            .readdir_shared("/opaque_dir")
            .unwrap()
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(op_names, vec!["new_upper.txt".to_string()]);
        assert_eq!(g.exists_shared("/opaque_dir/old_lower.txt"), Some(false));
        assert_eq!(
            g.read_file_shared("/opaque_dir/new_upper.txt").unwrap(),
            Some(b"fresh".to_vec())
        );
        // Cross-layer symlink (upper symlink -> lower file) works under &self!
        assert_eq!(
            g.read_file_shared("/dir/sym_to_lower").unwrap(),
            Some(lower_data)
        );
    }

    // 5. MountVfs (virtual mountpoint merging + inode namespacing) + 6. PolicyVfs (Rw/Ro/List/Deny + symlink escape blocking)
    {
        let host = tempfile::tempdir().unwrap();
        fs::write(host.path().join("host.txt"), b"from-host-ro").unwrap();
        let ro = HostRoVfs::new(host.path()).unwrap();

        let mut root_mem = MemoryVfs::new();
        root_mem
            .mkdir(
                "/rw",
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        root_mem
            .write_file("/rw/pub.txt", b"public-data", WriteFileOptions::default())
            .unwrap();
        root_mem
            .mkdir(
                "/list_dir",
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        root_mem
            .write_file(
                "/list_dir/item.txt",
                b"list-only-secret",
                WriteFileOptions::default(),
            )
            .unwrap();
        root_mem
            .mkdir(
                "/secret",
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        root_mem
            .write_file("/secret/flag.txt", b"TOPSECRET", WriteFileOptions::default())
            .unwrap();
        // Symlink escape attempt from /rw -> /secret/flag.txt
        root_mem
            .symlink("/secret/flag.txt", "/rw/escape_link")
            .unwrap();

        let mut mount = MountVfs::new(Box::new(root_mem));
        mount.mount("/virtual/sub/ro", Box::new(ro)).unwrap();

        // First test MountVfs directly (virtual ancestor stat_shared + readdir_shared merging + inode namespacing)
        {
            let m_lock = VfsRwLock::new(mount);
            {
                let g = m_lock.read().unwrap();
                let vst = g
                    .stat_shared("/virtual/sub")
                    .unwrap()
                    .expect("virtual mount ancestor stat_shared must return Some");
                assert_eq!(vst.file_type, FileType::Dir);
                assert_eq!(g.exists_shared("/virtual/sub"), Some(true));

                let v_entries: Vec<String> = g
                    .readdir_shared("/virtual/sub")
                    .unwrap()
                    .expect("virtual mount ancestor readdir_shared must return Some")
                    .into_iter()
                    .map(|e| e.name)
                    .collect();
                assert_eq!(v_entries, vec!["ro".to_string()]);

                let host_st_shared = g
                    .stat_shared("/virtual/sub/ro/host.txt")
                    .unwrap()
                    .expect("mounted HostRoVfs stat_shared must return Some");
                assert_eq!(
                    g.read_file_shared("/virtual/sub/ro/host.txt").unwrap(),
                    Some(b"from-host-ro".to_vec())
                );
                // Normal non-symlink path on root MemoryVfs (even though MemoryVfs contains a symlink elsewhere!)
                assert_eq!(
                    g.read_file_shared("/rw/pub.txt").unwrap(),
                    Some(b"public-data".to_vec())
                );
                assert_eq!(
                    g.readlink_shared("/rw/escape_link").unwrap(),
                    Some("/secret/flag.txt".to_string())
                );
                // Verify namespaced inode matches `&mut self` stat
                drop(g);
                let host_st_mut = m_lock
                    .write()
                    .unwrap()
                    .stat("/virtual/sub/ro/host.txt")
                    .unwrap();
                assert_eq!(host_st_shared.ino, host_st_mut.ino);
            }

            // Now wrap the exact same MountVfs in PolicyVfs and verify concurrent shared reads + security!
            // Reconstruct fresh MountVfs for PolicyVfs test.
        }

        let mut root_mem2 = MemoryVfs::new();
        root_mem2
            .write_file(
                "/rw/pub.txt",
                b"public-data",
                WriteFileOptions {
                    recursive: true,
                    ..Default::default()
                },
            )
            .unwrap();
        root_mem2
            .write_file(
                "/list_dir/item.txt",
                b"list-only-secret",
                WriteFileOptions {
                    recursive: true,
                    ..Default::default()
                },
            )
            .unwrap();
        root_mem2
            .write_file(
                "/secret/flag.txt",
                b"TOPSECRET",
                WriteFileOptions {
                    recursive: true,
                    ..Default::default()
                },
            )
            .unwrap();
        root_mem2
            .symlink("/secret/flag.txt", "/rw/escape_link")
            .unwrap();

        let mut mount2 = MountVfs::new(Box::new(root_mem2));
        mount2
            .mount("/ro", Box::new(HostRoVfs::new(host.path()).unwrap()))
            .unwrap();

        let policy_vfs = PolicyVfs::new(
            mount2,
            PolicyVfsOptions {
                rules: vec![
                    FsPolicyRule {
                        prefix: "/rw".to_string(),
                        access: FsAccessLevel::Rw,
                    },
                    FsPolicyRule {
                        prefix: "/ro".to_string(),
                        access: FsAccessLevel::Ro,
                    },
                    FsPolicyRule {
                        prefix: "/list_dir".to_string(),
                        access: FsAccessLevel::List,
                    },
                    FsPolicyRule {
                        prefix: "/secret".to_string(),
                        access: FsAccessLevel::Deny,
                    },
                ],
                default_access: FsAccessLevel::List,
                on_audit: None,
            },
        )
        .unwrap();

        let p_lock: Arc<VfsRwLock<Box<dyn Vfs>>> = Arc::new(VfsRwLock::new(Box::new(policy_vfs)));
        let threads = 6usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let p_lock = Arc::clone(&p_lock);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                let g = p_lock.read().unwrap();

                // Rw & Ro allow full shared reads
                assert_eq!(
                    g.read_file_shared("/rw/pub.txt").unwrap(),
                    Some(b"public-data".to_vec())
                );
                assert_eq!(
                    g.read_file_shared("/ro/host.txt").unwrap(),
                    Some(b"from-host-ro".to_vec())
                );
                let mut part = [0u8; 4];
                assert_eq!(
                    g.read_at_into_shared("/ro/host.txt", 5, &mut part).unwrap(),
                    Some(4)
                );
                assert_eq!(&part, b"host");

                // List allows stat_shared + readdir_shared, but DENIES read_file_shared & read_at_into_shared
                let lst = g
                    .stat_shared("/list_dir/item.txt")
                    .unwrap()
                    .expect("List stat_shared must return Some");
                assert_eq!(lst.size, 16);
                let list_ents = g
                    .readdir_shared("/list_dir")
                    .unwrap()
                    .expect("List readdir_shared must return Some");
                assert_eq!(list_ents.len(), 1);
                assert_eq!(list_ents[0].name, "item.txt");
                assert_eq!(
                    g.read_file_shared("/list_dir/item.txt").unwrap_err().code,
                    VfsErrorCode::Eacces
                );
                assert_eq!(
                    g.read_at_into_shared("/list_dir/item.txt", 0, &mut part)
                        .unwrap_err()
                        .code,
                    VfsErrorCode::Eacces
                );

                // Root readdir_shared filters out explicitly denied `/secret` child!
                let root_names: Vec<String> = g
                    .readdir_shared("/")
                    .unwrap()
                    .expect("root readdir_shared must return Some")
                    .into_iter()
                    .map(|e| e.name)
                    .collect();
                assert!(!root_names.iter().any(|n| n == "secret"));
                assert!(root_names.iter().any(|n| n == "rw"));
                assert!(root_names.iter().any(|n| n == "ro"));
                assert!(root_names.iter().any(|n| n == "list_dir"));

                // Direct Deny path is rejected under &self
                assert_eq!(g.exists_shared("/secret/flag.txt"), Some(false));
                assert_eq!(
                    g.stat_shared("/secret/flag.txt").unwrap_err().code,
                    VfsErrorCode::Eacces
                );
                assert_eq!(
                    g.read_file_shared("/secret/flag.txt").unwrap_err().code,
                    VfsErrorCode::Eacces
                );

                // Symlink escape (/rw/escape_link -> /secret/flag.txt) is BLOCKED under &self!
                assert_eq!(g.exists_shared("/rw/escape_link"), Some(false));
                assert_eq!(
                    g.stat_shared("/rw/escape_link").unwrap_err().code,
                    VfsErrorCode::Eacces
                );
                assert_eq!(
                    g.read_file_shared("/rw/escape_link").unwrap_err().code,
                    VfsErrorCode::Eacces
                );
                // lstat_shared + readlink_shared on the link itself (no follow) work in /rw
                assert_eq!(
                    g.lstat_shared("/rw/escape_link")
                        .unwrap()
                        .unwrap()
                        .file_type,
                    FileType::Symlink
                );
                assert_eq!(
                    g.readlink_shared("/rw/escape_link").unwrap(),
                    Some("/secret/flag.txt".to_string())
                );
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }
}
