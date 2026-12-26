use super::*;

#[test]
fn validates_artifact_urls() {
    assert!(validate_remote_url("https://cdn.example.com/unkernel.wasm").is_ok());
    assert!(validate_remote_url("http://127.0.0.1:8080/unkernel.wasm").is_ok());
    assert!(validate_remote_url("http://remote.example.com/unkernel.wasm").is_err());
    assert!(validate_remote_url("file:///etc/passwd").is_err());

    // HTTPS must never downgrade to HTTP or redirect to loopback.
    assert!(validate_redirect_url(true, "https://mirror.example.com/a.wasm").is_ok());
    assert!(validate_redirect_url(true, "http://127.0.0.1:8080/a.wasm").is_err());
    assert!(validate_redirect_url(true, "https://127.0.0.1/a.wasm").is_err());
    assert!(validate_redirect_url(true, "https://localhost/a.wasm").is_err());
    assert!(validate_redirect_url(false, "http://127.0.0.1:9000/a.wasm").is_ok());
}

#[test]
fn cold_and_shared_engines_match_compat_tag_and_cwasm_cache_self_heals() {
    let shared = crate::wasm_os::vm::shared_engine().unwrap();
    let cold = crate::wasm_os::vm::cold_compile_engine().unwrap();
    assert_eq!(engine_compat_tag(&shared), engine_compat_tag(&cold));

    let dir = tempfile::tempdir().unwrap();
    ensure_private_cache_dir(dir.path()).unwrap();

    // 1. Bundle meta round-trip & stat index validation.
    let meta_path = dir.path().join("meta.bin");
    store_bundle_meta(&meta_path, "console=hvc0", b"initrd-bytes", b"disk-bytes").unwrap();
    let meta = try_load_bundle_meta(&meta_path).unwrap();
    assert_eq!(meta.cmdline, "console=hvc0");
    assert_eq!(meta.initrd.as_slice(), b"initrd-bytes");
    assert_eq!(meta.datadisk.as_slice(), b"disk-bytes");

    let target = dir.path().join("sample.bin");
    fs::write(&target, b"hello-artifact").unwrap();
    let digest = sha256_hex(b"hello-artifact");
    write_verified_sha256(dir.path(), &target, &digest);
    assert_eq!(
        try_verified_sha256(dir.path(), &target).as_deref(),
        Some(digest.as_str())
    );
    // Modifying file invalidates the stat fingerprint.
    fs::write(&target, b"hello-artifact-v2").unwrap();
    assert!(try_verified_sha256(dir.path(), &target).is_none());

    // 2. `.cwasm` deserialize_file cache hit and self-heal on corruption (in-process fallback).
    let empty_wasm = b"\0asm\x01\0\0\0";
    let cwasm_path = dir.path().join("tiny.cwasm");
    let inproc_opts = CwasmCompileOptions {
        mode: AotCompileMode::Sequential,
        kernel_opt_level: OptLevel::Speed,
        helper_bin: None,
        avail_mem_bytes: None,
        allow_inproc_under_tight_ram: false,
    };
    let mut compiles = 0usize;
    let _m1 = load_or_compile_cwasm(&shared, &cwasm_path, None, &inproc_opts, || {
        compiles += 1;
        Ok(empty_wasm.to_vec())
    })
    .unwrap();
    assert_eq!(compiles, 1);

    // Second load hits mmap deserialize_file with zero recompilation.
    let _m2 = load_or_compile_cwasm(&shared, &cwasm_path, None, &inproc_opts, || {
        compiles += 1;
        Ok(empty_wasm.to_vec())
    })
    .unwrap();
    assert_eq!(compiles, 1);

    // Corrupt `.cwasm` self-heals cleanly.
    write_atomic(&cwasm_path, b"corrupt-cwasm-payload", true).unwrap();
    let _m3 = load_or_compile_cwasm(&shared, &cwasm_path, None, &inproc_opts, || {
        compiles += 1;
        Ok(empty_wasm.to_vec())
    })
    .unwrap();
    assert_eq!(compiles, 2);
}

#[test]
fn ipv6_brackets_stripped_for_connect_and_no_proxy() {
    assert_eq!(strip_ipv6_brackets("[::1]"), "::1");
    assert_eq!(strip_ipv6_brackets("[2001:db8::1]"), "2001:db8::1");
    assert_eq!(strip_ipv6_brackets("example.com"), "example.com");

    assert!(should_bypass_proxy_with_list("[::1]", "::1"));
    assert!(should_bypass_proxy_with_list("[::1]", "[::1]"));
    assert!(should_bypass_proxy_with_list("::1", "[::1]"));
    assert!(should_bypass_proxy_with_list("[2001:DB8::1]", "localhost,2001:db8::1"));
    assert!(!should_bypass_proxy_with_list("[::1]", "127.0.0.1,localhost"));
}

#[test]
fn memory_cache_isolates_engines_and_invalidates_deleted_distro_file() {
    let dir = tempfile::tempdir().unwrap();
    let distro_file = dir.path().join("custom.erofs");
    fs::write(&distro_file, b"fake-erofs").unwrap();

    let eng1 = Engine::default();
    let eng2 = Engine::default();
    let empty_wasm = b"\0asm\x01\0\0\0";
    let mod1 = Module::new(&eng1, empty_wasm).unwrap();
    let mod2 = Module::new(&eng2, empty_wasm).unwrap();

    let key = MemCacheKey {
        cache_root: dir.path().to_path_buf(),
        effective_bundle_path: None,
        bundle_fp: None,
        distro: "custom".to_string(),
        effective_distro_path: Some(distro_file.clone()),
        distro_fp: disk_file_fingerprint(&distro_file),
        effective_base_url: None,
        p9_mount_opts: KWBOX_9P_MOUNT_OPTS_512K,
        prefer_raw_rootfs: true,
    };
    let art1 = ResolvedArtifacts {
        module: mod1,
        initrd: Arc::new(Vec::new()),
        datadisk_template: Arc::new(Vec::new()),
        cmdline: "e1".to_string(),
        kernel_sha256: "sha1".to_string(),
        distro_file_path: Some(distro_file.clone()),
        distro_name: Some("custom".to_string()),
        distro_sha256: Some("0".repeat(64)),
    };
    let art2 = ResolvedArtifacts {
        module: mod2,
        initrd: Arc::new(Vec::new()),
        datadisk_template: Arc::new(Vec::new()),
        cmdline: "e2".to_string(),
        kernel_sha256: "sha2".to_string(),
        distro_file_path: Some(distro_file.clone()),
        distro_name: Some("custom".to_string()),
        distro_sha256: Some("1".repeat(64)),
    };

    memory_cache_insert(key.clone(), &eng1, art1);
    assert!(memory_cache_lookup(&key, &eng1).is_some());
    // Different Engine must not hit eng1's entry.
    assert!(memory_cache_lookup(&key, &eng2).is_none());

    // Inserting for eng2 must NOT evict eng1's entry.
    memory_cache_insert(key.clone(), &eng2, art2);
    assert_eq!(memory_cache_lookup(&key, &eng1).unwrap().cmdline, "e1");
    assert_eq!(memory_cache_lookup(&key, &eng2).unwrap().cmdline, "e2");

    // Deleting the cached distro file on disk invalidates hits.
    fs::remove_file(&distro_file).unwrap();
    assert!(memory_cache_lookup(&key, &eng1).is_none());
    assert!(memory_cache_lookup(&key, &eng2).is_none());
}

#[test]
fn distro_index_cache_path_keys_mirrors_separately_from_default() {
    let dir = Path::new("/tmp/nc-cache/v0.3.0");
    let default_base = distro_base_url("0.3.0", None);
    assert_eq!(
        distro_index_cache_path(dir, &default_base, None),
        dir.join("distros.json")
    );

    let m1_base = distro_base_url("0.3.0", Some("https://mirror-a.example.com"));
    let m2_base = distro_base_url("0.3.0", Some("https://mirror-b.example.com"));
    let p1 = distro_index_cache_path(dir, &m1_base, Some("https://mirror-a.example.com"));
    let p2 = distro_index_cache_path(dir, &m2_base, Some("https://mirror-b.example.com"));
    assert_ne!(p1, dir.join("distros.json"));
    assert_ne!(p2, dir.join("distros.json"));
    assert_ne!(p1, p2);
    let name1 = p1.file_name().unwrap().to_str().unwrap();
    assert!(name1.starts_with("distros-") && name1.ends_with(".json"));
    assert_eq!(name1.len(), "distros-".len() + 16 + ".json".len());
}

#[test]
fn patch_initrd_kwbox_9p_opts_preserves_length_and_enforces_uniqueness() {
    assert_eq!(KWBOX_9P_MOUNT_OPTS_512K.len(), 120);
    assert_eq!(
        KWBOX_9P_MOUNT_OPTS_512K.len(),
        KWBOX_9P_MOUNT_OPTS_ORIG.len() - 1
    );
    assert!(KWBOX_9P_MOUNT_OPTS_512K.contains("metatimeout=5000"));
    assert!(KWBOX_9P_MOUNT_OPTS_512K.contains("msize=524288"));

    assert_eq!(KWBOX_9P_MOUNT_OPTS_LOOSE.len(), 115);
    assert!(KWBOX_9P_MOUNT_OPTS_LOOSE.len() < KWBOX_9P_MOUNT_OPTS_ORIG.len());
    assert!(KWBOX_9P_MOUNT_OPTS_LOOSE.contains("cache=loose,negtimeout=5000"));
    assert!(KWBOX_9P_MOUNT_OPTS_LOOSE.contains("msize=524288"));
    assert!(!KWBOX_9P_MOUNT_OPTS_LOOSE.contains("metatimeout="));

    // Option selector routes shared RW vs guest-exclusive/RO modes cleanly.
    assert_eq!(select_9p_mount_opts(None), KWBOX_9P_MOUNT_OPTS_512K);
    assert_eq!(select_9p_mount_opts(Some("readahead")), KWBOX_9P_MOUNT_OPTS_512K);
    assert_eq!(select_9p_mount_opts(Some("shared")), KWBOX_9P_MOUNT_OPTS_512K);
    assert_eq!(select_9p_mount_opts(Some("loose")), KWBOX_9P_MOUNT_OPTS_LOOSE);
    assert_eq!(select_9p_mount_opts(Some("RO")), KWBOX_9P_MOUNT_OPTS_LOOSE);
    assert_eq!(select_9p_mount_opts(Some("exclusive")), KWBOX_9P_MOUNT_OPTS_LOOSE);

    let prefix = b"HEADER\x01\x02";
    let suffix = b"\x03\x04TRAILER";
    let mut initrd = Vec::new();
    initrd.extend_from_slice(prefix);
    initrd.extend_from_slice(KWBOX_9P_MOUNT_OPTS_ORIG);
    initrd.extend_from_slice(suffix);

    // Exact-length 512K + metatimeout=5000 replacement preserves total length and surrounding bytes.
    let patched = patch_initrd_kwbox_9p_opts(&initrd, KWBOX_9P_MOUNT_OPTS_512K).unwrap();
    assert_eq!(patched.len(), initrd.len());
    assert_eq!(&patched[..prefix.len()], prefix);
    assert_eq!(
        &patched[prefix.len()..prefix.len() + KWBOX_9P_MOUNT_OPTS_512K.len()],
        KWBOX_9P_MOUNT_OPTS_512K.as_bytes()
    );
    assert_eq!(patched[prefix.len() + KWBOX_9P_MOUNT_OPTS_512K.len()], 0);
    assert_eq!(&patched[patched.len() - suffix.len()..], suffix);

    // `cache=loose,negtimeout=5000` replacement NUL-pads trailing bytes and preserves length.
    let loose = patch_initrd_kwbox_9p_opts(&initrd, KWBOX_9P_MOUNT_OPTS_LOOSE).unwrap();
    assert_eq!(loose.len(), initrd.len());
    assert_eq!(
        &loose[prefix.len()..prefix.len() + KWBOX_9P_MOUNT_OPTS_LOOSE.len()],
        KWBOX_9P_MOUNT_OPTS_LOOSE.as_bytes()
    );
    assert!(
        loose[prefix.len() + KWBOX_9P_MOUNT_OPTS_LOOSE.len()
            ..prefix.len() + KWBOX_9P_MOUNT_OPTS_ORIG.len()]
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(&loose[loose.len() - suffix.len()..], suffix);

    // Shorter replacement zero-pads remaining bytes while preserving exact length.
    let short = patch_initrd_kwbox_9p_opts(&initrd, "msize=524288").unwrap();
    assert_eq!(short.len(), initrd.len());
    assert_eq!(&short[prefix.len()..prefix.len() + 12], b"msize=524288");
    assert!(
        short[prefix.len() + 12..prefix.len() + KWBOX_9P_MOUNT_OPTS_ORIG.len()]
            .iter()
            .all(|&b| b == 0)
    );

    // Too-long replacement or embedded NUL rejected.
    let too_long = "a".repeat(121);
    assert!(patch_initrd_kwbox_9p_opts(&initrd, &too_long).is_none());
    assert!(patch_initrd_kwbox_9p_opts(&initrd, "abc\0def").is_none());

    // Missing pattern rejected.
    assert!(patch_initrd_kwbox_9p_opts(b"no matching string", KWBOX_9P_MOUNT_OPTS_512K).is_none());

    // Uniqueness guard rejects initrd with two occurrences.
    let mut dup = initrd.clone();
    dup.extend_from_slice(KWBOX_9P_MOUNT_OPTS_ORIG);
    assert!(patch_initrd_kwbox_9p_opts(&dup, KWBOX_9P_MOUNT_OPTS_512K).is_none());
}

#[test]
fn persisted_patched_initrd_caches_per_mount_opts_without_rescan() {
    let dir = tempfile::tempdir().unwrap();
    ensure_private_cache_dir(dir.path()).unwrap();

    let mut raw_initrd = Vec::new();
    raw_initrd.extend_from_slice(b"CPIO-PRE");
    raw_initrd.extend_from_slice(KWBOX_9P_MOUNT_OPTS_ORIG);
    raw_initrd.extend_from_slice(b"CPIO-POST");

    let short_sha = "0123456789abcdef";
    let raw_meta_path = dir.path().join(format!("unkernel-meta-{short_sha}.bin"));
    store_bundle_meta(&raw_meta_path, "console=hvc0", &raw_initrd, b"dd").unwrap();

    // First call materializes and persists the 512K/metatimeout=5000 patched initrd.
    let m1 = load_or_materialize_patched_bundle_meta(
        dir.path(),
        short_sha,
        KWBOX_9P_MOUNT_OPTS_512K,
    )
    .unwrap();
    assert!(find_subslice(&m1.initrd, KWBOX_9P_MOUNT_OPTS_512K.as_bytes()).is_some());
    let p512 = patched_bundle_meta_path(dir.path(), short_sha, KWBOX_9P_MOUNT_OPTS_512K);
    assert!(p512.is_file());

    // Switching to `cache=loose` creates a distinct persisted meta sidecar.
    let m_loose = load_or_materialize_patched_bundle_meta(
        dir.path(),
        short_sha,
        KWBOX_9P_MOUNT_OPTS_LOOSE,
    )
    .unwrap();
    assert!(find_subslice(&m_loose.initrd, KWBOX_9P_MOUNT_OPTS_LOOSE.as_bytes()).is_some());
    let ploose = patched_bundle_meta_path(dir.path(), short_sha, KWBOX_9P_MOUNT_OPTS_LOOSE);
    assert_ne!(p512, ploose);
    assert!(ploose.is_file());

    // Removing the raw meta proves subsequent cold starts load directly from the persisted
    // patched meta without needing the raw initrd or re-patching.
    fs::remove_file(&raw_meta_path).unwrap();
    let m2 = load_or_materialize_patched_bundle_meta(
        dir.path(),
        short_sha,
        KWBOX_9P_MOUNT_OPTS_512K,
    )
    .unwrap();
    assert_eq!(m2.initrd.as_slice(), m1.initrd.as_slice());
}

fn make_synthetic_erofs_bytes(size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size.max(4096)];
    buf[..8].copy_from_slice(b"KWDISTRO");
    buf[EROFS_SUPER_OFFSET as usize..EROFS_SUPER_OFFSET as usize + 4]
        .copy_from_slice(&EROFS_SUPER_MAGIC_V1);
    buf[2048..2060].copy_from_slice(b"ROOTFS-DATA!");
    buf
}

#[test]
fn zero_decompression_rootfs_unpacks_gz_and_zst_and_reuses_raw_cache() {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let dir = tempfile::tempdir().unwrap();
    ensure_private_cache_dir(dir.path()).unwrap();

    let raw_bytes = make_synthetic_erofs_bytes(8192);
    let expected_raw_sha = sha256_hex(&raw_bytes);

    // 1. Pure-Rust `.erofs.gz` unpack -> cached raw `.erofs` + instant reuse.
    let gz_path = dir.path().join("alpine-raw.erofs.gz");
    {
        let mut enc = GzEncoder::new(File::create(&gz_path).unwrap(), Compression::fast());
        enc.write_all(&raw_bytes).unwrap();
        enc.finish().unwrap();
    }
    assert!(is_direct_distro_file_arg("alpine-raw.erofs.gz"));
    assert!(is_direct_distro_file_arg("alpine-raw.erofs.zst"));

    let (unpacked_gz, sha_gz) = materialize_direct_distro_path(dir.path(), &gz_path).unwrap();
    assert_eq!(sha_gz.as_deref(), Some(expected_raw_sha.as_str()));
    assert_eq!(fs::read(&unpacked_gz).unwrap(), raw_bytes);
    assert!(has_erofs_superblock_magic(&unpacked_gz));

    // Second call reuses the already-unpacked raw `.erofs` on disk.
    let (unpacked_gz2, sha_gz2) = materialize_direct_distro_path(dir.path(), &gz_path).unwrap();
    assert_eq!(unpacked_gz2, unpacked_gz);
    assert_eq!(sha_gz2, sha_gz);

    // 2. In-process `zstd` `.erofs.zst` unpack (works without external `zstd` CLI).
    {
        let zst_path = dir.path().join("debian-raw.erofs.zst");
        let compressed = zstd::stream::encode_all(raw_bytes.as_slice(), 3).unwrap();
        fs::write(&zst_path, &compressed).unwrap();

        let (unpacked_zst, sha_zst) =
            materialize_direct_distro_path(dir.path(), &zst_path).unwrap();
        assert_eq!(sha_zst.as_deref(), Some(expected_raw_sha.as_str()));
        assert_eq!(fs::read(&unpacked_zst).unwrap(), raw_bytes);
        assert!(has_erofs_superblock_magic(&unpacked_zst));
    }

    // 3. Rejects non-EROFS payload even if validly compressed.
    let bad_gz = dir.path().join("bad-raw.erofs.gz");
    {
        let mut enc = GzEncoder::new(File::create(&bad_gz).unwrap(), Compression::fast());
        enc.write_all(&vec![0xAAu8; 4096]).unwrap();
        enc.finish().unwrap();
    }
    assert!(materialize_direct_distro_path(dir.path(), &bad_gz).is_err());

    // 4. Backwards-compatible `DistroEntry` deserialization (old & new schemas).
    let legacy: DistroIndex = serde_json::from_str(
        r#"{"distros":[{"name":"alpine","file":"alpine.erofs","size":4096,"sha256":"0000000000000000000000000000000000000000000000000000000000000000"}]}"#,
    )
    .unwrap();
    assert!(validate_distro_entry(&legacy.distros[0]).is_ok());
    assert!(legacy.distros[0].raw_zst_file.is_none());

    let with_raw: DistroIndex = serde_json::from_str(&format!(
        r#"{{"distros":[{{"name":"alpine","file":"alpine.erofs","size":4096,"sha256":"{}","raw_file":"alpine-raw.erofs","raw_size":8192,"raw_sha256":"{}","raw_zst_file":"alpine-raw.erofs.zst","raw_zst_size":1024,"raw_zst_sha256":"{}"}}]}}"#,
        "a".repeat(64),
        expected_raw_sha,
        "b".repeat(64)
    ))
    .unwrap();
    assert!(validate_distro_entry(&with_raw.distros[0]).is_ok());

    // 5. Env toggle for preferring raw rootfs defaults to true and respects opt-out.
    assert!(prefer_raw_rootfs_with_value(None));
    assert!(prefer_raw_rootfs_with_value(Some("1")));
    assert!(!prefer_raw_rootfs_with_value(Some("0")));
    assert!(!prefer_raw_rootfs_with_value(Some("false")));
}

#[test]
fn named_distro_resolves_prestaged_raw_or_falls_back_to_cluster_erofs() {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    ensure_private_cache_dir(dir.path()).unwrap();

    let cluster_bytes = make_synthetic_erofs_bytes(4096);
    let cluster_sha = sha256_hex(&cluster_bytes);
    let cluster_path = dir.path().join("alpine.erofs");
    write_atomic(&cluster_path, &cluster_bytes, true).unwrap();

    let raw_bytes = make_synthetic_erofs_bytes(8192);
    let raw_sha = sha256_hex(&raw_bytes);

    // Write a legacy distros.json (no `raw_*` fields) for offline resolution.
    let index_json = format!(
        r#"{{"distros":[{{"name":"alpine","file":"alpine.erofs","size":{},"sha256":"{}"}}]}}"#,
        cluster_bytes.len(),
        cluster_sha
    );
    fs::write(dir.path().join("distros.json"), index_json).unwrap();

    // 1. With no raw image present, resolves standard cluster-zstd `alpine.erofs`.
    let (p_std, name_std, sha_std) = resolve_distro_file(
        "alpine",
        None,
        dir.path(),
        "0.3.0-test",
        None,
        true,
        true,
        rt.handle(),
    )
    .unwrap();
    assert_eq!(p_std.as_deref(), Some(cluster_path.as_path()));
    assert_eq!(name_std.as_deref(), Some("alpine"));
    assert_eq!(sha_std.as_deref(), Some(cluster_sha.as_str()));

    // 2. Pre-staging private `alpine-raw.erofs.gz` unpacks once & serves raw `.erofs`.
    let gz_wire = dir.path().join("alpine-raw.erofs.gz");
    {
        let f = File::create(&gz_wire).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        let mut enc = GzEncoder::new(f, Compression::fast());
        enc.write_all(&raw_bytes).unwrap();
        enc.finish().unwrap();
    }
    let (p_raw, name_raw, sha_raw) = resolve_distro_file(
        "alpine",
        None,
        dir.path(),
        "0.3.0-test",
        None,
        true,
        true,
        rt.handle(),
    )
    .unwrap();
    assert_eq!(name_raw.as_deref(), Some("alpine"));
    assert_eq!(sha_raw.as_deref(), Some(raw_sha.as_str()));
    let unpacked = p_raw.unwrap();
    assert_ne!(unpacked, cluster_path);
    assert_eq!(fs::read(&unpacked).unwrap(), raw_bytes);

    // 3. Disabling raw rootfs preference (`prefer_raw_rootfs = false`) selects cluster `.erofs`.
    let (p_optout, _, sha_optout) = resolve_distro_file(
        "alpine",
        None,
        dir.path(),
        "0.3.0-test",
        None,
        true,
        false,
        rt.handle(),
    )
    .unwrap();
    assert_eq!(p_optout.as_deref(), Some(cluster_path.as_path()));
    assert_eq!(sha_optout.as_deref(), Some(cluster_sha.as_str()));
}

#[test]
fn custom_distro_sha256_computes_and_caches_in_stat_index() {
    let dir = tempfile::tempdir().unwrap();
    ensure_private_cache_dir(dir.path()).unwrap();
    let img = dir.path().join("custom.erofs");
    fs::write(&img, b"custom-distro-v1").unwrap();

    let expected_v1 = sha256_hex(b"custom-distro-v1");
    assert_eq!(
        resolve_or_compute_verified_sha256(dir.path(), &img).as_deref(),
        Some(expected_v1.as_str())
    );
    // Cached in stat index on second lookup.
    assert_eq!(
        try_verified_sha256(dir.path(), &img).as_deref(),
        Some(expected_v1.as_str())
    );

    // Replacing file with same length updates SHA-256.
    let tmp = dir.path().join("custom.erofs.new");
    fs::write(&tmp, b"custom-distro-v2").unwrap();
    fs::rename(&tmp, &img).unwrap();
    let expected_v2 = sha256_hex(b"custom-distro-v2");
    assert_ne!(expected_v1, expected_v2);
    assert_eq!(
        resolve_or_compute_verified_sha256(dir.path(), &img).as_deref(),
        Some(expected_v2.as_str())
    );
}

fn build_test_adder_wasm(extra_funcs: u32) -> Vec<u8> {
    use wasm_encoder::{
        CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
        Module as WasmModule, TypeSection, ValType,
    };

    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I32]);

    let mut funcs = FunctionSection::new();
    let mut codes = CodeSection::new();
    let total = 1 + extra_funcs;
    for i in 0..total {
        funcs.function(0);
        let mut f = Function::new([]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Add);
        if i > 0 {
            f.instruction(&Instruction::I32Const(i as i32));
            f.instruction(&Instruction::I32Xor);
        }
        f.instruction(&Instruction::End);
        codes.function(&f);
    }

    let mut exports = ExportSection::new();
    exports.export("add", ExportKind::Func, 0);

    let mut m = WasmModule::new();
    m.section(&types);
    m.section(&funcs);
    m.section(&exports);
    m.section(&codes);
    m.finish()
}

fn run_test_adder(engine: &Engine, module: &Module, a: i32, b: i32) -> i32 {
    let mut store = wasmtime::Store::new(engine, ());
    store.set_epoch_deadline(1);
    let inst = wasmtime::Instance::new(&mut store, module, &[]).unwrap();
    let func = inst
        .get_typed_func::<(i32, i32), i32>(&mut store, "add")
        .unwrap();
    func.call(&mut store, (a, b)).unwrap()
}

fn current_process_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct RusageInfoV2 {
            ri_uuid: [u8; 16],
            ri_user_time: u64,
            ri_system_time: u64,
            ri_pkg_idle_wkups: u64,
            ri_interrupt_wkups: u64,
            ri_pageins: u64,
            ri_wired_size: u64,
            ri_resident_size: u64,
            ri_phys_footprint: u64,
            ri_proc_start_abstime: u64,
            ri_proc_exit_abstime: u64,
            ri_child_user_time: u64,
            ri_child_system_time: u64,
            ri_child_pkg_idle_wkups: u64,
            ri_child_interrupt_wkups: u64,
            ri_child_pageins: u64,
            ri_child_elapsed_abstime: u64,
            ri_diskio_bytesread: u64,
            ri_diskio_byteswritten: u64,
        }
        unsafe extern "C" {
            fn proc_pid_rusage(pid: i32, flavor: i32, buffer: *mut core::ffi::c_void) -> i32;
        }
        const RUSAGE_INFO_V2: i32 = 2;
        let mut info = std::mem::MaybeUninit::<RusageInfoV2>::zeroed();
        // SAFETY: `proc_pid_rusage` populates `RusageInfoV2` for the current PID.
        let rc = unsafe {
            proc_pid_rusage(
                std::process::id() as i32,
                RUSAGE_INFO_V2,
                info.as_mut_ptr().cast::<core::ffi::c_void>(),
            )
        };
        if rc == 0 {
            // SAFETY: `proc_pid_rusage` returned 0, initializing `info`.
            let info = unsafe { info.assume_init() };
            return Some(info.ri_phys_footprint.max(info.ri_resident_size));
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let statm = fs::read_to_string("/proc/self/statm").ok()?;
        let resident_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
        // SAFETY: `sysconf(_SC_PAGESIZE)` is infallible on Linux.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        (page_size > 0).then(|| resident_pages.saturating_mul(page_size as u64))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

#[test]
fn aot_compile_mode_auto_detects_container_and_host_ram() {
    assert_eq!(parse_cgroup_memory_limit("max\n"), None);
    assert_eq!(parse_cgroup_memory_limit("9223372036854771712\n"), None);
    assert_eq!(parse_cgroup_memory_limit("268435456\n"), Some(256 << 20));
    assert_eq!(parse_cgroup_memory_limit("536870912"), Some(512 << 20));

    let meminfo = "MemTotal:       16384000 kB\nMemFree:         1024000 kB\nMemAvailable:    2048000 kB\n";
    assert_eq!(parse_proc_meminfo_bytes(meminfo), Some(2048000 * 1024));
    let meminfo_total_only = "MemTotal:        524288 kB\n";
    assert_eq!(
        parse_proc_meminfo_bytes(meminfo_total_only),
        Some(524288 * 1024)
    );

    // Explicit overrides take precedence.
    assert_eq!(
        select_aot_compile_mode(Some("0"), Some(256 << 20)),
        AotCompileMode::Parallel
    );
    assert_eq!(
        select_aot_compile_mode(Some("1"), Some(16 << 30)),
        AotCompileMode::Sequential
    );
    assert_eq!(
        select_aot_compile_mode(Some("ultra"), Some(16 << 30)),
        AotCompileMode::UltraLowMem
    );

    // Auto-selection based on host/container RAM.
    assert_eq!(
        select_aot_compile_mode(None, Some(256 << 20)),
        AotCompileMode::UltraLowMem
    );
    assert_eq!(
        select_aot_compile_mode(None, Some(512 << 20)),
        AotCompileMode::UltraLowMem
    );
    assert_eq!(
        select_aot_compile_mode(None, Some(1 << 30)),
        AotCompileMode::Sequential
    );
    assert_eq!(
        select_aot_compile_mode(None, Some(2 << 30)),
        AotCompileMode::Sequential
    );
    assert_eq!(
        select_aot_compile_mode(None, None),
        AotCompileMode::Sequential
    );
    assert_eq!(
        select_aot_compile_mode(Some("auto"), Some(8 << 30)),
        AotCompileMode::Parallel
    );

    #[cfg(any(unix, windows))]
    assert!(
        detect_available_host_memory_bytes().is_some_and(|b| b > 0),
        "cross-OS HostMemoryProbe host memory detection should succeed"
    );
}

#[test]
fn inproc_memory_trim_fallback_and_ultra_low_mem_deserialize_into_shared_engine() {
    let shared = crate::wasm_os::vm::shared_engine().unwrap();
    let wasm = build_test_adder_wasm(64);
    let dir = tempfile::tempdir().unwrap();
    ensure_private_cache_dir(dir.path()).unwrap();

    // 1. Sequential in-process fallback + memory trim.
    let seq_path = dir.path().join("inproc-seq.cwasm");
    let seq_opts = CwasmCompileOptions {
        mode: AotCompileMode::Sequential,
        kernel_opt_level: OptLevel::Speed,
        helper_bin: None,
        avail_mem_bytes: Some(1 << 30),
        allow_inproc_under_tight_ram: false,
    };
    let m_seq = load_or_compile_cwasm(&shared, &seq_path, None, &seq_opts, || Ok(wasm.clone()))
        .unwrap();
    assert_eq!(run_test_adder(&shared, &m_seq, 19, 23), 42);
    assert_eq!(
        Engine::detect_precompiled_file(&seq_path).unwrap(),
        Some(Precompiled::Module)
    );

    // 2. UltraLowMem (`OptLevel::SpeedAndSize` + `SinglePass`) deserializes cleanly into `shared_engine()`
    // when explicit in-process override is enabled.
    let ultra_path = dir.path().join("inproc-ultra.cwasm");
    let ultra_opts = CwasmCompileOptions {
        mode: AotCompileMode::UltraLowMem,
        kernel_opt_level: OptLevel::SpeedAndSize,
        helper_bin: None,
        avail_mem_bytes: Some(256 << 20),
        allow_inproc_under_tight_ram: true,
    };
    let m_ultra =
        load_or_compile_cwasm(&shared, &ultra_path, None, &ultra_opts, || Ok(wasm.clone()))
            .unwrap();
    assert_eq!(run_test_adder(&shared, &m_ultra, 10, 32), 42);

    // Direct smoke call of platform memory-trim hook.
    trim_process_memory_after_aot();
}

#[test]
fn tight_ram_refuses_inproc_compile_and_selects_speed_and_size_opt_level() {
    // 1. `NANOCELL_OS_KERNEL_OPT_LEVEL` auto-defaults to `SpeedAndSize` on Tiny256/Tight512
    //    and honors explicit overrides (`speed`, `speed-and-size`, `none`).
    assert_eq!(
        select_kernel_opt_level(None, AotCompileMode::UltraLowMem, Some(256 << 20)),
        OptLevel::SpeedAndSize
    );
    assert_eq!(
        select_kernel_opt_level(None, AotCompileMode::Sequential, Some(512 << 20)),
        OptLevel::SpeedAndSize
    );
    assert_eq!(
        select_kernel_opt_level(None, AotCompileMode::Sequential, Some(768 << 20)),
        OptLevel::SpeedAndSize
    );
    assert_eq!(
        select_kernel_opt_level(None, AotCompileMode::Sequential, Some(1 << 30)),
        OptLevel::Speed
    );
    assert_eq!(
        select_kernel_opt_level(None, AotCompileMode::Parallel, Some(8 << 30)),
        OptLevel::Speed
    );
    assert_eq!(
        select_kernel_opt_level(Some("speed-and-size"), AotCompileMode::Parallel, Some(8 << 30)),
        OptLevel::SpeedAndSize
    );
    assert_eq!(
        select_kernel_opt_level(Some("speed"), AotCompileMode::UltraLowMem, Some(256 << 20)),
        OptLevel::Speed
    );
    assert_eq!(opt_level_cli_arg(OptLevel::Speed), "speed");
    assert_eq!(opt_level_cli_arg(OptLevel::SpeedAndSize), "speed-and-size");

    // 2. Under Tiny256 (256 MiB) and Tight512 (512 MiB), `load_or_compile_cwasm` MUST refuse
    //    in-process compilation when no prebuilt `.cwasm` exists and no helper binary works.
    let shared = crate::wasm_os::vm::shared_engine().unwrap();
    let wasm = build_test_adder_wasm(4);
    let dir = tempfile::tempdir().unwrap();
    ensure_private_cache_dir(dir.path()).unwrap();

    for ram_bytes in [256u64 << 20, 512u64 << 20, 768u64 << 20] {
        let no_helper = CwasmCompileOptions {
            mode: AotCompileMode::UltraLowMem,
            kernel_opt_level: OptLevel::SpeedAndSize,
            helper_bin: None,
            avail_mem_bytes: Some(ram_bytes),
            allow_inproc_under_tight_ram: false,
        };
        let dest = dir.path().join(format!("tight-nohelper-{ram_bytes}.cwasm"));
        let mut prepared = false;
        let err = load_or_compile_cwasm(&shared, &dest, None, &no_helper, || {
            prepared = true;
            Ok(wasm.clone())
        })
        .unwrap_err();
        assert!(
            !prepared,
            "must fail fast before allocating wasm_bytes when helper is absent under tight RAM"
        );
        assert!(
            err.to_string().contains("refusing in-process"),
            "unexpected error: {err:#}"
        );

        // Failing helper binary under tight RAM also refuses unsafe in-process fallback.
        let bad_helper = CwasmCompileOptions {
            mode: AotCompileMode::UltraLowMem,
            kernel_opt_level: OptLevel::SpeedAndSize,
            helper_bin: Some(dir.path().join("missing-helper")),
            avail_mem_bytes: Some(ram_bytes),
            allow_inproc_under_tight_ram: false,
        };
        let dest2 = dir.path().join(format!("tight-badhelper-{ram_bytes}.cwasm"));
        let err2 = load_or_compile_cwasm(&shared, &dest2, None, &bad_helper, || {
            Ok(wasm.clone())
        })
        .unwrap_err();
        assert!(
            err2.to_string().contains("refusing unsafe in-process"),
            "unexpected error: {err2:#}"
        );
    }
}

#[test]
fn prebuilt_shorthand_arch_and_headless_cwasm_discovery_loads_zero_copy_from_bundle_and_cache_dir()
{
    let shared = crate::wasm_os::vm::shared_engine().unwrap();
    let compat_tag = engine_compat_tag(&shared);
    let arch = std::env::consts::ARCH;
    let wasm = build_test_adder_wasm(8);
    let valid_cwasm = shared.precompile_module(&wasm).unwrap();

    let cache_dir = tempfile::tempdir().unwrap();
    ensure_private_cache_dir(cache_dir.path()).unwrap();
    let bundle_dir = tempfile::tempdir().unwrap();

    // Tight-RAM options with NO helper binary: proves prebuilt discovery succeeds with ZERO
    // compilation even in a 256 MiB container without `nanocell_cwasm_precompile`.
    let tight_opts = CwasmCompileOptions {
        mode: AotCompileMode::UltraLowMem,
        kernel_opt_level: OptLevel::SpeedAndSize,
        helper_bin: None,
        avail_mem_bytes: Some(256 << 20),
        allow_inproc_under_tight_ram: false,
    };

    // 1. Pre-shipped `unkernel.<arch>.cwasm` in `bundle_dir` with matching `.compat` sidecar.
    let full_prebuilt = bundle_dir.path().join(format!("unkernel.{arch}.cwasm"));
    fs::write(&full_prebuilt, &valid_cwasm).unwrap();
    fs::write(
        sidecar_path_with_suffix(&full_prebuilt, ".compat"),
        format!("{arch}-{}-{compat_tag}\n", std::env::consts::OS),
    )
    .unwrap();

    let ctx_full = PrebuiltCwasmContext {
        bundle_dir: Some(bundle_dir.path()),
        cache_dir: Some(cache_dir.path()),
        bundle_stem: Some("unkernel"),
        bundle_sha256: None,
        compat_tag: &compat_tag,
        prebuilt_dir_override: None,
        expected_cwasm_sha256: None,
    };
    let dest_full = cache_dir.path().join("loaded-full.cwasm");
    let m_full = load_or_compile_cwasm(&shared, &dest_full, Some(&ctx_full), &tight_opts, || {
        panic!("prebuilt unkernel.<arch>.cwasm must not trigger compilation")
    })
    .unwrap();
    assert_eq!(run_test_adder(&shared, &m_full, 20, 22), 42);

    // 2. `unkernel-headless` stem MUST NOT accidentally pick up `unkernel.<arch>.cwasm`;
    //    it discovers `unkernel-headless.<arch>.cwasm` from `cache_dir` instead.
    let ctx_headless = PrebuiltCwasmContext {
        bundle_dir: Some(bundle_dir.path()),
        cache_dir: Some(cache_dir.path()),
        bundle_stem: Some("unkernel-headless"),
        bundle_sha256: None,
        compat_tag: &compat_tag,
        prebuilt_dir_override: None,
        expected_cwasm_sha256: None,
    };
    let dest_hl_miss = cache_dir.path().join("loaded-hl-miss.cwasm");
    assert!(
        load_or_compile_cwasm(&shared, &dest_hl_miss, Some(&ctx_headless), &tight_opts, || {
            Ok(wasm.clone())
        })
        .is_err(),
        "unkernel-headless must not load full unkernel.<arch>.cwasm"
    );

    let headless_prebuilt = cache_dir
        .path()
        .join(format!("unkernel-headless.{arch}.cwasm"));
    fs::write(&headless_prebuilt, &valid_cwasm).unwrap();
    let dest_hl_hit = cache_dir.path().join("loaded-hl-hit.cwasm");
    let m_hl = load_or_compile_cwasm(&shared, &dest_hl_hit, Some(&ctx_headless), &tight_opts, || {
        panic!("prebuilt unkernel-headless.<arch>.cwasm must not trigger compilation")
    })
    .unwrap();
    assert_eq!(run_test_adder(&shared, &m_hl, 13, 29), 42);

    // 3. Mismatched `.compat` sidecar rejects `unkernel-headless.<arch>.cwasm`.
    fs::write(
        sidecar_path_with_suffix(&headless_prebuilt, ".compat"),
        "deadbeefdeadbeef\n",
    )
    .unwrap();
    let dest_hl_bad = cache_dir.path().join("loaded-hl-bad-compat.cwasm");
    assert!(
        load_or_compile_cwasm(&shared, &dest_hl_bad, Some(&ctx_headless), &tight_opts, || {
            Ok(wasm.clone())
        })
        .is_err(),
        "mismatched .compat sidecar must reject prebuilt .cwasm"
    );
}

#[test]
fn prebuilt_cwasm_discovery_validates_and_self_heals_on_corruption_or_mismatch() {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let shared = crate::wasm_os::vm::shared_engine().unwrap();
    let compat_tag = engine_compat_tag(&shared);
    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;
    let wasm = build_test_adder_wasm(16);
    let valid_cwasm = shared.precompile_module(&wasm).unwrap();
    let valid_cwasm_sha = sha256_hex(&valid_cwasm);
    let bundle_sha = "a".repeat(64);

    let cache_dir = tempfile::tempdir().unwrap();
    ensure_private_cache_dir(cache_dir.path()).unwrap();
    let prebuilt_dir = tempfile::tempdir().unwrap();

    let inproc_opts = CwasmCompileOptions {
        mode: AotCompileMode::Sequential,
        kernel_opt_level: OptLevel::Speed,
        helper_bin: None,
        avail_mem_bytes: None,
        allow_inproc_under_tight_ram: false,
    };

    // 1. Valid pre-distributed `unkernel-{arch}-{os}-{compat_tag}.cwasm` + `.sha256` + `.bundle.sha256`:
    // loads with ZERO compilation (`prepare_wasm` is never called).
    let prebuilt_path = prebuilt_dir
        .path()
        .join(format!("unkernel-{arch}-{os}-{compat_tag}.cwasm"));
    fs::write(&prebuilt_path, &valid_cwasm).unwrap();
    fs::write(
        sidecar_path_with_suffix(&prebuilt_path, ".sha256"),
        format!("{valid_cwasm_sha}  unkernel.cwasm\n"),
    )
    .unwrap();
    fs::write(
        sidecar_path_with_suffix(&prebuilt_path, ".bundle.sha256"),
        format!("{bundle_sha}\n"),
    )
    .unwrap();

    let ctx = PrebuiltCwasmContext {
        bundle_dir: None,
        cache_dir: None,
        bundle_stem: None,
        bundle_sha256: Some(&bundle_sha),
        compat_tag: &compat_tag,
        prebuilt_dir_override: Some(prebuilt_dir.path()),
        expected_cwasm_sha256: Some(&valid_cwasm_sha),
    };
    let cache_1 = cache_dir.path().join("hit-raw.cwasm");
    let mut compiles = 0usize;
    let m1 = load_or_compile_cwasm(&shared, &cache_1, Some(&ctx), &inproc_opts, || {
        compiles += 1;
        Ok(wasm.clone())
    })
    .unwrap();
    assert_eq!(compiles, 0, "valid prebuilt .cwasm must skip compilation");
    assert_eq!(run_test_adder(&shared, &m1, 7, 35), 42);

    // 2. Compressed `.cwasm.gz` sidecar unpacks, verifies, and skips compilation.
    fs::remove_file(&prebuilt_path).unwrap();
    let _ = fs::remove_file(sidecar_path_with_suffix(&prebuilt_path, ".sha256"));
    let _ = fs::remove_file(sidecar_path_with_suffix(&prebuilt_path, ".bundle.sha256"));
    let gz_path = prebuilt_dir
        .path()
        .join(format!("unkernel-{arch}-{os}-{compat_tag}.cwasm.gz"));
    {
        let mut enc = GzEncoder::new(File::create(&gz_path).unwrap(), Compression::fast());
        enc.write_all(&valid_cwasm).unwrap();
        enc.finish().unwrap();
    }
    let cache_2 = cache_dir.path().join("hit-gz.cwasm");
    let m2 = load_or_compile_cwasm(&shared, &cache_2, Some(&ctx), &inproc_opts, || {
        compiles += 1;
        Ok(wasm.clone())
    })
    .unwrap();
    assert_eq!(compiles, 0, "valid prebuilt .cwasm.gz must skip compilation");
    assert_eq!(run_test_adder(&shared, &m2, 11, 31), 42);
    fs::remove_file(&gz_path).unwrap();

    // 3. Corrupt prebuilt `.cwasm` self-heals to fresh compile (without deleting user source).
    fs::write(&prebuilt_path, b"not-a-valid-cwasm-elf").unwrap();
    let ctx_no_pin = PrebuiltCwasmContext {
        bundle_dir: None,
        cache_dir: None,
        bundle_stem: None,
        bundle_sha256: Some(&bundle_sha),
        compat_tag: &compat_tag,
        prebuilt_dir_override: Some(prebuilt_dir.path()),
        expected_cwasm_sha256: None,
    };
    let cache_3 = cache_dir.path().join("heal-corrupt.cwasm");
    let m3 = load_or_compile_cwasm(&shared, &cache_3, Some(&ctx_no_pin), &inproc_opts, || {
        compiles += 1;
        Ok(wasm.clone())
    })
    .unwrap();
    assert_eq!(compiles, 1, "corrupt prebuilt must self-heal via compile");
    assert_eq!(run_test_adder(&shared, &m3, 20, 22), 42);
    assert!(
        prebuilt_path.is_file(),
        "self-healing must never delete user's prebuilt source file"
    );

    // 4. SHA-256 sidecar mismatch rejected & self-heals.
    fs::write(&prebuilt_path, &valid_cwasm).unwrap();
    fs::write(
        sidecar_path_with_suffix(&prebuilt_path, ".sha256"),
        format!("{}\n", "0".repeat(64)),
    )
    .unwrap();
    let cache_4 = cache_dir.path().join("heal-sha.cwasm");
    let m4 = load_or_compile_cwasm(&shared, &cache_4, Some(&ctx_no_pin), &inproc_opts, || {
        compiles += 1;
        Ok(wasm.clone())
    })
    .unwrap();
    assert_eq!(compiles, 2, "SHA-256 mismatch must self-heal via compile");
    assert_eq!(run_test_adder(&shared, &m4, 1, 41), 42);
    let _ = fs::remove_file(sidecar_path_with_suffix(&prebuilt_path, ".sha256"));

    // 5. Bundle SHA-256 binding mismatch rejected & self-heals.
    fs::write(
        sidecar_path_with_suffix(&prebuilt_path, ".bundle.sha256"),
        format!("{}\n", "b".repeat(64)),
    )
    .unwrap();
    let cache_5 = cache_dir.path().join("heal-bundle-sha.cwasm");
    let m5 = load_or_compile_cwasm(&shared, &cache_5, Some(&ctx_no_pin), &inproc_opts, || {
        compiles += 1;
        Ok(wasm.clone())
    })
    .unwrap();
    assert_eq!(compiles, 3, "bundle SHA mismatch must self-heal via compile");
    assert_eq!(run_test_adder(&shared, &m5, 2, 40), 42);
    let _ = fs::remove_file(sidecar_path_with_suffix(&prebuilt_path, ".bundle.sha256"));

    // 6. Valid Wasmtime ELF compiled with INCOMPATIBLE tunables (`epoch_interruption(false)`):
    // passes `detect_precompiled_file`, rejected by `Module::deserialize_file`, self-heals!
    let mut incompat_cfg = crate::wasm_os::vm::base_vm_config();
    incompat_cfg.epoch_interruption(false);
    let incompat_engine = Engine::new(&incompat_cfg).unwrap();
    let incompat_cwasm = incompat_engine.precompile_module(&wasm).unwrap();
    fs::write(&prebuilt_path, &incompat_cwasm).unwrap();
    assert_eq!(
        Engine::detect_precompiled_file(&prebuilt_path).unwrap(),
        Some(Precompiled::Module)
    );
    let cache_6 = cache_dir.path().join("heal-incompat.cwasm");
    let m6 = load_or_compile_cwasm(&shared, &cache_6, Some(&ctx_no_pin), &inproc_opts, || {
        compiles += 1;
        Ok(wasm.clone())
    })
    .unwrap();
    assert_eq!(
        compiles, 4,
        "incompatible prebuilt .cwasm must self-heal via compile"
    );
    assert_eq!(run_test_adder(&shared, &m6, 3, 39), 42);
}

#[test]
fn subprocess_precompile_produces_loadable_cwasm_and_keeps_parent_rss_tiny() {
    let shared = crate::wasm_os::vm::shared_engine().unwrap();
    let dir = tempfile::tempdir().unwrap();
    ensure_private_cache_dir(dir.path()).unwrap();

    // Locate the compiled `nanocell_cwasm_precompile` binary alongside the test executable
    // (or in `target/{debug,release}` via `CARGO_MANIFEST_DIR`).
    let helper_bin = find_cwasm_precompile_binary().or_else(|| {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir.parent()?.parent()?;
        let profile = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        let cand = workspace_root
            .join("target")
            .join(profile)
            .join(PRECOMPILE_HELPER_BIN_NAME);
        cand.is_file().then_some(cand)
    });

    let wasm = build_test_adder_wasm(256);

    // Test graceful fallback when a helper path is invalid/non-zero exit (on 1 GiB medium RAM).
    let bad_helper_opts = CwasmCompileOptions {
        mode: AotCompileMode::Sequential,
        kernel_opt_level: OptLevel::Speed,
        helper_bin: Some(dir.path().join("nonexistent-helper-bin")),
        avail_mem_bytes: Some(1 << 30),
        allow_inproc_under_tight_ram: false,
    };
    let fallback_path = dir.path().join("fallback.cwasm");
    let m_fb =
        load_or_compile_cwasm(&shared, &fallback_path, None, &bad_helper_opts, || {
            Ok(wasm.clone())
        })
        .unwrap();
    assert_eq!(run_test_adder(&shared, &m_fb, 12, 30), 42);

    let Some(helper_bin) = helper_bin else {
        // When `cargo test --lib` runs without having built `--bin nanocell_cwasm_precompile`
        // yet, skip the live child spawn assertion cleanly while still testing fallback above.
        return;
    };

    // 1. Live isolated subprocess compile (Sequential) + parent RSS delta check.
    let rss_before = current_process_rss_bytes();
    let sub_path = dir.path().join("subproc-seq.cwasm");
    let sub_opts = CwasmCompileOptions {
        mode: AotCompileMode::Sequential,
        kernel_opt_level: OptLevel::Speed,
        helper_bin: Some(helper_bin.clone()),
        avail_mem_bytes: Some(1 << 30),
        allow_inproc_under_tight_ram: false,
    };
    let wasm_input = dir.path().join("subproc-in.wasm");
    write_atomic(&wasm_input, &wasm, true).unwrap();
    let m_direct =
        try_precompile_cwasm_in_subprocess(&shared, &helper_bin, &wasm_input, &sub_path, &sub_opts)
            .expect("subprocess precompiler should produce a valid .cwasm");
    assert_eq!(
        Engine::detect_precompiled_file(&sub_path).unwrap(),
        Some(Precompiled::Module)
    );
    assert_eq!(run_test_adder(&shared, &m_direct, 19, 23), 42);

    // Verify through `load_or_compile_cwasm` end-to-end (fresh miss -> subprocess -> mmap).
    let sub_e2e_path = dir.path().join("subproc-e2e.cwasm");
    let m_e2e =
        load_or_compile_cwasm(&shared, &sub_e2e_path, None, &sub_opts, || Ok(wasm.clone()))
            .unwrap();
    assert_eq!(run_test_adder(&shared, &m_e2e, 5, 37), 42);

    // 2. Live isolated subprocess compile in UltraLowMem mode (`SpeedAndSize` + `SinglePass`)
    // deserializing into `shared_engine()` with strict tight-RAM subprocess-only guard active.
    let sub_ultra_path = dir.path().join("subproc-ultra.cwasm");
    let sub_ultra_opts = CwasmCompileOptions {
        mode: AotCompileMode::UltraLowMem,
        kernel_opt_level: OptLevel::SpeedAndSize,
        helper_bin: Some(helper_bin),
        avail_mem_bytes: Some(256 << 20),
        allow_inproc_under_tight_ram: false,
    };
    let m_ultra = load_or_compile_cwasm(
        &shared,
        &sub_ultra_path,
        None,
        &sub_ultra_opts,
        || Ok(wasm.clone()),
    )
    .unwrap();
    assert_eq!(run_test_adder(&shared, &m_ultra, 15, 27), 42);

    if let (Some(before), Some(after)) = (rss_before, current_process_rss_bytes()) {
        let delta = after.saturating_sub(before);
        // Subprocess exit reclaims Cranelift's transient arenas; parent delta must stay tiny.
        assert!(
            delta < 64 << 20,
            "parent RSS grew by {} MiB across subprocess precompile (before={before}, after={after})",
            delta >> 20
        );
    }
}

#[test]
fn host_memory_probe_detects_available_bytes_and_maps_windows_and_tight_ram_profiles() {
    // Live HostMemoryProbe delegation returns a positive byte count on macOS, Linux & Windows.
    let detected = detect_available_host_memory_bytes();
    assert!(
        detected.is_some_and(|b| b > 0),
        "detect_available_host_memory_bytes() must return Some(> 0) via HostMemoryProbe, got {detected:?}"
    );

    // Windows host with 16 GiB physical / 8 GiB available must select Parallel AOT mode
    // (fixing the old `#[cfg(not(unix))] None` stub that forced Sequential on Windows).
    let win_16g = MemoryProbeSnapshot {
        limit_bytes: 16 << 30,
        usage_bytes: 128 << 20,
        resident_bytes: 128 << 20,
        phys_footprint_bytes: 128 << 20,
        host_total_bytes: 16 << 30,
        host_available_bytes: 8 << 30,
        source: LimitSource::HostPhysical,
    };
    let win_avail = available_memory_bytes_from_probe(win_16g);
    assert_eq!(win_avail, Some(8 << 30));
    assert_eq!(select_aot_compile_mode(None, win_avail), AotCompileMode::Parallel);

    // Tight-RAM 256 MiB / 512 MiB containers on any OS (cgroup v2 or EnvOverride) select UltraLowMem.
    let cg_256m = MemoryProbeSnapshot {
        limit_bytes: 256 << 20,
        usage_bytes: 64 << 20,
        resident_bytes: 64 << 20,
        phys_footprint_bytes: 64 << 20,
        host_total_bytes: 32 << 30,
        host_available_bytes: 16 << 30,
        source: LimitSource::CgroupV2Max,
    };
    let cg_avail = available_memory_bytes_from_probe(cg_256m);
    assert_eq!(cg_avail, Some(256 << 20));
    assert_eq!(
        select_aot_compile_mode(None, cg_avail),
        AotCompileMode::UltraLowMem
    );

    let env_512m = MemoryProbeSnapshot {
        limit_bytes: 512 << 20,
        usage_bytes: 100 << 20,
        resident_bytes: 100 << 20,
        phys_footprint_bytes: 100 << 20,
        host_total_bytes: 32 << 30,
        host_available_bytes: 16 << 30,
        source: LimitSource::EnvOverride,
    };
    let env_avail = available_memory_bytes_from_probe(env_512m);
    assert_eq!(env_avail, Some(512 << 20));
    assert_eq!(
        select_aot_compile_mode(None, env_avail),
        AotCompileMode::UltraLowMem
    );

    // FallbackDefault returns None -> conservative Sequential fallback.
    let fallback = MemoryProbeSnapshot {
        limit_bytes: 512 << 20,
        usage_bytes: 0,
        resident_bytes: 0,
        phys_footprint_bytes: 0,
        host_total_bytes: 0,
        host_available_bytes: 0,
        source: LimitSource::FallbackDefault,
    };
    assert_eq!(available_memory_bytes_from_probe(fallback), None);
    assert_eq!(
        select_aot_compile_mode(None, None),
        AotCompileMode::Sequential
    );
}

#[test]
fn write_atomic_cwasm_writes_trusted_precompiled_module_and_rejects_corrupt_target() {
    let shared = crate::wasm_os::vm::shared_engine().unwrap();
    let wasm = build_test_adder_wasm(4);
    let cwasm_bytes = shared.precompile_module(&wasm).unwrap();

    let dir = tempfile::tempdir().unwrap();
    ensure_private_cache_dir(dir.path()).unwrap();

    let dest = dir.path().join("trusted-test.cwasm");
    write_atomic_cwasm(&dest, &cwasm_bytes).unwrap();
    assert!(is_trusted_existing_cwasm(&dest));

    // Second atomic write to the same immutable `.cwasm` succeeds cleanly.
    write_atomic_cwasm(&dest, &cwasm_bytes).unwrap();
    let loaded = try_load_cwasm(&shared, &dest).expect("load trusted .cwasm");
    assert_eq!(run_test_adder(&shared, &loaded, 17, 25), 42);

    // Corrupt non-cwasm file must NOT be treated as a trusted existing `.cwasm`.
    let corrupt = dir.path().join("corrupt-test.cwasm");
    write_atomic(&corrupt, b"not-a-cwasm-elf", true).unwrap();
    assert!(!is_trusted_existing_cwasm(&corrupt));
}

#[test]
fn pooling_allocation_config_auto_tunes_across_ram_tiers_and_env_override() {
    // Ultra-tight 256 MiB container falls back cleanly to OnDemand (`None`) by default.
    assert!(build_pooling_allocation_config_with_env(Some(256 << 20), 2, None).is_none());
    // Explicit `NANOCELL_OS_POOLING=0` disables pooling even on large hosts.
    assert!(build_pooling_allocation_config_with_env(Some(16 << 30), 8, Some("0")).is_none());
    assert!(
        build_pooling_allocation_config_with_env(Some(16 << 30), 8, Some("false")).is_none()
    );
    // Zero concurrency disables pooling.
    assert!(build_pooling_allocation_config_with_env(Some(16 << 30), 0, None).is_none());

    // Forced pooling on 256 MiB or auto on 512 MiB selects tight-RAM compact profile.
    let tight_256 =
        build_pooling_allocation_config_with_env(Some(256 << 20), 2, Some("1")).unwrap();
    let tight_512 =
        build_pooling_allocation_config_with_env(Some(512 << 20), 2, None).unwrap();
    assert_eq!(tight_256.get_total_core_instances(), 128);
    assert_eq!(tight_512.get_total_core_instances(), 128);
    assert_eq!(tight_512.get_total_memories(), 4);
    assert_eq!(tight_512.get_max_memory_size(), 256 << 20);
    assert_eq!(tight_512.get_total_tables(), 32);
    assert_eq!(tight_512.get_table_elements(), 32_768);
    assert_eq!(tight_512.get_total_stacks(), 64);
    assert_eq!(tight_512.get_memory_keep_resident(), 16 * 1024);
    assert_eq!(tight_512.get_table_keep_resident(), 16 * 1024);
    assert_eq!(tight_512.get_total_component_instances(), 0);

    // Medium (2 GiB) profile scales cleanly above tight-RAM.
    let med = build_pooling_allocation_config_with_env(Some(2 << 30), 4, None).unwrap();
    assert_eq!(med.get_total_core_instances(), 512);
    assert_eq!(med.get_total_memories(), 8);
    assert_eq!(med.get_max_memory_size(), 512 << 20);
    assert_eq!(med.get_total_tables(), 128);
    assert_eq!(med.get_table_elements(), 65_536);
    assert_eq!(med.get_total_stacks(), 256);

    // Large (8+ GiB) host profile provides generous concurrent VM + fiber slots.
    let large = build_pooling_allocation_config_with_env(Some(8 << 30), 4, None).unwrap();
    assert_eq!(large.get_total_core_instances(), 1024);
    assert_eq!(large.get_total_memories(), 8);
    assert_eq!(large.get_max_memory_size(), 1 << 30);
    assert_eq!(large.get_total_tables(), 192);
    assert_eq!(large.get_table_elements(), 65_536);
    assert_eq!(large.get_total_stacks(), 384);
    assert!(large.get_async_stack_keep_resident() >= 64 * 1024);
    assert!(large.get_max_unused_warm_slots() >= 64);
}

fn build_pooling_shared_async_probe_wasm() -> Vec<u8> {
    use wasm_encoder::{
        CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
        ImportSection, Instruction, MemArg, MemArgTarget, MemorySection,
        MemoryType as EncMemoryType, Module as EncModule, RefType, TableSection, TableType,
        TypeSection, ValType,
    };

    let mut types = TypeSection::new();
    // type 0: (i32) -> i32
    types.ty().function([ValType::I32], [ValType::I32]);

    let mut imports = ImportSection::new();
    // memory 0: imported SharedMemory shared across concurrent instances.
    imports.import(
        "env",
        "memory",
        EntityType::Memory(EncMemoryType {
            minimum: 4,
            maximum: Some(4),
            memory64: false,
            shared: true,
            page_size_log2: None,
        }),
    );
    imports.import("env", "async_bump", EntityType::Function(0));

    let mut funcs = FunctionSection::new();
    funcs.function(0); // func 1: work(offset: i32) -> i32

    let mut tables = TableSection::new();
    tables.table(TableType {
        element_type: RefType::FUNCREF,
        minimum: 64,
        maximum: Some(128),
        table64: false,
        shared: false,
    });

    // memory 1: defined unshared scratch memory allocated from the pooling memory pool
    // (exercises `total_memories` + `max_memories_per_module(2)` alongside `SharedMemory`).
    let mut memories = MemorySection::new();
    memories.memory(EncMemoryType {
        minimum: 1,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });

    let mut exports = ExportSection::new();
    exports.export("work", ExportKind::Func, 1);

    let mut codes = CodeSection::new();
    let mut f = Function::new([(1, ValType::I32)]);
    // Read i32 from SharedMemory (mem 0), call async host import (exercises pooled fiber
    // stack), mirror through private scratch memory (mem 1), write back to SharedMemory.
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::I32Load(MemArg {
        offset: 0,
        align: 2,
        target: MemArgTarget::Memory(0),
        ordering: None,
    }));
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::LocalSet(1));
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32Store(MemArg {
        offset: 0,
        align: 2,
        target: MemArgTarget::Memory(1),
        ordering: None,
    }));
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::I32Load(MemArg {
        offset: 0,
        align: 2,
        target: MemArgTarget::Memory(1),
        ordering: None,
    }));
    f.instruction(&Instruction::I32Store(MemArg {
        offset: 0,
        align: 2,
        target: MemArgTarget::Memory(0),
        ordering: None,
    }));
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::End);
    codes.function(&f);

    let mut m = EncModule::new();
    m.section(&types);
    m.section(&imports);
    m.section(&funcs);
    m.section(&tables);
    m.section(&memories);
    m.section(&exports);
    m.section(&codes);
    m.finish()
}

#[test]
fn pooling_engine_instantiates_core_modules_shared_memory_and_async_fibers_faster_than_ondemand()
{
    use std::time::Instant;
    use wasmtime::{Linker, MemoryType, SharedMemory, Store};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let wasm = build_pooling_shared_async_probe_wasm();

    // Engine A: stock Wasmtime 52 `PoolingAllocationConfig` via our factory (8 GiB host
    // tier with `max_concurrent_vms = 8` -> `total_memories = 16`, so 8 concurrent
    // instances + decommit headroom stay 100% resident in warm slots with 0 flushes).
    let pool_cfg =
        build_pooling_allocation_config_with_env(Some(8 << 30), 8, Some("1")).unwrap();
    let mut cfg_pool = crate::wasm_os::vm::base_vm_config();
    cfg_pool.parallel_compilation(false);
    cfg_pool.async_stack_size(pooling_async_stack_size(Some(8 << 30)));
    cfg_pool.allocation_strategy(InstanceAllocationStrategy::Pooling(pool_cfg));
    let pool_engine = Engine::new(&cfg_pool).unwrap();
    let pool_mod = Module::new(&pool_engine, &wasm).unwrap();

    // Engine B: stock Wasmtime 52 `OnDemand` strategy.
    let mut cfg_ondemand = crate::wasm_os::vm::base_vm_config();
    cfg_ondemand.parallel_compilation(false);
    cfg_ondemand.async_stack_size(pooling_async_stack_size(Some(8 << 30)));
    cfg_ondemand.allocation_strategy(InstanceAllocationStrategy::OnDemand);
    let ondemand_engine = Engine::new(&cfg_ondemand).unwrap();
    let ondemand_mod = Module::new(&ondemand_engine, &wasm).unwrap();

    let make_pre = |engine: &Engine, module: &Module| {
        let shared_mem =
            SharedMemory::new(engine, MemoryType::shared(4, 4).unwrap()).unwrap();
        let def_store = Store::new(engine, ());
        let mut linker = Linker::<()>::new(engine);
        linker
            .define(&def_store, "env", "memory", shared_mem.clone())
            .unwrap();
        linker
            .func_wrap_async("env", "async_bump", |_caller, (x,): (i32,)| {
                Box::new(async move {
                    tokio::task::yield_now().await;
                    x.wrapping_add(1)
                })
            })
            .unwrap();
        linker.instantiate_pre(module).unwrap()
    };

    let pool_pre = make_pre(&pool_engine, &pool_mod);
    let ondemand_pre = make_pre(&ondemand_engine, &ondemand_mod);

    let run_one_round = |engine: &Engine,
                         inst_pre: &wasmtime::InstancePre<()>,
                         concurrent: usize,
                         expected_val: i32| {
        rt.block_on(async {
            let t0 = Instant::now();
            let mut handles = Vec::with_capacity(concurrent);
            for slot in 0..concurrent {
                let off = (slot * 4) as i32;
                let mut store = Store::new(engine, ());
                store.set_epoch_deadline(1);
                let inst = inst_pre.instantiate_async(&mut store).await.unwrap();
                let work = inst
                    .get_typed_func::<i32, i32>(&mut store, "work")
                    .unwrap();
                handles.push((store, work, off));
            }
            for (mut store, work, off) in handles {
                let out = work.call_async(&mut store, off).await.unwrap();
                assert_eq!(out, expected_val);
                drop(store);
            }
            t0.elapsed()
        })
    };

    let concurrent = 8usize;
    let warmup = 3usize;
    let rounds = 25usize;
    for r in 1..=warmup {
        let _ = run_one_round(&ondemand_engine, &ondemand_pre, concurrent, r as i32);
        let _ = run_one_round(&pool_engine, &pool_pre, concurrent, r as i32);
    }

    // Interleave Pooling and OnDemand rounds so transient host load hits both fairly,
    // then compare median per-round latency.
    let mut pool_samples = Vec::with_capacity(rounds);
    let mut ondemand_samples = Vec::with_capacity(rounds);
    for i in 0..rounds {
        let expected = (warmup + i + 1) as i32;
        if i % 2 == 0 {
            ondemand_samples.push(run_one_round(
                &ondemand_engine,
                &ondemand_pre,
                concurrent,
                expected,
            ));
            pool_samples.push(run_one_round(&pool_engine, &pool_pre, concurrent, expected));
        } else {
            pool_samples.push(run_one_round(&pool_engine, &pool_pre, concurrent, expected));
            ondemand_samples.push(run_one_round(
                &ondemand_engine,
                &ondemand_pre,
                concurrent,
                expected,
            ));
        }
    }
    pool_samples.sort_unstable();
    ondemand_samples.sort_unstable();
    let pool_med = pool_samples[rounds / 2];
    let ondemand_med = ondemand_samples[rounds / 2];
    let pool_us = pool_med.as_secs_f64() * 1e6 / concurrent as f64;
    let ondemand_us = ondemand_med.as_secs_f64() * 1e6 / concurrent as f64;
    eprintln!(
        "Pooling vs OnDemand (median of {rounds} interleaved rounds x {concurrent} concurrent core+SharedMemory+mem+table+async fibers): Pooling={pool_us:.2} us/op ({pool_med:?}/round), OnDemand={ondemand_us:.2} us/op ({ondemand_med:?}/round), speedup={:.2}x",
        ondemand_us / pool_us.max(0.001)
    );
    assert!(
        pool_med < ondemand_med,
        "expected Pooling median ({pool_med:?}, {pool_us:.2} us/op) to beat OnDemand median ({ondemand_med:?}, {ondemand_us:.2} us/op)"
    );
}

#[cfg(target_arch = "aarch64")]
fn extract_cwasm_func_code_aarch64<'a>(cwasm: &'a [u8], name_substring: &str) -> Option<&'a [u8]> {
    if cwasm.len() < 64 || &cwasm[..4] != b"\x7fELF" || cwasm[4] != 2 || cwasm[5] != 1 {
        return None;
    }
    let u16_le = |off: usize| -> Option<u16> {
        Some(u16::from_le_bytes(cwasm.get(off..off + 2)?.try_into().ok()?))
    };
    let u32_le = |off: usize| -> Option<u32> {
        Some(u32::from_le_bytes(cwasm.get(off..off + 4)?.try_into().ok()?))
    };
    let u64_le = |off: usize| -> Option<u64> {
        Some(u64::from_le_bytes(cwasm.get(off..off + 8)?.try_into().ok()?))
    };
    let shoff = u64_le(40)? as usize;
    let shentsize = u16_le(58)? as usize;
    let shnum = u16_le(60)? as usize;
    if shentsize < 64 {
        return None;
    }
    let mut symtab_hdr = None;
    for i in 0..shnum {
        let off = shoff + i * shentsize;
        if u32_le(off + 4)? == 2 {
            symtab_hdr = Some((
                u64_le(off + 24)? as usize,
                u64_le(off + 32)? as usize,
                u32_le(off + 40)? as usize,
                u64_le(off + 56)? as usize,
            ));
            break;
        }
    }
    let (sym_off, sym_size, str_idx, sym_entsize) = symtab_hdr?;
    if sym_entsize < 24 || str_idx >= shnum {
        return None;
    }
    let str_hdr = shoff + str_idx * shentsize;
    let str_off = u64_le(str_hdr + 24)? as usize;
    let str_size = u64_le(str_hdr + 32)? as usize;
    let strtab = cwasm.get(str_off..str_off + str_size)?;
    for i in 0..(sym_size / sym_entsize) {
        let e = sym_off + i * sym_entsize;
        let st_name = u32_le(e)? as usize;
        let st_shndx = u16_le(e + 6)? as usize;
        let st_value = u64_le(e + 8)? as usize;
        let st_size = u64_le(e + 16)? as usize;
        if st_name >= strtab.len() || st_shndx == 0 || st_shndx >= shnum || st_size == 0 {
            continue;
        }
        let nul = strtab[st_name..].iter().position(|&b| b == 0)?;
        let sym_name = std::str::from_utf8(&strtab[st_name..st_name + nul]).ok()?;
        if sym_name.contains(name_substring) {
            let sec_hdr = shoff + st_shndx * shentsize;
            let sec_off = u64_le(sec_hdr + 24)? as usize;
            let sec_addr = u64_le(sec_hdr + 16)? as usize;
            let rel = st_value.checked_sub(sec_addr)?;
            return cwasm.get(sec_off + rel..sec_off + rel + st_size);
        }
    }
    None
}

#[cfg(target_arch = "aarch64")]
fn count_aarch64_bounds_insns(code: &[u8]) -> (usize, usize, usize, usize) {
    let mut cmp_subs = 0usize;
    let mut b_cond = 0usize;
    let mut csel = 0usize;
    let mut udf = 0usize;
    for chunk in code.as_chunks::<4>().0 {
        let insn = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if (insn & 0xFFFF_0000) == 0x0000_0000 {
            udf += 1;
        }
        if (insn & 0xFF00_0010) == 0x5400_0000 {
            b_cond += 1;
        }
        if (insn & 0x7F80_0000) == 0x7100_0000 || (insn & 0x7F20_0000) == 0x6B00_0000 {
            cmp_subs += 1;
        }
        if (insn & 0x7FE0_0C00) == 0x1A80_0000 {
            csel += 1;
        }
    }
    (cmp_subs, b_cond, csel, udf)
}

#[test]
fn shared_memory_mem1_4gib_fixed_elides_all_bounds_checks_on_base_vm_config() {
    use wasm_encoder::{
        CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
        ImportSection, Instruction, MemArg, MemArgTarget, MemoryType as EncMemoryType,
        Module as EncModule, TypeSection, ValType,
    };

    let mut types = TypeSection::new();
    types.ty().function([ValType::I32], [ValType::I64]);
    types.ty().function([ValType::I32, ValType::I64], []);

    let mut imports = ImportSection::new();
    imports.import(
        "env",
        "memory",
        EntityType::Memory(EncMemoryType {
            minimum: 256,
            maximum: Some(256),
            memory64: false,
            shared: true,
            page_size_log2: None,
        }),
    );
    imports.import(
        "env",
        "guest_va",
        EntityType::Memory(EncMemoryType {
            minimum: 65_536,
            maximum: Some(65_536),
            memory64: false,
            shared: true,
            page_size_log2: None,
        }),
    );

    let mut funcs = FunctionSection::new();
    funcs.function(0); // 0: load_shared_mem1_off0
    funcs.function(0); // 1: load_shared_mem1_off8
    funcs.function(0); // 2: load_shared_mem1_off4096
    funcs.function(1); // 3: store_shared_mem1_off16
    funcs.function(0); // 4: load_shared_mem1_off_32m (positive control)
    funcs.function(0); // 5: noop_baseline(i32) -> i64 (measures epoch+stack prologue only)

    let mut exports = ExportSection::new();
    exports.export("load_off0", ExportKind::Func, 0);
    exports.export("load_off8", ExportKind::Func, 1);
    exports.export("load_off4096", ExportKind::Func, 2);
    exports.export("store_off16", ExportKind::Func, 3);
    exports.export("load_off32m", ExportKind::Func, 4);
    exports.export("noop", ExportKind::Func, 5);

    let mem1 = |offset: u64| MemArg {
        offset,
        align: 3,
        target: MemArgTarget::Memory(1),
        ordering: None,
    };
    let mut codes = CodeSection::new();
    for off in [0u64, 8, 4096] {
        let mut f = Function::new([]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I64Load(mem1(off)));
        f.instruction(&Instruction::End);
        codes.function(&f);
    }
    {
        let mut f = Function::new([]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I64Store(mem1(16)));
        f.instruction(&Instruction::End);
        codes.function(&f);
    }
    {
        let mut f = Function::new([]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I64Load(mem1(32 * 1024 * 1024)));
        f.instruction(&Instruction::End);
        codes.function(&f);
    }
    {
        let mut f = Function::new([]);
        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::End);
        codes.function(&f);
    }

    let mut m = EncModule::new();
    m.section(&types);
    m.section(&imports);
    m.section(&funcs);
    m.section(&exports);
    m.section(&codes);
    let wasm = m.finish();

    // 1. Exact production `shared_engine()` (`base_vm_config()` with `epoch_interruption(true)`):
    // every `SharedMemory` `memory 1` load/store adds ZERO `cmp`/`b.cond`/`csel`/`udf`
    // instructions above `noop`'s epoch+stack-check prologue, whereas the 32 MiB positive
    // control adds an explicit bounds check (`+1 cmp`, `+1 b.hi`, `+1 udf`).
    let shared_engine = crate::wasm_os::vm::shared_engine().unwrap();
    let cwasm_prod = shared_engine.precompile_module(&wasm).unwrap();
    assert!(!cwasm_prod.is_empty());

    // 2. Identical `base_vm_config()` with `epoch_interruption(false)` (no prologue checks):
    // asserts literally `(0, 0, 0, 0)` across all 4 `SharedMemory` `memory 1` functions!
    let mut no_epoch_cfg = crate::wasm_os::vm::base_vm_config();
    no_epoch_cfg.parallel_compilation(false);
    no_epoch_cfg.cranelift_opt_level(OptLevel::Speed);
    no_epoch_cfg.epoch_interruption(false);
    let no_epoch_engine = Engine::new(&no_epoch_cfg).unwrap();
    let cwasm_no_epoch = no_epoch_engine.precompile_module(&wasm).unwrap();
    assert!(!cwasm_no_epoch.is_empty());

    #[cfg(target_arch = "aarch64")]
    {
        if std::env::var_os("NANOCELL_DUMP_OBJDUMP").is_some() {
            let tmp = std::env::temp_dir().join("nanocell_shared_mem1_audit.cwasm");
            fs::write(&tmp, &cwasm_prod).unwrap();
            if let Ok(out) = Command::new("objdump")
                .args(["-d", tmp.to_str().unwrap()])
                .output()
            {
                eprintln!(
                    "=== objdump -d (SharedMemory memory 1 on production base_vm_config) ===\n{}",
                    String::from_utf8_lossy(&out.stdout)
                );
            }
            let _ = fs::remove_file(&tmp);
        }

        // Production `shared_engine()`: delta vs `noop` baseline must be (0, 0, 0, 0).
        let noop_code = extract_cwasm_func_code_aarch64(&cwasm_prod, "wasm[0]::function[5]")
            .expect("missing noop baseline");
        let base_counts = count_aarch64_bounds_insns(noop_code);
        for name in [
            "wasm[0]::function[0]",
            "wasm[0]::function[1]",
            "wasm[0]::function[2]",
            "wasm[0]::function[3]",
        ] {
            let code = extract_cwasm_func_code_aarch64(&cwasm_prod, name)
                .unwrap_or_else(|| panic!("missing symbol {name} in shared-mem1 .cwasm"));
            let counts = count_aarch64_bounds_insns(code);
            assert_eq!(
                counts, base_counts,
                "expected ZERO bounds-check instructions above epoch prologue on SharedMemory memory 1 in {name}, got {counts:?} vs noop {base_counts:?}"
            );
        }
        let ctrl_prod = extract_cwasm_func_code_aarch64(&cwasm_prod, "wasm[0]::function[4]")
            .expect("missing positive control symbol");
        let ctrl_counts = count_aarch64_bounds_insns(ctrl_prod);
        assert!(
            ctrl_counts.0 > base_counts.0
                && ctrl_counts.1 > base_counts.1
                && ctrl_counts.3 > base_counts.3,
            "positive control (offset=32MiB) should emit explicit bounds check above epoch prologue, got {ctrl_counts:?} vs noop {base_counts:?}"
        );

        // `epoch_interruption(false)`: literally (0, 0, 0, 0) on all 4 functions!
        for name in [
            "wasm[0]::function[0]",
            "wasm[0]::function[1]",
            "wasm[0]::function[2]",
            "wasm[0]::function[3]",
        ] {
            let code = extract_cwasm_func_code_aarch64(&cwasm_no_epoch, name)
                .unwrap_or_else(|| panic!("missing symbol {name} in no-epoch shared-mem1 .cwasm"));
            let counts = count_aarch64_bounds_insns(code);
            assert_eq!(
                counts,
                (0, 0, 0, 0),
                "expected literally ZERO cmp/b.cond/csel/udf on SharedMemory memory 1 in {name}, got {counts:?}"
            );
        }
        let ctrl_no_epoch =
            extract_cwasm_func_code_aarch64(&cwasm_no_epoch, "wasm[0]::function[4]")
                .expect("missing positive control symbol");
        let ctrl_ne = count_aarch64_bounds_insns(ctrl_no_epoch);
        assert!(
            ctrl_ne.0 > 0 && ctrl_ne.1 > 0 && ctrl_ne.3 > 0,
            "positive control (offset=32MiB) must emit explicit bounds check, got {ctrl_ne:?}"
        );
    }
}

#[test]
fn preemption_mode_selection_and_cross_os_fallback() {
    // Pure selector across all `NANOCELL_OS_MMU_INTERRUPTION` values.
    assert_eq!(
        select_preemption_mode_with_support(true, None),
        PreemptionMode::MmuInterruption
    );
    assert_eq!(
        select_preemption_mode_with_support(true, Some("auto")),
        PreemptionMode::MmuInterruption
    );
    assert_eq!(
        select_preemption_mode_with_support(true, Some("1")),
        PreemptionMode::MmuInterruption
    );
    assert_eq!(
        select_preemption_mode_with_support(true, Some("0")),
        PreemptionMode::Epoch
    );
    assert_eq!(
        select_preemption_mode_with_support(true, Some("epoch")),
        PreemptionMode::Epoch
    );
    assert_eq!(
        select_preemption_mode_with_support(false, None),
        PreemptionMode::Epoch
    );
    assert_eq!(
        select_preemption_mode_with_support(false, Some("1")),
        PreemptionMode::Epoch
    );
    assert_eq!(
        select_preemption_mode_with_support(false, Some("auto")),
        PreemptionMode::Epoch
    );

    // Programmatic `apply_preemption_mode` builds a valid Engine on every OS.
    let mut cfg_mmu = crate::wasm_os::vm::base_vm_config();
    cfg_mmu.parallel_compilation(false);
    let active_mmu = apply_preemption_mode(&mut cfg_mmu, PreemptionMode::MmuInterruption);
    let eng_mmu = Engine::new(&cfg_mmu).expect("engine with apply_preemption_mode(Mmu)");
    if is_mmu_interruption_supported() {
        assert_eq!(active_mmu, PreemptionMode::MmuInterruption);
        assert!(eng_mmu.get_mmu_interruption());
        assert!(!eng_mmu.get_epoch_interruption());
    } else {
        assert_eq!(active_mmu, PreemptionMode::Epoch);
        assert!(!eng_mmu.get_mmu_interruption());
        assert!(eng_mmu.get_epoch_interruption());
    }

    let mut cfg_epoch = crate::wasm_os::vm::base_vm_config();
    cfg_epoch.parallel_compilation(false);
    let active_epoch = apply_preemption_mode(&mut cfg_epoch, PreemptionMode::Epoch);
    assert_eq!(active_epoch, PreemptionMode::Epoch);
    let eng_epoch = Engine::new(&cfg_epoch).expect("engine with apply_preemption_mode(Epoch)");
    assert!(!eng_epoch.get_mmu_interruption());
    assert!(eng_epoch.get_epoch_interruption());
}

fn build_zero_epoch_loop_and_callee_wasm() -> Vec<u8> {
    use wasm_encoder::{
        BlockType, CodeSection, ExportKind, ExportSection, Function, FunctionSection,
        Instruction, Module as EncModule, TypeSection, ValType,
    };

    let mut types = TypeSection::new();
    // type 0: (i32, i32) -> i32
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I32]);
    // type 1: (i32) -> i32
    types.ty().function([ValType::I32], [ValType::I32]);

    let mut funcs = FunctionSection::new();
    funcs.function(0); // func 0: leaf_add(a, b) -> a + b
    funcs.function(1); // func 1: sum_loop(n) -> sum(1..=n) calling leaf_add

    let mut exports = ExportSection::new();
    exports.export("leaf_add", ExportKind::Func, 0);
    exports.export("sum_loop", ExportKind::Func, 1);

    let mut codes = CodeSection::new();
    // func 0: leaf_add(a, b) = a + b
    let mut f0 = Function::new([]);
    f0.instruction(&Instruction::LocalGet(0));
    f0.instruction(&Instruction::LocalGet(1));
    f0.instruction(&Instruction::I32Add);
    f0.instruction(&Instruction::End);
    codes.function(&f0);

    // func 1: sum_loop(n): local 0 = n, local 1 = acc, local 2 = i
    let mut f1 = Function::new([(2, ValType::I32)]);
    f1.instruction(&Instruction::Block(BlockType::Empty));
    f1.instruction(&Instruction::Loop(BlockType::Empty));
    // if i > n { break }
    f1.instruction(&Instruction::LocalGet(2));
    f1.instruction(&Instruction::LocalGet(0));
    f1.instruction(&Instruction::I32GtS);
    f1.instruction(&Instruction::BrIf(1));
    // acc = leaf_add(acc, i)
    f1.instruction(&Instruction::LocalGet(1));
    f1.instruction(&Instruction::LocalGet(2));
    f1.instruction(&Instruction::Call(0));
    f1.instruction(&Instruction::LocalSet(1));
    // i += 1
    f1.instruction(&Instruction::LocalGet(2));
    f1.instruction(&Instruction::I32Const(1));
    f1.instruction(&Instruction::I32Add);
    f1.instruction(&Instruction::LocalSet(2));
    f1.instruction(&Instruction::Br(0));
    f1.instruction(&Instruction::End); // end loop
    f1.instruction(&Instruction::End); // end block
    f1.instruction(&Instruction::LocalGet(1));
    f1.instruction(&Instruction::End);
    codes.function(&f1);

    let mut m = EncModule::new();
    m.section(&types);
    m.section(&funcs);
    m.section(&exports);
    m.section(&codes);
    m.finish()
}

fn build_custom_page_size_probe_wasm() -> Vec<u8> {
    use wasm_encoder::{
        CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction, MemArg,
        MemArgTarget, MemorySection, MemoryType as EncMemoryType, Module as EncModule,
        TypeSection, ValType,
    };

    let mut types = TypeSection::new();
    types.ty().function([ValType::I32], [ValType::I32]);

    let mut funcs = FunctionSection::new();
    funcs.function(0);

    let mut memories = MemorySection::new();
    // Custom 1-byte page size (page_size_log2 = 0): 256 bytes total.
    memories.memory(EncMemoryType {
        minimum: 256,
        maximum: Some(256),
        memory64: false,
        shared: false,
        page_size_log2: Some(0),
    });

    let mut exports = ExportSection::new();
    exports.export("roundtrip", ExportKind::Func, 0);

    let mut codes = CodeSection::new();
    let mut f = Function::new([]);
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::I32Store(MemArg {
        offset: 0,
        align: 2,
        target: MemArgTarget::Memory(0),
        ordering: None,
    }));
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::I32Load(MemArg {
        offset: 0,
        align: 2,
        target: MemArgTarget::Memory(0),
        ordering: None,
    }));
    f.instruction(&Instruction::End);
    codes.function(&f);

    let mut m = EncModule::new();
    m.section(&types);
    m.section(&funcs);
    m.section(&memories);
    m.section(&exports);
    m.section(&codes);
    m.finish()
}

#[test]
fn guest_jit_aot_engine_elides_epoch_checks_inlines_for_aot_and_executes() {
    use wasmtime::{Instance, Store};

    let jit_eng = guest_jit_aot_engine(false).expect("guest_jit_aot_engine(false)");
    let jit_eng_2 = guest_jit_aot_engine(false).expect("cached guest_jit_aot_engine(false)");
    let aot_eng = guest_jit_aot_engine(true).expect("guest_jit_aot_engine(true)");
    assert!(Engine::same(&jit_eng, &jit_eng_2));
    assert!(!Engine::same(&jit_eng, &aot_eng));

    assert!(!jit_eng.get_epoch_interruption());
    assert!(!jit_eng.get_mmu_interruption());
    assert!(!aot_eng.get_epoch_interruption());
    assert!(!aot_eng.get_mmu_interruption());

    let mut base_cfg = crate::wasm_os::vm::base_vm_config();
    base_cfg.parallel_compilation(false);
    base_cfg.cranelift_opt_level(OptLevel::Speed);
    let base_eng = Engine::new(&base_cfg).expect("base_vm_config engine");
    assert!(base_eng.get_epoch_interruption());

    let wasm = build_zero_epoch_loop_and_callee_wasm();
    let cwasm_base = base_eng.precompile_module(&wasm).unwrap();
    let cwasm_jit = jit_eng.precompile_module(&wasm).unwrap();
    let cwasm_aot = aot_eng.precompile_module(&wasm).unwrap();

    eprintln!(
        "guest_jit_aot_engine .cwasm sizes: base_vm_config(epoch=1)={}B, guest_jit(epoch=0,inline=no)={}B, whole_elf_aot(epoch=0,inline=yes)={}B",
        cwasm_base.len(),
        cwasm_jit.len(),
        cwasm_aot.len()
    );

    #[cfg(target_arch = "aarch64")]
    {
        let base_leaf = extract_cwasm_func_code_aarch64(&cwasm_base, "wasm[0]::function[0]")
            .expect("base leaf_add");
        let jit_leaf = extract_cwasm_func_code_aarch64(&cwasm_jit, "wasm[0]::function[0]")
            .expect("jit leaf_add");
        let aot_leaf = extract_cwasm_func_code_aarch64(&cwasm_aot, "wasm[0]::function[0]")
            .expect("aot leaf_add");

        let base_leaf_counts = count_aarch64_bounds_insns(base_leaf);
        let jit_leaf_counts = count_aarch64_bounds_insns(jit_leaf);
        let aot_leaf_counts = count_aarch64_bounds_insns(aot_leaf);

        // `base_vm_config` emits prologue epoch compare + branch on `leaf_add`;
        // `guest_jit_aot_engine` emits literally ZERO `cmp`/`b.cond`/`csel`/`udf`!
        assert!(
            base_leaf_counts.0 > 0 && base_leaf_counts.1 > 0,
            "base_vm_config leaf_add should contain epoch check cmp+b.cond, got {base_leaf_counts:?}"
        );
        assert_eq!(
            jit_leaf_counts,
            (0, 0, 0, 0),
            "guest_jit_aot_engine(false) leaf_add must emit 0 epoch checks, got {jit_leaf_counts:?}"
        );
        assert_eq!(
            aot_leaf_counts,
            (0, 0, 0, 0),
            "guest_jit_aot_engine(true) leaf_add must emit 0 epoch checks, got {aot_leaf_counts:?}"
        );
        assert!(
            jit_leaf.len() < base_leaf.len(),
            "zero-epoch leaf_add ({}B) must be smaller than epoch-checked leaf_add ({}B)",
            jit_leaf.len(),
            base_leaf.len()
        );

        // Loop function: epoch checks in both prologue and loop backedge are eliminated.
        let base_loop = extract_cwasm_func_code_aarch64(&cwasm_base, "wasm[0]::function[1]")
            .expect("base sum_loop");
        let jit_loop = extract_cwasm_func_code_aarch64(&cwasm_jit, "wasm[0]::function[1]")
            .expect("jit sum_loop");
        let aot_loop = extract_cwasm_func_code_aarch64(&cwasm_aot, "wasm[0]::function[1]")
            .expect("aot sum_loop");

        let count_aarch64_bl = |code: &[u8]| -> usize {
            code.as_chunks::<4>()
                .0
                .iter()
                .filter(|c| (u32::from_le_bytes([c[0], c[1], c[2], c[3]]) & 0xFC00_0000) == 0x9400_0000)
                .count()
        };
        let base_loop_counts = count_aarch64_bounds_insns(base_loop);
        let jit_loop_counts = count_aarch64_bounds_insns(jit_loop);
        let aot_loop_bl = count_aarch64_bl(aot_loop);
        let jit_loop_bl = count_aarch64_bl(jit_loop);

        eprintln!(
            "aarch64 codegen proof: leaf_add base={}B(cmp={},b.cond={}) vs jit={}B(cmp={},b.cond={}) | sum_loop base={}B(cmp={},b.cond={}) vs jit={}B(cmp={},b.cond={},bl={}) vs aot={}B(bl={})",
            base_leaf.len(),
            base_leaf_counts.0,
            base_leaf_counts.1,
            jit_leaf.len(),
            jit_leaf_counts.0,
            jit_leaf_counts.1,
            base_loop.len(),
            base_loop_counts.0,
            base_loop_counts.1,
            jit_loop.len(),
            jit_loop_counts.0,
            jit_loop_counts.1,
            jit_loop_bl,
            aot_loop.len(),
            aot_loop_bl
        );

        assert!(
            jit_loop.len() < base_loop.len(),
            "zero-epoch sum_loop ({}B) must be smaller than epoch-checked sum_loop ({}B)",
            jit_loop.len(),
            base_loop.len()
        );
        assert!(
            jit_loop_counts.1 < base_loop_counts.1,
            "zero-epoch sum_loop should have fewer conditional branches ({}) than epoch-checked ({})",
            jit_loop_counts.1,
            base_loop_counts.1
        );
        assert!(
            jit_loop_bl >= 1 && aot_loop_bl == 0,
            "expected Inlining::No (jit bl={jit_loop_bl}) to call leaf_add and Inlining::Yes (aot bl={aot_loop_bl}) to inline leaf_add"
        );
    }

    // Verify valid execution from deserialized `.cwasm` on both zero-epoch engines.
    for (eng, cwasm) in [(&jit_eng, &cwasm_jit), (&aot_eng, &cwasm_aot)] {
        // SAFETY: `cwasm` was just produced by `eng.precompile_module`.
        let module = unsafe { Module::deserialize(eng, cwasm) }.unwrap();
        let mut store = Store::new(eng, ());
        let inst = Instance::new(&mut store, &module, &[]).unwrap();
        let leaf = inst
            .get_typed_func::<(i32, i32), i32>(&mut store, "leaf_add")
            .unwrap();
        let sum = inst
            .get_typed_func::<i32, i32>(&mut store, "sum_loop")
            .unwrap();
        assert_eq!(leaf.call(&mut store, (17, 25)).unwrap(), 42);
        assert_eq!(sum.call(&mut store, 100).unwrap(), 5050);
    }

    // Verify `wasm_custom_page_sizes(true)` compiles & executes cleanly on `guest_jit_aot_engine`.
    let custom_page_wasm = build_custom_page_size_probe_wasm();
    let cp_mod = Module::new(&jit_eng, &custom_page_wasm).expect("custom-page-sizes module");
    let mut cp_store = Store::new(&jit_eng, ());
    let cp_inst = Instance::new(&mut cp_store, &cp_mod, &[]).unwrap();
    let roundtrip = cp_inst
        .get_typed_func::<i32, i32>(&mut cp_store, "roundtrip")
        .unwrap();
    assert_eq!(roundtrip.call(&mut cp_store, 0x1234_5678).unwrap(), 0x1234_5678);
}

#[test]
fn linux_memfd_init_env_and_mpk_feature_gate_are_cross_os_clean() {
    assert!(parse_memfd_init_env(None));
    assert!(parse_memfd_init_env(Some("1")));
    assert!(parse_memfd_init_env(Some("true")));
    assert!(!parse_memfd_init_env(Some("0")));
    assert!(!parse_memfd_init_env(Some("false")));
    assert!(!parse_memfd_init_env(Some("off")));
    assert!(!parse_memfd_init_env(Some("no")));

    let mut cfg_on = Config::new();
    let applied_on = apply_linux_memfd_init_with_env(&mut cfg_on, None);
    assert_eq!(applied_on, cfg!(target_os = "linux"));
    let _eng_on = Engine::new(&cfg_on).expect("Engine::new with memfd init applied");

    let mut cfg_off = Config::new();
    assert!(!apply_linux_memfd_init_with_env(&mut cfg_off, Some("0")));
    let _eng_off = Engine::new(&cfg_off).expect("Engine::new with memfd init opted out");

    assert_eq!(
        is_mpk_feature_enabled(),
        cfg!(all(
            target_os = "linux",
            target_arch = "x86_64",
            feature = "wasm-mpk"
        ))
    );

    let pool = build_pooling_allocation_config_with_env(Some(1 << 30), 2, Some("1")).unwrap();
    let mut pool_cfg = crate::wasm_os::vm::base_vm_config();
    pool_cfg.parallel_compilation(false);
    pool_cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    let _pool_eng = Engine::new(&pool_cfg).expect("pooled engine with MPK/GC cfg");
}

#[test]
fn reclaimable_host_stack_creator_executes_async_wasm_and_tracks_reclaim_telemetry() {
    // Tier + env selection matrix.
    #[cfg(unix)]
    {
        assert!(should_use_reclaimable_host_stack(Some(256 << 20), None));
        assert!(should_use_reclaimable_host_stack(Some(512 << 20), None));
        assert!(!should_use_reclaimable_host_stack(Some(2 << 30), None));
        assert!(!should_use_reclaimable_host_stack(Some(8 << 30), None));
        assert!(should_use_reclaimable_host_stack(Some(8 << 30), Some("1")));
        assert!(!should_use_reclaimable_host_stack(Some(256 << 20), Some("0")));
    }
    #[cfg(not(unix))]
    {
        assert!(!should_use_reclaimable_host_stack(Some(256 << 20), Some("1")));
    }

    // Cross-OS `apply_reclaimable_host_stack_with_env` builds a valid engine cleanly.
    let mut cfg_tiny = crate::wasm_os::vm::base_vm_config();
    cfg_tiny.parallel_compilation(false);
    let attached_tiny =
        apply_reclaimable_host_stack_with_env(&mut cfg_tiny, Some(256 << 20), None);
    assert_eq!(attached_tiny.is_some(), cfg!(unix));
    let _eng_tiny = Engine::new(&cfg_tiny).expect("Tiny256 engine with host stack policy");

    #[cfg(unix)]
    {
        use wasmtime::{Linker, Store};

        let telemetry = Arc::new(HostStackTelemetry::new());
        let creator = Arc::new(ReclaimableHostStackCreator::with_telemetry(
            2,
            Arc::clone(&telemetry),
        ));

        // 1. Direct `StackCreator` + `StackMemory` invariant checks (guard page + alignment).
        let page_size = unix_host_page_size();
        let s1 = creator.new_stack(64 * 1024, true).expect("new_stack");
        let range = s1.range();
        let guard = s1.guard_range();
        assert_eq!(range.start % page_size, 0);
        assert_eq!(range.end % page_size, 0);
        assert_eq!(s1.top() as usize, range.end);
        assert_eq!(guard.end as usize, range.start);
        assert_eq!(guard.end as usize - guard.start as usize, page_size);
        assert!(range.len() >= 64 * 1024);
        assert_eq!(telemetry.snapshot().active_stacks, 1);
        assert_eq!(telemetry.snapshot().resident_bytes, range.len() as u64);
        drop(s1);
        let after_drop = telemetry.snapshot();
        assert_eq!(after_drop.active_stacks, 0);
        assert_eq!(after_drop.resident_bytes, 0);
        assert_eq!(after_drop.cached_idle_stacks, 1);
        assert_eq!(after_drop.reclaim_ops_total, 1);
        assert_eq!(after_drop.reclaimed_bytes_total, range.len() as u64);

        // Reusing cached stack increments `reuses_total` and preserves zeroed memory.
        let s2 = creator.new_stack(64 * 1024, true).expect("reused stack");
        assert_eq!(telemetry.snapshot().reuses_total, 1);
        assert_eq!(telemetry.snapshot().cached_idle_stacks, 0);
        drop(s2);
        assert_eq!(creator.reclaim_idle_stacks(usize::MAX), range.len());
        assert_eq!(telemetry.snapshot().cached_idle_stacks, 0);
        assert_eq!(telemetry.snapshot().unmaps_total, 1);

        // 2. End-to-end stock Wasmtime 52 `Config::with_host_stack` async fiber execution.
        let mut cfg = crate::wasm_os::vm::base_vm_config();
        cfg.parallel_compilation(false);
        cfg.allocation_strategy(InstanceAllocationStrategy::OnDemand);
        cfg.with_host_stack(Arc::clone(&creator) as Arc<dyn StackCreator>);
        let engine = Engine::new(&cfg).expect("Engine::new with ReclaimableHostStackCreator");

        let wasm = build_pooling_shared_async_probe_wasm();
        let module = Module::new(&engine, &wasm).unwrap();
        let shared_mem =
            wasmtime::SharedMemory::new(&engine, wasmtime::MemoryType::shared(4, 4).unwrap())
                .unwrap();
        let def_store = Store::new(&engine, ());
        let mut linker = Linker::<()>::new(&engine);
        linker
            .define(&def_store, "env", "memory", shared_mem)
            .unwrap();
        linker
            .func_wrap_async("env", "async_bump", |_caller, (x,): (i32,)| {
                Box::new(async move {
                    tokio::task::yield_now().await;
                    x.wrapping_add(1)
                })
            })
            .unwrap();
        let inst_pre = linker.instantiate_pre(&module).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let before_async = telemetry.snapshot();
        rt.block_on(async {
            // Run 3 concurrent async calls (exceeding `max_cached_stacks = 2`) followed by
            // a 2nd wave that reuses the `madvise`-reclaimed idle stacks.
            for round in 1..=2 {
                let mut futs = Vec::new();
                for slot in 0..3 {
                    let off = slot * 4;
                    let eng = engine.clone();
                    let pre = inst_pre.clone();
                    futs.push(async move {
                        let mut store = Store::new(&eng, ());
                        store.set_epoch_deadline(1);
                        let inst = pre.instantiate_async(&mut store).await.unwrap();
                        let work = inst
                            .get_typed_func::<i32, i32>(&mut store, "work")
                            .unwrap();
                        let out = work.call_async(&mut store, off).await.unwrap();
                        assert_eq!(out, round);
                    });
                }
                let (a, b, c) = (futs.remove(0), futs.remove(0), futs.remove(0));
                tokio::join!(a, b, c);
            }
        });

        let after_async = telemetry.snapshot();
        assert_eq!(after_async.active_stacks, 0);
        assert_eq!(after_async.resident_bytes, 0);
        assert!(after_async.peak_resident_bytes > 0);
        assert!(after_async.allocations_total > before_async.allocations_total);
        assert!(after_async.reclaim_ops_total >= before_async.reclaim_ops_total + 3);
        assert!(after_async.reclaimed_bytes_total > before_async.reclaimed_bytes_total);

        // Shedder interface (`MemoryShedder`) drains any remaining parked idle stacks.
        assert_eq!(creator.stage(), STAGE_HOST_CACHES);
        let _ = creator.reclaim(usize::MAX);
        assert_eq!(telemetry.snapshot().cached_idle_stacks, 0);
    }
}
