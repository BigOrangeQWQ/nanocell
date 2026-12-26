use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;

use nanocell_engine::{HostCommandResponse, OutputChunkCallback};
use nanocell_vfs::{
    FsAccessLevel, FsPolicyRule, MemoryVfs, MkdirOptions, PolicyVfs, PolicyVfsOptions, Vfs,
    WriteFileOptions,
};

fn local_unkernel_bundle() -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packages")
        .join("runtime-wasm-os")
        .join("node_modules")
        .join("unkernel")
        .join("dist")
        .join("unkernel.wasm");
    p.is_file().then_some(p)
}

#[test]
fn live_wasm_linux_boots_with_jit_9p_policy_streaming_cmd_bridge_and_atomic_rollback() {
    let Some(bundle_path) = local_unkernel_bundle() else {
        // Skip live boot test if local unkernel.wasm is not installed.
        return;
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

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
    mem.write_file(
        "/work/ro/readme.txt",
        b"readonly-content\n",
        WriteFileOptions::default(),
    )
    .unwrap();
    mem.mkdir(
        "/work/secret",
        MkdirOptions {
            recursive: true,
            mode: None,
        },
    )
    .unwrap();
    mem.write_file(
        "/work/secret/token.txt",
        b"top-secret\n",
        WriteFileOptions::default(),
    )
    .unwrap();

    let policy_vfs = PolicyVfs::new(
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
    let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(policy_vfs));
    let cache_dir = tempfile::tempdir().unwrap();

    let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            memory_mib: Some(128),
            cpus: Some(1),
            jit: true,
            persist: Some(OsPersistSetting::Bool(false)),
            bundle_path: Some(bundle_path),
            distro_path: None,
            distro_cache_dir: Some(cache_dir.path().to_path_buf()),
            artifact_base_url: None,
            offline: true,
            network: true,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: Arc::clone(&vfs),
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();

    assert!(!sandbox.is_booted(), "must boot lazily");

    // 1. Verify Linux kernel, Cranelift JIT enabled, 9P R/W, PolicyVfs ro/deny, and streaming.
    let streamed_chunks = Arc::new(AtomicUsize::new(0));
    let streamed_clone = Arc::clone(&streamed_chunks);
    let on_stdout: OutputChunkCallback = Arc::new(move |chunk| {
        if !chunk.is_empty() {
            streamed_clone.fetch_add(1, Ordering::Relaxed);
        }
    });

    let out = sandbox
        .exec(
            OsExecRequest {
                command: OsCommand::Shell(
                    r#"
                    uname -s
                    cat /work/ro/readme.txt
                    echo "from-linux" > /work/linux-out.txt
                    if echo "bad" > /work/ro/fail.txt 2>/dev/null; then echo "RO_BYPASS"; else echo "RO_BLOCKED"; fi
                    if cat /work/secret/token.txt 2>/dev/null; then echo "DENY_BYPASS"; else echo "DENY_BLOCKED"; fi
                    "#
                    .to_string(),
                ),
                cwd: Some("/work".to_string()),
                env: BTreeMap::new(),
                stdin: Vec::new(),
                // Allow debug-mode cold `.cwasm` AOT compilation headroom on busy hosts.
                timeout_ms: Some(120_000),
                max_output_bytes: 64 * 1024,
                capture_output: true,
                atomic: false,
                rollback_on_non_zero_exit: false,
                fs_policy: Default::default(),
                network_policy: Arc::new(NetworkPolicy::default()),
                abort_flag: None,
                on_stdout_chunk: Some(on_stdout),
                on_stderr_chunk: None,
                cli_handler: None,
                cli_commands: Vec::new(),
            },
            None,
        )
        .unwrap();

    assert!(sandbox.is_booted());
    let stdout = String::from_utf8_lossy(&out.stdout_bytes);
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr_bytes));
    assert!(stdout.contains("Linux"), "stdout={stdout:?}");
    assert!(stdout.contains("readonly-content"), "stdout={stdout:?}");
    assert!(stdout.contains("RO_BLOCKED"), "stdout={stdout:?}");
    assert!(stdout.contains("DENY_BLOCKED"), "stdout={stdout:?}");
    assert!(streamed_chunks.load(Ordering::Relaxed) >= 1);
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/linux-out.txt").unwrap(),
        b"from-linux\n"
    );

    let jit = sandbox.jit_stats();
    assert!(jit.enabled);
    assert!(jit.compiled > 0, "expected Cranelift JIT compiled > 0, got {jit:?}");

    // 2. Verify host command bridge (`kwbox cmd` over vsock port 1020), including PATH override
    //    preserving `/run/kw/bin` and positional `$1`/`$2` forwarding via `ShellWithArgs`.
    let cli_handler = Arc::new(|req: nanocell_engine::HostCommandRequest| {
        Box::pin(async move {
            Some(HostCommandResponse {
                exit_code: 0,
                stdout: format!("host-echo:{}|{}\n", req.command, req.args.join(","))
                    .into_bytes(),
                stderr: Vec::new(),
            })
        }) as nanocell_engine::HostCommandFuture
    });
    let mut custom_path_env = BTreeMap::new();
    custom_path_env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    let cmd_out = sandbox
        .exec(
            OsExecRequest {
                command: OsCommand::ShellWithArgs {
                    script: "my-host-cmd \"$1\" \"$2\"".to_string(),
                    args: vec!["alpha".to_string(), "beta".to_string()],
                },
                cwd: Some("/work".to_string()),
                env: custom_path_env,
                stdin: Vec::new(),
                timeout_ms: Some(15_000),
                max_output_bytes: 64 * 1024,
                capture_output: true,
                atomic: false,
                rollback_on_non_zero_exit: false,
                fs_policy: Default::default(),
                network_policy: Arc::new(NetworkPolicy::default()),
                abort_flag: None,
                on_stdout_chunk: None,
                on_stderr_chunk: None,
                cli_handler: Some(cli_handler),
                cli_commands: vec!["my-host-cmd".to_string()],
            },
            None,
        )
        .unwrap();
    assert_eq!(cmd_out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&cmd_out.stderr_bytes));
    assert_eq!(
        String::from_utf8_lossy(&cmd_out.stdout_bytes).trim(),
        "host-echo:my-host-cmd|alpha,beta"
    );

    // 3. Verify atomic rollback on non-zero exit.
    let atomic_out = sandbox
        .exec(
            OsExecRequest {
                command: OsCommand::Shell("echo 'temp' > /work/should-vanish.txt; exit 7".to_string()),
                cwd: Some("/work".to_string()),
                env: BTreeMap::new(),
                stdin: Vec::new(),
                timeout_ms: Some(15_000),
                max_output_bytes: 64 * 1024,
                capture_output: true,
                atomic: true,
                rollback_on_non_zero_exit: true,
                fs_policy: Default::default(),
                network_policy: Arc::new(NetworkPolicy::default()),
                abort_flag: None,
                on_stdout_chunk: None,
                on_stderr_chunk: None,
                cli_handler: None,
                cli_commands: Vec::new(),
            },
            None,
        )
        .unwrap();
    assert_eq!(atomic_out.exit_code, 7);
    assert!(
        !vfs.lock().unwrap().exists("/work/should-vanish.txt"),
        "atomic rollback must remove file written before non-zero exit"
    );

    // 4. Exercise forked-task worker/Store reuse pool, zero-alloc wasm_switch_to,
    //    and zero-copy 9P bulk read/write (256 KiB payload + 30 subshell forks).
    let bulk_payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    vfs.lock()
        .unwrap()
        .write_file("/work/bulk.bin", &bulk_payload, WriteFileOptions::default())
        .unwrap();
    let stress_out = sandbox
        .exec(
            OsExecRequest {
                command: OsCommand::Shell(
                    r#"
                    cp /work/bulk.bin /work/bulk-copy.bin
                    n=0
                    i=0
                    while [ "$i" -lt 30 ]; do
                      v=$(echo "$i")
                      n=$((n + v))
                      i=$((i + 1))
                    done
                    echo "FORK_SUM=$n"
                    "#
                    .to_string(),
                ),
                cwd: Some("/work".to_string()),
                env: BTreeMap::new(),
                stdin: Vec::new(),
                // Allow debug-mode cold `.cwasm` AOT compilation headroom on busy hosts.
                timeout_ms: Some(120_000),
                max_output_bytes: 64 * 1024,
                capture_output: true,
                atomic: false,
                rollback_on_non_zero_exit: false,
                fs_policy: Default::default(),
                network_policy: Arc::new(NetworkPolicy::default()),
                abort_flag: None,
                on_stdout_chunk: None,
                on_stderr_chunk: None,
                cli_handler: None,
                cli_commands: Vec::new(),
            },
            None,
        )
        .unwrap();
    assert_eq!(
        stress_out.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&stress_out.stderr_bytes)
    );
    assert!(
        String::from_utf8_lossy(&stress_out.stdout_bytes).contains("FORK_SUM=435"),
        "stdout={:?}",
        String::from_utf8_lossy(&stress_out.stdout_bytes)
    );
    assert_eq!(
        vfs.lock().unwrap().read_file("/work/bulk-copy.bin").unwrap(),
        bulk_payload
    );

    sandbox.stop().unwrap();
    assert!(!sandbox.is_booted());

    // 5. Reboot from the warm `.cwasm` + bundle-meta + global JIT cache and verify clean restart.
    let reboot_out = sandbox
        .exec(
            OsExecRequest {
                command: OsCommand::Shell("echo REBOOT_OK && cat /work/linux-out.txt".to_string()),
                cwd: Some("/work".to_string()),
                env: BTreeMap::new(),
                stdin: Vec::new(),
                // Allow debug-mode cold `.cwasm` AOT compilation headroom on busy hosts.
                timeout_ms: Some(120_000),
                max_output_bytes: 64 * 1024,
                capture_output: true,
                atomic: false,
                rollback_on_non_zero_exit: false,
                fs_policy: Default::default(),
                network_policy: Arc::new(NetworkPolicy::default()),
                abort_flag: None,
                on_stdout_chunk: None,
                on_stderr_chunk: None,
                cli_handler: None,
                cli_commands: Vec::new(),
            },
            None,
        )
        .unwrap();
    assert_eq!(reboot_out.exit_code, 0);
    let reboot_stdout = String::from_utf8_lossy(&reboot_out.stdout_bytes);
    assert!(reboot_stdout.contains("REBOOT_OK"));
    assert!(reboot_stdout.contains("from-linux"));

    sandbox.stop().unwrap();
    assert!(!sandbox.is_booted());
}

#[test]
fn normalizes_extra_mounts_and_preserves_unkernel_path_entries() {
    assert!(!is_mountable_os_guest_path("/"));
    assert!(!is_mountable_os_guest_path("/etc"));
    assert!(!is_mountable_os_guest_path("/usr"));
    assert!(!is_mountable_os_guest_path("/tmp/sub"));
    assert!(!is_mountable_os_guest_path("/proc/self"));
    assert!(is_mountable_os_guest_path("/root"));
    assert!(is_mountable_os_guest_path("/home/agent"));
    assert!(is_mountable_os_guest_path("/usr/lib/nanocell"));

    let norm = normalize_extra_mounts(
        "/work",
        "/work",
        vec![
            ("/etc".to_string(), "/etc".to_string()),
            ("/work/sub".to_string(), "/work/sub".to_string()),
            ("/home/agent".to_string(), "/home/agent".to_string()),
            (
                "/home/agent/.agents/skills".to_string(),
                "/home/agent/.agents/skills".to_string(),
            ),
            ("/usr/lib/nanocell".to_string(), "/usr/lib/nanocell".to_string()),
        ],
    );
    assert!(!norm.contains_key("/etc"));
    assert!(!norm.contains_key("/work/sub"));
    assert_eq!(norm.get("/home/agent").map(String::as_str), Some("/home/agent"));
    assert!(
        !norm.contains_key("/home/agent/.agents/skills"),
        "child 1:1 mount covered by /home/agent must be deduplicated"
    );
    assert_eq!(
        norm.get("/usr/lib/nanocell").map(String::as_str),
        Some("/usr/lib/nanocell")
    );

    assert_eq!(
        ensure_unkernel_path_entries("/usr/bin:/bin"),
        "/usr/bin:/bin:/run/kw/bin:/usr/lib/kw/bin"
    );
    assert_eq!(
        ensure_unkernel_path_entries("/usr/bin:/run/kw/bin:/bin"),
        "/usr/bin:/run/kw/bin:/bin:/usr/lib/kw/bin"
    );
}

#[test]
fn bootstrap_mounts_sort_ancestor_before_primary_and_isolate_stdin() {
    let extras = vec![
        (
            "/home/agent/workspace/deep/sub".to_string(),
            "/home/agent/workspace/deep/sub".to_string(),
            "exp_sub".to_string(),
        ),
        (
            "/home/agent".to_string(),
            "/home/agent".to_string(),
            "exp_home".to_string(),
        ),
    ];
    let ordered = order_bootstrap_mounts("/home/agent/workspace", "exp_primary", &extras);
    let paths: Vec<&str> = ordered.iter().map(|m| m.guest_path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "/home/agent",
            "/home/agent/workspace",
            "/home/agent/workspace/deep/sub",
        ]
    );
    assert!(!ordered[0].is_primary);
    assert!(ordered[1].is_primary);
    assert!(!ordered[2].is_primary);

    let script = build_bootstrap_script(1, true, false);
    let kwbox_lines: Vec<&str> = script
        .lines()
        .filter(|line| line.contains("/usr/bin/kwbox 9p"))
        .collect();
    assert_eq!(kwbox_lines.len(), 2);
    for line in kwbox_lines {
        assert!(
            line.contains("</dev/null"),
            "every kwbox 9p call must redirect </dev/null: {line}"
        );
    }
}

#[test]
fn staged_dash_c_args_preserve_dollar_zero_and_positional_args() {
    let args = build_staged_dash_c_args(
        "my-script-name".to_string(),
        "/tmp/.nanocell-script-1.sh".to_string(),
        vec!["arg1".to_string(), "arg2".to_string()],
    );
    assert_eq!(
        args,
        vec![
            "-c",
            "__nc_s=$1; shift; . \"$__nc_s\"",
            "my-script-name",
            "/tmp/.nanocell-script-1.sh",
            "arg1",
            "arg2",
        ]
    );
}

#[test]
fn remaining_ms_clamped_handles_expired_and_clamped_deadlines() {
    assert_eq!(remaining_ms_clamped(None, 15_000), Some(15_000));
    let past = Instant::now().checked_sub(Duration::from_millis(50));
    assert_eq!(remaining_ms_clamped(past, 15_000), None);
    let far = Instant::now() + Duration::from_secs(60);
    assert_eq!(remaining_ms_clamped(Some(far), 15_000), Some(15_000));
}

#[test]
fn exec_queue_lock_supports_try_lock_timeout_and_abort() {
    let lock = Arc::new(ExecQueueLock::new());
    let holder = lock.lock_blocking();
    assert!(lock.try_lock().is_none());

    // Timeout cancels waiting caller promptly.
    let started = Instant::now();
    let res = lock.lock_interruptible(Some(Instant::now() + Duration::from_millis(35)), None);
    assert_eq!(res.err(), Some(LockCancel::TimedOut));
    assert!(started.elapsed() < Duration::from_secs(1));

    // Abort flag cancels waiting caller promptly.
    let abort = Arc::new(AtomicBool::new(false));
    let abort_bg = Arc::clone(&abort);
    let trigger = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        abort_bg.store(true, Ordering::Release);
    });
    let started_abort = Instant::now();
    let res = lock.lock_interruptible(None, Some(&abort));
    trigger.join().unwrap();
    assert_eq!(res.err(), Some(LockCancel::Aborted));
    assert!(started_abort.elapsed() < Duration::from_secs(1));

    drop(holder);
    assert!(lock.try_lock().is_some());
}

#[test]
fn detects_and_stages_large_node_and_python_argv_scripts() {
    let big = "x".repeat(MAX_INLINE_SCRIPT_BYTES + 128);

    // Node ESM -> .mjs with preserved flags and trailing `-- filename args`.
    let node_esm = vec![
        "--input-type=module".to_string(),
        "-e".to_string(),
        big.clone(),
        "--".to_string(),
        "main.ts".to_string(),
        "a1".to_string(),
    ];
    let plan = detect_stageable_argv("node", &node_esm, 128, big.len() + 64).unwrap();
    assert_eq!(plan.ext(), "mjs");
    let staged = apply_staged_argv_plan(
        plan,
        "node",
        node_esm,
        "/tmp/.nanocell-script-1.mjs".to_string(),
    );
    assert_eq!(
        staged,
        vec![
            "--input-type=module",
            "-e",
            "await import(\"file:///tmp/.nanocell-script-1.mjs\")",
            "--",
            "main.ts",
            "a1",
        ]
    );

    // Node CJS -> .cjs
    let node_cjs = vec![
        "-e".to_string(),
        big.clone(),
        "--".to_string(),
        "main.js".to_string(),
    ];
    let plan = detect_stageable_argv("/usr/bin/node", &node_cjs, 128, big.len() + 32).unwrap();
    assert_eq!(plan.ext(), "cjs");
    let staged = apply_staged_argv_plan(
        plan,
        "/usr/bin/node",
        node_cjs,
        "/tmp/.nanocell-script-2.cjs".to_string(),
    );
    assert_eq!(
        staged,
        vec![
            "-e",
            "require(\"/tmp/.nanocell-script-2.cjs\")",
            "--",
            "main.js",
        ]
    );

    // Python3 -c -> .py preserving leading flags and trailing args.
    let py = vec![
        "-u".to_string(),
        "-c".to_string(),
        big.clone(),
        "arg1".to_string(),
        "arg2".to_string(),
    ];
    let plan = detect_stageable_argv("python3", &py, 128, big.len() + 32).unwrap();
    assert_eq!(plan.ext(), "py");
    let staged = apply_staged_argv_plan(
        plan,
        "python3",
        py,
        "/tmp/.nanocell-script-3.py".to_string(),
    );
    assert_eq!(
        staged,
        vec!["-u", "/tmp/.nanocell-script-3.py", "arg1", "arg2"]
    );

    // Small inline scripts are not staged.
    let small = vec!["-c".to_string(), "print(1)".to_string()];
    assert!(detect_stageable_argv("python3", &small, 128, 32).is_none());
}

#[test]
fn distro_identity_includes_sha256_and_detects_same_length_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("distro.erofs");
    std::fs::write(&img, b"image-v1").unwrap();

    let id_sha1 = build_distro_identity(&img, Some("aaa111"));
    let id_sha2 = build_distro_identity(&img, Some("bbb222"));
    assert!(id_sha1.contains("sha256=aaa111"));
    assert_ne!(id_sha1, id_sha2);

    // Even without SHA-256 (fallback), atomically replacing a file with identical length
    // within the same second yields a distinct identity via inode/nanosecond mtime.
    let id_before = build_distro_identity(&img, None);
    let tmp = dir.path().join("distro.erofs.next");
    std::fs::write(&tmp, b"image-v2").unwrap();
    std::fs::rename(&tmp, &img).unwrap();
    let id_after = build_distro_identity(&img, None);
    assert_ne!(id_before, id_after);
}

#[test]
fn wasm_os_sandbox_discovers_optional_aot_packs_subdir_lazily() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    let mem = MemoryVfs::new();
    let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));

    let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            distro_cache_dir: Some(cache_dir.path().to_path_buf()),
            offline: true,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: vfs,
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();

    assert!(
        sandbox.aot_pack_stats().is_none(),
        "absent aot-packs subdir must return None with zero boot latency"
    );
    assert!(sandbox.lookup_aot_export("deadbeef01234567", 0).is_none());

    std::fs::create_dir_all(cache_dir.path().join("aot-packs")).unwrap();
    let stats = sandbox
        .aot_pack_stats()
        .expect("existing aot-packs subdir must be discovered lazily");
    assert_eq!(stats.indexed_packs, 0);
    assert!(sandbox.lookup_aot_export("deadbeef01234567", 0).is_none());
}

fn shared_pool_test_cache_dir() -> PathBuf {
    static CACHE: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| tempfile::tempdir().expect("create shared pool test cache dir"))
        .path()
        .to_path_buf()
}

#[test]
fn live_vcpu_pool_reuses_pooled_threads_across_vm_boots_with_zero_leaks() {
    let Some(bundle_path) = local_unkernel_bundle() else {
        return;
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cache_dir = shared_pool_test_cache_dir();

    let make_sandbox = |bundle: PathBuf, cache: PathBuf, handle: tokio::runtime::Handle| {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));
        WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some("busybox".to_string()),
                memory_mib: Some(128),
                cpus: Some(1),
                jit: true,
                persist: Some(OsPersistSetting::Bool(false)),
                bundle_path: Some(bundle),
                distro_path: None,
                distro_cache_dir: Some(cache.clone()),
                artifact_base_url: None,
                offline: true,
                network: false,
                ..WasmOsConfig::default()
            },
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: vfs,
            default_network_policy: Arc::new(NetworkPolicy::default()),
            cache_dir: Some(cache),
            data_dir: None,
            runtime_handle: handle,
        })
        .unwrap()
    };

    let pool = vm::global_vcpu_pool();
    let stats_start = pool.stats();

    // Boot #1: primes the global vCPU thread pool and warm snapshot cache.
    let sb1 = make_sandbox(
        bundle_path.clone(),
        cache_dir.clone(),
        rt.handle().clone(),
    );
    sb1.boot().unwrap();
    let out1 = sb1
        .exec(
            OsExecRequest {
                command: OsCommand::Shell("uname -s".to_string()),
                cwd: Some("/work".to_string()),
                env: BTreeMap::new(),
                stdin: Vec::new(),
                timeout_ms: Some(30_000),
                max_output_bytes: 16 * 1024,
                capture_output: true,
                atomic: false,
                rollback_on_non_zero_exit: false,
                fs_policy: Default::default(),
                network_policy: Arc::new(NetworkPolicy::default()),
                abort_flag: None,
                on_stdout_chunk: None,
                on_stderr_chunk: None,
                cli_handler: None,
                cli_commands: Vec::new(),
            },
            None,
        )
        .unwrap();
    assert_eq!(out1.exit_code, 0);
    assert!(String::from_utf8_lossy(&out1.stdout_bytes).contains("Linux"));
    sb1.stop().unwrap();

    let stats_mid = pool.stats();
    assert_eq!(
        stats_mid.active_threads, 0,
        "vCPU thread must return cleanly to global_vcpu_pool on stop(): {stats_mid:?}"
    );
    assert!(
        stats_mid.idle_threads >= 1,
        "expected at least 1 warm idle vCPU thread after stop(): {stats_mid:?}"
    );

    // Boot #2: must deterministically reuse a warm pooled OS thread (no pthread_create).
    let sb2 = make_sandbox(
        bundle_path,
        cache_dir,
        rt.handle().clone(),
    );
    let t_boot2 = Instant::now();
    sb2.boot().unwrap();
    let boot2_ms = t_boot2.elapsed().as_secs_f64() * 1000.0;
    let out2 = sb2
        .exec(
            OsExecRequest {
                command: OsCommand::Shell("echo POOLED_VCPU_OK".to_string()),
                cwd: Some("/work".to_string()),
                env: BTreeMap::new(),
                stdin: Vec::new(),
                timeout_ms: Some(30_000),
                max_output_bytes: 16 * 1024,
                capture_output: true,
                atomic: false,
                rollback_on_non_zero_exit: false,
                fs_policy: Default::default(),
                network_policy: Arc::new(NetworkPolicy::default()),
                abort_flag: None,
                on_stdout_chunk: None,
                on_stderr_chunk: None,
                cli_handler: None,
                cli_commands: Vec::new(),
            },
            None,
        )
        .unwrap();
    assert_eq!(out2.exit_code, 0);
    assert!(String::from_utf8_lossy(&out2.stdout_bytes).contains("POOLED_VCPU_OK"));
    sb2.stop().unwrap();

    let stats_end = pool.stats();
    assert!(
        stats_end.reused_dispatches > stats_mid.reused_dispatches,
        "expected global_vcpu_pool reused_dispatches to increase across VM boots: start={stats_start:?} mid={stats_mid:?} end={stats_end:?}"
    );
    assert_eq!(
        stats_end.active_threads, 0,
        "zero leaked active vCPU threads after second stop(): {stats_end:?}"
    );
    eprintln!(
        "[vcpu_pool live] reused_dispatches={} (delta={}), spawned={}, idle={}, active={}, boot2={boot2_ms:.2} ms",
        stats_end.reused_dispatches,
        stats_end.reused_dispatches - stats_start.reused_dispatches,
        stats_end.spawned_threads,
        stats_end.idle_threads,
        stats_end.active_threads,
    );
}

#[test]
fn live_vm_pool_sub_ms_standby_checkout_exec_and_tenant_isolation() {
    let Some(bundle_path) = local_unkernel_bundle() else {
        return;
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cache_dir = shared_pool_test_cache_dir();

    let mk_vfs = |tenant: &str| -> SharedVfs {
        let mut mem = MemoryVfs::new();
        mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
            .unwrap();
        mem.write_file(
            "/work/tenant.txt",
            format!("tenant-{tenant}\n").as_bytes(),
            WriteFileOptions::default(),
        )
        .unwrap();
        nanocell_engine::new_shared_vfs(Box::new(mem))
    };

    let base_cfg = WasmOsConfig {
        distro: Some("busybox".to_string()),
        memory_mib: Some(128),
        cpus: Some(1),
        jit: true,
        persist: Some(OsPersistSetting::Bool(false)),
        bundle_path: Some(bundle_path),
        distro_path: None,
        distro_cache_dir: Some(cache_dir.clone()),
        artifact_base_url: None,
        offline: true,
        network: true,
        ..WasmOsConfig::default()
    };

    // 1. Create and pre-warm a standby VmForkPool with 2 live CoW standby VMs.
    let seeder = WasmOsSandbox::new(WasmOsSandboxParams {
        config: base_cfg.clone(),
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: mk_vfs("seed"),
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache_dir.clone()),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();

    let pool = seeder
        .create_vm_pool(VmPoolConfig {
            min_warm: 2,
            max_warm: 2,
            ..VmPoolConfig::default()
        })
        .unwrap();
    assert!(
        pool.wait_for_warm(2, Duration::from_secs(30)),
        "expected VmForkPool to pre-warm 2 live standby VMs: {:?}",
        pool.metrics()
    );

    // 2. Attach pool to two independent tenant sandboxes with distinct VFS & NetworkPolicy.
    let vfs_a = mk_vfs("alpha");
    let vfs_b = mk_vfs("beta");
    let net_allow = Arc::new(NetworkPolicy {
        allow_network: true,
        ..NetworkPolicy::default()
    });
    let net_deny = Arc::new(NetworkPolicy {
        allow_network: false,
        ..NetworkPolicy::default()
    });

    let sandbox_a = WasmOsSandbox::new(WasmOsSandboxParams {
        config: base_cfg.clone(),
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: Arc::clone(&vfs_a),
        default_network_policy: Arc::clone(&net_allow),
        cache_dir: Some(cache_dir.clone()),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap()
    .with_vm_pool(Arc::clone(&pool));

    let sandbox_b = WasmOsSandbox::new(WasmOsSandboxParams {
        config: base_cfg,
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: Arc::clone(&vfs_b),
        default_network_policy: Arc::clone(&net_deny),
        cache_dir: Some(cache_dir),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap()
    .with_vm_pool(Arc::clone(&pool));

    // 3. Measure sub-millisecond standby checkout on both sandboxes.
    let t_a = Instant::now();
    sandbox_a.boot().unwrap();
    let boot_a_us = t_a.elapsed().as_micros();

    let t_b = Instant::now();
    sandbox_b.boot().unwrap();
    let boot_b_us = t_b.elapsed().as_micros();

    let co_a_us = sandbox_a.last_vm_checkout_us().expect("checkout_a telemetry");
    let co_b_us = sandbox_b.last_vm_checkout_us().expect("checkout_b telemetry");
    assert!(
        boot_a_us < 1_000,
        "expected sandbox_a standby boot < 1 ms, got {boot_a_us} us (checkout={co_a_us} us)"
    );
    assert!(
        boot_b_us < 1_000,
        "expected sandbox_b standby boot < 1 ms, got {boot_b_us} us (checkout={co_b_us} us)"
    );
    let metrics = sandbox_a.vm_pool_metrics().expect("pool metrics");
    assert!(
        metrics.pool_hits >= 2,
        "expected >= 2 warm pool hits, got {metrics:?}"
    );
    eprintln!(
        "[vm_pool live] boot_a={:.3} ms (checkout={co_a_us} us), boot_b={:.3} ms (checkout={co_b_us} us), metrics={metrics:?}",
        boot_a_us as f64 / 1000.0,
        boot_b_us as f64 / 1000.0,
    );

    // 4. Verify live command execution & strict per-sandbox VFS/network isolation.
    let run_cmd = |sb: &WasmOsSandbox, script: &str, policy: Arc<NetworkPolicy>| {
        sb.exec(
            OsExecRequest {
                command: OsCommand::Shell(script.to_string()),
                cwd: Some("/work".to_string()),
                env: BTreeMap::new(),
                stdin: Vec::new(),
                timeout_ms: Some(30_000),
                max_output_bytes: 16 * 1024,
                capture_output: true,
                atomic: false,
                rollback_on_non_zero_exit: false,
                fs_policy: Default::default(),
                network_policy: policy,
                abort_flag: None,
                on_stdout_chunk: None,
                on_stderr_chunk: None,
                cli_handler: None,
                cli_commands: Vec::new(),
            },
            None,
        )
        .unwrap()
    };

    let out_a = run_cmd(
        &sandbox_a,
        "cat /work/tenant.txt && echo alpha-wrote > /work/only-a.txt",
        Arc::clone(&net_allow),
    );
    assert_eq!(
        out_a.exit_code,
        0,
        "sandbox_a stderr: {}",
        String::from_utf8_lossy(&out_a.stderr_bytes)
    );
    assert_eq!(String::from_utf8_lossy(&out_a.stdout_bytes).trim(), "tenant-alpha");

    let out_b = run_cmd(
        &sandbox_b,
        "cat /work/tenant.txt && echo beta-wrote > /work/only-b.txt && if [ -e /work/only-a.txt ]; then echo LEAK; else echo ISOLATED; fi",
        Arc::clone(&net_deny),
    );
    assert_eq!(
        out_b.exit_code,
        0,
        "sandbox_b stderr: {}",
        String::from_utf8_lossy(&out_b.stderr_bytes)
    );
    let out_b_str = String::from_utf8_lossy(&out_b.stdout_bytes);
    assert!(out_b_str.contains("tenant-beta"), "out_b={out_b_str:?}");
    assert!(out_b_str.contains("ISOLATED"), "out_b={out_b_str:?}");

    assert!(vfs_a.lock().unwrap().exists("/work/only-a.txt"));
    assert!(!vfs_a.lock().unwrap().exists("/work/only-b.txt"));
    assert!(vfs_b.lock().unwrap().exists("/work/only-b.txt"));
    assert!(!vfs_b.lock().unwrap().exists("/work/only-a.txt"));

    // Verify network isolation: sandbox_b with `allow_network=false` blocks outbound traffic.
    let net_check = run_cmd(
        &sandbox_b,
        "wget -q -T 2 -O - http://1.1.1.1/ >/dev/null 2>&1; echo EXIT=$?",
        Arc::clone(&net_deny),
    );
    assert_eq!(net_check.exit_code, 0);
    assert!(
        !String::from_utf8_lossy(&net_check.stdout_bytes).contains("EXIT=0"),
        "sandbox_b with allow_network=false must block outbound connections"
    );

    sandbox_a.stop().unwrap();
    sandbox_b.stop().unwrap();
    pool.shutdown();
    assert_eq!(
        vm::global_vcpu_pool().stats().active_threads,
        0,
        "zero leaked active vCPU threads after pool shutdown"
    );
}

fn local_linux74_host_ext_bundle() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("unkernel")
            .join("vendor")
            .join("build")
            .join("bundle")
            .join("unkernel.wasm"),
        PathBuf::from("/Users/bigorangeqwq/projects/nanocell-labs/unkernel/vendor/build/bundle/unkernel.wasm"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

#[test]
fn live_linux74_host_ext_elf_buildid_io_ring_and_dax_ro_end_to_end() {
    let Some(bundle_path) = local_linux74_host_ext_bundle() else {
        return;
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));
    let cache_dir = tempfile::tempdir().unwrap();

    // Create a deterministic 256 KiB read-only raw block image attached as /dev/wda
    // so both `KWACCEL_CAP_DAX_RO` (zero-copy PROT_READ aperture) and `KWACCEL_CAP_IO_RING`
    // (`kwblk` + `kwvsock`) exercise real Linux 7.4 kernel paths!
    let ro_img_path = cache_dir.path().join("dax-probe.raw");
    let ro_payload: Vec<u8> = (0usize..(256 * 1024))
        .map(|i| ((i.wrapping_mul(131).wrapping_add(37)) & 0xFF) as u8)
        .collect();
    std::fs::write(&ro_img_path, &ro_payload).unwrap();

    let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            memory_mib: Some(128),
            cpus: Some(1),
            jit: true,
            persist: Some(OsPersistSetting::Bool(false)),
            bundle_path: Some(bundle_path),
            distro_path: Some(ro_img_path.clone()),
            distro_cache_dir: Some(cache_dir.path().to_path_buf()),
            artifact_base_url: None,
            offline: true,
            network: true,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: Arc::clone(&vfs),
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();

    // Execute commands inside Linux 7.4 that trigger:
    // 1. Multiple execve() calls -> KWACCEL_OP_ELF_MAP_NOTIFY & UNMAP/MM_EXIT
    // 2. Reading /dev/wda -> KWACCEL_CAP_DAX_RO (DAX_INFO + DAX_BIND_BLK + DAX_MAP) & kwblk
    // 3. vsock kwtty + 9P traffic -> KWACCEL_CAP_IO_RING (kwvsock ring 2)
    let out = sandbox
        .exec(
            OsExecRequest {
                command: OsCommand::Shell(
                    r#"
                    uname -r
                    dmesg | grep -E 'kw_host_ext|kwblk|kwnet|kwvsock' || true
                    dd if=/dev/wda bs=4096 count=16 of=/work/wda-readback.bin 2>/dev/null
                    echo "EXEC_OK"
                    "#
                    .to_string(),
                ),
                cwd: Some("/work".to_string()),
                env: BTreeMap::new(),
                stdin: Vec::new(),
                timeout_ms: Some(180_000),
                max_output_bytes: 64 * 1024,
                capture_output: true,
                atomic: false,
                rollback_on_non_zero_exit: false,
                fs_policy: Default::default(),
                network_policy: Arc::new(NetworkPolicy::default()),
                abort_flag: None,
                on_stdout_chunk: None,
                on_stderr_chunk: None,
                cli_handler: None,
                cli_commands: Vec::new(),
            },
            None,
        )
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout_bytes);
    let stderr = String::from_utf8_lossy(&out.stderr_bytes);
    assert_eq!(out.exit_code, 0, "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("EXEC_OK"), "stdout={stdout}\nstderr={stderr}");

    // Verify bytes read from /dev/wda via DAX RO / kwblk match host ro_payload byte-for-byte!
    let readback = vfs
        .lock()
        .unwrap()
        .read_file("/work/wda-readback.bin")
        .unwrap();
    assert_eq!(readback.len(), 65_536);
    assert_eq!(readback, &ro_payload[..65_536]);

    let stats = sandbox
        .host_ext_stats()
        .expect("booted VM should report host_ext_stats");
    eprintln!(
        "[live linux 7.4 host_ext] stdout=\n{stdout}\nstats={stats:?}\nengine_pooling={}",
        vm::shared_engine_uses_pooling()
    );

    // Verify all 3 capability bits were advertised.
    assert_ne!(stats.capabilities & accel::KWACCEL_CAP_IO_RING, 0);
    assert_ne!(stats.capabilities & accel::KWACCEL_CAP_ELF_BUILDID, 0);
    if dax_ro::supports_zero_copy_dax() {
        assert_ne!(stats.capabilities & accel::KWACCEL_CAP_DAX_RO, 0);
    }

    // Verify KWACCEL_CAP_ELF_BUILDID received real execve/mmap notifications with valid KWEL magic!
    assert!(
        stats.elf_map_events > 0,
        "expected real ELF_MAP_NOTIFY events from Linux 7.4 execve, got {stats:?}"
    );
    let last_ev = stats
        .elf_last_map_event
        .as_ref()
        .expect("expected last ELF_MAP_NOTIFY event");
    assert_eq!(last_ev.magic, accel::KW_ELF_NOTIFY_MAGIC);
    assert_eq!(last_ev.version, accel::KW_ELF_NOTIFY_VERSION);
    assert!(last_ev.text_start > 0, "expected non-zero text_start: {last_ev:?}");
    assert!(last_ev.text_len > 0, "expected non-zero text_len: {last_ev:?}");
    assert!(last_ev.mm_pgd > 0, "expected non-zero mm_pgd: {last_ev:?}");

    // Verify KWACCEL_CAP_IO_RING registered all 3 rings (kwblk/kwnet/kwvsock), processed
    // real kicks, drained live ring traffic, and raised WASM_IRQ_IO_RING = 15!
    assert!(
        stdout.contains("kwblk: shared-memory io_ring active"),
        "expected kwblk io_ring active in dmesg:\n{stdout}"
    );
    assert!(
        stdout.contains("kwvsock: shared-memory io_ring active"),
        "expected kwvsock io_ring active in dmesg:\n{stdout}"
    );
    assert!(
        stats.io_ring_registered_count >= 3,
        "expected all 3 io_rings registered (kwblk/kwnet/kwvsock), got {stats:?}"
    );
    assert!(
        stats.io_ring_kicks > 0,
        "expected real io_ring kicks from Linux 7.4, got {stats:?}"
    );
    assert!(
        stats.io_ring_irqs_raised > 0,
        "expected coalesced WASM_IRQ_IO_RING (15) raised, got {stats:?}"
    );
    let vsock_ring_stats = stats.io_ring_vsock.expect("expected io_ring_vsock stats");
    assert!(
        vsock_ring_stats.rx_pkts > 0 && vsock_ring_stats.kicks > 0,
        "expected live kwvsock ring traffic, got {vsock_ring_stats:?}"
    );

    // Verify KWACCEL_CAP_DAX_RO mapped and served zero-copy reads on Unix!
    if dax_ro::supports_zero_copy_dax() {
        assert!(stats.dax_active, "expected DAX RO aperture active: {stats:?}");
        assert!(
            stats.dax_bound_blks >= 1,
            "expected /dev/wda bound to DAX RO: {stats:?}"
        );
        let dax_stats = stats.dax_stats.expect("expected dax_stats");
        assert!(
            dax_stats.dax_misses + dax_stats.dax_hits > 0,
            "expected real DAX_MAP reads from /dev/wda, got {dax_stats:?}"
        );
    }

    sandbox.stop().unwrap();
}

#[test]
fn layered_distro_snapshot_enforces_mutable_disk_exclusion_and_roundtrips_live() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));

    struct DummyRwDisk;
    impl BlockDevice for DummyRwDisk {
        fn size(&self) -> u64 {
            64 * 1024
        }
        fn read_only(&self) -> bool {
            false
        }
        fn read_at(&self, _off: u64, dst: &mut [u8]) -> std::io::Result<()> {
            dst.fill(0);
            Ok(())
        }
        fn write_at(&self, _off: u64, _src: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
        fn discard(&self, _off: u64, _len: u64) -> std::io::Result<()> {
            Ok(())
        }
        fn write_zeroes(&self, _off: u64, _len: u64) -> std::io::Result<()> {
            Ok(())
        }
        fn close(&self) {}
    }

    let ro_path = cache_dir.path().join("fake-alpine.erofs");
    std::fs::write(&ro_path, vec![0x5Au8; 64 * 1024]).unwrap();
    let ro_disk: Arc<dyn BlockDevice> =
        open_dax_readonly_disk(&ro_path, None).unwrap();
    let rw_disk: Arc<dyn BlockDevice> = Arc::new(DummyRwDisk);

    let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            memory_mib: Some(128),
            cpus: Some(1),
            jit: true,
            persist: Some(OsPersistSetting::Bool(false)),
            bundle_path: local_linux74_host_ext_bundle(),
            distro_path: Some(ro_path.clone()),
            distro_cache_dir: Some(cache_dir.path().to_path_buf()),
            artifact_base_url: None,
            offline: true,
            network: false,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: Arc::clone(&vfs),
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();

    // 1. Mutable persistent disk & writable disk exclusion MUST always be enforced!
    assert!(sandbox.layered_distro_snapshot_eligible(false, &[Arc::clone(&ro_disk)]));
    assert!(
        !sandbox.layered_distro_snapshot_eligible(true, &[Arc::clone(&ro_disk)]),
        "mutable persistent disk must NEVER be eligible for layered distro snapshot"
    );
    assert!(
        !sandbox.layered_distro_snapshot_eligible(false, &[Arc::clone(&ro_disk), rw_disk]),
        "writable disk must NEVER be eligible for layered distro snapshot"
    );

    // 2. If Linux 7.4 bundle is present on disk, verify cold boot writes the layered distro
    //    snapshot (`.ncsnap` + `.ncsnap.raw`) with `mutable_data_disk_excluded = true` and a
    //    second sandbox CoW-restores cleanly from it!
    if local_linux74_host_ext_bundle().is_some() {
        let run_once = |sb: &WasmOsSandbox| {
            sb.exec(
                OsExecRequest {
                    command: OsCommand::Shell("echo LAYERED_OK".to_string()),
                    cwd: Some("/work".to_string()),
                    env: BTreeMap::new(),
                    stdin: Vec::new(),
                    timeout_ms: Some(180_000),
                    max_output_bytes: 16 * 1024,
                    capture_output: true,
                    atomic: false,
                    rollback_on_non_zero_exit: false,
                    fs_policy: Default::default(),
                    network_policy: Arc::new(NetworkPolicy::default()),
                    abort_flag: None,
                    on_stdout_chunk: None,
                    on_stderr_chunk: None,
                    cli_handler: None,
                    cli_commands: Vec::new(),
                },
                None,
            )
            .unwrap()
        };

        let out1 = run_once(&sandbox);
        assert_eq!(out1.exit_code, 0);
        assert!(String::from_utf8_lossy(&out1.stdout_bytes).contains("LAYERED_OK"));
        sandbox.stop().unwrap();

        // Verify layered distro snapshot files (`distro-*.ncsnap` + `distro-*.ncsnap.raw`)
        // were materialized under `<cache_root>/snapshots/`.
        let snap_dir = cache_dir.path().join("snapshots");
        let entries: Vec<String> = std::fs::read_dir(&snap_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries.iter().any(|n| n.starts_with("distro-") && n.ends_with(".ncsnap")),
            "expected distro-*.ncsnap in {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|n| n.starts_with("distro-") && n.ends_with(".ncsnap.raw")),
            "expected distro-*.ncsnap.raw in {entries:?}"
        );

        // Second sandbox restores directly from the verified layered distro CoW snapshot!
        let sandbox2 = WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some("busybox".to_string()),
                memory_mib: Some(128),
                cpus: Some(1),
                jit: true,
                persist: Some(OsPersistSetting::Bool(false)),
                bundle_path: local_linux74_host_ext_bundle(),
                distro_path: Some(ro_path),
                distro_cache_dir: Some(cache_dir.path().to_path_buf()),
                artifact_base_url: None,
                offline: true,
                network: false,
                ..WasmOsConfig::default()
            },
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: Arc::clone(&vfs),
            default_network_policy: Arc::new(NetworkPolicy::default()),
            cache_dir: Some(cache_dir.path().to_path_buf()),
            data_dir: None,
            runtime_handle: rt.handle().clone(),
        })
        .unwrap();
        let out2 = run_once(&sandbox2);
        assert_eq!(out2.exit_code, 0);
        assert!(String::from_utf8_lossy(&out2.stdout_bytes).contains("LAYERED_OK"));
        sandbox2.stop().unwrap();
    }
}

#[test]
fn live_argv_true_50x_p50_p95_tail_jitter_bench() {
    let Some(bundle_path) = local_linux74_host_ext_bundle().or_else(local_unkernel_bundle) else {
        return;
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cache_dir = shared_pool_test_cache_dir();
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));

    let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            memory_mib: Some(192),
            cpus: Some(1),
            jit: true,
            persist: Some(OsPersistSetting::Bool(false)),
            bundle_path: Some(bundle_path),
            distro_path: None,
            distro_cache_dir: Some(cache_dir.clone()),
            artifact_base_url: None,
            offline: true,
            network: false,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: vfs,
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache_dir),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();

    let mk_true = || OsExecRequest {
        command: OsCommand::Argv(vec!["/bin/true".to_string()]),
        cwd: Some("/work".to_string()),
        env: BTreeMap::new(),
        stdin: Vec::new(),
        timeout_ms: Some(30_000),
        max_output_bytes: 16 * 1024,
        capture_output: true,
        atomic: false,
        rollback_on_non_zero_exit: false,
        fs_policy: Default::default(),
        network_policy: Arc::new(NetworkPolicy::default()),
        abort_flag: None,
        on_stdout_chunk: None,
        on_stderr_chunk: None,
        cli_handler: None,
        cli_commands: Vec::new(),
    };

    sandbox.boot().unwrap();
    // Warmup 3 runs to match steady-state interactive exec.
    for _ in 0..3 {
        let w = sandbox.exec(mk_true(), None).unwrap();
        assert_eq!(w.exit_code, 0);
    }

    const RUNS: usize = 50;
    let measure_50 = |label: &str| {
        let mut samples_ms = Vec::with_capacity(RUNS);
        let mut jit_compiles_total = 0u64;
        for i in 0..RUNS {
            let j0 = sandbox.jit_stats();
            let h0 = sandbox.host_ext_stats();
            let t0 = Instant::now();
            let out = sandbox.exec(mk_true(), None).unwrap();
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(out.exit_code, 0);
            let j1 = sandbox.jit_stats();
            let h1 = sandbox.host_ext_stats();
            let dc = j1.compiled.saturating_sub(j0.compiled);
            jit_compiles_total += dc;
            if dc > 0 || (label == "warm" && ms > 3.0) {
                eprintln!(
                    "[argv_true {label} spike] run={i:02} ms={ms:.3} jit_compiled=+{dc} jit_ms=+{:.3} tier0=+{} tier1=+{} kicks=+{} irqs=+{}",
                    (j1.compile_ms - j0.compile_ms).max(0.0),
                    j1.tier0_compiled.saturating_sub(j0.tier0_compiled),
                    j1.tier1_upgraded.saturating_sub(j0.tier1_upgraded),
                    h1.as_ref().zip(h0.as_ref()).map_or(0, |(a, b)| a.io_ring_kicks.saturating_sub(b.io_ring_kicks)),
                    h1.as_ref().zip(h0.as_ref()).map_or(0, |(a, b)| a.io_ring_irqs_raised.saturating_sub(b.io_ring_irqs_raised)),
                );
            }
            samples_ms.push(ms);
        }
        let mut sorted = samples_ms.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let p50 = sorted[RUNS / 2];
        let p95 = sorted[(RUNS * 95 / 100).min(RUNS - 1)];
        let p99 = sorted[(RUNS * 99 / 100).min(RUNS - 1)];
        let min = sorted[0];
        let max = sorted[RUNS - 1];
        let mean = samples_ms.iter().sum::<f64>() / RUNS as f64;
        let (spin_hits, sleep_waits) = lock_or_recover(&sandbox.live)
            .vm
            .as_ref()
            .map_or((0, 0), |vm| vm.irq_wait_stats());
        eprintln!(
            "[argv_true {label} 50x] min={min:.3}ms p50={p50:.3}ms mean={mean:.3}ms p95={p95:.3}ms p99={p99:.3}ms max={max:.3}ms jit_compiles={jit_compiles_total} irq_spin_hits={spin_hits} irq_sleep_waits={sleep_waits}"
        );
    };

    measure_50("cold");
    measure_50("warm");
    sandbox.stop().unwrap();
}

#[test]
fn fast_ext4_mount_helper_builds_ephemeral_and_persistent_options() {
    assert_eq!(
        build_fast_ext4_mount_options(true),
        "noatime,noload,barrier=0,commit=60"
    );
    assert_eq!(
        build_fast_ext4_mount_options(false),
        "remount,noatime,commit=60,barrier=0"
    );
    let script_fast = build_bootstrap_script(1, true, true);
    assert!(
        script_fast.contains("mount -o remount,noatime,commit=60,barrier=0 /data"),
        "fast ext4 remount command missing from bootstrap script: {script_fast}"
    );
    let script_default = build_bootstrap_script(1, true, false);
    assert!(
        !script_default.contains("remount,noatime,commit=60,barrier=0"),
        "bootstrap script without persistent disk should not remount /data"
    );
}

/// Build a minimal valid static ELF64 AArch64 executable containing an `NT_GNU_BUILD_ID`
/// note and executing `exit_group(0)` (`mov x0, #0; mov x8, #94; svc #0`).
fn build_minimal_aarch64_elf_with_build_id(build_id: &[u8; 16]) -> Vec<u8> {
    let load_vaddr: u64 = 0x0040_0000;
    let code_off: usize = 0x100;
    let note_off: usize = 0x140;
    let entry_vaddr: u64 = load_vaddr + code_off as u64;
    let total = 0x200usize;
    let mut buf = vec![0u8; total];

    // ELF64 LE header
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&entry_vaddr.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2 (PT_LOAD + PT_NOTE)

    // Program header 0: PT_LOAD (PF_R | PF_X, maps [0..0x200) at 0x400000)
    let ph0 = 64;
    buf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    buf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    buf[ph0 + 16..ph0 + 24].copy_from_slice(&load_vaddr.to_le_bytes()); // p_vaddr
    buf[ph0 + 24..ph0 + 32].copy_from_slice(&load_vaddr.to_le_bytes()); // p_paddr
    buf[ph0 + 32..ph0 + 40].copy_from_slice(&(total as u64).to_le_bytes()); // p_filesz
    buf[ph0 + 40..ph0 + 48].copy_from_slice(&(total as u64).to_le_bytes()); // p_memsz
    buf[ph0 + 48..ph0 + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    // Program header 1: PT_NOTE (NT_GNU_BUILD_ID at note_off)
    let note_sz: u64 = 12 + 4 + 16; // hdr(12) + "GNU\0"(4) + 16B id
    let ph1 = 64 + 56;
    buf[ph1..ph1 + 4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
    buf[ph1 + 4..ph1 + 8].copy_from_slice(&4u32.to_le_bytes()); // PF_R
    buf[ph1 + 8..ph1 + 16].copy_from_slice(&(note_off as u64).to_le_bytes());
    buf[ph1 + 16..ph1 + 24].copy_from_slice(&(load_vaddr + note_off as u64).to_le_bytes());
    buf[ph1 + 24..ph1 + 32].copy_from_slice(&(load_vaddr + note_off as u64).to_le_bytes());
    buf[ph1 + 32..ph1 + 40].copy_from_slice(&note_sz.to_le_bytes());
    buf[ph1 + 40..ph1 + 48].copy_from_slice(&note_sz.to_le_bytes());
    buf[ph1 + 48..ph1 + 56].copy_from_slice(&4u64.to_le_bytes());

    // AArch64 machine code: mov x0, #0; mov x8, #94 (exit_group); svc #0
    buf[code_off..code_off + 4].copy_from_slice(&0xd280_0000u32.to_le_bytes());
    buf[code_off + 4..code_off + 8].copy_from_slice(&0xd280_0bc8u32.to_le_bytes());
    buf[code_off + 8..code_off + 12].copy_from_slice(&0xd400_0001u32.to_le_bytes());

    // PT_NOTE payload: namesz=4 ("GNU\0"), descsz=16, type=3 (NT_GNU_BUILD_ID)
    buf[note_off..note_off + 4].copy_from_slice(&4u32.to_le_bytes());
    buf[note_off + 4..note_off + 8].copy_from_slice(&16u32.to_le_bytes());
    buf[note_off + 8..note_off + 12].copy_from_slice(&3u32.to_le_bytes());
    buf[note_off + 12..note_off + 16].copy_from_slice(b"GNU\0");
    buf[note_off + 16..note_off + 32].copy_from_slice(build_id);
    buf
}

#[test]
fn live_build_id_aot_registry_matches_execve_end_to_end() {
    let Some(bundle_path) = local_linux74_host_ext_bundle() else {
        return;
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cache_dir = shared_pool_test_cache_dir();
    let aot_dir = tempfile::tempdir().unwrap();

    // 1. Build a real AArch64 static ELF with deterministic NT_GNU_BUILD_ID and verify
    //    our pure-Rust extractor extracts the exact hex Build-ID.
    let bid_bytes: [u8; 16] = [
        0xaa, 0x11, 0xbb, 0x22, 0xcc, 0x33, 0xdd, 0x44, 0xee, 0x55, 0xff, 0x66, 0x77, 0x88,
        0x99, 0x00,
    ];
    let elf_bytes = build_minimal_aarch64_elf_with_build_id(&bid_bytes);
    let parsed = aot_pack::extract_elf_build_id(&elf_bytes).unwrap();
    assert_eq!(parsed.build_id, "aa11bb22cc33dd44ee55ff6677889900");
    assert_eq!(parsed.source, aot_pack::BuildIdSource::GnuBuildId);

    // 2. Precompile a matching Whole-ELF v2 AOT pack into `BuildIdAotRegistry`.
    let engine = shared_engine().unwrap();
    let reg = Arc::new(aot_pack::BuildIdAotRegistry::new(aot_dir.path()));
    let pack_wasm = b"\0asm\x01\0\0\0";
    let pack_sha = artifacts::sha256_hex(pack_wasm);
    let manifest = aot_pack::AotPackManifest {
        schema_version: aot_pack::MANIFEST_SCHEMA_VERSION_V2,
        build_id: parsed.build_id.clone(),
        build_id_source: aot_pack::BuildIdSource::GnuBuildId,
        elf_name: "aot_probe".to_string(),
        is_pie: false,
        load_vaddr: 0x0040_0000,
        entry_vaddr: 0x0040_0100,
        elf_entry: 0x0040_0100,
        pc_base: 0x0040_0000,
        abi_mode: "whole-elf-v2".to_string(),
        reg_abi: true,
        witness_global: aot_pack::DEFAULT_WITNESS_GLOBAL.to_string(),
        elf_base_global: None,
        wasm_file: format!("pack-{}.wasm", parsed.build_id),
        wasm_sha256: pack_sha.clone(),
        wasm_bytes: pack_wasm.len() as u64,
        raw_wasm_bytes: pack_wasm.len() as u64,
        wasm_opt_level: "none".to_string(),
        math_imports: Vec::new(),
        ro_text_ranges: vec![aot_pack::RoTextRange {
            vaddr: 0x0040_0000,
            offset: 0,
            filesz: 0x200,
            memsz: 0x200,
            sha256: pack_sha,
        }],
        stats: aot_pack::AotPackStats::default(),
        func_table: vec![aot_pack::AotFunctionEntry {
            pc_offset: 0x100,
            guest_va: 0x0040_0100,
            size: 12,
            byte_len: 12,
            export_name: "f_400100".to_string(),
            symbol_name: "_start".to_string(),
            ..aot_pack::AotFunctionEntry::default()
        }],
    };
    let _ = reg
        .precompile_and_register(&engine, &manifest, pack_wasm)
        .unwrap();
    // Verify a fresh registry instance pointing at `aot_dir` resolves lazily from disk too!
    let fresh_reg = Arc::new(aot_pack::BuildIdAotRegistry::new(aot_dir.path()));

    // 3. Stage the AArch64 ELF binary in VFS and attach `fresh_reg` via `with_aot_registry`.
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    mem.write_file(
        "/work/aot_probe",
        &elf_bytes,
        WriteFileOptions {
            mode: Some(0o755),
            ..WriteFileOptions::default()
        },
    )
    .unwrap();
    let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));

    let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            memory_mib: Some(128),
            cpus: Some(1),
            jit: true,
            persist: Some(OsPersistSetting::Bool(false)),
            bundle_path: Some(bundle_path),
            distro_path: None,
            distro_cache_dir: Some(cache_dir.clone()),
            artifact_base_url: None,
            offline: true,
            network: false,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: vfs,
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache_dir),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap()
    .with_aot_registry(Arc::clone(&fresh_reg));

    // 4. Execute `/work/aot_probe` inside live Linux 7.4 -> triggers `KWACCEL_OP_ELF_MAP_NOTIFY`!
    let out = sandbox
        .exec(
            OsExecRequest {
                command: OsCommand::Shell("cp /work/aot_probe /tmp/aot_probe && chmod +x /tmp/aot_probe && /tmp/aot_probe".to_string()),
                cwd: Some("/work".to_string()),
                env: BTreeMap::new(),
                stdin: Vec::new(),
                timeout_ms: Some(60_000),
                max_output_bytes: 16 * 1024,
                capture_output: true,
                atomic: false,
                rollback_on_non_zero_exit: false,
                fs_policy: Default::default(),
                network_policy: Arc::new(NetworkPolicy::default()),
                abort_flag: None,
                on_stdout_chunk: None,
                on_stderr_chunk: None,
                cli_handler: None,
                cli_commands: Vec::new(),
            },
            None,
        )
        .unwrap();
    assert_eq!(
        out.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&out.stderr_bytes)
    );

    let ext = sandbox.host_ext_stats().expect("host_ext_stats");
    let aot_stats = sandbox.aot_pack_stats().expect("aot_pack_stats");
    eprintln!(
        "[live BuildIdAotRegistry E2E] map_events={} build_id_events={} aot_pack_hits={} matched_id={:?} load_bias={:?} loaded_packs={}",
        ext.elf_map_events,
        ext.elf_build_id_events,
        ext.elf_aot_pack_hits,
        ext.elf_last_matched_build_id,
        ext.elf_last_matched_load_bias,
        aot_stats.loaded_packs,
    );
    assert!(ext.elf_map_events > 0);
    assert!(ext.elf_build_id_events > 0);
    assert!(
        ext.elf_aot_pack_hits >= 1,
        "expected live execve Build-ID match in BuildIdAotRegistry: ext={ext:?} aot={aot_stats:?}"
    );
    assert_eq!(
        ext.elf_last_matched_build_id.as_deref(),
        Some(parsed.build_id.as_str())
    );
    assert_eq!(ext.elf_last_matched_load_bias, Some(0));
    assert!(aot_stats.loaded_packs >= 1);

    sandbox.stop().unwrap();
}

#[test]
fn live_guest_rss_reclamation_after_32mib_burst() {
    use crate::wasm_os::mem_pressure::{HostMemoryProbe, MemoryProbe};

    let Some(bundle_path) = local_linux74_host_ext_bundle() else {
        return;
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cache_dir = shared_pool_test_cache_dir();
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(mem));

    let sandbox = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            memory_mib: Some(192),
            cpus: Some(1),
            jit: true,
            persist: Some(OsPersistSetting::Bool(false)),
            bundle_path: Some(bundle_path),
            distro_path: None,
            distro_cache_dir: Some(cache_dir.clone()),
            artifact_base_url: None,
            offline: true,
            network: false,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: vfs,
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache_dir),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();

    sandbox.boot().unwrap();
    let probe = HostMemoryProbe::from_env();
    let before_burst = probe.sample();

    // Allocate & touch 32 MiB in guest tmpfs, then delete it so Linux returns the pages to
    // the buddy allocator and page_reporting / WASM_IRQ_DROP_CACHES reports them via
    // `wasm_mem_discard`!
    let burst = sandbox
        .exec(
            OsExecRequest {
                command: OsCommand::Shell(
                    "dd if=/dev/urandom of=/tmp/burst32m.bin bs=1048576 count=32 2>/dev/null && rm -f /tmp/burst32m.bin"
                        .to_string(),
                ),
                cwd: Some("/work".to_string()),
                env: BTreeMap::new(),
                stdin: Vec::new(),
                timeout_ms: Some(60_000),
                max_output_bytes: 16 * 1024,
                capture_output: true,
                atomic: false,
                rollback_on_non_zero_exit: false,
                fs_policy: Default::default(),
                network_policy: Arc::new(NetworkPolicy::default()),
                abort_flag: None,
                on_stdout_chunk: None,
                on_stderr_chunk: None,
                cli_handler: None,
                cli_commands: Vec::new(),
            },
            None,
        )
        .unwrap();
    assert_eq!(burst.exit_code, 0);
    let after_burst = probe.sample();

    // Trigger idle RSS reclamation passes (`WASM_IRQ_DROP_CACHES` -> Linux 7.4 `page_reporting`
    // -> `wasm_mem_discard` -> host `MADV_FREE_REUSABLE` / `MAP_FIXED` anon replacement).
    // Two passes drain both `PAGE_REPORTING_CAPACITY` cycles for a 32 MiB burst.
    let r1 = sandbox.reclaim_idle_rss();
    let r2 = sandbox.reclaim_idle_rss();
    let reclaimed_now = r1.saturating_add(r2);
    let (discard_ops, total_reclaimed) = sandbox.rss_reclaim_stats();
    let after_reclaim = probe.sample();
    let host_drop_bytes = after_burst
        .phys_footprint_bytes
        .saturating_sub(after_reclaim.phys_footprint_bytes);
    eprintln!(
        "[live guest RSS reclaim 32MiB] before_burst={:.2} MiB after_burst={:.2} MiB after_reclaim={:.2} MiB host_drop={:.2} MiB discard_ops={discard_ops} total_advised={:.2} MiB pass_advised={:.2} MiB (r1={:.2}, r2={:.2})",
        before_burst.phys_footprint_bytes as f64 / (1024.0 * 1024.0),
        after_burst.phys_footprint_bytes as f64 / (1024.0 * 1024.0),
        after_reclaim.phys_footprint_bytes as f64 / (1024.0 * 1024.0),
        host_drop_bytes as f64 / (1024.0 * 1024.0),
        total_reclaimed as f64 / (1024.0 * 1024.0),
        reclaimed_now as f64 / (1024.0 * 1024.0),
        r1 as f64 / (1024.0 * 1024.0),
        r2 as f64 / (1024.0 * 1024.0),
    );
    assert!(
        discard_ops > 0 && total_reclaimed >= 16 * 1024 * 1024,
        "expected guest page_reporting / WASM_IRQ_DROP_CACHES to reclaim >= 16 MiB after 32 MiB burst: ops={discard_ops}, bytes={total_reclaimed}"
    );
    #[cfg(target_os = "macos")]
    assert!(
        host_drop_bytes >= 8 * 1024 * 1024,
        "expected macOS phys_footprint to drop by >= 8 MiB after 32 MiB guest burst reclaim, got {:.2} MiB",
        host_drop_bytes as f64 / (1024.0 * 1024.0)
    );
    sandbox.stop().unwrap();
}

#[test]
fn sibling_sandboxes_share_dax_ro_and_build_id_aot_registry_with_zero_duplicate_mmaps() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    let aot_dir = cache_dir.join("aot-packs");
    std::fs::create_dir_all(&aot_dir).unwrap();

    // Create a shared read-only EROFS / .so fixture file.
    let ro_img_path = tmp.path().join("shared-distro.erofs");
    let ro_bytes: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 41 + 13) & 0xff) as u8)
        .collect();
    std::fs::write(&ro_img_path, &ro_bytes).unwrap();

    // Precompile one zero-epoch Whole-ELF AOT pack into `<cache_dir>/aot-packs/`.
    let build_id = "abcd1234abcd1234abcd1234abcd1234";
    let tiny_wasm = b"\0asm\x01\0\0\0";
    let wasm_sha = artifacts::sha256_hex(tiny_wasm);
    let manifest = aot_pack::AotPackManifest {
        schema_version: aot_pack::MANIFEST_SCHEMA_VERSION_V2,
        build_id: build_id.to_string(),
        build_id_source: aot_pack::BuildIdSource::GnuBuildId,
        elf_name: "libc.so.6".to_string(),
        is_pie: true,
        load_vaddr: 0,
        entry_vaddr: 0x1000,
        elf_entry: 0x1000,
        pc_base: 0,
        abi_mode: "whole-elf-v2".to_string(),
        reg_abi: true,
        witness_global: aot_pack::DEFAULT_WITNESS_GLOBAL.to_string(),
        elf_base_global: Some(aot_pack::DEFAULT_ELF_BASE_GLOBAL.to_string()),
        wasm_file: format!("pack-{build_id}.wasm"),
        wasm_sha256: wasm_sha.clone(),
        wasm_bytes: tiny_wasm.len() as u64,
        raw_wasm_bytes: tiny_wasm.len() as u64,
        wasm_opt_level: "none".to_string(),
        math_imports: Vec::new(),
        ro_text_ranges: vec![aot_pack::RoTextRange {
            vaddr: 0x1000,
            offset: 0x1000,
            filesz: 0x1000,
            memsz: 0x1000,
            sha256: wasm_sha,
        }],
        stats: aot_pack::AotPackStats::default(),
        func_table: vec![aot_pack::AotFunctionEntry {
            pc_offset: 0x1000,
            guest_va: 0x1000,
            size: 64,
            byte_len: 64,
            export_name: "f_1000".to_string(),
            symbol_name: "memcpy".to_string(),
            ..aot_pack::AotFunctionEntry::default()
        }],
    };
    let seed_reg = aot_pack::BuildIdAotRegistry::shared_for_dir(&aot_dir);
    let seed_pack = seed_reg
        .precompile_and_register_zero_epoch(&manifest, tiny_wasm)
        .expect("precompile_and_register_zero_epoch");

    let shared_dax_map = Arc::new(dax_ro::DaxRoSharedMap::new());
    let mk_sibling = || {
        let vfs = nanocell_engine::new_shared_vfs(Box::new(MemoryVfs::new()));
        WasmOsSandbox::new(WasmOsSandboxParams {
            config: WasmOsConfig {
                distro: Some("busybox".to_string()),
                memory_mib: Some(128),
                cpus: Some(1),
                jit: true,
                persist: Some(OsPersistSetting::Bool(false)),
                distro_cache_dir: Some(cache_dir.clone()),
                offline: true,
                network: false,
                ..WasmOsConfig::default()
            },
            mount_path: "/work".to_string(),
            vfs_base_prefix: "/work".to_string(),
            home_dir: None,
            extra_mounts: Vec::new(),
            default_vfs: vfs,
            default_network_policy: Arc::new(NetworkPolicy::default()),
            cache_dir: Some(cache_dir.clone()),
            data_dir: None,
            runtime_handle: rt.handle().clone(),
        })
        .unwrap()
        .with_dax_ro_shared_map(Arc::clone(&shared_dax_map))
    };

    // Two concurrent sibling sandboxes constructed independently on the same cache_dir.
    let sb_a = mk_sibling();
    let sb_b = mk_sibling();

    // 1. Default global DaxRoSharedMap sharing when not overridden, plus explicit sharing here.
    assert!(Arc::ptr_eq(&sb_a.dax_ro_shared_map(), &sb_b.dax_ro_shared_map()));
    let reg_a = sb_a.dax_ro_shared_map().get_or_map_path(&ro_img_path).unwrap();
    let reg_b = sb_b.dax_ro_shared_map().get_or_map_path(&ro_img_path).unwrap();
    assert!(Arc::ptr_eq(&reg_a, &reg_b));
    assert_eq!(reg_a.as_ptr(), reg_b.as_ptr());
    assert_eq!(reg_a.as_slice(), ro_bytes.as_slice());
    let dax_stats = shared_dax_map.stats();
    assert_eq!(
        dax_stats.host_mmaps_created, 1,
        "2 concurrent sibling VMs must share ONE host DAX RO mmap (zero duplicates)"
    );
    assert_eq!(dax_stats.cache_hits, 1);

    // 2. Both sibling sandboxes discover & share the exact same `Arc<BuildIdAotRegistry>`
    //    and the exact same zero-epoch `Arc<LoadedAotPack>` (`Arc::ptr_eq`)!
    let aot_a = sb_a.aot_pack_registry().expect("sb_a aot registry");
    let aot_b = sb_b.aot_pack_registry().expect("sb_b aot registry");
    assert!(Arc::ptr_eq(&aot_a, &aot_b));
    assert!(Arc::ptr_eq(&aot_a, &seed_reg));

    let exp_a = sb_a.lookup_aot_export(build_id, 0x1000).expect("sb_a AOT hit");
    let exp_b = sb_b.lookup_aot_export(build_id, 0x1000).expect("sb_b AOT hit");
    assert!(Arc::ptr_eq(&exp_a.pack, &exp_b.pack));
    assert!(Arc::ptr_eq(&exp_a.pack, &seed_pack));
    assert!(wasmtime::Engine::same(
        exp_a.pack.module().engine(),
        &aot_pack::whole_elf_aot_engine().unwrap()
    ));

    // 3. Telemetry defaults cleanly before boot (fallback mode, single_store_cont_active=false).
    assert_eq!(sb_a.stack_switch_mode(), StackSwitchMode::HostTaskFiberFallback);
    assert!(!sb_a.single_store_cont_active());
}
