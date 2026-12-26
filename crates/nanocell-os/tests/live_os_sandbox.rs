//! End-to-end live integration tests exercising real Wasm-Linux (`unkernel.wasm` on Wasmtime 51)
//! and live Native OS (`sandbox-exec` on macOS) process execution, signals, pipes, timeouts,
//! aborts, SMP, 9P2000.L POSIX filesystem semantics, `exec_vfs` hot-swap, `HostRoVfs`, dynamic
//! mounts, and `kwbox cmd` host bridging.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nanocell_engine::{
    HostCommandFuture, HostCommandRequest, HostCommandResponse, NetworkPolicy, OutputChunkCallback,
    SharedVfs, new_shared_vfs,
};
use nanocell_os::{
    OsCommand, OsExecRequest, OsFsPolicy, OsPersistSetting, WasmOsConfig, WasmOsSandbox,
    WasmOsSandboxParams,
};
use nanocell_vfs::{
    FsAccessLevel, FsPolicyRule, HostRoVfs, MemoryVfs, MkdirOptions, MountVfs, PolicyVfs,
    PolicyVfsOptions, Vfs, WriteFileOptions,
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

fn shared_test_cache_dir() -> PathBuf {
    let dir = std::env::temp_dir().join("nanocell-os-live-test-cache");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn make_exec_req(command: OsCommand) -> OsExecRequest {
    OsExecRequest {
        command,
        cwd: Some("/work".to_string()),
        env: BTreeMap::new(),
        stdin: Vec::new(),
        timeout_ms: Some(30_000),
        max_output_bytes: 256 * 1024,
        capture_output: true,
        atomic: false,
        rollback_on_non_zero_exit: false,
        fs_policy: OsFsPolicy::default(),
        network_policy: Arc::new(NetworkPolicy::default()),
        abort_flag: None,
        on_stdout_chunk: None,
        on_stderr_chunk: None,
        cli_handler: None,
        cli_commands: Vec::new(),
    }
}

fn build_wasm_sandbox(
    bundle_path: PathBuf,
    vfs: SharedVfs,
    mount_path: &str,
    vfs_base_prefix: &str,
    extra_mounts: Vec<(String, String)>,
    cpus: u32,
    rt: &tokio::runtime::Runtime,
) -> WasmOsSandbox {
    let cache = shared_test_cache_dir();
    WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            memory_mib: Some(128),
            cpus: Some(cpus),
            jit: true,
            persist: Some(OsPersistSetting::Bool(false)),
            bundle_path: Some(bundle_path),
            distro_path: None,
            distro_cache_dir: Some(cache.clone()),
            artifact_base_url: None,
            offline: true,
            network: false,
            ..WasmOsConfig::default()
        },
        mount_path: mount_path.to_string(),
        vfs_base_prefix: vfs_base_prefix.to_string(),
        home_dir: None,
        extra_mounts,
        default_vfs: vfs,
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap()
}

#[test]
fn live_wasm_process_pipes_signals_timeouts_aborts_and_large_scripts() {
    let Some(bundle_path) = local_unkernel_bundle() else {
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
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let sandbox = build_wasm_sandbox(bundle_path, Arc::clone(&vfs), "/work", "/work", vec![], 1, &rt);

    // 1. Large binary stdin (>300 KiB, exceeding 256 KiB vsock credit window) byte-exact round-trip.
    let big_stdin: Vec<u8> = (0..(320 * 1024)).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
    let mut req = make_exec_req(OsCommand::Shell("cat > /work/stdin_roundtrip.bin && wc -c < /work/stdin_roundtrip.bin".to_string()));
    req.stdin = big_stdin.clone();
    let out = sandbox.exec(req, None).unwrap();
    assert_eq!(
        out.exit_code,
        0,
        "stdout={:?}\nstderr={:?}",
        String::from_utf8_lossy(&out.stdout_bytes),
        String::from_utf8_lossy(&out.stderr_bytes)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout_bytes).trim(), format!("{}", big_stdin.len()));
    assert_eq!(vfs.lock().unwrap().read_file("/work/stdin_roundtrip.bin").unwrap(), big_stdin);

    // 2. Large stdout/stderr truncation + capture_output=false with streaming callbacks.
    let streamed_stdout_bytes = Arc::new(AtomicUsize::new(0));
    let streamed_stderr_bytes = Arc::new(AtomicUsize::new(0));
    let s_out = Arc::clone(&streamed_stdout_bytes);
    let s_err = Arc::clone(&streamed_stderr_bytes);
    let mut req = make_exec_req(OsCommand::Shell(
        "dd if=/dev/zero bs=1024 count=64 2>/dev/null | tr '\\0' 'A'; \
         dd if=/dev/zero bs=1024 count=64 2>/dev/null | tr '\\0' 'E' >&2"
            .to_string(),
    ));
    req.max_output_bytes = 8 * 1024;
    req.capture_output = true;
    req.on_stdout_chunk = Some(Arc::new(move |c: &[u8]| {
        s_out.fetch_add(c.len(), Ordering::Relaxed);
    }) as OutputChunkCallback);
    req.on_stderr_chunk = Some(Arc::new(move |c: &[u8]| {
        s_err.fetch_add(c.len(), Ordering::Relaxed);
    }) as OutputChunkCallback);
    let out = sandbox.exec(req, None).unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(out.stdout_truncated);
    assert!(out.stderr_truncated);
    assert_eq!(out.stdout_bytes.len(), 8 * 1024);
    assert_eq!(out.stderr_bytes.len(), 8 * 1024);
    assert_eq!(streamed_stdout_bytes.load(Ordering::Relaxed), 64 * 1024);
    assert_eq!(streamed_stderr_bytes.load(Ordering::Relaxed), 64 * 1024);

    // 3. Separate non-UTF-8 binary stdout/stderr without corruption.
    let req = make_exec_req(OsCommand::Shell(
        "printf '\\377\\000\\252\\125'; printf '\\200\\201' >&2".to_string(),
    ));
    let out = sandbox.exec(req, None).unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout_bytes, vec![0xff, 0x00, 0xaa, 0x55]);
    assert_eq!(out.stderr_bytes, vec![0x80, 0x81]);

    // 4. Signal exit codes (SIGKILL / SIGTERM).
    let out = sandbox
        .exec(make_exec_req(OsCommand::Shell("kill -9 $$".to_string())), None)
        .unwrap();
    assert_eq!(out.signal, Some(9));
    assert_eq!(out.exit_code, 137);

    let out = sandbox
        .exec(make_exec_req(OsCommand::Shell("kill -15 $$".to_string())), None)
        .unwrap();
    assert_eq!(out.signal, Some(15));
    assert_eq!(out.exit_code, 143);

    // 5. Timeout actually kills guest process so delayed VFS write never happens.
    let mut req = make_exec_req(OsCommand::Shell(
        "sleep 2; echo LATE > /work/should_not_exist.txt".to_string(),
    ));
    req.timeout_ms = Some(300);
    let t0 = Instant::now();
    let out = sandbox.exec(req, None).unwrap();
    assert!(out.timed_out);
    assert!(t0.elapsed() < Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(250));
    assert!(!vfs.lock().unwrap().exists("/work/should_not_exist.txt"));

    // 6. Abort while blocked writing >300 KiB stdin to a process ignoring stdin (must NOT deadlock).
    let abort_flag = Arc::new(AtomicBool::new(false));
    let abort_trigger = Arc::clone(&abort_flag);
    let trigger_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        abort_trigger.store(true, Ordering::SeqCst);
    });
    let mut req = make_exec_req(OsCommand::Shell("sleep 30".to_string()));
    req.stdin = vec![b'Z'; 320 * 1024];
    req.timeout_ms = None;
    req.abort_flag = Some(abort_flag);
    let t0 = Instant::now();
    let out = sandbox.exec(req, None).unwrap();
    trigger_thread.join().unwrap();
    assert!(out.aborted, "expected aborted=true, got {out:?}");
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "abort while blocked on large stdin took {:?}",
        t0.elapsed()
    );

    // 7. Large (>40 KiB) Argv `-c` script staging preserves $0, $1, $2 and cleans up /tmp script.
    let padding = "# ".to_string() + &"x".repeat(40 * 1024) + "\n";
    let large_script = format!("{padding}printf '0=%s|1=%s|2=%s\\n' \"$0\" \"$1\" \"$2\"");
    let out = sandbox
        .exec(
            make_exec_req(OsCommand::Argv(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                large_script,
                "custom-prog-name".to_string(),
                "first".to_string(),
                "second".to_string(),
            ])),
            None,
        )
        .unwrap();
    assert_eq!(
        out.exit_code,
        0,
        "stdout={:?}\nstderr={:?}",
        String::from_utf8_lossy(&out.stdout_bytes),
        String::from_utf8_lossy(&out.stderr_bytes)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout_bytes).trim(),
        "0=custom-prog-name|1=first|2=second"
    );
    let tmp_check = sandbox
        .exec(
            make_exec_req(OsCommand::Shell("ls /tmp/.nanocell-script-* 2>/dev/null | wc -l".to_string())),
            None,
        )
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&tmp_check.stdout_bytes).trim(), "0");

    // 8. Concurrent `kwbox cmd` host commands mutating VFS + immediate guest visibility + piped stdin.
    let vfs_for_cmd = Arc::clone(&vfs);
    let cli_handler = Arc::new(move |req: HostCommandRequest| {
        let vfs_inner = Arc::clone(&vfs_for_cmd);
        Box::pin(async move {
            match req.command.as_str() {
                "vfs-write" => {
                    let path = req.args.first().cloned().unwrap_or_default();
                    let body = req.stdin;
                    vfs_inner
                        .lock()
                        .unwrap()
                        .write_file(&path, &body, WriteFileOptions::default())
                        .unwrap();
                    Some(HostCommandResponse {
                        exit_code: 0,
                        stdout: format!("wrote:{}\n", body.len()).into_bytes(),
                        stderr: Vec::new(),
                    })
                }
                _ => None,
            }
        }) as HostCommandFuture
    });
    let mut req = make_exec_req(OsCommand::Shell(
        r#"
        printf 'payload-A' | vfs-write /work/host_a.txt &
        printf 'payload-B' | vfs-write /work/host_b.txt &
        wait
        printf '%s|%s\n' "$(cat /work/host_a.txt)" "$(cat /work/host_b.txt)"
        "#
        .to_string(),
    ));
    req.cli_handler = Some(cli_handler);
    req.cli_commands = vec!["vfs-write".to_string()];
    let out = sandbox.exec(req, None).unwrap();
    assert_eq!(
        out.exit_code,
        0,
        "stdout={:?}\nstderr={:?}",
        String::from_utf8_lossy(&out.stdout_bytes),
        String::from_utf8_lossy(&out.stderr_bytes)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout_bytes).contains("payload-A|payload-B"),
        "stdout={:?}",
        String::from_utf8_lossy(&out.stdout_bytes)
    );

    sandbox.stop().unwrap();
}

#[test]
fn live_wasm_posix_filesystem_9p_policy_swap_deep_rm_and_host_ro() {
    let Some(bundle_path) = local_unkernel_bundle() else {
        return;
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // Build a MountVfs with:
    // - /home/agent (MemoryVfs, ancestor of /home/agent/workspace)
    // - /rohost (HostRoVfs backed by real host tempdir)
    let ro_host_dir = tempfile::tempdir().unwrap();
    std::fs::write(ro_host_dir.path().join("immutable.txt"), b"from-host-ro\n").unwrap();

    let mut root_mem = MemoryVfs::new();
    root_mem
        .mkdir("/home/agent/workspace", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    root_mem
        .write_file(
            "/home/agent/profile.txt",
            b"agent-home\n",
            WriteFileOptions::default(),
        )
        .unwrap();
    root_mem
        .write_file(
            "/home/agent/workspace/dyn_secret.txt",
            b"secret-payload\n",
            WriteFileOptions::default(),
        )
        .unwrap();

    let mut mount_vfs = MountVfs::new(Box::new(root_mem));
    let host_ro = HostRoVfs::new(ro_host_dir.path()).unwrap();
    mount_vfs.mount("/rohost", Box::new(host_ro)).unwrap();

    let default_vfs: SharedVfs = new_shared_vfs(Box::new(mount_vfs));

    // Ancestor `/home/agent` in extra_mounts + `/home/agent/workspace` as primary mount + `/rohost`.
    let sandbox = build_wasm_sandbox(
        bundle_path,
        Arc::clone(&default_vfs),
        "/home/agent/workspace",
        "/home/agent/workspace",
        vec![
            ("/home/agent".to_string(), "/home/agent".to_string()),
            ("/rohost".to_string(), "/rohost".to_string()),
        ],
        1,
        &rt,
    );

    // 1. Verify ancestor mount `/home/agent` did NOT shadow `/home/agent/workspace`,
    //    AND `/rohost` (HostRoVfs) allows read and rejects O_WRONLY without O_TRUNC (`>>`).
    let mut req = make_exec_req(OsCommand::Shell(
        r#"
        set -e
        cat /home/agent/profile.txt
        cat /home/agent/workspace/dyn_secret.txt
        cat /rohost/immutable.txt
        if (exec 3>>/rohost/immutable.txt) 2>/dev/null; then
            echo "RO_OPEN_BYPASS"
            exit 1
        else
            echo "RO_OPEN_BLOCKED"
        fi
        "#
        .to_string(),
    ));
    req.cwd = Some("/home/agent/workspace".to_string());
    let out = sandbox.exec(req, None).unwrap();
    assert_eq!(
        out.exit_code,
        0,
        "stdout={:?}\nstderr={:?}",
        String::from_utf8_lossy(&out.stdout_bytes),
        String::from_utf8_lossy(&out.stderr_bytes)
    );
    let stdout = String::from_utf8_lossy(&out.stdout_bytes);
    assert!(stdout.contains("agent-home"));
    assert!(stdout.contains("secret-payload"));
    assert!(stdout.contains("from-host-ro"));
    assert!(stdout.contains("RO_OPEN_BLOCKED"));

    // 2. Per-exec `exec_vfs` hot-swap:
    //    Exec 1 already read `/home/agent/workspace/dyn_secret.txt` (cached in Linux 9P).
    //    Exec 2 IMMEDIATELY denies `/home/agent/workspace/dyn_secret.txt` via PolicyVfs -> MUST fail!
    //    Exec 3 returns to default VFS -> MUST succeed immediately (no stale negative dentry)!
    let mut shadow_mem = MemoryVfs::new();
    shadow_mem
        .mkdir("/home/agent/workspace", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    shadow_mem
        .write_file(
            "/home/agent/workspace/dyn_secret.txt",
            b"secret-payload\n",
            WriteFileOptions::default(),
        )
        .unwrap();
    let restricted = PolicyVfs::new(
        Box::new(shadow_mem) as Box<dyn Vfs>,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Rw,
            rules: vec![FsPolicyRule {
                prefix: "/home/agent/workspace/dyn_secret.txt".to_string(),
                access: FsAccessLevel::Deny,
            }],
            on_audit: None,
        },
    )
    .unwrap();
    let restricted_vfs: SharedVfs = new_shared_vfs(Box::new(restricted));

    let mut req_deny = make_exec_req(OsCommand::Shell(
        "cat /home/agent/workspace/dyn_secret.txt".to_string(),
    ));
    req_deny.cwd = Some("/home/agent/workspace".to_string());
    let out_deny = sandbox.exec(req_deny, Some(restricted_vfs)).unwrap();
    assert_ne!(
        out_deny.exit_code, 0,
        "restrictive exec_vfs must immediately block cached 9P file"
    );

    let mut req_allow = make_exec_req(OsCommand::Shell(
        "cat /home/agent/workspace/dyn_secret.txt".to_string(),
    ));
    req_allow.cwd = Some("/home/agent/workspace".to_string());
    let out_allow = sandbox.exec(req_allow, None).unwrap();
    assert_eq!(out_allow.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&out_allow.stdout_bytes).trim(), "secret-payload");

    // 3. POSIX unlink-while-open, rename, hard link, symlink, chmod, O_APPEND, and deep rm -rf (>12 levels + 80 entries).
    let mut req = make_exec_req(OsCommand::Shell(
        r#"
        set -e
        cd /home/agent/workspace

        # Unlink-while-open must not clobber a newly created file at the same path
        echo "old-v1" > uwo.txt
        exec 4<>uwo.txt
        rm uwo.txt
        echo "brand-new" > uwo.txt
        echo "old-v2" >&4
        exec 4>&-
        [ "$(cat uwo.txt)" = "brand-new" ]

        # Hard link + symlink + rename over existing + O_APPEND + chmod
        echo "line1" > base.txt
        echo "line2" >> base.txt
        ln base.txt hard.txt
        ln -s base.txt sym.txt
        [ "$(readlink sym.txt)" = "base.txt" ]
        [ "$(cat hard.txt)" = "$(cat base.txt)" ]
        chmod 755 base.txt
        [ -x base.txt ]
        echo "overwrite" > over.txt
        mv over.txt base.txt
        [ "$(cat base.txt)" = "overwrite" ]

        # Deep directory tree (12 levels + 80 files in root dir) + recursive rm -rf
        mkdir -p deep/d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/d12
        i=0
        while [ "$i" -lt 80 ]; do
          echo "$i" > "deep/file_$i.txt"
          i=$((i + 1))
        done
        echo "leaf" > deep/d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/d12/leaf.txt
        rm -rf deep
        [ ! -e deep ]
        echo "POSIX_ALL_OK"
        "#
        .to_string(),
    ));
    req.cwd = Some("/home/agent/workspace".to_string());
    let out = sandbox.exec(req, None).unwrap();
    assert_eq!(
        out.exit_code,
        0,
        "stdout={:?}\nstderr={:?}",
        String::from_utf8_lossy(&out.stdout_bytes),
        String::from_utf8_lossy(&out.stderr_bytes)
    );
    assert!(String::from_utf8_lossy(&out.stdout_bytes).contains("POSIX_ALL_OK"));

    // 4. Host VFS mutation between two OS execs is immediately visible in guest.
    default_vfs
        .lock()
        .unwrap()
        .write_file(
            "/home/agent/workspace/host_mut.txt",
            b"v1",
            WriteFileOptions::default(),
        )
        .unwrap();
    let mut r1 = make_exec_req(OsCommand::Shell("cat /home/agent/workspace/host_mut.txt".to_string()));
    r1.cwd = Some("/home/agent/workspace".to_string());
    assert_eq!(String::from_utf8_lossy(&sandbox.exec(r1, None).unwrap().stdout_bytes), "v1");

    default_vfs
        .lock()
        .unwrap()
        .write_file(
            "/home/agent/workspace/host_mut.txt",
            b"v2-updated",
            WriteFileOptions::default(),
        )
        .unwrap();
    let mut r2 = make_exec_req(OsCommand::Shell("cat /home/agent/workspace/host_mut.txt".to_string()));
    r2.cwd = Some("/home/agent/workspace".to_string());
    assert_eq!(
        String::from_utf8_lossy(&sandbox.exec(r2, None).unwrap().stdout_bytes),
        "v2-updated"
    );

    sandbox.stop().unwrap();
}

#[test]
fn live_wasm_smp_two_vcpus_runs_parallel_workloads() {
    let Some(bundle_path) = local_unkernel_bundle() else {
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
    let vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let sandbox = build_wasm_sandbox(bundle_path, Arc::clone(&vfs), "/work", "/work", vec![], 2, &rt);

    let out = sandbox
        .exec(
            make_exec_req(OsCommand::Shell(
                r#"
                set -e
                CPUS=$(cat /sys/devices/system/cpu/online)
                for id in 1 2 3 4; do
                  (
                    s=0
                    k=0
                    while [ "$k" -lt 20 ]; do
                      s=$((s + k))
                      k=$((k + 1))
                    done
                    echo "$s" > "/work/smp_$id.txt"
                  ) &
                done
                wait
                echo "CPUS=$CPUS"
                "#
                .to_string(),
            )),
            None,
        )
        .unwrap();
    assert_eq!(
        out.exit_code,
        0,
        "stdout={:?}\nstderr={:?}",
        String::from_utf8_lossy(&out.stdout_bytes),
        String::from_utf8_lossy(&out.stderr_bytes)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout_bytes).contains("CPUS=0-1"),
        "stdout={:?}",
        String::from_utf8_lossy(&out.stdout_bytes)
    );
    for id in 1..=4 {
        assert_eq!(
            String::from_utf8_lossy(&vfs.lock().unwrap().read_file(&format!("/work/smp_{id}.txt")).unwrap()).trim(),
            "190"
        );
    }

    sandbox.stop().unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn live_macos_seatbelt_enforces_list_ro_deny_background_timeout_and_atomic_rollback() {
    use nanocell_os::{NativeOsConfig, NativeOsDriverSelector, NativeOsSandbox};

    let mut mem = MemoryVfs::new();
    mem.mkdir("/work/ro", MkdirOptions { recursive: true, mode: None }).unwrap();
    mem.mkdir("/work/listonly", MkdirOptions { recursive: true, mode: None }).unwrap();
    mem.mkdir("/work/secret", MkdirOptions { recursive: true, mode: None }).unwrap();
    mem.mkdir("/work/rodir", MkdirOptions { recursive: true, mode: Some(0o555) }).unwrap();
    mem.write_file("/work/ro/file.txt", b"ro-data\n", WriteFileOptions::default()).unwrap();
    mem.write_file("/work/listonly/item.txt", b"list-secret\n", WriteFileOptions::default()).unwrap();
    mem.write_file("/work/secret/key.txt", b"denied-key\n", WriteFileOptions::default()).unwrap();
    mem.write_file("/work/rodir/inside.txt", b"inside-555\n", WriteFileOptions::default()).unwrap();

    let raw_vfs: SharedVfs = new_shared_vfs(Box::new(mem));
    let fs_policy = OsFsPolicy {
        default_access: FsAccessLevel::Rw,
        rules: vec![
            FsPolicyRule { prefix: "/work/ro".to_string(), access: FsAccessLevel::Ro },
            FsPolicyRule { prefix: "/work/listonly".to_string(), access: FsAccessLevel::List },
            FsPolicyRule { prefix: "/work/secret".to_string(), access: FsAccessLevel::Deny },
        ],
    };

    let mut sb = NativeOsSandbox::new(
        "/work",
        "/work",
        NativeOsConfig {
            driver: NativeOsDriverSelector::Seatbelt,
            network: false,
            ..NativeOsConfig::default()
        },
    )
    .unwrap();

    // 1. Verify Rw, Ro, List (ls works, cat fails), Deny, and 0o555 dir sync_out.
    let mut req = make_exec_req(OsCommand::Shell(
        r#"
        set -e
        cat ro/file.txt
        cat rodir/inside.txt
        echo "written" > out.txt
        if echo "bad" > ro/nope.txt 2>/dev/null; then echo "RO_BYPASS"; exit 1; else echo "RO_OK"; fi
        ls listonly | grep -q item.txt && echo "LIST_LS_OK"
        if cat listonly/item.txt 2>/dev/null; then echo "LIST_CAT_BYPASS"; exit 1; else echo "LIST_CAT_BLOCKED"; fi
        if cat secret/key.txt 2>/dev/null; then echo "DENY_BYPASS"; exit 1; else echo "DENY_OK"; fi
        "#
        .to_string(),
    ));
    req.fs_policy = fs_policy.clone();
    let out = sb.exec(&raw_vfs, &raw_vfs, req).unwrap();
    assert_eq!(
        out.exit_code,
        0,
        "stdout={:?}\nstderr={:?}",
        String::from_utf8_lossy(&out.stdout_bytes),
        String::from_utf8_lossy(&out.stderr_bytes)
    );
    let stdout = String::from_utf8_lossy(&out.stdout_bytes);
    assert!(stdout.contains("ro-data"));
    assert!(stdout.contains("inside-555"));
    assert!(stdout.contains("RO_OK"));
    assert!(stdout.contains("LIST_LS_OK"));
    assert!(stdout.contains("LIST_CAT_BLOCKED"));
    assert!(stdout.contains("DENY_OK"));
    assert_eq!(raw_vfs.lock().unwrap().read_file("/work/out.txt").unwrap(), b"written\n");

    // 2. Backgrounded grandchild holding stdout open must NOT hang past bounded drain / kill_unix_group.
    let mut req = make_exec_req(OsCommand::Shell("sleep 30 & echo done".to_string()));
    req.fs_policy = fs_policy.clone();
    req.timeout_ms = Some(1_000);
    let t0 = Instant::now();
    let out = sb.exec(&raw_vfs, &raw_vfs, req).unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(String::from_utf8_lossy(&out.stdout_bytes).contains("done"));
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "backgrounded process hung native exec for {:?}",
        t0.elapsed()
    );

    // 3. Atomic rollback on non-zero exit reverts VFS writes cleanly.
    let mut req = make_exec_req(OsCommand::Shell("echo temp > vanish.txt; exit 9".to_string()));
    req.fs_policy = fs_policy;
    req.atomic = true;
    req.rollback_on_non_zero_exit = true;
    let out = sb.exec(&raw_vfs, &raw_vfs, req).unwrap();
    assert_eq!(out.exit_code, 9);
    assert!(!raw_vfs.lock().unwrap().exists("/work/vanish.txt"));

    sb.stop();
}

#[test]
fn live_wasm_linux_warm_snapshot_capture_and_restore_across_sessions() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cache_dir = tempfile::tempdir().unwrap();

    // Session 1: cold boot -> captures VFS-independent base warm snapshot to `cache_dir/snapshots/`.
    let mut mem1 = MemoryVfs::new();
    mem1.mkdir("/work", MkdirOptions { recursive: true, mode: None }).unwrap();
    mem1.write_file("/work/session.txt", b"session-one\n", WriteFileOptions::default()).unwrap();
    let vfs1: SharedVfs = new_shared_vfs(Box::new(mem1));

    let sb1 = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            bundle_path: Some(bundle.clone()),
            distro_path: None,
            artifact_base_url: None,
            distro_cache_dir: None,
            memory_mib: Some(128),
            cpus: Some(1),
            persist: Some(OsPersistSetting::Bool(false)),
            jit: true,
            network: false,
            offline: true,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: Arc::clone(&vfs1),
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();

    let out1 = sb1
        .exec(make_exec_req(OsCommand::Shell("cat /work/session.txt && echo s1 > /work/out.txt".to_string())), None)
        .unwrap();
    assert_eq!(out1.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out1.stderr_bytes));
    assert_eq!(String::from_utf8_lossy(&out1.stdout_bytes).trim(), "session-one");
    assert_eq!(vfs1.lock().unwrap().read_file("/work/out.txt").unwrap(), b"s1\n");
    sb1.stop().unwrap();

    // Verify a `.ncsnap` warm snapshot file was persisted under `cache_dir/os-images/snapshots/` (or `cache_dir/snapshots/`).
    let snap_dir = if cache_dir.path().join("os-images").join("snapshots").is_dir() {
        cache_dir.path().join("os-images").join("snapshots")
    } else {
        cache_dir.path().join("snapshots")
    };
    let snap_files: Vec<_> = std::fs::read_dir(&snap_dir)
        .expect("snapshots dir created")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("ncsnap"))
        .collect();
    assert!(
        !snap_files.is_empty(),
        "expected persisted warm-boot .ncsnap file in {}",
        snap_dir.display()
    );

    // Session 2: completely separate VFS -> restores from warm snapshot via `kw_resume`,
    // mounts its own fresh 9P VFS, and runs commands + JIT cleanly with zero bleed from session 1.
    let mut mem2 = MemoryVfs::new();
    mem2.mkdir("/work", MkdirOptions { recursive: true, mode: None }).unwrap();
    mem2.write_file("/work/session.txt", b"session-two\n", WriteFileOptions::default()).unwrap();
    let vfs2: SharedVfs = new_shared_vfs(Box::new(mem2));

    let sb2 = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            bundle_path: Some(bundle),
            distro_path: None,
            artifact_base_url: None,
            distro_cache_dir: None,
            memory_mib: Some(128),
            cpus: Some(1),
            persist: Some(OsPersistSetting::Bool(false)),
            jit: true,
            network: false,
            offline: true,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: Arc::clone(&vfs2),
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();

    let out2 = sb2
        .exec(
            make_exec_req(OsCommand::Shell(
                "cat /work/session.txt && test ! -e /work/out.txt && echo s2 > /work/out2.txt && uname -s && awk 'BEGIN{s=0;for(i=1;i<=2000;i++)s+=i;print s}'".to_string(),
            )),
            None,
        )
        .unwrap();
    assert_eq!(out2.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out2.stderr_bytes));
    let stdout2 = String::from_utf8_lossy(&out2.stdout_bytes);
    assert!(stdout2.contains("session-two"), "stdout2={stdout2:?}");
    assert!(stdout2.contains("Linux"), "stdout2={stdout2:?}");
    assert_eq!(vfs2.lock().unwrap().read_file("/work/out2.txt").unwrap(), b"s2\n");
    assert!(sb2.jit_stats().compiled > 0);
    sb2.stop().unwrap();
}
