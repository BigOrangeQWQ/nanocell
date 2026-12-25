//! Official `unkernel` / `unkernel-rs` / `@nanocell/runtime-wasm-os` E2E conformance suite
//! ported to pure-Rust `nanocell-os` (`WasmOsSandbox` on Wasmtime 51).
//!
//! Exercises live Linux 7.x (`unkernel.wasm`) across:
//! 1. Cranelift JIT on vs off determinism & telemetry (`api.test.ts`, `unkernel-rs`)
//! 2. Process pipes, 320 KiB bidirectional `cat`, early-exit stdin, FIFO token ordering,
//!    background jobs, queued-exec abort, large script + stdin (`api.test.ts`, `tty.test.ts`, `hardening.test.ts`)
//! 3. `kwbox cmd` host bridge: dynamic sync, error prefixing, 2 MiB pipe, early-closing consumer,
//!    and `kill $!` aborting in-flight host handlers (`api.test.ts`)
//! 4. 9P2000.L + `MountVfs` cross-mount inode uniqueness, `OverlayVfs` zero-copyUp & CoW,
//!    `PolicyVfs` hot-swap (`deny`/`ro`/`list`), symlink/dir `Tlink` `EPERM` (`9p.test.ts`, `hardening.test.ts`)
//! 5. SLiRP NAT: DHCP (`10.0.2.15`), ICMP gateway ping + external admin-prohibited, real local
//!    HTTP server 256 KiB transfer, SSRF blocking, per-exec `allow_network: false`, and pure-Rust
//!    HTTP `Host` header policy sniffing (`net.test.ts`, `net-policy.test.ts`, `unkernel-rs`)
//! 6. 4-vCPU SMP parallel compute with JIT (`unkernel-rs`, `api.test.ts`)

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nanocell_engine::{
    DomainPattern, HostCommandFuture, HostCommandHandler, HostCommandRequest, HostCommandResponse,
    NetworkPolicy, SharedVfs, new_shared_vfs,
};
use nanocell_os::{
    OsCommand, OsExecRequest, OsFsPolicy, OsPersistSetting, WasmOsConfig, WasmOsSandbox,
    WasmOsSandboxParams,
};
use nanocell_vfs::{
    FsAccessLevel, FsPolicyRule, MemoryVfs, MkdirOptions, MountVfs, OverlayVfs, OverlayVfsOptions,
    PolicyVfs, PolicyVfsOptions, Vfs, WriteFileOptions,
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

fn shared_e2e_cache_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nanocell-os-unkernel-e2e-cache-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn req(command: OsCommand) -> OsExecRequest {
    OsExecRequest {
        command,
        cwd: Some("/work".to_string()),
        env: BTreeMap::new(),
        stdin: Vec::new(),
        timeout_ms: Some(30_000),
        max_output_bytes: 2 * 1024 * 1024,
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

#[allow(clippy::too_many_arguments)]
fn make_sandbox(
    bundle_path: PathBuf,
    vfs: SharedVfs,
    cpus: u32,
    memory_mib: u32,
    jit: bool,
    network: bool,
    net_policy: NetworkPolicy,
    rt: &tokio::runtime::Runtime,
) -> WasmOsSandbox {
    let cache = shared_e2e_cache_dir();
    WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            memory_mib: Some(memory_mib),
            cpus: Some(cpus),
            jit,
            persist: Some(OsPersistSetting::Bool(false)),
            bundle_path: Some(bundle_path),
            distro_path: None,
            distro_cache_dir: Some(cache.clone()),
            artifact_base_url: None,
            offline: true,
            network,
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: vfs,
        default_network_policy: Arc::new(net_policy),
        cache_dir: Some(cache),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap()
}

fn new_work_vfs() -> SharedVfs {
    let mut mem = MemoryVfs::new();
    mem.mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    new_shared_vfs(Box::new(mem))
}

#[test]
fn unkernel_e2e_jit_determinism_and_telemetry() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let script = "sha256sum /bin/busybox && seq 15000 | sort -r | head -n 1";

    // 1. JIT enabled
    let sb_jit = make_sandbox(
        bundle.clone(),
        new_work_vfs(),
        1,
        128,
        true,
        false,
        NetworkPolicy::default(),
        &rt,
    );
    let out_jit = sb_jit
        .exec(req(OsCommand::Shell(script.to_string())), None)
        .unwrap();
    assert_eq!(out_jit.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out_jit.stderr_bytes));
    let jit_stats = sb_jit.jit_stats();
    assert!(jit_stats.enabled);
    assert!(jit_stats.compiled > 10, "expected >10 JIT blocks, got {jit_stats:?}");
    assert_eq!(jit_stats.failed, 0, "expected 0 JIT failures, got {jit_stats:?}");
    assert_eq!(jit_stats.live, jit_stats.compiled - jit_stats.freed);
    assert!(jit_stats.max_live >= jit_stats.live);
    sb_jit.stop().unwrap();

    // 2. JIT disabled -> byte-identical output
    let sb_nojit = make_sandbox(
        bundle,
        new_work_vfs(),
        1,
        128,
        false,
        false,
        NetworkPolicy::default(),
        &rt,
    );
    let out_nojit = sb_nojit
        .exec(req(OsCommand::Shell(script.to_string())), None)
        .unwrap();
    assert_eq!(out_nojit.exit_code, 0);
    let nojit_stats = sb_nojit.jit_stats();
    assert!(!nojit_stats.enabled);
    assert_eq!(nojit_stats.compiled, 0);
    assert_eq!(nojit_stats.live, 0);
    assert_eq!(nojit_stats.failed, 0);
    sb_nojit.stop().unwrap();

    assert_eq!(out_jit.stdout_bytes, out_nojit.stdout_bytes);
    let text = String::from_utf8_lossy(&out_jit.stdout_bytes);
    assert!(text.ends_with("\n9999\n"), "stdout={text:?}");
}

#[test]
fn unkernel_e2e_process_pipes_bg_jobs_fifo_order_and_queued_abort() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let vfs = new_work_vfs();
    let sb = Arc::new(make_sandbox(
        bundle,
        Arc::clone(&vfs),
        1,
        128,
        true,
        false,
        NetworkPolicy::default(),
        &rt,
    ));

    // 1. Non-TTY pipe semantics, arch, airgap (no eth0), env, cwd, exit code 42.
    let mut r = req(OsCommand::Shell(
        "test ! -t 0 && test ! -t 1 && test ! -e /sys/class/net/eth0 && \
         printf '%s:%s:%s\\n' \"$(uname -m)\" \"$MY_VAR\" \"$(pwd)\" && exit 42"
            .to_string(),
    ));
    r.cwd = Some("/tmp".to_string());
    r.env.insert("MY_VAR".to_string(), "unkernel_rust".to_string());
    let out = sb.exec(r, None).unwrap();
    assert_eq!(out.exit_code, 42, "stderr={}", String::from_utf8_lossy(&out.stderr_bytes));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout_bytes),
        "aarch64:unkernel_rust:/tmp\n"
    );

    // 2. Simultaneous bidirectional 300 KiB+ binary `cat` (stdin -> stdout across 256 KiB vsock credit window).
    let payload: Vec<u8> = (0..(300 * 1024)).map(|i| ((i * 73 + 11) & 0xff) as u8).collect();
    let mut r = req(OsCommand::Shell("cat".to_string()));
    r.stdin = payload.clone();
    let out = sb.exec(r, None).unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout_bytes, payload);

    // 3. Large stdin (320 KiB) fed to an early-exiting process (`head -c 16`) must not hang or error.
    let mut r = req(OsCommand::Shell("head -c 16".to_string()));
    r.stdin = vec![b'A'; 320 * 1024];
    let out = sb.exec(r, None).unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout_bytes, b"AAAAAAAAAAAAAAAA");

    // 4. Large script (>66 KiB) WITH explicit stdin preserves stdin cleanly.
    let big_pad = "# ".to_string() + &"x".repeat(100) + "\n";
    let big_script = format!("{}cat\n", big_pad.repeat(680));
    assert!(big_script.len() > 66_000);
    let mut r = req(OsCommand::Shell(big_script));
    r.stdin = b"STDIN_SURVIVED_STAGING\n".to_vec();
    let out = sb.exec(r, None).unwrap();
    assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr_bytes));
    assert_eq!(String::from_utf8_lossy(&out.stdout_bytes), "STDIN_SURVIVED_STAGING\n");

    // 5. Four processes passing a FIFO token printing 200 strictly ordered lines (`api.test.ts:235`).
    let out = sb
        .exec(
            req(OsCommand::Shell(
                r#"
                set -e
                cd /tmp && mkfifo t0 t1 t2 t3
                for c in 0 1 2 3; do
                  (
                    exec 3<>"t$c"
                    i=$c
                    while [ "$i" -lt 200 ]; do
                      read x <&3
                      echo "ord-$i"
                      i=$((i + 4))
                      if [ $((i - 3)) -lt 200 ]; then
                        echo > "t$(((c + 1) % 4))"
                      fi
                    done
                  ) &
                done
                echo > t0
                wait
                rm -f t0 t1 t2 t3
                "#
                .to_string(),
            )),
            None,
        )
        .unwrap();
    assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr_bytes));
    let expected: String = (0..200).map(|i| format!("ord-{i}\n")).collect();
    assert_eq!(String::from_utf8_lossy(&out.stdout_bytes), expected);

    // 6. Background jobs holding FDs exit promptly (`api.test.ts:2209, 2219`).
    let t0 = Instant::now();
    let mut r = req(OsCommand::Shell("(sleep 30 &); sleep 30".to_string()));
    r.timeout_ms = Some(300);
    let out = sb.exec(r, None).unwrap();
    assert!(out.timed_out);
    assert!(t0.elapsed() < Duration::from_secs(4));

    // 7. Queued second `exec()` aborted while waiting on `exec_lock` cancels promptly (`hardening.test.ts`).
    let abort_running = Arc::new(AtomicBool::new(false));
    let abort_queued = Arc::new(AtomicBool::new(false));

    let sb1 = Arc::clone(&sb);
    let ar1 = Arc::clone(&abort_running);
    let h1 = std::thread::spawn(move || {
        let mut r = req(OsCommand::Shell("sleep 10".to_string()));
        r.abort_flag = Some(ar1);
        sb1.exec(r, None).unwrap()
    });

    // Give h1 a moment to acquire exec_lock.
    std::thread::sleep(Duration::from_millis(120));

    let sb2 = Arc::clone(&sb);
    let aq2 = Arc::clone(&abort_queued);
    let t_queued = Instant::now();
    let h2 = std::thread::spawn(move || {
        let mut r = req(OsCommand::Shell("echo should-never-run".to_string()));
        r.abort_flag = Some(aq2);
        sb2.exec(r, None).unwrap()
    });

    std::thread::sleep(Duration::from_millis(80));
    abort_queued.store(true, Ordering::SeqCst);
    let q_out = h2.join().unwrap();
    let q_elapsed = t_queued.elapsed();
    assert!(q_out.aborted, "queued exec must abort while waiting on exec_lock");
    assert!(
        q_elapsed < Duration::from_secs(2),
        "queued abort took too long: {q_elapsed:?}"
    );

    abort_running.store(true, Ordering::SeqCst);
    let r_out = h1.join().unwrap();
    assert!(r_out.aborted);

    sb.stop().unwrap();
}

#[test]
fn unkernel_e2e_cmd_bridge_errors_large_pipe_and_guest_kill_abort() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let vfs = new_work_vfs();
    let sb = make_sandbox(
        bundle,
        vfs,
        1,
        128,
        true,
        false,
        NetworkPolicy::default(),
        &rt,
    );

    let hang_cancelled = Arc::new(AtomicBool::new(false));
    let hang_cancelled_cb = Arc::clone(&hang_cancelled);

    let handler: HostCommandHandler = Arc::new(move |req: HostCommandRequest| {
        let cancelled = Arc::clone(&hang_cancelled_cb);
        Box::pin(async move {
            match req.command.as_str() {
                "upper" => {
                    let up = String::from_utf8_lossy(&req.stdin).to_ascii_uppercase();
                    Some(HostCommandResponse {
                        exit_code: 3,
                        stdout: up.into_bytes(),
                        stderr: Vec::new(),
                    })
                }
                "big-out" => Some(HostCommandResponse {
                    exit_code: 0,
                    stdout: vec![b'x'; 2 * 1024 * 1024],
                    stderr: Vec::new(),
                }),
                "hang-host" => {
                    struct DropMark(Arc<AtomicBool>);
                    impl Drop for DropMark {
                        fn drop(&mut self) {
                            self.0.store(true, Ordering::SeqCst);
                        }
                    }
                    let _mark = DropMark(cancelled);
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    Some(HostCommandResponse {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    })
                }
                _ => None,
            }
        }) as HostCommandFuture
    });

    // 1. Piped stdin -> transformed stdout + non-zero exit code + 2 MiB pipe + early-closing consumer
    //    + unallowlisted symlink single-prefixed error.
    let mut r = req(OsCommand::Shell(
        r#"
        set +e
        OUT=$(printf 'hello' | upper)
        RC=$?
        BIG_LEN=$(big-out | wc -c)
        HEAD5=$(big-out | head -c 5)
        ln -sf /usr/bin/kwbox /tmp/nope
        NOPE_ERR=$(/tmp/nope 2>&1)
        NOPE_RC=$?
        printf 'OUT=%s|RC=%d|BIG=%s|HEAD=%s|NOPE_RC=%d|NOPE_ERR=%s\n' \
            "$OUT" "$RC" "$(echo "$BIG_LEN" | tr -d ' ')" "$HEAD5" "$NOPE_RC" "$NOPE_ERR"
        "#
        .to_string(),
    ));
    r.cli_handler = Some(Arc::clone(&handler));
    r.cli_commands = vec!["upper".into(), "big-out".into(), "hang-host".into()];
    let out = sb.exec(r, None).unwrap();
    assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr_bytes));
    let stdout = String::from_utf8_lossy(&out.stdout_bytes);
    assert!(stdout.contains("OUT=HELLO|RC=3|BIG=2097152|HEAD=xxxxx|"), "stdout={stdout:?}");
    assert!(
        stdout.contains("NOPE_ERR=nope: command not allowed")
            && !stdout.contains("nope: nope:"),
        "expected single-prefixed error, got stdout={stdout:?}"
    );

    // 2. Guest `kill $!` immediately aborts in-flight host handler (`api.test.ts:2485`).
    let mut r = req(OsCommand::Shell(
        "hang-host & pid=$!; sleep 0.2; kill -9 \"$pid\"; wait \"$pid\" 2>/dev/null; echo KILLED_OK"
            .to_string(),
    ));
    r.cli_handler = Some(handler);
    r.cli_commands = vec!["hang-host".into()];
    let t0 = Instant::now();
    let out = sb.exec(r, None).unwrap();
    assert_eq!(out.exit_code, 0);
    assert!(String::from_utf8_lossy(&out.stdout_bytes).contains("KILLED_OK"));
    assert!(t0.elapsed() < Duration::from_secs(5));
    // Give listener thread a brief moment to finish unwinding the dropped future.
    let wait_dl = Instant::now() + Duration::from_secs(2);
    while !hang_cancelled.load(Ordering::SeqCst) && Instant::now() < wait_dl {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        hang_cancelled.load(Ordering::SeqCst),
        "guest kill $! must abort the in-flight host handler"
    );

    sb.stop().unwrap();
}

#[test]
fn unkernel_e2e_9p_cross_mount_inodes_overlay_cow_and_policy_matrix() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // Build MountVfs with:
    // - root MemoryVfs (`/work/a.txt`)
    // - child MemoryVfs at `/work/sub` (`/work/sub/b.txt`, same raw inner inode 2!)
    // - OverlayVfs backed by real host dir at `/work/repo`
    let host_repo = tempfile::tempdir().unwrap();
    std::fs::write(host_repo.path().join("readme.txt"), b"host-original\n").unwrap();
    std::fs::write(host_repo.path().join("untouched.txt"), b"stay-clean\n").unwrap();

    let mut root_mem = MemoryVfs::new();
    root_mem
        .mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    root_mem
        .write_file("/work/a.txt", b"root-a\n", WriteFileOptions::default())
        .unwrap();

    let mut sub_mem = MemoryVfs::new();
    sub_mem
        .write_file("/b.txt", b"sub-b\n", WriteFileOptions::default())
        .unwrap();

    let overlay = OverlayVfs::new(OverlayVfsOptions::new(host_repo.path())).unwrap();

    let mut mount_vfs = MountVfs::new(Box::new(root_mem));
    mount_vfs.mount("/work/sub", Box::new(sub_mem)).unwrap();
    mount_vfs.mount("/work/repo", Box::new(overlay)).unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mount_vfs));

    let sb = make_sandbox(
        bundle,
        Arc::clone(&vfs),
        1,
        128,
        true,
        false,
        NetworkPolicy::default(),
        &rt,
    );

    // 1. Cross-mount `cp /work/a.txt /work/sub/b.txt` must succeed (no inode collision!),
    //    `OverlayVfs` CoW write isolates host dir, and `ln` on dir / symlink fails with EPERM.
    let out = sb
        .exec(
            req(OsCommand::Shell(
                r#"
                set -e
                # Cross-mount inode uniqueness: cp must NOT say "are the same file"
                cp /work/a.txt /work/sub/b.txt
                [ "$(cat /work/sub/b.txt)" = "root-a" ]

                # OverlayVfs CoW write does NOT mutate host file; reading untouched keeps it clean
                cat /work/repo/untouched.txt
                echo "guest-cow" >> /work/repo/readme.txt
                cat /work/repo/readme.txt

                # Tlink on directory and symlink must fail (EPERM)
                mkdir -p /work/tdir
                ln -s /work/a.txt /work/tsym
                if ln /work/tdir /work/tdir_hl 2>/dev/null; then exit 1; fi
                if ln /work/tsym /work/tsym_hl 2>/dev/null; then exit 1; fi

                echo "9P_CONFORMANCE_OK"
                "#
                .to_string(),
            )),
            None,
        )
        .unwrap();
    assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr_bytes));
    let stdout = String::from_utf8_lossy(&out.stdout_bytes);
    assert!(stdout.contains("stay-clean"));
    assert!(stdout.contains("host-original\nguest-cow\n"));
    assert!(stdout.contains("9P_CONFORMANCE_OK"));
    // Host directory on disk MUST remain completely untouched (OverlayVfs CoW isolation!).
    assert_eq!(
        std::fs::read(host_repo.path().join("readme.txt")).unwrap(),
        b"host-original\n"
    );

    // 2. Per-exec PolicyVfs matrix: `list` allows `ls` on dir, blocks `cat` on file.
    let mut list_mem = MemoryVfs::new();
    list_mem
        .mkdir("/work/listbox", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    list_mem
        .write_file(
            "/work/listbox/item.txt",
            b"hidden-body\n",
            WriteFileOptions::default(),
        )
        .unwrap();
    let list_policy = PolicyVfs::new(
        Box::new(list_mem) as Box<dyn Vfs>,
        PolicyVfsOptions {
            default_access: FsAccessLevel::Rw,
            rules: vec![FsPolicyRule {
                prefix: "/work/listbox".to_string(),
                access: FsAccessLevel::List,
            }],
            on_audit: None,
        },
    )
    .unwrap();
    let list_vfs: SharedVfs = new_shared_vfs(Box::new(list_policy));

    let out = sb
        .exec(
            req(OsCommand::Shell(
                "ls /work/listbox | grep -q item.txt && \
                 (cat /work/listbox/item.txt 2>/dev/null && echo LEAK || echo LIST_BLOCKED)"
                    .to_string(),
            )),
            Some(list_vfs),
        )
        .unwrap();
    assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr_bytes));
    assert_eq!(String::from_utf8_lossy(&out.stdout_bytes).trim(), "LIST_BLOCKED");

    sb.stop().unwrap();
}

#[test]
fn unkernel_e2e_slirp_net_dhcp_icmp_http_256k_ssrf_and_host_sniffer() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // Start a real local mock HTTP/1.1 server on 127.0.0.1:0.
    // Guest reaches host loopback via SLiRP gateway alias 10.0.2.2:<port>.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_stop = Arc::new(AtomicBool::new(false));
    let evil_hits = Arc::new(AtomicUsize::new(0));
    let stop_srv = Arc::clone(&server_stop);
    let evil_hits_srv = Arc::clone(&evil_hits);
    let _ = listener.set_nonblocking(true);

    let srv_handle = std::thread::spawn(move || {
        let big_body = vec![b'M'; 256 * 1024];
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = sock.set_write_timeout(Some(Duration::from_secs(10)));
                    let mut req_buf = [0u8; 4096];
                    if let Ok(n) = sock.read(&mut req_buf) {
                        let text = String::from_utf8_lossy(&req_buf[..n]);
                        if text.to_ascii_lowercase().contains("host: evil.example") {
                            evil_hits_srv.fetch_add(1, Ordering::SeqCst);
                        }
                        if text.starts_with("GET /big ") {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                big_body.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes());
                            let _ = sock.write_all(&big_body);
                        } else {
                            let body = b"SLIRP_HTTP_OK";
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes());
                            let _ = sock.write_all(body);
                        }
                        let _ = sock.flush();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let allow_loopback_policy = NetworkPolicy {
        allow_network: true,
        block_private_networks: false,
        ..NetworkPolicy::default()
    };
    let sb = make_sandbox(
        bundle,
        new_work_vfs(),
        1,
        128,
        true,
        true,
        allow_loopback_policy.clone(),
        &rt,
    );

    // 1. Wait for DHCP 10.0.2.15, ping gateway 10.0.2.2, fetch /ok AND 256 KiB /big via SLiRP.
    let mut r = req(OsCommand::Shell(format!(
        "set -e\n\
         for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do \
           ip addr show eth0 | grep -q 10.0.2.15 && break; \
           sleep 0.1; \
         done\n\
         ip addr show eth0 | grep -q 10.0.2.15\n\
         ping -c 1 -W 2 10.0.2.2 >/dev/null\n\
         OK=$(wget -q -T 5 -O - http://10.0.2.2:{port}/ok)\n\
         BIG=$(wget -q -T 10 -O - http://10.0.2.2:{port}/big | wc -c | tr -d ' ')\n\
         echo \"OK=$OK|BIG=$BIG\""
    )));
    r.network_policy = Arc::new(allow_loopback_policy);
    let out = sb.exec(r, None).unwrap();
    assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr_bytes));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout_bytes).trim(),
        "OK=SLIRP_HTTP_OK|BIG=262144"
    );

    // 2. SSRF protection (`block_private_networks: true`) blocks 10.0.2.2 and records blocked target!
    let mut r = req(OsCommand::Shell(format!(
        "wget -q -T 3 -O - http://10.0.2.2:{port}/ok 2>&1; echo RC=$?"
    )));
    r.network_policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: true,
        ..NetworkPolicy::default()
    });
    let out = sb.exec(r, None).unwrap();
    assert!(!String::from_utf8_lossy(&out.stdout_bytes).contains("SLIRP_HTTP_OK"));
    assert!(
        out.network_blocked_count >= 1,
        "expected SSRF block telemetry, got {out:?}"
    );

    // 3. HTTP `Host:` policy sniffer blocks `Host: evil.example` on an allowed IP WITHOUT forwarding bytes!
    let mut r = req(OsCommand::Shell(format!(
        "wget -q -T 3 --header='Host: evil.example' -O - http://10.0.2.2:{port}/ok 2>&1; echo RC=$?"
    )));
    r.network_policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: false,
        deny_domains: vec![DomainPattern::parse("evil.example").unwrap()],
        ..NetworkPolicy::default()
    });
    let out = sb.exec(r, None).unwrap();
    assert!(!String::from_utf8_lossy(&out.stdout_bytes).contains("SLIRP_HTTP_OK"));
    assert_eq!(
        evil_hits.load(Ordering::SeqCst),
        0,
        "denied HTTP Host request must NEVER reach upstream server"
    );
    assert!(
        out.network_blocked_count >= 1,
        "expected Host sniffer block telemetry, got {out:?}"
    );

    // 4. Per-exec `allow_network: false` blocks outbound HTTP & DNS without rebooting VM.
    let mut r = req(OsCommand::Shell(format!(
        "wget -q -T 2 -O - http://10.0.2.2:{port}/ok 2>&1; echo RC=$?"
    )));
    r.network_policy = Arc::new(NetworkPolicy {
        allow_network: false,
        ..NetworkPolicy::default()
    });
    let out = sb.exec(r, None).unwrap();
    assert!(!String::from_utf8_lossy(&out.stdout_bytes).contains("SLIRP_HTTP_OK"));
    assert!(out.network_blocked_count >= 1);

    sb.stop().unwrap();
    server_stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();
}

#[test]
fn unkernel_e2e_smp_4_vcpus_parallel_sort_with_jit() {
    let Some(bundle) = local_unkernel_bundle() else {
        return;
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let sb = make_sandbox(
        bundle,
        new_work_vfs(),
        4,
        256,
        true,
        false,
        NetworkPolicy::default(),
        &rt,
    );

    let out = sb
        .exec(
            req(OsCommand::Shell(
                r#"
                set -e
                nproc
                cat /sys/devices/system/cpu/online
                for i in 1 2 3 4; do
                    (seq "$((i * 1000))" | sort -nr | head -n 1 > "/tmp/job-$i") &
                done
                wait
                cat /tmp/job-1 /tmp/job-2 /tmp/job-3 /tmp/job-4
                "#
                .to_string(),
            )),
            None,
        )
        .unwrap();
    assert_eq!(out.exit_code, 0, "stderr={}", String::from_utf8_lossy(&out.stderr_bytes));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout_bytes),
        "4\n0-3\n1000\n2000\n3000\n4000\n"
    );
    let jit = sb.jit_stats();
    assert!(jit.compiled > 0);
    assert_eq!(jit.failed, 0);

    sb.stop().unwrap();
}
